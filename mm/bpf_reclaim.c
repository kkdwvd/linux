// SPDX-License-Identifier: GPL-2.0
/*
 * Extensions on the path of a folio through reclaim.
 *
 * The path is the computation graph "reclaim_folio" of mm/bpf_reclaim_graph.h, which says
 * where shrink_folio_list() enters the extension and what its code may do at each node.
 * This file is the kernel side of the path: the entry, the kfuncs of the edges, and the
 * struct_ops bpf_reclaim_ops.
 *
 * The entry. shrink_folio_list() enters folio() for a folio that it has just unmapped and
 * is going to write, see reclaim_ext_takes() in mm/vmscan.c. The entry is in the scanning
 * task: kswapd, a direct reclaimer, a task over the limit of its memcg, a writer of
 * memory.reclaim. PF_MEMALLOC is set, the folio is locked, and no spinlock is held.
 *
 * The state of a folio. While code of the extension has the folio, folio->lru.next names
 * a struct reclaim_ext_state. shrink_folio_list() has the folio off every list then, so
 * nothing else uses folio->lru. The kfuncs record there what the code did. When the code
 * returns, reclaim_ext_decide() turns the state into a verdict, and shrink_folio_list()
 * goes on at the label of its own code that does the rest. So the kernel's steps run for
 * a folio of the extension as they run without one.
 *
 * Sleeping. bpf_reclaim_write() sleeps, so a folio() that calls it is sleepable. Folios of
 * the staged batch stay locked until the batch is flushed, and nothing should sleep while
 * they are. The write keeps to that: a folio is written at "ready", and the flush that
 * brought it there unlocked the batch. Nothing stops a sleepable folio() from sleeping in
 * another call while the batch is locked. Faults on those folios wait that long.
 *
 * Page faults. The code holds a locked, unmapped folio in a task that may have an address
 * space. A fault of that task on the folio would wait for the lock that the task holds. So
 * the code runs with page faults disabled: a read of user memory that is not there fails.
 *
 * Scans do not nest. A scan that starts in a task whose own scan is in the extension does
 * not enter the extension. The kernel's path takes its folios.
 *
 * Frames. A folio can host one coroutine frame, see bpf_coro_frame_alloc_folio(). The frame
 * is in a slot of a reserve that the attach allocates, because reclaim cannot allocate. The
 * state of the folio is in the slot from then on. The slot goes back to the reserve where
 * the folio ends.
 *
 * The staged batch. bpf_reclaim_gather() suspends a frame until the flush of the staged
 * batch of the scan, and says how large that batch may grow. A batch that no folio sized
 * that way has the size that the extension gave as @batch of its bpf_reclaim_ops, also in a
 * scan that never enters folio(), as one of file folios. The folio waits on the lists
 * of the batch like every staged folio: there is no second list of folios. The call keeps
 * the slots of the folios that wait in the order of the batch. After the flush, stage (c)
 * locks the folio again and resumes the frame at "ready", see reclaim_ext_resume() in
 * mm/vmscan.c. If the folio cannot be locked or has changed, the kernel forgets the frame
 * and its own path takes the folio.
 *
 * Executors. bpf_reclaim_enqueue() suspends a frame into the queue "exec" of a key, which
 * the keeper of the kernel keeps, see <linux/bpf_coro_queue.h>. The folio is off every list
 * while it is there, and folio->lru.next keeps naming its state. An executor is a task that
 * runs a syscall program which is bound to folio(). In a round, see
 * bpf_reclaim_round_begin(), it takes continuations out and calls them. The continuation
 * writes the folio and ends it. The end kfunc records the end in the state and gives the
 * folio back to its scan: it sets @back of the slot and wakes the scanning task. The scan
 * does the rest at its join, see reclaim_ext_join(): it frees the folio or puts it back,
 * with its own lists and counts, as for a folio that never left. So the executors add the
 * write to a scan, and the scan stays the only task that knows what it reclaimed.
 *
 * The scanning task is the only one that reads or changes the lists of its call and that
 * gives a slot back to the reserve. Once a folio is in the queue, an executor may have it,
 * so the scanning task does not look at its state before @back is set. An executor does
 * not touch the slot after it has set @back.
 *
 * Pieces. bpf_reclaim_write_cut() is the write of a large folio in the scanning task, with
 * the pages cut into pieces for zswap. Each piece is an invocation of the path
 * "reclaim_piece", and the kernel enters piece() with it, inside the kfunc. The code gives
 * the piece to the queue "pieces" of a key, which the keeper keeps beside "exec", or leaves
 * it to the scanning task. An executor takes the continuation of a piece out in its round
 * and calls it, and the end kfunc stores the range, see zswap_store_pages(). The join is in
 * the scanning task, before the kfunc returns, see reclaim_ext_cut_join(). It stores what
 * was left to the task and what no executor took out, waits for the pieces that executors
 * have in their hands, and ends the store and the write. The record of a cut has the pieces
 * and their frames. It comes from a reserve that the attach allocates. All of this is code
 * of its own: a folio that is not cut runs none of it.
 *
 * Requests. The path "reclaim_scan" is a request to reclaim from a memcg. A syscall program
 * makes one with bpf_reclaim_request() and runs it. The kernel makes one where a task is
 * over memory.high and a policy of its memcg answered BPF_MEMCG_HIGH_ASYNC, see
 * reclaim_ext_request(), and enters scan() with it. The code gives the request to a worker
 * through the queue "scan", which the keeper keeps as it keeps "exec". The frame of a
 * request is in the request. reclaim_ext_requests has the requests that went into the
 * queue, so that the next request for a memcg finds the one that waits and becomes part of
 * it.
 *
 * One extension is attached at a time, to the whole system. With none attached the
 * kernel's path only has jump labels more than a kernel without this file.
 */
#include <linux/bpf.h>
#include <linux/bpf_coro.h>
#include <linux/bpf_coro_queue.h>
#include <linux/bpf_reclaim.h>
#include <linux/bpf_verifier.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/cgroup.h>
#include <linux/memcontrol.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/pagemap.h>
#include <linux/percpu.h>
#include <linux/poison.h>
#include <linux/rcupdate.h>
#include <linux/rcupdate_trace.h>
#include <linux/rcuwait.h>
#include <linux/sched.h>
#include <linux/sched/clock.h>
#include <linux/sched/mm.h>
#include <linux/slab.h>
#include <linux/static_call.h>
#include <linux/swap.h>
#include <linux/swap_ops.h>
#include <linux/uaccess.h>
#include <linux/wait_bit.h>
#include <linux/workqueue.h>
#include <linux/zswap.h>

#include "internal.h"
#include "swap.h"
#include "bpf_reclaim_graph.h"

DEFINE_STATIC_KEY_FALSE(reclaim_ext_key);
/* The key of the path "reclaim_scan": what mm/vmscan.c does for the scan of a request. */
DEFINE_BPF_COMPUTE_KEY(reclaim_scan);
/* The kernel calls folio() directly, not through the trampoline of the struct_ops member. */
static DEFINE_STATIC_KEY_FALSE(reclaim_ext_direct_key);
/* folio() of the extension that is attached may sleep. */
static DEFINE_STATIC_KEY_FALSE(reclaim_ext_sleeps_key);
/* Read by every shrink_folio_list() call while an extension is attached. */
unsigned int reclaim_ext_batch __read_mostly;

static unsigned int reclaim_ext_no_folio(const void *ctx, const struct bpf_insn *insn)
{
	return 0;
}

/*
 * folio() of the extension that is attached: the program itself, not the trampoline of the
 * member. A trampoline is for a caller that may be anywhere. It enters a read section of
 * RCU, disables migration, and notes the program for the helpers that ask what runs. The
 * entry does the first two itself, and no helper of this program type asks. The run
 * statistics of the program do not count these calls.
 */
DEFINE_STATIC_CALL(reclaim_ext_folio_call, reclaim_ext_no_folio);
static const struct bpf_prog *reclaim_ext_prog;
static const struct bpf_reclaim_ops __rcu *reclaim_ext_ops;
static DEFINE_MUTEX(reclaim_ext_mutex);
/* The calls that are open. A detach waits for them. */
static atomic_t reclaim_ext_calls_open;

/* How the code ended a folio, or suspended it. */
enum reclaim_ext_end {
	RECLAIM_EXT_END_NONE,
	/*
	 * bpf_reclaim_gather() took a frame that cannot wait in the staged batch. It comes
	 * right after RECLAIM_EXT_END_NONE: reclaim_ext_decide() asks for both at once.
	 */
	RECLAIM_EXT_END_REFUSED,
	RECLAIM_EXT_END_FINISH,
	RECLAIM_EXT_END_KEEP,
	RECLAIM_EXT_END_ACTIVATE,
	/* bpf_reclaim_gather(): the frame waits for the flush of the staged batch. */
	RECLAIM_EXT_END_GATHER,
};

/* A slot has the state of its folio, the header of the frame, the frame, and the link. */
#define RECLAIM_EXT_SLOT	320
static_assert(sizeof(struct reclaim_ext_slot) <= RECLAIM_EXT_SLOT);
/*
 * The slots that are in use at once: the folios that wait for a flush in every scan or in
 * the queue "exec", and what each CPU keeps in its cache. The first number is the capacity
 * that the graph gives a key of the queue "exec", see RECLAIM_EXEC_CAP.
 */
#define RECLAIM_EXT_NR_SLOTS	(RECLAIM_EXEC_CAP + 16 * num_possible_cpus())

/* The slots of the extension that is attached, if its programs take frames. */
static struct bpf_coro_reserve *reclaim_ext_slots;

static void reclaim_ext_exec_dropped(struct bpf_coro_instance *inst, struct bpf_coro_link *link,
				     enum bpf_coro_queue_cause cause);

/* The queue "exec", as the keeper keeps it, and its instance for each key. */
static struct bpf_coro_queue reclaim_ext_exec = {
	.graph = &reclaim_folio_graph,
	.queue = F_Q_EXEC,
	.drop = reclaim_ext_exec_dropped,
};
static struct bpf_coro_instance reclaim_ext_execs[BPF_RECLAIM_KEYS];

/**
 * struct bpf_reclaim_round - the round of an executor, see bpf_reclaim_round_begin()
 * @call: what current->reclaim_ext_call names during the round. It has @round set.
 * @ctx: the swap writes of the round, which go out as one batch
 * @noreclaim: the PF_MEMALLOC that the task had before the round
 */
struct bpf_reclaim_round {
	struct reclaim_ext_call call;
	struct swap_io_ctx ctx;
	unsigned int noreclaim;
};

/* The handle of a continuation that bpf_reclaim_dequeue() took out of the queue "exec". */
struct bpf_reclaim_cont {
};

static void reclaim_ext_scan_dropped(struct bpf_coro_instance *inst, struct bpf_coro_link *link,
				     enum bpf_coro_queue_cause cause);

/* The queue "scan", as the keeper keeps it, and its instance for each key. */
static struct bpf_coro_queue reclaim_ext_scan = {
	.graph = &reclaim_scan_graph,
	.queue = S_Q_SCAN,
	.drop = reclaim_ext_scan_dropped,
};
static struct bpf_coro_instance reclaim_ext_scans[BPF_RECLAIM_KEYS];

/* How scan() left a request of the kernel. On the stack of reclaim_ext_request(). */
struct reclaim_ext_entry {
	bool queued;
	bool folded;
	bool ran;
};

/**
 * struct reclaim_ext_request - a request to scan, as the kernel has it
 * @scan: what programs see. First, so that a request is its bpf_reclaim_scan.
 * @link: the place of the request in the queue "scan"
 * @node: in reclaim_ext_requests, from when the request goes into the queue until it ends
 * @entry: where scan() of this request reports, while the kernel is in scan() with it
 * @key: the key of the queue that the request went into, under reclaim_ext_requests_lock
 * @framed: the request has given out its frame
 * @ran: bpf_reclaim_scan_run() ran for the request
 * @frame: the header of the frame and the frame, see bpf_coro_frame_alloc_scan()
 */
struct reclaim_ext_request {
	struct bpf_reclaim_scan scan;
	struct bpf_coro_link link;
	struct list_head node;
	struct reclaim_ext_entry *entry;
	u8 key;
	bool framed;
	bool ran;
	u64 frame[(BPF_CORO_FRAME_HDR + BPF_RECLAIM_SCAN_FRAME_ROOM) / sizeof(u64)];
};

/* The requests that went into the queue "scan" and have not ended. */
static LIST_HEAD(reclaim_ext_requests);
static DEFINE_RAW_SPINLOCK(reclaim_ext_requests_lock);

/* The handle of a continuation that bpf_reclaim_scan_dequeue() took out of the queue "scan". */
struct bpf_reclaim_scan_cont {
};

static void reclaim_ext_piece_dropped(struct bpf_coro_instance *inst, struct bpf_coro_link *link,
				      enum bpf_coro_queue_cause cause);

/* The queue "pieces", as the keeper keeps it, and its instance for each key. */
static struct bpf_coro_queue reclaim_ext_piece = {
	.graph = &reclaim_piece_graph,
	.queue = P_Q_PIECES,
	.drop = reclaim_ext_piece_dropped,
};
static struct bpf_coro_instance reclaim_ext_pieces[BPF_RECLAIM_KEYS];

/* Who has a piece. */
enum reclaim_ext_piece_state {
	/* The scanning task, which stores it at the join. */
	RECLAIM_EXT_PIECE_HERE,
	/* The executors: it waits in the queue "pieces", or one has it in its hands. */
	RECLAIM_EXT_PIECE_OUT,
	/* Nobody: it is stored, or it gave up because the store of another piece failed. */
	RECLAIM_EXT_PIECE_DONE,
};

/**
 * struct reclaim_ext_piece - a piece of a folio, as the kernel has it
 * @piece: what programs see. First, so that a piece is its bpf_reclaim_piece.
 * @cut: the cut that the piece is of
 * @link: the place of the piece in the queue "pieces"
 * @key: the key of the queue that the piece went into
 * @state: an enum reclaim_ext_piece_state. The scanning task sets RECLAIM_EXT_PIECE_OUT
 *	before the piece goes into a queue. Whoever gives the piece back writes the state
 *	last, and does not touch the piece after that.
 * @framed: the piece has given out its frame
 * @frame: the header of the frame and the frame, see bpf_coro_frame_alloc_piece()
 */
struct reclaim_ext_piece {
	struct bpf_reclaim_piece piece;
	struct reclaim_ext_cut *cut;
	struct bpf_coro_link link;
	u8 key;
	u8 state;
	bool framed;
	u64 frame[(BPF_CORO_FRAME_HDR + BPF_RECLAIM_PIECE_FRAME_ROOM) / sizeof(u64)];
};

/**
 * struct reclaim_ext_cut - a folio that is cut into pieces, inside bpf_reclaim_write_cut()
 * @folio: the folio
 * @wait: the scanning task, while it sleeps at the join or is about to. Whoever gives a
 *	piece back wakes the task that it finds here, see reclaim_ext_piece_back().
 * @store: the store of the folio in zswap, see zswap_store_begin()
 * @next: the next record that is free
 * @nr: the number of pieces
 * @failed: the store of a piece failed. zswap takes every page of a folio or none, so the
 *	pieces that are not stored yet give up.
 * @pieces: the pieces
 *
 * The records are a reserve that the attach allocates, because reclaim cannot allocate. A
 * scanning task has one record at a time.
 */
struct reclaim_ext_cut {
	struct folio *folio;
	struct rcuwait wait;
	struct zswap_store_state store;
	struct reclaim_ext_cut *next;
	u32 nr;
	bool failed;
	struct reclaim_ext_piece pieces[BPF_RECLAIM_PIECES_MAX];
};

/*
 * The records of an extension that does not say how many it wants, see bpf_reclaim_ops.cuts.
 * A task has its record while it stores pieces at the join or waits there for an executor
 * that stores one, so about one for each CPU is in use at once.
 */
#define RECLAIM_EXT_NR_CUTS	(16 + num_possible_cpus())

/* The records of the extension that is attached, if it has piece(), and the free ones. */
static struct reclaim_ext_cut *reclaim_ext_cuts;
static struct reclaim_ext_cut *reclaim_ext_cuts_free;
static DEFINE_SPINLOCK(reclaim_ext_cuts_lock);

/* The handle of a continuation that bpf_reclaim_piece_dequeue() took out of "pieces". */
struct bpf_reclaim_piece_cont {
};

/*
 * The counters of the cuts and the pieces, see enum bpf_reclaim_piece_stat: only what no
 * program sees. A program counts what its own call does. They are apart from the counters of
 * the folios, which a request carries as well.
 */
struct reclaim_ext_piece_stats {
	u64 v[BPF_RECLAIM_PIECE_STAT_NR];
};
static DEFINE_PER_CPU(struct reclaim_ext_piece_stats, reclaim_ext_piece_stats);

static void reclaim_ext_piece_count(enum bpf_reclaim_piece_stat item, u64 n)
{
	this_cpu_add(reclaim_ext_piece_stats.v[item], n);
}

struct reclaim_ext_stats {
	u64 v[BPF_RECLAIM_STAT_NR];
};
static DEFINE_PER_CPU(struct reclaim_ext_stats, reclaim_ext_stats);

/*
 * Count for the extension, and for the request that the scan of this task runs for. Only
 * the scanning task counts for a request, so the counters of a request need no lock.
 */
static void reclaim_ext_count(enum bpf_reclaim_stat item, u64 n)
{
	struct reclaim_ext_call *call = current->reclaim_ext_call;

	this_cpu_add(reclaim_ext_stats.v[item], n);
	if (call && call->scan)
		call->scan->stat[item] += n;
}

/**
 * reclaim_ext_scan_isolated - the scan of a request has taken a list off an LRU
 * @scan: the request
 * @contended: another CPU waits for the lock of the LRU, which the scan still holds
 *
 * This is the sign of what a long list costs the others: a reclaimer of the same memcg, and
 * every task that puts a folio on the LRU or takes one off, waits while a scan takes its
 * list. An extension reads the two counts of a request after its scan, and makes its lists
 * shorter where the share of contended lists grows. The caller holds the lock of the LRU,
 * with interrupts off.
 */
void reclaim_ext_scan_isolated(struct bpf_reclaim_scan *scan, bool contended)
{
	scan->stat[BPF_RECLAIM_STAT_LISTS]++;
	this_cpu_inc(reclaim_ext_stats.v[BPF_RECLAIM_STAT_LISTS]);
	if (contended) {
		scan->stat[BPF_RECLAIM_STAT_LISTS_CONTENDED]++;
		this_cpu_inc(reclaim_ext_stats.v[BPF_RECLAIM_STAT_LISTS_CONTENDED]);
	}
}

/* Count for the request of @call what another task did for a folio of the call. */
static void reclaim_ext_count_for(struct reclaim_ext_call *call, enum bpf_reclaim_stat item)
{
	if (call->scan)
		call->scan->stat[item]++;
}

/*
 * folio->lru.next is the first word of the union in struct page. Bit 0 of that word says
 * PageTail() to everyone who looks at a page without holding it: a fault that finds the
 * folio in the swap cache, the walkers of PFNs, /proc/kpageflags. The state is aligned, so
 * the bit is clear, as it is in a list pointer.
 */
static void reclaim_ext_set_state(struct folio *folio, struct reclaim_ext_state *st)
{
	folio->lru.next = (struct list_head *)st;
}

static struct reclaim_ext_state *reclaim_ext_state(const struct folio *folio)
{
	return (struct reclaim_ext_state *)folio->lru.next;
}

/* Is the state in a slot? Then the folio has a frame. */
static bool reclaim_ext_framed(const struct reclaim_ext_state *st)
{
	return st != &st->call->here;
}

static void *reclaim_ext_slot_frame(struct reclaim_ext_slot *slot)
{
	return (void *)slot->frame + BPF_CORO_FRAME_HDR;
}

/* The slot of a frame, or NULL for a frame that no folio hosts. */
static struct reclaim_ext_slot *reclaim_ext_frame_slot(void *frame)
{
	struct reclaim_ext_slot *slot = bpf_coro_frame_host(frame, struct reclaim_ext_slot, frame);
	struct bpf_coro_reserve *slots = reclaim_ext_slots;

	return slots && bpf_coro_reserve_owns(slots, slot) ? slot : NULL;
}

/* The folio of @st has ended. Its slot goes back, if it has one. */
static void reclaim_ext_state_put(struct reclaim_ext_state *st)
{
	if (reclaim_ext_framed(st))
		bpf_coro_reserve_put(reclaim_ext_slots,
				     container_of(st, struct reclaim_ext_slot, st));
}

/**
 * reclaim_ext_flushed - count a flush of a staged batch
 * @why: what asked for the flush
 * @waited: the folios that waited locked in the batch
 *
 * shrink_folio_list() calls it before the flush, while an extension is attached. A flush
 * that finds nothing pending costs nothing and is not counted.
 */
void reclaim_ext_flushed(enum reclaim_ext_flush why, unsigned int waited)
{
	static const u8 items[] = {
		[RECLAIM_EXT_FLUSH_FULL] = BPF_RECLAIM_STAT_FLUSHES_FULL,
		[RECLAIM_EXT_FLUSH_END] = BPF_RECLAIM_STAT_FLUSHES_END,
		[RECLAIM_EXT_FLUSH_EARLY] = BPF_RECLAIM_STAT_FLUSHES_EARLY,
		[RECLAIM_EXT_FLUSH_KFUNC] = BPF_RECLAIM_STAT_FLUSHED,
		[RECLAIM_EXT_FLUSH_KEEP] = BPF_RECLAIM_STAT_FLUSHES_KEEP,
	};

	if (!try_to_unmap_flush_pending())
		return;
	reclaim_ext_count(items[why], 1);
	reclaim_ext_count(BPF_RECLAIM_STAT_GATHERED, waited);
}

static void reclaim_ext_call_open(struct reclaim_ext_call *call)
{
	call->open = true;
	atomic_inc(&reclaim_ext_calls_open);
	current->reclaim_ext_call = call;
}

/**
 * reclaim_ext_call_end - shrink_folio_list() returns, with an extension attached
 * @call: the call. It is open if it entered the extension.
 * @scan: the request that the scan runs for, or NULL
 * @nr_scanned: the pages that the call scanned
 */
void reclaim_ext_call_end(struct reclaim_ext_call *call, struct bpf_reclaim_scan *scan,
			  unsigned long nr_scanned)
{
	this_cpu_add(reclaim_ext_stats.v[BPF_RECLAIM_STAT_SCANNED], nr_scanned);
	if (scan)
		scan->stat[BPF_RECLAIM_STAT_SCANNED] += nr_scanned;
	if (!call->open)
		return;
	/* Stage (c) has taken every folio of the batch, so no frame waits any more. */
	while (WARN_ON_ONCE(call->gathered))
		reclaim_ext_lost(call, RECLAIM_EXT_LOST_KEPT);
	/* The join has every folio back that went to executors. */
	WARN_ON_ONCE(call->queued);
	current->reclaim_ext_call = NULL;
	call->open = false;
	if (atomic_dec_and_test(&reclaim_ext_calls_open))
		wake_up_var(&reclaim_ext_calls_open);
}

/*
 * The kernel takes a folio back whose frame is suspended. Run the destroy function of the
 * frame. It is code of the extension: it releases what the frame holds and ends the folio.
 * The end changes nothing, whichever it is: it is a store into the state of the folio, which
 * nothing reads any more, because the drop of both queues is that the kernel's path
 * completes the folio.
 *
 * The destroy function was verified for the node that the folio was suspended at, in the
 * context of its queue, as code that does not sleep. The caller is the scanning task,
 * outside any program, in the call that has the folio: that is the context of "gather", and
 * a task as "exec" asks. The folio may be unlocked or mapped again here. Nothing that the
 * destroy function can call depends on either: it cannot write or suspend, and the flush of
 * a folio at "unmapped" serves the staged batch of the call.
 *
 * The call is open, so the extension is attached and its program stays. bpf_coro_keep()
 * finds a reference, and bpf_coro_destroy() gives it up.
 *
 * Only the kernel's way back gets here, so nothing of this is on the way of a folio that
 * its code ends.
 */
static noinline void reclaim_ext_destroy(struct reclaim_ext_state *st, void *frame)
{
	struct folio *folio = st->folio;

	st->out = false;
	/* The kfuncs that the destroy function calls find the state through the folio. */
	reclaim_ext_set_state(folio, st);
	bpf_coro_keep(frame);
	bpf_coro_destroy(frame);
	/*
	 * The destroy function of a frame that no folio hosts may have asked for one that
	 * a folio does. That frame ends here, with its folio.
	 */
	if (unlikely(reclaim_ext_state(folio) != st))
		reclaim_ext_state_put(reclaim_ext_state(folio));
	folio->lru.next = LIST_POISON1;
	folio->lru.prev = LIST_POISON2;
	reclaim_ext_count(BPF_RECLAIM_STAT_DESTROYED, 1);
}

/*
 * The code has ended a folio in the scanning task. Say what shrink_folio_list() does with
 * it. The verifier makes sure that the code ended the folio, and a landing pad ends it for
 * code that the kernel unwinds.
 */
static enum reclaim_ext_verdict reclaim_ext_decide(struct reclaim_ext_state *st, bool resumed)
{
	bool activate = st->end == RECLAIM_EXT_END_ACTIVATE;
	bool finish = st->end == RECLAIM_EXT_END_FINISH;
	struct reclaim_ext_call *call = st->call;
	struct reclaim_ext_slot *slot;

	if (unlikely(st->end <= RECLAIM_EXT_END_REFUSED)) {
		/*
		 * bpf_reclaim_gather() took a frame that cannot wait, see reclaim_ext_refuse().
		 * This is the drop of "gather": the folio joins the batch without a frame.
		 */
		if (!WARN_ON_ONCE(st->end == RECLAIM_EXT_END_NONE)) {
			void *frame = st->refused;

			/* The state named the frame. The call is that of this task. */
			st->call = call = current->reclaim_ext_call;
			reclaim_ext_destroy(st, frame);
		}
		finish = true;
	}
	if (st->end == RECLAIM_EXT_END_GATHER) {
		/*
		 * The folio joins the staged batch, and its slot the queue of the call. It
		 * waits locked whether it has a flush to wait for or not, so nothing asks.
		 */
		slot = container_of(st, struct reclaim_ext_slot, st);
		slot->next = NULL;
		*call->gathered_tail = slot;
		call->gathered_tail = &slot->next;
		reclaim_ext_staged_add(call, st->folio, st->k);
		return RECLAIM_EXT_QUEUED;
	}
	if (st->node != F_WRITTEN) {
		if (finish) {
			/* In stage (c) the kernel's own path is the write. */
			if (resumed)
				return RECLAIM_EXT_WRITE;
			reclaim_ext_count(BPF_RECLAIM_STAT_STAGED, 1);
			return RECLAIM_EXT_STAGE;
		}
		/* No CPU may write to a folio that is unlocked, so its flush comes first. */
		if (st->node == F_UNMAPPED)
			reclaim_ext_staged_flush(st->call, RECLAIM_EXT_FLUSH_KEEP);
		reclaim_ext_count(BPF_RECLAIM_STAT_KEPT, 1);
		return activate ? RECLAIM_EXT_ACTIVATE_LOCKED : RECLAIM_EXT_KEEP_LOCKED;
	}
	if (finish)
		reclaim_ext_count(st->write == FOLIO_WRITE_CLEAN ? BPF_RECLAIM_STAT_FREED :
				  BPF_RECLAIM_STAT_PUT_BACK, 1);
	else
		reclaim_ext_count(BPF_RECLAIM_STAT_KEPT, 1);
	switch (st->write) {
	case FOLIO_WRITE_CLEAN:
		if (finish)
			return RECLAIM_EXT_FREE;
		break;
	case FOLIO_WRITE_PENDING:
		/* The write left it unlocked. It is activated only if it can be locked at once. */
		if (activate && folio_trylock(st->folio))
			return RECLAIM_EXT_ACTIVATE_LOCKED;
		return RECLAIM_EXT_KEEP;
	case FOLIO_WRITE_ACTIVATE:
		/* The kernel activates a folio that nothing took. */
		if (finish)
			return RECLAIM_EXT_ACTIVATE_LOCKED;
		break;
	default:
		break;
	}
	return activate ? RECLAIM_EXT_ACTIVATE_LOCKED : RECLAIM_EXT_KEEP_LOCKED;
}

/**
 * reclaim_ext_folio - enter the extension with a folio that the scan has unmapped
 * @call: the shrink_folio_list() call, with its fields but @open and @here set
 * @folio: the folio, see reclaim_ext_takes() in mm/vmscan.c
 * @unmapped: this scan unmapped the folio
 *
 * Returns what shrink_folio_list() does with the folio. That is the kernel's own path if no
 * extension is attached.
 */
enum reclaim_ext_verdict reclaim_ext_folio(struct reclaim_ext_call *call, struct folio *folio,
					   bool unmapped)
{
	/* The context of a struct_ops program is the array of the arguments of its member. */
	u64 args[2] = { (unsigned long)folio, call->why };
	enum reclaim_ext_verdict v = RECLAIM_EXT_STAGE;
	const struct bpf_reclaim_ops *ops;
	struct reclaim_ext_state *st;
	bool sleeps;

	if (current->reclaim_ext_call && current->reclaim_ext_call != call)
		return v;
	sleeps = static_branch_unlikely(&reclaim_ext_sleeps_key);
	if (sleeps) {
		rcu_read_lock_trace();
		migrate_disable();
	} else {
		rcu_read_lock_dont_migrate();
	}
	ops = rcu_dereference_check(reclaim_ext_ops, rcu_read_lock_trace_held());
	/*
	 * The key may be that of an extension that has gone since. The read section that this
	 * task is in must be the one that the program runs in.
	 */
	if (likely(ops) && likely(reclaim_ext_prog->sleepable == sleeps)) {
		/* In the read section, so that a detach finds every call that is open. */
		if (!call->open)
			reclaim_ext_call_open(call);
		st = &call->here;
		*st = (struct reclaim_ext_state){
			.folio = folio, .call = call, .node = F_UNMAPPED, .unmapped = unmapped,
		};
		reclaim_ext_set_state(folio, st);
		pagefault_disable();
		if (static_branch_likely(&reclaim_ext_direct_key))
			static_call(reclaim_ext_folio_call)(args, reclaim_ext_prog->insnsi);
		else
			ops->folio(folio, call->why);
		pagefault_enable();
		reclaim_ext_count(BPF_RECLAIM_STAT_ENTRIES, 1);
		if (unlikely(call->enqueued)) {
			/* An executor may have the folio. Its state is not this task's to read. */
			call->enqueued = false;
			v = RECLAIM_EXT_QUEUED;
		} else {
			st = reclaim_ext_state(folio);
			/* The poison of list_del(), as shrink_folio_list() left it. */
			folio->lru.next = LIST_POISON1;
			folio->lru.prev = LIST_POISON2;
			v = reclaim_ext_decide(st, false);
			/* A frame that does not wait for the flush has ended with its folio. */
			if (st->end != RECLAIM_EXT_END_GATHER)
				reclaim_ext_state_put(st);
		}
	}
	if (sleeps) {
		migrate_enable();
		rcu_read_unlock_trace();
	} else {
		rcu_read_unlock_migrate();
	}
	return v;
}

/* Take the first folio that waits with a frame off the queue of @call. */
static struct reclaim_ext_slot *reclaim_ext_gather_pop(struct reclaim_ext_call *call)
{
	struct reclaim_ext_slot *slot = call->gathered;

	call->gathered = slot->next;
	if (!call->gathered)
		call->gathered_tail = &call->gathered;
	return slot;
}

/**
 * reclaim_ext_lost - take back the first folio that waits with a frame
 * @call: the shrink_folio_list() call
 * @why: what stage (c) found after the flush. The folio is unlocked if it is
 *	RECLAIM_EXT_LOST_LOCK.
 *
 * The destroy function of the frame runs, and the kernel's path takes the folio. This is the
 * drop of the queue "gather".
 */
void reclaim_ext_lost(struct reclaim_ext_call *call, enum reclaim_ext_lost why)
{
	static const u8 items[] = {
		[RECLAIM_EXT_LOST_LOCK] = BPF_RECLAIM_STAT_RELOCK_FAILED,
		[RECLAIM_EXT_LOST_MAPPED] = BPF_RECLAIM_STAT_RELOCK_MAPPED,
		[RECLAIM_EXT_LOST_KEPT] = BPF_RECLAIM_STAT_RELOCK_KEPT,
	};

	struct reclaim_ext_slot *slot = reclaim_ext_gather_pop(call);

	reclaim_ext_count(items[why], 1);
	reclaim_ext_destroy(&slot->st, reclaim_ext_slot_frame(slot));
	bpf_coro_reserve_put(reclaim_ext_slots, slot);
}

/**
 * reclaim_ext_ready - resume the frame of the first folio that waits with one, at "ready"
 * @call: the shrink_folio_list() call, in stage (c)
 * @folio: the folio, locked again and unchanged, see reclaim_ext_resume() in mm/vmscan.c
 *
 * The continuation may sleep. The call is open, so the extension cannot go away.
 *
 * Returns what shrink_folio_list() does with the folio.
 */
enum reclaim_ext_verdict reclaim_ext_ready(struct reclaim_ext_call *call, struct folio *folio)
{
	struct reclaim_ext_slot *slot = reclaim_ext_gather_pop(call);
	struct reclaim_ext_state *st = &slot->st;
	enum reclaim_ext_verdict v;

	st->node = F_READY;
	st->end = RECLAIM_EXT_END_NONE;
	reclaim_ext_set_state(folio, st);
	pagefault_disable();
	bpf_coro_run_sleepable(reclaim_ext_slot_frame(slot));
	pagefault_enable();
	reclaim_ext_count(BPF_RECLAIM_STAT_RESUMED, 1);
	if (unlikely(call->enqueued)) {
		call->enqueued = false;
		return RECLAIM_EXT_QUEUED;
	}
	folio->lru.next = LIST_POISON1;
	folio->lru.prev = LIST_POISON2;
	v = reclaim_ext_decide(st, true);
	reclaim_ext_state_put(st);
	return v;
}

/*
 * Give a folio that was with the executors back to its scan. The caller has the folio: an
 * executor that ends or drops it, or the keeper.
 *
 * The scanning task is woken only if it sleeps. It names itself in the slot before it looks
 * at @back for the last time, see reclaim_ext_join(). So it sees @back, or it is seen here.
 * A task that works on its list, takes folios back or spins is not there, and this is a
 * store and a load in the slot. The wake-up is in a read section of RCU, which keeps the
 * task for it: the task may leave the join, return and exit once it sees @back.
 *
 * The scanning task may also give the slot to another folio as soon as it sees @back, so
 * nothing here touches the state or the call after that, and the waiter that this finds may
 * be the task of that folio, which looks at its folios again. The slots themselves stay
 * until the detach, and the close of the queue waits for the callers of this function, see
 * bpf_coro_queue_synchronize().
 */
static void reclaim_ext_give_back(struct reclaim_ext_slot *slot)
{
	smp_store_mb(slot->back, true);
	if (rcuwait_active(&slot->wait))
		rcuwait_wake_up(&slot->wait);
}

/*
 * The keeper gives a folio back that waited in the queue "exec": its 20 ms are over, or the
 * BPF kthread that served the key has ended, see BPF_CORO_QUEUE_SERVER. The key is stalled
 * either way until an executor asks again, and the folio counts as expired either way: the
 * extension has one count for the folios that nobody came for. No code of the extension has
 * run for the folio since it went in, so the scan finds it as it gave it. The scan runs the
 * destroy function of the frame at its join, and its own path takes the folio. This is in
 * the work of the instance, in a kernel thread.
 */
static void reclaim_ext_exec_dropped(struct bpf_coro_instance *inst, struct bpf_coro_link *link,
				     enum bpf_coro_queue_cause cause)
{
	if (cause == BPF_CORO_QUEUE_LEASE || cause == BPF_CORO_QUEUE_SERVER)
		this_cpu_inc(reclaim_ext_stats.v[BPF_RECLAIM_STAT_EXPIRED]);
	reclaim_ext_give_back(container_of(link, struct reclaim_ext_slot, link));
}

/*
 * An executor ends a folio with @end. The keeper learns that the continuation is over, and
 * the scan of the folio gets it back with the end in its state.
 */
static noinline void reclaim_ext_end_out(struct reclaim_ext_state *st, u8 end)
{
	struct reclaim_ext_slot *slot = container_of(st, struct reclaim_ext_slot, st);

	/* Only a taken link gets here: the keeper runs no code for a frame in a slot. */
	if (WARN_ON_ONCE(!bpf_coro_queue_done(&slot->link)))
		return;
	st->end = end;
	/* The executor has no folio any more, see bpf_reclaim_dequeue(). */
	pagefault_enable();
	reclaim_ext_give_back(slot);
}

/* The code ends a folio with @end. The scanning task reads the end when the code returns. */
static void reclaim_ext_end(struct reclaim_ext_state *st, u8 end)
{
	if (unlikely(st->out))
		reclaim_ext_end_out(st, end);
	else
		st->end = end;
}

/*
 * How long a scan waits at its join for an executor that has a folio in its hands, before
 * it sleeps. The executor is writing the folio on another CPU, and a page is compressed in
 * less time than a task takes to sleep and wake. A start value that is not measured.
 */
#define RECLAIM_EXT_JOIN_SPIN_NS	(50 * NSEC_PER_USEC)

/*
 * Find a folio of @call that is back from the executors. With @take, take back the first
 * one that no executor has taken out. Returns where the slot hangs in the list of the call.
 */
static struct reclaim_ext_slot **reclaim_ext_join_find(struct reclaim_ext_call *call, bool take)
{
	struct reclaim_ext_slot *slot, **pp;

	for (pp = &call->queued; (slot = *pp); pp = &slot->next) {
		if (smp_load_acquire(&slot->back))
			return pp;
		if (take && bpf_coro_queue_take_back(&slot->link)) {
			reclaim_ext_count(BPF_RECLAIM_STAT_TAKEN_BACK, 1);
			return pp;
		}
	}
	return NULL;
}

/**
 * reclaim_ext_join - get one folio back that the call gave to executors
 * @call: the shrink_folio_list() call, which has no other folio to work on
 * @verdict: what shrink_folio_list() does with the folio
 *
 * This is the join of the scan with the folios that it lent its list to. A folio that an
 * executor has ended comes with the end that the code gave it. A folio that no executor has
 * taken out is taken back here, one for each call, so that the executors go on with the
 * others while this task writes: the checks of stage (c) decide about it, as about a folio
 * that an executor dropped or that the keeper gave back. No code has ended such a folio, so
 * the destroy function of its frame runs here first, see reclaim_ext_destroy(). If neither
 * is there, executors have every folio that is left in their hands. The task waits for one
 * of them, for RECLAIM_EXT_JOIN_SPIN_NS without a sleep and then asleep. Only a task that
 * sleeps is woken, see reclaim_ext_give_back().
 *
 * Returns the folio, locked or as its end left it.
 */
struct folio *reclaim_ext_join(struct reclaim_ext_call *call, enum reclaim_ext_verdict *verdict)
{
	struct reclaim_ext_slot *slot, **pp;
	struct reclaim_ext_state *st;
	struct folio *folio;
	u64 until;

	pp = reclaim_ext_join_find(call, true);
	/* A folio does not go back into the queue, so from here on only @back changes. */
	until = pp ? 0 : local_clock() + RECLAIM_EXT_JOIN_SPIN_NS;
	while (!pp) {
		if (local_clock() < until && !need_resched()) {
			cpu_relax();
			pp = reclaim_ext_join_find(call, false);
			continue;
		}
		/*
		 * The task names itself in the folios that it waits for before it looks at
		 * @back, so that the wake-up of a folio that comes is not lost. Its name is
		 * gone before a slot leaves the call.
		 */
		for (slot = call->queued; slot; slot = slot->next)
			prepare_to_rcuwait(&slot->wait);
		set_current_state(TASK_UNINTERRUPTIBLE);
		pp = reclaim_ext_join_find(call, false);
		if (!pp)
			schedule();
		__set_current_state(TASK_RUNNING);
		for (slot = call->queued; slot; slot = slot->next)
			rcu_assign_pointer(slot->wait.task, NULL);
	}
	slot = *pp;
	*pp = slot->next;
	if (!slot->next)
		call->queued_tail = pp;
	st = &slot->st;
	folio = st->folio;
	folio->lru.next = LIST_POISON1;
	folio->lru.prev = LIST_POISON2;
	if (st->end == RECLAIM_EXT_END_NONE) {
		/* The kernel took the folio back, by any of the ways of the queue "exec". */
		reclaim_ext_destroy(st, reclaim_ext_slot_frame(slot));
		*verdict = RECLAIM_EXT_RECHECK;
	} else {
		/* The executor counted its write for the extension. The request is this task's. */
		if (st->node == F_WRITTEN)
			reclaim_ext_count_for(call, BPF_RECLAIM_STAT_WRITTEN);
		*verdict = reclaim_ext_decide(st, true);
	}
	bpf_coro_reserve_put(reclaim_ext_slots, slot);
	return folio;
}

static struct reclaim_ext_cut *reclaim_ext_cut_take(void)
{
	struct reclaim_ext_cut *cut;

	spin_lock(&reclaim_ext_cuts_lock);
	cut = reclaim_ext_cuts_free;
	if (cut)
		reclaim_ext_cuts_free = cut->next;
	spin_unlock(&reclaim_ext_cuts_lock);
	return cut;
}

static void reclaim_ext_cut_put(struct reclaim_ext_cut *cut)
{
	spin_lock(&reclaim_ext_cuts_lock);
	cut->next = reclaim_ext_cuts_free;
	reclaim_ext_cuts_free = cut;
	spin_unlock(&reclaim_ext_cuts_lock);
}

/*
 * Store the range of a piece in zswap. The caller has the piece: the scanning task, or an
 * executor in its round. zswap takes every page of a folio or none, so a piece gives up once
 * the store of another has failed.
 */
static void reclaim_ext_piece_store(struct reclaim_ext_piece *p)
{
	struct reclaim_ext_cut *cut = p->cut;

	if (READ_ONCE(cut->failed))
		return;
	if (zswap_store_pages(cut->folio, p->piece.first, p->piece.nr, &cut->store))
		return;
	WRITE_ONCE(cut->failed, true);
	reclaim_ext_piece_count(BPF_RECLAIM_PIECE_STAT_FAILED, 1);
}

/*
 * Give a piece that was with the executors back to the scanning task of its folio, with
 * @state: stored, or for that task to store. The caller has the piece: an executor that
 * ends or drops it, or the keeper.
 *
 * The scanning task is woken only if it sleeps. It names itself in the record before it
 * looks at the pieces for the last time, see reclaim_ext_cut_join(). So it sees this state,
 * or it is seen here. A task that still stores its share, takes pieces back or spins is
 * not there, and this is a store and a load. The wake-up is in a read section of RCU, which
 * keeps the task for it: the task may leave the join, return and exit once it sees the
 * state.
 *
 * The scanning task may also give the record to another folio as soon as it sees the
 * state, so nothing here touches the piece after that, and the waiter that this finds may
 * be the task of that folio, which looks at its pieces again. The records themselves stay
 * until the detach, which waits for the callers of this function before it frees them, see
 * reclaim_ext_detach().
 */
static void reclaim_ext_piece_back(struct reclaim_ext_piece *p, u8 state)
{
	struct reclaim_ext_cut *cut = p->cut;

	smp_store_mb(p->state, state);
	if (rcuwait_active(&cut->wait))
		rcuwait_wake_up(&cut->wait);
}

/*
 * The keeper gives a piece back that waited in the queue "pieces": the BPF kthread that
 * served the key has ended, see BPF_CORO_QUEUE_SERVER. The key is stalled until an executor
 * asks again, and piece() gets a decline from it meanwhile. The queue has no lease of its
 * own, see mm/bpf_reclaim_graph.h, and a detach finds it empty, because every cut is joined
 * before its call ends. The scanning task stores the piece. No code of the program runs for
 * it, so no program sees this, and the kernel counts it. This is in the work of the instance,
 * in a kernel thread.
 */
static void reclaim_ext_piece_dropped(struct bpf_coro_instance *inst, struct bpf_coro_link *link,
				      enum bpf_coro_queue_cause cause)
{
	reclaim_ext_piece_count(BPF_RECLAIM_PIECE_STAT_EXPIRED, 1);
	reclaim_ext_piece_back(container_of(link, struct reclaim_ext_piece, link),
			       RECLAIM_EXT_PIECE_HERE);
}

/*
 * Store one piece of @cut in the scanning task: a piece that was left to the task or that
 * came back to it, or else one that still waits in a queue. The task takes such a piece
 * back, the last one cut first, because the executors take from the other end.
 *
 * Returns false if there is none: executors have every piece that is not done.
 */
static bool reclaim_ext_cut_store_one(struct reclaim_ext_cut *cut)
{
	struct reclaim_ext_piece *p;
	u32 i;

	for (i = 0; i < cut->nr; i++) {
		p = &cut->pieces[i];
		if (smp_load_acquire(&p->state) == RECLAIM_EXT_PIECE_HERE)
			goto store;
	}
	for (i = cut->nr; i-- > 0;) {
		p = &cut->pieces[i];
		if (smp_load_acquire(&p->state) == RECLAIM_EXT_PIECE_OUT &&
		    bpf_coro_queue_take_back(&p->link)) {
			reclaim_ext_piece_count(BPF_RECLAIM_PIECE_STAT_TAKEN_BACK, 1);
			goto store;
		}
	}
	return false;
store:
	reclaim_ext_piece_store(p);
	/* Only this task has the piece, and only this task reads the state from here on. */
	p->state = RECLAIM_EXT_PIECE_DONE;
	return true;
}

/* Count the pieces of @cut that are not done, and in *@out those that the executors have. */
static u32 reclaim_ext_cut_left(struct reclaim_ext_cut *cut, u32 *out)
{
	u32 i, left = 0;
	u8 state;

	*out = 0;
	for (i = 0; i < cut->nr; i++) {
		state = smp_load_acquire(&cut->pieces[i].state);
		left += state != RECLAIM_EXT_PIECE_DONE;
		*out += state == RECLAIM_EXT_PIECE_OUT;
	}
	return left;
}

/**
 * reclaim_ext_cut_join - the join of a folio with its pieces
 * @cut: the cut, in the scanning task, after piece() has had every piece
 * @ctx: the swap writes of the scan
 *
 * The folio lent its lock to the pieces, and the write goes on when every piece has ended.
 * The scanning task does not wait for a piece that it can store itself. It stores the
 * pieces that were left to it or came back to it. Then it takes back, one at a time, each
 * piece that no executor has taken out of its queue, and stores it, so that the executors
 * go on with the others meanwhile. If neither is there, executors have every piece that is
 * left in their hands. The task waits for one of them, for RECLAIM_EXT_JOIN_SPIN_NS without
 * a sleep and then asleep. So no piece is pending when its lease would run out.
 *
 * Then the store ends as zswap_store() ends it, and the write as pageout() ends it. A folio
 * with a piece that failed has no page in zswap, and goes to the swap device whole or is
 * activated, as when zswap_store() fails.
 *
 * It sleeps. Returns what the write left, as reclaim_folio_write() does.
 */
static enum folio_write reclaim_ext_cut_join(struct reclaim_ext_cut *cut, struct swap_io_ctx *ctx)
{
	u32 left, out, now;
	u64 until = 0;
	bool stored;

	for (;;) {
		if (reclaim_ext_cut_store_one(cut)) {
			until = 0;
			continue;
		}
		left = reclaim_ext_cut_left(cut, &out);
		if (!left)
			break;
		/* A piece came back to this task. */
		if (left != out)
			continue;
		if (!until)
			until = local_clock() + RECLAIM_EXT_JOIN_SPIN_NS;
		if (local_clock() < until && !need_resched()) {
			cpu_relax();
			continue;
		}
		/* Before the look at the pieces, so that the wake-up of one that comes is not lost. */
		prepare_to_rcuwait(&cut->wait);
		set_current_state(TASK_UNINTERRUPTIBLE);
		if (reclaim_ext_cut_left(cut, &now) == out && now == out)
			schedule();
		finish_rcuwait(&cut->wait);
	}
	stored = zswap_store_end(cut->folio, &cut->store, !cut->failed);
	return reclaim_folio_write_end(ctx, cut->folio, stored);
}

/* A request to reclaim @nr_pages from @memcg, which the request holds. */
static struct reclaim_ext_request *reclaim_ext_request_new(struct mem_cgroup *memcg,
							    unsigned long nr_pages)
{
	struct reclaim_ext_request *req = kzalloc(sizeof(*req), GFP_KERNEL);

	if (!req)
		return NULL;
	INIT_LIST_HEAD(&req->node);
	css_get(&memcg->css);
	req->scan.memcg = memcg;
	req->scan.nr_to_reclaim = nr_pages;
	req->scan.swappiness = -1;
	return req;
}

/* The request has ended. Nothing finds it any more, and no program has it. */
static void reclaim_ext_request_free(struct reclaim_ext_request *req)
{
	unsigned long flags;

	raw_spin_lock_irqsave(&reclaim_ext_requests_lock, flags);
	list_del_init(&req->node);
	raw_spin_unlock_irqrestore(&reclaim_ext_requests_lock, flags);
	css_put(&req->scan.memcg->css);
	kfree(req);
}

/*
 * The keeper gives a request back: it waited in the queue "scan" for 100 ms, when the BPF
 * kthread that served its key ended or when the extension went away, or a worker dropped
 * its handle. It is handed back, and the destroy function of its frame ends it.
 *
 * The pages of the request are still to reclaim, and for a request of the kernel the task
 * that was over memory.high has gone on. So the kernel's own asynchronous path takes over:
 * the work of the memcg that reclaims for memory.high where a charge cannot. It does
 * nothing for a memcg that is not over memory.high, which a request of a program may be
 * for. After a lease, and after the end of the thread that served it, the key is stalled,
 * so the next requests of the kernel are declined and their tasks reclaim in line, until a
 * worker asks again. The request counts as expired in both cases.
 *
 * The destroy function of the frame runs here, for every cause. So a request that a
 * program suspended runs exactly one of its continuation and its destroy function, as a
 * folio does. This is the work of the keeper, in a kernel thread and outside any program.
 * The request is at "requested", where bpf_reclaim_scan_enqueue() suspended it: the edge
 * has the same node at both ends. The destroy function was verified there, in a task, as
 * code that does not sleep. It ends the request with bpf_reclaim_scan_done(), which frees
 * it: the link is idle here, and a request that ends at "requested" is handed back, so the
 * end is the drop of the queue. Nothing uses the request after the destroy function.
 *
 * The program of the frame is there. bpf_reclaim_scan_drop() kept it for a handle that a
 * worker dropped. The keeper holds it for a request that waited until this has returned,
 * see bpf_coro_queue_enqueue_hosted(). So bpf_coro_keep() finds a reference for such a
 * request, and bpf_coro_destroy() gives up what either of the two took.
 */
static void reclaim_ext_scan_dropped(struct bpf_coro_instance *inst, struct bpf_coro_link *link,
				     enum bpf_coro_queue_cause cause)
{
	struct reclaim_ext_request *req = container_of(link, struct reclaim_ext_request, link);
	void *frame = (void *)req->frame + BPF_CORO_FRAME_HDR;

	this_cpu_inc(reclaim_ext_stats.v[BPF_RECLAIM_STAT_REQUESTS_HANDED_BACK]);
	if (cause == BPF_CORO_QUEUE_LEASE || cause == BPF_CORO_QUEUE_SERVER)
		this_cpu_inc(reclaim_ext_stats.v[BPF_RECLAIM_STAT_REQUESTS_EXPIRED]);
#ifdef CONFIG_MEMCG
	schedule_work(&req->scan.memcg->high_work);
#endif
	this_cpu_inc(reclaim_ext_stats.v[BPF_RECLAIM_STAT_REQUESTS_DESTROYED]);
	if (cause != BPF_CORO_QUEUE_DROP)
		bpf_coro_keep(frame);
	bpf_coro_destroy(frame);
}

/* The request of @link waits in the queue. It takes the pages of the next one. */
static void reclaim_ext_request_fold(struct bpf_coro_link *link, void *arg)
{
	container_of(link, struct reclaim_ext_request, link)->scan.nr_to_reclaim +=
		*(unsigned long *)arg;
}

/*
 * Does a request wait for @memcg, in the queue of @key or of any key if @key is negative?
 * Then it takes @nr_pages more. The caller holds reclaim_ext_requests_lock: a request is
 * not freed before it is off the list.
 */
static bool reclaim_ext_request_folds(struct mem_cgroup *memcg, int key, unsigned long nr_pages)
{
	struct reclaim_ext_request *req;

	lockdep_assert_held(&reclaim_ext_requests_lock);
	list_for_each_entry(req, &reclaim_ext_requests, node) {
		if (req->scan.memcg != memcg || (key >= 0 && req->key != key))
			continue;
		if (bpf_coro_queue_fold(&reclaim_ext_scans[req->key], &req->link,
					reclaim_ext_request_fold, &nr_pages))
			return true;
	}
	return false;
}

/**
 * reclaim_ext_request - make a request to reclaim from a memcg that is over memory.high
 * @memcg: the memcg
 * @nr_pages: the pages to reclaim
 *
 * __mem_cgroup_handle_over_high() calls it for a task on its way back to user space, when
 * a policy of the memcg answered BPF_MEMCG_HIGH_ASYNC. If a request waits for the memcg in the
 * queue "scan", this one becomes part of it. Otherwise the kernel enters scan() of the
 * extension with a new request, in this task. It may sleep.
 *
 * Returns true if the extension took the request: it waits for a worker, it became part of
 * one that waits, or scan() ran it. Returns false if it is handed back: no extension is
 * attached, it has no scan(), or scan() ended the request without a scan. The task reclaims
 * as without a policy then.
 */
bool reclaim_ext_request(struct mem_cgroup *memcg, unsigned long nr_pages)
{
	struct reclaim_ext_entry entry = {};
	const struct bpf_reclaim_ops *ops;
	struct reclaim_ext_request *req;
	unsigned long flags;
	bool folded;

	if (!reclaim_ext_on())
		return false;
	raw_spin_lock_irqsave(&reclaim_ext_requests_lock, flags);
	folded = reclaim_ext_request_folds(memcg, -1, nr_pages);
	raw_spin_unlock_irqrestore(&reclaim_ext_requests_lock, flags);
	if (folded) {
		this_cpu_inc(reclaim_ext_stats.v[BPF_RECLAIM_STAT_REQUESTS_FOLDED]);
		return true;
	}
	req = reclaim_ext_request_new(memcg, nr_pages);
	if (!req)
		return false;
	req->entry = &entry;
	/* scan() may sleep. A detach waits for this section before the programs go. */
	rcu_read_lock_trace();
	ops = rcu_dereference_check(reclaim_ext_ops, rcu_read_lock_trace_held());
	if (ops && ops->scan) {
		ops->scan(&req->scan);
		req = NULL;
	}
	rcu_read_unlock_trace();
	if (req)
		reclaim_ext_request_free(req);
	if (entry.folded)
		return true;
	if (entry.queued || entry.ran) {
		this_cpu_inc(reclaim_ext_stats.v[BPF_RECLAIM_STAT_REQUESTS]);
		return true;
	}
	this_cpu_inc(reclaim_ext_stats.v[BPF_RECLAIM_STAT_REQUESTS_HANDED_BACK]);
	return false;
}

/*
 * bpf_reclaim_gather() got a frame that no folio hosts, so it has no slot to wait in. The
 * kernel has the frame all the same. Leave it with the state of the folio: the scanning
 * task destroys it when folio() has returned, see reclaim_ext_decide().
 *
 * The state names the frame where it names the call. No kfunc reads the state before
 * reclaim_ext_decide() does, because the code that suspended has no folio any more. So
 * the call, which every scan has on its stack, has no word for a frame that few scans see.
 */
static noinline void reclaim_ext_refuse(void *frame)
{
	struct reclaim_ext_call *call = current->reclaim_ext_call;
	struct reclaim_ext_state *st;

	reclaim_ext_count(BPF_RECLAIM_STAT_GATHER_DECLINED, 1);
	/* Only folio() has a folio at "unmapped", so the call is that of the scan. */
	if (WARN_ON_ONCE(!call || call->round))
		return;
	st = reclaim_ext_state(call->here.folio);
	st->refused = frame;
	st->end = RECLAIM_EXT_END_REFUSED;
}

__bpf_kfunc_start_defs();

/**
 * bpf_coro_frame_alloc_folio - a coroutine frame for a folio, in the slot of the folio
 * @size__k: the size of the frame, at most BPF_RECLAIM_FRAME_ROOM. A program that asks for
 *	more does not load.
 * @folio__coro_host: the folio, at any node
 * @aux: the program
 *
 * The folio hosts the frame. The frame ends where the code or a landing pad ends the folio,
 * and nothing frees it. Suspended with the folio in it, the frame holds the folio until its
 * continuation ends it.
 *
 * Returns the frame. Returns NULL if the folio has a frame already, if the reserve has no
 * slot free, which BPF_RECLAIM_STAT_NO_SLOT counts, or if the extension that is attached
 * was loaded with no frames. The code goes on without a frame then. A destroy function
 * that the kernel runs for a folio which has a frame gets NULL as well.
 */
__bpf_kfunc void *bpf_coro_frame_alloc_folio(u64 size__k, struct folio *folio__coro_host,
					     struct bpf_prog_aux *aux)
{
	struct reclaim_ext_state *st = reclaim_ext_state(folio__coro_host);
	struct bpf_coro_reserve *slots = reclaim_ext_slots;
	struct reclaim_ext_slot *slot;
	void *frame;

	if (!slots || reclaim_ext_framed(st))
		return NULL;
	slot = bpf_coro_reserve_take(slots);
	if (!slot) {
		reclaim_ext_count(BPF_RECLAIM_STAT_NO_SLOT, 1);
		return NULL;
	}
	frame = bpf_coro_frame_in(slot->frame, aux);
	if (!frame) {
		bpf_coro_reserve_put(slots, slot);
		return NULL;
	}
	slot->st = *st;
	slot->next = NULL;
	reclaim_ext_set_state(folio__coro_host, &slot->st);
	reclaim_ext_count(BPF_RECLAIM_STAT_FRAMES, 1);
	return frame;
}

/**
 * bpf_reclaim_gather - wait for the flush of the staged batch
 * @frame__coro_suspend: the frame of a folio at "unmapped", with the folio in it. It has a
 *	destroy function.
 * @k: the number of folios that the staged batch may have when it is flushed, from 1 to
 *	BPF_RECLAIM_GATHER_MAX. A value outside is brought into the range.
 *
 * The folio joins the staged batch of its scan, where it waits locked for the flush like
 * every staged folio. The kernel flushes once for the batch when the batch has @k folios,
 * or the smallest number that a folio of the batch asked for, and when the scan has no more
 * folios. It flushes earlier before it waits for something. A batch that no folio asks
 * about is flushed with one folio. After the flush the kernel unlocks the batch, locks this
 * folio again and resumes the frame in the scanning task, at "ready". The continuation may
 * sleep.
 *
 * A folio that has no flush to wait for waits in the batch like the others: locked, until
 * the batch is flushed. The kfunc does not ask whether it has one.
 *
 * A folio that the kernel cannot lock again, or that a fault has mapped again, is not
 * resumed. The kernel takes it back: it runs the destroy function of the frame in the
 * scanning task, with the folio at "unmapped", and its own path takes the folio, which puts
 * it back on the LRU as it does for every such staged folio. The BPF_RECLAIM_STAT_RELOCK_
 * counters count these. The folio may be unlocked or mapped then. The destroy function
 * ends the folio, and the end changes nothing.
 *
 * The kernel has the frame from here on, and the call does not decline. A frame that no
 * folio hosts cannot wait in the batch. The kernel takes that folio back in the same way
 * when folio() has returned, and the folio joins the batch without a frame.
 * BPF_RECLAIM_STAT_GATHER_DECLINED counts these.
 */
__bpf_kfunc void bpf_reclaim_gather(void *frame__coro_suspend, u32 k)
{
	struct reclaim_ext_slot *slot = reclaim_ext_frame_slot(frame__coro_suspend);
	struct reclaim_ext_state *st;

	if (unlikely(!slot)) {
		reclaim_ext_refuse(frame__coro_suspend);
		return;
	}
	st = &slot->st;
	st->k = clamp(k, 1U, BPF_RECLAIM_GATHER_MAX);
	st->end = RECLAIM_EXT_END_GATHER;
}

/**
 * bpf_reclaim_enqueue - give a folio to the executors of a key
 * @frame__coro_offer: the frame of a folio at "ready", with the folio in it
 * @key: the key, below BPF_RECLAIM_KEYS
 * @aux: the program
 *
 * The frame waits in the queue "exec" of @key. An executor takes its continuation out with
 * bpf_reclaim_dequeue() and calls it at "ready", where it writes and ends the folio. The
 * kernel does not wake anyone: the code wakes its executor, with bpf_task_wake() for one.
 *
 * The scan gets the folio back when the executor has ended it, and frees it or puts it back
 * on the LRU. It also gets back a folio that no executor took out: at its join, where it
 * writes the folio itself, or after 20 ms in the queue. After those 20 ms the queue of @key
 * declines until an executor asks it for a continuation again. For a folio that comes back
 * without an end, the scanning task runs the destroy function of the frame at its join, with
 * the folio at "ready". The destroy function ends the folio, and the end changes nothing:
 * the kernel's path takes the folio.
 *
 * Only the scanning task calls this, in folio() or in a continuation of the staged batch.
 *
 * Returns true if the frame waits. Returns false if no folio hosts the frame, if @key is
 * out of range, or if the queue of @key does not take the folio: it has RECLAIM_EXEC_CAP
 * folios, which is every slot of the reserve, or its executors did not serve it in time.
 * The folio is at "ready" as before then, and the code goes on with it.
 */
__bpf_kfunc bool bpf_reclaim_enqueue(void *frame__coro_offer, u32 key, struct bpf_prog_aux *aux)
{
	struct reclaim_ext_slot *slot = reclaim_ext_frame_slot(frame__coro_offer);
	struct reclaim_ext_state *st;
	struct reclaim_ext_call *call;

	if (!slot)
		return false;
	if (key >= BPF_RECLAIM_KEYS) {
		reclaim_ext_count(BPF_RECLAIM_STAT_ENQUEUE_DECLINED, 1);
		return false;
	}
	st = &slot->st;
	call = st->call;
	st->key = key;
	/* The link is idle: the slot is new, or a queue declined it. */
	memset(&slot->link, 0, sizeof(slot->link));
	slot->back = false;
	/* An executor may run the continuation as soon as the frame is in the queue. */
	st->out = true;
	if (bpf_coro_queue_enqueue_hosted(&reclaim_ext_execs[key], &slot->link, frame__coro_offer,
					  0, aux->prog)) {
		st->out = false;
		reclaim_ext_count(BPF_RECLAIM_STAT_ENQUEUE_DECLINED, 1);
		return false;
	}
	slot->next = NULL;
	*call->queued_tail = slot;
	call->queued_tail = &slot->next;
	call->enqueued = true;
	reclaim_ext_count(BPF_RECLAIM_STAT_ENQUEUED, 1);
	return true;
}

/**
 * bpf_reclaim_round_begin - begin a round of an executor
 *
 * A round is the time in which a task serves the queue "exec". The task has PF_MEMALLOC in
 * it, as a scanning task has: what the writes allocate comes from the reserves, and does
 * not start a scan. The swap writes of the round are one batch, which goes out when the
 * round ends and when bpf_reclaim_dequeue() finds nothing. bpf_reclaim_scan_run() declines
 * in a round.
 *
 * It sleeps, for the memory of the round, so an executor begins its round before it takes
 * a continuation out.
 *
 * Returns the round, which the program ends with bpf_reclaim_round_end(). Returns NULL if
 * the task is in a round or reclaims already, or if there is no memory for the round.
 */
__bpf_kfunc struct bpf_reclaim_round *bpf_reclaim_round_begin(void)
{
	struct bpf_reclaim_round *round;

	if (current->reclaim_ext_call || (current->flags & PF_MEMALLOC))
		return NULL;
	round = kzalloc(sizeof(*round), GFP_KERNEL);
	if (!round)
		return NULL;
	round->call.round = true;
	round->call.ctx = &round->ctx;
	current->reclaim_ext_call = &round->call;
	/* For lockdep the task reclaims from here on, like kswapd in balance_pgdat(). */
	fs_reclaim_acquire(GFP_KERNEL);
	round->noreclaim = memalloc_noreclaim_save();
	return round;
}

/**
 * bpf_reclaim_round_end - end a round
 * @round: the round of this task
 *
 * The swap writes of the round go out, which may sleep. This is the end that a landing pad
 * calls.
 */
__bpf_kfunc void bpf_reclaim_round_end(struct bpf_reclaim_round *round)
{
	swap_write_submit(&round->ctx);
	memalloc_noreclaim_restore(round->noreclaim);
	fs_reclaim_release(GFP_KERNEL);
	current->reclaim_ext_call = NULL;
	kfree(round);
}

/**
 * bpf_reclaim_dequeue - take a continuation out of the queue "exec" of a key
 * @key: the key, below BPF_RECLAIM_KEYS
 * @aux: the program, which is bound to folio() of the extension
 *
 * The task is in a round. It calls the continuation, which is at "ready" and may sleep, or
 * gives it back with bpf_reclaim_drop(). Until the folio has ended or the handle is
 * dropped, the task holds a locked folio that may be of its own address space, so it runs
 * with page faults disabled, like folio().
 *
 * Returns the handle of the continuation of the folio that waited longest. Returns NULL if
 * none waits for this program, if @key is out of range, or outside a round. The swap writes
 * of the round go out when none waits, which may sleep.
 */
__bpf_kfunc struct bpf_reclaim_cont *bpf_reclaim_dequeue(u32 key, struct bpf_prog_aux *aux)
{
	struct reclaim_ext_call *round = current->reclaim_ext_call;
	struct bpf_coro_link *link;

	if (key >= BPF_RECLAIM_KEYS || !round || !round->round)
		return NULL;
	link = bpf_coro_queue_dequeue(&reclaim_ext_execs[key], aux);
	if (!link) {
		swap_write_submit(round->ctx);
		return NULL;
	}
	pagefault_disable();
	this_cpu_inc(reclaim_ext_stats.v[BPF_RECLAIM_STAT_DEQUEUED]);
	return link->frame;
}

/**
 * bpf_reclaim_drop - give a continuation back that the program did not call
 * @cont: the handle
 *
 * The folio goes back to its scan, which runs the destroy function of the frame at its join.
 * Its own path takes the folio then. It does not sleep, so a landing pad can call it.
 */
__bpf_kfunc void bpf_reclaim_drop(struct bpf_reclaim_cont *cont)
{
	struct reclaim_ext_slot *slot = reclaim_ext_frame_slot(cont);

	/* The frames of the queue are all in slots, so the drop is in line, like an end. */
	if (WARN_ON_ONCE(!slot) || WARN_ON_ONCE(!bpf_coro_queue_done(&slot->link)))
		return;
	this_cpu_inc(reclaim_ext_stats.v[BPF_RECLAIM_STAT_DROPPED]);
	pagefault_enable();
	reclaim_ext_give_back(slot);
}

/**
 * bpf_reclaim_flush - flush the TLB entries that the unmap of a folio left pending
 * @folio: the folio, at the node "unmapped"
 *
 * The flush is the one that the scanning task batches. So it also serves the folios that
 * wait in the staged batch of the scan, which are unlocked with it. A program that calls
 * this for every folio has one flush for each folio that was mapped.
 *
 * The folio is at "ready" afterwards, and still locked.
 */
__bpf_kfunc void bpf_reclaim_flush(struct folio *folio)
{
	struct reclaim_ext_state *st = reclaim_ext_state(folio);

	reclaim_ext_staged_flush(st->call, RECLAIM_EXT_FLUSH_KFUNC);
	st->node = F_READY;
}

/**
 * bpf_reclaim_write - write a folio out
 * @folio: the folio, at the node "ready"
 *
 * This is pageout(): zswap or the swap device takes the folio. It may sleep. The folio is
 * at "written" afterwards.
 *
 * The write is part of the swap writes of the task: of the scan in the scanning task, and
 * of the round in an executor. An executor that is not in a round does not write.
 *
 * Returns an enum bpf_reclaim_outcome.
 */
__bpf_kfunc u32 bpf_reclaim_write(struct folio *folio)
{
	struct reclaim_ext_state *st = reclaim_ext_state(folio);
	/* The call of the scan in the scanning task, the round in an executor. */
	struct reclaim_ext_call *call = current->reclaim_ext_call;

	/*
	 * The folio may have been poisoned while it was locked. The kernel does not read
	 * such a folio, see stage (c) of shrink_folio_list().
	 */
	if (unlikely(!call) || folio_contain_hwpoisoned_page(folio))
		st->write = FOLIO_WRITE_KEEP;
	else
		st->write = reclaim_folio_write(call->ctx, folio, call->folio_list);
	st->node = F_WRITTEN;
	reclaim_ext_count(BPF_RECLAIM_STAT_WRITTEN, 1);
	switch (st->write) {
	case FOLIO_WRITE_CLEAN:
		return BPF_RECLAIM_STORED;
	case FOLIO_WRITE_PENDING:
	case FOLIO_WRITE_REDIRTIED:
		return BPF_RECLAIM_WRITTEN;
	case FOLIO_WRITE_ACTIVATE:
		return BPF_RECLAIM_REFUSED;
	default:
		return BPF_RECLAIM_NOT_WRITTEN;
	}
}

/**
 * bpf_reclaim_finish - give a folio to the kernel, which runs the rest of its path
 * @folio: the folio, at any node
 *
 * Before the write, the folio joins the staged batch of its scan: the kernel flushes,
 * writes and frees it as it does without an extension. After the write, the kernel frees a
 * folio that is clean and puts any other folio back on the LRU.
 *
 * This is the end that a landing pad calls.
 */
__bpf_kfunc void bpf_reclaim_finish(struct folio *folio)
{
	reclaim_ext_end(reclaim_ext_state(folio), RECLAIM_EXT_END_FINISH);
}

/**
 * bpf_reclaim_keep - put a folio back on the LRU without reclaiming it
 * @folio: the folio, at "unmapped", "ready" or "written"
 * @how: BPF_RECLAIM_KEEP for the LRU as it is, BPF_RECLAIM_ACTIVATE for the active list.
 *	Any other value is bpf_reclaim_finish().
 *
 * A folio that the write has left unlocked is activated only if the kernel can lock it at
 * once.
 */
__bpf_kfunc void bpf_reclaim_keep(struct folio *folio, u32 how)
{
	struct reclaim_ext_state *st = reclaim_ext_state(folio);

	switch (how) {
	case BPF_RECLAIM_KEEP:
		reclaim_ext_end(st, RECLAIM_EXT_END_KEEP);
		break;
	case BPF_RECLAIM_ACTIVATE:
		reclaim_ext_end(st, RECLAIM_EXT_END_ACTIVATE);
		break;
	default:
		reclaim_ext_end(st, RECLAIM_EXT_END_FINISH);
		break;
	}
}

/**
 * bpf_reclaim_cgroup_id - the cgroup of the memcg that a folio is charged to
 * @folio: the folio, at any node
 *
 * Returns the id of the cgroup, or 0 for a folio that is charged to none.
 */
__bpf_kfunc u64 bpf_reclaim_cgroup_id(struct folio *folio)
{
#ifdef CONFIG_MEMCG
	struct mem_cgroup *memcg;
	u64 id;

	/* The folio is isolated and locked, so its memcg does not change. */
	rcu_read_lock();
	memcg = folio_memcg(folio);
	id = memcg ? cgroup_id(memcg->css.cgroup) : 0;
	rcu_read_unlock();
	return id;
#else
	return 0;
#endif
}

/**
 * bpf_reclaim_nr_pages - the number of pages of a folio
 * @folio: the folio, at any node
 */
__bpf_kfunc u32 bpf_reclaim_nr_pages(struct folio *folio)
{
	return folio_nr_pages(folio);
}

/**
 * bpf_reclaim_request - make a request to reclaim from a memcg
 * @memcg: the memcg
 * @nr_pages: the pages to reclaim
 * @swappiness: the swappiness of the scan, as for bpf_proactive_reclaim(). -1 is that of
 *	the memcg.
 * @list: the number of folios that the scan takes off the LRU at a time, see struct
 *	bpf_reclaim_scan. A value above BPF_RECLAIM_LIST_MAX is brought down to it.
 *
 * The request is at the node "requested" of the path "reclaim_scan". The program runs its
 * scan with bpf_reclaim_scan_run() and ends it with bpf_reclaim_scan_done().
 *
 * Returns the request, or NULL if there is no memory for it or @swappiness is not valid.
 */
__bpf_kfunc struct bpf_reclaim_scan *bpf_reclaim_request(struct mem_cgroup *memcg,
							 unsigned long nr_pages, int swappiness,
							 u32 list)
{
	struct reclaim_ext_request *req;

	if (!IS_ENABLED(CONFIG_MEMCG))
		return NULL;
	if (swappiness != -1 && swappiness != SWAPPINESS_ANON_ONLY &&
	    (swappiness < MIN_SWAPPINESS || swappiness > MAX_SWAPPINESS))
		return NULL;
	req = reclaim_ext_request_new(memcg, nr_pages);
	if (!req)
		return NULL;
	req->scan.swappiness = swappiness;
	req->scan.list = min(list, BPF_RECLAIM_LIST_MAX);
	return &req->scan;
}

/**
 * bpf_reclaim_scan_run - run the scan of a request, in the calling task
 * @scan: the request, at "requested"
 *
 * This is the kernel's scan, as a write to memory.reclaim runs it, for the pages that the
 * request asks for. It sleeps. The folios that the scan unmaps enter folio() of the
 * extension that is attached, in this task. The request counts what its scan does, see
 * @stat of struct bpf_reclaim_scan. The request is at "scanned" afterwards.
 *
 * A request that has no pages left to reclaim runs no scan: one that became part of another
 * in bpf_reclaim_scan_enqueue(), or one whose scans have reclaimed what it asked for.
 *
 * Returns true if the scan ran. Returns false in a task that is reclaiming already, where
 * a scan cannot start. The request is at "requested" as before then.
 */
__bpf_kfunc bool bpf_reclaim_scan_run(struct bpf_reclaim_scan *scan)
{
	if (!IS_ENABLED(CONFIG_MEMCG) || (current->flags & PF_MEMALLOC) ||
	    current->reclaim_ext_call)
		return false;
	reclaim_ext_scan_run(scan);
	container_of(scan, struct reclaim_ext_request, scan)->ran = true;
	return true;
}

/**
 * bpf_coro_frame_alloc_scan - a coroutine frame for a request, in the request
 * @size__k: the size of the frame, at most BPF_RECLAIM_SCAN_FRAME_ROOM. A program that asks
 *	for more does not load.
 * @scan__coro_host: the request, at any node
 * @aux: the program
 *
 * The request hosts the frame. The frame ends where the code or a landing pad ends the
 * request, and nothing frees it.
 *
 * Returns the frame, or NULL if the request has given its frame out already, or if the
 * program is going away.
 */
__bpf_kfunc void *bpf_coro_frame_alloc_scan(u64 size__k, struct bpf_reclaim_scan *scan__coro_host,
					    struct bpf_prog_aux *aux)
{
	struct reclaim_ext_request *req = container_of(scan__coro_host, struct reclaim_ext_request,
						       scan);
	void *frame;

	if (req->framed)
		return NULL;
	frame = bpf_coro_frame_in(req->frame, aux);
	req->framed = !!frame;
	return frame;
}

/**
 * bpf_reclaim_scan_enqueue - give a request to the workers of a key
 * @frame__coro_offer: the frame of the request, with the request in it
 * @scan: the request, at "requested"
 * @key: the key, below BPF_RECLAIM_KEYS
 * @aux: the program
 *
 * The frame waits in the queue "scan" of @key. A worker takes its continuation out with
 * bpf_reclaim_scan_dequeue() and calls it at "requested", where it runs the scan and ends
 * the request. The kernel does not wake anyone: the code wakes its worker.
 *
 * One request waits for a memcg in a key. If one waits already, this one becomes part of
 * it: the kernel adds the pages of this one to the one that waits, and the call declines.
 * This request has no pages left to reclaim then, which @nr_to_reclaim says, and the code
 * ends it. While a request waits, the next requests of the kernel for its memcg become part
 * of it in the same way, before scan() is entered.
 *
 * A request waits for 100 ms at most. Then the keeper takes it back, and the queue of @key
 * declines until a worker asks it for a continuation again. The kernel also takes back a
 * request that waits when the extension goes away. Such a request is handed back: the
 * kernel runs the destroy function of the frame in a kernel thread, with the request at
 * "requested", and the destroy function ends the request, as for a handle that a worker
 * drops. BPF_RECLAIM_STAT_REQUESTS_EXPIRED counts the first kind. The kernel queues its
 * own work that reclaims for memory.high for the memcg.
 *
 * Returns true if the frame waits. Returns false if the request became part of another, if
 * @frame__coro_offer is not the frame of @scan, if @key is out of range, if the workers of
 * @key did not serve it in time, or if no extension is attached or it is going away: the
 * queue is that of the extension. The request is at "requested" as before then, and the
 * code goes on with it.
 */
__bpf_kfunc bool bpf_reclaim_scan_enqueue(void *frame__coro_offer, struct bpf_reclaim_scan *scan,
					  u32 key, struct bpf_prog_aux *aux)
{
	struct reclaim_ext_request *req = container_of(scan, struct reclaim_ext_request, scan);
	struct reclaim_ext_entry *entry = req->entry;
	/* A request that a worker took out and that waits again is on the list already. */
	bool first = list_empty(&req->node), folded = false;
	unsigned long flags;
	int err = 0;

	if (key >= BPF_RECLAIM_KEYS || frame__coro_offer != (void *)req->frame + BPF_CORO_FRAME_HDR)
		return false;
	/* A detach hands back what got in before it closed the queue. */
	if (!reclaim_ext_on())
		return false;
	/* A worker may run the continuation and end the request once it is in the queue. */
	req->entry = NULL;
	/*
	 * Under the lock of the list, so that one request waits for a memcg in a key: the
	 * next one finds this one from when it waits, and this one finds the one before it.
	 */
	raw_spin_lock_irqsave(&reclaim_ext_requests_lock, flags);
	if (first)
		folded = reclaim_ext_request_folds(scan->memcg, key, scan->nr_to_reclaim);
	if (!folded) {
		err = bpf_coro_queue_enqueue_hosted(&reclaim_ext_scans[key], &req->link,
						    frame__coro_offer, 0, aux->prog);
		if (!err) {
			req->key = key;
			if (first)
				list_add_tail(&req->node, &reclaim_ext_requests);
		}
	}
	raw_spin_unlock_irqrestore(&reclaim_ext_requests_lock, flags);
	if (err) {
		req->entry = entry;
		return false;
	}
	if (folded) {
		/* The request that waits has the pages. The code still has this one, and ends it. */
		this_cpu_inc(reclaim_ext_stats.v[BPF_RECLAIM_STAT_REQUESTS_FOLDED]);
		scan->nr_to_reclaim = 0;
		req->entry = entry;
		if (entry)
			entry->folded = true;
		return false;
	}
	if (entry)
		entry->queued = true;
	return true;
}

/**
 * bpf_reclaim_scan_dequeue - take a continuation out of the queue "scan" of a key
 * @key: the key, below BPF_RECLAIM_KEYS
 * @aux: the program, which is bound to the programs whose requests it serves
 *
 * The program calls the continuation, which is at "requested" and may sleep, or gives it
 * back with bpf_reclaim_scan_drop().
 *
 * Returns the handle of the continuation of the request that waited longest, or NULL if
 * none waits for this program or @key is out of range.
 */
__bpf_kfunc struct bpf_reclaim_scan_cont *bpf_reclaim_scan_dequeue(u32 key,
								   struct bpf_prog_aux *aux)
{
	struct bpf_coro_link *link;

	if (key >= BPF_RECLAIM_KEYS)
		return NULL;
	link = bpf_coro_queue_dequeue(&reclaim_ext_scans[key], aux);
	return link ? link->frame : NULL;
}

/**
 * bpf_reclaim_scan_drop - give a continuation back that the program did not call
 * @cont: the handle
 *
 * The request is handed back. The kernel runs the destroy function of the frame in a kernel
 * thread, with the request at "requested", and the destroy function ends the request. The
 * kernel's own enforcement of memory.high holds for the memcg again. The call does not
 * sleep, so a landing pad can call it.
 */
__bpf_kfunc void bpf_reclaim_scan_drop(struct bpf_reclaim_scan_cont *cont)
{
	struct reclaim_ext_request *req = bpf_coro_frame_host(cont, struct reclaim_ext_request,
							      frame);

	/*
	 * A kfunc runs inside a program and cannot destroy a frame, so the work of the keeper
	 * does, see reclaim_ext_scan_dropped(). The program of the frame is kept until then.
	 */
	bpf_coro_keep(cont);
	bpf_coro_queue_drop(&req->link);
}

/**
 * bpf_reclaim_scan_done - end a request
 * @scan: the request, at any node
 *
 * This is the end that a landing pad calls.
 */
__bpf_kfunc void bpf_reclaim_scan_done(struct bpf_reclaim_scan *scan)
{
	struct reclaim_ext_request *req = container_of(scan, struct reclaim_ext_request, scan);

	/*
	 * Only an idle or a taken link gets here. The destroy function of a request that the
	 * keeper gives back runs where the link is idle again, see reclaim_ext_scan_dropped().
	 */
	if (WARN_ON_ONCE(!bpf_coro_queue_done(&req->link)))
		return;
	if (req->entry)
		req->entry->ran = req->ran;
	reclaim_ext_request_free(req);
}

/**
 * bpf_reclaim_stat - read a counter of the extension
 * @item: an enum bpf_reclaim_stat
 *
 * Returns the count since the extension was attached, or 0 for an item that does not exist.
 */
__bpf_kfunc u64 bpf_reclaim_stat(u32 item)
{
	u64 sum = 0;
	int cpu;

	if (item >= BPF_RECLAIM_STAT_NR)
		return 0;
	for_each_possible_cpu(cpu)
		sum += per_cpu(reclaim_ext_stats.v[item], cpu);
	return sum;
}

/**
 * bpf_reclaim_piece_stat - read a counter of the cuts and the pieces
 * @item: an enum bpf_reclaim_piece_stat
 *
 * Returns the sum over the CPUs since the extension was attached, or 0 for an unknown item.
 */
__bpf_kfunc u64 bpf_reclaim_piece_stat(u32 item)
{
	u64 sum = 0;
	int cpu;

	if (item >= BPF_RECLAIM_PIECE_STAT_NR)
		return 0;
	for_each_possible_cpu(cpu)
		sum += per_cpu(reclaim_ext_piece_stats.v[item], cpu);
	return sum;
}

/**
 * bpf_reclaim_write_cut - write a large folio out, its store in zswap cut into pieces
 * @folio: the folio, at "ready", in the scanning task
 * @nr: the number of pieces. The kernel cuts fewer for a folio that does not have @nr
 *	pieces of BPF_RECLAIM_PIECE_MIN pages, and BPF_RECLAIM_PIECES_MAX at most.
 *
 * This is bpf_reclaim_write() for a folio whose pages several tasks store at once. The
 * kernel does what pageout() does before the store, and cuts the pages into ranges of the
 * same size but for one page. It enters piece() of the extension once for each piece, in
 * order. Then it joins the pieces, see reclaim_ext_cut_join(): it stores those that piece()
 * left to this task and those that no executor took out, and waits for those that executors
 * have in their hands. Then the write ends as pageout() ends it.
 *
 * A folio that the kernel does not cut is written whole, as bpf_reclaim_write() writes it:
 * it has fewer than two pieces of BPF_RECLAIM_PIECE_MIN pages, @nr is below 2, zswap is
 * off, the extension has no piece() or is going away, a page of the folio is poisoned, or
 * no record is free, see bpf_reclaim_ops.cuts. A folio whose write ends before the store has
 * no pieces either: it was clean, all zero or pinned, or zswap did not take it and it went
 * to the swap device whole. piece() is not entered for these.
 *
 * Only the scanning task calls this, in folio() or in a continuation of the staged batch.
 * It may sleep. The folio is at "written" afterwards.
 *
 * Returns what the write did, an enum bpf_reclaim_outcome, as bpf_reclaim_write() does.
 */
__bpf_kfunc u32 bpf_reclaim_write_cut(struct folio *folio, u32 nr)
{
	struct reclaim_ext_state *st = reclaim_ext_state(folio);
	struct reclaim_ext_call *call = st->call;
	u32 pages = folio_nr_pages(folio), i;
	const struct bpf_reclaim_ops *ops;
	struct reclaim_ext_piece *p;
	struct reclaim_ext_cut *cut;
	enum folio_write write;

	nr = min3(nr, pages / BPF_RECLAIM_PIECE_MIN, (u32)BPF_RECLAIM_PIECES_MAX);
	/* The call is open, so a detach waits for it: the extension is there, or it is going. */
	ops = rcu_dereference_check(reclaim_ext_ops, call->open);
	if (nr < 2 || !ops || !ops->piece || !zswap_is_enabled() ||
	    !folio_test_swapcache(folio) || folio_contain_hwpoisoned_page(folio) ||
	    WARN_ON_ONCE(current->reclaim_ext_call != call))
		goto uncut;
	cut = reclaim_ext_cut_take();
	if (!cut)
		goto uncut;
	if (!reclaim_folio_write_begin(folio, &write))
		goto whole;
	if (!zswap_store_begin(folio, &cut->store)) {
		write = reclaim_folio_write_end(call->ctx, folio, false);
		goto whole;
	}
	cut->folio = folio;
	cut->nr = nr;
	cut->failed = false;
	/* A zeroed link is idle, and a zeroed piece is with this task and has no frame. */
	memset(cut->pieces, 0, nr * sizeof(*cut->pieces));
	for (i = 0; i < nr; i++) {
		p = &cut->pieces[i];
		p->cut = cut;
		p->piece.folio = folio;
		p->piece.first = i * pages / nr;
		p->piece.nr = (i + 1) * pages / nr - p->piece.first;
		p->piece.index = i;
		p->piece.of = nr;
		/* The member has the piece: it gives it to an executor, or leaves it to this task. */
		ops->piece(&p->piece);
	}
	write = reclaim_ext_cut_join(cut, call->ctx);
	reclaim_ext_cut_put(cut);
	goto written;
whole:
	reclaim_ext_cut_put(cut);
	reclaim_ext_piece_count(BPF_RECLAIM_PIECE_STAT_WHOLE, 1);
written:
	st->write = write;
	st->node = F_WRITTEN;
	reclaim_ext_count(BPF_RECLAIM_STAT_WRITTEN, 1);
	/* What bpf_reclaim_write() says of the same write. */
	switch (write) {
	case FOLIO_WRITE_CLEAN:
		return BPF_RECLAIM_STORED;
	case FOLIO_WRITE_PENDING:
	case FOLIO_WRITE_REDIRTIED:
		return BPF_RECLAIM_WRITTEN;
	case FOLIO_WRITE_ACTIVATE:
		return BPF_RECLAIM_REFUSED;
	default:
		return BPF_RECLAIM_NOT_WRITTEN;
	}
uncut:
	return bpf_reclaim_write(folio);
}

/**
 * bpf_coro_frame_alloc_piece - a coroutine frame for a piece, in the piece
 * @size__k: the size of the frame, at most BPF_RECLAIM_PIECE_FRAME_ROOM. A program that asks
 *	for more does not load.
 * @piece__coro_host: the piece, at any node
 * @aux: the program
 *
 * The piece hosts the frame. The frame ends where the code or a landing pad ends the piece,
 * and nothing frees it. A frame that is suspended holds the piece and nothing else, so the
 * kernel ends a piece that it takes back without code of the program.
 *
 * Returns the frame, or NULL if the piece has given its frame out already, or if the
 * program is going away.
 */
__bpf_kfunc void *bpf_coro_frame_alloc_piece(u64 size__k,
					     struct bpf_reclaim_piece *piece__coro_host,
					     struct bpf_prog_aux *aux)
{
	struct reclaim_ext_piece *p = container_of(piece__coro_host, struct reclaim_ext_piece,
						   piece);
	void *frame;

	if (p->framed)
		return NULL;
	frame = bpf_coro_frame_in(p->frame, aux);
	p->framed = !!frame;
	return frame;
}

/**
 * bpf_reclaim_piece_enqueue - give a piece to the executors of a key
 * @frame__coro_offer: the frame of the piece, with the piece in it
 * @piece: the piece, at "cut"
 * @key: the key, below BPF_RECLAIM_KEYS
 * @aux: the program
 *
 * The frame waits in the queue "pieces" of @key. An executor takes its continuation out
 * with bpf_reclaim_piece_dequeue() and calls it at "handed", where it stores the range and
 * ends the piece. The kernel does not wake anyone: the code wakes its executor.
 *
 * The scanning task gets back a piece that no executor took out: at the join of the folio
 * it takes the piece back and stores the range itself. It also gets back a piece that waits
 * when the BPF kthread that served @key ends, and the queue of @key declines from then until
 * an executor asks it for a continuation again. No code of the program runs for a piece that
 * comes back in these ways: BPF_RECLAIM_PIECE_STAT_TAKEN_BACK and
 * BPF_RECLAIM_PIECE_STAT_EXPIRED count them.
 *
 * The frame has a destroy function, as every frame that programs call. It is verified at
 * "handed", as code that does not sleep, so it ends the piece with bpf_reclaim_piece_leave().
 * An executor calls it in place of the continuation. The kernel does not run it.
 *
 * Returns true if the frame waits. Returns false if @frame__coro_offer is not the frame of
 * @piece, if @key is out of range, or if the queue of @key does not take the piece: it has
 * 64 pieces, or the thread that served it ended. The piece is at "cut" as before then, and the
 * code goes on with it.
 */
__bpf_kfunc bool bpf_reclaim_piece_enqueue(void *frame__coro_offer, struct bpf_reclaim_piece *piece,
					   u32 key, struct bpf_prog_aux *aux)
{
	struct reclaim_ext_piece *p = container_of(piece, struct reclaim_ext_piece, piece);

	if (key >= BPF_RECLAIM_KEYS || frame__coro_offer != (void *)p->frame + BPF_CORO_FRAME_HDR)
		return false;
	p->key = key;
	/* An executor may run the continuation and end the piece once it is in the queue. */
	p->state = RECLAIM_EXT_PIECE_OUT;
	if (bpf_coro_queue_enqueue_hosted(&reclaim_ext_pieces[key], &p->link, frame__coro_offer,
					  0, aux->prog)) {
		p->state = RECLAIM_EXT_PIECE_HERE;
		return false;
	}
	return true;
}

/**
 * bpf_reclaim_piece_dequeue - take a continuation out of the queue "pieces" of a key
 * @key: the key, below BPF_RECLAIM_KEYS
 * @aux: the program, which is bound to piece() of the extension
 *
 * The task is in a round, see bpf_reclaim_round_begin(): the store allocates as a scanning
 * task does. It calls the continuation, which is at "handed" and may sleep, or gives it
 * back with bpf_reclaim_piece_drop(). Until the piece has ended or the handle is dropped,
 * the task works on a locked folio that may be of its own address space, so it runs with
 * page faults disabled, like folio().
 *
 * Returns the handle of the continuation of the piece that waited longest. Returns NULL if
 * none waits for this program, if @key is out of range, or outside a round.
 */
__bpf_kfunc struct bpf_reclaim_piece_cont *bpf_reclaim_piece_dequeue(u32 key,
								     struct bpf_prog_aux *aux)
{
	struct reclaim_ext_call *round = current->reclaim_ext_call;
	struct bpf_coro_link *link;

	if (key >= BPF_RECLAIM_KEYS || !round || !round->round)
		return NULL;
	link = bpf_coro_queue_dequeue(&reclaim_ext_pieces[key], aux);
	if (!link)
		return NULL;
	pagefault_disable();
	return link->frame;
}

/**
 * bpf_reclaim_piece_drop - give a continuation back that the program did not call
 * @cont: the handle
 *
 * The piece goes back to the scanning task of its folio, which stores it. It does not
 * sleep, so a landing pad can call it.
 */
__bpf_kfunc void bpf_reclaim_piece_drop(struct bpf_reclaim_piece_cont *cont)
{
	struct reclaim_ext_piece *p = (void *)cont - BPF_CORO_FRAME_HDR -
				      offsetof(struct reclaim_ext_piece, frame);

	/*
	 * The frames of the queue are all in pieces, so the drop is in line, like an end. A
	 * program may drop a handle outside any read section, and the close of an instance
	 * waits for read sections, see bpf_coro_queue_drop().
	 */
	guard(rcu)();
	if (WARN_ON_ONCE(!bpf_coro_queue_done(&p->link)))
		return;
	pagefault_enable();
	reclaim_ext_piece_back(p, RECLAIM_EXT_PIECE_HERE);
}

/**
 * bpf_reclaim_piece_run - store the range of a piece in zswap, and end the piece
 * @piece: the piece, at "handed", in an executor
 *
 * This is the loop of zswap_store() over the pages of the piece. It may sleep. If the store
 * fails, zswap takes no page of the folio: the other pieces give up, and the folio goes to
 * the swap device whole or is activated, at its join.
 */
__bpf_kfunc void bpf_reclaim_piece_run(struct bpf_reclaim_piece *piece)
{
	struct reclaim_ext_piece *p = container_of(piece, struct reclaim_ext_piece, piece);

	/* Only a taken link gets here: the keeper runs no code for a frame in a piece. */
	if (WARN_ON_ONCE(!bpf_coro_queue_done(&p->link)))
		return;
	reclaim_ext_piece_store(p);
	/* The executor has no piece any more, see bpf_reclaim_piece_dequeue(). */
	pagefault_enable();
	reclaim_ext_piece_back(p, RECLAIM_EXT_PIECE_DONE);
}

/**
 * bpf_reclaim_piece_leave - end a piece, and leave it to the scanning task of its folio
 * @piece: the piece, at any node
 *
 * The scanning task stores the piece at the join of the folio. At "cut" this is how piece()
 * gives the task its share. At "handed" the executor gives the piece back.
 *
 * It does not sleep. This is the end that a landing pad calls.
 */
__bpf_kfunc void bpf_reclaim_piece_leave(struct bpf_reclaim_piece *piece)
{
	struct reclaim_ext_piece *p = container_of(piece, struct reclaim_ext_piece, piece);

	/* The keeper learns here that the call of a continuation is over. */
	if (WARN_ON_ONCE(!bpf_coro_queue_done(&p->link)))
		return;
	/* At "cut" the scanning task has the piece, and keeps it. */
	if (p->state != RECLAIM_EXT_PIECE_OUT)
		return;
	pagefault_enable();
	reclaim_ext_piece_back(p, RECLAIM_EXT_PIECE_HERE);
}

__bpf_kfunc_end_defs();

static void bpf_reclaim_ops__folio(struct folio *folio__ref, u32 why)
{
}

static void bpf_reclaim_ops__scan(struct bpf_reclaim_scan *scan__ref)
{
}

static void bpf_reclaim_ops__piece(struct bpf_reclaim_piece *piece__ref)
{
}

static struct bpf_reclaim_ops __bpf_reclaim_ops_stubs = {
	.folio = bpf_reclaim_ops__folio,
	.scan = bpf_reclaim_ops__scan,
	.piece = bpf_reclaim_ops__piece,
};

/* The edges of the path. The graph says where code may call each of them. */
BTF_KFUNCS_START(reclaim_ext_kfunc_ids)
BTF_ID_FLAGS(func, bpf_reclaim_finish, KF_RELEASE)
BTF_ID_FLAGS(func, bpf_reclaim_keep, KF_RELEASE)
BTF_ID_FLAGS(func, bpf_reclaim_flush)
BTF_ID_FLAGS(func, bpf_reclaim_write, KF_SLEEPABLE)
BTF_ID_FLAGS(func, bpf_reclaim_cgroup_id)
BTF_ID_FLAGS(func, bpf_reclaim_nr_pages)
BTF_ID_FLAGS(func, bpf_coro_frame_alloc_folio, KF_ACQUIRE | KF_RET_NULL | KF_IMPLICIT_ARGS)
BTF_ID_FLAGS(func, bpf_reclaim_gather, KF_CORO_ENQ)
BTF_ID_FLAGS(func, bpf_reclaim_enqueue, KF_CORO_ENQ | KF_IMPLICIT_ARGS)
BTF_KFUNCS_END(reclaim_ext_kfunc_ids)

BTF_ID_LIST_SINGLE(reclaim_ext_host_id, func, bpf_coro_frame_alloc_folio)

/* The edges of the path "reclaim_scan", for scan() and for the continuations of its queue. */
BTF_KFUNCS_START(reclaim_ext_scan_kfunc_ids)
BTF_ID_FLAGS(func, bpf_reclaim_scan_run, KF_SLEEPABLE)
BTF_ID_FLAGS(func, bpf_reclaim_scan_done, KF_RELEASE)
BTF_ID_FLAGS(func, bpf_coro_frame_alloc_scan, KF_ACQUIRE | KF_RET_NULL | KF_IMPLICIT_ARGS)
BTF_ID_FLAGS(func, bpf_reclaim_scan_enqueue, KF_CORO_ENQ | KF_IMPLICIT_ARGS)
BTF_KFUNCS_END(reclaim_ext_scan_kfunc_ids)

BTF_ID_LIST_SINGLE(reclaim_ext_scan_host_id, func, bpf_coro_frame_alloc_scan)

static const struct btf_kfunc_id_set reclaim_ext_scan_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &reclaim_ext_scan_kfunc_ids,
};

static const struct btf_kfunc_id_set reclaim_ext_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &reclaim_ext_kfunc_ids,
};

/* For syscall programs: the counters, the executors, the workers, and a request. */
BTF_KFUNCS_START(reclaim_ext_sys_kfunc_ids)
BTF_ID_FLAGS(func, bpf_reclaim_stat)
BTF_ID_FLAGS(func, bpf_reclaim_round_begin, KF_ACQUIRE | KF_RET_NULL | KF_SLEEPABLE)
BTF_ID_FLAGS(func, bpf_reclaim_round_end, KF_RELEASE | KF_SLEEPABLE)
BTF_ID_FLAGS(func, bpf_reclaim_dequeue,
	     KF_CORO_DEQ | KF_ACQUIRE | KF_RET_NULL | KF_IMPLICIT_ARGS | KF_SLEEPABLE)
BTF_ID_FLAGS(func, bpf_reclaim_drop, KF_RELEASE)
BTF_ID_FLAGS(func, bpf_reclaim_request, KF_ACQUIRE | KF_RET_NULL | KF_SLEEPABLE)
BTF_ID_FLAGS(func, bpf_reclaim_scan_dequeue,
	     KF_CORO_DEQ | KF_ACQUIRE | KF_RET_NULL | KF_IMPLICIT_ARGS)
BTF_ID_FLAGS(func, bpf_reclaim_scan_drop, KF_RELEASE)
BTF_KFUNCS_END(reclaim_ext_sys_kfunc_ids)

static const struct btf_kfunc_id_set reclaim_ext_sys_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &reclaim_ext_sys_kfunc_ids,
};

/*
 * The write in pieces, and the edges of the path "reclaim_piece", for piece() and for the
 * continuations of its queue. The graphs say where code may call each of them.
 */
BTF_KFUNCS_START(reclaim_ext_piece_kfunc_ids)
BTF_ID_FLAGS(func, bpf_reclaim_write_cut, KF_SLEEPABLE)
BTF_ID_FLAGS(func, bpf_reclaim_piece_stat)
BTF_ID_FLAGS(func, bpf_coro_frame_alloc_piece, KF_ACQUIRE | KF_RET_NULL | KF_IMPLICIT_ARGS)
BTF_ID_FLAGS(func, bpf_reclaim_piece_enqueue, KF_CORO_ENQ | KF_IMPLICIT_ARGS)
BTF_ID_FLAGS(func, bpf_reclaim_piece_run, KF_RELEASE | KF_SLEEPABLE)
BTF_ID_FLAGS(func, bpf_reclaim_piece_leave, KF_RELEASE)
BTF_KFUNCS_END(reclaim_ext_piece_kfunc_ids)

BTF_ID_LIST_SINGLE(reclaim_ext_piece_host_id, func, bpf_coro_frame_alloc_piece)

static const struct btf_kfunc_id_set reclaim_ext_piece_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &reclaim_ext_piece_kfunc_ids,
};

/* For syscall programs: the executors of pieces. */
BTF_KFUNCS_START(reclaim_ext_piece_sys_kfunc_ids)
BTF_ID_FLAGS(func, bpf_reclaim_piece_dequeue,
	     KF_CORO_DEQ | KF_ACQUIRE | KF_RET_NULL | KF_IMPLICIT_ARGS)
BTF_ID_FLAGS(func, bpf_reclaim_piece_drop, KF_RELEASE)
BTF_KFUNCS_END(reclaim_ext_piece_sys_kfunc_ids)

static const struct btf_kfunc_id_set reclaim_ext_piece_sys_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &reclaim_ext_piece_sys_kfunc_ids,
};

static const struct bpf_verifier_ops bpf_reclaim_verifier_ops = {
	.get_func_proto = bpf_base_func_proto,
	/* The folio is read through BTF and never written, so there is no btf_struct_access. */
	.is_valid_access = bpf_tracing_btf_ctx_access,
};

static int bpf_reclaim_ops_init(struct btf *btf)
{
	return 0;
}

static int bpf_reclaim_ops_init_member(const struct btf_type *t,
				       const struct btf_member *member,
				       void *kdata, const void *udata)
{
	const struct bpf_reclaim_ops *uops = udata;
	struct bpf_reclaim_ops *ops = kdata;

	switch (__btf_member_bit_offset(t, member) / 8) {
	case offsetof(struct bpf_reclaim_ops, flags):
		if (uops->flags & ~BPF_RECLAIM_OPS_F_INDIRECT)
			return -EINVAL;
		ops->flags = uops->flags;
		return 1;
	case offsetof(struct bpf_reclaim_ops, batch):
		if (uops->batch > BPF_RECLAIM_GATHER_MAX)
			return -EINVAL;
		ops->batch = uops->batch;
		return 1;
	case offsetof(struct bpf_reclaim_ops, cuts):
		if (uops->cuts > BPF_RECLAIM_CUTS_MAX)
			return -EINVAL;
		ops->cuts = uops->cuts;
		return 1;
	}
	return 0;
}

static int bpf_reclaim_ops_check_member(const struct btf_type *t,
					const struct btf_member *member,
					const struct bpf_prog *prog)
{
	return 0;
}

static int bpf_reclaim_ops_validate(void *kdata)
{
	const struct bpf_reclaim_ops *ops = kdata;

	return ops->folio ? 0 : -EINVAL;
}

/*
 * The counters of the cuts at 0, and the records of the cuts of an extension that has
 * piece(), all free. The attaching task pays for them.
 */
static int reclaim_ext_cuts_alloc(const struct bpf_reclaim_ops *ops)
{
	u32 i, nr = ops->cuts ?: RECLAIM_EXT_NR_CUTS;
	int cpu;

	for_each_possible_cpu(cpu)
		memset(per_cpu_ptr(&reclaim_ext_piece_stats, cpu), 0,
		       sizeof(struct reclaim_ext_piece_stats));
	if (!ops->piece)
		return 0;
	reclaim_ext_cuts = kvmalloc_array(nr, sizeof(*reclaim_ext_cuts), GFP_KERNEL_ACCOUNT);
	if (!reclaim_ext_cuts)
		return -ENOMEM;
	reclaim_ext_cuts_free = NULL;
	for (i = 0; i < nr; i++) {
		rcuwait_init(&reclaim_ext_cuts[i].wait);
		reclaim_ext_cut_put(&reclaim_ext_cuts[i]);
	}
	return 0;
}

/* The program of the first member of a struct_ops, which is folio(). */
static int reclaim_ext_first_prog(struct bpf_prog *prog, void *data)
{
	*(const struct bpf_prog **)data = prog;
	return 1;
}

static int bpf_reclaim_ops_reg(void *kdata, struct bpf_link *link)
{
	const struct bpf_reclaim_ops *ops = kdata;
	int err = 0, cpu, key;

	mutex_lock(&reclaim_ext_mutex);
	if (rcu_access_pointer(reclaim_ext_ops)) {
		err = -EBUSY;
		goto out;
	}
	/* The counters are the extension's. Nothing counts while none is attached. */
	for_each_possible_cpu(cpu)
		memset(per_cpu_ptr(&reclaim_ext_stats, cpu), 0, sizeof(struct reclaim_ext_stats));
	bpf_struct_ops_for_each_prog(kdata, reclaim_ext_first_prog, &reclaim_ext_prog);
	/*
	 * A program that takes frames has its slots, allocated here in the attaching task.
	 * The reserve zeroes them. So nobody waits for a folio in a slot that is free, and an
	 * enqueue has nothing to set for it: a scanning task names itself in its slots only
	 * while it sleeps at its join, see reclaim_ext_join().
	 */
	if (reclaim_ext_prog->aux->coro_classes & BIT(0)) {
		reclaim_ext_slots = bpf_coro_reserve_new(RECLAIM_EXT_NR_SLOTS, RECLAIM_EXT_SLOT);
		if (!reclaim_ext_slots) {
			err = -ENOMEM;
			goto out;
		}
	}
	/* An extension that cuts folios has its records, allocated here as well. */
	err = reclaim_ext_cuts_alloc(ops);
	if (err) {
		if (reclaim_ext_slots)
			bpf_coro_reserve_free(reclaim_ext_slots);
		reclaim_ext_slots = NULL;
		goto out;
	}
	/* All of this before a folio can enter. */
	for (key = 0; key < BPF_RECLAIM_KEYS; key++) {
		bpf_coro_instance_open(&reclaim_ext_execs[key]);
		bpf_coro_instance_open(&reclaim_ext_scans[key]);
		bpf_coro_instance_open(&reclaim_ext_pieces[key]);
	}
	WRITE_ONCE(reclaim_ext_batch, ops->batch);
	if (reclaim_ext_prog->sleepable)
		static_branch_enable(&reclaim_ext_sleeps_key);
	if (!(ops->flags & BPF_RECLAIM_OPS_F_INDIRECT)) {
		static_call_update(reclaim_ext_folio_call, reclaim_ext_prog->bpf_func);
		static_branch_enable(&reclaim_ext_direct_key);
	}
	rcu_assign_pointer(reclaim_ext_ops, ops);
	static_branch_inc(&reclaim_ext_key);
out:
	mutex_unlock(&reclaim_ext_mutex);
	return err;
}

/* Take the extension off. The caller holds reclaim_ext_mutex. */
static void reclaim_ext_detach(void)
{
	bool wait = false;
	int key;

	rcu_assign_pointer(reclaim_ext_ops, NULL);
	/* No entry runs any more, and none begins. An entry that may sleep is in the second. */
	synchronize_rcu();
	synchronize_rcu_tasks_trace();
	/*
	 * No call is opened any more. The scans that have one open close it before they
	 * return, behind the key, which stays on until they have.
	 */
	wait_var_event(&reclaim_ext_calls_open, !atomic_read(&reclaim_ext_calls_open));
	/*
	 * Every call has its folios back, so the queues are empty and stay so. The shut lets
	 * the timer and the work of each instance come to rest before the slots go.
	 */
	for (key = 0; key < BPF_RECLAIM_KEYS; key++)
		wait |= bpf_coro_instance_shut(&reclaim_ext_execs[key]);
	/*
	 * The requests that wait are handed back. The shut waits for the requests that
	 * workers have in their hands, whose scans go the kernel's way from here on.
	 */
	for (key = 0; key < BPF_RECLAIM_KEYS; key++)
		wait |= bpf_coro_instance_shut(&reclaim_ext_scans[key]);
	/* Every folio has its pieces back, so these queues are empty too. */
	for (key = 0; key < BPF_RECLAIM_KEYS; key++)
		wait |= bpf_coro_instance_shut(&reclaim_ext_pieces[key]);
	/*
	 * One grace period for the instances that ask for it, and not one for each: for a
	 * kfunc that ended a folio, a request or a piece and still runs, and for a BPF kthread
	 * that served a key and ends. The queues all sleep, so the wait of one is that of the
	 * others. An executor that gives a piece back is past the wait before the records of
	 * the cuts go.
	 */
	if (wait)
		bpf_coro_queue_synchronize(&reclaim_ext_scan);
	static_branch_dec(&reclaim_ext_key);
	WRITE_ONCE(reclaim_ext_batch, 0);
	if (static_key_enabled(&reclaim_ext_sleeps_key))
		static_branch_disable(&reclaim_ext_sleeps_key);
	if (static_key_enabled(&reclaim_ext_direct_key)) {
		static_branch_disable(&reclaim_ext_direct_key);
		static_call_update(reclaim_ext_folio_call, reclaim_ext_no_folio);
	}
	/* Every folio has ended, so every slot is back. */
	if (reclaim_ext_slots) {
		bpf_coro_reserve_free(reclaim_ext_slots);
		reclaim_ext_slots = NULL;
	}
	/* Every cut has had its join, so every record is back. */
	kvfree(reclaim_ext_cuts);
	reclaim_ext_cuts = NULL;
	reclaim_ext_cuts_free = NULL;
}

static void bpf_reclaim_ops_unreg(void *kdata, struct bpf_link *link)
{
	mutex_lock(&reclaim_ext_mutex);
	if (rcu_access_pointer(reclaim_ext_ops) == kdata)
		reclaim_ext_detach();
	mutex_unlock(&reclaim_ext_mutex);
}

static struct bpf_struct_ops bpf_bpf_reclaim_ops = {
	.verifier_ops = &bpf_reclaim_verifier_ops,
	.reg = bpf_reclaim_ops_reg,
	.unreg = bpf_reclaim_ops_unreg,
	.validate = bpf_reclaim_ops_validate,
	.init_member = bpf_reclaim_ops_init_member,
	.check_member = bpf_reclaim_ops_check_member,
	.init = bpf_reclaim_ops_init,
	.name = "bpf_reclaim_ops",
	.cfi_stubs = &__bpf_reclaim_ops_stubs,
	.owner = THIS_MODULE,
};

static int __init reclaim_ext_init(void)
{
	int ret, key;

	/*
	 * The graphs first: the verifier checks every program of a path against its graph. The
	 * path of a piece comes before the path of a folio, which opens it.
	 */
	ret = bpf_computation_graph_register(&reclaim_piece_graph);
	ret = ret ?: bpf_computation_graph_register(&reclaim_folio_graph);
	ret = ret ?: bpf_computation_graph_register(&reclaim_scan_graph);
	/* A kernel without BTF has no kfuncs for programs, and no extension. */
	if (ret == -EOPNOTSUPP)
		return 0;
	if (ret)
		return ret;
	/*
	 * The keeper gives folios back from this workqueue. Their scans wait for them, so it
	 * has a thread that runs when memory is short.
	 */
	reclaim_ext_exec.wq = alloc_workqueue("reclaim_ext", WQ_MEM_RECLAIM | WQ_UNBOUND, 0);
	if (!reclaim_ext_exec.wq)
		return -ENOMEM;
	reclaim_ext_scan.wq = reclaim_ext_exec.wq;
	reclaim_ext_piece.wq = reclaim_ext_exec.wq;
	ret = bpf_coro_queue_init(&reclaim_ext_exec);
	ret = ret ?: bpf_coro_queue_init(&reclaim_ext_scan);
	ret = ret ?: bpf_coro_queue_init(&reclaim_ext_piece);
	if (ret)
		return ret;
	for (key = 0; key < BPF_RECLAIM_KEYS; key++) {
		bpf_coro_instance_init(&reclaim_ext_execs[key], &reclaim_ext_exec);
		bpf_coro_instance_init(&reclaim_ext_scans[key], &reclaim_ext_scan);
		bpf_coro_instance_init(&reclaim_ext_pieces[key], &reclaim_ext_piece);
	}
	/* A folio lends its frame to code of the struct_ops, and the kernel resumes it there. */
	ret = ret ?: bpf_coro_register_host_type(reclaim_ext_host_id[0], BPF_RECLAIM_FRAME_ROOM,
						 false, BPF_PROG_TYPE_STRUCT_OPS);
	ret = ret ?: register_btf_kfunc_id_set(BPF_PROG_TYPE_STRUCT_OPS, &reclaim_ext_kfunc_set);
	/*
	 * The continuations of the queue "exec" run in syscall programs, so the edges of the
	 * path are there for that type too. The graph says where code may call each.
	 */
	ret = ret ?: register_btf_kfunc_id_set(BPF_PROG_TYPE_SYSCALL, &reclaim_ext_kfunc_set);
	ret = ret ?: register_btf_kfunc_id_set(BPF_PROG_TYPE_SYSCALL, &reclaim_ext_sys_kfunc_set);
	/* A request lends its frame to scan(), and a worker resumes it in a syscall program. */
	ret = ret ?: bpf_coro_register_host_type(reclaim_ext_scan_host_id[0],
						 BPF_RECLAIM_SCAN_FRAME_ROOM, false,
						 BPF_PROG_TYPE_SYSCALL);
	ret = ret ?: register_btf_kfunc_id_set(BPF_PROG_TYPE_STRUCT_OPS,
					       &reclaim_ext_scan_kfunc_set);
	ret = ret ?: register_btf_kfunc_id_set(BPF_PROG_TYPE_SYSCALL, &reclaim_ext_scan_kfunc_set);
	/* A piece lends its frame to piece(), and an executor resumes it in a syscall program. */
	ret = ret ?: bpf_coro_register_host_type(reclaim_ext_piece_host_id[0],
						 BPF_RECLAIM_PIECE_FRAME_ROOM, false,
						 BPF_PROG_TYPE_SYSCALL);
	ret = ret ?: register_btf_kfunc_id_set(BPF_PROG_TYPE_STRUCT_OPS,
					       &reclaim_ext_piece_kfunc_set);
	ret = ret ?: register_btf_kfunc_id_set(BPF_PROG_TYPE_SYSCALL, &reclaim_ext_piece_kfunc_set);
	ret = ret ?: register_btf_kfunc_id_set(BPF_PROG_TYPE_SYSCALL,
					       &reclaim_ext_piece_sys_kfunc_set);
	return ret ?: register_bpf_struct_ops(&bpf_bpf_reclaim_ops, bpf_reclaim_ops);
}
late_initcall(reclaim_ext_init);
