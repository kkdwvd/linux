// SPDX-License-Identifier: GPL-2.0
/*
 * Extensions on the path of a folio through reclaim.
 *
 * The path is the computation graph "reclaim_folio" of mm/bpf_reclaim_graph.h, which says
 * where the kernel enters the extension and what its code may do at each node. This file is
 * the kernel side of the path: the entry, the kfuncs of the edges, and the struct_ops
 * bpf_reclaim_ops.
 *
 * The entry. shrink_folio_list() enters list() once for the list of folios that its scan
 * took off an LRU, before its own loop, see reclaim_ext_list(). The entry is in the scanning
 * task: kswapd, a direct reclaimer, a task over the limit of its memcg, a writer of
 * memory.reclaim. PF_MEMALLOC is set, and no lock is held. The code takes folios off the
 * list with bpf_reclaim_next(). When it returns, the loop of the kernel takes the folios
 * that are still on the list and those that the code left to it. Then the call joins, see
 * reclaim_ext_join(). A call that could not demote some of its folios enters list() a
 * second time, with those folios as its list, and joins again.
 *
 * The stages. The kfuncs run the stages of shrink_folio_list() for a folio with the
 * functions that mm/vmscan.c has for its own loop: reclaim_list_prepare() is stage (a),
 * reclaim_folio_write_unlock() is the write of stage (c), reclaim_list_reclaim() is that
 * stage whole, and reclaim_folio_finish() with reclaim_list_account() is what the loop does
 * with a folio that a stage is done with. So the kernel's steps run for a folio of the
 * extension as they run without one.
 *
 * The state of a folio. While code of the extension has the folio, folio->lru.next names
 * a struct reclaim_ext_state. The folio is off every list then, so nothing else uses
 * folio->lru. The kfuncs find the node of the folio there, and what a stage made of it.
 *
 * One folio in line. The scanning task has one folio at a time that code of the extension
 * holds without a suspended frame, @cur of the call: the folio of list(), of a continuation
 * that the kernel resumed, or of a destroy function that it runs. bpf_reclaim_next() gives
 * no folio while the code has one. The state of a folio without a frame is in the call,
 * which has room for one. And the kernel knows which folio a frame holds that no folio
 * hosts.
 *
 * The ends. An end kfunc does the work on the folio in the task that calls it, see
 * reclaim_ext_end(). In the scanning task it also puts the folio on the lists of the call
 * and counts it. An end does not sleep, and code may call it with interrupts off. So it
 * leaves to the scanning task what it cannot do there: the write of a folio that the code
 * gives to the kernel at "prepared", which sleeps, and with interrupts off the work on a
 * folio that is freed or activated, which takes locks of mm that are not taken so. Such a
 * folio waits on a list of the call until the task is in a kfunc that may sleep or back in
 * the kernel, see reclaim_ext_later(). Only the folio that waits for its write is locked
 * there. An executor leaves the lists and the counts to the scan of the folio, and this
 * work as well, see below.
 *
 * Sleeping. bpf_reclaim_prepare(), bpf_reclaim_prepare_all() and the writes sleep, so a
 * list() that calls them is sleepable. A folio that has a write to do is locked from stage
 * (a) until its write. A fault on it waits for the lock, and the write gives way to it: a
 * folio that a task waits for is not written, and the kernel completes it where the write
 * would start, so that the task has it at once, see reclaim_ext_yields() and
 * reclaim_ext_yield(). A folio that has no write to do is not kept locked either: the
 * kernel completes it inside the kfunc that ran its stage (a), see reclaim_ext_decline().
 *
 * No lock at "written". The write leaves the folio unlocked, whatever it did with it, see
 * reclaim_folio_write_unlock() in mm/vmscan.c. The loop of the kernel has a folio in that
 * state between its write, which unlocks the folio, and the lock that it takes at once to
 * free it. Here that time is as long as the code lets the folio wait, for the join of its
 * scan in "finish" or for the scanning task after an end with interrupts off. The folio is
 * off the LRU meanwhile, and the scan has its reference to it. A task that finds the folio
 * in the swap cache locks it and maps it again without a wait. The end takes the lock if it
 * gets it at once and frees a folio that is still clean and that nothing else uses, as the
 * loop does, see reclaim_folio_finish(). It puts every other folio back on the LRU.
 *
 * Page faults. The code holds locked, unmapped folios in a task that may have an address
 * space. A fault of that task on such a folio would wait for the lock that the task holds.
 * So the code runs with page faults disabled: a read of user memory that is not there fails.
 *
 * Scans do not nest. A scan that starts in a task whose own scan is in the extension does
 * not enter the extension. The kernel's path takes its folios.
 *
 * Frames. A folio can host one coroutine frame, see bpf_coro_frame_alloc_folio(). The frame
 * is in a slot of a reserve that the attach allocates, because reclaim cannot allocate. The
 * state of the folio is in the slot from then on. The slot goes back to the reserve where
 * the folio ends.
 *
 * The batch. bpf_reclaim_prepare_enqueue() suspends the frame of a folio into the queue
 * "prepare" of its call, which is a list of slots. bpf_reclaim_prepare_all() runs stage (a)
 * for each folio that waits there, flushes the TLB once, and resumes the frames of the
 * folios that have a write to do at "prepared", inside the kfunc. The folios stay locked
 * across the flush. The kernel takes the others back, as it takes back every frame that it
 * does not resume: it runs the destroy function of the frame, whose end is
 * bpf_reclaim_finish() there, see reclaim_ext_destroy(). reclaim_ext_resume() says why the
 * kernel may run code of the extension inside a kfunc here.
 *
 * Executors. bpf_reclaim_enqueue() suspends a frame into the queue "exec" of a key, which
 * the keeper of the kernel keeps, see <linux/bpf_coro_queue.h>. The folio is off every list
 * while it is there, and folio->lru.next keeps naming its state. An executor is a task that
 * runs a syscall program which is bound to list(). In a round, see
 * bpf_reclaim_round_begin(), it takes continuations out and calls them. The continuation
 * writes the folio and ends it. The end kfunc does the work on the folio in the executor:
 * it takes the folio off the swap cache, or activates it. Then it gives the
 * folio back to its scan: it says in the slot what it did, sets @back, and wakes the
 * scanning task. The scan does the rest at its join, see reclaim_ext_back(): it counts the
 * folio and puts it on its lists. So the executors add the write and the end to a scan, and
 * the scan stays the only task that knows what it reclaimed.
 *
 * The scanning task is the only one that reads or changes the lists of its call and that
 * gives a slot back to the reserve. Once a folio is in the queue, an executor may have it,
 * so the scanning task does not look at its state before @back is set. An executor does
 * not touch the slot after it has set @back.
 *
 * The join. bpf_reclaim_join_enqueue() suspends a frame at "written" until the join of the
 * call, which resumes it in the scanning task. A frame of the scanning task waits in the
 * queue "finish" of the call. A frame of an executor comes back as every folio of an
 * executor does, with the word that it is to be resumed.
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
#include <linux/llist.h>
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
/* Read by every shrink_folio_list() call while an extension is attached. */
unsigned int reclaim_ext_batch __read_mostly;
/*
 * The extension that is attached has BPF_RECLAIM_OPS_F_WAIT. Read at the joins of the open
 * calls, so it changes only while no call is open: before the attach lets one open, and after
 * the detach has waited for every one to close.
 */
static bool reclaim_ext_join_waits __read_mostly;

static const struct bpf_reclaim_ops __rcu *reclaim_ext_ops;
static DEFINE_MUTEX(reclaim_ext_mutex);
/* The calls that are open. A detach waits for them. */
static atomic_t reclaim_ext_calls_open;

/* How a folio comes back to its scan from the executors, see reclaim_ext_back(). */
enum reclaim_ext_back {
	/* No code ended it: the keeper or a drop gave it back, or the join took it back. */
	RECLAIM_EXT_BACK_NONE,
	/* Its code ended it, and left the work on the folio to the scanning task, see @step. */
	RECLAIM_EXT_BACK_STEP,
	/* Its code ended it, and the executor did the work on the folio. */
	RECLAIM_EXT_BACK_DONE,
	/* Its code suspended it into the queue "finish". The join resumes the frame. */
	RECLAIM_EXT_BACK_RESUME,
};

/* A slot has the state of its folio, the header of the frame, the frame, and the link. */
#define RECLAIM_EXT_SLOT	320
static_assert(sizeof(struct reclaim_ext_slot) <= RECLAIM_EXT_SLOT);
/*
 * The slots that are in use at once: the folios that wait in a queue of their scan or in
 * the queue "exec", and what each CPU keeps in its cache, 16 slots. The first number is the
 * capacity that the graph gives a key of the queue "exec", see RECLAIM_EXEC_CAP. It is also
 * the most frames that one call has, see bpf_coro_frame_alloc_folio(). The scans share the
 * reserve, so a scan finds no slot while the others have them, also when no key is full.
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
	if (call && call->list.scan)
		call->list.scan->stat[item] += n;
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
	if (call->list.scan)
		call->list.scan->stat[item]++;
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

/* A folio of @call that has a frame has ended: its slot goes back. The scanning task. */
static void reclaim_ext_slot_put(struct reclaim_ext_call *call, struct reclaim_ext_slot *slot)
{
	call->nr_frames--;
	bpf_coro_reserve_put(reclaim_ext_slots, slot);
}

/* The folio of @st has ended. Its slot goes back, if it has one. */
static void reclaim_ext_state_put(struct reclaim_ext_state *st)
{
	if (reclaim_ext_framed(st))
		reclaim_ext_slot_put(st->call, container_of(st, struct reclaim_ext_slot, st));
}

static void reclaim_ext_slots_init(struct reclaim_ext_slots *q)
{
	q->first = NULL;
	q->tail = &q->first;
}

static void reclaim_ext_slots_add(struct reclaim_ext_slots *q, struct reclaim_ext_slot *slot)
{
	slot->next = NULL;
	*q->tail = slot;
	q->tail = &slot->next;
}

static struct reclaim_ext_slot *reclaim_ext_slots_pop(struct reclaim_ext_slots *q)
{
	struct reclaim_ext_slot *slot = q->first;

	if (slot) {
		q->first = slot->next;
		if (!q->first)
			q->tail = &q->first;
	}
	return slot;
}

/* The call enters the extension for the first time. Only @open was set before. */
static void reclaim_ext_call_open(struct reclaim_ext_call *call)
{
	int i;

	call->round = false;
	call->joining = false;
	call->destroying = false;
	call->resuming = false;
	call->cur = NULL;
	reclaim_ext_slots_init(&call->prepare);
	call->nr_prepare = 0;
	call->nr_frames = 0;
	reclaim_ext_slots_init(&call->queued);
	reclaim_ext_slots_init(&call->finish);
	INIT_LIST_HEAD(&call->native);
	for (i = 0; i < RECLAIM_EXT_LATER_NR; i++)
		INIT_LIST_HEAD(&call->later[i]);
	call->nr_later = 0;
	init_llist_head(&call->refused);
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
	/* list() has left no folio with the call, and the join has every folio back. */
	WARN_ON_ONCE(call->cur || call->prepare.first || call->queued.first ||
		     call->finish.first || !list_empty(&call->native) || call->nr_later ||
		     call->nr_frames || !llist_empty(&call->refused));
	current->reclaim_ext_call = NULL;
	call->open = false;
	if (atomic_dec_and_test(&reclaim_ext_calls_open))
		wake_up_var(&reclaim_ext_calls_open);
}

/*
 * Give a folio that was with the executors back to its scan. The caller has the folio: an
 * executor that ends or drops it, or the keeper.
 *
 * The scanning task is woken only if it sleeps. It names itself in the slot before it looks
 * at @back for the last time, see reclaim_ext_join_one(). So it sees @back, or it is seen here.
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
 * The keeper gives a folio back that waited in the queue "exec": its 10 s are over, or the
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
 * Does a task wait for a folio that is locked since stage (a), where its write would start?
 * Then the write gives way: the kernel activates and unlocks the folio in place of the
 * write, and the task has the folio at once. A fault maps it from the swap cache. That is
 * what the loop of the kernel gives a fault on a folio of its staged batch, which it unlocks
 * after the flush: the fault maps the folio, and stage (c) finds it mapped and activates it.
 *
 * The folio would not be written without this either. A task that waits holds a reference
 * to the folio while it sleeps, and pageout() keeps a folio that has one, see
 * reclaim_folio_write_begin(). The write would unlock the folio as well, so the task would
 * have it at the same time. This changes the rest. The folio is activated where it would
 * be kept. The kernel completes it here, so its end changes nothing. And the folio is
 * counted, BPF_RECLAIM_STAT_YIELDED, and not as one that pageout() got.
 *
 * PG_waiters is the sign. Stage (a) gives the extension no folio that has the flag, see
 * reclaim_ext_takes() in mm/vmscan.c, and the folio stays locked from there. So a flag that
 * is set here was set in between, by a task that came to wait for the lock, see
 * folio_wait_bit_common(): the folio is not under writeback, and nothing waits for another
 * bit of an anonymous folio. That is every task that needs the lock, and a fault is one of
 * them: a fault that found the folio by its swap entry, also one of get_user_pages() or of
 * khugepaged, swapoff, UFFDIO_MOVE, and ksmd for a KSM page.
 *
 * The flag says that a task came, and not that it still waits. So the count is an upper
 * bound of the folios that gave way to a task. A task that a fatal signal took out of a
 * killable wait leaves the flag behind, and such a folio gives way to nobody.
 * memory_failure() waits for the lock too. A folio that it has marked does not give way,
 * but it marks a large folio only after it has locked it once, see
 * folio_set_has_hwpoisoned(), and that wait counts.
 *
 * A task that has found the folio and does not wait yet has a reference to it and no flag.
 * pageout() does not write such a folio either, and the folio is kept: it is not counted
 * here, and the task has it when the write returns, which unlocks the folio.
 */
static bool reclaim_ext_yields(struct folio *folio)
{
	if (likely(!folio_test_waiters(folio)) || folio_contain_hwpoisoned_page(folio))
		return false;
	reclaim_ext_count(BPF_RECLAIM_STAT_YIELDED, 1);
	return true;
}

/*
 * The folio of @st gives way at a write kfunc, see reclaim_ext_yields(). The kernel
 * completes the folio here, inside the kfunc, as it completes a folio that
 * bpf_reclaim_prepare() declines for: it activates and unlocks the folio, which is what
 * stage (c) does with a folio that it does not write. So the task that waits has the folio
 * before the kfunc returns, whatever the code does next: an executor may let the frame wait
 * for the join of its scan. The kfunc is sleepable, so interrupts are on, and the
 * activation runs here and under the lock, as in stage (c).
 *
 * Nothing of the folio is left with its code but the invocation, at "written". Its end
 * accounts the folio to its scan, see reclaim_ext_end_yielded(). The call has its reference
 * to the folio until then: the folio stays, and so does the word in it that names @st.
 *
 * Returns the outcome that the kfunc reports.
 */
static u32 reclaim_ext_yield(struct reclaim_ext_state *st)
{
	struct reclaim_ext_call *call = st->call;
	struct folio *folio = st->folio;

	st->done = reclaim_folio_finish(folio, RECLAIM_STEP_ACTIVATE, call->gfp_mask, call->target,
					folio_nr_pages(folio));
	st->step = RECLAIM_STEP_DONE;
	st->yielded = true;
	st->node = F_WRITTEN;
	return BPF_RECLAIM_NOT_WRITTEN;
}

/*
 * Do the work of @step on a folio in the scanning task, and account the folio to the scan:
 * what the loop of the kernel does with a folio that a stage is done with. Returns what
 * became of the folio.
 */
static enum reclaim_done reclaim_ext_settle(struct reclaim_ext_call *call, struct folio *folio,
					    enum reclaim_step step)
{
	unsigned int nr_pages = folio_nr_pages(folio);
	enum reclaim_done done;

	done = reclaim_folio_finish(folio, step, call->gfp_mask, call->target, nr_pages);
	reclaim_list_account(call->l, folio, done, nr_pages);
	return done;
}

/*
 * The counter of an end at "written": @item, but for a folio that was to be freed and was
 * not: a task has locked it, has mapped it again, or uses it otherwise, or it is dirty
 * again. The kernel has put such a folio back.
 */
static u8 reclaim_ext_end_item(u8 item, enum reclaim_done done)
{
	if (item == BPF_RECLAIM_STAT_FREED && done != RECLAIM_DONE_FREED &&
	    done != RECLAIM_DONE_RACED)
		return BPF_RECLAIM_STAT_PUT_BACK;
	return item;
}

/*
 * Stage (c) for a folio that the code gave to the kernel at "prepared": the checks, the
 * write and the end, as the loop of the kernel does them. The folio is locked since stage
 * (a), and its TLB entries are flushed. A folio that a task waits for is activated and
 * unlocked here in place of the write, as where the code writes, see reclaim_ext_yield().
 * It sleeps.
 */
static void reclaim_ext_reclaim(struct reclaim_ext_call *call, struct folio *folio)
{
	if (reclaim_ext_yields(folio))
		reclaim_ext_settle(call, folio, RECLAIM_STEP_ACTIVATE);
	else
		reclaim_list_reclaim(call->l, folio);
}

/*
 * Does an end leave the work of @step on the folio to the scanning task? It does with
 * interrupts off, where the folio is to be freed or activated. That work takes the locks of
 * the swap cache and of the mapping, which are taken with interrupts on, and it may free a
 * batch of folios, which flushes the TLB on other CPUs. Code can have interrupts off where it
 * ends a folio: in a section of its own, and in a destroy function that the kernel runs
 * inside bpf_reclaim_next(), which list() may call in such a section. An unlock is safe
 * there, and so are the lists of the call.
 *
 * The folio is not locked while it waits for that task: both steps are those of a folio
 * that is not locked, see reclaim_ext_end_step(), and the task takes the lock where it does
 * the work.
 *
 * The test is for interrupts alone. On PREEMPT_RT those locks sleep, and so does the lock of
 * the wait queue that an unlock takes where a task waits for the folio. An end in a section
 * that has preemption off and interrupts on is not left to the scanning task there, and an
 * unlock with interrupts off is not safe.
 */
static bool reclaim_ext_end_later(enum reclaim_step step)
{
	return (step == RECLAIM_STEP_WRITTEN || step == RECLAIM_STEP_ACTIVATE_UNLOCKED) &&
	       irqs_disabled();
}

/*
 * An end leaves a folio to the scanning task, in that task. The folio waits on a list of
 * the call until the task is where it may sleep, with interrupts on: in
 * bpf_reclaim_prepare() or bpf_reclaim_prepare_all(), which are sleepable, or back in the
 * kernel, see reclaim_ext_later_run(). A folio that waits for its write is locked, as it
 * is at "prepared". No other folio is.
 */
static void reclaim_ext_later(struct reclaim_ext_call *call, struct folio *folio,
			      enum reclaim_ext_later what)
{
	list_add_tail(&folio->lru, &call->later[what]);
	call->nr_later++;
}

/* Do what the ends left to this task, see enum reclaim_ext_later. It sleeps. */
static void reclaim_ext_later_run(struct reclaim_ext_call *call)
{
	enum reclaim_done done;
	struct folio *folio;
	int what;

	if (likely(!call->nr_later))
		return;
	for (what = 0; what < RECLAIM_EXT_LATER_NR; what++) {
		while (!list_empty(&call->later[what])) {
			folio = list_first_entry(&call->later[what], struct folio, lru);
			list_del(&folio->lru);
			call->nr_later--;
			switch (what) {
			case RECLAIM_EXT_LATER_WRITE:
				reclaim_ext_reclaim(call, folio);
				break;
			case RECLAIM_EXT_LATER_FREE:
				done = reclaim_ext_settle(call, folio, RECLAIM_STEP_WRITTEN);
				reclaim_ext_count(reclaim_ext_end_item(BPF_RECLAIM_STAT_FREED,
								       done), 1);
				break;
			case RECLAIM_EXT_LATER_TAKEN:
				reclaim_ext_settle(call, folio, RECLAIM_STEP_WRITTEN);
				break;
			default:
				reclaim_ext_settle(call, folio, RECLAIM_STEP_ACTIVATE_UNLOCKED);
				break;
			}
		}
	}
}

/* Stage (b): flush the TLB entries that the unmaps of this task left pending. */
static void reclaim_ext_flush(void)
{
	if (!try_to_unmap_flush_pending())
		return;
	reclaim_ext_count(BPF_RECLAIM_STAT_FLUSHES, 1);
	try_to_unmap_flush();
}

/*
 * The step of mm/vmscan.c that an end comes to at the node of the folio. @keep and
 * @activate are what bpf_reclaim_keep() asks for. Neither is bpf_reclaim_finish().
 *
 * RECLAIM_STEP_NONE is a folio for the loop of the kernel: no stage has taken it.
 * RECLAIM_STEP_STAGE is a folio at "prepared" that goes on to stage (c).
 *
 * The folio is locked at "prepared" and nowhere else, and the steps say so. A folio that is
 * not locked is activated all the same, see RECLAIM_STEP_ACTIVATE_UNLOCKED: the kernel
 * takes the lock for that only if it gets it at once.
 */
static enum reclaim_step reclaim_ext_end_step(struct reclaim_ext_state *st, bool keep,
					      bool activate)
{
	switch (st->node) {
	case F_ISOLATED:
		if (!keep)
			return RECLAIM_STEP_NONE;
		return activate ? RECLAIM_STEP_ACTIVATE_UNLOCKED : RECLAIM_STEP_KEEP;
	case F_PREPARED:
		if (!keep)
			return RECLAIM_STEP_STAGE;
		if (!activate)
			return RECLAIM_STEP_KEEP_LOCKED;
		if (likely(!irqs_disabled()))
			return RECLAIM_STEP_ACTIVATE;
		/*
		 * The scanning task activates the folio later, see reclaim_ext_end_later(). The
		 * folio does not wait for that locked.
		 */
		folio_unlock(st->folio);
		return RECLAIM_STEP_ACTIVATE_UNLOCKED;
	default:
		break;
	}
	if (activate)
		return RECLAIM_STEP_ACTIVATE_UNLOCKED;
	if (keep)
		return RECLAIM_STEP_KEEP;
	switch (st->write) {
	case FOLIO_WRITE_CLEAN:
		/* Free it, if it is still clean and nothing else has it. */
		return RECLAIM_STEP_WRITTEN;
	case FOLIO_WRITE_ACTIVATE:
		/* The kernel activates a folio that nothing took. */
		return RECLAIM_STEP_ACTIVATE_UNLOCKED;
	default:
		return RECLAIM_STEP_KEEP;
	}
}

/*
 * An executor ends a folio. The keeper learns that the continuation is over. The executor
 * does the work of @step on the folio, but for stage (c), whose write may add to the list
 * of the scan, and for what an end does not do with interrupts off, see
 * reclaim_ext_end_later(). RECLAIM_STEP_DONE is a folio that the kernel has completed, which
 * has no work left. Then the scan of the folio gets it back, and the slot says what is left
 * to do, see reclaim_ext_back().
 */
static noinline void reclaim_ext_end_out(struct reclaim_ext_state *st, enum reclaim_step step,
					 u8 item)
{
	struct reclaim_ext_slot *slot = container_of(st, struct reclaim_ext_slot, st);
	struct reclaim_ext_call *call = st->call;
	struct folio *folio = st->folio;

	/* Only a taken link gets here: the keeper runs no code for a frame in a slot. */
	if (WARN_ON_ONCE(!bpf_coro_queue_done(&slot->link)))
		return;
	slot->item = item;
	if (step == RECLAIM_STEP_DONE) {
		slot->nr_pages = folio_nr_pages(folio);
		slot->done = st->done;
		slot->how = RECLAIM_EXT_BACK_DONE;
	} else if (step == RECLAIM_STEP_STAGE || reclaim_ext_end_later(step)) {
		slot->step = step;
		slot->how = RECLAIM_EXT_BACK_STEP;
	} else {
		/* The folio may be freed below. The call stays until its join has the folio. */
		slot->nr_pages = folio_nr_pages(folio);
		slot->done = reclaim_folio_finish(folio, step, call->gfp_mask, call->target,
						  slot->nr_pages);
		slot->item = reclaim_ext_end_item(item, slot->done);
		slot->how = RECLAIM_EXT_BACK_DONE;
	}
	/* The executor has no folio any more, see bpf_reclaim_dequeue(). */
	pagefault_enable();
	reclaim_ext_give_back(slot);
}

/*
 * Stage (a) found no write to do for the folio of @st, and the TLB is flushed. The kernel
 * completes the folio here, inside the kfunc that ran the stage: it does what the stage
 * decided, and unlocks a folio that its own loop goes on with. So nothing of the folio is
 * left with its code but the invocation, at "isolated", and nothing stays locked for as
 * long as the code keeps that. What is left to the end of the invocation is a list of the
 * scan, see reclaim_ext_end_declined(): @step says which, and @done how the folio ended.
 *
 * Stage (a) frees no folio. So a folio that ends here is kept or activated, and the call has
 * its reference to it until the end of the invocation: the folio stays, and so does the
 * word in it that names @st.
 */
static void reclaim_ext_decline(struct reclaim_ext_call *call, struct reclaim_ext_state *st)
{
	struct folio *folio = st->folio;

	switch (st->step) {
	case RECLAIM_STEP_LEAVE:
		/* The stage left it unlocked, for the loop of the kernel. */
		break;
	case RECLAIM_STEP_STAGE:
	case RECLAIM_STEP_DEMOTE:
		/* The kernel goes on with it after list() has returned, see reclaim_list_pass(). */
		folio_unlock(folio);
		break;
	default:
		st->done = reclaim_folio_finish(folio, st->step, call->gfp_mask, call->target,
						folio_nr_pages(folio));
		WARN_ON_ONCE(st->done == RECLAIM_DONE_FREED || st->done == RECLAIM_DONE_RACED);
		st->step = RECLAIM_STEP_DONE;
		break;
	}
}

/*
 * The end of a folio that bpf_reclaim_prepare() declined for, whichever end the code calls.
 * The kernel has completed the folio, see reclaim_ext_decline(). The folio goes on the list
 * of the scan that takes it from here, and the code has nothing counted for it. This
 * touches the lists of the call and nothing else, so it is safe wherever an end is called.
 */
static void reclaim_ext_end_declined(struct reclaim_ext_state *st)
{
	struct reclaim_ext_call *call = st->call;
	struct folio *folio = st->folio;
	enum reclaim_step step = st->step;
	enum reclaim_done done = st->done;

	reclaim_ext_state_put(st);
	call->cur = NULL;
	switch (step) {
	case RECLAIM_STEP_LEAVE:
		list_add(&folio->lru, &call->native);
		break;
	case RECLAIM_STEP_DONE:
		reclaim_list_account(call->l, folio, done, folio_nr_pages(folio));
		break;
	default:
		reclaim_list_pass(call->l, folio, step);
		break;
	}
}

/*
 * The end of a folio that gave way at its write, whichever end the code calls and in
 * whichever task. The kernel has completed the folio, see reclaim_ext_yield(), and the code
 * has no end counted for it. The scanning task accounts the folio to its scan, and an
 * executor gives the folio back to its scan for that. This touches the lists of the call or
 * the slot, and nothing of the folio, so it is safe wherever an end is called, also with
 * interrupts off.
 */
static void reclaim_ext_end_yielded(struct reclaim_ext_state *st)
{
	struct reclaim_ext_call *call = st->call;
	struct folio *folio = st->folio;
	enum reclaim_done done = st->done;

	if (unlikely(st->out)) {
		reclaim_ext_end_out(st, RECLAIM_STEP_DONE, BPF_RECLAIM_STAT_NR);
		return;
	}
	reclaim_ext_state_put(st);
	call->cur = NULL;
	reclaim_list_account(call->l, folio, done, folio_nr_pages(folio));
}

/*
 * Code ends a folio: bpf_reclaim_finish(), or bpf_reclaim_keep() with @keep and @activate.
 * The calling task does the work on the folio, but for what it leaves to the scanning task,
 * see reclaim_ext_later(). The scanning task also puts the folio on the lists of its call
 * and counts it, and the slot of the folio goes back to the reserve. An executor gives the
 * folio back to its scan, see reclaim_ext_end_out().
 *
 * A folio that the kernel takes back is ended by the destroy function of its frame. The
 * kernel completes such a folio from the node that it is at, whichever end the function
 * calls, and the code has nothing counted for it.
 */
static void reclaim_ext_end(struct reclaim_ext_state *st, bool keep, bool activate)
{
	struct reclaim_ext_call *call = st->call;
	/* The call is on the stack of the scanning task: an executor does not ask it this. */
	bool taken = !st->out && call->destroying;
	struct folio *folio = st->folio;
	enum reclaim_step step;
	u8 node = st->node, item;

	if (node == F_ISOLATED && st->step != RECLAIM_STEP_NONE) {
		reclaim_ext_end_declined(st);
		return;
	}
	if (unlikely(st->yielded)) {
		reclaim_ext_end_yielded(st);
		return;
	}
	keep &= !taken;
	step = reclaim_ext_end_step(st, keep, keep && activate);
	if (taken)
		item = BPF_RECLAIM_STAT_NR;
	else if (keep)
		item = BPF_RECLAIM_STAT_KEPT;
	else if (node != F_WRITTEN)
		item = BPF_RECLAIM_STAT_STAGED;
	else if (st->write == FOLIO_WRITE_CLEAN)
		item = BPF_RECLAIM_STAT_FREED;
	else
		item = BPF_RECLAIM_STAT_PUT_BACK;
	if (unlikely(st->out)) {
		reclaim_ext_end_out(st, step, item);
		return;
	}
	/* The state is not read from here on: its slot may be another folio's. */
	reclaim_ext_state_put(st);
	call->cur = NULL;
	switch (step) {
	case RECLAIM_STEP_NONE:
		/* The folio that came off the list last is first, see reclaim_list_leave(). */
		list_add(&folio->lru, &call->native);
		break;
	case RECLAIM_STEP_STAGE:
		reclaim_ext_later(call, folio, RECLAIM_EXT_LATER_WRITE);
		break;
	case RECLAIM_STEP_WRITTEN:
		if (unlikely(reclaim_ext_end_later(step))) {
			/* The task counts how the free ended when it has done it. */
			reclaim_ext_later(call, folio, taken ? RECLAIM_EXT_LATER_TAKEN :
							      RECLAIM_EXT_LATER_FREE);
			return;
		}
		item = reclaim_ext_end_item(item, reclaim_ext_settle(call, folio, step));
		break;
	default:
		/* No stage has seen a folio that the code puts back at "isolated". */
		if (node == F_ISOLATED)
			reclaim_list_scanned(call->l, folio);
		if (unlikely(reclaim_ext_end_later(step)))
			reclaim_ext_later(call, folio, RECLAIM_EXT_LATER_ACTIVATE);
		else
			reclaim_ext_settle(call, folio, step);
		break;
	}
	if (item != BPF_RECLAIM_STAT_NR)
		reclaim_ext_count(item, 1);
}

/*
 * A write kfunc is done with the folio of @st, which is at "written" now, and not locked.
 * @write says what is left to do with the folio. Returns the outcome that the kfunc
 * reports.
 */
static u32 reclaim_ext_wrote(struct reclaim_ext_state *st, enum folio_write write)
{
	st->write = write;
	st->node = F_WRITTEN;
	switch (write) {
	case FOLIO_WRITE_CLEAN:
		return BPF_RECLAIM_STORED;
	case FOLIO_WRITE_PENDING:
		return BPF_RECLAIM_WRITTEN;
	case FOLIO_WRITE_ACTIVATE:
		return BPF_RECLAIM_REFUSED;
	default:
		return BPF_RECLAIM_NOT_WRITTEN;
	}
}

/*
 * The frames that an executor suspended into the queue "finish" and that no folio hosts.
 * An executor has no call to leave them with, so a work destroys them.
 */
static LLIST_HEAD(reclaim_ext_orphans);

static void reclaim_ext_orphans_destroy(struct work_struct *work)
{
	struct llist_node *node, *next;
	void *frame;

	llist_for_each_safe(node, next, llist_reverse_order(llist_del_all(&reclaim_ext_orphans))) {
		frame = container_of(node, struct bpf_coro_frame_hdr, drop) + 1;
		/* The frame of a program that was not held is leaked, see bpf_coro_keep(). */
		if (bpf_coro_frame_hdr(frame)->doomed > 1)
			continue;
		/*
		 * The destroy function ends the folio as an executor does, and that end
		 * enables page faults, see reclaim_ext_end_out().
		 */
		pagefault_disable();
		bpf_coro_destroy(frame);
	}
}
static DECLARE_WORK(reclaim_ext_orphans_work, reclaim_ext_orphans_destroy);

/*
 * A frame cannot wait in the queue that its code suspended it into: no folio hosts it, so
 * it has no slot to wait in, or the queue takes no more. The kernel has the frame all the
 * same. It destroys the frame when the code that suspended it has returned, and the destroy
 * function ends the folio. This is the drop of the queues "prepare" and "finish".
 *
 * In the scanning task the frame waits with the call until the task is back in the kernel
 * or in a kfunc that only list() calls, see reclaim_ext_refused_destroy(). The folio that
 * the frame holds is the one that the code had in line, and no other code gets a folio
 * before the frame is destroyed. An executor has no such place, so a work destroys the
 * frame: the destroy function ends the folio as the executor would have.
 *
 * bpf_reclaim_prepare_enqueue() also refuses the frame of a folio that bpf_reclaim_prepare()
 * declined for. The kernel has completed that folio, and its frame has nothing to wait for.
 */
static noinline void reclaim_ext_refuse(void *frame)
{
	struct reclaim_ext_call *call = current->reclaim_ext_call;

	/* The program of the frame runs now. The reference is for when it has returned. */
	bpf_coro_keep(frame);
	reclaim_ext_count(BPF_RECLAIM_STAT_DESTROYED, 1);
	if (call && !call->round) {
		bpf_coro_destroy_later(frame, &call->refused);
		return;
	}
	/* The executor has no folio any more, see bpf_reclaim_dequeue(). */
	pagefault_enable();
	bpf_coro_destroy_later(frame, &reclaim_ext_orphans);
	queue_work(reclaim_ext_exec.wq, &reclaim_ext_orphans_work);
}

/*
 * Destroy the frames that could not wait in a queue of @call, see reclaim_ext_refuse(). The
 * caller is the kernel after code of the extension has returned to it, or a kfunc that only
 * list() calls: the code that suspended the frames has returned to list() then.
 *
 * One of those kfuncs is bpf_reclaim_next(), which does not sleep. So list() may call it
 * inside a section of its own: in a read section of RCU, with preemption or interrupts off,
 * with a resilient lock held. The destroy functions run inside that section. This is sound,
 * because a destroy function is verified as code that does not sleep and that begins and
 * ends with nothing held: it does what its program may do in such a section itself, and it
 * leaves the section as it found it. It cannot suspend, and it has no list, so it cannot
 * call a kfunc that runs frames. A lock of list() that it asks for again is a resilient one,
 * which fails there. And the end that it calls leaves to the scanning task what is not safe
 * with interrupts off, see reclaim_ext_end_later().
 */
static void reclaim_ext_refused_destroy(struct reclaim_ext_call *call)
{
	if (likely(llist_empty(&call->refused)))
		return;
	call->destroying = true;
	bpf_coro_destroy_list(&call->refused);
	call->destroying = false;
}

/*
 * No code ends the folio that code of this task had in line: the frame that held it was
 * not destroyed, because its program is going away. The kernel completes the folio.
 */
static noinline void reclaim_ext_take(struct reclaim_ext_call *call)
{
	call->destroying = true;
	reclaim_ext_end(call->cur, false, false);
	call->destroying = false;
}

/*
 * Code of the extension has returned to the kernel in the scanning task: list(), or a
 * continuation that the kernel resumed. It has no folio in line any more.
 */
static void reclaim_ext_returned(struct reclaim_ext_call *call)
{
	reclaim_ext_refused_destroy(call);
	if (unlikely(call->cur))
		reclaim_ext_take(call);
}

/*
 * The kernel takes a folio back whose frame is suspended, and does not resume the frame.
 * Run the destroy function of the frame. It is code of the extension: it releases what the
 * frame holds and ends the folio. The end is bpf_reclaim_finish() here, see
 * reclaim_ext_end(): the kernel's path completes the folio from the node that it is at,
 * which is the drop of the queues "prepare" and "exec".
 *
 * The destroy function was verified for the node that the folio was suspended at, in the
 * context of its queue, as code that does not sleep. The caller is the scanning task, in
 * the call that has the folio: that is the context of "prepare", and a task as "exec" asks.
 * The task is in the kernel or in bpf_reclaim_prepare_all(), where list() holds nothing,
 * see reclaim_ext_resume().
 *
 * The call is open, so the extension is attached and its program stays. bpf_coro_keep()
 * finds a reference, and bpf_coro_destroy() gives it up.
 *
 * Only the kernel's way back gets here, so nothing of this is on the way of a folio that
 * its code ends.
 */
static noinline void reclaim_ext_destroy(struct reclaim_ext_call *call,
					 struct reclaim_ext_slot *slot)
{
	void *frame = reclaim_ext_slot_frame(slot);

	slot->st.out = false;
	call->cur = &slot->st;
	call->destroying = true;
	bpf_coro_keep(frame);
	bpf_coro_destroy(frame);
	call->destroying = false;
	reclaim_ext_count(BPF_RECLAIM_STAT_DESTROYED, 1);
	/* A destroy function that did not run has not ended the folio. */
	if (unlikely(call->cur))
		reclaim_ext_take(call);
}

/*
 * Resume the frame of @slot in the scanning task, with its folio at the node that the state
 * names. The continuation may sleep. The call is open, so the extension cannot go away.
 * The continuation ends the folio or suspends it again, so the slot may be another folio's
 * when this returns.
 *
 * The caller is the join of the call, in the kernel, or bpf_reclaim_prepare_all(), which
 * list() calls. A kfunc does not run frames inside the program that calls it as a rule, see
 * "Frames in the queues of a computation graph" in kernel/bpf/coro.c. It is sound here for
 * these reasons:
 * - The context. The kfunc is sleepable, so the verifier lets list() call it only where
 *   list() may sleep: in no read section of RCU, with preemption, bottom halves and
 *   interrupts on, and with no lock held. That is what a continuation of "prepare" was
 *   verified for, code that may sleep in the scanning task.
 * - The depth. The code that is resumed cannot come back to the kfunc. The kfunc takes the
 *   list, which is an argument of list(), and the verifier lets no argument of a member wait
 *   in a frame, see coro_ref_outlives_call(). The kfuncs that take the list also check
 *   @resuming and @destroying of the call. A continuation that suspends again does so into
 *   "exec" or "finish", which nothing serves inside the kfunc.
 * - A continuation that the kernel unwinds. Its landing pads end the folio, with
 *   bpf_reclaim_finish(), and release what else the frame held, and the cancellation ends
 *   here, see __bpf_coro_run(): list() goes on behind the kfunc as after a continuation
 *   that returned. The folio is the kernel's, and the others are resumed as they would have
 *   been. bpf_reclaim_ops has no cancelled(): nothing of the extension is left to undo.
 */
static void reclaim_ext_resume(struct reclaim_ext_call *call, struct reclaim_ext_slot *slot,
			       enum bpf_reclaim_stat item)
{
	slot->st.out = false;
	call->cur = &slot->st;
	call->resuming = true;
	pagefault_disable();
	bpf_coro_run_sleepable(reclaim_ext_slot_frame(slot));
	pagefault_enable();
	call->resuming = false;
	reclaim_ext_count(item, 1);
	reclaim_ext_returned(call);
}

/*
 * Stage (a) for the folio of @st, which is at "isolated". The stage gets the folio as the
 * loop of the kernel has it: off every list, as list_del() left it.
 *
 * Returns true if the folio has a write to do. It is locked, and it is at "prepared" once
 * its TLB entries are flushed. Otherwise the state says what the kernel does with the
 * folio after the flush, see reclaim_ext_decline().
 */
static bool reclaim_ext_stage(struct reclaim_ext_call *call, struct reclaim_ext_state *st)
{
	struct folio *folio = st->folio;
	enum reclaim_step step;
	bool taken;

	folio->lru.next = LIST_POISON1;
	taken = reclaim_list_prepare(call->l, folio, &step);
	st->step = step;
	reclaim_ext_set_state(folio, st);
	return taken;
}

/**
 * reclaim_ext_list - enter the extension with the list of a shrink_folio_list() call
 * @call: the call, with @open, @list, @l, @target, @gfp_mask, @ctx and @folio_list set
 *
 * list() of the extension takes folios off the list. When it has returned, the kernel has
 * the folios that the code left to it: they are back on the list, in the order in which the
 * code took them, or with the stage of the loop that takes them next. The folios that the
 * code gave to executors or suspended until the join are with the call, see
 * reclaim_ext_join().
 *
 * A call that could not demote some of its folios comes here a second time, after its join,
 * with those folios as its list.
 *
 * The list stays as it is if no extension is attached, and in a scan that nests.
 */
void reclaim_ext_list(struct reclaim_ext_call *call)
{
	const struct bpf_reclaim_ops *ops;
	struct reclaim_ext_slot *slot;

	if (current->reclaim_ext_call && current->reclaim_ext_call != call)
		return;
	rcu_read_lock();
	ops = rcu_dereference(reclaim_ext_ops);
	/* In the read section, so that a detach finds every call that is open. */
	if (likely(ops) && !call->open)
		reclaim_ext_call_open(call);
	rcu_read_unlock();
	if (unlikely(!ops))
		return;
	/*
	 * The call is open, so the detach waits for it: the member and its program stay. The
	 * trampoline of the member has the read section that the program runs in.
	 */
	pagefault_disable();
	ops->list(&call->list);
	pagefault_enable();
	reclaim_ext_returned(call);
	/* No bpf_reclaim_prepare_all() came for these. The kernel takes them back. */
	while ((slot = reclaim_ext_slots_pop(&call->prepare)))
		reclaim_ext_destroy(call, slot);
	call->nr_prepare = 0;
	reclaim_ext_later_run(call);
	reclaim_list_leave(call->l, &call->native);
}

/*
 * How long a scan waits at its join for an executor that has a folio in its hands, before
 * it sleeps. The executor is writing the folio on another CPU, and a page is compressed in
 * less time than a task takes to sleep and wake. A start value that is not measured.
 */
#define RECLAIM_EXT_JOIN_SPIN_NS	(50 * NSEC_PER_USEC)
/*
 * How long the join of a folio's pieces waits for executors, with BPF_RECLAIM_OPS_F_WAIT,
 * before it takes back what waits: the keep time of the lock that the pieces borrow, see
 * mm/bpf_reclaim_graph.h.
 */
#define RECLAIM_EXT_PIECE_WAIT_NS	(10 * NSEC_PER_SEC)

/*
 * Find a folio of @call that is back from the executors. With @take, take back the first
 * one that no executor has taken out. Returns where the slot hangs in the list of the call.
 */
static struct reclaim_ext_slot **reclaim_ext_join_find(struct reclaim_ext_call *call, bool take)
{
	struct reclaim_ext_slot *slot, **pp;

	for (pp = &call->queued.first; (slot = *pp); pp = &slot->next) {
		if (smp_load_acquire(&slot->back))
			return pp;
		if (take && bpf_coro_queue_take_back(&slot->link)) {
			reclaim_ext_count(BPF_RECLAIM_STAT_TAKEN_BACK, 1);
			return pp;
		}
	}
	return NULL;
}

/*
 * Find a folio of @call that is back from the executors, for an extension whose join waits,
 * BPF_RECLAIM_OPS_F_WAIT. The call takes no folio back. It sleeps until the folio that it
 * gave out last is back, and does not spin: an executor takes the folios of its key first
 * in, first out, so the others of that key are back by then, and those of other keys are in
 * the hands of their executors or soon are. So the task is woken about once for each key,
 * and not for each folio, and its CPU is not spent while the executors write.
 *
 * The wait is bounded by the lease of the queue: a folio that no executor takes out comes
 * back from the keeper after 10 s, see reclaim_ext_exec_dropped(), and the join writes it as
 * one that it took back. Its key declines from then on until an executor asks it again.
 */
static struct reclaim_ext_slot **reclaim_ext_join_wait(struct reclaim_ext_call *call)
{
	struct reclaim_ext_slot *last, **pp;

	while (!(pp = reclaim_ext_join_find(call, false))) {
		/* The call has a folio out, or the join would have ended. */
		last = container_of(call->queued.tail, struct reclaim_ext_slot, next);
		/* As in reclaim_ext_join_one(): the name before the look at @back. */
		prepare_to_rcuwait(&last->wait);
		set_current_state(TASK_UNINTERRUPTIBLE);
		if (!smp_load_acquire(&last->back))
			schedule();
		finish_rcuwait(&last->wait);
	}
	return pp;
}

/*
 * Get one folio back that the call gave to executors, and take it off the list of the call.
 * A folio that no executor has taken out is taken back here, one for each call, so that the
 * executors go on with the others while this task works on it. If neither is there,
 * executors have every folio that is left in their hands. The task waits for one of them,
 * for RECLAIM_EXT_JOIN_SPIN_NS without a sleep and then asleep. Only a task that sleeps is
 * woken, see reclaim_ext_give_back(). An extension whose join waits takes nothing back, see
 * reclaim_ext_join_wait().
 *
 * The task walks the folios that are left before each sleep and after it. Those are one for
 * each continuation that an executor is running, and not what the call gave out: whatever
 * still waited in a queue was taken back above.
 */
static struct reclaim_ext_slot *reclaim_ext_join_one(struct reclaim_ext_call *call)
{
	struct reclaim_ext_slot *slot, **pp;
	u64 until;

	pp = READ_ONCE(reclaim_ext_join_waits) ? reclaim_ext_join_wait(call) :
						  reclaim_ext_join_find(call, true);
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
		for (slot = call->queued.first; slot; slot = slot->next)
			prepare_to_rcuwait(&slot->wait);
		set_current_state(TASK_UNINTERRUPTIBLE);
		pp = reclaim_ext_join_find(call, false);
		if (!pp)
			schedule();
		__set_current_state(TASK_RUNNING);
		for (slot = call->queued.first; slot; slot = slot->next)
			rcu_assign_pointer(slot->wait.task, NULL);
	}
	slot = *pp;
	*pp = slot->next;
	if (!slot->next)
		call->queued.tail = pp;
	return slot;
}

/*
 * A folio is back from the executors. Do what is left to its scan: the slot says how the
 * folio comes back, see enum reclaim_ext_back.
 */
static void reclaim_ext_back(struct reclaim_ext_call *call, struct reclaim_ext_slot *slot)
{
	struct folio *folio = slot->st.folio;
	/* What an executor did with the folio, or what it left to do, by @how. */
	enum reclaim_done done = slot->done;
	enum reclaim_step step = slot->step;
	u32 nr_pages = slot->nr_pages;
	u8 how = slot->how, item = slot->item;

	/*
	 * The executor counted for the extension what its write did. The request is this
	 * task's.
	 */
	if (slot->st.wrote)
		reclaim_ext_count_for(call, BPF_RECLAIM_STAT_WRITTEN);
	if (slot->st.yielded)
		reclaim_ext_count_for(call, BPF_RECLAIM_STAT_YIELDED);
	switch (how) {
	case RECLAIM_EXT_BACK_NONE:
		/*
		 * No code has ended the folio, so the destroy function of its frame runs. Its
		 * end leaves the folio to stage (c), see reclaim_ext_later().
		 */
		reclaim_ext_destroy(call, slot);
		return;
	case RECLAIM_EXT_BACK_RESUME:
		reclaim_ext_resume(call, slot, BPF_RECLAIM_STAT_JOINED);
		return;
	default:
		break;
	}
	/* The executor's code ended the folio. The scan counts the end and has the lists. */
	reclaim_ext_slot_put(call, slot);
	if (how == RECLAIM_EXT_BACK_DONE) {
		reclaim_list_account(call->l, folio, done, nr_pages);
	} else if (step == RECLAIM_STEP_STAGE) {
		reclaim_ext_reclaim(call, folio);
	} else {
		/* The end had interrupts off, see reclaim_ext_end_later(). */
		item = reclaim_ext_end_item(item, reclaim_ext_settle(call, folio, step));
	}
	/* A folio that gave way at its write has no end counted, see reclaim_ext_end_yielded(). */
	if (item != BPF_RECLAIM_STAT_NR)
		reclaim_ext_count(item, 1);
}

/**
 * reclaim_ext_join - the join of a shrink_folio_list() call with the folios that left it
 * @call: the call, which is open. list() has returned. The loop of the kernel has no folio
 *	left, or it joins early and has unlocked the folio that its stage works on.
 *
 * The call resumes the frames that wait in its queue "finish", at "written". And it gets
 * the folios back that it gave to executors, one at a time, see reclaim_ext_join_one(). A
 * folio that an executor ended is counted and put on the lists of the call. A folio that
 * an executor suspended into "finish" is resumed here. A folio that no code ended is
 * written here: one that no executor took out, that an executor dropped, or that the keeper
 * gave back. The destroy function of its frame runs first, see reclaim_ext_destroy(), and
 * then stage (c) takes the folio.
 *
 * A frame that is resumed here does not wait for the join again, see
 * bpf_reclaim_join_enqueue(). So every folio is resumed here once at most, and the join
 * ends.
 *
 * The loop of the kernel joins earlier where it has to wait for a folio of its own, for
 * writeback or for a discard: it does not wait while other folios stay locked, see
 * reclaim_list_unlock() in mm/vmscan.c. Those are the folios that executors have, see
 * reclaim_ext_holds(): the frames in "finish" hold folios that are not locked, and the loop
 * does not join early for them alone. The folio that it waits for is unlocked there, so
 * the join holds no folio of the loop while it writes, runs code of the extension and waits
 * for executors. The loop has folios left on its list then, and goes on with them after
 * the join. The join after the loop finds nothing to do. A call that enters list() a second
 * time joins a second time.
 */
void reclaim_ext_join(struct reclaim_ext_call *call)
{
	struct reclaim_ext_slot *slot;

	call->joining = true;
	for (;;) {
		cond_resched();
		reclaim_ext_later_run(call);
		slot = reclaim_ext_slots_pop(&call->finish);
		if (slot) {
			reclaim_ext_resume(call, slot, BPF_RECLAIM_STAT_JOINED);
			continue;
		}
		if (!call->queued.first)
			break;
		reclaim_ext_back(call, reclaim_ext_join_one(call));
	}
	call->joining = false;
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
 * came back to it, or else, with @take, one that still waits in a queue. The task takes such
 * a piece back, the last one cut first, because the executors take from the other end.
 *
 * Returns false if there is none: executors have every piece that is not done.
 */
static bool reclaim_ext_cut_store_one(struct reclaim_ext_cut *cut, bool take)
{
	struct reclaim_ext_piece *p;
	u32 i;

	for (i = 0; i < cut->nr; i++) {
		p = &cut->pieces[i];
		if (smp_load_acquire(&p->state) == RECLAIM_EXT_PIECE_HERE)
			goto store;
	}
	if (!take)
		return false;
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
 * An extension whose join waits, BPF_RECLAIM_OPS_F_WAIT, takes no piece back for
 * RECLAIM_EXT_PIECE_WAIT_NS from here, and waits for the executors to store every piece that
 * they were given. The queue "pieces" has no lease of its own, so this is the bound: then
 * the task takes back as by default.
 *
 * It sleeps. Returns what the write left, as reclaim_folio_write_unlock() does: the folio
 * is not locked any more. Every piece has ended by then, so nothing is stored under a lock
 * that the folio has given up.
 */
static enum folio_write reclaim_ext_cut_join(struct reclaim_ext_cut *cut, struct swap_io_ctx *ctx)
{
	u64 due = READ_ONCE(reclaim_ext_join_waits) ? local_clock() + RECLAIM_EXT_PIECE_WAIT_NS : 0;
	u32 left, out, now;
	u64 until = 0;
	bool stored;

	for (;;) {
		if (reclaim_ext_cut_store_one(cut, !due || local_clock() >= due)) {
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
		if (reclaim_ext_cut_left(cut, &now) == out && now == out) {
			if (!due)
				schedule();
			else if (local_clock() < due)
				schedule_timeout(nsecs_to_jiffies(due - local_clock()) + 1);
		}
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
#ifdef CONFIG_MEMCG
	css_get(&memcg->css);
#endif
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
#ifdef CONFIG_MEMCG
	css_put(&req->scan.memcg->css);
#endif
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
 * slot free or the call of the folio has RECLAIM_EXEC_CAP frames, which
 * BPF_RECLAIM_STAT_NO_SLOT counts, or if the extension that is attached has no reserve,
 * because none of its members takes a frame. The code goes on without a frame then. Only a
 * list that is longer than RECLAIM_EXEC_CAP folios takes a call to that many frames, which
 * is a list of reclaim_pages(). A destroy function that the kernel runs for a folio which
 * has a frame gets NULL as well.
 */
__bpf_kfunc void *bpf_coro_frame_alloc_folio(u64 size__k, struct folio *folio__coro_host,
					     struct bpf_prog_aux *aux)
{
	struct reclaim_ext_state *st = reclaim_ext_state(folio__coro_host);
	struct bpf_coro_reserve *slots = reclaim_ext_slots;
	struct reclaim_ext_call *call = st->call;
	struct reclaim_ext_slot *slot;
	void *frame;

	/* A folio without a frame is the one that the scanning task has in line. */
	if (!slots || reclaim_ext_framed(st))
		return NULL;
	/*
	 * A call has RECLAIM_EXEC_CAP frames at most. Only a frame that a folio hosts waits
	 * in a queue of the call, so no such queue ever has more: this is what the capacity
	 * of "finish" in the graph states. The lists of the LRU and of a request have
	 * BPF_RECLAIM_LIST_MAX folios at most and do not get here. A list of reclaim_pages()
	 * can: it has every folio that its caller isolated on a node, which for DAMON is a
	 * whole region, see damon_pa_pageout(), and list() may let each of them wait for the
	 * join.
	 */
	slot = call->nr_frames < RECLAIM_EXEC_CAP ? bpf_coro_reserve_take(slots) : NULL;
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
	call->cur = &slot->st;
	call->nr_frames++;
	reclaim_ext_count(BPF_RECLAIM_STAT_FRAMES, 1);
	return frame;
}

/**
 * bpf_reclaim_next - take the next folio off the list of a scan
 * @list: the list, as list() got it
 *
 * The folio is the one that the loop of the kernel would take next. It is a new invocation
 * of the path at "isolated": off the LRU and off the list, and not locked.
 *
 * The code has one folio in line at a time. It ends the folio or suspends the frame that
 * holds it before it takes the next one.
 *
 * The kernel destroys here the frames that bpf_reclaim_prepare_enqueue() and
 * bpf_reclaim_join_enqueue() did not let wait, see BPF_RECLAIM_STAT_DESTROYED: the destroy
 * function of each runs inside this kfunc, and inside whatever section list() calls it in.
 *
 * Returns the folio. Returns NULL if the list has no more, and while the code still has
 * the folio that it took before.
 */
__bpf_kfunc struct folio *bpf_reclaim_next(struct bpf_reclaim_list *list)
{
	struct reclaim_ext_call *call = container_of(list, struct reclaim_ext_call, list);
	struct reclaim_ext_state *st = &call->here;
	struct folio *folio;

	/* Only list() has the list, see reclaim_ext_resume(). */
	if (WARN_ON_ONCE(call->resuming || call->destroying))
		return NULL;
	/* The code that suspended these has returned to list(), which calls this. */
	reclaim_ext_refused_destroy(call);
	if (call->cur)
		return NULL;
	folio = reclaim_list_next(call->l);
	if (!folio)
		return NULL;
	*st = (struct reclaim_ext_state){ .folio = folio, .call = call, .node = F_ISOLATED };
	reclaim_ext_set_state(folio, st);
	call->cur = st;
	reclaim_ext_count(BPF_RECLAIM_STAT_ENTRIES, 1);
	return folio;
}

/**
 * bpf_reclaim_prepare - run stages (a) and (b) for one folio
 * @folio: the folio, at "isolated", in the scanning task
 *
 * The kernel locks the folio, decides about it, adds it to the swap cache and unmaps it,
 * as stage (a) of shrink_folio_list() does. Then it flushes the TLB entries that the unmap
 * left pending. A program that calls this for every folio has one flush for each folio
 * that was mapped. It sleeps.
 *
 * Returns true if the folio has a write to do. It is at "prepared" then: locked, in the
 * swap cache, unmapped, flushed and dirty. Returns false for every other folio: the kernel
 * has decided what becomes of it, or leaves it to its own loop, which waits where this
 * stage does not, or a task waits for it already. The kernel completes such a folio before
 * the kfunc returns: it does what it decided, and the folio is not locked any more. The
 * code still has the invocation, at "isolated", and ends it with bpf_reclaim_finish(). That
 * end, a bpf_reclaim_keep(), another call of this kfunc and a
 * bpf_reclaim_prepare_enqueue() change nothing for the folio.
 */
__bpf_kfunc bool bpf_reclaim_prepare(struct folio *folio)
{
	struct reclaim_ext_state *st = reclaim_ext_state(folio);
	struct reclaim_ext_call *call = st->call;
	bool taken;

	/* The task may sleep here, so the folios that the ends left to it get their turn. */
	reclaim_ext_later_run(call);
	/* Stage (a) has run for the folio, and found no write to do. */
	if (st->step != RECLAIM_STEP_NONE)
		return false;
	taken = reclaim_ext_stage(call, st);
	reclaim_ext_flush();
	if (!taken) {
		reclaim_ext_decline(call, st);
		reclaim_ext_count(BPF_RECLAIM_STAT_UNPREPARED, 1);
		return false;
	}
	st->node = F_PREPARED;
	reclaim_ext_count(BPF_RECLAIM_STAT_PREPARED, 1);
	return true;
}

/**
 * bpf_reclaim_prepare_enqueue - wait for stages (a) and (b) of the folios of the list
 * @frame__coro_suspend: the frame of a folio at "isolated", with the folio in it. It has a
 *	destroy function.
 *
 * The frame waits in the queue "prepare" of the list that the folio came off.
 * bpf_reclaim_prepare_all() runs stage (a) for every folio that waits there and flushes
 * the TLB once for all of them. Then it resumes the frame in the scanning task, at
 * "prepared", if the folio has a write to do. The continuation may sleep.
 *
 * The kernel takes back a folio that has no write to do after its stage (a), and one that
 * still waits when list() returns. It runs the destroy function of the frame in the
 * scanning task, with the folio at "isolated", and completes the folio as its own path
 * does. The destroy function ends the folio, and the end is bpf_reclaim_finish() there.
 * BPF_RECLAIM_STAT_DESTROYED counts these.
 *
 * The kernel has the frame from here on, and the call does not decline. A frame that no
 * folio hosts has no slot to wait in, the queue takes BPF_RECLAIM_PREPARE_MAX folios, and
 * a folio that bpf_reclaim_prepare() declined for has nothing to wait for. The kernel
 * takes such a folio back in the same way when the code that suspended it has returned to
 * list(), and its own loop takes the folio.
 */
__bpf_kfunc void bpf_reclaim_prepare_enqueue(void *frame__coro_suspend)
{
	struct reclaim_ext_slot *slot = reclaim_ext_frame_slot(frame__coro_suspend);
	struct reclaim_ext_call *call;

	if (unlikely(!slot || slot->st.step != RECLAIM_STEP_NONE ||
		     slot->st.call->nr_prepare == BPF_RECLAIM_PREPARE_MAX)) {
		reclaim_ext_refuse(frame__coro_suspend);
		return;
	}
	call = slot->st.call;
	reclaim_ext_slots_add(&call->prepare, slot);
	call->nr_prepare++;
	call->cur = NULL;
}

/**
 * bpf_reclaim_prepare_all - run stages (a) and (b) for the folios that wait for them
 * @list: the list, as list() got it
 *
 * The kernel runs stage (a) for every folio that waits in the queue "prepare" of the list,
 * in the order in which they came, see bpf_reclaim_prepare_enqueue(). Then it flushes the
 * TLB once for all of them. So the number of folios that the code lets wait before it
 * calls this is the batch of the flush. The folios stay locked from their stage (a) on.
 *
 * Then the kernel completes the folios that have no write to do and takes them back, see
 * bpf_reclaim_prepare_enqueue(), and resumes the frame of each of the others at
 * "prepared", in that order, in this task, before the kfunc returns. The code that it
 * resumes has no list, so it cannot call this again, see reclaim_ext_resume(). A
 * continuation that the kernel unwinds has ended its folio in its landing pads: the kfunc
 * goes on with the next one, and list() goes on behind the kfunc. It sleeps.
 *
 * Returns the number of frames that it resumed.
 */
__bpf_kfunc u32 bpf_reclaim_prepare_all(struct bpf_reclaim_list *list)
{
	struct reclaim_ext_call *call = container_of(list, struct reclaim_ext_call, list);
	struct reclaim_ext_slot *slot, *next, *taken = NULL, **tail = &taken;
	struct reclaim_ext_state *cur;
	u32 nr = 0, nr_taken = 0;

	/* Only list() has the list, see reclaim_ext_resume(). */
	if (WARN_ON_ONCE(call->resuming || call->destroying))
		return 0;
	/* The code that suspended these has returned to list(), which calls this. */
	reclaim_ext_refused_destroy(call);
	reclaim_ext_later_run(call);
	slot = call->prepare.first;
	if (!slot)
		return 0;
	reclaim_ext_slots_init(&call->prepare);
	call->nr_prepare = 0;
	/* list() may have a folio in line. The folios below take its place, one at a time. */
	cur = call->cur;
	/* No stage has run for a folio that waits here, see bpf_reclaim_prepare_enqueue(). */
	for (next = slot; next; next = next->next) {
		cond_resched();
		nr++;
		if (reclaim_ext_stage(call, &next->st)) {
			next->st.node = F_PREPARED;
			nr_taken++;
		}
	}
	reclaim_ext_flush();
	reclaim_ext_count(BPF_RECLAIM_STAT_PREPARED, nr_taken);
	reclaim_ext_count(BPF_RECLAIM_STAT_UNPREPARED, nr - nr_taken);
	/*
	 * The folios with no write to do go back to the kernel first, so that none of them
	 * stays locked while the others are written. The kernel completes each, and the
	 * destroy function of its frame ends what is left, the invocation.
	 */
	for (; slot; slot = next) {
		next = slot->next;
		if (slot->st.node == F_PREPARED) {
			*tail = slot;
			tail = &slot->next;
		} else {
			reclaim_ext_decline(call, &slot->st);
			reclaim_ext_destroy(call, slot);
		}
	}
	*tail = NULL;
	for (slot = taken; slot; slot = next) {
		/* The continuation ends or suspends the folio: the slot is not this list's then. */
		next = slot->next;
		reclaim_ext_resume(call, slot, BPF_RECLAIM_STAT_RESUMED);
		reclaim_ext_later_run(call);
	}
	call->cur = cur;
	return nr_taken;
}

/**
 * bpf_reclaim_join_enqueue - wait for the join of the scan of a folio
 * @frame__coro_suspend: the frame of a folio at "written", with the folio in it. It has a
 *	destroy function.
 *
 * The frame waits in the queue "finish". The scan of the folio resumes it at its join, in
 * the scanning task, at "written". The join is after list() has returned: when the loop of
 * the kernel has run, or earlier where that loop has to wait, see reclaim_ext_join(). The
 * continuation may sleep. Any task that has the folio calls this: an executor, whose folio
 * goes back to its scan with it, or the scanning task.
 *
 * The kernel has the frame from here on, and the call does not decline. A frame that no
 * folio hosts has no slot to wait in, and a frame that the join resumed does not wait for
 * the join again. The kernel destroys such a frame when the code that suspended it has
 * returned: it runs the destroy function, with the folio at "written", which ends the
 * folio. BPF_RECLAIM_STAT_DESTROYED counts these.
 *
 * No folio is locked while its frame waits here: a write leaves its folio unlocked, see
 * bpf_reclaim_write(). The folio is off the LRU, and the scan has its reference to it. A
 * task that needs the folio meanwhile locks it and maps it again from the swap cache, and
 * the continuation finds it so: its bpf_reclaim_finish() puts such a folio back on the LRU.
 *
 * The frame of a folio that gave way at its write waits as every other, and the join
 * resumes it. The kernel has completed that folio, see bpf_reclaim_write().
 * bpf_reclaim_prepare_enqueue() refuses the frame of a folio that the kernel has completed,
 * and this kfunc does not, by one rule: a queue takes such a frame if the folio is at the
 * node that the queue resumes at. "prepare" resumes at "prepared", where a folio with no
 * write to do never is. "finish" resumes at "written", where this folio is.
 */
__bpf_kfunc void bpf_reclaim_join_enqueue(void *frame__coro_suspend)
{
	struct reclaim_ext_slot *slot = reclaim_ext_frame_slot(frame__coro_suspend);
	struct reclaim_ext_call *call;

	if (unlikely(!slot)) {
		reclaim_ext_refuse(frame__coro_suspend);
		return;
	}
	if (slot->st.out) {
		/* An executor. Only a taken link gets here, as in reclaim_ext_end_out(). */
		if (WARN_ON_ONCE(!bpf_coro_queue_done(&slot->link)))
			return;
		slot->how = RECLAIM_EXT_BACK_RESUME;
		/* The executor has no folio any more, see bpf_reclaim_dequeue(). */
		pagefault_enable();
		reclaim_ext_give_back(slot);
		return;
	}
	call = slot->st.call;
	if (unlikely(call->joining)) {
		reclaim_ext_refuse(frame__coro_suspend);
		return;
	}
	reclaim_ext_slots_add(&call->finish, slot);
	call->cur = NULL;
}

/**
 * bpf_reclaim_enqueue - give a folio to the executors of a key
 * @frame__coro_offer: the frame of a folio at "prepared", with the folio in it
 * @key: the key, below BPF_RECLAIM_KEYS
 * @aux: the program
 *
 * The frame waits in the queue "exec" of @key. An executor takes its continuation out with
 * bpf_reclaim_dequeue() and calls it at "prepared", where it writes and ends the folio. The
 * kernel does not wake anyone: the code wakes its executor, with bpf_task_wake() for one.
 *
 * The scan gets the folio back at its join when the executor has ended it, and counts it.
 * It also gets back a folio that no executor took out: at its join, where it writes the
 * folio itself, or after 10 s in the queue. After those 10 s the queue of @key declines
 * until an executor asks it for a continuation again. For a folio that comes back without
 * an end, the scanning task runs the destroy function of the frame at its join, with the
 * folio at "prepared". The destroy function ends the folio, and the end is
 * bpf_reclaim_finish() there: the kernel's path takes the folio.
 *
 * Only the scanning task calls this: in list(), or in a continuation that
 * bpf_reclaim_prepare_all() resumed.
 *
 * Returns true if the frame waits. Returns false if no folio hosts the frame, if @key is
 * out of range, or if the queue of @key does not take the folio: it has RECLAIM_EXEC_CAP
 * folios, or its executors did not serve it in time. The folio is at "prepared" as before
 * then, and the code goes on with it.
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
	/* The link is idle: the slot is new, or a queue declined it. */
	memset(&slot->link, 0, sizeof(slot->link));
	slot->back = false;
	slot->how = RECLAIM_EXT_BACK_NONE;
	/* An executor may run the continuation as soon as the frame is in the queue. */
	st->out = true;
	call->cur = NULL;
	if (bpf_coro_queue_enqueue_hosted(&reclaim_ext_execs[key], &slot->link, frame__coro_offer,
					  0, aux->prog)) {
		st->out = false;
		call->cur = st;
		reclaim_ext_count(BPF_RECLAIM_STAT_ENQUEUE_DECLINED, 1);
		return false;
	}
	reclaim_ext_slots_add(&call->queued, slot);
	reclaim_ext_count(BPF_RECLAIM_STAT_ENQUEUED, 1);
	return true;
}

/**
 * bpf_reclaim_round_begin - begin a round of an executor
 *
 * A round is the time in which a task serves the queue "exec". The task has PF_MEMALLOC in
 * it, as a scanning task has: what the writes allocate comes from the reserves, and does
 * not start a scan. The swap writes of the round are batched as those of a scan are, see
 * swap_add_folio(): a batch goes out when it has SWAP_CLUSTER_MAX folios, when the next
 * folio does not follow the last one on the device, and at once on a device that is
 * synchronous. What is left goes out when bpf_reclaim_dequeue() finds nothing and when the
 * round ends, so fewer than SWAP_CLUSTER_MAX folios wait for that. bpf_reclaim_scan_run()
 * declines in a round.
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
 * @aux: the program, which is bound to list() of the extension
 *
 * The task is in a round. It calls the continuation, which is at "prepared" and may sleep, or
 * gives it back with bpf_reclaim_drop(). Until the folio has ended or the handle is
 * dropped, the task holds a folio that may be of its own address space, locked until its
 * write, so it runs with page faults disabled, like list().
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
 * bpf_reclaim_write - write a folio out
 * @folio: the folio, at the node "prepared"
 *
 * This is pageout(): zswap or the swap device takes the folio. It may sleep. The folio is
 * at "written" afterwards.
 *
 * The folio is not locked at "written", whatever the write did. It is off the LRU, and the
 * scan has its reference to it, so the code can still name it. A task that finds the folio
 * in the swap cache meanwhile locks it and maps it again, without a wait for the end. The
 * outcome is what the kernel knows when the write returns. The end looks again: it frees
 * the folio only if it is still clean and nothing else uses it, see bpf_reclaim_finish().
 *
 * The write is part of the swap writes of the task: of the scan in the scanning task, and
 * of the round in an executor. An executor that is not in a round does not write.
 *
 * A folio that a task waits for is not written, see BPF_RECLAIM_STAT_YIELDED. The kernel
 * completes such a folio before the kfunc returns: it activates and unlocks the folio, so
 * the task has it at once, and the kfunc returns BPF_RECLAIM_NOT_WRITTEN. The code still
 * has the invocation, at "written", and ends it. That end, whichever it is, changes
 * nothing for the folio and is not counted, and neither does a
 * bpf_reclaim_join_enqueue(), whose frame waits for the join as every other.
 *
 * Returns an enum bpf_reclaim_outcome.
 */
__bpf_kfunc u32 bpf_reclaim_write(struct folio *folio)
{
	struct reclaim_ext_state *st = reclaim_ext_state(folio);
	/* The call of the scan in the scanning task, the round in an executor. */
	struct reclaim_ext_call *call = current->reclaim_ext_call;

	/* A task that waits has the folio first, also where this task would not write. */
	if (reclaim_ext_yields(folio))
		return reclaim_ext_yield(st);
	/*
	 * The folio may have been poisoned while it was locked. The kernel does not read
	 * such a folio, see stage (c) of shrink_folio_list().
	 */
	if (unlikely(!call) || folio_contain_hwpoisoned_page(folio)) {
		folio_unlock(folio);
		return reclaim_ext_wrote(st, FOLIO_WRITE_KEEP);
	}
	st->wrote = true;
	reclaim_ext_count(BPF_RECLAIM_STAT_WRITTEN, 1);
	return reclaim_ext_wrote(st, reclaim_folio_write_unlock(call->ctx, folio,
								call->folio_list));
}

/**
 * bpf_reclaim_finish - give a folio to the kernel, which runs the rest of its path
 * @folio: the folio, at any node
 *
 * At "isolated" the loop of the kernel takes the folio when list() has returned, as it
 * takes a folio that never came off the list. A folio that bpf_reclaim_prepare() declined
 * for is complete already, and this ends the invocation. At "prepared" the kernel writes
 * the folio and ends it, in the scanning task: when that task is next in a kfunc of list()
 * that may sleep or back in the kernel, and at its join for a folio of an executor. At
 * "written" the calling task does what the kernel does after its write. The folio is not
 * locked there. A folio that the write left clean is locked if that works at once, and
 * freed if it is still clean and nothing else uses it: BPF_RECLAIM_STAT_FREED. It goes back
 * on the LRU if a task has locked it, has mapped it again or holds a reference to it, or if
 * it is dirty again: BPF_RECLAIM_STAT_PUT_BACK. A folio that nothing took is activated, and
 * any other folio goes back on the LRU. A folio that gave way to a task at its write is
 * complete already, and this ends the invocation.
 *
 * The kfunc does not sleep, and code may call it with interrupts off. The work on a folio
 * that is freed or activated is the scanning task's then, as the write at "prepared" is.
 * A folio at "written" is not locked while it waits for that task, and the task ends it as
 * above.
 *
 * This is the end that a landing pad calls.
 */
__bpf_kfunc void bpf_reclaim_finish(struct folio *folio)
{
	reclaim_ext_end(reclaim_ext_state(folio), false, false);
}

/**
 * bpf_reclaim_keep - put a folio back on the LRU without reclaiming it
 * @folio: the folio, at any node
 * @how: BPF_RECLAIM_KEEP for the LRU as it is, BPF_RECLAIM_ACTIVATE for the active list.
 *	Any other value is bpf_reclaim_finish().
 *
 * The calling task does the work on the folio. A folio is locked at "prepared" and not at
 * "isolated" or "written". The kernel activates a folio that is not locked as well: the
 * folio is off the LRU, so nothing else moves it between the lists. Only the swap space of
 * the folio needs the lock. An activation frees it where swap is nearly full or the folio
 * is mlocked, and for a folio that is not locked it does so only if the kernel can lock the
 * folio at once. A folio that bpf_reclaim_prepare() declined for, or that gave way to a
 * task at its write, is complete already, as the kernel decided there, and this ends the
 * invocation. With interrupts off the scanning task activates the folio, see
 * bpf_reclaim_finish(), and the folio is not locked while it waits for that.
 */
__bpf_kfunc void bpf_reclaim_keep(struct folio *folio, u32 how)
{
	reclaim_ext_end(reclaim_ext_state(folio),
			how == BPF_RECLAIM_KEEP || how == BPF_RECLAIM_ACTIVATE,
			how == BPF_RECLAIM_ACTIVATE);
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

	/* The folio is off the LRU, and the read section keeps its memcg. */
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
 * request asks for. It sleeps. The lists that the scan takes off the LRU enter list() of
 * the extension that is attached, in this task. The request counts what its scan does, see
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
 * @folio: the folio, at "prepared", in the scanning task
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
 * A folio that the kernel does not cut is written whole, as bpf_reclaim_write() writes it,
 * or not written, as there: it has fewer than two pieces of BPF_RECLAIM_PIECE_MIN pages,
 * @nr is below 2, zswap is off, the extension has no piece() or is going away, a page of
 * the folio is poisoned, a task waits for the folio, or no record is free, see
 * bpf_reclaim_ops.cuts. A folio whose write ends before the store has
 * no pieces either: it was clean, all zero or pinned, or zswap did not take it and it went
 * to the swap device whole. piece() is not entered for these.
 *
 * Only the scanning task calls this, in list() or in a continuation that
 * bpf_reclaim_prepare_all() resumed. It may sleep. The folio is at "written" afterwards,
 * and not locked, as after bpf_reclaim_write().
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
	/* bpf_reclaim_write() has what is said to a folio that is poisoned or that yields. */
	if (nr < 2 || !ops || !ops->piece || !zswap_is_enabled() ||
	    !folio_test_swapcache(folio) || folio_contain_hwpoisoned_page(folio) ||
	    folio_test_waiters(folio) || WARN_ON_ONCE(current->reclaim_ext_call != call))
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
	st->wrote = true;
	reclaim_ext_count(BPF_RECLAIM_STAT_WRITTEN, 1);
	return reclaim_ext_wrote(st, write);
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
 * page faults disabled, like list().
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

static void bpf_reclaim_ops__list(struct bpf_reclaim_list *list)
{
}

static void bpf_reclaim_ops__scan(struct bpf_reclaim_scan *scan__ref)
{
}

static void bpf_reclaim_ops__piece(struct bpf_reclaim_piece *piece__ref)
{
}

static struct bpf_reclaim_ops __bpf_reclaim_ops_stubs = {
	.list = bpf_reclaim_ops__list,
	.scan = bpf_reclaim_ops__scan,
	.piece = bpf_reclaim_ops__piece,
};

/*
 * The edges of the path that every task takes which has a folio: the scanning task and the
 * executors. The graph says where code may call each of them.
 */
BTF_KFUNCS_START(reclaim_ext_kfunc_ids)
BTF_ID_FLAGS(func, bpf_reclaim_finish, KF_RELEASE)
BTF_ID_FLAGS(func, bpf_reclaim_keep, KF_RELEASE)
BTF_ID_FLAGS(func, bpf_reclaim_write, KF_SLEEPABLE)
BTF_ID_FLAGS(func, bpf_reclaim_cgroup_id)
BTF_ID_FLAGS(func, bpf_reclaim_nr_pages)
BTF_ID_FLAGS(func, bpf_coro_frame_alloc_folio, KF_ACQUIRE | KF_RET_NULL | KF_IMPLICIT_ARGS)
BTF_ID_FLAGS(func, bpf_reclaim_enqueue, KF_CORO_ENQ | KF_IMPLICIT_ARGS)
BTF_ID_FLAGS(func, bpf_reclaim_join_enqueue, KF_CORO_ENQ)
BTF_KFUNCS_END(reclaim_ext_kfunc_ids)

BTF_ID_LIST_SINGLE(reclaim_ext_host_id, func, bpf_coro_frame_alloc_folio)

/*
 * What list() does with its list and with a folio at "isolated". These are for code of the
 * struct_ops alone: a syscall program, and with it an executor and a continuation of the
 * queue "exec", does not call them. Two of them sleep, so a list() that prepares is
 * sleepable.
 */
BTF_KFUNCS_START(reclaim_ext_list_kfunc_ids)
BTF_ID_FLAGS(func, bpf_reclaim_next, KF_ACQUIRE | KF_RET_NULL)
BTF_ID_FLAGS(func, bpf_reclaim_prepare, KF_SLEEPABLE)
BTF_ID_FLAGS(func, bpf_reclaim_prepare_enqueue, KF_CORO_ENQ)
BTF_ID_FLAGS(func, bpf_reclaim_prepare_all, KF_SLEEPABLE)
BTF_KFUNCS_END(reclaim_ext_list_kfunc_ids)

static const struct btf_kfunc_id_set reclaim_ext_list_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &reclaim_ext_list_kfunc_ids,
};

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
	/* The flags of struct bpf_reclaim_ops in the BTF of the kernel, for programs. */
	BTF_TYPE_EMIT_ENUM(BPF_RECLAIM_OPS_F_WAIT);
	return 0;
}

static int bpf_reclaim_ops_init_member(const struct btf_type *t,
				       const struct btf_member *member,
				       void *kdata, const void *udata)
{
	const struct bpf_reclaim_ops *uops = udata;
	struct bpf_reclaim_ops *ops = kdata;

	switch (__btf_member_bit_offset(t, member) / 8) {
	case offsetof(struct bpf_reclaim_ops, batch):
		if (uops->batch > BPF_RECLAIM_LIST_MAX)
			return -EINVAL;
		ops->batch = uops->batch;
		return 1;
	case offsetof(struct bpf_reclaim_ops, cuts):
		if (uops->cuts > BPF_RECLAIM_CUTS_MAX)
			return -EINVAL;
		ops->cuts = uops->cuts;
		return 1;
	case offsetof(struct bpf_reclaim_ops, flags):
		if (uops->flags & ~BPF_RECLAIM_OPS_F_WAIT)
			return -EINVAL;
		ops->flags = uops->flags;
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

	return ops->list ? 0 : -EINVAL;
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

/*
 * Does a member of the struct_ops take a frame from a host? The verifier notes that for
 * the program, in whichever function of it the frame is taken, see
 * bpf_coro_frames_hosted().
 */
static int reclaim_ext_prog_frames(struct bpf_prog *prog, void *data)
{
	*(bool *)data |= prog->aux->coro_classes & BIT(0);
	return 0;
}

static int bpf_reclaim_ops_reg(void *kdata, struct bpf_link *link)
{
	const struct bpf_reclaim_ops *ops = kdata;
	int err = 0, cpu, key;
	bool frames = false;

	mutex_lock(&reclaim_ext_mutex);
	if (rcu_access_pointer(reclaim_ext_ops)) {
		err = -EBUSY;
		goto out;
	}
	/* The counters are the extension's. Nothing counts while none is attached. */
	for_each_possible_cpu(cpu)
		memset(per_cpu_ptr(&reclaim_ext_stats, cpu), 0, sizeof(struct reclaim_ext_stats));
	/*
	 * An extension that takes frames has its slots, allocated here in the attaching task.
	 * list() is a plain function that may start a coroutine for each folio, so the frames
	 * are asked for in code that it calls, and any member counts: one that takes the
	 * frame of a request or of a piece has the slots as well.
	 *
	 * The reserve zeroes the slots. So nobody waits for a folio in a slot that is free,
	 * and an enqueue has nothing to set for it: a scanning task names itself in its slots
	 * only while it sleeps at its join, see reclaim_ext_join_one().
	 */
	bpf_struct_ops_for_each_prog(kdata, reclaim_ext_prog_frames, &frames);
	if (frames) {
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
	/* All of this before a list can enter. */
	for (key = 0; key < BPF_RECLAIM_KEYS; key++) {
		bpf_coro_instance_open(&reclaim_ext_execs[key]);
		bpf_coro_instance_open(&reclaim_ext_scans[key]);
		bpf_coro_instance_open(&reclaim_ext_pieces[key]);
	}
	WRITE_ONCE(reclaim_ext_batch, ops->batch);
	WRITE_ONCE(reclaim_ext_join_waits, ops->flags & BPF_RECLAIM_OPS_F_WAIT);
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
	/*
	 * No call is opened any more, and no scan() begins: a call is opened in a read section
	 * of RCU, and scan() runs in one of RCU Tasks Trace.
	 */
	synchronize_rcu();
	synchronize_rcu_tasks_trace();
	/*
	 * The scans that have a call open close it before they return, behind the key, which
	 * stays on until they have. list() runs in an open call.
	 */
	wait_var_event(&reclaim_ext_calls_open, !atomic_read(&reclaim_ext_calls_open));
	/* Every call has its folios back, so the work has no frame left to destroy. */
	flush_work(&reclaim_ext_orphans_work);
	/*
	 * And the queues are empty and stay so. The shut lets the timer and the work of each
	 * instance come to rest before the slots go.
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
	WRITE_ONCE(reclaim_ext_join_waits, false);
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
	ret = ret ?: register_btf_kfunc_id_set(BPF_PROG_TYPE_STRUCT_OPS,
					       &reclaim_ext_list_kfunc_set);
	/*
	 * The continuations of the queue "exec" run in syscall programs, so the edges that an
	 * executor takes are there for that type too. The graph says where code may call each.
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
