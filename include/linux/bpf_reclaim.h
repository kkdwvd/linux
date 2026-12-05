/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Extensions on the path of a folio through reclaim. mm/bpf_reclaim.c has the kernel side, and
 * mm/bpf_reclaim_graph.h has the computation graph of the path.
 */
#ifndef _LINUX_BPF_RECLAIM_H
#define _LINUX_BPF_RECLAIM_H

#include <linux/bpf_computation_graph.h>
#include <linux/bpf_coro_queue.h>
#include <linux/jump_label.h>
#include <linux/rcuwait.h>
#include <linux/types.h>

struct folio;
struct list_head;
struct mem_cgroup;
struct bpf_reclaim_piece;
struct bpf_reclaim_scan;
struct reclaim_ext_call;
struct staged_folios;
struct swap_io_ctx;
struct task_struct;

/* Why the folio is being reclaimed: what the scan is. */
enum bpf_reclaim_why {
	BPF_RECLAIM_KSWAPD,	/* kswapd */
	BPF_RECLAIM_DIRECT,	/* a direct reclaimer, global */
	BPF_RECLAIM_MEMCG,	/* the limits of a memcg: memory.high, memory.max */
	BPF_RECLAIM_PROACTIVE,	/* memory.reclaim, bpf_proactive_reclaim() */
	BPF_RECLAIM_OTHER,	/* reclaim_pages(): MADV_PAGEOUT, DAMON */
};

/* How bpf_reclaim_keep() puts the folio back. */
enum bpf_reclaim_keep_how {
	BPF_RECLAIM_KEEP,	/* on the LRU as it is */
	BPF_RECLAIM_ACTIVATE,	/* on the LRU, activated */
};

/* What bpf_reclaim_write() did. */
enum bpf_reclaim_outcome {
	/* The kernel did not write the folio, because something else uses it. It is dirty. */
	BPF_RECLAIM_NOT_WRITTEN,
	/* The write is complete and the folio is clean: zswap has it, or it was all zero. */
	BPF_RECLAIM_STORED,
	/* The folio went to the swap device. The write is under way, or the folio is dirty again. */
	BPF_RECLAIM_WRITTEN,
	/* Nothing took the folio, and it is dirty again. The kernel activates such a folio. */
	BPF_RECLAIM_REFUSED,
};

/**
 * struct bpf_reclaim_ops - the extension on the path of a folio through reclaim
 * @folio: shrink_folio_list() has unmapped an anonymous folio that it is going to write. The
 *	folio is at the node "unmapped" of the path "reclaim_folio", see
 *	mm/bpf_reclaim_graph.h. The code takes the edges of the path and ends the folio with
 *	bpf_reclaim_finish() or bpf_reclaim_keep(). It runs in the scanning task, with
 *	PF_MEMALLOC set and with page faults disabled. The member may be sleepable, and
 *	must be to call bpf_reclaim_write(). Folios of the staged batch are locked while
 *	it runs, so it should sleep in bpf_reclaim_write() only.
 * @scan: the kernel has made a request to reclaim from a memcg that is over memory.high,
 *	because a policy of the memcg answered BPF_MEMCG_HIGH_ASYNC. The request is at the
 *	node "requested" of the path "reclaim_scan". The code gives it to a worker with
 *	bpf_reclaim_scan_enqueue(), runs it with bpf_reclaim_scan_run(), or ends it with
 *	bpf_reclaim_scan_done(), which hands it back: the task reclaims as without a
 *	policy. It runs in the task that charged, on its way back to user space. The member
 *	may be sleepable, and must be to run the scan. Optional: without it every such
 *	request is handed back.
 * @flags: BPF_RECLAIM_OPS_F_INDIRECT, or 0
 * @batch: the size of a staged batch that no folio has sized with bpf_reclaim_gather(), up
 *	to BPF_RECLAIM_GATHER_MAX. 0 is the kernel's default, which is one folio. This is
 *	the batch of the folios that folio() is not asked about, as file folios and clean
 *	folios, and of those that it gives to the kernel at "unmapped". With 64 here, and
 *	64 in every bpf_reclaim_gather(), every scan has the batches of the series that
 *	brought the staged loop.
 * @piece: bpf_reclaim_write_cut() has cut a large folio, and this is one piece of it: a
 *	range of its pages to store in zswap. The piece is at the node "cut" of the path
 *	"reclaim_piece". The code gives it to an executor with bpf_reclaim_piece_enqueue(),
 *	or leaves it to the scanning task with bpf_reclaim_piece_leave(). It runs in the
 *	scanning task, inside the kfunc, once for each piece. Optional: without it
 *	bpf_reclaim_write_cut() writes every folio whole.
 * @cuts: the folios that scanning tasks have in a cut at a time, up to
 *	BPF_RECLAIM_CUTS_MAX. The attach allocates a record for each, for an extension that
 *	has piece(). 0 is the kernel's default, 16 and one for each CPU. A task that finds
 *	no record free writes its folio whole.
 */
struct bpf_reclaim_ops {
	void (*folio)(struct folio *folio, u32 why);
	void (*scan)(struct bpf_reclaim_scan *scan);
	u32 flags;
	u32 batch;
	void (*piece)(struct bpf_reclaim_piece *piece);
	u32 cuts;
};

/* Call folio() through the struct_ops member, to compare with the direct call. */
#define BPF_RECLAIM_OPS_F_INDIRECT	1

/* The largest coroutine frame that a folio hosts, see bpf_coro_frame_alloc_folio(). */
#define BPF_RECLAIM_FRAME_ROOM		192
/* And the largest one that a request to scan hosts, see bpf_coro_frame_alloc_scan(). */
#define BPF_RECLAIM_SCAN_FRAME_ROOM	64
/* The most folios that a staged batch waits for, see bpf_reclaim_gather(). */
#define BPF_RECLAIM_GATHER_MAX		1024
/* The keys of the queue "exec", see bpf_reclaim_enqueue(): 0 to BPF_RECLAIM_KEYS - 1. */
#define BPF_RECLAIM_KEYS		64
/* The fewest pages of a piece, and the most pieces of a folio, see bpf_reclaim_write_cut(). */
#define BPF_RECLAIM_PIECE_MIN		16
#define BPF_RECLAIM_PIECES_MAX		32
/* The most records of cuts that an extension asks for, see bpf_reclaim_ops.cuts. */
#define BPF_RECLAIM_CUTS_MAX		1024
/* The largest coroutine frame that a piece hosts, see bpf_coro_frame_alloc_piece(). */
#define BPF_RECLAIM_PIECE_FRAME_ROOM	56

/*
 * What bpf_reclaim_stat() counts, since the extension was attached. A flush is counted if
 * it found TLB entries to flush.
 */
enum bpf_reclaim_stat {
	/* Pages that shrink_folio_list() scanned while the extension was attached. */
	BPF_RECLAIM_STAT_SCANNED,
	BPF_RECLAIM_STAT_ENTRIES,	/* folios that entered folio() */
	/*
	 * Folios that the code ended before their write with bpf_reclaim_finish(). They joined
	 * the staged batch of their scan.
	 */
	BPF_RECLAIM_STAT_STAGED,
	BPF_RECLAIM_STAT_KEPT,		/* ended with bpf_reclaim_keep(), at any node */
	/* bpf_reclaim_flush() calls that flushed: one flush for one folio. */
	BPF_RECLAIM_STAT_FLUSHED,
	BPF_RECLAIM_STAT_WRITTEN,	/* bpf_reclaim_write() calls */
	/* Ended after the write with bpf_reclaim_finish(), clean: given to be freed. */
	BPF_RECLAIM_STAT_FREED,
	/* Ended after the write with bpf_reclaim_finish(), not clean: put back on the LRU. */
	BPF_RECLAIM_STAT_PUT_BACK,
	/*
	 * Folios that waited locked in a staged batch when it was flushed, for any reason.
	 * Divided by the flushes below, this is the size of a batch in effect.
	 */
	BPF_RECLAIM_STAT_GATHERED,
	/* Flushes of a staged batch, by what asked for them: */
	BPF_RECLAIM_STAT_FLUSHES_FULL,	/* the batch had its size: stage (b) */
	BPF_RECLAIM_STAT_FLUSHES_END,	/* the scan had no more folios: stage (b) */
	BPF_RECLAIM_STAT_FLUSHES_EARLY,	/* the kernel was about to wait, before stage (b) */
	BPF_RECLAIM_STAT_FLUSHES_KEEP,	/* bpf_reclaim_keep() at "unmapped", before stage (b) */
	BPF_RECLAIM_STAT_FRAMES,	/* frames that bpf_coro_frame_alloc_folio() gave */
	BPF_RECLAIM_STAT_NO_SLOT,	/* and those that it did not have a slot for */
	/* bpf_reclaim_gather() calls whose frame could not wait: no folio hosts it. */
	BPF_RECLAIM_STAT_GATHER_DECLINED,
	/* Continuations that the kernel resumed at "ready", after the flush of their batch. */
	BPF_RECLAIM_STAT_RESUMED,
	/*
	 * Folios that waited for the flush with a frame and were not resumed, by what stage (c)
	 * found after the flush. The kernel's path took them. This is what a batch costs that
	 * is too large.
	 */
	BPF_RECLAIM_STAT_RELOCK_FAILED,	/* another task has the folio lock: kept */
	BPF_RECLAIM_STAT_RELOCK_MAPPED,	/* a fault mapped the folio again: activated */
	BPF_RECLAIM_STAT_RELOCK_KEPT,	/* anything else: under writeback, poisoned, pinned */
	BPF_RECLAIM_STAT_ENQUEUED,	/* folios that bpf_reclaim_enqueue() gave to an executor */
	/* bpf_reclaim_enqueue() calls that declined: the queue of the key did not take the folio. */
	BPF_RECLAIM_STAT_ENQUEUE_DECLINED,
	BPF_RECLAIM_STAT_DEQUEUED,	/* continuations that bpf_reclaim_dequeue() gave out */
	BPF_RECLAIM_STAT_DROPPED,	/* and those that came back through bpf_reclaim_drop() */
	/* Folios that a scan took back at its join, because no executor had taken them out. */
	BPF_RECLAIM_STAT_TAKEN_BACK,
	/*
	 * Folios that the keeper gave back to their scan while they waited: after 20 ms, or
	 * when the BPF kthread that served their key ended. The key takes no folio then, until
	 * an executor asks it again.
	 */
	BPF_RECLAIM_STAT_EXPIRED,
	/* Requests that the kernel made at memory.high and that scan() took. */
	BPF_RECLAIM_STAT_REQUESTS,
	/* Requests that became part of one that waited for their memcg. */
	BPF_RECLAIM_STAT_REQUESTS_FOLDED,
	/*
	 * Requests that were handed back: by scan(), by a worker, by the keeper while they
	 * waited, at the detach.
	 */
	BPF_RECLAIM_STAT_REQUESTS_HANDED_BACK,
	/*
	 * Frames whose destroy function the kernel ran, because it took the folio back: those
	 * that the RELOCK_ counters, TAKEN_BACK, EXPIRED, DROPPED and GATHER_DECLINED count.
	 */
	BPF_RECLAIM_STAT_DESTROYED,
	/*
	 * Requests whose destroy function the kernel ran: a worker dropped their handle, or
	 * the keeper took them back while they waited.
	 */
	BPF_RECLAIM_STAT_REQUESTS_DESTROYED,
	/*
	 * Requests that the keeper took back while they waited: after 100 ms, or when the BPF
	 * kthread that served their key ended. The key takes no request then, until a worker
	 * asks it again.
	 */
	BPF_RECLAIM_STAT_REQUESTS_EXPIRED,
	/*
	 * The lists that the scans of requests took off an LRU, and those of them at whose
	 * end another CPU waited for the lock of the LRU. A scan holds that lock while it takes
	 * a list, for longer the longer the list is, see @list of struct bpf_reclaim_scan.
	 */
	BPF_RECLAIM_STAT_LISTS,
	BPF_RECLAIM_STAT_LISTS_CONTENDED,
	BPF_RECLAIM_STAT_NR,
};

/*
 * What bpf_reclaim_piece_stat() counts, since the extension was attached: what happens to
 * a folio of bpf_reclaim_write_cut() and to its pieces where no program is. These are apart
 * from the counters above, so that no request carries them.
 *
 * The code counts the rest in a map of its own, where it makes the call or is entered. A
 * folio that was cut enters piece() once for each piece. A piece is given to an executor
 * where bpf_reclaim_piece_enqueue() returns true, an executor takes it out with
 * bpf_reclaim_piece_dequeue(), and stores it or gives it back with a kfunc. A call of
 * bpf_reclaim_write_cut() that entered piece() for no piece and is not counted here wrote
 * the folio as bpf_reclaim_write() writes it.
 */
enum bpf_reclaim_piece_stat {
	/*
	 * Calls whose write ended before any piece: the folio needed no store, or zswap did
	 * not take it and it went to the swap device whole.
	 */
	BPF_RECLAIM_PIECE_STAT_WHOLE,
	/* Pieces that the scanning task took back at the join: no executor had taken them out. */
	BPF_RECLAIM_PIECE_STAT_TAKEN_BACK,
	/*
	 * Pieces that the keeper gave back to the scanning task before the join: the BPF
	 * kthread that served their key ended while they waited.
	 */
	BPF_RECLAIM_PIECE_STAT_EXPIRED,
	/* Pieces whose store failed. zswap has no page of their folios. */
	BPF_RECLAIM_PIECE_STAT_FAILED,
	BPF_RECLAIM_PIECE_STAT_NR,
};

/* The most folios that a request asks for in one list off the LRU, see @list below. */
#define BPF_RECLAIM_LIST_MAX		1024

/**
 * struct bpf_reclaim_scan - a request to reclaim from a memcg
 * @memcg: the memcg, which the request holds
 * @nr_to_reclaim: the pages to reclaim. A request that waits in the queue "scan" gets the
 *	pages of the next requests for its memcg added. A request that became part of one
 *	that waits has 0 here.
 * @nr_reclaimed: the pages that the scans of the request reclaimed
 * @swappiness: the swappiness of the scan, as for bpf_proactive_reclaim(). -1 is that of
 *	the memcg.
 * @list: the number of folios that the scan takes off the LRU at a time, up to
 *	BPF_RECLAIM_LIST_MAX. 0 is the default of the LRU: 32, or 64 with MGLRU. A staged
 *	batch cannot have more folios than a list, so this bounds what bpf_reclaim_gather()
 *	can ask for. A list is also no longer than what the request has left to reclaim:
 *	the scan ends where it has reclaimed @nr_to_reclaim pages, and takes no list behind
 *	that. A large folio in the last list can take it above by less than its size.
 * @stat: the counters of enum bpf_reclaim_stat, for the scans of this request alone
 *
 * The request is the invocation of the path "reclaim_scan", see mm/bpf_reclaim_graph.h.
 * A program reads the fields. The kernel writes them.
 */
struct bpf_reclaim_scan {
	struct mem_cgroup *memcg;
	unsigned long nr_to_reclaim;
	unsigned long nr_reclaimed;
	int swappiness;
	u32 list;
	u64 stat[BPF_RECLAIM_STAT_NR];
};

/**
 * struct bpf_reclaim_piece - a piece of a large folio that bpf_reclaim_write_cut() cut
 * @folio: the folio
 * @first: the first page of the piece in the folio
 * @nr: the number of pages
 * @index: the number of the piece in its folio, from 0
 * @of: the number of pieces of the folio
 *
 * The piece is the invocation of the path "reclaim_piece", see mm/bpf_reclaim_graph.h.
 * A program reads the fields. The kernel writes them.
 */
struct bpf_reclaim_piece {
	struct folio *folio;
	u32 first;
	u32 nr;
	u32 index;
	u32 of;
};

/* What shrink_folio_list() does with a folio after the code of the extension has run. */
enum reclaim_ext_verdict {
	/* The kernel's own path from here. The folio joins the staged batch. */
	RECLAIM_EXT_STAGE,
	/* Unlocked. Keep it. */
	RECLAIM_EXT_KEEP,
	/* Locked. Keep it. */
	RECLAIM_EXT_KEEP_LOCKED,
	/* Locked. Activate it. */
	RECLAIM_EXT_ACTIVATE_LOCKED,
	/* Clean and locked. Take it off its mapping and free it. */
	RECLAIM_EXT_FREE,
	/* Locked, in stage (c). Write it. */
	RECLAIM_EXT_WRITE,
	/* Locked, in stage (c). The checks of the stage decide. */
	RECLAIM_EXT_RECHECK,
	/* With an executor. The scan gets the folio back at its join. */
	RECLAIM_EXT_QUEUED,
};

/* Why a folio that waited for the flush with a frame is not resumed. */
enum reclaim_ext_lost {
	RECLAIM_EXT_LOST_LOCK,
	RECLAIM_EXT_LOST_MAPPED,
	RECLAIM_EXT_LOST_KEPT,
};

/* Why shrink_folio_list() flushes its staged batch. */
enum reclaim_ext_flush {
	RECLAIM_EXT_FLUSH_FULL,		/* the batch has its size */
	RECLAIM_EXT_FLUSH_END,		/* the scan has no more folios */
	RECLAIM_EXT_FLUSH_EARLY,	/* the kernel is about to wait: writeback, a discard */
	RECLAIM_EXT_FLUSH_KFUNC,	/* bpf_reclaim_flush() */
	RECLAIM_EXT_FLUSH_KEEP,		/* bpf_reclaim_keep() of a folio that was not flushed */
};

/**
 * struct reclaim_ext_state - what the kernel knows about a folio that the extension has
 * @folio: the folio
 * @call: the shrink_folio_list() call that isolated it
 * @refused: in the place of @call while @end is RECLAIM_EXT_END_REFUSED: the frame that
 *	bpf_reclaim_gather() took and that cannot wait in the staged batch. The scanning
 *	task destroys it when folio() has returned, and puts @call back first.
 * @node: the node of the path that the folio is at, see mm/bpf_reclaim_graph.h
 * @end: how the code ended the folio, an enum reclaim_ext_end. 0 while the code has it.
 * @write: what bpf_reclaim_write() left, an enum folio_write. Valid at the node "written".
 * @unmapped: this scan unmapped the folio, so TLB entries of it may wait for the flush
 * @k: the size of the staged batch that bpf_reclaim_gather() asked for
 * @key: the key of the queue "exec" that the folio went into
 * @out: the folio is with the executors: in the queue "exec", or in the hands of one
 *
 * folio->lru.next names the state while code of the extension has the folio. The state is
 * in the call for a folio without a frame, and in the slot of the frame otherwise.
 */
struct reclaim_ext_state {
	struct folio *folio;
	union {
		struct reclaim_ext_call *call;
		void *refused;
	};
	u8 node;
	u8 end;
	u8 write;
	bool unmapped;
	u16 k;
	u8 key;
	bool out;
};

/**
 * struct reclaim_ext_slot - a folio with a coroutine frame
 * @st: the state of the folio
 * @next: the next folio that waits with a frame for the flush of the staged batch, or the
 *	next one that its scan waits for at its join
 * @frame: the header of the frame and the frame, see bpf_coro_frame_alloc_folio()
 * @link: the place of the folio in the queue "exec"
 * @wait: the scanning task, while it sleeps at its join or is about to. Whoever gives the
 *	folio back wakes the task that it finds here, see reclaim_ext_give_back(). Nobody
 *	is here while the slot is free.
 * @back: the executors have given the folio back to its scan. The scan reads it.
 *
 * The slots are a reserve that the attach allocates, because reclaim cannot allocate.
 * @link and @back are behind the frame, so that a folio which stays in its scanning task
 * has its state and the start of its frame next to each other, and leaves the rest alone.
 */
struct reclaim_ext_slot {
	struct reclaim_ext_state st;
	struct reclaim_ext_slot *next;
	u64 frame[(BPF_CORO_FRAME_HDR + BPF_RECLAIM_FRAME_ROOM) / sizeof(u64)];
	struct bpf_coro_link link;
	struct rcuwait wait;
	bool back;
};

/**
 * struct reclaim_ext_call - one shrink_folio_list() call that entered the extension
 * @open: the call has entered the extension. current->reclaim_ext_call names it.
 * @why: what the scan is, an enum bpf_reclaim_why
 * @target: the memcg that the scan reclaims for, or NULL
 * @staged: the staged batch of the call
 * @ctx: the swap writes of the call
 * @folio_list: the list of the call, which takes the parts of a folio that a write splits
 * @here: the folio that is in folio() now, if it has no frame
 * @gathered: the folios that wait with a frame for the flush of the staged batch, first in,
 *	first out. The folios are on the lists of the batch, in the same order.
 * @gathered_tail: where the next one goes
 * @scan: the request that the scan runs for, or NULL
 * @queued: the folios that the call gave to executors and has not got back, in the order
 *	in which it gave them. Only the scanning task uses the list.
 * @queued_tail: where the next one goes
 * @enqueued: bpf_reclaim_enqueue() gave the folio that is in the code of the extension to an
 *	executor. The scanning task does not look at the folio again before its join.
 * @round: this is the round of an executor, see bpf_reclaim_round_begin(). Only @ctx is
 *	used.
 *
 * It is on the stack of the scanning task.
 */
struct reclaim_ext_call {
	bool open;
	bool enqueued;
	bool round;
	u32 why;
	struct mem_cgroup *target;
	struct staged_folios *staged;
	struct swap_io_ctx *ctx;
	struct list_head *folio_list;
	struct reclaim_ext_state here;
	struct reclaim_ext_slot *gathered;
	struct reclaim_ext_slot **gathered_tail;
	struct bpf_reclaim_scan *scan;
	struct reclaim_ext_slot *queued;
	struct reclaim_ext_slot **queued_tail;
};

/* mm/vmscan.c asks RECLAIM_EXT before it names any of this. */
#define RECLAIM_EXT	(IS_ENABLED(CONFIG_BPF_SYSCALL) && IS_ENABLED(CONFIG_BPF_JIT) &&	\
			 IS_ENABLED(CONFIG_SWAP))
DECLARE_STATIC_KEY_FALSE(reclaim_ext_key);

/* Is an extension attached? */
static inline bool reclaim_ext_on(void)
{
	return RECLAIM_EXT && static_branch_unlikely(&reclaim_ext_key);
}

/*
 * The key of the path "reclaim_scan". The core has it on while a program is loaded that makes
 * a request to scan or serves one.
 */
DECLARE_BPF_COMPUTE_KEY(reclaim_scan);

/* Can a scan run for a request? */
static inline bool reclaim_scan_on(void)
{
	return RECLAIM_EXT && bpf_compute_path_active(reclaim_scan);
}

/* @batch of the extension that is attached, or 0. */
extern unsigned int reclaim_ext_batch;

enum reclaim_ext_verdict reclaim_ext_folio(struct reclaim_ext_call *call, struct folio *folio,
					   bool unmapped);
void reclaim_ext_call_end(struct reclaim_ext_call *call, struct bpf_reclaim_scan *scan,
			  unsigned long nr_scanned);
void reclaim_ext_flushed(enum reclaim_ext_flush why, unsigned int waited);
enum reclaim_ext_verdict reclaim_ext_ready(struct reclaim_ext_call *call, struct folio *folio);
void reclaim_ext_lost(struct reclaim_ext_call *call, enum reclaim_ext_lost why);
struct folio *reclaim_ext_join(struct reclaim_ext_call *call, enum reclaim_ext_verdict *verdict);
/* In mm/vmscan.c, which has the staged batch. */
void reclaim_ext_staged_flush(struct reclaim_ext_call *call, enum reclaim_ext_flush why);
void reclaim_ext_staged_add(struct reclaim_ext_call *call, struct folio *folio, unsigned int k);
void reclaim_ext_scan_run(struct bpf_reclaim_scan *scan);
void reclaim_ext_scan_isolated(struct bpf_reclaim_scan *scan, bool contended);
bool reclaim_ext_request(struct mem_cgroup *memcg, unsigned long nr_pages);

/* Does stage (c) have a folio that waited for the flush with a frame? */
static inline bool reclaim_ext_gathered(const struct reclaim_ext_call *call,
					const struct folio *folio)
{
	return call->open && call->gathered && call->gathered->st.folio == folio;
}

/* Does the call wait for folios that it gave to executors? Its join gets them back. */
static inline bool reclaim_ext_joins(const struct reclaim_ext_call *call)
{
	return call->open && call->queued;
}

#endif /* _LINUX_BPF_RECLAIM_H */
