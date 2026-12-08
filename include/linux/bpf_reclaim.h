/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Extensions on the path of a folio through reclaim. mm/bpf_reclaim.c has the kernel side, and
 * mm/bpf_reclaim_graph.h has the computation graph of the path.
 */
#ifndef _LINUX_BPF_RECLAIM_H
#define _LINUX_BPF_RECLAIM_H

#include <linux/bpf_computation_graph.h>
#include <linux/bpf_coro_queue.h>
#include <linux/gfp_types.h>
#include <linux/jump_label.h>
#include <linux/llist.h>
#include <linux/rcuwait.h>
#include <linux/types.h>

struct folio;
struct mem_cgroup;
struct bpf_reclaim_piece;
struct bpf_reclaim_scan;
struct reclaim_ext_call;
struct reclaim_list;
struct swap_io_ctx;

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

/*
 * What bpf_reclaim_write() did. The folio is not locked afterwards, for every outcome: this
 * is what the kernel knows when the write returns, and the end of the folio looks again.
 */
enum bpf_reclaim_outcome {
	/*
	 * The kernel did not write the folio, and it is dirty. A task waits for it, which
	 * BPF_RECLAIM_STAT_YIELDED counts: the kernel has activated the folio. Or something
	 * holds a reference to it, a page of it is poisoned, or the caller is an executor
	 * outside a round: bpf_reclaim_finish() puts it back on the LRU.
	 */
	BPF_RECLAIM_NOT_WRITTEN,
	/*
	 * The write is complete and the folio is clean: zswap has it, a swap device that
	 * writes at once has it, or it was all zero. bpf_reclaim_finish() frees it, unless a
	 * task has taken it since.
	 */
	BPF_RECLAIM_STORED,
	/* The folio went to the swap device. The write is under way, or the folio is dirty again. */
	BPF_RECLAIM_WRITTEN,
	/* Nothing took the folio, and it is dirty again. The kernel activates such a folio. */
	BPF_RECLAIM_REFUSED,
};

/**
 * struct bpf_reclaim_list - a list of folios that a scan took off an LRU, as list() gets it
 * @why: what the scan is, an enum bpf_reclaim_why
 * @scan: the request that the scan runs for, or NULL
 *
 * A program reads the fields. The kernel writes them. bpf_reclaim_next() takes the folios
 * off the list.
 */
struct bpf_reclaim_list {
	u32 why;
	struct bpf_reclaim_scan *scan;
};

/**
 * struct bpf_reclaim_ops - the extension on the path of a folio through reclaim
 * @list: a scan has taken a list of folios off an LRU. The kernel calls the member once for
 *	the list, in place of its own loop over the folios, see shrink_folio_list(). The code
 *	takes folios off the list with bpf_reclaim_next(). Each is an invocation of the path
 *	"reclaim_folio" at the node "isolated", see mm/bpf_reclaim_graph.h: the code takes
 *	the edges of the path with it, and ends it or suspends it. When the member returns,
 *	the loop of the kernel takes every folio that is still on the list and every folio
 *	that the code left to it. Then the call joins: it waits for the folios that executors
 *	have. The kernel enters the member a second time for the same scan if it could not
 *	demote some of the folios: they are the list then, and the call joins again. The
 *	member runs in the scanning task, with PF_MEMALLOC set and with page faults disabled.
 *	It may be sleepable, and must be to prepare or to write a folio.
 * @scan: the kernel has made a request to reclaim from a memcg that is over memory.high,
 *	because a policy of the memcg answered BPF_MEMCG_HIGH_ASYNC. The request is at the
 *	node "requested" of the path "reclaim_scan". The code gives it to a worker with
 *	bpf_reclaim_scan_enqueue(), runs it with bpf_reclaim_scan_run(), or ends it with
 *	bpf_reclaim_scan_done(), which hands it back: the task reclaims as without a
 *	policy. It runs in the task that charged, on its way back to user space. The member
 *	may be sleepable, and must be to run the scan. Optional: without it every such
 *	request is handed back.
 * @piece: bpf_reclaim_write_cut() has cut a large folio, and this is one piece of it: a
 *	range of its pages to store in zswap. The piece is at the node "cut" of the path
 *	"reclaim_piece". The code gives it to an executor with bpf_reclaim_piece_enqueue(),
 *	or leaves it to the scanning task with bpf_reclaim_piece_leave(). It runs in the
 *	scanning task, inside the kfunc, once for each piece. Optional: without it
 *	bpf_reclaim_write_cut() writes every folio whole.
 * @batch: the size of the staged batch of the kernel's own loop, up to
 *	BPF_RECLAIM_LIST_MAX: the number of folios that it unmaps before it flushes the TLB
 *	once for them. 0 is the kernel's default, which is one folio. This is the batch of
 *	the folios that the code leaves to the kernel, and of every list while list() takes
 *	none. The folios that the code prepares have the batch that the code gives them, see
 *	bpf_reclaim_prepare_all().
 * @cuts: the folios that scanning tasks have in a cut at a time, up to
 *	BPF_RECLAIM_CUTS_MAX. The attach allocates a record for each, for an extension that
 *	has piece(). 0 is the kernel's default, 16 and one for each CPU. A task that finds
 *	no record free writes its folio whole.
 * @flags: what the extension asks of the kernel, enum bpf_reclaim_ops_flags. 0 is the
 *	kernel's default. A flag that does not exist fails the attach.
 */
struct bpf_reclaim_ops {
	void (*list)(struct bpf_reclaim_list *list);
	void (*scan)(struct bpf_reclaim_scan *scan);
	void (*piece)(struct bpf_reclaim_piece *piece);
	u32 batch;
	u32 cuts;
	u32 flags;
};

/* The flags of an extension, see @flags of struct bpf_reclaim_ops. */
enum bpf_reclaim_ops_flags {
	/*
	 * The join of a scan takes back no folio and no piece that waits for an executor. It
	 * waits until executors have taken each one out and ended it. By default the join
	 * takes back what waits, and writes or stores it in the scanning task. A folio that no
	 * executor takes out still comes back after the lease of the queue "exec", 10 s, and
	 * a piece after the 10 s of the lock that it borrows: the join then takes it back as
	 * by default. So a wait stays bounded.
	 */
	BPF_RECLAIM_OPS_F_WAIT		= BIT(0),
};

/* The largest coroutine frame that a folio hosts, see bpf_coro_frame_alloc_folio(). */
#define BPF_RECLAIM_FRAME_ROOM		192
/* And the largest one that a request to scan hosts, see bpf_coro_frame_alloc_scan(). */
#define BPF_RECLAIM_SCAN_FRAME_ROOM	64
/* The most folios that wait in the queue "prepare" of a list, see bpf_reclaim_prepare_all(). */
#define BPF_RECLAIM_PREPARE_MAX		1024
/* The keys of the queue "exec", see bpf_reclaim_enqueue(): 0 to BPF_RECLAIM_KEYS - 1. */
#define BPF_RECLAIM_KEYS		64
/* The fewest pages of a piece, and the most pieces of a folio, see bpf_reclaim_write_cut(). */
#define BPF_RECLAIM_PIECE_MIN		16
#define BPF_RECLAIM_PIECES_MAX		32
/* The most records of cuts that an extension asks for, see bpf_reclaim_ops.cuts. */
#define BPF_RECLAIM_CUTS_MAX		1024
/* The largest coroutine frame that a piece hosts, see bpf_coro_frame_alloc_piece(). */
#define BPF_RECLAIM_PIECE_FRAME_ROOM	56

/* What bpf_reclaim_stat() counts, since the extension was attached. */
enum bpf_reclaim_stat {
	/*
	 * Pages that shrink_folio_list() scanned while the extension was attached. A call that
	 * began before the attach counts none.
	 */
	BPF_RECLAIM_STAT_SCANNED,
	BPF_RECLAIM_STAT_ENTRIES,	/* folios that bpf_reclaim_next() gave out */
	/*
	 * Folios that the code left to the kernel before their write, with
	 * bpf_reclaim_finish() at "isolated" or "prepared".
	 */
	BPF_RECLAIM_STAT_STAGED,
	/*
	 * Ended with bpf_reclaim_keep(), at any node. A folio that the kernel had completed
	 * before, which UNPREPARED or YIELDED counts, is not counted again by its end.
	 */
	BPF_RECLAIM_STAT_KEPT,
	/*
	 * TLB flushes of bpf_reclaim_prepare() and bpf_reclaim_prepare_all() that had entries
	 * to flush.
	 */
	BPF_RECLAIM_STAT_FLUSHES,
	/*
	 * Folios that these two prepared and that had a write to do. Divided by the flushes,
	 * this is the size of a batch in effect.
	 */
	BPF_RECLAIM_STAT_PREPARED,
	/*
	 * Folios that these two were asked for and did not take. Such a folio had no write to
	 * do, or a task waited for it already: the kernel gives the extension no folio that has
	 * PG_waiters set, also where an earlier wait left the flag. The kernel's path took them.
	 */
	BPF_RECLAIM_STAT_UNPREPARED,
	/*
	 * Folios that gave way to a task where their write would start: a task came to wait
	 * for the lock of the folio while it was locked at "prepared". The kernel activates and
	 * unlocks such a folio there, in bpf_reclaim_write() and bpf_reclaim_write_cut(), which
	 * return BPF_RECLAIM_NOT_WRITTEN, and where it has the write of a folio that the code
	 * prepared. A folio that gave way in a kfunc has no end counted. One that gave way in the
	 * kernel's write was counted as STAGED when its code ended it. This is what a batch
	 * loses: the folios that were touched while they waited prepared.
	 *
	 * The kernel would not write such a folio without this either, because the task holds a
	 * reference to it. It would unlock the folio and keep it, and count it as given to
	 * pageout() and put back.
	 *
	 * The task is a fault on the folio in most cases. It is any task that waits for the
	 * lock: swapoff, UFFDIO_MOVE and ksmd count as well. And the count is an upper bound: a
	 * task that was killed while it waited leaves its mark on the folio, and so does
	 * memory_failure() on a large folio that it has not marked as poisoned yet.
	 */
	BPF_RECLAIM_STAT_YIELDED,
	/*
	 * Folios that bpf_reclaim_write() and bpf_reclaim_write_cut() gave to pageout(). The
	 * outcome that the kfunc returns says what the write made of the folio. A folio that
	 * yielded, that is poisoned, or that an executor has outside a round is not given.
	 */
	BPF_RECLAIM_STAT_WRITTEN,
	/*
	 * Ended at "written" with bpf_reclaim_finish(), and freed. The write left it clean, and
	 * it was still clean and unused when the end locked it.
	 */
	BPF_RECLAIM_STAT_FREED,
	/*
	 * Ended at "written" with bpf_reclaim_finish(), and put back on the LRU. The write did
	 * not leave it clean. Or the kernel could not free it: the folio is not locked at
	 * "written", and a task has locked it, mapped it again from the swap cache or taken a
	 * reference to it since the write, or it is dirty again.
	 */
	BPF_RECLAIM_STAT_PUT_BACK,
	BPF_RECLAIM_STAT_FRAMES,	/* frames that bpf_coro_frame_alloc_folio() gave */
	BPF_RECLAIM_STAT_NO_SLOT,	/* and those that it did not have a slot for */
	/* Continuations that bpf_reclaim_prepare_all() resumed at "prepared". */
	BPF_RECLAIM_STAT_RESUMED,
	/* Continuations that a scan resumed at its join, out of the queue "finish". */
	BPF_RECLAIM_STAT_JOINED,
	BPF_RECLAIM_STAT_ENQUEUED,	/* folios that bpf_reclaim_enqueue() gave to an executor */
	/* bpf_reclaim_enqueue() calls that declined: the queue of the key did not take the folio. */
	BPF_RECLAIM_STAT_ENQUEUE_DECLINED,
	BPF_RECLAIM_STAT_DEQUEUED,	/* continuations that bpf_reclaim_dequeue() gave out */
	BPF_RECLAIM_STAT_DROPPED,	/* and those that came back through bpf_reclaim_drop() */
	/* Folios that a scan took back at its join, because no executor had taken them out. */
	BPF_RECLAIM_STAT_TAKEN_BACK,
	/*
	 * Folios that the keeper gave back to their scan while they waited: after 10 s, or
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
	 * Frames whose destroy function the kernel ran, because it did not resume them. Out of
	 * the queue "prepare": a folio that had no write to do after bpf_reclaim_prepare_all(),
	 * and one that still waited when list() returned. Frames that
	 * bpf_reclaim_prepare_enqueue() did not let wait: no folio hosts the frame, the queue
	 * has BPF_RECLAIM_PREPARE_MAX folios, or bpf_reclaim_prepare() has declined for the
	 * folio. Frames that bpf_reclaim_join_enqueue() did not let wait: no folio hosts the
	 * frame, or the join has resumed it once. And out of the queue "exec" the folios that
	 * TAKEN_BACK, EXPIRED and DROPPED count.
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
 *	BPF_RECLAIM_LIST_MAX. 0 is the default of the LRU: 32, or 64 with MGLRU. list() gets
 *	one list at a time, so this bounds the folios that one bpf_reclaim_prepare_all() can
 *	prepare. A list is also no longer than what the request has left to reclaim:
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

/**
 * struct reclaim_ext_state - what the kernel knows about a folio that the extension has
 * @folio: the folio
 * @call: the shrink_folio_list() call that took it off its list
 * @node: the node of the path that the folio is at, see mm/bpf_reclaim_graph.h
 * @write: what bpf_reclaim_write() left, an enum folio_write. Valid at the node "written",
 *	where the folio is not locked for any value.
 * @step: what stage (a) of the kernel made of the folio, an enum reclaim_step.
 *	RECLAIM_STEP_NONE before the stage. For a folio that the stage found no write to
 *	do for, the kernel has completed the folio, see reclaim_ext_decline() in
 *	mm/bpf_reclaim.c, and this is what is left to the end of its code: the list of the
 *	scan that the folio goes on. The folio is at "isolated" for its code.
 * @done: how the kernel ended a folio that it has completed, an enum reclaim_done. Valid
 *	with @step RECLAIM_STEP_DONE.
 * @out: the folio is with the executors: in the queue "exec", or in the hands of one
 * @wrote: bpf_reclaim_write() gave the folio to pageout()
 * @yielded: it did not, because a task waited for the folio. The kernel has completed the
 *	folio, see reclaim_ext_yield() in mm/bpf_reclaim.c: @step is RECLAIM_STEP_DONE, and
 *	the folio is at "written" for its code. The scan of a folio that an executor had
 *	counts @wrote and @yielded for its request.
 *
 * folio->lru.next names the state while code of the extension has the folio. The state is
 * in the call for a folio without a frame, and in the slot of the frame otherwise.
 */
struct reclaim_ext_state {
	struct folio *folio;
	struct reclaim_ext_call *call;
	u8 node;
	u8 write;
	u8 step;
	u8 done;
	bool out;
	bool wrote;
	bool yielded;
};

/**
 * struct reclaim_ext_slot - a folio with a coroutine frame
 * @st: the state of the folio
 * @next: the next folio in the queue of its call that the folio waits in: "prepare", the
 *	folios that the call gave to executors, or "finish"
 * @frame: the header of the frame and the frame, see bpf_coro_frame_alloc_folio()
 * @link: the place of the folio in the queue "exec"
 * @wait: the scanning task, while it sleeps at its join or is about to. Whoever gives the
 *	folio back wakes the task that it finds here, see reclaim_ext_give_back(). Nobody
 *	is here while the slot is free.
 * @back: the executors have given the folio back to its scan. The scan reads it.
 * @how: how the folio comes back, an enum reclaim_ext_back in mm/bpf_reclaim.c. Whoever
 *	gives it back writes this and what follows before @back.
 * @done: what an executor made of a folio that it ended, an enum reclaim_done
 * @step: what an executor left to the scan of a folio that its code ended, an enum
 *	reclaim_step
 * @item: the counter of that end, an enum bpf_reclaim_stat. The scan counts it.
 * @nr_pages: the pages of a folio that an executor ended
 *
 * The slots are a reserve that the attach allocates, because reclaim cannot allocate.
 * @link and what follows are behind the frame, so that a folio which stays in its scanning
 * task has its state and the start of its frame next to each other, and leaves the rest
 * alone.
 */
struct reclaim_ext_slot {
	struct reclaim_ext_state st;
	struct reclaim_ext_slot *next;
	u64 frame[(BPF_CORO_FRAME_HDR + BPF_RECLAIM_FRAME_ROOM) / sizeof(u64)];
	struct bpf_coro_link link;
	struct rcuwait wait;
	bool back;
	u8 how;
	union {
		u8 done;
		u8 step;
	};
	u8 item;
	u32 nr_pages;
};

/* A queue of a call: slots, first in, first out. Only the scanning task uses it. */
struct reclaim_ext_slots {
	struct reclaim_ext_slot *first;
	struct reclaim_ext_slot **tail;
};

/*
 * What an end leaves to the scanning task, because the task cannot do it where its code
 * calls the end, see reclaim_ext_later() in mm/bpf_reclaim.c. Only a folio that waits for
 * its write is locked meanwhile.
 */
enum reclaim_ext_later {
	/* Stage (c) of the kernel, which sleeps. The folio is locked, at "prepared". */
	RECLAIM_EXT_LATER_WRITE,
	/* Free a folio that its write left clean, if it still is, and count how that ended. */
	RECLAIM_EXT_LATER_FREE,
	/* The same for a folio that the kernel took back, which the code has no count for. */
	RECLAIM_EXT_LATER_TAKEN,
	/* Activate a folio. */
	RECLAIM_EXT_LATER_ACTIVATE,
	RECLAIM_EXT_LATER_NR,
};

/**
 * struct reclaim_ext_call - one shrink_folio_list() call that entered the extension
 * @open: the call has entered the extension. current->reclaim_ext_call names it.
 * @round: this is the round of an executor, see bpf_reclaim_round_begin(). Only @ctx is
 *	used.
 * @joining: the call is at its join. A frame that is resumed there cannot wait for the
 *	join again.
 * @destroying: the kernel takes a folio back in this task, and runs the destroy function
 *	of its frame. The end is bpf_reclaim_finish(), whichever kfunc the function calls.
 * @resuming: the kernel runs a continuation in this task. With @destroying it says that
 *	the code which runs is not list(), so it has no list to take a folio off.
 * @list: what list() gets: what the scan is, and its request
 * @l: the call, as mm/vmscan.c has it
 * @target: the memcg that the scan reclaims for, or NULL
 * @gfp_mask: the allocation that the scan reclaims for
 * @ctx: the swap writes of the call
 * @folio_list: the list of the call, which takes the parts of a folio that a write splits
 * @here: the state of the folio that code of the extension has in line, if the folio has
 *	no frame
 * @cur: the state of the folio that code of the extension has in line in the scanning
 *	task: in list(), in a continuation that the kernel resumed, or in a destroy function
 *	that it runs. NULL once the code has ended or suspended the folio. The code has one
 *	folio in line at a time.
 * @prepare: the queue "prepare": the folios that wait at "isolated" for
 *	bpf_reclaim_prepare_all()
 * @nr_prepare: their number
 * @nr_frames: the folios of the call that have a frame, RECLAIM_EXEC_CAP at most. Each
 *	queue of the call holds some of them.
 * @queued: the folios that the call gave to executors and has not got back, in the order
 *	in which it gave them
 * @finish: the queue "finish": the folios that wait at "written" for the join of the call,
 *	and that the scanning task suspended itself. Those that an executor suspended come
 *	back through @queued.
 * @native: the folios that the code left to the loop of the kernel as they came off the
 *	list. The one that came off last is first.
 * @later: the folios that an end left to this task, by what is left to do, an enum
 *	reclaim_ext_later. The task does it where it may sleep.
 * @nr_later: their number
 * @refused: the frames that could not wait in a queue of the call, see
 *	reclaim_ext_refuse(). The kernel destroys them when the code that suspended them has
 *	returned.
 *
 * It is on the stack of the scanning task, which is the only task that uses it but for
 * @target and @gfp_mask: an executor that ends a folio of the call reads those.
 */
struct reclaim_ext_call {
	bool open;
	bool round;
	bool joining;
	bool destroying;
	bool resuming;
	struct bpf_reclaim_list list;
	struct reclaim_list *l;
	struct mem_cgroup *target;
	gfp_t gfp_mask;
	struct swap_io_ctx *ctx;
	struct list_head *folio_list;
	struct reclaim_ext_state here;
	struct reclaim_ext_state *cur;
	struct reclaim_ext_slots prepare;
	u32 nr_prepare;
	u32 nr_frames;
	struct reclaim_ext_slots queued;
	struct reclaim_ext_slots finish;
	struct list_head native;
	struct list_head later[RECLAIM_EXT_LATER_NR];
	u32 nr_later;
	struct llist_head refused;
};

/*
 * Does the extension hold folios of @call that may be locked? They are with its executors:
 * a folio is locked until its write. The loop of the kernel does not wait while it does.
 * The folios that wait for the join in "finish" are at "written", and so not locked.
 */
static inline bool reclaim_ext_holds(const struct reclaim_ext_call *call)
{
	return call->open && call->queued.first;
}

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

void reclaim_ext_list(struct reclaim_ext_call *call);
void reclaim_ext_join(struct reclaim_ext_call *call);
void reclaim_ext_call_end(struct reclaim_ext_call *call, struct bpf_reclaim_scan *scan,
			  unsigned long nr_scanned);
void reclaim_ext_scan_run(struct bpf_reclaim_scan *scan);
void reclaim_ext_scan_isolated(struct bpf_reclaim_scan *scan, bool contended);
bool reclaim_ext_request(struct mem_cgroup *memcg, unsigned long nr_pages);

#endif /* _LINUX_BPF_RECLAIM_H */
