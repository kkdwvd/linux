/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The computation graphs of reclaim: the path of a folio, the path of a request to scan, and
 * the path of a piece of a large folio.
 *
 * The path "reclaim_folio" is the way of one anonymous folio from its unmap to its end.
 * shrink_folio_list() works in three stages. Stage (a) locks a folio, decides, adds it to
 * the swap cache and unmaps it. The unmap leaves the TLB entries of the folio to a flush
 * that can serve many folios, and the folio stays locked in the staged batch until then.
 * Stage (b) is that flush, after which the batch is unlocked. Stage (c) locks each folio
 * again, writes it with pageout() and frees it. A batch is one folio by default, see
 * DEFAULT_STAGED_FOLIOS in mm/vmscan.c. An extension gives another default as @batch of its
 * bpf_reclaim_ops, which also holds for the folios that it is not asked about.
 *
 * The kernel enters bpf_reclaim_ops.folio() in stage (a), right after the unmap, for a
 * folio that it would write in stage (c): anonymous, in the swap cache, not mapped any
 * more, dirty, not pinned, in a scan that may write. The folio is the invocation.
 *
 * What a program may do at each node:
 *
 * unmapped
 *	Where folio() gets the folio, in stage (a). The folio is isolated, locked and
 *	unmapped. TLB entries of it may wait for a flush that only the scanning task can
 *	run, so the folio cannot leave this task.
 *	- bpf_reclaim_flush() flushes now and moves the folio to "ready". The staged batch
 *	  of the scan is flushed and unlocked with it. This is a batch of one.
 *	- bpf_reclaim_gather() suspends the frame of the folio into the queue "gather",
 *	  which is the staged batch. The folio waits locked for stage (b), the one flush
 *	  of the batch, and the kernel resumes the frame in stage (c) at "ready". The
 *	  kfunc says how many folios the batch may have: it sets the size of a batch that
 *	  the folio opens, and can only lower the size of one that it joins. A folio that
 *	  has no flush to wait for waits with the batch like the others. The kfunc does
 *	  not decline, and the frame has a destroy function.
 *	- bpf_reclaim_finish() gives the folio to the kernel's own path. It joins the
 *	  staged batch, and stage (c) writes and frees it after the flush of the batch.
 *	- bpf_reclaim_keep() puts the folio back on the LRU. The kernel flushes first.
 *
 * ready
 *	The TLB entries are flushed, and the folio is locked. Any task may write it. A
 *	program is here in stage (a) after bpf_reclaim_flush(), in stage (c) in a
 *	continuation that waited in "gather", and in an executor in a continuation that
 *	waited in "exec". The continuation may sleep.
 *	- bpf_reclaim_write() runs pageout(), which may sleep, and moves the folio to
 *	  "written". It returns what the write did, an enum bpf_reclaim_outcome.
 *	- bpf_reclaim_enqueue() suspends the frame of the folio into the queue "exec" of a
 *	  key, in the scanning task only. An executor takes the continuation out and calls
 *	  it at "ready". It declines if the queue of the key does not take the folio.
 *	- bpf_reclaim_write_cut() is bpf_reclaim_write() with the store of a large folio
 *	  in zswap cut into pieces, in the scanning task only. Each piece is an invocation
 *	  of the path "reclaim_piece". The kfunc returns when every piece is stored, with
 *	  the folio at "written", see below.
 *	- bpf_reclaim_finish() gives the folio to the kernel's own path, as above.
 *	- bpf_reclaim_keep() puts the folio back on the LRU.
 *
 * written
 *	pageout() has run. The folio is clean and locked, or under writeback, or it was
 *	not taken. The program has no claim on the lock any more.
 *	- bpf_reclaim_finish() does what the kernel does after its write. A clean folio is
 *	  taken off its mapping and freed. Any other folio goes back on the LRU.
 *	- bpf_reclaim_keep() puts the folio back on the LRU and does not free it.
 *
 * bpf_reclaim_nr_pages() and bpf_reclaim_cgroup_id() read the folio at every node.
 * bpf_coro_frame_alloc_folio() gives the folio a coroutine frame at every node.
 *
 * The queue "gather" has no kfunc that takes a frame out: the kernel resumes every frame
 * itself, after the flush. A folio that stage (c) cannot lock again, or that was mapped
 * again while it was unlocked, is not resumed. The kernel takes it back: the scanning task
 * runs the destroy function of the frame, with the folio at "unmapped", and the kernel's
 * path completes the folio, which is the drop of the queue. A frame that no folio hosts
 * cannot wait in the batch. Its folio is dropped in the same way when folio() has returned,
 * which is what the queue does with an invocation that it has no room for.
 *
 * The queue "exec" is the way of a folio to another task, for its write. The keeper of
 * the kernel keeps it, see <linux/bpf_coro_queue.h>, with one instance for each key from 0
 * to BPF_RECLAIM_KEYS - 1. An executor is a task that runs a syscall program which is
 * bound to folio(): a BPF kthread, or a thread of the loader. It begins a round with
 * bpf_reclaim_round_begin(), takes continuations out with bpf_reclaim_dequeue() and calls
 * them, and ends the round. The continuation writes and ends the folio. The end hands the
 * folio back to its scan, which frees it or puts it back on the LRU with its own lists
 * and counts: an executor adds the write to a scan, and nothing else. The scan collects
 * its folios at its join, when it has nothing else to do for its list. There it takes
 * back, one at a time, each folio that no executor has taken out, and writes it itself.
 * It sleeps only for the folios that executors have in their hands. A folio waits in the
 * queue for as long as it may hold its lock, 20 ms. Then the keeper gives it back to its
 * scan, and the queue of that key takes no folio until an executor serves it again. A
 * folio that an executor drops with bpf_reclaim_drop() goes back to its scan as well. All
 * of these are the drop of the queue: the scanning task runs the destroy function of the
 * frame at its join, with the folio at "ready", and the kernel's path completes the folio.
 *
 * A destroy function ends the folio with an end kfunc, as the verifier requires. For a
 * folio that the kernel takes back, the end changes nothing: the drop of the queue decides.
 * The destroy function does not sleep, so it cannot write, and it cannot suspend. So every
 * folio that a program suspended runs code of the program once more: its continuation, or
 * its destroy function. The destroy function runs only where the kernel takes a folio back,
 * and a folio that its code ends pays nothing for it.
 *
 * The cut. A large folio is stored in zswap page by page, 512 pages for a folio of 2 MB,
 * and the folio stays locked for that long. bpf_reclaim_write_cut() lets several tasks
 * store ranges of the pages at the same time. It is the write of the folio, an edge from
 * "ready" to "written", so a folio is cut after its flush: in folio() after
 * bpf_reclaim_flush(), or in a continuation that waited in "gather". A large folio is
 * unmapped and flushed once, like every folio of the staged batch, and its pieces are work
 * after the flush. The kfunc does what pageout() does before the store, cuts the pages into
 * pieces, and enters bpf_reclaim_ops.piece() for each. Then it joins them. The scanning
 * task stores the pieces that were left to it, takes back and stores those that still wait
 * in a queue, and waits for those that executors have in their hands. Then the store and
 * the write end as pageout() ends them. Only the scanning task cuts: the join is its own,
 * and the folio does not leave the task while pieces are open.
 *
 * The pieces borrow the lock of their folio, because they are stored under it. Pieces are
 * open inside bpf_reclaim_write_cut() and nowhere else. So the kfunc is their join, and no
 * other edge that releases the lock has a piece to wait for. A folio that is not cut pays
 * nothing for the pieces: its edges and its end run the code that they run without them.
 *
 * Pieces are for zswap alone. The swap device takes a folio as one write. The kfunc writes
 * a folio whole, as bpf_reclaim_write() does, if the folio has fewer than two pieces of
 * BPF_RECLAIM_PIECE_MIN pages, if zswap is off, if the extension has no piece(), or if no
 * record is free. A folio that zswap does not take goes to the device whole as well: before
 * any piece if zswap refuses the folio at the start, at the join if the store of a piece
 * fails. zswap takes every page of a folio or none, so the first piece that fails makes
 * the others give up, and the join undoes what was stored.
 *
 * The staged batch and its stages are those of the series [1] [2]. A larger batch keeps more
 * folios locked for longer [3]. Earlier work batches the flush for a fixed number of folios
 * [4] [5].
 *
 * [1] https://patch.msgid.link/20261118-file_folio_flush-v1-4-e9e739ed14e0@kernel.org
 * [2] https://lore.kernel.org/linux-mm/20261201-file_folio_flush-v2-0-994d587aec8e@kernel.org/
 * [3] https://lore.kernel.org/linux-mm/CAMgjq7DWWCF_iB+GmTciuXr=m=uk7mMmidvY=8yg6MH98X4oPg@mail.gmail.com/
 * [4] https://lore.kernel.org/linux-mm/20261031-batch-tlb-flush-v6-0-190539839eec@tencent.com/
 * [5] https://lore.kernel.org/linux-mm/CALf+9Yc3WjbG89uRWiDC_qYshJ5z_9WCrbEJe42Vbv+gJjs26g@mail.gmail.com/
 *
 * The path "reclaim_scan" is a request to reclaim from a memcg. A scan takes lists of
 * folios off the LRU. Each list is one shrink_folio_list() call, which unmaps the folios
 * and opens an invocation of "reclaim_folio" for each folio that it would write. The
 * folios borrow the list from the scan: the scan puts the list back when every folio of it
 * has ended.
 *
 * requested
 *	A program has made the request with bpf_reclaim_request(), which says how many
 *	pages to reclaim and how many folios a list has. Or the kernel has made it for a
 *	memcg that is over memory.high and whose policy answered BPF_MEMCG_HIGH_ASYNC, and
 *	enters bpf_reclaim_ops.scan() with it, in the task that charged. The request holds
 *	the pages that it asks for: nothing else reclaims them while it waits.
 *	- bpf_reclaim_scan_run() runs the kernel's scan in the calling task, and moves the
 *	  request to "scanned". It sleeps. It declines in a task that is reclaiming.
 *	- bpf_reclaim_scan_enqueue() suspends the frame of the request into the queue
 *	  "scan" of a key. A worker takes the continuation out and calls it at
 *	  "requested", where it runs the scan. It declines for a request that became part
 *	  of one that waits, for a key out of range, and while no extension is attached.
 *	- bpf_reclaim_scan_done() ends the request. A request of the kernel that ends here
 *	  is handed back: the task reclaims as it does without a policy.
 *
 * isolated
 *	Kernel only, inside bpf_reclaim_scan_run(): the scan has a list off the LRU, and
 *	the folios of the list are in "reclaim_folio".
 *
 * scanned
 *	The scan has run. The request says what it reclaimed and counted.
 *	- bpf_reclaim_scan_done() ends the request.
 *
 * bpf_coro_frame_alloc_scan() gives the request a coroutine frame at every node.
 *
 * The queue "scan" is the way of a request to another task, which reclaims for the memcg.
 * The keeper of the kernel keeps it, see <linux/bpf_coro_queue.h>, with one instance for
 * each key from 0 to BPF_RECLAIM_KEYS - 1. A worker is a task that runs a syscall program
 * which is bound to the program of the request: it takes continuations out with
 * bpf_reclaim_scan_dequeue() and calls them. The queue folds: one request waits for a memcg
 * in a key, and the next request for that memcg becomes part of it, with its pages added.
 * A request of the kernel folds before scan() is entered. A request that a program has
 * folds in bpf_reclaim_scan_enqueue(), which declines: the program still has the request,
 * which asks for nothing any more, and ends it.
 * A request holds the pages that it asks for: nothing else reclaims them while it waits.
 * So it waits for 100 ms at most. Then the keeper takes it back, and the queue of that key
 * takes no request until a worker serves it again. A request that a worker drops with
 * bpf_reclaim_scan_drop(), and one that waits when the extension goes away, come back as
 * well. All of these are handed back, which is the drop of the queue: the request ends,
 * and the kernel's own enforcement of memory.high holds for the memcg again. For a request
 * of BPF_MEMCG_HIGH_ASYNC the task that charged has gone on, so the kernel's own
 * asynchronous path takes over: the work of the memcg that reclaims for memory.high where
 * a charge cannot. While the key is stalled, scan() cannot give a request to it, and a
 * request that scan() ends without a scan is handed back in the task, which reclaims in
 * line. For every request that comes back, the kernel runs the destroy function of the
 * frame, in a kernel thread, with the request at "requested", and the destroy function
 * ends the request. So a request that a program suspended runs code of the program once
 * more, as a folio does: its continuation, or its destroy function. The code of the frame
 * is there: a worker that drops a handle holds the program, and the keeper holds the
 * program of a frame that waits until the request is back.
 *
 * The path "reclaim_piece" is one piece of a folio that bpf_reclaim_write_cut() cut: a range
 * of its pages. The kernel enters bpf_reclaim_ops.piece() for each piece, inside the kfunc,
 * in the scanning task. The piece is the invocation. It borrows the lock of its folio: the
 * folio is locked, unmapped and flushed, in the swap cache, and its store in zswap has
 * begun.
 *
 * cut
 *	Where piece() gets the piece. Nobody is chosen to store it.
 *	- bpf_coro_frame_alloc_piece() gives the frame of the piece, in the piece.
 *	- bpf_reclaim_piece_enqueue() suspends the frame into the queue "pieces" of a key.
 *	  An executor takes the continuation out and calls it at "handed". It declines if
 *	  the queue of the key does not take the piece, and the code goes on at "cut".
 *	- bpf_reclaim_piece_leave() ends the piece and leaves it to the scanning task,
 *	  which stores it at the join. This is the share of the scanning task that the
 *	  extension chooses.
 *
 * handed
 *	An executor took the piece out of the queue, and its continuation runs.
 *	- bpf_reclaim_piece_run() stores the range in zswap, in the executor, and ends the
 *	  piece. It sleeps.
 *	- bpf_reclaim_piece_leave() ends the piece and gives it back to the scanning task.
 *
 * The queue "pieces" is the way of a piece to another task. The keeper keeps it, with one
 * instance for each key from 0 to BPF_RECLAIM_KEYS - 1, beside the instances of "exec". An
 * executor is a task that runs a syscall program which is bound to piece(). In a round it
 * takes continuations out with bpf_reclaim_piece_dequeue() and calls them, or gives them
 * back with bpf_reclaim_piece_drop(). The kernel wakes nobody: piece() wakes its executor.
 * An instance takes 64 pieces, two folios at the finest cut. A piece that finds it full is
 * declined, because a piece behind that many would be taken back before an executor came
 * to it.
 *
 * The join of the folio bounds the wait of a piece. The lock is lent, so its lease runs
 * from the join and the keeper sets no timer for it. The scanning task does not wait for a
 * piece that is pending: it stores its own share first, then it takes back the pieces that
 * are still in a queue, one at a time, the last one cut first, and stores each. So a piece
 * waits no longer than the scanning task has other pieces of the folio to store, far below
 * the 20 ms of the lease. The task sleeps only for the pieces that executors have in their
 * hands. A piece that an executor drops or leaves goes back to the scanning task. So does a
 * piece that waits when the BPF kthread that served its key ends: the keeper gives it back at
 * once, and the queue of that key takes no piece until an executor serves it again. All of
 * these are the drop of the queue, which completes the piece: the scanning task stores it.
 *
 * The frame of a piece is in the piece and holds nothing else, which the verifier checks. So
 * the kernel ends a piece that comes back from the queue without code of the program, as the
 * keeper does for every frame in its host. The frame has a destroy function all the same,
 * because programs call the continuations of the queue: an executor calls it in place of the
 * continuation. It is verified at "handed" as code that does not sleep, so it ends the piece
 * with bpf_reclaim_piece_leave(). The kernel does not run it for a piece that it takes back.
 * That piece never took the edge and is at "cut", where the function is not verified, and
 * the join is inside a kfunc, where the kernel destroys no frame. The folio differs here: the
 * edge into "exec" stays at "ready", and its scan joins outside any program.
 *
 * This file uses nothing but <linux/bpf_computation_graph.h>. The build compiles it for the
 * host as well, to check the graphs, see scripts/Makefile.computation_graph.
 */
#ifndef _MM_BPF_RECLAIM_GRAPH_H
#define _MM_BPF_RECLAIM_GRAPH_H

#include <linux/bpf_computation_graph.h>

/* nodes */
enum {
	F_UNMAPPED,	/* stage (a), after the unmap: the flush is pending */
	F_READY,	/* flushed and locked: stage (a) after a flush of its own, or stage (c) */
	F_WRITTEN,	/* stage (c), after pageout() */
};

/* resources */
enum {
	F_ISOLATED,
	F_LOCK,
	F_TLB,
};

/* queues */
enum {
	F_Q_GATHER,
	F_Q_EXEC,
};

/*
 * A task. No edge asks for PF_MEMALLOC: the scanning task has it from its scan, and an
 * executor has it from its round, see bpf_reclaim_round_begin().
 */
#define RECLAIM_TASK	BPF_COMPUTE_CTX_TASK
/* The task that scans, inside the shrink_folio_list() call that has the folio. */
#define RECLAIM_SCANNER	(RECLAIM_TASK | BPF_COMPUTE_CTX_SELF)
#define RECLAIM_MS	(1000ULL * 1000)
/*
 * The folios that wait in one key of the queue "exec" at most. A folio that waits has its
 * frame in a slot of the reserve that the attach allocates, see RECLAIM_EXT_NR_SLOTS in
 * mm/bpf_reclaim.c, and this is the number of slots that the reserve has for all scans. So
 * one key can take every folio that has a frame, and no key declines while the reserve has
 * a slot. The number does not bound how long a folio waits. The lease does: after 20 ms the
 * keeper gives the folio back, and the key declines until an executor serves it again. An
 * extension cannot give a key a smaller size, because the keeper reads the capacity of a
 * queue from its graph. An extension that wants its scans to write sooner declines in its
 * own code.
 */
#define RECLAIM_EXEC_CAP	4096

static const char *const reclaim_folio_nodes[] = {
	[F_UNMAPPED] = "unmapped",
	[F_READY] = "ready",
	[F_WRITTEN] = "written",
};

static const struct bpf_compute_resource reclaim_folio_res[] = {
	/*
	 * The batch that the scan took off the LRU: its list and its counts. The scan lends
	 * it to its folios, and waits for them before it puts the batch back.
	 */
	[F_ISOLATED] = BPF_COMPUTE_RESOURCE("isolated", 20 * RECLAIM_MS, .borrowed = true),
	/* The folio lock. A fault on the folio sleeps on it. */
	[F_LOCK] = BPF_COMPUTE_RESOURCE("lock", 20 * RECLAIM_MS),
	/*
	 * The flush that the unmap left pending. It is in the batch of the task that
	 * unmapped, so only that task can run it. The 4 ms are a start value and are not
	 * measured.
	 */
	[F_TLB] = BPF_COMPUTE_RESOURCE("tlb", 4 * RECLAIM_MS, .ctx = BPF_COMPUTE_CTX_SELF),
};

static const struct bpf_compute_queue reclaim_folio_queues[] = {
	/*
	 * The staged batch of the scanning task: stage (b) is one flush for all that wait.
	 * 1024 is BPF_RECLAIM_GATHER_MAX, the largest batch that a folio can ask for. The
	 * batch is flushed when it is full, so it has room for every folio with a frame of
	 * its own. A frame that no folio hosts is dropped.
	 */
	[F_Q_GATHER] = BPF_COMPUTE_KERNEL_QUEUE("gather", RECLAIM_SCANNER,
			.flags = BPF_COMPUTE_Q_SLEEPS, .cap = 1024,
			.full = BPF_COMPUTE_DROP_NEW, .drop = BPF_COMPUTE_COMPLETE),
	/*
	 * The executors: one instance for each key. An instance takes RECLAIM_EXEC_CAP
	 * folios, which is the reserve of slots. Syscall programs serve it, in a task.
	 */
	[F_Q_EXEC] = BPF_COMPUTE_PROG_QUEUE("exec", RECLAIM_TASK, BPF_PROG_TYPE_SYSCALL,
			"bpf_reclaim_cont",
			.flags = BPF_COMPUTE_Q_SLEEPS, .cap = RECLAIM_EXEC_CAP,
			.full = BPF_COMPUTE_DECLINE, .drop = BPF_COMPUTE_COMPLETE),
};

static const struct bpf_compute_edge reclaim_folio_edges[] = {
	/* Stage (b) for this folio alone, and for what the staged batch holds. */
	BPF_COMPUTE_OP("bpf_reclaim_flush", F_UNMAPPED, F_READY, .rel = BIT(F_TLB)),
	/* Stage (b) for the batch: the folio waits for it, and goes on in stage (c). */
	BPF_COMPUTE_ENQ("bpf_reclaim_gather", F_UNMAPPED, F_READY, F_Q_GATHER,
			.rel = BIT(F_TLB), .flags = BPF_COMPUTE_E_BATCHED),
	/* To an executor. Only the scanning task hands a folio over, so the join is its own. */
	BPF_COMPUTE_ENQ("bpf_reclaim_enqueue", F_READY, F_READY, F_Q_EXEC,
			.ctx = BPF_COMPUTE_CTX_SELF, .flags = BPF_COMPUTE_E_DECLINES),
	BPF_COMPUTE_DEQ("bpf_reclaim_dequeue", F_Q_EXEC, .ctx = RECLAIM_TASK),
	BPF_COMPUTE_DROP("bpf_reclaim_drop", F_Q_EXEC),
	/* The write of stage (c): pageout(), which may sleep. */
	BPF_COMPUTE_OP("bpf_reclaim_write", F_READY, F_WRITTEN, .rel = BIT(F_LOCK),
		       .ctx = RECLAIM_TASK),
	/* The kernel runs the rest of its own path from the node that the folio is at. */
	BPF_COMPUTE_END("bpf_reclaim_finish", BPF_COMPUTE_ANY, .ctx = RECLAIM_TASK),
	/* Back on the LRU, not reclaimed. */
	BPF_COMPUTE_END("bpf_reclaim_keep", F_UNMAPPED, .ctx = RECLAIM_TASK,
			.flags = BPF_COMPUTE_E_ABANDON),
	BPF_COMPUTE_END("bpf_reclaim_keep", F_READY, .ctx = RECLAIM_TASK,
			.flags = BPF_COMPUTE_E_ABANDON),
	BPF_COMPUTE_END("bpf_reclaim_keep", F_WRITTEN, .ctx = RECLAIM_TASK,
			.flags = BPF_COMPUTE_E_ABANDON),
	BPF_COMPUTE_READ("bpf_reclaim_nr_pages"),
	BPF_COMPUTE_READ("bpf_reclaim_cgroup_id"),
	BPF_COMPUTE_READ("bpf_coro_frame_alloc_folio"),
	/*
	 * The write with its store cut into pieces, which are invocations of "reclaim_piece".
	 * The kfunc is their join. Only the scanning task cuts, so the join is its own.
	 */
	BPF_COMPUTE_OP("bpf_reclaim_write_cut", F_READY, F_WRITTEN, .rel = BIT(F_LOCK),
		       .ctx = RECLAIM_SCANNER),
};

static const struct bpf_compute_entry reclaim_folio_entries[] = {
	BPF_COMPUTE_ENTRY("bpf_reclaim_ops", "folio", F_UNMAPPED, RECLAIM_SCANNER),
};

/*
 * The kfuncs of the extension that take no folio and no request: the round of an executor,
 * and the counters. A program that calls one is a program of the path.
 */
static const char *const reclaim_folio_kfuncs[] = {
	"bpf_reclaim_round_begin",
	"bpf_reclaim_round_end",
	"bpf_reclaim_stat",
};

static const struct bpf_compute_spawn reclaim_folio_spawns[] = {
	/*
	 * The kernel opens the pieces of a folio inside the write that cuts it, and joins them
	 * there. They are stored under the lock of the folio, which the write releases.
	 */
	BPF_COMPUTE_SPAWN("reclaim_piece", "bpf_reclaim_write_cut", .borrows = BIT(F_LOCK)),
};

static struct bpf_computation_graph reclaim_folio_graph = {
	.name = "reclaim_folio",
	.obj = "folio",
	/*
	 * A program of the path decides for the folios of every memcg and holds their locks.
	 * The core asks for the capability when such a program is loaded.
	 */
	.capability = CAP_SYS_ADMIN,
	.held = BIT(F_ISOLATED) | BIT(F_LOCK) | BIT(F_TLB),
	BPF_COMPUTE_NODES(reclaim_folio_nodes),
	BPF_COMPUTE_RESOURCES(reclaim_folio_res),
	BPF_COMPUTE_QUEUES(reclaim_folio_queues),
	BPF_COMPUTE_EDGES(reclaim_folio_edges),
	BPF_COMPUTE_ENTRIES(reclaim_folio_entries),
	BPF_COMPUTE_KFUNCS(reclaim_folio_kfuncs),
	BPF_COMPUTE_SPAWNS(reclaim_folio_spawns),
};

/* nodes of "reclaim_scan" */
enum {
	S_REQUESTED,
	S_ISOLATED,
	S_SCANNED,
};

/* resources of "reclaim_scan" */
enum {
	S_R_ISOLATED,
	S_R_PAGES,
};

/* queues of "reclaim_scan" */
enum {
	S_Q_SCAN,
};

static const char *const reclaim_scan_nodes[] = {
	[S_REQUESTED] = "requested",
	[S_ISOLATED] = "isolated",
	[S_SCANNED] = "scanned",
};

static const struct bpf_compute_resource reclaim_scan_res[] = {
	/* The list that the scan took off the LRU. It lends the list to the folios. */
	[S_R_ISOLATED] = BPF_COMPUTE_RESOURCE("isolated", 20 * RECLAIM_MS),
	/*
	 * The pages that the request asks for. Nothing else reclaims them while the request
	 * waits: a task that was over memory.high went on without reclaiming. The keep time
	 * is the lease of the queue "scan". The 100 ms are a start value and are not measured.
	 */
	[S_R_PAGES] = BPF_COMPUTE_RESOURCE("pages", 100 * RECLAIM_MS),
};

static const struct bpf_compute_queue reclaim_scan_queues[] = {
	/*
	 * The workers: one instance for each key, and one request for each memcg in it.
	 * Syscall programs serve it, in a task, where the scan sleeps.
	 */
	[S_Q_SCAN] = BPF_COMPUTE_PROG_QUEUE("scan", BPF_COMPUTE_CTX_TASK, BPF_PROG_TYPE_SYSCALL,
			"bpf_reclaim_scan_cont",
			.flags = BPF_COMPUTE_Q_SLEEPS, .cap = 1,
			.full = BPF_COMPUTE_FOLD, .drop = BPF_COMPUTE_HANDBACK),
};

static const struct bpf_compute_edge reclaim_scan_edges[] = {
	BPF_COMPUTE_OPEN("bpf_reclaim_request", S_REQUESTED, .acq = BIT(S_R_PAGES),
			 .ctx = BPF_COMPUTE_CTX_TASK),
	/* To a worker, which runs the scan. */
	BPF_COMPUTE_ENQ("bpf_reclaim_scan_enqueue", S_REQUESTED, S_REQUESTED, S_Q_SCAN,
			.flags = BPF_COMPUTE_E_DECLINES),
	BPF_COMPUTE_DEQ("bpf_reclaim_scan_dequeue", S_Q_SCAN, .ctx = BPF_COMPUTE_CTX_TASK),
	BPF_COMPUTE_DROP("bpf_reclaim_scan_drop", S_Q_SCAN),
	/* The kernel's scan, from the LRU to the last list put back. It sleeps. */
	BPF_COMPUTE_OP("bpf_reclaim_scan_run", S_REQUESTED, S_SCANNED, .rel = BIT(S_R_PAGES),
		       .ctx = BPF_COMPUTE_CTX_TASK, .flags = BPF_COMPUTE_E_DECLINES),
	/*
	 * Inside bpf_reclaim_scan_run(), and in every scan that the kernel runs on its own:
	 * one round for each list off the LRU. The kernel isolates and unmaps, and opens an
	 * invocation of "reclaim_folio" for each folio to write. It puts the list back
	 * when the folios have ended.
	 */
	BPF_COMPUTE_OP(NULL, S_REQUESTED, S_ISOLATED, .acq = BIT(S_R_ISOLATED)),
	BPF_COMPUTE_OP(NULL, S_ISOLATED, S_REQUESTED, .rel = BIT(S_R_ISOLATED)),
	BPF_COMPUTE_END("bpf_reclaim_scan_done", BPF_COMPUTE_ANY),
	BPF_COMPUTE_READ("bpf_coro_frame_alloc_scan"),
};

static const struct bpf_compute_entry reclaim_scan_entries[] = {
	BPF_COMPUTE_ENTRY("bpf_reclaim_ops", "scan", S_REQUESTED, BPF_COMPUTE_CTX_TASK),
};

static const struct bpf_compute_spawn reclaim_scan_spawns[] = {
	/* The kernel opens the folios in the operation that takes their list off the LRU. */
	BPF_COMPUTE_KERNEL_SPAWN("reclaim_folio", S_REQUESTED, S_ISOLATED,
				 .borrows = BIT(S_R_ISOLATED)),
};

static struct bpf_computation_graph reclaim_scan_graph = {
	.name = "reclaim_scan",
	.obj = "bpf_reclaim_scan",
	/* A program of the path reclaims from any memcg. */
	.capability = CAP_SYS_ADMIN,
	.held = BIT(S_R_PAGES),
	BPF_COMPUTE_NODES(reclaim_scan_nodes),
	BPF_COMPUTE_RESOURCES(reclaim_scan_res),
	BPF_COMPUTE_QUEUES(reclaim_scan_queues),
	BPF_COMPUTE_EDGES(reclaim_scan_edges),
	BPF_COMPUTE_ENTRIES(reclaim_scan_entries),
	BPF_COMPUTE_SPAWNS(reclaim_scan_spawns),
	/* mm/vmscan.c asks the key where the scan of a request differs from another scan. */
	BPF_COMPUTE_KEY(reclaim_scan),
};

/* nodes of "reclaim_piece" */
enum {
	P_CUT,		/* piece() gets the piece here, in the scanning task */
	P_HANDED,	/* resumed by an executor */
};

/* resources of "reclaim_piece" */
enum {
	P_LOCK,
};

/* queues of "reclaim_piece" */
enum {
	P_Q_PIECES,
};

static const char *const reclaim_piece_nodes[] = {
	[P_CUT] = "cut",
	[P_HANDED] = "handed",
};

static const struct bpf_compute_resource reclaim_piece_res[] = {
	/* The lock of the folio, which lends it. The lease runs from the join of the folio. */
	[P_LOCK] = BPF_COMPUTE_RESOURCE("lock", 20 * RECLAIM_MS, .borrowed = true),
};

static const struct bpf_compute_queue reclaim_piece_queues[] = {
	/*
	 * The executors: one instance for each key. An instance takes 64 pieces, which is two
	 * folios at the finest cut. Syscall programs serve it, in a task, where the store
	 * sleeps.
	 */
	[P_Q_PIECES] = BPF_COMPUTE_PROG_QUEUE("pieces", RECLAIM_TASK, BPF_PROG_TYPE_SYSCALL,
			"bpf_reclaim_piece_cont",
			.flags = BPF_COMPUTE_Q_SLEEPS, .cap = 64,
			.full = BPF_COMPUTE_DECLINE, .drop = BPF_COMPUTE_COMPLETE),
};

static const struct bpf_compute_edge reclaim_piece_edges[] = {
	/* To an executor, which stores the range. */
	BPF_COMPUTE_ENQ("bpf_reclaim_piece_enqueue", P_CUT, P_HANDED, P_Q_PIECES,
			.flags = BPF_COMPUTE_E_DECLINES),
	BPF_COMPUTE_DEQ("bpf_reclaim_piece_dequeue", P_Q_PIECES, .ctx = RECLAIM_TASK),
	BPF_COMPUTE_DROP("bpf_reclaim_piece_drop", P_Q_PIECES),
	/* The store of the range in zswap, in the executor. It sleeps. */
	BPF_COMPUTE_END("bpf_reclaim_piece_run", P_HANDED, .ctx = RECLAIM_TASK),
	/* The scanning task stores the piece, at the join of the folio. */
	BPF_COMPUTE_END("bpf_reclaim_piece_leave", BPF_COMPUTE_ANY),
	BPF_COMPUTE_READ("bpf_coro_frame_alloc_piece"),
};

static const struct bpf_compute_entry reclaim_piece_entries[] = {
	/* The scanning task, inside bpf_reclaim_write_cut(). */
	BPF_COMPUTE_ENTRY("bpf_reclaim_ops", "piece", P_CUT, RECLAIM_SCANNER),
};

/* The kfunc of the pieces that takes no piece: their counters. */
static const char *const reclaim_piece_kfuncs[] = {
	"bpf_reclaim_piece_stat",
};

static struct bpf_computation_graph reclaim_piece_graph = {
	.name = "reclaim_piece",
	.obj = "bpf_reclaim_piece",
	/* A program of the path stores pages of the folios of every memcg, under their locks. */
	.capability = CAP_SYS_ADMIN,
	.held = BIT(P_LOCK),
	BPF_COMPUTE_NODES(reclaim_piece_nodes),
	BPF_COMPUTE_RESOURCES(reclaim_piece_res),
	BPF_COMPUTE_QUEUES(reclaim_piece_queues),
	BPF_COMPUTE_EDGES(reclaim_piece_edges),
	BPF_COMPUTE_ENTRIES(reclaim_piece_entries),
	BPF_COMPUTE_KFUNCS(reclaim_piece_kfuncs),
};

/* A child path comes before the path that opens it. */
#define BPF_COMPUTATION_GRAPHS &reclaim_piece_graph, &reclaim_folio_graph, &reclaim_scan_graph

#endif /* _MM_BPF_RECLAIM_GRAPH_H */
