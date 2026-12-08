/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The computation graphs of reclaim: the path of a folio, the path of a request to scan, and
 * the path of a piece of a large folio.
 *
 * The path "reclaim_folio" is the way of one folio from the list of its scan to its end. A
 * scan takes a list of folios off an LRU, and shrink_folio_list() works on the list in three
 * stages. Stage (a) locks a folio, decides, adds it to the swap cache and unmaps it. The
 * unmap leaves the TLB entries of the folio to a flush that can serve many folios, and the
 * folio stays locked until then. Stage (b) is that flush. Stage (c) writes the folio with
 * pageout() and frees it. The kernel's own loop runs the stages for a batch of folios at a
 * time, the staged batch, which is one folio by default, see DEFAULT_STAGED_FOLIOS in
 * mm/vmscan.c.
 *
 * The kernel enters bpf_reclaim_ops.list() once for each list, before its own loop. The
 * member gets no folio. Its code takes the folios off the list, one invocation each, and the
 * path has three boundaries for a folio: before stages (a) and (b), before the write, and
 * before the end. Stages (a) and (b) are one operation of the kernel for all the folios
 * that wait for it, so no code of a program runs between an unmap and its flush. When
 * list() returns, the kernel's loop takes every folio that is still on the list and every
 * folio that the code left to it, and then the call joins: it waits for the folios that
 * other tasks have. A scan that demotes enters list() a second time for the folios that it
 * could not demote: they are a list of their own, with a join of its own.
 *
 * What a program may do at each node:
 *
 * isolated
 *	Where bpf_reclaim_next() gives the folio, in list(): off the LRU and off the list,
 *	not locked. Only the scanning task has a folio here.
 *	- bpf_reclaim_prepare() runs stages (a) and (b) for this folio alone, with a flush
 *	  of its own, and moves it to "prepared". It sleeps. It declines for a folio that
 *	  has no write to do. The kernel completes such a folio inside the kfunc, as it
 *	  decided: nothing stays locked, and the code has the invocation left, at
 *	  "isolated", which it ends. No edge that it takes there changes the folio.
 *	- bpf_reclaim_prepare_enqueue() suspends the frame of the folio into the queue
 *	  "prepare" of the list. bpf_reclaim_prepare_all() runs stage (a) for every folio
 *	  that waits there, then one flush for all of them, and resumes each folio that
 *	  has a write to do at "prepared", in the order in which they came. The kfunc does
 *	  not decline, and the frame has a destroy function.
 *	- bpf_reclaim_finish() leaves the folio to the kernel's loop, which takes it after
 *	  list() has returned.
 *	- bpf_reclaim_keep() puts the folio back on the LRU.
 *
 * prepared
 *	The folio is locked, in the swap cache and unmapped, its TLB entries are flushed,
 *	and it is dirty: it has a write to do. It stays locked from stage (a) on, and a
 *	fault on it waits for the lock. Any task may write it. A program is here in list()
 *	after bpf_reclaim_prepare(), in a continuation that bpf_reclaim_prepare_all()
 *	resumed, and in an executor in a continuation that waited in "exec". The
 *	continuation may sleep.
 *	- bpf_reclaim_write() runs pageout(), which may sleep, and moves the folio to
 *	  "written". It returns what the write did, an enum bpf_reclaim_outcome. The write
 *	  gives way to a task that waits for the folio: the folio is not written, the
 *	  kernel activates and unlocks it inside the kfunc, so that the task has it at
 *	  once and maps it from the swap cache, and the kfunc says
 *	  BPF_RECLAIM_NOT_WRITTEN. The kernel has completed the folio then, and nothing
 *	  that its code does at "written" changes that. The kernel's own loop gives a
 *	  fault the same, because it unlocks a folio after the flush.
 *	  BPF_RECLAIM_STAT_YIELDED counts these folios: what a batch loses to the tasks
 *	  that touch its folios.
 *	- bpf_reclaim_enqueue() suspends the frame of the folio into the queue "exec" of a
 *	  key, in the scanning task only. An executor takes the continuation out and calls
 *	  it at "prepared". It declines if the queue of the key does not take the folio.
 *	- bpf_reclaim_write_cut() is bpf_reclaim_write() with the store of a large folio
 *	  in zswap cut into pieces, in the scanning task only. Each piece is an invocation
 *	  of the path "reclaim_piece". The kfunc returns when every piece is stored, with
 *	  the folio at "written", see below.
 *	- bpf_reclaim_finish() gives the folio to the kernel, which runs stage (c) for it
 *	  in the scanning task: for a folio of that task when its code has returned, and
 *	  for a folio that an executor ended at the join.
 *	- bpf_reclaim_keep() puts the folio back on the LRU.
 *
 * written
 *	pageout() has run, or the write gave way. The folio is not locked: the write
 *	released the lock, whatever it did. The folio is clean, or under writeback, or it
 *	was not taken, or the kernel has completed it because it gave way: such a folio
 *	is activated. A program can rely on this much here: the folio is off the LRU, and
 *	the scan has its reference to it, so the folio stays and the program can name it.
 *	It cannot rely on the folio staying as the write left it. A task that finds the
 *	folio in the swap cache locks it and maps it again, without a wait for the
 *	program, and then the end puts the folio back on the LRU. The kernel's own loop
 *	has a folio in this state between its write and the lock that it takes to free
 *	the folio.
 *	- bpf_reclaim_join_enqueue() suspends the frame of the folio into the queue
 *	  "finish". The scan resumes it at "written" at its join, in the scanning task. A
 *	  program brings the folios that it gave to other tasks together again there,
 *	  also those that gave way. No folio is locked while it waits for that.
 *	- bpf_reclaim_finish() does what the kernel does after its write, in the calling
 *	  task. It locks a clean folio if it can at once, and takes it off its mapping
 *	  and frees it if it is still clean and nothing else uses it. Any other folio
 *	  goes back on the LRU. The scan of the folio only counts it.
 *	- bpf_reclaim_keep() puts the folio back on the LRU and does not free it.
 *	Both leave the work to the scanning task where the calling task has interrupts
 *	off and the folio is to be freed or activated: the scanning task does it when it
 *	may sleep next, and at its join for a folio of an executor. The folio is not
 *	locked while it waits for that task either.
 *
 * bpf_reclaim_nr_pages() and bpf_reclaim_cgroup_id() read the folio at every node.
 * bpf_coro_frame_alloc_folio() gives the folio a coroutine frame at every node.
 *
 * list() gets no invocation, and every invocation that its code has in line is one that
 * it opened with bpf_reclaim_next(), inside the call. So list() promises that its code runs
 * in the scanning task, inside the shrink_folio_list() call that has the folio, and the
 * edges that need that task ask for it: an executor cannot take them.
 *
 * The queue "prepare" has no kfunc that takes a frame out. The kernel resumes the frames
 * inside bpf_reclaim_prepare_all(), which list() calls: the code that it resumes holds no
 * list, so it cannot come back to the kfunc. The kfunc is sleepable, so list() holds
 * nothing where it calls it, and the continuations run in the context of the queue. A folio
 * that has no write to do after stage (a) is not resumed. The kernel completes it and takes
 * it back: the scanning task runs the destroy function of the frame, with the folio at
 * "isolated", which is the drop of the queue. So does a folio that still waits when list()
 * returns, and the kernel's loop takes that folio. A frame that the queue does not take is
 * dropped as well: one that no folio hosts, one that finds BPF_RECLAIM_PREPARE_MAX folios
 * waiting, and one whose folio bpf_reclaim_prepare() declined for. The kernel destroys it
 * when the code that suspended it has returned to list(): inside the next kfunc that takes
 * the list, which may be bpf_reclaim_next(), or when list() returns. bpf_reclaim_next()
 * does not sleep, so the destroy function may run inside a section of list() there, with
 * interrupts off for one: it is code that does not sleep and that leaves what it takes.
 *
 * The queue "exec" is the way of a folio to another task, for its write. The keeper of
 * the kernel keeps it, see <linux/bpf_coro_queue.h>, with one instance for each key from 0
 * to BPF_RECLAIM_KEYS - 1. An executor is a task that runs a syscall program which is
 * bound to list(): a BPF kthread, or a thread of the loader. It begins a round with
 * bpf_reclaim_round_begin(), takes continuations out with bpf_reclaim_dequeue() and calls
 * them, and ends the round. The continuation writes and ends the folio, and the end does
 * its work on the folio in the executor. Then the folio goes back to its scan, which only
 * counts it and puts it on its lists. The scan collects its folios at its join, after the
 * kernel's loop. There it takes back, one at a time, each folio that no executor has taken
 * out, and writes it itself. It sleeps only for the folios that executors have in their
 * hands. A folio waits in the queue for 10 s at most, the keep time of its lock. Then the
 * keeper gives it back to its scan, and the queue of that key takes no folio until an
 * executor serves it again. The 10 s bound the wait in the queue, and not how long the
 * lock is held: the folio stays locked until its scan has it back, and only a scanning
 * task that is held up before its join leaves a folio in the queue for that long. A folio
 * that an executor drops with bpf_reclaim_drop() goes back to its scan as well. All of
 * these are the drop of the queue: the scanning task runs the destroy function of the
 * frame at its join, with the folio at "prepared", and the kernel's path completes the
 * folio. The join comes earlier where the kernel's loop has to wait, see reclaim_ext_join().
 *
 * The queue "finish" is the way of a folio back to its scanning task, after the write. A
 * frame in it is always resumed: by the scan at its join, in the scanning task, where it
 * may sleep. The join is after the kernel's loop, or earlier where that loop has to wait
 * for a folio: it does not wait while the extension holds folios locked. A call has
 * RECLAIM_EXEC_CAP folios with a frame at most, see bpf_coro_frame_alloc_folio(), and only
 * a frame that a folio hosts waits here. So the queue never has more than its capacity, and
 * no frame finds it full. The kernel enforces that number: a list of the LRU or of a
 * request is shorter, and a list of reclaim_pages() can be longer. What the queue drops is
 * a frame that no folio hosts, and one that the join has resumed once. A folio whose frame
 * waits here is not locked, so the kernel's loop does not join early for such folios alone.
 *
 * A destroy function ends the folio with an end kfunc, as the verifier requires. Where the
 * kernel runs it, the end is bpf_reclaim_finish(), whichever kfunc the code calls: the
 * kernel completes the folio from the node that it is at. The destroy function does not
 * sleep, so it cannot write, and it cannot suspend. So every folio that a program suspended
 * runs code of the program once more: its continuation, or its destroy function. The
 * destroy function runs only where the kernel takes a folio back, and a folio that its
 * code ends pays nothing for it.
 *
 * The cut. A large folio is stored in zswap page by page, 512 pages for a folio of 2 MB,
 * and the folio stays locked for that long. bpf_reclaim_write_cut() lets several tasks
 * store ranges of the pages at the same time. It is the write of the folio, an edge from
 * "prepared" to "written", so a folio is cut after its flush: in list() after
 * bpf_reclaim_prepare(), or in a continuation that waited in "prepare". A large folio is
 * unmapped and flushed once, like every folio that is prepared, and its pieces are work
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
 * The stages and the staged batch are those of the series [1] [2]. A larger batch keeps more
 * folios locked for longer [3]. Earlier work batches the flush for a fixed number of folios
 * [4] [5].
 *
 * [1] https://patch.msgid.link/20261118-file_folio_flush-v1-4-e9e739ed14e0@kernel.org
 * [2] https://lore.kernel.org/linux-mm/20261201-file_folio_flush-v2-0-994d587aec8e@kernel.org/
 * [3] https://lore.kernel.org/linux-mm/CAMgjq7DWWCF_iB+GmTciuXr=m=uk7mMmidvY=8yg6MH98X4oPg@mail.gmail.com/
 * [4] https://lore.kernel.org/linux-mm/20261031-batch-tlb-flush-v6-0-190539839eec@tencent.com/
 * [5] https://lore.kernel.org/linux-mm/CALf+9Yc3WjbG89uRWiDC_qYshJ5z_9WCrbEJe42Vbv+gJjs26g@mail.gmail.com/
 *
 * The path "reclaim_scan" is a request to reclaim from a memcg. Its scan takes lists of
 * folios off the LRU, and each list is one shrink_folio_list() call, which enters list().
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
 * the 10 s of the lease. The task sleeps only for the pieces that executors have in their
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
 * edge into "exec" stays at "prepared", and its scan joins outside any program.
 *
 * This file uses nothing but <linux/bpf_computation_graph.h>. The build compiles it for the
 * host as well, to check the graphs, see scripts/Makefile.computation_graph.
 */
#ifndef _MM_BPF_RECLAIM_GRAPH_H
#define _MM_BPF_RECLAIM_GRAPH_H

#include <linux/bpf_computation_graph.h>

/* nodes */
enum {
	F_ISOLATED,	/* off the LRU and off the list of its scan, not locked */
	F_PREPARED,	/* after stages (a) and (b): locked, unmapped, flushed, a write to do */
	F_WRITTEN,	/* after pageout() */
};

/* resources */
enum {
	F_R_ISOLATED,
	F_LOCK,
};

/* queues */
enum {
	F_Q_PREPARE,
	F_Q_EXEC,
	F_Q_FINISH,
};

/*
 * A task. No edge asks for PF_MEMALLOC: the scanning task has it from its scan, and an
 * executor has it from its round, see bpf_reclaim_round_begin().
 */
#define RECLAIM_TASK	BPF_COMPUTE_CTX_TASK
/* The task that scans, inside the shrink_folio_list() call that has the folio. */
#define RECLAIM_SCANNER	(RECLAIM_TASK | BPF_COMPUTE_CTX_SELF)
#define RECLAIM_MS	(1000ULL * 1000)
#define RECLAIM_S	(1000 * RECLAIM_MS)
/*
 * The folios that wait in one key of the queue "exec" at most. A folio that waits has its
 * frame in a slot of the reserve that the attach allocates, see RECLAIM_EXT_NR_SLOTS in
 * mm/bpf_reclaim.c. The reserve has this many slots for all scans, and 16 more for the
 * cache of each CPU. So a key takes nearly every folio that can have a frame, and a key
 * that is full declines while the reserve may have those few slots left.
 *
 * It is also the most folios of one scan that have a frame at a time, which bounds the
 * queue "finish": bpf_coro_frame_alloc_folio() gives a scan no more. A list of the LRU or
 * of a request has BPF_RECLAIM_LIST_MAX folios at most and never comes to the number. A
 * list of reclaim_pages() has every folio that its caller isolated on one node, which for
 * damon_pa_pageout() is a whole region, and such a scan can come to it.
 *
 * The number does not bound how long a folio waits. The lease does: after 10 s the keeper
 * gives the folio back, and the key declines until an executor serves it again. An
 * extension cannot give a key a smaller size, because the keeper reads the capacity of a
 * queue from its graph. An extension that wants its scans to write sooner declines in its
 * own code.
 */
#define RECLAIM_EXEC_CAP	4096

static const char *const reclaim_folio_nodes[] = {
	[F_ISOLATED] = "isolated",
	[F_PREPARED] = "prepared",
	[F_WRITTEN] = "written",
};

static const struct bpf_compute_resource reclaim_folio_res[] = {
	/*
	 * The folio is off the LRU, with the reference that the list of its scan had to it.
	 * The scan waits for its folios before it puts the list back, so a folio is kept for
	 * longer than its lock. No queue has its lease from the 30 s alone but "prepare" and
	 * "finish", which the scanning task serves before its call returns.
	 */
	[F_R_ISOLATED] = BPF_COMPUTE_RESOURCE("isolated", 30 * RECLAIM_S),
	/*
	 * The folio lock. A fault on the folio sleeps on it, until the write of the folio
	 * gives way to it. The keep time is the lease of the queue "exec". It bounds the wait
	 * in the queue, and not how long the lock is held: the scan takes a folio that waits
	 * back at its join, and nothing takes a folio from an executor that has it. A scan
	 * whose extension has BPF_RECLAIM_OPS_F_WAIT waits at its join instead, for as long as
	 * this. The 10 s are a start value and are not measured.
	 */
	[F_LOCK] = BPF_COMPUTE_RESOURCE("lock", 10 * RECLAIM_S),
};

static const struct bpf_compute_queue reclaim_folio_queues[] = {
	/*
	 * The folios of a list that wait for stages (a) and (b): bpf_reclaim_prepare_all()
	 * is one flush for all that wait. 1024 is BPF_RECLAIM_PREPARE_MAX, which is also the
	 * longest list that a request asks for. A frame that finds the queue full, or that
	 * no folio hosts, is dropped.
	 */
	[F_Q_PREPARE] = BPF_COMPUTE_KERNEL_QUEUE("prepare", RECLAIM_SCANNER,
			.flags = BPF_COMPUTE_Q_SLEEPS, .cap = 1024,
			.full = BPF_COMPUTE_DROP_NEW, .drop = BPF_COMPUTE_COMPLETE),
	/*
	 * The executors: one instance for each key. An instance takes RECLAIM_EXEC_CAP
	 * folios, see there. Syscall programs serve it, in a task.
	 */
	[F_Q_EXEC] = BPF_COMPUTE_PROG_QUEUE("exec", RECLAIM_TASK, BPF_PROG_TYPE_SYSCALL,
			"bpf_reclaim_cont",
			.flags = BPF_COMPUTE_Q_SLEEPS, .cap = RECLAIM_EXEC_CAP,
			.full = BPF_COMPUTE_DECLINE, .drop = BPF_COMPUTE_COMPLETE),
	/*
	 * The folios that wait for the join of their scan, which resumes each of them in the
	 * scanning task. A frame that waits is in a slot, and a scan has RECLAIM_EXEC_CAP
	 * slots at most, see bpf_coro_frame_alloc_folio(): the queue never has more, so no
	 * frame finds it full. A frame that no folio hosts is dropped, and so is one that the
	 * join has resumed once. The frame of a folio that gave way at its write waits like
	 * any other.
	 */
	[F_Q_FINISH] = BPF_COMPUTE_KERNEL_QUEUE("finish", RECLAIM_SCANNER,
			.flags = BPF_COMPUTE_Q_SLEEPS, .cap = RECLAIM_EXEC_CAP,
			.full = BPF_COMPUTE_DROP_NEW, .drop = BPF_COMPUTE_COMPLETE),
};

static const struct bpf_compute_edge reclaim_folio_edges[] = {
	/* The next folio of the list, in list(). */
	BPF_COMPUTE_OPEN("bpf_reclaim_next", F_ISOLATED, .acq = BIT(F_R_ISOLATED),
			 .ctx = RECLAIM_SCANNER),
	/* Stages (a) and (b) for this folio alone. It declines for a folio with no write to do. */
	BPF_COMPUTE_OP("bpf_reclaim_prepare", F_ISOLATED, F_PREPARED, .acq = BIT(F_LOCK),
		       .ctx = RECLAIM_SCANNER, .flags = BPF_COMPUTE_E_DECLINES),
	/* Stages (a) and (b) for all that wait: the folio goes on in bpf_reclaim_prepare_all(). */
	BPF_COMPUTE_ENQ("bpf_reclaim_prepare_enqueue", F_ISOLATED, F_PREPARED, F_Q_PREPARE,
			.acq = BIT(F_LOCK), .ctx = BPF_COMPUTE_CTX_SELF,
			.flags = BPF_COMPUTE_E_BATCHED),
	/* To an executor. Only the scanning task hands a folio over, so the join is its own. */
	BPF_COMPUTE_ENQ("bpf_reclaim_enqueue", F_PREPARED, F_PREPARED, F_Q_EXEC,
			.ctx = BPF_COMPUTE_CTX_SELF, .flags = BPF_COMPUTE_E_DECLINES),
	BPF_COMPUTE_DEQ("bpf_reclaim_dequeue", F_Q_EXEC, .ctx = RECLAIM_TASK),
	BPF_COMPUTE_DROP("bpf_reclaim_drop", F_Q_EXEC),
	/* The write of stage (c): pageout(), which may sleep. */
	BPF_COMPUTE_OP("bpf_reclaim_write", F_PREPARED, F_WRITTEN, .rel = BIT(F_LOCK),
		       .ctx = RECLAIM_TASK),
	/* Back to the scanning task, which resumes the folio at its join. */
	BPF_COMPUTE_ENQ("bpf_reclaim_join_enqueue", F_WRITTEN, F_WRITTEN, F_Q_FINISH,
			.ctx = RECLAIM_TASK),
	/* The kernel runs the rest of its own path from the node that the folio is at. */
	BPF_COMPUTE_END("bpf_reclaim_finish", BPF_COMPUTE_ANY, .ctx = RECLAIM_TASK),
	/* Back on the LRU, not reclaimed. */
	BPF_COMPUTE_END("bpf_reclaim_keep", F_ISOLATED, .ctx = RECLAIM_TASK,
			.flags = BPF_COMPUTE_E_ABANDON),
	BPF_COMPUTE_END("bpf_reclaim_keep", F_PREPARED, .ctx = RECLAIM_TASK,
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
	BPF_COMPUTE_OP("bpf_reclaim_write_cut", F_PREPARED, F_WRITTEN, .rel = BIT(F_LOCK),
		       .ctx = RECLAIM_SCANNER),
};

static const struct bpf_compute_entry reclaim_folio_entries[] = {
	/*
	 * list() gets a list and no folio. It opens its folios with bpf_reclaim_next(), in the
	 * scanning task, inside the shrink_folio_list() call that has them.
	 */
	BPF_COMPUTE_OPENER("bpf_reclaim_ops", "list", RECLAIM_SCANNER),
};

/*
 * The kfuncs of the extension that take no folio and no request: the batch of stages (a)
 * and (b) for the folios that wait in "prepare", the round of an executor, and the counters.
 * A program that calls one is a program of the path.
 */
static const char *const reclaim_folio_kfuncs[] = {
	"bpf_reclaim_prepare_all",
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
	.held = BIT(F_R_ISOLATED),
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
	S_SCANNED,
};

/* resources of "reclaim_scan" */
enum {
	S_R_PAGES,
};

/* queues of "reclaim_scan" */
enum {
	S_Q_SCAN,
};

static const char *const reclaim_scan_nodes[] = {
	[S_REQUESTED] = "requested",
	[S_SCANNED] = "scanned",
};

static const struct bpf_compute_resource reclaim_scan_res[] = {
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
	BPF_COMPUTE_END("bpf_reclaim_scan_done", BPF_COMPUTE_ANY),
	BPF_COMPUTE_READ("bpf_coro_frame_alloc_scan"),
};

static const struct bpf_compute_entry reclaim_scan_entries[] = {
	BPF_COMPUTE_ENTRY("bpf_reclaim_ops", "scan", S_REQUESTED, BPF_COMPUTE_CTX_TASK),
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
	[P_LOCK] = BPF_COMPUTE_RESOURCE("lock", 10 * RECLAIM_S, .borrowed = true),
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
