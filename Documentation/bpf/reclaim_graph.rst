.. SPDX-License-Identifier: GPL-2.0

==================
The reclaim graphs
==================

Reclaim has three paths that BPF programs steer: the way of one folio from its
unmap to its end, a request to reclaim from a memcg, and a piece of a large
folio on its way into zswap. Each is a computation graph, see
Documentation/bpf/computation_graph.rst. The graphs are in
``mm/bpf_reclaim_graph.h``, the queues and kfuncs in ``mm/bpf_reclaim.c``, and
the hooks in ``mm/vmscan.c`` and ``mm/memcontrol.c``. One extension is
attached at a time, as a ``struct bpf_reclaim_ops``.

The graphs state ``CAP_SYS_ADMIN``. The core asks for it when a program that
takes part in a path is loaded: ``folio()``, ``scan()`` and ``piece()`` of an
extension, a program that calls a kfunc of a path, and a program that is bound
to one of these. The paths have no check of their own.

1. The path of a folio
======================

``shrink_folio_list()`` works on a list of folios in three stages. Stage (a)
locks a folio, adds it to the swap cache and unmaps it. The unmap leaves the
TLB entries of the folio to a flush that can serve many folios, and the folio
waits locked in the *staged batch* until then. Stage (b) is that flush. Stage
(c) locks each folio again, writes it and frees it.

The kernel enters ``folio()`` in stage (a), right after the unmap, for a
folio that it would write: anonymous, in the swap cache, not mapped any more,
dirty, not pinned, in a scan that may write and may enter the filesystem. The
folio is the invocation of the path "reclaim_folio". The code runs in the
scanning task, with ``PF_MEMALLOC`` set and page faults disabled.

========== ==================================================================
Node       What the folio is
========== ==================================================================
unmapped   Isolated, locked and unmapped. TLB entries of it may wait for a
           flush that only the scanning task can run.
ready      Flushed and locked. Any task may write it.
written    The write is done or under way.
========== ==================================================================

============================== ========= ==================================
Kfunc                          Edge      What it does
============================== ========= ==================================
``bpf_reclaim_flush()``        unmapped  Flushes now, for this folio and for
                               to ready  the staged batch.
``bpf_reclaim_gather()``       unmapped  Suspends the frame into the queue
                               to ready  "gather". Does not decline.
``bpf_reclaim_enqueue()``      ready to  Suspends the frame into the queue
                               ready     "exec" of a key. May decline.
``bpf_reclaim_write()``        ready to  ``pageout()``. Sleeps.
                               written
``bpf_reclaim_write_cut()``    ready to  The write, with the store of a
                               written   large folio cut into pieces.
``bpf_reclaim_finish()``       any, end  Gives the folio to the kernel, which
                                         runs the rest of its path.
``bpf_reclaim_keep()``         any, end  Puts the folio back on the LRU, or
                                         on the active list.
``bpf_reclaim_dequeue()``      "exec"    Takes a continuation out, in a
                                         round.
``bpf_reclaim_drop()``         "exec"    Gives a continuation back.
============================== ========= ==================================

``bpf_coro_frame_alloc_folio()`` gives the folio a coroutine frame of up to
``BPF_RECLAIM_FRAME_ROOM`` bytes, in a slot of a reserve that the attach
allocates. ``bpf_reclaim_nr_pages()`` and ``bpf_reclaim_cgroup_id()`` read the
folio at every node. ``bpf_reclaim_round_begin()`` and
``bpf_reclaim_round_end()`` bound the round of an executor.
``bpf_reclaim_stat()`` reads the counters of ``enum bpf_reclaim_stat``. These
three take no folio, so they are no edges. The graph lists them, and a program
that calls one takes part in the path like a program that calls an edge.

1.1 The queue "gather"
----------------------

The queue is the staged batch of the scan, and the kernel serves it.

- A folio waits locked in the batch for one flush. ``bpf_reclaim_gather()``
  says how many folios the batch may have, from 1 to
  ``BPF_RECLAIM_GATHER_MAX`` (1024). It sets the size of a batch that the
  folio opens, and can only lower the size of one that it joins. A list of
  the scan bounds a batch as well.
- The kernel flushes when the batch is complete or the list has no more
  folios, and earlier before it waits for something. It then resumes each
  frame in the scanning task at "ready", in the order in which the folios
  came. The continuation may sleep.
- A folio that has no flush to wait for waits like the others. The kfunc does
  not ask, so the code behind the suspension is at "ready" for every folio.
- The queue does not decline. Its capacity is the largest batch, and a batch
  that is full is flushed, so the queue has room for every folio that has a
  frame of its own.
- Full policy: drop the new one. The only frame that the queue has no room
  for is one that no folio hosts. Its folio is dropped as below when
  ``folio()`` has returned.
- Drop: a folio that stage (c) cannot lock again, or that a fault has mapped
  again, is not resumed. The scanning task runs the destroy function of the
  frame, with the folio at "unmapped", and the kernel's path takes the folio.

1.2 The queue "exec"
--------------------

The queue is the way of a folio to another task for its write. The keeper of
the kernel keeps it, with one instance for each key from 0 to
``BPF_RECLAIM_KEYS`` - 1 (64).

- An *executor* is a task that runs a syscall program which is bound to
  ``folio()``: a BPF kthread or a thread of the loader. The program names
  ``folio()`` with ``__coro_prog()``, and libbpf loads ``folio()`` first and
  binds. An executor begins a round, takes continuations out, calls them
  where it may sleep, and ends the round. The continuation writes and ends
  the folio.
- The kernel wakes nobody. The code that enqueues wakes its executor with
  ``bpf_task_wake()``, if the executor waits in ``bpf_task_park()``.
- The scan collects its folios at its *join*, when it has nothing else to do
  for its list. An executor's end hands the folio back, and the scan frees it
  or puts it back with its own lists and counts. A scan that sleeps at its
  join is woken by the folio that comes back.
- Capacity: a key takes ``RECLAIM_EXEC_CAP`` (4096) folios, which is every
  slot of the reserve. So no key declines while a folio can have a frame.
- Lease: a folio waits for 20 ms at most, which is how long it may hold its
  lock. Then the keeper gives it back, and the key declines until an executor
  asks it again.
- The end of the server: the BPF kthread that last found a key empty is its
  server. When the body of that thread ends, the keeper gives back what waits
  in the key at once, and the key declines until an executor asks it again.
  A thread of the loader is no server, and the lease covers what it leaves.
  ``BPF_RECLAIM_STAT_EXPIRED`` counts the folios that the keeper gave back,
  after the lease or at the end of the server.
- Full policy: decline. The code goes on with the folio at "ready".
- Drop: the scan takes back, one for each call of its join, a folio that no
  executor has taken out. A folio also comes back after its lease, after the
  end of its server, and when an executor drops its handle. In each case the
  scanning task runs the destroy function of the frame at its join, with the
  folio at "ready", and the kernel's path takes the folio.
- A detach waits for the scans that have folios in the queue. Each takes its
  folios back at its join, so the close finds the queue empty.

1.3 Destroy functions
---------------------

Every folio that a program suspended runs code of the program once more: its
continuation, or its destroy function. The destroy function ends the folio
with an end kfunc. For a folio that the kernel takes back the end changes
nothing: the drop of the queue decides. The function does not sleep, so it
cannot write, and it cannot suspend. It runs only where the kernel takes a
folio back, so a folio that its code resumes or ends pays nothing for it.

2. The path of a request
========================

A request to reclaim from a memcg is the invocation of the path
"reclaim_scan". A program makes one with ``bpf_reclaim_request()``, which says
how many pages to reclaim, the swappiness, and how many folios a list off the
LRU has, up to ``BPF_RECLAIM_LIST_MAX`` (1024). The kernel makes one for a
memcg that is over ``memory.high`` and whose policy answered
``BPF_MEMCG_HIGH_ASYNC``, and enters ``scan()`` with it in the task that
charged, on its way back to user space.

========== ==================================================================
Node       What the request is
========== ==================================================================
requested  Made. It holds the pages that it asks for: nothing else reclaims
           them while it waits.
isolated   Kernel only: the scan has a list off the LRU, and the folios of
           the list are in "reclaim_folio".
scanned    The scan has run. The request says what it reclaimed and counted.
========== ==================================================================

================================== ============ ============================
Kfunc                              Edge         What it does
================================== ============ ============================
``bpf_reclaim_request()``          opens at     Makes a request.
                                   requested
``bpf_reclaim_scan_run()``         requested    Runs the kernel's scan in
                                   to scanned   the calling task. Sleeps.
``bpf_reclaim_scan_enqueue()``     requested    Suspends the frame into the
                                   to requested queue "scan" of a key. May
                                                decline.
``bpf_reclaim_scan_done()``        any, end     Ends the request.
``bpf_reclaim_scan_dequeue()``     "scan"       Takes a continuation out.
``bpf_reclaim_scan_drop()``        "scan"       Gives a continuation back.
================================== ============ ============================

``bpf_coro_frame_alloc_scan()`` gives the request a frame of up to
``BPF_RECLAIM_SCAN_FRAME_ROOM`` bytes, in the request.

A scan ends where it has reclaimed what the request asked for. A list has no
more folios than the request has left to reclaim, and the scan takes no list
behind that. This holds with the lists of the LRU, which have 32 folios, or 64
with MGLRU, and with a list size of the request's own. A large folio in the
last list can take the scan above the number by less than its size. A request
that has nothing left runs no scan.

The scan asks for the size of each list behind the static key of the path
"reclaim_scan". The key is on while a program of the path is loaded. A scan
that is no request does not ask, also while the key is on.

A request counts what its scan did in ``stat[]``, by ``enum bpf_reclaim_stat``.
``BPF_RECLAIM_STAT_LISTS`` counts the lists that the scan took off an LRU, and
``BPF_RECLAIM_STAT_LISTS_CONTENDED`` those for which another CPU waited for
the lock of the LRU when the scan released it. The scan holds that lock while
it takes a list, for longer the longer the list is. So the share of contended
lists says what the list size costs the other users of the LRU, and a
controller can lower the size by it. ``bpf_reclaim_stat()`` reads the sums of
all requests.

2.1 The queue "scan"
--------------------

The queue is the way of a request to another task, which reclaims for the
memcg. The keeper keeps it, with one instance for each key from 0 to
``BPF_RECLAIM_KEYS`` - 1.

- A *worker* is a task that runs a syscall program which is bound to the
  program of the request, by ``__coro_prog()`` as for an executor: a BPF
  kthread or a thread of the loader. It takes a continuation out and calls it
  at "requested", where the continuation runs the scan and ends the request.
  The kernel wakes nobody.
- A worker asks for a key, and any worker may ask for any key. So a pool
  that stops a worker has another worker ask for its key, and no request has
  to move.
- Full policy: fold. One request waits for a memcg in a key. The next one for
  that memcg becomes part of it, with its pages added. A request of the
  kernel folds before ``scan()`` is entered. A request that a program has
  folds in ``bpf_reclaim_scan_enqueue()``, which declines: the program still
  has the request, which asks for nothing any more, and ends it.
- Lease: a request waits for 100 ms at most. Then the keeper takes it back,
  and the key declines until a worker asks it again.
- The end of the server: as for "exec". When the BPF kthread that last found
  the key empty ends, the keeper takes back the request that waits there at
  once, and the key declines until a worker asks it again.
- Drop: hand back. A request comes back after its lease, after the end of its
  server, when the extension goes away, and when a worker drops its handle.
  The kernel frees it, and its own enforcement of ``memory.high`` holds for
  the memcg again: it queues the work of the memcg that reclaims for
  ``memory.high`` where a charge cannot. That is the kernel's own
  asynchronous path. It reclaims one charge batch for a memcg that is over
  ``memory.high``, and nothing otherwise. While the key declines, ``scan()``
  cannot give a request to it. A request that ``scan()`` ends without a scan
  is handed back in the task, which reclaims in line as it does without a
  policy.
- For a handle that a worker drops, the kernel runs the destroy function of
  the frame first, in a kernel thread, with the request at "requested". The
  destroy function ends the request.
- The poster has no call that reads what is pending. Its own code runs for
  every request that it posted and that a program handled: the continuation,
  the destroy function, or the code behind a decline. A request that the
  keeper took back while it waited is counted by
  ``BPF_RECLAIM_STAT_REQUESTS_HANDED_BACK``, and by
  ``BPF_RECLAIM_STAT_REQUESTS_EXPIRED`` if its lease ran out or its server
  ended: the two cases in which the key declines afterwards. The tracepoint
  ``bpf_coro_queue_back`` of the keeper says which of the two it was.

3. The path of a piece
======================

A large folio is stored in zswap page by page, 512 pages for a folio of 2 MB,
in one task and with the folio locked for that long.
``bpf_reclaim_write_cut()`` is ``bpf_reclaim_write()`` with that store cut
into *pieces*, which several tasks store at the same time. It is an edge of
the path of a folio from "ready" to "written", in the scanning task only. So a
folio is cut after its flush: in ``folio()`` after ``bpf_reclaim_flush()``, or
in a continuation that waited in "gather". A large folio is unmapped and
flushed once, like every folio of the staged batch, and its pieces are work
after the flush.

A piece is a range of the pages of the folio, and the invocation of the path
"reclaim_piece". The path is a child of the path of a folio. The graph of the
folio names ``bpf_reclaim_write_cut()`` as the kfunc that opens the pieces,
and the pieces borrow the lock of the folio, because they are stored under it.
The kernel does what ``pageout()`` does before the store, cuts the pages into
ranges of the same size, and enters ``piece()`` of the extension once for each
piece, in order, in the scanning task, inside the kfunc.
``struct bpf_reclaim_piece`` says which pages the piece has, its number, and
how many pieces the folio has.

========== ==================================================================
Node       What the piece is
========== ==================================================================
cut        With ``piece()``. Nobody is chosen to store it.
handed     With an executor, whose continuation runs.
========== ==================================================================

================================== ========== ==============================
Kfunc                              Edge       What it does
================================== ========== ==============================
``bpf_reclaim_piece_enqueue()``    cut to     Suspends the frame into the
                                   handed     queue "pieces" of a key. May
                                              decline.
``bpf_reclaim_piece_run()``        handed,    Stores the range in zswap, in
                                   end        the executor. Sleeps.
``bpf_reclaim_piece_leave()``      any, end   Leaves the piece to the
                                              scanning task, which stores
                                              it.
``bpf_reclaim_piece_dequeue()``    "pieces"   Takes a continuation out, in a
                                              round.
``bpf_reclaim_piece_drop()``       "pieces"   Gives a continuation back.
================================== ========== ==============================

``bpf_coro_frame_alloc_piece()`` gives the piece a frame of up to
``BPF_RECLAIM_PIECE_FRAME_ROOM`` (56) bytes, in the piece.
``bpf_reclaim_piece_stat()`` reads the counters of
``enum bpf_reclaim_piece_stat``. It takes no piece, and the graph lists it.

``piece()`` decides who stores each piece. It gives the piece to the executors
of a key, or leaves it to the scanning task with
``bpf_reclaim_piece_leave()``: that is the share of the scanning task that the
extension chooses. A piece that the queue declines is still with ``piece()``,
which leaves it as well.

The kfunc is the *join* of the pieces, before it returns. The scanning task
first stores the pieces that were left to it. Then it takes back the pieces
that still wait in a queue, one at a time and the last one cut first, and
stores each, while the executors go on from the other end. It waits only for
the pieces that executors have in their hands, for 50 us without a sleep and
then asleep, and the piece that comes back wakes it. Then the store and the
write end as ``zswap_store()`` and ``pageout()`` end them, and the folio is at
"written". The kfunc returns what ``bpf_reclaim_write()`` returns.

The kernel cuts fewer pieces than the code asks for if the folio does not have
that many of ``BPF_RECLAIM_PIECE_MIN`` (16) pages, and
``BPF_RECLAIM_PIECES_MAX`` (32) at most. It writes a folio whole, as
``bpf_reclaim_write()`` does, if the folio has fewer than two such pieces, if
zswap is off, if the extension has no ``piece()``, or if no record is free. A
folio whose write ends before the store has no pieces either: it was clean or
all zero, or zswap did not take it and it went to the swap device whole. zswap
takes every page of a folio or none. So the first piece whose store fails
makes the others give up, and the join undoes what was stored: the folio goes
to the swap device whole.

A *record* holds the pieces of one folio and their frames while the folio is
in the kfunc. Reclaim cannot allocate, so the attach allocates the records of
an extension that has ``piece()``. ``cuts`` of ``struct bpf_reclaim_ops`` says
how many, up to ``BPF_RECLAIM_CUTS_MAX`` (1024), and 0 asks for 16 and one for
each CPU. A scanning task has one record at a time.

A folio that is not cut pays nothing for the pieces. The cut and the join are
one kfunc and add no node to the path of a folio, and no code that a folio
without pieces runs differs. The path has no static key, because it has no
site outside its kfuncs.

3.1 The queue "pieces"
----------------------

The queue is the way of a piece to another task. The keeper keeps it, with one
instance for each key from 0 to ``BPF_RECLAIM_KEYS`` - 1, beside the instances
of "exec".

- An executor is a task that runs a syscall program which names ``piece()``
  with ``__coro_prog()``: a BPF kthread or a thread of the loader. In a round
  it takes a continuation out and calls it at "handed", where
  ``bpf_reclaim_piece_run()`` stores the range. Or it gives the piece back,
  with ``bpf_reclaim_piece_drop()``, or with ``bpf_reclaim_piece_leave()`` in
  the continuation.
- The kernel wakes nobody. ``piece()`` wakes its executor.
- Capacity: a key takes 64 pieces, which is two folios at the finest cut.
- Full policy: decline. A piece behind that many would be taken back before an
  executor came to it.
- Lease: none of its own. The lock is lent, so the lease of a piece runs from
  the join of its folio, and the keeper sets no timer. The join takes a piece
  that is pending back when the scanning task has stored its own share, long
  before the 20 ms of the lock are over.
- The end of the server: as for "exec". When the BPF kthread that last found
  the key empty ends, the keeper gives the pieces that wait there back to
  their scanning tasks at once, and the key declines until an executor asks it
  again.
- Drop: complete. The scanning task stores a piece that comes back: one that
  it takes back at the join, one that an executor drops or leaves, and one
  that the keeper gives back at the end of the server.
- A detach waits for the scans that have a call open. Every cut is joined
  inside its call, so the close finds the queue empty.

3.2 What the kernel counts
--------------------------

The kernel counts only what no program sees, in
``enum bpf_reclaim_piece_stat``: the calls whose write ended before any piece
(``WHOLE``), the pieces that the join took back (``TAKEN_BACK``), the pieces
that came back at the end of their server (``EXPIRED``), and the pieces whose
store failed (``FAILED``).

A program counts what its own call does, in a map of its own. A folio that was
cut enters ``piece()`` once for each piece, with ``index`` 0 first. A piece is
with the executors where ``bpf_reclaim_piece_enqueue()`` returns true. An
executor takes it out with ``bpf_reclaim_piece_dequeue()``, and stores it or
gives it back with a kfunc. A piece that was enqueued and not dequeued was
taken back or has expired.

3.3 The frame of a piece, and how a piece ends
----------------------------------------------

The frame of a piece is in the piece and holds nothing else, which the
verifier checks. It has a continuation and a destroy function, as every frame
that programs call. The destroy function is verified at "handed" as code that
does not sleep, so it ends the piece with ``bpf_reclaim_piece_leave()``.

A piece that waits in the queue ends in one of five ways. The table says which
code of its frame runs in each, and who counts the piece:

============================== ===================== ==========================
How the piece ends             Code of the frame     Who counts it
============================== ===================== ==========================
An executor calls it           The continuation      The program
An executor destroys it        The destroy function  The program
An executor drops it           None                  The program
The join takes it back         None                  The kernel, ``TAKEN_BACK``
The server of its key ends     None                  The kernel, ``EXPIRED``
============================== ===================== ==========================

An executor that took the continuation out calls it, and the continuation
stores the piece with ``bpf_reclaim_piece_run()`` or leaves it with
``bpf_reclaim_piece_leave()``. Or the executor calls the destroy function in
its place, or it gives the handle back with ``bpf_reclaim_piece_drop()``. In
these three ways code or a call of the program ends the piece, so the program
counts it. In the other two no code of the program runs, and no call of the
program is the cause, so the kernel counts the piece, see 3.2. The scanning
task stores every piece that a continuation did not store.

The kernel does not run the destroy function for a piece that comes back in
these two ways, as it does for a folio of "exec". The piece never took the
edge and is at "cut", where the function is not verified. And the join is
inside a kfunc that a program called, where the kernel destroys no frame. A
folio differs in both: the edge into "exec" stays at "ready", and the scan
joins outside any program.

A program settles these two after ``bpf_reclaim_write_cut()`` returns, in the
scanning task. Every piece of the folio has ended by then. So a piece of the
folio that the program enqueued, and that no executor called, destroyed or
dropped, came back in one of the two ways. The program takes back there what
it kept for such a piece, like its count of the pieces that a key has. An
executor counts a piece before the kfunc that ends it, because the join may be
over when that kfunc returns.

Two uses
========

*Executors that scale with load.* ``folio()`` lets each folio wait in
"gather" and gives it to "exec" after the flush. Executor threads compress
the folios in rounds, beside the scanning task. A scheduler in the loader
adds and removes executors by what the queues hold. With no executor the scan
writes every folio itself at its join, so the path degrades to the kernel's.

*A pool of proactive reclaimers.* A controller posts requests for memcgs to
the keys of "scan", and workers run their scans. The controller varies the
size of the staged batch, the size of a list, and the number of workers. A
policy of a memcg that answers ``BPF_MEMCG_HIGH_ASYNC`` sends the reclaim for
``memory.high`` the same way.

Limits
======

- ``folio()`` must be sleepable to write, because ``pageout()`` sleeps. A
  ``folio()`` that is not sleepable writes in a continuation: after "gather"
  in the scanning task, or in an executor.
- The join of a scan always takes back a folio that no executor has taken
  out. The scanning task has nothing else to do there, so it writes. The only
  flag of ``struct bpf_reclaim_ops`` is ``BPF_RECLAIM_OPS_F_INDIRECT``, which
  calls ``folio()`` through the struct_ops member, to compare with the direct
  call.
- The capacity of a key of "exec" is that of the graph. An extension cannot
  give a key a smaller size: the keeper reads the capacity of a queue from
  its graph. An extension that wants its scans to write sooner declines in
  its own code.
- No destroy function runs for a request that the keeper takes back while it
  waits: after its lease, after the end of its server, and when the extension
  goes away. The keeper holds the program of such a frame while it waits and
  lets go of it before it hands the request back, so the code of the frame
  may be gone. The frame is in the request and holds nothing else.
- The work that reclaims for ``memory.high`` after a hand-back reclaims one
  charge batch. The tasks that charge next reclaim the rest in line, because
  the key is stalled.
- The 100 ms of the lease of "scan" are a start value that is not measured.
- ``BPF_RECLAIM_STAT_LISTS_CONTENDED`` is one look at the lock of the LRU,
  when the scan releases it for a list. It says that a CPU waited then, and
  not for how long. Only the lists of requests count: the scans of kswapd, of
  a charge and of ``memory.reclaim`` have the lists of the LRU and count none.
- Pieces are for zswap alone. The swap device takes a folio as one write.
- No code of the program runs for a piece that the scanning task takes back at
  the join, or that comes back at the end of its server, see 3.3. The kernel
  counts both.
- Of ``enum bpf_memcg_high_request`` reclaim uses ``BPF_MEMCG_HIGH_ASYNC``
  only. ``BPF_MEMCG_HIGH_DEFER_INLINE`` belongs to ``bpf_memcg_high_defer()``
  and has nothing to do with these paths.
