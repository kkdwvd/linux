.. SPDX-License-Identifier: GPL-2.0

==================
The reclaim graphs
==================

Reclaim has three paths that BPF programs steer: the way of one folio from the
list of its scan to its end, a request to reclaim from a memcg, and a piece of
a large folio on its way into zswap. Each is a computation graph, see
Documentation/bpf/computation_graph.rst. The graphs are in
``mm/bpf_reclaim_graph.h``, the queues and kfuncs in ``mm/bpf_reclaim.c``, and
the hooks in ``mm/vmscan.c`` and ``mm/memcontrol.c``. One extension is
attached at a time, as a ``struct bpf_reclaim_ops``.

The graphs state ``CAP_SYS_ADMIN``. The core asks for it when a program that
takes part in a path is loaded: ``list()``, ``scan()`` and ``piece()`` of an
extension, a program that calls a kfunc of a path, and a program that is bound
to one of these. The paths have no check of their own.

1. The path of a folio
======================

``shrink_folio_list()`` works on a list of folios that a scan took off an LRU,
in three stages. Stage (a), ``reclaim_folio_prepare()``, locks a folio,
decides about it, adds it to the swap cache and unmaps it. The unmap leaves
the TLB entries of the folio to a flush that can serve many folios, and the
folio stays locked until then. Stage (b) is that flush,
``try_to_unmap_flush()``. Stage (c), ``reclaim_folio_reclaim()`` and
``reclaim_folio_settle()``, checks the folio again, writes it with
``pageout()`` and frees it. The kernel's own loop runs the stages for a
*staged batch* of folios at a time: it unlocks the batch after the flush, and
stage (c) locks each folio again. The batch is one folio by default. ``batch``
of ``struct bpf_reclaim_ops`` sets it, up to ``BPF_RECLAIM_LIST_MAX`` (1024),
for the folios that an extension leaves to the kernel.

The kernel calls ``list()`` of the extension once for each list, before its
own loop. The member runs in the scanning task, with ``PF_MEMALLOC`` set and
page faults disabled. ``struct bpf_reclaim_list`` says what the scan is and
the request that it runs for, if any. The member gets no folio. Its code takes
the folios off the list with ``bpf_reclaim_next()``, and each folio is an
invocation of the path "reclaim_folio". When ``list()`` returns, the kernel's
loop takes every folio that is still on the list and every folio that the code
left to it. Then the call joins: it waits for the folios that other tasks
have. It joins earlier where the kernel's loop has to wait, see below.
Outside proactive reclaim, a call that could not demote some of its folios
enters ``list()`` a second time, after its join, with those folios as its
list. The call then joins again. ``list()`` is the one member that an
extension must have. It may be sleepable, and must be to prepare or to write
a folio.

The path has three boundaries for a folio: before stages (a) and (b), before
the write, and before the end. The kfuncs run the functions of these stages
for the folios of the extension. Stages (a) and (b) are one operation of the
kernel for all the folios that wait for it, so no code of a program runs
between an unmap and its flush.

``list()`` is an opener: the graph lists it with ``BPF_COMPUTE_OPENER()``,
see Documentation/bpf/computation_graph.rst. It gets no invocation, and every
folio that its code has in line is one that it opened with
``bpf_reclaim_next()``, inside the call. So ``list()`` promises that its code
runs in the scanning task, inside the ``shrink_folio_list()`` call that has
the folio. The edges that need that task ask for it, and an executor cannot
take them.

========== ==================================================================
Node       What the folio is
========== ==================================================================
isolated   Off the LRU and off the list of its scan, not locked. Only the
           scanning task has a folio here.
prepared   Locked, in the swap cache, unmapped, flushed and dirty: it has a
           write to do. Any task may write it. A fault on it waits for the
           lock, and the write gives way to the fault.
written    The write is done or under way, or the kernel did not write the
           folio. The folio is not locked, and still off the LRU. A folio
           that a task waited for is complete: the kernel has activated it.
========== ==================================================================

A folio holds the resource "isolated", with a keep time of 30 s, at every
node: ``bpf_reclaim_next()`` acquires it. It holds the resource "lock", 10 s,
from "prepared" until its write. The leases of the queues below come from these
keep times.

================================== ============ ==============================
Kfunc                              Edge         What it does
================================== ============ ==============================
``bpf_reclaim_next()``             opens at     Takes the next folio off the
                                   isolated     list. NULL at its end, and
                                                while the code has a folio in
                                                line.
``bpf_reclaim_prepare()``          isolated     Stages (a) and (b) for this
                                   to prepared  folio alone. Sleeps. May
                                                decline: the kernel has
                                                completed the folio then.
``bpf_reclaim_prepare_enqueue()``  isolated     Suspends the frame into the
                                   to prepared  queue "prepare" of the list.
                                                Does not decline.
``bpf_reclaim_enqueue()``          prepared     Suspends the frame into the
                                   to prepared  queue "exec" of a key. May
                                                decline.
``bpf_reclaim_write()``            prepared     ``pageout()``. Sleeps. Leaves
                                   to written   the folio unlocked. Gives way
                                                to a task that waits for the
                                                folio: the kernel has
                                                completed the folio then.
``bpf_reclaim_write_cut()``        prepared     The write, with the store of a
                                   to written   large folio cut into pieces.
                                                The same for a folio that a
                                                task waits for.
``bpf_reclaim_join_enqueue()``     written      Suspends the frame into the
                                   to written   queue "finish". Does not
                                                decline.
``bpf_reclaim_finish()``           any, end     Gives the folio to the kernel,
                                                which runs the rest of its
                                                path.
``bpf_reclaim_keep()``             any, end     Puts the folio back on the
                                                LRU, or on the active list.
``bpf_reclaim_dequeue()``          "exec"       Takes a continuation out, in a
                                                round.
``bpf_reclaim_drop()``             "exec"       Gives a continuation back.
================================== ============ ==============================

``bpf_coro_frame_alloc_folio()`` gives the folio a coroutine frame of up to
``BPF_RECLAIM_FRAME_ROOM`` (192) bytes, in a slot of a reserve that the attach
allocates. ``bpf_reclaim_nr_pages()`` and ``bpf_reclaim_cgroup_id()`` read the
folio at every node. ``bpf_reclaim_prepare_all()`` runs stages (a) and (b) for
the folios that wait in "prepare", see 1.1. ``bpf_reclaim_round_begin()`` and
``bpf_reclaim_round_end()`` bound the round of an executor.
``bpf_reclaim_stat()`` reads the counters of ``enum bpf_reclaim_stat``. These
four take no folio, so they are no edges. The graph lists them, and a program
that calls one takes part in the path like a program that calls an edge.

``bpf_reclaim_next()``, ``bpf_reclaim_prepare()``,
``bpf_reclaim_prepare_enqueue()`` and ``bpf_reclaim_prepare_all()`` are kfuncs
of struct_ops programs alone, so an executor does not call them.

The code has one folio in line at a time. It ends the folio, or suspends the
frame that holds it, before ``bpf_reclaim_next()`` gives it the next one.

``bpf_reclaim_prepare()`` takes a folio to "prepared" if stage (a) leaves it
with a write that stage (c) would do: anonymous, in the swap cache, not mapped
any more, dirty, not pinned, in a scan that may write and may enter the
filesystem, and no task waits for it already. It declines for every other
folio. The kernel has then decided what becomes of the folio, or it leaves the
folio to its own loop. It completes the folio before the kfunc returns: it
does what it decided, or it unlocks a folio that its own loop goes on with. So
nothing stays locked. The code holds only the invocation, at "isolated", and
ends it. That end, a ``bpf_reclaim_keep()`` and another
``bpf_reclaim_prepare()`` change nothing for the folio and count nothing. A
``bpf_reclaim_prepare_enqueue()`` of the folio is refused, see 1.1.

Stage (a) for an extension does not wait, because the code may hold other
folios locked. Where the kernel's stage would wait, or would take the folio
from its caller, it leaves the folio to the kernel's loop instead: a folio
whose swap allocation would wait for a discard, a folio under writeback that
the stage would wait for, which is case 3 in ``reclaim_folio_prepare()``, and
a small folio that is poisoned. The kernel's loop does not wait for such a
folio while other folios stay locked either. Before it waits, it flushes and
unlocks its staged batch, and the call joins if the extension holds folios
that may be locked: the folios with its executors. A folio in "finish" is not
locked, and the loop does not join for it. The join writes folios, runs code
of the extension and waits for executors, so the loop holds no folio of its
own across it. It unlocks the folio that it has, joins, and tries that folio
again, for a discard as for writeback. The join after the loop finds nothing
to do then. A swap allocation asks for this only while a discard is pending
on a swap device. One that fails for another reason, as with no swap left,
fails at once and joins nothing.

``bpf_reclaim_finish()`` gives the folio to the kernel at every node:

- At "isolated" the kernel's loop takes the folio when ``list()`` has
  returned, as it takes a folio that never came off the list. For a folio
  that ``bpf_reclaim_prepare()`` declined for, the end only ends the
  invocation.
- At "prepared" the kernel runs stage (c) for the folio in the scanning task,
  where that task may sleep: in the next ``bpf_reclaim_prepare()`` or
  ``bpf_reclaim_prepare_all()``, at the return of ``list()``, or at the join.
  The folio waits locked until then. A folio that an executor ends here is
  written at the join. Stage (c) does not write a folio that a task waits for
  by then: it activates the folio and unlocks it, see below.
- At "written" the calling task does what the kernel does after its write.
  It locks a folio that the write left clean, if it can at once, and frees it
  if it is still clean and nothing else uses it. It activates a folio that
  nothing took, and puts any other folio back on the LRU. An executor does
  this work itself, and its scan only counts the folio at the join. For a
  folio whose write gave way to a task, the end only ends the invocation, see
  below. ``BPF_RECLAIM_STAT_FREED`` counts by outcome: a folio that was to be
  freed and was not goes back on the LRU and counts as
  ``BPF_RECLAIM_STAT_PUT_BACK``. A task has locked it, has mapped it again or
  holds a reference to it, or it is dirty again.

``bpf_reclaim_keep()`` ends the folio at every node without reclaiming it. The
calling task does the work on the folio. A folio that it ends at "isolated"
counts as scanned, as one that stage (a) locks and keeps does. It activates a
folio that is not locked as well, at "isolated" and at "written": the folio is
off the LRU, so nothing else moves it between the lists. Only the swap space
of the folio needs the lock. An activation frees it where swap is nearly full
or the folio is mlocked, and for a folio that is not locked it does so only
if the kernel can lock the folio at once.

A folio at "written" is not locked. ``bpf_reclaim_write()`` and
``bpf_reclaim_write_cut()`` leave it unlocked for every outcome, and the
outcome is what the kernel knows when the write returns. The kernel's own
loop has a folio in this state between its write, which unlocks the folio,
and the lock that it takes at once to free it. Here the state lasts as long
as the code lets the folio wait: for the join in "finish", or for the
scanning task after an end with interrupts off. A program can rely on this
much at "written": the folio is off the LRU, and its scan has a reference to
it, so the folio stays and the code can name it and read it. A program
cannot rely on the folio staying as the write left it. A task that finds the
folio in the swap cache locks it and maps it again, without a wait for the
code. The end looks again, as the kernel's loop does after its lock, and
puts such a folio back on the LRU.

An end does not free or activate a folio with interrupts off. That work takes
the locks of the swap cache and of the mapping, which are taken with
interrupts on, and a free may flush the TLB on other CPUs. Code can have
interrupts off where it ends a folio: in a section of its own, and in a
destroy function that the kernel runs inside ``bpf_reclaim_next()``, see 1.4.
The scanning task does the work where it may sleep next: in the next
``bpf_reclaim_prepare()`` or ``bpf_reclaim_prepare_all()``, at the return of
``list()``, or at the join. An executor's folio goes back to its scan for
this work. The folio is not locked while it waits for that task: a folio at
"written" is not locked anyway, and the end unlocks one at "prepared" that
is to be activated. The counters are the same as with interrupts on. The
test is for interrupts alone. On PREEMPT_RT those locks sleep, and an end
inside a section that has preemption off and interrupts on is not left to
the scanning task.

A folio that waits at "prepared" is locked, and a task that needs it waits for
the lock: a fault that finds the folio by its swap entry, also one of
``get_user_pages()`` or of khugepaged, swapoff, ``UFFDIO_MOVE``, or ksmd for a
KSM page. The write gives way to such a task. ``bpf_reclaim_write()`` and
``bpf_reclaim_write_cut()`` do not write a folio that a task waits for. The
kernel activates and unlocks the folio before the kfunc returns, so the task
has the folio at once, and a fault maps it from the swap cache. The kfunc
returns ``BPF_RECLAIM_NOT_WRITTEN``. Stage (c) does the same for a folio that
the code gave to the kernel at "prepared". The kernel's own loop gives a
fault the same, because it unlocks a folio after the flush.
``BPF_RECLAIM_STAT_YIELDED`` counts these folios. They are what a batch
loses: the folios that were touched while they waited prepared.

A folio that gave way is complete, like one that ``bpf_reclaim_prepare()``
declined for. The code holds only the invocation, at "written", and ends it.
That end changes nothing for the folio and counts nothing, whichever it is
and wherever it runs: in the scanning task or in an executor, with interrupts
on or off. The task that waited does not wait for it. The frame of such a
folio may wait in "finish" as well, see 1.3.

The kernel would not write such a folio without the yield either. A task that
waits holds a reference to the folio, and ``pageout()`` keeps a folio that
has one. The write would unlock the folio as well, so the task would have it
at the same time. The yield changes the rest: the folio is activated where it
would be kept, the kernel completes it inside the kfunc, so that its end
changes and counts nothing, and the folio counts as
``BPF_RECLAIM_STAT_YIELDED`` and not as ``BPF_RECLAIM_STAT_WRITTEN``.

The sign is the flag ``PG_waiters`` of the folio, and it has limits:

- The flag is tested once, where the write would start. A task that comes to
  wait during the write waits for the write.
- ``BPF_RECLAIM_STAT_YIELDED`` counts a folio whose lock any task waits for,
  not only a fault: ksmd, swapoff and ``UFFDIO_MOVE`` count as well.
- The count is an upper bound. The flag says that a task came to wait, and
  not that it still waits: a task that a fatal signal took out of its wait
  leaves the flag, and the folio gives way to nobody.
- A folio that is marked as poisoned does not count, though
  ``memory_failure()`` waits for its lock too. The write kfuncs do not write
  it, and it counts neither as yielded nor as written. ``memory_failure()``
  marks a large folio only after it has locked it once, and that wait
  counts.
- A task that has found the folio and does not wait yet holds a reference
  and sets no flag. It is not counted. ``pageout()`` does not write such a
  folio either: the folio is kept, and the outcome is
  ``BPF_RECLAIM_NOT_WRITTEN`` as well. The write unlocks that folio too, so
  the task has it when the kfunc returns. The folio is not activated, and its
  end counts. The outcome does not tell the two apart.
- The flag may be left from an earlier wait. So stage (a) gives the extension
  no folio whose flag is set already. The prepare declines for it, and the
  kernel unlocks it after the flush, which wakes the task and clears the
  flag. A flag that the write finds was set while the folio waited prepared.

1.1 The queue "prepare"
-----------------------

The queue is the batch of one flush for the folios of a list. The kernel
serves it in the scanning task, and each list has its own.

- A folio waits at "isolated", with its frame in a slot of the folio.
  ``bpf_reclaim_prepare_enqueue()`` suspends the frame into the queue of the
  list that the folio came off.
- ``bpf_reclaim_prepare_all()`` runs stage (a) for every folio that waits, in
  the order in which they came, and then one flush for all of them. So the
  number of folios that the code lets wait before it calls the kfunc is the
  batch of the flush. The folios stay locked from their stage (a) on, across
  the flush. ``BPF_RECLAIM_STAT_PREPARED`` divided by
  ``BPF_RECLAIM_STAT_FLUSHES`` is the batch in effect.
- The kfunc then resumes each folio that has a write to do at "prepared", in
  the same order, in the scanning task, before it returns. The continuation
  may sleep. It holds no list, so it cannot call the kfunc again. The kfunc
  and ``bpf_reclaim_next()`` also check this at run time: called while the
  kernel resumes or destroys a frame, they warn once and return 0 or NULL.
  The kfunc returns the number of frames that it resumed.
- A continuation that the kernel unwinds has ended its folio in its landing
  pads, with ``bpf_reclaim_finish()``. The kfunc goes on with the next folio,
  and ``list()`` goes on behind the kfunc.
- Capacity: a list takes ``BPF_RECLAIM_PREPARE_MAX`` (1024) folios, which is
  also the longest list that a request asks for. The list bounds a batch as
  well, because ``list()`` gets one list at a time.
- Full policy: drop the new one. The queue does not decline. It drops a frame
  that finds 1024 folios waiting, one that no folio hosts, and one whose
  folio ``bpf_reclaim_prepare()`` declined for, which has nothing to wait
  for. The kernel drops the frame as below when the code that suspended it
  has returned to ``list()``: inside the next ``bpf_reclaim_next()`` or
  ``bpf_reclaim_prepare_all()``, or at the return of ``list()``.
- Lease: 30 s, the keep time of "isolated". The kernel sets no timer, because
  the scanning task serves the queue before ``list()`` returns.
- Drop: complete. A folio that has no write to do after its stage (a) is not
  resumed. The kernel completes it first, as for a ``bpf_reclaim_prepare()``
  that declines: it does what its stage (a) decided. Then
  ``bpf_reclaim_prepare_all()`` runs the destroy function of its frame, with
  the folio at "isolated", which ends what is left, the invocation. It does
  this before it resumes the others, so that no such folio stays locked while
  they are written. A folio that still waits when ``list()`` returns, and one
  whose frame the queue had no room for, are dropped with the destroy
  function of the frame as well, and the kernel's loop takes them. For a
  folio that ``bpf_reclaim_prepare()`` declined for, the destroy function
  ends the invocation alone.

1.2 The queue "exec"
--------------------

The queue is the way of a folio to another task for its write. The keeper of
the kernel keeps it, with one instance for each key from 0 to
``BPF_RECLAIM_KEYS`` - 1 (64).

- A folio waits at "prepared", with its frame in a slot of the folio. Only the
  scanning task hands a folio over, with ``bpf_reclaim_enqueue()``: in
  ``list()``, or in a continuation that ``bpf_reclaim_prepare_all()`` resumed.
  So the join is its own.
- An *executor* is a task that runs a syscall program which is bound to
  ``list()``: a BPF kthread or a thread of the loader. The program names
  ``list()`` with ``__coro_prog()``, and libbpf loads ``list()`` first and
  binds. An executor begins a round, takes continuations out, calls them
  where it may sleep, and ends the round. The continuation writes and ends
  the folio.
- The kernel wakes nobody. The code that enqueues wakes its executor with
  ``bpf_task_wake()``, if the executor waits in ``bpf_task_park()``.
- The swap writes of a round are batched as those of a scan are: a batch
  goes out when it has ``SWAP_CLUSTER_MAX`` (32) folios, when the next folio
  does not follow the last one on the device, and at once on a device that
  is synchronous. What is left goes out when ``bpf_reclaim_dequeue()`` finds
  nothing and when the round ends. So fewer than ``SWAP_CLUSTER_MAX`` folios
  wait for that.
- The scan collects its folios at its *join*, when it has nothing else to do
  for its list, or earlier, where the kernel's loop has to wait for a folio
  of its own. An executor's end does its work on the folio in the executor
  and hands the folio back, and the scan counts it and puts it on its own
  lists. An end at "prepared" leaves stage (c) to the scan, which runs it at
  the join. So does an end with interrupts off that frees or activates the
  folio: the scan does that work at the join, and the folio is not locked
  until then. A scan that sleeps at its join is woken by the folio that comes
  back.
- Capacity: a key takes ``RECLAIM_EXEC_CAP`` (4096) folios. A call has that
  many folios with a frame at most, see 1.3. The reserve has
  ``RECLAIM_EXEC_CAP`` slots and 16 more for each CPU, which the CPU may keep
  in its cache while another CPU finds none. So a key that several calls
  hand folios to can decline while the reserve still has a slot.
- Lease: a folio waits for 10 s at most, the keep time of its lock. Then the
  keeper gives it back, and the key declines until an executor asks it again.
  The lease bounds the wait in the queue, and not how long the lock is held.
  The folio stays locked until its scan has it back. The scan takes a folio
  that waits back at its join, so only a scanning task that is held up before
  its join leaves a folio in the queue for the 10 s. Nothing takes a folio
  from an executor that has it. An extension with ``BPF_RECLAIM_OPS_F_WAIT``
  in ``flags`` has its scans wait at the join instead, see below, and the
  lease bounds that wait.
- The end of the server: the BPF kthread that last found a key empty is its
  server. When the body of that thread ends, the keeper gives back what waits
  in the key at once, and the key declines until an executor asks it again.
  A thread of the loader is no server, and the lease covers what it leaves.
  ``BPF_RECLAIM_STAT_EXPIRED`` counts the folios that the keeper gave back,
  after the lease or at the end of the server.
- Full policy: decline. The code goes on with the folio at "prepared".
- Drop: the scan takes back, one for each call of its join, a folio that no
  executor has taken out. With ``BPF_RECLAIM_OPS_F_WAIT`` it takes none back:
  it sleeps until the folio that it gave out last is back, and is woken once
  for the folios of a key, which an executor takes first in, first out. A
  folio that no executor takes out comes back after its lease, and the scan
  writes it as one that it took back. A folio also comes back after its
  lease, after the end of its server, and when an executor drops its handle.
  In each case the scanning task runs the destroy function of the frame at
  its join, with the folio at "prepared", and the kernel's path takes the
  folio.
- A detach waits for the scans that have folios in the queue. Each takes its
  folios back at its join, so the close finds the queue empty.

1.3 The queue "finish"
----------------------

The queue is the way of a folio back to its scanning task, after the write.
The kernel serves it at the join of the scan.

- A folio waits at "written", with its frame in a slot of the folio.
  ``bpf_reclaim_join_enqueue()`` suspends the frame. Any task that has the
  folio at "written" may call it: the scanning task, or an executor, whose
  folio goes back to its scan with the frame. A program brings the folios that
  it gave to other tasks together again there.
- No folio is locked while its frame waits, so no task waits for the join. A
  task that needs the folio meanwhile locks it and maps it again from the
  swap cache. The continuation finds the folio so, and its
  ``bpf_reclaim_finish()`` puts it back on the LRU. The kernel's loop does
  not join early for the folios of this queue alone.
- The frame of a folio whose write gave way waits like every other, and the
  join resumes it. The folio is complete while the frame waits. "prepare"
  refuses the frame of a folio that the kernel has completed, and "finish"
  takes it, by one rule: a queue takes such a frame if the folio is at the
  node where the queue resumes it. A folio that ``bpf_reclaim_prepare()``
  declined for is never at "prepared". A folio that gave way is at "written".
- The scan resumes each frame at "written" at its join, in the scanning task:
  after ``list()`` has returned and the kernel's loop has run, or earlier,
  where that loop has to wait. The continuation may sleep.
  ``BPF_RECLAIM_STAT_JOINED`` counts these.
- Capacity: ``RECLAIM_EXEC_CAP`` (4096), as for a key of "exec". A call has
  that many folios with a frame at most: beyond that,
  ``bpf_coro_frame_alloc_folio()`` returns NULL and
  ``BPF_RECLAIM_STAT_NO_SLOT`` counts it. Only a frame that a folio hosts
  waits here. So the queue never has more than its capacity, and no frame
  finds it full. A list of the LRU or of a request has
  ``BPF_RECLAIM_LIST_MAX`` (1024) folios at most, so its call does not come
  to that number. A list of ``reclaim_pages()`` can: it has every folio that
  its caller isolated on one node, which for DAMON is a whole region.
- Full policy: drop the new one. The queue does not decline. What it drops
  is a frame that no folio hosts, which has no slot to wait in, and a frame
  that the join has resumed once. So the join resumes every folio once at
  most, and ends.
- Lease: 30 s, the keep time of "isolated". The kernel sets no timer, because
  the scan resumes every frame that waits before its call returns.
- Drop: complete. The kernel destroys a frame that the queue drops when the
  code that suspended it has returned, with the folio at "written", and
  completes the folio from there. An executor has no call to leave such a
  frame with, so a kernel thread destroys it. A frame that waits in the queue
  is always resumed.

1.4 Destroy functions
---------------------

The kernel runs the destroy function of a frame, in place of its continuation,
for a folio that it takes back:

- out of "prepare", with the folio at "isolated": the folio had no write to do
  after its stage (a), the queue had no room for the frame, the folio was one
  that ``bpf_reclaim_prepare()`` had declined for, or ``list()`` returned
  without a ``bpf_reclaim_prepare_all()`` for it;
- out of "exec", with the folio at "prepared": the join took it back, its
  lease ran out, its server ended, or an executor dropped the handle;
- for "finish", with the folio at "written": no folio hosts the frame, or
  the join has resumed it once.

The scanning task runs these when the code that suspended the frame has
returned: inside ``bpf_reclaim_prepare_all()`` and the next
``bpf_reclaim_next()``, at the return of ``list()``, and at the join. A kernel
thread runs them for the frames that an executor suspended into "finish" and
that no folio hosts. ``BPF_RECLAIM_STAT_DESTROYED`` counts them all. The
folios that ``BPF_RECLAIM_STAT_TAKEN_BACK``, ``BPF_RECLAIM_STAT_EXPIRED`` and
``BPF_RECLAIM_STAT_DROPPED`` count are among them.

``bpf_reclaim_next()`` does not sleep, so ``list()`` may call it inside a
section of its own: in a read section of RCU, with preemption or interrupts
off, with a resilient lock held. The destroy functions that the kernel runs
there run inside that section. This is sound, because a destroy function is
verified as code that does not sleep and that begins and ends with nothing
held. It does what its program may do in such a section itself, and it
leaves the section as it found it. It cannot suspend, and it has no list, so
it cannot call a kfunc that runs frames. A lock of ``list()`` that it asks for
again is a resilient one, which fails there. The end that it calls leaves to
the scanning task what is not safe with interrupts off, see section 1.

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
scanned    The scan has run. The request says what it reclaimed and counted.
========== ==================================================================

================================== ============ ============================
Kfunc                              Edge         What it does
================================== ============ ============================
``bpf_reclaim_request()``          opens at     Makes a request.
                                   requested
``bpf_reclaim_scan_run()``         requested    Runs the kernel's scan in
                                   to scanned   the calling task. Each list
                                                enters ``list()``. Sleeps.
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

``list()`` gets one list at a time. So the list size of a request bounds the
folios that wait in "prepare" for one flush.

The scan asks for the size of each list behind the static key of the path
"reclaim_scan". The key is on while a program of the path is loaded. A scan
that is no request does not ask, also while the key is on.

A request counts what its scan did in ``stat[]``, by ``enum bpf_reclaim_stat``.
``BPF_RECLAIM_STAT_WRITTEN`` counts the folios that a write kfunc gave to
``pageout()``, and the outcome that the kfunc returns says what the write made
of the folio. A folio that yielded, that is poisoned, or that an executor has
outside a round is not given. ``BPF_RECLAIM_STAT_YIELDED`` counts the folios
whose write gave way to a task that waited for them, see section 1. For a
folio that an executor had, the scan counts both for its request at the join.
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
  The request ends, and the kernel's own enforcement of ``memory.high`` holds
  for the memcg again: it queues the work of the memcg that reclaims for
  ``memory.high`` where a charge cannot. That is the kernel's own
  asynchronous path. It reclaims one charge batch for a memcg that is over
  ``memory.high``, and nothing otherwise. While the key declines, ``scan()``
  cannot give a request to it. A request that ``scan()`` ends without a scan
  is handed back in the task, which reclaims in line as it does without a
  policy.
- Every request that a program suspended runs code of the program once more:
  its continuation, or its destroy function, as a folio does. For a request
  that comes back, the kernel runs the destroy function of the frame, in a
  kernel thread, with the request at "requested". The destroy function ends
  the request, and it does not sleep. The code of the frame is there: a
  worker that drops a handle holds the program, and the keeper holds the
  program of a frame that waits until the request is back.
- The poster has no call that reads what is pending. Its own code runs for
  every request that it posted: the continuation, the destroy function, or
  the code behind a decline. A request that came back is counted by
  ``BPF_RECLAIM_STAT_REQUESTS_HANDED_BACK`` and by
  ``BPF_RECLAIM_STAT_REQUESTS_DESTROYED``, and by
  ``BPF_RECLAIM_STAT_REQUESTS_EXPIRED`` if its lease ran out or its server
  ended: the two cases in which the key declines afterwards. The tracepoint
  ``bpf_coro_queue_back`` of the keeper says which of the two it was.

3. The path of a piece
======================

A large folio is stored in zswap page by page, 512 pages for a folio of 2 MB,
in one task and with the folio locked for that long.
``bpf_reclaim_write_cut()`` is ``bpf_reclaim_write()`` with that store cut
into *pieces*, which several tasks store at the same time. It is an edge of
the path of a folio from "prepared" to "written", in the scanning task only.
So a folio is cut after its flush: in ``list()`` after
``bpf_reclaim_prepare()``, or in a continuation that waited in "prepare". A
large folio is unmapped and flushed once, like every folio that is prepared,
and its pieces are work after the flush.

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
zswap is off, if the extension has no ``piece()``, or if no record is free. It
cuts no folio that a task waits for or that has a poisoned page, and does not
write it, as ``bpf_reclaim_write()`` does not. A folio whose write ends before
the store has no pieces either: it was clean, all zero or pinned, or zswap did
not take it and it went to the swap device whole. zswap takes every page of a
folio or none. So the first piece whose store fails makes the others give up,
and the join undoes what was stored: the folio goes to the swap device whole.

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
  before the 10 s of the lock are over. With ``BPF_RECLAIM_OPS_F_WAIT`` the
  join takes no piece back for those 10 s: it waits for the executors, and
  takes back what still waits only when they are over.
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
inside a kfunc that a program called with the folio, and the kernel destroys
no frame inside a kfunc that takes an invocation. A folio differs in both: the
edge into "exec" stays at "prepared", and the scan joins outside any program.

A program settles these two after ``bpf_reclaim_write_cut()`` returns, in the
scanning task. Every piece of the folio has ended by then. So a piece of the
folio that the program enqueued, and that no executor called, destroyed or
dropped, came back in one of the two ways. The program takes back there what
it kept for such a piece, like its count of the pieces that a key has. An
executor counts a piece before the kfunc that ends it, because the join may be
over when that kfunc returns.

Two uses
========

*Executors that scale with load.* ``list()`` lets each folio wait in
"prepare" and gives it to "exec" after the flush. Executor threads compress
the folios in rounds, beside the scanning task. A scheduler in the loader
adds and removes executors by what the queues hold. With no executor the scan
writes every folio itself at its join, so the path degrades to the kernel's.

*A pool of proactive reclaimers.* A controller posts requests for memcgs to
the keys of "scan", and workers run their scans. The controller varies the
number of folios that one flush serves, the size of a list, and the number of
workers. ``BPF_RECLAIM_STAT_YIELDED`` in the ``stat[]`` of a request tells it
what a larger batch loses: the folios that were touched while they waited
prepared. A policy of a memcg that answers ``BPF_MEMCG_HIGH_ASYNC`` sends the
reclaim for ``memory.high`` the same way.

Limits
======

- ``list()`` must be sleepable to prepare or to write a folio, because
  ``bpf_reclaim_prepare()``, ``bpf_reclaim_prepare_all()`` and ``pageout()``
  sleep. A ``list()`` that is not sleepable keeps its folios or leaves them to
  the kernel: a folio that it suspends into "prepare" is taken back when it
  returns.
- The join of a scan always takes back a folio that no executor has taken
  out. The scanning task has nothing else to do there, so it writes.
- A folio whose write is under way when its code ends it goes back on the LRU
  when its scan returns, after the join. A write that ends before that does
  not move the folio to the tail of the inactive list. The kernel's own loop
  has the same window, from the write to the end of the list. The join makes
  it longer for a folio that an executor wrote.
- The yield is tested once, where the write would start. A task that comes to
  wait during the write is not counted, and neither is a task that holds a
  reference to the folio and does not wait yet. ``BPF_RECLAIM_STAT_YIELDED``
  counts a folio whose lock any task waits for: ksmd, swapoff and
  ``UFFDIO_MOVE`` as well as a fault. It is an upper bound, because a task
  that was killed in its wait leaves the flag. A folio whose flag is set
  already at its stage (a) is not given to the extension, see section 1.
- The outcome of a write does not say how the folio ends. A folio is not
  locked at "written", so a task can take one that the write left clean
  before its code ends it: ``BPF_RECLAIM_STORED`` counts it, and so does
  ``BPF_RECLAIM_STAT_PUT_BACK`` and not ``BPF_RECLAIM_STAT_FREED``. The
  longer the code lets a folio wait at "written", the more often this
  happens.
- A folio is locked from its stage (a) until its write. So a folio that no
  executor writes stays locked until its scan has it back, at the join: one
  that waits in "exec", one whose handle an executor drops, and one that an
  executor ends at "prepared" with ``bpf_reclaim_finish()``. The write of the
  scan gives way there to a task that waits by then.
- The capacity of a key of "exec" is that of the graph. An extension cannot
  give a key a smaller size: the keeper reads the capacity of a queue from
  its graph. An extension that wants its scans to write sooner declines in
  its own code.
- The work that reclaims for ``memory.high`` after a hand-back reclaims one
  charge batch. The tasks that charge next reclaim the rest in line, because
  the key is stalled.
- The 100 ms of the lease of "scan" are a start value that is not measured.
  So are the 10 s of the lock of a folio, which are the lease of "exec", and
  the 30 s of "isolated", which are the lease of "prepare" and "finish". The
  scanning task serves both before its call returns, and no timer runs for
  them.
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
