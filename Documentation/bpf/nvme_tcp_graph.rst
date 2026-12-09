.. SPDX-License-Identifier: GPL-2.0

===================================================
Computation graph of a request at an nvme-tcp queue
===================================================

nvme-tcp sends the requests of an I/O queue in the order in which the block
layer dispatches them. ``nvme_tcp_queue_rq()`` sets the command up, starts the
request and puts it on the list of its queue. The task that dispatches sends
in line if it can. Otherwise the work of the queue sends, ``io_work`` on the
CPU of the queue.

An extension can decide when a request goes. It holds a request at its queue,
so that the requests behind it pass, and a thread of the extension lets the
request go later. The requests of a tenant that wants throughput can wait
this way while those of a tenant that wants low latency go out.

The request at its queue is a path that BPF programs steer, ``nvme_tcp_rq``.
It is a computation graph, see Documentation/bpf/computation_graph.rst.
``drivers/nvme/host/tcp_graph.h`` has the graph, and the build checks it.
``drivers/nvme/host/tcp.c`` has the kfuncs, under "The struct_ops of a
controller", and ``block/blk-mq-bpf.c`` has the frame that a request lends.
This document says what a program may do with a request, and with a turn of a
queue that is bound to a thread, the second path of the module.

A program gets the path as a struct_ops of the module ``nvme_tcp``,
``bpf_nvme_tcp_ops``. It is attached to one controller.

::

        struct bpf_nvme_tcp_ops {
                void (*arrive)(struct request *rq);
                u32 ctrl;
                u32 flags;
                void (*kick)(struct nvme_tcp_exec *exec);
        };

An extension has ``arrive()``, ``kick()`` or both: ``kick()`` is the entry of
the path ``nvme_tcp_turn``, see "The turns of a queue as a path". ``ctrl`` is
the instance of the controller, the N of
``/dev/nvmeN``, and ``flags`` is 0. One extension is attached at a time: a
second attachment fails with ``-EBUSY``, and one to a controller that is not
there with ``-ENODEV``. The extension holds the controller while it is
attached. With no extension the driver queues every request as before.

The types and the kfuncs of the path are in the BTF of the module, so the
module is loaded before the object of the extension.

An extension decides when the requests of every user of the controller go, so
the path needs ``CAP_SYS_ADMIN``. The graph states the capability, and the
verifier refuses the load of a program that takes part in the path without
it: the program of ``arrive()``, a program that calls a kfunc of the path,
and a program that is bound to ``arrive()``. The kfuncs of the path are its
edges and the six that the graph lists, which take no request:
``bpf_nvme_tcp_held()``, ``bpf_nvme_tcp_held_age()`` and the four of "The work
of a queue on a thread". The path ``nvme_tcp_turn`` asks the same, of
``kick()`` and of the programs that take a turn out. See "Capability" in
Documentation/bpf/computation_graph.rst.

1. The path ``nvme_tcp_rq``
===========================

An invocation is one request of an I/O queue of the controller. It starts
where ``nvme_tcp_queue_rq()`` would put the request on the list of its queue,
and ends when the kernel has the request again, to send it. The invocation
object is the ``struct request``. It holds the resource ``tag`` from the
start: the tag of the request, and its block timeout, which runs. The keep
time of ``tag`` is ``NVME_TCP_HELD_NS``, 1 s.

1.1 The entry
-------------

The kernel calls ``arrive()`` with the request at the node ``started``. The
command is set up, the request has its tag, and its timeout runs. The member
runs in the task that dispatches the request, with bottom halves off, and it
does not sleep. A sleepable program is refused as the member.

Every command of an I/O queue comes here: reads and writes, flushes, discards
and passthrough commands. The commands of the admin queue do not. A program
reads the fields of the request, as ``rq->__sector``, ``rq->cmd_flags`` and
``rq->tag``.

1.2 Nodes
---------

=========== ================================== ===============================
Node        Where the request is               What a program may do
=========== ================================== ===============================
``started`` The command is set up, and the     ``bpf_coro_frame_alloc_rq()``
            timeout runs. This is the start    in the entry,
            node, and the node at which a      ``bpf_nvme_tcp_hold()``,
            continuation has the request       ``bpf_nvme_tcp_send()``
            again.
=========== ================================== ===============================

1.3 Edges
---------

========================== ================ ============== ==================
kfunc                      Kind             Nodes          Context
========================== ================ ============== ==================
``bpf_nvme_tcp_send()``    end              ``started``    bottom halves off
``bpf_nvme_tcp_hold()``    suspend, may     ``started`` to bottom halves off
                           decline          ``started``
``bpf_nvme_tcp_dequeue()`` dequeue                         bottom halves off
``bpf_nvme_tcp_drop()``    drop
========================== ================ ============== ==================

``void *bpf_coro_frame_alloc_rq(u64 size__k, struct request *rq__coro_host)``
  No edge of the graph: the block layer has the kfunc, for the entry of any
  driver that enters a program with a request. It returns the coroutine frame
  of the request. The request is the host of the frame and lends
  ``BLK_MQ_RQ_FRAME`` bytes, 64: the fields of ``struct request`` that only an
  elevator uses. A program whose frame is larger fails to load, and no other
  memory stands in. A request lends its frame once.

  The kfunc returns NULL for a request that is not a plain read or write of a
  queue without an elevator: a flush, a write with FUA or one in a flush
  sequence, a request with an elevator, a discard or a write of zeroes, a
  polled request, a passthrough or reserved one, and a request of a zoned
  queue. Such a request has no frame, so it cannot wait, and the program
  sends it. The kfunc is there on 64-bit architectures only.

``void bpf_nvme_tcp_send(struct request *rq)``
  Ends the invocation. The kernel queues the request as it would have without
  the program. In ``arrive()`` the task that dispatches the request does so
  when the program returns, and it sends in line where the native code does.
  In a function of the frame the request joins the list of its queue, and the
  work of the queue sends it: ``io_work``, or a turn of the thread that the
  queue is bound to, see below.

``bool bpf_nvme_tcp_hold(void *frame__coro_offer, u32 level)``
  Suspends the request into the queue ``held`` of its nvme-tcp queue, at
  ``level``. The frame is the one that the request lends. Its first slot has
  the resume function and its second slot the destroy function, and it holds
  nothing besides the request. The entry calls the kfunc, and so does a
  resume function: a request can wait once more, behind the others of its
  level.

  The kfunc returns true if the queue has the request. The program has neither
  the request nor the frame then: a thread may resume, send and complete the
  request before the kfunc returns. It returns false if it declines, and the
  program goes on in line with the request and the frame. It declines for a
  queue that is not live, for a queue that holds ``NVME_TCP_HELD_MAX``
  requests, for a level that the queue does not have, for a queue that is
  stalled, see "The queue held", and for an extension that is being detached.

  The kfunc wakes nobody. The program wakes the thread that serves the queue,
  with ``bpf_task_wake()``, or the thread looks by itself.

``struct bpf_nvme_tcp_cont *bpf_nvme_tcp_dequeue(u32 ctrl, u32 qid)``
  Takes a continuation out of the queue ``held`` of the I/O queue ``qid`` of
  the controller ``ctrl``. Returns the handle of the first request whose frame
  the calling program may resume, or NULL. There is none either if no
  extension is attached to that controller, or if it has no such I/O queue.
  The caller is code of a syscall program, as a test run or the body of a BPF
  kthread is, and it is bound to the program of ``arrive()`` at load, see
  ``coro_prog_fd``. A program that is bound to nothing gets NULL.

  The caller has bottom halves off, in a region of ``bpf_local_bh_disable()``.
  It calls the resume function or the destroy function of the handle in that
  region, or it drops the handle, in the region or after it. It cannot sleep
  with the handle, and it cannot return with it.

``void bpf_nvme_tcp_drop(struct bpf_nvme_tcp_cont *cont)``
  Gives a continuation back without calling it. The kernel sends the request,
  as if the continuation had called ``bpf_nvme_tcp_send()``. No code of the
  frame runs.

``int bpf_nvme_tcp_held(u32 ctrl, u32 qid)``
  No edge either: the graph lists it. Returns how many requests wait in the
  queue ``held`` of that I/O queue, as a snapshot. A request whose
  continuation a program took out does not count. Returns ``-ETIMEDOUT`` if
  the queue is stalled, see "The queue held": the thread that serves it asks
  it for a continuation then, which ends the stall. A stalled queue may still
  have requests, whose leases have not run out. Returns ``-ENOENT`` if no
  extension is attached to the controller, or if it has no such I/O queue.

``u64 bpf_nvme_tcp_held_age(u32 ctrl, u32 qid)``
  Listed as well. Returns how long the oldest request of the queue ``held`` of
  that I/O queue has waited, in ns and 1 at least: the request that waits
  longest, at whatever level, since its last hold. Returns 0 if no request
  waits, also when no extension is attached to the controller or it has no
  such I/O queue.

  The kfunc is for a thread that bounds the wait of a request below the
  lease. The thread takes requests out while the age is above its bound, and
  it parks for no longer than the bound less the age. Lower levels leave
  first, so the oldest request may leave after others.

  The kfunc takes the lock of the queue ``held`` unless the queue is empty.
  The thread that serves the queue calls it once in a pass over the queue.
  It is not for the path of every request: the kfunc is registered for
  syscall programs only, and ``arrive()`` cannot call it.

1.4 The queue ``held``
----------------------

A program queue that syscall programs resume with bottom halves off. The
keeper of the kernel keeps it, see "The keeper of a queue" in
Documentation/bpf/computation_graph.rst. The attachment has one instance for
each I/O queue of the controller. A hold finds the instance by the queue of
its request, and ``bpf_nvme_tcp_dequeue()`` names it by ``ctrl`` and ``qid``.
Which thread serves an instance is state of the extension. An instance does
not depend on who runs the work of its nvme-tcp queue.

- Capacity ``NVME_TCP_HELD_MAX``, 256, for each instance.
- Full: decline. The program still has the request, and sends it.
- Levels: ``NVME_TCP_HELD_LEVELS``, 4. Level 0 leaves first, and the requests
  of one level leave in the order of their holds. A request that is not held
  passes the held ones.
- Drop: complete. The kernel sends a request that it takes back, and one that
  a program drops, as if the program had sent it. The frame holds nothing but
  its request, so no code of the program runs for it.
- Lease: ``NVME_TCP_HELD_NS``, 1 s from the hold. The kernel takes back a
  request that still waits then, and the instance is stalled.

An instance is stalled when a lease ran out in it, and when the thread that
served it ended. The server of an instance is the BPF kthread that last found
it empty: its body asked for a continuation, and the instance had none. A
thread that bound the nvme-tcp queue to itself is the server from that bind
on, see ``bpf_nvme_tcp_bind()``. Another thread that only took requests out is
not the server, and what it leaves waits for the lease. So a thread binds its
queues itself, or it asks until it finds nothing before it parks.
When the body of the server is over, the kernel takes back at once what waits
in the instance. It is over when it returned, and when the kernel unwound it.
A stalled instance takes no request: every hold is declined, and the requests
go out as they arrive. The stall ends when a program asks the instance for a
continuation with ``bpf_nvme_tcp_dequeue()``, and a dequeue that finds
nothing counts. It also ends when a thread is bound to the nvme-tcp queue,
see ``bpf_nvme_tcp_bind()``. So an extension holds requests only at a queue
that one of its threads serves.

``enum bpf_nvme_tcp_held`` has the bounds for the code of an extension, which
reads them with ``bpf_core_enum_value()``: ``BPF_NVME_TCP_HELD_LEVELS``,
``BPF_NVME_TCP_HELD_MAX`` and ``BPF_NVME_TCP_HELD_MS``, the lease in
milliseconds.

The kernel takes a request back when:

- Its lease runs out. A freeze of the request queue waits no longer than the
  lease for a held request.
- Its queue stops, for error recovery, a reset or a deletion of the
  controller. The requests are cancelled with the others of the queue then.
- The request times out. A held request was never sent, so the kernel sends
  it, and the request has its time again. The timer of the block layer rounds
  up by a second or more, so the lease of a request that waits alone comes
  before its timeout.
- The thread that served its instance ends.
- The extension is detached.

The kernel does not take back a request whose continuation a program took
out. The keeper counts it until the program has called or dropped the
continuation, and a queue that stops and a detach wait for the program. The
program does not sleep with the continuation, so that wait is short. A
continuation that is called after the stop or the detach began finds a queue
that declines a hold, and sends its request.

1.5 The functions of a frame
----------------------------

The first slot of the frame has the resume function and the second slot the
destroy function, as in the frame that a compiler makes for a coroutine. A
program that took the continuation out calls one of the two.

Both are verified as code of a syscall program, with the request at
``started`` and bottom halves off. The hold goes from ``started`` to
``started``, and the frame is in its host in a queue that programs resume, so
the kernel never runs the destroy function: it sends a request that it takes
back without the program. The destroy function is therefore verified once, at
the node of the continuation.

- The resume function sends the request, or holds it again.
- The destroy function sends the request. It cannot hold it: "the destroy
  function of a parked coro_frame cannot suspend a coro_frame". One that
  returns without the send is refused as well: "Unreleased reference".
- One function may be in both slots. It is held to the rule of the destroy
  function then: accepted if it sends, refused if it holds again.
- Neither function sleeps, takes a continuation out of a queue, enables the
  bottom halves that its caller disabled, or has an ``unwind_exit``, which
  would unwind the program that calls it.

1.6 A thread that is unwound
----------------------------

The kernel may cancel the body of a thread while it has a continuation in its
hands: the body throws, or it faults. The landing pad of the body leaves the
region with bottom halves off and drops the continuation. The kernel sends
the request, and no code of the frame runs. The thread ends, and
``bpf_kthread_stop()`` returns what the body threw. The kernel takes back
what waits in the queues that the thread served, and they are stalled.

A program with a ``bpf_throw()`` that may hold a continuation there loads
only if the landing pad can find the handle, in a register that a call keeps
or on the stack.

These requests are on the list of their queue then. If the queue is bound to
the thread, it is owed a turn that this thread no longer runs. The binding
ends with the body of the thread, see ``bpf_nvme_tcp_bind()``, and ``io_work``
sends the requests soon after. A loader binds the queues of a thread that
ended to a new one. The bind ends the stall.

2. The work of a queue on a thread
==================================

The thread that resumes the held requests of a queue can also run the send
and receive work of that queue, in place of ``io_work``. It decides then when
the queue sends and receives, between its other queues. The kfuncs of this
section take no request from a program, and no code of an extension runs in a
turn that they run. The kfuncs are for syscall programs. They are no edges,
and the graph lists them: a program that calls one takes part in the path,
and its load needs ``CAP_SYS_ADMIN``. An extension with ``kick()`` makes each
turn a continuation that the thread resumes, see "The turns of a queue as a
path".

``int bpf_nvme_tcp_bind(u32 ctrl, u32 qid, struct task_struct *task)``
  Binds the queue to ``task``. From then on, where the driver would queue
  ``io_work``, it marks the queue owed and wakes ``task``. The task that
  dispatches a request still sends in line where it would have. The kfunc may
  sleep. Returns 0, ``-ENOENT`` if there is no such queue or it is not live,
  ``-EBUSY`` if the queue is bound already, ``-EOPNOTSUPP`` for a queue with
  TLS, or ``-ENOMEM``.

  The binding ends at the unbind, and when the queue is freed: at a reset, a
  reconnect and a deletion of the controller. If ``task`` is a BPF kthread,
  the binding also ends when the body of the thread ends: it returned, it was
  stopped, or the kernel unwound it. Nobody runs the turns of the queue then,
  so the kernel does what an unbind does, soon after the end and with no call
  of the program: ``io_work`` has the work of the queue again, with what the
  queue was owed. The kernel does not check what ``task`` is. A thread whose
  body is over at the bind runs no turn and keeps the binding, and so does a
  task that is no BPF kthread. While such a task exits and after that, a kick
  queues ``io_work``.

  The bind also ends a stall of the queue ``held`` of ``qid``, if an extension
  is attached to the controller. The thread takes the work of the queue and
  serves its held requests, and it is driven by kicks. A stalled queue
  declines every hold, and a declined hold kicks nobody, so nothing would make
  the thread ask. A thread that takes no request out lets a lease run out, and
  the queue is stalled again.

  A BPF kthread that binds the queue to itself, in its body, is also the
  server of the queue ``held`` from then on: when its body ends, the kernel
  takes back at once what waits there. A thread that takes out as many
  requests as ``bpf_nvme_tcp_held()`` counts never finds the queue empty, so
  this bind is how it becomes the server. A bind by another task, as by the
  loader, names nobody: only a body knows that it has not ended yet. The
  server is forgotten when the queue stops and when the extension is detached,
  so an extension that is attached after the bind has no server until a thread
  finds the queue empty.

``int bpf_nvme_tcp_unbind(u32 ctrl, u32 qid)``
  Gives the work back to ``io_work`` and queues it, for what the queue was
  owed. A turn that is under way ends first. Returns 0, or ``-ENOENT`` if the
  queue is not bound: also when the binding ended with the queue or with the
  body of its thread. A loader that unbinds the queues of a thread that ended
  takes ``-ENOENT`` for done.

``int bpf_nvme_tcp_round(u32 ctrl, u32 qid, u32 budget)``
  Runs one turn of the queue if the queue is owed: a send if nobody else is
  sending, and a receive of ``budget`` bytes at most, or of all that the
  socket has if ``budget`` is 0. The kfunc may sleep, so the thread calls it
  outside its region with bottom halves off. Returns 0 if nothing was owed,
  ``BPF_NVME_TCP_TURN`` if a turn ran and left nothing, and
  ``BPF_NVME_TCP_MORE`` if it left work, and the queue stays owed. Returns
  ``-ENOENT`` if the queue is not bound, ``-ENODEV`` if it is stopping, and
  otherwise the error that the turn met. ``enum bpf_nvme_tcp_round`` is in the
  BTF of the module.

  Where ``kick()`` has the turn, the kfunc runs none and returns
  ``BPF_NVME_TCP_WAITS``: the thread takes the turn out with
  ``bpf_nvme_tcp_take()``. After a continuation that the thread called, the
  kfunc returns what the turn of that continuation returned, and runs none.

``int bpf_nvme_tcp_owed(u32 ctrl, u32 qid)``
  Returns 1 if a kick came since the last turn of the queue began, 0 if not,
  and ``-ENOENT`` if the queue is not bound.

A request that a function of a frame sends, and one that a program drops, is
only put on the list of its queue. The turn that follows sends it. So a
thread runs the turn of a queue after it resumed requests of that queue.

2.1 When the thread parks
-------------------------

A kick marks the queue owed. It wakes the thread if the queue was not owed
before, with one exception: the kernel does not wake a thread for a kick that
the thread gives itself, outside of an interrupt. A wake of itself would only
end its next park at once. These are the kicks of a thread's own:

- a turn that it runs, which kicks for what came to the socket meanwhile;
- a resume function or a destroy function that it calls and that sends the
  request;
- a continuation that it drops.

The queue is owed after such a kick, and the kick left no wake pending. A
kick from elsewhere that comes later finds the queue owed and wakes nobody
either. So the rule for a thread is:

  The thread parks only when none of its queues is owed.
  ``bpf_nvme_tcp_round()`` or ``bpf_nvme_tcp_owed()`` returned 0 for each of
  them, after the last turn that the thread ran and the last continuation
  that it called or dropped.

A pass over the queues in which no round ran a turn is not enough if the
thread called or dropped a continuation after the round of a queue. A thread
that parks there sleeps on the requests that it released until its park times
out.

A look that finds nothing owed loses no work. The next kick comes from an
interrupt on top of the thread or from another task, and finds the queue not
owed, so it wakes the thread. The wake is pending when the thread parks, and
the park returns at once.

2.2 The turns of a queue as a path
----------------------------------

An extension with ``kick()`` makes each turn that a bound queue is owed an
invocation of the path ``nvme_tcp_turn``, in the same graph header. The
work of the queue then reaches the thread as a continuation, which the thread
resumes, and code of the extension decides how. The invocation object is the
binding, ``struct nvme_tcp_exec``, which lends the frame. It holds the
resource ``owed`` from the start, the mark of the owed queue, with a keep
time of 1 s.

Where the driver makes a queue of the controller owed, the kernel enters
``kick()`` with the binding, at the node ``owed``. The context promises
nothing: a kick comes from softirq, where the socket has data or room, and
from a task that queues a request. A kick that finds the queue owed folds into
the turn that it is owed. A binding has one turn of the path at a time: a
kick that comes while a turn of the path runs makes the queue owed, and the
turn enters ``kick()`` for it once it is over. A turn that leaves work does
the same.

=========== ================================== ===============================
Node        Where the turn is                  What a program may do
=========== ================================== ===============================
``owed``    The queue is owed a turn, and      Give it to the thread, or
            nobody runs it yet.                leave it to the round.
``due``     A program took the continuation    Run the turn, or leave it to
            out, in a task.                    the round.
=========== ================================== ===============================

================================ ============ ============== ==============
kfunc                            Kind         Nodes          Context
================================ ============ ============== ==============
``bpf_nvme_tcp_turn_native()``   end          every node     any
``bpf_nvme_tcp_owe()``           suspension   owed -> due    any, declines
``bpf_nvme_tcp_take()``          take         queue          task
``bpf_nvme_tcp_turn_drop()``     drop         queue          any
``bpf_nvme_tcp_turn_run()``      end          due            task, sleeps
================================ ============ ============== ==============

``void *bpf_coro_frame_alloc_turn(u64 size, struct blk_mq_turn_host *turn)``
  The frame of the turn, 64 bytes in the binding, which starts with the host,
  see ``block/blk-mq-bpf.c``. The frame is bare: a function of it gets the
  binding from it.

``bool bpf_nvme_tcp_owe(void *frame)``
  Suspends the turn into the queue ``thread`` of the binding and wakes the
  thread, unless the thread is the caller. Declines for a queue that is not
  live and for an instance that is stalled or shut. The program goes on with
  the binding and the frame then.

``struct bpf_nvme_tcp_turn_cont *bpf_nvme_tcp_take(u32 ctrl, u32 qid)``
  Takes the turn of the queue out. The program calls it where it may sleep,
  or drops it with ``bpf_nvme_tcp_turn_drop()``. A program takes the frames of
  the struct_ops program that it is bound to.

``int bpf_nvme_tcp_turn_run(struct nvme_tcp_exec *exec, u32 budget)``
  Runs the turn of ``bpf_nvme_tcp_round()`` and ends the invocation. Returns
  what the round would. A turn that leaves work, and a kick that came while it
  ran, make the queue owed again: the kfunc enters ``kick()`` for that.

``void bpf_nvme_tcp_turn_native(struct nvme_tcp_exec *exec)``
  Ends the invocation with the kernel's turn: the queue stays owed, and the
  thread runs the turn with ``bpf_nvme_tcp_round()``. It is the end that a
  landing pad calls.

The queue ``thread`` has one instance for each binding, and holds the one
turn that the queue is owed. Its continuations sleep: the turn takes the send
mutex and the lock of the socket. A turn that a program drops stays owed. The
kernel takes a turn back after 1 s, when the thread that served the instance
ends, when the binding ends and when the extension is detached, and leaves it
to the round as a drop does. A thread that binds a queue to itself serves the
instance of the binding.

A thread that rounds after each continuation that it called learns what every
turn did. A loop over a queue is then::

        ret = bpf_nvme_tcp_round(ctrl, qid, budget);
        if (ret == BPF_NVME_TCP_WAITS) {
                cont = bpf_nvme_tcp_take(ctrl, qid);
                if (cont) {
                        resume(cont);   /* runs bpf_nvme_tcp_turn_run() */
                        ret = bpf_nvme_tcp_round(ctrl, qid, budget);
                } else {
                        ret = 0;        /* kick() wakes the thread */
                }
        }

The rule of "When the thread parks" holds as it is: the queue is owed while
its turn waits for the thread.

3. Example
==========

::

        static void resume_fn(void *frame)      /* at "started", in a thread */
        {
                u64 *f = frame;

                bpf_nvme_tcp_send((struct request *)f[2]);
        }

        SEC("struct_ops/arrive")
        void BPF_PROG(arrive, struct request *rq)
        {
                u64 *f;

                if (!waits(rq)) {
                        bpf_nvme_tcp_send(rq);
                        return;
                }
                f = bpf_coro_frame_alloc_rq(64, rq);
                if (!f) {
                        bpf_nvme_tcp_send(rq);  /* no frame: it goes now */
                        return;
                }
                f[0] = (u64)resume_fn;
                f[1] = (u64)resume_fn;          /* to destroy is to send too */
                f[2] = (u64)rq;
                if (!bpf_nvme_tcp_hold(f, level_of(rq)))
                        bpf_nvme_tcp_send(rq);  /* declined: it goes now */
        }

        /* What a compiler emits for a coroutine handle: the first slot. */
        #define resume(cont) ((void (*)(void *))((void **)(cont))[0])(cont)

        static int thread_fn(u64 arg)           /* the body of a BPF kthread */
        {
                struct bpf_nvme_tcp_cont *cont;
                int i;

                while (!bpf_kthread_should_stop()) {
                        while (bpf_nvme_tcp_round(ctrl, qid, 0) > 0)
                                ;
                        if (may_release()) {
                                bpf_local_bh_disable();
                                for (i = 0; i < BATCH; i++) {
                                        cont = bpf_nvme_tcp_dequeue(ctrl, qid);
                                        if (!cont)
                                                break;
                                        resume(cont);
                                }
                                bpf_local_bh_enable();
                        }
                        /* What was released made the queue owed. */
                        if (bpf_nvme_tcp_owed(ctrl, qid) == 1)
                                continue;
                        bpf_task_park(timeout, 0);
                }
                return 0;
        }

The thread is created by a syscall program that is bound to ``arrive()``, and
another syscall program binds the queue to it with ``bpf_nvme_tcp_bind()``.
The thread can also bind the queue itself, with its own task, which makes it
the server of the queue ``held`` at once. The park has a timeout, because a
hold wakes nobody.

4. What the verifier holds a program to
=======================================

The kfuncs of the path are registered for struct_ops programs, which the entry
is, and for syscall programs, which a function of a frame is verified as and a
thread that takes a continuation out is. ``bpf_nvme_tcp_held_age()`` is
registered for syscall programs only. They have no filter: the graph states
the capability of the path, and it tells the programs apart:

- ``arrive()`` sends the request or holds it on every path. After a hold that
  the queue took, the program has no request and no frame.
- ``arrive()`` is not sleepable, and calls nothing that may sleep.
- The frame of a request is in the request, in 64 bytes, and holds no
  reference besides it. A request lends one frame.
- Every frame has a destroy function in its second slot.
- A function of a frame ends the request or, for the resume function, holds
  it again, see "The functions of a frame".
- Only syscall programs take a continuation out of ``held``. ``arrive()`` and
  the functions of a frame cannot.
- A program asks for a continuation with bottom halves off, and calls it with
  bottom halves off.
- A program calls or drops every continuation that it took out, and does not
  sleep in between. A turn of the queue sleeps.
- ``kick()`` gives the turn to the thread or ends it on every path, and does
  not run it: a turn sleeps. The frame of a turn has 64 bytes.
- A continuation of the queue ``thread`` runs the turn or leaves it, and does
  not suspend it again. A program calls or drops every turn that it took out.

``tools/testing/selftests/bpf/progs/verifier_nvme_tcp.c`` has a program for
each of these, and ``prog_tests/verifier_nvme_tcp.c`` the message of the
verifier. ``progs/nvme_tcp_held.c`` and ``progs/nvme_tcp_exec.c`` use the path
and the turns by hand, and ``progs/nvme_tcp_turn.c`` the turns as a path.

As on every path, no program of this one makes a tail call.

5. Limits
=========

- One extension is attached at a time, to one controller.
- A frame has 64 bytes, and only a plain read or write of a queue without an
  elevator has one. Every other request goes when it arrives.
- The bounds of ``held`` are fixed: 256 requests for each I/O queue, 4 levels
  and a lease of 1 s. A shorter bound is a park of the thread that serves the
  queue, with a timeout that it takes from ``bpf_nvme_tcp_held_age()``.
- No code of the extension runs for a request that the kernel takes back or
  that a program drops. A count that the extension keeps where it sends
  misses these.
- A queue with TLS cannot be bound to a thread, and a request of it can be
  held all the same: ``io_work`` sends it.
- A bind does not check that the body of the thread still runs. The work of
  a queue that is bound to a thread whose body was over already waits for a
  kick that comes once the task has exited, and the binding stays until the
  unbind.
