.. SPDX-License-Identifier: GPL-2.0

======================================
Computation graphs of the receive side
======================================

The receive side of the network stack has two paths that BPF programs steer.
Each is a computation graph, see Documentation/bpf/computation_graph.rst:

- ``napi``: one poll that the kernel owes a NAPI.
- ``rx``: one packet from the driver to the stack.

``net/core/napi_graph.h`` has both graphs, and the build checks them.
``net/core/napi_bpf.c`` has the kfuncs. This document says what a program may
do at each node.

A program gets a path as a struct_ops: ``bpf_napi_ops`` for ``napi``,
``bpf_rx_ops`` for ``rx``. Each names a device by ``ifindex``, in the network
namespace of whoever attaches. One extension is attached to each path at a
time, and each path can have its extension without the other.

1. The path ``napi``
====================

An invocation is one poll that the kernel owes a NAPI. It starts when the
NAPI is scheduled and ends when the driver's poll is called. The invocation
object is the ``struct napi_struct``. It holds the resource ``sched``, which
is ``NAPI_STATE_SCHED``: the interrupt of the NAPI stays masked while the poll
waits, so the keep time is one second.

The poll waits in one of two queues. The kernel resumes the queue ``softirq``,
and programs resume the queue ``thread``.

The graph states ``CAP_NET_ADMIN``: the extension gets the polls of every
NAPI of its device, and a program that serves names a NAPI by its ID. The
verifier refuses the load of an entry, and of a program that calls a kfunc of
the path or is bound to one that does, for a loader without the capability in
the initial user namespace. See "Capability" in
Documentation/bpf/computation_graph.rst.

1.1 The entry
-------------

::

        struct bpf_napi_ops {
                void (*schedule)(struct napi_struct *napi, u32 reason);
                u32 ifindex;
                u32 flags;
        };

The kernel calls ``schedule()`` with the NAPI at the node ``owed``:

- ``BPF_NAPI_SCHEDULE``: the NAPI was scheduled, by ``__napi_schedule()`` or
  ``__napi_schedule_irqoff()``. Interrupts are off, and the code runs in hard
  interrupt context as a rule.
- ``BPF_NAPI_REPOLL``: softirq or a BPF kthread polled the NAPI and the poll
  used its budget. Bottom halves are off.

So the entry promises no context, and the program cannot call the driver's
poll in it. A schedule of a NAPI that is scheduled sets ``NAPI_STATE_MISSED``
and enters nothing. Busy polling, by a socket or by a BPF kthread, holds the
NAPI itself and enters nothing. A NAPI in the kernel's threaded mode does not
pass the entry.

1.2 Nodes
---------

========= ============================= ======================================
Node      Where the poll is             What a program may do
========= ============================= ======================================
``owed``  The NAPI is scheduled, and    ``bpf_coro_frame_alloc_napi()``,
          nobody was chosen to poll it. ``bpf_napi_enqueue_softirq()``,
          This is the start node.       ``bpf_napi_enqueue_thread()``,
                                        ``bpf_napi_poll_at()``,
                                        ``bpf_napi_poll_native()``
``due``   Softirq or a thread got to    ``bpf_napi_poll_run()``,
          the NAPI, with bottom halves  ``bpf_napi_poll_native()``
          off.
========= ============================= ======================================

1.3 Edges
---------

================================ ========= ================ ==================
kfunc                            Kind      Nodes            Notes
================================ ========= ================ ==================
``bpf_coro_frame_alloc_napi()``  operation ``owed``, stays  the frame of the
                                                            poll, in the NAPI
``bpf_napi_enqueue_softirq()``   suspend   ``owed`` to      into the queue
                                           ``due``          ``softirq``
``bpf_napi_enqueue_thread()``    suspend   ``owed`` to      into the queue
                                           ``due``          ``thread``, which
                                                            may decline
``bpf_napi_dequeue()``           dequeue   none             out of the queue
                                                            ``thread``, needs
                                                            bottom halves off
``bpf_napi_drop()``              drop      none             a continuation of
                                                            the queue
                                                            ``thread``
``bpf_napi_poll_run()``          end       ``due``          needs bottom
                                                            halves off
``bpf_napi_poll_at()``           end       ``owed``         natively at a
                                                            queue
``bpf_napi_poll_native()``       end       every node       the landing pads
                                                            call it
================================ ========= ================ ==================

``void *bpf_coro_frame_alloc_napi(u64 size__k, struct napi_struct *napi__coro_host)``
  Returns the coroutine frame of the poll. The NAPI is the host of the frame
  and lends ``napi_struct::bpf_poll_frame``. A NAPI lends its frame once to an
  entry: the verifier refuses a second call for the same NAPI. The kfunc
  returns NULL for a program that is going away, and the program then ends
  the invocation.

``void bpf_napi_enqueue_softirq(void *frame__coro_defer)``
  Suspends the poll into the queue ``softirq``. The frame holds the
  invocation in one of its slots, and nothing else that the kernel would have
  to release. Softirq on this CPU resumes the continuation at ``due`` where
  ``net_rx_action()`` polls the NAPI. A repoll of softirq stays in the round
  that polled it.

``bool bpf_napi_enqueue_thread(void *frame__coro_offer)``
  Suspends the poll into the queue ``thread`` of the NAPI, and wakes the BPF
  kthread that the NAPI is bound to. The frame is the one in the NAPI. It
  holds the invocation in one of its slots and a destroy function in its
  second slot, and nothing else that the kernel would have to release.
  Returns true if the poll waits for a thread. Returns false if no thread
  takes it, see section 1.5: the program has the NAPI and the frame still,
  and suspends the poll into the queue ``softirq`` or ends the invocation.

``struct bpf_napi_cont *bpf_napi_dequeue(u32 napi_id)``
  For syscall programs, with bottom halves off. Takes the poll that waits in
  the queue ``thread`` of the NAPI out, and returns its continuation. Returns
  NULL if no poll waits there, or if the poll is not of a program that the
  caller is bound to. The caller calls the continuation or drops it, and does
  not sleep before that.

``void bpf_napi_drop(struct bpf_napi_cont *cont)``
  Drops a continuation: softirq of this CPU polls natively. No code of the
  program runs.

``int bpf_napi_poll_run(struct napi_struct *napi)``
  Calls the driver's poll once, with the budget of the NAPI, and returns the
  work that it did. This ends the invocation before the driver is entered: the
  driver may complete the NAPI, and the next schedule is a new invocation
  with a new frame in the same memory. The program has no NAPI and no frame
  afterwards. In a thread this is one round of service of the NAPI, as a NAPI
  thread of the kernel does it: the kfunc sets up the network context and
  does the work of softirq around the driver's poll. The thread that the NAPI
  is bound to reads the work once more with ``bpf_napi_poll()``, see section
  1.6.

``void bpf_napi_poll_at(struct napi_struct *napi, u32 where)``
  Ends the invocation and names a queue: ``BPF_NAPI_SOFTIRQ`` for softirq on
  this CPU, ``BPF_NAPI_THREAD`` for the BPF kthread that the NAPI is bound to
  with ``bpf_napi_bind()``. The kernel polls natively at that queue. This is
  the end "natively at queue q". It is for a program that only chooses the
  place and has nothing to do where the NAPI is polled, so it needs no frame
  and no continuation. ``BPF_NAPI_THREAD`` is softirq for a NAPI that is bound
  to no thread, and where the kernel keeps the NAPI from its thread: a
  schedule from inside the poll of the NAPI stays with whoever is in that
  poll.

``void bpf_napi_poll_native(struct napi_struct *napi)``
  Ends the invocation with the kernel's own remainder. At ``owed`` the kernel
  chooses the queue as it does with no extension. At ``due`` the kernel calls
  the driver's poll in place of the program: softirq does where it resumed
  the poll, and softirq of this CPU does for a poll that a thread took out.

1.4 The queue ``softirq``
-------------------------

A kernel queue: the poll list of the CPU that the entry runs on. Its context
is bottom halves off with a network context.

- Capacity 1, for each NAPI: one poll is pending for a NAPI.
- Full: fold. A schedule of a NAPI that is scheduled folds into the poll that
  is pending, and ``napi_complete_done()`` schedules the NAPI once for it.
- Drop: handback. The frame holds nothing but its NAPI, so the kernel ends a
  pending invocation without the program: it calls the driver's poll itself.
  It does so after a detach, and for a frame of an attachment that is gone.

The attachment holds the program of the frames that wait. A detach waits for
the code that runs.

1.5 The queue ``thread``
------------------------

A queue that syscall programs resume. Each NAPI that was bound has an
instance of it, and the keeper of the kernel keeps it, see "The keeper of a
queue" in Documentation/bpf/computation_graph.rst. The first
``bpf_napi_bind()`` of a NAPI allocates the instance, and
``napi_struct::bpf_thread`` points to it until the NAPI goes: a NAPI that no
program binds has the pointer and no more. That bind can fail with
``-ENOMEM``. Its context is bottom halves off. The continuation has no
network context: ``bpf_napi_poll_run()`` sets one up.

- Capacity 1, for each NAPI, and full is fold, as for the queue ``softirq``:
  ``NAPI_STATE_SCHED`` lets one poll be pending for a NAPI.
- Drop: handback. The frame is in the NAPI and holds nothing else, so the
  kernel ends a pending invocation without the program: softirq polls
  natively.
- Lease: one second, the keep time of ``sched``. The kernel takes a poll back
  that no program took out in that time. The queue is stalled then, and
  declines until a program asks it again with ``bpf_napi_dequeue()``, or the
  NAPI is bound again.
- The server: the BPF kthread whose body last found the queue of the NAPI
  empty, with a ``bpf_napi_dequeue()`` that returned ``NULL``. The bind of a
  NAPI names no server. When that body ends, the kernel takes back a poll
  that waits there at once, and the queue is stalled as after a lease. The
  thread need not be the one that the NAPI is bound to. A thread that asks
  only when a count says that a poll waits is not the server: an executor
  owes one ask that finds nothing before it parks. The end of the thread
  that a NAPI is bound to unbinds its NAPIs, so a poll that waits comes back
  at once then, with the cause ``BPF_CORO_QUEUE_CLOSE``, also where that
  thread was never the server. See "The server" in
  Documentation/bpf/computation_graph.rst.

The queue declines where no thread takes the poll:

- The NAPI is bound to no BPF kthread, or the kernel took the scheduling of
  the NAPI from its thread.
- The NAPI is scheduled from inside its poll function. The poller is not
  through with the NAPI there, and the queue would hand the poll to any
  thread. Softirq of this CPU can have that poll, and so can the thread that
  polls, natively: ``bpf_napi_poll_native()`` chooses.
- The queue is stalled.
- The program of the frame is going away.

The kernel takes back the poll that waits when the NAPI is unbound, which a
disable of the NAPI does first, and when the extension is detached.

``bpf_napi_poll()`` takes no poll back. A poll that waits in the queue is for
the program that takes it out with ``bpf_napi_dequeue()``, so the code of the
extension runs for every poll that the extension suspended. A thread may look
at the queue, find it empty, and call ``bpf_napi_poll()`` after the extension
suspended a poll in between. The call polls nothing then and returns
``BPF_NAPI_POLL_MORE`` with no work. The thread comes again, and its next
look at the queue finds the poll. A thread that calls ``bpf_napi_poll()`` and
never serves the queue hears "more" until the lease takes the poll back.

A program that serves the queue is a syscall program, or the body of a BPF
kthread, which is code of the syscall program that created the thread. It is
bound to the program of ``schedule()`` when it is loaded, see
``coro_prog_fd`` of ``BPF_PROG_LOAD``, because it calls the code of that
program. It serves like this::

        bpf_local_bh_disable();
        cont = bpf_napi_dequeue(napi_id);
        if (cont)
                ((void (*)(void *))((void **)cont)[0])(cont);
        bpf_local_bh_enable();

The two calls are the ends of a region with bottom halves off. The dequeue
and the call of the continuation are inside it. ``bpf_napi_drop()`` asks for
no context, so a program may leave the region first and drop then.

The thread that the NAPI is bound to is woken for each poll. Any program that
is bound to the extension may take the poll out. A program does not sleep
with a continuation in hand: an unbind of the NAPI waits for the continuation.
It waits until the kfunc that ends the invocation has returned, so no thread
is in the driver's poll under ``bpf_napi_poll_run()`` once the NAPI is
unbound. That last wait is a grace period. A device that stops unbinds all
its NAPIs before its driver disables them, and waits once for all of them.

A frame that waits for programs has a destroy function in its second slot. A
program that holds the continuation can call it in place of the continuation.
The invocation is at ``due`` then, as it is for the continuation, so the
destroy function ends it with ``bpf_napi_poll_run()`` or with
``bpf_napi_poll_native()``, in the same context. ``bpf_napi_poll_at()`` has
no edge from ``due`` and is refused there. The kernel does not call the
destroy function: the frame is in the NAPI, and the kernel takes a poll back
without the program.

1.6 The thread of a NAPI, natively
----------------------------------

A poll that ``bpf_napi_poll_at()`` puts at the thread is pending natively,
and so is one that the kernel places there itself: where
``bpf_napi_poll_native()`` leaves the choice to it, and behind a poll of the
thread that used its budget if the entry leaves that poll to the poller. The
thread runs it with ``bpf_napi_poll()``. That kfunc is no edge of the graph:
it takes no invocation and resumes no code of a program. Such a poll has no
frame, so it is not in the queue ``thread``. The kernel takes a NAPI back
from a thread that does not poll it for a second, and softirq polls it.

A thread that serves a NAPI in both ways asks the queue first and polls
natively then::

        bpf_local_bh_disable();
        cont = bpf_napi_dequeue(napi_id);
        if (cont)
                ((void (*)(void *))((void **)cont)[0])(cont);
        bpf_local_bh_enable();
        ret = bpf_napi_poll(napi_id, 0);

``bpf_napi_poll()`` gives the thread the result of either kind of poll. If
the continuation ran the driver's poll with ``bpf_napi_poll_run()``, the call
polls nothing, with or without ``BPF_NAPI_POLL_F_BUSY``. It returns the
result of that poll: the work, ORed with ``BPF_NAPI_POLL_MORE`` if the NAPI
is scheduled for its thread by now, natively or with a frame in the queue
``thread``. Otherwise the call polls what is pending natively. So the thread
reads the work of each poll that it runs in one place, and decides by it
when to come again. A return of ``BPF_NAPI_POLL_MORE`` with no work may be
no poll at all: a poll waits in the queue, see 1.5.

- The result is of one driver's poll, and never a sum. If the thread serves
  the NAPI again before it calls ``bpf_napi_poll()``, the later turn replaces
  the result: with its own, or with none if it handed the poll back to the
  kernel, by ``bpf_napi_poll_native()`` in the continuation or by
  ``bpf_napi_drop()``.
- Only the thread that the NAPI is bound to has a result. A turn of another
  task leaves none and changes none, and ``bpf_napi_poll()`` polls as ever
  for a caller that left none.
- The kernel forgets the result where it takes the NAPI, or a poll of it,
  from the thread: at a bind and an unbind, when the lease of the queue
  ``thread`` runs out, where a detach takes back a poll that waits in the
  queue, and when the kernel takes the scheduling of a NAPI from
  a thread that does not poll it. It also does when the thread that served
  the queue ends with a poll waiting there.

The path has a static key, see "Static key" in
Documentation/bpf/computation_graph.rst. A result and a poll in the queue
``thread`` are the work of a program of the path. So while none is loaded,
``bpf_napi_poll()`` looks for no result and asks no queue, and a thread that
polls its NAPI natively pays nothing for the path.

1.7 Example
-----------

::

        static void poll_fn(void *frame)        /* at "due" */
        {
                u64 *f = frame;

                bpf_napi_poll_run((struct napi_struct *)f[2]);
        }

        SEC("struct_ops/schedule")
        void BPF_PROG(schedule, struct napi_struct *napi, u32 reason)
        {
                u64 *f;

                if (idle(napi)) {
                        bpf_napi_poll_at(napi, BPF_NAPI_THREAD);
                        return;
                }
                f = bpf_coro_frame_alloc_napi(24, napi);
                if (!f) {
                        bpf_napi_poll_native(napi);
                        return;
                }
                f[0] = (u64)poll_fn;
                f[1] = 0;
                f[2] = (u64)napi;
                bpf_napi_enqueue_softirq(f);
        }

With the queue ``thread``, the poll waits for a thread with its frame, and
the continuation runs in the thread::

        static void destroy_fn(void *frame)
        {
                u64 *f = frame;

                bpf_napi_poll_native((struct napi_struct *)f[2]);
        }

        SEC("struct_ops/schedule")
        void BPF_PROG(schedule, struct napi_struct *napi, u32 reason)
        {
                u64 *f = bpf_coro_frame_alloc_napi(24, napi);

                if (!f) {
                        bpf_napi_poll_native(napi);
                        return;
                }
                f[0] = (u64)poll_fn;
                f[1] = (u64)destroy_fn;
                f[2] = (u64)napi;
                if (!bpf_napi_enqueue_thread(f))
                        bpf_napi_poll_native(napi);
        }

2. The path ``rx``
==================

An invocation is one packet that a driver hands to ``napi_gro_receive()``. It
ends when the packet goes to the stack. The invocation object is the
``struct sk_buff``. It holds the resource ``packet``, which asks for bottom
halves off and a network context wherever a program gives the packet back.
Every node is in such a context.

Packets that a driver hands to ``napi_gro_frags()`` do not pass the entry,
nor do those of a GRO node that belongs to no NAPI.

The graph states ``CAP_NET_ADMIN``, as that of the path ``napi`` does: the
extension gets every packet of its device.

2.1 The entry
-------------

::

        struct bpf_rx_ops {
                void (*arrive)(struct sk_buff *skb);
                u64 (*merge)(u64 into, u64 from);
                void (*complete)(struct sk_buff *skb);
                u32 ifindex;
                u32 flags;
        };

The kernel calls ``arrive()`` with the packet at the node ``arrived``, in the
poll of its NAPI. ``merge()`` is optional and is no entry: it gets two words
of state and no invocation, so it calls no kfunc of the path.

``complete()`` is the entry for an extension that has nothing to do before
GRO. The path has two entries, and an extension has one of them: the attach
fails with ``-EINVAL`` for both and for neither. With ``complete()`` GRO is
the kernel's: the kernel hands each packet to GRO with no call of the
extension, and calls ``complete()`` with the packet at the node ``complete``.
That is at once for a packet that GRO has no use for, and at the flush for a
packet that GRO held. A segment that GRO merges into a held packet is over as
a unit there, as it is on the kernel's own path, and starts no invocation: it
costs no call and no frame. This is the cheap way for a packet that only
passes through GRO. An extension that enters at ``arrived`` pays the frame for
each packet instead, because it cannot know before GRO whether the packet is
merged or held.

``complete()`` has the packet with no frame. It ends the invocation with
``bpf_rx_deliver()`` or ``bpf_rx_native()``. Or it takes the frame with
``bpf_coro_frame_alloc_skb()`` and steers the packet with
``bpf_rx_backlog()``. ``merge()`` combines the state that frames carry through
GRO, so it goes with ``arrive()`` only: the attach fails with ``-EINVAL`` for
``merge()`` beside ``complete()``.

2.2 Nodes
---------

============ ============================== =================================
Node         Where the packet is            What a program may do
============ ============================== =================================
``arrived``  The driver handed it to        ``bpf_coro_frame_alloc_skb()``,
             ``napi_gro_receive()``. GRO    ``bpf_rx_gro()``, and what every
             has not seen it. This is the   node allows
             start node.
``complete`` Behind GRO. A flushed packet   ``bpf_coro_frame_alloc_skb()``
             stands for all that were       in ``complete()``, and what every
             merged into it. The start node node allows
             of ``complete()``.
``steered``  It came off the backlog of the what every node allows
             CPU that it was steered to.
============ ============================== =================================

Every node allows ``bpf_rx_backlog()``, ``bpf_rx_deliver()``,
``bpf_rx_native()``, ``bpf_rx_state()`` and ``bpf_rx_set_state()``.

2.3 Edges
---------

=============================== ========= ================= ==================
kfunc                           Kind      Nodes             Notes
=============================== ========= ================= ==================
``bpf_coro_frame_alloc_skb()``  operation ``arrived`` or    the frame, in the
                                          ``complete``,     head of the packet;
                                          stays             once for a packet
``bpf_rx_gro()``                suspend   ``arrived`` to    into the queue
                                          ``complete``      ``gro``
``bpf_rx_backlog()``            suspend   every node to     into the queue
                                          ``steered``       ``backlog``; may
                                                            decline
``bpf_rx_deliver()``            end       every node        to the stack, past
                                                            GRO
``bpf_rx_native()``             end       every node        the landing pads
                                                            call it
``bpf_rx_state()``,             read      every node        the word of state
``bpf_rx_set_state()``
=============================== ========= ================= ==================

``void *bpf_coro_frame_alloc_skb(u64 size__k, struct sk_buff *skb__coro_host)``
  Returns the coroutine frame of the packet's path. The packet is the host
  and lends the headroom that every driver leaves below a packet. The kfunc
  returns NULL for a head that is shared with a clone, and for a head that
  has the link layer header or metadata within those bytes. The program then
  ends the invocation with ``bpf_rx_native()`` or ``bpf_rx_deliver()``. A
  packet lends its head once: the verifier refuses a second call for the same
  packet.

``void bpf_rx_gro(void *frame__coro_defer)``
  Suspends the packet into the queue ``gro``. The kernel runs GRO once
  ``arrive()`` has returned, so GRO never resumes another packet inside this
  kfunc. Then one of three things happens:

  - GRO merges the packet into one that it holds. The packet is over as a
    unit, and its frame with it.
  - GRO holds the packet. Its flush resumes the continuation at ``complete``.
  - GRO has no use for the packet. The kernel resumes the continuation at
    ``complete`` at once.

  The kfunc does not decline. A program that suspends every packet and
  delivers it in the continuation takes the kernel's path: the same calls in
  the same order on the same packets.

``bool bpf_rx_backlog(void *frame__coro_offer, u32 cpu)``
  Suspends the packet into the backlog of a CPU, as RPS does.
  ``process_backlog()`` resumes the continuation on that CPU at ``steered``.
  Returns false if the backlog is full, the CPU is not online or the device
  is down. The program then goes on with the packet and the frame.

``void bpf_rx_deliver(struct sk_buff *skb)``
  Ends the invocation: the packet goes to the stack, past GRO. In the poll of
  a NAPI it goes onto the batch of the NAPI, with the segments that GRO
  counted for it. At ``steered`` there is no batch, and ``process_backlog()``
  hands the packet to the stack.

``void bpf_rx_native(struct sk_buff *skb)``
  Ends the invocation with the kernel's own remainder. At ``arrived`` that is
  GRO, with no frame. At the other nodes it is ``bpf_rx_deliver()``.

No end abandons: an extension cannot drop a packet.

2.4 The queues
--------------

``gro`` is a kernel queue: the GRO node of the NAPI.

- Capacity 64, for each node: ``GRO_HASH_BUCKETS * MAX_GRO_SKBS``.
- Full: fold. A packet of a flow that is held folds into the held one. A node
  that is full flushes its oldest packet early.
- Drop: complete. A packet that the kernel takes back at a detach goes the
  rest of the path natively, at its flush.

``backlog`` is a kernel queue: ``softnet_data::input_pkt_queue`` of a CPU.

- Capacity 1000, for each CPU: the default of ``netdev_max_backlog``, which
  is the limit at run time.
- Full: decline. ``bpf_rx_backlog()`` returns false.
- Drop: complete. A packet of an attachment that is gone goes to the stack
  where it comes off the backlog.

The frame of a packet holds nothing but the packet. So the kernel ends a
pending invocation without the program wherever it takes the packet: a NAPI
that is deleted frees the packets that its node holds, and a device that goes
away has its packets flushed from the backlogs.

2.5 The state of a packet
-------------------------

Where GRO merges a packet into a held one, two invocations become one. What a
program keeps for each packet across the hold must be combined then. The
frame is no place for it: only the continuation of a frame may write it. So a
packet with a frame has a word of state beside the frame. It is 0 at first.
``bpf_rx_set_state()`` and ``bpf_rx_state()`` write and read it.

Where GRO has merged a packet into a held one with a frame, the kernel calls
``merge()`` with the two words, and the return value is the word of the
packet that stays. A packet that arrived with no frame has the word 0.
Without a ``merge()``, the word of the packet that stays does not change.

2.6 Example
-----------

::

        static void complete_fn(void *frame)    /* at "complete" or "steered" */
        {
                u64 *f = frame;
                struct sk_buff *skb = (struct sk_buff *)f[2];

                if (!f[3]) {
                        f[3] = 1;
                        if (bpf_rx_backlog(f, cpu_of(skb)))
                                return;
                }
                bpf_rx_deliver(skb);
        }

        SEC("struct_ops/arrive")
        void BPF_PROG(arrive, struct sk_buff *skb)
        {
                u64 *f = bpf_coro_frame_alloc_skb(32, skb);

                if (!f) {
                        bpf_rx_native(skb);
                        return;
                }
                f[0] = (u64)complete_fn;
                f[1] = 0;
                f[2] = (u64)skb;
                f[3] = 0;
                bpf_rx_gro(f);
        }

3. What the verifier holds a program to
=======================================

The kfuncs of both paths are registered for struct_ops programs, which the
entries are, and for XDP programs, which a continuation is verified as. Those
of ``napi`` are registered for syscall programs as well, which a continuation
of the queue ``thread`` is verified as. They have no filter. The graph tells
the programs apart:

- A kfunc of a path takes the invocation that the program holds. A program
  of another struct_ops, an XDP program or a syscall program has none.
- A kfunc is called at a node that has its edge. The entry of ``napi`` cannot
  call ``bpf_napi_poll_run()``, and a continuation cannot suspend into
  ``softirq``, ``thread`` or ``gro`` again.
- A destroy function in the second slot of a frame ends the invocation at the
  node where it can run, and does not suspend it. The frames of both paths
  are in their hosts, so the kernel never calls a destroy function: it ends
  a pending invocation without the program. Only a frame of the queue
  ``thread`` needs one, because a program can call it.

  - ``softirq``: optional, at ``owed``, the node that the poll was suspended
    from. It ends with ``bpf_napi_poll_native()`` or ``bpf_napi_poll_at()``.
    Nothing calls it.
  - ``thread``: required, at ``due``, with bottom halves off. It ends with
    ``bpf_napi_poll_run()`` or ``bpf_napi_poll_native()``. A program that
    holds the continuation calls it.
  - ``gro``: optional, at ``arrived``. It ends with ``bpf_rx_native()`` or
    ``bpf_rx_deliver()``. Nothing calls it.
  - ``backlog``: optional, at the node that the packet was suspended from. It
    ends with ``bpf_rx_native()`` or ``bpf_rx_deliver()``. Nothing calls it.
- An entry or a continuation returns without the invocation: it ended it or
  suspended it.
- After a suspension or an end, the program has neither the object nor the
  frame.
- A host lends its frame once: a second call of
  ``bpf_coro_frame_alloc_napi()`` for a NAPI, or of
  ``bpf_coro_frame_alloc_skb()`` for a packet, is refused.

The two kfuncs that serve the queue ``thread`` are for syscall programs only,
and the graph holds those to the queue:

- ``bpf_napi_dequeue()`` is called with bottom halves off, and so is the
  continuation that it returns.
- A program calls or drops the continuation, once, and does not sleep with
  it.

``tools/testing/selftests/bpf/progs/napi_ext_fail.c``,
``napi_ext_thread_fail.c`` and ``rx_ext_fail.c`` have a program for each of
these, with the message of the verifier.
