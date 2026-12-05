.. SPDX-License-Identifier: GPL-2.0

=================================================
Computation graph of the take of an MPTCP subflow
=================================================

A send of an MPTCP connection moves the data that it queued onto the subflows
that the scheduler of the connection picks. It does so in the system call of
the sender, each subflow under the lock of its socket. Where BPF threads run
the receive and transmit work of a subflow, the sender spins on that lock.

A connection can ask that its sends do not push. Such a send starts a take for
each subflow that the scheduler picked. A take is the push of the share of one
subflow: the data of the connection that the scheduler gave it. An extension
places the take at a BPF thread, which pushes under the lock of the subflow.
``net/mptcp/take.c`` has the mechanism.

The take is a path that BPF programs steer, ``mptcp_take``. It is a computation
graph, see Documentation/bpf/computation_graph.rst. ``net/mptcp/take_graph.h``
has the graph, and the build checks it. ``net/mptcp/take.c`` has the kfuncs.
This document says what a program may do at each node.

A program gets the path as a struct_ops, ``bpf_mptcp_take_ops``. One extension
is attached at a time. It sees the takes of every connection that asks. A
connection asks through a sockops program on one of its subflows, see
``bpf_mptcp_push_by_executor()``.

The graph states the capability ``CAP_NET_ADMIN``. The verifier loads a
program that takes part in the path for a task that has it: the member, a
syscall program whose threads take the takes out, and a sockops program that
asks for takes. ``bpf_mptcp_push_by_executor()`` takes no subflow, so it is no
edge: the graph lists it. The attachment has no check of its own. See
"Capability" in Documentation/bpf/computation_graph.rst.

::

        struct bpf_mptcp_take_ops {
                void (*take)(struct mptcp_subflow_context *subflow);
        };

``take()`` is required. With no extension the sender pushes, as a send of a
connection that does not ask.

The graph names a static key, see "Static key" in
Documentation/bpf/computation_graph.rst. While the key is off, no program that
takes part in the path is loaded: no member, no program whose threads serve a
queue, no sockops program that asks. A send of a connection that asked before
starts no take then, and the close of a subflow looks for none.

1. The path ``mptcp_take``
==========================

An invocation is one take. It starts where the kernel would push for a subflow
that the scheduler picked, and ends when the share of the subflow is pushed, or
when the push is left to the caller. The invocation object is the
``struct mptcp_subflow_context``. It holds the resource ``share`` from the
start. The keep time of ``share`` is ``MPTCP_TAKE_KEEP_NS``, 1 s.

A subflow has one take at a time. A request for a subflow whose take has not
ended starts no invocation: it is part of that take, which reads the connection
when it pushes. A take has not ended while it waits in the queue, while a
thread has its continuation, and while the kernel takes it back.

1.1 The entry
-------------

The kernel calls ``take()`` with the subflow at the node ``scheduled``. There
are two callers, and both hold the data lock of the connection:

- the sender, where a send or the release of the connection would push;
- a take at a thread, where the scheduler gives the next chunk to another
  subflow than the one that the take pushes. The member is entered inside
  ``bpf_mptcp_take_push()`` then.

So the member runs with bottom halves off, and it does not sleep. A program
reads the fields of the subflow, as ``subflow->subflow_id`` and
``subflow->tcp_sock``.

1.2 Nodes
---------

============= ================================ ===================================
Node          Where the take is                What a program may do
============= ================================ ===================================
``scheduled`` The scheduler picked the         ``bpf_coro_frame_alloc_mptcp_subflow()``,
              subflow, and the caller holds    ``bpf_mptcp_take_enqueue()``,
              the data lock. This is the       ``bpf_mptcp_take_push()``
              start node.
``handed``    A thread took the take out of    ``bpf_mptcp_take_push()``
              the queue ``take``, with bottom
              halves off.
============= ================================ ===================================

1.3 Edges
---------

======================================== ========= ================= ============
kfunc                                    Kind      Nodes             Context
======================================== ========= ================= ============
``bpf_coro_frame_alloc_mptcp_subflow()`` operation ``scheduled``,
                                                   stays
``bpf_mptcp_take_enqueue()``             suspend   ``scheduled`` to  the entry
                                                   ``handed``
``bpf_mptcp_take_dequeue()``             dequeue                     bottom
                                                                     halves off
``bpf_mptcp_take_drop()``                drop
``bpf_mptcp_take_push()``                end       every node        bottom
                                                                     halves off
======================================== ========= ================= ============

``void *bpf_coro_frame_alloc_mptcp_subflow(u64 size__k, struct mptcp_subflow_context *subflow__coro_host)``
  Returns the coroutine frame of the take. The subflow is the host of the
  frame and lends ``MPTCP_TAKE_FRAME`` bytes, 56. A subflow lends its frame
  once in a take.

``void bpf_mptcp_take_enqueue(void *frame__coro_defer, u32 queue)``
  Suspends the take into the instance ``queue`` of the queue ``take``. The
  frame holds the invocation in one of its slots, and nothing else that the
  kernel would have to release. A thread resumes the continuation at
  ``handed``. Only the entry calls the kfunc: the data lock of its caller
  orders the takes of a subflow.

  The kernel hands the take back at once if it cannot wait, see the queue
  below. The caller of the entry pushes then.

  The kfunc wakes nobody. The program wakes the thread that serves the
  instance with ``bpf_task_wake()``. A take that waits is in the instance
  when the call returns, in order with every dequeue of the instance. So a
  thread that looks at its queue by itself can say so in a flag that the
  program reads after the call: the thread stores that it stops looking, and
  asks the instance once more. No memory barrier is needed for that, see "The
  order of an enqueue and a look" in Documentation/bpf/computation_graph.rst.

``struct bpf_mptcp_take_cont *bpf_mptcp_take_dequeue(u32 queue)``
  Takes a continuation out of the instance ``queue``. Returns the handle of
  the first take whose frame the calling program may resume, or NULL. The
  caller is code of a syscall program, as the body of a BPF kthread is, and it
  is bound to the program of ``take()`` at load, see ``coro_prog_fd``. It has
  bottom halves off, in a region of ``bpf_local_bh_disable()``: the
  continuation pushes under the locks of sockets, which softirqs take. The
  caller calls the continuation in that region, or drops it. It cannot sleep
  with the handle.

``void bpf_mptcp_take_drop(struct bpf_mptcp_take_cont *cont)``
  Gives a continuation back without calling it. The kernel pushes for the
  take, from a work item.

``void bpf_mptcp_take_push(struct mptcp_subflow_context *subflow)``
  Ends the invocation. At ``handed`` the kfunc pushes the share of the
  subflow, in the thread that called the continuation, under the lock of the
  subflow and the data lock of the connection. If the subflow or the
  connection has an owner that is not the send that started the take, the
  owner pushes when it lets go.

  What the kfunc pushes leaves the subflow through the push of TCP. That push
  is a path of its own, see Documentation/bpf/tcp_push_graph.rst. If an
  extension is attached to it and the subflow has a label, the kernel calls
  ``push()`` of that extension inside this kfunc, with the socket of the
  subflow at ``owed``. The caller holds the socket: it is the thread of the
  take, with bottom halves off and the lock of the subflow. That extension
  ends the push there, and the thread of the take pushes. Or it suspends the
  push into its queue ``xmit``, and the data leaves one queue hop later. A
  push of the subflow that has not ended there takes the data along, and the
  kernel does not call ``push()``.

  At ``scheduled`` the kfunc pushes nothing: the push needs the lock of the
  subflow, which the caller of the entry cannot take under the data lock. The
  caller pushes when it has let go of the data lock, as it does with no
  extension.

1.4 The queue ``take``
----------------------

A program queue that syscall programs resume with bottom halves off. The
keeper of the kernel keeps it, see "The keeper of a queue" in
Documentation/bpf/computation_graph.rst. It has ``MPTCP_TAKE_QUEUES``
instances, 256, and a program names one by its index. The extension chooses
the thread that serves an instance. The queue ``xmit`` of the TCP push has 256
instances as well. So an extension that places both can give the take of a
subflow the index of the ``xmit`` instance of its socket, which is the label
``tcp_sock::bpf_tx_queue`` minus one, and have one thread serve both.

- Capacity 1, for each subflow. An instance takes any number of subflows.
- Full: fold. A request for a subflow whose take has not ended is part of that
  take.
- Drop: handback. The kernel pushes for a take that it takes back, as it
  pushes with no extension. The frame holds nothing but its subflow, so no
  code of the program runs for it.
- Lease: ``MPTCP_TAKE_KEEP_NS``, 1 s. The kernel takes back a take that is
  still pending then. The instance takes no take after that, until a program
  asks it for one again with ``bpf_mptcp_take_dequeue()``. A take that is
  suspended into it meanwhile is handed back at once.
- Server: the BPF kthread whose body last found the instance empty, see "The
  keeper of a queue". A thread that asks until nothing is left before it
  parks is the server of its instance. When that body ends, the kernel takes
  back the takes that are pending in the instance at once, and the instance
  takes no take until a program asks it again, as after a lease. So a server
  that ends costs a connection no wait. The lease is for a thread that lives
  and does not ask, and for one that ends and never found the instance empty.
  An extension that ends a thread writes nothing for this.

A queue that programs resume wants a destroy function in the second slot of
every frame. The kernel does not call the one of a take: it pushes for such a
take without the program. A thread that holds the continuation can call it in
place of the resume function. So the verifier checks the function with the
subflow at ``handed`` in the context of the queue, like the continuation, and
it ends the invocation with ``bpf_mptcp_take_push()``.

The kernel also takes back the takes that are pending when the extension is
detached. A detach waits for the takes that threads took out, and for the
kfuncs that end them. A take that is suspended into an instance whose index is
out of range is handed back at once.

A subflow that leaves its connection ends its take first. The kernel takes a
pending take back and pushes nothing for it: the data of the subflow goes to
the others. It waits for a take that a thread took out, and for one that the
kernel is taking back.

1.5 Counters
------------

The MPTCP counters of ``/proc/net/netstat`` say what the takes did:

================== ==========================================================
``TakeQueued``     takes that were suspended into a queue
``TakeRun``        pushes that a take ran
``TakeWaitNs``     the time from the suspension of the takes that threads
                   ended to that end
``TakeDeferred``   takes that found the subflow or the connection owned
``TakeHere``       pushes that the sender ran, because a take was left to it
``TakeBack``       takes that the kernel took back and pushed for
``TakeLockWait``   times that a sender found the data lock held by a take
``TakeLockWaitNs`` the time that senders waited for it
================== ==========================================================

2. Example
==========

::

        static void take_fn(void *frame)        /* at "handed", in a thread */
        {
                u64 *f = frame;

                bpf_mptcp_take_push((struct mptcp_subflow_context *)f[2]);
        }

        SEC("struct_ops/take")
        void BPF_PROG(take, struct mptcp_subflow_context *subflow)
        {
                u32 queue = queue_of(subflow);
                u64 *f;

                f = bpf_coro_frame_alloc_mptcp_subflow(24, subflow);
                if (!f || !thread_of(queue)) {
                        bpf_mptcp_take_push(subflow);   /* the caller pushes */
                        return;
                }
                f[0] = (u64)take_fn;
                f[1] = (u64)take_fn;
                f[2] = (u64)subflow;
                bpf_mptcp_take_enqueue(f, queue);
                wake_thread_of(queue);
        }

        static int thread_fn(u64 queue)         /* the body of a BPF kthread */
        {
                struct bpf_mptcp_take_cont *cont;

                while (!bpf_kthread_should_stop()) {
                        bpf_local_bh_disable();
                        cont = bpf_mptcp_take_dequeue(queue);
                        if (!cont) {
                                bpf_local_bh_enable();
                                bpf_task_park(timeout, 0);
                                continue;
                        }
                        ((void (*)(void *))((void **)cont)[0])(cont);
                        bpf_local_bh_enable();
                }
                return 0;
        }

3. What the verifier holds a program to
=======================================

The kfuncs of the path are registered for struct_ops programs, which the entry
is, and for syscall programs, which a continuation is verified as and a thread
that takes one out is. They have no filter. The graph tells the programs
apart, and says that their loader has ``CAP_NET_ADMIN``:

- ``take()`` ends the take or suspends it on every path. After the suspension
  the program has no subflow and no frame.
- ``take()`` is not sleepable, and calls nothing that may sleep.
- A continuation ends the take with ``bpf_mptcp_take_push()``. It cannot
  suspend the take again or ask for a second frame.
- A destroy function is held to the same: it has the subflow at ``handed`` as
  well. Every frame has one.
- The frame of a take is in the subflow, and holds no reference besides it.
- A thread asks for a continuation with bottom halves off, and calls it with
  bottom halves off.
- A thread calls or drops every continuation that it took out, and does not
  sleep in between.

``tools/testing/selftests/bpf/progs/mptcp_take_fail.c`` has a program for each
of these, with the message of the verifier.
