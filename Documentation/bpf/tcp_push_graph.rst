.. SPDX-License-Identifier: GPL-2.0

=================================
Computation graph of the TCP push
=================================

The push of a TCP socket is a path that BPF programs steer. It is the
computation graph ``tcp_tx``, see Documentation/bpf/computation_graph.rst.

A sender copies data into the write queue of its socket and then pushes:
``tcp_write_xmit()`` runs, with the IP output, the qdisc and the driver below
it. An ACK and a TSQ wakeup push the same way. The push runs on the CPU of
whoever asks for it. An extension decides for each push whether it runs there
or waits for an executor, which is a program on a CPU of its choice. The
write queue, the socket lock and the push itself stay the kernel's.

``net/ipv4/tcp_bpf_tx_graph.h`` has the graph, and the build checks it.
``net/ipv4/tcp_bpf_tx_ext.c`` has the kfuncs. This document says what a
program may do at each node.

A program gets the path as the struct_ops ``bpf_tcp_tx_ops``. One extension is
attached at a time. The graph states ``CAP_NET_ADMIN``: the extension gets the
pushes of every socket in scope, whoever owns the socket. So the verifier
refuses the load of the entry, and of a program that calls a kfunc of the path
or is bound to one that does, for a loader without the capability in the
initial user namespace.

1. The invocation
=================

An invocation is one push that the kernel owes a socket. It starts where the
kernel is about to call ``tcp_write_xmit()`` for new data, in
``__tcp_push_pending_frames()``, ``tcp_push_one()`` and ``tcp_tsq_write()``.
It ends when someone pushes: the caller, a program at an executor, or the
kernel. The invocation object is the ``struct sock``. It holds the resource
``unsent``, which is the data behind the send head. Nothing else sends that
data while the push waits: with nothing in flight, no timer of the connection
runs. So the keep time is one second.

A socket is in scope once a sockops program has given it a label with
``bpf_tcp_tx_sock_bind()``. The label is ``tcp_sock::bpf_tx_queue``, a number
from 1 to 256. The extension reads it and gives it a meaning. A retransmit, a
probe and the pushes of a socket with no label do not pass the entry.

2. The entry
============

::

        struct bpf_tcp_tx_ops {
                void (*push)(struct sock *sk);
        };

The kernel calls ``push()`` with the socket at the node ``owed``. The caller
holds the socket in one of two ways. It is the owner of the socket in process
context, with bottom halves on. Or it is a context with bottom halves off that
holds the lock of the socket: softirq, the owner where it releases the socket,
or a thread that pushes for another, as the executor of another path may. So
the entry promises that the caller holds the object, and no more. A caller for
which ``bpf_in_serving_softirq()`` is false need not be the owner.

3. Nodes
========

========== ============================ ======================================
Node       Where the push is            What a program may do
========== ============================ ======================================
``owed``   Data may leave, and the      ``bpf_tcp_tx_push()``,
           caller holds the socket.     ``bpf_coro_frame_alloc_sock()``,
           This is the start node.      ``bpf_tcp_tx_enqueue()``
``handed`` An executor took the push    ``bpf_tcp_tx_push()``
           out of the queue ``xmit``,
           with bottom halves off.
           Nobody holds the socket.
========== ============================ ======================================

4. Edges
========

=============================== ========= ================ ===================
kfunc                           Kind      Nodes            Notes
=============================== ========= ================ ===================
``bpf_coro_frame_alloc_sock()`` operation ``owed``, stays  the frame of the
                                                           push, in the socket
``bpf_tcp_tx_enqueue()``        suspend   ``owed`` to      into the queue
                                          ``handed``       ``xmit``
``bpf_tcp_tx_dequeue()``        dequeue   queue ``xmit``   needs bottom halves
                                                           off
``bpf_tcp_tx_drop()``           drop      queue ``xmit``   a continuation,
                                                           unresumed
``bpf_tcp_tx_push()``           end       ``owed``,        the caller holds
                                          ``handed``       the socket, or
                                                           bottom halves off
=============================== ========= ================ ===================

``void *bpf_coro_frame_alloc_sock(u64 size__k, struct sock *sk__coro_host)``
  Returns the coroutine frame of the push. The socket is the host of the
  frame. What it lends is out of line, and the socket gets that memory where
  its first push asks for a frame. The largest frame is 56 bytes. A socket
  lends its frame once to an entry. The kfunc returns NULL for a second
  frame, and if the socket gets no memory. The program then ends the
  invocation.

``void bpf_tcp_tx_enqueue(void *frame__coro_defer, u32 queue)``
  Suspends the push into the instance ``queue`` of the queue ``xmit``. The
  frame holds the invocation in one of its slots, and nothing else that the
  kernel would have to release. The caller of ``push()`` returns without a
  push. The kfunc wakes nobody. The program can read after it whether its
  executor looks at the queue, and wake it with ``bpf_task_wake()`` if not.
  An executor stores that it stops looking and then asks with
  ``bpf_tcp_tx_dequeue()`` once more. Then it finds the push, or the program
  finds what it stored: see "The order of an enqueue and a look" in
  Documentation/bpf/computation_graph.rst. The push does not wait if
  ``queue`` is out of range, or if the instance takes nothing, see below:
  the caller pushes when ``push()`` has returned.

``struct bpf_tcp_tx_cont *bpf_tcp_tx_dequeue(u32 queue)``
  Takes a continuation out of the instance ``queue``: the push that has
  waited longest among those that the caller may resume. Returns NULL if
  there is none. The caller is a syscall program with bottom halves off, in
  the region of ``bpf_local_bh_disable()``. It calls the continuation there,
  or drops it. It does not sleep with the continuation.

``void bpf_tcp_tx_drop(struct bpf_tcp_tx_cont *cont)``
  Gives a continuation back unresumed. The kernel pushes, from a kworker. A
  program that wants the kernel to push does this.

``void bpf_tcp_tx_push(struct sock *sk)``
  Ends the invocation with a push. At ``owed`` the caller of ``push()``
  pushes when ``push()`` has returned, with its own arguments, as it does
  with no extension. At ``handed`` the kfunc takes the lock of the socket
  and sends what the socket may send. If the owner has the socket, the owner
  pushes when it lets go, as for a TSQ wakeup. That push is a new invocation.
  The program has no socket and no frame afterwards. This is the one end of
  the path: where the kernel stops ``push()`` or a continuation, the landing
  pad of the program calls it, with the meaning of its node.

5. The queue ``xmit``
=====================

The keeper of the kernel keeps the queue, see "The keeper of a queue" in
Documentation/bpf/computation_graph.rst. Programs resume it: its
continuations are verified as code of a syscall program, and its context is
bottom halves off. It has 256 instances. ``bpf_tcp_tx_enqueue()`` and
``bpf_tcp_tx_dequeue()`` name one by its index, which is the program's to
give a meaning: a CPU, or a thread.

- Capacity 1, for each socket: one push is pending for a socket.
- Full: fold. A request for a socket whose push is under way becomes a part
  of that push. The kernel notes how the request wants the data pushed, and
  enters nothing. This holds while the push waits, while an executor has its
  continuation, and while the kernel takes it back. Whoever ends the push
  takes the lock of the socket after that, and sees the data of the request.
- Drop: handback. The frame holds nothing but its socket, so the kernel ends
  a pending invocation without the program: it pushes from a kworker.
- The lease. A push waits one second at most. Then the kernel takes it
  back. The instance takes no push until a program asks it for a
  continuation again, and the callers push meanwhile.
- The server: the BPF kthread whose body last found an instance empty, with
  a ``bpf_tcp_tx_dequeue()`` that returned ``NULL``. The queue has no bind
  that names one. When that body ends, the kernel takes back the pushes that
  wait in the instance at once, and pushes. The instance takes no push then,
  as after a lease. An executor that a count drives never finds its instance
  empty, so it owes one ask that finds nothing before it parks. Nothing
  unbinds an instance when a thread ends: without a server, only the lease
  brings back the pushes that wait there. See "The server" in
  Documentation/bpf/computation_graph.rst.
- The reference. A push that waits holds the socket.
- The order. The graph states none. An instance gives out the push that has
  waited longest, and sockets have no order among each other beyond that.
  The data of one socket leaves in order, because one push is pending and
  the push has the lock of the socket.

A program takes out the continuations that it may resume: it is bound to the
program of their ``push()`` when it is loaded, with ``coro_prog_fd`` of
``BPF_PROG_LOAD``, see "Queues" in Documentation/bpf/computation_graph.rst. A
program that is not bound gets nothing. As a rule the program is the body of a
BPF kthread.

A queue that programs resume wants a destroy function in the second slot of
every frame. The kernel does not call the one of a push: it ends such a push
without the program. A program that holds the continuation can call it. So
the verifier checks the function with the socket at ``handed`` in the context
of the queue, like the continuation, and it ends the invocation with
``bpf_tcp_tx_push()``.

A detach takes back every push that waits, and the kernel pushes. It waits
for the continuations that executors have in their hands.

6. The xmit queues of BPF kthreads
==================================

``net/ipv4/tcp_bpf_tx.c`` has xmit queues that the kernel serves natively
for a BPF kthread: ``bpf_tcp_tx_bind()``, ``bpf_tcp_tx_poll()`` and
``bpf_tcp_tx_set_mode()``. They are no edges of the graph. They take no
invocation and resume no code of a program. The label of a socket is the
same for both. While an extension is attached, it decides the pushes of
every socket with a label, and the threads and the modes of those queues
decide nothing.

7. Example
==========

::

        static void push_fn(void *frame)        /* at "handed" */
        {
                u64 *f = frame;

                bpf_tcp_tx_push((struct sock *)f[2]);
        }

        static void destroy_fn(void *frame)     /* at "handed" too */
        {
                u64 *f = frame;

                bpf_tcp_tx_push((struct sock *)f[2]);
        }

        SEC("struct_ops/push")
        void BPF_PROG(push, struct sock *sk)
        {
                u64 *f;

                if (small(sk) || !(f = bpf_coro_frame_alloc_sock(24, sk))) {
                        bpf_tcp_tx_push(sk);
                        return;
                }
                f[0] = (u64)push_fn;
                f[1] = (u64)destroy_fn;
                f[2] = (u64)sk;
                bpf_tcp_tx_enqueue(f, queue_of(sk));
                if (!looking[queue_of(sk)])
                        bpf_task_wake(executor_of(sk), 0);
        }

        static int executor(u64 queue)          /* the body of a BPF kthread */
        {
                struct bpf_tcp_tx_cont *c;

                while (!bpf_kthread_should_stop()) {
                        looking[queue] = true;
                        bpf_local_bh_disable();
                        while ((c = bpf_tcp_tx_dequeue(queue)))
                                ((void (*)(void *))((void **)c)[0])(c);
                        bpf_local_bh_enable();
                        looking[queue] = false;
                        /* One more bpf_tcp_tx_dequeue(), then: */
                        bpf_task_park(timeout, 0);
                }
                return 0;
        }

8. What the verifier holds a program to
=======================================

The kfuncs of the path are registered for struct_ops programs, which the
entry is, and for syscall programs, which take the continuations out and
which a continuation is verified as. The graph tells the programs apart:

- A kfunc of the path takes the invocation that the program holds. A program
  of another struct_ops has none, and neither has a syscall program outside
  a continuation.
- A kfunc is called at a node that has its edge, in a context that the edge
  asks for. ``push()`` cannot take a continuation out. A continuation
  cannot suspend again or ask for a second frame, and neither can a destroy
  function: it has the socket at ``handed`` as well.
- ``push()`` and a continuation return without the invocation: they ended it
  or suspended it.
- After a suspension or an end, the program has neither the socket nor the
  frame.
- A program takes a continuation out and calls it with bottom halves off. It
  calls it once or drops it, and does not sleep with it.

``tools/testing/selftests/bpf/progs/tcp_tx_ext_fail.c`` has a program for
each of these, with the message of the verifier.
