.. SPDX-License-Identifier: GPL-2.0

=======================================
Computation graphs of the split copy
=======================================

A send copies the data of its caller into the buffers of the socket, in the
system call of the caller, on one CPU. A socket can ask for a split copy. The
copy of a large send is then cut into pieces. The sender copies one piece, and
BPF threads copy the others at the same time. ``net/core/sock_copy.c`` has the
mechanism.

The split copy has two paths that BPF programs steer. Each is a computation
graph, see Documentation/bpf/computation_graph.rst:

- ``sock_copy``: one run of a send's copy. It opens the pieces.
- ``sock_copy_piece``: one piece of a run.

``net/core/sock_copy_graph.h`` has both graphs, and the build checks them.
``net/core/sock_copy.c`` has the kfuncs. This document says what a program may
do at each node.

A program gets both paths as one struct_ops, ``bpf_sock_copy_ops``. One
extension is attached at a time. It sees the sends of every socket that asks
for the split. A socket asks through a sockops program, see
``bpf_sock_copy_sock_bind()``. Today the sockets of MPTCP connections can ask.

Both graphs state the capability ``CAP_NET_ADMIN``. The verifier loads a
program that takes part in a path for a task that has it: the members, a
syscall program whose threads take the pieces out, and a sockops program that
asks for the split. ``bpf_sock_copy_sock_bind()`` takes no run, so it is no
edge: the graph of ``sock_copy`` lists it. The attachment has no check of its
own. See "Capability" in Documentation/bpf/computation_graph.rst.

::

        struct bpf_sock_copy_ops {
                void (*run)(struct sock_copy *copy);
                void (*piece)(struct sock_copy_piece *piece);
        };

Both members run in the sender: in its system call, in process context, with
the socket locked. They do not sleep. ``piece()`` is required. ``run()`` is
optional.

1. The path ``sock_copy``
=========================

An invocation is one run: the copy of the bytes that the send has planned
since the run before it. A send plans up to 1 MB at a time, and it runs before
every push and before every wait that lets go of the lock of the socket. The
invocation object is the ``struct sock_copy``.

A run opens the pieces, which are invocations of ``sock_copy_piece``, and
lends them the resource ``batch``: the pinned pages of the caller, the planned
destinations, and the socket that the sender keeps locked. The keep time of
``batch`` is ``SOCK_COPY_KEEP_NS``, 50 us.

1.1 The entry
-------------

The kernel calls ``run()`` with the copy at the node ``planned``, where the
send has bytes to copy. A program reads the label of the socket in
``copy->first`` and ``copy->nr``, and the bytes of the run are
``copy->planned - copy->done``.

Without ``run()`` the kernel cuts ``copy->nr`` pieces besides the piece of
the sender. With no extension the sender copies all bytes, through the pages
that it pins.

Each graph names a static key, see "Static key" in
Documentation/bpf/computation_graph.rst. While both keys are off, no program
that takes part in a path is loaded: no member, no program whose threads
serve a queue, no sockops program that asks. A send of a socket that asked
before begins no split then, and copies as a send of any other socket.

1.2 Nodes
---------

=========== =============================== ================================
Node        Where the run is                What a program may do
=========== =============================== ================================
``planned`` The destinations are planned,   ``bpf_sock_copy_cut()``,
            and nothing is lent. This is    ``bpf_sock_copy_finish()``
            the start node.
``cut``     The pieces are open, and they   ``bpf_sock_copy_finish()``
            have the batch.
=========== =============================== ================================

1.3 Edges
---------

========================== ========= ================ ======================
kfunc                      Kind      Nodes            Notes
========================== ========= ================ ======================
``bpf_sock_copy_cut()``    operation ``planned`` to   acquires ``batch``;
                                     ``cut``          needs process context
``bpf_sock_copy_finish()`` end       every node       the join; needs
                                                      process context
========================== ========= ================ ======================

``void bpf_sock_copy_cut(struct sock_copy *copy, u32 nr)``
  Cuts the bytes of the run into ``nr`` + 1 pieces of the same size, with
  ``nr`` at most ``SOCK_COPY_MAX``, 7. A piece has ``SOCK_COPY_PIECE_MIN``
  bytes or more, 16 KB, so a short run has fewer pieces. The kernel calls
  ``piece()`` for each piece but the first, before the kfunc returns. The
  first piece is the sender's. The fan-out is the choice of the program: the
  kernel does not know which threads serve the queues.

``void bpf_sock_copy_finish(struct sock_copy *copy)``
  Ends the invocation. This is the join, because it releases ``batch``. When
  ``run()`` has returned, the sender copies its own piece and the pieces that
  were left to it, and waits for the others. A piece that is still pending in
  a queue ``SOCK_COPY_KEEP_NS`` after that goes back to the sender, which
  copies it. The sender waits for a piece that a thread took out. At
  ``planned`` nothing was cut, and the sender copies all bytes.

2. The path ``sock_copy_piece``
===============================

An invocation is one piece: a range of the bytes of a run. It starts when the
run cuts the piece, and ends when the bytes are copied or the piece is left to
the sender. The invocation object is the ``struct sock_copy_piece``. It
borrows ``batch`` from its run.

2.1 The entry
-------------

The kernel calls ``piece()`` with the piece at the node ``cut``, once for each
piece of a run but the piece of the sender. A program reads ``piece->index``,
which counts the pieces of the run from 1, ``piece->len``, and the copy of the
send in ``piece->copy``.

2.2 Nodes
---------

========== ================================ ==================================
Node       Where the piece is               What a program may do
========== ================================ ==================================
``cut``    The run cut the piece, and       ``bpf_coro_frame_alloc_sock_copy_piece()``,
           nobody was chosen to copy it.    ``bpf_sock_copy_enqueue()``,
           This is the start node.          ``bpf_sock_copy_piece_run()``
``handed`` A thread took the piece out of   ``bpf_sock_copy_piece_run()``
           the queue ``copy``.
========== ================================ ==================================

2.3 Edges
---------

========================================== ========= =============== =========
kfunc                                      Kind      Nodes           Notes
========================================== ========= =============== =========
``bpf_coro_frame_alloc_sock_copy_piece()`` operation ``cut``, stays  the frame
                                                                     of the
                                                                     piece
``bpf_sock_copy_enqueue()``                suspend   ``cut`` to      may
                                                     ``handed``      decline
``bpf_sock_copy_dequeue()``                dequeue                   from
                                                                     ``copy``
``bpf_sock_copy_drop()``                   drop                      copies
                                                                     the piece
``bpf_sock_copy_piece_run()``              end       every node      needs no
                                                                     context
========================================== ========= =============== =========

``void *bpf_coro_frame_alloc_sock_copy_piece(u64 size__k, struct sock_copy_piece *piece__coro_host)``
  Returns the coroutine frame of the piece. The piece is the host of the
  frame and lends ``SOCK_COPY_PIECE_FRAME`` bytes, 56. A piece lends its frame
  once.

``bool bpf_sock_copy_enqueue(void *frame__coro_offer, u32 queue)``
  Offers the piece to the instance ``queue`` of the queue ``copy``. The frame
  holds the invocation in one of its slots, and nothing else that the kernel
  would have to release. Returns true if the piece waits in the instance: a
  thread resumes the continuation at ``handed``, or the sender takes the piece
  back at the join. Returns false if the instance declines. The program then
  goes on with the piece at ``cut``, and both outcomes are verified.

  The kfunc wakes nobody. The program wakes the thread that serves the
  instance with ``bpf_task_wake()``. A piece that waits is in the instance
  when the call returns, in order with every dequeue of the instance. So a
  thread that looks at its queue by itself can say so in a flag that the
  program reads after the call: the thread stores that it stops looking, and
  asks the instance once more. No memory barrier is needed for that, see "The
  order of an enqueue and a look" in Documentation/bpf/computation_graph.rst.

``struct bpf_sock_copy_cont *bpf_sock_copy_dequeue(u32 queue)``
  Takes a continuation out of the instance ``queue``. Returns the handle of
  the first piece whose frame the calling program may resume, or NULL. The
  caller is code of a syscall program, as the body of a BPF kthread is, and it
  is bound to the program of ``piece()`` at load, see ``coro_prog_fd``. The
  caller calls the continuation in a read section of RCU, or drops it. It
  cannot sleep with the handle: a sender waits for the piece.

``void bpf_sock_copy_drop(struct bpf_sock_copy_cont *cont)``
  Gives a continuation back without calling it. The kfunc copies the piece.

``void bpf_sock_copy_piece_run(struct sock_copy_piece *piece)``
  Ends the invocation. At ``handed`` the kfunc copies the piece, in the thread
  that called the continuation. At ``cut`` it leaves the piece to the sender,
  which copies it at the join. A piece is copied from pinned pages through
  mappings of the kernel. That does not fault and does not sleep, so the kfunc
  needs no context.

2.4 The queue ``copy``
----------------------

A program queue that syscall programs resume. The keeper of the kernel keeps
it, see "The keeper of a queue" in Documentation/bpf/computation_graph.rst. It
has ``SOCK_COPY_QUEUES`` instances, 64, and a program names one by its index.
The extension chooses the thread that serves an instance. The queue has no
context: a continuation runs wherever its thread calls it.

- Capacity ``SOCK_COPY_QUEUE_CAP``, 16, for each instance.
- Full: decline. ``bpf_sock_copy_enqueue()`` returns false, and the sender
  copies the piece. It also declines while the extension is going away, for
  an index that is out of range, and after the end of the thread that served
  the instance, see below.
- Drop: complete. The kernel copies a piece that it takes back. The sender
  does so at the join, for a piece that waited for the keep of ``batch``. The
  keeper does so when the extension is detached with pieces pending, and when
  the thread that served the instance ends. The frame holds nothing but its
  piece, so no code of the program runs for it.
- Server: the BPF kthread whose body last found the instance empty, see "The
  keeper of a queue". A thread that asks until nothing is left before it
  parks is the server of its instance. When that body ends, the keeper gives
  back the pieces that are pending in the instance at once, and the instance
  declines until a program asks it for a continuation again. The sender copies
  what is declined, so a server that is gone costs a send no wait. The pieces
  that a thread leaves behind that never found the instance empty wait for the
  join of their senders. An extension that ends a thread writes nothing for
  this.

The lease of ``batch`` runs from the join, as for every borrowed resource. A
piece that waits while its sender still copies costs the sender nothing.

A queue that programs resume wants a destroy function in the second slot of
every frame. The kernel does not call the one of a piece: it copies such a
piece without the program. A thread that holds the continuation can call it in
place of the resume function. So the verifier checks the function with the
piece at ``handed``, like the continuation, and it ends the invocation with
``bpf_sock_copy_piece_run()``.

A detach waits for the pieces that threads took out, and for the kfuncs that
copy them.

3. Example
==========

::

        static void piece_fn(void *frame)       /* at "handed", in a thread */
        {
                u64 *f = frame;

                bpf_sock_copy_piece_run((struct sock_copy_piece *)f[2]);
        }

        SEC("struct_ops/run")
        void BPF_PROG(run, struct sock_copy *copy)
        {
                bpf_sock_copy_cut(copy, live_threads(copy->first, copy->nr));
                bpf_sock_copy_finish(copy);
        }

        SEC("struct_ops/piece")
        void BPF_PROG(piece, struct sock_copy_piece *piece)
        {
                u32 queue = queue_of(piece);
                u64 *f;

                f = bpf_coro_frame_alloc_sock_copy_piece(24, piece);
                if (f) {
                        f[0] = (u64)piece_fn;
                        f[1] = (u64)piece_fn;
                        f[2] = (u64)piece;
                        if (bpf_sock_copy_enqueue(f, queue)) {
                                wake_thread_of(queue);
                                return;
                        }
                }
                bpf_sock_copy_piece_run(piece);
        }

        static int thread_fn(u64 queue)         /* the body of a BPF kthread */
        {
                struct bpf_sock_copy_cont *cont;

                while (!bpf_kthread_should_stop()) {
                        cont = bpf_sock_copy_dequeue(queue);
                        if (!cont) {
                                bpf_task_park(timeout, 0);
                                continue;
                        }
                        bpf_rcu_read_lock();
                        ((void (*)(void *))((void **)cont)[0])(cont);
                        bpf_rcu_read_unlock();
                }
                return 0;
        }

4. What the verifier holds a program to
=======================================

The kfuncs of both paths are registered for struct_ops programs, which the
entries are, and for syscall programs, which a continuation is verified as and
a thread that takes one out is. They have no filter. The graphs tell the
programs apart, and say that their loader has ``CAP_NET_ADMIN``:

- ``run()`` ends the run with ``bpf_sock_copy_finish()`` on every path, and
  cuts it once at most.
- ``piece()`` ends the piece or suspends it on every path. After an offer
  that the queue took, the program has no piece and no frame. After an offer
  that the queue declined, it has both and ends the piece.
- A continuation ends the piece with ``bpf_sock_copy_piece_run()``. It cannot
  offer the piece to a queue again or ask for a second frame.
- A destroy function is held to the same: it has the piece at ``handed`` as
  well. Every frame has one.
- The frame of a piece is in the piece, and holds no reference besides it.
- A thread calls or drops every continuation that it took out, and does not
  sleep in between.
- No member is sleepable.

``tools/testing/selftests/bpf/progs/sock_copy_fail.c`` has a program for each
of these, with the message of the verifier.
