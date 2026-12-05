.. SPDX-License-Identifier: GPL-2.0

=================================
Computation graph of an XRP chain
=================================

``read_xrp()`` reads a block of an NVMe namespace and runs a BPF function, an
XRP program, where the read completes. The function looks at the block and
names the next one, and the driver reads that block with the same command, in
the completion interrupt. A lookup in an index on the disk takes one system
call this way, and one command for all its reads. The function keeps the
state of the lookup in a scratch page of the caller.

The state of a lookup can be a coroutine instead. The coroutine suspends into
"read this block and resume me". The driver resumes it where the read
completes, and it suspends again for the next block. A chain of k reads is k
suspensions of one frame. Such a chain can also start in the kernel, with no
``read_xrp()``: an XDP program starts the lookup that a packet asks for, and
the chain leaves the completion for softirq to send the answer.

A chain is a path that BPF programs steer, ``xrp``. It is a computation graph,
see Documentation/bpf/computation_graph.rst. ``drivers/nvme/host/xrp_graph.h``
has the graph, and the build checks it. ``drivers/nvme/host/pci.c`` has the
kfuncs, under "XRP chains that a coroutine follows", and ``include/linux/xrp.h``
has the object of a chain. This document says what a program may do at each
node.

The path has no struct_ops. A program enters it with one of two kfuncs that
open a chain, see "The entries".

1. The path ``xrp``
===================

An invocation is one chain. The invocation object is a ``struct bpf_xrp_req``.
It holds the resource ``tag`` from the start: a tag of a hardware queue of the
controller, and the command of that tag, which makes every read of the chain.
The keep time of ``tag`` is 30 s, the default of the module parameter
``nvme_core.io_timeout``. The driver enforces the value that is set: the
timeout of the request ends a read that takes longer.

1.1 The entries
---------------

``struct bpf_xrp_req *bpf_xrp_req_alloc(struct bpf_xrp_dev *dev)``
  An XDP program or a syscall program opens a chain on a namespace, at the
  node ``taken``. The request has a tag of the queue of this CPU, taken
  without waiting, and a block of 512 bytes to read into. Nothing is read yet.
  Returns NULL if the queue has no free tag, if it is frozen or going away, or
  if memory is short. The program goes on without a read then.

``struct bpf_xrp_req *bpf_xrp_req_from_ctx(struct bpf_xrp *ctx)``
  The XRP program of a ``read_xrp()`` opens the chain of that read, at the
  node ``done_user``. It does so in the first completion, where the kernel
  runs it on the first block. The driver does not look at ``ctx->done`` and
  ``ctx->next_addr`` after that, and it does not run the program again for
  this chain: the coroutine follows it. Returns NULL if the program has taken
  the request before. A program that does not take the request is a plain XRP
  program.

  The request of a ``read_xrp()`` is beside its bio, on the stack of the
  caller. The completion allocates nothing for it.

A namespace is a ``struct bpf_xrp_dev``:

``struct bpf_xrp_dev *bpf_xrp_dev_get(int fd)``
  For syscall programs. ``fd`` is a descriptor of the whole disk, opened for
  reading. Returns a handle of its namespace, or of the path that a read of a
  multipath disk takes now. Returns NULL for any other file, and for a
  namespace whose controller is not on PCIe, whose blocks are not 512 bytes,
  or whose queue has an I/O scheduler. The file stays open while the handle
  is held. The program keeps the handle in a map, from which XDP programs
  take it with ``bpf_kptr_xchg()`` for a ``bpf_xrp_req_alloc()`` and put it
  back. The kfunc may sleep.

``void bpf_xrp_dev_put(struct bpf_xrp_dev *dev)``
  Gives a handle back. For syscall and XDP programs.

1.2 Nodes
---------

============= ================================== =============================
Node          Where the chain is                 What a program may do
============= ================================== =============================
``taken``     A program has the request, and     ``bpf_xrp_submit()``,
              nothing is read.                   ``bpf_xrp_req_free()``
``done``      A read of a chain that a program   ``bpf_xrp_data()``,
              started is over. The code runs     ``bpf_xrp_resubmit()``,
              where the read completed.          ``bpf_xrp_bh()``,
                                                 ``bpf_xrp_req_free()``
``done_user`` A read of a chain of               ``bpf_xrp_data()``,
              ``read_xrp()`` is over. The code   ``bpf_xrp_scratch()``,
              runs where the read completed.     ``bpf_xrp_resubmit()``,
                                                 ``bpf_xrp_req_free()``
``bh``        Softirq. The request has ended,    ``bpf_xrp_req_free()``
              and its tag is free.
============= ================================== =============================

1.3 Edges
---------

========================== ========= ======================= ===========
kfunc                      Kind      Nodes                   Queue
========================== ========= ======================= ===========
``bpf_xrp_req_alloc()``    open      to ``taken``
``bpf_xrp_req_from_ctx()`` open      to ``done_user``
``bpf_xrp_submit()``       suspend   ``taken`` to ``done``   ``cq``
``bpf_xrp_resubmit()``     suspend   ``done``, stays;        ``cq``
                                     ``done_user``, stays
``bpf_xrp_bh()``           suspend   ``done`` to ``bh``      ``bh``
``bpf_xrp_data()``         operation ``done``, ``done_user``
``bpf_xrp_scratch()``      operation ``done_user``
``bpf_xrp_req_free()``     end       every node
========================== ========= ======================= ===========

No edge requires a context. The two open kfuncs acquire ``tag``, and
``bpf_xrp_bh()`` releases it.

The edges that act on a request are registered for syscall, XDP and XRP
programs alike. The node of the request says which of them a program may call.

``void bpf_xrp_submit(struct bpf_xrp_req *req, u64 addr, void *frame__coro_suspend)``
  Suspends the frame into the first read of the chain: the block at the byte
  offset ``addr`` of the namespace. The frame holds ``req``. The driver takes
  the command to the submission queue of its tag itself, as
  ``nvme_queue_rq()`` would, because the block layer does not run a queue
  from softirq. It resumes the frame at ``done`` where the read completes,
  never inside this call.

  The kfunc returns nothing. If the read cannot start, the queue takes the
  chain back: softirq runs the destroy function of the frame soon after the
  call. That happens if ``addr`` is not the offset of a block, if the command
  cannot be issued, or if the program is going away.

``void bpf_xrp_resubmit(struct bpf_xrp_req *req, u64 addr, void *frame__coro_suspend)``
  Suspends the frame into the read of the next block. The code that calls it
  runs where a read of the chain completed. When that code has returned, the
  driver reads the block with the same command, as XRP does, and resumes the
  frame at the same node where that read completes.

  If the chain cannot go on, the queue takes it back: the driver runs the
  destroy function when the code has returned, and the request completes.
  That happens if the read before failed, if ``addr`` is not the offset of a
  block, if the chain has made ``NVME_XRP_MAX_HOPS`` reads, 64, or if the
  program is going away.

``void bpf_xrp_bh(struct bpf_xrp_req *req, void *frame__coro_suspend)``
  Suspends the frame into softirq, for a chain that a program started. The
  request ends when the code that calls this has returned, and its tag is
  free. Softirq then resumes the frame at ``bh``, on the CPU where the request
  ended. The code there is code of an XDP program. It can send a packet that
  the frame holds, which code in a completion interrupt cannot, and it ends
  the chain with ``bpf_xrp_req_free()``. If the program is going away, softirq
  runs the destroy function instead.

``u8 *bpf_xrp_data(struct bpf_xrp_req *req, u32 off, const int rdonly_buf_size)``
  Returns the block that the last read brought in, read-only, from ``off``.
  The block is 512 bytes in a chain that a program started, and the first
  page of the buffer of ``read_xrp()`` in its chain. The pointer is valid
  until the code returns to the driver. Returns NULL if there is no block: the
  read failed, the request ended with no completion, or the code is a destroy
  function.

``u8 *bpf_xrp_scratch(struct bpf_xrp_req *req, const int rdwr_buf_size)``
  Returns the scratch page of the caller of ``read_xrp()``, which the code may
  write. The pointer is valid until the code returns to the driver. Returns
  NULL if ``rdwr_buf_size`` is more than a page.

``void bpf_xrp_req_free(struct bpf_xrp_req *req)``
  Ends the chain. At ``taken`` the request goes back unread. At ``done`` and
  ``done_user`` the request completes when the code returns to the driver,
  and ``read_xrp()`` returns to its caller with the last block. At ``bh`` the
  request has ended already.

1.4 The queues ``cq`` and ``bh``
--------------------------------

Both are queues that the kernel resumes.

``cq`` is the completion of the read. Its continuations are code of an XRP
program, whichever program suspended them. It promises no context: a
continuation runs in the completion interrupt, or in softirq if the request
ended with no completion. Besides the edges of the path, the code has the
kfuncs of XRP programs, as ``bpf_xdp_frame_release()`` and
``bpf_dynptr_from_xdp_frame()`` for a packet that the frame holds.

``bh`` is softirq on the CPU where the request ended. Its continuations are
code of an XDP program, with bottom halves off and a ``bpf_net_context``.

- Capacity 4095 for each, ``NVME_PCI_MAX_QUEUE_SIZE``. A chain has its tag
  before it is suspended, so a queue never has more chains than the hardware
  queue has tags.
- Full: drop new.
- Drop: complete. The kernel takes a chain back with the destroy function of
  its frame, and the request completes like one that no program has.

The driver resumes a frame that waits in ``cq`` once: with the block, or with
none. There is no block if the read failed, and if a reset, a removal of the
device or a timeout ended the request with no completion. The frame runs in
softirq then, and ``bpf_xrp_data()`` returns NULL. No read follows a request
that has ended: a frame that suspends into one there is taken back.

The kernel takes a chain back, with the destroy function of its frame, when:

- ``bpf_xrp_submit()`` cannot start the read, see above. Softirq runs the
  function.
- ``bpf_xrp_resubmit()`` suspends into a chain that cannot go on, see above.
  The function runs in the completion.
- The program is going away when the chain suspends for the first time. From
  then on the chain holds the program until it ends: the first suspension
  takes a reference, each later frame takes it over from the run that
  suspends it, and the driver puts it after the last run. A read takes and
  puts nothing, see ``bpf_coro_keep_held()``.
- ``read_xrp()`` returns while the frame waits: a reset or a removal ended
  the request, and no completion of the driver came. The function runs in the
  task of the caller.

1.5 The functions of a frame
----------------------------

The frame of a suspension has the resume function in its first slot and the
destroy function in its second slot. Every frame needs both: each queue can
take a chain back. The frame holds the request that it is suspended with, in
one slot, and each kfunc that suspends takes the request too.

- The resume function ends the chain with ``bpf_xrp_req_free()``, or suspends
  the frame again.
- The destroy function ends the chain with ``bpf_xrp_req_free()`` and
  releases whatever else the frame holds. It cannot suspend. It runs at the
  node that the frame was suspended from, and the end is an edge from every
  node, so one function serves every suspension.
- Both free a frame that came from ``bpf_coro_frame_alloc()`` when the chain
  is over.

A frame of an XDP program can be in the packet, see
``bpf_coro_frame_alloc_xdp()``, or hold the packet as an ``xdp_frame``. Code
at ``bh`` sends it with ``bpf_xdp_frame_xmit()``.

1.6 The key of the path
-----------------------

The graph names a static key, ``bpf_compute_xrp_key``. The key is on while a
program that calls a kfunc of the graph is loaded. Only such a program starts
a chain or takes the request of a ``read_xrp()``. A chain holds its program,
and the bio of a ``read_xrp()`` holds its own, so the key is on for as long
as a request has a frame or is in a state of a chain.

The completion of a read looks at the request behind the key. While the key
is off, an XRP read runs the code of plain XRP, with one jump label in it. A
plain XRP program calls no kfunc of the graph and does not turn the key on.
While the key is on, its reads go through the tests of a chain, as the reads
of a coroutine do.

``bpf_xrp_dev_get()`` and ``bpf_xrp_dev_put()`` are no edges, and the graph
does not list them. A program that only holds a namespace makes no chain, so
it need not turn the key on.

1.7 What a program of the path needs
------------------------------------

The graph states no capability. A program needs what its load needs, and the
kfuncs of the path reach nothing that this does not reach already.

- An XRP program loads with ``CAP_BPF``. Nothing attaches it: ``read_xrp()``
  takes the descriptor of the program at each call, beside a descriptor of
  the block device that is open for reading with ``O_DIRECT``. With the
  kfuncs, the program follows the chain of that ``read_xrp()`` on the same
  device, as ``next_addr`` does for a plain program.
- A syscall program (``CAP_BPF``) or an XDP program (``CAP_BPF`` and
  ``CAP_NET_ADMIN``) starts a chain of its own on a namespace.
  ``bpf_xrp_dev_get()`` gives the namespace to a syscall program for a
  descriptor of its task: a whole disk, open for reading. An XDP program
  takes it out of a map. A chain reads, and no kfunc writes.

2. Example
==========

A chain that a syscall program starts. Each block names the next one::

        /* The kernel took the chain back. */
        static void destroy_fn(void *frame)
        {
                u64 *f = frame;

                bpf_xrp_req_free((struct bpf_xrp_req *)f[2]);
                bpf_coro_frame_free(frame);
        }

        /* At "done", where the read completed. */
        static void resume_fn(void *frame)
        {
                u64 *f = frame;
                struct bpf_xrp_req *req = (struct bpf_xrp_req *)f[2];
                struct block *b = (void *)bpf_xrp_data(req, 0, sizeof(*b));

                if (!b || !b->next) {
                        bpf_xrp_req_free(req);
                        bpf_coro_frame_free(frame);
                        return;
                }
                bpf_xrp_resubmit(req, b->next, frame);
        }

        SEC("syscall")
        int start(void *ctx)
        {
                struct bpf_xrp_req *req;
                u64 *f;

                req = req_alloc();      /* bpf_xrp_req_alloc() on a handle */
                if (!req)
                        return -1;
                f = bpf_coro_frame_alloc(24, NULL);
                if (!f) {
                        bpf_xrp_req_free(req);
                        return -2;
                }
                f[0] = (u64)resume_fn;
                f[1] = (u64)destroy_fn;
                f[2] = (u64)req;
                bpf_xrp_submit(req, first_addr, f);
                return 0;
        }

The XRP program of a ``read_xrp()`` takes the request of its read on the first
block, and the same two functions follow the chain at ``done_user``::

        SEC("xrp")
        int entry(struct bpf_xrp *ctx)
        {
                struct block *b = (void *)ctx->data;
                struct bpf_xrp_req *req;
                u64 next = b->next;
                u64 *f;

                req = next ? bpf_xrp_req_from_ctx(ctx) : NULL;
                if (!req) {
                        ctx->done = 1;
                        return 0;
                }
                f = bpf_coro_frame_alloc(24, NULL);
                if (!f) {
                        bpf_xrp_req_free(req);
                        return 0;
                }
                f[0] = (u64)resume_fn;
                f[1] = (u64)destroy_fn;
                f[2] = (u64)req;
                bpf_xrp_resubmit(req, next, f);
                return 0;
        }

3. What the verifier holds a program to
=======================================

- An XDP or a syscall program opens a chain with ``bpf_xrp_req_alloc()``, and
  an XRP program with ``bpf_xrp_req_from_ctx()``, on its own context. Neither
  kfunc is there for the other, and code that runs in a queue of the path
  opens no chain.
- A program ends every chain that it opened, or suspends a frame that holds
  it. After the suspension it has no request.
- A kfunc is called at a node that it has an edge from: no data and no
  resubmission at ``taken``, no first read at ``done``, no scratch page and
  no softirq at the wrong one of ``done`` and ``done_user``, and nothing but
  the end at ``bh``. The message names the kfunc, the node and the path.
- A frame that is suspended has a destroy function, and holds the request
  that it is suspended with.
- A resume function and a destroy function end the chain or, for the resume
  function, suspend again. Neither returns with the request.

``tools/testing/selftests/bpf/progs/xrp_ext_fail.c`` has a program for each of
these, with the message of the verifier. ``progs/xrp_ext.c`` follows chains by
hand, from ``read_xrp()``, from a syscall program and from XDP.

4. Limits
=========

- A namespace on a PCIe controller, with blocks of 512 bytes and no I/O
  scheduler.
- A chain makes ``NVME_XRP_MAX_HOPS`` reads at most, 64. Each read is one
  block: 512 bytes in a chain that a program started, and what ``read_xrp()``
  asked for in its chain.
- A chain that a program started takes its tag without waiting, from the
  queue of the CPU that it starts on, and fails a read that the driver would
  retry: the program hears of the failure. Such a chain is no statistic of
  the disk.
- ``bpf_xrp_submit()`` reports nothing. A read that cannot start shows as a
  destroy function that runs.
- ``bpf_xrp_bh()`` is for a chain that a program started. The chain of a
  ``read_xrp()`` ends in the completion, and its caller goes on.
- The frames of a chain are those of one program, the one that the chain
  holds. The driver destroys a frame of another program that is suspended
  with the request. No program does that today: the request is with the code
  of the frame that held it.
