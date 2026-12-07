.. SPDX-License-Identifier: GPL-2.0

==================
Computation graphs
==================

A computation graph describes a kernel path that BPF programs can steer. The
subsystem that owns the path writes the graph once. The verifier then checks
every program against it, and the subsystem enforces at run time what cannot
be decided before a program runs.

This document explains what a graph says, who enforces which part of it, what
a subsystem has to do, and why the design is the way it is.
``include/linux/bpf_computation_graph.h`` has the data structures.

1. The model
============

One run of a path for one object is an *invocation*: one folio that is
reclaimed, one packet that is received, one send. A BPF program sees an
invocation as a referenced pointer to that object.

A graph has *nodes* and *edges*. A node is a place where an invocation can
be. An edge moves the invocation from one node to the next. There are three
main kinds of edges:

- An *operation* is a kfunc that runs kernel code from start to end, in the
  context of its caller.
- A *suspension* puts the coroutine frame that holds the invocation into a
  *queue*. Whoever serves the queue resumes the frame later, in the context
  of the queue.
- An *end* gives the invocation back to the kernel.

An invocation can hold *resources*, such as a locked folio or a buffer. An
edge says which resources it acquires and releases. Each resource has a *keep
time*: how long an invocation that holds it may wait in a queue. The smallest
keep time of the resources held at a node is the *lease* of that node.

Code runs in a *context*, which is a set of properties such as "process
context of a task" or "bottom halves are disabled". An entry or a queue
promises properties. An edge or a resource requires properties.

2. Writing a graph
==================

The test module of the BPF selftests has a small path, in
``tools/testing/selftests/bpf/test_kmods/bpf_testmod_graph.h``:

.. code-block:: c

	/* The room of each queue of the module. A job that finds a queue full is taken back. */
	#define JOB_Q_CAP	16
	#define JOB_Q_POLICY	.cap = JOB_Q_CAP, .full = BPF_COMPUTE_DROP_NEW, .drop = BPF_COMPUTE_ABANDON
	/* The levels of the queue "worker". */
	#define JOB_Q_LEVELS	2

	static const struct bpf_compute_resource bpf_testmod_job_res[] = {
		[JOB_BUF] = BPF_COMPUTE_RESOURCE("buf", BPF_COMPUTE_KEEP_INF),
		[JOB_PIN] = BPF_COMPUTE_RESOURCE("pin", 0, .ctx = BPF_COMPUTE_CTX_BH_OFF),
	};

	static const struct bpf_compute_queue bpf_testmod_job_queues[] = {
		[JOB_Q_LATER] = BPF_COMPUTE_KERNEL_QUEUE("later", BPF_COMPUTE_CTX_BH_OFF, JOB_Q_POLICY),
		[JOB_Q_SERVED] = BPF_COMPUTE_PROG_QUEUE("served", BPF_COMPUTE_CTX_TASK,
							BPF_PROG_TYPE_STRUCT_OPS, "bpf_testmod_job_cont",
							.flags = BPF_COMPUTE_Q_ORDERED, JOB_Q_POLICY),
		[JOB_Q_SYS] = BPF_COMPUTE_PROG_QUEUE("sys", BPF_COMPUTE_CTX_TASK, BPF_PROG_TYPE_SYSCALL,
						     "bpf_testmod_job_sys", JOB_Q_POLICY),
		[JOB_Q_KEPT] = BPF_COMPUTE_CUSTOM_QUEUE("kept", BPF_PROG_TYPE_SYSCALL),
		[JOB_Q_WORKER] = BPF_COMPUTE_KERNEL_QUEUE("worker", BPF_COMPUTE_CTX_TASK,
							  .type = BPF_PROG_TYPE_SYSCALL,
							  .levels = JOB_Q_LEVELS, JOB_Q_POLICY),
	};

	static const struct bpf_compute_edge bpf_testmod_job_edges[] = {
		BPF_COMPUTE_OP("bpf_testmod_job_prepare", JOB_NEW, JOB_READY, .acq = BIT(JOB_BUF)),
		BPF_COMPUTE_OP("bpf_testmod_job_try_prepare", JOB_NEW, JOB_READY, .acq = BIT(JOB_BUF),
			       .flags = BPF_COMPUTE_E_DECLINES),
		BPF_COMPUTE_OP("bpf_testmod_job_pin", JOB_READY, JOB_PINNED, .acq = BIT(JOB_PIN)),
		BPF_COMPUTE_OP("bpf_testmod_job_unpin", JOB_PINNED, JOB_READY, .rel = BIT(JOB_PIN)),
		BPF_COMPUTE_READ("bpf_testmod_job_id"),
		BPF_COMPUTE_READ("bpf_testmod_job_tid", .ctx = BPF_COMPUTE_CTX_TASK),
		BPF_COMPUTE_ENQ("bpf_testmod_job_defer", JOB_READY, JOB_LATER, JOB_Q_LATER),
		BPF_COMPUTE_ENQ("bpf_testmod_job_hand", JOB_LATER, JOB_SERVED, JOB_Q_SERVED),
		BPF_COMPUTE_DEQ("bpf_testmod_job_next", JOB_Q_SERVED, .ctx = BPF_COMPUTE_CTX_TASK),
		BPF_COMPUTE_DROP("bpf_testmod_job_cont_drop", JOB_Q_SERVED),
		BPF_COMPUTE_ENQ("bpf_testmod_job_send", JOB_READY, JOB_SENT, JOB_Q_SYS),
		BPF_COMPUTE_DEQ("bpf_testmod_job_sys_next", JOB_Q_SYS, .ctx = BPF_COMPUTE_CTX_TASK),
		BPF_COMPUTE_DROP("bpf_testmod_job_sys_drop", JOB_Q_SYS),
		BPF_COMPUTE_PARK(JOB_SENT, JOB_KEPT, JOB_Q_KEPT),
		BPF_COMPUTE_END("bpf_testmod_job_done", JOB_SERVED, .ctx = BPF_COMPUTE_CTX_TASK),
		BPF_COMPUTE_END("bpf_testmod_job_done", JOB_KEPT, .ctx = BPF_COMPUTE_CTX_TASK),
		BPF_COMPUTE_END("bpf_testmod_job_abandon", BPF_COMPUTE_ANY,
				.flags = BPF_COMPUTE_E_ABANDON),
		BPF_COMPUTE_OPEN("bpf_testmod_job_open", JOB_READY, .acq = BIT(JOB_BUF),
				 .ctx = BPF_COMPUTE_CTX_TASK),
		BPF_COMPUTE_ENQ("bpf_testmod_job_work", JOB_READY, JOB_WORKED, JOB_Q_WORKER),
		BPF_COMPUTE_END("bpf_testmod_job_done", JOB_WORKED, .ctx = BPF_COMPUTE_CTX_TASK),
	};

	static const struct bpf_compute_entry bpf_testmod_job_entries[] = {
		BPF_COMPUTE_ENTRY("bpf_testmod_job_ops", "start", JOB_NEW, BPF_COMPUTE_CTX_TASK),
		BPF_COMPUTE_SERVER("bpf_testmod_job_ops", "serve", BPF_COMPUTE_CTX_TASK),
	};

The kernel calls the struct_ops member ``start()`` with a job at the node
"new", in a task. The program prepares the job, which moves it to "ready".
``bpf_testmod_job_try_prepare()`` does the same but may decline, and then the
job stays at "new". At "ready" the job can be pinned for a while, by code
that runs with bottom halves disabled: the pin is a resource that requires
the property, so the two edges need not repeat it. A pinned job must not
wait, so it is unpinned before it is suspended. The program can suspend the
job into the queue "later", which the module resumes in softirq context. The
continuation can suspend the job again into the queue "served". The
struct_ops member ``serve()`` takes continuations out of that queue and calls
them. The last continuation ends the job.

``bpf_testmod_job_id()`` only reads the job, so it is allowed at every node.
``bpf_testmod_job_tid()`` also reads the current task, so its edge requires a
task context. Each queue of the module has room for 16 jobs. A job that finds
a queue full is taken back and abandoned.

A prepared job can also go to the queue "sys", which syscall programs resume.
Its continuation is then code of a syscall program. The park edge lets that
code park the job in a queue of its own: it calls ``bpf_coro_park_syscall()``
and stores the pointer in a map with ``bpf_kptr_xchg()``. A syscall program
takes the pointer out later and calls it, and the job continues at "kept".

A program that is no member of the struct_ops opens a job with
``bpf_testmod_job_open()``. The job starts at "ready" and holds its buffer.
The open edge requires a task, so a syscall program can call it. Such a
program can pin the job inside a region of ``bpf_local_bh_disable()``.

A prepared job can also wait in the queue "worker", which a worker of the
module resumes in a kernel thread. The queue states the type of a syscall
program. So its continuations are code of a syscall program, also when a
member of the struct_ops suspended the job. The queue has two levels.
``bpf_testmod_job_work()`` takes the level of the job, and the worker resumes
the jobs of level 0 before those of level 1.

The subsystem registers the graph with ``bpf_computation_graph_register()``. It
marks the kfuncs of suspension edges ``KF_CORO_ENQ`` and those of dequeue
edges ``KF_CORO_DEQ``, see Documentation/bpf/kfuncs.rst.

2.1 Resources
-------------

A resource has a name, a keep time, and the context properties that are
needed to handle it. ``keep_ns = 0`` means that an invocation which holds the
resource must not wait at all, like code that holds a spinlock: no queue
takes it, and a program does not sleep while it holds it.
``BPF_COMPUTE_KEEP_INF`` means that nobody waits for the resource.

The resources that an invocation holds are derived from the edges.
Registration computes them for every node. A subsystem reads them with
``bpf_computation_graph_held()`` and reads the lease with
``bpf_computation_graph_lease()``.

2.2 Context
-----------

============================== ================================================
Property                       Meaning
============================== ================================================
``BPF_COMPUTE_CTX_TASK``       process context of a task
``BPF_COMPUTE_CTX_BH_OFF``     bottom halves are disabled, on one CPU
``BPF_COMPUTE_CTX_NET``        a network context, like a receive path
``BPF_COMPUTE_CTX_CPU``        the CPU on which the invocation entered
``BPF_COMPUTE_CTX_MM``         the address space of the entering task
``BPF_COMPUTE_CTX_SELF``       the call that brought the invocation in has not
                               returned yet
============================== ================================================

A context with more properties can do everything that a context with fewer
properties can do. The caller of an edge needs the properties in the edge's
``ctx``. It also needs the properties of the resources that it handles there:
the resources that an operation acquires or releases, and everything that the
invocation holds when it ends. ``bpf_compute_edge_ctx()`` computes this, so a
property is written once, on the resource.

Code cannot sleep while its context has ``BPF_COMPUTE_CTX_BH_OFF`` or
``BPF_COMPUTE_CTX_NET``. ``BPF_COMPUTE_CTX_ATOMIC`` names the two.

A graph states context conditions, and nothing in a graph adds context. Added
context comes from the regions of the verifier's context kfuncs, which it
counts for every program: a read section of RCU, a region with preemption
off, with IRQs off, or with bottom halves off. Inside a region of
``bpf_local_bh_disable()`` the context has ``BPF_COMPUTE_CTX_BH_OFF``. An
edge that requires the property can be taken there, and a continuation of a
queue that states it can be called there.

The context of a resource holds for as long as a program holds the resource,
not only at the edge that takes it. So the region does not end while an
invocation holds a resource that requires ``BPF_COMPUTE_CTX_BH_OFF``: the
program releases the resource first. The message is "... cannot end the
region while the invocation of path ... holds resource ..., which needs
bottom halves off". A path states once, on the resource, what must not
outlive the region. An edge that requires the property says nothing about
the time after the call.

``BPF_COMPUTE_CTX_CPU``, ``BPF_COMPUTE_CTX_MM`` and ``BPF_COMPUTE_CTX_SELF``
describe one invocation: where it entered, and whether the call that brought
it in still runs. ``BPF_COMPUTE_CTX_INVOCATION`` names the three. An entry
that gets the invocation and a queue that the kernel serves can promise them,
because there the kernel knows which invocation it runs the code for. So can
an entry that is marked as an opener, see 2.5: its code has no invocation in
line but those that it opens, inside the call that it runs in. A program
queue and a server cannot promise them, also in a path that has an opener. A
server would have the property for one invocation and then call the
continuation of another.

A queue has ``BPF_COMPUTE_CTX_SELF`` if the entering task serves the queue
itself before it returns, like a list that a scan fills and then walks. A
resource that requires this property never leaves the task that entered the
path.

2.3 Queues
----------

There are three kinds of queues:

- The kernel resumes a *kernel queue*. Examples are a workqueue, a softirq, a
  completion interrupt.
- Programs resume a *program queue*. The kernel keeps the queue. A dequeue
  kfunc hands a continuation to a program as a pointer to the queue's handle
  type. The program calls the continuation or passes it to the queue's drop
  kfunc.
- A *custom queue* is a data structure of the program. The program parks the
  frame with ``bpf_coro_park_xdp()`` or ``bpf_coro_park_syscall()`` and keeps
  the pointer in a map or an object with ``bpf_kptr_xchg()``.

A continuation is verified as code of one program type, which decides the
helpers and kfuncs that it can call. For a program queue and a custom queue
this is the type of the programs that resume. For a kernel queue it is the
type of the code that suspends, or the type that the host of the frame is
kept for. A kernel queue can state a type of its own instead. The kernel then
resumes the continuations of the queue, and runs their destroy functions,
where programs of that type run. This type cannot be struct_ops, because each
struct_ops has kfuncs of its own.

A queue states the context in which it is served. A continuation is verified
with that context. A queue can state a capacity, what happens when it is full
(decline, fold the new invocation into a pending one, drop the new one, or
make the caller wait), and how a pending invocation ends when the kernel
takes it back or a program drops it. If a full queue makes the caller wait,
the kfuncs that suspend into it are ``KF_SLEEPABLE``.

A queue can have several instances, which a key or an object names, like one
for each thread that serves. The capacity counts for each instance. A queue
that folds has one pending invocation for each object, like a socket to push,
and its capacity counts for each object.

A queue can have levels. The kfunc that suspends takes a key below the number
of levels, and a continuation with a lower key leaves the queue first. The
capacity counts all levels together. The subsystem keeps the levels, and does
not queue an invocation whose key is out of range. A custom queue has no
levels, because the kernel does not see what is in it.

An ordered queue hands out one continuation at a time, first in, first out.
The next one comes out after the previous one was resumed and has returned,
or was dropped. The kernel side keeps the order and never skips the head of
the queue. If the queue has levels, it is first in, first out within a level,
and its head is the first continuation of the lowest level that has one.

If programs resume an ordered queue, its type is struct_ops. The kernel calls
the servers of the queue one at a time, and it has to see when a server
returns. Only the member itself and the functions that it calls take a
continuation out of the queue. A continuation, a callback and a global
function cannot.

An invocation cannot pass an ordered queue in line: at a node that suspends
into an ordered queue, a program can only suspend the invocation into an
ordered queue or end it.

A program calls a continuation directly, so the code of the continuation has
to stay loaded while the program runs. A program queue hands a continuation
to the program that suspended it, to a member of the same struct_ops map,
and to a program that is bound to that program. A program is bound when it
is loaded. ``coro_prog_fd`` of ``BPF_PROG_LOAD`` names one program to bind
to, and ``coro_prog_fds`` with ``coro_prog_cnt`` names up to 8. The program
holds each of them for as long as it is loaded. So one program can serve the
continuations of several programs, for example the program that a thread of
an executor runs. The dequeue kfunc gives it no continuation of a program
that it is not bound to. With libbpf the source of a program names the
programs of its object that it is bound to, with ``__coro_prog()``, and the
object loads them first.

A program that can be none of the three takes nothing out of the queue, at
any call, and the dequeue kfunc does not say why. The verifier refuses such
a program when it is loaded: it calls the dequeue kfunc of a queue, is no
struct_ops program, is bound to no program, and suspends no invocation into
the queue itself. The message is "kfunc ... can take nothing out of queue
...: the program is bound to no program, and it suspends nothing into the
queue". So an executor whose loader binds nothing, because its libbpf does
not know ``__coro_prog()`` or its source does not name a program, does not
load, where it would otherwise serve nothing. A call in dead code asks for
nothing. The check knows no more than the load does: a program that is bound
to other programs than those whose continuations wait still gets nothing,
and so does a member whose map has no member that suspends.

A queue with ``BPF_COMPUTE_Q_SLEEPS`` is served where code may sleep. The
resume functions of its continuations are verified as code that may sleep,
like a sleepable program. The context of such a queue has
``BPF_COMPUTE_CTX_TASK`` and no property of ``BPF_COMPUTE_CTX_ATOMIC``.
``BPF_COMPUTE_CTX_TASK`` alone does not allow sleeping. It says that a task
runs the code, and a task cannot sleep everywhere. A kernel queue and a
program queue can have the flag. A custom queue cannot. The destroy function
of a frame never sleeps, in any queue.

A BPF kthread can be the executor of a program queue. The body of the thread
is code of the program that created the thread. Only a syscall program
creates a BPF kthread, so the body counts as a syscall program. It serves
the program queues of type ``BPF_PROG_TYPE_SYSCALL``. It does not serve a
queue of struct_ops type, and so it serves no ordered queue. The thread is a
task, so the body starts in a context with ``BPF_COMPUTE_CTX_TASK`` and no
other property.

The body takes a continuation out with the dequeue kfunc of the queue and
calls it or drops it. It calls a continuation of a queue with
``BPF_COMPUTE_Q_SLEEPS`` where it may sleep itself, and a continuation of
any other queue inside ``bpf_rcu_read_lock()``. It waits for work in
``bpf_task_park()`` with no continuation in its hands. Whoever suspends an
invocation into the queue wakes the thread, for example the program that
suspends, with ``bpf_task_wake()``. The program of the thread is bound to
the programs whose continuations it serves. A thread runs only while its
program is loaded, so the code of a continuation stays loaded for as long as
the thread holds it.

If a continuation is cancelled, for example because it throws, the body that
called it is cancelled too, and the thread ends. The invocation has ended by
then: the landing pad of the continuation ended it. ``bpf_kthread_stop()``
returns ``-ECANCELED`` for such a thread. The thread serves nothing after
that, so a program creates a new one. If the keeper keeps the queue, it
gives back what waits for a thread whose body has ended, see "The server"
in 3.3.

2.4 Edges
---------

======================== ==================================================
Kind                     What the kfunc does
======================== ==================================================
``BPF_COMPUTE_OP``       runs an operation and moves the invocation from one
                         node to another. ``BPF_COMPUTE_READ()`` declares an
                         operation that is allowed at every node and moves
                         nothing.
``BPF_COMPUTE_END``      gives the invocation back to the kernel
``BPF_COMPUTE_ENQ``      suspends the invocation into a kernel queue or a
                         program queue
``BPF_COMPUTE_PARK``     has no kfunc of its own. It lets a program park the
                         invocation at a node, for a custom queue.
``BPF_COMPUTE_DEQ``      takes a continuation out of a program queue
``BPF_COMPUTE_DROP``     gives a continuation back without resuming it
``BPF_COMPUTE_OPEN``     returns a new invocation at a node
======================== ==================================================

An edge from ``BPF_COMPUTE_ANY`` is allowed at every node.

An open kfunc returns a new invocation. Its edge names the node that the
invocation starts at and the resources that it starts with. The caller takes
these resources over, so it needs the context that they require, like the
caller of an operation that acquires them. The kfunc is ``KF_ACQUIRE``, and
``KF_RET_NULL`` if it can fail. A kfunc has one open edge. The invocation
enters the path in the code that calls the kfunc: on its CPU, in its address
space, and inside the call that this code runs in.

An edge can have three flags:

- ``BPF_COMPUTE_E_ABANDON`` marks an end after which the remaining work of
  the path is not done, like a packet drop.
- ``BPF_COMPUTE_E_BATCHED`` marks an edge that the kernel runs once for all
  invocations that wait for it, like a flush.
- ``BPF_COMPUTE_E_DECLINES`` marks a kfunc that may decline. It returns a
  ``bool``: true if it took the edge. If it returns false, the invocation
  stays where it was. A suspension that may decline takes its frame in a
  ``__coro_offer`` argument.

An edge without a kfunc describes an operation that only the kernel runs. It
is listed so that the graph knows which resources it acquires and releases.

2.5 Entries, servers and openers
--------------------------------

An entry names a struct_ops member that the kernel calls with an invocation.
The invocation is the member's ``__ref`` argument that points to the object
of the path. A server is a member that gets no invocation. The kernel calls
it to serve a program queue, for example from a worker.

An opener is a member that gets no invocation either: its code opens
invocations with an open kfunc of the path, which the path must have.
``BPF_COMPUTE_OPENER()`` writes its entry, and the entry carries the mark.
Its context can have the properties of ``BPF_COMPUTE_CTX_INVOCATION``, which
then hold for every invocation that its code opens. The mark is in the entry
and not in the path, so only that member gets the properties. A server of the
same path does not. Registration and the build refuse an opener that gets an
invocation and an opener in a path that has no open. They cannot tell a
server from an opener, because neither gets an invocation, so the subsystem
marks no member that serves a queue.

A program that is no struct_ops member has no entry. It gets an invocation
from an open kfunc, see 2.4. A member can call an open kfunc too, to make a
request of a path.

2.6 Children
------------

An invocation can open invocations of another path, such as one compression
per folio of a reclaim batch. The opener lends resources to its children. The
edge that releases a lent resource is the join: the kernel waits there until
every child has ended. An opener that lends nothing does not wait for its
children.

A spawn names the child path, the operation that opens the children, and the
resources that the opener lends:

.. code-block:: c

	static const struct bpf_compute_spawn foo_spawns[] = {
		BPF_COMPUTE_SPAWN("foo_piece", "bpf_foo_cut", .borrows = BIT(R_BATCH)),
	};

The kernel opens the children inside that operation: ``bpf_foo_cut()`` cuts
a batch, and the kernel calls an entry of the path ``foo_piece`` with each
piece before the kfunc returns. An operation that only the kernel runs has
no kfunc, so ``BPF_COMPUTE_KERNEL_SPAWN()`` names it by its two nodes. The
opener holds what it lends before the operation, or the operation acquires
it. Nothing else opens an invocation of the child path: the path has no open
kfunc, and no other spawn names it.

An end at a node that holds a lent resource releases it, so it is a join too.
The graph has a join for each resource that it lends. The operation that
opens the children is the join if it releases what it lends: the children
have ended when it returns.

The lease of a borrowed resource runs from the join. A child may wait in a
queue while its opener does other work, and that time does not count. Once
the opener is at the join, a child may stay pending for the keep time of the
resource. Then the kernel takes it back.

Registration and the build check what the graphs say: the operation is in
the graph of the opener, the opener holds there what it lends, the child
path has no open kfunc, and no other spawn names it. The verifier reads no
spawn. It holds a program to the operation as to every edge, and a program
has no kfunc that opens a child, so the operation is its only way to
children. Where the code of the subsystem opens children is not checked: the
subsystem calls the entry of a child path only inside the operation that the
spawn names, as it calls every entry only at the node and in the context
that the graph states.

2.7 Capability
--------------

A path can state the capability of whoever loads a program that takes part in
it, in ``capability`` of its graph:

.. code-block:: c

	static struct bpf_computation_graph bpf_testmod_job_graph = {
		.name = "testmod_job",
		.obj = "bpf_testmod_job",
		.capability = CAP_NET_ADMIN,
		...
	};

A struct_ops program is loaded with ``CAP_BPF`` and ``CAP_PERFMON``, and a
path may steer objects of every user: all sockets, all devices. The path
states once what it asks for beyond that, and has no check of its own. It
needs no filter on its kfuncs and no ``capable()`` where its struct_ops is
registered.

A program takes part in a path if one of these holds:

- It is an entry, an opener or a server of the path.
- It calls a kfunc that is an edge of the path.
- It is bound to a program that takes part, with ``coro_prog_fd`` or
  ``coro_prog_fds``. It calls the frames of that program.
- It extends a program that takes part. An extension is code of the program
  that it extends.
- It calls a kfunc that the graph lists as one that takes no invocation, see
  2.8.

The verifier refuses the load of such a program if the loader lacks the
capability. The message is "the program is an entry of path ..., which needs
capability ...", with the number of the capability. An extension is asked
again where it is attached to another program.

The loader has the capability in the initial user namespace. A BPF token
delegates within one user namespace, and a path acts on objects that no
namespace owns, so a token does not stand for the capability. The check is
made when the program is loaded. At run time the caller of a kfunc may be a
thread of the kernel, which has every capability.

A kfunc that is neither an edge of a graph nor listed in it is not held to
the capability, and neither is a struct_ops member that the graph does not
list. A subsystem states such a kfunc as an edge or lists it, and states
such a member as a server.

2.8 Kfuncs that take no invocation
----------------------------------

A path has kfuncs that act on no invocation: one binds an executor to a
queue, one runs a turn in which the kernel serves the queue, one reads a
count. Such a kfunc takes no invocation and returns none, so it is no edge.
The graph lists it by name, in ``kfuncs``:

.. code-block:: c

	static const char * const bpf_testmod_job_kfuncs[] = {
		"bpf_testmod_job_flush",
	};

	static struct bpf_computation_graph bpf_testmod_job_graph = {
		...
		BPF_COMPUTE_KFUNCS(bpf_testmod_job_kfuncs),
	};

A program that calls a listed kfunc takes part in the path. Whoever loads it
has the capability of the path, see 2.7, and the program makes no tail call,
see 4. So the kfunc set of such a kfunc needs no filter that asks for the
capability.

The graph says nothing else about a listed kfunc. A program calls it at any
node, and the kfunc states what it needs of its caller with its flags, like
a kfunc of no path. A kfunc that takes an invocation or a handle of a queue,
or returns one, is an edge and cannot be listed: the edge says what becomes
of the invocation. A graph lists 16 kfuncs at most.

2.9 Static key
--------------

A path that no program takes part in should cost nothing. A graph can name a
static key, and the kernel keeps the key on while a program that takes part
in the path is loaded. The subsystem tests the key in front of the hooks of
the path:

.. code-block:: c

	/* foo_graph.h */
	DEFINE_BPF_COMPUTE_KEY(foo);

	static struct bpf_computation_graph foo_graph = {
		.name = "foo",
		...
		BPF_COMPUTE_KEY(foo),
	};

	/* foo.c */
	if (bpf_compute_path_active(foo))
		foo_serve_queue(q);

The key of the path "foo" is ``bpf_compute_foo_key``, a ``struct
static_key_false``, and ``bpf_compute_path_active(foo)`` is
``static_branch_unlikely()`` of it. The subsystem defines the key once with
``DEFINE_BPF_COMPUTE_KEY(foo)``, beside the graph or in the file of the
hooks, and declares it in its other files with
``DECLARE_BPF_COMPUTE_KEY(foo)``. On the build host the macros define
nothing, so the header of a graph can use them.

The kernel counts the loaded programs that take part in the path by
themselves: an entry, an opener or a server of the path, and a program that
calls a kfunc that is an edge of the path or that the graph lists. A program
counts once, from the moment the verifier sees that it takes part until the
program is freed, also if its load fails. A program that is bound to such a
program and an extension of one hold that program, so they are not counted.
All of this happens when a program is loaded and when it is freed. A call of
a kfunc and a resume count nothing.

So the key is on while a program of the path may run, and it may be on
when none is attached. The subsystem still tests its own state behind the
key: that a member is registered, that a queue has a frame.

A module defines the key of its graph like its other data. If built-in code
tests the key of a graph that a module owns, the built-in code defines the
key and exports ``bpf_compute_foo_key`` to the module. When a graph is
unregistered, its key is off again. ``/sys/kernel/debug/bpf_computation_graphs``
shows the number of programs of each path and the state of its key.

3. Who enforces what
====================

The graph is one specification with three enforcers.

3.1 Registration and the build
------------------------------

``kernel/bpf/computation_graph_check.c`` checks that a graph is consistent. It
has no kernel dependencies. Registration runs it, and the build runs it on
the host for every header that a Makefile lists:

.. code-block:: make

	computation-graphs := foo_graph.h
	include $(srctree)/scripts/Makefile.computation_graph

A graph that would fail to register then fails the build with the same
message. The rules are:

1. Resources depend only on the node. Every route to a node leaves the
   invocation with the same resources. An open is a route to its node.
2. An entry or a queue provides the context that the resources held there
   require.
3. An invocation is only suspended where everything it holds may wait. A
   queue that takes invocations with a finite lease has a capacity, which
   counts for each instance of the queue, and for each object if the queue
   folds. A custom queue only takes invocations with an unlimited lease and
   has no levels.
4. Only an entry that gets the invocation, a queue that the kernel serves,
   and an entry that is marked as an opener provide the properties of
   ``BPF_COMPUTE_CTX_INVOCATION``. An opener gets no invocation, and its path
   has an open. A program queue and a server do not provide the properties,
   also in a path that has an opener.
5. If a full queue declines, its suspension kfuncs can decline. If it makes
   the caller wait, they are called in a task. The verifier also requires
   them to be ``KF_SLEEPABLE``.
6. Every node at which a program can hold an invocation has an end. Every
   program queue has a dequeue kfunc and a drop kfunc.
7. A child path borrows a resource with the same name, keep time and context
   as its opener lends it. An edge of the opener releases each resource that
   it lends, or ends the invocation at a node that holds it. A spawn names an
   operation of the graph that starts at a node, and an invocation holds what
   it lends before that operation or after it. The child path has no open,
   and one spawn names it.
8. An invocation cannot pass an ordered queue in line. An ordered queue that
   programs resume is of struct_ops type.
9. A queue whose continuations may sleep is served in a task, in a context
   with no atomic property. A custom queue cannot have such continuations.
10. A capability that the graph states is one that the kernel has.
11. A kfunc that takes no invocation is listed once, and it is no edge.

Registration also resolves the names against BTF and checks the prototypes of
the kfuncs. A listed kfunc takes and returns neither the object of the path
nor a handle of its queues.

3.2 The verifier
----------------

The verifier keeps the role of a reference in its state: the node of an
invocation, or the queue of a continuation. It also keeps the context that
the code started in. It checks that:

- A kfunc of the graph is called with the invocation that the program holds,
  at a node that the kfunc has an edge from, in a context that has what the
  edge requires.
- An open kfunc returns an invocation at the node of its edge, in a context
  that has what the edge and the resources of the new invocation require. If
  the kfunc may return NULL, the program has the invocation once it has
  checked the pointer.
- An operation moves the invocation to the target node. An operation that
  may decline leaves two outcomes, and the program has to handle both. The
  verifier knows the byte that the ``bool`` is returned in and nothing of the
  rest of R0, which the calling convention leaves undefined. Compiled code
  tests that byte.
- An invocation leaves a program only through an end kfunc, or in a coroutine
  frame that a suspension kfunc of the graph takes. No helper and no other
  kfunc can release it.
- A suspended frame holds exactly one invocation, and no continuation that
  the program took out of a queue. Unless the kernel keeps the frame in its
  host, the frame has a destroy function.
- The resume function of the frame starts with the invocation at the target
  node of the edge. The destroy function is verified at each node at which it
  can run. The kernel runs it for an invocation that it takes back, which
  never took the edge: the invocation is at the node that it was suspended
  from. A program that holds the continuation can call it in place of the
  resume function, and that invocation took the edge: it is at the target
  node. So the node is the source of the edge for a frame in a queue that the
  kernel resumes. It is the target for a parked frame, and for a frame that
  the kernel keeps in its host in a program queue: the kernel destroys such
  a frame only where the two nodes are the same, see "Taking back" under
  "The keeper of a queue". For any other frame in a program queue the
  destroy function is verified twice, once at each node. Both functions run
  in the context of the queue. Both have to end the invocation or, for the
  resume function, suspend it again. The destroy function cannot suspend.
- A landing pad in a destroy function that is verified at two nodes serves
  both. The two nodes have to give it the same end kfunc, as an end at any
  node does. A program whose pad would need two is not loaded.
- Only a program of the queue's type takes continuations out of a program
  queue. For a struct_ops queue this is a member that the path lists. A
  program calls or drops each continuation exactly once.
- A program that takes continuations out of a program queue can get one: it
  is a struct_ops program, it is bound to a program, or it suspends an
  invocation into the queue itself, see 2.3. A program that is none of these
  is not loaded.
- A program holds one continuation of an ordered queue at a time. Only the
  member itself and the functions that it calls take one out. The verifier
  sees everything that this code holds. It does not see what the caller of a
  continuation, a callback or a global function holds, so these cannot take
  one out.
- A kfunc that suspends into a queue which makes the caller wait is
  ``KF_SLEEPABLE``.
- Code cannot sleep while its context is atomic, also in a sleepable
  program.
- The resume function of a queue with ``BPF_COMPUTE_Q_SLEEPS`` may sleep. It
  is verified like the code of a sleepable program: it is in no read section
  of RCU unless it takes one. The destroy function cannot sleep.
- A program calls the resume function of such a continuation only where it
  may sleep itself. That is in a sleepable program, outside a read section of
  RCU, with no lock held, and in a context with no atomic property. It calls
  the destroy function in a read section of RCU, like the functions of every
  other continuation.
- Code does not sleep while it holds a continuation that it took out of a
  queue. The invocation is not in the queue any more, so the kernel cannot
  take it back, and whatever waits for the invocation waits for the program.
  The program calls or drops the continuation first. Only the call of the
  continuation itself may sleep, if its queue has ``BPF_COMPUTE_Q_SLEEPS``.
  The message is "cannot sleep with a continuation of queue ...". A global
  function is verified alone and does not see what its caller holds. If a
  caller holds a continuation, the function is verified as code that does
  not sleep.
- Code does not sleep either while it holds an invocation with a resource
  whose keep time is 0. Such an invocation must not wait in a queue, and it
  waits as long in a program that sleeps. The program releases the resource
  first. The message is "cannot sleep while the invocation of path ... holds
  resource ..., which must not wait". A global function that is called with
  such an invocation is verified as code that does not sleep, and a landing
  pad does not sleep there.
- Code whose context has bottom halves disabled is in a read section of RCU,
  also without ``bpf_rcu_read_lock()``. It can use pointers that RCU
  protects, and it can call a continuation.
- A continuation calls no kfunc that may return on another CPU. These are
  the kfuncs of BPF kthreads that wait with migration enabled, such as
  ``bpf_kthread_create()`` and ``bpf_kthread_stop()``. A continuation runs
  on top of whoever resumes it, the kernel or a program, and that caller
  would change its CPU too. The same holds for the functions that a
  continuation calls.
- The body of a BPF kthread starts in a context with
  ``BPF_COMPUTE_CTX_TASK``, and it is code of a syscall program. Every other
  async callback starts with no context, like a global function.
- Whoever loads a program that takes part in a path has the capability that
  the path states, see 2.7.

The verifier log shows the role behind the id of a reference, and the
context that the code started in::

	refs=4@ready ctx=task
	refs=5<served> ctx=task

Reference 4 is an invocation at the node "ready", and 5 is a continuation of
the queue "served".

When the kernel cancels a program, the landing pad of the program gives back
what the program holds. For an invocation, the pad calls an end kfunc that
the graph allows at the node of the invocation. For a continuation, it calls
the drop kfunc of the queue. The kfunc must not need more context than the
code started in: the pad leaves the regions of its function before it calls
the kfunc. The pad prefers an end without ``BPF_COMPUTE_E_ABANDON``, and an
end from every node. A graph is easiest to use if it has one end kfunc from
``BPF_COMPUTE_ANY`` that needs no context. An end needs the context of the
resources that the invocation holds, so no pad ends an invocation that holds
a resource which needs bottom halves off in code that has them off by a
region only. A program is rejected if the kernel could cancel it there.

A pad runs in the context that the code started in. If that context is
atomic, the pad cannot call a kfunc that may sleep. A program is rejected if
the kernel could cancel it there while it holds a reference whose release
may sleep.

A pad does not sleep either while the program holds a continuation, because
it may drop the continuation after another pointer. A program is rejected if
the kernel could cancel it where it holds both a continuation and a reference
whose release may sleep.

3.3 The subsystem
-----------------

The subsystem keeps the queues and enforces what depends on run-time state:
the capacity of a queue and what happens when it is full, the lease, the
order and the levels inside a queue, the drop path, and the join of children.
It reads the limits from the graph, so each one is written down once.

The rules for the code of a queue are:

- The subsystem registers the graph first in its init function, before
  programs can reach the kfuncs and the struct_ops of the path. It
  unregisters the graph last.
- The kfunc that suspends calls ``bpf_coro_keep()`` on the frame. If it
  returns true, the program of the frame is held and the frame can wait. If
  it returns false, the program is going away. The frame must not wait: the
  kfunc hands it to the code that takes invocations back.
- To resume a frame, the kernel reads ``bpf_coro_frame_prog()``, calls
  ``bpf_coro_run()``, and puts the program. It does so outside any program,
  in the context that the graph states for the queue.
- A queue whose continuations suspend into it again can keep the reference
  across the runs. Before it puts the program of a run, it calls
  ``bpf_coro_keep_held()`` on the frame that the run suspended, with the
  program that it holds. If that returns true, the frame is a frame of that
  program and has the reference now: the queue takes nothing and puts
  nothing. If it returns false, the frame is not of that program. The queue
  calls ``bpf_coro_keep()`` for it and still puts the program of the run.
  The queue gives the reference of a run to one frame at most. It decides
  by the answer for the frame that is suspended, never by an address that
  it remembers: a run can free its frame and suspend a new one at the same
  address.
- A queue whose continuations are code of a syscall program is served with
  IRQs on and outside hardirq context, whatever context it states. Such code
  can call ``bpf_local_bh_disable()``, and the verifier does not see the IRQ
  state of the kernel code that resumes it. No context property says that
  IRQs are on. A kernel with lockdep warns in the kfunc if a subsystem
  resumes such a frame with IRQs off.
- To take an invocation back, the kernel calls ``bpf_coro_destroy()`` in the
  same way. This runs the destroy function of the frame. The destroy
  function is code of the program. It releases what the program keeps in the
  frame and gives the invocation back with an end kfunc. The subsystem then
  finishes the object as the drop path of the queue says, whichever end
  kfunc the destroy function called.
- When the kernel destroys a frame, the destroy function gets the invocation
  as it was when it was suspended. If the kernel has already acquired or
  released what the edge says, it undoes that before it destroys the frame.
  It need not for a continuation that a program took out of a queue and
  dropped: the destroy function of such a frame is verified at both nodes of
  the edge.
- A program that holds a continuation can call the destroy function of the
  frame in place of the resume function. The invocation is at the target
  node of the edge then, and the end kfunc that the destroy function calls
  ends it like any end.
- A kfunc runs inside a program, so it cannot destroy a frame itself. It
  puts the frame on a list with ``bpf_coro_destroy_later()``, and the queue
  destroys the list from its own context with ``bpf_coro_destroy_list()``.
  The kernel may also destroy the list inside a kfunc of a member that is
  marked as an opener, once the code that suspended the frame has returned to
  that member, see the third case below. The frame has the link, so this
  works when the queue is full and when no memory is left.
- A dequeue kfunc hands a frame only to a program for which
  ``bpf_coro_resumed_by()`` returns true, and puts the program of the frame.
  The handle type is an empty struct, and the pointer is the frame.
- A drop kfunc calls ``bpf_coro_keep()`` again and has the kernel destroy
  the frame.
- An ordered queue hands out its head or nothing. If the caller may not
  resume the head, it gets no continuation. An ordered program queue calls
  its servers one at a time.
- When the struct_ops is unregistered, the subsystem takes back every
  invocation that still waits.
- A kfunc whose frame the kernel keeps in a host (``__coro_defer``) ends the
  invocation itself when it takes it back. Such a frame holds nothing but
  the host and has no destroy function. Its keeper follows the rules for
  hosts in ``kernel/bpf/coro.c`` and does not call ``bpf_coro_keep()``.
- The kernel resumes a frame of a queue with ``BPF_COMPUTE_Q_SLEEPS`` with
  ``bpf_coro_run_sleepable()`` instead of ``bpf_coro_run()``. The caller is a
  task that may sleep. It holds no lock that forbids sleeping and is in no
  read section of RCU. The kernel takes an invocation of such a queue back
  with ``bpf_coro_destroy()``, as for every other queue. The destroy function
  does not sleep.
- A drop kfunc is not ``KF_SLEEPABLE``. A program calls it with the
  continuation in its hands, where the verifier lets nothing sleep.
- A bare frame of a host has no header that names its program, so
  ``bpf_coro_resumed_by()`` cannot be asked about it. If such a frame waits
  in a program queue, the dequeue kfunc calls ``bpf_coro_prog_resumed_by()``
  with the program that the keeper knows from its attachment. It puts no
  program: the attachment holds it, not the frame.

"Outside any program" protects two things:

- The context. A continuation is verified for the context of its queue. It
  must not run inside the locks and sections of code that calls a kfunc.
- The depth. The kernel never resumes or destroys a frame inside a kfunc
  that a program of the same path called on the same invocation. A
  continuation that suspends the invocation into such a kfunc again would
  nest without bound.

A kfunc may still run frames inside a program if it keeps both. It provides
the context of their queue, or requires it from its caller. And the code
that it runs cannot come back to it. There are three such cases:

- An operation of an opener may enter and serve its child path, see 2.6.
  Code of a child holds no invocation of the opener, so it cannot call the
  operation. If such code can open an invocation of the opener, the
  operation does not serve children while it runs inside code of a child.
- A kfunc that a thread calls to poll a driver may resume the packets that
  the receive path held back during the poll. Code of the receive path
  cannot call the poll.
- A kfunc of a member that is marked as an opener, see 2.5, may run frames
  of its own path, if it takes what the member was entered with and no
  invocation. The code that it runs holds an invocation and not that
  argument, which no frame keeps, so it cannot call the kfunc. A kfunc that
  resumes is sleepable if the continuations are, so its caller holds
  nothing. A kfunc that only destroys may be called inside a section of its
  caller: a destroy function does not sleep, begins and ends with nothing
  held, and cannot suspend. In reclaim, ``bpf_reclaim_prepare_all()``
  resumes the folios that wait for it, and ``bpf_reclaim_next()`` destroys
  the frames that a queue refused, see Documentation/bpf/reclaim_graph.rst.

The test module shows the rules of this list. Its queues are in
``tools/testing/selftests/bpf/test_kmods/bpf_testmod_graph.c``, and its hosts
in ``bpf_testmod_item.c`` beside it, with the keeper. It has no kfunc that
runs frames inside a program: it has graphs with an opener and with children
only for the checks of registration. Reclaim has the third case.

The keeper of a queue
~~~~~~~~~~~~~~~~~~~~~

A subsystem does not have to write the code of a queue that programs resume.
The kernel has a keeper for such a queue, in ``kernel/bpf/coro_queue.c`` and
``<linux/bpf_coro_queue.h>``. The subsystem states the queue in its graph, and
the keeper holds the queue to the rules above.

The keeper has three parts. A ``struct bpf_coro_queue`` stands for one queue
of one graph, and ``bpf_coro_queue_init()`` reads its rules from the graph. A
``struct bpf_coro_instance`` is one instance of the queue: the queue of one
device, of one thread or of one key. A ``struct bpf_coro_link`` is the place
of one invocation in an instance. The subsystem embeds it in the object of the
invocation, so a suspension allocates nothing.

The subsystem writes this much for a queue:

- The kfunc that suspends calls ``bpf_coro_queue_enqueue()`` for a frame with
  a destroy function (``__coro_suspend``), or
  ``bpf_coro_queue_enqueue_hosted()`` for a frame in its host
  (``__coro_defer``, ``__coro_offer``). A bare frame is a frame in its host.
- The dequeue kfunc calls ``bpf_coro_queue_dequeue()`` and returns the frame
  of the link.
- The drop kfunc calls ``bpf_coro_queue_drop()``. It finds the link of a
  frame of the program with ``bpf_coro_queue_taken()``, and the link of a
  frame in a host in the object around the frame.
- Every end kfunc of the path calls ``bpf_coro_queue_done()`` first, and so
  does a kfunc that suspends into a queue that the keeper does not keep. If
  it returns false, the keeper is taking the invocation back and the kfunc
  does nothing.
- One callback, ``drop`` of the queue, ends an object by the drop path that
  the graph gives the queue.
- ``bpf_coro_instance_close()`` when an instance goes away, and for every
  instance when the programs are detached. A subsystem with many instances
  takes the two steps of the close itself, see "Closing many instances".

The keeper enforces the following.

Capacity.
  The capacity of the graph counts for each instance. An invocation that
  finds its instance full follows the full policy. With
  ``BPF_COMPUTE_DECLINE`` the enqueue function returns an error and nothing
  has happened, so the kfunc declines. With ``BPF_COMPUTE_DROP_NEW`` the
  invocation ends by the drop path. With ``BPF_COMPUTE_FOLD`` the capacity
  counts for each object instead. An object has one link, so one invocation
  of it is pending at most, and an instance takes any number of objects.
  Before the subsystem starts an invocation for a request, it calls
  ``bpf_coro_queue_fold()``. If an invocation of the object is pending, the
  request becomes part of it under the lock of the instance, and no second
  invocation starts.

Order.
  The queue has the levels that its graph states, four at most. Lower levels
  leave first, and one level is first in, first out. An invocation whose key
  is out of range does not wait.

Who may resume.
  A dequeue hands out the first invocation that the calling program may
  resume by the rule of ``bpf_coro_prog_resumed_by()``, and skips the others.
  A program that is not bound to the programs of the frames gets nothing.
  The verifier refuses a program that could never get one, see 2.3.
  The kfunc that suspends a frame in a host names the program of the frame,
  so the rule holds for a bare frame too.

The lease.
  The lease of a queue is the smallest keep time of the resources that an
  invocation holds at a node from which an edge suspends into the queue.
  Each instance has one timer, for the invocation whose lease runs out
  first. When it does, the keeper takes the invocation back. The instance is
  stalled then: it takes no invocation until a program asks it for a
  continuation again, because the programs did not serve it in time and the
  next invocation would wait as long. A borrowed resource does not count for
  the lease: its lease runs from the join of the opener. The lease covers an
  invocation while it waits in the queue. It does not cover a continuation
  in the hands of a program, which the keeper cannot take back. That time
  is bounded by another rule: a program does not sleep with a continuation
  that it took out, see 3.2.

Taking back.
  The keeper takes a pending invocation back when its lease runs out, when
  the thread that serves its instance ends, see "The server" below, and
  when its instance is closed. It ends an invocation the same way when a
  program drops the handle, and when ``bpf_coro_queue_enqueue()`` cannot let
  it wait. In each case the keeper runs the destroy function of the frame,
  in the context that the graph gives the queue, and then calls ``drop``
  with the cause. Both happen in a work item of the instance, on the
  workqueue that the subsystem names, with no lock held. The callback is in
  a read section of RCU, so it does not sleep. A program that holds the
  continuation of a frame can call its destroy function, with the invocation
  at the target node of the edge, and the function ends the invocation there.

  The keeper runs no destroy function for a frame in a host. It holds the
  program of such a frame while the invocation waits, and until ``drop`` has
  returned for an invocation that it takes back. So a path in which every
  invocation ends in code of its program runs the destroy function in
  ``drop``, with ``bpf_coro_keep()`` and ``bpf_coro_destroy()``, in the
  context of the queue. The link is idle then, and the end kfunc that the
  destroy function calls ends the object. A path does so only for an
  invocation that an edge with the same node at both ends suspended: the
  verifier checks the destroy function of a frame in a host at the target
  node, and an invocation that is taken back is at the node that it was
  suspended from. A handle that a program dropped comes to ``drop`` with no
  program held, so the drop kfunc of such a path calls ``bpf_coro_keep()``
  before ``bpf_coro_queue_drop()``.

Continuations that programs hold.
  The keeper counts an invocation that a program took out until the program
  has given it back: it ended it, suspended it again, or dropped the handle.
  ``bpf_coro_instance_close()`` takes back what is pending and waits for the
  rest, and for the callbacks. It also waits for the kfuncs that took these
  invocations from the programs, see "Letting go" below. An instance that
  was closed can be freed.

Queues that sleep.
  The keeper keeps a queue with ``BPF_COMPUTE_Q_SLEEPS`` like any other. A
  program calls a continuation of such a queue where it may sleep, and the
  keeper holds no lock while the continuation runs. A program does not sleep
  with a continuation in its hands, so a close waits for one call of each
  continuation that is out, and that call may sleep. The destroy function of
  a frame does not sleep, and the keeper runs it from its work item as for
  every other queue. The close of such a queue waits for the programs that
  may sleep, see "Letting go" below, so a program does not close it.

One object.
  ``bpf_coro_queue_take_back()`` takes one invocation back by its object, if
  it is still pending. The caller ends it in its own context, and no
  callback follows. This is for an opener at its join, and for a completion
  that finds its request waiting. It works for a frame in a host. The
  caller passes the link of the object and no instance: the link has the
  instance that it waits in, so an object keeps no record of its own of
  where its invocation went.

A busy object.
  ``bpf_coro_link_idle()`` tells whether the keeper has an invocation of an
  object: it waits, a program holds its continuation, or the keeper gives it
  back. An object that is the host of its frame has one frame, so it starts
  no invocation with a frame while its link is busy. A subsystem with a lock
  of the object can fold on this, with no lock of the keeper. A request
  comes with the lock of the object held. Whoever ends the invocation takes
  that lock once the link is idle, and looks at the object then. So that
  look serves every request that found the link busy, also while a program
  holds the continuation. An end kfunc of an object that has one invocation
  at a time can ask before it calls ``bpf_coro_queue_done()``: an idle link
  means that the invocation was never suspended, and a busy one that the
  caller is a function of the frame.

Letting go.
  The keeper lets go of an object when its link turns idle, and of an
  instance when a close finds nothing of it left. Code that was under way at
  that moment may use the object or the instance a little longer: the end
  kfunc that called ``bpf_coro_queue_done()``, a kfunc that suspended the
  invocation again or dropped its handle, and the work item that calls
  ``drop``. All of it runs in a read section of RCU. The verifier has a
  program call a continuation or a destroy function in one, and the work item
  enters one before the link turns idle. ``bpf_coro_queue_drop()`` needs
  none: it queues the work item under the lock of the instance, and uses
  nothing behind the lock. A drop kfunc that ends the object in line enters
  one itself. The resume function of a queue with ``BPF_COMPUTE_Q_SLEEPS`` is
  the exception: the program that calls it may sleep, and runs in a read
  section of RCU Tasks Trace. ``bpf_coro_queue_synchronize()`` waits for
  these sections, so no such code runs when it returns.
  ``bpf_coro_instance_close()`` calls it if its instance needs the wait, see
  "Closing many instances" below. A subsystem that frees one object while its
  instance stays lets no invocation of the object start any more, waits until
  ``bpf_coro_link_idle()`` is true, and calls it then. For a queue that
  sleeps the wait is for every program that may sleep, so no program waits
  that way, and no code that holds a lock that such a program needs.

Closing many instances.
  ``bpf_coro_instance_close()`` is two steps. ``bpf_coro_instance_shut()``
  takes back what is pending in the instance and waits for the continuations
  that programs hold and for the callbacks, as described above, but for no
  grace period. It returns whether a grace period has to pass before the
  subsystem frees the instance or what the kfuncs of its path use, and
  ``bpf_coro_queue_synchronize()`` is the wait for it. A close waits for each
  instance. A subsystem that closes many instances at once, like a device
  with an instance for each of its NAPIs, shuts each of them and waits once
  behind the last shut: one wait covers every instance of the queue that was
  shut before it. The grace period protects two readers. A kfunc that took an
  invocation of the instance from a program goes on with the object, and with
  what the subsystem keeps for the instance. And a BPF kthread whose body
  ends looks at the instances that have a server, to find its own. So a shut
  asks for the wait if a program has taken a continuation out of the instance
  since the last close, if the instance has a server, or if its server ended
  less than a grace period ago. An instance of which none is true can be
  freed at once: one that nobody asked, and one that gave nothing out and
  whose server ended before.

The server.
  The server of an instance is the BPF kthread that last found it empty, or
  that a bind of the path named: the thread that its next invocation waits
  for. An executor asks until it finds nothing, and sleeps then. So the
  thread that saw the instance empty last is the one that is to come back.
  When its body ends, it does not come back: the body returned, the thread
  was stopped, or the kernel unwound the body after an exception or a
  cancellation. The keeper then takes back what is pending in the instance
  at once, with ``BPF_CORO_QUEUE_SERVER``, and the instance is stalled like
  one whose lease ran out. So no invocation waits for its lease in a queue
  that nobody serves, and the instance takes the next one when a program
  asks it again, like a new thread. The thread does this where its body
  ends, and not where its task exits: the task of a thread that returned
  stays until ``bpf_kthread_stop()``. The keeper learns the server by
  itself, from a dequeue that returns nothing. A path needs no kfunc that
  binds a thread, and writes nothing for this.

  An executor that a count drives takes as many continuations out as the
  count says, and never finds the instance empty. A path that binds a thread
  to an instance names that thread instead: its bind kfunc calls
  ``bpf_coro_instance_serve()``, and the thread that is bound calls the
  kfunc, in its body. The call does what a dequeue that finds nothing does,
  and does not look at what waits: it ends a stall, and the caller is the
  server from there on. It returns an error if the caller is not the body of
  a BPF kthread, and the bind passes that on if it needs a server.

  A dequeue that returns a continuation does not look at the server, so it
  costs what it costs without one. That has two consequences. A thread that
  has never found the instance empty, and that no bind named, is not its
  server: if its body ends, what waits in the instance waits for the lease.
  And a server stays the server while other threads take continuations out
  and never find the instance empty: if its body ends then, the keeper takes
  back what waits and stalls the instance once, though those threads live,
  and the next dequeue ends the stall. Both are ends of threads, which are
  rare, and neither loses an invocation.

  If several threads find one instance empty in turn, the last one is the
  server, and the end of another one changes nothing. A task that is not a
  BPF kthread is never the server, like the thread of a loader that runs a
  syscall program: nothing tells the keeper when such a task stops asking,
  and the lease covers what it leaves behind. A thread holds no continuation
  when its body has ended: the verifier lets no program end with one, and
  the landing pad of a body that is unwound drops it. A dequeue that returns
  nothing pays one compare for this, of the server with the current task. A
  dequeue that returns a continuation pays nothing, and neither does an
  enqueue. An instance is no larger for it: hot objects of the kernel have
  instances in them. The keeper takes a little memory of its own when the
  first server of an instance finds it empty. If there is none, the instance
  has no server until a later dequeue gets it, and the lease covers the
  instance meanwhile.

The tracepoint.
  The tracepoint ``bpf_coro_queue:bpf_coro_queue_back`` fires for each
  object that the keeper gives back to the subsystem, before it calls
  ``drop``. It has the name of the graph, the name of the queue and the
  cause: ``lease``, ``close``, ``drop``, ``refused`` or ``server``. A
  program on the tracepoint gets the queue, the instance, the link and the
  cause. So a lease that ran out can be counted for every path in one
  place.

Reads.
  A subsystem can read three things of an instance and wrap them in kfuncs
  of its own. ``bpf_coro_instance_pending()`` is the number of invocations
  that wait. ``bpf_coro_instance_age()`` is the time for which the oldest of
  them has waited, or 0 if none waits. It is for a queue with a lease:
  programs that bound a wait below the lease take continuations out while
  the age is above their bound. ``bpf_coro_instance_stalled()`` tells an
  instance that is stalled from one that is empty. Each answer is a
  snapshot. The number and the stall are read without a lock. The age takes
  the lock of the instance, because the links at the heads of the levels
  are not safe to read without it.

Waking.
  The keeper wakes nobody. An invocation that is suspended into an instance
  waits there until a program asks for it, and the keeper does not wake the
  thread that would. Waking an executor is the decision of the extension:
  its program calls ``bpf_task_wake()`` on a task that is parked in
  ``bpf_task_park()``. Whether a wake is worth its cost depends on what the
  executor is doing, and only the extension knows that. The end of a server
  wakes nobody either. A stalled instance takes invocations again when a
  program asks it, so an extension whose other threads are parked until
  somebody wakes them wakes one of them, or starts a new thread.

The order of an enqueue and a look.
  An extension that wakes its executors needs one order from the keeper. An
  executor that stops looking stores that in a word of the extension, and
  then asks the instance once more. A program that suspends an invocation
  reads the word behind the enqueue kfunc, and wakes the executor if the
  word says that it stopped. One of the two has to see the other: the
  executor gets the invocation, or the program reads the word. The keeper
  gives that with the lock of the instance alone. The enqueue puts the
  invocation into the instance under the lock, and the dequeue looks under
  it, so one of them is first. If it is the enqueue, the dequeue finds the
  invocation. If it is the dequeue, the store of the executor came before
  the dequeue released the lock, and the program reads it behind an
  enqueue that took the lock after that. This holds on every architecture,
  and neither side needs a memory barrier: the enqueue kfunc of a path ends
  with none, and the executor stores its word with a plain store.
  ``bpf_coro_instance_look()`` counts what waits under the lock, for kernel
  code that looks and takes nothing out, like the bind of a thread to an
  object: it stores the thread and looks. ``bpf_coro_instance_pending()``
  and ``bpf_coro_instance_stalled()`` take no lock and are in no such
  order. Code that pairs one of them with a waker needs a full barrier
  behind its own store and one behind the enqueue.

All functions except ``bpf_coro_instance_shut()``,
``bpf_coro_instance_close()`` and ``bpf_coro_queue_synchronize()`` can be
called from process context, from softirq context and with interrupts off:
the lock of an instance is a raw spinlock.

The keeper does not keep an ordered queue, a custom queue, a queue with
``BPF_COMPUTE_WAIT`` or a queue that only the kernel resumes. A path whose
programs can park an invocation after they took it out of a kept queue cannot
use it either, because no kfunc sees such an invocation leave the program.

The test module has a path whose queues the keeper keeps, see
``tools/testing/selftests/bpf/test_kmods/bpf_testmod_item.c``.

4. Limits
=========

- A kfunc that is not an edge of a graph is not checked against the context.
  If a subsystem filters such kfuncs by struct_ops member, a continuation
  that runs somewhere else can still call them. The subsystem states what
  such a kfunc needs as an edge of the graph instead. The same holds for a
  helper that ``get_func_proto`` offers to some members only. A helper cannot
  be an edge, so the subsystem offers it as a kfunc.
- A continuation that was parked for an XDP program runs with bottom halves
  disabled, in a network context. A continuation that was parked for a
  syscall program has no context properties, because such a program can call
  it from a timer callback.
- A program is rejected if the kernel could cancel it at a place where no
  end kfunc can be called with the context that the code started in.
- A global function gets no invocation: it is verified alone, and its
  argument has no role.
- A program of a computation graph makes no tail call, and no program array
  takes it. That is a program which has a coroutine or calls a continuation,
  is an entry of a path or calls a kfunc of one, has a region of
  ``bpf_local_bh_disable()``, or is bound to a program whose frames it calls.
  An extension of such a program makes no tail call either. The target of a
  tail call is verified with the context of its own entry: it does not see
  the region or the invocation of its caller.

5. Design choices
=================

Each choice below has a reason from the semantics, and most follow an older
work.

One declared graph, apart from the code.
  The subsystem states which steps a path has and in which order they may
  happen. The program chooses among the allowed steps. The policy cannot
  break the path, because it can only take edges. Path expressions declare
  the permitted orderings of an object's operations in its type, apart from
  the code of the operations. Supervisory control restricts a plant by
  disabling events and leaves the rest to the controller. Halide and Legion
  separate what is computed from when and where, so that the schedule cannot
  change the result.

The node is part of the type of the reference.
  The verifier already tracks references. A node on the reference makes "is
  this call allowed now" a lookup, and it follows the invocation through
  copies, function calls and frames. This is typestate. Vault checks driver
  protocols this way, with types that track the set of held keys. Sing#
  combines checked protocols with ownership transfer, which is what a
  suspension is.

Resources depend only on the node.
  The verifier then needs no set of resources in its state, and two states
  at one node agree by construction. A loop in the graph cannot leak a
  resource. The cost is that a path with an optional resource needs two
  nodes, which also makes the difference visible to the reader.

Context is a set of properties, and needs are a subset test.
  A kernel function is correct in a context if the context has what the
  function relies on. A set with inclusion states exactly that, and adding a
  property never breaks an existing graph. Coeffects annotate a function
  with what it requires of its calling context. Vault tracks the interrupt
  level as a held key. The kernel's own context analysis uses capability
  sets in the same way. A continuation is verified for the context of its
  queue, as typed assembly language types a code pointer by the state that
  it requires.

A property is written once, on the resource.
  The caller of an edge needs what the resources of the edge need. Deriving
  this removes a class of mistakes where an edge forgets a property, and it
  keeps tables short.

The properties of one invocation come from the kernel.
  The CPU, the address space and the call that an invocation entered with
  belong to the invocation and not to the code. The verifier tracks the
  context of code. So these properties hold only where the kernel runs code
  for one invocation that it knows: at an entry, and in a queue that the
  kernel serves. A server takes out the continuations of many invocations,
  so its own context says nothing about theirs. An opener knows no
  invocation either, but every invocation that its code holds entered inside
  its call. Its entry carries the mark, so a server of the same path does
  not get the properties.

Leases and capacities are stated in the graph and enforced at run time.
  How long an invocation has waited and how many wait are facts of a run.
  The graph states the bound, and the kernel enforces it by taking the
  invocation back. A bound in seconds on waiting is a safety property, but
  stopping the program does not enforce it, because time passes whether the
  program runs or not (Schneider's Real-Time Availability). The kernel has
  to act itself: taking back inserts the drop path, as an edit automaton
  inserts an action. A lease is a promise with a time limit, as in Gray and
  Cheriton's leases. sched_ext's watchdog enforces a bound on runnable tasks
  the same way. A queue with a finite lease needs a capacity, because
  otherwise an unbounded number of invocations could be due at once. SEDA
  bounds its stages for the same reason.

Three kinds of queues.
  The kinds differ in who resumes and who can find a pending invocation. The
  kernel can take back from a kernel queue and from a program queue, so both
  can have leases, capacity and order. It cannot look into a data structure
  of the program, so a custom queue takes only invocations that may wait
  forever. sched_ext has the same split between built-in dispatch queues and
  queues that the BPF scheduler manages.

A continuation is called or dropped exactly once.
  A suspended frame owns an invocation. Calling it twice would run the rest
  of the path twice, and losing it would leak the invocation. The handle is
  a reference that the program has to consume. Procedures, exceptions and
  coroutines use their continuations linearly (Berdine et al.), and Tang et
  al. track control-flow linearity so that a continuation which captures a
  linear resource is resumed exactly once. A parked frame moves with
  ``bpf_kptr_xchg()``, which replaces and never copies, as Affect requires
  of shared references that hold one-shot continuations.

The destroy function ends the invocation.
  When the kernel takes an invocation back, the program may keep things in
  the frame that only its own code can release. So the kernel runs the
  destroy function, and the verifier makes that function release everything,
  the invocation included. The program is compelled: the invocation is a
  reference that it has to give back with a kfunc of the graph, and the
  graph decides which kfuncs are allowed at the node. For a take-back the
  node is the one that the invocation was suspended from: the edge was not
  taken, so the function gives back what the invocation held before the
  suspension. A program that holds a continuation can call the destroy
  function too, where it decides not to resume. That invocation took the
  edge, so the node is the target of the edge. The verifier checks the
  function at each node at which it can run, so one function serves the
  kernel and the program. A side effect that has
  to be reversed is an operation edge before the end, or part of the end.
  No landing pad is appended to a suspended coroutine, and nothing looks up
  the suspension point at run time: the verifier checks the destroy function
  for each suspension point, with the frame as it is there. VINO recovers
  from a misbehaving extension with compensating cleanup in the same spirit.

The kernel can always end an invocation of a running program.
  A cancelled program cannot be asked to cooperate. So every node at which a
  program can hold an invocation has an end kfunc that a landing pad can
  call. KFlex combines verification of kernel-resource use with run-time
  cancellation in this way.

Declining is an outcome, not an error.
  A queue that is full, or an operation that is not worth doing, lets the
  invocation continue in line. The program sees a boolean and the verifier
  checks both outcomes. Lazy task creation, Lazy Threads and Optimistic
  Active Messages run work in line until a separate context is needed.

Folding and batched edges.
  A service queue has one pending invocation per object and folds new
  requests into it, as NAPI does for a device that is already scheduled. A
  batched edge runs once for every invocation that waits for it, like a TLB
  flush or a group commit. Combining requests whose effects compose goes
  back to Kruskal et al. and to flat combining.

Children borrow, and the release is the join.
  A child may use what its opener holds for as long as the opener holds it.
  Tying the join to the release of the lent resource states this without a
  separate join construct. X10's ``finish``, Cilk's fully strict
  computations and Swift's structured concurrency tie the lifetime of
  children to a scope of the parent in the same way.

Order is a flag of the queue.
  Order is a property of how the queue is served, so the queue states it.
  The kernel keeps the order inside the queue and calls the servers one at a
  time. The verifier lets a server hold one continuation at a time and lets
  only the server's own code take one out. The graph check stops an
  invocation from going around the queue. The kernel's ordered workqueues
  give the same guarantee.
