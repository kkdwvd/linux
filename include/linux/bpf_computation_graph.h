/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Computation graphs describe kernel paths that BPF programs can steer.
 *
 * A subsystem describes one of its paths with a struct bpf_computation_graph. One run of the
 * path for one object (a folio, a packet, a send) is called an INVOCATION. A BPF program
 * sees an invocation as a reference to that object. The graph has NODES, which are the
 * places an invocation can be, and EDGES, which move it from one node to the next:
 *
 * - An OPERATION runs kernel code from start to end in one context. It can require
 *   properties of the calling context, it can acquire and release RESOURCES of the
 *   invocation, and it moves the invocation to another node.
 * - A SUSPENSION puts the coroutine frame of the invocation into a QUEUE. Whoever serves
 *   the queue resumes the frame later, in the context of the queue. A node that a
 *   suspension leaves is called a BOUNDARY.
 * - An END gives the invocation back to the kernel.
 *
 * The resources that an invocation holds at a node are derived from the edges. They decide
 * how long the invocation may stay pending at a boundary (the LEASE) and which contexts
 * may handle it. For example, an invocation that holds a resource of the entering task can
 * only be resumed by that task.
 *
 * bpf_computation_graph_register() checks the graph and derives the resources held at each
 * node. The verifier then checks every program against the graph. See "Computation graphs" in
 * kernel/bpf/verifier.c. In short:
 *
 * - A reference to an invocation carries the node that the invocation is at.
 * - A kfunc of the graph can only be called at a node that it has an edge from, and only
 *   in a context that has the properties the edge requires.
 * - An invocation can only be suspended by a suspension edge from its node.
 * - An invocation can only be ended by an end edge from its node.
 *
 * The graph is one specification with three enforcers:
 *
 * - Registration, and a lint that runs during the build, check that the graph is
 *   consistent. For example, a queue that takes invocations with a finite lease must have
 *   a capacity.
 * - The verifier checks statically that programs follow the edges and the contexts.
 * - The subsystem enforces the rest at run time, because it depends on run-time state: the
 *   capacity of a queue and what happens when it is full, the lease, the order inside a
 *   queue, the drop path, and the join of children. The subsystem keeps the queues,
 *   resumes pending invocations in the declared context and within the lease, and ends a
 *   pending invocation itself when it has to take it back. It reads these limits from the
 *   graph (see bpf_computation_graph_lease()), so each one is written down once.
 */
#ifndef _LINUX_BPF_COMPUTATION_GRAPH_H
#define _LINUX_BPF_COMPUTATION_GRAPH_H

#include <linux/bits.h>
#include <linux/build_bug.h>
#include <linux/kernel.h>
#include <linux/types.h>
#include <uapi/linux/bpf.h>
#include <uapi/linux/capability.h>
#ifdef __KERNEL__
#include <linux/jump_label.h>
#endif

struct btf;
struct module;
struct bpf_computation_graph_info;
struct static_key_false;

#define BPF_COMPUTE_MAX_RES	16
#define BPF_COMPUTE_MAX_NODES	32
#define BPF_COMPUTE_MAX_QUEUES	8
#define BPF_COMPUTE_MAX_EDGES	96
#define BPF_COMPUTE_MAX_ENTRIES	8
#define BPF_COMPUTE_MAX_SPAWNS	4
#define BPF_COMPUTE_MAX_KFUNCS	16
/* The verifier stores the path of a reference in one byte, so the number of paths is small. */
#define BPF_COMPUTE_MAX_PATHS	32

/* Not a node. */
#define BPF_COMPUTE_NONE		0xff
/* Every node. An edge from here applies at each node and leaves the invocation there. */
#define BPF_COMPUTE_ANY		0xfe

/*
 * Context properties. Each bit is something that code can rely on where it runs. A context
 * with more properties can do everything that a context with fewer properties can do.
 *
 * An entry or a queue that names a property promises that it holds. An edge or a resource
 * that names a property requires it, see bpf_compute_edge_ctx().
 *
 * A graph states these conditions and adds no property to the context of code. Code that
 * needs bottom halves off where its entry or queue does not promise them calls
 * bpf_local_bh_disable(): the verifier counts the region, and code inside it has
 * BPF_COMPUTE_CTX_BH_OFF.
 *
 * The context of a resource holds for as long as a program holds the resource. The region
 * does not end while an invocation holds a resource that requires BPF_COMPUTE_CTX_BH_OFF, so
 * a path states once, on the resource, what must not outlive the region.
 */
#define BPF_COMPUTE_CTX_TASK		BIT(0)	/* process context of a task */
#define BPF_COMPUTE_CTX_BH_OFF	BIT(1)	/* bottom halves are disabled, on one CPU */
#define BPF_COMPUTE_CTX_NET		BIT(2)	/* a network context, like a receive path */
#define BPF_COMPUTE_CTX_CPU		BIT(3)	/* the CPU on which the invocation entered */
#define BPF_COMPUTE_CTX_MM		BIT(4)	/* the address space of the entering task */
/*
 * The code runs inside the call that brought the invocation into the path. That call has
 * not returned yet. An entry has this property. A queue has it if the entering task serves
 * the queue itself before it returns, like a list that a scan collects into and then
 * walks. See BPF_COMPUTE_CTX_INVOCATION for who can promise it.
 */
#define BPF_COMPUTE_CTX_SELF		BIT(16)

/*
 * The properties that describe one invocation: where it entered, and whether the call that
 * brought it in is still running. The verifier tracks the context of code, and code that
 * serves a queue handles one invocation after another. So only an entry that gets the
 * invocation, and a queue that the kernel serves, can promise these properties: the kernel
 * knows which invocation it runs the code for. A queue that programs resume cannot promise
 * them, and neither can a server. A server would have the property for one invocation and
 * call the continuation of another. A member that is marked as an opener can promise them, see
 * BPF_COMPUTE_OPENER: its code has no invocation in line but those that it opens, inside the
 * call that it runs in.
 */
#define BPF_COMPUTE_CTX_INVOCATION	\
	(BPF_COMPUTE_CTX_CPU | BPF_COMPUTE_CTX_MM | BPF_COMPUTE_CTX_SELF)

/*
 * The properties that only hold while the code cannot sleep. The verifier rejects a call
 * that may sleep where the context has one of them, also in a sleepable program.
 */
#define BPF_COMPUTE_CTX_ATOMIC	(BPF_COMPUTE_CTX_BH_OFF | BPF_COMPUTE_CTX_NET)

#define BPF_COMPUTE_KEEP_INF	(~0ULL)

/*
 * The context in which a parked frame is resumed, for a frame that was parked for programs
 * of @type (see BPF_COMPUTE_Q_CUSTOM). This is what holds wherever a program of that type
 * can call the frame, and where the kernel destroys it.
 *
 * An XDP program runs with bottom halves disabled and with a network context, and only its
 * main code can call a parked frame. A syscall program can also call a parked frame from a
 * timer callback, so its type promises nothing.
 */
static inline u32 bpf_compute_park_ctx(enum bpf_prog_type type)
{
	return type == BPF_PROG_TYPE_XDP ? BPF_COMPUTE_CTX_BH_OFF | BPF_COMPUTE_CTX_NET : 0;
}

/**
 * struct bpf_compute_resource - a kind of resource that an invocation can hold
 * @name: used in messages
 * @keep_ns: how long an invocation that holds this resource may stay pending in a queue.
 *	0 means it must not wait at all, like with a spinlock held: a program does not
 *	sleep while it holds such an invocation either.
 *	BPF_COMPUTE_KEEP_INF means nobody waits for the resource.
 * @ctx: the context properties needed to handle the resource. The caller of an operation
 *	that acquires or releases the resource needs them, and so does the caller of an end
 *	at a node that holds it. An entry at a node that holds the resource must provide
 *	them, and so must a queue that takes an invocation holding it.
 *	BPF_COMPUTE_CTX_SELF makes it a resource of the entering task: it never leaves that
 *	task.
 * @borrowed: the resource belongs to the invocation that opened this one (see struct
 *	bpf_compute_spawn). Invocations of this path hold it from the start and never
 *	acquire or release it.
 */
struct bpf_compute_resource {
	const char *name;
	u64 keep_ns;
	u32 ctx;
	bool borrowed;
};

/*
 * The queue is first in, first out, and hands out one continuation at a time. The next
 * continuation is only handed out after the previous one was resumed and returned, or was
 * dropped. The kernel side keeps the queue in order and never skips its head.
 *
 * If programs take continuations out (see BPF_COMPUTE_DEQ), the queue is one of struct_ops
 * members, because the kernel has to see when a server returns: it calls the servers one
 * at a time. The verifier makes sure that a server holds one continuation at a time, and
 * that only the member itself and the functions it calls take one out. A continuation, a
 * callback and a global function cannot.
 *
 * An invocation cannot pass an ordered queue in line. At a node that suspends into an
 * ordered queue, a program can only suspend the invocation into an ordered queue or end it.
 */
#define BPF_COMPUTE_Q_ORDERED	BIT(0)
/*
 * The queue is a data structure of the program. The program parks the frame with
 * bpf_coro_park_xdp() or bpf_coro_park_syscall() and gets a pointer. It stores the pointer
 * in a map or an object with bpf_kptr_xchg(), takes it out again later, and calls it.
 *
 * The kernel cannot find invocations that are pending in such a queue. So it has no order
 * and no capacity, and only invocations with an unlimited lease can be parked in it. Its
 * context is the one that every program of its type resumes in, see bpf_compute_park_ctx().
 */
#define BPF_COMPUTE_Q_CUSTOM	BIT(1)
/*
 * The queue is served where code may sleep. Its continuations are verified as code that may
 * sleep, like a sleepable program. The context of the queue has BPF_COMPUTE_CTX_TASK and no
 * property of BPF_COMPUTE_CTX_ATOMIC. BPF_COMPUTE_CTX_TASK alone does not say this: it says
 * that a task runs the code, and a task cannot sleep everywhere.
 *
 * The kernel resumes a frame of such a queue with bpf_coro_run_sleepable(). A program calls
 * a continuation of such a queue only where it may sleep itself, outside a read section of
 * RCU.
 *
 * The destroy function of a frame does not sleep, in this queue as in every other. The
 * kernel runs it where it takes an invocation back.
 *
 * A BPF_COMPUTE_Q_CUSTOM queue cannot have this flag: the continuation of a parked frame
 * does not sleep.
 */
#define BPF_COMPUTE_Q_SLEEPS	BIT(2)

/* What a queue does with a new invocation when it is full, see @cap. */
enum bpf_compute_full {
	BPF_COMPUTE_DECLINE,	/* the kfunc declines and the invocation continues in line */
	/*
	 * The invocation becomes part of a pending one. Such a queue has one pending invocation
	 * for each object, like a socket to push, and its capacity counts for each object.
	 */
	BPF_COMPUTE_FOLD,
	BPF_COMPUTE_DROP_NEW,	/* the invocation ends the way the drop path ends it */
	/* The caller waits for room. The kfuncs that suspend into the queue are KF_SLEEPABLE. */
	BPF_COMPUTE_WAIT,
};

/*
 * How a pending invocation ends when the kernel takes it back, or when a program drops it.
 *
 * The kernel first runs the destroy function of the coroutine frame, unless it keeps the
 * frame in its host (see __coro_defer). The destroy function is code of the program. The
 * verifier makes it release everything that the frame holds, and it gives the invocation
 * back with an end kfunc. The kernel then finishes the object as the queue says here,
 * whichever end kfunc the destroy function called.
 *
 * The destroy function gets the invocation as it was when it was suspended: at the node
 * that the suspension left, holding what it held there, in the context of the queue. An
 * invocation that is taken back never took the edge. If the kernel has already acquired
 * or released what the edge says, it undoes that before it runs the destroy function.
 *
 * A program that holds a continuation of the queue can call the destroy function in place
 * of the resume function. That invocation took the edge. The destroy function gets it at
 * the target node of the edge, in the context of the queue, and the end kfunc that it calls
 * ends the invocation. The verifier checks the destroy function at each node at which it
 * can run, and at both if a program can call it and the kernel can run it. So the kernel
 * need not undo the edge for a continuation that a program took out and dropped.
 */
enum bpf_compute_drop {
	BPF_COMPUTE_COMPLETE,	/* the kernel runs the rest of the path itself */
	/*
	 * The kernel serves the object again without a program. This is the drop path of a
	 * service queue, which has one invocation pending per object (a socket to push, a
	 * NAPI to poll) and folds new requests into it.
	 */
	BPF_COMPUTE_HANDBACK,
	BPF_COMPUTE_ABANDON,	/* the kernel releases the resources and undoes the work */
};

/**
 * struct bpf_compute_queue - a place where suspended invocations of a path wait
 * @name: used in messages
 * @flags: BPF_COMPUTE_Q_*
 * @full: an enum bpf_compute_full
 * @drop: an enum bpf_compute_drop
 * @cap: the number of invocations that may be pending at the same time. 0 means no limit.
 *	A queue needs a limit if it takes invocations with a finite lease, because otherwise
 *	an unbounded number of invocations could be due at once. A queue can have several
 *	instances, which a key or an object names, like one for each thread that serves.
 *	The capacity counts for each instance. With BPF_COMPUTE_FOLD it counts for each
 *	object.
 * @ctx: the context in which the queue is served. Continuations are verified with this
 *	context. A program that resumes a continuation must run in a context that has it.
 * @type: the program type that resumes continuations, if a program does. This applies to
 *	queues with a @handle and to BPF_COMPUTE_Q_CUSTOM queues. The continuation is
 *	verified as code of that type. A queue that only the kernel resumes can set it too.
 *	The kernel then resumes the continuations, and runs the destroy functions, where
 *	programs of that type run. This cannot be BPF_PROG_TYPE_STRUCT_OPS, because each
 *	struct_ops has kfuncs of its own. If such a queue leaves it as
 *	BPF_PROG_TYPE_UNSPEC, the type comes from the host of the frame or from the
 *	suspending code (see __coro_defer and __coro_suspend in
 *	Documentation/bpf/kfuncs.rst).
 * @handle: the name of the struct that represents a continuation taken out of this queue.
 *	A BPF_COMPUTE_DEQ kfunc returns a pointer to it. NULL if programs do not take
 *	continuations out of this queue.
 * @levels: the number of levels of the queue. 0 if it has none. The kfunc that suspends
 *	takes a key below this number, and a continuation with a lower key leaves the queue
 *	first. An ordered queue is first in, first out within a level, and its head is the
 *	first continuation of the lowest level that has one. The capacity counts all levels
 *	together. The subsystem keeps the levels, and does not queue an invocation whose
 *	key is out of range.
 */
struct bpf_compute_queue {
	const char *name;
	u8 flags;
	u8 full;
	u8 drop;
	u8 levels;
	u32 cap;
	u32 ctx;
	enum bpf_prog_type type;
	const char *handle;
};

enum bpf_compute_edge_kind {
	/* The kfunc runs an operation. The invocation moves from @from to @to. */
	BPF_COMPUTE_OP,
	/* The kfunc gives the invocation back to the kernel at @from. It is KF_RELEASE. */
	BPF_COMPUTE_END,
	/*
	 * The kfunc suspends the invocation at @from into @queue. It is KF_CORO_ENQ and takes
	 * the coroutine frame that holds the invocation in a __coro_suspend, __coro_defer or
	 * __coro_offer argument. A kfunc always suspends into the same queue.
	 *
	 * The continuation starts with the invocation at @to, in the context of @queue. If
	 * the edge acquires or releases resources, the kernel does that when it serves the
	 * queue, before it resumes the continuation. The destroy function of the frame
	 * starts with the invocation at @from where the kernel runs it, and at @to where a
	 * program that holds the continuation calls it, see enum bpf_compute_drop.
	 */
	BPF_COMPUTE_ENQ,
	/*
	 * Like BPF_COMPUTE_ENQ, but for a BPF_COMPUTE_Q_CUSTOM @queue. The edge has no kfunc
	 * of its own. The program parks the frame with the park kfunc for the program type
	 * of the queue. The destroy function of a parked frame starts with the invocation at
	 * @to like the resume function: a program calls it, or the kernel does when the
	 * program goes, and the edge acquires and releases nothing.
	 */
	BPF_COMPUTE_PARK,
	/*
	 * The kfunc takes a pending continuation out of @queue and gives it to the program.
	 * It is KF_CORO_DEQ | KF_ACQUIRE | KF_RET_NULL and returns a pointer to the handle of
	 * the queue. The program must call the continuation or pass it to a
	 * BPF_COMPUTE_DROP kfunc before its own invocation ends.
	 */
	BPF_COMPUTE_DEQ,
	/*
	 * The kfunc takes back a handle of @queue. The kernel then ends the continuation by
	 * the drop path of the queue. It is KF_RELEASE.
	 */
	BPF_COMPUTE_DROP,
	/*
	 * The kfunc returns a new invocation at @to, which holds @acq. It is KF_ACQUIRE, and
	 * KF_RET_NULL if it can fail. @from is BPF_COMPUTE_NONE. A program that is no
	 * struct_ops member gets its invocation this way, and any program can make a request
	 * of a path with it.
	 *
	 * The invocation enters the path in the code that calls the kfunc: on its CPU, in its
	 * address space, and inside the call that this code runs in.
	 */
	BPF_COMPUTE_OPEN,
};

/*
 * For an end: the invocation ends for good, so the remaining work of the path is not done.
 * A packet drop is an example. When a cancelled program has to give an invocation back,
 * the kernel prefers an end without this flag.
 */
#define BPF_COMPUTE_E_ABANDON	BIT(0)
/*
 * The kernel runs the edge once for every invocation that waits for it, not once per
 * invocation. A flush is an example. For a suspension, and for an operation that only the
 * kernel runs.
 */
#define BPF_COMPUTE_E_BATCHED	BIT(1)
/*
 * The kfunc may decline. It returns true if it took the edge. If it returns false, the
 * invocation stays at @from unchanged. A suspension that may decline takes its frame in a
 * __coro_offer argument. An operation that may decline returns bool.
 */
#define BPF_COMPUTE_E_DECLINES	BIT(2)

/**
 * struct bpf_compute_edge - a step that an invocation can take
 * @kfunc: the name of the kfunc. NULL for an operation that only the kernel runs. Such an
 *	edge is listed so that the graph knows which resources it acquires and releases.
 *	Also NULL for BPF_COMPUTE_PARK.
 * @kind: an enum bpf_compute_edge_kind
 * @from: the node the invocation must be at, or BPF_COMPUTE_ANY. BPF_COMPUTE_NONE for
 *	BPF_COMPUTE_OPEN, whose invocation is new.
 * @to: the node the invocation is at afterwards. BPF_COMPUTE_ANY if @from is BPF_COMPUTE_ANY.
 * @queue: for BPF_COMPUTE_ENQ, _PARK, _DEQ and _DROP, the index of the queue in the path
 * @flags: BPF_COMPUTE_E_*
 * @ctx: the context properties that the kfunc requires from its caller. The properties
 *	that the resources of the edge require are added to these, so there is no need to
 *	repeat them here. See bpf_compute_edge_ctx().
 * @acq: the resources that the edge acquires, one bit per index in the path's resources
 * @rel: the resources that the edge releases. The invocation must hold them at @from.
 */
struct bpf_compute_edge {
	const char *kfunc;
	u8 kind;
	u8 from;
	u8 to;
	u8 queue;
	u8 flags;
	u32 ctx;
	u32 acq;
	u32 rel;
};

/**
 * struct bpf_compute_entry - a struct_ops member that the kernel calls on a path
 * @ops: the name of the struct_ops
 * @member: the name of the struct_ops member
 * @node: the node the invocation is at when the kernel calls the member with it. The
 *	invocation is the member's __ref argument of type pointer to @obj. There must be
 *	exactly one such argument.
 *	BPF_COMPUTE_NONE if the member gets no invocation. The kernel calls such a member to
 *	serve a queue, for example from a worker, or to let it open its invocations, and
 *	the entry only declares the context of that call.
 * @opener: the member gets no invocation and opens its own with a BPF_COMPUTE_OPEN kfunc of
 *	the path, which must have one. Only such a member can state properties of
 *	BPF_COMPUTE_CTX_INVOCATION without an invocation: they hold for every invocation
 *	that its code opens. Nothing checks that a marked member is no server of a queue,
 *	because a server gets no invocation either: the subsystem marks no server, and
 *	writes one with BPF_COMPUTE_SERVER().
 * @ctx: the context of the call
 *
 * A struct_ops member can be listed by one path only.
 */
struct bpf_compute_entry {
	const char *ops;
	const char *member;
	u8 node;
	bool opener;
	u32 ctx;
};

/**
 * struct bpf_compute_spawn - an invocation of this path opens invocations of another path
 * @child: the name of the path of the children. It must already be registered.
 * @kfunc: the kfunc of the operation that opens the children. NULL if only the kernel runs
 *	that operation. Then @from and @to name it.
 * @from: without @kfunc, the node that the operation of the kernel starts at
 * @to: without @kfunc, the node that it leads to
 * @borrows: the resources of this path that the children use, one bit each. The child path
 *	must have a resource with the same name, keep and context that is marked @borrowed.
 *
 * The kernel opens the children inside one operation of the opener's path, and the spawn
 * names it. The opener holds every resource in @borrows before that operation or after it.
 * Nothing else opens an invocation of the child path: the path has no BPF_COMPUTE_OPEN, and
 * no other spawn names it.
 *
 * The opener may have children for as long as it holds every resource in @borrows. The
 * edge that releases one of them is the join: the kernel waits there until every child has
 * ended. An opener that lends nothing does not wait for its children.
 *
 * An end at a node that holds a lent resource releases it, so it is a join too. The graph
 * has a join for each resource in @borrows. The operation that opens the children is the
 * join if it releases what it lends: the children have ended when it returns.
 *
 * The lease of a borrowed resource runs from the join. A child may wait in a queue while
 * its opener does other work, and that time does not count. Once the opener is at the join,
 * a child may stay pending for the keep of the resource. Then the kernel takes it back.
 */
struct bpf_compute_spawn {
	const char *child;
	const char *kfunc;
	u8 from;
	u8 to;
	u32 borrows;
};

/**
 * struct bpf_computation_graph - the computation graph of a path
 * @name: used in messages, and by struct bpf_compute_spawn to name a child path
 * @owner: the module that has the kfuncs and the struct_ops. NULL for the kernel.
 * @obj: the name of the struct that an invocation is a reference to
 * @held: the resources an invocation holds at node 0, where the path starts, one bit each
 * @nodes: the names of the nodes
 * @capability: the capability that the path asks of whoever loads a program that takes part
 *	in it, like CAP_NET_ADMIN. The loader has it in the initial user namespace, and a BPF
 *	token does not stand for it. 0 if the path asks for nothing beyond what the load of
 *	the program needs: CAP_CHOWN, which is 0, is no capability of a path.
 *
 *	A program takes part in the path if it is an entry or a server of the path, or calls
 *	a kfunc that is an edge of it or that @kfuncs lists. So does a program that is bound
 *	to such a program, and an extension of one. The verifier refuses the load of each
 *	without the capability, so the path has no check of its own: no filter on its kfuncs,
 *	and no capable() where its struct_ops is registered.
 * @info: data derived at registration, see kernel/bpf/computation_graph.c
 * @kfuncs: the names of the kfuncs of the path that take no invocation from a program and
 *	give it none, so that they are no edges: the turn of an executor, say, in which the
 *	kernel serves a queue. A program that calls one takes part in the path, like a
 *	program that calls an edge. The graph says nothing else about such a kfunc: a program
 *	calls it at any node, and the kfunc states what it needs of its caller with its
 *	flags, like a kfunc of no path.
 * @key: the static key of the path, set with BPF_COMPUTE_KEY(), or NULL. The key is on
 *	while a program that takes part in the path is loaded, so the subsystem tests it in
 *	front of the hooks of the path, see DEFINE_BPF_COMPUTE_KEY().
 */
struct bpf_computation_graph {
	const char *name;
	struct module *owner;
	const char *obj;
	u32 held;
	const struct bpf_compute_resource *res;
	const char * const *nodes;
	const struct bpf_compute_queue *queues;
	const struct bpf_compute_edge *edges;
	const struct bpf_compute_entry *entries;
	const struct bpf_compute_spawn *spawns;
	u8 nr_res;
	u8 nr_nodes;
	u8 nr_queues;
	u8 nr_edges;
	u8 nr_entries;
	u8 nr_spawns;
	u8 capability;
	u8 nr_kfuncs;
	struct bpf_computation_graph_info *info;
	const char * const *kfuncs;
	struct static_key_false *key;
};

/*
 * Constructor macros.
 *
 * A graph can be written with plain initializers. Registration checks the whole graph (see
 * bpf_computation_graph_check()), and so does the lint that runs during the build. The macros
 * below make a table easier to read and add a few compile-time checks. Each macro takes
 * the fields that its kind always needs as arguments. The other fields follow as
 * designated initializers, for example:
 *
 *	BPF_COMPUTE_ENQ("bpf_foo_offload", N_READY, N_DONE, Q_WORKER,
 *			.ctx = BPF_COMPUTE_CTX_TASK, .flags = BPF_COMPUTE_E_DECLINES),
 */
#define __BPF_COMPUTE_BAD(cond)	BUILD_BUG_ON_ZERO(cond)

/* Optional: .borrowed = true for a resource that the opener holds. */
#define BPF_COMPUTE_RESOURCE(_name, _keep_ns, ...)				\
	{ .name = _name, .keep_ns = _keep_ns, ##__VA_ARGS__ }

/* A queue that only the kernel resumes. Optional: .flags, .cap, .full, .drop, .type, .levels. */
#define BPF_COMPUTE_KERNEL_QUEUE(_name, _ctx, ...)				\
	{ .name = _name, .ctx = _ctx, ##__VA_ARGS__ }

/*
 * A queue that programs of type @_type take continuations out of. A continuation is a
 * pointer to struct @_handle. Optional: .flags, .cap, .full, .drop, .levels.
 */
#define BPF_COMPUTE_PROG_QUEUE(_name, _ctx, _type, _handle, ...)		\
	{									\
		.name = _name,							\
		.ctx = (_ctx) + __BPF_COMPUTE_BAD((_ctx) & BPF_COMPUTE_CTX_INVOCATION), \
		.type = (_type) + __BPF_COMPUTE_BAD((_type) == BPF_PROG_TYPE_UNSPEC), \
		.handle = _handle,						\
		##__VA_ARGS__							\
	}

/* A queue that is a data structure of the program. A program of type @_type resumes. */
#define BPF_COMPUTE_CUSTOM_QUEUE(_name, _type)					\
	{									\
		.name = _name,							\
		.flags = BPF_COMPUTE_Q_CUSTOM +					\
			 __BPF_COMPUTE_BAD((_type) != BPF_PROG_TYPE_XDP &&	\
					   (_type) != BPF_PROG_TYPE_SYSCALL),	\
		.type = _type,							\
	}

/* An edge from every node cannot move the invocation. */
#define __BPF_COMPUTE_MOVE_BAD(_from, _to)					\
	__BPF_COMPUTE_BAD(((_from) == BPF_COMPUTE_ANY) != ((_to) == BPF_COMPUTE_ANY))

/*
 * An operation. Pass NULL as @_kfunc for an operation that only the kernel runs.
 * Optional: .ctx, .acq, .rel, .flags.
 */
#define BPF_COMPUTE_OP(_kfunc, _from, _to, ...)					\
	{									\
		.kfunc = _kfunc,						\
		.kind = BPF_COMPUTE_OP,						\
		.from = (_from) + __BPF_COMPUTE_MOVE_BAD(_from, _to),		\
		.to = _to,							\
		##__VA_ARGS__							\
	}

/* A kfunc that only looks at an invocation. It can be called at every node. Optional: .ctx. */
#define BPF_COMPUTE_READ(_kfunc, ...)						\
	BPF_COMPUTE_OP(_kfunc, BPF_COMPUTE_ANY, BPF_COMPUTE_ANY, ##__VA_ARGS__)

/* An end. @_from can be BPF_COMPUTE_ANY. Optional: .ctx, .flags = BPF_COMPUTE_E_ABANDON. */
#define BPF_COMPUTE_END(_kfunc, _from, ...)					\
	{									\
		.kfunc = _kfunc,						\
		.kind = BPF_COMPUTE_END,					\
		.from = _from,							\
		.to = BPF_COMPUTE_NONE,						\
		##__VA_ARGS__							\
	}

/* A suspension. Optional: .ctx, .acq, .rel, .flags. */
#define BPF_COMPUTE_ENQ(_kfunc, _from, _to, _queue, ...)			\
	{									\
		.kfunc = _kfunc,						\
		.kind = BPF_COMPUTE_ENQ,					\
		.from = (_from) + __BPF_COMPUTE_BAD((_from) >= BPF_COMPUTE_ANY) + \
			__BPF_COMPUTE_BAD((_to) >= BPF_COMPUTE_ANY),		\
		.to = _to,							\
		.queue = _queue,						\
		##__VA_ARGS__							\
	}

/* The program parks the invocation at @_from in its own queue and resumes it at @_to. */
#define BPF_COMPUTE_PARK(_from, _to, _queue)					\
	{									\
		.kind = BPF_COMPUTE_PARK,					\
		.from = (_from) + __BPF_COMPUTE_BAD((_from) >= BPF_COMPUTE_ANY) + \
			__BPF_COMPUTE_BAD((_to) >= BPF_COMPUTE_ANY),		\
		.to = _to,							\
		.queue = _queue,						\
	}

/* Optional: .ctx. */
#define BPF_COMPUTE_DEQ(_kfunc, _queue, ...)					\
	{									\
		.kfunc = _kfunc,						\
		.kind = BPF_COMPUTE_DEQ,					\
		.from = BPF_COMPUTE_ANY,					\
		.to = BPF_COMPUTE_ANY,						\
		.queue = _queue,						\
		##__VA_ARGS__							\
	}

/* Optional: .ctx. */
#define BPF_COMPUTE_DROP(_kfunc, _queue, ...)					\
	{									\
		.kfunc = _kfunc,						\
		.kind = BPF_COMPUTE_DROP,					\
		.from = BPF_COMPUTE_ANY,					\
		.to = BPF_COMPUTE_ANY,						\
		.queue = _queue,						\
		##__VA_ARGS__							\
	}

/* A kfunc that returns a new invocation at @_to. Optional: .ctx, .acq. */
#define BPF_COMPUTE_OPEN(_kfunc, _to, ...)					\
	{									\
		.kfunc = _kfunc,						\
		.kind = BPF_COMPUTE_OPEN,					\
		.from = BPF_COMPUTE_NONE,					\
		.to = (_to) + __BPF_COMPUTE_BAD((_to) >= BPF_COMPUTE_ANY),	\
		##__VA_ARGS__							\
	}

/* The kernel calls @_ops.@_member with an invocation at @_node, in context @_ctx. */
#define BPF_COMPUTE_ENTRY(_ops, _member, _node, _ctx)				\
	{									\
		.ops = _ops,							\
		.member = _member,						\
		.node = (_node) + __BPF_COMPUTE_BAD((_node) >= BPF_COMPUTE_ANY), \
		.ctx = _ctx,							\
	}

/* The kernel calls @_ops.@_member without an invocation, in context @_ctx, to serve a queue. */
#define BPF_COMPUTE_SERVER(_ops, _member, _ctx)					\
	{									\
		.ops = _ops,							\
		.member = _member,						\
		.node = BPF_COMPUTE_NONE,					\
		.ctx = (_ctx) + __BPF_COMPUTE_BAD((_ctx) & BPF_COMPUTE_CTX_INVOCATION), \
	}

/*
 * The kernel calls @_ops.@_member without an invocation, in context @_ctx, and the code
 * opens its invocations with a BPF_COMPUTE_OPEN kfunc of the path. @_ctx can have the
 * properties of BPF_COMPUTE_CTX_INVOCATION, which then hold for every invocation that the
 * code opens. The path must have an open. The entry is marked, so that no other member of
 * the path can state these properties without an invocation.
 */
#define BPF_COMPUTE_OPENER(_ops, _member, _ctx)					\
	{									\
		.ops = _ops,							\
		.member = _member,						\
		.node = BPF_COMPUTE_NONE,					\
		.opener = true,							\
		.ctx = _ctx,							\
	}

/* The operation @_kfunc opens the invocations of the path @_child. Optional: .borrows. */
#define BPF_COMPUTE_SPAWN(_child, _kfunc, ...)					\
	{ .child = _child, .kfunc = _kfunc, ##__VA_ARGS__ }

/* As BPF_COMPUTE_SPAWN(), for the operation from @_from to @_to that only the kernel runs. */
#define BPF_COMPUTE_KERNEL_SPAWN(_child, _from, _to, ...)			\
	{									\
		.child = _child,						\
		.from = (_from) + __BPF_COMPUTE_BAD((_from) >= BPF_COMPUTE_ANY) + \
			__BPF_COMPUTE_BAD((_to) >= BPF_COMPUTE_ANY),		\
		.to = _to,							\
		##__VA_ARGS__							\
	}

/* These set a table of struct bpf_computation_graph together with its length. */
#define __BPF_COMPUTE_TABLE(_field, _array, _max)				\
	._field = _array,							\
	.nr_##_field = ARRAY_SIZE(_array) + __BPF_COMPUTE_BAD(ARRAY_SIZE(_array) > (_max))
#define BPF_COMPUTE_RESOURCES(_array)	__BPF_COMPUTE_TABLE(res, _array, BPF_COMPUTE_MAX_RES)
#define BPF_COMPUTE_NODES(_array)	__BPF_COMPUTE_TABLE(nodes, _array, BPF_COMPUTE_MAX_NODES)
#define BPF_COMPUTE_QUEUES(_array)	__BPF_COMPUTE_TABLE(queues, _array, BPF_COMPUTE_MAX_QUEUES)
#define BPF_COMPUTE_EDGES(_array)	__BPF_COMPUTE_TABLE(edges, _array, BPF_COMPUTE_MAX_EDGES)
#define BPF_COMPUTE_ENTRIES(_array)	__BPF_COMPUTE_TABLE(entries, _array, BPF_COMPUTE_MAX_ENTRIES)
#define BPF_COMPUTE_SPAWNS(_array)	__BPF_COMPUTE_TABLE(spawns, _array, BPF_COMPUTE_MAX_SPAWNS)
#define BPF_COMPUTE_KFUNCS(_array)	__BPF_COMPUTE_TABLE(kfuncs, _array, BPF_COMPUTE_MAX_KFUNCS)

/*
 * The static key of a path. A path that no program takes part in should cost nothing, so the
 * subsystem tests the key in front of the hooks of the path:
 *
 *	if (bpf_compute_path_active(foo))
 *		foo_serve(...);
 *
 * The key of the path "foo" is bpf_compute_foo_key, a struct static_key_false. The subsystem
 * defines it once with DEFINE_BPF_COMPUTE_KEY(foo), beside the graph or where the hooks are,
 * and declares it for its other files with DECLARE_BPF_COMPUTE_KEY(foo). The graph names it
 * with BPF_COMPUTE_KEY(foo), and the key is then the core's to switch.
 *
 * The core counts the loaded programs that take part in the path by themselves: an entry or
 * a server, and a program that calls a kfunc that is an edge or that the graph lists. The
 * key is on while there is one. A program counts from the moment the verifier sees that it
 * takes part until it is freed, also if its load fails. A program that is bound to such a
 * program, and an extension of one, hold that program, so they are not counted.
 *
 * A module defines the key of its graph like its other data. If built-in code tests the key
 * of a graph that a module owns, the built-in code defines the key and exports it. When the
 * graph is unregistered, the key is off again, and a program that is not freed yet no longer
 * counts.
 *
 * The build host has no static keys. There the macros define nothing and the graph has no
 * key, so a header of a graph can use them.
 */
#ifdef __KERNEL__
#define DEFINE_BPF_COMPUTE_KEY(_path)	DEFINE_STATIC_KEY_FALSE(bpf_compute_##_path##_key)
#define DECLARE_BPF_COMPUTE_KEY(_path)	DECLARE_STATIC_KEY_FALSE(bpf_compute_##_path##_key)
#define BPF_COMPUTE_KEY(_path)		.key = &bpf_compute_##_path##_key
#define bpf_compute_path_active(_path)	static_branch_unlikely(&bpf_compute_##_path##_key)
#else
#define DEFINE_BPF_COMPUTE_KEY(_path)	struct static_key_false
#define DECLARE_BPF_COMPUTE_KEY(_path)	struct static_key_false
#define BPF_COMPUTE_KEY(_path)		.key = NULL
#endif

/**
 * struct bpf_compute_derived - data derived from a graph
 * @held: the resources an invocation holds at each node, one bit per resource
 * @lease: how long an invocation may stay pending at each node. This is the smallest
 *	@keep_ns of the resources held there, or BPF_COMPUTE_KEEP_INF if none of them has
 *	a limit.
 * @boundaries: the nodes that a suspension leaves, one bit per node
 * @prog_nodes: the nodes at which a program can hold an invocation, one bit per node
 */
struct bpf_compute_derived {
	u32 held[BPF_COMPUTE_MAX_NODES];
	u64 lease[BPF_COMPUTE_MAX_NODES];
	u32 boundaries;
	u32 prog_nodes;
};

/* Return the context properties that the resources in @res require together. */
static inline u32 bpf_compute_res_ctx(const struct bpf_computation_graph *g, u32 res)
{
	u32 i, ctx = 0;

	for (i = 0; i < g->nr_res; i++)
		if (res & BIT(i))
			ctx |= g->res[i].ctx;
	return ctx;
}

/*
 * Return the context that the caller of edge @e needs when the invocation is at @node. This
 * is the context of the edge, plus the context of the resources that the caller handles:
 *
 * - An operation acquires and releases resources in the context of its caller.
 * - An end hands everything that the invocation holds at @node to the kernel.
 * - A suspension hands the invocation to the queue. The kernel acquires and releases the
 *   resources of the edge later, in the context of the queue, which must provide for them.
 * - An open hands a new invocation to its caller, with the resources that the edge acquires.
 */
static inline u32 bpf_compute_edge_ctx(const struct bpf_computation_graph *g,
				       const struct bpf_compute_derived *d,
				       const struct bpf_compute_edge *e, u8 node)
{
	switch (e->kind) {
	case BPF_COMPUTE_OP:
		return e->ctx | bpf_compute_res_ctx(g, e->acq | e->rel);
	case BPF_COMPUTE_END:
		return e->ctx | bpf_compute_res_ctx(g, d->held[node]);
	case BPF_COMPUTE_OPEN:
		return e->ctx | bpf_compute_res_ctx(g, e->acq);
	default:
		return e->ctx;
	}
}

/**
 * struct bpf_compute_check_ops - callbacks of bpf_computation_graph_check()
 * @find: return the graph of the path called @name, or NULL if there is none. The graph
 *	has been checked already. This is used for the children of a struct
 *	bpf_compute_spawn.
 * @report: report a problem with @g
 * @next: return the graph after @prev among those that have been checked already, or the
 *	first of them if @prev is NULL. NULL after the last. This is used to find another
 *	path that opens the same children.
 * @arg: passed to every callback
 */
struct bpf_compute_check_ops {
	const struct bpf_computation_graph *(*find)(void *arg, const char *name);
	void (*report)(void *arg, const struct bpf_computation_graph *g, const char *fmt, ...);
	const struct bpf_computation_graph *(*next)(void *arg,
						    const struct bpf_computation_graph *prev);
	void *arg;
};

/*
 * Check every rule of @g that does not need BTF, and fill in @d. The rules are listed in
 * kernel/bpf/computation_graph_check.c. That file has no kernel dependencies. Registration
 * runs it, and the build runs it too (see kernel/bpf/computation_graph_lint.c), so a graph
 * that would fail to register already fails the build.
 *
 * Returns 0, or -EINVAL after reporting every problem that was found.
 */
int bpf_computation_graph_check(const struct bpf_computation_graph *g,
				struct bpf_compute_derived *d,
				const struct bpf_compute_check_ops *ops);

#ifdef __KERNEL__

#ifdef CONFIG_BPF_SYSCALL
int bpf_computation_graph_register(struct bpf_computation_graph *g);
void bpf_computation_graph_unregister(struct bpf_computation_graph *g);
u64 bpf_computation_graph_lease(const struct bpf_computation_graph *g, u8 node);
u32 bpf_computation_graph_held(const struct bpf_computation_graph *g, u8 node);
#else
static inline int bpf_computation_graph_register(struct bpf_computation_graph *g)
{
	return -EOPNOTSUPP;
}

static inline void bpf_computation_graph_unregister(struct bpf_computation_graph *g)
{
}
#endif

/*
 * The functions below are for the verifier.
 *
 * The verifier identifies a path by a small number: 1 plus the index of the path among the
 * registered paths. 0 means no path. The number fits in one byte of a reference.
 *
 * A path stays registered while a program that was verified against it is loaded. Such a
 * program holds the BTF that has the kfuncs of the path, and with it the module that
 * registered the path.
 */
const struct bpf_computation_graph *bpf_compute_path(u8 path);
const struct bpf_compute_derived *bpf_compute_derived(u8 path);
/* Return the path that has @kfunc as an edge and set *@kind to the kind of its edges. 0 if none. */
u8 bpf_compute_of_kfunc(const struct btf *btf, u32 kfunc, u8 *kind);
/* Return the path that lists @kfunc as one that takes no invocation, see @kfuncs. 0 if none. */
u8 bpf_compute_of_listed_kfunc(const struct btf *btf, u32 kfunc);
/*
 * Count a program that takes part in @path for the key of the path, see
 * DEFINE_BPF_COMPUTE_KEY(). bpf_compute_progs_put() gives up the paths of a program that is
 * freed, one bit each: bit n - 1 for path n. Both may sleep.
 */
void bpf_compute_prog_get(u8 path);
void bpf_compute_progs_put(u32 paths);
/* Return the edge of @kfunc from @node, or NULL if the kfunc has no edge from there. */
const struct bpf_compute_edge *bpf_compute_step(u8 path, const struct btf *btf, u32 kfunc,
						u8 node);
/* Return the edge of a BPF_COMPUTE_DEQ, _DROP or _OPEN kfunc. Such a kfunc has one edge. */
const struct bpf_compute_edge *bpf_compute_edge_of(u8 path, const struct btf *btf, u32 kfunc);
/* Return the queue of a BPF_COMPUTE_ENQ kfunc. Such a kfunc has one queue. */
const struct bpf_compute_queue *bpf_compute_enq_queue(const struct btf *btf, u32 kfunc);
/* Return the BPF_COMPUTE_PARK edge from @node into a queue for programs of @type. */
const struct bpf_compute_edge *bpf_compute_park(u8 path, u8 node, enum bpf_prog_type type);
/* Return the path that lists member @member of the struct_ops @ops, and its entry. 0 if none. */
u8 bpf_compute_find_entry(const struct btf *btf, u32 ops, u32 member,
			  const struct bpf_compute_entry **entry);
/* Return the path and the queue that use struct @btf_id as their handle. 0 if none. */
u8 bpf_compute_handle(const struct btf *btf, u32 btf_id, u8 *queue);
bool bpf_compute_is_obj(u8 path, const struct btf *btf, u32 btf_id);
/* Return the BPF_COMPUTE_END kfunc that a landing pad calls at @node in context @ctx. */
int bpf_compute_end_kfunc(u8 path, u8 node, u32 ctx, const struct btf **btf);
/* Return the BPF_COMPUTE_DROP kfunc that a landing pad calls for a handle of @queue. */
int bpf_compute_drop_kfunc(u8 path, u8 queue, u32 ctx, const struct btf **btf);
const char *bpf_compute_node_name(u8 path, u8 node);
const char *bpf_compute_ctx_str(u32 ctx, char *buf, size_t len);

#endif /* __KERNEL__ */

#endif /* _LINUX_BPF_COMPUTATION_GRAPH_H */
