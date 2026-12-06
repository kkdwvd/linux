// SPDX-License-Identifier: GPL-2.0
/*
 * Consistency checks for a computation graph.
 *
 * This file checks every rule of a struct bpf_computation_graph that can be checked without the
 * kernel, and derives the resources that an invocation holds at each node.
 * bpf_computation_graph_register() runs it. The build also runs it on the graphs of the tree
 * (see computation_graph_lint.c), which compiles this file for the host. For that reason the
 * file only uses <linux/bpf_computation_graph.h> and gets everything else from its caller
 * through struct bpf_compute_check_ops. Names of kfuncs, types and struct_ops are checked
 * against BTF later, at registration (see computation_graph.c).
 *
 * The rules, and the reason for each:
 *
 * 1. Resources depend only on the node. Every route to a node must leave the invocation
 *    holding the same resources. An edge can only release a resource that is held, and can
 *    only acquire one that is not held. The verifier can then tell what a program holds
 *    from the node alone, and a loop in the graph cannot leak a resource. An open is a
 *    route too: it brings a new invocation to its node with what the edge acquires.
 *
 * 2. Resources and context. A resource can require context properties. An entry at a node
 *    that holds the resource must provide them, and so must a queue that takes an
 *    invocation holding it. The verifier requires them from the caller of an operation that
 *    acquires or releases the resource, of an end at a node that holds it, and of an open
 *    that acquires it (see bpf_compute_edge_ctx()). With BPF_COMPUTE_CTX_SELF this keeps a
 *    resource of the entering task with that task.
 *
 * 3. Leases. An invocation can only be suspended at a node where everything it holds may
 *    wait (keep > 0). If the lease there is finite, the queue needs a capacity, so that the
 *    number of invocations that become due together is bounded. The capacity counts for
 *    each instance of a queue, and for each object if the queue folds. A program can only
 *    park an invocation with an unlimited lease, because the kernel cannot take it back
 *    from a data structure of the program.
 *
 * 4. Some properties describe one invocation (BPF_COMPUTE_CTX_INVOCATION): the CPU and the
 *    address space that it entered with, and that the call which brought it in still
 *    runs. Only an entry that gets the invocation and a queue that the kernel serves can
 *    provide them. A queue that programs resume cannot, and neither can a server: the
 *    verifier tracks the context of code, and such code would have the property for one
 *    invocation and act on another. One member that gets no invocation can provide them:
 *    an opener, which its entry marks. The properties describe the invocations that its
 *    code opens, which enter the path inside the call that the code runs in. Its code has
 *    no other invocation in line, because a continuation that it calls is code of its
 *    queue. So an opener gets no invocation, and its path has an open. The mark is in the
 *    entry and not in the path: a server of the same path does not get the properties.
 *
 * 5. Full queues. If a queue declines new invocations when it is full, the kfuncs that
 *    suspend into it must be able to decline. If it makes the caller wait, those kfuncs
 *    must be called in task context, and the verifier requires them to be KF_SLEEPABLE.
 *
 * 6. A program can always give back what it holds. Every node at which a program can hold
 *    an invocation has an end. Every queue with a handle has a kfunc that takes a
 *    continuation out and a kfunc that drops it. The landing pad of a cancelled program
 *    relies on this.
 *
 * 7. Borrowing. A child path borrows a resource under the same name, with the same keep
 *    and context, as its opener lends it. An edge of the opener releases each resource
 *    that it lends, or ends the invocation at a node that holds it. That edge is the join,
 *    where the kernel waits for the children. Without it nothing says when the children
 *    have to be done. A spawn names the operation of the opener inside which the kernel
 *    opens the children, and the opener holds what it lends before that operation or after
 *    it: a child starts with what it borrows. Nothing else opens the child path. It has no
 *    open, and one spawn names it. So the graph of the opener says where every child comes
 *    from, and whose join waits for it.
 *
 * 8. Order. An invocation cannot pass an ordered queue in line. At a node that suspends
 *    into an ordered queue, the only edges that a program can take are suspensions into
 *    ordered queues and ends. An end gives the invocation to the kernel, which keeps the
 *    order itself. An ordered queue that programs resume is one of struct_ops members:
 *    the kernel calls its servers one at a time, and it has to see when a server returns.
 *
 * 9. Sleeping. A queue whose continuations may sleep (BPF_COMPUTE_Q_SLEEPS) is served in a
 *    task, in a context with no atomic property. The verifier lets such a continuation
 *    call what sleeps, so the queue has to promise a place where that is allowed. A queue
 *    of the program cannot have the flag, because a parked frame is also called where code
 *    cannot sleep.
 *
 * 10. The capability. A graph that states a capability names one that the kernel has. The
 *     verifier asks it of whoever loads a program that takes part in the path, and it keeps
 *     the capabilities of a program as one bit each.
 *
 * 11. Kfuncs that take no invocation. A graph can list kfuncs of its path that are no edges,
 *     and a program that calls one takes part in the path. Each is listed once, and none is
 *     an edge: an edge says what its kfunc does to an invocation, and the list says nothing.
 */
#ifdef __KERNEL__
#include <linux/bpf_computation_graph.h>
#include <linux/errno.h>
#include <linux/string.h>
#endif

struct compute_check {
	const struct bpf_computation_graph *g;
	struct bpf_compute_derived *d;
	const struct bpf_compute_check_ops *ops;
	u32 reached;	/* nodes whose resources are known, one bit per node */
	u32 borrowed;	/* borrowed resources, one bit per resource */
	int nerr;
};

#define compute_bad(c, fmt, ...)							\
	({										\
		(c)->ops->report((c)->ops->arg, (c)->g, fmt, ##__VA_ARGS__);		\
		(c)->nerr++;								\
	})

static const char *compute_kind_str(u8 kind)
{
	static const char * const str[] = {
		[BPF_COMPUTE_OP]	= "operation",
		[BPF_COMPUTE_END]	= "end",
		[BPF_COMPUTE_ENQ]	= "suspension",
		[BPF_COMPUTE_PARK]	= "park",
		[BPF_COMPUTE_DEQ]	= "dequeue",
		[BPF_COMPUTE_DROP]	= "drop",
		[BPF_COMPUTE_OPEN]	= "open",
	};

	return kind < ARRAY_SIZE(str) ? str[kind] : "edge";
}

static const char *compute_node_str(const struct bpf_computation_graph *g, u8 node)
{
	if (node == BPF_COMPUTE_ANY)
		return "any node";
	return node < g->nr_nodes ? g->nodes[node] : "no node";
}

/* The name to use for @e in a message. */
static const char *compute_edge_str(const struct bpf_compute_edge *e)
{
	return e->kfunc ?: (e->kind == BPF_COMPUTE_PARK ? "park" : "a kernel operation");
}

/* Does a kfunc of the path open an invocation? */
static bool compute_opens(const struct bpf_computation_graph *g)
{
	u32 i;

	for (i = 0; i < g->nr_edges; i++)
		if (g->edges[i].kind == BPF_COMPUTE_OPEN)
			return true;
	return false;
}

/* Does the edge move an invocation from one node to another? */
static bool compute_edge_moves(const struct bpf_compute_edge *e)
{
	return (e->kind == BPF_COMPUTE_OP || e->kind == BPF_COMPUTE_ENQ ||
		e->kind == BPF_COMPUTE_PARK) && e->from != BPF_COMPUTE_ANY;
}

static void compute_check_tables(struct compute_check *c)
{
	const struct bpf_computation_graph *g = c->g;
	u32 i, j;

	if (!g->obj)
		compute_bad(c, "the graph does not name the struct of an invocation");
	if (!g->nr_nodes || g->nr_nodes > BPF_COMPUTE_MAX_NODES)
		compute_bad(c, "the graph has %u nodes, the valid range is 1 to %u", g->nr_nodes,
			    BPF_COMPUTE_MAX_NODES);
	if (g->nr_res > BPF_COMPUTE_MAX_RES || g->nr_queues > BPF_COMPUTE_MAX_QUEUES ||
	    g->nr_edges > BPF_COMPUTE_MAX_EDGES || g->nr_entries > BPF_COMPUTE_MAX_ENTRIES ||
	    g->nr_spawns > BPF_COMPUTE_MAX_SPAWNS || g->nr_kfuncs > BPF_COMPUTE_MAX_KFUNCS)
		compute_bad(c, "a table of the graph is too long");
	if (c->nerr)
		return;
	if (g->held >> g->nr_res)
		compute_bad(c, "an invocation starts with a resource that the graph does not have");
	for (i = 0; i < g->nr_res; i++) {
		if (!g->res[i].name) {
			compute_bad(c, "resource %u has no name", i);
			continue;
		}
		for (j = 0; j < i; j++)
			if (g->res[j].name && !strcmp(g->res[i].name, g->res[j].name))
				compute_bad(c, "two resources are named %s", g->res[i].name);
		if (!g->res[i].borrowed)
			continue;
		c->borrowed |= BIT(i);
		/* The opener holds the resource for the whole life of the invocation. */
		if (!(g->held & BIT(i)))
			compute_bad(c, "resource %s is borrowed, so an invocation must start with it",
				    g->res[i].name);
	}
	for (i = 0; i < g->nr_nodes; i++) {
		if (!g->nodes[i]) {
			compute_bad(c, "node %u has no name", i);
			continue;
		}
		for (j = 0; j < i; j++)
			if (g->nodes[j] && !strcmp(g->nodes[i], g->nodes[j]))
				compute_bad(c, "two nodes are named %s", g->nodes[i]);
	}
	for (i = 0; i < g->nr_queues; i++) {
		if (!g->queues[i].name) {
			compute_bad(c, "queue %u has no name", i);
			continue;
		}
		for (j = 0; j < i; j++)
			if (g->queues[j].name && !strcmp(g->queues[i].name, g->queues[j].name))
				compute_bad(c, "two queues are named %s", g->queues[i].name);
	}
	/* Rule 10 */
	if (g->capability > CAP_LAST_CAP)
		compute_bad(c, "the graph states capability %u, and the last one is %u",
			    g->capability, CAP_LAST_CAP);
	/* Rule 11 */
	for (i = 0; i < g->nr_kfuncs; i++) {
		if (!g->kfuncs[i]) {
			compute_bad(c, "listed kfunc %u has no name", i);
			continue;
		}
		for (j = 0; j < i; j++)
			if (g->kfuncs[j] && !strcmp(g->kfuncs[i], g->kfuncs[j]))
				compute_bad(c, "kfunc %s is listed twice", g->kfuncs[i]);
		for (j = 0; j < g->nr_edges; j++)
			if (g->edges[j].kfunc && !strcmp(g->kfuncs[i], g->edges[j].kfunc))
				break;
		if (j < g->nr_edges)
			compute_bad(c, "kfunc %s is listed, and it is an edge", g->kfuncs[i]);
	}
}

static void compute_check_queues(struct compute_check *c)
{
	const struct bpf_computation_graph *g = c->g;
	const struct bpf_compute_queue *q;
	u32 i, j;

	for (i = 0, q = g->queues; i < g->nr_queues; i++, q++) {
		if (q->flags & ~(BPF_COMPUTE_Q_ORDERED | BPF_COMPUTE_Q_CUSTOM |
				 BPF_COMPUTE_Q_SLEEPS)) {
			compute_bad(c, "queue %s has unknown flags", q->name);
			continue;
		}
		if (q->full > BPF_COMPUTE_WAIT || q->drop > BPF_COMPUTE_ABANDON)
			compute_bad(c, "queue %s has an unknown full policy or drop path", q->name);
		if (q->flags & BPF_COMPUTE_Q_CUSTOM) {
			/* The kernel does not see what is in a queue of the program. */
			if ((q->flags & ~BPF_COMPUTE_Q_CUSTOM) || q->ctx || q->handle || q->cap ||
			    q->full || q->drop || q->levels)
				compute_bad(c, "queue %s belongs to the program, so it can only set a program type",
					    q->name);
			if (q->type != BPF_PROG_TYPE_XDP && q->type != BPF_PROG_TYPE_SYSCALL)
				compute_bad(c, "queue %s belongs to the program, so its type must be XDP or syscall",
					    q->name);
			continue;
		}
		/* Rule 9 */
		if ((q->flags & BPF_COMPUTE_Q_SLEEPS) &&
		    (!(q->ctx & BPF_COMPUTE_CTX_TASK) || (q->ctx & BPF_COMPUTE_CTX_ATOMIC)))
			compute_bad(c, "queue %s has continuations that sleep, so its context needs task and cannot have bh_off or net",
				    q->name);
		if (!q->handle) {
			/*
			 * The kernel resumes the continuations where programs of the type run.
			 * Each struct_ops has kfuncs of its own, so that type names no such place.
			 * A member that suspends keeps its own type if the queue states none.
			 */
			if (q->type == BPF_PROG_TYPE_STRUCT_OPS)
				compute_bad(c, "queue %s is resumed by the kernel, so its type cannot be struct_ops",
					    q->name);
			if (q->type >= __MAX_BPF_PROG_TYPE)
				compute_bad(c, "queue %s has an unknown program type", q->name);
			continue;
		}
		/* The verifier can verify a continuation as code of one of these types. */
		if (q->type != BPF_PROG_TYPE_XDP && q->type != BPF_PROG_TYPE_SYSCALL &&
		    q->type != BPF_PROG_TYPE_STRUCT_OPS)
			compute_bad(c, "queue %s has a handle, so its type must be XDP, syscall or struct_ops",
				    q->name);
		/* Rule 4: the program that takes a continuation out serves many invocations. */
		if (q->ctx & BPF_COMPUTE_CTX_INVOCATION)
			compute_bad(c, "queue %s is resumed by programs, so its context cannot have cpu, mm or self",
				    q->name);
		/* Rule 8: the kernel cannot see when an XDP or a syscall program is done. */
		if ((q->flags & BPF_COMPUTE_Q_ORDERED) && q->type != BPF_PROG_TYPE_STRUCT_OPS)
			compute_bad(c, "queue %s is ordered and resumed by programs, so its type must be struct_ops",
				    q->name);
		for (j = 0; j < i; j++)
			if (g->queues[j].handle && !strcmp(q->handle, g->queues[j].handle))
				compute_bad(c, "queues %s and %s use the same handle type",
					    g->queues[j].name, q->name);
	}
}

/* Check the fields of @e that can be checked without looking at other edges. */
static void compute_check_edge(struct compute_check *c, const struct bpf_compute_edge *e)
{
	const struct bpf_computation_graph *g = c->g;
	const char *name = compute_edge_str(e), *kind = compute_kind_str(e->kind);
	bool any = e->from == BPF_COMPUTE_ANY, queue = false, kfunc = true, moves = false;
	u32 flags = 0, res = e->acq | e->rel;
	const struct bpf_compute_queue *q;

	switch (e->kind) {
	case BPF_COMPUTE_OP:
		/* Rule: a batched edge is run by the kernel, see BPF_COMPUTE_E_BATCHED. */
		flags = BPF_COMPUTE_E_DECLINES | (e->kfunc ? 0 : BPF_COMPUTE_E_BATCHED);
		kfunc = false;
		moves = !any;
		if (any && (e->to != BPF_COMPUTE_ANY || res || e->flags || !e->kfunc)) {
			compute_bad(c, "%s %s applies at any node, so it can only read", kind, name);
			return;
		}
		break;
	case BPF_COMPUTE_END:
		flags = BPF_COMPUTE_E_ABANDON;
		if (e->to != BPF_COMPUTE_NONE || res)
			compute_bad(c, "%s %s must not name a target node or resources", kind, name);
		break;
	case BPF_COMPUTE_ENQ:
		flags = BPF_COMPUTE_E_BATCHED | BPF_COMPUTE_E_DECLINES;
		queue = true;
		moves = true;
		break;
	case BPF_COMPUTE_PARK:
		queue = true;
		kfunc = false;
		moves = true;
		/* The program parks and resumes the frame. The kernel runs nothing in between. */
		if (e->kfunc || res || e->ctx)
			compute_bad(c, "%s at %s must only name the two nodes and the queue", kind,
				    compute_node_str(g, e->from));
		break;
	case BPF_COMPUTE_DEQ:
	case BPF_COMPUTE_DROP:
		queue = true;
		if (!any || e->to != BPF_COMPUTE_ANY || res)
			compute_bad(c, "%s %s must not name a node or resources", kind, name);
		break;
	case BPF_COMPUTE_OPEN:
		kfunc = false;
		if (!e->kfunc)
			compute_bad(c, "an open has no kfunc");
		/* The invocation is new: it comes from no node and has nothing to release. */
		if (e->from != BPF_COMPUTE_NONE || e->rel)
			compute_bad(c, "%s %s must not name a source node or resources to release",
				    kind, name);
		if (e->to >= g->nr_nodes)
			compute_bad(c, "%s %s does not name a node of the graph", kind, name);
		break;
	default:
		compute_bad(c, "edge %s has an unknown kind", name);
		return;
	}
	if (kfunc && !e->kfunc)
		compute_bad(c, "a %s has no kfunc", kind);
	if (e->flags & ~flags)
		compute_bad(c, "%s %s has a flag that its kind does not allow", kind, name);
	if (moves && (any || e->from >= g->nr_nodes || e->to >= g->nr_nodes))
		compute_bad(c, "%s %s does not name two nodes of the graph", kind, name);
	if (e->kind == BPF_COMPUTE_END && !any && e->from >= g->nr_nodes)
		compute_bad(c, "%s %s does not name a node of the graph", kind, name);
	if (res >> g->nr_res)
		compute_bad(c, "%s %s names a resource that the graph does not have", kind, name);
	if (e->acq & e->rel)
		compute_bad(c, "%s %s acquires and releases the same resource", kind, name);
	if (res & c->borrowed)
		compute_bad(c, "%s %s acquires or releases a borrowed resource", kind, name);
	if (!queue)
		return;
	if (e->queue >= g->nr_queues) {
		compute_bad(c, "%s %s does not name a queue of the graph", kind, name);
		return;
	}
	q = &g->queues[e->queue];
	if (e->kind == BPF_COMPUTE_ENQ && (q->flags & BPF_COMPUTE_Q_CUSTOM))
		compute_bad(c, "%s %s uses queue %s, which belongs to the program: use a park edge",
			    kind, name, q->name);
	if (e->kind == BPF_COMPUTE_PARK && !(q->flags & BPF_COMPUTE_Q_CUSTOM))
		compute_bad(c, "park at %s uses queue %s, which belongs to the kernel",
			    compute_node_str(g, e->from), q->name);
	if ((e->kind == BPF_COMPUTE_DEQ || e->kind == BPF_COMPUTE_DROP) && !q->handle)
		compute_bad(c, "%s %s uses queue %s, which has no handle", kind, name, q->name);
}

/*
 * Check edges that share a kfunc. They must have the same kind and start at different
 * nodes, so that a call at a node matches exactly one edge. A kfunc that suspends must
 * always use the same queue: the verifier decides how to verify the continuation from the
 * kfunc alone.
 */
static void compute_check_kfuncs(struct compute_check *c)
{
	const struct bpf_computation_graph *g = c->g;
	const struct bpf_compute_edge *a, *b;
	u32 i, j;

	for (i = 0, a = g->edges; i < g->nr_edges; i++, a++) {
		for (j = 0, b = g->edges; j < i; j++, b++) {
			/* One park per node and program type: the park kfunc names the type. */
			if (a->kind == BPF_COMPUTE_PARK && b->kind == BPF_COMPUTE_PARK &&
			    a->from == b->from && a->queue < g->nr_queues &&
			    b->queue < g->nr_queues &&
			    g->queues[a->queue].type == g->queues[b->queue].type)
				compute_bad(c, "node %s has two park edges for the same program type",
					    compute_node_str(g, a->from));
			if (!a->kfunc || !b->kfunc || strcmp(a->kfunc, b->kfunc))
				continue;
			if (a->kind != b->kind)
				compute_bad(c, "kfunc %s is used as a %s and as a %s", a->kfunc,
					    compute_kind_str(b->kind), compute_kind_str(a->kind));
			/* The verifier gives the new invocation its node from the kfunc alone. */
			else if (a->kind == BPF_COMPUTE_OPEN)
				compute_bad(c, "kfunc %s has two open edges", a->kfunc);
			else if (a->from == b->from || a->from == BPF_COMPUTE_ANY ||
				 b->from == BPF_COMPUTE_ANY)
				compute_bad(c, "kfunc %s has two edges from %s", a->kfunc,
					    compute_node_str(g, a->from == BPF_COMPUTE_ANY ?
								b->from : a->from));
			else if (a->kind == BPF_COMPUTE_ENQ && a->queue != b->queue)
				compute_bad(c, "kfunc %s suspends into two different queues", a->kfunc);
		}
	}
}

/* Record the resources held at @node (rule 1). Returns true if the node is new. */
static bool compute_reach(struct compute_check *c, u8 node, u32 held,
			  const struct bpf_compute_edge *e)
{
	if (!(c->reached & BIT(node))) {
		c->reached |= BIT(node);
		c->d->held[node] = held;
		return true;
	}
	if (c->d->held[node] != held)
		compute_bad(c, "node %s holds %#x through %s from %s, but %#x through another edge",
			    compute_node_str(c->g, node), held, compute_edge_str(e),
			    compute_node_str(c->g, e->from), c->d->held[node]);
	return false;
}

/*
 * Derive the resources held and the lease at every node, starting from node 0 and from the
 * nodes of the opens.
 */
static void compute_derive(struct compute_check *c)
{
	const struct bpf_computation_graph *g = c->g;
	const struct bpf_compute_edge *e;
	bool more = true;
	u32 i, held;
	u64 lease;

	c->reached = BIT(0);
	c->d->held[0] = g->held;
	/* An open brings a new invocation to its node, with what the edge acquires. */
	for (i = 0, e = g->edges; i < g->nr_edges; i++, e++)
		if (e->kind == BPF_COMPUTE_OPEN)
			compute_reach(c, e->to, e->acq, e);
	while (more && !c->nerr) {
		more = false;
		for (i = 0, e = g->edges; i < g->nr_edges; i++, e++) {
			if (!compute_edge_moves(e) || !(c->reached & BIT(e->from)))
				continue;
			held = c->d->held[e->from];
			if (e->rel & ~held) {
				compute_bad(c, "%s releases a resource that is not held at %s",
					    compute_edge_str(e), compute_node_str(g, e->from));
				continue;
			}
			if (e->acq & held) {
				compute_bad(c, "%s acquires a resource that is already held at %s",
					    compute_edge_str(e), compute_node_str(g, e->from));
				continue;
			}
			more |= compute_reach(c, e->to, (held & ~e->rel) | e->acq, e);
		}
	}
	for (i = 0; i < g->nr_nodes && !c->nerr; i++) {
		if (!(c->reached & BIT(i))) {
			compute_bad(c, "no edge leads to node %s", g->nodes[i]);
			continue;
		}
		lease = BPF_COMPUTE_KEEP_INF;
		for (held = c->d->held[i]; held; held &= held - 1)
			if (g->res[__builtin_ctz(held)].keep_ns < lease)
				lease = g->res[__builtin_ctz(held)].keep_ns;
		c->d->lease[i] = lease;
	}
}

/*
 * Rule 2: @ctx must have the context properties that the resources in @res require. @who,
 * or @who.@member for an entry, takes the resources over at node @where.
 */
static void compute_check_res_ctx(struct compute_check *c, u32 res, u32 ctx, const char *who,
				  const char *member, const char *where)
{
	const struct bpf_computation_graph *g = c->g;

	for (; res; res &= res - 1) {
		const struct bpf_compute_resource *r = &g->res[__builtin_ctz(res)];

		if (r->ctx & ~ctx)
			compute_bad(c, "%s%s%s takes resource %s at %s without the context that it requires",
				    who, member ? "." : "", member ?: "", r->name, where);
	}
}

/* The rules for a suspension: rules 2, 3 and 5. */
static void compute_check_suspend(struct compute_check *c, const struct bpf_compute_edge *e)
{
	const struct bpf_computation_graph *g = c->g;
	const struct bpf_compute_queue *q = &g->queues[e->queue];
	const char *name = compute_edge_str(e), *node = g->nodes[e->from];
	u64 lease = c->d->lease[e->from];
	u32 ctx = q->ctx;

	c->d->boundaries |= BIT(e->from);
	if (q->flags & BPF_COMPUTE_Q_CUSTOM)
		ctx = bpf_compute_park_ctx(q->type);
	/* Rule 2: the queue takes over what is held, and the kernel runs the edge there. */
	compute_check_res_ctx(c, c->d->held[e->from] | e->acq, ctx, q->name, NULL, node);
	/* Rule 3 */
	if (!lease)
		compute_bad(c, "%s suspends at %s, where an invocation holds a resource that must not wait",
			    name, node);
	if (e->kind == BPF_COMPUTE_PARK) {
		if (lease != BPF_COMPUTE_KEEP_INF)
			compute_bad(c, "a program cannot park at %s, because the lease there is limited",
				    node);
		return;
	}
	if (lease && lease != BPF_COMPUTE_KEEP_INF && !q->cap)
		compute_bad(c, "%s suspends at %s with a limited lease, so queue %s needs a capacity",
			    name, node, q->name);
	/* Rule 5 */
	if (q->cap && q->full == BPF_COMPUTE_DECLINE && !(e->flags & BPF_COMPUTE_E_DECLINES))
		compute_bad(c, "queue %s declines when it is full, but %s cannot decline", q->name,
			    name);
	if (q->cap && q->full == BPF_COMPUTE_WAIT && !(e->ctx & BPF_COMPUTE_CTX_TASK))
		compute_bad(c, "queue %s makes the caller wait when full, but %s is not called in task context",
			    q->name, name);
}

/* Rule 8 */
static void compute_check_order(struct compute_check *c)
{
	const struct bpf_computation_graph *g = c->g;
	const struct bpf_compute_edge *e;
	u32 i, ordered = 0;

	for (i = 0, e = g->edges; i < g->nr_edges; i++, e++)
		if (e->kind == BPF_COMPUTE_ENQ &&
		    (g->queues[e->queue].flags & BPF_COMPUTE_Q_ORDERED))
			ordered |= BIT(e->from);
	for (i = 0, e = g->edges; i < g->nr_edges; i++, e++) {
		/* An open starts at no node. */
		if (e->kind == BPF_COMPUTE_OPEN)
			continue;
		/* An edge from every node does not move the invocation. The kernel runs the rest. */
		if (e->from == BPF_COMPUTE_ANY || !(ordered & BIT(e->from)) ||
		    e->kind == BPF_COMPUTE_END || (e->kind == BPF_COMPUTE_OP && !e->kfunc))
			continue;
		if (e->kind == BPF_COMPUTE_ENQ &&
		    (g->queues[e->queue].flags & BPF_COMPUTE_Q_ORDERED))
			continue;
		compute_bad(c, "%s lets an invocation pass an ordered queue in line at %s",
			    compute_edge_str(e), g->nodes[e->from]);
	}
}

static void compute_check_edges(struct compute_check *c)
{
	const struct bpf_computation_graph *g = c->g;
	const struct bpf_compute_edge *e;
	u32 i, j, ends = 0, deq = 0, drop = 0, used = 0;

	for (i = 0, e = g->edges; i < g->nr_edges; i++, e++) {
		switch (e->kind) {
		case BPF_COMPUTE_END:
			for (j = 0; j < g->nr_nodes; j++)
				if (e->from == BPF_COMPUTE_ANY || e->from == j)
					ends |= BIT(j);
			break;
		case BPF_COMPUTE_ENQ:
		case BPF_COMPUTE_PARK:
			used |= BIT(e->queue);
			compute_check_suspend(c, e);
			break;
		case BPF_COMPUTE_DEQ:
			deq |= BIT(e->queue);
			break;
		case BPF_COMPUTE_DROP:
			drop |= BIT(e->queue);
			break;
		}
	}
	for (i = 0; i < g->nr_queues; i++) {
		if (!(used & BIT(i)))
			compute_bad(c, "no edge suspends into queue %s", g->queues[i].name);
		/* Rule 6 */
		if (g->queues[i].handle && (!(deq & BIT(i)) || !(drop & BIT(i))))
			compute_bad(c, "queue %s has a handle, so it needs a dequeue kfunc and a drop kfunc",
				    g->queues[i].name);
	}
	/* Rule 6 */
	for (i = 0; i < g->nr_nodes; i++)
		if ((c->d->prog_nodes & BIT(i)) && !(ends & BIT(i)))
			compute_bad(c, "a program can hold an invocation at %s, but no kfunc ends it there",
				    g->nodes[i]);
}

static void compute_check_entries(struct compute_check *c)
{
	const struct bpf_computation_graph *g = c->g;
	const struct bpf_compute_entry *n;
	u32 i, j;

	for (i = 0, n = g->entries; i < g->nr_entries; i++, n++) {
		if (!n->ops || !n->member) {
			compute_bad(c, "entry %u does not name a struct_ops member", i);
			continue;
		}
		for (j = 0; j < i; j++)
			if (g->entries[j].ops && g->entries[j].member &&
			    !strcmp(n->ops, g->entries[j].ops) &&
			    !strcmp(n->member, g->entries[j].member))
				compute_bad(c, "%s.%s is listed as an entry twice", n->ops, n->member);
		/* Rule 4: an opener has no invocation but those that its code opens. */
		if (n->opener && n->node != BPF_COMPUTE_NONE)
			compute_bad(c, "%s.%s is an opener, so it gets no invocation", n->ops,
				    n->member);
		if (n->opener && !compute_opens(g))
			compute_bad(c, "%s.%s is an opener, but the path has no open", n->ops,
				    n->member);
		if (n->node == BPF_COMPUTE_NONE) {
			/*
			 * Rule 4: the member gets no invocation. The properties can only describe
			 * the invocations that the code of an opener opens.
			 */
			if ((n->ctx & BPF_COMPUTE_CTX_INVOCATION) && !n->opener)
				compute_bad(c, "%s.%s gets no invocation and is no opener, so its context cannot have cpu, mm or self",
					    n->ops, n->member);
			continue;
		}
		if (n->node >= g->nr_nodes) {
			compute_bad(c, "entry %s.%s does not name a node of the graph", n->ops,
				    n->member);
			continue;
		}
		c->d->prog_nodes |= BIT(n->node);
		/* Rule 2: the program takes over what is held, in the context of the call. */
		compute_check_res_ctx(c, c->d->held[n->node], n->ctx, n->ops, n->member,
				      g->nodes[n->node]);
	}
}

/*
 * Find every node that a program can take an invocation to, starting from the entries and
 * from the nodes of the opens.
 */
static void compute_prog_nodes(struct compute_check *c)
{
	const struct bpf_computation_graph *g = c->g;
	const struct bpf_compute_edge *e;
	u32 i, nodes = c->d->prog_nodes, old;

	for (i = 0, e = g->edges; i < g->nr_edges; i++, e++)
		if (e->kind == BPF_COMPUTE_OPEN)
			nodes |= BIT(e->to);
	do {
		old = nodes;
		for (i = 0, e = g->edges; i < g->nr_edges; i++, e++) {
			/* An operation that only the kernel runs does not give a program anything. */
			if (!compute_edge_moves(e) || !(nodes & BIT(e->from)) ||
			    (e->kind == BPF_COMPUTE_OP && !e->kfunc))
				continue;
			nodes |= BIT(e->to);
		}
	} while (nodes != old);
	c->d->prog_nodes = nodes;
}

/*
 * Return true if an edge releases resource @res. An end at a node that holds the resource
 * releases it too.
 */
static bool compute_releases(struct compute_check *c, u32 res)
{
	const struct bpf_computation_graph *g = c->g;
	const struct bpf_compute_edge *e;
	u32 i, j;

	for (i = 0, e = g->edges; i < g->nr_edges; i++, e++) {
		if (e->rel & BIT(res))
			return true;
		if (e->kind != BPF_COMPUTE_END)
			continue;
		for (j = 0; j < g->nr_nodes; j++)
			if ((e->from == BPF_COMPUTE_ANY || e->from == j) &&
			    (c->d->held[j] & BIT(res)))
				return true;
	}
	return false;
}

/*
 * Is @e the operation that @s names? A kfunc names its operations. The nodes name an
 * operation that only the kernel runs.
 */
static bool compute_spawn_edge(const struct bpf_compute_spawn *s, const struct bpf_compute_edge *e)
{
	if (e->kind != BPF_COMPUTE_OP || e->from == BPF_COMPUTE_ANY)
		return false;
	if (s->kfunc)
		return e->kfunc && !strcmp(e->kfunc, s->kfunc);
	return !e->kfunc && e->from == s->from && e->to == s->to;
}

/* Rule 7: the operation that opens the children of @s holds what it lends. */
static void compute_check_spawn_edge(struct compute_check *c, const struct bpf_compute_spawn *s)
{
	const struct bpf_computation_graph *g = c->g;
	const struct bpf_compute_edge *e;
	u32 i, nr = 0, lacks;

	for (i = 0, e = g->edges; i < g->nr_edges; i++, e++) {
		if (!compute_spawn_edge(s, e))
			continue;
		nr++;
		/* Held before the operation, or acquired by it. */
		lacks = s->borrows & ~(c->d->held[e->from] | c->d->held[e->to]);
		if (lacks)
			compute_bad(c, "%s opens path %s from %s without the lent resource %s",
				    compute_edge_str(e), s->child, g->nodes[e->from],
				    g->res[__builtin_ctz(lacks)].name);
	}
	if (nr)
		return;
	if (s->kfunc)
		compute_bad(c, "%s opens path %s, but it is no operation from a node of the graph",
			    s->kfunc, s->child);
	else
		compute_bad(c, "no kfunc and no kernel operation from %s to %s opens path %s",
			    compute_node_str(g, s->from), compute_node_str(g, s->to), s->child);
}

/* Rule 7: nothing but @s opens the path @child. */
static void compute_check_sole_spawn(struct compute_check *c, const struct bpf_compute_spawn *s,
				     const struct bpf_computation_graph *child)
{
	const struct bpf_computation_graph *g = c->g, *o = NULL;
	const struct bpf_compute_edge *e;
	u32 i;

	for (i = 0, e = child->edges; i < child->nr_edges; i++, e++)
		if (e->kind == BPF_COMPUTE_OPEN)
			compute_bad(c, "the child path %s has an open kfunc, %s", s->child,
				    e->kfunc);
	for (i = 0; &g->spawns[i] < s; i++)
		if (g->spawns[i].child && !strcmp(g->spawns[i].child, s->child))
			compute_bad(c, "two spawns name the child path %s", s->child);
	while (c->ops->next && (o = c->ops->next(c->ops->arg, o)))
		for (i = 0; i < o->nr_spawns; i++)
			if (!strcmp(o->spawns[i].child, s->child))
				compute_bad(c, "path %s opens the child path %s already", o->name,
					    s->child);
}

/* Rule 7 */
static void compute_check_spawns(struct compute_check *c)
{
	const struct bpf_computation_graph *g = c->g, *child;
	const struct bpf_compute_resource *r, *cr;
	const struct bpf_compute_spawn *s;
	u32 i, j, k;

	for (i = 0, s = g->spawns; i < g->nr_spawns; i++, s++) {
		if (!s->child || (s->borrows >> g->nr_res)) {
			compute_bad(c, "spawn %u names no path, or a resource that the graph does not have", i);
			continue;
		}
		compute_check_spawn_edge(c, s);
		child = c->ops->find ? c->ops->find(c->ops->arg, s->child) : NULL;
		if (!child) {
			compute_bad(c, "the child path %s is not registered yet", s->child);
			continue;
		}
		compute_check_sole_spawn(c, s, child);
		for (j = 0, r = g->res; j < g->nr_res; j++, r++) {
			if (!(s->borrows & BIT(j)))
				continue;
			/* The edge that releases a lent resource is the join. */
			if (!compute_releases(c, j))
				compute_bad(c, "resource %s is lent to path %s, but no edge releases it, so there is no join",
					    r->name, s->child);
			for (k = 0, cr = child->res; k < child->nr_res; k++, cr++)
				if (!strcmp(cr->name, r->name))
					break;
			if (k == child->nr_res || !cr->borrowed || cr->keep_ns != r->keep_ns ||
			    cr->ctx != r->ctx)
				compute_bad(c, "path %s does not borrow resource %s with the same keep and context",
					    s->child, r->name);
		}
	}
}

int bpf_computation_graph_check(const struct bpf_computation_graph *g,
				struct bpf_compute_derived *d,
				const struct bpf_compute_check_ops *ops)
{
	struct compute_check c = { .g = g, .d = d, .ops = ops };
	u32 i;

	memset(d, 0, sizeof(*d));
	if (!g->name) {
		compute_bad(&c, "the graph has no name");
		return -EINVAL;
	}
	compute_check_tables(&c);
	if (c.nerr)
		return -EINVAL;
	compute_check_queues(&c);
	for (i = 0; i < g->nr_edges; i++)
		compute_check_edge(&c, &g->edges[i]);
	compute_check_kfuncs(&c);
	/* The remaining checks index the tables and need the resources held at each node. */
	if (c.nerr)
		return -EINVAL;
	compute_derive(&c);
	if (c.nerr)
		return -EINVAL;
	compute_check_entries(&c);
	compute_prog_nodes(&c);
	compute_check_edges(&c);
	compute_check_order(&c);
	compute_check_spawns(&c);
	return c.nerr ? -EINVAL : 0;
}
