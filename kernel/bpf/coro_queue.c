// SPDX-License-Identifier: GPL-2.0
/*
 * The keeper of a queue of a computation graph. <linux/bpf_coro_queue.h> has the parts, and
 * Documentation/bpf/computation_graph.rst has the rules, under "The keeper of a queue".
 *
 * A link is in one of four states.
 * - Idle. The subsystem or a program has the object. The link is on no list.
 * - Pending. The invocation waits in an instance, on a list of @pending. The keeper holds
 *   the program of the frame, so the frame can be resumed or destroyed at any time.
 * - Taken. A program took the continuation out and holds a handle to it. The program keeps
 *   the code of the frame alive, see bpf_coro_prog_resumed_by(), so the keeper holds
 *   nothing. The instance counts the link in @out until the program has given the invocation
 *   back: it ended it, suspended it again, or dropped the handle. The continuation of a
 *   queue with BPF_COMPUTE_Q_SLEEPS may sleep in between. The keeper holds no lock then.
 * - Back. The keeper gives the object back to the subsystem. The link is on @back until the
 *   work of the instance takes it off. The instance counts it in @out until the callback of
 *   the subsystem has returned.
 *
 * Locking. The lock of an instance protects its lists, its counts and the state of its
 * links. It is a raw spinlock that is taken with interrupts off, so the functions of the
 * keeper can be called from process context, from softirq context and from sections with
 * interrupts off. The lock of a queue nests inside. Nothing of a program and no callback of
 * the subsystem runs under a lock, except the fold function of bpf_coro_queue_fold().
 *
 * The work. Destroy functions and the drop callback run in the work of the instance, so
 * they run outside any program and in one context for every cause. The work is on the
 * workqueue that the subsystem names. A destroy function does not sleep, in a queue with
 * BPF_COMPUTE_Q_SLEEPS as in every other. The work calls it with no lock held, and with
 * bottom halves off only if the context of the queue has that. Whoever puts a link on @back
 * queues the work under the lock of the instance, and uses nothing of the instance behind
 * the lock. So a close that finds no link left has every such work to flush.
 *
 * The keeper runs no destroy function for a frame in a host. It holds the program of such a
 * frame that waited until the drop callback has returned. So the callback can run the destroy
 * function for a path whose graph allows it, see bpf_coro_queue_enqueue_hosted().
 *
 * Letting go. The keeper has an invocation of an object while the link of the object is not
 * idle. It has let go of an instance when bpf_coro_instance_shut() finds nothing left in it.
 * Some code uses the object or the instance a moment longer, and each piece of it runs in a
 * read section:
 * - An end kfunc goes on with the object when bpf_coro_queue_done() has returned true. A kfunc
 *   that suspends the invocation again goes on when the keeper has it. The caller is a
 *   continuation or a destroy function that a program called, and the verifier has that call
 *   in a read section of RCU, see check_coro_callx(). The resume function of a queue with
 *   BPF_COMPUTE_Q_SLEEPS is the exception. A program that may sleep calls it, in the read
 *   section of RCU Tasks Trace that such a program runs in.
 * - The work calls @drop of the queue with a link that is idle. It is in a read section of
 *   RCU from before the link turns idle until the callback has returned.
 * bpf_coro_queue_synchronize() waits for these sections. A close calls it, a subsystem that
 * shuts many instances calls it once, and a subsystem that waits for one object calls it when
 * the link of the object is idle.
 *
 * The lease. Each instance has one timer, for the invocation whose lease runs out first.
 * Invocations of one level are pending in the order of their leases, so the timer looks at
 * the head of each level. It is armed when an invocation is suspended into an instance
 * whose timer does not run, and it runs on while one is pending: a busy instance pays one
 * expiry in each lease period, and nothing for a suspension or a resumption. Checking the
 * leases only where programs call into the keeper would cost less, but it cannot take an
 * invocation back from programs that stopped calling, which is what a lease is for.
 *
 * The server. The server of an instance is the BPF kthread that last found it empty, or that
 * a bind of the path named: the thread that its next invocation waits for. An executor asks
 * until it finds nothing, and sleeps then. So the thread that saw the instance empty last is
 * the one that is to come back for the next invocation. An executor that a count drives takes
 * as many invocations out as the count says, and never finds the instance empty. A path that
 * binds a thread to an instance names that thread instead, see bpf_coro_instance_serve().
 *
 * When the body of the server ends, it does not come back, and the lease would be the first
 * to notice. So the thread gives back what waits in the instances that it serves and stalls
 * them, where its body ends, see coro_queue_server_end(). No other task is a server. A loader
 * thread that runs a syscall program can stop asking and live on, and nothing tells the
 * keeper. The lease covers it.
 *
 * A dequeue that returns an invocation does not look at the server, so it costs what it costs
 * without one. That has two consequences:
 * - A thread that has never found an instance empty, and that no bind named, is not its
 *   server. If its body ends, what waits in the instance waits for the lease.
 * - A server stays the server while other threads take invocations out and never find the
 *   instance empty. If its body ends then, the keeper gives back what waits and stalls the
 *   instance once, though those threads live. The next dequeue ends the stall.
 * Both are ends of threads, which are rare, and neither loses an invocation.
 *
 * A thread finds its instances in one table of all instances that have a server. It walks the
 * table in a read section of RCU, reads the server of each instance, and takes the lock of an
 * instance only if it serves it. An instance gets its entry when a BPF kthread finds it empty
 * or is named, and the instance has no server. It keeps the entry while one server follows
 * another, so a change of server is a store under the lock of the instance.
 *
 * The walk reads instances of other threads, so an instance must not be freed while a walk
 * can have its entry: for a grace period from where the entry left the table. The entry
 * leaves it where the server ends, or where the instance is shut with a server. In the first
 * case the entry stays with the instance and has the state of RCU from that moment. A shut
 * reads it, and asks for a wait only if no grace period has passed since, see
 * bpf_coro_instance_shut(). So an instance whose server ended long ago is freed with no wait
 * for its server.
 *
 * The entry is memory of its own. An instance is part of hot objects of the kernel, like a
 * NAPI, and the server costs it no byte: the pointer is in a hole. If there is no memory for
 * the entry, the instance has no server until a later dequeue gets one, and the lease covers
 * it meanwhile. A dequeue that finds nothing pays one compare of that pointer with current.
 * A dequeue that returns an invocation pays nothing, and neither does an enqueue.
 */
#include <linux/bottom_half.h>
#include <linux/bpf.h>
#include <linux/bpf_computation_graph.h>
#include <linux/bpf_coro.h>
#include <linux/bpf_coro_queue.h>
#include <linux/filter.h>
#include <linux/hashtable.h>
#include <linux/notifier.h>
#include <linux/poison.h>
#include <linux/sched.h>
#include <linux/slab.h>

#define CREATE_TRACE_POINTS
#include <trace/events/bpf_coro_queue.h>

enum {
	CORO_LINK_IDLE,
	CORO_LINK_PENDING,
	CORO_LINK_TAKEN,
	CORO_LINK_BACK,
};

/* The frame has a destroy function, and the keeper runs it to take the invocation back. */
#define CORO_LINK_DESTROY	BIT(0)
/* The frame is in a host, and the keeper holds its program, see coro_prog_hold(). */
#define CORO_LINK_HELD		BIT(1)

/* The context properties that the keeper can set up around a destroy function. */
#define CORO_QUEUE_CTX	(BPF_COMPUTE_CTX_TASK | BPF_COMPUTE_CTX_BH_OFF | BPF_COMPUTE_CTX_NET)

/*
 * Hold the program of a frame in a host while the invocation waits. Returns false if the
 * program is going away.
 *
 * A busy path suspends and resumes invocations on every CPU, and the program of their frames
 * is the same on each. A reference would move the cache line of its count between the CPUs
 * twice for each invocation. So a program that takes part in a path counts the holds on each
 * CPU, see coro_holds in struct bpf_prog_aux, and goes when its last reference and its last
 * hold are gone. A program without the count is held by a reference.
 */
static bool coro_prog_hold(struct bpf_prog *prog)
{
	if (prog->aux->coro_holds.data)
		return percpu_ref_tryget_live(&prog->aux->coro_holds);
	return !IS_ERR(bpf_prog_inc_not_zero(prog));
}

/* Give up what coro_prog_hold() took. */
static void coro_prog_unhold(struct bpf_prog *prog)
{
	if (prog->aux->coro_holds.data)
		percpu_ref_put(&prog->aux->coro_holds);
	else
		bpf_prog_put(prog);
}

/*
 * The instances that have a server, see "The server" above. The lock is for the writers. It
 * nests inside the lock of an instance.
 *
 * @gp is the state of RCU where the entry left the table. A thread that ends can have the
 * entry, and read the instance through it, until a grace period has passed since.
 */
struct coro_served {
	struct hlist_node node;
	struct bpf_coro_instance *inst;
	unsigned long gp;
	struct rcu_head rcu;
};

static DEFINE_HASHTABLE(coro_served, 10);
static DEFINE_RAW_SPINLOCK(coro_served_lock);

/*
 * @server of an instance whose server has ended is the entry of the instance with this bit
 * set. The entry is out of the table. NULL is an instance with no entry: it has had no
 * server since its last close.
 */
#define CORO_SERVER_ENDED	1UL

static struct coro_served *coro_served_ended(const struct bpf_coro_instance *inst)
{
	unsigned long server = (unsigned long)inst->server;

	return server & CORO_SERVER_ENDED ? (void *)(server & ~CORO_SERVER_ENDED) : NULL;
}

static void coro_served_free(struct rcu_head *rcu)
{
	kfree_nolock(container_of(rcu, struct coro_served, rcu));
}

static struct workqueue_struct *coro_queue_wq(const struct bpf_coro_queue *q)
{
	return q->wq ?: system_dfl_wq;
}

static void coro_link_idle(struct bpf_coro_link *link)
{
	link->state = CORO_LINK_IDLE;
	WRITE_ONCE(link->inst, NULL);
}

/* Give up one count of @out. The closer waits for the last one. */
static void coro_instance_put(struct bpf_coro_instance *inst)
{
	lockdep_assert_held(&inst->lock);
	if (!--inst->out && inst->closed)
		rcuwait_wake_up(&inst->closer);
}

/* The invocation of a taken link leaves the hands of the program. */
static void coro_link_untake(struct bpf_coro_instance *inst, struct bpf_coro_link *link)
{
	struct bpf_coro_queue *q = inst->queue;

	lockdep_assert_held(&inst->lock);
	if (!(link->flags & CORO_LINK_DESTROY))
		return;
	raw_spin_lock(&q->lock);
	list_del(&link->node);
	raw_spin_unlock(&q->lock);
}

/* Take a pending invocation back. The work gives its object back to the subsystem. */
static void coro_link_back(struct bpf_coro_instance *inst, struct bpf_coro_link *link, u8 cause)
{
	lockdep_assert_held(&inst->lock);
	list_move_tail(&link->node, &inst->back);
	link->state = CORO_LINK_BACK;
	link->cause = cause;
	WRITE_ONCE(inst->nr, inst->nr - 1);
	inst->out++;
}

/*
 * A frame with a destroy function cannot wait in @inst. The work destroys it and gives the
 * object back. @taken says that a program had the invocation. It has a count of @out then.
 *
 * The function is out of line. With its call of queue_work() inline, the compiler keeps one
 * register less for an enqueue that waits, which then runs one instruction more.
 */
static noinline void coro_link_refuse(struct bpf_coro_instance *inst, struct bpf_coro_link *link,
				      bool taken)
{
	lockdep_assert_held(&inst->lock);
	WRITE_ONCE(link->inst, inst);
	link->state = CORO_LINK_BACK;
	link->cause = BPF_CORO_QUEUE_REFUSED;
	list_add_tail(&link->node, &inst->back);
	if (!taken)
		inst->out++;
	queue_work(coro_queue_wq(inst->queue), &inst->work);
}

/*
 * Run the destroy function of @frame in the context that the graph gives the queue. The
 * work runs in a kernel thread or in softirq context, as the workqueue of the subsystem
 * says. The other properties are set up here.
 */
static void coro_queue_destroy(const struct bpf_coro_queue *q, void *frame)
{
	struct bpf_net_context net_ctx, *net = NULL;

	if (q->ctx & (BPF_COMPUTE_CTX_BH_OFF | BPF_COMPUTE_CTX_NET))
		local_bh_disable();
	if (q->ctx & BPF_COMPUTE_CTX_NET)
		net = bpf_net_ctx_set(&net_ctx);
	bpf_coro_destroy(frame);
	if (q->ctx & BPF_COMPUTE_CTX_NET)
		bpf_net_ctx_clear(net);
	if (q->ctx & (BPF_COMPUTE_CTX_BH_OFF | BPF_COMPUTE_CTX_NET))
		local_bh_enable();
}

/*
 * Give the links on @back back to the subsystem, one at a time. The destroy function of a
 * frame ends the invocation with an end kfunc of the path. The link is still in the state
 * "back" then, so bpf_coro_queue_done() tells the kfunc to leave the object alone. The
 * callback gets the object after that, with an idle link.
 *
 * The keeper puts the program of a frame that waited in its host behind the callback, which
 * may run the destroy function of the frame.
 */
static void coro_queue_work(struct work_struct *work)
{
	struct bpf_coro_instance *inst = container_of(work, struct bpf_coro_instance, work);
	struct bpf_coro_queue *q = inst->queue;
	struct bpf_coro_link *link;
	struct bpf_prog *held;
	unsigned long flags;
	u8 cause;

	WARN_ON_ONCE((q->ctx & BPF_COMPUTE_CTX_TASK) && !in_task());
	raw_spin_lock_irqsave(&inst->lock, flags);
	while ((link = list_first_entry_or_null(&inst->back, struct bpf_coro_link, node))) {
		list_del(&link->node);
		raw_spin_unlock_irqrestore(&inst->lock, flags);

		held = NULL;
		if (link->flags & CORO_LINK_DESTROY)
			coro_queue_destroy(q, link->frame);
		else if (link->flags & CORO_LINK_HELD)
			held = link->prog;
		cause = link->cause;
		/*
		 * The subsystem may wait for the link to turn idle, and free the object a grace
		 * period later. The callback has yet to run then, so it runs in this section.
		 */
		rcu_read_lock();
		raw_spin_lock_irqsave(&inst->lock, flags);
		coro_link_idle(link);
		raw_spin_unlock_irqrestore(&inst->lock, flags);
		/* The object is still there: the callback has yet to end it. */
		trace_bpf_coro_queue_back(q, inst, link, cause);
		q->drop(inst, link, cause);
		rcu_read_unlock();
		/* The callback may have freed the object, so the link is not read here. */
		if (held)
			coro_prog_unhold(held);

		/* The closer waits for the callback, so the instance is still there. */
		raw_spin_lock_irqsave(&inst->lock, flags);
		coro_instance_put(inst);
	}
	raw_spin_unlock_irqrestore(&inst->lock, flags);
}

/* The first lease of the instance ran out. Take back every invocation that is due. */
static enum hrtimer_restart coro_queue_lease(struct hrtimer *timer)
{
	struct bpf_coro_instance *inst = container_of(timer, struct bpf_coro_instance, timer);
	struct bpf_coro_queue *q = inst->queue;
	struct bpf_coro_link *link, *tmp;
	u64 now = ktime_get_ns(), next = U64_MAX;
	unsigned long flags;
	bool back = false;
	u32 level;

	raw_spin_lock_irqsave(&inst->lock, flags);
	for (level = 0; level < q->nr_levels; level++) {
		list_for_each_entry_safe(link, tmp, &inst->pending[level], node) {
			if (link->due > now) {
				next = min(next, link->due);
				break;
			}
			coro_link_back(inst, link, BPF_CORO_QUEUE_LEASE);
			back = true;
		}
	}
	/* The programs did not serve in time. The next invocation would wait as long. */
	if (back)
		WRITE_ONCE(inst->stalled, true);
	if (next == U64_MAX)
		inst->armed = false;
	else
		hrtimer_set_expires(timer, ns_to_ktime(next));
	if (back)
		queue_work(coro_queue_wq(q), &inst->work);
	raw_spin_unlock_irqrestore(&inst->lock, flags);
	return next == U64_MAX ? HRTIMER_NORESTART : HRTIMER_RESTART;
}

/* The smallest keep time of the resources of its own that an invocation holds at @node. */
static u64 coro_queue_lease_at(const struct bpf_computation_graph *g, u8 node)
{
	u32 held = bpf_computation_graph_held(g, node);
	u64 lease = BPF_COMPUTE_KEEP_INF;
	u32 i;

	for (i = 0; i < g->nr_res; i++)
		if ((held & BIT(i)) && !g->res[i].borrowed)
			lease = min(lease, g->res[i].keep_ns);
	return lease;
}

/**
 * bpf_coro_queue_init - read the rules of a queue from its graph
 * @q: the queue. The subsystem has set @graph, @queue, @drop and @wq.
 *
 * Call it after the graph was registered, and before the first instance is set up.
 *
 * The lease of the queue is the smallest keep time of the resources that an invocation
 * holds at a node from which an edge suspends into the queue. A borrowed resource does not
 * count: its lease runs from the join of the opener, and the opener takes its children
 * back there, see bpf_coro_queue_take_back(). bpf_computation_graph_lease() counts the
 * borrowed resources of a node as well, so the keeper does not ask it.
 *
 * The levels of the queue are the levels that the graph gives it.
 *
 * Returns 0. -EOPNOTSUPP for a queue that the keeper does not keep: a queue without a
 * handle, an ordered queue, a custom queue, and a queue with BPF_COMPUTE_WAIT. -EINVAL for
 * a queue that the keeper cannot hold to its rules. The capacity of a queue with
 * BPF_COMPUTE_FOLD counts for each object, and an object has one link, so it is one. The
 * context of the queue can only have BPF_COMPUTE_CTX_TASK, _BH_OFF and _NET. The queue has
 * BPF_CORO_QUEUE_LEVELS levels at most.
 */
int bpf_coro_queue_init(struct bpf_coro_queue *q)
{
	const struct bpf_computation_graph *g = q->graph;
	const struct bpf_compute_queue *gq;
	u64 lease = BPF_COMPUTE_KEEP_INF;
	u32 i, nr = 0;

	if (!g || !g->info || q->queue >= g->nr_queues || !q->drop)
		return -EINVAL;
	gq = &g->queues[q->queue];
	if (!gq->handle || (gq->flags & (BPF_COMPUTE_Q_ORDERED | BPF_COMPUTE_Q_CUSTOM)) ||
	    gq->full == BPF_COMPUTE_WAIT)
		return -EOPNOTSUPP;
	if ((gq->full == BPF_COMPUTE_FOLD && gq->cap != 1) || (gq->ctx & ~CORO_QUEUE_CTX) ||
	    gq->levels > BPF_CORO_QUEUE_LEVELS)
		return -EINVAL;
	for (i = 0; i < g->nr_edges; i++) {
		if (g->edges[i].kind != BPF_COMPUTE_ENQ || g->edges[i].queue != q->queue)
			continue;
		lease = min(lease, coro_queue_lease_at(g, g->edges[i].from));
		nr++;
	}
	if (!nr || !lease)
		return -EINVAL;
	/* A timer cannot run for longer, and nobody waits that long. */
	if (lease > KTIME_MAX / 2)
		lease = BPF_COMPUTE_KEEP_INF;
	/* A queue that states no levels has one list. */
	q->nr_levels = gq->levels ?: 1;
	q->lease_ns = lease;
	q->cap = gq->cap;
	q->ctx = gq->ctx;
	q->full = gq->full;
	q->sleeps = gq->flags & BPF_COMPUTE_Q_SLEEPS;
	raw_spin_lock_init(&q->lock);
	INIT_LIST_HEAD(&q->taken);
	return 0;
}
EXPORT_SYMBOL_GPL(bpf_coro_queue_init);

/**
 * bpf_coro_instance_init - set up an instance of a queue
 * @inst: the instance
 * @q: the queue
 *
 * The instance is open and empty.
 *
 * The call keeps the address of @q and reads nothing of it. So an instance can be set up
 * before bpf_coro_queue_init() has run for @q, like one in an object that exists before the
 * init call of its subsystem. Such an instance can be closed and opened. It takes no
 * invocation and gives none out before @q is set up: the subsystem lets programs reach the
 * kfuncs of the queue after that.
 */
void bpf_coro_instance_init(struct bpf_coro_instance *inst, struct bpf_coro_queue *q)
{
	u32 i;

	memset(inst, 0, sizeof(*inst));
	inst->queue = q;
	raw_spin_lock_init(&inst->lock);
	for (i = 0; i < BPF_CORO_QUEUE_LEVELS; i++)
		INIT_LIST_HEAD(&inst->pending[i]);
	INIT_LIST_HEAD(&inst->back);
	hrtimer_setup(&inst->timer, coro_queue_lease, CLOCK_MONOTONIC, HRTIMER_MODE_ABS);
	INIT_WORK(&inst->work, coro_queue_work);
	rcuwait_init(&inst->closer);
}
EXPORT_SYMBOL_GPL(bpf_coro_instance_init);

/**
 * bpf_coro_instance_open - let a closed instance take invocations again
 * @inst: the instance, after bpf_coro_instance_shut() or bpf_coro_instance_close() has returned
 *
 * Any context. It also ends a stall, see bpf_coro_queue_dequeue().
 */
void bpf_coro_instance_open(struct bpf_coro_instance *inst)
{
	unsigned long flags;

	raw_spin_lock_irqsave(&inst->lock, flags);
	inst->closed = false;
	WRITE_ONCE(inst->stalled, false);
	raw_spin_unlock_irqrestore(&inst->lock, flags);
}
EXPORT_SYMBOL_GPL(bpf_coro_instance_open);

/**
 * bpf_coro_instance_shut - close an instance, but for the wait for a grace period
 * @inst: the instance
 *
 * The first of the two steps of bpf_coro_instance_close(). A subsystem that closes many
 * instances at once shuts each of them, and then waits once for all of them with
 * bpf_coro_queue_synchronize(), where a close of each would wait as often.
 *
 * The instance takes no invocation from here on. Every pending invocation is taken back
 * with BPF_CORO_QUEUE_CLOSE. A continuation that a program holds a handle to cannot be
 * taken back: the call waits until the program has resumed or dropped it. A program does
 * not sleep with a handle, so the wait is as long as one call of the continuation. That
 * call does not sleep either, unless the queue has BPF_COMPUTE_Q_SLEEPS: the shut of such
 * a queue waits for as long as a continuation sleeps.
 *
 * When the call returns, the instance has no invocation, no callback of it runs, its timer
 * and its work are idle, and it has no server. The subsystem can open it again.
 *
 * Returns true if a grace period has to pass before the subsystem frees the instance, or
 * what the kfuncs of its path use: the subsystem calls bpf_coro_queue_synchronize() first.
 * One call is enough for every instance of the queue that was shut before it. The grace
 * period protects two readers:
 * - A kfunc that took an invocation of the instance from a program may still run: one that
 *   ended it or suspended it again. It uses the object, and what the subsystem keeps for the
 *   instance. That can be if a program has taken a continuation out of the instance since
 *   the last close.
 * - A BPF kthread whose body ends looks at the instances that have a server, to find its
 *   own. It may have found this one. That can be if the instance has a server, or had one
 *   that ended less than a grace period ago.
 *
 * Returns false if neither can be. The subsystem can free the instance then, if no kfunc
 * can call bpf_coro_queue_enqueue() on it any more. If a kfunc still can, the subsystem
 * shuts the instance again when that is over: the keeper destroys the frame of a refused
 * invocation from the work of the instance.
 *
 * Process context, and the call sleeps. One task shuts an instance at a time. Not from the
 * drop callback, and not from the work of the queue's workqueue.
 */
bool bpf_coro_instance_shut(struct bpf_coro_instance *inst)
{
	struct bpf_coro_queue *q = inst->queue;
	struct bpf_coro_link *link, *tmp;
	struct coro_served *served = NULL;
	bool handed, back = false;
	unsigned long flags;
	u32 level;

	might_sleep();
	raw_spin_lock_irqsave(&inst->lock, flags);
	inst->closed = true;
	/* A closed instance has no server: the subsystem may free it while the thread lives. */
	if (inst->server) {
		served = coro_served_ended(inst);
		if (!served) {
			raw_spin_lock(&coro_served_lock);
			hash_for_each_possible(coro_served, served, node, (unsigned long)inst) {
				if (served->inst == inst)
					break;
			}
			if (!WARN_ON_ONCE(!served)) {
				hash_del_rcu(&served->node);
				served->gp = get_state_synchronize_rcu();
			}
			raw_spin_unlock(&coro_served_lock);
		}
		WRITE_ONCE(inst->server, NULL);
	}
	for (level = 0; level < q->nr_levels; level++) {
		list_for_each_entry_safe(link, tmp, &inst->pending[level], node) {
			coro_link_back(inst, link, BPF_CORO_QUEUE_CLOSE);
			back = true;
		}
	}
	/* An instance with nothing to give back costs no run of the work. */
	if (back)
		queue_work(coro_queue_wq(q), &inst->work);
	raw_spin_unlock_irqrestore(&inst->lock, flags);
	/* Nothing is pending, so the timer does not start again. */
	hrtimer_cancel(&inst->timer);
	rcuwait_wait_event(&inst->closer, !READ_ONCE(inst->out), TASK_UNINTERRUPTIBLE);
	/* The work looks at the instance once more after its last callback. */
	flush_work(&inst->work);
	/* So does whoever gave up the last count: it wakes this task under the lock. */
	raw_spin_lock_irqsave(&inst->lock, flags);
	inst->armed = false;
	/* Nothing is pending in a closed instance, so no program takes a continuation out. */
	handed = inst->handed;
	inst->handed = false;
	raw_spin_unlock_irqrestore(&inst->lock, flags);
	/*
	 * A thread that ends may have the entry until a grace period has passed since the entry
	 * left the table. That was at the end of the server, or above.
	 */
	if (served && poll_state_synchronize_rcu(served->gp)) {
		kfree_nolock(served);
		served = NULL;
	} else if (served) {
		call_rcu(&served->rcu, coro_served_free);
	}
	return handed || served;
}
EXPORT_SYMBOL_GPL(bpf_coro_instance_shut);

/**
 * bpf_coro_instance_close - take back what is pending in an instance, and wait for the rest
 * @inst: the instance
 *
 * bpf_coro_instance_shut(), and bpf_coro_queue_synchronize() if the shut asks for it.
 *
 * When the call returns, the instance has no invocation, no callback of it runs, and its
 * timer and its work are idle. No kfunc that took an invocation of the instance from a
 * program is still running either: one that ended it or suspended it again. So the subsystem
 * needs no wait of its own before it frees what these kfuncs and the callback use. The
 * instance has no server any more, and no thread that ends looks at it.
 *
 * The subsystem can free the instance then, if no kfunc can call bpf_coro_queue_enqueue() on
 * it any more. If a kfunc still can, the subsystem closes the instance again when that is
 * over: the keeper destroys the frame of a refused invocation from the work of the instance.
 *
 * The call waits for a grace period for each instance that asks for one. A subsystem that
 * closes many instances at once takes the two steps itself, and waits once.
 *
 * Process context, and the call sleeps. One task closes an instance at a time. Not from
 * the drop callback, and not from the work of the queue's workqueue. Not from a program
 * either if the queue has BPF_COMPUTE_Q_SLEEPS, see bpf_coro_queue_synchronize().
 */
void bpf_coro_instance_close(struct bpf_coro_instance *inst)
{
	if (bpf_coro_instance_shut(inst))
		bpf_coro_queue_synchronize(inst->queue);
}
EXPORT_SYMBOL_GPL(bpf_coro_instance_close);

/**
 * bpf_coro_queue_synchronize - wait for the code that uses what the keeper has let go of
 * @q: the queue
 *
 * The keeper lets go of an object when its link turns idle, and of an instance when a close
 * finds nothing of it left. Code that was under way at that moment may use the object or the
 * instance a little longer: an end kfunc that called bpf_coro_queue_done(), a kfunc that
 * suspended the invocation again or dropped its handle, and the work that calls @drop of the
 * queue. See "Letting go" at the top of this file. When this function returns, all such code
 * that was under way when it was called is over.
 *
 * bpf_coro_instance_close() calls this for its instance. A subsystem that shuts many
 * instances of the queue with bpf_coro_instance_shut() calls it once behind the last shut,
 * if a shut asked for it: the wait covers every instance that was shut before the call. It
 * is also the wait for the BPF kthreads whose body ends and that look for the instances
 * that they serve, see coro_queue_server_end().
 *
 * A subsystem that frees one object while the instance stays calls it itself. It lets no
 * invocation of the object start any more, waits until bpf_coro_link_idle() is true for the
 * link, and calls this. No kfunc and no callback of the keeper uses the object after that.
 *
 * The call waits for a grace period of RCU. For a queue with BPF_COMPUTE_Q_SLEEPS it waits
 * for a grace period of RCU Tasks Trace too: a continuation of such a queue is called in a
 * read section of that kind alone. A program that may sleep is in such a section for as long
 * as it runs. So a program does not call this for a queue that sleeps, and neither does code
 * that holds a lock that such a program waits for.
 *
 * Process context, and the call sleeps.
 */
void bpf_coro_queue_synchronize(const struct bpf_coro_queue *q)
{
	might_sleep();
	if (q->sleeps)
		synchronize_rcu_tasks_trace();
	synchronize_rcu();
}
EXPORT_SYMBOL_GPL(bpf_coro_queue_synchronize);

/*
 * Put @link into @inst, or find out why it cannot wait there. @err is not 0 if the caller
 * already knows that it cannot.
 *
 * The link is idle, or a program took it out of an instance and its continuation suspends
 * the invocation again. In that case the invocation leaves the hands of the program here.
 * If it was taken out of @inst, that happens in the same critical section, so that a closer
 * of @inst does not see the instance empty in between.
 *
 * A frame with a destroy function belongs to the kernel even if it cannot wait. The work
 * destroys it and gives the object back with BPF_CORO_QUEUE_REFUSED.
 */
static int coro_queue_add(struct bpf_coro_instance *inst, struct bpf_coro_link *link,
			  void *frame, u32 level, struct bpf_prog *prog, u8 lflags, int err)
{
	struct bpf_coro_instance *from = READ_ONCE(link->inst);
	struct bpf_coro_queue *q = inst->queue;
	unsigned long flags;
	bool taken = false, moved = false;

	if (from && from != inst) {
		raw_spin_lock_irqsave(&from->lock, flags);
		if (link->state == CORO_LINK_TAKEN) {
			coro_link_untake(from, link);
			/*
			 * The link is @inst's from here on, and it does not look idle on its
			 * way: whoever waits for the object does not see the keeper let go.
			 */
			link->state = CORO_LINK_IDLE;
			WRITE_ONCE(link->inst, inst);
			coro_instance_put(from);
			moved = true;
		}
		raw_spin_unlock_irqrestore(&from->lock, flags);
	}
	/* The level is a key that the program chose. The graph says how many there are. */
	if (level >= q->nr_levels) {
		err = err ?: -EINVAL;
		level = 0;
	}

	raw_spin_lock_irqsave(&inst->lock, flags);
	if (link->state == CORO_LINK_TAKEN) {
		coro_link_untake(inst, link);
		taken = true;
	} else if (WARN_ON_ONCE(link->state != CORO_LINK_IDLE)) {
		/* The subsystem suspended one object twice. The second frame is lost. */
		raw_spin_unlock_irqrestore(&inst->lock, flags);
		return -EBUSY;
	}
	if (!err && inst->closed)
		err = -ESHUTDOWN;
	if (!err && inst->stalled)
		err = -ETIMEDOUT;
	/* A queue that folds counts for each object, and an object has this one link. */
	if (!err && q->cap && q->full != BPF_COMPUTE_FOLD && inst->nr >= q->cap)
		err = -ENOSPC;
	if (!err || (lflags & CORO_LINK_DESTROY)) {
		link->frame = frame;
		link->prog = prog;
		link->level = level;
		link->flags = lflags;
	}
	if (!err) {
		WRITE_ONCE(link->inst, inst);
		link->state = CORO_LINK_PENDING;
		list_add_tail(&link->node, &inst->pending[level]);
		WRITE_ONCE(inst->nr, inst->nr + 1);
		/* The instance is open, so no closer waits for this count. */
		if (taken)
			inst->out--;
		if (q->lease_ns != BPF_COMPUTE_KEEP_INF) {
			link->due = ktime_get_ns() + q->lease_ns;
			if (!inst->armed) {
				inst->armed = true;
				hrtimer_start(&inst->timer, ns_to_ktime(link->due),
					      HRTIMER_MODE_ABS);
			}
		}
	} else if (lflags & CORO_LINK_DESTROY) {
		coro_link_refuse(inst, link, taken);
	} else if (taken) {
		coro_link_idle(link);
		coro_instance_put(inst);
	} else if (moved) {
		coro_link_idle(link);
	}
	raw_spin_unlock_irqrestore(&inst->lock, flags);
	return err;
}

/**
 * bpf_coro_queue_enqueue - suspend an invocation whose frame has a destroy function
 * @inst: the instance of the queue
 * @link: the link in the object of the invocation
 * @frame: the frame, which a kfunc took through a __coro_suspend argument
 * @level: the level, below the levels of the queue in the graph, or 0 if the queue has
 *	none. Lower levels leave first.
 *
 * Call it in the kfunc that suspends, before the kfunc returns. The kernel owns the frame
 * from here on, whatever the result. The keeper calls bpf_coro_keep() for it.
 *
 * Returns true if the invocation waits in @inst. A program resumes it, or the keeper takes
 * it back. Returns false if it does not wait: the instance is full, closed or stalled, the
 * level is out of range, or the program of the frame is going away. The keeper ends such
 * an invocation by the drop path too. The kfunc has nothing left to do in both cases.
 *
 * To end an invocation by the drop path, the keeper runs the destroy function of the frame
 * and then calls @drop of the queue. Both happen in the work of the instance, on the
 * workqueue of the queue, with no lock held, for every cause. The destroy function runs in
 * the context that the graph gives the queue. It finds the invocation at the node that the
 * suspension left, or at the target node of the edge if a program took the continuation out
 * and dropped it. The verifier checks the function at both nodes, so the subsystem undoes
 * nothing for a handle that a program drops.
 *
 * Any context in which a raw spinlock can be taken.
 */
bool bpf_coro_queue_enqueue(struct bpf_coro_instance *inst, struct bpf_coro_link *link,
			    void *frame, u32 level)
{
	int err = bpf_coro_keep(frame) ? 0 : -ENOENT;

	return !coro_queue_add(inst, link, frame, level, bpf_coro_frame_prog(frame),
			       CORO_LINK_DESTROY, err);
}
EXPORT_SYMBOL_GPL(bpf_coro_queue_enqueue);

/**
 * bpf_coro_queue_enqueue_hosted - suspend an invocation whose frame is in its host
 * @inst: the instance of the queue
 * @link: the link in the object of the invocation, which is the host of the frame
 * @frame: the frame, which a kfunc took through a __coro_defer or __coro_offer argument
 * @level: the level, below the levels of the queue in the graph, or 0 if the queue has
 *	none. Lower levels leave first.
 * @prog: the program of the frame. It is the program that calls the kfunc, so the kfunc
 *	passes the program of its implicit struct bpf_prog_aux argument. A bare frame cannot
 *	name its program, so the keeper does not ask the frame.
 *
 * Such a frame holds nothing but its host, and the keeper runs no code of the program for it.
 *
 * Returns 0 if the invocation waits in @inst. A program resumes it, or the keeper takes it
 * back and calls @drop of the queue from the work of the instance.
 *
 * The keeper holds @prog while the invocation waits, and until @drop has returned for an
 * invocation that it takes back. So @drop can run the destroy function of the frame, for a
 * path in which every invocation ends in code of its program. It calls bpf_coro_keep() and
 * bpf_coro_destroy() for the frame, which has a header then, in the context that the graph
 * gives the queue. The link is idle, so the end kfunc that the destroy function calls ends
 * the object.
 *
 * @drop does so only for an invocation that an edge with the same node at both ends
 * suspended. The verifier checks the destroy function of a frame in a host at the target node
 * of the edge, see compute_destroy_at() in verifier.c, and an invocation that the keeper
 * takes back never took the edge. An edge from a node to itself acquires and releases
 * nothing, so such an invocation waits as the destroy function was verified to find it.
 *
 * Returns an error if it does not wait. Nothing has happened then, and the link is idle.
 * The kfunc declines if it can (__coro_offer), or it ends the invocation by the drop path
 * itself. -ENOSPC: the instance is full, which a queue with BPF_COMPUTE_FOLD never is, see
 * bpf_coro_queue_fold(). -ESHUTDOWN: it is closed. -ETIMEDOUT: it is stalled. -EINVAL: the
 * level is out of range. -ENOENT: the program is going away.
 *
 * An invocation that waits is in @inst when the call returns, in order with every dequeue of
 * @inst. So a program that reads a word behind the kfunc sees what an executor stored before
 * the dequeue that did not find the invocation. The kfunc ends with no memory barrier for
 * that, see bpf_coro_instance_look().
 *
 * Any context in which a raw spinlock can be taken.
 */
int bpf_coro_queue_enqueue_hosted(struct bpf_coro_instance *inst, struct bpf_coro_link *link,
				  void *frame, u32 level, struct bpf_prog *prog)
{
	bool held = coro_prog_hold(prog);
	int err;

	err = coro_queue_add(inst, link, frame, level, prog, CORO_LINK_HELD, held ? 0 : -ENOENT);
	if (err && held)
		coro_prog_unhold(prog);
	return err;
}
EXPORT_SYMBOL_GPL(bpf_coro_queue_enqueue_hosted);

/*
 * The body of a BPF kthread found @inst empty, or a bind of the path names it, and it is not
 * the server of the instance yet. It is from here on. Returns 0 then, and an error if the
 * server stays what it was.
 *
 * A closed instance gets no server. Nothing waits in it, and the subsystem may free it.
 *
 * The first server of an instance needs memory for the entry in coro_served. The caller
 * holds the lock of the instance and may be anywhere, so the memory comes from
 * kmalloc_nolock(). If there is none, the instance has no server, and the lease covers it.
 * The next dequeue of a BPF kthread that finds nothing comes here again.
 */
static int coro_instance_serve(struct bpf_coro_instance *inst)
{
	struct coro_served *served, *ended = coro_served_ended(inst);

	lockdep_assert_held(&inst->lock);
	if (inst->closed)
		return -ESHUTDOWN;
	if (!bpf_kthread_in_body())
		return -EINVAL;
	if (!inst->server || ended) {
		served = kmalloc_nolock(sizeof(*served), 0, NUMA_NO_NODE);
		if (!served)
			return -ENOMEM;
		served->inst = inst;
		raw_spin_lock(&coro_served_lock);
		hash_add_rcu(coro_served, &served->node, (unsigned long)inst);
		raw_spin_unlock(&coro_served_lock);
		/* A thread that ends may still have the entry of the server that ended. */
		if (ended)
			call_rcu(&ended->rcu, coro_served_free);
	}
	WRITE_ONCE(inst->server, current);
	return 0;
}

/**
 * bpf_coro_instance_serve - name the calling BPF kthread as the server of an instance
 * @inst: the instance
 *
 * For a path that binds an instance to the thread that serves it. The bind kfunc of the path
 * calls this, and the thread that is bound calls the kfunc, in its body. The keeper takes the
 * caller, and no task that a caller names: only a body knows that it has not ended yet.
 *
 * The call does what a dequeue that finds nothing does, and does not look at what waits. It
 * ends a stall of the instance, whoever calls. And the caller is the server of the instance
 * from here on, until the body of another BPF kthread finds the instance empty or is named:
 * when the body of the server ends, the keeper takes back what is pending with
 * BPF_CORO_QUEUE_SERVER, and the instance is stalled. So a thread that takes as many
 * invocations out as a count says, and never finds its instance empty, is the server too, and
 * pays no dequeue for it.
 *
 * A shut forgets the server. A path that opens the instance again has the thread named
 * again.
 *
 * Returns 0 if the caller is the server now. Otherwise the server is what it was, and the
 * bind passes the error on if it needs a server:
 * - -EINVAL if the caller is not the body of a BPF kthread, in task context. The lease
 *   covers the invocations that such a task leaves behind, as for a dequeue.
 * - -ESHUTDOWN if the instance is closed.
 * - -ENOMEM if the keeper has no memory to remember the server by.
 *
 * Any context in which a raw spinlock can be taken.
 */
int bpf_coro_instance_serve(struct bpf_coro_instance *inst)
{
	unsigned long flags;
	int ret = 0;

	raw_spin_lock_irqsave(&inst->lock, flags);
	WRITE_ONCE(inst->stalled, false);
	if (inst->server != current)
		ret = coro_instance_serve(inst);
	raw_spin_unlock_irqrestore(&inst->lock, flags);
	return ret;
}
EXPORT_SYMBOL_GPL(bpf_coro_instance_serve);

/*
 * The body of a BPF kthread is over: it returned, or the kernel unwound it. The thread asks
 * the instances that it served no more. What waits there would wait until its lease runs out,
 * and what comes would wait as long. So give back what waits, by the drop path, and stall
 * each instance until a program asks it again. The thread itself does this, in the notifier
 * of bpf_kthread_end_notifier_register(), which is in a read section of RCU.
 *
 * The lock of an instance orders the end of its server with everything else. Another thread
 * that found the instance empty first serves it now, and this end leaves it alone. One that
 * asks next ends the stall. A close that came first has forgotten the server, and one that
 * comes next waits for what this end gives back.
 */
static int coro_queue_server_end(struct notifier_block *nb, unsigned long action, void *data)
{
	struct bpf_coro_link *link, *tmp;
	struct bpf_coro_instance *inst;
	struct coro_served *served;
	unsigned long flags;
	bool back;
	u32 level;
	int bkt;

	hash_for_each_rcu(coro_served, bkt, served, node) {
		inst = served->inst;
		if (READ_ONCE(inst->server) != current)
			continue;
		back = false;
		raw_spin_lock_irqsave(&inst->lock, flags);
		if (inst->server == current) {
			/*
			 * The entry leaves the table with the server. It was in the table when
			 * this walk began: the thread has served the instance since before
			 * its body ended, and an entry that leaves the table does not go back.
			 */
			raw_spin_lock(&coro_served_lock);
			hash_del_rcu(&served->node);
			raw_spin_unlock(&coro_served_lock);
			served->gp = get_state_synchronize_rcu();
			WRITE_ONCE(inst->server, (void *)((unsigned long)served | CORO_SERVER_ENDED));
			for (level = 0; level < inst->queue->nr_levels; level++) {
				list_for_each_entry_safe(link, tmp, &inst->pending[level], node) {
					coro_link_back(inst, link, BPF_CORO_QUEUE_SERVER);
					back = true;
				}
			}
			WRITE_ONCE(inst->stalled, true);
			if (back)
				queue_work(coro_queue_wq(inst->queue), &inst->work);
		}
		raw_spin_unlock_irqrestore(&inst->lock, flags);
	}
	return NOTIFY_DONE;
}

static struct notifier_block coro_queue_server_nb = {
	.notifier_call = coro_queue_server_end,
};

static int __init coro_queue_server_init(void)
{
	return bpf_kthread_end_notifier_register(&coro_queue_server_nb);
}
late_initcall(coro_queue_server_init);

/**
 * bpf_coro_queue_dequeue - take a continuation out of an instance for a program
 * @inst: the instance
 * @aux: the program that asks, from the implicit argument of the dequeue kfunc
 *
 * Returns the link of the first invocation that @aux may resume, see
 * bpf_coro_prog_resumed_by(): lower levels first, and first in, first out within a level.
 * Invocations of other programs are skipped. NULL if there is none.
 *
 * The kfunc returns @frame of the link as the handle of its queue. The program then calls
 * the continuation or drops the handle. The keeper counts the link until the invocation
 * has left the hands of the program, see bpf_coro_queue_done().
 *
 * The call also ends a stall of the instance: a program serves it again.
 *
 * The server of an instance is the BPF kthread that last found it empty, or that a bind of
 * the path named with bpf_coro_instance_serve(): the thread that its next invocation waits
 * for. So if the call returns NULL and the caller is the body of a BPF kthread, that thread
 * is the server from here on, until the body of another BPF kthread finds the instance empty
 * or is named. When the body of the server ends, the keeper takes back what is pending in
 * the instance with BPF_CORO_QUEUE_SERVER, and the instance is stalled. A path without a
 * bind writes nothing for this. A task that is not a BPF kthread is never the server, and
 * does not change it: the lease covers the invocations that such a task leaves behind.
 *
 * A call that returns an invocation does not look at the server, and costs nothing for it.
 * So a thread that has never found the instance empty, and that no bind named, is not its
 * server: what waits when its body ends waits for the lease. And a server stays the server
 * while other threads take invocations out and never find the instance empty: its end gives
 * back what waits and stalls the instance once, and the next call ends the stall.
 *
 * The call looks under the lock of @inst, in order with every enqueue. An executor that
 * stores that it stops looking and then calls this once more either gets the invocation of
 * an enqueue, or the caller of that enqueue sees the store, see bpf_coro_instance_look().
 *
 * Any context in which a raw spinlock can be taken.
 */
struct bpf_coro_link *bpf_coro_queue_dequeue(struct bpf_coro_instance *inst,
					     const struct bpf_prog_aux *aux)
{
	struct bpf_coro_queue *q = inst->queue;
	struct bpf_coro_link *link, *found = NULL;
	unsigned long flags;
	bool held = false;
	u32 level;

	if (WARN_ON_ONCE(!aux))
		return NULL;
	raw_spin_lock_irqsave(&inst->lock, flags);
	WRITE_ONCE(inst->stalled, false);
	for (level = 0; level < q->nr_levels && !found; level++) {
		list_for_each_entry(link, &inst->pending[level], node) {
			if (bpf_coro_prog_resumed_by(link->prog, aux)) {
				found = link;
				break;
			}
		}
	}
	if (found) {
		list_del(&found->node);
		found->state = CORO_LINK_TAKEN;
		held = found->flags & CORO_LINK_HELD;
		found->flags &= ~CORO_LINK_HELD;
		WRITE_ONCE(inst->nr, inst->nr - 1);
		inst->out++;
		inst->handed = true;
		if (found->flags & CORO_LINK_DESTROY) {
			raw_spin_lock(&q->lock);
			list_add(&found->node, &q->taken);
			raw_spin_unlock(&q->lock);
		}
	} else if (unlikely(inst->server != current) && (current->flags & PF_KTHREAD) && in_task()) {
		/*
		 * The caller found nothing, and the next invocation waits for it. It is the
		 * server already nearly always. Another caller is the body of a BPF kthread only
		 * if it is a kernel thread in its own context.
		 */
		coro_instance_serve(inst);
	}
	raw_spin_unlock_irqrestore(&inst->lock, flags);
	/*
	 * The caller keeps the code of the frame alive from here on. A frame with a destroy
	 * function was held by bpf_coro_keep().
	 */
	if (found && held)
		coro_prog_unhold(found->prog);
	else if (found)
		bpf_prog_put(found->prog);
	return found;
}
EXPORT_SYMBOL_GPL(bpf_coro_queue_dequeue);

/**
 * bpf_coro_queue_done - an invocation leaves the hands of a program
 * @link: the link in the object of the invocation
 *
 * Every kfunc that takes an invocation of the path from a program calls this first: each
 * end kfunc, and each kfunc that suspends into a queue that the keeper does not keep.
 * bpf_coro_queue_enqueue() and bpf_coro_queue_enqueue_hosted() do it themselves. That is how
 * the keeper learns that the call of a continuation is over.
 *
 * Returns true if the kfunc goes on: the link is idle. Returns false if the keeper is
 * taking the invocation back. The caller is the destroy function of the frame then. The
 * kfunc does nothing, and @drop of the queue ends the object when the destroy function has
 * returned.
 *
 * The keeper stops counting the invocation here, and not where the kfunc returns. A close
 * waits for the kfunc all the same, and so can a subsystem that waits for one object, see
 * bpf_coro_queue_synchronize().
 *
 * A path whose programs can park an invocation after they took it out of a queue of the
 * keeper cannot use the keeper: no kfunc of the path sees the invocation leave.
 *
 * Any context in which a raw spinlock can be taken.
 */
bool bpf_coro_queue_done(struct bpf_coro_link *link)
{
	struct bpf_coro_instance *inst = READ_ONCE(link->inst);
	unsigned long flags;
	bool taken;

	if (!inst)
		return true;
	raw_spin_lock_irqsave(&inst->lock, flags);
	taken = link->state == CORO_LINK_TAKEN;
	if (taken) {
		coro_link_untake(inst, link);
		coro_link_idle(link);
		coro_instance_put(inst);
	} else {
		WARN_ON_ONCE(link->state != CORO_LINK_BACK);
	}
	raw_spin_unlock_irqrestore(&inst->lock, flags);
	return taken;
}
EXPORT_SYMBOL_GPL(bpf_coro_queue_done);

/**
 * bpf_coro_queue_drop - a program drops the handle of a continuation
 * @link: the link that bpf_coro_queue_dequeue() returned for the handle
 *
 * Call it in the drop kfunc of the queue. The keeper ends the invocation by the drop path,
 * with BPF_CORO_QUEUE_DROP, from the work of the instance: a kfunc runs inside a program
 * and cannot destroy a frame itself. The kfunc does not use the object after the call: the
 * work may have given it back by then.
 *
 * The drop kfunc of a queue whose frames are all in a host can end the object in line
 * instead. It calls bpf_coro_queue_done() and follows the drop path itself, like an end
 * kfunc. Unlike an end kfunc it may be called in no read section, so it enters a read
 * section of RCU for the call and for what it does with the object after it, see
 * bpf_coro_queue_synchronize().
 *
 * The keeper holds no program for a frame in a host that a program took out. If @drop of the
 * queue runs the destroy function of such a frame, the drop kfunc calls bpf_coro_keep() for
 * the frame before this call, see bpf_coro_queue_enqueue_hosted().
 *
 * Any context in which a raw spinlock can be taken.
 */
void bpf_coro_queue_drop(struct bpf_coro_link *link)
{
	struct bpf_coro_instance *inst = link->inst;
	unsigned long flags;

	/* Only the program that holds the handle changes the link while it is taken. */
	if (WARN_ON_ONCE(!inst || link->state != CORO_LINK_TAKEN))
		return;
	/* The kernel destroys the frame, so it holds the program again. */
	if (link->flags & CORO_LINK_DESTROY)
		bpf_coro_keep(link->frame);
	/*
	 * A program can drop a handle outside any read section. The call uses nothing of the
	 * instance behind the lock: a work that runs already may give the link back at once,
	 * and a close may return then.
	 */
	raw_spin_lock_irqsave(&inst->lock, flags);
	coro_link_untake(inst, link);
	link->state = CORO_LINK_BACK;
	link->cause = BPF_CORO_QUEUE_DROP;
	list_add_tail(&link->node, &inst->back);
	queue_work(coro_queue_wq(inst->queue), &inst->work);
	raw_spin_unlock_irqrestore(&inst->lock, flags);
}
EXPORT_SYMBOL_GPL(bpf_coro_queue_drop);

/**
 * bpf_coro_queue_taken - find the link of a handle whose frame has a destroy function
 * @q: the queue of the handle
 * @frame: the handle that the program passed to the drop kfunc
 *
 * Such a frame is memory of the program, and the kfunc gets nothing but the frame. A frame
 * in a host needs no search: the kfunc finds the object around the frame.
 *
 * Returns the link, for bpf_coro_queue_drop(). NULL if no program holds such a handle,
 * which the verifier excludes.
 *
 * Any context in which a raw spinlock can be taken.
 */
struct bpf_coro_link *bpf_coro_queue_taken(struct bpf_coro_queue *q, void *frame)
{
	struct bpf_coro_link *link, *found = NULL;
	unsigned long flags;

	/*
	 * Newest first. A continuation can free its frame before it ends the invocation, and
	 * the next frame at that address can be taken out while the old link is still here.
	 * Nobody holds a handle to the old one.
	 */
	raw_spin_lock_irqsave(&q->lock, flags);
	list_for_each_entry(link, &q->taken, node) {
		if (link->frame == frame) {
			found = link;
			break;
		}
	}
	raw_spin_unlock_irqrestore(&q->lock, flags);
	return found;
}
EXPORT_SYMBOL_GPL(bpf_coro_queue_taken);

/**
 * bpf_coro_queue_take_back - take one invocation back by its object
 * @link: the link in the object, whose frame is in the object
 *
 * For the kernel code that wants one object back now: an opener at its join, or a
 * completion that finds its request waiting.
 *
 * Returns true if the invocation was pending, in whichever instance. The caller has the
 * object again and ends it itself, in its own context: no callback follows. Returns false if
 * it was not pending: a program has it, it ended, or the keeper is giving it back.
 *
 * The caller names no instance: the link has the one that it is in, and the lock of that
 * instance protects the link. A continuation may suspend the invocation again while the call
 * runs, into another instance too, and the call finds it there or finds that the program
 * still has it. The caller keeps the instances alive that the object can wait in.
 *
 * Only for a frame in a host. A frame with a destroy function is destroyed in the context
 * of the queue, which the caller may not be in. The keeper has put the program of the frame
 * when the call returns, so a caller that runs the destroy function holds the program itself.
 *
 * Any context in which a raw spinlock can be taken.
 */
bool bpf_coro_queue_take_back(struct bpf_coro_link *link)
{
	struct bpf_coro_instance *inst;
	unsigned long flags;
	bool pending;

	for (;;) {
		inst = READ_ONCE(link->inst);
		/* Idle: it ended, or it never waited. */
		if (!inst)
			return false;
		raw_spin_lock_irqsave(&inst->lock, flags);
		/* Only the holder of this lock takes the link out of @inst. */
		if (likely(READ_ONCE(link->inst) == inst))
			break;
		raw_spin_unlock_irqrestore(&inst->lock, flags);
	}
	pending = link->state == CORO_LINK_PENDING &&
		  !WARN_ON_ONCE(link->flags & CORO_LINK_DESTROY);
	if (pending) {
		list_del(&link->node);
		WRITE_ONCE(inst->nr, inst->nr - 1);
		coro_link_idle(link);
	}
	raw_spin_unlock_irqrestore(&inst->lock, flags);
	if (pending)
		coro_prog_unhold(link->prog);
	return pending;
}
EXPORT_SYMBOL_GPL(bpf_coro_queue_take_back);

/**
 * bpf_coro_instance_age - how long the oldest pending invocation of an instance has waited
 * @inst: an instance of a queue with a lease
 *
 * For a subsystem whose programs bound a wait below the lease: it wraps this in a kfunc, and
 * an executor that finds the age above its bound takes continuations out until it is not.
 *
 * Returns the time in ns since the invocation that waits longest in @inst was suspended, at
 * whatever level it waits and whichever program may resume it. The time is 1 at least, so 0
 * says that nothing is pending.
 *
 * The keeper has the time of a suspension from the lease, so the queue has one. It warns
 * once and returns 0 for a queue whose invocations may wait forever.
 *
 * Any context in which a raw spinlock can be taken. The call takes the lock of the instance:
 * the links at the heads of the levels are not safe to read without it. The answer is a
 * snapshot. An invocation that comes later is younger than every one that waits, so the age
 * of the oldest one grows with the clock, and drops only when a program takes that one out
 * or the keeper takes it back. A reader that races with that sees the age of an invocation
 * that has just left.
 */
u64 bpf_coro_instance_age(struct bpf_coro_instance *inst)
{
	struct bpf_coro_queue *q = inst->queue;
	struct bpf_coro_link *link;
	unsigned long flags;
	u64 due = U64_MAX;
	u32 level;

	if (WARN_ON_ONCE(q->lease_ns == BPF_COMPUTE_KEEP_INF))
		return 0;
	if (!bpf_coro_instance_pending(inst))
		return 0;
	raw_spin_lock_irqsave(&inst->lock, flags);
	for (level = 0; level < q->nr_levels; level++) {
		link = list_first_entry_or_null(&inst->pending[level], struct bpf_coro_link, node);
		if (link)
			due = min(due, link->due);
	}
	raw_spin_unlock_irqrestore(&inst->lock, flags);
	if (due == U64_MAX)
		return 0;
	/* The invocation was suspended one lease before it is due. */
	return max_t(s64, ktime_get_ns() + q->lease_ns - due, 1);
}
EXPORT_SYMBOL_GPL(bpf_coro_instance_age);

/**
 * bpf_coro_instance_look - count the invocations that wait, in order with the enqueues
 * @inst: the instance
 *
 * For code that a waker must not miss and that takes no continuation out, like kernel code
 * that binds a thread to an object: it stores what the waker reads, and then it looks here.
 *
 * Returns the number of invocations that wait in @inst, read under the lock of the instance.
 * An enqueue puts its invocation there under that lock. So of an enqueue and a look one is
 * first. Either the look counts the invocation, or what the caller of the look stored before
 * it is there for the caller of the enqueue when the enqueue has returned. Neither side needs
 * a memory barrier for that, on any architecture. bpf_coro_queue_dequeue() looks in the same
 * order, see "The order of an enqueue and a look" in
 * Documentation/bpf/computation_graph.rst.
 *
 * bpf_coro_instance_pending() takes no lock and is in no such order. Code that pairs it with
 * a waker needs a full barrier on both sides: behind its store, and behind the enqueue.
 *
 * Any context in which a raw spinlock can be taken.
 */
u32 bpf_coro_instance_look(struct bpf_coro_instance *inst)
{
	unsigned long flags;
	u32 nr;

	raw_spin_lock_irqsave(&inst->lock, flags);
	nr = inst->nr;
	raw_spin_unlock_irqrestore(&inst->lock, flags);
	return nr;
}
EXPORT_SYMBOL_GPL(bpf_coro_instance_look);

/**
 * bpf_coro_queue_fold - make a request part of the pending invocation of its object
 * @inst: an instance of a queue with BPF_COMPUTE_FOLD
 * @link: the link in the object that the request is for
 * @fold: add the request to the object of @link. It runs under the lock of the instance
 *	with interrupts off, so it does not sleep and calls nothing of the keeper. Can be
 *	NULL if the subsystem has nothing to add.
 * @arg: passed to @fold
 *
 * The capacity of a queue with BPF_COMPUTE_FOLD counts for each object. An object has one
 * link, so one invocation of it is pending at most, and an instance takes any number of
 * objects. The subsystem calls this before it starts an invocation for a request.
 *
 * Returns true if an invocation of the object was pending in @inst. It has not been handed
 * out, so its continuation sees what @fold did, and the request is served. Returns false
 * if none was pending there: a program has it, or the object is idle. The caller starts an
 * invocation for the request, or serves it without a program.
 *
 * Any context in which a raw spinlock can be taken.
 */
bool bpf_coro_queue_fold(struct bpf_coro_instance *inst, struct bpf_coro_link *link,
			 void (*fold)(struct bpf_coro_link *link, void *arg), void *arg)
{
	unsigned long flags;
	bool pending;

	WARN_ON_ONCE(inst->queue->full != BPF_COMPUTE_FOLD);
	raw_spin_lock_irqsave(&inst->lock, flags);
	/* The lock of @inst protects the state of a link that is in @inst. */
	pending = READ_ONCE(link->inst) == inst && link->state == CORO_LINK_PENDING;
	if (pending && fold)
		fold(link, arg);
	raw_spin_unlock_irqrestore(&inst->lock, flags);
	return pending;
}
EXPORT_SYMBOL_GPL(bpf_coro_queue_fold);
