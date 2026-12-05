// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

#include <linux/bpf.h>
#include <linux/bpf_computation_graph.h>
#include <linux/bpf_coro.h>
#include <linux/bpf_coro_queue.h>
#include <linux/bpf_verifier.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/sched/clock.h>
#include "protocol.h"
#include "mib.h"

#include "take_graph.h"

/*
 * The takes of the subflows of an MPTCP connection.
 *
 * A send moves the data that it queued on the connection onto the subflows that the
 * scheduler picks. It does so in the system call of the sender, each subflow under the lock
 * of its socket. Where BPF threads run the receive and transmit work of a subflow, they
 * hold that lock for the work. The sender then spins on the lock, and the receive work that
 * arrives meanwhile goes to the backlog of the subflow, for the sender to do.
 *
 * A connection can ask that its sends do not push, see mptcp_set_take(). Such a send starts
 * a take for each subflow that the scheduler picked. A take is the push of the share of one
 * subflow: the data of the connection that the scheduler gave it. It is one invocation of
 * the path "mptcp_take". net/mptcp/take_graph.h has the graph, and says what a program may
 * do at each node. The verifier holds every program to it, see
 * Documentation/bpf/computation_graph.rst. An extension is a struct bpf_mptcp_take_ops:
 *
 *	take(subflow):
 *		frame = bpf_coro_frame_alloc_mptcp_subflow(size, subflow);
 *		bpf_mptcp_take_enqueue(frame, queue);	the take waits for a thread
 *	or:
 *		bpf_mptcp_take_push(subflow);		the caller pushes
 *	the continuation of the frame, which a thread calls with bottom halves off:
 *		bpf_mptcp_take_push(subflow);		the thread pushes
 *
 * The push at a thread. mptcp_subflow_take() is the push of MPTCP in the context of a
 * subflow, under the lock of the subflow and the data lock. It pushes the first chunk of
 * the subflow and asks the scheduler for the rest. Where the scheduler gives a chunk to
 * another subflow, the take starts a take for that subflow, and the extension places it.
 * So the sender takes the lock of no subflow, and a subflow is pushed where its other work
 * runs.
 *
 * One take for each subflow. A subflow hosts the frame of its take, so it has one take at a
 * time. The keeper has a take from its suspension until a thread ends it or the kernel has
 * it back, and the link of the subflow is busy for that long, see bpf_coro_link_idle(). A
 * request comes under the data lock. If it finds the link busy it starts nothing: it is part
 * of that take. Whoever ends the take reads the connection under the data lock, after the
 * link has turned idle. So the take pushes what the request is for, or the next request
 * starts a take. This is how the queue folds.
 *
 * The queue "take". The keeper of the kernel keeps it, see <linux/bpf_coro_queue.h>. It has
 * MPTCP_TAKE_QUEUES instances, and a program names one by its index. The extension chooses
 * the thread that serves an instance. A thread takes a continuation out with
 * bpf_mptcp_take_dequeue(), and calls it or drops it with bpf_mptcp_take_drop().
 *
 * The handback. The kernel pushes for a take that no thread ends: a take that is pending
 * when the thread that served its instance ends, a take that is still pending after
 * MPTCP_TAKE_KEEP_NS, a take that is pending when the extension goes away, and a take whose
 * continuation a thread dropped. See mptcp_take_dropped().
 *
 * The keeper remembers the server of an instance: the BPF thread that last found it empty,
 * as a thread does that asks until nothing is left before it parks. The keeper gives back
 * what is pending there when the body of that thread ends. An instance whose server ended,
 * or whose lease ran out, takes nothing until a program asks it for a take again. The
 * callers push meanwhile. So a server that ends costs a connection no wait. A thread that
 * lives and stops asking costs it one lease and no more, and so does a thread that ends and
 * never found the instance empty. The path has no code for the end of a thread.
 *
 * No program. A connection keeps what it asked for when the programs are gone. The graph
 * names a static key, which is on while a program that takes part in the path is loaded: the
 * member, a program whose threads serve a queue, a sockops program that asks. While the key
 * is off, a send of a connection that asked pushes as any other send, see mptcp_takes(), and
 * the close of a subflow does not look for a take, see mptcp_take_cancel().
 *
 * The life of a subflow. A take holds a reference to the socket of its subflow. The context
 * of the subflow has the link and the frame of the take, and the push reads the connection.
 * So a subflow that leaves its connection ends its take first, see mptcp_take_cancel(). It
 * waits until the link is idle. The code that ended the take may still run then, in a read
 * section of RCU, and the context of a subflow is freed after a grace period.
 */

/* The extension. One is attached at a time. */
static struct bpf_mptcp_take_ops __rcu *mptcp_take_ops;
/* Serializes the attachment of extensions, and the closing of the instances. */
static DEFINE_MUTEX(mptcp_take_mutex);

static void mptcp_take_dropped(struct bpf_coro_instance *inst, struct bpf_coro_link *link,
			       enum bpf_coro_queue_cause cause);

/* The queue "take" of the graph, as the keeper keeps it. */
static struct bpf_coro_queue mptcp_take_kept = {
	.graph = &mptcp_take_graph,
	.queue = TAKE_Q,
	.drop = mptcp_take_dropped,
};

/* The instances of the queue. Senders and threads of different instances share no line. */
static struct mptcp_take_inst {
	struct bpf_coro_instance inst;
} ____cacheline_aligned_in_smp mptcp_take_insts[MPTCP_TAKE_QUEUES];

/* The subflow whose frame @frame is. */
static struct mptcp_subflow_context *mptcp_take_frame_subflow(void *frame)
{
	return bpf_coro_frame_host(frame, struct mptcp_subflow_context, bpf_take_frame);
}

/*
 * End a take that was suspended: push the share of the subflow, and drop the reference of
 * the take. A thread called a function of the frame, or the keeper gives the take back.
 *
 * The link of the subflow is idle. The push reads the connection after that, so a send
 * that publishes after that read starts a take for the subflow again.
 *
 * Context: bottom halves off, in a read section of RCU that began before the link turned
 * idle. The context of the subflow is freed after a grace period, see mptcp_take_cancel().
 */
static void mptcp_take_run(struct mptcp_subflow_context *subflow)
{
	struct sock *ssk = mptcp_subflow_tcp_sock(subflow);

	mptcp_subflow_take(subflow);
	sock_put(ssk);
}

/*
 * The keeper gives a take back: the thread that served its instance ended, its lease ran
 * out, the extension goes away with the take pending, or a thread dropped the continuation.
 * This is the drop path of the queue, which hands the take back for every cause: the kernel
 * pushes. It runs in the work of the instance, in a read section of RCU that the keeper
 * entered before the link turned idle. The push does not sleep.
 */
static void mptcp_take_dropped(struct bpf_coro_instance *inst, struct bpf_coro_link *link,
			       enum bpf_coro_queue_cause cause)
{
	struct mptcp_subflow_context *subflow;

	subflow = container_of(link, struct mptcp_subflow_context, take_link);
	MPTCP_INC_STATS(sock_net(mptcp_subflow_tcp_sock(subflow)), MPTCP_MIB_TAKEBACK);
	local_bh_disable();
	mptcp_take_run(subflow);
	local_bh_enable();
}

/**
 * mptcp_take_enter() - start a take for a subflow, and let the extension place it
 * @subflow: a subflow that the scheduler picked
 *
 * One invocation of the path "mptcp_take", unless the keeper has a take of the subflow: the
 * request is part of that one then.
 *
 * Context: the data lock of the connection held.
 *
 * Return: true if a take of the subflow waits for a thread, is with one, or is on its way
 * back to the kernel. false if the caller pushes: no extension is attached, or the extension
 * left the push to the caller.
 */
bool mptcp_take_enter(struct mptcp_subflow_context *subflow)
{
	const struct bpf_mptcp_take_ops *ops;

	/*
	 * The fold. Whoever ends the take reads the connection under the data lock only once
	 * the link is idle, so it sees what this request is for.
	 */
	if (!bpf_coro_link_idle(&subflow->take_link))
		return true;
	rcu_read_lock();
	ops = rcu_dereference(mptcp_take_ops);
	if (!ops) {
		rcu_read_unlock();
		return false;
	}
	/*
	 * What the member did, see bpf_mptcp_take_enqueue(). The link does not say: a thread
	 * may have ended the take by now.
	 */
	subflow->take_handed = false;
	/* The member owns the take: it suspends it, or ends it with bpf_mptcp_take_push(). */
	ops->take(subflow);
	rcu_read_unlock();
	return subflow->take_handed;
}

/**
 * __mptcp_take_cancel() - end the take of a subflow that leaves its connection
 * @subflow: the subflow
 *
 * A subflow has no take when it leaves: its context is freed, and the connection may be.
 * A take that is pending is taken back here, and nothing is pushed for it: the caller gives
 * the data of the subflow to the others. A take that a thread took out, or that the keeper
 * is giving back, ends by itself. Neither sleeps with it, and the call waits until the link
 * of the subflow is idle.
 *
 * The kfunc or the callback that ended the take may still run then. It is in a read section
 * of RCU that began before the link turned idle, and the context of the subflow is freed
 * after a grace period. It takes the lock of the subflow. It finds the subflow in its
 * connection still, owned by the caller, or closing, see mptcp_subflow_take().
 *
 * No take starts for the subflow from here on: the caller owns the connection, and it is
 * not a send that leaves its push to takes.
 *
 * mptcp_take_cancel() calls this while a program of the path is loaded.
 *
 * Context: process context, the connection owned. May sleep.
 */
void __mptcp_take_cancel(struct mptcp_subflow_context *subflow)
{
	while (!bpf_coro_link_idle(&subflow->take_link)) {
		if (bpf_coro_queue_take_back(&subflow->take_link)) {
			/* The connection holds a reference too. */
			__sock_put(mptcp_subflow_tcp_sock(subflow));
			return;
		}
		schedule_timeout_uninterruptible(1);
	}
}

__bpf_kfunc_start_defs();

/**
 * bpf_coro_frame_alloc_mptcp_subflow - the coroutine frame of a take, in the subflow
 * @size__k: the size of the frame, which the verifier checked against MPTCP_TAKE_FRAME
 * @subflow__coro_host: the invocation, at the node "scheduled"
 * @aux: the program
 *
 * The frame is there for as long as the program has the subflow, and nothing frees it.
 * Returns the frame. Returns NULL for a program whose last reference is gone.
 */
__bpf_kfunc void *
bpf_coro_frame_alloc_mptcp_subflow(u64 size__k, struct mptcp_subflow_context *subflow__coro_host,
				   struct bpf_prog_aux *aux)
{
	return bpf_coro_frame_in(subflow__coro_host->bpf_take_frame, aux);
}

/**
 * bpf_mptcp_take_enqueue - suspend a take into an instance of the queue "take"
 * @frame__coro_defer: the frame of the take, from bpf_coro_frame_alloc_mptcp_subflow(),
 *	with the invocation in one of its slots
 * @queue: the index of the instance, below MPTCP_TAKE_QUEUES
 * @aux: the program
 *
 * The edge from "scheduled" to "handed". The kernel keeps the frame in the subflow. A
 * program that is bound to this one takes the continuation out with
 * bpf_mptcp_take_dequeue() and calls it. The kfunc never resumes the frame itself.
 *
 * The kernel hands a take back at once if it cannot wait: the thread that served the
 * instance ended or the lease of the instance ran out, and no program has asked it for a
 * take since, the extension is going away, or @queue is out of range. The caller of the
 * entry pushes then, as for a take that ended at "scheduled".
 *
 * The kfunc wakes nobody. The program wakes the thread that serves the instance with
 * bpf_task_wake(). A take that waits is in the instance when the call returns, in order
 * with every bpf_mptcp_take_dequeue() of the instance. So a thread can store that it stops
 * looking and then ask the instance once more, and a program that reads here after the call
 * that the thread still looks can leave the wake out. The kfunc ends with no memory barrier
 * for that, see bpf_coro_queue_enqueue_hosted().
 */
__bpf_kfunc void bpf_mptcp_take_enqueue(void *frame__coro_defer, u32 queue,
					struct bpf_prog_aux *aux)
{
	struct mptcp_subflow_context *subflow = mptcp_take_frame_subflow(frame__coro_defer);
	struct sock *ssk = mptcp_subflow_tcp_sock(subflow);

	if (queue >= MPTCP_TAKE_QUEUES)
		return;
	/* Before a thread can find the take: its end reads the stamp, and drops the reference. */
	sock_hold(ssk);
	subflow->take_stamp = local_clock();
	if (bpf_coro_queue_enqueue_hosted(&mptcp_take_insts[queue].inst, &subflow->take_link,
					  frame__coro_defer, 0, aux->prog)) {
		/* The connection holds a reference too. */
		__sock_put(ssk);
		return;
	}
	/* For the caller of the entry, which holds the data lock as this code does. */
	subflow->take_handed = true;
	MPTCP_INC_STATS(sock_net(ssk), MPTCP_MIB_TAKEQUEUED);
}

/**
 * bpf_mptcp_take_dequeue - take a continuation out of an instance of the queue "take"
 * @queue: the index of the instance
 * @aux: the program
 *
 * Returns the continuation of the first take in the instance whose frame @aux may resume,
 * see bpf_coro_prog_resumed_by(). Returns NULL if there is none, or if @queue is out of
 * range. The program calls the continuation or drops it with bpf_mptcp_take_drop(), and
 * does not sleep before. It has bottom halves off: the continuation pushes under the locks
 * of sockets.
 */
__bpf_kfunc struct bpf_mptcp_take_cont *bpf_mptcp_take_dequeue(u32 queue,
							       struct bpf_prog_aux *aux)
{
	struct bpf_coro_link *link;

	if (queue >= MPTCP_TAKE_QUEUES)
		return NULL;
	link = bpf_coro_queue_dequeue(&mptcp_take_insts[queue].inst, aux);
	return link ? link->frame : NULL;
}

/**
 * bpf_mptcp_take_drop - give a continuation back without calling it
 * @cont: the handle from bpf_mptcp_take_dequeue()
 *
 * The drop path of the queue hands the take back: the kernel pushes, from the work of the
 * instance. The kfunc needs no context for that reason.
 */
__bpf_kfunc void bpf_mptcp_take_drop(struct bpf_mptcp_take_cont *cont)
{
	bpf_coro_queue_drop(&mptcp_take_frame_subflow(cont)->take_link);
}

/**
 * bpf_mptcp_take_push - end a take: push the share of the subflow
 * @subflow: the invocation, at any node
 *
 * At "handed" the kfunc pushes, in the thread that called a function of the frame, under
 * the lock of the subflow and the data lock of the connection. It leaves the push to the
 * owner of the subflow or of the connection if there is one, see mptcp_subflow_take(). The
 * resume function and the destroy function of a frame both have the take at "handed": a
 * thread calls either one.
 *
 * At "scheduled" the caller of the entry holds the data lock, and the push needs the lock
 * of the subflow first. So the kfunc pushes nothing there. The caller pushes when it has
 * let go of the data lock, as it does without an extension.
 *
 * The kfunc runs with bottom halves off at both nodes.
 */
__bpf_kfunc void bpf_mptcp_take_push(struct mptcp_subflow_context *subflow)
{
	u64 stamp;

	/*
	 * At "scheduled". The keeper has nothing of the subflow while take() runs, and it has
	 * the take while a function of the frame runs, see bpf_coro_link_idle().
	 */
	if (bpf_coro_link_idle(&subflow->take_link))
		return;
	/* The next take of the subflow writes the stamp, and it can start once the link is idle. */
	stamp = subflow->take_stamp;
	/*
	 * At "handed". The keeper learns here that the call is over, and the link is idle
	 * from here on. Only then does the push read the connection.
	 */
	if (WARN_ON_ONCE(!bpf_coro_queue_done(&subflow->take_link)))
		return;
	MPTCP_ADD_STATS(sock_net(mptcp_subflow_tcp_sock(subflow)), MPTCP_MIB_TAKEWAITNS,
			local_clock() - stamp);
	mptcp_take_run(subflow);
}

__bpf_kfunc_end_defs();

static void bpf_mptcp_take_ops__take(struct mptcp_subflow_context *subflow__ref)
{
}

static struct bpf_mptcp_take_ops __bpf_mptcp_take_ops_stubs = {
	.take = bpf_mptcp_take_ops__take,
};

/*
 * The kfuncs of the path "mptcp_take". The graph says which of them a program may call, at
 * which node and in which context. The entry is a struct_ops program. A continuation is
 * verified as code of a syscall program, which a thread that takes it out is as well. So
 * the set is registered for both types, with no filter.
 *
 * An extension places the takes of every connection that asks, and its threads run with the
 * credentials of the kernel. So the graph states CAP_NET_ADMIN, and the verifier loads a
 * program that takes part in the path for a task that has it in the initial user namespace.
 * The attachment has no check of its own.
 */
BTF_KFUNCS_START(mptcp_take_kfunc_ids)
BTF_ID_FLAGS(func, bpf_coro_frame_alloc_mptcp_subflow,
	     KF_ACQUIRE | KF_RET_NULL | KF_IMPLICIT_ARGS)
BTF_ID_FLAGS(func, bpf_mptcp_take_enqueue, KF_CORO_ENQ | KF_IMPLICIT_ARGS)
BTF_ID_FLAGS(func, bpf_mptcp_take_dequeue,
	     KF_CORO_DEQ | KF_ACQUIRE | KF_RET_NULL | KF_IMPLICIT_ARGS)
BTF_ID_FLAGS(func, bpf_mptcp_take_drop, KF_RELEASE)
BTF_ID_FLAGS(func, bpf_mptcp_take_push, KF_RELEASE)
BTF_KFUNCS_END(mptcp_take_kfunc_ids)

BTF_ID_LIST_SINGLE(mptcp_take_alloc_id, func, bpf_coro_frame_alloc_mptcp_subflow)

static const struct btf_kfunc_id_set mptcp_take_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &mptcp_take_kfunc_ids,
};

static const struct bpf_verifier_ops bpf_mptcp_take_verifier_ops = {
	.get_func_proto = bpf_base_func_proto,
	.is_valid_access = bpf_tracing_btf_ctx_access,
};

static int bpf_mptcp_take_ops_init(struct btf *btf)
{
	return 0;
}

static int bpf_mptcp_take_ops_init_member(const struct btf_type *t,
					  const struct btf_member *member,
					  void *kdata, const void *udata)
{
	return 0;
}

static int bpf_mptcp_take_ops_validate(void *kdata)
{
	struct bpf_mptcp_take_ops *ops = kdata;

	return ops->take ? 0 : -EINVAL;
}

static int bpf_mptcp_take_ops_reg(void *kdata, struct bpf_link *link)
{
	int err = 0;
	u32 i;

	mutex_lock(&mptcp_take_mutex);
	if (rcu_access_pointer(mptcp_take_ops)) {
		err = -EBUSY;
	} else {
		for (i = 0; i < MPTCP_TAKE_QUEUES; i++)
			bpf_coro_instance_open(&mptcp_take_insts[i].inst);
		rcu_assign_pointer(mptcp_take_ops, kdata);
	}
	mutex_unlock(&mptcp_take_mutex);
	return err;
}

static void bpf_mptcp_take_ops_unreg(void *kdata, struct bpf_link *link)
{
	bool wait = false;
	u32 i;

	mutex_lock(&mptcp_take_mutex);
	if (rcu_access_pointer(mptcp_take_ops) == kdata) {
		rcu_assign_pointer(mptcp_take_ops, NULL);
		/* No entry runs any more, so no take is suspended from here on. */
		synchronize_rcu();
		/*
		 * The takes that are pending go back to the kernel, which pushes for them. The
		 * shut of an instance waits for the takes that threads took out. The kfuncs
		 * that end them may still run then, and one wait is for those of every
		 * instance.
		 */
		for (i = 0; i < MPTCP_TAKE_QUEUES; i++)
			wait |= bpf_coro_instance_shut(&mptcp_take_insts[i].inst);
		if (wait)
			bpf_coro_queue_synchronize(&mptcp_take_kept);
	}
	mutex_unlock(&mptcp_take_mutex);
}

static struct bpf_struct_ops bpf_bpf_mptcp_take_ops = {
	.verifier_ops = &bpf_mptcp_take_verifier_ops,
	.reg = bpf_mptcp_take_ops_reg,
	.unreg = bpf_mptcp_take_ops_unreg,
	.validate = bpf_mptcp_take_ops_validate,
	.init_member = bpf_mptcp_take_ops_init_member,
	.init = bpf_mptcp_take_ops_init,
	.name = "bpf_mptcp_take_ops",
	.cfi_stubs = &__bpf_mptcp_take_ops_stubs,
	.owner = THIS_MODULE,
};

/*
 * The graph comes first: no program must get a subflow before the verifier knows the graph,
 * and the keeper reads the rules of the queue from the registered graph.
 */
static int __init mptcp_take_init(void)
{
	int ret;
	u32 i;

	ret = bpf_computation_graph_register(&mptcp_take_graph);
	ret = ret ?: bpf_coro_queue_init(&mptcp_take_kept);
	if (ret)
		return ret;
	for (i = 0; i < MPTCP_TAKE_QUEUES; i++)
		bpf_coro_instance_init(&mptcp_take_insts[i].inst, &mptcp_take_kept);
	ret = register_btf_kfunc_id_set(BPF_PROG_TYPE_STRUCT_OPS, &mptcp_take_kfunc_set);
	ret = ret ?: register_btf_kfunc_id_set(BPF_PROG_TYPE_SYSCALL, &mptcp_take_kfunc_set);
	ret = ret ?: bpf_coro_register_host_type(mptcp_take_alloc_id[0], MPTCP_TAKE_FRAME, false,
						 BPF_PROG_TYPE_SYSCALL);
	return ret ?: register_bpf_struct_ops(&bpf_bpf_mptcp_take_ops, bpf_mptcp_take_ops);
}
late_initcall(mptcp_take_init);
