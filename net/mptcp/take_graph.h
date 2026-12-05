/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The computation graph of the take of an MPTCP subflow. net/mptcp/take.c has the code.
 *
 * This file uses nothing but <linux/bpf_computation_graph.h>. The build compiles it for the
 * host as well, to check the graph, see scripts/Makefile.computation_graph.
 */
#ifndef _NET_MPTCP_TAKE_GRAPH_H
#define _NET_MPTCP_TAKE_GRAPH_H

#include <linux/bpf_computation_graph.h>

/*
 * How long a take may stay pending in a queue, in nanoseconds. The share of the subflow is
 * data that its connection wants sent, and nobody sends it while the take waits. The kernel
 * pushes for a take that is still pending after this long.
 */
#define MPTCP_TAKE_KEEP_NS	1000000000ULL

/*
 * The key of the path. It is on while a program that takes part in the path is loaded. No
 * subflow has a take while it is off, and no send leaves its push to takes, see
 * mptcp_take_cancel() and mptcp_takes().
 */
DEFINE_BPF_COMPUTE_KEY(mptcp_take);

/*
 * The path "mptcp_take": one take of a subflow. A take is the push of the share of the
 * subflow: the data of its connection that the scheduler gave it.
 *
 * An invocation starts where the kernel would push for a subflow that the scheduler picked.
 * It ends when the share is pushed, or when the push is left to the caller.
 *
 * The kernel calls bpf_mptcp_take_ops.take() with the subflow at "scheduled". The caller
 * holds the data lock of the connection, so the member runs with bottom halves off and does
 * not sleep. What a program may do at each node:
 *
 * "scheduled": the scheduler picked the subflow, and the caller holds the data lock.
 * - bpf_coro_frame_alloc_mptcp_subflow() gives the frame of the take, in the subflow.
 * - bpf_mptcp_take_enqueue() suspends the take into an instance of the queue "take". A BPF
 *   thread resumes the continuation at "handed".
 * - bpf_mptcp_take_push() ends the invocation and leaves the push to the caller. The caller
 *   pushes when it has let go of the data lock, as it does without an extension. The push
 *   needs the lock of the subflow, which the caller cannot take under the data lock.
 *
 * "handed": a thread took the take out of the queue, with bottom halves off.
 * - bpf_mptcp_take_push() pushes the share, under the lock of the subflow and the data lock.
 *   This ends the invocation.
 *
 * A thread takes a continuation out with bpf_mptcp_take_dequeue(), with bottom halves off,
 * and calls it or gives it back with bpf_mptcp_take_drop(). The kernel pushes for a take
 * that is given back or taken back: this is the drop path "handback".
 *
 * A subflow has one take at a time, and the queue folds: a request for a subflow whose take
 * has not ended is part of that take. The take reads the connection when it pushes.
 */

/* nodes of "mptcp_take" */
enum {
	TAKE_SCHEDULED,	/* take() gets the subflow here, under the data lock */
	TAKE_HANDED,	/* resumed by a BPF thread */
};

/* resources of "mptcp_take" */
enum {
	TAKE_SHARE,
};

/* queues of "mptcp_take" */
enum {
	TAKE_Q,
};

static const char *const mptcp_take_nodes[] = {
	[TAKE_SCHEDULED] = "scheduled",
	[TAKE_HANDED] = "handed",
};

static const struct bpf_compute_resource mptcp_take_res[] = {
	/* The data of the connection that the scheduler gave the subflow. */
	[TAKE_SHARE] = BPF_COMPUTE_RESOURCE("share", MPTCP_TAKE_KEEP_NS),
};

static const struct bpf_compute_queue mptcp_take_queues[] = {
	/*
	 * One instance for each queue index below MPTCP_TAKE_QUEUES. The capacity counts for
	 * each subflow: a subflow has one take pending, and an instance takes any number of
	 * subflows.
	 */
	[TAKE_Q] = BPF_COMPUTE_PROG_QUEUE("take", BPF_COMPUTE_CTX_BH_OFF, BPF_PROG_TYPE_SYSCALL,
					  "bpf_mptcp_take_cont",
					  .cap = 1,
					  .full = BPF_COMPUTE_FOLD,
					  .drop = BPF_COMPUTE_HANDBACK),
};

static const struct bpf_compute_edge mptcp_take_edges[] = {
	BPF_COMPUTE_OP("bpf_coro_frame_alloc_mptcp_subflow", TAKE_SCHEDULED, TAKE_SCHEDULED),
	/* Only the entry suspends: the data lock of the caller orders the takes of a subflow. */
	BPF_COMPUTE_ENQ("bpf_mptcp_take_enqueue", TAKE_SCHEDULED, TAKE_HANDED, TAKE_Q,
			.ctx = BPF_COMPUTE_CTX_SELF),
	BPF_COMPUTE_DEQ("bpf_mptcp_take_dequeue", TAKE_Q, .ctx = BPF_COMPUTE_CTX_BH_OFF),
	BPF_COMPUTE_DROP("bpf_mptcp_take_drop", TAKE_Q),
	BPF_COMPUTE_END("bpf_mptcp_take_push", BPF_COMPUTE_ANY, .ctx = BPF_COMPUTE_CTX_BH_OFF),
};

/*
 * The kfuncs of "mptcp_take" that take no subflow. A sockops program asks with
 * bpf_mptcp_push_by_executor() that the sends of its connection leave their pushes to takes.
 * A program that calls it takes part in the path, so the capability of the graph holds for
 * it.
 */
static const char *const mptcp_take_kfuncs[] = {
	"bpf_mptcp_push_by_executor",
};

static const struct bpf_compute_entry mptcp_take_entries[] = {
	/* The sender, or a take that found another subflow scheduled. Both hold the data lock. */
	BPF_COMPUTE_ENTRY("bpf_mptcp_take_ops", "take", TAKE_SCHEDULED,
			  BPF_COMPUTE_CTX_BH_OFF | BPF_COMPUTE_CTX_SELF),
};

static struct bpf_computation_graph mptcp_take_graph = {
	.name = "mptcp_take",
	.obj = "mptcp_subflow_context",
	.capability = CAP_NET_ADMIN,
	.held = BIT(TAKE_SHARE),
	BPF_COMPUTE_NODES(mptcp_take_nodes),
	BPF_COMPUTE_RESOURCES(mptcp_take_res),
	BPF_COMPUTE_QUEUES(mptcp_take_queues),
	BPF_COMPUTE_EDGES(mptcp_take_edges),
	BPF_COMPUTE_ENTRIES(mptcp_take_entries),
	BPF_COMPUTE_KFUNCS(mptcp_take_kfuncs),
	BPF_COMPUTE_KEY(mptcp_take),
};

/* For the check of the build. */
#define BPF_COMPUTATION_GRAPHS &mptcp_take_graph

#endif /* _NET_MPTCP_TAKE_GRAPH_H */
