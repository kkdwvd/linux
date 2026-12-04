/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The computation graph of the receive side: the poll of a NAPI. net/core/napi_bpf.c has the
 * code.
 *
 * This file uses nothing but <linux/bpf_computation_graph.h>. The build compiles it for the
 * host as well, to check the graph, see scripts/Makefile.computation_graph.
 */
#ifndef _NET_CORE_NAPI_GRAPH_H
#define _NET_CORE_NAPI_GRAPH_H

#include <linux/bpf_computation_graph.h>

/*
 * The path "napi": one poll that the kernel owes a NAPI.
 *
 * An invocation starts when the NAPI is scheduled and ends when the driver's poll is
 * called. It holds NAPI_STATE_SCHED for that time, so the interrupt of the NAPI stays
 * masked while the poll waits.
 *
 * The kernel calls bpf_napi_ops.schedule() with the NAPI at "owed". What a program may do
 * at each node:
 *
 * "owed": the NAPI is scheduled, and nobody was chosen to poll it.
 * - bpf_coro_frame_alloc_napi() gives the frame of the poll, in the NAPI.
 * - bpf_napi_enqueue_softirq() suspends the poll into the queue "softirq". Softirq of this
 *   CPU resumes the continuation at "due".
 * - bpf_napi_poll_at() ends the invocation and names a queue: softirq of this CPU, or the
 *   BPF kthread that the NAPI is bound to. The kernel polls natively at that queue. This
 *   is the end "natively at queue q", for a program that has nothing to do where the NAPI
 *   is polled. It needs no frame and no continuation.
 * - bpf_napi_poll_native() ends the invocation with the kernel's own choice of queue.
 *
 * "due": softirq got to the NAPI, with bottom halves off and a network context.
 * - bpf_napi_poll_run() calls the driver's poll. This ends the invocation: the driver may
 *   complete the NAPI, and the next schedule is a new invocation.
 * - bpf_napi_poll_native() hands the poll back: the kernel calls the driver's poll.
 *
 * bpf_napi_poll_native() is the end that a landing pad calls. It needs no context.
 *
 * A thread polls the NAPIs that are pending natively at it with bpf_napi_poll(), which is
 * no edge: it takes no invocation and resumes no code of a program.
 */

/* nodes */
enum {
	NAPI_OWED,	/* schedule() gets the NAPI here */
	NAPI_DUE,	/* resumed by softirq */
};

/* resources */
enum {
	NAPI_RES_SCHED,
};

/* queues */
enum {
	NAPI_Q_SOFTIRQ,
};

/*
 * How long a NAPI may stay scheduled with nobody polling it, in seconds. Its interrupt is
 * masked meanwhile. The kernel takes a NAPI back from a thread that does not poll it for
 * this long, see NAPI_BPF_STALL in net/core/dev.c.
 */
#define NAPI_SCHED_KEEP_SECS	1

/*
 * One poll is pending for each NAPI, so the capacity counts for each NAPI. A schedule of a
 * NAPI that is scheduled sets NAPI_STATE_MISSED and folds into the poll that is pending. A
 * poll that the kernel takes back is the kernel's own: it calls the driver.
 */
#define NAPI_Q_POLICY	.cap = 1, .full = BPF_COMPUTE_FOLD, .drop = BPF_COMPUTE_HANDBACK

static const char *const napi_nodes[] = {
	[NAPI_OWED] = "owed",
	[NAPI_DUE] = "due",
};

static const struct bpf_compute_resource napi_res[] = {
	/* NAPI_STATE_SCHED */
	[NAPI_RES_SCHED] = BPF_COMPUTE_RESOURCE("sched", NAPI_SCHED_KEEP_SECS * 1000000000ULL),
};

static const struct bpf_compute_queue napi_queues[] = {
	/* softnet_data::poll_list of the CPU that the entry runs on */
	[NAPI_Q_SOFTIRQ] = BPF_COMPUTE_KERNEL_QUEUE("softirq", BPF_COMPUTE_CTX_ATOMIC,
						    NAPI_Q_POLICY),
};

static const struct bpf_compute_edge napi_edges[] = {
	BPF_COMPUTE_OP("bpf_coro_frame_alloc_napi", NAPI_OWED, NAPI_OWED),
	BPF_COMPUTE_ENQ("bpf_napi_enqueue_softirq", NAPI_OWED, NAPI_DUE, NAPI_Q_SOFTIRQ),
	BPF_COMPUTE_END("bpf_napi_poll_run", NAPI_DUE, .ctx = BPF_COMPUTE_CTX_BH_OFF),
	BPF_COMPUTE_END("bpf_napi_poll_at", NAPI_OWED),
	BPF_COMPUTE_END("bpf_napi_poll_native", BPF_COMPUTE_ANY),
};

static const struct bpf_compute_entry napi_entries[] = {
	/*
	 * The NAPI was scheduled, with interrupts off, or a poll used its budget, with bottom
	 * halves off. So the entry promises nothing.
	 */
	BPF_COMPUTE_ENTRY("bpf_napi_ops", "schedule", NAPI_OWED, 0),
};

static struct bpf_computation_graph napi_graph = {
	.name = "napi",
	.obj = "napi_struct",
	.held = BIT(NAPI_RES_SCHED),
	BPF_COMPUTE_NODES(napi_nodes),
	BPF_COMPUTE_RESOURCES(napi_res),
	BPF_COMPUTE_QUEUES(napi_queues),
	BPF_COMPUTE_EDGES(napi_edges),
	BPF_COMPUTE_ENTRIES(napi_entries),
};

#define BPF_COMPUTATION_GRAPHS &napi_graph

#endif /* _NET_CORE_NAPI_GRAPH_H */
