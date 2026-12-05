/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The computation graph of a request at an nvme-tcp queue. tcp.c has the code, under "The
 * struct_ops of a controller".
 *
 * An invocation is a request of an I/O queue of the controller that struct bpf_nvme_tcp_ops
 * is attached to. The kernel enters arrive() with the request where the request would join
 * the list of its queue: the command is set up, the request has its tag, and its timeout
 * runs. That is the one node of the path, "started". There a program may:
 * - End the invocation with bpf_nvme_tcp_send(). The kernel sends the request as it would
 *   have without the program. In arrive() the task that dispatches the request queues it
 *   when the program returns. In a continuation the request joins the list of its queue, and
 *   the work of the queue sends it.
 * - Suspend the invocation into the queue "held" with bpf_nvme_tcp_hold(), at a level. The
 *   frame is in the request, see bpf_coro_frame_alloc_rq() in block/blk-mq-bpf.c, and holds
 *   nothing but the request. Its first slot has the resume function and its second slot the
 *   destroy function, as in the frame that a compiler makes for a coroutine. The kfunc may
 *   decline. The program then goes on in line, with the request and the frame.
 *
 * Both functions of the frame are code of a syscall program. They start with the request at
 * "started" and with bottom halves off. The resume function sends the request or holds it
 * again. The destroy function sends the request and cannot hold it. A program that took the
 * continuation out of the queue calls one of the two. The kernel never runs the destroy
 * function: it sends a request that it takes back itself.
 *
 * The queue "held" has one instance for each I/O queue of the controller. An instance takes
 * NVME_TCP_HELD_MAX requests at NVME_TCP_HELD_LEVELS levels. Level 0 leaves first, and the
 * requests of one level leave in the order in which they came. A request that is not held
 * passes the held ones.
 *
 * Syscall programs serve the queue: the body of a BPF kernel thread, or a test run. Such a
 * program is loaded as bound to arrive(), whose frames it resumes. It disables bottom
 * halves, takes a continuation out with bpf_nvme_tcp_dequeue(), and calls it or gives it
 * back with bpf_nvme_tcp_drop(). It can also call the destroy function of the frame, which
 * sends the request. A continuation is code of a syscall program that runs with
 * bottom halves off. It has the request at "started" again: it sends it, or holds it again.
 *
 * The work of the queue sends a request that is on the list of the queue. That is io_work, or
 * a turn of the BPF thread that the queue is bound to, see bpf_nvme_tcp_bind() in tcp.c. The
 * kfuncs of the turn take no request from a program, so they are not edges of this graph.
 * Neither are the two that read the queue "held". The graph lists all six: a program that
 * calls one takes part in the path.
 *
 * A held request keeps its tag, and its timeout runs. So a request waits in the queue for
 * NVME_TCP_HELD_NS at most. The kernel takes it back then. It also takes back what waits when
 * the BPF kernel thread that served the queue ends. The queue is stalled after either: it
 * declines until a program asks it for a continuation again, or a thread is bound to the
 * nvme-tcp queue. The kernel also takes a request back when the queue stops, when the request
 * times out, and when the struct_ops is detached. The kernel sends a request that it takes
 * back, and one that a program drops, as if the program had sent it. No code of the program
 * runs for that: the frame holds only the request.
 *
 * An extension decides when the requests of every user of a controller go, and holds them for
 * up to a second, and a thread that a queue is bound to does work of the kernel. So the path
 * asks CAP_SYS_ADMIN of whoever loads a program that takes part in it: arrive(), a program that
 * calls a kfunc of the path, and a program that is bound to arrive().
 *
 * This file uses nothing but <linux/bpf_computation_graph.h>. The build compiles it for the
 * host as well, to check the graph, see scripts/Makefile.computation_graph.
 */
#ifndef _NVME_TCP_GRAPH_H
#define _NVME_TCP_GRAPH_H

#include <linux/bpf_computation_graph.h>

/* nodes */
enum {
	NVME_TCP_RQ_STARTED,	/* the command is set up, and the timeout runs */
};

/* resources */
enum {
	NVME_TCP_RQ_TAG,	/* the tag of the request, and its timeout, which runs */
};

/* queues */
enum {
	NVME_TCP_Q_HELD,	/* one instance for each I/O queue of the controller */
};

#define NVME_TCP_HELD_LEVELS	4
#define NVME_TCP_HELD_MAX	256
#define NVME_TCP_HELD_NS	(1000 * 1000 * 1000ULL)

static const char *const nvme_tcp_rq_nodes[] = {
	[NVME_TCP_RQ_STARTED] = "started",
};

static const struct bpf_compute_resource nvme_tcp_rq_res[] = {
	[NVME_TCP_RQ_TAG] = BPF_COMPUTE_RESOURCE("tag", NVME_TCP_HELD_NS),
};

static const struct bpf_compute_queue nvme_tcp_rq_queues[] = {
	[NVME_TCP_Q_HELD] = BPF_COMPUTE_PROG_QUEUE("held", BPF_COMPUTE_CTX_BH_OFF,
						   BPF_PROG_TYPE_SYSCALL, "bpf_nvme_tcp_cont",
						   .cap = NVME_TCP_HELD_MAX,
						   .full = BPF_COMPUTE_DECLINE,
						   .drop = BPF_COMPUTE_COMPLETE,
						   .levels = NVME_TCP_HELD_LEVELS),
};

static const struct bpf_compute_edge nvme_tcp_rq_edges[] = {
	/* The kernel sends the request. */
	BPF_COMPUTE_END("bpf_nvme_tcp_send", NVME_TCP_RQ_STARTED, .ctx = BPF_COMPUTE_CTX_BH_OFF),
	/*
	 * It declines for a queue that is not live, that is full, that has no such level, or
	 * that is stalled.
	 */
	BPF_COMPUTE_ENQ("bpf_nvme_tcp_hold", NVME_TCP_RQ_STARTED, NVME_TCP_RQ_STARTED,
			NVME_TCP_Q_HELD, .ctx = BPF_COMPUTE_CTX_BH_OFF,
			.flags = BPF_COMPUTE_E_DECLINES),
	BPF_COMPUTE_DEQ("bpf_nvme_tcp_dequeue", NVME_TCP_Q_HELD, .ctx = BPF_COMPUTE_CTX_BH_OFF),
	BPF_COMPUTE_DROP("bpf_nvme_tcp_drop", NVME_TCP_Q_HELD),
};

static const struct bpf_compute_entry nvme_tcp_rq_entries[] = {
	BPF_COMPUTE_ENTRY("bpf_nvme_tcp_ops", "arrive", NVME_TCP_RQ_STARTED,
			  BPF_COMPUTE_CTX_TASK | BPF_COMPUTE_CTX_BH_OFF),
};

/* The kfuncs of the path that take no request: the turns of a queue, and what a queue holds. */
static const char *const nvme_tcp_rq_kfuncs[] = {
	"bpf_nvme_tcp_bind",
	"bpf_nvme_tcp_unbind",
	"bpf_nvme_tcp_round",
	"bpf_nvme_tcp_owed",
	"bpf_nvme_tcp_held",
	"bpf_nvme_tcp_held_age",
};

static struct bpf_computation_graph nvme_tcp_rq_graph = {
	.name = "nvme_tcp_rq",
	.obj = "request",
	.capability = CAP_SYS_ADMIN,
	.held = BIT(NVME_TCP_RQ_TAG),
	BPF_COMPUTE_NODES(nvme_tcp_rq_nodes),
	BPF_COMPUTE_RESOURCES(nvme_tcp_rq_res),
	BPF_COMPUTE_QUEUES(nvme_tcp_rq_queues),
	BPF_COMPUTE_EDGES(nvme_tcp_rq_edges),
	BPF_COMPUTE_ENTRIES(nvme_tcp_rq_entries),
	BPF_COMPUTE_KFUNCS(nvme_tcp_rq_kfuncs),
};

#define BPF_COMPUTATION_GRAPHS &nvme_tcp_rq_graph

#endif /* _NVME_TCP_GRAPH_H */
