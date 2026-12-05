/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The computation graph of a request at an nvme-tcp queue. tcp.c has the code, under "The
 * struct_ops of a controller".
 *
 * An invocation is a request of an I/O queue of the controller that struct bpf_nvme_tcp_ops
 * is attached to. The kernel enters arrive() with the request where the request would join
 * the list of its queue: the command is set up, the request has its tag, and its timeout
 * runs. That is the one node of the path, "started". There a program ends the invocation with
 * bpf_nvme_tcp_send(), and the kernel sends the request as it would have without the
 * program.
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

static const char *const nvme_tcp_rq_nodes[] = {
	[NVME_TCP_RQ_STARTED] = "started",
};

static const struct bpf_compute_edge nvme_tcp_rq_edges[] = {
	/* The kernel sends the request. */
	BPF_COMPUTE_END("bpf_nvme_tcp_send", NVME_TCP_RQ_STARTED, .ctx = BPF_COMPUTE_CTX_BH_OFF),
};

static const struct bpf_compute_entry nvme_tcp_rq_entries[] = {
	BPF_COMPUTE_ENTRY("bpf_nvme_tcp_ops", "arrive", NVME_TCP_RQ_STARTED,
			  BPF_COMPUTE_CTX_TASK | BPF_COMPUTE_CTX_BH_OFF),
};

static struct bpf_computation_graph nvme_tcp_rq_graph = {
	.name = "nvme_tcp_rq",
	.obj = "request",
	BPF_COMPUTE_NODES(nvme_tcp_rq_nodes),
	BPF_COMPUTE_EDGES(nvme_tcp_rq_edges),
	BPF_COMPUTE_ENTRIES(nvme_tcp_rq_entries),
};

#define BPF_COMPUTATION_GRAPHS &nvme_tcp_rq_graph

#endif /* _NVME_TCP_GRAPH_H */
