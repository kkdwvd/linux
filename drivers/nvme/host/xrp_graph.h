/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The computation graph of XRP chains: reads of one NVMe request that a coroutine follows.
 * pci.c has the code.
 *
 * An invocation is a struct bpf_xrp_req. It holds a tag of a hardware queue and the command
 * of that tag. A chain reads one block after another with it. Each read is a suspension:
 * the coroutine frame waits in the queue "cq", and the driver resumes it where the read
 * completes.
 *
 * A program gets an invocation in one of two ways:
 *
 * - An XDP or a syscall program takes a request with bpf_xrp_req_alloc(), at the node
 *   "taken". Nothing is read yet.
 * - read_xrp() starts a read and the driver runs its XRP program in the first completion.
 *   The program takes the request of that read with bpf_xrp_req_from_ctx(), at the node
 *   "done_user". A program that does not take it is a plain XRP program.
 *
 * What a program may do at each node:
 *
 * taken	bpf_xrp_submit() suspends the frame into the first read. bpf_xrp_req_free()
 *		gives the request back with no read.
 * done		A read of a chain that a program started is over. The code runs in the
 *		completion, as code of an XRP program. bpf_xrp_data() gives the block, or
 *		NULL if the read failed. bpf_xrp_resubmit() suspends the frame into the read
 *		of the next block, with the same command. bpf_xrp_bh() suspends it into
 *		softirq. bpf_xrp_req_free() ends the chain.
 * done_user	A read of a chain of read_xrp() is over. As at "done", with two differences:
 *		bpf_xrp_scratch() gives the scratch page of the caller of read_xrp(), and
 *		there is no bpf_xrp_bh(). bpf_xrp_req_free() ends the chain, and read_xrp()
 *		returns to its caller with the last block.
 * bh		Softirq, as code of an XDP program. The request has ended and the tag is
 *		free. Only bpf_xrp_req_free() is left. The code can send a packet that the
 *		frame holds, which the completion cannot.
 *
 * The frame of a suspension holds the request. Each of the three kfuncs that suspend takes
 * the request too, so the driver needs no state of its own to tell which read a call is for.
 *
 * The queue "cq" promises no context. Its continuations run in the completion interrupt, or
 * in softirq when the request ended with no completion: a reset, a removal or a timeout.
 * They get no block then. Both queues take an invocation back with its destroy function when
 * they cannot take a suspension: the command cannot be issued, the address is not that of a
 * block, the chain has made NVME_XRP_MAX_HOPS reads, the read before it failed, or the
 * program is going away. The request then completes like one that no program has.
 *
 * This file uses nothing but <linux/bpf_computation_graph.h>. The build compiles it for the
 * host as well, to check the graph, see scripts/Makefile.computation_graph.
 */
#ifndef _NVME_XRP_GRAPH_H
#define _NVME_XRP_GRAPH_H

#include <linux/bpf_computation_graph.h>

/* resources */
enum {
	XRP_R_TAG,
};

/* nodes */
enum {
	XRP_TAKEN,	/* a program has the request, nothing is read */
	XRP_DONE,	/* a read of a chain that a program started is over */
	XRP_DONE_USER,	/* a read of a chain of read_xrp() is over */
	XRP_BH,		/* in softirq, the request has ended */
};

/* queues */
enum {
	XRP_Q_CQ,
	XRP_Q_BH,
};

/*
 * NVME_PCI_MAX_QUEUE_SIZE. An invocation has its tag before it is suspended, so a queue
 * never has more invocations than the hardware queue has tags.
 */
#define NVME_XRP_CAP	4095
#define NVME_XRP_POLICY	\
	.cap = NVME_XRP_CAP, .full = BPF_COMPUTE_DROP_NEW, .drop = BPF_COMPUTE_COMPLETE

static const struct bpf_compute_resource nvme_xrp_res[] = {
	/*
	 * A tag of the hardware queue and its command. The keep is the default of the module
	 * parameter nvme_core.io_timeout. The driver enforces the value that is set, see
	 * nvme_timeout().
	 */
	[XRP_R_TAG] = BPF_COMPUTE_RESOURCE("tag", 30ULL * 1000000000),
};

static const char *const nvme_xrp_nodes[] = {
	[XRP_TAKEN] = "taken",
	[XRP_DONE] = "done",
	[XRP_DONE_USER] = "done_user",
	[XRP_BH] = "bh",
};

static const struct bpf_compute_queue nvme_xrp_queues[] = {
	/* The completion of the read: hardirq, or softirq for a request that ended without one. */
	[XRP_Q_CQ] = BPF_COMPUTE_KERNEL_QUEUE("cq", 0, .type = BPF_PROG_TYPE_XRP, NVME_XRP_POLICY),
	/* system_bh_wq on the CPU where the request ended, with a bpf_net_context. */
	[XRP_Q_BH] = BPF_COMPUTE_KERNEL_QUEUE("bh", BPF_COMPUTE_CTX_BH_OFF | BPF_COMPUTE_CTX_NET,
					      .type = BPF_PROG_TYPE_XDP, NVME_XRP_POLICY),
};

static const struct bpf_compute_edge nvme_xrp_edges[] = {
	BPF_COMPUTE_OPEN("bpf_xrp_req_alloc", XRP_TAKEN, .acq = BIT(XRP_R_TAG)),
	BPF_COMPUTE_OPEN("bpf_xrp_req_from_ctx", XRP_DONE_USER, .acq = BIT(XRP_R_TAG)),
	BPF_COMPUTE_ENQ("bpf_xrp_submit", XRP_TAKEN, XRP_DONE, XRP_Q_CQ),
	BPF_COMPUTE_ENQ("bpf_xrp_resubmit", XRP_DONE, XRP_DONE, XRP_Q_CQ),
	BPF_COMPUTE_ENQ("bpf_xrp_resubmit", XRP_DONE_USER, XRP_DONE_USER, XRP_Q_CQ),
	/* The driver frees the tag when the completion returns, before softirq runs. */
	BPF_COMPUTE_ENQ("bpf_xrp_bh", XRP_DONE, XRP_BH, XRP_Q_BH, .rel = BIT(XRP_R_TAG)),
	/* Not a read at every node: at "taken" the block has no data yet. */
	BPF_COMPUTE_OP("bpf_xrp_data", XRP_DONE, XRP_DONE),
	BPF_COMPUTE_OP("bpf_xrp_data", XRP_DONE_USER, XRP_DONE_USER),
	BPF_COMPUTE_OP("bpf_xrp_scratch", XRP_DONE_USER, XRP_DONE_USER),
	BPF_COMPUTE_END("bpf_xrp_req_free", BPF_COMPUTE_ANY),
};

/*
 * The key of the path. It is on while a program that calls a kfunc of the graph is loaded.
 * Every chain that a frame follows or that a program started is the chain of such a program,
 * so the completion of a read looks at the request of a chain only behind the key, see
 * nvme_xrp_resubmit().
 */
DEFINE_BPF_COMPUTE_KEY(xrp);

static struct bpf_computation_graph nvme_xrp_graph = {
	.name = "xrp",
	.obj = "bpf_xrp_req",
	.held = BIT(XRP_R_TAG),
	BPF_COMPUTE_RESOURCES(nvme_xrp_res),
	BPF_COMPUTE_NODES(nvme_xrp_nodes),
	BPF_COMPUTE_QUEUES(nvme_xrp_queues),
	BPF_COMPUTE_EDGES(nvme_xrp_edges),
	BPF_COMPUTE_KEY(xrp),
};

#define BPF_COMPUTATION_GRAPHS &nvme_xrp_graph

#endif /* _NVME_XRP_GRAPH_H */
