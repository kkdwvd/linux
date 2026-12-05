/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The computation graph of the push of a TCP socket. net/ipv4/tcp_bpf_tx_ext.c has the
 * code.
 *
 * This file uses nothing but <linux/bpf_computation_graph.h>. The build compiles it for the
 * host as well, to check the graph, see scripts/Makefile.computation_graph.
 */
#ifndef _NET_IPV4_TCP_BPF_TX_GRAPH_H
#define _NET_IPV4_TCP_BPF_TX_GRAPH_H

#include <linux/bpf_computation_graph.h>

/*
 * The path "tcp_tx": one push of the unsent data of a socket.
 *
 * An invocation starts where the kernel is about to call tcp_write_xmit() for new data of
 * a socket that bpf_tcp_tx_sock_bind() put in scope. It ends when someone pushes: the
 * caller, a program at an executor, or the kernel.
 *
 * The kernel calls bpf_tcp_tx_ops.push() with the socket at "owed". What a program may do
 * at each node:
 *
 * "owed": data may leave, and the caller holds the socket. The caller is the owner of the
 * socket in process context, or a context with bottom halves off that holds the lock of the
 * socket: softirq, the owner where it releases the socket, or a thread that pushes for
 * another.
 * - bpf_tcp_tx_push() ends the invocation: the caller pushes when push() has returned,
 *   with its own arguments, as it does without an extension.
 * - bpf_coro_frame_alloc_sock() gives the frame of the push, in memory of the socket.
 * - bpf_tcp_tx_enqueue() suspends the push into the queue "xmit", at the index that the
 *   program names. The caller returns without a push. A syscall program takes the
 *   continuation out with bpf_tcp_tx_dequeue() and calls it at "handed". As a rule that
 *   program is the body of a BPF kthread.
 *
 * "handed": at an executor, with bottom halves off. Nobody holds the socket.
 * - bpf_tcp_tx_push() ends the invocation: it takes the lock of the socket and pushes. If
 *   the owner has the socket, the owner pushes when it lets go, see tcp_release_cb().
 *
 * bpf_tcp_tx_push() is the one end of the path. A landing pad calls it where the kernel
 * stops push() or a continuation, with the meaning of its node. The destroy function of a
 * frame ends with it too. A queue that programs resume wants a destroy function in every
 * frame. The frame of a push is in its socket, and the kernel takes such a push back
 * without the program. So only a program that holds the continuation calls the function,
 * and the function has the socket at "handed" in the context of the queue. A program that
 * wants the kernel to push drops the continuation.
 *
 * The queue "xmit" has TCP_BPF_TX_QUEUES instances, and the index is the program's to
 * give a meaning. A program that takes a continuation out has bottom halves off: it is in
 * the region of bpf_local_bh_disable(). It calls the continuation there, or drops it with
 * bpf_tcp_tx_drop().
 */

/* nodes */
enum {
	TX_OWED,	/* push() gets the socket here */
	TX_HANDED,	/* resumed by a program that serves the queue "xmit" */
};

/* resources */
enum {
	TX_UNSENT,
};

/* queues */
enum {
	TX_Q_XMIT,
};

/*
 * How long the unsent data of a socket may wait for a program, in ns. Nothing else sends
 * it: with nothing in flight, no timer of the connection runs.
 */
#define TCP_BPF_TX_KEEP_NS	1000000000ULL

static const char *const tcp_tx_nodes[] = {
	[TX_OWED] = "owed",
	[TX_HANDED] = "handed",
};

static const struct bpf_compute_resource tcp_tx_res[] = {
	/* The data behind the send head. The lock of the socket is the caller's. */
	[TX_UNSENT] = BPF_COMPUTE_RESOURCE("unsent", TCP_BPF_TX_KEEP_NS),
};

static const struct bpf_compute_queue tcp_tx_queues[] = {
	/*
	 * One push is pending for each socket, so the capacity counts for each socket. A
	 * request for a socket whose push is pending becomes a part of that push: the
	 * kernel notes how the request wants the data pushed and enters nothing. A push that
	 * the kernel takes back is the kernel's own: a kworker pushes.
	 *
	 * The queue has no order. The data of one socket leaves in order, because one push
	 * is pending and the push has the lock of the socket.
	 */
	[TX_Q_XMIT] = BPF_COMPUTE_PROG_QUEUE("xmit", BPF_COMPUTE_CTX_BH_OFF,
					     BPF_PROG_TYPE_SYSCALL, "bpf_tcp_tx_cont",
					     .cap = 1, .full = BPF_COMPUTE_FOLD,
					     .drop = BPF_COMPUTE_HANDBACK),
};

static const struct bpf_compute_edge tcp_tx_edges[] = {
	BPF_COMPUTE_OP("bpf_coro_frame_alloc_sock", TX_OWED, TX_OWED,
		       .ctx = BPF_COMPUTE_CTX_SELF),
	BPF_COMPUTE_ENQ("bpf_tcp_tx_enqueue", TX_OWED, TX_HANDED, TX_Q_XMIT,
			.ctx = BPF_COMPUTE_CTX_SELF),
	BPF_COMPUTE_DEQ("bpf_tcp_tx_dequeue", TX_Q_XMIT, .ctx = BPF_COMPUTE_CTX_BH_OFF),
	BPF_COMPUTE_DROP("bpf_tcp_tx_drop", TX_Q_XMIT),
	/* One kfunc ends the path at both nodes, so one landing pad serves either. */
	BPF_COMPUTE_END("bpf_tcp_tx_push", TX_OWED, .ctx = BPF_COMPUTE_CTX_SELF),
	BPF_COMPUTE_END("bpf_tcp_tx_push", TX_HANDED, .ctx = BPF_COMPUTE_CTX_BH_OFF),
};

static const struct bpf_compute_entry tcp_tx_entries[] = {
	/*
	 * The caller holds the socket, which is all that the entry promises. A sender that
	 * owns the socket has bottom halves on. A caller that holds the lock of the socket has
	 * them off: softirq, the owner where it releases the socket, or a thread that pushes
	 * for another.
	 */
	BPF_COMPUTE_ENTRY("bpf_tcp_tx_ops", "push", TX_OWED, BPF_COMPUTE_CTX_SELF),
};

static struct bpf_computation_graph tcp_tx_graph = {
	.name = "tcp_tx",
	.obj = "sock",
	/* The extension gets the pushes of every socket with a label, whoever owns the socket. */
	.capability = CAP_NET_ADMIN,
	.held = BIT(TX_UNSENT),
	BPF_COMPUTE_NODES(tcp_tx_nodes),
	BPF_COMPUTE_RESOURCES(tcp_tx_res),
	BPF_COMPUTE_QUEUES(tcp_tx_queues),
	BPF_COMPUTE_EDGES(tcp_tx_edges),
	BPF_COMPUTE_ENTRIES(tcp_tx_entries),
};

#define BPF_COMPUTATION_GRAPHS &tcp_tx_graph

#endif /* _NET_IPV4_TCP_BPF_TX_GRAPH_H */
