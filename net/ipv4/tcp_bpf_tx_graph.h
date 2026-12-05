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
 * a socket that bpf_tcp_tx_sock_bind() put in scope. It ends when someone pushes.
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
 */

/* nodes */
enum {
	TX_OWED,	/* push() gets the socket here */
};

/* resources */
enum {
	TX_UNSENT,
};

/*
 * How long the unsent data of a socket may wait for a program, in ns. Nothing else sends
 * it: with nothing in flight, no timer of the connection runs.
 */
#define TCP_BPF_TX_KEEP_NS	1000000000ULL

static const char *const tcp_tx_nodes[] = {
	[TX_OWED] = "owed",
};

static const struct bpf_compute_resource tcp_tx_res[] = {
	/* The data behind the send head. The lock of the socket is the caller's. */
	[TX_UNSENT] = BPF_COMPUTE_RESOURCE("unsent", TCP_BPF_TX_KEEP_NS),
};

static const struct bpf_compute_edge tcp_tx_edges[] = {
	BPF_COMPUTE_END("bpf_tcp_tx_push", TX_OWED, .ctx = BPF_COMPUTE_CTX_SELF),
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
	.held = BIT(TX_UNSENT),
	BPF_COMPUTE_NODES(tcp_tx_nodes),
	BPF_COMPUTE_RESOURCES(tcp_tx_res),
	BPF_COMPUTE_EDGES(tcp_tx_edges),
	BPF_COMPUTE_ENTRIES(tcp_tx_entries),
};

#define BPF_COMPUTATION_GRAPHS &tcp_tx_graph

#endif /* _NET_IPV4_TCP_BPF_TX_GRAPH_H */
