/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The computation graphs of the split copy of a socket's send: one piece of a run, and a
 * run of the copy. net/core/sock_copy.c has the code.
 *
 * This file uses nothing but <linux/bpf_computation_graph.h>. The build compiles it for the
 * host as well, to check the graphs, see scripts/Makefile.computation_graph.
 */
#ifndef _NET_CORE_SOCK_COPY_GRAPH_H
#define _NET_CORE_SOCK_COPY_GRAPH_H

#include <linux/bpf_computation_graph.h>

/*
 * How long a piece may stay pending in a queue once its sender is at the join, in
 * nanoseconds. The sender waits there with the socket locked and the pages pinned. It takes
 * back a piece that is still pending after this long, and copies it.
 */
#define SOCK_COPY_KEEP_NS	50000ULL

/*
 * The pieces that one queue holds. A queue with this many declines the next piece, and the
 * sender copies it. A deeper queue would only hold pieces that their senders take back.
 */
#define SOCK_COPY_QUEUE_CAP	16

/*
 * The keys of the two paths. The key of a path is on while a program that takes part in the
 * path is loaded. A send begins no split while both are off, see sock_copy_begin().
 */
DEFINE_BPF_COMPUTE_KEY(sock_copy_piece);
DEFINE_BPF_COMPUTE_KEY(sock_copy);

/*
 * The path "sock_copy_piece": one piece of a run. A piece is a range of the bytes that the
 * send planned, see sock_copy_plan().
 *
 * An invocation starts when a run cuts the piece, and ends when the bytes of the piece are
 * copied or the piece is left to the sender. It borrows the batch of its run: the pinned
 * pages of the caller, the planned destinations, and the socket that the sender keeps
 * locked. The sender does not return before every piece is copied.
 *
 * The kernel calls bpf_sock_copy_ops.piece() with the piece at "cut", in the sender. What a
 * program may do at each node:
 *
 * "cut": the run cut the piece, and nobody was chosen to copy it.
 * - bpf_coro_frame_alloc_sock_copy_piece() gives the frame of the piece, in the piece.
 * - bpf_sock_copy_enqueue() offers the piece to an instance of the queue "copy". A BPF
 *   thread resumes the continuation at "handed". The queue declines a piece that it cannot
 *   hold, and the program goes on at "cut" then.
 * - bpf_sock_copy_piece_run() ends the invocation and leaves the piece to the sender, which
 *   copies it at the join.
 *
 * "handed": a thread took the piece out of the queue.
 * - bpf_sock_copy_piece_run() copies the piece. This ends the invocation.
 *
 * A piece is copied from pinned pages through mappings of the kernel. That does not fault
 * and does not sleep, so any thread can do it, and bpf_sock_copy_piece_run() needs no
 * context. The queue has none for the same reason.
 *
 * A thread takes a continuation out with bpf_sock_copy_dequeue(), and calls it or gives it
 * back with bpf_sock_copy_drop(). The kernel copies a piece that is given back or taken
 * back: this is the drop path "complete".
 */

/* nodes of "sock_copy_piece" */
enum {
	PIECE_CUT,	/* piece() gets the piece here, in the sender */
	PIECE_HANDED,	/* resumed by a BPF thread */
};

/* resources of "sock_copy_piece" */
enum {
	PIECE_BATCH,
};

/* queues of "sock_copy_piece" */
enum {
	PIECE_Q_COPY,
};

static const char *const sock_copy_piece_nodes[] = {
	[PIECE_CUT] = "cut",
	[PIECE_HANDED] = "handed",
};

static const struct bpf_compute_resource sock_copy_piece_res[] = {
	/* The batch of the run, which lends it. The lease runs from the join of the run. */
	[PIECE_BATCH] = BPF_COMPUTE_RESOURCE("batch", SOCK_COPY_KEEP_NS, .borrowed = true),
};

static const struct bpf_compute_queue sock_copy_piece_queues[] = {
	/* One instance for each queue index below SOCK_COPY_QUEUES. */
	[PIECE_Q_COPY] = BPF_COMPUTE_PROG_QUEUE("copy", 0, BPF_PROG_TYPE_SYSCALL,
						"bpf_sock_copy_cont",
						.cap = SOCK_COPY_QUEUE_CAP,
						.full = BPF_COMPUTE_DECLINE,
						.drop = BPF_COMPUTE_COMPLETE),
};

static const struct bpf_compute_edge sock_copy_piece_edges[] = {
	BPF_COMPUTE_OP("bpf_coro_frame_alloc_sock_copy_piece", PIECE_CUT, PIECE_CUT),
	BPF_COMPUTE_ENQ("bpf_sock_copy_enqueue", PIECE_CUT, PIECE_HANDED, PIECE_Q_COPY,
			.flags = BPF_COMPUTE_E_DECLINES),
	BPF_COMPUTE_DEQ("bpf_sock_copy_dequeue", PIECE_Q_COPY),
	BPF_COMPUTE_DROP("bpf_sock_copy_drop", PIECE_Q_COPY),
	BPF_COMPUTE_END("bpf_sock_copy_piece_run", BPF_COMPUTE_ANY),
};

static const struct bpf_compute_entry sock_copy_piece_entries[] = {
	/* The sender, in its system call, with the socket locked. */
	BPF_COMPUTE_ENTRY("bpf_sock_copy_ops", "piece", PIECE_CUT,
			  BPF_COMPUTE_CTX_TASK | BPF_COMPUTE_CTX_SELF),
};

static struct bpf_computation_graph sock_copy_piece_graph = {
	.name = "sock_copy_piece",
	.obj = "sock_copy_piece",
	.capability = CAP_NET_ADMIN,
	.held = BIT(PIECE_BATCH),
	BPF_COMPUTE_NODES(sock_copy_piece_nodes),
	BPF_COMPUTE_RESOURCES(sock_copy_piece_res),
	BPF_COMPUTE_QUEUES(sock_copy_piece_queues),
	BPF_COMPUTE_EDGES(sock_copy_piece_edges),
	BPF_COMPUTE_ENTRIES(sock_copy_piece_entries),
	BPF_COMPUTE_KEY(sock_copy_piece),
};

/*
 * The path "sock_copy": one run of a send's copy. A run copies what the send planned since
 * the run before it, see sock_copy_run().
 *
 * An invocation starts where the send has bytes to copy, and ends at the join. It opens
 * the pieces of the run, which are invocations of the path "sock_copy_piece", and lends
 * them its batch.
 *
 * The kernel calls bpf_sock_copy_ops.run() with the copy at "planned", in the sender. What
 * a program may do at each node:
 *
 * "planned": the destinations are planned, and nothing is lent.
 * - bpf_sock_copy_cut() cuts the bytes into the piece of the sender and a number of others
 *   that the program chooses. The kernel calls piece() for each of the others. The fan-out
 *   is the choice of the program.
 * - bpf_sock_copy_finish() ends the invocation with no split: the sender copies all bytes.
 *
 * "cut": the pieces are open.
 * - bpf_sock_copy_finish() ends the invocation. It releases the batch, so it is the join:
 *   the sender copies its own piece and waits for the others. It takes back a piece that is
 *   still pending SOCK_COPY_KEEP_NS later.
 *
 * Both kfuncs run in the sender, which has the socket locked.
 */

/* nodes of "sock_copy" */
enum {
	COPY_PLANNED,	/* run() gets the copy here, in the sender */
	COPY_CUT,	/* the pieces are open */
};

/* resources of "sock_copy" */
enum {
	COPY_BATCH,
};

static const char *const sock_copy_nodes[] = {
	[COPY_PLANNED] = "planned",
	[COPY_CUT] = "cut",
};

static const struct bpf_compute_resource sock_copy_res[] = {
	/* The pinned pages, the planned destinations and the locked socket. */
	[COPY_BATCH] = BPF_COMPUTE_RESOURCE("batch", SOCK_COPY_KEEP_NS),
};

static const struct bpf_compute_edge sock_copy_edges[] = {
	BPF_COMPUTE_OP("bpf_sock_copy_cut", COPY_PLANNED, COPY_CUT, .acq = BIT(COPY_BATCH),
		       .ctx = BPF_COMPUTE_CTX_TASK),
	BPF_COMPUTE_END("bpf_sock_copy_finish", BPF_COMPUTE_ANY, .ctx = BPF_COMPUTE_CTX_TASK),
};

static const struct bpf_compute_entry sock_copy_entries[] = {
	/* The sender, in its system call, with the socket locked. */
	BPF_COMPUTE_ENTRY("bpf_sock_copy_ops", "run", COPY_PLANNED,
			  BPF_COMPUTE_CTX_TASK | BPF_COMPUTE_CTX_SELF),
};

static const struct bpf_compute_spawn sock_copy_spawns[] = {
	/* The pieces are opened inside bpf_sock_copy_cut() and nowhere else. */
	BPF_COMPUTE_SPAWN("sock_copy_piece", "bpf_sock_copy_cut", .borrows = BIT(COPY_BATCH)),
};

/*
 * The kfuncs of "sock_copy" that take no run. A sockops program asks with
 * bpf_sock_copy_sock_bind() that the sends of its connection have runs. A program that calls
 * it takes part in the path, so the capability of the graph holds for it.
 */
static const char *const sock_copy_kfuncs[] = {
	"bpf_sock_copy_sock_bind",
};

static struct bpf_computation_graph sock_copy_graph = {
	.name = "sock_copy",
	.obj = "sock_copy",
	.capability = CAP_NET_ADMIN,
	BPF_COMPUTE_NODES(sock_copy_nodes),
	BPF_COMPUTE_RESOURCES(sock_copy_res),
	BPF_COMPUTE_EDGES(sock_copy_edges),
	BPF_COMPUTE_ENTRIES(sock_copy_entries),
	BPF_COMPUTE_SPAWNS(sock_copy_spawns),
	BPF_COMPUTE_KFUNCS(sock_copy_kfuncs),
	BPF_COMPUTE_KEY(sock_copy),
};

/* For the check of the build. The child path comes before the path that opens it. */
#define BPF_COMPUTATION_GRAPHS &sock_copy_piece_graph, &sock_copy_graph

#endif /* _NET_CORE_SOCK_COPY_GRAPH_H */
