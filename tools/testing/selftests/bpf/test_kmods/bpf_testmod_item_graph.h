/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The computation graph of the items of bpf_testmod. bpf_testmod_item.c has the code.
 *
 * The keeper of the kernel keeps the queues of this path, see <linux/bpf_coro_queue.h>. Each
 * queue has one instance for each key of an item.
 *
 * An item starts in the struct_ops member start(). The program suspends it into one of three
 * queues, which syscall programs resume:
 * - A shelf takes ITEM_SHELF_CAP items at ITEM_SHELF_LEVELS levels and declines the next
 *   one.
 * - A batch folds: one item waits there for each id, and the next request for that id
 *   becomes part of it. An item holds a loan when it goes into a batch, so it waits there
 *   for ITEM_LOAN_NS at most.
 * - A desk is served where code may sleep, see BPF_COMPUTE_Q_SLEEPS: a continuation of it
 *   can call bpf_testmod_item_nap(). It takes ITEM_DESK_CAP items, and the next one ends by
 *   the drop path.
 *
 * A continuation can suspend its item again, or move it from a shelf into a batch.
 *
 * This file uses nothing but <linux/bpf_computation_graph.h>. The build compiles it for the
 * host as well, to check the graph, see scripts/Makefile.computation_graph.
 */
#ifndef _BPF_TESTMOD_ITEM_GRAPH_H
#define _BPF_TESTMOD_ITEM_GRAPH_H

#include <linux/bpf_computation_graph.h>

/* nodes */
enum {
	ITEM_NEW,	/* start() gets the item here */
	ITEM_LENT,	/* it has a loan */
	ITEM_SHELVED,	/* resumed from the queue "shelf" */
	ITEM_BATCHED,	/* resumed from the queue "batch" */
	ITEM_AT_DESK,	/* resumed from the queue "desk", where it may sleep */
};

/* resources */
enum {
	ITEM_LOAN,
};

/* queues */
enum {
	ITEM_Q_SHELF,
	ITEM_Q_BATCH,
	ITEM_Q_DESK,
};

#define ITEM_KEYS		2
#define ITEM_SHELF_CAP		4
#define ITEM_SHELF_LEVELS	3
#define ITEM_DESK_CAP		2
#define ITEM_LOAN_NS		(1000 * 1000 * 1000ULL)

static const char *const bpf_testmod_item_nodes[] = {
	[ITEM_NEW] = "new",
	[ITEM_LENT] = "lent",
	[ITEM_SHELVED] = "shelved",
	[ITEM_BATCHED] = "batched",
	[ITEM_AT_DESK] = "at_desk",
};

static const struct bpf_compute_resource bpf_testmod_item_res[] = {
	[ITEM_LOAN] = BPF_COMPUTE_RESOURCE("loan", ITEM_LOAN_NS),
};

static const struct bpf_compute_queue bpf_testmod_item_queues[] = {
	[ITEM_Q_SHELF] = BPF_COMPUTE_PROG_QUEUE("shelf", BPF_COMPUTE_CTX_TASK,
						BPF_PROG_TYPE_SYSCALL, "bpf_testmod_item_on_shelf",
						.cap = ITEM_SHELF_CAP, .full = BPF_COMPUTE_DECLINE,
						.drop = BPF_COMPUTE_COMPLETE,
						.levels = ITEM_SHELF_LEVELS),
	[ITEM_Q_BATCH] = BPF_COMPUTE_PROG_QUEUE("batch", BPF_COMPUTE_CTX_TASK,
						BPF_PROG_TYPE_SYSCALL, "bpf_testmod_item_in_batch",
						.cap = 1, .full = BPF_COMPUTE_FOLD,
						.drop = BPF_COMPUTE_HANDBACK),
	[ITEM_Q_DESK] = BPF_COMPUTE_PROG_QUEUE("desk", BPF_COMPUTE_CTX_TASK,
					       BPF_PROG_TYPE_SYSCALL, "bpf_testmod_item_at_desk",
					       .flags = BPF_COMPUTE_Q_SLEEPS, .cap = ITEM_DESK_CAP,
					       .full = BPF_COMPUTE_DROP_NEW,
					       .drop = BPF_COMPUTE_ABANDON),
};

static const struct bpf_compute_edge bpf_testmod_item_edges[] = {
	BPF_COMPUTE_READ("bpf_testmod_item_id"),
	BPF_COMPUTE_READ("bpf_testmod_item_nap", .ctx = BPF_COMPUTE_CTX_TASK),
	BPF_COMPUTE_READ("bpf_testmod_item_busy"),
	BPF_COMPUTE_OP("bpf_testmod_item_lend", ITEM_NEW, ITEM_LENT, .acq = BIT(ITEM_LOAN)),
	BPF_COMPUTE_ENQ("bpf_testmod_item_shelve", ITEM_NEW, ITEM_SHELVED, ITEM_Q_SHELF,
			.flags = BPF_COMPUTE_E_DECLINES),
	BPF_COMPUTE_DEQ("bpf_testmod_item_shelf_next", ITEM_Q_SHELF, .ctx = BPF_COMPUTE_CTX_TASK),
	BPF_COMPUTE_DROP("bpf_testmod_item_shelf_drop", ITEM_Q_SHELF),
	BPF_COMPUTE_ENQ("bpf_testmod_item_batch", ITEM_LENT, ITEM_BATCHED, ITEM_Q_BATCH),
	BPF_COMPUTE_ENQ("bpf_testmod_item_batch_hosted", ITEM_LENT, ITEM_BATCHED, ITEM_Q_BATCH),
	BPF_COMPUTE_DEQ("bpf_testmod_item_batch_next", ITEM_Q_BATCH, .ctx = BPF_COMPUTE_CTX_TASK),
	BPF_COMPUTE_DROP("bpf_testmod_item_batch_drop", ITEM_Q_BATCH),
	BPF_COMPUTE_ENQ("bpf_testmod_item_desk", ITEM_NEW, ITEM_AT_DESK, ITEM_Q_DESK),
	BPF_COMPUTE_ENQ("bpf_testmod_item_desk_hosted", ITEM_NEW, ITEM_AT_DESK, ITEM_Q_DESK),
	BPF_COMPUTE_DEQ("bpf_testmod_item_desk_next", ITEM_Q_DESK, .ctx = BPF_COMPUTE_CTX_TASK),
	BPF_COMPUTE_DROP("bpf_testmod_item_desk_drop", ITEM_Q_DESK),
	/* A continuation suspends its item again, or moves it from a shelf into a batch. */
	BPF_COMPUTE_ENQ("bpf_testmod_item_shelve", ITEM_SHELVED, ITEM_SHELVED, ITEM_Q_SHELF,
			.flags = BPF_COMPUTE_E_DECLINES),
	BPF_COMPUTE_ENQ("bpf_testmod_item_batch", ITEM_BATCHED, ITEM_BATCHED, ITEM_Q_BATCH),
	BPF_COMPUTE_ENQ("bpf_testmod_item_batch_hosted", ITEM_SHELVED, ITEM_BATCHED, ITEM_Q_BATCH,
			.acq = BIT(ITEM_LOAN)),
	/*
	 * A continuation suspends its item into its batch again with the frame in the item. The
	 * item stays at its node, so the destroy function of the frame is verified for where the
	 * item waits, and the module runs it for an item that the keeper takes back.
	 */
	BPF_COMPUTE_ENQ("bpf_testmod_item_batch_stay", ITEM_BATCHED, ITEM_BATCHED, ITEM_Q_BATCH,
			.flags = BPF_COMPUTE_E_DECLINES),
	BPF_COMPUTE_END("bpf_testmod_item_done", ITEM_SHELVED, .ctx = BPF_COMPUTE_CTX_TASK),
	BPF_COMPUTE_END("bpf_testmod_item_done", ITEM_BATCHED, .ctx = BPF_COMPUTE_CTX_TASK),
	BPF_COMPUTE_END("bpf_testmod_item_done", ITEM_AT_DESK, .ctx = BPF_COMPUTE_CTX_TASK),
	BPF_COMPUTE_END("bpf_testmod_item_abandon", BPF_COMPUTE_ANY,
			.flags = BPF_COMPUTE_E_ABANDON),
};

static const struct bpf_compute_entry bpf_testmod_item_entries[] = {
	BPF_COMPUTE_ENTRY("bpf_testmod_item_ops", "start", ITEM_NEW, BPF_COMPUTE_CTX_TASK),
};

static struct bpf_computation_graph bpf_testmod_item_graph = {
	.name = "testmod_item",
	.obj = "bpf_testmod_item",
	BPF_COMPUTE_NODES(bpf_testmod_item_nodes),
	BPF_COMPUTE_RESOURCES(bpf_testmod_item_res),
	BPF_COMPUTE_QUEUES(bpf_testmod_item_queues),
	BPF_COMPUTE_EDGES(bpf_testmod_item_edges),
	BPF_COMPUTE_ENTRIES(bpf_testmod_item_entries),
};

/* For the check of the build. The module has this header beside bpf_testmod_graph.h. */
#ifndef __KERNEL__
#define BPF_COMPUTATION_GRAPHS &bpf_testmod_item_graph
#endif

#endif /* _BPF_TESTMOD_ITEM_GRAPH_H */
