/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The computation graph of a folio's path through reclaim.
 *
 * The path "reclaim_folio" is the way of one anonymous folio from its unmap to its end.
 * shrink_folio_list() works in three stages. Stage (a) locks a folio, decides, adds it to
 * the swap cache and unmaps it. The unmap leaves the TLB entries of the folio to a flush
 * that can serve many folios, and the folio stays locked in the staged batch until then.
 * Stage (b) is that flush, after which the batch is unlocked. Stage (c) locks each folio
 * again, writes it with pageout() and frees it. A batch is one folio by default, see
 * DEFAULT_STAGED_FOLIOS in mm/vmscan.c.
 *
 * The kernel enters bpf_reclaim_ops.folio() in stage (a), right after the unmap, for a
 * folio that it would write in stage (c): anonymous, in the swap cache, not mapped any
 * more, dirty, not pinned, in a scan that may write. The folio is the invocation.
 *
 * What a program may do at each node:
 *
 * unmapped
 *	Where folio() gets the folio, in stage (a). The folio is isolated, locked and
 *	unmapped. TLB entries of it may wait for a flush that only the scanning task can
 *	run, so the folio cannot leave this task.
 *	- bpf_reclaim_flush() flushes now and moves the folio to "ready". The staged batch
 *	  of the scan is flushed and unlocked with it. This is a batch of one.
 *	- bpf_reclaim_finish() gives the folio to the kernel's own path. It joins the
 *	  staged batch, and stage (c) writes and frees it after the flush of the batch.
 *	- bpf_reclaim_keep() puts the folio back on the LRU. The kernel flushes first.
 *
 * ready
 *	The TLB entries are flushed, and the folio is still locked. Any task may write it.
 *	- bpf_reclaim_write() runs pageout(), which may sleep, and moves the folio to
 *	  "written". It returns what the write did, an enum bpf_reclaim_outcome.
 *	- bpf_reclaim_finish() gives the folio to the kernel's own path, as above.
 *	- bpf_reclaim_keep() puts the folio back on the LRU.
 *
 * written
 *	pageout() has run. The folio is clean and locked, or under writeback, or it was
 *	not taken. The program has no claim on the lock any more.
 *	- bpf_reclaim_finish() does what the kernel does after its write. A clean folio is
 *	  taken off its mapping and freed. Any other folio goes back on the LRU.
 *	- bpf_reclaim_keep() puts the folio back on the LRU and does not free it.
 *
 * bpf_reclaim_nr_pages() and bpf_reclaim_cgroup_id() read the folio at every node.
 *
 * This file uses nothing but <linux/bpf_computation_graph.h>. The build compiles it for the
 * host as well, to check the graph, see scripts/Makefile.computation_graph.
 */
#ifndef _MM_BPF_RECLAIM_GRAPH_H
#define _MM_BPF_RECLAIM_GRAPH_H

#include <linux/bpf_computation_graph.h>

/* nodes */
enum {
	F_UNMAPPED,	/* stage (a), after the unmap: the flush is pending */
	F_READY,	/* flushed and locked: stage (a) after a flush of its own, or stage (c) */
	F_WRITTEN,	/* stage (c), after pageout() */
};

/* resources */
enum {
	F_ISOLATED,
	F_LOCK,
	F_TLB,
};

/*
 * A task. No edge asks for PF_MEMALLOC: the scanning task has it from its scan, and a kfunc
 * that writes or frees in another task has to set it itself.
 */
#define RECLAIM_TASK	BPF_COMPUTE_CTX_TASK
/* The task that scans, inside the shrink_folio_list() call that has the folio. */
#define RECLAIM_SCANNER	(RECLAIM_TASK | BPF_COMPUTE_CTX_SELF)
#define RECLAIM_MS	(1000ULL * 1000)

static const char *const reclaim_folio_nodes[] = {
	[F_UNMAPPED] = "unmapped",
	[F_READY] = "ready",
	[F_WRITTEN] = "written",
};

static const struct bpf_compute_resource reclaim_folio_res[] = {
	/*
	 * The batch that the scan took off the LRU: its list and its counts. The scan lends
	 * it to its folios, and waits for them before it puts the batch back.
	 */
	[F_ISOLATED] = BPF_COMPUTE_RESOURCE("isolated", 20 * RECLAIM_MS, .borrowed = true),
	/* The folio lock. A fault on the folio sleeps on it. */
	[F_LOCK] = BPF_COMPUTE_RESOURCE("lock", 20 * RECLAIM_MS),
	/*
	 * The flush that the unmap left pending. It is in the batch of the task that
	 * unmapped, so only that task can run it. The 4 ms are a start value and are not
	 * measured.
	 */
	[F_TLB] = BPF_COMPUTE_RESOURCE("tlb", 4 * RECLAIM_MS, .ctx = BPF_COMPUTE_CTX_SELF),
};

static const struct bpf_compute_edge reclaim_folio_edges[] = {
	/* Stage (b) for this folio alone, and for what the staged batch holds. */
	BPF_COMPUTE_OP("bpf_reclaim_flush", F_UNMAPPED, F_READY, .rel = BIT(F_TLB)),
	/* The write of stage (c): pageout(), which may sleep. */
	BPF_COMPUTE_OP("bpf_reclaim_write", F_READY, F_WRITTEN, .rel = BIT(F_LOCK),
		       .ctx = RECLAIM_TASK),
	/* The kernel runs the rest of its own path from the node that the folio is at. */
	BPF_COMPUTE_END("bpf_reclaim_finish", BPF_COMPUTE_ANY, .ctx = RECLAIM_TASK),
	/* Back on the LRU, not reclaimed. */
	BPF_COMPUTE_END("bpf_reclaim_keep", F_UNMAPPED, .ctx = RECLAIM_TASK,
			.flags = BPF_COMPUTE_E_ABANDON),
	BPF_COMPUTE_END("bpf_reclaim_keep", F_READY, .ctx = RECLAIM_TASK,
			.flags = BPF_COMPUTE_E_ABANDON),
	BPF_COMPUTE_END("bpf_reclaim_keep", F_WRITTEN, .ctx = RECLAIM_TASK,
			.flags = BPF_COMPUTE_E_ABANDON),
	BPF_COMPUTE_READ("bpf_reclaim_nr_pages"),
	BPF_COMPUTE_READ("bpf_reclaim_cgroup_id"),
};

static const struct bpf_compute_entry reclaim_folio_entries[] = {
	BPF_COMPUTE_ENTRY("bpf_reclaim_ops", "folio", F_UNMAPPED, RECLAIM_SCANNER),
};

static struct bpf_computation_graph reclaim_folio_graph = {
	.name = "reclaim_folio",
	.obj = "folio",
	.held = BIT(F_ISOLATED) | BIT(F_LOCK) | BIT(F_TLB),
	BPF_COMPUTE_NODES(reclaim_folio_nodes),
	BPF_COMPUTE_RESOURCES(reclaim_folio_res),
	BPF_COMPUTE_EDGES(reclaim_folio_edges),
	BPF_COMPUTE_ENTRIES(reclaim_folio_entries),
};

#define BPF_COMPUTATION_GRAPHS &reclaim_folio_graph

#endif /* _MM_BPF_RECLAIM_GRAPH_H */
