/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The computation graph of the path of a folio through reclaim.
 *
 * The path "reclaim_folio" is the way of one folio from the list of its scan to its end. A
 * scan takes a list of folios off an LRU, and shrink_folio_list() works on the list in three
 * stages. Stage (a) locks a folio, decides, adds it to the swap cache and unmaps it. The
 * unmap leaves the TLB entries of the folio to a flush that can serve many folios, and the
 * folio stays locked until then. Stage (b) is that flush. Stage (c) writes the folio with
 * pageout() and frees it. The kernel's own loop runs the stages for a batch of folios at a
 * time, the staged batch, which is one folio by default, see DEFAULT_STAGED_FOLIOS in
 * mm/vmscan.c.
 *
 * The kernel enters bpf_reclaim_ops.list() once for each list, before its own loop. The
 * member gets no folio. Its code takes the folios off the list, one invocation each, and the
 * path has three boundaries for a folio: before stages (a) and (b), before the write, and
 * before the end. Stages (a) and (b) are one operation of the kernel, so no code of a
 * program runs between an unmap and its flush. When list() returns, the kernel's loop takes
 * every folio that is still on the list and every folio that the code left to it. A scan
 * that demotes enters list() a second time for the folios that it could not demote: they
 * are a list of their own.
 *
 * What a program may do at each node:
 *
 * isolated
 *	Where bpf_reclaim_next() gives the folio, in list(): off the LRU and off the list,
 *	not locked.
 *	- bpf_reclaim_prepare() runs stages (a) and (b) for this folio alone, with a flush
 *	  of its own, and moves it to "prepared". It sleeps. It declines for a folio that
 *	  has no write to do. The kernel completes such a folio inside the kfunc, as it
 *	  decided: nothing stays locked, and the code has the invocation left, at
 *	  "isolated", which it ends. No edge that it takes there changes the folio.
 *	- bpf_reclaim_finish() leaves the folio to the kernel's loop, which takes it after
 *	  list() has returned.
 *	- bpf_reclaim_keep() puts the folio back on the LRU.
 *
 * prepared
 *	The folio is locked, in the swap cache and unmapped, its TLB entries are flushed,
 *	and it is dirty: it has a write to do. It stays locked from stage (a) on, and a
 *	fault on it waits for the lock. A program is here in list() after
 *	bpf_reclaim_prepare().
 *	- bpf_reclaim_write() runs pageout(), which may sleep, and moves the folio to
 *	  "written". It returns what the write did, an enum bpf_reclaim_outcome.
 *	- bpf_reclaim_finish() gives the folio to the kernel, which runs stage (c) for it
 *	  when the task may sleep next.
 *	- bpf_reclaim_keep() puts the folio back on the LRU.
 *
 * written
 *	pageout() has run. The folio is not locked: the write released the lock, whatever it
 *	did. The folio is clean, or under writeback, or it was not taken. A program can rely
 *	on this much here: the folio is off the LRU, and the scan has its reference to it,
 *	so the folio stays and the program can name it. It cannot rely on the folio staying
 *	as the write left it. A task that finds the folio in the swap cache locks it and
 *	maps it again, without a wait for the program, and then the end puts the folio back
 *	on the LRU. The kernel's own loop has a folio in this state between its write and
 *	the lock that it takes to free the folio.
 *	- bpf_reclaim_finish() does what the kernel does after its write. It locks a clean
 *	  folio if it can at once, and takes it off its mapping and frees it if it is still
 *	  clean and nothing else uses it. Any other folio goes back on the LRU.
 *	- bpf_reclaim_keep() puts the folio back on the LRU and does not free it.
 *	Both leave the work to the scanning task where it has interrupts off and the folio
 *	is to be freed or activated: the task does it when it may sleep next. The folio is
 *	not locked while it waits for that task either.
 *
 * bpf_reclaim_nr_pages() and bpf_reclaim_cgroup_id() read the folio at every node.
 *
 * list() gets no invocation, and every invocation that its code has in line is one that
 * it opened with bpf_reclaim_next(), inside the call. So list() promises that its code runs
 * in the scanning task, inside the shrink_folio_list() call that has the folio, and the
 * edges that need that task ask for it.
 *
 * The stages and the staged batch are those of the series [1] [2]. A larger batch keeps more
 * folios locked for longer [3]. Earlier work batches the flush for a fixed number of folios
 * [4] [5].
 *
 * [1] https://patch.msgid.link/20261118-file_folio_flush-v1-4-e9e739ed14e0@kernel.org
 * [2] https://lore.kernel.org/linux-mm/20261201-file_folio_flush-v2-0-994d587aec8e@kernel.org/
 * [3] https://lore.kernel.org/linux-mm/CAMgjq7DWWCF_iB+GmTciuXr=m=uk7mMmidvY=8yg6MH98X4oPg@mail.gmail.com/
 * [4] https://lore.kernel.org/linux-mm/20261031-batch-tlb-flush-v6-0-190539839eec@tencent.com/
 * [5] https://lore.kernel.org/linux-mm/CALf+9Yc3WjbG89uRWiDC_qYshJ5z_9WCrbEJe42Vbv+gJjs26g@mail.gmail.com/
 *
 * This file uses nothing but <linux/bpf_computation_graph.h>. The build compiles it for the
 * host as well, to check the graph, see scripts/Makefile.computation_graph.
 */
#ifndef _MM_BPF_RECLAIM_GRAPH_H
#define _MM_BPF_RECLAIM_GRAPH_H

#include <linux/bpf_computation_graph.h>

/* nodes */
enum {
	F_ISOLATED,	/* off the LRU and off the list of its scan, not locked */
	F_PREPARED,	/* after stages (a) and (b): locked, unmapped, flushed, a write to do */
	F_WRITTEN,	/* after pageout() */
};

/* resources */
enum {
	F_R_ISOLATED,
	F_LOCK,
};

/* A task. No edge asks for PF_MEMALLOC: the scanning task has it from its scan. */
#define RECLAIM_TASK	BPF_COMPUTE_CTX_TASK
/* The task that scans, inside the shrink_folio_list() call that has the folio. */
#define RECLAIM_SCANNER	(RECLAIM_TASK | BPF_COMPUTE_CTX_SELF)
#define RECLAIM_MS	(1000ULL * 1000)
#define RECLAIM_S	(1000 * RECLAIM_MS)

static const char *const reclaim_folio_nodes[] = {
	[F_ISOLATED] = "isolated",
	[F_PREPARED] = "prepared",
	[F_WRITTEN] = "written",
};

static const struct bpf_compute_resource reclaim_folio_res[] = {
	/* The folio is off the LRU, with the reference that the list of its scan had to it. */
	[F_R_ISOLATED] = BPF_COMPUTE_RESOURCE("isolated", 30 * RECLAIM_S),
	/*
	 * The folio lock. A fault on the folio sleeps on it. The 10 s are a start value and
	 * are not measured.
	 */
	[F_LOCK] = BPF_COMPUTE_RESOURCE("lock", 10 * RECLAIM_S),
};

static const struct bpf_compute_edge reclaim_folio_edges[] = {
	/* The next folio of the list, in list(). */
	BPF_COMPUTE_OPEN("bpf_reclaim_next", F_ISOLATED, .acq = BIT(F_R_ISOLATED),
			 .ctx = RECLAIM_SCANNER),
	/* Stages (a) and (b) for this folio alone. It declines for a folio with no write to do. */
	BPF_COMPUTE_OP("bpf_reclaim_prepare", F_ISOLATED, F_PREPARED, .acq = BIT(F_LOCK),
		       .ctx = RECLAIM_SCANNER, .flags = BPF_COMPUTE_E_DECLINES),
	/* The write of stage (c): pageout(), which may sleep. */
	BPF_COMPUTE_OP("bpf_reclaim_write", F_PREPARED, F_WRITTEN, .rel = BIT(F_LOCK),
		       .ctx = RECLAIM_TASK),
	/* The kernel runs the rest of its own path from the node that the folio is at. */
	BPF_COMPUTE_END("bpf_reclaim_finish", BPF_COMPUTE_ANY, .ctx = RECLAIM_TASK),
	/* Back on the LRU, not reclaimed. */
	BPF_COMPUTE_END("bpf_reclaim_keep", F_ISOLATED, .ctx = RECLAIM_TASK,
			.flags = BPF_COMPUTE_E_ABANDON),
	BPF_COMPUTE_END("bpf_reclaim_keep", F_PREPARED, .ctx = RECLAIM_TASK,
			.flags = BPF_COMPUTE_E_ABANDON),
	BPF_COMPUTE_END("bpf_reclaim_keep", F_WRITTEN, .ctx = RECLAIM_TASK,
			.flags = BPF_COMPUTE_E_ABANDON),
	BPF_COMPUTE_READ("bpf_reclaim_nr_pages"),
	BPF_COMPUTE_READ("bpf_reclaim_cgroup_id"),
};

static const struct bpf_compute_entry reclaim_folio_entries[] = {
	/*
	 * list() gets a list and no folio. It opens its folios with bpf_reclaim_next(), in the
	 * scanning task, inside the shrink_folio_list() call that has them.
	 */
	BPF_COMPUTE_OPENER("bpf_reclaim_ops", "list", RECLAIM_SCANNER),
};

/*
 * The kfunc of the extension that takes no folio: the counters. A program that calls it is
 * a program of the path.
 */
static const char *const reclaim_folio_kfuncs[] = {
	"bpf_reclaim_stat",
};

static struct bpf_computation_graph reclaim_folio_graph = {
	.name = "reclaim_folio",
	.obj = "folio",
	/*
	 * A program of the path decides for the folios of every memcg and holds their locks.
	 * The core asks for the capability when such a program is loaded.
	 */
	.capability = CAP_SYS_ADMIN,
	.held = BIT(F_R_ISOLATED),
	BPF_COMPUTE_NODES(reclaim_folio_nodes),
	BPF_COMPUTE_RESOURCES(reclaim_folio_res),
	BPF_COMPUTE_EDGES(reclaim_folio_edges),
	BPF_COMPUTE_ENTRIES(reclaim_folio_entries),
	BPF_COMPUTE_KFUNCS(reclaim_folio_kfuncs),
};

#define BPF_COMPUTATION_GRAPHS &reclaim_folio_graph

#endif /* _MM_BPF_RECLAIM_GRAPH_H */
