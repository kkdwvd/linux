/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Extensions on the path of a folio through reclaim. mm/bpf_reclaim.c has the kernel side, and
 * mm/bpf_reclaim_graph.h has the computation graph of the path.
 */
#ifndef _LINUX_BPF_RECLAIM_H
#define _LINUX_BPF_RECLAIM_H

#include <linux/gfp_types.h>
#include <linux/jump_label.h>
#include <linux/types.h>

struct folio;
struct mem_cgroup;
struct reclaim_ext_call;
struct reclaim_list;
struct swap_io_ctx;

/* Why the folio is being reclaimed: what the scan is. */
enum bpf_reclaim_why {
	BPF_RECLAIM_KSWAPD,	/* kswapd */
	BPF_RECLAIM_DIRECT,	/* a direct reclaimer, global */
	BPF_RECLAIM_MEMCG,	/* the limits of a memcg: memory.high, memory.max */
	BPF_RECLAIM_PROACTIVE,	/* memory.reclaim, bpf_proactive_reclaim() */
	BPF_RECLAIM_OTHER,	/* reclaim_pages(): MADV_PAGEOUT, DAMON */
};

/* How bpf_reclaim_keep() puts the folio back. */
enum bpf_reclaim_keep_how {
	BPF_RECLAIM_KEEP,	/* on the LRU as it is */
	BPF_RECLAIM_ACTIVATE,	/* on the LRU, activated */
};

/*
 * What bpf_reclaim_write() did. The folio is not locked afterwards, for every outcome: this
 * is what the kernel knows when the write returns, and the end of the folio looks again.
 */
enum bpf_reclaim_outcome {
	/*
	 * The kernel did not write the folio, and it is dirty: something holds a reference to
	 * it, or a page of it is poisoned. bpf_reclaim_finish() puts it back on the LRU.
	 */
	BPF_RECLAIM_NOT_WRITTEN,
	/*
	 * The write is complete and the folio is clean: zswap has it, a swap device that
	 * writes at once has it, or it was all zero. bpf_reclaim_finish() frees it, unless a
	 * task has taken it since.
	 */
	BPF_RECLAIM_STORED,
	/* The folio went to the swap device. The write is under way, or the folio is dirty again. */
	BPF_RECLAIM_WRITTEN,
	/* Nothing took the folio, and it is dirty again. The kernel activates such a folio. */
	BPF_RECLAIM_REFUSED,
};

/**
 * struct bpf_reclaim_list - a list of folios that a scan took off an LRU, as list() gets it
 * @why: what the scan is, an enum bpf_reclaim_why
 *
 * A program reads the fields. The kernel writes them. bpf_reclaim_next() takes the folios
 * off the list.
 */
struct bpf_reclaim_list {
	u32 why;
};

/**
 * struct bpf_reclaim_ops - the extension on the path of a folio through reclaim
 * @list: a scan has taken a list of folios off an LRU. The kernel calls the member once for
 *	the list, in place of its own loop over the folios, see shrink_folio_list(). The code
 *	takes folios off the list with bpf_reclaim_next(). Each is an invocation of the path
 *	"reclaim_folio" at the node "isolated", see mm/bpf_reclaim_graph.h: the code takes
 *	the edges of the path with it, and ends it. When the member returns,
 *	the loop of the kernel takes every folio that is still on the list and every folio
 *	that the code left to it. The kernel enters the member a second time for the same
 *	scan if it could not demote some of the folios: they are the list then. The member
 *	runs in the scanning task, with PF_MEMALLOC set and with page faults disabled. It may
 *	be sleepable, and must be to prepare or to write a folio.
 */
struct bpf_reclaim_ops {
	void (*list)(struct bpf_reclaim_list *list);
};

/* What bpf_reclaim_stat() counts, since the extension was attached. */
enum bpf_reclaim_stat {
	/*
	 * Pages that shrink_folio_list() scanned while the extension was attached. A call that
	 * began before the attach counts none.
	 */
	BPF_RECLAIM_STAT_SCANNED,
	BPF_RECLAIM_STAT_ENTRIES,	/* folios that bpf_reclaim_next() gave out */
	/*
	 * Folios that the code left to the kernel before their write, with
	 * bpf_reclaim_finish() at "isolated" or "prepared".
	 */
	BPF_RECLAIM_STAT_STAGED,
	/*
	 * Ended with bpf_reclaim_keep(), at any node. A folio that the kernel had completed
	 * before, which UNPREPARED counts, is not counted again by its end.
	 */
	BPF_RECLAIM_STAT_KEPT,
	/* TLB flushes of bpf_reclaim_prepare() that had entries to flush. */
	BPF_RECLAIM_STAT_FLUSHES,
	/* Folios that it prepared and that had a write to do. */
	BPF_RECLAIM_STAT_PREPARED,
	/*
	 * Folios that it was asked for and that had no write to do. The kernel's path took
	 * them.
	 */
	BPF_RECLAIM_STAT_UNPREPARED,
	/*
	 * Folios that bpf_reclaim_write() gave to pageout(). The outcome that the kfunc returns
	 * says what the write made of the folio. A folio that is poisoned is not given.
	 */
	BPF_RECLAIM_STAT_WRITTEN,
	/*
	 * Ended at "written" with bpf_reclaim_finish(), and freed. The write left it clean, and
	 * it was still clean and unused when the end locked it.
	 */
	BPF_RECLAIM_STAT_FREED,
	/*
	 * Ended at "written" with bpf_reclaim_finish(), and put back on the LRU. The write did
	 * not leave it clean. Or the kernel could not free it: the folio is not locked at
	 * "written", and a task has locked it, mapped it again from the swap cache or taken a
	 * reference to it since the write, or it is dirty again.
	 */
	BPF_RECLAIM_STAT_PUT_BACK,
	BPF_RECLAIM_STAT_NR,
};

/**
 * struct reclaim_ext_state - what the kernel knows about a folio that the extension has
 * @folio: the folio
 * @call: the shrink_folio_list() call that took it off its list
 * @node: the node of the path that the folio is at, see mm/bpf_reclaim_graph.h
 * @write: what bpf_reclaim_write() left, an enum folio_write. Valid at the node "written",
 *	where the folio is not locked for any value.
 * @step: what stage (a) of the kernel made of the folio, an enum reclaim_step.
 *	RECLAIM_STEP_NONE before the stage. For a folio that the stage found no write to
 *	do for, the kernel has completed the folio, see reclaim_ext_decline() in
 *	mm/bpf_reclaim.c, and this is what is left to the end of its code: the list of the
 *	scan that the folio goes on. The folio is at "isolated" for its code.
 * @done: how the kernel ended a folio that it has completed, an enum reclaim_done. Valid
 *	with @step RECLAIM_STEP_DONE.
 *
 * folio->lru.next names the state while code of the extension has the folio. The state is
 * in the call.
 */
struct reclaim_ext_state {
	struct folio *folio;
	struct reclaim_ext_call *call;
	u8 node;
	u8 write;
	u8 step;
	u8 done;
};

/*
 * What an end leaves to the scanning task, because the task cannot do it where its code
 * calls the end, see reclaim_ext_later() in mm/bpf_reclaim.c. Only a folio that waits for
 * its write is locked meanwhile.
 */
enum reclaim_ext_later {
	/* Stage (c) of the kernel, which sleeps. The folio is locked, at "prepared". */
	RECLAIM_EXT_LATER_WRITE,
	/* Free a folio that its write left clean, if it still is, and count how that ended. */
	RECLAIM_EXT_LATER_FREE,
	/* Activate a folio. */
	RECLAIM_EXT_LATER_ACTIVATE,
	RECLAIM_EXT_LATER_NR,
};

/**
 * struct reclaim_ext_call - one shrink_folio_list() call that entered the extension
 * @open: the call has entered the extension. current->reclaim_ext_call names it.
 * @list: what list() gets: what the scan is
 * @l: the call, as mm/vmscan.c has it
 * @target: the memcg that the scan reclaims for, or NULL
 * @gfp_mask: the allocation that the scan reclaims for
 * @ctx: the swap writes of the call
 * @folio_list: the list of the call, which takes the parts of a folio that a write splits
 * @here: the state of the folio that code of the extension has in line
 * @cur: @here while the code has a folio in line, NULL once it has ended the folio. The
 *	code has one folio in line at a time.
 * @native: the folios that the code left to the loop of the kernel as they came off the
 *	list. The one that came off last is first.
 * @later: the folios that an end left to this task, by what is left to do, an enum
 *	reclaim_ext_later. The task does it where it may sleep.
 * @nr_later: their number
 *
 * It is on the stack of the scanning task, which is the only task that uses it.
 */
struct reclaim_ext_call {
	bool open;
	struct bpf_reclaim_list list;
	struct reclaim_list *l;
	struct mem_cgroup *target;
	gfp_t gfp_mask;
	struct swap_io_ctx *ctx;
	struct list_head *folio_list;
	struct reclaim_ext_state here;
	struct reclaim_ext_state *cur;
	struct list_head native;
	struct list_head later[RECLAIM_EXT_LATER_NR];
	u32 nr_later;
};

/* mm/vmscan.c asks RECLAIM_EXT before it names any of this. */
#define RECLAIM_EXT	(IS_ENABLED(CONFIG_BPF_SYSCALL) && IS_ENABLED(CONFIG_BPF_JIT) &&	\
			 IS_ENABLED(CONFIG_SWAP))
DECLARE_STATIC_KEY_FALSE(reclaim_ext_key);

/* Is an extension attached? */
static inline bool reclaim_ext_on(void)
{
	return RECLAIM_EXT && static_branch_unlikely(&reclaim_ext_key);
}

void reclaim_ext_list(struct reclaim_ext_call *call);
void reclaim_ext_call_end(struct reclaim_ext_call *call, unsigned long nr_scanned);

#endif /* _LINUX_BPF_RECLAIM_H */
