// SPDX-License-Identifier: GPL-2.0
/*
 * Extensions on the path of a folio through reclaim.
 *
 * The path is the computation graph "reclaim_folio" of mm/bpf_reclaim_graph.h, which says
 * where the kernel enters the extension and what its code may do at each node. This file is
 * the kernel side of the path: the entry, the kfuncs of the edges, and the struct_ops
 * bpf_reclaim_ops.
 *
 * The entry. shrink_folio_list() enters list() once for the list of folios that its scan
 * took off an LRU, before its own loop, see reclaim_ext_list(). The entry is in the scanning
 * task: kswapd, a direct reclaimer, a task over the limit of its memcg, a writer of
 * memory.reclaim. PF_MEMALLOC is set, and no lock is held. The code takes folios off the
 * list with bpf_reclaim_next(). When it returns, the loop of the kernel takes the folios
 * that are still on the list and those that the code left to it. A call that could not
 * demote some of its folios enters list() a second time, with those folios as its list.
 *
 * The stages. The kfuncs run the stages of shrink_folio_list() for a folio with the
 * functions that mm/vmscan.c has for its own loop: reclaim_list_prepare() is stage (a),
 * reclaim_folio_write_unlock() is the write of stage (c), reclaim_list_reclaim() is that
 * stage whole, and reclaim_folio_finish() with reclaim_list_account() is what the loop does
 * with a folio that a stage is done with. So the kernel's steps run for a folio of the
 * extension as they run without one.
 *
 * The state of a folio. While code of the extension has the folio, folio->lru.next names
 * a struct reclaim_ext_state. The folio is off every list then, so nothing else uses
 * folio->lru. The kfuncs find the node of the folio there, and what a stage made of it.
 *
 * One folio in line. The scanning task has one folio at a time that code of the extension
 * holds, @cur of the call. bpf_reclaim_next() gives no folio while the code has one. The
 * state of the folio is in the call, which has room for one.
 *
 * The ends. An end kfunc does the work on the folio, puts it on the lists of the call and
 * counts it, see reclaim_ext_end(). An end does not sleep, and code may call it with
 * interrupts off. So it leaves to the scanning task what it cannot do there: the write of a
 * folio that the code gives to the kernel at "prepared", which sleeps, and with interrupts
 * off the work on a folio that is freed or activated, which takes locks of mm that are not
 * taken so. Such a folio waits on a list of the call until the task is in a kfunc that may
 * sleep or back in the kernel, see reclaim_ext_later(). Only the folio that waits for its
 * write is locked there.
 *
 * Sleeping. bpf_reclaim_prepare() and bpf_reclaim_write() sleep, so a list() that calls
 * them is sleepable. A folio that has a write to do is locked from stage (a) until its
 * write, and a fault on it waits for the lock. A folio that has no write to do is not kept
 * locked: the kernel completes it inside the kfunc that ran its stage (a), see
 * reclaim_ext_decline().
 *
 * No lock at "written". The write leaves the folio unlocked, whatever it did with it, see
 * reclaim_folio_write_unlock() in mm/vmscan.c. The loop of the kernel has a folio in that
 * state between its write, which unlocks the folio, and the lock that it takes at once to
 * free it. Here that time is as long as the code lets the folio wait, for the scanning task
 * after an end with interrupts off. The folio is off the LRU meanwhile, and the scan has
 * its reference to it. A task that finds the folio in the swap cache locks it and maps it
 * again without a wait. The end takes the lock if it gets it at once and frees a folio that
 * is still clean and that nothing else uses, as the loop does, see reclaim_folio_finish().
 * It puts every other folio back on the LRU.
 *
 * Page faults. The code holds locked, unmapped folios in a task that may have an address
 * space. A fault of that task on such a folio would wait for the lock that the task holds.
 * So the code runs with page faults disabled: a read of user memory that is not there fails.
 *
 * Scans do not nest. A scan that starts in a task whose own scan is in the extension does
 * not enter the extension. The kernel's path takes its folios.
 *
 * One extension is attached at a time, to the whole system. With none attached the
 * kernel's path only has jump labels more than a kernel without this file.
 */
#include <linux/bpf.h>
#include <linux/bpf_reclaim.h>
#include <linux/bpf_verifier.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/cgroup.h>
#include <linux/memcontrol.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/pagemap.h>
#include <linux/percpu.h>
#include <linux/poison.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/uaccess.h>
#include <linux/wait_bit.h>

#include "internal.h"
#include "bpf_reclaim_graph.h"

DEFINE_STATIC_KEY_FALSE(reclaim_ext_key);

static const struct bpf_reclaim_ops __rcu *reclaim_ext_ops;
static DEFINE_MUTEX(reclaim_ext_mutex);
/* The calls that are open. A detach waits for them. */
static atomic_t reclaim_ext_calls_open;

struct reclaim_ext_stats {
	u64 v[BPF_RECLAIM_STAT_NR];
};
static DEFINE_PER_CPU(struct reclaim_ext_stats, reclaim_ext_stats);

/* Count for the extension. */
static void reclaim_ext_count(enum bpf_reclaim_stat item, u64 n)
{
	this_cpu_add(reclaim_ext_stats.v[item], n);
}

/*
 * folio->lru.next is the first word of the union in struct page. Bit 0 of that word says
 * PageTail() to everyone who looks at a page without holding it: a fault that finds the
 * folio in the swap cache, the walkers of PFNs, /proc/kpageflags. The state is aligned, so
 * the bit is clear, as it is in a list pointer.
 */
static void reclaim_ext_set_state(struct folio *folio, struct reclaim_ext_state *st)
{
	folio->lru.next = (struct list_head *)st;
}

static struct reclaim_ext_state *reclaim_ext_state(const struct folio *folio)
{
	return (struct reclaim_ext_state *)folio->lru.next;
}

/* The call enters the extension for the first time. Only @open was set before. */
static void reclaim_ext_call_open(struct reclaim_ext_call *call)
{
	int i;

	call->cur = NULL;
	INIT_LIST_HEAD(&call->native);
	for (i = 0; i < RECLAIM_EXT_LATER_NR; i++)
		INIT_LIST_HEAD(&call->later[i]);
	call->nr_later = 0;
	call->open = true;
	atomic_inc(&reclaim_ext_calls_open);
	current->reclaim_ext_call = call;
}

/**
 * reclaim_ext_call_end - shrink_folio_list() returns, with an extension attached
 * @call: the call. It is open if it entered the extension.
 * @nr_scanned: the pages that the call scanned
 */
void reclaim_ext_call_end(struct reclaim_ext_call *call, unsigned long nr_scanned)
{
	this_cpu_add(reclaim_ext_stats.v[BPF_RECLAIM_STAT_SCANNED], nr_scanned);
	if (!call->open)
		return;
	/* list() has left no folio with the call. */
	WARN_ON_ONCE(call->cur || !list_empty(&call->native) || call->nr_later);
	current->reclaim_ext_call = NULL;
	call->open = false;
	if (atomic_dec_and_test(&reclaim_ext_calls_open))
		wake_up_var(&reclaim_ext_calls_open);
}

/*
 * Do the work of @step on a folio in the scanning task, and account the folio to the scan:
 * what the loop of the kernel does with a folio that a stage is done with. Returns what
 * became of the folio.
 */
static enum reclaim_done reclaim_ext_settle(struct reclaim_ext_call *call, struct folio *folio,
					    enum reclaim_step step)
{
	unsigned int nr_pages = folio_nr_pages(folio);
	enum reclaim_done done;

	done = reclaim_folio_finish(folio, step, call->gfp_mask, call->target, nr_pages);
	reclaim_list_account(call->l, folio, done, nr_pages);
	return done;
}

/*
 * The counter of an end at "written": @item, but for a folio that was to be freed and was
 * not: a task has locked it, has mapped it again, or uses it otherwise, or it is dirty
 * again. The kernel has put such a folio back.
 */
static u8 reclaim_ext_end_item(u8 item, enum reclaim_done done)
{
	if (item == BPF_RECLAIM_STAT_FREED && done != RECLAIM_DONE_FREED &&
	    done != RECLAIM_DONE_RACED)
		return BPF_RECLAIM_STAT_PUT_BACK;
	return item;
}

/*
 * Does an end leave the work of @step on the folio to the scanning task? It does with
 * interrupts off, where the folio is to be freed or activated. That work takes the locks of
 * the swap cache and of the mapping, which are taken with interrupts on, and it may free a
 * batch of folios, which flushes the TLB on other CPUs. Code can have interrupts off where it
 * ends a folio, in a section of its own. An unlock is safe there, and so are the lists of
 * the call.
 *
 * The folio is not locked while it waits for that task: both steps are those of a folio
 * that is not locked, see reclaim_ext_end_step(), and the task takes the lock where it does
 * the work.
 *
 * The test is for interrupts alone. On PREEMPT_RT those locks sleep, and so does the lock of
 * the wait queue that an unlock takes where a task waits for the folio. An end in a section
 * that has preemption off and interrupts on is not left to the scanning task there, and an
 * unlock with interrupts off is not safe.
 */
static bool reclaim_ext_end_later(enum reclaim_step step)
{
	return (step == RECLAIM_STEP_WRITTEN || step == RECLAIM_STEP_ACTIVATE_UNLOCKED) &&
	       irqs_disabled();
}

/*
 * An end leaves a folio to the scanning task, in that task. The folio waits on a list of
 * the call until the task is where it may sleep, with interrupts on: in
 * bpf_reclaim_prepare(), which is sleepable, or back in the kernel, see
 * reclaim_ext_later_run(). A folio that waits for its write is locked, as it is at
 * "prepared". No other folio is.
 */
static void reclaim_ext_later(struct reclaim_ext_call *call, struct folio *folio,
			      enum reclaim_ext_later what)
{
	list_add_tail(&folio->lru, &call->later[what]);
	call->nr_later++;
}

/* Do what the ends left to this task, see enum reclaim_ext_later. It sleeps. */
static void reclaim_ext_later_run(struct reclaim_ext_call *call)
{
	enum reclaim_done done;
	struct folio *folio;
	int what;

	if (likely(!call->nr_later))
		return;
	for (what = 0; what < RECLAIM_EXT_LATER_NR; what++) {
		while (!list_empty(&call->later[what])) {
			folio = list_first_entry(&call->later[what], struct folio, lru);
			list_del(&folio->lru);
			call->nr_later--;
			switch (what) {
			case RECLAIM_EXT_LATER_WRITE:
				reclaim_list_reclaim(call->l, folio);
				break;
			case RECLAIM_EXT_LATER_FREE:
				done = reclaim_ext_settle(call, folio, RECLAIM_STEP_WRITTEN);
				reclaim_ext_count(reclaim_ext_end_item(BPF_RECLAIM_STAT_FREED,
								       done), 1);
				break;
			default:
				reclaim_ext_settle(call, folio, RECLAIM_STEP_ACTIVATE_UNLOCKED);
				break;
			}
		}
	}
}

/* Stage (b): flush the TLB entries that the unmaps of this task left pending. */
static void reclaim_ext_flush(void)
{
	if (!try_to_unmap_flush_pending())
		return;
	reclaim_ext_count(BPF_RECLAIM_STAT_FLUSHES, 1);
	try_to_unmap_flush();
}

/*
 * The step of mm/vmscan.c that an end comes to at the node of the folio. @keep and
 * @activate are what bpf_reclaim_keep() asks for. Neither is bpf_reclaim_finish().
 *
 * RECLAIM_STEP_NONE is a folio for the loop of the kernel: no stage has taken it.
 * RECLAIM_STEP_STAGE is a folio at "prepared" that goes on to stage (c).
 *
 * The folio is locked at "prepared" and nowhere else, and the steps say so. A folio that is
 * not locked is activated all the same, see RECLAIM_STEP_ACTIVATE_UNLOCKED: the kernel
 * takes the lock for that only if it gets it at once.
 */
static enum reclaim_step reclaim_ext_end_step(struct reclaim_ext_state *st, bool keep,
					      bool activate)
{
	switch (st->node) {
	case F_ISOLATED:
		if (!keep)
			return RECLAIM_STEP_NONE;
		return activate ? RECLAIM_STEP_ACTIVATE_UNLOCKED : RECLAIM_STEP_KEEP;
	case F_PREPARED:
		if (!keep)
			return RECLAIM_STEP_STAGE;
		if (!activate)
			return RECLAIM_STEP_KEEP_LOCKED;
		if (likely(!irqs_disabled()))
			return RECLAIM_STEP_ACTIVATE;
		/*
		 * The scanning task activates the folio later, see reclaim_ext_end_later(). The
		 * folio does not wait for that locked.
		 */
		folio_unlock(st->folio);
		return RECLAIM_STEP_ACTIVATE_UNLOCKED;
	default:
		break;
	}
	if (activate)
		return RECLAIM_STEP_ACTIVATE_UNLOCKED;
	if (keep)
		return RECLAIM_STEP_KEEP;
	switch (st->write) {
	case FOLIO_WRITE_CLEAN:
		/* Free it, if it is still clean and nothing else has it. */
		return RECLAIM_STEP_WRITTEN;
	case FOLIO_WRITE_ACTIVATE:
		/* The kernel activates a folio that nothing took. */
		return RECLAIM_STEP_ACTIVATE_UNLOCKED;
	default:
		return RECLAIM_STEP_KEEP;
	}
}

/*
 * Stage (a) found no write to do for the folio of @st, and the TLB is flushed. The kernel
 * completes the folio here, inside the kfunc that ran the stage: it does what the stage
 * decided, and unlocks a folio that its own loop goes on with. So nothing of the folio is
 * left with its code but the invocation, at "isolated", and nothing stays locked for as
 * long as the code keeps that. What is left to the end of the invocation is a list of the
 * scan, see reclaim_ext_end_declined(): @step says which, and @done how the folio ended.
 *
 * Stage (a) frees no folio. So a folio that ends here is kept or activated, and the call has
 * its reference to it until the end of the invocation: the folio stays, and so does the
 * word in it that names @st.
 */
static void reclaim_ext_decline(struct reclaim_ext_call *call, struct reclaim_ext_state *st)
{
	struct folio *folio = st->folio;

	switch (st->step) {
	case RECLAIM_STEP_LEAVE:
		/* The stage left it unlocked, for the loop of the kernel. */
		break;
	case RECLAIM_STEP_STAGE:
	case RECLAIM_STEP_DEMOTE:
		/* The kernel goes on with it after list() has returned, see reclaim_list_pass(). */
		folio_unlock(folio);
		break;
	default:
		st->done = reclaim_folio_finish(folio, st->step, call->gfp_mask, call->target,
						folio_nr_pages(folio));
		WARN_ON_ONCE(st->done == RECLAIM_DONE_FREED || st->done == RECLAIM_DONE_RACED);
		st->step = RECLAIM_STEP_DONE;
		break;
	}
}

/*
 * The end of a folio that bpf_reclaim_prepare() declined for, whichever end the code calls.
 * The kernel has completed the folio, see reclaim_ext_decline(). The folio goes on the list
 * of the scan that takes it from here, and the code has nothing counted for it. This
 * touches the lists of the call and nothing else, so it is safe wherever an end is called.
 */
static void reclaim_ext_end_declined(struct reclaim_ext_state *st)
{
	struct reclaim_ext_call *call = st->call;
	struct folio *folio = st->folio;
	enum reclaim_step step = st->step;
	enum reclaim_done done = st->done;

	call->cur = NULL;
	switch (step) {
	case RECLAIM_STEP_LEAVE:
		list_add(&folio->lru, &call->native);
		break;
	case RECLAIM_STEP_DONE:
		reclaim_list_account(call->l, folio, done, folio_nr_pages(folio));
		break;
	default:
		reclaim_list_pass(call->l, folio, step);
		break;
	}
}

/*
 * Code ends a folio: bpf_reclaim_finish(), or bpf_reclaim_keep() with @keep and @activate.
 * The task does the work on the folio, but for what it leaves for later, see
 * reclaim_ext_later(). It puts the folio on the lists of its call and counts it.
 */
static void reclaim_ext_end(struct reclaim_ext_state *st, bool keep, bool activate)
{
	struct reclaim_ext_call *call = st->call;
	struct folio *folio = st->folio;
	enum reclaim_step step;
	u8 node = st->node, item;

	if (node == F_ISOLATED && st->step != RECLAIM_STEP_NONE) {
		reclaim_ext_end_declined(st);
		return;
	}
	step = reclaim_ext_end_step(st, keep, keep && activate);
	if (keep)
		item = BPF_RECLAIM_STAT_KEPT;
	else if (node != F_WRITTEN)
		item = BPF_RECLAIM_STAT_STAGED;
	else if (st->write == FOLIO_WRITE_CLEAN)
		item = BPF_RECLAIM_STAT_FREED;
	else
		item = BPF_RECLAIM_STAT_PUT_BACK;
	call->cur = NULL;
	switch (step) {
	case RECLAIM_STEP_NONE:
		/* The folio that came off the list last is first, see reclaim_list_leave(). */
		list_add(&folio->lru, &call->native);
		break;
	case RECLAIM_STEP_STAGE:
		reclaim_ext_later(call, folio, RECLAIM_EXT_LATER_WRITE);
		break;
	case RECLAIM_STEP_WRITTEN:
		if (unlikely(reclaim_ext_end_later(step))) {
			/* The task counts how the free ended when it has done it. */
			reclaim_ext_later(call, folio, RECLAIM_EXT_LATER_FREE);
			return;
		}
		item = reclaim_ext_end_item(item, reclaim_ext_settle(call, folio, step));
		break;
	default:
		/* No stage has seen a folio that the code puts back at "isolated". */
		if (node == F_ISOLATED)
			reclaim_list_scanned(call->l, folio);
		if (unlikely(reclaim_ext_end_later(step)))
			reclaim_ext_later(call, folio, RECLAIM_EXT_LATER_ACTIVATE);
		else
			reclaim_ext_settle(call, folio, step);
		break;
	}
	reclaim_ext_count(item, 1);
}

/*
 * A write kfunc is done with the folio of @st, which is at "written" now, and not locked.
 * @write says what is left to do with the folio. Returns the outcome that the kfunc
 * reports.
 */
static u32 reclaim_ext_wrote(struct reclaim_ext_state *st, enum folio_write write)
{
	st->write = write;
	st->node = F_WRITTEN;
	switch (write) {
	case FOLIO_WRITE_CLEAN:
		return BPF_RECLAIM_STORED;
	case FOLIO_WRITE_PENDING:
		return BPF_RECLAIM_WRITTEN;
	case FOLIO_WRITE_ACTIVATE:
		return BPF_RECLAIM_REFUSED;
	default:
		return BPF_RECLAIM_NOT_WRITTEN;
	}
}

/*
 * Stage (a) for the folio of @st, which is at "isolated". The stage gets the folio as the
 * loop of the kernel has it: off every list, as list_del() left it.
 *
 * Returns true if the folio has a write to do. It is locked, and it is at "prepared" once
 * its TLB entries are flushed. Otherwise the state says what the kernel does with the
 * folio after the flush, see reclaim_ext_decline().
 */
static bool reclaim_ext_stage(struct reclaim_ext_call *call, struct reclaim_ext_state *st)
{
	struct folio *folio = st->folio;
	enum reclaim_step step;
	bool taken;

	folio->lru.next = LIST_POISON1;
	taken = reclaim_list_prepare(call->l, folio, &step);
	st->step = step;
	reclaim_ext_set_state(folio, st);
	return taken;
}

/**
 * reclaim_ext_list - enter the extension with the list of a shrink_folio_list() call
 * @call: the call, with @open, @list, @l, @target, @gfp_mask, @ctx and @folio_list set
 *
 * list() of the extension takes folios off the list. When it has returned, the kernel has
 * the folios that the code left to it: they are back on the list, in the order in which the
 * code took them, or with the stage of the loop that takes them next.
 *
 * A call that could not demote some of its folios comes here a second time, with those
 * folios as its list.
 *
 * The list stays as it is if no extension is attached, and in a scan that nests.
 */
void reclaim_ext_list(struct reclaim_ext_call *call)
{
	const struct bpf_reclaim_ops *ops;

	if (current->reclaim_ext_call && current->reclaim_ext_call != call)
		return;
	rcu_read_lock();
	ops = rcu_dereference(reclaim_ext_ops);
	/* In the read section, so that a detach finds every call that is open. */
	if (likely(ops) && !call->open)
		reclaim_ext_call_open(call);
	rcu_read_unlock();
	if (unlikely(!ops))
		return;
	/*
	 * The call is open, so the detach waits for it: the member and its program stay. The
	 * trampoline of the member has the read section that the program runs in.
	 */
	pagefault_disable();
	ops->list(&call->list);
	pagefault_enable();
	reclaim_ext_later_run(call);
	reclaim_list_leave(call->l, &call->native);
}

__bpf_kfunc_start_defs();

/**
 * bpf_reclaim_next - take the next folio off the list of a scan
 * @list: the list, as list() got it
 *
 * The folio is the one that the loop of the kernel would take next. It is a new invocation
 * of the path at "isolated": off the LRU and off the list, and not locked.
 *
 * The code has one folio in line at a time. It ends the folio before it takes the next one.
 *
 * Returns the folio. Returns NULL if the list has no more, and while the code still has
 * the folio that it took before.
 */
__bpf_kfunc struct folio *bpf_reclaim_next(struct bpf_reclaim_list *list)
{
	struct reclaim_ext_call *call = container_of(list, struct reclaim_ext_call, list);
	struct reclaim_ext_state *st = &call->here;
	struct folio *folio;

	if (call->cur)
		return NULL;
	folio = reclaim_list_next(call->l);
	if (!folio)
		return NULL;
	*st = (struct reclaim_ext_state){ .folio = folio, .call = call, .node = F_ISOLATED };
	reclaim_ext_set_state(folio, st);
	call->cur = st;
	reclaim_ext_count(BPF_RECLAIM_STAT_ENTRIES, 1);
	return folio;
}

/**
 * bpf_reclaim_prepare - run stages (a) and (b) for one folio
 * @folio: the folio, at "isolated", in the scanning task
 *
 * The kernel locks the folio, decides about it, adds it to the swap cache and unmaps it,
 * as stage (a) of shrink_folio_list() does. Then it flushes the TLB entries that the unmap
 * left pending. A program that calls this for every folio has one flush for each folio
 * that was mapped. It sleeps.
 *
 * Returns true if the folio has a write to do. It is at "prepared" then: locked, in the
 * swap cache, unmapped, flushed and dirty. Returns false for every other folio: the kernel
 * has decided what becomes of it, or leaves it to its own loop, which waits where this
 * stage does not. The kernel completes such a folio before the kfunc returns: it does what
 * it decided, and the folio is not locked any more. The code still has the invocation, at
 * "isolated", and ends it with bpf_reclaim_finish(). That end, a bpf_reclaim_keep() and
 * another call of this kfunc change nothing for the folio.
 */
__bpf_kfunc bool bpf_reclaim_prepare(struct folio *folio)
{
	struct reclaim_ext_state *st = reclaim_ext_state(folio);
	struct reclaim_ext_call *call = st->call;
	bool taken;

	/* The task may sleep here, so the folios that the ends left to it get their turn. */
	reclaim_ext_later_run(call);
	/* Stage (a) has run for the folio, and found no write to do. */
	if (st->step != RECLAIM_STEP_NONE)
		return false;
	taken = reclaim_ext_stage(call, st);
	reclaim_ext_flush();
	if (!taken) {
		reclaim_ext_decline(call, st);
		reclaim_ext_count(BPF_RECLAIM_STAT_UNPREPARED, 1);
		return false;
	}
	st->node = F_PREPARED;
	reclaim_ext_count(BPF_RECLAIM_STAT_PREPARED, 1);
	return true;
}

/**
 * bpf_reclaim_write - write a folio out
 * @folio: the folio, at the node "prepared"
 *
 * This is pageout(): zswap or the swap device takes the folio. It may sleep. The folio is
 * at "written" afterwards.
 *
 * The folio is not locked at "written", whatever the write did. It is off the LRU, and the
 * scan has its reference to it, so the code can still name it. A task that finds the folio
 * in the swap cache meanwhile locks it and maps it again, without a wait for the end. The
 * outcome is what the kernel knows when the write returns. The end looks again: it frees
 * the folio only if it is still clean and nothing else uses it, see bpf_reclaim_finish().
 *
 * The write is part of the swap writes of the scan.
 *
 * Returns an enum bpf_reclaim_outcome.
 */
__bpf_kfunc u32 bpf_reclaim_write(struct folio *folio)
{
	struct reclaim_ext_state *st = reclaim_ext_state(folio);
	struct reclaim_ext_call *call = st->call;

	/*
	 * The folio may have been poisoned while it was locked. The kernel does not read
	 * such a folio, see stage (c) of shrink_folio_list().
	 */
	if (folio_contain_hwpoisoned_page(folio)) {
		folio_unlock(folio);
		return reclaim_ext_wrote(st, FOLIO_WRITE_KEEP);
	}
	reclaim_ext_count(BPF_RECLAIM_STAT_WRITTEN, 1);
	return reclaim_ext_wrote(st, reclaim_folio_write_unlock(call->ctx, folio,
								call->folio_list));
}

/**
 * bpf_reclaim_finish - give a folio to the kernel, which runs the rest of its path
 * @folio: the folio, at any node
 *
 * At "isolated" the loop of the kernel takes the folio when list() has returned, as it
 * takes a folio that never came off the list. A folio that bpf_reclaim_prepare() declined
 * for is complete already, and this ends the invocation. At "prepared" the kernel writes
 * the folio and ends it when the task is next in a kfunc of list() that may sleep or back
 * in the kernel. At "written" the kfunc does what the kernel does after its write. The
 * folio is not locked there. A folio that the write left clean is locked if that works at
 * once, and freed if it is still clean and nothing else uses it: BPF_RECLAIM_STAT_FREED. It
 * goes back on the LRU if a task has locked it, has mapped it again or holds a reference to
 * it, or if it is dirty again: BPF_RECLAIM_STAT_PUT_BACK. A folio that nothing took is
 * activated, and any other folio goes back on the LRU.
 *
 * The kfunc does not sleep, and code may call it with interrupts off. The work on a folio
 * that is freed or activated is the scanning task's then, as the write at "prepared" is.
 * A folio at "written" is not locked while it waits for that task, and the task ends it as
 * above.
 *
 * This is the end that a landing pad calls.
 */
__bpf_kfunc void bpf_reclaim_finish(struct folio *folio)
{
	reclaim_ext_end(reclaim_ext_state(folio), false, false);
}

/**
 * bpf_reclaim_keep - put a folio back on the LRU without reclaiming it
 * @folio: the folio, at any node
 * @how: BPF_RECLAIM_KEEP for the LRU as it is, BPF_RECLAIM_ACTIVATE for the active list.
 *	Any other value is bpf_reclaim_finish().
 *
 * The calling task does the work on the folio. A folio is locked at "prepared" and not at
 * "isolated" or "written". The kernel activates a folio that is not locked as well: the
 * folio is off the LRU, so nothing else moves it between the lists. Only the swap space of
 * the folio needs the lock. An activation frees it where swap is nearly full or the folio
 * is mlocked, and for a folio that is not locked it does so only if the kernel can lock the
 * folio at once. A folio that bpf_reclaim_prepare() declined for is complete already, as
 * the kernel decided there, and this ends the invocation. With interrupts off the scanning
 * task activates the folio, see bpf_reclaim_finish(), and the folio is not locked while it
 * waits for that.
 */
__bpf_kfunc void bpf_reclaim_keep(struct folio *folio, u32 how)
{
	reclaim_ext_end(reclaim_ext_state(folio),
			how == BPF_RECLAIM_KEEP || how == BPF_RECLAIM_ACTIVATE,
			how == BPF_RECLAIM_ACTIVATE);
}

/**
 * bpf_reclaim_cgroup_id - the cgroup of the memcg that a folio is charged to
 * @folio: the folio, at any node
 *
 * Returns the id of the cgroup, or 0 for a folio that is charged to none.
 */
__bpf_kfunc u64 bpf_reclaim_cgroup_id(struct folio *folio)
{
#ifdef CONFIG_MEMCG
	struct mem_cgroup *memcg;
	u64 id;

	/* The folio is off the LRU, and the read section keeps its memcg. */
	rcu_read_lock();
	memcg = folio_memcg(folio);
	id = memcg ? cgroup_id(memcg->css.cgroup) : 0;
	rcu_read_unlock();
	return id;
#else
	return 0;
#endif
}

/**
 * bpf_reclaim_nr_pages - the number of pages of a folio
 * @folio: the folio, at any node
 */
__bpf_kfunc u32 bpf_reclaim_nr_pages(struct folio *folio)
{
	return folio_nr_pages(folio);
}

/**
 * bpf_reclaim_stat - read a counter of the extension
 * @item: an enum bpf_reclaim_stat
 *
 * Returns the count since the extension was attached, or 0 for an item that does not exist.
 */
__bpf_kfunc u64 bpf_reclaim_stat(u32 item)
{
	u64 sum = 0;
	int cpu;

	if (item >= BPF_RECLAIM_STAT_NR)
		return 0;
	for_each_possible_cpu(cpu)
		sum += per_cpu(reclaim_ext_stats.v[item], cpu);
	return sum;
}

__bpf_kfunc_end_defs();

static void bpf_reclaim_ops__list(struct bpf_reclaim_list *list)
{
}

static struct bpf_reclaim_ops __bpf_reclaim_ops_stubs = {
	.list = bpf_reclaim_ops__list,
};

/*
 * The edges of the path that a task takes which has a folio. The graph says where code may
 * call each of them.
 */
BTF_KFUNCS_START(reclaim_ext_kfunc_ids)
BTF_ID_FLAGS(func, bpf_reclaim_finish, KF_RELEASE)
BTF_ID_FLAGS(func, bpf_reclaim_keep, KF_RELEASE)
BTF_ID_FLAGS(func, bpf_reclaim_write, KF_SLEEPABLE)
BTF_ID_FLAGS(func, bpf_reclaim_cgroup_id)
BTF_ID_FLAGS(func, bpf_reclaim_nr_pages)
BTF_KFUNCS_END(reclaim_ext_kfunc_ids)

/*
 * What list() does with its list and with a folio at "isolated". bpf_reclaim_prepare()
 * sleeps, so a list() that prepares is sleepable.
 */
BTF_KFUNCS_START(reclaim_ext_list_kfunc_ids)
BTF_ID_FLAGS(func, bpf_reclaim_next, KF_ACQUIRE | KF_RET_NULL)
BTF_ID_FLAGS(func, bpf_reclaim_prepare, KF_SLEEPABLE)
BTF_KFUNCS_END(reclaim_ext_list_kfunc_ids)

static const struct btf_kfunc_id_set reclaim_ext_list_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &reclaim_ext_list_kfunc_ids,
};

static const struct btf_kfunc_id_set reclaim_ext_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &reclaim_ext_kfunc_ids,
};

/* For syscall programs: the counters. */
BTF_KFUNCS_START(reclaim_ext_sys_kfunc_ids)
BTF_ID_FLAGS(func, bpf_reclaim_stat)
BTF_KFUNCS_END(reclaim_ext_sys_kfunc_ids)

static const struct btf_kfunc_id_set reclaim_ext_sys_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &reclaim_ext_sys_kfunc_ids,
};

static const struct bpf_verifier_ops bpf_reclaim_verifier_ops = {
	.get_func_proto = bpf_base_func_proto,
	/* The folio is read through BTF and never written, so there is no btf_struct_access. */
	.is_valid_access = bpf_tracing_btf_ctx_access,
};

static int bpf_reclaim_ops_init(struct btf *btf)
{
	return 0;
}

static int bpf_reclaim_ops_init_member(const struct btf_type *t,
				       const struct btf_member *member,
				       void *kdata, const void *udata)
{
	return 0;
}

static int bpf_reclaim_ops_check_member(const struct btf_type *t,
					const struct btf_member *member,
					const struct bpf_prog *prog)
{
	return 0;
}

static int bpf_reclaim_ops_validate(void *kdata)
{
	const struct bpf_reclaim_ops *ops = kdata;

	return ops->list ? 0 : -EINVAL;
}

static int bpf_reclaim_ops_reg(void *kdata, struct bpf_link *link)
{
	const struct bpf_reclaim_ops *ops = kdata;
	int err = 0, cpu;

	mutex_lock(&reclaim_ext_mutex);
	if (rcu_access_pointer(reclaim_ext_ops)) {
		err = -EBUSY;
		goto out;
	}
	/* The counters are the extension's. Nothing counts while none is attached. */
	for_each_possible_cpu(cpu)
		memset(per_cpu_ptr(&reclaim_ext_stats, cpu), 0, sizeof(struct reclaim_ext_stats));
	rcu_assign_pointer(reclaim_ext_ops, ops);
	static_branch_inc(&reclaim_ext_key);
out:
	mutex_unlock(&reclaim_ext_mutex);
	return err;
}

/* Take the extension off. The caller holds reclaim_ext_mutex. */
static void reclaim_ext_detach(void)
{
	rcu_assign_pointer(reclaim_ext_ops, NULL);
	/* No call is opened any more: a call is opened in a read section of RCU. */
	synchronize_rcu();
	/*
	 * The scans that have a call open close it before they return, behind the key, which
	 * stays on until they have. list() runs in an open call.
	 */
	wait_var_event(&reclaim_ext_calls_open, !atomic_read(&reclaim_ext_calls_open));
	static_branch_dec(&reclaim_ext_key);
}

static void bpf_reclaim_ops_unreg(void *kdata, struct bpf_link *link)
{
	mutex_lock(&reclaim_ext_mutex);
	if (rcu_access_pointer(reclaim_ext_ops) == kdata)
		reclaim_ext_detach();
	mutex_unlock(&reclaim_ext_mutex);
}

static struct bpf_struct_ops bpf_bpf_reclaim_ops = {
	.verifier_ops = &bpf_reclaim_verifier_ops,
	.reg = bpf_reclaim_ops_reg,
	.unreg = bpf_reclaim_ops_unreg,
	.validate = bpf_reclaim_ops_validate,
	.init_member = bpf_reclaim_ops_init_member,
	.check_member = bpf_reclaim_ops_check_member,
	.init = bpf_reclaim_ops_init,
	.name = "bpf_reclaim_ops",
	.cfi_stubs = &__bpf_reclaim_ops_stubs,
	.owner = THIS_MODULE,
};

static int __init reclaim_ext_init(void)
{
	int ret;

	/* The graph first: the verifier checks every program of the path against it. */
	ret = bpf_computation_graph_register(&reclaim_folio_graph);
	/* A kernel without BTF has no kfuncs for programs, and no extension. */
	if (ret == -EOPNOTSUPP)
		return 0;
	if (ret)
		return ret;
	ret = ret ?: register_btf_kfunc_id_set(BPF_PROG_TYPE_STRUCT_OPS, &reclaim_ext_kfunc_set);
	ret = ret ?: register_btf_kfunc_id_set(BPF_PROG_TYPE_STRUCT_OPS,
					       &reclaim_ext_list_kfunc_set);
	ret = ret ?: register_btf_kfunc_id_set(BPF_PROG_TYPE_SYSCALL, &reclaim_ext_sys_kfunc_set);
	return ret ?: register_bpf_struct_ops(&bpf_bpf_reclaim_ops, bpf_reclaim_ops);
}
late_initcall(reclaim_ext_init);
