// SPDX-License-Identifier: GPL-2.0
/*
 * Extensions on the path of a folio through reclaim, see mm/bpf_reclaim_graph.h. list() walks
 * each list of folios that a scan took off an LRU. Each extension decides for the folios of one
 * cgroup, and counts what came. See prog_tests/reclaim_ext.c.
 */
#include <vmlinux.h>
#include <errno.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"

extern struct folio *bpf_reclaim_next(struct bpf_reclaim_list *list) __ksym;
extern bool bpf_reclaim_prepare(struct folio *folio) __ksym;
extern void bpf_reclaim_prepare_enqueue(void *frame) __ksym;
extern __u32 bpf_reclaim_prepare_all(struct bpf_reclaim_list *list) __ksym;
extern void bpf_reclaim_join_enqueue(void *frame) __ksym;
extern void bpf_reclaim_finish(struct folio *folio) __ksym;
extern void bpf_reclaim_keep(struct folio *folio, __u32 how) __ksym;
extern __u32 bpf_reclaim_write(struct folio *folio) __ksym;
extern __u64 bpf_reclaim_cgroup_id(struct folio *folio) __ksym;
extern __u32 bpf_reclaim_nr_pages(struct folio *folio) __ksym;
extern __u64 bpf_reclaim_stat(__u32 item) __ksym;
extern void *bpf_coro_frame_alloc_folio(__u64 size, struct folio *folio) __ksym;
extern bool bpf_reclaim_enqueue(void *frame, __u32 key) __ksym;
extern struct bpf_reclaim_round *bpf_reclaim_round_begin(void) __ksym;
extern void bpf_reclaim_round_end(struct bpf_reclaim_round *round) __ksym;
extern struct bpf_reclaim_cont *bpf_reclaim_dequeue(__u32 key) __ksym;
extern void bpf_reclaim_drop(struct bpf_reclaim_cont *cont) __ksym;
extern struct bpf_reclaim_scan *bpf_reclaim_request(struct mem_cgroup *memcg,
						    unsigned long nr_pages, int swappiness,
						    __u32 list) __ksym;
extern bool bpf_reclaim_scan_run(struct bpf_reclaim_scan *scan) __ksym;
extern void bpf_reclaim_scan_done(struct bpf_reclaim_scan *scan) __ksym;
extern struct cgroup *bpf_cgroup_from_id(__u64 cgid) __ksym;
extern void bpf_cgroup_release(struct cgroup *cgrp) __ksym;
extern struct mem_cgroup *bpf_get_mem_cgroup(struct cgroup_subsys_state *css) __ksym;
extern void bpf_put_mem_cgroup(struct mem_cgroup *memcg) __ksym;
extern void bpf_local_irq_save(unsigned long *flags) __weak __ksym;
extern void bpf_local_irq_restore(unsigned long *flags) __weak __ksym;

char _license[] SEC("license") = "GPL";

/* Mirrors linux/bpf_reclaim.h. */
#define BPF_RECLAIM_LIST_MAX 1024

/* What list() does with a folio of the cgroup. */
enum {
	MODE_NATIVE,	/* ends it at "isolated": the kernel's own loop takes it */
	MODE_KEEP,	/* keeps it at "isolated" */
	MODE_ACTIVATE,	/* activates it at "isolated" */
	MODE_THROW,	/* throws */
	MODE_DIVES,	/* runs out of stack */
	/* and list_sleeps(), which may sleep: */
	MODE_PREPARE,	/* prepares it, and ends it at "prepared": the kernel writes */
	MODE_PREPARE_KEEP,	/* prepares it, and keeps it at "prepared" */
	MODE_WRITE,	/* prepares, writes, and ends it at "written" */
	MODE_WRITE_KEEP,	/* prepares, writes, and keeps it at "written" */
	MODE_WRITE_ACTIVATE,	/* prepares, writes, and activates it at "written" */
	MODE_SLOW,	/* waits for slow_ns at "isolated" and at "prepared", then ends it */
	MODE_HOLD,	/* prepares, holds it, and ends it at "prepared": the kernel writes */
	MODE_HOLD_WRITE,	/* prepares, holds it, writes, and ends it at "written" */
	MODE_WRITE_HOLD,	/* prepares, writes, holds it at "written", and ends it there */
	/* and list_batch(), whose frame waits in "prepare" for bpf_reclaim_prepare_all(): */
	MODE_BATCH,	/* the continuation ends it at "prepared": the kernel writes */
	MODE_BATCH_WRITE,	/* the continuation writes, and ends it at "written" */
	MODE_BATCH_KEEP,	/* the continuation keeps it at "prepared" */
	MODE_BATCH_LEFT,	/* list() returns with the frames still in "prepare" */
};

/* Set by the test: what the extension does with the folios of cgroup @cgid. */
int mode;
__u64 cgid;
/*
 * Set by the test: how long MODE_SLOW waits, how long MODE_HOLD and MODE_HOLD_WRITE hold a
 * folio at "prepared", and how long MODE_WRITE_HOLD holds one at "written". Those hold
 * slow_max folios at most, or every one if slow_max is 0. slowed counts the folios that they
 * held.
 */
__u64 slow_ns, slow_max, slowed;
/*
 * The folios that MODE_WRITE_HOLD held at "written" after a write that stored them, and
 * those of them that a task had mapped again when the code came to end them. A folio at
 * "written" is not locked, so a fault maps it from the swap cache without a wait. The end
 * puts such a folio back.
 */
__u64 held_stored, held_mapped;
/*
 * Set by the test: the code ends each folio at "written" with interrupts off. The kernel leaves
 * the free and the activation to the scanning task then, see bpf_reclaim_finish().
 */
bool irqs_off;

/* The folios of @cgid, their pages, why they came, and the large ones. */
__u64 entries, pages, large;
__u64 why[8];
__u32 max_nr;
/* The folios of other cgroups, which go the kernel's way. */
__u64 others;
/* What bpf_reclaim_write() said, by enum bpf_reclaim_outcome. */
__u64 outcome[4];
/* The folios that bpf_reclaim_prepare() prepared, and those that it declined. */
__u64 prepared, declined;

unsigned long frames;

/*
 * While code of the extension has a folio, the kernel keeps a word of its own in
 * folio->lru.next. That is the first word of the union of struct page, the compound_info of
 * the folio's first page. A lookup of the folio by another task reads it while the code
 * runs, and bit 0 set would make the page a tail page to it. These count the words seen
 * with bit 0 set, at the entry and after the code ended the folio, and the words looked at.
 */
__u64 odd_entry, odd_end, words;

static __always_inline void word_check(struct folio *folio, __u64 *odd)
{
	__sync_fetch_and_add(&words, 1);
	if (folio->page.compound_info & 1)
		__sync_fetch_and_add(odd, 1);
}

/* It calls itself until the stack has no room, and the kernel unwinds the program. */
__naked __noinline __used
static unsigned long dives(void)
{
	asm volatile (
		"r1 = %[frames] ll;"
		"r2 = *(u64 *)(r1 + 0);"
		"r2 += 1;"
		"*(u64 *)(r1 + 0) = r2;"
		"*(u64 *)(r10 - 128) = r2;"
		"call dives;"
		"exit;"
		:
		: __imm_addr(frames)
		: __clobber_all
	);
}

/*
 * Hold the task up for @ns. The iterators bound the loop: one that can_loop bounds ends after
 * 250 ms, and a folio waits in the queue "exec" for 10 s.
 */
static __always_inline void stall(__u64 ns)
{
	__u64 t = bpf_ktime_get_ns();
	int i, j;

	if (!ns)
		return;
	bpf_for(i, 0, 1 << 16) {
		bpf_for(j, 0, 1 << 16) {
			if (bpf_ktime_get_ns() - t >= ns)
				return;
		}
	}
}

/*
 * Hold a folio for slow_ns, unless slow_max folios were held. A task that faults on the
 * folio meanwhile waits for it at "prepared", where the folio is locked, and maps it at
 * "written", where it is not. Returns true if it held the folio.
 */
static __always_inline bool hold(void)
{
	if (slow_max && slowed >= slow_max)
		return false;
	__sync_fetch_and_add(&slowed, 1);
	stall(slow_ns);
	return true;
}

/* Is a small folio mapped? */
static __always_inline bool mapped(struct folio *folio)
{
	return folio->_mapcount.counter >= 0;
}

/* End a folio at "written": activate it if @activate, and give it to the kernel if not. */
static __always_inline void end_written(struct folio *folio, bool activate)
{
	unsigned long flags;

	if (!irqs_off) {
		if (activate)
			bpf_reclaim_keep(folio, BPF_RECLAIM_ACTIVATE);
		else
			bpf_reclaim_finish(folio);
		return;
	}
	bpf_local_irq_save(&flags);
	if (activate)
		bpf_reclaim_keep(folio, BPF_RECLAIM_ACTIVATE);
	else
		bpf_reclaim_finish(folio);
	bpf_local_irq_restore(&flags);
}

/* Count a folio. Returns false for a folio of another cgroup. */
static __always_inline bool counted(struct folio *folio, __u32 reason)
{
	__u32 nr;

	if (bpf_reclaim_cgroup_id(folio) != cgid) {
		__sync_fetch_and_add(&others, 1);
		return false;
	}
	word_check(folio, &odd_entry);
	nr = bpf_reclaim_nr_pages(folio);
	__sync_fetch_and_add(&entries, 1);
	__sync_fetch_and_add(&pages, nr);
	if (nr > 1)
		__sync_fetch_and_add(&large, 1);
	if (nr > max_nr)
		max_nr = nr;
	if (reason < 8)
		__sync_fetch_and_add(&why[reason], 1);
	return true;
}

/*
 * Each list() walks its list in a loop over bpf_reclaim_next(), which gives each folio as an
 * invocation at "isolated". The iterator bounds the loop at the largest list: a loop that
 * can_loop bounds ends after 250 ms.
 */
SEC("struct_ops/list")
void BPF_PROG(list_ext, struct bpf_reclaim_list *list)
{
	__u32 reason = list->why;
	struct folio *folio;
	int i;

	bpf_for(i, 0, BPF_RECLAIM_LIST_MAX) {
		folio = bpf_reclaim_next(list);
		if (!folio)
			break;
		if (!counted(folio, reason)) {
			bpf_reclaim_finish(folio);
			continue;
		}
		switch (mode) {
		case MODE_KEEP:
			bpf_reclaim_keep(folio, BPF_RECLAIM_KEEP);
			continue;
		case MODE_ACTIVATE:
			bpf_reclaim_keep(folio, BPF_RECLAIM_ACTIVATE);
			continue;
		case MODE_THROW:
			/* The landing pad gives the folio to bpf_reclaim_finish(). */
			bpf_throw(0);
			break;
		case MODE_DIVES:
			dives();
			break;
		}
		bpf_reclaim_finish(folio);
	}
}

SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_ext = {
	.list = (void *)list_ext,
};

/*
 * A list() that may sleep. It prepares each folio of the cgroup alone, with one flush for
 * each, and writes it in the scanning task. A folio that bpf_reclaim_prepare() declines has
 * no write to do: the code ends it, and the kernel completes what it decided.
 */
static __always_inline void sleeps_one(struct folio *folio)
{
	__u32 out;

	if (mode < MODE_PREPARE) {
		bpf_reclaim_finish(folio);
		return;
	}
	if (mode == MODE_SLOW)
		stall(slow_ns);
	if (!bpf_reclaim_prepare(folio)) {
		__sync_fetch_and_add(&declined, 1);
		bpf_reclaim_finish(folio);
		return;
	}
	__sync_fetch_and_add(&prepared, 1);
	switch (mode) {
	case MODE_PREPARE:
		bpf_reclaim_finish(folio);
		return;
	case MODE_PREPARE_KEEP:
		bpf_reclaim_keep(folio, BPF_RECLAIM_KEEP);
		return;
	case MODE_SLOW:
		stall(slow_ns);
		bpf_reclaim_finish(folio);
		return;
	case MODE_HOLD:
		hold();
		bpf_reclaim_finish(folio);
		return;
	case MODE_HOLD_WRITE:
		hold();
		break;
	}
	out = bpf_reclaim_write(folio);
	if (out < 4)
		__sync_fetch_and_add(&outcome[out], 1);
	switch (mode) {
	case MODE_WRITE_KEEP:
		bpf_reclaim_keep(folio, BPF_RECLAIM_KEEP);
		return;
	case MODE_WRITE_ACTIVATE:
		end_written(folio, true);
		return;
	case MODE_WRITE_HOLD:
		if (out != BPF_RECLAIM_STORED || !hold())
			break;
		__sync_fetch_and_add(&held_stored, 1);
		if (mapped(folio))
			__sync_fetch_and_add(&held_mapped, 1);
		break;
	}
	end_written(folio, false);
}

SEC("struct_ops.s/list")
void BPF_PROG(list_sleeps, struct bpf_reclaim_list *list)
{
	__u32 reason = list->why;
	struct folio *folio;
	int i;

	bpf_for(i, 0, BPF_RECLAIM_LIST_MAX) {
		folio = bpf_reclaim_next(list);
		if (!folio)
			break;
		if (!counted(folio, reason)) {
			bpf_reclaim_finish(folio);
			continue;
		}
		sleeps_one(folio);
	}
}

SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_ext_sleeps = {
	.list = (void *)list_sleeps,
};

/*
 * Batches. The frame of each folio waits in the queue "prepare" of its list, and the code
 * calls bpf_reclaim_prepare_all() every batch_k folios and at the end of the list. That
 * prepares the folios that wait, with one flush for all, and resumes each folio that has a
 * write to do, at "prepared". batch_k 0 makes the whole list one batch. The kernel runs the
 * destroy function of a folio that it takes back.
 */
__u32 batch_k;
__u64 batch_took, batch_resumed, batch_destroyed, batch_no_frame, batch_calls;
/* Set by the test: the folios of the cgroup that get a frame at most, 0 for all. */
__u64 walk_max;

static __always_inline void prepare_all(struct bpf_reclaim_list *list, bool counting)
{
	bpf_reclaim_prepare_all(list);
	if (counting)
		__sync_fetch_and_add(&batch_calls, 1);
}

/*
 * The walk of the extensions whose frames wait in "prepare": a frame for each folio, with
 * the continuation @resume and the destroy function @destroy, and a batch of @k folios. With
 * @counting only the folios of the cgroup get a frame, walk_max of them at most, and the walk
 * counts them. A folio that gets no frame goes the kernel's way.
 */
static __always_inline void walk_batched(struct bpf_reclaim_list *list, void *resume,
					 void *destroy, bool counting, __u32 k)
{
	bool all = !counting || mode != MODE_BATCH_LEFT;
	__u32 reason = list->why, n = 0;
	struct folio *folio;
	__u64 *f;
	int i;

	bpf_for(i, 0, BPF_RECLAIM_LIST_MAX) {
		folio = bpf_reclaim_next(list);
		if (!folio)
			break;
		if (counting && (!counted(folio, reason) || (walk_max && batch_took >= walk_max))) {
			bpf_reclaim_finish(folio);
			continue;
		}
		f = bpf_coro_frame_alloc_folio(24, folio);
		if (!f) {
			if (counting)
				__sync_fetch_and_add(&batch_no_frame, 1);
			bpf_reclaim_finish(folio);
			continue;
		}
		f[0] = (__u64)resume;
		f[1] = (__u64)destroy;
		f[2] = (__u64)folio;
		if (counting)
			__sync_fetch_and_add(&batch_took, 1);
		bpf_reclaim_prepare_enqueue(f);
		if (all && ++n == k) {
			prepare_all(list, counting);
			n = 0;
		}
	}
	if (all)
		prepare_all(list, counting);
}

/* In the scanning task, inside bpf_reclaim_prepare_all(), at "prepared". */
static __noinline __used void batch_resume(void *frame)
{
	struct folio *folio = (struct folio *)((__u64 *)frame)[2];
	__u32 out;

	__sync_fetch_and_add(&batch_resumed, 1);
	switch (mode) {
	case MODE_BATCH_WRITE:
		out = bpf_reclaim_write(folio);
		if (out < 4)
			__sync_fetch_and_add(&outcome[out], 1);
		break;
	case MODE_BATCH_KEEP:
		bpf_reclaim_keep(folio, BPF_RECLAIM_KEEP);
		return;
	}
	bpf_reclaim_finish(folio);
}

/*
 * The kernel takes the folio back at "isolated": it had no write to do after its prepare, or
 * list() returned with it in "prepare". The end changes nothing, and the kernel's path takes
 * the folio.
 */
static __noinline __used void batch_destroy(void *frame)
{
	__sync_fetch_and_add(&batch_destroyed, 1);
	bpf_reclaim_finish((struct folio *)((__u64 *)frame)[2]);
}

SEC("struct_ops.s/list")
void BPF_PROG(list_batch, struct bpf_reclaim_list *list)
{
	walk_batched(list, batch_resume, batch_destroy, true, batch_k);
}

SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_ext_batch = {
	.list = (void *)list_batch,
};

/*
 * The same with staged batches of 64 for the folios that list() leaves to the kernel. With
 * batch_k 64 this is the batch of the kernel that always collects 64.
 */
SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_ext_batch_b64 = {
	.list = (void *)list_batch,
	.batch = 64,
};

/*
 * The policy of a constant batch and nothing else, for the measurements: a frame for each
 * folio, which waits in "prepare" for a batch of batch_k folios, and a continuation that
 * writes. It counts nothing and asks nothing about the folio, so what it costs is what the
 * path costs. A folio that gets no frame goes the kernel's way.
 */
static __noinline __used void policy_resume(void *frame)
{
	struct folio *folio = (struct folio *)((__u64 *)frame)[2];

	bpf_reclaim_write(folio);
	bpf_reclaim_finish(folio);
}

static __noinline __used void policy_destroy(void *frame)
{
	bpf_reclaim_finish((struct folio *)((__u64 *)frame)[2]);
}

SEC("struct_ops.s/list")
void BPF_PROG(list_policy, struct bpf_reclaim_list *list)
{
	walk_batched(list, policy_resume, policy_destroy, false, batch_k);
}

SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_policy = {
	.list = (void *)list_policy,
};

/* With staged batches of 64: the kernel that always collects 64, as a policy. */
SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_policy_b64 = {
	.list = (void *)list_policy,
	.batch = 64,
};

/*
 * Executors. list_exec() lets each folio wait in "prepare" for a batch of batch_k folios,
 * and then gives it to the executors of exec_key. An executor is a thread that runs
 * exec_run(), which names list_exec() with __coro_prog(): it takes continuations out in a
 * round and calls them. exec_write() is the continuation, in the executor: it writes the
 * folio and ends it there, which frees it. With exec_join it suspends the folio into the
 * queue "finish" instead, and the scan ends it at its join. The folio is not locked while
 * it waits there. A folio that the queue "exec" declines is written in line. The kernel
 * runs exec_destroy() for a folio that it takes back, from "prepare" or from "exec".
 */
#define coro_resume(coro)	((void (*)(void *))((void **)(coro))[0])(coro)
/* The same for the destroy function of the frame, in place of the continuation. */
#define coro_destroy(coro)	((void (*)(void *))((void **)(coro))[1])(coro)

__u32 exec_key;
/* What exec_run() does with a continuation, and how many it takes in a round. */
enum {
	EXEC_RUN,	/* call it */
	EXEC_DROP,	/* give it back */
	EXEC_NO_ROUND,	/* ask for it outside a round */
};
__u32 exec_mode, exec_budget = 64;
/* Set by the test: the executor leaves the end of a folio that it wrote to the scan. */
bool exec_join;
/* Set by the test: the scanning task waits this long once, after it gave a folio away. */
__u64 exec_stall_ns;
/* Set by the test: the scanning task waits this long after each folio that it gave away. */
__u64 exec_pace_ns;
/* Set by the test: the executor and the join activate each folio that they wrote. */
bool exec_activate;
__u64 exec_enqueued, exec_declined, exec_ran, exec_dropped, exec_no_round, exec_destroyed;
/* The folios that an executor wrote and ended itself, and those that the scan ended. */
__u64 exec_finished, exec_joined;
__u64 exec_outcome[4];
/*
 * The folios that a task waited for when exec_write() came to write them, by PG_waiters.
 * The write kfunc gives way to that task: it does not write the folio, and it unlocks the
 * folio before it returns, which wakes the task and clears the flag. So the task has the
 * folio whatever the code does with it next. These count such folios, those that were
 * written all the same, those whose flag was still set after the kfunc, and those that were
 * mapped again when the join resumed them.
 */
__u64 exec_waited, exec_waited_written, exec_waited_still, exec_waited_mapped;
/*
 * The folios that an executor stored and that a task had mapped again when the join resumed
 * them. A folio is not locked while its frame waits in "finish", so a fault maps it from the
 * swap cache without a wait for the join. The end puts such a folio back.
 */
__u64 exec_stored_mapped;

static __noinline __used void exec_destroy(void *frame)
{
	__sync_fetch_and_add(&exec_destroyed, 1);
	bpf_reclaim_finish((struct folio *)((__u64 *)frame)[2]);
}

/* In the scanning task, at its join, at "written". */
static __noinline __used void exec_join_end(void *frame)
{
	__sync_fetch_and_add(&exec_joined, 1);
	end_written((struct folio *)((__u64 *)frame)[2], exec_activate);
}

/* The same for a folio that its write stored. The folio is a small one. */
static __noinline __used void exec_join_end_stored(void *frame)
{
	struct folio *folio = (struct folio *)((__u64 *)frame)[2];

	if (mapped(folio))
		__sync_fetch_and_add(&exec_stored_mapped, 1);
	__sync_fetch_and_add(&exec_joined, 1);
	end_written(folio, exec_activate);
}

/*
 * The same for a folio that gave way to a task at its write. The kernel completed the folio
 * there, so the task did not wait for this join: a fault has mapped the folio by now. The
 * folio is a small one.
 */
static __noinline __used void exec_join_end_waited(void *frame)
{
	struct folio *folio = (struct folio *)((__u64 *)frame)[2];

	if (mapped(folio))
		__sync_fetch_and_add(&exec_waited_mapped, 1);
	__sync_fetch_and_add(&exec_joined, 1);
	end_written(folio, exec_activate);
}

static __noinline __used void exec_write(void *frame)
{
	__u64 *f = frame;
	struct folio *folio = (struct folio *)f[2];
	bool waited = folio->flags.f & (1UL << PG_waiters);
	__u32 out;

	__sync_fetch_and_add(&exec_ran, 1);
	out = bpf_reclaim_write(folio);
	if (out < 4)
		__sync_fetch_and_add(&exec_outcome[out], 1);
	if (waited) {
		__sync_fetch_and_add(&exec_waited, 1);
		if (out != BPF_RECLAIM_NOT_WRITTEN)
			__sync_fetch_and_add(&exec_waited_written, 1);
		if (folio->flags.f & (1UL << PG_waiters))
			__sync_fetch_and_add(&exec_waited_still, 1);
	}
	if (exec_join) {
		if (waited)
			f[0] = (__u64)exec_join_end_waited;
		else if (out == BPF_RECLAIM_STORED)
			f[0] = (__u64)exec_join_end_stored;
		else
			f[0] = (__u64)exec_join_end;
		bpf_reclaim_join_enqueue(frame);
		return;
	}
	__sync_fetch_and_add(&exec_finished, 1);
	end_written(folio, exec_activate);
}

/* In the scanning task, inside bpf_reclaim_prepare_all(), at "prepared". */
static __noinline __used void exec_ready(void *frame)
{
	__u64 *f = frame;
	struct folio *folio = (struct folio *)f[2];
	__u32 out;

	f[0] = (__u64)exec_write;
	if (bpf_reclaim_enqueue(frame, exec_key)) {
		__u64 ns = exec_stall_ns;

		__sync_fetch_and_add(&exec_enqueued, 1);
		exec_stall_ns = 0;
		stall(ns + exec_pace_ns);
		return;
	}
	__sync_fetch_and_add(&exec_declined, 1);
	out = bpf_reclaim_write(folio);
	if (out < 4)
		__sync_fetch_and_add(&exec_outcome[out], 1);
	end_written(folio, false);
}

SEC("struct_ops.s/list")
void BPF_PROG(list_exec, struct bpf_reclaim_list *list)
{
	walk_batched(list, exec_ready, exec_destroy, true, batch_k);
}

SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_ext_exec = {
	.list = (void *)list_exec,
};

/* The same with a join that takes no folio back: it waits for the executors. */
SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_ext_exec_wait = {
	.list = (void *)list_exec,
	.flags = BPF_RECLAIM_OPS_F_WAIT,
};

/*
 * The same policy as list_policy() with the write in an executor, for the measurements:
 * after the prepare of its batch, a folio goes to the executors of exec_key, and
 * policy_resume() is its continuation there. A folio that the queue declines is written
 * in line.
 */
static __noinline __used void policy_exec_ready(void *frame)
{
	struct folio *folio = (struct folio *)((__u64 *)frame)[2];

	((__u64 *)frame)[0] = (__u64)policy_resume;
	if (bpf_reclaim_enqueue(frame, exec_key))
		return;
	bpf_reclaim_write(folio);
	bpf_reclaim_finish(folio);
}

SEC("struct_ops.s/list")
void BPF_PROG(list_policy_exec, struct bpf_reclaim_list *list)
{
	walk_batched(list, policy_exec_ready, policy_destroy, false, batch_k);
}

SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_policy_exec = {
	.list = (void *)list_policy_exec,
};

/*
 * One round of an executor of exec_key, of exec_budget folios at most. Returns the number
 * of continuations that it took out, or -1 if it got no round.
 */
SEC("syscall")
__coro_prog(list_exec)
__coro_prog(list_policy_exec)
int exec_run(void *ctx)
{
	struct bpf_reclaim_round *round;
	struct bpf_reclaim_cont *cont;
	int i, n = 0;

	if (exec_mode == EXEC_NO_ROUND) {
		cont = bpf_reclaim_dequeue(exec_key);
		if (!cont)
			return 0;
		/* Not reached: nothing comes out of the queue outside a round. */
		__sync_fetch_and_add(&exec_no_round, 1);
		bpf_reclaim_drop(cont);
		return 1;
	}
	round = bpf_reclaim_round_begin();
	if (!round)
		return -1;
	bpf_for(i, 0, exec_budget) {
		cont = bpf_reclaim_dequeue(exec_key);
		if (!cont)
			break;
		n++;
		if (exec_mode == EXEC_DROP) {
			__sync_fetch_and_add(&exec_dropped, 1);
			bpf_reclaim_drop(cont);
			continue;
		}
		coro_resume(cont);
	}
	bpf_reclaim_round_end(round);
	return n;
}

/*
 * What a round is. A task has one round at a time, and a request to scan does not run in
 * it. Returns a bit for each thing that went wrong.
 */
SEC("syscall")
int round_rules(void *ctx)
{
	struct bpf_reclaim_round *round, *second;
	struct bpf_reclaim_scan *scan;
	struct mem_cgroup *memcg;
	struct cgroup *cgrp;
	int ret = 0;

	cgrp = bpf_cgroup_from_id(cgid);
	if (!cgrp)
		return 1;
	memcg = bpf_get_mem_cgroup(&cgrp->self);
	bpf_cgroup_release(cgrp);
	if (!memcg)
		return 2;
	scan = bpf_reclaim_request(memcg, 16, -1, 0);
	bpf_put_mem_cgroup(memcg);
	if (!scan)
		return 4;
	round = bpf_reclaim_round_begin();
	if (!round) {
		bpf_reclaim_scan_done(scan);
		return 8;
	}
	second = bpf_reclaim_round_begin();
	if (second) {
		bpf_reclaim_round_end(second);
		ret |= 16;
	}
	if (bpf_reclaim_scan_run(scan))
		ret |= 32;
	bpf_reclaim_round_end(round);
	/* After the round the task can have another one. */
	round = bpf_reclaim_round_begin();
	if (round)
		bpf_reclaim_round_end(round);
	else
		ret |= 64;
	bpf_reclaim_scan_done(scan);
	return ret;
}

/* The null extension: list() takes no folio, and the kernel's own loop takes every one. */
SEC("struct_ops/list")
void BPF_PROG(list_null, struct bpf_reclaim_list *list)
{
}

SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_null = {
	.list = (void *)list_null,
};

/* The null extension with staged batches of 64: the kernel's own path, and its batch. */
SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_null_b64 = {
	.list = (void *)list_null,
	.batch = 64,
};

/* The word after the code ended the folio, see word_check(). */
SEC("fexit/bpf_reclaim_finish")
int BPF_PROG(word_finish, struct folio *folio)
{
	word_check(folio, &odd_end);
	return 0;
}

SEC("fexit/bpf_reclaim_keep")
int BPF_PROG(word_keep, struct folio *folio, __u32 how)
{
	word_check(folio, &odd_end);
	return 0;
}

/* The kernel's counters of the extension that was attached last. */
struct {
	__u64 scanned, entries, staged, kept, flushes, prepared, unprepared, yielded;
	__u64 written, freed, put_back, frames, no_slot, resumed, joined;
	__u64 enqueued, enqueue_declined, dequeued, dropped, taken_back, expired;
	__u64 requests, requests_folded, requests_handed_back;
	__u64 destroyed, requests_destroyed, requests_expired;
	__u64 lists, lists_contended;
} st;

SEC("syscall")
int read_stats(void *ctx)
{
	st.scanned = bpf_reclaim_stat(BPF_RECLAIM_STAT_SCANNED);
	st.entries = bpf_reclaim_stat(BPF_RECLAIM_STAT_ENTRIES);
	st.staged = bpf_reclaim_stat(BPF_RECLAIM_STAT_STAGED);
	st.kept = bpf_reclaim_stat(BPF_RECLAIM_STAT_KEPT);
	st.flushes = bpf_reclaim_stat(BPF_RECLAIM_STAT_FLUSHES);
	st.prepared = bpf_reclaim_stat(BPF_RECLAIM_STAT_PREPARED);
	st.unprepared = bpf_reclaim_stat(BPF_RECLAIM_STAT_UNPREPARED);
	st.yielded = bpf_reclaim_stat(BPF_RECLAIM_STAT_YIELDED);
	st.written = bpf_reclaim_stat(BPF_RECLAIM_STAT_WRITTEN);
	st.freed = bpf_reclaim_stat(BPF_RECLAIM_STAT_FREED);
	st.put_back = bpf_reclaim_stat(BPF_RECLAIM_STAT_PUT_BACK);
	st.frames = bpf_reclaim_stat(BPF_RECLAIM_STAT_FRAMES);
	st.no_slot = bpf_reclaim_stat(BPF_RECLAIM_STAT_NO_SLOT);
	st.resumed = bpf_reclaim_stat(BPF_RECLAIM_STAT_RESUMED);
	st.joined = bpf_reclaim_stat(BPF_RECLAIM_STAT_JOINED);
	st.enqueued = bpf_reclaim_stat(BPF_RECLAIM_STAT_ENQUEUED);
	st.enqueue_declined = bpf_reclaim_stat(BPF_RECLAIM_STAT_ENQUEUE_DECLINED);
	st.dequeued = bpf_reclaim_stat(BPF_RECLAIM_STAT_DEQUEUED);
	st.dropped = bpf_reclaim_stat(BPF_RECLAIM_STAT_DROPPED);
	st.taken_back = bpf_reclaim_stat(BPF_RECLAIM_STAT_TAKEN_BACK);
	st.expired = bpf_reclaim_stat(BPF_RECLAIM_STAT_EXPIRED);
	st.requests = bpf_reclaim_stat(BPF_RECLAIM_STAT_REQUESTS);
	st.requests_folded = bpf_reclaim_stat(BPF_RECLAIM_STAT_REQUESTS_FOLDED);
	st.requests_handed_back = bpf_reclaim_stat(BPF_RECLAIM_STAT_REQUESTS_HANDED_BACK);
	st.destroyed = bpf_reclaim_stat(BPF_RECLAIM_STAT_DESTROYED);
	st.requests_destroyed = bpf_reclaim_stat(BPF_RECLAIM_STAT_REQUESTS_DESTROYED);
	st.requests_expired = bpf_reclaim_stat(BPF_RECLAIM_STAT_REQUESTS_EXPIRED);
	st.lists = bpf_reclaim_stat(BPF_RECLAIM_STAT_LISTS);
	st.lists_contended = bpf_reclaim_stat(BPF_RECLAIM_STAT_LISTS_CONTENDED);
	return 0;
}

/*
 * A request to reclaim from the cgroup, which the program runs in the calling task. The
 * scan takes @list folios off the LRU at a time.
 */
struct scan_args {
	__u64 nr_pages;
	__u32 list;
	int swappiness;
};

/* What the request reclaimed, and its own counters. */
__u64 scan_reclaimed;
struct {
	__u64 scanned, entries, prepared, flushes, resumed, yielded;
	__u64 lists, lists_contended;
} req;

SEC("syscall")
int scan(struct scan_args *ctx)
{
	struct bpf_reclaim_scan *scan;
	struct mem_cgroup *memcg;
	struct cgroup *cgrp;
	bool ran;

	cgrp = bpf_cgroup_from_id(cgid);
	if (!cgrp)
		return 1;
	memcg = bpf_get_mem_cgroup(&cgrp->self);
	bpf_cgroup_release(cgrp);
	if (!memcg)
		return 2;
	scan = bpf_reclaim_request(memcg, ctx->nr_pages, ctx->swappiness, ctx->list);
	bpf_put_mem_cgroup(memcg);
	if (!scan)
		return 3;
	ran = bpf_reclaim_scan_run(scan);
	scan_reclaimed = scan->nr_reclaimed;
	req.scanned = scan->stat[BPF_RECLAIM_STAT_SCANNED];
	req.entries = scan->stat[BPF_RECLAIM_STAT_ENTRIES];
	req.prepared = scan->stat[BPF_RECLAIM_STAT_PREPARED];
	req.flushes = scan->stat[BPF_RECLAIM_STAT_FLUSHES];
	req.resumed = scan->stat[BPF_RECLAIM_STAT_RESUMED];
	req.yielded = scan->stat[BPF_RECLAIM_STAT_YIELDED];
	req.lists = scan->stat[BPF_RECLAIM_STAT_LISTS];
	req.lists_contended = scan->stat[BPF_RECLAIM_STAT_LISTS_CONTENDED];
	bpf_reclaim_scan_done(scan);
	return ran ? 0 : 4;
}

/*
 * Requests in the queue "scan". The kernel enters scan_req() with a request that it made
 * for a memcg over memory.high, in the task that charged. scan_req() gives the request to
 * the workers of scan_key, runs its scan in line, or ends it, which hands it back. A worker
 * is a thread that runs scan_work(), which names scan_req() and scan_post() with
 * __coro_prog(): it takes a continuation out and calls it, or gives it back. scan_resume()
 * is the continuation, in the worker: it runs the scan and ends the request. scan_post()
 * gives a request of its own to the workers.
 */
extern void *bpf_coro_frame_alloc_scan(__u64 size, struct bpf_reclaim_scan *scan) __ksym;
extern bool bpf_reclaim_scan_enqueue(void *frame, struct bpf_reclaim_scan *scan,
				     __u32 key) __ksym;
extern struct bpf_reclaim_scan_cont *bpf_reclaim_scan_dequeue(__u32 key) __ksym;
extern void bpf_reclaim_scan_drop(struct bpf_reclaim_scan_cont *cont) __ksym;

/* What scan_req() does with a request of the kernel. */
enum {
	SCAN_QUEUE,	/* gives it to the workers of scan_key */
	SCAN_INLINE,	/* runs its scan in the task that charged */
	SCAN_BACK,	/* ends it: the kernel has the task reclaim */
};
/* What scan_work() does with a continuation. */
enum {
	WORK_RUN,	/* calls it */
	WORK_DROP,	/* gives it back */
};
__u32 scan_key, scan_mode, work_mode;
/* By scan_req(): the requests that came, went to the queue, were declined, ran in line. */
__u64 scan_entered, scan_queued, scan_declined, scan_inline;
/* By the worker: the continuations that it called and dropped, and what their scans did. */
__u64 scan_ran, scan_dropped, scan_asked, scan_freed;
/* The requests that became part of one that waits, and those that the kernel took back. */
__u64 scan_folded, scan_destroyed;
/* By scan_destroy(): the pages that its requests asked for, and its runs in a kernel thread. */
__u64 scan_destroyed_asked, scan_destroyed_kthread;

static __noinline __used void scan_resume(void *frame)
{
	struct bpf_reclaim_scan *scan = (struct bpf_reclaim_scan *)((__u64 *)frame)[2];

	__sync_fetch_and_add(&scan_asked, scan->nr_to_reclaim);
	if (bpf_reclaim_scan_run(scan)) {
		__sync_fetch_and_add(&scan_ran, 1);
		__sync_fetch_and_add(&scan_freed, scan->nr_reclaimed);
	}
	bpf_reclaim_scan_done(scan);
}

/* A kernel thread, see <linux/sched.h>. */
#define PF_KTHREAD	0x00200000

/*
 * The kernel took the request back: a worker dropped the handle, or the keeper took the
 * request while it waited. The kernel runs this, and the end hands the request back.
 */
static __noinline __used void scan_destroy(void *frame)
{
	struct bpf_reclaim_scan *scan = (struct bpf_reclaim_scan *)((__u64 *)frame)[2];

	__sync_fetch_and_add(&scan_destroyed, 1);
	__sync_fetch_and_add(&scan_destroyed_asked, scan->nr_to_reclaim);
	if (bpf_get_current_task_btf()->flags & PF_KTHREAD)
		__sync_fetch_and_add(&scan_destroyed_kthread, 1);
	bpf_reclaim_scan_done(scan);
}

SEC("struct_ops.s/scan")
void BPF_PROG(scan_req, struct bpf_reclaim_scan *scan)
{
	__u64 *f;

	__sync_fetch_and_add(&scan_entered, 1);
	switch (scan_mode) {
	case SCAN_QUEUE:
		f = bpf_coro_frame_alloc_scan(24, scan);
		if (!f)
			break;
		f[0] = (__u64)scan_resume;
		f[1] = (__u64)scan_destroy;
		f[2] = (__u64)scan;
		if (bpf_reclaim_scan_enqueue(f, scan, scan_key)) {
			__sync_fetch_and_add(&scan_queued, 1);
			return;
		}
		/* A request that became part of one that waits asks for nothing any more. */
		if (!scan->nr_to_reclaim)
			__sync_fetch_and_add(&scan_folded, 1);
		else
			__sync_fetch_and_add(&scan_declined, 1);
		break;
	case SCAN_INLINE:
		if (bpf_reclaim_scan_run(scan))
			__sync_fetch_and_add(&scan_inline, 1);
		break;
	}
	bpf_reclaim_scan_done(scan);
}

/* list() counts the folios of the cgroup and leaves them to the kernel. */
SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_ext_scan = {
	.list = (void *)list_ext,
	.scan = (void *)scan_req,
};

/*
 * A request of the program for the cgroup, which goes to the workers of scan_key. Returns 0
 * if it waits there or became part of one that does.
 */
SEC("syscall")
int scan_post(struct scan_args *ctx)
{
	struct bpf_reclaim_scan *scan;
	struct mem_cgroup *memcg;
	struct cgroup *cgrp;
	__u64 *f;

	cgrp = bpf_cgroup_from_id(cgid);
	if (!cgrp)
		return 1;
	memcg = bpf_get_mem_cgroup(&cgrp->self);
	bpf_cgroup_release(cgrp);
	if (!memcg)
		return 2;
	scan = bpf_reclaim_request(memcg, ctx->nr_pages, ctx->swappiness, ctx->list);
	bpf_put_mem_cgroup(memcg);
	if (!scan)
		return 3;
	f = bpf_coro_frame_alloc_scan(24, scan);
	if (f) {
		f[0] = (__u64)scan_resume;
		f[1] = (__u64)scan_destroy;
		f[2] = (__u64)scan;
		if (bpf_reclaim_scan_enqueue(f, scan, scan_key))
			return 0;
		/* The request that waits has the pages of this one. */
		if (!scan->nr_to_reclaim) {
			__sync_fetch_and_add(&scan_folded, 1);
			bpf_reclaim_scan_done(scan);
			return 0;
		}
	}
	bpf_reclaim_scan_done(scan);
	return 4;
}

/* One request of scan_key, in the worker. Returns the number that it took out. */
SEC("syscall")
__coro_prog(scan_req)
__coro_prog(scan_post)
int scan_work(void *ctx)
{
	struct bpf_reclaim_scan_cont *cont = bpf_reclaim_scan_dequeue(scan_key);

	if (!cont)
		return 0;
	if (work_mode == WORK_DROP) {
		__sync_fetch_and_add(&scan_dropped, 1);
		bpf_reclaim_scan_drop(cont);
		return 1;
	}
	coro_resume(cont);
	return 1;
}

/*
 * The policy of the cgroup at memory.high, see mm/bpf_memcontrol.c. With HIGH_ASYNC the
 * kernel makes a request for the cgroup where a task of it would reclaim, and enters
 * scan_req() with it.
 */
enum {
	HIGH_NOW,	/* no answer: the task reclaims */
	HIGH_ASYNC,	/* BPF_MEMCG_HIGH_ASYNC */
};
__u32 high_mode;
/* How often the policy was asked for the cgroup, and answered BPF_MEMCG_HIGH_ASYNC. */
__u64 high_asked, high_async;

SEC("struct_ops/high_policy")
__u32 BPF_PROG(high_policy, const struct bpf_memcg_ctx *c)
{
	if (c->cgroup_id != cgid)
		return 0;
	__sync_fetch_and_add(&high_asked, 1);
	if (high_mode != HIGH_ASYNC)
		return 0;
	__sync_fetch_and_add(&high_async, 1);
	return BPF_MEMCG_HIGH_ASYNC;
}

SEC(".struct_ops.link")
struct bpf_memcg_ops memcg_policy = {
	.high_policy = (void *)high_policy,
};

/*
 * A frame that no folio hosts: it is memory of the program. The queue "prepare" has no place
 * for it and drops the folio. When list() has returned, the kernel runs plain_destroy(),
 * which frees the frame, and the kernel's path takes the folio.
 */
extern void *bpf_coro_frame_alloc(__u64 size, void *ctx) __ksym;
extern void bpf_coro_frame_free(void *frame) __ksym;

__u64 plain_took, plain_resumed, plain_destroyed, plain_no_frame;

static __noinline __used void plain_resume(void *frame)
{
	__u64 *f = frame;

	__sync_fetch_and_add(&plain_resumed, 1);
	bpf_reclaim_finish((struct folio *)f[2]);
	bpf_coro_frame_free(frame);
}

static __noinline __used void plain_destroy(void *frame)
{
	__u64 *f = frame;

	__sync_fetch_and_add(&plain_destroyed, 1);
	bpf_reclaim_finish((struct folio *)f[2]);
	bpf_coro_frame_free(frame);
}

SEC("struct_ops.s/list")
void BPF_PROG(list_plain, struct bpf_reclaim_list *list)
{
	__u32 reason = list->why;
	struct folio *folio;
	__u64 *f;
	int i;

	bpf_for(i, 0, BPF_RECLAIM_LIST_MAX) {
		folio = bpf_reclaim_next(list);
		if (!folio)
			break;
		if (!counted(folio, reason)) {
			bpf_reclaim_finish(folio);
			continue;
		}
		f = bpf_coro_frame_alloc(24, NULL);
		if (!f) {
			__sync_fetch_and_add(&plain_no_frame, 1);
			bpf_reclaim_finish(folio);
			continue;
		}
		f[0] = (__u64)plain_resume;
		f[1] = (__u64)plain_destroy;
		f[2] = (__u64)folio;
		__sync_fetch_and_add(&plain_took, 1);
		bpf_reclaim_prepare_enqueue(f);
	}
	bpf_reclaim_prepare_all(list);
}

SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_ext_plain = {
	.list = (void *)list_plain,
};

/*
 * Declines. list_declined() ends each folio that bpf_reclaim_prepare() prepared at "prepared",
 * where the kernel writes it. For a folio that the kfunc declined for, it reads PG_locked,
 * calls the kfunc again, and then does what decline_mode says.
 */
enum {
	DECLINE_FINISH,		/* ends the folio with bpf_reclaim_finish() */
	DECLINE_KEEP,		/* ends it with bpf_reclaim_keep(), activated */
	DECLINE_ENQUEUE,	/* suspends its frame into "prepare", and prepares the queue */
};
__u32 decline_mode;
/* The second prepares that returned true, and the declined folios that were locked. */
__u64 decline_again, decline_locked;
__u64 decline_enqueued, decline_resumed, decline_destroyed, decline_no_frame;

/* Not reached: the frame of a declined folio has nothing to wait for. */
static __noinline __used void declined_resume(void *frame)
{
	__sync_fetch_and_add(&decline_resumed, 1);
	bpf_reclaim_finish((struct folio *)((__u64 *)frame)[2]);
}

static __noinline __used void declined_destroy(void *frame)
{
	__sync_fetch_and_add(&decline_destroyed, 1);
	bpf_reclaim_finish((struct folio *)((__u64 *)frame)[2]);
}

static __always_inline void declined_end(struct bpf_reclaim_list *list, struct folio *folio)
{
	__u64 *f;

	switch (decline_mode) {
	case DECLINE_KEEP:
		bpf_reclaim_keep(folio, BPF_RECLAIM_ACTIVATE);
		return;
	case DECLINE_ENQUEUE:
		f = bpf_coro_frame_alloc_folio(24, folio);
		if (!f) {
			__sync_fetch_and_add(&decline_no_frame, 1);
			break;
		}
		f[0] = (__u64)declined_resume;
		f[1] = (__u64)declined_destroy;
		f[2] = (__u64)folio;
		__sync_fetch_and_add(&decline_enqueued, 1);
		bpf_reclaim_prepare_enqueue(f);
		/* The kernel destroys the frame in here, and has nothing to prepare. */
		bpf_reclaim_prepare_all(list);
		return;
	}
	bpf_reclaim_finish(folio);
}

SEC("struct_ops.s/list")
void BPF_PROG(list_declined, struct bpf_reclaim_list *list)
{
	__u32 reason = list->why;
	struct folio *folio;
	int i;

	bpf_for(i, 0, BPF_RECLAIM_LIST_MAX) {
		folio = bpf_reclaim_next(list);
		if (!folio)
			break;
		if (!counted(folio, reason)) {
			bpf_reclaim_finish(folio);
			continue;
		}
		if (bpf_reclaim_prepare(folio)) {
			__sync_fetch_and_add(&prepared, 1);
			bpf_reclaim_finish(folio);
			continue;
		}
		__sync_fetch_and_add(&declined, 1);
		/* The kernel has completed the folio, and nothing holds it locked. */
		if (folio->flags.f & (1UL << PG_locked))
			__sync_fetch_and_add(&decline_locked, 1);
		if (bpf_reclaim_prepare(folio)) {
			/* Not reached: stage (a) has run for the folio. */
			__sync_fetch_and_add(&decline_again, 1);
			bpf_reclaim_finish(folio);
			continue;
		}
		declined_end(list, folio);
	}
}

SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_ext_declined = {
	.list = (void *)list_declined,
};

/*
 * A frame that no folio hosts cannot wait in "finish". list_refused() writes each folio of the
 * cgroup and suspends it into "finish" in such a frame. The kernel destroys the frame inside
 * the next bpf_reclaim_next(), which list_refused() calls with interrupts off: the destroy
 * function ends the folio at "written" there, and frees the frame.
 */
__u64 refused_took, refused_resumed, refused_destroyed, refused_no_frame;

/* Not reached: the join does not resume a frame that could not wait for it. */
static __noinline __used void refused_resume(void *frame)
{
	__sync_fetch_and_add(&refused_resumed, 1);
	bpf_reclaim_finish((struct folio *)((__u64 *)frame)[2]);
	bpf_coro_frame_free(frame);
}

static __noinline __used void refused_destroy(void *frame)
{
	__sync_fetch_and_add(&refused_destroyed, 1);
	bpf_reclaim_finish((struct folio *)((__u64 *)frame)[2]);
	bpf_coro_frame_free(frame);
}

SEC("struct_ops.s/list")
void BPF_PROG(list_refused, struct bpf_reclaim_list *list)
{
	__u32 reason = list->why, out;
	unsigned long flags;
	struct folio *folio;
	__u64 *f;
	int i;

	bpf_for(i, 0, BPF_RECLAIM_LIST_MAX) {
		bpf_local_irq_save(&flags);
		folio = bpf_reclaim_next(list);
		bpf_local_irq_restore(&flags);
		if (!folio)
			break;
		if (!counted(folio, reason)) {
			bpf_reclaim_finish(folio);
			continue;
		}
		if (!bpf_reclaim_prepare(folio)) {
			__sync_fetch_and_add(&declined, 1);
			bpf_reclaim_finish(folio);
			continue;
		}
		__sync_fetch_and_add(&prepared, 1);
		out = bpf_reclaim_write(folio);
		if (out < 4)
			__sync_fetch_and_add(&outcome[out], 1);
		f = bpf_coro_frame_alloc(24, NULL);
		if (!f) {
			__sync_fetch_and_add(&refused_no_frame, 1);
			bpf_reclaim_finish(folio);
			continue;
		}
		f[0] = (__u64)refused_resume;
		f[1] = (__u64)refused_destroy;
		f[2] = (__u64)folio;
		__sync_fetch_and_add(&refused_took, 1);
		bpf_reclaim_join_enqueue(f);
	}
}

SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_ext_refused = {
	.list = (void *)list_refused,
};

/*
 * BPF kthreads as executor and worker. kt_start() creates the thread of a queue: its body
 * is code of that program, which names list_kt() and kt_post() with __coro_prog(). A thread
 * waits for work in bpf_task_park(), with no continuation in its hands and outside a round.
 * The code that gives it work wakes it with bpf_task_wake(): the kernel wakes nobody.
 *
 * kt_post() gives a request to the worker thread. The worker runs its scan, whose lists
 * enter list_kt() in the worker. Each folio waits in "prepare" for its batch and goes to the
 * executor thread, which writes it.
 */
enum {
	KT_EXEC,	/* serves the queue "exec" of kt_exec_key */
	KT_SCAN,	/* serves the queue "scan" of kt_scan_key */
	KT_PIECE,	/* serves the queue "pieces" of exec_key, see piece_kt_start() */
	KT_NR,
};

/* Longer than the test waits, so that a wake that is lost fails the test. */
#define KT_PARK_NS	(10ULL * 1000 * 1000 * 1000)

struct kt_slot {
	struct task_struct __kptr *task;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, KT_NR);
	__type(key, __u32);
	__type(value, struct kt_slot);
} kt_threads SEC(".maps");

/* The context of kt_start() and kt_stop(). */
struct kt_args {
	__u32 idx;
};

__u32 kt_exec_key = 4, kt_scan_key = 12;
/* The thread of each queue as its body read it, and the task that ran its continuations. */
__u32 kt_tids[KT_NR], kt_ran_tid[KT_NR];
__u64 kt_enqueued, kt_declined, kt_wrote, kt_destroyed, kt_parked[KT_NR];
__u64 kt_scan_ran, kt_scan_freed, kt_scan_destroyed, kt_scan_destroyed_asked;
/* Nobody wakes a thread: what goes to its key waits while it is parked. */
bool kt_no_wake;
/* Set by the test: the scanning task waits this long once, after it gave a folio away. */
__u64 kt_stall_ns;
/* What the keeper gave back, by cause: folios of the path of a folio, requests, and pieces. */
__u64 kt_back[3][8];

static __always_inline void kt_wake(__u32 idx)
{
	struct kt_slot *slot = bpf_map_lookup_elem(&kt_threads, &idx);
	struct task_struct *task;

	if (!slot)
		return;
	bpf_rcu_read_lock();
	task = slot->task;
	if (task)
		bpf_task_wake(task, 0);
	bpf_rcu_read_unlock();
}

static __noinline __used void kt_destroy(void *frame)
{
	__sync_fetch_and_add(&kt_destroyed, 1);
	bpf_reclaim_finish((struct folio *)((__u64 *)frame)[2]);
}

/* In the executor thread: the write. */
static __noinline __used void kt_write(void *frame)
{
	struct folio *folio = (struct folio *)((__u64 *)frame)[2];

	kt_ran_tid[KT_EXEC] = bpf_get_current_pid_tgid();
	__sync_fetch_and_add(&kt_wrote, 1);
	bpf_reclaim_write(folio);
	bpf_reclaim_finish(folio);
}

/* In the scanning task, which is the worker thread, inside bpf_reclaim_prepare_all(). */
static __noinline __used void kt_ready(void *frame)
{
	struct folio *folio = (struct folio *)((__u64 *)frame)[2];

	((__u64 *)frame)[0] = (__u64)kt_write;
	if (bpf_reclaim_enqueue(frame, kt_exec_key)) {
		__u64 ns = kt_stall_ns;

		__sync_fetch_and_add(&kt_enqueued, 1);
		if (!kt_no_wake)
			kt_wake(KT_EXEC);
		kt_stall_ns = 0;
		stall(ns);
		return;
	}
	__sync_fetch_and_add(&kt_declined, 1);
	bpf_reclaim_write(folio);
	bpf_reclaim_finish(folio);
}

SEC("struct_ops.s/list")
void BPF_PROG(list_kt, struct bpf_reclaim_list *list)
{
	walk_batched(list, kt_ready, kt_destroy, true, 64);
}

SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_ext_kt = {
	.list = (void *)list_kt,
};

/* The body of the executor thread: rounds while the queue has folios, and a park between. */
static int kt_serve_exec(__u64 arg)
{
	struct bpf_reclaim_round *round;
	struct bpf_reclaim_cont *cont;
	int i, n;

	kt_tids[KT_EXEC] = bpf_get_current_pid_tgid();
	bpf_repeat(BPF_MAX_LOOPS) {
		if (bpf_kthread_should_stop())
			return 0;
		round = bpf_reclaim_round_begin();
		if (!round)
			return -ENOMEM;
		n = 0;
		bpf_for(i, 0, 64) {
			cont = bpf_reclaim_dequeue(kt_exec_key);
			if (!cont)
				break;
			n++;
			coro_resume(cont);
		}
		bpf_reclaim_round_end(round);
		if (!n) {
			kt_parked[KT_EXEC]++;
			bpf_task_park(KT_PARK_NS, 0);
		}
	}
	return -ETIME;
}

/* In the worker thread: the scan of the request. */
static __noinline __used void kt_scan_resume(void *frame)
{
	struct bpf_reclaim_scan *scan = (struct bpf_reclaim_scan *)((__u64 *)frame)[2];

	kt_ran_tid[KT_SCAN] = bpf_get_current_pid_tgid();
	if (bpf_reclaim_scan_run(scan)) {
		__sync_fetch_and_add(&kt_scan_freed, scan->nr_reclaimed);
		__sync_fetch_and_add(&kt_scan_ran, 1);
	}
	bpf_reclaim_scan_done(scan);
}

/* The keeper took the request back while it waited for the worker thread. */
static __noinline __used void kt_scan_destroy(void *frame)
{
	struct bpf_reclaim_scan *scan = (struct bpf_reclaim_scan *)((__u64 *)frame)[2];

	__sync_fetch_and_add(&kt_scan_destroyed, 1);
	__sync_fetch_and_add(&kt_scan_destroyed_asked, scan->nr_to_reclaim);
	bpf_reclaim_scan_done(scan);
}

/* The body of the worker thread. */
static int kt_serve_scan(__u64 arg)
{
	struct bpf_reclaim_scan_cont *cont;

	kt_tids[KT_SCAN] = bpf_get_current_pid_tgid();
	bpf_repeat(BPF_MAX_LOOPS) {
		if (bpf_kthread_should_stop())
			return 0;
		cont = bpf_reclaim_scan_dequeue(kt_scan_key);
		if (!cont) {
			kt_parked[KT_SCAN]++;
			bpf_task_park(KT_PARK_NS, 0);
			continue;
		}
		coro_resume(cont);
	}
	return -ETIME;
}

SEC("syscall")
__coro_prog(list_kt)
__coro_prog(kt_post)
int kt_start(struct kt_args *args)
{
	struct kt_slot *slot;
	struct task_struct *task;
	__u32 idx = args->idx;
	int ret;

	slot = bpf_map_lookup_elem(&kt_threads, &idx);
	if (!slot)
		return -ENOENT;
	if (idx == KT_EXEC)
		task = bpf_kthread_create(kt_serve_exec, 0, 0);
	else
		task = bpf_kthread_create(kt_serve_scan, 0, 0);
	if (!task)
		return -EAGAIN;
	ret = bpf_kthread_start(task, 0);
	if (ret) {
		bpf_kthread_stop(task, 0);
		bpf_task_release(task);
		return ret;
	}
	task = bpf_kptr_xchg(&slot->task, task);
	if (task)
		bpf_task_release(task);
	return 0;
}

/* Stop the thread of a queue and wait for it. Returns what its body returned. */
SEC("syscall")
int kt_stop(struct kt_args *args)
{
	struct kt_slot *slot;
	struct task_struct *task;
	__u32 idx = args->idx;
	int ret;

	slot = bpf_map_lookup_elem(&kt_threads, &idx);
	if (!slot)
		return -ENOENT;
	task = bpf_kptr_xchg(&slot->task, NULL);
	if (!task)
		return -ESRCH;
	ret = bpf_kthread_stop(task, 0);
	bpf_task_release(task);
	return ret;
}

/* A request for the cgroup to the worker thread. Returns 0 if it waits there. */
SEC("syscall")
int kt_post(struct scan_args *ctx)
{
	struct bpf_reclaim_scan *scan;
	struct mem_cgroup *memcg;
	struct cgroup *cgrp;
	__u64 *f;

	cgrp = bpf_cgroup_from_id(cgid);
	if (!cgrp)
		return 1;
	memcg = bpf_get_mem_cgroup(&cgrp->self);
	bpf_cgroup_release(cgrp);
	if (!memcg)
		return 2;
	scan = bpf_reclaim_request(memcg, ctx->nr_pages, ctx->swappiness, ctx->list);
	bpf_put_mem_cgroup(memcg);
	if (!scan)
		return 3;
	f = bpf_coro_frame_alloc_scan(24, scan);
	if (f) {
		f[0] = (__u64)kt_scan_resume;
		f[1] = (__u64)kt_scan_destroy;
		f[2] = (__u64)scan;
		if (bpf_reclaim_scan_enqueue(f, scan, kt_scan_key)) {
			if (!kt_no_wake)
				kt_wake(KT_SCAN);
			return 0;
		}
	}
	bpf_reclaim_scan_done(scan);
	return 4;
}

/*
 * The keeper says what it gives back and why, for every queue of every path. This counts
 * what comes back from the queues of reclaim.
 */
SEC("tp_btf/bpf_coro_queue_back")
int BPF_PROG(kt_gone, const struct bpf_coro_queue *q, const struct bpf_coro_instance *inst,
	     const struct bpf_coro_link *link, enum bpf_coro_queue_cause cause)
{
	static const char folio_path[] = "reclaim_folio", scan_path[] = "reclaim_scan";
	static const char piece_path[] = "reclaim_piece";
	char graph[16];
	__u32 path;

	if (bpf_probe_read_kernel_str(graph, sizeof(graph), BPF_CORE_READ(q, graph, name)) < 0)
		return 0;
	if (!bpf_strncmp(graph, sizeof(folio_path), folio_path))
		path = 0;
	else if (!bpf_strncmp(graph, sizeof(scan_path), scan_path))
		path = 1;
	else if (!bpf_strncmp(graph, sizeof(piece_path), piece_path))
		path = 2;
	else
		return 0;
	/* The array has a slot for every cause, and a size that is a mask. */
	__sync_fetch_and_add(&kt_back[path][cause & (ARRAY_SIZE(kt_back[0]) - 1)], 1);
	return 0;
}

/*
 * Pieces. list_cut() prepares each folio and writes it with bpf_reclaim_write_cut(), in
 * cut_nr pieces. The kernel enters piece() for each piece: it leaves the first cut_here
 * pieces of a folio to the scanning task, and gives the others to the executors of
 * exec_key. An executor of pieces is a thread that runs piece_exec(), which names piece()
 * with __coro_prog(): it takes continuations out in a round and calls them. piece_resume()
 * is the continuation, in the executor: it stores the pages of the piece. A folio that the
 * kernel does not cut is written whole by the same call.
 *
 * The frame of a piece has a destroy function, piece_destroy(), as every frame that programs
 * call. The kernel does not run it for a piece that it takes back: an executor calls it in
 * place of the continuation, with PIECE_DESTROY.
 */
extern __u32 bpf_reclaim_write_cut(struct folio *folio, __u32 nr) __ksym;
extern __u64 bpf_reclaim_piece_stat(__u32 item) __ksym;
extern void *bpf_coro_frame_alloc_piece(__u64 size, struct bpf_reclaim_piece *piece) __ksym;
extern bool bpf_reclaim_piece_enqueue(void *frame, struct bpf_reclaim_piece *piece,
				      __u32 key) __ksym;
extern struct bpf_reclaim_piece_cont *bpf_reclaim_piece_dequeue(__u32 key) __ksym;
extern void bpf_reclaim_piece_drop(struct bpf_reclaim_piece_cont *cont) __ksym;
extern void bpf_reclaim_piece_run(struct bpf_reclaim_piece *piece) __ksym;
extern void bpf_reclaim_piece_leave(struct bpf_reclaim_piece *piece) __ksym;

/* What piece_exec() and piece_resume() do with a piece. */
enum {
	PIECE_RUN,	/* the continuation stores it */
	PIECE_LEAVE,	/* the continuation gives it back to the scanning task */
	PIECE_DROP,	/* the executor gives the continuation back */
	PIECE_NO_ROUND,	/* the executor asks for it outside a round */
	PIECE_DESTROY,	/* the executor calls the destroy function of the frame */
};
__u32 cut_nr = 4, cut_here, piece_mode;
/* Set by the test: piece() wakes the BPF kthread that serves exec_key, see piece_kt_start(). */
bool piece_wake;
/*
 * Set by the test: the scanning task is held up this long in piece() of the last piece of a
 * folio, when every piece has its place and the join has not begun.
 */
__u64 cut_stall_ns;
/*
 * The kernel counts only what no program sees, see read_piece_stats(). The programs count
 * what they do and what they are entered for.
 */
/* By list_cut(): the calls of bpf_reclaim_write_cut(), and what the writes said. */
__u64 cut_calls, cut_outcome[4];
/* By piece(): the folios that were cut, their pieces, the pages, and where the pieces went. */
__u64 piece_cuts, piece_entered, piece_pages, piece_enqueued, piece_declined, piece_left;
/* Pieces that are not what the cut promises: out of order, too small, past the folio. */
__u64 piece_bad;
/* By the executors: what they took out, and what they did with it. */
__u64 piece_dequeued, piece_ran, piece_gave_back, piece_dropped, piece_no_round;
/* The destroy functions that ran, and the task that stored a piece last. */
__u64 piece_destroyed;
__u32 piece_ran_tid;

static __noinline __used void piece_resume(void *frame)
{
	struct bpf_reclaim_piece *piece = (struct bpf_reclaim_piece *)((__u64 *)frame)[2];

	if (piece_mode == PIECE_LEAVE) {
		__sync_fetch_and_add(&piece_gave_back, 1);
		bpf_reclaim_piece_leave(piece);
		return;
	}
	piece_ran_tid = bpf_get_current_pid_tgid();
	__sync_fetch_and_add(&piece_ran, 1);
	bpf_reclaim_piece_run(piece);
}

/* At "handed", in an executor that calls it. The piece goes back to the scanning task. */
static __noinline __used void piece_destroy(void *frame)
{
	__sync_fetch_and_add(&piece_destroyed, 1);
	bpf_reclaim_piece_leave((struct bpf_reclaim_piece *)((__u64 *)frame)[2]);
}

/* The pieces of a folio come in order, one after the other, in the task that cut it. */
__u32 piece_next, piece_from;

/* Hold the scanning task up after the last piece of a folio. The code has no piece here. */
static __always_inline void piece_stall(bool last)
{
	if (last)
		stall(cut_stall_ns);
}

SEC("struct_ops/piece")
void BPF_PROG(piece, struct bpf_reclaim_piece *piece)
{
	__u32 index = piece->index, nr = piece->nr;
	bool last = index + 1 == piece->of;
	__u64 *f;

	/* The first piece of a folio: the kernel has cut it. */
	if (!index) {
		piece_next = piece_from = 0;
		__sync_fetch_and_add(&piece_cuts, 1);
	}
	if (index != piece_next || index >= piece->of || piece->first != piece_from || nr < 16)
		__sync_fetch_and_add(&piece_bad, 1);
	piece_next = index + 1;
	piece_from = piece->first + nr;
	__sync_fetch_and_add(&piece_entered, 1);
	__sync_fetch_and_add(&piece_pages, nr);
	if (index >= cut_here) {
		f = bpf_coro_frame_alloc_piece(24, piece);
		if (f) {
			f[0] = (__u64)piece_resume;
			f[1] = (__u64)piece_destroy;
			f[2] = (__u64)piece;
			if (bpf_reclaim_piece_enqueue(f, piece, exec_key)) {
				__sync_fetch_and_add(&piece_enqueued, 1);
				if (piece_wake)
					kt_wake(KT_PIECE);
				piece_stall(last);
				return;
			}
			__sync_fetch_and_add(&piece_declined, 1);
		}
	}
	__sync_fetch_and_add(&piece_left, 1);
	bpf_reclaim_piece_leave(piece);
	piece_stall(last);
}

/* At "prepared": write in pieces and end. */
static __always_inline void cut_prepared(struct folio *folio)
{
	__u32 out = bpf_reclaim_write_cut(folio, cut_nr);

	__sync_fetch_and_add(&cut_calls, 1);
	if (out < 4)
		__sync_fetch_and_add(&cut_outcome[out], 1);
	bpf_reclaim_finish(folio);
}

SEC("struct_ops.s/list")
void BPF_PROG(list_cut, struct bpf_reclaim_list *list)
{
	__u32 reason = list->why;
	struct folio *folio;
	int i;

	bpf_for(i, 0, BPF_RECLAIM_LIST_MAX) {
		folio = bpf_reclaim_next(list);
		if (!folio)
			break;
		if (!counted(folio, reason)) {
			bpf_reclaim_finish(folio);
			continue;
		}
		if (!bpf_reclaim_prepare(folio)) {
			__sync_fetch_and_add(&declined, 1);
			bpf_reclaim_finish(folio);
			continue;
		}
		__sync_fetch_and_add(&prepared, 1);
		cut_prepared(folio);
	}
}

SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_ext_cut = {
	.list = (void *)list_cut,
	.piece = (void *)piece,
};

/* An extension without piece() cuts nothing. */
SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_ext_cut_no_piece = {
	.list = (void *)list_cut,
};

/* One record: one task cuts at a time, and another writes its folio whole meanwhile. */
SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_ext_cut_one = {
	.list = (void *)list_cut,
	.piece = (void *)piece,
	.cuts = 1,
};

/* The same after the prepare of a batch of batch_k folios, in the continuation. */
static __noinline __used void cut_resume(void *frame)
{
	__sync_fetch_and_add(&batch_resumed, 1);
	cut_prepared((struct folio *)((__u64 *)frame)[2]);
}

SEC("struct_ops.s/list")
void BPF_PROG(list_batch_cut, struct bpf_reclaim_list *list)
{
	walk_batched(list, cut_resume, batch_destroy, true, batch_k);
}

SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_ext_batch_cut = {
	.list = (void *)list_batch_cut,
	.piece = (void *)piece,
};

/*
 * One round of an executor of the pieces of exec_key, of exec_budget pieces at most.
 * Returns the number of continuations that it took out, or -1 if it got no round.
 */
SEC("syscall")
__coro_prog(piece)
int piece_exec(void *ctx)
{
	struct bpf_reclaim_piece_cont *cont;
	struct bpf_reclaim_round *round;
	int i, n = 0;

	if (piece_mode == PIECE_NO_ROUND) {
		cont = bpf_reclaim_piece_dequeue(exec_key);
		if (!cont)
			return 0;
		/* Not reached: nothing comes out of the queue outside a round. */
		__sync_fetch_and_add(&piece_no_round, 1);
		bpf_reclaim_piece_drop(cont);
		return 1;
	}
	round = bpf_reclaim_round_begin();
	if (!round)
		return -1;
	bpf_for(i, 0, exec_budget) {
		cont = bpf_reclaim_piece_dequeue(exec_key);
		if (!cont)
			break;
		n++;
		__sync_fetch_and_add(&piece_dequeued, 1);
		if (piece_mode == PIECE_DROP) {
			__sync_fetch_and_add(&piece_dropped, 1);
			bpf_reclaim_piece_drop(cont);
			continue;
		}
		if (piece_mode == PIECE_DESTROY) {
			/* The destroy function does not sleep, and is called under RCU. */
			bpf_rcu_read_lock();
			coro_destroy(cont);
			bpf_rcu_read_unlock();
			continue;
		}
		coro_resume(cont);
	}
	bpf_reclaim_round_end(round);
	return n;
}

/*
 * A BPF kthread as the executor of the pieces of exec_key. Its body is code of
 * piece_kt_start(), which names piece() with __coro_prog(). It stores pieces in rounds while
 * the queue has some, and parks between: piece() wakes it. The thread that found its key
 * empty is the server of the key, see kt_serve_exec(). kt_stop() stops it.
 */
static int kt_serve_piece(__u64 arg)
{
	struct bpf_reclaim_piece_cont *cont;
	struct bpf_reclaim_round *round;
	int i, n;

	kt_tids[KT_PIECE] = bpf_get_current_pid_tgid();
	bpf_repeat(BPF_MAX_LOOPS) {
		if (bpf_kthread_should_stop())
			return 0;
		round = bpf_reclaim_round_begin();
		if (!round)
			return -ENOMEM;
		n = 0;
		bpf_for(i, 0, 64) {
			cont = bpf_reclaim_piece_dequeue(exec_key);
			if (!cont)
				break;
			n++;
			__sync_fetch_and_add(&piece_dequeued, 1);
			coro_resume(cont);
		}
		bpf_reclaim_round_end(round);
		if (!n) {
			kt_parked[KT_PIECE]++;
			bpf_task_park(KT_PARK_NS, 0);
		}
	}
	return -ETIME;
}

SEC("syscall")
__coro_prog(piece)
int piece_kt_start(void *ctx)
{
	struct task_struct *task;
	struct kt_slot *slot;
	__u32 idx = KT_PIECE;
	int ret;

	slot = bpf_map_lookup_elem(&kt_threads, &idx);
	if (!slot)
		return -ENOENT;
	task = bpf_kthread_create(kt_serve_piece, 0, 0);
	if (!task)
		return -EAGAIN;
	ret = bpf_kthread_start(task, 0);
	if (ret) {
		bpf_kthread_stop(task, 0);
		bpf_task_release(task);
		return ret;
	}
	task = bpf_kptr_xchg(&slot->task, task);
	if (task)
		bpf_task_release(task);
	return 0;
}

/*
 * Set by the test: the store of the piece that starts at this page of its folio fails, as
 * when zswap has no memory for it. -1 for none.
 */
long fail_first = -1;
__u64 fail_pieces;

SEC("kprobe/zswap_store_pages")
int BPF_KPROBE(fail_piece, struct folio *folio, long first)
{
	if (fail_first < 0 || first != fail_first)
		return 0;
	__sync_fetch_and_add(&fail_pieces, 1);
	bpf_override_return(ctx, 0);
	return 0;
}

/*
 * The cuts and the pieces of the extension that was attached last. The kernel counts four
 * things, which no program sees: the folios whose write ended before any piece, the pieces
 * that the join took back, the pieces that the keeper gave back when their server ended, and
 * the pieces whose store failed. The rest is what the programs above counted. A folio was
 * cut if piece() was entered for its first piece. A call that entered no piece() and is not
 * among the whole ones did not cut.
 */
struct {
	__u64 whole, taken_back, expired, failed;
	__u64 cuts, uncut;
	__u64 pieces, enqueued, run, dropped;
} pst;

SEC("syscall")
int read_piece_stats(void *ctx)
{
	pst.whole = bpf_reclaim_piece_stat(BPF_RECLAIM_PIECE_STAT_WHOLE);
	pst.taken_back = bpf_reclaim_piece_stat(BPF_RECLAIM_PIECE_STAT_TAKEN_BACK);
	pst.expired = bpf_reclaim_piece_stat(BPF_RECLAIM_PIECE_STAT_EXPIRED);
	pst.failed = bpf_reclaim_piece_stat(BPF_RECLAIM_PIECE_STAT_FAILED);
	pst.cuts = piece_cuts;
	pst.uncut = cut_calls - piece_cuts - pst.whole;
	pst.pieces = piece_entered;
	pst.enqueued = piece_enqueued;
	pst.run = piece_ran;
	/* By the executor, and by the continuation or the destroy function that it called. */
	pst.dropped = piece_dropped + piece_gave_back + piece_destroyed;
	return 0;
}
