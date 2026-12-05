// SPDX-License-Identifier: GPL-2.0
/*
 * Extensions on the path of a folio through reclaim, see mm/bpf_reclaim_graph.h. Each one
 * decides for the folios of one cgroup, and counts what came. See prog_tests/reclaim_ext.c.
 */
#include <vmlinux.h>
#include <errno.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"

extern void bpf_reclaim_finish(struct folio *folio) __ksym;
extern void bpf_reclaim_keep(struct folio *folio, __u32 how) __ksym;
extern void bpf_reclaim_flush(struct folio *folio) __ksym;
extern __u32 bpf_reclaim_write(struct folio *folio) __ksym;
extern __u64 bpf_reclaim_cgroup_id(struct folio *folio) __ksym;
extern __u32 bpf_reclaim_nr_pages(struct folio *folio) __ksym;
extern __u64 bpf_reclaim_stat(__u32 item) __ksym;
extern void *bpf_coro_frame_alloc_folio(__u64 size, struct folio *folio) __ksym;
extern void bpf_reclaim_gather(void *frame, __u32 k) __ksym;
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

char _license[] SEC("license") = "GPL";

/* Mirrors linux/bpf_reclaim.h. */
#define BPF_RECLAIM_OPS_F_INDIRECT 1

/* What folio() does with a folio of the cgroup. */
enum {
	MODE_NATIVE,	/* ends it at "unmapped": the kernel's staged batch */
	MODE_KEEP,	/* keeps it at "unmapped" */
	MODE_ACTIVATE,	/* activates it at "unmapped" */
	MODE_THROW,	/* throws */
	MODE_DIVES,	/* runs out of stack */
	MODE_SLOW,	/* waits for slow_ns, then ends it at "unmapped" */
	MODE_FLUSH,	/* flushes, and ends it at "ready": a batch of one */
	MODE_FLUSH_KEEP,	/* flushes, and keeps it at "ready" */
	/* and folio_sleeps(), which may sleep: */
	MODE_WRITE,	/* flushes, writes, and ends it at "written" */
	MODE_WRITE_KEEP,	/* flushes, writes, and keeps it at "written" */
	MODE_WRITE_ACTIVATE,	/* flushes, writes, and activates it at "written" */
	/* and folio_gather(), whose frame waits for the flush of the staged batch: */
	MODE_GATHER,	/* the continuation ends it at "ready": the kernel writes */
	MODE_GATHER_WRITE,	/* the continuation writes, and ends it at "written" */
	MODE_GATHER_KEEP,	/* the continuation keeps it at "ready" */
};

/* Set by the test: what the extension does with the folios of cgroup @cgid. */
int mode;
__u64 cgid;
/* Set by the test: how long MODE_SLOW waits. */
__u64 slow_ns;

/* The folios of @cgid, their pages, why they came, and the large ones. */
__u64 entries, pages, large;
__u64 why[8];
__u32 max_nr;
/* The folios of other cgroups, which go the kernel's way. */
__u64 others;
/* What bpf_reclaim_write() said, by enum bpf_reclaim_outcome. */
__u64 outcome[4];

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

SEC("struct_ops/folio")
void BPF_PROG(folio, struct folio *folio, __u32 reason)
{
	if (!counted(folio, reason)) {
		bpf_reclaim_finish(folio);
		return;
	}
	switch (mode) {
	case MODE_KEEP:
		bpf_reclaim_keep(folio, BPF_RECLAIM_KEEP);
		return;
	case MODE_ACTIVATE:
		bpf_reclaim_keep(folio, BPF_RECLAIM_ACTIVATE);
		return;
	case MODE_THROW:
		/* The landing pad gives the folio to bpf_reclaim_finish(). */
		bpf_throw(0);
		break;
	case MODE_DIVES:
		dives();
		break;
	case MODE_SLOW: {
		__u64 t = bpf_ktime_get_ns();

		while (bpf_ktime_get_ns() - t < slow_ns && can_loop)
			;
		break;
	}
	case MODE_FLUSH:
		bpf_reclaim_flush(folio);
		break;
	case MODE_FLUSH_KEEP:
		bpf_reclaim_flush(folio);
		bpf_reclaim_keep(folio, BPF_RECLAIM_KEEP);
		return;
	}
	bpf_reclaim_finish(folio);
}

SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_ext = {
	.folio = (void *)folio,
};

/* The same through its struct_ops member. */
SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_ext_indirect = {
	.folio = (void *)folio,
	.flags = BPF_RECLAIM_OPS_F_INDIRECT,
};

/* A folio() that may sleep. It writes the folio in the scanning task. */
SEC("struct_ops.s/folio")
void BPF_PROG(folio_sleeps, struct folio *folio, __u32 reason)
{
	__u32 out;

	if (!counted(folio, reason) || mode < MODE_WRITE) {
		bpf_reclaim_finish(folio);
		return;
	}
	bpf_reclaim_flush(folio);
	out = bpf_reclaim_write(folio);
	if (out < 4)
		__sync_fetch_and_add(&outcome[out], 1);
	switch (mode) {
	case MODE_WRITE_KEEP:
		bpf_reclaim_keep(folio, BPF_RECLAIM_KEEP);
		return;
	case MODE_WRITE_ACTIVATE:
		bpf_reclaim_keep(folio, BPF_RECLAIM_ACTIVATE);
		return;
	}
	bpf_reclaim_finish(folio);
}

SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_ext_sleeps = {
	.folio = (void *)folio_sleeps,
};

SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_ext_sleeps_indirect = {
	.folio = (void *)folio_sleeps,
	.flags = BPF_RECLAIM_OPS_F_INDIRECT,
};

/*
 * A folio() whose frame waits for the flush of the staged batch, which may grow to gather_k
 * folios. The kernel resumes gather_resume() after the flush, at "ready". A folio with no
 * flush to wait for waits in the batch like the others. The kernel runs gather_destroy() for
 * a folio that it takes back.
 */
__u32 gather_k;
__u64 gather_took, gather_resumed, gather_destroyed, gather_no_frame;

static __always_inline void ready(struct folio *folio)
{
	__u32 out;

	switch (mode) {
	case MODE_GATHER_WRITE:
		out = bpf_reclaim_write(folio);
		if (out < 4)
			__sync_fetch_and_add(&outcome[out], 1);
		break;
	case MODE_GATHER_KEEP:
		bpf_reclaim_keep(folio, BPF_RECLAIM_KEEP);
		return;
	}
	bpf_reclaim_finish(folio);
}

static __noinline __used void gather_resume(void *frame)
{
	__u64 *f = frame;

	__sync_fetch_and_add(&gather_resumed, 1);
	ready((struct folio *)f[2]);
}

/*
 * The kernel takes the folio back: stage (c) could not lock it again, or found it changed.
 * The end changes nothing, and the kernel's path takes the folio.
 */
static __noinline __used void gather_destroy(void *frame)
{
	__u64 *f = frame;

	__sync_fetch_and_add(&gather_destroyed, 1);
	bpf_reclaim_finish((struct folio *)f[2]);
}

SEC("struct_ops.s/folio")
void BPF_PROG(folio_gather, struct folio *folio, __u32 reason)
{
	__u64 *f;

	if (!counted(folio, reason)) {
		bpf_reclaim_finish(folio);
		return;
	}
	f = bpf_coro_frame_alloc_folio(24, folio);
	if (!f) {
		__sync_fetch_and_add(&gather_no_frame, 1);
		bpf_reclaim_finish(folio);
		return;
	}
	f[0] = (__u64)gather_resume;
	f[1] = (__u64)gather_destroy;
	f[2] = (__u64)folio;
	__sync_fetch_and_add(&gather_took, 1);
	bpf_reclaim_gather(f, gather_k);
}

SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_ext_gather = {
	.folio = (void *)folio_gather,
};

/*
 * The same with staged batches of 64 by default, for the folios that folio() is not asked
 * about. With gather_k 64 this is the batch of the kernel that always collects 64.
 */
SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_ext_gather_b64 = {
	.folio = (void *)folio_gather,
	.batch = 64,
};

/*
 * The policy of a constant batch and nothing else, for the measurements: a frame for each
 * folio, which waits for the flush of a staged batch of gather_k folios, and a continuation
 * that writes. It counts nothing and asks nothing about the folio, so what it costs is what
 * the path costs. A folio that gets no frame goes the kernel's way.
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

SEC("struct_ops.s/folio")
void BPF_PROG(folio_policy, struct folio *folio, __u32 reason)
{
	__u64 *f = bpf_coro_frame_alloc_folio(24, folio);

	if (f) {
		f[0] = (__u64)policy_resume;
		f[1] = (__u64)policy_destroy;
		f[2] = (__u64)folio;
		bpf_reclaim_gather(f, gather_k);
		return;
	}
	bpf_reclaim_finish(folio);
}

SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_policy = {
	.folio = (void *)folio_policy,
};

/* With staged batches of 64 by default: the kernel that always collects 64, as a policy. */
SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_policy_b64 = {
	.folio = (void *)folio_policy,
	.batch = 64,
};

/*
 * Executors. folio_exec() lets each folio wait for the flush of a staged batch of gather_k
 * folios, and then gives it to the executors of exec_key. An executor is a thread that runs
 * exec_run(), which names folio_exec() with __coro_prog(): it takes continuations out in a
 * round and calls them. exec_write() is the continuation, in the executor: it writes the
 * folio and ends it, and the scan frees it. A folio that the queue declines is written in
 * line. The kernel runs exec_destroy() for a folio that it takes back, from the batch or from
 * the queue.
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
/* Set by the test: the scanning task waits this long once, after it gave a folio away. */
__u64 exec_stall_ns;
__u64 exec_enqueued, exec_declined, exec_ran, exec_dropped, exec_no_round, exec_destroyed;
__u64 exec_outcome[4];

static __noinline __used void exec_destroy(void *frame)
{
	__sync_fetch_and_add(&exec_destroyed, 1);
	bpf_reclaim_finish((struct folio *)((__u64 *)frame)[2]);
}

static __noinline __used void exec_write(void *frame)
{
	struct folio *folio = (struct folio *)((__u64 *)frame)[2];
	__u32 out;

	__sync_fetch_and_add(&exec_ran, 1);
	out = bpf_reclaim_write(folio);
	if (out < 4)
		__sync_fetch_and_add(&exec_outcome[out], 1);
	bpf_reclaim_finish(folio);
}

/* In the scanning task, after the flush of the batch. */
static __noinline __used void exec_ready(void *frame)
{
	__u64 *f = frame;
	struct folio *folio = (struct folio *)f[2];
	__u32 out;

	f[0] = (__u64)exec_write;
	if (bpf_reclaim_enqueue(frame, exec_key)) {
		__u64 t = bpf_ktime_get_ns(), ns = exec_stall_ns;

		__sync_fetch_and_add(&exec_enqueued, 1);
		exec_stall_ns = 0;
		while (bpf_ktime_get_ns() - t < ns && can_loop)
			;
		return;
	}
	__sync_fetch_and_add(&exec_declined, 1);
	out = bpf_reclaim_write(folio);
	if (out < 4)
		__sync_fetch_and_add(&exec_outcome[out], 1);
	bpf_reclaim_finish(folio);
}

SEC("struct_ops.s/folio")
void BPF_PROG(folio_exec, struct folio *folio, __u32 reason)
{
	__u64 *f;

	if (!counted(folio, reason)) {
		bpf_reclaim_finish(folio);
		return;
	}
	f = bpf_coro_frame_alloc_folio(24, folio);
	if (f) {
		f[0] = (__u64)exec_ready;
		f[1] = (__u64)exec_destroy;
		f[2] = (__u64)folio;
		bpf_reclaim_gather(f, gather_k);
		return;
	}
	bpf_reclaim_finish(folio);
}

SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_ext_exec = {
	.folio = (void *)folio_exec,
};

/*
 * The same policy as folio_policy() with the write in an executor, for the measurements:
 * after the flush of its batch, a folio goes to the executors of exec_key, and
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

SEC("struct_ops.s/folio")
void BPF_PROG(folio_policy_exec, struct folio *folio, __u32 reason)
{
	__u64 *f = bpf_coro_frame_alloc_folio(24, folio);

	if (f) {
		f[0] = (__u64)policy_exec_ready;
		f[1] = (__u64)policy_destroy;
		f[2] = (__u64)folio;
		bpf_reclaim_gather(f, gather_k);
		return;
	}
	bpf_reclaim_finish(folio);
}

SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_policy_exec = {
	.folio = (void *)folio_policy_exec,
};

/*
 * One round of an executor of exec_key, of exec_budget folios at most. Returns the number
 * of continuations that it took out, or -1 if it got no round.
 */
SEC("syscall")
__coro_prog(folio_exec)
__coro_prog(folio_policy_exec)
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

/* The null extension: the kernel's own path for every folio. */
SEC("struct_ops/folio")
void BPF_PROG(folio_null, struct folio *folio, __u32 reason)
{
	bpf_reclaim_finish(folio);
}

SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_null = {
	.folio = (void *)folio_null,
};

SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_null_indirect = {
	.folio = (void *)folio_null,
	.flags = BPF_RECLAIM_OPS_F_INDIRECT,
};

/* The null extension with staged batches of 64: the kernel's own path, and its batch. */
SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_null_b64 = {
	.folio = (void *)folio_null,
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
	__u64 scanned, entries, staged, kept, flushed, written, freed, put_back;
	__u64 gathered, flushes_full, flushes_end, flushes_early, flushes_keep;
	__u64 frames, no_slot, gather_declined, resumed;
	__u64 relock_failed, relock_mapped, relock_kept;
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
	st.flushed = bpf_reclaim_stat(BPF_RECLAIM_STAT_FLUSHED);
	st.written = bpf_reclaim_stat(BPF_RECLAIM_STAT_WRITTEN);
	st.freed = bpf_reclaim_stat(BPF_RECLAIM_STAT_FREED);
	st.put_back = bpf_reclaim_stat(BPF_RECLAIM_STAT_PUT_BACK);
	st.gathered = bpf_reclaim_stat(BPF_RECLAIM_STAT_GATHERED);
	st.flushes_full = bpf_reclaim_stat(BPF_RECLAIM_STAT_FLUSHES_FULL);
	st.flushes_end = bpf_reclaim_stat(BPF_RECLAIM_STAT_FLUSHES_END);
	st.flushes_early = bpf_reclaim_stat(BPF_RECLAIM_STAT_FLUSHES_EARLY);
	st.flushes_keep = bpf_reclaim_stat(BPF_RECLAIM_STAT_FLUSHES_KEEP);
	st.frames = bpf_reclaim_stat(BPF_RECLAIM_STAT_FRAMES);
	st.no_slot = bpf_reclaim_stat(BPF_RECLAIM_STAT_NO_SLOT);
	st.gather_declined = bpf_reclaim_stat(BPF_RECLAIM_STAT_GATHER_DECLINED);
	st.resumed = bpf_reclaim_stat(BPF_RECLAIM_STAT_RESUMED);
	st.relock_failed = bpf_reclaim_stat(BPF_RECLAIM_STAT_RELOCK_FAILED);
	st.relock_mapped = bpf_reclaim_stat(BPF_RECLAIM_STAT_RELOCK_MAPPED);
	st.relock_kept = bpf_reclaim_stat(BPF_RECLAIM_STAT_RELOCK_KEPT);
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
	__u64 scanned, entries, gathered, flushes_full, flushes_end, flushes_early, resumed;
	__u64 relock_failed, relock_mapped, relock_kept;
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
	req.gathered = scan->stat[BPF_RECLAIM_STAT_GATHERED];
	req.flushes_full = scan->stat[BPF_RECLAIM_STAT_FLUSHES_FULL];
	req.flushes_end = scan->stat[BPF_RECLAIM_STAT_FLUSHES_END];
	req.flushes_early = scan->stat[BPF_RECLAIM_STAT_FLUSHES_EARLY];
	req.resumed = scan->stat[BPF_RECLAIM_STAT_RESUMED];
	req.relock_failed = scan->stat[BPF_RECLAIM_STAT_RELOCK_FAILED];
	req.relock_mapped = scan->stat[BPF_RECLAIM_STAT_RELOCK_MAPPED];
	req.relock_kept = scan->stat[BPF_RECLAIM_STAT_RELOCK_KEPT];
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

/* folio() counts the folios of the cgroup and leaves them to the kernel. */
SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_ext_scan = {
	.folio = (void *)folio,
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
 * A frame that no folio hosts: it is memory of the program. The staged batch has no place
 * for it, so the queue "gather" drops the folio. When folio() has returned, the kernel runs
 * plain_destroy(), which frees the frame, and the kernel's path takes the folio.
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

SEC("struct_ops.s/folio")
void BPF_PROG(folio_gather_plain, struct folio *folio, __u32 reason)
{
	__u64 *f;

	if (!counted(folio, reason)) {
		bpf_reclaim_finish(folio);
		return;
	}
	f = bpf_coro_frame_alloc(24, NULL);
	if (!f) {
		__sync_fetch_and_add(&plain_no_frame, 1);
		bpf_reclaim_finish(folio);
		return;
	}
	f[0] = (__u64)plain_resume;
	f[1] = (__u64)plain_destroy;
	f[2] = (__u64)folio;
	__sync_fetch_and_add(&plain_took, 1);
	bpf_reclaim_gather(f, 64);
}

SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_ext_gather_plain = {
	.folio = (void *)folio_gather_plain,
};

/*
 * BPF kthreads as executor and worker. kt_start() creates the thread of a queue: its body
 * is code of that program, which names folio_kt() and kt_post() with __coro_prog(). A thread
 * waits for work in bpf_task_park(), with no continuation in its hands and outside a round.
 * The code that gives it work wakes it with bpf_task_wake(): the kernel wakes nobody.
 *
 * kt_post() gives a request to the worker thread. The worker runs its scan, whose folios
 * enter folio_kt() in the worker. Each folio waits for the flush of its batch and goes to
 * the executor thread, which writes it.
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

/* In the scanning task, which is the worker thread, after the flush of the batch. */
static __noinline __used void kt_ready(void *frame)
{
	struct folio *folio = (struct folio *)((__u64 *)frame)[2];

	((__u64 *)frame)[0] = (__u64)kt_write;
	if (bpf_reclaim_enqueue(frame, kt_exec_key)) {
		__u64 t = bpf_ktime_get_ns(), ns = kt_stall_ns;

		__sync_fetch_and_add(&kt_enqueued, 1);
		if (!kt_no_wake)
			kt_wake(KT_EXEC);
		kt_stall_ns = 0;
		while (bpf_ktime_get_ns() - t < ns && can_loop)
			;
		return;
	}
	__sync_fetch_and_add(&kt_declined, 1);
	bpf_reclaim_write(folio);
	bpf_reclaim_finish(folio);
}

SEC("struct_ops.s/folio")
void BPF_PROG(folio_kt, struct folio *folio, __u32 reason)
{
	__u64 *f;

	if (!counted(folio, reason)) {
		bpf_reclaim_finish(folio);
		return;
	}
	f = bpf_coro_frame_alloc_folio(24, folio);
	if (f) {
		f[0] = (__u64)kt_ready;
		f[1] = (__u64)kt_destroy;
		f[2] = (__u64)folio;
		bpf_reclaim_gather(f, 64);
		return;
	}
	bpf_reclaim_finish(folio);
}

SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_ext_kt = {
	.folio = (void *)folio_kt,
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
__coro_prog(folio_kt)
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
 * Pieces. folio_cut() flushes for a folio and writes it with bpf_reclaim_write_cut(), in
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
/* By folio_cut(): the calls of bpf_reclaim_write_cut(), and what the writes said. */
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
	__u64 t, ns = cut_stall_ns;

	if (!last || !ns)
		return;
	t = bpf_ktime_get_ns();
	while (bpf_ktime_get_ns() - t < ns && can_loop)
		;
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

/* At "ready": write in pieces and end. */
static __always_inline void cut_ready(struct folio *folio)
{
	__u32 out = bpf_reclaim_write_cut(folio, cut_nr);

	__sync_fetch_and_add(&cut_calls, 1);
	if (out < 4)
		__sync_fetch_and_add(&cut_outcome[out], 1);
	bpf_reclaim_finish(folio);
}

SEC("struct_ops.s/folio")
void BPF_PROG(folio_cut, struct folio *folio, __u32 reason)
{
	if (!counted(folio, reason)) {
		bpf_reclaim_finish(folio);
		return;
	}
	bpf_reclaim_flush(folio);
	cut_ready(folio);
}

SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_ext_cut = {
	.folio = (void *)folio_cut,
	.piece = (void *)piece,
};

/* An extension without piece() cuts nothing. */
SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_ext_cut_no_piece = {
	.folio = (void *)folio_cut,
};

/* One record: one task cuts at a time, and another writes its folio whole meanwhile. */
SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_ext_cut_one = {
	.folio = (void *)folio_cut,
	.piece = (void *)piece,
	.cuts = 1,
};

/* The same after the flush of a staged batch of gather_k folios, in the continuation. */
static __noinline __used void cut_resume(void *frame)
{
	__sync_fetch_and_add(&gather_resumed, 1);
	cut_ready((struct folio *)((__u64 *)frame)[2]);
}

SEC("struct_ops.s/folio")
void BPF_PROG(folio_gather_cut, struct folio *folio, __u32 reason)
{
	__u64 *f;

	if (!counted(folio, reason)) {
		bpf_reclaim_finish(folio);
		return;
	}
	f = bpf_coro_frame_alloc_folio(24, folio);
	if (!f) {
		bpf_reclaim_flush(folio);
		cut_ready(folio);
		return;
	}
	f[0] = (__u64)cut_resume;
	f[1] = (__u64)gather_destroy;
	f[2] = (__u64)folio;
	bpf_reclaim_gather(f, gather_k);
}

SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_ext_gather_cut = {
	.folio = (void *)folio_gather_cut,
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
