// SPDX-License-Identifier: GPL-2.0
/*
 * Extensions on the path of a folio through reclaim, see mm/bpf_reclaim_graph.h. list() walks
 * each list of folios that a scan took off an LRU. Each extension decides for the folios of one
 * cgroup, and counts what came. See prog_tests/reclaim_ext.c.
 */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"

extern struct folio *bpf_reclaim_next(struct bpf_reclaim_list *list) __ksym;
extern bool bpf_reclaim_prepare(struct folio *folio) __ksym;
extern void bpf_reclaim_finish(struct folio *folio) __ksym;
extern void bpf_reclaim_keep(struct folio *folio, __u32 how) __ksym;
extern __u32 bpf_reclaim_write(struct folio *folio) __ksym;
extern __u64 bpf_reclaim_cgroup_id(struct folio *folio) __ksym;
extern __u32 bpf_reclaim_nr_pages(struct folio *folio) __ksym;
extern __u64 bpf_reclaim_stat(__u32 item) __ksym;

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
};

/* Set by the test: what the extension does with the folios of cgroup @cgid. */
int mode;
__u64 cgid;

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
	}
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

/* The null extension: list() takes no folio, and the kernel's own loop takes every one. */
SEC("struct_ops/list")
void BPF_PROG(list_null, struct bpf_reclaim_list *list)
{
}

SEC(".struct_ops.link")
struct bpf_reclaim_ops reclaim_null = {
	.list = (void *)list_null,
};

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
