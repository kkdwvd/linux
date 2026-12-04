// SPDX-License-Identifier: GPL-2.0
/*
 * Extensions on the path of a folio through reclaim, see mm/bpf_reclaim_graph.h. Each one
 * decides for the folios of one cgroup, and counts what came. See prog_tests/reclaim_ext.c.
 */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"

extern void bpf_reclaim_finish(struct folio *folio) __ksym;
extern void bpf_reclaim_keep(struct folio *folio, __u32 how) __ksym;
extern void bpf_reclaim_flush(struct folio *folio) __ksym;
extern __u32 bpf_reclaim_write(struct folio *folio) __ksym;
extern __u64 bpf_reclaim_cgroup_id(struct folio *folio) __ksym;
extern __u32 bpf_reclaim_nr_pages(struct folio *folio) __ksym;
extern __u64 bpf_reclaim_stat(__u32 item) __ksym;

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
	return 0;
}
