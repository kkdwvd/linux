// SPDX-License-Identifier: GPL-2.0
/*
 * Extensions on the path of a folio through reclaim that the verifier rejects, and a few that
 * it accepts. The path is the computation graph "reclaim_folio" of mm/bpf_reclaim_graph.h.
 *
 * Each case is a struct_ops map of its own. prog_tests/reclaim_ext.c loads one map at a time
 * and has the message that it expects.
 *
 * list() gets the list that a scan took off the LRU. Most cases take the first folio of the
 * list and no more: the kernel takes every folio that list() leaves on the list.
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
extern __u32 bpf_reclaim_nr_pages(struct folio *folio) __ksym;

char _license[] SEC("license") = "GPL";

/* Mirrors linux/bpf_reclaim.h. */
#define BPF_RECLAIM_LIST_MAX 1024

__u64 sum;

#define CASE(name, fn, ...)						\
	SEC(".struct_ops.link")						\
	struct bpf_reclaim_ops name = {					\
		.list = (void *)fn, __VA_ARGS__				\
	}

/* The whole path in the scanning task, for each folio of the list, with a flush of its own. */
SEC("struct_ops.s/list")
void BPF_PROG(ok_path, struct bpf_reclaim_list *list)
{
	struct folio *folio;
	int i;

	bpf_for(i, 0, BPF_RECLAIM_LIST_MAX) {
		folio = bpf_reclaim_next(list);
		if (!folio)
			break;
		if (bpf_reclaim_prepare(folio))
			sum += bpf_reclaim_write(folio);
		sum += bpf_reclaim_nr_pages(folio);
		bpf_reclaim_finish(folio);
	}
}
CASE(case_ok_path, ok_path);

/* A folio can be kept at every node. A folio that the kernel did not prepare goes back to it. */
SEC("struct_ops.s/list")
void BPF_PROG(ok_keep, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);

	if (!folio)
		return;
	if (list->why == 1) {
		bpf_reclaim_keep(folio, BPF_RECLAIM_KEEP);
		return;
	}
	if (!bpf_reclaim_prepare(folio)) {
		bpf_reclaim_finish(folio);
		return;
	}
	if (list->why == 2) {
		bpf_reclaim_keep(folio, BPF_RECLAIM_ACTIVATE);
		return;
	}
	bpf_reclaim_write(folio);
	bpf_reclaim_keep(folio, BPF_RECLAIM_KEEP);
}
CASE(case_ok_keep, ok_keep);

/* Code that throws at each node. The landing pad ends the folio with bpf_reclaim_finish(). */
SEC("struct_ops.s/list")
void BPF_PROG(ok_throw, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);

	if (!folio)
		return;
	if (list->why == 1)
		bpf_throw(0);
	if (!bpf_reclaim_prepare(folio)) {
		bpf_reclaim_finish(folio);
		return;
	}
	if (list->why == 2)
		bpf_throw(0);
	bpf_reclaim_write(folio);
	bpf_throw(0);
}
CASE(case_ok_throw, ok_throw);

/* The code returns with the folio. */
SEC("struct_ops/list")
void BPF_PROG(leak, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);

	if (folio)
		sum += folio->flags.f;
}
CASE(case_leak, leak);

/* The loop leaves with a folio that it did not end. */
SEC("struct_ops/list")
void BPF_PROG(next_leak, struct bpf_reclaim_list *list)
{
	struct folio *folio;
	int i;

	bpf_for(i, 0, BPF_RECLAIM_LIST_MAX) {
		folio = bpf_reclaim_next(list);
		if (!folio)
			break;
		if (bpf_reclaim_nr_pages(folio) > 1)
			break;
		bpf_reclaim_finish(folio);
	}
}
CASE(case_next_leak, next_leak);

/* It returns with the folio at "prepared". */
SEC("struct_ops.s/list")
void BPF_PROG(leak_prepared, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);

	if (folio && !bpf_reclaim_prepare(folio))
		bpf_reclaim_finish(folio);
}
CASE(case_leak_prepared, leak_prepared);

/* It ends the folio twice. */
SEC("struct_ops/list")
void BPF_PROG(twice, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);

	if (!folio)
		return;
	bpf_reclaim_finish(folio);
	bpf_reclaim_finish(folio);
}
CASE(case_twice, twice);

/* It keeps a folio that it has given to the kernel. */
SEC("struct_ops/list")
void BPF_PROG(keep_after, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);

	if (!folio)
		return;
	bpf_reclaim_finish(folio);
	bpf_reclaim_keep(folio, BPF_RECLAIM_KEEP);
}
CASE(case_keep_after, keep_after);

/* It reads the folio after the end. */
SEC("struct_ops/list")
void BPF_PROG(read_after, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);

	if (!folio)
		return;
	bpf_reclaim_finish(folio);
	sum += folio->flags.f;
}
CASE(case_read_after, read_after);

/* It asks about the folio after the end. */
SEC("struct_ops/list")
void BPF_PROG(ask_after, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);

	if (!folio)
		return;
	bpf_reclaim_finish(folio);
	sum += bpf_reclaim_nr_pages(folio);
}
CASE(case_ask_after, ask_after);

/* It writes to the folio. */
SEC("struct_ops/list")
void BPF_PROG(stores, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);

	if (!folio)
		return;
	folio->flags.f = 0;
	bpf_reclaim_finish(folio);
}
CASE(case_stores, stores);

/* bpf_reclaim_write() is an edge from "prepared", and the folio is at "isolated". */
SEC("struct_ops.s/list")
void BPF_PROG(write_isolated, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);

	if (!folio)
		return;
	bpf_reclaim_write(folio);
	bpf_reclaim_finish(folio);
}
CASE(case_write_isolated, write_isolated);

/* bpf_reclaim_prepare() may decline, and the folio is still at "isolated" then. */
SEC("struct_ops.s/list")
void BPF_PROG(write_declined, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);

	if (!folio)
		return;
	bpf_reclaim_prepare(folio);
	bpf_reclaim_write(folio);
	bpf_reclaim_finish(folio);
}
CASE(case_write_declined, write_declined);

/* The folio is written once. */
SEC("struct_ops.s/list")
void BPF_PROG(write_twice, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);

	if (!folio)
		return;
	if (bpf_reclaim_prepare(folio)) {
		bpf_reclaim_write(folio);
		bpf_reclaim_write(folio);
	}
	bpf_reclaim_finish(folio);
}
CASE(case_write_twice, write_twice);

/* bpf_reclaim_prepare() is an edge from "isolated", and the folio is at "prepared". */
SEC("struct_ops.s/list")
void BPF_PROG(prepare_twice, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);

	if (!folio)
		return;
	if (bpf_reclaim_prepare(folio))
		bpf_reclaim_prepare(folio);
	bpf_reclaim_finish(folio);
}
CASE(case_prepare_twice, prepare_twice);

/* And not from "written". */
SEC("struct_ops.s/list")
void BPF_PROG(prepare_written, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);

	if (!folio)
		return;
	if (bpf_reclaim_prepare(folio)) {
		bpf_reclaim_write(folio);
		bpf_reclaim_prepare(folio);
	}
	bpf_reclaim_finish(folio);
}
CASE(case_prepare_written, prepare_written);

/* The folio is at "prepared" on one way and at "isolated" on the other. */
SEC("struct_ops.s/list")
void BPF_PROG(write_maybe, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);

	if (!folio)
		return;
	if (list->why && !bpf_reclaim_prepare(folio)) {
		bpf_reclaim_finish(folio);
		return;
	}
	bpf_reclaim_write(folio);
	bpf_reclaim_finish(folio);
}
CASE(case_write_maybe, write_maybe);

/* The write sleeps, and this member may not. */
SEC("struct_ops/list")
void BPF_PROG(write_no_sleep, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);

	if (!folio)
		return;
	if (bpf_reclaim_prepare(folio))
		bpf_reclaim_write(folio);
	bpf_reclaim_finish(folio);
}
CASE(case_write_no_sleep, write_no_sleep);

/* Only list() walks a list: a program that is no member has none. */
SEC("?syscall")
int next_in_syscall(void *ctx)
{
	struct folio *folio = bpf_reclaim_next(NULL);

	if (folio)
		bpf_reclaim_finish(folio);
	return 0;
}
