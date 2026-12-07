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
extern void bpf_reclaim_prepare_enqueue(void *frame) __ksym;
extern __u32 bpf_reclaim_prepare_all(struct bpf_reclaim_list *list) __ksym;
extern void bpf_reclaim_join_enqueue(void *frame) __ksym;
extern void bpf_reclaim_finish(struct folio *folio) __ksym;
extern void bpf_reclaim_keep(struct folio *folio, __u32 how) __ksym;
extern __u32 bpf_reclaim_write(struct folio *folio) __ksym;
extern __u32 bpf_reclaim_nr_pages(struct folio *folio) __ksym;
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
extern void *bpf_coro_frame_alloc_scan(__u64 size, struct bpf_reclaim_scan *scan) __ksym;
extern bool bpf_reclaim_scan_enqueue(void *frame, struct bpf_reclaim_scan *scan,
				     __u32 key) __ksym;
extern struct bpf_reclaim_scan_cont *bpf_reclaim_scan_dequeue(__u32 key) __ksym;
extern void bpf_reclaim_scan_drop(struct bpf_reclaim_scan_cont *cont) __ksym;
extern struct mem_cgroup *bpf_get_root_mem_cgroup(void) __ksym;
extern void bpf_put_mem_cgroup(struct mem_cgroup *memcg) __ksym;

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

/* A continuation that gives the folio to the kernel. */
static __noinline __used void resume_finish(void *frame)
{
	__u64 *f = frame;

	bpf_reclaim_finish((struct folio *)f[2]);
}

/* The destroy function of every frame. */
static __noinline __used void destroy(void *frame)
{
	__u64 *f = frame;

	bpf_reclaim_finish((struct folio *)f[2]);
}

/* A frame of the folio with the functions @resume and destroy(), or NULL. */
#define FRAME(folio, size, resume)					\
	({								\
		__u64 *__f = bpf_coro_frame_alloc_folio(size, folio);	\
									\
		if (__f) {						\
			__f[0] = (__u64)(resume);			\
			__f[1] = (__u64)destroy;			\
			__f[2] = (__u64)(folio);			\
		}							\
		__f;							\
	})

/* A continuation that writes. It may sleep. */
static __noinline __used void resume_write(void *frame)
{
	__u64 *f = frame;
	struct folio *folio = (struct folio *)f[2];

	sum += bpf_reclaim_write(folio);
	bpf_reclaim_finish(folio);
}

/*
 * The batch of the list. Each folio waits in the queue "prepare", and
 * bpf_reclaim_prepare_all() prepares the folios that wait with one flush for all. Then it
 * resumes each folio that has a write to do, and the continuation writes.
 */
SEC("struct_ops.s/list")
void BPF_PROG(ok_batch, struct bpf_reclaim_list *list)
{
	struct folio *folio;
	__u64 *f;
	int i;

	bpf_for(i, 0, BPF_RECLAIM_LIST_MAX) {
		folio = bpf_reclaim_next(list);
		if (!folio)
			break;
		f = FRAME(folio, 24, resume_write);
		if (!f) {
			bpf_reclaim_finish(folio);
			continue;
		}
		bpf_reclaim_prepare_enqueue(f);
		if ((i + 1) % 64 == 0)
			bpf_reclaim_prepare_all(list);
	}
	bpf_reclaim_prepare_all(list);
}
CASE(case_ok_batch, ok_batch);

/* The largest frame that a folio hosts. */
SEC("struct_ops/list")
void BPF_PROG(ok_room, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);
	__u64 *f;

	if (!folio)
		return;
	f = FRAME(folio, 192, resume_finish);
	if (f) {
		bpf_reclaim_prepare_enqueue(f);
		return;
	}
	bpf_reclaim_finish(folio);
}
CASE(case_ok_room, ok_room);

/* A frame that does not fit in the slot of a folio. */
SEC("struct_ops/list")
void BPF_PROG(frame_fat, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);
	__u64 *f;

	if (!folio)
		return;
	f = FRAME(folio, 200, resume_finish);
	if (f) {
		bpf_reclaim_prepare_enqueue(f);
		return;
	}
	bpf_reclaim_finish(folio);
}
CASE(case_frame_fat, frame_fat);

/* bpf_reclaim_prepare_enqueue() is an edge from "isolated", and the folio is at "prepared". */
SEC("struct_ops.s/list")
void BPF_PROG(batch_prepared, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);
	__u64 *f;

	if (!folio)
		return;
	f = FRAME(folio, 24, resume_finish);
	if (bpf_reclaim_prepare(folio) && f) {
		bpf_reclaim_prepare_enqueue(f);
		return;
	}
	bpf_reclaim_finish(folio);
}
CASE(case_batch_prepared, batch_prepared);

/* The frame took the folio, and the code ends it. */
SEC("struct_ops/list")
void BPF_PROG(batch_then_end, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);
	__u64 *f;

	if (!folio)
		return;
	f = FRAME(folio, 24, resume_finish);
	if (!f) {
		bpf_reclaim_finish(folio);
		return;
	}
	bpf_reclaim_prepare_enqueue(f);
	bpf_reclaim_finish(folio);
}
CASE(case_batch_then_end, batch_then_end);

/* The kfunc does not decline: the frame has the folio, and the code returns without it. */
SEC("struct_ops/list")
void BPF_PROG(ok_batch_taken, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);
	__u64 *f;

	if (!folio)
		return;
	f = FRAME(folio, 24, resume_finish);
	if (!f) {
		bpf_reclaim_finish(folio);
		return;
	}
	bpf_reclaim_prepare_enqueue(f);
}
CASE(case_ok_batch_taken, ok_batch_taken);

/* The kernel runs the destroy function of a folio that it takes back, so the frame has one. */
SEC("struct_ops/list")
void BPF_PROG(batch_no_destroy, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);
	__u64 *f;

	if (!folio)
		return;
	f = bpf_coro_frame_alloc_folio(24, folio);
	if (!f) {
		bpf_reclaim_finish(folio);
		return;
	}
	f[0] = (__u64)resume_finish;
	f[2] = (__u64)folio;
	bpf_reclaim_prepare_enqueue(f);
}
CASE(case_batch_no_destroy, batch_no_destroy);

/* The destroy function ends the folio, like the continuation. */
static __noinline __used void destroy_leak(void *frame)
{
	__u64 *f = frame;

	sum += bpf_reclaim_nr_pages((struct folio *)f[2]);
}

SEC("struct_ops/list")
void BPF_PROG(batch_destroy_leak, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);
	__u64 *f;

	if (!folio)
		return;
	f = bpf_coro_frame_alloc_folio(24, folio);
	if (!f) {
		bpf_reclaim_finish(folio);
		return;
	}
	f[0] = (__u64)resume_finish;
	f[1] = (__u64)destroy_leak;
	f[2] = (__u64)folio;
	bpf_reclaim_prepare_enqueue(f);
}
CASE(case_batch_destroy_leak, batch_destroy_leak);

/* The destroy function does not sleep, so it does not write. */
static __noinline __used void destroy_writes(void *frame)
{
	__u64 *f = frame;
	struct folio *folio = (struct folio *)f[2];

	if (bpf_reclaim_prepare(folio))
		sum += bpf_reclaim_write(folio);
	bpf_reclaim_finish(folio);
}

SEC("struct_ops.s/list")
void BPF_PROG(batch_destroy_writes, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);
	__u64 *f;

	if (!folio)
		return;
	f = bpf_coro_frame_alloc_folio(24, folio);
	if (!f) {
		bpf_reclaim_finish(folio);
		return;
	}
	f[0] = (__u64)resume_finish;
	f[1] = (__u64)destroy_writes;
	f[2] = (__u64)folio;
	bpf_reclaim_prepare_enqueue(f);
}
CASE(case_batch_destroy_writes, batch_destroy_writes);

/* The continuation is at "prepared", where there is nothing to prepare. */
static __noinline __used void resume_prepare(void *frame)
{
	__u64 *f = frame;
	struct folio *folio = (struct folio *)f[2];

	bpf_reclaim_prepare(folio);
	bpf_reclaim_finish(folio);
}

SEC("struct_ops/list")
void BPF_PROG(cont_prepares, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);
	__u64 *f;

	if (!folio)
		return;
	f = FRAME(folio, 24, resume_prepare);
	if (f) {
		bpf_reclaim_prepare_enqueue(f);
		return;
	}
	bpf_reclaim_finish(folio);
}
CASE(case_cont_prepares, cont_prepares);

/* The continuation returns with the folio. */
static __noinline __used void resume_leak(void *frame)
{
	__u64 *f = frame;

	sum += bpf_reclaim_nr_pages((struct folio *)f[2]);
}

SEC("struct_ops/list")
void BPF_PROG(cont_leak, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);
	__u64 *f;

	if (!folio)
		return;
	f = FRAME(folio, 24, resume_leak);
	if (f) {
		bpf_reclaim_prepare_enqueue(f);
		return;
	}
	bpf_reclaim_finish(folio);
}
CASE(case_cont_leak, cont_leak);

/*
 * The queue "exec". A folio goes to the executors at "prepared", from the scanning task. Its
 * continuation runs in an executor, where it writes and ends the folio.
 */
SEC("struct_ops.s/list")
void BPF_PROG(ok_enqueue, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);
	__u64 *f;

	if (!folio)
		return;
	f = FRAME(folio, 24, resume_write);
	if (bpf_reclaim_prepare(folio) && f && bpf_reclaim_enqueue(f, 0))
		return;
	bpf_reclaim_finish(folio);
}
CASE(case_ok_enqueue, ok_enqueue);

/* After the batch is prepared, from the continuation in the scanning task. */
static __noinline __used void resume_enqueue(void *frame)
{
	__u64 *f = frame;

	f[0] = (__u64)resume_write;
	if (bpf_reclaim_enqueue(frame, 0))
		return;
	bpf_reclaim_finish((struct folio *)f[2]);
}

SEC("struct_ops.s/list")
void BPF_PROG(ok_batch_enqueue, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);
	__u64 *f;

	if (!folio)
		return;
	f = FRAME(folio, 24, resume_enqueue);
	if (!f) {
		bpf_reclaim_finish(folio);
		return;
	}
	bpf_reclaim_prepare_enqueue(f);
	bpf_reclaim_prepare_all(list);
}
CASE(case_ok_batch_enqueue, ok_batch_enqueue);

/* The folio goes to the executors once the scanning task has prepared it. */
SEC("struct_ops.s/list")
void BPF_PROG(enqueue_isolated, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);
	__u64 *f;

	if (!folio)
		return;
	f = FRAME(folio, 24, resume_write);
	if (f && bpf_reclaim_enqueue(f, 0))
		return;
	bpf_reclaim_finish(folio);
}
CASE(case_enqueue_isolated, enqueue_isolated);

/* An executor does not give the folio to another one: only the scanning task does. */
SEC("struct_ops.s/list")
void BPF_PROG(enqueue_again, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);
	__u64 *f;

	if (!folio)
		return;
	f = FRAME(folio, 24, resume_enqueue);
	if (bpf_reclaim_prepare(folio) && f && bpf_reclaim_enqueue(f, 0))
		return;
	bpf_reclaim_finish(folio);
}
CASE(case_enqueue_again, enqueue_again);

/* The continuation in the executor returns with the folio. */
SEC("struct_ops.s/list")
void BPF_PROG(exec_cont_leak, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);
	__u64 *f;

	if (!folio)
		return;
	f = FRAME(folio, 24, resume_leak);
	if (bpf_reclaim_prepare(folio) && f && bpf_reclaim_enqueue(f, 0))
		return;
	bpf_reclaim_finish(folio);
}
CASE(case_exec_cont_leak, exec_cont_leak);

/* The destroy function of a frame that waits in "exec" does not sleep, so it does not write. */
static __noinline __used void destroy_prepared_writes(void *frame)
{
	__u64 *f = frame;
	struct folio *folio = (struct folio *)f[2];

	sum += bpf_reclaim_write(folio);
	bpf_reclaim_finish(folio);
}

SEC("struct_ops.s/list")
void BPF_PROG(exec_destroy_writes, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);
	__u64 *f;

	if (!folio)
		return;
	f = bpf_coro_frame_alloc_folio(24, folio);
	if (bpf_reclaim_prepare(folio) && f) {
		f[0] = (__u64)resume_write;
		f[1] = (__u64)destroy_prepared_writes;
		f[2] = (__u64)folio;
		if (bpf_reclaim_enqueue(f, 0))
			return;
	}
	bpf_reclaim_finish(folio);
}
CASE(case_exec_destroy_writes, exec_destroy_writes);

/* The scanning task does not serve the queue. */
SEC("struct_ops.s/list")
void BPF_PROG(dequeue_in_list, struct bpf_reclaim_list *list)
{
	struct bpf_reclaim_cont *cont = bpf_reclaim_dequeue(0);

	if (cont)
		bpf_reclaim_drop(cont);
}
CASE(case_dequeue_in_list, dequeue_in_list);

/*
 * The queue "finish". The executor writes the folio, and the scan ends it at its join, in the
 * scanning task.
 */
static __noinline __used void resume_write_join(void *frame)
{
	__u64 *f = frame;

	sum += bpf_reclaim_write((struct folio *)f[2]);
	f[0] = (__u64)resume_finish;
	bpf_reclaim_join_enqueue(frame);
}

SEC("struct_ops.s/list")
void BPF_PROG(ok_join, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);
	__u64 *f;

	if (!folio)
		return;
	f = FRAME(folio, 24, resume_write_join);
	if (bpf_reclaim_prepare(folio) && f && bpf_reclaim_enqueue(f, 0))
		return;
	bpf_reclaim_finish(folio);
}
CASE(case_ok_join, ok_join);

/* bpf_reclaim_join_enqueue() is an edge from "written", and the folio is at "prepared". */
SEC("struct_ops.s/list")
void BPF_PROG(join_prepared, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);
	__u64 *f;

	if (!folio)
		return;
	f = FRAME(folio, 24, resume_finish);
	if (bpf_reclaim_prepare(folio) && f) {
		bpf_reclaim_join_enqueue(f);
		return;
	}
	bpf_reclaim_finish(folio);
}
CASE(case_join_prepared, join_prepared);

/*
 * A list() that leaves every folio to the kernel. The map takes the values below at the
 * attachment, past the verifier.
 */
SEC("struct_ops/list")
void BPF_PROG(native, struct bpf_reclaim_list *list)
{
}
/* A staged batch above BPF_RECLAIM_LIST_MAX. */
CASE(case_batch, native, .batch = 1025);

/*
 * The path "reclaim_scan": programs that are no member of a struct_ops. A program makes a
 * request for the root memcg, which is never run with a number of pages of 0.
 */
static __always_inline struct bpf_reclaim_scan *request(void)
{
	struct mem_cgroup *memcg = bpf_get_root_mem_cgroup();
	struct bpf_reclaim_scan *scan;

	if (!memcg)
		return NULL;
	scan = bpf_reclaim_request(memcg, 0, -1, 0);
	bpf_put_mem_cgroup(memcg);
	return scan;
}

/* The whole path. */
SEC("?syscall")
int ok_scan(void *ctx)
{
	struct bpf_reclaim_scan *scan = request();

	if (!scan)
		return 1;
	if (bpf_reclaim_scan_run(scan))
		sum += scan->nr_reclaimed;
	bpf_reclaim_scan_done(scan);
	return 0;
}

/* The program returns with the request. */
SEC("?syscall")
int scan_leak(void *ctx)
{
	struct bpf_reclaim_scan *scan = request();

	if (!scan)
		return 1;
	bpf_reclaim_scan_run(scan);
	return 0;
}

/* A request is scanned once. */
SEC("?syscall")
int scan_twice(void *ctx)
{
	struct bpf_reclaim_scan *scan = request();

	if (!scan)
		return 1;
	if (bpf_reclaim_scan_run(scan))
		bpf_reclaim_scan_run(scan);
	bpf_reclaim_scan_done(scan);
	return 0;
}

/* It reads the request after the end. */
SEC("?syscall")
int scan_read_after(void *ctx)
{
	struct bpf_reclaim_scan *scan = request();

	if (!scan)
		return 1;
	bpf_reclaim_scan_done(scan);
	sum += scan->nr_reclaimed;
	return 0;
}

/* The kernel writes the request. A program does not. */
SEC("?syscall")
int scan_stores(void *ctx)
{
	struct bpf_reclaim_scan *scan = request();

	if (!scan)
		return 1;
	scan->list = 512;
	bpf_reclaim_scan_done(scan);
	return 0;
}

/* The scan sleeps, and this program may not. */
SEC("?tc")
int scan_no_sleep(void *ctx)
{
	struct bpf_reclaim_scan *scan = request();

	if (!scan)
		return 1;
	bpf_reclaim_scan_done(scan);
	return 0;
}

/* Only list() walks a list: a program that is no member has none. */
SEC("?syscall")
int next_in_syscall(void *ctx)
{
	struct folio *folio = bpf_reclaim_next(NULL);

	if (folio)
		bpf_reclaim_finish(folio);
	return 0;
}

/* An executor: a round, in which it takes a continuation out and gives it back. */
SEC("?syscall")
__coro_prog(owner)
int ok_executor(void *ctx)
{
	struct bpf_reclaim_round *round = bpf_reclaim_round_begin();
	struct bpf_reclaim_cont *cont;

	if (!round)
		return 1;
	cont = bpf_reclaim_dequeue(0);
	if (cont)
		bpf_reclaim_drop(cont);
	bpf_reclaim_round_end(round);
	return 0;
}

/*
 * A program that takes continuations out is bound to the program whose continuations they
 * are, or the queue has nothing for it and it is not loaded. A case is loaded alone, with no
 * list() or scan() beside it. So such a case is bound to this program, which stands for
 * them and is loaded with every case.
 */
SEC("syscall")
int owner(void *ctx)
{
	return 0;
}

/* The program returns with a continuation that it neither called nor gave back. */
SEC("?syscall")
int exec_leak(void *ctx)
{
	bpf_reclaim_dequeue(0);
	return 0;
}

/* The end of a round may sleep, and a program does not sleep with a continuation. */
SEC("?syscall")
int round_end_in_hand(void *ctx)
{
	struct bpf_reclaim_round *round = bpf_reclaim_round_begin();
	struct bpf_reclaim_cont *cont;

	if (!round)
		return 1;
	cont = bpf_reclaim_dequeue(0);
	bpf_reclaim_round_end(round);
	if (cont)
		bpf_reclaim_drop(cont);
	return 0;
}

/* The program returns in its round. */
SEC("?syscall")
int round_leak(void *ctx)
{
	struct bpf_reclaim_round *round = bpf_reclaim_round_begin();

	return !round;
}

/* A round ends once. */
SEC("?syscall")
int round_twice(void *ctx)
{
	struct bpf_reclaim_round *round = bpf_reclaim_round_begin();

	if (!round)
		return 1;
	bpf_reclaim_round_end(round);
	bpf_reclaim_round_end(round);
	return 0;
}

/* A program that may not sleep does not begin a round. */
SEC("?tc")
int round_no_sleep(void *ctx)
{
	struct bpf_reclaim_round *round = bpf_reclaim_round_begin();

	if (round)
		bpf_reclaim_round_end(round);
	return 0;
}

/* The batch of a list is the scanning task's: an executor has no list to prepare. */
SEC("?syscall")
__coro_prog(owner)
int prepare_all_in_exec(void *ctx)
{
	return bpf_reclaim_prepare_all(NULL);
}

/*
 * The member scan(), which the kernel enters with a request of its own, and the workers of
 * the queue "scan". A case has native() as list(), which leaves every folio to the kernel.
 */
#define SCAN_CASE(name, fn)						\
	SEC(".struct_ops.link")						\
	struct bpf_reclaim_ops name = {					\
		.list = (void *)native, .scan = (void *)fn,		\
	}

/* The continuation in a worker runs the scan and ends the request. */
static __noinline __used void scan_resume(void *frame)
{
	struct bpf_reclaim_scan *scan = (struct bpf_reclaim_scan *)((__u64 *)frame)[2];

	if (bpf_reclaim_scan_run(scan))
		sum += scan->nr_reclaimed;
	bpf_reclaim_scan_done(scan);
}

static __noinline __used void scan_destroy(void *frame)
{
	bpf_reclaim_scan_done((struct bpf_reclaim_scan *)((__u64 *)frame)[2]);
}

/* A frame of the request with the functions @resume and scan_destroy(), or NULL. */
#define SCAN_FRAME(scan, size, resume)					\
	({								\
		__u64 *__f = bpf_coro_frame_alloc_scan(size, scan);	\
									\
		if (__f) {						\
			__f[0] = (__u64)(resume);			\
			__f[1] = (__u64)scan_destroy;			\
			__f[2] = (__u64)(scan);				\
		}							\
		__f;							\
	})

/* scan() gives the request to a worker, or runs its scan itself. */
SEC("struct_ops.s/scan")
void BPF_PROG(ok_scan_queue, struct bpf_reclaim_scan *scan)
{
	__u64 *f = SCAN_FRAME(scan, 24, scan_resume);

	if (f && bpf_reclaim_scan_enqueue(f, scan, 0))
		return;
	bpf_reclaim_scan_run(scan);
	bpf_reclaim_scan_done(scan);
}
SCAN_CASE(case_ok_scan_queue, ok_scan_queue);

/* A scan() that may not sleep gives the request away or hands it back. */
SEC("struct_ops/scan")
void BPF_PROG(ok_scan_back, struct bpf_reclaim_scan *scan)
{
	__u64 *f = SCAN_FRAME(scan, 24, scan_resume);

	if (f && bpf_reclaim_scan_enqueue(f, scan, 0))
		return;
	bpf_reclaim_scan_done(scan);
}
SCAN_CASE(case_ok_scan_back, ok_scan_back);

/* The largest frame that a request hosts. */
SEC("struct_ops/scan")
void BPF_PROG(ok_scan_room, struct bpf_reclaim_scan *scan)
{
	__u64 *f = SCAN_FRAME(scan, 64, scan_resume);

	if (f && bpf_reclaim_scan_enqueue(f, scan, 0))
		return;
	bpf_reclaim_scan_done(scan);
}
SCAN_CASE(case_ok_scan_room, ok_scan_room);

/* And one that is larger. */
SEC("struct_ops/scan")
void BPF_PROG(scan_frame_fat, struct bpf_reclaim_scan *scan)
{
	__u64 *f = SCAN_FRAME(scan, 72, scan_resume);

	if (f && bpf_reclaim_scan_enqueue(f, scan, 0))
		return;
	bpf_reclaim_scan_done(scan);
}
SCAN_CASE(case_scan_frame_fat, scan_frame_fat);

/* The scan sleeps, and this scan() may not. */
SEC("struct_ops/scan")
void BPF_PROG(scan_run_no_sleep, struct bpf_reclaim_scan *scan)
{
	bpf_reclaim_scan_run(scan);
	bpf_reclaim_scan_done(scan);
}
SCAN_CASE(case_scan_run_no_sleep, scan_run_no_sleep);

/* scan() returns with the request: it neither ended it nor gave it away. */
SEC("struct_ops.s/scan")
void BPF_PROG(scan_member_leak, struct bpf_reclaim_scan *scan)
{
	bpf_reclaim_scan_run(scan);
}
SCAN_CASE(case_scan_member_leak, scan_member_leak);

/* A request goes to the workers before its scan, not after it. */
SEC("struct_ops.s/scan")
void BPF_PROG(scan_enqueue_scanned, struct bpf_reclaim_scan *scan)
{
	__u64 *f = SCAN_FRAME(scan, 24, scan_resume);

	if (bpf_reclaim_scan_run(scan) && f && bpf_reclaim_scan_enqueue(f, scan, 0))
		return;
	bpf_reclaim_scan_done(scan);
}
SCAN_CASE(case_scan_enqueue_scanned, scan_enqueue_scanned);

/* scan() does not serve the queue. */
SEC("struct_ops.s/scan")
void BPF_PROG(scan_dequeue_in_scan, struct bpf_reclaim_scan *scan)
{
	struct bpf_reclaim_scan_cont *cont = bpf_reclaim_scan_dequeue(0);

	if (cont)
		bpf_reclaim_scan_drop(cont);
	bpf_reclaim_scan_done(scan);
}
SCAN_CASE(case_scan_dequeue_in_scan, scan_dequeue_in_scan);

/* A member of the struct_ops makes no request of its own. */
SEC("struct_ops.s/scan")
void BPF_PROG(scan_request_in_scan, struct bpf_reclaim_scan *scan)
{
	struct bpf_reclaim_scan *mine = request();

	if (mine)
		bpf_reclaim_scan_done(mine);
	bpf_reclaim_scan_done(scan);
}
SCAN_CASE(case_scan_request_in_scan, scan_request_in_scan);

/* The continuation in the worker returns with the request. */
static __noinline __used void scan_resume_leak(void *frame)
{
	struct bpf_reclaim_scan *scan = (struct bpf_reclaim_scan *)((__u64 *)frame)[2];

	bpf_reclaim_scan_run(scan);
}

SEC("struct_ops.s/scan")
void BPF_PROG(scan_cont_leak, struct bpf_reclaim_scan *scan)
{
	__u64 *f = SCAN_FRAME(scan, 24, scan_resume_leak);

	if (f && bpf_reclaim_scan_enqueue(f, scan, 0))
		return;
	bpf_reclaim_scan_done(scan);
}
SCAN_CASE(case_scan_cont_leak, scan_cont_leak);

/* The destroy function of a request does not sleep, so it runs no scan. */
static __noinline __used void scan_destroy_runs(void *frame)
{
	struct bpf_reclaim_scan *scan = (struct bpf_reclaim_scan *)((__u64 *)frame)[2];

	bpf_reclaim_scan_run(scan);
	bpf_reclaim_scan_done(scan);
}

SEC("struct_ops.s/scan")
void BPF_PROG(scan_destroy_scans, struct bpf_reclaim_scan *scan)
{
	__u64 *f = bpf_coro_frame_alloc_scan(24, scan);

	if (f) {
		f[0] = (__u64)scan_resume;
		f[1] = (__u64)scan_destroy_runs;
		f[2] = (__u64)scan;
		if (bpf_reclaim_scan_enqueue(f, scan, 0))
			return;
	}
	bpf_reclaim_scan_done(scan);
}
SCAN_CASE(case_scan_destroy_scans, scan_destroy_scans);

/* The code of a folio ends its folio, not a request. */
SEC("struct_ops/list")
void BPF_PROG(folio_scan_done, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);

	if (folio)
		bpf_reclaim_scan_done((struct bpf_reclaim_scan *)folio);
}
CASE(case_folio_scan_done, folio_scan_done);

/* A worker: it takes a continuation out and gives it back. */
SEC("?syscall")
__coro_prog(owner)
int ok_worker(void *ctx)
{
	struct bpf_reclaim_scan_cont *cont = bpf_reclaim_scan_dequeue(0);

	if (cont)
		bpf_reclaim_scan_drop(cont);
	return 0;
}

/* The worker returns with a continuation that it neither called nor gave back. */
SEC("?syscall")
int worker_leak(void *ctx)
{
	bpf_reclaim_scan_dequeue(0);
	return 0;
}

/* A program does not sleep with a continuation: here in a request of its own. */
SEC("?syscall")
int worker_sleeps(void *ctx)
{
	struct bpf_reclaim_scan_cont *cont = bpf_reclaim_scan_dequeue(0);
	struct bpf_reclaim_scan *scan = request();

	if (scan)
		bpf_reclaim_scan_done(scan);
	if (cont)
		bpf_reclaim_scan_drop(cont);
	return 0;
}

/* A program gives a request of its own to the workers. */
SEC("?syscall")
int ok_post(void *ctx)
{
	struct bpf_reclaim_scan *scan = request();
	__u64 *f;

	if (!scan)
		return 1;
	f = SCAN_FRAME(scan, 24, scan_resume);
	if (f && bpf_reclaim_scan_enqueue(f, scan, 0))
		return 0;
	bpf_reclaim_scan_done(scan);
	return 2;
}
