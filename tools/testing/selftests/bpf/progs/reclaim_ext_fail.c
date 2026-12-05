// SPDX-License-Identifier: GPL-2.0
/*
 * Extensions on the path of a folio through reclaim that the verifier rejects, and a few that
 * it accepts. The path is the computation graph "reclaim_folio" of mm/bpf_reclaim_graph.h.
 *
 * Each case is a struct_ops map of its own. prog_tests/reclaim_ext.c loads one map at a time
 * and has the message that it expects.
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
extern __u32 bpf_reclaim_nr_pages(struct folio *folio) __ksym;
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
extern void *bpf_coro_frame_alloc_scan(__u64 size, struct bpf_reclaim_scan *scan) __ksym;
extern bool bpf_reclaim_scan_enqueue(void *frame, struct bpf_reclaim_scan *scan,
				     __u32 key) __ksym;
extern struct bpf_reclaim_scan_cont *bpf_reclaim_scan_dequeue(__u32 key) __ksym;
extern void bpf_reclaim_scan_drop(struct bpf_reclaim_scan_cont *cont) __ksym;
extern struct mem_cgroup *bpf_get_root_mem_cgroup(void) __ksym;
extern void bpf_put_mem_cgroup(struct mem_cgroup *memcg) __ksym;

char _license[] SEC("license") = "GPL";

__u64 sum;

#define CASE(name, fn, ...)						\
	SEC(".struct_ops.link")						\
	struct bpf_reclaim_ops name = {					\
		.folio = (void *)fn, __VA_ARGS__			\
	}

/* The whole path in the scanning task. */
SEC("struct_ops.s/folio")
void BPF_PROG(ok_path, struct folio *folio, __u32 why)
{
	bpf_reclaim_flush(folio);
	sum += bpf_reclaim_write(folio);
	sum += bpf_reclaim_nr_pages(folio);
	bpf_reclaim_finish(folio);
}
CASE(case_ok_path, ok_path);

/* A folio can be kept at every node. */
SEC("struct_ops.s/folio")
void BPF_PROG(ok_keep, struct folio *folio, __u32 why)
{
	if (why == 1) {
		bpf_reclaim_keep(folio, BPF_RECLAIM_KEEP);
		return;
	}
	bpf_reclaim_flush(folio);
	if (why == 2) {
		bpf_reclaim_keep(folio, BPF_RECLAIM_ACTIVATE);
		return;
	}
	bpf_reclaim_write(folio);
	bpf_reclaim_keep(folio, BPF_RECLAIM_KEEP);
}
CASE(case_ok_keep, ok_keep);

/* Code that throws at each node. The landing pad ends the folio with bpf_reclaim_finish(). */
SEC("struct_ops.s/folio")
void BPF_PROG(ok_throw, struct folio *folio, __u32 why)
{
	if (why == 1)
		bpf_throw(0);
	bpf_reclaim_flush(folio);
	if (why == 2)
		bpf_throw(0);
	bpf_reclaim_write(folio);
	bpf_throw(0);
}
CASE(case_ok_throw, ok_throw);

/* The code returns with the folio. */
SEC("struct_ops/folio")
void BPF_PROG(leak, struct folio *folio, __u32 why)
{
	sum += folio->flags.f;
}
CASE(case_leak, leak);

/* It returns with the folio at "ready". */
SEC("struct_ops/folio")
void BPF_PROG(leak_ready, struct folio *folio, __u32 why)
{
	bpf_reclaim_flush(folio);
}
CASE(case_leak_ready, leak_ready);

/* It ends the folio twice. */
SEC("struct_ops/folio")
void BPF_PROG(twice, struct folio *folio, __u32 why)
{
	bpf_reclaim_finish(folio);
	bpf_reclaim_finish(folio);
}
CASE(case_twice, twice);

/* It keeps a folio that it has given to the kernel. */
SEC("struct_ops/folio")
void BPF_PROG(keep_after, struct folio *folio, __u32 why)
{
	bpf_reclaim_finish(folio);
	bpf_reclaim_keep(folio, BPF_RECLAIM_KEEP);
}
CASE(case_keep_after, keep_after);

/* It reads the folio after the end. */
SEC("struct_ops/folio")
void BPF_PROG(read_after, struct folio *folio, __u32 why)
{
	bpf_reclaim_finish(folio);
	sum += folio->flags.f;
}
CASE(case_read_after, read_after);

/* It asks about the folio after the end. */
SEC("struct_ops/folio")
void BPF_PROG(ask_after, struct folio *folio, __u32 why)
{
	bpf_reclaim_finish(folio);
	sum += bpf_reclaim_nr_pages(folio);
}
CASE(case_ask_after, ask_after);

/* It writes to the folio. */
SEC("struct_ops/folio")
void BPF_PROG(stores, struct folio *folio, __u32 why)
{
	folio->flags.f = 0;
	bpf_reclaim_finish(folio);
}
CASE(case_stores, stores);

/* bpf_reclaim_write() is an edge from "ready", and the folio is at "unmapped". */
SEC("struct_ops.s/folio")
void BPF_PROG(write_unmapped, struct folio *folio, __u32 why)
{
	bpf_reclaim_write(folio);
	bpf_reclaim_finish(folio);
}
CASE(case_write_unmapped, write_unmapped);

/* The folio is written once. */
SEC("struct_ops.s/folio")
void BPF_PROG(write_twice, struct folio *folio, __u32 why)
{
	bpf_reclaim_flush(folio);
	bpf_reclaim_write(folio);
	bpf_reclaim_write(folio);
	bpf_reclaim_finish(folio);
}
CASE(case_write_twice, write_twice);

/* bpf_reclaim_flush() is an edge from "unmapped", and the folio is at "ready". */
SEC("struct_ops/folio")
void BPF_PROG(flush_ready, struct folio *folio, __u32 why)
{
	bpf_reclaim_flush(folio);
	bpf_reclaim_flush(folio);
	bpf_reclaim_finish(folio);
}
CASE(case_flush_ready, flush_ready);

/* And not from "written". */
SEC("struct_ops.s/folio")
void BPF_PROG(flush_written, struct folio *folio, __u32 why)
{
	bpf_reclaim_flush(folio);
	bpf_reclaim_write(folio);
	bpf_reclaim_flush(folio);
	bpf_reclaim_finish(folio);
}
CASE(case_flush_written, flush_written);

/* The folio is at "ready" on one way and at "unmapped" on the other. */
SEC("struct_ops.s/folio")
void BPF_PROG(write_maybe, struct folio *folio, __u32 why)
{
	if (why)
		bpf_reclaim_flush(folio);
	bpf_reclaim_write(folio);
	bpf_reclaim_finish(folio);
}
CASE(case_write_maybe, write_maybe);

/* bpf_reclaim_write() sleeps, and this member may not. */
SEC("struct_ops/folio")
void BPF_PROG(write_no_sleep, struct folio *folio, __u32 why)
{
	bpf_reclaim_flush(folio);
	bpf_reclaim_write(folio);
	bpf_reclaim_finish(folio);
}
CASE(case_write_no_sleep, write_no_sleep);

/* A continuation of "gather" ends the folio at "ready". */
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

/* The frame waits for the flush of the batch, and its continuation writes. It may sleep. */
static __noinline __used void resume_write(void *frame)
{
	__u64 *f = frame;
	struct folio *folio = (struct folio *)f[2];

	sum += bpf_reclaim_write(folio);
	bpf_reclaim_finish(folio);
}

SEC("struct_ops/folio")
void BPF_PROG(ok_gather, struct folio *folio, __u32 why)
{
	__u64 *f = FRAME(folio, 24, resume_write);

	if (f) {
		bpf_reclaim_gather(f, 64);
		return;
	}
	bpf_reclaim_flush(folio);
	bpf_reclaim_finish(folio);
}
CASE(case_ok_gather, ok_gather);

/* The largest frame that a folio hosts. */
SEC("struct_ops/folio")
void BPF_PROG(ok_room, struct folio *folio, __u32 why)
{
	__u64 *f = FRAME(folio, 192, resume_finish);

	if (f) {
		bpf_reclaim_gather(f, 1);
		return;
	}
	bpf_reclaim_finish(folio);
}
CASE(case_ok_room, ok_room);

/* A frame that does not fit in the slot of a folio. */
SEC("struct_ops/folio")
void BPF_PROG(frame_fat, struct folio *folio, __u32 why)
{
	__u64 *f = FRAME(folio, 200, resume_finish);

	if (f) {
		bpf_reclaim_gather(f, 1);
		return;
	}
	bpf_reclaim_finish(folio);
}
CASE(case_frame_fat, frame_fat);

/* bpf_reclaim_gather() is an edge from "unmapped", and the folio is at "ready". */
SEC("struct_ops/folio")
void BPF_PROG(gather_ready, struct folio *folio, __u32 why)
{
	__u64 *f = FRAME(folio, 24, resume_finish);

	bpf_reclaim_flush(folio);
	if (f) {
		bpf_reclaim_gather(f, 64);
		return;
	}
	bpf_reclaim_finish(folio);
}
CASE(case_gather_ready, gather_ready);

/* The frame took the folio, and the code ends it. */
SEC("struct_ops/folio")
void BPF_PROG(gather_then_end, struct folio *folio, __u32 why)
{
	__u64 *f = FRAME(folio, 24, resume_finish);

	if (!f) {
		bpf_reclaim_finish(folio);
		return;
	}
	bpf_reclaim_gather(f, 64);
	bpf_reclaim_finish(folio);
}
CASE(case_gather_then_end, gather_then_end);

/* The kfunc does not decline: the frame has the folio, and the code returns without it. */
SEC("struct_ops/folio")
void BPF_PROG(ok_gather_taken, struct folio *folio, __u32 why)
{
	__u64 *f = FRAME(folio, 24, resume_finish);

	if (!f) {
		bpf_reclaim_finish(folio);
		return;
	}
	bpf_reclaim_gather(f, 64);
}
CASE(case_ok_gather_taken, ok_gather_taken);

/* The kernel runs the destroy function of a folio that it takes back, so the frame has one. */
SEC("struct_ops/folio")
void BPF_PROG(gather_no_destroy, struct folio *folio, __u32 why)
{
	__u64 *f = bpf_coro_frame_alloc_folio(24, folio);

	if (!f) {
		bpf_reclaim_finish(folio);
		return;
	}
	f[0] = (__u64)resume_finish;
	f[2] = (__u64)folio;
	bpf_reclaim_gather(f, 64);
}
CASE(case_gather_no_destroy, gather_no_destroy);

/* The destroy function ends the folio, like the continuation. */
static __noinline __used void destroy_leak(void *frame)
{
	__u64 *f = frame;

	sum += bpf_reclaim_nr_pages((struct folio *)f[2]);
}

SEC("struct_ops/folio")
void BPF_PROG(gather_destroy_leak, struct folio *folio, __u32 why)
{
	__u64 *f = bpf_coro_frame_alloc_folio(24, folio);

	if (!f) {
		bpf_reclaim_finish(folio);
		return;
	}
	f[0] = (__u64)resume_finish;
	f[1] = (__u64)destroy_leak;
	f[2] = (__u64)folio;
	bpf_reclaim_gather(f, 64);
}
CASE(case_gather_destroy_leak, gather_destroy_leak);

/* The destroy function does not sleep, so it does not write. */
static __noinline __used void destroy_writes(void *frame)
{
	__u64 *f = frame;
	struct folio *folio = (struct folio *)f[2];

	bpf_reclaim_flush(folio);
	sum += bpf_reclaim_write(folio);
	bpf_reclaim_finish(folio);
}

SEC("struct_ops.s/folio")
void BPF_PROG(gather_destroy_writes, struct folio *folio, __u32 why)
{
	__u64 *f = bpf_coro_frame_alloc_folio(24, folio);

	if (!f) {
		bpf_reclaim_finish(folio);
		return;
	}
	f[0] = (__u64)resume_finish;
	f[1] = (__u64)destroy_writes;
	f[2] = (__u64)folio;
	bpf_reclaim_gather(f, 64);
}
CASE(case_gather_destroy_writes, gather_destroy_writes);

/* The continuation is at "ready", where there is nothing to flush. */
static __noinline __used void resume_flush(void *frame)
{
	__u64 *f = frame;
	struct folio *folio = (struct folio *)f[2];

	bpf_reclaim_flush(folio);
	bpf_reclaim_finish(folio);
}

SEC("struct_ops/folio")
void BPF_PROG(cont_flushes, struct folio *folio, __u32 why)
{
	__u64 *f = FRAME(folio, 24, resume_flush);

	if (f) {
		bpf_reclaim_gather(f, 64);
		return;
	}
	bpf_reclaim_finish(folio);
}
CASE(case_cont_flushes, cont_flushes);

/* The continuation returns with the folio. */
static __noinline __used void resume_leak(void *frame)
{
	__u64 *f = frame;

	sum += bpf_reclaim_nr_pages((struct folio *)f[2]);
}

SEC("struct_ops/folio")
void BPF_PROG(cont_leak, struct folio *folio, __u32 why)
{
	__u64 *f = FRAME(folio, 24, resume_leak);

	if (f) {
		bpf_reclaim_gather(f, 64);
		return;
	}
	bpf_reclaim_finish(folio);
}
CASE(case_cont_leak, cont_leak);

/* Flags that do not exist. The map takes its values at the attachment, past the verifier. */
/*
 * The queue "exec". A folio goes to the executors at "ready", from the scanning task. Its
 * continuation runs in an executor, where it writes and ends the folio.
 */
SEC("struct_ops.s/folio")
void BPF_PROG(ok_enqueue, struct folio *folio, __u32 why)
{
	__u64 *f = FRAME(folio, 24, resume_write);

	bpf_reclaim_flush(folio);
	if (f && bpf_reclaim_enqueue(f, 0))
		return;
	bpf_reclaim_finish(folio);
}
CASE(case_ok_enqueue, ok_enqueue);

/* After the flush of the batch, from the continuation in the scanning task. */
static __noinline __used void resume_enqueue(void *frame)
{
	__u64 *f = frame;

	f[0] = (__u64)resume_write;
	if (bpf_reclaim_enqueue(frame, 0))
		return;
	bpf_reclaim_finish((struct folio *)f[2]);
}

SEC("struct_ops.s/folio")
void BPF_PROG(ok_gather_enqueue, struct folio *folio, __u32 why)
{
	__u64 *f = FRAME(folio, 24, resume_enqueue);

	if (f) {
		bpf_reclaim_gather(f, 64);
		return;
	}
	bpf_reclaim_finish(folio);
}
CASE(case_ok_gather_enqueue, ok_gather_enqueue);

/* The flush of the folio is pending, and only the scanning task can run it. */
SEC("struct_ops.s/folio")
void BPF_PROG(enqueue_unmapped, struct folio *folio, __u32 why)
{
	__u64 *f = FRAME(folio, 24, resume_write);

	if (f && bpf_reclaim_enqueue(f, 0))
		return;
	bpf_reclaim_finish(folio);
}
CASE(case_enqueue_unmapped, enqueue_unmapped);

/* An executor does not give the folio to another one: only the scanning task does. */
SEC("struct_ops.s/folio")
void BPF_PROG(enqueue_again, struct folio *folio, __u32 why)
{
	__u64 *f = FRAME(folio, 24, resume_enqueue);

	bpf_reclaim_flush(folio);
	if (f && bpf_reclaim_enqueue(f, 0))
		return;
	bpf_reclaim_finish(folio);
}
CASE(case_enqueue_again, enqueue_again);

/* The continuation in the executor returns with the folio. */
SEC("struct_ops.s/folio")
void BPF_PROG(exec_cont_leak, struct folio *folio, __u32 why)
{
	__u64 *f = FRAME(folio, 24, resume_leak);

	bpf_reclaim_flush(folio);
	if (f && bpf_reclaim_enqueue(f, 0))
		return;
	bpf_reclaim_finish(folio);
}
CASE(case_exec_cont_leak, exec_cont_leak);

/* The destroy function of a frame that waits in "exec" does not sleep, so it does not write. */
static __noinline __used void destroy_ready_writes(void *frame)
{
	__u64 *f = frame;
	struct folio *folio = (struct folio *)f[2];

	sum += bpf_reclaim_write(folio);
	bpf_reclaim_finish(folio);
}

SEC("struct_ops.s/folio")
void BPF_PROG(exec_destroy_writes, struct folio *folio, __u32 why)
{
	__u64 *f = bpf_coro_frame_alloc_folio(24, folio);

	bpf_reclaim_flush(folio);
	if (f) {
		f[0] = (__u64)resume_write;
		f[1] = (__u64)destroy_ready_writes;
		f[2] = (__u64)folio;
		if (bpf_reclaim_enqueue(f, 0))
			return;
	}
	bpf_reclaim_finish(folio);
}
CASE(case_exec_destroy_writes, exec_destroy_writes);

/* The scanning task does not serve the queue. */
SEC("struct_ops.s/folio")
void BPF_PROG(dequeue_in_folio, struct folio *folio, __u32 why)
{
	struct bpf_reclaim_cont *cont = bpf_reclaim_dequeue(0);

	if (cont)
		bpf_reclaim_drop(cont);
	bpf_reclaim_finish(folio);
}
CASE(case_dequeue_in_folio, dequeue_in_folio);

SEC("struct_ops/folio")
void BPF_PROG(flags, struct folio *folio, __u32 why)
{
	bpf_reclaim_finish(folio);
}
CASE(case_flags, flags, .flags = 1U << 31);
/* A staged batch above BPF_RECLAIM_GATHER_MAX. */
CASE(case_batch, flags, .batch = 1025);
/* More records of cuts than BPF_RECLAIM_CUTS_MAX. */
CASE(case_cuts, flags, .cuts = 1025);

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
 * folio(), scan() or piece() beside it. So such a case is bound to this program, which stands
 * for them and is loaded with every case.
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

/*
 * The member scan(), which the kernel enters with a request of its own, and the workers of
 * the queue "scan". A case has folio() of case_flags, which leaves every folio to the kernel.
 */
#define SCAN_CASE(name, fn)						\
	SEC(".struct_ops.link")						\
	struct bpf_reclaim_ops name = {					\
		.folio = (void *)flags, .scan = (void *)fn,		\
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
SEC("struct_ops/folio")
void BPF_PROG(folio_scan_done, struct folio *folio, __u32 why)
{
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

/*
 * The write in pieces, and the path "reclaim_piece". bpf_reclaim_write_cut() is the write of
 * a folio at "ready", in the scanning task. piece() gets each piece: it gives the piece to an
 * executor, or leaves it to the scanning task.
 */
extern __u32 bpf_reclaim_write_cut(struct folio *folio, __u32 nr) __ksym;
extern void *bpf_coro_frame_alloc_piece(__u64 size, struct bpf_reclaim_piece *piece) __ksym;
extern bool bpf_reclaim_piece_enqueue(void *frame, struct bpf_reclaim_piece *piece,
				      __u32 key) __ksym;
extern struct bpf_reclaim_piece_cont *bpf_reclaim_piece_dequeue(__u32 key) __ksym;
extern void bpf_reclaim_piece_drop(struct bpf_reclaim_piece_cont *cont) __ksym;
extern void bpf_reclaim_piece_run(struct bpf_reclaim_piece *piece) __ksym;
extern void bpf_reclaim_piece_leave(struct bpf_reclaim_piece *piece) __ksym;

#define PIECE_CASE(name, fn, piece_fn)					\
	SEC(".struct_ops.link")						\
	struct bpf_reclaim_ops name = {					\
		.folio = (void *)fn, .piece = (void *)piece_fn,		\
	}

/* A piece() that leaves every piece to the scanning task. */
SEC("struct_ops/piece")
void BPF_PROG(piece_leave, struct bpf_reclaim_piece *piece)
{
	bpf_reclaim_piece_leave(piece);
}

/* The folio is written in pieces after its flush, and is at "written" then. */
SEC("struct_ops.s/folio")
void BPF_PROG(ok_cut, struct folio *folio, __u32 why)
{
	bpf_reclaim_flush(folio);
	sum += bpf_reclaim_write_cut(folio, 4);
	bpf_reclaim_finish(folio);
}
PIECE_CASE(case_ok_cut, ok_cut, piece_leave);

/* An extension without piece() may call it: the kernel writes every folio whole. */
SEC("struct_ops.s/folio")
void BPF_PROG(ok_cut_no_piece, struct folio *folio, __u32 why)
{
	bpf_reclaim_flush(folio);
	sum += bpf_reclaim_write_cut(folio, 4);
	bpf_reclaim_finish(folio);
}
CASE(case_ok_cut_no_piece, ok_cut_no_piece);

/* A continuation writes in pieces. In "gather" it runs in the scanning task, at "ready". */
static __noinline __used void resume_cut(void *frame)
{
	__u64 *f = frame;
	struct folio *folio = (struct folio *)f[2];

	sum += bpf_reclaim_write_cut(folio, 4);
	bpf_reclaim_keep(folio, BPF_RECLAIM_KEEP);
}

SEC("struct_ops/folio")
void BPF_PROG(ok_gather_cut, struct folio *folio, __u32 why)
{
	__u64 *f = FRAME(folio, 24, resume_cut);

	if (f) {
		bpf_reclaim_gather(f, 64);
		return;
	}
	bpf_reclaim_finish(folio);
}
PIECE_CASE(case_ok_gather_cut, ok_gather_cut, piece_leave);

/* It is an edge from "ready": the flush of the folio comes first. */
SEC("struct_ops.s/folio")
void BPF_PROG(cut_unmapped, struct folio *folio, __u32 why)
{
	bpf_reclaim_write_cut(folio, 4);
	bpf_reclaim_finish(folio);
}
PIECE_CASE(case_cut_unmapped, cut_unmapped, piece_leave);

/* A folio is written once. */
SEC("struct_ops.s/folio")
void BPF_PROG(cut_twice, struct folio *folio, __u32 why)
{
	bpf_reclaim_flush(folio);
	bpf_reclaim_write_cut(folio, 4);
	bpf_reclaim_write_cut(folio, 2);
	bpf_reclaim_finish(folio);
}
PIECE_CASE(case_cut_twice, cut_twice, piece_leave);

/* An executor does not cut: the join is the scanning task's. */
SEC("struct_ops.s/folio")
void BPF_PROG(cut_in_exec, struct folio *folio, __u32 why)
{
	__u64 *f = FRAME(folio, 24, resume_cut);

	bpf_reclaim_flush(folio);
	if (f && bpf_reclaim_enqueue(f, 0))
		return;
	bpf_reclaim_finish(folio);
}
PIECE_CASE(case_cut_in_exec, cut_in_exec, piece_leave);

/* The write sleeps, and this member may not. */
SEC("struct_ops/folio")
void BPF_PROG(cut_no_sleep, struct folio *folio, __u32 why)
{
	bpf_reclaim_flush(folio);
	bpf_reclaim_write_cut(folio, 4);
	bpf_reclaim_finish(folio);
}
PIECE_CASE(case_cut_no_sleep, cut_no_sleep, piece_leave);

/* The code returns with the folio at "written". */
SEC("struct_ops.s/folio")
void BPF_PROG(cut_leak, struct folio *folio, __u32 why)
{
	bpf_reclaim_flush(folio);
	bpf_reclaim_write_cut(folio, 4);
}
PIECE_CASE(case_cut_leak, cut_leak, piece_leave);

/* The continuation of a piece, in an executor: it stores the range. */
static __noinline __used void piece_resume(void *frame)
{
	bpf_reclaim_piece_run((struct bpf_reclaim_piece *)((__u64 *)frame)[2]);
}

/*
 * The destroy function of every frame of a piece. An executor calls it in place of the
 * continuation, at "handed": the kernel runs no code for a piece that it takes back.
 */
static __noinline __used void piece_destroy(void *frame)
{
	bpf_reclaim_piece_leave((struct bpf_reclaim_piece *)((__u64 *)frame)[2]);
}

/* A frame of the piece with the functions @resume and piece_destroy(), or NULL. */
#define PIECE_FRAME(piece, size, resume)				\
	({								\
		__u64 *__f = bpf_coro_frame_alloc_piece(size, piece);	\
									\
		if (__f) {						\
			__f[0] = (__u64)(resume);			\
			__f[1] = (__u64)piece_destroy;			\
			__f[2] = (__u64)(piece);			\
		}							\
		__f;							\
	})

/* piece() gives the piece to an executor, or leaves it to the scanning task. */
SEC("struct_ops/piece")
void BPF_PROG(ok_piece, struct bpf_reclaim_piece *piece)
{
	__u64 *f = PIECE_FRAME(piece, 24, piece_resume);

	sum += piece->first + piece->nr + piece->index + piece->of;
	if (f && bpf_reclaim_piece_enqueue(f, piece, 0))
		return;
	bpf_reclaim_piece_leave(piece);
}
PIECE_CASE(case_ok_piece, ok_cut, ok_piece);

/* The largest frame that a piece hosts. */
SEC("struct_ops/piece")
void BPF_PROG(ok_piece_room, struct bpf_reclaim_piece *piece)
{
	__u64 *f = PIECE_FRAME(piece, 56, piece_resume);

	if (f && bpf_reclaim_piece_enqueue(f, piece, 0))
		return;
	bpf_reclaim_piece_leave(piece);
}
PIECE_CASE(case_ok_piece_room, ok_cut, ok_piece_room);

/* And one that is larger. */
SEC("struct_ops/piece")
void BPF_PROG(piece_frame_fat, struct bpf_reclaim_piece *piece)
{
	__u64 *f = PIECE_FRAME(piece, 64, piece_resume);

	if (f && bpf_reclaim_piece_enqueue(f, piece, 0))
		return;
	bpf_reclaim_piece_leave(piece);
}
PIECE_CASE(case_piece_frame_fat, ok_cut, piece_frame_fat);

/* The continuation in the executor gives the piece back to the scanning task. */
static __noinline __used void piece_resume_leave(void *frame)
{
	bpf_reclaim_piece_leave((struct bpf_reclaim_piece *)((__u64 *)frame)[2]);
}

SEC("struct_ops/piece")
void BPF_PROG(ok_piece_back, struct bpf_reclaim_piece *piece)
{
	__u64 *f = PIECE_FRAME(piece, 24, piece_resume_leave);

	if (f && bpf_reclaim_piece_enqueue(f, piece, 0))
		return;
	bpf_reclaim_piece_leave(piece);
}
PIECE_CASE(case_ok_piece_back, ok_cut, ok_piece_back);

/* Programs call the continuations of the queue, so the frame has a destroy function. */
SEC("struct_ops/piece")
void BPF_PROG(piece_no_destroy, struct bpf_reclaim_piece *piece)
{
	__u64 *f = bpf_coro_frame_alloc_piece(24, piece);

	if (f) {
		f[0] = (__u64)piece_resume;
		f[1] = 0;
		f[2] = (__u64)piece;
		if (bpf_reclaim_piece_enqueue(f, piece, 0))
			return;
	}
	bpf_reclaim_piece_leave(piece);
}
PIECE_CASE(case_piece_no_destroy, ok_cut, piece_no_destroy);

/* The destroy function ends the piece, like the continuation. */
static __noinline __used void piece_destroy_leak(void *frame)
{
	sum += ((struct bpf_reclaim_piece *)((__u64 *)frame)[2])->nr;
}

SEC("struct_ops/piece")
void BPF_PROG(piece_destroy_leaks, struct bpf_reclaim_piece *piece)
{
	__u64 *f = bpf_coro_frame_alloc_piece(24, piece);

	if (f) {
		f[0] = (__u64)piece_resume;
		f[1] = (__u64)piece_destroy_leak;
		f[2] = (__u64)piece;
		if (bpf_reclaim_piece_enqueue(f, piece, 0))
			return;
	}
	bpf_reclaim_piece_leave(piece);
}
PIECE_CASE(case_piece_destroy_leaks, ok_cut, piece_destroy_leaks);

/* The destroy function does not sleep, so it does not store the piece. */
static __noinline __used void piece_destroy_run(void *frame)
{
	bpf_reclaim_piece_run((struct bpf_reclaim_piece *)((__u64 *)frame)[2]);
}

SEC("struct_ops.s/piece")
void BPF_PROG(piece_destroy_stores, struct bpf_reclaim_piece *piece)
{
	__u64 *f = bpf_coro_frame_alloc_piece(24, piece);

	if (f) {
		f[0] = (__u64)piece_resume;
		f[1] = (__u64)piece_destroy_run;
		f[2] = (__u64)piece;
		if (bpf_reclaim_piece_enqueue(f, piece, 0))
			return;
	}
	bpf_reclaim_piece_leave(piece);
}
PIECE_CASE(case_piece_destroy_stores, ok_cut, piece_destroy_stores);

/* The frame of a piece holds the piece and nothing else: the kernel ends it without code. */
SEC("struct_ops.s/piece")
void BPF_PROG(piece_frame_holds, struct bpf_reclaim_piece *piece)
{
	__u64 *f = PIECE_FRAME(piece, 32, piece_resume);
	struct task_struct *task;

	if (f) {
		task = bpf_task_acquire(bpf_get_current_task_btf());
		if (task) {
			f[3] = (__u64)task;
			if (bpf_reclaim_piece_enqueue(f, piece, 0))
				return;
			bpf_task_release(task);
		}
	}
	bpf_reclaim_piece_leave(piece);
}
PIECE_CASE(case_piece_frame_holds, ok_cut, piece_frame_holds);

/* piece() returns with the piece: it neither gave it away nor left it. */
SEC("struct_ops/piece")
void BPF_PROG(piece_leak, struct bpf_reclaim_piece *piece)
{
	sum += piece->nr;
}
PIECE_CASE(case_piece_leak, ok_cut, piece_leak);

/* A piece ends once. */
SEC("struct_ops/piece")
void BPF_PROG(piece_twice, struct bpf_reclaim_piece *piece)
{
	bpf_reclaim_piece_leave(piece);
	bpf_reclaim_piece_leave(piece);
}
PIECE_CASE(case_piece_twice, ok_cut, piece_twice);

/* It reads the piece after the end. */
SEC("struct_ops/piece")
void BPF_PROG(piece_read_after, struct bpf_reclaim_piece *piece)
{
	bpf_reclaim_piece_leave(piece);
	sum += piece->nr;
}
PIECE_CASE(case_piece_read_after, ok_cut, piece_read_after);

/* The kernel writes the piece. A program does not. */
SEC("struct_ops/piece")
void BPF_PROG(piece_stores, struct bpf_reclaim_piece *piece)
{
	piece->nr = 512;
	bpf_reclaim_piece_leave(piece);
}
PIECE_CASE(case_piece_stores, ok_cut, piece_stores);

/* An executor stores a piece, at "handed". piece() has it at "cut". */
SEC("struct_ops.s/piece")
void BPF_PROG(piece_run_cut, struct bpf_reclaim_piece *piece)
{
	bpf_reclaim_piece_run(piece);
}
PIECE_CASE(case_piece_run_cut, ok_cut, piece_run_cut);

/* An executor does not give the piece to another one. */
static __noinline __used void piece_resume_enqueue(void *frame)
{
	struct bpf_reclaim_piece *piece = (struct bpf_reclaim_piece *)((__u64 *)frame)[2];

	if (bpf_reclaim_piece_enqueue(frame, piece, 1))
		return;
	bpf_reclaim_piece_leave(piece);
}

SEC("struct_ops/piece")
void BPF_PROG(piece_enqueue_handed, struct bpf_reclaim_piece *piece)
{
	__u64 *f = PIECE_FRAME(piece, 24, piece_resume_enqueue);

	if (f && bpf_reclaim_piece_enqueue(f, piece, 0))
		return;
	bpf_reclaim_piece_leave(piece);
}
PIECE_CASE(case_piece_enqueue_handed, ok_cut, piece_enqueue_handed);

/* The continuation in the executor returns with the piece. */
static __noinline __used void piece_resume_leak(void *frame)
{
	sum += ((struct bpf_reclaim_piece *)((__u64 *)frame)[2])->nr;
}

SEC("struct_ops/piece")
void BPF_PROG(piece_cont_leak, struct bpf_reclaim_piece *piece)
{
	__u64 *f = PIECE_FRAME(piece, 24, piece_resume_leak);

	if (f && bpf_reclaim_piece_enqueue(f, piece, 0))
		return;
	bpf_reclaim_piece_leave(piece);
}
PIECE_CASE(case_piece_cont_leak, ok_cut, piece_cont_leak);

/* The scanning task does not serve the queue. */
SEC("struct_ops.s/piece")
void BPF_PROG(piece_dequeue_in_piece, struct bpf_reclaim_piece *piece)
{
	struct bpf_reclaim_piece_cont *cont = bpf_reclaim_piece_dequeue(0);

	if (cont)
		bpf_reclaim_piece_drop(cont);
	bpf_reclaim_piece_leave(piece);
}
PIECE_CASE(case_piece_dequeue_in_piece, ok_cut, piece_dequeue_in_piece);

/* The code of a piece has the piece, not its folio: the folio is with the code that cut. */
SEC("struct_ops.s/piece")
void BPF_PROG(piece_writes_folio, struct bpf_reclaim_piece *piece)
{
	sum += bpf_reclaim_write(piece->folio);
	bpf_reclaim_piece_leave(piece);
}
PIECE_CASE(case_piece_writes_folio, ok_cut, piece_writes_folio);

/*
 * An executor of pieces: a round, in which it takes a continuation out and gives it back. It
 * is bound to owner(), which stands for the program of piece() here.
 */
SEC("?syscall")
__coro_prog(owner)
int ok_piece_executor(void *ctx)
{
	struct bpf_reclaim_round *round = bpf_reclaim_round_begin();
	struct bpf_reclaim_piece_cont *cont;

	if (!round)
		return 1;
	cont = bpf_reclaim_piece_dequeue(0);
	if (cont)
		bpf_reclaim_piece_drop(cont);
	bpf_reclaim_round_end(round);
	return 0;
}

/* The program returns with a continuation that it neither called nor gave back. */
SEC("?syscall")
int piece_exec_leak(void *ctx)
{
	bpf_reclaim_piece_dequeue(0);
	return 0;
}

/* The end of a round may sleep, and a program does not sleep with a continuation. */
SEC("?syscall")
int piece_exec_sleeps(void *ctx)
{
	struct bpf_reclaim_round *round = bpf_reclaim_round_begin();
	struct bpf_reclaim_piece_cont *cont;

	if (!round)
		return 1;
	cont = bpf_reclaim_piece_dequeue(0);
	bpf_reclaim_round_end(round);
	if (cont)
		bpf_reclaim_piece_drop(cont);
	return 0;
}

/* The continuation of a piece is not the continuation of a folio. */
SEC("?syscall")
int piece_drop_as_folio(void *ctx)
{
	struct bpf_reclaim_piece_cont *cont = bpf_reclaim_piece_dequeue(0);

	if (cont)
		bpf_reclaim_drop((struct bpf_reclaim_cont *)cont);
	return 0;
}
