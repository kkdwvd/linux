// SPDX-License-Identifier: GPL-2.0
/*
 * Programs that the verifier does not load because they leave the computation graph of the
 * path "napi", see net/core/napi_graph.h. Each struct_ops program has a map of its own, so
 * that the programs load one at a time. One program is loaded: it shows what a destroy
 * function may do for both queues. See prog_tests/napi_ext.c.
 */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"

extern void *bpf_coro_frame_alloc_napi(__u64 size, struct napi_struct *napi) __ksym;
extern void *bpf_coro_frame_alloc(__u64 size, void *ctx) __ksym;
extern void bpf_napi_enqueue_softirq(void *frame) __ksym;
extern bool bpf_napi_enqueue_thread(void *frame) __ksym;
extern struct bpf_napi_cont *bpf_napi_dequeue(__u32 napi_id) __ksym;
extern void bpf_napi_drop(struct bpf_napi_cont *cont) __ksym;
extern void bpf_napi_poll_native(struct napi_struct *napi) __ksym;
extern void bpf_napi_poll_at(struct napi_struct *napi, __u32 where) __ksym;
extern int bpf_napi_poll_run(struct napi_struct *napi) __ksym;

char _license[] SEC("license") = "GPL";

__u64 sum;

#define EXT(prog)							\
	SEC(".struct_ops.link")						\
	struct bpf_napi_ops ext_##prog = {				\
		.schedule = (void *)prog,				\
		.ifindex = 1,						\
	}

/* The continuation that follows the graph: it polls at "due". */
static __noinline __used void poll_fn(void *frame)
{
	__u64 *f = frame;

	bpf_napi_poll_run((struct napi_struct *)f[2]);
}

/* The frame of the poll with the continuation @resume, or NULL with the invocation ended */
static __always_inline __u64 *frame_of(struct napi_struct *napi, void *resume)
{
	__u64 *f = bpf_coro_frame_alloc_napi(32, napi);

	if (!f) {
		bpf_napi_poll_native(napi);
		return NULL;
	}
	f[0] = (__u64)resume;
	f[1] = 0;
	f[2] = (__u64)napi;
	f[3] = 1;
	return f;
}

/* The entry returns with the invocation. */
SEC("struct_ops/schedule")
__failure __msg("Unreleased reference")
void BPF_PROG(keeps, struct napi_struct *napi, __u32 reason)
{
	sum += napi->napi_id;
}
EXT(keeps);

/* The entry may run with interrupts off. The driver's poll has no edge from "owed". */
SEC("struct_ops/schedule")
__failure
__msg("kfunc bpf_napi_poll_run cannot be called while the invocation is at node owed of path napi")
void BPF_PROG(polls, struct napi_struct *napi, __u32 reason)
{
	bpf_napi_poll_run(napi);
}
EXT(polls);

/* The entry ends the invocation twice. The first end took the NAPI from the program. */
SEC("struct_ops/schedule")
__failure __msg("resource release invalidated this pointer")
void BPF_PROG(ends_twice, struct napi_struct *napi, __u32 reason)
{
	bpf_napi_poll_at(napi, BPF_NAPI_SOFTIRQ);
	bpf_napi_poll_native(napi);
}
EXT(ends_twice);

/*
 * The entry asks the NAPI for a second frame. It would be the memory of the first one, and
 * the verifier would track the slots of each apart from the other's.
 */
SEC("struct_ops/schedule")
__failure __msg("R2 has a coro_frame in its memory already: a host lends its memory once")
void BPF_PROG(lends_twice, struct napi_struct *napi, __u32 reason)
{
	__u64 *f, *g;

	f = bpf_coro_frame_alloc_napi(32, napi);
	if (f) {
		g = bpf_coro_frame_alloc_napi(32, napi);
		if (g)
			g[3] = 0;
		f[3] = 8;
	}
	bpf_napi_poll_native(napi);
}
EXT(lends_twice);

/* A NAPI that is not the invocation: the program read the pointer, and holds nothing. */
SEC("struct_ops/schedule")
__failure __msg("release function bpf_napi_poll_at expects referenced PTR_TO_BTF_ID passed to R1")
void BPF_PROG(other_napi, struct napi_struct *napi, __u32 reason)
{
	struct napi_struct *other = bpf_core_cast(napi, struct napi_struct);

	bpf_napi_poll_at(other, BPF_NAPI_SOFTIRQ);
	bpf_napi_poll_native(napi);
}
EXT(other_napi);

/* The entry cannot sleep: it runs with interrupts off. */
SEC("struct_ops.s/schedule")
__failure __msg("member schedule of struct bpf_napi_ops cannot be sleepable")
void BPF_PROG(sleeps, struct napi_struct *napi, __u32 reason)
{
	bpf_napi_poll_native(napi);
}
EXT(sleeps);

/* The continuation returns with the invocation. */
static __noinline __used void no_poll_fn(void *frame)
{
	__u64 *f = frame;

	sum += f[3];
}

SEC("struct_ops/schedule")
__failure __msg("Unreleased reference")
void BPF_PROG(cont_keeps, struct napi_struct *napi, __u32 reason)
{
	__u64 *f = frame_of(napi, no_poll_fn);

	if (f)
		bpf_napi_enqueue_softirq(f);
}
EXT(cont_keeps);

/*
 * The continuation reads its frame behind the poll. The invocation is over there, and the
 * NAPI may be scheduled anew, with a new frame in the same memory.
 */
static __noinline __used void reads_fn(void *frame)
{
	__u64 *f = frame;

	bpf_napi_poll_run((struct napi_struct *)f[2]);
	sum += f[3];
}

SEC("struct_ops/schedule")
__failure __msg("invalid mem access 'scalar'")
void BPF_PROG(cont_reads, struct napi_struct *napi, __u32 reason)
{
	__u64 *f = frame_of(napi, reads_fn);

	if (f)
		bpf_napi_enqueue_softirq(f);
}
EXT(cont_reads);

/* The continuation names a queue. bpf_napi_poll_at() has an edge from "owed" only. */
static __noinline __used void at_fn(void *frame)
{
	__u64 *f = frame;

	bpf_napi_poll_at((struct napi_struct *)f[2], BPF_NAPI_SOFTIRQ);
}

SEC("struct_ops/schedule")
__failure
__msg("kfunc bpf_napi_poll_at cannot be called while the invocation is at node due of path napi")
void BPF_PROG(cont_at, struct napi_struct *napi, __u32 reason)
{
	__u64 *f = frame_of(napi, at_fn);

	if (f)
		bpf_napi_enqueue_softirq(f);
}
EXT(cont_at);

/* The continuation suspends the poll once more. No edge leaves "due" for a queue. */
static __noinline __used void again_fn(void *frame)
{
	bpf_napi_enqueue_softirq(frame);
}

SEC("struct_ops/schedule")
__failure
__msg("kfunc bpf_napi_enqueue_softirq cannot suspend the invocation at node due of path napi")
void BPF_PROG(cont_enqueues, struct napi_struct *napi, __u32 reason)
{
	__u64 *f = frame_of(napi, again_fn);

	if (f)
		bpf_napi_enqueue_softirq(f);
}
EXT(cont_enqueues);

/* The continuation asks the NAPI for a frame. The NAPI lends its frame at "owed". */
static __noinline __used void allocs_fn(void *frame)
{
	__u64 *f = frame, *g;

	g = bpf_coro_frame_alloc_napi(32, (struct napi_struct *)f[2]);
	if (g)
		g[3] = 0;
	bpf_napi_poll_run((struct napi_struct *)f[2]);
}

SEC("struct_ops/schedule")
__failure
__msg("kfunc bpf_coro_frame_alloc_napi cannot be called while the invocation is at node due of path napi")
void BPF_PROG(cont_allocs, struct napi_struct *napi, __u32 reason)
{
	__u64 *f = frame_of(napi, allocs_fn);

	if (f)
		bpf_napi_enqueue_softirq(f);
}
EXT(cont_allocs);

/* A frame that is larger than the room that a NAPI has for one */
SEC("struct_ops/schedule")
__failure __msg("coro_frame of 64 bytes does not fit in its host")
void BPF_PROG(too_big, struct napi_struct *napi, __u32 reason)
{
	__u64 *f = bpf_coro_frame_alloc_napi(64, napi);

	if (f)
		f[0] = 0;
	bpf_napi_poll_native(napi);
}
EXT(too_big);

/* The frame is suspended without the invocation in it. */
SEC("struct_ops/schedule")
__failure __msg("which is in none of its slots")
void BPF_PROG(no_host, struct napi_struct *napi, __u32 reason)
{
	__u64 *f = bpf_coro_frame_alloc_napi(32, napi);

	if (!f) {
		bpf_napi_poll_native(napi);
		return;
	}
	f[0] = (__u64)poll_fn;
	f[1] = 0;
	f[2] = 0;
	f[3] = 0;
	bpf_napi_enqueue_softirq(f);
	bpf_napi_poll_native(napi);
}
EXT(no_host);

/*
 * The frame holds a second reference. The kernel takes a pending poll back without the
 * program, so it could not release that reference.
 */
static __noinline __used void holds_fn(void *frame)
{
	__u64 *f = frame;

	bpf_task_release((struct task_struct *)f[3]);
	bpf_napi_poll_run((struct napi_struct *)f[2]);
}

SEC("struct_ops/schedule")
__failure __msg("deferred coro_frame holds a reference besides its host")
void BPF_PROG(holds, struct napi_struct *napi, __u32 reason)
{
	struct task_struct *task;
	__u64 *f;

	f = bpf_coro_frame_alloc_napi(32, napi);
	if (!f) {
		bpf_napi_poll_native(napi);
		return;
	}
	task = bpf_task_from_pid(1);
	if (!task) {
		bpf_napi_poll_native(napi);
		return;
	}
	f[0] = (__u64)holds_fn;
	f[1] = 0;
	f[2] = (__u64)napi;
	f[3] = (__u64)task;
	bpf_napi_enqueue_softirq(f);
}
EXT(holds);

/* A frame from the cache of the program is not in the NAPI, where the kernel keeps a frame. */
SEC("struct_ops/schedule")
__failure __msg("deferred coro_frame is not in memory of a host")
void BPF_PROG(cached, struct napi_struct *napi, __u32 reason)
{
	__u64 *f = bpf_coro_frame_alloc(32, NULL);

	if (!f) {
		bpf_napi_poll_native(napi);
		return;
	}
	f[0] = (__u64)poll_fn;
	f[1] = 0;
	f[2] = (__u64)napi;
	f[3] = 0;
	bpf_napi_enqueue_softirq(f);
}
EXT(cached);

/* A destroy function that polls */
static __noinline __used void destroy_polls_fn(void *frame)
{
	__u64 *f = frame;

	bpf_napi_poll_run((struct napi_struct *)f[2]);
}

/*
 * A frame of the queue "softirq" may have a destroy function. The kernel takes such a poll
 * back without the program, and it would do so before softirq got to the NAPI. So the
 * function is checked at "owed", where the poll was suspended, and the driver's poll has no
 * edge from there.
 */
SEC("struct_ops/schedule")
__failure
__msg("kfunc bpf_napi_poll_run cannot be called while the invocation is at node owed of path napi")
void BPF_PROG(destroy_polls, struct napi_struct *napi, __u32 reason)
{
	__u64 *f = frame_of(napi, poll_fn);

	if (!f)
		return;
	f[1] = (__u64)destroy_polls_fn;
	bpf_napi_enqueue_softirq(f);
}
EXT(destroy_polls);

/* The destroy function that follows the graph at every node: it hands the poll back. */
static __noinline __used void destroy_fn(void *frame)
{
	__u64 *f = frame;

	bpf_napi_poll_native((struct napi_struct *)f[2]);
}

/* The frame of a poll for the queue "thread", or NULL with the invocation ended */
static __always_inline __u64 *thread_frame_of(struct napi_struct *napi, void *resume)
{
	__u64 *f = frame_of(napi, resume);

	if (f)
		f[1] = (__u64)destroy_fn;
	return f;
}

/*
 * The queue "thread" declines where no thread takes the poll. The NAPI is the program's
 * then, and the entry returns with it.
 */
SEC("struct_ops/schedule")
__failure __msg("Unreleased reference")
void BPF_PROG(thread_ignored, struct napi_struct *napi, __u32 reason)
{
	__u64 *f = thread_frame_of(napi, poll_fn);

	if (f)
		bpf_napi_enqueue_thread(f);
}
EXT(thread_ignored);

/* Programs resume the frames of the queue "thread", so each has a destroy function. */
SEC("struct_ops/schedule")
__failure __msg("parked coro_frame has no destroy function in its second slot")
void BPF_PROG(thread_no_destroy, struct napi_struct *napi, __u32 reason)
{
	__u64 *f = frame_of(napi, poll_fn);

	if (f && !bpf_napi_enqueue_thread(f))
		bpf_napi_poll_native(napi);
}
EXT(thread_no_destroy);

/* The queue "thread" keeps a frame in the NAPI. A frame of the program is not there. */
SEC("struct_ops/schedule")
__failure __msg("deferred coro_frame is not in memory of a host for the kernel to keep it in")
void BPF_PROG(thread_cached, struct napi_struct *napi, __u32 reason)
{
	__u64 *f = bpf_coro_frame_alloc(32, NULL);

	if (!f) {
		bpf_napi_poll_native(napi);
		return;
	}
	f[0] = (__u64)poll_fn;
	f[1] = (__u64)destroy_fn;
	f[2] = (__u64)napi;
	f[3] = 0;
	if (!bpf_napi_enqueue_thread(f))
		bpf_napi_poll_native(napi);
}
EXT(thread_cached);

/* The continuation that a thread calls returns with the invocation. */
SEC("struct_ops/schedule")
__failure __msg("Unreleased reference")
void BPF_PROG(thread_cont_keeps, struct napi_struct *napi, __u32 reason)
{
	__u64 *f = thread_frame_of(napi, no_poll_fn);

	if (f && !bpf_napi_enqueue_thread(f))
		bpf_napi_poll_native(napi);
}
EXT(thread_cont_keeps);

/* The destroy function returns with the invocation. A program can call it. */
SEC("struct_ops/schedule")
__failure __msg("Unreleased reference")
void BPF_PROG(thread_destroy_keeps, struct napi_struct *napi, __u32 reason)
{
	__u64 *f = frame_of(napi, poll_fn);

	if (!f)
		return;
	f[1] = (__u64)no_poll_fn;
	if (!bpf_napi_enqueue_thread(f))
		bpf_napi_poll_native(napi);
}
EXT(thread_destroy_keeps);

/*
 * A program calls the destroy function of a frame of the queue "thread" in place of the
 * continuation, so the function is checked at "due". It may poll there, see
 * progs/napi_ext.c. It cannot name a queue for the poll: softirq or a thread has got to the
 * NAPI, and bpf_napi_poll_at() has no edge from "due".
 */
static __noinline __used void destroy_places_fn(void *frame)
{
	__u64 *f = frame;

	bpf_napi_poll_at((struct napi_struct *)f[2], BPF_NAPI_SOFTIRQ);
}

SEC("struct_ops/schedule")
__failure
__msg("kfunc bpf_napi_poll_at cannot be called while the invocation is at node due of path napi")
void BPF_PROG(thread_destroy_places, struct napi_struct *napi, __u32 reason)
{
	__u64 *f = frame_of(napi, poll_fn);

	if (!f)
		return;
	f[1] = (__u64)destroy_places_fn;
	if (!bpf_napi_enqueue_thread(f))
		bpf_napi_poll_native(napi);
}
EXT(thread_destroy_places);

/*
 * The destroy function that polls is for the queue "thread" alone. Where that queue
 * declines and the frame goes to the queue "softirq" as it is, the function is checked at
 * "owed" as well.
 */
SEC("struct_ops/schedule")
__failure
__msg("kfunc bpf_napi_poll_run cannot be called while the invocation is at node owed of path napi")
void BPF_PROG(thread_destroy_polls_declined, struct napi_struct *napi, __u32 reason)
{
	__u64 *f = frame_of(napi, poll_fn);

	if (!f)
		return;
	f[1] = (__u64)destroy_polls_fn;
	if (!bpf_napi_enqueue_thread(f))
		bpf_napi_enqueue_softirq(f);
}
EXT(thread_destroy_polls_declined);

/*
 * One destroy function serves both queues if it hands the poll back: that end has an edge
 * from every node. This is the frame of a coroutine that a compiler made, whose destroy
 * function does not know which queue took the frame.
 */
SEC("struct_ops/schedule")
__success
void BPF_PROG(thread_destroy_hands_back, struct napi_struct *napi, __u32 reason)
{
	__u64 *f = thread_frame_of(napi, poll_fn);

	if (f && !bpf_napi_enqueue_thread(f))
		bpf_napi_enqueue_softirq(f);
}
EXT(thread_destroy_hands_back);

/* The continuation suspends the poll for a thread once more. No edge leaves "due" for a queue. */
static __noinline __used void thread_again_fn(void *frame)
{
	__u64 *f = frame;

	if (!bpf_napi_enqueue_thread(frame))
		bpf_napi_poll_native((struct napi_struct *)f[2]);
}

SEC("struct_ops/schedule")
__failure
__msg("kfunc bpf_napi_enqueue_thread cannot suspend the invocation at node due of path napi")
void BPF_PROG(thread_cont_enqueues, struct napi_struct *napi, __u32 reason)
{
	__u64 *f = thread_frame_of(napi, thread_again_fn);

	if (f && !bpf_napi_enqueue_thread(f))
		bpf_napi_poll_native(napi);
}
EXT(thread_cont_enqueues);

/*
 * The continuation that a thread calls polls the NAPI natively. That kfunc sleeps, and a
 * continuation of the queue "thread" runs with bottom halves off.
 */
static __noinline __used void thread_sleeps_fn(void *frame)
{
	__u64 *f = frame;

	bpf_napi_poll(1, 0);
	bpf_napi_poll_run((struct napi_struct *)f[2]);
}

SEC("struct_ops/schedule")
__failure __msg("program must be sleepable to call sleepable kfunc bpf_napi_poll")
void BPF_PROG(thread_cont_sleeps, struct napi_struct *napi, __u32 reason)
{
	__u64 *f = thread_frame_of(napi, thread_sleeps_fn);

	if (f && !bpf_napi_enqueue_thread(f))
		bpf_napi_poll_native(napi);
}
EXT(thread_cont_sleeps);

/* Syscall programs serve the queue "thread". The entry is none, and has no kfunc for it. */
SEC("struct_ops/schedule")
__failure __msg("calling kernel function bpf_napi_dequeue is not allowed")
void BPF_PROG(entry_dequeues, struct napi_struct *napi, __u32 reason)
{
	struct bpf_napi_cont *cont = bpf_napi_dequeue(napi->napi_id);

	if (cont)
		bpf_napi_drop(cont);
	bpf_napi_poll_native(napi);
}
EXT(entry_dequeues);

/*
 * The kfuncs are registered for XDP programs and for syscall programs, which are the types
 * that a continuation is verified as. An XDP program has no invocation of the path, and
 * holds no NAPI. See progs/napi_ext_thread_fail.c for syscall programs.
 */
SEC("xdp")
__failure __msg("release function bpf_napi_poll_run expects referenced PTR_TO_BTF_ID passed to R1")
int xdp_polls(struct xdp_md *ctx)
{
	struct xdp_buff *xdp = bpf_cast_to_kern_ctx(ctx);
	struct napi_struct *napi = bpf_core_cast(xdp->rxq, struct napi_struct);

	bpf_napi_poll_run(napi);
	return XDP_PASS;
}
