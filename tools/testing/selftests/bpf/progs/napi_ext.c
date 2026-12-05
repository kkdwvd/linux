// SPDX-License-Identifier: GPL-2.0
/*
 * An extension on the path "napi", see net/core/napi_graph.h. The poll is a coroutine by
 * hand. Its frame is in the NAPI, the entry suspends it into the queue "softirq", and the
 * kernel resumes the continuation where softirq polls the NAPI. The continuation calls the
 * driver's poll. Or the entry suspends the poll into the queue "thread", and a program
 * resumes the continuation, see progs/napi_ext_thread.h. Or the entry ends the invocation
 * and names the queue where the kernel polls natively. See prog_tests/napi_ext.c.
 */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"
#include "napi_ext.h"
/* The servers call the frames of schedule(). */
#define NAPI_EXT_SERVES	schedule
#include "napi_ext_thread.h"

extern void *bpf_coro_frame_alloc_napi(__u64 size, struct napi_struct *napi) __ksym;
extern void bpf_napi_enqueue_softirq(void *frame) __ksym;
extern bool bpf_napi_enqueue_thread(void *frame) __ksym;
extern void bpf_napi_poll_native(struct napi_struct *napi) __ksym;
extern int bpf_napi_poll_run(struct napi_struct *napi) __ksym;
extern void bpf_napi_poll_at(struct napi_struct *napi, __u32 where) __ksym;

char _license[] SEC("license") = "GPL";

/* Set by the test: what the entry does, and where MODE_AT puts the poll. */
int mode;
int where;
/* The same for BPF_NAPI_REPOLL, if repoll_set. */
int repoll_set;
int repoll_mode;
int repoll_where;
/*
 * Set by the test: what the continuation of a poll in the queue "thread" does. It polls,
 * hands the poll back (MODE_HANDS_BACK), or is unwound (MODE_DIVES).
 */
int thread_cont;
/* Set by the test: where the queue "thread" declines, the entry ends the poll natively. */
int decline_native;

/* Entries by reason. Of those, the ones in hard interrupt context and behind a thread's poll. */
__u64 entries[2], hardirq, thread_repolls;
__u64 enqueued, resumed, polled, handed, native, no_frame, placed;
/* The destroy functions that ran for a frame of the queue "softirq": nothing calls one */
__u64 softirq_destroyed;
/* The work that bpf_napi_poll_run() returned, in sum */
__u64 work;
/*
 * The queue "thread": the polls that it took and that it declined, the continuations that a
 * program resumed and those of them that polled, and the frames whose destroy function a
 * program called and those of them that polled. Then the task of the last continuation, and
 * the continuations and destroy functions that softirq ran.
 */
__u64 thread_enqueued, declined, thread_resumed, thread_polled, destroyed, destroy_polled;
__u32 thread_tid;
__u64 thread_in_softirq;
/* The NAPI of the last entry, and how far its frame is behind it */
__u32 napi_id;
__s64 frame_off;

/* The frames of a recursion that began */
unsigned long frames;

/* It calls itself until the stack has no room. The kernel unwinds the program then. */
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
 * A frame that waits for softirq may have a destroy function, as the frame of a coroutine
 * that a compiler made has. The kernel takes such a poll back without the program, so
 * nothing calls the function. The verifier checks it at "owed", where the poll was
 * suspended.
 */
static __noinline __used void softirq_destroy(void *frame)
{
	__u64 *f = frame;

	__sync_fetch_and_add(&softirq_destroyed, 1);
	bpf_napi_poll_native((struct napi_struct *)f[2]);
}

/* The continuation at "due": softirq got to the NAPI. */
static __noinline __used void poll_fn(void *frame)
{
	__u64 *f = frame;

	__sync_fetch_and_add(&resumed, 1);
	if (f[3] == MODE_DIVES)
		dives();
	if (f[3] == MODE_HANDS_BACK) {
		__sync_fetch_and_add(&handed, 1);
		bpf_napi_poll_native((struct napi_struct *)f[2]);
		return;
	}
	__sync_fetch_and_add(&polled, 1);
	__sync_fetch_and_add(&work, bpf_napi_poll_run((struct napi_struct *)f[2]));
}

/*
 * The continuation at "due" of a poll that a program took out of the queue "thread". It is
 * code of a syscall program: the task that called it runs it, with bottom halves off.
 */
static __noinline __used void thread_fn(void *frame)
{
	__u64 *f = frame;

	__sync_fetch_and_add(&thread_resumed, 1);
	thread_tid = bpf_get_current_pid_tgid();
	if (bpf_in_serving_softirq())
		__sync_fetch_and_add(&thread_in_softirq, 1);
	if (f[3] == MODE_DIVES)
		dives();
	if (f[3] == MODE_HANDS_BACK) {
		__sync_fetch_and_add(&handed, 1);
		bpf_napi_poll_native((struct napi_struct *)f[2]);
		return;
	}
	__sync_fetch_and_add(&thread_polled, 1);
	__sync_fetch_and_add(&work, bpf_napi_poll_run((struct napi_struct *)f[2]));
}

/*
 * A frame that waits for programs has a destroy function. The kernel does not call it: the
 * frame is in the NAPI, and the kernel takes the poll back without the program. A program
 * that holds the continuation can call it in place of the continuation. It finds the poll
 * at "due" then, as the continuation does: it polls, or hands the poll back.
 */
static __noinline __used void thread_destroy(void *frame)
{
	__u64 *f = frame;

	__sync_fetch_and_add(&destroyed, 1);
	if (bpf_in_serving_softirq())
		__sync_fetch_and_add(&thread_in_softirq, 1);
	if (f[3] == MODE_HANDS_BACK) {
		bpf_napi_poll_native((struct napi_struct *)f[2]);
		return;
	}
	__sync_fetch_and_add(&destroy_polled, 1);
	__sync_fetch_and_add(&work, bpf_napi_poll_run((struct napi_struct *)f[2]));
}

/*
 * Suspend the poll into the queue "thread". Where no thread takes it, the program has the
 * NAPI and the frame still. It suspends the poll into the queue "softirq", or ends it
 * natively.
 */
static __always_inline void enqueue_thread(struct napi_struct *napi)
{
	__u64 *f;

	f = bpf_coro_frame_alloc_napi(32, napi);
	if (!f) {
		__sync_fetch_and_add(&no_frame, 1);
		bpf_napi_poll_native(napi);
		return;
	}
	f[0] = (__u64)thread_fn;
	f[1] = (__u64)thread_destroy;
	f[2] = (__u64)napi;
	f[3] = thread_cont;
	if (bpf_napi_enqueue_thread(f)) {
		__sync_fetch_and_add(&thread_enqueued, 1);
		return;
	}
	__sync_fetch_and_add(&declined, 1);
	if (decline_native) {
		bpf_napi_poll_native(napi);
		return;
	}
	/* The destroy function that polls is for "due". The one of this frame is checked at "owed". */
	f[0] = (__u64)poll_fn;
	f[1] = (__u64)softirq_destroy;
	f[3] = MODE_ENQUEUE;
	__sync_fetch_and_add(&enqueued, 1);
	bpf_napi_enqueue_softirq(f);
}

static __always_inline void enqueue(struct napi_struct *napi, int how)
{
	__u64 *f;

	f = bpf_coro_frame_alloc_napi(32, napi);
	if (!f) {
		__sync_fetch_and_add(&no_frame, 1);
		bpf_napi_poll_native(napi);
		return;
	}
	frame_off = (long)f - (long)napi;
	f[0] = (__u64)poll_fn;
	f[1] = (__u64)softirq_destroy;
	f[2] = (__u64)napi;
	f[3] = how;
	if (how == MODE_ENTRY_DIVES)
		dives();
	__sync_fetch_and_add(&enqueued, 1);
	bpf_napi_enqueue_softirq(f);
}

SEC("struct_ops/schedule")
void BPF_PROG(schedule, struct napi_struct *napi, __u32 reason)
{
	int how = mode, to = where;

	if (reason < 2)
		__sync_fetch_and_add(&entries[reason], 1);
	if (bpf_in_hardirq())
		__sync_fetch_and_add(&hardirq, 1);
	if (reason == BPF_NAPI_REPOLL) {
		/* A thread polls with bottom halves off, and is not softirq. */
		if (!bpf_in_serving_softirq())
			__sync_fetch_and_add(&thread_repolls, 1);
		if (repoll_set) {
			how = repoll_mode;
			to = repoll_where;
		}
	}
	napi_id = napi->napi_id;
	/* Softirq schedules a NAPI from inside the poll of one, which may be this one. */
	if (how == MODE_INSIDE) {
		how = MODE_AT;
		to = bpf_in_serving_softirq() ? BPF_NAPI_THREAD : BPF_NAPI_SOFTIRQ;
	}
	if (how == MODE_INSIDE_THREAD)
		how = bpf_in_serving_softirq() ? MODE_THREAD : MODE_ENQUEUE;
	switch (how) {
	case MODE_THREAD:
		enqueue_thread(napi);
		return;
	case MODE_NATIVE:
		__sync_fetch_and_add(&native, 1);
		bpf_napi_poll_native(napi);
		return;
	case MODE_AT:
		__sync_fetch_and_add(&placed, 1);
		bpf_napi_poll_at(napi, to);
		return;
	}
	enqueue(napi, how);
}

SEC(".struct_ops.link")
struct bpf_napi_ops napi_ext = {
	.schedule = (void *)schedule,
};

/*
 * The polls that the keeper gave back out of the queue "thread" of the NAPI that the servers
 * serve, by cause: the tracepoint of kernel/bpf/coro_queue.c. The test attaches the program
 * where it asks why a poll came back.
 */
__u64 back_lease, back_close, back_server, back_other;

SEC("tp_btf/bpf_coro_queue_back")
int BPF_PROG(given_back, const struct bpf_coro_queue *q, const struct bpf_coro_instance *inst,
	     const struct bpf_coro_link *link, enum bpf_coro_queue_cause cause)
{
	static const char path[] = "napi";
	const struct napi_bpf_thread *t;
	char graph[8];

	/* Other paths have queues of their own, and the keeper says the same for them. */
	if (bpf_probe_read_kernel_str(graph, sizeof(graph), BPF_CORE_READ(q, graph, name)) < 0 ||
	    bpf_strncmp(graph, sizeof(path), path))
		return 0;
	/* The instance is in what its NAPI keeps for a thread. */
	t = container_of(inst, struct napi_bpf_thread, inst);
	if (BPF_CORE_READ(t, napi, napi_id) != server_napi_id)
		return 0;
	switch (cause) {
	case BPF_CORO_QUEUE_LEASE:
		__sync_fetch_and_add(&back_lease, 1);
		break;
	case BPF_CORO_QUEUE_CLOSE:
		__sync_fetch_and_add(&back_close, 1);
		break;
	case BPF_CORO_QUEUE_SERVER:
		__sync_fetch_and_add(&back_server, 1);
		break;
	default:
		__sync_fetch_and_add(&back_other, 1);
	}
	return 0;
}
