// SPDX-License-Identifier: GPL-2.0
/*
 * A path with a computation graph, from its entry to its ends. bpf_testmod has the path
 * "testmod_job", see test_kmods/bpf_testmod_graph.h. The member start() gets a job and
 * follows the graph with it, as a coroutine would: it suspends the job into the queue that
 * the module resumes, the continuation suspends it into the queue that the member serve()
 * resumes, and the last continuation ends it. See prog_tests/computation_graph.c.
 *
 * A job can also go to the queue that syscall programs resume. Its continuation is code of
 * a syscall program then. It parks the job in a map, which is a queue of the program's own,
 * and a syscall program takes it out and resumes it.
 */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"
#include "../test_kmods/bpf_testmod.h"
#include "../test_kmods/bpf_testmod_kfunc.h"

extern void *bpf_coro_frame_alloc(__u64 size, void *ctx) __ksym;
extern void bpf_coro_frame_free(void *frame) __ksym;

char _license[] SEC("license") = "GPL";

/* The program throws while it holds a job with this id, in start() or in a continuation. */
#define JOB_ID_THROW		10
#define JOB_ID_THROW_LATER	12
#define JOB_ID_THROW_SERVED	16
/* A job with this id goes to the queue that syscall programs resume. */
#define JOB_ID_SEND	18

__u32 job_id;
/* serve() drops the continuations that it takes out, it does not call them. */
bool drop_served;
/* serve() throws with a continuation in its hands: the landing pad drops it. */
bool throw_served;
__u64 declined, later, served, destroyed, dropped;
/* The jobs that a continuation ended itself, with bpf_testmod_job_done(). */
__u64 finished;
/* The jobs that a syscall program resumed from the queue "sys", and then from the map. */
__u64 sent, kept_resumed;

/* The queue of the program: one parked job. */
struct kept {
	struct bpf_coro_syscall __kptr *coro;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct kept);
} kept SEC(".maps");

/*
 * The frame of a job, as a compiler lays out the frame of a coroutine: the resume function,
 * the destroy function, and then what the coroutine keeps, which is the job.
 */
#define JOB_FRAME_SIZE	24

/* The kernel takes the job back, or a program drops its continuation. */
static __noinline __used void job_destroy(void *frame)
{
	__u64 *f = frame;

	destroyed++;
	bpf_testmod_job_abandon((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

/* serve() called the continuation, in a kernel thread: the job is done. */
static __noinline __used void job_served(void *frame)
{
	__u64 *f = frame;

	served++;
	/* The landing pad ends the job with the end that the graph has for "served". */
	if (bpf_testmod_job_id((struct bpf_testmod_job *)f[2]) == JOB_ID_THROW_SERVED)
		bpf_throw(0);
	finished++;
	bpf_testmod_job_done((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

/* A syscall program took the parked job out of the map and called it: the job ends. */
static __noinline __used void job_kept(void *frame)
{
	__u64 *f = frame;

	kept_resumed++;
	bpf_testmod_job_abandon((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

/*
 * A syscall program took the job out of the queue "sys" and called it. The job is parked:
 * the pointer to the frame goes into the map, with bpf_kptr_xchg().
 */
static __noinline __used void job_sent(void *frame)
{
	struct bpf_coro_syscall *coro;
	__u64 *f = frame;
	struct kept *k;
	__u32 idx = 0;

	sent++;
	f[0] = (__u64)job_kept;
	coro = bpf_coro_park_syscall(frame);
	k = bpf_map_lookup_elem(&kept, &idx);
	if (k)
		coro = bpf_kptr_xchg(&k->coro, coro);
	if (coro)
		bpf_coro_drop_syscall(coro);
}

/* The module resumed the job, in softirq context. It goes on to the queue "served". */
static __noinline __used void job_later(void *frame)
{
	__u64 *f = frame;

	later++;
	/* The landing pad ends the job and frees the frame. */
	if (bpf_testmod_job_id((struct bpf_testmod_job *)f[2]) == JOB_ID_THROW_LATER)
		bpf_throw(0);
	f[0] = (__u64)job_served;
	bpf_testmod_job_hand(frame);
}

SEC("struct_ops/start")
int BPF_PROG(job_start, struct bpf_testmod_job *job)
{
	__u64 *f;

	/* The module declines to prepare a job with an odd id. */
	if (!bpf_testmod_job_try_prepare(job)) {
		declined++;
		bpf_testmod_job_abandon(job);
		return 0;
	}
	/* The landing pad ends the job with the kfunc that the graph has for "ready". */
	if (bpf_testmod_job_id(job) == JOB_ID_THROW)
		bpf_throw(0);
	f = bpf_coro_frame_alloc(JOB_FRAME_SIZE, NULL);
	if (!f) {
		bpf_testmod_job_abandon(job);
		return -1;
	}
	f[0] = (__u64)job_later;
	f[1] = (__u64)job_destroy;
	f[2] = (__u64)job;
	if (bpf_testmod_job_id(job) == JOB_ID_SEND) {
		f[0] = (__u64)job_sent;
		bpf_testmod_job_send(f);
		return 0;
	}
	bpf_testmod_job_defer(f);
	return 0;
}

SEC("struct_ops/serve")
void BPF_PROG(job_serve)
{
	struct bpf_testmod_job_cont *cont;

	cont = bpf_testmod_job_next();
	if (!cont)
		return;
	if (drop_served) {
		dropped++;
		bpf_testmod_job_cont_drop(cont);
		return;
	}
	if (throw_served)
		bpf_throw(0);
	/* What a compiler emits for a coroutine handle: the function is in the frame. */
	((void (*)(void *))((void **)cont)[0])(cont);
}

SEC(".struct_ops.link")
struct bpf_testmod_job_ops job_ops = {
	.start = (void *)job_start,
	.serve = (void *)job_serve,
};

/*
 * Take a job out of the queue "sys" and resume it. The test binds this program to the
 * member start(), whose frames it calls. Returns 1 if the queue has nothing for it.
 */
SEC("syscall")
int take_job(void *ctx)
{
	struct bpf_testmod_job_sys *cont = bpf_testmod_job_sys_next();

	if (!cont)
		return 1;
	bpf_rcu_read_lock();
	((void (*)(void *))((void **)cont)[0])(cont);
	bpf_rcu_read_unlock();
	return 0;
}

/* The same program, bound to nothing: the queue has no frame that it may call. */
SEC("syscall")
int take_job_unbound(void *ctx)
{
	struct bpf_testmod_job_sys *cont = bpf_testmod_job_sys_next();

	if (!cont)
		return 1;
	bpf_rcu_read_lock();
	((void (*)(void *))((void **)cont)[0])(cont);
	bpf_rcu_read_unlock();
	return 0;
}

static __always_inline struct bpf_coro_syscall *take_kept(void)
{
	struct kept *k;
	__u32 idx = 0;

	k = bpf_map_lookup_elem(&kept, &idx);
	return k ? bpf_kptr_xchg(&k->coro, NULL) : NULL;
}

/* Resume the job that is parked in the map. Returns 1 if there is none. */
SEC("syscall")
int resume_kept(void *ctx)
{
	struct bpf_coro_syscall *coro = take_kept();

	if (!coro)
		return 1;
	bpf_rcu_read_lock();
	((void (*)(void *))((void **)coro)[0])(coro);
	bpf_rcu_read_unlock();
	return 0;
}

/* Drop the job that is parked in the map: the kernel destroys its frame. Bound as well. */
SEC("syscall")
int drop_kept(void *ctx)
{
	struct bpf_coro_syscall *coro = take_kept();

	if (!coro)
		return 1;
	bpf_coro_drop_syscall(coro);
	return 0;
}

SEC("syscall")
int run_job(void *ctx)
{
	return bpf_testmod_job_run(job_id);
}

SEC("syscall")
int hold_jobs(void *ctx)
{
	bpf_testmod_job_hold(true);
	return 0;
}

SEC("syscall")
int release_jobs(void *ctx)
{
	bpf_testmod_job_hold(false);
	return 0;
}

/* Returns the number of jobs that have not ended. */
SEC("syscall")
int sync_jobs(void *ctx)
{
	bpf_testmod_job_sync();
	return bpf_testmod_job_pending();
}

SEC("syscall")
int flush_jobs(void *ctx)
{
	bpf_testmod_job_flush();
	return bpf_testmod_job_pending();
}

SEC("syscall")
int job_result(void *ctx)
{
	return bpf_testmod_job_result(job_id);
}
