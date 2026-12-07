// SPDX-License-Identifier: GPL-2.0
/*
 * Queues of a computation graph that are served where code may sleep, see
 * BPF_COMPUTE_Q_SLEEPS. The path is "testmod_job" of bpf_testmod, see
 * test_kmods/bpf_testmod_graph.h. A job goes to the queue "nap", which the module resumes
 * from a kernel thread, to the queue "slow", which the sleepable member serve() resumes, or
 * to the queue "sys_slow", which a sleepable syscall program resumes. Each continuation
 * sleeps in bpf_testmod_job_wait(). See prog_tests/computation_graph_sleeps.c.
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

/* A job with this id goes to the queue "nap", and from there to the queue "slow". */
#define JOB_ID_NAP		2
/* A job with this id goes to the queue "slow" at once. */
#define JOB_ID_SLOW		4
/* A job with this id goes to the queue "sys_slow". */
#define JOB_ID_SEND_SLOW	6
/* The continuation throws after it has slept, in the queue "nap" or in the queue "slow". */
#define JOB_ID_THROW_NAPPED	8
#define JOB_ID_THROW_SLOW	10

__u32 job_id;
/* serve() drops the continuations that it takes out, it does not call them. */
bool drop_slow;
/* serve() calls the destroy function of the continuation, in a read section of RCU. */
bool destroy_slow;
/* serve() throws with a continuation in its hands: the landing pad drops it. */
bool throw_serve;
__u64 napped, slow, sent_slow, destroyed, dropped;
/* The jobs that a continuation ended itself, with bpf_testmod_job_done(). */
__u64 finished;

/* The frame of a job: the resume function, the destroy function, and the job. */
#define JOB_FRAME_SIZE	24

/* The kernel takes the job back, or a program drops its continuation. It does not sleep. */
static __noinline __used void job_destroy(void *frame)
{
	__u64 *f = frame;

	destroyed++;
	bpf_testmod_job_abandon((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

/* serve() called the continuation where it may sleep: the job waits, and is done. */
static __noinline __used void job_slow(void *frame)
{
	__u64 *f = frame;

	slow++;
	bpf_testmod_job_wait((struct bpf_testmod_job *)f[2]);
	/* The landing pad ends the job after the sleep, and the pad of serve() runs too. */
	if (bpf_testmod_job_id((struct bpf_testmod_job *)f[2]) == JOB_ID_THROW_SLOW)
		bpf_throw(0);
	finished++;
	bpf_testmod_job_done((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

/*
 * The module resumed the job with bpf_coro_run_sleepable(), in a kernel thread. The job
 * waits, and goes on to the queue "slow".
 */
static __noinline __used void job_napped(void *frame)
{
	__u64 *f = frame;

	napped++;
	bpf_testmod_job_wait((struct bpf_testmod_job *)f[2]);
	/* The landing pad ends the job after the sleep and frees the frame. */
	if (bpf_testmod_job_id((struct bpf_testmod_job *)f[2]) == JOB_ID_THROW_NAPPED)
		bpf_throw(0);
	f[0] = (__u64)job_slow;
	bpf_testmod_job_hand_slow(frame);
}

/* A syscall program called the continuation where it may sleep. It is code of that type. */
static __noinline __used void job_sent_slow(void *frame)
{
	__u64 *f = frame;

	sent_slow++;
	bpf_testmod_job_wait((struct bpf_testmod_job *)f[2]);
	finished++;
	bpf_testmod_job_done((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

/* The member that suspends is not sleepable. Its continuations are. */
SEC("struct_ops/start")
int BPF_PROG(job_start, struct bpf_testmod_job *job)
{
	__u32 id = bpf_testmod_job_id(job);
	__u64 *f;

	bpf_testmod_job_prepare(job);
	f = bpf_coro_frame_alloc(JOB_FRAME_SIZE, NULL);
	if (!f) {
		bpf_testmod_job_abandon(job);
		return -1;
	}
	f[1] = (__u64)job_destroy;
	f[2] = (__u64)job;
	if (id == JOB_ID_SEND_SLOW) {
		f[0] = (__u64)job_sent_slow;
		bpf_testmod_job_send_slow(f);
		return 0;
	}
	if (id == JOB_ID_SLOW || id == JOB_ID_THROW_SLOW) {
		f[0] = (__u64)job_slow;
		bpf_testmod_job_hand_slow(f);
		return 0;
	}
	f[0] = (__u64)job_napped;
	bpf_testmod_job_rest(f);
	return 0;
}

/* A sleepable member: it calls the continuation outside a read section of RCU. */
SEC("struct_ops.s/serve")
void BPF_PROG(job_serve)
{
	struct bpf_testmod_job_slow *cont;

	cont = bpf_testmod_job_slow_next();
	if (!cont)
		return;
	if (drop_slow) {
		dropped++;
		bpf_testmod_job_slow_drop(cont);
		return;
	}
	if (destroy_slow) {
		/* The destroy function does not sleep: it is called like that of any queue. */
		bpf_rcu_read_lock();
		((void (*)(void *))((void **)cont)[1])(cont);
		bpf_rcu_read_unlock();
		return;
	}
	if (throw_serve)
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
 * Take a job out of the queue "sys_slow" and resume it where it may sleep. The program is
 * bound to the member start(), whose frames it calls. Returns 1 if the queue has nothing for
 * it.
 */
SEC("syscall")
__coro_prog(job_start)
int take_slow_job(void *ctx)
{
	struct bpf_testmod_job_sys_slow *cont = bpf_testmod_job_sys_slow_next();

	if (!cont)
		return 1;
	((void (*)(void *))((void **)cont)[0])(cont);
	return 0;
}

/*
 * The same program, bound to run_job(), which sends no job to the queue: the queue has no
 * frame that it may call. A program that is bound to no program at all is not loaded.
 */
SEC("syscall")
__coro_prog(run_job)
int take_slow_job_stranger(void *ctx)
{
	struct bpf_testmod_job_sys_slow *cont = bpf_testmod_job_sys_slow_next();

	if (!cont)
		return 1;
	((void (*)(void *))((void **)cont)[0])(cont);
	return 0;
}

/* Drop a job of the queue "sys_slow": the kernel destroys its frame. Bound as well. */
SEC("syscall")
__coro_prog(job_start)
int drop_slow_job(void *ctx)
{
	struct bpf_testmod_job_sys_slow *cont = bpf_testmod_job_sys_slow_next();

	if (!cont)
		return 1;
	bpf_testmod_job_sys_slow_drop(cont);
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
