// SPDX-License-Identifier: GPL-2.0
/*
 * BPF kthreads that serve the queues of a computation graph. The path is "testmod_job" of
 * bpf_testmod, see test_kmods/bpf_testmod_graph.h. The member start() suspends a job into the
 * queue "sys_slow" or into the queue "sys", which syscall programs resume, and wakes the
 * thread that serves the queue. The body of a thread is code of the syscall program that
 * created it. It takes the continuations out and calls them. See
 * prog_tests/computation_graph_kthread.c.
 */
#include <vmlinux.h>
#include <errno.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"
#include "../test_kmods/bpf_testmod.h"
#include "../test_kmods/bpf_testmod_kfunc.h"

extern void *bpf_coro_frame_alloc(__u64 size, void *ctx) __ksym;
extern void bpf_coro_frame_free(void *frame) __ksym;

char _license[] SEC("license") = "GPL";

/* A job with this id goes to the queue "sys_slow". Its continuation sleeps. */
#define JOB_ID_SLOW	2
/* A job with this id goes to the queue "sys". Its continuation does not sleep. */
#define JOB_ID_FAST	4
/* This one goes to the queue "sys_slow" too. Its continuation throws after it has slept. */
#define JOB_ID_THROW	6

/* The threads: one serves the queue "sys_slow", and one serves the queue "sys". */
#define EXEC_SLOW	0
#define EXEC_FAST	1
#define NR_EXEC		2

/* Longer than a test waits, so that a lost wake fails the test. */
#define PARK_TIMEOUT_NS	(10ULL * 1000 * 1000 * 1000)

struct thread_slot {
	struct task_struct __kptr *task;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, NR_EXEC);
	__type(key, __u32);
	__type(value, struct thread_slot);
} threads SEC(".maps");

/* The context of start_executor() and stop_executor(). */
struct exec_args {
	__u32 idx;
};

__u32 job_id;
/* The thread of each queue, as its body read it. */
__u32 tids[NR_EXEC];
/* The task that ran the last continuation of each queue. */
__u32 ran_tid[NR_EXEC];
/* The continuations that the thread of "sys_slow" took out. It drops every other one. */
__u32 taken;
__u64 slow, fast, dropped, destroyed;
/* The jobs that a continuation of "sys_slow" ended itself, with bpf_testmod_job_done(). */
__u64 finished;

/* The frame of a job: the resume function, the destroy function, and the job. */
#define JOB_FRAME_SIZE	24

/* The kernel takes the job back, or a thread drops its continuation. It does not sleep. */
static __noinline __used void job_destroy(void *frame)
{
	__u64 *f = frame;

	destroyed++;
	bpf_testmod_job_abandon((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

/* A thread called the continuation where it may sleep: the job waits, and is done. */
static __noinline __used void job_sent_slow(void *frame)
{
	__u64 *f = frame;

	slow++;
	ran_tid[EXEC_SLOW] = bpf_testmod_job_tid((struct bpf_testmod_job *)f[2]);
	bpf_testmod_job_wait((struct bpf_testmod_job *)f[2]);
	/* The landing pad ends the job. The thread that called is unwound too, and ends. */
	if (bpf_testmod_job_id((struct bpf_testmod_job *)f[2]) == JOB_ID_THROW)
		bpf_throw(0);
	finished++;
	bpf_testmod_job_done((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

/* A thread called the continuation in a read section of RCU: the job ends. */
static __noinline __used void job_sent(void *frame)
{
	__u64 *f = frame;

	fast++;
	ran_tid[EXEC_FAST] = bpf_testmod_job_tid((struct bpf_testmod_job *)f[2]);
	bpf_testmod_job_abandon((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

/* Wake the thread that serves a queue, if there is one. The job is in the queue by now. */
static __always_inline void wake(__u32 idx)
{
	struct thread_slot *slot = bpf_map_lookup_elem(&threads, &idx);
	struct task_struct *task;

	if (!slot)
		return;
	task = slot->task;
	if (task)
		bpf_task_wake(task, 0);
}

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
	if (id == JOB_ID_FAST) {
		f[0] = (__u64)job_sent;
		bpf_testmod_job_send(f);
		wake(EXEC_FAST);
		return 0;
	}
	f[0] = (__u64)job_sent_slow;
	bpf_testmod_job_send_slow(f);
	wake(EXEC_SLOW);
	return 0;
}

SEC(".struct_ops.link")
struct bpf_testmod_job_ops job_ops = {
	.start = (void *)job_start,
};

/*
 * The body of the thread that serves the queue "sys_slow". It calls a continuation where
 * it may sleep itself, outside a read section of RCU, and it drops every other one. It
 * waits for work in bpf_task_park(), with no continuation in its hands.
 */
static int serve_slow(__u64 arg)
{
	struct bpf_testmod_job_sys_slow *cont;

	tids[EXEC_SLOW] = bpf_get_current_pid_tgid();
	bpf_repeat(BPF_MAX_LOOPS) {
		if (bpf_kthread_should_stop())
			return 0;
		cont = bpf_testmod_job_sys_slow_next();
		if (!cont) {
			bpf_task_park(PARK_TIMEOUT_NS, 0);
			continue;
		}
		if (taken++ & 1) {
			dropped++;
			bpf_testmod_job_sys_slow_drop(cont);
			continue;
		}
		/* What a compiler emits for a coroutine handle: the function is in the frame. */
		((void (*)(void *))((void **)cont)[0])(cont);
	}
	return -ETIME;
}

/*
 * The body of the thread that serves the queue "sys". The continuations of this queue do
 * not sleep, so the body calls them in a read section of RCU, as a member that is not
 * sleepable would.
 */
static int serve_fast(__u64 arg)
{
	struct bpf_testmod_job_sys *cont;

	tids[EXEC_FAST] = bpf_get_current_pid_tgid();
	bpf_repeat(BPF_MAX_LOOPS) {
		if (bpf_kthread_should_stop())
			return 0;
		cont = bpf_testmod_job_sys_next();
		if (!cont) {
			bpf_task_park(PARK_TIMEOUT_NS, 0);
			continue;
		}
		bpf_rcu_read_lock();
		((void (*)(void *))((void **)cont)[0])(cont);
		bpf_rcu_read_unlock();
	}
	return -ETIME;
}

/*
 * Create and start the thread of a queue. The program is bound to the member start(): the
 * body of the thread is code of this program, and it takes the frames of start() out.
 */
SEC("syscall")
__coro_prog(job_start)
int start_executor(struct exec_args *args)
{
	struct thread_slot *slot;
	struct task_struct *task;
	__u32 idx = args->idx;
	int ret;

	slot = bpf_map_lookup_elem(&threads, &idx);
	if (!slot)
		return -ENOENT;
	if (idx == EXEC_FAST)
		task = bpf_kthread_create(serve_fast, 0, 0);
	else
		task = bpf_kthread_create(serve_slow, 0, 0);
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
int stop_executor(struct exec_args *args)
{
	struct thread_slot *slot;
	struct task_struct *task;
	__u32 idx = args->idx;
	int ret;

	slot = bpf_map_lookup_elem(&threads, &idx);
	if (!slot)
		return -ENOENT;
	task = bpf_kptr_xchg(&slot->task, NULL);
	if (!task)
		return -ESRCH;
	ret = bpf_kthread_stop(task, 0);
	bpf_task_release(task);
	return ret;
}

SEC("syscall")
int run_job(void *ctx)
{
	return bpf_testmod_job_run(job_id);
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
