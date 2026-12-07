// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

#include "bpf_experimental.h"
#include <bpf/bpf_helpers.h>
#include <errno.h>
#include "bpf_misc.h"

char _license[] SEC("license") = "GPL";

/* The kfuncs of the module that watches a thread, see test_kmods/bpf_testmod_kthread.c. */
extern void bpf_testmod_kthread_watch(struct task_struct *task, __u32 slow) __ksym;
extern int bpf_testmod_kthread_in_body(void) __ksym;
extern int bpf_testmod_kthread_ended(void) __ksym;
extern int bpf_testmod_kthread_in_call(void) __ksym;
extern int bpf_testmod_kthread_notify(__u32 on) __ksym;

#define LOOP_BOUND	(1 << 23)	/* BPF_MAX_LOOPS */
/* The body looks at what the test wants this often. */
#define PARK_NS		(1000 * 1000ULL)
/* What the body returns when the test tells it to end. */
#define BODY_RET	7

struct thread_slot {
	struct task_struct __kptr *task;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct thread_slot);
} thread SEC(".maps");

/* The context of create_thread(). */
struct end_args {
	__u32 start;		/* start the thread */
	__u32 slow;		/* the notifier of the module keeps the thread for a while */
};

__u32 runs;			/* entries of the body */
__u32 end_now;			/* set by the test: the body returns BODY_RET */
int body_in_body = -1;		/* what the module saw of the body of the thread */

static __u32 load(__u32 *p)
{
	return *(volatile __u32 *)p;
}

/* The body of the thread: sleep until the test tells it to return, or a program stops it. */
static int body(__u64 arg)
{
	body_in_body = bpf_testmod_kthread_in_body();
	__sync_fetch_and_add(&runs, 1);
	bpf_repeat(LOOP_BOUND) {
		if (bpf_kthread_should_stop())
			return 0;
		if (load(&end_now))
			return BODY_RET;
		bpf_task_park(PARK_NS, 0);
	}
	return -ETIME;
}

/* Create a thread, and have the module watch it before its body can run. */
SEC("syscall")
int create_thread(struct end_args *args)
{
	struct thread_slot *slot;
	struct task_struct *task;
	__u32 key = 0;
	int ret;

	slot = bpf_map_lookup_elem(&thread, &key);
	if (!slot)
		return -ENOENT;
	task = bpf_kthread_create(body, 0, 0);
	if (!task)
		return -EAGAIN;
	bpf_testmod_kthread_watch(task, args->slow);
	if (args->start) {
		ret = bpf_kthread_start(task, 0);
		if (ret) {
			bpf_kthread_stop(task, 0);
			bpf_task_release(task);
			return ret;
		}
	}
	task = bpf_kptr_xchg(&slot->task, task);
	if (task)
		bpf_task_release(task);
	return 0;
}

/* Stop the thread and wait for it. Returns what its body returned. */
SEC("syscall")
int stop_thread(void *ctx)
{
	struct thread_slot *slot;
	struct task_struct *task;
	__u32 key = 0;
	int ret;

	slot = bpf_map_lookup_elem(&thread, &key);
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
int ended(void *ctx)
{
	return bpf_testmod_kthread_ended();
}

SEC("syscall")
int in_call(void *ctx)
{
	return bpf_testmod_kthread_in_call();
}

/* What the module sees of a task that is no BPF kthread. */
SEC("syscall")
int in_body(void *ctx)
{
	return bpf_testmod_kthread_in_body();
}

SEC("syscall")
int notify_on(void *ctx)
{
	return bpf_testmod_kthread_notify(1);
}

SEC("syscall")
int notify_off(void *ctx)
{
	return bpf_testmod_kthread_notify(0);
}
