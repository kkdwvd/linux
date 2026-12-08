// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

#include <vmlinux.h>
#include <errno.h>
#include <bpf/bpf_helpers.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"

/* System calls that syscall programs make for the thread that runs them and for its siblings. */
char _license[] SEC("license") = "GPL";

extern long bpf_sys_call(struct task_struct *task, __u32 nr, const __u64 *args,
			 __u32 args__sz) __weak __ksym;
extern struct task_struct *bpf_task_acquire(struct task_struct *task) __ksym;
extern void bpf_task_release(struct task_struct *task) __ksym;
extern struct task_struct *bpf_task_from_pid(s32 pid) __ksym;

/* For whom a call is made: the thread that runs the program, the registered owner, pid 1. */
enum { WHO_SELF, WHO_OWNER, WHO_INIT };

/* The context of call(): a call, for whom, and what it returned. */
struct call_ctx {
	__u32 nr;
	__u32 who;
	__u64 args[6];
	__s64 ret;
	/* call_twice() makes a second call, nr2 with args2, for the same thread */
	__u32 nr2;
	__u32 pad;
	__u64 args2[6];
	__s64 ret2;
};

struct owner_elem {
	struct task_struct __kptr *task;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, struct owner_elem);
} owners SEC(".maps");

static struct owner_elem *owner_slot(__u32 key)
{
	return bpf_map_lookup_elem(&owners, &key);
}

/* The thread that runs it becomes the owner. */
SEC("syscall")
int register_owner(void *ctx)
{
	struct owner_elem *elem = owner_slot(0);
	struct task_struct *task;

	if (!elem)
		return -ENOENT;
	task = bpf_task_acquire(bpf_get_current_task_btf());
	if (!task)
		return -ESRCH;
	task = bpf_kptr_xchg(&elem->task, task);
	if (task)
		bpf_task_release(task);
	return 0;
}

SEC("syscall")
int drop_owner(void *ctx)
{
	struct owner_elem *elem = owner_slot(0);
	struct task_struct *task;

	if (!elem)
		return -ENOENT;
	task = bpf_kptr_xchg(&elem->task, NULL);
	if (task)
		bpf_task_release(task);
	return 0;
}

/*
 * The owner is taken out of its slot for the call: a kptr taken out of a map
 * may be held across the call, which a pointer into the map is not.
 */
static long call_for(__u32 who, __u32 nr, const __u64 *args)
{
	struct owner_elem *elem;
	struct task_struct *task;
	long ret;

	switch (who) {
	case WHO_SELF:
		return bpf_sys_call(bpf_get_current_task_btf(), nr, args, 6 * sizeof(__u64));
	case WHO_INIT:
		task = bpf_task_from_pid(1);
		if (!task)
			return -ESRCH;
		ret = bpf_sys_call(task, nr, args, 6 * sizeof(__u64));
		bpf_task_release(task);
		return ret;
	case WHO_OWNER:
		elem = owner_slot(0);
		if (!elem)
			return -ENOENT;
		task = bpf_kptr_xchg(&elem->task, NULL);
		if (!task)
			return -ENOENT;
		ret = bpf_sys_call(task, nr, args, 6 * sizeof(__u64));
		task = bpf_kptr_xchg(&elem->task, task);
		if (task)
			bpf_task_release(task);
		return ret;
	}
	return -EINVAL;
}

SEC("syscall")
int call(struct call_ctx *ctx)
{
	__u64 args[6];

	__builtin_memcpy(args, ctx->args, sizeof(args));
	ctx->ret = call_for(ctx->who, ctx->nr, args);
	return 0;
}

/* Two calls in one run: what the first leaves behind is there for the second. */
SEC("syscall")
int call_twice(struct call_ctx *ctx)
{
	__u64 args[6];

	__builtin_memcpy(args, ctx->args, sizeof(args));
	ctx->ret = call_for(ctx->who, ctx->nr, args);
	__builtin_memcpy(args, ctx->args2, sizeof(args));
	ctx->ret2 = call_for(ctx->who, ctx->nr2, args);
	return 0;
}

/* The arguments are six words, no fewer. */
SEC("syscall")
int short_args(struct call_ctx *ctx)
{
	__u64 args[5] = {};

	ctx->ret = bpf_sys_call(bpf_get_current_task_btf(), ctx->nr, args, sizeof(args));
	return 0;
}

/* A BPF kthread is no thread of a user process: it has nobody's identity to make a call with. */
__u32 kthread_nr;
__s64 kthread_ret = 1;

static int kthread_body(__u64 arg)
{
	__u64 args[6] = {};

	kthread_ret = bpf_sys_call(bpf_get_current_task_btf(), kthread_nr, args, sizeof(args));
	return 0;
}

SEC("syscall")
int call_from_kthread(void *ctx)
{
	struct owner_elem *elem = owner_slot(1);
	struct task_struct *task;
	int err;

	if (!elem)
		return -ENOENT;
	task = bpf_kthread_create(kthread_body, 0, 0);
	if (!task)
		return -ENOMEM;
	err = bpf_kthread_start(task, 0);
	task = bpf_kptr_xchg(&elem->task, task);
	if (task)
		bpf_task_release(task);
	return err;
}

SEC("syscall")
int stop_kthread(void *ctx)
{
	struct owner_elem *elem = owner_slot(1);
	struct task_struct *task;
	int ret;

	if (!elem)
		return -ENOENT;
	task = bpf_kptr_xchg(&elem->task, NULL);
	if (!task)
		return -ENOENT;
	ret = bpf_kthread_stop(task, 0);
	bpf_task_release(task);
	return ret;
}
