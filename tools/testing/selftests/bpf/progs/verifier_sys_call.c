// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

#define BPF_NO_KFUNC_PROTOTYPES
#include <vmlinux.h>
#include <errno.h>
#include <bpf/bpf_helpers.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"

/* bpf_sys_call() is a park for the verifier: what survives it, and where it is refused. */
char _license[] SEC("license") = "GPL";

extern long bpf_sys_call(struct task_struct *task, __u32 nr, const __u64 *args,
			 __u32 args__sz) __weak __ksym;
extern struct task_struct *bpf_task_acquire(struct task_struct *task) __ksym;
extern void bpf_task_release(struct task_struct *task) __ksym;
extern void bpf_rcu_read_lock(void) __ksym;
extern void bpf_rcu_read_unlock(void) __ksym;

struct elem {
	__u64 value;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct elem);
} array SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct elem);
} hash SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4096);
} ringbuf SEC(".maps");

/* getppid() on x86-64 */
#define NR_GETPPID 110

static long getppid_for(struct task_struct *task)
{
	__u64 args[6] = {};

	return bpf_sys_call(task, NR_GETPPID, args, sizeof(args));
}

SEC("syscall")
__success
int array_value_survives(void *ctx)
{
	__u32 key = 0;
	struct elem *e = bpf_map_lookup_elem(&array, &key);

	if (!e)
		return 0;
	e->value = getppid_for(bpf_get_current_task_btf());
	return e->value != 0;
}

SEC("syscall")
__failure __msg("invalid mem access")
int hash_value_does_not(void *ctx)
{
	__u32 key = 0;
	struct elem *e = bpf_map_lookup_elem(&hash, &key);

	if (!e)
		return 0;
	getppid_for(bpf_get_current_task_btf());
	return e->value;
}

SEC("syscall")
__success
int task_reference_survives(void *ctx)
{
	struct task_struct *task = bpf_task_acquire(bpf_get_current_task_btf());
	long ret;

	if (!task)
		return 0;
	ret = getppid_for(task);
	ret += getppid_for(task);
	bpf_task_release(task);
	return ret != 0;
}

SEC("syscall")
__failure __msg("bpf_sys_call() with a reference from bpf_ringbuf_reserve() acquired at insn")
int ringbuf_reference_does_not(void *ctx)
{
	__u64 *rec = bpf_ringbuf_reserve(&ringbuf, sizeof(*rec), 0);

	if (!rec)
		return 0;
	*rec = getppid_for(bpf_get_current_task_btf());
	bpf_ringbuf_submit(rec, 0);
	return 0;
}

static int loop_cb(__u64 idx, void *ctx)
{
	getppid_for(bpf_get_current_task_btf());
	return 0;
}

SEC("syscall")
__failure __msg("bpf_sys_call() is not allowed in a callback")
int in_callback(void *ctx)
{
	bpf_loop(1, loop_cb, NULL, 0);
	return 0;
}

SEC("syscall")
__failure __msg("is sleepable within rcu_read_lock region")
int in_rcu_section(void *ctx)
{
	long ret;

	bpf_rcu_read_lock();
	ret = getppid_for(bpf_get_current_task_btf());
	bpf_rcu_read_unlock();
	return ret != 0;
}

SEC("tc")
__failure __msg("calling kernel function bpf_sys_call is not allowed")
int in_tc(struct __sk_buff *skb)
{
	return getppid_for(bpf_get_current_task_btf()) != 0;
}
