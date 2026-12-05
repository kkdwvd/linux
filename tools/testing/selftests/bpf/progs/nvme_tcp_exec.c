// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

/*
 * The work of nvme-tcp queues on a BPF kernel thread, see "The work of a queue on a BPF
 * thread" in drivers/nvme/host/tcp.c. The executor is bound to two queues of a controller and
 * runs their turns, the L queue first. See prog_tests/nvme_tcp_exec.c.
 */
#include "bpf_experimental.h"
#include <bpf/bpf_helpers.h>
#include <errno.h>
#include "bpf_misc.h"

char _license[] SEC("license") = "GPL";

#define LOOP_BOUND (1 << 23)	/* BPF_MAX_LOOPS */
#define PARK_TIMEOUT_NS (10ULL * 1000 * 1000 * 1000)
#define BPF_NVME_TCP_TURN 1
#define BPF_NVME_TCP_MORE 2

extern int bpf_nvme_tcp_bind(__u32 ctrl, __u32 qid, struct task_struct *task) __ksym;
extern int bpf_nvme_tcp_unbind(__u32 ctrl, __u32 qid) __ksym;
extern int bpf_nvme_tcp_round(__u32 ctrl, __u32 qid, __u32 budget) __ksym;
extern int bpf_nvme_tcp_owed(__u32 ctrl, __u32 qid) __ksym;

struct exec_slot {
	struct task_struct __kptr *task;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct exec_slot);
} executors SEC(".maps");

/* The context of the syscall programs below. */
struct exec_args {
	__u32 ctrl;
	__u32 qid;
};

__u32 ctrl;		/* set by the test: the controller's instance */
__u32 l_qid, t_qid;	/* set by the test: the queue served first, the other */
__u32 budget;		/* set by the test: the bytes of a T turn, 0 for all */
__u64 l_turns, t_turns;	/* turns that ran, by queue */
__u64 both_owed;	/* rounds that began with both queues owed */
__u64 l_first;		/* of those, rounds where the L queue's turn ran first */
__u64 parks;
int last_err;		/* the last error of a turn; a queue not bound yet is none */

/*
 * The body of the executor. Each round serves the L queue until it owes nothing. Then the T
 * queue gets one turn, unless the L queue became owed in between. The thread parks after a
 * round that ran no turn, and a kick wakes it.
 */
static int executor(__u64 arg)
{
	int l_owed, t_owed, ret;
	bool served;

	bpf_repeat(LOOP_BOUND) {
		bpf_repeat(LOOP_BOUND) {
			if (bpf_kthread_should_stop())
				return 0;
			served = false;
			l_owed = bpf_nvme_tcp_owed(ctrl, l_qid);
			t_owed = bpf_nvme_tcp_owed(ctrl, t_qid);
			if (l_owed == 1 && t_owed == 1)
				__sync_fetch_and_add(&both_owed, 1);
			bpf_repeat(64) {
				ret = bpf_nvme_tcp_round(ctrl, l_qid, 0);
				if (ret <= 0) {
					if (ret < 0 && ret != -ENOENT)
						last_err = ret;
					break;
				}
				__sync_fetch_and_add(&l_turns, 1);
				if (l_owed == 1 && t_owed == 1 && !served)
					__sync_fetch_and_add(&l_first, 1);
				served = true;
			}
			if (bpf_nvme_tcp_owed(ctrl, l_qid) == 1)
				continue;
			ret = bpf_nvme_tcp_round(ctrl, t_qid, budget);
			if (ret > 0) {
				__sync_fetch_and_add(&t_turns, 1);
				served = true;
			} else if (ret < 0 && ret != -ENOENT) {
				last_err = ret;
			}
			if (!served) {
				__sync_fetch_and_add(&parks, 1);
				bpf_task_park(PARK_TIMEOUT_NS, 0);
			}
		}
	}
	return -ETIME;
}

static void publish(struct task_struct *task)
{
	struct exec_slot *slot;
	__u32 idx = 0;

	slot = bpf_map_lookup_elem(&executors, &idx);
	if (slot)
		task = bpf_kptr_xchg(&slot->task, task);
	if (task)
		bpf_task_release(task);
}

static struct task_struct *take(void)
{
	struct exec_slot *slot;
	__u32 idx = 0;

	slot = bpf_map_lookup_elem(&executors, &idx);
	if (!slot)
		return NULL;
	return bpf_kptr_xchg(&slot->task, NULL);
}

SEC("syscall")
int create_executor(struct exec_args *args)
{
	struct task_struct *task;
	int ret;

	task = bpf_kthread_create(executor, 0, 0);
	if (!task)
		return -EAGAIN;
	ret = bpf_kthread_start(task, 0);
	if (ret) {
		bpf_kthread_stop(task, 0);
		bpf_task_release(task);
		return ret;
	}
	publish(task);
	return 0;
}

SEC("syscall")
int stop_executor(struct exec_args *args)
{
	struct task_struct *task;
	int ret;

	task = take();
	if (!task)
		return -ESRCH;
	ret = bpf_kthread_stop(task, 0);
	bpf_task_release(task);
	return ret;
}

/* Bind queue args->qid of controller args->ctrl to the executor. */
SEC("syscall")
int bind_queue(struct exec_args *args)
{
	struct task_struct *task;
	int ret;

	task = take();
	if (!task)
		return -ESRCH;
	ret = bpf_nvme_tcp_bind(args->ctrl, args->qid, task);
	publish(task);
	return ret;
}

/*
 * Bind it to the calling task, which is no BPF kernel thread. The kernel does not check what
 * the task is: the task runs the turns, or the work of the queue waits.
 */
SEC("syscall")
int bind_queue_to_current(struct exec_args *args)
{
	return bpf_nvme_tcp_bind(args->ctrl, args->qid, bpf_get_current_task_btf());
}

SEC("syscall")
int unbind_queue(struct exec_args *args)
{
	return bpf_nvme_tcp_unbind(args->ctrl, args->qid);
}

/* A turn from the calling task. The binding says whom a kick wakes, not who runs the turn. */
SEC("syscall")
int round_queue(struct exec_args *args)
{
	return bpf_nvme_tcp_round(args->ctrl, args->qid, 0);
}

/* Whether the queue is owed a turn, or -ENOENT if it is not bound. It runs no turn. */
SEC("syscall")
int owed_queue(struct exec_args *args)
{
	return bpf_nvme_tcp_owed(args->ctrl, args->qid);
}
