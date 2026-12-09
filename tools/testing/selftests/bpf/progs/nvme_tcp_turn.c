// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

/*
 * The turns of nvme-tcp queues as continuations, see "The turns of a queue" in
 * drivers/nvme/host/tcp.c and the path "nvme_tcp_turn" in drivers/nvme/host/tcp_graph.h.
 *
 * kick() is a coroutine by hand. Its frame is in the binding of the queue. It suspends the turn
 * into the queue "thread" of the binding, and the executor, a BPF kernel thread that the queues
 * are bound to, takes the continuation out and calls it. The continuation runs the turn. The
 * executor serves the L queue until it owes nothing before each turn of the T queue, as in
 * progs/nvme_tcp_exec.c. See prog_tests/nvme_tcp_turn.c.
 */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <errno.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"
#include "nvme_tcp_held.h"

char _license[] SEC("license") = "GPL";

#define LOOP_BOUND	(1 << 23)
#define PARK_NS		(10ULL * 1000 * 1000 * 1000)
#define FRAME		64
#define PATTERN		0x5a5aa5a5c3c33c3cULL
#define BPF_NVME_TCP_WAITS 3

/* What kick() does with a turn. */
enum {
	KICK_OWE,	/* gives it to the thread */
	KICK_NATIVE,	/* leaves it to bpf_nvme_tcp_round() */
	KICK_THROW,	/* throws with it: the landing pad leaves it to the round */
};

__u32 ctrl;		/* set by the test: the controller's instance */
__u32 l_qid, t_qid;	/* set by the test: the queue served first, the other */
__u32 budget;		/* set by the test: the bytes of a T turn, 0 for all */
int mode;		/* set by the test: what kick() does */
int drop;		/* set by the test: the executor drops what it takes */

/* By kick(). */
__u64 kicked, owed, declined, native, thrown;
/* By the continuation. */
__u64 resumed, intact, broken, ran, in_executor, in_other;
int run_err;		/* the last error of a turn that a continuation ran */
/* By the destroy function, which the kernel does not call: the frame is bare. */
__u64 destroyed;
/* By the executor. */
__u64 l_turns, t_turns, waits, waits_empty, taken, dropped, parks;
int last_err;
__u32 exec_pid;

/*
 * The continuation: the executor took the turn out and called this. The frame is as kick()
 * left it. The turn runs now, with no budget: the frame does not say which queue it is of.
 */
static __noinline __used void resume_fn(void *frame)
{
	__u64 *f = frame;
	struct nvme_tcp_exec *exec = (struct nvme_tcp_exec *)f[2];
	int ret;

	__sync_fetch_and_add(&resumed, 1);
	if (f[3] == PATTERN)
		__sync_fetch_and_add(&intact, 1);
	else
		__sync_fetch_and_add(&broken, 1);
	if ((__u32)bpf_get_current_pid_tgid() == exec_pid)
		__sync_fetch_and_add(&in_executor, 1);
	else
		__sync_fetch_and_add(&in_other, 1);
	ret = bpf_nvme_tcp_turn_run(exec, 0);
	if (ret > 0)
		__sync_fetch_and_add(&ran, 1);
	else
		run_err = ret;
}

static __noinline __used void destroy_fn(void *frame)
{
	__u64 *f = frame;

	__sync_fetch_and_add(&destroyed, 1);
	bpf_nvme_tcp_turn_native((struct nvme_tcp_exec *)f[2]);
}

SEC("struct_ops/kick")
void BPF_PROG(kick, struct nvme_tcp_exec *exec)
{
	__u64 *f;

	__sync_fetch_and_add(&kicked, 1);
	if (mode == KICK_NATIVE) {
		__sync_fetch_and_add(&native, 1);
		bpf_nvme_tcp_turn_native(exec);
		return;
	}
	f = bpf_coro_frame_alloc_turn(FRAME, (struct blk_mq_turn_host *)exec);
	if (!f) {
		bpf_nvme_tcp_turn_native(exec);
		return;
	}
	if (mode == KICK_THROW) {
		__sync_fetch_and_add(&thrown, 1);
		bpf_throw(0);
	}
	f[0] = (__u64)resume_fn;
	f[1] = (__u64)destroy_fn;
	f[2] = (__u64)exec;
	f[3] = PATTERN;
	if (bpf_nvme_tcp_owe(f)) {
		__sync_fetch_and_add(&owed, 1);
		return;
	}
	__sync_fetch_and_add(&declined, 1);
	bpf_nvme_tcp_turn_native(exec);
}

/* The test sets the controller before the load. */
SEC(".struct_ops.link")
struct bpf_nvme_tcp_ops turn_ops = {
	.kick = (void *)kick,
};

/*
 * The turns that the keeper took back of the path. It says so in its tracepoint, right
 * before the driver gets the turn.
 */
__u64 backs;

SEC("tp_btf/bpf_coro_queue_back")
int BPF_PROG(count_back, const struct bpf_coro_queue *q, const struct bpf_coro_instance *inst,
	     const struct bpf_coro_link *link, enum bpf_coro_queue_cause cause)
{
	static const char path[] = "nvme_tcp_turn";
	char graph[16];

	/* Other tests run paths of their own. */
	if (bpf_probe_read_kernel_str(graph, sizeof(graph), BPF_CORE_READ(q, graph, name)) < 0 ||
	    bpf_strncmp(graph, sizeof(path), path))
		return 0;
	__sync_fetch_and_add(&backs, 1);
	return 0;
}

/*
 * One round of queue @qid. Where kick() gave the turn to the thread, the round says so, and the
 * executor takes the turn out and calls it. The round after that returns what the turn did.
 * A turn that is not in the queue yet is with kick() on another CPU, which wakes the thread.
 */
static __always_inline int serve(__u32 qid, __u32 b)
{
	struct bpf_nvme_tcp_turn_cont *cont;
	int ret;

	ret = bpf_nvme_tcp_round(ctrl, qid, b);
	if (ret != BPF_NVME_TCP_WAITS)
		return ret;
	__sync_fetch_and_add(&waits, 1);
	cont = bpf_nvme_tcp_take(ctrl, qid);
	if (!cont) {
		__sync_fetch_and_add(&waits_empty, 1);
		return 0;
	}
	__sync_fetch_and_add(&taken, 1);
	if (drop) {
		__sync_fetch_and_add(&dropped, 1);
		bpf_nvme_tcp_turn_drop(cont);
	} else {
		coro_resume(cont);
	}
	return bpf_nvme_tcp_round(ctrl, qid, b);
}

/*
 * The body of the executor. Each round serves the L queue until it owes nothing. Then the T
 * queue gets one turn, unless the L queue became owed in between. The thread parks after a
 * round that ran no turn with neither queue owed, and a kick wakes it.
 */
static int executor(__u64 arg)
{
	bool served;
	int ret;

	exec_pid = (__u32)bpf_get_current_pid_tgid();
	bpf_repeat(LOOP_BOUND) {
		bpf_repeat(LOOP_BOUND) {
			if (bpf_kthread_should_stop())
				return 0;
			served = false;
			bpf_repeat(64) {
				ret = serve(l_qid, 0);
				if (ret <= 0) {
					if (ret < 0 && ret != -ENOENT)
						last_err = ret;
					break;
				}
				__sync_fetch_and_add(&l_turns, 1);
				served = true;
			}
			if (bpf_nvme_tcp_owed(ctrl, l_qid) == 1)
				continue;
			ret = serve(t_qid, budget);
			if (ret > 0) {
				__sync_fetch_and_add(&t_turns, 1);
				served = true;
			} else if (ret < 0 && ret != -ENOENT) {
				last_err = ret;
			}
			if (served || bpf_nvme_tcp_owed(ctrl, l_qid) == 1 ||
			    bpf_nvme_tcp_owed(ctrl, t_qid) == 1)
				continue;
			__sync_fetch_and_add(&parks, 1);
			bpf_task_park(PARK_NS, 0);
		}
	}
	return -ETIME;
}

struct exec_slot {
	struct task_struct __kptr *task;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct exec_slot);
} executors SEC(".maps");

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

/* The context of the syscall programs below. */
struct exec_args {
	__u32 ctrl;
	__u32 qid;
};

/* Bound to kick(): the body of the thread is code of this program, and calls its frames. */
SEC("syscall")
__coro_prog(kick)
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

SEC("syscall")
int unbind_queue(struct exec_args *args)
{
	return bpf_nvme_tcp_unbind(args->ctrl, args->qid);
}

/* Whether the queue is owed a turn, or -ENOENT if it is not bound. It runs no turn. */
SEC("syscall")
int owed_queue(struct exec_args *args)
{
	return bpf_nvme_tcp_owed(args->ctrl, args->qid);
}
