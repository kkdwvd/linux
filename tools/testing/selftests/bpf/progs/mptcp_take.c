// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

/*
 * The takes of the subflows of an MPTCP connection, see net/mptcp/take.c. The extension is
 * a struct bpf_mptcp_take_ops: take() suspends the take of a subflow into an instance of the
 * queue "take". Two BPF threads serve one instance each. The body of a thread is code of
 * the syscall program that created it: with bottom halves off it takes the continuations
 * out and calls them, or drops them. A tracing program counts the takes that the keeper of
 * the queue gives back. See prog_tests/mptcp_take.c.
 */
#include <vmlinux.h>
#include <errno.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"

char _license[] SEC("license") = "GPL";

/* Longer than the test waits, so that a lost wake shows as a take that the kernel ran. */
#define PARK_TIMEOUT_NS (10ULL * 1000 * 1000 * 1000)
#define WORKERS 2

/* The frame of a take: the resume function, the destroy function, and the subflow. */
#define TAKE_FRAME_SIZE 24

struct worker_slot {
	struct task_struct __kptr *task;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, WORKERS);
	__type(key, __u32);
	__type(value, struct worker_slot);
} workers SEC(".maps");

/* The context of create_worker(), stop_worker() and wake_worker(). */
struct take_args {
	__u32 worker;
};

/* Set by the test: the instance of the queue that each worker serves. */
__u32 queues[WORKERS];
/* Set by the test: what the sockops program asks for. */
__u32 ask = 1;
__u32 asked;		/* subflows that the sockops program asked for */
__u32 unsupported;	/* connections that it was refused for */
int ask_ret;		/* what the last request returned */

/* Set by the test: what the extension and the workers do with a take. */
bool leave;		/* take() leaves the push to the caller */
bool bad_queue;		/* take() suspends into an instance that does not exist */
bool drop_it;		/* a worker drops the continuation */
bool destroy_it;	/* a worker calls the destroy function of the continuation */
bool idle;		/* a worker does not look at its queue */
bool hold;		/* a worker keeps a continuation in its hands until the test lets go */
bool stall;		/* a take that has ended waits before its push until the test lets go */

__u64 entered;		/* takes that take() got */
__u64 nested;		/* of them, takes that a take at a worker started for another subflow */
__u64 suspended;	/* takes that take() suspended */
__u64 left;		/* takes that take() left to the caller */
__u64 dropped;		/* continuations that a worker dropped */
__u64 destroyed;	/* takes that a destroy function pushed */
__u64 destroy_calls;	/* times that a worker called a destroy function */
__u64 holding;		/* continuations that a worker kept in its hands */
__u64 let_go_ns;	/* when a worker last let go of one, by bpf_ktime_get_ns() */
__u64 stalled;		/* takes that waited before their push */
__u64 stall_over;	/* of them, takes that went on to their push */
__u64 takes[WORKERS];	/* continuations that each worker called */
__u64 looks[WORKERS];	/* times that each worker asked its queue for a continuation */
__u64 idles[WORKERS];	/* times that each worker found that it is not to ask */
__u64 back_server;	/* takes that the keeper gave back because their thread ended */
__u64 back_other;	/* takes that the keeper gave back for another cause */
/* The CPU that a worker calls a continuation on, with bottom halves off. -1: it calls none. */
__s32 calling[WORKERS] = { -1, -1 };

static __u32 load(__u32 *p)
{
	return *(volatile __u32 *)p;
}

/* A worker called the continuation: the worker pushes the share of the subflow. */
static __noinline __used void take_handed(void *frame)
{
	__u64 *f = frame;

	bpf_mptcp_take_push((struct mptcp_subflow_context *)f[2]);
}

/*
 * A queue that programs resume wants a destroy function in every frame. The kernel does not
 * call it for a frame in a subflow: it pushes for such a take without the program. A worker
 * can call it in place of the resume function. It has the take at "handed" too, and the
 * worker pushes.
 */
static __noinline __used void take_destroy(void *frame)
{
	__u64 *f = frame;

	__sync_fetch_and_add(&destroyed, 1);
	bpf_mptcp_take_push((struct mptcp_subflow_context *)f[2]);
}

/* Wake the worker @w. The take is in its queue by now. */
static __always_inline void wake(__u32 w)
{
	struct worker_slot *slot = bpf_map_lookup_elem(&workers, &w);
	struct task_struct *task;

	if (!slot)
		return;
	task = slot->task;
	if (task)
		bpf_task_wake(task, 0);
}

/* The takes of a connection go to the two workers by the number of the subflow. */
SEC("struct_ops/take")
void BPF_PROG(take_place, struct mptcp_subflow_context *subflow)
{
	__u32 w = subflow->subflow_id & (WORKERS - 1);
	__s32 cpu = bpf_get_smp_processor_id();
	__u64 *f;

	__sync_fetch_and_add(&entered, 1);
	/* A worker has bottom halves off while it calls, so this code runs inside that call. */
	if (cpu == calling[0] || cpu == calling[1])
		__sync_fetch_and_add(&nested, 1);
	if (leave) {
		__sync_fetch_and_add(&left, 1);
		bpf_mptcp_take_push(subflow);
		return;
	}
	f = bpf_coro_frame_alloc_mptcp_subflow(TAKE_FRAME_SIZE, subflow);
	if (!f) {
		bpf_mptcp_take_push(subflow);
		return;
	}
	f[0] = (__u64)take_handed;
	f[1] = (__u64)take_destroy;
	f[2] = (__u64)subflow;
	bpf_mptcp_take_enqueue(f, bad_queue ? 1 << 20 : load(&queues[w]));
	__sync_fetch_and_add(&suspended, 1);
	wake(w);
}

SEC(".struct_ops.link")
struct bpf_mptcp_take_ops take_ops = {
	.take = (void *)take_place,
};

/* How long a worker keeps a continuation in its hands at most, if the test does not let go. */
#define HOLD_NS (1000ULL * 1000 * 1000)

/*
 * The body of a worker. With bottom halves off it takes a continuation out of its queue and
 * calls it, or drops it. It waits for work in bpf_task_park(), with bottom halves on and no
 * continuation in its hands.
 */
static int worker(__u64 arg)
{
	__u32 i = arg & (WORKERS - 1);
	struct bpf_mptcp_take_cont *cont;
	__u64 until;

	bpf_repeat(BPF_MAX_LOOPS) {
		if (bpf_kthread_should_stop())
			return 0;
		if (idle) {
			idles[i]++;
			bpf_task_park(PARK_TIMEOUT_NS, 0);
			continue;
		}
		looks[i]++;
		bpf_local_bh_disable();
		cont = bpf_mptcp_take_dequeue(load(&queues[i]));
		if (!cont) {
			bpf_local_bh_enable();
			bpf_task_park(PARK_TIMEOUT_NS, 0);
			continue;
		}
		if (drop_it) {
			__sync_fetch_and_add(&dropped, 1);
			bpf_mptcp_take_drop(cont);
			bpf_local_bh_enable();
			continue;
		}
		if (*(volatile bool *)&hold) {
			/* A worker cannot sleep with a continuation. It spins, bottom halves off. */
			__sync_fetch_and_add(&holding, 1);
			until = bpf_ktime_get_ns() + HOLD_NS;
			bpf_repeat(BPF_MAX_LOOPS) {
				if (!*(volatile bool *)&hold || bpf_ktime_get_ns() > until)
					break;
			}
			let_go_ns = bpf_ktime_get_ns();
		}
		takes[i]++;
		calling[i] = bpf_get_smp_processor_id();
		/*
		 * What a compiler emits for a coroutine handle: the function is in the frame. A
		 * program reads each function at its own offset from the handle. The count
		 * behind one call keeps the compiler from making one load with a computed
		 * offset of the two.
		 */
		if (*(volatile bool *)&destroy_it) {
			((void (*)(void *))((void **)cont)[1])(cont);
			__sync_fetch_and_add(&destroy_calls, 1);
		} else {
			((void (*)(void *))((void **)cont)[0])(cont);
		}
		calling[i] = -1;
		bpf_local_bh_enable();
	}
	return -ETIME;
}

/*
 * Create and start a worker. The body of the worker is code of this program, and it takes
 * the frames of take() out. So the program names the program of take(): libbpf loads that
 * one first, and binds this one to it.
 */
SEC("syscall")
__coro_prog(take_place)
int create_worker(struct take_args *args)
{
	struct worker_slot *slot;
	struct task_struct *task;
	__u32 i = args->worker;
	int ret;

	slot = bpf_map_lookup_elem(&workers, &i);
	if (!slot)
		return -ENOENT;
	task = bpf_kthread_create(worker, i, 0);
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

/* Stop a worker and wait for it. Returns what its body returned. */
SEC("syscall")
int stop_worker(struct take_args *args)
{
	struct worker_slot *slot;
	struct task_struct *task;
	__u32 i = args->worker;
	int ret;

	slot = bpf_map_lookup_elem(&workers, &i);
	if (!slot)
		return -ENOENT;
	task = bpf_kptr_xchg(&slot->task, NULL);
	if (!task)
		return -ESRCH;
	ret = bpf_kthread_stop(task, 0);
	bpf_task_release(task);
	return ret;
}

/* Wake a worker, for the test: it reads what the test set. */
SEC("syscall")
int wake_worker(struct take_args *args)
{
	bpf_rcu_read_lock();
	wake(args->worker);
	bpf_rcu_read_unlock();
	return 0;
}

/*
 * The keeper gives a take back to the kernel, which pushes for it. Count the takes by the
 * cause. The keeper says the same for the queues of every path.
 */
SEC("tp_btf/bpf_coro_queue_back")
int BPF_PROG(take_back, const struct bpf_coro_queue *q, const struct bpf_coro_instance *inst,
	     const struct bpf_coro_link *link, enum bpf_coro_queue_cause cause)
{
	static const char path[] = "mptcp_take";
	char graph[16];

	if (bpf_probe_read_kernel_str(graph, sizeof(graph), BPF_CORE_READ(q, graph, name)) < 0 ||
	    bpf_strncmp(graph, sizeof(path), path))
		return 0;
	if (cause == BPF_CORO_QUEUE_SERVER)
		__sync_fetch_and_add(&back_server, 1);
	else
		__sync_fetch_and_add(&back_other, 1);
	return 0;
}

/* Ask for every connection of the cgroup, once a subflow of it is established. */
SEC("sockops")
int take_sock(struct bpf_sock_ops *skops)
{
	struct bpf_sock_ops_kern *kern;
	int ret;

	if (skops->op != BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB &&
	    skops->op != BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB)
		return 1;
	kern = bpf_cast_to_kern_ctx(skops);
	ret = bpf_mptcp_push_by_executor(kern, load(&ask));
	if (ret == -EOPNOTSUPP) {
		__sync_fetch_and_add(&unsupported, 1);
		return 1;
	}
	ask_ret = ret;
	__sync_fetch_and_add(&asked, 1);
	return 1;
}

/*
 * The entry of the push of a take that a thread ended or that the kernel hands back. The link
 * of the subflow is idle by now, so the subflow can leave its connection, and the push has not
 * taken the lock of the subflow yet. The test keeps the take here while it closes the
 * connection. The caller has bottom halves off, so this code spins.
 */
SEC("fentry/mptcp_subflow_take")
int BPF_PROG(take_stall, struct mptcp_subflow_context *subflow)
{
	__u64 until;

	if (!*(volatile bool *)&stall)
		return 0;
	__sync_fetch_and_add(&stalled, 1);
	until = bpf_ktime_get_ns() + HOLD_NS;
	bpf_repeat(BPF_MAX_LOOPS) {
		if (!*(volatile bool *)&stall || bpf_ktime_get_ns() > until)
			break;
	}
	__sync_fetch_and_add(&stall_over, 1);
	return 0;
}
