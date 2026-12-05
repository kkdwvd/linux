// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

/*
 * The split copy of a socket's send, see net/core/sock_copy.c. The extension is a struct
 * bpf_sock_copy_ops: run() cuts a run of a send's copy into pieces, and piece() offers each
 * piece to an instance of the queue "copy". Two BPF threads serve one instance each. The
 * body of a thread is code of the syscall program that created it: it takes the
 * continuations out and calls them, or drops them. A tracing program counts the pieces that
 * the keeper of the queue gives back. See prog_tests/sock_copy.c.
 */
#include <vmlinux.h>
#include <errno.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"

char _license[] SEC("license") = "GPL";

/* Longer than the test waits, so that a lost wake shows as a piece that went back. */
#define PARK_TIMEOUT_NS (10ULL * 1000 * 1000 * 1000)
#define WORKERS 2

/* The frame of a piece: the resume function, the destroy function, and the piece. */
#define PIECE_FRAME_SIZE 24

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
struct copy_args {
	__u32 worker;
};

/* Set by the test: the instance of the queue that each worker serves. */
__u32 queues[WORKERS];
/* Set by the test: the label that the sockops program gives a connection. */
__s32 first = -1;
__u32 nr;
__u32 assigned;		/* connections that the sockops program labelled */
__u32 unsupported;	/* connections that it was refused for */
int assign_ret;		/* what the last label returned */

/* Set by the test: how many pieces run() cuts besides the sender's. Negative: the label. */
__s32 fan = -1;
/* Set by the test: what the extension and the workers do with a piece. */
bool no_cut;		/* run() ends the run without a cut */
bool leave;		/* piece() leaves the piece to the sender */
bool bad_queue;		/* piece() offers the piece to an instance that does not exist */
bool drop_it;		/* a worker drops the continuation */
bool destroy_it;	/* a worker calls the destroy function of the continuation */
bool idle;		/* a worker does not look at its queue */
/*
 * Set by the test: the senders that fill one instance. Each cuts one run, and piece() offers
 * every piece to the instance of worker 0. run() keeps a sender behind its cut until all of
 * them are there, see fill_hold(). So no sender is at its join, and takes a piece back, while
 * another one still offers.
 */
__u32 fill;
__u32 fill_holding;	/* of them, the senders that are behind their cut */
bool hold;		/* run() keeps a sender behind its cut until the test lets go */

__u64 cut_runs;		/* runs that run() cut */
__u64 plain_runs;	/* runs that run() ended without a cut */
__u64 offered;		/* pieces that a queue took */
__u64 declined;		/* pieces that a queue declined */
__u64 left;		/* pieces that piece() left to the sender */
__u64 dropped;		/* continuations that a worker dropped */
__u64 destroyed;	/* pieces that a destroy function copied */
__u64 destroy_calls;	/* times that a worker called a destroy function */
__u64 pieces[WORKERS];	/* pieces that each worker copied */
__u64 label_first, label_nr;	/* the label, as run() read it in the copy */
__u64 piece_bytes;	/* the bytes of the pieces that piece() saw */
__u64 holding;		/* runs that run() kept behind their cut for the test */
__u64 hold_over;	/* of them, runs that went on to their join */
__u64 looks[WORKERS];	/* times that each worker asked its queue for a continuation */
__u64 idles[WORKERS];	/* times that each worker found that it is not to ask */
__u64 back_server;	/* pieces that the keeper gave back because their thread ended */
__u64 back_other;	/* pieces that the keeper gave back for another cause */

static __u32 load(__u32 *p)
{
	return *(volatile __u32 *)p;
}

/* How long a sender waits behind its cut for the others at most. */
#define FILL_HOLD_NS (1000ULL * 1000 * 1000)

/* The senders that fill an instance all have cut their run. The runs after that are not cut. */
static bool fill_done(void)
{
	__u32 senders = load(&fill);

	return senders && load(&fill_holding) >= senders;
}

/*
 * A sender that fills an instance has cut its run, and its pieces are pending. It cannot
 * sleep in run(). It spins until the other senders have cut theirs.
 */
static __always_inline void fill_hold(void)
{
	__u32 senders = load(&fill);
	__u64 until;

	if (!senders)
		return;
	__sync_fetch_and_add(&fill_holding, 1);
	until = bpf_ktime_get_ns() + FILL_HOLD_NS;
	bpf_repeat(BPF_MAX_LOOPS) {
		if (load(&fill_holding) >= senders || bpf_ktime_get_ns() > until)
			break;
	}
}

/* How long a sender waits behind its cut for the test at most. */
#define HOLD_NS (1000ULL * 1000 * 1000)

/*
 * The test keeps a sender behind its cut, with its pieces pending: it is not at its join,
 * and takes no piece back. It cannot sleep in run(). It spins until the test lets go.
 */
static __always_inline void cut_hold(void)
{
	__u64 until;

	if (!*(volatile bool *)&hold)
		return;
	__sync_fetch_and_add(&holding, 1);
	until = bpf_ktime_get_ns() + HOLD_NS;
	bpf_repeat(BPF_MAX_LOOPS) {
		if (!*(volatile bool *)&hold || bpf_ktime_get_ns() > until)
			break;
	}
	__sync_fetch_and_add(&hold_over, 1);
}

/* A worker called the continuation: the worker copies the piece. */
static __noinline __used void piece_handed(void *frame)
{
	__u64 *f = frame;

	bpf_sock_copy_piece_run((struct sock_copy_piece *)f[2]);
}

/*
 * A queue that programs resume wants a destroy function in every frame. The kernel does not
 * call it for a frame in a piece: it copies such a piece without the program. A worker can
 * call it in place of the resume function. It has the piece at "handed" too, and the worker
 * copies the piece.
 */
static __noinline __used void piece_destroy(void *frame)
{
	__u64 *f = frame;

	__sync_fetch_and_add(&destroyed, 1);
	bpf_sock_copy_piece_run((struct sock_copy_piece *)f[2]);
}

/* Wake the worker @w. The piece is in its queue by now. */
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

SEC("struct_ops/run")
void BPF_PROG(copy_run, struct sock_copy *copy)
{
	label_first = copy->first;
	label_nr = copy->nr;
	if (no_cut || fill_done()) {
		plain_runs++;
	} else {
		bpf_sock_copy_cut(copy, fan < 0 ? copy->nr : fan);
		cut_runs++;
		fill_hold();
		cut_hold();
	}
	bpf_sock_copy_finish(copy);
}

/* The pieces of a run go to the two workers in turn. Senders that fill an instance share it. */
SEC("struct_ops/piece")
void BPF_PROG(copy_piece, struct sock_copy_piece *piece)
{
	__u32 w = load(&fill) ? 0 : (piece->index - 1) & (WORKERS - 1);
	__u64 *f;

	piece_bytes += piece->len;
	if (leave) {
		left++;
		bpf_sock_copy_piece_run(piece);
		return;
	}
	f = bpf_coro_frame_alloc_sock_copy_piece(PIECE_FRAME_SIZE, piece);
	if (!f) {
		bpf_sock_copy_piece_run(piece);
		return;
	}
	f[0] = (__u64)piece_handed;
	f[1] = (__u64)piece_destroy;
	f[2] = (__u64)piece;
	/* The queue does not take the piece: the program goes on with it, and ends it here. */
	if (!bpf_sock_copy_enqueue(f, bad_queue ? 1 << 20 : load(&queues[w]))) {
		__sync_fetch_and_add(&declined, 1);
		bpf_sock_copy_piece_run(piece);
		return;
	}
	__sync_fetch_and_add(&offered, 1);
	wake(w);
}

/* run() chooses the fan-out. */
SEC(".struct_ops.link")
struct bpf_sock_copy_ops copy_ops = {
	.run = (void *)copy_run,
	.piece = (void *)copy_piece,
};

/* Without run() the kernel cuts as many pieces as the label of the socket says. */
SEC(".struct_ops.link")
struct bpf_sock_copy_ops copy_ops_label = {
	.piece = (void *)copy_piece,
};

/*
 * The body of a worker. It takes a continuation out of its queue and calls it in a read
 * section of RCU, or drops it. It waits for work in bpf_task_park(), with no continuation in
 * its hands.
 */
static int worker(__u64 arg)
{
	__u32 i = arg & (WORKERS - 1);
	struct bpf_sock_copy_cont *cont;

	bpf_repeat(BPF_MAX_LOOPS) {
		if (bpf_kthread_should_stop())
			return 0;
		if (idle) {
			idles[i]++;
			bpf_task_park(PARK_TIMEOUT_NS, 0);
			continue;
		}
		cont = bpf_sock_copy_dequeue(load(&queues[i]));
		looks[i]++;
		if (!cont) {
			bpf_task_park(PARK_TIMEOUT_NS, 0);
			continue;
		}
		if (drop_it) {
			__sync_fetch_and_add(&dropped, 1);
			bpf_sock_copy_drop(cont);
			continue;
		}
		pieces[i]++;
		bpf_rcu_read_lock();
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
		bpf_rcu_read_unlock();
	}
	return -ETIME;
}

/*
 * Create and start a worker. The body of the worker is code of this program, and it takes
 * the frames of piece() out. So the program names the program of piece(): libbpf loads that
 * one first, and binds this one to it.
 */
SEC("syscall")
__coro_prog(copy_piece)
int create_worker(struct copy_args *args)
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
int stop_worker(struct copy_args *args)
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
int wake_worker(struct copy_args *args)
{
	bpf_rcu_read_lock();
	wake(args->worker);
	bpf_rcu_read_unlock();
	return 0;
}

/*
 * The keeper gives a piece back to the kernel, which copies it. Count the pieces by the
 * cause. The keeper says the same for the queues of every path.
 */
SEC("tp_btf/bpf_coro_queue_back")
int BPF_PROG(piece_back, const struct bpf_coro_queue *q, const struct bpf_coro_instance *inst,
	     const struct bpf_coro_link *link, enum bpf_coro_queue_cause cause)
{
	static const char path[] = "sock_copy_piece";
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

/* Label every connection of the cgroup once it is established. */
SEC("sockops")
int split_sock(struct bpf_sock_ops *skops)
{
	struct bpf_sock_ops_kern *kern;
	int ret;

	if (skops->op != BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB &&
	    skops->op != BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB)
		return 1;
	kern = bpf_cast_to_kern_ctx(skops);
	ret = bpf_sock_copy_sock_bind(kern, first, load(&nr));
	if (ret == -EOPNOTSUPP) {
		__sync_fetch_and_add(&unsupported, 1);
		return 1;
	}
	assign_ret = ret;
	__sync_fetch_and_add(&assigned, 1);
	return 1;
}
