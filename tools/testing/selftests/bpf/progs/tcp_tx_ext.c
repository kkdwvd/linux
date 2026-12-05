// SPDX-License-Identifier: GPL-2.0
/*
 * An extension on the path "tcp_tx", see net/ipv4/tcp_bpf_tx_graph.h. The push of a socket
 * is a coroutine by hand. Its frame is in memory of the socket, the entry suspends it into
 * the queue "xmit", and a syscall program takes the continuation out and calls it with
 * bottom halves off. The continuation pushes. Or the entry ends the invocation, and its
 * caller pushes. See prog_tests/tcp_tx_ext.c.
 */
#include <vmlinux.h>
#include <errno.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"
#include "tcp_tx_ext.h"

extern void *bpf_coro_frame_alloc_sock(__u64 size, struct sock *sk) __ksym;
extern void bpf_tcp_tx_enqueue(void *frame, __u32 queue) __ksym;
extern struct bpf_tcp_tx_cont *bpf_tcp_tx_dequeue(__u32 queue) __ksym;
extern void bpf_tcp_tx_drop(struct bpf_tcp_tx_cont *cont) __ksym;
extern void bpf_tcp_tx_push(struct sock *sk) __ksym;

char _license[] SEC("license") = "GPL";

/* What a compiler emits for a coroutine handle: the functions are in the frame. */
#define coro_resume(coro)	((void (*)(void *))((void **)(coro))[0])(coro)
#define coro_destroy(coro)	((void (*)(void *))((void **)(coro))[1])(coro)

/* Longer than a test waits, so that a lost wake fails the test. */
#define PARK_TIMEOUT_NS	(10ULL * 1000 * 1000 * 1000)
/* How long the entry waits for the executor in MODE_OWNED */
#define OWNED_WAIT_NS	(500ULL * 1000 * 1000)

/*
 * The frame of a push, as a compiler lays out the frame of a coroutine: the resume
 * function, the destroy function, and then what the coroutine keeps. That is the socket,
 * and what the continuation does.
 */
#define FRAME_SIZE	32

struct thread_slot {
	struct task_struct __kptr *task;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct thread_slot);
} threads SEC(".maps");

/* Set by the test: the label that the sockops program gives the sockets of the cgroup. */
__u32 label;
/* The local port of the socket whose pushes the test looks at. Others push in line. */
__u32 port;
/* What the entry does, and what the continuation of a push does. */
__u32 mode;
__u32 cont;
/* The entry names a queue that the path does not have. */
bool bad_queue;

/* Sockets that the sockops program labelled, and what the last call returned */
__u32 assigned;
int assign_ret;
/* The label of the socket, as the last entry read it */
__u32 label_seen;
/* Entries for the socket of the test, and for other sockets */
__u64 entries, others;
__u64 inlined, no_frame, enqueued;
/* Continuations that ran, and that pushed. Destroy functions that ran. */
__u64 resumed, served, destroyed;
/* In MODE_OWNED: the executor found the socket owned, and left the push to the owner. */
__u64 deferred_seen;
/* The task that ran the last continuation, and the thread of the executor */
__u32 resumed_tid, exec_tid;
/* The times that the executor found nothing and went to park */
__u64 exec_parks;

static __always_inline __u64 load(__u64 *p)
{
	return *(volatile __u64 *)p;
}

/* The continuation at "handed": an executor took the push out and called it. */
static __noinline __used void push_fn(void *frame)
{
	__u64 *f = frame;
	__u64 how = f[3];

	__sync_fetch_and_add(&resumed, 1);
	resumed_tid = bpf_get_current_pid_tgid();
	/* The landing pad ends the invocation with bpf_tcp_tx_push(): it pushes. */
	if (how == CONT_THROWS)
		bpf_throw(0);
	bpf_tcp_tx_push((struct sock *)f[2]);
	__sync_fetch_and_add(&served, 1);
}

/*
 * A queue that programs resume wants a destroy function in every frame. The kernel does
 * not call the one of a frame in a socket: it ends such a push without the program. A
 * program that holds the continuation can call it. So it has the socket at "handed" in the
 * context of the queue, like the continuation, and pushes.
 */
static __noinline __used void destroy_fn(void *frame)
{
	__u64 *f = frame;

	__sync_fetch_and_add(&destroyed, 1);
	bpf_tcp_tx_push((struct sock *)f[2]);
}

/* Wake the executor, if there is one. The push is in the queue by now. */
static __always_inline void wake(void)
{
	struct thread_slot *slot;
	struct task_struct *task;
	__u32 idx = 0;

	slot = bpf_map_lookup_elem(&threads, &idx);
	if (!slot)
		return;
	task = slot->task;
	if (task)
		bpf_task_wake(task, 0);
}

SEC("struct_ops/push")
void BPF_PROG(push, struct sock *sk)
{
	struct tcp_sock *tp = bpf_core_cast(sk, struct tcp_sock);
	/* For a look at the socket when the invocation is the queue's. The caller has it. */
	struct sock *peek = bpf_core_cast(sk, struct sock);
	__u32 how = mode, queue;
	__u64 before, start;
	__u64 *f;

	if (sk->__sk_common.skc_num != port) {
		__sync_fetch_and_add(&others, 1);
		bpf_tcp_tx_push(sk);
		return;
	}
	__sync_fetch_and_add(&entries, 1);
	/* The label is the index of a queue plus one. The extension gives it its meaning. */
	label_seen = tp->bpf_tx_queue;
	queue = bad_queue ? 1 << 20 : label_seen - 1;
	if (how == MODE_INLINE) {
		__sync_fetch_and_add(&inlined, 1);
		bpf_tcp_tx_push(sk);
		return;
	}
	f = bpf_coro_frame_alloc_sock(FRAME_SIZE, sk);
	if (!f) {
		__sync_fetch_and_add(&no_frame, 1);
		bpf_tcp_tx_push(sk);
		return;
	}
	f[0] = (__u64)push_fn;
	f[1] = (__u64)destroy_fn;
	f[2] = (__u64)sk;
	f[3] = cont;
	/* The landing pad ends the invocation with bpf_tcp_tx_push(): the caller pushes. */
	if (how == MODE_THROWS)
		bpf_throw(0);
	before = load(&served);
	__sync_fetch_and_add(&enqueued, 1);
	bpf_tcp_tx_enqueue(f, queue);
	if (how == MODE_ENQUEUE)
		return;
	wake();
	if (how != MODE_OWNED || bpf_in_serving_softirq())
		return;
	/*
	 * The caller owns the socket and waits here. The executor takes the push out
	 * meanwhile and finds the socket owned, so it leaves the push to the owner: the
	 * caller pushes when it lets the socket go, and enters once more for that.
	 */
	mode = MODE_INLINE;
	start = bpf_ktime_get_ns();
	bpf_repeat(BPF_MAX_LOOPS) {
		if (load(&served) != before || bpf_ktime_get_ns() - start > OWNED_WAIT_NS)
			break;
	}
	if (load(&served) != before && (peek->sk_tsq_flags & TCPF_TSQ_DEFERRED))
		__sync_fetch_and_add(&deferred_seen, 1);
}

SEC(".struct_ops.link")
struct bpf_tcp_tx_ops tcp_tx_ext = {
	.push = (void *)push,
};

/*
 * The body of the executor: take the pushes out of the queue and call them, with bottom
 * halves off, then park until the entry wakes the thread. The body is code of the syscall
 * program that created the thread, which names the program of push(): libbpf binds it.
 */
static int executor(__u64 arg)
{
	struct bpf_tcp_tx_cont *c;
	bool none;

	exec_tid = bpf_get_current_pid_tgid();
	bpf_repeat(BPF_MAX_LOOPS) {
		if (bpf_kthread_should_stop())
			return 0;
		bpf_local_bh_disable();
		c = bpf_tcp_tx_dequeue(label - 1);
		none = !c;
		if (c)
			coro_resume(c);
		bpf_local_bh_enable();
		if (none) {
			__sync_fetch_and_add(&exec_parks, 1);
			bpf_task_park(PARK_TIMEOUT_NS, 0);
		}
	}
	return -ETIME;
}

SEC("syscall")
__coro_prog(push)
int start_executor(void *ctx)
{
	struct thread_slot *slot;
	struct task_struct *task;
	__u32 idx = 0;
	int ret;

	slot = bpf_map_lookup_elem(&threads, &idx);
	if (!slot)
		return -ENOENT;
	task = bpf_kthread_create(executor, 0, 0);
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

/* Stop the executor and wait for it. Returns what its body returned. */
SEC("syscall")
int stop_executor(void *ctx)
{
	struct thread_slot *slot;
	struct task_struct *task;
	__u32 idx = 0;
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

/* Wake the executor from its park, for a push that the entry suspended with no wake. */
SEC("syscall")
int wake_executor(void *ctx)
{
	struct thread_slot *slot;
	struct task_struct *task;
	__u32 idx = 0;
	int ret = -ESRCH;

	slot = bpf_map_lookup_elem(&threads, &idx);
	if (!slot)
		return -ENOENT;
	bpf_rcu_read_lock();
	task = slot->task;
	if (task)
		ret = bpf_task_wake(task, 0);
	bpf_rcu_read_unlock();
	return ret;
}

/*
 * The task of the test serves the queue itself. Each program takes one continuation out,
 * with bottom halves off, and returns how many it got. They name the program of push(), so
 * libbpf binds them to it.
 */
SEC("syscall")
__coro_prog(push)
int take_resume(struct tcp_tx_ext_args *args)
{
	struct bpf_tcp_tx_cont *c;
	int n = 0;

	bpf_local_bh_disable();
	c = bpf_tcp_tx_dequeue(args->queue);
	if (c) {
		coro_resume(c);
		n = 1;
	}
	bpf_local_bh_enable();
	return n;
}

/* It gives the continuation back unresumed. */
SEC("syscall")
__coro_prog(push)
int take_drop(struct tcp_tx_ext_args *args)
{
	struct bpf_tcp_tx_cont *c;
	int n = 0;

	bpf_local_bh_disable();
	c = bpf_tcp_tx_dequeue(args->queue);
	if (c) {
		bpf_tcp_tx_drop(c);
		n = 1;
	}
	bpf_local_bh_enable();
	return n;
}

/* It calls the destroy function of the frame. */
SEC("syscall")
__coro_prog(push)
int take_destroy(struct tcp_tx_ext_args *args)
{
	struct bpf_tcp_tx_cont *c;
	int n = 0;

	bpf_local_bh_disable();
	c = bpf_tcp_tx_dequeue(args->queue);
	if (c) {
		coro_destroy(c);
		n = 1;
	}
	bpf_local_bh_enable();
	return n;
}

/*
 * This one names stop_executor(), which suspends nothing, and not the program of push(): the
 * queue has nothing for it. A program that names no program and that the loader binds to none
 * is not loaded, see progs/verifier_coro_queue.c.
 */
SEC("syscall")
__coro_prog(stop_executor)
int take_stranger(struct tcp_tx_ext_args *args)
{
	struct bpf_tcp_tx_cont *c;
	int n = 0;

	bpf_local_bh_disable();
	c = bpf_tcp_tx_dequeue(args->queue);
	if (c) {
		coro_resume(c);
		n = 1;
	}
	bpf_local_bh_enable();
	return n;
}

/* Put every connection of the cgroup in scope once it is established. */
SEC("sockops")
int assign_sock(struct bpf_sock_ops *skops)
{
	struct bpf_sock_ops_kern *kern;

	if (skops->op != BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB &&
	    skops->op != BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB)
		return 1;
	kern = bpf_cast_to_kern_ctx(skops);
	assign_ret = bpf_tcp_tx_sock_bind(kern, label - 1);
	__sync_fetch_and_add(&assigned, 1);
	return 1;
}

/*
 * The pushes of the socket of the test that the keeper gave back out of the queue "xmit", by
 * cause: the tracepoint of kernel/bpf/coro_queue.c. The test attaches the program where it
 * asks why a push came back.
 */
__u64 back_lease, back_close, back_server, back_other;

SEC("tp_btf/bpf_coro_queue_back")
int BPF_PROG(given_back, const struct bpf_coro_queue *q, const struct bpf_coro_instance *inst,
	     const struct bpf_coro_link *link, enum bpf_coro_queue_cause cause)
{
	static const char path[] = "tcp_tx";
	const struct tcp_bpf_tx_ext *ext;
	char graph[8];

	/* Other paths have queues of their own, and the keeper says the same for them. */
	if (bpf_probe_read_kernel_str(graph, sizeof(graph), BPF_CORE_READ(q, graph, name)) < 0 ||
	    bpf_strncmp(graph, sizeof(path), path))
		return 0;
	/* The link is in what its socket lends the path. */
	ext = container_of(link, struct tcp_bpf_tx_ext, link);
	if (BPF_CORE_READ(ext, sk, __sk_common.skc_num) != port)
		return 0;
	switch (cause) {
	case BPF_CORO_QUEUE_LEASE:
		__sync_fetch_and_add(&back_lease, 1);
		break;
	case BPF_CORO_QUEUE_CLOSE:
		__sync_fetch_and_add(&back_close, 1);
		break;
	case BPF_CORO_QUEUE_SERVER:
		__sync_fetch_and_add(&back_server, 1);
		break;
	default:
		__sync_fetch_and_add(&back_other, 1);
	}
	return 0;
}
