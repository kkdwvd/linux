// SPDX-License-Identifier: GPL-2.0
/*
 * Programs that the verifier does not load because they leave the computation graph of the
 * path "tcp_tx", see net/ipv4/tcp_bpf_tx_graph.h. Each case is a struct_ops program with a
 * map of its own, or a program that is no member of a struct_ops. prog_tests/tcp_tx_ext.c
 * loads one at a time and has the message that it expects.
 */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"

extern void *bpf_coro_frame_alloc_sock(__u64 size, struct sock *sk) __ksym;
extern void *bpf_coro_frame_alloc(__u64 size, void *ctx) __ksym;
extern void bpf_tcp_tx_enqueue(void *frame, __u32 queue) __ksym;
extern struct bpf_tcp_tx_cont *bpf_tcp_tx_dequeue(__u32 queue) __ksym;
extern void bpf_tcp_tx_drop(struct bpf_tcp_tx_cont *cont) __ksym;
extern void bpf_tcp_tx_push(struct sock *sk) __ksym;

char _license[] SEC("license") = "GPL";

__u64 sum;

#define EXT(prog)							\
	SEC(".struct_ops.link")						\
	struct bpf_tcp_tx_ops ext_##prog = {				\
		.push = (void *)prog,					\
	}

/* What a compiler emits for a coroutine handle: the functions are in the frame. */
#define coro_resume(coro)	((void (*)(void *))((void **)(coro))[0])(coro)

/* The functions of a frame that follow the graph. Both have the socket at "handed", and push. */
static __noinline __used void push_fn(void *frame)
{
	__u64 *f = frame;

	bpf_tcp_tx_push((struct sock *)f[2]);
}

static __noinline __used void destroy_fn(void *frame)
{
	__u64 *f = frame;

	bpf_tcp_tx_push((struct sock *)f[2]);
}

/* The frame of the push with these functions, or NULL with the invocation ended */
static __always_inline __u64 *frame_of(struct sock *sk, void *resume, void *destroy)
{
	__u64 *f = bpf_coro_frame_alloc_sock(32, sk);

	if (!f) {
		bpf_tcp_tx_push(sk);
		return NULL;
	}
	f[0] = (__u64)resume;
	f[1] = (__u64)destroy;
	f[2] = (__u64)sk;
	f[3] = 1;
	return f;
}

/* The entry returns with the socket neither pushed nor suspended. */
SEC("struct_ops/push")
void BPF_PROG(keeps, struct sock *sk)
{
	sum += sk->__sk_common.skc_num;
}
EXT(keeps);

/* The entry ends the invocation twice. The first end took the socket from the program. */
SEC("struct_ops/push")
void BPF_PROG(pushes_twice, struct sock *sk)
{
	bpf_tcp_tx_push(sk);
	bpf_tcp_tx_push(sk);
}
EXT(pushes_twice);

/* A socket that is not the invocation: the program read the pointer, and holds nothing. */
SEC("struct_ops/push")
void BPF_PROG(other_sock, struct sock *sk)
{
	struct sock *other = bpf_core_cast(sk, struct sock);

	bpf_tcp_tx_push(other);
	bpf_tcp_tx_push(sk);
}
EXT(other_sock);

/* The entry cannot sleep: softirq calls it with the lock of the socket. */
SEC("struct_ops.s/push")
void BPF_PROG(sleeps, struct sock *sk)
{
	bpf_tcp_tx_push(sk);
}
EXT(sleeps);

/* The entry takes a continuation out. Only a syscall program serves the queue. */
SEC("struct_ops/push")
void BPF_PROG(entry_dequeues, struct sock *sk)
{
	struct bpf_tcp_tx_cont *c;

	bpf_tcp_tx_push(sk);
	c = bpf_tcp_tx_dequeue(0);
	if (c)
		bpf_tcp_tx_drop(c);
}
EXT(entry_dequeues);

/* The continuation returns with the socket. */
static __noinline __used void no_push_fn(void *frame)
{
	__u64 *f = frame;

	sum += f[3];
}

SEC("struct_ops/push")
void BPF_PROG(cont_keeps, struct sock *sk)
{
	__u64 *f = frame_of(sk, no_push_fn, destroy_fn);

	if (f)
		bpf_tcp_tx_enqueue(f, 0);
}
EXT(cont_keeps);

/*
 * The continuation reads its frame behind the push. The invocation is over there, and the
 * socket may have entered anew, with a new frame in the same memory.
 */
static __noinline __used void reads_fn(void *frame)
{
	__u64 *f = frame;

	bpf_tcp_tx_push((struct sock *)f[2]);
	sum += f[3];
}

SEC("struct_ops/push")
void BPF_PROG(cont_reads, struct sock *sk)
{
	__u64 *f = frame_of(sk, reads_fn, destroy_fn);

	if (f)
		bpf_tcp_tx_enqueue(f, 0);
}
EXT(cont_reads);

/* The continuation suspends the push once more. No edge leaves "handed" for the queue. */
static __noinline __used void again_fn(void *frame)
{
	bpf_tcp_tx_enqueue(frame, 0);
}

SEC("struct_ops/push")
void BPF_PROG(cont_enqueues, struct sock *sk)
{
	__u64 *f = frame_of(sk, again_fn, destroy_fn);

	if (f)
		bpf_tcp_tx_enqueue(f, 0);
}
EXT(cont_enqueues);

/* The continuation asks the socket for a frame. The socket lends its frame at "owed". */
static __noinline __used void allocs_fn(void *frame)
{
	__u64 *f = frame, *g;

	g = bpf_coro_frame_alloc_sock(32, (struct sock *)f[2]);
	if (g)
		g[3] = 0;
	bpf_tcp_tx_push((struct sock *)f[2]);
}

SEC("struct_ops/push")
void BPF_PROG(cont_allocs, struct sock *sk)
{
	__u64 *f = frame_of(sk, allocs_fn, destroy_fn);

	if (f)
		bpf_tcp_tx_enqueue(f, 0);
}
EXT(cont_allocs);

/* The continuation sleeps. An executor calls it with bottom halves off. */
static __noinline __used void sleeps_fn(void *frame)
{
	__u64 *f = frame;

	bpf_task_park(1000, 0);
	bpf_tcp_tx_push((struct sock *)f[2]);
}

SEC("struct_ops/push")
void BPF_PROG(cont_sleeps, struct sock *sk)
{
	__u64 *f = frame_of(sk, sleeps_fn, destroy_fn);

	if (f)
		bpf_tcp_tx_enqueue(f, 0);
}
EXT(cont_sleeps);

/* A frame with no destroy function. A program that holds the continuation may call one. */
SEC("struct_ops/push")
void BPF_PROG(no_destroy, struct sock *sk)
{
	__u64 *f = frame_of(sk, push_fn, NULL);

	if (f)
		bpf_tcp_tx_enqueue(f, 0);
}
EXT(no_destroy);

/*
 * The destroy function asks the socket for a frame. A program that holds the continuation
 * calls the function, so it has the socket at "handed" like the continuation, and not at
 * "owed", where push() suspended it.
 */
static __noinline __used void destroy_allocs_fn(void *frame)
{
	__u64 *f = frame, *g;

	g = bpf_coro_frame_alloc_sock(32, (struct sock *)f[2]);
	if (g)
		g[3] = 0;
	bpf_tcp_tx_push((struct sock *)f[2]);
}

SEC("struct_ops/push")
void BPF_PROG(destroy_allocs, struct sock *sk)
{
	__u64 *f = frame_of(sk, push_fn, destroy_allocs_fn);

	if (f)
		bpf_tcp_tx_enqueue(f, 0);
}
EXT(destroy_allocs);

/* The destroy function returns with the socket. It ends the invocation, as a continuation does. */
SEC("struct_ops/push")
void BPF_PROG(destroy_keeps, struct sock *sk)
{
	__u64 *f = frame_of(sk, push_fn, no_push_fn);

	if (f)
		bpf_tcp_tx_enqueue(f, 0);
}
EXT(destroy_keeps);

/* A frame that is larger than the room that a socket has for one */
SEC("struct_ops/push")
void BPF_PROG(too_big, struct sock *sk)
{
	__u64 *f = bpf_coro_frame_alloc_sock(64, sk);

	if (f)
		f[0] = 0;
	bpf_tcp_tx_push(sk);
}
EXT(too_big);

/* A second frame would be the memory of the first one. */
SEC("struct_ops/push")
void BPF_PROG(lends_twice, struct sock *sk)
{
	__u64 *f = bpf_coro_frame_alloc_sock(32, sk), *g;

	if (f) {
		g = bpf_coro_frame_alloc_sock(32, sk);
		if (g)
			g[3] = 0;
	}
	bpf_tcp_tx_push(sk);
}
EXT(lends_twice);

/* The frame is suspended without the invocation in it. */
SEC("struct_ops/push")
void BPF_PROG(no_host, struct sock *sk)
{
	__u64 *f = bpf_coro_frame_alloc_sock(32, sk);

	if (!f) {
		bpf_tcp_tx_push(sk);
		return;
	}
	f[0] = (__u64)push_fn;
	f[1] = (__u64)destroy_fn;
	f[2] = 0;
	f[3] = 0;
	bpf_tcp_tx_enqueue(f, 0);
	bpf_tcp_tx_push(sk);
}
EXT(no_host);

/*
 * The frame holds a second reference. The kernel takes a pending push back without the
 * program, so it could not release that reference.
 */
static __noinline __used void holds_fn(void *frame)
{
	__u64 *f = frame;

	bpf_task_release((struct task_struct *)f[3]);
	bpf_tcp_tx_push((struct sock *)f[2]);
}

static __noinline __used void holds_destroy_fn(void *frame)
{
	__u64 *f = frame;

	bpf_task_release((struct task_struct *)f[3]);
	bpf_tcp_tx_push((struct sock *)f[2]);
}

SEC("struct_ops/push")
void BPF_PROG(holds, struct sock *sk)
{
	struct task_struct *task;
	__u64 *f;

	f = bpf_coro_frame_alloc_sock(32, sk);
	if (!f) {
		bpf_tcp_tx_push(sk);
		return;
	}
	task = bpf_task_from_pid(1);
	if (!task) {
		bpf_tcp_tx_push(sk);
		return;
	}
	f[0] = (__u64)holds_fn;
	f[1] = (__u64)holds_destroy_fn;
	f[2] = (__u64)sk;
	f[3] = (__u64)task;
	bpf_tcp_tx_enqueue(f, 0);
}
EXT(holds);

/* A frame from the cache of the program is not in the socket, where the kernel keeps it. */
SEC("struct_ops/push")
void BPF_PROG(cached, struct sock *sk)
{
	__u64 *f = bpf_coro_frame_alloc(32, NULL);

	if (!f) {
		bpf_tcp_tx_push(sk);
		return;
	}
	f[0] = (__u64)push_fn;
	f[1] = (__u64)destroy_fn;
	f[2] = (__u64)sk;
	f[3] = 0;
	bpf_tcp_tx_enqueue(f, 0);
}
EXT(cached);

/* A program takes a continuation out with bottom halves on. */
SEC("syscall")
int dequeues_bh_on(void *ctx)
{
	struct bpf_tcp_tx_cont *c;

	c = bpf_tcp_tx_dequeue(0);
	if (c)
		bpf_tcp_tx_drop(c);
	return 0;
}

/* It calls the continuation when the region with bottom halves off is over. */
SEC("syscall")
int calls_bh_on(void *ctx)
{
	struct bpf_tcp_tx_cont *c;

	bpf_local_bh_disable();
	c = bpf_tcp_tx_dequeue(0);
	bpf_local_bh_enable();
	if (c) {
		bpf_rcu_read_lock();
		coro_resume(c);
		bpf_rcu_read_unlock();
	}
	return 0;
}

/* It calls the continuation twice. The first call took it from the program. */
SEC("syscall")
int calls_twice(void *ctx)
{
	struct bpf_tcp_tx_cont *c;

	bpf_local_bh_disable();
	c = bpf_tcp_tx_dequeue(0);
	if (c) {
		void (*fn)(void *) = ((void **)c)[0];

		fn(c);
		fn(c);
	}
	bpf_local_bh_enable();
	return 0;
}

/* It neither calls the continuation nor drops it. */
SEC("syscall")
int keeps_cont(void *ctx)
{
	bpf_local_bh_disable();
	bpf_tcp_tx_dequeue(0);
	bpf_local_bh_enable();
	return 0;
}

/* It sleeps with the continuation in its hands. */
SEC("syscall")
int sleeps_with_cont(void *ctx)
{
	struct bpf_tcp_tx_cont *c;

	bpf_local_bh_disable();
	c = bpf_tcp_tx_dequeue(0);
	bpf_local_bh_enable();
	if (c) {
		bpf_task_park(1000, 0);
		bpf_tcp_tx_drop(c);
	}
	return 0;
}

/* It sleeps with bottom halves off. */
SEC("syscall")
int sleeps_bh_off(void *ctx)
{
	struct bpf_tcp_tx_cont *c;

	bpf_local_bh_disable();
	bpf_task_park(1000, 0);
	c = bpf_tcp_tx_dequeue(0);
	if (c)
		bpf_tcp_tx_drop(c);
	bpf_local_bh_enable();
	return 0;
}

/* A syscall program has no invocation of the path, and holds no socket. */
SEC("syscall")
int pushes_no_invocation(void *ctx)
{
	struct sock *sk = bpf_core_cast(bpf_get_current_task_btf(), struct sock);

	bpf_tcp_tx_push(sk);
	return 0;
}

/* The kfuncs of the path are not there for an XDP program. */
SEC("xdp")
int xdp_dequeues(struct xdp_md *ctx)
{
	struct bpf_tcp_tx_cont *c;

	c = bpf_tcp_tx_dequeue(0);
	if (c)
		bpf_tcp_tx_drop(c);
	return XDP_PASS;
}
