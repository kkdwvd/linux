// SPDX-License-Identifier: GPL-2.0
/*
 * Programs that the verifier does not load because they leave the computation graph of the
 * path "mptcp_take", see net/mptcp/take_graph.h. Each struct_ops program has a map of its
 * own, so that the programs load one at a time. See prog_tests/mptcp_take.c.
 */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"

extern void *bpf_coro_frame_alloc(__u64 size, void *ctx) __ksym;

char _license[] SEC("license") = "GPL";

__u64 sum;

#define TAKE_EXT(prog)							\
	SEC(".struct_ops.link")						\
	struct bpf_mptcp_take_ops ext_##prog = {			\
		.take = (void *)prog,					\
	}

/* The frame of a take: the resume function, the destroy function, and the subflow. */
#define TAKE_FRAME_SIZE 24

/*
 * The function of a frame that follows the graph: it pushes at "handed". It serves as the
 * resume function and as the destroy function. A thread calls either one.
 */
static __noinline __used void push_fn(void *frame)
{
	__u64 *f = frame;

	bpf_mptcp_take_push((struct mptcp_subflow_context *)f[2]);
}

/* The frame of the subflow with these functions, or NULL with the invocation ended */
static __always_inline __u64 *frame_of(struct mptcp_subflow_context *subflow, void *resume,
				       void *destroy)
{
	__u64 *f = bpf_coro_frame_alloc_mptcp_subflow(TAKE_FRAME_SIZE, subflow);

	if (!f) {
		bpf_mptcp_take_push(subflow);
		return NULL;
	}
	f[0] = (__u64)resume;
	f[1] = (__u64)destroy;
	f[2] = (__u64)subflow;
	return f;
}

/* take() returns with the take. Nobody would push the share of the subflow. */
SEC("struct_ops/take")
__failure __msg("Unreleased reference")
void BPF_PROG(take_keeps, struct mptcp_subflow_context *subflow)
{
	sum += subflow->subflow_id;
}
TAKE_EXT(take_keeps);

/* take() ends the take twice. The first end took the subflow from the program. */
SEC("struct_ops/take")
__failure __msg("resource release invalidated this pointer")
void BPF_PROG(pushes_twice, struct mptcp_subflow_context *subflow)
{
	bpf_mptcp_take_push(subflow);
	bpf_mptcp_take_push(subflow);
}
TAKE_EXT(pushes_twice);

/* take() cannot sleep: its caller holds the data lock of the connection. */
SEC("struct_ops.s/take")
__failure __msg("member take of struct bpf_mptcp_take_ops cannot be sleepable")
void BPF_PROG(take_sleeps, struct mptcp_subflow_context *subflow)
{
	bpf_mptcp_take_push(subflow);
}
TAKE_EXT(take_sleeps);

/* take() calls a kfunc that may sleep, under the data lock. */
SEC("struct_ops/take")
__failure __msg("program must be sleepable to call sleepable kfunc bpf_copy_from_user_str")
void BPF_PROG(take_faults, struct mptcp_subflow_context *subflow)
{
	char buf[8];

	sum += bpf_copy_from_user_str(buf, sizeof(buf), NULL, 0);
	bpf_mptcp_take_push(subflow);
}
TAKE_EXT(take_faults);

/*
 * The queue has the take, and take() reads the subflow. A thread may have pushed by then,
 * and the subflow may have left its connection.
 */
SEC("struct_ops/take")
__failure __msg("invalid mem access 'scalar'")
void BPF_PROG(suspended_reads, struct mptcp_subflow_context *subflow)
{
	__u64 *f = frame_of(subflow, push_fn, push_fn);

	if (!f)
		return;
	bpf_mptcp_take_enqueue(f, 0);
	sum += subflow->subflow_id;
}
TAKE_EXT(suspended_reads);

/* The queue has the take, and take() ends it as well. */
SEC("struct_ops/take")
__failure __msg("R1 type=scalar expected=ptr_, trusted_ptr_, rcu_ptr_")
void BPF_PROG(suspended_pushes, struct mptcp_subflow_context *subflow)
{
	__u64 *f = frame_of(subflow, push_fn, push_fn);

	if (!f)
		return;
	bpf_mptcp_take_enqueue(f, 0);
	bpf_mptcp_take_push(subflow);
}
TAKE_EXT(suspended_pushes);

/* The continuation returns with the take. */
static __noinline __used void no_push_fn(void *frame)
{
	__u64 *f = frame;

	sum += f[2] != 0;
}

SEC("struct_ops/take")
__failure __msg("Unreleased reference")
void BPF_PROG(cont_keeps, struct mptcp_subflow_context *subflow)
{
	__u64 *f = frame_of(subflow, no_push_fn, push_fn);

	if (f)
		bpf_mptcp_take_enqueue(f, 0);
}
TAKE_EXT(cont_keeps);

/*
 * The continuation suspends the take once more. No edge leaves "handed" for a queue: only the
 * entry suspends, under the data lock.
 */
static __noinline __used void again_fn(void *frame)
{
	bpf_mptcp_take_enqueue(frame, 1);
}

SEC("struct_ops/take")
__failure
__msg("kfunc bpf_mptcp_take_enqueue cannot suspend the invocation at node handed of path mptcp_take")
void BPF_PROG(cont_enqueues, struct mptcp_subflow_context *subflow)
{
	__u64 *f = frame_of(subflow, again_fn, push_fn);

	if (f)
		bpf_mptcp_take_enqueue(f, 0);
}
TAKE_EXT(cont_enqueues);

/* The continuation asks the subflow for a frame. The subflow lends its frame at "scheduled". */
static __noinline __used void allocs_fn(void *frame)
{
	__u64 *f = frame, *g;

	g = bpf_coro_frame_alloc_mptcp_subflow(TAKE_FRAME_SIZE,
					       (struct mptcp_subflow_context *)f[2]);
	if (g)
		g[0] = 0;
	bpf_mptcp_take_push((struct mptcp_subflow_context *)f[2]);
}

SEC("struct_ops/take")
__failure
__msg("kfunc bpf_coro_frame_alloc_mptcp_subflow cannot be called while the invocation is at node handed of path mptcp_take")
void BPF_PROG(cont_allocs, struct mptcp_subflow_context *subflow)
{
	__u64 *f = frame_of(subflow, allocs_fn, push_fn);

	if (f)
		bpf_mptcp_take_enqueue(f, 0);
}
TAKE_EXT(cont_allocs);

/* A frame with no destroy function. A thread that holds the continuation may call one. */
SEC("struct_ops/take")
__failure __msg("parked coro_frame has no destroy function in its second slot")
void BPF_PROG(no_destroy, struct mptcp_subflow_context *subflow)
{
	__u64 *f = frame_of(subflow, push_fn, NULL);

	if (f)
		bpf_mptcp_take_enqueue(f, 0);
}
TAKE_EXT(no_destroy);

/*
 * The destroy function asks the subflow for a frame. A thread that holds the continuation
 * calls the function, so it has the subflow at "handed" like the continuation, and not at
 * "scheduled", where take() suspended it. The kernel never calls it for a frame in a subflow.
 */
SEC("struct_ops/take")
__failure
__msg("kfunc bpf_coro_frame_alloc_mptcp_subflow cannot be called while the invocation is at node handed of path mptcp_take")
void BPF_PROG(destroy_allocs, struct mptcp_subflow_context *subflow)
{
	__u64 *f = frame_of(subflow, push_fn, allocs_fn);

	if (f)
		bpf_mptcp_take_enqueue(f, 0);
}
TAKE_EXT(destroy_allocs);

/* The destroy function returns with the take. It ends the invocation, as a continuation does. */
SEC("struct_ops/take")
__failure __msg("Unreleased reference")
void BPF_PROG(destroy_keeps, struct mptcp_subflow_context *subflow)
{
	__u64 *f = frame_of(subflow, push_fn, no_push_fn);

	if (f)
		bpf_mptcp_take_enqueue(f, 0);
}
TAKE_EXT(destroy_keeps);

/* A frame from the cache of the program is not in the subflow, where the kernel keeps a frame. */
SEC("struct_ops/take")
__failure __msg("deferred coro_frame is not in memory of a host")
void BPF_PROG(cached, struct mptcp_subflow_context *subflow)
{
	__u64 *f = bpf_coro_frame_alloc(TAKE_FRAME_SIZE, NULL);

	if (!f) {
		bpf_mptcp_take_push(subflow);
		return;
	}
	f[0] = (__u64)push_fn;
	f[1] = (__u64)push_fn;
	f[2] = (__u64)subflow;
	bpf_mptcp_take_enqueue(f, 0);
}
TAKE_EXT(cached);

/* A frame that is larger than the room that a subflow has for one */
SEC("struct_ops/take")
__failure __msg("coro_frame of 64 bytes does not fit in its host")
void BPF_PROG(too_big, struct mptcp_subflow_context *subflow)
{
	__u64 *f = bpf_coro_frame_alloc_mptcp_subflow(64, subflow);

	if (f)
		f[0] = 0;
	bpf_mptcp_take_push(subflow);
}
TAKE_EXT(too_big);

/* A kfunc of the path of a split copy, called with a subflow */
SEC("struct_ops/take")
__failure
__msg("bpf_sock_copy_piece_run R1 expected pointer to STRUCT sock_copy_piece but R1 has a pointer to STRUCT mptcp_subflow_context")
void BPF_PROG(take_copies, struct mptcp_subflow_context *subflow)
{
	bpf_sock_copy_piece_run((void *)subflow);
}
TAKE_EXT(take_copies);

/*
 * A thread asks the queue for a continuation with bottom halves on. The continuation pushes
 * under the locks of sockets, which softirqs take.
 */
SEC("syscall")
__failure __msg("needs a context with bh_off")
int dequeues_with_bh(void *ctx)
{
	struct bpf_mptcp_take_cont *cont = bpf_mptcp_take_dequeue(0);

	if (cont)
		bpf_mptcp_take_drop(cont);
	return 0;
}

/* A thread calls the continuation after it has enabled bottom halves again. */
SEC("syscall")
__failure __msg("needs a context with bh_off")
int calls_with_bh(void *ctx)
{
	struct bpf_mptcp_take_cont *cont;

	bpf_local_bh_disable();
	cont = bpf_mptcp_take_dequeue(0);
	bpf_local_bh_enable();
	if (!cont)
		return 0;
	bpf_rcu_read_lock();
	((void (*)(void *))((void **)cont)[0])(cont);
	bpf_rcu_read_unlock();
	return 0;
}

/* A thread returns with a continuation that it neither called nor dropped. */
SEC("syscall")
__failure __msg("Unreleased reference")
int handle_leaks(void *ctx)
{
	struct bpf_mptcp_take_cont *cont;

	bpf_local_bh_disable();
	cont = bpf_mptcp_take_dequeue(0);
	bpf_local_bh_enable();
	return cont != NULL;
}

/* A thread sleeps with a continuation in its hands. The share of the subflow waits. */
SEC("syscall")
__failure __msg("cannot sleep with a continuation of queue take")
int handle_sleeps(void *ctx)
{
	struct bpf_mptcp_take_cont *cont;

	bpf_local_bh_disable();
	cont = bpf_mptcp_take_dequeue(0);
	bpf_local_bh_enable();
	if (!cont)
		return 0;
	bpf_task_park(1000, 0);
	bpf_mptcp_take_drop(cont);
	return 0;
}

/* The queue is resumed by syscall programs. An XDP program gets nothing out of it. */
SEC("xdp")
__failure __msg("calling kernel function bpf_mptcp_take_dequeue is not allowed")
int xdp_dequeues(struct xdp_md *ctx)
{
	struct bpf_mptcp_take_cont *cont = bpf_mptcp_take_dequeue(0);

	if (cont)
		bpf_mptcp_take_drop(cont);
	return XDP_PASS;
}
