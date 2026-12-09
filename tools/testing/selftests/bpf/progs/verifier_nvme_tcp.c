// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

/*
 * What the verifier says about programs on the paths "nvme_tcp_rq" and "nvme_tcp_turn" of
 * nvme-tcp, see drivers/nvme/host/tcp_graph.h: programs for arrive() and kick() of struct
 * bpf_nvme_tcp_ops with their continuations, and syscall programs that serve the queues "held"
 * and "thread".
 *
 * Each case is a struct_ops map of its own, or a syscall program.
 * prog_tests/verifier_nvme_tcp.c loads one at a time and has the message that it expects.
 */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"
#include "nvme_tcp_held.h"

char _license[] SEC("license") = "GPL";

#define CASE(prog)							\
	SEC(".struct_ops") struct bpf_nvme_tcp_ops case_##prog = { .arrive = (void *)(prog) }
#define KICK_CASE(prog)							\
	SEC(".struct_ops") struct bpf_nvme_tcp_ops case_##prog = { .kick = (void *)(prog) }

#define unwind_exit ".8byte 0x1095;"	/* BPF_JMP | BPF_EXIT, src_reg 1 */

char buf[16];

/* The functions of a frame: both send the request. */
static __noinline __used void send_fn(void *frame)
{
	__u64 *f = frame;

	bpf_nvme_tcp_send((struct request *)f[2]);
}

static __noinline __used void destroy_fn(void *frame)
{
	__u64 *f = frame;

	bpf_nvme_tcp_send((struct request *)f[2]);
}

/* A continuation that holds its request again, and sends it if the queue declines. */
static __noinline __used void hold_again_fn(void *frame)
{
	__u64 *f = frame;

	f[0] = (__u64)send_fn;
	if (!bpf_nvme_tcp_hold(f, 1))
		bpf_nvme_tcp_send((struct request *)f[2]);
}

/* arrive() sends the request. */
SEC("struct_ops/arrive")
void BPF_PROG(ok_send, struct request *rq)
{
	bpf_nvme_tcp_send(rq);
}
CASE(ok_send);

/* arrive() holds the request, or sends it if it has no frame or the queue declines. */
SEC("struct_ops/arrive")
void BPF_PROG(ok_hold, struct request *rq)
{
	__u64 *f = bpf_coro_frame_alloc_rq(64, rq);

	if (!f) {
		bpf_nvme_tcp_send(rq);
		return;
	}
	f[0] = (__u64)send_fn;
	f[1] = (__u64)destroy_fn;
	f[2] = (__u64)rq;
	if (!bpf_nvme_tcp_hold(f, 0))
		bpf_nvme_tcp_send(rq);
}
CASE(ok_hold);

/* The continuation holds the request once more. */
SEC("struct_ops/arrive")
void BPF_PROG(ok_hold_again, struct request *rq)
{
	__u64 *f = bpf_coro_frame_alloc_rq(64, rq);

	if (!f) {
		bpf_nvme_tcp_send(rq);
		return;
	}
	f[0] = (__u64)hold_again_fn;
	f[1] = (__u64)destroy_fn;
	f[2] = (__u64)rq;
	if (!bpf_nvme_tcp_hold(f, 0))
		bpf_nvme_tcp_send(rq);
}
CASE(ok_hold_again);

/* arrive() keeps its request. */
SEC("struct_ops/arrive")
void BPF_PROG(keeps, struct request *rq)
{
}
CASE(keeps);

/* The request is sent once. */
SEC("struct_ops/arrive")
void BPF_PROG(send_twice, struct request *rq)
{
	bpf_nvme_tcp_send(rq);
	bpf_nvme_tcp_send(rq);
}
CASE(send_twice);

/* The request after the queue took it. */
SEC("struct_ops/arrive")
void BPF_PROG(after_hold, struct request *rq)
{
	__u64 *f = bpf_coro_frame_alloc_rq(64, rq);

	if (!f) {
		bpf_nvme_tcp_send(rq);
		return;
	}
	f[0] = (__u64)send_fn;
	f[1] = (__u64)destroy_fn;
	f[2] = (__u64)rq;
	bpf_nvme_tcp_hold(f, 0);
	bpf_nvme_tcp_send(rq);
}
CASE(after_hold);

/* A frame that is larger than the 64 bytes which a request lends. */
SEC("struct_ops/arrive")
void BPF_PROG(big_frame, struct request *rq)
{
	__u64 *f = bpf_coro_frame_alloc_rq(72, rq);

	if (f)
		f[8] = 1;
	bpf_nvme_tcp_send(rq);
}
CASE(big_frame);

/* A request lends its memory once. */
SEC("struct_ops/arrive")
void BPF_PROG(lend_twice, struct request *rq)
{
	__u64 *f = bpf_coro_frame_alloc_rq(64, rq);
	__u64 *g = bpf_coro_frame_alloc_rq(64, rq);

	if (f && g)
		f[3] = g[3];
	bpf_nvme_tcp_send(rq);
}
CASE(lend_twice);

/* Programs serve the queue, and one that holds a continuation can call its destroy function. */
SEC("struct_ops/arrive")
void BPF_PROG(no_destroy, struct request *rq)
{
	__u64 *f = bpf_coro_frame_alloc_rq(64, rq);

	if (!f) {
		bpf_nvme_tcp_send(rq);
		return;
	}
	f[0] = (__u64)send_fn;
	f[1] = 0;
	f[2] = (__u64)rq;
	if (!bpf_nvme_tcp_hold(f, 0))
		bpf_nvme_tcp_send(rq);
}
CASE(no_destroy);

/*
 * A held frame with a reference besides its request. The kernel takes a request back
 * without the program, so nothing would release the other reference.
 */
SEC("struct_ops/arrive")
void BPF_PROG(holds_more, struct request *rq)
{
	struct task_struct *task = bpf_task_acquire(bpf_get_current_task_btf());
	__u64 *f = bpf_coro_frame_alloc_rq(64, rq);

	if (!f || !task) {
		if (task)
			bpf_task_release(task);
		bpf_nvme_tcp_send(rq);
		return;
	}
	f[0] = (__u64)send_fn;
	f[1] = (__u64)destroy_fn;
	f[2] = (__u64)rq;
	f[3] = (__u64)task;
	if (!bpf_nvme_tcp_hold(f, 0)) {
		bpf_task_release((struct task_struct *)f[3]);
		bpf_nvme_tcp_send(rq);
	}
}
CASE(holds_more);

/* A continuation runs with bottom halves off, and does not sleep. */
static __noinline __used void sleep_fn(void *frame)
{
	__u64 *f = frame;

	bpf_copy_from_user_str(buf, sizeof(buf), (void *)f[3], 0);
	bpf_nvme_tcp_send((struct request *)f[2]);
}

SEC("struct_ops/arrive")
void BPF_PROG(cont_sleeps, struct request *rq)
{
	__u64 *f = bpf_coro_frame_alloc_rq(64, rq);

	if (!f) {
		bpf_nvme_tcp_send(rq);
		return;
	}
	f[0] = (__u64)sleep_fn;
	f[1] = (__u64)destroy_fn;
	f[2] = (__u64)rq;
	f[3] = 0;
	if (!bpf_nvme_tcp_hold(f, 0))
		bpf_nvme_tcp_send(rq);
}
CASE(cont_sleeps);

/* unwind_exit of a continuation would unwind the program that calls it. */
__naked __noinline __used
static void unwinds_fn(void *frame)
{
	asm volatile (
		"r0 = 3;"
		unwind_exit
		::: __clobber_all
	);
}

SEC("struct_ops/arrive")
void BPF_PROG(cont_unwinds, struct request *rq)
{
	__u64 *f = bpf_coro_frame_alloc_rq(64, rq);

	if (!f) {
		bpf_nvme_tcp_send(rq);
		return;
	}
	f[0] = (__u64)unwinds_fn;
	f[1] = (__u64)destroy_fn;
	f[2] = (__u64)rq;
	if (!bpf_nvme_tcp_hold(f, 0))
		bpf_nvme_tcp_send(rq);
}
CASE(cont_unwinds);

/* A continuation keeps its request. */
static __noinline __used void keep_fn(void *frame)
{
}

SEC("struct_ops/arrive")
void BPF_PROG(cont_keeps, struct request *rq)
{
	__u64 *f = bpf_coro_frame_alloc_rq(64, rq);

	if (!f) {
		bpf_nvme_tcp_send(rq);
		return;
	}
	f[0] = (__u64)keep_fn;
	f[1] = (__u64)destroy_fn;
	f[2] = (__u64)rq;
	if (!bpf_nvme_tcp_hold(f, 0))
		bpf_nvme_tcp_send(rq);
}
CASE(cont_keeps);

/*
 * A continuation takes another one out of the queue and calls it. That one could be a
 * continuation of the same function.
 */
static __noinline __used void serve_fn(void *frame)
{
	struct bpf_nvme_tcp_cont *cont = bpf_nvme_tcp_dequeue(0, 1);
	__u64 *f = frame;

	if (cont)
		coro_resume(cont);
	bpf_nvme_tcp_send((struct request *)f[2]);
}

SEC("struct_ops/arrive")
void BPF_PROG(cont_serves, struct request *rq)
{
	__u64 *f = bpf_coro_frame_alloc_rq(64, rq);

	if (!f) {
		bpf_nvme_tcp_send(rq);
		return;
	}
	f[0] = (__u64)serve_fn;
	f[1] = (__u64)destroy_fn;
	f[2] = (__u64)rq;
	if (!bpf_nvme_tcp_hold(f, 0))
		bpf_nvme_tcp_send(rq);
}
CASE(cont_serves);

/*
 * The queue promises a continuation that bottom halves are off. The continuation is in the
 * region of the program that called it, and does not leave that region.
 */
static __noinline __used void enable_fn(void *frame)
{
	__u64 *f = frame;

	bpf_local_bh_enable();
	bpf_nvme_tcp_send((struct request *)f[2]);
}

SEC("struct_ops/arrive")
void BPF_PROG(cont_enables, struct request *rq)
{
	__u64 *f = bpf_coro_frame_alloc_rq(64, rq);

	if (!f) {
		bpf_nvme_tcp_send(rq);
		return;
	}
	f[0] = (__u64)enable_fn;
	f[1] = (__u64)destroy_fn;
	f[2] = (__u64)rq;
	if (!bpf_nvme_tcp_hold(f, 0))
		bpf_nvme_tcp_send(rq);
}
CASE(cont_enables);

/*
 * The destroy function is verified once, with the request at "started" and with bottom halves
 * off, as the resume function is: a program that took the continuation out calls it in place
 * of that one, and the kernel never runs it. It sends the request. It does not hold it again.
 */
SEC("struct_ops/arrive")
void BPF_PROG(destroy_holds, struct request *rq)
{
	__u64 *f = bpf_coro_frame_alloc_rq(64, rq);

	if (!f) {
		bpf_nvme_tcp_send(rq);
		return;
	}
	f[0] = (__u64)send_fn;
	f[1] = (__u64)hold_again_fn;
	f[2] = (__u64)rq;
	if (!bpf_nvme_tcp_hold(f, 0))
		bpf_nvme_tcp_send(rq);
}
CASE(destroy_holds);

/* And it does not keep the request. */
SEC("struct_ops/arrive")
void BPF_PROG(destroy_keeps, struct request *rq)
{
	__u64 *f = bpf_coro_frame_alloc_rq(64, rq);

	if (!f) {
		bpf_nvme_tcp_send(rq);
		return;
	}
	f[0] = (__u64)send_fn;
	f[1] = (__u64)keep_fn;
	f[2] = (__u64)rq;
	if (!bpf_nvme_tcp_hold(f, 0))
		bpf_nvme_tcp_send(rq);
}
CASE(destroy_keeps);

/* One function can be in both slots. It is held to the rules of both, and this one sends. */
SEC("struct_ops/arrive")
void BPF_PROG(ok_same_fn, struct request *rq)
{
	__u64 *f = bpf_coro_frame_alloc_rq(64, rq);

	if (!f) {
		bpf_nvme_tcp_send(rq);
		return;
	}
	f[0] = (__u64)send_fn;
	f[1] = (__u64)send_fn;
	f[2] = (__u64)rq;
	if (!bpf_nvme_tcp_hold(f, 0))
		bpf_nvme_tcp_send(rq);
}
CASE(ok_same_fn);

/* So a function that is in both slots does not hold the request again. */
SEC("struct_ops/arrive")
void BPF_PROG(same_fn_holds, struct request *rq)
{
	__u64 *f = bpf_coro_frame_alloc_rq(64, rq);

	if (!f) {
		bpf_nvme_tcp_send(rq);
		return;
	}
	f[0] = (__u64)hold_again_fn;
	f[1] = (__u64)hold_again_fn;
	f[2] = (__u64)rq;
	if (!bpf_nvme_tcp_hold(f, 0))
		bpf_nvme_tcp_send(rq);
}
CASE(same_fn_holds);

/* Syscall programs serve the queue "held", and arrive() is none. */
SEC("struct_ops/arrive")
void BPF_PROG(arrive_serves, struct request *rq)
{
	struct bpf_nvme_tcp_cont *cont = bpf_nvme_tcp_dequeue(0, 1);

	if (cont)
		bpf_nvme_tcp_drop(cont);
	bpf_nvme_tcp_send(rq);
}
CASE(arrive_serves);

/*
 * The age of the oldest held request is for the thread that serves the queue: the kfunc takes
 * the lock of the queue "held". arrive() has every request, and cannot call it.
 */
SEC("struct_ops/arrive")
void BPF_PROG(arrive_age, struct request *rq)
{
	if (bpf_nvme_tcp_held_age(0, 1))
		buf[0] = 1;
	bpf_nvme_tcp_send(rq);
}
CASE(arrive_age);

/* A syscall program reads it, and how many requests wait. */
SEC("syscall")
int ok_age(void *ctx)
{
	return bpf_nvme_tcp_held_age(0, 1) > 1000000 && bpf_nvme_tcp_held(0, 1) > 0;
}

/* It asks whether a queue that is bound to a thread is owed a turn. */
SEC("syscall")
int ok_owed(void *ctx)
{
	return bpf_nvme_tcp_owed(0, 1);
}

/* A syscall program takes a continuation out and calls it, with bottom halves off. */
SEC("syscall")
__coro_prog(owner)
int ok_serves(void *ctx)
{
	struct bpf_nvme_tcp_cont *cont;

	bpf_local_bh_disable();
	cont = bpf_nvme_tcp_dequeue(0, 1);
	if (cont)
		coro_resume(cont);
	bpf_local_bh_enable();
	return 0;
}

/* It calls the destroy function of the frame. */
SEC("syscall")
__coro_prog(owner)
int ok_destroys(void *ctx)
{
	struct bpf_nvme_tcp_cont *cont;

	bpf_local_bh_disable();
	cont = bpf_nvme_tcp_dequeue(0, 1);
	if (cont)
		coro_destroy(cont);
	bpf_local_bh_enable();
	return 0;
}

/* It gives the continuation back. It need not have bottom halves off for that any more. */
SEC("syscall")
__coro_prog(owner)
int ok_drops(void *ctx)
{
	struct bpf_nvme_tcp_cont *cont;

	bpf_local_bh_disable();
	cont = bpf_nvme_tcp_dequeue(0, 1);
	bpf_local_bh_enable();
	if (cont)
		bpf_nvme_tcp_drop(cont);
	return 0;
}

/*
 * A program that takes continuations out is bound to the program whose continuations they
 * are, or the queue has nothing for it and it is not loaded. prog_tests loads one case at a
 * time, and no arrive() with it. So the three programs above are bound to this one, which
 * stands for arrive().
 */
SEC("syscall")
int owner(void *ctx)
{
	return 0;
}

/*
 * A request is an invocation of arrive(). A syscall program is code of the type that the
 * continuations have, so it may call the kfuncs of the path. It has no frame of a request to
 * hold and no request to send.
 */
SEC("syscall")
int hold_in_syscall(void *ctx)
{
	return bpf_nvme_tcp_hold(buf, 0);
}

SEC("syscall")
int send_in_syscall(void *ctx)
{
	bpf_nvme_tcp_send(NULL);
	return 0;
}

/* A continuation leaves the queue with bottom halves off. */
SEC("syscall")
int dequeue_bh_on(void *ctx)
{
	struct bpf_nvme_tcp_cont *cont = bpf_nvme_tcp_dequeue(0, 1);

	if (cont)
		bpf_nvme_tcp_drop(cont);
	return 0;
}

/* And it is called with bottom halves off. */
SEC("syscall")
int call_bh_on(void *ctx)
{
	struct bpf_nvme_tcp_cont *cont;

	bpf_local_bh_disable();
	cont = bpf_nvme_tcp_dequeue(0, 1);
	bpf_local_bh_enable();
	if (cont)
		coro_resume(cont);
	return 0;
}

/* The program calls or drops a continuation that it took out. */
SEC("syscall")
int handle_leak(void *ctx)
{
	struct bpf_nvme_tcp_cont *cont;

	bpf_local_bh_disable();
	cont = bpf_nvme_tcp_dequeue(0, 1);
	bpf_local_bh_enable();
	return cont != NULL;
}

/*
 * A program does not sleep with a continuation in its hands: the request is not in the queue
 * any more, so the kernel cannot take it back, and a queue that stops waits for the program.
 */
SEC("syscall")
int handle_sleeps(void *ctx)
{
	struct bpf_nvme_tcp_cont *cont;

	bpf_local_bh_disable();
	cont = bpf_nvme_tcp_dequeue(0, 1);
	bpf_local_bh_enable();
	if (!cont)
		return 0;
	bpf_nvme_tcp_round(0, 1, 0);
	bpf_nvme_tcp_drop(cont);
	return 0;
}

/* A turn of the queue sleeps, so it runs outside the region with bottom halves off. */
SEC("syscall")
int round_bh_off(void *ctx)
{
	bpf_local_bh_disable();
	bpf_nvme_tcp_round(0, 1, 0);
	bpf_local_bh_enable();
	return 0;
}

/* The functions of the frame of a turn: the first runs the turn, the second leaves it. */
static __noinline __used void run_fn(void *frame)
{
	__u64 *f = frame;

	bpf_nvme_tcp_turn_run((struct nvme_tcp_exec *)f[2], 0);
}

static __noinline __used void leave_fn(void *frame)
{
	__u64 *f = frame;

	bpf_nvme_tcp_turn_native((struct nvme_tcp_exec *)f[2]);
}

/* kick() gives the turn to the thread, or leaves it to the round if the queue declines. */
SEC("struct_ops/kick")
void BPF_PROG(ok_owe, struct nvme_tcp_exec *exec)
{
	__u64 *f = bpf_coro_frame_alloc_turn(64, (struct blk_mq_turn_host *)exec);

	if (!f) {
		bpf_nvme_tcp_turn_native(exec);
		return;
	}
	f[0] = (__u64)run_fn;
	f[1] = (__u64)leave_fn;
	f[2] = (__u64)exec;
	if (!bpf_nvme_tcp_owe(f))
		bpf_nvme_tcp_turn_native(exec);
}
KICK_CASE(ok_owe);

/* kick() leaves the turn to the round. */
SEC("struct_ops/kick")
void BPF_PROG(ok_kick_native, struct nvme_tcp_exec *exec)
{
	bpf_nvme_tcp_turn_native(exec);
}
KICK_CASE(ok_kick_native);

/* kick() keeps the binding. */
SEC("struct_ops/kick")
void BPF_PROG(kick_keeps, struct nvme_tcp_exec *exec)
{
}
KICK_CASE(kick_keeps);

/* A turn sleeps, and kick() runs where the driver would queue io_work: it cannot run one. */
SEC("struct_ops/kick")
void BPF_PROG(kick_runs, struct nvme_tcp_exec *exec)
{
	bpf_nvme_tcp_turn_run(exec, 0);
}
KICK_CASE(kick_runs);

/* A frame that is larger than the 64 bytes which a binding lends. */
SEC("struct_ops/kick")
void BPF_PROG(turn_big_frame, struct nvme_tcp_exec *exec)
{
	__u64 *f = bpf_coro_frame_alloc_turn(72, (struct blk_mq_turn_host *)exec);

	if (f)
		f[8] = 1;
	bpf_nvme_tcp_turn_native(exec);
}
KICK_CASE(turn_big_frame);

/* A continuation is at "due", from which no edge suspends the turn again. */
static __noinline __used void owe_again_fn(void *frame)
{
	__u64 *f = frame;

	f[0] = (__u64)run_fn;
	if (!bpf_nvme_tcp_owe(f))
		bpf_nvme_tcp_turn_native((struct nvme_tcp_exec *)f[2]);
}

SEC("struct_ops/kick")
void BPF_PROG(cont_owes, struct nvme_tcp_exec *exec)
{
	__u64 *f = bpf_coro_frame_alloc_turn(64, (struct blk_mq_turn_host *)exec);

	if (!f) {
		bpf_nvme_tcp_turn_native(exec);
		return;
	}
	f[0] = (__u64)owe_again_fn;
	f[1] = (__u64)leave_fn;
	f[2] = (__u64)exec;
	if (!bpf_nvme_tcp_owe(f))
		bpf_nvme_tcp_turn_native(exec);
}
KICK_CASE(cont_owes);

/* A syscall program takes the turn out and calls it, where it may sleep. */
SEC("syscall")
__coro_prog(owner)
int ok_takes(void *ctx)
{
	struct bpf_nvme_tcp_turn_cont *cont = bpf_nvme_tcp_take(0, 1);

	if (cont)
		coro_resume(cont);
	return 0;
}

/* It gives the turn back. */
SEC("syscall")
__coro_prog(owner)
int ok_turn_drops(void *ctx)
{
	struct bpf_nvme_tcp_turn_cont *cont = bpf_nvme_tcp_take(0, 1);

	if (cont)
		bpf_nvme_tcp_turn_drop(cont);
	return 0;
}

/* The program calls or drops a turn that it took out. */
SEC("syscall")
int turn_leak(void *ctx)
{
	return bpf_nvme_tcp_take(0, 1) != NULL;
}
