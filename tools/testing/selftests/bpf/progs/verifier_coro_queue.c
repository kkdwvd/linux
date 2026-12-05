// SPDX-License-Identifier: GPL-2.0
/*
 * What the verifier says about programs that use the queues "shelf", "batch" and "desk" of
 * the path "testmod_item" of bpf_testmod, which the keeper of the kernel keeps, see
 * test_kmods/bpf_testmod_item.c and <linux/bpf_coro_queue.h>.
 *
 * Each case is a struct_ops map of its own, or a syscall program.
 * prog_tests/verifier_coro_queue.c loads one at a time and has the message that it expects.
 */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"
#include "../test_kmods/bpf_testmod.h"
#include "../test_kmods/bpf_testmod_kfunc.h"

extern void *bpf_coro_frame_alloc(__u64 size, void *ctx) __ksym;
extern void bpf_coro_frame_free(void *frame) __ksym;
extern void *bpf_kfunc_call_test_coro_host(__u64 size, struct bpf_coro_test_host *host) __ksym;
extern void *bpf_kfunc_call_test_coro_host_bare(__u64 size,
						struct bpf_coro_test_host *host) __ksym;

char _license[] SEC("license") = "GPL";

#define CASE(name, ...)							\
	SEC(".struct_ops") struct bpf_testmod_item_ops name = { __VA_ARGS__ }
#define START(prog)	.start = (void *)(prog)

/* What a compiler emits for a coroutine handle: the functions are in the frame. */
#define coro_resume(coro)	((void (*)(void *))((void **)(coro))[0])(coro)
#define coro_destroy(coro)	((void (*)(void *))((void **)(coro))[1])(coro)

/* The functions of a frame of the program. */
static __noinline __used void destroy(void *frame)
{
	__u64 *f = frame;

	bpf_testmod_item_abandon((struct bpf_testmod_item *)f[2]);
	bpf_coro_frame_free(frame);
}

static __noinline __used void batched(void *frame)
{
	__u64 *f = frame;

	bpf_testmod_item_done((struct bpf_testmod_item *)f[2]);
	bpf_coro_frame_free(frame);
}

/* The continuation of an item at a desk sleeps. */
static __noinline __used void at_desk(void *frame)
{
	__u64 *f = frame;

	bpf_testmod_item_nap((struct bpf_testmod_item *)f[2]);
	bpf_testmod_item_done((struct bpf_testmod_item *)f[2]);
	bpf_coro_frame_free(frame);
}

/* The functions of a frame in the item: the frame goes with the item. */
static __noinline __used void destroy_hosted(void *frame)
{
	__u64 *f = frame;

	bpf_testmod_item_abandon((struct bpf_testmod_item *)f[2]);
}

static __noinline __used void resumed_hosted(void *frame)
{
	__u64 *f = frame;

	bpf_testmod_item_done((struct bpf_testmod_item *)f[2]);
}

static __noinline __used void at_desk_hosted(void *frame)
{
	__u64 *f = frame;

	bpf_testmod_item_nap((struct bpf_testmod_item *)f[2]);
	bpf_testmod_item_done((struct bpf_testmod_item *)f[2]);
}

/* A frame in the item goes on a shelf, or the shelf declines and the program ends the item. */
SEC("struct_ops/start")
int BPF_PROG(ok_shelve, struct bpf_testmod_item *item)
{
	__u64 *f;

	f = bpf_kfunc_call_test_coro_host(24, (void *)item);
	if (!f) {
		bpf_testmod_item_abandon(item);
		return 0;
	}
	f[0] = (__u64)resumed_hosted;
	f[1] = (__u64)destroy_hosted;
	f[2] = (__u64)item;
	if (!bpf_testmod_item_shelve(f, item, 0))
		bpf_testmod_item_abandon(item);
	return 0;
}
CASE(case_ok_shelve, START(ok_shelve));

/* A bare frame can wait in a queue that the keeper keeps. */
SEC("struct_ops/start")
int BPF_PROG(ok_shelve_bare, struct bpf_testmod_item *item)
{
	__u64 *f;

	f = bpf_kfunc_call_test_coro_host_bare(24, (void *)item);
	if (!f) {
		bpf_testmod_item_abandon(item);
		return 0;
	}
	f[0] = (__u64)resumed_hosted;
	f[1] = (__u64)destroy_hosted;
	f[2] = (__u64)item;
	if (!bpf_testmod_item_shelve(f, item, 2))
		bpf_testmod_item_abandon(item);
	return 0;
}
CASE(case_ok_shelve_bare, START(ok_shelve_bare));

/* A frame of the program goes into a batch from "lent". */
SEC("struct_ops/start")
int BPF_PROG(ok_batch, struct bpf_testmod_item *item)
{
	__u64 *f;

	bpf_testmod_item_lend(item);
	f = bpf_coro_frame_alloc(24, NULL);
	if (!f) {
		bpf_testmod_item_abandon(item);
		return 0;
	}
	f[0] = (__u64)batched;
	f[1] = (__u64)destroy;
	f[2] = (__u64)item;
	bpf_testmod_item_batch(f, item);
	return 0;
}
CASE(case_ok_batch, START(ok_batch));

/* So does a frame in the item. */
SEC("struct_ops/start")
int BPF_PROG(ok_batch_hosted, struct bpf_testmod_item *item)
{
	__u64 *f;

	bpf_testmod_item_lend(item);
	f = bpf_kfunc_call_test_coro_host(24, (void *)item);
	if (!f) {
		bpf_testmod_item_abandon(item);
		return 0;
	}
	f[0] = (__u64)resumed_hosted;
	f[1] = (__u64)destroy_hosted;
	f[2] = (__u64)item;
	bpf_testmod_item_batch_hosted(f, item);
	return 0;
}
CASE(case_ok_batch_hosted, START(ok_batch_hosted));

/* A frame of the program goes to a desk. Its continuation sleeps, and the member does not. */
SEC("struct_ops/start")
int BPF_PROG(ok_desk, struct bpf_testmod_item *item)
{
	__u64 *f;

	f = bpf_coro_frame_alloc(24, NULL);
	if (!f) {
		bpf_testmod_item_abandon(item);
		return 0;
	}
	f[0] = (__u64)at_desk;
	f[1] = (__u64)destroy;
	f[2] = (__u64)item;
	bpf_testmod_item_desk(f, item);
	return 0;
}
CASE(case_ok_desk, START(ok_desk));

/* So does a frame in the item. */
SEC("struct_ops/start")
int BPF_PROG(ok_desk_hosted, struct bpf_testmod_item *item)
{
	__u64 *f;

	f = bpf_kfunc_call_test_coro_host(24, (void *)item);
	if (!f) {
		bpf_testmod_item_abandon(item);
		return 0;
	}
	f[0] = (__u64)at_desk_hosted;
	f[1] = (__u64)destroy_hosted;
	f[2] = (__u64)item;
	bpf_testmod_item_desk_hosted(f, item);
	return 0;
}
CASE(case_ok_desk_hosted, START(ok_desk_hosted));

/*
 * A program that takes continuations out of a queue is bound to the programs whose
 * continuations they are, as an executor is. prog_tests loads one program at a time, and no
 * member with it, so the cases below are bound to this program, which stands for a member.
 */
SEC("syscall")
int owner(void *ctx)
{
	return 0;
}

/* A syscall program takes a continuation off a shelf, and calls it or drops it. */
SEC("syscall")
__coro_prog(owner)
int ok_takes_shelf(void *ctx)
{
	struct bpf_testmod_item_on_shelf *cont = bpf_testmod_item_shelf_next(0);

	if (!cont)
		return 0;
	if (bpf_get_prandom_u32() & 1) {
		bpf_testmod_item_shelf_drop(cont);
		return 0;
	}
	bpf_rcu_read_lock();
	coro_resume(cont);
	bpf_rcu_read_unlock();
	return 0;
}

SEC("syscall")
__coro_prog(owner)
int ok_takes_batch(void *ctx)
{
	struct bpf_testmod_item_in_batch *cont = bpf_testmod_item_batch_next(1);

	if (!cont)
		return 0;
	if (bpf_get_prandom_u32() & 1) {
		bpf_testmod_item_batch_drop(cont);
		return 0;
	}
	bpf_rcu_read_lock();
	coro_resume(cont);
	bpf_rcu_read_unlock();
	return 0;
}

/*
 * The program calls a continuation of a desk where it may sleep, outside a read section of
 * RCU. It calls the destroy function, which does not sleep, inside one.
 */
SEC("syscall")
__coro_prog(owner)
int ok_takes_desk(void *ctx)
{
	struct bpf_testmod_item_at_desk *cont = bpf_testmod_item_desk_next(0);
	__u32 how = bpf_get_prandom_u32() & 3;

	if (!cont)
		return 0;
	if (how == 0) {
		bpf_testmod_item_desk_drop(cont);
		return 0;
	}
	if (how == 1) {
		bpf_rcu_read_lock();
		coro_destroy(cont);
		bpf_rcu_read_unlock();
		return 0;
	}
	coro_resume(cont);
	return 0;
}

/* The holder of a continuation calls the destroy function of a frame in an item as well. */
SEC("syscall")
__coro_prog(owner)
int ok_destroys_shelf(void *ctx)
{
	struct bpf_testmod_item_on_shelf *cont = bpf_testmod_item_shelf_next(0);

	if (!cont)
		return 0;
	bpf_rcu_read_lock();
	coro_destroy(cont);
	bpf_rcu_read_unlock();
	return 0;
}

/* The shelf may decline, and the item is the program's then: it cannot return with it. */
SEC("struct_ops/start")
int BPF_PROG(shelve_ignored, struct bpf_testmod_item *item)
{
	__u64 *f;

	f = bpf_kfunc_call_test_coro_host(24, (void *)item);
	if (!f) {
		bpf_testmod_item_abandon(item);
		return 0;
	}
	f[0] = (__u64)resumed_hosted;
	f[1] = (__u64)destroy_hosted;
	f[2] = (__u64)item;
	bpf_testmod_item_shelve(f, item, 0);
	return 0;
}
CASE(case_shelve_ignored, START(shelve_ignored));

/* A queue that declines takes frames in a host only: nothing is undone when it declines. */
SEC("struct_ops/start")
int BPF_PROG(shelve_own_frame, struct bpf_testmod_item *item)
{
	__u64 *f;

	f = bpf_coro_frame_alloc(24, NULL);
	if (!f) {
		bpf_testmod_item_abandon(item);
		return 0;
	}
	f[0] = (__u64)batched;
	f[1] = (__u64)destroy;
	f[2] = (__u64)item;
	if (!bpf_testmod_item_shelve(f, item, 0)) {
		bpf_testmod_item_abandon(item);
		bpf_coro_frame_free(f);
	}
	return 0;
}
CASE(case_shelve_own_frame, START(shelve_own_frame));

/* Programs resume the frames of a shelf, so a frame in the item has a destroy function too. */
SEC("struct_ops/start")
int BPF_PROG(shelve_no_destroy, struct bpf_testmod_item *item)
{
	__u64 *f;

	f = bpf_kfunc_call_test_coro_host(24, (void *)item);
	if (!f) {
		bpf_testmod_item_abandon(item);
		return 0;
	}
	f[0] = (__u64)resumed_hosted;
	f[1] = 0;
	f[2] = (__u64)item;
	if (!bpf_testmod_item_shelve(f, item, 0))
		bpf_testmod_item_abandon(item);
	return 0;
}
CASE(case_shelve_no_destroy, START(shelve_no_destroy));

/* The edge into a batch leaves "lent", and the item is at "new". */
SEC("struct_ops/start")
int BPF_PROG(batch_wrong_node, struct bpf_testmod_item *item)
{
	__u64 *f;

	f = bpf_coro_frame_alloc(24, NULL);
	if (!f) {
		bpf_testmod_item_abandon(item);
		return 0;
	}
	f[0] = (__u64)batched;
	f[1] = (__u64)destroy;
	f[2] = (__u64)item;
	bpf_testmod_item_batch(f, item);
	return 0;
}
CASE(case_batch_wrong_node, START(batch_wrong_node));

/* The keeper takes an item back with the destroy function of its frame. */
SEC("struct_ops/start")
int BPF_PROG(batch_no_destroy, struct bpf_testmod_item *item)
{
	__u64 *f;

	bpf_testmod_item_lend(item);
	f = bpf_coro_frame_alloc(24, NULL);
	if (!f) {
		bpf_testmod_item_abandon(item);
		return 0;
	}
	f[0] = (__u64)batched;
	f[1] = 0;
	f[2] = (__u64)item;
	bpf_testmod_item_batch(f, item);
	return 0;
}
CASE(case_batch_no_destroy, START(batch_no_destroy));

/* A member of the struct_ops is not a syscall program: the shelf is not for it. */
SEC("struct_ops/start")
int BPF_PROG(shelf_wrong_type, struct bpf_testmod_item *item)
{
	struct bpf_testmod_item_on_shelf *cont = bpf_testmod_item_shelf_next(0);

	if (cont)
		coro_resume(cont);
	bpf_testmod_item_abandon(item);
	return 0;
}
CASE(case_shelf_wrong_type, START(shelf_wrong_type));

/*
 * A shelf hands a continuation to the program that suspended it and to a program that is
 * bound to that one. This program is neither: it is bound to no program, and it puts nothing
 * on the shelf. It would take nothing at any call, so it is not loaded.
 */
SEC("syscall")
int takes_unbound(void *ctx)
{
	struct bpf_testmod_item_on_shelf *cont = bpf_testmod_item_shelf_next(0);

	if (cont)
		bpf_testmod_item_shelf_drop(cont);
	return 0;
}

/* The kthread of an executor is code of the program that creates it, and is bound like it. */
static int serves_batch(__u64 arg)
{
	struct bpf_testmod_item_in_batch *cont = bpf_testmod_item_batch_next(arg);

	if (cont)
		bpf_testmod_item_batch_drop(cont);
	return 0;
}

SEC("syscall")
int kthread_takes_unbound(void *ctx)
{
	struct task_struct *task = bpf_kthread_create(serves_batch, 0, 0);

	if (task)
		bpf_task_release(task);
	return 0;
}

/* A call that the program never gets to takes nothing, and asks for no program. */
const volatile bool takes;

SEC("syscall")
int ok_unbound_never_takes(void *ctx)
{
	struct bpf_testmod_item_at_desk *cont;

	if (!takes)
		return 0;
	cont = bpf_testmod_item_desk_next(0);
	if (cont)
		bpf_testmod_item_desk_drop(cont);
	return 0;
}

/* A continuation that a program took out is called or dropped. */
SEC("syscall")
int shelf_handle_leak(void *ctx)
{
	bpf_testmod_item_shelf_next(0);
	return 0;
}

/* The handle of one queue is not dropped into another. */
SEC("syscall")
int shelf_handle_to_batch(void *ctx)
{
	struct bpf_testmod_item_on_shelf *cont = bpf_testmod_item_shelf_next(0);

	if (cont)
		bpf_testmod_item_batch_drop((void *)cont);
	return 0;
}

/* A shelf does not say that its continuations sleep. */
static __noinline __used void shelved_sleeps(void *frame)
{
	__u64 *f = frame;

	bpf_testmod_item_nap((struct bpf_testmod_item *)f[2]);
	bpf_testmod_item_done((struct bpf_testmod_item *)f[2]);
}

SEC("struct_ops/start")
int BPF_PROG(shelf_cont_sleeps, struct bpf_testmod_item *item)
{
	__u64 *f;

	f = bpf_kfunc_call_test_coro_host(24, (void *)item);
	if (!f) {
		bpf_testmod_item_abandon(item);
		return 0;
	}
	f[0] = (__u64)shelved_sleeps;
	f[1] = (__u64)destroy_hosted;
	f[2] = (__u64)item;
	if (!bpf_testmod_item_shelve(f, item, 0))
		bpf_testmod_item_abandon(item);
	return 0;
}
CASE(case_shelf_cont_sleeps, START(shelf_cont_sleeps));

/* The keeper calls a destroy function where it cannot sleep, also for a frame of a desk. */
static __noinline __used void destroy_sleeps(void *frame)
{
	__u64 *f = frame;

	bpf_testmod_item_nap((struct bpf_testmod_item *)f[2]);
	bpf_testmod_item_abandon((struct bpf_testmod_item *)f[2]);
	bpf_coro_frame_free(frame);
}

SEC("struct_ops/start")
int BPF_PROG(desk_destroy_sleeps, struct bpf_testmod_item *item)
{
	__u64 *f;

	f = bpf_coro_frame_alloc(24, NULL);
	if (!f) {
		bpf_testmod_item_abandon(item);
		return 0;
	}
	f[0] = (__u64)at_desk;
	f[1] = (__u64)destroy_sleeps;
	f[2] = (__u64)item;
	bpf_testmod_item_desk(f, item);
	return 0;
}
CASE(case_desk_destroy_sleeps, START(desk_destroy_sleeps));

/* A continuation of a desk may sleep, and the program calls it in a read section of RCU. */
SEC("syscall")
int desk_in_rcu(void *ctx)
{
	struct bpf_testmod_item_at_desk *cont = bpf_testmod_item_desk_next(0);

	if (!cont)
		return 0;
	bpf_rcu_read_lock();
	coro_resume(cont);
	bpf_rcu_read_unlock();
	return 0;
}

/*
 * The program sleeps with the continuation in its hands. A close of the desk would wait for
 * as long as the program sleeps.
 */
SEC("syscall")
int desk_handle_sleeps(void *ctx)
{
	struct bpf_testmod_item_at_desk *cont = bpf_testmod_item_desk_next(0);

	if (!cont)
		return 0;
	bpf_testmod_item_closing_nap();
	coro_resume(cont);
	return 0;
}

/* The destroy function of a frame of a desk is called in a read section of RCU. */
SEC("syscall")
int desk_destroy_no_rcu(void *ctx)
{
	struct bpf_testmod_item_at_desk *cont = bpf_testmod_item_desk_next(0);

	if (cont)
		coro_destroy(cont);
	return 0;
}

/*
 * The destroy function of a frame is verified at each node at which it can run. A frame in
 * the item never runs it for the keeper: a program that took the continuation off the shelf
 * calls it, with the item at "shelved". So it ends the item like the resume function.
 */
static __noinline __used void destroy_hosted_done(void *frame)
{
	__u64 *f = frame;

	bpf_testmod_item_done((struct bpf_testmod_item *)f[2]);
}

SEC("struct_ops/start")
int BPF_PROG(ok_destroy_at_target, struct bpf_testmod_item *item)
{
	__u64 *f;

	f = bpf_kfunc_call_test_coro_host(24, (void *)item);
	if (!f) {
		bpf_testmod_item_abandon(item);
		return 0;
	}
	f[0] = (__u64)resumed_hosted;
	f[1] = (__u64)destroy_hosted_done;
	f[2] = (__u64)item;
	if (!bpf_testmod_item_shelve(f, item, 0))
		bpf_testmod_item_abandon(item);
	return 0;
}
CASE(case_ok_destroy_at_target, START(ok_destroy_at_target));

/* One function in both slots is resumed and destroyed at "shelved". */
SEC("struct_ops/start")
int BPF_PROG(ok_one_function, struct bpf_testmod_item *item)
{
	__u64 *f;

	f = bpf_kfunc_call_test_coro_host(24, (void *)item);
	if (!f) {
		bpf_testmod_item_abandon(item);
		return 0;
	}
	f[0] = (__u64)resumed_hosted;
	f[1] = (__u64)resumed_hosted;
	f[2] = (__u64)item;
	if (!bpf_testmod_item_shelve(f, item, 0))
		bpf_testmod_item_abandon(item);
	return 0;
}
CASE(case_ok_one_function, START(ok_one_function));

/* bpf_testmod_item_lend() leaves "new", where the item was when it went on the shelf. */
static __noinline __used void destroy_hosted_lends(void *frame)
{
	__u64 *f = frame;

	bpf_testmod_item_lend((struct bpf_testmod_item *)f[2]);
	bpf_testmod_item_abandon((struct bpf_testmod_item *)f[2]);
}

SEC("struct_ops/start")
int BPF_PROG(destroy_hosted_source, struct bpf_testmod_item *item)
{
	__u64 *f;

	f = bpf_kfunc_call_test_coro_host(24, (void *)item);
	if (!f) {
		bpf_testmod_item_abandon(item);
		return 0;
	}
	f[0] = (__u64)resumed_hosted;
	f[1] = (__u64)destroy_hosted_lends;
	f[2] = (__u64)item;
	if (!bpf_testmod_item_shelve(f, item, 0))
		bpf_testmod_item_abandon(item);
	return 0;
}
CASE(case_destroy_hosted_source, START(destroy_hosted_source));

/*
 * The keeper runs the destroy function of a frame of the program for an item that it takes
 * back, which is at "lent" in a batch and at "new" at a desk. A program that holds the
 * continuation calls it too, with the item at "batched" or "at_desk". The function is
 * verified at both nodes, so it uses the edges that both have. bpf_testmod_item_done() does
 * not leave "lent".
 */
SEC("struct_ops/start")
int BPF_PROG(destroy_target_only, struct bpf_testmod_item *item)
{
	__u64 *f;

	bpf_testmod_item_lend(item);
	f = bpf_coro_frame_alloc(24, NULL);
	if (!f) {
		bpf_testmod_item_abandon(item);
		return 0;
	}
	f[0] = (__u64)batched;
	f[1] = (__u64)batched;
	f[2] = (__u64)item;
	bpf_testmod_item_batch(f, item);
	return 0;
}
CASE(case_destroy_target_only, START(destroy_target_only));

/* And bpf_testmod_item_lend() does not leave "at_desk". */
static __noinline __used void destroy_lends(void *frame)
{
	__u64 *f = frame;

	bpf_testmod_item_lend((struct bpf_testmod_item *)f[2]);
	bpf_testmod_item_abandon((struct bpf_testmod_item *)f[2]);
	bpf_coro_frame_free(frame);
}

SEC("struct_ops/start")
int BPF_PROG(destroy_source_only, struct bpf_testmod_item *item)
{
	__u64 *f;

	f = bpf_coro_frame_alloc(24, NULL);
	if (!f) {
		bpf_testmod_item_abandon(item);
		return 0;
	}
	f[0] = (__u64)at_desk;
	f[1] = (__u64)destroy_lends;
	f[2] = (__u64)item;
	bpf_testmod_item_desk(f, item);
	return 0;
}
CASE(case_destroy_source_only, START(destroy_source_only));

/*
 * A landing pad ends the item with an end kfunc of its node. One pad of the destroy function
 * serves both nodes. The pad of an item at "lent" abandons it, and the pad of an item at
 * "batched" ends it with bpf_testmod_item_done(), so no pad serves this bpf_throw().
 */
int throws;

static __noinline __used void destroy_throws(void *frame)
{
	__u64 *f = frame;

	if (throws)
		bpf_throw(0);
	bpf_testmod_item_abandon((struct bpf_testmod_item *)f[2]);
	bpf_coro_frame_free(frame);
}

SEC("struct_ops/start")
int BPF_PROG(destroy_pad_two_nodes, struct bpf_testmod_item *item)
{
	__u64 *f;

	bpf_testmod_item_lend(item);
	f = bpf_coro_frame_alloc(24, NULL);
	if (!f) {
		bpf_testmod_item_abandon(item);
		return 0;
	}
	f[0] = (__u64)batched;
	f[1] = (__u64)destroy_throws;
	f[2] = (__u64)item;
	bpf_testmod_item_batch(f, item);
	return 0;
}
CASE(case_destroy_pad_two_nodes, START(destroy_pad_two_nodes));
