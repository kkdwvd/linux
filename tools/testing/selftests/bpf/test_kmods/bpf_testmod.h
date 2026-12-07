/* SPDX-License-Identifier: GPL-2.0 */
/* Copyright (c) 2020 Facebook */
#ifndef _BPF_TESTMOD_H
#define _BPF_TESTMOD_H

#include <linux/types.h>
#ifdef __KERNEL__
#include <linux/bpf_coro_queue.h>
#endif

struct task_struct;
struct cgroup;

struct bpf_testmod_test_read_ctx {
	char *buf;
	loff_t off;
	size_t len;
};

struct bpf_testmod_test_write_ctx {
	char *buf;
	loff_t off;
	size_t len;
};

struct bpf_testmod_test_writable_ctx {
	bool early_ret;
	int val;
};

/* Set by bpf_kfunc_hold_sock() once it owns the socket; released by the test. */
struct sock_hold_test {
	__u32 entered;
	__u32 release;
};

/* BPF iter that returns *value* *n* times in a row */
struct bpf_iter_testmod_seq {
	s64 value;
	int cnt;
};

struct bpf_iter_testmod_current {
	u64 remaining;
};

struct bpf_testmod_ops {
	int (*test_1)(void);
	void (*test_2)(int a, int b);
	/* Used to test nullable arguments. */
	int (*test_maybe_null)(int dummy, struct task_struct *task);
	int (*unsupported_ops)(void);
	/* Used to test ref_acquired arguments. */
	int (*test_refcounted)(int dummy, struct task_struct *task);
	/* Used to test checking of __ref arguments when it not the first argument. */
	int (*test_refcounted_multi)(int dummy, struct task_struct *task,
				     struct task_struct *task2);
	/* Used to test returning referenced kptr. */
	struct task_struct *(*test_return_ref_kptr)(int dummy, struct task_struct *task,
						    struct cgroup *cgrp);

	/* Used to test indirect struct_ops trampoline with stack-passed arguments. */
	int (*test_trampoline_stack_args)(int arg1, int arg2, int arg3,
					  int arg4, int arg5, int arg6,
					  int arg7, int arg8, int arg9);

	/* The following fields are used to test shadow copies. */
	char onebyte;
	struct {
		int a;
		int b;
	} unsupported;
	int data;

	/* The following pointers are used to test the maps having multiple
	 * pages of trampolines.
	 */
	int (*tramp_1)(int value);
	int (*tramp_2)(int value);
	int (*tramp_3)(int value);
	int (*tramp_4)(int value);
	int (*tramp_5)(int value);
	int (*tramp_6)(int value);
	int (*tramp_7)(int value);
	int (*tramp_8)(int value);
	int (*tramp_9)(int value);
	int (*tramp_10)(int value);
	int (*tramp_11)(int value);
	int (*tramp_12)(int value);
	int (*tramp_13)(int value);
	int (*tramp_14)(int value);
	int (*tramp_15)(int value);
	int (*tramp_16)(int value);
	int (*tramp_17)(int value);
	int (*tramp_18)(int value);
	int (*tramp_19)(int value);
	int (*tramp_20)(int value);
	int (*tramp_21)(int value);
	int (*tramp_22)(int value);
	int (*tramp_23)(int value);
	int (*tramp_24)(int value);
	int (*tramp_25)(int value);
	int (*tramp_26)(int value);
	int (*tramp_27)(int value);
	int (*tramp_28)(int value);
	int (*tramp_29)(int value);
	int (*tramp_30)(int value);
	int (*tramp_31)(int value);
	int (*tramp_32)(int value);
	int (*tramp_33)(int value);
	int (*tramp_34)(int value);
	int (*tramp_35)(int value);
	int (*tramp_36)(int value);
	int (*tramp_37)(int value);
	int (*tramp_38)(int value);
	int (*tramp_39)(int value);
	int (*tramp_40)(int value);
};

struct bpf_testmod_ops2 {
	int (*test_1)(void);
};

/* 16 bytes, so it takes two argument slots when passed by value */
struct bpf_testmod_arena_pair {
	u64 a;
	u64 b;
};

/*
 * The qualifiers are BTF type tags for the verifier. The module gets __arena
 * and __nullable from bpf_compiler_types.h. A BPF program gets __arena from
 * bpf_arena_common.h, and the same definition here when it includes this
 * header first, and needs __nullable and __percpu empty. User space needs all
 * of them empty.
 */
#ifdef __KERNEL__
#include <linux/bpf_compiler_types.h>
#endif
#if defined(__BPF__) && !defined(__arena)
#if defined(__BPF_FEATURE_ADDR_SPACE_CAST) && !defined(BPF_ARENA_FORCE_ASM)
#define __arena __attribute__((address_space(1))) __attribute__((btf_type_tag("arena")))
#else
#define __arena __attribute__((btf_type_tag("arena")))
#endif
#endif
#ifndef __arena
#define __arena
#endif
#ifndef __nullable
#define __nullable
#endif
#ifndef __percpu
#define __percpu
#endif

struct bpf_testmod_pcpu {
	int val;
};

struct bpf_testmod_arena_nested {
	u64 __arena *ptr;
};

union bpf_testmod_arena_union {
	u64 __arena *ptr;
	u64 raw;
};

/* Arguments of test_arena_member(), the pointers hold kernel addresses of arena memory */
struct bpf_testmod_arena_member_args {
	/* the value the caller passed, never NULL */
	u64 __arena *ptr;
	/* always NULL */
	u64 __arena __nullable *null_ptr;
	/* the same value again, behind a nested struct */
	struct bpf_testmod_arena_nested nested;
	/* the same value again, but a load from a union is rejected */
	union bpf_testmod_arena_union u;
	/* a scalar, loaded by the same insn as @ptr in a verifier test */
	u64 cookie;
	/* a bad pointer to a struct like this one, a load through it faults */
	struct bpf_testmod_arena_member_args *faulting;
};

/* Arguments of test_nullable(), trusted through the __safe_trusted alias in the module */
struct bpf_testmod_nullable_args {
	/* never NULL */
	struct task_struct *task;
	/* NULL on the first call, set on the second */
	struct task_struct __nullable *task_or_null;
	/* NULL on the first call, a per-CPU variable on the second */
	struct bpf_testmod_pcpu __percpu __nullable *pcpu_or_null;
	/* NULL on the first call, set on the second */
	int __nullable *int_or_null;
	/* this struct again, through a plain pointer, which the verifier probes */
	struct bpf_testmod_nullable_args *self;
};

struct bpf_testmod_ops3 {
	int (*test_1)(void);
	int (*test_2)(void);
	/* Used to test arena pointer arguments. */
	int (*test_arena)(u64 *ptr);
	int (*test_arena_nullable)(u64 *ptr);
	/* enough leading args to force @ptr onto the stack on x86 and arm64 */
	int (*test_arena_stack)(u64 a, u64 b, u64 c, u64 d, u64 e, u64 f,
				u64 g, u64 h, u64 *ptr);
	/* a multi-slot leading arg, so @ptr is not at the slot its arg index suggests */
	int (*test_arena_multislot)(struct bpf_testmod_arena_pair p, u64 *ptr);
	/* Used to test __arena pointer members. */
	int (*test_arena_member)(struct bpf_testmod_arena_member_args *args);
	/* Used to test __nullable pointer members. */
	int (*test_nullable)(struct bpf_testmod_nullable_args *args);
};

struct st_ops_args {
	u64 a;
};

struct bpf_testmod_st_ops {
	int (*test_prologue)(struct st_ops_args *args);
	int (*test_epilogue)(struct st_ops_args *args);
	int (*test_pro_epilogue)(struct st_ops_args *args);
	struct module *owner;
};

/* A job: the object of an invocation of the path "testmod_job", see bpf_testmod_graph.c */
struct bpf_testmod_job {
	u32 id;
	/* BPF_TESTMOD_JOB_* bits: what the job went through */
	u32 steps;
};

#define BPF_TESTMOD_JOB_PREPARED	0x1
#define BPF_TESTMOD_JOB_WAS_PINNED	0x2
#define BPF_TESTMOD_JOB_SLEPT		0x4
#define BPF_TESTMOD_JOB_DONE		0x100
#define BPF_TESTMOD_JOB_ABANDONED	0x200

/* The handle of a continuation that bpf_testmod_job_next() took out of the queue "served". */
struct bpf_testmod_job_cont {
};

/* The handle of a continuation that bpf_testmod_job_sys_next() took out of the queue "sys". */
struct bpf_testmod_job_sys {
};

/* The handle of a continuation that bpf_testmod_job_slow_next() took out of the queue "slow". */
struct bpf_testmod_job_slow {
};

/* The same for bpf_testmod_job_sys_slow_next() and the queue "sys_slow". */
struct bpf_testmod_job_sys_slow {
};

/*
 * A turn: the object of an invocation of the path "testmod_turn", see bpf_testmod_graph.c.
 * A turn has no state, so the module has one object for all of them.
 */
struct bpf_testmod_turn {
};

#define BPF_TESTMOD_TURN_DONE		0x1
#define BPF_TESTMOD_TURN_ABANDONED	0x2
/* Bottom halves were off where the turn ended. */
#define BPF_TESTMOD_TURN_BH_OFF		0x4

/* The handle of a continuation that bpf_testmod_turn_next() took out of the queue "round". */
struct bpf_testmod_turn_cont {
};

/*
 * The graphs that bpf_testmod_graph_lists() tries to register. Each lists kfuncs that take
 * no invocation in its own way, and none of them registers.
 */
enum bpf_testmod_graph_list {
	/* a kfunc that the path "testmod_job" lists: the rules pass, and the kfunc is taken */
	BPF_TESTMOD_LIST_TAKEN,
	/* a kfunc twice */
	BPF_TESTMOD_LIST_TWICE,
	/* no kfunc, and an edge of the path "testmod_job": the rules pass, as above */
	BPF_TESTMOD_LIST_ONLY_EDGE,
	/* that edge, and its kfunc */
	BPF_TESTMOD_LIST_EDGE,
	/* a kfunc that takes a job */
	BPF_TESTMOD_LIST_JOB,
	/* a function that does not exist */
	BPF_TESTMOD_LIST_MISSING,
};

/*
 * The graphs that bpf_testmod_graph_spawns() tries to register. Each is a path of lots that
 * names in its own way what opens its children, the kids. The first three register.
 */
enum bpf_testmod_graph_spawn {
	/* the kfunc of the operation that acquires what the kids borrow */
	BPF_TESTMOD_SPAWN_KFUNC,
	/* the nodes of such an operation that only the module runs */
	BPF_TESTMOD_SPAWN_KERNEL,
	/* the nodes of the operation that releases what the kids borrow: it is their join too */
	BPF_TESTMOD_SPAWN_JOIN,
	/* nothing */
	BPF_TESTMOD_SPAWN_NONE,
	/* a kfunc that is no edge of the graph */
	BPF_TESTMOD_SPAWN_MISSING,
	/* the kfunc of an end */
	BPF_TESTMOD_SPAWN_END,
	/* an operation of the module at which a lot does not hold what the kids borrow */
	BPF_TESTMOD_SPAWN_UNHELD,
	/* the path "testmod_job" as the children: a program opens a job with a kfunc */
	BPF_TESTMOD_SPAWN_OPEN,
	/* the kids twice, by two operations */
	BPF_TESTMOD_SPAWN_TWICE,
	/* the kids, which another path opens already */
	BPF_TESTMOD_SPAWN_OTHER,
};

/*
 * The graphs that bpf_testmod_graph_openers() tries to register. Each has members that get
 * no job and state that their code runs inside the call that brought a job in. None of them
 * registers: the open and the members are those of the path "testmod_job".
 */
enum bpf_testmod_graph_opener {
	/* serve() is marked as an opener, and the path has an open: the rules pass */
	BPF_TESTMOD_OPENER_MARKED,
	/* that, and start() states the same without a job and without the mark */
	BPF_TESTMOD_OPENER_OTHER,
	/* serve() is marked, and the path has no open */
	BPF_TESTMOD_OPENER_NO_OPEN,
	/* serve() is marked and gets a job */
	BPF_TESTMOD_OPENER_NODE,
};

struct bpf_testmod_job_ops {
	/* The kernel starts a job. The member owns it: it ends it, or suspends it. */
	int (*start)(struct bpf_testmod_job *job);
	/* The kernel asks for the queue "served" or the queue "slow" to be served. */
	void (*serve)(void);
	/* A second member that starts a job: another program, with frames of its own. */
	int (*start_other)(struct bpf_testmod_job *job);
};

/* An item: the object of an invocation of the path "testmod_item", see bpf_testmod_item.c */
struct bpf_testmod_item {
#ifdef __KERNEL__
	/*
	 * The place of the item in a queue that the keeper keeps, and the room for its
	 * coroutine frame. It is first, so that an item is a host for
	 * bpf_kfunc_call_test_coro_host(). Only the module looks into an item.
	 */
	struct bpf_coro_test_host host;
#endif
	u32 id;
	/* BPF_TESTMOD_ITEM_* bits: what the item went through */
	u32 steps;
	/* It waits where the destroy function of its frame runs, see bpf_testmod_item_batch_stay(). */
	bool stays;
	/* The references that the program of its frame had before the item went in to stay. */
	s64 refs;
};

/* The ids of items. The first half has key 0, the second half has key 1. */
#define BPF_TESTMOD_ITEM_IDS		32

#define BPF_TESTMOD_ITEM_SLEPT		0x1
#define BPF_TESTMOD_ITEM_DONE		0x100
#define BPF_TESTMOD_ITEM_ABANDONED	0x200	/* also the drop path of the queue "desk" */
#define BPF_TESTMOD_ITEM_COMPLETED	0x400	/* the drop path of the queue "shelf" */
#define BPF_TESTMOD_ITEM_HANDED_BACK	0x800	/* the drop path of the queue "batch" */
#define BPF_TESTMOD_ITEM_TAKEN_BACK	0x1000	/* the module took it back by its object */
/* Why the keeper gave the item back to the module: an enum bpf_coro_queue_cause, plus 1. */
#define BPF_TESTMOD_ITEM_CAUSE(cause)	(((cause) + 1) << 16)
#define BPF_TESTMOD_ITEM_LEASE		BPF_TESTMOD_ITEM_CAUSE(0)
#define BPF_TESTMOD_ITEM_CLOSE		BPF_TESTMOD_ITEM_CAUSE(1)
#define BPF_TESTMOD_ITEM_DROP		BPF_TESTMOD_ITEM_CAUSE(2)
#define BPF_TESTMOD_ITEM_REFUSED	BPF_TESTMOD_ITEM_CAUSE(3)
#define BPF_TESTMOD_ITEM_SERVER		BPF_TESTMOD_ITEM_CAUSE(4)
/* One for each request that became part of this item while it waited in a batch. */
#define BPF_TESTMOD_ITEM_FOLD		0x100000
/* The keeper held the program of the frame in the callback of the queue. */
#define BPF_TESTMOD_ITEM_HELD		0x200000

/* The instances that bpf_testmod_item_many_close() closes, and how it does. */
#define BPF_TESTMOD_ITEM_MANY		256
#define BPF_TESTMOD_ITEM_MANY_EACH	0x1	/* one bpf_coro_instance_close() after the other */
#define BPF_TESTMOD_ITEM_MANY_LATER	0x2	/* a grace period after the call */

/* The queues of the path, for bpf_testmod_item_waiting(). */
enum {
	BPF_TESTMOD_ITEM_SHELF,
	BPF_TESTMOD_ITEM_BATCH,
	BPF_TESTMOD_ITEM_DESK,
};

/* The handle of a continuation that bpf_testmod_item_shelf_next() took out of the queue "shelf". */
struct bpf_testmod_item_on_shelf {
};

/* The handle of a continuation that bpf_testmod_item_batch_next() took out of the queue "batch". */
struct bpf_testmod_item_in_batch {
};

/* The handle of a continuation that bpf_testmod_item_desk_next() took out of the queue "desk". */
struct bpf_testmod_item_at_desk {
};

struct bpf_testmod_item_ops {
	/* The kernel starts an item. The member owns it: it ends it, or suspends it. */
	int (*start)(struct bpf_testmod_item *item);
};

struct bpf_testmod_multi_st_ops {
	int (*test_1)(struct st_ops_args *args);
	struct hlist_node node;
	int id;
};

#endif /* _BPF_TESTMOD_H */
