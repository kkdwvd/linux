// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

#define BPF_NO_KFUNC_PROTOTYPES
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"
#include <bpf_arena_common.h>
#include "../test_kmods/bpf_testmod_kfunc.h"

#define ECANCELED 125

struct {
	__uint(type, BPF_MAP_TYPE_ARENA);
	__uint(map_flags, BPF_F_MMAPABLE);
	/* page 0 hosts the arena global, page 1 is for allocations */
	__uint(max_entries, 2);
} arena SEC(".maps");

/*
 * Occupies page 0 so no allocation lands at arena offset 0, which the
 * nullable tests below must be able to tell apart from NULL.
 */
u64 __arena arena_pad;

/* volatile to force the scalar reloads below */
volatile u64 stash;

SEC("syscall")
__arch_x86_64
__arch_arm64
__success __retval(0)
__skip_without_arena
int arena_arg_forms(void *ctx)
{
	u64 __arena *val;
	u64 ret;

	val = bpf_arena_alloc_pages(&arena, NULL, 1, NUMA_NO_NODE, 0);
	if (!val)
		return 1;

	/* PTR_TO_ARENA argument */
	*val = 41;
	ret = bpf_kfunc_arena_arg_test((u64 *)val);
	if (ret != 41 || *val != 42)
		return 2;

	/* the low 32 bits as a scalar */
	stash = (u32)(u64)val;
	ret = bpf_kfunc_arena_arg_test((u64 *)stash);
	if (ret != 42 || *val != 43)
		return 3;

	/* the full user address as a scalar */
	stash = (u64)val;
	bpf_addr_space_cast(stash, 1, 0);
	ret = bpf_kfunc_arena_arg_test((u64 *)stash);
	if (ret != 43 || *val != 44)
		return 4;

	bpf_arena_free_pages(&arena, (void __arena *)val, 1);
	return 0;
}

/*
 * Pin the rebase semantics using the capture kfuncs, which return the raw
 * argument value: __arena rebases unconditionally, so zero low 32 bits
 * arrive as the arena kernel base, while __arena__nullable turns them into
 * NULL.
 */
SEC("syscall")
__arch_x86_64
__arch_arm64
__success __retval(0)
int arena_arg_rebase(void *ctx)
{
	u64 __arena *val;
	u64 base, off;

	val = bpf_arena_alloc_pages(&arena, NULL, 1, NUMA_NO_NODE, 0);
	if (!val)
		return 1;

	base = bpf_kfunc_arena_cap_test(NULL);
	if (!base)
		return 2;

	/* only the low 32 bits contribute */
	stash = 0xbadc0ffe00000000;
	if (bpf_kfunc_arena_cap_test((u64 *)stash) != base)
		return 3;

	off = (u32)(u64)val;
	if (bpf_kfunc_arena_cap_test((u64 *)val) != base + off)
		return 4;

	if (bpf_kfunc_arena_cap_nullable_test(NULL) != 0)
		return 5;

	stash = 0xbadc0ffe00000000;
	if (bpf_kfunc_arena_cap_nullable_test((u64 *)stash) != 0)
		return 6;

	if (bpf_kfunc_arena_cap_nullable_test((u64 *)val) != base + off)
		return 7;

	bpf_arena_free_pages(&arena, (void __arena *)val, 1);
	return 0;
}

SEC("syscall")
__arch_x86_64
__arch_arm64
__success __retval(0)
__skip_without_arena
int arena_args5(void *ctx)
{
	u64 __arena *val;

	val = bpf_arena_alloc_pages(&arena, NULL, 1, NUMA_NO_NODE, 0);
	if (!val)
		return 1;

	val[0] = 1;
	val[1] = 2;
	val[2] = 4;
	val[3] = 8;
	val[4] = 16;

	if (bpf_kfunc_arena_args5_test((u64 *)&val[0], (u64 *)&val[1],
				       (u64 *)&val[2], (u64 *)&val[3],
				       (u64 *)&val[4]) != 31)
		return 2;
	if (bpf_kfunc_arena_args5_test((u64 *)&val[0], (u64 *)&val[1],
				       (u64 *)&val[2], (u64 *)&val[3], NULL) != 15)
		return 3;

	bpf_arena_free_pages(&arena, (void __arena *)val, 1);
	return 0;
}

SEC("syscall")
__arch_x86_64
__arch_arm64
__success __retval(0)
__skip_without_arena
int arena_arg_mixed(void *ctx)
{
	u64 __arena *val;

	val = bpf_arena_alloc_pages(&arena, NULL, 1, NUMA_NO_NODE, 0);
	if (!val)
		return 1;

	val[0] = 7;
	val[1] = 5;

	if (bpf_kfunc_arena_mixed_test((u64 *)&val[0], NULL) != 7)
		return 2;

	if (bpf_kfunc_arena_mixed_test((u64 *)&val[0], (u64 *)&val[1]) != 12)
		return 3;

	bpf_arena_free_pages(&arena, (void __arena *)val, 1);
	return 0;
}

/* A kfunc is given an address past the two pages of the arena. */
static __always_inline int touch_unpopulated(bool nested)
{
	u64 __arena *val;

	val = bpf_arena_alloc_pages(&arena, NULL, 1, NUMA_NO_NODE, 0);
	if (!val)
		return 1;

	stash = (u64)val + 2 * PAGE_SIZE;
	if (nested)
		bpf_kfunc_arena_arg_nested_test((u64 *)stash);
	else
		bpf_kfunc_arena_arg_test((u64 *)stash);

	bpf_arena_free_pages(&arena, (void __arena *)val, 1);
	return 0;
}

/*
 * A kernel-side fault on an unpopulated page recovers via the scratch page,
 * and the program is cancelled when the kfunc returns. The stack dump shows
 * the program at the call, not at the landing pad that it returns to.
 */
SEC("syscall")
__arch_x86_64
__arch_arm64
__success __retval(-ECANCELED)
__stderr("ERROR: Arena READ access at unmapped address 0x{{[0-9a-f]+}}. The program is unwound")
__stderr("...")
__stderr("bpf_kfunc_arena_arg_test((u64 *)stash); @ arena_kfunc.c")
int arena_arg_unpopulated(void *ctx)
{
	return touch_unpopulated(false);
}

/* The same with the fault in a function that the kfunc calls */
SEC("syscall")
__arch_x86_64
__arch_arm64
__success __retval(-ECANCELED)
__stderr("ERROR: Arena READ access at unmapped address 0x{{[0-9a-f]+}}. The program is unwound")
int arena_arg_unpopulated_nested(void *ctx)
{
	return touch_unpopulated(true);
}

/*
 * The program holds a reference over the call, and the landing pad of the call
 * releases it. In assembly, so that the code after the call is the same with
 * every compiler.
 */
SEC("syscall")
__arch_x86_64
__arch_arm64
__success __retval(-ECANCELED)
__xlated("...")
__xlated("cancel_goto pc+{{[0-9]+}}")
__xlated("r1 = r6")
__xlated("call kernel-function")
__xlated("r0 = 0")
__xlated("exit")
/* the landing pad after the last insn */
__xlated("r1 = r6")
__xlated("call kernel-function")
__xlated("r0 = -125")
__xlated("exit")
__naked int arena_arg_unpopulated_ref(void)
{
	asm volatile (
	"r1 = 0;"
	"*(u64 *)(r10 - 8) = r1;"
	"r1 = r10;"
	"r1 += -8;"
	"call %[bpf_kfunc_call_test_acquire];"
	"if r0 != 0 goto 1f;"
	"r0 = 1;"
	"exit;"
"1:"
	"r6 = r0;"
	"r1 = %[arena] ll;"
	"r2 = 0;"
	"r3 = 1;"
	"r4 = %[numa_no_node];"
	"r5 = 0;"
	"call %[bpf_arena_alloc_pages];"
	"r1 = r0;"
	"r1 += %[past_end];"
	"call %[bpf_kfunc_arena_arg_test];"
	"r1 = r6;"
	"call %[bpf_kfunc_call_test_release];"
	"r0 = 0;"
	"exit;"
	:
	: __imm(bpf_kfunc_call_test_acquire),
	  __imm(bpf_kfunc_call_test_release),
	  __imm(bpf_arena_alloc_pages),
	  __imm(bpf_kfunc_arena_arg_test),
	  __imm_addr(arena),
	  __imm_const(numa_no_node, NUMA_NO_NODE),
	  __imm_const(past_end, 2 * PAGE_SIZE)
	: __clobber_all);
}

/* BTF FUNC records are not generated for kfuncs referenced from inline assembly */
void __kfunc_btf_root(void)
{
	bpf_kfunc_call_test_release(bpf_kfunc_call_test_acquire(NULL));
}

/*
 * The kfunc faults twice in one call. The second fault finds the call cancelled
 * already, and its report says so too.
 */
SEC("syscall")
__arch_x86_64
__arch_arm64
__success __retval(-ECANCELED)
__stderr("ERROR: Arena READ access at unmapped address 0x{{[0-9a-f]+}}. The program is unwound")
__stderr("...")
__stderr("ERROR: Arena READ access at unmapped address 0x{{[0-9a-f]+}}. The program is unwound")
int arena_arg_unpopulated_twice(void *ctx)
{
	u64 __arena *val;

	val = bpf_arena_alloc_pages(&arena, NULL, 1, NUMA_NO_NODE, 0);
	if (!val)
		return 1;
	stash = (u64)val + 2 * PAGE_SIZE;
	bpf_kfunc_arena_args5_test((u64 *)stash, (u64 *)(stash + PAGE_SIZE), (u64 *)val,
				   (u64 *)val, NULL);
	bpf_arena_free_pages(&arena, (void __arena *)val, 1);
	return 0;
}

/* r1 == 0: returns 7, otherwise unwinds with r0 = 5 */
__naked __noinline __used
static unsigned long may_unwind(void)
{
	asm volatile (
	"if r1 != 0 goto 1f;"
	"r0 = 7;"
	"exit;"
"1:"
	"r0 = 5;"
	".8byte %[unwind_exit];"
	:
	: __imm_const(unwind_exit, 0x1095)
	);
}

/*
 * x86: the landing pad of the call to bpf_kfunc_arena_args5_test() follows the
 * last exit, a jump of 2 bytes back to the epilogue. Before that jump is the
 * end of a call whose unwind_goto has its extable entry 1 byte before the end,
 * 3 bytes before the landing pad, where the lookup of the second fault in the
 * kfunc looks. That entry is not the one of the kfunc call.
 */
SEC("syscall")
__arch_x86_64
__success __retval(-ECANCELED)
__naked int arena_arg_twice_pad_after_unwind_goto(void)
{
	asm volatile (
	"r1 = %[arena] ll;"
	"r2 = 0;"
	"r3 = 1;"
	"r4 = %[numa_no_node];"
	"r5 = 0;"
	"call %[bpf_arena_alloc_pages];"
	"r1 = r0;"
	"r1 += %[past_end];"
	"r2 = r1;"
	"r2 += %[page_size];"
	"r3 = r0;"
	"r4 = r0;"
	"r5 = 0;"
	"call %[bpf_kfunc_arena_args5_test];"
	"if r0 != 0 goto 2f;"
"1:"
	"r0 = 0;"
	"exit;"
"2:"
	"r1 = r0;"
	"call may_unwind;"
	".8byte %[unwind_goto_back];"
	"exit;"
	:
	: __imm(bpf_arena_alloc_pages),
	  __imm(bpf_kfunc_arena_args5_test),
	  __imm_addr(arena),
	  __imm_const(numa_no_node, NUMA_NO_NODE),
	  __imm_const(past_end, 2 * PAGE_SIZE),
	  __imm_const(page_size, PAGE_SIZE),
	  /* to 1: above, 5 insns back from the next insn */
	  __imm_const(unwind_goto_back, 0xfffb10e5ULL)
	: __clobber_all);
}

/* A kfunc lets an interrupt run that faults at an address past the two pages */
static __always_inline int irq_fault(bool hard)
{
	u64 __arena *val;
	int ret;

	val = bpf_arena_alloc_pages(&arena, NULL, 1, NUMA_NO_NODE, 0);
	if (!val)
		return 2;
	stash = (u64)val + 2 * PAGE_SIZE;
	if (hard)
		ret = bpf_kfunc_arena_hardirq_test((u64 *)stash);
	else
		ret = bpf_kfunc_arena_softirq_test((u64 *)stash);
	bpf_arena_free_pages(&arena, (void __arena *)val, 1);
	return ret;
}

/*
 * The fault is in a softirq that the kfunc lets run, which runs on the stack of
 * the kfunc but not on its behalf, so the program is not cancelled. The kfunc
 * returns 1 if the softirq did not run while it waited.
 */
SEC("syscall")
__arch_x86_64
__arch_arm64
__success __retval(0)
int arena_arg_softirq_fault(void *ctx)
{
	return irq_fault(false);
}

/* The same with a hard interrupt that the kfunc waits for */
SEC("syscall")
__arch_x86_64
__arch_arm64
__success __retval(0)
int arena_arg_hardirq_fault(void *ctx)
{
	return irq_fault(true);
}

/*
 * A subprogram whose only arena use is the argument of a kfunc needs the
 * arena base too, the JIT rebases the argument on it. The address arrives
 * as a number, so no cast marks the subprogram either.
 */
__noinline int arena_arg_from_subprog(unsigned long addr)
{
	return bpf_kfunc_arena_arg_test((u64 *)addr) != 41;
}

/*
 * A NULL constant for the __arena argument takes an early exit in the
 * verifier; the call needs the arena base all the same, the JIT rebases
 * the argument with a NULL test.
 */
SEC("syscall")
__arch_x86_64
__arch_arm64
__success __retval(0)
int arena_arg_null(void *ctx)
{
	return bpf_kfunc_arena_cap_nullable_test(NULL) != 0;
}

SEC("syscall")
__arch_x86_64
__arch_arm64
__success __retval(0)
__skip_without_arena
int arena_arg_subprog(void *ctx)
{
	u64 __arena *val;
	int ret;

	val = bpf_arena_alloc_pages(&arena, NULL, 1, NUMA_NO_NODE, 0);
	if (!val)
		return 1;

	*val = 41;
	if (arena_arg_from_subprog((unsigned long)val))
		ret = 2;
	else
		ret = *val != 42 ? 3 : 0;

	bpf_arena_free_pages(&arena, (void __arena *)val, 1);
	return ret;
}

SEC("syscall")
__arch_x86_64
__arch_arm64
__failure __msg("R1 type=fp expected=arena, scalar")
int arena_arg_bad_reg(void *ctx)
{
	u64 buf = 0;

	/* use the arena so the program passes the arena presence check */
	bpf_arena_alloc_pages(&arena, NULL, 1, NUMA_NO_NODE, 0);
	bpf_kfunc_arena_arg_test(&buf);
	return 0;
}

#if defined(__BPF_FEATURE_ADDR_SPACE_CAST) && \
	defined(__BPF_FEATURE_STACK_ARGUMENT)
SEC("syscall")
__arch_x86_64
__arch_arm64
__failure __msg("arena pointer cannot be a stack argument")
int arena_arg_stack(void *ctx)
{
	bpf_arena_alloc_pages(&arena, NULL, 1, NUMA_NO_NODE, 0);
	bpf_kfunc_arena_stack_arg_test(1, 2, 3, 4, 5, (u64 *)1);
	return 0;
}

#if defined(__clang__)
/* The struct takes two slots, so the arena pointer is the sixth. */
SEC("syscall")
__arch_x86_64 __arch_arm64
__failure __msg("arena pointer cannot be a stack argument")
int arena_arg_stack_after_pair(void *ctx)
{
	struct prog_test_pair_arg s = { .lo = 1, .hi = 2 };

	bpf_arena_alloc_pages(&arena, NULL, 1, NUMA_NO_NODE, 0);
	bpf_kfunc_call_test_pair_arena_arg(1, 2, 3, s, (u64 *)1);
	return 0;
}
#endif
#else
SEC("syscall")
__arch_x86_64
__arch_arm64
__description("arena_arg_stack: not supported, dummy test")
__skip("arena_arg_stack: not supported")
__success
int dummy_test(void *ctx)
{
	return 0;
}
#endif

char _license[] SEC("license") = "GPL";
