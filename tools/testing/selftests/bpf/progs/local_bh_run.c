// SPDX-License-Identifier: GPL-2.0
/*
 * Programs with regions of bpf_local_bh_disable() that prog_tests/local_bh.c runs, to look at
 * the task afterwards. Those with a timer are in local_bh_timer.c: PREEMPT_RT has no bpf_timer.
 */
#include <vmlinux.h>
#include <errno.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"
#include <bpf_arena_common.h>

#define SOFTIRQ_DISABLE_OFFSET (2 * SOFTIRQ_OFFSET)

extern void *bpf_coro_frame_alloc(__u64 size, void *ctx) __ksym;
extern void bpf_coro_frame_free(void *frame) __ksym;

struct {
	__uint(type, BPF_MAP_TYPE_ARENA);
	__uint(map_flags, BPF_F_MMAPABLE);
	__uint(max_entries, 8);
} arena SEC(".maps");

struct slot {
	struct bpf_coro_syscall __kptr *coro;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct slot);
} slots SEC(".maps");

void *arena_ptr;
/* what the test sets */
long faults, on_a_path;
/* what a run leaves */
long went_on, in_cont;

/* In how many regions with bottom halves off the task is */
static __always_inline long bh_depth(void)
{
	struct task_struct___preempt_rt *t = (void *)bpf_get_current_task_btf();

	if (CONFIG_PREEMPT_RT)
		return t->softirq_disable_cnt / SOFTIRQ_DISABLE_OFFSET;
	return (get_preempt_count() & SOFTIRQ_MASK) / SOFTIRQ_DISABLE_OFFSET;
}

/* An address the arena has no page for: an access to it faults, and the kernel unwinds the prog */
static __always_inline int __arena *unmapped_arena_addr(void)
{
	arena_ptr = &arena;
	return (int __arena *)0xdeadbee0;
}

/* Keep the access to @addr behind everything before it, so that the fault is not hoisted. */
#define access_barrier(addr) asm volatile("" : "+r"(addr) : : "memory")

/*
 * What the task that runs it is in: the preempt count, which has the regions with bottom
 * halves off, the depth of its RCU sections where RCU has a count of its own, and on PREEMPT_RT
 * the count of its regions with bottom halves off. A program that the kernel unwound in a
 * region has left it, or the next one starts in it.
 */
SEC("syscall")
int task_sections(void *ctx)
{
	struct task_struct___preempt_rt *rt = (void *)bpf_get_current_task_btf();
	struct task_struct *t = bpf_get_current_task_btf();
	long n = get_preempt_count();

	if (bpf_core_field_exists(t->rcu_read_lock_nesting))
		n += t->rcu_read_lock_nesting;
	if (CONFIG_PREEMPT_RT)
		n += rt->softirq_disable_cnt;
	return n;
}

/*
 * The kernel unwinds it in two regions, with preemption and then IRQs off in the inner one. The
 * pad restores IRQs, enables preemption and leaves the two regions, which is the reverse of how
 * the program entered them.
 */
SEC("syscall")
int unwound_in_regions(void *ctx)
{
	int __arena *addr = unmapped_arena_addr();
	unsigned long flags;

	bpf_local_bh_disable();
	bpf_local_bh_disable();
	bpf_preempt_disable();
	bpf_local_irq_save(&flags);
	access_barrier(addr);
	went_on = *addr + 1;
	bpf_local_irq_restore(&flags);
	bpf_preempt_enable();
	bpf_local_bh_enable();
	bpf_local_bh_enable();
	return 7;
}

static __noinline __used void destroy_frees(void *frame)
{
	bpf_coro_frame_free(frame);
}

/*
 * The continuation of a frame that the XDP program parks for a syscall program: code of a
 * syscall program, which has the two kfuncs, and so has its landing pad when the load faults.
 */
static __noinline __used void resume_in_region(void *frame)
{
	int __arena *addr = unmapped_arena_addr();

	bpf_coro_frame_free(frame);
	bpf_local_bh_disable();
	in_cont = bh_depth();
	if (faults) {
		access_barrier(addr);
		went_on = *addr + 1;
	}
	bpf_local_bh_enable();
}

/* rN = addr_space_cast(rN, 0x0, 0x1), which the assembler of GCC doesn't know */
#define to_arena(n) ".8byte 0x1000100bf | (0x11 * " #n ") << 8;"

/* kfuncs that only asm calls need BTF */
void __kfunc_btf_root(void)
{
	bpf_local_bh_disable();
	bpf_local_bh_enable();
	bpf_coro_frame_free(NULL);
}

/*
 * The same with the region on some paths: the verifier cannot tell at the load whether the
 * continuation is in it, and a hidden slot of the frame says so to the pad.
 */
static __naked __noinline __used void resume_in_region_on_a_path(void *frame)
{
	asm volatile (
		"call %[bpf_coro_frame_free];"
		"r1 = %[arena] ll;"
		"r8 = 0x1000;"
		to_arena(8)
		"r9 = %[on_a_path] ll;"
		"r9 = *(u64 *)(r9 + 0);"
		"r7 = %[faults] ll;"
		"r7 = *(u64 *)(r7 + 0);"
		"if r9 == 0 goto +1;"
		"call %[bpf_local_bh_disable];"
		"if r7 == 0 goto +1;"
		"r2 = *(u32 *)(r8 + 0);"
		"if r9 == 0 goto +1;"
		"call %[bpf_local_bh_enable];"
		"r0 = 0;"
		"exit;"
		:: __imm_addr(arena), __imm_addr(on_a_path), __imm_addr(faults),
		   __imm(bpf_coro_frame_free),
		   __imm(bpf_local_bh_disable), __imm(bpf_local_bh_enable)
		: __clobber_all);
}

SEC("xdp")
int xdp_parks(struct xdp_md *ctx)
{
	struct bpf_coro_syscall *coro;
	struct slot *s;
	__u32 idx = 0;
	__u64 *f;

	s = bpf_map_lookup_elem(&slots, &idx);
	if (!s)
		return XDP_ABORTED;
	f = bpf_coro_frame_alloc(16, NULL);
	if (!f)
		return XDP_ABORTED;
	f[0] = on_a_path ? (__u64)resume_in_region_on_a_path : (__u64)resume_in_region;
	f[1] = (__u64)destroy_frees;
	coro = bpf_kptr_xchg(&s->coro, bpf_coro_park_syscall(f));
	if (coro)
		bpf_coro_drop_syscall(coro);
	return XDP_PASS;
}

/* The syscall program that is bound to it calls the frame, in a region of its own */
SEC("syscall")
__coro_prog(xdp_parks)
int sys_resumes(void *ctx)
{
	struct bpf_coro_syscall *coro;
	struct slot *s;
	__u32 idx = 0;

	s = bpf_map_lookup_elem(&slots, &idx);
	if (!s)
		return 1;
	coro = bpf_kptr_xchg(&s->coro, NULL);
	if (!coro)
		return 2;
	bpf_local_bh_disable();
	((void (*)(void *))((void **)coro)[0])(coro);
	went_on += 100;
	bpf_local_bh_enable();
	return 0;
}

__noinline int global_plain(int x)
{
	return x + 1;
}

__noinline int global_with_region(int x)
{
	bpf_local_bh_disable();
	x += bh_depth();
	bpf_local_bh_enable();
	return x;
}

/*
 * An extension program replaces one of the two functions, see progs/local_bh_ext.c. What an
 * extension replaces runs in a read section of RCU.
 */
SEC("syscall")
int ext_target(void *ctx)
{
	int x;

	bpf_rcu_read_lock();
	bpf_preempt_disable();
	x = global_plain(0);
	bpf_preempt_enable();
	x += 10 * global_with_region(0);
	bpf_rcu_read_unlock();
	return x;
}

char _license[] SEC("license") = "GPL";
