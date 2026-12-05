// SPDX-License-Identifier: GPL-2.0
/*
 * bpf_local_bh_disable() and bpf_local_bh_enable(): a region of a syscall program in which no
 * softirq runs on the CPU. The verifier counts the region like that of bpf_preempt_disable(),
 * and a landing pad leaves it where the kernel unwinds the program.
 *
 * On PREEMPT_RT the two kfuncs are not called with preemption off. A program that loads only
 * elsewhere has a twin, the same code with _rt behind its name, which says what PREEMPT_RT
 * refuses.
 */
#include <vmlinux.h>
#include <errno.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"
#include <bpf_arena_common.h>

#if defined(__TARGET_ARCH_x86) || defined(__TARGET_ARCH_arm64)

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
	struct bpf_wq wq;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct slot);
} slots SEC(".maps");

struct lock_elem {
	struct bpf_res_spin_lock lock;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct lock_elem);
} locks SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 1);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u32));
} jmp SEC(".maps");

void *arena_ptr;
/* The verifier doesn't know what is in there */
unsigned long zero;
unsigned long one = 1;
long sections_at_entry;
long in_cont, in_cont_region;

/* In how many regions with bottom halves off the task is */
static __always_inline long bh_depth(void)
{
	struct task_struct___preempt_rt *t = (void *)bpf_get_current_task_btf();

	if (CONFIG_PREEMPT_RT)
		return t->softirq_disable_cnt / SOFTIRQ_DISABLE_OFFSET;
	return (get_preempt_count() & SOFTIRQ_MASK) / SOFTIRQ_DISABLE_OFFSET;
}

/* In how many sections with preemption off the task is */
static __always_inline long preempt_depth(void)
{
	return get_preempt_count() & 0xff;
}

/*
 * How deep the task is in sections: the preempt count, which has the regions with bottom halves
 * off, the depth of its RCU sections where RCU is preemptible and has a count of its own, and on
 * PREEMPT_RT the count of its regions with bottom halves off, whose first one is a read section
 * of RCU too: a region that the task leaves with preemption off there stays a read section.
 */
static __always_inline long sections_now(void)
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

__noinline __used
static unsigned long notes_sections(void)
{
	sections_at_entry = sections_now();
	return 0;
}

/*
 * The exception callback runs when the landing pad of the prog has done its releases, also where
 * the kernel unwinds, and the prog returns what it returns: the sections that the pad did not
 * leave, or with a minus those that it left and the prog had not entered.
 */
__noinline int sections_left_over(u64 cookie)
{
	return sections_now() - sections_at_entry;
}

/* An address the arena has no page for: an access to it faults, and the kernel unwinds the prog */
static __always_inline int __arena *unmapped_arena_addr(void)
{
	arena_ptr = &arena;
	return (int __arena *)0xdeadbee0;
}

/* Keep the access to @addr behind everything before it, so that the fault is not hoisted. */
#define access_barrier(addr) asm volatile("" : "+r"(addr) : : "memory")

/* rN = addr_space_cast(rN, 0x0, 0x1), which the assembler of GCC doesn't know */
#define to_arena(n) ".8byte 0x1000100bf | (0x11 * " #n ") << 8;"

/* r8 = an address of the arena, no page is there */
#define NO_PAGE						\
		"r1 = %[arena] ll;"			\
		"r8 = 0x1000;"				\
		to_arena(8)

/* kfuncs that only asm calls need BTF */
void __kfunc_btf_root(void)
{
	struct bpf_iter_kmem_cache it;

	bpf_local_bh_disable();
	bpf_local_bh_enable();
	bpf_preempt_disable();
	bpf_preempt_enable();
	bpf_iter_kmem_cache_new(&it);
	bpf_iter_kmem_cache_next(&it);
	bpf_iter_kmem_cache_destroy(&it);
}

static __always_inline struct slot *the_slot(void)
{
	__u32 idx = 0;

	return bpf_map_lookup_elem(&slots, &idx);
}

SEC("syscall")
__description("bh: the task is in the region between the two calls")
__success __retval(1)
int region_is_seen(void *ctx)
{
	long in, out;

	bpf_local_bh_disable();
	in = bh_depth();
	bpf_local_bh_enable();
	out = bh_depth();
	return in + 10 * out;
}

SEC("syscall")
__description("bh: the region nests")
__success __retval(12)
int region_nests(void *ctx)
{
	long d1, d2, d3, d4;

	bpf_local_bh_disable();
	bpf_local_bh_disable();
	d1 = bh_depth();
	bpf_local_bh_enable();
	d2 = bh_depth();
	bpf_local_bh_disable();
	bpf_local_bh_enable();
	d3 = bh_depth();
	bpf_local_bh_enable();
	d4 = bh_depth();
	return d1 + 10 * d2 + 100 * (d3 - 1) + 1000 * d4;
}

static __noinline __used void opens(void)
{
	bpf_local_bh_disable();
}

static __noinline __used void closes(void)
{
	bpf_local_bh_enable();
}

/* The count is that of the path, as for preemption: a static function leaves it to its caller */
SEC("syscall")
__description("bh: a static function opens the region, another closes it")
__success __retval(1)
int region_across_functions(void *ctx)
{
	long in;

	opens();
	in = bh_depth();
	closes();
	return in + 10 * bh_depth();
}

/*
 * The count of the task for the regions has 8 bits, and a region takes two of its units: the
 * 128th region would carry into the count of hard IRQs. So code that is verified as one has at
 * most four regions open at a time.
 */
SEC("syscall")
__description("bh: four regions are open at a time")
__success __retval(4)
int four_regions(void *ctx)
{
	long in;

	bpf_local_bh_disable();
	bpf_local_bh_disable();
	bpf_local_bh_disable();
	bpf_local_bh_disable();
	in = bh_depth();
	bpf_local_bh_enable();
	bpf_local_bh_enable();
	bpf_local_bh_enable();
	bpf_local_bh_enable();
	return in + 10 * bh_depth();
}

#define TOO_MANY_REGIONS \
	"too many nested calls of bpf_local_bh_disable: at most 4 regions are open at a time"

SEC("syscall")
__description("bh: a fifth region")
__failure __msg(TOO_MANY_REGIONS)
int five_regions(void *ctx)
{
	bpf_local_bh_disable();
	bpf_local_bh_disable();
	bpf_local_bh_disable();
	bpf_local_bh_disable();
	bpf_local_bh_disable();
	bpf_local_bh_enable();
	bpf_local_bh_enable();
	bpf_local_bh_enable();
	bpf_local_bh_enable();
	bpf_local_bh_enable();
	return 0;
}

/* The regions of its caller count for a static function */
SEC("syscall")
__description("bh: a static function opens a fifth region")
__failure __msg(TOO_MANY_REGIONS)
int fifth_region_in_callee(void *ctx)
{
	bpf_local_bh_disable();
	bpf_local_bh_disable();
	bpf_local_bh_disable();
	bpf_local_bh_disable();
	opens();
	closes();
	bpf_local_bh_enable();
	bpf_local_bh_enable();
	bpf_local_bh_enable();
	bpf_local_bh_enable();
	return 0;
}

static int cb_in_region(__u64 idx, long *sum)
{
	bpf_local_bh_disable();
	*sum += bh_depth();
	bpf_local_bh_enable();
	return 0;
}

SEC("syscall")
__description("bh: a callback has a region of its own")
__success __retval(3)
int region_in_callback(void *ctx)
{
	long sum = 0;

	bpf_loop(3, cb_in_region, &sum, 0);
	return sum + 10 * bh_depth();
}

/*
 * Preemption and IRQs go off inside the region, and an RCU section may begin before it. So it is
 * on PREEMPT_RT as well.
 */
SEC("syscall")
__description("bh: other regions inside of it")
__success __retval(1)
int regions_inside(void *ctx)
{
	unsigned long flags;
	long in;

	bpf_rcu_read_lock();
	bpf_local_bh_disable();
	bpf_rcu_read_unlock();
	bpf_preempt_disable();
	in = bh_depth();
	bpf_preempt_enable();
	bpf_local_irq_save(&flags);
	bpf_local_irq_restore(&flags);
	bpf_local_bh_enable();
	return in + 10 * bh_depth();
}

/* A pointer that RCU protects is trusted in the region: it is a read section of RCU */
SEC("syscall")
__description("bh: the region is a read section of RCU")
__success __retval(0)
int region_is_rcu_section(void *ctx)
{
	struct task_struct *parent;

	bpf_local_bh_disable();
	parent = bpf_get_current_task_btf()->real_parent;
	parent = bpf_task_acquire(parent);
	bpf_local_bh_enable();
	if (parent)
		bpf_task_release(parent);
	return 0;
}

/*
 * The region is a read section of RCU for the kernel as well: bpf_local_bh_disable() takes
 * rcu_read_lock(). Where RCU is preemptible the task counts its read sections.
 */
SEC("syscall")
__description("bh: the kernel counts the region as a read section of RCU")
__success __retval(1)
int region_takes_rcu_read_lock(void *ctx)
{
	struct task_struct *t = bpf_get_current_task_btf();
	long out, in;

	if (!bpf_core_field_exists(t->rcu_read_lock_nesting))
		return 1;
	out = t->rcu_read_lock_nesting;
	bpf_local_bh_disable();
	in = t->rcu_read_lock_nesting;
	bpf_local_bh_enable();
	return (in > out) + 10 * (t->rcu_read_lock_nesting - out);
}

/*
 * An iterator that RCU protects, in the region alone. Its kfuncs look at the tree of cgroups
 * with rcu_dereference(), and lockdep has no complaint about them.
 */
SEC("syscall")
__description("bh: an iterator that RCU protects in the region")
__success __retval(0)
int rcu_iter_in_region(void *ctx)
{
	struct cgroup *cgrp = bpf_cgroup_from_id(1);
	struct cgroup_subsys_state *pos;
	int n = 0;

	if (!cgrp)
		return 1;
	bpf_local_bh_disable();
	bpf_for_each(css, pos, &cgrp->self, BPF_CGROUP_ITER_DESCENDANTS_PRE) {
		if (n++ > 4)
			break;
	}
	bpf_local_bh_enable();
	bpf_cgroup_release(cgrp);
	return 0;
}

SEC("syscall")
__description("bh: a pointer that RCU protects is not trusted after the region")
__failure __msg("R1 must be")
int rcu_pointer_after_region(void *ctx)
{
	struct task_struct *parent;

	bpf_local_bh_disable();
	parent = bpf_get_current_task_btf()->real_parent;
	bpf_local_bh_enable();
	parent = bpf_task_acquire(parent);
	if (parent)
		bpf_task_release(parent);
	return 0;
}

SEC("syscall")
__description("bh: bpf_local_bh_enable() without bpf_local_bh_disable()")
__failure __msg("unmatched attempt to enable bottom halves (kernel function bpf_local_bh_enable)")
int enable_without_disable(void *ctx)
{
	bpf_local_bh_enable();
	return 0;
}

SEC("syscall")
__description("bh: one bpf_local_bh_enable() more than bpf_local_bh_disable()")
__failure __msg("unmatched attempt to enable bottom halves (kernel function bpf_local_bh_enable)")
int enable_once_more(void *ctx)
{
	bpf_local_bh_disable();
	bpf_local_bh_disable();
	bpf_local_bh_enable();
	bpf_local_bh_enable();
	bpf_local_bh_enable();
	return 0;
}

SEC("syscall")
__description("bh: the program exits in the region")
__failure __msg("BPF_EXIT instruction in main prog cannot be used inside bpf_local_bh_disable-ed region")
int exit_in_region(void *ctx)
{
	bpf_local_bh_disable();
	return 0;
}

SEC("syscall")
__description("bh: the program exits in the outer one of two regions")
__failure __msg("BPF_EXIT instruction in main prog cannot be used inside bpf_local_bh_disable-ed region")
int exit_in_outer_region(void *ctx)
{
	bpf_local_bh_disable();
	bpf_local_bh_disable();
	bpf_local_bh_enable();
	return 0;
}

SEC("syscall")
__description("bh: the program exits in the region on one path")
__failure __msg("BPF_EXIT instruction in main prog cannot be used inside bpf_local_bh_disable-ed region")
int exit_in_region_on_a_path(void *ctx)
{
	bpf_local_bh_disable();
	if (zero)
		return 1;
	bpf_local_bh_enable();
	return 0;
}

__noinline int global_keeps_region(int x)
{
	bpf_local_bh_disable();
	return x;
}

/* A global function is verified alone: the region that it opens it closes */
SEC("syscall")
__description("bh: a global function returns in the region")
__failure __msg("cannot be used inside bpf_local_bh_disable-ed region")
int global_exits_in_region(void *ctx)
{
	return global_keeps_region(1);
}

static int cb_keeps_region(__u64 idx, void *arg)
{
	bpf_local_bh_disable();
	return 0;
}

/*
 * It is called any number of times, so nothing that follows the helper leaves as many regions
 * as it has opened: the program is refused where it exits in one.
 */
SEC("syscall")
__description("bh: a callback returns in the region")
__failure __msg("BPF_EXIT instruction in main prog cannot be used inside bpf_local_bh_disable-ed region")
int callback_exits_in_region(void *ctx)
{
	bpf_loop(1, cb_keeps_region, NULL, 0);
	return 0;
}

SEC("syscall")
__description("bh: a callback returns in the region, the program leaves one")
__failure __msg("unmatched attempt to enable bottom halves (kernel function bpf_local_bh_enable)")
int callback_exits_in_region_once(void *ctx)
{
	bpf_loop(1, cb_keeps_region, NULL, 0);
	bpf_local_bh_enable();
	return 0;
}

static int wq_keeps_region(void *map, int *key, void *value)
{
	bpf_local_bh_disable();
	return 0;
}

/* An async callback is verified from a state in no region: what it opens it closes */
SEC("syscall")
__description("bh: the callback of a work item returns in the region")
__failure __msg("cannot be used inside bpf_local_bh_disable-ed region")
int wq_exits_in_region(void *ctx)
{
	struct slot *s = the_slot();

	if (!s)
		return 1;
	bpf_wq_init(&s->wq, &slots, 0);
	bpf_wq_set_callback(&s->wq, wq_keeps_region, 0);
	return 0;
}

SEC("syscall")
__description("bh: a loop opens the region in every round")
__failure __msg("cannot be used inside bpf_local_bh_disable-ed region")
int loop_opens_region(void *ctx)
{
	int i;

	bpf_for(i, 0, 100)
		bpf_local_bh_disable();
	return 0;
}

SEC("syscall")
__description("bh: a helper that may sleep in the region")
__failure __msg("sleepable helper bpf_copy_from_user#{{[0-9]+}} in bottom-half-disabled region")
int helper_sleeps_in_region(void *ctx)
{
	char buf[8];

	bpf_local_bh_disable();
	bpf_copy_from_user(buf, sizeof(buf), (void *)zero);
	bpf_local_bh_enable();
	return buf[0];
}

SEC("syscall")
__description("bh: bpf_task_park() in the region")
__failure __msg("kernel func bpf_task_park is sleepable within bottom-half-disabled region")
int park_in_region(void *ctx)
{
	bpf_local_bh_disable();
	bpf_task_park(1000, 0);
	bpf_local_bh_enable();
	return 0;
}

__noinline int global_sleeps(void)
{
	char buf[8];

	bpf_copy_from_user(buf, sizeof(buf), (void *)zero);
	return buf[0];
}

SEC("syscall")
__description("bh: a global function that may sleep is called in the region")
__failure __msg("sleepable global function global_sleeps() called in bottom-half-disabled region")
int global_sleeps_in_region(void *ctx)
{
	int x;

	bpf_local_bh_disable();
	x = global_sleeps();
	bpf_local_bh_enable();
	return x;
}

/* The region comes back after the inner one: what may sleep is refused in it */
SEC("syscall")
__description("bh: a helper that may sleep after the inner one of two regions")
__failure __msg("sleepable helper bpf_copy_from_user#{{[0-9]+}} in bottom-half-disabled region")
int helper_sleeps_in_outer_region(void *ctx)
{
	char buf[8];

	bpf_local_bh_disable();
	bpf_local_bh_disable();
	bpf_local_bh_enable();
	bpf_copy_from_user(buf, sizeof(buf), (void *)zero);
	bpf_local_bh_enable();
	return buf[0];
}

#define NOT_ATOMIC "cannot be called with IRQs off"
/* and on PREEMPT_RT */
#define NOT_PREEMPTIBLE NOT_ATOMIC " or preemption off"

/*
 * Without PREEMPT_RT the program @name loads and returns @ret. @name##_rt is the same code, the
 * body @name##_body(), which PREEMPT_RT refuses with @msg. What follows @msg are tags of @name.
 */
#define PREEMPT_RT_REFUSES(name, desc, ret, msg, ...)				\
SEC("syscall")									\
__description("bh: " desc)							\
__load_if_no_preempt_rt() __success __retval(ret)				\
__VA_ARGS__									\
int name(void *ctx)								\
{										\
	return name##_body();							\
}										\
										\
SEC("syscall")									\
__description("bh: " desc ", on PREEMPT_RT")					\
__load_if_preempt_rt() __failure __msg(msg)					\
int name##_rt(void *ctx)							\
{										\
	return name##_body();							\
}

/*
 * The region nests with one of preemption in either order, as two of preemption do, and either
 * may end first. Not on PREEMPT_RT, where local_bh_disable() counts on a task that can be
 * preempted.
 */
static __always_inline int region_in_preempt_off_body(void)
{
	long in;

	bpf_preempt_disable();
	bpf_local_bh_disable();
	in = bh_depth() + 10 * preempt_depth();
	bpf_local_bh_enable();
	bpf_preempt_enable();
	return in + 100 * (bh_depth() + preempt_depth());
}

PREEMPT_RT_REFUSES(region_in_preempt_off, "a region inside one of preemption", 11,
		   "bpf_local_bh_disable " NOT_PREEMPTIBLE)

static __always_inline int region_ends_in_preempt_off_body(void)
{
	long in, between;

	bpf_local_bh_disable();
	bpf_preempt_disable();
	in = bh_depth() + 10 * preempt_depth();
	bpf_local_bh_enable();
	between = bh_depth() + 10 * preempt_depth();
	bpf_preempt_enable();
	return in - 1 + 10 * between + 1000 * (bh_depth() + preempt_depth());
}

PREEMPT_RT_REFUSES(region_ends_in_preempt_off,
		   "preemption off inside the region, the region ends first", 110,
		   "bpf_local_bh_enable " NOT_PREEMPTIBLE)

/* local_bh_enable() runs softirqs with IRQs on */

SEC("syscall")
__description("bh: bpf_local_bh_disable() with IRQs off")
__failure __msg("bpf_local_bh_disable " NOT_ATOMIC)
int disable_with_irqs_off(void *ctx)
{
	unsigned long flags;

	bpf_local_irq_save(&flags);
	bpf_local_bh_disable();
	bpf_local_bh_enable();
	bpf_local_irq_restore(&flags);
	return 0;
}

SEC("syscall")
__description("bh: bpf_local_bh_enable() with IRQs off")
__failure __msg("bpf_local_bh_enable " NOT_ATOMIC)
int enable_with_irqs_off(void *ctx)
{
	unsigned long flags;

	bpf_local_bh_disable();
	bpf_local_irq_save(&flags);
	bpf_local_bh_enable();
	bpf_local_irq_restore(&flags);
	return 0;
}

/* No kfunc is called with a lock held but those that are named */
SEC("syscall")
__description("bh: bpf_local_bh_disable() with a lock held")
__failure __msg("function calls are not allowed while holding a lock")
int disable_with_lock_held(void *ctx)
{
	struct lock_elem *e;
	__u32 idx = 0;

	e = bpf_map_lookup_elem(&locks, &idx);
	if (!e)
		return 1;
	if (bpf_res_spin_lock(&e->lock))
		return 2;
	bpf_local_bh_disable();
	bpf_local_bh_enable();
	bpf_res_spin_unlock(&e->lock);
	return 0;
}

__noinline int global_in_region(int x)
{
	bpf_local_bh_disable();
	x += bh_depth();
	bpf_local_bh_enable();
	return x;
}

static __noinline int static_in_region(int x)
{
	bpf_local_bh_disable();
	x += bh_depth();
	bpf_local_bh_enable();
	return x;
}

__noinline int global_calls_static(int x)
{
	return static_in_region(x) + 1;
}

__noinline int global_adds(int x)
{
	return x + one;
}

SEC("syscall")
__description("bh: a global function has a region of its own")
__success __retval(4)
int global_with_region(void *ctx)
{
	return global_in_region(1) + global_calls_static(0);
}

#define GLOBAL_NOT_ATOMIC "may disable bottom halves, and cannot be called with IRQs off"
#define GLOBAL_NOT_PREEMPTIBLE GLOBAL_NOT_ATOMIC " or preemption off"

/* The function is verified without what its caller holds: the call says where it may be */
static __always_inline int global_with_preemption_off_body(void)
{
	int x;

	bpf_preempt_disable();
	x = global_in_region(0);
	bpf_preempt_enable();
	return x;
}

PREEMPT_RT_REFUSES(global_with_preemption_off,
		   "a global function with a region is called with preemption off", 1,
		   "global function global_in_region() " GLOBAL_NOT_PREEMPTIBLE)

SEC("syscall")
__description("bh: a global function with a region is called with IRQs off")
__failure __msg("global function global_in_region() " GLOBAL_NOT_ATOMIC)
int global_with_irqs_off(void *ctx)
{
	unsigned long flags;
	int x;

	bpf_local_irq_save(&flags);
	x = global_in_region(0);
	bpf_local_irq_restore(&flags);
	return x;
}

static __always_inline int global_callee_with_preemption_off_body(void)
{
	int x;

	bpf_preempt_disable();
	x = global_calls_static(0);
	bpf_preempt_enable();
	return x;
}

PREEMPT_RT_REFUSES(global_callee_with_preemption_off,
		   "a global function whose callee has a region is called with preemption off", 2,
		   "global function global_calls_static() " GLOBAL_NOT_PREEMPTIBLE)

#define GLOBAL_NOT_IN_REGION \
	"may disable bottom halves, and cannot be called in a region with bottom halves off"

/*
 * Nor in the region itself. The function has a count of regions of its own, and a chain of such
 * functions that call each other in their regions has no bound.
 */
SEC("syscall")
__description("bh: a global function with a region is called in the region")
__failure __msg("global function global_in_region() " GLOBAL_NOT_IN_REGION)
int global_in_the_region(void *ctx)
{
	int x;

	bpf_local_bh_disable();
	x = global_in_region(0);
	bpf_local_bh_enable();
	return x;
}

SEC("syscall")
__description("bh: a global function whose callee has a region is called in the region")
__failure __msg("global function global_calls_static() " GLOBAL_NOT_IN_REGION)
int global_callee_in_the_region(void *ctx)
{
	int x;

	bpf_local_bh_disable();
	x = global_calls_static(0);
	bpf_local_bh_enable();
	return x;
}

/* Each call would open one more region */
__noinline int global_recurses_in_region(int n)
{
	if (n <= 0)
		return 0;
	bpf_local_bh_disable();
	n = global_recurses_in_region(n - 1);
	bpf_local_bh_enable();
	return n;
}

SEC("syscall")
__description("bh: a global function calls itself in its region")
__failure __msg("global function global_recurses_in_region() " GLOBAL_NOT_IN_REGION)
int global_recursion_in_region(void *ctx)
{
	return global_recurses_in_region(200);
}

/* A global function that has no region is called in one */
SEC("syscall")
__description("bh: a global function without a region is called in the region")
__success __retval(8)
int global_plain_in_the_region(void *ctx)
{
	int x;

	bpf_local_bh_disable();
	x = global_adds(7);
	bpf_local_bh_enable();
	return x;
}

/* A static function is verified with what its caller holds, alone or not */
static __always_inline int static_with_preemption_off_body(void)
{
	int x;

	bpf_preempt_disable();
	x = static_in_region(0);
	bpf_preempt_enable();
	return x;
}

PREEMPT_RT_REFUSES(static_with_preemption_off,
		   "a static function with a region is called with preemption off", 1,
		   "bpf_local_bh_disable " NOT_PREEMPTIBLE)

/* The two kfuncs are those of a program that a task or a softirq runs with IRQs on */
SEC("tc")
__description("bh: no other type of program has the kfuncs")
__failure __msg("calling kernel function bpf_local_bh_disable is not allowed")
int not_for_tc(struct __sk_buff *skb)
{
	bpf_local_bh_disable();
	bpf_local_bh_enable();
	return 0;
}

/* The load faults in the region: the pad of the access leaves it, the kernel has no complaint */
SEC("syscall")
__description("bh: a load faults in the region")
__success __retval(0)
__exception_cb(sections_left_over)
__log_level(2) __msg("landing pad of arena access at {{[0-9]+}}: rcu=0 preempt=0 bh=1")
int fault_in_region(void *ctx)
{
	int __arena *addr = unmapped_arena_addr();
	int v;

	notes_sections();
	bpf_local_bh_disable();
	access_barrier(addr);
	v = *addr;
	bpf_local_bh_enable();
	return 7 + v;
}

SEC("syscall")
__description("bh: a load faults in the inner one of two regions")
__success __retval(0)
__exception_cb(sections_left_over)
__log_level(2) __msg("landing pad of arena access at {{[0-9]+}}: rcu=0 preempt=0 bh=2")
int fault_in_inner_region(void *ctx)
{
	int __arena *addr = unmapped_arena_addr();
	int v;

	notes_sections();
	bpf_local_bh_disable();
	bpf_local_bh_disable();
	access_barrier(addr);
	v = *addr;
	bpf_local_bh_enable();
	bpf_local_bh_enable();
	return 7 + v;
}

/* A pad leaves up to 8 sections of a kind, and says of which kind there are more */
SEC("syscall")
__description("bh: a load faults in more sections than a pad leaves")
__failure __msg("conflict: too much is held: more than 8 sections of preempt")
int fault_in_nine_sections(void *ctx)
{
	int __arena *addr = unmapped_arena_addr();
	int v;

	bpf_local_bh_disable();
	bpf_preempt_disable();
	bpf_preempt_disable();
	bpf_preempt_disable();
	bpf_preempt_disable();
	bpf_preempt_disable();
	bpf_preempt_disable();
	bpf_preempt_disable();
	bpf_preempt_disable();
	bpf_preempt_disable();
	access_barrier(addr);
	v = *addr;
	bpf_preempt_enable();
	bpf_preempt_enable();
	bpf_preempt_enable();
	bpf_preempt_enable();
	bpf_preempt_enable();
	bpf_preempt_enable();
	bpf_preempt_enable();
	bpf_preempt_enable();
	bpf_preempt_enable();
	bpf_local_bh_enable();
	return v;
}

/* IRQs come back first, then bottom halves: local_bh_enable() wants IRQs on */
SEC("syscall")
__description("bh: a load faults with IRQs off in the region")
__success __retval(0)
__exception_cb(sections_left_over)
__log_level(2)
__msg("landing pad of arena access at {{[0-9]+}}: irq@{{[0-9]+}}(fp-{{[0-9]+}}) rcu=0 preempt=0 bh=1")
int fault_with_irqs_off(void *ctx)
{
	int __arena *addr = unmapped_arena_addr();
	unsigned long flags;
	int v;

	notes_sections();
	bpf_local_bh_disable();
	bpf_local_irq_save(&flags);
	access_barrier(addr);
	v = *addr;
	bpf_local_irq_restore(&flags);
	bpf_local_bh_enable();
	return 7 + v;
}

/*
 * The pad leaves the section with preemption off, then the region: the reverse of how the
 * program entered them. On PREEMPT_RT the other way round would leave the region with
 * preemption off, which keeps its read section of RCU: the exception callback would see it.
 */
SEC("syscall")
__description("bh: a load faults with preemption off in the region")
__success __retval(0)
__exception_cb(sections_left_over)
__log_level(2) __msg("landing pad of arena access at {{[0-9]+}}: rcu=0 preempt=1 bh=1")
int fault_preempt_off_in_region(void *ctx)
{
	int __arena *addr = unmapped_arena_addr();
	int v;

	notes_sections();
	bpf_local_bh_disable();
	bpf_preempt_disable();
	access_barrier(addr);
	v = *addr;
	bpf_preempt_enable();
	bpf_local_bh_enable();
	return 7 + v;
}

/*
 * The state counts the sections, it does not order them: the pad is the same as above, and
 * leaves them in the order in which the program entered them. Without PREEMPT_RT that is right
 * too, as for the program itself. PREEMPT_RT has no such program.
 */
static __always_inline int fault_in_region_preempt_off_body(void)
{
	int __arena *addr = unmapped_arena_addr();
	int v;

	notes_sections();
	bpf_preempt_disable();
	bpf_local_bh_disable();
	access_barrier(addr);
	v = *addr;
	bpf_local_bh_enable();
	bpf_preempt_enable();
	return 7 + v;
}

PREEMPT_RT_REFUSES(fault_in_region_preempt_off, "a load faults in a region with preemption off",
		   0, "bpf_local_bh_disable " NOT_PREEMPTIBLE,
		   __exception_cb(sections_left_over)
		   __log_level(2) __msg("landing pad of arena access at {{[0-9]+}}: rcu=0 preempt=1 bh=1"))

static __noinline int loads(void)
{
	int __arena *addr = unmapped_arena_addr();

	access_barrier(addr);
	return *addr;
}

/* The function is unwound, and the pad of its call leaves the region of the caller */
SEC("syscall")
__description("bh: a load faults in a function that is called in the region")
__success __retval(0)
__exception_cb(sections_left_over)
__log_level(2) __msg("landing pad of call at {{[0-9]+}}: rcu=0 preempt=0 bh=1")
int fault_in_callee(void *ctx)
{
	int v;

	notes_sections();
	bpf_local_bh_disable();
	v = loads();
	bpf_local_bh_enable();
	return 7 + v;
}

/* A function that the program calls has opened the region, and closes it */
SEC("syscall")
__description("bh: a load faults in the region that a callee opened")
__success __retval(0)
__exception_cb(sections_left_over)
__log_level(2) __msg("landing pad of arena access at {{[0-9]+}}: rcu=0 preempt=0 bh=1")
int fault_in_region_of_callee(void *ctx)
{
	int __arena *addr = unmapped_arena_addr();
	int v;

	notes_sections();
	opens();
	access_barrier(addr);
	v = *addr;
	closes();
	return 7 + v;
}

static __noinline int leaves_and_loads(void)
{
	int __arena *addr = unmapped_arena_addr();

	bpf_local_bh_enable();
	access_barrier(addr);
	return *addr;
}

/*
 * The function leaves the region of its caller and is unwound then. A frame is unwound with the
 * sections of its call: the pad of the function enters the region again, and the pad of the
 * call leaves it.
 */
SEC("syscall")
__description("bh: a load faults in a function that has left the region of its caller")
__success __retval(0)
__exception_cb(sections_left_over)
__log_level(2)
__msg("landing pad of call at {{[0-9]+}}: rcu=0 preempt=0 bh=1")
__msg("landing pad of arena access at {{[0-9]+}}: rcu=0 preempt=0 bh=-1")
int fault_after_region_of_caller(void *ctx)
{
	int v;

	notes_sections();
	bpf_local_bh_disable();
	v = leaves_and_loads();
	return 7 + v;
}

static __noinline int leaves_and_loads_preempt_off(void)
{
	int __arena *addr = unmapped_arena_addr();
	int v;

	bpf_local_bh_enable();
	bpf_preempt_disable();
	access_barrier(addr);
	v = *addr;
	bpf_preempt_enable();
	return v;
}

/* .. with preemption off by then: the pad enables it, and enters the region after that */
SEC("syscall")
__description("bh: a load faults with preemption off behind the region of the caller")
__success __retval(0)
__exception_cb(sections_left_over)
__log_level(2)
__msg("landing pad of arena access at {{[0-9]+}}: rcu=0 preempt=1 bh=-1")
int fault_preempt_off_after_region_of_caller(void *ctx)
{
	int v;

	notes_sections();
	bpf_local_bh_disable();
	v = leaves_and_loads_preempt_off();
	return 7 + v;
}

static __noinline int region_between_preempt_off(void)
{
	int __arena *addr = unmapped_arena_addr();
	int v;

	bpf_preempt_enable();
	bpf_local_bh_disable();
	bpf_preempt_disable();
	access_barrier(addr);
	v = *addr;
	bpf_preempt_enable();
	bpf_local_bh_enable();
	bpf_preempt_disable();
	return v;
}

#define BH_PREEMPT "conflict: bottom halves would go on or off with preemption off"

/*
 * The function turns preemption on for its caller, opens the region and turns preemption off
 * again: as many sections with preemption off as at its call, and the pad leaves the region with
 * preemption off, as the program may. The pad of the call enables preemption. Not on PREEMPT_RT,
 * where the program turns bottom halves with preemption on only, and so must the pad.
 */
static __always_inline int fault_in_region_between_preempt_off_body(void)
{
	int v;

	notes_sections();
	bpf_preempt_disable();
	v = region_between_preempt_off();
	bpf_preempt_enable();
	return v;
}

PREEMPT_RT_REFUSES(fault_in_region_between_preempt_off,
		   "a load faults in a region between two sections of the caller", 0,
		   "landing pad of arena access at {{[0-9]+}}: " BH_PREEMPT,
		   __exception_cb(sections_left_over)
		   __log_level(2)
		   __msg("landing pad of call at {{[0-9]+}}: rcu=0 preempt=1")
		   __msg("landing pad of arena access at {{[0-9]+}}: rcu=0 preempt=0 bh=1"))

static __noinline int outside_between_preempt_off(void)
{
	int __arena *addr = unmapped_arena_addr();
	int v;

	bpf_preempt_enable();
	bpf_local_bh_enable();
	bpf_preempt_disable();
	access_barrier(addr);
	v = *addr;
	bpf_preempt_enable();
	bpf_local_bh_disable();
	bpf_preempt_disable();
	return v;
}

static __noinline int preempt_off_calls_outside(void)
{
	int v;

	bpf_preempt_disable();
	v = outside_between_preempt_off();
	bpf_preempt_enable();
	return v;
}

/*
 * The same for a pad that enters the region of a caller again, with preemption off. The region
 * and the section are those of two callers: the pad of each call leaves one of them.
 */
static __always_inline int fault_outside_between_preempt_off_body(void)
{
	int v;

	notes_sections();
	bpf_local_bh_disable();
	v = preempt_off_calls_outside();
	bpf_local_bh_enable();
	return v;
}

PREEMPT_RT_REFUSES(fault_outside_between_preempt_off,
		   "a load faults outside the region between two sections of the caller", 0,
		   "landing pad of arena access at {{[0-9]+}}: " BH_PREEMPT,
		   __exception_cb(sections_left_over)
		   __log_level(2)
		   __msg("landing pad of arena access at {{[0-9]+}}: rcu=0 preempt=0 bh=-1"))

/* A caller in a region and a section with preemption off has a pad that leaves both */
SEC("syscall")
__description("bh: a load faults in a function that the region and the section call")
__success __retval(0)
__exception_cb(sections_left_over)
__log_level(2) __msg("landing pad of call at {{[0-9]+}}: rcu=0 preempt=1 bh=1")
int fault_in_callee_of_both(void *ctx)
{
	int v;

	notes_sections();
	bpf_local_bh_disable();
	bpf_preempt_disable();
	v = loads();
	bpf_preempt_enable();
	bpf_local_bh_enable();
	return v;
}

/*
 * No test of a pointer tells whether the prog is in the region. A hidden slot does: it is set
 * where the region begins, and the pad leaves the region if it is set. The prog runs with the
 * region, @var is one, and without, zero.
 */
#define REGION_ON_SOME_PATHS(name, desc, var)						\
SEC("syscall")										\
__description("bh: " desc)								\
__success __retval(0)									\
__exception_cb(sections_left_over)							\
__log_level(2) __msg("func#0 has hidden slots for: bh")					\
__naked void name(void)									\
{											\
	asm volatile (									\
		"call notes_sections;"							\
	NO_PAGE										\
		"r9 = %[" #var "] ll;"							\
		"r9 = *(u64 *)(r9 + 0);"						\
		"if r9 == 0 goto +1;"							\
		"call %[bpf_local_bh_disable];"						\
		"r2 = *(u32 *)(r8 + 0);"						\
		"if r9 == 0 goto +1;"							\
		"call %[bpf_local_bh_enable];"						\
		"r0 = 7;"								\
		"exit;"									\
		:: __imm_addr(arena), __imm_addr(one), __imm_addr(zero),		\
		   __imm(bpf_local_bh_disable), __imm(bpf_local_bh_enable)		\
		: __clobber_all);							\
}

REGION_ON_SOME_PATHS(region_on_some_paths, "the region on some paths, a hidden slot tells", one)
REGION_ON_SOME_PATHS(region_on_some_paths_not_entered,
		     "the region on some paths, the prog is not in it", zero)

/* The slot is set behind the call of a function that opens the region */
SEC("syscall")
__description("bh: a callee opens the region on some paths, a hidden slot tells")
__success __retval(0)
__exception_cb(sections_left_over)
__log_level(2) __msg("func#0 has hidden slots for: bh")
__naked void region_of_callee_on_some_paths(void)
{
	asm volatile (
		"call notes_sections;"
	NO_PAGE
		"r9 = %[one] ll;"
		"r9 = *(u64 *)(r9 + 0);"
		"if r9 == 0 goto +1;"
		"call opens;"
		"r2 = *(u32 *)(r8 + 0);"
		"if r9 == 0 goto +1;"
		"call closes;"
		"r0 = 7;"
		"exit;"
		:: __imm_addr(arena), __imm_addr(one)
		: __clobber_all);
}

/*
 * The slot of the region is an entry of the pad, and preemption is a section that the pad
 * counts. The pad leaves the section first and then the region if its slot says so: the slots
 * of bottom halves have a turn behind the sections that the pad counts. On PREEMPT_RT the other
 * way round would leave the region with preemption off, and the exception callback would see the
 * read section of RCU that it keeps.
 */
SEC("syscall")
__description("bh: the region on some paths, preemption off in it on all")
__success __retval(0)
__exception_cb(sections_left_over)
__log_level(2)
__msg("landing pad of arena access at {{[0-9]+}}: bh@{{[0-9]+}}(*fp{{-[0-9]+}}) if not 0 rcu=0 preempt=1")
__msg("func#0 has hidden slots for: bh")
__naked void preempt_off_in_region_on_some_paths(void)
{
	asm volatile (
		"call notes_sections;"
	NO_PAGE
		"r9 = %[one] ll;"
		"r9 = *(u64 *)(r9 + 0);"
		"if r9 == 0 goto +1;"
		"call %[bpf_local_bh_disable];"
		"call %[bpf_preempt_disable];"
		"r2 = *(u32 *)(r8 + 0);"
		"call %[bpf_preempt_enable];"
		"if r9 == 0 goto +1;"
		"call %[bpf_local_bh_enable];"
		"r0 = 7;"
		"exit;"
		:: __imm_addr(arena), __imm_addr(one),
		   __imm(bpf_local_bh_disable), __imm(bpf_local_bh_enable),
		   __imm(bpf_preempt_disable), __imm(bpf_preempt_enable)
		: __clobber_all);
}

/* The other way round: the slot is that of preemption, which goes in the turn of the locks */
SEC("syscall")
__description("bh: preemption off on some paths in the region")
__success __retval(0)
__exception_cb(sections_left_over)
__log_level(2)
__msg("landing pad of arena access at {{[0-9]+}}: preempt@{{[0-9]+}}(*fp{{-[0-9]+}}) if not 0 rcu=0 preempt=0 bh=1")
__msg("func#0 has hidden slots for: preempt")
__naked void preempt_off_on_some_paths_in_region(void)
{
	asm volatile (
		"call notes_sections;"
	NO_PAGE
		"r9 = %[one] ll;"
		"r9 = *(u64 *)(r9 + 0);"
		"call %[bpf_local_bh_disable];"
		"if r9 == 0 goto +1;"
		"call %[bpf_preempt_disable];"
		"r2 = *(u32 *)(r8 + 0);"
		"if r9 == 0 goto +1;"
		"call %[bpf_preempt_enable];"
		"call %[bpf_local_bh_enable];"
		"r0 = 7;"
		"exit;"
		:: __imm_addr(arena), __imm_addr(one),
		   __imm(bpf_local_bh_disable), __imm(bpf_local_bh_enable),
		   __imm(bpf_preempt_disable), __imm(bpf_preempt_enable)
		: __clobber_all);
}

/* r1 != 0 until the time of may_goto is up */
#define SPIN						\
		"r2 = %[one] ll;"			\
	"1:"						\
		"r1 = *(u64 *)(r2 + 0);"		\
		"if r1 != 0 goto 1b;"

/*
 * It is called in the region of its caller. It leaves the region, as it has to for an iterator
 * whose kfuncs may sleep, and spins in the region again while it has the iterator.
 */
__naked __noinline __used
static unsigned long spins_in_region_with_iter_that_sleeps(void)
{
	asm volatile (
		"call %[bpf_local_bh_enable];"
		"r1 = r10;"
		"r1 += -8;"
		"call %[bpf_iter_kmem_cache_new];"
		"r1 = r10;"
		"r1 += -8;"
		"call %[bpf_iter_kmem_cache_next];"
		"call %[bpf_local_bh_disable];"
	SPIN
		"call %[bpf_local_bh_enable];"
		"r1 = r10;"
		"r1 += -8;"
		"call %[bpf_iter_kmem_cache_destroy];"
		"call %[bpf_local_bh_disable];"
		"r0 = 0;"
		"exit;"
		:
		: __imm_addr(one), __imm(bpf_local_bh_enable), __imm(bpf_local_bh_disable),
		  __imm(bpf_iter_kmem_cache_new), __imm(bpf_iter_kmem_cache_next),
		  __imm(bpf_iter_kmem_cache_destroy)
		: __clobber_all
	);
}

/*
 * The frame is in the region of its call, and the destructor takes a mutex. The pad does what the
 * function does where it returns: it leaves the region of the caller, destroys the iterator, and
 * enters the region again. The pad of the call leaves the region of the program.
 */
SEC("syscall")
__description("bh: a pad leaves the region of the caller around a release that may sleep")
__success __retval(-125)
__log_level(2)
__msg("landing pad of call at 1: rcu=0 preempt=0 bh=1")
__msg("landing pad of may_goto at {{[0-9]+}}: iter@{{[0-9]+}}(fp-8) rcu=0 preempt=0 bh=0 sleeps outside rcu=0 preempt=0 bh=1")
__xlated("call kernel-function")
__xlated("call pc+")
__xlated("cancel_goto pc+")
__xlated("call kernel-function")
__xlated("r0 = 7")
__xlated("exit")
__xlated("call kernel-function")
__xlated("r0 = -125")
__xlated("exit")
__xlated("...")
__xlated("exit")
/* the pad of may_goto: leave the region, destroy the iterator, enter the region */
__xlated("call kernel-function")
__xlated("r1 = r10")
__xlated("r1 += -8")
__xlated("call kernel-function")
__xlated("call kernel-function")
__xlated("r0 = -125")
__xlated("r2 = 0")
__xlated("cancel_exit")
__naked void pad_sleeps_outside_region(void)
{
	asm volatile (
		"call %[bpf_local_bh_disable];"
		"call spins_in_region_with_iter_that_sleeps;"
		"call %[bpf_local_bh_enable];"
		"r0 = 7;"
		"exit;"
		:
		: __imm(bpf_local_bh_disable), __imm(bpf_local_bh_enable)
		: __clobber_all
	);
}

/* The same in a region and a section with preemption off of the caller, which it leaves both */
__naked __noinline __used
static unsigned long spins_in_both_with_iter_that_sleeps(void)
{
	asm volatile (
		"call %[bpf_preempt_enable];"
		"call %[bpf_local_bh_enable];"
		"r1 = r10;"
		"r1 += -8;"
		"call %[bpf_iter_kmem_cache_new];"
		"r1 = r10;"
		"r1 += -8;"
		"call %[bpf_iter_kmem_cache_next];"
		"call %[bpf_local_bh_disable];"
		"call %[bpf_preempt_disable];"
	SPIN
		"call %[bpf_preempt_enable];"
		"call %[bpf_local_bh_enable];"
		"r1 = r10;"
		"r1 += -8;"
		"call %[bpf_iter_kmem_cache_destroy];"
		"call %[bpf_local_bh_disable];"
		"call %[bpf_preempt_disable];"
		"r0 = 0;"
		"exit;"
		:
		: __imm_addr(one), __imm(bpf_local_bh_enable), __imm(bpf_local_bh_disable),
		  __imm(bpf_preempt_enable), __imm(bpf_preempt_disable),
		  __imm(bpf_iter_kmem_cache_new), __imm(bpf_iter_kmem_cache_next),
		  __imm(bpf_iter_kmem_cache_destroy)
		: __clobber_all
	);
}

__naked __noinline __used
static unsigned long preempt_off_calls_both(void)
{
	asm volatile (
		"call %[bpf_preempt_disable];"
		"call spins_in_both_with_iter_that_sleeps;"
		"call %[bpf_preempt_enable];"
		"r0 = 0;"
		"exit;"
		:
		: __imm(bpf_preempt_disable), __imm(bpf_preempt_enable)
		: __clobber_all
	);
}

/*
 * The region and the section are those of two callers, whose pads leave one each. The pad of the
 * loop leaves both, the section first, destroys the iterator and enters both again, the region
 * first.
 */
SEC("syscall")
__description("bh: a release that may sleep in a region and a section of the callers")
__success __retval(0)
__exception_cb(sections_left_over)
__log_level(2)
__msg("landing pad of may_goto at {{[0-9]+}}: iter@{{[0-9]+}}(fp-8) rcu=0 preempt=0 bh=0 sleeps outside rcu=0 preempt=1 bh=1")
__naked void pad_sleeps_outside_both(void)
{
	asm volatile (
		"call notes_sections;"
		"call %[bpf_local_bh_disable];"
		"call preempt_off_calls_both;"
		"call %[bpf_local_bh_enable];"
		"r0 = 7;"
		"exit;"
		:
		: __imm(bpf_local_bh_disable), __imm(bpf_local_bh_enable)
		: __clobber_all
	);
}

static __noinline __used void destroy_frees(void *frame)
{
	bpf_coro_frame_free(frame);
}

/* A continuation with a region of its own: it nests in that of the program which calls it */
static __noinline __used void resume_in_region(void *frame)
{
	bpf_coro_frame_free(frame);
	in_cont = bh_depth();
	bpf_local_bh_disable();
	in_cont_region = bh_depth();
	bpf_local_bh_enable();
}

static __noinline __used void resume_keeps_region(void *frame)
{
	bpf_coro_frame_free(frame);
	bpf_local_bh_disable();
}

/* It parks its frame again, with the region open: the next call would begin in it */
static __noinline __used void resume_parks_in_region(void *frame)
{
	struct slot *s = the_slot();
	struct bpf_coro_syscall *coro;

	if (!s) {
		bpf_coro_frame_free(frame);
		return;
	}
	bpf_local_bh_disable();
	coro = bpf_kptr_xchg(&s->coro, bpf_coro_park_syscall(frame));
	if (coro)
		bpf_coro_drop_syscall(coro);
}

/* The kernel unwinds it in its region */
static __noinline __used void resume_faults_in_region(void *frame)
{
	int __arena *addr = unmapped_arena_addr();

	bpf_coro_frame_free(frame);
	bpf_local_bh_disable();
	access_barrier(addr);
	in_cont = *addr;
	bpf_local_bh_enable();
}

/* Park a frame with the continuation @resume in the slot */
static __always_inline void park(void *resume)
{
	struct slot *s = the_slot();
	struct bpf_coro_syscall *coro;
	__u64 *f;

	if (!s)
		return;
	f = bpf_coro_frame_alloc(16, NULL);
	if (!f)
		return;
	f[0] = (__u64)resume;
	f[1] = (__u64)destroy_frees;
	coro = bpf_kptr_xchg(&s->coro, bpf_coro_park_syscall(f));
	if (coro)
		bpf_coro_drop_syscall(coro);
}

/* .. and take it out again */
static __always_inline struct bpf_coro_syscall *parked(void *resume)
{
	struct slot *s = the_slot();

	park(resume);
	return s ? bpf_kptr_xchg(&s->coro, NULL) : NULL;
}

static __always_inline void coro_call(void *coro)
{
	((void (*)(void *))((void **)coro)[0])(coro);
}

/* The region is a read section of RCU, and that is all the call of a parked frame asks for */
SEC("syscall")
__description("bh: a parked frame is called in the region, its continuation has one too")
__success __retval(21)
int call_parked_in_region(void *ctx)
{
	struct bpf_coro_syscall *coro = parked(resume_in_region);

	if (!coro)
		return -1;
	bpf_local_bh_disable();
	coro_call(coro);
	bpf_local_bh_enable();
	return in_cont + 10 * in_cont_region + 100 * bh_depth();
}

SEC("syscall")
__description("bh: a continuation returns in the region")
__failure __msg("cannot be used inside bpf_local_bh_disable-ed region")
int cont_exits_in_region(void *ctx)
{
	struct bpf_coro_syscall *coro = parked(resume_keeps_region);

	if (!coro)
		return -1;
	bpf_local_bh_disable();
	coro_call(coro);
	bpf_local_bh_enable();
	return 0;
}

SEC("syscall")
__description("bh: a continuation parks its frame again in the region")
__failure __msg("cannot be used inside bpf_local_bh_disable-ed region")
int cont_parks_in_region(void *ctx)
{
	struct bpf_coro_syscall *coro = parked(resume_parks_in_region);

	if (!coro)
		return -1;
	bpf_local_bh_disable();
	coro_call(coro);
	bpf_local_bh_enable();
	return 0;
}

/*
 * A continuation may have the region, and it does not know who calls it: with preemption off is
 * fine, but on PREEMPT_RT, where the region cannot begin there
 */
static __always_inline int call_parked_with_preemption_off_body(void)
{
	struct bpf_coro_syscall *coro = parked(resume_in_region);

	if (!coro)
		return -1;
	bpf_preempt_disable();
	coro_call(coro);
	bpf_preempt_enable();
	return in_cont + 10 * in_cont_region + 100 * bh_depth();
}

PREEMPT_RT_REFUSES(call_parked_with_preemption_off, "a parked frame is called with preemption off",
		   10, "a parked coro_frame cannot be called with preemption off on PREEMPT_RT")

/* It names no continuation: the frame is whatever the slot has */
__noinline int global_calls_parked(int x)
{
	struct slot *s = the_slot();
	struct bpf_coro_syscall *coro;

	if (!s)
		return -1;
	coro = bpf_kptr_xchg(&s->coro, NULL);
	if (!coro)
		return -1;
	bpf_rcu_read_lock();
	coro_call(coro);
	bpf_rcu_read_unlock();
	return x;
}

/* Nor does a global function that calls a parked frame know its caller */
static __always_inline int global_calls_parked_with_preemption_off_body(void)
{
	int x;

	park(resume_in_region);
	bpf_preempt_disable();
	x = global_calls_parked(1000);
	bpf_preempt_enable();
	return x + in_cont + 10 * in_cont_region;
}

PREEMPT_RT_REFUSES(global_calls_parked_with_preemption_off,
		   "a global function that calls a parked frame is called with preemption off", 1010,
		   "global function global_calls_parked() " GLOBAL_NOT_PREEMPTIBLE)

/* Nor in the region: the continuation may have regions of its own */
SEC("syscall")
__description("bh: a global function that calls a parked frame is called in the region")
__failure __msg("global function global_calls_parked() " GLOBAL_NOT_IN_REGION)
int global_calls_parked_in_region(void *ctx)
{
	int x;

	park(resume_in_region);
	bpf_local_bh_disable();
	x = global_calls_parked(1000);
	bpf_local_bh_enable();
	return x + in_cont + 10 * in_cont_region;
}

SEC("syscall")
__description("bh: a global function that calls a parked frame is called with IRQs off")
__failure __msg("global function global_calls_parked() " GLOBAL_NOT_ATOMIC)
int global_calls_parked_with_irqs_off(void *ctx)
{
	unsigned long flags;
	int x;

	park(resume_in_region);
	bpf_local_irq_save(&flags);
	x = global_calls_parked(0);
	bpf_local_irq_restore(&flags);
	return x;
}

/*
 * The kernel unwinds the continuation in its region, and with it the program, which called it
 * in a region: the pad of each leaves its own.
 */
SEC("syscall")
__description("bh: a continuation faults in its region, called in the region")
__success __retval(0)
__exception_cb(sections_left_over)
int cont_faults_in_region(void *ctx)
{
	struct bpf_coro_syscall *coro = parked(resume_faults_in_region);

	if (!coro)
		return -1;
	notes_sections();
	bpf_local_bh_disable();
	coro_call(coro);
	bpf_local_bh_enable();
	return 7;
}

/*
 * The target of a tail call is another program. It was verified with the context of its own
 * entry and runs in place of its caller: it does not see the region that the caller is in,
 * and the caller does not see what the target does. So a program with a region makes no tail
 * call, wherever the two are, and no program array takes it, see prog_tests/local_bh.c.
 */
#define NO_TAIL_CALL \
	"tail_calls are not allowed in a program of a computation graph: it has a region with bottom halves off"

/* In the region the call is refused where it is, as it is with preemption off */
SEC("syscall")
__description("bh: a tail call in the region")
__failure __msg("tail_call cannot be used inside bpf_local_bh_disable-ed region")
int tail_call_in_region(void *ctx)
{
	bpf_local_bh_disable();
	bpf_tail_call(ctx, &jmp, 0);
	bpf_local_bh_enable();
	return 0;
}

SEC("syscall")
__description("bh: a tail call behind the region")
__failure __msg(NO_TAIL_CALL)
int tail_call_behind_region(void *ctx)
{
	bpf_local_bh_disable();
	bpf_local_bh_enable();
	bpf_tail_call(ctx, &jmp, 0);
	return 0;
}

static __noinline int static_tail_calls(void *ctx)
{
	bpf_tail_call(ctx, &jmp, 0);
	return 0;
}

SEC("syscall")
__description("bh: a static function with a tail call is called in the region")
__failure __msg("tail_call cannot be used inside bpf_local_bh_disable-ed region")
int static_tail_call_in_region(void *ctx)
{
	int x;

	bpf_local_bh_disable();
	x = static_tail_calls(ctx);
	bpf_local_bh_enable();
	return x;
}

__noinline int global_tail_calls(void *ctx __arg_ctx)
{
	bpf_tail_call(ctx, &jmp, 0);
	return 0;
}

/*
 * The function is verified alone, and its caller knows nothing of the target. The call is
 * behind the region. In the region the verifier may refuse it first as a call that may
 * sleep: the target of a tail call of a sleepable program may sleep.
 */
SEC("syscall")
__description("bh: a global function with a tail call is called behind the region")
__failure __msg(NO_TAIL_CALL)
int global_tail_call_behind_region(void *ctx)
{
	bpf_local_bh_disable();
	bpf_local_bh_enable();
	return global_tail_calls(ctx);
}

/* A program that has no region makes a tail call as before */
SEC("syscall")
__description("bh: a tail call in a program without a region")
__success
int tail_call_without_region(void *ctx)
{
	return global_tail_calls(ctx);
}

#else

SEC("syscall")
__description("bh: the tests need the JIT to unwind")
__success
int nothing(void *ctx)
{
	return 0;
}

#endif

char _license[] SEC("license") = "GPL";
