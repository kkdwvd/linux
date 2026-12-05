// SPDX-License-Identifier: GPL-2.0
/*
 * A timer of the CPU and a region of bpf_local_bh_disable(), which prog_tests/local_bh.c runs.
 * Not on PREEMPT_RT, which has no bpf_timer.
 */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"

#define CLOCK_MONOTONIC 1

struct timer_elem {
	struct bpf_timer timer;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct timer_elem);
} timers SEC(".maps");

/* what the test sets */
__u64 spin_ns;
/* what a run leaves */
long fired, fired_in_spin, fired_after;

static int timer_fires(void *map, int *key, struct bpf_timer *timer)
{
	fired = 1;
	return 0;
}

/*
 * A timer of this CPU expires at once. Its callback runs in the softirq of the next tick,
 * while the program spins: unless bottom halves are off, then it runs where they come back on.
 */
static __always_inline int timer_spin(bool with_region)
{
	struct timer_elem *e;
	__u32 idx = 0;
	__u64 start;

	e = bpf_map_lookup_elem(&timers, &idx);
	if (!e)
		return 1;
	fired = 0;
	/* -EBUSY in every run but the first */
	bpf_timer_init(&e->timer, &timers, CLOCK_MONOTONIC);
	if (bpf_timer_set_callback(&e->timer, timer_fires))
		return 2;
	if (with_region)
		bpf_local_bh_disable();
	if (bpf_timer_start(&e->timer, 0, BPF_F_TIMER_CPU_PIN)) {
		if (with_region)
			bpf_local_bh_enable();
		return 3;
	}
	start = bpf_ktime_get_ns();
	while (can_loop) {
		if ((!with_region && fired) || bpf_ktime_get_ns() - start > spin_ns)
			break;
	}
	fired_in_spin = fired;
	if (with_region)
		bpf_local_bh_enable();
	fired_after = fired;
	return 0;
}

SEC("syscall")
int timer_in_region(void *ctx)
{
	return timer_spin(true);
}

SEC("syscall")
int timer_outside(void *ctx)
{
	return timer_spin(false);
}

char _license[] SEC("license") = "GPL";
