// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include <sched.h>
#include <test_progs.h>
#include "local_bh.skel.h"
#include "local_bh_run.skel.h"
#include "local_bh_ext.skel.h"
#include "local_bh_timer.skel.h"

/* The progs are there where the JIT unwinds and an arena faults into a landing pad */
#if defined(__x86_64__) || defined(__aarch64__)

static char log_buf[1024 * 1024];

static int run(struct bpf_program *prog)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts);

	if (!ASSERT_OK(bpf_prog_test_run_opts(bpf_program__fd(prog), &opts), "test_run"))
		return INT_MIN;
	return opts.retval;
}

static struct local_bh_run *load_run(void)
{
	struct local_bh_run *skel = local_bh_run__open();

	if (!ASSERT_OK_PTR(skel, "local_bh_run__open"))
		return NULL;
	log_buf[0] = 0;
	bpf_program__set_log_buf(skel->progs.xdp_parks, log_buf, sizeof(log_buf));
	bpf_program__set_log_level(skel->progs.xdp_parks, 2);
	/* it is bound to the XDP program, which has to be there */
	bpf_program__set_load_strategy(skel->progs.sys_resumes, BPF_PROG_LOAD_STRATEGY_MANUAL);
	if (!ASSERT_OK(local_bh_run__load(skel), "local_bh_run__load")) {
		local_bh_run__destroy(skel);
		return NULL;
	}
	return skel;
}

/*
 * The kernel unwinds a program in two regions and a section with preemption off. Its landing
 * pad has left them: the task is in no section when the next program runs, and the kernel has
 * no complaint about a task that returns to user space with bottom halves off.
 */
static void unwound_in_regions(void)
{
	struct local_bh_run *skel = load_run();
	int before;

	if (!skel)
		return;
	before = run(skel->progs.task_sections);
	ASSERT_EQ(run(skel->progs.unwound_in_regions), -ECANCELED, "the program was unwound");
	ASSERT_EQ(skel->bss->went_on, 0, "went on");
	ASSERT_EQ(run(skel->progs.task_sections), before, "sections of the task");
	local_bh_run__destroy(skel);
}

/*
 * An XDP program parks a frame for a syscall program. The continuation is code of a syscall
 * program, with a region of its own inside that of the program which calls it; when the kernel
 * unwinds it there, its pad leaves the inner region and that of the caller the outer one.
 * The pad is one of an XDP program, which has no bpf_local_bh_enable() of its own: the call is
 * that of the code which opened the region, whether the pad counts the region or has a slot.
 */
static void unwound_in_continuation(void)
{
	struct local_bh_run *skel = load_run();
	struct bpf_program *prog;
	char data[64] = {};
	LIBBPF_OPTS(bpf_test_run_opts, opts,
		    .data_in = data,
		    .data_size_in = sizeof(data),
		    .repeat = 1);
	int before, i;

	if (!skel)
		return;
	ASSERT_HAS_SUBSTR(log_buf, "has hidden slots for: bh", "log of the program that parks");
	ASSERT_HAS_SUBSTR(log_buf, "rcu=0 preempt=0 bh=1", "log of the program that parks");
	prog = skel->progs.sys_resumes;
	if (!ASSERT_OK(bpf_program__set_coro_prog_fd(prog, bpf_program__fd(skel->progs.xdp_parks)),
		       "set_coro_prog_fd") ||
	    !ASSERT_OK(bpf_program__load(prog), "load the bound program"))
		goto out;
	before = run(skel->progs.task_sections);
	for (i = 0; i < 4; i++) {
		skel->bss->faults = i & 1;
		skel->bss->on_a_path = i >> 1;
		skel->bss->went_on = 0;
		skel->bss->in_cont = 0;
		if (!ASSERT_OK(bpf_prog_test_run_opts(bpf_program__fd(skel->progs.xdp_parks),
						      &opts), "park") ||
		    !ASSERT_EQ(opts.retval, XDP_PASS, "park"))
			goto out;
		ASSERT_EQ(run(prog), i & 1 ? -ECANCELED : 0, "the program that calls the frame");
		if (!skel->bss->on_a_path)
			ASSERT_EQ(skel->bss->in_cont, 2, "regions around the continuation");
		ASSERT_EQ(skel->bss->went_on, i & 1 ? 0 : 100, "went on");
		ASSERT_EQ(run(skel->progs.task_sections), before, "sections of the task");
	}
out:
	local_bh_run__destroy(skel);
}

/*
 * A timer of the CPU that expires while the program spins: its callback runs in the spin when
 * bottom halves are on, and only at bpf_local_bh_enable() when the program spins in the region.
 * PREEMPT_RT has no bpf_timer, and its softirqs run in threads, which the region need not hold
 * off.
 */
static void timer_waits(void)
{
	struct local_bh_timer *skel;
	cpu_set_t old, one;
	int i, cpu;

	if (is_preempt_rt()) {
		test__skip();
		return;
	}
	skel = local_bh_timer__open_and_load();
	if (!ASSERT_OK_PTR(skel, "local_bh_timer__open_and_load"))
		return;
	/* the timer stays on the CPU that the program started it on */
	if (!ASSERT_OK(sched_getaffinity(0, sizeof(old), &old), "sched_getaffinity"))
		goto out;
	cpu = sched_getcpu();
	CPU_ZERO(&one);
	CPU_SET(cpu, &one);
	if (!ASSERT_OK(sched_setaffinity(0, sizeof(one), &one), "sched_setaffinity"))
		goto out;

	skel->bss->spin_ns = 200 * 1000 * 1000;
	if (ASSERT_EQ(run(skel->progs.timer_outside), 0, "run without the region"))
		ASSERT_EQ(skel->bss->fired_in_spin, 1, "the timer fired in the spin");

	/* The tick may come late in a guest: a spin that it missed says nothing, and is repeated */
	skel->bss->spin_ns = 5 * 1000 * 1000;
	for (i = 0; i < 20; i++) {
		if (!ASSERT_EQ(run(skel->progs.timer_in_region), 0, "run with the region") ||
		    !ASSERT_EQ(skel->bss->fired_in_spin, 0, "the timer fired in the region"))
			break;
		if (skel->bss->fired_after)
			break;
		usleep(10000);
	}
	ASSERT_EQ(skel->bss->fired_after, 1, "the timer fired where the region ended");
	sched_setaffinity(0, sizeof(old), &old);
out:
	local_bh_timer__destroy(skel);
}

/* Load the extension program for @target of the program that @run has. Returns the object. */
static struct local_bh_ext *load_ext(struct local_bh_run *run, const char *target, bool want)
{
	struct local_bh_ext *ext = local_bh_ext__open();
	int err;

	if (!ASSERT_OK_PTR(ext, "local_bh_ext__open"))
		return NULL;
	log_buf[0] = 0;
	bpf_program__set_log_buf(ext->progs.ext_with_region, log_buf, sizeof(log_buf));
	if (!ASSERT_OK(bpf_program__set_attach_target(ext->progs.ext_with_region,
						      bpf_program__fd(run->progs.ext_target),
						      target), "set_attach_target"))
		goto err;
	err = local_bh_ext__load(ext);
	if (want && ASSERT_OK(err, "load the extension"))
		return ext;
	if (!want && ASSERT_ERR(err, "load the extension"))
		ASSERT_HAS_SUBSTR(log_buf,
				  "Extension program may disable bottom halves, while original does not",
				  "log");
err:
	local_bh_ext__destroy(ext);
	return NULL;
}

/*
 * A global function is called with IRQs off only if it has no region, and the callers of one
 * that an extension program replaces were verified with what the function itself may do: no
 * extension with a region replaces a function that has none.
 */
static void extension(void)
{
	struct local_bh_run *skel = load_run();
	struct local_bh_ext *ext;
	struct bpf_link *link;

	if (!skel)
		return;
	ASSERT_EQ(run(skel->progs.ext_target), 11, "the functions of the program");
	load_ext(skel, "global_plain", false);
	ext = load_ext(skel, "global_with_region", true);
	if (!ext)
		goto out;
	link = bpf_program__attach_freplace(ext->progs.ext_with_region,
					    bpf_program__fd(skel->progs.ext_target),
					    "global_with_region");
	if (ASSERT_OK_PTR(link, "attach_freplace")) {
		ASSERT_EQ(run(skel->progs.ext_target), 51, "the extension in place of one");
		bpf_link__destroy(link);
	}
	local_bh_ext__destroy(ext);
out:
	local_bh_run__destroy(skel);
}

/*
 * The target of a tail call is verified with the context of its own entry, and it runs in
 * place of its caller: neither sees the regions of the other. A program with a region makes
 * no tail call, see progs/local_bh.c, and no program array takes it.
 */
static void tail_calls(void)
{
	struct local_bh_run *skel = load_run();
	__u32 key = 0, fd;
	int map;

	if (!skel)
		return;
	map = bpf_map_create(BPF_MAP_TYPE_PROG_ARRAY, "jmp", sizeof(key), sizeof(fd), 1, NULL);
	if (!ASSERT_OK_FD(map, "bpf_map_create"))
		goto out;
	fd = bpf_program__fd(skel->progs.unwound_in_regions);
	ASSERT_EQ(bpf_map_update_elem(map, &key, &fd, 0), -EINVAL, "a program with a region");
	fd = bpf_program__fd(skel->progs.task_sections);
	ASSERT_OK(bpf_map_update_elem(map, &key, &fd, 0), "a program without a region");
	close(map);
out:
	local_bh_run__destroy(skel);
}

static void run_tests(void)
{
	if (test__start_subtest("unwound_in_regions"))
		unwound_in_regions();
	if (test__start_subtest("unwound_in_continuation"))
		unwound_in_continuation();
	if (test__start_subtest("timer_waits"))
		timer_waits();
	if (test__start_subtest("extension"))
		extension();
	if (test__start_subtest("tail_calls"))
		tail_calls();
}

#else

static void run_tests(void)
{
}

#endif

void test_local_bh(void)
{
	RUN_TESTS(local_bh);
	run_tests();
}
