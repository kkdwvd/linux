// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

#include <test_progs.h>
#include "bpf_kthread_end.skel.h"

/*
 * A module learns when the body of a BPF kthread ends. The test module registers a notifier
 * with bpf_kthread_end_notifier_register() when it is loaded, and unregisters it when it is
 * unloaded: test_progs does both for every run. The test has the module watch a thread, and
 * ends the thread in between.
 */

/* The context of create_thread(), as the programs declare it. */
struct end_args {
	__u32 start;
	__u32 slow;
};

/* What the body returns when the test tells it to end. */
#define BODY_RET	7

static int run(struct bpf_program *prog)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts);

	if (!ASSERT_OK(bpf_prog_test_run_opts(bpf_program__fd(prog), &opts),
		       bpf_program__name(prog)))
		return -EFAULT;
	return opts.retval;
}

/* Create a thread that the module watches. A started thread is in its body on return. */
static bool create_thread(struct bpf_kthread_end *skel, bool start, bool slow)
{
	struct end_args args = { .start = start, .slow = slow };
	LIBBPF_OPTS(bpf_test_run_opts, opts,
		.ctx_in = &args,
		.ctx_size_in = sizeof(args),
	);
	int i;

	skel->bss->runs = 0;
	skel->bss->end_now = 0;
	skel->data->body_in_body = -1;
	if (!ASSERT_OK(bpf_prog_test_run_opts(bpf_program__fd(skel->progs.create_thread), &opts),
		       "create_thread") ||
	    !ASSERT_EQ(opts.retval, 0, "create_thread ret"))
		return false;
	for (i = 0; start && i < 5000 && !skel->bss->runs; i++)
		usleep(1000);
	return !start || ASSERT_EQ(skel->bss->runs, 1, "runs");
}

/* Wait for the module to see the end of the thread. Returns what it saw. */
static int wait_ended(struct bpf_kthread_end *skel)
{
	int i, ret = 0;

	for (i = 0; i < 5000 && !ret; i++) {
		ret = run(skel->progs.ended);
		if (!ret)
			usleep(1000);
	}
	return ret;
}

/*
 * The body returns on its own. The module is told where the body ends, and not where the
 * task goes: nobody has stopped the thread yet. It is told once.
 */
static void test_returns(struct bpf_kthread_end *skel)
{
	if (!create_thread(skel, true, false))
		return;
	/* A module tells the body of a BPF kthread from a task that is none. */
	ASSERT_EQ(skel->data->body_in_body, 1, "in body, in the thread");
	ASSERT_EQ(run(skel->progs.in_body), 0, "in body, in this task");
	ASSERT_EQ(run(skel->progs.ended), 0, "ended while the body runs");
	skel->bss->end_now = 1;
	ASSERT_EQ(wait_ended(skel), 1, "ended before the stop");
	ASSERT_EQ(run(skel->progs.stop_thread), BODY_RET, "stop_thread");
	ASSERT_EQ(run(skel->progs.ended), 1, "ended once");
}

/* A program stops the thread, and its body returns for that. */
static void test_stopped(struct bpf_kthread_end *skel)
{
	if (!create_thread(skel, true, false))
		return;
	ASSERT_EQ(run(skel->progs.stop_thread), 0, "stop_thread");
	ASSERT_EQ(run(skel->progs.ended), 1, "ended");
}

/* A thread that is stopped before it is started has no body, and no end of one. */
static void test_not_started(struct bpf_kthread_end *skel)
{
	if (!create_thread(skel, false, false))
		return;
	ASSERT_EQ(run(skel->progs.stop_thread), -EINTR, "stop_thread");
	ASSERT_EQ(run(skel->progs.ended), 0, "ended");
}

/* The module unregisters its notifier, and the end of a body is not its business. */
static void test_unregistered(struct bpf_kthread_end *skel)
{
	if (!ASSERT_EQ(run(skel->progs.notify_off), 0, "notify_off"))
		return;
	ASSERT_EQ(run(skel->progs.notify_off), -ENOENT, "notify_off again");
	if (create_thread(skel, true, false)) {
		ASSERT_EQ(run(skel->progs.stop_thread), 0, "stop_thread");
		ASSERT_EQ(run(skel->progs.ended), 0, "ended");
	}
	ASSERT_EQ(run(skel->progs.notify_on), 0, "notify_on");
	/* The module is told again. */
	if (create_thread(skel, true, false)) {
		ASSERT_EQ(run(skel->progs.stop_thread), 0, "stop_thread registered");
		ASSERT_EQ(run(skel->progs.ended), 1, "ended registered");
	}
}

/*
 * The unregister returns when no call of the notifier runs any more: a module is unloaded
 * behind it. The notifier of the module keeps the thread for a while, and the module
 * unregisters meanwhile. The call is over when the unregister has returned.
 *
 * The test has to unregister while the call runs. If it comes too late, it tries again.
 */
static void test_unregister_waits(struct bpf_kthread_end *skel)
{
	bool met = false;
	int i, try;

	for (try = 0; try < 5 && !met; try++) {
		if (!create_thread(skel, true, true))
			return;
		skel->bss->end_now = 1;
		for (i = 0; i < 5000; i++) {
			met = run(skel->progs.in_call) == 1;
			if (met || run(skel->progs.ended))
				break;
			usleep(1000);
		}
		if (met) {
			ASSERT_EQ(run(skel->progs.notify_off), 0, "notify_off while a call runs");
			ASSERT_EQ(run(skel->progs.ended), 1, "ended behind the unregister");
			ASSERT_EQ(run(skel->progs.notify_on), 0, "notify_on");
		}
		ASSERT_EQ(run(skel->progs.stop_thread), BODY_RET, "stop_thread");
	}
	ASSERT_TRUE(met, "unregistered while a call ran");
}

void test_bpf_kthread_end(void)
{
	struct bpf_kthread_end *skel;

	skel = bpf_kthread_end__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		return;
	if (test__start_subtest("returns"))
		test_returns(skel);
	if (test__start_subtest("stopped"))
		test_stopped(skel);
	if (test__start_subtest("not_started"))
		test_not_started(skel);
	if (test__start_subtest("unregistered"))
		test_unregistered(skel);
	if (test__start_subtest("unregister_waits"))
		test_unregister_waits(skel);
	/* The module stays registered for the tests that come, whatever failed here. */
	run(skel->progs.notify_on);
	bpf_kthread_end__destroy(skel);
}
