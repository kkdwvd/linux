// SPDX-License-Identifier: GPL-2.0
/*
 * Computation graphs: queues that are served where code may sleep. The module resumes one
 * from a kernel thread, a sleepable struct_ops member resumes one, and a sleepable syscall
 * program, as a loader thread would run it, resumes one. See
 * progs/computation_graph_sleeps.c and test_kmods/bpf_testmod_graph.c.
 *
 * The test attaches the struct_ops of bpf_testmod's jobs, as computation_graph does. The
 * module has room for one, so the test is serial.
 */
#include <test_progs.h>
#include "computation_graph_sleeps.skel.h"
#include "../test_kmods/bpf_testmod.h"

#define JOB_SLEPT_DONE	(BPF_TESTMOD_JOB_PREPARED | BPF_TESTMOD_JOB_SLEPT | BPF_TESTMOD_JOB_DONE)
#define JOB_TAKEN_BACK	(BPF_TESTMOD_JOB_PREPARED | BPF_TESTMOD_JOB_ABANDONED)

static int run(struct bpf_program *prog)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts);
	int err;

	err = bpf_prog_test_run_opts(bpf_program__fd(prog), &opts);
	if (!ASSERT_OK(err, bpf_program__name(prog)))
		return -1;
	return opts.retval;
}

/* Load @prog bound to @owner, whose coroutine frames it calls. */
static int load_bound(struct bpf_program *prog, struct bpf_program *owner)
{
	int err;

	err = bpf_program__set_coro_prog_fd(prog, bpf_program__fd(owner));
	return err ?: bpf_program__load(prog);
}

/* Start a job with @id. Returns what the member start() returned. */
static int run_job(struct computation_graph_sleeps *skel, __u32 id)
{
	skel->bss->job_id = id;
	return run(skel->progs.run_job);
}

static int job_result(struct computation_graph_sleeps *skel, __u32 id)
{
	skel->bss->job_id = id;
	return run(skel->progs.job_result);
}

/* Wait until no job is left. A dropped frame is destroyed a little later. */
static bool no_job_pending(struct computation_graph_sleeps *skel)
{
	int i;

	for (i = 0; i < 100; i++) {
		if (!run(skel->progs.sync_jobs))
			return true;
		usleep(10000);
	}
	return false;
}

/*
 * The module resumes the job where it may sleep, and the continuation sleeps. It hands the
 * job to the queue that the sleepable member serves, and the next continuation sleeps too.
 */
static void test_nap(struct computation_graph_sleeps *skel)
{
	__u64 napped = skel->bss->napped, slow = skel->bss->slow;

	if (!ASSERT_OK(run_job(skel, 2), "run_job"))
		return;
	ASSERT_EQ(run(skel->progs.sync_jobs), 0, "pending");
	ASSERT_EQ(job_result(skel, 2), JOB_SLEPT_DONE, "result");
	ASSERT_EQ(skel->bss->napped, napped + 1, "napped");
	ASSERT_EQ(skel->bss->slow, slow + 1, "slow");
	ASSERT_EQ(skel->bss->destroyed, 0, "destroyed");
}

/* The sleepable member takes a continuation out and calls it outside a read section of RCU. */
static void test_serve(struct computation_graph_sleeps *skel)
{
	__u64 slow = skel->bss->slow;

	if (!ASSERT_OK(run_job(skel, 4), "run_job"))
		return;
	ASSERT_EQ(run(skel->progs.sync_jobs), 0, "pending");
	ASSERT_EQ(job_result(skel, 4), JOB_SLEPT_DONE, "result");
	ASSERT_EQ(skel->bss->slow, slow + 1, "slow");
}

/*
 * The member drops a continuation, and the kernel destroys the frame. Then the member calls
 * the destroy function itself. The destroy function does not sleep either way.
 */
static void test_drop(struct computation_graph_sleeps *skel)
{
	__u64 destroyed = skel->bss->destroyed, slow = skel->bss->slow;

	skel->bss->drop_slow = true;
	if (ASSERT_OK(run_job(skel, 4), "run_job")) {
		ASSERT_TRUE(no_job_pending(skel), "pending after drop");
		ASSERT_EQ(job_result(skel, 4), JOB_TAKEN_BACK, "result");
		ASSERT_EQ(skel->bss->dropped, 1, "dropped");
		ASSERT_EQ(skel->bss->destroyed, destroyed + 1, "destroyed");
	}
	skel->bss->drop_slow = false;

	skel->bss->destroy_slow = true;
	if (ASSERT_OK(run_job(skel, 4), "run_job")) {
		ASSERT_EQ(run(skel->progs.sync_jobs), 0, "pending");
		ASSERT_EQ(job_result(skel, 4), JOB_TAKEN_BACK, "result");
		ASSERT_EQ(skel->bss->destroyed, destroyed + 2, "destroyed");
	}
	skel->bss->destroy_slow = false;
	ASSERT_EQ(skel->bss->slow, slow, "slow");
}

/* The kernel takes a job back that waits in a queue that sleeps: the destroy function ends it. */
static void test_take_back(struct computation_graph_sleeps *skel)
{
	__u64 destroyed = skel->bss->destroyed, napped = skel->bss->napped;

	run(skel->progs.hold_jobs);
	if (!ASSERT_OK(run_job(skel, 2), "run_job"))
		goto out;
	ASSERT_EQ(run(skel->progs.sync_jobs), 1, "pending");
	ASSERT_EQ(run(skel->progs.flush_jobs), 0, "pending after flush");
	ASSERT_EQ(job_result(skel, 2), JOB_TAKEN_BACK, "result");
	ASSERT_EQ(skel->bss->destroyed, destroyed + 1, "destroyed");
	ASSERT_EQ(skel->bss->napped, napped, "napped");
out:
	run(skel->progs.release_jobs);
}

/*
 * A continuation throws after it has slept, one that the module resumed and one that
 * serve() called. The landing pad runs in the task that slept and ends the job with the end
 * of its node. Then serve() throws with a continuation in its hands, and its pad drops it.
 */
static void test_unwind(struct computation_graph_sleeps *skel)
{
	__u64 destroyed = skel->bss->destroyed, finished = skel->bss->finished;

	if (ASSERT_OK(run_job(skel, 8), "run_job")) {
		ASSERT_EQ(run(skel->progs.sync_jobs), 0, "pending");
		ASSERT_EQ(job_result(skel, 8), JOB_SLEPT_DONE, "result");
	}
	if (ASSERT_OK(run_job(skel, 10), "run_job")) {
		ASSERT_EQ(run(skel->progs.sync_jobs), 0, "pending");
		ASSERT_EQ(job_result(skel, 10), JOB_SLEPT_DONE, "result");
	}
	ASSERT_EQ(skel->bss->finished, finished, "finished");
	ASSERT_EQ(skel->bss->destroyed, destroyed, "destroyed");

	skel->bss->throw_serve = true;
	if (ASSERT_OK(run_job(skel, 4), "run_job")) {
		ASSERT_TRUE(no_job_pending(skel), "pending after throw");
		ASSERT_EQ(job_result(skel, 4), JOB_TAKEN_BACK, "result");
		ASSERT_EQ(skel->bss->destroyed, destroyed + 1, "destroyed");
	}
	skel->bss->throw_serve = false;
}

/*
 * A sleepable syscall program serves a queue, as a loader thread would. Only a program that
 * is bound to the program of the frame gets a continuation. It calls it outside a read
 * section of RCU, and the continuation sleeps. Another one drops a continuation.
 */
static void test_syscall(struct computation_graph_sleeps *skel)
{
	__u64 destroyed = skel->bss->destroyed, sent_slow = skel->bss->sent_slow;

	if (!ASSERT_OK(run_job(skel, 6), "run_job"))
		return;
	ASSERT_EQ(run(skel->progs.take_slow_job_unbound), 1, "take_slow_job_unbound");
	ASSERT_EQ(run(skel->progs.sync_jobs), 1, "pending");
	ASSERT_EQ(run(skel->progs.take_slow_job), 0, "take_slow_job");
	ASSERT_EQ(run(skel->progs.sync_jobs), 0, "pending");
	ASSERT_EQ(job_result(skel, 6), JOB_SLEPT_DONE, "result");
	ASSERT_EQ(skel->bss->sent_slow, sent_slow + 1, "sent_slow");
	ASSERT_EQ(run(skel->progs.take_slow_job), 1, "take_slow_job again");

	if (!ASSERT_OK(run_job(skel, 6), "run_job"))
		return;
	ASSERT_EQ(run(skel->progs.drop_slow_job), 0, "drop_slow_job");
	ASSERT_TRUE(no_job_pending(skel), "pending after drop");
	ASSERT_EQ(job_result(skel, 6), JOB_TAKEN_BACK, "result");
	ASSERT_EQ(skel->bss->destroyed, destroyed + 1, "destroyed");
	ASSERT_EQ(skel->bss->sent_slow, sent_slow + 1, "sent_slow");
}

/* The struct_ops goes away while a job waits: the kernel takes the job back first. */
static void test_unreg(struct computation_graph_sleeps *skel, struct bpf_link **link)
{
	__u64 destroyed = skel->bss->destroyed;

	run(skel->progs.hold_jobs);
	if (!ASSERT_OK(run_job(skel, 2), "run_job"))
		goto out;
	ASSERT_EQ(run(skel->progs.sync_jobs), 1, "pending");
	bpf_link__destroy(*link);
	*link = NULL;
	ASSERT_EQ(run(skel->progs.sync_jobs), 0, "pending after unreg");
	ASSERT_EQ(job_result(skel, 2), JOB_TAKEN_BACK, "result");
	ASSERT_EQ(skel->bss->destroyed, destroyed + 1, "destroyed");
out:
	run(skel->progs.release_jobs);
}

void serial_test_computation_graph_sleeps(void)
{
	static const char * const bound_names[] = { "take_slow_job", "drop_slow_job" };
	struct bpf_program *bound[ARRAY_SIZE(bound_names)];
	struct computation_graph_sleeps *skel;
	struct bpf_link *link = NULL;
	int i;

	skel = computation_graph_sleeps__open();
	if (!ASSERT_OK_PTR(skel, "open"))
		return;
	/* The programs that call the frames of start() are bound to it, and loaded after it. */
	for (i = 0; i < ARRAY_SIZE(bound); i++) {
		bound[i] = bpf_object__find_program_by_name(skel->obj, bound_names[i]);
		if (!ASSERT_OK_PTR(bound[i], bound_names[i]) ||
		    !ASSERT_OK(bpf_program__set_load_strategy(bound[i],
							      BPF_PROG_LOAD_STRATEGY_MANUAL),
			       "set_load_strategy"))
			goto out;
	}
	if (!ASSERT_OK(computation_graph_sleeps__load(skel), "load"))
		goto out;
	for (i = 0; i < ARRAY_SIZE(bound); i++)
		if (!ASSERT_OK(load_bound(bound[i], skel->progs.job_start), bound_names[i]))
			goto out;
	link = bpf_map__attach_struct_ops(skel->maps.job_ops);
	if (!ASSERT_OK_PTR(link, "attach"))
		goto out;
	if (test__start_subtest("nap"))
		test_nap(skel);
	if (test__start_subtest("serve"))
		test_serve(skel);
	if (test__start_subtest("drop"))
		test_drop(skel);
	if (test__start_subtest("take_back"))
		test_take_back(skel);
	if (test__start_subtest("unwind"))
		test_unwind(skel);
	if (test__start_subtest("syscall"))
		test_syscall(skel);
	if (test__start_subtest("unreg"))
		test_unreg(skel, &link);
out:
	bpf_link__destroy(link);
	computation_graph_sleeps__destroy(skel);
}
