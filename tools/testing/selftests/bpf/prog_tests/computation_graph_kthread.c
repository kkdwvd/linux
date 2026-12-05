// SPDX-License-Identifier: GPL-2.0
/*
 * Computation graphs: BPF kthreads as the executors of the queues that syscall programs
 * resume. A thread serves a queue whose continuations sleep, and another one serves a queue
 * whose continuations do not. See progs/computation_graph_kthread.c and
 * test_kmods/bpf_testmod_graph.c.
 *
 * The test attaches the struct_ops of bpf_testmod's jobs, as computation_graph does. The
 * module has room for one, so the test is serial.
 */
#include <test_progs.h>
#include "computation_graph_kthread.skel.h"
#include "../test_kmods/bpf_testmod.h"

#define JOB_SLEPT_DONE	(BPF_TESTMOD_JOB_PREPARED | BPF_TESTMOD_JOB_SLEPT | BPF_TESTMOD_JOB_DONE)
#define JOB_ABANDONED	(BPF_TESTMOD_JOB_PREPARED | BPF_TESTMOD_JOB_ABANDONED)

/* As the programs have them. */
#define JOB_ID_SLOW	2
#define JOB_ID_FAST	4
#define JOB_ID_THROW	6
#define EXEC_SLOW	0
#define EXEC_FAST	1

struct exec_args {
	__u32 idx;
};

static int run(struct bpf_program *prog)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts);
	int err;

	err = bpf_prog_test_run_opts(bpf_program__fd(prog), &opts);
	if (!ASSERT_OK(err, bpf_program__name(prog)))
		return -1;
	return opts.retval;
}

/* Run @prog for the thread of the queue @idx. */
static int run_exec(struct bpf_program *prog, __u32 idx)
{
	struct exec_args args = { .idx = idx };
	LIBBPF_OPTS(bpf_test_run_opts, opts,
		.ctx_in = &args,
		.ctx_size_in = sizeof(args),
	);
	int err;

	err = bpf_prog_test_run_opts(bpf_program__fd(prog), &opts);
	if (!ASSERT_OK(err, bpf_program__name(prog)))
		return -1;
	return opts.retval;
}

/* Start a job with @id. Returns what the member start() returned. */
static int run_job(struct computation_graph_kthread *skel, __u32 id)
{
	skel->bss->job_id = id;
	return run(skel->progs.run_job);
}

static int job_result(struct computation_graph_kthread *skel, __u32 id)
{
	skel->bss->job_id = id;
	return run(skel->progs.job_result);
}

/* Wait until no job is left. A thread serves the queue, and the test does not see when. */
static bool no_job_pending(struct computation_graph_kthread *skel)
{
	int i;

	for (i = 0; i < 500; i++) {
		if (!run(skel->progs.sync_jobs))
			return true;
		usleep(10000);
	}
	return false;
}

/*
 * A thread takes the job out of the queue "sys_slow" and calls the continuation, which
 * sleeps. The thread drops the second job, and the kernel destroys its frame. It calls the
 * third one again.
 */
static void test_slow(struct computation_graph_kthread *skel)
{
	__u64 slow = skel->bss->slow, finished = skel->bss->finished;
	__u64 dropped = skel->bss->dropped, destroyed = skel->bss->destroyed;

	skel->bss->taken = 0;
	if (!ASSERT_OK(run_exec(skel->progs.start_executor, EXEC_SLOW), "start_executor"))
		return;
	if (ASSERT_OK(run_job(skel, JOB_ID_SLOW), "run_job")) {
		ASSERT_TRUE(no_job_pending(skel), "pending");
		ASSERT_EQ(job_result(skel, JOB_ID_SLOW), JOB_SLEPT_DONE, "result");
		ASSERT_EQ(skel->bss->slow, slow + 1, "slow");
		/* The continuation ran in the thread, and not in the task of the test. */
		ASSERT_NEQ(skel->bss->tids[EXEC_SLOW], 0, "tid");
		ASSERT_NEQ(skel->bss->tids[EXEC_SLOW], sys_gettid(), "tid of the test");
		ASSERT_EQ(skel->bss->ran_tid[EXEC_SLOW], skel->bss->tids[EXEC_SLOW], "ran in");
	}
	if (ASSERT_OK(run_job(skel, JOB_ID_SLOW), "run_job")) {
		ASSERT_TRUE(no_job_pending(skel), "pending after drop");
		ASSERT_EQ(job_result(skel, JOB_ID_SLOW), JOB_ABANDONED, "result");
		ASSERT_EQ(skel->bss->dropped, dropped + 1, "dropped");
		ASSERT_EQ(skel->bss->destroyed, destroyed + 1, "destroyed");
		ASSERT_EQ(skel->bss->slow, slow + 1, "slow");
	}
	if (ASSERT_OK(run_job(skel, JOB_ID_SLOW), "run_job")) {
		ASSERT_TRUE(no_job_pending(skel), "pending");
		ASSERT_EQ(job_result(skel, JOB_ID_SLOW), JOB_SLEPT_DONE, "result");
		ASSERT_EQ(skel->bss->slow, slow + 2, "slow");
		ASSERT_EQ(skel->bss->finished, finished + 2, "finished");
	}
	/* The body returns 0 when it is asked to stop. */
	ASSERT_EQ(run_exec(skel->progs.stop_executor, EXEC_SLOW), 0, "stop_executor");
}

/* A thread takes the job out of the queue "sys" and calls it in a read section of RCU. */
static void test_fast(struct computation_graph_kthread *skel)
{
	__u64 fast = skel->bss->fast, destroyed = skel->bss->destroyed;

	if (!ASSERT_OK(run_exec(skel->progs.start_executor, EXEC_FAST), "start_executor"))
		return;
	if (ASSERT_OK(run_job(skel, JOB_ID_FAST), "run_job")) {
		ASSERT_TRUE(no_job_pending(skel), "pending");
		/* The continuation ended the job itself. The graph has no other end there. */
		ASSERT_EQ(job_result(skel, JOB_ID_FAST), JOB_ABANDONED, "result");
		ASSERT_EQ(skel->bss->fast, fast + 1, "fast");
		ASSERT_EQ(skel->bss->destroyed, destroyed, "destroyed");
		ASSERT_NEQ(skel->bss->tids[EXEC_FAST], 0, "tid");
		ASSERT_EQ(skel->bss->ran_tid[EXEC_FAST], skel->bss->tids[EXEC_FAST], "ran in");
	}
	ASSERT_EQ(run_exec(skel->progs.stop_executor, EXEC_FAST), 0, "stop_executor");
}

/* A job waits in its queue while no thread serves it. A thread that starts later takes it. */
static void test_waits(struct computation_graph_kthread *skel)
{
	__u64 slow = skel->bss->slow;

	skel->bss->taken = 0;
	if (!ASSERT_OK(run_job(skel, JOB_ID_SLOW), "run_job"))
		return;
	ASSERT_EQ(run(skel->progs.sync_jobs), 1, "pending");
	ASSERT_EQ(job_result(skel, JOB_ID_SLOW), 0, "result");
	if (!ASSERT_OK(run_exec(skel->progs.start_executor, EXEC_SLOW), "start_executor")) {
		run(skel->progs.flush_jobs);
		return;
	}
	ASSERT_TRUE(no_job_pending(skel), "pending after start");
	ASSERT_EQ(job_result(skel, JOB_ID_SLOW), JOB_SLEPT_DONE, "result");
	ASSERT_EQ(skel->bss->slow, slow + 1, "slow");
	ASSERT_EQ(run_exec(skel->progs.stop_executor, EXEC_SLOW), 0, "stop_executor");
}

/*
 * A continuation throws after it has slept. Its landing pad ends the job with the end of its
 * node. The thread that called it is unwound too: its body ends as a cancelled program does,
 * and the thread with it. A new thread serves the queue after that.
 */
static void test_throw(struct computation_graph_kthread *skel)
{
	__u64 slow = skel->bss->slow, finished = skel->bss->finished;

	skel->bss->taken = 0;
	if (!ASSERT_OK(run_exec(skel->progs.start_executor, EXEC_SLOW), "start_executor"))
		return;
	if (ASSERT_OK(run_job(skel, JOB_ID_THROW), "run_job")) {
		ASSERT_TRUE(no_job_pending(skel), "pending");
		ASSERT_EQ(job_result(skel, JOB_ID_THROW), JOB_SLEPT_DONE, "result");
		ASSERT_EQ(skel->bss->slow, slow + 1, "slow");
		ASSERT_EQ(skel->bss->finished, finished, "finished");
	}
	ASSERT_EQ(run_exec(skel->progs.stop_executor, EXEC_SLOW), -ECANCELED, "stop_executor");

	skel->bss->taken = 0;
	if (!ASSERT_OK(run_exec(skel->progs.start_executor, EXEC_SLOW), "start_executor again"))
		return;
	if (ASSERT_OK(run_job(skel, JOB_ID_SLOW), "run_job")) {
		ASSERT_TRUE(no_job_pending(skel), "pending");
		ASSERT_EQ(job_result(skel, JOB_ID_SLOW), JOB_SLEPT_DONE, "result");
		ASSERT_EQ(skel->bss->finished, finished + 1, "finished");
	}
	ASSERT_EQ(run_exec(skel->progs.stop_executor, EXEC_SLOW), 0, "stop_executor");
}

/*
 * The threads still wait for work when the test ends. The struct_ops goes away first, and
 * the release of the program that created the threads stops them.
 */
static void test_release(struct computation_graph_kthread *skel)
{
	ASSERT_OK(run_exec(skel->progs.start_executor, EXEC_SLOW), "start_executor slow");
	ASSERT_OK(run_exec(skel->progs.start_executor, EXEC_FAST), "start_executor fast");
	if (ASSERT_OK(run_job(skel, JOB_ID_FAST), "run_job"))
		ASSERT_TRUE(no_job_pending(skel), "pending");
}

void serial_test_computation_graph_kthread(void)
{
	struct computation_graph_kthread *skel;
	struct bpf_program *exec;
	struct bpf_link *link = NULL;

	skel = computation_graph_kthread__open();
	if (!ASSERT_OK_PTR(skel, "open"))
		return;
	/*
	 * The body of a thread calls the frames of start(), so the program that creates the
	 * threads is bound to start(), and loaded after it.
	 */
	exec = skel->progs.start_executor;
	if (!ASSERT_OK(bpf_program__set_load_strategy(exec, BPF_PROG_LOAD_STRATEGY_MANUAL),
		       "set_load_strategy"))
		goto out;
	if (!ASSERT_OK(computation_graph_kthread__load(skel), "load"))
		goto out;
	if (!ASSERT_OK(bpf_program__set_coro_prog_fd(exec, bpf_program__fd(skel->progs.job_start)),
		       "set_coro_prog_fd") ||
	    !ASSERT_OK(bpf_program__load(exec), "load start_executor"))
		goto out;
	link = bpf_map__attach_struct_ops(skel->maps.job_ops);
	if (!ASSERT_OK_PTR(link, "attach"))
		goto out;
	if (test__start_subtest("slow"))
		test_slow(skel);
	if (test__start_subtest("fast"))
		test_fast(skel);
	if (test__start_subtest("waits"))
		test_waits(skel);
	if (test__start_subtest("throw"))
		test_throw(skel);
	if (test__start_subtest("release"))
		test_release(skel);
out:
	bpf_link__destroy(link);
	computation_graph_kthread__destroy(skel);
}
