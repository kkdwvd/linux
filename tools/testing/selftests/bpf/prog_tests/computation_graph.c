// SPDX-License-Identifier: GPL-2.0
/*
 * Computation graphs: a path of bpf_testmod that a struct_ops program follows from its entry
 * to its ends, through a queue that the kernel resumes, queues that programs resume, and
 * a queue of the program's own. See progs/computation_graph.c and
 * test_kmods/bpf_testmod_graph.c.
 */
#include <test_progs.h>
#include "computation_graph.skel.h"
#include "../test_kmods/bpf_testmod.h"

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
static int run_job(struct computation_graph *skel, __u32 id)
{
	skel->bss->job_id = id;
	return run(skel->progs.run_job);
}

static int job_result(struct computation_graph *skel, __u32 id)
{
	skel->bss->job_id = id;
	return run(skel->progs.job_result);
}

/* The job goes through both queues and is done. */
static void test_whole_path(struct computation_graph *skel)
{
	if (!ASSERT_OK(run_job(skel, 0), "run_job"))
		return;
	ASSERT_EQ(run(skel->progs.sync_jobs), 0, "pending");
	ASSERT_EQ(job_result(skel, 0), BPF_TESTMOD_JOB_PREPARED | BPF_TESTMOD_JOB_DONE, "result");
	ASSERT_EQ(skel->bss->later, 1, "later");
	ASSERT_EQ(skel->bss->served, 1, "served");
	ASSERT_EQ(skel->bss->destroyed, 0, "destroyed");
}

/* The operation declines, and the program ends the job where it is. */
static void test_declined(struct computation_graph *skel)
{
	if (!ASSERT_OK(run_job(skel, 1), "run_job"))
		return;
	ASSERT_EQ(run(skel->progs.sync_jobs), 0, "pending");
	ASSERT_EQ(job_result(skel, 1), BPF_TESTMOD_JOB_ABANDONED, "result");
	ASSERT_EQ(skel->bss->declined, 1, "declined");
}

/* The kernel takes a job back that waits in a queue: the destroy function ends it. */
static void test_take_back(struct computation_graph *skel)
{
	__u64 destroyed = skel->bss->destroyed;

	run(skel->progs.hold_jobs);
	if (!ASSERT_OK(run_job(skel, 4), "run_job"))
		goto out;
	ASSERT_EQ(run(skel->progs.sync_jobs), 1, "pending");
	ASSERT_EQ(run(skel->progs.flush_jobs), 0, "pending after flush");
	ASSERT_EQ(job_result(skel, 4), BPF_TESTMOD_JOB_PREPARED | BPF_TESTMOD_JOB_ABANDONED,
		  "result");
	ASSERT_EQ(skel->bss->destroyed, destroyed + 1, "destroyed");
out:
	run(skel->progs.release_jobs);
}

/* The program that serves a queue drops a continuation: the kernel destroys the frame. */
static void test_drop(struct computation_graph *skel)
{
	__u64 destroyed = skel->bss->destroyed;

	skel->bss->drop_served = true;
	if (!ASSERT_OK(run_job(skel, 6), "run_job"))
		goto out;
	ASSERT_EQ(run(skel->progs.sync_jobs), 0, "pending");
	ASSERT_EQ(job_result(skel, 6), BPF_TESTMOD_JOB_PREPARED | BPF_TESTMOD_JOB_ABANDONED,
		  "result");
	ASSERT_EQ(skel->bss->dropped, 1, "dropped");
	ASSERT_EQ(skel->bss->destroyed, destroyed + 1, "destroyed");
out:
	skel->bss->drop_served = false;
}

/*
 * A program throws while it holds a job, in start(), in a continuation that the module
 * resumes and in one that serve() calls. The landing pad ends the job with a kfunc of the
 * graph.
 */
static void test_unwind(struct computation_graph *skel)
{
	__u64 destroyed = skel->bss->destroyed, finished;

	run_job(skel, 10);
	ASSERT_EQ(run(skel->progs.sync_jobs), 0, "pending");
	ASSERT_EQ(job_result(skel, 10), BPF_TESTMOD_JOB_PREPARED | BPF_TESTMOD_JOB_ABANDONED,
		  "result");
	if (!ASSERT_OK(run_job(skel, 12), "run_job"))
		return;
	ASSERT_EQ(run(skel->progs.sync_jobs), 0, "pending");
	ASSERT_EQ(job_result(skel, 12), BPF_TESTMOD_JOB_PREPARED | BPF_TESTMOD_JOB_ABANDONED,
		  "result");
	ASSERT_EQ(skel->bss->destroyed, destroyed, "destroyed");

	/* serve() is unwound with a continuation: the pad drops it, and the kernel destroys it. */
	skel->bss->throw_served = true;
	if (ASSERT_OK(run_job(skel, 14), "run_job")) {
		ASSERT_EQ(run(skel->progs.sync_jobs), 0, "pending");
		ASSERT_EQ(job_result(skel, 14),
			  BPF_TESTMOD_JOB_PREPARED | BPF_TESTMOD_JOB_ABANDONED, "result");
		ASSERT_EQ(skel->bss->destroyed, destroyed + 1, "destroyed");
	}
	skel->bss->throw_served = false;

	/*
	 * A continuation that serve() called is unwound at "served", in a task. The graph has
	 * an end for that node that does not abandon the job, and the pad prefers it.
	 */
	finished = skel->bss->finished;
	if (ASSERT_OK(run_job(skel, 16), "run_job")) {
		ASSERT_EQ(run(skel->progs.sync_jobs), 0, "pending");
		ASSERT_EQ(job_result(skel, 16), BPF_TESTMOD_JOB_PREPARED | BPF_TESTMOD_JOB_DONE,
			  "result");
		ASSERT_EQ(skel->bss->finished, finished, "finished");
	}
}

/* Wait until no job is left. A dropped frame is destroyed a little later. */
static bool no_job_pending(struct computation_graph *skel)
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
 * A job goes to the queue that syscall programs resume. Only a program that is bound to
 * the program of the frame gets it. The continuation parks the job in a map, and a syscall
 * program resumes it from there, or drops it.
 */
static void test_park(struct computation_graph *skel)
{
	__u64 destroyed = skel->bss->destroyed;

	if (!ASSERT_OK(run_job(skel, 18), "run_job"))
		return;
	ASSERT_EQ(run(skel->progs.take_job_unbound), 1, "take_job_unbound");
	ASSERT_EQ(skel->bss->sent, 0, "sent");
	ASSERT_EQ(run(skel->progs.take_job), 0, "take_job");
	ASSERT_EQ(skel->bss->sent, 1, "sent");
	/* The job is parked: nothing in the kernel resumes it. */
	ASSERT_EQ(run(skel->progs.sync_jobs), 1, "pending");
	ASSERT_EQ(run(skel->progs.take_job), 1, "take_job again");
	ASSERT_EQ(run(skel->progs.resume_kept), 0, "resume_kept");
	ASSERT_EQ(run(skel->progs.sync_jobs), 0, "pending");
	ASSERT_EQ(job_result(skel, 18), BPF_TESTMOD_JOB_PREPARED | BPF_TESTMOD_JOB_ABANDONED,
		  "result");
	ASSERT_EQ(skel->bss->kept_resumed, 1, "kept_resumed");
	ASSERT_EQ(skel->bss->destroyed, destroyed, "destroyed");

	/* The program drops the parked job: the destroy function of the frame ends it. */
	if (!ASSERT_OK(run_job(skel, 18), "run_job") ||
	    !ASSERT_EQ(run(skel->progs.take_job), 0, "take_job"))
		return;
	ASSERT_EQ(run(skel->progs.drop_kept), 0, "drop_kept");
	ASSERT_TRUE(no_job_pending(skel), "pending after drop");
	ASSERT_EQ(job_result(skel, 18), BPF_TESTMOD_JOB_PREPARED | BPF_TESTMOD_JOB_ABANDONED,
		  "result");
	ASSERT_EQ(skel->bss->kept_resumed, 1, "kept_resumed");
	ASSERT_EQ(skel->bss->destroyed, destroyed + 1, "destroyed");

	/* The kernel takes a job back that waits for a syscall program. */
	if (!ASSERT_OK(run_job(skel, 18), "run_job"))
		return;
	ASSERT_EQ(run(skel->progs.flush_jobs), 0, "pending after flush");
	ASSERT_EQ(run(skel->progs.take_job), 1, "take_job after flush");
	ASSERT_EQ(skel->bss->destroyed, destroyed + 2, "destroyed");
}

/* The struct_ops goes away while a job waits: the kernel takes the job back first. */
static void test_unreg(struct computation_graph *skel, struct bpf_link **link)
{
	__u64 destroyed = skel->bss->destroyed;

	run(skel->progs.hold_jobs);
	if (!ASSERT_OK(run_job(skel, 8), "run_job"))
		goto out;
	ASSERT_EQ(run(skel->progs.sync_jobs), 1, "pending");
	bpf_link__destroy(*link);
	*link = NULL;
	ASSERT_EQ(run(skel->progs.sync_jobs), 0, "pending after unreg");
	ASSERT_EQ(job_result(skel, 8), BPF_TESTMOD_JOB_PREPARED | BPF_TESTMOD_JOB_ABANDONED,
		  "result");
	ASSERT_EQ(skel->bss->destroyed, destroyed + 1, "destroyed");
out:
	run(skel->progs.release_jobs);
}

void test_computation_graph(void)
{
	static const char * const bound_names[] = { "take_job", "resume_kept", "drop_kept" };
	struct bpf_program *bound[ARRAY_SIZE(bound_names)];
	struct bpf_link *link = NULL;
	struct computation_graph *skel;
	int i;

	skel = computation_graph__open();
	if (!ASSERT_OK_PTR(skel, "open"))
		return;
	/*
	 * The programs that call the frames of start(), or take them out of its map, are
	 * bound to it, so they are loaded after it.
	 */
	for (i = 0; i < ARRAY_SIZE(bound); i++) {
		bound[i] = bpf_object__find_program_by_name(skel->obj, bound_names[i]);
		if (!ASSERT_OK_PTR(bound[i], bound_names[i]) ||
		    !ASSERT_OK(bpf_program__set_load_strategy(bound[i],
							      BPF_PROG_LOAD_STRATEGY_MANUAL),
			       "set_load_strategy"))
			goto out;
	}
	if (!ASSERT_OK(computation_graph__load(skel), "load"))
		goto out;
	for (i = 0; i < ARRAY_SIZE(bound); i++)
		if (!ASSERT_OK(load_bound(bound[i], skel->progs.job_start), bound_names[i]))
			goto out;
	link = bpf_map__attach_struct_ops(skel->maps.job_ops);
	if (!ASSERT_OK_PTR(link, "attach"))
		goto out;
	if (test__start_subtest("whole_path"))
		test_whole_path(skel);
	if (test__start_subtest("declined"))
		test_declined(skel);
	if (test__start_subtest("take_back"))
		test_take_back(skel);
	if (test__start_subtest("drop"))
		test_drop(skel);
	if (test__start_subtest("unwind"))
		test_unwind(skel);
	if (test__start_subtest("park"))
		test_park(skel);
	if (test__start_subtest("unreg"))
		test_unreg(skel, &link);
out:
	bpf_link__destroy(link);
	computation_graph__destroy(skel);
}
