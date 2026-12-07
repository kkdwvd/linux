// SPDX-License-Identifier: GPL-2.0
/*
 * Computation graphs: a path of bpf_testmod that a struct_ops program follows from its entry
 * to its ends, through a queue that the kernel resumes, queues that programs resume, and
 * a queue of the program's own. A syscall program opens an invocation of its own, and gets
 * bottom halves off from a region of bpf_local_bh_disable(). See progs/computation_graph.c
 * and test_kmods/bpf_testmod_graph.c.
 */
#include <test_progs.h>
#include "cap_helpers.h"
#include "computation_graph.skel.h"
#include "computation_graph_tail.skel.h"
#include "computation_graph_tail_ext.skel.h"
#include "computation_graph_cap.skel.h"
#include "computation_graph_cap_ext.skel.h"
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
	ASSERT_EQ(run(skel->progs.take_job_stranger), 1, "take_job_stranger");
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

/* Load @prog bound to the members start() and start_other(), whose frames it calls. */
static int load_bound_both(struct computation_graph *skel, struct bpf_program *prog)
{
	int fds[] = {
		bpf_program__fd(skel->progs.job_start),
		bpf_program__fd(skel->progs.job_start_other),
	};
	int err;

	err = bpf_program__set_coro_prog_fds(prog, fds, ARRAY_SIZE(fds));
	return err ?: bpf_program__load(prog);
}

static int run_job_other(struct computation_graph *skel, __u32 id)
{
	skel->bss->job_id = id;
	return run(skel->progs.run_job_other);
}

/*
 * Two programs send jobs to the queue that syscall programs resume. A program gets the
 * frames of the programs that it is bound to, and no other: one that is bound to both
 * members resumes the jobs of both.
 */
static void test_several(struct computation_graph *skel)
{
	__u64 sent = skel->bss->sent, sent_other = skel->bss->sent_other;

	/* The job of start_other() is first in the queue, and the one of start() is behind it. */
	if (!ASSERT_OK(run_job_other(skel, 20), "run_job_other") ||
	    !ASSERT_OK(run_job(skel, 18), "run_job"))
		return;
	ASSERT_EQ(run(skel->progs.take_job_stranger), 1, "take_job_stranger");
	/* take_job is bound to start(): the queue skips the frame of start_other() for it. */
	ASSERT_EQ(run(skel->progs.take_job), 0, "take_job");
	ASSERT_EQ(skel->bss->sent, sent + 1, "sent");
	ASSERT_EQ(run(skel->progs.take_job), 1, "take_job again");
	ASSERT_EQ(skel->bss->sent_other, sent_other, "sent_other");
	ASSERT_EQ(run(skel->progs.resume_kept), 0, "resume_kept");
	ASSERT_EQ(run(skel->progs.sync_jobs), 1, "pending");
	/* take_jobs is bound to both. One job is left for it. */
	ASSERT_EQ(run(skel->progs.take_jobs), 1, "take_jobs");
	ASSERT_EQ(skel->bss->sent_other, sent_other + 1, "sent_other");
	ASSERT_EQ(run(skel->progs.sync_jobs), 0, "pending");
	ASSERT_EQ(job_result(skel, 20), BPF_TESTMOD_JOB_PREPARED | BPF_TESTMOD_JOB_ABANDONED,
		  "result");

	/* It takes a job of each program out of the queue and calls both. */
	if (!ASSERT_OK(run_job(skel, 18), "run_job") ||
	    !ASSERT_OK(run_job_other(skel, 20), "run_job_other"))
		return;
	ASSERT_EQ(run(skel->progs.take_jobs), 2, "take_jobs, two programs");
	ASSERT_EQ(skel->bss->sent, sent + 2, "sent");
	ASSERT_EQ(skel->bss->sent_other, sent_other + 2, "sent_other");
	ASSERT_EQ(job_result(skel, 20), BPF_TESTMOD_JOB_PREPARED | BPF_TESTMOD_JOB_ABANDONED,
		  "result");
	/* The job of start() parked itself in the map of its program. */
	ASSERT_EQ(run(skel->progs.resume_kept), 0, "resume_kept");
	ASSERT_EQ(run(skel->progs.sync_jobs), 0, "pending");
}

/*
 * The queue "sys" names syscall programs. A program of another type is rejected where it
 * takes a continuation out, also when it is bound to the programs of the frames.
 */
static void test_wrong_type(struct computation_graph *skel)
{
	static char log_buf[64 * 1024];
	struct bpf_program *prog = skel->progs.take_job_tc;

	if (!ASSERT_OK(bpf_program__set_log_buf(prog, log_buf, sizeof(log_buf)), "set_log_buf"))
		return;
	if (ASSERT_ERR(load_bound_both(skel, prog), "take_job_tc"))
		ASSERT_HAS_SUBSTR(log_buf, "queue sys is resumed by programs of another type",
				  "log");
}

/* Load a program that does nothing, bound to @cnt programs, or to @fd if @cnt is 0. */
static int load_trivial(int fd, const int *fds, __u32 cnt)
{
	struct bpf_insn insns[] = {
		BPF_MOV64_IMM(BPF_REG_0, 0),
		BPF_EXIT_INSN(),
	};
	LIBBPF_OPTS(bpf_prog_load_opts, opts,
		    .coro_prog_fd = fd,
		    .coro_prog_fds = fds,
		    .coro_prog_cnt = cnt);

	return bpf_prog_load(BPF_PROG_TYPE_SOCKET_FILTER, NULL, "GPL", insns, ARRAY_SIZE(insns),
			     &opts);
}

/* What BPF_PROG_LOAD takes as the programs to bind to: up to 8, each of them once. */
static void test_bind(void)
{
	int fds[9], two[2], bound, fd, i;

	for (i = 0; i < ARRAY_SIZE(fds); i++)
		fds[i] = -1;
	for (i = 0; i < ARRAY_SIZE(fds); i++) {
		fds[i] = load_trivial(0, NULL, 0);
		if (!ASSERT_GE(fds[i], 0, "load"))
			goto out;
	}
	bound = load_trivial(0, fds, 8);
	if (!ASSERT_GE(bound, 0, "eight programs"))
		goto out;
	fd = load_trivial(0, fds, 9);
	if (!ASSERT_EQ(fd, -E2BIG, "a ninth program"))
		close(fd);
	/* One form or the other. */
	fd = load_trivial(fds[0], fds + 1, 1);
	if (!ASSERT_EQ(fd, -EINVAL, "both forms"))
		close(fd);
	fd = load_trivial(0, NULL, 1);
	if (!ASSERT_EQ(fd, -EINVAL, "a count without file descriptors"))
		close(fd);
	fd = load_trivial(0, fds, 0);
	if (!ASSERT_EQ(fd, -EINVAL, "file descriptors without a count"))
		close(fd);
	two[0] = fds[0];
	two[1] = fds[0];
	fd = load_trivial(0, two, 2);
	if (!ASSERT_EQ(fd, -EINVAL, "a program twice"))
		close(fd);
	/* A program is bound to programs that are bound to none. */
	two[1] = bound;
	fd = load_trivial(0, two, 2);
	if (!ASSERT_EQ(fd, -EINVAL, "bound to a bound program"))
		close(fd);
	two[1] = -1;
	fd = load_trivial(0, two, 2);
	if (!ASSERT_EQ(fd, -EBADF, "no file descriptor"))
		close(fd);
	close(bound);
out:
	for (i = 0; i < ARRAY_SIZE(fds); i++)
		if (fds[i] >= 0)
			close(fds[i]);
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

/* Open a job with @id in a syscall program, which suspends it into "worker" at @level. */
static int open_job(struct computation_graph *skel, __u32 id, __u32 level)
{
	skel->bss->job_id = id;
	skel->bss->work_level = level;
	return run(skel->progs.open_job);
}

/*
 * A syscall program is no member of the struct_ops. It opens a job and suspends it, the
 * worker of the module resumes it, and the continuation ends it.
 */
static void test_open(struct computation_graph *skel)
{
	__u64 worked = skel->bss->worked, destroyed = skel->bss->destroyed, finished;

	if (!ASSERT_OK(open_job(skel, 30, 0), "open_job"))
		return;
	ASSERT_EQ(run(skel->progs.sync_jobs), 0, "pending");
	ASSERT_EQ(job_result(skel, 30), BPF_TESTMOD_JOB_PREPARED | BPF_TESTMOD_JOB_DONE, "result");
	ASSERT_EQ(skel->bss->worked, worked + 1, "worked");

	/* The module has no job with this id: the kfunc returns NULL. */
	ASSERT_EQ(open_job(skel, 32, 0), 1, "open_job without id");
	ASSERT_EQ(run(skel->progs.sync_jobs), 0, "pending");

	/* The program throws with the job that it opened: the landing pad ends it at "ready". */
	open_job(skel, 10, 0);
	ASSERT_EQ(run(skel->progs.sync_jobs), 0, "pending");
	ASSERT_EQ(job_result(skel, 10), BPF_TESTMOD_JOB_PREPARED | BPF_TESTMOD_JOB_ABANDONED,
		  "result");

	/*
	 * The program throws before it has checked the pointer. The pad tests it: it ends the
	 * job if there is one, and does nothing if the kfunc returned NULL.
	 */
	skel->bss->throw_unchecked = true;
	open_job(skel, 26, 0);
	ASSERT_EQ(run(skel->progs.sync_jobs), 0, "pending");
	ASSERT_EQ(job_result(skel, 26), BPF_TESTMOD_JOB_PREPARED | BPF_TESTMOD_JOB_ABANDONED,
		  "result");
	open_job(skel, 32, 0);
	ASSERT_EQ(run(skel->progs.sync_jobs), 0, "pending");
	skel->bss->throw_unchecked = false;

	/*
	 * The continuation is unwound at "worked", in a task. The graph has an end for that
	 * node that does not abandon the job, and the pad prefers it.
	 */
	finished = skel->bss->finished;
	if (ASSERT_OK(open_job(skel, 20, 0), "open_job")) {
		ASSERT_EQ(run(skel->progs.sync_jobs), 0, "pending");
		ASSERT_EQ(job_result(skel, 20), BPF_TESTMOD_JOB_PREPARED | BPF_TESTMOD_JOB_DONE,
			  "result");
		ASSERT_EQ(skel->bss->finished, finished, "finished");
	}

	/* The kernel takes back an opened job that waits: the destroy function ends it. */
	run(skel->progs.hold_jobs);
	if (ASSERT_OK(open_job(skel, 24, 0), "open_job")) {
		ASSERT_EQ(run(skel->progs.sync_jobs), 1, "pending");
		ASSERT_EQ(run(skel->progs.flush_jobs), 0, "pending after flush");
		ASSERT_EQ(job_result(skel, 24),
			  BPF_TESTMOD_JOB_PREPARED | BPF_TESTMOD_JOB_ABANDONED, "result");
		ASSERT_EQ(skel->bss->destroyed, destroyed + 1, "destroyed");
	}
	run(skel->progs.release_jobs);
}

/*
 * The member start() suspends a job into the queue "worker". The queue states the type of
 * a syscall program, so the continuation calls a helper that a member does not have.
 */
static void test_queue_type(struct computation_graph *skel, struct bpf_link **link)
{
	__u64 worked = skel->bss->worked;

	/* The subtest "unreg" took the struct_ops away. */
	if (!*link)
		*link = bpf_map__attach_struct_ops(skel->maps.job_ops);
	if (!ASSERT_OK_PTR(*link, "attach"))
		return;
	skel->bss->work_level = 0;
	if (!ASSERT_OK(run_job(skel, 22), "run_job"))
		return;
	ASSERT_EQ(run(skel->progs.sync_jobs), 0, "pending");
	ASSERT_EQ(job_result(skel, 22), BPF_TESTMOD_JOB_PREPARED | BPF_TESTMOD_JOB_DONE, "result");
	ASSERT_EQ(skel->bss->worked, worked + 1, "worked");
}

/*
 * The queue "worker" has two levels. The worker resumes the jobs of level 0 first, and the
 * jobs of one level in the order in which they came. The module takes back a job whose
 * level the queue does not have.
 */
static void test_levels(struct computation_graph *skel)
{
	__u64 worked = skel->bss->worked, destroyed = skel->bss->destroyed;
	int i;

	run(skel->progs.hold_jobs);
	skel->bss->worked_ids = 0;
	if (!ASSERT_OK(open_job(skel, 24, 1), "open_job") ||
	    !ASSERT_OK(open_job(skel, 26, 0), "open_job") ||
	    !ASSERT_OK(open_job(skel, 28, 1), "open_job") ||
	    !ASSERT_OK(open_job(skel, 30, 0), "open_job") ||
	    !ASSERT_OK(open_job(skel, 22, 2), "open_job")) {
		run(skel->progs.flush_jobs);
		run(skel->progs.release_jobs);
		return;
	}
	ASSERT_EQ(run(skel->progs.sync_jobs), 4, "pending");
	ASSERT_EQ(job_result(skel, 22), BPF_TESTMOD_JOB_PREPARED | BPF_TESTMOD_JOB_ABANDONED,
		  "result");
	ASSERT_EQ(skel->bss->destroyed, destroyed + 1, "destroyed");
	run(skel->progs.release_jobs);
	ASSERT_EQ(run(skel->progs.sync_jobs), 0, "pending");
	ASSERT_EQ(skel->bss->worked, worked + 4, "worked");
	ASSERT_EQ(skel->bss->worked_ids, 26 << 24 | 30 << 16 | 24 << 8 | 28, "order");

	/* The queue has room for 16 jobs, on both levels together: the 17th is taken back. */
	run(skel->progs.hold_jobs);
	destroyed = skel->bss->destroyed;
	for (i = 0; i < 17; i++)
		if (!ASSERT_OK(open_job(skel, 24, i & 1), "open_job"))
			break;
	ASSERT_EQ(run(skel->progs.sync_jobs), 16, "pending");
	ASSERT_EQ(skel->bss->destroyed, destroyed + 1, "destroyed");
	ASSERT_EQ(run(skel->progs.flush_jobs), 0, "pending after flush");
	ASSERT_EQ(skel->bss->destroyed, destroyed + 17, "destroyed");
	run(skel->progs.release_jobs);
}

/*
 * A syscall program runs in a task. Inside a region of bpf_local_bh_disable() it also has
 * bottom halves off, for an edge that needs them off and for a queue that states them off.
 */
static void test_region(struct computation_graph *skel)
{
	__u64 done = skel->bss->turns_done, destroyed = skel->bss->turns_destroyed;

	/* The two pin edges need bottom halves off. */
	if (ASSERT_OK(run(skel->progs.pin_job), "pin_job"))
		ASSERT_EQ(job_result(skel, 2),
			  BPF_TESTMOD_JOB_PREPARED | BPF_TESTMOD_JOB_WAS_PINNED |
			  BPF_TESTMOD_JOB_ABANDONED, "result");
	ASSERT_EQ(run(skel->progs.sync_jobs), 0, "pending");

	/*
	 * The queue "round" states bottom halves off. The program calls the continuation
	 * inside a region, and the continuation ends the turn there.
	 */
	ASSERT_EQ(run(skel->progs.take_turn), 1, "take_turn");
	ASSERT_EQ(run(skel->progs.turn_result), BPF_TESTMOD_TURN_DONE | BPF_TESTMOD_TURN_BH_OFF,
		  "result");
	ASSERT_EQ(skel->bss->turns_done, done + 1, "done");

	/* The kernel takes back a turn that waits: the module destroys it in softirq context. */
	skel->bss->leave_turn = true;
	ASSERT_EQ(run(skel->progs.take_turn), 0, "take_turn and leave it");
	skel->bss->leave_turn = false;
	ASSERT_EQ(run(skel->progs.turn_result), -EBUSY, "result of a turn that waits");
	run(skel->progs.flush_jobs);
	ASSERT_EQ(run(skel->progs.turn_result),
		  BPF_TESTMOD_TURN_ABANDONED | BPF_TESTMOD_TURN_BH_OFF, "result");
	ASSERT_EQ(skel->bss->turns_done, done + 1, "done");
	ASSERT_EQ(skel->bss->turns_destroyed, destroyed + 1, "destroyed");
}

/*
 * Load the extension program with a tail call for global_moves_packet() of @target. If
 * @msg is set, the load fails with it in the log.
 */
static struct computation_graph_tail_ext *load_tail_ext(struct bpf_program *target,
							const char *msg)
{
	struct computation_graph_tail_ext *ext = computation_graph_tail_ext__open();
	static char log[4096];
	int err;

	if (!ASSERT_OK_PTR(ext, "open the extension"))
		return NULL;
	log[0] = '\0';
	bpf_program__set_log_buf(ext->progs.ext_tail_calls, log, sizeof(log));
	if (!ASSERT_OK(bpf_program__set_attach_target(ext->progs.ext_tail_calls,
						      bpf_program__fd(target),
						      "global_moves_packet"), "set_attach_target"))
		goto err;
	err = computation_graph_tail_ext__load(ext);
	if (!msg) {
		if (ASSERT_OK(err, "load the extension"))
			return ext;
		fprintf(stderr, "%s\n", log);
	} else if (ASSERT_ERR(err, "load the extension")) {
		ASSERT_HAS_SUBSTR(log, msg, "log");
	}
err:
	computation_graph_tail_ext__destroy(ext);
	return NULL;
}

/*
 * A program of a computation graph makes no tail call, see
 * progs/verifier_computation_graph.c. The target of a tail call is verified with the
 * context of its own entry and runs in place of its caller, so no program array takes such
 * a program either. An extension program is code of the program that it extends: one with a
 * tail call is not loaded for such a program, and it does not attach to one when it was
 * loaded for another program.
 */
static void test_tail_calls(void)
{
	struct computation_graph_tail *skel = computation_graph_tail__open_and_load();
	struct computation_graph_tail_ext *ext;
	struct bpf_program *plain, *with_frame;
	char data[64] = {};
	LIBBPF_OPTS(bpf_test_run_opts, opts,
		    .data_in = data,
		    .data_size_in = sizeof(data),
		    .repeat = 1);
	struct bpf_link *link;
	__u32 key = 0, fd;
	int map;

	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		return;
	plain = skel->progs.xdp_plain;
	with_frame = skel->progs.xdp_with_frame;

	map = bpf_map_create(BPF_MAP_TYPE_PROG_ARRAY, "jmp", sizeof(key), sizeof(fd), 1, NULL);
	if (!ASSERT_OK_FD(map, "bpf_map_create"))
		goto out;
	fd = bpf_program__fd(with_frame);
	ASSERT_EQ(bpf_map_update_elem(map, &key, &fd, 0), -EINVAL,
		  "a program with a coroutine frame");
	fd = bpf_program__fd(plain);
	ASSERT_OK(bpf_map_update_elem(map, &key, &fd, 0), "a program without one");
	/* A program that is in a program array takes no extension. */
	ASSERT_OK(bpf_map_delete_elem(map, &key), "bpf_map_delete_elem");
	close(map);

	load_tail_ext(with_frame,
		      "tail_calls are not allowed in a program of a computation graph: it extends such a program");
	ext = load_tail_ext(plain, NULL);
	if (!ext)
		goto out;
	link = bpf_program__attach_freplace(ext->progs.ext_tail_calls,
					    bpf_program__fd(with_frame), "global_moves_packet");
	if (!ASSERT_ERR_PTR(link, "attach to the program with a coroutine frame"))
		bpf_link__destroy(link);
	link = bpf_program__attach_freplace(ext->progs.ext_tail_calls, bpf_program__fd(plain),
					    "global_moves_packet");
	if (ASSERT_OK_PTR(link, "attach to the program without one")) {
		ASSERT_OK(bpf_prog_test_run_opts(bpf_program__fd(plain), &opts), "test_run");
		ASSERT_EQ(opts.retval, XDP_DROP, "the extension in place of the function");
		bpf_link__destroy(link);
	}
	computation_graph_tail_ext__destroy(ext);
out:
	computation_graph_tail__destroy(skel);
}

static char cap_log[16 * 1024];

/* Run @load without CAP_NET_ADMIN if @drop is set, and return what it returned. */
static int without_net_admin(bool drop, int (*load)(void *arg), void *arg)
{
	__u64 caps = 0;
	int err;

	if (drop && !ASSERT_OK(cap_disable_effective(1ULL << CAP_NET_ADMIN, &caps),
			       "drop CAP_NET_ADMIN"))
		return 0;
	err = load(arg);
	if (drop)
		ASSERT_OK(cap_enable_effective(caps, NULL), "restore CAP_NET_ADMIN");
	return err;
}

static int load_cap_skel(void *arg)
{
	return computation_graph_cap__load(arg);
}

/*
 * Load the program @name of progs/computation_graph_cap.c alone, bound to the program
 * @owner if that is a descriptor. If @msg is set, the loader has no CAP_NET_ADMIN, and the
 * load fails with -EPERM and @msg in the log.
 */
static struct computation_graph_cap *load_cap_prog(const char *name, int owner, bool drop,
						   const char *msg)
{
	struct computation_graph_cap *skel = computation_graph_cap__open();
	struct bpf_program *prog, *other;
	int err;

	if (!ASSERT_OK_PTR(skel, "open"))
		return NULL;
	prog = bpf_object__find_program_by_name(skel->obj, name);
	if (!ASSERT_OK_PTR(prog, name))
		goto err;
	bpf_object__for_each_program(other, skel->obj)
		bpf_program__set_autoload(other, other == prog);
	/* The member is loaded with its map. */
	bpf_map__set_autocreate(skel->maps.cap_ops, prog == skel->progs.cap_server);
	cap_log[0] = '\0';
	bpf_program__set_log_buf(prog, cap_log, sizeof(cap_log));
	if (owner > 0 && !ASSERT_OK(bpf_program__set_coro_prog_fd(prog, owner), "set_coro_prog_fd"))
		goto err;
	err = without_net_admin(drop, load_cap_skel, skel);
	if (!msg) {
		if (ASSERT_OK(err, name))
			return skel;
		fprintf(stderr, "%s\n", cap_log);
	} else if (ASSERT_EQ(err, -EPERM, name)) {
		ASSERT_HAS_SUBSTR(cap_log, msg, "log");
	}
err:
	computation_graph_cap__destroy(skel);
	return NULL;
}

static int load_cap_ext(void *arg)
{
	return computation_graph_cap_ext__load(arg);
}

/* Load the extension program for cap_global() of @target, like load_cap_prog(). */
static struct computation_graph_cap_ext *load_cap_ext_for(struct bpf_program *target, bool drop,
							  const char *msg)
{
	struct computation_graph_cap_ext *ext = computation_graph_cap_ext__open();
	int err;

	if (!ASSERT_OK_PTR(ext, "open the extension"))
		return NULL;
	cap_log[0] = '\0';
	bpf_program__set_log_buf(ext->progs.cap_ext, cap_log, sizeof(cap_log));
	if (!ASSERT_OK(bpf_program__set_attach_target(ext->progs.cap_ext, bpf_program__fd(target),
						      "cap_global"), "set_attach_target"))
		goto err;
	err = without_net_admin(drop, load_cap_ext, ext);
	if (!msg) {
		if (ASSERT_OK(err, "load the extension"))
			return ext;
		fprintf(stderr, "%s\n", cap_log);
	} else if (ASSERT_EQ(err, -EPERM, "load the extension")) {
		ASSERT_HAS_SUBSTR(cap_log, msg, "log");
	}
err:
	computation_graph_cap_ext__destroy(ext);
	return NULL;
}

struct cap_attach {
	struct bpf_program *ext, *target;
	struct bpf_link *link;
};

static int attach_cap_ext(void *arg)
{
	struct cap_attach *a = arg;

	a->link = bpf_program__attach_freplace(a->ext, bpf_program__fd(a->target), "cap_global");
	return libbpf_get_error(a->link);
}

/*
 * The path "testmod_job" states CAP_NET_ADMIN. A program that takes part in the path is
 * loaded only by a task that has the capability: a server of the path, a program that calls
 * a kfunc of it, a program that is bound to one of these, and an extension of one. An
 * extension is asked again where it is attached to another program. A program that takes no
 * part is loaded without the capability.
 */
static void test_capability(void)
{
	struct computation_graph_cap *server, *opens = NULL, *none = NULL, *skel;
	struct computation_graph_cap_ext *ext;
	struct cap_attach attach = {};
	int owner;

	load_cap_prog("cap_server", 0, true,
		      "the program is an entry of path testmod_job, which needs capability 12");
	load_cap_prog("cap_opens", 0, true,
		      "the program calls a kfunc of path testmod_job, which needs capability 12");
	skel = load_cap_prog("cap_none", 0, true, NULL);
	computation_graph_cap__destroy(skel);

	server = load_cap_prog("cap_server", 0, false, NULL);
	if (!server)
		return;
	owner = bpf_program__fd(server->progs.cap_server);
	load_cap_prog("cap_bound", owner, true,
		      "the program is bound to a program of a path that needs capability 12");
	skel = load_cap_prog("cap_bound", owner, false, NULL);
	computation_graph_cap__destroy(skel);

	opens = load_cap_prog("cap_opens", 0, false, NULL);
	none = load_cap_prog("cap_none", 0, true, NULL);
	if (!opens || !none)
		goto out;
	load_cap_ext_for(opens->progs.cap_opens, true,
			 "Extension program needs capability 12, as a path of the original does");
	ext = load_cap_ext_for(opens->progs.cap_opens, false, NULL);
	computation_graph_cap_ext__destroy(ext);
	/* An extension that was loaded for a program of no path is attached to one of the path. */
	ext = load_cap_ext_for(none->progs.cap_none, true, NULL);
	if (!ext)
		goto out;
	attach.ext = ext->progs.cap_ext;
	attach.target = opens->progs.cap_opens;
	if (!ASSERT_EQ(without_net_admin(true, attach_cap_ext, &attach), -EPERM,
		       "attach without the capability"))
		bpf_link__destroy(attach.link);
	if (ASSERT_OK(without_net_admin(false, attach_cap_ext, &attach),
		      "attach with the capability"))
		bpf_link__destroy(attach.link);
	computation_graph_cap_ext__destroy(ext);
out:
	computation_graph_cap__destroy(none);
	computation_graph_cap__destroy(opens);
	computation_graph_cap__destroy(server);
}

/*
 * The path "testmod_job" lists bpf_testmod_job_flush(), a kfunc that takes no job. A program
 * that calls it takes part in the path: it is loaded only with the capability of the path,
 * and no program array takes it. A program that calls a kfunc of the module that the graph
 * does not have takes no part.
 */
static void test_listed_kfunc(void)
{
	struct computation_graph_cap *flushes, *counts;
	__u32 key = 0, fd;
	int map;

	load_cap_prog("cap_flushes", 0, true,
		      "the program calls a kfunc of path testmod_job, which needs capability 12");
	flushes = load_cap_prog("cap_flushes", 0, false, NULL);
	counts = load_cap_prog("cap_counts", 0, true, NULL);
	if (!flushes || !counts)
		goto out;
	map = bpf_map_create(BPF_MAP_TYPE_PROG_ARRAY, "jmp", sizeof(key), sizeof(fd), 1, NULL);
	if (!ASSERT_OK_FD(map, "bpf_map_create"))
		goto out;
	fd = bpf_program__fd(flushes->progs.cap_flushes);
	ASSERT_EQ(bpf_map_update_elem(map, &key, &fd, 0), -EINVAL,
		  "a program that calls the listed kfunc");
	fd = bpf_program__fd(counts->progs.cap_counts);
	ASSERT_OK(bpf_map_update_elem(map, &key, &fd, 0), "a program that calls another kfunc");
	close(map);
out:
	computation_graph_cap__destroy(counts);
	computation_graph_cap__destroy(flushes);
}

/*
 * The rules for the kfuncs that a graph lists, which the build checks too: a kfunc is listed
 * once, and it is no edge. Registration runs the same rules, and then looks at the kfunc: it
 * exists, it takes no invocation, and no other path has it. The module tries to register a
 * graph for each case, see enum bpf_testmod_graph_list. Two graphs break no rule and fail
 * later, because their kfunc belongs to the path "testmod_job": they show that the others
 * fail for what they list.
 */
static void test_kfunc_lists(struct computation_graph *skel)
{
	static const struct {
		enum bpf_testmod_graph_list how;
		int err;
		const char *what;
	} lists[] = {
		{ BPF_TESTMOD_LIST_TAKEN, -EEXIST, "a kfunc of another path" },
		{ BPF_TESTMOD_LIST_TWICE, -EINVAL, "a kfunc twice" },
		{ BPF_TESTMOD_LIST_ONLY_EDGE, -EEXIST, "an edge of another path" },
		{ BPF_TESTMOD_LIST_EDGE, -EINVAL, "a kfunc that is an edge" },
		{ BPF_TESTMOD_LIST_JOB, -EINVAL, "a kfunc that takes a job" },
		{ BPF_TESTMOD_LIST_MISSING, -ENOENT, "a function that does not exist" },
	};
	int i;

	for (i = 0; i < ARRAY_SIZE(lists); i++) {
		skel->bss->list_how = lists[i].how;
		ASSERT_EQ(run(skel->progs.graph_lists), lists[i].err, lists[i].what);
	}
}

/*
 * The rules for a spawn, which the build checks too. A spawn names the operation that opens
 * the children: its kfunc, or its nodes if only the kernel runs it. An invocation holds
 * what it lends before that operation or after it. Nothing else opens the child path: it
 * has no open kfunc, and no other spawn names it. The module tries to register a graph for
 * each case, see enum bpf_testmod_graph_spawn. The graphs that break a rule differ from one
 * that registers in their spawns alone.
 */
static void test_spawns(struct computation_graph *skel)
{
	static const struct {
		enum bpf_testmod_graph_spawn how;
		int ret;
		const char *what;
	} spawns[] = {
		{ BPF_TESTMOD_SPAWN_KFUNC, 1, "the kfunc of an operation" },
		{ BPF_TESTMOD_SPAWN_KERNEL, 1, "an operation of the kernel" },
		{ BPF_TESTMOD_SPAWN_JOIN, 1, "an operation that is the join too" },
		{ BPF_TESTMOD_SPAWN_NONE, -EINVAL, "nothing" },
		{ BPF_TESTMOD_SPAWN_MISSING, -EINVAL, "a kfunc that is no edge" },
		{ BPF_TESTMOD_SPAWN_END, -EINVAL, "an end" },
		{ BPF_TESTMOD_SPAWN_UNHELD, -EINVAL, "an operation without what it lends" },
		{ BPF_TESTMOD_SPAWN_OPEN, -EINVAL, "a child path with an open kfunc" },
		{ BPF_TESTMOD_SPAWN_TWICE, -EINVAL, "a child path twice" },
		{ BPF_TESTMOD_SPAWN_OTHER, -EINVAL, "a child path of another path" },
	};
	int i;

	for (i = 0; i < ARRAY_SIZE(spawns); i++) {
		skel->bss->spawn_how = spawns[i].how;
		ASSERT_EQ(run(skel->progs.graph_spawns), spawns[i].ret, spawns[i].what);
	}
}

/*
 * The rule for a member that gets no invocation, which the build checks too. Only an opener
 * states that its code runs inside the call that brought an invocation in: its entry is
 * marked, it gets no invocation, and its path has an open kfunc. The mark is for that member
 * alone: another member of the same path cannot state it without an invocation. The module
 * tries to register a graph for each case, see enum bpf_testmod_graph_opener. The first
 * breaks no rule and fails later, because its kfuncs and its member belong to the path
 * "testmod_job": it shows that the others fail for their entries.
 */
static void test_openers(struct computation_graph *skel)
{
	static const struct {
		enum bpf_testmod_graph_opener how;
		int err;
		const char *what;
	} openers[] = {
		{ BPF_TESTMOD_OPENER_MARKED, -EEXIST, "an opener of a path with an open" },
		{ BPF_TESTMOD_OPENER_OTHER, -EINVAL, "a member beside it that is not marked" },
		{ BPF_TESTMOD_OPENER_NO_OPEN, -EINVAL, "an opener of a path without an open" },
		{ BPF_TESTMOD_OPENER_NODE, -EINVAL, "an opener that gets an invocation" },
	};
	int i;

	for (i = 0; i < ARRAY_SIZE(openers); i++) {
		skel->bss->opener_how = openers[i].how;
		ASSERT_EQ(run(skel->progs.graph_openers), openers[i].err, openers[i].what);
	}
}

void test_computation_graph(void)
{
	struct bpf_link *link = NULL;
	struct computation_graph *skel;

	skel = computation_graph__open();
	if (!ASSERT_OK_PTR(skel, "open"))
		return;
	/*
	 * The programs that call the frames of start() and of start_other(), or take them out
	 * of the map of start(), name the members in their source: libbpf loads the members
	 * first and binds. This one does not load, and the test binds it by hand.
	 */
	if (!ASSERT_OK(bpf_program__set_load_strategy(skel->progs.take_job_tc,
						      BPF_PROG_LOAD_STRATEGY_MANUAL),
		       "set_load_strategy"))
		goto out;
	if (!ASSERT_OK(computation_graph__load(skel), "load"))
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
	if (test__start_subtest("several"))
		test_several(skel);
	if (test__start_subtest("wrong_type"))
		test_wrong_type(skel);
	if (test__start_subtest("bind"))
		test_bind();
	if (test__start_subtest("unreg"))
		test_unreg(skel, &link);
	if (test__start_subtest("open"))
		test_open(skel);
	if (test__start_subtest("queue_type"))
		test_queue_type(skel, &link);
	if (test__start_subtest("levels"))
		test_levels(skel);
	if (test__start_subtest("region"))
		test_region(skel);
	if (test__start_subtest("tail_calls"))
		test_tail_calls();
	if (test__start_subtest("capability"))
		test_capability();
	if (test__start_subtest("listed_kfunc"))
		test_listed_kfunc();
	if (test__start_subtest("kfunc_lists"))
		test_kfunc_lists(skel);
	if (test__start_subtest("spawns"))
		test_spawns(skel);
	if (test__start_subtest("openers"))
		test_openers(skel);
out:
	bpf_link__destroy(link);
	computation_graph__destroy(skel);
}
