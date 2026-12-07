// SPDX-License-Identifier: GPL-2.0
/*
 * Computation graphs: what the verifier accepts and rejects of programs on the path
 * "testmod_job" of bpf_testmod. See progs/verifier_computation_graph.c.
 */
#include <test_progs.h>
#include "verifier_computation_graph.skel.h"

/*
 * A case is one struct_ops map of the object, or one program that is no member of a
 * struct_ops. The load fails with @msg in the log, or succeeds if @msg is NULL. The program
 * "owner" is loaded with every case: the programs that take continuations out are bound to
 * it.
 */
static const struct {
	const char *name;
	const char *msg;
	bool timer;	/* the case has a bpf_timer, which PREEMPT_RT does not have */
} cases[] = {
	{ "case_ok_end" },
	{ "case_ok_path" },
	{ "case_ok_cont_ctx" },
	{ "case_ok_handle_drop" },
	{ "case_ok_two_handles" },
	{ "case_ok_throw" },
	{ "case_ok_throw_handle" },
	{ "case_ok_subprog" },
	{ "case_ok_subprog_ends" },
	{ "case_suspend_elsewhere",
	  "the coro_frame holds an invocation at node ready of path testmod_job, and no edge of the path suspends it here" },
	{ "case_subprog_maybe",
	  "kfunc bpf_testmod_job_defer cannot suspend the invocation at node new of path testmod_job" },
	{ "case_loop_op",
	  "kfunc bpf_testmod_job_prepare cannot be called while the invocation is at node ready of path testmod_job" },
	{ "case_leak", "Unreleased reference" },
	{ "case_op_wrong_node",
	  "kfunc bpf_testmod_job_pin cannot be called while the invocation is at node new of path testmod_job" },
	{ "case_op_wrong_ctx",
	  "kfunc bpf_testmod_job_pin needs a context with bh_off, but this code runs in a context with task" },
	{ "case_end_wrong_node",
	  "kfunc bpf_testmod_job_done cannot be called while the invocation is at node ready of path testmod_job" },
	{ "case_op_after_end", "R1 type=scalar expected=" },
	{ "case_declined_ignored",
	  "kfunc bpf_testmod_job_defer cannot suspend the invocation at node new of path testmod_job" },
	{ "case_suspend_wrong_node",
	  "kfunc bpf_testmod_job_defer cannot suspend the invocation at node new of path testmod_job" },
	{ "case_suspend_no_job",
	  "kfunc bpf_testmod_job_defer suspends an invocation of path testmod_job, which the coro_frame must hold" },
	{ "case_suspend_no_destroy", "destroy function" },
	{ "case_cont_leak", "Unreleased reference" },
	{ "case_destroy_leak", "Unreleased reference" },
	{ "case_destroy_suspends", "cannot suspend a coro_frame" },
	{ "case_cont_wrong_node",
	  "kfunc bpf_testmod_job_done cannot be called while the invocation is at node later of path testmod_job" },
	{ "case_cont_wrong_ctx",
	  "kfunc bpf_testmod_job_tid needs a context with task, but this code runs in a context with bh_off" },
	{ "case_handle_leak", "Unreleased reference" },
	{ "case_two_handles", "queue served is ordered, and the program still holds a continuation of it" },
	{ "case_handle_twice", "R6 invalid mem access 'scalar'" },
	{ "not_struct_ops", "queue served is resumed by programs of another type" },
	{ "case_not_a_member",
	  "queue served is resumed by struct_ops members that path testmod_job lists" },
	{ "case_ok_park" },
	{ "ok_sys_resumes" },
	{ "sys_takes_unbound",
	  "kfunc bpf_testmod_job_sys_next can take nothing out of queue sys: the program is bound to no program, and it suspends nothing into the queue" },
	{ "ok_sys_resumes_kept" },
	{ "case_sys_wrong_type", "queue sys is resumed by programs of another type" },
	{ "case_park_no_edge",
	  "the coro_frame holds an invocation at node kept of path testmod_job, and no edge of the path suspends it here" },
	{ "case_park_wrong_type",
	  "the coro_frame holds an invocation at node sent of path testmod_job, and no edge of the path suspends it here" },
	{ "case_park_cont_ctx",
	  "kfunc bpf_testmod_job_done needs a context with task, but nothing is known about the context of this code" },
	{ "case_park_no_destroy", "destroy function" },
	{ "case_declined_wide",
	  "kfunc bpf_testmod_job_prepare cannot be called while the invocation is at node ready of path testmod_job" },
	{ "case_ok_declined_narrow" },
	{ "case_destroy_wrong_node",
	  "kfunc bpf_testmod_job_done cannot be called while the invocation is at node later of path testmod_job" },
	{ "case_ok_destroy_source" },
	{ "case_one_function_source",
	  "kfunc bpf_testmod_job_pin cannot be called while the invocation is at node later of path testmod_job" },
	{ "case_ok_destroy_two_nodes" },
	{ "case_park_destroy_node",
	  "kfunc bpf_testmod_job_done needs a context with task, but nothing is known about the context of this code" },
	{ "case_cont_takes_ordered",
	  "queue served is ordered, so a callback, a continuation or a global function cannot take a continuation out of it" },
	{ "case_global_takes_ordered",
	  "queue served is ordered, so a callback, a continuation or a global function cannot take a continuation out of it" },
	{ "ok_pad_sleeps" },
	{ "case_ok_sleeps" },
	{ "case_ok_slow_drop" },
	{ "case_ok_send_slow" },
	{ "ok_sys_slow_resumes" },
	{ "case_cont_sleeps", "program must be sleepable to call sleepable kfunc bpf_testmod_job_wait" },
	{ "case_destroy_sleeps",
	  "program must be sleepable to call sleepable kfunc bpf_testmod_job_wait" },
	{ "case_slow_in_rcu",
	  "a continuation of queue slow may sleep, and it is called in rcu_read_lock region" },
	{ "sys_slow_bh_off",
	  "a continuation of queue sys_slow may sleep, and it is called in bottom-half-disabled region" },
	{ "case_slow_not_sleepable",
	  "a continuation of queue slow may sleep, and it is called in non-sleepable prog" },
	{ "case_slow_destroy_no_rcu", "a parked coro_frame is called in a read section of RCU" },
	{ "case_handle_sleeps", "cannot sleep with a continuation of queue served" },
	{ "case_slow_two_handles", "cannot sleep with a continuation of queue slow" },
	{ "case_ok_slow_two" },
	{ "sys_handle_helper_sleeps", "cannot sleep with a continuation of queue sys_slow" },
	{ "case_handle_global_sleeps", "cannot sleep with a continuation of queue slow" },
	{ "case_ok_handle_global" },
	{ "sys_handle_pad_sleeps",
	  "conflict: the program can call nothing that releases a resource" },
	{ "ok_open" },
	{ "ok_open_suspends" },
	{ "ok_open_throws" },
	{ "ok_open_throws_unchecked" },
	{ "case_ok_member_opens" },
	{ "open_leak", "Unreleased reference" },
	{ "open_no_check", "Possibly NULL pointer passed to trusted R1" },
	{ "open_wrong_node",
	  "kfunc bpf_testmod_job_prepare cannot be called while the invocation is at node ready of path testmod_job" },
	{ "open_wrong_ctx",
	  "kfunc bpf_testmod_job_open needs a context with task, but nothing is known about the context of this code" },
	{ "case_open_two_in_frame", "a suspended coro_frame cannot hold two invocations" },
	{ "open_hands_served",
	  "queue served is resumed by struct_ops members that path testmod_job lists, so only such a member can suspend into it" },
	{ "case_ok_queue_type" },
	{ "case_ok_queue_type_destroy" },
	{ "case_queue_type_not_member", "queue served is resumed by programs of another type" },
	{ "case_queue_no_type",
	  "program of this type cannot use helper bpf_kallsyms_lookup_name" },
	{ "case_queue_no_type_sys", "queue sys is resumed by programs of another type" },
	{ "ok_region_pin" },
	{ "ok_region_pin_outer" },
	{ "ok_region_pin_callee" },
	{ "ok_region_throw" },
	{ "region_pin_throw", "conflict: the program can call nothing that releases a resource" },
	{ "pin_no_region",
	  "kfunc bpf_testmod_job_pin needs a context with bh_off, but this code runs in a context with task" },
	{ "pin_outlives_region",
	  "bpf_local_bh_enable cannot end the region while the invocation of path testmod_job holds resource pin, which needs bottom halves off" },
	{ "pin_outlives_region_end",
	  "bpf_local_bh_enable cannot end the region while the invocation of path testmod_job holds resource pin, which needs bottom halves off" },
	{ "ok_region_pin_ends" },
	{ "pin_preempt_off",
	  "kfunc bpf_testmod_job_pin needs a context with bh_off, but this code runs in a context with task" },
	{ "region_suspend_pinned",
	  "kfunc bpf_testmod_job_send cannot suspend the invocation at node pinned of path testmod_job" },
	{ "case_member_region", "calling kernel function bpf_local_bh_disable is not allowed" },
	{ "case_ok_member_cont_region" },
	{ "ok_region_suspends" },
	{ "region_suspended",
	  "BPF_EXIT instruction in main prog cannot be used inside bpf_local_bh_disable-ed region" },
	{ "region_suspended_returns",
	  "BPF_EXIT instruction in main prog cannot be used inside bpf_local_bh_disable-ed region" },
	{ "region_suspended_cont",
	  "unmatched attempt to enable bottom halves (kernel function bpf_local_bh_enable)" },
	{ "ok_round_in_region" },
	{ "round_no_region",
	  "a continuation of queue round needs a context with bh_off, but this code runs in a context with task" },
	{ "round_region_left",
	  "a continuation of queue round needs a context with bh_off, but this code runs in a context with task" },
	{ "ok_round_cont_region" },
	{ "round_cont_leaves_region",
	  "unmatched attempt to enable bottom halves (kernel function bpf_local_bh_enable)" },
	{ "round_cont_region_kept",
	  "BPF_EXIT instruction in main prog cannot be used inside bpf_local_bh_disable-ed region" },
	{ "ok_mark_off_sleeps" },
	{ "mark_helper_sleeps",
	  "cannot sleep while the invocation of path testmod_turn holds resource mark, which must not wait" },
	{ "mark_parks",
	  "cannot sleep while the invocation of path testmod_turn holds resource mark, which must not wait" },
	{ "mark_global_sleeps",
	  "cannot sleep while the invocation of path testmod_turn holds resource mark, which must not wait" },
	{ "ok_mark_global" },
	{ "mark_waits",
	  "kfunc bpf_testmod_turn_wait cannot suspend the invocation at node marked of path testmod_turn" },
	{ "case_cont_migrates",
	  "bpf_kthread_stop() may return on another CPU, and cannot be called in a coroutine continuation" },
	{ "case_cont_calls_migrates",
	  "calls a kfunc that may return on another CPU, and a coroutine continuation gets to it" },
	{ "ok_sys_migrates" },
	{ "ok_kthread_slow" },
	{ "ok_kthread_sys" },
	{ "kthread_handle_parks", "cannot sleep with a continuation of queue sys_slow" },
	{ "kthread_handle_parks_global", "cannot sleep with a continuation of queue sys" },
	{ "kthread_slow_in_rcu",
	  "a continuation of queue sys_slow may sleep, and it is called in rcu_read_lock region" },
	{ "kthread_sys_no_rcu", "a parked coro_frame is called in a read section of RCU" },
	{ "kthread_wrong_type", "queue slow is resumed by programs of another type" },
	{ "ok_kthread_round" },
	{ "timer_no_task",
	  "kfunc bpf_testmod_job_sys_next needs a context with task, but nothing is known about the context of this code",
	  .timer = true },
	{ "case_ok_queue_type_kfunc" },
	{ "case_queue_no_type_kfunc",
	  "calling kernel function bpf_kfunc_coro_result is not allowed" },
	{ "case_serve_tail_calls",
	  "tail_calls are not allowed in a program of a computation graph: it is an entry of a path" },
	{ "open_tail_calls",
	  "tail_calls are not allowed in a program of a computation graph: it calls a kfunc of a path" },
	{ "frame_tail_calls",
	  "tail_calls are not allowed in a program of a computation graph: it has a coroutine" },
};

static char log_buf[1 << 20];

static void test_case(const char *name, const char *msg)
{
	struct verifier_computation_graph *skel;
	struct bpf_program *prog;
	struct bpf_map *map;
	int err;

	skel = verifier_computation_graph__open();
	if (!ASSERT_OK_PTR(skel, "open"))
		return;
	bpf_object__for_each_map(map, skel->obj)
		if (bpf_map__type(map) == BPF_MAP_TYPE_STRUCT_OPS)
			bpf_map__set_autocreate(map, !strcmp(bpf_map__name(map), name));
	bpf_object__for_each_program(prog, skel->obj) {
		/* libbpf loads the members of the struct_ops maps that it creates. */
		if (bpf_program__type(prog) != BPF_PROG_TYPE_STRUCT_OPS)
			bpf_program__set_autoload(prog, !strcmp(bpf_program__name(prog), name) ||
						  !strcmp(bpf_program__name(prog), "owner"));
		bpf_program__set_log_buf(prog, log_buf, sizeof(log_buf));
	}
	log_buf[0] = '\0';
	err = verifier_computation_graph__load(skel);
	if (!msg) {
		if (!ASSERT_OK(err, "load"))
			fprintf(stderr, "%s\n", log_buf);
	} else if (ASSERT_ERR(err, "load")) {
		if (!ASSERT_HAS_SUBSTR(log_buf, msg, "log"))
			fprintf(stderr, "%s\n", log_buf);
	}
	verifier_computation_graph__destroy(skel);
}

void test_verifier_computation_graph(void)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		if (!test__start_subtest(cases[i].name))
			continue;
		if (cases[i].timer && is_preempt_rt()) {
			test__skip();
			continue;
		}
		test_case(cases[i].name, cases[i].msg);
	}
}
