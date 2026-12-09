// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

/*
 * What the verifier accepts and rejects of programs on the paths "nvme_tcp_rq" and
 * "nvme_tcp_turn" of nvme-tcp.
 * See progs/verifier_nvme_tcp.c.
 */
#include <test_progs.h>
#include <linux/capability.h>
#include "cap_helpers.h"
#include "verifier_nvme_tcp.skel.h"

/*
 * A case is one struct_ops map of the object, or one program that is no member of a
 * struct_ops. The load fails with @msg in the log, or succeeds if @msg is NULL. The program
 * "owner" is loaded with every case: the programs that take continuations out are bound to
 * it.
 */
static const struct {
	const char *name;
	const char *msg;
} cases[] = {
	{ "case_ok_send" },
	{ "case_ok_hold" },
	{ "case_ok_hold_again" },
	{ "ok_serves" },
	{ "ok_destroys" },
	{ "ok_drops" },
	{ "ok_age" },
	{ "ok_owed" },
	{ "case_ok_same_fn" },
	{ "case_keeps", "Unreleased reference" },
	{ "case_send_twice", "R1 type=scalar expected=ptr_" },
	{ "case_after_hold", "R1 type=scalar expected=ptr_" },
	{ "case_big_frame",
	  "coro_frame of 72 bytes does not fit in its host: bpf_coro_frame_alloc_rq() has 64" },
	{ "case_lend_twice",
	  "has a coro_frame in its memory already: a host lends its memory once" },
	{ "case_no_destroy", "parked coro_frame has no destroy function in its second slot" },
	{ "case_holds_more", "deferred coro_frame holds a reference besides its host" },
	{ "case_cont_sleeps",
	  "program must be sleepable to call sleepable kfunc bpf_copy_from_user_str" },
	{ "case_cont_unwinds",
	  "has unwind_exit, which would unwind into the program that calls a parked coro_frame" },
	{ "case_cont_keeps", "Unreleased reference" },
	{ "case_cont_serves", "coroutine continuation serve_fn() is recursive" },
	{ "case_cont_enables",
	  "unmatched attempt to enable bottom halves (kernel function bpf_local_bh_enable)" },
	{ "case_destroy_holds",
	  "the destroy function of a parked coro_frame cannot suspend a coro_frame" },
	{ "case_destroy_keeps", "Unreleased reference" },
	{ "case_same_fn_holds",
	  "the destroy function of a parked coro_frame cannot suspend a coro_frame" },
	{ "case_arrive_serves", "queue held is resumed by programs of another type" },
	{ "case_arrive_age", "calling kernel function bpf_nvme_tcp_held_age is not allowed" },
	{ "hold_in_syscall", "R1 type=map_value expected=coro_frame" },
	{ "send_in_syscall", "Possibly NULL pointer passed to trusted R1" },
	{ "dequeue_bh_on", "kfunc bpf_nvme_tcp_dequeue needs a context with bh_off" },
	{ "call_bh_on", "a continuation of queue held needs a context with bh_off" },
	{ "handle_leak", "Unreleased reference" },
	{ "handle_sleeps", "cannot sleep with a continuation of queue held" },
	{ "round_bh_off",
	  "kernel func bpf_nvme_tcp_round is sleepable within bottom-half-disabled region" },
	{ "case_ok_owe" },
	{ "case_ok_kick_native" },
	{ "ok_takes" },
	{ "ok_turn_drops" },
	{ "case_kick_keeps", "Unreleased reference" },
	{ "case_kick_runs",
	  "program must be sleepable to call sleepable kfunc bpf_nvme_tcp_turn_run" },
	{ "case_turn_big_frame",
	  "coro_frame of 72 bytes does not fit in its host: bpf_coro_frame_alloc_turn() has 64" },
	{ "case_cont_owes",
	  "kfunc bpf_nvme_tcp_owe cannot suspend the invocation at node due of path nvme_tcp_turn" },
	{ "turn_leak", "Unreleased reference" },
};

/*
 * The path states CAP_SYS_ADMIN in its graph. The verifier refuses the load of a program that
 * takes part in the path without it: arrive(), a program that calls an edge, and a program
 * that calls a kfunc that the graph lists, as a read of the queue and a kfunc of the turns.
 * The cases load with the capability, see above.
 */
static const struct {
	const char *name;
	const char *msg;
} cap_cases[] = {
	{ "case_ok_send", "the program is an entry of path nvme_tcp_rq, which needs capability 21" },
	{ "ok_serves", "the program calls a kfunc of path nvme_tcp_rq, which needs capability 21" },
	{ "ok_age", "the program calls a kfunc of path nvme_tcp_rq, which needs capability 21" },
	{ "ok_owed", "the program calls a kfunc of path nvme_tcp_rq, which needs capability 21" },
	{ "case_ok_owe", "the program is an entry of path nvme_tcp_turn, which needs capability 21" },
	{ "ok_takes", "the program calls a kfunc of path nvme_tcp_turn, which needs capability 21" },
};

static char log_buf[1 << 20];

/* Open the object for the case @name alone. */
static struct verifier_nvme_tcp *open_case(const char *name)
{
	struct verifier_nvme_tcp *skel;
	struct bpf_program *prog;
	struct bpf_map *map;

	skel = verifier_nvme_tcp__open();
	if (!ASSERT_OK_PTR(skel, "open"))
		return NULL;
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
	return skel;
}

/*
 * libbpf reads the BTF of the module, which needs CAP_SYS_ADMIN itself. So the object is
 * prepared with the capability, and its programs are loaded without.
 */
static void test_cap(const char *name, const char *msg)
{
	struct verifier_nvme_tcp *skel = open_case(name);
	__u64 caps = 0;
	int err;

	if (!skel)
		return;
	if (!ASSERT_OK(bpf_object__prepare(skel->obj), "prepare") ||
	    !ASSERT_OK(cap_disable_effective(1ULL << CAP_SYS_ADMIN, &caps), "drop CAP_SYS_ADMIN"))
		goto out;
	err = verifier_nvme_tcp__load(skel);
	ASSERT_OK(cap_enable_effective(caps, NULL), "restore CAP_SYS_ADMIN");
	if (!ASSERT_EQ(err, -EPERM, name) || !ASSERT_HAS_SUBSTR(log_buf, msg, "log") ||
	    env.verbosity > VERBOSE_NONE)
		fprintf(stderr, "%s\n", log_buf);
out:
	verifier_nvme_tcp__destroy(skel);
}

static void test_case(const char *name, const char *msg)
{
	struct verifier_nvme_tcp *skel = open_case(name);
	int err;

	if (!skel)
		return;
	err = verifier_nvme_tcp__load(skel);
	if (!msg) {
		if (!ASSERT_OK(err, "load"))
			fprintf(stderr, "%s\n", log_buf);
	} else if (ASSERT_ERR(err, "load")) {
		if (!ASSERT_HAS_SUBSTR(log_buf, msg, "log") || env.verbosity > VERBOSE_NONE)
			fprintf(stderr, "%s\n", log_buf);
	}
	verifier_nvme_tcp__destroy(skel);
}

void test_verifier_nvme_tcp(void)
{
	int i;

	/* The struct_ops and the kfuncs are the module's. */
	system("modprobe nvme-tcp >/dev/null 2>&1");
	if (access("/sys/module/nvme_tcp", F_OK)) {
		test__skip();
		return;
	}
	for (i = 0; i < ARRAY_SIZE(cases); i++)
		if (test__start_subtest(cases[i].name))
			test_case(cases[i].name, cases[i].msg);
	if (test__start_subtest("capability"))
		for (i = 0; i < ARRAY_SIZE(cap_cases); i++)
			test_cap(cap_cases[i].name, cap_cases[i].msg);
}
