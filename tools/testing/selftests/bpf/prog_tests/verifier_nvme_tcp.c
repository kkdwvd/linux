// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

/*
 * What the verifier accepts and rejects of programs on the path "nvme_tcp_rq" of nvme-tcp.
 * See progs/verifier_nvme_tcp.c.
 */
#include <test_progs.h>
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
};

static char log_buf[1 << 20];

static void test_case(const char *name, const char *msg)
{
	struct verifier_nvme_tcp *skel;
	struct bpf_program *prog;
	struct bpf_map *map;
	int err;

	skel = verifier_nvme_tcp__open();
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
}
