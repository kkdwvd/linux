// SPDX-License-Identifier: GPL-2.0
/*
 * The keeper of a queue of a computation graph: what the verifier accepts and rejects of
 * programs that use the queues of bpf_testmod which the keeper keeps. See
 * progs/verifier_coro_queue.c.
 */
#include <test_progs.h>
#include "verifier_coro_queue.skel.h"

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
	{ "case_ok_shelve" },
	{ "case_ok_shelve_bare" },
	{ "case_ok_batch" },
	{ "case_ok_batch_hosted" },
	{ "case_ok_desk" },
	{ "case_ok_desk_hosted" },
	{ "ok_takes_shelf" },
	{ "ok_takes_batch" },
	{ "ok_takes_desk" },
	{ "ok_destroys_shelf" },
	{ "takes_unbound",
	  "kfunc bpf_testmod_item_shelf_next can take nothing out of queue shelf: the program is bound to no program, and it suspends nothing into the queue" },
	{ "kthread_takes_unbound",
	  "kfunc bpf_testmod_item_batch_next can take nothing out of queue batch: the program is bound to no program" },
	{ "ok_unbound_never_takes" },
	{ "case_shelve_ignored", "Unreleased reference" },
	{ "case_shelve_own_frame",
	  "deferred coro_frame is not in memory of a host for the kernel to keep it in" },
	{ "case_shelve_no_destroy", "parked coro_frame has no destroy function in its second slot" },
	{ "case_batch_wrong_node",
	  "kfunc bpf_testmod_item_batch cannot suspend the invocation at node new of path testmod_item" },
	{ "case_batch_no_destroy",
	  "the coro_frame needs a destroy function in its second slot, so that queue batch can take the invocation back" },
	{ "case_shelf_wrong_type", "queue shelf is resumed by programs of another type" },
	{ "shelf_handle_leak", "Unreleased reference" },
	{ "shelf_handle_to_batch",
	  "expected pointer to STRUCT bpf_testmod_item_in_batch but R1 has a pointer to STRUCT bpf_testmod_item_on_shelf" },
	{ "case_shelf_cont_sleeps",
	  "program must be sleepable to call sleepable kfunc bpf_testmod_item_nap" },
	{ "case_desk_destroy_sleeps",
	  "program must be sleepable to call sleepable kfunc bpf_testmod_item_nap" },
	{ "desk_in_rcu",
	  "a continuation of queue desk may sleep, and it is called in rcu_read_lock region" },
	{ "desk_handle_sleeps", "cannot sleep with a continuation of queue desk" },
	{ "desk_destroy_no_rcu", "a parked coro_frame is called in a read section of RCU" },
	{ "case_ok_destroy_at_target" },
	{ "case_ok_one_function" },
	{ "case_destroy_hosted_source",
	  "kfunc bpf_testmod_item_lend cannot be called while the invocation is at node shelved of path testmod_item" },
	{ "case_destroy_target_only",
	  "kfunc bpf_testmod_item_done cannot be called while the invocation is at node lent of path testmod_item" },
	{ "case_destroy_source_only",
	  "kfunc bpf_testmod_item_lend cannot be called while the invocation is at node at_desk of path testmod_item" },
	{ "case_destroy_pad_two_nodes", "conflict: a resource is held on some paths only" },
};

static char log_buf[1 << 20];

static void test_case(const char *name, const char *msg)
{
	struct verifier_coro_queue *skel;
	struct bpf_program *prog;
	struct bpf_map *map;
	int err;

	skel = verifier_coro_queue__open();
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
	err = verifier_coro_queue__load(skel);
	if (!msg) {
		if (!ASSERT_OK(err, "load"))
			fprintf(stderr, "%s\n", log_buf);
	} else if (ASSERT_ERR(err, "load")) {
		if (!ASSERT_HAS_SUBSTR(log_buf, msg, "log"))
			fprintf(stderr, "%s\n", log_buf);
	}
	verifier_coro_queue__destroy(skel);
}

void test_verifier_coro_queue(void)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(cases); i++)
		if (test__start_subtest(cases[i].name))
			test_case(cases[i].name, cases[i].msg);
}
