// SPDX-License-Identifier: GPL-2.0
#include <test_progs.h>
#include <network_helpers.h>
#include "section_depth.skel.h"
#include "section_depth_freplace.skel.h"

/*
 * Load the extension @name for the global function @load_func of ext_target(), and then attach
 * it to @attach_func. A load that fails has @err_msg in its log, and an attachment that fails
 * has the error E2BIG.
 */
static void test_freplace(const char *name, const char *load_func, const char *err_msg,
			  const char *attach_func, bool expect_attach, int retval)
{
	LIBBPF_OPTS(bpf_object_open_opts, open_opts);
	LIBBPF_OPTS(bpf_test_run_opts, run_opts,
		.data_in = &pkt_v4,
		.data_size_in = sizeof(pkt_v4),
		.repeat = 1,
	);
	struct section_depth_freplace *freplace = NULL;
	struct section_depth *skel = NULL;
	struct bpf_link *link = NULL;
	struct bpf_program *prog;
	char log[16 * 1024];
	int err, tgt_fd;

	skel = section_depth__open();
	if (!ASSERT_OK_PTR(skel, "section_depth__open"))
		return;
	bpf_program__set_autoload(skel->progs.ext_target, true);
	err = section_depth__load(skel);
	if (!ASSERT_OK(err, "section_depth__load"))
		goto out;
	tgt_fd = bpf_program__fd(skel->progs.ext_target);

	log[0] = '\0';
	open_opts.kernel_log_buf = log;
	open_opts.kernel_log_size = sizeof(log);
	freplace = section_depth_freplace__open_opts(&open_opts);
	if (!ASSERT_OK_PTR(freplace, "section_depth_freplace__open"))
		goto out;
	prog = bpf_object__find_program_by_name(freplace->obj, name);
	if (!ASSERT_OK_PTR(prog, "find_program"))
		goto out;
	bpf_program__set_autoload(prog, true);
	err = bpf_program__set_attach_target(prog, tgt_fd, load_func);
	if (!ASSERT_OK(err, "set_attach_target"))
		goto out;
	err = section_depth_freplace__load(freplace);
	if (err_msg) {
		ASSERT_ERR(err, "section_depth_freplace__load");
		ASSERT_HAS_SUBSTR(log, err_msg, "error log");
		goto out;
	}
	if (!ASSERT_OK(err, "section_depth_freplace__load"))
		goto out;

	link = bpf_program__attach_freplace(prog, tgt_fd, attach_func);
	if (!expect_attach) {
		err = -errno;
		if (ASSERT_ERR_PTR(link, "attach_freplace"))
			link = NULL;
		ASSERT_EQ(err, -E2BIG, "attach_freplace error");
		goto out;
	}
	if (!ASSERT_OK_PTR(link, "attach_freplace")) {
		link = NULL;
		goto out;
	}
	err = bpf_prog_test_run_opts(tgt_fd, &run_opts);
	ASSERT_OK(err, "test_run");
	ASSERT_EQ(run_opts.retval, retval, "retval");
out:
	bpf_link__destroy(link);
	section_depth_freplace__destroy(freplace);
	section_depth__destroy(skel);
}

void test_section_depth(void)
{
	RUN_TESTS(section_depth);

	if (test__start_subtest("freplace: 8 sections in 8 of the callers"))
		test_freplace("ext_opens_8", "replaced_in_8", NULL, "replaced_in_8", true, 8);
	if (test__start_subtest("freplace: 9 sections in 8 of the callers"))
		test_freplace("ext_opens_9", "replaced_in_8",
			      "ext_opens_9() nests RCU and preempt sections 17 deep with those of its callers",
			      NULL, false, 0);
	if (test__start_subtest("freplace: 9 sections in none"))
		test_freplace("ext_opens_9", "replaced_in_none", NULL, "replaced_in_none", true, 9);
	if (test__start_subtest("freplace: 9 sections, attached in 8 of the callers"))
		test_freplace("ext_opens_9", "replaced_in_none", NULL, "replaced_in_8", false, 0);
	if (test__start_subtest("freplace: tail call in 8 sections of the callers"))
		test_freplace("ext_tail_call", "replaced_in_8",
			      "tail call in ext_tail_call(), which is called in an RCU or preempt section",
			      NULL, false, 0);
	if (test__start_subtest("freplace: tail call in no section"))
		test_freplace("ext_tail_call", "replaced_in_none", NULL, "replaced_in_none", true, 10);
	if (test__start_subtest("freplace: tail call, attached in 8 of the callers"))
		test_freplace("ext_tail_call", "replaced_in_none", NULL, "replaced_in_8", false, 0);
}
