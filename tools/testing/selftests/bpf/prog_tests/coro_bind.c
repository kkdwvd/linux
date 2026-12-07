// SPDX-License-Identifier: GPL-2.0
/*
 * libbpf binds the programs of one object by itself: the source of a program names the
 * programs whose coroutine frames it calls, with __coro_prog(), and bpf_object__load() loads
 * those first and passes their descriptors. See progs/coro_bind.c.
 */
#include <test_progs.h>
#include "coro_bind.skel.h"
#include "coro_bind_cycle.skel.h"

static char log_buf[64 * 1024];

/* Open the object, with the program that the loader has to bind further left out. */
static struct coro_bind *open_bind(void)
{
	struct coro_bind *skel = coro_bind__open();

	if (!ASSERT_OK_PTR(skel, "coro_bind__open"))
		return NULL;
	if (!ASSERT_OK(bpf_program__set_autoload(skel->progs.uses_second, false), "set_autoload")) {
		coro_bind__destroy(skel);
		return NULL;
	}
	return skel;
}

/* The object loads as it is: the owner of the map goes first, and the other program is bound. */
static void test_declared(void)
{
	struct coro_bind *skel = open_bind();

	if (!skel)
		return;
	ASSERT_OK(coro_bind__load(skel), "coro_bind__load");
	coro_bind__destroy(skel);
}

static int load_trivial(void)
{
	struct bpf_insn insns[] = {
		BPF_MOV64_IMM(BPF_REG_0, 0),
		BPF_EXIT_INSN(),
	};

	return bpf_prog_load(BPF_PROG_TYPE_SOCKET_FILTER, NULL, "GPL", insns, ARRAY_SIZE(insns),
			     NULL);
}

/*
 * The programs that the loader sets are added to those that the source names. A program that
 * is loaded by hand is bound to the programs of its source too.
 */
static void test_set_as_well(void)
{
	struct coro_bind *skel = coro_bind__open();
	struct bpf_program *prog;
	int fds[8], i;

	for (i = 0; i < ARRAY_SIZE(fds); i++)
		fds[i] = -1;
	if (!ASSERT_OK_PTR(skel, "coro_bind__open"))
		return;
	if (!ASSERT_OK(bpf_program__set_load_strategy(skel->progs.uses_first,
						      BPF_PROG_LOAD_STRATEGY_MANUAL),
		       "set_load_strategy") ||
	    !ASSERT_OK(bpf_program__set_load_strategy(skel->progs.uses_second,
						      BPF_PROG_LOAD_STRATEGY_MANUAL),
		       "set_load_strategy") ||
	    !ASSERT_OK(coro_bind__load(skel), "coro_bind__load"))
		goto out;

	/* Bound to the owner of "first" alone, the program has no use of "second". */
	prog = skel->progs.uses_second;
	log_buf[0] = 0;
	if (!ASSERT_OK(bpf_program__set_log_buf(prog, log_buf, sizeof(log_buf)), "set_log_buf"))
		goto out;
	ASSERT_ERR(bpf_program__load(prog), "bound as the source says");
	ASSERT_HAS_SUBSTR(log_buf, "map 'second' can hold parked coro_frames and is not a map of a program that this one is bound to",
			  "bound as the source says");
	if (!ASSERT_OK(bpf_program__set_coro_prog_fd(prog, bpf_program__fd(skel->progs.owns_second)),
		       "set_coro_prog_fd"))
		goto out;
	ASSERT_OK(bpf_program__load(prog), "bound to the owner of the map as well");

	/*
	 * The kernel takes 8 programs. The one of the source counts: 8 more are too many, and 7
	 * are not. A descriptor of the program that the source names adds nothing.
	 */
	for (i = 0; i < ARRAY_SIZE(fds); i++) {
		fds[i] = load_trivial();
		if (!ASSERT_GE(fds[i], 0, "load_trivial"))
			goto out;
	}
	prog = skel->progs.uses_first;
	if (!ASSERT_OK(bpf_program__set_coro_prog_fds(prog, fds, 8), "set_coro_prog_fds"))
		goto out;
	ASSERT_EQ(bpf_program__load(prog), -E2BIG, "8 programs and that of the source");
	close(fds[7]);
	fds[7] = bpf_program__fd(skel->progs.owns_first);
	if (!ASSERT_OK(bpf_program__set_coro_prog_fds(prog, fds, 8), "set_coro_prog_fds"))
		goto out_fds;
	ASSERT_OK(bpf_program__load(prog), "7 programs and that of the source, set too");
out_fds:
	fds[7] = -1;
out:
	for (i = 0; i < ARRAY_SIZE(fds); i++)
		if (fds[i] >= 0)
			close(fds[i]);
	coro_bind__destroy(skel);
}

/*
 * A program of the source that is not to be loaded is left out: the other program is bound to
 * none then, and the map is its own.
 */
static void test_owner_disabled(void)
{
	struct coro_bind *skel = open_bind();

	if (!skel)
		return;
	if (ASSERT_OK(bpf_program__set_autoload(skel->progs.owns_first, false), "set_autoload"))
		ASSERT_OK(coro_bind__load(skel), "coro_bind__load");
	coro_bind__destroy(skel);
}

/* A program of the source that the loader loads by hand, and has not loaded, is missed. */
static void test_owner_not_loaded(void)
{
	struct coro_bind *skel = open_bind();

	if (!skel)
		return;
	if (ASSERT_OK(bpf_program__set_load_strategy(skel->progs.owns_first,
						     BPF_PROG_LOAD_STRATEGY_MANUAL),
		      "set_load_strategy"))
		ASSERT_EQ(coro_bind__load(skel), -EINVAL, "coro_bind__load");
	coro_bind__destroy(skel);
}

/* What the source names is a program of the object, and what names it is a program. */
static void test_names(void)
{
	struct bpf_object *obj;

	obj = bpf_object__open_file("./coro_bind_unknown.bpf.o", NULL);
	if (!ASSERT_ERR_PTR(obj, "a program that the object does not have"))
		bpf_object__close(obj);
	else
		ASSERT_EQ(libbpf_get_error(obj), -ENOENT, "a program that the object does not have");
	obj = bpf_object__open_file("./coro_bind_subprog.bpf.o", NULL);
	if (!ASSERT_ERR_PTR(obj, "a function that is no program"))
		bpf_object__close(obj);
	else
		ASSERT_EQ(libbpf_get_error(obj), -EINVAL, "a function that is no program");
}

/* The message that load_refused() waits for, and if libbpf has said it. */
static const char *refusal;
static bool refusal_said;

static int note_refusal(enum libbpf_print_level level, const char *format, va_list args)
{
	if (level == LIBBPF_WARN && strstr(format, refusal))
		refusal_said = true;
	return 0;
}

/* libbpf does not load @obj: it returns @err and warns with @msg. */
static void load_refused(struct bpf_object *obj, int err, const char *msg)
{
	libbpf_print_fn_t old_print;
	int ret;

	refusal = msg;
	refusal_said = false;
	old_print = libbpf_set_print(note_refusal);
	ret = bpf_object__load(obj);
	libbpf_set_print(old_print);
	ASSERT_EQ(ret, err, "bpf_object__load");
	ASSERT_TRUE(refusal_said, msg);
}

/*
 * A light skeleton loads its programs from a loader program, in the kernel. libbpf has no
 * descriptor of an owner to pass there, so it refuses a program whose source names one.
 */
static void test_light_skeleton(void)
{
	LIBBPF_OPTS(gen_loader_opts, gopts);
	struct coro_bind *skel = open_bind();

	if (!skel)
		return;
	if (ASSERT_OK(bpf_object__gen_loader(skel->obj, &gopts), "gen_loader"))
		load_refused(skel->obj, -EOPNOTSUPP,
			     "a light skeleton cannot bind a program to another one's coroutines");
	coro_bind__destroy(skel);
}

/* Two programs that name each other: neither can be loaded first. */
static void test_cycle(void)
{
	struct coro_bind_cycle *skel = coro_bind_cycle__open();

	if (!ASSERT_OK_PTR(skel, "coro_bind_cycle__open"))
		return;
	load_refused(skel->obj, -EINVAL, "bound to itself by way of other programs");
	coro_bind_cycle__destroy(skel);
}

void test_coro_bind(void)
{
	if (test__start_subtest("declared"))
		test_declared();
	if (test__start_subtest("set_as_well"))
		test_set_as_well();
	if (test__start_subtest("owner_disabled"))
		test_owner_disabled();
	if (test__start_subtest("owner_not_loaded"))
		test_owner_not_loaded();
	if (test__start_subtest("names"))
		test_names();
	if (test__start_subtest("light_skeleton"))
		test_light_skeleton();
	if (test__start_subtest("cycle"))
		test_cycle();
}
