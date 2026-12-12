// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */
#include <test_progs.h>
#include <bpf/btf.h>
#include <unistd.h>

#include "typed_arena.skel.h"

/*
 * See bpf_typed_arena_cast() in bpf_experimental.h. Find the typedef that
 * labels each cast in the BTF actually loaded, after linking, and put its
 * underlying struct ID in the instruction. Keep the normal syscall program
 * flags, including when the test loader drops CAP_SYS_ADMIN.
 */
static int prepare_typed_arena(struct bpf_program *prog, struct bpf_prog_load_opts *opts,
			       long cookie)
{
	size_t count = bpf_program__insn_cnt(prog), i;
	struct bpf_btf_info info = {};
	__u32 info_len = sizeof(info);
	struct bpf_insn *insns;
	struct btf *btf;
	void *raw;
	int ret;

	opts->prog_flags |= BPF_F_SLEEPABLE;
	/* libbpf normally binds the arena even without an explicit map reference. */
	if (!strcmp(bpf_program__section_name(prog), "typed_arena/no_map"))
		opts->fd_array_cnt = 0;

	ret = bpf_btf_get_info_by_fd(opts->prog_btf_fd, &info, &info_len);
	if (ret)
		return ret;
	raw = malloc(info.btf_size);
	if (!raw)
		return -ENOMEM;
	info.btf = (__u64)(uintptr_t)raw;
	ret = bpf_btf_get_info_by_fd(opts->prog_btf_fd, &info, &info_len);
	btf = ret ? NULL : btf__new(raw, info.btf_size);
	free(raw);
	if (!btf)
		return ret ?: -errno;

	insns = malloc(count * sizeof(*insns));
	if (!insns) {
		ret = -ENOMEM;
		goto out;
	}
	memcpy(insns, bpf_program__insns(prog), count * sizeof(*insns));
	for (i = 0; i < count; i++) {
		struct bpf_insn *insn = &insns[i];
		char name[32];
		int id;

		if (insn->code != (BPF_ALU64 | BPF_MOV | BPF_X) ||
		    insn->off != BPF_TYPED_ARENA_CAST || insn->imm >= 0)
			continue;
		snprintf(name, sizeof(name), "__ta_type_%d", -1 - insn->imm);
		id = btf__find_by_name_kind(btf, name, BTF_KIND_TYPEDEF);
		if (id > 0)
			id = btf__resolve_type(btf, id);
		if (!ASSERT_GT(id, 0, name)) {
			ret = -EINVAL;
			goto out;
		}
		insn->imm = id;
	}
	ret = bpf_program__set_insns(prog, insns, count);
out:
	free(insns);
	btf__free(btf);
	return ret;
}

static int handler_id;

__attribute__((constructor))
static void register_typed_arena_handler(void)
{
	LIBBPF_OPTS(libbpf_prog_handler_opts, opts,
		.prog_prepare_load_fn = prepare_typed_arena,
	);

	handler_id = libbpf_register_prog_handler("typed_arena+", BPF_PROG_TYPE_SYSCALL, 0, &opts);
}

__attribute__((destructor))
static void unregister_typed_arena_handler(void)
{
	if (handler_id >= 0)
		libbpf_unregister_prog_handler(handler_id);
}

/* The map's memory usage as the "memlock:" line of its fdinfo. */
static long map_memlock(int map_fd)
{
	char path[64], line[128];
	long memlock = -1;
	FILE *f;

	snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", map_fd);
	f = fopen(path, "r");
	if (!ASSERT_OK_PTR(f, "open_fdinfo"))
		return -1;
	while (fgets(line, sizeof(line), f)) {
		if (sscanf(line, "memlock:\t%ld", &memlock) == 1)
			break;
	}
	fclose(f);
	ASSERT_NEQ(memlock, -1, "parse_memlock");
	return memlock;
}

/* Keep the map and its BTF alive across rejected and successful loads. */
static void test_registration(void)
{
	struct typed_arena *skel;
	struct bpf_program *prog;
	long base, pinned = 0;
	char log[4096] = {};
	int fd, err, i;

	skel = typed_arena__open();
	if (!ASSERT_OK_PTR(skel, "open"))
		return;
	prog = skel->progs.read_value;
	err = bpf_program__set_load_strategy(prog, BPF_PROG_LOAD_STRATEGY_MANUAL);
	if (!ASSERT_OK(err, "manual") || !ASSERT_OK(bpf_object__prepare(skel->obj), "prepare"))
		goto out;
	fd = bpf_map__fd(skel->maps.arena);
	base = map_memlock(fd);
	bpf_program__set_log_buf(skel->progs.load_rejected, log, sizeof(log));
	if (!ASSERT_ERR(bpf_program__load(skel->progs.load_rejected), "reject") ||
	    !ASSERT_HAS_SUBSTR(log, "direct access to kptr is disallowed", "reason"))
		goto out;
	ASSERT_EQ(map_memlock(fd), base, "failed_registration_released");

	for (i = 0; i < 4; i++) {
		if (!ASSERT_OK(bpf_program__load(prog), "load"))
			goto out;
		if (!i) {
			pinned = map_memlock(fd);
			ASSERT_GT(pinned, base, "registered");
		}
		bpf_program__unload(prog);
		ASSERT_EQ(map_memlock(fd), pinned, "registered_once");
	}
out:
	typed_arena__destroy(skel);
}

/* A map created without BPF_F_TYPED_ARENA has no typed region and holds no typed objects. */
static void test_untyped_map(void)
{
	struct bpf_program *prog;
	struct typed_arena *skel;
	char log[4096] = {};

	skel = typed_arena__open();
	if (!ASSERT_OK_PTR(skel, "open"))
		return;
	bpf_map__set_map_flags(skel->maps.arena, BPF_F_MMAPABLE);
	bpf_object__for_each_program(prog, skel->obj)
		bpf_program__set_autoload(prog, false);
	bpf_program__set_autoload(skel->progs.write_value, true);
	bpf_program__set_log_buf(skel->progs.write_value, log, sizeof(log));
	if (!ASSERT_ERR(typed_arena__load(skel), "load_untyped"))
		goto out;
	ASSERT_HAS_SUBSTR(log, "typed arena objects need an arena map created with BPF_F_TYPED_ARENA",
			  "log");
out:
	typed_arena__destroy(skel);
}

void serial_test_typed_arena(void)
{
#if !defined(__x86_64__) && !defined(__aarch64__)
	test__skip();
	return;
#endif
	if (!ASSERT_GE(handler_id, 0, "cast_handler"))
		return;
	if (test__start_subtest("registration"))
		test_registration();
	if (test__start_subtest("untyped_map"))
		test_untyped_map();
}
