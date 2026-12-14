// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */
#include <test_progs.h>
#include <bpf/btf.h>
#include <unistd.h>

#include "typed_arena.skel.h"
#include "typed_arena_async.skel.h"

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

#define OBJ_ARENA_SIZE (1ULL << 32)
#define WIDE_ALLOC_SIZE (8 * 1024 * 1024)
#define BIG_OBJ_SIZE 65536
#define LIST_LEN 64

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

static int run_ret(struct bpf_program *prog, const char *name)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts);
	int err = bpf_prog_test_run_opts(bpf_program__fd(prog), &opts);

	if (!ASSERT_OK(err, name))
		return -1;
	return opts.retval;
}

static int run(struct bpf_program *prog, const char *name)
{
	int ret = run_ret(prog, name);

	if (!ASSERT_OK(ret, name))
		return -1;
	return 0;
}

/* Poll the module object's reference count until a deferred release has run. */
static long wait_ref_cnt(struct typed_arena *skel, long want)
{
	int i;

	for (i = 0; i < 500; i++) {
		if (run(skel->progs.read_ref_cnt, "read_ref_cnt"))
			return -1;
		if (skel->bss->ref_cnt == want)
			break;
		usleep(10000);
	}
	return skel->bss->ref_cnt;
}

/* Poll the map's memory usage until it reaches the expected value. */
static long wait_memlock(int map_fd, long want)
{
	long memlock = -1;
	int i;

	for (i = 0; i < 500; i++) {
		memlock = map_memlock(map_fd);
		if (memlock == want)
			break;
		usleep(10000);
	}
	return memlock;
}

/* Poll a fixed allocation until the release of the chunk it names has run. */
static int wait_alloc_at(struct typed_arena *skel)
{
	int i, ret = -1;

	for (i = 0; i < 500; i++) {
		ret = run_ret(skel->progs.alloc_at, "alloc_at");
		if (ret <= 0)
			break;
		usleep(10000);
	}
	return ret;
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

/* Objects persist across invocations, and chunks come and go around them. */
static void test_pages(void)
{
	long ps = getpagesize(), base, base_cnt;
	struct typed_arena *skel;
	void *p;
	int fd;

	skel = typed_arena__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_load"))
		return;
	fd = bpf_map__fd(skel->maps.arena);

	/* The first section has its own page table from registration. */
	base = map_memlock(fd);
	ASSERT_GE(base, ps, "registered");
	if (run(skel->progs.read_ref_cnt, "base_ref_cnt"))
		goto out;
	base_cnt = skel->bss->ref_cnt;

	if (run(skel->progs.alloc, "alloc"))
		goto out;
	ASSERT_EQ(skel->data->page_cnt, 1, "granted");
	p = skel->bss->ptr;
	ASSERT_EQ(map_memlock(fd), base + ps, "after_alloc");
	skel->bss->value = 1;
	if (run(skel->progs.read_value, "first_read"))
		goto out;
	ASSERT_EQ(skel->bss->value, 0, "zeroed");

	skel->bss->value = 42;
	if (run(skel->progs.write_value, "write_value"))
		goto out;
	skel->bss->value = 0;
	if (run(skel->progs.read_value, "read_value"))
		goto out;
	ASSERT_EQ(skel->bss->value, 42, "persisted");

	/* The chunk is taken until released. */
	ASSERT_EQ(run_ret(skel->progs.alloc_at, "alloc_at"), 1, "taken");

	if (run(skel->progs.stash_ref, "stash_ref"))
		goto out;
	ASSERT_EQ(wait_ref_cnt(skel, base_cnt + 1), base_cnt + 1, "ref_stashed");

	/* Release drops the reference after the grace period and returns the memory. */
	if (run(skel->progs.free_pages, "free_pages"))
		goto out;
	ASSERT_EQ(wait_ref_cnt(skel, base_cnt), base_cnt, "ref_dropped");
	ASSERT_EQ(wait_memlock(fd, base), base, "after_free");

	/* The same chunk can be claimed again, and comes back zeroed. */
	ASSERT_EQ(wait_alloc_at(skel), 0, "reclaimed");
	ASSERT_EQ(skel->bss->ptr, p, "same_object");
	if (run(skel->progs.read_value, "read_fresh"))
		goto out;
	ASSERT_EQ(skel->bss->value, 0, "fresh");
	if (run(skel->progs.free_pages, "free_again"))
		goto out;

	/*
	 * An object nobody allocated reads as the dummy object, and the chunk
	 * it faults in stays taken even after a release. Any value casts to an
	 * object, so a small offset names one as well as a pointer does.
	 */
	skel->bss->ptr = (void *)(7 * ps);
	skel->bss->value = 1;
	if (run(skel->progs.read_value, "read_unallocated"))
		goto out;
	ASSERT_EQ(skel->bss->value, 0, "dummy");
	ASSERT_EQ(run_ret(skel->progs.alloc_at, "alloc_scratch_chunk"), 1, "scratch_taken");
	if (run(skel->progs.free_pages, "free_scratch_chunk"))
		goto out;
	/* A later real release serves as a marker for the deferred work. */
	skel->bss->ptr = p;
	if (!ASSERT_OK(wait_alloc_at(skel), "claim_marker") ||
	    run(skel->progs.free_pages, "release_marker"))
		goto out;
	ASSERT_EQ(wait_memlock(fd, base), base, "marker_released");
	skel->bss->ptr = (void *)(7 * ps);
	ASSERT_EQ(run_ret(skel->progs.alloc_at, "alloc_at"), 1, "scratch_kept");
out:
	typed_arena__destroy(skel);
}

/*
 * A typed arena belongs to the program BTF that registered it. Two loads of
 * the same object sharing one arena map carry two BTF objects, so a pointer
 * of one names an object in a different typed arena when the other casts it.
 */
static void test_identity(void)
{
	struct typed_arena *skel1, *skel2 = NULL;

	skel1 = typed_arena__open_and_load();
	if (!ASSERT_OK_PTR(skel1, "open_load1"))
		return;
	skel2 = typed_arena__open();
	if (!ASSERT_OK_PTR(skel2, "open2"))
		goto out;
	if (!ASSERT_OK(bpf_map__reuse_fd(skel2->maps.arena, bpf_map__fd(skel1->maps.arena)),
		       "reuse_fd"))
		goto out;
	if (!ASSERT_OK(typed_arena__load(skel2), "load2"))
		goto out;

	if (run(skel1->progs.alloc, "alloc1"))
		goto out;
	skel1->bss->value = 7;
	if (run(skel1->progs.write_value, "write1"))
		goto out;
	skel2->bss->ptr = skel1->bss->ptr;
	if (run(skel2->progs.read_value, "read2"))
		goto out;
	ASSERT_EQ(skel2->bss->value, 0, "distinct_typed_arena");
	if (run(skel1->progs.read_value, "read1"))
		goto out;
	ASSERT_EQ(skel1->bss->value, 7, "own_typed_arena");
out:
	typed_arena__destroy(skel2);
	typed_arena__destroy(skel1);
}

/* Every page in a sequence of separate release requests must be reclaimed. */
static void test_release_spans(void)
{
	struct typed_arena *skel;
	long ps = getpagesize(), base;
	void *p;
	int fd, i;

	skel = typed_arena__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_load"))
		return;
	fd = bpf_map__fd(skel->maps.arena);
	base = map_memlock(fd);

	skel->data->page_cnt = 8;
	if (run(skel->progs.alloc, "alloc"))
		goto out;
	ASSERT_EQ(skel->data->page_cnt, 8, "granted");
	p = skel->bss->ptr;
	ASSERT_EQ(map_memlock(fd), base + 8 * ps, "after_alloc");

	/* The worker may combine consecutive requests into a single range. */
	skel->data->page_cnt = 1;
	for (i = 0; i < 8; i++) {
		skel->bss->ptr = p + i * ps;
		if (run(skel->progs.free_pages, "free_pages"))
			goto out;
	}
	ASSERT_EQ(wait_memlock(fd, base), base, "all_released");
out:
	typed_arena__destroy(skel);
}

/* A release crossing the upper boundary must leave the entire range alone. */
static void test_release_bounds(void)
{
	long ps = getpagesize(), before;
	struct typed_arena *skel;
	void *p;
	int fd;

	skel = typed_arena__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_load"))
		return;
	fd = bpf_map__fd(skel->maps.arena);
	skel->bss->ptr = (void *)(uintptr_t)(OBJ_ARENA_SIZE - 2 * ps);
	skel->data->page_cnt = 2;
	if (run(skel->progs.alloc_at, "alloc_last_two"))
		goto out;
	p = skel->bss->ptr;
	before = map_memlock(fd);
	skel->data->page_cnt = 3;
	if (run(skel->progs.free_pages, "free_oversized"))
		goto out;
	/* Wait out any prior release by releasing and reclaiming the last page. */
	skel->bss->ptr = p + ps;
	skel->data->page_cnt = 1;
	if (run(skel->progs.free_pages, "free_last"))
		goto out;
	ASSERT_EQ(wait_alloc_at(skel), 0, "last_released");
	ASSERT_EQ(map_memlock(fd), before, "both_backed");
	skel->bss->ptr = p;
	ASSERT_EQ(run_ret(skel->progs.alloc_at, "alloc_at"), 1, "first_still_taken");
	skel->data->page_cnt = 2;
	if (run(skel->progs.free_pages, "free_both"))
		goto out;
	ASSERT_EQ(wait_memlock(fd, before - 2 * ps), before - 2 * ps, "released");
out:
	typed_arena__destroy(skel);
}

/* A one-page release from the second slot must free the first page only. */
static void test_release_interior(void)
{
	long ps = getpagesize(), base;
	struct typed_arena *skel;
	void *p;
	int fd;

	skel = typed_arena__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_load"))
		return;
	fd = bpf_map__fd(skel->maps.arena);
	base = map_memlock(fd);

	skel->data->page_cnt = 2;
	if (run(skel->progs.alloc, "alloc"))
		goto out;
	p = skel->bss->ptr;
	skel->data->page_cnt = 1;
	skel->bss->ptr = p + 16;
	if (run(skel->progs.free_pages, "free_from_second_slot"))
		goto out;
	ASSERT_EQ(wait_memlock(fd, base + ps), base + ps, "one_page_left");
	skel->bss->ptr = p + ps;
	ASSERT_EQ(run_ret(skel->progs.alloc_at, "alloc_at"), 1, "second_page_taken");
	skel->bss->ptr = p;
	ASSERT_EQ(wait_alloc_at(skel), 0, "first_page_released");
out:
	typed_arena__destroy(skel);
}

/*
 * A chunk is released once: a second release of a chunk whose release is
 * queued is refused, so that it cannot take away whatever claims the chunk
 * after the first release has run. The repeated request is made while the
 * worker is waiting out the grace period of the first, which puts it in a
 * later batch; a request that arrives before the worker starts joins the
 * first batch instead and is harmless either way.
 */
static void test_release_once(void)
{
	struct typed_arena *skel;
	void *p1, *p2;
	long base;
	int fd;

	skel = typed_arena__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_load"))
		return;
	fd = bpf_map__fd(skel->maps.arena);
	base = map_memlock(fd);

	if (run(skel->progs.alloc, "alloc1"))
		goto out;
	p1 = skel->bss->ptr;
	if (run(skel->progs.alloc, "alloc2"))
		goto out;
	p2 = skel->bss->ptr;

	skel->bss->ptr = p1;
	if (run(skel->progs.free_pages, "free1"))
		goto out;
	usleep(1000);
	if (run(skel->progs.free_pages, "free1_again"))
		goto out;
	skel->bss->ptr = p2;
	if (run(skel->progs.free_pages, "free2"))
		goto out;

	/* Claim the first chunk again as soon as its release has run, and write to it. */
	skel->bss->ptr = p1;
	ASSERT_EQ(wait_alloc_at(skel), 0, "reclaimed");
	skel->bss->value = 42;
	if (run(skel->progs.write_value, "write_value"))
		goto out;

	/*
	 * The second chunk's release was queued after the repeated one. Once it
	 * has run, so has the repeated one, if it was accepted.
	 */
	skel->bss->ptr = p2;
	ASSERT_EQ(wait_alloc_at(skel), 0, "marker_released");

	skel->bss->ptr = p1;
	skel->bss->value = 0;
	if (run(skel->progs.read_value, "read_value"))
		goto out;
	ASSERT_EQ(skel->bss->value, 42, "kept");

	if (run(skel->progs.free_pages, "free1_final"))
		goto out;
	skel->bss->ptr = p2;
	if (run(skel->progs.free_pages, "free2_final"))
		goto out;
	ASSERT_EQ(wait_memlock(fd, base), base, "released");
out:
	typed_arena__destroy(skel);
}

/* Newly allocated tables remain after the data pages are released. */
static void test_wide_alloc(void)
{
	long ps = getpagesize(), base, tables, nr = WIDE_ALLOC_SIZE / ps;
	struct typed_arena *skel;
	void *p;
	int fd;

	skel = typed_arena__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_load"))
		return;
	fd = bpf_map__fd(skel->maps.arena);
	base = map_memlock(fd);

	skel->data->page_cnt = nr;
	if (run(skel->progs.wide_alloc, "wide_alloc"))
		goto out;
	ASSERT_EQ(skel->data->page_cnt, nr, "granted");
	p = skel->bss->ptr;
	tables = map_memlock(fd) - base - nr * ps;
	/* Section zero already has a table at registration. */
	ASSERT_EQ(tables, (nr - 1) / (ps / 8) * ps, "one_table_per_section");

	/* The last page of the range is usable. */
	skel->bss->ptr = p + (nr - 1) * ps;
	skel->bss->value = 42;
	if (run(skel->progs.wide_touch, "wide_touch"))
		goto out;

	skel->bss->ptr = p;
	if (run(skel->progs.wide_free, "wide_free"))
		goto out;
	ASSERT_EQ(wait_memlock(fd, base + tables), base + tables, "released");
out:
	typed_arena__destroy(skel);
}

/* A fault in an empty PMD must keep the entire scratch table reserved. */
static void test_pmd_rollback(void)
{
	long ps = getpagesize(), slot = ps * (ps / 8), base;
	struct typed_arena *skel;
	int fd;

	skel = typed_arena__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_load"))
		return;
	fd = bpf_map__fd(skel->maps.arena);
	base = map_memlock(fd);

	skel->bss->ptr = (void *)(slot + ps);
	skel->bss->value = 42;
	if (run(skel->progs.write_value, "fault_section"))
		goto out;

	/* Install the last page of the first PMD, then collide with scratch. */
	skel->bss->ptr = (void *)(slot - ps);
	skel->data->page_cnt = 3;
	ASSERT_EQ(run_ret(skel->progs.alloc_at, "alloc_across_pmd"), 1, "collision");
	ASSERT_EQ(wait_memlock(fd, base), base, "prefix_released");
	skel->data->page_cnt = 1;
	if (!ASSERT_OK(wait_alloc_at(skel), "prefix_reusable"))
		goto out;

	skel->bss->ptr = (void *)(2 * slot - ps);
	ASSERT_EQ(run_ret(skel->progs.alloc_at, "alloc_neighbor"), 1, "scratch_section");
	ASSERT_EQ(map_memlock(fd), base + ps, "shared_scratch_table");
	skel->bss->ptr = (void *)(slot + ps);
	skel->bss->value = 0;
	if (run(skel->progs.read_value, "read_scratch"))
		goto out;
	ASSERT_EQ(skel->bss->value, 42, "scratch_preserved");

	/* The PMD immediately after scratch still accepts a private table. */
	skel->bss->ptr = (void *)(2 * slot);
	if (run(skel->progs.alloc_at, "alloc_next_section"))
		goto out;
	ASSERT_EQ(map_memlock(fd), base + 3 * ps, "new_private_table");
out:
	typed_arena__destroy(skel);
}

static void test_rollback(void)
{
	struct typed_arena *skel;
	long base;
	int fd;

	skel = typed_arena__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_load"))
		return;
	fd = bpf_map__fd(skel->maps.arena);
	base = map_memlock(fd);
	if (run(skel->progs.big_collision, "alloc_under_lock"))
		goto out;
	ASSERT_EQ(wait_memlock(fd, base), base, "partial_allocation_released");
	if (run(skel->progs.big_alloc, "alloc_elsewhere"))
		goto out;
	ASSERT_EQ((unsigned long)skel->bss->ptr % OBJ_ARENA_SIZE, BIG_OBJ_SIZE, "skip_scratch");

	/*
	 * For an unhinted allocation, put scratch in the second unit.
	 * The untouched suffix can be used right away. The visible prefix
	 * must be reusable once the worker has drained it.
	 */
	base = map_memlock(fd);
	skel->bss->ptr = (void *)(long)getpagesize();
	if (run(skel->progs.read_value, "fault_second_page"))
		goto out;
	skel->data->page_cnt = 3;
	ASSERT_EQ(run_ret(skel->progs.alloc, "alloc_across_scratch"), 1, "collision");
	skel->data->page_cnt = 1;
	skel->bss->ptr = (void *)(2L * getpagesize());
	if (run(skel->progs.alloc_at, "suffix_reusable"))
		goto out;
	base += getpagesize();
	ASSERT_EQ(wait_memlock(fd, base), base, "prefix_released");
	skel->bss->ptr = NULL;
	ASSERT_EQ(wait_alloc_at(skel), 0, "prefix_reusable");
out:
	typed_arena__destroy(skel);
}

/* An object of more than a page is backed and released as one chunk. */
static void test_multipage(void)
{
	long ps = getpagesize(), base, granted, refs;
	struct typed_arena *skel;
	int fd;

	granted = BIG_OBJ_SIZE > ps ? BIG_OBJ_SIZE / ps : 1;

	skel = typed_arena__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_load"))
		return;
	fd = bpf_map__fd(skel->maps.arena);
	base = map_memlock(fd);

	/* One page requested, the whole object granted. */
	skel->data->page_cnt = 1;
	if (run(skel->progs.big_alloc, "big_alloc"))
		goto out;
	ASSERT_EQ(skel->data->page_cnt, granted, "granted");
	ASSERT_EQ(map_memlock(fd), base + granted * ps, "after_alloc");

	skel->bss->value = 42;
	if (run(skel->progs.big_touch, "big_touch"))
		goto out;

	if (run(skel->progs.read_ref_cnt, "read_ref_cnt"))
		goto out;
	refs = skel->bss->ref_cnt;
	if (run(skel->progs.big_stash, "big_stash"))
		goto out;
	ASSERT_EQ(wait_ref_cnt(skel, refs + 1), refs + 1, "last_page_ref");
	if (run(skel->progs.big_free, "big_free"))
		goto out;
	ASSERT_EQ(wait_ref_cnt(skel, refs), refs, "last_page_dropped");
	ASSERT_EQ(wait_memlock(fd, base), base, "released");
out:
	typed_arena__destroy(skel);
}

/*
 * A list linked through typed pointer fields is walked with no cast, read
 * and written, and its NULL end dereferences object 0 of the slice.
 */
static void test_fields(void)
{
	struct typed_arena *skel;

	skel = typed_arena__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_load"))
		return;
	if (run(skel->progs.list_build, "list_build"))
		goto out;
	if (run(skel->progs.list_sum_values, "list_sum"))
		goto out;
	ASSERT_EQ(skel->bss->list_sum, LIST_LEN * (LIST_LEN + 1) / 2, "sum");
	if (run(skel->progs.list_bump_values, "list_bump"))
		goto out;
	if (run(skel->progs.list_sum_values, "list_sum_bumped"))
		goto out;
	ASSERT_EQ(skel->bss->list_sum, LIST_LEN * (LIST_LEN + 1) / 2 + LIST_LEN, "sum_bumped");

	skel->bss->value = 4242;
	if (run(skel->progs.list_deref_end, "list_deref_end"))
		goto out;
	ASSERT_EQ(skel->bss->list_sum, 4242, "null_is_object_zero");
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

static void test_async(void)
{
	struct typed_arena_async *skel;
	int i, ret = -1;
	void *ptr;

	skel = typed_arena_async__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_load"))
		return;
	/* Check the actual callback arguments outside the verifier's NULL-key assumption. */
	skel->bss->timer_key = skel->bss->wq_key = skel->bss->tw_key = ~0ULL;
	if (run(skel->progs.on_scratch, "on_scratch") ||
	    run(skel->progs.alloc_init, "alloc_init") ||
	    run(skel->progs.start_callbacks, "start_callbacks"))
		goto out;
	for (i = 0; i < 500; i++) {
		if (READ_ONCE(skel->bss->timer_fired) == 2 && READ_ONCE(skel->bss->wq_fired) &&
		    READ_ONCE(skel->bss->tw_fired))
			break;
		usleep(10000);
	}
	ASSERT_EQ(skel->bss->timer_fired, 2, "timer_rearmed");
	ASSERT_EQ(skel->bss->wq_fired, 1, "workqueue");
	ASSERT_EQ(skel->bss->tw_fired, 1, "task_work");
	ASSERT_EQ(skel->bss->timer_key, 0, "timer_key");
	ASSERT_EQ(skel->bss->wq_key, 0, "wq_key");
	ASSERT_EQ(skel->bss->tw_key, 0, "tw_key");

	ptr = skel->bss->ptr;
	if (run(skel->progs.release_pending, "release_pending"))
		goto out;
	for (i = 0; i < 500; i++) {
		ret = run_ret(skel->progs.alloc_init, "reclaim");
		if (ret != 1)
			break;
		usleep(10000);
	}
	if (!ASSERT_OK(ret, "reinitialized"))
		goto out;
	ASSERT_EQ(skel->bss->ptr, ptr, "same_slot");

	skel->bss->wq_fired = 0;
	if (run(skel->progs.release_from_wq, "release_from_wq"))
		goto out;
	for (i = 0; i < 500 && !READ_ONCE(skel->bss->wq_fired); i++)
		usleep(10000);
	ASSERT_EQ(skel->bss->wq_fired, 1, "released_in_callback");
out:
	typed_arena_async__destroy(skel);
}

/* Dropping the last user reference must break the arena -> callback -> program -> arena cycle. */
static void test_async_uref(void)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts);
	struct typed_arena_async *skel;
	struct bpf_map_info info = {};
	__u32 len = sizeof(info), id;
	int prog_fd, map_fd, i, err;

	skel = typed_arena_async__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_load"))
		return;
	err = bpf_map_get_info_by_fd(bpf_map__fd(skel->maps.arena), &info, &len);
	if (!ASSERT_OK(err, "map_info") || run(skel->progs.alloc_init, "alloc_init") ||
	    run(skel->progs.arm_pending, "arm_pending")) {
		typed_arena_async__destroy(skel);
		return;
	}
	/* Keep the arena alive without retaining a user reference to it. */
	prog_fd = dup(bpf_program__fd(skel->progs.reopen_timer));
	typed_arena_async__destroy(skel);
	if (!ASSERT_OK_FD(prog_fd, "dup_prog"))
		return;
	map_fd = bpf_map_get_fd_by_id(info.id);
	if (!ASSERT_OK_FD(map_fd, "reopen_arena")) {
		close(prog_fd);
		return;
	}
	for (i = 0; i < 500; i++) {
		err = bpf_prog_test_run_opts(prog_fd, &opts);
		if (err || (int)opts.retval != -ENOENT)
			break;
		usleep(10000);
	}
	if (ASSERT_OK(err, "run_reopen_timer"))
		ASSERT_OK((int)opts.retval, "reopen_timer");
	close(prog_fd);
	close(map_fd);

	/* Opening the map by ID here would give it another user reference. */
	for (i = 0; i < 500; i++) {
		err = bpf_map_get_next_id(info.id - 1, &id);
		if (err == -ENOENT || (!err && id != info.id))
			return;
		if (!ASSERT_OK(err, "get_next_id"))
			return;
		usleep(10000);
	}
	ASSERT_NEQ(id, info.id, "arena_released");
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
	if (test__start_subtest("pages"))
		test_pages();
	if (test__start_subtest("identity"))
		test_identity();
	if (test__start_subtest("release_spans"))
		test_release_spans();
	if (test__start_subtest("release_bounds"))
		test_release_bounds();
	if (test__start_subtest("release_interior"))
		test_release_interior();
	if (test__start_subtest("release_once"))
		test_release_once();
	if (test__start_subtest("wide_alloc"))
		test_wide_alloc();
	if (test__start_subtest("rollback"))
		test_rollback();
	if (test__start_subtest("pmd_rollback"))
		test_pmd_rollback();
	if (test__start_subtest("multipage"))
		test_multipage();
	if (test__start_subtest("fields"))
		test_fields();
	if (test__start_subtest("untyped_map"))
		test_untyped_map();
	if (test__start_subtest("async"))
		test_async();
	if (test__start_subtest("async_uref"))
		test_async_uref();
}
