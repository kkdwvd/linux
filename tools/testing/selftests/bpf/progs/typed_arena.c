// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include "bpf_experimental.h"
#include "bpf_arena_common.h"
#include "../test_kmods/bpf_testmod_kfunc.h"

struct {
	__uint(type, BPF_MAP_TYPE_ARENA);
	__uint(map_flags, BPF_F_MMAPABLE);
	/* Three chunks of struct big_obj with 4 KiB pages */
	__uint(max_entries, 48);
#ifdef __TARGET_ARCH_arm64
	__ulong(map_extra, 0x1ull << 32);
#else
	__ulong(map_extra, 0x1ull << 44);
#endif
} arena SEC(".maps");

/* 32 bytes, in 32-byte slots. The timer is there for a helper to touch. */
struct obj {
	struct prog_test_ref_kfunc __kptr *ref;
	__u64 value;
	struct bpf_timer timer;
};

/*
 * The address of an object, set by user space between runs. The programs
 * cast it, so any value names an object.
 */
void *addr;

/*
 * bpf_arena_type_cast() of bpf_experimental.h needs clang to emit its typedef
 * and load the typedef's ID. With another compiler and no builtin, the cast
 * does not work, and typed_arena_setup() skips the tests.
 */
#if defined(__clang__) || defined(__BPF_FEATURE_ARENA_TYPE_CAST)
bool skip_tests __attribute__((__section__(".data"))) = false;
#else
bool skip_tests = true;
#endif

/* The cast registers a typed arena, so this loads only where the kernel has them. */
SEC("typed_arena")
int probe(void *ctx)
{
	struct obj *o = bpf_arena_type_cast(addr, struct obj);

	barrier_var(o);
	return 0;
}

/* The cast registers a typed arena, then the load fails. */
SEC("!typed_arena")
int cast_then_fail(void *ctx)
{
	struct obj *o = bpf_arena_type_cast(addr, struct obj);

	o->ref = NULL;
	return 0;
}

#define CLOCK_MONOTONIC 1
#define TYPE_ID(T) bpf_core_type_id_local(T)

/* The number of pages to allocate or free */
__u32 page_cnt = 1;
/* The page count after the last allocation: the pages mapped, or page_cnt if it failed */
__u32 alloc_cnt;
/* What read_value() read, and what write_value() writes */
__u64 value;
/* See read_ref_cnt() */
__u64 ref_cnt;

SEC("typed_arena")
int alloc_any(void *ctx)
{
	__u32 cnt = page_cnt;
	struct obj *o;

	o = bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct obj), NULL, &cnt, NUMA_NO_NODE);
	alloc_cnt = cnt;
	if (!o)
		return 1;
	addr = o;
	return 0;
}

/* Allocate the chunk of addr. Return 0 if that worked, 1 if not. */
SEC("typed_arena")
int alloc_at(void *ctx)
{
	struct obj *o = bpf_arena_type_cast(addr, struct obj);
	__u32 cnt = page_cnt;

	o = bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct obj), o, &cnt, NUMA_NO_NODE);
	alloc_cnt = cnt;
	return !o;
}

SEC("typed_arena")
int free_at(void *ctx)
{
	bpf_typed_arena_free_pages(&arena, bpf_arena_type_cast(addr, struct obj), page_cnt);
	return 0;
}

/*
 * Free the object at addr. The free worker waits for the programs that run, so
 * the object keeps its value, and its chunk cannot be allocated, until the end.
 */
SEC("typed_arena")
int free_is_deferred(void *ctx)
{
	struct obj *o = bpf_arena_type_cast(addr, struct obj);
	__u64 old = o->value;
	__u32 cnt = 1;

	bpf_typed_arena_free_pages(&arena, o, 1);
	barrier();
	if (o->value != old)
		return 1;
	return bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct obj), o, &cnt, NUMA_NO_NODE) != NULL;
}

SEC("typed_arena")
int free_twice(void *ctx)
{
	struct obj *o = bpf_arena_type_cast(addr, struct obj);

	bpf_typed_arena_free_pages(&arena, o, 1);
	bpf_typed_arena_free_pages(&arena, o, 1);
	return 0;
}

/* Frees that do nothing, see test_free_bad_input() */
SEC("typed_arena")
int free_bad_input(void *ctx)
{
	struct obj *o = bpf_arena_type_cast(addr, struct obj);
	void __arena *page;

	page = bpf_arena_alloc_pages(&arena, NULL, 1, NUMA_NO_NODE, 0);
	if (!page)
		return 1;
	bpf_typed_arena_free_pages(&arena, &value, 1);
	/* The user address of the page. A cast to void * keeps only its low 32 bits. */
	bpf_typed_arena_free_pages(&arena, (void *)(long)page, 1);
	bpf_typed_arena_free_pages(&arena, o, 0);
	return 0;
}

SEC("typed_arena")
int read_value(void *ctx)
{
	struct obj *o = bpf_arena_type_cast(addr, struct obj);

	value = o->value;
	return 0;
}

SEC("typed_arena")
int write_value(void *ctx)
{
	struct obj *o = bpf_arena_type_cast(addr, struct obj);

	o->value = value;
	return 0;
}

/* Put a new reference to the test module's object in the kptr of the object at addr. */
SEC("typed_arena")
int stash_ref(void *ctx)
{
	struct prog_test_ref_kfunc *p;
	unsigned long sp = 0;
	struct obj *o;

	p = bpf_kfunc_call_test_acquire(&sp);
	if (!p)
		return 1;
	o = bpf_arena_type_cast(addr, struct obj);
	p = bpf_kptr_xchg(&o->ref, p);
	if (p)
		bpf_kfunc_call_test_release(p);
	return 0;
}

/* The reference count of the test module's object, less the reference taken here */
SEC("typed_arena")
int read_ref_cnt(void *ctx)
{
	struct prog_test_ref_kfunc *p;
	unsigned long sp = 0;

	p = bpf_kfunc_call_test_acquire(&sp);
	if (!p)
		return 1;
	ref_cnt = p->cnt.refs.counter - 1;
	bpf_kfunc_call_test_release(p);
	return 0;
}

/* A helper touches the object at addr. */
SEC("typed_arena")
int helper_touch(void *ctx)
{
	struct obj *o = bpf_arena_type_cast(addr, struct obj);

	return bpf_timer_init(&o->timer, &arena, CLOCK_MONOTONIC);
}

SEC("typed_arena")
int store_holding_ref(void *ctx)
{
	struct prog_test_ref_kfunc *p;
	unsigned long sp = 0;
	struct obj *o;

	p = bpf_kfunc_call_test_acquire(&sp);
	if (!p)
		return 1;
	o = bpf_arena_type_cast(addr, struct obj);
	o->value = value;
	bpf_kfunc_call_test_release(p);
	return 0;
}

SEC("typed_arena")
int helper_holding_ref(void *ctx)
{
	struct prog_test_ref_kfunc *p;
	unsigned long sp = 0;
	struct obj *o;

	p = bpf_kfunc_call_test_acquire(&sp);
	if (!p)
		return 1;
	o = bpf_arena_type_cast(addr, struct obj);
	bpf_timer_init(&o->timer, &arena, CLOCK_MONOTONIC);
	bpf_kfunc_call_test_release(p);
	return 0;
}

/* 64 KiB, a chunk of several pages, with a timer and a kptr in its last page */
struct big_obj {
	struct prog_test_ref_kfunc __kptr *ref;
	__u64 value;
	char pad[65536 - 24 - sizeof(struct bpf_timer)];
	struct bpf_timer timer;
	struct prog_test_ref_kfunc __kptr *tail;
};

struct bpf_spin_lock alloc_lock __hidden SEC(".data.alloc_lock");

/* Allocate page_cnt pages anywhere, under a BPF spin lock, where the kfunc must not sleep. */
SEC("typed_arena")
int big_alloc(void *ctx)
{
	__u32 cnt = page_cnt;
	struct big_obj *o;

	bpf_spin_lock(&alloc_lock);
	o = bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct big_obj), NULL, &cnt, NUMA_NO_NODE);
	bpf_spin_unlock(&alloc_lock);
	alloc_cnt = cnt;
	if (!o)
		return 1;
	addr = o;
	return 0;
}

/* Free page_cnt pages at addr in a program that cannot sleep, under a BPF spin lock */
SEC("tc")
int free_locked(void *ctx)
{
	bpf_spin_lock(&alloc_lock);
	bpf_typed_arena_free_pages(&arena, addr, page_cnt);
	bpf_spin_unlock(&alloc_lock);
	return 0;
}

/* Allocate the chunk of addr. Return 0 if that worked, 1 if not. */
SEC("typed_arena")
int big_alloc_at(void *ctx)
{
	struct big_obj *o = bpf_arena_type_cast(addr, struct big_obj);
	__u32 cnt = page_cnt;

	o = bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct big_obj), o, &cnt, NUMA_NO_NODE);
	alloc_cnt = cnt;
	return !o;
}

SEC("typed_arena")
int big_free(void *ctx)
{
	bpf_typed_arena_free_pages(&arena, bpf_arena_type_cast(addr, struct big_obj), page_cnt);
	return 0;
}

/* Write the first and the last scalar byte of the object at addr and read them back. */
SEC("typed_arena")
int big_write_ends(void *ctx)
{
	struct big_obj *o = bpf_arena_type_cast(addr, struct big_obj);

	o->value = 1;
	o->pad[sizeof(o->pad) - 1] = 2;
	barrier_var(o);
	return o->value != 1 || o->pad[sizeof(o->pad) - 1] != 2;
}

SEC("typed_arena")
int big_stash_tail(void *ctx)
{
	struct prog_test_ref_kfunc *p;
	unsigned long sp = 0;
	struct big_obj *o;

	p = bpf_kfunc_call_test_acquire(&sp);
	if (!p)
		return 1;
	o = bpf_arena_type_cast(addr, struct big_obj);
	p = bpf_kptr_xchg(&o->tail, p);
	if (p)
		bpf_kfunc_call_test_release(p);
	return 0;
}

/* A helper touches the last page of the object at addr. */
SEC("typed_arena")
int big_helper_touch_tail(void *ctx)
{
	struct big_obj *o = bpf_arena_type_cast(addr, struct big_obj);

	return bpf_timer_init(&o->timer, &arena, CLOCK_MONOTONIC);
}

char _license[] SEC("license") = "GPL";
