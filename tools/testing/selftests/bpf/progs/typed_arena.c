// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include "bpf_experimental.h"
#include "bpf_arena_common.h"
#include "../test_kmods/bpf_testmod_kfunc.h"

struct {
	__uint(type, BPF_MAP_TYPE_ARENA);
	__uint(map_flags, BPF_F_MMAPABLE | BPF_F_TYPED_ARENA);
	__uint(max_entries, 8);
#ifdef __TARGET_ARCH_arm64
	__ulong(map_extra, 0x1ull << 32);
#else
	__ulong(map_extra, 0x1ull << 44);
#endif
} arena SEC(".maps");

struct obj {
	struct prog_test_ref_kfunc __kptr *ref;
	__u64 value;
};

struct wide_obj {
	struct prog_test_ref_kfunc __kptr *ref;
	__u64 value;
};

/* A 64 KiB object with a kptr in its last page, too. */
struct big_obj {
	struct prog_test_ref_kfunc __kptr *ref;
	__u64 value;
	char pad[65536 - 24];
	struct prog_test_ref_kfunc __kptr *tail;
};

/* 32-byte slots, linked through a typed pointer field */
struct arena_list_node {
	struct prog_test_ref_kfunc __kptr *ref;
	struct arena_list_node *next;
	__u64 value;
};

#define LIST_LEN 64
/* Objects sit at slot strides, the power of two covering the struct, not at sizeof. */
#define NODE_SLOT 32

/* An object as an opaque 64-bit value user space hands back; any value casts to an object. */
void *ptr;
/* Pages requested; the allocator writes back what it granted. */
__u32 page_cnt = 1;
__u64 value;
__u64 ref_cnt;
void *list_head;
__u64 list_sum;

#define TYPE_ID(T) bpf_core_type_id_local(T)

SEC("typed_arena")
int alloc(void *ctx)
{
	struct obj *o;

	o = bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct obj), NULL, &page_cnt, NUMA_NO_NODE);
	if (!o)
		return 1;
	ptr = o;
	return 0;
}

/* Take the chunks at ptr: 0 when granted, 1 when refused. */
SEC("typed_arena")
int alloc_at(void *ctx)
{
	struct obj *hint, *o;

	hint = bpf_typed_arena_cast(ptr, struct obj);
	o = bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct obj), hint, &page_cnt, NUMA_NO_NODE);
	if (!o)
		return 1;
	ptr = o;
	return o != hint;
}

SEC("typed_arena")
int free_pages(void *ctx)
{
	struct obj *o = bpf_typed_arena_cast(ptr, struct obj);

	bpf_typed_arena_free_pages(&arena, TYPE_ID(struct obj), o, page_cnt);
	return 0;
}

/* Register struct obj, then fail verification on the direct kptr load. */
SEC("!typed_arena")
int load_rejected(void *ctx)
{
	struct obj *o = bpf_typed_arena_cast(ptr, struct obj);

	return o->ref != NULL;
}

SEC("typed_arena")
int write_value(void *ctx)
{
	struct obj *o;

	o = bpf_typed_arena_cast(ptr, struct obj);
	o->value = value;
	return 0;
}

SEC("typed_arena")
int read_value(void *ctx)
{
	struct obj *o;

	o = bpf_typed_arena_cast(ptr, struct obj);
	value = o->value;
	return 0;
}

/* Leave a reference to the test module's object in the kptr field. */
SEC("typed_arena")
int stash_ref(void *ctx)
{
	struct prog_test_ref_kfunc *p, *old;
	unsigned long sp = 0;
	struct obj *o;

	p = bpf_kfunc_call_test_acquire(&sp);
	if (!p)
		return 1;
	o = bpf_typed_arena_cast(ptr, struct obj);
	old = bpf_kptr_xchg(&o->ref, p);
	if (old)
		bpf_kfunc_call_test_release(old);
	return 0;
}

SEC("typed_arena")
int read_ref_cnt(void *ctx)
{
	struct prog_test_ref_kfunc *p;
	unsigned long sp = 0;

	p = bpf_kfunc_call_test_acquire(&sp);
	if (!p)
		return 1;
	/* the acquire above holds one */
	ref_cnt = p->cnt.refs.counter - 1;
	bpf_kfunc_call_test_release(p);
	return 0;
}

SEC("typed_arena")
int wide_alloc(void *ctx)
{
	struct wide_obj *o;

	o = bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct wide_obj), NULL, &page_cnt,
					NUMA_NO_NODE);
	if (!o)
		return 1;
	ptr = o;
	return 0;
}

/* Write the value into the object at ptr and read it back. */
SEC("typed_arena")
int wide_touch(void *ctx)
{
	struct wide_obj *o;

	o = bpf_typed_arena_cast(ptr, struct wide_obj);
	o->value = value;
	barrier_var(o);
	return o->value != value;
}

SEC("typed_arena")
int wide_free(void *ctx)
{
	struct wide_obj *o = bpf_typed_arena_cast(ptr, struct wide_obj);

	bpf_typed_arena_free_pages(&arena, TYPE_ID(struct wide_obj), o, page_cnt);
	return 0;
}

SEC("typed_arena")
int big_alloc(void *ctx)
{
	struct big_obj *o;

	o = bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct big_obj), NULL, &page_cnt,
					NUMA_NO_NODE);
	if (!o)
		return 1;
	ptr = o;
	return 0;
}

/* Write and read scalar fields on both ends of the object. */
SEC("typed_arena")
int big_touch(void *ctx)
{
	struct big_obj *o;

	o = bpf_typed_arena_cast(ptr, struct big_obj);
	o->value = value;
	o->pad[sizeof(o->pad) - 1] = 1;
	barrier_var(o);
	return o->value != value || o->pad[sizeof(o->pad) - 1] != 1;
}

SEC("typed_arena")
int big_stash(void *ctx)
{
	struct prog_test_ref_kfunc *p, *old;
	struct big_obj *o;
	unsigned long sp = 0;

	o = bpf_typed_arena_cast(ptr, struct big_obj);
	p = bpf_kfunc_call_test_acquire(&sp);
	if (!p)
		return 1;
	old = bpf_kptr_xchg(&o->tail, p);
	if (old)
		bpf_kfunc_call_test_release(old);
	return 0;
}

struct bpf_spin_lock alloc_lock __hidden SEC(".data.alloc_lock");

/*
 * Fault in the last page of a slot in the private first section. A fixed
 * allocation collides with scratch after installing the preceding pages.
 * The lock forces the allocator to defer the TLB flush and page frees.
 */
SEC("typed_arena")
int big_collision(void *ctx)
{
	struct big_obj *o, *hint;
	__u32 cnt = 1;

	hint = bpf_typed_arena_cast(ptr, struct big_obj);
	hint->pad[sizeof(hint->pad) - 1] = 42;
	bpf_spin_lock(&alloc_lock);
	o = bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct big_obj), hint, &cnt, NUMA_NO_NODE);
	bpf_spin_unlock(&alloc_lock);
	return o != NULL;
}

SEC("typed_arena")
int big_free(void *ctx)
{
	struct big_obj *o = bpf_typed_arena_cast(ptr, struct big_obj);

	bpf_typed_arena_free_pages(&arena, TYPE_ID(struct big_obj), o, page_cnt);
	return 0;
}

/* A page of nodes, the first LIST_LEN linked in order with values 1..LIST_LEN, ending in NULL. */
SEC("typed_arena")
int list_build(void *ctx)
{
	struct arena_list_node *n;
	__u32 cnt = 1;
	void *page;
	int i;

	page = bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct arena_list_node), NULL, &cnt,
					   NUMA_NO_NODE);
	if (!page)
		return 1;
	for (i = 0; i < LIST_LEN; i++) {
		n = bpf_typed_arena_cast(page + i * NODE_SLOT, struct arena_list_node);
		n->value = i + 1;
		if (i + 1 < LIST_LEN)
			n->next = bpf_typed_arena_cast(page + (i + 1) * NODE_SLOT,
							       struct arena_list_node);
		else
			n->next = NULL;
	}
	list_head = page;
	return 0;
}

/*
 * Walk the list through its typed pointer fields with no cast; the NULL that
 * ends it is compared raw.
 */
SEC("typed_arena")
int list_sum_values(void *ctx)
{
	struct arena_list_node *n;
	__u64 sum = 0;
	int i;

	n = bpf_typed_arena_cast(list_head, struct arena_list_node);
	for (i = 0; n && i < LIST_LEN + 1; i++) {
		sum += n->value;
		n = n->next;
	}
	list_sum = sum;
	return 0;
}

SEC("typed_arena")
int list_bump_values(void *ctx)
{
	struct arena_list_node *n;
	int i;

	n = bpf_typed_arena_cast(list_head, struct arena_list_node);
	for (i = 0; n && i < LIST_LEN + 1; i++) {
		n->value += 1;
		n = n->next;
	}
	return 0;
}

/*
 * Dereference the NULL that ends the list: it lands on object 0 of the node
 * slice, marked with the value first through a NULL pointer held directly.
 */
SEC("typed_arena")
int list_deref_end(void *ctx)
{
	struct arena_list_node *zero = NULL, *n, *m;
	int i;

	/*
	 * The compiler treats a NULL dereference as undefined and would drop
	 * the store, the checks and the last hop; the barriers keep each
	 * pointer opaque so that the store, the walk and the final dereference
	 * are emitted.
	 */
	zero = bpf_typed_arena_cast(zero, struct arena_list_node);
	zero->value = value;
	n = bpf_typed_arena_cast(list_head, struct arena_list_node);
	for (i = 0; i < LIST_LEN; i++) {
		m = n->next;
		barrier_var(m);
		if (!m)
			break;
		n = m;
	}
	m = n->next;
	barrier_var(m);
	list_sum = m->value;
	return 0;
}

char _license[] SEC("license") = "GPL";
