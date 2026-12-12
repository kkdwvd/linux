// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

#include <vmlinux.h>
#include <errno.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"
#include "bpf_arena_common.h"

#ifdef __TARGET_ARCH_arm64
#define ARENA_VM_START ((1ull << 32) | (~0u - __PAGE_SIZE * 2 + 1))
#else
#define ARENA_VM_START ((1ull << 44) | (~0u - __PAGE_SIZE * 2 + 1))
#endif

struct {
	__uint(type, BPF_MAP_TYPE_ARENA);
	__uint(map_flags, BPF_F_MMAPABLE | BPF_F_TYPED_ARENA);
	__uint(max_entries, 2);
	__ulong(map_extra, ARENA_VM_START);
} arena SEC(".maps");

/* 16-byte slots in a 4 GiB region. */
struct typed_obj {
	struct task_struct __kptr *task;
	__u64 value;
};

/* 32-byte slot */
struct other_obj {
	struct task_struct __kptr *task;
	__u64 a;
	__u64 b;
};

/* Zero selects the first slot of each region. */
void *ptr;

SEC("typed_arena")
__description("a cast masks the value into a slot and adds the typed arena base")
__success __retval(0) __log_level(2)
__msg("typed arena for struct typed_obj: slot 16 bytes")
__msg("R{{[0-9]}}=typed_arena_ptr_typed_obj(")
__xlated("w{{[0-9]}} &= -16")
__xlated("r13 = 0x{{[0-9a-f]+}}")
__xlated("r{{[0-9]}} += r13")
int cast_lowers_to_mask_and_base(void *ctx)
{
	struct typed_obj *obj;

	obj = bpf_typed_arena_cast(ptr, struct typed_obj);
	return obj->value;
}

SEC("typed_arena")
__description("a cast keeps bit 31 and discards the high 32 bits")
__success __retval(0)
int cast_full_offset(void *ctx)
{
	struct typed_obj *first, *upper, *same;

	first = bpf_typed_arena_cast(NULL, struct typed_obj);
	upper = bpf_typed_arena_cast(0x80000000ULL, struct typed_obj);
	same = bpf_typed_arena_cast(0xffffffff80000000ULL, struct typed_obj);
	return upper == first || upper != same;
}

SEC("typed_arena")
__description("any 64-bit value casts: a raw arena pointer lands on an object")
__success __retval(0)
int cast_raw_arena_pointer(void *ctx)
{
	struct typed_obj *obj;
	void __arena *page;

	page = bpf_arena_alloc_pages(&arena, NULL, 1, NUMA_NO_NODE, 0);
	if (!page)
		return 1;
	obj = bpf_typed_arena_cast((void *)page, struct typed_obj);
	obj->value = 3;
	return obj->value - 3;
}

SEC("typed_arena")
__description("a typed pointer casts to itself, and to another type without knowing the source")
__success __retval(0)
int cast_typed_pointer_again(void *ctx)
{
	struct typed_obj *obj, *again;
	struct other_obj *other;
	void *opaque;

	obj = bpf_typed_arena_cast(ptr, struct typed_obj);
	opaque = obj;
	again = bpf_typed_arena_cast(opaque, struct typed_obj);
	if (again != obj)
		return 1;
	other = bpf_typed_arena_cast(obj, struct other_obj);
	other->a = 1;
	return other->a - 1;
}

/*
 * The same struct lives in allocated objects, in map values and on the stack,
 * and receive the same cast there, too. Such a cast
 * is the identity: the pointer keeps its type and its state, nothing is
 * lowered, and the access follows that pointer's own rules. These programs
 * need no arena, since nothing in them is sanitized.
 */
SEC("typed_arena")
__description("a cast of an allocated object of a typed struct is the identity")
__success __retval(0) __log_level(2)
__msg("typed_arena_cast(r{{[0-9]}}, {{[0-9]+}})")
__msg("R{{[0-9]}}=ptr_typed_obj(")
int cast_allocated_object_is_identity(void *ctx)
{
	struct typed_obj *obj;

	obj = bpf_obj_new(struct typed_obj);
	if (!obj)
		return 1;
	obj = bpf_typed_arena_cast(obj, struct typed_obj);
	obj->value = 1;
	bpf_obj_drop(obj);
	return 0;
}

struct value_with_typed {
	__u64 pad;
	struct typed_obj obj;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct value_with_typed);
} typed_in_map SEC(".maps");

SEC("typed_arena")
__description("a cast of a typed struct inside a map value is the identity")
__success __retval(0) __log_level(2)
__msg("typed_arena_cast(r{{[0-9]}}, {{[0-9]+}})")
__msg("R{{[0-9]}}=map_value(")
int cast_map_value_is_identity(void *ctx)
{
	struct value_with_typed *v;
	struct typed_obj *obj;
	__u32 key = 0;

	v = bpf_map_lookup_elem(&typed_in_map, &key);
	if (!v)
		return 1;
	obj = bpf_typed_arena_cast(&v->obj, struct typed_obj);
	obj->value = 1;
	return 0;
}

SEC("typed_arena")
__description("a cast of a typed struct on the stack is the identity")
__success __retval(0) __log_level(2)
__msg("typed_arena_cast(r{{[0-9]}}, {{[0-9]+}})")
__msg("R{{[0-9]}}=fp-")
int cast_stack_object_is_identity(void *ctx)
{
	struct typed_obj local = {};
	struct typed_obj *obj = &local;

	obj = bpf_typed_arena_cast(obj, struct typed_obj);
	obj->value = 1;
	return local.value - 1;
}

SEC("typed_arena/no_map")
__description("the cast needs the program's arena")
__failure __msg("typed_arena_cast insn can only be used in a program that has an associated arena")
int cast_needs_arena(void *ctx)
{
	struct typed_obj *obj;

	obj = bpf_typed_arena_cast(ptr, struct typed_obj);
	return obj->value;
}

struct locked_obj {
	struct bpf_spin_lock lock;
	__u64 value;
};

SEC("typed_arena")
__description("spin locks are not supported in typed arena objects yet")
__failure __msg("struct locked_obj field bpf_spin_lock is not supported in a typed arena")
int cast_rejects_spin_lock(void *ctx)
{
	struct locked_obj *obj;

	obj = bpf_typed_arena_cast(ptr, struct locked_obj);
	return obj->value;
}

struct res_locked_obj {
	struct bpf_res_spin_lock lock;
	__u64 value;
};

SEC("typed_arena")
__description("resilient spin locks are not supported in typed arena objects yet")
__failure __msg("struct res_locked_obj field bpf_res_spin_lock is not supported in a typed arena")
int cast_rejects_res_spin_lock(void *ctx)
{
	struct res_locked_obj *obj;

	obj = bpf_typed_arena_cast(ptr, struct res_locked_obj);
	return obj->value;
}

struct refcount_obj {
	struct bpf_refcount ref;
	struct task_struct __kptr *task;
	__u64 value;
};

SEC("typed_arena")
__description("refcounts are not supported in typed arena objects")
__failure __msg("struct refcount_obj field bpf_refcount is not supported in a typed arena")
int cast_rejects_refcount(void *ctx)
{
	struct refcount_obj *obj;

	obj = bpf_typed_arena_cast(ptr, struct refcount_obj);
	return obj->value;
}

struct list_node_obj {
	struct bpf_list_node node;
	__u64 value;
};

struct list_obj {
	struct bpf_list_head head __contains(list_node_obj, node);
	struct bpf_spin_lock lock;
};

/* The node structs must reach the BTF for the contains tags to resolve; nothing else uses them. */
struct list_node_obj *list_node_in_btf;

SEC("typed_arena")
__description("list heads are not supported in typed arena objects")
__failure __msg("struct list_obj field bpf_list_head is not supported in a typed arena")
int cast_rejects_list_head(void *ctx)
{
	struct list_obj *obj;

	obj = bpf_typed_arena_cast(ptr, struct list_obj);
	return obj == NULL;
}

struct rb_node_obj {
	struct bpf_rb_node node;
	__u64 value;
};

struct rb_obj {
	struct bpf_rb_root root __contains(rb_node_obj, node);
	struct bpf_spin_lock lock;
};

struct rb_node_obj *rb_node_in_btf;

SEC("typed_arena")
__description("rbtree roots are not supported in typed arena objects")
__failure __msg("struct rb_obj field bpf_rb_root is not supported in a typed arena")
int cast_rejects_rb_root(void *ctx)
{
	struct rb_obj *obj;

	obj = bpf_typed_arena_cast(ptr, struct rb_obj);
	return obj == NULL;
}

#if defined(__TARGET_ARCH_x86)
/* No supported architecture with 4 KiB pages has a PMD this large. */
struct oversized_obj {
	struct task_struct __kptr *task;
	char pad[8 * 1024 * 1024];
};

SEC("typed_arena")
__description("a slot must fit within one PMD")
__failure __msg("struct oversized_obj does not fit its typed arena: slot larger than a PMD")
int size_rejects_oversized(void *ctx)
{
	struct oversized_obj *obj;

	obj = bpf_typed_arena_cast(ptr, struct oversized_obj);
	return obj->pad[0];
}
#endif

/* 16 KiB slot. */
struct big_obj {
	struct task_struct __kptr *task;
	char pad[8192];
};

SEC("typed_arena")
__description("an object larger than a page takes a slot of whole pages")
__success __retval(0) __log_level(2)
__msg("typed arena for struct big_obj: slot 16384 bytes")
int size_object_beyond_a_page(void *ctx)
{
	struct big_obj *obj;

	obj = bpf_typed_arena_cast(ptr, struct big_obj);
	obj->pad[0] = 1;
	obj->pad[8191] = 2;
	return obj->pad[0] + obj->pad[8191] - 3;
}

SEC("typed_arena")
__description("casting an interior pointer rounds it back to the start of its slot")
__success __retval(0)
int cast_interior_pointer(void *ctx)
{
	struct typed_obj *obj, *again;
	void *p;

	obj = bpf_typed_arena_cast(ptr, struct typed_obj);
	p = (void *)obj + 8;
	barrier_var(p);
	again = bpf_typed_arena_cast(p, struct typed_obj);
	return obj != again;
}

SEC("typed_arena")
__description("one cast can sanitize an interior pointer and preserve a slot pointer")
__success __retval(0)
__xlated("w{{[0-9]}} &= -16")
__xlated("...")
__xlated("w{{[0-9]}} &= -16")
int cast_interior_or_start(void *ctx)
{
	struct typed_obj *obj, *again;
	void *p;

	obj = bpf_typed_arena_cast(ptr, struct typed_obj);
	p = obj;
	if (bpf_get_prandom_u32() & 1) {
		p += 8;
		barrier_var(p);
	}
	again = bpf_typed_arena_cast(p, struct typed_obj);
	return obj != again;
}

SEC("typed_arena")
__description("a 32-bit copy of a typed pointer is a scalar, as for any pointer a privileged program holds")
__success __retval(0) __log_level(2)
__msg("R2=scalar(smin=0,smax=umax=0xffffffff,var_off=(0x0; 0xffffffff))")
int narrow_copy_yields_scalar(void *ctx)
{
	struct typed_obj *obj;

	obj = bpf_typed_arena_cast(ptr, struct typed_obj);
	asm volatile("r1 = %[p];"
		     "w2 = w1;"
		     :: [p] "r"(obj)
		     : "r1", "r2");
	return 0;
}

SEC("typed_arena")
__description("a narrow spill of a typed pointer reloads as a scalar")
__failure __msg("R1 invalid mem access 'scalar'")
int narrow_spill_is_scalar(void *ctx)
{
	struct typed_obj *obj;

	obj = bpf_typed_arena_cast(ptr, struct typed_obj);
	asm volatile("r1 = %[p];"
		     "*(u32 *)(r10 - 8) = r1;"
		     "r1 = *(u32 *)(r10 - 8);"
		     "r1 = *(u64 *)(r1 + 8);"
		     :: [p] "r"(obj)
		     : "r1", "memory");
	return 0;
}

SEC("typed_arena")
__description("a cast still requires a type ID when the source is a verified pointer")
__failure __msg("typed_arena_cast requires a positive type ID")
int cast_zero_type_id(void *ctx)
{
	asm volatile("r1 = r10; .byte 0xbf, 0x11; .short %[off]; .long 0;"
		     :: [off] "i"(BPF_TYPED_ARENA_CAST)
		     : "r1");
	return 0;
}

struct misaligned_obj {
	__u8 pad;
	struct typed_obj inner;
} __attribute__((packed));

SEC("typed_arena")
__description("a nested kptr must be aligned in the enclosing object")
__failure __msg("struct misaligned_obj has a misaligned special field at offset 1")
int cast_misaligned_kptr(void *ctx)
{
	bpf_typed_arena_cast(ptr, struct misaligned_obj);
	return 0;
}

char _license[] SEC("license") = "GPL";
