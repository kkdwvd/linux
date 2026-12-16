// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

#include <vmlinux.h>
#include <errno.h>
#include <bpf/bpf_helpers.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"
#include "bpf_arena_common.h"

/*
 * Programs in SEC("typed_arena") are syscall programs, loaded with the handler
 * of typed_arena_setup() in prog_tests/typed_arena.c. A program in
 * SEC("typed_arena/no_map") is loaded without the arena, and one in
 * SEC("typed_arena_tc") is a tc program, which is not sleepable.
 */

struct {
	__uint(type, BPF_MAP_TYPE_ARENA);
	__uint(map_flags, BPF_F_MMAPABLE);
	__uint(max_entries, 2);
#ifdef __TARGET_ARCH_arm64
	__ulong(map_extra, 1ull << 32);
#else
	__ulong(map_extra, 1ull << 44);
#endif
} arena SEC(".maps");

/* 16 bytes, in 16-byte slots */
struct typed_obj {
	struct task_struct __kptr *task;
	__u64 value;
};

/* 24 bytes, in 32-byte slots */
struct other_obj {
	struct task_struct __kptr *task;
	__u64 a;
	__u64 b;
};

/* No special fields, so no typed arena */
struct plain_obj {
	__u64 value;
};

/* Unknown to the verifier. The tests that run leave it 0. */
void *addr;

#define TYPE_ID(T) bpf_core_type_id_local(T)

/* The first object of a newly allocated chunk of T, or NULL */
#define alloc_obj(T) ({										\
	__u32 __cnt = 1;									\
												\
	(T *)bpf_typed_arena_alloc_pages(&arena, TYPE_ID(T), NULL, &__cnt, NUMA_NO_NODE);	\
})

SEC("typed_arena")
__description("a cast keeps the slot index of a 32-byte slot and adds the base of the region")
__success __log_level(2)
__msg("R{{[0-9]}}=typed_arena_ptr_other_obj(")
__xlated("w1 &= -32")
__xlated("r13 = 0x{{[0-9a-f]+}}")
__xlated("r1 += r13")
int cast_lowers_to_mask_and_base(void *ctx)
{
	struct other_obj *obj = bpf_arena_type_cast(addr, struct other_obj);

	return obj->b;
}

/*
 * The second cast gets the start of an object of the same struct, so it is
 * removed. The builtin casts in place and leaves nothing; with the asm of
 * bpf_experimental.h the move into r1 is followed by the move out of r1.
 */
SEC("typed_arena")
__description("a cast of a pointer to the start of an object of the same struct emits nothing")
__success
__xlated("w1 &= -16")
__xlated("r13 = 0x{{[0-9a-f]+}}")
__xlated("r1 += r13")
#ifdef __BPF_FEATURE_ARENA_TYPE_CAST
__xlated("r0 = *(u64 *)(r1 +8)")
#else
__xlated("...")
__xlated("r1 = r{{[0-9]}}")
__xlated("r{{[0-9]}} = r1")
#endif
int cast_again_emits_nothing(void *ctx)
{
	struct typed_obj *obj;

	obj = bpf_arena_type_cast(addr, struct typed_obj);
	obj = bpf_arena_type_cast(obj, struct typed_obj);
	return obj->value;
}

SEC("typed_arena")
__description("a cast keeps bit 31 and ignores the high 32 bits")
__success __retval(0)
int cast_uses_low_32_bits(void *ctx)
{
	struct typed_obj *first, *upper, *same;

	first = bpf_arena_type_cast(0, struct typed_obj);
	upper = bpf_arena_type_cast(0x80000000ULL, struct typed_obj);
	same = bpf_arena_type_cast(0xffffffff80000000ULL, struct typed_obj);
	return upper == first || upper != same;
}

SEC("typed_arena")
__description("a raw arena pointer casts to the object that its low 32 bits select")
__success __retval(0)
int cast_arena_pointer(void *ctx)
{
	struct typed_obj *from_ptr, *from_scalar;
	void __arena *page;

	page = bpf_arena_alloc_pages(&arena, NULL, 1, NUMA_NO_NODE, 0);
	if (!page)
		return 1;
	from_ptr = bpf_arena_type_cast((void *)page, struct typed_obj);
	from_scalar = bpf_arena_type_cast((__u32)(unsigned long)page, struct typed_obj);
	return from_ptr != from_scalar;
}

SEC("typed_arena")
__description("a pointer into an object casts back to the start of the object")
__success __retval(0)
int cast_interior_pointer(void *ctx)
{
	struct typed_obj *obj, *again;
	void *p;

	obj = bpf_arena_type_cast(addr, struct typed_obj);
	p = (void *)obj + 8;
	barrier_var(p);
	again = bpf_arena_type_cast(p, struct typed_obj);
	return obj != again;
}

SEC("typed_arena")
__description("a typed arena pointer casts to an object of another struct")
__success
int cast_to_other_struct(void *ctx)
{
	struct typed_obj *obj = bpf_arena_type_cast(addr, struct typed_obj);
	struct other_obj *other = bpf_arena_type_cast(obj, struct other_obj);

	/* Past the end of struct typed_obj */
	return other->b;
}

/* NULL is not special: test a pointer before the cast if it can be NULL. */
SEC("typed_arena")
__description("a cast of a pointer that may be NULL gives a pointer that is not NULL")
__success __retval(0)
int cast_maybe_null(void *ctx)
{
	struct typed_obj *obj;

	obj = alloc_obj(struct typed_obj);
	obj = bpf_arena_type_cast(obj, struct typed_obj);
	obj->value = 0;
	return obj->value;
}

SEC("typed_arena")
__description("a cast does not take an object allocated by bpf_obj_new()")
__failure __msg("arena_type_cast takes a scalar or a pointer into arena, R{{[0-9]}} is ptr_")
int cast_rejects_allocated_object(void *ctx)
{
	struct typed_obj *obj;

	obj = bpf_obj_new(struct typed_obj);
	if (!obj)
		return 1;
	obj = bpf_arena_type_cast(obj, struct typed_obj);
	bpf_obj_drop(obj);
	return 0;
}

SEC("typed_arena")
__description("a cast does not take a stack pointer, even to a struct without special fields")
__failure __msg("arena_type_cast takes a scalar or a pointer into arena, R{{[0-9]}} is fp{{-?[0-9]*}}, use it without the cast")
int cast_rejects_stack(void *ctx)
{
	struct plain_obj local = {};
	struct plain_obj *obj = &local;

	obj = bpf_arena_type_cast(obj, struct plain_obj);
	return obj->value;
}

SEC("typed_arena")
__description("a cast to a type without special fields copies a raw arena pointer")
__success __retval(0) __log_level(2)
__not_msg("typed arena for struct")
int cast_plain_copies_arena_pointer(void *ctx)
{
	struct plain_obj __arena *page;
	struct plain_obj *obj;
	__u64 *word;

	page = bpf_arena_alloc_pages(&arena, NULL, 1, NUMA_NO_NODE, 0);
	if (!page)
		return 1;
	page->value = 7;
	obj = bpf_arena_type_cast((void *)page, struct plain_obj);
	word = bpf_arena_type_cast((void *)page, __u64);
	return obj->value != 7 || *word != 7;
}

/* A pointer to a struct with special fields is not a special field. */
struct head_obj {
	struct typed_obj *first;
};

SEC("typed_arena")
__description("a cast of a scalar to a struct that only points to typed objects leaves a scalar")
__failure __msg("invalid mem access 'scalar'")
int cast_plain_leaves_scalar(void *ctx)
{
	struct head_obj *head = bpf_arena_type_cast(addr, struct head_obj);

	return head->first != NULL;
}

/* b starts inside a byte, which only a bitfield can do. */
struct bitfield_obj {
	__u32 a:3;
	__u32 b:5;
	__u32 value;
};

SEC("typed_arena")
__description("a cast to a struct with bitfields and no special fields copies a raw arena pointer")
__success __retval(0)
int cast_bitfields_copies_arena_pointer(void *ctx)
{
	struct bitfield_obj __arena *page;
	struct bitfield_obj *obj;

	page = bpf_arena_alloc_pages(&arena, NULL, 1, NUMA_NO_NODE, 0);
	if (!page)
		return 1;
	page->b = 7;
	obj = bpf_arena_type_cast((void *)page, struct bitfield_obj);
	return obj->b != 7;
}

SEC("typed_arena/no_map")
__description("a cast to a struct with special fields needs the program's arena")
__failure __msg("struct typed_obj has special fields but the program has no arena, use an arena map in the program")
int cast_needs_arena(void *ctx)
{
	struct typed_obj *obj = bpf_arena_type_cast(addr, struct typed_obj);

	return obj->value;
}

SEC("typed_arena")
__description("a cast needs a positive type ID")
__failure __msg("arena_type_cast requires a positive type ID")
int cast_zero_type_id(void *ctx)
{
	asm volatile("r1 = 0; .byte 0xbf, 0x11; .short %[off]; .long 0;"
		     :: [off] "i"(BPF_ARENA_TYPE_CAST)
		     : "r1");
	return 0;
}

SEC("typed_arena")
__description("a cast needs a type ID of the program's BTF")
__failure __msg("type ID 2147483647 is not in the program's BTF")
int cast_unknown_type_id(void *ctx)
{
	asm volatile("r1 = 0; .byte 0xbf, 0x11; .short %[off]; .long 0x7fffffff;"
		     :: [off] "i"(BPF_ARENA_TYPE_CAST)
		     : "r1");
	return 0;
}

struct locked_obj {
	struct bpf_spin_lock lock;
	__u64 value;
};

SEC("typed_arena")
__description("a struct with a special field that typed arenas do not support has no typed arena")
__failure __msg("bpf_spin_lock in struct locked_obj is not supported in a typed arena")
int cast_rejects_spin_lock(void *ctx)
{
	struct locked_obj *obj = bpf_arena_type_cast(addr, struct locked_obj);

	return obj->value;
}

struct misaligned_obj {
	__u8 pad;
	struct typed_obj inner;
} __attribute__((packed));

SEC("typed_arena")
__description("a kptr of an embedded struct must be aligned in the outer struct")
__failure __msg("struct misaligned_obj has a misaligned special field at offset 1")
int cast_misaligned_kptr(void *ctx)
{
	struct misaligned_obj *obj = bpf_arena_type_cast(addr, struct misaligned_obj);

	barrier_var(obj);
	return 0;
}

/* A slot of four pages, larger than the arena */
struct wide_obj {
	struct task_struct __kptr *task;
	char pad[2 * __PAGE_SIZE];
};

SEC("typed_arena")
__description("a struct whose slot is larger than the arena has no typed arena")
__failure __msg("struct wide_obj does not fit in the arena, raise max_entries to at least 4")
int cast_rejects_larger_than_arena(void *ctx)
{
	struct wide_obj *obj = bpf_arena_type_cast(addr, struct wide_obj);

	return obj->pad[0];
}

/* 8 bytes more than the largest struct of a typed arena */
struct oversized_obj {
	struct task_struct __kptr *task;
	char pad[2 * 1024 * 1024];
};

SEC("typed_arena")
__description("a struct larger than 2 MiB has no typed arena")
__failure __msg("struct oversized_obj is too large for a typed arena, the limit is 2097152 bytes")
int cast_rejects_oversized(void *ctx)
{
	struct oversized_obj *obj = bpf_arena_type_cast(addr, struct oversized_obj);

	return obj->pad[0];
}

SEC("typed_arena")
__description("a program reads and writes the scalar fields of an object, up to its last byte")
__success __retval(0)
int access_scalar_field(void *ctx)
{
	struct typed_obj *obj = alloc_obj(struct typed_obj);
	volatile __u8 *last;

	if (!obj)
		return 1;
	obj->value = 7;
	barrier();
	if (obj->value != 7)
		return 2;
	last = (void *)obj + sizeof(*obj) - 1;
	*last = 9;
	return *last != 9;
}

SEC("typed_arena")
__description("atomic operations work on a scalar field")
__success __retval(7)
int access_atomic(void *ctx)
{
	struct typed_obj *obj = alloc_obj(struct typed_obj);

	if (!obj)
		return 1;
	obj->value = 1;
	__sync_fetch_and_add(&obj->value, 2);
	if (__sync_fetch_and_or(&obj->value, 4) != 3)
		return 2;
	return obj->value;
}

SEC("typed_arena")
__description("an access to an object without a page cancels the program")
__success __retval(-ECANCELED)
__stderr("ERROR: Arena WRITE access to struct typed_obj at unmapped offset 0x{{[0-9a-f]+}}. The program is unwound")
int access_without_page(void *ctx)
{
	struct typed_obj *obj = bpf_arena_type_cast(addr, struct typed_obj);

	obj->value = 7;
	return 0;
}

SEC("typed_arena")
__description("an atomic operation on an object without a page cancels the program")
__success __retval(-ECANCELED)
int access_atomic_without_page(void *ctx)
{
	struct typed_obj *obj = bpf_arena_type_cast(addr, struct typed_obj);

	return __sync_fetch_and_or(&obj->value, 4);
}

SEC("typed_arena")
__description("the slot padding after the struct is not part of the object")
__failure __msg("access beyond struct other_obj at off 24 size 1")
int access_past_struct(void *ctx)
{
	struct other_obj *obj = bpf_arena_type_cast(addr, struct other_obj);

	return *((__u8 *)obj + sizeof(*obj));
}

/* 40 bytes, in 64-byte slots */
struct array_obj {
	__u64 vals[4];
	struct task_struct __kptr *task;
};

SEC("typed_arena")
__description("an access to an object can have a bounded variable offset")
__success __retval(0)
int access_variable_offset(void *ctx)
{
	struct array_obj *obj = alloc_obj(struct array_obj);
	__u32 i = bpf_get_prandom_u32() & 3;

	if (!obj)
		return 1;
	obj->vals[i] = 7;
	barrier();
	return obj->vals[i] != 7;
}

SEC("typed_arena")
__description("a variable offset into an object must be bounded")
__failure __msg("unbounded variable offset access to struct array_obj, bounds check the offset first")
int access_unbounded_offset(void *ctx)
{
	struct array_obj *obj = bpf_arena_type_cast(addr, struct array_obj);

	return obj->vals[bpf_get_prandom_u32()];
}

SEC("typed_arena")
__description("a variable offset into an object must not reach a special field")
__failure __msg("variable offset access to struct array_obj can reach kptr at off 32")
int access_variable_offset_to_kptr(void *ctx)
{
	struct array_obj *obj = bpf_arena_type_cast(addr, struct array_obj);
	__u32 i = bpf_get_prandom_u32();

	if (i > 4)
		return 0;
	return obj->vals[i];
}

/* 24 bytes, in 32-byte slots, with a link to another node */
struct node_obj {
	struct task_struct __kptr *task;
	struct node_obj *next;
	__u64 value;
};

SEC("typed_arena")
__description("a pointer member of an object loads as a scalar")
__failure __msg("invalid mem access 'scalar'")
int ptr_member_loads_scalar(void *ctx)
{
	struct node_obj *node = bpf_arena_type_cast(addr, struct node_obj);

	return node->next->value;
}

SEC("typed_arena")
__description("objects linked by pointer members are walked by testing each link and casting it")
__success __retval(3)
int ptr_member_walk(void *ctx)
{
	struct node_obj *first, *second, *node, *next;
	__u64 sum = 0;
	int i;

	first = alloc_obj(struct node_obj);
	second = alloc_obj(struct node_obj);
	if (!first || !second)
		return -1;
	first->value = 1;
	first->next = second;
	second->value = 2;
	second->next = NULL;

	node = first;
	for (i = 0; i < 3; i++) {
		sum += node->value;
		next = node->next;
		if (!next)
			break;
		node = bpf_arena_type_cast(next, struct node_obj);
	}
	return sum;
}

/* 32-byte slot with a link that has no struct type */
struct void_link_obj {
	struct task_struct __kptr *task;
	void *link;
	__u64 value;
};

SEC("typed_arena")
__description("a void pointer member loads as a scalar, which casts to an object")
__success __retval(0)
int void_member_cast(void *ctx)
{
	struct void_link_obj *obj, *next;

	obj = alloc_obj(struct void_link_obj);
	if (!obj)
		return 1;
	obj->value = 3;
	obj->link = obj;
	barrier();
	next = bpf_arena_type_cast(obj->link, struct void_link_obj);
	return next->value - 3;
}

SEC("typed_arena")
__description("a helper does not take a typed arena pointer as memory")
__failure __msg("R1 type=typed_arena_ptr_ expected=")
int helper_rejects_typed_pointer(void *ctx)
{
	struct typed_obj *obj = bpf_arena_type_cast(addr, struct typed_obj);
	__u64 src = 0;

	bpf_probe_read_kernel(&obj->value, sizeof(obj->value), &src);
	return 0;
}

SEC("typed_arena")
__description("bpf_obj_drop() does not take a typed arena object")
__failure __msg("R1 type=typed_arena_ptr_ expected=ptr_, percpu_ptr_")
int obj_drop_rejects_typed_pointer(void *ctx)
{
	struct typed_obj *obj = bpf_arena_type_cast(addr, struct typed_obj);

	bpf_obj_drop(obj);
	return 0;
}

/*
 * A load from a typed arena object becomes an access to arena, which can fault,
 * and a load from an allocated object does not. One insn cannot be both.
 */
SEC("typed_arena")
__description("one load cannot serve a typed arena object and an allocated object")
__failure __msg("same insn cannot be used with different pointers")
int load_typed_or_allocated(void *ctx)
{
	struct node_obj *node, *allocated;

	allocated = bpf_obj_new(struct node_obj);
	if (!allocated)
		return 1;
	node = bpf_arena_type_cast(addr, struct node_obj);
	asm volatile("call %[bpf_get_prandom_u32];"
		     "if r0 == 0 goto 1f;"
		     "r1 = %[node];"
		     "goto 2f;"
		     "1: r1 = %[allocated];"
		     "2: r2 = *(u64 *)(r1 + 16);"
		     :: [node] "r"(node), [allocated] "r"(allocated), __imm(bpf_get_prandom_u32)
		     : "r0", "r1", "r2", "r3", "r4", "r5", "memory");
	bpf_obj_drop(allocated);
	return 0;
}

struct local_node {
	__u64 value;
};

struct kptr_obj {
	struct task_struct __kptr *task;
	struct local_node __kptr *node;
	__u64 value;
};

SEC("typed_arena")
__description("a task moves into a kptr with bpf_kptr_xchg() and out with the atomic exchange")
__success __retval(0)
int kptr_xchg(void *ctx)
{
	struct task_struct *task;
	struct kptr_obj *obj;

	obj = alloc_obj(struct kptr_obj);
	if (!obj)
		return 1;
	task = bpf_task_acquire(bpf_get_current_task_btf());
	if (!task)
		return 2;
	/* The object is new, so the field held NULL. */
	task = bpf_kptr_xchg(&obj->task, task);
	if (task) {
		bpf_task_release(task);
		return 3;
	}
	task = __sync_lock_test_and_set(&obj->task, NULL);
	if (!task)
		return 4;
	bpf_task_release(task);
	return 0;
}

/* bpf_kptr_xchg() is inlined to the atomic exchange, an access like any other. */
SEC("typed_arena")
__description("an exchange in an object without a page cancels the program before it is made")
__success __retval(-ECANCELED)
__stderr("ERROR: Arena WRITE access to struct kptr_obj at unmapped offset 0x{{[0-9a-f]+}}. The program is unwound")
int kptr_xchg_without_page(void *ctx)
{
	struct kptr_obj *obj = bpf_arena_type_cast(addr, struct kptr_obj);
	struct task_struct *task;

	task = bpf_task_acquire(bpf_get_current_task_btf());
	if (!task)
		return 2;
	task = bpf_kptr_xchg(&obj->task, task);
	if (task)
		bpf_task_release(task);
	return 0;
}

/*
 * Whether the program still holds the task in keep depends on own, so the landing pad of the
 * exchange would need a hidden slot for it. The exchange can fault before it takes task, which a
 * hidden slot cleared in front of the call would lose. So the function gets no hidden slots for
 * references.
 */
SEC("typed_arena")
__description("an exchange that can fault leaves its function without hidden slots for references")
__failure __msg("landing pad of arena access at {{[0-9]+}}: conflict: a resource is held on some paths only")
int kptr_xchg_own(void *ctx)
{
	struct kptr_obj *obj = bpf_arena_type_cast(addr, struct kptr_obj);
	struct task_struct *cur = bpf_get_current_task_btf(), *task, *keep;
	__u64 own = bpf_get_prandom_u32() & 1;

	keep = own ? bpf_task_acquire(cur) : cur;
	if (!keep)
		return 1;
	task = bpf_task_acquire(cur);
	if (task) {
		task = bpf_kptr_xchg(&obj->task, task);
		if (task)
			bpf_task_release(task);
	}
	if (own)
		bpf_task_release(keep);
	return 0;
}

struct kptr_value {
	struct task_struct __kptr *task;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, int);
	__type(value, struct kptr_value);
} kptr_map SEC(".maps");

/*
 * Inlined, the exchange in a typed arena object is an access that can fault, and the exchange in
 * a map value is not. One insn cannot be both.
 */
SEC("typed_arena")
__description("a call cannot take a typed arena object on some paths only")
__failure __msg("same call cannot be used with and without arena pointer, make one call per kind of pointer")
int kptr_xchg_arena_or_map(void *ctx)
{
	struct kptr_obj *obj = bpf_arena_type_cast(addr, struct kptr_obj);
	struct task_struct *task, **dst;
	struct kptr_value *v;
	int key = 0;

	v = bpf_map_lookup_elem(&kptr_map, &key);
	if (!v)
		return 1;
	task = bpf_task_acquire(bpf_get_current_task_btf());
	if (!task)
		return 2;
	dst = bpf_get_prandom_u32() & 1 ? &obj->task : &v->task;
	task = bpf_kptr_xchg(dst, task);
	if (task)
		bpf_task_release(task);
	return 0;
}

SEC("typed_arena_tc")
__description("a program that is not sleepable casts, accesses an object and exchanges a kptr")
__success __retval(0)
int tc_cast_access_xchg(struct __sk_buff *skb)
{
	struct task_struct *task;
	struct kptr_obj *obj;
	void *p;

	obj = alloc_obj(struct kptr_obj);
	if (!obj)
		return 1;
	p = (void *)obj + 8;
	barrier_var(p);
	obj = bpf_arena_type_cast(p, struct kptr_obj);
	obj->value = 7;
	task = bpf_task_acquire(bpf_get_current_task_btf());
	if (!task)
		return 2;
	task = __sync_lock_test_and_set(&obj->task, task);
	if (task) {
		bpf_task_release(task);
		return 3;
	}
	task = __sync_lock_test_and_set(&obj->task, NULL);
	if (!task)
		return 4;
	bpf_task_release(task);
	return obj->value != 7;
}

/*
 * Dropping a node with a referenced kptr runs a destructor, so a comparator of
 * bpf_rbtree_add() for such nodes cannot be cancelled. A fault there skips an
 * access. The exchange insn stays a plain atomic, whose fault maps scratch
 * memory, and the exchange is made there.
 */
struct stuck_node {
	struct bpf_rb_node node;
	struct task_struct __kptr *task;
};

#define private(name) SEC(".data." #name) __hidden __attribute__((aligned(8)))
private(STUCK) struct bpf_spin_lock stuck_lock;
private(STUCK) struct bpf_rb_root stuck_root __contains(stuck_node, node);

__u64 stuck_seen;

static bool stuck_less(struct bpf_rb_node *a, const struct bpf_rb_node *b)
{
	struct typed_obj *obj = bpf_arena_type_cast(addr, struct typed_obj);

	obj->value = 1;
	stuck_seen = __sync_lock_test_and_set(&obj->value, 2) + obj->value;
	return false;
}

SEC("typed_arena")
__description("in a function that cannot be cancelled a fault skips an access, and an exchange is made in scratch memory")
__success __retval(2)
__xlated("{{[0-9]+}}: r{{[0-9]}} = atomic64_xchg((u64 *)(r{{[0-9]}} +8), r{{[0-9]}})")
int stuck_access_xchg(void *ctx)
{
	struct stuck_node *a, *b;

	a = bpf_obj_new(struct stuck_node);
	if (!a)
		return 1;
	b = bpf_obj_new(struct stuck_node);
	if (!b) {
		bpf_obj_drop(a);
		return 1;
	}
	bpf_spin_lock(&stuck_lock);
	bpf_rbtree_add(&stuck_root, &a->node, stuck_less);
	bpf_rbtree_add(&stuck_root, &b->node, stuck_less);
	bpf_spin_unlock(&stuck_lock);
	return stuck_seen;
}

/* The object goes away with the map, and the kernel drops the node then. */
SEC("typed_arena")
__description("an object can keep a kptr to an object of bpf_obj_new()")
__success __retval(0)
int kptr_local_object(void *ctx)
{
	struct local_node *node;
	struct kptr_obj *obj;

	obj = alloc_obj(struct kptr_obj);
	if (!obj)
		return 1;
	node = bpf_obj_new(struct local_node);
	if (!node)
		return 2;
	node = bpf_kptr_xchg(&obj->node, node);
	if (node)
		bpf_obj_drop(node);
	return 0;
}

SEC("typed_arena")
__description("a kptr loads as an RCU pointer in an RCU read-side section")
__success __retval(0)
int kptr_load_rcu(void *ctx)
{
	struct task_struct *task;
	struct kptr_obj *obj;

	obj = alloc_obj(struct kptr_obj);
	if (!obj)
		return 1;
	task = bpf_task_acquire(bpf_get_current_task_btf());
	if (!task)
		return 2;
	task = bpf_kptr_xchg(&obj->task, task);
	if (task) {
		bpf_task_release(task);
		return 3;
	}
	bpf_rcu_read_lock();
	task = obj->task;
	if (task)
		task = bpf_task_acquire(task);
	bpf_rcu_read_unlock();
	if (!task)
		return 4;
	bpf_task_release(task);
	return 0;
}

/* The program is sleepable. */
SEC("typed_arena")
__description("a kptr loads as an untrusted pointer outside an RCU read-side section")
__failure __msg("R1 must be a rcu pointer")
int kptr_load_untrusted(void *ctx)
{
	struct kptr_obj *obj = bpf_arena_type_cast(addr, struct kptr_obj);
	struct task_struct *task;

	task = obj->task;
	if (!task)
		return 0;
	task = bpf_task_acquire(task);
	if (task)
		bpf_task_release(task);
	return 0;
}

SEC("typed_arena")
__description("a kptr is read only with an 8-byte load")
__failure __msg("direct access to kptr is disallowed")
int kptr_load_partial(void *ctx)
{
	struct kptr_obj *obj = bpf_arena_type_cast(addr, struct kptr_obj);

	return *(__u32 *)&obj->task;
}

SEC("typed_arena")
__description("a kptr is not written directly")
__failure __msg("direct access to kptr is disallowed, read it with an 8-byte load and write it with bpf_kptr_xchg()")
int kptr_write_directly(void *ctx)
{
	struct kptr_obj *obj = bpf_arena_type_cast(addr, struct kptr_obj);

	obj->task = NULL;
	return 0;
}

SEC("typed_arena")
__description("an exchange checks the pointer against the type of the kptr")
__failure __msg("invalid kptr access, R2 type=ptr_local_node expected=ptr_task_struct")
int kptr_xchg_wrong_type(void *ctx)
{
	struct kptr_obj *obj = bpf_arena_type_cast(addr, struct kptr_obj);
	struct local_node *node;

	node = bpf_obj_new(struct local_node);
	if (!node)
		return 2;
	node = bpf_kptr_xchg(&obj->task, node);
	if (node)
		bpf_obj_drop(node);
	return 0;
}

SEC("typed_arena")
__description("the allocation kfunc gets the typed arena in place of the type ID")
__success __retval(0)
__xlated("r13 = 0x{{[0-9a-f]+[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]}}")
__xlated("r2 = r13")
__xlated("call kernel-function")
int pages_alloc(void *ctx)
{
	struct typed_obj *obj = alloc_obj(struct typed_obj);

	if (!obj)
		return 1;
	obj->value = 5;
	barrier();
	return obj->value != 5;
}

SEC("typed_arena")
__description("an allocation at an allocated chunk fails")
__success __retval(0)
int pages_alloc_at_allocated_chunk(void *ctx)
{
	struct typed_obj *obj, *second;
	__u32 cnt = 2;

	obj = bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct typed_obj), NULL, &cnt, NUMA_NO_NODE);
	if (!obj)
		return 1;
	cnt = 1;
	if (bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct typed_obj), obj, &cnt, NUMA_NO_NODE))
		return 2;
	second = bpf_arena_type_cast((void *)obj + __PAGE_SIZE, struct typed_obj);
	if (bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct typed_obj), second, &cnt, NUMA_NO_NODE))
		return 3;
	return 0;
}

SEC("typed_arena")
__description("an allocation must fit in the max_entries pages of the typed arena")
__success __retval(0)
int pages_alloc_past_capacity(void *ctx)
{
	struct typed_obj *last, *end, *obj;
	__u32 cnt = 2;

	last = bpf_arena_type_cast(__PAGE_SIZE, struct typed_obj);
	end = bpf_arena_type_cast(0x100000000ULL - __PAGE_SIZE, struct typed_obj);
	if (bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct typed_obj), last, &cnt, NUMA_NO_NODE))
		return 1;
	cnt = 1;
	if (bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct typed_obj), end, &cnt, NUMA_NO_NODE))
		return 2;
	obj = bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct typed_obj), last, &cnt, NUMA_NO_NODE);
	return obj != last;
}

SEC("typed_arena")
__description("an allocation needs an address in the region of its type and a page count that fits")
__success __retval(0)
int pages_alloc_bad_input(void *ctx)
{
	struct other_obj *other = bpf_arena_type_cast(0, struct other_obj);
	void __arena *page;
	__u32 cnt = 1;

	page = bpf_arena_alloc_pages(&arena, NULL, 1, NUMA_NO_NODE, 0);
	if (!page)
		return 1;
	if (bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct typed_obj), &addr, &cnt, NUMA_NO_NODE))
		return 2;
	/* The user address of the page. A cast to void * keeps only its low 32 bits, 0 here. */
	if (bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct typed_obj), (void *)(long)page, &cnt,
					NUMA_NO_NODE))
		return 3;
	if (bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct typed_obj), other, &cnt, NUMA_NO_NODE))
		return 4;
	cnt = 0;
	if (bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct typed_obj), NULL, &cnt, NUMA_NO_NODE))
		return 5;
	cnt = 0xffffffff;
	if (bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct typed_obj), NULL, &cnt, NUMA_NO_NODE))
		return 6;
	return 0;
}

SEC("typed_arena")
__description("an allocation at an address inside a chunk gets the whole chunk")
__success __retval(0)
int pages_alloc_inside_chunk(void *ctx)
{
	struct typed_obj *first, *obj;
	__u32 cnt = 1;

	first = bpf_arena_type_cast(__PAGE_SIZE, struct typed_obj);
	obj = bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct typed_obj), (void *)first + 8,
					  &cnt, NUMA_NO_NODE);
	return obj != first;
}

/* Sizes around powers of two, up to the largest struct, as order_base_2() in the kernel */
_Static_assert(bpf_typed_arena_slot_size(char) == 1, "1 byte");
_Static_assert(bpf_typed_arena_slot_size(char[3]) == 4, "3 bytes");
_Static_assert(bpf_typed_arena_slot_size(char[4]) == 4, "4 bytes");
_Static_assert(bpf_typed_arena_slot_size(char[5]) == 8, "5 bytes");
_Static_assert(bpf_typed_arena_slot_size(char[4096]) == 4096, "4 KiB");
_Static_assert(bpf_typed_arena_slot_size(char[4097]) == 8192, "4 KiB + 1");
_Static_assert(bpf_typed_arena_slot_size(char[(1 << 20) + 1]) == 1 << 21, "1 MiB + 1");
_Static_assert(bpf_typed_arena_slot_size(char[1 << 21]) == 1 << 21, "2 MiB");

/*
 * Step through the objects of a page by the slot size. The cast rounds down to
 * the start of an object, so it keeps the address of each object and takes
 * the last byte of the slot back to the object.
 */
SEC("typed_arena")
__description("bpf_typed_arena_slot_size() steps from one object to the next")
__success __retval(0)
int slot_size_walk(void *ctx)
{
	const __u64 slot = bpf_typed_arena_slot_size(struct other_obj);
	struct other_obj *obj;
	__u32 cnt = 1, i;
	void *first;

	first = bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct other_obj), NULL, &cnt,
					    NUMA_NO_NODE);
	if (!first)
		return 1;
	for (i = 0; i < __PAGE_SIZE / slot; i++) {
		obj = bpf_arena_type_cast(first + i * slot, struct other_obj);
		if ((void *)obj != first + i * slot ||
		    bpf_arena_type_cast((void *)obj + slot - 1, struct other_obj) != obj)
			return 2;
		obj->a = i;
	}
	return 0;
}

const volatile __u32 rdonly_cnt = 1;

SEC("typed_arena")
__description("the allocation kfunc writes the page count back")
__failure __msg("write into map forbidden")
int pages_alloc_rdonly_count(void *ctx)
{
	return bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct typed_obj), NULL,
					   (__u32 *)&rdonly_cnt, NUMA_NO_NODE) == NULL;
}

SEC("typed_arena")
__description("the page count of the allocation kfunc cannot be NULL")
__failure __msg("Possibly NULL pointer passed to trusted R4")
int pages_alloc_null_count(void *ctx)
{
	return bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct typed_obj), NULL, NULL,
					   NUMA_NO_NODE) == NULL;
}

SEC("typed_arena")
__description("the allocation kfunc needs a type ID of the program's BTF")
__failure __msg("type ID 2147483647 is not in the program's BTF")
int pages_alloc_bad_type_id(void *ctx)
{
	__u32 cnt = 1;

	return bpf_typed_arena_alloc_pages(&arena, 0x7fffffff, NULL, &cnt, NUMA_NO_NODE) == NULL;
}

SEC("typed_arena")
__description("the allocation kfunc needs a struct with special fields")
__failure __msg("kfunc bpf_typed_arena_alloc_pages needs a struct with special fields, plain_obj has none")
int pages_alloc_plain_struct(void *ctx)
{
	return alloc_obj(struct plain_obj) == NULL;
}

/* The verifier puts the typed arena of the type into the call, once for all paths. */
SEC("typed_arena")
__description("one call of the allocation kfunc takes one type")
__failure __msg("same call cannot be used with different types")
int pages_alloc_one_type_per_call(void *ctx)
{
	asm volatile("r6 = %[typed];"
		     "r7 = %[other];"
		     "call %[bpf_get_prandom_u32];"
		     "r2 = r6;"
		     "if r0 == 0 goto 1f;"
		     "r2 = r7;"
		     "1: r1 = %[arena] ll;"
		     "r3 = 0;"
		     "*(u32 *)(r10 - 8) = 1;"
		     "r4 = r10;"
		     "r4 += -8;"
		     "r5 = -1;"
		     "call %[bpf_typed_arena_alloc_pages];"
		     :: [typed] "r"(TYPE_ID(struct typed_obj)), [other] "r"(TYPE_ID(struct other_obj)),
			__imm_addr(arena), __imm(bpf_get_prandom_u32),
			__imm(bpf_typed_arena_alloc_pages)
		     : "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "memory");
	return 0;
}

/* 24 bytes, in 32-byte slots */
struct timer_obj {
	struct bpf_timer timer;
	__u64 value;
};

SEC("typed_arena")
__description("a helper that faults in an object without a page works on scratch memory, and the program is cancelled when it returns")
__success __retval(-ECANCELED)
__stderr("ERROR: Arena {{READ|WRITE}} access to struct timer_obj at unmapped offset 0x{{[0-9a-f]+}}. The program is unwound")
int helper_without_page(void *ctx)
{
	struct timer_obj *obj = bpf_arena_type_cast(addr, struct timer_obj);

	/* CLOCK_MONOTONIC */
	return bpf_timer_init(&obj->timer, &arena, 1);
}

struct split_timer {
	char pad[__PAGE_SIZE - 8];
	struct bpf_timer timer;
};

SEC("typed_arena")
__description("a timer must not cross a page boundary")
__failure __msg("bpf_timer in struct split_timer crosses a page boundary")
int cast_rejects_split_timer(void *ctx)
{
	struct split_timer *obj = bpf_arena_type_cast(addr, struct split_timer);

	return obj->pad[0];
}

struct wq_obj {
	struct bpf_wq wq;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} not_an_arena SEC(".maps");

SEC("typed_arena")
__description("a workqueue in a typed arena object takes the arena as its map")
__failure __msg("doesn't match map pointer")
int wq_wrong_map(void *ctx)
{
	struct wq_obj *obj = bpf_arena_type_cast(addr, struct wq_obj);

	return bpf_wq_init(&obj->wq, &not_an_arena, 0);
}

static int wq_write_field(void *map, int *key, void *value)
{
	struct wq_obj *obj = value;

	*(__u64 *)&obj->wq = 0;
	return 0;
}

SEC("typed_arena")
__description("a workqueue callback gets the object and cannot write its special fields directly")
__failure __msg("direct access to bpf_wq is disallowed, use its helpers or kfuncs")
int wq_callback_writes_field(void *ctx)
{
	struct wq_obj *obj = bpf_arena_type_cast(addr, struct wq_obj);

	return bpf_wq_set_callback(&obj->wq, wq_write_field, 0);
}

char _license[] SEC("license") = "GPL";
