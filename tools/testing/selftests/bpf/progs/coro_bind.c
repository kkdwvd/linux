// SPDX-License-Identifier: GPL-2.0
/*
 * Programs whose source names the programs of the object that they are bound to, with
 * __coro_prog(): libbpf loads those first and binds. A map that can hold parked coroutine
 * frames belongs to the first program that uses it, and any other program that uses it is
 * bound to that one, so the order and the binding both show in what loads. See
 * prog_tests/coro_bind.c.
 */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include "bpf_misc.h"

struct slot {
	struct bpf_coro_syscall __kptr *sys;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct slot);
} first SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct slot);
} second SEC(".maps");

/* Take the frame out of @map, and have the kernel destroy it. */
static __always_inline int drop(void *map)
{
	struct bpf_coro_syscall *coro;
	struct slot *s;
	__u32 idx = 0;

	s = bpf_map_lookup_elem(map, &idx);
	if (!s)
		return 1;
	coro = bpf_kptr_xchg(&s->sys, NULL);
	if (coro)
		bpf_coro_drop_syscall(coro);
	return 0;
}

/*
 * Bound to the owner of "first", which is behind it in the object. Loaded before the owner,
 * or not bound to it, it would be the first program to use the map, and the owner would not
 * load.
 */
SEC("syscall")
__coro_prog(owns_first)
int uses_first(void *ctx)
{
	return drop(&first);
}

/* Bound to none: the map "first" is this program's. */
SEC("syscall")
int owns_first(void *ctx)
{
	return drop(&first);
}

/* Bound to none: the map "second" is this program's. */
SEC("syscall")
int owns_second(void *ctx)
{
	return drop(&second);
}

/*
 * The source binds it to the owner of "first", and it uses "second": it loads once the loader
 * binds it to the owner of "second" as well. The source names the owner of "first" twice,
 * which counts once.
 */
SEC("syscall")
__coro_prog(owns_first)
__coro_prog(owns_first)
int uses_second(void *ctx)
{
	return drop(&second);
}

char _license[] SEC("license") = "GPL";
