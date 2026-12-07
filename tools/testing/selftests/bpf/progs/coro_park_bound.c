// SPDX-License-Identifier: GPL-2.0
/*
 * A program that is bound to several programs, and the maps that can hold parked coroutine
 * frames. Each of the two maps belongs to the first program that uses it. A program that is
 * bound to both owners uses the map of one of them. With both maps it could move a frame of
 * one owner into the map of the other, so it does not load. See prog_tests/coro_park.c.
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

/* Bound to both owners: it uses the map of one of them. */
SEC("syscall")
int uses_first(void *ctx)
{
	return drop(&first);
}

/* Bound to both owners: it moves a frame of the first one into the map of the second. */
SEC("syscall")
int moves(void *ctx)
{
	struct bpf_coro_syscall *coro;
	struct slot *s;
	__u32 idx = 0;

	s = bpf_map_lookup_elem(&first, &idx);
	if (!s)
		return 1;
	coro = bpf_kptr_xchg(&s->sys, NULL);
	if (!coro)
		return 0;
	s = bpf_map_lookup_elem(&second, &idx);
	if (s)
		coro = bpf_kptr_xchg(&s->sys, coro);
	if (coro)
		bpf_coro_drop_syscall(coro);
	return 0;
}

char _license[] SEC("license") = "GPL";
