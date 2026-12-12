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

/* An object as an opaque 64-bit value user space hands back; any value casts to an object. */
void *ptr;
__u64 value;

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

char _license[] SEC("license") = "GPL";
