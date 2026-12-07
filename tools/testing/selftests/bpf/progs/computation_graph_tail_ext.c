// SPDX-License-Identifier: GPL-2.0
/*
 * An extension program with a tail call, for global_moves_packet() of the programs in
 * progs/computation_graph_tail.c. An extension program is code of the program that it
 * extends, and a program of a computation graph makes no tail call.
 */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 1);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u32));
} jmp SEC(".maps");

/* The array is empty: the program goes on behind the call. */
SEC("freplace")
int ext_tail_calls(struct xdp_md *ctx)
{
	bpf_tail_call(ctx, &jmp, 0);
	return XDP_DROP;
}

char _license[] SEC("license") = "GPL";
