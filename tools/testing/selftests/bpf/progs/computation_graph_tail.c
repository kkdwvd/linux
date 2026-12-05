// SPDX-License-Identifier: GPL-2.0
/*
 * Two XDP programs with the same global function, and one of them has a coroutine frame. A
 * program array takes the other one only, and so does the extension program with a tail
 * call, see progs/computation_graph_tail_ext.c and prog_tests/computation_graph.c.
 */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>

extern void *bpf_coro_frame_alloc(__u64 size, void *ctx) __ksym;
extern void bpf_coro_frame_free(void *frame) __ksym;

/* It may move the packet, as a tail call may: an extension with a tail call can replace it. */
__noinline int global_moves_packet(struct xdp_md *ctx)
{
	return bpf_xdp_adjust_tail(ctx, 0) ? XDP_ABORTED : XDP_PASS;
}

SEC("xdp")
int xdp_plain(struct xdp_md *ctx)
{
	return global_moves_packet(ctx);
}

SEC("xdp")
int xdp_with_frame(struct xdp_md *ctx)
{
	void *frame = bpf_coro_frame_alloc(16, NULL);

	if (frame)
		bpf_coro_frame_free(frame);
	return global_moves_packet(ctx);
}

char _license[] SEC("license") = "GPL";
