// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

char _license[] SEC("license") = "GPL";

#define XRP_MAGIC 0x787270636861696eULL
#define XRP_MAX 64

/* A block of the chain on the device, see prog_tests/xrp.c. */
struct xrp_block {
	__u64 magic;
	__u64 next;
	__u64 index;
};

/* The scratch page: what the program saw, hop by hop. */
struct xrp_state {
	__u64 hops;
	__u64 index[XRP_MAX];
};

/* Follows the chain to a block whose next is 0, and records each block's index. */
SEC("xrp")
int chain(struct bpf_xrp *ctx)
{
	struct xrp_block *block = (void *)ctx->data;
	struct xrp_state *state = (void *)ctx->scratch;
	__u64 hops = state->hops;

	if (block->magic != XRP_MAGIC || hops >= XRP_MAX) {
		ctx->done = 1;
		return 0;
	}
	state->index[hops] = block->index;
	state->hops = hops + 1;
	if (!block->next) {
		ctx->done = 1;
		return 0;
	}
	ctx->next_addr[0] = block->next;
	ctx->size[0] = 512;
	return 0;
}

/* Fails, and the read completes as it is. */
SEC("xrp")
int fails(struct bpf_xrp *ctx)
{
	struct xrp_state *state = (void *)ctx->scratch;

	state->hops++;
	ctx->next_addr[0] = 512;
	return 1;
}

/* A program of another type, which read_xrp() refuses. */
SEC("syscall")
int not_xrp(void *ctx)
{
	return 0;
}
