// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "bpf_misc.h"

char _license[] SEC("license") = "GPL";

SEC("xrp")
__failure __msg("invalid bpf_context access")
int write_data_pointer(struct bpf_xrp *ctx)
{
	ctx->data = 0;
	return 0;
}

SEC("xrp")
__failure __msg("invalid access to memory")
int read_past_data(struct bpf_xrp *ctx)
{
	char *data = ctx->data;

	return data[4096];
}

SEC("xrp")
__failure __msg("invalid bpf_context access")
int read_past_context(struct bpf_xrp *ctx)
{
	return *(__u64 *)((char *)ctx + sizeof(*ctx));
}

SEC("xrp")
__success
int write_next(struct bpf_xrp *ctx)
{
	ctx->next_addr[15] = 4096;
	ctx->size[0] = 512;
	ctx->done = 0;
	return 0;
}
