// SPDX-License-Identifier: GPL-2.0
/* What the round may and may not do, see net/core/napi_bpf.c */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include "bpf_misc.h"

struct {
	__uint(type, BPF_MAP_TYPE_DEVMAP);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} devs SEC(".maps");

/* It has no packet, and no verdict of it is carried out: nothing to redirect. */
SEC("xdp.round")
__failure __msg("program of this type cannot use helper bpf_redirect#23")
int round_redirect(struct xdp_md *ctx)
{
	return bpf_redirect(1, 0);
}

SEC("xdp.round")
__failure __msg("program of this type cannot use helper bpf_redirect_map#51")
int round_redirect_map(struct xdp_md *ctx)
{
	return bpf_redirect_map(&devs, 0, 0);
}

/* Its context is a buffer with nothing in it, which it may look at. */
SEC("xdp.round")
__success
int round_context(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data, *data_end = (void *)(long)ctx->data_end;

	if (data + 1 > data_end)
		return 0;
	return *(__u8 *)data ? 0 : 0;
}

char _license[] SEC("license") = "GPL";
