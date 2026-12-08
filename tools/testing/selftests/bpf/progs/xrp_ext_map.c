// SPDX-License-Identifier: GPL-2.0
/*
 * A request of an XRP chain has no destructor: only code of the program that holds it can
 * end the chain. So the kernel refuses the BTF of a map value that can hold a request. libbpf
 * then creates the map with no BTF, and the program cannot put a request into it. See
 * prog_tests/xrp_ext.c.
 */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include "bpf_misc.h"

char _license[] SEC("license") = "GPL";

/* In vmlinux.h only when the NVMe driver is built in. */
struct bpf_xrp_dev;

extern struct bpf_xrp_dev *bpf_xrp_dev_get(int fd) __ksym;
extern void bpf_xrp_dev_put(struct bpf_xrp_dev *dev) __ksym;
extern struct bpf_xrp_req *bpf_xrp_req_alloc(struct bpf_xrp_dev *dev) __ksym;
extern void bpf_xrp_req_free(struct bpf_xrp_req *req) __ksym;

struct req_slot {
	struct bpf_xrp_req __kptr *req;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct req_slot);
} reqs SEC(".maps");

SEC("syscall")
__failure __msg("map 'reqs' has to have BTF in order to use bpf_kptr_xchg")
int request_in_map(void *ctx)
{
	struct bpf_xrp_dev *dev = bpf_xrp_dev_get(0);
	struct bpf_xrp_req *req;
	struct req_slot *slot;
	__u32 zero = 0;

	if (!dev)
		return 0;
	req = bpf_xrp_req_alloc(dev);
	bpf_xrp_dev_put(dev);
	if (!req)
		return 0;
	slot = bpf_map_lookup_elem(&reqs, &zero);
	if (!slot) {
		bpf_xrp_req_free(req);
		return 0;
	}
	req = bpf_kptr_xchg(&slot->req, req);
	if (req)
		bpf_xrp_req_free(req);
	return 0;
}
