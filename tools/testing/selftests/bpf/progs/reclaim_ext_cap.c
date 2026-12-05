// SPDX-License-Identifier: GPL-2.0
/*
 * The capability of the paths of reclaim. The graphs "reclaim_folio" and "reclaim_scan" state
 * CAP_SYS_ADMIN, see mm/bpf_reclaim_graph.h. Each program here takes part in a path in one
 * way, or in none, and the test loads each alone, with the capability and without it. See
 * prog_tests/reclaim_ext.c.
 */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

extern void bpf_reclaim_finish(struct folio *folio) __ksym;
extern __u64 bpf_reclaim_stat(__u32 item) __ksym;
extern struct bpf_reclaim_round *bpf_reclaim_round_begin(void) __ksym;
extern void bpf_reclaim_round_end(struct bpf_reclaim_round *round) __ksym;
extern struct bpf_reclaim_scan *bpf_reclaim_request(struct mem_cgroup *memcg,
						    unsigned long nr_pages, int swappiness,
						    __u32 list) __ksym;
extern void bpf_reclaim_scan_done(struct bpf_reclaim_scan *scan) __ksym;
extern struct cgroup *bpf_cgroup_from_id(__u64 cgid) __ksym;
extern void bpf_cgroup_release(struct cgroup *cgrp) __ksym;
extern struct mem_cgroup *bpf_get_mem_cgroup(struct cgroup_subsys_state *css) __ksym;
extern void bpf_put_mem_cgroup(struct mem_cgroup *memcg) __ksym;

char _license[] SEC("license") = "GPL";

__u64 cgid;

/* An entry of the path of a folio. */
SEC("struct_ops/folio")
void BPF_PROG(cap_folio, struct folio *folio, __u32 reason)
{
	bpf_reclaim_finish(folio);
}

SEC(".struct_ops.link")
struct bpf_reclaim_ops cap_folio_ops = {
	.folio = (void *)cap_folio,
};

/*
 * An entry of the path of a request. The map is loaded and never attached: an extension
 * needs folio() as well.
 */
SEC("struct_ops.s/scan")
void BPF_PROG(cap_scan, struct bpf_reclaim_scan *scan)
{
	bpf_reclaim_scan_done(scan);
}

SEC(".struct_ops.link")
struct bpf_reclaim_ops cap_scan_ops = {
	.scan = (void *)cap_scan,
};

/* It calls a kfunc that takes no folio and no request, and that the graph of a folio lists. */
SEC("syscall")
int cap_stat(void *ctx)
{
	return bpf_reclaim_stat(BPF_RECLAIM_STAT_SCANNED) != 0;
}

/* The two others that the graph lists. */
SEC("syscall")
int cap_round(void *ctx)
{
	struct bpf_reclaim_round *round = bpf_reclaim_round_begin();

	if (!round)
		return 1;
	bpf_reclaim_round_end(round);
	return 0;
}

/* It calls kfuncs that are edges of the path of a request: it makes one and ends it. */
SEC("syscall")
int cap_request(void *ctx)
{
	struct bpf_reclaim_scan *scan;
	struct mem_cgroup *memcg;
	struct cgroup *cgrp;

	cgrp = bpf_cgroup_from_id(cgid);
	if (!cgrp)
		return 1;
	memcg = bpf_get_mem_cgroup(&cgrp->self);
	bpf_cgroup_release(cgrp);
	if (!memcg)
		return 2;
	scan = bpf_reclaim_request(memcg, 1, -1, 0);
	bpf_put_mem_cgroup(memcg);
	if (!scan)
		return 3;
	bpf_reclaim_scan_done(scan);
	return 0;
}

/* It calls kfuncs of memcg, which are of no path: it takes no part. */
SEC("syscall")
int cap_none(void *ctx)
{
	struct mem_cgroup *memcg;
	struct cgroup *cgrp;

	cgrp = bpf_cgroup_from_id(cgid);
	if (!cgrp)
		return 1;
	memcg = bpf_get_mem_cgroup(&cgrp->self);
	bpf_cgroup_release(cgrp);
	if (!memcg)
		return 2;
	bpf_put_mem_cgroup(memcg);
	return 0;
}
