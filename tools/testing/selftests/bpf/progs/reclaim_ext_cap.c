// SPDX-License-Identifier: GPL-2.0
/*
 * The capability of the paths of reclaim. The graphs "reclaim_folio", "reclaim_scan" and
 * "reclaim_piece" state CAP_SYS_ADMIN, see mm/bpf_reclaim_graph.h. Each program here takes
 * part in a path in one way, or in none, and the test loads each alone, with the capability
 * and without it. Only owner() is loaded beside each. See prog_tests/reclaim_ext.c.
 */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

extern struct folio *bpf_reclaim_next(struct bpf_reclaim_list *list) __ksym;
extern void bpf_reclaim_finish(struct folio *folio) __ksym;
extern __u64 bpf_reclaim_stat(__u32 item) __ksym;
extern struct bpf_reclaim_round *bpf_reclaim_round_begin(void) __ksym;
extern void bpf_reclaim_round_end(struct bpf_reclaim_round *round) __ksym;
extern struct bpf_reclaim_scan *bpf_reclaim_request(struct mem_cgroup *memcg,
						    unsigned long nr_pages, int swappiness,
						    __u32 list) __ksym;
extern void bpf_reclaim_scan_done(struct bpf_reclaim_scan *scan) __ksym;
extern __u64 bpf_reclaim_piece_stat(__u32 item) __ksym;
extern struct bpf_reclaim_piece_cont *bpf_reclaim_piece_dequeue(__u32 key) __ksym;
extern void bpf_reclaim_piece_drop(struct bpf_reclaim_piece_cont *cont) __ksym;
extern void bpf_reclaim_piece_leave(struct bpf_reclaim_piece *piece) __ksym;
extern struct cgroup *bpf_cgroup_from_id(__u64 cgid) __ksym;
extern void bpf_cgroup_release(struct cgroup *cgrp) __ksym;
extern struct mem_cgroup *bpf_get_mem_cgroup(struct cgroup_subsys_state *css) __ksym;
extern void bpf_put_mem_cgroup(struct mem_cgroup *memcg) __ksym;

char _license[] SEC("license") = "GPL";

__u64 cgid;

/* An entry of the path of a folio. It gives the first folio of the list to the kernel. */
SEC("struct_ops/list")
void BPF_PROG(cap_list, struct bpf_reclaim_list *list)
{
	struct folio *folio = bpf_reclaim_next(list);

	if (folio)
		bpf_reclaim_finish(folio);
}

SEC(".struct_ops.link")
struct bpf_reclaim_ops cap_list_ops = {
	.list = (void *)cap_list,
};

/*
 * An entry of the path of a request. The map is loaded and never attached: an extension
 * needs list() as well.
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

/* An entry of the path of a piece. The map is loaded and never attached, like the one above. */
SEC("struct_ops/piece")
void BPF_PROG(cap_piece, struct bpf_reclaim_piece *piece)
{
	bpf_reclaim_piece_leave(piece);
}

SEC(".struct_ops.link")
struct bpf_reclaim_ops cap_piece_ops = {
	.piece = (void *)cap_piece,
};

/* It calls the kfunc that takes no piece, and that the graph of a piece lists. */
SEC("syscall")
int cap_piece_stat(void *ctx)
{
	return bpf_reclaim_piece_stat(BPF_RECLAIM_PIECE_STAT_WHOLE) != 0;
}

/*
 * A program that takes continuations out is bound to a program, or the queue has nothing for
 * it and it is not loaded. This one stands for the program of piece(). It takes no part in a
 * path, so it needs no capability, and the test loads it beside every program.
 */
SEC("syscall")
int owner(void *ctx)
{
	return 0;
}

/*
 * It calls kfuncs that are edges of the path of a piece: it asks the queue, and gives back.
 * It is bound to owner(), which adds no need for the capability: the calls do.
 */
SEC("syscall")
__coro_prog(owner)
int cap_piece_exec(void *ctx)
{
	struct bpf_reclaim_piece_cont *cont = bpf_reclaim_piece_dequeue(0);

	if (!cont)
		return 0;
	bpf_reclaim_piece_drop(cont);
	return 1;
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
