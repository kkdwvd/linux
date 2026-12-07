// SPDX-License-Identifier: GPL-2.0
/*
 * Programs that the verifier does not load because they leave the computation graph of the
 * path "rx", see net/core/napi_graph.h. Each struct_ops program has a map of its own, so
 * that the programs load one at a time. See prog_tests/rx_ext.c.
 */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"

extern void *bpf_coro_frame_alloc_skb(__u64 size, struct sk_buff *skb) __ksym;
extern void *bpf_coro_frame_alloc(__u64 size, void *ctx) __ksym;
extern void bpf_rx_gro(void *frame) __ksym;
extern bool bpf_rx_backlog(void *frame, __u32 cpu) __ksym;
extern void bpf_rx_deliver(struct sk_buff *skb) __ksym;
extern void bpf_rx_native(struct sk_buff *skb) __ksym;
extern void bpf_rx_set_state(struct sk_buff *skb, __u64 state) __ksym;
extern __u64 bpf_rx_state(struct sk_buff *skb) __ksym;
extern void bpf_napi_poll_native(struct napi_struct *napi) __ksym;

char _license[] SEC("license") = "GPL";

__u64 sum;

#define EXT(prog)							\
	SEC(".struct_ops.link")						\
	struct bpf_rx_ops ext_##prog = {				\
		.arrive = (void *)prog,					\
		.ifindex = 1,						\
	}

/* The continuation that follows the graph: it delivers. */
static __noinline __used void deliver_fn(void *frame)
{
	__u64 *f = frame;

	bpf_rx_deliver((struct sk_buff *)f[2]);
}

/* The frame of the packet's path with the continuation @resume, or NULL with the invocation ended */
static __always_inline __u64 *frame_of(struct sk_buff *skb, void *resume)
{
	__u64 *f = bpf_coro_frame_alloc_skb(32, skb);

	if (!f) {
		bpf_rx_native(skb);
		return NULL;
	}
	f[0] = (__u64)resume;
	f[1] = 0;
	f[2] = (__u64)skb;
	f[3] = 1;
	return f;
}

/* The entry returns with the packet. */
SEC("struct_ops/arrive")
__failure __msg("Unreleased reference")
void BPF_PROG(keeps, struct sk_buff *skb)
{
	sum += skb->len;
}
EXT(keeps);

/*
 * The entry asks the packet for a second frame. It would be the memory of the first one,
 * and the verifier would track the slots of each apart from the other's.
 */
SEC("struct_ops/arrive")
__failure __msg("R2 has a coro_frame in its memory already: a host lends its memory once")
void BPF_PROG(lends_twice, struct sk_buff *skb)
{
	__u64 *f, *g;

	f = bpf_coro_frame_alloc_skb(32, skb);
	if (f) {
		g = bpf_coro_frame_alloc_skb(32, skb);
		if (g)
			g[2] = 0;
		f[2] = (__u64)skb;
	}
	bpf_rx_native(skb);
}
EXT(lends_twice);

/* The backlog declined the packet, and the entry returns with it. */
SEC("struct_ops/arrive")
__failure __msg("Unreleased reference")
void BPF_PROG(keeps_declined, struct sk_buff *skb)
{
	__u64 *f = frame_of(skb, deliver_fn);

	if (f)
		bpf_rx_backlog(f, 0);
}
EXT(keeps_declined);

/* The packet waits for GRO, and the entry delivers it. The suspension took the packet. */
SEC("struct_ops/arrive")
__failure __msg("resource release invalidated this pointer")
void BPF_PROG(delivers_suspended, struct sk_buff *skb)
{
	__u64 *f = frame_of(skb, deliver_fn);

	if (!f)
		return;
	bpf_rx_gro(f);
	bpf_rx_deliver(skb);
}
EXT(delivers_suspended);

/* The packet waits for GRO, and the entry reads its frame. */
SEC("struct_ops/arrive")
__failure __msg("invalid mem access 'scalar'")
void BPF_PROG(reads_suspended, struct sk_buff *skb)
{
	__u64 *f = frame_of(skb, deliver_fn);

	if (!f)
		return;
	bpf_rx_gro(f);
	sum += f[3];
}
EXT(reads_suspended);

/* A backlog took the packet. Another CPU may have it, and the entry reads its frame. */
SEC("struct_ops/arrive")
__failure __msg("invalid mem access 'scalar'")
void BPF_PROG(reads_steered, struct sk_buff *skb)
{
	__u64 *f = frame_of(skb, deliver_fn);

	if (!f)
		return;
	if (bpf_rx_backlog(f, 0)) {
		sum += f[3];
		return;
	}
	bpf_rx_deliver(skb);
}
EXT(reads_steered);

/* A packet that is not the invocation: the program read the pointer, and holds nothing. */
SEC("struct_ops/arrive")
__failure __msg("release function bpf_rx_deliver expects referenced PTR_TO_BTF_ID passed to R1")
void BPF_PROG(other_packet, struct sk_buff *skb)
{
	struct sk_buff *other = bpf_core_cast(skb, struct sk_buff);

	bpf_rx_deliver(other);
	bpf_rx_native(skb);
}
EXT(other_packet);

/* A kfunc of the path "napi": the program holds a packet, and no NAPI. */
SEC("struct_ops/arrive")
__failure
__msg("release function bpf_napi_poll_native expects referenced PTR_TO_BTF_ID passed to R1")
void BPF_PROG(other_path, struct sk_buff *skb)
{
	struct napi_struct *napi = bpf_core_cast(skb->dev, struct napi_struct);

	bpf_napi_poll_native(napi);
	bpf_rx_native(skb);
}
EXT(other_path);

/* The entry cannot sleep: it runs in the poll of a NAPI. */
SEC("struct_ops.s/arrive")
__failure __msg("member arrive of struct bpf_rx_ops cannot be sleepable")
void BPF_PROG(sleeps, struct sk_buff *skb)
{
	bpf_rx_native(skb);
}
EXT(sleeps);

/* The continuation returns with the packet. */
static __noinline __used void keeps_fn(void *frame)
{
	__u64 *f = frame;

	sum += f[3];
}

SEC("struct_ops/arrive")
__failure __msg("Unreleased reference")
void BPF_PROG(cont_keeps, struct sk_buff *skb)
{
	__u64 *f = frame_of(skb, keeps_fn);

	if (f)
		bpf_rx_gro(f);
}
EXT(cont_keeps);

/* The continuation hands the packet to GRO once more. No edge leaves "complete" for "gro". */
static __noinline __used void gro_fn(void *frame)
{
	bpf_rx_gro(frame);
}

SEC("struct_ops/arrive")
__failure __msg("kfunc bpf_rx_gro cannot suspend the invocation at node complete of path rx")
void BPF_PROG(cont_gros, struct sk_buff *skb)
{
	__u64 *f = frame_of(skb, gro_fn);

	if (f)
		bpf_rx_gro(f);
}
EXT(cont_gros);

/* A packet that came off a backlog was before GRO or behind it. GRO does not see it again. */
SEC("struct_ops/arrive")
__failure __msg("kfunc bpf_rx_gro cannot suspend the invocation at node steered of path rx")
void BPF_PROG(steered_gros, struct sk_buff *skb)
{
	__u64 *f = frame_of(skb, gro_fn);

	if (!f)
		return;
	if (!bpf_rx_backlog(f, 0))
		bpf_rx_deliver(skb);
}
EXT(steered_gros);

/*
 * The continuation asks the packet for a second frame. complete() takes the frame of a
 * packet at "complete", and a continuation there has the one that the head lends.
 */
static __noinline __used void allocs_fn(void *frame)
{
	__u64 *f = frame, *g;

	g = bpf_coro_frame_alloc_skb(32, (struct sk_buff *)f[2]);
	if (g)
		g[3] = 0;
	bpf_rx_deliver((struct sk_buff *)f[2]);
}

SEC("struct_ops/arrive")
__failure __msg("has a coro_frame in its memory already: a host lends its memory once")
void BPF_PROG(cont_allocs, struct sk_buff *skb)
{
	__u64 *f = frame_of(skb, allocs_fn);

	if (f)
		bpf_rx_gro(f);
}
EXT(cont_allocs);

/* A frame that is larger than the room that a head has for one */
SEC("struct_ops/arrive")
__failure __msg("coro_frame of 72 bytes does not fit in its host")
void BPF_PROG(too_big, struct sk_buff *skb)
{
	__u64 *f = bpf_coro_frame_alloc_skb(72, skb);

	if (f)
		f[0] = 0;
	bpf_rx_native(skb);
}
EXT(too_big);

/* The frame is suspended without the invocation in it. */
SEC("struct_ops/arrive")
__failure __msg("which is in none of its slots")
void BPF_PROG(no_host, struct sk_buff *skb)
{
	__u64 *f = bpf_coro_frame_alloc_skb(32, skb);

	if (!f) {
		bpf_rx_native(skb);
		return;
	}
	f[0] = (__u64)deliver_fn;
	f[1] = 0;
	f[2] = 0;
	f[3] = 0;
	bpf_rx_gro(f);
	bpf_rx_native(skb);
}
EXT(no_host);

/*
 * The frame holds a second reference. The kernel frees a packet that GRO holds without the
 * program, so it could not release that reference.
 */
static __noinline __used void holds_fn(void *frame)
{
	__u64 *f = frame;

	bpf_task_release((struct task_struct *)f[3]);
	bpf_rx_deliver((struct sk_buff *)f[2]);
}

SEC("struct_ops/arrive")
__failure __msg("deferred coro_frame holds a reference besides its host")
void BPF_PROG(holds, struct sk_buff *skb)
{
	struct task_struct *task;
	__u64 *f;

	f = bpf_coro_frame_alloc_skb(32, skb);
	if (!f) {
		bpf_rx_native(skb);
		return;
	}
	task = bpf_task_from_pid(1);
	if (!task) {
		bpf_rx_native(skb);
		return;
	}
	f[0] = (__u64)holds_fn;
	f[1] = 0;
	f[2] = (__u64)skb;
	f[3] = (__u64)task;
	bpf_rx_gro(f);
}
EXT(holds);

/* A frame from the cache of the program is not in the packet, where the kernel keeps a frame. */
SEC("struct_ops/arrive")
__failure __msg("deferred coro_frame is not in memory of a host")
void BPF_PROG(cached, struct sk_buff *skb)
{
	__u64 *f = bpf_coro_frame_alloc(32, NULL);

	if (!f) {
		bpf_rx_native(skb);
		return;
	}
	f[0] = (__u64)deliver_fn;
	f[1] = 0;
	f[2] = (__u64)skb;
	f[3] = 0;
	bpf_rx_gro(f);
}
EXT(cached);

/* An extension whose entry is complete(), at the node "complete" */
#define BEHIND(prog)							\
	SEC(".struct_ops.link")						\
	struct bpf_rx_ops ext_##prog = {				\
		.complete = (void *)prog,				\
		.ifindex = 1,						\
	}

/* complete() returns with the packet. */
SEC("struct_ops/complete")
__failure __msg("Unreleased reference")
void BPF_PROG(behind_keeps, struct sk_buff *skb)
{
	sum += skb->len;
}
BEHIND(behind_keeps);

/* complete() has the packet behind GRO. No edge leaves "complete" for "gro". */
SEC("struct_ops/complete")
__failure __msg("kfunc bpf_rx_gro cannot suspend the invocation at node complete of path rx")
void BPF_PROG(behind_gros, struct sk_buff *skb)
{
	__u64 *f = frame_of(skb, deliver_fn);

	if (f)
		bpf_rx_gro(f);
}
BEHIND(behind_gros);

/* complete() takes the frame of its packet once. */
SEC("struct_ops/complete")
__failure __msg("has a coro_frame in its memory already: a host lends its memory once")
void BPF_PROG(behind_allocs_twice, struct sk_buff *skb)
{
	__u64 *f = frame_of(skb, deliver_fn), *g;

	if (!f)
		return;
	g = bpf_coro_frame_alloc_skb(32, skb);
	if (g)
		g[3] = 0;
	if (!bpf_rx_backlog(f, 0))
		bpf_rx_deliver(skb);
}
BEHIND(behind_allocs_twice);

/* complete() may sleep no more than arrive(): it runs in the poll of a NAPI. */
SEC("struct_ops.s/complete")
__failure __msg("member complete of struct bpf_rx_ops cannot be sleepable")
void BPF_PROG(behind_sleeps, struct sk_buff *skb)
{
	bpf_rx_deliver(skb);
}
BEHIND(behind_sleeps);

/* merge() gets two words and no invocation, so it calls no kfunc of the path. */
SEC("struct_ops/merge")
__failure __msg("R1 must be referenced or trusted")
__u64 BPF_PROG(merge_calls, __u64 into, __u64 from)
{
	struct sk_buff *skb = bpf_core_cast((void *)into, struct sk_buff);

	return bpf_rx_state(skb) + from;
}

SEC(".struct_ops.link")
struct bpf_rx_ops ext_merge_calls = {
	.merge = (void *)merge_calls,
	.ifindex = 1,
};

/*
 * A program of another struct_ops has a packet that the verifier trusts, and no invocation
 * of the path. The kfuncs of the path are registered for every struct_ops program, and the
 * graph tells the programs apart.
 */
SEC("struct_ops")
__failure __msg("arg#0 of kfunc bpf_rx_deliver must be the invocation of path rx that the program holds")
int BPF_PROG(qdisc_delivers, struct sk_buff *skb, struct Qdisc *sch, struct bpf_sk_buff_ptr *to_free)
{
	bpf_rx_deliver(skb);
	return 0;
}

SEC(".struct_ops")
struct Qdisc_ops ext_qdisc_delivers = {
	.enqueue = (void *)qdisc_delivers,
	.id = "rx_ext_fail",
};

/*
 * The kfuncs are registered for XDP programs, which is the type that a continuation is
 * verified as. An XDP program has no invocation of the path, and holds no sk_buff.
 */
SEC("xdp")
__failure __msg("release function bpf_rx_deliver expects referenced PTR_TO_BTF_ID passed to R1")
int xdp_delivers(struct xdp_md *ctx)
{
	struct xdp_buff *xdp = bpf_cast_to_kern_ctx(ctx);
	struct sk_buff *skb = bpf_core_cast(xdp->rxq, struct sk_buff);

	bpf_rx_deliver(skb);
	return XDP_PASS;
}
