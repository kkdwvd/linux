// SPDX-License-Identifier: GPL-2.0
/*
 * Extensions on the path "rx", see net/core/napi_graph.h. The path of a packet is a
 * coroutine by hand. Its frame is in the head of the packet, the entry suspends the packet
 * into the queue "gro", and the kernel resumes the continuation behind GRO, which delivers
 * the packet. With what tells the test whether the packets went the kernel's way: a program
 * at the device's ingress, and one where the kernel delivers a batch. See
 * prog_tests/rx_ext.c.
 */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"
#include "rx_ext.h"

extern void *bpf_coro_frame_alloc_skb(__u64 size, struct sk_buff *skb) __ksym;
extern void bpf_rx_gro(void *frame) __ksym;
extern bool bpf_rx_backlog(void *frame, __u32 cpu) __ksym;
extern void bpf_rx_deliver(struct sk_buff *skb) __ksym;
extern void bpf_rx_native(struct sk_buff *skb) __ksym;
extern void bpf_rx_set_state(struct sk_buff *skb, __u64 state) __ksym;
extern __u64 bpf_rx_state(struct sk_buff *skb) __ksym;

char _license[] SEC("license") = "GPL";

/* Set by the test. */
int mode;
int ifindex;

/* What came, what was suspended into "gro" and resumed, what went natively, what had no frame */
__u64 arrived, suspended, resumed, native, no_frame;
/* By the continuation that loops */
__u64 looped;
/* The last frame, behind the head of its packet */
__s64 frame_off;
/* By the ones with state: the merges, and the state of every packet behind GRO */
__u64 merges, state_sum;
/* Set by the test: the packets of eight that the mixed extension leaves to the kernel */
__u32 native_mask;
/*
 * For the one that steers. Set by the test: the CPU, whether the entry steers before GRO,
 * and a second CPU to steer to from the first, if steer_again.
 */
__u32 steer_cpu, steer_first, steer_again, steer_next;
/*
 * The packets that a backlog took, and those that it did not. Those that a second backlog
 * took. Those that went on from a backlog, on the CPU of that backlog, and with the state
 * that they left with.
 */
__u64 steered, not_steered, resteered, delivered, on_cpu, state_kept;
/* The destroy functions that ran: nothing calls one of a frame in a packet */
__u64 destroyed;

/* By the observers: what the stack got, in order, and the lists that it got them in */
struct rx_seen seen[RX_SEEN];
__u64 nr_seen, nr_lists;

unsigned long frames;

/* It calls itself until the stack has no room. The kernel unwinds the program then. */
__naked __noinline __used
static unsigned long dives(void)
{
	asm volatile (
		"r1 = %[frames] ll;"
		"r2 = *(u64 *)(r1 + 0);"
		"r2 += 1;"
		"*(u64 *)(r1 + 0) = r2;"
		"*(u64 *)(r10 - 128) = r2;"
		"call dives;"
		"exit;"
		:
		: __imm_addr(frames)
		: __clobber_all
	);
}

/* The continuation at "complete": the packet is behind GRO. */
static __noinline __used void complete_fn(void *frame)
{
	__u64 *f = frame;

	__sync_fetch_and_add(&resumed, 1);
	if (f[3] == MODE_DIVES)
		dives();
	/* A loop with a time slice: the kernel resumes this program as an invocation of its own. */
	if (f[3] == MODE_LOOPS) {
		__u64 i;

		for (i = 0; i < 16 && can_loop; i++)
			__sync_fetch_and_add(&looped, 1);
	}
	if (f[3] == MODE_HANDS_BACK) {
		bpf_rx_native((struct sk_buff *)f[2]);
		return;
	}
	bpf_rx_deliver((struct sk_buff *)f[2]);
}

SEC("struct_ops/arrive")
void BPF_PROG(arrive, struct sk_buff *skb)
{
	__u64 *f;

	__sync_fetch_and_add(&arrived, 1);
	if (mode == MODE_NATIVE) {
		__sync_fetch_and_add(&native, 1);
		bpf_rx_native(skb);
		return;
	}
	if (mode == MODE_PAST_GRO) {
		bpf_rx_deliver(skb);
		return;
	}
	f = bpf_coro_frame_alloc_skb(32, skb);
	if (!f) {
		__sync_fetch_and_add(&no_frame, 1);
		bpf_rx_native(skb);
		return;
	}
	frame_off = (long)f - (long)skb->head;
	f[0] = (__u64)complete_fn;
	f[1] = 0;
	f[2] = (__u64)skb;
	f[3] = mode;
	if (mode == MODE_ENTRY_DIVES)
		dives();
	__sync_fetch_and_add(&suspended, 1);
	bpf_rx_gro(f);
}

SEC(".struct_ops.link")
struct bpf_rx_ops rx_ext = {
	.arrive = (void *)arrive,
};

/*
 * An extension with state: each packet starts as one segment, and where GRO merges two the
 * segments add up. What comes out of GRO is what arrived.
 */
static __noinline __used void complete_state_fn(void *frame)
{
	__u64 *f = frame;
	struct sk_buff *skb = (struct sk_buff *)f[2];

	__sync_fetch_and_add(&resumed, 1);
	__sync_fetch_and_add(&state_sum, bpf_rx_state(skb));
	bpf_rx_deliver(skb);
}

SEC("struct_ops/arrive")
void BPF_PROG(arrive_state, struct sk_buff *skb)
{
	__u64 *f;

	__sync_fetch_and_add(&arrived, 1);
	f = bpf_coro_frame_alloc_skb(24, skb);
	if (!f) {
		__sync_fetch_and_add(&no_frame, 1);
		bpf_rx_native(skb);
		return;
	}
	f[0] = (__u64)complete_state_fn;
	f[1] = 0;
	f[2] = (__u64)skb;
	bpf_rx_set_state(skb, 1);
	__sync_fetch_and_add(&suspended, 1);
	bpf_rx_gro(f);
}

SEC("struct_ops/merge")
__u64 BPF_PROG(merge, __u64 into, __u64 from)
{
	__sync_fetch_and_add(&merges, 1);
	return into + from;
}

SEC(".struct_ops.link")
struct bpf_rx_ops rx_state = {
	.arrive = (void *)arrive_state,
	.merge = (void *)merge,
};

/*
 * With state, and some packets left to the kernel with no frame: the test says which of
 * every eight. A packet with no frame has no word, which merge() sees as 0. A packet that
 * GRO holds for the kernel has no state to merge into.
 */
SEC("struct_ops/arrive")
void BPF_PROG(arrive_mixed, struct sk_buff *skb)
{
	__u64 *f, n;

	/* One CPU polls the NAPI of the test, so the count needs no atomic add. */
	n = arrived;
	arrived = n + 1;
	if (native_mask & (1 << (n & 7))) {
		__sync_fetch_and_add(&native, 1);
		bpf_rx_native(skb);
		return;
	}
	f = bpf_coro_frame_alloc_skb(24, skb);
	if (!f) {
		__sync_fetch_and_add(&no_frame, 1);
		bpf_rx_native(skb);
		return;
	}
	f[0] = (__u64)complete_state_fn;
	f[1] = 0;
	f[2] = (__u64)skb;
	bpf_rx_set_state(skb, 1);
	__sync_fetch_and_add(&suspended, 1);
	bpf_rx_gro(f);
}

SEC("struct_ops/merge")
__u64 BPF_PROG(merge_mixed, __u64 into, __u64 from)
{
	__sync_fetch_and_add(&merges, 1);
	return into + (from ?: 1);
}

SEC(".struct_ops.link")
struct bpf_rx_ops rx_mixed = {
	.arrive = (void *)arrive_mixed,
	.merge = (void *)merge_mixed,
};

/*
 * An extension that steers: a packet that comes out of GRO goes to the backlog of a CPU, as
 * RPS has it, and on to the stack from there. A packet that the backlog does not take is
 * delivered where it is. The frame says where the path is, see enum rx_ext_at.
 */
static __noinline __used void steer_fn(void *frame)
{
	__u64 *f = frame;
	struct sk_buff *skb = (struct sk_buff *)f[2];
	__u32 cpu = steer_cpu;

	if (f[3] == AT_GRO) {
		/* at "complete" */
		__sync_fetch_and_add(&resumed, 1);
		f[3] = AT_BACKLOG;
		bpf_rx_set_state(skb, 0x5eed);
		if (bpf_rx_backlog(f, steer_cpu)) {
			__sync_fetch_and_add(&steered, 1);
			return;
		}
		__sync_fetch_and_add(&not_steered, 1);
		bpf_rx_deliver(skb);
		return;
	}
	/* at "steered", and from one backlog to the next */
	if (f[3] == AT_BACKLOG && steer_again) {
		f[3] = AT_NEXT;
		if (bpf_rx_backlog(f, steer_next)) {
			__sync_fetch_and_add(&resteered, 1);
			return;
		}
		f[3] = AT_BACKLOG;
	}
	if (f[3] == AT_NEXT)
		cpu = steer_next;
	__sync_fetch_and_add(&delivered, 1);
	if (bpf_get_smp_processor_id() == cpu)
		__sync_fetch_and_add(&on_cpu, 1);
	if (bpf_rx_state(skb) == 0x5eed)
		__sync_fetch_and_add(&state_kept, 1);
	bpf_rx_deliver(skb);
}

/*
 * The frame of a packet may have a destroy function, as the frame of a coroutine that a
 * compiler made has. The kernel takes a packet back without the program, from either queue,
 * so nothing calls the function. The verifier checks it at the node that the packet was
 * suspended from, each time, and both ends have an edge from every node.
 */
static __noinline __used void steer_destroy(void *frame)
{
	__u64 *f = frame;

	__sync_fetch_and_add(&destroyed, 1);
	bpf_rx_native((struct sk_buff *)f[2]);
}

SEC("struct_ops/arrive")
void BPF_PROG(arrive_steer, struct sk_buff *skb)
{
	__u64 *f;

	__sync_fetch_and_add(&arrived, 1);
	f = bpf_coro_frame_alloc_skb(32, skb);
	if (!f) {
		__sync_fetch_and_add(&no_frame, 1);
		bpf_rx_native(skb);
		return;
	}
	f[0] = (__u64)steer_fn;
	f[1] = (__u64)steer_destroy;
	f[2] = (__u64)skb;
	if (steer_first) {
		/* Before GRO, from "arrived". A packet that the backlog declines goes to GRO. */
		f[3] = AT_BACKLOG;
		bpf_rx_set_state(skb, 0x5eed);
		if (bpf_rx_backlog(f, steer_cpu)) {
			__sync_fetch_and_add(&steered, 1);
			return;
		}
		__sync_fetch_and_add(&not_steered, 1);
	}
	f[3] = AT_GRO;
	__sync_fetch_and_add(&suspended, 1);
	bpf_rx_gro(f);
}

SEC(".struct_ops.link")
struct bpf_rx_ops rx_steer = {
	.arrive = (void *)arrive_steer,
};

/* The null extension, and nothing else: what the path costs as code of an extension */
static __noinline __used void complete_null_fn(void *frame)
{
	__u64 *f = frame;

	bpf_rx_deliver((struct sk_buff *)f[2]);
}

SEC("struct_ops/arrive")
void BPF_PROG(arrive_null, struct sk_buff *skb)
{
	__u64 *f = bpf_coro_frame_alloc_skb(24, skb);

	if (!f) {
		bpf_rx_native(skb);
		return;
	}
	f[0] = (__u64)complete_null_fn;
	f[1] = 0;
	f[2] = (__u64)skb;
	bpf_rx_gro(f);
}

SEC(".struct_ops.link")
struct bpf_rx_ops rx_null = {
	.arrive = (void *)arrive_null,
};

/* And less: the entry alone, which leaves every packet to the kernel */
SEC("struct_ops/arrive")
void BPF_PROG(arrive_native, struct sk_buff *skb)
{
	bpf_rx_native(skb);
}

SEC(".struct_ops.link")
struct bpf_rx_ops rx_entry = {
	.arrive = (void *)arrive_native,
};

/*
 * An extension that enters behind GRO: complete() is its entry, and GRO is the kernel's. It
 * counts what comes out of GRO. If the test says so it steers each packet as RPS does: it
 * takes the frame at "complete", with the packet in hand, and the continuation delivers on
 * the CPU of the backlog.
 */
__u64 completed;
__u32 behind_steers;

static __noinline __used void behind_fn(void *frame)
{
	__u64 *f = frame;

	/* at "steered" */
	__sync_fetch_and_add(&delivered, 1);
	if (bpf_get_smp_processor_id() == steer_cpu)
		__sync_fetch_and_add(&on_cpu, 1);
	bpf_rx_deliver((struct sk_buff *)f[2]);
}

SEC("struct_ops/complete")
void BPF_PROG(complete, struct sk_buff *skb)
{
	__u64 *f;

	__sync_fetch_and_add(&completed, 1);
	if (!behind_steers) {
		bpf_rx_deliver(skb);
		return;
	}
	f = bpf_coro_frame_alloc_skb(24, skb);
	if (!f) {
		__sync_fetch_and_add(&no_frame, 1);
		bpf_rx_native(skb);
		return;
	}
	f[0] = (__u64)behind_fn;
	f[1] = 0;
	f[2] = (__u64)skb;
	if (bpf_rx_backlog(f, steer_cpu)) {
		__sync_fetch_and_add(&steered, 1);
		return;
	}
	__sync_fetch_and_add(&not_steered, 1);
	bpf_rx_deliver(skb);
}

SEC(".struct_ops.link")
struct bpf_rx_ops rx_behind = {
	.complete = (void *)complete,
};

/* The null extension behind GRO, and nothing else: the entry alone, at "complete" */
SEC("struct_ops/complete")
void BPF_PROG(complete_null, struct sk_buff *skb)
{
	bpf_rx_deliver(skb);
}

SEC(".struct_ops.link")
struct bpf_rx_ops rx_complete = {
	.complete = (void *)complete_null,
};

/* What the kernel refuses to attach: both entries, and merge() with no frames before GRO */
SEC(".struct_ops.link")
struct bpf_rx_ops rx_both = {
	.arrive = (void *)arrive_native,
	.complete = (void *)complete_null,
};

SEC(".struct_ops.link")
struct bpf_rx_ops rx_behind_merge = {
	.merge = (void *)merge,
	.complete = (void *)complete_null,
};

/*
 * A slot for each packet, on whichever CPU the stack gets it: under a lock, since the value
 * of an atomic add is not there for every CPU version that the programs are built for.
 */
SEC(".data.seen") __hidden __attribute__((aligned(8))) struct bpf_spin_lock seen_lock;

/* What the stack gets of the device, one after the other */
SEC("tc")
int ingress(struct __sk_buff *ctx)
{
	struct sk_buff *skb = bpf_cast_to_kern_ctx(ctx);
	struct skb_shared_info *shinfo;
	struct rx_seen *s;
	__u64 n;

	bpf_spin_lock(&seen_lock);
	n = nr_seen++;
	bpf_spin_unlock(&seen_lock);
	if (n >= RX_SEEN)
		return 0;
	s = &seen[n];
	shinfo = bpf_core_cast(skb->head + skb->end, struct skb_shared_info);
	s->len = skb->len;
	s->data_len = skb->data_len;
	s->hash = skb->hash;
	s->l4_hash = skb->l4_hash;
	s->ip_summed = skb->ip_summed;
	s->csum_level = skb->csum_level;
	s->gso_size = shinfo->gso_size;
	s->gso_segs = shinfo->gso_segs;
	s->gso_type = shinfo->gso_type;
	s->nr_frags = shinfo->nr_frags;
	s->frag_list = !!shinfo->frag_list;
	s->list = nr_lists;
	return 0;
}

/* A batch of the device goes up as a list */
SEC("fentry/netif_receive_skb_list_internal")
int BPF_PROG(list, struct list_head *head)
{
	struct sk_buff *skb = container_of(BPF_CORE_READ(head, next), struct sk_buff, list);

	if (BPF_CORE_READ(skb, dev, ifindex) == ifindex)
		__sync_fetch_and_add(&nr_lists, 1);
	return 0;
}
