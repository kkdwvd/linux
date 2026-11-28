// SPDX-License-Identifier: GPL-2.0
/*
 * The round. An XDP program turns a UDP datagram for its port around in place,
 * takes the frame, and suspends the request: a coroutine frame with the packet
 * in it, parked for an XDP program and kept in a kptr field. It asks for the
 * round, the program of SEC("xdp.round") that is bound to it, which the kernel
 * runs after the poll and which resumes what it finds. A continuation parks
 * its frame again and asks again until it has had @turns turns, and then
 * sends the packet out of the device it came in on. The kernel runs the next
 * round at once where nothing arrived, up to a bound, and keeps the poll owed
 * beyond it; a program on the napi_poll tracepoint counts the polls of the
 * server's device. A datagram that starts with 's' is a short request,
 * counted and dropped where it arrives, with how many turns the long ones
 * had then. See prog_tests/xdp_round.c.
 */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"

#define NR_SLOTS	8
#define ETH_ALEN	6
#define ETH_P_IP	0x0800

extern void *bpf_coro_frame_alloc(__u64 size, void *ctx) __ksym;
extern void bpf_coro_frame_free(void *frame) __ksym;
extern int bpf_xdp_round_due(void) __ksym;

struct slot {
	struct bpf_coro_xdp __kptr *xdp;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, NR_SLOTS);
	__type(key, __u32);
	__type(value, struct slot);
} slots SEC(".maps");

__u16 port;		/* host order */
__u32 turns;		/* a request's turns in rounds before it is answered */
/* Where a request's count of turns starts: 0, and nothing that the verifier knows. */
__u64 zero;
__u64 parked, resumed, sent, send_failed, refused, destroyed, rounds, steal_failed, polls;
/* the work of a turn, in steps of a loop; and the turns there were when the last short one came */
__u32 spin;
__u64 shorts, short_at, spun;
int due_ret = 1;	/* what bpf_xdp_round_due() returned last in the programs that ask */

/* What a compiler emits for a coroutine handle: the function is in the frame. */
static __always_inline void coro_resume(void *coro)
{
	((void (*)(void *))((void **)coro)[0])(coro);
}

/* The work of a turn */
static __noinline __u64 work(void)
{
	__u64 x = 1;
	__u32 i;

	bpf_for(i, 0, spin)
		x = x * 31 + i;
	return x;
}

/*
 * Swap the addresses of a datagram for the port: both checksums stay what they were. 1 for a
 * datagram for the port, 2 for one whose payload starts with 's', 0 for the rest.
 */
static int turn_around(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data, *data_end = (void *)(long)ctx->data_end;
	struct ethhdr *eth = data;
	struct iphdr *ip = (void *)(eth + 1);
	struct udphdr *udp = (void *)(ip + 1);
	__u8 mac[ETH_ALEN];
	__be32 addr;
	__be16 p;

	char *payload = (void *)(udp + 1);

	if ((void *)(payload + 1) > data_end)
		return 0;
	if (eth->h_proto != bpf_htons(ETH_P_IP) || ip->ihl != 5 || ip->protocol != IPPROTO_UDP ||
	    udp->dest != bpf_htons(port))
		return 0;
	__builtin_memcpy(mac, eth->h_dest, ETH_ALEN);
	__builtin_memcpy(eth->h_dest, eth->h_source, ETH_ALEN);
	__builtin_memcpy(eth->h_source, mac, ETH_ALEN);
	addr = ip->daddr;
	ip->daddr = ip->saddr;
	ip->saddr = addr;
	p = udp->dest;
	udp->dest = udp->source;
	udp->source = p;
	return *payload == 's' ? 2 : 1;
}

static __always_inline void keep(struct bpf_coro_xdp *coro, __u32 idx)
{
	struct slot *s = bpf_map_lookup_elem(&slots, &idx);

	if (!s) {
		bpf_coro_drop_xdp(coro);
		return;
	}
	coro = bpf_kptr_xchg(&s->xdp, coro);
	if (coro)
		bpf_coro_drop_xdp(coro);
}

/* The kernel destroys a frame that is left parked when the program goes. */
static __noinline __used void destroy_fn(void *frame)
{
	__u64 *f = frame;

	destroyed++;
	bpf_xdp_frame_release((struct xdp_frame *)f[3]);
	bpf_coro_frame_free(frame);
}

/* A turn: the request parks again and asks for the next round, or is answered. */
static __noinline __used void resume_fn(void *frame)
{
	__u64 *f = frame;
	__u32 idx;

	resumed++;
	spun += work();
	if (++f[2] < turns) {
		/* nothing of the frame is touched once it is parked */
		idx = f[4];
		keep(bpf_coro_park_xdp(frame), idx);
		if (bpf_xdp_round_due())
			refused++;
		return;
	}
	if (bpf_xdp_frame_xmit((struct xdp_frame *)f[3], 0))
		send_failed++;
	else
		sent++;
	bpf_coro_frame_free(frame);
}

SEC("xdp")
int round_owner(struct xdp_md *ctx)
{
	struct xdp_frame *p;
	__u64 *f;
	__u32 idx;

	switch (turn_around(ctx)) {
	case 0:
		return XDP_PASS;
	case 2:
		short_at = resumed;
		shorts++;
		return XDP_DROP;
	}
	f = bpf_coro_frame_alloc(40, NULL);
	if (!f)
		return XDP_DROP;
	p = bpf_xdp_frame_steal(ctx);
	if (!p) {
		steal_failed++;
		bpf_coro_frame_free(f);
		return XDP_DROP;
	}
	idx = parked++ % NR_SLOTS;
	f[0] = (__u64)resume_fn;
	f[1] = (__u64)destroy_fn;
	f[2] = zero;
	f[3] = (__u64)p;
	f[4] = idx;
	keep(bpf_coro_park_xdp(f), idx);
	due_ret = bpf_xdp_round_due();
	return XDP_CONSUME;
}

/* The round: a turn for every request that is parked when it begins. */
SEC("xdp.round")
int round_entry(struct xdp_md *ctx)
{
	__u32 i;

	rounds++;
	bpf_for(i, 0, NR_SLOTS) {
		struct bpf_coro_xdp *coro;
		struct slot *s;
		__u32 idx = i;

		s = bpf_map_lookup_elem(&slots, &idx);
		if (!s)
			break;
		coro = bpf_kptr_xchg(&s->xdp, NULL);
		if (coro)
			coro_resume(coro);
	}
	return 0;
}

/* Ask for the round, and say what the kernel answered */
SEC("xdp")
int round_ask(struct xdp_md *ctx)
{
	due_ret = bpf_xdp_round_due();
	return XDP_PASS;
}

/* The polls of the server's device, "rdsrv" */
SEC("tp_btf/napi_poll")
int BPF_PROG(round_polls, struct napi_struct *napi, int work, int budget)
{
	const char *name = napi->dev ? napi->dev->name : NULL;

	if (name && name[0] == 'r' && name[1] == 'd' && name[2] == 's' && name[3] == 'r' &&
	    name[4] == 'v' && !name[5])
		polls++;
	return 0;
}

/* The other end of the pair: a program there has the device take XDP frames. */
SEC("xdp")
int round_pass(struct xdp_md *ctx)
{
	return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
