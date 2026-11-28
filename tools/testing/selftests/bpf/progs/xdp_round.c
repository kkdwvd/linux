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
 * server's device, and those of the backlog of the CPU of the rounds, and the
 * round counts how often it began while a NAPI was on that CPU's poll list. A
 * datagram that starts with 's' is a short request, counted and dropped where
 * it arrives, with how many turns the long ones had then. One that starts
 * with 'n' is held in its poll until the long request has had more turns than
 * follow one another at once, and dropped: the server's NAPI is another CPU's
 * for that long. The CPU of the rounds does not hold one that it polls itself.
 * See prog_tests/xdp_round.c.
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
/* more rounds than follow one another at once, NAPI_ROUND_AGAIN, in net/core/napi_bpf.c */
#define ROUND_AGAIN	64
/* the work that a held datagram waits for those turns, at most */
#define NOISE_SPINS	8192

extern void *bpf_coro_frame_alloc(__u64 size, void *ctx) __ksym;
extern void bpf_coro_frame_free(void *frame) __ksym;
extern int bpf_xdp_round_due(void) __ksym;
extern struct softnet_data softnet_data __ksym;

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
/*
 * The CPU of the last turn. The datagrams that another CPU held in their poll, and those that
 * saw the long request have its turns meanwhile, more than follow one another at once; and the
 * datagrams that the CPU of the turns polled itself.
 */
__u32 round_cpu = -1;
__u64 noise, noise_held, noise_here;
/*
 * The polls of that CPU's backlog, and those that found a packet; the most turns between two
 * polls of the server's device.
 */
__u64 backlog_polls, backlog_work, polled_at, poll_gap;
/*
 * The rounds that began, one behind the other with no poll between them, while a NAPI was on
 * the poll list of their CPU: the most of them.
 */
__u64 over, over_most;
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
 * datagram for the port, 2 for one whose payload starts with 's', 3 for one with 'n', 0 for the
 * rest.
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
	if (*payload == 'n')
		return 3;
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
	round_cpu = bpf_get_smp_processor_id();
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
	__u64 *f, at;
	__u32 idx;

	switch (turn_around(ctx)) {
	case 0:
		return XDP_PASS;
	case 2:
		short_at = resumed;
		shorts++;
		return XDP_DROP;
	case 3:
		/* no turn passes behind a poll of the CPU that has the turns */
		if (bpf_get_smp_processor_id() == round_cpu) {
			noise_here++;
			return XDP_DROP;
		}
		noise++;
		/*
		 * The NAPI is this CPU's, in its poll, until the long request has had more turns
		 * than follow one another at once: a run of rounds ends on their CPU meanwhile,
		 * whatever the time that the turns take there.
		 */
		at = resumed;
		bpf_for(idx, 0, NOISE_SPINS) {
			if (*(volatile __u64 *)&resumed - at > ROUND_AGAIN) {
				noise_held++;
				break;
			}
			spun += work();
		}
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
	struct softnet_data *sd = bpf_this_cpu_ptr(&softnet_data);
	__u32 i;

	rounds++;
	/* what the kernel looks at between two rounds: a NAPI that softirq has to poll here */
	if (sd->poll_list.next != &sd->poll_list) {
		if (++over > over_most)
			over_most = over;
	} else {
		over = 0;
	}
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

/*
 * The polls of the server's device, "rdsrv", with the turns since the one before; and those of
 * the backlog of the CPU of the rounds. A poll on that CPU ends a row of rounds.
 */
SEC("tp_btf/napi_poll")
int BPF_PROG(round_polls, struct napi_struct *napi, int work, int budget)
{
	const char *name = napi->dev ? napi->dev->name : NULL;

	if (bpf_get_smp_processor_id() == round_cpu) {
		over = 0;
		if (!name) {
			backlog_polls++;
			if (work)
				backlog_work++;
		}
	}
	if (name && name[0] == 'r' && name[1] == 'd' && name[2] == 's' && name[3] == 'r' &&
	    name[4] == 'v' && !name[5]) {
		if (resumed - polled_at > poll_gap)
			poll_gap = resumed - polled_at;
		polled_at = resumed;
		polls++;
	}
	return 0;
}

/* The other end of the pair: a program there has the device take XDP frames. */
SEC("xdp")
int round_pass(struct xdp_md *ctx)
{
	return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
