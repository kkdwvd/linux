// SPDX-License-Identifier: GPL-2.0
/*
 * Extensions on the path "rx", on the NAPI of bpf_testmod, whose poll receives packets as a
 * driver has them, see progs/rx_ext.c and net/core/napi_graph.h. Every packet passes the
 * entry, which suspends it into the queue "gro". The kernel resumes the continuation behind
 * GRO, and the continuation delivers the packet. What the stack gets is what it gets with no
 * extension, packet by packet and list by list. The kernel goes its own way where a head
 * lends no frame, where code is unwound, and where the extension goes with frames suspended
 * in packets. Programs that leave the graph are not loaded, see progs/rx_ext_fail.c.
 */
#include <net/if.h>
#include <test_progs.h>
#include "cap_helpers.h"
#include <linux/perf_event.h>
#include <sys/syscall.h>
#include "../progs/rx_ext.h"
#include "rx_ext.skel.h"
#include "rx_ext_fail.skel.h"
#include "napi_ext_null.skel.h"

/* Mirrors the @op of bpf_kfunc_napi_test_ctl() in test_kmods/bpf_testmod.c and what it receives */
#define NAPI_TEST_RX 9
enum { RX_UDP, RX_FLOW, RX_FLOWS, RX_PUSH, RX_SMALL, RX_CLONE, RX_FEW };
#define RX(kind, n) (NAPI_TEST_RX | (kind) << 8 | (n) << 16)
#define RX_HALF (1U << 31)

#define POLLS 4

struct test_args {
	__u32 arg;
	__u32 pad;
	__u64 ret;
};

static __u64 run_drv(struct bpf_program *prog, __u32 arg, int *retval)
{
	struct test_args args = { .arg = arg };
	LIBBPF_OPTS(bpf_test_run_opts, opts,
		.ctx_in = &args,
		.ctx_size_in = sizeof(args),
	);

	if (!ASSERT_OK(bpf_prog_test_run_opts(bpf_program__fd(prog), &opts), bpf_program__name(prog)))
		return 0;
	if (retval)
		*retval = opts.retval;
	return args.ret;
}

static struct napi_ext_null *drv;
static struct rx_ext *ext;
static struct bpf_link *ext_link;
/* which of the extensions of the object: the one that counts, unless a test says otherwise */
static struct bpf_map *ext_map;

static bool attach(void)
{
	ext_link = bpf_map__attach_struct_ops(ext_map ?: ext->maps.rx_ext);
	return ASSERT_OK_PTR(ext_link, "attach_struct_ops");
}

static void detach(void)
{
	bpf_link__destroy(ext_link);
	ext_link = NULL;
}

/* @polls polls that receive @n packets of @kind each. Returns the ns that they took. */
static __u64 receive(__u32 kind, __u32 n, __u32 polls)
{
	__u64 ns;

	run_drv(drv->progs.test_ctl, RX(kind, n), NULL);
	ns = run_drv(drv->progs.test_run, polls, NULL);
	run_drv(drv->progs.test_ctl, RX(0, 0), NULL);
	return ns;
}

static void forget(void)
{
	memset(ext->bss->seen, 0, sizeof(ext->bss->seen));
	ext->bss->nr_seen = 0;
	ext->bss->nr_lists = 0;
	ext->bss->arrived = 0;
	ext->bss->suspended = 0;
	ext->bss->resumed = 0;
	ext->bss->native = 0;
	ext->bss->no_frame = 0;
	ext->bss->merges = 0;
	ext->bss->state_sum = 0;
	ext->bss->steered = 0;
	ext->bss->not_steered = 0;
	ext->bss->resteered = 0;
	ext->bss->delivered = 0;
	ext->bss->on_cpu = 0;
	ext->bss->state_kept = 0;
	ext->bss->completed = 0;
}

static struct rx_seen kernel_saw[RX_SEEN];
static __u64 kernel_nr, kernel_lists;

/* What the stack gets of these packets with no extension */
static void kernel(__u32 kind, __u32 n)
{
	if (ext_link)
		detach();
	forget();
	receive(kind, n, POLLS);
	kernel_nr = ext->bss->nr_seen;
	kernel_lists = ext->bss->nr_lists;
	memcpy(kernel_saw, ext->bss->seen, sizeof(kernel_saw));
	ASSERT_GT(kernel_nr, 0, "packets, kernel");
	ASSERT_EQ(ext->bss->arrived, 0, "arrived, kernel");
}

/* And with the extension in @mode: the same, packet by packet and list by list */
static bool same(const char *what, int mode, __u32 kind, __u32 n)
{
	__u64 i;

	kernel(kind, n);
	ext->bss->mode = mode;
	if (!attach())
		return false;
	forget();
	receive(kind, n, POLLS);
	ASSERT_EQ(ext->bss->arrived, POLLS * n, what);
	ASSERT_EQ(ext->bss->nr_seen, kernel_nr, what);
	ASSERT_EQ(ext->bss->nr_lists, kernel_lists, what);
	for (i = 0; i < kernel_nr && i < RX_SEEN; i++) {
		if (!memcmp(&ext->bss->seen[i], &kernel_saw[i], sizeof(kernel_saw[i])))
			continue;
		PRINT_FAIL("%s: packet %llu: len %u segs %u size %u hash %x summed %u list %u, the kernel's: len %u segs %u size %u hash %x summed %u list %u\n",
			   what, i, ext->bss->seen[i].len, ext->bss->seen[i].gso_segs,
			   ext->bss->seen[i].gso_size, ext->bss->seen[i].hash,
			   ext->bss->seen[i].ip_summed, ext->bss->seen[i].list,
			   kernel_saw[i].len, kernel_saw[i].gso_segs, kernel_saw[i].gso_size,
			   kernel_saw[i].hash, kernel_saw[i].ip_summed, kernel_saw[i].list);
		return false;
	}
	return true;
}

/*
 * The null path: GRO, and the delivery behind it. Every packet is suspended into the queue
 * "gro", and @resumed come out of it: those that GRO held, and those that it had no use for.
 */
static void path(const char *what, __u32 kind, __u32 n, __u64 resumed)
{
	if (!same(what, MODE_GRO, kind, n))
		return;
	ASSERT_EQ(ext->bss->suspended, POLLS * n, what);
	ASSERT_EQ(ext->bss->resumed, resumed, what);
	ASSERT_EQ(ext->bss->no_frame, 0, what);
	ASSERT_EQ(ext->bss->frame_off, 0, what);
	/* GRO did something: fewer packets than came, where it merged any */
	if (resumed < POLLS * n)
		ASSERT_LT(ext->bss->nr_seen, POLLS * n, what);
}

/* The segments in the packets that the stack got */
static __u64 segments(void)
{
	__u64 i, segs = 0;

	for (i = 0; i < ext->bss->nr_seen && i < RX_SEEN; i++)
		segs += ext->bss->seen[i].gso_segs ?: 1;
	return segs;
}

/*
 * The extension with state: what it keeps per packet is combined where GRO merges two, and
 * what comes out of GRO is what arrived. The stack gets what it gets with none.
 */
static void state(const char *what, __u32 kind, __u32 n)
{
	ext_map = ext->maps.rx_state;
	if (same(what, MODE_GRO, kind, n)) {
		ASSERT_EQ(ext->bss->state_sum, POLLS * n, what);
		ASSERT_EQ(ext->bss->merges, POLLS * n - ext->bss->resumed, what);
		ASSERT_EQ(ext->bss->no_frame, 0, what);
	}
	if (ext_link)
		detach();
	ext_map = NULL;
}

/*
 * And with the packets of @mask, of every eight, left to the kernel with no frame. @resumed
 * come out of GRO with a frame, with @sum segments in their state, after @merges merges.
 */
static void mixed(const char *what, __u32 mask, __u32 kind, __u32 n, __u64 resumed, __u64 merges,
		  __u64 sum)
{
	ext_map = ext->maps.rx_mixed;
	ext->bss->native_mask = mask;
	if (same(what, MODE_GRO, kind, n)) {
		ASSERT_EQ(ext->bss->resumed, resumed, what);
		ASSERT_EQ(ext->bss->merges, merges, what);
		ASSERT_EQ(ext->bss->state_sum, sum, what);
		ASSERT_EQ(ext->bss->no_frame, 0, what);
	}
	if (ext_link)
		detach();
	ext_map = NULL;
}

static bool wait_seen(__u64 want, const char *what)
{
	int i;

	for (i = 0; i < 3000 && ext->bss->nr_seen < want; i++)
		usleep(1000);
	return ASSERT_EQ(ext->bss->nr_seen, want, what);
}

static bool wait_segments(__u64 want, const char *what)
{
	int i;

	for (i = 0; i < 3000 && segments() < want; i++)
		usleep(1000);
	return ASSERT_EQ(segments(), want, what);
}

/*
 * The extension that steers: what comes out of GRO goes to the backlog of @cpu and on to the
 * stack from there, in a continuation that runs on that CPU. What the backlog does not take
 * is delivered where it is. @out packets come out of GRO, with all the segments that
 * arrived. @all: every one of them is steered.
 */
static void steer(const char *what, __u32 cpu, __u32 kind, __u32 n, __u64 out, bool all)
{
	ext_map = ext->maps.rx_steer;
	ext->bss->steer_cpu = cpu;
	if (!attach())
		goto out;
	forget();
	receive(kind, n, POLLS);
	if (!wait_seen(out, what))
		goto out;
	ASSERT_EQ(segments(), POLLS * n, what);
	ASSERT_EQ(ext->bss->arrived, POLLS * n, what);
	ASSERT_EQ(ext->bss->resumed, out, what);
	ASSERT_EQ(ext->bss->steered + ext->bss->not_steered, out, what);
	ASSERT_EQ(ext->bss->delivered, ext->bss->steered, what);
	ASSERT_EQ(ext->bss->on_cpu, ext->bss->steered, what);
	ASSERT_EQ(ext->bss->state_kept, ext->bss->steered, what);
	ASSERT_EQ(ext->bss->no_frame, 0, what);
	/* the frames have a destroy function, and nothing called it */
	ASSERT_EQ(ext->bss->destroyed, 0, what);
	if (all)
		ASSERT_EQ(ext->bss->steered, out, what);
out:
	if (ext_link)
		detach();
	ext_map = NULL;
}

/*
 * The same before GRO, from "arrived": every packet goes to the backlog of @cpu by itself.
 * And from there to the backlog of @next, if that is a CPU. @all: every backlog takes every
 * packet. A packet that the first backlog declines goes to GRO, and is steered behind it.
 */
static void steer_first(const char *what, __u32 cpu, int next, __u32 kind, __u32 n, bool all)
{
	ext_map = ext->maps.rx_steer;
	ext->bss->steer_cpu = cpu;
	ext->bss->steer_first = 1;
	ext->bss->steer_again = next >= 0;
	ext->bss->steer_next = next;
	if (!attach())
		goto out;
	forget();
	receive(kind, n, POLLS);
	if (!wait_segments(POLLS * n, what))
		goto out;
	ASSERT_EQ(ext->bss->arrived, POLLS * n, what);
	ASSERT_EQ(ext->bss->delivered, ext->bss->steered, what);
	ASSERT_EQ(ext->bss->on_cpu, ext->bss->steered, what);
	ASSERT_EQ(ext->bss->state_kept, ext->bss->steered, what);
	ASSERT_EQ(ext->bss->no_frame, 0, what);
	ASSERT_EQ(ext->bss->destroyed, 0, what);
	if (all) {
		ASSERT_EQ(ext->bss->steered, POLLS * n, what);
		ASSERT_EQ(ext->bss->nr_seen, POLLS * n, what);
		ASSERT_EQ(ext->bss->suspended, 0, what);
		ASSERT_EQ(ext->bss->resteered, next >= 0 ? POLLS * n : 0, what);
	}
out:
	if (ext_link)
		detach();
	ext->bss->steer_first = 0;
	ext->bss->steer_again = 0;
	ext_map = NULL;
}

static void set_ifindex(int ifindex)
{
	ext->struct_ops.rx_ext->ifindex = ifindex;
	ext->struct_ops.rx_null->ifindex = ifindex;
	ext->struct_ops.rx_entry->ifindex = ifindex;
	ext->struct_ops.rx_state->ifindex = ifindex;
	ext->struct_ops.rx_mixed->ifindex = ifindex;
	ext->struct_ops.rx_steer->ifindex = ifindex;
	ext->struct_ops.rx_behind->ifindex = ifindex;
	ext->struct_ops.rx_complete->ifindex = ifindex;
	ext->struct_ops.rx_both->ifindex = ifindex;
	ext->struct_ops.rx_behind_merge->ifindex = ifindex;
}

/*
 * The extension that enters behind GRO. The kernel runs GRO with no call of the extension,
 * and calls complete() with each of the @out packets that come out of it: a segment that is
 * merged starts no invocation. The stack gets what it gets with no extension, packet by
 * packet and list by list.
 */
static void behind(const char *what, __u32 kind, __u32 n, __u64 out)
{
	kernel(kind, n);
	ext_map = ext->maps.rx_behind;
	ext->bss->behind_steers = 0;
	if (!attach())
		goto out;
	forget();
	receive(kind, n, POLLS);
	ASSERT_EQ(ext->bss->completed, out, what);
	ASSERT_EQ(ext->bss->arrived, 0, what);
	ASSERT_EQ(ext->bss->nr_seen, kernel_nr, what);
	ASSERT_EQ(ext->bss->nr_lists, kernel_lists, what);
	ASSERT_OK(memcmp(ext->bss->seen, kernel_saw, sizeof(kernel_saw)), what);
out:
	if (ext_link)
		detach();
	ext_map = NULL;
}

/*
 * And it steers what comes out of GRO: complete() takes the frame there, and the
 * continuation delivers on @cpu. @all: the backlog takes every packet.
 */
static void behind_steer(const char *what, __u32 cpu, __u32 kind, __u32 n, __u64 out, bool all)
{
	ext_map = ext->maps.rx_behind;
	ext->bss->behind_steers = 1;
	ext->bss->steer_cpu = cpu;
	if (!attach())
		goto out;
	forget();
	receive(kind, n, POLLS);
	if (!wait_seen(out, what))
		goto out;
	ASSERT_EQ(segments(), POLLS * n, what);
	ASSERT_EQ(ext->bss->completed, out, what);
	ASSERT_EQ(ext->bss->steered + ext->bss->not_steered, out, what);
	ASSERT_EQ(ext->bss->delivered, ext->bss->steered, what);
	ASSERT_EQ(ext->bss->on_cpu, ext->bss->steered, what);
	ASSERT_EQ(ext->bss->no_frame, 0, what);
	if (all)
		ASSERT_EQ(ext->bss->steered, out, what);
out:
	if (ext_link)
		detach();
	ext->bss->behind_steers = 0;
	ext_map = NULL;
}

static void test_path(void)
{
	LIBBPF_OPTS(bpf_tc_hook, hook, .attach_point = BPF_TC_INGRESS);
	LIBBPF_OPTS(bpf_tc_opts, tc, .handle = 1, .priority = 1);
	__u64 resumed;
	int ifindex = 0;

	drv = napi_ext_null__open_and_load();
	ext = rx_ext__open();
	if (!ASSERT_OK_PTR(drv, "napi_ext_null__open_and_load") || !ASSERT_OK_PTR(ext, "rx_ext__open"))
		goto out;
	run_drv(drv->progs.test_dev, 1, &ifindex);
	if (!ASSERT_GT(ifindex, 0, "ifindex"))
		goto out;
	set_ifindex(ifindex);
	ext->bss->ifindex = ifindex;
	if (!ASSERT_OK(rx_ext__load(ext), "rx_ext__load"))
		goto out;
	/* the observers: where a list goes up, and what is in it */
	ext->links.list = bpf_program__attach(ext->progs.list);
	if (!ASSERT_OK_PTR(ext->links.list, "attach list"))
		goto out;
	hook.ifindex = ifindex;
	tc.prog_fd = bpf_program__fd(ext->progs.ingress);
	if (!ASSERT_OK(bpf_tc_hook_create(&hook), "tc hook") ||
	    !ASSERT_OK(bpf_tc_attach(&hook, &tc), "tc attach"))
		goto out;
	SYS(out, "ip link set dev napitest0 up");

	/* GRO has no use for a datagram: the continuation is resumed at once */
	path("a datagram", RX_UDP, 1, POLLS);
	path("datagrams", RX_UDP, 8, POLLS * 8);
	path("datagrams, more than a batch", RX_UDP, 20, POLLS * 20);
	/* the first segment of a flow is held and the others are merged into it: one comes out */
	path("a flow", RX_FLOW, 8, POLLS);
	/* the last one ends the run: the flush is where GRO merges that one */
	path("a flow, pushed", RX_PUSH, 8, POLLS);
	/* each held for itself, and flushed where the poll completes */
	path("flows", RX_FLOWS, 16, POLLS * 16);
	/* four packets of five segments each: the batch is full by segments, not by packets */
	path("four flows", RX_FEW, 20, POLLS * 4);
	/* more than GRO holds: the oldest of a bucket is flushed where the next one is held */
	path("flows, more than GRO holds", RX_FLOWS, 80, POLLS * 80);

	/* a head with no room below the packet, or one that a clone shares, lends no frame */
	if (same("small heads", MODE_GRO, RX_SMALL, 8))
		ASSERT_EQ(ext->bss->no_frame, POLLS * 8, "no frame, small heads");
	if (same("cloned heads", MODE_GRO, RX_CLONE, 8))
		ASSERT_EQ(ext->bss->no_frame, POLLS * 8, "no frame, cloned heads");

	/* the kernel's own path with no frame */
	if (same("native", MODE_NATIVE, RX_FLOW, 8))
		ASSERT_EQ(ext->bss->native, POLLS * 8, "native");
	/* and behind GRO, from the continuation */
	if (same("native behind GRO", MODE_HANDS_BACK, RX_FEW, 20))
		ASSERT_EQ(ext->bss->resumed, POLLS * 4, "resumed, native behind GRO");
	/* the kernel unwinds a continuation, and an entry with the frame in hand */
	if (same("continuation unwound", MODE_DIVES, RX_FLOWS, 16))
		ASSERT_EQ(ext->bss->resumed, POLLS * 16, "resumed, unwound");
	if (same("continuation unwound, datagrams", MODE_DIVES, RX_UDP, 8))
		ASSERT_EQ(ext->bss->resumed, POLLS * 8, "resumed, unwound, datagrams");
	/* a continuation with a loop that has a time slice, which the resumption sets up */
	ext->bss->looped = 0;
	if (same("continuation loops", MODE_LOOPS, RX_FLOWS, 16))
		ASSERT_EQ(ext->bss->looped, POLLS * 16 * 16, "looped");
	if (same("entry unwound", MODE_ENTRY_DIVES, RX_FLOW, 8)) {
		ASSERT_EQ(ext->bss->suspended, 0, "suspended, entry unwound");
		ASSERT_GT(ext->bss->frames, 0, "frames of the recursion");
	}
	detach();

	/* what an extension keeps per packet goes through merge() */
	state("state, datagrams", RX_UDP, 8);
	state("state, a flow", RX_FLOW, 8);
	state("state, a flow, pushed", RX_PUSH, 8);
	state("state, four flows", RX_FEW, 20);
	state("state, flows", RX_FLOWS, 80);
	ASSERT_GT(ext->bss->resumed, 0, "resumed, state");
	/* every other packet of a flow has no frame: its state is 0 to merge() */
	mixed("mixed, a flow", 0xaa, RX_FLOW, 8, POLLS, POLLS * 7, POLLS * 8);
	/* the packet that GRO holds has none: the others have no state to merge into */
	mixed("mixed, a flow held with no frame", 0x01, RX_FLOW, 8, 0, 0, 0);
	/* each held for itself, half of them for the kernel */
	mixed("mixed, flows", 0xaa, RX_FLOWS, 16, POLLS * 8, 0, POLLS * 8);
	/* and where GRO chains the packets that it merges, in place of their data */
	SYS(out, "ethtool -K napitest0 rx-gro-list on");
	ext_map = NULL;
	path("a flow, chained", RX_FLOW, 8, POLLS);
	detach();
	state("state, a flow, chained", RX_FLOW, 8);
	SYS(out, "ethtool -K napitest0 rx-gro-list off");

	/* to another CPU's backlog behind GRO, as RPS has it, and to this one's */
	steer("steered, datagrams", 2, RX_UDP, 8, POLLS * 8, true);
	steer("steered, a flow", 2, RX_FLOW, 8, POLLS, true);
	steer("steered, flows", 1, RX_FLOWS, 16, POLLS * 16, true);
	steer("steered, to every CPU in turn", 0, RX_FEW, 20, POLLS * 4, true);
	steer("steered, to every CPU in turn", 3, RX_FEW, 20, POLLS * 4, true);
	/* a CPU that is not there takes nothing: delivered where they are */
	steer("steered nowhere", 4096, RX_FLOWS, 16, POLLS * 16, false);
	ASSERT_EQ(ext->bss->steered, 0, "steered nowhere");
	/* before GRO, and on from one backlog to the next */
	steer_first("steered first", 2, -1, RX_FLOW, 8, true);
	steer_first("steered first, datagrams", 1, -1, RX_UDP, 8, true);
	steer_first("steered first, and again", 2, 3, RX_FLOW, 8, true);
	steer_first("steered first, and again to the same", 1, 1, RX_FLOWS, 16, true);
	/* a CPU that is not there: GRO has the packets as if nothing had asked */
	steer_first("steered first, nowhere", 4096, -1, RX_FLOW, 8, false);
	ASSERT_EQ(ext->bss->steered, 0, "steered first, nowhere");
	ASSERT_EQ(ext->bss->nr_seen, POLLS, "merged, steered first, nowhere");
	/* nor does a backlog that is full take a packet: the rest goes on, and nothing is lost */
	SYS(out, "sysctl -qw net.core.netdev_max_backlog=1");
	steer("steered, a full backlog", 2, RX_UDP, 60, POLLS * 60, false);
	ASSERT_GT(ext->bss->not_steered, 0, "not steered, a full backlog");
	ASSERT_GT(ext->bss->steered, 0, "steered, a full backlog");
	/* the queue declines before GRO: the packet is GRO's as it was */
	steer_first("steered first, a full backlog", 2, -1, RX_FLOW, 60, false);
	ASSERT_GT(ext->bss->not_steered, 0, "not steered first, a full backlog");
	ASSERT_GT(ext->bss->steered, 0, "steered first, a full backlog");
	ASSERT_GT(ext->bss->suspended, 0, "to GRO, a full backlog");
	ASSERT_LT(ext->bss->nr_seen, POLLS * 60, "merged, a full backlog");
	SYS(out, "sysctl -qw net.core.netdev_max_backlog=1000");

	/* the entry behind GRO: one invocation for each packet that comes out of GRO */
	behind("behind GRO, datagrams", RX_UDP, 8, POLLS * 8);
	behind("behind GRO, a flow", RX_FLOW, 8, POLLS);
	behind("behind GRO, a flow, pushed", RX_PUSH, 8, POLLS);
	behind("behind GRO, flows", RX_FLOWS, 16, POLLS * 16);
	behind("behind GRO, four flows", RX_FEW, 20, POLLS * 4);
	behind("behind GRO, more than GRO holds", RX_FLOWS, 80, POLLS * 80);
	behind_steer("behind GRO, steered", 1, RX_FLOW, 8, POLLS, true);
	behind_steer("behind GRO, datagrams steered", 1, RX_UDP, 8, POLLS * 8, true);
	behind_steer("behind GRO, steered nowhere", 4096, RX_FLOW, 8, POLLS, false);
	ASSERT_EQ(ext->bss->steered, 0, "behind GRO, steered nowhere");
	/* an extension has one of the two entries, and merge() goes with arrive() */
	ASSERT_ERR_PTR(bpf_map__attach_struct_ops(ext->maps.rx_both), "attach both entries");
	ASSERT_ERR_PTR(bpf_map__attach_struct_ops(ext->maps.rx_behind_merge),
		       "attach merge() behind GRO");

	/* past GRO: every segment goes up by itself */
	ext->bss->mode = MODE_PAST_GRO;
	if (!attach())
		goto out;
	forget();
	receive(RX_FLOW, 8, POLLS);
	ASSERT_EQ(ext->bss->nr_seen, POLLS * 8, "packets past GRO");
	ASSERT_EQ(segments(), POLLS * 8, "segments past GRO");
	ext->bss->mode = MODE_GRO;

	/*
	 * The extension goes with frames suspended in packets that GRO holds: the timer of
	 * GRO flushes them, and nothing is resumed.
	 */
	SYS(out, "echo 300000000 > /sys/class/net/napitest0/gro_flush_timeout");
	forget();
	receive(RX_FLOWS, 8, 1);
	ASSERT_EQ(ext->bss->suspended, 8, "held for the timer");
	resumed = ext->bss->resumed;
	detach();
	wait_seen(8, "flushed after the detach");
	ASSERT_EQ(ext->bss->resumed, resumed, "resumed after the detach");

	/* nor by the next extension, which holds packets beside them */
	if (!attach())
		goto out;
	forget();
	receive(RX_FLOWS, 8, 1);
	resumed = ext->bss->resumed;
	detach();
	if (!attach())
		goto out;
	run_drv(drv->progs.test_ctl, RX(RX_FLOWS, 8) | RX_HALF, NULL);
	run_drv(drv->progs.test_run, 1, NULL);
	run_drv(drv->progs.test_ctl, RX(0, 0), NULL);
	ASSERT_EQ(ext->bss->suspended, 16, "held for the timer, two extensions");
	wait_seen(16, "flushed, two extensions");
	ASSERT_LE(ext->bss->resumed, resumed + 8, "resumed, of the second extension only");
	ASSERT_GT(ext->bss->resumed, resumed, "resumed, of the second extension");
	SYS(out, "echo 0 > /sys/class/net/napitest0/gro_flush_timeout");

	/* the device goes with the extension on it and packets held */
	SYS(out, "echo 300000000 > /sys/class/net/napitest0/gro_flush_timeout");
	receive(RX_FLOWS, 8, 1);
	run_drv(drv->progs.test_dev, 0, NULL);
out:
	if (ext_link)
		detach();
	if (drv)
		run_drv(drv->progs.test_dev, 0, NULL);
	rx_ext__destroy(ext);
	ext = NULL;
	napi_ext_null__destroy(drv);
	drv = NULL;
}

#define MAX_CPUS 64
static int insn_fds[MAX_CPUS], nr_insn_fds;

/* Instructions on every CPU. -1 without a counter. */
static void insns_open(void)
{
	struct perf_event_attr attr = {
		.type = PERF_TYPE_HARDWARE,
		.size = sizeof(attr),
		.config = PERF_COUNT_HW_INSTRUCTIONS,
	};
	int cpu, nr = libbpf_num_possible_cpus();

	for (cpu = 0; cpu < nr && cpu < MAX_CPUS; cpu++) {
		insn_fds[cpu] = syscall(SYS_perf_event_open, &attr, -1, cpu, -1, 0);
		if (insn_fds[cpu] < 0)
			break;
	}
	nr_insn_fds = cpu;
}

static long long insns_read(void)
{
	long long sum = 0, val;
	int i;

	if (!nr_insn_fds)
		return -1;
	for (i = 0; i < nr_insn_fds; i++)
		if (read(insn_fds[i], &val, sizeof(val)) == sizeof(val))
			sum += val;
	return sum;
}

/* @packets packets of @kind, @n a poll: what one costs, the driver's part and the stack's too */
static void cost(const char *who, const char *what, __u32 kind, __u32 n, __u32 packets)
{
	__u32 polls = packets / n + 1;
	long long insns;
	__u64 ns;

	receive(kind, n, polls / 10 + 1);
	insns = insns_read();
	ns = receive(kind, n, polls);
	insns = insns < 0 ? -1 : insns_read() - insns;
	if (!ASSERT_GT(ns, 0, what))
		return;
	if (insns < 0)
		fprintf(stderr, "rx_ext cost: %-9s %-22s %2u a poll %7.1f ns a packet\n",
			who, what, n, (double)ns / polls / n);
	else
		fprintf(stderr, "rx_ext cost: %-9s %-22s %2u a poll %7.1f ns %7.1f insns a packet\n",
			who, what, n, (double)ns / polls / n, (double)insns / polls / n);
}

/*
 * A packet's way from the driver's hand to where the stack drops it, natively, through the
 * null extension, and through one whose entry leaves every packet to the kernel: a packet
 * that GRO has no use for, one that it holds and flushes, and segments that it merges, at
 * several packets a poll. The null extension suspends every packet into the queue "gro", so
 * the kernel resumes a continuation also for a packet that GRO has no use for. The rows
 * "not held" say what that costs. The rows "behind" are the null extension whose entry is
 * complete(): the kernel runs GRO, and calls the extension for what comes out of it, so a
 * segment that is merged pays for no extension. NAPI_EXT_ROUNDS packets make it a
 * measurement, of which a default kernel is no place: the numbers that count are those of a
 * bench kernel.
 */
static void test_cost(void)
{
	static const struct {
		const char *what;
		__u32 kind, n;
	} rows[] = {
		{ "not held", RX_UDP, 1 }, { "not held", RX_UDP, 8 }, { "not held", RX_UDP, 60 },
		{ "held", RX_FLOWS, 1 }, { "held", RX_FLOWS, 8 }, { "held", RX_FLOWS, 60 },
		{ "one held, others merged", RX_FLOW, 8 }, { "one held, others merged", RX_FLOW, 60 },
	};
	__u32 packets = getenv("NAPI_EXT_ROUNDS") ? atoi(getenv("NAPI_EXT_ROUNDS")) : 2000;
	static const char * const who[] = { "native", "null", "entry", "behind" };
	struct bpf_map *maps[4] = {};
	int ifindex = 0, i, w;

	drv = napi_ext_null__open_and_load();
	ext = rx_ext__open();
	if (!ASSERT_OK_PTR(drv, "napi_ext_null__open_and_load") || !ASSERT_OK_PTR(ext, "rx_ext__open"))
		goto out;
	run_drv(drv->progs.test_dev, 1, &ifindex);
	if (!ASSERT_GT(ifindex, 0, "ifindex"))
		goto out;
	set_ifindex(ifindex);
	/* no observer: nothing but the path */
	if (!ASSERT_OK(rx_ext__load(ext), "rx_ext__load"))
		goto out;
	maps[1] = ext->maps.rx_null;
	maps[2] = ext->maps.rx_entry;
	maps[3] = ext->maps.rx_complete;
	SYS(out, "ip link set dev napitest0 up");
	insns_open();
	for (i = 0; i < ARRAY_SIZE(rows); i++) {
		for (w = 0; w < ARRAY_SIZE(who); w++) {
			if (maps[w]) {
				ext_link = bpf_map__attach_struct_ops(maps[w]);
				if (!ASSERT_OK_PTR(ext_link, who[w]))
					goto out;
			}
			cost(who[w], rows[i].what, rows[i].kind, rows[i].n, packets);
			if (maps[w])
				detach();
		}
	}
out:
	while (nr_insn_fds)
		close(insn_fds[--nr_insn_fds]);
	if (ext_link)
		detach();
	if (drv)
		run_drv(drv->progs.test_dev, 0, NULL);
	rx_ext__destroy(ext);
	ext = NULL;
	napi_ext_null__destroy(drv);
	drv = NULL;
}

/*
 * The path "rx" states CAP_NET_ADMIN, see net/core/napi_graph.h. A loader without the
 * capability gets no entry of the path loaded, and the verifier says which path asks. The
 * other subtests load the entries with the capability.
 */
static void test_capability(void)
{
	static char log[16 * 1024];
	struct rx_ext *obj = rx_ext__open();
	struct bpf_program *prog;
	__u64 caps = 0;
	int err;

	if (!ASSERT_OK_PTR(obj, "rx_ext__open"))
		return;
	bpf_object__for_each_program(prog, obj->obj)
		bpf_program__set_log_buf(prog, log, sizeof(log));
	if (ASSERT_OK(cap_disable_effective(1ULL << CAP_NET_ADMIN, &caps), "drop CAP_NET_ADMIN")) {
		err = rx_ext__load(obj);
		ASSERT_OK(cap_enable_effective(caps, NULL), "restore CAP_NET_ADMIN");
		ASSERT_EQ(err, -EPERM, "the entries, no CAP_NET_ADMIN");
		ASSERT_HAS_SUBSTR(log,
				  "the program is an entry of path rx, which needs capability 12",
				  "log of an entry");
	}
	rx_ext__destroy(obj);
}

void test_rx_ext(void)
{
	/* the programs that the graph refuses, each as a subtest of its name */
	RUN_TESTS(rx_ext_fail);
	if (test__start_subtest("path"))
		test_path();
	if (test__start_subtest("cost"))
		test_cost();
	if (test__start_subtest("capability"))
		test_capability();
}
