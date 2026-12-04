// SPDX-License-Identifier: GPL-2.0
/*
 * An extension on the path "napi", on the receive NAPI of a veth device, see
 * progs/napi_ext.c and net/core/napi_graph.h. Every poll of the NAPI passes the entry. The
 * entry suspends the poll into the queue "softirq", and the kernel resumes the continuation
 * that polls. Or it ends the invocation and names the queue where the kernel polls natively:
 * softirq, or the BPF kthread that the NAPI is bound to. The kernel polls by itself where a
 * continuation hands the poll back, where a continuation or an entry is unwound, and where
 * it takes the NAPI back from a thread. Programs that leave the graph are not loaded, see
 * progs/napi_ext_fail.c. What a driver does with its NAPIs beside the poll is on the NAPI
 * of bpf_testmod.
 */
#define _GNU_SOURCE
#include <sched.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <test_progs.h>
#include "network_helpers.h"
#include "bpf_napi.skel.h"
#include "napi_ext.skel.h"
#include "napi_ext_fail.skel.h"
#include "napi_ext_null.skel.h"
#include <linux/perf_event.h>
#include <sys/syscall.h>
#include "../progs/napi_ext.h"

#define NS_SRC "napi_ext_src"
#define NS_DST "napi_ext_dst"
#define SRC_IP "10.98.0.1"
#define DST_IP "10.98.0.2"
#define PORT 7778

/* Mirror the kernel's enums in linux/netdevice.h. */
#define BPF_NAPI_POLL_F_BUSY 1
#define BPF_NAPI_OPS_F_INDIRECT 1
enum { BPF_NAPI_SCHEDULE, BPF_NAPI_REPOLL };
enum { BPF_NAPI_SOFTIRQ, BPF_NAPI_THREAD };

/* Mirrors the @op of bpf_kfunc_napi_test_ctl() in test_kmods/bpf_testmod.c. */
enum {
	NAPI_TEST_DEL,
	NAPI_TEST_ADD,
	NAPI_TEST_ADD_ZEROED,
	NAPI_TEST_MISS,
	NAPI_TEST_NO_MISS,
	NAPI_TEST_POLLS,
	NAPI_TEST_MORE,
	NAPI_TEST_TAIL,
	NAPI_TEST_OVERLAPS,
};

/* The polls beside the one that completes, in a row whose schedules are polled more than once */
#define MORE 16

/* Mirrors struct napi_args in progs/bpf_napi.c. */
struct napi_args {
	__u32 idx;
	__u32 napi_id;
	__u64 flags;
};

static int run_prog(struct bpf_program *prog, __u32 idx, __u32 id, __u64 flags)
{
	struct napi_args args = { .idx = idx, .napi_id = id, .flags = flags };
	LIBBPF_OPTS(bpf_test_run_opts, opts,
		.ctx_in = &args,
		.ctx_size_in = sizeof(args),
	);
	int err;

	err = bpf_prog_test_run_opts(bpf_program__fd(prog), &opts);
	if (!ASSERT_OK(err, bpf_program__name(prog)))
		return err;
	return (int)opts.retval;
}

static void set_rcvtimeo(int fd, int ms)
{
	struct timeval tv = { .tv_sec = ms / 1000, .tv_usec = (ms % 1000) * 1000 };

	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}

static int udp_socket(const char *ip, bool bind_it)
{
	struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(PORT) };
	int fd;

	inet_pton(AF_INET, ip, &addr.sin_addr);
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (!ASSERT_GE(fd, 0, "socket"))
		return -1;
	set_rcvtimeo(fd, 300);
	if (bind_it) {
		if (!ASSERT_OK(bind(fd, (struct sockaddr *)&addr, sizeof(addr)), "bind")) {
			close(fd);
			return -1;
		}
	} else if (!ASSERT_OK(connect(fd, (struct sockaddr *)&addr, sizeof(addr)), "connect")) {
		close(fd);
		return -1;
	}
	return fd;
}

/* Send one datagram; returns whether it arrived within the receive timeout. */
static bool ping(int tx, int rx)
{
	char buf[16] = "napi";

	if (!ASSERT_EQ(send(tx, buf, sizeof(buf), 0), sizeof(buf), "send"))
		return false;
	return recv(rx, buf, sizeof(buf), 0) == sizeof(buf);
}

static bool wait_ge(__u64 *counter, __u64 want, const char *what)
{
	int i;

	for (i = 0; i < 2000 && READ_ONCE(*counter) < want; i++)
		usleep(1000);
	return ASSERT_GE(READ_ONCE(*counter), want, what);
}

static struct napi_ext *ext;
static struct bpf_napi *pool;
static struct bpf_link *ext_link;
static int tx = -1, rx = -1;
static __u32 napi_id;

static bool attach(void)
{
	ext_link = bpf_map__attach_struct_ops(ext->maps.napi_ext);
	return ASSERT_OK_PTR(ext_link, "attach_struct_ops");
}

static void detach(void)
{
	bpf_link__destroy(ext_link);
	ext_link = NULL;
}

/* Softirq: every poll passes the entry and is resumed where net_rx_action() polls */
static void softirq(void)
{
	__u64 enqueued, resumed, polled, native, hardirq, placed, handed;
	int i;

	ext->bss->mode = MODE_ENQUEUE;
	ext->bss->where = BPF_NAPI_SOFTIRQ;
	enqueued = ext->bss->enqueued;
	if (!ASSERT_TRUE(ping(tx, rx), "ping, softirq"))
		return;
	ASSERT_GT(ext->bss->enqueued, enqueued, "enqueued");
	ASSERT_GT(ext->bss->entries[BPF_NAPI_SCHEDULE], 0, "entries, schedule");
	ASSERT_EQ(ext->bss->napi_id, napi_id, "napi_id");
	ASSERT_GT(ext->bss->frame_off, 0, "frame_off");
	ASSERT_EQ(ext->bss->no_frame, 0, "no_frame");
	/* each one that was suspended was resumed, and polled */
	wait_ge(&ext->bss->resumed, ext->bss->enqueued, "resumed");
	ASSERT_EQ(ext->bss->polled, ext->bss->resumed, "polled");
	/* each frame has a destroy function, and nothing calls it */
	ASSERT_EQ(ext->bss->softirq_destroyed, 0, "destroy functions that ran");

	/*
	 * the timer of interrupt deferral schedules the NAPI like an interrupt, in hard
	 * interrupt context, and passes the entry
	 */
	hardirq = ext->bss->hardirq;
	SYS_NOFAIL("ip netns exec " NS_DST " sh -c 'echo 2 > /sys/class/net/veth_dst/napi_defer_hard_irqs; echo 200000 > /sys/class/net/veth_dst/gro_flush_timeout'");
	for (i = 0; i < 5; i++)
		ASSERT_TRUE(ping(tx, rx), "ping, timer");
	wait_ge(&ext->bss->hardirq, hardirq + 1, "entries in hard interrupt context");
	SYS_NOFAIL("ip netns exec " NS_DST " sh -c 'echo 0 > /sys/class/net/veth_dst/napi_defer_hard_irqs; echo 0 > /sys/class/net/veth_dst/gro_flush_timeout'");
	usleep(50000);
	wait_ge(&ext->bss->resumed, ext->bss->enqueued, "resumed, timer");

	/* the kernel's own choice, with no frame */
	ext->bss->mode = MODE_NATIVE;
	usleep(50000);
	resumed = ext->bss->resumed;
	polled = ext->bss->polled;
	native = ext->bss->native;
	ASSERT_TRUE(ping(tx, rx), "ping, native");
	ASSERT_GT(ext->bss->native, native, "native");
	ASSERT_EQ(ext->bss->resumed, resumed, "resumed, native");
	ASSERT_EQ(ext->bss->polled, polled, "polled, native");

	/* softirq because the entry says so, with no frame: the kernel polls there */
	ext->bss->mode = MODE_AT;
	usleep(50000);
	resumed = ext->bss->resumed;
	placed = ext->bss->placed;
	ASSERT_TRUE(ping(tx, rx), "ping, placed in softirq");
	ASSERT_GT(ext->bss->placed, placed, "placed in softirq");
	ASSERT_EQ(ext->bss->resumed, resumed, "resumed, placed in softirq");

	/* the continuation hands the poll back at "due": the kernel calls the driver */
	ext->bss->mode = MODE_HANDS_BACK;
	usleep(50000);
	polled = ext->bss->polled;
	handed = ext->bss->handed;
	ASSERT_TRUE(ping(tx, rx), "ping, handed back");
	ASSERT_GT(ext->bss->handed, handed, "handed back");
	ASSERT_EQ(ext->bss->polled, polled, "polled, handed back");
	ASSERT_EQ(ext->bss->softirq_destroyed, 0, "destroy functions that ran, at the end");

	ext->bss->mode = MODE_ENQUEUE;
}

/* The kernel unwinds the continuation before its poll, and the entry with the frame in hand */
static void unwound(void)
{
	__u64 polled, enqueued;
	unsigned long frames;

	ext->bss->where = BPF_NAPI_SOFTIRQ;
	usleep(50000);
	ext->bss->mode = MODE_DIVES;
	polled = ext->bss->polled;
	frames = ext->bss->frames;
	ASSERT_TRUE(ping(tx, rx), "ping, continuation unwound");
	ASSERT_GT(ext->bss->frames, frames, "frames");
	ASSERT_EQ(ext->bss->polled, polled, "polled, continuation unwound");
	ext->bss->mode = MODE_ENTRY_DIVES;
	usleep(50000);
	enqueued = ext->bss->enqueued;
	frames = ext->bss->frames;
	ASSERT_TRUE(ping(tx, rx), "ping, entry unwound");
	ASSERT_GT(ext->bss->frames, frames, "frames, entry");
	ASSERT_EQ(ext->bss->enqueued, enqueued, "enqueued, entry unwound");
	ext->bss->mode = MODE_ENQUEUE;
	usleep(50000);
	ASSERT_TRUE(ping(tx, rx), "ping, after");
}

/*
 * The thread that the NAPI is bound to. A poll that the entry puts there is pending
 * natively: the thread runs it with bpf_napi_poll(), which resumes no code of the extension.
 */
static void thread(void)
{
	__u64 polls, resumed, placed, schedules, repolls;

	pool->bss->napi_id = napi_id;
	pool->bss->paused[0] = 0;
	if (!ASSERT_OK(run_prog(pool->progs.create_poller, 0, 0, 0), "create_poller") ||
	    !ASSERT_OK(run_prog(pool->progs.bind_napi, 0, napi_id, 0), "bind_napi"))
		return;

	/* bound, and the queue "softirq" all the same: the entry chooses for each schedule */
	ext->bss->mode = MODE_ENQUEUE;
	usleep(50000);
	polls = pool->bss->polls[0];
	resumed = ext->bss->resumed;
	ASSERT_TRUE(ping(tx, rx), "ping, bound and enqueued");
	ASSERT_EQ(pool->bss->polls[0], polls, "polls of the thread, enqueued");
	ASSERT_GT(ext->bss->resumed, resumed, "resumed, bound and enqueued");

	/* the thread because the entry says so: the poll of the thread is the kernel's */
	ext->bss->where = BPF_NAPI_THREAD;
	ext->bss->mode = MODE_AT;
	usleep(50000);
	polls = pool->bss->polls[0];
	resumed = ext->bss->resumed;
	placed = ext->bss->placed;
	ASSERT_TRUE(ping(tx, rx), "ping, placed on the thread");
	ASSERT_GT(ext->bss->placed, placed, "placed on the thread");
	ASSERT_GT(pool->bss->polls[0], polls, "polls of the thread, placed");
	ASSERT_EQ(ext->bss->resumed, resumed, "resumed, placed on the thread");
	/* and softirq for a bound NAPI, as the entry says */
	ext->bss->where = BPF_NAPI_SOFTIRQ;
	usleep(50000);
	polls = pool->bss->polls[0];
	ASSERT_TRUE(ping(tx, rx), "ping, bound and placed in softirq");
	ASSERT_EQ(pool->bss->polls[0], polls, "polls of the thread, placed in softirq");
	/* the kernel's own choice for a bound NAPI is its thread */
	ext->bss->mode = MODE_NATIVE;
	usleep(50000);
	polls = pool->bss->polls[0];
	ASSERT_TRUE(ping(tx, rx), "ping, bound and native");
	ASSERT_GT(pool->bss->polls[0], polls, "polls of the thread, native");

	/*
	 * a busy poll of the thread takes the idle NAPI and keeps it scheduled: nothing
	 * schedules the NAPI meanwhile, and nothing enters
	 */
	ext->bss->where = BPF_NAPI_THREAD;
	ext->bss->mode = MODE_AT;
	usleep(50000);
	pool->bss->busy[0] = 1;
	ASSERT_GE(run_prog(pool->progs.wake_poller, 0, 0, 0), 0, "wake_poller, busy");
	usleep(50000);
	schedules = ext->bss->entries[BPF_NAPI_SCHEDULE];
	repolls = ext->bss->entries[BPF_NAPI_REPOLL];
	polls = pool->bss->polls[0];
	ASSERT_TRUE(ping(tx, rx), "ping, busy thread");
	ASSERT_TRUE(ping(tx, rx), "ping, busy thread, once more");
	ASSERT_GT(pool->bss->polls[0], polls, "polls of the busy thread");
	ASSERT_EQ(ext->bss->entries[BPF_NAPI_SCHEDULE], schedules, "entries, busy thread");
	ASSERT_EQ(ext->bss->entries[BPF_NAPI_REPOLL], repolls, "entries, repoll, busy thread");
	pool->bss->busy[0] = 0;
	usleep(50000);
	ASSERT_TRUE(ping(tx, rx), "ping, thread again");
}

/* The kernel takes the NAPI back with a poll pending for a thread that does not poll */
static void taken_back(void)
{
	char buf[16] = "napi";
	__u64 resumed, repolls;
	int i, got = 0;

	ext->bss->mode = MODE_AT;
	ext->bss->where = BPF_NAPI_THREAD;
	pool->bss->paused[0] = 1;
	usleep(100000);
	resumed = ext->bss->resumed;
	/* the watchdog, after a second */
	ASSERT_FALSE(ping(tx, rx), "ping waits for the thread");
	set_rcvtimeo(rx, 3000);
	ASSERT_EQ(recv(rx, buf, sizeof(buf), 0), sizeof(buf), "recv after the watchdog");
	set_rcvtimeo(rx, 300);
	/* softirq has the NAPI until a new bind, whatever the entry asks for; then an unbind */
	ASSERT_TRUE(ping(tx, rx), "ping, taken away");
	if (!ASSERT_OK(run_prog(pool->progs.bind_napi, 0, napi_id, 0), "bind again"))
		return;
	repolls = ext->bss->entries[BPF_NAPI_REPOLL];
	ASSERT_FALSE(ping(tx, rx), "ping waits for the thread, again");
	/*
	 * more than a poll takes: softirq polls again, and enters for that in its round. Those
	 * polls are suspended into the queue "softirq", and resumed in the same round.
	 */
	ext->bss->repoll_mode = MODE_ENQUEUE;
	ext->bss->repoll_set = 1;
	for (i = 0; i < 200; i++)
		send(tx, buf, sizeof(buf), MSG_DONTWAIT);
	ASSERT_OK(run_prog(pool->progs.unbind_napi, 0, napi_id, 0), "unbind");
	while (recv(rx, buf, sizeof(buf), 0) == sizeof(buf))
		got++;
	ASSERT_EQ(got, 201, "received after the unbind");
	ASSERT_GT(ext->bss->entries[BPF_NAPI_REPOLL], repolls, "entries, repoll");
	/* the first poll was the kernel's, the ones behind it the extension's */
	wait_ge(&ext->bss->resumed, resumed + 1, "resumed, repoll");
	ASSERT_EQ(ext->bss->resumed, ext->bss->enqueued, "resumed, each repoll");
	ext->bss->repoll_set = 0;
	/* and a detach */
	if (!ASSERT_OK(run_prog(pool->progs.bind_napi, 0, napi_id, 0), "bind once more"))
		return;
	ASSERT_FALSE(ping(tx, rx), "ping waits for the thread, once more");
	resumed = ext->bss->resumed;
	detach();
	/* the poll is pending natively at the thread, which does not poll: the watchdog */
	set_rcvtimeo(rx, 3000);
	ASSERT_EQ(recv(rx, buf, sizeof(buf), 0), sizeof(buf), "recv after the detach");
	set_rcvtimeo(rx, 300);
	ASSERT_EQ(ext->bss->resumed, resumed, "resumed, detach");
	ASSERT_OK(run_prog(pool->progs.unbind_napi, 0, napi_id, 0), "unbind at the end");
	pool->bss->paused[0] = 0;
	/* attached again, it has the step again */
	if (!attach())
		return;
	ext->bss->mode = MODE_ENQUEUE;
	ext->bss->where = BPF_NAPI_SOFTIRQ;
	resumed = ext->bss->resumed;
	ASSERT_TRUE(ping(tx, rx), "ping, attached again");
	ASSERT_GT(ext->bss->resumed, resumed, "resumed, attached again");
}

/*
 * The crossing by itself, on the NAPI of bpf_testmod whose poll finds nothing: schedule it
 * and wait for the poll, a number of times, natively and through the null extensions, in
 * softirq and in a thread. NAPI_EXT_ROUNDS makes it a measurement, of which a default kernel
 * is no place: the numbers that count are those of a bench kernel.
 */
struct test_args {
	__u32 arg;
	__u32 pad;
	__u64 ret;
};

static __u64 run_null(struct bpf_program *prog, __u32 arg, int *retval)
{
	struct test_args args = { .arg = arg };
	/* a syscall program's context is written back where it came from */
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

#define MAX_CPUS 64
static int insn_fds[MAX_CPUS], nr_insn_fds;

/* Instructions on every CPU: a thread's poll is not in this task. -1 without a counter. */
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

static void row(struct napi_ext_null *null, const char *what, __u32 rounds)
{
	long long insns;
	__u64 ns;

	/* the first ones find the code and the thread cold */
	run_null(null->progs.test_run, rounds / 10 + 1, NULL);
	insns = insns_read();
	ns = run_null(null->progs.test_run, rounds, NULL);
	insns = insns < 0 ? -1 : insns_read() - insns;
	if (!ASSERT_GT(ns, 0, what))
		return;
	if (insns < 0)
		fprintf(stderr, "napi_ext crossing: %-44s %7.1f ns  (no instruction counter)\n",
			what, (double)ns / rounds);
	else
		fprintf(stderr, "napi_ext crossing: %-44s %7.1f ns %7.1f insns on all CPUs\n",
			what, (double)ns / rounds, (double)insns / rounds);
}

/* The null extensions of progs/napi_ext_null.c */
enum {
	NULL_ENQUEUE,	/* suspends every poll into the queue "softirq", and its continuation polls */
	NULL_ENTRY,	/* the entry alone: the kernel's own choice */
	NULL_AT,	/* the entry names the queue, with no frame */
};

static struct bpf_link *attach_null(struct napi_ext_null **nullp, int ifindex, __u32 flags,
				    int which, int where)
{
	struct napi_ext_null *null = napi_ext_null__open();
	struct bpf_link *l;

	if (!ASSERT_OK_PTR(null, "napi_ext_null__open"))
		return NULL;
	null->struct_ops.napi_null->ifindex = ifindex;
	null->struct_ops.napi_null->flags = flags;
	null->struct_ops.napi_entry->ifindex = ifindex;
	null->struct_ops.napi_entry->flags = flags;
	null->struct_ops.napi_at->ifindex = ifindex;
	null->struct_ops.napi_at->flags = flags;
	if (!ASSERT_OK(napi_ext_null__load(null), "napi_ext_null__load")) {
		napi_ext_null__destroy(null);
		return NULL;
	}
	null->bss->where = where;
	l = bpf_map__attach_struct_ops(which == NULL_ENTRY ? null->maps.napi_entry :
				       which == NULL_AT ? null->maps.napi_at : null->maps.napi_null);
	if (!ASSERT_OK_PTR(l, "attach null")) {
		napi_ext_null__destroy(null);
		return NULL;
	}
	*nullp = null;
	return l;
}

/* One row with a null extension on the device */
static bool null_row(struct napi_ext_null *drv, int ifindex, __u32 flags, int which, int where,
		     const char *what, __u32 rounds)
{
	struct napi_ext_null *null = NULL;
	struct bpf_link *l;

	l = attach_null(&null, ifindex, flags, which, where);
	if (!l)
		return false;
	row(drv, what, rounds);
	bpf_link__destroy(l);
	napi_ext_null__destroy(null);
	return true;
}

static void test_crossing(void)
{
	__u32 rounds = getenv("NAPI_EXT_ROUNDS") ? atoi(getenv("NAPI_EXT_ROUNDS")) : 20000;
	__u32 thread_rounds = rounds / 10 + 1;
	struct napi_ext_null *drv;
	int ifindex = 0, id = 0;

	drv = napi_ext_null__open_and_load();
	pool = bpf_napi__open_and_load();
	if (!ASSERT_OK_PTR(drv, "napi_ext_null__open_and_load") ||
	    !ASSERT_OK_PTR(pool, "bpf_napi__open_and_load"))
		goto out;
	run_null(drv->progs.test_dev, 1, &ifindex);
	run_null(drv->progs.test_id, 0, &id);
	if (!ASSERT_GT(ifindex, 0, "ifindex") || !ASSERT_GT(id, 0, "napi id"))
		goto out;
	insns_open();

	row(drv, "native, softirq", rounds);
	if (!null_row(drv, ifindex, BPF_NAPI_OPS_F_INDIRECT, NULL_ENQUEUE, 0,
		      "null extension, softirq, indirect calls", rounds) ||
	    !null_row(drv, ifindex, 0, NULL_ENQUEUE, 0,
		      "null extension, softirq, direct calls", rounds) ||
	    /* the half of it that is the entry: no frame, and the kernel's poll */
	    !null_row(drv, ifindex, BPF_NAPI_OPS_F_INDIRECT, NULL_ENTRY, 0,
		      "the entry alone, softirq, indirect call", rounds) ||
	    !null_row(drv, ifindex, 0, NULL_ENTRY, 0,
		      "the entry alone, softirq, direct call", rounds) ||
	    /* and the entry that says where, with no frame and nothing to resume */
	    !null_row(drv, ifindex, 0, NULL_AT, BPF_NAPI_SOFTIRQ,
		      "no frame, softirq, direct call", rounds))
		goto out;

	SYS(out, "echo 1 > /sys/class/net/napitest0/threaded");
	row(drv, "kernel threaded NAPI", thread_rounds);
	SYS(out, "echo 0 > /sys/class/net/napitest0/threaded");

	pool->bss->napi_id = id;
	if (!ASSERT_OK(run_prog(pool->progs.create_poller, 0, 0, 0), "create_poller") ||
	    !ASSERT_OK(run_prog(pool->progs.bind_napi, 0, id, 0), "bind_napi"))
		goto out;
	row(drv, "thread of the pool, no extension", thread_rounds);
	if (!null_row(drv, ifindex, BPF_NAPI_OPS_F_INDIRECT, NULL_AT, BPF_NAPI_THREAD,
		      "no frame, thread, indirect call", thread_rounds) ||
	    !null_row(drv, ifindex, 0, NULL_AT, BPF_NAPI_THREAD,
		      "no frame, thread, direct call", thread_rounds))
		goto out;
	/*
	 * The thread's own polls: a poll that uses up its budget has the thread come back at
	 * once, and enters with BPF_NAPI_REPOLL each time. What one of those entries costs is
	 * the difference to the thread with no extension, by MORE.
	 */
	run_null(drv->progs.test_ctl, NAPI_TEST_MORE | MORE << 16, NULL);
	row(drv, "thread of the pool, 16 more polls", thread_rounds);
	if (!null_row(drv, ifindex, BPF_NAPI_OPS_F_INDIRECT, NULL_AT, BPF_NAPI_THREAD,
		      "no frame, thread, 16 more, indirect", thread_rounds) ||
	    !null_row(drv, ifindex, 0, NULL_AT, BPF_NAPI_THREAD,
		      "no frame, thread, 16 more, direct", thread_rounds))
		goto out;
	run_null(drv->progs.test_ctl, NAPI_TEST_MORE, NULL);
	/* bound, and softirq: what the entry chooses */
	if (!null_row(drv, ifindex, 0, NULL_ENQUEUE, 0,
		      "null extension, softirq, bound to a thread", rounds) ||
	    !null_row(drv, ifindex, 0, NULL_AT, BPF_NAPI_SOFTIRQ,
		      "no frame, softirq, bound to a thread", rounds))
		goto out;
	ASSERT_OK(run_prog(pool->progs.unbind_napi, 0, id, 0), "unbind");
out:
	while (nr_insn_fds)
		close(insn_fds[--nr_insn_fds]);
	if (drv)
		run_null(drv->progs.test_dev, 0, NULL);
	bpf_napi__destroy(pool);
	pool = NULL;
	napi_ext_null__destroy(drv);
}

/*
 * An interrupt of the device while its NAPI is polled is a poll of its own, which the
 * driver's poll schedules where it completes the NAPI. That is inside the continuation that
 * polls, whose invocation is over by then, or inside the poll of the thread. Every poll of
 * the driver passes the entry, once. @enqueues: the entry suspends each poll.
 */
static void missed(struct napi_ext_null *drv, const char *what, bool enqueues)
{
	__u64 polls = run_null(drv->progs.test_ctl, NAPI_TEST_POLLS, NULL);
	__u64 entries = ext->bss->entries[BPF_NAPI_SCHEDULE];
	__u64 polled = ext->bss->polled;
	int i, j;

	run_null(drv->progs.test_ctl, NAPI_TEST_MISS, NULL);
	for (i = 1; i <= 20; i++) {
		run_null(drv->progs.test_run, 1, NULL);
		/* the poll that was scheduled, and the one that it found missed */
		for (j = 0; j < 2000; j++) {
			if (run_null(drv->progs.test_ctl, NAPI_TEST_POLLS, NULL) >= polls + 2 * i)
				break;
			usleep(1000);
		}
	}
	run_null(drv->progs.test_ctl, NAPI_TEST_NO_MISS, NULL);
	ASSERT_EQ(run_null(drv->progs.test_ctl, NAPI_TEST_POLLS, NULL), polls + 40, what);
	ASSERT_EQ(ext->bss->entries[BPF_NAPI_SCHEDULE], entries + 40, what);
	ASSERT_EQ(ext->bss->polled, polled + (enqueues ? 40 : 0), what);
	ASSERT_EQ(ext->bss->resumed, ext->bss->enqueued, what);
	ASSERT_EQ(ext->bss->no_frame, 0, what);
}

/*
 * A schedule from inside softirq's poll of a NAPI stays with softirq, whatever the extension
 * asks for: the driver is not through with the NAPI there. The test NAPI stays in its poll
 * for a while behind a completion that failed, as virtio-net does to mask its interrupt, and
 * counts the polls that begin meanwhile. Its thread is on another CPU than softirq, and
 * would be one of them.
 */
static void inside(struct napi_ext_null *drv)
{
	__u64 polls = run_null(drv->progs.test_ctl, NAPI_TEST_POLLS, NULL);
	__u64 overlaps = run_null(drv->progs.test_ctl, NAPI_TEST_OVERLAPS, NULL);
	__u64 of_thread = pool->bss->polls[0];
	cpu_set_t old, one;
	int i, j;

	if (libbpf_num_possible_cpus() < 2)
		return;
	sched_getaffinity(0, sizeof(old), &old);
	CPU_ZERO(&one);
	CPU_SET(0, &one);
	if (!ASSERT_OK(sched_setaffinity(0, sizeof(one), &one), "this task on a CPU"))
		return;
	SYS_NOFAIL("for p in $(pgrep '^bpfk/'); do taskset -pc 1 $p > /dev/null; done");
	ext->bss->mode = MODE_INSIDE;
	run_null(drv->progs.test_ctl, NAPI_TEST_TAIL | 500 << 16, NULL);
	run_null(drv->progs.test_ctl, NAPI_TEST_MISS, NULL);
	for (i = 1; i <= 20; i++) {
		run_null(drv->progs.test_run, 1, NULL);
		for (j = 0; j < 2000; j++) {
			if (run_null(drv->progs.test_ctl, NAPI_TEST_POLLS, NULL) >= polls + 2 * i)
				break;
			usleep(1000);
		}
	}
	run_null(drv->progs.test_ctl, NAPI_TEST_NO_MISS, NULL);
	run_null(drv->progs.test_ctl, NAPI_TEST_TAIL, NULL);
	sched_setaffinity(0, sizeof(old), &old);
	ASSERT_EQ(run_null(drv->progs.test_ctl, NAPI_TEST_POLLS, NULL), polls + 40, "polls, inside");
	ASSERT_EQ(run_null(drv->progs.test_ctl, NAPI_TEST_OVERLAPS, NULL), overlaps,
		  "polls beside a poll");
	ASSERT_EQ(pool->bss->polls[0], of_thread, "polls of the thread, inside softirq's");
}

/*
 * A poll of the thread that uses its budget enters with BPF_NAPI_REPOLL, as one of softirq
 * does. The entry keeps the NAPI with the thread, or moves it to softirq, with a frame or
 * without. Every schedule of the test NAPI is polled three times before a poll completes it.
 */
static void repolls(struct napi_ext_null *drv)
{
	__u64 of_thread, entries, polls, resumed, polled, schedules;

	run_null(drv->progs.test_ctl, NAPI_TEST_MORE | 3 << 16, NULL);
	ext->bss->mode = MODE_AT;
	ext->bss->where = BPF_NAPI_THREAD;
	ext->bss->repoll_set = 0;

	/* the thread keeps the NAPI */
	schedules = ext->bss->entries[BPF_NAPI_SCHEDULE];
	of_thread = ext->bss->thread_repolls;
	entries = ext->bss->entries[BPF_NAPI_REPOLL];
	polls = pool->bss->polls[0];
	ASSERT_GT(run_null(drv->progs.test_run, 10, NULL), 0, "polls, repolls of the thread");
	ASSERT_EQ(ext->bss->entries[BPF_NAPI_SCHEDULE], schedules + 10, "entries, schedule");
	ASSERT_EQ(ext->bss->entries[BPF_NAPI_REPOLL], entries + 30, "entries, repoll");
	ASSERT_EQ(ext->bss->thread_repolls, of_thread + 30, "repolls of the thread");
	ASSERT_EQ(pool->bss->polls[0], polls + 40, "polls of the thread, repolls");

	/* the first repoll moves the NAPI to softirq, which keeps it for the others */
	ext->bss->repoll_mode = MODE_AT;
	ext->bss->repoll_where = BPF_NAPI_SOFTIRQ;
	ext->bss->repoll_set = 1;
	of_thread = ext->bss->thread_repolls;
	entries = ext->bss->entries[BPF_NAPI_REPOLL];
	polls = pool->bss->polls[0];
	ASSERT_GT(run_null(drv->progs.test_run, 10, NULL), 0, "polls, repolls to softirq");
	ASSERT_EQ(ext->bss->entries[BPF_NAPI_REPOLL], entries + 30, "entries, repoll to softirq");
	ASSERT_EQ(ext->bss->thread_repolls, of_thread + 10, "repolls of the thread, to softirq");
	ASSERT_EQ(pool->bss->polls[0], polls + 10, "polls of the thread, to softirq");

	/* or suspends the poll into the queue "softirq", and softirq does so for the others */
	ext->bss->repoll_mode = MODE_ENQUEUE;
	of_thread = ext->bss->thread_repolls;
	polls = pool->bss->polls[0];
	resumed = ext->bss->resumed;
	polled = ext->bss->polled;
	ASSERT_GT(run_null(drv->progs.test_run, 10, NULL), 0, "polls, repolls enqueued");
	ASSERT_EQ(ext->bss->thread_repolls, of_thread + 10, "repolls of the thread, enqueued");
	ASSERT_EQ(pool->bss->polls[0], polls + 10, "polls of the thread, enqueued");
	ASSERT_EQ(ext->bss->resumed, resumed + 30, "resumed, repolls enqueued");
	ASSERT_EQ(ext->bss->polled, polled + 30, "polled, repolls enqueued");
	ASSERT_EQ(ext->bss->resumed, ext->bss->enqueued, "resumed, each one enqueued");

	/* softirq's repoll goes to the thread */
	ext->bss->where = BPF_NAPI_SOFTIRQ;
	ext->bss->repoll_mode = MODE_AT;
	ext->bss->repoll_where = BPF_NAPI_THREAD;
	of_thread = ext->bss->thread_repolls;
	entries = ext->bss->entries[BPF_NAPI_REPOLL];
	polls = pool->bss->polls[0];
	ASSERT_GT(run_null(drv->progs.test_run, 10, NULL), 0, "polls, repolls to the thread");
	ASSERT_EQ(ext->bss->entries[BPF_NAPI_REPOLL], entries + 30, "entries, repoll to the thread");
	ASSERT_EQ(ext->bss->thread_repolls, of_thread + 20, "repolls of the thread, from softirq");
	ASSERT_EQ(pool->bss->polls[0], polls + 30, "polls of the thread, from softirq");

	ext->bss->repoll_set = 0;
	run_null(drv->progs.test_ctl, NAPI_TEST_MORE, NULL);
}

/*
 * What a device does with its NAPIs while an extension is about. One that it adds has the
 * extension if the device has it, whatever its memory was before: a driver that reopens
 * its channels allocates them anew, and another one keeps them for the next time.
 */
static void test_device(void)
{
	struct napi_ext *other = NULL;
	struct napi_ext_null *drv;
	struct bpf_link *l = NULL;
	int ifindex = 0, id = 0;
	__u64 entries, polls;

	drv = napi_ext_null__open_and_load();
	pool = bpf_napi__open_and_load();
	ext = napi_ext__open();
	if (!ASSERT_OK_PTR(drv, "napi_ext_null__open_and_load") ||
	    !ASSERT_OK_PTR(pool, "bpf_napi__open_and_load") || !ASSERT_OK_PTR(ext, "napi_ext__open"))
		goto out;
	run_null(drv->progs.test_dev, 1, &ifindex);
	run_null(drv->progs.test_id, 0, &id);
	if (!ASSERT_GT(ifindex, 0, "ifindex") || !ASSERT_GT(id, 0, "napi id"))
		goto out;
	ext->struct_ops.napi_ext->ifindex = ifindex;
	if (!ASSERT_OK(napi_ext__load(ext), "napi_ext__load") || !attach())
		goto out;
	ext->bss->mode = MODE_ENQUEUE;
	ext->bss->where = BPF_NAPI_SOFTIRQ;
	missed(drv, "missed, softirq", true);

	pool->bss->napi_id = id;
	if (!ASSERT_OK(run_prog(pool->progs.create_poller, 0, 0, 0), "create_poller") ||
	    !ASSERT_OK(run_prog(pool->progs.bind_napi, 0, id, 0), "bind_napi"))
		goto out;
	ext->bss->mode = MODE_AT;
	ext->bss->where = BPF_NAPI_THREAD;
	polls = pool->bss->polls[0];
	missed(drv, "missed, thread", false);
	ASSERT_GE(pool->bss->polls[0], polls + 40, "polls of the thread, missed");
	inside(drv);
	repolls(drv);
	ASSERT_OK(run_prog(pool->progs.unbind_napi, 0, id, 0), "unbind");
	ext->bss->mode = MODE_ENQUEUE;
	ext->bss->where = BPF_NAPI_SOFTIRQ;

	/* a new NAPI of the device, in memory that says nothing */
	run_null(drv->progs.test_ctl, NAPI_TEST_DEL, NULL);
	ASSERT_GT((int)run_null(drv->progs.test_ctl, NAPI_TEST_ADD_ZEROED, NULL), 0, "NAPI, anew");
	entries = ext->bss->entries[BPF_NAPI_SCHEDULE];
	ASSERT_GT(run_null(drv->progs.test_run, 10, NULL), 0, "polls, new NAPI");
	ASSERT_EQ(ext->bss->entries[BPF_NAPI_SCHEDULE], entries + 10, "entries, new NAPI");
	ASSERT_EQ(ext->bss->resumed, ext->bss->enqueued, "resumed, new NAPI");

	/* one that left the device while the extension was on it, and came back to none */
	run_null(drv->progs.test_ctl, NAPI_TEST_DEL, NULL);
	detach();
	ASSERT_GT((int)run_null(drv->progs.test_ctl, NAPI_TEST_ADD, NULL), 0, "NAPI, as it was");
	/* another device has an extension: this one's NAPI is nothing to it */
	other = napi_ext__open();
	if (!ASSERT_OK_PTR(other, "napi_ext__open, other"))
		goto out;
	other->struct_ops.napi_ext->ifindex = if_nametoindex("lo");
	if (!ASSERT_OK(napi_ext__load(other), "napi_ext__load, other"))
		goto out;
	l = bpf_map__attach_struct_ops(other->maps.napi_ext);
	if (!ASSERT_OK_PTR(l, "attach to another device"))
		goto out;
	polls = run_null(drv->progs.test_ctl, NAPI_TEST_POLLS, NULL);
	ASSERT_GT(run_null(drv->progs.test_run, 10, NULL), 0, "polls, other");
	ASSERT_EQ(run_null(drv->progs.test_ctl, NAPI_TEST_POLLS, NULL), polls + 10, "polled, other");
	ASSERT_EQ(other->bss->entries[BPF_NAPI_SCHEDULE], 0, "entries of the other extension");
	bpf_link__destroy(l);
	l = NULL;

	/* its device has the extension again, and goes with it: the calls were direct */
	if (!attach())
		goto out;
	entries = ext->bss->entries[BPF_NAPI_SCHEDULE];
	ASSERT_GT(run_null(drv->progs.test_run, 10, NULL), 0, "polls, attached again");
	ASSERT_EQ(ext->bss->entries[BPF_NAPI_SCHEDULE], entries + 10, "entries, attached again");
	run_null(drv->progs.test_dev, 0, NULL);
out:
	bpf_link__destroy(l);
	if (ext_link)
		detach();
	if (drv)
		run_null(drv->progs.test_dev, 0, NULL);
	bpf_napi__destroy(pool);
	pool = NULL;
	napi_ext__destroy(other);
	napi_ext__destroy(ext);
	ext = NULL;
	napi_ext_null__destroy(drv);
}

void test_napi_ext(void)
{
	struct nstoken *tok = NULL;
	socklen_t len = sizeof(napi_id);
	int err;

	/* the programs that the graph refuses, each as a subtest of its name */
	RUN_TESTS(napi_ext_fail);
	if (test__start_subtest("crossing"))
		test_crossing();
	if (test__start_subtest("device"))
		test_device();
	if (!test__start_subtest("veth"))
		return;

	ext = napi_ext__open();
	pool = bpf_napi__open_and_load();
	if (!ASSERT_OK_PTR(ext, "napi_ext__open") || !ASSERT_OK_PTR(pool, "bpf_napi__open_and_load"))
		goto out;

	SYS(out, "ip netns add " NS_SRC);
	SYS(out, "ip netns add " NS_DST);
	SYS(out, "ip link add veth_src netns " NS_SRC " type veth peer name veth_dst netns " NS_DST);
	SYS(out, "ip -n " NS_SRC " addr add dev veth_src " SRC_IP "/24");
	SYS(out, "ip -n " NS_DST " addr add dev veth_dst " DST_IP "/24");
	SYS(out, "ip -n " NS_SRC " link set dev veth_src up");
	SYS(out, "ip -n " NS_DST " link set dev veth_dst up");
	/* GRO puts veth receive on a NAPI, for frames from a sender without TSO features */
	SYS(out, "ip netns exec " NS_DST " ethtool -K veth_dst gro on");
	SYS(out, "ip netns exec " NS_SRC " ethtool -K veth_src tso off");

	tok = open_netns(NS_SRC);
	if (!ASSERT_OK_PTR(tok, "open_netns_src"))
		goto out;
	tx = udp_socket(DST_IP, false);
	close_netns(tok);
	tok = open_netns(NS_DST);
	if (!ASSERT_OK_PTR(tok, "open_netns_dst"))
		goto out;
	rx = udp_socket(DST_IP, true);
	if (rx < 0 || tx < 0)
		goto out;
	if (!ASSERT_TRUE(ping(tx, rx), "ping before"))
		goto out;
	err = getsockopt(rx, SOL_SOCKET, SO_INCOMING_NAPI_ID, &napi_id, &len);
	if (!ASSERT_OK(err, "SO_INCOMING_NAPI_ID") || !ASSERT_GT(napi_id, 0, "napi_id"))
		goto out;

	/* the extension is attached to the device, in the namespace of this task */
	ext->struct_ops.napi_ext->ifindex = if_nametoindex("veth_dst");
	if (!ASSERT_GT(ext->struct_ops.napi_ext->ifindex, 0, "ifindex") ||
	    !ASSERT_OK(napi_ext__load(ext), "napi_ext__load") || !attach())
		goto out;

	softirq();
	unwound();
	thread();
	taken_back();

	/* and through the pointers of the extension and of the frame, as the calls were first */
	detach();
	napi_ext__destroy(ext);
	ext = napi_ext__open();
	if (!ASSERT_OK_PTR(ext, "napi_ext__open, indirect"))
		goto out;
	ext->struct_ops.napi_ext->ifindex = if_nametoindex("veth_dst");
	ext->struct_ops.napi_ext->flags = BPF_NAPI_OPS_F_INDIRECT;
	if (!ASSERT_OK(napi_ext__load(ext), "napi_ext__load, indirect") || !attach())
		goto out;
	softirq();
	unwound();

	/* the device goes with the extension on it, and a poll of it pending */
	ext->bss->where = BPF_NAPI_SOFTIRQ;
	ASSERT_TRUE(ping(tx, rx), "ping at the end");
	SYS_NOFAIL("ip link del veth_dst");
	usleep(100000);
out:
	if (ext_link)
		detach();
	if (tx >= 0)
		close(tx);
	if (rx >= 0)
		close(rx);
	if (tok)
		close_netns(tok);
	bpf_napi__destroy(pool);
	napi_ext__destroy(ext);
	SYS_NOFAIL("ip netns del " NS_SRC);
	SYS_NOFAIL("ip netns del " NS_DST);
}
