// SPDX-License-Identifier: GPL-2.0
/*
 * An extension on the path "napi", on the receive NAPI of a veth device, see
 * progs/napi_ext.c and net/core/napi_graph.h. Every poll of the NAPI passes the entry. The
 * entry suspends the poll into the queue "softirq", and the kernel resumes the continuation
 * that polls. Or it ends the invocation and names the queue where the kernel polls natively:
 * softirq, or the BPF kthread that the NAPI is bound to. The kernel polls by itself where a
 * continuation hands the poll back, where a continuation or an entry is unwound, and where
 * it takes the NAPI back from a thread. Or the entry suspends the poll into the queue
 * "thread", and a program takes it out and calls the continuation: the thread that the NAPI
 * is bound to, see progs/napi_ext_thread.h. Programs that leave the graph are not loaded,
 * see progs/napi_ext_fail.c and progs/napi_ext_thread_fail.c. What a driver does with its
 * NAPIs beside the poll is on the NAPI of bpf_testmod.
 */
#define _GNU_SOURCE
#include <sched.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <test_progs.h>
#include "cap_helpers.h"
#include "network_helpers.h"
#include "bpf_napi.skel.h"
#include "napi_ext.skel.h"
#include "napi_ext_fail.skel.h"
#include "napi_ext_null.skel.h"
#include "napi_ext_thread_fail.skel.h"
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
#define BPF_NAPI_POLL_MORE (1 << 16)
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
	NAPI_TEST_RX,
	NAPI_TEST_SCHED,
	NAPI_TEST_TAIL_MS,
};

/* The budget of the test NAPI: the work of a poll that wants another one */
#define BUDGET 64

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

/*
 * The programs that serve the queue "thread", see progs/napi_ext_thread.h, and what the test
 * sets and reads of them. They are in the object of the extension whose frames they call,
 * so two skeletons have them.
 */
struct servers {
	struct bpf_program *create_server, *stop_server, *wake_server, *bind_server;
	struct bpf_program *unbind_server, *serve_once;
	__u32 *napi_id, *how, *paused, *polls_too, *tid;
	__u64 *flags, *taken;
	/* The calls of bpf_napi_poll() by the thread, each by enum napi_ext_call */
	__u64 *calls, *ok, *work, *more;
	__s64 *last;
	/* Of those calls, the ones that said "more" with no work */
	__u64 *none;
};

#define SERVERS(skel) {							\
	.create_server = (skel)->progs.create_server,			\
	.stop_server = (skel)->progs.stop_server,			\
	.wake_server = (skel)->progs.wake_server,			\
	.bind_server = (skel)->progs.bind_server,			\
	.unbind_server = (skel)->progs.unbind_server,			\
	.serve_once = (skel)->progs.serve_once,				\
	.napi_id = &(skel)->bss->server_napi_id,			\
	.how = &(skel)->bss->server_how,				\
	.paused = &(skel)->bss->server_paused,				\
	.polls_too = &(skel)->bss->server_polls_too,			\
	.tid = &(skel)->bss->server_tid,				\
	.flags = &(skel)->bss->server_flags,				\
	.taken = &(skel)->bss->server_taken,				\
	.calls = (skel)->bss->server_calls,				\
	.ok = (skel)->bss->server_ok,					\
	.work = (skel)->bss->server_work,				\
	.more = (skel)->bss->server_more,				\
	.last = (skel)->bss->server_last,				\
	.none = (skel)->bss->server_none,				\
}

/* The servers of the extension under test */
static struct servers thr;

/*
 * Load the extension under test. The programs that take a poll out call the frames of
 * schedule(), and name that program in their source: libbpf loads it first and binds them.
 */
static bool ext_load(const char *what)
{
	thr = (struct servers)SERVERS(ext);
	return ASSERT_OK(napi_ext__load(ext), what);
}

/* Start the thread of @t, and bind the NAPI to it. */
static bool server_start(const struct servers *t, __u32 id)
{
	*t->napi_id = id;
	return ASSERT_OK(run_prog(t->create_server, 0, 0, 0), "create_server") &&
	       ASSERT_OK(run_prog(t->bind_server, 0, id, 0), "bind_server");
}

/*
 * Take the NAPI from the thread of @t, and stop the thread. Returns what its body returned,
 * which is 0 for a thread that was told to stop, and -ESRCH if there is no thread.
 */
static int server_stop(const struct servers *t, __u32 id)
{
	run_prog(t->unbind_server, 0, id, 0);
	*t->paused = 0;
	*t->how = SERVE_CALLS;
	*t->polls_too = 0;
	*t->flags = 0;
	return run_prog(t->stop_server, 0, 0, 0);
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
 * The queue "thread". The entry suspends the poll with its frame for the BPF kthread that
 * the NAPI is bound to. The thread takes the poll out with bottom halves off, and calls the
 * continuation, which polls. The queue declines where no thread takes the poll. The kernel
 * takes a poll back that waits there, and softirq polls natively then.
 */
static void queue_thread(void)
{
	__u64 declined, resumed, enqueued, handed, polled, taken, destroyed, polls;
	__u64 destroy_polled, of_pool;
	char buf[16] = "napi";
	unsigned long frames;

	ext->bss->thread_cont = 0;
	ext->bss->mode = MODE_THREAD;
	usleep(50000);

	/* no thread is bound: the queue declines, and the entry goes on with the frame */
	declined = ext->bss->declined;
	resumed = ext->bss->resumed;
	ASSERT_TRUE(ping(tx, rx), "ping, no thread");
	ASSERT_GT(ext->bss->declined, declined, "declined, no thread");
	ASSERT_GT(ext->bss->resumed, resumed, "resumed in softirq, no thread");
	ASSERT_EQ(ext->bss->thread_enqueued, 0, "enqueued, no thread");

	if (!server_start(&thr, napi_id))
		goto out;

	/* the thread takes each poll out and calls the continuation, which polls */
	declined = ext->bss->declined;
	ASSERT_TRUE(ping(tx, rx), "ping, thread");
	ASSERT_TRUE(ping(tx, rx), "ping, thread, once more");
	ASSERT_GE(ext->bss->thread_enqueued, 2, "enqueued");
	wait_ge(&ext->bss->thread_resumed, ext->bss->thread_enqueued, "resumed by the thread");
	ASSERT_EQ(ext->bss->thread_polled, ext->bss->thread_resumed, "polled by the thread");
	ASSERT_EQ(ext->bss->declined, declined, "declined, thread");
	ASSERT_EQ(*thr.taken, ext->bss->thread_resumed, "taken out by the thread");
	/* the continuation ran in the thread, with bottom halves off, and not in softirq */
	ASSERT_NEQ(*thr.tid, 0, "tid");
	ASSERT_EQ(ext->bss->thread_tid, *thr.tid, "ran in the thread");
	ASSERT_EQ(ext->bss->thread_in_softirq, 0, "ran in softirq");

	/* the continuation hands the poll back: softirq polls natively */
	ext->bss->thread_cont = MODE_HANDS_BACK;
	usleep(50000);
	handed = ext->bss->handed;
	polled = ext->bss->thread_polled;
	ASSERT_TRUE(ping(tx, rx), "ping, handed back by the thread");
	ASSERT_GT(ext->bss->handed, handed, "handed back by the thread");
	ASSERT_EQ(ext->bss->thread_polled, polled, "polled, handed back by the thread");
	ext->bss->thread_cont = 0;

	/* the thread drops the continuation: softirq polls natively, with no code of the program */
	*thr.how = SERVE_DROPS;
	usleep(50000);
	resumed = ext->bss->thread_resumed;
	taken = *thr.taken;
	ASSERT_TRUE(ping(tx, rx), "ping, dropped");
	ASSERT_GT(*thr.taken, taken, "taken out, dropped");
	ASSERT_EQ(ext->bss->thread_resumed, resumed, "resumed, dropped");

	/* the same from a thread that left the region with bottom halves off first */
	*thr.how = SERVE_DROPS_LATE;
	usleep(50000);
	taken = *thr.taken;
	ASSERT_TRUE(ping(tx, rx), "ping, dropped late");
	ASSERT_GT(*thr.taken, taken, "taken out, dropped late");
	ASSERT_EQ(ext->bss->thread_resumed, resumed, "resumed, dropped late");

	/*
	 * the thread calls the destroy function of the frame in place of the continuation. It
	 * finds the poll at "due" as well, and polls
	 */
	*thr.how = SERVE_DESTROYS;
	usleep(50000);
	destroyed = ext->bss->destroyed;
	destroy_polled = ext->bss->destroy_polled;
	ASSERT_TRUE(ping(tx, rx), "ping, destroyed");
	ASSERT_GT(ext->bss->destroyed, destroyed, "destroyed");
	ASSERT_GT(ext->bss->destroy_polled, destroy_polled, "polled by the destroy function");
	ASSERT_EQ(ext->bss->thread_resumed, resumed, "resumed, destroyed");
	ASSERT_EQ(ext->bss->thread_in_softirq, 0, "ran in softirq, destroyed");
	/* or hands the poll back: softirq polls natively */
	ext->bss->thread_cont = MODE_HANDS_BACK;
	usleep(50000);
	destroyed = ext->bss->destroyed;
	destroy_polled = ext->bss->destroy_polled;
	ASSERT_TRUE(ping(tx, rx), "ping, destroyed and handed back");
	ASSERT_GT(ext->bss->destroyed, destroyed, "destroyed and handed back");
	ASSERT_EQ(ext->bss->destroy_polled, destroy_polled, "polled, destroyed and handed back");
	ext->bss->thread_cont = 0;
	*thr.how = SERVE_CALLS;
	usleep(50000);
	destroyed = ext->bss->destroyed;

	/*
	 * the thread does not serve: the poll waits for the lease of the queue, which is a
	 * second, and softirq polls then. The queue declines until a program asks it again.
	 */
	*thr.paused = 1;
	usleep(50000);
	resumed = ext->bss->thread_resumed;
	ASSERT_FALSE(ping(tx, rx), "ping waits for the thread");
	set_rcvtimeo(rx, 3000);
	ASSERT_EQ(recv(rx, buf, sizeof(buf), 0), sizeof(buf), "recv after the lease");
	set_rcvtimeo(rx, 300);
	ASSERT_EQ(ext->bss->thread_resumed, resumed, "resumed, lease");
	/* the kernel took the poll back without the program: it called no destroy function */
	ASSERT_EQ(ext->bss->destroyed, destroyed, "destroyed, lease");
	declined = ext->bss->declined;
	enqueued = ext->bss->thread_enqueued;
	ASSERT_TRUE(ping(tx, rx), "ping, stalled");
	ASSERT_GT(ext->bss->declined, declined, "declined, stalled");
	ASSERT_EQ(ext->bss->thread_enqueued, enqueued, "enqueued, stalled");

	/* the task of the test asks, and serves the next poll in place of the thread */
	ASSERT_EQ(run_prog(thr.serve_once, 0, napi_id, 0), 0, "serve_once, nothing waits");
	ASSERT_FALSE(ping(tx, rx), "ping waits for the thread, again");
	ASSERT_GT(ext->bss->thread_enqueued, enqueued, "enqueued, served again");
	ASSERT_EQ(run_prog(thr.serve_once, 0, napi_id, 0), 1, "serve_once");
	ASSERT_EQ(recv(rx, buf, sizeof(buf), 0), sizeof(buf), "recv, served by the test");
	ASSERT_EQ(ext->bss->thread_resumed, resumed + 1, "resumed by the test");
	ASSERT_EQ(ext->bss->thread_tid, sys_gettid(), "ran in the task of the test");

	/* an unbind takes back the poll that waits, and the queue declines from there on */
	ASSERT_FALSE(ping(tx, rx), "ping waits for the thread, unbind");
	ASSERT_OK(run_prog(thr.unbind_server, 0, napi_id, 0), "unbind_server");
	ASSERT_EQ(recv(rx, buf, sizeof(buf), 0), sizeof(buf), "recv after the unbind");
	ASSERT_EQ(ext->bss->destroyed, destroyed, "destroyed, unbind");
	declined = ext->bss->declined;
	ASSERT_TRUE(ping(tx, rx), "ping, unbound");
	ASSERT_GT(ext->bss->declined, declined, "declined, unbound");

	/*
	 * bound to a thread that polls natively and never asks the queue: bpf_napi_poll()
	 * leaves the poll that waits with a frame and says "more". Nobody takes that poll
	 * out, so it waits for the lease, and the queue declines from there on.
	 */
	if (!ASSERT_OK(run_prog(pool->progs.bind_napi, 0, napi_id, 0), "bind to the pool"))
		goto out;
	polls = pool->bss->polls[0];
	of_pool = pool->bss->work[0];
	enqueued = ext->bss->thread_enqueued;
	resumed = ext->bss->thread_resumed;
	ASSERT_FALSE(ping(tx, rx), "ping waits for a dequeue");
	ASSERT_GT(ext->bss->thread_enqueued, enqueued, "enqueued, polled natively");
	ASSERT_GT(pool->bss->polls[0], polls, "calls of the pool that said more");
	ASSERT_EQ(pool->bss->work[0], of_pool, "work of the pool");
	set_rcvtimeo(rx, 3000);
	ASSERT_EQ(recv(rx, buf, sizeof(buf), 0), sizeof(buf), "recv after the lease, pool");
	set_rcvtimeo(rx, 300);
	ASSERT_EQ(ext->bss->thread_resumed, resumed, "resumed, polled natively");
	declined = ext->bss->declined;
	ASSERT_TRUE(ping(tx, rx), "ping, stalled under the pool");
	ASSERT_GT(ext->bss->declined, declined, "declined, stalled under the pool");

	/* a detach takes back the poll that waits */
	if (!ASSERT_OK(run_prog(thr.bind_server, 0, napi_id, 0), "bind_server again"))
		goto out;
	ASSERT_FALSE(ping(tx, rx), "ping waits for the thread, detach");
	detach();
	ASSERT_EQ(recv(rx, buf, sizeof(buf), 0), sizeof(buf), "recv after the detach");
	ASSERT_EQ(ext->bss->thread_resumed, resumed, "resumed, detach");
	ASSERT_EQ(ext->bss->destroyed, destroyed, "destroyed, detach");
	if (!attach())
		goto out;

	/*
	 * the kernel unwinds the continuation in the thread: the poll goes back to the kernel,
	 * and the thread that called is unwound as well, and ends
	 */
	ext->bss->thread_cont = MODE_DIVES;
	*thr.paused = 0;
	ASSERT_GE(run_prog(thr.wake_server, 0, 0, 0), 0, "wake_server");
	usleep(50000);
	frames = ext->bss->frames;
	polled = ext->bss->thread_polled;
	ASSERT_TRUE(ping(tx, rx), "ping, unwound in the thread");
	ASSERT_GT(ext->bss->frames, frames, "frames, thread");
	ASSERT_EQ(ext->bss->thread_polled, polled, "polled, unwound in the thread");
	ext->bss->thread_cont = 0;
	ASSERT_EQ(run_prog(thr.stop_server, 0, 0, 0), -ECANCELED, "stop_server, unwound");

	/* a new thread serves */
	if (!server_start(&thr, napi_id))
		goto out;
	resumed = ext->bss->thread_resumed;
	ASSERT_TRUE(ping(tx, rx), "ping, new thread");
	ASSERT_GT(ext->bss->thread_resumed, resumed, "resumed, new thread");
	ASSERT_EQ(ext->bss->thread_in_softirq, 0, "ran in softirq, at the end");
	ASSERT_OK(server_stop(&thr, napi_id), "stop_server, at the end");
out:
	ext->bss->mode = MODE_ENQUEUE;
	server_stop(&thr, napi_id);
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
	NULL_THREAD,	/* suspends every poll into the queue "thread", and its continuation polls */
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
	null->struct_ops.napi_thread->ifindex = ifindex;
	null->struct_ops.napi_thread->flags = flags;
	if (!ASSERT_OK(napi_ext_null__load(null), "napi_ext_null__load")) {
		napi_ext_null__destroy(null);
		return NULL;
	}
	null->bss->where = where;
	l = bpf_map__attach_struct_ops(which == NULL_ENTRY ? null->maps.napi_entry :
				       which == NULL_AT ? null->maps.napi_at :
				       which == NULL_THREAD ? null->maps.napi_thread :
				       null->maps.napi_null);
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

/*
 * One row with the null extension of the queue "thread" on the device, and a thread that
 * serves the queue
 */
static bool thread_row(struct napi_ext_null *drv, int ifindex, int id, __u32 flags,
		       const char *what, __u32 rounds)
{
	struct napi_ext_null *null = NULL;
	struct servers t;
	struct bpf_link *l;
	bool ok = false;

	l = attach_null(&null, ifindex, flags, NULL_THREAD, 0);
	if (!l)
		return false;
	t = (struct servers)SERVERS(null);
	if (server_start(&t, id)) {
		row(drv, what, rounds);
		ok = ASSERT_OK(run_prog(t.unbind_server, 0, id, 0), "unbind_server");
	}
	server_stop(&t, id);
	bpf_link__destroy(l);
	napi_ext_null__destroy(null);
	return ok;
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
		      "no frame, softirq, direct call", rounds) ||
	    /*
	     * a NAPI that is bound to no thread, as a transmit NAPI is: the entry takes a
	     * frame, the queue "thread" declines it, and the entry ends natively
	     */
	    !null_row(drv, ifindex, 0, NULL_THREAD, 0,
		      "queue thread declines, softirq, direct", rounds))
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
	/*
	 * The queue "thread": the poll waits with its frame, and a thread takes it out and
	 * calls the continuation. Then with the polls behind a poll that used its budget, which
	 * wait in the queue like the first one.
	 */
	if (!thread_row(drv, ifindex, id, BPF_NAPI_OPS_F_INDIRECT,
			"null extension, queue thread, indirect call", thread_rounds) ||
	    !thread_row(drv, ifindex, id, 0,
			"null extension, queue thread, direct call", thread_rounds))
		goto out;
	run_null(drv->progs.test_ctl, NAPI_TEST_MORE | MORE << 16, NULL);
	thread_row(drv, ifindex, id, 0, "null extension, queue thread, 16 more, direct",
		   thread_rounds);
	run_null(drv->progs.test_ctl, NAPI_TEST_MORE, NULL);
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
 * the driver passes the entry, once. @in_softirq: the polls of the 40 that the entry
 * suspends into the queue "softirq".
 */
static void missed(struct napi_ext_null *drv, const char *what, int in_softirq)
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
	ASSERT_EQ(ext->bss->polled, polled + in_softirq, what);
	ASSERT_EQ(ext->bss->resumed, ext->bss->enqueued, what);
	ASSERT_EQ(ext->bss->no_frame, 0, what);
}

/*
 * A schedule from inside softirq's poll of a NAPI stays with softirq, whatever the extension
 * asks for: the driver is not through with the NAPI there. The test NAPI stays in its poll
 * for a while behind a completion that failed, as virtio-net does to mask its interrupt, and
 * counts the polls that begin meanwhile. Its thread is on another CPU than softirq, and
 * would be one of them. @how is the mode of the extension that asks for the thread there.
 * Returns false on a machine with one CPU, where nothing ran.
 */
static bool inside(struct napi_ext_null *drv, int how)
{
	__u64 polls = run_null(drv->progs.test_ctl, NAPI_TEST_POLLS, NULL);
	__u64 overlaps = run_null(drv->progs.test_ctl, NAPI_TEST_OVERLAPS, NULL);
	__u64 of_thread = pool->bss->polls[0];
	cpu_set_t old, one;
	int i, j;

	if (libbpf_num_possible_cpus() < 2)
		return false;
	sched_getaffinity(0, sizeof(old), &old);
	CPU_ZERO(&one);
	CPU_SET(0, &one);
	if (!ASSERT_OK(sched_setaffinity(0, sizeof(one), &one), "this task on a CPU"))
		return false;
	SYS_NOFAIL("for p in $(pgrep '^bpfk/'); do taskset -pc 1 $p > /dev/null; done");
	ext->bss->mode = how;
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
	return true;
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

/* Let the thread of the test NAPI ask the queue, and call bpf_napi_poll() where it is empty */
static bool ask(const char *what)
{
	__u64 calls = thr.calls[CALL_EMPTY];

	*thr.polls_too = 1;
	return ASSERT_GE(run_prog(thr.wake_server, 0, 0, 0), 0, what) &&
	       wait_ge(&thr.calls[CALL_EMPTY], calls + 1, what);
}

/* One schedule of the test NAPI, which the thread serves in two turns, and no call behind them */
static void two_turns(struct napi_ext_null *drv, const char *what)
{
	__u64 resumed = ext->bss->thread_resumed;

	*thr.polls_too = 0;
	ASSERT_GT(run_null(drv->progs.test_run, 1, NULL), 0, what);
	wait_ge(&ext->bss->thread_resumed, resumed + 2, what);
	/* the thread is through with the second turn, and parks */
	usleep(50000);
}

/*
 * The result of a turn. A thread that serves its NAPI through the queue "thread" reads the
 * work of the poll that the continuation ran with its next bpf_napi_poll(), which polls
 * nothing then. Each schedule of the test NAPI is two polls here. The first uses its budget.
 * The second receives three packets and completes the NAPI, and nothing schedules it again.
 */
static void turns(struct napi_ext_null *drv, int id)
{
	__u64 calls, results, work, more, total, resumed, of_ext, handed;

	run_null(drv->progs.test_ctl, NAPI_TEST_MORE | 1 << 16, NULL);
	run_null(drv->progs.test_ctl, NAPI_TEST_RX | 3 << 16, NULL);
	ext->bss->thread_cont = 0;
	ext->bss->repoll_set = 0;
	ext->bss->mode = MODE_THREAD;

	/*
	 * the thread calls behind each turn. Behind the first: the budget, and "more" for the
	 * poll that waits in the queue. Behind the second: three, and no more. The call polls
	 * nothing, and the next call, which finds the queue empty, has no result.
	 */
	*thr.polls_too = 1;
	calls = thr.calls[CALL_TURN];
	results = thr.ok[CALL_TURN];
	work = thr.work[CALL_TURN];
	more = thr.more[CALL_TURN];
	of_ext = ext->bss->work;
	resumed = ext->bss->thread_resumed;
	total = run_null(drv->progs.test_ctl, NAPI_TEST_POLLS, NULL);
	ASSERT_GT(run_null(drv->progs.test_run, 1, NULL), 0, "polls, results");
	wait_ge(&thr.calls[CALL_TURN], calls + 2, "calls behind a turn");
	usleep(50000);
	ASSERT_EQ(thr.ok[CALL_TURN], results + 2, "results");
	ASSERT_EQ(thr.work[CALL_TURN], work + BUDGET + 3, "work of the results");
	ASSERT_EQ(ext->bss->work, of_ext + BUDGET + 3, "work that the continuations got");
	ASSERT_EQ(thr.more[CALL_TURN], more + 1, "results that said more");
	ASSERT_EQ(thr.last[CALL_TURN], 3, "the last result");
	ASSERT_EQ(thr.last[CALL_EMPTY], -EAGAIN, "no result, and nothing to poll");
	ASSERT_EQ(ext->bss->thread_resumed, resumed + 2, "resumed, results");
	ASSERT_EQ(run_null(drv->progs.test_ctl, NAPI_TEST_POLLS, NULL), total + 1,
		  "polls that completed, results");

	/* the same with BPF_NAPI_POLL_F_BUSY: the call starts no busy poll of the idle NAPI */
	*thr.flags = BPF_NAPI_POLL_F_BUSY;
	calls = thr.calls[CALL_TURN];
	results = thr.ok[CALL_TURN];
	total = run_null(drv->progs.test_ctl, NAPI_TEST_POLLS, NULL);
	ASSERT_GT(run_null(drv->progs.test_run, 1, NULL), 0, "polls, results, busy");
	wait_ge(&thr.calls[CALL_TURN], calls + 2, "calls behind a turn, busy");
	usleep(50000);
	ASSERT_EQ(thr.ok[CALL_TURN], results + 2, "results, busy");
	ASSERT_EQ(thr.last[CALL_TURN], 3, "the last result, busy");
	ASSERT_EQ(run_null(drv->progs.test_ctl, NAPI_TEST_POLLS, NULL), total + 1,
		  "polls that completed, results, busy");
	*thr.flags = 0;

	/*
	 * the thread calls behind the second turn only: it gets the result of the later turn,
	 * no sum, and gets it once
	 */
	two_turns(drv, "polls, two turns");
	total = run_null(drv->progs.test_ctl, NAPI_TEST_POLLS, NULL);
	results = thr.ok[CALL_EMPTY];
	if (ask("ask, two turns")) {
		ASSERT_EQ(thr.last[CALL_EMPTY], 3, "the result of the later turn");
		ASSERT_EQ(thr.ok[CALL_EMPTY], results + 1, "results, two turns");
	}
	if (ask("ask again, two turns"))
		ASSERT_EQ(thr.last[CALL_EMPTY], -EAGAIN, "one result");
	ASSERT_EQ(run_null(drv->progs.test_ctl, NAPI_TEST_POLLS, NULL), total,
		  "polls that completed, two turns");

	/* an unbind forgets the result, and the thread that is bound again has none */
	two_turns(drv, "polls, unbind");
	ASSERT_OK(run_prog(thr.unbind_server, 0, id, 0), "unbind_server, result");
	ASSERT_OK(run_prog(thr.bind_server, 0, id, 0), "bind_server, result");
	if (ask("ask, unbind"))
		ASSERT_EQ(thr.last[CALL_EMPTY], -EAGAIN, "no result behind an unbind");

	/* a turn that hands the poll back leaves no result, and forgets the one before it */
	two_turns(drv, "polls, handed back");
	ext->bss->thread_cont = MODE_HANDS_BACK;
	handed = ext->bss->handed;
	ASSERT_GT(run_null(drv->progs.test_run, 1, NULL), 0, "polls, handed back by a turn");
	ASSERT_GT(ext->bss->handed, handed, "handed back by a turn");
	usleep(50000);
	ext->bss->thread_cont = 0;
	if (ask("ask, handed back"))
		ASSERT_EQ(thr.last[CALL_EMPTY], -EAGAIN, "no result behind a poll handed back");

	/*
	 * the kernel takes back a poll that the thread does not serve, when the lease of the
	 * queue runs out after a second, and forgets the result with it
	 */
	two_turns(drv, "polls, lease");
	*thr.paused = 1;
	resumed = ext->bss->thread_resumed;
	total = run_null(drv->progs.test_ctl, NAPI_TEST_POLLS, NULL);
	ASSERT_GT(run_null(drv->progs.test_run, 1, NULL), 0, "polls, taken back");
	ASSERT_EQ(run_null(drv->progs.test_ctl, NAPI_TEST_POLLS, NULL), total + 1,
		  "polls that completed, taken back");
	ASSERT_EQ(ext->bss->thread_resumed, resumed, "resumed, taken back");
	*thr.paused = 0;
	if (ask("ask, taken back"))
		ASSERT_EQ(thr.last[CALL_EMPTY], -EAGAIN, "no result behind a poll taken back");

	*thr.polls_too = 0;
	run_null(drv->progs.test_ctl, NAPI_TEST_RX, NULL);
	run_null(drv->progs.test_ctl, NAPI_TEST_MORE, NULL);
}

/*
 * The queue "thread" on the test NAPI. The queue declines a poll that the driver's poll
 * schedules itself: the poller is not through with the NAPI, and keeps it. The polls behind
 * a poll that used its budget are entered in the thread, and the entry puts each where it
 * likes.
 */
static void queue_thread_device(struct napi_ext_null *drv, int id)
{
	__u64 resumed, declined, enqueued, entries, of_thread, in_softirq, polls, total;
	__u64 results, more;

	if (!server_start(&thr, id))
		goto out;
	ext->bss->thread_cont = 0;
	ext->bss->repoll_set = 0;
	ext->bss->mode = MODE_THREAD;

	/*
	 * the thread's poll finds a schedule that was missed, and schedules the NAPI from
	 * inside: the queue declines, and the entry suspends that poll into the queue
	 * "softirq", of the CPU of the thread
	 */
	resumed = ext->bss->thread_resumed;
	declined = ext->bss->declined;
	missed(drv, "missed, queue thread", 20);
	ASSERT_EQ(ext->bss->thread_resumed, resumed + 20, "resumed, missed, queue thread");
	ASSERT_EQ(ext->bss->declined, declined + 20, "declined, missed, queue thread");

	/*
	 * or the entry ends natively there: that poll is pending natively at the thread that
	 * polls, which runs it with bpf_napi_poll(). No other task polls before the thread
	 * is out of the driver. bpf_napi_poll() leaves a poll that came into the queue
	 * meanwhile, and polls nothing then: the continuation runs for every poll that the
	 * entry suspended. The thread calls bpf_napi_poll() behind each turn too: that call
	 * polls nothing, and returns the result of the turn.
	 */
	ext->bss->decline_native = 1;
	*thr.polls_too = 1;
	resumed = ext->bss->thread_resumed;
	declined = ext->bss->declined;
	polls = thr.ok[CALL_EMPTY] - thr.none[CALL_EMPTY];
	results = thr.ok[CALL_TURN];
	missed(drv, "missed, queue thread, natively", 0);
	ASSERT_EQ(ext->bss->declined, declined + 20, "declined, missed, natively");
	ASSERT_EQ(ext->bss->thread_resumed, resumed + 20, "resumed, missed, natively");
	ASSERT_EQ(thr.ok[CALL_EMPTY] - thr.none[CALL_EMPTY], polls + 20,
		  "native polls of the thread, missed");
	wait_ge(&thr.ok[CALL_TURN], results + ext->bss->thread_resumed - resumed,
		"results, missed, natively");
	ASSERT_EQ(thr.ok[CALL_TURN] - results, ext->bss->thread_resumed - resumed,
		  "a result for each turn, missed, natively");
	ext->bss->decline_native = 0;
	*thr.polls_too = 0;

	/* softirq's poll does the same: the queue declines, and softirq keeps the NAPI */
	declined = ext->bss->declined;
	enqueued = ext->bss->thread_enqueued;
	if (inside(drv, MODE_INSIDE_THREAD)) {
		ASSERT_EQ(ext->bss->declined, declined + 20, "declined, inside softirq's poll");
		ASSERT_EQ(ext->bss->thread_enqueued, enqueued, "enqueued, inside softirq's poll");
		ASSERT_EQ(ext->bss->resumed, ext->bss->enqueued, "resumed, inside softirq's poll");
	}

	/* each schedule is polled four times, and every one of the polls waits for the thread */
	run_null(drv->progs.test_ctl, NAPI_TEST_MORE | 3 << 16, NULL);
	ext->bss->mode = MODE_THREAD;
	resumed = ext->bss->thread_resumed;
	entries = ext->bss->entries[BPF_NAPI_REPOLL];
	of_thread = ext->bss->thread_repolls;
	ASSERT_GT(run_null(drv->progs.test_run, 10, NULL), 0, "polls, queue thread");
	ASSERT_EQ(ext->bss->entries[BPF_NAPI_REPOLL], entries + 30, "entries, repoll, queue thread");
	ASSERT_EQ(ext->bss->thread_repolls, of_thread + 30, "repolls of the thread, queue thread");
	ASSERT_EQ(ext->bss->thread_resumed, resumed + 40, "resumed, repolls in the queue");

	/* the first repoll moves the NAPI to the queue "softirq", which has the others */
	ext->bss->repoll_mode = MODE_ENQUEUE;
	ext->bss->repoll_set = 1;
	resumed = ext->bss->thread_resumed;
	in_softirq = ext->bss->resumed;
	ASSERT_GT(run_null(drv->progs.test_run, 10, NULL), 0, "polls, repolls to softirq");
	ASSERT_EQ(ext->bss->thread_resumed, resumed + 10, "resumed, repolls to softirq");
	ASSERT_EQ(ext->bss->resumed, in_softirq + 30, "resumed in softirq, repolls to softirq");

	/* softirq has the first poll, and its repoll goes to the queue "thread" */
	ext->bss->mode = MODE_ENQUEUE;
	ext->bss->repoll_mode = MODE_THREAD;
	resumed = ext->bss->thread_resumed;
	in_softirq = ext->bss->resumed;
	ASSERT_GT(run_null(drv->progs.test_run, 10, NULL), 0, "polls, repolls from softirq");
	ASSERT_EQ(ext->bss->resumed, in_softirq + 10, "resumed in softirq, repolls from softirq");
	ASSERT_EQ(ext->bss->thread_resumed, resumed + 30, "resumed, repolls from softirq");

	/*
	 * the entry leaves the repoll to the kernel: it is pending natively at the thread,
	 * which polls it with bpf_napi_poll(). That call leaves a poll that came into the
	 * queue meanwhile, so the continuation runs for the first poll of every schedule. The
	 * call behind a turn returns the result of the turn, and says "more" for the repoll
	 * that is pending natively.
	 */
	*thr.polls_too = 1;
	ext->bss->mode = MODE_THREAD;
	ext->bss->repoll_mode = MODE_NATIVE;
	resumed = ext->bss->thread_resumed;
	polls = thr.ok[CALL_EMPTY] - thr.none[CALL_EMPTY];
	results = thr.ok[CALL_TURN];
	more = thr.more[CALL_TURN];
	total = run_null(drv->progs.test_ctl, NAPI_TEST_POLLS, NULL);
	ASSERT_GT(run_null(drv->progs.test_run, 10, NULL), 0, "polls, repolls natively");
	ASSERT_EQ(run_null(drv->progs.test_ctl, NAPI_TEST_POLLS, NULL), total + 10,
		  "polls that completed, repolls natively");
	ASSERT_EQ(ext->bss->thread_resumed, resumed + 10, "resumed, repolls natively");
	ASSERT_EQ(thr.ok[CALL_EMPTY] - thr.none[CALL_EMPTY], polls + 30,
		  "native polls of the thread");
	wait_ge(&thr.ok[CALL_TURN], results + ext->bss->thread_resumed - resumed,
		"results, repolls natively");
	ASSERT_EQ(thr.ok[CALL_TURN] - results, ext->bss->thread_resumed - resumed,
		  "a result for each turn, repolls natively");
	ASSERT_EQ(thr.more[CALL_TURN] - more, thr.ok[CALL_TURN] - results,
		  "results that said more, repolls natively");
	*thr.polls_too = 0;

	ext->bss->repoll_set = 0;
	run_null(drv->progs.test_ctl, NAPI_TEST_MORE, NULL);
	turns(drv, id);
	ASSERT_EQ(ext->bss->thread_in_softirq, 0, "ran in softirq");
	ASSERT_EQ(ext->bss->no_frame, 0, "no_frame, queue thread");
	ASSERT_OK(server_stop(&thr, id), "stop_server");
out:
	server_stop(&thr, id);
}

/* Wait until the test NAPI was polled @want times in all */
static bool wait_polls(struct napi_ext_null *drv, __u64 want, const char *what)
{
	int i;

	for (i = 0; i < 3000 && run_null(drv->progs.test_ctl, NAPI_TEST_POLLS, NULL) < want; i++)
		usleep(1000);
	return ASSERT_EQ(run_null(drv->progs.test_ctl, NAPI_TEST_POLLS, NULL), want, what);
}

/*
 * A poll that arrives between a look at the queue "thread" and bpf_napi_poll(). The round
 * of a program that serves a NAPI is a look at the queue and, where that finds nothing, a
 * call of bpf_napi_poll() for what is pending natively. The task of the test goes through
 * that round step by step, and schedules the test NAPI between the two: the entry suspends
 * the poll into the queue. bpf_napi_poll() leaves it there, polls nothing and says "more",
 * and the next look takes the poll out: the continuation runs. The thread of the NAPI is
 * paused, so nobody else takes the poll.
 */
static void looked(struct napi_ext_null *drv, int id)
{
	const __u64 flags[] = { 0, BPF_NAPI_POLL_F_BUSY };
	__u64 total, enqueued, resumed, polled;
	int i;

	*thr.paused = 1;
	if (!server_start(&thr, id))
		goto out;
	ext->bss->thread_cont = 0;
	ext->bss->repoll_set = 0;
	ext->bss->mode = MODE_THREAD;
	for (i = 0; i < ARRAY_SIZE(flags); i++) {
		total = run_null(drv->progs.test_ctl, NAPI_TEST_POLLS, NULL);
		enqueued = ext->bss->thread_enqueued;
		resumed = ext->bss->thread_resumed;
		polled = ext->bss->thread_polled;
		ASSERT_EQ(run_prog(thr.serve_once, 0, id, 0), 0, "the look finds nothing");
		run_null(drv->progs.test_ctl, NAPI_TEST_SCHED, NULL);
		ASSERT_EQ(ext->bss->thread_enqueued, enqueued + 1, "suspended behind the look");
		ASSERT_EQ(run_prog(pool->progs.poll_napi, 0, id, flags[i]), BPF_NAPI_POLL_MORE,
			  "bpf_napi_poll() says more, and no work");
		ASSERT_EQ(run_null(drv->progs.test_ctl, NAPI_TEST_POLLS, NULL), total,
			  "bpf_napi_poll() polled nothing");
		ASSERT_EQ(ext->bss->thread_resumed, resumed, "resumed by bpf_napi_poll()");
		/* and again: the poll stays where it is */
		ASSERT_EQ(run_prog(pool->progs.poll_napi, 0, id, flags[i]), BPF_NAPI_POLL_MORE,
			  "bpf_napi_poll() says more, again");
		ASSERT_EQ(run_prog(thr.serve_once, 0, id, 0), 1, "the next look finds the poll");
		ASSERT_EQ(ext->bss->thread_resumed, resumed + 1, "resumed by the look");
		ASSERT_EQ(ext->bss->thread_polled, polled + 1, "polled by the continuation");
		ASSERT_EQ(ext->bss->thread_tid, sys_gettid(), "ran in the task of the test");
		wait_polls(drv, total + 1, "polls, behind the look");
		ASSERT_EQ(run_prog(pool->progs.poll_napi, 0, id, flags[i] & ~BPF_NAPI_POLL_F_BUSY),
			  -EAGAIN, "nothing waits, and nothing is pending");
	}
	ASSERT_EQ(ext->bss->destroyed + ext->bss->destroy_polled, 0, "destroy functions");
	ASSERT_OK(server_stop(&thr, id), "stop_server, looked");
out:
	server_stop(&thr, id);
}

/* The thread of the test NAPI serves one schedule in one turn, and does not ask for the result */
static void one_turn(struct napi_ext_null *drv, const char *what)
{
	__u64 resumed = ext->bss->thread_resumed;

	*thr.paused = 0;
	*thr.polls_too = 0;
	ext->bss->mode = MODE_THREAD;
	ASSERT_GT(run_null(drv->progs.test_run, 1, NULL), 0, what);
	wait_ge(&ext->bss->thread_resumed, resumed + 1, what);
	/* the thread is through with the turn, and parks */
	usleep(50000);
}

/*
 * What the kernel forgets. A turn of the thread leaves the result of its poll for the next
 * bpf_napi_poll() of the thread. The result is of a poll that the thread ran. Where the
 * kernel takes the NAPI, or a poll of it, from the thread, softirq polls after that turn,
 * and the result is no answer to the thread's next call: the kernel forgets it. Each poll
 * of the test NAPI receives three packets, so a result that was kept would say 3.
 */
static void forgotten(struct napi_ext_null *drv, int id)
{
	__u64 total, ok, enqueued;

	if (!server_start(&thr, id))
		goto out;
	ext->bss->thread_cont = 0;
	ext->bss->repoll_set = 0;
	run_null(drv->progs.test_ctl, NAPI_TEST_RX | 3 << 16, NULL);

	/*
	 * the watchdog: a poll is pending natively at the thread, which does not poll. The
	 * kernel takes the scheduling from the thread after a second, and softirq polls.
	 */
	one_turn(drv, "a turn, before the watchdog");
	*thr.paused = 1;
	ext->bss->mode = MODE_AT;
	ext->bss->where = BPF_NAPI_THREAD;
	total = run_null(drv->progs.test_ctl, NAPI_TEST_POLLS, NULL);
	run_null(drv->progs.test_ctl, NAPI_TEST_SCHED, NULL);
	wait_polls(drv, total + 1, "polled by softirq, behind the watchdog");
	ok = thr.ok[CALL_EMPTY];
	*thr.paused = 0;
	ask("ask, behind the watchdog");
	ASSERT_EQ(thr.last[CALL_EMPTY], -ECANCELED, "no result behind the watchdog");
	ASSERT_EQ(thr.ok[CALL_EMPTY], ok, "results behind the watchdog");
	*thr.polls_too = 0;
	/* a bind gives the scheduling back */
	if (!ASSERT_OK(run_prog(thr.bind_server, 0, id, 0), "bind_server, behind the watchdog"))
		goto out;

	/*
	 * a detach: a poll waits in the queue for the thread, which does not serve. The
	 * kernel takes that poll back, and softirq polls before the detach returns.
	 */
	one_turn(drv, "a turn, before the detach");
	*thr.paused = 1;
	enqueued = ext->bss->thread_enqueued;
	total = run_null(drv->progs.test_ctl, NAPI_TEST_POLLS, NULL);
	run_null(drv->progs.test_ctl, NAPI_TEST_SCHED, NULL);
	ASSERT_EQ(ext->bss->thread_enqueued, enqueued + 1, "waits in the queue, before the detach");
	detach();
	wait_polls(drv, total + 1, "polled by softirq, at the detach");
	ok = thr.ok[CALL_EMPTY];
	*thr.paused = 0;
	ask("ask, behind the detach");
	ASSERT_EQ(thr.last[CALL_EMPTY], -EAGAIN, "no result behind the detach");
	ASSERT_EQ(thr.ok[CALL_EMPTY], ok, "results behind the detach");
	*thr.polls_too = 0;
	if (!attach())
		goto out;

	/* a turn whose result nothing took away is still there for the thread */
	one_turn(drv, "a turn, kept");
	ok = thr.ok[CALL_EMPTY];
	ask("ask, kept");
	ASSERT_EQ(thr.last[CALL_EMPTY], 3, "the result of the turn");
	ASSERT_EQ(thr.ok[CALL_EMPTY], ok + 1, "results, kept");
	*thr.polls_too = 0;
	ASSERT_OK(server_stop(&thr, id), "stop_server, forgotten");
out:
	run_null(drv->progs.test_ctl, NAPI_TEST_RX, NULL);
	server_stop(&thr, id);
}

/*
 * A NAPI that moves to another thread during a continuation's poll. The thread of the NAPI
 * calls the continuation, which is in the driver's poll when the NAPI is bound to a thread
 * of the pool. The poll finds a schedule that was missed, so the NAPI is pending natively
 * when the poll is over. The result of the turn is for the thread of the NAPI, and the
 * thread that polled is not that any more: the turn leaves none. The new thread polls what
 * is pending natively, and its call is a poll of its own. The old thread has no result
 * either. Each poll receives three packets, so a result would say 3 without a poll.
 * Nothing runs on a machine with one CPU, where the bind cannot run during the poll.
 */
static void rebound(struct napi_ext_null *drv, int id)
{
	__u64 total, resumed, of_pool, work, ok;
	cpu_set_t old, one;

	if (libbpf_num_possible_cpus() < 2)
		return;
	sched_getaffinity(0, sizeof(old), &old);
	CPU_ZERO(&one);
	CPU_SET(0, &one);
	if (!ASSERT_OK(sched_setaffinity(0, sizeof(one), &one), "this task on a CPU, rebound"))
		return;
	if (!server_start(&thr, id))
		goto out;
	SYS_NOFAIL("for p in $(pgrep '^bpfk/'); do taskset -pc 1 $p > /dev/null; done");
	pool->bss->paused[0] = 1;
	*thr.polls_too = 0;
	ext->bss->thread_cont = 0;
	ext->bss->repoll_set = 0;
	ext->bss->decline_native = 1;
	ext->bss->mode = MODE_THREAD;
	run_null(drv->progs.test_ctl, NAPI_TEST_RX | 3 << 16, NULL);
	/* the poll stays in the driver for half a second behind the completion that fails */
	run_null(drv->progs.test_ctl, NAPI_TEST_TAIL_MS | 500 << 16, NULL);
	run_null(drv->progs.test_ctl, NAPI_TEST_MISS, NULL);

	total = run_null(drv->progs.test_ctl, NAPI_TEST_POLLS, NULL);
	resumed = ext->bss->thread_resumed;
	of_pool = pool->bss->polls[0];
	work = pool->bss->work[0];
	run_null(drv->progs.test_ctl, NAPI_TEST_SCHED, NULL);
	wait_ge(&ext->bss->thread_resumed, resumed + 1, "the continuation runs");
	if (!ASSERT_OK(run_prog(pool->progs.bind_napi, 0, id, 0), "bind in the poll"))
		goto out;
	ASSERT_EQ(run_null(drv->progs.test_ctl, NAPI_TEST_POLLS, NULL), total,
		  "the poll is not over at the bind");
	wait_polls(drv, total + 1, "the poll of the continuation");
	usleep(50000);
	ASSERT_EQ(pool->bss->polls[0], of_pool, "calls of the new thread, paused");

	/* the new thread polls what the poll found missed */
	pool->bss->paused[0] = 0;
	ASSERT_GE(run_prog(pool->progs.wake_poller, 0, 0, 0), 0, "wake_poller, rebound");
	wait_polls(drv, total + 2, "the poll of the new thread");
	usleep(50000);
	ASSERT_EQ(pool->bss->polls[0], of_pool + 1, "calls of the new thread");
	ASSERT_EQ(pool->bss->work[0], work + 3, "work of the new thread");

	/* the old thread asks: the NAPI is not its own, and nothing is pending */
	ok = thr.ok[CALL_EMPTY];
	ask("ask, rebound");
	ASSERT_EQ(thr.last[CALL_EMPTY], -EAGAIN, "no result for the old thread");
	ASSERT_EQ(thr.ok[CALL_EMPTY], ok, "results of the old thread");
	ASSERT_EQ(run_null(drv->progs.test_ctl, NAPI_TEST_POLLS, NULL), total + 2, "polls, rebound");
	ASSERT_OK(run_prog(pool->progs.unbind_napi, 0, id, 0), "unbind from the pool, rebound");
	ASSERT_OK(server_stop(&thr, id), "stop_server, rebound");
out:
	pool->bss->paused[0] = 0;
	ext->bss->decline_native = 0;
	run_null(drv->progs.test_ctl, NAPI_TEST_NO_MISS, NULL);
	run_null(drv->progs.test_ctl, NAPI_TEST_TAIL, NULL);
	run_null(drv->progs.test_ctl, NAPI_TEST_RX, NULL);
	run_prog(pool->progs.unbind_napi, 0, id, 0);
	server_stop(&thr, id);
	sched_setaffinity(0, sizeof(old), &old);
}

/*
 * The end of the thread that serves the queue "thread". A poll waits there, and the body of
 * the BPF kthread that last found the queue empty ends. The keeper gives the poll back then, with
 * the cause "server", and softirq polls: the poll does not wait for its lease, which is a
 * second. The tracepoint of the keeper says why each poll came back. The queue declines from
 * there on, until a program asks it again.
 *
 * First the NAPI is bound to a thread of the pool, which is paused, and another thread serves
 * the queue. Nothing unbinds the NAPI where that thread ends. Then the thread that the NAPI
 * is bound to serves, and the test stops it with no unbind first. Its end gives the poll
 * back, and the unbind behind it finds nothing to take back.
 */
static void server_ends(struct napi_ext_null *drv, int id)
{
	__u64 total, resumed, enqueued, declined, lease, closed, ended;
	struct bpf_link *back;

	back = bpf_program__attach(ext->progs.given_back);
	if (!ASSERT_OK_PTR(back, "attach given_back"))
		return;
	pool->bss->paused[0] = 1;
	*thr.napi_id = id;
	*thr.polls_too = 0;
	ext->bss->thread_cont = 0;
	ext->bss->repoll_set = 0;
	ext->bss->mode = MODE_THREAD;
	if (!ASSERT_OK(run_prog(pool->progs.bind_napi, 0, id, 0), "bind to the pool, server") ||
	    !ASSERT_OK(run_prog(thr.create_server, 0, 0, 0), "create_server, not bound"))
		goto out;
	total = run_null(drv->progs.test_ctl, NAPI_TEST_POLLS, NULL);
	resumed = ext->bss->thread_resumed;
	run_null(drv->progs.test_ctl, NAPI_TEST_SCHED, NULL);
	/* the entry wakes the thread that the NAPI is bound to, and this one serves */
	ASSERT_GE(run_prog(thr.wake_server, 0, 0, 0), 0, "wake_server, not bound");
	wait_ge(&ext->bss->thread_resumed, resumed + 1, "served by another thread");
	wait_polls(drv, total + 1, "polls, served by another thread");
	/* the thread finds the queue empty, and parks */
	usleep(50000);

	enqueued = ext->bss->thread_enqueued;
	lease = ext->bss->back_lease;
	ended = ext->bss->back_server;
	run_null(drv->progs.test_ctl, NAPI_TEST_SCHED, NULL);
	ASSERT_EQ(ext->bss->thread_enqueued, enqueued + 1, "suspended for the server");
	usleep(100000);
	ASSERT_EQ(run_null(drv->progs.test_ctl, NAPI_TEST_POLLS, NULL), total + 1,
		  "the poll waits for the server");
	ASSERT_EQ(run_prog(thr.stop_server, 0, 0, 0), 0, "stop_server, with a poll");
	wait_polls(drv, total + 2, "polled at the end of the server");
	ASSERT_EQ(ext->bss->back_server, ended + 1, "given back for the end of the server");
	ASSERT_EQ(ext->bss->back_lease, lease, "given back for the lease");
	ASSERT_EQ(ext->bss->thread_resumed, resumed + 1, "resumed, end of the server");

	/* the NAPI is bound still, and its queue declines */
	declined = ext->bss->declined;
	run_null(drv->progs.test_ctl, NAPI_TEST_SCHED, NULL);
	wait_polls(drv, total + 3, "polls, stalled");
	ASSERT_GT(ext->bss->declined, declined, "declined, stalled");
	ASSERT_EQ(ext->bss->thread_enqueued, enqueued + 1, "enqueued, stalled");
	/* a program asks, and the queue takes the next poll */
	ASSERT_EQ(run_prog(thr.serve_once, 0, id, 0), 0, "serve_once, stalled");
	run_null(drv->progs.test_ctl, NAPI_TEST_SCHED, NULL);
	ASSERT_EQ(ext->bss->thread_enqueued, enqueued + 2, "enqueued, asked again");
	ASSERT_EQ(run_prog(thr.serve_once, 0, id, 0), 1, "serve_once, asked again");
	wait_polls(drv, total + 4, "polls, asked again");
	ASSERT_OK(run_prog(pool->progs.unbind_napi, 0, id, 0), "unbind from the pool, server");

	/* the thread of the NAPI serves, and ends with a poll in its queue */
	if (!server_start(&thr, id))
		goto out;
	total = run_null(drv->progs.test_ctl, NAPI_TEST_POLLS, NULL);
	resumed = ext->bss->thread_resumed;
	run_null(drv->progs.test_ctl, NAPI_TEST_SCHED, NULL);
	wait_ge(&ext->bss->thread_resumed, resumed + 1, "served by the thread of the NAPI");
	wait_polls(drv, total + 1, "polls, served by the thread of the NAPI");
	*thr.paused = 1;
	usleep(50000);
	enqueued = ext->bss->thread_enqueued;
	lease = ext->bss->back_lease;
	closed = ext->bss->back_close;
	ended = ext->bss->back_server;
	run_null(drv->progs.test_ctl, NAPI_TEST_SCHED, NULL);
	ASSERT_EQ(ext->bss->thread_enqueued, enqueued + 1, "suspended for the thread of the NAPI");
	usleep(100000);
	ASSERT_EQ(run_null(drv->progs.test_ctl, NAPI_TEST_POLLS, NULL), total + 1,
		  "the poll waits for the thread of the NAPI");
	ASSERT_EQ(run_prog(thr.stop_server, 0, 0, 0), 0, "stop_server, bound, with a poll");
	wait_polls(drv, total + 2, "polled at the end of the thread of the NAPI");
	ASSERT_EQ(ext->bss->back_server, ended + 1, "given back for the end of the thread");
	ASSERT_EQ(ext->bss->back_close, closed, "given back for the unbind");
	ASSERT_EQ(ext->bss->back_lease, lease, "given back for the lease, bound");
	/* the end of the thread unbound the NAPI */
	declined = ext->bss->declined;
	run_null(drv->progs.test_ctl, NAPI_TEST_SCHED, NULL);
	wait_polls(drv, total + 3, "polls, unbound by the end of the thread");
	ASSERT_GT(ext->bss->declined, declined, "declined, unbound by the end of the thread");
	ASSERT_EQ(ext->bss->back_other, 0, "given back for another cause");
out:
	pool->bss->paused[0] = 0;
	run_prog(pool->progs.unbind_napi, 0, id, 0);
	server_stop(&thr, id);
	bpf_link__destroy(back);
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
	if (!ext_load("napi_ext__load") || !attach())
		goto out;
	ext->bss->mode = MODE_ENQUEUE;
	ext->bss->where = BPF_NAPI_SOFTIRQ;
	missed(drv, "missed, softirq", 40);

	pool->bss->napi_id = id;
	if (!ASSERT_OK(run_prog(pool->progs.create_poller, 0, 0, 0), "create_poller") ||
	    !ASSERT_OK(run_prog(pool->progs.bind_napi, 0, id, 0), "bind_napi"))
		goto out;
	ext->bss->mode = MODE_AT;
	ext->bss->where = BPF_NAPI_THREAD;
	polls = pool->bss->polls[0];
	missed(drv, "missed, thread", 0);
	ASSERT_GE(pool->bss->polls[0], polls + 40, "polls of the thread, missed");
	inside(drv, MODE_INSIDE);
	repolls(drv);
	ASSERT_OK(run_prog(pool->progs.unbind_napi, 0, id, 0), "unbind");
	queue_thread_device(drv, id);
	looked(drv, id);
	forgotten(drv, id);
	rebound(drv, id);
	server_ends(drv, id);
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

static char cap_log[16 * 1024];

/*
 * Load @obj as a loader that has no CAP_NET_ADMIN: all of it, or the syscall program @only
 * alone. Returns what the load returned. The log of the program that failed is in cap_log.
 */
static int load_without_cap(struct bpf_object *obj, const struct bpf_program *only)
{
	struct bpf_program *prog;
	struct bpf_map *map;
	__u64 caps = 0;
	int err;

	bpf_object__for_each_program(prog, obj) {
		bpf_program__set_log_buf(prog, cap_log, sizeof(cap_log));
		if (only && bpf_program__type(prog) != BPF_PROG_TYPE_STRUCT_OPS)
			bpf_program__set_autoload(prog, prog == only);
	}
	/* libbpf loads the members of the struct_ops maps that it creates. */
	bpf_object__for_each_map(map, obj)
		if (only && bpf_map__type(map) == BPF_MAP_TYPE_STRUCT_OPS)
			bpf_map__set_autocreate(map, false);
	cap_log[0] = '\0';
	if (!ASSERT_OK(cap_disable_effective(1ULL << CAP_NET_ADMIN, &caps), "drop CAP_NET_ADMIN"))
		return 0;
	err = bpf_object__load(obj);
	ASSERT_OK(cap_enable_effective(caps, NULL), "restore CAP_NET_ADMIN");
	return err;
}

/*
 * The path "napi" states CAP_NET_ADMIN, see net/core/napi_graph.h. A loader without the
 * capability gets no program of the path loaded: the verifier refuses the entry, and a
 * program that takes a poll out of the queue "thread". Every other subtest loads them with
 * the capability.
 */
static void test_capability(void)
{
	struct napi_ext_null *null = napi_ext_null__open();

	if (!ASSERT_OK_PTR(null, "napi_ext_null__open"))
		return;
	ASSERT_EQ(load_without_cap(null->obj, NULL), -EPERM, "the entries, no CAP_NET_ADMIN");
	ASSERT_HAS_SUBSTR(cap_log,
			  "the program is an entry of path napi, which needs capability 12",
			  "log of an entry");
	napi_ext_null__destroy(null);

	null = napi_ext_null__open();
	if (!ASSERT_OK_PTR(null, "napi_ext_null__open, server"))
		return;
	ASSERT_EQ(load_without_cap(null->obj, null->progs.serve_once), -EPERM,
		  "a server, no CAP_NET_ADMIN");
	ASSERT_HAS_SUBSTR(cap_log,
			  "the program calls a kfunc of path napi, which needs capability 12",
			  "log of a server");
	napi_ext_null__destroy(null);
}

void test_napi_ext(void)
{
	struct nstoken *tok = NULL;
	socklen_t len = sizeof(napi_id);
	int err;

	/* the programs that the graph refuses, each as a subtest of its name */
	RUN_TESTS(napi_ext_fail);
	RUN_TESTS(napi_ext_thread_fail);
	if (test__start_subtest("crossing"))
		test_crossing();
	if (test__start_subtest("device"))
		test_device();
	if (test__start_subtest("capability"))
		test_capability();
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
	    !ext_load("napi_ext__load") || !attach())
		goto out;

	softirq();
	unwound();
	thread();
	taken_back();
	queue_thread();

	/* and through the pointers of the extension and of the frame, as the calls were first */
	detach();
	napi_ext__destroy(ext);
	ext = napi_ext__open();
	if (!ASSERT_OK_PTR(ext, "napi_ext__open, indirect"))
		goto out;
	ext->struct_ops.napi_ext->ifindex = if_nametoindex("veth_dst");
	ext->struct_ops.napi_ext->flags = BPF_NAPI_OPS_F_INDIRECT;
	if (!ext_load("napi_ext__load, indirect") || !attach())
		goto out;
	softirq();
	unwound();

	/* the device goes with the extension on it, and a poll of it pending */
	ext->bss->where = BPF_NAPI_SOFTIRQ;
	ASSERT_TRUE(ping(tx, rx), "ping at the end");
	/* that poll waits in the queue "thread", for a thread that does not serve */
	if (server_start(&thr, napi_id)) {
		__u64 resumed = ext->bss->thread_resumed;

		ext->bss->mode = MODE_THREAD;
		usleep(50000);
		ASSERT_TRUE(ping(tx, rx), "ping, thread, indirect entry");
		ASSERT_GT(ext->bss->thread_resumed, resumed, "resumed, indirect entry");
		*thr.paused = 1;
		usleep(50000);
		ASSERT_FALSE(ping(tx, rx), "ping waits for the thread, at the end");
	}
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
