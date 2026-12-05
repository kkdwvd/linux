// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

/*
 * The takes of the subflows of an MPTCP connection, see net/mptcp/take.c and
 * progs/mptcp_take.c.
 *
 * An MPTCP connection of two subflows asks that its sends leave the push to takes. An
 * extension suspends the take of each subflow into a queue, and two BPF threads serve the
 * queues. The test checks what arrives, byte by byte, and who pushed it: the threads, from
 * the resume function of a take or from its destroy function, the sender where the extension
 * leaves a take to it, and the kernel for a take that a thread drops, that nobody serves for
 * the lease of the queue, that is pending when its thread ends, and that is pending when the
 * extension goes away. Nobody pushes for a take whose subflow leaves its connection, and the
 * subflow does not leave while a thread has its take. A take that a thread ended pushes
 * nothing once its subflow has left. A plain TCP connection cannot ask. A task without
 * CAP_NET_ADMIN loads no program of the extension. Once every program is freed, a send of
 * the connection asks for no take.
 *
 * The programs of progs/mptcp_take_fail.c leave the graph of the take, and the verifier does
 * not load them.
 *
 * One extension is attached at a time, so the test is serial.
 */
#include <pthread.h>
#include <test_progs.h>
#include "cap_helpers.h"
#include "cgroup_helpers.h"
#include "network_helpers.h"
#include "mptcp_take.skel.h"
#include "mptcp_take_fail.skel.h"

#ifndef IPPROTO_MPTCP
#define IPPROTO_MPTCP 262
#endif
#ifndef SOL_MPTCP
#define SOL_MPTCP 284
#endif
#ifndef MPTCP_INFO
#define MPTCP_INFO 1
#endif

#define CG_NAME "/mptcp_take"
#define NS_TEST "mptcp_take_ns"
#define ADDR_1 "10.0.1.1"
#define ADDR_2 "10.0.1.2"
#define Q0 6
#define Q1 7
#define WRITE 4096
#define BIG_WRITE (1 << 20)
#define TOTAL (4 << 20)
#define SMALL (64 << 10)

/* Mirrors struct take_args in progs/mptcp_take.c. */
struct take_args {
	__u32 worker;
};

struct take_test {
	struct mptcp_take *skel;
	int client;
	int server;
	unsigned char *buf;
};

static int run_prog(struct bpf_program *prog, __u32 worker)
{
	struct take_args args = { .worker = worker };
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

/* The counter @name of MPTCP in this network namespace, or -1. */
static long mib(const char *name)
{
	static char names[8192], vals[8192];
	char *n, *v, *sn, *sv;
	long ret = -1;
	FILE *f;

	f = fopen("/proc/net/netstat", "r");
	if (!f)
		return -1;
	while (fgets(names, sizeof(names), f) && fgets(vals, sizeof(vals), f)) {
		if (strncmp(names, "MPTcpExt:", 9))
			continue;
		n = strtok_r(names, " \n", &sn);
		v = strtok_r(vals, " \n", &sv);
		while (n && v) {
			if (!strcmp(n, name)) {
				ret = atol(v);
				break;
			}
			n = strtok_r(NULL, " \n", &sn);
			v = strtok_r(NULL, " \n", &sv);
		}
		break;
	}
	fclose(f);
	return ret;
}

/* Wait until the counter @name is above @than, for 3 s at most. */
static bool mib_above(const char *name, long than)
{
	int i;

	for (i = 0; i < 300; i++) {
		if (mib(name) > than)
			return true;
		usleep(10000);
	}
	return false;
}

static unsigned char pattern(size_t i)
{
	return (i * 31 + (i >> 12)) & 0xff;
}

struct sender {
	int fd;
	const unsigned char *buf;
	size_t len, write;
	ssize_t sent;
};

/* Send @len bytes in writes of @write. */
static void *send_all(void *arg)
{
	struct sender *s = arg;
	size_t off = 0;

	while (off < s->len) {
		size_t n = s->len - off < s->write ? s->len - off : s->write;
		ssize_t ret = send(s->fd, s->buf + off, n, 0);

		if (ret <= 0)
			break;
		off += ret;
	}
	s->sent = off;
	return NULL;
}

/* Receive @len bytes and check them against the pattern. */
static bool recv_check(int fd, size_t len)
{
	static unsigned char buf[1 << 16];
	size_t off = 0;

	while (off < len) {
		size_t want = len - off < sizeof(buf) ? len - off : sizeof(buf);
		ssize_t got = recv(fd, buf, want, 0), i;

		if (!ASSERT_GT(got, 0, "recv"))
			return false;
		for (i = 0; i < got; i++)
			if (buf[i] != pattern(off + i)) {
				ASSERT_EQ(buf[i], pattern(off + i), "data");
				return false;
			}
		off += got;
	}
	return true;
}

/*
 * Send @total bytes over the connection of @t in writes of @write, and check them. If @link
 * is set, detach the extension when it has suspended a take. Returns true if all arrived.
 */
static bool transfer(struct take_test *t, size_t total, size_t write, struct bpf_link **link)
{
	struct sender s = { .fd = t->client, .buf = t->buf, .len = total, .write = write };
	__u64 suspended = link ? t->skel->bss->suspended : 0;
	pthread_t thread;
	bool ok;
	int i;

	if (!ASSERT_OK(pthread_create(&thread, NULL, send_all, &s), "pthread_create"))
		return false;
	if (link) {
		for (i = 0; i < 100 && t->skel->bss->suspended == suspended; i++)
			usleep(10000);
		bpf_link__destroy(*link);
		*link = NULL;
	}
	ok = ASSERT_TRUE(recv_check(t->server, total), "recv_check");
	pthread_join(thread, NULL);
	return ASSERT_EQ(s.sent, total, "sent") && ok;
}

/* Wait for the second subflow of the connection. */
static bool two_subflows(int fd)
{
	socklen_t len;
	__u8 subflows;
	int i;

	for (i = 0; i < 50; i++) {
		len = sizeof(subflows);
		if (!getsockopt(fd, SOL_MPTCP, MPTCP_INFO, &subflows, &len) && subflows > 0)
			return true;
		usleep(100000);
	}
	return false;
}

/* No extension is attached: the sender pushes, as a send that does not ask. */
static void test_none(struct take_test *t)
{
	long here = mib("TakeHere"), queued = mib("TakeQueued");

	transfer(t, TOTAL, WRITE, NULL);
	ASSERT_GT(mib("TakeHere"), here, "pushed_here");
	ASSERT_EQ(mib("TakeQueued"), queued, "queued");
	ASSERT_EQ(t->skel->bss->entered, 0, "entered");
}

/* The threads push the subflows of the client, and the sender pushes none. */
static void test_threads(struct take_test *t)
{
	struct mptcp_take__bss *bss = t->skel->bss;
	long run = mib("TakeRun"), here = mib("TakeHere"), queued = mib("TakeQueued");
	long back = mib("TakeBack"), wait = mib("TakeWaitNs");

	transfer(t, TOTAL, WRITE, NULL);
	ASSERT_GT(bss->takes[0] + bss->takes[1], 0, "takes");
	ASSERT_GT(mib("TakeQueued"), queued, "queued");
	ASSERT_GT(mib("TakeRun"), run, "run");
	ASSERT_GT(mib("TakeWaitNs"), wait, "waited");
	ASSERT_EQ(mib("TakeHere"), here, "no_push_here");
	ASSERT_EQ(mib("TakeBack"), back, "no_handback");
	printf("%s: takes %llu + %llu of %llu entries, queued %ld, run %ld, deferred %ld, wait %ld ns, lock waits %ld (%ld ns)\n",
	       __func__, bss->takes[0], bss->takes[1], bss->entered, mib("TakeQueued") - queued,
	       mib("TakeRun") - run, mib("TakeDeferred"), mib("TakeWaitNs"), mib("TakeLockWait"),
	       mib("TakeLockWaitNs"));
}

/*
 * A take at a thread pushes what its subflow takes at a time, and asks the scheduler for the
 * rest. Where the scheduler gives the next chunk to the other subflow, the take enters take()
 * for that subflow. Large writes leave more pending than a subflow takes at a time. Whether a
 * transfer has such a take is up to the scheduler and the timing of the threads, so the test
 * transfers until one shows.
 */
static void test_nested(struct take_test *t)
{
	struct mptcp_take__bss *bss = t->skel->bss;
	__u64 nested = bss->nested;
	int i;

	for (i = 0; i < 20 && bss->nested == nested; i++)
		if (!transfer(t, TOTAL, BIG_WRITE, NULL))
			break;
	ASSERT_GT(bss->nested, nested, "nested");
}

/* take() ends each take at the node "scheduled": the sender pushes. */
static void test_leave(struct take_test *t)
{
	struct mptcp_take__bss *bss = t->skel->bss;
	long here = mib("TakeHere"), queued = mib("TakeQueued");
	__u64 left = bss->left;

	bss->leave = true;
	transfer(t, TOTAL, WRITE, NULL);
	bss->leave = false;
	ASSERT_GT(bss->left, left, "left");
	ASSERT_GT(mib("TakeHere"), here, "pushed_here");
	ASSERT_EQ(mib("TakeQueued"), queued, "queued");
}

/* take() suspends each take into an instance that does not exist: the sender pushes. */
static void test_bad_queue(struct take_test *t)
{
	struct mptcp_take__bss *bss = t->skel->bss;
	long here = mib("TakeHere"), queued = mib("TakeQueued");

	bss->bad_queue = true;
	transfer(t, TOTAL, WRITE, NULL);
	bss->bad_queue = false;
	ASSERT_GT(mib("TakeHere"), here, "pushed_here");
	ASSERT_EQ(mib("TakeQueued"), queued, "queued");
}

/*
 * The threads drop the continuations that they take out: the kernel pushes. TakeWaitNs is
 * the wait of the takes that threads end, and they end none.
 */
static void test_drop(struct take_test *t)
{
	struct mptcp_take__bss *bss = t->skel->bss;
	__u64 dropped = bss->dropped, takes[2] = { bss->takes[0], bss->takes[1] };
	long back = mib("TakeBack"), wait = mib("TakeWaitNs");

	bss->drop_it = true;
	transfer(t, TOTAL, WRITE, NULL);
	ASSERT_EQ(mib("TakeWaitNs"), wait, "no_wait_counted");
	bss->drop_it = false;
	ASSERT_GT(bss->dropped, dropped, "dropped");
	ASSERT_GT(mib("TakeBack"), back, "handback");
	ASSERT_EQ(bss->takes[0], takes[0], "takes_q0");
	ASSERT_EQ(bss->takes[1], takes[1], "takes_q1");
}

/*
 * The threads call the destroy function of each continuation in place of its resume
 * function. It has the take at "handed" as well, so the thread pushes, and the kernel takes
 * nothing back.
 */
static void test_destroy(struct take_test *t)
{
	struct mptcp_take__bss *bss = t->skel->bss;
	long run = mib("TakeRun"), here = mib("TakeHere"), back = mib("TakeBack");
	long wait = mib("TakeWaitNs");
	__u64 destroyed = bss->destroyed;
	int i;

	bss->destroy_it = true;
	transfer(t, TOTAL, WRITE, NULL);
	bss->destroy_it = false;
	ASSERT_GT(bss->destroyed, destroyed, "destroyed");
	ASSERT_GT(mib("TakeRun"), run, "run");
	ASSERT_GT(mib("TakeWaitNs"), wait, "waited");
	ASSERT_EQ(mib("TakeHere"), here, "no_push_here");
	ASSERT_EQ(mib("TakeBack"), back, "no_handback");
	/* A worker counts its call when the destroy function has returned. */
	for (i = 0; i < 1000 && bss->destroy_calls != bss->destroyed; i++)
		usleep(1000);
	ASSERT_EQ(bss->destroy_calls, bss->destroyed, "destroy_calls");
}

/*
 * Tell the workers whether to look at their queues, and wait until each has seen it: until
 * it has parked without a look, or looked.
 */
static bool set_idle(struct take_test *t, bool idle)
{
	struct mptcp_take__bss *bss = t->skel->bss;
	__u64 *seen = idle ? bss->idles : bss->looks;
	__u64 before[2] = { seen[0], seen[1] };
	int i;

	bss->idle = idle;
	run_prog(t->skel->progs.wake_worker, 0);
	run_prog(t->skel->progs.wake_worker, 1);
	for (i = 0; i < 300; i++) {
		if (seen[0] > before[0] && seen[1] > before[1])
			return true;
		usleep(10000);
	}
	return false;
}

/*
 * The threads do not look at their queue. The kernel pushes for a take that is still pending
 * when the lease of the queue runs out, which is 1 s. The instance takes nothing until a
 * thread asks it for a take again: the sender pushes meanwhile. Both subflows use one
 * instance here, so that no other instance takes what the first one does not.
 */
static void test_lease(struct take_test *t)
{
	struct mptcp_take__bss *bss = t->skel->bss;
	__u64 takes[2] = { bss->takes[0], bss->takes[1] };
	long back = mib("TakeBack"), queued = mib("TakeQueued"), here;

	bss->queues[1] = Q0;
	if (!ASSERT_TRUE(set_idle(t, true), "idle"))
		return;
	transfer(t, SMALL, WRITE, NULL);
	ASSERT_GT(mib("TakeQueued"), queued, "queued");
	ASSERT_TRUE(mib_above("TakeBack", back), "handback_at_lease");

	queued = mib("TakeQueued");
	here = mib("TakeHere");
	transfer(t, SMALL, WRITE, NULL);
	ASSERT_EQ(mib("TakeQueued"), queued, "closed");
	ASSERT_GT(mib("TakeHere"), here, "pushed_here");
	ASSERT_EQ(bss->takes[0], takes[0], "takes_q0");
	ASSERT_EQ(bss->takes[1], takes[1], "takes_q1");

	ASSERT_TRUE(set_idle(t, false), "serve_again");
	bss->queues[1] = Q1;
	queued = mib("TakeQueued");
	transfer(t, TOTAL, WRITE, NULL);
	ASSERT_GT(mib("TakeQueued"), queued, "open_again");
	ASSERT_GT(bss->takes[0] + bss->takes[1], takes[0] + takes[1], "takes");
}

/*
 * A connection goes away with a take pending. A subflow that leaves its connection ends its
 * take first: the kernel takes the take back, and nobody pushes for it. The connection here
 * has data that it did not read, so its close resets it, and its subflows leave at once. A
 * take that stayed in the queue would be handed back when the lease runs out.
 */
static void test_close(struct take_test *t, int listen_fd)
{
	struct mptcp_take__bss *bss = t->skel->bss;
	int client, server = -1;
	long queued, back, run;
	__u64 takes[2];
	char byte;

	client = connect_to_fd(listen_fd, 0);
	if (!ASSERT_GE(client, 0, "connect"))
		return;
	server = accept(listen_fd, NULL, NULL);
	if (!ASSERT_GE(server, 0, "accept"))
		goto out;
	if (!ASSERT_EQ(send(server, "x", 1, 0), 1, "send_byte") ||
	    !ASSERT_EQ(recv(client, &byte, 1, MSG_PEEK), 1, "peek_byte"))
		goto out;
	if (!ASSERT_TRUE(set_idle(t, true), "idle"))
		goto out;
	takes[0] = bss->takes[0];
	takes[1] = bss->takes[1];
	queued = mib("TakeQueued");
	back = mib("TakeBack");
	run = mib("TakeRun");
	if (ASSERT_EQ(send(client, t->buf, WRITE, 0), WRITE, "send")) {
		ASSERT_GT(mib("TakeQueued"), queued, "queued");
		close(client);
		client = -1;
		/* Longer than the lease of the queue. */
		usleep(1500000);
		ASSERT_EQ(mib("TakeBack"), back, "no_handback");
		ASSERT_EQ(mib("TakeRun"), run, "no_run");
	}
	ASSERT_TRUE(set_idle(t, false), "serve_again");
	ASSERT_EQ(bss->takes[0], takes[0], "takes_q0");
	ASSERT_EQ(bss->takes[1], takes[1], "takes_q1");
out:
	if (client >= 0)
		close(client);
	if (server >= 0)
		close(server);
}

struct closer {
	int fd;
	__u64 closed_ns;
};

/* Close a connection, and note when the close returned, on the clock of bpf_ktime_get_ns(). */
static void *close_conn(void *arg)
{
	struct closer *c = arg;
	struct timespec ts;

	close(c->fd);
	clock_gettime(CLOCK_MONOTONIC, &ts);
	c->closed_ns = ts.tv_sec * 1000000000ULL + ts.tv_nsec;
	return NULL;
}

/*
 * A connection goes away while a thread has the take of its subflow out of the queue. The
 * kernel cannot take that take back. The thread does not sleep with it, so the subflow waits
 * for the thread: the close returns after the thread let go of the continuation.
 */
static void test_held(struct take_test *t, int listen_fd)
{
	struct mptcp_take__bss *bss = t->skel->bss;
	struct closer c = { .fd = -1 };
	int client, server = -1, i;
	__u64 holding;
	pthread_t thread;
	long back;
	char byte;

	client = connect_to_fd(listen_fd, 0);
	if (!ASSERT_GE(client, 0, "connect"))
		return;
	server = accept(listen_fd, NULL, NULL);
	if (!ASSERT_GE(server, 0, "accept"))
		goto out;
	/* Data that the client does not read: its close resets the connection. */
	if (!ASSERT_EQ(send(server, "x", 1, 0), 1, "send_byte") ||
	    !ASSERT_EQ(recv(client, &byte, 1, MSG_PEEK), 1, "peek_byte"))
		goto out;
	back = mib("TakeBack");
	holding = bss->holding;
	bss->hold = true;
	if (!ASSERT_EQ(send(client, t->buf, WRITE, 0), WRITE, "send"))
		goto out;
	for (i = 0; i < 300 && bss->holding == holding; i++)
		usleep(10000);
	if (!ASSERT_GT(bss->holding, holding, "held"))
		goto out;
	c.fd = client;
	client = -1;
	if (!ASSERT_OK(pthread_create(&thread, NULL, close_conn, &c), "pthread_create")) {
		close(c.fd);
		goto out;
	}
	/* The close is at the subflow by now, and waits. */
	usleep(100000);
	bss->hold = false;
	pthread_join(thread, NULL);
	ASSERT_GE(c.closed_ns, bss->let_go_ns, "close_waited");
	ASSERT_EQ(mib("TakeBack"), back, "no_handback");
out:
	bss->hold = false;
	if (client >= 0)
		close(client);
	if (server >= 0)
		close(server);
}

/*
 * A connection goes away when a thread has ended the take of its subflow and has not pushed
 * yet. The keeper has nothing of the subflow from the end of the take on, so the close does not
 * wait for the thread. The push finds the subflow closing under its lock and pushes nothing:
 * the connection may be gone. A program at the entry of the push keeps the thread there until
 * the close has returned.
 *
 * The program cannot keep the thread for long, and a timer of the connection asks for a push
 * meanwhile, which starts a second take. So a test that is slow to see the take at its push,
 * or to close, finds that the thread went on or that two takes were queued. It checks nothing
 * then, and the caller tries again with a new connection.
 *
 * Returns 1 if the connection went away with its one take at the push, 0 if the test was too
 * slow, and -1 if there is no connection to try with.
 */
static int closing_once(struct take_test *t, int listen_fd)
{
	struct mptcp_take__bss *bss = t->skel->bss;
	__s32 *calling = t->skel->data->calling;
	int client, server = -1, i, ret = -1;
	long run, deferred, back, queued;
	__u64 stalled, stall_over;
	char byte;

	client = connect_to_fd(listen_fd, 0);
	if (!ASSERT_GE(client, 0, "connect"))
		return -1;
	server = accept(listen_fd, NULL, NULL);
	if (!ASSERT_GE(server, 0, "accept"))
		goto out;
	/* Data that the client does not read: its close resets the connection. */
	if (!ASSERT_EQ(send(server, "x", 1, 0), 1, "send_byte") ||
	    !ASSERT_EQ(recv(client, &byte, 1, MSG_PEEK), 1, "peek_byte"))
		goto out;
	run = mib("TakeRun");
	deferred = mib("TakeDeferred");
	back = mib("TakeBack");
	queued = mib("TakeQueued");
	stalled = bss->stalled;
	stall_over = bss->stall_over;
	bss->stall = true;
	if (!ASSERT_EQ(send(client, t->buf, WRITE, 0), WRITE, "send"))
		goto out;
	for (i = 0; i < 3000 && bss->stalled == stalled; i++)
		usleep(1000);
	if (!ASSERT_GT(bss->stalled, stalled, "stalled"))
		goto out;
	close(client);
	client = -1;
	/* The thread is where it was: the close did not wait for it. It has the one take. */
	ret = bss->stall_over == stall_over && bss->stalled == stalled + 1 &&
	      mib("TakeQueued") == queued + 1;
	bss->stall = false;
	/* The call of the continuation returns behind the push. */
	for (i = 0; i < 300 && (bss->stall_over != bss->stalled || calling[0] != -1 ||
				calling[1] != -1); i++)
		usleep(10000);
	if (!ret) {
		printf("%s: too slow: %llu takes at their push, %llu went on before the close returned, %ld queued\n",
		       __func__, bss->stalled - stalled, bss->stall_over - stall_over,
		       mib("TakeQueued") - queued);
		goto out;
	}
	ASSERT_EQ(bss->stall_over, stall_over + 1, "went_on");
	ASSERT_EQ(calling[0], -1, "worker_0_returned");
	ASSERT_EQ(calling[1], -1, "worker_1_returned");
	ASSERT_EQ(mib("TakeRun"), run, "no_run");
	ASSERT_EQ(mib("TakeDeferred"), deferred, "not_deferred");
	ASSERT_EQ(mib("TakeBack"), back, "no_handback");
out:
	bss->stall = false;
	if (client >= 0)
		close(client);
	if (server >= 0)
		close(server);
	return ret;
}

/*
 * A close that waits for the thread is too slow at every try, so the test fails for it as
 * well.
 */
static void test_closing(struct take_test *t, int listen_fd)
{
	struct bpf_link *link;
	int i, ret = 0;

	link = bpf_program__attach(t->skel->progs.take_stall);
	if (!ASSERT_OK_PTR(link, "attach_stall"))
		return;
	for (i = 0; i < 5 && !ret; i++)
		ret = closing_once(t, listen_fd);
	ASSERT_EQ(ret, 1, "closed_with_the_take_at_its_push");
	bpf_link__destroy(link);
}

static __u64 now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

/* Start the two workers again, and wait until each has asked its instance. */
static bool new_workers(struct take_test *t)
{
	int i;

	t->skel->bss->idle = false;
	for (i = 0; i < 2; i++)
		if (!ASSERT_OK(run_prog(t->skel->progs.create_worker, i), "create_worker"))
			return false;
	return ASSERT_TRUE(set_idle(t, false), "asked_again");
}

/*
 * The threads end with a take pending. Each thread found its instance empty last and is its
 * server, so the keeper gives the take back where the body of the thread ends, and the
 * kernel pushes: the data does not wait for the lease of the queue, which is 1 s. From then
 * on the instances take nothing, and the sender pushes. New threads ask, and the instances
 * take takes again.
 *
 * A test that takes the time of the lease to stop the threads finds the take back for the
 * lease. It checks nothing then, and the caller tries again.
 *
 * Returns 1 if the threads ended with the take pending, 0 if the test was too slow, and -1 if
 * it cannot go on.
 */
static int server_once(struct take_test *t)
{
	struct mptcp_take__bss *bss = t->skel->bss;
	__u64 server, other, takes, stop_ns, back_ns;
	long back, queued, here;
	int i;

	/* Each worker has asked its instance, in which nothing waits yet, and asks no more. */
	if (!ASSERT_TRUE(set_idle(t, false), "asked") || !ASSERT_TRUE(set_idle(t, true), "idle"))
		return -1;
	back = mib("TakeBack");
	queued = mib("TakeQueued");
	server = bss->back_server;
	other = bss->back_other;
	if (!ASSERT_EQ(send(t->client, t->buf, WRITE, 0), WRITE, "send"))
		return -1;

	stop_ns = now_ns();
	ASSERT_OK(run_prog(t->skel->progs.stop_worker, 0), "stop_worker");
	ASSERT_OK(run_prog(t->skel->progs.stop_worker, 1), "stop_worker");
	for (i = 0; i < 3000 && bss->back_server == server && bss->back_other == other; i++)
		usleep(1000);
	back_ns = now_ns();
	ASSERT_TRUE(recv_check(t->server, WRITE), "recv_check");
	for (i = 0; i < 3000 && mib("TakeBack") - back != mib("TakeQueued") - queued; i++)
		usleep(1000);
	if (bss->back_other != other) {
		printf("%s: too slow: %llu takes back for the end of their threads, %llu for the lease\n",
		       __func__, bss->back_server - server, bss->back_other - other);
		return new_workers(t) ? 0 : -1;
	}
	/* Every take of the send came back for the end of its thread. */
	ASSERT_GT(mib("TakeQueued"), queued, "take_pending");
	ASSERT_EQ(bss->back_server - server, mib("TakeQueued") - queued,
		  "back_at_the_end_of_the_threads");
	ASSERT_EQ(mib("TakeBack") - back, mib("TakeQueued") - queued, "handback");
	printf("%s: %llu takes back %llu us after the stop of their threads\n", __func__,
	       bss->back_server - server, (back_ns - stop_ns) / 1000);

	/* Nobody asks the instances: they take nothing, and the sender pushes. */
	queued = mib("TakeQueued");
	here = mib("TakeHere");
	transfer(t, SMALL, WRITE, NULL);
	ASSERT_EQ(mib("TakeQueued"), queued, "took_nothing");
	ASSERT_GT(mib("TakeHere"), here, "pushed_here");

	if (!new_workers(t))
		return -1;
	takes = bss->takes[0] + bss->takes[1];
	transfer(t, TOTAL, WRITE, NULL);
	ASSERT_GT(mib("TakeQueued"), queued, "takes_takes_again");
	ASSERT_GT(bss->takes[0] + bss->takes[1], takes, "takes");
	return 1;
}

/* A kernel that waits for the lease at the end of a thread is too slow at every try. */
static void test_server(struct take_test *t)
{
	struct bpf_link *link;
	int i, ret = 0;

	link = bpf_program__attach(t->skel->progs.take_back);
	if (!ASSERT_OK_PTR(link, "attach_back"))
		return;
	for (i = 0; i < 5 && !ret; i++)
		ret = server_once(t);
	ASSERT_EQ(ret, 1, "threads_ended_with_a_take_pending");
	t->skel->bss->idle = false;
	bpf_link__destroy(link);
}

/*
 * The extension goes away with takes pending: the kernel pushes for them. After that the
 * sender pushes.
 */
static void test_detach(struct take_test *t, struct bpf_link **link)
{
	struct mptcp_take__bss *bss = t->skel->bss;
	long back = mib("TakeBack"), here;
	__u64 entered;

	if (!ASSERT_TRUE(set_idle(t, true), "idle"))
		return;
	transfer(t, SMALL, WRITE, link);
	ASSERT_GT(mib("TakeBack"), back, "handback_at_detach");
	ASSERT_TRUE(set_idle(t, false), "serve_again");

	here = mib("TakeHere");
	entered = bss->entered;
	transfer(t, TOTAL, WRITE, NULL);
	ASSERT_GT(mib("TakeHere"), here, "pushed_here");
	ASSERT_EQ(bss->entered, entered, "entered");
}

/* How long the programs of the object may take to be freed, in nanoseconds. */
#define UNLOAD_NS 10000000000ULL

/*
 * The connection asked for takes, and the programs go away: the extension, the sockops
 * program, the threads. While they are loaded and nothing is attached, a send asks for a
 * take of each subflow and pushes for it here, which is counted. Once no program of the path
 * is loaded, a send pushes as that of a connection that never asked, and counts nothing. A
 * program is freed in a work item, after a grace period, so the transfer is repeated until
 * one counts no push.
 */
static void test_unloaded(struct take_test *t, struct bpf_link **link, struct bpf_link **sockops)
{
	long here = mib("TakeHere");
	__u64 start;

	bpf_link__destroy(*link);
	bpf_link__destroy(*sockops);
	*link = *sockops = NULL;
	transfer(t, TOTAL, WRITE, NULL);
	ASSERT_GT(mib("TakeHere"), here, "pushed_here_while_loaded");

	run_prog(t->skel->progs.stop_worker, 0);
	run_prog(t->skel->progs.stop_worker, 1);
	mptcp_take__destroy(t->skel);
	t->skel = NULL;
	start = now_ns();
	do {
		here = mib("TakeHere");
		if (!transfer(t, TOTAL, WRITE, NULL))
			return;
		if (mib("TakeHere") == here)
			return;
		usleep(1000);
	} while (now_ns() - start < UNLOAD_NS);
	ASSERT_EQ(mib("TakeHere"), here, "no_take_with_no_program");
}

static char cap_log[16 * 1024];

/*
 * Load the program @name of progs/mptcp_take.c alone, as a task without CAP_NET_ADMIN. The
 * member is loaded with its struct_ops map. The load fails with @err, and with @msg in the log
 * of the program.
 */
static void load_without_cap(const char *name, int err, const char *msg)
{
	struct mptcp_take *skel = mptcp_take__open();
	struct bpf_program *prog, *other;
	__u64 caps = 0;
	int ret;

	if (!ASSERT_OK_PTR(skel, "open"))
		return;
	prog = bpf_object__find_program_by_name(skel->obj, name);
	if (!ASSERT_OK_PTR(prog, name))
		goto out;
	bpf_object__for_each_program(other, skel->obj)
		bpf_program__set_autoload(other, other == prog);
	bpf_map__set_autocreate(skel->maps.take_ops, prog == skel->progs.take_place);
	cap_log[0] = '\0';
	bpf_program__set_log_buf(prog, cap_log, sizeof(cap_log));
	if (!ASSERT_OK(cap_disable_effective(1ULL << CAP_NET_ADMIN, &caps), "drop CAP_NET_ADMIN"))
		goto out;
	ret = mptcp_take__load(skel);
	ASSERT_OK(cap_enable_effective(caps, NULL), "restore CAP_NET_ADMIN");
	if (ASSERT_EQ(ret, err, name))
		ASSERT_HAS_SUBSTR(cap_log, msg, "log");
out:
	mptcp_take__destroy(skel);
}

/*
 * The graph of the take states CAP_NET_ADMIN. A task without it loads no program that takes
 * part in the path: the member, the program whose threads take the takes out, which is never
 * attached, and the sockops program. The kfunc of the sockops program is no edge. The graph
 * lists it.
 */
static void test_capability(void)
{
	load_without_cap("take_place", -EPERM,
			 "the program is an entry of path mptcp_take, which needs capability 12");
	load_without_cap("create_worker", -EPERM,
			 "the program calls a kfunc of path mptcp_take, which needs capability 12");
	load_without_cap("take_sock", -EPERM,
			 "the program calls a kfunc of path mptcp_take, which needs capability 12");
}

void serial_test_mptcp_take(void)
{
	struct network_helper_opts mptcp_opts = { .proto = IPPROTO_MPTCP };
	struct take_test t = { .client = -1, .server = -1 };
	struct bpf_link *sockops = NULL, *link = NULL;
	int cg_fd, listen_fd = -1, tcp_listen = -1, i;
	char byte;
	struct netns_obj *netns = NULL;
	struct mptcp_take *skel;

	RUN_TESTS(mptcp_take_fail);
	if (test__start_subtest("capability"))
		test_capability();

	t.buf = malloc(TOTAL);
	if (!ASSERT_OK_PTR(t.buf, "malloc"))
		return;
	for (i = 0; i < TOTAL; i++)
		t.buf[i] = pattern(i);
	cg_fd = test__join_cgroup(CG_NAME);
	if (!ASSERT_GE(cg_fd, 0, "join_cgroup"))
		goto free;
	/*
	 * The body of a worker calls the frames of take(). The program that creates the
	 * workers names take() in its source, and the load binds the two.
	 */
	skel = mptcp_take__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		goto out;
	t.skel = skel;

	skel->bss->queues[0] = Q0;
	skel->bss->queues[1] = Q1;
	for (i = 0; i < 2; i++)
		if (!ASSERT_OK(run_prog(skel->progs.create_worker, i), "create_worker"))
			goto out;

	sockops = bpf_program__attach_cgroup(skel->progs.take_sock, cg_fd);
	if (!ASSERT_OK_PTR(sockops, "attach_sockops"))
		goto out;

	netns = netns_new(NS_TEST, true);
	if (!ASSERT_OK_PTR(netns, "netns_new"))
		goto out;
	SYS(out, "ip link add veth1 type veth peer name veth2");
	SYS(out, "ip addr add %s/24 dev veth1", ADDR_1);
	SYS(out, "ip link set dev veth1 up");
	SYS(out, "ip addr add %s/24 dev veth2", ADDR_2);
	SYS(out, "ip link set dev veth2 up");
	if (SYS_NOFAIL("ip mptcp endpoint add %s subflow", ADDR_2)) {
		test__skip();
		goto out;
	}

	/* A plain TCP connection is refused at both ends. */
	tcp_listen = start_server(AF_INET, SOCK_STREAM, ADDR_1, 0, 0);
	if (!ASSERT_GE(tcp_listen, 0, "start_server"))
		goto out;
	t.client = connect_to_fd(tcp_listen, 0);
	t.server = accept(tcp_listen, NULL, NULL);
	ASSERT_GE(t.server, 0, "accept");
	ASSERT_EQ(skel->bss->unsupported, 2, "tcp_unsupported");
	ASSERT_EQ(skel->bss->asked, 0, "tcp_not_asked");
	close(t.client);
	close(t.server);
	t.client = t.server = -1;

	listen_fd = start_server_str(AF_INET, SOCK_STREAM, ADDR_1, 0, &mptcp_opts);
	if (!ASSERT_GE(listen_fd, 0, "start_mptcp_server"))
		goto out;
	t.client = connect_to_fd(listen_fd, 0);
	if (!ASSERT_GE(t.client, 0, "connect"))
		goto out;
	t.server = accept(listen_fd, NULL, NULL);
	if (!ASSERT_GE(t.server, 0, "accept"))
		goto out;
	/* The path manager adds the subflow once the connection is fully established. */
	if (!ASSERT_EQ(send(t.client, "x", 1, 0), 1, "send_byte") ||
	    !ASSERT_EQ(recv(t.server, &byte, 1, 0), 1, "recv_byte") ||
	    !ASSERT_TRUE(two_subflows(t.client), "two_subflows"))
		goto out;
	/* Two subflows at each end, and each asked. */
	for (i = 0; i < 50 && skel->bss->asked < 4; i++)
		usleep(100000);
	ASSERT_EQ(skel->bss->asked, 4, "asked");
	ASSERT_OK(skel->bss->ask_ret, "ask_ret");
	if (!ASSERT_GE(mib("TakeRun"), 0, "mib"))
		goto out;

	if (test__start_subtest("none"))
		test_none(&t);

	link = bpf_map__attach_struct_ops(skel->maps.take_ops);
	if (!ASSERT_OK_PTR(link, "attach"))
		goto out;
	if (test__start_subtest("threads"))
		test_threads(&t);
	if (test__start_subtest("nested"))
		test_nested(&t);
	if (test__start_subtest("leave"))
		test_leave(&t);
	if (test__start_subtest("bad_queue"))
		test_bad_queue(&t);
	if (test__start_subtest("drop"))
		test_drop(&t);
	if (test__start_subtest("destroy"))
		test_destroy(&t);
	if (test__start_subtest("lease"))
		test_lease(&t);
	if (test__start_subtest("close"))
		test_close(&t, listen_fd);
	if (test__start_subtest("held"))
		test_held(&t, listen_fd);
	if (test__start_subtest("closing"))
		test_closing(&t, listen_fd);
	if (test__start_subtest("server"))
		test_server(&t);
	if (test__start_subtest("detach"))
		test_detach(&t, &link);
	if (test__start_subtest("unloaded")) {
		test_unloaded(&t, &link, &sockops);
		skel = NULL;
	}
out:
	if (t.client >= 0)
		close(t.client);
	if (t.server >= 0)
		close(t.server);
	if (listen_fd >= 0)
		close(listen_fd);
	if (tcp_listen >= 0)
		close(tcp_listen);
	netns_free(netns);
	bpf_link__destroy(link);
	bpf_link__destroy(sockops);
	if (skel && skel->progs.stop_worker && bpf_program__fd(skel->progs.stop_worker) >= 0) {
		run_prog(skel->progs.stop_worker, 0);
		run_prog(skel->progs.stop_worker, 1);
	}
	mptcp_take__destroy(skel);
	close(cg_fd);
free:
	free(t.buf);
}
