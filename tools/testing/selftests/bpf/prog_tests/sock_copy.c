// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

/*
 * The split copy of a socket's send, see net/core/sock_copy.c and progs/sock_copy.c.
 *
 * A loopback MPTCP connection asks for the split copy of its sends. An extension cuts the
 * copy of each send into pieces and offers them to two queues, which two BPF threads serve.
 * The test checks what arrives, byte by byte, and who copied it: for every fan-out, for
 * pieces that the extension leaves to the sender, that a queue declines, that a thread
 * drops, that a thread ends with the destroy function and that nobody takes, for a send
 * that faults halfway, for an instance that is full, and for threads that end with pieces in
 * their queues. A plain TCP connection cannot ask. A task without CAP_NET_ADMIN loads no
 * program of the extension. Once every program is freed, a send of the connection is not
 * split.
 *
 * The programs of progs/sock_copy_fail.c leave the graphs of the split copy, and the verifier
 * does not load them.
 *
 * One extension is attached at a time, so the test is serial.
 */
#include <pthread.h>
#include <sys/mman.h>
#include <test_progs.h>
#include "cap_helpers.h"
#include "cgroup_helpers.h"
#include "network_helpers.h"
#include "sock_copy.skel.h"
#include "sock_copy_fail.skel.h"

#ifndef IPPROTO_MPTCP
#define IPPROTO_MPTCP 262
#endif

#define CG_NAME "/sock_copy"
#define Q0 3
#define Q1 4
#define WRITE (1 << 20)
#define TOTAL (8 << 20)
/* As the kernel has it in net/sock_copy.h. */
#define SOCK_COPY_MAX 7
/* As the kernel has it in net/core/sock_copy_graph.h. */
#define SOCK_COPY_QUEUE_CAP 16
/* The senders that fill one instance: together their runs cut more pieces than it holds. */
#define FILLERS 3

/* Mirrors struct copy_args in progs/sock_copy.c. */
struct copy_args {
	__u32 worker;
};

struct copy_test {
	struct sock_copy *skel;
	int listen_fd;
	int client;
	int server;
	unsigned char *buf;
};

static int run_prog(struct bpf_program *prog, __u32 worker)
{
	struct copy_args args = { .worker = worker };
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
static long mptcp_mib(const char *name)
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

static unsigned char pattern(size_t i)
{
	return (i * 31 + (i >> 12)) & 0xff;
}

struct sender {
	int fd;
	const unsigned char *buf;
	size_t len;
	ssize_t sent;	/* what the sends returned, summed, or the first error */
};

/* Send @len bytes in writes of WRITE. Stop at the first short write. */
static void *send_all(void *arg)
{
	struct sender *s = arg;
	size_t off = 0;

	while (off < s->len) {
		size_t n = s->len - off < WRITE ? s->len - off : WRITE;
		ssize_t ret = send(s->fd, s->buf + off, n, 0);

		if (ret < 0) {
			s->sent = off ? (ssize_t)off : -errno;
			return NULL;
		}
		off += ret;
		if ((size_t)ret < n)
			break;
	}
	s->sent = off;
	return NULL;
}

/* Receive @len bytes and check them against the pattern. */
static bool recv_check(int fd, size_t len)
{
	static unsigned char buf[WRITE];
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

#define TAIL 100

/*
 * Send @len bytes in one write. If some went, send TAIL bytes from where that write stopped.
 * Then shut the connection down for writes. MPTCP does not push what a send that fails
 * partway has queued, where TCP pushes it. Without the second send the data of the first one
 * would wait for the next push of the connection, and the shutdown is none.
 */
static void *send_once(void *arg)
{
	struct sender *s = arg;

	s->sent = send(s->fd, s->buf, s->len, 0);
	if (s->sent < 0)
		s->sent = -errno;
	else if (send(s->fd, s->buf + s->sent, TAIL, 0) != TAIL)
		s->sent = -EIO;
	shutdown(s->fd, SHUT_WR);
	return NULL;
}

/* Receive up to the end of the stream. Returns how much, or -1 on bad data. */
static ssize_t recv_until_eof(int fd)
{
	static unsigned char buf[WRITE];
	size_t off = 0;

	for (;;) {
		ssize_t got = recv(fd, buf, sizeof(buf), 0), i;

		if (got == 0)
			return off;
		if (!ASSERT_GT(got, 0, "recv"))
			return -1;
		for (i = 0; i < got; i++)
			if (buf[i] != pattern(off + i)) {
				ASSERT_EQ(buf[i], pattern(off + i), "data");
				return -1;
			}
		off += got;
	}
}

/*
 * On a new connection from @listen_fd, send the 2 MB at @buf in one write. Only the first MB
 * is mapped. Returns what the write returned, after checking that it and the tail arrived,
 * and nothing else. A new thread sends, so that the frags that the data is copied to start
 * where they start for every connection: at the start of the page_frag of the thread.
 */
static ssize_t send_faulting(int listen_fd, const unsigned char *buf)
{
	struct sender s = { .buf = buf, .len = 2 * WRITE };
	int server = -1;
	pthread_t thread;
	ssize_t got;

	s.fd = connect_to_fd(listen_fd, 0);
	if (!ASSERT_GE(s.fd, 0, "connect"))
		return -1;
	server = accept(listen_fd, NULL, NULL);
	if (!ASSERT_GE(server, 0, "accept"))
		goto out;
	if (!ASSERT_OK(pthread_create(&thread, NULL, send_once, &s), "pthread_create"))
		goto out;
	got = recv_until_eof(server);
	pthread_join(thread, NULL);
	ASSERT_GT(s.sent, 0, "sent_before_fault");
	ASSERT_LE(s.sent, WRITE, "sent_at_most_mapped");
	ASSERT_EQ(got, s.sent + TAIL, "received_what_was_sent");
out:
	if (server >= 0)
		close(server);
	close(s.fd);
	return s.sent;
}

/* Send TOTAL bytes over the connection of @t and check them. Returns true if all arrived. */
static bool transfer(struct copy_test *t)
{
	struct sender s = { .fd = t->client, .buf = t->buf, .len = TOTAL };
	pthread_t thread;
	bool ok;

	if (!ASSERT_OK(pthread_create(&thread, NULL, send_all, &s), "pthread_create"))
		return false;
	ok = ASSERT_TRUE(recv_check(t->server, TOTAL), "recv_check");
	pthread_join(thread, NULL);
	return ASSERT_EQ(s.sent, TOTAL, "sent") && ok;
}

/* No extension is attached: the sender copies all bytes, through the pages that it pins. */
static void test_none(struct copy_test *t)
{
	long runs = mptcp_mib("CopyRuns");

	transfer(t);
	ASSERT_GT(mptcp_mib("CopyRuns"), runs, "runs");
	ASSERT_EQ(t->skel->bss->offered, 0, "offered");
	ASSERT_EQ(t->skel->bss->piece_bytes, 0, "piece_bytes");
}

/*
 * The extension has no run(): the kernel cuts as many pieces as the label says, which is
 * two, and both threads copy pieces beside the sender. A thread copies a piece if it takes it
 * out before the sender takes it back, which is the keep of the batch after the sender's own
 * piece. A thread that wakes later than that copies nothing, so the transfer is repeated
 * until both threads have copied.
 */
static void test_label(struct copy_test *t)
{
	struct sock_copy__bss *bss = t->skel->bss;
	int i;

	for (i = 0; i < 20 && (!bss->pieces[0] || !bss->pieces[1]); i++)
		if (!transfer(t))
			break;
	ASSERT_GT(bss->pieces[0], 0, "pieces_q0");
	ASSERT_GT(bss->pieces[1], 0, "pieces_q1");
	ASSERT_EQ(bss->cut_runs, 0, "cut_runs");
	ASSERT_EQ(bss->declined, 0, "declined");
}

/* run() chooses the fan-out. The bytes are the same for every one. */
static void test_fan_out(struct copy_test *t)
{
	struct sock_copy__bss *bss = t->skel->bss;
	__u64 offered, cut_runs, bytes;
	int fan;

	for (fan = 0; fan <= SOCK_COPY_MAX; fan++) {
		offered = bss->offered;
		cut_runs = bss->cut_runs;
		bytes = bss->piece_bytes;
		t->skel->data->fan = fan;
		if (!transfer(t))
			break;
		ASSERT_GT(bss->cut_runs, cut_runs, "cut_runs");
		if (!fan) {
			ASSERT_EQ(bss->offered, offered, "offered");
			continue;
		}
		ASSERT_GT(bss->offered, offered, "offered");
		/* The sender has one piece of fan + 1, and the last piece may be short. */
		ASSERT_LE(bss->piece_bytes - bytes, (__u64)TOTAL * fan / (fan + 1), "piece_bytes");
		ASSERT_GT(bss->piece_bytes - bytes, 0, "piece_bytes");
	}
	/* The label of the socket, as run() read it. A negative fan-out follows it. */
	ASSERT_EQ(bss->label_first, Q0, "label_first");
	ASSERT_EQ(bss->label_nr, 2, "label_nr");
	t->skel->data->fan = -1;
	ASSERT_EQ(bss->declined, 0, "declined");
}

/* run() ends the run without a cut: the sender copies all bytes. */
static void test_finish(struct copy_test *t)
{
	struct sock_copy__bss *bss = t->skel->bss;
	__u64 offered = bss->offered, plain = bss->plain_runs, bytes = bss->piece_bytes;

	bss->no_cut = true;
	transfer(t);
	bss->no_cut = false;
	ASSERT_GT(bss->plain_runs, plain, "plain_runs");
	ASSERT_EQ(bss->offered, offered, "offered");
	ASSERT_EQ(bss->piece_bytes, bytes, "piece_bytes");
}

/* piece() ends each piece at the node "cut": the sender copies it at the join. */
static void test_leave(struct copy_test *t)
{
	struct sock_copy__bss *bss = t->skel->bss;
	__u64 offered = bss->offered, left = bss->left;

	bss->leave = true;
	transfer(t);
	bss->leave = false;
	ASSERT_GT(bss->left, left, "left");
	ASSERT_EQ(bss->offered, offered, "offered");
}

/* The queue declines each piece, and piece() goes on with it: the sender copies it. */
static void test_decline(struct copy_test *t)
{
	struct sock_copy__bss *bss = t->skel->bss;
	__u64 offered = bss->offered, declined = bss->declined;

	bss->bad_queue = true;
	transfer(t);
	bss->bad_queue = false;
	ASSERT_GT(bss->declined, declined, "declined");
	ASSERT_EQ(bss->offered, offered, "offered");
}

/* The threads drop the continuations that they take out: the drop copies the piece. */
static void test_drop(struct copy_test *t)
{
	struct sock_copy__bss *bss = t->skel->bss;
	__u64 dropped = bss->dropped, pieces[2] = { bss->pieces[0], bss->pieces[1] };

	bss->drop_it = true;
	transfer(t);
	bss->drop_it = false;
	ASSERT_GT(bss->dropped, dropped, "dropped");
	ASSERT_EQ(bss->pieces[0], pieces[0], "pieces_q0");
	ASSERT_EQ(bss->pieces[1], pieces[1], "pieces_q1");
}

/*
 * The threads call the destroy function of each continuation in place of its resume
 * function. It has the piece at "handed" as well, so the thread copies the piece.
 */
static void test_destroy(struct copy_test *t)
{
	struct sock_copy__bss *bss = t->skel->bss;
	__u64 destroyed = bss->destroyed, pieces = bss->pieces[0] + bss->pieces[1];

	bss->destroy_it = true;
	transfer(t);
	bss->destroy_it = false;
	ASSERT_GT(bss->destroyed, destroyed, "destroyed");
	ASSERT_EQ(bss->destroyed, bss->destroy_calls, "destroy_calls");
	ASSERT_EQ(bss->destroyed - destroyed, bss->pieces[0] + bss->pieces[1] - pieces,
		  "destroyed_by_threads");
}

/*
 * The threads do not look at their queues. The sender takes each piece back when it has
 * waited for the keep of the batch at the join, and copies it.
 */
static void test_take_back(struct copy_test *t)
{
	struct sock_copy__bss *bss = t->skel->bss;
	__u64 offered = bss->offered, pieces[2] = { bss->pieces[0], bss->pieces[1] };
	long taken = mptcp_mib("CopyTaken");

	bss->idle = true;
	transfer(t);
	bss->idle = false;
	ASSERT_GT(bss->offered, offered, "offered");
	ASSERT_EQ(bss->pieces[0], pieces[0], "pieces_q0");
	ASSERT_EQ(bss->pieces[1], pieces[1], "pieces_q1");
	ASSERT_EQ(mptcp_mib("CopyTaken") - taken, bss->offered - offered, "taken");
}

/*
 * A send whose second half is not mapped returns what it copied before the fault, as the
 * send without the split does. The pages of the first half are pinned and copied in pieces.
 * Those of the second half cannot be pinned. The sender copies the rest itself and faults
 * where the send without the split faults: in the frag that crosses into the second half.
 * The same send on a connection that does not ask returns the same.
 */
static void test_fault(struct copy_test *t)
{
	struct sock_copy__bss *bss = t->skel->bss;
	unsigned char *half;
	ssize_t sent_native;
	__u64 offered;

	half = mmap(NULL, 2 * WRITE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (!ASSERT_NEQ(half, MAP_FAILED, "mmap_half"))
		return;
	memcpy(half, t->buf, WRITE);
	if (!ASSERT_OK(munmap(half + WRITE, WRITE), "munmap_second_half")) {
		munmap(half, 2 * WRITE);
		return;
	}
	t->skel->data->first = -1;
	sent_native = send_faulting(t->listen_fd, half);
	t->skel->data->first = Q0;
	offered = bss->offered;
	ASSERT_EQ(send_faulting(t->listen_fd, half), sent_native, "sent_as_without_split");
	ASSERT_GT(bss->offered, offered, "pieces_before_fault");
	munmap(half, WRITE);
}

/*
 * An instance of the queue holds SOCK_COPY_QUEUE_CAP pieces and declines the next one. One
 * run cuts SOCK_COPY_MAX pieces at most, so it takes the runs of three senders to fill an
 * instance. Each sends one write on a connection of its own, and the extension offers every
 * piece to one instance, which no thread serves. run() keeps each sender behind its cut until
 * all three have cut, so that none takes its pieces back before the last one offers. The
 * instance takes as many pieces as it holds and declines the others, which their senders
 * copy. Then the senders take back what the instance took.
 */
static void test_full(struct copy_test *t)
{
	struct sock_copy__bss *bss = t->skel->bss;
	__u64 pieces[2] = { bss->pieces[0], bss->pieces[1] };
	__u64 offered, declined;
	struct sender s[FILLERS];
	pthread_t thread[FILLERS];
	int server[FILLERS], i, n = 0;
	long taken;

	for (i = 0; i < FILLERS; i++) {
		s[i] = (struct sender){ .fd = -1, .buf = t->buf, .len = WRITE };
		server[i] = -1;
	}
	for (i = 0; i < FILLERS; i++) {
		s[i].fd = connect_to_fd(t->listen_fd, 0);
		if (!ASSERT_GE(s[i].fd, 0, "connect"))
			goto out;
		server[i] = accept(t->listen_fd, NULL, NULL);
		if (!ASSERT_GE(server[i], 0, "accept"))
			goto out;
	}

	offered = bss->offered;
	declined = bss->declined;
	taken = mptcp_mib("CopyTaken");
	bss->idle = true;
	t->skel->data->fan = SOCK_COPY_MAX;
	bss->fill_holding = 0;
	bss->fill = FILLERS;
	for (n = 0; n < FILLERS; n++)
		if (!ASSERT_OK(pthread_create(&thread[n], NULL, send_all, &s[n]), "pthread_create"))
			break;
	for (i = 0; i < n; i++)
		ASSERT_TRUE(recv_check(server[i], WRITE), "recv_check");
	for (i = 0; i < n; i++) {
		pthread_join(thread[i], NULL);
		ASSERT_EQ(s[i].sent, WRITE, "sent");
	}
	bss->fill = 0;
	t->skel->data->fan = -1;
	bss->idle = false;

	ASSERT_EQ(bss->fill_holding, FILLERS, "senders_held");
	ASSERT_EQ(bss->offered - offered, SOCK_COPY_QUEUE_CAP, "instance_took_its_capacity");
	ASSERT_EQ(bss->declined - declined, FILLERS * SOCK_COPY_MAX - SOCK_COPY_QUEUE_CAP,
		  "declined_the_others");
	ASSERT_EQ(mptcp_mib("CopyTaken") - taken, SOCK_COPY_QUEUE_CAP, "taken_back");
	ASSERT_EQ(bss->pieces[0], pieces[0], "pieces_q0");
	ASSERT_EQ(bss->pieces[1], pieces[1], "pieces_q1");
out:
	for (i = 0; i < FILLERS; i++) {
		if (s[i].fd >= 0)
			close(s[i].fd);
		if (server[i] >= 0)
			close(server[i]);
	}
}

/*
 * Tell the workers whether to look at their queues, and wait until each has seen it: until
 * it has parked without a look, or looked.
 */
static bool set_idle(struct copy_test *t, bool idle)
{
	struct sock_copy__bss *bss = t->skel->bss;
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

static __u64 now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

/* Start the two workers again, and wait until each has asked its instance. */
static bool new_workers(struct copy_test *t)
{
	int i;

	t->skel->bss->idle = false;
	for (i = 0; i < 2; i++)
		if (!ASSERT_OK(run_prog(t->skel->progs.create_worker, i), "create_worker"))
			return false;
	return ASSERT_TRUE(set_idle(t, false), "asked_again");
}

/*
 * The threads end with pieces pending in their queues. Each thread found its instance empty
 * last and is its server, so the keeper gives the pieces back where the body of the thread
 * ends, and the kernel copies them. Their sender is behind its cut all the while: it is not
 * the join that takes the pieces back, after the keep of the batch. From then on the
 * instances decline, and the senders copy without a wait at the join. New threads ask, and
 * the instances take pieces again.
 *
 * run() cannot keep a sender behind its cut for long. A test that is slow to stop the threads
 * finds the sender gone on to its join. It checks nothing then, and the caller tries again.
 *
 * Returns 1 if the threads ended with the sender behind its cut, 0 if the test was too slow,
 * and -1 if it cannot go on.
 */
static int server_once(struct copy_test *t)
{
	struct sender s = { .fd = t->client, .buf = t->buf, .len = WRITE };
	struct sock_copy__bss *bss = t->skel->bss;
	__u64 offered, declined, holding, hold_over, server, other, pending, stop_ns, back_ns;
	pthread_t thread;
	bool held;
	long taken;
	int i;

	/* Each worker has asked its instance, in which nothing waits yet, and asks no more. */
	if (!ASSERT_TRUE(set_idle(t, false), "asked") || !ASSERT_TRUE(set_idle(t, true), "idle"))
		return -1;
	offered = bss->offered;
	holding = bss->holding;
	hold_over = bss->hold_over;
	server = bss->back_server;
	other = bss->back_other;
	taken = mptcp_mib("CopyTaken");
	bss->hold = true;
	if (!ASSERT_OK(pthread_create(&thread, NULL, send_all, &s), "pthread_create"))
		return -1;
	for (i = 0; i < 3000 && bss->holding == holding; i++)
		usleep(1000);
	pending = bss->offered - offered;

	stop_ns = now_ns();
	ASSERT_OK(run_prog(t->skel->progs.stop_worker, 0), "stop_worker");
	ASSERT_OK(run_prog(t->skel->progs.stop_worker, 1), "stop_worker");
	for (i = 0; i < 3000 && bss->back_server - server < pending && bss->hold_over == hold_over;
	     i++)
		usleep(1000);
	back_ns = now_ns();
	/* The pieces are back, and their sender is where it was. */
	held = bss->holding == holding + 1 && bss->hold_over == hold_over &&
	       bss->back_server - server == pending;
	bss->hold = false;
	ASSERT_TRUE(recv_check(t->server, WRITE), "recv_check");
	pthread_join(thread, NULL);
	ASSERT_EQ(s.sent, WRITE, "sent");
	if (!held) {
		printf("%s: too slow: %llu of %llu pieces back, %llu senders went on\n", __func__,
		       bss->back_server - server, pending, bss->hold_over - hold_over);
		return new_workers(t) ? 0 : -1;
	}
	ASSERT_GT(pending, 0, "pieces_pending");
	ASSERT_EQ(mptcp_mib("CopyTaken"), taken, "sender_took_none_back");
	printf("%s: %llu pieces back %llu us after the stop of their threads\n", __func__,
	       pending, (back_ns - stop_ns) / 1000);

	/* Nobody asks the instances: they decline, and the senders do not wait for a piece. */
	offered = bss->offered;
	declined = bss->declined;
	transfer(t);
	ASSERT_EQ(bss->offered, offered, "took_nothing");
	ASSERT_GT(bss->declined, declined, "declined");
	ASSERT_EQ(mptcp_mib("CopyTaken"), taken, "no_wait_for_a_piece");
	ASSERT_EQ(bss->back_other, other, "no_other_cause");

	if (!new_workers(t))
		return -1;
	transfer(t);
	ASSERT_GT(bss->offered, offered, "takes_pieces_again");
	return 1;
}

/* A kernel that gives nothing back at the end of a thread is too slow at every try. */
static void test_server(struct copy_test *t)
{
	struct sock_copy__bss *bss = t->skel->bss;
	struct bpf_link *link;
	int i, ret = 0;

	link = bpf_program__attach(t->skel->progs.piece_back);
	if (!ASSERT_OK_PTR(link, "attach_back"))
		return;
	t->skel->data->fan = SOCK_COPY_MAX;
	for (i = 0; i < 5 && !ret; i++)
		ret = server_once(t);
	ASSERT_EQ(ret, 1, "threads_ended_with_pieces_pending");
	bss->hold = false;
	bss->idle = false;
	t->skel->data->fan = -1;
	bpf_link__destroy(link);
}

/* How long the programs of the object may take to be freed, in nanoseconds. */
#define UNLOAD_NS 10000000000ULL

/*
 * The connection asked for the split, and the programs go away: the extension, the sockops
 * program, the threads. While they are loaded and nothing is attached, the sender copies
 * through the pages that it pins, which counts as a run. Once no program of the two paths is
 * loaded, a send begins no split and counts no run. A program is freed in a work item, after
 * a grace period, so the transfer is repeated until one makes no run.
 */
static void test_unloaded(struct copy_test *t, struct bpf_link **link, struct bpf_link **sockops)
{
	long runs = mptcp_mib("CopyRuns");
	__u64 start;

	bpf_link__destroy(*link);
	bpf_link__destroy(*sockops);
	*link = *sockops = NULL;
	transfer(t);
	ASSERT_GT(mptcp_mib("CopyRuns"), runs, "runs_while_loaded");

	run_prog(t->skel->progs.stop_worker, 0);
	run_prog(t->skel->progs.stop_worker, 1);
	sock_copy__destroy(t->skel);
	t->skel = NULL;
	start = now_ns();
	do {
		runs = mptcp_mib("CopyRuns");
		if (!transfer(t))
			return;
		if (mptcp_mib("CopyRuns") == runs)
			return;
		usleep(1000);
	} while (now_ns() - start < UNLOAD_NS);
	ASSERT_EQ(mptcp_mib("CopyRuns"), runs, "no_run_with_no_program");
}

static char cap_log[16 * 1024];

/*
 * Load the program @name of progs/sock_copy.c alone, as a task without CAP_NET_ADMIN. A member
 * is loaded with the struct_ops map @map, and with the other members of that map. The load
 * fails with @err, and with @msg in the log of the program.
 */
static void load_without_cap(const char *name, const char *map, int err, const char *msg)
{
	struct sock_copy *skel = sock_copy__open();
	struct bpf_program *prog, *other;
	struct bpf_map *m;
	__u64 caps = 0;
	int ret;

	if (!ASSERT_OK_PTR(skel, "open"))
		return;
	prog = bpf_object__find_program_by_name(skel->obj, name);
	if (!ASSERT_OK_PTR(prog, name))
		goto out;
	bpf_object__for_each_program(other, skel->obj)
		bpf_program__set_autoload(other, other == prog);
	bpf_object__for_each_map(m, skel->obj)
		if (bpf_map__type(m) == BPF_MAP_TYPE_STRUCT_OPS)
			bpf_map__set_autocreate(m, map && !strcmp(bpf_map__name(m), map));
	cap_log[0] = '\0';
	bpf_program__set_log_buf(prog, cap_log, sizeof(cap_log));
	if (!ASSERT_OK(cap_disable_effective(1ULL << CAP_NET_ADMIN, &caps), "drop CAP_NET_ADMIN"))
		goto out;
	ret = sock_copy__load(skel);
	ASSERT_OK(cap_enable_effective(caps, NULL), "restore CAP_NET_ADMIN");
	if (ASSERT_EQ(ret, err, name))
		ASSERT_HAS_SUBSTR(cap_log, msg, "log");
out:
	sock_copy__destroy(skel);
}

/*
 * The graphs of the split copy state CAP_NET_ADMIN. A task without it loads no program that
 * takes part in a path: a member, the program whose threads take the pieces out, which is
 * never attached, and the sockops program. The kfunc of the sockops program is no edge. The
 * graph of "sock_copy" lists it.
 */
static void test_capability(void)
{
	load_without_cap("copy_run", "copy_ops", -EPERM,
			 "the program is an entry of path sock_copy, which needs capability 12");
	load_without_cap("copy_piece", "copy_ops_label", -EPERM,
			 "the program is an entry of path sock_copy_piece, which needs capability 12");
	load_without_cap("create_worker", NULL, -EPERM,
			 "the program calls a kfunc of path sock_copy_piece, which needs capability 12");
	load_without_cap("split_sock", NULL, -EPERM,
			 "the program calls a kfunc of path sock_copy, which needs capability 12");
}

static struct bpf_link *attach(struct bpf_map *map)
{
	struct bpf_link *link = bpf_map__attach_struct_ops(map);

	ASSERT_OK_PTR(link, "attach");
	return link;
}

void serial_test_sock_copy(void)
{
	struct network_helper_opts mptcp_opts = { .proto = IPPROTO_MPTCP };
	struct copy_test t = { .listen_fd = -1, .client = -1, .server = -1, .buf = MAP_FAILED };
	struct bpf_link *sockops = NULL, *link = NULL;
	struct sock_copy *skel;
	int cg_fd, i;

	RUN_TESTS(sock_copy_fail);
	if (test__start_subtest("capability"))
		test_capability();

	cg_fd = test__join_cgroup(CG_NAME);
	if (!ASSERT_GE(cg_fd, 0, "join_cgroup"))
		return;
	/*
	 * The body of a worker calls the frames of piece(). The program that creates the
	 * workers names piece() in its source, and the load binds the two.
	 */
	skel = sock_copy__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		goto out;
	t.skel = skel;

	skel->bss->queues[0] = Q0;
	skel->bss->queues[1] = Q1;
	for (i = 0; i < 2; i++)
		if (!ASSERT_OK(run_prog(skel->progs.create_worker, i), "create_worker"))
			goto out;

	skel->data->first = Q0;
	skel->bss->nr = 2;
	sockops = bpf_program__attach_cgroup(skel->progs.split_sock, cg_fd);
	if (!ASSERT_OK_PTR(sockops, "attach_sockops"))
		goto out;

	/* A plain TCP connection is refused at both ends. */
	t.listen_fd = start_server(AF_INET, SOCK_STREAM, "127.0.0.1", 0, 0);
	if (!ASSERT_GE(t.listen_fd, 0, "start_server"))
		goto out;
	t.client = connect_to_fd(t.listen_fd, 0);
	t.server = accept(t.listen_fd, NULL, NULL);
	ASSERT_GE(t.server, 0, "accept");
	ASSERT_EQ(skel->bss->unsupported, 2, "tcp_unsupported");
	ASSERT_EQ(skel->bss->assigned, 0, "tcp_not_assigned");
	close(t.client);
	close(t.server);
	close(t.listen_fd);
	t.client = t.server = -1;

	t.listen_fd = start_server_str(AF_INET, SOCK_STREAM, "127.0.0.1", 0, &mptcp_opts);
	if (t.listen_fd < 0 && errno == EPROTONOSUPPORT) {
		test__skip();
		goto out;
	}
	if (!ASSERT_GE(t.listen_fd, 0, "start_mptcp_server"))
		goto out;
	t.client = connect_to_fd(t.listen_fd, 0);
	if (!ASSERT_GE(t.client, 0, "connect"))
		goto out;
	t.server = accept(t.listen_fd, NULL, NULL);
	if (!ASSERT_GE(t.server, 0, "accept"))
		goto out;
	/* The first subflow of each end. */
	ASSERT_EQ(skel->bss->assigned, 2, "mptcp_assigned");
	ASSERT_OK(skel->bss->assign_ret, "assign_ret");

	t.buf = mmap(NULL, TOTAL, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (!ASSERT_NEQ(t.buf, MAP_FAILED, "mmap"))
		goto out;
	for (i = 0; i < TOTAL; i++)
		t.buf[i] = pattern(i);

	if (test__start_subtest("none"))
		test_none(&t);

	link = attach(skel->maps.copy_ops_label);
	if (!link)
		goto out;
	if (test__start_subtest("label"))
		test_label(&t);
	bpf_link__destroy(link);

	link = attach(skel->maps.copy_ops);
	if (!link)
		goto out;
	if (test__start_subtest("fan_out"))
		test_fan_out(&t);
	if (test__start_subtest("finish"))
		test_finish(&t);
	if (test__start_subtest("leave"))
		test_leave(&t);
	if (test__start_subtest("decline"))
		test_decline(&t);
	if (test__start_subtest("drop"))
		test_drop(&t);
	if (test__start_subtest("destroy"))
		test_destroy(&t);
	if (test__start_subtest("take_back"))
		test_take_back(&t);
	if (test__start_subtest("fault"))
		test_fault(&t);
	if (test__start_subtest("full"))
		test_full(&t);
	if (test__start_subtest("server"))
		test_server(&t);
	if (test__start_subtest("unloaded")) {
		test_unloaded(&t, &link, &sockops);
		skel = NULL;
	}
out:
	if (t.buf != MAP_FAILED)
		munmap(t.buf, TOTAL);
	if (t.client >= 0)
		close(t.client);
	if (t.server >= 0)
		close(t.server);
	if (t.listen_fd >= 0)
		close(t.listen_fd);
	bpf_link__destroy(link);
	bpf_link__destroy(sockops);
	if (skel && skel->progs.stop_worker && bpf_program__fd(skel->progs.stop_worker) >= 0) {
		run_prog(skel->progs.stop_worker, 0);
		run_prog(skel->progs.stop_worker, 1);
	}
	sock_copy__destroy(skel);
	close(cg_fd);
}
