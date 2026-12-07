// SPDX-License-Identifier: GPL-2.0
/*
 * The push of a TCP socket as a path that an extension steers: the computation graph
 * "tcp_tx", see net/ipv4/tcp_bpf_tx_graph.h and net/ipv4/tcp_bpf_tx_ext.c.
 *
 * A sockops program puts the two ends of a loopback connection in scope. The extension of
 * progs/tcp_tx_ext.c gets the pushes of the client: it pushes in line, or it suspends the
 * push into the queue "xmit". A BPF kthread serves the queue, or the task of the test does
 * with a syscall program. The test checks who pushes, and that every byte arrives: where a
 * program pushes, and where the kernel takes the push back.
 *
 * One extension is attached at a time, and it gets the pushes of every socket with a
 * label, so the test is serial.
 */
#include <test_progs.h>
#include "cap_helpers.h"
#include "cgroup_helpers.h"
#include "network_helpers.h"
#include "tcp_tx_ext.skel.h"
#include "tcp_tx_ext_fail.skel.h"
#include "../progs/tcp_tx_ext.h"

#define CG_NAME	"/tcp_tx_ext"
/* The queue of the test. The label of a socket is the index plus one. */
#define QUEUE	5

static struct tcp_tx_ext *skel;
static int client = -1, server = -1;

static int run_queue(struct bpf_program *prog, __u32 queue)
{
	struct tcp_tx_ext_args args = { .queue = queue };
	LIBBPF_OPTS(bpf_test_run_opts, opts,
		.ctx_in = &args,
		.ctx_size_in = sizeof(args),
	);
	int err;

	err = bpf_prog_test_run_opts(bpf_program__fd(prog), &opts);
	if (!ASSERT_OK(err, bpf_program__name(prog)))
		return -1;
	return (int)opts.retval;
}

static int run(struct bpf_program *prog)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts);
	int err;

	err = bpf_prog_test_run_opts(bpf_program__fd(prog), &opts);
	if (!ASSERT_OK(err, bpf_program__name(prog)))
		return -1;
	return (int)opts.retval;
}

/* The client sends one byte. Returns 0 if it is in the write queue. */
static int send_byte(void)
{
	char c = 'x';

	return ASSERT_EQ(send(client, &c, 1, 0), 1, "send") ? 0 : -1;
}

/* Does the server get @n bytes within @timeout_ms? */
static bool arrives(int n, int timeout_ms)
{
	char buf[16];
	int got = 0, ret;

	if (!ASSERT_OK(settimeo(server, timeout_ms), "settimeo"))
		return false;
	while (got < n) {
		ret = recv(server, buf, n - got, 0);
		if (ret <= 0)
			return false;
		got += ret;
	}
	return true;
}

static void set_mode(__u32 mode, __u32 cont)
{
	skel->bss->cont = cont;
	skel->bss->mode = mode;
}

/* Wait until a counter of the programs is past @before. A thread counts, and not at once. */
static bool past(__u64 *counter, __u64 before)
{
	int i;

	for (i = 0; i < 1000 && *counter <= before; i++)
		usleep(1000);
	return *counter > before;
}

/*
 * Start a subtest with an empty queue that is in service. A program that asks the queue
 * for a continuation ends what a lease of an earlier subtest left behind.
 */
static void reset_queue(void)
{
	set_mode(MODE_INLINE, CONT_PUSH);
	while (run_queue(skel->progs.take_resume, QUEUE) > 0)
		;
	arrives(1, 10);
}

/* Start the BPF kthread that serves the queue, and wait until it has looked and found nothing. */
static bool start_executor(void)
{
	__u64 parks = skel->bss->exec_parks;

	return ASSERT_OK(run(skel->progs.start_executor), "start_executor") &&
	       ASSERT_TRUE(past(&skel->bss->exec_parks, parks), "executor parks");
}

/* The entry ends the invocation, and the caller pushes. */
static void test_inline(void)
{
	__u64 entries = skel->bss->entries, inlined = skel->bss->inlined;
	__u64 enqueued = skel->bss->enqueued;

	set_mode(MODE_INLINE, CONT_PUSH);
	if (!send_byte())
		ASSERT_TRUE(arrives(1, 300), "arrives");
	ASSERT_EQ(skel->bss->entries, entries + 1, "entries");
	ASSERT_EQ(skel->bss->inlined, inlined + 1, "inlined");
	ASSERT_EQ(skel->bss->enqueued, enqueued, "enqueued");
	/* The label that the sockops program gave the socket */
	ASSERT_EQ(skel->bss->label_seen, QUEUE + 1, "label");
}

/* The entry suspends the push, and a BPF kthread takes it out and pushes. */
static void test_thread(void)
{
	__u64 resumed = skel->bss->resumed;
	__u64 served = skel->bss->served, enqueued = skel->bss->enqueued;

	if (!start_executor())
		return;
	/* The thread waits for a wake, and the entry gives none. The test does. */
	set_mode(MODE_ENQUEUE, CONT_PUSH);
	if (!send_byte()) {
		ASSERT_FALSE(arrives(1, 200), "waits");
		ASSERT_GE(run(skel->progs.wake_executor), 0, "wake_executor");
		ASSERT_TRUE(arrives(1, 1000), "arrives");
		ASSERT_TRUE(past(&skel->bss->served, served), "served");
		ASSERT_EQ(skel->bss->enqueued, enqueued + 1, "enqueued");
		ASSERT_EQ(skel->bss->resumed, resumed + 1, "resumed");
		/* The continuation ran in the thread, and not in the task of the test. */
		ASSERT_NEQ(skel->bss->exec_tid, 0, "tid");
		ASSERT_NEQ(skel->bss->exec_tid, sys_gettid(), "tid of the test");
		ASSERT_EQ(skel->bss->resumed_tid, skel->bss->exec_tid, "ran in");
	}

	/*
	 * The entry wakes the thread. The thread may get to the socket while the sender has
	 * it still. It leaves the push to the sender then, which enters once more.
	 */
	resumed = skel->bss->resumed;
	enqueued = skel->bss->enqueued;
	set_mode(MODE_WAKE, CONT_PUSH);
	if (!send_byte()) {
		ASSERT_TRUE(arrives(1, 1000), "arrives, woken by the entry");
		set_mode(MODE_INLINE, CONT_PUSH);
		ASSERT_TRUE(past(&skel->bss->resumed, resumed), "resumed, woken by the entry");
		ASSERT_GE(skel->bss->enqueued, enqueued + 1, "enqueued, woken by the entry");
	}
	set_mode(MODE_INLINE, CONT_PUSH);
	ASSERT_EQ(run(skel->progs.stop_executor), 0, "stop_executor");
}

/*
 * One push is pending for a socket. A request that comes while it waits becomes a part of
 * it: the kernel does not enter the extension, and the one push sends the data of both.
 */
static void test_fold(void)
{
	__u64 entries = skel->bss->entries, enqueued = skel->bss->enqueued;
	__u64 resumed = skel->bss->resumed;

	set_mode(MODE_ENQUEUE, CONT_PUSH);
	if (send_byte())
		goto out;
	ASSERT_EQ(skel->bss->entries, entries + 1, "entries");
	ASSERT_EQ(skel->bss->enqueued, enqueued + 1, "enqueued");
	/* Nobody serves the queue, and the lease has not run out. */
	ASSERT_FALSE(arrives(1, 200), "waits");
	if (send_byte())
		goto out;
	ASSERT_EQ(skel->bss->entries, entries + 1, "entries after fold");
	ASSERT_EQ(run_queue(skel->progs.take_resume, QUEUE), 1, "take_resume");
	ASSERT_TRUE(arrives(2, 300), "arrives");
	ASSERT_EQ(skel->bss->resumed, resumed + 1, "resumed");
	ASSERT_EQ(run_queue(skel->progs.take_resume, QUEUE), 0, "take_resume, empty");
	/* Another queue has nothing either, and one out of range is no queue. */
	ASSERT_EQ(run_queue(skel->progs.take_resume, QUEUE + 1), 0, "take_resume, other");
	ASSERT_EQ(run_queue(skel->progs.take_resume, 1 << 20), 0, "take_resume, no queue");
out:
	set_mode(MODE_INLINE, CONT_PUSH);
}

/* A program gives the continuation back unresumed. The kernel pushes from a kworker. */
static void test_drop(void)
{
	__u64 resumed = skel->bss->resumed, destroyed = skel->bss->destroyed;

	set_mode(MODE_ENQUEUE, CONT_PUSH);
	if (!send_byte()) {
		ASSERT_FALSE(arrives(1, 200), "waits");
		ASSERT_EQ(run_queue(skel->progs.take_drop, QUEUE), 1, "take_drop");
		ASSERT_TRUE(arrives(1, 2000), "arrives");
	}
	/* A program calls the destroy function of the frame, which pushes at "handed". */
	if (!send_byte()) {
		ASSERT_FALSE(arrives(1, 200), "waits");
		ASSERT_EQ(run_queue(skel->progs.take_destroy, QUEUE), 1, "take_destroy");
		ASSERT_TRUE(arrives(1, 2000), "arrives destroyed");
		ASSERT_EQ(skel->bss->destroyed, destroyed + 1, "destroyed");
	}
	/* The kernel ran no continuation for either, and no destroy function for the drop. */
	ASSERT_EQ(skel->bss->resumed, resumed, "resumed");
	set_mode(MODE_INLINE, CONT_PUSH);
}

/* A program that is not bound to the program of push() gets nothing out of the queue. */
static void test_unbound(void)
{
	set_mode(MODE_ENQUEUE, CONT_PUSH);
	if (!send_byte()) {
		ASSERT_EQ(run_queue(skel->progs.take_stranger, QUEUE), 0, "take_stranger");
		ASSERT_FALSE(arrives(1, 200), "waits");
		ASSERT_EQ(run_queue(skel->progs.take_resume, QUEUE), 1, "take_resume");
		ASSERT_TRUE(arrives(1, 300), "arrives");
	}
	set_mode(MODE_INLINE, CONT_PUSH);
}

/* The entry names a queue that the path does not have. The caller pushes. */
static void test_no_queue(void)
{
	__u64 enqueued = skel->bss->enqueued;

	skel->bss->bad_queue = true;
	set_mode(MODE_ENQUEUE, CONT_PUSH);
	if (!send_byte()) {
		ASSERT_TRUE(arrives(1, 300), "arrives");
		ASSERT_EQ(skel->bss->enqueued, enqueued + 1, "enqueued");
		ASSERT_EQ(run_queue(skel->progs.take_resume, QUEUE), 0, "take_resume");
	}
	skel->bss->bad_queue = false;
	set_mode(MODE_INLINE, CONT_PUSH);
}

/*
 * Nobody serves the queue. The kernel pushes when the lease of the unsent data runs out,
 * after a second. The queue takes no push from then on, and the callers push, until a
 * program asks the queue for a continuation again.
 */
static void test_lease(void)
{
	__u64 resumed = skel->bss->resumed, enqueued = skel->bss->enqueued;

	set_mode(MODE_ENQUEUE, CONT_PUSH);
	if (send_byte())
		goto out;
	ASSERT_FALSE(arrives(1, 300), "waits");
	ASSERT_TRUE(arrives(1, 5000), "arrives after the lease");
	ASSERT_EQ(skel->bss->resumed, resumed, "resumed");

	/* The entry suspends as before, and the queue hands the push back at once. */
	if (send_byte())
		goto out;
	ASSERT_TRUE(arrives(1, 300), "arrives while closed");
	ASSERT_EQ(skel->bss->enqueued, enqueued + 2, "enqueued");

	/* A program looks at the queue. It finds nothing, and the queue is in service again. */
	ASSERT_EQ(run_queue(skel->progs.take_resume, QUEUE), 0, "take_resume, empty");
	if (send_byte())
		goto out;
	ASSERT_FALSE(arrives(1, 300), "waits again");
	ASSERT_EQ(run_queue(skel->progs.take_resume, QUEUE), 1, "take_resume");
	ASSERT_TRUE(arrives(1, 300), "arrives");
	ASSERT_EQ(skel->bss->resumed, resumed + 1, "resumed after reopen");
out:
	set_mode(MODE_INLINE, CONT_PUSH);
}

/*
 * The executor finds the socket owned: the sender waits in the entry with it. The executor
 * leaves the push to the owner, which pushes when it lets the socket go.
 */
static void test_owned(void)
{
	__u64 deferred = skel->bss->deferred_seen, entries = skel->bss->entries;

	if (libbpf_num_possible_cpus() < 2) {
		test__skip();
		return;
	}
	if (!start_executor())
		return;
	set_mode(MODE_OWNED, CONT_PUSH);
	if (!send_byte()) {
		ASSERT_TRUE(arrives(1, 1000), "arrives");
		ASSERT_EQ(skel->bss->deferred_seen, deferred + 1, "left to the owner");
		/* The owner entered once more where it let the socket go, and pushed in line. */
		ASSERT_EQ(skel->bss->entries, entries + 2, "entries");
	}
	set_mode(MODE_INLINE, CONT_PUSH);
	ASSERT_EQ(run(skel->progs.stop_executor), 0, "stop_executor");
}

/*
 * The kernel stops the entry with the frame in hand, and the caller pushes. Then it stops a
 * continuation at the executor: the landing pad of the continuation pushes, and the thread
 * that called the continuation is unwound with it.
 */
static void test_throw(void)
{
	__u64 resumed = skel->bss->resumed, served = skel->bss->served;
	__u64 enqueued = skel->bss->enqueued;

	set_mode(MODE_THROWS, CONT_PUSH);
	if (!send_byte())
		ASSERT_TRUE(arrives(1, 300), "arrives, entry stopped");
	ASSERT_EQ(skel->bss->enqueued, enqueued, "enqueued");

	if (!start_executor())
		goto out;
	set_mode(MODE_ENQUEUE, CONT_THROWS);
	if (!send_byte()) {
		ASSERT_GE(run(skel->progs.wake_executor), 0, "wake_executor");
		ASSERT_TRUE(arrives(1, 2000), "arrives, continuation stopped");
		ASSERT_EQ(skel->bss->resumed, resumed + 1, "resumed");
		ASSERT_EQ(skel->bss->served, served, "served");
	}
	set_mode(MODE_INLINE, CONT_PUSH);
	ASSERT_EQ(run(skel->progs.stop_executor), -ECANCELED, "stop_executor");
out:
	set_mode(MODE_INLINE, CONT_PUSH);
}

/*
 * The executor ends with a push pending in its queue. The keeper gives the push back then,
 * with the cause "server", and the kernel pushes: the data does not wait for its lease, which
 * is a second. The tracepoint of the keeper says why the push came back. The queue takes no
 * push from then on, as after a lease, until a program asks it for a continuation again.
 */
static void test_server(void)
{
	__u64 resumed = skel->bss->resumed, enqueued = skel->bss->enqueued;
	__u64 lease, ended;
	struct bpf_link *back;

	back = bpf_program__attach(skel->progs.given_back);
	if (!ASSERT_OK_PTR(back, "attach given_back"))
		return;
	/* The thread asks the queue, finds nothing and parks. The entry gives it no wake. */
	if (!start_executor())
		goto out;
	lease = skel->bss->back_lease;
	ended = skel->bss->back_server;
	set_mode(MODE_ENQUEUE, CONT_PUSH);
	if (send_byte()) {
		run(skel->progs.stop_executor);
		goto out;
	}
	ASSERT_FALSE(arrives(1, 200), "waits");
	ASSERT_EQ(run(skel->progs.stop_executor), 0, "stop_executor");
	/* The lease of the push has more than half a second left. */
	ASSERT_TRUE(arrives(1, 500), "arrives at the end of the executor");
	ASSERT_EQ(skel->bss->back_server, ended + 1, "given back for the end of the executor");
	ASSERT_EQ(skel->bss->back_lease, lease, "given back for the lease");
	ASSERT_EQ(skel->bss->resumed, resumed, "resumed");

	/* The entry suspends as before, and the queue hands the push back at once. */
	if (send_byte())
		goto out;
	ASSERT_TRUE(arrives(1, 300), "arrives while stalled");
	ASSERT_EQ(skel->bss->enqueued, enqueued + 2, "enqueued");
	ASSERT_EQ(skel->bss->back_server, ended + 1, "given back, stalled");

	/* A program looks at the queue. It finds nothing, and the queue is in service again. */
	ASSERT_EQ(run_queue(skel->progs.take_resume, QUEUE), 0, "take_resume, empty");
	if (send_byte())
		goto out;
	ASSERT_FALSE(arrives(1, 300), "waits again");
	ASSERT_EQ(run_queue(skel->progs.take_resume, QUEUE), 1, "take_resume");
	ASSERT_TRUE(arrives(1, 300), "arrives");
	ASSERT_EQ(skel->bss->resumed, resumed + 1, "resumed after the stall");
out:
	set_mode(MODE_INLINE, CONT_PUSH);
	bpf_link__destroy(back);
}

/*
 * The extension is detached with a push pending. The kernel takes the push back and
 * pushes. Sockets with a label push for themselves after that: no thread serves the xmit
 * queue of net/ipv4/tcp_bpf_tx.c.
 */
static void test_detach(struct bpf_link **link)
{
	__u64 entries, resumed = skel->bss->resumed;

	set_mode(MODE_ENQUEUE, CONT_PUSH);
	if (send_byte())
		goto out;
	ASSERT_FALSE(arrives(1, 200), "waits");
	bpf_link__destroy(*link);
	*link = NULL;
	/* The detach took the push back. Its lease has more than half a second left. */
	ASSERT_TRUE(arrives(1, 500), "arrives after detach");
	ASSERT_EQ(skel->bss->resumed, resumed, "resumed");

	entries = skel->bss->entries;
	if (!send_byte())
		ASSERT_TRUE(arrives(1, 300), "arrives with no extension");
	ASSERT_EQ(skel->bss->entries, entries, "entries with no extension");
	/* The queue has nothing left of the extension. */
	ASSERT_EQ(run_queue(skel->progs.take_resume, QUEUE), 0, "take_resume");

	/* An extension that is attached again gets the pushes, and its queue is open. */
	set_mode(MODE_ENQUEUE, CONT_PUSH);
	*link = bpf_map__attach_struct_ops(skel->maps.tcp_tx_ext);
	if (!ASSERT_OK_PTR(*link, "attach again"))
		goto out;
	if (!send_byte()) {
		ASSERT_FALSE(arrives(1, 200), "waits again");
		ASSERT_EQ(run_queue(skel->progs.take_resume, QUEUE), 1, "take_resume again");
		ASSERT_TRUE(arrives(1, 300), "arrives again");
	}
out:
	set_mode(MODE_INLINE, CONT_PUSH);
}

static const struct {
	const char *name;
	void (*fn)(void);
} subtests[] = {
	{ "inline", test_inline },
	{ "thread", test_thread },
	{ "fold", test_fold },
	{ "drop", test_drop },
	{ "unbound", test_unbound },
	{ "no_queue", test_no_queue },
	{ "lease", test_lease },
	{ "owned", test_owned },
	{ "throw", test_throw },
	{ "server", test_server },
};

/*
 * The programs of progs/tcp_tx_ext_fail.c, which leave the graph. A case is a struct_ops
 * program with a map of its own, or a program that is no member of a struct_ops. The load
 * fails with @msg in the log.
 */
static const struct {
	const char *name;
	const char *msg;
} refused[] = {
	{ "keeps", "Unreleased reference" },
	{ "pushes_twice", "resource release invalidated this pointer" },
	{ "other_sock",
	  "release function bpf_tcp_tx_push expects referenced PTR_TO_BTF_ID passed to R1" },
	{ "sleeps", "member push of struct bpf_tcp_tx_ops cannot be sleepable" },
	{ "entry_dequeues", "queue xmit is resumed by programs of another type" },
	{ "cont_keeps", "Unreleased reference" },
	{ "cont_reads", "invalid mem access 'scalar'" },
	{ "cont_enqueues",
	  "kfunc bpf_tcp_tx_enqueue cannot suspend the invocation at node handed of path tcp_tx" },
	{ "cont_allocs",
	  "kfunc bpf_coro_frame_alloc_sock cannot be called while the invocation is at node handed of path tcp_tx" },
	{ "cont_sleeps", "program must be sleepable to call sleepable kfunc bpf_task_park" },
	{ "no_destroy", "parked coro_frame has no destroy function in its second slot" },
	{ "destroy_allocs",
	  "kfunc bpf_coro_frame_alloc_sock cannot be called while the invocation is at node handed of path tcp_tx" },
	{ "destroy_keeps", "Unreleased reference" },
	{ "too_big", "coro_frame of 64 bytes does not fit in its host" },
	{ "lends_twice", "has a coro_frame in its memory already: a host lends its memory once" },
	{ "no_host", "which is in none of its slots" },
	{ "holds", "deferred coro_frame holds a reference besides its host" },
	{ "cached", "deferred coro_frame is not in memory of a host" },
	{ "dequeues_bh_on", "kfunc bpf_tcp_tx_dequeue needs a context with bh_off" },
	{ "calls_bh_on", "a continuation of queue xmit needs a context with bh_off" },
	{ "calls_twice", "has type scalar, expected func" },
	{ "keeps_cont", "Unreleased reference" },
	{ "sleeps_with_cont", "cannot sleep with a continuation of queue xmit" },
	{ "sleeps_bh_off",
	  "kernel func bpf_task_park is sleepable within bottom-half-disabled region" },
	{ "pushes_no_invocation",
	  "release function bpf_tcp_tx_push expects referenced PTR_TO_BTF_ID passed to R1" },
	{ "xdp_dequeues", "calling kernel function bpf_tcp_tx_dequeue is not allowed" },
};

static char log_buf[1 << 20];

static void test_refused(const char *name, const char *msg)
{
	struct tcp_tx_ext_fail *fail;
	struct bpf_program *prog;
	struct bpf_map *map;
	char ext[64];

	fail = tcp_tx_ext_fail__open();
	if (!ASSERT_OK_PTR(fail, "open"))
		return;
	snprintf(ext, sizeof(ext), "ext_%s", name);
	bpf_object__for_each_map(map, fail->obj)
		if (bpf_map__type(map) == BPF_MAP_TYPE_STRUCT_OPS)
			bpf_map__set_autocreate(map, !strcmp(bpf_map__name(map), ext));
	bpf_object__for_each_program(prog, fail->obj) {
		/* libbpf loads the members of the struct_ops maps that it creates. */
		if (bpf_program__type(prog) != BPF_PROG_TYPE_STRUCT_OPS)
			bpf_program__set_autoload(prog, !strcmp(bpf_program__name(prog), name));
		bpf_program__set_log_buf(prog, log_buf, sizeof(log_buf));
	}
	log_buf[0] = '\0';
	if (ASSERT_ERR(tcp_tx_ext_fail__load(fail), "load") &&
	    !ASSERT_HAS_SUBSTR(log_buf, msg, "log"))
		fprintf(stderr, "%s\n", log_buf);
	tcp_tx_ext_fail__destroy(fail);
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
 * The path "tcp_tx" states CAP_NET_ADMIN, see net/ipv4/tcp_bpf_tx_graph.h. A loader without
 * the capability gets no program of the path loaded: the verifier refuses push(), and a
 * program that takes a push out of the queue "xmit". Every other subtest loads them with
 * the capability.
 */
static void test_capability(void)
{
	struct tcp_tx_ext *obj = tcp_tx_ext__open();

	if (!ASSERT_OK_PTR(obj, "open"))
		return;
	ASSERT_EQ(load_without_cap(obj->obj, NULL), -EPERM, "the entry, no CAP_NET_ADMIN");
	ASSERT_HAS_SUBSTR(cap_log,
			  "the program is an entry of path tcp_tx, which needs capability 12",
			  "log of the entry");
	tcp_tx_ext__destroy(obj);

	obj = tcp_tx_ext__open();
	if (!ASSERT_OK_PTR(obj, "open, server"))
		return;
	ASSERT_EQ(load_without_cap(obj->obj, obj->progs.take_stranger), -EPERM,
		  "a server, no CAP_NET_ADMIN");
	ASSERT_HAS_SUBSTR(cap_log,
			  "the program calls a kfunc of path tcp_tx, which needs capability 12",
			  "log of a server");
	tcp_tx_ext__destroy(obj);
}

void serial_test_tcp_tx_ext(void)
{
	struct bpf_link *sockops = NULL, *link = NULL, *second;
	int cg_fd, listen_fd = -1, i;
	struct sockaddr_in addr;
	socklen_t len = sizeof(addr);

	/* the programs that the graph refuses, each as a subtest of its name */
	for (i = 0; i < ARRAY_SIZE(refused); i++)
		if (test__start_subtest(refused[i].name))
			test_refused(refused[i].name, refused[i].msg);
	if (test__start_subtest("capability"))
		test_capability();

	cg_fd = test__join_cgroup(CG_NAME);
	if (!ASSERT_GE(cg_fd, 0, "join_cgroup"))
		return;
	skel = tcp_tx_ext__open();
	if (!ASSERT_OK_PTR(skel, "open"))
		goto out;
	/*
	 * The programs that call the frames of push() name it in their source, so libbpf
	 * loads push() first and binds them. The body of the executor is code of
	 * start_executor().
	 */
	skel->bss->label = QUEUE + 1;
	if (!ASSERT_OK(tcp_tx_ext__load(skel), "load"))
		goto out;

	link = bpf_map__attach_struct_ops(skel->maps.tcp_tx_ext);
	if (!ASSERT_OK_PTR(link, "attach"))
		goto out;
	/* One extension at a time. */
	second = bpf_map__attach_struct_ops(skel->maps.tcp_tx_ext);
	if (!ASSERT_ERR_PTR(second, "attach twice"))
		bpf_link__destroy(second);

	sockops = bpf_program__attach_cgroup(skel->progs.assign_sock, cg_fd);
	if (!ASSERT_OK_PTR(sockops, "attach_sockops"))
		goto out;
	listen_fd = start_server(AF_INET, SOCK_STREAM, "127.0.0.1", 0, 0);
	if (!ASSERT_GE(listen_fd, 0, "start_server"))
		goto out;
	client = connect_to_fd(listen_fd, 0);
	if (!ASSERT_GE(client, 0, "connect"))
		goto out;
	server = accept(listen_fd, NULL, NULL);
	if (!ASSERT_GE(server, 0, "accept"))
		goto out;
	ASSERT_EQ(skel->bss->assigned, 2, "socks_assigned");
	ASSERT_OK(skel->bss->assign_ret, "assign_ret");
	if (!ASSERT_OK(getsockname(client, (struct sockaddr *)&addr, &len), "getsockname"))
		goto out;
	skel->bss->port = ntohs(addr.sin_port);

	for (i = 0; i < ARRAY_SIZE(subtests); i++) {
		if (!test__start_subtest(subtests[i].name))
			continue;
		reset_queue();
		subtests[i].fn();
	}
	if (test__start_subtest("detach")) {
		reset_queue();
		test_detach(&link);
	}
out:
	if (skel)
		set_mode(MODE_INLINE, CONT_PUSH);
	if (client >= 0)
		close(client);
	if (server >= 0)
		close(server);
	if (listen_fd >= 0)
		close(listen_fd);
	client = server = -1;
	bpf_link__destroy(sockops);
	bpf_link__destroy(link);
	tcp_tx_ext__destroy(skel);
	skel = NULL;
	close(cg_fd);
}
