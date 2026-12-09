// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

/*
 * The turns of two nvme-tcp queues as continuations that a BPF kernel thread resumes, see "The
 * turns of a queue" in drivers/nvme/host/tcp.c. The setup is that of prog_tests/nvme_tcp_exec.c:
 * the target of the kernel over loopback, with null_blk behind it, and a controller whose READ
 * queue (L) and DEFAULT queue (T) are bound to the executor.
 *
 * An extension with kick() gives each turn to the thread. Every completion comes through a
 * turn, so I/O that completes shows that the continuations run the work of the queues. kick()
 * also leaves the turns to the rounds of the thread, throws with them, and the thread drops
 * them: the queues are owed all the same, and the thread runs the turns itself.
 *
 * The extension is detached under load, and the thread ends under load with both queues bound.
 * The work of the queues goes on through the rounds of the thread, and then through io_work.
 */
#include <fcntl.h>
#include <pthread.h>
#include <dirent.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <test_progs.h>
#include "nvme_tcp_turn.skel.h"

#define NQN "nqn.2026-12.org.kernel:bpf-nvme-tcp-turn"
#define HOSTNQN "nqn.2026-12.org.kernel:bpf-nvme-tcp-turn-host"
#define HOSTID "6b2f8d4e-3c5a-4b7f-9dae-1f2a3b4c5d6e"
#define PORT "4431"
#define NVMET "/sys/kernel/config/nvmet"
#define SUBSYS NVMET "/subsystems/" NQN
#define PORTDIR NVMET "/ports/8"
#define T_QID 1		/* the DEFAULT queue: writes */
#define L_QID 2		/* the READ queue: reads */
#define LOAD_MS 1000
/* The quiet in ms that quiesce() waits for */
#define SETTLE_MS 20

/* What kick() does, see progs/nvme_tcp_turn.c. */
enum {
	KICK_OWE,
	KICK_NATIVE,
	KICK_THROW,
};

/* Mirrors struct exec_args in progs/nvme_tcp_turn.c. */
struct exec_args {
	__u32 ctrl;
	__u32 qid;
};

static int run_prog(struct bpf_program *prog, __u32 ctrl, __u32 qid)
{
	struct exec_args args = { .ctrl = ctrl, .qid = qid };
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

static int write_str(const char *path, const char *s)
{
	int fd = open(path, O_WRONLY), ret;

	if (fd < 0)
		return -errno;
	ret = write(fd, s, strlen(s)) == (ssize_t)strlen(s) ? 0 : -errno;
	close(fd);
	return ret;
}

static void target_down(void)
{
	unlink(PORTDIR "/subsystems/" NQN);
	rmdir(PORTDIR);
	write_str(SUBSYS "/namespaces/1/enable", "0");
	rmdir(SUBSYS "/namespaces/1");
	rmdir(SUBSYS);
}

/* The target of the kernel over loopback, with the first device of null_blk behind it. */
static int target_up(void)
{
	if (access(NVMET, F_OK) && mount("none", "/sys/kernel/config", "configfs", 0, NULL))
		return -errno;
	if (access("/dev/nullb0", F_OK) || access(NVMET, F_OK))
		return -ENOENT;
	if (mkdir(SUBSYS, 0755) || write_str(SUBSYS "/attr_allow_any_host", "1") ||
	    mkdir(SUBSYS "/namespaces/1", 0755) ||
	    write_str(SUBSYS "/namespaces/1/device_path", "/dev/nullb0") ||
	    write_str(SUBSYS "/namespaces/1/enable", "1") || mkdir(PORTDIR, 0755) ||
	    write_str(PORTDIR "/addr_trtype", "tcp") || write_str(PORTDIR "/addr_adrfam", "ipv4") ||
	    write_str(PORTDIR "/addr_traddr", "127.0.0.1") ||
	    write_str(PORTDIR "/addr_trsvcid", PORT) ||
	    symlink(SUBSYS, PORTDIR "/subsystems/" NQN))
		return -errno;
	return 0;
}

/* The instance of the controller to NQN and its namespace's block device, or -1. */
static int find_ctrl(char *dev, size_t len)
{
	char path[256], nqn[256];
	struct dirent *e, *n;
	int instance = -1;
	DIR *d, *c;
	FILE *f;

	d = opendir("/sys/class/nvme");
	if (!d)
		return -1;
	while ((e = readdir(d)) && instance < 0) {
		if (strncmp(e->d_name, "nvme", 4))
			continue;
		snprintf(path, sizeof(path), "/sys/class/nvme/%s/subsysnqn", e->d_name);
		f = fopen(path, "r");
		if (!f)
			continue;
		if (fgets(nqn, sizeof(nqn), f) && !strncmp(nqn, NQN, strlen(NQN)))
			instance = atoi(e->d_name + 4);
		fclose(f);
		if (instance < 0)
			continue;
		snprintf(path, sizeof(path), "/sys/class/nvme/%s", e->d_name);
		c = opendir(path);
		while (c && (n = readdir(c))) {
			int a, b, ns;

			if (sscanf(n->d_name, "nvme%dc%dn%d", &a, &b, &ns) == 3) {
				snprintf(dev, len, "/dev/nvme%dn%d", a, ns);
				break;
			}
			if (sscanf(n->d_name, "nvme%dn%d", &a, &ns) == 2) {
				snprintf(dev, len, "/dev/%s", n->d_name);
				break;
			}
		}
		if (c)
			closedir(c);
	}
	closedir(d);
	return instance;
}

struct load {
	const char *dev;
	size_t size;
	bool write;
	volatile bool *stop;
	long ops, errors;
};

static void *io_loop(void *arg)
{
	struct load *l = arg;
	unsigned int seed = l->size;
	void *buf;
	int fd;

	fd = open(l->dev, (l->write ? O_WRONLY : O_RDONLY) | O_DIRECT);
	if (fd < 0 || posix_memalign(&buf, 4096, l->size)) {
		l->errors++;
		if (fd >= 0)
			close(fd);
		return NULL;
	}
	memset(buf, 0x5a, l->size);
	while (!*l->stop) {
		off_t off = (off_t)(rand_r(&seed) % 16384) * l->size;
		ssize_t n = l->write ? pwrite(fd, buf, l->size, off) : pread(fd, buf, l->size, off);

		if (n == (ssize_t)l->size)
			l->ops++;
		else
			l->errors++;
	}
	free(buf);
	close(fd);
	return NULL;
}

/*
 * Two writers of 16 KiB (the T queue) and a reader of 4 KiB (the L queue). A write of 16 KiB
 * goes in the capsule with the defaults of the target. A larger one would wait for an R2T,
 * and io_work sends the data that an R2T releases, also for a bound queue.
 */
struct loaders {
	volatile bool stop;
	pthread_t th[3];
	struct load t[2], l;
};

static void load_start(struct loaders *ld, const char *dev)
{
	int i;

	ld->stop = false;
	for (i = 0; i < 2; i++)
		ld->t[i] = (struct load){ .dev = dev, .size = 16384, .write = true,
					  .stop = &ld->stop };
	ld->l = (struct load){ .dev = dev, .size = 4096, .stop = &ld->stop };
	pthread_create(&ld->th[0], NULL, io_loop, &ld->t[0]);
	pthread_create(&ld->th[1], NULL, io_loop, &ld->t[1]);
	pthread_create(&ld->th[2], NULL, io_loop, &ld->l);
}

static void load_stop(struct loaders *ld)
{
	int i;

	ld->stop = true;
	for (i = 0; i < 3; i++)
		pthread_join(ld->th[i], NULL);
}

/* The load for @ms. */
static void run_load(const char *dev, int ms, struct load *t, struct load *l)
{
	struct loaders ld;

	load_start(&ld, dev);
	usleep(ms * 1000);
	load_stop(&ld);
	t[0] = ld.t[0];
	t[1] = ld.t[1];
	*l = ld.l;
}


/* The load for @ms, which must complete without errors, through both queues. */
static void load_ok(const char *dev, int ms, const char *what)
{
	struct load t[2], l;
	char name[96];

	run_load(dev, ms, t, &l);
	snprintf(name, sizeof(name), "I/O errors %s", what);
	ASSERT_EQ(t[0].errors + t[1].errors + l.errors, 0, name);
	snprintf(name, sizeof(name), "reads %s", what);
	ASSERT_GT(l.ops, 0, name);
	snprintf(name, sizeof(name), "writes %s", what);
	ASSERT_GT(t[0].ops + t[1].ops, 0, name);
}

/*
 * Leave the turns to the rounds, and wait until the continuations that kick() gave before
 * have run their turns. Kicks go on after a load has its last I/O back: a probe in a guest saw
 * them for up to 53 ms. So the count of continuations is stable only once kick() gives none.
 */
static void quiesce(struct nvme_tcp_turn__bss *b)
{
	__u64 resumed;
	int i;

	b->mode = KICK_NATIVE;
	for (i = 0; i < 100; i++) {
		resumed = b->resumed;
		usleep(SETTLE_MS * 1000);
		if (b->resumed == resumed && b->ran == resumed)
			return;
	}
}

static void print_counts(struct nvme_tcp_turn *skel, const char *what)
{
	struct nvme_tcp_turn__bss *b = skel->bss;

	if (env.verbosity <= VERBOSE_NONE)
		return;
	printf("%s: kicked %llu owed %llu declined %llu native %llu thrown %llu; resumed %llu ran %llu intact %llu in the executor %llu; turns L %llu T %llu; waits %llu empty %llu taken %llu dropped %llu; backs %llu parks %llu\n",
	       what, b->kicked, b->owed, b->declined, b->native, b->thrown, b->resumed, b->ran,
	       b->intact, b->in_executor, b->l_turns, b->t_turns, b->waits, b->waits_empty,
	       b->taken, b->dropped, b->backs, b->parks);
}

/*
 * kick() gives every turn to the thread, and the thread resumes each one: the continuations
 * run the turns. A round may still run a turn itself, of a kick that came between its look
 * at the turn and its own, so the test does not count those.
 */
static void owe_turns(struct nvme_tcp_turn *skel, const char *dev)
{
	struct nvme_tcp_turn__bss *b = skel->bss;

	load_ok(dev, LOAD_MS, "through continuations");
	quiesce(b);
	print_counts(skel, "owe");
	ASSERT_GT(b->kicked, 0, "kicks");
	ASSERT_GT(b->owed, 0, "turns given to the thread");
	ASSERT_GT(b->resumed, 0, "continuations");
	ASSERT_EQ(b->intact, b->resumed, "frames intact");
	ASSERT_EQ(b->in_executor, b->resumed, "continuations in the executor");
	ASSERT_EQ(b->ran, b->resumed, "every continuation ran its turn");
	ASSERT_EQ(b->run_err, 0, "turn errors of continuations");
	ASSERT_EQ(b->destroyed, 0, "destroyed");
	ASSERT_EQ(b->last_err, 0, "turn errors");
	ASSERT_GT(b->l_turns, 0, "L turns");
	ASSERT_GT(b->t_turns, 0, "T turns");
}

/* What kick() does not give to the thread, and what the thread drops, the rounds run. */
static void leave_turns(struct nvme_tcp_turn *skel, const char *dev)
{
	struct nvme_tcp_turn__bss *b = skel->bss;
	__u64 resumed = b->resumed, l_turns = b->l_turns, taken;

	b->mode = KICK_NATIVE;
	load_ok(dev, 300, "with turns left to the rounds");
	print_counts(skel, "native");
	ASSERT_GT(b->native, 0, "turns left to the rounds");
	ASSERT_EQ(b->resumed, resumed, "no continuation");
	ASSERT_GT(b->l_turns, l_turns, "L turns of the rounds");

	b->mode = KICK_THROW;
	load_ok(dev, 300, "with kick() unwound");
	print_counts(skel, "throw");
	ASSERT_GT(b->thrown, 0, "kicks unwound");
	ASSERT_EQ(b->resumed, resumed, "no continuation of an unwound kick");

	b->mode = KICK_OWE;
	b->drop = 1;
	taken = b->taken;
	load_ok(dev, 300, "with the turns dropped");
	print_counts(skel, "drop");
	ASSERT_GT(b->dropped, 0, "turns dropped");
	ASSERT_EQ(b->resumed, resumed, "no continuation of a dropped turn");
	ASSERT_GT(b->taken, taken, "turns taken");
	b->drop = 0;
	ASSERT_EQ(b->last_err, 0, "turn errors");
}

/*
 * The extension goes under load. The turns that wait go back to the rounds, and no kick()
 * runs after the detach. The thread runs the turns then.
 */
static void detach_loaded(struct nvme_tcp_turn *skel, struct bpf_link **link, const char *dev)
{
	struct nvme_tcp_turn__bss *b = skel->bss;
	struct loaders ld;
	__u64 kicked;
	long reads;

	load_start(&ld, dev);
	usleep(200 * 1000);
	bpf_link__destroy(*link);
	*link = NULL;
	kicked = b->kicked;
	reads = ld.l.ops;
	usleep(300 * 1000);
	load_stop(&ld);
	print_counts(skel, "detach");
	ASSERT_EQ(ld.t[0].errors + ld.t[1].errors + ld.l.errors, 0, "I/O errors across the detach");
	ASSERT_GT(ld.l.ops, reads, "reads after the detach");
	ASSERT_EQ(b->kicked, kicked, "no kick() after the detach");
	ASSERT_EQ(b->last_err, 0, "turn errors");
}

/* Wait until the queue has no binding. The end of a thread's body ends its bindings soon after. */
static bool wait_unbound(struct nvme_tcp_turn *skel, int ctrl, __u32 qid)
{
	int i;

	for (i = 0; i < 5000; i++) {
		if (run_prog(skel->progs.owed_queue, ctrl, qid) == -ENOENT)
			return true;
		usleep(1000);
	}
	return false;
}

/*
 * The thread ends under load, with the extension attached and both queues bound. The bindings
 * end with the body, and take back the turns that wait for the thread: io_work runs the work
 * of the queues again. No I/O fails.
 */
static void end_loaded(struct nvme_tcp_turn *skel, int ctrl, const char *dev)
{
	struct loaders ld;
	long reads;

	load_start(&ld, dev);
	usleep(200 * 1000);
	ASSERT_EQ(run_prog(skel->progs.stop_executor, 0, 0), 0, "stop_executor");
	ASSERT_TRUE(wait_unbound(skel, ctrl, L_QID), "the end of the thread ended the binding of L");
	ASSERT_TRUE(wait_unbound(skel, ctrl, T_QID), "the end of the thread ended the binding of T");
	reads = ld.l.ops;
	usleep(300 * 1000);
	load_stop(&ld);
	print_counts(skel, "end");
	ASSERT_EQ(ld.t[0].errors + ld.t[1].errors + ld.l.errors, 0, "I/O errors across the end");
	ASSERT_GT(ld.l.ops, reads, "reads after the thread ended");
}

static bool bind_both(struct nvme_tcp_turn *skel, int ctrl)
{
	return ASSERT_EQ(run_prog(skel->progs.bind_queue, ctrl, L_QID), 0, "bind L") &&
	       ASSERT_EQ(run_prog(skel->progs.bind_queue, ctrl, T_QID), 0, "bind T");
}

void test_nvme_tcp_turn(void)
{
	struct bpf_link *link = NULL, *tp = NULL;
	struct nvme_tcp_turn *skel = NULL;
	bool executor = false;
	char dev[64] = "";
	int ctrl = -1, err, i;

	if (system("command -v nvme >/dev/null 2>&1")) {
		test__skip();
		return;
	}
	err = target_up();
	if (err == -ENOENT) {
		target_down();
		test__skip();
		return;
	}
	if (!ASSERT_OK(err, "target_up"))
		goto out;
	/* nvme-cli does not load the transport, which may be a module. */
	system("modprobe nvme-tcp >/dev/null 2>&1");
	if (!ASSERT_OK(system("nvme connect -t tcp -a 127.0.0.1 -s " PORT " -n " NQN
			      " --hostnqn " HOSTNQN " --hostid " HOSTID " -i 1 -W 1 >/dev/null"),
		       "nvme connect"))
		goto out;
	/* The controller scans its namespaces after the connect returns. */
	for (i = 0; i < 100; i++) {
		ctrl = find_ctrl(dev, sizeof(dev));
		if (ctrl >= 0 && dev[0] && !access(dev, F_OK))
			break;
		usleep(50 * 1000);
	}
	if (!ASSERT_GE(ctrl, 0, "controller") || !ASSERT_OK(access(dev, F_OK), "namespace"))
		goto out;

	skel = nvme_tcp_turn__open();
	if (!ASSERT_OK_PTR(skel, "open"))
		goto out;
	skel->struct_ops.turn_ops->ctrl = ctrl;
	if (!ASSERT_OK(nvme_tcp_turn__load(skel), "load"))
		goto out;
	skel->bss->ctrl = ctrl;
	skel->bss->l_qid = L_QID;
	skel->bss->t_qid = T_QID;
	skel->bss->budget = 65536;
	/* Not the skeleton's attach, which would attach kick() before the queues are bound. */
	tp = bpf_program__attach(skel->progs.count_back);
	if (!ASSERT_OK_PTR(tp, "attach the tracepoint"))
		goto out;

	if (!ASSERT_EQ(run_prog(skel->progs.create_executor, 0, 0), 0, "create_executor"))
		goto out;
	executor = true;
	if (!bind_both(skel, ctrl))
		goto out;
	link = bpf_map__attach_struct_ops(skel->maps.turn_ops);
	if (!ASSERT_OK_PTR(link, "attach kick()"))
		goto out;

	owe_turns(skel, dev);
	leave_turns(skel, dev);
	detach_loaded(skel, &link, dev);

	/* The work of the queues goes on through the rounds of the thread. */
	load_ok(dev, 300, "after the detach");
	link = bpf_map__attach_struct_ops(skel->maps.turn_ops);
	if (!ASSERT_OK_PTR(link, "attach kick() again"))
		goto out;
	skel->bss->resumed = 0;
	load_ok(dev, 300, "with kick() again");
	ASSERT_GT(skel->bss->resumed, 0, "continuations after the second attach");

	executor = false;
	end_loaded(skel, ctrl, dev);
	load_ok(dev, 300, "through io_work");
out:
	bpf_link__destroy(link);
	bpf_link__destroy(tp);
	if (executor)
		run_prog(skel->progs.stop_executor, 0, 0);
	nvme_tcp_turn__destroy(skel);
	system("nvme disconnect -n " NQN " >/dev/null 2>&1");
	target_down();
}
