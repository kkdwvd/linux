// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

/*
 * Bind two queues of an nvme-tcp controller to one BPF kernel thread, and check that the
 * thread runs their work, the L queue before the T queue. The test runs against the target
 * of the kernel over loopback, with null_blk behind it. The host reads through the READ queue
 * of the controller and writes through its DEFAULT queue (nvme connect -W). The thread serves
 * the READ queue until it owes nothing before each turn of the other.
 *
 * With both queues bound, every completion comes through the thread, so I/O that completes
 * shows that the thread serves them. The thread counts the rounds that began with both queues
 * owed, and those in which the turn of the READ queue ran first.
 *
 * The test also binds a queue to its own task, which is no BPF kernel thread, and runs the
 * turns itself. It checks the refusals of a binding and I/O through io_work once the queues
 * are unbound.
 *
 * The thread ends under load with both queues bound and without an unbind. The bindings end
 * with its body, and the I/O goes on through io_work.
 *
 * The queues of a controller go while they are bound, under load: at a reset, after which the
 * new queues are bound again, and at the deletion of the controller. The bindings end with
 * the queues, and the thread outlives them.
 */
#include <fcntl.h>
#include <pthread.h>
#include <dirent.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <test_progs.h>
#include "nvme_tcp_exec.skel.h"

#define NQN "nqn.2026-11.org.kernel:bpf-nvme-tcp-exec"
#define HOSTNQN "nqn.2026-11.org.kernel:bpf-nvme-tcp-exec-host"
#define HOSTID "5a1e7c3d-2b4f-4a6e-8c9d-0e1f2a3b4c5d"
#define PORT "4430"
#define NVMET "/sys/kernel/config/nvmet"
#define SUBSYS NVMET "/subsystems/" NQN
#define PORTDIR NVMET "/ports/7"
#define T_QID 1		/* the DEFAULT queue: writes */
#define L_QID 2		/* the READ queue: reads */
#define LOAD_MS 1500

/* Mirrors struct exec_args in progs/nvme_tcp_exec.c. */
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

static bool wait_live(int ctrl)
{
	char path[128], state[32];
	bool live = false;
	FILE *f;
	int i;

	snprintf(path, sizeof(path), "/sys/class/nvme/nvme%d/state", ctrl);
	for (i = 0; i < 10000 && !live; i++) {
		f = fopen(path, "r");
		if (f) {
			live = fgets(state, sizeof(state), f) && !strncmp(state, "live", 4);
			fclose(f);
		}
		if (!live)
			usleep(1000);
	}
	return live;
}

/*
 * A reset of the controller under load, with both queues bound to the thread. The stop of a
 * queue waits for a turn that is under way, and the binding ends when the queue is freed. So
 * the queues that the reset sets up are not bound: io_work runs their work until the test
 * binds them again. The requests that the reset cancels are retried, so no I/O fails.
 */
static void reset_bound(struct nvme_tcp_exec *skel, int ctrl, const char *dev)
{
	struct load t[2], l;
	struct loaders ld;
	char path[128];
	__u64 turns;

	snprintf(path, sizeof(path), "/sys/class/nvme/nvme%d/reset_controller", ctrl);
	load_start(&ld, dev);
	usleep(200 * 1000);
	ASSERT_OK(write_str(path, "1"), "reset");
	ASSERT_TRUE(wait_live(ctrl), "live after the reset");
	ASSERT_EQ(run_prog(skel->progs.round_queue, ctrl, L_QID), -ENOENT,
		  "the reset ended the binding of L");
	ASSERT_EQ(run_prog(skel->progs.round_queue, ctrl, T_QID), -ENOENT,
		  "the reset ended the binding of T");
	usleep(300 * 1000);
	load_stop(&ld);
	ASSERT_EQ(ld.t[0].errors + ld.t[1].errors + ld.l.errors, 0, "I/O errors across the reset");
	ASSERT_GT(ld.l.ops, 0, "reads across the reset");
	ASSERT_GT(ld.t[0].ops + ld.t[1].ops, 0, "writes across the reset");
	if (env.verbosity > VERBOSE_NONE)
		printf("across the reset: writes %ld reads %ld, last error of a turn %d\n",
		       ld.t[0].ops + ld.t[1].ops, ld.l.ops, skel->bss->last_err);
	/* A turn that the stop cut short may have met an error of the socket. */
	skel->bss->last_err = 0;

	if (!ASSERT_EQ(run_prog(skel->progs.bind_queue, ctrl, L_QID), 0, "bind L again") ||
	    !ASSERT_EQ(run_prog(skel->progs.bind_queue, ctrl, T_QID), 0, "bind T again"))
		return;
	turns = skel->bss->l_turns;
	run_load(dev, 300, t, &l);
	ASSERT_EQ(t[0].errors + t[1].errors + l.errors, 0, "I/O errors after the reset");
	ASSERT_GT(l.ops, 0, "reads through the thread after the reset");
	ASSERT_GT(t[0].ops + t[1].ops, 0, "writes through the thread after the reset");
	ASSERT_GT(skel->bss->l_turns, turns, "L turns after the reset");
	ASSERT_EQ(skel->bss->last_err, 0, "turn errors after the reset");
}

/*
 * Wait until the queue has no binding. The end of a thread's body ends its bindings soon
 * after it. The test only looks: it runs no turn of the queue.
 */
static bool wait_unbound(struct nvme_tcp_exec *skel, int ctrl, __u32 qid)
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
 * The thread ends under load with both queues bound to it, and nothing unbinds them. The
 * bindings end with the body of the thread: io_work runs the work of the queues again, also
 * what they were owed when the thread ended, and an unbind finds nothing. No I/O fails, and
 * reads and writes complete after the end.
 */
static void end_bound(struct nvme_tcp_exec *skel, int ctrl, const char *dev)
{
	long reads, writes;
	struct loaders ld;

	load_start(&ld, dev);
	usleep(200 * 1000);
	ASSERT_EQ(run_prog(skel->progs.stop_executor, 0, 0), 0, "stop_executor");
	ASSERT_TRUE(wait_unbound(skel, ctrl, L_QID), "the end of the thread ended the binding of L");
	ASSERT_TRUE(wait_unbound(skel, ctrl, T_QID), "the end of the thread ended the binding of T");
	reads = ld.l.ops;
	writes = ld.t[0].ops + ld.t[1].ops;
	usleep(300 * 1000);
	load_stop(&ld);
	ASSERT_EQ(ld.t[0].errors + ld.t[1].errors + ld.l.errors, 0, "I/O errors across the end");
	ASSERT_GT(reads, 0, "reads before the thread ended");
	ASSERT_GT(writes, 0, "writes before the thread ended");
	ASSERT_GT(ld.l.ops, reads, "reads after the thread ended");
	ASSERT_GT(ld.t[0].ops + ld.t[1].ops, writes, "writes after the thread ended");
	ASSERT_EQ(run_prog(skel->progs.unbind_queue, ctrl, L_QID), -ENOENT, "nothing to unbind at L");
	ASSERT_EQ(run_prog(skel->progs.unbind_queue, ctrl, T_QID), -ENOENT, "nothing to unbind at T");
}

/* One read of 4 KiB, which goes through the L queue. */
static void *read_once(void *arg)
{
	const char *dev = arg;
	long err = 0;
	void *buf;
	int fd;

	fd = open(dev, O_RDONLY | O_DIRECT);
	if (fd < 0 || posix_memalign(&buf, 4096, 4096)) {
		if (fd >= 0)
			close(fd);
		return (void *)-1L;
	}
	if (pread(fd, buf, 4096, 0) != 4096)
		err = -1;
	free(buf);
	close(fd);
	return (void *)err;
}

/*
 * The kernel does not check what the task of a binding is. Bind the L queue to the task of
 * the test, which is no BPF kernel thread, and read from another thread. The kernel queues no
 * io_work for a bound queue, so the read waits until the test runs the turns of the queue.
 */
static void serve_from_test(struct nvme_tcp_exec *skel, int ctrl, char *dev)
{
	void *ret = NULL;
	pthread_t th;
	bool done;
	int i;

	if (!ASSERT_EQ(run_prog(skel->progs.bind_queue_to_current, ctrl, L_QID), 0,
		       "bind to the test"))
		return;
	if (!ASSERT_OK(pthread_create(&th, NULL, read_once, dev), "reader")) {
		run_prog(skel->progs.unbind_queue, ctrl, L_QID);
		return;
	}
	usleep(100 * 1000);
	done = !pthread_tryjoin_np(th, &ret);
	ASSERT_FALSE(done, "read without a turn");
	for (i = 0; i < 5000 && !done; i++) {
		run_prog(skel->progs.round_queue, ctrl, L_QID);
		done = !pthread_tryjoin_np(th, &ret);
		if (!done)
			usleep(1000);
	}
	ASSERT_TRUE(done, "read through the turns of the test");
	/* An unbind queues io_work for what is owed, so the read ends in any case. */
	ASSERT_EQ(run_prog(skel->progs.unbind_queue, ctrl, L_QID), 0, "unbind from the test");
	if (!done)
		pthread_join(th, &ret);
	ASSERT_EQ((long)ret, 0, "read");
}

void test_nvme_tcp_exec(void)
{
	struct nvme_tcp_exec *skel = NULL;
	struct load t[2], l;
	struct loaders ld;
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

	skel = nvme_tcp_exec__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		goto out;
	skel->bss->ctrl = ctrl;
	skel->bss->l_qid = L_QID;
	skel->bss->t_qid = T_QID;
	skel->bss->budget = 65536;

	serve_from_test(skel, ctrl, dev);
	if (!ASSERT_EQ(run_prog(skel->progs.create_executor, 0, 0), 0, "create_executor"))
		goto out;
	executor = true;
	ASSERT_EQ(run_prog(skel->progs.bind_queue, ctrl, 99), -ENOENT, "bind no such queue");
	ASSERT_EQ(run_prog(skel->progs.bind_queue, ctrl, 0), -ENOENT, "bind the admin queue");
	ASSERT_EQ(run_prog(skel->progs.unbind_queue, ctrl, L_QID), -ENOENT, "unbind unbound");
	if (!ASSERT_EQ(run_prog(skel->progs.bind_queue, ctrl, L_QID), 0, "bind L") ||
	    !ASSERT_EQ(run_prog(skel->progs.bind_queue, ctrl, T_QID), 0, "bind T"))
		goto out;
	ASSERT_EQ(run_prog(skel->progs.bind_queue, ctrl, T_QID), -EBUSY, "bind twice");

	run_load(dev, LOAD_MS, t, &l);
	ASSERT_EQ(t[0].errors + t[1].errors + l.errors, 0, "I/O errors through the thread");
	ASSERT_GT(t[0].ops + t[1].ops, 0, "writes through the thread");
	ASSERT_GT(l.ops, 0, "reads through the thread");
	ASSERT_GT(skel->bss->l_turns, 0, "L turns");
	ASSERT_GT(skel->bss->t_turns, 0, "T turns");
	ASSERT_GT(skel->bss->both_owed, 0, "rounds with both owed");
	ASSERT_EQ(skel->bss->l_first, skel->bss->both_owed, "L first whenever both were owed");
	ASSERT_EQ(skel->bss->last_err, 0, "turn errors");
	if (env.verbosity > VERBOSE_NONE)
		printf("writes %ld reads %ld; turns L %llu T %llu; both owed %llu, L first %llu; parks %llu\n",
		       t[0].ops + t[1].ops, l.ops, skel->bss->l_turns, skel->bss->t_turns,
		       skel->bss->both_owed, skel->bss->l_first, skel->bss->parks);

	reset_bound(skel, ctrl, dev);

	/* An unbind gives the work back to io_work while the thread lives. */
	ASSERT_EQ(run_prog(skel->progs.unbind_queue, ctrl, L_QID), 0, "unbind L");
	ASSERT_EQ(run_prog(skel->progs.unbind_queue, ctrl, T_QID), 0, "unbind T");
	ASSERT_EQ(run_prog(skel->progs.round_queue, ctrl, T_QID), -ENOENT, "turn of an unbound queue");
	run_load(dev, 300, t, &l);
	ASSERT_EQ(t[0].errors + t[1].errors + l.errors, 0, "I/O errors through io_work");
	ASSERT_GT(l.ops, 0, "reads through io_work");
	ASSERT_GT(t[0].ops + t[1].ops, 0, "writes through io_work");

	if (!ASSERT_EQ(run_prog(skel->progs.bind_queue, ctrl, L_QID), 0, "bind L once more") ||
	    !ASSERT_EQ(run_prog(skel->progs.bind_queue, ctrl, T_QID), 0, "bind T once more"))
		goto out;
	executor = false;
	end_bound(skel, ctrl, dev);

	/*
	 * The deletion of the controller under load, with both queues bound to a new thread. The
	 * bindings end with the queues. The thread outlives them, and its rounds find no queue.
	 */
	if (!ASSERT_EQ(run_prog(skel->progs.create_executor, 0, 0), 0, "create_executor again"))
		goto out;
	executor = true;
	if (ASSERT_EQ(run_prog(skel->progs.bind_queue, ctrl, L_QID), 0, "bind L to the new thread") &&
	    ASSERT_EQ(run_prog(skel->progs.bind_queue, ctrl, T_QID), 0, "bind T to the new thread")) {
		load_start(&ld, dev);
		usleep(200 * 1000);
		ASSERT_OK(system("nvme disconnect -n " NQN " >/dev/null 2>&1"), "disconnect");
		load_stop(&ld);
		ASSERT_GT(ld.l.ops, 0, "reads before the deletion");
		ASSERT_GT(ld.t[0].ops + ld.t[1].ops, 0, "writes before the deletion");
		ASSERT_EQ(run_prog(skel->progs.round_queue, ctrl, L_QID), -ENOENT,
			  "the deletion ended the binding of L");
		ASSERT_EQ(run_prog(skel->progs.round_queue, ctrl, T_QID), -ENOENT,
			  "the deletion ended the binding of T");
	}
	executor = false;
	ASSERT_EQ(run_prog(skel->progs.stop_executor, 0, 0), 0, "stop the thread whose queues went");
out:
	if (executor)
		run_prog(skel->progs.stop_executor, 0, 0);
	nvme_tcp_exec__destroy(skel);
	system("nvme disconnect -n " NQN " >/dev/null 2>&1");
	target_down();
}
