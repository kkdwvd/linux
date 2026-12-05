// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

/*
 * Requests held at an nvme-tcp queue by struct bpf_nvme_tcp_ops. Each request is a coroutine
 * whose frame is in the request. It waits in the queue "held" of the path "nvme_tcp_rq" until
 * a syscall program that is bound to arrive() takes its continuation out and calls it. The
 * test runs against the target of the kernel over loopback, with a file behind it, so that
 * what is read is what was written. The controller has one I/O queue. The subtests:
 * - order: lower levels leave first and a level leaves in the order of its holds. A program
 *   that is not bound to arrive() gets nothing. The continuations run with bottom halves off,
 *   in no softirq, with their frames intact, and the data is right.
 * - twice: a continuation holds its request once more, and a second call sends it.
 * - lease: the kernel takes back what no program serves in time, and the queue declines
 *   until a program serves it again.
 * - max: a queue holds no more than BPF_NVME_TCP_HELD_MAX requests, and the rest go at once.
 * - declines: a flush, a FUA write, a discard and a read with an elevator have no frame, and
 *   the queue declines a level that it does not have.
 * - resume: a BPF kernel thread that the queue is bound to resumes what is held, in its own
 *   task, between the turns of the queue.
 * - park: such a thread parks when it has nothing to do. The kernel does not wake it for the
 *   requests that its continuations send.
 * - own: the kernel does not wake it either for a request that it drops or that a destroy
 *   function sends. A look at the queue tells the thread that the queue is owed, and a
 *   thread that parks without the look sleeps on its requests.
 * - unwound: the kernel unwinds such a thread while it has a continuation in its hands. The
 *   landing pad drops the continuation, and the kernel sends the request: the binding ends
 *   with the body of the thread, and io_work has the queue again. The queue "held" is
 *   stalled when the thread has ended, and the bind of a new thread ends the stall.
 * - server: the thread that serves a queue ends. The kernel gives back what is held at once,
 *   and the queue is stalled until a program asks it again.
 * - counted: a thread that takes out as many requests as the count says never finds its queue
 *   empty. It is the server if it bound the queue to itself, and its end then gives back
 *   what is held at once. Bound by another task it is not, and the requests wait for the
 *   lease.
 * - age: the age of the oldest held request, at whatever level it waits.
 * - thrown: the kernel unwinds arrive() while it has the request in its hands, with the frame
 *   of the request and without. The landing pad sends the request.
 * - attach: one extension is attached at a time, to a controller that is there, and only the
 *   I/O queues of that controller have a queue "held". A detach waits for a program that has
 *   a continuation in its hands.
 * - drops: a program drops a continuation, or calls the destroy function of its frame. The
 *   kernel takes requests back at a detach, a block timeout, a reset and a deletion of the
 *   controller, and a queue that stops waits for a program that has a continuation in its
 *   hands. No continuation runs for a request that the kernel takes back. The requests
 *   complete, or they fail with the deletion.
 */
#include <fcntl.h>
#include <pthread.h>
#include <dirent.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <test_progs.h>
#include "nvme_tcp_held.skel.h"
#include "progs/nvme_tcp_held.h"

#define NQN "nqn.2026-11.org.kernel:bpf-nvme-tcp-held"
#define HOSTNQN "nqn.2026-11.org.kernel:bpf-nvme-tcp-held-host"
#define HOSTID "6b2f8d4e-3c5a-4b7f-9d0e-1f2a3b4c5d6e"
#define PORT "4431"
#define NVMET "/sys/kernel/config/nvmet"
#define SUBSYS NVMET "/subsystems/" NQN
#define PORTDIR NVMET "/ports/8"
#define IMAGE "/tmp/nvme_tcp_held.img"
#define IMAGE_MB 64
#define QID 1		/* the one I/O queue */
#define BLK 4096
/* In blocks, away from what a partition scan reads. Both are multiples of 4, see order. */
#define REGION_A 256
#define REGION_B 1024
#define REGION_LEN 64
#define WAIT_MS 3000

#ifndef BLKDISCARD
#define BLKDISCARD _IO(0x12, 119)
#endif

static struct nvme_tcp_held *skel;
static int ctrl = -1;
static char dev[64], disk[64];	/* the block device to read, and the disk whose queue allocates */

static int run_prog_at(struct bpf_program *prog, __u32 at, __u32 qid, __u32 n)
{
	struct held_args args = { .ctrl = at, .qid = qid, .n = n };
	struct bpf_test_run_opts opts = {
		.sz = sizeof(opts),
		.ctx_in = &args,
		.ctx_size_in = sizeof(args),
	};
	int err;

	err = bpf_prog_test_run_opts(bpf_program__fd(prog), &opts);
	if (!ASSERT_OK(err, bpf_program__name(prog)))
		return err;
	return (int)opts.retval;
}

/* For the controller of the test. */
static int run_prog(struct bpf_program *prog, __u32 qid, __u32 n)
{
	return run_prog_at(prog, ctrl, qid, n);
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

static int read_str(const char *path, char *buf, size_t len)
{
	int fd = open(path, O_RDONLY);
	ssize_t n;

	if (fd < 0)
		return -errno;
	n = read(fd, buf, len - 1);
	close(fd);
	if (n < 0)
		return -errno;
	buf[n] = 0;
	return 0;
}

static void target_down(void)
{
	unlink(PORTDIR "/subsystems/" NQN);
	rmdir(PORTDIR);
	write_str(SUBSYS "/namespaces/1/enable", "0");
	rmdir(SUBSYS "/namespaces/1");
	rmdir(SUBSYS);
	unlink(IMAGE);
}

/* The target of the kernel over loopback, with a file behind it. */
static int target_up(void)
{
	int fd;

	if (access(NVMET, F_OK) && mount("none", "/sys/kernel/config", "configfs", 0, NULL))
		return -errno;
	if (access(NVMET, F_OK))
		return -ENOENT;
	fd = open(IMAGE, O_CREAT | O_RDWR | O_TRUNC, 0600);
	if (fd < 0 || ftruncate(fd, IMAGE_MB << 20)) {
		if (fd >= 0)
			close(fd);
		return -errno;
	}
	close(fd);
	if (mkdir(SUBSYS, 0755) || write_str(SUBSYS "/attr_allow_any_host", "1") ||
	    mkdir(SUBSYS "/namespaces/1", 0755) ||
	    write_str(SUBSYS "/namespaces/1/device_path", IMAGE) ||
	    write_str(SUBSYS "/namespaces/1/enable", "1") || mkdir(PORTDIR, 0755) ||
	    write_str(PORTDIR "/addr_trtype", "tcp") || write_str(PORTDIR "/addr_adrfam", "ipv4") ||
	    write_str(PORTDIR "/addr_traddr", "127.0.0.1") ||
	    write_str(PORTDIR "/addr_trsvcid", PORT) ||
	    symlink(SUBSYS, PORTDIR "/subsystems/" NQN))
		return -errno;
	return 0;
}

/*
 * The instance of the controller to NQN, the block device of its namespace (the head with
 * multipath) and the disk under the controller whose queue allocates the requests.
 */
static int find_ctrl(void)
{
	char path[512], nqn[256];
	struct dirent *e, *n;
	int instance = -1;
	DIR *d, *c;

	d = opendir("/sys/class/nvme");
	if (!d)
		return -1;
	while ((e = readdir(d)) && instance < 0) {
		if (strncmp(e->d_name, "nvme", 4))
			continue;
		snprintf(path, sizeof(path), "/sys/class/nvme/%s/subsysnqn", e->d_name);
		if (read_str(path, nqn, sizeof(nqn)) || strncmp(nqn, NQN, strlen(NQN)))
			continue;
		instance = atoi(e->d_name + 4);
		snprintf(path, sizeof(path), "/sys/class/nvme/%s", e->d_name);
		c = opendir(path);
		while (c && (n = readdir(c))) {
			int a, b, ns;

			if (sscanf(n->d_name, "nvme%dc%dn%d", &a, &b, &ns) == 3) {
				snprintf(dev, sizeof(dev), "/dev/nvme%dn%d", a, ns);
				snprintf(disk, sizeof(disk), "%s", n->d_name);
				break;
			}
			if (sscanf(n->d_name, "nvme%dn%d", &a, &ns) == 2) {
				snprintf(dev, sizeof(dev), "/dev/%s", n->d_name);
				snprintf(disk, sizeof(disk), "%s", n->d_name);
				break;
			}
		}
		if (c)
			closedir(c);
	}
	closedir(d);
	return instance;
}

static int queue_attr(const char *attr, const char *val)
{
	char path[256];

	snprintf(path, sizeof(path), "/sys/class/nvme/nvme%d/%s/queue/%s", ctrl, disk, attr);
	return write_str(path, val);
}

static bool ctrl_live(void)
{
	char path[128], state[64];

	snprintf(path, sizeof(path), "/sys/class/nvme/nvme%d/state", ctrl);
	return !read_str(path, state, sizeof(state)) && !strncmp(state, "live", 4);
}

/*
 * What the disk has in flight a while after the I/O of the test is done. It is nothing if no
 * request was lost. Others than the test may have some in flight for a moment: a tool that
 * reads the disk after a write, say.
 */
static int in_flight(void)
{
	char path[256], buf[64];
	int r = -1, w = -1, i;

	snprintf(path, sizeof(path), "/sys/class/nvme/nvme%d/%s/inflight", ctrl, disk);
	for (i = 0; i < 1000; i++) {
		if (read_str(path, buf, sizeof(buf)) || sscanf(buf, "%d %d", &r, &w) != 2)
			return -1;
		if (!r && !w)
			break;
		usleep(1000);
	}
	return r + w;
}

static void pattern(void *buf, off_t off, __u64 salt)
{
	__u64 *w = buf;
	size_t i;

	for (i = 0; i < BLK / 8; i++)
		w[i] = (off + i * 8) ^ 0x9e3779b97f4a7c15ULL ^ salt;
}

/* One I/O of one block, in a thread of its own, so that it can wait at the queue. */
struct io {
	pthread_t th;
	bool write, dsync;
	off_t off;
	__u64 salt;
	/* The threads of one gate do their I/O at the same time. */
	pthread_barrier_t *gate;
	bool done;
	/* 0, or -errno, or -EILSEQ: the data read is not what was written */
	int err;
	__u64 ns;		/* how long the I/O took */
};

static __u64 now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

static void *io_one(void *arg)
{
	void *buf = NULL, *want = NULL;
	struct io *io = arg;
	__u64 start;
	ssize_t n;
	int fd;

	fd = open(dev, (io->write ? O_WRONLY : O_RDONLY) | O_DIRECT | (io->dsync ? O_DSYNC : 0));
	if (fd < 0)
		io->err = -errno;
	else if (posix_memalign(&buf, BLK, BLK) || posix_memalign(&want, BLK, BLK))
		io->err = -ENOMEM;
	if (io->gate)
		pthread_barrier_wait(io->gate);
	start = now_ns();
	if (io->err)
		goto out;
	pattern(want, io->off, io->salt);
	if (io->write)
		n = pwrite(fd, want, BLK, io->off);
	else
		n = pread(fd, buf, BLK, io->off);
	if (n != BLK)
		io->err = n < 0 ? -errno : -EIO;
	else if (!io->write && memcmp(buf, want, BLK))
		io->err = -EILSEQ;
out:
	free(buf);
	free(want);
	if (fd >= 0)
		close(fd);
	io->ns = now_ns() - start;
	__atomic_store_n(&io->done, true, __ATOMIC_RELEASE);
	return NULL;
}

static void io_start_at(struct io *io, bool write, off_t block, __u64 salt, pthread_barrier_t *gate)
{
	memset(io, 0, sizeof(*io));
	io->write = write;
	io->off = block * BLK;
	io->salt = salt;
	io->gate = gate;
	pthread_create(&io->th, NULL, io_one, io);
}

static void io_start(struct io *io, bool write, off_t block, __u64 salt)
{
	io_start_at(io, write, block, salt, NULL);
}

static int io_join(struct io *ios, int n)
{
	int i, err = 0;

	for (i = 0; i < n; i++) {
		pthread_join(ios[i].th, NULL);
		if (ios[i].err && !err)
			err = ios[i].err;
	}
	return err;
}

/* n blocks from @block, one thread each, all at once */
static int io_run(bool write, off_t block, int n, __u64 salt)
{
	struct io ios[16];
	int i;

	for (i = 0; i < n; i++)
		io_start(&ios[i], write, block + i, salt);
	return io_join(ios, n);
}

static int count_held(void)
{
	return run_prog(skel->progs.count_held, QID, 0);
}

/* For how long the oldest request of the queue has waited, in ns. */
static __u64 held_age(void)
{
	skel->bss->held_age_ns = ~0ULL;
	run_prog(skel->progs.age_held, QID, 0);
	return skel->bss->held_age_ns;
}

/* Call up to @n continuations of what is held. Returns how many there were. */
static int resume_held(__u32 n)
{
	return run_prog(skel->progs.resume_held, QID, n);
}

/* Wait until the queue holds @n */
static bool wait_held(int n)
{
	int i;

	for (i = 0; i < WAIT_MS; i++) {
		if (count_held() == n)
			return true;
		usleep(1000);
	}
	return false;
}

static int done_count(struct io *ios, int n)
{
	int i, d = 0;

	for (i = 0; i < n; i++)
		d += __atomic_load_n(&ios[i].done, __ATOMIC_ACQUIRE);
	return d;
}

static bool wait_done(struct io *ios, int n)
{
	int i;

	for (i = 0; i < WAIT_MS && done_count(ios, n) < n; i++)
		usleep(1000);
	return done_count(ios, n) == n;
}

static struct bpf_link *attach(void)
{
	struct bpf_link *link = bpf_map__attach_struct_ops(skel->maps.held_ops);

	if (!ASSERT_OK_PTR(link, "attach"))
		return NULL;
	return link;
}

static void dump_counts(const char *where)
{
	struct nvme_tcp_held__bss *b = skel->bss;

	if (env.verbosity == VERBOSE_NONE)
		return;
	printf("%s: arrived %llu passed %llu others %llu held %llu declined %llu\n",
	       where, b->arrived, b->passed, b->others, b->held, b->declined);
	printf("%s: no frame %llu/%llu/%llu/%llu/%llu, resumed %llu intact %llu\n", where,
	       b->no_frame[0], b->no_frame[1], b->no_frame[2], b->no_frame[3], b->no_frame[4],
	       b->resumed, b->intact);
}

static void reset_counts(int mode)
{
	struct nvme_tcp_held__bss *b = skel->bss;

	b->mode = mode;
	b->again = 0;
	b->level_base = 0;
	b->arrived = 0;
	b->passed = 0;
	b->others = 0;
	b->held = 0;
	b->declined = 0;
	b->thrown_at_arrive = 0;
	memset(b->no_frame, 0, sizeof(b->no_frame));
	b->resumed = 0;
	b->reheld = 0;
	b->redeclined = 0;
	b->intact = 0;
	b->broken = 0;
	b->in_softirq = 0;
	b->in_bh_off = 0;
	b->in_executor = 0;
	b->in_other = 0;
	b->nr_order = 0;
	b->destroyed = 0;
}

static void subtest_order(void)
{
	/*
	 * The requests in the order of their holds. A request waits at the level of its block
	 * modulo 4.
	 */
	static const struct {
		bool write;
		int block;
	} in[] = {
		{ true, REGION_A + 2 }, { true, REGION_A + 1 }, { false, REGION_B + 1 },
		{ false, REGION_B + 0 }, { false, REGION_B + 3 }, { false, REGION_B + 2 },
	};
	/* The holds in the order in which they leave. */
	static const int out[] = { 3, 1, 2, 0, 5, 4 };
	struct nvme_tcp_held__bss *b = skel->bss;
	struct bpf_link *link = attach();
	struct io ios[ARRAY_SIZE(in)];
	const int n = ARRAY_SIZE(in);
	__u64 first;
	int i;

	if (!link)
		return;
	reset_counts(MODE_HOLD);
	first = b->seq;
	/* One at a time, so that the order of the holds is that of the requests. */
	for (i = 0; i < n; i++) {
		io_start(&ios[i], in[i].write, in[i].block, in[i].write ? 0xa : 0xb);
		ASSERT_TRUE(wait_held(i + 1), "held");
	}
	usleep(20 * 1000);
	ASSERT_EQ(done_count(ios, n), 0, "nothing done while held");
	ASSERT_EQ(b->resumed, 0, "nothing resumed while held");
	/* The queue gives a continuation to a program that is bound to arrive() only. */
	ASSERT_EQ(run_prog(skel->progs.resume_held_stranger, QID, ~0U), 0, "resume, not bound");
	ASSERT_EQ(count_held(), n, "all held still");
	ASSERT_EQ(resume_held(~0U), n, "resume");
	ASSERT_OK(io_join(ios, n), "I/O");
	ASSERT_EQ(b->resumed, n, "resumed");
	ASSERT_EQ(b->intact, n, "frames intact");
	ASSERT_EQ(b->in_bh_off, n, "resumed with bottom halves off");
	ASSERT_EQ(b->in_softirq, 0, "resumed in no softirq");
	ASSERT_EQ(b->destroyed, 0, "no destroy function ran");
	ASSERT_EQ(b->nr_order, n, "order recorded");
	for (i = 0; i < n; i++) {
		__u64 o = b->order[i];

		ASSERT_EQ(o >> 32, in[out[i]].block & 3, "level");
		ASSERT_EQ((__u32)o - (__u32)first, out[i], "order within the level");
	}
	dump_counts(__func__);
	reset_counts(MODE_PASS);
	ASSERT_OK(io_run(false, REGION_A + 1, 2, 0xa), "what the held writes wrote");
	bpf_link__destroy(link);
}

static void subtest_twice(void)
{
	struct bpf_link *link = attach();
	struct io r[4];
	int i;

	if (!link)
		return;
	reset_counts(MODE_HOLD_TWICE);
	/* One block, so one level: a request that waits again is behind the others. */
	for (i = 0; i < 4; i++)
		io_start(&r[i], false, REGION_B, 0xb);
	ASSERT_TRUE(wait_held(4), "held");
	ASSERT_EQ(resume_held(4), 4, "resume");
	ASSERT_EQ(count_held(), 4, "held again");
	ASSERT_EQ(skel->bss->reheld, 4, "held by the continuation");
	ASSERT_EQ(done_count(r, 4), 0, "nothing done");
	ASSERT_EQ(resume_held(2), 2, "resume two");
	ASSERT_EQ(resume_held(~0U), 2, "resume the rest");
	ASSERT_OK(io_join(r, 4), "reads");
	ASSERT_EQ(skel->bss->resumed, 8, "resumed");
	ASSERT_EQ(skel->bss->intact, 8, "frames intact");
	bpf_link__destroy(link);
}

static void subtest_lease(void)
{
	struct nvme_tcp_held__bss *b = skel->bss;
	struct bpf_link *link = attach();
	struct io r[4], one;
	int i;

	if (!link)
		return;
	reset_counts(MODE_HOLD);
	for (i = 0; i < 4; i++)
		io_start(&r[i], false, REGION_B + i, 0xb);
	ASSERT_OK(io_join(r, 4), "reads that no program serves");
	ASSERT_EQ(b->held, 4, "held");
	ASSERT_EQ(b->resumed, 0, "none resumed");
	ASSERT_EQ(b->destroyed, 0, "no destroy function ran");
	for (i = 0; i < 4; i++)
		ASSERT_GE(r[i].ns, b->held_ms * 1000000ULL, "held for the lease");
	/* The programs let a lease run out. The queue declines until one serves it again. */
	ASSERT_EQ(count_held(), -ETIMEDOUT, "none held, and the queue is stalled");
	ASSERT_OK(io_run(false, REGION_B, 2, 0xb), "reads at a queue that nobody serves");
	ASSERT_EQ(b->declined, 2, "declined");
	ASSERT_EQ(b->held, 4, "none held since");
	ASSERT_EQ(resume_held(~0U), 0, "serve the empty queue");
	ASSERT_EQ(count_held(), 0, "empty, and stalled no more");
	io_start(&one, false, REGION_B, 0xb);
	ASSERT_TRUE(wait_held(1), "held again");
	ASSERT_EQ(resume_held(~0U), 1, "resume");
	ASSERT_OK(io_join(&one, 1), "read");
	ASSERT_EQ(b->resumed, 1, "resumed");
	bpf_link__destroy(link);
}

static void subtest_max(void)
{
	struct nvme_tcp_held__bss *b = skel->bss;
	struct bpf_link *link = attach();
	int i, max = b->held_max;
	pthread_barrier_t gate;
	struct io *r;

	if (!link)
		return;
	r = calloc(max + 4, sizeof(*r));
	if (!ASSERT_OK_PTR(r, "calloc") ||
	    !ASSERT_OK(pthread_barrier_init(&gate, NULL, max + 1), "barrier"))
		goto out;
	reset_counts(MODE_HOLD);
	/* All at once: the leases of the first ones run while the others come. */
	for (i = 0; i < max; i++)
		io_start_at(&r[i], false, REGION_B + i % 8, 0xb, &gate);
	pthread_barrier_wait(&gate);
	ASSERT_TRUE(wait_held(max), "held");
	for (i = max; i < max + 4; i++)
		io_start(&r[i], false, REGION_B + i % 8, 0xb);
	ASSERT_TRUE(wait_done(r + max, 4), "the declined ones are done");
	ASSERT_EQ(count_held(), max, "the queue is full");
	ASSERT_EQ(b->declined, 4, "declined");
	ASSERT_EQ(done_count(r, max), 0, "none of the held ones is done");
	ASSERT_EQ(resume_held(~0U), max, "resume");
	ASSERT_OK(io_join(r, max + 4), "reads");
	ASSERT_EQ(b->resumed, max, "resumed");
	ASSERT_EQ(b->intact, max, "frames intact");
	pthread_barrier_destroy(&gate);
out:
	free(r);
	bpf_link__destroy(link);
}

/*
 * One I/O that should have no frame and so go at once: what it did is in the counts. Where it
 * was held all the same (a device with no FUA, say), it is resumed.
 */
static int one_io(bool write, bool dsync, off_t block, __u64 salt)
{
	struct io io;
	int i;

	memset(&io, 0, sizeof(io));
	io.write = write;
	io.dsync = dsync;
	io.off = block * BLK;
	io.salt = salt;
	pthread_create(&io.th, NULL, io_one, &io);
	for (i = 0; i < 300 && !done_count(&io, 1); i++)
		usleep(1000);
	if (!done_count(&io, 1))
		resume_held(~0U);
	pthread_join(io.th, NULL);
	return io.err;
}

static bool queue_says(const char *attr, const char *val)
{
	char path[256], buf[64];

	snprintf(path, sizeof(path), "/sys/class/nvme/nvme%d/%s/queue/%s", ctrl, disk, attr);
	return !read_str(path, buf, sizeof(buf)) && !strncmp(buf, val, strlen(val));
}

static void subtest_declines(void)
{
	__u64 range[2] = { REGION_A * BLK, 16 * BLK };
	struct nvme_tcp_held__bss *b = skel->bss;
	struct bpf_link *link = attach();
	int fd, discarded = -1;

	if (!link)
		return;
	reset_counts(MODE_HOLD);
	/* a FUA write, or a write with a flush behind it */
	ASSERT_OK(one_io(true, true, REGION_A, 0xa), "dsync write");
	if (queue_says("fua", "1"))
		ASSERT_GT(b->no_frame[NOFRAME_FUA], 0, "FUA write has no frame");
	/* a flush */
	fd = open(dev, O_WRONLY);
	if (ASSERT_GE(fd, 0, "open")) {
		ASSERT_OK(fsync(fd), "fsync");
		discarded = ioctl(fd, BLKDISCARD, range) ? -errno : 0;
		close(fd);
	}
	if (queue_says("write_cache", "write back"))
		ASSERT_GT(b->no_frame[NOFRAME_FLUSH], 0, "flush has no frame");
	/* a discard, where the target has them */
	if (discarded != -EOPNOTSUPP && ASSERT_OK(discarded, "discard"))
		ASSERT_GT(b->no_frame[NOFRAME_DISCARD], 0, "discard has no frame");
	/*
	 * A polled read would go to the poll queue. The poll of nvme-tcp takes the lock of the
	 * socket inside the read section of RCU that IOPOLL of io_uring polls in, and the kernel
	 * warns of that with or without an extension. So it is not tried here.
	 */
	ASSERT_EQ(b->held, 0, "none held");

	/* a queue with an elevator lends nothing */
	if (!queue_attr("scheduler", "mq-deadline")) {
		__u64 other = b->no_frame[NOFRAME_OTHER];

		ASSERT_OK(one_io(false, false, REGION_B, 0xb), "read with an elevator");
		ASSERT_GE(b->no_frame[NOFRAME_OTHER] - other, 1, "no frame with an elevator");
		ASSERT_EQ(b->held, 0, "none held with an elevator");
		ASSERT_OK(queue_attr("scheduler", "none"), "elevator off");
	} else {
		printf("%s: no mq-deadline, the elevator is not tried\n", __func__);
	}

	/* the queue has the levels below BPF_NVME_TCP_HELD_LEVELS */
	b->level_base = b->held_levels;
	ASSERT_OK(io_run(false, REGION_B, 2, 0xb), "reads at no level");
	ASSERT_EQ(b->declined, 2, "declined at no level");
	ASSERT_EQ(b->held, 0, "none held at no level");
	b->level_base = 0;
	bpf_link__destroy(link);
}

/* Hold four reads. */
static void hold_four(struct io *r)
{
	int i;

	for (i = 0; i < 4; i++)
		io_start(&r[i], false, REGION_B + i, 0xb);
	ASSERT_TRUE(wait_held(4), "held");
}

static bool wait_live(void)
{
	int i;

	for (i = 0; i < 10000 && !ctrl_live(); i++)
		usleep(1000);
	return ctrl_live();
}

static int reset_ctrl(void)
{
	char path[128];

	snprintf(path, sizeof(path), "/sys/class/nvme/nvme%d/reset_controller", ctrl);
	return write_str(path, "1");
}

/*
 * The scan after a reset freezes the request queue of the namespace for a while. A request
 * that is held then makes the freeze wait for its lease, and the requests behind it wait as
 * well. So a read that passes waits the freeze out first.
 */
static void after_reset(void)
{
	ASSERT_TRUE(wait_live(), "live again");
	reset_counts(MODE_PASS);
	ASSERT_OK(io_run(false, REGION_B, 1, 0xb), "read after the reset");
	usleep(200 * 1000);
}

static void *in_hand_thread(void *arg)
{
	return (void *)(long)run_prog(skel->progs.hold_in_hand, QID, 0);
}

/*
 * A block timeout takes a held request back.
 *
 * The block layer has one timer for a request queue. A request starts the timer if it is
 * idle, for its timeout and what blk_round_jiffies() adds, which is a second or more. So the
 * lease of a request that is alone comes before its timeout. Here a read that passes starts
 * the timer, and the read that is held comes later: late enough for the timer to run out
 * before its lease, and early enough for its own timeout to be over by then.
 *
 * A guest that stalls can still let the lease come first, so try until the timeout did.
 */
static void drop_by_timeout(void)
{
	struct nvme_tcp_held__bss *b = skel->bss;
	const int timeout_ms = 250, before_ms = 600;
	int i, round, timer_ms;
	struct bpf_link *fexit;
	struct io one;

	/* What blk_round_jiffies() adds, and so how long the timer of a request runs. */
	for (round = 1; round < b->hz; round <<= 1)
		;
	timer_ms = timeout_ms + round * 1000 / b->hz;
	fexit = bpf_program__attach(skel->progs.count_timeout);
	if (!ASSERT_OK_PTR(fexit, "attach count_timeout"))
		return;
	/*
	 * The timer of a request that timed out starts over with the same timeout. This one is
	 * long enough for the read to complete once it is sent, also in a slow guest.
	 */
	if (!ASSERT_OK(queue_attr("io_timeout", "250"), "io_timeout"))
		goto out;
	for (i = 0; i < 3; i++) {
		/*
		 * The timer may run from an earlier request. It runs out within the time below,
		 * with nothing in flight, and is idle then.
		 */
		reset_counts(MODE_PASS);
		ASSERT_OK(io_run(false, REGION_B, 1, 0xb), "read before the timer is idle");
		usleep((timer_ms + before_ms) * 1000);
		ASSERT_OK(io_run(false, REGION_B, 1, 0xb), "read that starts the timer");
		usleep((timer_ms - before_ms) * 1000);
		reset_counts(MODE_HOLD);
		b->timeouts_back = 0;
		io_start(&one, false, REGION_B, 0xb);
		ASSERT_OK(io_join(&one, 1), "read that nobody resumes");
		ASSERT_EQ(b->held, 1, "held");
		ASSERT_EQ(b->resumed, 0, "none resumed");
		ASSERT_EQ(b->destroyed, 0, "no destroy function ran");
		if (b->timeouts_back) {
			/* The timeout is no lease that ran out: the queue is not stalled. */
			ASSERT_EQ(count_held(), 0, "none held after the timeout");
			break;
		}
		/* The lease came first, and the queue declines until a program serves it. */
		ASSERT_EQ(count_held(), -ETIMEDOUT, "none held, and the queue is stalled");
		ASSERT_EQ(resume_held(~0U), 0, "serve the empty queue");
	}
	ASSERT_EQ(b->timeouts_back, 1, "taken back by the timeout");
	ASSERT_OK(queue_attr("io_timeout", "30000"), "io_timeout back");
	/* The timeout is no lease that ran out: the queue takes requests as before. */
	reset_counts(MODE_HOLD);
	io_start(&one, false, REGION_B, 0xb);
	ASSERT_TRUE(wait_held(1), "held after the timeout");
	ASSERT_EQ(resume_held(~0U), 1, "resume after the timeout");
	ASSERT_OK(io_join(&one, 1), "read after the timeout");
out:
	bpf_link__destroy(fexit);
}

/*
 * A queue stops while a program has a continuation of it in its hands. The stop waits for
 * the program, and the queue declines a hold from then on.
 *
 * The program keeps its CPU while it has the continuation: bottom halves are off. The reset
 * waits for a grace period of SRCU before it stops the queues, see blk_mq_quiesce_tagset(),
 * and a small srcu_struct runs its callbacks on the boot CPU. So the program runs on another
 * CPU, or the reset would not get to the stop before the program gives up.
 */
static void stop_in_hand(void)
{
	struct nvme_tcp_held__bss *b = skel->bss;
	struct bpf_link *fentry = NULL;
	pthread_attr_t attr;
	cpu_set_t cpus;
	pthread_t th;
	struct io one;
	void *ret;
	int i;

	if (libbpf_num_possible_cpus() < 2)
		return;
	CPU_ZERO(&cpus);
	CPU_SET(1, &cpus);
	pthread_attr_init(&attr);
	if (pthread_attr_setaffinity_np(&attr, sizeof(cpus), &cpus))
		goto out;
	fentry = bpf_program__attach(skel->progs.see_stop);
	if (!ASSERT_OK_PTR(fentry, "attach see_stop"))
		goto out;
	reset_counts(MODE_HOLD);
	b->stopping = 0;
	b->stop_seen = 0;
	io_start(&one, false, REGION_B, 0xb);
	ASSERT_TRUE(wait_held(1), "held");
	if (!ASSERT_OK(pthread_create(&th, &attr, in_hand_thread, NULL), "thread on CPU 1")) {
		ASSERT_EQ(resume_held(~0U), 1, "resume");
		io_join(&one, 1);
		goto out;
	}
	for (i = 0; i < WAIT_MS && !b->in_hand; i++)
		usleep(1000);
	ASSERT_EQ(b->in_hand, 1, "a program has the continuation");
	/*
	 * The continuation tries to hold the request once more. The queue is not live by then,
	 * so the hold is declined. The request arrives once more after the reset, and passes then.
	 */
	b->mode = MODE_PASS;
	b->again = 1;
	ASSERT_OK(reset_ctrl(), "reset");
	pthread_join(th, &ret);
	ASSERT_EQ((long)ret, 0, "hold_in_hand");
	ASSERT_EQ(b->stop_seen, 1, "the stop began while the program had the continuation");
	ASSERT_OK(io_join(&one, 1), "read whose queue stopped");
	ASSERT_EQ(b->resumed, 1, "resumed");
	ASSERT_EQ(b->intact, 1, "frame intact");
	ASSERT_EQ(b->redeclined, 1, "a queue that is not live declines a hold");
	ASSERT_EQ(b->reheld, 0, "none held again");
	after_reset();
out:
	bpf_link__destroy(fentry);
	pthread_attr_destroy(&attr);
}

static void subtest_drops(void)
{
	struct nvme_tcp_held__bss *b = skel->bss;
	struct bpf_link *link;
	struct io r[4];

	/* a program gives the continuations back */
	link = attach();
	if (!link)
		return;
	reset_counts(MODE_HOLD);
	hold_four(r);
	ASSERT_EQ(run_prog(skel->progs.drop_held, QID, ~0U), 4, "drop");
	ASSERT_OK(io_join(r, 4), "reads that a program dropped");
	ASSERT_EQ(b->resumed, 0, "none resumed at the drop");
	ASSERT_EQ(b->destroyed, 0, "no destroy function ran at the drop");

	/* a program calls the destroy functions */
	reset_counts(MODE_HOLD);
	hold_four(r);
	ASSERT_EQ(run_prog(skel->progs.destroy_held, QID, ~0U), 4, "destroy");
	ASSERT_OK(io_join(r, 4), "reads that a program destroyed");
	ASSERT_EQ(b->resumed, 0, "none resumed by the destroy function");
	ASSERT_EQ(b->destroyed, 4, "destroyed");

	/* the detach */
	reset_counts(MODE_HOLD);
	hold_four(r);
	bpf_link__destroy(link);
	ASSERT_OK(io_join(r, 4), "reads after the detach");
	ASSERT_EQ(b->resumed, 0, "none resumed at the detach");
	ASSERT_EQ(b->destroyed, 0, "no destroy function ran at the detach");
	/* the queue "held" is the attachment's */
	ASSERT_EQ(count_held(), -ENOENT, "no queue after the detach");
	ASSERT_EQ(resume_held(~0U), 0, "nothing to resume after the detach");

	/* a block timeout */
	link = attach();
	if (!link)
		return;
	drop_by_timeout();

	/* a reset: the requests are cancelled, retried or failed over, and done */
	ASSERT_TRUE(wait_live(), "live");
	reset_counts(MODE_HOLD);
	hold_four(r);
	/* The requests arrive once more after the reset, and pass then. */
	b->mode = MODE_PASS;
	ASSERT_OK(reset_ctrl(), "reset");
	ASSERT_OK(io_join(r, 4), "reads after the reset");
	ASSERT_EQ(b->resumed, 0, "none resumed at the reset");
	ASSERT_EQ(b->destroyed, 0, "no destroy function ran at the reset");
	after_reset();
	/* the queue takes requests again when it is live again */
	reset_counts(MODE_HOLD);
	hold_four(r);
	ASSERT_EQ(resume_held(~0U), 4, "resume after the reset");
	ASSERT_OK(io_join(r, 4), "reads held after the reset");

	stop_in_hand();

	/* the deletion, with the extension attached: the reads fail */
	reset_counts(MODE_HOLD);
	hold_four(r);
	b->mode = MODE_PASS;
	ASSERT_OK(system("nvme disconnect -n " NQN " >/dev/null 2>&1"), "disconnect");
	io_join(r, 4);
	ASSERT_EQ(b->resumed, 0, "none resumed at the deletion");
	ASSERT_EQ(b->destroyed, 0, "no destroy function ran at the deletion");
	ctrl = -1;
	bpf_link__destroy(link);
}

/* Bind the queue to the executor, which then runs its turns in @mode. */
static bool bind_exec(int mode)
{
	skel->bss->exec_mode = mode;
	return ASSERT_EQ(run_prog(skel->progs.bind_queue, QID, 0), 0, "bind");
}

/*
 * Have the executor bind the queue to itself, and run its turns in @mode after that. A thread
 * that binds its queue itself is the server of the queue "held" from the bind on.
 */
static bool bind_exec_self(int mode)
{
	struct nvme_tcp_held__bss *b = skel->bss;
	int i;

	b->exec_mode = mode;
	if (!ASSERT_EQ(run_prog(skel->progs.bind_queue_self, QID, 0), 0, "ask the executor to bind"))
		return false;
	for (i = 0; i < WAIT_MS && b->self_bind; i++)
		usleep(1000);
	return ASSERT_EQ(b->self_bind, 0, "the executor saw the request") &&
	       ASSERT_EQ(b->self_bind_ret, 0, "bind by the executor");
}

/*
 * Wait until the queue has no binding. The end of a thread's body ends its bindings soon
 * after it. The test only looks: it runs no turn of the queue.
 */
static bool wait_unbound(void)
{
	int i;

	for (i = 0; i < WAIT_MS; i++) {
		if (run_prog(skel->progs.owed_queue, QID, 0) == -ENOENT)
			return true;
		usleep(1000);
	}
	return false;
}

/* Give the work of the queue back to io_work. */
static void unbind_exec(void)
{
	skel->bss->exec_mode = EXEC_SERVE;
	ASSERT_EQ(run_prog(skel->progs.unbind_queue, QID, 0), 0, "unbind");
	ASSERT_EQ(skel->bss->last_err, 0, "errors of the turns");
}

static void reset_exec_counts(void)
{
	struct nvme_tcp_held__bss *b = skel->bss;

	b->turns = 0;
	b->parks = 0;
	b->batches = 0;
	b->batched = 0;
	b->owed_after = 0;
	b->empty_wakes = 0;
	b->late_parks = 0;
	b->late_timeouts = 0;
}

/*
 * The thread that runs the turns of the queue also resumes what is held, and never parks.
 * The continuations run in its task with bottom halves off, and what they send goes out in
 * its turns.
 */
static void subtest_resume(void)
{
	struct nvme_tcp_held__bss *b = skel->bss;
	struct bpf_link *link = attach();
	struct io r[8];
	int i, n;

	if (!link)
		return;
	reset_exec_counts();
	reset_counts(MODE_HOLD);
	if (!bind_exec(EXEC_RESUME))
		goto out;
	for (n = 0; n < 8; n++) {
		for (i = 0; i < 8; i++)
			io_start(&r[i], false, REGION_B + i, 0xb);
		ASSERT_OK(io_join(r, 8), "reads that the executor resumes");
	}
	unbind_exec();
	ASSERT_EQ(b->held, 64, "held");
	ASSERT_GT(b->batches, 0, "batches");
	ASSERT_EQ(b->batched, b->resumed, "every one that was taken out was resumed");
	ASSERT_EQ(b->resumed, b->held, "every held one was resumed");
	ASSERT_EQ(b->in_executor, b->resumed, "in the task of the executor");
	ASSERT_EQ(b->in_bh_off, b->resumed, "bottom halves off");
	ASSERT_EQ(b->in_softirq, 0, "in no softirq");
	ASSERT_EQ(b->resume_cpu, b->exec_cpu, "on the CPU of the executor");
	ASSERT_EQ(b->intact, b->resumed, "frames intact");
	ASSERT_EQ(b->owed_after, b->batches, "the queue is owed a turn after every batch");
	ASSERT_GT(b->turns, 0, "turns");
	if (env.verbosity > VERBOSE_NONE)
		printf("batches %llu (%llu requests), turns %llu\n", b->batches, b->batched,
		       b->turns);
out:
	bpf_link__destroy(link);
}

/*
 * An executor that parks when it has nothing to do. A continuation that sends a request kicks
 * the queue from the thread that the queue is bound to. The kernel marks the queue owed and
 * does not wake the thread, which runs the turn before it parks.
 */
static void subtest_park(void)
{
	struct nvme_tcp_held__bss *b = skel->bss;
	struct bpf_link *link = attach();
	struct io r[4];
	int i, n;

	if (!link)
		return;
	reset_exec_counts();
	reset_counts(MODE_HOLD);
	skel->links.count_kick = bpf_program__attach(skel->progs.count_kick);
	skel->links.count_wake = bpf_program__attach(skel->progs.count_wake);
	ASSERT_OK_PTR(skel->links.count_kick, "attach count_kick");
	ASSERT_OK_PTR(skel->links.count_wake, "attach count_wake");
	b->kicks = 0;
	b->self_wakes = 0;
	if (!bind_exec(EXEC_RESUME_PARK))
		goto out;
	for (n = 0; n < 16; n++) {
		for (i = 0; i < 4; i++)
			io_start(&r[i], false, REGION_B + i, 0xb);
		ASSERT_OK(io_join(r, 4), "reads that an executor resumes that parks");
	}
	unbind_exec();
	ASSERT_EQ(b->held, 64, "held");
	ASSERT_GT(b->batches, 0, "batches");
	ASSERT_EQ(b->batched, b->resumed, "every one that was taken out was resumed");
	ASSERT_EQ(b->resumed, b->held, "every held one was resumed");
	ASSERT_EQ(b->intact, b->resumed, "frames intact");
	ASSERT_EQ(b->in_executor, b->resumed, "in the task of the executor");
	ASSERT_EQ(b->in_softirq, 0, "in no softirq");
	ASSERT_GT(b->parks, 0, "parks");
	ASSERT_GE(b->kicks, b->batched, "kicks");
	ASSERT_EQ(b->owed_after, b->batches, "the queue is owed a turn after every batch");
	ASSERT_EQ(b->self_wakes, 0, "wakes of the executor by its own continuations");
	if (env.verbosity > VERBOSE_NONE) {
		printf("batches %llu (%llu requests), turns %llu, parks %llu, ", b->batches,
		       b->batched, b->turns, b->parks);
		printf("woken for nothing %llu, kicks %llu\n", b->empty_wakes, b->kicks);
	}
out:
	bpf_link__destroy(skel->links.count_kick);
	bpf_link__destroy(skel->links.count_wake);
	skel->links.count_kick = NULL;
	skel->links.count_wake = NULL;
	bpf_link__destroy(link);
}

/*
 * The kicks that a thread gives its own queue. The executor takes what is held after the turns
 * of a pass, so the requests that it lets go make the queue owed after its last round. The
 * kernel does not wake the thread for that, whichever way a request goes: its continuation
 * sends it, its destroy function sends it, or the thread drops the continuation. The thread
 * looks at the queue before it parks, as bpf_nvme_tcp_bind() says, and the turn that it runs
 * then sends the requests.
 *
 * A thread that parks without that look sleeps on its requests until the park times out: no
 * kick wakes it for a queue that is owed already.
 */
static void subtest_own(void)
{
	static const int takes[] = { TAKE_RESUME, TAKE_DESTROY, TAKE_DROP };
	struct nvme_tcp_held__bss *b = skel->bss;
	struct bpf_link *link = attach();
	struct io r[4], one;
	int i, n, t;

	if (!link)
		return;
	skel->links.count_kick = bpf_program__attach(skel->progs.count_kick);
	skel->links.count_wake = bpf_program__attach(skel->progs.count_wake);
	ASSERT_OK_PTR(skel->links.count_kick, "attach count_kick");
	ASSERT_OK_PTR(skel->links.count_wake, "attach count_wake");
	for (t = 0; t < ARRAY_SIZE(takes); t++) {
		reset_exec_counts();
		reset_counts(MODE_HOLD);
		b->kicks = 0;
		b->self_wakes = 0;
		b->exec_take = takes[t];
		if (!bind_exec(EXEC_OWED))
			goto out;
		for (n = 0; n < 8; n++) {
			for (i = 0; i < 4; i++)
				io_start(&r[i], false, REGION_B + i, 0xb);
			ASSERT_OK(io_join(r, 4), "reads that the executor lets go");
		}
		unbind_exec();
		ASSERT_EQ(b->held, 32, "held");
		ASSERT_EQ(b->batched, b->held, "the executor took every held one out");
		ASSERT_EQ(b->resumed, takes[t] == TAKE_RESUME ? b->held : 0, "resumed");
		ASSERT_EQ(b->destroyed, takes[t] == TAKE_DESTROY ? b->held : 0, "destroyed");
		ASSERT_GT(b->parks, 0, "parks");
		ASSERT_GE(b->kicks, b->batched, "kicks");
		ASSERT_EQ(b->owed_after, b->batches, "the queue is owed a turn after every batch");
		ASSERT_EQ(b->self_wakes, 0, "wakes of the executor by its own kicks");
		if (env.verbosity > VERBOSE_NONE)
			printf("take %d: batches %llu (%llu requests), turns %llu, parks %llu\n",
			       takes[t], b->batches, b->batched, b->turns, b->parks);
	}

	/* The executor parks without a look at the queue. One read at a time waits for it. */
	reset_exec_counts();
	reset_counts(MODE_HOLD);
	b->self_wakes = 0;
	b->exec_take = TAKE_RESUME;
	if (!bind_exec(EXEC_LATE))
		goto out;
	for (n = 0; n < 3; n++) {
		__u64 late = b->late_timeouts;

		io_start(&one, false, REGION_B, 0xb);
		ASSERT_OK(io_join(&one, 1), "read that the executor sleeps on");
		if (b->late_timeouts > late)
			ASSERT_GE(one.ns, LATE_PARK_MS * 1000000ULL, "waited for the park");
	}
	unbind_exec();
	ASSERT_EQ(b->resumed, 3, "resumed by the executor that sleeps");
	ASSERT_GT(b->late_parks, 0, "parks with the queue owed");
	ASSERT_GT(b->late_timeouts, 0, "parks with the queue owed that no kick ended");
	ASSERT_EQ(b->self_wakes, 0, "wakes of the executor that sleeps by its own kicks");
	if (env.verbosity > VERBOSE_NONE)
		printf("late: parks with the queue owed %llu, ended by the time %llu\n",
		       b->late_parks, b->late_timeouts);
out:
	b->exec_take = TAKE_RESUME;
	bpf_link__destroy(skel->links.count_kick);
	bpf_link__destroy(skel->links.count_wake);
	skel->links.count_kick = NULL;
	skel->links.count_wake = NULL;
	bpf_link__destroy(link);
}

/*
 * The kernel unwinds the executor while it has a continuation in its hands: its body throws.
 * The landing pad drops the continuation, so the kernel sends the request, and no code of
 * the frame runs. The thread ends, and its stop returns the value that the body threw.
 *
 * The request is on the list of its queue then, and the queue is owed a turn. The kernel
 * does not wake a thread for what the thread itself made owed, and this thread is gone. The
 * binding ends with the body of the thread: io_work gets what the queue was owed, so the read
 * completes with no unbind and no other kick, and an unbind finds no binding after that.
 *
 * The thread bound the queue to itself, which made it the server of the queue "held". So the
 * queue is stalled once the thread has ended. The bind of a new thread ends the stall. That
 * thread asks the queue only when it finds a request there, and a stalled queue takes none, so
 * nothing else would end it.
 */
static void subtest_unwound(bool *executor)
{
	struct nvme_tcp_held__bss *b = skel->bss;
	struct bpf_link *link = attach();
	struct io one;
	int i;

	if (!link)
		return;
	reset_exec_counts();
	reset_counts(MODE_HOLD);
	b->thrown = 0;
	if (!bind_exec_self(EXEC_THROW))
		goto out;
	io_start(&one, false, REGION_B, 0xb);
	for (i = 0; i < WAIT_MS && !b->thrown; i++)
		usleep(1000);
	ASSERT_EQ(b->thrown, 1, "the executor threw with a continuation");
	*executor = false;
	ASSERT_EQ(run_prog(skel->progs.stop_executor, 0, 0), -ECANCELED, "what the body threw");
	ASSERT_EQ(count_held(), -ETIMEDOUT, "none held, and the queue is stalled");
	ASSERT_OK(io_join(&one, 1), "read that the end of the thread left to io_work");
	/* A request that nobody sends times out after 30 s, and the reset sends it again. */
	ASSERT_LT(one.ns, 5 * 1000000000ULL, "sent at the end of the thread, and by no reset");
	ASSERT_EQ(run_prog(skel->progs.unbind_queue, QID, 0), -ENOENT, "the binding ended with the body");
	b->exec_mode = EXEC_SERVE;
	ASSERT_EQ(b->last_err, 0, "errors of the turns");
	ASSERT_EQ(b->held, 1, "held");
	ASSERT_EQ(b->resumed, 0, "none resumed");
	ASSERT_EQ(b->destroyed, 0, "no destroy function ran");

	/* A new thread serves the queue after that. */
	if (!ASSERT_EQ(run_prog(skel->progs.create_executor, 0, 0), 0, "create_executor again"))
		goto out;
	*executor = true;
	reset_counts(MODE_HOLD);
	ASSERT_EQ(count_held(), -ETIMEDOUT, "stalled until a thread is bound");
	if (bind_exec(EXEC_RESUME)) {
		ASSERT_EQ(count_held(), 0, "the bind ended the stall");
		io_start(&one, false, REGION_B, 0xb);
		ASSERT_OK(io_join(&one, 1), "read that the new executor resumes");
		unbind_exec();
		ASSERT_EQ(b->resumed, 1, "resumed by the new executor");
	}
out:
	bpf_link__destroy(link);
}

/*
 * The thread that serves the queue ends while requests are held. The keeper gives them back
 * at once, and not when their leases run out, and says why in its tracepoint. The queue is
 * stalled then: it declines until a program asks it for a continuation again.
 *
 * The thread asked the queue and found it empty, which made it the server, and the queue is
 * not bound to it when it ends. So io_work sends what comes back. A queue that is bound to the
 * thread goes back to io_work at the end of its body, see subtest_unwound().
 */
static void subtest_server(bool *executor)
{
	struct nvme_tcp_held__bss *b = skel->bss;
	struct bpf_link *link = attach(), *back;
	struct io r[3], one;
	__u64 lease_ns, t;
	int i;

	if (!link)
		return;
	lease_ns = b->held_ms * 1000000ULL;
	back = bpf_program__attach(skel->progs.count_back);
	if (!ASSERT_OK_PTR(back, "attach count_back"))
		goto out;
	reset_exec_counts();
	reset_counts(MODE_HOLD);
	b->asked = 0;
	b->server_backs = 0;
	/* The bind wakes the thread, which asks. The thread serves the queue after the unbind too. */
	if (!bind_exec(EXEC_ASK))
		goto out;
	for (i = 0; i < WAIT_MS && !b->asked; i++)
		usleep(1000);
	ASSERT_EQ(b->asked, 1, "the executor found its queue empty");
	unbind_exec();
	for (i = 0; i < 3; i++)
		io_start(&r[i], false, REGION_B + i, 0xb);
	ASSERT_TRUE(wait_held(3), "held");
	t = now_ns();
	*executor = false;
	ASSERT_EQ(run_prog(skel->progs.stop_executor, 0, 0), 0, "stop the executor");
	ASSERT_OK(io_join(r, 3), "reads that the end of the thread gave back");
	ASSERT_LT(now_ns() - t, lease_ns / 2, "given back at once");
	for (i = 0; i < 3; i++)
		ASSERT_LT(r[i].ns, lease_ns, "not held for the lease");
	ASSERT_EQ(b->server_backs, 3, "given back because the server ended");
	ASSERT_EQ(b->resumed, 0, "none resumed");
	ASSERT_EQ(b->destroyed, 0, "no destroy function ran");
	/* The queue declines until a program serves it again. */
	ASSERT_EQ(count_held(), -ETIMEDOUT, "none held, and the queue is stalled");
	ASSERT_OK(io_run(false, REGION_B, 2, 0xb), "reads at a queue whose server ended");
	ASSERT_EQ(b->declined, 2, "declined");
	ASSERT_EQ(b->held, 3, "none held since");
	ASSERT_EQ(resume_held(~0U), 0, "serve the empty queue");
	ASSERT_EQ(count_held(), 0, "empty, and stalled no more");
	io_start(&one, false, REGION_B, 0xb);
	ASSERT_TRUE(wait_held(1), "held again");
	ASSERT_EQ(resume_held(~0U), 1, "resume");
	ASSERT_OK(io_join(&one, 1), "read");
	ASSERT_EQ(b->server_backs, 3, "none given back since");

	/* The subtests after this one have an executor. */
	if (ASSERT_EQ(run_prog(skel->progs.create_executor, 0, 0), 0, "create_executor again"))
		*executor = true;
out:
	bpf_link__destroy(back);
	bpf_link__destroy(link);
}

/*
 * A thread that a count drives, as the executor of blk-switch is: it takes as many requests
 * out as bpf_nvme_tcp_held() counts, and none when that is 0. No dequeue of it finds the queue
 * empty, so the keeper never makes it the server for a dequeue. It is the server if it bound
 * the queue to itself.
 *
 * The thread ends while requests are held and the queue is bound to it. If it bound the queue
 * itself, its end is complete: the keeper gives the requests back at once and says why, the
 * binding ends with the body, io_work sends the requests, and the queue is stalled. If the
 * test bound the queue to the thread, the thread was never the server, and the requests wait
 * for their lease.
 */
static void subtest_counted(bool *executor)
{
	struct nvme_tcp_held__bss *b = skel->bss;
	struct bpf_link *link = attach(), *back;
	__u64 lease_ns, t;
	struct io r[3];
	int self, i;

	if (!link)
		return;
	lease_ns = b->held_ms * 1000000ULL;
	back = bpf_program__attach(skel->progs.count_back);
	if (!ASSERT_OK_PTR(back, "attach count_back"))
		goto out;
	for (self = 1; self >= 0; self--) {
		reset_exec_counts();
		reset_counts(MODE_HOLD);
		b->server_backs = 0;
		b->empty_dequeues = 0;
		b->count_take = 1;
		if (!(self ? bind_exec_self(EXEC_COUNT) : bind_exec(EXEC_COUNT)))
			break;
		for (i = 0; i < 3; i++)
			io_start(&r[i], false, REGION_B + i, 0xb);
		ASSERT_OK(io_join(r, 3), "reads that the thread resumes by the count");
		ASSERT_EQ(b->resumed, 3, "resumed by the count");

		/* The thread takes nothing out from here on, and ends with three requests held. */
		b->count_take = 0;
		for (i = 0; i < 3; i++)
			io_start(&r[i], false, REGION_B + i, 0xb);
		ASSERT_TRUE(wait_held(3), "held");
		t = now_ns();
		*executor = false;
		ASSERT_EQ(run_prog(skel->progs.stop_executor, 0, 0), 0, "stop the executor");
		ASSERT_OK(io_join(r, 3), "reads that were held when the thread ended");
		t = now_ns() - t;
		ASSERT_EQ(b->empty_dequeues, 0, "no dequeue of the thread found the queue empty");
		ASSERT_EQ(b->resumed, 3, "none resumed since");
		ASSERT_EQ(b->destroyed, 0, "no destroy function ran");
		if (self) {
			ASSERT_LT(t, lease_ns / 2, "given back at once");
			ASSERT_EQ(b->server_backs, 3, "given back because the server ended");
		} else {
			ASSERT_EQ(b->server_backs, 0, "none given back for a server");
			for (i = 0; i < 3; i++)
				ASSERT_GE(r[i].ns, lease_ns, "held for the lease");
		}
		ASSERT_EQ(count_held(), -ETIMEDOUT, "none held, and the queue is stalled");
		ASSERT_TRUE(wait_unbound(), "the binding ended with the body");
		ASSERT_EQ(run_prog(skel->progs.unbind_queue, QID, 0), -ENOENT, "nothing to unbind");
		b->exec_mode = EXEC_SERVE;
		ASSERT_EQ(b->last_err, 0, "errors of the turns");

		/* The next round and the subtests after this one have an executor. */
		if (!ASSERT_EQ(run_prog(skel->progs.create_executor, 0, 0), 0, "create_executor again"))
			break;
		*executor = true;
	}
	b->count_take = 0;
out:
	bpf_link__destroy(back);
	bpf_link__destroy(link);
}

/*
 * The age of the oldest held request, for a thread that bounds a wait below the lease. It is
 * the age of the request that waits longest, at whatever level. A younger request of a lower
 * level leaves first, and the age stays. Nothing held has no age.
 */
static void subtest_age(void)
{
	const __u64 gap_ns = 100 * 1000000ULL;
	struct nvme_tcp_held__bss *b = skel->bss;
	struct bpf_link *link = attach();
	struct io old, young;
	__u64 t, age;

	if (!link)
		return;
	reset_counts(MODE_HOLD);
	ASSERT_EQ(held_age(), 0, "no age with nothing held");
	/* Level 1 first, and level 0 a while later. */
	t = now_ns();
	io_start(&old, false, REGION_B + 1, 0xb);
	ASSERT_TRUE(wait_held(1), "the first one is held");
	usleep(gap_ns / 1000);
	io_start(&young, false, REGION_B, 0xb);
	ASSERT_TRUE(wait_held(2), "the second one is held");
	age = held_age();
	ASSERT_GE(age, gap_ns, "the age of the first one");
	ASSERT_LE(age, now_ns() - t, "no older than its read");
	ASSERT_LT(age, b->held_ms * 1000000ULL, "below the lease");
	/* The younger one leaves first, and the oldest one waits on. */
	ASSERT_EQ(resume_held(1), 1, "resume the one of level 0");
	ASSERT_OK(io_join(&young, 1), "read of level 0");
	ASSERT_GE(held_age(), age, "the age of the first one still");
	ASSERT_EQ(resume_held(1), 1, "resume the first one");
	ASSERT_OK(io_join(&old, 1), "read of level 1");
	ASSERT_EQ(held_age(), 0, "no age after the last one left");
	ASSERT_EQ(b->resumed, 2, "resumed");
	bpf_link__destroy(link);
}

/*
 * The kernel unwinds arrive() while it has the request in its hands: the program throws,
 * before it asked for the frame of the request and after. The landing pad sends the request,
 * and the task that dispatches it queues it as if the program had sent it. The extension
 * stays attached, and holds the next request.
 */
static void subtest_thrown(void)
{
	static const int modes[] = { MODE_THROW, MODE_THROW_FRAME };
	struct nvme_tcp_held__bss *b = skel->bss;
	struct bpf_link *link = attach();
	struct io one;
	int i;

	if (!link)
		return;
	for (i = 0; i < ARRAY_SIZE(modes); i++) {
		reset_counts(modes[i]);
		ASSERT_OK(io_run(true, REGION_A + 4, 4, 0xc + i), "writes that arrive() throws with");
		ASSERT_OK(io_run(false, REGION_A + 4, 4, 0xc + i), "reads that arrive() throws with");
		ASSERT_EQ(b->thrown_at_arrive, 8, "thrown");
		ASSERT_EQ(b->held, 0, "none held by an arrive() that throws");
		ASSERT_EQ(count_held(), 0, "none waits");
	}
	reset_counts(MODE_HOLD);
	io_start(&one, false, REGION_B, 0xb);
	ASSERT_TRUE(wait_held(1), "held after the throws");
	ASSERT_EQ(resume_held(~0U), 1, "resume after the throws");
	ASSERT_OK(io_join(&one, 1), "read after the throws");
	bpf_link__destroy(link);
}

/*
 * A detach while a program has a continuation in its hands. The detach waits for the program,
 * as a queue that stops does, see stop_in_hand(). The continuation runs when the extension
 * is no longer published. It tries to hold its request once more, finds no extension for
 * that, and sends the request. Destroys @link.
 */
static void detach_in_hand(struct bpf_link *link, struct io *one)
{
	struct nvme_tcp_held__bss *b = skel->bss;
	struct bpf_link *fentry = NULL;
	pthread_attr_t attr;
	cpu_set_t cpus;
	pthread_t th;
	void *ret;
	int i;

	CPU_ZERO(&cpus);
	CPU_SET(1, &cpus);
	pthread_attr_init(&attr);
	if (libbpf_num_possible_cpus() >= 2 &&
	    !pthread_attr_setaffinity_np(&attr, sizeof(cpus), &cpus))
		fentry = bpf_program__attach(skel->progs.see_detach);
	b->stopping = 0;
	b->stop_seen = 0;
	if (!ASSERT_OK_PTR(fentry, "attach see_detach") ||
	    !ASSERT_OK(pthread_create(&th, &attr, in_hand_thread, NULL), "thread on CPU 1")) {
		ASSERT_EQ(resume_held(~0U), 1, "resume");
		io_join(one, 1);
		bpf_link__destroy(link);
		goto out;
	}
	for (i = 0; i < WAIT_MS && !b->in_hand; i++)
		usleep(1000);
	ASSERT_EQ(b->in_hand, 1, "a program has the continuation");
	b->mode = MODE_PASS;
	b->again = 1;
	/* The detach is over when this returns. */
	bpf_link__destroy(link);
	pthread_join(th, &ret);
	ASSERT_EQ((long)ret, 0, "hold_in_hand");
	ASSERT_EQ(b->stop_seen, 1, "the detach began while the program had the continuation");
	ASSERT_OK(io_join(one, 1), "read whose extension was detached");
	ASSERT_EQ(b->resumed, 1, "resumed");
	ASSERT_EQ(b->intact, 1, "frame intact");
	ASSERT_EQ(b->redeclined, 1, "no extension holds the request once more");
	ASSERT_EQ(b->reheld, 0, "none held again");
	ASSERT_EQ(count_held(), -ENOENT, "no queue after the detach");
out:
	bpf_link__destroy(fentry);
	pthread_attr_destroy(&attr);
}

/*
 * One extension is attached at a time, to a controller that is there. The queue "held" is the
 * attachment's: the I/O queues of its controller have one, and nothing else has.
 */
static void subtest_attach(void)
{
	struct bpf_link *link = attach(), *other;
	struct io one;

	if (!link)
		return;
	other = bpf_map__attach_struct_ops(skel->maps.held_ops_again);
	if (!ASSERT_ERR_PTR(other, "attach beside the first"))
		bpf_link__destroy(other);
	else
		ASSERT_EQ(libbpf_get_error(other), -EBUSY, "one extension at a time");
	other = bpf_map__attach_struct_ops(skel->maps.held_ops_nowhere);
	if (!ASSERT_ERR_PTR(other, "attach to no controller"))
		bpf_link__destroy(other);
	else
		ASSERT_EQ(libbpf_get_error(other), -ENODEV, "a controller that is not there");

	reset_counts(MODE_HOLD);
	io_start(&one, false, REGION_B, 0xb);
	ASSERT_TRUE(wait_held(1), "held");
	ASSERT_EQ(run_prog_at(skel->progs.count_held, ctrl, 0, 0), -ENOENT, "the admin queue");
	ASSERT_EQ(run_prog_at(skel->progs.count_held, ctrl, 99, 0), -ENOENT, "no such queue");
	ASSERT_EQ(run_prog_at(skel->progs.count_held, ctrl + 1000, QID, 0), -ENOENT,
		  "another controller");
	ASSERT_EQ(run_prog_at(skel->progs.resume_held, ctrl, 0, ~0U), 0, "resume, the admin queue");
	ASSERT_EQ(run_prog_at(skel->progs.resume_held, ctrl, 99, ~0U), 0, "resume, no such queue");
	ASSERT_EQ(run_prog_at(skel->progs.resume_held, ctrl + 1000, QID, ~0U), 0,
		  "resume, another controller");
	ASSERT_EQ(count_held(), 1, "held still");
	ASSERT_EQ(skel->bss->resumed, 0, "none resumed");
	detach_in_hand(link, &one);

	/* The second one attaches once the first one is gone. */
	other = bpf_map__attach_struct_ops(skel->maps.held_ops_again);
	if (!ASSERT_OK_PTR(other, "attach after the detach"))
		return;
	reset_counts(MODE_HOLD);
	io_start(&one, false, REGION_B, 0xb);
	ASSERT_TRUE(wait_held(1), "held by the second attachment");
	ASSERT_EQ(resume_held(~0U), 1, "resume");
	ASSERT_OK(io_join(&one, 1), "read");
	bpf_link__destroy(other);
}

void test_nvme_tcp_held(void)
{
	bool executor = false;
	int err, i;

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
	/* The max subtest holds more requests than a queue of the default size has tags. */
	if (!ASSERT_OK(system("nvme connect -t tcp -a 127.0.0.1 -s " PORT " -n " NQN
			      " --hostnqn " HOSTNQN " --hostid " HOSTID " -i 1 -Q 512 >/dev/null"),
		       "nvme connect"))
		goto out;
	for (i = 0; i < 100; i++) {
		ctrl = find_ctrl();
		if (ctrl >= 0 && dev[0] && !access(dev, F_OK))
			break;
		usleep(50 * 1000);
	}
	if (!ASSERT_GE(ctrl, 0, "controller") || !ASSERT_OK(access(dev, F_OK), "namespace"))
		goto out;

	/*
	 * A disk of one hardware queue gets mq-deadline by default, and lends no frames then. The
	 * attributes of its queue come a little after the block device.
	 */
	for (i = 0; i < 2000 && queue_attr("scheduler", "none"); i++)
		usleep(1000);
	if (!ASSERT_OK(queue_attr("scheduler", "none"), "no elevator"))
		goto out;

	skel = nvme_tcp_held__open();
	if (!ASSERT_OK_PTR(skel, "open"))
		goto out;
	skel->struct_ops.held_ops->ctrl = ctrl;
	skel->struct_ops.held_ops_again->ctrl = ctrl;
	/* libbpf loads the programs that name arrive() with __coro_prog() bound to it. */
	if (!ASSERT_OK(nvme_tcp_held__load(skel), "load"))
		goto out;
	skel->bss->ctrl = ctrl;
	skel->bss->qid = QID;
	/* The I/O of the test alone. What the kernel or a tool reads of the disk passes. */
	skel->bss->tgid = getpid();
	skel->bss->sector_lo = REGION_A * (BLK / 512);
	skel->bss->sector_hi = (REGION_B + REGION_LEN) * (BLK / 512);
	if (!ASSERT_EQ(run_prog(skel->progs.read_bounds, 0, 0), 0, "read_bounds") ||
	    !ASSERT_GT(skel->bss->held_levels, 3, "levels") ||
	    !ASSERT_GT(skel->bss->held_max, 0, "max") ||
	    !ASSERT_GT(skel->bss->held_ms, 0, "lease") || !ASSERT_GT(skel->bss->hz, 0, "HZ"))
		goto out;
	if (!ASSERT_EQ(run_prog(skel->progs.create_executor, 0, 0), 0, "create_executor"))
		goto out;
	executor = true;
	/* what the reads of the subtests find */
	if (!ASSERT_OK(io_run(true, REGION_B, 8, 0xb), "write B"))
		goto out;

	if (test__start_subtest("order")) {
		subtest_order();
		ASSERT_EQ(in_flight(), 0, "in flight after order");
	}
	if (test__start_subtest("twice")) {
		subtest_twice();
		ASSERT_EQ(in_flight(), 0, "in flight after twice");
	}
	if (test__start_subtest("lease")) {
		subtest_lease();
		ASSERT_EQ(in_flight(), 0, "in flight after lease");
	}
	if (test__start_subtest("max")) {
		subtest_max();
		ASSERT_EQ(in_flight(), 0, "in flight after max");
	}
	if (test__start_subtest("declines")) {
		subtest_declines();
		ASSERT_EQ(in_flight(), 0, "in flight after declines");
	}
	if (test__start_subtest("resume")) {
		subtest_resume();
		ASSERT_EQ(in_flight(), 0, "in flight after resume");
	}
	if (test__start_subtest("park")) {
		subtest_park();
		ASSERT_EQ(in_flight(), 0, "in flight after park");
	}
	if (test__start_subtest("own")) {
		subtest_own();
		ASSERT_EQ(in_flight(), 0, "in flight after own");
	}
	if (test__start_subtest("unwound")) {
		subtest_unwound(&executor);
		ASSERT_EQ(in_flight(), 0, "in flight after unwound");
	}
	if (test__start_subtest("server")) {
		subtest_server(&executor);
		ASSERT_EQ(in_flight(), 0, "in flight after server");
	}
	if (test__start_subtest("counted")) {
		subtest_counted(&executor);
		ASSERT_EQ(in_flight(), 0, "in flight after counted");
	}
	if (test__start_subtest("age")) {
		subtest_age();
		ASSERT_EQ(in_flight(), 0, "in flight after age");
	}
	if (test__start_subtest("thrown")) {
		subtest_thrown();
		ASSERT_EQ(in_flight(), 0, "in flight after thrown");
	}
	if (test__start_subtest("attach")) {
		subtest_attach();
		ASSERT_EQ(in_flight(), 0, "in flight after attach");
	}
	/* last: it deletes the controller */
	if (test__start_subtest("drops"))
		subtest_drops();
out:
	if (executor)
		run_prog(skel->progs.stop_executor, 0, 0);
	nvme_tcp_held__destroy(skel);
	skel = NULL;
	system("nvme disconnect -n " NQN " >/dev/null 2>&1");
	target_down();
}
