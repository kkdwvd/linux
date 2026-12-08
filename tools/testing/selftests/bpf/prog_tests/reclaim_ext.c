// SPDX-License-Identifier: GPL-2.0
/*
 * The extension on the path of a folio through reclaim, see mm/bpf_reclaim_graph.h, on a swap
 * of zram. A child in a cgroup of its own maps anonymous memory, half of it random and half
 * of it a pattern that compresses, and the test reclaims it with memory.reclaim. list() of the
 * extension walks every list of folios that reclaim takes off an LRU, before the kernel
 * prepares any of them.
 *
 * The test runs on CPU 0 and the child on CPU 1, so that an unmap leaves a TLB flush for the
 * other CPU where a subtest keeps the child running.
 *
 * The core subtests come first: native, keep, prepare, write and batch.
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <pthread.h>
#include <sched.h>
#include <linux/magic.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/swap.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <linux/capability.h>
#include <test_progs.h>
#include "cap_helpers.h"
#include "cgroup_helpers.h"
#include "reclaim_ext.skel.h"
#include "reclaim_ext_cap.skel.h"
#include "reclaim_ext_fail.skel.h"

#define CG "/reclaim_ext"
#define MB (1024UL * 1024)
#define CHILD_SIZE (64 * MB)
#define THP_SIZE (2 * MB)
#define ZRAM_SIZE (1024 * MB)
#define ZSWAP_ENABLED "/sys/module/zswap/parameters/enabled"

/* Mirror the kernel's enums in linux/bpf_reclaim.h. */
enum { BPF_RECLAIM_KSWAPD, BPF_RECLAIM_DIRECT, BPF_RECLAIM_MEMCG, BPF_RECLAIM_PROACTIVE,
       BPF_RECLAIM_OTHER };
enum { BPF_RECLAIM_NOT_WRITTEN, BPF_RECLAIM_STORED, BPF_RECLAIM_WRITTEN, BPF_RECLAIM_REFUSED };
#define BPF_RECLAIM_KEYS 64
/* And the modes of progs/reclaim_ext.c. */
enum {
	MODE_NATIVE, MODE_KEEP, MODE_ACTIVATE, MODE_THROW, MODE_DIVES, MODE_PREPARE,
	MODE_PREPARE_KEEP, MODE_WRITE, MODE_WRITE_KEEP, MODE_WRITE_ACTIVATE, MODE_SLOW,
	MODE_HOLD, MODE_HOLD_WRITE, MODE_WRITE_HOLD, MODE_BATCH, MODE_BATCH_WRITE,
	MODE_BATCH_KEEP, MODE_BATCH_LEFT,
};
/* What list_declined() does with a folio that bpf_reclaim_prepare() declined for. */
enum { DECLINE_FINISH, DECLINE_KEEP, DECLINE_ENQUEUE };
/* What exec_run() does with a continuation. */
enum { EXEC_RUN, EXEC_DROP, EXEC_NO_ROUND };
/* What scan_req() does with a request, and what scan_work() does with a continuation. */
enum { SCAN_QUEUE, SCAN_INLINE, SCAN_BACK };
enum { WORK_RUN, WORK_DROP };
/* What high_policy() answers. */
enum { HIGH_NOW, HIGH_ASYNC };

static char log_buf[1 << 20];
static struct reclaim_ext *skel;
static int cg_fd = -1;
static long page_size;
static int nr_cpus;

static int write_file(const char *path, const char *buf)
{
	int fd = open(path, O_WRONLY), err = 0;

	if (fd < 0)
		return -errno;
	if (write(fd, buf, strlen(buf)) < 0)
		err = -errno;
	close(fd);
	return err;
}

static int read_file(const char *path, char *buf, size_t len)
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

static void pin(int cpu)
{
	cpu_set_t set;

	CPU_ZERO(&set);
	CPU_SET(cpu % nr_cpus, &set);
	sched_setaffinity(0, sizeof(set), &set);
}

/*
 * The swap is a zram device of its own. The test writes the swap header (version 1, no bad
 * pages), so the guest needs no mkswap.
 */
static char zram_dev[32];
static int zram_id = -1;
static bool swapped_on;
static char zswap_was[8];

static bool swap_setup(void)
{
	char buf[64];
	__u32 *hdr;
	int fd;

	if (read_file("/sys/class/zram-control/hot_add", buf, sizeof(buf)))
		return false;
	zram_id = atoi(buf);
	snprintf(zram_dev, sizeof(zram_dev), "/dev/zram%d", zram_id);
	/* A measurement may ask for another compressor than the default of the kernel. */
	if (getenv("RECLAIM_EXT_COMP")) {
		snprintf(buf, sizeof(buf), "/sys/block/zram%d/comp_algorithm", zram_id);
		if (!ASSERT_OK(write_file(buf, getenv("RECLAIM_EXT_COMP")), "zram compressor"))
			return false;
	}
	snprintf(buf, sizeof(buf), "/sys/block/zram%d/disksize", zram_id);
	if (!ASSERT_OK(write_file(buf, "1024M"), "zram disksize"))
		return false;
	hdr = calloc(1, page_size);
	if (!ASSERT_OK_PTR(hdr, "swap header"))
		return false;
	hdr[1024 / 4] = 1;				/* version */
	hdr[1024 / 4 + 1] = ZRAM_SIZE / page_size - 1;	/* last_page */
	memcpy((char *)hdr + page_size - 10, "SWAPSPACE2", 10);
	fd = open(zram_dev, O_WRONLY);
	if (!ASSERT_OK_FD(fd, zram_dev)) {
		free(hdr);
		return false;
	}
	ASSERT_EQ(pwrite(fd, hdr, page_size, 0), page_size, "swap header");
	free(hdr);
	close(fd);
	if (!ASSERT_OK(swapon(zram_dev, 0), "swapon"))
		return false;
	swapped_on = true;
	/* zswap is off except where a subtest turns it on. */
	if (!read_file(ZSWAP_ENABLED, zswap_was, sizeof(zswap_was)))
		write_file(ZSWAP_ENABLED, "N");
	return true;
}

static void swap_cleanup(void)
{
	char buf[16];

	if (zswap_was[0])
		write_file(ZSWAP_ENABLED, zswap_was);
	if (swapped_on)
		ASSERT_OK(swapoff(zram_dev), "swapoff");
	if (zram_id >= 0) {
		snprintf(buf, sizeof(buf), "%d", zram_id);
		write_file("/sys/class/zram-control/hot_remove", buf);
	}
}

/*
 * The counters that the tests look at are the kernel's, in /proc/vmstat. They are exact,
 * where those of the cgroup in memory.stat batch their updates, and nothing else in the
 * guest reclaims. S_CURRENT is what the cgroup is charged, in memory.current.
 */
enum {
	S_PGSTEAL, S_PSWPOUT, S_ZSWPOUT, S_SWPOUT_ZERO, S_PGACTIVATE, S_THP_FAULT_ALLOC,
	S_THP_SWPOUT, S_THP_SWPOUT_FALLBACK, S_WS_REFAULT, S_WS_ACTIVATE, S_WS_RESTORE,
	S_PSWPIN, S_CURRENT, NR_S,
};

static const char * const stat_names[NR_S] = {
	"pgsteal_anon", "pswpout", "zswpout", "swpout_zero", "pgactivate", "thp_fault_alloc",
	"thp_swpout", "thp_swpout_fallback", "workingset_refault_anon",
	"workingset_activate_anon", "workingset_restore_anon", "pswpin",
};

struct stats {
	long long v[NR_S];
};

static void stats_read(struct stats *s)
{
	static char buf[16384];
	char name[64], *line;
	long long val;
	int fd, i;
	ssize_t n;

	memset(s, 0, sizeof(*s));
	/* The counts that CPUs have not folded in yet. */
	write_file("/proc/sys/vm/stat_refresh", "1");
	fd = open("/proc/vmstat", O_RDONLY);
	if (!ASSERT_OK_FD(fd, "/proc/vmstat"))
		return;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (!ASSERT_GT(n, 0, "/proc/vmstat"))
		return;
	buf[n] = 0;
	for (line = strtok(buf, "\n"); line; line = strtok(NULL, "\n")) {
		if (sscanf(line, "%63s %lld", name, &val) != 2)
			continue;
		for (i = 0; i < S_CURRENT; i++)
			if (!strcmp(name, stat_names[i]))
				s->v[i] = val;
	}
	fd = openat(cg_fd, "memory.current", O_RDONLY);
	if (!ASSERT_OK_FD(fd, "memory.current"))
		return;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n > 0) {
		buf[n] = 0;
		s->v[S_CURRENT] = atoll(buf);
	}
}

static void stats_delta(struct stats *d, const struct stats *before)
{
	struct stats now;
	int i;

	stats_read(&now);
	for (i = 0; i < NR_S; i++)
		d->v[i] = now.v[i] - before->v[i];
}

/*
 * Large folios below the size of a THP. The kernel gives a mapping with MADV_HUGEPAGE the
 * largest size that is on, so the test turns the THPs off and one size on, and puts both
 * back. The folios of a size that page faults allocated are a counter of the size.
 */
#define THP_SYSFS "/sys/kernel/mm/transparent_hugepage"

static char mthp_was[2][16];

/* Read what a file "enabled" has in brackets into @was, and write @to. */
static bool mthp_switch(int kb, const char *to, char *was, size_t len)
{
	char path[128], buf[128], *b, *e;

	snprintf(path, sizeof(path), THP_SYSFS "/hugepages-%dkB/enabled", kb);
	if (read_file(path, buf, sizeof(buf)))
		return false;
	b = strchr(buf, '[');
	e = b ? strchr(b, ']') : NULL;
	if (!e || e - b - 1 >= len)
		return false;
	if (was) {
		memcpy(was, b + 1, e - b - 1);
		was[e - b - 1] = 0;
	}
	return !write_file(path, to);
}

/* Folios of @kb alone for MADV_HUGEPAGE. Returns false if the kernel has no such size. */
static bool mthp_only(int kb)
{
	if (!mthp_switch(kb, "madvise", mthp_was[0], sizeof(mthp_was[0])))
		return false;
	if (mthp_switch(THP_SIZE / 1024, "never", mthp_was[1], sizeof(mthp_was[1])))
		return true;
	mthp_switch(kb, mthp_was[0], NULL, sizeof(mthp_was[0]));
	return false;
}

static void mthp_restore(int kb)
{
	mthp_switch(kb, mthp_was[0], NULL, sizeof(mthp_was[0]));
	mthp_switch(THP_SIZE / 1024, mthp_was[1], NULL, sizeof(mthp_was[1]));
}

static long long mthp_allocated(int kb)
{
	char path[128], buf[32];

	snprintf(path, sizeof(path), THP_SYSFS "/hugepages-%dkB/stats/anon_fault_alloc", kb);
	return read_file(path, buf, sizeof(buf)) ? 0 : atoll(buf);
}

/* The pages that went to the swap: compressed, written, or found zero. */
static long long swapped(const struct stats *d)
{
	return d->v[S_PSWPOUT] + d->v[S_ZSWPOUT] + d->v[S_SWPOUT_ZERO];
}

/* What the extension saw, of the child and of anyone else. */
static long long seen(void)
{
	return skel->bss->entries + skel->bss->others;
}

static int cg_write(const char *file, const char *what)
{
	int fd = openat(cg_fd, file, O_WRONLY), err = 0;

	if (fd < 0)
		return -errno;
	if (write(fd, what, strlen(what)) < 0)
		err = -errno;
	close(fd);
	return err;
}

/* Write @what to memory.reclaim of the cgroup. Returns 0 or -errno. */
static int reclaim(const char *what)
{
	return cg_write("memory.reclaim", what);
}

/*
 * The child maps @size in the cgroup, in small folios or in THPs, and fills it the same way
 * every time. It says when it is ready, and then does what it is told: page its memory out,
 * write to every page of it, do both until it is killed, keep a thread running, mark its
 * memory cold, or fault on what reclaim took until it is told to stop.
 */
struct child {
	pid_t pid;
	int cmd, ack;
};

enum {
	CHILD_PAGEOUT = 'p', CHILD_TOUCH = 't', CHILD_LOOP = 'l', CHILD_STRESS = 's',
	CHILD_SPIN = 'r', CHILD_WORK = 'w', CHILD_CHECK = 'c', CHILD_COLD = 'k',
	CHILD_FAULT = 'f', CHILD_QUIET = 'q',
};

/*
 * What the test and the workers of a child share: the work that each worker has done, and
 * whether the workers touch the memory that is reclaimed.
 */
#define MAX_WORKERS 15
/* The workers that a child starts, if the machine has the CPUs. */
static int child_workers = MAX_WORKERS;
struct work_shared {
	volatile __u64 ops[MAX_WORKERS];
	volatile __u64 touches[MAX_WORKERS];
	volatile __u64 touch_ns[MAX_WORKERS];
	volatile __u64 touch_max_ns[MAX_WORKERS];
	volatile int warm_us;
	volatile size_t warm_size;
};
static struct work_shared *work;

/* The child writes only what compresses: the second half of the pattern of fill(), all over. */
static bool child_soft;

static void fill(__u64 *w, size_t size)
{
	__u64 x = 0x9e3779b97f4a7c15ULL;
	size_t i, n = size / sizeof(*w);

	for (i = 0; i < (child_soft ? 0 : n / 2); i++) {
		x ^= x << 13;
		x ^= x >> 7;
		x ^= x << 17;
		w[i] = x;
	}
	/* A value for each 64 words: it does not fill a page, and it compresses. */
	for (; i < n; i++)
		w[i] = i >> 6;
}

static bool zeroed(const char *p, size_t size)
{
	size_t i;

	for (i = 0; i < size; i++)
		if (p[i])
			return false;
	return true;
}

/* Is the memory what fill() wrote? */
static bool filled(const __u64 *w, size_t size)
{
	__u64 x = 0x9e3779b97f4a7c15ULL;
	size_t i, n = size / sizeof(*w);

	for (i = 0; i < (child_soft ? 0 : n / 2); i++) {
		x ^= x << 13;
		x ^= x >> 7;
		x ^= x << 17;
		if (w[i] != x)
			return false;
	}
	for (; i < n; i++)
		if (w[i] != i >> 6)
			return false;
	return true;
}

/*
 * The file that the next child maps in place of anonymous memory, or -1. The child only
 * reads it.
 */
static int child_file = -1;

static void touch(volatile char *p, size_t size)
{
	volatile char sink;
	size_t i;

	for (i = 0; i < size; i += page_size) {
		if (child_file >= 0)
			sink = p[i];
		else
			p[i] = p[i];
	}
	(void)sink;
}

/*
 * A file of @size bytes on the filesystem of the working directory, with none of it in the
 * page cache. A child that maps it reads every page from the disk, so the folios are charged
 * to its cgroup and mapped. The mapping asks for no readahead, so the folios are small.
 * Returns the descriptor of the file, which has no name any more, or -1: tmpfs has no file
 * folios.
 */
static int file_setup(size_t size)
{
	char path[] = "./reclaim_ext.XXXXXX";
	struct statfs fs;
	__u64 *buf = NULL;
	size_t off;
	int fd;

	fd = mkstemp(path);
	if (fd < 0)
		return -1;
	unlink(path);
	if (fstatfs(fd, &fs) || fs.f_type == TMPFS_MAGIC)
		goto err;
	buf = malloc(MB);
	if (!buf)
		goto err;
	fill(buf, MB);
	for (off = 0; off < size; off += MB)
		if (write(fd, buf, MB) != MB)
			goto err;
	if (fsync(fd) || posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED))
		goto err;
	free(buf);
	return fd;
err:
	free(buf);
	close(fd);
	return -1;
}

struct toucher_arg {
	char *p;
	size_t size;
	volatile bool stop;
};

static void *toucher(void *arg)
{
	struct toucher_arg *a = arg;

	while (!a->stop)
		touch(a->p, a->size);
	return NULL;
}

/* An entry of /proc/PID/pagemap: the page is mapped. */
#define PAGEMAP_PRESENT (1ULL << 63)

/*
 * A faulter writes to each page of the child that is not mapped: one that reclaim has
 * unmapped and holds, or that went to the swap. /proc/self/pagemap says which, and its read
 * touches no page, so a page that stays mapped is not referenced, and reclaim takes it. A
 * fault on a folio that reclaim holds locked waits for the folio. The faulter writes what it
 * read, so the memory keeps its data.
 */
static void *faulter(void *arg)
{
	struct toucher_arg *a = arg;
	size_t nr = a->size / page_size, len = nr * sizeof(__u64), i;
	off_t off = (unsigned long)a->p / page_size * sizeof(__u64);
	volatile char *p = a->p;
	__u64 *map;
	int fd;

	map = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	fd = open("/proc/self/pagemap", O_RDONLY);
	if (map == MAP_FAILED || fd < 0)
		_exit(1);
	while (!a->stop) {
		if (pread(fd, map, len, off) != (ssize_t)len)
			_exit(1);
		for (i = 0; i < nr; i++)
			if (!(map[i] & PAGEMAP_PRESENT))
				p[i * page_size] = p[i * page_size];
	}
	close(fd);
	munmap(map, len);
	return NULL;
}

/*
 * It runs and touches no memory, so the address space of the child stays on its CPU. Its
 * stack is memory of the cgroup too: a counter there faults on the page when reclaim has
 * unmapped it, and the fault holds the folio that reclaim is about to write.
 */
static void *spinner(void *arg)
{
	for (;;)
		__asm__ __volatile__("");
	return NULL;
}

/*
 * A worker of the child: a thread on a CPU of its own that runs without a pause. It adds to
 * random words of a buffer of its own, which is locked in memory, so its work is what a
 * flush of its TLB costs it and nothing of it is reclaimed. With work->warm_us set, it also
 * writes to a random page of the first work->warm_size bytes of the memory of the child
 * every so many microseconds: a page that reclaim took comes back with a fault, and a
 * folio that reclaim holds locked makes the worker wait.
 */
#define WORK_HOT (8 * MB)

struct worker_arg {
	int idx;
	char *p;
	size_t size;
};

static __u64 now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

static void *worker(void *arg)
{
	struct worker_arg *a = arg;
	__u64 x = 0x9e3779b97f4a7c15ULL * (a->idx + 1), ops = 0, touches = 0, due = now_ns();
	size_t words = WORK_HOT / sizeof(__u64), pages;
	__u64 *hot, t0, t1, spent = 0, slowest = 0;
	int i;

	pin(1 + a->idx);
	hot = mmap(NULL, WORK_HOT, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (hot == MAP_FAILED || mlock(hot, WORK_HOT))
		_exit(1);
	for (;;) {
		for (i = 0; i < 1024; i++) {
			x ^= x << 13;
			x ^= x >> 7;
			x ^= x << 17;
			hot[x % words]++;
		}
		ops += 1024;
		work->ops[a->idx] = ops;
		if (!work->warm_us) {
			spent = slowest = 0;
			continue;
		}
		t0 = now_ns();
		if (t0 < due)
			continue;
		pages = (work->warm_size && work->warm_size < a->size ? work->warm_size : a->size) /
			page_size;
		((volatile char *)a->p)[(x >> 20) % pages * page_size]++;
		t1 = now_ns();
		spent += t1 - t0;
		if (t1 - t0 > slowest)
			work->touch_max_ns[a->idx] = slowest = t1 - t0;
		work->touch_ns[a->idx] = spent;
		work->touches[a->idx] = ++touches;
		due = t1 + work->warm_us * 1000ULL;
	}
	return NULL;
}

/* The CPU that the next child runs on. */
static int child_cpu = 1;
/* The child writes zeros in place of the pattern of fill(). */
static bool child_zero;

static void __attribute__((noreturn)) child_main(int cmd, int ack, size_t size, bool huge)
{
	struct toucher_arg fault = {};
	pthread_t t, fault_thread = 0;
	char *p, c = 'r';

	if (join_parent_cgroup(CG))
		_exit(1);
	pin(child_cpu);
	if (child_file >= 0) {
		p = mmap(NULL, size, PROT_READ, MAP_SHARED, child_file, 0);
		if (p == MAP_FAILED || madvise(p, size, MADV_RANDOM))
			_exit(1);
		touch(p, size);
	} else {
		p = mmap(NULL, size + THP_SIZE, PROT_READ | PROT_WRITE,
			 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (p == MAP_FAILED)
			_exit(1);
		p = (char *)(((unsigned long)p + THP_SIZE - 1) & ~(THP_SIZE - 1));
		if (madvise(p, size, huge ? MADV_HUGEPAGE : MADV_NOHUGEPAGE))
			_exit(1);
		if (child_zero)
			memset(p, 0, size);
		else
			fill((__u64 *)p, size);
	}
	if (write(ack, &c, 1) != 1)
		_exit(1);
	while (read(cmd, &c, 1) == 1) {
		switch (c) {
		case CHILD_PAGEOUT:
			madvise(p, size, MADV_PAGEOUT);
			break;
		case CHILD_COLD:
			/* The pages are not referenced any more, so reclaim takes them at once. */
			madvise(p, size, MADV_COLD);
			break;
		case CHILD_TOUCH:
			touch(p, size);
			break;
		case CHILD_CHECK:
			/* Any other answer than the command says that the memory changed. */
			if (child_zero ? !zeroed(p, size) : !filled((__u64 *)p, size))
				c = 'x';
			break;
		case CHILD_SPIN:
			if (pthread_create(&t, NULL, spinner, NULL))
				_exit(1);
			break;
		case CHILD_FAULT:
			fault = (struct toucher_arg){ p, size };
			if (pthread_create(&fault_thread, NULL, faulter, &fault))
				_exit(1);
			break;
		case CHILD_QUIET:
			fault.stop = true;
			pthread_join(fault_thread, NULL);
			break;
		case CHILD_WORK: {
			/* A worker on every CPU but that of the test, or on the first of them. */
			static struct worker_arg args[MAX_WORKERS];
			int i;

			for (i = 0; i < nr_cpus - 1 && i < child_workers; i++) {
				args[i] = (struct worker_arg){ i, p, size };
				if (pthread_create(&t, NULL, worker, &args[i]))
					_exit(1);
			}
			break;
		}
		case CHILD_LOOP:
			for (;;) {
				madvise(p, size, MADV_PAGEOUT);
				touch(p, size);
			}
		case CHILD_STRESS: {
			/* One thread writes its memory back while the other pages it out. */
			struct toucher_arg a = { p, size };

			if (pthread_create(&t, NULL, toucher, &a))
				_exit(1);
			for (;;)
				madvise(p, size, MADV_PAGEOUT);
		}
		}
		if (write(ack, &c, 1) != 1)
			_exit(1);
	}
	_exit(0);
}

static bool child_start(struct child *c, size_t size, bool huge)
{
	int to[2], from[2];
	char r = 0;

	c->pid = -1;
	if (!ASSERT_OK(pipe(to), "pipe"))
		return false;
	if (!ASSERT_OK(pipe(from), "pipe")) {
		close(to[0]);
		close(to[1]);
		return false;
	}
	c->pid = fork();
	if (c->pid == 0) {
		close(to[1]);
		close(from[0]);
		child_main(to[0], from[1], size, huge);
	}
	close(to[0]);
	close(from[1]);
	c->cmd = to[1];
	c->ack = from[0];
	if (!ASSERT_GE(c->pid, 0, "fork"))
		return false;
	return ASSERT_EQ(read(c->ack, &r, 1), 1, "child ready") && r == 'r';
}

static bool child_do(struct child *c, char what)
{
	char r = 0;

	if (write(c->cmd, &what, 1) != 1)
		return false;
	if (what == CHILD_LOOP || what == CHILD_STRESS)
		return true;
	return ASSERT_EQ(read(c->ack, &r, 1), 1, "child did") && r == what;
}

static void child_stop(struct child *c)
{
	if (c->pid > 0) {
		kill(c->pid, SIGKILL);
		waitpid(c->pid, NULL, 0);
		close(c->cmd);
		close(c->ack);
	}
	c->pid = -1;
}

static void counts_reset(int mode)
{
	skel->bss->mode = mode;
	skel->bss->entries = 0;
	skel->bss->pages = 0;
	skel->bss->large = 0;
	skel->bss->max_nr = 0;
	skel->bss->others = 0;
	skel->bss->frames = 0;
	memset(skel->bss->why, 0, sizeof(skel->bss->why));
	memset(skel->bss->outcome, 0, sizeof(skel->bss->outcome));
	skel->bss->prepared = skel->bss->declined = 0;
	skel->bss->slowed = 0;
	skel->bss->batch_took = skel->bss->batch_destroyed = skel->bss->batch_calls = 0;
	skel->bss->batch_resumed = skel->bss->batch_no_frame = 0;
	skel->bss->exec_enqueued = skel->bss->exec_declined = skel->bss->exec_destroyed = 0;
	skel->bss->exec_ran = skel->bss->exec_dropped = skel->bss->exec_no_round = 0;
	skel->bss->exec_finished = skel->bss->exec_joined = 0;
	memset(skel->bss->exec_outcome, 0, sizeof(skel->bss->exec_outcome));
	skel->bss->exec_waited = skel->bss->exec_waited_written = 0;
	skel->bss->exec_waited_still = skel->bss->exec_waited_mapped = 0;
	skel->bss->exec_stored_mapped = 0;
	skel->bss->held_stored = skel->bss->held_mapped = 0;
}

static int run_prog(struct bpf_program *prog, void *args, size_t size)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts, .ctx_in = args, .ctx_size_in = size);

	if (!ASSERT_OK(bpf_prog_test_run_opts(bpf_program__fd(prog), &opts),
		       bpf_program__name(prog)))
		return -1;
	return opts.retval;
}

/* The kernel's counters of the extension that was attached last. */
static typeof(((struct reclaim_ext__bss *)0)->st) *ext_stats(void)
{
	run_prog(skel->progs.read_stats, NULL, 0);
	return &skel->bss->st;
}

/*
 * Reclaim all of a child of @size in @mode, with @map attached unless it is NULL. The child
 * keeps a thread running if @spin. Returns what memory.reclaim said, and the change of the
 * counters in @d.
 */
static int reclaim_child_of(struct bpf_map *map, int mode, struct stats *d, size_t size, bool spin)
{
	struct bpf_link *link = NULL;
	struct stats before;
	struct child c;
	int err = -EINVAL;
	char what[32];

	memset(d, 0, sizeof(*d));
	counts_reset(mode);
	if (!child_start(&c, size, false))
		goto out;
	if (spin && !child_do(&c, CHILD_SPIN))
		goto out;
	if (map) {
		link = bpf_map__attach_struct_ops(map);
		if (!ASSERT_OK_PTR(link, "attach"))
			goto out;
	}
	stats_read(&before);
	snprintf(what, sizeof(what), "%zuM", size / MB);
	err = reclaim(what);
	stats_delta(d, &before);
	/* The child touches no memory, so no task waits for a folio, see test_yield(). */
	if (map)
		ASSERT_EQ(ext_stats()->yielded, 0, "nothing yielded");
out:
	bpf_link__destroy(link);
	child_stop(&c);
	return err;
}

static int reclaim_child(struct bpf_map *map, int mode, struct stats *d)
{
	return reclaim_child_of(map, mode, d, CHILD_SIZE, false);
}

static bool near(long long a, long long b)
{
	long long slack = 64 + (a > b ? a : b) / 50;

	return a - b <= slack && b - a <= slack;
}

/*
 * Each folio is ended at "isolated", where list() got it, and the kernel's own loop does the
 * rest. The extension sees every folio of the list, also those that the kernel keeps, so it
 * saw at least what went to the swap. The counters are those of a run without it. The same
 * from a list() that may sleep, and with zswap.
 */
static void test_native(void)
{
	struct stats base, ext;
	int err;

	err = reclaim_child(NULL, MODE_NATIVE, &base);
	ASSERT_TRUE(!err || err == -EAGAIN, "reclaim without");
	ASSERT_GT(base.v[S_PGSTEAL], CHILD_SIZE / page_size / 2, "reclaimed without");

	err = reclaim_child(skel->maps.reclaim_ext, MODE_NATIVE, &ext);
	ASSERT_TRUE(!err || err == -EAGAIN, "reclaim with");
	ASSERT_GT(skel->bss->entries, 0, "entries");
	ASSERT_GE(seen(), swapped(&ext), "entries, swapped");
	ASSERT_EQ(skel->bss->pages, skel->bss->entries, "order-0");
	ASSERT_EQ(skel->bss->why[BPF_RECLAIM_PROACTIVE], skel->bss->entries, "proactive");
	if (!ASSERT_TRUE(near(ext.v[S_PGSTEAL], base.v[S_PGSTEAL]), "pgsteal") ||
	    !ASSERT_TRUE(near(swapped(&ext), swapped(&base)), "swapped"))
		fprintf(stderr, "pgsteal %lld %lld, swapped %lld %lld\n", base.v[S_PGSTEAL],
			ext.v[S_PGSTEAL], swapped(&base), swapped(&ext));
	ASSERT_EQ(ext.v[S_WS_REFAULT], base.v[S_WS_REFAULT], "workingset_refault_anon");
	ASSERT_EQ(ext.v[S_WS_ACTIVATE], base.v[S_WS_ACTIVATE], "workingset_activate_anon");
	ASSERT_EQ(ext.v[S_WS_RESTORE], base.v[S_WS_RESTORE], "workingset_restore_anon");
	ASSERT_EQ(ext_stats()->entries, seen(), "counted entries");
	ASSERT_EQ(ext_stats()->staged, seen(), "counted staged");
	ASSERT_GE(ext_stats()->scanned, seen(), "counted scanned");
	ASSERT_EQ(ext_stats()->flushes + ext_stats()->prepared + ext_stats()->unprepared +
		  ext_stats()->written + ext_stats()->kept, 0, "nothing else");

	err = reclaim_child(skel->maps.reclaim_ext_sleeps, MODE_NATIVE, &ext);
	ASSERT_TRUE(!err || err == -EAGAIN, "reclaim sleepable");
	ASSERT_GT(skel->bss->entries, 0, "entries sleepable");
	ASSERT_GE(seen(), swapped(&ext), "entries, swapped sleepable");
	ASSERT_TRUE(near(swapped(&ext), swapped(&base)), "swapped sleepable");

	if (!zswap_was[0] || write_file(ZSWAP_ENABLED, "Y"))
		return;
	err = reclaim_child(skel->maps.reclaim_ext, MODE_NATIVE, &ext);
	write_file(ZSWAP_ENABLED, "N");
	ASSERT_TRUE(!err || err == -EAGAIN, "reclaim zswap");
	ASSERT_GT(ext.v[S_ZSWPOUT], 0, "zswpout");
	ASSERT_GE(seen(), swapped(&ext), "entries, swapped zswap");
}

/*
 * Every folio is kept, or activated, at the node @mode says. A folio that the code did not
 * write does not go to the swap, and the child keeps its memory. A folio that the code wrote
 * is clean when the scan comes back to it, and the kernel frees it then. A folio that
 * bpf_reclaim_prepare() declined is ended at "isolated" and not counted as kept.
 */
static void kept(struct bpf_map *map, int mode, const char *name)
{
	bool written = mode == MODE_WRITE_KEEP || mode == MODE_WRITE_ACTIVATE;
	bool activate = mode == MODE_ACTIVATE || mode == MODE_WRITE_ACTIVATE;
	bool prepares = mode >= MODE_PREPARE;
	struct stats before, d;
	struct bpf_link *link;
	struct child c;
	__u64 nr;
	int err;

	counts_reset(mode);
	if (!child_start(&c, CHILD_SIZE, false))
		goto out;
	link = bpf_map__attach_struct_ops(map);
	if (!ASSERT_OK_PTR(link, "attach"))
		goto out;
	stats_read(&before);
	err = reclaim("64M");
	stats_delta(&d, &before);
	bpf_link__destroy(link);
	nr = prepares ? skel->bss->prepared : skel->bss->entries;
	ASSERT_GT(skel->bss->entries, CHILD_SIZE / page_size / 2, name);
	ASSERT_GT(nr, CHILD_SIZE / page_size / 2, name);
	ASSERT_EQ(ext_stats()->kept, nr, name);
	ASSERT_EQ(ext_stats()->yielded, 0, name);
	if (activate)
		ASSERT_GE(d.v[S_PGACTIVATE], ext_stats()->kept, name);
	if (written) {
		ASSERT_GE(swapped(&d), skel->bss->outcome[BPF_RECLAIM_STORED], name);
		ASSERT_EQ(ext_stats()->written, nr, name);
	} else {
		ASSERT_EQ(err, -EAGAIN, name);
		/* Only a folio that bpf_reclaim_prepare() declined goes the kernel's way. */
		ASSERT_LE(swapped(&d), skel->bss->declined, name);
		/* The folios are still charged, at "prepared" also unmapped and in the swap cache. */
		ASSERT_GE(d.v[S_CURRENT], -(long long)MB, name);
		ASSERT_EQ(ext_stats()->written, 0, name);
	}
	ASSERT_EQ(ext_stats()->freed, 0, name);
out:
	child_stop(&c);
}

static void test_keep(void)
{
	kept(skel->maps.reclaim_ext, MODE_KEEP, "keep at isolated");
	kept(skel->maps.reclaim_ext_sleeps, MODE_PREPARE_KEEP, "keep at prepared");
}

static void test_activate(void)
{
	kept(skel->maps.reclaim_ext, MODE_ACTIVATE, "activate at isolated");
}

/*
 * bpf_reclaim_prepare() without a frame: each folio is prepared alone and ended at
 * "prepared", where the kernel writes it. A thread of the child runs on another CPU, so
 * nearly every prepare flushes, once for its folio. A folio that the prepare declined is
 * ended at "isolated" and goes the kernel's way.
 */
static void test_prepare(void)
{
	__u64 prepared, declined, entries;
	typeof(*ext_stats()) *st;
	struct stats d;
	int err;

	if (nr_cpus < 2) {
		test__skip();
		return;
	}
	err = reclaim_child_of(skel->maps.reclaim_ext_sleeps, MODE_PREPARE, &d, CHILD_SIZE, true);
	ASSERT_TRUE(!err || err == -EAGAIN, "reclaim");
	st = ext_stats();
	entries = skel->bss->entries;
	prepared = skel->bss->prepared;
	declined = skel->bss->declined;
	ASSERT_GT(prepared, CHILD_SIZE / page_size / 2, "prepared");
	ASSERT_EQ(prepared + declined, entries, "prepared or declined");
	ASSERT_EQ(st->prepared, prepared, "counted prepared");
	ASSERT_EQ(st->unprepared, declined, "counted declined");
	ASSERT_GE(st->flushes, prepared * 9 / 10, "one flush for each folio");
	ASSERT_LE(st->flushes, entries, "one flush for each folio at most");
	ASSERT_GE(st->staged, prepared, "staged at prepared");
	ASSERT_EQ(st->written + st->frames + st->resumed, 0, "nothing else");
	ASSERT_GE(swapped(&d), prepared, "the kernel wrote what was prepared");
	ASSERT_GE(seen(), swapped(&d), "entries, swapped");
	if (env.verbosity > VERBOSE_NONE)
		fprintf(stderr, "prepare: %llu entries, %llu prepared %llu declined, %llu flushes, "
			"%lld swapped\n", entries, prepared, declined, st->flushes, swapped(&d));
}

/*
 * A folio that the code wrote and then kept went to the swap, and the extension did not
 * give it to be freed.
 */
static void test_written_keep(void)
{
	kept(skel->maps.reclaim_ext_sleeps, MODE_WRITE_KEEP, "keep at written");
	ASSERT_GT(skel->bss->outcome[BPF_RECLAIM_STORED], 0, "stored");
	kept(skel->maps.reclaim_ext_sleeps, MODE_WRITE_ACTIVATE, "activate at written");
}

/*
 * Why the folio came: memory.reclaim, memory.max set below what the child has, and the
 * MADV_PAGEOUT of the child. kswapd and direct reclaim need the whole guest short of memory.
 */
static void why_one(const char *name, int why, char how)
{
	struct bpf_link *link;
	struct child c;
	int err = 0;

	counts_reset(MODE_NATIVE);
	if (!child_start(&c, CHILD_SIZE, false))
		goto out;
	link = bpf_map__attach_struct_ops(skel->maps.reclaim_ext);
	if (!ASSERT_OK_PTR(link, "attach"))
		goto out;
	switch (how) {
	case 'r':
		err = reclaim("16M");
		break;
	case 'm':
		err = cg_write("memory.max", "32M");
		cg_write("memory.max", "max");
		break;
	case 'p':
		err = child_do(&c, CHILD_PAGEOUT) ? 0 : -EIO;
		break;
	}
	bpf_link__destroy(link);
	ASSERT_OK(err, name);
	ASSERT_GT(skel->bss->entries, 0, name);
	if (!ASSERT_EQ(skel->bss->why[why], skel->bss->entries, name))
		fprintf(stderr, "%s: why %llu %llu %llu %llu %llu\n", name, skel->bss->why[0],
			skel->bss->why[1], skel->bss->why[2], skel->bss->why[3], skel->bss->why[4]);
out:
	child_stop(&c);
}

static void test_why(void)
{
	why_one("memory.reclaim", BPF_RECLAIM_PROACTIVE, 'r');
	why_one("memory.max", BPF_RECLAIM_MEMCG, 'm');
	why_one("MADV_PAGEOUT", BPF_RECLAIM_OTHER, 'p');
}

/*
 * A THP comes whole: one entry of 512 pages, and it is swapped out whole. By the kernel's
 * own path, and by a list() that writes it.
 */
static void thp_one(struct bpf_map *map, int mode, const char *name)
{
	struct stats before, d;
	struct bpf_link *link = NULL;
	struct child c;
	long long thps;
	int err;

	counts_reset(mode);
	stats_read(&before);
	if (!child_start(&c, 2 * THP_SIZE, true))
		goto out;
	stats_delta(&d, &before);
	thps = d.v[S_THP_FAULT_ALLOC];
	stats_read(&before);
	if (!thps) {
		test__skip();
		goto out;
	}
	link = bpf_map__attach_struct_ops(map);
	if (!ASSERT_OK_PTR(link, "attach"))
		goto out;
	err = reclaim("8M");
	stats_delta(&d, &before);
	ASSERT_TRUE(!err || err == -EAGAIN, name);
	ASSERT_GE(skel->bss->large, thps, name);
	ASSERT_EQ(skel->bss->max_nr, THP_SIZE / page_size, name);
	ASSERT_EQ(d.v[S_THP_SWPOUT], thps, name);
	ASSERT_EQ(d.v[S_THP_SWPOUT_FALLBACK], 0, name);
out:
	bpf_link__destroy(link);
	child_stop(&c);
}

static void test_thp(void)
{
	thp_one(skel->maps.reclaim_ext, MODE_NATIVE, "thp, the kernel's path");
	thp_one(skel->maps.reclaim_ext_sleeps, MODE_WRITE, "thp, written by list()");
}

/*
 * Pieces. list_cut() of progs/reclaim_ext.c writes each folio with bpf_reclaim_write_cut().
 * The kernel cuts a large folio into pieces for zswap, and piece() gives them to the
 * executors of a key or leaves them to the scanning task. The executors are threads of the
 * test that run piece_exec() in a loop, on the CPUs next to that of the test.
 */
#define BPF_RECLAIM_PIECE_MIN 16
#define BPF_RECLAIM_PIECES_MAX 32
enum { PIECE_RUN, PIECE_LEAVE, PIECE_DROP, PIECE_NO_ROUND, PIECE_DESTROY };

#define PIECE_EXEC_MAX 8
static pthread_t piece_threads[PIECE_EXEC_MAX];
static int piece_nr;
static bool piece_stop;
static __u64 piece_rounds, piece_failed;
/* For a measurement: an executor asks again without a rest. */
static bool piece_busy;

static void *piece_executor(void *arg)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts);
	int fd = bpf_program__fd(skel->progs.piece_exec);

	pin(1 + (long)arg);
	while (!piece_stop) {
		if (bpf_prog_test_run_opts(fd, &opts) || (int)opts.retval < 0)
			__sync_fetch_and_add(&piece_failed, 1);
		else if (opts.retval)
			__sync_fetch_and_add(&piece_rounds, 1);
		else if (!piece_busy)
			usleep(50);
	}
	return NULL;
}

static bool piece_executors_start(int nr)
{
	long i;

	piece_stop = false;
	piece_rounds = piece_failed = 0;
	for (i = 0; i < nr; i++) {
		if (!ASSERT_OK(pthread_create(&piece_threads[i], NULL, piece_executor, (void *)i),
			       "pthread_create"))
			break;
		piece_nr++;
	}
	return piece_nr == nr;
}

static void piece_executors_stop(void)
{
	piece_stop = true;
	while (piece_nr)
		pthread_join(piece_threads[--piece_nr], NULL);
}

/*
 * The cuts and the pieces of the extension that was attached last: the four counters of the
 * kernel, and what the programs of the test counted, see read_piece_stats().
 */
static typeof(((struct reclaim_ext__bss *)0)->pst) *piece_stats(void)
{
	run_prog(skel->progs.read_piece_stats, NULL, 0);
	return &skel->bss->pst;
}

/* What a run of pieces_run() did. */
struct piece_run {
	long long thps;		/* the large folios that the child got */
	__u64 each;		/* the pages of one */
	struct stats d;		/* the counters of the kernel over the reclaim */
	double secs;		/* how long the reclaim took */
	long sleeps;		/* how often the reclaiming task went to sleep in it */
	bool intact;		/* the child found its memory as it had written it */
};

/* How pieces_run() runs. */
struct piece_how {
	struct bpf_map *map;
	size_t size;		/* of the child */
	bool huge;		/* in THPs */
	int folio_kb;		/* or in large folios of this size, below that of a THP */
	bool spin;		/* with a thread that runs, so that an unmap leaves a flush */
	bool exact;		/* ask for the size of the child, and not for twice as much */
	bool zswap;		/* with zswap on */
	__u32 nr, here;		/* the pieces that list_cut() asks for, and those it leaves */
	__u32 key;
	int execs, mode;	/* the executors, and what they do */
	__u64 stall_ns;		/* in piece() of the last piece, before the join */
	long fail_first;	/* the piece whose store fails, or -1 */
	size_t limit;		/* memory.max while the child fills: the child reclaims itself */
	bool pair;		/* a second task reclaims at the same time */
};

/* Attach the extension of @how, with what makes a store fail, and start the executors. */
static bool pieces_attach(const struct piece_how *how, struct bpf_link **link, struct bpf_link **kp)
{
	if (how->fail_first >= 0) {
		*kp = bpf_program__attach(skel->progs.fail_piece);
		if (!ASSERT_OK_PTR(*kp, "attach fail_piece"))
			return false;
	}
	*link = bpf_map__attach_struct_ops(how->map);
	if (!ASSERT_OK_PTR(*link, "attach"))
		return false;
	return piece_executors_start(how->execs);
}

/* Set the programs up as @how says, with their counts at 0. */
static void pieces_reset(const struct piece_how *how)
{
	counts_reset(MODE_NATIVE);
	skel->data->cut_nr = how->nr;
	skel->bss->cut_here = how->here;
	skel->bss->cut_stall_ns = how->stall_ns;
	skel->bss->piece_mode = how->mode;
	skel->bss->piece_wake = false;
	skel->bss->exec_key = how->key;
	skel->data->fail_first = how->fail_first;
	skel->bss->fail_pieces = 0;
	memset(skel->bss->cut_outcome, 0, sizeof(skel->bss->cut_outcome));
	skel->bss->piece_entered = skel->bss->piece_pages = skel->bss->piece_enqueued = 0;
	skel->bss->piece_declined = skel->bss->piece_left = skel->bss->piece_bad = 0;
	skel->bss->piece_ran = skel->bss->piece_gave_back = 0;
	skel->bss->piece_dropped = skel->bss->piece_no_round = 0;
	skel->bss->piece_dequeued = skel->bss->piece_destroyed = 0;
	skel->bss->piece_ran_tid = 0;
	skel->bss->cut_calls = skel->bss->piece_cuts = 0;
}

/* The second task of a pair. It reclaims what the test reclaims, at the same time. */
static volatile bool pair_go;
static const char *pair_what;

static void *pair_reclaimer(void *arg)
{
	pin(1);
	while (!pair_go)
		;
	reclaim(pair_what);
	return NULL;
}

/*
 * Reclaim a child through an extension that cuts. The child then reads its memory back and
 * says whether it is what it wrote. With a limit the child reclaims itself: it fills its
 * memory under memory.max, and reads it back under it. Returns false if the run could not
 * start, or was skipped: the kernel has no zswap, or the child got no large folio.
 */
static bool pieces_run(const struct piece_how *how, struct piece_run *r, const char *name)
{
	struct bpf_link *link = NULL, *kp = NULL;
	struct stats before;
	struct timespec t0, t1;
	struct rusage u0, u1;
	bool ran = false, paired = false, sized = false;
	pthread_t second;
	struct child c;
	long long had;
	char what[32];
	int err;

	memset(r, 0, sizeof(*r));
	r->each = (how->folio_kb ? how->folio_kb * 1024UL : THP_SIZE) / page_size;
	c.pid = -1;
	if (how->zswap && (!zswap_was[0] || write_file(ZSWAP_ENABLED, "Y"))) {
		test__skip();
		return false;
	}
	if (how->folio_kb) {
		sized = mthp_only(how->folio_kb);
		if (!sized) {
			test__skip();
			goto out;
		}
	}
	pieces_reset(how);
	stats_read(&before);
	had = how->folio_kb ? mthp_allocated(how->folio_kb) : 0;
	if (how->limit) {
		if (!pieces_attach(how, &link, &kp))
			goto out;
		snprintf(what, sizeof(what), "%zu", how->limit);
		if (!ASSERT_OK(cg_write("memory.max", what), "memory.max"))
			goto out;
	}
	if (!child_start(&c, how->size, how->huge))
		goto out;
	stats_delta(&r->d, &before);
	r->thps = how->folio_kb ? mthp_allocated(how->folio_kb) - had : r->d.v[S_THP_FAULT_ALLOC];
	if (how->huge && !r->thps) {
		test__skip();
		goto out;
	}
	/* The child has reclaimed already, as it charged. */
	if (how->limit)
		goto check;
	if (how->spin && !child_do(&c, CHILD_SPIN))
		goto out;
	if (!pieces_attach(how, &link, &kp))
		goto out;
	stats_read(&before);
	/* Twice the size leaves nothing of the child. The size ends when it is reclaimed. */
	snprintf(what, sizeof(what), "%zuM", (how->exact ? 1 : 2) * how->size / MB);
	if (how->pair) {
		pair_go = false;
		pair_what = what;
		paired = !pthread_create(&second, NULL, pair_reclaimer, NULL);
		if (!ASSERT_TRUE(paired, "pthread_create"))
			goto out;
		pair_go = true;
	}
	getrusage(RUSAGE_THREAD, &u0);
	clock_gettime(CLOCK_MONOTONIC, &t0);
	err = reclaim(what);
	clock_gettime(CLOCK_MONOTONIC, &t1);
	getrusage(RUSAGE_THREAD, &u1);
	if (paired)
		pthread_join(second, NULL);
	piece_executors_stop();
	stats_delta(&r->d, &before);
	r->secs = (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) / 1e9;
	r->sleeps = u1.ru_nvcsw - u0.ru_nvcsw;
	ASSERT_TRUE(!err || err == -EAGAIN, name);
check:
	ASSERT_EQ(piece_failed, 0, name);
	/* What the child reads back comes from zswap or from the swap device. */
	r->intact = child_do(&c, CHILD_CHECK);
	ran = true;
out:
	if (how->limit)
		cg_write("memory.max", "max");
	if (sized)
		mthp_restore(how->folio_kb);
	piece_executors_stop();
	bpf_link__destroy(link);
	bpf_link__destroy(kp);
	child_stop(&c);
	if (how->zswap)
		write_file(ZSWAP_ENABLED, "N");
	return ran;
}

static void pieces_say(const char *name, const struct piece_run *r)
{
	typeof(*piece_stats()) *ps = &skel->bss->pst;

	if (env.verbosity <= VERBOSE_NONE)
		return;
	fprintf(stderr, "%s: %lld large folios, %llu entries, %llu cuts (%llu uncut, %llu whole), "
		"%llu pieces: %llu left, %llu enqueued, %llu dequeued (%llu run, %llu dropped), "
		"%llu taken back, %llu expired, %llu failed; zswpout %lld pswpout %lld, %.1f ms\n",
		name, r->thps, skel->bss->entries, ps->cuts, ps->uncut, ps->whole,
		ps->pieces, skel->bss->piece_left, ps->enqueued, skel->bss->piece_dequeued, ps->run,
		ps->dropped, ps->taken_back, ps->expired, ps->failed, r->d.v[S_ZSWPOUT],
		r->d.v[S_PSWPOUT], r->secs * 1e3);
}

/*
 * What holds for every run in which each large folio of the child is cut and stored in
 * zswap, whoever stores the pieces: the pieces cover the folio, every piece that went into a
 * queue came out of it one way, zswap has every page, and the child reads back what it
 * wrote.
 */
static void pieces_check(const struct piece_how *how, const struct piece_run *r, const char *name)
{
	typeof(*piece_stats()) *ps = piece_stats();
	__u64 thps = r->thps, each = r->each;
	__u64 nr = how->nr;

	if (nr > each / BPF_RECLAIM_PIECE_MIN)
		nr = each / BPF_RECLAIM_PIECE_MIN;
	if (nr > BPF_RECLAIM_PIECES_MAX)
		nr = BPF_RECLAIM_PIECES_MAX;
	pieces_say(name, r);
	/* list() may see a large folio again that a prepare declined. */
	ASSERT_GE(skel->bss->large, thps, name);
	ASSERT_EQ(ps->cuts, thps, name);
	ASSERT_EQ(ps->whole, 0, name);
	/* Every folio that was prepared is written. */
	ASSERT_EQ(skel->bss->cut_calls, ext_stats()->prepared, name);
	ASSERT_EQ(ps->pieces, thps * nr, name);
	ASSERT_EQ(skel->bss->piece_pages, thps * each, name);
	ASSERT_EQ(skel->bss->piece_bad, 0, name);
	ASSERT_EQ(ps->enqueued + skel->bss->piece_left, ps->pieces, name);
	/* What the executors did not take out, the join took back: the kernel counts that. */
	ASSERT_EQ(skel->bss->piece_dequeued + ps->taken_back, ps->enqueued, name);
	/* The executors are threads of the test, and no BPF kthread serves the key. */
	ASSERT_EQ(ps->expired, 0, name);
	ASSERT_EQ(ps->run + ps->dropped, skel->bss->piece_dequeued, name);
	ASSERT_EQ(skel->bss->piece_no_round, 0, name);
	ASSERT_EQ(ps->failed, 0, name);
	/* Clean after the join, and given to be freed. */
	ASSERT_GE(skel->bss->cut_outcome[BPF_RECLAIM_STORED], thps, name);
	ASSERT_GE(ext_stats()->freed, thps, name);
	ASSERT_EQ(ext_stats()->written, ps->cuts + ps->uncut, name);
	ASSERT_GE(r->d.v[S_ZSWPOUT], thps * each, name);
	ASSERT_EQ(r->d.v[S_PSWPOUT], 0, name);
	ASSERT_TRUE(r->intact, name);
}

#define PIECES_SIZE (8 * THP_SIZE)

/* Executors store pieces, and the scanning task stores its share and what they left. */
static void test_pieces(void)
{
	struct piece_how how = {
		.map = skel->maps.reclaim_ext_cut, .size = PIECES_SIZE, .huge = true,
		.zswap = true, .nr = 4, .here = 1, .execs = 2, .mode = PIECE_RUN,
		.fail_first = -1,
	};
	const char *name = "two executors, four pieces";
	struct piece_run r;

	if (nr_cpus < 3) {
		test__skip();
		return;
	}
	if (pieces_run(&how, &r, name)) {
		pieces_check(&how, &r, name);
		ASSERT_GT(skel->bss->piece_ran, 0, name);
		ASSERT_GE(skel->bss->piece_left, r.thps, name);
	}
	/* More pieces than a folio has: 32 of 16 pages. And none is left to the scan. */
	name = "the finest cut";
	how.nr = 1000;
	how.here = 0;
	how.key = 63;
	if (pieces_run(&how, &r, name)) {
		pieces_check(&how, &r, name);
		ASSERT_GT(skel->bss->piece_ran, 0, name);
	}
	/* A folio that waited in "prepare" for its batch is cut in its continuation. */
	name = "cut after prepare_all";
	how.map = skel->maps.reclaim_ext_batch_cut;
	how.spin = true;
	how.nr = 4;
	how.here = 1;
	skel->bss->batch_k = 4;
	if (pieces_run(&how, &r, name)) {
		pieces_check(&how, &r, name);
		ASSERT_GE(skel->bss->batch_resumed, r.thps, name);
		ASSERT_GE(ext_stats()->resumed, r.thps, name);
	}
	/* A large folio below the size of a THP: 64 pages, which are four pieces of 16. */
	name = "folios of 256 kB";
	how = (struct piece_how){
		.map = skel->maps.reclaim_ext_cut, .size = 4 * MB, .huge = true, .folio_kb = 256,
		.zswap = true, .nr = 1000, .here = 1, .execs = 2, .mode = PIECE_RUN,
		.fail_first = -1,
	};
	if (pieces_run(&how, &r, name)) {
		pieces_check(&how, &r, name);
		ASSERT_EQ(r.thps, how.size / (256 * 1024), name);
		ASSERT_EQ(skel->bss->max_nr, 256 * 1024 / page_size, name);
		ASSERT_EQ(piece_stats()->pieces, r.thps * 4, name);
		ASSERT_GT(skel->bss->piece_ran, 0, name);
	}
}

/* Nobody takes the pieces: the join of the folio takes every one back and stores it. */
static void test_pieces_join(void)
{
	struct piece_how how = {
		.map = skel->maps.reclaim_ext_cut, .size = PIECES_SIZE, .huge = true,
		.zswap = true, .nr = 8, .here = 0, .key = 1, .execs = 0, .mode = PIECE_RUN,
		.fail_first = -1,
	};
	typeof(*piece_stats()) *ps = &skel->bss->pst;
	const char *name = "no executor";
	struct piece_run r;

	if (pieces_run(&how, &r, name)) {
		pieces_check(&how, &r, name);
		ASSERT_EQ(ps->enqueued, ps->pieces, name);
		ASSERT_EQ(ps->taken_back, ps->enqueued, name);
		ASSERT_EQ(skel->bss->piece_dequeued, 0, name);
		/* No code of the program runs for a piece that the join takes back. */
		ASSERT_EQ(skel->bss->piece_destroyed, 0, name);
	}
	if (nr_cpus < 2)
		return;
	name = "an executor without a round";
	how.execs = 1;
	how.mode = PIECE_NO_ROUND;
	if (pieces_run(&how, &r, name)) {
		pieces_check(&how, &r, name);
		ASSERT_EQ(ps->taken_back, ps->pieces, name);
	}
	/* The queue declines, and piece() leaves the piece to the scanning task. */
	name = "a key out of range";
	how.mode = PIECE_RUN;
	how.key = BPF_RECLAIM_KEYS;
	if (pieces_run(&how, &r, name)) {
		pieces_check(&how, &r, name);
		ASSERT_EQ(ps->enqueued, 0, name);
		ASSERT_EQ(skel->bss->piece_declined, ps->pieces, name);
	}
}

/* An executor gives every piece back: the scanning task stores it. */
static void test_pieces_drop(void)
{
	struct piece_how how = {
		.map = skel->maps.reclaim_ext_cut, .size = PIECES_SIZE, .huge = true,
		.zswap = true, .nr = 4, .here = 1, .key = 2, .execs = 1, .mode = PIECE_DROP,
		.fail_first = -1,
	};
	typeof(*piece_stats()) *ps = &skel->bss->pst;
	const char *name = "an executor that drops";
	struct piece_run r;

	if (nr_cpus < 3) {
		test__skip();
		return;
	}
	if (pieces_run(&how, &r, name)) {
		pieces_check(&how, &r, name);
		ASSERT_EQ(ps->run, 0, name);
	}
	name = "a continuation that leaves";
	how.mode = PIECE_LEAVE;
	if (pieces_run(&how, &r, name)) {
		pieces_check(&how, &r, name);
		ASSERT_EQ(ps->run, 0, name);
		ASSERT_EQ(skel->bss->piece_destroyed, 0, name);
	}
	/*
	 * The executor calls the destroy function of the frame in place of the continuation.
	 * It is the only one that runs it: the kernel runs none for a piece that it takes back.
	 */
	name = "an executor that destroys";
	how.mode = PIECE_DESTROY;
	if (pieces_run(&how, &r, name)) {
		pieces_check(&how, &r, name);
		ASSERT_EQ(ps->run, 0, name);
		ASSERT_GT(skel->bss->piece_destroyed, 0, name);
		ASSERT_EQ(skel->bss->piece_destroyed, skel->bss->piece_dequeued, name);
	}
}

/*
 * The lease of a piece runs from the join of its folio, and the keeper has no timer for it.
 * The scanning task is held up for 11 s in piece() of the last piece of one folio, before the
 * join. With no executor the pieces wait that long in the queue, past the 10 s that the folio
 * keeps its lock, and nothing takes them back before the join does. With an executor, and
 * 30 ms before the join of each of two folios, some are stored meanwhile.
 */
static void test_pieces_lease(void)
{
	struct piece_how how = {
		.map = skel->maps.reclaim_ext_cut, .size = THP_SIZE, .huge = true,
		.zswap = true, .nr = 4, .here = 0, .key = 3, .execs = 0, .mode = PIECE_RUN,
		.stall_ns = 11000ULL * 1000 * 1000, .fail_first = -1,
	};
	typeof(*piece_stats()) *ps = &skel->bss->pst;
	const char *name = "no executor for 11 s";
	struct piece_run r;

	if (pieces_run(&how, &r, name)) {
		pieces_check(&how, &r, name);
		ASSERT_EQ(ps->taken_back, ps->pieces, name);
		ASSERT_EQ(ext_stats()->expired, 0, name);
		ASSERT_GE(r.secs, 11.0 * r.thps, name);
	}
	if (nr_cpus < 3)
		return;
	name = "an executor, and 30 ms before the join";
	how.size = 2 * THP_SIZE;
	how.stall_ns = 30 * 1000 * 1000;
	how.execs = 1;
	if (pieces_run(&how, &r, name)) {
		pieces_check(&how, &r, name);
		ASSERT_GE(ps->run, r.thps, name);
	}
}

/*
 * A folio that the kernel does not cut passes whole: bpf_reclaim_write_cut() writes it as
 * bpf_reclaim_write() does. That is a folio with fewer than two pieces of 16 pages, a cut
 * into fewer than two pieces, an extension without piece(), and a kernel with zswap off.
 * And a folio whose write ends before its store has no pieces either: a folio of zeros, and
 * one that zswap refuses.
 */
static void pieces_whole_one(const struct piece_how *how, bool zswap, const char *name)
{
	typeof(*piece_stats()) *ps;
	struct piece_run r;

	if (!pieces_run(how, &r, name))
		return;
	ps = piece_stats();
	pieces_say(name, &r);
	ASSERT_GT(skel->bss->prepared, 0, name);
	if (how->huge)
		ASSERT_GE(skel->bss->large, r.thps, name);
	ASSERT_EQ(skel->bss->cut_calls, skel->bss->prepared, name);
	ASSERT_EQ(ps->cuts + ps->whole + ps->pieces, 0, name);
	ASSERT_EQ(ext_stats()->written, skel->bss->cut_calls, name);
	if (zswap) {
		ASSERT_GE(r.d.v[S_ZSWPOUT] + r.d.v[S_SWPOUT_ZERO],
			  how->huge ? r.thps * THP_SIZE / page_size : skel->bss->prepared, name);
		ASSERT_EQ(r.d.v[S_PSWPOUT], 0, name);
	} else {
		/* The swap device takes a folio as one write. */
		ASSERT_EQ(r.d.v[S_THP_SWPOUT], r.thps, name);
		ASSERT_EQ(r.d.v[S_ZSWPOUT], 0, name);
	}
	ASSERT_TRUE(r.intact, name);
}

static void test_pieces_whole(void)
{
	struct piece_how how = {
		.map = skel->maps.reclaim_ext_cut, .size = 8 * MB, .huge = false,
		.zswap = true, .nr = 4, .execs = 0, .mode = PIECE_RUN, .fail_first = -1,
	};
	const char *name = "a THP of zeros";
	typeof(*piece_stats()) *ps;
	struct piece_run r;
	bool ran;

	pieces_whole_one(&how, true, "small folios");
	how.size = 2 * THP_SIZE;
	how.huge = true;
	how.nr = 1;
	pieces_whole_one(&how, true, "a THP, one piece");
	how.nr = 4;
	how.map = skel->maps.reclaim_ext_cut_no_piece;
	pieces_whole_one(&how, true, "a THP, no piece()");
	how.map = skel->maps.reclaim_ext_cut;
	how.zswap = false;
	pieces_whole_one(&how, false, "a THP, zswap off");
	/*
	 * A folio of zeros needs no store: its write ends before the kernel cuts, and the
	 * kfunc says what the write did.
	 */
	how.zswap = true;
	child_zero = true;
	ran = pieces_run(&how, &r, name);
	child_zero = false;
	if (!ran)
		return;
	ps = piece_stats();
	pieces_say(name, &r);
	ASSERT_GE(skel->bss->large, r.thps, name);
	ASSERT_EQ(ps->whole, r.thps, name);
	ASSERT_EQ(ps->cuts + ps->pieces, 0, name);
	ASSERT_EQ(skel->bss->cut_calls, skel->bss->prepared, name);
	ASSERT_EQ(ext_stats()->written, skel->bss->cut_calls, name);
	ASSERT_GE(skel->bss->cut_outcome[BPF_RECLAIM_STORED], r.thps, name);
	ASSERT_GE(r.d.v[S_SWPOUT_ZERO], r.thps * THP_SIZE / page_size, name);
	ASSERT_LT(r.d.v[S_ZSWPOUT], THP_SIZE / page_size, name);
	ASSERT_EQ(r.d.v[S_PSWPOUT], 0, name);
	ASSERT_TRUE(r.intact, name);
	/*
	 * zswap refuses the folio where its store begins: the memcg may keep nothing there.
	 * The kernel has not cut yet, and the folio goes to the swap device whole.
	 */
	name = "a THP that zswap refuses";
	if (!ASSERT_OK(cg_write("memory.zswap.max", "0"), "memory.zswap.max"))
		return;
	ran = pieces_run(&how, &r, name);
	cg_write("memory.zswap.max", "max");
	if (!ran)
		return;
	ps = piece_stats();
	pieces_say(name, &r);
	ASSERT_GE(skel->bss->large, r.thps, name);
	ASSERT_EQ(ps->whole, r.thps, name);
	ASSERT_EQ(ps->cuts + ps->pieces, 0, name);
	ASSERT_EQ(skel->bss->cut_calls, skel->bss->prepared, name);
	ASSERT_EQ(ext_stats()->written, skel->bss->cut_calls, name);
	/* The device has it: written, or clean already if the device writes at once. */
	ASSERT_EQ(skel->bss->cut_outcome[BPF_RECLAIM_NOT_WRITTEN] +
		  skel->bss->cut_outcome[BPF_RECLAIM_REFUSED], 0, name);
	ASSERT_EQ(r.d.v[S_ZSWPOUT], 0, name);
	ASSERT_EQ(r.d.v[S_THP_SWPOUT], r.thps, name);
	ASSERT_GE(r.d.v[S_PSWPOUT], r.thps * THP_SIZE / page_size, name);
	ASSERT_TRUE(r.intact, name);
}

/*
 * The store of one piece of each folio fails. zswap takes every page of a folio or none: the
 * join undoes what the other pieces stored, and the folio goes to the swap device whole. The
 * child reads back what it wrote, so no page of it comes from an entry that zswap kept.
 */
static void test_pieces_fail(void)
{
	struct piece_how how = {
		.map = skel->maps.reclaim_ext_cut, .size = PIECES_SIZE, .huge = true,
		.zswap = true, .nr = 4, .here = 1, .key = 4, .execs = 1, .mode = PIECE_RUN,
		/* The second piece of four, which an executor has or the scan takes back. */
		.fail_first = THP_SIZE / page_size / 4,
	};
	typeof(*piece_stats()) *ps;
	const char *name = "a piece that fails";
	struct piece_run r;

	if (nr_cpus < 3) {
		test__skip();
		return;
	}
	if (!pieces_run(&how, &r, name))
		return;
	ps = piece_stats();
	pieces_say(name, &r);
	ASSERT_EQ(ps->cuts, r.thps, name);
	ASSERT_EQ(ps->failed, r.thps, name);
	ASSERT_EQ(skel->bss->fail_pieces, r.thps, name);
	ASSERT_EQ(skel->bss->piece_dequeued + ps->taken_back, ps->enqueued, name);
	ASSERT_EQ(ps->expired, 0, name);
	/* No THP is in zswap: at most the few small folios of the child are. */
	ASSERT_LT(r.d.v[S_ZSWPOUT], THP_SIZE / page_size, name);
	ASSERT_EQ(r.d.v[S_THP_SWPOUT], r.thps, name);
	ASSERT_GE(r.d.v[S_PSWPOUT], r.thps * THP_SIZE / page_size, name);
	ASSERT_EQ(skel->bss->cut_outcome[BPF_RECLAIM_NOT_WRITTEN] +
		  skel->bss->cut_outcome[BPF_RECLAIM_REFUSED], 0, name);
	ASSERT_TRUE(r.intact, name);
}

/*
 * A child at the limit of its memcg reclaims as it charges. The child is the scanning task,
 * in a page fault, and it cuts its own folios, of which the executors store pieces. It
 * takes 16 THPs under a limit of 8. Its memory compresses, so that what zswap keeps for the
 * memcg does not fill the limit.
 */
static void test_pieces_direct(void)
{
	struct piece_how how = {
		.map = skel->maps.reclaim_ext_cut, .size = 16 * THP_SIZE, .huge = true,
		.zswap = true, .nr = 4, .here = 1, .key = 5, .execs = 2, .mode = PIECE_RUN,
		.fail_first = -1, .limit = 8 * THP_SIZE,
	};
	const char *name = "a child at memory.max";
	typeof(*piece_stats()) *ps;
	struct piece_run r;
	bool ran;

	if (nr_cpus < 3) {
		test__skip();
		return;
	}
	/* The child has the CPU of the test, which waits for it. The executors have the next. */
	child_cpu = 0;
	child_soft = true;
	ran = pieces_run(&how, &r, name);
	child_soft = false;
	child_cpu = 1;
	if (!ran)
		return;
	ps = piece_stats();
	pieces_say(name, &r);
	ASSERT_GT(skel->bss->why[BPF_RECLAIM_MEMCG], 0, name);
	ASSERT_EQ(skel->bss->why[BPF_RECLAIM_PROACTIVE], 0, name);
	/* Half of the child had to go before it had filled its memory. */
	ASSERT_GE(swapped(&r.d), how.limit / page_size, name);
	ASSERT_GE(ps->cuts, how.limit / THP_SIZE / 2, name);
	ASSERT_EQ(ps->pieces, ps->cuts * how.nr, name);
	ASSERT_EQ(skel->bss->piece_bad, 0, name);
	ASSERT_GT(ps->run, 0, name);
	ASSERT_EQ(skel->bss->piece_dequeued + ps->taken_back, ps->enqueued, name);
	ASSERT_EQ(ps->expired, 0, name);
	ASSERT_EQ(ps->failed, 0, name);
	ASSERT_TRUE(r.intact, name);
}

/*
 * No record is free. The extension asks for one record, and two tasks reclaim at once. One
 * of them cuts a folio and is held up in piece() for 20 ms, with the record. The folio that
 * the other writes meanwhile finds no record, and is written whole.
 */
static void test_pieces_record(void)
{
	struct piece_how how = {
		.map = skel->maps.reclaim_ext_cut_one, .size = PIECES_SIZE, .huge = true,
		.zswap = true, .nr = 4, .here = 0, .key = 6, .execs = 0, .mode = PIECE_RUN,
		.stall_ns = 20 * 1000 * 1000, .fail_first = -1, .pair = true,
	};
	const char *name = "one record, two tasks";
	typeof(*piece_stats()) *ps;
	struct piece_run r;

	if (nr_cpus < 2) {
		test__skip();
		return;
	}
	if (!pieces_run(&how, &r, name))
		return;
	ps = piece_stats();
	pieces_say(name, &r);
	ASSERT_GE(skel->bss->large, r.thps, name);
	ASSERT_GT(ps->cuts, 0, name);
	/* A THP that is not cut here found no record: nothing else keeps one whole. */
	ASSERT_LT(ps->cuts, r.thps, name);
	ASSERT_EQ(ps->whole, 0, name);
	ASSERT_EQ(skel->bss->cut_calls, skel->bss->prepared, name);
	ASSERT_EQ(ps->pieces, ps->cuts * how.nr, name);
	ASSERT_EQ(skel->bss->piece_bad, 0, name);
	ASSERT_EQ(ps->taken_back, ps->pieces, name);
	ASSERT_EQ(ps->failed, 0, name);
	ASSERT_EQ(ext_stats()->written, skel->bss->cut_calls, name);
	ASSERT_GE(r.d.v[S_ZSWPOUT], r.thps * r.each, name);
	ASSERT_EQ(r.d.v[S_PSWPOUT], 0, name);
	ASSERT_TRUE(r.intact, name);
}

#define MAX_PIECE_ROUNDS 31

static int cmp_secs(const void *a, const void *b)
{
	double x = *(const double *)a, y = *(const double *)b;

	return x < y ? -1 : x > y;
}

/*
 * What pieces gain: the megabytes of THPs that one task reclaims into zswap for each second,
 * with every folio written whole in the task, and with every folio cut into pieces that
 * executors store beside the task. The executors ask without a rest, so that no wake-up is
 * in the numbers: the extension of the test wakes nobody. The scanning task keeps one piece
 * and takes back what the executors did not get to.
 *
 * By default this runs once on little memory, as a test that the knobs work.
 * RECLAIM_EXT_PIECES=full runs RECLAIM_EXT_ROUNDS rounds on RECLAIM_EXT_MB megabytes, and
 * writes a line for each run to the file RECLAIM_EXT_OUT. It is a measurement on a kernel
 * that was built for one, and a default kernel is not.
 */
static void test_pieces_cost(void)
{
	static const struct {
		const char *arm;
		__u32 nr;
		int execs;
	} arms[] = {
		{ "whole", 0, 0 },
		{ "pieces-0", 8, 0 },
		{ "pieces-1", 8, 1 },
		{ "pieces-2", 8, 2 },
		{ "pieces-4", 8, 4 },
		{ "pieces-6", 16, 6 },
	};
	bool full = getenv("RECLAIM_EXT_PIECES") && !strcmp(getenv("RECLAIM_EXT_PIECES"), "full");
	int rounds = full && getenv("RECLAIM_EXT_ROUNDS") ? atoi(getenv("RECLAIM_EXT_ROUNDS")) : 1;
	size_t mb = full && getenv("RECLAIM_EXT_MB") ? atoi(getenv("RECLAIM_EXT_MB")) : 16;
	FILE *f = full && getenv("RECLAIM_EXT_OUT") ? fopen(getenv("RECLAIM_EXT_OUT"), "w") : NULL;
	static double secs[ARRAY_SIZE(arms)][MAX_PIECE_ROUNDS], mbs[ARRAY_SIZE(arms)];
	typeof(*piece_stats()) *ps;
	struct piece_run r;
	int i, round;

	if (rounds < 1 || rounds > MAX_PIECE_ROUNDS)
		rounds = 1;
	piece_busy = true;
	/* The arms in turn, so that what drifts drifts for all. */
	for (round = 0; round < rounds; round++) {
		for (i = 0; i < ARRAY_SIZE(arms); i++) {
			struct piece_how how = {
				.map = skel->maps.reclaim_ext_cut, .size = mb * MB, .huge = true,
				.exact = true, .zswap = true, .nr = arms[i].nr, .here = 1,
				.execs = arms[i].execs, .mode = PIECE_RUN, .fail_first = -1,
			};

			/* The test has CPU 0, and each executor a CPU of its own. */
			if (arms[i].execs > nr_cpus - 1)
				continue;
			if (!pieces_run(&how, &r, arms[i].arm))
				goto out;
			ps = piece_stats();
			ASSERT_TRUE(r.intact, arms[i].arm);
			ASSERT_EQ(ps->failed, 0, arms[i].arm);
			/* All of the THPs but the last, if the small folios came first. */
			if (arms[i].nr)
				ASSERT_GE(ps->cuts + 1, r.thps, arms[i].arm);
			else
				ASSERT_EQ(ps->cuts, 0, arms[i].arm);
			mbs[i] = r.d.v[S_ZSWPOUT] * page_size / (double)MB;
			secs[i][round] = r.secs;
			if (f)
				fprintf(f, "%s round %d: %lld thps %.1f MB %.2f ms %.0f MB/s, "
					"pieces %llu left %llu run %llu taken_back %llu, "
					"sleeps %ld\n",
					arms[i].arm, round, r.thps, mbs[i], r.secs * 1e3,
					mbs[i] / r.secs, ps->pieces, skel->bss->piece_left, ps->run,
					ps->taken_back, r.sleeps);
		}
	}
	for (i = 0; i < ARRAY_SIZE(arms); i++) {
		if (arms[i].execs > nr_cpus - 1)
			continue;
		qsort(secs[i], rounds, sizeof(secs[i][0]), cmp_secs);
		fprintf(f ?: stderr, "%s: %d rounds of %.0f MB, median %.2f ms %.0f MB/s, "
			"range %.2f-%.2f ms\n", arms[i].arm, rounds, mbs[i],
			secs[i][rounds / 2] * 1e3, mbs[i] / secs[i][rounds / 2],
			secs[i][0] * 1e3, secs[i][rounds - 1] * 1e3);
	}
out:
	piece_busy = false;
	if (f)
		fclose(f);
}

/*
 * Code that the kernel unwinds, by bpf_throw() and where its stack runs out. list() ends at
 * the first folio of the cgroup, and the landing pad ends that folio at "isolated". The
 * kernel's own loop takes the rest of the list, so the child goes to the swap all the same.
 */
static void unwound(int mode, const char *name)
{
	typeof(*ext_stats()) *st;
	struct stats d;
	int err;

	err = reclaim_child(skel->maps.reclaim_ext, mode, &d);
	ASSERT_TRUE(!err || err == -EAGAIN, name);
	ASSERT_GT(skel->bss->entries, 0, name);
	ASSERT_GT(swapped(&d), CHILD_SIZE / page_size / 2, name);
	st = ext_stats();
	ASSERT_EQ(st->entries, seen(), name);
	ASSERT_EQ(st->staged, seen(), name);
	if (mode == MODE_DIVES)
		ASSERT_GT(skel->bss->frames, skel->bss->entries, "frames");
}

static void test_unwound(void)
{
	unwound(MODE_THROW, "bpf_throw");
	unwound(MODE_DIVES, "stack");
}

/*
 * Batches. The frame of each folio waits in "prepare" of its list, and list_batch() calls
 * bpf_reclaim_prepare_all() every K folios and at the end of the list. That prepares the
 * batch with one flush, resumes each folio that has a write to do at "prepared", and runs
 * the destroy function of each of the others. A thread of the child runs on another CPU, so
 * a batch whose folios were mapped has a flush. The scan takes 32 folios off the LRU at a
 * time, so a batch has 32 at most whatever K says.
 */
static void batched(int k, int mode, const char *name)
{
	__u64 entries, flushes, prepared, resumed, unprepared, took;
	typeof(*ext_stats()) *st;
	struct stats d;
	int err;

	skel->bss->batch_k = k;
	err = reclaim_child_of(skel->maps.reclaim_ext_batch, mode, &d, CHILD_SIZE, true);
	if (mode == MODE_BATCH_KEEP)
		ASSERT_EQ(err, -EAGAIN, name);
	else
		ASSERT_TRUE(!err || err == -EAGAIN, name);
	st = ext_stats();
	entries = skel->bss->entries;
	took = skel->bss->batch_took;
	flushes = st->flushes;
	prepared = st->prepared;
	resumed = st->resumed;
	unprepared = st->unprepared;
	ASSERT_GT(entries, CHILD_SIZE / page_size / 2, name);
	ASSERT_EQ(skel->bss->batch_no_frame, 0, name);
	ASSERT_EQ(st->frames, entries, name);
	ASSERT_EQ(took, entries, name);
	/* bpf_reclaim_prepare_all() resumes each folio that it prepared, in the program. */
	ASSERT_GT(resumed, 0, name);
	ASSERT_EQ(resumed, skel->bss->batch_resumed, name);
	ASSERT_EQ(resumed, prepared, name);
	/* And runs the destroy function of each folio that had no write to do. */
	ASSERT_EQ(skel->bss->batch_destroyed, unprepared, name);
	ASSERT_EQ(st->destroyed, unprepared, name);
	ASSERT_EQ(resumed + unprepared, took, name);
	/* One flush at most for each call, whatever the batch has. */
	ASSERT_LE(flushes, skel->bss->batch_calls, name);
	/*
	 * A batch has K folios, or what the list of the scan has left. A folio that the code
	 * kept at "prepared" is unmapped when the scan comes back to it, and needs no flush.
	 */
	if (mode != MODE_BATCH_KEEP) {
		ASSERT_GT(flushes, 0, name);
		ASSERT_LE(prepared, flushes * k, name);
		ASSERT_LE(flushes * (k < 16 ? k : 16), prepared + flushes * k / 2, name);
	}
	if (mode == MODE_BATCH) {
		/* The kernel wrote each folio that the continuation ended at "prepared". */
		ASSERT_GE(swapped(&d), resumed, name);
		ASSERT_EQ(st->written, 0, name);
	}
	if (mode == MODE_BATCH_WRITE) {
		__u64 *out = skel->bss->outcome;

		ASSERT_EQ(out[0] + out[1] + out[2] + out[3], resumed, name);
		ASSERT_EQ(st->written, resumed, name);
		ASSERT_EQ(st->freed, out[BPF_RECLAIM_STORED], name);
		ASSERT_GE(swapped(&d), out[BPF_RECLAIM_STORED], name);
	}
	if (mode == MODE_BATCH_KEEP) {
		ASSERT_EQ(st->kept, resumed, name);
		ASSERT_LE(swapped(&d), unprepared, name);
	}
	ASSERT_GE(seen(), swapped(&d), name);
	if (env.verbosity > VERBOSE_NONE)
		fprintf(stderr, "%s: %llu entries, %llu took, %llu prepared (%llu for each of %llu "
			"flushes, %llu calls), %llu unprepared, %lld swapped\n", name, entries,
			took, prepared, flushes ? prepared / flushes : 0, flushes,
			skel->bss->batch_calls, unprepared, swapped(&d));
}

/* A batch of 16 with one flush: the kernel writes, the continuation writes, or it keeps. */
static void test_batch(void)
{
	if (nr_cpus < 2) {
		test__skip();
		return;
	}
	batched(16, MODE_BATCH, "batch 16");
	batched(16, MODE_BATCH_WRITE, "batch 16, write");
	batched(16, MODE_BATCH_KEEP, "batch 16, keep");
}

static void test_batch_k(void)
{
	if (nr_cpus < 2) {
		test__skip();
		return;
	}
	batched(1, MODE_BATCH, "batch 1");
	batched(8, MODE_BATCH, "batch 8");
	batched(1024, MODE_BATCH, "batch 1024");
}

/*
 * The child runs on the CPU of the test and nowhere else, so an unmap leaves no flush for
 * another CPU. The batch is prepared and resumed all the same, and no flush is counted.
 */
static void test_batch_no_flush(void)
{
	typeof(*ext_stats()) *st;
	struct stats d;
	int err;

	skel->bss->batch_k = 64;
	child_cpu = 0;
	err = reclaim_child(skel->maps.reclaim_ext_batch, MODE_BATCH_WRITE, &d);
	child_cpu = 1;
	ASSERT_TRUE(!err || err == -EAGAIN, "reclaim");
	st = ext_stats();
	ASSERT_GT(skel->bss->entries, CHILD_SIZE / page_size / 2, "entries");
	ASSERT_EQ(skel->bss->batch_took, skel->bss->entries, "every folio waits");
	ASSERT_GT(st->prepared, CHILD_SIZE / page_size / 2, "prepared");
	ASSERT_EQ(st->flushes, 0, "no flush");
	ASSERT_EQ(st->resumed, st->prepared, "resumed");
	ASSERT_EQ(skel->bss->batch_resumed, st->resumed, "resumed in the program");
	ASSERT_EQ(st->resumed + st->unprepared, skel->bss->batch_took, "resumed or destroyed");
	ASSERT_EQ(st->written, st->resumed, "written by the continuation");
	ASSERT_GE(swapped(&d), skel->bss->outcome[BPF_RECLAIM_STORED], "swapped");
}

/*
 * A folio with no write after bpf_reclaim_prepare_all(). A first pass writes each folio and
 * keeps it, so it is clean in the swap cache. In the second pass the prepare finds nothing
 * to write: the kernel frees the folio, and runs the destroy function at "isolated".
 */
static void test_batch_declined(void)
{
	typeof(*ext_stats()) *st;
	struct bpf_link *link = NULL;
	struct child c;
	int err;

	counts_reset(MODE_WRITE_KEEP);
	if (!child_start(&c, CHILD_SIZE, false))
		goto out;
	link = bpf_map__attach_struct_ops(skel->maps.reclaim_ext_sleeps);
	if (!ASSERT_OK_PTR(link, "attach sleepable"))
		goto out;
	/* MADV_PAGEOUT takes each folio once, and gives it to list() once. */
	if (!ASSERT_TRUE(child_do(&c, CHILD_PAGEOUT), "pageout"))
		goto out;
	bpf_link__destroy(link);
	link = NULL;
	ASSERT_GT(skel->bss->outcome[BPF_RECLAIM_STORED], CHILD_SIZE / page_size / 2,
		  "written and kept");

	counts_reset(MODE_BATCH_WRITE);
	skel->bss->batch_k = 64;
	link = bpf_map__attach_struct_ops(skel->maps.reclaim_ext_batch);
	if (!ASSERT_OK_PTR(link, "attach batch"))
		goto out;
	err = reclaim("64M");
	ASSERT_TRUE(!err || err == -EAGAIN, "reclaim");
	st = ext_stats();
	ASSERT_GT(skel->bss->batch_took, CHILD_SIZE / page_size / 2, "took");
	ASSERT_GT(st->unprepared, CHILD_SIZE / page_size / 2, "no write to do");
	ASSERT_EQ(skel->bss->batch_destroyed, st->unprepared, "the destroy function ran for each");
	ASSERT_EQ(st->destroyed, st->unprepared, "counted");
	ASSERT_EQ(st->resumed, skel->bss->batch_resumed, "resumed");
	ASSERT_EQ(st->resumed + st->unprepared, skel->bss->batch_took, "resumed or destroyed");
	if (env.verbosity > VERBOSE_NONE)
		fprintf(stderr, "batch_declined: %llu took, %llu resumed, %llu unprepared\n",
			skel->bss->batch_took, st->resumed, st->unprepared);
out:
	bpf_link__destroy(link);
	child_stop(&c);
}

/*
 * list() returns with every frame still in "prepare". The kernel runs the destroy function
 * of each at "isolated", prepares nothing for the program, and its own loop takes the
 * folios.
 */
static void test_batch_left(void)
{
	typeof(*ext_stats()) *st;
	struct stats d;
	int err;

	err = reclaim_child(skel->maps.reclaim_ext_batch, MODE_BATCH_LEFT, &d);
	ASSERT_TRUE(!err || err == -EAGAIN, "reclaim");
	st = ext_stats();
	ASSERT_GT(skel->bss->entries, CHILD_SIZE / page_size / 2, "entries");
	ASSERT_EQ(skel->bss->batch_took, skel->bss->entries, "every folio waits");
	ASSERT_EQ(skel->bss->batch_destroyed, skel->bss->batch_took, "destroyed");
	ASSERT_EQ(st->destroyed, skel->bss->batch_took, "counted");
	ASSERT_EQ(skel->bss->batch_resumed + st->resumed, 0, "none resumed");
	ASSERT_EQ(st->prepared + st->unprepared + st->flushes, 0, "none prepared");
	ASSERT_GT(swapped(&d), CHILD_SIZE / page_size / 2, "the kernel's path");
}

/*
 * A frame that no folio hosts cannot wait in "prepare". The kernel drops it: it runs the
 * destroy function when list() has returned, and takes the folio.
 */
static void test_batch_plain(void)
{
	typeof(*ext_stats()) *st;
	struct stats d;
	__u64 entries;
	int err;

	skel->bss->plain_took = skel->bss->plain_resumed = 0;
	skel->bss->plain_destroyed = skel->bss->plain_no_frame = 0;
	err = reclaim_child(skel->maps.reclaim_ext_plain, MODE_NATIVE, &d);
	ASSERT_TRUE(!err || err == -EAGAIN, "reclaim");
	st = ext_stats();
	entries = skel->bss->entries;
	ASSERT_GT(entries, CHILD_SIZE / page_size / 2, "entries");
	ASSERT_EQ(skel->bss->plain_no_frame, 0, "a frame for each");
	ASSERT_EQ(skel->bss->plain_took, entries, "every folio");
	ASSERT_EQ(skel->bss->plain_destroyed, entries, "the destroy function ran for each");
	ASSERT_EQ(st->destroyed, entries, "counted");
	ASSERT_EQ(skel->bss->plain_resumed + st->resumed, 0, "none resumed");
	ASSERT_EQ(st->prepared + st->unprepared, 0, "none prepared");
	ASSERT_GT(swapped(&d), CHILD_SIZE / page_size / 2, "the kernel's path");
}

/*
 * A folio that bpf_reclaim_prepare() declined for is complete when the kfunc returns: the
 * kernel did what stage (a) decided, and nothing holds the folio locked. What list_declined()
 * does with the folio then changes nothing. A second prepare returns false and counts
 * nothing, and an end counts nothing, bpf_reclaim_keep() as bpf_reclaim_finish(). The frame of
 * such a folio cannot wait in "prepare": the kernel destroys it inside the next
 * bpf_reclaim_prepare_all(), which prepares nothing and counts the folio no second time. The
 * first pass of reclaim keeps each folio that the child wrote, so half of the folios that
 * list() gets are declined.
 */
static void declined_one(int how, const char *name)
{
	__u64 prepared, declined, enqueued;
	typeof(*ext_stats()) *st;
	struct stats d;
	int err;

	skel->bss->decline_mode = how;
	skel->bss->decline_again = skel->bss->decline_locked = 0;
	skel->bss->decline_enqueued = skel->bss->decline_resumed = 0;
	skel->bss->decline_destroyed = skel->bss->decline_no_frame = 0;
	err = reclaim_child(skel->maps.reclaim_ext_declined, MODE_NATIVE, &d);
	ASSERT_TRUE(!err || err == -EAGAIN, name);
	st = ext_stats();
	prepared = skel->bss->prepared;
	declined = skel->bss->declined;
	enqueued = skel->bss->decline_enqueued;
	ASSERT_GT(prepared, CHILD_SIZE / page_size / 2, name);
	ASSERT_GT(declined, CHILD_SIZE / page_size / 4, name);
	ASSERT_EQ(prepared + declined, skel->bss->entries, name);
	ASSERT_EQ(st->prepared, prepared, name);
	/* One for each folio: the second prepare is not counted. */
	ASSERT_EQ(st->unprepared, declined, name);
	ASSERT_EQ(skel->bss->decline_again, 0, name);
	ASSERT_EQ(skel->bss->decline_locked, 0, name);
	/* The end of a declined folio counts nothing. The others are staged. */
	ASSERT_EQ(st->kept, 0, name);
	ASSERT_EQ(st->staged, prepared + skel->bss->others, name);
	ASSERT_EQ(st->written + st->freed + st->put_back, 0, name);
	if (how == DECLINE_ENQUEUE) {
		ASSERT_EQ(skel->bss->decline_no_frame, 0, name);
		ASSERT_EQ(enqueued, declined, name);
		ASSERT_EQ(st->frames, enqueued, name);
		/* Each frame is refused, and its destroy function runs once. */
		ASSERT_EQ(st->destroyed, enqueued, name);
		ASSERT_EQ(skel->bss->decline_destroyed, enqueued, name);
		ASSERT_EQ(skel->bss->decline_resumed + st->resumed, 0, name);
	} else {
		ASSERT_EQ(st->frames + st->destroyed + enqueued, 0, name);
	}
	/* The kernel wrote what was prepared. */
	ASSERT_GE(swapped(&d), prepared, name);
	if (env.verbosity > VERBOSE_NONE)
		fprintf(stderr, "%s: %llu entries, %llu prepared %llu declined, %llu destroyed, "
			"%lld swapped\n", name, skel->bss->entries, prepared, declined,
			st->destroyed, swapped(&d));
}

static void test_declined(void)
{
	declined_one(DECLINE_FINISH, "declined, finish");
	declined_one(DECLINE_KEEP, "declined, keep");
	declined_one(DECLINE_ENQUEUE, "declined, prepare_enqueue");
}

/* Mirrors struct scan_args of progs/reclaim_ext.c. */
struct scan_args {
	__u64 nr_pages;
	__u32 list;
	int swappiness;
};

/*
 * A request to reclaim, which a program makes and runs in the calling task. The scan of the
 * request takes lists of @list folios off the LRU, where the kernel takes 32, so a batch can
 * have that many. The request counts for itself what the extension counts for all scans,
 * and nothing else scans here.
 */
static void scan_one(__u32 list, int k, const char *name)
{
	struct scan_args args = { .nr_pages = CHILD_SIZE / page_size, .list = list, .swappiness = -1 };
	typeof(skel->bss->req) *req = &skel->bss->req;
	typeof(*ext_stats()) *st;
	struct bpf_link *link = NULL;
	struct stats before, d;
	__u64 per_flush;
	struct child c;
	int i;

	counts_reset(MODE_BATCH);
	skel->bss->batch_k = k;
	if (!child_start(&c, CHILD_SIZE, false) || !child_do(&c, CHILD_SPIN))
		goto out;
	link = bpf_map__attach_struct_ops(skel->maps.reclaim_ext_batch);
	if (!ASSERT_OK_PTR(link, "attach"))
		goto out;
	stats_read(&before);
	/* A request is one pass, which may stop short. */
	for (i = 0; i < 4 && args.nr_pages > 64; i++) {
		if (!ASSERT_EQ(run_prog(skel->progs.scan, &args, sizeof(args)), 0, name))
			goto out;
		args.nr_pages -= args.nr_pages < skel->bss->scan_reclaimed ?
				 args.nr_pages : skel->bss->scan_reclaimed;
		if (i)
			continue;
		/* The first request scanned alone since the attach. */
		st = ext_stats();
		ASSERT_GT(req->entries, 0, name);
		ASSERT_EQ(req->entries, st->entries, name);
		ASSERT_EQ(req->scanned, st->scanned, name);
		ASSERT_EQ(req->prepared, st->prepared, name);
		ASSERT_EQ(req->flushes, st->flushes, name);
		ASSERT_EQ(req->resumed, st->resumed, name);
		ASSERT_GE(req->scanned, req->entries, name);
		ASSERT_GT(skel->bss->scan_reclaimed, 0, name);
	}
	stats_delta(&d, &before);
	st = ext_stats();
	per_flush = st->flushes ? st->prepared / st->flushes : 0;
	ASSERT_GT(skel->bss->entries, CHILD_SIZE / page_size / 2, name);
	ASSERT_GT(d.v[S_PGSTEAL], CHILD_SIZE / page_size / 2, name);
	/* A batch has what the list has, up to k. */
	/* The list of the LRU has 32 folios, or 64 with MGLRU. */
	if (!list)
		ASSERT_LE(per_flush, 64, name);
	else
		ASSERT_GE(per_flush, (list < k ? list : k) / 2, name);
	ASSERT_LE(per_flush, k, name);
	if (env.verbosity > VERBOSE_NONE)
		fprintf(stderr, "%s: %llu scanned, %llu entries, %llu prepared, %llu flushes (%llu "
			"for each), %llu unprepared, %lld stolen\n", name, st->scanned, st->entries,
			st->prepared, st->flushes, per_flush, st->unprepared, d.v[S_PGSTEAL]);
out:
	bpf_link__destroy(link);
	child_stop(&c);
}

static void test_scan(void)
{
	if (nr_cpus < 2) {
		test__skip();
		return;
	}
	scan_one(0, 1024, "scan, the list of the LRU");
	scan_one(256, 1024, "scan, lists of 256");
	scan_one(1024, 512, "scan, lists of 1024, batches of 512");
	scan_one(512, 64, "scan, lists of 512, batches of 64");
}

/*
 * A request ends where it has reclaimed what it asked for, and its scan takes no list behind
 * that: with the lists of the LRU, which have 32 folios or 64 with MGLRU, with lists of a
 * size of its own, for fewer pages than a list of the LRU has, and with no extension
 * attached. The memory of the child has no large folio, which could take a scan above.
 */
static void exact_one(__u64 nr_pages, __u32 list, bool attach, const char *name)
{
	struct scan_args args = { .nr_pages = nr_pages, .list = list, .swappiness = -1 };
	struct bpf_link *link = NULL;
	struct child c;

	counts_reset(MODE_NATIVE);
	if (!child_start(&c, CHILD_SIZE, false))
		goto out;
	if (attach) {
		link = bpf_map__attach_struct_ops(skel->maps.reclaim_ext);
		if (!ASSERT_OK_PTR(link, "attach"))
			goto out;
	}
	if (!ASSERT_EQ(run_prog(skel->progs.scan, &args, sizeof(args)), 0, name))
		goto out;
	ASSERT_EQ(skel->bss->scan_reclaimed, nr_pages, name);
	if (env.verbosity > VERBOSE_NONE)
		fprintf(stderr, "%s: %llu pages asked, %llu reclaimed\n", name,
			(unsigned long long)nr_pages, skel->bss->scan_reclaimed);
out:
	bpf_link__destroy(link);
	child_stop(&c);
}

static void test_scan_exact(void)
{
	exact_one(1100, 0, true, "scan_exact, the list of the LRU");
	exact_one(1100, 1024, true, "scan_exact, lists of 1024");
	exact_one(10, 0, true, "scan_exact, fewer pages than a list");
	exact_one(1100, 256, false, "scan_exact, no extension");
}

/*
 * Executors: threads of the test that run exec_run() in a loop, each on a CPU of its own
 * next to the CPU of the test. A round takes what the queue has, and the thread rests for a
 * moment when it had nothing.
 */
#define EXEC_MAX 4
static pthread_t exec_threads[EXEC_MAX];
static int exec_nr;
static bool exec_stop;
static __u64 exec_rounds, exec_failed;
/* For a measurement: the executors are on the last CPUs, and ask again without a rest. */
static bool exec_busy;
/* The join of the scan waits for the executors, BPF_RECLAIM_OPS_F_WAIT. */
static bool exec_wait;

static void *executor(void *arg)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts);
	int fd = bpf_program__fd(skel->progs.exec_run);

	pin(exec_busy ? nr_cpus - 1 - (long)arg : 1 + (long)arg);
	while (!exec_stop) {
		if (bpf_prog_test_run_opts(fd, &opts) || (int)opts.retval < 0)
			__sync_fetch_and_add(&exec_failed, 1);
		else if (opts.retval)
			__sync_fetch_and_add(&exec_rounds, 1);
		else if (!exec_busy)
			usleep(50);
	}
	return NULL;
}

static bool executors_start(int nr, int mode)
{
	long i;

	skel->bss->exec_mode = mode;
	exec_stop = false;
	exec_rounds = exec_failed = 0;
	for (i = 0; i < nr; i++) {
		if (!ASSERT_OK(pthread_create(&exec_threads[i], NULL, executor, (void *)i),
			       "pthread_create"))
			break;
		exec_nr++;
	}
	return exec_nr == nr;
}

static void executors_stop(void)
{
	exec_stop = true;
	while (exec_nr)
		pthread_join(exec_threads[--exec_nr], NULL);
}

/*
 * Reclaim a child through list_exec() with @nr executors that do @mode, and with the key
 * @key. Each folio that was prepared has gone to the swap, whoever wrote it: an executor, or
 * the scan for a folio that it took back at its join, that came back from the queue after
 * 10 s, that an executor dropped, or that the queue declined. With exec_join the scan ends
 * at its join each folio that an executor wrote.
 */
static void exec_one(int nr, int mode, __u32 key, const char *name)
{
	__u64 *out = skel->bss->exec_outcome;
	typeof(*ext_stats()) *st;
	__u64 enqueued, back;
	struct stats d;
	int err;

	skel->bss->batch_k = 64;
	skel->bss->exec_key = key;
	if (!executors_start(nr, mode))
		goto out;
	err = reclaim_child_of(exec_wait ? skel->maps.reclaim_ext_exec_wait : skel->maps.reclaim_ext_exec,
			       MODE_NATIVE, &d, CHILD_SIZE, true);
	ASSERT_TRUE(!err || err == -EAGAIN, name);
	executors_stop();
	st = ext_stats();
	enqueued = skel->bss->exec_enqueued;
	back = st->dequeued + st->taken_back + st->expired;
	ASSERT_GT(skel->bss->entries, CHILD_SIZE / page_size / 2, name);
	ASSERT_EQ(exec_failed, 0, name);
	ASSERT_EQ(st->enqueued, enqueued, name);
	ASSERT_EQ(st->enqueue_declined, skel->bss->exec_declined, name);
	ASSERT_EQ(enqueued + skel->bss->exec_declined, st->resumed, name);
	/* Every folio that went into the queue came out of it one way. */
	ASSERT_EQ(back, enqueued, name);
	ASSERT_EQ(skel->bss->exec_ran + skel->bss->exec_dropped, st->dequeued, name);
	ASSERT_EQ(st->dropped, skel->bss->exec_dropped, name);
	ASSERT_EQ(skel->bss->exec_no_round, 0, name);
	/*
	 * The kernel ran the destroy function of every folio that it took back: one that had
	 * no write to do after its prepare, that the scan took back at its join, that came back
	 * after 10 s, and that an executor dropped. Every folio ran its continuation or that,
	 * once.
	 */
	ASSERT_EQ(skel->bss->exec_destroyed,
		  st->unprepared + st->taken_back + st->expired + st->dropped, name);
	ASSERT_EQ(st->destroyed, skel->bss->exec_destroyed, name);
	/* The executor ends a folio that it wrote, or leaves it to the join of the scan. */
	ASSERT_EQ(st->joined, skel->bss->exec_joined, name);
	ASSERT_EQ(skel->bss->exec_joined, skel->bss->exec_join ? skel->bss->exec_ran : 0, name);
	ASSERT_EQ(skel->bss->exec_finished + skel->bss->exec_joined, skel->bss->exec_ran, name);
	/*
	 * Whoever wrote the folio ends it at "written", and frees it there. With exec_activate
	 * the executor or the join activates each folio that an executor wrote.
	 */
	ASSERT_EQ(st->written, skel->bss->exec_ran + skel->bss->exec_declined, name);
	if (skel->bss->exec_activate) {
		ASSERT_EQ(st->kept, skel->bss->exec_ran, name);
		ASSERT_LE(st->freed, out[BPF_RECLAIM_STORED], name);
	} else {
		ASSERT_EQ(st->freed, out[BPF_RECLAIM_STORED], name);
	}
	/* The kernel wrote the folios that the code of the extension did not get to write. */
	ASSERT_GE(swapped(&d), out[BPF_RECLAIM_STORED] + out[BPF_RECLAIM_WRITTEN], name);
	ASSERT_LE(swapped(&d), seen(), name);
	switch (mode) {
	case EXEC_RUN:
		if (nr && key < BPF_RECLAIM_KEYS)
			ASSERT_GT(skel->bss->exec_ran, 0, name);
		else
			ASSERT_EQ(st->dequeued, 0, name);
		break;
	case EXEC_DROP:
		ASSERT_EQ(skel->bss->exec_ran, 0, name);
		ASSERT_GT(st->dropped, 0, name);
		break;
	case EXEC_NO_ROUND:
		ASSERT_EQ(st->dequeued, 0, name);
		break;
	}
	if (key >= BPF_RECLAIM_KEYS)
		ASSERT_EQ(enqueued, 0, name);
	if (env.verbosity > VERBOSE_NONE)
		fprintf(stderr, "%s: %llu entries, %llu enqueued %llu declined, %llu dequeued "
			"(%llu ran %llu dropped), %llu taken back, %llu expired, %llu destroyed, "
			"%llu joined, %llu rounds, %lld swapped\n", name, skel->bss->entries,
			enqueued, skel->bss->exec_declined, st->dequeued, skel->bss->exec_ran,
			skel->bss->exec_dropped, st->taken_back, st->expired,
			skel->bss->exec_destroyed, skel->bss->exec_joined, exec_rounds,
			swapped(&d));
out:
	executors_stop();
}

/* Executors write, and the scan takes back what they did not get to. */
static void test_exec(void)
{
	if (nr_cpus < 3) {
		test__skip();
		return;
	}
	exec_one(1, EXEC_RUN, 0, "one executor");
	exec_one(2, EXEC_RUN, 63, "two executors");
}

/*
 * finish in an executor: the executor writes the folio and ends it at "written", which frees
 * it there. The scan neither writes nor joins it.
 */
static void test_exec_finish(void)
{
	typeof(*ext_stats()) *st;

	if (nr_cpus < 3) {
		test__skip();
		return;
	}
	exec_one(1, EXEC_RUN, 4, "finish in an executor");
	st = ext_stats();
	ASSERT_GT(skel->bss->exec_ran, 0, "ran");
	ASSERT_EQ(skel->bss->exec_finished, skel->bss->exec_ran, "finished in the executor");
	ASSERT_EQ(st->joined, 0, "none joined");
	ASSERT_GT(st->freed, 0, "freed");
}

/*
 * The executor writes the folio and suspends it into "finish". The scan resumes each one at
 * its join, at "written", where the continuation ends it.
 */
static void test_exec_join(void)
{
	typeof(*ext_stats()) *st;

	if (nr_cpus < 3) {
		test__skip();
		return;
	}
	skel->bss->exec_join = true;
	exec_one(1, EXEC_RUN, 6, "the scan ends at its join");
	skel->bss->exec_join = false;
	st = ext_stats();
	ASSERT_GT(skel->bss->exec_ran, 0, "ran");
	ASSERT_EQ(skel->bss->exec_joined, skel->bss->exec_ran, "joined");
	ASSERT_EQ(st->joined, skel->bss->exec_joined, "counted");
	ASSERT_EQ(skel->bss->exec_finished, 0, "none ended in the executor");
}

/* No executor serves the key: the scan gets every folio back and writes it. */
static void test_exec_none(void)
{
	if (nr_cpus < 2) {
		test__skip();
		return;
	}
	exec_one(0, EXEC_RUN, 1, "no executor");
	exec_one(1, EXEC_NO_ROUND, 1, "an executor without a round");
	exec_one(1, EXEC_RUN, BPF_RECLAIM_KEYS, "a key out of range");
}

/*
 * A folio waits in the queue for 10 s at most. The scanning task is held up for 11 s
 * after it gave its first folio away, and no executor comes: the keeper gives the folios
 * back to the scan, and the queue declines the next ones.
 */
static void test_exec_lease(void)
{
	typeof(*ext_stats()) *st;

	if (nr_cpus < 2) {
		test__skip();
		return;
	}
	skel->bss->exec_stall_ns = 11000ULL * 1000 * 1000;
	exec_one(0, EXEC_RUN, 3, "no executor for 11 s");
	st = ext_stats();
	ASSERT_GT(st->expired, 0, "expired");
	ASSERT_GT(st->enqueue_declined, 0, "declined after");
	ASSERT_EQ(skel->bss->exec_stall_ns, 0, "stalled");
}

/*
 * The join waits for the executors, BPF_RECLAIM_OPS_F_WAIT: the scan takes back no folio
 * while an executor runs, and the executor writes every folio that went into the queue.
 */
static void test_exec_wait(void)
{
	typeof(*ext_stats()) *st;

	if (nr_cpus < 3) {
		test__skip();
		return;
	}
	exec_wait = true;
	exec_one(1, EXEC_RUN, 8, "the join waits");
	exec_wait = false;
	st = ext_stats();
	ASSERT_GT(st->enqueued, 0, "enqueued");
	ASSERT_EQ(st->taken_back, 0, "none taken back");
	ASSERT_EQ(st->expired, 0, "none expired");
	ASSERT_EQ(skel->bss->exec_ran, st->enqueued, "the executor wrote each");
}

/*
 * The join waits, and no executor serves the key: the folios come back after the lease of
 * the queue, 10 s, and the scan writes them then. It takes none back, and the key declines
 * the next ones.
 */
static void test_exec_wait_lease(void)
{
	typeof(*ext_stats()) *st;
	__u64 start;

	if (nr_cpus < 2) {
		test__skip();
		return;
	}
	exec_wait = true;
	start = now_ns();
	exec_one(0, EXEC_RUN, 9, "the join waits for no executor");
	start = now_ns() - start;
	exec_wait = false;
	st = ext_stats();
	ASSERT_GT(st->expired, 0, "expired");
	ASSERT_EQ(st->taken_back, 0, "none taken back");
	ASSERT_GT(st->enqueue_declined, 0, "declined after");
	ASSERT_GE(start, 10000ULL * 1000 * 1000, "waited for the lease");
}

/* An executor gives every continuation back: the scan writes the folios. */
static void test_exec_drop(void)
{
	if (nr_cpus < 3) {
		test__skip();
		return;
	}
	exec_one(1, EXEC_DROP, 2, "an executor that drops");
}

static void *exec_detach_scan(void *arg)
{
	pin(1);
	reclaim("64M");
	return NULL;
}

/*
 * A detach while a scan has folios in the queue "exec". The scanning task is held up in
 * list() for 10 ms after it gave its first folio away, no executor comes, and the test
 * detaches then. The detach waits for the scan. Its join takes the folios back and runs
 * their destroy functions, so the close finds the queue empty: every folio that went in
 * came out, and ran its destroy function. The scan goes the kernel's way from there on.
 */
static void test_exec_detach(void)
{
	__u64 half = CHILD_SIZE / page_size / 2, prepared = 0, enqueued = 0;
	typeof(*ext_stats()) *st;
	struct bpf_link *link;
	pthread_t thread;
	struct child c;
	int i, try;

	if (nr_cpus < 2) {
		test__skip();
		return;
	}
	/* A test that was held up itself detaches after the scan, and tries again. */
	for (try = 0; try < 4; try++) {
		counts_reset(MODE_NATIVE);
		skel->bss->batch_k = 64;
		skel->bss->exec_key = 5;
		skel->bss->exec_stall_ns = 10 * 1000 * 1000;
		if (!child_start(&c, CHILD_SIZE, false))
			break;
		link = bpf_map__attach_struct_ops(skel->maps.reclaim_ext_exec);
		if (!ASSERT_OK_PTR(link, "attach")) {
			child_stop(&c);
			break;
		}
		if (!ASSERT_OK(pthread_create(&thread, NULL, exec_detach_scan, NULL),
			       "pthread_create")) {
			bpf_link__destroy(link);
			child_stop(&c);
			break;
		}
		for (i = 0; i < 50000 && !skel->bss->exec_enqueued; i++)
			usleep(100);
		bpf_link__destroy(link);
		/* The detach has returned, so the counters of the extension are final. */
		st = ext_stats();
		prepared = st->prepared;
		enqueued = skel->bss->exec_enqueued;
		ASSERT_EQ(st->enqueued, enqueued, "enqueued");
		ASSERT_EQ(st->dequeued, 0, "no executor");
		ASSERT_EQ(st->taken_back + st->expired, enqueued, "every folio came out");
		ASSERT_EQ(skel->bss->exec_destroyed, st->unprepared + st->taken_back + st->expired,
			  "destroyed");
		ASSERT_EQ(st->destroyed, skel->bss->exec_destroyed, "destroy functions");
		pthread_join(thread, NULL);
		child_stop(&c);
		if (env.verbosity > VERBOSE_NONE)
			fprintf(stderr, "exec_detach: %llu entries, %llu prepared, %llu enqueued, "
				"%llu taken back, %llu expired, %llu destroyed\n",
				skel->bss->entries, prepared, enqueued, st->taken_back, st->expired,
				skel->bss->exec_destroyed);
		if (enqueued && prepared < half)
			break;
	}
	/*
	 * list() also sees the folios that the kernel keeps on their first pass, so the folios
	 * prepared tell how far the scan got, and the entries do not.
	 */
	ASSERT_GT(enqueued, 0, "folios in the queue at the detach");
	ASSERT_LT(prepared, half, "detached in the scan");
	skel->bss->exec_stall_ns = 0;
}

/*
 * Ends with interrupts off in an executor: exec_write() ends each folio that it wrote with
 * interrupts off, and the scan of the folio frees or activates it at its join. With exec_join
 * the scan resumes each such folio at its join, and the continuation ends it there with
 * interrupts off. The counters are those of the same ends with interrupts on.
 */
static void test_exec_irqs_off(void)
{
	if (nr_cpus < 3) {
		test__skip();
		return;
	}
	skel->bss->irqs_off = true;
	exec_one(1, EXEC_RUN, 8, "finish in an executor, interrupts off");
	ASSERT_GT(skel->bss->exec_finished, 0, "finished in an executor");
	skel->bss->exec_activate = true;
	exec_one(1, EXEC_RUN, 9, "activate in an executor, interrupts off");
	ASSERT_GT(skel->bss->exec_finished, 0, "activated in an executor");
	skel->bss->exec_join = true;
	exec_one(1, EXEC_RUN, 10, "activate at the join, interrupts off");
	ASSERT_GT(skel->bss->exec_joined, 0, "activated at the join");
	skel->bss->exec_activate = false;
	exec_one(1, EXEC_RUN, 11, "finish at the join, interrupts off");
	ASSERT_GT(skel->bss->exec_joined, 0, "finished at the join");
	skel->bss->exec_join = false;
	skel->bss->irqs_off = false;
}

/* A task has one round, and no request to scan runs in it. */
static void test_round(void)
{
	ASSERT_EQ(run_prog(skel->progs.round_rules, NULL, 0), 0, "round_rules");
}

/*
 * A worker of the queue "scan": a thread of the test that runs scan_work() in a loop, on a
 * CPU of its own, and rests for a moment when it had nothing.
 */
static pthread_t scan_thread;
static bool scan_on, scan_stop;

static void *scan_worker(void *arg)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts);
	int fd = bpf_program__fd(skel->progs.scan_work);

	pin(nr_cpus > 2 ? 2 : nr_cpus - 1);
	while (!scan_stop) {
		if (bpf_prog_test_run_opts(fd, &opts) || !opts.retval)
			usleep(200);
	}
	return NULL;
}

static bool scan_worker_start(int mode)
{
	skel->bss->work_mode = mode;
	scan_stop = false;
	scan_on = ASSERT_OK(pthread_create(&scan_thread, NULL, scan_worker, NULL), "pthread_create");
	return scan_on;
}

static void scan_worker_stop(void)
{
	scan_stop = true;
	if (scan_on)
		pthread_join(scan_thread, NULL);
	scan_on = false;
}

static void scan_reset(int scan_mode, __u32 key)
{
	counts_reset(MODE_NATIVE);
	skel->bss->scan_mode = scan_mode;
	skel->bss->scan_key = key;
	skel->bss->scan_entered = skel->bss->scan_queued = 0;
	skel->bss->scan_declined = skel->bss->scan_inline = 0;
	skel->bss->scan_ran = skel->bss->scan_dropped = 0;
	skel->bss->scan_asked = skel->bss->scan_freed = 0;
	skel->bss->scan_folded = skel->bss->scan_destroyed = 0;
	skel->bss->scan_destroyed_asked = skel->bss->scan_destroyed_kthread = 0;
}

/* Wait for @v to reach @want, for 10 s at most. */
static bool reaches(const __u64 *v, __u64 want)
{
	int i;

	for (i = 0; i < 10000 && *(volatile const __u64 *)v < want; i++)
		usleep(1000);
	return *(volatile const __u64 *)v >= want;
}

/* A request of scan_post() for @nr_pages of the cgroup, into the queue of @key. */
static bool post(__u32 key, __u64 nr_pages)
{
	struct scan_args args = { .nr_pages = nr_pages, .swappiness = -1 };

	skel->bss->scan_key = key;
	return ASSERT_EQ(run_prog(skel->progs.scan_post, &args, sizeof(args)), 0, "scan_post");
}

/*
 * A program makes a request and gives it to the workers. Nothing happens until a worker
 * comes. The worker runs the scan, and list() walks its lists in it.
 */
static void test_request(void)
{
	__u64 nr_pages = CHILD_SIZE / page_size / 2;
	struct bpf_link *link = NULL;
	typeof(*ext_stats()) *st;
	struct child c;

	if (nr_cpus < 2) {
		test__skip();
		return;
	}
	scan_reset(SCAN_QUEUE, 5);
	if (!child_start(&c, CHILD_SIZE, false))
		goto out;
	link = bpf_map__attach_struct_ops(skel->maps.reclaim_ext_scan);
	if (!ASSERT_OK_PTR(link, "attach") || !post(5, nr_pages))
		goto out;
	usleep(20000);
	ASSERT_EQ(skel->bss->scan_ran, 0, "no worker, no scan");
	ASSERT_EQ(skel->bss->entries, 0, "no worker, no folio");
	if (!scan_worker_start(WORK_RUN))
		goto out;
	ASSERT_TRUE(reaches(&skel->bss->scan_ran, 1), "the worker ran the scan");
	scan_worker_stop();
	ASSERT_EQ(skel->bss->scan_ran, 1, "one scan");
	ASSERT_EQ(skel->bss->scan_asked, nr_pages, "pages asked");
	ASSERT_GT(skel->bss->scan_freed, 0, "pages reclaimed");
	ASSERT_GT(skel->bss->entries, 0, "folios entered in the worker");
	ASSERT_EQ(skel->bss->why[BPF_RECLAIM_PROACTIVE], skel->bss->entries, "why");
	st = ext_stats();
	ASSERT_EQ(st->requests + st->requests_folded + st->requests_handed_back, 0, "counters");
	if (env.verbosity > VERBOSE_NONE)
		fprintf(stderr, "request: %llu pages asked, %llu reclaimed, %llu folios entered\n",
			skel->bss->scan_asked, skel->bss->scan_freed, skel->bss->entries);
out:
	scan_worker_stop();
	bpf_link__destroy(link);
	child_stop(&c);
}

/*
 * One request waits for a memcg in a key. The next ones for that key become part of it:
 * the worker gets one continuation, which asks for the pages of all of them. Another key
 * has a request of its own.
 */
static void test_request_fold(void)
{
	struct bpf_link *link = NULL;
	typeof(*ext_stats()) *st;
	struct child c;

	if (nr_cpus < 2) {
		test__skip();
		return;
	}
	scan_reset(SCAN_QUEUE, 6);
	if (!child_start(&c, CHILD_SIZE, false))
		goto out;
	link = bpf_map__attach_struct_ops(skel->maps.reclaim_ext_scan);
	if (!ASSERT_OK_PTR(link, "attach"))
		goto out;
	if (!post(6, 1000) || !post(6, 2000) || !post(6, 3000))
		goto out;
	st = ext_stats();
	ASSERT_EQ(st->requests_folded, 2, "folded");
	/* The program had each of them back, with nothing left to ask for, and ended it. */
	ASSERT_EQ(skel->bss->scan_folded, 2, "the program ended those that folded");
	if (!post(7, 500))
		goto out;
	st = ext_stats();
	ASSERT_EQ(st->requests_folded, 2, "another key does not fold");
	/* The worker serves the key that scan_key names: 7 first, then 6. */
	if (!scan_worker_start(WORK_RUN))
		goto out;
	ASSERT_TRUE(reaches(&skel->bss->scan_ran, 1), "key 7");
	ASSERT_EQ(skel->bss->scan_asked, 500, "pages of key 7");
	skel->bss->scan_key = 6;
	ASSERT_TRUE(reaches(&skel->bss->scan_ran, 2), "key 6");
	usleep(20000);
	scan_worker_stop();
	ASSERT_EQ(skel->bss->scan_ran, 2, "two scans for four requests");
	ASSERT_EQ(skel->bss->scan_asked, 500 + 6000, "pages of all requests");
	st = ext_stats();
	ASSERT_EQ(st->requests_handed_back, 0, "handed back");
out:
	scan_worker_stop();
	bpf_link__destroy(link);
	child_stop(&c);
}

/* A worker gives the continuation back: the request is handed back, and no scan runs. */
static void test_request_drop(void)
{
	struct bpf_link *link = NULL;
	typeof(*ext_stats()) *st;
	struct child c;

	if (nr_cpus < 2) {
		test__skip();
		return;
	}
	scan_reset(SCAN_QUEUE, 8);
	if (!child_start(&c, CHILD_SIZE, false))
		goto out;
	link = bpf_map__attach_struct_ops(skel->maps.reclaim_ext_scan);
	if (!ASSERT_OK_PTR(link, "attach") || !post(8, 1000))
		goto out;
	if (!scan_worker_start(WORK_DROP))
		goto out;
	ASSERT_TRUE(reaches(&skel->bss->scan_dropped, 1), "dropped");
	scan_worker_stop();
	/* The kernel runs the destroy function of the frame in a kernel thread. */
	ASSERT_TRUE(reaches(&skel->bss->scan_destroyed, 1), "the destroy function ran");
	st = ext_stats();
	ASSERT_EQ(st->requests_destroyed, 1, "counted");
	ASSERT_EQ(st->requests_handed_back, 1, "handed back");
	ASSERT_EQ(skel->bss->scan_destroyed_asked, 1000, "with the request as it was posted");
	ASSERT_EQ(skel->bss->scan_destroyed_kthread, 1, "in a kernel thread");
	ASSERT_EQ(skel->bss->scan_ran, 0, "no scan");
	ASSERT_EQ(skel->bss->entries, 0, "no folio");
out:
	scan_worker_stop();
	bpf_link__destroy(link);
	child_stop(&c);
}

/*
 * Requests wait in two keys and no worker comes. The detach hands them back: the keeper
 * runs the destroy function of each. The next extension starts with empty queues.
 */
static void test_detach_requests(void)
{
	struct bpf_link *link = NULL;
	typeof(*ext_stats()) *st;
	struct child c;

	if (nr_cpus < 2) {
		test__skip();
		return;
	}
	scan_reset(SCAN_QUEUE, 9);
	if (!child_start(&c, CHILD_SIZE, false))
		goto out;
	link = bpf_map__attach_struct_ops(skel->maps.reclaim_ext_scan);
	if (!ASSERT_OK_PTR(link, "attach") || !post(9, 1000) || !post(10, 700))
		goto out;
	bpf_link__destroy(link);
	link = NULL;
	st = ext_stats();
	ASSERT_EQ(st->requests_handed_back, 2, "handed back at the detach");
	/* The keeper took them back while they waited. The detach waited for its work. */
	ASSERT_EQ(st->requests_destroyed, 2, "a destroy function for each");
	ASSERT_EQ(skel->bss->scan_destroyed, 2, "in the program");
	ASSERT_EQ(skel->bss->scan_destroyed_asked, 1000 + 700, "with the requests as they were posted");
	ASSERT_EQ(skel->bss->scan_destroyed_kthread, 2, "in a kernel thread");
	ASSERT_EQ(skel->bss->scan_ran, 0, "no scan");
	link = bpf_map__attach_struct_ops(skel->maps.reclaim_ext_scan);
	if (!ASSERT_OK_PTR(link, "attach again") || !scan_worker_start(WORK_RUN))
		goto out;
	usleep(20000);
	skel->bss->scan_key = 9;
	usleep(20000);
	scan_worker_stop();
	ASSERT_EQ(skel->bss->scan_ran, 0, "nothing waits");
	ASSERT_EQ(skel->bss->entries, 0, "no folio");
out:
	scan_worker_stop();
	bpf_link__destroy(link);
	child_stop(&c);
}

/*
 * A request waits for 100 ms at most. No worker comes: the keeper takes the request back
 * and runs the destroy function of its frame, and the key takes no request until a worker
 * asks it again. Then a worker asks, and the next request is served.
 */
static void test_request_lease(void)
{
	struct scan_args args = { .nr_pages = 1000, .swappiness = -1 };
	struct bpf_link *link = NULL;
	typeof(*ext_stats()) *st;
	__u64 t0, waited;
	struct child c;
	int i;

	if (nr_cpus < 2) {
		test__skip();
		return;
	}
	scan_reset(SCAN_QUEUE, 13);
	if (!child_start(&c, CHILD_SIZE, false))
		goto out;
	link = bpf_map__attach_struct_ops(skel->maps.reclaim_ext_scan);
	if (!ASSERT_OK_PTR(link, "attach"))
		goto out;
	t0 = now_ns();
	if (!post(13, 1000))
		goto out;
	for (i = 0; i < 10000; i++) {
		st = ext_stats();
		if (st->requests_expired)
			break;
		usleep(1000);
	}
	waited = now_ns() - t0;
	ASSERT_EQ(st->requests_expired, 1, "expired");
	ASSERT_EQ(st->requests_handed_back, 1, "handed back");
	ASSERT_GE(waited, 100 * 1000 * 1000ULL, "not before 100 ms");
	/* The keeper counts the request before it runs the destroy function. */
	ASSERT_TRUE(reaches(&skel->bss->scan_destroyed, 1), "the destroy function ran");
	st = ext_stats();
	ASSERT_EQ(st->requests_destroyed, 1, "counted");
	ASSERT_EQ(skel->bss->scan_destroyed_asked, 1000, "with the request as it was posted");
	ASSERT_EQ(skel->bss->scan_destroyed_kthread, 1, "in a kernel thread");
	ASSERT_EQ(skel->bss->scan_ran, 0, "no scan");
	/* The key is stalled: it declines, and the program has the request. */
	skel->bss->scan_key = 13;
	ASSERT_EQ(run_prog(skel->progs.scan_post, &args, sizeof(args)), 4, "declined while stalled");
	ASSERT_EQ(skel->bss->scan_folded, 0, "not folded");
	/* Another key is not. */
	if (!post(14, 500))
		goto out;
	/* A worker asks the key, which ends the stall, and serves the other key. */
	skel->bss->scan_key = 13;
	if (!scan_worker_start(WORK_RUN))
		goto out;
	usleep(20000);
	skel->bss->scan_key = 14;
	ASSERT_TRUE(reaches(&skel->bss->scan_ran, 1), "key 14");
	scan_worker_stop();
	if (!post(13, 700) || !scan_worker_start(WORK_RUN))
		goto out;
	ASSERT_TRUE(reaches(&skel->bss->scan_ran, 2), "key 13 again");
	scan_worker_stop();
	ASSERT_EQ(skel->bss->scan_asked, 500 + 700, "pages of the requests that were served");
	st = ext_stats();
	ASSERT_EQ(st->requests_expired, 1, "one expired");
	ASSERT_EQ(skel->bss->scan_destroyed, 1, "no destroy function for a request that was served");
out:
	scan_worker_stop();
	bpf_link__destroy(link);
	child_stop(&c);
}

#define HIGH (24 * MB)

static long long cg_read(const char *file)
{
	char buf[64];
	int fd = openat(cg_fd, file, O_RDONLY);
	ssize_t n;

	if (fd < 0)
		return -1;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return -1;
	buf[n] = 0;
	return atoll(buf);
}

/* What a run of high_one() left: the charge of the cgroup, and the counters of the kernel. */
struct high_run {
	long long current;
	typeof(((struct reclaim_ext__bss *)0)->st) st;
};

/*
 * A child takes 64 MB in the cgroup, whose memory.high is 24 MB and whose policy answers
 * @high_mode. @map is the extension that is attached, or NULL for none, and its scan() does
 * @scan_mode with the requests of the kernel. With @worker a worker serves the queue.
 */
static bool high_one(struct bpf_map *map, int scan_mode, int high_mode, bool worker,
		     struct high_run *r)
{
	struct bpf_link *link = NULL, *policy = NULL;
	struct child c = { .pid = -1 };
	bool ok = false;
	char buf[32];
	int i;

	scan_reset(scan_mode, 11);
	skel->bss->high_mode = high_mode;
	skel->bss->high_asked = skel->bss->high_async = 0;
	snprintf(buf, sizeof(buf), "%lu", HIGH);
	if (!ASSERT_OK(cg_write("memory.high", buf), "memory.high"))
		return false;
	policy = bpf_map__attach_cgroup_opts(skel->maps.memcg_policy, cg_fd, NULL);
	if (!ASSERT_OK_PTR(policy, "attach the policy"))
		goto out;
	if (map) {
		link = bpf_map__attach_struct_ops(map);
		if (!ASSERT_OK_PTR(link, "attach"))
			goto out;
	}
	if (worker && !scan_worker_start(WORK_RUN))
		goto out;
	if (!child_start(&c, CHILD_SIZE, false))
		goto out;
	/* A worker reclaims beside the child, and may have requests left when the child is done. */
	for (i = 0; worker && i < 10000 && cg_read("memory.current") > (long long)(HIGH + 8 * MB); i++)
		usleep(1000);
	scan_worker_stop();
	r->current = cg_read("memory.current");
	/*
	 * A request of the child may still be on its way, and the kernel counts it only once
	 * scan() has returned. The counters are read when the child is gone.
	 */
	child_stop(&c);
	if (map)
		r->st = *ext_stats();
	ok = true;
out:
	scan_worker_stop();
	bpf_link__destroy(link);
	bpf_link__destroy(policy);
	child_stop(&c);
	cg_write("memory.high", "max");
	return ok;
}

static void high_say(const char *name, const struct high_run *r)
{
	if (env.verbosity > VERBOSE_NONE)
		fprintf(stderr, "%s: %lld MB charged; the policy asked %llu times, ASYNC %llu; "
			"requests %llu taken %llu folded %llu handed back; scan() %llu entered "
			"%llu queued %llu in line; the worker ran %llu scans for %llu pages and "
			"reclaimed %llu; folios: %llu memcg, %llu proactive\n", name,
			r->current / (long long)MB, skel->bss->high_asked, skel->bss->high_async,
			r->st.requests, r->st.requests_folded, r->st.requests_handed_back,
			skel->bss->scan_entered, skel->bss->scan_queued, skel->bss->scan_inline,
			skel->bss->scan_ran, skel->bss->scan_asked, skel->bss->scan_freed,
			skel->bss->why[BPF_RECLAIM_MEMCG], skel->bss->why[BPF_RECLAIM_PROACTIVE]);
}

/*
 * The policy of the cgroup answers BPF_MEMCG_HIGH_ASYNC, and scan() gives the requests of
 * the kernel to a worker. The worker reclaims for the cgroup, beside the task that charges,
 * and that task reclaims nothing.
 */
static void test_high_async(void)
{
	struct high_run r = {};

	if (nr_cpus < 3) {
		test__skip();
		return;
	}
	if (!high_one(skel->maps.reclaim_ext_scan, SCAN_QUEUE, HIGH_ASYNC, true, &r))
		return;
	high_say("high_async", &r);
	ASSERT_GT(skel->bss->high_async, 0, "the policy answered");
	ASSERT_GT(r.st.requests, 0, "requests");
	/* One task charges, so a request folds before scan() or goes into the queue. */
	ASSERT_EQ(skel->bss->scan_entered, r.st.requests, "entered");
	ASSERT_EQ(skel->bss->scan_queued, r.st.requests, "queued");
	ASSERT_EQ(r.st.requests_handed_back, 0, "handed back");
	ASSERT_GT(skel->bss->scan_ran, 0, "the worker ran scans");
	ASSERT_LE(skel->bss->scan_ran, skel->bss->scan_queued, "one scan for a request at most");
	ASSERT_GT(skel->bss->scan_freed, 0, "the worker reclaimed");
	ASSERT_GT(skel->bss->why[BPF_RECLAIM_PROACTIVE], 0, "folios of the worker's scans");
	ASSERT_EQ(skel->bss->why[BPF_RECLAIM_MEMCG], 0, "the task did not reclaim");
	ASSERT_LE(r.current, (long long)(HIGH + 8 * MB), "the cgroup is back at its limit");
}

/*
 * The policy answers BPF_MEMCG_HIGH_ASYNC and nobody takes the request: no extension is
 * attached, the extension has no scan(), or scan() ends the request. The task reclaims as
 * it does without a policy, and the cgroup stays at its limit.
 */
static void test_high_no_ext(void)
{
	struct high_run r = {};

	if (nr_cpus < 2) {
		test__skip();
		return;
	}
	if (!high_one(NULL, SCAN_QUEUE, HIGH_ASYNC, false, &r))
		return;
	high_say("high_no_ext, no extension", &r);
	ASSERT_GT(skel->bss->high_async, 0, "the policy answered");
	ASSERT_LE(r.current, (long long)(HIGH + 8 * MB), "no extension");

	if (!high_one(skel->maps.reclaim_ext, SCAN_QUEUE, HIGH_ASYNC, false, &r))
		return;
	high_say("high_no_ext, no scan()", &r);
	ASSERT_EQ(r.st.requests, 0, "no scan(): taken");
	ASSERT_GT(r.st.requests_handed_back, 0, "no scan(): handed back");
	ASSERT_GT(skel->bss->why[BPF_RECLAIM_MEMCG], 0, "no scan(): the task reclaimed");
	ASSERT_LE(r.current, (long long)(HIGH + 8 * MB), "no scan()");

	if (!high_one(skel->maps.reclaim_ext_scan, SCAN_BACK, HIGH_ASYNC, false, &r))
		return;
	high_say("high_no_ext, scan() ends the request", &r);
	ASSERT_EQ(r.st.requests, 0, "ended: taken");
	ASSERT_GT(r.st.requests_handed_back, 0, "ended: handed back");
	ASSERT_EQ(skel->bss->scan_entered, r.st.requests_handed_back, "ended: entered");
	ASSERT_GT(skel->bss->why[BPF_RECLAIM_MEMCG], 0, "ended: the task reclaimed");
	ASSERT_EQ(skel->bss->why[BPF_RECLAIM_PROACTIVE], 0, "ended: no scan of a request");
	ASSERT_LE(r.current, (long long)(HIGH + 8 * MB), "ended");

	/* A policy that answers nothing makes no request. */
	if (!high_one(skel->maps.reclaim_ext_scan, SCAN_QUEUE, HIGH_NOW, false, &r))
		return;
	high_say("high_no_ext, no answer", &r);
	ASSERT_GT(skel->bss->high_asked, 0, "no answer: asked");
	ASSERT_EQ(skel->bss->scan_entered, 0, "no answer: entered");
	ASSERT_EQ(r.st.requests + r.st.requests_folded + r.st.requests_handed_back, 0,
		  "no answer: requests");
	ASSERT_LE(r.current, (long long)(HIGH + 8 * MB), "no answer");
}

/*
 * scan() runs the scan of the request itself, in the task that charged: the task reclaims
 * for its cgroup with the scan of a request, and the kernel does not have it reclaim again.
 */
static void test_scan_inline(void)
{
	struct high_run r = {};

	if (nr_cpus < 2) {
		test__skip();
		return;
	}
	if (!high_one(skel->maps.reclaim_ext_scan, SCAN_INLINE, HIGH_ASYNC, false, &r))
		return;
	high_say("scan_inline", &r);
	ASSERT_GT(skel->bss->scan_inline, 0, "ran in line");
	ASSERT_EQ(skel->bss->scan_inline, skel->bss->scan_entered, "every request ran");
	ASSERT_EQ(r.st.requests, skel->bss->scan_inline, "taken");
	ASSERT_EQ(r.st.requests_handed_back, 0, "handed back");
	ASSERT_GT(skel->bss->why[BPF_RECLAIM_PROACTIVE], 0, "folios of the scans of requests");
	ASSERT_EQ(skel->bss->why[BPF_RECLAIM_MEMCG], 0, "no reclaim of the kernel's own");
	ASSERT_LE(r.current, (long long)(HIGH + 8 * MB), "the cgroup is at its limit");
}

/*
 * scan() gives the requests of the kernel to a key that no worker serves. The first one
 * waits for 100 ms and takes the pages of the next ones. Then the keeper hands it back and
 * the kernel's own work reclaims for the cgroup. The key is stalled from then on, so the
 * queue declines, scan() ends the request, and the task reclaims in line as it does without
 * a policy: the cgroup is back at its limit.
 */
static void test_high_lease(void)
{
	struct high_run r = {};

	if (nr_cpus < 2) {
		test__skip();
		return;
	}
	if (!high_one(skel->maps.reclaim_ext_scan, SCAN_QUEUE, HIGH_ASYNC, false, &r))
		return;
	high_say("high_lease", &r);
	ASSERT_GT(skel->bss->high_async, 0, "the policy answered");
	ASSERT_GT(skel->bss->scan_queued, 0, "a request waited");
	ASSERT_GT(r.st.requests_expired, 0, "expired");
	/* The frames of these requests are scan()'s. The detach has waited for the keeper. */
	ASSERT_GE(skel->bss->scan_destroyed, r.st.requests_expired,
		  "a destroy function for each that expired");
	ASSERT_EQ(skel->bss->scan_destroyed_kthread, skel->bss->scan_destroyed, "in a kernel thread");
	ASSERT_GT(skel->bss->scan_declined, 0, "declined while stalled");
	ASSERT_GT(skel->bss->why[BPF_RECLAIM_MEMCG], 0, "the kernel reclaimed");
	ASSERT_EQ(skel->bss->why[BPF_RECLAIM_PROACTIVE], 0, "no scan of a request");
	ASSERT_EQ(skel->bss->scan_ran, 0, "no worker");
	ASSERT_LE(r.current, (long long)(HIGH + 8 * MB), "the cgroup is back at its limit");
}

/*
 * A list() that may sleep takes the whole path in the scanning task: it prepares each folio
 * with a flush of its own, writes it, and ends it at "written", which frees it. Each folio
 * that was prepared went to the swap, and the counters are those of a run without the
 * extension. A folio that the prepare declined goes the kernel's way.
 */
static void written(struct bpf_map *map, const char *name)
{
	__u64 *out = skel->bss->outcome, prepared;
	typeof(*ext_stats()) *st;
	struct stats base, d;
	int err;

	err = reclaim_child(NULL, MODE_NATIVE, &base);
	ASSERT_TRUE(!err || err == -EAGAIN, name);
	err = reclaim_child(map, MODE_WRITE, &d);
	ASSERT_TRUE(!err || err == -EAGAIN, name);
	st = ext_stats();
	prepared = skel->bss->prepared;
	ASSERT_GT(prepared, CHILD_SIZE / page_size / 2, name);
	ASSERT_EQ(prepared + skel->bss->declined, skel->bss->entries, name);
	ASSERT_EQ(st->prepared, prepared, name);
	ASSERT_EQ(out[0] + out[1] + out[2] + out[3], prepared, name);
	ASSERT_EQ(st->written, prepared, name);
	ASSERT_EQ(st->freed, out[BPF_RECLAIM_STORED], name);
	ASSERT_EQ(st->freed + st->put_back, prepared, name);
	/* A declined prepare is not staged: the kernel completes its own decision. */
	ASSERT_EQ(st->staged, skel->bss->others, name);
	ASSERT_LE(swapped(&d), seen(), name);
	if (!ASSERT_GE(swapped(&d), out[BPF_RECLAIM_STORED] + out[BPF_RECLAIM_WRITTEN], name) ||
	    !ASSERT_TRUE(near(d.v[S_PGSTEAL], base.v[S_PGSTEAL]), name) ||
	    env.verbosity > VERBOSE_NONE)
		fprintf(stderr, "%s: %llu entries, %llu prepared %llu declined, not written %llu "
			"stored %llu written %llu refused %llu, swapped %lld, pgsteal %lld (%lld "
			"without)\n", name, skel->bss->entries, prepared, skel->bss->declined,
			out[0], out[1], out[2], out[3], swapped(&d), d.v[S_PGSTEAL],
			base.v[S_PGSTEAL]);
}

static void test_write(void)
{
	written(skel->maps.reclaim_ext_sleeps, "write");
	if (!zswap_was[0] || write_file(ZSWAP_ENABLED, "Y"))
		return;
	written(skel->maps.reclaim_ext_sleeps, "write, zswap");
	write_file(ZSWAP_ENABLED, "N");
}

/*
 * A frame that no folio hosts cannot wait in "finish". list_refused() writes each folio and
 * suspends it into "finish" in such a frame, and calls bpf_reclaim_next() with interrupts off.
 * The kernel destroys the frame inside that call, and the destroy function ends the folio at
 * "written" there: the scanning task frees the folio later. The kernel completes a folio
 * that it takes back, so no end is counted, and the memory is reclaimed all the same.
 */
static void refused_irqs_off(void)
{
	__u64 *out = skel->bss->outcome, prepared;
	typeof(*ext_stats()) *st;
	struct stats d;
	int err;

	skel->bss->refused_took = skel->bss->refused_resumed = 0;
	skel->bss->refused_destroyed = skel->bss->refused_no_frame = 0;
	err = reclaim_child(skel->maps.reclaim_ext_refused, MODE_NATIVE, &d);
	ASSERT_TRUE(!err || err == -EAGAIN, "refused, reclaim");
	st = ext_stats();
	prepared = skel->bss->prepared;
	ASSERT_GT(prepared, CHILD_SIZE / page_size / 2, "refused, prepared");
	ASSERT_EQ(skel->bss->refused_no_frame, 0, "refused, a frame for each");
	ASSERT_EQ(skel->bss->refused_took, prepared, "refused, suspended");
	ASSERT_EQ(st->destroyed, prepared, "refused, counted");
	ASSERT_EQ(skel->bss->refused_destroyed, prepared, "refused, destroyed");
	ASSERT_EQ(skel->bss->refused_resumed + st->joined, 0, "refused, none joined");
	ASSERT_EQ(st->written, prepared, "refused, written");
	ASSERT_EQ(out[0] + out[1] + out[2] + out[3], prepared, "refused, outcomes");
	ASSERT_EQ(st->freed + st->put_back, 0, "refused, no end counted");
	ASSERT_GE(d.v[S_PGSTEAL], out[BPF_RECLAIM_STORED], "refused, freed");
	ASSERT_GE(swapped(&d), out[BPF_RECLAIM_STORED], "refused, swapped");
	if (env.verbosity > VERBOSE_NONE)
		fprintf(stderr, "refused: %llu entries, %llu prepared, %llu destroyed, stored %llu, "
			"pgsteal %lld\n", skel->bss->entries, prepared, st->destroyed,
			out[BPF_RECLAIM_STORED], d.v[S_PGSTEAL]);
}

/*
 * Ends with interrupts off. list_sleeps() ends each folio at "written" inside
 * bpf_local_irq_save() and bpf_local_irq_restore(): with bpf_reclaim_finish(), which frees a
 * clean folio, and with bpf_reclaim_keep(folio, BPF_RECLAIM_ACTIVATE). The kernel leaves the
 * free and the activation to the scanning task, which does them at its next prepare or when
 * list() returns. The counters and the memory are those of the same ends with interrupts on.
 */
static void test_irqs_off(void)
{
	skel->bss->irqs_off = true;
	written(skel->maps.reclaim_ext_sleeps, "finish, interrupts off");
	kept(skel->maps.reclaim_ext_sleeps, MODE_WRITE_ACTIVATE, "activate, interrupts off");
	skel->bss->irqs_off = false;
	refused_irqs_off();
}

/*
 * The extension is taken off and put back while a thread reclaims, and the child pages its
 * memory out and writes it back.
 */
static volatile bool stop;

static void *reclaimer(void *arg)
{
	while (!stop)
		reclaim("16M");
	return NULL;
}

static void detach_one(struct bpf_map *map, int mode, const char *name)
{
	struct bpf_link *link;
	struct stats before, d;
	pthread_t thread;
	struct child c;
	int i;

	counts_reset(mode);
	if (!child_start(&c, CHILD_SIZE, false))
		goto out;
	stats_read(&before);
	stop = false;
	if (!ASSERT_OK(pthread_create(&thread, NULL, reclaimer, NULL), "pthread_create"))
		goto out;
	child_do(&c, CHILD_LOOP);
	for (i = 0; i < 20; i++) {
		link = bpf_map__attach_struct_ops(map);
		if (!ASSERT_OK_PTR(link, "attach"))
			break;
		usleep(10000);
		bpf_link__destroy(link);
		usleep(2000);
	}
	stop = true;
	pthread_join(thread, NULL);
	stats_delta(&d, &before);
	ASSERT_GT(skel->bss->entries, 0, name);
	ASSERT_GT(swapped(&d), 0, name);
	/* The last detach has returned, so each frame was resumed or destroyed. */
	if (mode >= MODE_BATCH)
		ASSERT_EQ(skel->bss->batch_resumed + skel->bss->batch_destroyed,
			  skel->bss->batch_took, name);
	if (env.verbosity > VERBOSE_NONE)
		fprintf(stderr, "%s: %llu entries, %lld swapped\n", name, skel->bss->entries,
			swapped(&d));
out:
	child_stop(&c);
}

static void test_detach(void)
{
	detach_one(skel->maps.reclaim_ext, MODE_NATIVE, "detach");
	detach_one(skel->maps.reclaim_ext_sleeps, MODE_PREPARE, "detach, prepare");
	detach_one(skel->maps.reclaim_ext_sleeps, MODE_WRITE, "detach, write");
	skel->bss->batch_k = 64;
	detach_one(skel->maps.reclaim_ext_batch, MODE_BATCH_WRITE, "detach, batch");
}

/*
 * A request counts its lists, and those for which another CPU waited for the lock of the LRU
 * when the scan released it. The counters of the extension have the same numbers, as only
 * the lists of requests count.
 *
 * A scan that is alone on its memcg keeps nobody waiting. Then the child pages its memory
 * out and touches it again in a loop, and a thread on another CPU reclaims from the cgroup
 * with the lists of the LRU. Both take the lock of the same LRU all the time, and wait where
 * the scan of a request isolates a list of 1024 folios under it.
 */
static void *reclaimer_apart(void *arg)
{
	pin(nr_cpus > 2 ? 2 : 1);
	return reclaimer(arg);
}

static void test_scan_lists(void)
{
	struct scan_args args = { .nr_pages = 1024, .list = 64, .swappiness = -1 };
	typeof(skel->bss->req) *req = &skel->bss->req;
	__u64 lists, contended = 0, t0;
	struct bpf_link *link = NULL;
	typeof(*ext_stats()) *st;
	bool threaded = false;
	pthread_t thread;
	struct child c;
	int n = 0;

	counts_reset(MODE_NATIVE);
	if (!child_start(&c, CHILD_SIZE, false))
		goto out;
	link = bpf_map__attach_struct_ops(skel->maps.reclaim_ext);
	if (!ASSERT_OK_PTR(link, "attach"))
		goto out;
	if (!ASSERT_EQ(run_prog(skel->progs.scan, &args, sizeof(args)), 0, "scan"))
		goto out;
	lists = req->lists;
	/* A list has 64 folios at most, and the memory of the child has no large folio. */
	ASSERT_GT(skel->bss->scan_reclaimed, 0, "reclaimed");
	ASSERT_GE(lists * 64, skel->bss->scan_reclaimed, "lists");
	ASSERT_EQ(req->lists_contended, 0, "alone, nobody waited");
	st = ext_stats();
	ASSERT_EQ(st->lists, lists, "lists of the extension");
	ASSERT_EQ(st->lists_contended, 0, "contended lists of the extension");
	if (env.verbosity > VERBOSE_NONE)
		fprintf(stderr, "scan_lists: alone, %llu pages reclaimed in %llu lists\n",
			skel->bss->scan_reclaimed, lists);
	if (nr_cpus < 2)
		goto out;
	stop = false;
	threaded = ASSERT_OK(pthread_create(&thread, NULL, reclaimer_apart, NULL), "pthread_create");
	if (!threaded)
		goto out;
	child_do(&c, CHILD_LOOP);
	args.list = 1024;
	/* Until a list is contended, for 20 s at most. */
	for (t0 = now_ns(); !contended && now_ns() - t0 < 20ULL * 1000 * 1000 * 1000; n++) {
		if (run_prog(skel->progs.scan, &args, sizeof(args)))
			break;
		if (req->lists_contended > req->lists)
			break;
		lists += req->lists;
		contended += req->lists_contended;
	}
	stop = true;
	pthread_join(thread, NULL);
	threaded = false;
	ASSERT_LE(req->lists_contended, req->lists, "no more than its lists");
	ASSERT_GT(contended, 0, "another CPU waited for the lock of a list");
	st = ext_stats();
	ASSERT_EQ(st->lists, lists, "lists of the extension");
	ASSERT_EQ(st->lists_contended, contended, "contended lists of the extension");
	if (env.verbosity > VERBOSE_NONE)
		fprintf(stderr, "scan_lists: against the child and a thread, %llu of %llu lists "
			"contended after %d requests\n", contended, lists, n);
out:
	stop = true;
	if (threaded)
		pthread_join(thread, NULL);
	bpf_link__destroy(link);
	child_stop(&c);
}

/*
 * BPF kthreads serve both queues. The worker thread takes the request out and runs its
 * scan, and the executor thread writes the folios of that scan. Both wait in
 * bpf_task_park(), and the code that gives them work wakes them: the request was posted
 * while the worker was parked, and it ran.
 */
enum { KT_EXEC, KT_SCAN, KT_PIECE };

static int kt_run(struct bpf_program *prog, __u32 idx)
{
	struct { __u32 idx; } args = { idx };

	return run_prog(prog, &args, sizeof(args));
}

static void test_kthreads(void)
{
	struct scan_args args = { .nr_pages = CHILD_SIZE / page_size / 2, .swappiness = -1 };
	struct bpf_link *link = NULL;
	typeof(*ext_stats()) *st;
	bool exec = false, scan = false;
	struct child c;

	if (nr_cpus < 3) {
		test__skip();
		return;
	}
	counts_reset(MODE_NATIVE);
	skel->bss->kt_enqueued = skel->bss->kt_declined = skel->bss->kt_wrote = 0;
	skel->bss->kt_destroyed = skel->bss->kt_scan_ran = skel->bss->kt_scan_freed = 0;
	skel->bss->kt_scan_destroyed = skel->bss->kt_scan_destroyed_asked = 0;
	memset(skel->bss->kt_parked, 0, sizeof(skel->bss->kt_parked));
	memset(skel->bss->kt_ran_tid, 0, sizeof(skel->bss->kt_ran_tid));
	if (!child_start(&c, CHILD_SIZE, false) || !child_do(&c, CHILD_SPIN))
		goto out;
	link = bpf_map__attach_struct_ops(skel->maps.reclaim_ext_kt);
	if (!ASSERT_OK_PTR(link, "attach"))
		goto out;
	exec = ASSERT_OK(kt_run(skel->progs.kt_start, KT_EXEC), "start the executor");
	scan = ASSERT_OK(kt_run(skel->progs.kt_start, KT_SCAN), "start the worker");
	if (!exec || !scan)
		goto out;
	/* Both threads find nothing and park. */
	ASSERT_TRUE(reaches(&skel->bss->kt_parked[KT_EXEC], 1), "the executor parked");
	ASSERT_TRUE(reaches(&skel->bss->kt_parked[KT_SCAN], 1), "the worker parked");
	usleep(20000);
	ASSERT_EQ(skel->bss->entries, 0, "no work, no folio");
	if (!ASSERT_EQ(run_prog(skel->progs.kt_post, &args, sizeof(args)), 0, "kt_post"))
		goto out;
	ASSERT_TRUE(reaches(&skel->bss->kt_scan_ran, 1), "the worker ran the scan");
	st = ext_stats();
	ASSERT_GT(skel->bss->kt_scan_freed, 0, "the scan reclaimed");
	ASSERT_GT(skel->bss->entries, 0, "folios entered in the worker");
	ASSERT_EQ(skel->bss->kt_ran_tid[KT_SCAN], skel->bss->kt_tids[KT_SCAN], "the worker thread");
	ASSERT_GT(skel->bss->kt_wrote, 0, "the executor wrote");
	ASSERT_EQ(skel->bss->kt_ran_tid[KT_EXEC], skel->bss->kt_tids[KT_EXEC], "the executor thread");
	ASSERT_NEQ(skel->bss->kt_tids[KT_EXEC], skel->bss->kt_tids[KT_SCAN], "two threads");
	ASSERT_EQ(st->enqueued, skel->bss->kt_enqueued, "enqueued");
	/* Every folio that went to the executor ran its continuation there or was taken back. */
	ASSERT_EQ(skel->bss->kt_wrote + st->taken_back + st->expired, skel->bss->kt_enqueued,
		  "written or taken back");
	ASSERT_EQ(skel->bss->kt_scan_destroyed, 0, "no request taken back");
	if (env.verbosity > VERBOSE_NONE)
		fprintf(stderr, "kthreads: %llu entries, %llu enqueued %llu declined, %llu written by "
			"the executor, %llu taken back, %llu expired, %llu destroyed, parks %llu "
			"executor %llu worker, %llu pages reclaimed\n", skel->bss->entries,
			skel->bss->kt_enqueued, skel->bss->kt_declined, skel->bss->kt_wrote,
			st->taken_back, st->expired, skel->bss->kt_destroyed,
			skel->bss->kt_parked[KT_EXEC], skel->bss->kt_parked[KT_SCAN],
			skel->bss->kt_scan_freed);
out:
	/* A thread that is stopped returns what its body returned. */
	if (exec)
		ASSERT_OK(kt_run(skel->progs.kt_stop, KT_EXEC), "stop the executor");
	if (scan)
		ASSERT_OK(kt_run(skel->progs.kt_stop, KT_SCAN), "stop the worker");
	bpf_link__destroy(link);
	child_stop(&c);
}

/*
 * The BPF kthread that serves a key ends while work waits there. A thread that found its key
 * empty and parked is the server of the key, and nobody wakes it here. When it ends, the
 * keeper gives back what waits at once, with the end of the server as the cause, and does
 * not wait for the lease. What comes back counts as expired, as after a lease, and the key
 * takes nothing until a thread asks it again.
 *
 * A request waits in "scan" for a worker thread. The keeper takes it back and runs the
 * destroy function of its frame, which hands the request back, and no scan runs for it. The
 * key declines the next request. The next thread asks the key, and runs the scan of the
 * request that comes after that.
 *
 * A folio waits in "exec" for an executor thread while its scan is held up for 10 ms, far
 * below the lease. A thread of the test stops the executor in that time. The scan gets the
 * folio back at its join and runs the destroy function of the frame.
 *
 * A guest that is slow shows the lease of "scan" instead, or the join of the scan of the
 * folio comes first. The test tries again then, five times.
 */
/* Mirrors enum bpf_coro_queue_cause. */
enum { CAUSE_LEASE, CAUSE_CLOSE, CAUSE_DROP, CAUSE_REFUSED, CAUSE_SERVER };
/* The rows of kt_back[] of progs/reclaim_ext.c. */
enum { BACK_FOLIO, BACK_SCAN, BACK_PIECE };

struct kt_stopper {
	__u64 enqueued;
	int err;
};

/* Stop the executor thread as soon as a folio waits for it, or after 5 s. */
static void *kt_stopper(void *arg)
{
	struct { __u32 idx; } args = { KT_EXEC };
	LIBBPF_OPTS(bpf_test_run_opts, opts, .ctx_in = &args, .ctx_size_in = sizeof(args));
	struct kt_stopper *s = arg;
	int i;

	pin(nr_cpus > 2 ? 2 : nr_cpus - 1);
	for (i = 0; i < 100000 && *(volatile __u64 *)&skel->bss->kt_enqueued == s->enqueued; i++)
		usleep(50);
	s->err = bpf_prog_test_run_opts(bpf_program__fd(skel->progs.kt_stop), &opts) ?: opts.retval;
	return NULL;
}

static void test_kthread_end(void)
{
	struct scan_args args = { .nr_pages = 1000, .swappiness = -1 };
	typeof(skel->bss->kt_back[0]) *back = skel->bss->kt_back;
	struct bpf_link *link = NULL, *tp = NULL;
	typeof(*ext_stats()) *st = NULL;
	bool scan = false, exec = false;
	__u64 t0, waited = 0;
	pthread_t thread;
	struct child c;
	int i, n, err;

	if (nr_cpus < 2) {
		test__skip();
		return;
	}
	counts_reset(MODE_NATIVE);
	skel->bss->kt_enqueued = skel->bss->kt_declined = skel->bss->kt_wrote = 0;
	skel->bss->kt_destroyed = skel->bss->kt_scan_ran = skel->bss->kt_scan_freed = 0;
	skel->bss->kt_scan_destroyed = skel->bss->kt_scan_destroyed_asked = 0;
	memset(skel->bss->kt_parked, 0, sizeof(skel->bss->kt_parked));
	memset(skel->bss->kt_back, 0, sizeof(skel->bss->kt_back));
	if (!child_start(&c, CHILD_SIZE, false) || !child_do(&c, CHILD_SPIN))
		goto out;
	link = bpf_map__attach_struct_ops(skel->maps.reclaim_ext_kt);
	if (!ASSERT_OK_PTR(link, "attach"))
		goto out;
	tp = bpf_program__attach(skel->progs.kt_gone);
	if (!ASSERT_OK_PTR(tp, "attach the tracepoint"))
		goto out;
	skel->bss->kt_no_wake = true;

	/* A request, and the end of the worker thread. */
	for (i = 0; i < 5; i++) {
		scan = ASSERT_OK(kt_run(skel->progs.kt_start, KT_SCAN), "start the worker");
		if (!scan)
			goto out;
		/* A thread parks once: the stop wakes it, and it returns. */
		if (!ASSERT_TRUE(reaches(&skel->bss->kt_parked[KT_SCAN], i + 1), "the worker parked"))
			goto out;
		t0 = now_ns();
		if (!ASSERT_EQ(run_prog(skel->progs.kt_post, &args, sizeof(args)), 0, "kt_post"))
			goto out;
		scan = false;
		if (!ASSERT_OK(kt_run(skel->progs.kt_stop, KT_SCAN), "stop the worker"))
			goto out;
		/* The work of the key hands the request back. */
		for (n = 0; n < 10000; n++) {
			st = ext_stats();
			if (st->requests_handed_back > i)
				break;
			usleep(100);
		}
		waited = now_ns() - t0;
		if (!ASSERT_EQ(st->requests_handed_back, i + 1, "handed back"))
			goto out;
		if (back[BACK_SCAN][CAUSE_SERVER])
			break;
	}
	if (!ASSERT_LT(i, 5, "the worker ended before the lease"))
		goto out;
	ASSERT_EQ(back[BACK_SCAN][CAUSE_SERVER], 1, "given back for the end of the server");
	ASSERT_EQ(back[BACK_SCAN][CAUSE_LEASE], i, "and for the lease before");
	ASSERT_EQ(st->requests_expired, i + 1, "expired, by either cause");
	/* The keeper ran the destroy function of each request that it took back. */
	ASSERT_TRUE(reaches(&skel->bss->kt_scan_destroyed, i + 1), "a destroy function for each");
	st = ext_stats();
	ASSERT_EQ(st->requests_destroyed, i + 1, "counted");
	ASSERT_EQ(skel->bss->kt_scan_destroyed_asked, (i + 1) * args.nr_pages,
		  "with the requests as they were posted");
	ASSERT_EQ(skel->bss->kt_scan_ran, 0, "no scan");
	if (env.verbosity > VERBOSE_NONE)
		fprintf(stderr, "kthread_end: request handed back %.1f ms after it was made, try %d\n",
			waited / 1e6, i + 1);
	/* The key is stalled: it declines, and the program ends its request. */
	ASSERT_EQ(run_prog(skel->progs.kt_post, &args, sizeof(args)), 4, "declined while stalled");
	/* The next thread asks, which ends the stall, and parks. It is woken for its request. */
	scan = ASSERT_OK(kt_run(skel->progs.kt_start, KT_SCAN), "start the next worker");
	if (!scan ||
	    !ASSERT_TRUE(reaches(&skel->bss->kt_parked[KT_SCAN], i + 2), "the next worker parked"))
		goto out;
	skel->bss->kt_no_wake = false;
	if (!ASSERT_EQ(run_prog(skel->progs.kt_post, &args, sizeof(args)), 0, "kt_post"))
		goto out;
	ASSERT_TRUE(reaches(&skel->bss->kt_scan_ran, 1), "the next worker ran the scan");
	skel->bss->kt_no_wake = true;
	scan = false;
	if (!ASSERT_OK(kt_run(skel->progs.kt_stop, KT_SCAN), "stop the next worker"))
		goto out;
	st = ext_stats();
	ASSERT_EQ(st->requests_handed_back, i + 1, "none handed back since");
	ASSERT_EQ(skel->bss->kt_scan_destroyed, i + 1, "and none destroyed");

	/* A folio, and the end of the executor thread. */
	args.nr_pages = 512;
	for (i = 0; i < 5; i++) {
		struct kt_stopper stopper = { .enqueued = skel->bss->kt_enqueued, .err = -1 };
		__u64 server = back[BACK_FOLIO][CAUSE_SERVER];

		exec = ASSERT_OK(kt_run(skel->progs.kt_start, KT_EXEC), "start the executor");
		if (!exec ||
		    !ASSERT_TRUE(reaches(&skel->bss->kt_parked[KT_EXEC], i + 1), "the executor parked"))
			goto out;
		skel->bss->kt_stall_ns = 10 * 1000 * 1000;
		if (!ASSERT_OK(pthread_create(&thread, NULL, kt_stopper, &stopper), "pthread_create"))
			goto out;
		err = run_prog(skel->progs.scan, &args, sizeof(args));
		pthread_join(thread, NULL);
		exec = false;
		if (!ASSERT_EQ(err, 0, "scan") || !ASSERT_OK(stopper.err, "stop the executor"))
			goto out;
		if (back[BACK_FOLIO][CAUSE_SERVER] > server)
			break;
	}
	if (!ASSERT_LT(i, 5, "the executor ended while a folio waited"))
		goto out;
	st = ext_stats();
	ASSERT_EQ(st->expired, back[BACK_FOLIO][CAUSE_SERVER] + back[BACK_FOLIO][CAUSE_LEASE],
		  "expired, by either cause");
	/* No executor was woken. Every folio came back from the keeper or at a join. */
	ASSERT_EQ(skel->bss->kt_wrote, 0, "no executor wrote");
	ASSERT_EQ(st->taken_back + st->expired, skel->bss->kt_enqueued, "every folio came back");
	ASSERT_EQ(skel->bss->kt_destroyed, st->unprepared + st->taken_back + st->expired,
		  "a destroy function for each");
	if (env.verbosity > VERBOSE_NONE)
		fprintf(stderr, "kthread_end: %llu folios to the executor, %llu back for the end of "
			"the server, %llu for the lease, %llu at a join, try %d\n",
			skel->bss->kt_enqueued, back[BACK_FOLIO][CAUSE_SERVER],
			back[BACK_FOLIO][CAUSE_LEASE], st->taken_back, i + 1);
out:
	skel->bss->kt_no_wake = false;
	skel->bss->kt_stall_ns = 0;
	if (scan)
		ASSERT_OK(kt_run(skel->progs.kt_stop, KT_SCAN), "stop the worker");
	if (exec)
		ASSERT_OK(kt_run(skel->progs.kt_stop, KT_EXEC), "stop the executor");
	bpf_link__destroy(tp);
	bpf_link__destroy(link);
	child_stop(&c);
}

/*
 * A BPF kthread stores pieces, and its end gives back what waits. piece_kt_start() of
 * progs/reclaim_ext.c creates the thread. It serves the queue "pieces" of a key and parks
 * when it finds the queue empty, which makes it the server of the key. piece() wakes it.
 *
 * For the end nobody wakes the thread, and the scanning task is held up for 10 ms in piece()
 * of the last piece of a folio, with the pieces of the folio in the queue. A thread of the
 * test stops the BPF kthread in that time. The keeper gives the pieces back at once, with
 * the end of the server as the cause, and the scanning task stores them at the join. No code
 * of the program runs for them, and the kernel counts them as expired. The key takes no
 * piece until a thread asks it again: piece() gets a decline for the folios that follow.
 *
 * In a guest that is slow the join comes first and takes the pieces back. The test tries
 * again then, five times.
 */
struct piece_stopper {
	__u64 enqueued;
	int err;
};

/* Stop the thread of the pieces as soon as a piece waits for it, or after 5 s. */
static void *piece_stopper(void *arg)
{
	struct { __u32 idx; } args = { KT_PIECE };
	LIBBPF_OPTS(bpf_test_run_opts, opts, .ctx_in = &args, .ctx_size_in = sizeof(args));
	struct piece_stopper *s = arg;
	int i;

	pin(nr_cpus > 2 ? 2 : nr_cpus - 1);
	for (i = 0; i < 100000 && *(volatile __u64 *)&skel->bss->piece_enqueued == s->enqueued; i++)
		usleep(50);
	s->err = bpf_prog_test_run_opts(bpf_program__fd(skel->progs.kt_stop), &opts) ?: opts.retval;
	return NULL;
}

/*
 * Reclaim a new child of @size in THPs through the extension that is attached, and have the
 * child read its memory back. Returns the THPs of the child, or -1.
 */
static long long pieces_kt_reclaim(size_t size, struct piece_stopper *stopper, const char *name)
{
	struct stats before, d;
	long long thps = -1;
	pthread_t thread;
	struct child c;
	char what[32];
	int err;

	stats_read(&before);
	if (!child_start(&c, size, true))
		goto out;
	stats_delta(&d, &before);
	if (!d.v[S_THP_FAULT_ALLOC]) {
		test__skip();
		goto out;
	}
	if (stopper && !ASSERT_OK(pthread_create(&thread, NULL, piece_stopper, stopper),
				  "pthread_create"))
		goto out;
	snprintf(what, sizeof(what), "%zuM", 2 * size / MB);
	err = reclaim(what);
	if (stopper)
		pthread_join(thread, NULL);
	if (!ASSERT_TRUE(!err || err == -EAGAIN, name) ||
	    !ASSERT_TRUE(child_do(&c, CHILD_CHECK), name))
		goto out;
	thps = d.v[S_THP_FAULT_ALLOC];
out:
	child_stop(&c);
	return thps;
}

static void test_pieces_kthread(void)
{
	struct piece_how how = {
		.map = skel->maps.reclaim_ext_cut, .nr = 4, .here = 0, .key = 7, .mode = PIECE_RUN,
		.fail_first = -1,
	};
	typeof(skel->bss->kt_back[0]) *back = skel->bss->kt_back;
	typeof(*piece_stats()) *ps = &skel->bss->pst;
	struct bpf_link *link = NULL, *tp = NULL;
	__u64 parks = 0, ran, declined;
	long long thps, cuts = 0;
	bool thread = false;
	const char *name;
	int i;

	if (nr_cpus < 3 || !zswap_was[0] || write_file(ZSWAP_ENABLED, "Y")) {
		test__skip();
		return;
	}
	pieces_reset(&how);
	memset(skel->bss->kt_parked, 0, sizeof(skel->bss->kt_parked));
	memset(skel->bss->kt_back, 0, sizeof(skel->bss->kt_back));
	link = bpf_map__attach_struct_ops(how.map);
	if (!ASSERT_OK_PTR(link, "attach"))
		goto out;
	tp = bpf_program__attach(skel->progs.kt_gone);
	if (!ASSERT_OK_PTR(tp, "attach the tracepoint"))
		goto out;

	/* The thread stores pieces: piece() wakes it for each. */
	name = "a BPF kthread stores pieces";
	thread = ASSERT_OK(run_prog(skel->progs.piece_kt_start, NULL, 0), "start the thread");
	if (!thread || !ASSERT_TRUE(reaches(&skel->bss->kt_parked[KT_PIECE], ++parks), "it parked"))
		goto out;
	skel->bss->piece_wake = true;
	thps = pieces_kt_reclaim(PIECES_SIZE, NULL, name);
	if (thps < 0)
		goto out;
	cuts += thps;
	piece_stats();
	ASSERT_EQ(ps->cuts, cuts, name);
	ASSERT_GT(ps->run, 0, name);
	ASSERT_EQ(skel->bss->piece_ran_tid, skel->bss->kt_tids[KT_PIECE], name);
	ASSERT_EQ(skel->bss->piece_dequeued + ps->taken_back, ps->enqueued, name);
	ASSERT_EQ(ps->run, skel->bss->piece_dequeued, name);
	ASSERT_EQ(ps->expired, 0, name);
	ASSERT_EQ(skel->bss->piece_declined, 0, name);
	if (env.verbosity > VERBOSE_NONE)
		fprintf(stderr, "%s: %llu cuts, %llu pieces, %llu enqueued, %llu stored by the thread, "
			"%llu taken back, %llu parks\n", name, ps->cuts, ps->pieces, ps->enqueued,
			ps->run, ps->taken_back, skel->bss->kt_parked[KT_PIECE]);
	thread = false;
	if (!ASSERT_OK(kt_run(skel->progs.kt_stop, KT_PIECE), "stop the thread"))
		goto out;

	/* The end of the thread, while the pieces of a folio wait for it. */
	name = "the end of the BPF kthread";
	skel->bss->piece_wake = false;
	skel->bss->cut_stall_ns = 10 * 1000 * 1000;
	ran = ps->run;
	for (i = 0; i < 5; i++) {
		struct piece_stopper stopper = { .enqueued = skel->bss->piece_enqueued, .err = -1 };

		thread = ASSERT_OK(run_prog(skel->progs.piece_kt_start, NULL, 0), "start the thread");
		if (!thread ||
		    !ASSERT_TRUE(reaches(&skel->bss->kt_parked[KT_PIECE], ++parks), "it parked"))
			goto out;
		thps = pieces_kt_reclaim(2 * THP_SIZE, &stopper, name);
		thread = false;
		if (thps < 0 || !ASSERT_OK(stopper.err, "stop the thread"))
			goto out;
		cuts += thps;
		if (back[BACK_PIECE][CAUSE_SERVER])
			break;
	}
	if (!ASSERT_LT(i, 5, "the thread ended while pieces waited"))
		goto out;
	piece_stats();
	ASSERT_EQ(ps->cuts, cuts, name);
	ASSERT_EQ(ps->expired, back[BACK_PIECE][CAUSE_SERVER], name);
	/* The queue has no lease of its own, and nothing else gives a piece back. */
	ASSERT_EQ(back[BACK_PIECE][CAUSE_LEASE] + back[BACK_PIECE][CAUSE_CLOSE] +
		  back[BACK_PIECE][CAUSE_DROP] + back[BACK_PIECE][CAUSE_REFUSED], 0, name);
	/* Nobody woke a thread: every piece came back from the keeper or at a join. */
	ASSERT_EQ(ps->run, ran, name);
	ASSERT_EQ(skel->bss->piece_dequeued + ps->taken_back + ps->expired, ps->enqueued, name);
	/* No code of the program ran for them. */
	ASSERT_EQ(skel->bss->piece_destroyed, 0, name);
	ASSERT_EQ(ps->failed, 0, name);
	if (env.verbosity > VERBOSE_NONE)
		fprintf(stderr, "%s: %llu pieces back for the end of the server, %llu at a join, "
			"%llu declined, try %d\n", name, ps->expired, ps->taken_back,
			skel->bss->piece_declined, i + 1);

	/* The key is stalled: it declines, and the scanning task stores every piece. */
	name = "a stalled key";
	skel->bss->cut_stall_ns = 0;
	declined = skel->bss->piece_declined;
	thps = pieces_kt_reclaim(2 * THP_SIZE, NULL, name);
	if (thps < 0)
		goto out;
	cuts += thps;
	ASSERT_EQ(skel->bss->piece_declined - declined, thps * how.nr, name);

	/* The next thread asks, which ends the stall, and stores pieces. */
	name = "the next BPF kthread";
	thread = ASSERT_OK(run_prog(skel->progs.piece_kt_start, NULL, 0), "start the next thread");
	if (!thread || !ASSERT_TRUE(reaches(&skel->bss->kt_parked[KT_PIECE], ++parks), "it parked"))
		goto out;
	skel->bss->piece_wake = true;
	declined = skel->bss->piece_declined;
	thps = pieces_kt_reclaim(PIECES_SIZE, NULL, name);
	if (thps < 0)
		goto out;
	cuts += thps;
	piece_stats();
	ASSERT_EQ(ps->cuts, cuts, name);
	ASSERT_EQ(skel->bss->piece_declined, declined, name);
	ASSERT_GT(ps->run, ran, name);
	ASSERT_EQ(skel->bss->piece_ran_tid, skel->bss->kt_tids[KT_PIECE], name);
	ASSERT_EQ(skel->bss->piece_dequeued + ps->taken_back + ps->expired, ps->enqueued, name);
	ASSERT_EQ(skel->bss->piece_bad, 0, name);
	/* The extension goes while the thread serves the key: the detach finds the queue empty. */
	bpf_link__destroy(link);
	link = NULL;
out:
	skel->bss->piece_wake = false;
	skel->bss->cut_stall_ns = 0;
	if (thread)
		ASSERT_OK(kt_run(skel->progs.kt_stop, KT_PIECE), "stop the thread");
	bpf_link__destroy(tp);
	bpf_link__destroy(link);
	write_file(ZSWAP_ENABLED, "N");
}

/* One extension at a time. */
static void test_busy(void)
{
	struct bpf_link *a, *b;

	a = bpf_map__attach_struct_ops(skel->maps.reclaim_ext);
	if (!ASSERT_OK_PTR(a, "attach"))
		return;
	b = bpf_map__attach_struct_ops(skel->maps.reclaim_null);
	if (!ASSERT_ERR_PTR(b, "attach second"))
		bpf_link__destroy(b);
	else
		ASSERT_EQ(errno, EBUSY, "EBUSY");
	bpf_link__destroy(a);
	b = bpf_map__attach_struct_ops(skel->maps.reclaim_null);
	ASSERT_OK_PTR(b, "attach after");
	bpf_link__destroy(b);
}

/*
 * While code of the extension has a folio, the kernel keeps a word in folio->lru.next. That
 * is the first word of the union of struct page, whose bit 0 is PageTail(). Another task that
 * looks the folio up by its first page reads it meanwhile: a fault that finds the folio in
 * the swap cache does. A word with bit 0 set has page_folio() take the page for a tail page,
 * and the fault goes on with a folio that is not one.
 *
 * One thread of the child pages its memory out in a loop while the other writes it back,
 * with an extension that takes its time over each folio. The extension reads the word at
 * the entry and after each kfunc that ends the folio. The test runs until LOOKUP_SWAPINS
 * pages came back, or for LOOKUP_SECS at most on a slow guest. It asserts the bit and not
 * the pace, and skips if there were too few faults to tell.
 */
#define LOOKUP_SWAPINS	2000
#define LOOKUP_SECS	20

static void test_lookup(void)
{
	struct bpf_link *link = NULL, *words[2] = {};
	struct stats before, d;
	struct child c;
	int i;

	counts_reset(MODE_SLOW);
	skel->bss->slow_ns = 50 * 1000;
	skel->bss->odd_entry = skel->bss->odd_end = skel->bss->words = 0;
	if (!child_start(&c, CHILD_SIZE, false))
		goto out;
	link = bpf_map__attach_struct_ops(skel->maps.reclaim_ext_sleeps);
	if (!ASSERT_OK_PTR(link, "attach"))
		goto out;
	words[0] = bpf_program__attach(skel->progs.word_finish);
	words[1] = bpf_program__attach(skel->progs.word_keep);
	if (!ASSERT_OK_PTR(words[0], "attach word_finish") ||
	    !ASSERT_OK_PTR(words[1], "attach word_keep"))
		goto out;
	stats_read(&before);
	child_do(&c, CHILD_STRESS);
	for (i = 0; i < LOOKUP_SECS * 10; i++) {
		usleep(100 * 1000);
		stats_read(&d);
		if (d.v[S_PSWPIN] - before.v[S_PSWPIN] >= LOOKUP_SWAPINS)
			break;
	}
	child_stop(&c);
	stats_delta(&d, &before);
	ASSERT_GT(skel->bss->words, 0, "words looked at");
	ASSERT_EQ(skel->bss->odd_entry, 0, "bit 0 at the entry");
	ASSERT_EQ(skel->bss->odd_end, 0, "bit 0 after the end");
	if (env.verbosity > VERBOSE_NONE || d.v[S_PSWPIN] < LOOKUP_SWAPINS)
		fprintf(stderr, "lookup: %llu entries, %lld swapped in, in %d ms\n",
			skel->bss->entries, d.v[S_PSWPIN], (i + 1) * 100);
	if (d.v[S_PSWPIN] < LOOKUP_SWAPINS / 10)
		test__skip();
out:
	bpf_link__destroy(words[0]);
	bpf_link__destroy(words[1]);
	bpf_link__destroy(link);
	child_stop(&c);
}

/*
 * A folio that a task waits for is not written. The child marks its memory cold, so that
 * reclaim takes each page at once, and then faults on each of its pages that reclaim has
 * unmapped, see faulter(). The extension holds YIELD_HOLDS folios at "prepared" for YIELD_NS
 * each. A fault in that time finds the folio in the swap cache, locked, and waits for it. The
 * faulter reads the page tables in a millisecond or less, so it comes to most of the folios
 * that are held. The test reclaims YIELD_PAGES pages, and skips if fewer than YIELD_SWAPINS
 * came back, which is too few faults to tell.
 */
#define YIELD_NS	(2 * 1000 * 1000)
#define YIELD_HOLDS	500
#define YIELD_PAGES	1024
#define YIELD_SWAPINS	64

/* The change of the counters, and what the requests counted for themselves. */
struct yield_run {
	struct stats d;
	__u64 req_yielded, req_entries, req_lists;
};

/*
 * Reclaim from a child that faults, with @map attached in @mode: with memory.reclaim, or with
 * requests of the program if @request. The faulter stops before the test checks the memory
 * of the child. Returns false if the subtest failed or skipped.
 */
static bool yield_run(struct bpf_map *map, int mode, bool request, struct yield_run *r,
		      const char *name)
{
	struct scan_args args = { .nr_pages = YIELD_PAGES, .swappiness = -1 };
	struct bpf_link *link = NULL;
	struct stats before;
	bool ret = false;
	struct child c;
	char what[32];
	int err, i;

	memset(r, 0, sizeof(*r));
	counts_reset(mode);
	skel->bss->slow_ns = YIELD_NS;
	skel->bss->slow_max = YIELD_HOLDS;
	if (!child_start(&c, CHILD_SIZE, false) || !ASSERT_TRUE(child_do(&c, CHILD_COLD), "cold"))
		goto out;
	link = bpf_map__attach_struct_ops(map);
	if (!ASSERT_OK_PTR(link, "attach") || !ASSERT_TRUE(child_do(&c, CHILD_FAULT), "faulter"))
		goto out;
	stats_read(&before);
	if (request) {
		/* A request is one pass, which may stop short. */
		for (i = 0; i < 4 && args.nr_pages; i++) {
			if (!ASSERT_EQ(run_prog(skel->progs.scan, &args, sizeof(args)), 0, name))
				goto out;
			r->req_yielded += skel->bss->req.yielded;
			r->req_entries += skel->bss->req.entries;
			r->req_lists += skel->bss->req.lists;
			args.nr_pages -= args.nr_pages < skel->bss->scan_reclaimed ?
					 args.nr_pages : skel->bss->scan_reclaimed;
		}
	} else {
		snprintf(what, sizeof(what), "%ld", YIELD_PAGES * page_size);
		err = reclaim(what);
		ASSERT_TRUE(!err || err == -EAGAIN, name);
	}
	stats_delta(&r->d, &before);
	/* The detach waits for the scans, so the counters of the extension are final. */
	bpf_link__destroy(link);
	link = NULL;
	if (!ASSERT_TRUE(child_do(&c, CHILD_QUIET) && child_do(&c, CHILD_CHECK), "child data"))
		goto out;
	if (env.verbosity > VERBOSE_NONE || r->d.v[S_PSWPIN] < YIELD_SWAPINS)
		fprintf(stderr, "%s: %llu entries, %llu prepared, %llu yielded, %llu written, "
			"%llu taken back, %llu held, %lld swapped in, %lld activated\n", name,
			ext_stats()->entries, ext_stats()->prepared, ext_stats()->yielded,
			ext_stats()->written, ext_stats()->taken_back, skel->bss->slowed,
			r->d.v[S_PSWPIN], r->d.v[S_PGACTIVATE]);
	if (r->d.v[S_PSWPIN] < YIELD_SWAPINS) {
		fprintf(stderr, "%s: too few pages swapped in to tell\n", name);
		test__skip();
		goto out;
	}
	ret = true;
out:
	bpf_link__destroy(link);
	child_stop(&c);
	skel->bss->slow_ns = skel->bss->slow_max = 0;
	return ret;
}

/*
 * The folios that list_sleeps() prepared went to the write kfunc, which wrote each one or
 * gave way. The kernel completed a folio that gave way inside the kfunc: it activated the
 * folio, and the end of the folio at "written" counted nothing. The end of every other folio
 * freed it or put it back.
 */
static void yield_written(const struct yield_run *r, const char *name)
{
	__u64 *out = skel->bss->outcome;
	typeof(*ext_stats()) *st = ext_stats();

	ASSERT_GT(st->yielded, 0, name);
	ASSERT_EQ(st->prepared, skel->bss->prepared, name);
	ASSERT_EQ(st->written + st->yielded, st->prepared, name);
	ASSERT_EQ(out[0] + out[1] + out[2] + out[3], st->prepared, name);
	ASSERT_GE(out[BPF_RECLAIM_NOT_WRITTEN], st->yielded, name);
	ASSERT_EQ(st->freed + st->put_back + st->yielded, st->prepared, name);
	ASSERT_LE(st->freed, out[BPF_RECLAIM_STORED], name);
	ASSERT_EQ(st->kept, 0, name);
	ASSERT_GE(r->d.v[S_PGACTIVATE], st->yielded, name);
}

/*
 * Both places where a write gives way: the write kfunc, and stage (c) of the kernel for a
 * folio that MODE_HOLD ended at "prepared". A request counts what gave way in its scan, and
 * nothing else scans.
 */
static void test_yield(void)
{
	typeof(*ext_stats()) *st;
	struct yield_run r;

	if (nr_cpus < 2) {
		test__skip();
		return;
	}
	if (yield_run(skel->maps.reclaim_ext_sleeps, MODE_HOLD_WRITE, false, &r, "yield, write"))
		yield_written(&r, "yield, write");

	if (yield_run(skel->maps.reclaim_ext_sleeps, MODE_HOLD, false, &r, "yield, stage (c)")) {
		st = ext_stats();
		ASSERT_GT(st->yielded, 0, "stage (c), yielded");
		ASSERT_LE(st->yielded, st->prepared, "stage (c), prepared");
		ASSERT_EQ(st->written + st->freed + st->put_back, 0, "stage (c), no write kfunc");
		ASSERT_GE(r.d.v[S_PGACTIVATE], st->yielded, "stage (c), activated");
	}

	if (yield_run(skel->maps.reclaim_ext_sleeps, MODE_HOLD_WRITE, true, &r, "yield, request")) {
		yield_written(&r, "yield, request");
		st = ext_stats();
		ASSERT_GT(r.req_yielded, 0, "request, yielded");
		ASSERT_LE(r.req_yielded, st->yielded, "request, no more than all");
		if (r.req_entries == st->entries)
			ASSERT_EQ(r.req_yielded, st->yielded, "request, all");
	}
}

/*
 * The same with an executor that writes, from requests. Each folio waits at "prepared" in
 * the batch of its scan for YIELD_NS times the folios before it, and then goes to the
 * executor, which writes it at once. A folio that the scan takes back is written by stage
 * (c), which may give way too. The executor's folios that gave way are counted for the request
 * at its join: the request counts them all, as nothing else scans, and they are more than the
 * scan itself could have.
 *
 * The task that waits has the folio before the write kfunc returns, whatever the executor does
 * with the folio next: it ends each folio that it wrote, lets its frame wait in "finish" with
 * @join, or ends it with interrupts off with @irqs_off. exec_write() looks at each folio that
 * a task waited for when it came to write it: the kfunc did not write it, and the wait was
 * over when the kfunc returned. Returns false if the subtest failed or skipped.
 */
static bool exec_yield_run(bool join, bool irqs_off, struct yield_run *r, const char *name)
{
	__u64 *out = skel->bss->exec_outcome, code, back, ended, waited;
	typeof(*ext_stats()) *st;
	bool ok;

	skel->bss->batch_k = 64;
	skel->bss->exec_key = 13;
	skel->bss->exec_pace_ns = YIELD_NS;
	skel->bss->walk_max = YIELD_HOLDS;
	skel->bss->exec_join = join;
	skel->bss->irqs_off = irqs_off;
	/* The executor is on CPU 1, and the child on a CPU of its own. */
	child_cpu = 2;
	ok = executors_start(1, EXEC_RUN) &&
	     yield_run(skel->maps.reclaim_ext_exec, MODE_NATIVE, true, r, name);
	executors_stop();
	child_cpu = 1;
	skel->bss->exec_pace_ns = 0;
	skel->bss->walk_max = 0;
	skel->bss->exec_join = false;
	skel->bss->irqs_off = false;
	if (!ok)
		return false;
	st = ext_stats();
	/* The folios that the code wrote, and those that came back to the scan at "prepared". */
	code = skel->bss->exec_ran + skel->bss->exec_declined;
	back = st->taken_back + st->expired + st->dropped;
	ASSERT_EQ(exec_failed, 0, "executor");
	ASSERT_GT(skel->bss->exec_ran, 0, "an executor wrote");
	ASSERT_EQ(st->resumed, st->prepared, "resumed");
	ASSERT_EQ(code + back, st->prepared, "written or back");
	ASSERT_GE(st->written + st->yielded, code, "the write kfunc wrote or gave way");
	ASSERT_LE(st->written + st->yielded, code + back, "and stage (c)");
	ASSERT_GE(out[BPF_RECLAIM_NOT_WRITTEN] + back, st->yielded, "not written");
	ASSERT_GT(st->yielded, back + skel->bss->exec_declined, "yielded in the executor");
	ASSERT_GT(r->req_yielded, 0, "request, yielded");
	ASSERT_LE(r->req_yielded, st->yielded, "request, no more than all");
	if (r->req_entries == st->entries)
		ASSERT_EQ(r->req_yielded, st->yielded, "request, counted at the join");
	/*
	 * The code ended every folio at "written" that it had the write of. The end of a
	 * folio that gave way there counts nothing: the kernel had completed the folio. Stage
	 * (c) counts no end, and up to @back of the folios that gave way did so there.
	 */
	ended = st->freed + st->put_back + st->yielded;
	ASSERT_GE(ended, code, "ended at written, or gave way");
	ASSERT_LE(ended, code + back, "and gave way in stage (c)");
	ASSERT_EQ(st->kept, 0, "no end kept a folio");
	ASSERT_GE(r->d.v[S_PGACTIVATE], st->yielded, "activated");
	/*
	 * A flag that is still set says that the folio stayed locked behind the kfunc, or that
	 * another task waits in the same queue of the kernel for another folio, which is rare.
	 */
	waited = skel->bss->exec_waited;
	ASSERT_GT(waited, 0, "an executor came to a folio that a task waited for");
	ASSERT_LE(waited, st->yielded, "each such folio gave way");
	ASSERT_EQ(skel->bss->exec_waited_written, 0, "none of them was written");
	ASSERT_LE(skel->bss->exec_waited_still * 8, waited, "the wait ended inside the kfunc");
	if (env.verbosity > VERBOSE_NONE)
		fprintf(stderr, "%s: %llu ran, %llu waited for, %llu still after the kfunc, "
			"%llu mapped at the join, %llu stored (%llu mapped at the join), "
			"%llu freed, %llu put back, %llu joined, %llu finished, %llu lists\n", name,
			skel->bss->exec_ran, waited, skel->bss->exec_waited_still,
			skel->bss->exec_waited_mapped, out[BPF_RECLAIM_STORED],
			skel->bss->exec_stored_mapped, st->freed, st->put_back,
			skel->bss->exec_joined, skel->bss->exec_finished, r->req_lists);
	return true;
}

static void test_exec_yield(void)
{
	struct yield_run r;

	if (nr_cpus < 3) {
		test__skip();
		return;
	}
	exec_yield_run(false, false, &r, "exec_yield");
}

/*
 * The task does not wait for the join of the scan. The child has one thread that faults. If
 * a folio stayed locked until the join, that thread would wait there for the first such folio
 * of a list, and no other folio of the list would give way. So more folios than lists gave
 * way only if the thread went on before the join.
 */
static void exec_yield_before_join(const struct yield_run *r)
{
	if (r->req_entries == ext_stats()->entries)
		ASSERT_GT(r->req_yielded, r->req_lists, "the task went on before the join");
}

/*
 * The executor lets the frame of every folio wait in "finish" after its write, and the scan
 * resumes each at its join, where the continuation ends the folio. No folio is locked while
 * it waits there. The kernel completed a folio that gave way inside the write kfunc, and the
 * write left every other folio unlocked. So the one thread of the child that faults does not
 * wait for a join: it maps the folios that it comes to and goes on to the next, which gives
 * way in turn. A fault has mapped the folio again when the join comes to it, which is the rest
 * of the pace of the scan later, or more.
 *
 * A folio that was stored and that the thread mapped again before the join is in use when
 * the continuation ends it. The end puts it back, and does not free it.
 */
static void test_exec_yield_join(void)
{
	__u64 *out = skel->bss->exec_outcome;
	typeof(*ext_stats()) *st;
	struct yield_run r;

	if (nr_cpus < 3) {
		test__skip();
		return;
	}
	if (!exec_yield_run(true, false, &r, "exec_yield_join"))
		return;
	st = ext_stats();
	ASSERT_EQ(skel->bss->exec_joined, skel->bss->exec_ran, "every folio waited in finish");
	ASSERT_EQ(st->joined, skel->bss->exec_joined, "and the join resumed it");
	ASSERT_EQ(skel->bss->exec_finished, 0, "the executor ended none");
	ASSERT_GE(skel->bss->exec_waited_mapped * 2, skel->bss->exec_waited,
		  "the task had the folio before the join");
	ASSERT_GE(st->put_back, skel->bss->exec_stored_mapped, "a mapped folio was put back");
	ASSERT_LE(st->freed + skel->bss->exec_stored_mapped, out[BPF_RECLAIM_STORED],
		  "and not freed");
	exec_yield_before_join(&r);
}

/*
 * The executor ends every folio with interrupts off. Such an end leaves the free and the
 * activation of a folio to the scan, which does them at its join. The folio is not locked
 * until then, so the thread of the child that faults does not wait for the join here either.
 * A folio that gave way has neither left: the kernel activated and unlocked it inside the
 * write kfunc, which runs with interrupts on, and the end only gives the folio back to its
 * scan. The scan counts the end of every other folio by what became of it.
 */
static void test_exec_yield_irqs_off(void)
{
	struct yield_run r;

	if (nr_cpus < 3) {
		test__skip();
		return;
	}
	if (!exec_yield_run(false, true, &r, "exec_yield_irqs_off"))
		return;
	ASSERT_EQ(skel->bss->exec_finished, skel->bss->exec_ran, "the executor ended each folio");
	ASSERT_EQ(skel->bss->exec_joined, 0, "none joined");
	exec_yield_before_join(&r);
}

/*
 * A folio at "written" is not locked. list_sleeps() holds YIELD_HOLDS folios there for
 * YIELD_NS each, after a write that stored them, and the child faults on its pages meanwhile.
 * A fault finds such a folio in the swap cache and maps it again, without a wait for the code.
 * So the code finds most of the folios that it held mapped when it comes to end them. The end
 * looks at the folio again, as the kernel does after its own write: the folio is in use, and
 * the end puts it back on the LRU and counts BPF_RECLAIM_STAT_PUT_BACK, where the outcome of
 * the write said that the folio was stored. The child has its data.
 */
static void test_written_mapped(void)
{
	__u64 *out = skel->bss->outcome, held, mapped;
	typeof(*ext_stats()) *st;
	struct yield_run r;

	if (nr_cpus < 2) {
		test__skip();
		return;
	}
	if (!yield_run(skel->maps.reclaim_ext_sleeps, MODE_WRITE_HOLD, false, &r, "written_mapped"))
		return;
	st = ext_stats();
	held = skel->bss->held_stored;
	mapped = skel->bss->held_mapped;
	ASSERT_GT(held, 0, "held at written");
	ASSERT_GE(mapped * 2, held, "a task mapped the folios that were held");
	ASSERT_GE(st->put_back, mapped, "the end put a mapped folio back");
	ASSERT_LE(st->freed + mapped, out[BPF_RECLAIM_STORED], "and did not free it");
	ASSERT_EQ(st->freed + st->put_back + st->yielded, st->prepared, "each end counted once");
	ASSERT_EQ(st->written + st->yielded, st->prepared, "written or gave way");
	ASSERT_EQ(st->kept, 0, "no end kept a folio");
	if (env.verbosity > VERBOSE_NONE)
		fprintf(stderr, "written_mapped: %llu prepared, %llu stored, %llu held, %llu mapped, "
			"%llu freed, %llu put back, %llu yielded\n", st->prepared,
			out[BPF_RECLAIM_STORED], held, mapped, st->freed, st->put_back, st->yielded);
}

/*
 * A case is one struct_ops map of progs/reclaim_ext_fail.c. The load fails with @msg in the
 * log, or succeeds if @msg is NULL.
 */
static const struct {
	const char *name;
	const char *msg;
} cases[] = {
	{ "case_ok_path" },
	{ "case_ok_keep" },
	{ "case_ok_throw" },
	{ "case_leak", "Unreleased reference" },
	{ "case_next_leak", "Unreleased reference" },
	{ "case_leak_prepared", "Unreleased reference" },
	{ "case_twice", "R1 type=scalar expected=" },
	{ "case_keep_after", "R1 type=scalar expected=" },
	{ "case_read_after", "invalid mem access 'scalar'" },
	{ "case_ask_after", "R1 type=scalar expected=" },
	{ "case_stores", "only read is supported" },
	{ "case_write_isolated",
	  "kfunc bpf_reclaim_write cannot be called while the invocation is at node isolated of path reclaim_folio" },
	{ "case_write_declined",
	  "kfunc bpf_reclaim_write cannot be called while the invocation is at node isolated of path reclaim_folio" },
	{ "case_write_twice",
	  "kfunc bpf_reclaim_write cannot be called while the invocation is at node written of path reclaim_folio" },
	{ "case_prepare_twice",
	  "kfunc bpf_reclaim_prepare cannot be called while the invocation is at node prepared of path reclaim_folio" },
	{ "case_prepare_written",
	  "kfunc bpf_reclaim_prepare cannot be called while the invocation is at node written of path reclaim_folio" },
	{ "case_write_maybe",
	  "kfunc bpf_reclaim_write cannot be called while the invocation is at node isolated of path reclaim_folio" },
	/* bpf_reclaim_prepare() sleeps, and it comes before the write. */
	{ "case_write_no_sleep", "program must be sleepable to call sleepable kfunc bpf_reclaim_prepare" },
	{ "case_ok_batch" },
	{ "case_ok_room" },
	{ "case_frame_fat",
	  "coro_frame of 200 bytes does not fit in its host: bpf_coro_frame_alloc_folio() has 192" },
	{ "case_batch_prepared",
	  "kfunc bpf_reclaim_prepare_enqueue cannot suspend the invocation at node prepared of path reclaim_folio" },
	{ "case_batch_then_end", "R1 type=scalar expected=" },
	{ "case_ok_batch_taken" },
	{ "case_batch_no_destroy",
	  "the coro_frame needs a destroy function in its second slot, so that queue prepare can take the invocation back" },
	{ "case_batch_destroy_leak", "Unreleased reference" },
	{ "case_batch_destroy_writes", "program must be sleepable to call sleepable kfunc bpf_reclaim_" },
	{ "case_cont_prepares",
	  "kfunc bpf_reclaim_prepare cannot be called while the invocation is at node prepared of path reclaim_folio" },
	{ "case_cont_leak", "Unreleased reference" },
	{ "case_ok_enqueue" },
	{ "case_ok_batch_enqueue" },
	{ "case_enqueue_isolated",
	  "kfunc bpf_reclaim_enqueue cannot suspend the invocation at node isolated of path reclaim_folio" },
	{ "case_enqueue_again",
	  "kfunc bpf_reclaim_enqueue needs a context with self, but this code runs in a context with task" },
	{ "case_exec_cont_leak", "Unreleased reference" },
	{ "case_exec_destroy_writes",
	  "program must be sleepable to call sleepable kfunc bpf_reclaim_write" },
	{ "case_dequeue_in_list", "calling kernel function bpf_reclaim_dequeue is not allowed" },
	{ "case_ok_join" },
	{ "case_join_prepared",
	  "kfunc bpf_reclaim_join_enqueue cannot suspend the invocation at node prepared of path reclaim_folio" },
	{ "next_in_syscall", "calling kernel function bpf_reclaim_next is not allowed" },
	{ "prepare_all_in_exec", "calling kernel function bpf_reclaim_prepare_all is not allowed" },
	{ "ok_scan" },
	{ "scan_leak", "Unreleased reference" },
	{ "scan_twice",
	  "kfunc bpf_reclaim_scan_run cannot be called while the invocation is at node scanned of path reclaim_scan" },
	{ "scan_read_after", "invalid mem access 'scalar'" },
	{ "scan_stores", "only read is supported" },
	{ "scan_no_sleep", "calling kernel function bpf_reclaim_request is not allowed" },
	{ "ok_executor" },
	{ "exec_leak", "Unreleased reference" },
	{ "round_end_in_hand", "cannot sleep with a continuation of queue exec" },
	{ "round_leak", "Unreleased reference" },
	{ "round_twice", "R1 type=scalar expected=" },
	{ "round_no_sleep", "calling kernel function bpf_reclaim_round_begin is not allowed" },
	{ "case_ok_scan_queue" },
	{ "case_ok_scan_back" },
	{ "case_ok_scan_room" },
	{ "case_scan_frame_fat",
	  "coro_frame of 72 bytes does not fit in its host: bpf_coro_frame_alloc_scan() has 64" },
	{ "case_scan_run_no_sleep",
	  "program must be sleepable to call sleepable kfunc bpf_reclaim_scan_run" },
	{ "case_scan_member_leak", "Unreleased reference" },
	{ "case_scan_enqueue_scanned",
	  "kfunc bpf_reclaim_scan_enqueue cannot suspend the invocation at node scanned of path reclaim_scan" },
	{ "case_scan_dequeue_in_scan",
	  "calling kernel function bpf_reclaim_scan_dequeue is not allowed" },
	{ "case_scan_request_in_scan", "calling kernel function bpf_reclaim_request is not allowed" },
	{ "case_scan_cont_leak", "Unreleased reference" },
	{ "case_scan_destroy_scans",
	  "program must be sleepable to call sleepable kfunc bpf_reclaim_scan_run" },
	{ "case_folio_scan_done",
	  "bpf_reclaim_scan_done R1 expected pointer to STRUCT bpf_reclaim_scan but R1 has a pointer to STRUCT folio" },
	{ "ok_worker" },
	{ "worker_leak", "Unreleased reference" },
	{ "worker_sleeps", "cannot sleep with a continuation of queue scan" },
	{ "ok_post" },
	{ "case_ok_cut" },
	{ "case_ok_cut_no_piece" },
	{ "case_ok_batch_cut" },
	{ "case_cut_isolated",
	  "kfunc bpf_reclaim_write_cut cannot be called while the invocation is at node isolated of path reclaim_folio" },
	{ "case_cut_twice",
	  "kfunc bpf_reclaim_write_cut cannot be called while the invocation is at node written of path reclaim_folio" },
	{ "case_cut_in_exec",
	  "kfunc bpf_reclaim_write_cut needs a context with self, but this code runs in a context with task" },
	{ "case_cut_no_sleep", "program must be sleepable to call sleepable kfunc bpf_reclaim_prepare" },
	{ "case_cut_leak", "Unreleased reference" },
	{ "case_ok_piece" },
	{ "case_ok_piece_room" },
	{ "case_ok_piece_back" },
	{ "case_piece_frame_fat",
	  "coro_frame of 64 bytes does not fit in its host: bpf_coro_frame_alloc_piece() has 56" },
	{ "case_piece_no_destroy", "parked coro_frame has no destroy function in its second slot" },
	{ "case_piece_destroy_leaks", "Unreleased reference" },
	{ "case_piece_destroy_stores",
	  "program must be sleepable to call sleepable kfunc bpf_reclaim_piece_run" },
	{ "case_piece_frame_holds", "deferred coro_frame holds a reference besides its host" },
	{ "case_piece_leak", "Unreleased reference" },
	{ "case_piece_twice", "R1 type=scalar expected=" },
	{ "case_piece_read_after", "invalid mem access 'scalar'" },
	{ "case_piece_stores", "only read is supported" },
	{ "case_piece_run_cut",
	  "kfunc bpf_reclaim_piece_run cannot be called while the invocation is at node cut of path reclaim_piece" },
	{ "case_piece_enqueue_handed",
	  "kfunc bpf_reclaim_piece_enqueue cannot suspend the invocation at node handed of path reclaim_piece" },
	{ "case_piece_cont_leak", "Unreleased reference" },
	{ "case_piece_dequeue_in_piece",
	  "calling kernel function bpf_reclaim_piece_dequeue is not allowed" },
	{ "case_piece_writes_folio", "R1 must be referenced or trusted" },
	{ "ok_piece_executor" },
	{ "piece_exec_leak", "Unreleased reference" },
	{ "piece_exec_sleeps", "cannot sleep with a continuation of queue pieces" },
	{ "piece_drop_as_folio",
	  "bpf_reclaim_drop R1 expected pointer to STRUCT bpf_reclaim_cont but R1 has a pointer to STRUCT bpf_reclaim_piece_cont" },
};

static void refused(const char *name, const char *msg)
{
	struct reclaim_ext_fail *fail = reclaim_ext_fail__open();
	struct bpf_program *prog;
	struct bpf_map *map;
	int err;

	if (!ASSERT_OK_PTR(fail, "reclaim_ext_fail__open"))
		return;
	bpf_object__for_each_map(map, fail->obj)
		if (bpf_map__type(map) == BPF_MAP_TYPE_STRUCT_OPS)
			bpf_map__set_autocreate(map, !strcmp(bpf_map__name(map), name));
	/* The program of case_x is x. Any other case is a program that is no member. */
	if (!strncmp(name, "case_", 5)) {
		prog = bpf_object__find_program_by_name(fail->obj, name + 5);
	} else {
		prog = bpf_object__find_program_by_name(fail->obj, name);
		if (prog)
			bpf_program__set_autoload(prog, true);
	}
	if (!ASSERT_OK_PTR(prog, name))
		goto out;
	log_buf[0] = 0;
	bpf_program__set_log_buf(prog, log_buf, sizeof(log_buf));
	err = reclaim_ext_fail__load(fail);
	if (!msg) {
		if (!ASSERT_OK(err, name))
			fprintf(stderr, "%s\n", log_buf);
	} else if (ASSERT_ERR(err, name) && !strstr(log_buf, msg)) {
		PRINT_FAIL("%s: the log does not say '%s'\n", name, msg);
		fprintf(stderr, "%s\n",
			log_buf + (strlen(log_buf) > 2000 ? strlen(log_buf) - 2000 : 0));
	}
out:
	reclaim_ext_fail__destroy(fail);
}

/*
 * A staged batch that is too large, and more records of cuts than an extension may ask for.
 * The map takes its values at the attachment, past the verifier.
 */
static void refused_values(const char *name)
{
	struct reclaim_ext_fail *fail = reclaim_ext_fail__open();
	struct bpf_map *map, *mine = NULL;
	struct bpf_link *link;

	if (!ASSERT_OK_PTR(fail, "reclaim_ext_fail__open"))
		return;
	bpf_object__for_each_map(map, fail->obj) {
		if (bpf_map__type(map) != BPF_MAP_TYPE_STRUCT_OPS)
			continue;
		if (!strcmp(bpf_map__name(map), name))
			mine = map;
		bpf_map__set_autocreate(map, map == mine);
	}
	if (!ASSERT_OK_PTR(mine, name) || !ASSERT_OK(reclaim_ext_fail__load(fail), name))
		goto out;
	link = bpf_map__attach_struct_ops(mine);
	if (!ASSERT_ERR_PTR(link, name))
		bpf_link__destroy(link);
	else
		ASSERT_EQ(errno, EINVAL, name);
out:
	reclaim_ext_fail__destroy(fail);
}

static void test_refused(void)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(cases); i++)
		refused(cases[i].name, cases[i].msg);
	refused_values("case_batch");
	refused_values("case_cuts");
	refused_values("case_flags");
}

/*
 * Load the program @name of progs/reclaim_ext_cap.c alone, with the map @map_name if it is a
 * member. Only owner() is loaded beside it: a program that asks a queue is bound to it, and
 * libbpf loads a bound program with a program that it is bound to. The loader has no
 * CAP_SYS_ADMIN if @drop is set. With @msg the load fails with -EPERM and @msg in the log.
 */
static void cap_one(const char *name, const char *map_name, bool drop, const char *msg)
{
	struct reclaim_ext_cap *cap = reclaim_ext_cap__open();
	struct bpf_program *prog, *other;
	struct bpf_map *map;
	__u64 caps = 0;
	int err;

	if (!ASSERT_OK_PTR(cap, "reclaim_ext_cap__open"))
		return;
	prog = bpf_object__find_program_by_name(cap->obj, name);
	if (!ASSERT_OK_PTR(prog, name))
		goto out;
	/* A member is loaded with its map. */
	bpf_object__for_each_program(other, cap->obj)
		bpf_program__set_autoload(other, other == prog || other == cap->progs.owner);
	bpf_object__for_each_map(map, cap->obj)
		if (bpf_map__type(map) == BPF_MAP_TYPE_STRUCT_OPS)
			bpf_map__set_autocreate(map, map_name && !strcmp(bpf_map__name(map), map_name));
	cap->bss->cgid = get_cgroup_id(CG);
	log_buf[0] = 0;
	bpf_program__set_log_buf(prog, log_buf, sizeof(log_buf));
	if (drop && !ASSERT_OK(cap_disable_effective(1ULL << CAP_SYS_ADMIN, &caps),
			       "drop CAP_SYS_ADMIN"))
		goto out;
	err = reclaim_ext_cap__load(cap);
	if (drop)
		ASSERT_OK(cap_enable_effective(caps, NULL), "restore CAP_SYS_ADMIN");
	if (!msg) {
		if (!ASSERT_OK(err, name))
			fprintf(stderr, "%s\n", log_buf);
	} else if (ASSERT_EQ(err, -EPERM, name) && !strstr(log_buf, msg)) {
		PRINT_FAIL("%s: the log does not say '%s'\n", name, msg);
		fprintf(stderr, "%s\n",
			log_buf + (strlen(log_buf) > 2000 ? strlen(log_buf) - 2000 : 0));
	}
out:
	reclaim_ext_cap__destroy(cap);
}

/*
 * The graphs of reclaim state CAP_SYS_ADMIN, which is capability 21. A program that takes
 * part in a path is loaded only by a task that has it: list(), scan() and piece() of an
 * extension, a program that calls a kfunc that is an edge of a path, and one that calls a
 * kfunc that the graph lists, which takes no folio, no request and no piece. A program that
 * takes no part is loaded without the capability.
 */
static void test_capability(void)
{
	static const struct {
		const char *name, *map, *msg;
	} parts[] = {
		{ "cap_list", "cap_list_ops", "of path reclaim_folio, which needs capability 21" },
		{ "cap_scan", "cap_scan_ops",
		  "the program is an entry of path reclaim_scan, which needs capability 21" },
		{ "cap_stat", NULL,
		  "the program calls a kfunc of path reclaim_folio, which needs capability 21" },
		{ "cap_round", NULL,
		  "the program calls a kfunc of path reclaim_folio, which needs capability 21" },
		{ "cap_request", NULL,
		  "the program calls a kfunc of path reclaim_scan, which needs capability 21" },
		{ "cap_piece", "cap_piece_ops",
		  "the program is an entry of path reclaim_piece, which needs capability 21" },
		{ "cap_piece_stat", NULL,
		  "the program calls a kfunc of path reclaim_piece, which needs capability 21" },
		{ "cap_piece_exec", NULL,
		  "the program calls a kfunc of path reclaim_piece, which needs capability 21" },
	};
	int i;

	for (i = 0; i < ARRAY_SIZE(parts); i++) {
		cap_one(parts[i].name, parts[i].map, true, parts[i].msg);
		cap_one(parts[i].name, parts[i].map, false, NULL);
	}
	cap_one("cap_none", NULL, true, NULL);
}

/*
 * What the size of the batch (K) and of the list of the scan (S) cost and gain, with
 * one task that reclaims and a child whose workers run on the other CPUs:
 *
 * - the megabytes that the task reclaims for each second, and for each second of its CPU;
 * - the TLB shootdown interrupts of the guest for each megabyte;
 * - the work of the workers while they are reclaimed from, against their work before;
 * - the folios prepared for each flush, which is the batch in effect, and the folios that
 *   had no write to do.
 *
 * The task makes requests to scan with lists of S folios, with an extension whose frames
 * wait in "prepare" for a batch of K, and whose continuations write: list_policy() of
 * progs/reclaim_ext.c, which does nothing else. Without an extension
 * the kernel flushes once for each folio. Cold: the workers do not touch what is reclaimed.
 * Warm: each worker writes to a random page of it every RECLAIM_EXT_WARM_US microseconds,
 * or of its first RECLAIM_EXT_WARM_MB megabytes if that is set. A run ends when it has
 * reclaimed the memory once, or RECLAIM_EXT_TARGET_MB megabytes if that is set: memory
 * that the workers bring back can be reclaimed many times over.
 *
 * By default this runs a few sizes on little memory, as a test that the knobs work.
 * RECLAIM_EXT_BATCH=full runs K in {1, 8, 32, 64, 128, 256, 512} by S in {0, 128, 256,
 * 512}, and no extension by the same S, cold and warm, on RECLAIM_EXT_MB megabytes,
 * RECLAIM_EXT_ROUNDS times each, and writes a line for each run to the file
 * RECLAIM_EXT_OUT. RECLAIM_EXT_LOADS=cold or warm runs one of the two. RECLAIM_EXT_COMP
 * names the compressor of the swap. RECLAIM_EXT_BATCH=compare runs batch_compare() in its
 * place. It is a measurement on a kernel that was built for one,
 * and a default kernel is not. It takes minutes, so it needs test_progs -w 0: the watchdog
 * of test_progs interrupts a subtest after two minutes.
 */
static long long tlb_shootdowns(void)
{
	static char buf[65536];
	long long sum = 0;
	char *line, *tok;
	ssize_t n, len = 0;
	int fd;

	fd = open("/proc/interrupts", O_RDONLY);
	if (fd < 0)
		return -1;
	/* A read gives a part of the file. */
	while (len < sizeof(buf) - 1 && (n = read(fd, buf + len, sizeof(buf) - 1 - len)) > 0)
		len += n;
	close(fd);
	if (!len)
		return -1;
	buf[len] = 0;
	line = strstr(buf, "TLB:");
	if (!line)
		return -1;
	line += 4;
	*strchrnul(line, '\n') = 0;
	for (tok = strtok(line, " "); tok && isdigit(*tok); tok = strtok(NULL, " "))
		sum += atoll(tok);
	return sum;
}

static __u64 work_sum(volatile __u64 *v)
{
	__u64 sum = 0;
	int i;

	for (i = 0; i < MAX_WORKERS; i++)
		sum += v[i];
	return sum;
}

static double thread_cpu(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

static __u64 work_max(volatile __u64 *v)
{
	__u64 max = 0;
	int i;

	for (i = 0; i < MAX_WORKERS; i++)
		max = v[i] > max ? v[i] : max;
	return max;
}

struct batch_run {
	double mb, secs, cpu, ipis, work_pct, k_eff, touch_us, touch_max_us;
	__u64 touches, prepared, flushes, unprepared, resumed;
	__u64 dequeued, taken_back;
};

static size_t batch_warm_size, batch_target;
/* The child runs on the CPU of the test and has no workers: no unmap leaves a flush. */
static bool batch_local;

/*
 * One run: reclaim the memory of a child once, with @map attached unless it is NULL. The
 * memory is a file that the child has read if @file, and the scan takes file folios alone
 * then.
 */
static bool batch_one(struct bpf_map *map, int k, __u32 list, int warm_us, size_t size, bool file,
		      struct batch_run *r)
{
	struct scan_args args = { .list = list, .swappiness = file ? 0 : -1 };
	__u64 target = (batch_target ?: size) / page_size, done = 0, ops0, ops1, t0, t1, tch0, tns0;
	typeof(*ext_stats()) *st;
	struct bpf_link *link = NULL;
	long long ipis0, ipis1;
	double base, during, cpu0;
	struct child c = { .pid = -1 };
	bool ok = false;
	int i, idle = 0;

	memset(r, 0, sizeof(*r));
	counts_reset(MODE_BATCH_WRITE);
	skel->bss->batch_k = k;
	memset(work, 0, sizeof(*work));
	if (file) {
		child_file = file_setup(size);
		if (!ASSERT_OK_FD(child_file, "file"))
			goto out;
	}
	child_cpu = batch_local ? 0 : 1;
	ok = child_start(&c, size, false);
	child_cpu = 1;
	if (!ok || (!batch_local && !child_do(&c, CHILD_WORK)))
		goto out;
	ok = false;
	if (map) {
		link = bpf_map__attach_struct_ops(map);
		if (!ASSERT_OK_PTR(link, "attach"))
			goto out;
	}
	/* The work of the workers before they are reclaimed from. */
	usleep(100 * 1000);
	work->warm_size = batch_warm_size;
	work->warm_us = warm_us;
	ops0 = work_sum(work->ops);
	t0 = now_ns();
	usleep(200 * 1000);
	base = (work_sum(work->ops) - ops0) * 1e9 / (now_ns() - t0);

	ipis0 = tlb_shootdowns();
	tch0 = work_sum(work->touches);
	tns0 = work_sum(work->touch_ns);
	memset((void *)work->touch_max_ns, 0, sizeof(work->touch_max_ns));
	ops0 = work_sum(work->ops);
	cpu0 = thread_cpu();
	t0 = now_ns();
	for (i = 0; i < 65536 && done < target && idle < 3; i++) {
		args.nr_pages = target - done;
		if (!ASSERT_EQ(run_prog(skel->progs.scan, &args, sizeof(args)), 0, "scan"))
			goto out;
		done += skel->bss->scan_reclaimed;
		idle = skel->bss->scan_reclaimed ? 0 : idle + 1;
	}
	t1 = now_ns();
	r->cpu = thread_cpu() - cpu0;
	ops1 = work_sum(work->ops);
	ipis1 = tlb_shootdowns();
	r->touches = work_sum(work->touches) - tch0;
	r->touch_us = r->touches ? (work_sum(work->touch_ns) - tns0) / 1e3 / r->touches : 0;
	r->touch_max_us = work_max(work->touch_max_ns) / 1e3;
	r->secs = (t1 - t0) / 1e9;
	r->mb = done * (double)page_size / MB;
	during = (ops1 - ops0) / r->secs;
	r->work_pct = base > 0 ? 100 * during / base : 0;
	r->ipis = r->mb > 0 ? (ipis1 - ipis0) / r->mb : 0;
	if (map) {
		st = ext_stats();
		r->prepared = st->prepared;
		r->flushes = st->flushes;
		r->k_eff = r->flushes ? (double)r->prepared / r->flushes : 0;
		r->unprepared = st->unprepared;
		r->resumed = st->resumed;
		r->dequeued = st->dequeued;
		r->taken_back = st->taken_back;
	}
	ok = r->mb > 0;
out:
	bpf_link__destroy(link);
	child_stop(&c);
	if (child_file >= 0)
		close(child_file);
	child_file = -1;
	return ok;
}

/* @arm is "none" without an extension, and names the extension otherwise. */
static void batch_line(FILE *f, const char *load, const char *arm, int k, __u32 list, int round,
		       const struct batch_run *r)
{
	fprintf(f, "%s\t%s\t%d\t%u\t%d\t%.1f\t%.1f\t%.1f\t%.1f\t%.1f\t%.2f\t%llu\t%llu\t"
		"%llu\t%llu\t%llu\t%.1f\t%.0f\t%llu\t%llu\n", load, arm,
		strcmp(arm, "none") ? k : 1, list, round, r->mb, r->mb / r->secs,
		r->cpu > 0 ? r->mb / r->cpu : 0,
		r->ipis, r->work_pct, r->k_eff, r->prepared, r->flushes, r->resumed, r->unprepared,
		r->touches, r->touch_us, r->touch_max_us, r->dequeued, r->taken_back);
	fflush(f);
}

/*
 * The constant policy against the kernel that it stands for: staged batches of 64 for every
 * folio. "none" is the kernel alone, which is that kernel if it was built with
 * DEFAULT_STAGED_FOLIOS 64. "batch" is the null extension with @batch 64: the kernel's own
 * path with batches of 64. "policy" is the extension whose frames wait in "prepare" for
 * batches of 64 and whose continuations write, with @batch 64, and "ext" is the same with
 * the counters that the other subtests read, which cost as much as the path. The loads are
 * cold and warm as above, "file": the memory is a file that the child has read, and no
 * extension is asked about its folios, and "local": the child is on the CPU of the test
 * alone, so no folio has a flush to wait for.
 * RECLAIM_EXT_ARMS names the arms to run, for a profile of one.
 */
static void batch_compare(FILE *f, int rounds, int warm_us, size_t size, const char *loads)
{
	const char *only = getenv("RECLAIM_EXT_ARMS");
	static const char * const names[] = { "cold", "warm", "file", "local" };
	const struct {
		const char *arm;
		struct bpf_map *map;
	} arms[] = {
		{ "none" },
		{ "batch", skel->maps.reclaim_null_b64 },
		{ "ext", skel->maps.reclaim_ext_batch_b64 },
		{ "policy", skel->maps.reclaim_policy_b64 },
	};
	struct batch_run r;
	int load, round, a;

	for (load = 0; load < ARRAY_SIZE(names); load++) {
		if (loads && !strstr(loads, names[load]))
			continue;
		for (round = 0; round < rounds; round++) {
			for (a = 0; a < ARRAY_SIZE(arms); a++) {
				if (only && !strstr(only, arms[a].arm))
					continue;
				batch_local = load == 3;
				if (ASSERT_TRUE(batch_one(arms[a].map, 64, 0, load == 1 ? warm_us : 0,
							  size, load == 2, &r), names[load]))
					batch_line(f, names[load], arms[a].arm, 64, 0, round, &r);
				batch_local = false;
			}
		}
	}
}

/*
 * What executors add to the constant policy. "none" is the kernel alone, and "policy" the
 * extension that prepares batches of RECLAIM_EXT_K folios and writes in the scanning task.
 * The arms "exec0" to "exec4" give each folio to the executors after the prepare of its
 * batch, with that many executors: with none, the scan takes every folio back at its join.
 * Executors are on the last EXEC_MAX CPUs and the child has no workers there, in every arm.
 * The scan takes RECLAIM_EXT_LIST folios off the LRU at a time.
 */
static void batch_exec(FILE *f, int rounds, int warm_us, size_t size, const char *loads)
{
	static const struct {
		const char *arm;
		int execs;
	} arms[] = {
		{ "none", -1 }, { "policy", -1 }, { "exec0", 0 }, { "exec1", 1 }, { "exec2", 2 },
		{ "exec4", 4 },
	};
	static const char * const names[] = { "cold", "warm" };
	int k = getenv("RECLAIM_EXT_K") ? atoi(getenv("RECLAIM_EXT_K")) : 64;
	__u32 list = getenv("RECLAIM_EXT_LIST") ? atoi(getenv("RECLAIM_EXT_LIST")) : 0;
	const char *only = getenv("RECLAIM_EXT_ARMS");
	struct bpf_map *map;
	struct batch_run r;
	int load, round, a;
	bool ok;

	if (!ASSERT_GT(nr_cpus, EXEC_MAX + 2, "CPUs for the executors"))
		return;
	child_workers = nr_cpus - 1 - EXEC_MAX;
	exec_busy = true;
	skel->bss->exec_key = 0;
	for (load = 0; load < ARRAY_SIZE(names); load++) {
		if (!strstr(loads ?: "cold", names[load]))
			continue;
		for (round = 0; round < rounds; round++) {
			for (a = 0; a < ARRAY_SIZE(arms); a++) {
				if (only && !strstr(only, arms[a].arm))
					continue;
				map = !a ? NULL : arms[a].execs < 0 ? skel->maps.reclaim_policy :
				      skel->maps.reclaim_policy_exec;
				if (arms[a].execs > 0 && !executors_start(arms[a].execs, EXEC_RUN))
					break;
				ok = batch_one(map, k, list, load ? warm_us : 0, size, false, &r);
				executors_stop();
				if (ASSERT_TRUE(ok, arms[a].arm))
					batch_line(f, names[load], arms[a].arm, k, list, round, &r);
			}
		}
	}
	child_workers = MAX_WORKERS;
	exec_busy = false;
}

static void test_batch_cost(void)
{
	static const int ks[] = { 1, 8, 32, 64, 128, 256, 512 };
	static const __u32 lists[] = { 0, 128, 256, 512 };
	const char *what = getenv("RECLAIM_EXT_BATCH") ?: "";
	bool full = !strcmp(what, "full"), compare = !strcmp(what, "compare");
	bool exec = !strcmp(what, "exec");
	struct bpf_map *policy = skel->maps.reclaim_policy;
	int rounds = getenv("RECLAIM_EXT_ROUNDS") ? atoi(getenv("RECLAIM_EXT_ROUNDS")) : 1;
	int warm_us = getenv("RECLAIM_EXT_WARM_US") ? atoi(getenv("RECLAIM_EXT_WARM_US")) : 400;
	size_t size = (getenv("RECLAIM_EXT_MB") ? atoi(getenv("RECLAIM_EXT_MB")) : 32) * MB;
	FILE *f = getenv("RECLAIM_EXT_OUT") ? fopen(getenv("RECLAIM_EXT_OUT"), "w") : NULL;
	const char *loads = getenv("RECLAIM_EXT_LOADS");
	struct batch_run r;
	int warm, round, i, j;

	if (nr_cpus < 2) {
		test__skip();
		return;
	}
	work = mmap(NULL, sizeof(*work), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS,
		    -1, 0);
	if (!ASSERT_NEQ(work, MAP_FAILED, "mmap"))
		return;
	if (!f)
		f = stderr;
	fprintf(f, "load\text\tK\tS\tround\tMB\tMB/s\tMB/cpu-s\tIPIs/MB\twork%%\tK_eff\t"
		"prepared\tflushes\tresumed\tunprepared\ttouches\t"
		"touch_us\ttouch_max_us\tdequeued\ttaken_back\n");
	if (getenv("RECLAIM_EXT_WARM_MB"))
		batch_warm_size = atoi(getenv("RECLAIM_EXT_WARM_MB")) * MB;
	if (getenv("RECLAIM_EXT_TARGET_MB"))
		batch_target = atoi(getenv("RECLAIM_EXT_TARGET_MB")) * MB;
	for (warm = 0; warm < (full ? 2 : 1) && !compare && !exec; warm++) {
		const char *load = warm ? "warm" : "cold";

		if (full && loads && strcmp(loads, load))
			continue;
		for (round = 0; round < rounds; round++) {
			for (j = 0; j < (full ? ARRAY_SIZE(lists) : 1); j++)
				if (ASSERT_TRUE(batch_one(NULL, 1, lists[j], warm ? warm_us : 0, size,
							  false, &r), load))
					batch_line(f, load, "none", 1, lists[j], round, &r);
			if (!full) {
				/* The knobs work: larger batches with a larger K and S. */
				double k64, k256;

				if (!ASSERT_TRUE(batch_one(policy, 64, 0, 0, size, false, &r), "K 64"))
					break;
				batch_line(f, load, "ext", 64, 0, round, &r);
				k64 = r.k_eff;
				if (!ASSERT_TRUE(batch_one(policy, 256, 256, 0, size, false, &r),
						 "K 256"))
					break;
				batch_line(f, load, "ext", 256, 256, round, &r);
				k256 = r.k_eff;
				ASSERT_GT(k64, 8, "batch in effect, K 64");
				ASSERT_GT(k256, k64, "batch in effect, K 256 and S 256");
				continue;
			}
			for (j = 0; j < ARRAY_SIZE(lists); j++)
				for (i = 0; i < ARRAY_SIZE(ks); i++)
					if (ASSERT_TRUE(batch_one(policy, ks[i], lists[j],
								  warm ? warm_us : 0, size, false, &r),
							load))
						batch_line(f, load, "ext", ks[i], lists[j], round, &r);
		}
	}
	if (compare)
		batch_compare(f, rounds, warm_us, size, loads);
	if (exec)
		batch_exec(f, rounds, warm_us, size, loads);
	if (f != stderr)
		fclose(f);
	munmap(work, sizeof(*work));
	work = NULL;
}

/*
 * What a folio costs the scanning task: the time of the writer of memory.reclaim for each
 * page that was reclaimed. Without an extension, with the null extension, with a prepare and
 * a flush for each folio, and with a list() that writes. RECLAIM_EXT_ROUNDS makes it a
 * measurement, and a default kernel is no place for one: the numbers that count are those of
 * a bench kernel.
 */
#define MAX_ROUNDS 15

static int cmp_double(const void *a, const void *b)
{
	double x = *(const double *)a, y = *(const double *)b;

	return x < y ? -1 : x > y;
}

static double cost_one(struct bpf_map *map, int mode)
{
	struct bpf_link *link = NULL;
	struct stats before, d;
	struct timespec t0, t1;
	struct child c;
	double ns = 0;

	counts_reset(mode);
	if (!child_start(&c, CHILD_SIZE, false))
		goto out;
	if (map) {
		link = bpf_map__attach_struct_ops(map);
		if (!ASSERT_OK_PTR(link, "attach"))
			goto out;
	}
	stats_read(&before);
	clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t0);
	reclaim("64M");
	clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t1);
	stats_delta(&d, &before);
	if (d.v[S_PGSTEAL] > 0)
		ns = ((t1.tv_sec - t0.tv_sec) * 1e9 + (t1.tv_nsec - t0.tv_nsec)) / d.v[S_PGSTEAL];
out:
	bpf_link__destroy(link);
	child_stop(&c);
	return ns;
}

static void test_cost(void)
{
	const struct {
		const char *name;
		struct bpf_map *map;
		int mode;
	} modes[] = {
		{ "native" },
		{ "null", skel->maps.reclaim_null },
		{ "prepare each", skel->maps.reclaim_ext_sleeps, MODE_PREPARE },
		{ "write", skel->maps.reclaim_ext_sleeps, MODE_WRITE },
	};
	int rounds = getenv("RECLAIM_EXT_ROUNDS") ? atoi(getenv("RECLAIM_EXT_ROUNDS")) : 3;
	static double v[ARRAY_SIZE(modes)][MAX_ROUNDS];
	int r, m;

	if (rounds < 1 || rounds > MAX_ROUNDS)
		rounds = 3;
	/* The modes in turn, so that what drifts drifts for all. */
	for (r = 0; r < rounds; r++)
		for (m = 0; m < ARRAY_SIZE(modes); m++)
			v[m][r] = cost_one(modes[m].map, modes[m].mode);
	for (m = 0; m < ARRAY_SIZE(modes); m++) {
		qsort(v[m], rounds, sizeof(double), cmp_double);
		ASSERT_GT(v[m][rounds / 2], 0, modes[m].name);
		fprintf(stderr, "reclaim_ext cost: %-14s %9.1f ns (%.1f-%.1f) of the scanning task "
			"per reclaimed page, median (range) of %d, guest\n", modes[m].name,
			v[m][rounds / 2], v[m][0], v[m][rounds - 1], rounds);
	}
}

void serial_test_reclaim_ext(void)
{
	cpu_set_t was;

	page_size = sysconf(_SC_PAGESIZE);
	nr_cpus = sysconf(_SC_NPROCESSORS_ONLN);
	if (access("/sys/class/zram-control/hot_add", F_OK)) {
		test__skip();
		return;
	}
	sched_getaffinity(0, sizeof(was), &was);
	pin(0);
	if (!swap_setup())
		goto out;
	if (!ASSERT_OK(setup_cgroup_environment(), "setup_cgroup_environment"))
		goto out;
	cg_fd = create_and_get_cgroup(CG);
	if (!ASSERT_OK_FD(cg_fd, "create_and_get_cgroup"))
		goto out;
	skel = reclaim_ext__open();
	if (!ASSERT_OK_PTR(skel, "reclaim_ext__open"))
		goto out;
	/*
	 * The programs of the executors, of the workers and of the BPF kthreads call the
	 * continuations of other programs of the object. They name those with __coro_prog(),
	 * and libbpf loads the named programs first and binds.
	 */
	if (!ASSERT_OK(reclaim_ext__load(skel), "reclaim_ext__load"))
		goto out;
	skel->bss->cgid = get_cgroup_id(CG);

	if (test__start_subtest("native"))
		test_native();
	if (test__start_subtest("keep"))
		test_keep();
	if (test__start_subtest("activate"))
		test_activate();
	if (test__start_subtest("prepare"))
		test_prepare();
	if (test__start_subtest("write"))
		test_write();
	if (test__start_subtest("written_keep"))
		test_written_keep();
	if (test__start_subtest("batch"))
		test_batch();
	if (test__start_subtest("batch_k"))
		test_batch_k();
	if (test__start_subtest("batch_no_flush"))
		test_batch_no_flush();
	if (test__start_subtest("batch_declined"))
		test_batch_declined();
	if (test__start_subtest("batch_left"))
		test_batch_left();
	if (test__start_subtest("batch_plain"))
		test_batch_plain();
	if (test__start_subtest("why"))
		test_why();
	if (test__start_subtest("thp"))
		test_thp();
	if (test__start_subtest("pieces"))
		test_pieces();
	if (test__start_subtest("pieces_join"))
		test_pieces_join();
	if (test__start_subtest("pieces_drop"))
		test_pieces_drop();
	if (test__start_subtest("pieces_lease"))
		test_pieces_lease();
	if (test__start_subtest("pieces_whole"))
		test_pieces_whole();
	if (test__start_subtest("pieces_fail"))
		test_pieces_fail();
	if (test__start_subtest("pieces_direct"))
		test_pieces_direct();
	if (test__start_subtest("pieces_record"))
		test_pieces_record();
	if (test__start_subtest("unwound"))
		test_unwound();
	if (test__start_subtest("scan"))
		test_scan();
	if (test__start_subtest("exec"))
		test_exec();
	if (test__start_subtest("exec_finish"))
		test_exec_finish();
	if (test__start_subtest("exec_join"))
		test_exec_join();
	if (test__start_subtest("exec_none"))
		test_exec_none();
	if (test__start_subtest("exec_drop"))
		test_exec_drop();
	if (test__start_subtest("exec_lease"))
		test_exec_lease();
	if (test__start_subtest("exec_wait"))
		test_exec_wait();
	if (test__start_subtest("exec_wait_lease"))
		test_exec_wait_lease();
	if (test__start_subtest("round"))
		test_round();
	if (test__start_subtest("request"))
		test_request();
	if (test__start_subtest("request_fold"))
		test_request_fold();
	if (test__start_subtest("request_drop"))
		test_request_drop();
	if (test__start_subtest("detach_requests"))
		test_detach_requests();
	if (test__start_subtest("high_async"))
		test_high_async();
	if (test__start_subtest("high_no_ext"))
		test_high_no_ext();
	if (test__start_subtest("scan_inline"))
		test_scan_inline();
	if (test__start_subtest("detach"))
		test_detach();
	if (test__start_subtest("busy"))
		test_busy();
	if (test__start_subtest("lookup"))
		test_lookup();
	if (test__start_subtest("refused"))
		test_refused();
	if (test__start_subtest("cost"))
		test_cost();
	if (test__start_subtest("batch_cost"))
		test_batch_cost();
	if (test__start_subtest("pieces_cost"))
		test_pieces_cost();
	if (test__start_subtest("scan_exact"))
		test_scan_exact();
	if (test__start_subtest("request_lease"))
		test_request_lease();
	if (test__start_subtest("high_lease"))
		test_high_lease();
	if (test__start_subtest("kthreads"))
		test_kthreads();
	if (test__start_subtest("exec_detach"))
		test_exec_detach();
	if (test__start_subtest("scan_lists"))
		test_scan_lists();
	if (test__start_subtest("kthread_end"))
		test_kthread_end();
	if (test__start_subtest("pieces_kthread"))
		test_pieces_kthread();
	if (test__start_subtest("declined"))
		test_declined();
	if (test__start_subtest("irqs_off"))
		test_irqs_off();
	if (test__start_subtest("exec_irqs_off"))
		test_exec_irqs_off();
	if (test__start_subtest("yield"))
		test_yield();
	if (test__start_subtest("exec_yield"))
		test_exec_yield();
	if (test__start_subtest("exec_yield_join"))
		test_exec_yield_join();
	if (test__start_subtest("exec_yield_irqs_off"))
		test_exec_yield_irqs_off();
	if (test__start_subtest("written_mapped"))
		test_written_mapped();
	if (test__start_subtest("capability"))
		test_capability();
out:
	reclaim_ext__destroy(skel);
	skel = NULL;
	if (cg_fd >= 0)
		close(cg_fd);
	cg_fd = -1;
	cleanup_cgroup_environment();
	swap_cleanup();
	sched_setaffinity(0, sizeof(was), &was);
}
