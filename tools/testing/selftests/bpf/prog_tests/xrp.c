// SPDX-License-Identifier: GPL-2.0
/*
 * XRP's chains on an NVMe namespace: the guest needs a QEMU NVMe disk with the serial
 * "xrpguest", which the test writes. Without one it skips.
 */
#define _GNU_SOURCE
#include <test_progs.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <linux/fs.h>

#include "xrp.skel.h"
#include "xrp_fail.skel.h"

#ifndef __NR_read_xrp
#define __NR_read_xrp 473
#endif

#define XRP_MAGIC 0x787270636861696eULL
#define XRP_SERIAL "xrpguest"
#define BLK 512
#define PAGE 4096

struct xrp_block {
	__u64 magic;
	__u64 next;
	__u64 index;
};

struct xrp_state {
	__u64 hops;
	__u64 index[64];
};

static long read_xrp(int fd, void *data, size_t count, off_t pos, int bpf_fd, void *scratch)
{
	return syscall(__NR_read_xrp, fd, data, count, pos, bpf_fd, scratch);
}

/* The path of the namespace whose controller has our serial, or NULL. */
static char *xrp_device(char *path, size_t len)
{
	struct dirent *ent;
	char buf[64];
	DIR *dir;
	FILE *f;

	dir = opendir("/sys/block");
	if (!dir)
		return NULL;
	while ((ent = readdir(dir))) {
		if (strncmp(ent->d_name, "nvme", 4))
			continue;
		snprintf(path, len, "/sys/block/%s/device/serial", ent->d_name);
		f = fopen(path, "r");
		if (!f)
			continue;
		if (fgets(buf, sizeof(buf), f) && !strncmp(buf, XRP_SERIAL, strlen(XRP_SERIAL))) {
			fclose(f);
			snprintf(path, len, "/dev/%s", ent->d_name);
			closedir(dir);
			return path;
		}
		fclose(f);
	}
	closedir(dir);
	return NULL;
}

static int write_block(int fd, off_t off, const struct xrp_block *block)
{
	void *buf;
	int err;

	if (posix_memalign(&buf, PAGE, BLK))
		return -ENOMEM;
	memset(buf, 0, BLK);
	memcpy(buf, block, sizeof(*block));
	err = pwrite(fd, buf, BLK, off) == BLK ? 0 : -errno;
	free(buf);
	return err;
}

/* Blocks 1..n at scattered offsets, each naming the next; the last names none. */
static off_t offset_of(int i)
{
	return (off_t)((i * 37) % 101 + 1) * 8 * BLK;
}

static int write_chain(int fd, int n)
{
	struct xrp_block block = { .magic = XRP_MAGIC };
	int i, err;

	for (i = 1; i <= n; i++) {
		block.index = i;
		block.next = i < n ? offset_of(i + 1) : 0;
		err = write_block(fd, offset_of(i), &block);
		if (err)
			return err;
	}
	return fsync(fd);
}

struct bufs {
	void *data;
	void *scratch;
};

static int bufs_init(struct bufs *b)
{
	if (posix_memalign(&b->data, PAGE, PAGE) || posix_memalign(&b->scratch, PAGE, PAGE))
		return -ENOMEM;
	memset(b->data, 0, PAGE);
	memset(b->scratch, 0, PAGE);
	return 0;
}

static void test_chain(int fd, struct xrp *skel)
{
	int prog = bpf_program__fd(skel->progs.chain), n = 10, i;
	struct xrp_state *state;
	struct xrp_block *last;
	struct bufs b = {};
	long ret;

	if (!ASSERT_OK(write_chain(fd, n), "write_chain") || !ASSERT_OK(bufs_init(&b), "bufs"))
		goto out;
	ret = read_xrp(fd, b.data, BLK, offset_of(1), prog, b.scratch);
	ASSERT_EQ(ret, BLK, "read_xrp");
	state = b.scratch;
	ASSERT_EQ(state->hops, n, "hops");
	for (i = 0; i < n; i++)
		ASSERT_EQ(state->index[i], i + 1, "index");
	last = b.data;
	ASSERT_EQ(last->index, n, "last block");

	/* The same read again, from the middle of the chain. */
	memset(b.scratch, 0, PAGE);
	ret = read_xrp(fd, b.data, BLK, offset_of(4), prog, b.scratch);
	ASSERT_EQ(ret, BLK, "read_xrp middle");
	ASSERT_EQ(state->hops, n - 3, "hops middle");
	ASSERT_EQ(state->index[0], 4, "first middle");
out:
	free(b.data);
	free(b.scratch);
}

/* A hop past the end of the namespace fails, and so does the read. */
static void test_failed_hop(int fd, struct xrp *skel)
{
	int prog = bpf_program__fd(skel->progs.chain);
	struct xrp_block block = { .magic = XRP_MAGIC, .index = 1 };
	struct xrp_state *state;
	struct bufs b = {};
	__u64 size;
	long ret;

	if (!ASSERT_OK(ioctl(fd, BLKGETSIZE64, &size), "size") || !ASSERT_OK(bufs_init(&b), "bufs"))
		goto out;
	block.next = size + 8 * BLK;
	if (!ASSERT_OK(write_block(fd, offset_of(1), &block), "write") ||
	    !ASSERT_OK(fsync(fd), "fsync"))
		goto out;
	ret = read_xrp(fd, b.data, BLK, offset_of(1), prog, b.scratch);
	ASSERT_EQ(ret, -1, "read_xrp");
	ASSERT_TRUE(errno == EIO || errno == EREMOTEIO, "errno");
	state = b.scratch;
	ASSERT_EQ(state->hops, 1, "hops");
out:
	free(b.data);
	free(b.scratch);
}

/* A next offset that is not a block of the namespace ends the chain where it is. */
static void test_unaligned_next(int fd, struct xrp *skel)
{
	int prog = bpf_program__fd(skel->progs.chain);
	struct xrp_block block = { .magic = XRP_MAGIC, .index = 7, .next = 8 * BLK + 100 };
	struct xrp_state *state;
	struct bufs b = {};
	long ret;

	if (!ASSERT_OK(bufs_init(&b), "bufs") ||
	    !ASSERT_OK(write_block(fd, offset_of(1), &block), "write") ||
	    !ASSERT_OK(fsync(fd), "fsync"))
		goto out;
	ret = read_xrp(fd, b.data, BLK, offset_of(1), prog, b.scratch);
	ASSERT_EQ(ret, BLK, "read_xrp");
	state = b.scratch;
	ASSERT_EQ(state->hops, 1, "hops");
	ASSERT_EQ(((struct xrp_block *)b.data)->index, 7, "block");
out:
	free(b.data);
	free(b.scratch);
}

/* A program that fails ends the chain: the read completes with what it read. */
static void test_program_fails(int fd, struct xrp *skel)
{
	int prog = bpf_program__fd(skel->progs.fails);
	struct xrp_block block = { .magic = XRP_MAGIC, .index = 3 };
	struct bufs b = {};
	long ret;

	if (!ASSERT_OK(bufs_init(&b), "bufs") ||
	    !ASSERT_OK(write_block(fd, offset_of(1), &block), "write") ||
	    !ASSERT_OK(fsync(fd), "fsync"))
		goto out;
	ret = read_xrp(fd, b.data, BLK, offset_of(1), prog, b.scratch);
	ASSERT_EQ(ret, BLK, "read_xrp");
	ASSERT_EQ(((struct xrp_state *)b.scratch)->hops, 1, "hops");
	ASSERT_EQ(((struct xrp_block *)b.data)->index, 3, "block");
out:
	free(b.data);
	free(b.scratch);
}

static void test_refused(const char *path, int fd, struct xrp *skel)
{
	int prog = bpf_program__fd(skel->progs.chain), buffered;
	struct bufs b = {};

	if (!ASSERT_OK(bufs_init(&b), "bufs"))
		goto out;
	errno = 0;
	ASSERT_EQ(read_xrp(fd, b.data + 512, BLK, 0, prog, b.scratch), -1, "unaligned data");
	ASSERT_EQ(errno, EINVAL, "errno");
	ASSERT_EQ(read_xrp(fd, b.data, BLK, 0, prog, b.scratch + 8), -1, "unaligned scratch");
	ASSERT_EQ(errno, EINVAL, "errno");
	ASSERT_EQ(read_xrp(fd, b.data, 2 * PAGE, 0, prog, b.scratch), -1, "two pages");
	ASSERT_EQ(errno, EINVAL, "errno");
	ASSERT_EQ(read_xrp(fd, b.data, BLK, 0, bpf_program__fd(skel->progs.not_xrp), b.scratch),
		  -1, "not an XRP program");
	ASSERT_EQ(errno, EINVAL, "errno");
	ASSERT_EQ(read_xrp(fd, b.data, BLK, 0, -1, b.scratch), -1, "no program");
	ASSERT_EQ(errno, EBADF, "errno");
	buffered = open(path, O_RDONLY);
	if (ASSERT_GE(buffered, 0, "open buffered")) {
		ASSERT_EQ(read_xrp(buffered, b.data, BLK, 0, prog, b.scratch), -1, "buffered");
		ASSERT_EQ(errno, EINVAL, "errno");
		close(buffered);
	}
	buffered = open("/proc/self/stat", O_RDONLY);
	if (ASSERT_GE(buffered, 0, "open file")) {
		ASSERT_EQ(read_xrp(buffered, b.data, BLK, 0, prog, b.scratch), -1, "not a device");
		ASSERT_EQ(errno, EINVAL, "errno");
		close(buffered);
	}
out:
	free(b.data);
	free(b.scratch);
}

void test_xrp(void)
{
	char path[PATH_MAX];
	struct xrp *skel;
	int fd;

	RUN_TESTS(xrp_fail);

	if (!xrp_device(path, sizeof(path))) {
		test__skip();
		return;
	}
	skel = xrp__open_and_load();
	if (!ASSERT_OK_PTR(skel, "xrp__open_and_load"))
		return;
	fd = open(path, O_RDWR | O_DIRECT);
	if (!ASSERT_GE(fd, 0, "open device"))
		goto out;

	if (test__start_subtest("chain"))
		test_chain(fd, skel);
	if (test__start_subtest("failed_hop"))
		test_failed_hop(fd, skel);
	if (test__start_subtest("unaligned_next"))
		test_unaligned_next(fd, skel);
	if (test__start_subtest("program_fails"))
		test_program_fails(fd, skel);
	if (test__start_subtest("refused"))
		test_refused(path, fd, skel);
	close(fd);
out:
	xrp__destroy(skel);
}
