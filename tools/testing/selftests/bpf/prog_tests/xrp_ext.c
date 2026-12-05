// SPDX-License-Identifier: GPL-2.0
/*
 * XRP chains that a coroutine follows, on an NVMe namespace. The kernel needs the NVMe driver
 * for PCIe, and the guest a QEMU NVMe disk with the serial "xrpguest", which the test
 * writes. Without the disk only the verifier's part runs.
 */
#define _GNU_SOURCE
#include <test_progs.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <linux/fs.h>
#include <bpf/btf.h>

#include "progs/xrp_ext.h"
#include "xrp.skel.h"
#include "xrp_ext.skel.h"
#include "xrp_ext_fail.skel.h"
#include "xrp_ext_map.skel.h"

#ifndef __NR_read_xrp
#define __NR_read_xrp 473
#endif

#define XRP_SERIAL "xrpguest"
#define BLK 512
#define PAGE 4096
#define PKT_LEN 64
/* NVME_XRP_MAX_HOPS: the reads of one chain. */
#define MAX_HOPS 64

static char dev_path[PATH_MAX];

static long read_xrp(int fd, void *data, size_t count, off_t pos, int bpf_fd, void *scratch)
{
	return syscall(__NR_read_xrp, fd, data, count, pos, bpf_fd, scratch);
}

/* The kfuncs of the driver are in the kernel, or in its module. */
static bool xrp_kfuncs(void)
{
	struct btf *vmlinux = btf__load_vmlinux_btf(), *mod;
	bool found;

	if (!vmlinux)
		return false;
	found = btf__find_by_name_kind(vmlinux, "bpf_xrp_req_alloc", BTF_KIND_FUNC) > 0;
	if (!found) {
		mod = btf__load_module_btf("nvme", vmlinux);
		found = mod && btf__find_by_name_kind(mod, "bpf_xrp_req_alloc", BTF_KIND_FUNC) > 0;
		btf__free(mod);
	}
	btf__free(vmlinux);
	return found;
}

static bool xrp_device(void)
{
	struct dirent *ent;
	char path[PATH_MAX], buf[64];
	bool found = false;
	DIR *dir;
	FILE *f;

	dir = opendir("/sys/block");
	if (!dir)
		return false;
	while (!found && (ent = readdir(dir))) {
		if (strncmp(ent->d_name, "nvme", 4))
			continue;
		snprintf(path, sizeof(path), "/sys/block/%s/device/serial", ent->d_name);
		f = fopen(path, "r");
		if (!f)
			continue;
		if (fgets(buf, sizeof(buf), f) && !strncmp(buf, XRP_SERIAL, strlen(XRP_SERIAL))) {
			snprintf(dev_path, sizeof(dev_path), "/dev/%s", ent->d_name);
			found = true;
		}
		fclose(f);
	}
	closedir(dir);
	return found;
}

static int write_block(int fd, off_t off, __u64 next, __u64 index)
{
	struct xrp_block block = { .magic = XRP_MAGIC, .next = next, .index = index };
	void *buf;
	int err;

	if (posix_memalign(&buf, PAGE, BLK))
		return -ENOMEM;
	memset(buf, 0, BLK);
	memcpy(buf, &block, sizeof(block));
	err = pwrite(fd, buf, BLK, off) == BLK ? 0 : -errno;
	free(buf);
	return err;
}

/* The block i of the chain c, 1-based, at a scattered offset of the region of the chain. */
static off_t offset_of(int c, int i)
{
	return ((off_t)c * 1024 + (i * 37) % 101 + 1) * 8 * BLK;
}

static int write_chain(int fd, int c, int n)
{
	int i, err;

	for (i = 1; i <= n; i++) {
		err = write_block(fd, offset_of(c, i), i < n ? offset_of(c, i + 1) : 0, i);
		if (err)
			return err;
	}
	return 0;
}

/* A chain of one block that names itself: only the driver ends it. */
static int write_loop(int fd, int c)
{
	return write_block(fd, offset_of(c, 1), offset_of(c, 1), c);
}

static bool wait_for(volatile __u64 *counter, __u64 want, int ms)
{
	while (ms-- > 0) {
		if (*counter >= want)
			return true;
		usleep(1000);
	}
	return *counter >= want;
}

static int run_syscall(struct bpf_program *prog)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts);
	int err = bpf_prog_test_run_opts(bpf_program__fd(prog), &opts);

	return err ?: (int)opts.retval;
}

static int start_chain(struct xrp_ext *skel, int c, off_t addr)
{
	skel->bss->start_id = c;
	skel->bss->start_addr = addr;
	return run_syscall(skel->progs.start);
}

/* How many of the chains 0..n-1 have ended, in any way. */
static int nr_ended(struct xrp_ext *skel, int n)
{
	int c, ended = 0;

	for (c = 0; c < n; c++)
		ended += skel->bss->chain_end[c] != END_NONE;
	return ended;
}

/* Has the chain c ended, within ms? */
static bool wait_chain(struct xrp_ext *skel, int c, int ms)
{
	while (ms-- > 0) {
		if (skel->bss->chain_end[c] != END_NONE)
			return true;
		usleep(1000);
	}
	return skel->bss->chain_end[c] != END_NONE;
}

static bool wait_chains(struct xrp_ext *skel, int n, int ms)
{
	while (ms-- > 0) {
		if (nr_ended(skel, n) == n)
			return true;
		usleep(1000);
	}
	return nr_ended(skel, n) == n;
}

static __u32 prog_id(struct bpf_program *prog)
{
	struct bpf_prog_info info = {};
	__u32 len = sizeof(info);

	if (!ASSERT_OK(bpf_prog_get_info_by_fd(bpf_program__fd(prog), &info, &len), "get_info"))
		return 0;
	return info.id;
}

/* The kernel frees a program when nothing holds it and none of its frames is left. */
static bool released(__u32 id)
{
	__u32 next;
	int i;

	for (i = 0; i < 20000; i++) {
		if (bpf_prog_get_next_id(id - 1, &next) || next != id)
			return true;
		usleep(1000);
	}
	return ASSERT_LT(i, 20000, "the program is released");
}

/*
 * The program of read_xrp() takes the request of the read on the first block, and starts a
 * coroutine that follows the chain.
 */
static void test_read_entry(int fd, struct xrp_ext *skel)
{
	struct xrp_state *state;
	void *data, *scratch;
	int i, n = 12;
	long ret;

	if (!ASSERT_OK(write_chain(fd, 0, n), "write") || !ASSERT_OK(fsync(fd), "fsync"))
		return;
	if (posix_memalign(&data, PAGE, PAGE) || posix_memalign(&scratch, PAGE, PAGE))
		return;
	memset(scratch, 0, PAGE);
	ret = read_xrp(fd, data, BLK, offset_of(0, 1), bpf_program__fd(skel->progs.read_entry),
		       scratch);
	ASSERT_EQ(ret, BLK, "read_xrp");
	state = scratch;
	ASSERT_EQ(state->hops, n, "hops");
	for (i = 0; i < n; i++)
		ASSERT_EQ(state->index[i], i + 1, "index");
	ASSERT_EQ(((struct xrp_block *)data)->index, n, "last block");
	free(data);
	free(scratch);
}

/* A read has one request: the program that took it and ended the chain gets no second one. */
static void test_read_twice(int fd, struct xrp_ext *skel)
{
	struct xrp_state *state;
	void *data, *scratch;
	long ret;

	if (!ASSERT_OK(write_chain(fd, 0, 3), "write") || !ASSERT_OK(fsync(fd), "fsync"))
		return;
	if (posix_memalign(&data, PAGE, PAGE) || posix_memalign(&scratch, PAGE, PAGE))
		return;
	memset(scratch, 0, PAGE);
	ret = read_xrp(fd, data, BLK, offset_of(0, 1), bpf_program__fd(skel->progs.read_twice),
		       scratch);
	ASSERT_EQ(ret, BLK, "read_xrp");
	state = scratch;
	ASSERT_EQ(state->hops, 1, "the program ran");
	ASSERT_EQ(skel->bss->opened_twice, 0, "opened twice");
	/* The program ended the chain, so the driver read no block after the first. */
	ASSERT_EQ(((struct xrp_block *)data)->index, 1, "first block");
	free(data);
	free(scratch);
}

/* Chains that a program starts, many at once, each followed to its end. */
static void test_chains(int fd, struct xrp_ext *skel)
{
	int c, nr = 16;

	for (c = 0; c < nr; c++)
		if (!ASSERT_OK(write_chain(fd, c, c + 1), "write"))
			return;
	if (!ASSERT_OK(fsync(fd), "fsync"))
		return;
	for (c = 0; c < nr; c++)
		if (!ASSERT_OK(start_chain(skel, c, offset_of(c, 1)), "start"))
			return;
	if (!ASSERT_TRUE(wait_chains(skel, nr, 10000), "all ended"))
		return;
	for (c = 0; c < nr; c++) {
		ASSERT_EQ(skel->bss->chain_end[c], END_DATA, "end");
		ASSERT_EQ(skel->bss->chain_ends[c], 1, "ended once");
		ASSERT_EQ(skel->bss->chain_hops[c], c + 1, "hops");
		ASSERT_EQ(skel->bss->chain_last[c], c + 1, "last");
	}
}

/*
 * A read past the end of the namespace fails, and the coroutine is resumed with no block. A
 * first read at an offset that is not that of a block does not start, and the driver takes
 * the chain back.
 */
static void test_failed_hop(int fd, struct xrp_ext *skel)
{
	__u64 size;

	if (!ASSERT_OK(ioctl(fd, BLKGETSIZE64, &size), "size") ||
	    !ASSERT_OK(write_block(fd, offset_of(1, 1), size + 8 * BLK, 1), "write") ||
	    !ASSERT_OK(fsync(fd), "fsync"))
		return;
	if (!ASSERT_OK(start_chain(skel, 1, offset_of(1, 1)), "start") ||
	    !ASSERT_TRUE(wait_chain(skel, 1, 10000), "ended"))
		return;
	ASSERT_EQ(skel->bss->chain_end[1], END_NODATA, "end");
	ASSERT_EQ(skel->bss->chain_ends[1], 1, "ended once");
	ASSERT_EQ(skel->bss->chain_hops[1], 1, "hops");

	ASSERT_OK(start_chain(skel, 0, offset_of(0, 1) + 100), "unaligned start");
	ASSERT_TRUE(wait_chain(skel, 0, 10000), "unaligned ended");
	ASSERT_EQ(skel->bss->chain_end[0], END_DESTROYED, "unaligned end");
	ASSERT_EQ(skel->bss->chain_ends[0], 1, "unaligned ended once");
	ASSERT_EQ(skel->bss->chain_hops[0], 0, "unaligned hops");

	/* An unaligned next block ends a chain in the same way, after its first read. */
	if (!ASSERT_OK(write_block(fd, offset_of(2, 1), offset_of(2, 2) + 100, 1), "write") ||
	    !ASSERT_OK(fsync(fd), "fsync"))
		return;
	if (!ASSERT_OK(start_chain(skel, 2, offset_of(2, 1)), "start") ||
	    !ASSERT_TRUE(wait_chain(skel, 2, 10000), "ended"))
		return;
	ASSERT_EQ(skel->bss->chain_end[2], END_DESTROYED, "unaligned next end");
	ASSERT_EQ(skel->bss->chain_ends[2], 1, "unaligned next ended once");
	ASSERT_EQ(skel->bss->chain_hops[2], 1, "unaligned next hops");
}

/* A chain that never ends has MAX_HOPS reads. The driver takes it back at the next one. */
static void test_bound(int fd, struct xrp_ext *skel)
{
	if (!ASSERT_OK(write_loop(fd, 2), "write") || !ASSERT_OK(fsync(fd), "fsync"))
		return;
	if (!ASSERT_OK(start_chain(skel, 2, offset_of(2, 1)), "start") ||
	    !ASSERT_TRUE(wait_chain(skel, 2, 20000), "ended"))
		return;
	ASSERT_EQ(skel->bss->chain_end[2], END_DESTROYED, "end");
	ASSERT_EQ(skel->bss->chain_ends[2], 1, "ended once");
	ASSERT_EQ(skel->bss->chain_hops[2], MAX_HOPS, "hops");
}

/* Requests that are taken and given back without a read leave the queue as it was. */
static void test_round_trip(struct xrp_ext *skel)
{
	int i;

	for (i = 0; i < 4096; i++)
		if (!ASSERT_OK(run_syscall(skel->progs.req_round_trip), "round trip"))
			return;
}

static int run_xdp(struct xrp_ext *skel, int n)
{
	__u8 pkt[PKT_LEN] = {};
	LIBBPF_OPTS(bpf_test_run_opts, opts,
		    .data_in = pkt,
		    .data_size_in = sizeof(pkt),
		    .flags = BPF_F_TEST_XDP_LIVE_FRAMES,
		    .repeat = n,
		    .batch_size = n);

	pkt[12] = 0x88;
	pkt[13] = 0xb5;
	return bpf_prog_test_run_opts(bpf_program__fd(skel->progs.xdp_lookup), &opts);
}

/* Lookups off the wire: the frame is in the packet, and the reply goes out from softirq. */
static void test_xdp(int fd, struct xrp_ext *skel)
{
	int n = 8;

	if (!ASSERT_OK(write_chain(fd, 3, 5), "write") || !ASSERT_OK(fsync(fd), "fsync"))
		return;
	skel->bss->start_addr = offset_of(3, 1);
	if (!ASSERT_OK(run_xdp(skel, n), "test_run live"))
		return;
	ASSERT_EQ(skel->bss->xdp_kept, n, "kept");
	ASSERT_TRUE(wait_for(&skel->bss->xdp_replied, n, 10000), "replied");
	ASSERT_EQ(skel->bss->xdp_hops, 5 * n, "hops");
	ASSERT_EQ(skel->bss->xdp_nodata, 0, "nodata");
	ASSERT_EQ(skel->bss->xdp_destroyed, 0, "destroyed");
}

static int write_sysfs(const char *fmt, const char *dev, const char *val)
{
	char path[PATH_MAX];
	int fd, err;

	snprintf(path, sizeof(path), fmt, dev);
	fd = open(path, O_WRONLY);
	if (fd < 0)
		return -errno;
	err = write(fd, val, strlen(val)) < 0 ? -errno : 0;
	close(fd);
	return err;
}

/*
 * A controller reset with chains in flight. Each chain ends once: with no block, or taken
 * back by the driver.
 */
static void test_reset(int fd, struct xrp_ext *skel)
{
	int c, nr = 32;

	for (c = 0; c < nr; c++)
		if (!ASSERT_OK(write_loop(fd, c), "write"))
			return;
	if (!ASSERT_OK(fsync(fd), "fsync"))
		return;
	for (c = 0; c < nr; c++)
		if (!ASSERT_OK(start_chain(skel, c, offset_of(c, 1)), "start"))
			return;
	ASSERT_OK(write_sysfs("/sys/block/%s/device/reset_controller", dev_path + 5, "1"), "reset");
	if (!ASSERT_TRUE(wait_chains(skel, nr, 20000), "all ended"))
		return;
	for (c = 0; c < nr; c++) {
		ASSERT_NEQ(skel->bss->chain_end[c], END_DATA, "end");
		ASSERT_EQ(skel->bss->chain_ends[c], 1, "ended once");
	}
}

static struct xrp_ext *setup(int fd)
{
	struct xrp_ext *skel = xrp_ext__open_and_load();

	if (!ASSERT_OK_PTR(skel, "load"))
		return NULL;
	skel->bss->dev_fd = fd;
	if (!ASSERT_OK(run_syscall(skel->progs.dev_get), "dev_get")) {
		xrp_ext__destroy(skel);
		return NULL;
	}
	return skel;
}

/*
 * The descriptors of the programs close with chains in flight. The frames hold their
 * programs. Each chain ends once, at its bound, and each packet is given back.
 */
static void test_closed(int fd)
{
	struct xrp_ext *skel = setup(fd);
	int bss_fd = -1, zero = 0, c, nr = 16, n = 8;
	struct xrp_ext__bss bss = {};
	__u32 id, xdp_id;

	if (!skel)
		return;
	bss_fd = dup(bpf_map__fd(skel->maps.bss));
	id = prog_id(skel->progs.start);
	xdp_id = prog_id(skel->progs.xdp_lookup);
	if (!ASSERT_GE(bss_fd, 0, "bss_fd") || !id || !xdp_id)
		goto destroy;
	for (c = 0; c < nr; c++)
		if (!ASSERT_OK(write_loop(fd, c), "write"))
			goto destroy;
	if (!ASSERT_OK(fsync(fd), "fsync"))
		goto destroy;
	for (c = 0; c < nr; c++)
		if (!ASSERT_OK(start_chain(skel, c, offset_of(c, 1)), "start"))
			goto destroy;
	skel->bss->start_addr = offset_of(0, 1);
	ASSERT_OK(run_xdp(skel, n), "test_run live");
	xrp_ext__destroy(skel);
	if (!released(id) || !released(xdp_id) ||
	    !ASSERT_OK(bpf_map_lookup_elem(bss_fd, &zero, &bss), "bss"))
		goto out;
	for (c = 0; c < nr; c++) {
		ASSERT_EQ(bss.chain_end[c], END_DESTROYED, "end");
		ASSERT_EQ(bss.chain_ends[c], 1, "ended once");
		ASSERT_EQ(bss.chain_hops[c], MAX_HOPS, "hops");
	}
	ASSERT_EQ(bss.xdp_kept, n, "kept");
	ASSERT_EQ(bss.xdp_destroyed, n, "packets given back");
	ASSERT_EQ(bss.xdp_hops, 0, "hops of replies");
	ASSERT_EQ(bss.xdp_replied, 0, "replied");
	goto out;
destroy:
	xrp_ext__destroy(skel);
out:
	if (bss_fd >= 0)
		close(bss_fd);
}

/*
 * A program suspends a frame into the first read when its last reference is gone. The
 * callback of a bpf_wq does that: it runs with no reference to its program. The driver
 * cannot keep that frame until a read completes, and it must not free it either: only the
 * destroy function gives back what the frame holds. The driver runs it, and the program is
 * not freed before.
 */
static void test_going(int fd)
{
	struct xrp_ext *skel = setup(fd);
	int bss_fd = -1, go_fd = -1, works_fd = -1, zero = 0, c = 5, i;
	struct xrp_ext__bss bss = {};
	__u64 one = 1;
	__u32 id, next;

	if (!skel)
		return;
	bss_fd = dup(bpf_map__fd(skel->maps.bss));
	go_fd = dup(bpf_map__fd(skel->maps.go));
	works_fd = dup(bpf_map__fd(skel->maps.works));
	id = prog_id(skel->progs.start_wq);
	if (!ASSERT_GE(bss_fd, 0, "bss_fd") || !ASSERT_GE(go_fd, 0, "go_fd") ||
	    !ASSERT_GE(works_fd, 0, "works_fd") || !id ||
	    !ASSERT_OK(write_chain(fd, c, 3), "write") || !ASSERT_OK(fsync(fd), "fsync")) {
		xrp_ext__destroy(skel);
		goto out;
	}
	skel->bss->start_id = c;
	skel->bss->start_addr = offset_of(c, 1);
	if (!ASSERT_OK(run_syscall(skel->progs.start_wq), "start_wq")) {
		xrp_ext__destroy(skel);
		goto out;
	}
	for (i = 0; i < 2000 && !READ_ONCE(skel->bss->wq_holds); i++)
		usleep(1000);
	if (!ASSERT_EQ(skel->bss->wq_holds, 1, "the callback has its frame")) {
		xrp_ext__destroy(skel);
		goto out;
	}
	/* The reference of the bpf_wq goes, and then all the others. */
	ASSERT_OK(bpf_map_delete_elem(works_fd, &zero), "delete the bpf_wq");
	xrp_ext__destroy(skel);
	usleep(300000);
	ASSERT_OK(bpf_prog_get_next_id(id - 1, &next), "get_next_id");
	ASSERT_EQ(next, id, "the program waits for its callback");
	if (ASSERT_OK(bpf_map_lookup_elem(bss_fd, &zero, &bss), "bss")) {
		ASSERT_EQ(bss.wq_done, 0, "the callback has the frame");
		ASSERT_EQ(bss.chain_ends[c], 0, "ended under the callback");
	}
	ASSERT_OK(bpf_map_update_elem(go_fd, &zero, &one, 0), "go");
	if (released(id) && ASSERT_OK(bpf_map_lookup_elem(bss_fd, &zero, &bss), "bss")) {
		ASSERT_EQ(bss.wq_done, 1, "the callback suspended the frame");
		ASSERT_EQ(bss.chain_end[c], END_DESTROYED, "the destroy function ran");
		ASSERT_EQ(bss.chain_ends[c], 1, "ended once");
		ASSERT_EQ(bss.chain_hops[c], 0, "hops");
	}
out:
	if (bss_fd >= 0)
		close(bss_fd);
	if (go_fd >= 0)
		close(go_fd);
	if (works_fd >= 0)
		close(works_fd);
}

/*
 * Is the key of the path on? The line of the path in debugfs says so. -1 if nothing does.
 */
static int key_on(void)
{
	char line[256];
	int on = -1;
	FILE *f;

	f = fopen("/sys/kernel/debug/bpf_computation_graphs", "r");
	if (!f)
		return -1;
	while (on < 0 && fgets(line, sizeof(line), f)) {
		if (!strstr(line, " xrp of struct "))
			continue;
		if (strstr(line, " key=on"))
			on = 1;
		else if (strstr(line, " key=off"))
			on = 0;
	}
	fclose(f);
	return on;
}

/* A program that is freed gives up its part of the key after a grace period and a work item. */
static bool key_goes_off(void)
{
	int i;

	for (i = 0; i < 20000 && key_on() == 1; i++)
		usleep(1000);
	return key_on() == 0;
}

/* A plain XRP program follows the chain 0 of @n blocks, and names each next block itself. */
static void plain_chain(int fd, struct xrp *plain, int n, const char *when)
{
	struct xrp_state *state;
	void *data, *scratch;
	long ret;
	int i;

	if (posix_memalign(&data, PAGE, PAGE) || posix_memalign(&scratch, PAGE, PAGE))
		return;
	memset(scratch, 0, PAGE);
	ret = read_xrp(fd, data, BLK, offset_of(0, 1), bpf_program__fd(plain->progs.chain),
		       scratch);
	ASSERT_EQ(ret, BLK, when);
	state = scratch;
	ASSERT_EQ(state->hops, n, "hops");
	for (i = 0; i < n; i++)
		ASSERT_EQ(state->index[i], i + 1, "index");
	ASSERT_EQ(((struct xrp_block *)data)->index, n, "last block");
	free(data);
	free(scratch);
}

/*
 * The key of the path is on while a program that calls a kfunc of the graph is loaded, and
 * the driver looks at the request of a read only then. A plain XRP program calls none. It
 * follows its chain while the key is off, while a program of the path is loaded beside it,
 * and when that program is gone again. A coroutine follows the same chain in between.
 */
static void test_key(int fd)
{
	struct xrp *plain = xrp__open_and_load();
	struct xrp_ext *skel;
	/* test_read_entry() writes the chain 0 again, with 12 blocks. */
	int n = 12;

	if (!ASSERT_OK_PTR(plain, "load the plain program"))
		return;
	if (!ASSERT_OK(write_chain(fd, 0, n), "write") || !ASSERT_OK(fsync(fd), "fsync"))
		goto out;
	if (!ASSERT_GE(key_on(), 0, "debugfs has the key of the path") ||
	    !ASSERT_TRUE(key_goes_off(), "off with a plain program alone"))
		goto out;
	plain_chain(fd, plain, n, "read_xrp, key off");

	skel = setup(fd);
	if (!skel)
		goto out;
	ASSERT_EQ(key_on(), 1, "on while a program of the path is loaded");
	plain_chain(fd, plain, n, "read_xrp, key on");
	test_read_entry(fd, skel);
	plain_chain(fd, plain, n, "read_xrp after a coroutine");
	xrp_ext__destroy(skel);

	ASSERT_TRUE(key_goes_off(), "off when the program is freed");
	plain_chain(fd, plain, n, "read_xrp, key off again");
out:
	xrp__destroy(plain);
}

void test_xrp_ext(void)
{
	struct xrp_ext *skel;
	int fd;

	if (!xrp_kfuncs()) {
		test__skip();
		return;
	}

	RUN_TESTS(xrp_ext_fail);
	RUN_TESTS(xrp_ext_map);

	if (!xrp_device()) {
		test__skip();
		return;
	}
	fd = open(dev_path, O_RDWR | O_DIRECT);
	if (!ASSERT_GE(fd, 0, "open device"))
		return;

#define SUBTEST(name, ...)						\
	if (test__start_subtest(#name)) {				\
		skel = setup(fd);					\
		if (skel) {						\
			test_##name(__VA_ARGS__);			\
			xrp_ext__destroy(skel);				\
		}							\
	}
	SUBTEST(read_entry, fd, skel);
	SUBTEST(read_twice, fd, skel);
	SUBTEST(chains, fd, skel);
	SUBTEST(failed_hop, fd, skel);
	SUBTEST(bound, fd, skel);
	SUBTEST(round_trip, skel);
	SUBTEST(xdp, fd, skel);
	SUBTEST(reset, fd, skel);
	if (test__start_subtest("closed"))
		test_closed(fd);
	if (test__start_subtest("going"))
		test_going(fd);
	if (test__start_subtest("key"))
		test_key(fd);
	close(fd);
}
