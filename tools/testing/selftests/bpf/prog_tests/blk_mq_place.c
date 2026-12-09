// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

/*
 * Attach struct bpf_blk_mq_ops to an nvme-tcp disk with a DEFAULT and a READ queue
 * (nvme connect -i 1 -W 1), against the kernel's own target over loopback with null_blk
 * behind it, and read from two threads at once: one of the RT I/O class, whose reads the
 * program leaves where the kernel puts them, on the READ queue, and one of the default
 * class, whose reads it places on the DEFAULT queue. An fentry program on
 * blk_mq_start_request() counts where each request of the disk leaves, by class and
 * queue type. Then the choices the kernel declines (a poll queue for reads that are not
 * polled, a CPU that does not exist), a second attachment, a disk that does not exist,
 * and the kernel's choice again once the program is detached.
 *
 * With NVMe multipath, which the kernel's target makes since it reports a subsystem of
 * several controllers, /dev/nvmeXnY is the head, which allocates no requests and hands each
 * bio on to the disk of a path, nvmeXcYnZ, hidden, without a block device or a device
 * number: the reads go to the head, the placement names the path's disk, and an attachment
 * to the head's device number is refused. Without multipath the placement is attached by
 * the disk's device number. A name that is no disk's is refused as well.
 */
#include <fcntl.h>
#include <pthread.h>
#include <dirent.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <test_progs.h>
#include "blk_mq_place.skel.h"

#define NQN "nqn.2026-11.org.kernel:bpf-blk-mq-place"
#define HOSTNQN "nqn.2026-11.org.kernel:bpf-blk-mq-place-host"
#define HOSTID "6b2f8d4e-3c5a-4b7f-9d0e-1f2a3b4c5d6e"
#define PORT "4431"
#define NVMET "/sys/kernel/config/nvmet"
#define SUBSYS NVMET "/subsystems/" NQN
#define PORTDIR NVMET "/ports/8"
#define LOAD_MS 400

/*
 * The disk member of the placement: the skeleton has no type for an array member of a
 * struct_ops and names it by its number, 3.
 */
#define PLACEMENT_DISK(skel) ((skel)->struct_ops.placement->__unsupported_3)

/* Mirrors the program's modes. */
enum { MODE_CLASSES, MODE_POLL, MODE_NO_CPU };
enum { RT, OTHER };
enum { DEFAULT, READ, POLL };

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

/* The kernel's target over loopback, null_blk's first device behind it. */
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

/*
 * The namespace of the controller to NQN: the block device to read, /dev/nvmeXnY, an empty
 * string if there is none yet, and in @disk the name of the disk whose queue allocates the
 * requests, its directory under the controller's: the same disk, whose device number then
 * is in *devt, or with multipath the path's disk nvmeXcYnZ, which has none, and *path set.
 */
static void find_dev(char *dev, size_t len, char *disk, size_t disk_len, dev_t *devt, bool *path)
{
	char path_name[256], nqn[256];
	struct dirent *e, *n;
	bool found = false;
	unsigned int ma, mi;
	DIR *d, *c;
	FILE *f;

	dev[0] = 0;
	disk[0] = 0;
	*devt = 0;
	d = opendir("/sys/class/nvme");
	if (!d)
		return;
	while ((e = readdir(d)) && !found) {
		if (strncmp(e->d_name, "nvme", 4))
			continue;
		snprintf(path_name, sizeof(path_name), "/sys/class/nvme/%s/subsysnqn", e->d_name);
		f = fopen(path_name, "r");
		if (!f)
			continue;
		found = fgets(nqn, sizeof(nqn), f) && !strncmp(nqn, NQN, strlen(NQN));
		fclose(f);
		if (!found)
			continue;
		snprintf(path_name, sizeof(path_name), "/sys/class/nvme/%s", e->d_name);
		c = opendir(path_name);
		while (c && (n = readdir(c))) {
			int a, b, ns, end = 0;

			if (sscanf(n->d_name, "nvme%dc%dn%d%n", &a, &b, &ns, &end) == 3 && !n->d_name[end]) {
				snprintf(dev, len, "/dev/nvme%dn%d", a, ns);
				*path = true;
			} else if (sscanf(n->d_name, "nvme%dn%d%n", &a, &ns, &end) == 2 && !n->d_name[end]) {
				snprintf(dev, len, "/dev/%s", n->d_name);
				*path = false;
			} else {
				continue;
			}
			snprintf(disk, disk_len, "%s", n->d_name);
			snprintf(path_name, sizeof(path_name), "/sys/class/nvme/%s/%s/dev", e->d_name, n->d_name);
			f = fopen(path_name, "r");
			if (f && fscanf(f, "%u:%u", &ma, &mi) == 2)
				*devt = makedev(ma, mi);
			if (f)
				fclose(f);
			break;
		}
		if (c)
			closedir(c);
	}
	closedir(d);
}

struct reader {
	const char *dev;
	size_t size;
	bool rt;
	volatile bool *stop;
	long ops, errors;
};

static void *read_loop(void *arg)
{
	struct reader *r = arg;
	unsigned int seed = r->size;
	void *buf;
	int fd;

	/* IOPRIO_WHO_PROCESS with 0: the calling thread; RT class, level 0 */
	if (r->rt && syscall(SYS_ioprio_set, 1, 0, 1 << 13)) {
		r->errors++;
		return NULL;
	}
	fd = open(r->dev, O_RDONLY | O_DIRECT);
	if (fd < 0 || posix_memalign(&buf, 4096, r->size)) {
		r->errors++;
		if (fd >= 0)
			close(fd);
		return NULL;
	}
	while (!*r->stop) {
		off_t off = (off_t)(rand_r(&seed) % 16384) * r->size;

		if (pread(fd, buf, r->size, off) == (ssize_t)r->size)
			r->ops++;
		else
			r->errors++;
	}
	free(buf);
	close(fd);
	return NULL;
}

/* A reader of the RT class (4 KiB) and one of the default class (16 KiB), for LOAD_MS. */
static void run_load(struct blk_mq_place *skel, const char *dev, struct reader *r)
{
	volatile bool stop = false;
	pthread_t th[2];
	int i;

	memset(skel->bss->started, 0, sizeof(skel->bss->started));
	skel->bss->calls = skel->bss->placed = 0;
	r[RT] = (struct reader){ .dev = dev, .size = 4096, .rt = true, .stop = &stop };
	r[OTHER] = (struct reader){ .dev = dev, .size = 16384, .stop = &stop };
	for (i = 0; i < 2; i++)
		pthread_create(&th[i], NULL, read_loop, &r[i]);
	usleep(LOAD_MS * 1000);
	stop = true;
	for (i = 0; i < 2; i++)
		pthread_join(th[i], NULL);
}

static void check_native(struct blk_mq_place *skel, struct reader *r, const char *what)
{
	__u64 (*s)[3] = skel->bss->started;

	ASSERT_EQ(r[RT].errors + r[OTHER].errors, 0, what);
	ASSERT_GT(r[RT].ops, 0, what);
	ASSERT_GT(r[OTHER].ops, 0, what);
	ASSERT_GT(s[RT][READ], 0, what);
	ASSERT_GT(s[OTHER][READ], 0, what);
	ASSERT_EQ(s[RT][DEFAULT] + s[OTHER][DEFAULT] + s[RT][POLL] + s[OTHER][POLL], 0, what);
}

/* A placement of its own for the disk @devt, or @name, which is to be refused with @err. */
static void attach_refused(dev_t devt, const char *name, int err, const char *what)
{
	struct blk_mq_place *skel = blk_mq_place__open();
	struct bpf_link *link;

	if (!ASSERT_OK_PTR(skel, "open"))
		return;
	skel->struct_ops.placement->dev = major(devt) << 20 | minor(devt);
	snprintf(PLACEMENT_DISK(skel), sizeof(PLACEMENT_DISK(skel)), "%s", name);
	if (ASSERT_OK(blk_mq_place__load(skel), "load")) {
		link = bpf_map__attach_struct_ops(skel->maps.placement);
		if (!ASSERT_ERR_PTR(link, what))
			bpf_link__destroy(link);
		else
			ASSERT_EQ(errno, err, what);
	}
	blk_mq_place__destroy(skel);
}

void test_blk_mq_place(void)
{
	struct blk_mq_place *skel = NULL;
	struct bpf_link *link = NULL, *again;
	char dev[64] = "", disk[32] = "";
	bool path = false;
	struct reader r[2];
	dev_t devt = 0;
	struct stat st;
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
	system("modprobe nvme-tcp >/dev/null 2>&1");
	if (!ASSERT_OK(system("nvme connect -t tcp -a 127.0.0.1 -s " PORT " -n " NQN
			      " --hostnqn " HOSTNQN " --hostid " HOSTID " -i 1 -W 1 >/dev/null"),
		       "nvme connect"))
		goto out;
	for (i = 0; i < 100; i++) {
		find_dev(dev, sizeof(dev), disk, sizeof(disk), &devt, &path);
		if (dev[0] && (path || devt) && !stat(dev, &st))
			break;
		usleep(50 * 1000);
	}
	if (!ASSERT_TRUE(dev[0] && (path || devt) && !stat(dev, &st), "namespace"))
		goto out;
	if (env.verbosity > VERBOSE_NONE)
		printf("reads through %s, requests of disk %s%s\n", dev, disk, path ? ", a multipath path" : "");
	if (path) {
		ASSERT_EQ(devt, 0, "the path's disk has no device number");
		attach_refused(st.st_rdev, "", EOPNOTSUPP, "attach to the multipath head");
	} else {
		ASSERT_EQ(st.st_rdev, devt, "the namespace's disk");
	}

	skel = blk_mq_place__open();
	if (!ASSERT_OK_PTR(skel, "open"))
		goto out;
	if (path)
		snprintf(PLACEMENT_DISK(skel), sizeof(PLACEMENT_DISK(skel)), "%s", disk);
	else
		skel->struct_ops.placement->dev = major(devt) << 20 | minor(devt);
	if (!ASSERT_OK(blk_mq_place__load(skel), "load"))
		goto out;
	snprintf(skel->bss->disk_name, sizeof(skel->bss->disk_name), "%s", disk);
	skel->links.start = bpf_program__attach(skel->progs.start);
	if (!ASSERT_OK_PTR(skel->links.start, "attach fentry"))
		goto out;

	run_load(skel, dev, r);
	check_native(skel, r, "the kernel's queues before the attachment");
	ASSERT_EQ(skel->bss->calls, 0, "no place() before the attachment");

	link = bpf_map__attach_struct_ops(skel->maps.placement);
	if (!ASSERT_OK_PTR(link, "attach struct_ops"))
		goto out;
	again = bpf_map__attach_struct_ops(skel->maps.placement);
	if (!ASSERT_ERR_PTR(again, "second attachment"))
		bpf_link__destroy(again);
	else
		ASSERT_EQ(errno, EBUSY, "second attachment busy");

	run_load(skel, dev, r);
	ASSERT_EQ(r[RT].errors + r[OTHER].errors, 0, "I/O errors with the placement");
	ASSERT_GT(skel->bss->calls, 0, "place() called");
	ASSERT_GT(skel->bss->placed, 0, "place() chose queues");
	ASSERT_GT(skel->bss->started[RT][READ], 0, "RT reads on the READ queue");
	ASSERT_EQ(skel->bss->started[RT][DEFAULT], 0, "no RT read on the DEFAULT queue");
	ASSERT_GT(skel->bss->started[OTHER][DEFAULT], 0, "other reads on the DEFAULT queue");
	ASSERT_EQ(skel->bss->started[OTHER][READ], 0, "no other read on the READ queue");
	ASSERT_NEQ(skel->bss->queue_of[RT], skel->bss->queue_of[OTHER], "two hardware queues");
	if (env.verbosity > VERBOSE_NONE)
		printf("RT reads %ld on hctx %llu, other reads %ld on hctx %llu; place() %llu, placed %llu\n",
		       r[RT].ops, skel->bss->queue_of[RT], r[OTHER].ops, skel->bss->queue_of[OTHER],
		       skel->bss->calls, skel->bss->placed);

	skel->bss->mode = MODE_POLL;
	run_load(skel, dev, r);
	check_native(skel, r, "a poll queue for reads that are not polled is declined");
	ASSERT_GT(skel->bss->placed, 0, "poll placements asked");

	skel->bss->mode = MODE_NO_CPU;
	run_load(skel, dev, r);
	check_native(skel, r, "a CPU there is not is declined");
	ASSERT_GT(skel->bss->placed, 0, "placements on no CPU asked");

	bpf_link__destroy(link);
	link = NULL;
	/* major 4095, minor 0xfffff: no such disk */
	attach_refused(makedev(4095, 0xfffff), "", ENODEV, "attach to no disk");
	attach_refused(0, "nvme9999n9999", ENODEV, "attach to no disk by name");

	bpf_link__destroy(link);
	link = NULL;
	skel->bss->mode = MODE_CLASSES;
	run_load(skel, dev, r);
	check_native(skel, r, "the kernel's queues after the detachment");
	ASSERT_EQ(skel->bss->calls, 0, "no place() after the detachment");
out:
	bpf_link__destroy(link);
	blk_mq_place__destroy(skel);
	system("nvme disconnect -n " NQN " >/dev/null 2>&1");
	target_down();
}
