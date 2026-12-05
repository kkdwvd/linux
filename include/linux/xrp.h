/* SPDX-License-Identifier: GPL-2.0 */
/*
 * XRP: a BPF function that the NVMe driver runs on each block a read brings in,
 * and that may have the driver read another block with the same command, see
 * read_xrp() and nvme_handle_cqe().
 */
#ifndef _LINUX_XRP_H
#define _LINUX_XRP_H

#include <linux/types.h>

struct bpf_prog;
struct page;

/* What read_xrp() hands the direct read of a block device, in kiocb->private. */
struct xrp_args {
	char __user *scratch_buf;
	unsigned int bpf_fd;
};

/* The XRP state of a bio, valid IFF BIO_XRP is set. */
struct xrp_bio {
	struct bpf_prog *bpf_prog;
	struct page *scratch_page;
	sector_t partition_start_sector;
	int count;
};

#endif /* _LINUX_XRP_H */
