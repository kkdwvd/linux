/* SPDX-License-Identifier: GPL-2.0 */
/*
 * XRP: a BPF function that the NVMe driver runs on each block a read brings in,
 * and that may have the driver read another block with the same command, see
 * read_xrp() and nvme_handle_cqe().
 */
#ifndef _LINUX_XRP_H
#define _LINUX_XRP_H

#include <linux/llist.h>
#include <linux/types.h>

struct bpf_prog;
struct page;
struct request;

/* What read_xrp() hands the direct read of a block device, in kiocb->private. */
struct xrp_args {
	char __user *scratch_buf;
	unsigned int bpf_fd;
};

/* The XRP state of a bio, valid IFF BIO_XRP is set. It is the start of a struct bpf_xrp_req. */
struct xrp_bio {
	struct bpf_prog *bpf_prog;
	struct page *scratch_page;
	sector_t partition_start_sector;
	int count;
};

/* Where a chain is. The NVMe driver and its kfuncs move it, see drivers/nvme/host/pci.c. */
enum xrp_req_state {
	XRP_REQ_NEW,	/* No read is out, and no code runs with the block of one. */
	XRP_REQ_WAITS,	/* A read is out. The frame waits for it in the queue "cq". */
	XRP_REQ_RUNS,	/* The read is over. Code of the program runs with the request. */
	XRP_REQ_NEXT,	/* That code suspended the frame into the read of the next block. */
	XRP_REQ_BH,	/* That code suspended the frame into the queue "bh". */
	XRP_REQ_OVER,	/* That code ended the chain. */
};

/**
 * struct bpf_xrp_req - a chain of reads that one request of an NVMe queue makes
 * @xrp: the XRP state of the bio of the request. @xrp.bpf_prog and @xrp.scratch_page are
 *	those of read_xrp(), and NULL in a chain that a program started.
 * @rq: the request of a chain that a program started, until it ends. NULL in read_xrp()'s
 *	chain, whose request is the block layer's.
 * @buf: the block that a chain of a program reads into, NULL in read_xrp()'s chain
 * @frame: the coroutine frame that waits: for the read, or for softirq
 * @prog: the program that the chain holds, from the first suspension that is kept to its
 *	end: see bpf_coro_keep_held(). A frame that waits has the reference, unless @doomed
 *	is set. The driver has it while it runs the frame. NULL if the chain holds none.
 * @block: what the last read brought in, NULL if it failed. bpf_xrp_data() reads it for the
 *	code that runs with the request. The driver sets it before each run, and whoever
 *	destroys @frame clears it first: a destroy function has no block.
 * @next: the byte offset of the block that the chain reads next
 * @state: an enum xrp_req_state
 * @doomed: @frame does not have the reference on @prog: its program is going away, see
 *	bpf_coro_keep(), or is another one. The driver destroys the frame.
 * @bh: links the requests that softirq serves
 *
 * This is the object of an invocation of the path "xrp", see drivers/nvme/host/xrp_graph.h.
 * A program holds it from bpf_xrp_req_alloc() or bpf_xrp_req_from_ctx() until it suspends a
 * coroutine frame that holds it, or ends it with bpf_xrp_req_free().
 *
 * A chain of read_xrp() has its request where its bio is, for as long as the read is out.
 * The request is there before the first completion, so that the completion allocates
 * nothing.
 */
struct bpf_xrp_req {
	struct xrp_bio xrp;
	struct request *rq;
	void *buf;
	void *frame;
	struct bpf_prog *prog;
	const void *block;
	u64 next;
	u8 state;
	bool doomed;
	struct llist_node bh;
};

#endif /* _LINUX_XRP_H */
