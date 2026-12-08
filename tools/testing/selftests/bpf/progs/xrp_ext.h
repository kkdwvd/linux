/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __XRP_EXT_H
#define __XRP_EXT_H

#define XRP_MAGIC	0x787270636861696eULL
#define NR_CHAINS	64
#define MAX_INDEX	64

/* A block of a chain on the device, see prog_tests/xrp_ext.c. */
struct xrp_block {
	__u64 magic;
	__u64 next;
	__u64 index;
};

/* The scratch page of read_xrp(): the blocks that the coroutine saw. */
struct xrp_state {
	__u64 hops;
	__u64 index[MAX_INDEX];
};

/* How a chain that a program started ended. */
enum {
	END_NONE,
	END_DATA,	/* at a block that names no next one */
	END_NODATA,	/* resumed with no block */
	END_DESTROYED,	/* the driver took the chain back */
};

#endif
