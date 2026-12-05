// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char _license[] SEC("license") = "GPL";

#define REQ_OP_MASK	0xff
#define IOPRIO_CLASS_SHIFT	13
#define IOPRIO_CLASS_RT	1

enum {
	MODE_CLASSES,	/* reads of the RT class where the kernel puts them, the rest on DEFAULT */
	MODE_POLL,	/* everything on a poll queue: not for a request that is not polled */
	MODE_NO_CPU,	/* everything on a CPU there is not */
};

int mode;			/* set by the test */
char disk_name[32];		/* set by the test: the disk whose queue allocates the requests */
__u64 calls, placed;		/* place() calls, and those that chose a queue */
__u64 started[2][3];		/* requests of the disk started, by class (RT, other) and queue type */
__u64 queue_of[2];		/* the number of the hardware queue each class last started on */

SEC("struct_ops")
__u32 BPF_PROG(place, struct request_queue *q, __u32 opf, __u32 ioprio, __u32 cpu)
{
	__sync_fetch_and_add(&calls, 1);
	switch (mode) {
	case MODE_CLASSES:
		if ((opf & REQ_OP_MASK) == REQ_OP_READ && ioprio >> IOPRIO_CLASS_SHIFT == IOPRIO_CLASS_RT)
			return BPF_BLK_MQ_NATIVE;
		__sync_fetch_and_add(&placed, 1);
		return BPF_BLK_MQ_PLACED | HCTX_TYPE_DEFAULT << BPF_BLK_MQ_TYPE_SHIFT | cpu;
	case MODE_POLL:
		__sync_fetch_and_add(&placed, 1);
		return BPF_BLK_MQ_PLACED | HCTX_TYPE_POLL << BPF_BLK_MQ_TYPE_SHIFT | cpu;
	default:
		__sync_fetch_and_add(&placed, 1);
		return BPF_BLK_MQ_PLACED | HCTX_TYPE_DEFAULT << BPF_BLK_MQ_TYPE_SHIFT | BPF_BLK_MQ_CPU_MASK;
	}
}

SEC(".struct_ops.link")
struct bpf_blk_mq_ops placement = {
	.place = (void *)place,
};

/* Where each request of the disk leaves: the type and number of its hardware queue. */
SEC("fentry/blk_mq_start_request")
int BPF_PROG(start, struct request *rq)
{
	struct blk_mq_hw_ctx *hctx = rq->mq_hctx;
	unsigned int type, rt, i;
	char name[32] = {};

	if (!hctx || BPF_CORE_READ_STR_INTO(&name, rq, q, disk, disk_name) <= 0)
		return 0;
	for (i = 0; i < sizeof(name); i++) {
		if (name[i] != disk_name[i])
			return 0;
		if (!name[i])
			break;
	}
	rt = BPF_CORE_READ(rq, bio, bi_ioprio) >> IOPRIO_CLASS_SHIFT == IOPRIO_CLASS_RT ? 0 : 1;
	type = BPF_CORE_READ(hctx, type);
	if (type < 3)
		__sync_fetch_and_add(&started[rt][type], 1);
	queue_of[rt] = BPF_CORE_READ(hctx, queue_num);
	return 0;
}
