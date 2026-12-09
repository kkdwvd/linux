// SPDX-License-Identifier: GPL-2.0
/*
 * Where a disk's requests go, chosen by a BPF struct_ops.
 *
 * blk-mq puts a request on the hardware queue of its operation's type that serves the
 * submitting CPU (blk_mq_map_queue()), and nothing can make it choose another: a
 * program that wants one class of an application's requests to leave through other
 * queues than another class's on the same CPU has nowhere to say so. With struct
 * bpf_blk_mq_ops attached to a disk, the allocation of each of the disk's reads and
 * writes asks its place() where the request goes: the kernel's choice, or a CPU and a
 * type of hardware queue, whose queue then takes the request.
 *
 * The question is asked where the request's tag is about to be taken, after the
 * kernel's choice and its depth limits, in __blk_mq_alloc_requests(): a placed request
 * marks its hardware queue busy as the kernel's choice was marked. The disk's requests
 * are allocated one at a time while it is attached: a plug caches no request of it,
 * whose queue would have been chosen for another bio. Requests a plug cached before the
 * attachment are taken as the kernel takes them. With nothing attached the place is
 * what it was compiled to, plus a jump label, blk_mq_place_key. place() is called
 * through a static call that the attachment points at its trampoline.
 */
#include <linux/bpf.h>
#include <linux/bpf_coro.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/blk-mq.h>
#include <linux/blkdev.h>
#include <linux/ioprio.h>
#include <linux/static_call.h>

#include "blk.h"
#include "blk-mq.h"

/**
 * enum bpf_blk_mq_place - what bpf_blk_mq_ops.place() returns
 * @BPF_BLK_MQ_NATIVE: the queue the kernel chose
 * @BPF_BLK_MQ_CPU_MASK: the CPU of a placed request
 * @BPF_BLK_MQ_TYPE_SHIFT: where the type of a placed request's hardware queue
 *	(enum hctx_type: 0 default, 1 read, 2 poll) is
 * @BPF_BLK_MQ_PLACED: the queue of that type that serves that CPU
 */
enum bpf_blk_mq_place {
	BPF_BLK_MQ_NATIVE	= 0,
	BPF_BLK_MQ_CPU_MASK	= 0xffff,
	BPF_BLK_MQ_TYPE_SHIFT	= 16,
	BPF_BLK_MQ_PLACED	= 1 << 30,
};

/**
 * struct bpf_blk_mq_ops - where the requests of a disk go
 * @place: A read or write of the disk @q is being allocated, by the task that submits
 *	it, on @cpu, for operation @opf (its REQ_OP_ and flags), with that task's I/O
 *	priority @ioprio. Returns BPF_BLK_MQ_NATIVE for the queue of the operation's type
 *	that serves @cpu, or BPF_BLK_MQ_PLACED with a type and a CPU. The kernel keeps its
 *	own choice for a CPU that is not online, a type the disk has no queues of, and a
 *	poll queue for a request that is not polled, or another queue for one that is.
 *	Flushes, FUA writes, reserved requests and a queue with an elevator are the
 *	kernel's. No request exists yet, so the member is not an entry of a computation
 *	graph (Documentation/bpf/computation_graph.rst) and has no kfuncs. Its return
 *	value is an end: the kernel completes the request natively, at the queue that the
 *	value names. The request cannot change its queue after that: its tag is the queue's.
 * @dev: the disk whose queue allocates the requests, MKDEV() of the major and minor of
 *	its sysfs dev; not a partition. A disk that allocates no requests of its own, as NVMe
 *	multipath's head, which hands each bio on to a path's disk, is refused
 * @flags: 0
 * @disk: or the disk by its name, which a hidden disk, without a block device or a device
 *	number, has as well: NVMe multipath's paths, nvmeXcYnZ, whose queues allocate what
 *	is submitted to the head; it is used where it is not empty
 */
struct bpf_blk_mq_ops {
	u32 (*place)(struct request_queue *q, u32 opf, u32 ioprio, u32 cpu);
	u32 dev;
	u32 flags;
	char disk[DISK_NAME_LEN];
};

DEFINE_STATIC_KEY_FALSE(blk_mq_place_key);

static u32 blk_mq_place_native(struct request_queue *q, u32 opf, u32 ioprio, u32 cpu)
{
	return BPF_BLK_MQ_NATIVE;
}

DEFINE_STATIC_CALL(blk_mq_place_call, blk_mq_place_native);

static DEFINE_MUTEX(blk_mq_place_mutex);
/* the attached ops, its disk's device, and the disk's queue, which an allocation compares its own with */
static const struct bpf_blk_mq_ops *blk_mq_place_ops;
static struct device *blk_mq_place_dev;
static struct request_queue *blk_mq_place_q;

/*
 * The hardware context the extension chooses for a request of the attached disk's queue
 * @q, without an elevator, submitted on @cpu, and in *@ctxp the software one, or NULL
 * where the request is the kernel's.
 */
static struct blk_mq_hw_ctx *blk_mq_place_hctx(struct request_queue *q, blk_opf_t opf,
					       unsigned int cpu, struct blk_mq_ctx **ctxp)
{
	enum req_op op = opf & REQ_OP_MASK;
	struct blk_mq_ctx *ctx;
	unsigned int type;
	u32 ret;

	if ((op != REQ_OP_READ && op != REQ_OP_WRITE) || (opf & (REQ_PREFLUSH | REQ_FUA)))
		return NULL;
	ret = static_call(blk_mq_place_call)(q, (__force u32)opf, get_current_ioprio(), cpu);
	if (!(ret & BPF_BLK_MQ_PLACED))
		return NULL;
	cpu = ret & BPF_BLK_MQ_CPU_MASK;
	type = (ret & ~BPF_BLK_MQ_PLACED) >> BPF_BLK_MQ_TYPE_SHIFT;
	if (cpu >= nr_cpu_ids || !cpu_online(cpu) || type >= q->tag_set->nr_maps ||
	    !q->tag_set->map[type].nr_queues || (type == HCTX_TYPE_POLL) != !!(opf & REQ_POLLED))
		return NULL;
	ctx = per_cpu_ptr(q->queue_ctx, cpu);
	*ctxp = ctx;
	return ctx->hctxs[type];
}

/*
 * __blk_mq_alloc_requests(), with the kernel's queue chosen and its depth limited: the
 * extension's queue in its place, if it chose one, marked busy as blk_mq_limit_depth()
 * marked the kernel's; and for the attached disk one request at a time.
 */
void blk_mq_place(struct blk_mq_alloc_data *data)
{
	struct blk_mq_hw_ctx *hctx;
	struct blk_mq_ctx *ctx;

	if (data->q != READ_ONCE(blk_mq_place_q))
		return;
	data->nr_tags = 1;
	if (data->rq_flags & (RQF_RESV | RQF_SCHED_TAGS))
		return;
	hctx = blk_mq_place_hctx(data->q, data->cmd_flags, data->ctx->cpu, &ctx);
	if (hctx && hctx != data->hctx) {
		data->ctx = ctx;
		data->hctx = hctx;
		blk_mq_tag_busy(hctx);
	}
}

static u32 bpf_blk_mq_ops__place(struct request_queue *q, u32 opf, u32 ioprio, u32 cpu)
{
	return BPF_BLK_MQ_NATIVE;
}

static struct bpf_blk_mq_ops __bpf_blk_mq_ops_stubs = {
	.place = bpf_blk_mq_ops__place,
};

static const struct bpf_verifier_ops bpf_blk_mq_verifier_ops = {
	.get_func_proto = bpf_base_func_proto,
	.is_valid_access = bpf_tracing_btf_ctx_access,
};

static int bpf_blk_mq_ops_init(struct btf *btf)
{
	return 0;
}

/* place() runs in the submitter, which may hold locks it cannot sleep with */
static int bpf_blk_mq_ops_check_member(const struct btf_type *t, const struct btf_member *member,
				       const struct bpf_prog *prog)
{
	return prog->sleepable ? -EINVAL : 0;
}

static int bpf_blk_mq_ops_init_member(const struct btf_type *t, const struct btf_member *member,
				      void *kdata, const void *udata)
{
	const struct bpf_blk_mq_ops *uops = udata;
	struct bpf_blk_mq_ops *ops = kdata;

	switch (__btf_member_bit_offset(t, member) / 8) {
	case offsetof(struct bpf_blk_mq_ops, dev):
		ops->dev = uops->dev;
		return 1;
	case offsetof(struct bpf_blk_mq_ops, flags):
		if (uops->flags)
			return -EINVAL;
		ops->flags = uops->flags;
		return 1;
	case offsetof(struct bpf_blk_mq_ops, disk):
		if (strnlen(uops->disk, sizeof(uops->disk)) == sizeof(uops->disk))
			return -EINVAL;
		memcpy(ops->disk, uops->disk, sizeof(ops->disk));
		return 1;
	}
	return 0;
}

static int bpf_blk_mq_ops_validate(void *kdata)
{
	struct bpf_blk_mq_ops *ops = kdata;

	return ops->place && (ops->dev || ops->disk[0]) ? 0 : -EINVAL;
}

/*
 * The disk is found in the block class, by its name, which hidden disks have too, or by
 * its device number; the reference on its device keeps the disk and its queue while the
 * placement is attached.
 */
static int bpf_blk_mq_ops_reg(void *kdata, struct bpf_link *link)
{
	struct bpf_blk_mq_ops *ops = kdata;
	struct block_device *bdev;
	struct request_queue *q;
	struct device *dev;
	int err = 0;

	if (ops->disk[0])
		dev = class_find_device_by_name(&block_class, ops->disk);
	else
		dev = class_find_device_by_devt(&block_class, ops->dev);
	if (!dev)
		return -ENODEV;
	bdev = dev_to_bdev(dev);
	q = bdev_get_queue(bdev);
	if (bdev_is_partition(bdev) || !queue_is_mq(q) || blk_queue_is_zoned(q)) {
		put_device(dev);
		return -EOPNOTSUPP;
	}
	mutex_lock(&blk_mq_place_mutex);
	if (blk_mq_place_ops) {
		err = -EBUSY;
	} else {
		blk_mq_place_ops = ops;
		blk_mq_place_dev = dev;
		static_call_update(blk_mq_place_call, ops->place);
		WRITE_ONCE(blk_mq_place_q, q);
		static_branch_enable(&blk_mq_place_key);
	}
	mutex_unlock(&blk_mq_place_mutex);
	if (err)
		put_device(dev);
	return err;
}

/*
 * A request being allocated may still be in place() or its trampoline: the trampoline
 * goes after a Tasks RCU grace period (free_after_tasks_rcu_gp), and the queue is only
 * compared with.
 */
static void bpf_blk_mq_ops_unreg(void *kdata, struct bpf_link *link)
{
	struct device *dev = NULL;

	mutex_lock(&blk_mq_place_mutex);
	if (blk_mq_place_ops == kdata) {
		static_branch_disable(&blk_mq_place_key);
		WRITE_ONCE(blk_mq_place_q, NULL);
		static_call_update(blk_mq_place_call, blk_mq_place_native);
		dev = blk_mq_place_dev;
		blk_mq_place_dev = NULL;
		blk_mq_place_ops = NULL;
	}
	mutex_unlock(&blk_mq_place_mutex);
	put_device(dev);
}

static struct bpf_struct_ops bpf_bpf_blk_mq_ops = {
	.verifier_ops = &bpf_blk_mq_verifier_ops,
	.init = bpf_blk_mq_ops_init,
	.check_member = bpf_blk_mq_ops_check_member,
	.init_member = bpf_blk_mq_ops_init_member,
	.validate = bpf_blk_mq_ops_validate,
	.reg = bpf_blk_mq_ops_reg,
	.unreg = bpf_blk_mq_ops_unreg,
	.cfi_stubs = &__bpf_blk_mq_ops_stubs,
	.name = "bpf_blk_mq_ops",
	.owner = THIS_MODULE,
	.free_after_tasks_rcu_gp = true,
};

static int __init bpf_blk_mq_ops_register(void)
{
	BTF_TYPE_EMIT_ENUM(BPF_BLK_MQ_PLACED);
	return register_bpf_struct_ops(&bpf_bpf_blk_mq_ops, bpf_blk_mq_ops);
}
late_initcall(bpf_blk_mq_ops_register);

/*
 * Requests as coroutine frames.
 *
 * A driver can enter a struct_ops program with each request that it is about to queue. The
 * request is then the object of an invocation of the driver's computation graph, see
 * Documentation/bpf/computation_graph.rst, and the program holds it as a reference that it
 * has to give up. nvme-tcp does this in bpf_nvme_tcp_ops.arrive(). Such an invocation can wait
 * in a queue of the graph, and its coroutine frame has to be somewhere while it waits. The
 * request is the HOST of the frame, see "Hosts" in kernel/bpf/coro.c: it lends the 64 bytes
 * of struct request that only an elevator uses, which are hash or ipi_list, rb_node or
 * special_vec, and elv.
 *
 * A plain read or write of a queue without an elevator leaves these fields alone from its
 * allocation to its completion:
 * - hash and rb_node are the elevator's. They are initialised only for a request that has an
 *   elevator (RQF_USE_SCHED) and for one that blk_rq_init() makes.
 * - elv is the elevator's.
 * - special_vec is the payload of a discard or a write of zeroes (RQF_SPECIAL_PAYLOAD).
 * - ipi_list links a request whose completion goes to another CPU. The driver has completed
 *   the request by then, and the frame is over.
 *
 * The frame is bare, see bpf_coro_register_bare_host(): nothing is written there but what the
 * coroutine stores. It has no header, so it cannot name its program. The driver that keeps
 * the queue knows the program, see bpf_coro_queue_enqueue_hosted().
 *
 * bpf_coro_frame_alloc_rq() gives the frame. It gives none to a request that is not such a
 * read or write: a flush, a write with FUA or one in a flush sequence, a request with an
 * elevator or with a special payload, a polled one, a passthrough or reserved one, and one
 * of a zoned queue, whose writes must keep their order. A coroutine whose frame is larger
 * fails to load. No other memory stands in.
 *
 * The block layer has the host and nothing else. A program has a request only as an
 * invocation of a driver's graph, and the graph says what the program may do with it. The
 * verifier lets a request lend its memory once, see coro_frame_host() in
 * kernel/bpf/verifier.c.
 */
static_assert(offsetof(struct request, rb_node) == offsetofend(struct request, hash));
static_assert(offsetof(struct request, elv) == offsetofend(struct request, rb_node));

__bpf_kfunc_start_defs();

/**
 * bpf_coro_frame_alloc_rq - the coroutine frame of a request, in the request
 * @size__k: the size of the frame, which the verifier checked against BLK_MQ_RQ_FRAME
 * @rq__coro_host: a request that the program holds as a reference
 *
 * The frame is the 64 bytes of the request that only an elevator uses, as they are. It is
 * there for as long as the program has the request, also in a continuation of the frame. It
 * is bare: a kfunc of the driver's graph suspends it with the request in it.
 *
 * Return: the frame, or NULL for a request that is not a plain read or write of a queue
 * without an elevator, see "Requests as coroutine frames".
 */
__bpf_kfunc void *bpf_coro_frame_alloc_rq(u64 size__k, struct request *rq__coro_host)
{
	struct request *rq = rq__coro_host;
	enum req_op op = req_op(rq);

	if ((op != REQ_OP_READ && op != REQ_OP_WRITE) ||
	    (rq->cmd_flags & (REQ_PREFLUSH | REQ_FUA | REQ_POLLED)) ||
	    (rq->rq_flags & (RQF_SCHED_TAGS | RQF_USE_SCHED | RQF_FLUSH_SEQ |
			     RQF_SPECIAL_PAYLOAD | RQF_RESV)) ||
	    rq->mq_hctx->type == HCTX_TYPE_POLL || blk_queue_is_zoned(rq->q))
		return NULL;
	return blk_mq_rq_frame(rq);
}

/**
 * bpf_coro_frame_alloc_turn - the coroutine frame of a turn of a driver's queue, in its host
 * @size__k: the size of the frame, which the verifier checked against BLK_MQ_TURN_FRAME
 * @turn__coro_host: an object of the driver that starts with struct blk_mq_turn_host, which
 *	the program holds as a reference
 *
 * The frame is there for as long as the program has the turn, also in a continuation of the
 * frame. It is bare, as a request's is: a kfunc of the driver's graph suspends it with the
 * object in it. The driver starts one turn of an object at a time, so the frame is free.
 *
 * Return: the frame.
 */
__bpf_kfunc void *bpf_coro_frame_alloc_turn(u64 size__k, struct blk_mq_turn_host *turn__coro_host)
{
	return turn__coro_host->frame;
}

__bpf_kfunc_end_defs();

BTF_KFUNCS_START(blk_mq_rq_kfunc_ids)
BTF_ID_FLAGS(func, bpf_coro_frame_alloc_rq, KF_ACQUIRE | KF_RET_NULL)
BTF_ID_FLAGS(func, bpf_coro_frame_alloc_turn, KF_ACQUIRE | KF_RET_NULL)
BTF_KFUNCS_END(blk_mq_rq_kfunc_ids)

BTF_ID_LIST(blk_mq_rq_frame_ids)
BTF_ID(func, bpf_coro_frame_alloc_rq)
BTF_ID(func, bpf_coro_frame_alloc_turn)

static const struct btf_kfunc_id_set blk_mq_rq_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &blk_mq_rq_kfunc_ids,
};

/*
 * The frame needs the alignment of a BPF stack slot. struct request gives it that on 64-bit
 * architectures. Requests lend nothing elsewhere. The host of a turn is an array of u64.
 *
 * A driver enters a struct_ops program with a request, so the kfunc is for struct_ops
 * programs. A continuation has its frame already and cannot ask for another one. The host
 * also names the struct_ops type for a kept frame that the kernel resumes. A queue that
 * programs resume states the type of its continuations itself, see push_coro_resume_cb() in
 * kernel/bpf/verifier.c.
 */
static int __init blk_mq_rq_frame_register(void)
{
	int ret;

	ret = register_btf_kfunc_id_set(BPF_PROG_TYPE_STRUCT_OPS, &blk_mq_rq_kfunc_set);
	if (!ret && IS_ALIGNED(offsetof(struct request, hash), sizeof(u64)))
		ret = bpf_coro_register_host_type(blk_mq_rq_frame_ids[0], BLK_MQ_RQ_FRAME, true,
						  BPF_PROG_TYPE_STRUCT_OPS);
	return ret ?: bpf_coro_register_host_type(blk_mq_rq_frame_ids[1], BLK_MQ_TURN_FRAME, true,
						  BPF_PROG_TYPE_STRUCT_OPS);
}
late_initcall(blk_mq_rq_frame_register);
