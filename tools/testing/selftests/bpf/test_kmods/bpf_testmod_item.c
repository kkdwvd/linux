// SPDX-License-Identifier: GPL-2.0
/*
 * The items of bpf_testmod: a path whose queues the keeper of the kernel keeps, see
 * <linux/bpf_coro_queue.h>. A part of bpf_testmod.c.
 *
 * bpf_testmod_item_graph.h has the graph, which states the three queues. The keeper holds
 * them to it. The module has what is left: the kfuncs that suspend into a queue, take a
 * continuation out and drop a handle, which call the keeper, and the callback that ends an
 * item by the drop path of its queue.
 *
 * A syscall program starts an item with bpf_testmod_item_run(). The module calls the
 * struct_ops member start() of bpf_testmod_item_ops with it, and the member suspends the
 * item into a queue. Syscall programs that are bound to the member take the continuations
 * out. The module records how each item ended, for bpf_testmod_item_result().
 *
 * An item is a host of frames: it starts with a struct bpf_coro_test_host. The queue "shelf"
 * declines an item when it is full, so its frames are in the items, see __coro_offer. The
 * queues "batch" and "desk" take a frame in the item and a frame of the program.
 */
#include <linux/bpf_computation_graph.h>
#include <linux/bpf_coro_queue.h>
#include <linux/delay.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/workqueue.h>

#include "bpf_testmod_item_graph.h"

static void bpf_testmod_item_dropped(struct bpf_coro_instance *inst, struct bpf_coro_link *link,
				     enum bpf_coro_queue_cause cause);

/* The queues of the graph, as the keeper keeps them. */
static struct bpf_coro_queue bpf_testmod_item_kept[] = {
	[ITEM_Q_SHELF] = {
		.graph = &bpf_testmod_item_graph,
		.queue = ITEM_Q_SHELF,
		.drop = bpf_testmod_item_dropped,
	},
	[ITEM_Q_BATCH] = {
		.graph = &bpf_testmod_item_graph,
		.queue = ITEM_Q_BATCH,
		.drop = bpf_testmod_item_dropped,
	},
	[ITEM_Q_DESK] = {
		.graph = &bpf_testmod_item_graph,
		.queue = ITEM_Q_DESK,
		.drop = bpf_testmod_item_dropped,
	},
};

/* How the drop path of each queue ends an item: complete, handback and abandon. */
static const u32 bpf_testmod_item_drop_paths[] = {
	[ITEM_Q_SHELF] = BPF_TESTMOD_ITEM_COMPLETED,
	[ITEM_Q_BATCH] = BPF_TESTMOD_ITEM_HANDED_BACK,
	[ITEM_Q_DESK] = BPF_TESTMOD_ITEM_ABANDONED,
};

/* One instance of each queue for each key. */
#define ITEM_QUEUES	ARRAY_SIZE(bpf_testmod_item_kept)
static struct bpf_coro_instance bpf_testmod_item_insts[ITEM_QUEUES][ITEM_KEYS];
/*
 * Many instances of the queue "shelf", for a subsystem that closes many at once. Programs ask
 * them, and nothing waits in them.
 */
static struct bpf_coro_instance bpf_testmod_item_many[BPF_TESTMOD_ITEM_MANY];
/* How long the last bpf_testmod_item_many_close() took to close them, in ns. */
static u64 bpf_testmod_item_many_time;
/* One task closes an instance at a time. */
static DEFINE_MUTEX(bpf_testmod_item_close_mutex);

static DEFINE_MUTEX(bpf_testmod_item_mutex);
static struct bpf_testmod_item_ops *bpf_testmod_item_ops;

/* How the item with each id ended: its BPF_TESTMOD_ITEM_* bits. 0 while it has not. */
static atomic_t bpf_testmod_item_results[BPF_TESTMOD_ITEM_IDS];
/* The items that have not ended. */
static atomic_t bpf_testmod_item_live;
/* The items that went into a queue and have not ended, by id. */
static DEFINE_RAW_SPINLOCK(bpf_testmod_item_lock);
static struct bpf_testmod_item *bpf_testmod_item_queued[BPF_TESTMOD_ITEM_IDS];

static_assert(BPF_TESTMOD_ITEM_SHELF == ITEM_Q_SHELF);
static_assert(BPF_TESTMOD_ITEM_BATCH == ITEM_Q_BATCH);
static_assert(BPF_TESTMOD_ITEM_DESK == ITEM_Q_DESK);
static_assert(BPF_TESTMOD_ITEM_LEASE == BPF_TESTMOD_ITEM_CAUSE(BPF_CORO_QUEUE_LEASE));
static_assert(BPF_TESTMOD_ITEM_CLOSE == BPF_TESTMOD_ITEM_CAUSE(BPF_CORO_QUEUE_CLOSE));
static_assert(BPF_TESTMOD_ITEM_DROP == BPF_TESTMOD_ITEM_CAUSE(BPF_CORO_QUEUE_DROP));
static_assert(BPF_TESTMOD_ITEM_REFUSED == BPF_TESTMOD_ITEM_CAUSE(BPF_CORO_QUEUE_REFUSED));
static_assert(BPF_TESTMOD_ITEM_SERVER == BPF_TESTMOD_ITEM_CAUSE(BPF_CORO_QUEUE_SERVER));

/* The first half of the ids has key 0, the second half has key 1. */
static u32 bpf_testmod_item_key(const struct bpf_testmod_item *item)
{
	return item->id / (BPF_TESTMOD_ITEM_IDS / ITEM_KEYS);
}

/* The instance of @queue that @item waits in. */
static struct bpf_coro_instance *bpf_testmod_item_inst(u32 queue,
						       const struct bpf_testmod_item *item)
{
	return &bpf_testmod_item_insts[queue][bpf_testmod_item_key(item)];
}

static struct bpf_testmod_item *bpf_testmod_item_of(struct bpf_coro_link *link)
{
	return container_of(link, struct bpf_testmod_item, host.link);
}

/*
 * The link of a frame that is in an item. The test host has room for a header in front of
 * every frame, also of a bare one, so one way finds the host of both.
 */
static struct bpf_coro_link *bpf_testmod_item_frame_link(void *frame)
{
	return &bpf_coro_frame_host(frame, struct bpf_coro_test_host, hdr)->link;
}

static void bpf_testmod_item_set_queued(struct bpf_testmod_item *item, bool queued)
{
	unsigned long flags;

	raw_spin_lock_irqsave(&bpf_testmod_item_lock, flags);
	if (queued)
		bpf_testmod_item_queued[item->id] = item;
	else if (bpf_testmod_item_queued[item->id] == item)
		bpf_testmod_item_queued[item->id] = NULL;
	raw_spin_unlock_irqrestore(&bpf_testmod_item_lock, flags);
}

/*
 * End @item. Every kfunc that takes an item from a program ends it here, and asks the keeper
 * first. If the keeper is taking the item back, the caller is the destroy function of the
 * frame, and the callback of the queue ends the item after it.
 */
static void bpf_testmod_item_end(struct bpf_testmod_item *item, u32 how)
{
	if (!bpf_coro_queue_done(&item->host.link))
		return;
	bpf_testmod_item_set_queued(item, false);
	atomic_set(&bpf_testmod_item_results[item->id], item->steps | how);
	atomic_dec(&bpf_testmod_item_live);
	kfree(item);
}

/*
 * The holds that the program of @aux has: those of the keepers of its paths, counted on each
 * CPU, or its references if it has no such count. The test takes no other.
 */
static long bpf_testmod_item_holds(struct bpf_prog_aux *aux)
{
	unsigned long __percpu *count;
	unsigned long sum = 0;
	int cpu;

	if (!aux->coro_holds.data)
		return atomic64_read(&aux->refcnt);
	rcu_read_lock();
	if (__ref_is_percpu(&aux->coro_holds, &count)) {
		for_each_possible_cpu(cpu)
			sum += *per_cpu_ptr(count, cpu);
	} else {
		sum = atomic_long_read(&aux->coro_holds.data->count);
	}
	rcu_read_unlock();
	return sum;
}

/*
 * The keeper gives an item back: it ends by the drop path of its queue.
 *
 * An item that stays in its batch ends in code of its program instead, see
 * bpf_testmod_item_batch_stay(). Its frame is in the item and has a header. The keeper holds
 * the program of the frame until this returns, so the destroy function is there to run. The
 * work is a kernel thread, which is the context of the queue. The link is idle, so the end
 * kfunc that the destroy function calls ends the item like any end. The item records whether
 * the keeper held the program, for the test.
 */
static void bpf_testmod_item_dropped(struct bpf_coro_instance *inst, struct bpf_coro_link *link,
				     enum bpf_coro_queue_cause cause)
{
	struct bpf_testmod_item *item = bpf_testmod_item_of(link);

	item->steps |= BPF_TESTMOD_ITEM_CAUSE(cause);
	if (item->stays) {
		item->stays = false;
		/*
		 * The keeper took a hold on the program when the item went in. It has it still
		 * if the program has one more hold than it had then.
		 */
		if (bpf_testmod_item_holds(bpf_coro_frame_prog(item->host.frame)->aux) ==
		    item->refs + 1)
			item->steps |= BPF_TESTMOD_ITEM_HELD;
		bpf_coro_keep(item->host.frame);
		bpf_coro_destroy(item->host.frame);
		return;
	}
	bpf_testmod_item_end(item, bpf_testmod_item_drop_paths[inst->queue->queue]);
}

/* Suspend @item with a frame of the program. The keeper ends an item that cannot wait. */
static void bpf_testmod_item_suspend(u32 queue, struct bpf_testmod_item *item, void *frame)
{
	bpf_testmod_item_set_queued(item, true);
	bpf_coro_queue_enqueue(bpf_testmod_item_inst(queue, item), &item->host.link, frame, 0);
}

/*
 * Suspend @item with a frame in the item, at @level. Returns false if the keeper does not
 * let it wait. Nothing has happened to the item then.
 */
static bool bpf_testmod_item_suspend_hosted(u32 queue, struct bpf_testmod_item *item, void *frame,
					    u32 level, struct bpf_prog_aux *aux)
{
	bpf_testmod_item_set_queued(item, true);
	if (!bpf_coro_queue_enqueue_hosted(bpf_testmod_item_inst(queue, item), &item->host.link,
					   frame, level, aux->prog))
		return true;
	bpf_testmod_item_set_queued(item, false);
	return false;
}

/* Take a continuation out of the instance of @queue for @key, for the program @aux. */
static void *bpf_testmod_item_next(u32 queue, u32 key, struct bpf_prog_aux *aux)
{
	struct bpf_coro_link *link;

	if (key >= ITEM_KEYS)
		return NULL;
	link = bpf_coro_queue_dequeue(&bpf_testmod_item_insts[queue][key], aux);
	if (!link)
		return NULL;
	/*
	 * A program has the item. The keeper holds no program for a handle that is dropped, and
	 * a continuation suspends the item as it likes.
	 */
	bpf_testmod_item_of(link)->stays = false;
	return link->frame;
}

/*
 * A program gives a continuation of @queue back unresumed. The keeper finds the link of a
 * frame of the program. A frame in an item has the item around it.
 */
static void bpf_testmod_item_drop(u32 queue, void *cont)
{
	struct bpf_coro_link *link = bpf_coro_queue_taken(&bpf_testmod_item_kept[queue], cont);

	bpf_coro_queue_drop(link ?: bpf_testmod_item_frame_link(cont));
}

static void bpf_testmod_item_fold(struct bpf_coro_link *link, void *arg)
{
	bpf_testmod_item_of(link)->steps += BPF_TESTMOD_ITEM_FOLD;
}

/*
 * A request for the item with @id comes in. If an item with that id waits in a batch, the
 * request becomes part of it: the capacity of the queue "batch" is one item for each id.
 * Returns false if none waits there. The caller starts an item for the request then.
 */
static bool bpf_testmod_item_folds(u32 id)
{
	struct bpf_testmod_item *item;
	unsigned long flags;
	bool folded = false;

	/* An item is not freed before it is out of the table. */
	raw_spin_lock_irqsave(&bpf_testmod_item_lock, flags);
	item = bpf_testmod_item_queued[id];
	if (item)
		folded = bpf_coro_queue_fold(bpf_testmod_item_inst(ITEM_Q_BATCH, item),
					     &item->host.link, bpf_testmod_item_fold, NULL);
	raw_spin_unlock_irqrestore(&bpf_testmod_item_lock, flags);
	return folded;
}

/*
 * Take back what waits in the queues, and wait for what programs hold. The module shuts the
 * instances of a queue one after the other, and waits once for those that ask for it.
 */
static void bpf_testmod_item_close_all(void)
{
	bool wait;
	u32 i, j;

	mutex_lock(&bpf_testmod_item_close_mutex);
	for (i = 0; i < ITEM_QUEUES; i++) {
		wait = false;
		for (j = 0; j < ITEM_KEYS; j++)
			wait |= bpf_coro_instance_shut(&bpf_testmod_item_insts[i][j]);
		for (j = 0; i == ITEM_Q_SHELF && j < BPF_TESTMOD_ITEM_MANY; j++)
			wait |= bpf_coro_instance_shut(&bpf_testmod_item_many[j]);
		if (wait)
			bpf_coro_queue_synchronize(&bpf_testmod_item_kept[i]);
	}
	mutex_unlock(&bpf_testmod_item_close_mutex);
}

static void bpf_testmod_item_open_all(void)
{
	u32 i, j;

	mutex_lock(&bpf_testmod_item_close_mutex);
	for (i = 0; i < ITEM_QUEUES; i++)
		for (j = 0; j < ITEM_KEYS; j++)
			bpf_coro_instance_open(&bpf_testmod_item_insts[i][j]);
	for (j = 0; j < BPF_TESTMOD_ITEM_MANY; j++)
		bpf_coro_instance_open(&bpf_testmod_item_many[j]);
	mutex_unlock(&bpf_testmod_item_close_mutex);
}

/* 1 while the work closes the queues, 2 when it has. */
static atomic_t bpf_testmod_item_close_state;

static void bpf_testmod_item_close_fn(struct work_struct *work)
{
	atomic_set(&bpf_testmod_item_close_state, 1);
	bpf_testmod_item_close_all();
	atomic_set(&bpf_testmod_item_close_state, 2);
}

static DECLARE_WORK(bpf_testmod_item_close_work, bpf_testmod_item_close_fn);

__bpf_kfunc_start_defs();

__bpf_kfunc u32 bpf_testmod_item_id(struct bpf_testmod_item *item)
{
	return item->id;
}

/*
 * The item waits for a moment, and the caller sleeps. Only code that may sleep calls this,
 * like a continuation of the queue "desk".
 */
__bpf_kfunc void bpf_testmod_item_nap(struct bpf_testmod_item *item)
{
	might_sleep();
	msleep(1);
	item->steps |= BPF_TESTMOD_ITEM_SLEPT;
}

/*
 * Does the keeper have an invocation of the item? It has from the suspension until the item
 * ends: while the item waits, while a program holds its continuation, and while the keeper
 * takes it back. See bpf_coro_link_idle().
 */
__bpf_kfunc bool bpf_testmod_item_busy(struct bpf_testmod_item *item)
{
	return !bpf_coro_link_idle(&item->host.link);
}

/* An operation: the item gets a loan. */
__bpf_kfunc void bpf_testmod_item_lend(struct bpf_testmod_item *item)
{
}

/*
 * Suspend into the queue "shelf", at @level. The frame is in the item. The kfunc declines
 * when the keeper does not let the item wait: the shelf is full, closed or stalled, or has
 * no such level.
 */
__bpf_kfunc bool bpf_testmod_item_shelve(void *frame__coro_offer, struct bpf_testmod_item *item,
					 u32 level, struct bpf_prog_aux *aux)
{
	return bpf_testmod_item_suspend_hosted(ITEM_Q_SHELF, item, frame__coro_offer, level, aux);
}

/*
 * Take a continuation out of the shelf of @key. The caller is a syscall program, and gets a
 * frame of a program that it is bound to.
 */
__bpf_kfunc struct bpf_testmod_item_on_shelf *bpf_testmod_item_shelf_next(u32 key,
									  struct bpf_prog_aux *aux)
{
	return bpf_testmod_item_next(ITEM_Q_SHELF, key, aux);
}

/* Give a continuation back unresumed. The keeper ends the item by the drop path. */
__bpf_kfunc void bpf_testmod_item_shelf_drop(struct bpf_testmod_item_on_shelf *cont)
{
	bpf_coro_queue_drop(bpf_testmod_item_frame_link(cont));
}

/* Suspend into the queue "batch", with a frame of the program. */
__bpf_kfunc void bpf_testmod_item_batch(void *frame__coro_suspend, struct bpf_testmod_item *item)
{
	bpf_testmod_item_suspend(ITEM_Q_BATCH, item, frame__coro_suspend);
}

/*
 * The same for a frame in the item. No destroy function runs for such a frame, so the kfunc
 * ends an item that cannot wait: it hands it back.
 */
__bpf_kfunc void bpf_testmod_item_batch_hosted(void *frame__coro_defer,
					       struct bpf_testmod_item *item,
					       struct bpf_prog_aux *aux)
{
	if (bpf_testmod_item_suspend_hosted(ITEM_Q_BATCH, item, frame__coro_defer, 0, aux))
		return;
	item->steps |= BPF_TESTMOD_ITEM_REFUSED;
	bpf_testmod_item_end(item, BPF_TESTMOD_ITEM_HANDED_BACK);
}

__bpf_kfunc struct bpf_testmod_item_in_batch *bpf_testmod_item_batch_next(u32 key,
									  struct bpf_prog_aux *aux)
{
	return bpf_testmod_item_next(ITEM_Q_BATCH, key, aux);
}

__bpf_kfunc void bpf_testmod_item_batch_drop(struct bpf_testmod_item_in_batch *cont)
{
	bpf_testmod_item_drop(ITEM_Q_BATCH, cont);
}

/*
 * A continuation of the batch suspends its item into the batch again, with the frame in the
 * item. The edge has the same node at both ends, so the destroy function of the frame was
 * verified for where the item waits. The module runs it for such an item that the keeper
 * takes back, see bpf_testmod_item_dropped(). The kfunc declines when the keeper does not
 * let the item wait, and for a frame that is not the frame with a header in the item.
 */
__bpf_kfunc bool bpf_testmod_item_batch_stay(void *frame__coro_offer,
					     struct bpf_testmod_item *item,
					     struct bpf_prog_aux *aux)
{
	if (frame__coro_offer != item->host.frame ||
	    bpf_coro_frame_prog(frame__coro_offer) != aux->prog)
		return false;
	/* The keeper may give the item back as soon as it waits. */
	item->refs = bpf_testmod_item_holds(aux);
	item->stays = true;
	if (bpf_testmod_item_suspend_hosted(ITEM_Q_BATCH, item, frame__coro_offer, 0, aux))
		return true;
	item->stays = false;
	return false;
}

/*
 * Bind the batch of @key to the calling thread, as the bind kfunc of a path does. The thread
 * is the server of the batch from here on, though it never finds the batch empty. Returns
 * what bpf_coro_instance_serve() says: an error if the caller cannot be the server.
 */
__bpf_kfunc int bpf_testmod_item_batch_bind(u32 key)
{
	if (key >= ITEM_KEYS)
		return -ERANGE;
	return bpf_coro_instance_serve(&bpf_testmod_item_insts[ITEM_Q_BATCH][key]);
}

/* Suspend into the queue "desk", with a frame of the program. Its continuation may sleep. */
__bpf_kfunc void bpf_testmod_item_desk(void *frame__coro_suspend, struct bpf_testmod_item *item)
{
	bpf_testmod_item_suspend(ITEM_Q_DESK, item, frame__coro_suspend);
}

/* The same for a frame in the item. The kfunc abandons an item that cannot wait. */
__bpf_kfunc void bpf_testmod_item_desk_hosted(void *frame__coro_defer,
					      struct bpf_testmod_item *item,
					      struct bpf_prog_aux *aux)
{
	if (bpf_testmod_item_suspend_hosted(ITEM_Q_DESK, item, frame__coro_defer, 0, aux))
		return;
	item->steps |= BPF_TESTMOD_ITEM_REFUSED;
	bpf_testmod_item_end(item, BPF_TESTMOD_ITEM_ABANDONED);
}

__bpf_kfunc struct bpf_testmod_item_at_desk *bpf_testmod_item_desk_next(u32 key,
									struct bpf_prog_aux *aux)
{
	return bpf_testmod_item_next(ITEM_Q_DESK, key, aux);
}

/* A drop kfunc does not sleep: a program calls it with the continuation in its hands. */
__bpf_kfunc void bpf_testmod_item_desk_drop(struct bpf_testmod_item_at_desk *cont)
{
	bpf_testmod_item_drop(ITEM_Q_DESK, cont);
}

__bpf_kfunc void bpf_testmod_item_done(struct bpf_testmod_item *item)
{
	bpf_testmod_item_end(item, BPF_TESTMOD_ITEM_DONE);
}

__bpf_kfunc void bpf_testmod_item_abandon(struct bpf_testmod_item *item)
{
	bpf_testmod_item_end(item, BPF_TESTMOD_ITEM_ABANDONED);
}

/*
 * Start an item with @id: call the member start() with it. Returns what the member returns,
 * or -ENOENT if no struct_ops is registered. A syscall program calls this.
 */
__bpf_kfunc int bpf_testmod_item_run(u32 id)
{
	struct bpf_testmod_item *item;
	int ret = -ENOENT;

	if (id >= BPF_TESTMOD_ITEM_IDS)
		return -EINVAL;
	/* An item with this id waits in a queue that folds: the request is a part of it now. */
	if (bpf_testmod_item_folds(id))
		return 0;
	item = kzalloc(sizeof(*item), GFP_KERNEL);
	if (!item)
		return -ENOMEM;
	item->id = id;
	atomic_set(&bpf_testmod_item_results[id], 0);
	mutex_lock(&bpf_testmod_item_mutex);
	if (bpf_testmod_item_ops && bpf_testmod_item_ops->start) {
		atomic_inc(&bpf_testmod_item_live);
		/* The member owns the item now: it ends it, or suspends it. */
		ret = bpf_testmod_item_ops->start(item);
		item = NULL;
	}
	mutex_unlock(&bpf_testmod_item_mutex);
	kfree(item);
	return ret;
}

/* How the item with @id ended: its BPF_TESTMOD_ITEM_* bits, or 0 if it has not ended. */
__bpf_kfunc int bpf_testmod_item_result(u32 id)
{
	if (id >= BPF_TESTMOD_ITEM_IDS)
		return -EINVAL;
	return atomic_read(&bpf_testmod_item_results[id]);
}

/* The number of items that have not ended. */
__bpf_kfunc int bpf_testmod_item_live_nr(void)
{
	return atomic_read(&bpf_testmod_item_live);
}

/* The number of items that wait in the instance of @queue for @key. */
__bpf_kfunc int bpf_testmod_item_waiting(u32 queue, u32 key)
{
	if (queue >= ITEM_QUEUES || key >= ITEM_KEYS)
		return -EINVAL;
	return bpf_coro_instance_pending(&bpf_testmod_item_insts[queue][key]);
}

__bpf_kfunc void bpf_testmod_item_open(void)
{
	bpf_testmod_item_open_all();
}

/*
 * Close every instance from a work item. A program cannot wait for the queues to close. They
 * do not close while it holds a handle. And the close of a desk waits for every program that
 * may sleep, which a syscall program is, see bpf_coro_queue_synchronize().
 */
__bpf_kfunc void bpf_testmod_item_close_async(void)
{
	atomic_set(&bpf_testmod_item_close_state, 0);
	queue_work(system_dfl_wq, &bpf_testmod_item_close_work);
}

/*
 * How far the work of bpf_testmod_item_close_async() has come: 1 while it closes the queues,
 * 2 when it has. The call gives the work time to get there: it waits until the work has
 * started, and a little longer. It does not sleep, so a program can call it with a handle.
 */
__bpf_kfunc int bpf_testmod_item_closing(void)
{
	u32 i;

	for (i = 0; i < 1000 && !atomic_read(&bpf_testmod_item_close_state); i++)
		udelay(100);
	mdelay(10);
	return atomic_read(&bpf_testmod_item_close_state);
}

/* The same for code that may sleep, like a continuation of the queue "desk": it sleeps. */
__bpf_kfunc int bpf_testmod_item_closing_nap(void)
{
	u32 i;

	might_sleep();
	for (i = 0; i < 100 && !atomic_read(&bpf_testmod_item_close_state); i++)
		msleep(1);
	msleep(10);
	return atomic_read(&bpf_testmod_item_close_state);
}

/*
 * How far that work has come, at once: 0 if it has not started, 1 while it closes the
 * queues, 2 when it has. The test asks until the work is over.
 */
__bpf_kfunc int bpf_testmod_item_closed(void)
{
	return atomic_read(&bpf_testmod_item_close_state);
}

/*
 * Take the item with @id back by its object, as an opener does at its join. The module names
 * no queue: the keeper finds the item where it waits. Returns 1 if the item waited: the
 * module has ended it. Returns 0 if it did not: a program has it, or it has ended.
 *
 * Only for an item whose frame is in the item, see bpf_coro_queue_take_back().
 */
__bpf_kfunc int bpf_testmod_item_take_back(u32 id)
{
	struct bpf_testmod_item *item;
	unsigned long flags;

	if (id >= BPF_TESTMOD_ITEM_IDS)
		return -EINVAL;
	/* An item is not freed before it is out of the table. */
	raw_spin_lock_irqsave(&bpf_testmod_item_lock, flags);
	item = bpf_testmod_item_queued[id];
	if (item && !bpf_coro_queue_take_back(&item->host.link))
		item = NULL;
	raw_spin_unlock_irqrestore(&bpf_testmod_item_lock, flags);
	if (!item)
		return 0;
	bpf_testmod_item_end(item, BPF_TESTMOD_ITEM_COMPLETED | BPF_TESTMOD_ITEM_TAKEN_BACK);
	return 1;
}

/*
 * For how long the oldest item in the batch of @key has waited, in ns. 0 if none waits there.
 * Only a batch has ages: an item holds a loan there, so the queue has a lease, and the keeper
 * has the time of each suspension from it. See bpf_coro_instance_age().
 */
__bpf_kfunc u64 bpf_testmod_item_batch_age(u32 key)
{
	if (key >= ITEM_KEYS)
		return 0;
	return bpf_coro_instance_age(&bpf_testmod_item_insts[ITEM_Q_BATCH][key]);
}

/*
 * Is the instance of @queue for @key stalled? It is when the keeper took back what waited
 * there, and takes no item until a program asks. See bpf_coro_instance_stalled().
 */
__bpf_kfunc int bpf_testmod_item_stalled(u32 queue, u32 key)
{
	if (queue >= ITEM_QUEUES || key >= ITEM_KEYS)
		return -EINVAL;
	return bpf_coro_instance_stalled(&bpf_testmod_item_insts[queue][key]);
}

/*
 * The number of items that wait in the instance of @queue for @key, read under the lock of
 * the instance: in order with every item that goes in. See bpf_coro_instance_look().
 */
__bpf_kfunc int bpf_testmod_item_look(u32 queue, u32 key)
{
	if (queue >= ITEM_QUEUES || key >= ITEM_KEYS)
		return -EINVAL;
	return bpf_coro_instance_look(&bpf_testmod_item_insts[queue][key]);
}

/*
 * Ask each of the first @nr of the many instances for a continuation. None has one. If the
 * caller is the body of a BPF kthread, that thread serves them from here on.
 */
__bpf_kfunc void bpf_testmod_item_many_ask(u32 nr, struct bpf_prog_aux *aux)
{
	u32 i;

	for (i = 0; i < nr && i < BPF_TESTMOD_ITEM_MANY; i++)
		bpf_coro_queue_dequeue(&bpf_testmod_item_many[i], aux);
}

/*
 * Close the first @nr of the many instances, and open them again. With
 * BPF_TESTMOD_ITEM_MANY_EACH in @how the module closes one after the other. Without it the
 * module shuts each and waits once behind the last shut, if one asked for the wait. With
 * BPF_TESTMOD_ITEM_MANY_LATER a grace period passes before the module starts.
 *
 * Returns the number of instances that asked for a wait: the shuts that returned true, and
 * with BPF_TESTMOD_ITEM_MANY_EACH every instance. bpf_testmod_item_many_ns() has the time.
 */
__bpf_kfunc int bpf_testmod_item_many_close(u32 nr, u32 how)
{
	int asked = 0;
	u64 start;
	u32 i;

	if (nr > BPF_TESTMOD_ITEM_MANY)
		return -EINVAL;
	if (how & BPF_TESTMOD_ITEM_MANY_LATER)
		synchronize_rcu();
	mutex_lock(&bpf_testmod_item_close_mutex);
	start = ktime_get_ns();
	if (how & BPF_TESTMOD_ITEM_MANY_EACH) {
		for (i = 0; i < nr; i++)
			bpf_coro_instance_close(&bpf_testmod_item_many[i]);
		asked = nr;
	} else {
		for (i = 0; i < nr; i++)
			asked += bpf_coro_instance_shut(&bpf_testmod_item_many[i]);
		if (asked)
			bpf_coro_queue_synchronize(&bpf_testmod_item_kept[ITEM_Q_SHELF]);
	}
	bpf_testmod_item_many_time = ktime_get_ns() - start;
	for (i = 0; i < nr; i++)
		bpf_coro_instance_open(&bpf_testmod_item_many[i]);
	mutex_unlock(&bpf_testmod_item_close_mutex);
	return asked;
}

/* How long the last bpf_testmod_item_many_close() took to close its instances, in ns. */
__bpf_kfunc u64 bpf_testmod_item_many_ns(void)
{
	return bpf_testmod_item_many_time;
}

__bpf_kfunc_end_defs();

static int bpf_testmod_item_ops__start(struct bpf_testmod_item *item__ref)
{
	return 0;
}

static struct bpf_testmod_item_ops bpf_testmod_item_cfi_stubs = {
	.start = bpf_testmod_item_ops__start,
};

static int bpf_testmod_item_ops_reg(void *kdata, struct bpf_link *link)
{
	int err = 0;

	mutex_lock(&bpf_testmod_item_mutex);
	if (bpf_testmod_item_ops)
		err = -EEXIST;
	else
		bpf_testmod_item_ops = kdata;
	mutex_unlock(&bpf_testmod_item_mutex);
	if (!err)
		bpf_testmod_item_open_all();
	return err;
}

/*
 * The programs go away. Let no member start an item, and close the queues: the keeper takes
 * back every item that waits, while the destroy functions of the frames are there, and waits
 * for the items that programs have in their hands. A closed queue takes no item, so nothing
 * waits after that.
 */
static void bpf_testmod_item_ops_unreg(void *kdata, struct bpf_link *link)
{
	mutex_lock(&bpf_testmod_item_mutex);
	bpf_testmod_item_ops = NULL;
	mutex_unlock(&bpf_testmod_item_mutex);
	bpf_testmod_item_close_all();
}

static int bpf_testmod_item_ops_init(struct btf *btf)
{
	return 0;
}

static int bpf_testmod_item_ops_init_member(const struct btf_type *t,
					    const struct btf_member *member,
					    void *kdata, const void *udata)
{
	return 0;
}

static const struct bpf_verifier_ops bpf_testmod_item_verifier_ops = {
	.get_func_proto = bpf_base_func_proto,
	.is_valid_access = bpf_testmod_ops_is_valid_access,
};

static struct bpf_struct_ops bpf_testmod_item_struct_ops = {
	.verifier_ops = &bpf_testmod_item_verifier_ops,
	.init = bpf_testmod_item_ops_init,
	.init_member = bpf_testmod_item_ops_init_member,
	.reg = bpf_testmod_item_ops_reg,
	.unreg = bpf_testmod_item_ops_unreg,
	.cfi_stubs = &bpf_testmod_item_cfi_stubs,
	.name = "bpf_testmod_item_ops",
	.owner = THIS_MODULE,
};

/*
 * The graph comes first: no program must get an item before the verifier knows the graph,
 * and the keeper reads the rules of the queues from the registered graph.
 */
static int bpf_testmod_item_init(void)
{
	u32 i, j;
	int ret;

	bpf_testmod_item_graph.owner = THIS_MODULE;
	ret = bpf_computation_graph_register(&bpf_testmod_item_graph);
	if (ret)
		return ret;
	for (i = 0; i < ITEM_QUEUES && !ret; i++) {
		ret = bpf_coro_queue_init(&bpf_testmod_item_kept[i]);
		for (j = 0; j < ITEM_KEYS && !ret; j++)
			bpf_coro_instance_init(&bpf_testmod_item_insts[i][j],
					       &bpf_testmod_item_kept[i]);
	}
	for (j = 0; j < BPF_TESTMOD_ITEM_MANY && !ret; j++)
		bpf_coro_instance_init(&bpf_testmod_item_many[j],
				       &bpf_testmod_item_kept[ITEM_Q_SHELF]);
	ret = ret ?: register_bpf_struct_ops(&bpf_testmod_item_struct_ops, bpf_testmod_item_ops);
	if (ret)
		bpf_computation_graph_unregister(&bpf_testmod_item_graph);
	return ret;
}

static void bpf_testmod_item_exit(void)
{
	flush_work(&bpf_testmod_item_close_work);
	bpf_testmod_item_close_all();
	bpf_computation_graph_unregister(&bpf_testmod_item_graph);
}
