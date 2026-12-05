// SPDX-License-Identifier: GPL-2.0
/*
 * The keeper of a queue of a computation graph: capacity, levels, the full policies, the
 * lease, take-back, close, drop, who may resume, and a queue whose continuations sleep, for
 * frames of the program and for frames in a host. See progs/coro_queue.c and
 * test_kmods/bpf_testmod_item.c.
 *
 * No other test uses the path "testmod_item" at run time, so this one has its struct_ops
 * and its queues for itself.
 */
#include <test_progs.h>
#include <time.h>
#include "coro_queue.skel.h"
#include "../test_kmods/bpf_testmod.h"

/* progs/coro_queue.c */
enum {
	WAY_SHELF,
	WAY_SHELF_BARE,
	WAY_BATCH,
	WAY_BATCH_HOSTED,
	WAY_DESK,
	WAY_DESK_HOSTED,
};

enum {
	AGAIN_SAME = 1,
	AGAIN_MOVE,
};

/* test_kmods/bpf_testmod_item_graph.h */
#define ITEM_SHELF_CAP	4
#define ITEM_DESK_CAP	2
#define ITEM_LOAN_MS	1000

#define SHELF		BPF_TESTMOD_ITEM_SHELF
#define BATCH		BPF_TESTMOD_ITEM_BATCH
#define DESK		BPF_TESTMOD_ITEM_DESK

#define DONE		BPF_TESTMOD_ITEM_DONE
#define SLEPT		BPF_TESTMOD_ITEM_SLEPT
#define ABANDONED	BPF_TESTMOD_ITEM_ABANDONED
#define COMPLETED	BPF_TESTMOD_ITEM_COMPLETED
#define HANDED_BACK	BPF_TESTMOD_ITEM_HANDED_BACK

static int run(struct bpf_program *prog)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts);
	int err;

	err = bpf_prog_test_run_opts(bpf_program__fd(prog), &opts);
	if (!ASSERT_OK(err, bpf_program__name(prog)))
		return -1;
	return opts.retval;
}

/* Load @prog bound to @owner, whose coroutine frames it calls. */
static int load_bound(struct bpf_program *prog, struct bpf_program *owner)
{
	int err;

	err = bpf_program__set_coro_prog_fd(prog, bpf_program__fd(owner));
	return err ?: bpf_program__load(prog);
}

/* Start an item with @id on @way. Returns what the member start() returned. */
static int run_item(struct coro_queue *skel, __u32 way, __u32 id)
{
	skel->bss->way = way;
	skel->bss->item_id = id;
	return run(skel->progs.run_item);
}

static int item_result(struct coro_queue *skel, __u32 id)
{
	skel->bss->item_id = id;
	return run(skel->progs.item_result);
}

/* The keeper gives an item back from a work item: wait until the item has ended. */
static int wait_result(struct coro_queue *skel, __u32 id)
{
	int i, ret = 0;

	for (i = 0; i < 5000 && !ret; i++) {
		ret = item_result(skel, id);
		if (!ret)
			usleep(1000);
	}
	return ret;
}

static int take(struct coro_queue *skel, struct bpf_program *prog, __u32 key)
{
	skel->bss->key = key;
	return run(prog);
}

/*
 * Wait for the close that a program started. A work item of the module closes the queues,
 * and no program waits for it: the close of a desk waits for every program that may sleep.
 * Returns 2 when the close is over.
 */
static int wait_closed(struct coro_queue *skel)
{
	int i, ret = 0;

	for (i = 0; i < 5000; i++) {
		ret = run(skel->progs.queues_closed);
		if (ret == 2)
			break;
		usleep(1000);
	}
	return ret;
}

/* Close the queues, and wait until they are closed. */
static void close_queues(struct coro_queue *skel)
{
	run(skel->progs.close_queues);
	ASSERT_EQ(wait_closed(skel), 2, "close_queues");
}

/* The number of items that wait in the instance of @queue for @key. */
static int waiting(struct coro_queue *skel, __u32 queue, __u32 key)
{
	skel->bss->queue = queue;
	skel->bss->key = key;
	return run(skel->progs.waiting);
}

/* Take an item out of @queue of @key, and call the destroy function of its frame. */
static int destroy_next(struct coro_queue *skel, __u32 queue, __u32 key)
{
	skel->bss->queue = queue;
	skel->bss->key = key;
	return run(skel->progs.destroy_next);
}

/*
 * Lower levels leave a shelf first, and a level is first in, first out. The graph gives the
 * shelf three levels, and the keeper does not let an item wait at a fourth.
 */
static void test_levels(struct coro_queue *skel)
{
	/* The level of an item is its id modulo 4. */
	static const __u32 in[] = { 2, 1, 5, 0 }, out[] = { 0, 1, 5, 2 };
	__u64 declined = skel->bss->declined;
	int i;

	skel->bss->nr_resumed = 0;
	ASSERT_OK(run_item(skel, WAY_SHELF, 3), "run_item no such level");
	ASSERT_EQ(skel->bss->declined, declined + 1, "declined");
	ASSERT_EQ(item_result(skel, 3), ABANDONED, "result no such level");
	ASSERT_EQ(waiting(skel, SHELF, 0), 0, "waiting no such level");
	for (i = 0; i < ARRAY_SIZE(in); i++)
		if (!ASSERT_OK(run_item(skel, WAY_SHELF, in[i]), "run_item"))
			return;
	ASSERT_EQ(waiting(skel, SHELF, 0), (int)ARRAY_SIZE(in), "waiting");
	for (i = 0; i < ARRAY_SIZE(out); i++)
		ASSERT_EQ(take(skel, skel->progs.take_shelf, 0), 0, "take_shelf");
	ASSERT_EQ(take(skel, skel->progs.take_shelf, 0), 1, "take_shelf empty");
	ASSERT_EQ(skel->bss->nr_resumed, (__u32)ARRAY_SIZE(out), "resumed");
	for (i = 0; i < ARRAY_SIZE(out); i++) {
		ASSERT_EQ(skel->bss->order[i], out[i], "order");
		ASSERT_EQ(item_result(skel, out[i]), DONE, "result");
	}
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live");
}

/* A full shelf declines, and each instance has the capacity for itself. */
static void test_decline(struct coro_queue *skel)
{
	__u64 declined = skel->bss->declined;
	int i;

	for (i = 0; i < ITEM_SHELF_CAP; i++)
		if (!ASSERT_OK(run_item(skel, WAY_SHELF, 4 * i), "run_item"))
			return;
	ASSERT_EQ(waiting(skel, SHELF, 0), ITEM_SHELF_CAP, "waiting");
	/* The program ends an item that the shelf declines. */
	ASSERT_OK(run_item(skel, WAY_SHELF, 1), "run_item full");
	ASSERT_EQ(skel->bss->declined, declined + 1, "declined");
	ASSERT_EQ(item_result(skel, 1), ABANDONED, "result declined");
	ASSERT_EQ(waiting(skel, SHELF, 0), ITEM_SHELF_CAP, "waiting after decline");
	/* The ids from 16 on have key 1. */
	ASSERT_OK(run_item(skel, WAY_SHELF, 16), "run_item other key");
	ASSERT_EQ(skel->bss->declined, declined + 1, "declined other key");
	ASSERT_EQ(waiting(skel, SHELF, 1), 1, "waiting other key");
	/* One leaves, and the next one fits. */
	ASSERT_EQ(take(skel, skel->progs.take_shelf, 0), 0, "take_shelf");
	ASSERT_OK(run_item(skel, WAY_SHELF, 1), "run_item room");
	ASSERT_EQ(skel->bss->declined, declined + 1, "declined room");
	ASSERT_EQ(waiting(skel, SHELF, 0), ITEM_SHELF_CAP, "waiting room");
	for (i = 0; i < ITEM_SHELF_CAP; i++)
		ASSERT_EQ(take(skel, skel->progs.take_shelf, 0), 0, "take_shelf");
	ASSERT_EQ(take(skel, skel->progs.take_shelf, 1), 0, "take_shelf other key");
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live");
}

/* A bare frame in the item waits, is resumed and is taken back like a frame with a header. */
static void test_bare(struct coro_queue *skel)
{
	skel->bss->nr_resumed = 0;
	if (!ASSERT_OK(run_item(skel, WAY_SHELF_BARE, 0), "run_item"))
		return;
	ASSERT_EQ(waiting(skel, SHELF, 0), 1, "waiting");
	ASSERT_EQ(take(skel, skel->progs.take_shelf_unbound, 0), 1, "take_shelf_unbound");
	ASSERT_EQ(take(skel, skel->progs.take_shelf, 0), 0, "take_shelf");
	ASSERT_EQ(skel->bss->nr_resumed, 1, "resumed");
	ASSERT_EQ(item_result(skel, 0), DONE, "result");

	if (!ASSERT_OK(run_item(skel, WAY_SHELF_BARE, 1), "run_item"))
		return;
	skel->bss->drop_it = true;
	ASSERT_EQ(take(skel, skel->progs.take_shelf, 0), 0, "take_shelf drop");
	skel->bss->drop_it = false;
	ASSERT_EQ(wait_result(skel, 1), COMPLETED | BPF_TESTMOD_ITEM_DROP,
		  "result dropped");
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live");
}

/* A program that is not bound to the program of the frames gets nothing. */
static void test_unbound(struct coro_queue *skel)
{
	skel->bss->nr_resumed = 0;
	if (!ASSERT_OK(run_item(skel, WAY_SHELF, 0), "run_item"))
		return;
	ASSERT_EQ(take(skel, skel->progs.take_shelf_unbound, 0), 1, "take_shelf_unbound");
	ASSERT_EQ(skel->bss->nr_resumed, 0, "resumed");
	ASSERT_EQ(waiting(skel, SHELF, 0), 1, "waiting");
	ASSERT_EQ(take(skel, skel->progs.take_shelf, 0), 0, "take_shelf");
	ASSERT_EQ(skel->bss->nr_resumed, 1, "resumed");
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live");
}

/*
 * A program drops a continuation. The keeper ends the item by the drop path of the queue. It
 * runs the destroy function of a frame of the program first, and none for a frame in the item.
 */
static void test_drop(struct coro_queue *skel)
{
	__u64 destroyed = skel->bss->destroyed, hosted = skel->bss->destroyed_hosted;
	__u64 dropped = skel->bss->dropped;

	skel->bss->drop_it = true;
	if (ASSERT_OK(run_item(skel, WAY_SHELF, 0), "run_item shelf")) {
		ASSERT_EQ(take(skel, skel->progs.take_shelf, 0), 0, "take_shelf");
		ASSERT_EQ(wait_result(skel, 0), COMPLETED | BPF_TESTMOD_ITEM_DROP,
			  "result shelf");
	}
	if (ASSERT_OK(run_item(skel, WAY_BATCH, 1), "run_item batch")) {
		ASSERT_EQ(take(skel, skel->progs.take_batch, 0), 0, "take_batch");
		ASSERT_EQ(wait_result(skel, 1), HANDED_BACK | BPF_TESTMOD_ITEM_DROP,
			  "result batch");
	}
	if (ASSERT_OK(run_item(skel, WAY_BATCH_HOSTED, 2), "run_item batch hosted")) {
		ASSERT_EQ(take(skel, skel->progs.take_batch, 0), 0, "take_batch hosted");
		ASSERT_EQ(wait_result(skel, 2), HANDED_BACK | BPF_TESTMOD_ITEM_DROP,
			  "result batch hosted");
	}
	skel->bss->drop_it = false;
	ASSERT_EQ(skel->bss->dropped, dropped + 3, "dropped");
	ASSERT_EQ(skel->bss->destroyed, destroyed + 1, "destroyed");
	ASSERT_EQ(skel->bss->destroyed_hosted, hosted, "destroyed_hosted");
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live");
}

/*
 * The queues close with items pending: the keeper takes every one back. A closed queue takes
 * no item, and an open one does again.
 */
static void test_close(struct coro_queue *skel)
{
	__u64 destroyed = skel->bss->destroyed, declined = skel->bss->declined;

	if (!ASSERT_OK(run_item(skel, WAY_SHELF, 0), "run_item shelf") ||
	    !ASSERT_OK(run_item(skel, WAY_SHELF, 17), "run_item shelf other key") ||
	    !ASSERT_OK(run_item(skel, WAY_BATCH, 2), "run_item batch") ||
	    !ASSERT_OK(run_item(skel, WAY_BATCH_HOSTED, 18), "run_item batch hosted") ||
	    !ASSERT_OK(run_item(skel, WAY_DESK, 4), "run_item desk") ||
	    !ASSERT_OK(run_item(skel, WAY_DESK_HOSTED, 20), "run_item desk hosted"))
		goto out;
	ASSERT_EQ(run(skel->progs.items_live), 6, "items_live");
	close_queues(skel);
	/* The close waits for the callbacks. */
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live closed");
	ASSERT_EQ(item_result(skel, 0), COMPLETED | BPF_TESTMOD_ITEM_CLOSE, "shelf");
	ASSERT_EQ(item_result(skel, 17), COMPLETED | BPF_TESTMOD_ITEM_CLOSE,
		  "shelf other key");
	ASSERT_EQ(item_result(skel, 2), HANDED_BACK | BPF_TESTMOD_ITEM_CLOSE, "batch");
	ASSERT_EQ(item_result(skel, 18), HANDED_BACK | BPF_TESTMOD_ITEM_CLOSE,
		  "batch hosted");
	ASSERT_EQ(item_result(skel, 4), ABANDONED | BPF_TESTMOD_ITEM_CLOSE, "desk");
	ASSERT_EQ(item_result(skel, 20), ABANDONED | BPF_TESTMOD_ITEM_CLOSE, "desk hosted");
	ASSERT_EQ(skel->bss->destroyed, destroyed + 2, "destroyed");
	ASSERT_EQ(waiting(skel, SHELF, 0), 0, "waiting shelf");
	ASSERT_EQ(waiting(skel, BATCH, 0), 0, "waiting batch");
	ASSERT_EQ(waiting(skel, DESK, 0), 0, "waiting desk");

	/* A closed shelf declines. A closed batch refuses, and the keeper ends the item. */
	ASSERT_OK(run_item(skel, WAY_SHELF, 0), "run_item shelf closed");
	ASSERT_EQ(skel->bss->declined, declined + 1, "declined");
	ASSERT_EQ(item_result(skel, 0), ABANDONED, "shelf closed");
	ASSERT_OK(run_item(skel, WAY_BATCH, 2), "run_item batch closed");
	ASSERT_EQ(wait_result(skel, 2), HANDED_BACK | BPF_TESTMOD_ITEM_REFUSED,
		  "batch closed");
	ASSERT_EQ(skel->bss->destroyed, destroyed + 3, "destroyed closed");
	ASSERT_OK(run_item(skel, WAY_BATCH_HOSTED, 18), "run_item batch hosted closed");
	ASSERT_EQ(item_result(skel, 18), HANDED_BACK | BPF_TESTMOD_ITEM_REFUSED,
		  "batch hosted closed");
	/* Closing again waits for the item that the keeper refused. */
	close_queues(skel);
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live closed again");
out:
	run(skel->progs.open_queues);
	if (ASSERT_OK(run_item(skel, WAY_SHELF, 0), "run_item shelf open")) {
		ASSERT_EQ(waiting(skel, SHELF, 0), 1, "waiting shelf open");
		ASSERT_EQ(take(skel, skel->progs.take_shelf, 0), 0, "take_shelf");
	}
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live open");
}

/*
 * The queues close while a program holds a continuation. The close waits until the program
 * has resumed it: the keeper cannot take it back. Then it waits for the kfunc that ended the
 * item, so it is not over while the program is in the read section of that call.
 */
static void test_close_taken(struct coro_queue *skel)
{
	int closing;

	skel->bss->nr_resumed = 0;
	skel->bss->closing_after = -1;
	if (!ASSERT_OK(run_item(skel, WAY_SHELF, 0), "run_item"))
		return;
	closing = take(skel, skel->progs.close_with_handle, 0);
	/* 0 if the work had no CPU to start on while the program ran. */
	ASSERT_GE(closing, 0, "closing");
	ASSERT_NEQ(closing, 2, "closed with a continuation out");
	ASSERT_GE(skel->bss->closing_after, 0, "closing after the end");
	ASSERT_NEQ(skel->bss->closing_after, 2, "closed in the read section of the end");
	ASSERT_EQ(wait_closed(skel), 2, "closed");
	ASSERT_EQ(skel->bss->nr_resumed, 1, "resumed");
	ASSERT_EQ(item_result(skel, 0), DONE, "result");
	run(skel->progs.open_queues);
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live");
}

/* The kernel takes one item back by its object, if the item still waits. */
static void test_take_back(struct coro_queue *skel)
{
	__u64 hosted = skel->bss->destroyed_hosted;

	skel->bss->nr_resumed = 0;
	if (!ASSERT_OK(run_item(skel, WAY_SHELF, 0), "run_item") ||
	    !ASSERT_OK(run_item(skel, WAY_SHELF, 1), "run_item"))
		return;
	skel->bss->item_id = 0;
	ASSERT_EQ(run(skel->progs.take_back_item), 1, "take_back_item");
	ASSERT_EQ(item_result(skel, 0), COMPLETED | BPF_TESTMOD_ITEM_TAKEN_BACK,
		  "result");
	ASSERT_EQ(waiting(skel, SHELF, 0), 1, "waiting");
	/* It is gone, and so is an item that a program resumed. */
	skel->bss->item_id = 0;
	ASSERT_EQ(run(skel->progs.take_back_item), 0, "take_back_item again");
	ASSERT_EQ(take(skel, skel->progs.take_shelf, 0), 0, "take_shelf");
	skel->bss->item_id = 1;
	ASSERT_EQ(run(skel->progs.take_back_item), 0, "take_back_item resumed");
	ASSERT_EQ(item_result(skel, 1), DONE, "result resumed");
	ASSERT_EQ(skel->bss->nr_resumed, 1, "resumed");
	ASSERT_EQ(skel->bss->destroyed_hosted, hosted, "destroyed_hosted");
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live");
}

/*
 * A batch folds. One item waits for each id, and the next request for that id becomes part of
 * it: no second item starts. The capacity counts for each id, so items with other ids wait in
 * the same batch.
 */
static void test_fold(struct coro_queue *skel)
{
	static const __u32 out[] = { 0, 1, 2, 0 };
	__u64 destroyed = skel->bss->destroyed;
	int i;

	skel->bss->nr_resumed = 0;
	if (!ASSERT_OK(run_item(skel, WAY_BATCH, 0), "run_item"))
		return;
	ASSERT_EQ(waiting(skel, BATCH, 0), 1, "waiting");
	/* The item with id 0 waits, so the next two requests for it fold. */
	ASSERT_OK(run_item(skel, WAY_BATCH, 0), "run_item fold");
	ASSERT_OK(run_item(skel, WAY_BATCH_HOSTED, 0), "run_item fold again");
	ASSERT_EQ(waiting(skel, BATCH, 0), 1, "waiting folded");
	ASSERT_EQ(run(skel->progs.items_live), 1, "items_live folded");
	/* Items with other ids wait beside it, for both kinds of frame. */
	ASSERT_OK(run_item(skel, WAY_BATCH_HOSTED, 1), "run_item other id");
	ASSERT_OK(run_item(skel, WAY_BATCH, 2), "run_item third id");
	ASSERT_OK(run_item(skel, WAY_BATCH, 1), "run_item fold hosted");
	ASSERT_EQ(waiting(skel, BATCH, 0), 3, "waiting other ids");
	/* Another key has a batch of its own. */
	ASSERT_OK(run_item(skel, WAY_BATCH_HOSTED, 16), "run_item other key");
	ASSERT_EQ(waiting(skel, BATCH, 1), 1, "waiting other key");

	/* The continuation of an item sees what was folded into it. */
	ASSERT_EQ(take(skel, skel->progs.take_batch, 0), 0, "take_batch");
	ASSERT_EQ(item_result(skel, 0), DONE | 2 * BPF_TESTMOD_ITEM_FOLD,
		  "result");
	/* The item with id 0 has left, so the next request for it starts an item. */
	ASSERT_OK(run_item(skel, WAY_BATCH, 0), "run_item after");
	ASSERT_EQ(waiting(skel, BATCH, 0), 3, "waiting after");
	for (i = 1; i < ARRAY_SIZE(out); i++)
		ASSERT_EQ(take(skel, skel->progs.take_batch, 0), 0, "take_batch");
	ASSERT_EQ(take(skel, skel->progs.take_batch, 1), 0, "take_batch other key");
	ASSERT_EQ(item_result(skel, 0), DONE, "result after");
	ASSERT_EQ(item_result(skel, 1), DONE | BPF_TESTMOD_ITEM_FOLD,
		  "result other id");
	ASSERT_EQ(item_result(skel, 2), DONE, "result third id");
	ASSERT_EQ(item_result(skel, 16), DONE, "result other key");
	ASSERT_EQ(skel->bss->nr_resumed, (__u32)ARRAY_SIZE(out) + 1, "resumed");
	for (i = 0; i < ARRAY_SIZE(out); i++)
		ASSERT_EQ(skel->bss->order[i], out[i], "order");

	/* An item on a shelf is in no batch: the next request for its id starts an item. */
	ASSERT_OK(run_item(skel, WAY_SHELF, 4), "run_item shelf");
	ASSERT_OK(run_item(skel, WAY_SHELF, 4), "run_item shelf again");
	ASSERT_EQ(waiting(skel, SHELF, 0), 2, "waiting shelf");
	ASSERT_EQ(take(skel, skel->progs.take_shelf, 0), 0, "take_shelf");
	ASSERT_EQ(take(skel, skel->progs.take_shelf, 0), 0, "take_shelf again");
	ASSERT_EQ(item_result(skel, 4), DONE, "result shelf");
	/* Nothing was refused, so the keeper destroyed no frame. */
	ASSERT_EQ(skel->bss->destroyed, destroyed, "destroyed");
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live");
}

/*
 * The continuation of an item that a program took out suspends the item again, into the same
 * queue or into another one. The item leaves the hands of the program there.
 */
static void test_again(struct coro_queue *skel)
{
	__u64 destroyed = skel->bss->destroyed;

	skel->bss->nr_resumed = 0;
	/* A frame in the item goes back on its shelf. */
	skel->bss->again = AGAIN_SAME;
	if (!ASSERT_OK(run_item(skel, WAY_SHELF, 0), "run_item shelf"))
		goto out;
	ASSERT_EQ(take(skel, skel->progs.take_shelf, 0), 0, "take_shelf");
	ASSERT_EQ(skel->bss->nr_resumed, 1, "resumed shelf");
	ASSERT_EQ(waiting(skel, SHELF, 0), 1, "waiting shelf again");
	ASSERT_EQ(take(skel, skel->progs.take_shelf, 0), 0, "take_shelf again");
	ASSERT_EQ(item_result(skel, 0), DONE, "result shelf");

	/* A frame of the program goes back into its batch. */
	skel->bss->again = AGAIN_SAME;
	if (!ASSERT_OK(run_item(skel, WAY_BATCH, 1), "run_item batch"))
		goto out;
	ASSERT_EQ(take(skel, skel->progs.take_batch, 0), 0, "take_batch");
	ASSERT_EQ(skel->bss->nr_resumed, 3, "resumed batch");
	ASSERT_EQ(waiting(skel, BATCH, 0), 1, "waiting batch again");
	ASSERT_EQ(take(skel, skel->progs.take_batch, 0), 0, "take_batch again");
	ASSERT_EQ(item_result(skel, 1), DONE, "result batch");

	/* An item moves from a shelf into a batch, for a frame with a header and a bare one. */
	skel->bss->again = AGAIN_MOVE;
	if (!ASSERT_OK(run_item(skel, WAY_SHELF, 2), "run_item move"))
		goto out;
	ASSERT_EQ(take(skel, skel->progs.take_shelf, 0), 0, "take_shelf move");
	ASSERT_EQ(waiting(skel, SHELF, 0), 0, "waiting shelf moved");
	ASSERT_EQ(waiting(skel, BATCH, 0), 1, "waiting batch moved");
	ASSERT_EQ(take(skel, skel->progs.take_batch, 0), 0, "take_batch moved");
	ASSERT_EQ(item_result(skel, 2), DONE, "result moved");
	skel->bss->again = AGAIN_MOVE;
	if (!ASSERT_OK(run_item(skel, WAY_SHELF_BARE, 17), "run_item move bare"))
		goto out;
	ASSERT_EQ(take(skel, skel->progs.take_shelf, 1), 0, "take_shelf move bare");
	ASSERT_EQ(waiting(skel, BATCH, 1), 1, "waiting batch moved bare");
	ASSERT_EQ(take(skel, skel->progs.take_batch, 1), 0, "take_batch moved bare");
	ASSERT_EQ(item_result(skel, 17), DONE, "result moved bare");
	ASSERT_EQ(skel->bss->nr_resumed, 8, "resumed");
	ASSERT_EQ(skel->bss->destroyed, destroyed, "destroyed");
out:
	skel->bss->again = 0;
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live");
}

/*
 * The same while the queues close. The close waits for the program, and the item cannot wait
 * again in a closed queue: its continuation ends it, or the keeper does. If the close had
 * not started when the continuation ran, the item waits again and the close takes it back.
 */
static void test_again_closed(struct coro_queue *skel)
{
	__u64 destroyed = skel->bss->destroyed;
	int closing, result;

	skel->bss->again = AGAIN_SAME;
	if (!ASSERT_OK(run_item(skel, WAY_SHELF, 0), "run_item shelf"))
		goto out;
	closing = take(skel, skel->progs.close_with_handle, 0);
	ASSERT_NEQ(closing, 2, "closed with a continuation out");
	ASSERT_EQ(wait_closed(skel), 2, "closed");
	result = item_result(skel, 0);
	if (result != (COMPLETED | BPF_TESTMOD_ITEM_CLOSE))
		ASSERT_EQ(result, DONE, "result shelf");
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live shelf");
	run(skel->progs.open_queues);

	skel->bss->again = AGAIN_SAME;
	if (!ASSERT_OK(run_item(skel, WAY_BATCH, 1), "run_item batch"))
		goto out;
	closing = take(skel, skel->progs.close_with_batch_handle, 0);
	ASSERT_NEQ(closing, 2, "closed with a continuation out");
	ASSERT_EQ(wait_closed(skel), 2, "closed");
	result = item_result(skel, 1);
	if (result != (HANDED_BACK | BPF_TESTMOD_ITEM_CLOSE))
		ASSERT_EQ(result, HANDED_BACK | BPF_TESTMOD_ITEM_REFUSED,
			  "result batch");
	/* The keeper ran the destroy function before the close returned. */
	ASSERT_EQ(skel->bss->destroyed, destroyed + 1, "destroyed");
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live batch");
out:
	skel->bss->again = 0;
	run(skel->progs.open_queues);
}

static __u64 now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000ULL + ts.tv_nsec / 1000000;
}

/*
 * An item holds a loan while it waits in a batch. The keeper takes it back when the lease of
 * the loan runs out, and takes no item after that until a program serves the batch again.
 */
static void test_lease(struct coro_queue *skel)
{
	__u64 destroyed = skel->bss->destroyed, start = now_ms();

	skel->bss->nr_resumed = 0;
	if (!ASSERT_OK(run_item(skel, WAY_BATCH, 0), "run_item"))
		return;
	ASSERT_EQ(wait_result(skel, 0), HANDED_BACK | BPF_TESTMOD_ITEM_LEASE, "result");
	ASSERT_GE(now_ms() - start, ITEM_LOAN_MS - 1, "not before the lease ran out");
	ASSERT_EQ(skel->bss->destroyed, destroyed + 1, "destroyed");
	ASSERT_EQ(waiting(skel, BATCH, 0), 0, "waiting");

	/* The batch is stalled: the keeper refuses the next item. Another key is not. */
	ASSERT_OK(run_item(skel, WAY_BATCH, 1), "run_item stalled");
	ASSERT_EQ(wait_result(skel, 1), HANDED_BACK | BPF_TESTMOD_ITEM_REFUSED,
		  "result stalled");
	ASSERT_OK(run_item(skel, WAY_BATCH, 16), "run_item other key");
	ASSERT_EQ(waiting(skel, BATCH, 1), 1, "waiting other key");
	ASSERT_EQ(take(skel, skel->progs.take_batch, 1), 0, "take_batch other key");

	/* A program asks the batch for an item, and the stall is over. */
	ASSERT_EQ(take(skel, skel->progs.take_batch, 0), 1, "take_batch empty");
	ASSERT_OK(run_item(skel, WAY_BATCH, 2), "run_item served");
	ASSERT_EQ(waiting(skel, BATCH, 0), 1, "waiting served");
	ASSERT_EQ(take(skel, skel->progs.take_batch, 0), 0, "take_batch");
	ASSERT_EQ(item_result(skel, 2), DONE, "result served");
	ASSERT_EQ(skel->bss->nr_resumed, 2, "resumed");
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live");
}

/*
 * A desk is served where code may sleep. Its continuations sleep, for a frame of the program
 * and for a frame in the item. A full desk takes no item: the next one ends by the drop path.
 * The keeper takes an item back with its destroy function, which does not sleep. A close
 * waits for a continuation that sleeps.
 */
static void test_sleeps(struct coro_queue *skel)
{
	__u64 destroyed = skel->bss->destroyed, hosted = skel->bss->destroyed_hosted;
	int i;

	skel->bss->nr_resumed = 0;
	if (!ASSERT_OK(run_item(skel, WAY_DESK, 0), "run_item") ||
	    !ASSERT_OK(run_item(skel, WAY_DESK_HOSTED, 1), "run_item hosted"))
		return;
	ASSERT_EQ(waiting(skel, DESK, 0), ITEM_DESK_CAP, "waiting");
	/* The keeper abandons the next item: after the destroy function of its frame, if any. */
	ASSERT_OK(run_item(skel, WAY_DESK, 2), "run_item full");
	ASSERT_EQ(wait_result(skel, 2), ABANDONED | BPF_TESTMOD_ITEM_REFUSED, "result full");
	ASSERT_OK(run_item(skel, WAY_DESK_HOSTED, 3), "run_item full hosted");
	ASSERT_EQ(item_result(skel, 3), ABANDONED | BPF_TESTMOD_ITEM_REFUSED,
		  "result full hosted");
	ASSERT_EQ(skel->bss->destroyed, destroyed + 1, "destroyed full");
	ASSERT_EQ(waiting(skel, DESK, 0), ITEM_DESK_CAP, "waiting full");
	/* Another key has a desk of its own. */
	ASSERT_OK(run_item(skel, WAY_DESK, 16), "run_item other key");
	ASSERT_EQ(waiting(skel, DESK, 1), 1, "waiting other key");

	/* The continuations sleep. */
	for (i = 0; i < ITEM_DESK_CAP; i++)
		ASSERT_EQ(take(skel, skel->progs.take_desk, 0), 0, "take_desk");
	ASSERT_EQ(take(skel, skel->progs.take_desk, 0), 1, "take_desk empty");
	ASSERT_EQ(take(skel, skel->progs.take_desk, 1), 0, "take_desk other key");
	ASSERT_EQ(item_result(skel, 0), SLEPT | DONE, "result");
	ASSERT_EQ(item_result(skel, 1), SLEPT | DONE, "result hosted");
	ASSERT_EQ(item_result(skel, 16), SLEPT | DONE, "result other key");
	ASSERT_EQ(skel->bss->nr_resumed, 3, "resumed");
	ASSERT_EQ(skel->bss->order[0], 0, "order");
	ASSERT_EQ(skel->bss->order[1], 1, "order");

	/* A program drops a continuation. The drop does not sleep, and the keeper ends the item. */
	skel->bss->drop_it = true;
	if (ASSERT_OK(run_item(skel, WAY_DESK, 4), "run_item drop")) {
		ASSERT_EQ(take(skel, skel->progs.take_desk, 0), 0, "take_desk drop");
		ASSERT_EQ(wait_result(skel, 4), ABANDONED | BPF_TESTMOD_ITEM_DROP, "result drop");
	}
	if (ASSERT_OK(run_item(skel, WAY_DESK_HOSTED, 5), "run_item drop hosted")) {
		ASSERT_EQ(take(skel, skel->progs.take_desk, 0), 0, "take_desk drop hosted");
		ASSERT_EQ(wait_result(skel, 5), ABANDONED | BPF_TESTMOD_ITEM_DROP,
			  "result drop hosted");
	}
	skel->bss->drop_it = false;
	ASSERT_EQ(skel->bss->destroyed, destroyed + 2, "destroyed drop");

	/*
	 * The queues close while the continuation of an item sleeps. The close takes back the
	 * item that waits, and it is not over before the continuation has ended the other one,
	 * nor before the program that called the continuation is over.
	 */
	if (!ASSERT_OK(run_item(skel, WAY_DESK, 6), "run_item close") ||
	    !ASSERT_OK(run_item(skel, WAY_DESK_HOSTED, 7), "run_item close hosted"))
		goto out;
	skel->bss->wait_for_close = true;
	skel->bss->closing_seen = -1;
	skel->bss->closing_after = -1;
	ASSERT_EQ(take(skel, skel->progs.close_with_desk_handle, 0), 0, "close_with_desk_handle");
	skel->bss->wait_for_close = false;
	/* 0 if the work had not started when the continuation had slept for a while. */
	ASSERT_GE(skel->bss->closing_seen, 0, "closing");
	ASSERT_NEQ(skel->bss->closing_seen, 2, "closed while a continuation slept");
	ASSERT_GE(skel->bss->closing_after, 0, "closing after the end");
	ASSERT_NEQ(skel->bss->closing_after, 2, "closed before the program was over");
	ASSERT_EQ(wait_closed(skel), 2, "closed");
	ASSERT_EQ(item_result(skel, 6), SLEPT | DONE, "result close");
	ASSERT_EQ(item_result(skel, 7), ABANDONED | BPF_TESTMOD_ITEM_CLOSE, "result close hosted");
	ASSERT_EQ(skel->bss->destroyed, destroyed + 2, "destroyed close");
	ASSERT_EQ(skel->bss->destroyed_hosted, hosted, "destroyed_hosted");
out:
	run(skel->progs.open_queues);
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live");
}

/*
 * A program that holds a continuation calls the destroy function of its frame, and not the
 * resume function. The function ends the item, and the keeper is done with it. Every frame
 * of a queue has the function for that, also a frame in the item, which the keeper never
 * destroys.
 */
static void test_destroy(struct coro_queue *skel)
{
	__u64 destroyed = skel->bss->destroyed, hosted = skel->bss->destroyed_hosted;

	skel->bss->nr_resumed = 0;
	if (ASSERT_OK(run_item(skel, WAY_SHELF, 0), "run_item shelf")) {
		ASSERT_EQ(destroy_next(skel, SHELF, 0), 0, "destroy_next shelf");
		ASSERT_EQ(item_result(skel, 0), ABANDONED, "result shelf");
	}
	if (ASSERT_OK(run_item(skel, WAY_SHELF_BARE, 1), "run_item shelf bare")) {
		ASSERT_EQ(destroy_next(skel, SHELF, 0), 0, "destroy_next shelf bare");
		ASSERT_EQ(item_result(skel, 1), ABANDONED, "result shelf bare");
	}
	/*
	 * An item whose frame is in it is at "shelved" when a program holds its continuation.
	 * The destroy function ends it there with the end of that node, and the item is done.
	 */
	skel->bss->destroy_done = true;
	if (ASSERT_OK(run_item(skel, WAY_SHELF, 0), "run_item shelf done")) {
		ASSERT_EQ(destroy_next(skel, SHELF, 0), 0, "destroy_next shelf done");
		ASSERT_EQ(item_result(skel, 0), DONE, "result shelf done");
	}
	skel->bss->destroy_done = false;
	ASSERT_EQ(skel->bss->destroyed_hosted, hosted + 3, "destroyed_hosted");
	if (ASSERT_OK(run_item(skel, WAY_BATCH, 2), "run_item batch")) {
		ASSERT_EQ(destroy_next(skel, BATCH, 0), 0, "destroy_next batch");
		ASSERT_EQ(item_result(skel, 2), ABANDONED, "result batch");
	}
	if (ASSERT_OK(run_item(skel, WAY_DESK, 4), "run_item desk")) {
		ASSERT_EQ(destroy_next(skel, DESK, 0), 0, "destroy_next desk");
		ASSERT_EQ(item_result(skel, 4), ABANDONED, "result desk");
	}
	ASSERT_EQ(destroy_next(skel, DESK, 0), 1, "destroy_next empty");
	ASSERT_EQ(skel->bss->destroyed, destroyed + 2, "destroyed");
	ASSERT_EQ(skel->bss->nr_resumed, 0, "resumed");
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live");
	/* No continuation is out, so a close does not wait for a program to give one back. */
	close_queues(skel);
	run(skel->progs.open_queues);
}

/* The struct_ops goes away while items wait: the keeper takes them back first. */
static void test_detach(struct coro_queue *skel, struct bpf_link **link)
{
	__u64 destroyed = skel->bss->destroyed;

	if (!ASSERT_OK(run_item(skel, WAY_SHELF, 0), "run_item shelf") ||
	    !ASSERT_OK(run_item(skel, WAY_SHELF_BARE, 1), "run_item shelf bare") ||
	    !ASSERT_OK(run_item(skel, WAY_BATCH, 2), "run_item batch") ||
	    !ASSERT_OK(run_item(skel, WAY_DESK, 4), "run_item desk"))
		return;
	ASSERT_EQ(run(skel->progs.items_live), 4, "items_live");
	bpf_link__destroy(*link);
	*link = NULL;
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live detached");
	ASSERT_EQ(item_result(skel, 0), COMPLETED | BPF_TESTMOD_ITEM_CLOSE, "shelf");
	ASSERT_EQ(item_result(skel, 1), COMPLETED | BPF_TESTMOD_ITEM_CLOSE,
		  "shelf bare");
	ASSERT_EQ(item_result(skel, 2), HANDED_BACK | BPF_TESTMOD_ITEM_CLOSE, "batch");
	ASSERT_EQ(item_result(skel, 4), ABANDONED | BPF_TESTMOD_ITEM_CLOSE, "desk");
	ASSERT_EQ(skel->bss->destroyed, destroyed + 2, "destroyed");
	ASSERT_EQ(take(skel, skel->progs.take_shelf, 0), 1, "take_shelf detached");
}

void test_coro_queue(void)
{
	static const char * const bound_names[] = {
		"take_shelf", "take_batch", "take_desk", "destroy_next", "close_with_handle",
		"close_with_batch_handle", "close_with_desk_handle",
	};
	struct bpf_program *bound[ARRAY_SIZE(bound_names)];
	struct bpf_link *link = NULL;
	struct coro_queue *skel;
	int i;

	skel = coro_queue__open();
	if (!ASSERT_OK_PTR(skel, "open"))
		return;
	/* The programs that call the frames of start() are bound to it, and loaded after it. */
	for (i = 0; i < ARRAY_SIZE(bound); i++) {
		bound[i] = bpf_object__find_program_by_name(skel->obj, bound_names[i]);
		if (!ASSERT_OK_PTR(bound[i], bound_names[i]) ||
		    !ASSERT_OK(bpf_program__set_load_strategy(bound[i],
							      BPF_PROG_LOAD_STRATEGY_MANUAL),
			       "set_load_strategy"))
			goto out;
	}
	if (!ASSERT_OK(coro_queue__load(skel), "load"))
		goto out;
	for (i = 0; i < ARRAY_SIZE(bound); i++)
		if (!ASSERT_OK(load_bound(bound[i], skel->progs.item_start), bound_names[i]))
			goto out;
	link = bpf_map__attach_struct_ops(skel->maps.item_ops);
	if (!ASSERT_OK_PTR(link, "attach"))
		goto out;
	if (test__start_subtest("levels"))
		test_levels(skel);
	if (test__start_subtest("decline"))
		test_decline(skel);
	if (test__start_subtest("bare"))
		test_bare(skel);
	if (test__start_subtest("unbound"))
		test_unbound(skel);
	if (test__start_subtest("drop"))
		test_drop(skel);
	if (test__start_subtest("close"))
		test_close(skel);
	if (test__start_subtest("close_taken"))
		test_close_taken(skel);
	if (test__start_subtest("take_back"))
		test_take_back(skel);
	if (test__start_subtest("again"))
		test_again(skel);
	if (test__start_subtest("again_closed"))
		test_again_closed(skel);
	if (test__start_subtest("fold"))
		test_fold(skel);
	if (test__start_subtest("lease"))
		test_lease(skel);
	if (test__start_subtest("sleeps"))
		test_sleeps(skel);
	if (test__start_subtest("destroy"))
		test_destroy(skel);
	if (test__start_subtest("detach"))
		test_detach(skel, &link);
	/*
	 * The keeper has no invocation of an item that start() gets, and it has one while a
	 * function of the item's frame runs: a continuation that a program calls, and a
	 * destroy function that a program calls or that the keeper runs.
	 */
	ASSERT_EQ(skel->bss->busy_at_start, 0, "busy_at_start");
	ASSERT_EQ(skel->bss->idle_in_frame, 0, "idle_in_frame");
out:
	bpf_link__destroy(link);
	coro_queue__destroy(skel);
}
