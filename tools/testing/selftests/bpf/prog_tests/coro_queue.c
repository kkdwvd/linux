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
	WAY_BATCH_STAYS,
};

enum {
	AGAIN_SAME = 1,
	AGAIN_MOVE,
};

enum {
	END_RETURN = 1,
	END_THROW,
	END_CLOSE,
};

#define SERVER_RET	7
#define SERVER_THROWN	9

struct server_args {
	__u32 idx;
};

/* enum bpf_coro_queue_cause of <linux/bpf_coro_queue.h> */
enum {
	BPF_CORO_QUEUE_LEASE,
	BPF_CORO_QUEUE_CLOSE,
	BPF_CORO_QUEUE_DROP,
	BPF_CORO_QUEUE_REFUSED,
	BPF_CORO_QUEUE_SERVER,
	BPF_CORO_QUEUE_CAUSES,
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
#define HELD		BPF_TESTMOD_ITEM_HELD

static int run(struct bpf_program *prog)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts);
	int err;

	err = bpf_prog_test_run_opts(bpf_program__fd(prog), &opts);
	if (!ASSERT_OK(err, bpf_program__name(prog)))
		return -1;
	return opts.retval;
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

/* Is the instance of @queue for @key stalled? */
static int stalled(struct coro_queue *skel, __u32 queue, __u32 key)
{
	skel->bss->queue = queue;
	skel->bss->key = key;
	return run(skel->progs.queue_stalled);
}

/* The same number, read under the lock of the instance. */
static int look(struct coro_queue *skel, __u32 queue, __u32 key)
{
	skel->bss->queue = queue;
	skel->bss->key = key;
	return run(skel->progs.queue_look);
}

/* For how long the oldest item in the batch of @key has waited, in ns. */
static __u64 batch_age(struct coro_queue *skel, __u32 key)
{
	skel->bss->key = key;
	skel->bss->age = ~0ULL;
	run(skel->progs.batch_age);
	return skel->bss->age;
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
	ASSERT_EQ(take(skel, skel->progs.take_shelf_stranger, 0), 1, "take_shelf_stranger");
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
	ASSERT_EQ(take(skel, skel->progs.take_shelf_stranger, 0), 1, "take_shelf_stranger");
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

/*
 * The kernel takes one item back by its object, if the item still waits. It names no queue:
 * the keeper finds the item on a shelf, in a batch, at a desk, and where a continuation
 * moved it. It does not get an item that a program holds.
 */
static void test_take_back(struct coro_queue *skel)
{
	static const struct {
		__u32 way, queue;
	} ways[] = {
		{ WAY_SHELF_BARE, SHELF },
		{ WAY_BATCH_HOSTED, BATCH },
		{ WAY_DESK_HOSTED, DESK },
	};
	__u64 hosted = skel->bss->destroyed_hosted;
	int i;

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

	/* A program holds the item. Its continuation ends the item after the call. */
	if (ASSERT_OK(run_item(skel, WAY_SHELF, 0), "run_item held")) {
		skel->bss->item_id = 0;
		ASSERT_EQ(take(skel, skel->progs.take_back_held, 0), 0, "take_back_held");
		ASSERT_EQ(item_result(skel, 0), DONE, "result held");
		ASSERT_EQ(skel->bss->nr_resumed, 2, "resumed held");
	}

	/* An item in each queue. */
	for (i = 0; i < ARRAY_SIZE(ways); i++) {
		if (!ASSERT_OK(run_item(skel, ways[i].way, 0), "run_item way"))
			continue;
		ASSERT_EQ(waiting(skel, ways[i].queue, 0), 1, "waiting way");
		skel->bss->item_id = 0;
		ASSERT_EQ(run(skel->progs.take_back_item), 1, "take_back_item way");
		ASSERT_EQ(item_result(skel, 0), COMPLETED | BPF_TESTMOD_ITEM_TAKEN_BACK,
			  "result way");
		ASSERT_EQ(waiting(skel, ways[i].queue, 0), 0, "waiting way taken back");
	}

	/* An item that its continuation moved from its shelf into a batch. */
	skel->bss->again = AGAIN_MOVE;
	if (ASSERT_OK(run_item(skel, WAY_SHELF, 0), "run_item move")) {
		ASSERT_EQ(take(skel, skel->progs.take_shelf, 0), 0, "take_shelf move");
		ASSERT_EQ(waiting(skel, BATCH, 0), 1, "waiting moved");
		skel->bss->item_id = 0;
		ASSERT_EQ(run(skel->progs.take_back_item), 1, "take_back_item moved");
		ASSERT_EQ(item_result(skel, 0), COMPLETED | BPF_TESTMOD_ITEM_TAKEN_BACK,
			  "result moved");
		ASSERT_EQ(waiting(skel, BATCH, 0), 0, "waiting moved taken back");
		ASSERT_EQ(take(skel, skel->progs.take_batch, 0), 1, "take_batch moved");
	}
	skel->bss->again = 0;
	ASSERT_EQ(skel->bss->destroyed_hosted, hosted, "destroyed_hosted");
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live");
}

#define RACE_ROUNDS	2000

struct take_back_racer {
	int fd;
	bool stop;
	/* The round of the test. The thread takes the item back once in each round. */
	__u32 round;
	__u64 taken, failed;
};

/* Take the item with the id of the test back when the test starts to move it. */
static void *take_back_racer(void *arg)
{
	struct take_back_racer *racer = arg;
	__u32 round, seen = 0;

	while (!__atomic_load_n(&racer->stop, __ATOMIC_RELAXED)) {
		LIBBPF_OPTS(bpf_test_run_opts, opts);

		round = __atomic_load_n(&racer->round, __ATOMIC_RELAXED);
		if (round == seen)
			continue;
		seen = round;
		if (bpf_prog_test_run_opts(racer->fd, &opts) || (int)opts.retval < 0)
			racer->failed++;
		else
			racer->taken += opts.retval;
	}
	return NULL;
}

/*
 * A thread takes an item back while programs take it off its shelf, move it into a batch and
 * end it there. The link of the item goes from one instance to the other and goes idle under
 * the take-back. Each item ends once: a continuation ends it, or the module does.
 */
static void test_take_back_race(struct coro_queue *skel)
{
	struct take_back_racer racer = { .fd = bpf_program__fd(skel->progs.take_back_item) };
	__u64 hosted = skel->bss->destroyed_hosted, done = 0, taken = 0;
	pthread_t thread;
	int i, result;

	skel->bss->item_id = 0;
	if (!ASSERT_OK(pthread_create(&thread, NULL, take_back_racer, &racer), "pthread_create"))
		return;
	for (i = 0; i < RACE_ROUNDS; i++) {
		skel->bss->again = AGAIN_MOVE;
		if (!ASSERT_OK(run_item(skel, WAY_SHELF, 0), "run_item"))
			break;
		__atomic_store_n(&racer.round, i + 1, __ATOMIC_RELAXED);
		/* 1 if the item is gone: the thread took it back. */
		if (!ASSERT_GE(take(skel, skel->progs.take_shelf, 0), 0, "take_shelf") ||
		    !ASSERT_GE(take(skel, skel->progs.take_batch, 0), 0, "take_batch"))
			break;
		result = wait_result(skel, 0);
		if (result == DONE)
			done++;
		else if (ASSERT_EQ(result, COMPLETED | BPF_TESTMOD_ITEM_TAKEN_BACK, "result"))
			taken++;
		else
			break;
	}
	__atomic_store_n(&racer.stop, true, __ATOMIC_RELAXED);
	pthread_join(thread, NULL);
	skel->bss->again = 0;
	/* Nothing waits, unless a round failed. */
	take(skel, skel->progs.take_shelf, 0);
	take(skel, skel->progs.take_batch, 0);
	ASSERT_EQ(i, RACE_ROUNDS, "rounds");
	ASSERT_EQ(done + taken, RACE_ROUNDS, "ended");
	ASSERT_EQ(racer.taken, taken, "taken back");
	ASSERT_EQ(racer.failed, 0, "failed");
	ASSERT_EQ(waiting(skel, SHELF, 0), 0, "waiting shelf");
	ASSERT_EQ(waiting(skel, BATCH, 0), 0, "waiting batch");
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
	__u64 leases = skel->bss->back[BPF_CORO_QUEUE_LEASE];

	skel->bss->nr_resumed = 0;
	if (!ASSERT_OK(run_item(skel, WAY_BATCH, 0), "run_item"))
		return;
	ASSERT_EQ(wait_result(skel, 0), HANDED_BACK | BPF_TESTMOD_ITEM_LEASE, "result");
	ASSERT_GE(now_ms() - start, ITEM_LOAN_MS - 1, "not before the lease ran out");
	/* The keeper said that a lease ran out, and in which queue of which path. */
	ASSERT_EQ(skel->bss->back[BPF_CORO_QUEUE_LEASE], leases + 1, "back lease");
	ASSERT_STREQ(skel->bss->back_graph, "testmod_item", "back graph");
	ASSERT_STREQ(skel->bss->back_queue, "batch", "back queue");
	ASSERT_EQ(skel->bss->destroyed, destroyed + 1, "destroyed");
	ASSERT_EQ(waiting(skel, BATCH, 0), 0, "waiting");
	/* The module can tell this batch from one that is empty and takes items. */
	ASSERT_EQ(stalled(skel, BATCH, 0), 1, "stalled");
	ASSERT_EQ(stalled(skel, BATCH, 1), 0, "stalled other key");

	/* The batch is stalled: the keeper refuses the next item. Another key is not. */
	ASSERT_OK(run_item(skel, WAY_BATCH, 1), "run_item stalled");
	ASSERT_EQ(wait_result(skel, 1), HANDED_BACK | BPF_TESTMOD_ITEM_REFUSED,
		  "result stalled");
	ASSERT_OK(run_item(skel, WAY_BATCH, 16), "run_item other key");
	ASSERT_EQ(waiting(skel, BATCH, 1), 1, "waiting other key");
	ASSERT_EQ(take(skel, skel->progs.take_batch, 1), 0, "take_batch other key");

	/* A program asks the batch for an item, and the stall is over. */
	ASSERT_EQ(take(skel, skel->progs.take_batch, 0), 1, "take_batch empty");
	ASSERT_EQ(stalled(skel, BATCH, 0), 0, "stalled served");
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

/* Run @prog for the thread @idx. */
static int run_server(struct bpf_program *prog, __u32 idx)
{
	struct server_args args = { .idx = idx };
	LIBBPF_OPTS(bpf_test_run_opts, opts,
		.ctx_in = &args,
		.ctx_size_in = sizeof(args),
	);
	int err;

	err = bpf_prog_test_run_opts(bpf_program__fd(prog), &opts);
	if (!ASSERT_OK(err, bpf_program__name(prog)))
		return -1;
	return opts.retval;
}

/* Have the thread @idx ask its batch once. It resumes the item that it gets. */
static bool server_asks(struct coro_queue *skel, __u32 idx)
{
	int i;

	skel->bss->server_ask[idx] = 1;
	for (i = 0; i < 5000 && skel->bss->server_ask[idx]; i++)
		usleep(1000);
	return !skel->bss->server_ask[idx];
}

/*
 * Have the thread @idx bind its batch, as the thread of a path that has a bind does. Returns
 * what the bind returned: 0 if the thread is the server of the batch now.
 */
static int server_binds(struct coro_queue *skel, __u32 idx)
{
	int i;

	skel->bss->server_bind[idx] = 1;
	for (i = 0; i < 5000 && skel->bss->server_bind[idx]; i++)
		usleep(1000);
	return skel->bss->server_bind[idx] ? -ETIME : skel->bss->server_bound[idx];
}

/*
 * Have the thread @idx take out of its batch what a count says: as many items as wait there.
 * It resumes them, and does not ask the batch once more. Returns how many it took.
 */
static int server_takes(struct coro_queue *skel, __u32 idx)
{
	int i;

	skel->bss->server_taken[idx] = 0;
	skel->bss->server_take[idx] = 1;
	for (i = 0; i < 5000 && skel->bss->server_take[idx]; i++)
		usleep(1000);
	return skel->bss->server_take[idx] ? -ETIME : skel->bss->server_taken[idx];
}

/* Bind the batch of @key to the test, which is no BPF kthread. Returns what the bind returned. */
static int bind_batch(struct coro_queue *skel, __u32 key)
{
	skel->bss->key = key;
	return run(skel->progs.bind_batch);
}

/* Start the thread @idx for the batch of @key. It has not asked the batch yet. */
static bool create_server(struct coro_queue *skel, __u32 idx, __u32 key)
{
	skel->bss->server_key[idx] = key;
	skel->bss->server_end[idx] = 0;
	skel->bss->server_ask[idx] = 0;
	skel->bss->server_bind[idx] = 0;
	skel->bss->server_take[idx] = 0;
	skel->bss->server_empty[idx] = 0;
	return ASSERT_OK(run_server(skel->progs.start_server, idx), "start_server");
}

/*
 * Start the thread @idx for the batch of @key, which is empty. The thread has asked the batch
 * once when this returns, and found nothing, as an executor does before it sleeps. The server
 * of an instance is the thread that found it empty last, so the thread serves the batch before
 * the test puts an item there.
 */
static bool start_server(struct coro_queue *skel, __u32 idx, __u32 key)
{
	if (!ASSERT_EQ(waiting(skel, BATCH, key), 0, "empty for its server") ||
	    !create_server(skel, idx, key))
		return false;
	return ASSERT_TRUE(server_asks(skel, idx), "server_asks");
}

static int stop_server(struct coro_queue *skel, __u32 idx)
{
	return run_server(skel->progs.stop_server, idx);
}

/*
 * The body of the thread that serves a batch returns while items wait there. The keeper gives
 * them back at once, with the cause of its own, and does not wait for the lease. It does so
 * where the body ends: the task of the thread is still there, and nobody has stopped it. The
 * batch is stalled after that, until a program asks it again. The batch of the other key has
 * no server, and its item waits on.
 */
static void test_server_returns(struct coro_queue *skel)
{
	__u64 destroyed = skel->bss->destroyed, start;

	if (!start_server(skel, 0, 0))
		return;
	if (!ASSERT_OK(run_item(skel, WAY_BATCH, 0), "run_item") ||
	    !ASSERT_OK(run_item(skel, WAY_BATCH_HOSTED, 1), "run_item hosted") ||
	    !ASSERT_OK(run_item(skel, WAY_BATCH, 16), "run_item other key"))
		goto out;
	ASSERT_EQ(waiting(skel, BATCH, 0), 2, "waiting");
	start = now_ms();
	skel->bss->server_end[0] = END_RETURN;
	ASSERT_EQ(wait_result(skel, 0), HANDED_BACK | BPF_TESTMOD_ITEM_SERVER, "result");
	ASSERT_EQ(wait_result(skel, 1), HANDED_BACK | BPF_TESTMOD_ITEM_SERVER, "result hosted");
	ASSERT_LT(now_ms() - start, ITEM_LOAN_MS, "before the lease ran out");
	/* The keeper ran the destroy function of the frame of the program, and of no other. */
	ASSERT_EQ(skel->bss->destroyed, destroyed + 1, "destroyed");
	ASSERT_EQ(waiting(skel, BATCH, 0), 0, "waiting after the end");
	ASSERT_EQ(waiting(skel, BATCH, 1), 1, "waiting other key");
	ASSERT_EQ(item_result(skel, 16), 0, "result other key");

	/* The batch is stalled: the keeper refuses the next item. */
	ASSERT_OK(run_item(skel, WAY_BATCH, 2), "run_item stalled");
	ASSERT_EQ(wait_result(skel, 2), HANDED_BACK | BPF_TESTMOD_ITEM_REFUSED, "result stalled");
	/* A program asks the batch for an item, and the stall is over. */
	ASSERT_EQ(take(skel, skel->progs.take_batch, 0), 1, "take_batch empty");
	ASSERT_OK(run_item(skel, WAY_BATCH, 3), "run_item served");
	ASSERT_EQ(waiting(skel, BATCH, 0), 1, "waiting served");
	ASSERT_EQ(take(skel, skel->progs.take_batch, 0), 0, "take_batch");
	ASSERT_EQ(item_result(skel, 3), DONE, "result served");
out:
	/* The thread returned on its own, and the stop collects what it returned. */
	skel->bss->server_end[0] = END_RETURN;
	ASSERT_EQ(stop_server(skel, 0), SERVER_RET, "stop_server");
	take(skel, skel->progs.take_batch, 0);
	ASSERT_EQ(take(skel, skel->progs.take_batch, 1), 0, "take_batch other key");
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live");
}

/*
 * A program stops the thread that serves a batch while an item waits there. The keeper gives
 * the item back, and the batch refuses the next one until another thread asks. That thread
 * serves the batch from then on.
 */
static void test_server_stopped(struct coro_queue *skel)
{
	if (!start_server(skel, 0, 0))
		return;
	if (!ASSERT_OK(run_item(skel, WAY_BATCH, 0), "run_item")) {
		stop_server(skel, 0);
		goto out;
	}
	/* The body returns 0 when it is asked to stop. */
	ASSERT_EQ(stop_server(skel, 0), 0, "stop_server");
	ASSERT_EQ(wait_result(skel, 0), HANDED_BACK | BPF_TESTMOD_ITEM_SERVER, "result");
	ASSERT_OK(run_item(skel, WAY_BATCH_HOSTED, 1), "run_item stalled");
	ASSERT_EQ(item_result(skel, 1), HANDED_BACK | BPF_TESTMOD_ITEM_REFUSED, "result stalled");

	if (!start_server(skel, 1, 0))
		goto out;
	skel->bss->nr_resumed = 0;
	ASSERT_OK(run_item(skel, WAY_BATCH, 2), "run_item served");
	ASSERT_EQ(waiting(skel, BATCH, 0), 1, "waiting served");
	ASSERT_TRUE(server_asks(skel, 1), "server_asks");
	ASSERT_EQ(item_result(skel, 2), DONE, "result served");
	ASSERT_EQ(skel->bss->nr_resumed, 1, "resumed");
	/* Nothing waits when the second thread ends. The batch is stalled all the same. */
	ASSERT_EQ(stop_server(skel, 1), 0, "stop_server again");
	ASSERT_OK(run_item(skel, WAY_BATCH_HOSTED, 3), "run_item stalled again");
	ASSERT_EQ(item_result(skel, 3), HANDED_BACK | BPF_TESTMOD_ITEM_REFUSED,
		  "result stalled again");
out:
	take(skel, skel->progs.take_batch, 0);
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live");
}

/*
 * The body of the thread that serves a batch throws. The kernel unwinds it, and the thread
 * ends as a cancelled program does. The keeper gives back what waits in the batch.
 */
static void test_server_throws(struct coro_queue *skel)
{
	if (!start_server(skel, 0, 0))
		return;
	if (ASSERT_OK(run_item(skel, WAY_BATCH, 0), "run_item") &&
	    ASSERT_OK(run_item(skel, WAY_BATCH_HOSTED, 1), "run_item hosted")) {
		skel->bss->server_end[0] = END_THROW;
		ASSERT_EQ(wait_result(skel, 0), HANDED_BACK | BPF_TESTMOD_ITEM_SERVER, "result");
		ASSERT_EQ(wait_result(skel, 1), HANDED_BACK | BPF_TESTMOD_ITEM_SERVER,
			  "result hosted");
	}
	skel->bss->server_end[0] = END_THROW;
	ASSERT_EQ(stop_server(skel, 0), SERVER_THROWN, "stop_server");
	take(skel, skel->progs.take_batch, 0);
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live");
}

/*
 * Two threads ask one batch, and each finds it empty. The one that did last is its server, and
 * the end of the other one changes nothing: the item waits on, and the batch takes the next
 * one. A task that is not a BPF kthread asks too, like this test, and the server stays what it
 * was.
 */
static void test_server_other(struct coro_queue *skel)
{
	if (!start_server(skel, 0, 0))
		return;
	if (!start_server(skel, 1, 0)) {
		stop_server(skel, 0);
		goto out;
	}
	if (!ASSERT_OK(run_item(skel, WAY_BATCH, 0), "run_item")) {
		stop_server(skel, 0);
		goto stop;
	}
	skel->bss->server_end[0] = END_RETURN;
	ASSERT_EQ(stop_server(skel, 0), SERVER_RET, "stop_server first");
	ASSERT_EQ(waiting(skel, BATCH, 0), 1, "waiting after the first");
	ASSERT_EQ(item_result(skel, 0), 0, "result after the first");
	ASSERT_OK(run_item(skel, WAY_BATCH, 1), "run_item after the first");
	ASSERT_EQ(waiting(skel, BATCH, 0), 2, "waiting not stalled");
	/* The test takes the first item out. The second thread is still the server. */
	ASSERT_EQ(take(skel, skel->progs.take_batch, 0), 0, "take_batch");
	ASSERT_EQ(item_result(skel, 0), DONE, "result taken");
	skel->bss->server_end[1] = END_RETURN;
	ASSERT_EQ(wait_result(skel, 1), HANDED_BACK | BPF_TESTMOD_ITEM_SERVER, "result");
stop:
	skel->bss->server_end[1] = END_RETURN;
	ASSERT_EQ(stop_server(skel, 1), SERVER_RET, "stop_server second");
out:
	take(skel, skel->progs.take_batch, 0);
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live");
}

/*
 * A dequeue that returns an item does not look at the server, so a thread that takes items out
 * and never finds its batch empty is not the server. When its body ends, what waits in the
 * batch waits for the lease.
 *
 * The thread that found the batch empty before is the server meanwhile, also when it asks no
 * more. When its body ends, the keeper gives back what waits and stalls the batch, though the
 * other thread lives. That thread asks again and finds nothing: the stall is over, and it
 * serves the batch.
 */
static void test_server_busy(struct coro_queue *skel)
{
	bool first = false, second = false;
	__u64 start = now_ms();

	/* Two items wait. A thread takes the first one out, and does not see the batch empty. */
	if (!ASSERT_OK(run_item(skel, WAY_BATCH_HOSTED, 0), "run_item") ||
	    !ASSERT_OK(run_item(skel, WAY_BATCH, 1), "run_item for the lease"))
		goto out;
	first = create_server(skel, 0, 0);
	if (!first || !ASSERT_TRUE(server_asks(skel, 0), "server_asks"))
		goto out;
	ASSERT_EQ(item_result(skel, 0), DONE, "result taken");
	/* Its body ends. The keeper leaves the other item, and the lease takes it back. */
	skel->bss->server_end[0] = END_RETURN;
	ASSERT_EQ(stop_server(skel, 0), SERVER_RET, "stop_server");
	first = false;
	ASSERT_EQ(wait_result(skel, 1), HANDED_BACK | BPF_TESTMOD_ITEM_LEASE, "result at the lease");
	ASSERT_GE(now_ms() - start, ITEM_LOAN_MS - 1, "not before the lease ran out");

	/* A thread finds the batch empty. Another one then takes an item out, and is no server. */
	first = start_server(skel, 0, 0);
	if (!first ||
	    !ASSERT_OK(run_item(skel, WAY_BATCH_HOSTED, 2), "run_item busy") ||
	    !ASSERT_OK(run_item(skel, WAY_BATCH, 3), "run_item for the server"))
		goto out;
	second = create_server(skel, 1, 0);
	if (!second || !ASSERT_TRUE(server_asks(skel, 1), "server_asks busy"))
		goto out;
	ASSERT_EQ(item_result(skel, 2), DONE, "result taken busy");
	/* The server ends. The keeper gives back what waits, though the other thread lives. */
	skel->bss->server_end[0] = END_RETURN;
	ASSERT_EQ(wait_result(skel, 3), HANDED_BACK | BPF_TESTMOD_ITEM_SERVER, "result");
	ASSERT_EQ(stop_server(skel, 0), SERVER_RET, "stop_server of the server");
	first = false;
	ASSERT_EQ(stalled(skel, BATCH, 0), 1, "stalled");
	/* The other thread asks, and finds nothing. The stall is over, and it is the server. */
	ASSERT_TRUE(server_asks(skel, 1), "server_asks empty");
	ASSERT_EQ(stalled(skel, BATCH, 0), 0, "stalled served");
	if (ASSERT_OK(run_item(skel, WAY_BATCH, 4), "run_item served")) {
		ASSERT_EQ(waiting(skel, BATCH, 0), 1, "waiting served");
		skel->bss->server_end[1] = END_RETURN;
		ASSERT_EQ(wait_result(skel, 4), HANDED_BACK | BPF_TESTMOD_ITEM_SERVER,
			  "result of the new server");
	}
out:
	if (first) {
		skel->bss->server_end[0] = END_RETURN;
		ASSERT_EQ(stop_server(skel, 0), SERVER_RET, "stop_server first");
	}
	if (second) {
		skel->bss->server_end[1] = END_RETURN;
		ASSERT_EQ(stop_server(skel, 1), SERVER_RET, "stop_server second");
	}
	take(skel, skel->progs.take_batch, 0);
	take(skel, skel->progs.take_batch, 0);
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live");
}

/*
 * A path that has a bind names the server. The thread that binds a batch serves it, though a
 * count drives the thread: it takes exactly as many items out as wait, and never finds the
 * batch empty. When its body ends, what waits comes back at once, with the cause of the
 * server and not at the lease, and the batch is stalled.
 *
 * The bind of the next thread ends the stall, as a program that asks does. That thread takes
 * the place of the server that ended, and its end gives back what waits too.
 */
static void test_server_named(struct coro_queue *skel)
{
	bool first = false, second = false;
	__u64 start;

	/* Two items wait. The thread binds the batch, and takes what the count says: both. */
	if (!ASSERT_OK(run_item(skel, WAY_BATCH_HOSTED, 0), "run_item") ||
	    !ASSERT_OK(run_item(skel, WAY_BATCH, 1), "run_item second"))
		goto out;
	first = create_server(skel, 0, 0);
	if (!first || !ASSERT_OK(server_binds(skel, 0), "server_binds") ||
	    !ASSERT_EQ(server_takes(skel, 0), 2, "server_takes"))
		goto out;
	ASSERT_EQ(item_result(skel, 0), DONE, "result taken");
	ASSERT_EQ(item_result(skel, 1), DONE, "result taken second");
	/* Nothing waits, and the count says so: the thread does not ask. */
	ASSERT_EQ(server_takes(skel, 0), 0, "server_takes nothing");
	/* Two more wait when its body ends. */
	if (!ASSERT_OK(run_item(skel, WAY_BATCH, 2), "run_item for the server") ||
	    !ASSERT_OK(run_item(skel, WAY_BATCH_HOSTED, 3), "run_item hosted for the server"))
		goto out;
	start = now_ms();
	skel->bss->server_end[0] = END_RETURN;
	ASSERT_EQ(wait_result(skel, 2), HANDED_BACK | BPF_TESTMOD_ITEM_SERVER, "result");
	ASSERT_EQ(wait_result(skel, 3), HANDED_BACK | BPF_TESTMOD_ITEM_SERVER, "result hosted");
	ASSERT_LT(now_ms() - start, ITEM_LOAN_MS, "before the lease ran out");
	ASSERT_EQ(stop_server(skel, 0), SERVER_RET, "stop_server");
	first = false;
	ASSERT_EQ(skel->bss->server_empty[0], 0, "never found the batch empty");
	ASSERT_EQ(stalled(skel, BATCH, 0), 1, "stalled");

	/* The next thread binds the batch. The stall is over, and the thread is the server. */
	second = create_server(skel, 1, 0);
	if (!second || !ASSERT_OK(server_binds(skel, 1), "server_binds next"))
		goto out;
	ASSERT_EQ(stalled(skel, BATCH, 0), 0, "stalled after the bind");
	if (!ASSERT_OK(run_item(skel, WAY_BATCH, 4), "run_item next") ||
	    !ASSERT_OK(run_item(skel, WAY_BATCH_HOSTED, 5), "run_item next hosted"))
		goto out;
	ASSERT_EQ(server_takes(skel, 1), 2, "server_takes next");
	ASSERT_EQ(item_result(skel, 4), DONE, "result taken next");
	ASSERT_EQ(item_result(skel, 5), DONE, "result taken next hosted");
	if (!ASSERT_OK(run_item(skel, WAY_BATCH, 6), "run_item for the next server"))
		goto out;
	skel->bss->server_end[1] = END_RETURN;
	ASSERT_EQ(wait_result(skel, 6), HANDED_BACK | BPF_TESTMOD_ITEM_SERVER,
		  "result of the next server");
	ASSERT_EQ(skel->bss->server_empty[1], 0, "next never found the batch empty");
out:
	if (first) {
		skel->bss->server_end[0] = END_RETURN;
		ASSERT_EQ(stop_server(skel, 0), SERVER_RET, "stop_server first");
	}
	if (second) {
		skel->bss->server_end[1] = END_RETURN;
		ASSERT_EQ(stop_server(skel, 1), SERVER_RET, "stop_server second");
	}
	take(skel, skel->progs.take_batch, 0);
	take(skel, skel->progs.take_batch, 0);
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live");
}

/*
 * What a bind does for a caller that cannot be the server. A task that is not a BPF kthread
 * gets an error, like this test: the server stays what it was, and a stall ends all the same.
 * A closed batch gets no server, from no caller. The close forgets the server, and the thread
 * binds again when the batch is open.
 */
static void test_server_not_named(struct coro_queue *skel)
{
	bool server;

	/* A thread binds the batch and ends. Nothing waits, and the batch is stalled. */
	if (!create_server(skel, 0, 0))
		return;
	ASSERT_OK(server_binds(skel, 0), "server_binds");
	skel->bss->server_end[0] = END_RETURN;
	ASSERT_EQ(stop_server(skel, 0), SERVER_RET, "stop_server");
	ASSERT_EQ(stalled(skel, BATCH, 0), 1, "stalled");
	/* The test binds the batch. It is refused, and the stall is over. */
	ASSERT_EQ(bind_batch(skel, 0), -EINVAL, "bind_batch");
	ASSERT_EQ(stalled(skel, BATCH, 0), 0, "stalled after the bind");
	/* The module has batches for the keys 0 and 1. */
	ASSERT_EQ(bind_batch(skel, 2), -ERANGE, "bind_batch no key");

	/* The next thread binds it, and the test does once more. The thread is still the server. */
	server = create_server(skel, 1, 0);
	if (!server || !ASSERT_OK(server_binds(skel, 1), "server_binds next"))
		goto out;
	ASSERT_EQ(bind_batch(skel, 0), -EINVAL, "bind_batch with a server");
	ASSERT_OK(server_binds(skel, 1), "server_binds twice");
	if (!ASSERT_OK(run_item(skel, WAY_BATCH, 0), "run_item"))
		goto out;

	/* The queues close. The item comes back, and nobody can bind the batch. */
	close_queues(skel);
	ASSERT_EQ(item_result(skel, 0), HANDED_BACK | BPF_TESTMOD_ITEM_CLOSE, "result closed");
	ASSERT_EQ(server_binds(skel, 1), -ESHUTDOWN, "server_binds closed");
	ASSERT_EQ(bind_batch(skel, 0), -ESHUTDOWN, "bind_batch closed");
	run(skel->progs.open_queues);

	/* The thread binds the open batch again, and what waits at its end comes back. */
	ASSERT_OK(server_binds(skel, 1), "server_binds open");
	if (!ASSERT_OK(run_item(skel, WAY_BATCH_HOSTED, 1), "run_item open"))
		goto out;
	skel->bss->server_end[1] = END_RETURN;
	ASSERT_EQ(wait_result(skel, 1), HANDED_BACK | BPF_TESTMOD_ITEM_SERVER, "result open");
out:
	run(skel->progs.open_queues);
	if (server) {
		skel->bss->server_end[1] = END_RETURN;
		ASSERT_EQ(stop_server(skel, 1), SERVER_RET, "stop_server next");
	}
	take(skel, skel->progs.take_batch, 0);
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live");
}

/*
 * The queues close while the thread that serves a batch ends. Each item is given back once,
 * by the close or by the end of the thread, whichever takes it first, and the close is over
 * when both are. The body of the thread starts the close and returns, or the test starts it
 * when it has told the body to return.
 */
static void test_server_close(struct coro_queue *skel)
{
	int i, result;

	for (i = 0; i < 8; i++) {
		if (!start_server(skel, 0, 0))
			break;
		if (!ASSERT_OK(run_item(skel, WAY_BATCH, 0), "run_item") ||
		    !ASSERT_OK(run_item(skel, WAY_BATCH_HOSTED, 1), "run_item hosted")) {
			stop_server(skel, 0);
			break;
		}
		if (i & 1) {
			skel->bss->server_end[0] = END_RETURN;
			run(skel->progs.close_queues);
		} else {
			skel->bss->server_end[0] = END_CLOSE;
		}
		ASSERT_EQ(stop_server(skel, 0), SERVER_RET, "stop_server");
		ASSERT_EQ(wait_closed(skel), 2, "closed");
		ASSERT_EQ(run(skel->progs.items_live), 0, "items_live closed");
		result = item_result(skel, 0);
		if (result != (HANDED_BACK | BPF_TESTMOD_ITEM_CLOSE))
			ASSERT_EQ(result, HANDED_BACK | BPF_TESTMOD_ITEM_SERVER, "result");
		result = item_result(skel, 1);
		if (result != (HANDED_BACK | BPF_TESTMOD_ITEM_CLOSE))
			ASSERT_EQ(result, HANDED_BACK | BPF_TESTMOD_ITEM_SERVER, "result hosted");
		run(skel->progs.open_queues);
	}
	run(skel->progs.open_queues);
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live");
}

/*
 * The keeper says when it gives an item back: the tracepoint fires once for each item, with
 * the cause, and names the path and the queue. It does not fire for an item that a program
 * resumes, that the module takes back by its object, or that a queue declines.
 */
static void test_back(struct coro_queue *skel)
{
	__u64 back[BPF_CORO_QUEUE_CAUSES], bad = skel->bss->back_bad;
	int i;

	for (i = 0; i < BPF_CORO_QUEUE_CAUSES; i++)
		back[i] = skel->bss->back[i];
	skel->bss->back_queue[0] = 0;

	/* Resumed, taken back by its object, and declined: the keeper gives nothing back. */
	if (ASSERT_OK(run_item(skel, WAY_SHELF, 0), "run_item resumed"))
		ASSERT_EQ(take(skel, skel->progs.take_shelf, 0), 0, "take_shelf");
	if (ASSERT_OK(run_item(skel, WAY_SHELF, 1), "run_item taken back")) {
		skel->bss->item_id = 1;
		ASSERT_EQ(run(skel->progs.take_back_item), 1, "take_back_item");
	}
	ASSERT_OK(run_item(skel, WAY_SHELF, 3), "run_item declined");
	ASSERT_EQ(item_result(skel, 3), ABANDONED, "result declined");
	ASSERT_STREQ(skel->bss->back_queue, "", "back queue of none");

	/* A program drops a continuation. */
	skel->bss->drop_it = true;
	if (ASSERT_OK(run_item(skel, WAY_SHELF, 0), "run_item drop")) {
		ASSERT_EQ(take(skel, skel->progs.take_shelf, 0), 0, "take_shelf drop");
		ASSERT_EQ(wait_result(skel, 0), COMPLETED | BPF_TESTMOD_ITEM_DROP, "result drop");
		ASSERT_STREQ(skel->bss->back_queue, "shelf", "back queue drop");
	}
	skel->bss->drop_it = false;
	ASSERT_EQ(skel->bss->back[BPF_CORO_QUEUE_DROP], back[BPF_CORO_QUEUE_DROP] + 1, "back drop");

	/* The thread that serves a batch ends. */
	if (start_server(skel, 0, 0)) {
		if (ASSERT_OK(run_item(skel, WAY_BATCH, 1), "run_item server"))
			skel->bss->server_end[0] = END_RETURN;
		ASSERT_EQ(wait_result(skel, 1), HANDED_BACK | BPF_TESTMOD_ITEM_SERVER,
			  "result server");
		ASSERT_STREQ(skel->bss->back_queue, "batch", "back queue server");
		skel->bss->server_end[0] = END_RETURN;
		ASSERT_EQ(stop_server(skel, 0), SERVER_RET, "stop_server");
	}
	ASSERT_EQ(skel->bss->back[BPF_CORO_QUEUE_SERVER], back[BPF_CORO_QUEUE_SERVER] + 1,
		  "back server");

	/* The batch is stalled, and the keeper refuses the next item. */
	if (ASSERT_OK(run_item(skel, WAY_BATCH, 2), "run_item refused"))
		ASSERT_EQ(wait_result(skel, 2), HANDED_BACK | BPF_TESTMOD_ITEM_REFUSED,
			  "result refused");
	ASSERT_EQ(skel->bss->back[BPF_CORO_QUEUE_REFUSED], back[BPF_CORO_QUEUE_REFUSED] + 1,
		  "back refused");
	take(skel, skel->progs.take_batch, 0);

	/* The queues close with two items at a desk. */
	if (ASSERT_OK(run_item(skel, WAY_DESK, 4), "run_item close") &&
	    ASSERT_OK(run_item(skel, WAY_DESK_HOSTED, 5), "run_item close hosted")) {
		close_queues(skel);
		ASSERT_STREQ(skel->bss->back_queue, "desk", "back queue close");
	}
	run(skel->progs.open_queues);
	ASSERT_EQ(skel->bss->back[BPF_CORO_QUEUE_CLOSE], back[BPF_CORO_QUEUE_CLOSE] + 2,
		  "back close");

	ASSERT_EQ(skel->bss->back[BPF_CORO_QUEUE_LEASE], back[BPF_CORO_QUEUE_LEASE], "back lease");
	ASSERT_STREQ(skel->bss->back_graph, "testmod_item", "back graph");
	ASSERT_EQ(skel->bss->back_bad, bad, "back bad");
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live");
}

/* The time between two items of the test of the ages. */
#define AGE_GAP_MS	100
#define AGE_GAP_NS	(AGE_GAP_MS * 1000000ULL)

/*
 * What the module reads of an instance. The age of a batch is the time for which its oldest
 * item has waited, and 0 if it has none: it drops when that item leaves. An instance is
 * stalled from the end of its server until a program asks it, or until the module opens it.
 * A look under the lock of an instance finds the items that wait in it.
 */
static void test_reads(struct coro_queue *skel)
{
	__u64 age;

	ASSERT_EQ(batch_age(skel, 0), 0, "age empty");
	ASSERT_EQ(stalled(skel, BATCH, 0), 0, "stalled empty");
	ASSERT_EQ(look(skel, BATCH, 0), 0, "look empty");
	if (!ASSERT_OK(run_item(skel, WAY_BATCH, 0), "run_item"))
		return;
	usleep(AGE_GAP_MS * 1000);
	if (!ASSERT_OK(run_item(skel, WAY_BATCH_HOSTED, 1), "run_item later"))
		goto out;
	age = batch_age(skel, 0);
	ASSERT_GE(age, AGE_GAP_NS, "age of the oldest");
	ASSERT_LT(age, ITEM_LOAN_MS * 1000000ULL, "age below the lease");
	ASSERT_EQ(batch_age(skel, 1), 0, "age other key");
	ASSERT_EQ(look(skel, BATCH, 0), 2, "look");
	ASSERT_EQ(look(skel, BATCH, 1), 0, "look other key");
	ASSERT_EQ(look(skel, SHELF, 0), 0, "look other queue");
	ASSERT_EQ(look(skel, 3, 0), -EINVAL, "look no such queue");
	/* The oldest item leaves, and the age is that of the item that came later. */
	ASSERT_EQ(take(skel, skel->progs.take_batch_aged, 0), 0, "take_batch_aged");
	ASSERT_GE(skel->bss->age_before, age, "age before");
	ASSERT_GT(skel->bss->age_after, 0, "age after");
	ASSERT_LE(skel->bss->age_after + AGE_GAP_NS / 2, skel->bss->age_before, "age dropped");
	ASSERT_EQ(look(skel, BATCH, 0), 1, "look after one left");
	ASSERT_EQ(take(skel, skel->progs.take_batch_aged, 0), 0, "take_batch_aged last");
	ASSERT_EQ(skel->bss->age_after, 0, "age after the last");
	ASSERT_EQ(look(skel, BATCH, 0), 0, "look after the last");
	ASSERT_EQ(item_result(skel, 0), DONE, "result");
	ASSERT_EQ(item_result(skel, 1), DONE, "result later");

	/* The server of an empty batch ends. The batch is empty still, and stalled now. */
	if (!start_server(skel, 0, 0))
		goto out;
	ASSERT_EQ(stalled(skel, BATCH, 0), 0, "stalled with a server");
	skel->bss->server_end[0] = END_RETURN;
	ASSERT_EQ(stop_server(skel, 0), SERVER_RET, "stop_server");
	ASSERT_EQ(waiting(skel, BATCH, 0), 0, "waiting");
	ASSERT_EQ(stalled(skel, BATCH, 0), 1, "stalled");
	ASSERT_EQ(stalled(skel, BATCH, 1), 0, "stalled other key");
	ASSERT_EQ(stalled(skel, SHELF, 0), 0, "stalled other queue");
	ASSERT_EQ(stalled(skel, 3, 0), -EINVAL, "stalled no such queue");
	/* An open ends the stall, like a program that asks. */
	run(skel->progs.open_queues);
	ASSERT_EQ(stalled(skel, BATCH, 0), 0, "stalled open");
out:
	take(skel, skel->progs.take_batch, 0);
	take(skel, skel->progs.take_batch, 0);
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live");
}

/* Have the thread @idx ask each of the many instances of the module once. */
static bool server_asks_many(struct coro_queue *skel, __u32 idx)
{
	int i;

	skel->bss->server_ask_many[idx] = 1;
	for (i = 0; i < 5000 && skel->bss->server_ask_many[idx]; i++)
		usleep(1000);
	return !skel->bss->server_ask_many[idx];
}

/*
 * The module closes the first @nr of its many instances as @how says. Returns the number of
 * instances that asked for a wait for a grace period, and the time of the closes in @ns.
 */
static int many_close(struct coro_queue *skel, __u32 nr, __u32 how, __u64 *ns)
{
	int asked;

	skel->bss->many_nr = nr;
	skel->bss->many_how = how;
	asked = run(skel->progs.many_close);
	if (ns)
		*ns = skel->bss->many_ns;
	return asked;
}

/*
 * Put the item @id into the batch of @key from its own continuation. start() puts it there
 * with a frame in the item, a program takes it out and calls it, and it goes in again where
 * it is. It waits at the node that the destroy function of its frame was verified for.
 */
static bool stay(struct coro_queue *skel, __u32 id, __u32 key)
{
	return ASSERT_OK(run_item(skel, WAY_BATCH_STAYS, id), "run_item stays") &&
	       ASSERT_EQ(take(skel, skel->progs.take_batch, key), 0, "take_batch stays") &&
	       ASSERT_EQ(waiting(skel, BATCH, key), 1, "waiting stays");
}

/*
 * The keeper holds the program of a frame in a host until the callback of the queue has
 * returned, so the callback can run the destroy function of the frame. The module does for
 * an item that stays in its batch, and the item ends as its destroy function ends it, not by
 * the drop path of the batch. The module also says whether the keeper held the program in
 * the callback. Here the lease of the item runs out.
 */
static void test_stay_lease(struct coro_queue *skel)
{
	__u64 stays = skel->bss->destroyed_stays, hosted = skel->bss->destroyed_hosted;
	__u64 start = now_ms();

	if (!stay(skel, 0, 0))
		return;
	ASSERT_EQ(wait_result(skel, 0), ABANDONED | BPF_TESTMOD_ITEM_LEASE | HELD, "result");
	ASSERT_GE(now_ms() - start, ITEM_LOAN_MS - 1, "not before the lease ran out");
	ASSERT_EQ(skel->bss->destroyed_stays, stays + 1, "destroyed_stays");
	ASSERT_EQ(skel->bss->destroyed_hosted, hosted, "destroyed_hosted");
	/* A program asks the batch for an item, and the stall is over. */
	ASSERT_EQ(take(skel, skel->progs.take_batch, 0), 1, "take_batch empty");
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live");
}

/* The same where the thread that serves the batch ends. */
static void test_stay_server(struct coro_queue *skel)
{
	__u64 stays = skel->bss->destroyed_stays, start;

	if (!start_server(skel, 0, 0))
		return;
	/* The thread takes the item out and calls it, and the item goes into the batch again. */
	if (!ASSERT_OK(run_item(skel, WAY_BATCH_STAYS, 0), "run_item stays") ||
	    !ASSERT_TRUE(server_asks(skel, 0), "server_asks stays") ||
	    !ASSERT_EQ(waiting(skel, BATCH, 0), 1, "waiting stays"))
		goto out;
	start = now_ms();
	skel->bss->server_end[0] = END_RETURN;
	ASSERT_EQ(wait_result(skel, 0), ABANDONED | BPF_TESTMOD_ITEM_SERVER | HELD, "result");
	ASSERT_LT(now_ms() - start, ITEM_LOAN_MS, "before the lease ran out");
	ASSERT_EQ(skel->bss->destroyed_stays, stays + 1, "destroyed_stays");
out:
	skel->bss->server_end[0] = END_RETURN;
	ASSERT_EQ(stop_server(skel, 0), SERVER_RET, "stop_server");
	/* A program asks the batch for an item, and the stall is over. */
	take(skel, skel->progs.take_batch, 0);
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live");
}

/*
 * The same where the batch is closed. The keeper holds no program for a handle that a program
 * drops, so the module runs no destroy function for such an item: it ends by the drop path.
 */
static void test_stay_close(struct coro_queue *skel)
{
	__u64 stays = skel->bss->destroyed_stays;

	if (!stay(skel, 0, 0))
		return;
	close_queues(skel);
	ASSERT_EQ(item_result(skel, 0), ABANDONED | BPF_TESTMOD_ITEM_CLOSE | HELD, "result");
	ASSERT_EQ(skel->bss->destroyed_stays, stays + 1, "destroyed_stays");
	run(skel->progs.open_queues);

	if (!stay(skel, 1, 0))
		return;
	skel->bss->drop_it = true;
	ASSERT_EQ(take(skel, skel->progs.take_batch, 0), 0, "take_batch drops");
	skel->bss->drop_it = false;
	ASSERT_EQ(wait_result(skel, 1), HANDED_BACK | BPF_TESTMOD_ITEM_DROP, "result dropped");
	ASSERT_EQ(skel->bss->destroyed_stays, stays + 1, "destroyed_stays dropped");
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live");
}

/*
 * The slots of a new reserve are zeroed, and a slot comes back as its user left it, see
 * bpf_coro_reserve_new(). Both reserves have more slots than the cache of a CPU, and the
 * second one is too large for the slab: vmalloc has its memory.
 */
static void test_reserve(struct coro_queue *skel)
{
	skel->bss->reserve_nr = 100;
	skel->bss->reserve_size = 64;
	ASSERT_EQ(run(skel->progs.reserve_slots), 0, "reserve_slots");
	skel->bss->reserve_nr = 3000;
	skel->bss->reserve_size = 2048;
	ASSERT_EQ(run(skel->progs.reserve_slots), 0, "reserve_slots large");
	skel->bss->reserve_size = 12;
	ASSERT_EQ(run(skel->progs.reserve_slots), -EINVAL, "reserve_slots odd size");
}

#define MANY		BPF_TESTMOD_ITEM_MANY
#define MANY_EACH	BPF_TESTMOD_ITEM_MANY_EACH
#define MANY_LATER	BPF_TESTMOD_ITEM_MANY_LATER
/* So many closes, one after the other, take longer than the two steps for all instances. */
#define MANY_FEW	16

/*
 * A subsystem closes many instances at once: it shuts each of them and waits once. An
 * instance asks for the wait if a thread that ends may still look at it: it has a server, or
 * its server ended less than a grace period ago. So the instances that a thread serves are
 * closed in about one grace period, where a close of each waits for as many.
 *
 * A shut that itself takes as long as a grace period asks for none, so the test does not say
 * how many of the instances with a server ask.
 */
static void test_close_many(struct coro_queue *skel)
{
	__u64 few_ns = 0, all_ns = 0;

	/* What an earlier subtest left of them. */
	many_close(skel, MANY, MANY_LATER, NULL);
	/* Nobody asked them. */
	ASSERT_EQ(many_close(skel, MANY, 0, NULL), 0, "asked by nobody");
	/* A task that is no BPF kthread asked them. It is no server. */
	run(skel->progs.many_ask);
	ASSERT_EQ(many_close(skel, MANY, 0, NULL), 0, "asked by a syscall program");

	if (!start_server(skel, 0, 0))
		return;
	/* A thread serves them, and the module closes a few of them one after the other. */
	if (!ASSERT_TRUE(server_asks_many(skel, 0), "server_asks_many"))
		goto stop;
	ASSERT_EQ(many_close(skel, MANY_FEW, MANY_EACH, &few_ns), MANY_FEW, "close each");
	/* The thread serves them again, and the module closes all of them in two steps. */
	if (!ASSERT_TRUE(server_asks_many(skel, 0), "server_asks_many again"))
		goto stop;
	ASSERT_GT(many_close(skel, MANY, 0, &all_ns), 0, "served");
	ASSERT_LT(all_ns, few_ns, "time of all in two steps, below that of a few closes");
	printf("%s:%d closes took %llu us, the two steps for %d instances took %llu us\n",
	       __func__, MANY_FEW, few_ns / 1000, MANY, all_ns / 1000);
	/* They have no server now, and nobody has asked them since. */
	ASSERT_EQ(many_close(skel, MANY, 0, NULL), 0, "closed before");

	/* The server ends. Another thread serves them then, and it lives when they close. */
	if (!ASSERT_TRUE(server_asks_many(skel, 0), "server_asks_many before the end"))
		goto stop;
	skel->bss->server_end[0] = END_RETURN;
	ASSERT_EQ(stop_server(skel, 0), SERVER_RET, "stop_server");
	if (!start_server(skel, 0, 0))
		return;
	if (!ASSERT_TRUE(server_asks_many(skel, 0), "server_asks_many new"))
		goto stop;
	ASSERT_GT(many_close(skel, MANY, MANY_LATER, NULL), 0, "served by a new thread");

	/* The server ends, and the close comes at once: some ask for the wait, or none. */
	if (!ASSERT_TRUE(server_asks_many(skel, 0), "server_asks_many at once"))
		goto stop;
	skel->bss->server_end[0] = END_RETURN;
	ASSERT_EQ(stop_server(skel, 0), SERVER_RET, "stop_server at once");
	ASSERT_GE(many_close(skel, MANY, 0, NULL), 0, "server ended just now");

	/* The server ends, and a grace period passes: no thread that ends looks at them. */
	if (!start_server(skel, 0, 0))
		return;
	if (!ASSERT_TRUE(server_asks_many(skel, 0), "server_asks_many last"))
		goto stop;
	skel->bss->server_end[0] = END_RETURN;
	ASSERT_EQ(stop_server(skel, 0), SERVER_RET, "stop_server last");
	ASSERT_EQ(many_close(skel, MANY, MANY_LATER, NULL), 0, "server ended before");
	run(skel->progs.open_queues);
	ASSERT_EQ(run(skel->progs.items_live), 0, "items_live");
	return;
stop:
	skel->bss->server_end[0] = END_RETURN;
	stop_server(skel, 0);
	run(skel->progs.open_queues);
}

void test_coro_queue(void)
{
	struct bpf_link *link = NULL, *back = NULL;
	struct coro_queue *skel;

	/*
	 * The programs that call the frames of start() name the member in their source:
	 * libbpf loads the member first and binds them.
	 */
	skel = coro_queue__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		return;
	link = bpf_map__attach_struct_ops(skel->maps.item_ops);
	if (!ASSERT_OK_PTR(link, "attach"))
		goto out;
	/* The keeper says what it gives back, for every subtest. */
	back = bpf_program__attach(skel->progs.item_back);
	if (!ASSERT_OK_PTR(back, "attach item_back"))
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
	if (test__start_subtest("take_back_race"))
		test_take_back_race(skel);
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
	if (test__start_subtest("server_returns"))
		test_server_returns(skel);
	if (test__start_subtest("server_stopped"))
		test_server_stopped(skel);
	if (test__start_subtest("server_throws"))
		test_server_throws(skel);
	if (test__start_subtest("server_other"))
		test_server_other(skel);
	if (test__start_subtest("server_busy"))
		test_server_busy(skel);
	if (test__start_subtest("server_named"))
		test_server_named(skel);
	if (test__start_subtest("server_not_named"))
		test_server_not_named(skel);
	if (test__start_subtest("server_close"))
		test_server_close(skel);
	if (test__start_subtest("close_many"))
		test_close_many(skel);
	if (test__start_subtest("back"))
		test_back(skel);
	if (test__start_subtest("reads"))
		test_reads(skel);
	if (test__start_subtest("stay_lease"))
		test_stay_lease(skel);
	if (test__start_subtest("stay_server"))
		test_stay_server(skel);
	if (test__start_subtest("stay_close"))
		test_stay_close(skel);
	if (test__start_subtest("reserve"))
		test_reserve(skel);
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
	bpf_link__destroy(back);
	bpf_link__destroy(link);
	coro_queue__destroy(skel);
}
