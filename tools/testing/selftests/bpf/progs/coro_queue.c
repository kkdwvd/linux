// SPDX-License-Identifier: GPL-2.0
/*
 * The keeper of a queue of a computation graph, see <linux/bpf_coro_queue.h>. The path
 * "testmod_item" of bpf_testmod has three queues that the keeper keeps, "shelf", "batch" and
 * "desk", see test_kmods/bpf_testmod_item.c. The member start() suspends an item into one of
 * them. Syscall programs that are bound to the member take the continuations out, and resume
 * or drop them. See prog_tests/coro_queue.c.
 */
#include <vmlinux.h>
#include <errno.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"
#include "../test_kmods/bpf_testmod.h"
#include "../test_kmods/bpf_testmod_kfunc.h"

extern void *bpf_coro_frame_alloc(__u64 size, void *ctx) __ksym;
extern void bpf_coro_frame_free(void *frame) __ksym;
extern void *bpf_kfunc_call_test_coro_host(__u64 size, struct bpf_coro_test_host *host) __ksym;
extern void *bpf_kfunc_call_test_coro_host_bare(__u64 size,
						struct bpf_coro_test_host *host) __ksym;
extern int bpf_kfunc_call_test_coro_reserve(__u32 nr, __u32 size) __ksym;

char _license[] SEC("license") = "GPL";

/* What a compiler emits for a coroutine handle: the functions are in the frame. */
#define coro_resume(coro)	((void (*)(void *))((void **)(coro))[0])(coro)
#define coro_destroy(coro)	((void (*)(void *))((void **)(coro))[1])(coro)

/* Where start() suspends an item, and what kind of frame the item gets. */
enum {
	WAY_SHELF,		/* a frame in the item, into the queue "shelf" */
	WAY_SHELF_BARE,		/* a bare frame in the item, into the queue "shelf" */
	WAY_BATCH,		/* a frame of the program, into the queue "batch" */
	WAY_BATCH_HOSTED,	/* a frame in the item, into the queue "batch" */
	WAY_DESK,		/* a frame of the program, into the queue "desk" */
	WAY_DESK_HOSTED,	/* a frame in the item, into the queue "desk" */
	WAY_BATCH_STAYS,	/* the same into "batch", and again from the continuation */
};

__u32 way;
__u32 item_id;
/* The instance that a program takes a continuation out of. */
__u32 key;
/* The queue that waiting() and destroy_next() look at: a BPF_TESTMOD_ITEM_* queue. */
__u32 queue;
/* A program that takes a continuation out drops it, it does not call it. */
bool drop_it;
/*
 * What the continuation of an item does when it is resumed the next time. It ends the item
 * if this is 0.
 */
enum {
	AGAIN_SAME = 1,		/* it suspends the item into its queue again */
	AGAIN_MOVE,		/* it moves the item from its shelf into a batch */
};

__u32 again;
/* The continuation of an item at a desk waits until the close of the queues has started. */
bool wait_for_close;
/* How far that close had come when the continuation went on, see bpf_testmod_item_closing(). */
int closing_seen;
/*
 * How far it had come when the continuation had ended the item, and the program that called
 * it was still in the read section of that call.
 */
int closing_after;
/* The ids of the items that were resumed, in that order. */
__u32 order[8];
__u32 nr_resumed;
__u64 declined, destroyed, destroyed_hosted, dropped;
/* How often the module ran the destroy function of an item that stays in its batch. */
__u64 destroyed_stays;
/* The destroy function of a frame in an item ends the item as done, and does not abandon it. */
bool destroy_done;
/*
 * The keeper has an invocation of an item from its suspension until it ends, see
 * bpf_testmod_item_busy(). How often start() found that it has one of a new item, and how
 * often a function of a frame found that it has none.
 */
__u64 busy_at_start, idle_in_frame;

/*
 * The frame of an item, as a compiler lays out the frame of a coroutine: the resume
 * function, the destroy function, and then what the coroutine keeps, which is the item.
 */
#define ITEM_FRAME_SIZE	24

static __always_inline void item_note(struct bpf_testmod_item *item)
{
	__u32 n = nr_resumed;

	if (!bpf_testmod_item_busy(item))
		idle_in_frame++;
	if (n < ARRAY_SIZE(order))
		order[n] = bpf_testmod_item_id(item);
	nr_resumed = n + 1;
}

/*
 * The keeper takes back an item whose frame is the program's, or a program drops it. A
 * program that holds the continuation can call this too.
 */
static __noinline __used void item_destroy(void *frame)
{
	__u64 *f = frame;

	destroyed++;
	if (!bpf_testmod_item_busy((struct bpf_testmod_item *)f[2]))
		idle_in_frame++;
	bpf_testmod_item_abandon((struct bpf_testmod_item *)f[2]);
	bpf_coro_frame_free(frame);
}

/*
 * A queue that programs resume wants a destroy function in every frame. The kernel does not
 * call the one of a frame in an item: it ends such an item without the program. A program
 * that holds the continuation can call it. The item is at the node that its queue resumes
 * at then, so the function can end it with bpf_testmod_item_done(), like the resume
 * function.
 */
static __noinline __used void item_destroy_hosted(void *frame)
{
	__u64 *f = frame;

	destroyed_hosted++;
	if (!bpf_testmod_item_busy((struct bpf_testmod_item *)f[2]))
		idle_in_frame++;
	if (destroy_done)
		bpf_testmod_item_done((struct bpf_testmod_item *)f[2]);
	else
		bpf_testmod_item_abandon((struct bpf_testmod_item *)f[2]);
}

/* The last continuation of an item whose frame is in the item. The frame goes with it. */
static __noinline __used void item_ends_hosted(void *frame)
{
	__u64 *f = frame;

	item_note((struct bpf_testmod_item *)f[2]);
	bpf_testmod_item_done((struct bpf_testmod_item *)f[2]);
}

/*
 * The destroy function of an item that stays in its batch. The module runs it for an item
 * that the keeper takes back, from the callback of the queue. The keeper has let go of the
 * item then, and the end kfunc ends it.
 */
static __noinline __used void item_destroy_stays(void *frame)
{
	__u64 *f = frame;

	destroyed_stays++;
	bpf_testmod_item_abandon((struct bpf_testmod_item *)f[2]);
}

/*
 * A program took an item with a frame in the item out of its batch and called it. The item
 * goes into the batch again and stays at its node: the destroy function of its frame is
 * verified for where the item waits.
 */
static __noinline __used void item_stays(void *frame)
{
	__u64 *f = frame;

	item_note((struct bpf_testmod_item *)f[2]);
	f[0] = (__u64)item_ends_hosted;
	f[1] = (__u64)item_destroy_stays;
	if (bpf_testmod_item_batch_stay(frame, (struct bpf_testmod_item *)f[2]))
		return;
	bpf_testmod_item_done((struct bpf_testmod_item *)f[2]);
}

/* The last continuation of an item with a frame of the program. */
static __noinline __used void item_ends(void *frame)
{
	__u64 *f = frame;

	item_note((struct bpf_testmod_item *)f[2]);
	bpf_testmod_item_done((struct bpf_testmod_item *)f[2]);
	bpf_coro_frame_free(frame);
}

/*
 * A syscall program took the item off its shelf and called it. The item ends, goes back on
 * the shelf at the last level, or moves into the batch of its key.
 */
static __noinline __used void item_shelved(void *frame)
{
	__u64 *f = frame;
	__u32 how = again;

	again = 0;
	item_note((struct bpf_testmod_item *)f[2]);
	f[0] = (__u64)item_ends_hosted;
	if (how == AGAIN_SAME &&
	    bpf_testmod_item_shelve(frame, (struct bpf_testmod_item *)f[2], 2))
		return;
	if (how == AGAIN_MOVE) {
		bpf_testmod_item_batch_hosted(frame, (struct bpf_testmod_item *)f[2]);
		return;
	}
	bpf_testmod_item_done((struct bpf_testmod_item *)f[2]);
}

/* The same for an item out of a batch, with a frame of the program. */
static __noinline __used void item_batched(void *frame)
{
	__u64 *f = frame;
	__u32 how = again;

	again = 0;
	item_note((struct bpf_testmod_item *)f[2]);
	if (how == AGAIN_SAME) {
		f[0] = (__u64)item_ends;
		bpf_testmod_item_batch(frame, (struct bpf_testmod_item *)f[2]);
		return;
	}
	bpf_testmod_item_done((struct bpf_testmod_item *)f[2]);
	bpf_coro_frame_free(frame);
}

/*
 * A syscall program took the item from its desk and called it where it may sleep. The
 * continuation sleeps: it waits for the close of the queues to start if the test wants that,
 * and the item waits for a moment.
 */
static __noinline __used void item_at_desk(void *frame)
{
	__u64 *f = frame;

	if (wait_for_close)
		closing_seen = bpf_testmod_item_closing_nap();
	item_note((struct bpf_testmod_item *)f[2]);
	bpf_testmod_item_nap((struct bpf_testmod_item *)f[2]);
	bpf_testmod_item_done((struct bpf_testmod_item *)f[2]);
	bpf_coro_frame_free(frame);
}

/* The same for a frame in the item. */
static __noinline __used void item_at_desk_hosted(void *frame)
{
	__u64 *f = frame;

	item_note((struct bpf_testmod_item *)f[2]);
	bpf_testmod_item_nap((struct bpf_testmod_item *)f[2]);
	bpf_testmod_item_done((struct bpf_testmod_item *)f[2]);
}

/*
 * The level of an item on its shelf is in its id. The shelf has three levels, so it declines
 * an item whose id ends in 3.
 */
static __always_inline int shelve(struct bpf_testmod_item *item, bool bare)
{
	__u64 *f;

	if (bare)
		f = bpf_kfunc_call_test_coro_host_bare(ITEM_FRAME_SIZE, (void *)item);
	else
		f = bpf_kfunc_call_test_coro_host(ITEM_FRAME_SIZE, (void *)item);
	if (!f) {
		bpf_testmod_item_abandon(item);
		return -1;
	}
	f[0] = (__u64)item_shelved;
	f[1] = (__u64)item_destroy_hosted;
	f[2] = (__u64)item;
	/* The shelf does not take the item: it goes on in line, and ends here. */
	if (!bpf_testmod_item_shelve(f, item, bpf_testmod_item_id(item) & 3)) {
		declined++;
		bpf_testmod_item_abandon(item);
	}
	return 0;
}

SEC("struct_ops/start")
int BPF_PROG(item_start, struct bpf_testmod_item *item)
{
	__u64 *f;

	if (bpf_testmod_item_busy(item))
		busy_at_start++;
	if (way == WAY_SHELF)
		return shelve(item, false);
	if (way == WAY_SHELF_BARE)
		return shelve(item, true);
	if (way == WAY_BATCH_HOSTED || way == WAY_DESK_HOSTED || way == WAY_BATCH_STAYS) {
		f = bpf_kfunc_call_test_coro_host(ITEM_FRAME_SIZE, (void *)item);
		if (!f) {
			bpf_testmod_item_abandon(item);
			return -1;
		}
		f[1] = (__u64)item_destroy_hosted;
		f[2] = (__u64)item;
		if (way == WAY_DESK_HOSTED) {
			f[0] = (__u64)item_at_desk_hosted;
			bpf_testmod_item_desk_hosted(f, item);
			return 0;
		}
		bpf_testmod_item_lend(item);
		f[0] = (__u64)item_ends_hosted;
		if (way == WAY_BATCH_STAYS)
			f[0] = (__u64)item_stays;
		bpf_testmod_item_batch_hosted(f, item);
		return 0;
	}
	f = bpf_coro_frame_alloc(ITEM_FRAME_SIZE, NULL);
	if (!f) {
		bpf_testmod_item_abandon(item);
		return -1;
	}
	f[1] = (__u64)item_destroy;
	f[2] = (__u64)item;
	if (way == WAY_DESK) {
		f[0] = (__u64)item_at_desk;
		bpf_testmod_item_desk(f, item);
		return 0;
	}
	bpf_testmod_item_lend(item);
	f[0] = (__u64)item_batched;
	bpf_testmod_item_batch(f, item);
	return 0;
}

SEC(".struct_ops.link")
struct bpf_testmod_item_ops item_ops = {
	.start = (void *)item_start,
};

/*
 * Take an item off the shelf of @key and resume it, or drop it. The program is bound to the
 * member start(), whose frames it calls. Returns 1 if the shelf has nothing for it.
 */
SEC("syscall")
__coro_prog(item_start)
int take_shelf(void *ctx)
{
	struct bpf_testmod_item_on_shelf *cont = bpf_testmod_item_shelf_next(key);

	if (!cont)
		return 1;
	if (drop_it) {
		dropped++;
		bpf_testmod_item_shelf_drop(cont);
		return 0;
	}
	bpf_rcu_read_lock();
	coro_resume(cont);
	bpf_rcu_read_unlock();
	return 0;
}

/*
 * The same program, bound to run_item(), which puts nothing on the shelf: the shelf has no
 * frame that it may call. A program that is bound to no program at all is not loaded, see
 * takes_unbound() in verifier_coro_queue.c.
 */
SEC("syscall")
__coro_prog(run_item)
int take_shelf_stranger(void *ctx)
{
	struct bpf_testmod_item_on_shelf *cont = bpf_testmod_item_shelf_next(key);

	if (!cont)
		return 1;
	bpf_rcu_read_lock();
	coro_resume(cont);
	bpf_rcu_read_unlock();
	return 0;
}

SEC("syscall")
__coro_prog(item_start)
int take_batch(void *ctx)
{
	struct bpf_testmod_item_in_batch *cont = bpf_testmod_item_batch_next(key);

	if (!cont)
		return 1;
	if (drop_it) {
		dropped++;
		bpf_testmod_item_batch_drop(cont);
		return 0;
	}
	bpf_rcu_read_lock();
	coro_resume(cont);
	bpf_rcu_read_unlock();
	return 0;
}

/*
 * The same for the desk of @key. Its continuation may sleep, so the program calls it outside
 * a read section of RCU.
 */
SEC("syscall")
__coro_prog(item_start)
int take_desk(void *ctx)
{
	struct bpf_testmod_item_at_desk *cont = bpf_testmod_item_desk_next(key);

	if (!cont)
		return 1;
	if (drop_it) {
		dropped++;
		bpf_testmod_item_desk_drop(cont);
		return 0;
	}
	coro_resume(cont);
	return 0;
}

/*
 * Take an item out of @queue of @key, and call the destroy function of its frame and not the
 * resume function. A destroy function does not sleep, also in a frame of a desk, so the call
 * is in a read section of RCU. Returns 1 if the queue has nothing for the program.
 */
SEC("syscall")
__coro_prog(item_start)
int destroy_next(void *ctx)
{
	if (queue == BPF_TESTMOD_ITEM_SHELF) {
		struct bpf_testmod_item_on_shelf *cont = bpf_testmod_item_shelf_next(key);

		if (!cont)
			return 1;
		bpf_rcu_read_lock();
		coro_destroy(cont);
		bpf_rcu_read_unlock();
	} else if (queue == BPF_TESTMOD_ITEM_BATCH) {
		struct bpf_testmod_item_in_batch *cont = bpf_testmod_item_batch_next(key);

		if (!cont)
			return 1;
		bpf_rcu_read_lock();
		coro_destroy(cont);
		bpf_rcu_read_unlock();
	} else {
		struct bpf_testmod_item_at_desk *cont = bpf_testmod_item_desk_next(key);

		if (!cont)
			return 1;
		bpf_rcu_read_lock();
		coro_destroy(cont);
		bpf_rcu_read_unlock();
	}
	return 0;
}

/*
 * Take an item off the shelf of @key, and have the queues closed while the program holds the
 * continuation. Returns how far the close has come before the program resumes the item: it
 * cannot be over. Returns -1 if the shelf has nothing.
 *
 * The continuation ends the item, and the keeper stops counting it in the kfunc that ends it.
 * The close is not over then either: it waits for that kfunc, which is to say for the read
 * section in which the program called the continuation.
 */
SEC("syscall")
__coro_prog(item_start)
int close_with_handle(void *ctx)
{
	struct bpf_testmod_item_on_shelf *cont = bpf_testmod_item_shelf_next(key);
	int closing;

	if (!cont)
		return -1;
	bpf_testmod_item_close_async();
	closing = bpf_testmod_item_closing();
	bpf_rcu_read_lock();
	coro_resume(cont);
	closing_after = bpf_testmod_item_closing();
	bpf_rcu_read_unlock();
	return closing;
}

/* The same for an item out of the batch of @key. */
SEC("syscall")
__coro_prog(item_start)
int close_with_batch_handle(void *ctx)
{
	struct bpf_testmod_item_in_batch *cont = bpf_testmod_item_batch_next(key);
	int closing;

	if (!cont)
		return -1;
	bpf_testmod_item_close_async();
	closing = bpf_testmod_item_closing();
	bpf_rcu_read_lock();
	coro_resume(cont);
	bpf_rcu_read_unlock();
	return closing;
}

/*
 * The same for an item from the desk of @key. The program does not sleep with the
 * continuation. The continuation sleeps while the queues close, see wait_for_close.
 *
 * The program calls the continuation in no read section of RCU. The close waits for the
 * kfunc that ended the item all the same: it waits for the program, which may sleep.
 */
SEC("syscall")
__coro_prog(item_start)
int close_with_desk_handle(void *ctx)
{
	struct bpf_testmod_item_at_desk *cont = bpf_testmod_item_desk_next(key);

	if (!cont)
		return -1;
	bpf_testmod_item_close_async();
	coro_resume(cont);
	closing_after = bpf_testmod_item_closing();
	return 0;
}

SEC("syscall")
int run_item(void *ctx)
{
	return bpf_testmod_item_run(item_id);
}

SEC("syscall")
int item_result(void *ctx)
{
	return bpf_testmod_item_result(item_id);
}

/* The number of items that have not ended. */
SEC("syscall")
int items_live(void *ctx)
{
	return bpf_testmod_item_live_nr();
}

/* The number of items that wait in the instance of @queue for @key. */
SEC("syscall")
int waiting(void *ctx)
{
	return bpf_testmod_item_waiting(queue, key);
}

/* Start the close of the queues. The test waits for it with queues_closed(). */
SEC("syscall")
int close_queues(void *ctx)
{
	bpf_testmod_item_close_async();
	return 0;
}

SEC("syscall")
int open_queues(void *ctx)
{
	bpf_testmod_item_open();
	return 0;
}

/* How far the close has come that a program started. Returns 2 when it is over. */
SEC("syscall")
int queues_closed(void *ctx)
{
	return bpf_testmod_item_closed();
}

/* The module takes an item back by its object. Returns 1 if the item waited in a queue. */
SEC("syscall")
int take_back_item(void *ctx)
{
	return bpf_testmod_item_take_back(item_id);
}

/*
 * Take an item off the shelf of @key, and have the module take the item with @item_id back
 * while the program holds the continuation. Returns what the module returned: it does not
 * get an item that a program has. Returns -1 if the shelf has nothing.
 */
SEC("syscall")
__coro_prog(item_start)
int take_back_held(void *ctx)
{
	struct bpf_testmod_item_on_shelf *cont = bpf_testmod_item_shelf_next(key);
	int ret;

	if (!cont)
		return -1;
	ret = bpf_testmod_item_take_back(item_id);
	bpf_rcu_read_lock();
	coro_resume(cont);
	bpf_rcu_read_unlock();
	return ret;
}

/*
 * BPF kthreads that serve a batch. The body of a thread asks the batch of its key for an
 * item. When it finds none, the keeper knows the thread as the server of that instance. When
 * the body of the server ends, the keeper gives back what waits there. The test tells a
 * thread when to ask and how to end.
 */
#define NR_SERVERS	2
/* What the body of a thread returns when it ends on its own, and what it throws. */
#define SERVER_RET	7
#define SERVER_THROWN	9
/* A thread looks at what the test wants this often. */
#define SERVER_PARK_NS	(1000 * 1000ULL)

/* How the body of a thread ends when the test tells it to. */
enum {
	END_RETURN = 1,		/* it returns */
	END_THROW,		/* it throws, and the kernel unwinds it */
	END_CLOSE,		/* it has the queues closed, and returns at once */
};

struct server_slot {
	struct task_struct __kptr *task;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, NR_SERVERS);
	__type(key, __u32);
	__type(value, struct server_slot);
} servers SEC(".maps");

/* The context of start_server() and stop_server(). */
struct server_args {
	__u32 idx;
};

/* The key whose batch each thread serves. */
__u32 server_key[NR_SERVERS];
/* The test sets this, and the thread asks its batch once and clears it. */
__u32 server_ask[NR_SERVERS];
/* The same for the many instances of the module: the thread asks each of them once. */
__u32 server_ask_many[NR_SERVERS];
/*
 * The test sets this, and the thread binds its batch once, as the thread of a path that has a
 * bind does. It stores what the bind returned, and clears this.
 */
__u32 server_bind[NR_SERVERS];
int server_bound[NR_SERVERS];
/*
 * The test sets this for a thread that a count drives. The thread reads how many items wait in
 * its batch, takes that many out and clears it. It does not ask once more, so it does not see
 * the batch empty.
 */
__u32 server_take[NR_SERVERS];
/* How many items the thread took by the count, and how often the batch had nothing for it. */
__u32 server_taken[NR_SERVERS];
__u32 server_empty[NR_SERVERS];
__u32 server_end[NR_SERVERS];

/* A thread takes at most this many items for one count. */
#define SERVER_TAKE_MAX	4

static int serve_batch(__u64 arg)
{
	struct bpf_testmod_item_in_batch *cont;
	__u32 idx = arg;
	int i, nr;

	if (idx >= NR_SERVERS)
		return -EINVAL;
	bpf_repeat(BPF_MAX_LOOPS) {
		/* The test may stop the thread as soon as it has said how the body ends. */
		if (server_end[idx] == END_RETURN)
			return SERVER_RET;
		if (server_end[idx] == END_THROW)
			bpf_throw(SERVER_THROWN);
		if (server_end[idx] == END_CLOSE) {
			bpf_testmod_item_close_async();
			return SERVER_RET;
		}
		if (bpf_kthread_should_stop())
			return 0;
		if (server_ask[idx]) {
			cont = bpf_testmod_item_batch_next(server_key[idx]);
			if (cont) {
				bpf_rcu_read_lock();
				coro_resume(cont);
				bpf_rcu_read_unlock();
			}
			server_ask[idx] = 0;
		}
		if (server_ask_many[idx]) {
			bpf_testmod_item_many_ask(BPF_TESTMOD_ITEM_MANY);
			server_ask_many[idx] = 0;
		}
		if (server_bind[idx]) {
			server_bound[idx] = bpf_testmod_item_batch_bind(server_key[idx]);
			server_bind[idx] = 0;
		}
		if (server_take[idx]) {
			nr = bpf_testmod_item_waiting(BPF_TESTMOD_ITEM_BATCH, server_key[idx]);
			for (i = 0; i < nr && i < SERVER_TAKE_MAX; i++) {
				cont = bpf_testmod_item_batch_next(server_key[idx]);
				if (!cont) {
					server_empty[idx]++;
					break;
				}
				bpf_rcu_read_lock();
				coro_resume(cont);
				bpf_rcu_read_unlock();
				server_taken[idx]++;
			}
			server_take[idx] = 0;
		}
		bpf_task_park(SERVER_PARK_NS, 0);
	}
	return -ETIME;
}

/*
 * Create and start a thread. The program is bound to the member start(): the body of the
 * thread is code of this program, and it calls the frames of start().
 */
SEC("syscall")
__coro_prog(item_start)
int start_server(struct server_args *args)
{
	struct server_slot *slot;
	struct task_struct *task;
	__u32 idx = args->idx;
	int ret;

	slot = bpf_map_lookup_elem(&servers, &idx);
	if (!slot)
		return -ENOENT;
	task = bpf_kthread_create(serve_batch, idx, 0);
	if (!task)
		return -EAGAIN;
	ret = bpf_kthread_start(task, 0);
	if (ret) {
		bpf_kthread_stop(task, 0);
		bpf_task_release(task);
		return ret;
	}
	task = bpf_kptr_xchg(&slot->task, task);
	if (task)
		bpf_task_release(task);
	return 0;
}

/* Stop a thread and wait for it. Returns what its body returned. */
SEC("syscall")
int stop_server(struct server_args *args)
{
	struct server_slot *slot;
	struct task_struct *task;
	__u32 idx = args->idx;
	int ret;

	slot = bpf_map_lookup_elem(&servers, &idx);
	if (!slot)
		return -ENOENT;
	task = bpf_kptr_xchg(&slot->task, NULL);
	if (!task)
		return -ESRCH;
	ret = bpf_kthread_stop(task, 0);
	bpf_task_release(task);
	return ret;
}

/*
 * The keeper says when it gives an object back to a subsystem: the tracepoint has the queue,
 * the instance, the link and the cause. Count the items that it gives back, by cause, and
 * keep the names of the graph and of the queue of the last one.
 */
#define NR_CAUSES	8

__u64 back[NR_CAUSES];
/* The events that had no link or no instance, or a cause that the keeper does not have. */
__u64 back_bad;
char back_graph[16];
char back_queue[16];

SEC("tp_btf/bpf_coro_queue_back")
int BPF_PROG(item_back, const struct bpf_coro_queue *q, const struct bpf_coro_instance *inst,
	     const struct bpf_coro_link *link, enum bpf_coro_queue_cause cause)
{
	static const char path[] = "testmod_item";
	const struct bpf_compute_queue *queues;
	struct bpf_compute_queue queue;
	char graph[16];

	/* Other tests run paths of their own, and the keeper says the same for them. */
	if (bpf_probe_read_kernel_str(graph, sizeof(graph), BPF_CORE_READ(q, graph, name)) < 0 ||
	    bpf_strncmp(graph, sizeof(path), path))
		return 0;
	queues = BPF_CORE_READ(q, graph, queues);
	if (bpf_probe_read_kernel(&queue, sizeof(queue), queues + BPF_CORE_READ(q, queue)))
		return 0;
	__builtin_memcpy(back_graph, graph, sizeof(back_graph));
	bpf_probe_read_kernel_str(back_queue, sizeof(back_queue), queue.name);
	if (!inst || !link || (__u32)cause >= NR_CAUSES)
		back_bad++;
	else
		back[cause]++;
	return 0;
}

/*
 * What a subsystem reads of an instance, see bpf_coro_instance_age() and
 * bpf_coro_instance_stalled(): for how long the oldest item of a batch has waited, and
 * whether an instance is stalled.
 */
__u64 age, age_before, age_after;

SEC("syscall")
int batch_age(void *ctx)
{
	age = bpf_testmod_item_batch_age(key);
	return 0;
}

/*
 * Take the oldest item out of the batch of @key and resume it, and read the age of the batch
 * before and after, in one run. Returns 1 if the batch has nothing.
 */
SEC("syscall")
__coro_prog(item_start)
int take_batch_aged(void *ctx)
{
	struct bpf_testmod_item_in_batch *cont;

	age_before = bpf_testmod_item_batch_age(key);
	cont = bpf_testmod_item_batch_next(key);
	if (!cont)
		return 1;
	bpf_rcu_read_lock();
	coro_resume(cont);
	bpf_rcu_read_unlock();
	age_after = bpf_testmod_item_batch_age(key);
	return 0;
}

/* Is the instance of @queue for @key stalled? */
SEC("syscall")
int queue_stalled(void *ctx)
{
	return bpf_testmod_item_stalled(queue, key);
}

/* The number of items that wait in the instance of @queue for @key, read under its lock. */
SEC("syscall")
int queue_look(void *ctx)
{
	return bpf_testmod_item_look(queue, key);
}

/* Bind the batch of @key to the caller, which is a task of the test and no BPF kthread. */
SEC("syscall")
int bind_batch(void *ctx)
{
	return bpf_testmod_item_batch_bind(key);
}

/*
 * The many instances of the module. A task that is no BPF kthread asks each of them, the
 * module closes the first @many_nr of them as @many_how says, and @many_ns is the time that
 * this took. See bpf_testmod_item_many_close().
 */
__u32 many_nr, many_how;
__u64 many_ns;

SEC("syscall")
int many_ask(void *ctx)
{
	bpf_testmod_item_many_ask(BPF_TESTMOD_ITEM_MANY);
	return 0;
}

SEC("syscall")
int many_close(void *ctx)
{
	int asked = bpf_testmod_item_many_close(many_nr, many_how);

	many_ns = bpf_testmod_item_many_ns();
	return asked;
}

/*
 * The slots of a new reserve, see bpf_coro_reserve_new(): @reserve_nr slots of @reserve_size
 * bytes. Returns 0 if each was zeroed when it was taken first, and came back as it was left.
 */
__u32 reserve_nr, reserve_size;

SEC("syscall")
int reserve_slots(void *ctx)
{
	return bpf_kfunc_call_test_coro_reserve(reserve_nr, reserve_size);
}
