/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The keeper of a queue of a computation graph.
 *
 * A subsystem states a queue in the graph of its path, see <linux/bpf_computation_graph.h>.
 * The graph says how many invocations may wait, what happens to one that finds the queue
 * full, how long one may wait, and how one ends that the kernel takes back. The keeper is
 * the code that holds a queue to that. A subsystem that uses it writes three thin kfuncs for
 * the queue, which suspend into it, take a continuation out of it, and drop a handle, and
 * one callback, which ends an object by the drop path of the queue.
 *
 * The parts:
 * - struct bpf_coro_queue is one queue of one graph. The subsystem has one for the queue,
 *   and bpf_coro_queue_init() reads the rules of the queue from the graph.
 * - struct bpf_coro_instance is one instance of the queue: the queue of one device, of one
 *   thread, or of one key. The capacity, the order and the lease count for each instance.
 *   The subsystem embeds it where the instance lives. It can set an instance up before the
 *   queue, and no invocation is suspended into an instance before its queue is set up, see
 *   bpf_coro_instance_init().
 * - struct bpf_coro_link is the place of one invocation in an instance. The subsystem
 *   embeds it in the object of the invocation, so nothing is allocated when an invocation
 *   is suspended. A zeroed link is idle.
 *
 * The rules that the keeper enforces are in Documentation/bpf/computation_graph.rst, under
 * "The keeper of a queue". kernel/bpf/coro_queue.c has the code.
 */
#ifndef _LINUX_BPF_CORO_QUEUE_H
#define _LINUX_BPF_CORO_QUEUE_H

#include <linux/bpf_coro.h>
#include <linux/hrtimer.h>
#include <linux/list.h>
#include <linux/rcuwait.h>
#include <linux/spinlock.h>
#include <linux/types.h>
#include <linux/workqueue.h>

struct bpf_computation_graph;
struct bpf_coro_instance;
struct bpf_prog;
struct bpf_prog_aux;
struct task_struct;

/* A queue has this many levels at most, see @levels of struct bpf_compute_queue. */
#define BPF_CORO_QUEUE_LEVELS	4

/* Why the keeper gives an object back to the subsystem, see @drop of struct bpf_coro_queue. */
enum bpf_coro_queue_cause {
	/* The lease ran out while the invocation was pending. */
	BPF_CORO_QUEUE_LEASE,
	/* The instance was closed while the invocation was pending. */
	BPF_CORO_QUEUE_CLOSE,
	/* A program dropped the handle of the continuation. */
	BPF_CORO_QUEUE_DROP,
	/*
	 * The invocation never waited. The instance was full, closed or stalled, the level
	 * was out of range, or the program of the frame is going away. Only for
	 * bpf_coro_queue_enqueue().
	 */
	BPF_CORO_QUEUE_REFUSED,
	/* The BPF kthread that served the instance ended while the invocation was pending. */
	BPF_CORO_QUEUE_SERVER,
};

/**
 * struct bpf_coro_link - the place of one invocation in an instance of a queue
 * @node: the list that the link is on
 * @inst: the instance that the link is in. NULL while the link is idle.
 * @frame: the coroutine frame. A dequeue kfunc returns it as the handle.
 * @prog: the program of the frame
 * @due: when the lease runs out, on CLOCK_MONOTONIC in ns
 * @state: private to the keeper
 * @level: the level that the invocation waits at
 * @cause: an enum bpf_coro_queue_cause, while the keeper takes the invocation back
 * @flags: private to the keeper
 *
 * The subsystem zeroes the link when it sets up the object, and does not write to it after
 * that. It may read @frame of a link that bpf_coro_queue_dequeue() returned.
 */
struct bpf_coro_link {
	struct list_head node;
	struct bpf_coro_instance *inst;
	void *frame;
	struct bpf_prog *prog;
	u64 due;
	u8 state;
	u8 level;
	u8 cause;
	u8 flags;
};

/**
 * struct bpf_coro_queue - a queue of a computation graph that the keeper keeps
 * @graph: the graph, which is registered
 * @queue: the index of the queue in @graph. It is a queue with a handle: programs resume.
 * @drop: end the object of @link by the drop path that the graph gives the queue. The keeper
 *	has taken the invocation back for @cause, or never let it wait. If the frame has a
 *	destroy function, the keeper has run it. It has run none for a frame in a host, and
 *	holds the program of such a frame that waited until the call has returned, see
 *	bpf_coro_queue_enqueue_hosted(). The link is idle again, and the object
 *	belongs to the subsystem. The call comes from the work of the instance, on @wq, with
 *	no lock held, for every cause. It is in a read section of RCU, so it does not sleep,
 *	see bpf_coro_queue_synchronize(). It must not shut, close or free the instance:
 *	bpf_coro_instance_shut() waits for the call.
 * @wq: the workqueue that the keeper takes invocations back on. NULL means system_dfl_wq.
 *	A subsystem whose drop path frees memory for reclaim names a WQ_MEM_RECLAIM
 *	workqueue. A queue whose context has BPF_COMPUTE_CTX_TASK needs a workqueue of
 *	kernel threads.
 * @lease_ns: how long an invocation may be pending, or BPF_COMPUTE_KEEP_INF
 * @nr_levels: the levels that the graph gives the queue, and 1 if it gives none. An
 *	invocation is suspended at a level, and lower levels leave first.
 * @cap: the number of invocations that may be pending in one instance. 0 means no limit.
 *	With BPF_COMPUTE_FOLD it is 1 and counts for each object, see bpf_coro_queue_fold().
 * @ctx: the context of the queue, BPF_COMPUTE_CTX_* bits
 * @full: the enum bpf_compute_full of the queue
 * @sleeps: the queue has BPF_COMPUTE_Q_SLEEPS
 * @lock: protects @taken. It nests inside the lock of an instance.
 * @taken: the links that programs hold a handle to and whose frame has a destroy function,
 *	newest first. See bpf_coro_queue_taken().
 *
 * The subsystem sets the fields up to @wq. bpf_coro_queue_init() sets the others.
 */
struct bpf_coro_queue {
	const struct bpf_computation_graph *graph;
	u8 queue;
	void (*drop)(struct bpf_coro_instance *inst, struct bpf_coro_link *link,
		     enum bpf_coro_queue_cause cause);
	struct workqueue_struct *wq;

	u64 lease_ns;
	u32 cap;
	u32 ctx;
	u8 nr_levels;
	u8 full;
	bool sleeps;
	raw_spinlock_t lock;
	struct list_head taken;
};

/**
 * struct bpf_coro_instance - one instance of a queue
 * @queue: the queue
 * @lock: protects the fields below and the links of the instance
 * @pending: the invocations that wait, for each level, first in, first out
 * @back: the links that the work gives back to the subsystem
 * @nr: the number of invocations that wait
 * @out: the links that are not pending and not idle: a program holds a handle to them, or
 *	the keeper is giving them back. bpf_coro_instance_shut() waits until there is none.
 * @closed: the instance takes no invocation
 * @stalled: a lease ran out, or the thread that served the instance ended. The instance takes
 *	no invocation until a program asks it for a continuation again.
 * @armed: @timer is running
 * @handed: a program took a continuation out since the last close. The kfunc that takes
 *	the invocation from the program may still run when the instance has stopped counting
 *	it, and the next shut asks for the wait for it.
 * @server: the BPF kthread that serves the instance: the one whose body found it empty
 *	last, see bpf_coro_queue_dequeue(), or that a bind of the path named, see
 *	bpf_coro_instance_serve(). NULL if there was none since the last close. If that
 *	thread has ended, what the keeper keeps of it, with the low bit set, see
 *	kernel/bpf/coro_queue.c. The pointer is compared with current, and never followed as a
 *	task.
 * @timer: runs out when the first lease does
 * @work: gives the links on @back back to the subsystem
 * @closer: the task that waits in bpf_coro_instance_shut()
 *
 * The fields are private to the keeper. Read @nr with bpf_coro_instance_pending() and
 * @stalled with bpf_coro_instance_stalled().
 *
 * Hot objects of the kernel have an instance in them, like a NAPI. So @server takes no room:
 * @nr is in the hole behind @lock, and @server in the one that this leaves behind the flags.
 */
struct bpf_coro_instance {
	struct bpf_coro_queue *queue;
	raw_spinlock_t lock;
	u32 nr;
	struct list_head pending[BPF_CORO_QUEUE_LEVELS];
	struct list_head back;
	u32 out;
	bool closed;
	bool stalled;
	bool armed;
	bool handed;
	struct task_struct *server;
	struct hrtimer timer;
	struct work_struct work;
	struct rcuwait closer;
};

int bpf_coro_queue_init(struct bpf_coro_queue *q);
void bpf_coro_instance_init(struct bpf_coro_instance *inst, struct bpf_coro_queue *q);
void bpf_coro_instance_open(struct bpf_coro_instance *inst);
bool bpf_coro_instance_shut(struct bpf_coro_instance *inst);
int bpf_coro_instance_serve(struct bpf_coro_instance *inst);
void bpf_coro_instance_close(struct bpf_coro_instance *inst);
void bpf_coro_queue_synchronize(const struct bpf_coro_queue *q);

bool bpf_coro_queue_enqueue(struct bpf_coro_instance *inst, struct bpf_coro_link *link,
			    void *frame, u32 level);
int bpf_coro_queue_enqueue_hosted(struct bpf_coro_instance *inst, struct bpf_coro_link *link,
				  void *frame, u32 level, struct bpf_prog *prog);
struct bpf_coro_link *bpf_coro_queue_dequeue(struct bpf_coro_instance *inst,
					     const struct bpf_prog_aux *aux);
bool bpf_coro_queue_done(struct bpf_coro_link *link);
void bpf_coro_queue_drop(struct bpf_coro_link *link);
struct bpf_coro_link *bpf_coro_queue_taken(struct bpf_coro_queue *q, void *frame);
bool bpf_coro_queue_take_back(struct bpf_coro_link *link);
bool bpf_coro_queue_fold(struct bpf_coro_instance *inst, struct bpf_coro_link *link,
			 void (*fold)(struct bpf_coro_link *link, void *arg), void *arg);
u64 bpf_coro_instance_age(struct bpf_coro_instance *inst);
u32 bpf_coro_instance_look(struct bpf_coro_instance *inst);

/*
 * A host of coroutine frames for the selftests of the keeper. A module cannot register a
 * host, see bpf_coro_register_host_type(), so the kernel has this one for bpf_testmod. An
 * object that starts with it lends a frame, see bpf_kfunc_call_test_coro_host() in
 * net/bpf/test_run.c. The frame is in @frame. A bare frame is there too, and @hdr is not
 * used then.
 */
#define BPF_CORO_TEST_HOST_ROOM	32

struct bpf_coro_test_host {
	struct bpf_coro_link link;
	u64 hdr[BPF_CORO_FRAME_HDR / sizeof(u64)];
	u64 frame[BPF_CORO_TEST_HOST_ROOM / sizeof(u64)];
};

/**
 * bpf_coro_instance_pending - the number of invocations that wait in an instance
 * @inst: the instance
 *
 * Any context. The number is a snapshot, read without the lock: it is in no order with an
 * enqueue. Code that a waker must not miss looks with bpf_coro_instance_look().
 */
static inline u32 bpf_coro_instance_pending(const struct bpf_coro_instance *inst)
{
	return READ_ONCE(inst->nr);
}

/**
 * bpf_coro_instance_stalled - does an instance refuse invocations until a program asks it?
 * @inst: the instance
 *
 * For a subsystem that tells its programs why an instance has nothing: it is empty, or the
 * keeper took back what waited there and takes nothing now.
 *
 * Returns true from the moment a lease ran out in @inst, or the thread that served it ended,
 * until a program asks the instance for a continuation again or the subsystem opens it. A
 * closed instance refuses too, and that is not a stall.
 *
 * Any context. The answer is a snapshot, read without the lock. A reader that races with the
 * end of a lease or of a server may see false a moment longer, and one that races with a
 * dequeue may see true a moment longer. An invocation that is suspended then is held to the
 * state under the lock, whatever the reader saw.
 */
static inline bool bpf_coro_instance_stalled(const struct bpf_coro_instance *inst)
{
	return READ_ONCE(inst->stalled);
}

/**
 * bpf_coro_link_idle - does the keeper have no invocation of an object?
 * @link: the link in the object
 *
 * Returns false while the keeper has an invocation of the object: it waits in an instance,
 * a program holds its continuation, or the keeper gives it back. The link is idle again
 * when bpf_coro_queue_done() has returned true to the kfunc that ends the invocation, and
 * before the keeper calls @drop of the queue.
 *
 * An object that is the host of its frame has one frame. It starts no invocation with a
 * frame while its link is busy.
 *
 * A subsystem with a lock of the object can fold on this, with no lock of the keeper. A
 * request comes with the lock of the object held. Whoever ends the invocation takes that
 * lock once the link is idle, and looks at the object then. So that look serves every
 * request that found the link busy, also while a program holds the continuation, where
 * bpf_coro_queue_fold() returns false.
 *
 * An end kfunc of an object that has one invocation at a time can ask this before it calls
 * bpf_coro_queue_done(), to tell where the invocation is. An idle link means that the
 * invocation was never suspended: the program has it from its entry. A busy link means that
 * the caller is a continuation or a destroy function of the frame. The program that calls
 * the kfunc has the invocation, so nothing changes the answer in between.
 *
 * A subsystem can wait for one object on this. It lets no invocation of the object start
 * any more, waits until the link is idle, and calls bpf_coro_queue_synchronize(). No kfunc
 * and no callback of the keeper uses the object after that.
 *
 * Any context. The answer is a snapshot. The lock of the object orders it as above.
 */
static inline bool bpf_coro_link_idle(const struct bpf_coro_link *link)
{
	return !READ_ONCE(link->inst);
}

#endif /* _LINUX_BPF_CORO_QUEUE_H */
