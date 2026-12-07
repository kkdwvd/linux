// SPDX-License-Identifier: GPL-2.0
/*
 * A path with a computation graph, for the tests of the verifier and of the run time. A part
 * of bpf_testmod.c. The graph is in bpf_testmod_graph.h.
 *
 * A syscall program starts a job with bpf_testmod_job_run(). The module calls the
 * struct_ops member start() with the job. The job is an invocation of the path
 * "testmod_job", and the program has to follow the graph with it. When the job ends, the
 * module records how it ended, and a test reads that with bpf_testmod_job_result().
 *
 * The module keeps four queues of the graph. This file shows what the kernel side of a
 * queue has to do, see "Frames in the queues of a computation graph" in kernel/bpf/coro.c.
 * It keeps three more that are served where code may sleep, see BPF_COMPUTE_Q_SLEEPS.
 *
 * A syscall program can also open a job itself, with bpf_testmod_job_open().
 *
 * The module has a second path, "testmod_turn", with one queue.
 */
#include <linux/bpf_computation_graph.h>
#include <linux/delay.h>
#include <linux/llist.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/workqueue.h>

#include "bpf_testmod_graph.h"

#define BPF_TESTMOD_JOB_IDS	32

/* How the last job of each id ended, and what it went through: BPF_TESTMOD_JOB_* bits. */
static atomic_t bpf_testmod_job_results[BPF_TESTMOD_JOB_IDS];
/* The jobs that have not ended. A test checks that none is left. */
static atomic_t bpf_testmod_job_live;

static DEFINE_MUTEX(bpf_testmod_job_mutex);
static struct bpf_testmod_job_ops *bpf_testmod_job_ops;
/* A test keeps the jobs waiting in their queues, see bpf_testmod_job_hold(). */
static bool bpf_testmod_job_held;

/* A queue of suspended frames. */
struct bpf_testmod_job_queue {
	raw_spinlock_t lock;
	/* The frames that wait to be resumed, first in, first out. */
	u32 nr;
	void *frame[JOB_Q_CAP];
	/*
	 * The frames that the kernel is about to destroy: bpf_coro_keep() found that their
	 * program is going away, the queue was full, a program dropped them, or the kernel
	 * takes them back.
	 */
	struct llist_head doomed;
	/* The queue hands out its head or nothing, see BPF_COMPUTE_Q_ORDERED. */
	bool ordered;
	struct work_struct work;
	struct workqueue_struct **wq;
};

static void bpf_testmod_job_later_fn(struct work_struct *work);
static void bpf_testmod_job_served_fn(struct work_struct *work);
static void bpf_testmod_job_sys_fn(struct work_struct *work);
static void bpf_testmod_job_nap_fn(struct work_struct *work);
static void bpf_testmod_job_slow_fn(struct work_struct *work);
static void bpf_testmod_job_sys_slow_fn(struct work_struct *work);
static void bpf_testmod_job_worker_fn(struct work_struct *work);

/* Softirq context serves this queue: the graph says BPF_COMPUTE_CTX_BH_OFF. */
static struct bpf_testmod_job_queue bpf_testmod_job_later = {
	.lock = __RAW_SPIN_LOCK_UNLOCKED(bpf_testmod_job_later.lock),
	.work = __WORK_INITIALIZER(bpf_testmod_job_later.work, bpf_testmod_job_later_fn),
	.wq = &system_bh_wq,
};

/* A kernel thread serves this queue: the graph says BPF_COMPUTE_CTX_TASK. */
static struct bpf_testmod_job_queue bpf_testmod_job_served = {
	.lock = __RAW_SPIN_LOCK_UNLOCKED(bpf_testmod_job_served.lock),
	.ordered = true,
	.work = __WORK_INITIALIZER(bpf_testmod_job_served.work, bpf_testmod_job_served_fn),
	.wq = &system_percpu_wq,
};

/*
 * Syscall programs resume the frames of this queue. The work only destroys frames, in a
 * kernel thread: the graph says BPF_COMPUTE_CTX_TASK.
 */
static struct bpf_testmod_job_queue bpf_testmod_job_sys = {
	.lock = __RAW_SPIN_LOCK_UNLOCKED(bpf_testmod_job_sys.lock),
	.work = __WORK_INITIALIZER(bpf_testmod_job_sys.work, bpf_testmod_job_sys_fn),
	.wq = &system_percpu_wq,
};

/*
 * A kernel thread serves this queue where it may sleep: the graph says BPF_COMPUTE_CTX_TASK
 * and BPF_COMPUTE_Q_SLEEPS.
 */
static struct bpf_testmod_job_queue bpf_testmod_job_nap = {
	.lock = __RAW_SPIN_LOCK_UNLOCKED(bpf_testmod_job_nap.lock),
	.work = __WORK_INITIALIZER(bpf_testmod_job_nap.work, bpf_testmod_job_nap_fn),
	.wq = &system_percpu_wq,
};

/* The member serve() resumes the frames of this queue, where it may sleep. */
static struct bpf_testmod_job_queue bpf_testmod_job_slow = {
	.lock = __RAW_SPIN_LOCK_UNLOCKED(bpf_testmod_job_slow.lock),
	.work = __WORK_INITIALIZER(bpf_testmod_job_slow.work, bpf_testmod_job_slow_fn),
	.wq = &system_percpu_wq,
};

/* Syscall programs resume the frames of this queue, where they may sleep. */
static struct bpf_testmod_job_queue bpf_testmod_job_sys_slow = {
	.lock = __RAW_SPIN_LOCK_UNLOCKED(bpf_testmod_job_sys_slow.lock),
	.work = __WORK_INITIALIZER(bpf_testmod_job_sys_slow.work, bpf_testmod_job_sys_slow_fn),
	.wq = &system_percpu_wq,
};

/*
 * A kernel thread serves this queue: the graph says BPF_COMPUTE_CTX_TASK. The graph also
 * says that the continuations are code of a syscall program, and a kernel thread is a place
 * where such a program can run.
 */
static struct bpf_testmod_job_queue bpf_testmod_job_worker = {
	.lock = __RAW_SPIN_LOCK_UNLOCKED(bpf_testmod_job_worker.lock),
	.work = __WORK_INITIALIZER(bpf_testmod_job_worker.work, bpf_testmod_job_worker_fn),
	.wq = &system_percpu_wq,
};
/* The level of each frame that waits in the queue "worker", in the order of the queue. */
static u8 bpf_testmod_job_worker_level[JOB_Q_CAP];

/*
 * The kernel takes @frame from a program. It waits in @q to be resumed. The kernel destroys
 * it instead if @destroy is set, if its program is going away, or if the queue is full. A
 * kfunc calls this, inside a program, so the frame is destroyed later by the work of the
 * queue.
 */
static void bpf_testmod_job_queue_add(struct bpf_testmod_job_queue *q, void *frame, bool destroy)
{
	unsigned long flags;

	destroy |= !bpf_coro_keep(frame);
	if (!destroy) {
		raw_spin_lock_irqsave(&q->lock, flags);
		/* The graph says BPF_COMPUTE_DROP_NEW for a full queue. */
		if (q->nr < JOB_Q_CAP)
			q->frame[q->nr++] = frame;
		else
			destroy = true;
		raw_spin_unlock_irqrestore(&q->lock, flags);
	}
	if (destroy)
		bpf_coro_destroy_later(frame, &q->doomed);
	queue_work(*q->wq, &q->work);
}

/*
 * Take the first frame out of @q that the program @aux may call. NULL as @aux is the
 * kernel, which resumes every frame. An ordered queue hands out its head or nothing.
 */
static void *bpf_testmod_job_queue_take(struct bpf_testmod_job_queue *q,
					const struct bpf_prog_aux *aux)
{
	void *frame = NULL;
	unsigned long flags;
	u32 i;

	raw_spin_lock_irqsave(&q->lock, flags);
	for (i = 0; i < q->nr; i++) {
		if (!aux || bpf_coro_resumed_by(q->frame[i], aux)) {
			frame = q->frame[i];
			memmove(&q->frame[i], &q->frame[i + 1], (--q->nr - i) * sizeof(q->frame[0]));
			break;
		}
		if (q->ordered)
			break;
	}
	raw_spin_unlock_irqrestore(&q->lock, flags);
	return frame;
}

/* Take back every invocation that waits in @q: the kernel destroys its frame. */
static void bpf_testmod_job_queue_flush(struct bpf_testmod_job_queue *q)
{
	unsigned long flags;
	u32 i;

	raw_spin_lock_irqsave(&q->lock, flags);
	for (i = 0; i < q->nr; i++)
		bpf_coro_destroy_later(q->frame[i], &q->doomed);
	q->nr = 0;
	raw_spin_unlock_irqrestore(&q->lock, flags);
	queue_work(*q->wq, &q->work);
	flush_work(&q->work);
}

static void bpf_testmod_job_later_fn(struct work_struct *work)
{
	struct bpf_prog *prog;
	void *frame;

	/* The work runs in the context of the queue, so it can destroy frames. */
	bpf_coro_destroy_list(&bpf_testmod_job_later.doomed);
	while (!READ_ONCE(bpf_testmod_job_held) &&
	       (frame = bpf_testmod_job_queue_take(&bpf_testmod_job_later, NULL))) {
		/* The continuation frees the frame, or suspends it again. */
		prog = bpf_coro_frame_prog(frame);
		bpf_coro_run(frame);
		bpf_prog_put(prog);
	}
}

/*
 * Programs resume the frames of this queue. The work calls the member serve(), which takes
 * continuations out with bpf_testmod_job_next() and calls them. The mutex lets one member
 * run at a time, so one server at a time holds a continuation of this ordered queue, and
 * the next server only runs after the previous one has returned.
 *
 * A member that takes nothing out leaves the frames where they are, so the work calls it
 * a limited number of times.
 */
static void bpf_testmod_job_served_fn(struct work_struct *work)
{
	u32 i;

	bpf_coro_destroy_list(&bpf_testmod_job_served.doomed);
	mutex_lock(&bpf_testmod_job_mutex);
	for (i = 0; i < JOB_Q_CAP; i++) {
		if (READ_ONCE(bpf_testmod_job_held) || !READ_ONCE(bpf_testmod_job_served.nr) ||
		    !bpf_testmod_job_ops || !bpf_testmod_job_ops->serve)
			break;
		bpf_testmod_job_ops->serve();
	}
	mutex_unlock(&bpf_testmod_job_mutex);
	/* A member may have dropped a continuation. */
	bpf_coro_destroy_list(&bpf_testmod_job_served.doomed);
}

static void bpf_testmod_job_sys_fn(struct work_struct *work)
{
	bpf_coro_destroy_list(&bpf_testmod_job_sys.doomed);
}

/*
 * The continuations of this queue may sleep, so the work resumes them with
 * bpf_coro_run_sleepable(). It holds no lock and is in no read section of RCU. The destroy
 * function of a frame does not sleep: the work destroys frames as the other queues do.
 */
static void bpf_testmod_job_nap_fn(struct work_struct *work)
{
	struct bpf_prog *prog;
	void *frame;

	bpf_coro_destroy_list(&bpf_testmod_job_nap.doomed);
	while (!READ_ONCE(bpf_testmod_job_held) &&
	       (frame = bpf_testmod_job_queue_take(&bpf_testmod_job_nap, NULL))) {
		prog = bpf_coro_frame_prog(frame);
		bpf_coro_run_sleepable(frame);
		bpf_prog_put(prog);
	}
}

/*
 * The work calls the member serve() like the work of the queue "served". The member is a
 * sleepable program here: it calls the continuations where they may sleep. The mutex is one
 * that a task may sleep with.
 */
static void bpf_testmod_job_slow_fn(struct work_struct *work)
{
	u32 i;

	bpf_coro_destroy_list(&bpf_testmod_job_slow.doomed);
	mutex_lock(&bpf_testmod_job_mutex);
	for (i = 0; i < JOB_Q_CAP; i++) {
		if (READ_ONCE(bpf_testmod_job_held) || !READ_ONCE(bpf_testmod_job_slow.nr) ||
		    !bpf_testmod_job_ops || !bpf_testmod_job_ops->serve)
			break;
		bpf_testmod_job_ops->serve();
	}
	mutex_unlock(&bpf_testmod_job_mutex);
	bpf_coro_destroy_list(&bpf_testmod_job_slow.doomed);
}

static void bpf_testmod_job_sys_slow_fn(struct work_struct *work)
{
	bpf_coro_destroy_list(&bpf_testmod_job_sys_slow.doomed);
}

/*
 * Like bpf_testmod_job_queue_add(), for the queue "worker", which has levels. The frame
 * goes behind the frames of its level and in front of those of a higher level. So the head
 * is the first frame of the lowest level, and the capacity counts all levels together. The
 * kernel takes back a job whose level the graph does not have.
 */
static void bpf_testmod_job_worker_add(void *frame, u32 level)
{
	struct bpf_testmod_job_queue *q = &bpf_testmod_job_worker;
	bool destroy = level >= bpf_testmod_job_queues[JOB_Q_WORKER].levels;
	u8 *levels = bpf_testmod_job_worker_level;
	unsigned long flags;
	u32 i;

	destroy |= !bpf_coro_keep(frame);
	if (!destroy) {
		raw_spin_lock_irqsave(&q->lock, flags);
		if (q->nr < JOB_Q_CAP) {
			for (i = q->nr++; i && levels[i - 1] > level; i--) {
				q->frame[i] = q->frame[i - 1];
				levels[i] = levels[i - 1];
			}
			q->frame[i] = frame;
			levels[i] = level;
		} else {
			destroy = true;
		}
		raw_spin_unlock_irqrestore(&q->lock, flags);
	}
	if (destroy)
		bpf_coro_destroy_later(frame, &q->doomed);
	queue_work(*q->wq, &q->work);
}

/* Take the head out of the queue "worker". */
static void *bpf_testmod_job_worker_take(void)
{
	struct bpf_testmod_job_queue *q = &bpf_testmod_job_worker;
	void *frame = NULL;
	unsigned long flags;

	raw_spin_lock_irqsave(&q->lock, flags);
	if (q->nr) {
		frame = q->frame[0];
		q->nr--;
		memmove(&q->frame[0], &q->frame[1], q->nr * sizeof(q->frame[0]));
		memmove(&bpf_testmod_job_worker_level[0], &bpf_testmod_job_worker_level[1], q->nr);
	}
	raw_spin_unlock_irqrestore(&q->lock, flags);
	return frame;
}

static void bpf_testmod_job_worker_fn(struct work_struct *work)
{
	struct bpf_prog *prog;
	void *frame;

	bpf_coro_destroy_list(&bpf_testmod_job_worker.doomed);
	while (!READ_ONCE(bpf_testmod_job_held) && (frame = bpf_testmod_job_worker_take())) {
		prog = bpf_coro_frame_prog(frame);
		bpf_coro_run(frame);
		bpf_prog_put(prog);
	}
}

/*
 * The path "testmod_turn". Syscall programs resume the frames of its queue "round", with
 * bottom halves off: the graph says BPF_COMPUTE_CTX_BH_OFF. The work only destroys frames,
 * in softirq context.
 */
static void bpf_testmod_turn_round_fn(struct work_struct *work);

static struct bpf_testmod_job_queue bpf_testmod_turn_round = {
	.lock = __RAW_SPIN_LOCK_UNLOCKED(bpf_testmod_turn_round.lock),
	.work = __WORK_INITIALIZER(bpf_testmod_turn_round.work, bpf_testmod_turn_round_fn),
	.wq = &system_bh_wq,
};

static struct bpf_testmod_turn bpf_testmod_turn;
/* The turns that have not ended. */
static atomic_t bpf_testmod_turn_live;
/* How the last turn ended: BPF_TESTMOD_TURN_* bits. */
static atomic_t bpf_testmod_turn_last;

static void bpf_testmod_turn_round_fn(struct work_struct *work)
{
	bpf_coro_destroy_list(&bpf_testmod_turn_round.doomed);
}

static void bpf_testmod_turn_end(u32 how)
{
	if (in_softirq())
		how |= BPF_TESTMOD_TURN_BH_OFF;
	atomic_set(&bpf_testmod_turn_last, how);
	atomic_dec(&bpf_testmod_turn_live);
}

static void bpf_testmod_job_end(struct bpf_testmod_job *job, u32 how)
{
	if (job->id < BPF_TESTMOD_JOB_IDS)
		atomic_set(&bpf_testmod_job_results[job->id], job->steps | how);
	atomic_dec(&bpf_testmod_job_live);
	kfree(job);
}

__bpf_kfunc_start_defs();

/* An operation: the job gets its buffer. */
__bpf_kfunc void bpf_testmod_job_prepare(struct bpf_testmod_job *job)
{
	job->steps |= BPF_TESTMOD_JOB_PREPARED;
}

/* An operation that may decline: it declines for a job with an odd id. */
__bpf_kfunc bool bpf_testmod_job_try_prepare(struct bpf_testmod_job *job)
{
	if (job->id & 1)
		return false;
	job->steps |= BPF_TESTMOD_JOB_PREPARED;
	return true;
}

/* Operations that need bottom halves disabled. */
__bpf_kfunc void bpf_testmod_job_pin(struct bpf_testmod_job *job)
{
	WARN_ON_ONCE(!in_softirq());
	job->steps |= BPF_TESTMOD_JOB_WAS_PINNED;
}

__bpf_kfunc void bpf_testmod_job_unpin(struct bpf_testmod_job *job)
{
	WARN_ON_ONCE(!in_softirq());
}

/* It only reads the job: any node will do. */
__bpf_kfunc u32 bpf_testmod_job_id(struct bpf_testmod_job *job)
{
	return job->id;
}

/* It reads the task that runs the job, so it needs one. */
__bpf_kfunc u32 bpf_testmod_job_tid(struct bpf_testmod_job *job)
{
	WARN_ON_ONCE(!in_task());
	return task_pid_nr(current);
}

/* Suspend into the queue "later". The frame holds the job. */
__bpf_kfunc void bpf_testmod_job_defer(void *frame__coro_suspend)
{
	bpf_testmod_job_queue_add(&bpf_testmod_job_later, frame__coro_suspend, false);
}

/* Suspend into the queue "served". */
__bpf_kfunc void bpf_testmod_job_hand(void *frame__coro_suspend)
{
	bpf_testmod_job_queue_add(&bpf_testmod_job_served, frame__coro_suspend, false);
}

/*
 * Take a continuation out of the queue "served". The caller is a member of the struct_ops,
 * and gets a frame of its own program, or of another member of its map.
 */
__bpf_kfunc struct bpf_testmod_job_cont *bpf_testmod_job_next(struct bpf_prog_aux *aux)
{
	void *frame = bpf_testmod_job_queue_take(&bpf_testmod_job_served, aux);

	/* The caller keeps the code of the frame alive from here on. */
	if (frame)
		bpf_prog_put(bpf_coro_frame_prog(frame));
	return frame;
}

/* Give a continuation back unresumed. The kernel destroys the frame. */
__bpf_kfunc void bpf_testmod_job_cont_drop(struct bpf_testmod_job_cont *cont)
{
	bpf_testmod_job_queue_add(&bpf_testmod_job_served, cont, true);
}

/* Suspend into the queue "sys". */
__bpf_kfunc void bpf_testmod_job_send(void *frame__coro_suspend)
{
	bpf_testmod_job_queue_add(&bpf_testmod_job_sys, frame__coro_suspend, false);
}

/*
 * Take a continuation out of the queue "sys". The caller is a syscall program, and gets a
 * frame of a program that it is bound to, see bpf_coro_resumed_by(). The queue is not
 * ordered, so the caller gets the first such frame, and the frames of other programs stay.
 */
__bpf_kfunc struct bpf_testmod_job_sys *bpf_testmod_job_sys_next(struct bpf_prog_aux *aux)
{
	void *frame = bpf_testmod_job_queue_take(&bpf_testmod_job_sys, aux);

	if (frame)
		bpf_prog_put(bpf_coro_frame_prog(frame));
	return frame;
}

__bpf_kfunc void bpf_testmod_job_sys_drop(struct bpf_testmod_job_sys *cont)
{
	bpf_testmod_job_queue_add(&bpf_testmod_job_sys, cont, true);
}

__bpf_kfunc void bpf_testmod_job_done(struct bpf_testmod_job *job)
{
	bpf_testmod_job_end(job, BPF_TESTMOD_JOB_DONE);
}

__bpf_kfunc void bpf_testmod_job_abandon(struct bpf_testmod_job *job)
{
	bpf_testmod_job_end(job, BPF_TESTMOD_JOB_ABANDONED);
}

/*
 * The job waits for a moment, and the caller sleeps. Only code that may sleep calls this: a
 * sleepable program, or a continuation of a queue with BPF_COMPUTE_Q_SLEEPS.
 */
__bpf_kfunc void bpf_testmod_job_wait(struct bpf_testmod_job *job)
{
	might_sleep();
	msleep(1);
	job->steps |= BPF_TESTMOD_JOB_SLEPT;
}

/* Suspend into the queue "nap". */
__bpf_kfunc void bpf_testmod_job_rest(void *frame__coro_suspend)
{
	bpf_testmod_job_queue_add(&bpf_testmod_job_nap, frame__coro_suspend, false);
}

/* Suspend into the queue "slow". */
__bpf_kfunc void bpf_testmod_job_hand_slow(void *frame__coro_suspend)
{
	bpf_testmod_job_queue_add(&bpf_testmod_job_slow, frame__coro_suspend, false);
}

/* Take a continuation out of the queue "slow", like bpf_testmod_job_next(). */
__bpf_kfunc struct bpf_testmod_job_slow *bpf_testmod_job_slow_next(struct bpf_prog_aux *aux)
{
	void *frame = bpf_testmod_job_queue_take(&bpf_testmod_job_slow, aux);

	if (frame)
		bpf_prog_put(bpf_coro_frame_prog(frame));
	return frame;
}

/* A drop kfunc does not sleep: the caller has the continuation in its hands. */
__bpf_kfunc void bpf_testmod_job_slow_drop(struct bpf_testmod_job_slow *cont)
{
	bpf_testmod_job_queue_add(&bpf_testmod_job_slow, cont, true);
}

/* Suspend into the queue "sys_slow". */
__bpf_kfunc void bpf_testmod_job_send_slow(void *frame__coro_suspend)
{
	bpf_testmod_job_queue_add(&bpf_testmod_job_sys_slow, frame__coro_suspend, false);
}

/* Take a continuation out of the queue "sys_slow", like bpf_testmod_job_sys_next(). */
__bpf_kfunc struct bpf_testmod_job_sys_slow *
bpf_testmod_job_sys_slow_next(struct bpf_prog_aux *aux)
{
	void *frame = bpf_testmod_job_queue_take(&bpf_testmod_job_sys_slow, aux);

	if (frame)
		bpf_prog_put(bpf_coro_frame_prog(frame));
	return frame;
}

__bpf_kfunc void bpf_testmod_job_sys_slow_drop(struct bpf_testmod_job_sys_slow *cont)
{
	bpf_testmod_job_queue_add(&bpf_testmod_job_sys_slow, cont, true);
}

/*
 * Open a job with @id. It starts at the node "ready": it has its buffer. A program that is
 * no member of the struct_ops gets a job this way. NULL if the module has no such id, or no
 * memory. The edge asks for a task, and the caller may be in a section that must not sleep.
 */
__bpf_kfunc struct bpf_testmod_job *bpf_testmod_job_open(u32 id)
{
	struct bpf_testmod_job *job;

	WARN_ON_ONCE(!in_task());
	if (id >= BPF_TESTMOD_JOB_IDS)
		return NULL;
	job = kzalloc(sizeof(*job), GFP_NOWAIT);
	if (!job)
		return NULL;
	job->id = id;
	job->steps = BPF_TESTMOD_JOB_PREPARED;
	atomic_set(&bpf_testmod_job_results[id], 0);
	atomic_inc(&bpf_testmod_job_live);
	return job;
}

/* Suspend into the queue "worker", at @level. */
__bpf_kfunc void bpf_testmod_job_work(u32 level, void *frame__coro_suspend)
{
	bpf_testmod_job_worker_add(frame__coro_suspend, level);
}

/*
 * Start a job with @id: call the member start() with it. Returns what the member returns,
 * or -ENOENT if no struct_ops is registered. A syscall program calls this.
 */
__bpf_kfunc int bpf_testmod_job_run(u32 id)
{
	struct bpf_testmod_job *job;
	int ret = -ENOENT;

	if (id >= BPF_TESTMOD_JOB_IDS)
		return -EINVAL;
	job = kzalloc(sizeof(*job), GFP_KERNEL);
	if (!job)
		return -ENOMEM;
	job->id = id;
	atomic_set(&bpf_testmod_job_results[id], 0);
	mutex_lock(&bpf_testmod_job_mutex);
	if (bpf_testmod_job_ops && bpf_testmod_job_ops->start) {
		atomic_inc(&bpf_testmod_job_live);
		/* The member owns the job now: it ends it, or suspends it. */
		ret = bpf_testmod_job_ops->start(job);
		job = NULL;
	}
	mutex_unlock(&bpf_testmod_job_mutex);
	kfree(job);
	return ret;
}

/* Keep the jobs waiting in their queues if @hold, or serve the queues again. */
__bpf_kfunc void bpf_testmod_job_hold(bool hold)
{
	WRITE_ONCE(bpf_testmod_job_held, hold);
	if (hold)
		return;
	queue_work(*bpf_testmod_job_later.wq, &bpf_testmod_job_later.work);
	queue_work(*bpf_testmod_job_served.wq, &bpf_testmod_job_served.work);
	queue_work(*bpf_testmod_job_nap.wq, &bpf_testmod_job_nap.work);
	queue_work(*bpf_testmod_job_slow.wq, &bpf_testmod_job_slow.work);
	queue_work(*bpf_testmod_job_worker.wq, &bpf_testmod_job_worker.work);
}

/* Wait until the work of every queue has run. */
__bpf_kfunc void bpf_testmod_job_sync(void)
{
	flush_work(&bpf_testmod_job_later.work);
	flush_work(&bpf_testmod_job_served.work);
	flush_work(&bpf_testmod_job_later.work);
	flush_work(&bpf_testmod_job_sys.work);
	flush_work(&bpf_testmod_job_nap.work);
	flush_work(&bpf_testmod_job_slow.work);
	flush_work(&bpf_testmod_job_sys_slow.work);
	flush_work(&bpf_testmod_job_worker.work);
	flush_work(&bpf_testmod_turn_round.work);
}

/* Take back every job that waits in a queue. */
__bpf_kfunc void bpf_testmod_job_flush(void)
{
	bpf_testmod_job_queue_flush(&bpf_testmod_job_later);
	bpf_testmod_job_queue_flush(&bpf_testmod_job_served);
	bpf_testmod_job_queue_flush(&bpf_testmod_job_sys);
	bpf_testmod_job_queue_flush(&bpf_testmod_job_nap);
	bpf_testmod_job_queue_flush(&bpf_testmod_job_slow);
	bpf_testmod_job_queue_flush(&bpf_testmod_job_sys_slow);
	bpf_testmod_job_queue_flush(&bpf_testmod_job_worker);
	bpf_testmod_job_queue_flush(&bpf_testmod_turn_round);
}

/* How the last job with @id ended, 0 if it has not ended. */
__bpf_kfunc int bpf_testmod_job_result(u32 id)
{
	if (id >= BPF_TESTMOD_JOB_IDS)
		return -EINVAL;
	return atomic_read(&bpf_testmod_job_results[id]);
}

/* The number of jobs that have not ended. */
__bpf_kfunc int bpf_testmod_job_pending(void)
{
	return atomic_read(&bpf_testmod_job_live);
}

/* Start a job with @id like bpf_testmod_job_run(), with the member start_other(). */
__bpf_kfunc int bpf_testmod_job_run_other(u32 id)
{
	struct bpf_testmod_job *job;
	int ret = -ENOENT;

	if (id >= BPF_TESTMOD_JOB_IDS)
		return -EINVAL;
	job = kzalloc(sizeof(*job), GFP_KERNEL);
	if (!job)
		return -ENOMEM;
	job->id = id;
	atomic_set(&bpf_testmod_job_results[id], 0);
	mutex_lock(&bpf_testmod_job_mutex);
	if (bpf_testmod_job_ops && bpf_testmod_job_ops->start_other) {
		atomic_inc(&bpf_testmod_job_live);
		ret = bpf_testmod_job_ops->start_other(job);
		job = NULL;
	}
	mutex_unlock(&bpf_testmod_job_mutex);
	kfree(job);
	return ret;
}

/* Open a turn. It starts at the node "open". The edge asks for a task. */
__bpf_kfunc struct bpf_testmod_turn *bpf_testmod_turn_open(void)
{
	WARN_ON_ONCE(!in_task());
	atomic_inc(&bpf_testmod_turn_live);
	return &bpf_testmod_turn;
}

/* Suspend into the queue "round". */
__bpf_kfunc void bpf_testmod_turn_wait(void *frame__coro_suspend)
{
	bpf_testmod_job_queue_add(&bpf_testmod_turn_round, frame__coro_suspend, false);
}

/*
 * Take a continuation out of the queue "round". The caller is a syscall program. It calls
 * the continuation where bottom halves are off, as the queue states.
 */
__bpf_kfunc struct bpf_testmod_turn_cont *bpf_testmod_turn_next(struct bpf_prog_aux *aux)
{
	void *frame = bpf_testmod_job_queue_take(&bpf_testmod_turn_round, aux);

	if (frame)
		bpf_prog_put(bpf_coro_frame_prog(frame));
	return frame;
}

__bpf_kfunc void bpf_testmod_turn_drop(struct bpf_testmod_turn_cont *cont)
{
	bpf_testmod_job_queue_add(&bpf_testmod_turn_round, cont, true);
}

/* The end of a turn that a program resumed. The edge needs bottom halves off. */
__bpf_kfunc void bpf_testmod_turn_done(struct bpf_testmod_turn *turn)
{
	bpf_testmod_turn_end(BPF_TESTMOD_TURN_DONE);
}

__bpf_kfunc void bpf_testmod_turn_abandon(struct bpf_testmod_turn *turn)
{
	bpf_testmod_turn_end(BPF_TESTMOD_TURN_ABANDONED);
}

/* Operations on an open turn. A marked turn must not wait. */
__bpf_kfunc void bpf_testmod_turn_mark(struct bpf_testmod_turn *turn)
{
}

__bpf_kfunc void bpf_testmod_turn_unmark(struct bpf_testmod_turn *turn)
{
}

/* How the last turn ended, or -EBUSY while a turn has not ended. */
__bpf_kfunc int bpf_testmod_turn_result(void)
{
	if (atomic_read(&bpf_testmod_turn_live))
		return -EBUSY;
	return atomic_read(&bpf_testmod_turn_last);
}

/*
 * Is a program that takes part in the path "testmod_job" loaded? This is the test that a
 * subsystem has in front of the hooks of its path. The graph does not have this kfunc, so a
 * program that calls it takes no part.
 */
__bpf_kfunc bool bpf_testmod_job_active(void)
{
	return bpf_compute_path_active(testmod_job);
}

static const char *const bpf_testmod_list_nodes[] = { "any" };

static const struct bpf_compute_edge bpf_testmod_list_edges[] = {
	BPF_COMPUTE_READ("bpf_testmod_job_id"),
};

/* The kfuncs that each graph of bpf_testmod_graph_lists() lists, and if it has the edge. */
static const struct {
	const char *kfuncs[2];
	u8 nr_kfuncs;
	bool edge;
} bpf_testmod_lists[] = {
	[BPF_TESTMOD_LIST_TAKEN] = { { "bpf_testmod_job_flush" }, 1 },
	[BPF_TESTMOD_LIST_TWICE] = { { "bpf_testmod_job_pending", "bpf_testmod_job_pending" }, 2 },
	[BPF_TESTMOD_LIST_ONLY_EDGE] = { .edge = true },
	[BPF_TESTMOD_LIST_EDGE] = { { "bpf_testmod_job_id" }, 1, true },
	[BPF_TESTMOD_LIST_JOB] = { { "bpf_testmod_job_id" }, 1 },
	[BPF_TESTMOD_LIST_MISSING] = { { "bpf_testmod_job_missing" }, 1 },
};

/*
 * Register a graph of jobs with one node that lists kfuncs as @how says, an enum
 * bpf_testmod_graph_list. Returns what registration returns, with the warning in the log.
 * No such graph registers: one that did is removed, and 1 is returned.
 */
__bpf_kfunc int bpf_testmod_graph_lists(u32 how)
{
	struct bpf_computation_graph g = {
		.name = "testmod_list",
		.owner = THIS_MODULE,
		.obj = "bpf_testmod_job",
		BPF_COMPUTE_NODES(bpf_testmod_list_nodes),
	};
	int ret;

	if (how >= ARRAY_SIZE(bpf_testmod_lists))
		return -ERANGE;
	g.kfuncs = bpf_testmod_lists[how].kfuncs;
	g.nr_kfuncs = bpf_testmod_lists[how].nr_kfuncs;
	if (bpf_testmod_lists[how].edge) {
		g.edges = bpf_testmod_list_edges;
		g.nr_edges = ARRAY_SIZE(bpf_testmod_list_edges);
	}
	ret = bpf_computation_graph_register(&g);
	if (ret)
		return ret;
	bpf_computation_graph_unregister(&g);
	return 1;
}

/*
 * The graphs of bpf_testmod_graph_spawns(). The path "testmod_lot" cuts a lot into kids: it
 * opens the path "testmod_kid" and lends it the resource "lot". No program takes part in
 * these paths, and they are registered only while the kfunc runs.
 */
enum {
	LOT_NEW,
	LOT_CUT,	/* the kids are open */
	LOT_SOLD,	/* the kids have ended */
};

enum {
	LOT_LOT,
};

static const char *const bpf_testmod_kid_nodes[] = { "open" };

static const struct bpf_compute_resource bpf_testmod_kid_res[] = {
	[LOT_LOT] = BPF_COMPUTE_RESOURCE("lot", BPF_COMPUTE_KEEP_INF, .borrowed = true),
};

static const char *const bpf_testmod_lot_nodes[] = {
	[LOT_NEW] = "new",
	[LOT_CUT] = "cut",
	[LOT_SOLD] = "sold",
};

static const struct bpf_compute_resource bpf_testmod_lot_res[] = {
	[LOT_LOT] = BPF_COMPUTE_RESOURCE("lot", BPF_COMPUTE_KEEP_INF),
};

/* The edges that only the module runs. They come first. */
#define LOT_KERNEL_EDGES	3

static const struct bpf_compute_edge bpf_testmod_lot_edges[] = {
	/* The module cuts a lot, waits for its kids, and takes the lot back. */
	BPF_COMPUTE_OP(NULL, LOT_NEW, LOT_CUT, .acq = BIT(LOT_LOT)),
	BPF_COMPUTE_OP(NULL, LOT_CUT, LOT_SOLD, .rel = BIT(LOT_LOT)),
	BPF_COMPUTE_OP(NULL, LOT_SOLD, LOT_NEW),
	/* A program cuts a lot too, and ends it. The end is a join. */
	BPF_COMPUTE_OP("bpf_testmod_lot_cut", LOT_NEW, LOT_CUT, .acq = BIT(LOT_LOT)),
	BPF_COMPUTE_END("bpf_testmod_lot_sell", LOT_CUT),
};

/* The kfuncs of the edges of a lot. No test calls them, and the module opens no kid. */
__bpf_kfunc void bpf_testmod_lot_cut(struct bpf_testmod_job *lot)
{
}

__bpf_kfunc void bpf_testmod_lot_sell(struct bpf_testmod_job *lot)
{
}

#define LOT_KIDS		.borrows = BIT(LOT_LOT)
#define LOT_BY_KFUNC		BPF_COMPUTE_SPAWN("testmod_kid", "bpf_testmod_lot_cut", LOT_KIDS)
#define LOT_BY_KERNEL		BPF_COMPUTE_KERNEL_SPAWN("testmod_kid", LOT_NEW, LOT_CUT, LOT_KIDS)

/* The spawns of each graph of bpf_testmod_graph_spawns(), and if another path has the kids. */
static const struct {
	struct bpf_compute_spawn spawns[2];
	u8 nr_spawns;
	bool other;
} bpf_testmod_spawns[] = {
	[BPF_TESTMOD_SPAWN_KFUNC] = { { LOT_BY_KFUNC }, 1 },
	[BPF_TESTMOD_SPAWN_KERNEL] = { { LOT_BY_KERNEL }, 1 },
	[BPF_TESTMOD_SPAWN_JOIN] = {
		{ BPF_COMPUTE_KERNEL_SPAWN("testmod_kid", LOT_CUT, LOT_SOLD, LOT_KIDS) }, 1,
	},
	[BPF_TESTMOD_SPAWN_NONE] = { { { .child = "testmod_kid", LOT_KIDS } }, 1 },
	[BPF_TESTMOD_SPAWN_MISSING] = {
		{ BPF_COMPUTE_SPAWN("testmod_kid", "bpf_testmod_lot_weigh", LOT_KIDS) }, 1,
	},
	[BPF_TESTMOD_SPAWN_END] = {
		{ BPF_COMPUTE_SPAWN("testmod_kid", "bpf_testmod_lot_sell", LOT_KIDS) }, 1,
	},
	[BPF_TESTMOD_SPAWN_UNHELD] = {
		{ BPF_COMPUTE_KERNEL_SPAWN("testmod_kid", LOT_SOLD, LOT_NEW, LOT_KIDS) }, 1,
	},
	[BPF_TESTMOD_SPAWN_OPEN] = {
		{ BPF_COMPUTE_SPAWN("testmod_job", "bpf_testmod_lot_cut") }, 1,
	},
	[BPF_TESTMOD_SPAWN_TWICE] = { { LOT_BY_KFUNC, LOT_BY_KERNEL }, 2 },
	[BPF_TESTMOD_SPAWN_OTHER] = { { LOT_BY_KFUNC }, 1, true },
};

/*
 * Register the path "testmod_kid" and then a graph of lots whose spawns are as @how says, an
 * enum bpf_testmod_graph_spawn. Returns what the registration of the lots returns, with the
 * warning in the log, and 1 if they registered. -ECHILD if a graph that the case needs
 * first did not register. Every graph is removed again.
 */
__bpf_kfunc int bpf_testmod_graph_spawns(u32 how)
{
	struct bpf_computation_graph kid = {
		.name = "testmod_kid",
		.owner = THIS_MODULE,
		.obj = "bpf_testmod_job",
		BPF_COMPUTE_NODES(bpf_testmod_kid_nodes),
		BPF_COMPUTE_RESOURCES(bpf_testmod_kid_res),
		.held = BIT(LOT_LOT),
	};
	struct bpf_computation_graph lot = {
		.name = "testmod_lot",
		.owner = THIS_MODULE,
		.obj = "bpf_testmod_job",
		BPF_COMPUTE_NODES(bpf_testmod_lot_nodes),
		BPF_COMPUTE_RESOURCES(bpf_testmod_lot_res),
		BPF_COMPUTE_EDGES(bpf_testmod_lot_edges),
	};
	/* Another path that only the module runs, and that has the kids already. */
	struct bpf_computation_graph other = lot;
	int ret = -ECHILD;

	if (how >= ARRAY_SIZE(bpf_testmod_spawns))
		return -ERANGE;
	lot.spawns = bpf_testmod_spawns[how].spawns;
	lot.nr_spawns = bpf_testmod_spawns[how].nr_spawns;
	other.name = "testmod_other";
	other.nr_edges = LOT_KERNEL_EDGES;
	other.spawns = bpf_testmod_spawns[BPF_TESTMOD_SPAWN_KERNEL].spawns;
	other.nr_spawns = 1;

	if (bpf_computation_graph_register(&kid))
		return ret;
	if (bpf_testmod_spawns[how].other && bpf_computation_graph_register(&other))
		goto out;
	ret = bpf_computation_graph_register(&lot);
	if (!ret) {
		bpf_computation_graph_unregister(&lot);
		ret = 1;
	}
	/* This does nothing for a graph that is not registered. */
	bpf_computation_graph_unregister(&other);
out:
	bpf_computation_graph_unregister(&kid);
	return ret;
}

static const char *const bpf_testmod_opener_nodes[] = { "open" };

/* The open comes last, so that a graph can leave it out. */
static const struct bpf_compute_edge bpf_testmod_opener_edges[] = {
	BPF_COMPUTE_END("bpf_testmod_job_done", 0, .ctx = BPF_COMPUTE_CTX_TASK),
	BPF_COMPUTE_OPEN("bpf_testmod_job_open", 0, .ctx = BPF_COMPUTE_CTX_TASK),
};

/* A task, inside the call that brought the job in. */
#define OPENER_CTX	(BPF_COMPUTE_CTX_TASK | BPF_COMPUTE_CTX_SELF)

/* The entries of each graph of bpf_testmod_graph_openers(), and if it has the open. */
static const struct {
	struct bpf_compute_entry entries[2];
	u8 nr_entries;
	bool open;
} bpf_testmod_openers[] = {
	[BPF_TESTMOD_OPENER_MARKED] = {
		{ BPF_COMPUTE_OPENER("bpf_testmod_job_ops", "serve", OPENER_CTX) }, 1, true,
	},
	[BPF_TESTMOD_OPENER_OTHER] = {
		{
			BPF_COMPUTE_OPENER("bpf_testmod_job_ops", "serve", OPENER_CTX),
			/* BPF_COMPUTE_SERVER() does not compile with such a context. */
			{ .ops = "bpf_testmod_job_ops", .member = "start",
			  .node = BPF_COMPUTE_NONE, .ctx = OPENER_CTX },
		}, 2, true,
	},
	[BPF_TESTMOD_OPENER_NO_OPEN] = {
		{ BPF_COMPUTE_OPENER("bpf_testmod_job_ops", "serve", OPENER_CTX) }, 1,
	},
	[BPF_TESTMOD_OPENER_NODE] = {
		{ { .ops = "bpf_testmod_job_ops", .member = "serve", .node = 0, .opener = true,
		    .ctx = OPENER_CTX } }, 1, true,
	},
};

/*
 * Register a graph of jobs with one node whose members are as @how says, an enum
 * bpf_testmod_graph_opener. Returns what registration returns, with the warning in the log.
 * No such graph registers: one that did is removed, and 1 is returned.
 */
__bpf_kfunc int bpf_testmod_graph_openers(u32 how)
{
	struct bpf_computation_graph g = {
		.name = "testmod_opener",
		.owner = THIS_MODULE,
		.obj = "bpf_testmod_job",
		BPF_COMPUTE_NODES(bpf_testmod_opener_nodes),
	};
	int ret;

	if (how >= ARRAY_SIZE(bpf_testmod_openers))
		return -ERANGE;
	g.entries = bpf_testmod_openers[how].entries;
	g.nr_entries = bpf_testmod_openers[how].nr_entries;
	/* A path with no open has no edge: no program gets a job of it. */
	if (bpf_testmod_openers[how].open) {
		g.edges = bpf_testmod_opener_edges;
		g.nr_edges = ARRAY_SIZE(bpf_testmod_opener_edges);
	}
	ret = bpf_computation_graph_register(&g);
	if (ret)
		return ret;
	bpf_computation_graph_unregister(&g);
	return 1;
}

__bpf_kfunc_end_defs();

static int bpf_testmod_job_ops__start(struct bpf_testmod_job *job__ref)
{
	return 0;
}

static void bpf_testmod_job_ops__serve(void)
{
}

static int bpf_testmod_job_ops__start_other(struct bpf_testmod_job *job__ref)
{
	return 0;
}

static struct bpf_testmod_job_ops bpf_testmod_job_cfi_stubs = {
	.start = bpf_testmod_job_ops__start,
	.serve = bpf_testmod_job_ops__serve,
	.start_other = bpf_testmod_job_ops__start_other,
};

static int bpf_testmod_job_ops_reg(void *kdata, struct bpf_link *link)
{
	int err = 0;

	mutex_lock(&bpf_testmod_job_mutex);
	if (bpf_testmod_job_ops)
		err = -EEXIST;
	else
		bpf_testmod_job_ops = kdata;
	mutex_unlock(&bpf_testmod_job_mutex);
	return err;
}

/*
 * The programs go away. Take back every job that still waits, while the destroy functions
 * of the frames are there, and let no member run after that.
 */
static void bpf_testmod_job_ops_unreg(void *kdata, struct bpf_link *link)
{
	bpf_testmod_job_flush();
	mutex_lock(&bpf_testmod_job_mutex);
	bpf_testmod_job_ops = NULL;
	mutex_unlock(&bpf_testmod_job_mutex);
	bpf_testmod_job_flush();
}

static int bpf_testmod_job_ops_init(struct btf *btf)
{
	return 0;
}

static int bpf_testmod_job_ops_init_member(const struct btf_type *t,
					   const struct btf_member *member,
					   void *kdata, const void *udata)
{
	return 0;
}

static const struct bpf_verifier_ops bpf_testmod_job_verifier_ops = {
	.get_func_proto = bpf_base_func_proto,
	.is_valid_access = bpf_testmod_ops_is_valid_access,
};

/*
 * The module calls serve() from a kernel thread that holds nothing but a mutex, so that
 * member can be a sleepable program. It serves the queue "slow" then.
 */
static int bpf_testmod_job_ops_check_member(const struct btf_type *t,
					    const struct btf_member *member,
					    const struct bpf_prog *prog)
{
	u32 moff = __btf_member_bit_offset(t, member) / 8;

	if (prog->sleepable && moff != offsetof(struct bpf_testmod_job_ops, serve))
		return -EINVAL;
	return 0;
}

static struct bpf_struct_ops bpf_testmod_job_struct_ops = {
	.verifier_ops = &bpf_testmod_job_verifier_ops,
	.init = bpf_testmod_job_ops_init,
	.init_member = bpf_testmod_job_ops_init_member,
	.check_member = bpf_testmod_job_ops_check_member,
	.reg = bpf_testmod_job_ops_reg,
	.unreg = bpf_testmod_job_ops_unreg,
	.cfi_stubs = &bpf_testmod_job_cfi_stubs,
	.name = "bpf_testmod_job_ops",
	.owner = THIS_MODULE,
};

/* The graphs come first: no program must get a job before the verifier knows its graph. */
static int bpf_testmod_job_init(void)
{
	int ret;

	bpf_testmod_job_graph.owner = THIS_MODULE;
	ret = bpf_computation_graph_register(&bpf_testmod_job_graph);
	if (ret)
		return ret;
	bpf_testmod_turn_graph.owner = THIS_MODULE;
	ret = bpf_computation_graph_register(&bpf_testmod_turn_graph);
	if (ret) {
		bpf_computation_graph_unregister(&bpf_testmod_job_graph);
		return ret;
	}
	ret = register_bpf_struct_ops(&bpf_testmod_job_struct_ops, bpf_testmod_job_ops);
	if (ret) {
		bpf_computation_graph_unregister(&bpf_testmod_turn_graph);
		bpf_computation_graph_unregister(&bpf_testmod_job_graph);
	}
	return ret;
}

static void bpf_testmod_job_exit(void)
{
	bpf_testmod_job_hold(false);
	bpf_testmod_job_flush();
	bpf_computation_graph_unregister(&bpf_testmod_turn_graph);
	bpf_computation_graph_unregister(&bpf_testmod_job_graph);
}
