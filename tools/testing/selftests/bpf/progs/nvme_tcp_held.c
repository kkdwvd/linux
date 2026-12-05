// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

/*
 * Requests held at an nvme-tcp queue, see "The struct_ops of a controller" in
 * drivers/nvme/host/tcp.c and the computation graph in drivers/nvme/host/tcp_graph.h.
 *
 * The request is a coroutine by hand. Its frame is the 64 bytes of the request that only an
 * elevator uses. arrive() suspends the request into the queue "held" of its nvme-tcp queue.
 * Syscall programs that are bound to arrive() serve the queue: with bottom halves off, they
 * take a continuation out and call it, and the continuation sends the request. A test run
 * does that, or the executor, a BPF kernel thread that also runs the turns of the queue.
 * Such a program names arrive() with __coro_prog(), and libbpf loads it bound to arrive().
 * See prog_tests/nvme_tcp_held.c.
 */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <errno.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"
#include "nvme_tcp_held.h"

char _license[] SEC("license") = "GPL";

#define LOOP_BOUND	(1 << 23)
#define PARK_NS		(10ULL * 1000 * 1000 * 1000)
#define SHORT_PARK_NS	(200 * 1000)
#define LATE_PARK_NS	(LATE_PARK_MS * 1000ULL * 1000)
#define HAND_NS		(2 * 1000 * 1000)
#define HAND_MAX_NS	(1000 * 1000 * 1000)
#define PATTERN		0x5a5aa5a5c3c33c3cULL
#define FRAME		64
#define BATCH		64

/*
 * Set by the test. Only its own reads and writes are held: those of its process, in these
 * sectors. What the kernel or a tool reads of the disk passes, whatever the mode is.
 */
__u32 tgid;
__u64 sector_lo, sector_hi;
int mode;
/* A continuation holds its request once more, whatever the mode is. */
int again;
/* A request waits at the level of its block modulo 4, plus this. */
__u32 level_base;
__u32 ctrl, qid;
int exec_mode;
/* What the executor does with a continuation that it took out. */
int exec_take;

/* The bounds of the queue "held" and HZ of the kernel, by read_bounds(). */
__u32 held_levels, held_max, held_ms, hz;

/* By arrive(). */
__u64 arrived, passed, others, held, declined, thrown_at_arrive;
__u64 no_frame[NOFRAME_KINDS];
/* The holds are numbered. The test holds one request at a time where it looks at the order. */
__u64 seq;
/* By the executor's thread, about itself. */
__u32 exec_pid, exec_cpu;
/* By the continuation. */
__u64 resumed, reheld, redeclined, intact, broken, in_softirq, in_bh_off;
__u32 resume_pid, resume_cpu;
/* In which task it ran: the executor's, or another one. */
__u64 in_executor, in_other;
/* The order of the continuations: level << 32 | the number of the hold. */
__u64 order[NR_ORDER];
__u64 nr_order;
/* By the destroy function. */
__u64 destroyed;

/* By the executor. */
__u64 turns, parks, batches, batched;
/* Batches after which the queue was owed a turn, and parks that a wake ended for nothing. */
__u64 owed_after, empty_wakes;
/* Parks of EXEC_LATE with the queue owed, and those of them that nothing ended but the time. */
__u64 late_parks, late_timeouts;
int last_err;

/*
 * The continuation: a program took the request out of the queue and called this. The frame
 * is as arrive() left it, so nothing wrote to the 64 bytes of the request in between. The
 * request goes to its queue now. With MODE_HOLD_TWICE, or if the test says so, it waits once
 * more first, at the same level.
 */
static __noinline __used void resume_fn(void *frame)
{
	__u64 *f = frame;
	struct request *rq = (struct request *)f[2];
	__u64 tag = f[3], s = f[4], level = f[5], idx;

	resume_pid = (__u32)bpf_get_current_pid_tgid();
	resume_cpu = bpf_get_smp_processor_id();
	if (bpf_in_serving_softirq())
		__sync_fetch_and_add(&in_softirq, 1);
	else if (get_preempt_count() & SOFTIRQ_MASK)
		__sync_fetch_and_add(&in_bh_off, 1);
	if (resume_pid == exec_pid)
		__sync_fetch_and_add(&in_executor, 1);
	else
		__sync_fetch_and_add(&in_other, 1);
	__sync_fetch_and_add(&resumed, 1);
	if (f[6] == (PATTERN ^ s) && (f[7] & ~1ULL) == (~PATTERN & ~1ULL) &&
	    (__u32)tag == (__u32)rq->tag && level < held_levels)
		__sync_fetch_and_add(&intact, 1);
	else
		__sync_fetch_and_add(&broken, 1);
	/* One program serves the queue at a time, so this needs no atomic. */
	idx = nr_order;
	nr_order = idx + 1;
	if (idx < NR_ORDER)
		order[idx] = level << 32 | (__u32)s;
	if ((mode == MODE_HOLD_TWICE || again) && !(f[7] & 1)) {
		f[7] |= 1;
		if (bpf_nvme_tcp_hold(f, level)) {
			__sync_fetch_and_add(&reheld, 1);
			return;
		}
		__sync_fetch_and_add(&redeclined, 1);
	}
	bpf_nvme_tcp_send(rq);
}

/*
 * The destroy function of the frame, which a queue that programs serve wants. A program that
 * holds the continuation can call it. The kernel does not: it sends a request that it takes
 * back without the program.
 */
static __noinline __used void destroy_fn(void *frame)
{
	__u64 *f = frame;

	__sync_fetch_and_add(&destroyed, 1);
	bpf_nvme_tcp_send((struct request *)f[2]);
}

static __always_inline void count_no_frame(struct request *rq)
{
	__u32 op = rq->cmd_flags & 0xff;
	int kind = NOFRAME_OTHER;

	if (op == REQ_OP_FLUSH)
		kind = NOFRAME_FLUSH;
	else if (op == REQ_OP_DISCARD || op == REQ_OP_WRITE_ZEROES)
		kind = NOFRAME_DISCARD;
	else if (rq->cmd_flags & (1ULL << __REQ_POLLED))
		kind = NOFRAME_POLLED;
	else if (rq->cmd_flags & ((1ULL << __REQ_FUA) | (1ULL << __REQ_PREFLUSH)))
		kind = NOFRAME_FUA;
	__sync_fetch_and_add(&no_frame[kind], 1);
}

/* A read or write of the test. */
static __always_inline bool of_test(struct request *rq)
{
	return bpf_get_current_pid_tgid() >> 32 == tgid && rq->__sector >= sector_lo &&
	       rq->__sector < sector_hi;
}

/*
 * With MODE_THROW and MODE_THROW_FRAME the kernel unwinds arrive() while it has the request
 * in its hands: it throws. The landing pad sends the request, as the graph says for the node
 * "started", and the task that dispatches the request queues it.
 */
SEC("struct_ops/arrive")
void BPF_PROG(arrive, struct request *rq)
{
	__u64 *f, level, s;

	__sync_fetch_and_add(&arrived, 1);
	if (mode == MODE_PASS) {
		__sync_fetch_and_add(&passed, 1);
		bpf_nvme_tcp_send(rq);
		return;
	}
	if (mode == MODE_THROW && of_test(rq)) {
		__sync_fetch_and_add(&thrown_at_arrive, 1);
		bpf_throw(0);
	}
	f = bpf_coro_frame_alloc_rq(FRAME, rq);
	if (!f) {
		count_no_frame(rq);
		bpf_nvme_tcp_send(rq);
		return;
	}
	if (!of_test(rq)) {
		__sync_fetch_and_add(&others, 1);
		bpf_nvme_tcp_send(rq);
		return;
	}
	if (mode == MODE_THROW_FRAME) {
		__sync_fetch_and_add(&thrown_at_arrive, 1);
		bpf_throw(0);
	}
	/* A block of the test is 8 sectors. */
	level = ((rq->__sector >> 3) & 3) + level_base;
	s = seq;
	seq = s + 1;
	f[0] = (__u64)resume_fn;
	f[1] = (__u64)destroy_fn;
	f[2] = (__u64)rq;
	f[3] = (__u32)rq->tag;
	f[4] = s;
	f[5] = level;
	f[6] = PATTERN ^ s;
	f[7] = ~PATTERN & ~1ULL;
	if (bpf_nvme_tcp_hold(f, level)) {
		__sync_fetch_and_add(&held, 1);
		return;
	}
	__sync_fetch_and_add(&declined, 1);
	bpf_nvme_tcp_send(rq);
}

/* The test sets the controller before the load. */
SEC(".struct_ops.link")
struct bpf_nvme_tcp_ops held_ops = {
	.arrive = (void *)arrive,
};

/* The same extension once more, for an attachment beside the first one. */
SEC(".struct_ops.link")
struct bpf_nvme_tcp_ops held_ops_again = {
	.arrive = (void *)arrive,
};

/* And for a controller that is not there. */
SEC(".struct_ops.link")
struct bpf_nvme_tcp_ops held_ops_nowhere = {
	.arrive = (void *)arrive,
	.ctrl = ~0U,
};

/*
 * Take up to @args->n continuations out of the queue "held" of an nvme-tcp queue, and do
 * @what with each. Returns how many there were. Bottom halves are off around each
 * continuation: the queue wants that of the code that takes one out and of the code that
 * calls it.
 */
static __always_inline int take_held(struct held_args *args, int what)
{
	struct bpf_nvme_tcp_cont *cont;
	__u32 done = 0;

	bpf_repeat(LOOP_BOUND) {
		if (done >= args->n)
			break;
		bpf_local_bh_disable();
		cont = bpf_nvme_tcp_dequeue(args->ctrl, args->qid);
		if (!cont) {
			bpf_local_bh_enable();
			break;
		}
		if (what == TAKE_DROP)
			bpf_nvme_tcp_drop(cont);
		else if (what == TAKE_DESTROY)
			coro_destroy(cont);
		else
			coro_resume(cont);
		bpf_local_bh_enable();
		done++;
	}
	return done;
}

/* The programs that take continuations out are bound to arrive(), whose frames they call. */
SEC("syscall")
__coro_prog(arrive)
int resume_held(struct held_args *args)
{
	return take_held(args, TAKE_RESUME);
}

SEC("syscall")
__coro_prog(arrive)
int destroy_held(struct held_args *args)
{
	return take_held(args, TAKE_DESTROY);
}

SEC("syscall")
__coro_prog(arrive)
int drop_held(struct held_args *args)
{
	return take_held(args, TAKE_DROP);
}

/*
 * The same program as resume_held(), bound to count_held(), which suspends nothing, and not to
 * arrive(): the queue has no frame that it may call. A program that is bound to no program is
 * not loaded, see progs/verifier_coro_queue.c.
 */
SEC("syscall")
__coro_prog(count_held)
int resume_held_stranger(struct held_args *args)
{
	return take_held(args, TAKE_RESUME);
}

SEC("syscall")
int count_held(struct held_args *args)
{
	return bpf_nvme_tcp_held(args->ctrl, args->qid);
}

/* For how long the oldest request of the queue has waited. A test run returns 32 bits. */
__u64 held_age_ns;

SEC("syscall")
int age_held(struct held_args *args)
{
	held_age_ns = bpf_nvme_tcp_held_age(args->ctrl, args->qid);
	return 0;
}

/*
 * What the keeper gave back of the queue "held" because the thread that served it ended. The
 * keeper says so in its tracepoint, right before the driver gets the request.
 */
__u64 server_backs;

SEC("tp_btf/bpf_coro_queue_back")
int BPF_PROG(count_back, const struct bpf_coro_queue *q, const struct bpf_coro_instance *inst,
	     const struct bpf_coro_link *link, enum bpf_coro_queue_cause cause)
{
	static const char path[] = "nvme_tcp_rq";
	char graph[16];

	/* Other tests run paths of their own. */
	if (bpf_probe_read_kernel_str(graph, sizeof(graph), BPF_CORE_READ(q, graph, name)) < 0 ||
	    bpf_strncmp(graph, sizeof(path), path))
		return 0;
	if (cause == BPF_CORO_QUEUE_SERVER)
		__sync_fetch_and_add(&server_backs, 1);
	return 0;
}

extern unsigned long CONFIG_HZ __kconfig;

SEC("syscall")
int read_bounds(struct held_args *args)
{
	hz = CONFIG_HZ;
	held_levels = bpf_core_enum_value(enum bpf_nvme_tcp_held, BPF_NVME_TCP_HELD_LEVELS);
	held_max = bpf_core_enum_value(enum bpf_nvme_tcp_held, BPF_NVME_TCP_HELD_MAX);
	held_ms = bpf_core_enum_value(enum bpf_nvme_tcp_held, BPF_NVME_TCP_HELD_MS);
	return 0;
}

/*
 * A stop of a queue while a program has a continuation of it in its hands. hold_in_hand()
 * takes one out and keeps it until the stop has begun and for a moment more, or until it
 * gives up. The stop waits for the program, which then calls the continuation of a queue
 * that is not live any more. The queue declines a hold then.
 *
 * A detach while a program has a continuation is the same: the detach waits for the program,
 * and the continuation finds no extension to hold its request.
 */
int in_hand, stopping, stop_seen;

SEC("fentry/nvme_tcp_bpf_stop_queue")
int BPF_PROG(see_stop, void *queue)
{
	if (in_hand)
		stopping = 1;
	return 0;
}

SEC("fentry/bpf_nvme_tcp_ops_unreg")
int BPF_PROG(see_detach, void *kdata)
{
	if (in_hand)
		stopping = 1;
	return 0;
}

SEC("syscall")
__coro_prog(arrive)
int hold_in_hand(struct held_args *args)
{
	struct bpf_nvme_tcp_cont *cont;
	__u64 t0, now, seen = 0;

	bpf_local_bh_disable();
	cont = bpf_nvme_tcp_dequeue(args->ctrl, args->qid);
	if (!cont) {
		bpf_local_bh_enable();
		return -ENOENT;
	}
	t0 = bpf_ktime_get_ns();
	in_hand = 1;
	bpf_repeat(LOOP_BOUND) {
		now = bpf_ktime_get_ns();
		if (stopping && !seen)
			seen = now;
		if ((seen && now - seen > HAND_NS) || now - t0 > HAND_MAX_NS)
			break;
	}
	stop_seen = stopping;
	in_hand = 0;
	coro_resume(cont);
	bpf_local_bh_enable();
	return 0;
}

/* The requests that the block timeout took back out of the queue "held". */
__u64 timeouts_back;

SEC("fexit/nvme_tcp_ext_timeout")
int BPF_PROG(count_timeout, struct request *rq, bool back)
{
	if (back)
		__sync_fetch_and_add(&timeouts_back, 1);
	return 0;
}

/*
 * For the park subtest: the kicks of a bound queue, and the wakes that the executor gives
 * itself while it resumes. A continuation that sends a request kicks the queue from the
 * thread that the queue is bound to, and the kernel does not wake that thread for it.
 */
__u64 kicks, self_wakes;
int in_batch;

SEC("fentry/nvme_tcp_exec_kick")
int BPF_PROG(count_kick, struct work_struct *work)
{
	__sync_fetch_and_add(&kicks, 1);
	return 0;
}

SEC("fentry/bpf_task_wake_direct")
int BPF_PROG(count_wake, struct task_struct *task)
{
	if (in_batch && task == bpf_get_current_task_btf())
		__sync_fetch_and_add(&self_wakes, 1);
	return 0;
}

struct exec_slot {
	struct task_struct __kptr *task;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct exec_slot);
} executors SEC(".maps");

/* Run the turns that the queue is owed. Returns how many ran. */
static __always_inline int serve(void)
{
	int ret, n = 0;

	bpf_repeat(64) {
		ret = bpf_nvme_tcp_round(ctrl, qid, 0);
		if (ret <= 0) {
			if (ret < 0 && ret != -ENOENT && ret != -ENODEV)
				last_err = ret;
			break;
		}
		n++;
	}
	if (n)
		__sync_fetch_and_add(&turns, n);
	return n;
}

/*
 * Take a batch of what is held, in one region with bottom halves off. The thread resumes each
 * continuation, or it calls its destroy function or drops it, as exec_take says. Each way the
 * request goes to its queue, which makes the queue owed a turn. Returns the size of the batch.
 */
static __always_inline int resume_batch(void)
{
	struct bpf_nvme_tcp_cont *cont;
	int n = 0;

	if (bpf_nvme_tcp_held(ctrl, qid) <= 0)
		return 0;
	in_batch = 1;
	bpf_local_bh_disable();
	bpf_repeat(BATCH) {
		cont = bpf_nvme_tcp_dequeue(ctrl, qid);
		if (!cont)
			break;
		exec_cpu = bpf_get_smp_processor_id();
		if (exec_take == TAKE_DROP)
			bpf_nvme_tcp_drop(cont);
		else if (exec_take == TAKE_DESTROY)
			coro_destroy(cont);
		else
			coro_resume(cont);
		n++;
	}
	bpf_local_bh_enable();
	in_batch = 0;
	if (!n)
		return 0;
	__sync_fetch_and_add(&batches, 1);
	__sync_fetch_and_add(&batched, n);
	if (bpf_nvme_tcp_owed(ctrl, qid) == 1)
		__sync_fetch_and_add(&owed_after, 1);
	return n;
}

/* The executor asked the queue for a continuation and found none. It serves the queue now. */
int asked;

/*
 * The thread asks the queue until it finds it empty, which makes it the server of the queue
 * for the keeper, and takes nothing out after that. So what is held waits until the thread
 * ends.
 */
static __always_inline void ask_once(void)
{
	struct bpf_nvme_tcp_cont *cont;

	if (asked)
		return;
	bpf_local_bh_disable();
	cont = bpf_nvme_tcp_dequeue(ctrl, qid);
	if (cont)
		coro_resume(cont);
	else
		asked = 1;
	bpf_local_bh_enable();
}

/*
 * A thread that a count drives. It takes as many continuations out as bpf_nvme_tcp_held() says
 * wait, and none when that is 0, as the executor of blk-switch does. So no dequeue of it finds
 * the queue empty, and the keeper does not make it the server by that rule: it is the server
 * only if it bound the queue to itself. While the test says so, it takes nothing out.
 */
int count_take;
/* Dequeues of that thread which found nothing. The count was too high: a request left since. */
__u64 empty_dequeues;

static __always_inline int resume_counted(void)
{
	struct bpf_nvme_tcp_cont *cont;
	int want, n = 0;

	want = bpf_nvme_tcp_held(ctrl, qid);
	if (want <= 0 || !count_take)
		return 0;
	bpf_local_bh_disable();
	bpf_repeat(BATCH) {
		if (n >= want)
			break;
		cont = bpf_nvme_tcp_dequeue(ctrl, qid);
		if (!cont) {
			__sync_fetch_and_add(&empty_dequeues, 1);
			break;
		}
		coro_resume(cont);
		n++;
	}
	bpf_local_bh_enable();
	return n;
}

/*
 * The test asks the thread to bind the queue to itself. Only a bind by the thread, in its
 * body, names it the server of the queue "held", see bpf_nvme_tcp_bind().
 */
int self_bind;
int self_bind_ret;

static __always_inline void bind_own_queue(void)
{
	self_bind_ret = bpf_nvme_tcp_bind(ctrl, qid, bpf_get_current_task_btf());
	self_bind = 0;
}

/* The executor threw with a continuation in its hands. */
int thrown;

/*
 * The kernel unwinds the executor while it has a continuation in its hands, here because the
 * body throws. The landing pad of the body leaves the region with bottom halves off and
 * drops the continuation, so the kernel sends the request. The thread ends then, and
 * bpf_kthread_stop() returns the value that the body threw. It is the value that a syscall
 * program returns when the kernel cancels it for another cause.
 *
 * A landing pad finds a continuation in a register that a call keeps, or in the stack. The
 * call after the throw makes the compiler keep it there.
 */
static __always_inline void throw_in_hand(void)
{
	struct bpf_nvme_tcp_cont *cont;

	bpf_local_bh_disable();
	cont = bpf_nvme_tcp_dequeue(ctrl, qid);
	if (cont) {
		if (exec_mode == EXEC_THROW) {
			thrown = 1;
			bpf_throw(-ECANCELED);
		}
		coro_resume(cont);
	}
	bpf_local_bh_enable();
}

/*
 * A thread that parks by the wrong rule: after a pass in which no round ran a turn, without
 * a look at the queue. It took a batch after the rounds of the pass, so the queue is owed by
 * its own kicks, for which the kernel wakes nobody. A kick from elsewhere finds the queue
 * owed and wakes nobody either. So the requests of the batch wait until the park times out.
 *
 * A wake from before the batch would end the park at once, so the thread takes it first. One
 * that comes between that and the batch still ends the park, and the test allows for it.
 */
static __always_inline void park_late(void)
{
	bool owed = bpf_nvme_tcp_owed(ctrl, qid) == 1;
	int ret;

	if (owed)
		__sync_fetch_and_add(&late_parks, 1);
	ret = bpf_task_park(LATE_PARK_NS, 0);
	if (owed && ret == -ETIMEDOUT)
		__sync_fetch_and_add(&late_timeouts, 1);
}

/*
 * The body of the executor. A pass runs the turns that the queue is owed, and resumes what
 * is held if the test wants that. The thread parks after a pass that found nothing to do,
 * as bpf_nvme_tcp_bind() says: the kernel does not wake it for what it makes owed itself.
 *
 * With EXEC_OWED the batch does not count as something done. Only bpf_nvme_tcp_owed() tells
 * the thread that the requests of the batch want a turn.
 */
static int executor(__u64 arg)
{
	int n, m, k;

	exec_pid = (__u32)bpf_get_current_pid_tgid();
	bpf_repeat(LOOP_BOUND) {
		bpf_repeat(LOOP_BOUND) {
			if (bpf_kthread_should_stop())
				return 0;
			if (self_bind)
				bind_own_queue();
			m = exec_mode;
			n = serve();
			if (m == EXEC_THROW) {
				throw_in_hand();
			} else if (m == EXEC_ASK) {
				ask_once();
			} else if (m == EXEC_COUNT) {
				n += resume_counted();
			} else if (m == EXEC_OWED || m == EXEC_LATE) {
				if (m == EXEC_LATE && !n)
					bpf_task_park(0, 0);
				k = resume_batch();
				if (m == EXEC_LATE && !n && k) {
					park_late();
					continue;
				}
			} else if (m != EXEC_SERVE) {
				n += resume_batch();
			}
			if (n || m == EXEC_RESUME || bpf_nvme_tcp_owed(ctrl, qid) == 1)
				continue;
			__sync_fetch_and_add(&parks, 1);
			if (m == EXEC_SERVE || m == EXEC_ASK) {
				bpf_task_park(PARK_NS, 0);
				continue;
			}
			/* Nothing wakes the thread for a held request, so it looks again soon. */
			if (!bpf_task_park(SHORT_PARK_NS, 0) && bpf_nvme_tcp_owed(ctrl, qid) != 1 &&
			    bpf_nvme_tcp_held(ctrl, qid) <= 0)
				__sync_fetch_and_add(&empty_wakes, 1);
		}
	}
	return -ETIME;
}

static void publish(struct task_struct *task)
{
	struct exec_slot *slot;
	__u32 idx = 0;

	slot = bpf_map_lookup_elem(&executors, &idx);
	if (slot)
		task = bpf_kptr_xchg(&slot->task, task);
	if (task)
		bpf_task_release(task);
}

static struct task_struct *take(void)
{
	struct exec_slot *slot;
	__u32 idx = 0;

	slot = bpf_map_lookup_elem(&executors, &idx);
	if (!slot)
		return NULL;
	return bpf_kptr_xchg(&slot->task, NULL);
}

/* Bound to arrive() as well: the body of the thread is code of this program. */
SEC("syscall")
__coro_prog(arrive)
int create_executor(struct held_args *args)
{
	struct task_struct *task;
	int ret;

	task = bpf_kthread_create(executor, 0, 0);
	if (!task)
		return -EAGAIN;
	ret = bpf_kthread_start(task, 0);
	if (ret) {
		bpf_kthread_stop(task, 0);
		bpf_task_release(task);
		return ret;
	}
	publish(task);
	return 0;
}

SEC("syscall")
int stop_executor(struct held_args *args)
{
	struct task_struct *task;
	int ret;

	task = take();
	if (!task)
		return -ESRCH;
	ret = bpf_kthread_stop(task, 0);
	bpf_task_release(task);
	return ret;
}

SEC("syscall")
int bind_queue(struct held_args *args)
{
	struct task_struct *task;
	int ret;

	task = take();
	if (!task)
		return -ESRCH;
	ret = bpf_nvme_tcp_bind(args->ctrl, args->qid, task);
	publish(task);
	return ret;
}

/*
 * Have the executor bind the queue to itself. It parks for a long time with nothing to do, so
 * wake it. The test waits until self_bind is 0 again, and reads self_bind_ret.
 */
SEC("syscall")
int bind_queue_self(struct held_args *args)
{
	struct task_struct *task;

	task = take();
	if (!task)
		return -ESRCH;
	self_bind_ret = -EINPROGRESS;
	self_bind = 1;
	bpf_task_wake(task, 0);
	publish(task);
	return 0;
}

SEC("syscall")
int unbind_queue(struct held_args *args)
{
	return bpf_nvme_tcp_unbind(args->ctrl, args->qid);
}

/* Whether the queue is owed a turn, or -ENOENT if it is not bound. It runs no turn. */
SEC("syscall")
int owed_queue(struct held_args *args)
{
	return bpf_nvme_tcp_owed(args->ctrl, args->qid);
}
