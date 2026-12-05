// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

#include <linux/bpf.h>
#include <linux/bpf_coro.h>
#include <linux/bpf_coro_queue.h>
#include <linux/bpf_verifier.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/capability.h>
#include <linux/netdevice.h>
#include <linux/nsproxy.h>
#include <linux/sched.h>
#include <linux/static_call.h>
#include <net/gro.h>
#include <net/hotdata.h>
#include <net/net_namespace.h>
#include <net/xdp.h>
#include <trace/events/napi.h>

#include "dev.h"

/* kfuncs for polling NAPIs from BPF kthreads. The mechanism, and what keeps
 * the device in control of a NAPI that a program polls, is described above
 * napi_bpf_bind_locked().
 *
 * A NAPI is named by its ID, the one netlink reports for the NAPI and for its
 * queues, and is looked up on every call. A program holds no NAPI pointer, so
 * a device that reconfigures its queues or goes away needs nothing from the
 * program, which sees an error for the ID and can bind again when the NAPI is
 * back.
 */

__bpf_kfunc_start_defs();

/**
 * bpf_napi_bind - Make a BPF kthread the poller of a NAPI
 * @napi_id: ID of a NAPI
 * @task: a thread created by bpf_kthread_create()
 * @flags: must be 0
 *
 * From now on a schedule of the NAPI, by its interrupt or otherwise, wakes
 * @task with the wake bpf_task_wake() issues instead of raising softirq, and
 * the NAPI waits for bpf_napi_poll(). Several NAPIs may be bound to one
 * thread. Binding a NAPI that is bound moves it to @task, and binding one
 * whose polls return -ECANCELED puts it back in service.
 *
 * The binding ends with bpf_napi_unbind(), when the thread's callback returns,
 * and whenever the device disables the NAPI or its threaded setting is
 * written; the NAPI is then polled by softirq again.
 *
 * Return: 0 on success, -EINVAL if @flags is not 0, -ENOENT if no NAPI has
 * this ID, -ESRCH if @task is not a BPF kthread, or one whose callback has
 * returned or that is being stopped, -EBUSY if the NAPI is in the kernel's
 * threaded mode, -EOPNOTSUPP if it cannot be polled by a thread, -ENOMEM if
 * the first bind of the NAPI finds no memory for its queue "thread".
 */
__bpf_kfunc int bpf_napi_bind(u32 napi_id, struct task_struct *task, u64 flags)
{
	struct napi_struct *napi;
	int ret;

	if (flags)
		return -EINVAL;

	napi = napi_bpf_by_id_lock(napi_id);
	if (!napi)
		return -ENOENT;
	ret = napi_bpf_bind_locked(napi, task);
	netdev_unlock(napi->dev);
	return ret;
}

/**
 * bpf_napi_unbind - Return a NAPI to softirq
 * @napi_id: ID of a NAPI
 *
 * Waits for a poll of the NAPI that is in progress. Work that was pending for
 * the thread is done by softirq.
 *
 * Return: 0 on success, also when the NAPI was not bound, -ENOENT if no NAPI
 * has this ID.
 */
__bpf_kfunc int bpf_napi_unbind(u32 napi_id)
{
	struct napi_struct *napi;

	napi = napi_bpf_by_id_lock(napi_id);
	if (!napi)
		return -ENOENT;
	napi_bpf_unbind_locked(napi);
	netdev_unlock(napi->dev);
	return 0;
}

/**
 * bpf_napi_poll - One round of service of a bound NAPI
 * @napi_id: ID of a NAPI bound with bpf_napi_bind()
 * @flags: BPF_NAPI_POLL_F_BUSY or 0
 *
 * Calls the driver's poll once, with the NAPI's budget, if the NAPI is
 * scheduled for its thread. The thread's loop polls each of its NAPIs until
 * none reports BPF_NAPI_POLL_MORE and then sleeps in bpf_task_park(); a
 * schedule that arrives in between leaves a wake pending, so the park returns
 * at once.
 *
 * With BPF_NAPI_POLL_F_BUSY the poll leaves the NAPI scheduled and its
 * interrupt masked, and also takes a NAPI that was not scheduled. The thread
 * then polls again when it sees fit, right away or after a timed park, and
 * no interrupt comes until a poll without the flag has completed the NAPI. A
 * NAPI left scheduled and unpolled for about a second is taken away from the
 * thread, whether a busy poll or an interrupt scheduled it.
 *
 * Any program may poll any bound NAPI: a poll is service, and two callers
 * exclude each other. The call is a rescheduling point.
 *
 * A thread can also serve its NAPI through an extension: it takes the pending
 * poll out with bpf_napi_dequeue() and calls the continuation, which polls
 * with bpf_napi_poll_run(). The thread's next call of this kfunc for the NAPI
 * then polls nothing, with either value of @flags, and returns the result of
 * that poll: the work, ORed with BPF_NAPI_POLL_MORE if the NAPI is scheduled
 * for its thread by now, with a frame of the extension or without. So a
 * thread that calls this kfunc behind each turn learns the work of every poll
 * that it runs.
 * - The result is of one driver's poll, never a sum. If the thread serves the
 *   NAPI again before it calls, the later turn replaces the result: with its
 *   own, or with none if it handed the poll back to the kernel, by
 *   bpf_napi_poll_native() in the continuation or by bpf_napi_drop().
 * - Only the thread that the NAPI is bound to has a result. A turn of
 *   another task leaves none and changes none.
 * - A bind and an unbind of the NAPI forget the result, and so does the
 *   kernel where it takes a poll of the NAPI back from the thread.
 *
 * With no result the call polls as described above.
 *
 * The call polls what is pending natively, and never a poll that waits in the
 * queue with a frame of the extension. It leaves that poll in the queue, polls
 * nothing, and returns BPF_NAPI_POLL_MORE with no work, with either value of
 * @flags. A thread that looked at the queue before the extension suspended the
 * poll finds it in its next look, and the continuation runs.
 *
 * Return: the number of packets processed, at most BPF_NAPI_POLL_WORK_MASK,
 * ORed with BPF_NAPI_POLL_MORE if the NAPI is still scheduled for its thread.
 * -EAGAIN if the NAPI is not scheduled for its thread, -EBUSY if another
 * caller is polling it, -ENOENT if no NAPI with this ID is bound, -ECANCELED
 * if the NAPI was taken away from its thread for not being polled, until a
 * new bind, -EINVAL for unknown @flags.
 */
__bpf_kfunc int bpf_napi_poll(u32 napi_id, u64 flags)
{
	int ret;

	ret = napi_bpf_poll(napi_id, flags);
	/* What napi_threaded_poll_loop() does between the rounds of a NAPI
	 * thread, for a thread that polls in a loop without ever parking.
	 */
	cond_resched();
	return ret;
}

__bpf_kfunc_end_defs();

BTF_KFUNCS_START(bpf_napi_kfunc_ids)
BTF_ID_FLAGS(func, bpf_napi_bind, KF_SLEEPABLE)
BTF_ID_FLAGS(func, bpf_napi_unbind, KF_SLEEPABLE)
BTF_ID_FLAGS(func, bpf_napi_poll, KF_SLEEPABLE)
BTF_KFUNCS_END(bpf_napi_kfunc_ids)

/* NAPI IDs are global, and a BPF kthread runs with the kernel's credentials
 * whoever created it, so there is nothing to check when a kfunc is called.
 * The program is checked instead, when it is loaded: it may call these kfuncs
 * only if its loader has CAP_NET_ADMIN in the initial user namespace. A BPF
 * token, which delegates within a user namespace, does not grant that.
 */
static int bpf_napi_kfunc_filter(const struct bpf_prog *prog, u32 kfunc_id)
{
	if (!btf_id_set8_contains(&bpf_napi_kfunc_ids, kfunc_id))
		return 0;
	return capable(CAP_NET_ADMIN) ? 0 : -EPERM;
}

static const struct btf_kfunc_id_set bpf_napi_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &bpf_napi_kfunc_ids,
	.filter = bpf_napi_kfunc_filter,
};

/* Syscall programs create BPF kthreads, and a thread's callback is part of
 * the syscall program that created it.
 */
static int __init bpf_napi_kfunc_init(void)
{
	return register_btf_kfunc_id_set(BPF_PROG_TYPE_SYSCALL, &bpf_napi_kfunc_set);
}
late_initcall(bpf_napi_kfunc_init);

#ifdef CONFIG_BPF_JIT
#include "napi_graph.h"

/*
 * The poll of a NAPI as a path that programs steer: the computation graph "napi".
 *
 * A NAPI that is scheduled has to be polled. The kernel decides where and when in
 * ____napi_schedule(): softirq on the CPU that scheduled it, or the thread of the NAPI. An
 * extension makes that decision for the NAPIs of one device. __napi_schedule() and
 * __napi_schedule_irqoff() call it where they called ____napi_schedule(). So does
 * __napi_poll() where a poll has used its budget and the NAPI wants its next one. The
 * queues, the wake and the driver's poll stay the kernel's.
 *
 * net/core/napi_graph.h has the graph, and says what a program may do at each node. The
 * verifier holds every program to it, see Documentation/bpf/computation_graph.rst. An
 * invocation is one poll that the kernel owes the NAPI. A program that has work to do where
 * the NAPI is polled is a coroutine:
 *
 *	frame = bpf_coro_frame_alloc_napi(size, napi);	the frame is in the NAPI
 *	bpf_napi_enqueue_softirq(frame);		the poll waits in the queue "softirq"
 *	...						softirq gets to the NAPI
 *	bpf_napi_poll_run(napi);			the driver's poll, and the end
 *
 * With bpf_napi_enqueue_thread() in place of bpf_napi_enqueue_softirq() the poll waits for
 * a thread, in the queue "thread".
 *
 * A program that only chooses the place needs no frame. bpf_napi_poll_at() ends the
 * invocation and names the queue, and the kernel polls natively there.
 *
 * The frame. The NAPI is the host of the frame, see "Hosts" in kernel/bpf/coro.c. It lends
 * napi_struct::bpf_poll_frame. NAPI_STATE_SCHED gives the frame one owner at a time. The
 * frame lives from the entry to the call of the driver's poll. bpf_napi_poll_run() ends the
 * invocation before it calls the driver: the driver may complete the NAPI, and another CPU
 * may then schedule it and write the next frame.
 *
 * The queue "softirq". bpf_napi_enqueue_softirq() keeps the frame where it is, marks the
 * NAPI in napi_struct::bpf_poll_gen, and puts the NAPI on the poll list of this CPU, as the
 * local half of ____napi_schedule() does. __napi_poll() resumes the continuation in place of
 * its call of the driver's poll. It has bottom halves off and a network context there, and
 * the graph gives the queue that context. So the entry, which may run with interrupts off,
 * cannot poll, and the continuation can.
 * - Capacity and fold. One poll is pending for a NAPI. A schedule of a NAPI that is
 *   scheduled sets NAPI_STATE_MISSED and enters nothing, and napi_complete_done() schedules
 *   the NAPI once for it.
 * - Keeping the program. The frame in a NAPI is a frame of the program that is attached,
 *   and the attachment holds the program. A detach waits for the code that runs, and
 *   leaves the marks behind. A mark names its attachment, so the next attachment does not
 *   resume a frame of the last one.
 * - Taking back. The frame holds nothing but its NAPI. So the kernel ends a pending
 *   invocation without the program: it forgets the mark and calls the driver. It does so
 *   after a detach, and for a continuation that hands the poll back.
 *
 * The queue "thread". bpf_napi_enqueue_thread() suspends the poll for the BPF kthread that
 * the NAPI is bound to, and wakes that thread. The frame stays in the NAPI. Programs serve
 * this queue: a thread takes the poll out with bpf_napi_dequeue() and calls the
 * continuation, both inside a region with bottom halves off, see bpf_local_bh_disable().
 * The continuation calls bpf_napi_poll_run(), which is one round of service as a NAPI
 * thread of the kernel does it: the network context and the work of softirq around the
 * driver's poll.
 * - The keeper. The kernel side of the queue is the keeper of <linux/bpf_coro_queue.h>,
 *   with one instance for each NAPI that was bound, see struct napi_bpf_thread. The first
 *   bind of a NAPI allocates it, and napi_struct::bpf_thread points to it until the NAPI
 *   goes. The NAPI has no mark while its poll waits there: the instance says that it does.
 *   The instance is open while the NAPI is bound.
 * - Capacity and fold. As for softirq: NAPI_STATE_SCHED lets one poll be pending for a
 *   NAPI, and a schedule in between sets NAPI_STATE_MISSED.
 * - Declining. The kfunc returns false where no thread takes the poll: the NAPI is not
 *   bound, the kernel took the scheduling from the thread, the NAPI is scheduled from
 *   inside its poll function, or the queue is stalled. The program goes on with the NAPI.
 *   A schedule from inside the poll function is for whoever is in that poll: softirq of
 *   this CPU, or natively the thread that polls, see napi_bpf_schedule().
 * - Keeping the program. The keeper holds the program of a frame that waits. A thread
 *   takes out only the frames of the programs that it was bound to when it was loaded.
 * - Taking back. The drop path is the kernel's own poll in softirq, see
 *   napi_ext_hand_back(). The keeper takes a poll back that waited for
 *   NAPI_SCHED_KEEP_SECS: no thread served it, and the queue declines until one asks
 *   again. It does the same at once where the server of the queue ends, see "The server"
 *   below and in kernel/bpf/coro_queue.c. The server need not be the thread that the
 *   NAPI is bound to. An unbind closes the queue, takes back what waits, and waits for a
 *   continuation that a thread has in hand, up to the return of the kfunc that ends it: no
 *   thread is in the driver's poll under bpf_napi_poll_run() when the unbind returns. The
 *   keeper sees to that in two steps, bpf_coro_instance_shut() for each NAPI and one
 *   bpf_coro_queue_synchronize(): a device that stops unbinds all its NAPIs with one wait,
 *   see napi_bpf_unbind_stop(). A detach takes back what waits. A thread hands a poll back
 *   with bpf_napi_drop(), and its continuation does with bpf_napi_poll_native().
 *   bpf_napi_poll() takes nothing back: a poll that waits is for the program that takes it
 *   out of the queue, so the code of the extension runs for every poll that it suspended.
 * - A thread does not sleep with a continuation in hand, and the verifier sees to that. So
 *   a poll that a thread took out waits for as long as that thread runs before it calls
 *   or drops the continuation.
 * - The server. The server of the queue is the BPF kthread whose body last found it empty:
 *   its bpf_napi_dequeue() returned NULL. The bind of a NAPI names no server. So a thread
 *   that asks only when a count says that a poll waits is not the server, and an executor
 *   owes one ask that finds nothing before it parks. The end of the thread that a NAPI is
 *   bound to unbinds its NAPIs, see napi_bpf_release_task(): a poll that waits comes back
 *   at once then, with the cause BPF_CORO_QUEUE_CLOSE, also where that thread was never
 *   the server.
 * - The claim. bpf_napi_poll_run() in a thread holds NAPI_STATE_BPF_POLLING for the length
 *   of the driver's poll, as bpf_napi_poll() does. A poll that the driver schedules from
 *   inside and that the kernel marks for the thread is not polled before this thread is
 *   out of the driver, see napi_bpf_poll_owned().
 * - The result. bpf_napi_poll_run() returns the work to the continuation. The thread that
 *   the NAPI is bound to gets it as well: its next bpf_napi_poll() of the NAPI returns the
 *   result of that poll and polls nothing, see napi_bpf_leave_work(). So a thread reads
 *   the work of a poll in one way, whether it ran the poll natively or through the
 *   extension.
 *
 * The thread of a NAPI, natively. A poll can also be pending natively at the BPF kthread
 * that the NAPI is bound to: bpf_napi_poll_at() with BPF_NAPI_THREAD. The thread runs it
 * with bpf_napi_poll(). That kfunc is no edge of the graph. It takes no invocation and
 * resumes no code of a program. A poll that is pending natively has no frame, so the keeper
 * does not have it: NAPI_STATE_SCHED_THREADED marks the NAPI, and the watchdog of
 * net/core/dev.c takes it back, see napi_bpf_watchdog(). bpf_napi_poll() leaves a poll that
 * waits in the queue "thread" where it is, and returns BPF_NAPI_POLL_MORE with no work: the
 * thread looks at the queue again. A poll of a thread that uses its budget enters
 * schedule() with BPF_NAPI_REPOLL, like a poll of softirq. A busy poll of a thread holds
 * the NAPI itself and enters nothing, like busy polling by a socket.
 *
 * What stays as it is on the receive path:
 * - A repoll that stays with softirq stays on the list of the round that polled it, under
 *   that round's budget and time. The entry only says so.
 * - __napi_poll() returns the work of the driver's poll that a continuation called.
 * - The timers of GRO and of interrupt deferral schedule the NAPI like an interrupt, and
 *   pass the entry.
 * - Busy polling by a socket takes the NAPI without a schedule and polls it in the caller.
 *   It does not pass the entry. Nor does a NAPI in the kernel's threaded mode.
 * - Only one extension is attached at a time, to one device.
 *
 * Direct calls. One extension in one place lets the kernel call it directly. The attach
 * patches a static call to the program of schedule() itself. The member of the struct_ops
 * is a trampoline around that program, for a caller that may be anywhere: it enters a read
 * section of RCU, disables migration and notes the program for the helpers that ask what
 * runs. The entry has interrupts or bottom halves off, which covers the first two, and no
 * helper of this program type asks. A frame whose first slot is the resume function that
 * the verifier noted for that program is resumed by bpf_coro_run_bh() instead of
 * bpf_coro_run(), which asks the frame nothing. BPF_NAPI_OPS_F_INDIRECT keeps the calls
 * through the pointers of the extension and of the frame, to compare the two.
 *
 * Unwinding. Where the kernel stops an entry or a continuation, a landing pad in the text
 * of the program ends the invocation with bpf_napi_poll_native(), and the program returns
 * to its caller as from any return. The trampoline is not needed for that.
 */

/**
 * struct bpf_napi_ops - the extension at the step where a NAPI is scheduled
 * @schedule: The kernel owes @napi a poll. This is the entry of the path "napi", at the
 *	node "owed". @reason is BPF_NAPI_SCHEDULE if the NAPI was scheduled: interrupts are
 *	off, and the code runs in hard interrupt context as a rule. It is BPF_NAPI_REPOLL if
 *	softirq or a thread polled the NAPI and the poll used its budget: bottom halves are
 *	off.
 * @ifindex: the device, in the network namespace of whoever attaches
 * @flags: BPF_NAPI_OPS_F_INDIRECT, or 0
 */
struct bpf_napi_ops {
	void (*schedule)(struct napi_struct *napi, u32 reason);
	u32 ifindex;
	u32 flags;
};

static_assert(sizeof_field(struct napi_struct, bpf_poll_frame) > BPF_CORO_FRAME_HDR);

/* The largest frame of a poll */
#define BPF_NAPI_POLL_FRAME	(sizeof_field(struct napi_struct, bpf_poll_frame) - BPF_CORO_FRAME_HDR)

DEFINE_STATIC_KEY_FALSE(napi_ext_key);

static unsigned int napi_ext_no_prog(const void *ctx, const struct bpf_insn *insn)
{
	return 0;
}

/* schedule() of the extension that is attached, and whether the kernel calls it directly */
DEFINE_STATIC_CALL(napi_ext_schedule_call, napi_ext_no_prog);
static DEFINE_STATIC_KEY_FALSE(napi_ext_direct_key);
/* The program of schedule(), and the resume function of the frames that it suspends */
static const struct bpf_prog *napi_ext_prog;
static void *napi_ext_resume;

static DEFINE_MUTEX(napi_ext_mutex);
static const struct bpf_napi_ops __rcu *napi_ext_ops;
static struct net_device *napi_ext_dev;
static netdevice_tracker napi_ext_dev_tracker;
/* The device of the extension on the path of a packet, below */
static struct net_device *rx_ext_dev;
static void rx_ext_detach(void);

/*
 * What the kfuncs of the path need from the kernel code around a program, on this CPU.
 *
 * The verifier checks which kfunc a program may call at which node, and this is no record
 * of that. It has what a kfunc cannot get from its arguments: why the entry was called, and
 * the results that go back to the caller of the program.
 *
 * An entry with BPF_NAPI_SCHEDULE can interrupt the code of another invocation on this
 * CPU. So every entry saves this and puts it back, see napi_ext_enter().
 */
struct napi_ext_cpu {
	/*
	 * The NAPI of the entry that runs here, and the NAPI whose pending poll softirq
	 * resumed here, until something runs the poll. bpf_napi_poll_native() is an end from
	 * every node, and bpf_napi_poll_run() is the end behind two queues. The kfuncs do
	 * not get the node, so they ask these. A NAPI that is neither is at "due" in the
	 * continuation or the destroy function that a thread called.
	 */
	struct napi_struct *owed;
	struct napi_struct *due;
	int work;	/* what the driver's poll did under bpf_napi_poll_run(), -1 for no poll */
	u8 reason;	/* why schedule() was called */
	bool repoll;	/* BPF_NAPI_REPOLL: the poller keeps the NAPI and polls it again */
};

static DEFINE_PER_CPU(struct napi_ext_cpu, napi_ext_cpu);

/*
 * The attachment, never 0. A NAPI with a pending frame has this in bpf_poll_gen, so that
 * the next attachment does not resume a frame of an extension that is gone.
 */
static u32 napi_ext_gen;

/**
 * napi_ext_enter - start an invocation of the path "napi"
 * @napi: the NAPI. The caller owns it: NAPI_STATE_SCHED is set, and it is on no list.
 * @reason: BPF_NAPI_SCHEDULE with interrupts off, or BPF_NAPI_REPOLL with bottom halves
 *	off, behind a poll that used its budget
 *
 * The program ends the invocation or suspends it before it returns. The verifier checked
 * that, so nothing checks it here.
 *
 * Returns 0 if the NAPI has no extension: the kernel places the poll itself. Returns
 * NAPI_EXT_REPOLLS if the poller keeps the NAPI and polls it again, and NAPI_EXT_ENTERED
 * if the poll waits elsewhere.
 */
int napi_ext_enter(struct napi_struct *napi, u32 reason)
{
	struct napi_ext_cpu *cur = this_cpu_ptr(&napi_ext_cpu), saved;
	const struct bpf_napi_ops *ops;
	bool repoll;

	/* Interrupts or bottom halves are off. napi_ext_detach() waits for this read section. */
	ops = rcu_dereference_sched(napi_ext_ops);
	if (unlikely(!ops) || !napi_ext_on(napi))
		return 0;
	saved = *cur;
	*cur = (struct napi_ext_cpu){ .owed = napi, .work = -1, .reason = reason };
	if (static_branch_likely(&napi_ext_direct_key)) {
		/* The context of a struct_ops program is the arguments of its member. */
		u64 args[] = { (unsigned long)napi, reason };

		static_call(napi_ext_schedule_call)(args, napi_ext_prog->insnsi);
	} else {
		ops->schedule(napi, reason);
	}
	repoll = cur->repoll;
	*cur = saved;
	return repoll ? NAPI_EXT_REPOLLS : NAPI_EXT_ENTERED;
}

/**
 * napi_ext_poll - resume the pending poll of a NAPI, in __napi_poll()
 * @napi: the NAPI, scheduled and marked. Bottom halves are off, with a network context.
 *
 * The continuation is at the node "due". It runs the driver's poll with
 * bpf_napi_poll_run(), or hands the poll back. Returns what the driver's poll did, or -1 if
 * nothing called it: the caller does then. A frame of an attachment that is gone is not
 * resumed, which takes the invocation back.
 */
int napi_ext_poll(struct napi_struct *napi)
{
	void *frame = (void *)napi->bpf_poll_frame + BPF_CORO_FRAME_HDR;
	struct napi_ext_cpu *cur = this_cpu_ptr(&napi_ext_cpu);
	u32 gen = napi->bpf_poll_gen;

	/* The caller owns the NAPI, so it takes the mark. */
	napi->bpf_poll_gen = 0;
	if (unlikely(!rcu_dereference_sched(napi_ext_ops) || gen != READ_ONCE(napi_ext_gen)))
		return -1;
	cur->due = napi;
	cur->work = -1;
	/* The attachment holds the program, and napi_ext_detach() waits for this. */
	if (static_branch_likely(&napi_ext_direct_key) &&
	    *(void **)frame == READ_ONCE(napi_ext_resume))
		bpf_coro_run_bh(napi_ext_prog, frame);
	else
		bpf_coro_run(frame);
	cur->due = NULL;
	return cur->work;
}

/*
 * The drop path of the queue "thread": the kernel's own poll, in softirq of this CPU. The
 * caller has taken the poll out of the queue, so it owns NAPI_STATE_SCHED. Nothing marks a
 * frame of this queue, so softirq calls the driver, and the frame is forgotten.
 */
static void napi_ext_hand_back(struct napi_struct *napi)
{
	unsigned long flags;

	local_irq_save(flags);
	napi_schedule_local(napi);
	local_irq_restore(flags);
}

/*
 * The keeper took back a poll that waited in the queue "thread": no thread served it within
 * the lease, the thread that served the queue ended, or an unbind closed the queue. Only the
 * lease is worth a warning: a thread that lives has stopped asking. This is the work of the
 * instance, in a kernel thread, so softirq polls the NAPI before this returns. The keeper
 * calls in a read section of RCU, and nothing here sleeps.
 */
static void napi_ext_thread_drop(struct bpf_coro_instance *inst, struct bpf_coro_link *link,
				 enum bpf_coro_queue_cause cause)
{
	struct napi_struct *napi = container_of(link, struct napi_bpf_thread, link)->napi;

	if (cause == BPF_CORO_QUEUE_LEASE && net_ratelimit())
		netdev_warn(napi->dev, "NAPI %u not served by a BPF thread, back to softirq\n",
			    napi->napi_id);
	napi_bpf_forget_work(napi);
	local_bh_disable();
	napi_ext_hand_back(napi);
	local_bh_enable();
}

/* The queue "thread" for the keeper, see <linux/bpf_coro_queue.h> */
static struct bpf_coro_queue napi_thread_queue = {
	.graph = &napi_graph,
	.queue = NAPI_Q_THREAD,
	.drop = napi_ext_thread_drop,
};

/*
 * A NAPI is about to be bound to a BPF kthread, with the lock of its device. The first bind
 * of a NAPI allocates its queue "thread", see struct napi_bpf_thread. The instance of the
 * queue is empty, and takes no poll before the NAPI is bound: see napi_bpf_thread_takes().
 * Returns 0, or -ENOMEM.
 */
int napi_ext_bind_alloc(struct napi_struct *napi)
{
	struct napi_bpf_thread *t;

	if (napi->bpf_thread)
		return 0;
	t = kzalloc(sizeof(*t), GFP_KERNEL);
	if (!t)
		return -ENOMEM;
	bpf_coro_instance_init(&t->inst, &napi_thread_queue);
	t->napi = napi;
	/* A schedule and a thread may read the pointer now. They find the memory set up. */
	smp_store_release(&napi->bpf_thread, t);
	return 0;
}

/*
 * A NAPI is bound to a BPF kthread, or bound again, with the lock of its device. Its queue
 * "thread" takes polls from here on. A queue that stalled is served again.
 */
void napi_ext_bind(struct napi_struct *napi)
{
	bpf_coro_instance_open(&napi->bpf_thread->inst);
}

/*
 * A NAPI loses its thread, with the lock of its device. The keeper hands a poll that waits
 * to softirq, and this waits for it, and for a continuation that a thread has in hand. That
 * thread does not sleep before it calls or drops the continuation.
 *
 * This is the first step of two, see bpf_coro_instance_shut(). The kfunc that ended the
 * poll of a continuation may still run when this returns: a thread may be in the driver's
 * poll under bpf_napi_poll_run(). Returns true if that can be. The caller then calls
 * napi_ext_unbound(), once for all the NAPIs that it unbinds, and still with the lock.
 */
bool napi_ext_unbind(struct napi_struct *napi)
{
	return bpf_coro_instance_shut(&napi->bpf_thread->inst);
}

/*
 * The second step: wait for the kfuncs that ended polls of the NAPIs that were unbound
 * before this. No thread is in the driver's poll of one of them afterwards.
 */
void napi_ext_unbound(void)
{
	bpf_coro_queue_synchronize(&napi_thread_queue);
}

/*
 * Take back the poll of @napi if it waits in the queue "thread". Returns true if it did:
 * the caller owns NAPI_STATE_SCHED, and the frame is forgotten.
 */
static bool napi_ext_take_back(struct napi_struct *napi)
{
	struct napi_bpf_thread *t = napi->bpf_thread;

	/* With the lock of the device. A NAPI that was never bound has no queue. */
	if (!t || !bpf_coro_instance_pending(&t->inst) || !bpf_coro_queue_take_back(&t->link))
		return false;
	napi_bpf_forget_work(napi);
	return true;
}

/*
 * A program ends the poll of @napi that it took out of the queue "thread". Returns true if
 * the keeper has let go of the poll: the caller goes on with the NAPI.
 *
 * The pointer is not tested. The poll came out of the queue, so the NAPI was bound and has
 * its queue. An unbind waits for the continuation that the program holds, and a NAPI is
 * deleted behind its unbind, so nothing clears the pointer before the keeper lets go here.
 */
static bool napi_ext_thread_done(struct napi_struct *napi)
{
	struct napi_bpf_thread *t = READ_ONCE(napi->bpf_thread);

	return bpf_coro_queue_done(&t->link);
}

/*
 * A NAPI appears, with the lock of its device. It has the extension if the device has it.
 * Its memory may have been a NAPI before, and the old contents say nothing.
 */
void napi_ext_add(struct napi_struct *napi)
{
	napi->bpf_poll_gen = 0;
	if (napi->dev == READ_ONCE(napi_ext_dev))
		set_bit(NAPI_STATE_EXT, &napi->state);
	else
		clear_bit(NAPI_STATE_EXT, &napi->state);
	/* A node with no frames, and with the extension that its device has */
	napi->bpf_held = 0;
	WRITE_ONCE(napi->bpf_rx, napi->dev == READ_ONCE(rx_ext_dev));
}

/*
 * A NAPI goes away, with the lock of its device. It was disabled, which unbinds it first:
 * the unbind closed the queue "thread" and waited for the kfuncs that had a poll of it. No
 * schedule of the NAPI runs after the disable, so no kfunc puts a poll into the queue. The
 * shut here finds nothing, and leaves the timer and the work of the instance idle.
 *
 * bpf_napi_dequeue() and bpf_napi_poll() find the NAPI by its ID in a read section of RCU,
 * and may still look at the queue. So the memory is freed behind a grace period, as the
 * memory of the NAPI is. That grace period is also the wait that the shut may ask for: the
 * queue does not sleep, see bpf_coro_queue_synchronize().
 */
void napi_ext_del(struct napi_struct *napi)
{
	struct napi_bpf_thread *t = napi->bpf_thread;

	if (!t)
		return;
	WRITE_ONCE(napi->bpf_thread, NULL);
	bpf_coro_instance_shut(&t->inst);
	kfree_rcu(t, rcu);
}

/* Where napi_ext_place() puts a poll */
enum {
	NAPI_EXT_AT_SOFTIRQ,
	NAPI_EXT_AT_THREAD,
	NAPI_EXT_AT_NATIVE,	/* the kernel's choice */
};

/*
 * Put the poll that the kernel owes @napi where it waits. The queue "softirq", the queues
 * that bpf_napi_poll_at() names and the kernel's own choice all go through this function,
 * so a poll is placed in one way.
 *
 * For BPF_NAPI_SCHEDULE, interrupts are off and the NAPI is on no list. For BPF_NAPI_REPOLL,
 * softirq or a thread has polled the NAPI and has it still. A NAPI that stays with its
 * poller is not moved: the poller polls it again.
 */
static void napi_ext_place(struct napi_ext_cpu *cur, struct napi_struct *napi, u32 where)
{
	unsigned long flags;
	bool thread;

	if (cur->reason == BPF_NAPI_SCHEDULE) {
		if (where == NAPI_EXT_AT_NATIVE)
			napi_schedule_native(napi);
		/* Softirq also where the NAPI has no thread, or the kernel keeps it from the thread. */
		else if (where != NAPI_EXT_AT_THREAD || !napi_bpf_schedule(napi))
			napi_schedule_local(napi);
		return;
	}

	thread = this_cpu_read(softnet_data.in_napi_threaded_poll);
	if (where == NAPI_EXT_AT_NATIVE ||
	    where == (thread ? NAPI_EXT_AT_THREAD : NAPI_EXT_AT_SOFTIRQ)) {
		cur->repoll = true;
		return;
	}
	local_irq_save(flags);
	if (thread) {
		/* The thread lets the NAPI go, as a poll that completes it does. */
		clear_bit(NAPI_STATE_SCHED_THREADED, &napi->state);
		napi_schedule_local(napi);
	} else if (!napi_bpf_schedule(napi)) {
		cur->repoll = true;
	}
	local_irq_restore(flags);
}

/*
 * The continuation of a poll that a program took out of the queue "thread". It has no
 * content: the pointer is the frame, in the NAPI.
 */
struct bpf_napi_cont {
};

__bpf_kfunc_start_defs();

/**
 * bpf_coro_frame_alloc_napi - the coroutine frame of a poll, in its NAPI
 * @size__k: the size of the frame, which the verifier checked against BPF_NAPI_POLL_FRAME
 * @napi__coro_host: the invocation, at the node "owed"
 * @aux: the program
 *
 * The frame is there for as long as the program has the NAPI, and nothing frees it.
 * Returns the frame. Returns NULL for a program whose last reference is gone. A NAPI lends
 * its frame once to an entry: the verifier refuses a second call for the same NAPI.
 */
__bpf_kfunc void *bpf_coro_frame_alloc_napi(u64 size__k, struct napi_struct *napi__coro_host,
					    struct bpf_prog_aux *aux)
{
	return bpf_coro_frame_in(napi__coro_host->bpf_poll_frame, aux);
}

/**
 * bpf_napi_enqueue_softirq - suspend the poll of a NAPI into the queue "softirq"
 * @frame__coro_defer: the frame of the poll, from bpf_coro_frame_alloc_napi(), with the
 *	invocation in one of its slots
 *
 * The edge from "owed" to "due". The kernel keeps the frame in the NAPI. Softirq on this
 * CPU resumes the continuation where it polls the NAPI next. A repoll of softirq stays in
 * the round that polled it. The kfunc never resumes the frame itself.
 */
__bpf_kfunc void bpf_napi_enqueue_softirq(void *frame__coro_defer)
{
	struct napi_struct *napi = bpf_coro_frame_host(frame__coro_defer, struct napi_struct,
						       bpf_poll_frame);

	/* Mark the NAPI before another CPU can find it. */
	napi->bpf_poll_gen = READ_ONCE(napi_ext_gen);
	napi_ext_place(this_cpu_ptr(&napi_ext_cpu), napi, NAPI_EXT_AT_SOFTIRQ);
}

/**
 * bpf_napi_enqueue_thread - suspend the poll of a NAPI for a thread, if one takes it
 * @frame__coro_offer: the frame of the poll, from bpf_coro_frame_alloc_napi(), with the
 *	invocation in one of its slots and a destroy function in the second slot
 *
 * The edge from "owed" to "due". Returns true if the poll waits for a thread: the kernel
 * keeps the frame in the NAPI and wakes the thread that the NAPI is bound to. A thread takes
 * the poll out with bpf_napi_dequeue() and calls the continuation, or the kernel takes the
 * poll back and softirq polls natively.
 *
 * Returns false if no thread takes the poll: the NAPI is bound to none, the kernel has taken
 * the scheduling from the thread, the NAPI is scheduled from inside its poll function, the
 * queue is stalled because no thread served it in time, or the program is going away. The
 * program goes on with the NAPI and the frame.
 *
 * A program that holds the continuation can call the destroy function in its place. That
 * function finds the invocation at "due", as the continuation does, and ends it with
 * bpf_napi_poll_run() or bpf_napi_poll_native(). The kernel never calls it: the frame is in
 * the NAPI, and the kernel takes a poll back without the program.
 */
__bpf_kfunc bool bpf_napi_enqueue_thread(void *frame__coro_offer)
{
	struct napi_struct *napi = bpf_coro_frame_host(frame__coro_offer, struct napi_struct,
						       bpf_poll_frame);
	struct napi_ext_cpu *cur = this_cpu_ptr(&napi_ext_cpu);
	struct napi_bpf_thread *t;
	bool marked;

	if (!napi_bpf_thread_takes(napi))
		return false;
	/*
	 * The pointer is not tested. The NAPI is bound. Its first bind stored the pointer and
	 * then, behind a full barrier, the bits that napi_bpf_thread_takes() tests. smp_rmb()
	 * orders the two loads here in the same way. Only the deletion of the NAPI clears the
	 * pointer, and no NAPI is deleted while the caller owns its poll.
	 */
	smp_rmb();
	t = READ_ONCE(napi->bpf_thread);
	/*
	 * A thread that polled the NAPI natively has it marked as its own until its poll is
	 * over. The poll that waits in the queue has no mark, and the mark goes first: a
	 * thread may take the poll out at once.
	 */
	marked = cur->reason == BPF_NAPI_REPOLL &&
		 test_and_clear_bit(NAPI_STATE_SCHED_THREADED, &napi->state);
	if (bpf_coro_queue_enqueue_hosted(&t->inst, &t->link, frame__coro_offer, 0,
					  bpf_coro_frame_prog(frame__coro_offer))) {
		if (marked)
			set_bit(NAPI_STATE_SCHED_THREADED, &napi->state);
		return false;
	}
	/*
	 * A bind stores the thread and then looks at the queue under its lock, where the poll
	 * is by now. So this wakes the new thread or the bind does, with no barrier here.
	 */
	napi_bpf_wake(napi);
	return true;
}

/**
 * bpf_napi_dequeue - take the pending poll of a NAPI out of its queue "thread"
 * @napi_id: the ID of the NAPI
 * @aux: the program
 *
 * For the body of a BPF kthread, and for every syscall program, with bottom halves off.
 * Returns the continuation of the poll if one waits and the program may resume it: the
 * program was bound to the program of the frame when it was loaded. The caller calls the
 * continuation or drops it with bpf_napi_drop(), and does not sleep before that. Returns
 * NULL if no such poll waits. A call ends a stall of the queue: it takes polls again. A call
 * that returns NULL in the body of a BPF kthread makes that thread the server of the queue,
 * see "The server" above.
 */
__bpf_kfunc struct bpf_napi_cont *bpf_napi_dequeue(u32 napi_id, struct bpf_prog_aux *aux)
{
	struct bpf_coro_link *link = NULL;
	struct napi_bpf_thread *t;
	struct napi_struct *napi;

	rcu_read_lock();
	napi = napi_by_id(napi_id);
	/* A NAPI that was never bound has no queue. */
	t = napi ? READ_ONCE(napi->bpf_thread) : NULL;
	if (t)
		link = bpf_coro_queue_dequeue(&t->inst, aux);
	rcu_read_unlock();
	/*
	 * The handle is the frame, in the NAPI. The queue is open while the NAPI is bound, and
	 * an unbind waits for the handle. A NAPI is unbound before it is disabled or deleted.
	 */
	return link ? link->frame : NULL;
}

/**
 * bpf_napi_drop - drop the continuation of a poll: softirq polls natively
 * @cont: the continuation, from bpf_napi_dequeue()
 *
 * The drop path of the queue "thread". The frame is in its NAPI and holds nothing else, so
 * the kernel ends the invocation here, with no code of the program. The kfunc asks for no
 * context: a landing pad calls it behind the region that the program was in. Softirq is
 * raised on this CPU, and ksoftirqd runs it for a caller that has bottom halves on.
 */
__bpf_kfunc void bpf_napi_drop(struct bpf_napi_cont *cont)
{
	struct napi_struct *napi = bpf_coro_frame_host(cont, struct napi_struct, bpf_poll_frame);

	/*
	 * The caller may be in no read section of RCU, and an unbind waits for the kfuncs that
	 * end an invocation by such a section, see bpf_coro_queue_synchronize().
	 */
	guard(rcu)();
	if (napi_ext_thread_done(napi)) {
		napi_bpf_leave_work(napi, -1);
		napi_ext_hand_back(napi);
	}
}

/**
 * bpf_napi_poll_at - end the invocation: the kernel polls the NAPI natively at a queue
 * @napi: the invocation, at the node "owed"
 * @where: BPF_NAPI_SOFTIRQ, or BPF_NAPI_THREAD
 *
 * For a program that has nothing to do where the NAPI is polled. It needs no frame and no
 * continuation. The poll waits for softirq on this CPU, or for the thread that the NAPI is
 * bound to. Whoever gets to it calls the driver as the kernel does. BPF_NAPI_THREAD is
 * softirq for a NAPI that is bound to no thread, and where the kernel keeps the NAPI from
 * its thread, see napi_bpf_schedule().
 */
__bpf_kfunc void bpf_napi_poll_at(struct napi_struct *napi, u32 where)
{
	napi_ext_place(this_cpu_ptr(&napi_ext_cpu), napi,
		       where == BPF_NAPI_THREAD ? NAPI_EXT_AT_THREAD : NAPI_EXT_AT_SOFTIRQ);
}

/**
 * bpf_napi_poll_native - end the invocation: the kernel does the rest
 * @napi: the invocation, at any node
 *
 * At "owed" the kernel chooses the queue: ____napi_schedule(), or for a repoll the poller
 * that has the NAPI. At "due" the kernel calls the driver's poll in place of the program:
 * softirq does where it resumed the poll, and a poll that a thread took out goes to softirq
 * by the drop path of the queue "thread". The landing pads of the path call this.
 */
__bpf_kfunc void bpf_napi_poll_native(struct napi_struct *napi)
{
	struct napi_ext_cpu *cur = this_cpu_ptr(&napi_ext_cpu);

	/* At "due": __napi_poll() resumed the poll and calls the driver. */
	if (cur->due == napi)
		return;
	if (cur->owed == napi) {
		napi_ext_place(cur, napi, NAPI_EXT_AT_NATIVE);
		return;
	}
	/* At "due": a thread took the poll out of the queue "thread". */
	if (napi_ext_thread_done(napi)) {
		napi_bpf_leave_work(napi, -1);
		napi_ext_hand_back(napi);
	}
}

/**
 * bpf_napi_poll_run - call the driver's poll of a NAPI, once, with its budget
 * @napi: the invocation, at the node "due"
 *
 * This ends the invocation before the driver is entered, so the program has no NAPI and no
 * frame afterwards. The kfunc does no lookup and does not sleep.
 *
 * Where softirq resumed the poll, the program runs in __napi_poll(), which gets the work as
 * well. Where a thread took the poll out of the queue "thread", this is one round of
 * service of the NAPI by that thread, see napi_bpf_poll_owned(): the network context and
 * the work of softirq around the driver's poll. The next poll of a NAPI that used its
 * budget is placed before this returns. The thread that the NAPI is bound to gets the work
 * once more, from its next bpf_napi_poll() of the NAPI.
 *
 * Returns the work that the driver's poll did.
 */
__bpf_kfunc int bpf_napi_poll_run(struct napi_struct *napi)
{
	struct napi_ext_cpu *cur = this_cpu_ptr(&napi_ext_cpu);
	int work;

	if (cur->due != napi) {
		/*
		 * A thread took the poll out of the queue "thread". The invocation leaves its
		 * hands before the driver is entered. An unbind waits for this kfunc all the
		 * same, see napi_ext_unbind().
		 */
		if (!napi_ext_thread_done(napi))
			return 0;
		napi_bpf_claim_owned(napi);
		return napi_bpf_poll_owned(napi);
	}
	cur->due = NULL;
	work = napi->poll(napi, napi->weight);
	trace_napi_poll(napi, work, napi->weight);
	xdp_do_check_flushed(napi);
	/* The same CPU. An entry that interrupted the driver's poll has put @cur back. */
	cur->work = work;
	return work;
}

__bpf_kfunc_end_defs();

static int bpf_napi_ops__schedule(struct napi_struct *napi__ref, u32 reason)
{
	return 0;
}

static struct bpf_napi_ops __bpf_napi_ops_stubs = {
	.schedule = (void *)bpf_napi_ops__schedule,
};

/*
 * The kfuncs of the path "napi" that take the invocation. The graph says which of them a
 * program may call, and at which node. An entry is a struct_ops program. A continuation of
 * the queue "softirq" is verified as code of an XDP program, see __coro_defer in
 * kernel/bpf/verifier.c, and one of the queue "thread" as code of a syscall program. So the
 * set is registered for the three types, with no filter.
 */
BTF_KFUNCS_START(napi_ext_kfunc_ids)
BTF_ID_FLAGS(func, bpf_coro_frame_alloc_napi, KF_ACQUIRE | KF_RET_NULL | KF_IMPLICIT_ARGS)
BTF_ID_FLAGS(func, bpf_napi_enqueue_softirq, KF_CORO_ENQ)
BTF_ID_FLAGS(func, bpf_napi_enqueue_thread, KF_CORO_ENQ)
BTF_ID_FLAGS(func, bpf_napi_poll_at, KF_RELEASE)
BTF_ID_FLAGS(func, bpf_napi_poll_native, KF_RELEASE)
BTF_ID_FLAGS(func, bpf_napi_poll_run, KF_RELEASE)
BTF_KFUNCS_END(napi_ext_kfunc_ids)

BTF_ID_LIST_SINGLE(napi_ext_alloc_id, func, bpf_coro_frame_alloc_napi)

static const struct btf_kfunc_id_set napi_ext_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &napi_ext_kfunc_ids,
};

/*
 * The kfuncs that serve the queue "thread", for syscall programs: the body of a BPF kthread
 * is code of the syscall program that created the thread.
 */
BTF_KFUNCS_START(napi_ext_thread_kfunc_ids)
BTF_ID_FLAGS(func, bpf_napi_dequeue, KF_CORO_DEQ | KF_ACQUIRE | KF_RET_NULL | KF_IMPLICIT_ARGS)
BTF_ID_FLAGS(func, bpf_napi_drop, KF_RELEASE)
BTF_KFUNCS_END(napi_ext_thread_kfunc_ids)

static const struct btf_kfunc_id_set napi_ext_thread_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &napi_ext_thread_kfunc_ids,
};

static const struct bpf_verifier_ops bpf_napi_verifier_ops = {
	.get_func_proto = bpf_base_func_proto,
	.is_valid_access = bpf_tracing_btf_ctx_access,
};

static int bpf_napi_ops_init(struct btf *btf)
{
	return 0;
}

static int bpf_napi_ops_init_member(const struct btf_type *t, const struct btf_member *member,
				    void *kdata, const void *udata)
{
	const struct bpf_napi_ops *uops = udata;
	struct bpf_napi_ops *ops = kdata;

	switch (__btf_member_bit_offset(t, member) / 8) {
	case offsetof(struct bpf_napi_ops, ifindex):
		ops->ifindex = uops->ifindex;
		return 1;
	case offsetof(struct bpf_napi_ops, flags):
		if (uops->flags & ~BPF_NAPI_OPS_F_INDIRECT)
			return -EINVAL;
		ops->flags = uops->flags;
		return 1;
	}
	return 0;
}

static int bpf_napi_ops_validate(void *kdata)
{
	struct bpf_napi_ops *ops = kdata;

	return ops->schedule && ops->ifindex ? 0 : -EINVAL;
}

/* The kernel calls schedule() through the pointer of the extension again. */
static void napi_ext_direct_off(void)
{
	if (!static_key_enabled(&napi_ext_direct_key))
		return;
	static_branch_disable(&napi_ext_direct_key);
	static_call_update(napi_ext_schedule_call, napi_ext_no_prog);
	WRITE_ONCE(napi_ext_resume, NULL);
}

/* Take the extension off its device. With napi_ext_mutex. */
static void napi_ext_detach(void)
{
	struct net_device *dev = napi_ext_dev;
	struct napi_struct *napi;

	if (!dev)
		return;
	netdev_lock(dev);
	WRITE_ONCE(napi_ext_dev, NULL);
	list_for_each_entry(napi, &dev->napi_list, dev_list)
		clear_bit(NAPI_STATE_EXT, &napi->state);
	netdev_unlock(dev);
	rcu_assign_pointer(napi_ext_ops, NULL);
	/*
	 * No entry runs any more, and none begins, and softirq resumes no continuation. The
	 * kernel takes the pending invocations back where they wait. A mark that is left for
	 * softirq names this attachment, which is gone, and napi_ext_poll() calls the driver
	 * for it.
	 */
	synchronize_rcu();
	/*
	 * A poll that waits in the queue "thread" goes to softirq. A continuation that a
	 * thread has taken out runs to its end: the program of that thread keeps the code.
	 */
	netdev_lock(dev);
	list_for_each_entry(napi, &dev->napi_list, dev_list) {
		if (napi_ext_take_back(napi)) {
			local_bh_disable();
			napi_ext_hand_back(napi);
			local_bh_enable();
		}
	}
	netdev_unlock(dev);
	napi_ext_direct_off();
	static_branch_dec(&napi_ext_key);
	static_branch_dec(&napi_poll_hook_key);
	netdev_put(dev, &napi_ext_dev_tracker);
}

/* The program of the first member of a struct_ops */
static int napi_ext_first_prog(struct bpf_prog *prog, void *data)
{
	*(const struct bpf_prog **)data = prog;
	return 1;
}

static int bpf_napi_ops_reg(void *kdata, struct bpf_link *link)
{
	struct bpf_napi_ops *ops = kdata;
	struct napi_struct *napi;
	struct net_device *dev;
	int err = 0;

	mutex_lock(&napi_ext_mutex);
	if (rcu_access_pointer(napi_ext_ops)) {
		err = -EBUSY;
		goto out;
	}
	dev = netdev_get_by_index(current->nsproxy->net_ns, ops->ifindex, &napi_ext_dev_tracker,
				  GFP_KERNEL);
	if (!dev) {
		err = -ENODEV;
		goto out;
	}
	if (!(ops->flags & BPF_NAPI_OPS_F_INDIRECT)) {
		/* Before a NAPI can enter. */
		bpf_struct_ops_for_each_prog(kdata, napi_ext_first_prog, &napi_ext_prog);
		WRITE_ONCE(napi_ext_resume, bpf_coro_defer_resume(napi_ext_prog));
		static_call_update(napi_ext_schedule_call, napi_ext_prog->bpf_func);
		static_branch_enable(&napi_ext_direct_key);
	}
	/* Another attachment than any before it, and never 0. */
	WRITE_ONCE(napi_ext_gen, napi_ext_gen + 1 ?: 1);
	static_branch_inc(&napi_ext_key);
	static_branch_inc(&napi_poll_hook_key);
	rcu_assign_pointer(napi_ext_ops, ops);
	netdev_lock(dev);
	if (dev->reg_state != NETREG_REGISTERED) {
		err = -ENODEV;
	} else {
		WRITE_ONCE(napi_ext_dev, dev);
		list_for_each_entry(napi, &dev->napi_list, dev_list)
			if (!test_bit(NAPI_STATE_PERCPU, &napi->state))
				set_bit(NAPI_STATE_EXT, &napi->state);
	}
	netdev_unlock(dev);
	if (err) {
		rcu_assign_pointer(napi_ext_ops, NULL);
		synchronize_rcu();
		napi_ext_direct_off();
		static_branch_dec(&napi_ext_key);
		static_branch_dec(&napi_poll_hook_key);
		netdev_put(dev, &napi_ext_dev_tracker);
	}
out:
	mutex_unlock(&napi_ext_mutex);
	return err;
}

static void bpf_napi_ops_unreg(void *kdata, struct bpf_link *link)
{
	mutex_lock(&napi_ext_mutex);
	if (rcu_access_pointer(napi_ext_ops) == kdata) {
		napi_ext_detach();
		rcu_assign_pointer(napi_ext_ops, NULL);
	}
	mutex_unlock(&napi_ext_mutex);
}

/* The device goes away with an extension on it. The extension stays registered, on nothing. */
static int napi_ext_netdev_event(struct notifier_block *nb, unsigned long event, void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);

	if (event != NETDEV_UNREGISTER ||
	    (dev != READ_ONCE(napi_ext_dev) && dev != READ_ONCE(rx_ext_dev)))
		return NOTIFY_DONE;
	mutex_lock(&napi_ext_mutex);
	if (dev == napi_ext_dev)
		napi_ext_detach();
	if (dev == rx_ext_dev)
		rx_ext_detach();
	mutex_unlock(&napi_ext_mutex);
	return NOTIFY_DONE;
}

static struct notifier_block napi_ext_netdev_notifier = {
	.notifier_call = napi_ext_netdev_event,
};

static struct bpf_struct_ops bpf_bpf_napi_ops = {
	.verifier_ops = &bpf_napi_verifier_ops,
	.reg = bpf_napi_ops_reg,
	.unreg = bpf_napi_ops_unreg,
	.validate = bpf_napi_ops_validate,
	.init_member = bpf_napi_ops_init_member,
	.init = bpf_napi_ops_init,
	.name = "bpf_napi_ops",
	.cfi_stubs = &__bpf_napi_ops_stubs,
	.owner = THIS_MODULE,
};

/* The graph comes first: no program must get a NAPI before the verifier knows the graph. */
static int __init napi_ext_init(void)
{
	int ret;

	ret = bpf_computation_graph_register(&napi_graph);
	ret = ret ?: bpf_coro_queue_init(&napi_thread_queue);
	ret = ret ?: register_btf_kfunc_id_set(BPF_PROG_TYPE_STRUCT_OPS, &napi_ext_kfunc_set);
	ret = ret ?: register_btf_kfunc_id_set(BPF_PROG_TYPE_XDP, &napi_ext_kfunc_set);
	ret = ret ?: register_btf_kfunc_id_set(BPF_PROG_TYPE_SYSCALL, &napi_ext_kfunc_set);
	ret = ret ?: register_btf_kfunc_id_set(BPF_PROG_TYPE_SYSCALL, &napi_ext_thread_kfunc_set);
	ret = ret ?: bpf_coro_register_host(napi_ext_alloc_id[0], BPF_NAPI_POLL_FRAME);
	ret = ret ?: register_netdevice_notifier(&napi_ext_netdev_notifier);
	return ret ?: register_bpf_struct_ops(&bpf_bpf_napi_ops, bpf_napi_ops);
}
late_initcall(napi_ext_init);

/*
 * The path of a packet as a path that programs steer: the computation graph "rx".
 *
 * A driver hands a packet to napi_gro_receive(). The kernel's path from there is in
 * gro_receive_skb(). GRO merges the packet into one of its flow, holds it for the next
 * one, or has no use for it. Then the packet, alone or with what was merged into it, goes
 * onto the batch of its NAPI, which the kernel delivers as a list. An extension steers the
 * packets of one device along that path: gro_receive_skb() calls arrive() where it called
 * dev_gro_receive(). GRO, the batch and the delivery stay the kernel's.
 *
 * net/core/napi_graph.h has the graph, and says what a program may do at each node. An
 * invocation is one packet. A program that has work to do behind GRO is a coroutine:
 *
 *	frame = bpf_coro_frame_alloc_skb(size, skb);	the frame is in the head of the packet
 *	bpf_rx_gro(frame);				the packet waits in the queue "gro"
 *	...						GRO flushes it, or has no use for it
 *	bpf_rx_deliver(skb);				the packet goes onto the batch
 *
 * The kfuncs that end or suspend an invocation only record what the program decided. The
 * kernel acts on it once the program has returned: rx_ext_arrive() runs GRO, and the code
 * that resumed a continuation delivers. GRO flushes a held packet to make room, or because
 * the packet that arrives ends the run of its flow, and the flush resumes the continuation
 * of the held packet. That happens behind the return, so the kernel resumes no frame
 * inside a kfunc that a program called.
 *
 * The frame. The packet is the host of the frame, see "Hosts" in kernel/bpf/coro.c. It lends
 * the first NET_SKB_PAD bytes of its head. Every driver leaves that headroom below a
 * packet, and nothing on the receive path writes it. The frame is bare: it has no header,
 * and only the code in this file resumes it. A head that is shared with a clone, or that
 * has its link layer header or metadata within those bytes, lends nothing.
 * bpf_coro_frame_alloc_skb() returns NULL then, and the program ends the invocation with
 * bpf_rx_native() or bpf_rx_deliver(). No other memory stands in.
 *
 * The queue "gro". bpf_rx_gro() suspends the packet for GRO, which the kernel runs behind
 * the return of arrive():
 * - GRO merges the packet into one that it holds. The packet is gone as a unit, and its
 *   frame with it. This is the fold of the queue.
 * - GRO holds the packet. The frame stays suspended in the head. gro_complete() resumes
 *   the continuation at "complete" where it called gro_normal_one(), in whichever flush
 *   that is.
 * - GRO has no use for the packet. The kernel resumes the continuation at "complete" at
 *   once.
 * So the null extension, bpf_rx_gro() and then bpf_rx_deliver(), is the kernel's path: the
 * same calls in the same order on the same packets. The driver builds the skb as before, no
 * XDP program is involved, and the checksum, the hash and what the hardware merged stay as
 * they were.
 *
 * The state of a packet. Where GRO merges a packet into a held one, two invocations become
 * one. What an extension keeps for each packet across the hold must be combined then, and
 * the frame is no place for it: a suspended frame is verified from what it was when it was
 * suspended, and only its own continuation may write it. So a packet with a frame has a
 * word of state beside the frame, in the same headroom. It is zero at first, and the
 * program sets and reads it with bpf_rx_set_state() and bpf_rx_state(). Where GRO has
 * merged a packet into a held one with a frame, merge() gets the two words and returns the
 * word of the packet that stays. A packet that arrives with no frame has the word 0.
 * Without a merge(), the word of the packet that stays does not change.
 *
 * The queue "backlog". bpf_rx_backlog() is the step that RPS is in the kernel. The packet
 * goes onto the backlog of the CPU that the program names, with its frame suspended in its
 * head, and process_backlog() resumes the continuation there at "steered". A backlog that
 * is full takes nothing. The kernel drops a packet then. Here the kfunc returns false, and
 * the program goes on with the packet. The kfunc answers at once, so it is the one kfunc
 * of the path that acts inside the program: it adds the packet to the queue. A packet that
 * waits in a backlog says so in its control block, which is the queue's while it waits.
 *
 * Keeping the program, and taking a packet back:
 * - The frame in a packet is a frame of the program that is attached, and the attachment
 *   holds the program. A detach waits for the code that runs.
 * - The frame holds nothing but its packet. So the kernel ends a pending invocation
 *   without the program wherever it takes the packet: a NAPI that is deleted frees the
 *   packets that its node holds, and a packet whose protocol fails to complete it is freed.
 * - A detach leaves the suspended frames behind, and the kernel completes each packet
 *   natively: at its flush, or where it comes off its backlog. Frames are told apart by
 *   attachment, not by program, see rx_ext_hold(). So the next attachment does not resume a
 *   frame of the last one. A device that goes away has its packets flushed from the
 *   backlogs as before.
 * - Where the kernel stops an entry or a continuation, a landing pad of the program ends
 *   the invocation with bpf_rx_native().
 * - Only one extension is attached at a time, to one device. It is another extension than
 *   that of the path "napi", and each can be attached without the other.
 *
 * Packets that a driver hands to napi_gro_frags() do not pass, nor do those of a GRO node
 * that belongs to no NAPI. They take the kernel's path.
 */

/**
 * struct bpf_rx_ops - the extension on the path of a packet
 * @arrive: A driver handed @skb to napi_gro_receive(), in the poll of a NAPI of the device,
 *	with bottom halves off. This is the entry of the path "rx", at the node "arrived".
 * @merge: Optional. GRO has merged a packet into one that it holds with a frame of this
 *	extension. @from is the state of the packet that is over, and @into that of the
 *	packet that stays. The return value is the state of that packet from then on. The
 *	member gets no invocation, so it calls no kfunc of the path.
 * @complete: The entry of the path at the node "complete", for an extension that has nothing
 *	to do before GRO. GRO is the kernel's then, and the kernel hands a packet to GRO with
 *	no call of the extension. @skb is behind GRO, in the poll of a NAPI of the device, with
 *	bottom halves off: GRO had no use for it, or flushes it with the segments that were
 *	merged into it. A segment that GRO merges into a packet that it holds is over as a
 *	unit, and starts no invocation. An extension has arrive() or complete(), and not both.
 *	merge() combines the state that frames carry through GRO, so it goes with arrive().
 * @ifindex: the device, in the network namespace of whoever attaches
 * @flags: 0
 */
struct bpf_rx_ops {
	void (*arrive)(struct sk_buff *skb);
	u64 (*merge)(u64 into, u64 from);
	void (*complete)(struct sk_buff *skb);
	u32 ifindex;
	u32 flags;
};

/*
 * The head of a packet lends the headroom that every driver leaves below a packet. It holds
 * a frame, and behind the frame the word of state that merge() combines.
 */
#define BPF_RX_ROOM	round_down(NET_SKB_PAD, sizeof(u64))
#define BPF_RX_FRAME	(BPF_RX_ROOM - sizeof(u64))

/* The capacity that the graph states for the queue "gro" is that of a node. */
static_assert(RX_GRO_CAP == GRO_HASH_BUCKETS * MAX_GRO_SKBS);

DEFINE_STATIC_KEY_FALSE(rx_ext_key);
/* The attachment, never 0, see rx_ext_hold() */
u32 rx_ext_gen;

static u64 rx_ext_no_merge(u64 into, u64 from)
{
	return into;
}

/* merge() of the extension that is attached, if it has one */
DEFINE_STATIC_KEY_FALSE(rx_ext_merge_key);
DEFINE_STATIC_CALL(rx_ext_merge_call, rx_ext_no_merge);

static unsigned int rx_ext_no_arrive(const void *ctx, const struct bpf_insn *insn)
{
	return 0;
}

/*
 * arrive() of the extension that is attached: the program itself, not the trampoline of
 * the struct_ops member. A trampoline serves a caller that may be anywhere: it enters a
 * read section of RCU, disables migration and notes the program for the helpers that ask
 * what runs. gro_receive_skb() is in the poll of a NAPI, with bottom halves off, which
 * covers the first two, and no helper of this program type asks. For each packet that is
 * half of what the extension costs. The run statistics of the program do not count these
 * calls.
 */
DEFINE_STATIC_CALL(rx_ext_arrive_call, rx_ext_no_arrive);
/* The program of arrive() and of its continuations */
static const struct bpf_prog *rx_ext_prog;
/*
 * The entry of the extension that is attached is complete(). rx_ext_arrive_call and
 * rx_ext_prog are that program then, and the kernel calls it behind GRO.
 */
static DEFINE_STATIC_KEY_FALSE(rx_ext_complete_key);
static const struct bpf_rx_ops __rcu *rx_ext_ops;
static netdevice_tracker rx_ext_dev_tracker;

/* What a program decided for its packet. The kernel acts on it behind the return. */
enum {
	RX_EXT_NATIVE,		/* bpf_rx_native(): the kernel's own remainder of the path */
	RX_EXT_DELIVER,		/* bpf_rx_deliver(): to the stack, past GRO */
	RX_EXT_GRO,		/* bpf_rx_gro(): the packet waits in the queue "gro" */
	RX_EXT_STEERED,		/* bpf_rx_backlog(): a backlog has the packet */
};

/*
 * What the kfuncs of the path need from the kernel code around a program, on this CPU.
 *
 * The verifier checks which kfunc a program may call at which node, and this is no record
 * of that. It has what a kfunc cannot get from its arguments, and the verdict that goes
 * back to the caller of the program.
 *
 * A CPU runs the program of one packet at a time, with bottom halves off. Its caller reads
 * the verdict before it does anything that can resume another packet, so nothing is saved
 * here.
 */
struct rx_ext_cpu {
	/* The packet of the program that runs. bpf_rx_backlog() gets a frame, not the packet. */
	struct sk_buff *skb;
	u8 verdict;
	bool framed;	/* the head of the packet lent a frame, and has the word of state */
	/* For rx_ext_merge(): the packet that rx_ext_arrive() hands to GRO, and the node */
	bool from_framed;
	struct sk_buff *from;
	struct gro_node *gro;
};

static DEFINE_PER_CPU(struct rx_ext_cpu, rx_ext_cpu);

/*
 * gro_skb_finish() said again. That function has one caller, gro_receive_skb(), and is
 * compiled into it, which a second caller would undo.
 */
static __always_inline gro_result_t rx_ext_gro_finish(struct gro_node *gro, struct sk_buff *skb,
						      gro_result_t ret)
{
	switch (ret) {
	case GRO_NORMAL:
		gro_normal_one(gro, skb, 1);
		break;

	case GRO_MERGED_FREE:
		if (NAPI_GRO_CB(skb)->free == NAPI_GRO_FREE_STOLEN_HEAD)
			napi_skb_free_stolen_head(skb);
		else if (skb->fclone != SKB_FCLONE_UNAVAILABLE)
			__kfree_skb(skb);
		else
			__napi_kfree_skb(skb, SKB_CONSUMED);
		break;

	case GRO_HELD:
	case GRO_MERGED:
	case GRO_CONSUMED:
		break;
	}

	return ret;
}

/* The kernel's own path for a packet from where gro_receive_skb() asks the extension */
static noinline gro_result_t rx_ext_none(struct gro_node *gro, struct sk_buff *skb)
{
	return rx_ext_gro_finish(gro, skb, rx_ext_gro_receive(gro, skb));
}

/*
 * @skb is held in @gro with a frame of the extension suspended in its head, or for an
 * extension that enters at "complete": the mark is of the attachment, which has one entry.
 * The packets that the node holds are marked one by one. A mark is valid only while the node knows the
 * attachment. Frames of an extension that was here before are nothing to this one, and
 * neither is the mark of a packet that was held with no extension attached. So the first
 * frame of an attachment in a node clears the marks that it finds there.
 */
static void rx_ext_hold(struct gro_node *gro, struct sk_buff *skb)
{
	struct napi_struct *napi = gro_napi(gro);
	u32 gen = READ_ONCE(rx_ext_gen);
	struct sk_buff *p;
	u32 i;

	if (unlikely(napi->bpf_held != gen)) {
		for (i = 0; i < GRO_HASH_BUCKETS; i++)
			list_for_each_entry(p, &gro->hash[i].list, list)
				NAPI_GRO_CB(p)->bpf_frame = 0;
		napi->bpf_held = gen;
	}
	NAPI_GRO_CB(skb)->bpf_frame = 1;
}

/* The word of state of a packet whose head lent a frame */
static u64 *rx_ext_state(const struct sk_buff *skb)
{
	return (u64 *)(skb->head + BPF_RX_FRAME);
}

/*
 * Resume the continuation of @skb, whose frame is suspended in its head. Returns what the
 * program decided, and the caller acts on it.
 */
static __always_inline u8 rx_ext_run(struct sk_buff *skb)
{
	struct rx_ext_cpu *cur = this_cpu_ptr(&rx_ext_cpu);

	cur->skb = skb;
	cur->verdict = RX_EXT_NATIVE;
	cur->framed = true;
	/* The attachment holds the program, and rx_ext_detach() waits for this. */
	bpf_coro_run_bh(rx_ext_prog, skb->head);
	return cur->verdict;
}

/*
 * @skb is behind GRO, with @segs segments: its continuation goes on at "complete". The
 * packet then goes onto the batch of its NAPI, unless the program steered it to a backlog.
 */
static __always_inline void rx_ext_complete(struct gro_node *gro, struct sk_buff *skb, int segs)
{
	if (rx_ext_run(skb) != RX_EXT_STEERED)
		gro_normal_one(gro, skb, segs);
}

/*
 * Start the invocation of @skb at "complete", with @segs segments, for an extension whose
 * entry is complete(). The packet then goes onto the batch of its NAPI, unless the program
 * steered it to a backlog.
 */
static __always_inline void rx_ext_enter_complete(struct gro_node *gro, struct sk_buff *skb,
						  int segs)
{
	struct rx_ext_cpu *cur = this_cpu_ptr(&rx_ext_cpu);
	/* The context of a struct_ops program is the arguments of its member. */
	u64 args[] = { (unsigned long)skb };

	cur->skb = skb;
	cur->verdict = RX_EXT_NATIVE;
	cur->framed = false;
	static_call(rx_ext_arrive_call)(args, rx_ext_prog->insnsi);
	if (cur->verdict != RX_EXT_STEERED)
		gro_normal_one(gro, skb, segs);
}

/*
 * The path of a packet whose extension enters at "complete". GRO is the kernel's. A packet
 * that GRO merges into a held one is over as a unit and starts no invocation: it costs no
 * call and no frame. A packet that GRO holds is marked, and gro_complete() starts its
 * invocation at the flush, see rx_ext_resume(). A packet that GRO has no use for is at
 * "complete" at once.
 */
static gro_result_t rx_ext_behind_gro(struct gro_node *gro, struct sk_buff *skb)
{
	gro_result_t ret = rx_ext_gro_receive(gro, skb);

	if (ret == GRO_HELD)
		rx_ext_hold(gro, skb);
	else if (ret == GRO_NORMAL)
		rx_ext_enter_complete(gro, skb, 1);
	else
		rx_ext_gro_finish(gro, skb, ret);
	return ret;
}

/*
 * Hand @skb to GRO. @framed: the packet has a word of state. rx_ext_merge() needs the
 * packet and the node if GRO merges the packet into a held one.
 */
static __always_inline gro_result_t rx_ext_gro(struct rx_ext_cpu *cur, struct gro_node *gro,
					       struct sk_buff *skb, bool framed)
{
	gro_result_t ret;

	if (!static_branch_unlikely(&rx_ext_merge_key))
		return rx_ext_gro_receive(gro, skb);
	cur->gro = gro;
	cur->from = skb;
	cur->from_framed = framed;
	ret = rx_ext_gro_receive(gro, skb);
	cur->from = NULL;
	return ret;
}

/**
 * rx_ext_arrive - start an invocation of the path "rx"
 * @gro: the node
 * @skb: the packet, as gro_receive_skb() has it for dev_gro_receive()
 *
 * The node has the extension if it is the node of a NAPI of the device that the extension
 * is attached to. A node of its own, which has no id, belongs to no NAPI.
 *
 * The program ends the invocation or suspends it before it returns. The verifier checked
 * that, so nothing checks it here. Returns what gro_receive_skb() returns for the packet.
 */
gro_result_t rx_ext_arrive(struct gro_node *gro, struct sk_buff *skb)
{
	struct rx_ext_cpu *cur = this_cpu_ptr(&rx_ext_cpu);
	/* The context of a struct_ops program is the arguments of its member. */
	u64 args[] = { (unsigned long)skb };
	gro_result_t ret;
	bool framed;

	/* Bottom halves are off. rx_ext_detach() waits for this read section. */
	if (unlikely(!gro->cached_napi_id || !READ_ONCE(gro_napi(gro)->bpf_rx) ||
		     !rcu_dereference_sched(rx_ext_ops)))
		return rx_ext_none(gro, skb);
	if (static_branch_unlikely(&rx_ext_complete_key))
		return rx_ext_behind_gro(gro, skb);
	cur->skb = skb;
	cur->verdict = RX_EXT_NATIVE;
	cur->framed = false;
	static_call(rx_ext_arrive_call)(args, rx_ext_prog->insnsi);
	framed = cur->framed;

	switch (cur->verdict) {
	case RX_EXT_GRO:
		ret = rx_ext_gro(cur, gro, skb, true);
		if (ret == GRO_HELD) {
			/* The frame waits in the head of the packet for the flush. */
			rx_ext_hold(gro, skb);
		} else if (ret == GRO_NORMAL) {
			/* GRO has no use for the packet, so nothing is left to wait for. */
			rx_ext_complete(gro, skb, 1);
		} else {
			/* The packet is part of another one now, and its frame is over. */
			rx_ext_gro_finish(gro, skb, ret);
		}
		return ret;
	case RX_EXT_DELIVER:
		gro_normal_one(gro, skb, 1);
		return GRO_NORMAL;
	case RX_EXT_STEERED:
		/* The packet may be on its way on that CPU. Nothing reads it from here on. */
		return GRO_NORMAL;
	default:
		return rx_ext_gro_finish(gro, skb, rx_ext_gro(cur, gro, skb, framed));
	}
}

/**
 * rx_ext_resume - GRO flushes a packet that it held for the extension
 * @gro: the node that held it
 * @skb: the packet, off the list of the node
 *
 * Called by gro_complete() in place of gro_normal_one(). The packet has a suspended frame,
 * whose continuation goes on. Or the entry of the extension is complete(), and the
 * invocation of the packet starts here. Returns false if the attachment is gone: the kernel
 * takes the packet back and puts it on the batch itself.
 */
bool rx_ext_resume(struct gro_node *gro, struct sk_buff *skb)
{
	/* The mark is of this attachment, see rx_ext_held(), unless that is gone. */
	if (unlikely(!rcu_dereference_sched(rx_ext_ops)))
		return false;
	if (static_branch_unlikely(&rx_ext_complete_key))
		rx_ext_enter_complete(gro, skb, NAPI_GRO_CB(skb)->count);
	else
		rx_ext_complete(gro, skb, NAPI_GRO_CB(skb)->count);
	return true;
}

/**
 * rx_ext_steered - a packet that an extension steered comes off its backlog
 * @skb: the packet, off the queue
 *
 * The continuation goes on at "steered". Returns true if the program steered the packet
 * once more. Otherwise process_backlog() hands the packet to the stack, also for a frame
 * of an attachment that is gone.
 */
bool rx_ext_steered(struct sk_buff *skb)
{
	u32 gen = RX_EXT_CB(skb)->gen;

	/* The control block is the stack's from here on. */
	RX_EXT_CB(skb)->owner = NULL;
	if (unlikely(!rcu_dereference_sched(rx_ext_ops)) || gen != READ_ONCE(rx_ext_gen))
		return false;
	return rx_ext_run(skb) == RX_EXT_STEERED;
}

/**
 * rx_ext_merge - GRO has merged a packet into one that it holds
 * @p: the packet that stays
 * @skb: the packet that is over as a unit
 *
 * The extension combines the state of the two if rx_ext_arrive() handed @skb to GRO on this
 * CPU, and @p has a frame of this attachment suspended in it, see rx_ext_hold(). Both are
 * in the node that is polled. Returns 0, which is what its callers return.
 */
int rx_ext_merge(struct sk_buff *p, struct sk_buff *skb)
{
	struct rx_ext_cpu *cur = this_cpu_ptr(&rx_ext_cpu);
	u64 *into;

	if (cur->from != skb)
		return 0;
	if (!NAPI_GRO_CB(p)->bpf_frame || gro_napi(cur->gro)->bpf_held != READ_ONCE(rx_ext_gen))
		return 0;
	into = rx_ext_state(p);
	/* A packet that arrived with no frame has no word of state. Its state is 0. */
	*into = static_call(rx_ext_merge_call)(*into, cur->from_framed ? *rx_ext_state(skb) : 0);
	return 0;
}

__bpf_kfunc_start_defs();

/**
 * bpf_coro_frame_alloc_skb - the coroutine frame of a packet's path, in the head of the packet
 * @size__k: the size of the frame, which the verifier checked against BPF_RX_FRAME
 * @skb__coro_host: the invocation, at the node "arrived", or at "complete" in complete()
 *
 * The frame is the first bytes of the head, as they are. It is there for as long as the
 * program has the packet. Behind it is the word of state of the packet, which is 0 from
 * here on. Returns the frame. Returns NULL for a head that is shared with a clone, or that
 * has the link layer header or metadata of the packet within those bytes. A packet lends its
 * head once: the verifier refuses a second call for the same packet.
 */
__bpf_kfunc void *bpf_coro_frame_alloc_skb(u64 size__k, struct sk_buff *skb__coro_host)
{
	struct sk_buff *skb = skb__coro_host;

	if (unlikely(!skb_mac_header_was_set(skb) || skb_cloned(skb) || skb_shared(skb) ||
		     skb->mac_header < BPF_RX_ROOM + skb_metadata_len(skb)))
		return NULL;
	this_cpu_ptr(&rx_ext_cpu)->framed = true;
	*rx_ext_state(skb) = 0;
	return skb->head;
}

/**
 * bpf_rx_set_state - set the word of state of a packet
 * @skb: the invocation, at any node
 * @state: the word, which merge() combines where GRO merges packets
 *
 * The word is 0 for a packet whose frame is new. The kfunc does nothing for a packet with
 * no frame.
 */
__bpf_kfunc void bpf_rx_set_state(struct sk_buff *skb, u64 state)
{
	if (this_cpu_ptr(&rx_ext_cpu)->framed)
		*rx_ext_state(skb) = state;
}

/**
 * bpf_rx_state - the word of state of a packet
 * @skb: the invocation, at any node
 *
 * In the continuation of a packet that GRO held, the word is what merge() made of it and
 * of the packets that were merged into it. Returns 0 for a packet with no frame.
 */
__bpf_kfunc u64 bpf_rx_state(struct sk_buff *skb)
{
	return this_cpu_ptr(&rx_ext_cpu)->framed ? *rx_ext_state(skb) : 0;
}

/**
 * bpf_rx_gro - suspend a packet into the queue "gro"
 * @frame__coro_defer: the frame of the packet's path, from bpf_coro_frame_alloc_skb(), with
 *	the invocation in one of its slots
 *
 * The edge from "arrived" to "complete". The kernel hands the packet to GRO once arrive()
 * has returned. GRO merges it into a packet that it holds, and then the frame is over with
 * the packet. Or GRO holds it, and gro_complete() resumes the continuation with the packet
 * that is flushed, which stands for all that were merged into it. Or GRO has no use for
 * it, and the kernel resumes the continuation at once.
 */
__bpf_kfunc void bpf_rx_gro(void *frame__coro_defer)
{
	this_cpu_ptr(&rx_ext_cpu)->verdict = RX_EXT_GRO;
}

/**
 * bpf_rx_backlog - suspend a packet into the queue "backlog" of a CPU, if it has room
 * @frame__coro_offer: the frame of the packet's path, with the invocation in one of its
 *	slots
 * @cpu: the CPU
 *
 * The edge to "steered", from every node. This is the step that RPS is in the kernel.
 * Returns true if the queue took the packet: process_backlog() resumes the continuation on
 * that CPU, in softirq. Returns false if the queue is full, the CPU is not online or the
 * device is down: the program goes on with the packet and the frame. If the queue fills
 * right after the kfunc has read its length, or the limit of a flow is reached where the
 * administrator set one, the packet is taken and dropped, as RPS drops it.
 */
__bpf_kfunc bool bpf_rx_backlog(void *frame__coro_offer, u32 cpu)
{
	struct rx_ext_cpu *cur = this_cpu_ptr(&rx_ext_cpu);
	struct sk_buff *skb = cur->skb;
	struct rx_ext_cb saved;

	if (cpu >= nr_cpu_ids || !cpu_online(cpu))
		return false;
	/*
	 * The control block is the queue's while the packet waits, and tells
	 * process_backlog() who put the packet there. GRO has the block of a packet that
	 * it has not seen yet, and gets it back if the queue declines.
	 */
	saved = *RX_EXT_CB(skb);
	RX_EXT_CB(skb)->owner = &rx_ext_gen;
	RX_EXT_CB(skb)->gen = READ_ONCE(rx_ext_gen);
	if (!backlog_enqueue(skb, cpu)) {
		*RX_EXT_CB(skb) = saved;
		return false;
	}
	cur->verdict = RX_EXT_STEERED;
	return true;
}

/**
 * bpf_rx_deliver - end the invocation: the packet goes to the stack, past GRO
 * @skb: the invocation, at any node
 *
 * In the poll of a NAPI the packet goes onto the batch of the NAPI, with the segments that
 * GRO counted for a packet that it flushed. The kernel delivers the batch as a list when it
 * is full or the poll is over. At "steered" there is no batch: process_backlog() hands the
 * packet to the stack with __netif_receive_skb().
 */
__bpf_kfunc void bpf_rx_deliver(struct sk_buff *skb)
{
	this_cpu_ptr(&rx_ext_cpu)->verdict = RX_EXT_DELIVER;
}

/**
 * bpf_rx_native - end the invocation: the kernel does the rest
 * @skb: the invocation, at any node
 *
 * At "arrived" the kernel hands the packet to GRO, with no frame, and does what follows
 * from GRO's answer. At the other nodes this is bpf_rx_deliver(). The landing pads of the
 * path call this.
 */
__bpf_kfunc void bpf_rx_native(struct sk_buff *skb)
{
	this_cpu_ptr(&rx_ext_cpu)->verdict = RX_EXT_NATIVE;
}

__bpf_kfunc_end_defs();

static int bpf_rx_ops__arrive(struct sk_buff *skb__ref)
{
	return 0;
}

static u64 bpf_rx_ops__merge(u64 into, u64 from)
{
	return into;
}

static int bpf_rx_ops__complete(struct sk_buff *skb__ref)
{
	return 0;
}

static struct bpf_rx_ops __bpf_rx_ops_stubs = {
	.arrive = (void *)bpf_rx_ops__arrive,
	.merge = bpf_rx_ops__merge,
	.complete = (void *)bpf_rx_ops__complete,
};

/*
 * The kfuncs of the path "rx". The graph says which of them a program may call, and at
 * which node. The set is registered for struct_ops programs, which the entry is, and for
 * XDP programs, which a continuation is verified as. It has no filter.
 */
BTF_KFUNCS_START(rx_ext_kfunc_ids)
BTF_ID_FLAGS(func, bpf_coro_frame_alloc_skb, KF_ACQUIRE | KF_RET_NULL)
BTF_ID_FLAGS(func, bpf_rx_set_state)
BTF_ID_FLAGS(func, bpf_rx_state)
BTF_ID_FLAGS(func, bpf_rx_gro, KF_CORO_ENQ)
BTF_ID_FLAGS(func, bpf_rx_backlog, KF_CORO_ENQ)
BTF_ID_FLAGS(func, bpf_rx_native, KF_RELEASE)
BTF_ID_FLAGS(func, bpf_rx_deliver, KF_RELEASE)
BTF_KFUNCS_END(rx_ext_kfunc_ids)

BTF_ID_LIST_SINGLE(rx_ext_alloc_id, func, bpf_coro_frame_alloc_skb)

static const struct btf_kfunc_id_set rx_ext_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &rx_ext_kfunc_ids,
};

static int bpf_rx_ops_init_member(const struct btf_type *t, const struct btf_member *member,
				  void *kdata, const void *udata)
{
	const struct bpf_rx_ops *uops = udata;
	struct bpf_rx_ops *ops = kdata;

	switch (__btf_member_bit_offset(t, member) / 8) {
	case offsetof(struct bpf_rx_ops, ifindex):
		ops->ifindex = uops->ifindex;
		return 1;
	case offsetof(struct bpf_rx_ops, flags):
		if (uops->flags)
			return -EINVAL;
		return 1;
	}
	return 0;
}

static int bpf_rx_ops_validate(void *kdata)
{
	struct bpf_rx_ops *ops = kdata;

	/* The path has one entry for an extension: before GRO, or behind it. */
	if (!ops->ifindex || !ops->arrive == !ops->complete)
		return -EINVAL;
	/* merge() combines the state of frames, and only arrive() gives a packet one before GRO. */
	return ops->merge && !ops->arrive ? -EINVAL : 0;
}

/* No code of the extension runs, and none begins. Its calls are as with none attached. */
static void rx_ext_calls_off(void)
{
	static_call_update(rx_ext_arrive_call, rx_ext_no_arrive);
	if (static_key_enabled(&rx_ext_merge_key)) {
		static_branch_disable(&rx_ext_merge_key);
		static_call_update(rx_ext_merge_call, rx_ext_no_merge);
	}
	if (static_key_enabled(&rx_ext_complete_key))
		static_branch_disable(&rx_ext_complete_key);
}

/* Take the extension off its device. With napi_ext_mutex. */
static void rx_ext_detach(void)
{
	struct net_device *dev = rx_ext_dev;
	struct napi_struct *napi;

	if (!dev)
		return;
	netdev_lock(dev);
	WRITE_ONCE(rx_ext_dev, NULL);
	list_for_each_entry(napi, &dev->napi_list, dev_list)
		WRITE_ONCE(napi->bpf_rx, 0);
	netdev_unlock(dev);
	rcu_assign_pointer(rx_ext_ops, NULL);
	/*
	 * No entry and no continuation runs any more, and none begins. The kernel takes the
	 * pending invocations back where they wait. The frames that are suspended in held
	 * packets stay behind: the kernel completes each packet at its flush, and the next
	 * attachment is another one to the nodes, see rx_ext_hold().
	 */
	synchronize_rcu();
	rx_ext_calls_off();
	static_branch_dec(&rx_ext_key);
	netdev_put(dev, &rx_ext_dev_tracker);
}

static int bpf_rx_ops_reg(void *kdata, struct bpf_link *link)
{
	struct bpf_rx_ops *ops = kdata;
	struct napi_struct *napi;
	struct net_device *dev;
	int err = 0;

	mutex_lock(&napi_ext_mutex);
	if (rcu_access_pointer(rx_ext_ops)) {
		err = -EBUSY;
		goto out;
	}
	dev = netdev_get_by_index(current->nsproxy->net_ns, ops->ifindex, &rx_ext_dev_tracker,
				  GFP_KERNEL);
	if (!dev) {
		err = -ENODEV;
		goto out;
	}
	/* Before a packet can enter. */
	bpf_struct_ops_for_each_prog(kdata, napi_ext_first_prog, &rx_ext_prog);
	static_call_update(rx_ext_arrive_call, rx_ext_prog->bpf_func);
	if (ops->merge) {
		static_call_update(rx_ext_merge_call, ops->merge);
		static_branch_enable(&rx_ext_merge_key);
	}
	if (ops->complete)
		static_branch_enable(&rx_ext_complete_key);
	WRITE_ONCE(rx_ext_gen, rx_ext_gen + 1 ?: 1);
	static_branch_inc(&rx_ext_key);
	rcu_assign_pointer(rx_ext_ops, ops);
	netdev_lock(dev);
	if (dev->reg_state != NETREG_REGISTERED) {
		err = -ENODEV;
	} else {
		WRITE_ONCE(rx_ext_dev, dev);
		list_for_each_entry(napi, &dev->napi_list, dev_list)
			WRITE_ONCE(napi->bpf_rx, 1);
	}
	netdev_unlock(dev);
	if (err) {
		rcu_assign_pointer(rx_ext_ops, NULL);
		synchronize_rcu();
		rx_ext_calls_off();
		static_branch_dec(&rx_ext_key);
		netdev_put(dev, &rx_ext_dev_tracker);
	}
out:
	mutex_unlock(&napi_ext_mutex);
	return err;
}

static void bpf_rx_ops_unreg(void *kdata, struct bpf_link *link)
{
	mutex_lock(&napi_ext_mutex);
	if (rcu_access_pointer(rx_ext_ops) == kdata)
		rx_ext_detach();
	mutex_unlock(&napi_ext_mutex);
}

static struct bpf_struct_ops bpf_bpf_rx_ops = {
	.verifier_ops = &bpf_napi_verifier_ops,
	.reg = bpf_rx_ops_reg,
	.unreg = bpf_rx_ops_unreg,
	.validate = bpf_rx_ops_validate,
	.init_member = bpf_rx_ops_init_member,
	.init = bpf_napi_ops_init,
	.name = "bpf_rx_ops",
	.cfi_stubs = &__bpf_rx_ops_stubs,
	.owner = THIS_MODULE,
};

/* The graph comes first: no program must get a packet before the verifier knows the graph. */
static int __init rx_ext_init(void)
{
	int ret;

	ret = bpf_computation_graph_register(&rx_graph);
	ret = ret ?: register_btf_kfunc_id_set(BPF_PROG_TYPE_STRUCT_OPS, &rx_ext_kfunc_set);
	ret = ret ?: register_btf_kfunc_id_set(BPF_PROG_TYPE_XDP, &rx_ext_kfunc_set);
	ret = ret ?: bpf_coro_register_bare_host(rx_ext_alloc_id[0], BPF_RX_FRAME);
	return ret ?: register_bpf_struct_ops(&bpf_bpf_rx_ops, bpf_rx_ops);
}
late_initcall(rx_ext_init);

/*
 * The round.
 *
 * An XDP program that suspends a request parks its coroutine frame for an XDP program to
 * resume, see bpf_coro_park_xdp(), and keeps it where it likes, in a map that it owns. Any XDP
 * program that holds such a frame may resume it, see check_coro_callx(), but nothing calls one
 * when no packet comes. The round is an XDP program that the kernel calls for that: one loaded
 * with the attach type BPF_XDP_ROUND, and bound to the program that parks, see
 * claim_coro_maps(), so that it can take the frames out of that one's maps. A link attaches it,
 * one at a time, for every device.
 *
 * A program asks for the round with bpf_xdp_round_due(), and the kernel calls it once the poll
 * of a NAPI on that CPU is over: in __napi_poll(), after the driver's poll, wherever that runs,
 * with bottom halves off and the network context of the poll, as XDP programs run. So a
 * request that the program suspended in a poll has its next turn right behind it, on the same
 * CPU, with no thread to wake.
 *
 * A round may ask again, as a request that it resumed and that parked once more does, or one
 * that left requests waiting. What arrives meanwhile is to have its turn before the next round:
 * where the driver let the NAPI go, the kernel schedules it again, so that it is polled once
 * more first. Where nothing arrived, that poll would find nothing and cost the driver's
 * completion again. In softirq the next round runs at once instead, NAPI_ROUND_AGAIN times at
 * most and for no longer than softirq gives its polls, netdev_budget_usecs. Between two rounds
 * the kernel looks at what net_rx_action() and softirq would: a NAPI on the CPU's poll list,
 * where an interrupt puts the NAPI that it schedules and raises no softirq while
 * net_rx_action() runs; the NAPI that was polled scheduled again; a task that wants the CPU, as
 * the thread of a threaded NAPI that an arrival woke. NAPIs that net_rx_action() took off the
 * list before this poll, and has not polled yet, are its own to know: they wait for the bound.
 * In the thread of a threaded NAPI, or a BPF thread's poll, there is one round after a poll,
 * and the thread polls its NAPI again before the next: what arrives there, on the thread's
 * NAPI, softirq does not see. All of it is softirq's time: under its budget, and on ksoftirqd
 * when softirq goes there.
 *
 * While a round asks again, a poll is owed on its CPU. The round is the CPU's, as the requests
 * are that it resumes, and the poll of another CPU does not run it. The NAPI that was polled
 * does not always bring that poll. Another CPU may have scheduled it since, and polls it where
 * no round is asked. Its thread polls it, or an extension has its next poll, where they run.
 * The kernel lets go of one that is being disabled. The CPU's backlog has no driver to
 * schedule it. So the kernel goes by the CPU, not by the NAPI. Softirq polls there again by
 * itself if a NAPI is on the CPU's poll list. Otherwise the kernel schedules the CPU's backlog,
 * backlog_schedule(). That poll finds nothing in its queue and costs no driver a completion,
 * and the round runs behind it as behind any poll, at once again where nothing arrives. An
 * arrival does not wait for it: what schedules its NAPI puts it on a poll list as ever, and
 * the rounds stop for that.
 *
 * A poller that has its NAPI still is likely to poll there again without that: softirq, where
 * the poll used its budget, and a thread, which has the next round itself on that CPU if it
 * stays. A poll of the backlog at once would run rounds ahead of softirq's next poll of a
 * NAPI that has more, and would give a thread's rounds to softirq, which does not see the
 * thread's arrivals. So such a poller has a grace instead. The CPU's timer, napi_round_watch,
 * fires every NAPI_ROUND_GRACE while the round is asked there. It schedules the backlog if no
 * such poll has left the round asked since it last fired: the thread was moved to another
 * CPU, has stopped or has lost its NAPI, or the kernel or an extension took the NAPI from
 * softirq. Softirq has the rounds of the CPU from then on. The grace is longer than a thread
 * waits for the CPU among a few tasks, so that softirq does not take the rounds of one that
 * is merely not running.
 *
 * A program that asks where no such poll is in progress, as one that BPF_PROG_TEST_RUN runs or
 * one in a busy poll, has nothing owed: its round runs behind the next poll on the CPU.
 *
 * No ask outlives the round's link. The detach drops the ask of every CPU once no program can
 * ask any more, so the round of the next link runs only where a program asked for it. A poll
 * that finds an ask before that, with no round attached, drops it and has nothing owed.
 *
 * The round's context is an XDP buffer with no packet in it, on a receive queue of
 * blackhole_netdev that is not registered: nothing to read or move, no frame to take, no
 * headroom to lend, and a device for what asks the context for one. It returns 0, and what it
 * returns is not looked at. It cannot redirect, see xdp_func_proto(): there is no packet, and
 * no driver that would carry out the verdict.
 *
 * The round is a hook in the poll, under napi_poll_hook_key: the kernel's own poll, compiled
 * for a kernel with no hook, stays as it is.
 */
DEFINE_PER_CPU(bool, napi_round_due);
/* rounds one behind the other where nothing arrives, see above */
#define NAPI_ROUND_AGAIN	64
/* the grace of a poller that has its NAPI still, see above */
#define NAPI_ROUND_GRACE	msecs_to_jiffies(20)

/*
 * The grace of the pollers of a CPU. @again: a poller that has its NAPI still has left the
 * round asked since @timer was armed or last fired. Both are the CPU's, with bottom halves off.
 */
struct napi_round_watch {
	struct timer_list timer;
	bool again;
};

static DEFINE_PER_CPU(struct napi_round_watch, napi_round_watch);
static struct bpf_prog __rcu *napi_round_prog;
static struct xdp_rxq_info napi_round_rxq;
/* where the buffer of the round would be */
static u8 napi_round_empty[sizeof(long)] __aligned(sizeof(long));

/* The grace of the pollers of this CPU is over, see "The round". */
static void napi_round_grace(struct timer_list *t)
{
	struct napi_round_watch *watch = timer_container_of(watch, t, timer);

	/* a CPU that went offline has its timers fire elsewhere: its round waits for it */
	if (watch != this_cpu_ptr(&napi_round_watch) || !__this_cpu_read(napi_round_due))
		return;
	if (watch->again) {
		watch->again = false;
		mod_timer(&watch->timer, jiffies + NAPI_ROUND_GRACE);
		return;
	}
	backlog_schedule();
}

/*
 * The round asks again, on this CPU: a poll is owed here, see "The round". Out of line, so that
 * a round that does not ask again has none of it.
 */
static noinline void napi_round_owe(struct softnet_data *sd, struct napi_struct *napi,
				    bool completed)
{
	struct napi_round_watch *watch;

	/* What arrives on the NAPI has its turn before the next round: it is polled once more. */
	if (completed && napi->dev && !napi_is_scheduled(napi))
		napi_schedule(napi);
	/* softirq has a poll to do here */
	if (!list_empty(&sd->poll_list))
		return;
	/*
	 * The poller has its NAPI still, and its grace: a thread, but for the backlog's, whose
	 * NAPI is the CPU's own, and softirq where the poll used its budget.
	 */
	if (sd->in_napi_threaded_poll ? !!napi->dev : !completed) {
		watch = this_cpu_ptr(&napi_round_watch);
		watch->again = timer_pending(&watch->timer);
		if (!watch->again)
			mod_timer(&watch->timer, jiffies + NAPI_ROUND_GRACE);
		return;
	}
	backlog_schedule();
}

/**
 * napi_round_run - the round, after a poll
 * @napi: the NAPI that was polled
 * @completed: the driver let @napi go in its poll
 *
 * Bottom halves off, in the network context of the poll.
 */
void napi_round_run(struct napi_struct *napi, bool completed)
{
	struct softnet_data *sd = this_cpu_ptr(&softnet_data);
	unsigned long until = 0;
	unsigned int again = 0;
	struct bpf_prog *prog;
	struct xdp_buff xdp;

	/* the round can change nothing of it, see above */
	xdp_init_buff(&xdp, 0, &napi_round_rxq);
	xdp_prepare_buff(&xdp, napi_round_empty, 0, 0, true);
	rcu_read_lock();
	prog = rcu_dereference(napi_round_prog);
	/* the round is gone, and what asked for it has nothing owed */
	if (!prog)
		__this_cpu_write(napi_round_due, false);
	while (prog) {
		__this_cpu_write(napi_round_due, false);
		bpf_prog_run(prog, &xdp);
		/* asks again, and the driver let the NAPI go: in softirq and with nothing to do first, at once */
		if (!__this_cpu_read(napi_round_due) || !completed || sd->in_napi_threaded_poll ||
		    napi_is_scheduled(napi) || !list_empty(&sd->poll_list) || need_resched() ||
		    ++again >= NAPI_ROUND_AGAIN)
			break;
		if (!until)
			until = jiffies + usecs_to_jiffies(READ_ONCE(net_hotdata.netdev_budget_usecs));
		else if (time_after_eq(jiffies, until))
			break;
	}
	rcu_read_unlock();
	if (__this_cpu_read(napi_round_due))
		napi_round_owe(sd, napi, completed);
}

static void napi_round_detach(struct bpf_link *link)
{
	int cpu;

	mutex_lock(&napi_ext_mutex);
	if (rcu_access_pointer(napi_round_prog) == link->prog) {
		rcu_assign_pointer(napi_round_prog, NULL);
		/* no round runs it any more, and none begins; no program asks for one */
		synchronize_rcu();
		/* the asks that are left are for no round: the next link's is not to run for them */
		for_each_possible_cpu(cpu)
			per_cpu(napi_round_due, cpu) = false;
		static_branch_dec(&napi_poll_hook_key);
	}
	mutex_unlock(&napi_ext_mutex);
}

static int napi_round_link_detach(struct bpf_link *link)
{
	napi_round_detach(link);
	return 0;
}

static void napi_round_link_dealloc(struct bpf_link *link)
{
	kfree(link);
}

static const struct bpf_link_ops napi_round_link_ops = {
	.release = napi_round_detach,
	.detach = napi_round_link_detach,
	.dealloc = napi_round_link_dealloc,
};

/**
 * bpf_xdp_round_link_attach - attach the round
 * @attr: a BPF_LINK_CREATE with the attach type BPF_XDP_ROUND, no target and no flags
 * @prog: an XDP program loaded with that attach type, not bound to a device
 *
 * Returns the link's fd, -EBUSY while another round is attached.
 */
int bpf_xdp_round_link_attach(const union bpf_attr *attr, struct bpf_prog *prog)
{
	struct bpf_link_primer primer;
	struct bpf_link *link;
	int err;

	if (attr->link_create.target_fd || attr->link_create.flags ||
	    prog->expected_attach_type != BPF_XDP_ROUND || bpf_prog_is_dev_bound(prog->aux))
		return -EINVAL;
	link = kzalloc(sizeof(*link), GFP_USER);
	if (!link)
		return -ENOMEM;
	bpf_link_init(link, BPF_LINK_TYPE_XDP_ROUND, &napi_round_link_ops, prog, BPF_XDP_ROUND);
	err = bpf_link_prime(link, &primer);
	if (err) {
		kfree(link);
		return err;
	}
	mutex_lock(&napi_ext_mutex);
	if (rcu_access_pointer(napi_round_prog)) {
		err = -EBUSY;
	} else {
		napi_round_rxq.dev = blackhole_netdev;
		static_branch_inc(&napi_poll_hook_key);
		rcu_assign_pointer(napi_round_prog, prog);
	}
	mutex_unlock(&napi_ext_mutex);
	if (err) {
		bpf_link_cleanup(&primer);
		return err;
	}
	return bpf_link_settle(&primer);
}

__bpf_kfunc_start_defs();

/**
 * bpf_xdp_round_due - ask for the round on this CPU
 *
 * The round runs once the poll that the caller is in is over, or behind the next poll on this
 * CPU, see "The round" above. Any context; asking again before it runs asks for one round.
 *
 * Return: 0, or -ENOENT while no round is attached.
 */
__bpf_kfunc int bpf_xdp_round_due(void)
{
	if (!rcu_access_pointer(napi_round_prog))
		return -ENOENT;
	this_cpu_write(napi_round_due, true);
	return 0;
}

__bpf_kfunc_end_defs();

BTF_KFUNCS_START(napi_round_kfunc_ids)
BTF_ID_FLAGS(func, bpf_xdp_round_due)
BTF_KFUNCS_END(napi_round_kfunc_ids)

static const struct btf_kfunc_id_set napi_round_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &napi_round_kfunc_ids,
};

static int __init napi_round_init(void)
{
	int cpu;

	for_each_possible_cpu(cpu)
		timer_setup(&per_cpu(napi_round_watch, cpu).timer, napi_round_grace, TIMER_PINNED);
	return register_btf_kfunc_id_set(BPF_PROG_TYPE_XDP, &napi_round_kfunc_set);
}
late_initcall(napi_round_init);
#endif /* CONFIG_BPF_JIT */

#ifndef CONFIG_BPF_JIT
int bpf_xdp_round_link_attach(const union bpf_attr *attr, struct bpf_prog *prog)
{
	return -EOPNOTSUPP;
}
#endif
