// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/sched/task.h>
#include <linux/spinlock.h>
#include <linux/timer.h>
#include <linux/workqueue.h>
#include <net/sock.h>
#include <net/tcp.h>

#include "tcp_bpf_tx.h"

/* TCP xmit work done by BPF kthreads.
 *
 * A sender's work has two parts. The copy into the socket's write queue is
 * the application's own. The xmit work that follows, tcp_write_xmit() with
 * the IP output, the qdisc and the driver's transmit below it, runs on the
 * application's CPU as well but is the network stack's work. A program that
 * runs the stack's receive side on CPUs of its own can take the xmit work
 * there too.
 *
 * There is a fixed number of xmit queues, known by their index. A BPF kthread
 * is bound to a queue as the thread that serves it, and a socket is assigned
 * to a queue. When such a socket is about to transmit, from sendmsg() or from
 * the write a TSQ wakeup asks for, it is put on its queue instead and the
 * queue's thread is woken. The thread takes sockets off the queue and
 * transmits for each as its owner would have. What the indexes stand for, a
 * CPU, a NAPI or a group of connections, is the program's business.
 *
 * A socket is on its queue at most once: TCP_BPF_TX_QUEUED is set when it is
 * put on, with a reference held, and cleared before the thread transmits, so
 * xmit work that arrives while the thread is at it queues the socket again.
 * Xmit work that already runs on the queue's thread is done on the spot. That
 * covers the thread's own, and what an ACK or a TX completion asks for when
 * the thread is the one processing it, in its poll of a NAPI.
 *
 * The thread does not sleep on a socket. If the owner holds the socket's lock
 * the xmit work is left to tcp_release_cb(), like a TSQ wakeup that finds the
 * socket owned, and the owner's release sends it back to the queue.
 *
 * Whether handing xmit work to the thread pays depends on what the thread is
 * doing. A thread that is asleep has to be woken for it, which costs the
 * sender more than the work itself when sends are few, and a thread that is
 * polling anyway needs no wake at all. The queue's thread says which it is
 * with tcp_bpf_tx_set_mode(): senders transmit for themselves, queue and wake,
 * or queue and leave it to the thread to look. The mode is one byte the sender
 * reads, so a thread can change it every time it goes to sleep and wakes up.
 *
 * A socket on a queue sends nothing until the queue's thread transmits for
 * it, and no timer of the connection would: with nothing in flight there is
 * nothing to retransmit. So a queue does not outlive its thread's attention.
 * A thread whose callback is over gives its queues up, see
 * tcp_bpf_tx_release_task(), and a timer per queue unbinds a thread that has
 * left sockets waiting for TCP_BPF_TX_STALL. Either way the waiting sockets
 * are served at once and later xmit work stays with its senders.
 */

/* How long sockets may wait on a queue without a poll of it. */
#define TCP_BPF_TX_STALL	HZ

struct tcp_bpf_tx_queue {
	spinlock_t lock;		/* socks */
	struct list_head socks;		/* through tcp_sock.bpf_tx_node */
	struct task_struct __rcu *thread;
	u8 mode;			/* BPF_TCP_TX_*, set by the thread */
	/* When the queue was last polled, or stopped being empty */
	unsigned long stamp;
	struct timer_list timer;
	struct work_struct stall_work;
} ____cacheline_aligned_in_smp;

static struct tcp_bpf_tx_queue tcp_bpf_tx_queues[TCP_BPF_TX_QUEUES];

/* Serializes the binding of threads to queues. */
static DEFINE_MUTEX(tcp_bpf_tx_mutex);

/* Leave the xmit work of @sk to the thread of its queue. Called with the
 * socket locked, by its owner or from softirq, where the work would start.
 * Returns false when the caller has to transmit itself: the queue has no
 * thread, or the caller is that thread.
 */
bool __tcp_bpf_tx_defer(struct sock *sk, int nonagle)
{
	struct tcp_sock *tp = tcp_sk(sk);
	u16 id = READ_ONCE(tp->bpf_tx_queue);
	struct tcp_bpf_tx_queue *q;
	struct task_struct *thread;
	bool deferred = false;
	int ret;

	if (!id || id > TCP_BPF_TX_QUEUES)
		return false;
	/*
	 * An extension on the path "tcp_tx" decides in place of the thread and the mode of
	 * the queue, see net/ipv4/tcp_bpf_tx_ext.c.
	 */
	ret = tcp_tx_ext_defer(sk, nonagle);
	if (ret >= 0)
		return ret;
	q = &tcp_bpf_tx_queues[id - 1];

	/* An unbind waits for this section before it empties the queue. */
	rcu_read_lock();
	thread = rcu_dereference(q->thread);
	if (!thread || thread == current || READ_ONCE(q->mode) == BPF_TCP_TX_INLINE)
		goto out;

	/* The socket lock orders this against the thread's read of it. */
	tp->bpf_tx_nonagle = nonagle;
	if (!test_and_set_bit(TCP_BPF_TX_QUEUED, &sk->sk_tsq_flags)) {
		sock_hold(sk);
		spin_lock_bh(&q->lock);
		if (list_empty(&q->socks))
			WRITE_ONCE(q->stamp, jiffies);
		list_add_tail(&tp->bpf_tx_node, &q->socks);
		spin_unlock_bh(&q->lock);
		/* The thread stores a mode and then looks at the queue; this
		 * put the socket on the queue and now reads the mode. With a
		 * full barrier on each side, a thread that stops looking by
		 * itself either finds the socket or is woken for it.
		 */
		smp_mb();
		if (READ_ONCE(q->mode) != BPF_TCP_TX_QUEUE)
			bpf_task_wake_direct(thread);
	}
	deferred = true;
out:
	rcu_read_unlock();
	return deferred;
}

static struct sock *tcp_bpf_tx_dequeue(struct tcp_bpf_tx_queue *q)
{
	struct tcp_sock *tp;

	spin_lock_bh(&q->lock);
	tp = list_first_entry_or_null(&q->socks, struct tcp_sock, bpf_tx_node);
	if (tp)
		list_del(&tp->bpf_tx_node);
	spin_unlock_bh(&q->lock);
	return (struct sock *)tp;
}

/*
 * Transmit what @sk has pending and drop the reference of whoever held the push. The
 * caller has bottom halves off.
 */
void tcp_bpf_tx_push_bh(struct sock *sk)
{
	bh_lock_sock(sk);
	if (!sock_owned_by_user(sk)) {
		tcp_push_pending_frames_now(sk, tcp_current_mss(sk), tcp_sk(sk)->bpf_tx_nonagle);
	} else if (!test_and_set_bit(TCP_TSQ_DEFERRED, &sk->sk_tsq_flags)) {
		/*
		 * The owner writes when it releases the socket, see tcp_release_cb(), which
		 * also drops this reference.
		 */
		sock_hold(sk);
	}
	bh_unlock_sock(sk);
	sock_put(sk);
}

/* Transmit what @sk has pending and drop the queue's reference. */
static void tcp_bpf_tx_xmit(struct sock *sk)
{
	/* Cleared before the write queue is looked at. A sender that finds
	 * the bit set has left data the look below still sees, and one that
	 * comes later queues the socket again.
	 */
	clear_bit(TCP_BPF_TX_QUEUED, &sk->sk_tsq_flags);
	smp_mb__after_atomic();

	local_bh_disable();
	tcp_bpf_tx_push_bh(sk);
	local_bh_enable();
}

static bool tcp_bpf_tx_stalled(struct tcp_bpf_tx_queue *q)
{
	return !list_empty_careful(&q->socks) &&
	       time_after(jiffies, READ_ONCE(q->stamp) + TCP_BPF_TX_STALL);
}

static void tcp_bpf_tx_watchdog(struct timer_list *t)
{
	struct tcp_bpf_tx_queue *q = timer_container_of(q, t, timer);

	/* Unbound: a bind starts the timer again. */
	if (!rcu_access_pointer(q->thread))
		return;
	/* The unbind sleeps, so it is left to a work item. */
	if (tcp_bpf_tx_stalled(q))
		schedule_work(&q->stall_work);
	else
		mod_timer(t, jiffies + TCP_BPF_TX_STALL / 2);
}

/**
 * tcp_bpf_tx_bind() - make a BPF kthread the thread that serves an xmit queue
 * @queue: index of the queue
 * @task: the BPF kthread
 *
 * Replaces the queue's thread if it has one. May sleep.
 *
 * Return: 0 on success, -EINVAL for an index out of range, -ESRCH if @task is
 * not a BPF kthread, or one whose callback has returned or that is being
 * stopped.
 */
int tcp_bpf_tx_bind(u32 queue, struct task_struct *task)
{
	struct tcp_bpf_tx_queue *q;
	struct task_struct *old;

	if (queue >= TCP_BPF_TX_QUEUES)
		return -EINVAL;
	q = &tcp_bpf_tx_queues[queue];
	if (!bpf_kthread_alive(task) || !refcount_inc_not_zero(&task->rcu_users))
		return -ESRCH;

	mutex_lock(&tcp_bpf_tx_mutex);
	old = rcu_replace_pointer(q->thread, task, lockdep_is_held(&tcp_bpf_tx_mutex));
	/* A sender that read the old thread woke the old thread, and the old
	 * thread may have been storing a mode, see tcp_bpf_tx_set_mode(). Once
	 * all of them are through, wake the new one for what is on the queue.
	 */
	synchronize_rcu();
	/* The mode is the thread's statement about itself: a new thread
	 * starts with the one that needs nothing from it. Stored before the
	 * look at the queue below, with the barrier __tcp_bpf_tx_defer()
	 * pairs with: a sender that went by the old thread's mode and woke
	 * nobody has its socket found here.
	 */
	WRITE_ONCE(q->mode, BPF_TCP_TX_WAKE);
	smp_mb();
	/* The new thread gets the full time for sockets that wait already. */
	WRITE_ONCE(q->stamp, jiffies);
	mod_timer(&q->timer, jiffies + TCP_BPF_TX_STALL / 2);
	if (!list_empty_careful(&q->socks))
		bpf_task_wake_direct(task);
	mutex_unlock(&tcp_bpf_tx_mutex);

	if (old)
		put_task_struct_rcu_user(old);

	/* A thread on its way out gives up the queues it finds bound to it
	 * and takes no more, see tcp_bpf_tx_release_task(). Ask again now
	 * that the thread is in the queue, so that a thread that began to
	 * exit after the first check either found this queue or is found out
	 * here.
	 */
	if (!bpf_kthread_alive(task)) {
		tcp_bpf_tx_release_task(task);
		return -ESRCH;
	}
	return 0;
}

/* Unbind @q if its thread is @only, or whatever it is when @only is NULL, and
 * with @stalled only if its sockets have waited too long. The sockets on the
 * queue are served here.
 */
static void tcp_bpf_tx_unbind_queue(struct tcp_bpf_tx_queue *q, struct task_struct *only,
				    bool stalled)
{
	struct task_struct *old;
	struct sock *sk;

	mutex_lock(&tcp_bpf_tx_mutex);
	old = rcu_dereference_protected(q->thread, lockdep_is_held(&tcp_bpf_tx_mutex));
	if (!old || (only && old != only))
		goto unlock;
	if (stalled && !tcp_bpf_tx_stalled(q)) {
		/* Polled or bound anew since the timer saw it stalled. */
		mod_timer(&q->timer, jiffies + TCP_BPF_TX_STALL / 2);
		goto unlock;
	}
	if (stalled)
		pr_warn_ratelimited("TCP xmit queue %td is not polled by its BPF thread, unbound\n",
				    q - tcp_bpf_tx_queues);

	RCU_INIT_POINTER(q->thread, NULL);
	/* No sender queues a socket for the old thread after this. */
	synchronize_rcu();
	timer_delete_sync(&q->timer);
	while ((sk = tcp_bpf_tx_dequeue(q)))
		tcp_bpf_tx_xmit(sk);
	put_task_struct_rcu_user(old);
unlock:
	mutex_unlock(&tcp_bpf_tx_mutex);
}

static void tcp_bpf_tx_stall_work(struct work_struct *work)
{
	tcp_bpf_tx_unbind_queue(container_of(work, struct tcp_bpf_tx_queue, stall_work),
				NULL, true);
}

/**
 * tcp_bpf_tx_unbind() - leave the xmit work of a queue's sockets to the sockets
 * @queue: index of the queue
 *
 * The sockets that are on the queue are served here, in the caller's context.
 * May sleep.
 */
void tcp_bpf_tx_unbind(u32 queue)
{
	if (queue < TCP_BPF_TX_QUEUES)
		tcp_bpf_tx_unbind_queue(&tcp_bpf_tx_queues[queue], NULL, false);
}

/**
 * tcp_bpf_tx_release_task() - unbind every xmit queue of an exiting BPF kthread
 * @task: the BPF kthread, which is bound to no new queue any more
 *
 * May sleep.
 */
void tcp_bpf_tx_release_task(struct task_struct *task)
{
	int i;

	for (i = 0; i < TCP_BPF_TX_QUEUES; i++)
		if (rcu_access_pointer(tcp_bpf_tx_queues[i].thread) == task)
			tcp_bpf_tx_unbind_queue(&tcp_bpf_tx_queues[i], task, false);
}

/**
 * tcp_bpf_tx_poll() - do the xmit work of the sockets on a queue
 * @queue: index of a queue the calling thread serves
 * @budget: serve at most this many sockets
 *
 * Return: the number of sockets served, -EINVAL for an index out of range,
 * -EPERM if the caller is not the queue's thread, whose xmit work would be put
 * back on the queue.
 */
int tcp_bpf_tx_poll(u32 queue, u32 budget)
{
	struct tcp_bpf_tx_queue *q;
	struct sock *sk;
	u32 n = 0;

	if (queue >= TCP_BPF_TX_QUEUES)
		return -EINVAL;
	q = &tcp_bpf_tx_queues[queue];
	if (rcu_access_pointer(q->thread) != current)
		return -EPERM;

	while (n < budget && (sk = tcp_bpf_tx_dequeue(q))) {
		tcp_bpf_tx_xmit(sk);
		n++;
	}
	WRITE_ONCE(q->stamp, jiffies);
	return n;
}

/**
 * tcp_bpf_tx_set_mode() - say what senders do with the xmit work of a queue
 * @queue: index of a queue the calling thread serves
 * @mode: BPF_TCP_TX_WAKE, BPF_TCP_TX_QUEUE or BPF_TCP_TX_INLINE
 *
 * After leaving BPF_TCP_TX_QUEUE the thread has to poll the queue once more
 * before it sleeps: a sender that read the old mode may have queued a socket
 * without a wake. Senders that queue from then on wake the thread.
 *
 * Return: 0 on success, -EINVAL for an index or a mode out of range, -EPERM if
 * the caller is not the queue's thread.
 */
int tcp_bpf_tx_set_mode(u32 queue, u32 mode)
{
	struct tcp_bpf_tx_queue *q;

	if (queue >= TCP_BPF_TX_QUEUES || mode > BPF_TCP_TX_INLINE)
		return -EINVAL;
	q = &tcp_bpf_tx_queues[queue];

	/* A bind waits for this section before it stores the mode the new
	 * thread starts with, so the store of a thread that has just been
	 * replaced does not outlast it.
	 */
	rcu_read_lock();
	if (rcu_access_pointer(q->thread) != current) {
		rcu_read_unlock();
		return -EPERM;
	}
	if (READ_ONCE(q->mode) != mode) {
		WRITE_ONCE(q->mode, mode);
		/* Pairs with the barrier in __tcp_bpf_tx_defer(). */
		smp_mb();
	}
	rcu_read_unlock();
	return 0;
}

/**
 * tcp_bpf_tx_sock_bind() - assign a socket to an xmit queue
 * @sk: a TCP socket
 * @queue: index of the queue, or a negative value for none
 *
 * Takes effect the next time the socket has xmit work. A queue without a
 * thread leaves it to the socket.
 *
 * Return: 0 on success, -EINVAL for an index out of range or a socket that is
 * not a full TCP socket.
 */
int tcp_bpf_tx_sock_bind(struct sock *sk, s32 queue)
{
	if (!sk || !sk_fullsock(sk) || !sk_is_tcp(sk) || queue >= TCP_BPF_TX_QUEUES)
		return -EINVAL;
	WRITE_ONCE(tcp_sk(sk)->bpf_tx_queue, queue < 0 ? 0 : queue + 1);
	return 0;
}

__bpf_kfunc_start_defs();

/**
 * bpf_tcp_tx_bind - Make a BPF kthread the thread that serves a TCP xmit queue
 * @queue: index of the queue
 * @task: a thread created by bpf_kthread_create()
 * @flags: must be 0
 *
 * From now on a socket assigned to @queue, see bpf_tcp_tx_sock_bind(), does
 * not transmit the data it is given to send: it is put on the queue, @task is
 * woken with the wake bpf_task_wake() issues, and the xmit work waits for
 * bpf_tcp_tx_poll(). The queues are global, their number is fixed, and what
 * an index stands for is up to the program. Binding a queue that has a thread
 * replaces it.
 *
 * The binding ends with bpf_tcp_tx_unbind(), when the thread's callback
 * returns, and when sockets have waited on the queue for about a second
 * without a poll; the sockets then transmit for themselves again.
 *
 * Return: 0 on success, -EINVAL if @flags is not 0 or @queue is out of range,
 * -ESRCH if @task is not a BPF kthread, or one whose callback has returned or
 * that is being stopped.
 */
__bpf_kfunc int bpf_tcp_tx_bind(u32 queue, struct task_struct *task, u64 flags)
{
	if (flags)
		return -EINVAL;
	return tcp_bpf_tx_bind(queue, task);
}

/**
 * bpf_tcp_tx_unbind - Leave the xmit work of a queue's sockets to the sockets
 * @queue: index of the queue
 *
 * The caller transmits for the sockets that wait on the queue.
 *
 * Return: 0 on success, also when the queue had no thread, -EINVAL if @queue
 * is out of range.
 */
__bpf_kfunc int bpf_tcp_tx_unbind(u32 queue)
{
	if (queue >= TCP_BPF_TX_QUEUES)
		return -EINVAL;
	tcp_bpf_tx_unbind(queue);
	return 0;
}

/**
 * bpf_tcp_tx_poll - Do the xmit work of the sockets that wait on a TCP xmit queue
 * @queue: index of a queue the calling thread serves
 * @budget: serve at most this many sockets
 *
 * Each socket's data is transmitted as its sender would have transmitted it,
 * on the calling thread. A socket whose owner holds its lock is skipped and
 * comes back to the queue when the owner lets go.
 *
 * Return: the number of sockets taken off the queue, -EINVAL if @queue is out
 * of range, -EPERM if the caller is not the queue's thread.
 */
__bpf_kfunc int bpf_tcp_tx_poll(u32 queue, u32 budget)
{
	return tcp_bpf_tx_poll(queue, budget);
}

/**
 * bpf_tcp_tx_set_mode - Say what senders do with the xmit work of a queue
 * @queue: index of a queue the calling thread serves
 * @mode: BPF_TCP_TX_WAKE, BPF_TCP_TX_QUEUE or BPF_TCP_TX_INLINE
 *
 * A queue starts in BPF_TCP_TX_WAKE: a sender queues its socket and wakes the
 * thread. In BPF_TCP_TX_QUEUE the sender queues the socket and wakes nobody,
 * for a thread that is polling anyway and will poll the queue soon. In
 * BPF_TCP_TX_INLINE the sender transmits itself, as if the socket had no
 * queue, for a thread that is about to sleep and is not worth waking for it.
 * Changing the mode is one store, cheap enough to do around every sleep.
 *
 * A thread that leaves BPF_TCP_TX_QUEUE must call bpf_tcp_tx_poll() once more
 * before it parks, for the sockets queued without a wake until then; a socket
 * queued later than that leaves a wake pending.
 *
 * Return: 0 on success, -EINVAL if @queue or @mode is out of range, -EPERM if
 * the caller is not the queue's thread.
 */
__bpf_kfunc int bpf_tcp_tx_set_mode(u32 queue, u32 mode)
{
	return tcp_bpf_tx_set_mode(queue, mode);
}

/**
 * bpf_tcp_tx_sock_bind - Assign the socket of a sockops program to an xmit queue
 * @skops: the program's context
 * @queue: index of the queue, or a negative value for none
 *
 * Takes effect the next time the socket has xmit work. While the queue has no
 * thread the socket transmits for itself.
 *
 * Return: 0 on success, -EINVAL if @queue is out of range or the socket is
 * not a full TCP socket.
 */
__bpf_kfunc int bpf_tcp_tx_sock_bind(struct bpf_sock_ops_kern *skops, s32 queue)
{
	return tcp_bpf_tx_sock_bind(skops->sk, queue);
}

__bpf_kfunc_end_defs();

BTF_KFUNCS_START(tcp_bpf_tx_thread_kfunc_ids)
BTF_ID_FLAGS(func, bpf_tcp_tx_bind, KF_SLEEPABLE)
BTF_ID_FLAGS(func, bpf_tcp_tx_unbind, KF_SLEEPABLE)
BTF_ID_FLAGS(func, bpf_tcp_tx_poll, KF_SLEEPABLE)
BTF_ID_FLAGS(func, bpf_tcp_tx_set_mode)
BTF_KFUNCS_END(tcp_bpf_tx_thread_kfunc_ids)

BTF_KFUNCS_START(tcp_bpf_tx_sock_kfunc_ids)
BTF_ID_FLAGS(func, bpf_tcp_tx_sock_bind)
BTF_KFUNCS_END(tcp_bpf_tx_sock_kfunc_ids)

/* The queues are global, and a BPF kthread runs with the kernel's credentials
 * whoever created it, so there is nothing to check when a kfunc is called.
 * The program is checked instead, when it is loaded: it may call these kfuncs
 * only if its loader has CAP_NET_ADMIN in the initial user namespace. A BPF
 * token, which delegates within a user namespace, does not grant that.
 */
static int tcp_bpf_tx_kfunc_filter(const struct bpf_prog *prog, u32 kfunc_id)
{
	if (!btf_id_set8_contains(&tcp_bpf_tx_thread_kfunc_ids, kfunc_id) &&
	    !btf_id_set8_contains(&tcp_bpf_tx_sock_kfunc_ids, kfunc_id))
		return 0;
	return capable(CAP_NET_ADMIN) ? 0 : -EPERM;
}

static const struct btf_kfunc_id_set tcp_bpf_tx_thread_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &tcp_bpf_tx_thread_kfunc_ids,
	.filter = tcp_bpf_tx_kfunc_filter,
};

static const struct btf_kfunc_id_set tcp_bpf_tx_sock_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &tcp_bpf_tx_sock_kfunc_ids,
	.filter = tcp_bpf_tx_kfunc_filter,
};

/* The queues belong to BPF kthreads, which syscall programs create; sockets
 * are assigned where a policy sees each connection, in a sockops program.
 */
static int __init tcp_bpf_tx_kfunc_init(void)
{
	int ret;

	ret = register_btf_kfunc_id_set(BPF_PROG_TYPE_SYSCALL, &tcp_bpf_tx_thread_kfunc_set);
	return ret ?: register_btf_kfunc_id_set(BPF_PROG_TYPE_SOCK_OPS,
						&tcp_bpf_tx_sock_kfunc_set);
}
late_initcall(tcp_bpf_tx_kfunc_init);

static int __init tcp_bpf_tx_init(void)
{
	int i;

	for (i = 0; i < TCP_BPF_TX_QUEUES; i++) {
		spin_lock_init(&tcp_bpf_tx_queues[i].lock);
		INIT_LIST_HEAD(&tcp_bpf_tx_queues[i].socks);
		timer_setup(&tcp_bpf_tx_queues[i].timer, tcp_bpf_tx_watchdog, 0);
		INIT_WORK(&tcp_bpf_tx_queues[i].stall_work, tcp_bpf_tx_stall_work);
	}
	return 0;
}
core_initcall(tcp_bpf_tx_init);
