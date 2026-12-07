// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

#include <linux/bpf.h>
#include <linux/bpf_coro.h>
#include <linux/bpf_coro_queue.h>
#include <linux/bpf_verifier.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/mutex.h>
#include <linux/nospec.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/static_call.h>
#include <net/sock.h>
#include <net/tcp.h>

#include "tcp_bpf_tx.h"
#include "tcp_bpf_tx_graph.h"

/*
 * The push of a TCP socket as a path that programs steer: the computation graph "tcp_tx".
 *
 * A sender copies data into the write queue of its socket and then pushes: tcp_write_xmit()
 * with the IP output, the qdisc and the driver below it. An ACK and a TSQ wakeup push the
 * same way. The push runs on the CPU of whoever asks for it. An extension decides for each
 * push of a socket in scope whether it runs there or waits for an executor, which is a
 * program on a CPU of its choice. The kernel calls the extension where it called
 * tcp_write_xmit() for new data: in __tcp_push_pending_frames(), tcp_push_one() and
 * tcp_tsq_write(), through tcp_bpf_tx_defer(). The write queue, the socket lock and the
 * push itself stay the kernel's.
 *
 * net/ipv4/tcp_bpf_tx_graph.h has the graph, and says what a program may do at each node.
 * The verifier holds every program to it, see Documentation/bpf/computation_graph.rst. An
 * invocation is one push that the kernel owes the socket. A program that hands the push to
 * an executor is a coroutine:
 *
 *	frame = bpf_coro_frame_alloc_sock(size, sk);	the frame is in memory of the socket
 *	bpf_tcp_tx_enqueue(frame, queue);		the push waits in the queue "xmit"
 *	...						an executor takes it out and calls it
 *	bpf_tcp_tx_push(sk);				the push, and the end
 *
 * A program that pushes where it was asked needs no frame. bpf_tcp_tx_push() ends the
 * invocation in push(), and the caller pushes when push() has returned.
 *
 * Scope. A sockops program labels a socket with bpf_tcp_tx_sock_bind(), and the pushes of
 * a socket with a label enter the extension. The label is tcp_sock::bpf_tx_queue, which the
 * extension reads and gives a meaning. While an extension is attached, the threads and the
 * modes of the xmit queues in net/ipv4/tcp_bpf_tx.c decide nothing.
 *
 * The frame. The socket is the host of the frame, see "Hosts" in kernel/bpf/coro.c. What
 * it lends is out of line, in a struct tcp_bpf_tx_ext, so that a socket with no label pays
 * a pointer. The socket gets the memory where its first push asks for a frame, and has it
 * until it is freed. The frame lives from bpf_coro_frame_alloc_sock() to the end of the
 * invocation. One push of a socket is under way at a time, so the frame has one owner.
 *
 * The queue "xmit". The keeper of the kernel keeps it, see <linux/bpf_coro_queue.h>. It has
 * TCP_BPF_TX_QUEUES instances, and bpf_tcp_tx_enqueue() names one by its index.
 * - The executor. A syscall program that is bound to the program of push() takes a
 *   continuation out with bpf_tcp_tx_dequeue(), with bottom halves off, and calls it or
 *   drops it. As a rule it is the body of a BPF kthread. The continuation is at "handed",
 *   where bpf_tcp_tx_push() takes the lock of the socket and pushes. A socket that its
 *   owner has is left to the owner, as a TSQ wakeup leaves it: tcp_release_cb() pushes.
 * - The wake. bpf_tcp_tx_enqueue() wakes nobody. An extension can keep a word for each
 *   executor that says whether it looks at the queue. The executor stores the word and then
 *   asks with bpf_tcp_tx_dequeue(), and push() suspends and then reads the word, and calls
 *   bpf_task_wake() where it has to. The enqueue and the dequeue take the lock of the
 *   instance, so one of the two sees the other with no memory barrier, see
 *   bpf_coro_instance_look().
 * - Capacity and fold. One push is pending for a socket. A request that finds one under
 *   way notes how it wants the data pushed, in tcp_sock::bpf_tx_nonagle, and enters
 *   nothing. Whoever ends the pending push takes the lock of the socket after that and
 *   sees the data of the request. This holds while the push waits, while an executor has
 *   its continuation, and while the kernel takes it back, see bpf_coro_link_idle().
 * - The reference. A push that waits holds the socket. Whoever pushes drops the reference.
 * - The lease. The data of a push waits TCP_BPF_TX_KEEP_NS at most. Then the kernel takes
 *   the push back and pushes from a kworker, and the instance takes no push until a
 *   program asks it for a continuation again: the callers push meanwhile, as they do
 *   where bpf_tcp_tx_enqueue() names no queue.
 * - The server. The server of an instance is the BPF kthread whose body last found it
 *   empty: its bpf_tcp_tx_dequeue() returned NULL. The queue has no bind that names one.
 *   Where the server ends, the kernel takes back what waits there at once and pushes, and
 *   the instance takes no push, as after a lease. See "The server" in
 *   kernel/bpf/coro_queue.c. An executor that a count drives never finds its instance
 *   empty, so it owes one ask that finds nothing before it parks. Nothing unbinds an
 *   instance where a thread ends: without a server, only the lease brings back the pushes
 *   that wait there.
 * - Taking back. The frame holds nothing but its socket. So the kernel ends a pending
 *   invocation without the program: it forgets the frame and pushes. It does so for a
 *   lease that ran out, for an executor that ended, for a continuation that an executor
 *   drops, and for every pending push when the extension is detached. A detach also waits
 *   for the continuations that executors have in their hands.
 *
 * Unwinding. Where the kernel stops push() or a continuation, a landing pad in the text of
 * the program ends the invocation with bpf_tcp_tx_push(): the caller pushes at "owed", and
 * the pad pushes at "handed". An executor that is stopped with a continuation in its hands
 * drops it with bpf_tcp_tx_drop(), and the kernel pushes.
 *
 * Only one extension is attached at a time.
 */

/**
 * struct bpf_tcp_tx_ops - the extension at the push of a TCP socket
 * @push: The kernel owes @sk a push. This is the entry of the path "tcp_tx", at the node
 *	"owed". The caller holds the socket: it is the owner in process context, with
 *	bottom halves on, or a context with bottom halves off that holds the lock of the
 *	socket. That is softirq, the owner where it releases the socket, or a thread that
 *	pushes for another, as the executor of another path may.
 */
struct bpf_tcp_tx_ops {
	void (*push)(struct sock *sk);
};

/* The handle of a continuation that bpf_tcp_tx_dequeue() took out of the queue "xmit". */
struct bpf_tcp_tx_cont {
};

/**
 * struct tcp_bpf_tx_ext - what a socket lends the path "tcp_tx"
 * @link: the place of the pending push in the queue "xmit"
 * @sk: the socket
 * @lent: push() has the frame. The caller of push() writes and reads this.
 * @handed: push() suspended the push into the queue. The same.
 * @frame: BPF_CORO_FRAME_HDR bytes and the frame behind them, as much as a NAPI lends
 */
struct tcp_bpf_tx_ext {
	struct bpf_coro_link link;
	struct sock *sk;
	bool lent;
	bool handed;
	u64 frame[10];
};

static_assert(sizeof_field(struct tcp_bpf_tx_ext, frame) > BPF_CORO_FRAME_HDR);

/* The largest frame of a push */
#define TCP_BPF_TX_FRAME	(sizeof_field(struct tcp_bpf_tx_ext, frame) - BPF_CORO_FRAME_HDR)

DEFINE_STATIC_KEY_FALSE(tcp_tx_ext_key);

static void tcp_tx_ext_no_push(struct sock *sk)
{
}

/* push() of the extension that is attached */
DEFINE_STATIC_CALL(tcp_tx_ext_push_call, tcp_tx_ext_no_push);

static DEFINE_MUTEX(tcp_tx_ext_mutex);
static const struct bpf_tcp_tx_ops __rcu *tcp_tx_ext_ops;

static void tcp_tx_ext_handback(struct bpf_coro_instance *inst, struct bpf_coro_link *link,
				enum bpf_coro_queue_cause cause);

/* The queue "xmit" of the graph, as the keeper keeps it. */
static struct bpf_coro_queue tcp_tx_ext_xmit = {
	.graph = &tcp_tx_graph,
	.queue = TX_Q_XMIT,
	.drop = tcp_tx_ext_handback,
};

/* Its instances, by the index that bpf_tcp_tx_enqueue() and bpf_tcp_tx_dequeue() take. */
static struct tcp_tx_ext_queue {
	struct bpf_coro_instance inst;
} ____cacheline_aligned_in_smp tcp_tx_ext_queues[TCP_BPF_TX_QUEUES];

/* The socket around a frame that bpf_coro_frame_alloc_sock() gave. */
static struct tcp_bpf_tx_ext *tcp_tx_ext_of(void *frame)
{
	return bpf_coro_frame_host(frame, struct tcp_bpf_tx_ext, frame);
}

/**
 * tcp_tx_ext_enter - start an invocation of the path "tcp_tx"
 * @sk: a socket with a label. The caller holds it, and is about to push its unsent data.
 * @nonagle: how the caller would push
 *
 * The program ends the invocation or suspends it before it returns. The verifier checked
 * that, so nothing checks it here.
 *
 * Returns 1 if the push waits for someone else: push() suspended it, or it became a part
 * of the push of @sk that is under way. Returns 0 if the caller pushes. Returns a negative
 * value if no extension is attached.
 */
int tcp_tx_ext_enter(struct sock *sk, int nonagle)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct tcp_bpf_tx_ext *ext;
	int ret = -ENOENT;

	/* tcp_tx_ext_detach() waits for this read section. */
	rcu_read_lock();
	if (unlikely(!rcu_dereference(tcp_tx_ext_ops)))
		goto out;
	/* The lock of the socket orders this against the read of whoever pushes. */
	tp->bpf_tx_nonagle = nonagle;
	ext = tp->bpf_tx_ext;
	if (ext) {
		/*
		 * The fold. A push of the socket is under way: it waits, an executor has it,
		 * or the kernel takes it back. Whoever ends it takes the lock of the socket
		 * only once the link is idle, so it sees the data of this request.
		 */
		if (!bpf_coro_link_idle(&ext->link)) {
			ret = 1;
			goto out;
		}
		ext->lent = false;
		ext->handed = false;
	}
	static_call(tcp_tx_ext_push_call)(sk);
	/* push() may have given the socket what it lends. */
	ext = tp->bpf_tx_ext;
	ret = ext && ext->handed;
out:
	rcu_read_unlock();
	return ret;
}

/* The socket is freed, so no push of it is under way. */
void tcp_bpf_tx_ext_free(struct sock *sk)
{
	struct tcp_bpf_tx_ext *ext = tcp_sk(sk)->bpf_tx_ext;

	if (likely(!ext))
		return;
	WARN_ON_ONCE(!bpf_coro_link_idle(&ext->link));
	kfree(ext);
}

/*
 * The keeper gives a push back: its lease ran out, the thread that served the instance
 * ended, an executor dropped its continuation, or the extension is detached. The drop path
 * of the queue hands the push back, so the kernel pushes here, in a kworker, as the owner of
 * the push would have.
 */
static void tcp_tx_ext_handback(struct bpf_coro_instance *inst, struct bpf_coro_link *link,
				enum bpf_coro_queue_cause cause)
{
	struct sock *sk = container_of(link, struct tcp_bpf_tx_ext, link)->sk;

	local_bh_disable();
	tcp_bpf_tx_push_bh(sk);
	local_bh_enable();
}

__bpf_kfunc_start_defs();

/**
 * bpf_coro_frame_alloc_sock - the coroutine frame of a push, in memory of its socket
 * @size__k: the size of the frame, which the verifier checked against TCP_BPF_TX_FRAME
 * @sk__coro_host: the invocation, at the node "owed"
 * @aux: the program
 *
 * The frame is there for as long as the program has the socket, and nothing frees it.
 * Returns the frame. Returns NULL if the socket has no memory to lend and gets none, for a
 * program whose last reference is gone, and for a push() that has its frame already. A
 * second frame would be the memory of the first one, and the verifier tracks them as two
 * frames. The program ends the invocation with bpf_tcp_tx_push() then.
 */
__bpf_kfunc void *bpf_coro_frame_alloc_sock(u64 size__k, struct sock *sk__coro_host,
					    struct bpf_prog_aux *aux)
{
	struct tcp_sock *tp = tcp_sk(sk__coro_host);
	struct tcp_bpf_tx_ext *ext = tp->bpf_tx_ext;

	if (unlikely(!ext)) {
		/* The caller may be softirq. The socket has the memory until it is freed. */
		ext = kzalloc(sizeof(*ext), GFP_ATOMIC | __GFP_NOWARN);
		if (!ext)
			return NULL;
		ext->sk = sk__coro_host;
		/* An executor reads the pointer once it has a continuation, without the lock. */
		WRITE_ONCE(tp->bpf_tx_ext, ext);
	}
	if (ext->lent)
		return NULL;
	ext->lent = true;
	return bpf_coro_frame_in(ext->frame, aux);
}

/**
 * bpf_tcp_tx_enqueue - suspend the push of a socket into the queue "xmit"
 * @frame__coro_defer: the frame of the push, from bpf_coro_frame_alloc_sock(), with the
 *	invocation in one of its slots
 * @queue: the index of the instance, below TCP_BPF_TX_QUEUES
 * @aux: the program
 *
 * The edge from "owed" to "handed". The kernel keeps the frame in the socket, and the
 * caller of push() returns without a push. A program that serves @queue takes the
 * continuation out with bpf_tcp_tx_dequeue(). The kfunc wakes nobody. The program can read
 * after it whether its executor looks at the queue, and wake it with bpf_task_wake() if not.
 * An executor stores that it stops looking and then asks with bpf_tcp_tx_dequeue() once
 * more. Then it finds the push, or the program finds what it stored.
 *
 * The push does not wait if @queue is out of range, if the lease of an earlier push ran
 * out in that instance and no program has asked it for a continuation since, or if the
 * program is going away. The invocation ends by the drop path then, which at "owed" is the
 * caller: it pushes when push() has returned.
 */
__bpf_kfunc void bpf_tcp_tx_enqueue(void *frame__coro_defer, u32 queue, struct bpf_prog_aux *aux)
{
	struct tcp_bpf_tx_ext *ext = tcp_tx_ext_of(frame__coro_defer);
	struct sock *sk = ext->sk;

	if (queue >= TCP_BPF_TX_QUEUES)
		return;
	queue = array_index_nospec(queue, TCP_BPF_TX_QUEUES);
	/* The reference of the pending push. An executor may take the push out at once. */
	sock_hold(sk);
	if (bpf_coro_queue_enqueue_hosted(&tcp_tx_ext_queues[queue].inst, &ext->link,
					  frame__coro_defer, 0, aux->prog)) {
		__sock_put(sk);
		return;
	}
	/* The caller of push() holds the socket still, so nobody has pushed yet. */
	ext->handed = true;
}

/**
 * bpf_tcp_tx_dequeue - take a continuation out of the queue "xmit"
 * @queue: the index of the instance, below TCP_BPF_TX_QUEUES
 * @aux: the program
 *
 * The caller has bottom halves off: it is in the region of bpf_local_bh_disable(). It calls
 * the continuation there, at "handed", or drops it with bpf_tcp_tx_drop(). It does not
 * sleep with the continuation.
 *
 * Returns the continuation of the push that has waited longest among those that the caller
 * may resume: it is bound to the program of their push(), see
 * bpf_coro_prog_resumed_by(). NULL if there is none, and for a @queue out of range.
 */
__bpf_kfunc struct bpf_tcp_tx_cont *bpf_tcp_tx_dequeue(u32 queue, struct bpf_prog_aux *aux)
{
	struct bpf_coro_link *link;

	if (queue >= TCP_BPF_TX_QUEUES)
		return NULL;
	queue = array_index_nospec(queue, TCP_BPF_TX_QUEUES);
	link = bpf_coro_queue_dequeue(&tcp_tx_ext_queues[queue].inst, aux);
	return link ? link->frame : NULL;
}

/**
 * bpf_tcp_tx_drop - give a continuation of the queue "xmit" back unresumed
 * @cont: the continuation, from bpf_tcp_tx_dequeue()
 *
 * The invocation ends by the drop path of the queue: the kernel pushes from a kworker. The
 * landing pad of a program that is stopped with a continuation calls this.
 */
__bpf_kfunc void bpf_tcp_tx_drop(struct bpf_tcp_tx_cont *cont)
{
	bpf_coro_queue_drop(&tcp_tx_ext_of(cont)->link);
}

/**
 * bpf_tcp_tx_push - end the invocation: push the unsent data of a socket
 * @sk: the invocation, at "owed" in push(), or at "handed"
 *
 * At "owed" the caller of push() holds the socket. It pushes when push() has returned,
 * with its own arguments, as it does without an extension.
 *
 * At "handed" the kfunc pushes, with bottom halves off: it takes the lock of the socket and
 * sends what the socket may send, with the nonagle of the last request. If the owner has
 * the socket, the owner pushes when it lets go, see tcp_release_cb(). The kfunc drops the
 * reference of the pending push, so the program has no socket and no frame afterwards.
 *
 * It is the one end of the path. A continuation calls it, the destroy function of a frame
 * that a program calls, and the landing pad of either and of push().
 */
__bpf_kfunc void bpf_tcp_tx_push(struct sock *sk)
{
	struct tcp_bpf_tx_ext *ext = READ_ONCE(tcp_sk(sk)->bpf_tx_ext);

	/*
	 * At "owed". The keeper has nothing of the socket while push() runs, and it has the
	 * push while a function of the frame runs, see bpf_coro_link_idle().
	 */
	if (!ext || bpf_coro_link_idle(&ext->link))
		return;
	/*
	 * At "handed". The link is idle from here on, and only then is the write queue
	 * looked at: a request that found the link busy has left data that the look sees,
	 * and one that comes later enters push().
	 */
	if (WARN_ON_ONCE(!bpf_coro_queue_done(&ext->link)))
		return;
	tcp_bpf_tx_push_bh(sk);
}

__bpf_kfunc_end_defs();

static void bpf_tcp_tx_ops__push(struct sock *sk__ref)
{
}

static struct bpf_tcp_tx_ops __bpf_tcp_tx_ops_stubs = {
	.push = bpf_tcp_tx_ops__push,
};

/*
 * The kfuncs of the path "tcp_tx". The graph says which of them a program may call, and at
 * which node. push() is a struct_ops program, and a continuation is verified as code of a
 * syscall program, which is what takes it out of the queue. So the set is registered for
 * both types.
 */
BTF_KFUNCS_START(tcp_tx_ext_kfunc_ids)
BTF_ID_FLAGS(func, bpf_coro_frame_alloc_sock, KF_ACQUIRE | KF_RET_NULL | KF_IMPLICIT_ARGS)
BTF_ID_FLAGS(func, bpf_tcp_tx_enqueue, KF_CORO_ENQ | KF_IMPLICIT_ARGS)
BTF_ID_FLAGS(func, bpf_tcp_tx_dequeue, KF_CORO_DEQ | KF_ACQUIRE | KF_RET_NULL | KF_IMPLICIT_ARGS)
BTF_ID_FLAGS(func, bpf_tcp_tx_drop, KF_RELEASE)
BTF_ID_FLAGS(func, bpf_tcp_tx_push, KF_RELEASE)
BTF_KFUNCS_END(tcp_tx_ext_kfunc_ids)

BTF_ID_LIST_SINGLE(tcp_tx_ext_alloc_id, func, bpf_coro_frame_alloc_sock)

static const struct btf_kfunc_id_set tcp_tx_ext_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &tcp_tx_ext_kfunc_ids,
};

static const struct bpf_verifier_ops bpf_tcp_tx_verifier_ops = {
	.get_func_proto = bpf_base_func_proto,
	.is_valid_access = bpf_tracing_btf_ctx_access,
};

static int bpf_tcp_tx_ops_init(struct btf *btf)
{
	return 0;
}

static int bpf_tcp_tx_ops_init_member(const struct btf_type *t, const struct btf_member *member,
				      void *kdata, const void *udata)
{
	return 0;
}

static int bpf_tcp_tx_ops_validate(void *kdata)
{
	struct bpf_tcp_tx_ops *ops = kdata;

	return ops->push ? 0 : -EINVAL;
}

static int bpf_tcp_tx_ops_reg(void *kdata, struct bpf_link *link)
{
	struct bpf_tcp_tx_ops *ops = kdata;
	int i, err = 0;

	mutex_lock(&tcp_tx_ext_mutex);
	if (rcu_access_pointer(tcp_tx_ext_ops)) {
		err = -EBUSY;
		goto out;
	}
	/* A detach closes the instances. This also ends a stall that the last one left. */
	for (i = 0; i < TCP_BPF_TX_QUEUES; i++)
		bpf_coro_instance_open(&tcp_tx_ext_queues[i].inst);
	/* Before a socket can enter. */
	static_call_update(tcp_tx_ext_push_call, ops->push);
	rcu_assign_pointer(tcp_tx_ext_ops, ops);
	static_branch_enable(&tcp_tx_ext_key);
out:
	mutex_unlock(&tcp_tx_ext_mutex);
	return err;
}

/* Take the extension off the path. With tcp_tx_ext_mutex. */
static void tcp_tx_ext_detach(void)
{
	bool wait = false;
	int i;

	static_branch_disable(&tcp_tx_ext_key);
	rcu_assign_pointer(tcp_tx_ext_ops, NULL);
	/* No push() runs any more, and none begins. So nothing suspends into the queue. */
	synchronize_rcu();
	static_call_update(tcp_tx_ext_push_call, tcp_tx_ext_no_push);
	/*
	 * The programs go away. The kernel takes back every push that waits, and pushes.
	 * It waits for the continuations that executors have in their hands: each is called
	 * or dropped at once, because a program does not sleep with one.
	 */
	for (i = 0; i < TCP_BPF_TX_QUEUES; i++)
		wait |= bpf_coro_instance_shut(&tcp_tx_ext_queues[i].inst);
	/*
	 * One wait for all the instances: for the kfuncs that still end a push that an
	 * executor took out, see bpf_coro_instance_shut(). None of them runs for this
	 * attachment when the detach returns.
	 */
	if (wait)
		bpf_coro_queue_synchronize(&tcp_tx_ext_xmit);
}

static void bpf_tcp_tx_ops_unreg(void *kdata, struct bpf_link *link)
{
	mutex_lock(&tcp_tx_ext_mutex);
	if (rcu_access_pointer(tcp_tx_ext_ops) == kdata)
		tcp_tx_ext_detach();
	mutex_unlock(&tcp_tx_ext_mutex);
}

static struct bpf_struct_ops bpf_bpf_tcp_tx_ops = {
	.verifier_ops = &bpf_tcp_tx_verifier_ops,
	.reg = bpf_tcp_tx_ops_reg,
	.unreg = bpf_tcp_tx_ops_unreg,
	.validate = bpf_tcp_tx_ops_validate,
	.init_member = bpf_tcp_tx_ops_init_member,
	.init = bpf_tcp_tx_ops_init,
	.name = "bpf_tcp_tx_ops",
	.cfi_stubs = &__bpf_tcp_tx_ops_stubs,
	.owner = THIS_MODULE,
};

/* The graph comes first: no program must get a socket before the verifier knows the graph. */
static int __init tcp_tx_ext_init(void)
{
	int i, ret;

	ret = bpf_computation_graph_register(&tcp_tx_graph);
	ret = ret ?: bpf_coro_queue_init(&tcp_tx_ext_xmit);
	if (ret)
		return ret;
	for (i = 0; i < TCP_BPF_TX_QUEUES; i++)
		bpf_coro_instance_init(&tcp_tx_ext_queues[i].inst, &tcp_tx_ext_xmit);
	ret = register_btf_kfunc_id_set(BPF_PROG_TYPE_STRUCT_OPS, &tcp_tx_ext_kfunc_set);
	ret = ret ?: register_btf_kfunc_id_set(BPF_PROG_TYPE_SYSCALL, &tcp_tx_ext_kfunc_set);
	ret = ret ?: bpf_coro_register_host_type(tcp_tx_ext_alloc_id[0], TCP_BPF_TX_FRAME, false,
						 BPF_PROG_TYPE_SYSCALL);
	return ret ?: register_bpf_struct_ops(&bpf_bpf_tcp_tx_ops, bpf_tcp_tx_ops);
}
late_initcall(tcp_tx_ext_init);
