// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

#include <linux/bpf.h>
#include <linux/bpf_verifier.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/capability.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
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
 * same way. The push runs on the CPU of whoever asks for it. The kernel calls an extension
 * for each push of a socket in scope, where it called tcp_write_xmit() for new data: in
 * __tcp_push_pending_frames(), tcp_push_one() and tcp_tsq_write(), through
 * tcp_bpf_tx_defer(). The write queue, the socket lock and the push itself stay the
 * kernel's.
 *
 * net/ipv4/tcp_bpf_tx_graph.h has the graph, and says what a program may do at each node.
 * The verifier holds every program to it, see Documentation/bpf/computation_graph.rst. An
 * invocation is one push that the kernel owes the socket. bpf_tcp_tx_push() ends the
 * invocation in push(), and the caller pushes when push() has returned.
 *
 * Scope. A sockops program labels a socket with bpf_tcp_tx_sock_bind(), and the pushes of
 * a socket with a label enter the extension. The label is tcp_sock::bpf_tx_queue, which the
 * extension reads and gives a meaning. While an extension is attached, the threads and the
 * modes of the xmit queues in net/ipv4/tcp_bpf_tx.c decide nothing.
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

DEFINE_STATIC_KEY_FALSE(tcp_tx_ext_key);

static void tcp_tx_ext_no_push(struct sock *sk)
{
}

/* push() of the extension that is attached */
DEFINE_STATIC_CALL(tcp_tx_ext_push_call, tcp_tx_ext_no_push);

static DEFINE_MUTEX(tcp_tx_ext_mutex);
static const struct bpf_tcp_tx_ops __rcu *tcp_tx_ext_ops;

/**
 * tcp_tx_ext_enter - start an invocation of the path "tcp_tx"
 * @sk: a socket with a label. The caller holds it, and is about to push its unsent data.
 * @nonagle: how the caller would push
 *
 * The program ends the invocation before it returns. The verifier checked that, so nothing
 * checks it here.
 *
 * Returns 0 if the caller pushes. Returns a negative value if no extension is attached.
 */
int tcp_tx_ext_enter(struct sock *sk, int nonagle)
{
	int ret = -ENOENT;

	/* tcp_tx_ext_detach() waits for this read section. */
	rcu_read_lock();
	if (unlikely(!rcu_dereference(tcp_tx_ext_ops)))
		goto out;
	static_call(tcp_tx_ext_push_call)(sk);
	ret = 0;
out:
	rcu_read_unlock();
	return ret;
}

__bpf_kfunc_start_defs();

/**
 * bpf_tcp_tx_push - end the invocation: push the unsent data of a socket
 * @sk: the invocation, at "owed" in push()
 *
 * At "owed" the caller of push() holds the socket. It pushes when push() has returned,
 * with its own arguments, as it does without an extension.
 */
__bpf_kfunc void bpf_tcp_tx_push(struct sock *sk)
{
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
 * which node. push() is a struct_ops program.
 */
BTF_KFUNCS_START(tcp_tx_ext_kfunc_ids)
BTF_ID_FLAGS(func, bpf_tcp_tx_push, KF_RELEASE)
BTF_KFUNCS_END(tcp_tx_ext_kfunc_ids)

/*
 * The extension gets the pushes of every socket with a label, whoever owns the socket. So
 * a program may call these kfuncs only if its loader has CAP_NET_ADMIN in the initial user
 * namespace, as for the kfuncs in net/ipv4/tcp_bpf_tx.c.
 */
static int tcp_tx_ext_kfunc_filter(const struct bpf_prog *prog, u32 kfunc_id)
{
	if (!btf_id_set8_contains(&tcp_tx_ext_kfunc_ids, kfunc_id))
		return 0;
	return capable(CAP_NET_ADMIN) ? 0 : -EPERM;
}

static const struct btf_kfunc_id_set tcp_tx_ext_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &tcp_tx_ext_kfunc_ids,
	.filter = tcp_tx_ext_kfunc_filter,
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
	int err = 0;

	mutex_lock(&tcp_tx_ext_mutex);
	if (rcu_access_pointer(tcp_tx_ext_ops)) {
		err = -EBUSY;
		goto out;
	}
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
	static_branch_disable(&tcp_tx_ext_key);
	rcu_assign_pointer(tcp_tx_ext_ops, NULL);
	/* No push() runs any more, and none begins. */
	synchronize_rcu();
	static_call_update(tcp_tx_ext_push_call, tcp_tx_ext_no_push);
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
	int ret;

	ret = bpf_computation_graph_register(&tcp_tx_graph);
	ret = ret ?: register_btf_kfunc_id_set(BPF_PROG_TYPE_STRUCT_OPS, &tcp_tx_ext_kfunc_set);
	return ret ?: register_bpf_struct_ops(&bpf_bpf_tcp_tx_ops, bpf_tcp_tx_ops);
}
late_initcall(tcp_tx_ext_init);
