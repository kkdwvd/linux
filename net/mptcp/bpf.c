// SPDX-License-Identifier: GPL-2.0
/* Multipath TCP
 *
 * Copyright (c) 2020, Tessares SA.
 * Copyright (c) 2022, SUSE.
 *
 * Author: Nicolas Rybowski <nicolas.rybowski@tessares.net>
 */

#define pr_fmt(fmt) "MPTCP: " fmt

#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/filter.h>
#include <net/sock_copy.h>
#include "protocol.h"

struct mptcp_sock *bpf_mptcp_sock_from_subflow(struct sock *sk)
{
	if (sk && sk_fullsock(sk) && sk_is_tcp(sk) && sk_is_mptcp(sk))
		return mptcp_sk(mptcp_subflow_ctx(sk)->conn);

	return NULL;
}

BTF_SET8_START(bpf_mptcp_fmodret_ids)
BTF_ID_FLAGS(func, update_socket_protocol)
BTF_SET8_END(bpf_mptcp_fmodret_ids)

static const struct btf_kfunc_id_set bpf_mptcp_fmodret_set = {
	.owner = THIS_MODULE,
	.set   = &bpf_mptcp_fmodret_ids,
};

__bpf_kfunc_start_defs();

/**
 * bpf_sock_copy_sock_bind - Split the copy of the sends of a sockops program's connection
 * @skops: the program's context, a subflow of an MPTCP connection
 * @first: the first of the copy queues the sends split over, or negative for none
 * @nr: how many queues from @first, at most SOCK_COPY_MAX
 *
 * Takes effect at the connection's next send. A send of SOCK_COPY_MIN or more
 * is then copied in pieces: by the sender, and by the BPF threads at which the
 * extension that is attached as bpf_sock_copy_ops places them.
 *
 * @first and @nr are the label of the connection, which the extension reads in
 * the copy of a send. The kernel does not know which thread serves a queue.
 * Without bpf_sock_copy_ops.run() it cuts @nr pieces besides the sender's.
 * With @nr 0, or with no extension, the sender copies everything by itself
 * through the pages it pins.
 *
 * The graph of the path "sock_copy" lists the kfunc, see
 * net/core/sock_copy_graph.h. The verifier loads a program that calls it for a
 * task with CAP_NET_ADMIN, as it loads the extension.
 *
 * Return: 0 on success, -EINVAL if a queue is out of range, -EOPNOTSUPP if
 * the socket is not a subflow of an MPTCP connection.
 */
__bpf_kfunc int bpf_sock_copy_sock_bind(struct bpf_sock_ops_kern *skops, s32 first, u32 nr)
{
	struct mptcp_subflow_context *subflow;
	struct sock *sk = skops->sk;

	if (first >= SOCK_COPY_QUEUES || nr > SOCK_COPY_MAX || (first >= 0 && first + nr > SOCK_COPY_QUEUES))
		return -EINVAL;
	if (!sk || !sk_fullsock(sk) || !sk_is_tcp(sk) || !sk_is_mptcp(sk))
		return -EOPNOTSUPP;
	subflow = mptcp_subflow_ctx(sk);
	if (!subflow || !subflow->conn)
		return -EOPNOTSUPP;
	mptcp_set_copy(mptcp_sk(subflow->conn), first < 0 ? 0 : SOCK_COPY_CONF(first, nr));
	return 0;
}

/**
 * bpf_mptcp_push_by_executor - Leave the pushes of a connection's sends to the takes of its subflows
 * @skops: the program's context, a subflow of an MPTCP connection
 * @flags: 1 to leave them, 0 to stop
 *
 * Takes effect at the connection's next send. A send then does not push. It
 * starts a take for each subflow that the scheduler picks, and the extension
 * that is attached, a struct bpf_mptcp_take_ops, places the take at a BPF
 * thread, which pushes the subflow's data, see net/mptcp/take.c. The sender
 * pushes a subflow that the extension leaves to it, and every subflow while no
 * extension is attached. A send whose copy is split (bpf_sock_copy_sock_bind())
 * pushes by itself.
 *
 * The graph of the path "mptcp_take" lists the kfunc, see
 * net/mptcp/take_graph.h. The verifier loads a program that calls it for a
 * task with CAP_NET_ADMIN, as it loads the extension.
 *
 * Return: 0 on success, -EINVAL for flags other than 0 and 1, -EOPNOTSUPP if
 * the socket is not a subflow of an MPTCP connection.
 */
__bpf_kfunc int bpf_mptcp_push_by_executor(struct bpf_sock_ops_kern *skops, u32 flags)
{
	struct mptcp_subflow_context *subflow;
	struct sock *sk = skops->sk;

	if (flags > 1)
		return -EINVAL;
	if (!sk || !sk_fullsock(sk) || !sk_is_tcp(sk) || !sk_is_mptcp(sk))
		return -EOPNOTSUPP;
	subflow = mptcp_subflow_ctx(sk);
	if (!subflow || !subflow->conn)
		return -EOPNOTSUPP;
	mptcp_set_take(mptcp_sk(subflow->conn), flags);
	return 0;
}

__bpf_kfunc_end_defs();

BTF_KFUNCS_START(bpf_mptcp_sock_kfunc_ids)
BTF_ID_FLAGS(func, bpf_sock_copy_sock_bind)
BTF_ID_FLAGS(func, bpf_mptcp_push_by_executor)
BTF_KFUNCS_END(bpf_mptcp_sock_kfunc_ids)

/* A kfunc of this set takes no invocation, so it is no edge of a graph. The
 * graph of the path that a connection asks for lists it, and a program that
 * calls it takes part in that path: the verifier loads it for a task with the
 * capability that the graph states. So the set has no filter.
 */
static const struct btf_kfunc_id_set bpf_mptcp_sock_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &bpf_mptcp_sock_kfunc_ids,
};

static int __init bpf_mptcp_kfunc_init(void)
{
	return register_btf_fmodret_id_set(&bpf_mptcp_fmodret_set) ?:
	       register_btf_kfunc_id_set(BPF_PROG_TYPE_SOCK_OPS, &bpf_mptcp_sock_kfunc_set);
}
late_initcall(bpf_mptcp_kfunc_init);
