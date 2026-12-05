/* SPDX-License-Identifier: GPL-2.0 */
/*
 * What net/ipv4/tcp_bpf_tx.c and net/ipv4/tcp_bpf_tx_ext.c share: the extension that
 * decides where a push runs.
 */
#ifndef _NET_IPV4_TCP_BPF_TX_H
#define _NET_IPV4_TCP_BPF_TX_H

#include <linux/jump_label.h>
#include <linux/kconfig.h>

struct sock;

#ifdef CONFIG_BPF_JIT
DECLARE_STATIC_KEY_FALSE(tcp_tx_ext_key);
int tcp_tx_ext_enter(struct sock *sk, int nonagle);
#endif

/**
 * tcp_tx_ext_defer - let the extension on the path "tcp_tx" decide a push
 * @sk: a socket with a label, locked by the caller
 * @nonagle: how the caller would push
 *
 * Returns 0 if the caller pushes, and a negative value if no extension is attached.
 */
static inline int tcp_tx_ext_defer(struct sock *sk, int nonagle)
{
#ifdef CONFIG_BPF_JIT
	if (static_branch_unlikely(&tcp_tx_ext_key))
		return tcp_tx_ext_enter(sk, nonagle);
#endif
	return -1;
}

#endif /* _NET_IPV4_TCP_BPF_TX_H */
