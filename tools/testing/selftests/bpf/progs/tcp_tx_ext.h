/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __TCP_TX_EXT_H
#define __TCP_TX_EXT_H

/* What the extension of progs/tcp_tx_ext.c does with a push, see prog_tests/tcp_tx_ext.c */
enum tcp_tx_ext_mode {
	MODE_INLINE,	/* ends it: the caller pushes */
	MODE_ENQUEUE,	/* suspends it into the queue "xmit", and wakes nobody */
	MODE_WAKE,	/* suspends it and wakes the executor */
	MODE_OWNED,	/* suspends it, wakes the executor and waits for it with the socket */
	MODE_THROWS,	/* is stopped by the kernel with the frame in hand */
};

/* What the continuation of a push does at the executor */
enum tcp_tx_ext_cont {
	CONT_PUSH,	/* pushes */
	CONT_THROWS,	/* is stopped by the kernel before the push */
};

/* The context of the syscall programs */
struct tcp_tx_ext_args {
	__u32 queue;
};

#endif
