/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */
#ifndef _NET_SOCK_COPY_H
#define _NET_SOCK_COPY_H

#include <linux/bvec.h>
#include <linux/types.h>
#include <linux/uio.h>

/* The copy of a send, split into pieces. See net/core/sock_copy.c. */

/* The most pieces that one run cuts, besides the piece of the sender. */
#define SOCK_COPY_MAX		7
/* A send of fewer bytes is not split. A run cuts no piece of fewer bytes. */
#define SOCK_COPY_MIN		(64 << 10)
#define SOCK_COPY_PIECE_MIN	(16 << 10)
/* The pages that are pinned at a time: 1 MB of 4 KB pages. */
#define SOCK_COPY_PAGES		256
#define SOCK_COPY_SEGS		64

/*
 * The label of a socket: two numbers that the protocol keeps for it. The kernel cuts @nr
 * pieces besides the piece of the sender. @first is for whoever places the pieces.
 */
#define SOCK_COPY_CONF(first, nr)	((((first) + 1) << 8) | (nr))
#define SOCK_COPY_FIRST(conf)		(((conf) >> 8) - 1)
#define SOCK_COPY_NR(conf)		((conf) & 0xff)

struct sock_copy;

/**
 * struct sock_copy_piece - one piece of a run
 * @copy: the copy of the send
 * @off: the first byte of the piece, in the batch
 * @len: the number of bytes
 * @index: the number of the piece in its run, from 1. The sender has piece 0.
 */
struct sock_copy_piece {
	struct sock_copy *copy;
	size_t off, len;
	u32 index;
};

/* The copy of one send. */
struct sock_copy {
	struct iov_iter *from;		/* the caller's iterator, which is behind what is planned */
	struct iov_iter rest;		/* ahead of @from by what is pinned and not planned */
	struct iov_iter src;		/* the batch: the pages that are pinned now */
	size_t pinned, planned, done;	/* bytes of the batch */
	unsigned int nr_pages, nr_segs;
	bool unpin, native;
	u32 first, nr;
	unsigned int pieces;		/* the pieces of the run, with the piece of the sender */
	struct {
		void *dst;
		size_t off, len;
	} seg[SOCK_COPY_SEGS];
	struct sock_copy_piece piece[SOCK_COPY_MAX + 1];
	struct page *pages[SOCK_COPY_PAGES];
	struct bio_vec bvec[SOCK_COPY_PAGES];
};

#ifdef CONFIG_BPF_SYSCALL
struct sock_copy *sock_copy_begin(u32 conf, struct iov_iter *from);
int sock_copy_plan(struct sock_copy *copy, void *dst, size_t len);
void sock_copy_run(struct sock_copy *copy);
void sock_copy_end(struct sock_copy *copy);
#else
static inline struct sock_copy *sock_copy_begin(u32 conf, struct iov_iter *from)
{
	return NULL;
}

static inline int sock_copy_plan(struct sock_copy *copy, void *dst, size_t len)
{
	return -EOPNOTSUPP;
}

static inline void sock_copy_run(struct sock_copy *copy)
{
}

static inline void sock_copy_end(struct sock_copy *copy)
{
}
#endif

#endif /* _NET_SOCK_COPY_H */
