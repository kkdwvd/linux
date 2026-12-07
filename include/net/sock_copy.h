/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */
#ifndef _NET_SOCK_COPY_H
#define _NET_SOCK_COPY_H

#include <linux/atomic.h>
#include <linux/bpf_computation_graph.h>
#include <linux/bpf_coro_queue.h>
#include <linux/bvec.h>
#include <linux/types.h>
#include <linux/uio.h>

/* The copy of a send, split into pieces that BPF threads copy. See net/core/sock_copy.c. */

/* The instances of the queue "copy". A program names one by its index. */
#define SOCK_COPY_QUEUES	64
/* The most pieces that one run cuts, besides the piece of the sender. */
#define SOCK_COPY_MAX		7
/* A send of fewer bytes is not split. A run cuts no piece of fewer bytes. */
#define SOCK_COPY_MIN		(64 << 10)
#define SOCK_COPY_PIECE_MIN	(16 << 10)
/* The pages that are pinned at a time: 1 MB of 4 KB pages. */
#define SOCK_COPY_PAGES		256
#define SOCK_COPY_SEGS		64
/* The largest coroutine frame that a piece lends, in bytes, behind the header of the frame. */
#define SOCK_COPY_PIECE_FRAME	56

/* What the runs of a send did, for the counters of the protocol. */
struct sock_copy_stats {
	u64 wait_ns;	/* the sender waited for the other pieces after its own */
	u32 runs;
	u32 taken;	/* pieces that the sender took back and copied */
};

/*
 * The label of a socket: two numbers that a sockops program sets and the extension reads,
 * see bpf_sock_copy_sock_bind(). Without bpf_sock_copy_ops.run() the kernel cuts @nr pieces
 * besides the piece of the sender.
 */
#define SOCK_COPY_CONF(first, nr)	((((first) + 1) << 8) | (nr))
#define SOCK_COPY_FIRST(conf)		(((conf) >> 8) - 1)
#define SOCK_COPY_NR(conf)		((conf) & 0xff)

struct sock_copy;
struct bpf_sock_copy_ops;

/**
 * struct sock_copy_piece - one piece of a run: the invocation of the path "sock_copy_piece"
 * @link: the place of the piece in an instance of the queue "copy". The keeper of the queue
 *	writes it, see <linux/bpf_coro_queue.h>.
 * @bpf_frame: the room for the coroutine frame of the piece and its header, see
 *	bpf_coro_frame_alloc_sock_copy_piece()
 * @copy: the copy of the send
 * @off: the first byte of the piece, in the batch
 * @len: the number of bytes
 * @index: the number of the piece in its run, from 1. The sender has piece 0.
 * @handed: the piece was suspended into a queue, so a thread or the keeper copies it. The
 *	sender copies a piece without it.
 *
 * A program reads @copy, @off, @len and @index.
 */
struct sock_copy_piece {
	struct bpf_coro_link link;
	u64 bpf_frame[(BPF_CORO_FRAME_HDR + SOCK_COPY_PIECE_FRAME) / sizeof(u64)];
	struct sock_copy *copy;
	size_t off, len;
	u32 index;
	bool handed;
};

/*
 * The copy of one send: the invocation of the path "sock_copy". A program reads @first and
 * @nr, the label of the socket, and @planned and @done: a run copies the bytes of the batch
 * from @done to @planned.
 */
struct sock_copy {
	struct iov_iter *from;		/* the caller's iterator, which is behind what is planned */
	struct iov_iter rest;		/* ahead of @from by what is pinned and not planned */
	struct iov_iter src;		/* the batch: the pages that are pinned now */
	size_t pinned, planned, done;	/* bytes of the batch */
	unsigned int nr_pages, nr_segs;
	bool unpin, native;
	u32 first, nr;
	struct sock_copy_stats *stats;
	const struct bpf_sock_copy_ops *ops;	/* the extension, while the run is in it */
	unsigned int pieces;		/* the pieces of the run, with the piece of the sender */
	atomic_t pending;		/* pieces that were suspended and are not copied */
	struct {
		void *dst;
		size_t off, len;
	} seg[SOCK_COPY_SEGS];
	struct sock_copy_piece piece[SOCK_COPY_MAX + 1];
	struct page *pages[SOCK_COPY_PAGES];
	struct bio_vec bvec[SOCK_COPY_PAGES];
	/*
	 * Without highmem: the runs of contiguous memory of the batch. A run is one folio or
	 * less. A piece copies each run with one memcpy().
	 */
	unsigned int nr_runs;
	struct {
		void *addr;
		size_t len;
	} run[SOCK_COPY_PAGES];
};

/**
 * struct bpf_sock_copy_ops - an extension that splits the copies of sends
 * @run: The kernel calls it with a run of a send's copy, at the node "planned" of the path
 *	"sock_copy". The program chooses the fan-out with bpf_sock_copy_cut() and ends the
 *	run with bpf_sock_copy_finish(). Optional: without it the kernel cuts as many pieces
 *	as the label of the socket says.
 * @piece: The kernel calls it with each piece of a run but the piece of the sender, at the
 *	node "cut" of the path "sock_copy_piece". The program offers the piece to a queue
 *	with bpf_sock_copy_enqueue(), or leaves it to the sender with
 *	bpf_sock_copy_piece_run().
 *
 * Both members run in the sender, in its system call, with the socket locked. They do not
 * sleep. net/core/sock_copy_graph.h has the graphs of the two paths.
 */
struct bpf_sock_copy_ops {
	void (*run)(struct sock_copy *copy);
	void (*piece)(struct sock_copy_piece *piece);
};

/* The handle of a continuation that bpf_sock_copy_dequeue() took out of the queue "copy". */
struct bpf_sock_copy_cont {
};

#ifdef CONFIG_BPF_SYSCALL
/* The keys of the paths "sock_copy" and "sock_copy_piece", see net/core/sock_copy_graph.h. */
DECLARE_BPF_COMPUTE_KEY(sock_copy);
DECLARE_BPF_COMPUTE_KEY(sock_copy_piece);

struct sock_copy *__sock_copy_begin(u32 conf, struct iov_iter *from,
				    struct sock_copy_stats *stats);
int sock_copy_plan(struct sock_copy *copy, void *dst, size_t len);
void sock_copy_run(struct sock_copy *copy);
void sock_copy_end(struct sock_copy *copy);

/**
 * sock_copy_begin() - start a send whose copy is split
 * @conf: what the socket asks for, a SOCK_COPY_CONF()
 * @from: the data of the caller
 * @stats: what the runs did is added here. Can be NULL.
 *
 * A send begins no split while no program that takes part in one of the two paths is
 * loaded. No extension is attached then, no thread serves a queue, and no sockops program
 * asks. A socket that asked before sends as it does without the split, and its send makes no
 * call for the split.
 *
 * Context: process context, the socket locked. May sleep: it pins the first batch of the
 * buffer of the caller.
 *
 * Return: the copy. NULL if the send copies by itself: no program of the paths is loaded,
 * the socket asks for nothing, the send is short or not from user memory, or nothing could
 * be pinned or allocated.
 */
static inline struct sock_copy *sock_copy_begin(u32 conf, struct iov_iter *from,
						struct sock_copy_stats *stats)
{
	if (!bpf_compute_path_active(sock_copy) && !bpf_compute_path_active(sock_copy_piece))
		return NULL;
	return __sock_copy_begin(conf, from, stats);
}
#else
static inline struct sock_copy *sock_copy_begin(u32 conf, struct iov_iter *from,
						struct sock_copy_stats *stats)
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
