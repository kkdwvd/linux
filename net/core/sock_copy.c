// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

#include <linux/cache.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/uio.h>
#include <net/sock_copy.h>

/*
 * The copy of a send, split into pieces.
 *
 * A send copies the data of its caller into the buffers of the socket. It does that in the
 * system call of the caller, with the socket locked, on one CPU. A socket can ask for a
 * split copy: its protocol keeps a SOCK_COPY_CONF() for it. The copy of a large send of such
 * a socket is cut into pieces that do not depend on the caller, so that other threads than
 * the sender can copy them.
 *
 * Pinning. The step that may fault and sleep stays with the caller. It pins the pages of
 * its buffer before anything is planned, a batch at a time, see iov_iter_extract_pages(). A
 * piece then copies from pinned pages into the buffers of the socket through mappings of
 * the kernel. That does not fault and does not sleep, so any thread can run a piece. If the
 * pages of a batch cannot be pinned, the caller copies the batch from its own buffer, as a
 * send without the split does. The send fails where that copy faults, as it would have.
 *
 * Planning. The protocol runs its send as it does, but it plans where it would copy. It
 * hands sock_copy_plan() the destination, and the iterator of the caller moves on as if the
 * data had been copied. The protocol calls sock_copy_run() before the data of the socket
 * can be read: at every push, and before any wait that lets go of the lock of the socket.
 * The lock is held from the plan to the copy, so nothing reads the buffers in between.
 *
 * A run. sock_copy_run() copies what is planned and not copied. It cuts the bytes into the
 * piece of the sender and as many others as the label of the socket says. The sender copies
 * every piece.
 *
 * The protocol. A protocol compiles its send twice: as it is, and with the plan. A socket
 * that asks for the split gets a protocol with the second send, as sockmap and kTLS give a
 * socket a protocol of their own. The send of every other socket is the one that was
 * compiled before.
 */

static void sock_copy_unpin(struct sock_copy *copy)
{
	if (copy->unpin)
		unpin_user_pages(copy->pages, copy->nr_pages);
	copy->nr_pages = 0;
	copy->unpin = false;
}

/* Pin the next batch of the buffer of the caller. Returns false if nothing could be pinned. */
static bool sock_copy_pin(struct sock_copy *copy)
{
	struct page **pages = copy->pages;
	size_t offset, left, n;
	unsigned int nr = 0;
	ssize_t got;

	sock_copy_unpin(copy);
	copy->pinned = copy->planned = copy->done = 0;
	copy->nr_segs = 0;
	copy->unpin = iov_iter_extract_will_pin(&copy->rest);
	got = iov_iter_extract_pages(&copy->rest, &pages, SOCK_COPY_PAGES * PAGE_SIZE, SOCK_COPY_PAGES, 0,
				     &offset);
	if (got <= 0) {
		copy->unpin = false;
		return false;
	}
	for (left = got; left; left -= n, offset = 0) {
		n = min_t(size_t, PAGE_SIZE - offset, left);
		bvec_set_page(&copy->bvec[nr], copy->pages[nr], n, offset);
		nr++;
	}
	copy->nr_pages = nr;
	iov_iter_bvec(&copy->src, ITER_SOURCE, copy->bvec, nr, got);
	copy->pinned = got;
	return true;
}

/**
 * sock_copy_begin() - start a send whose copy is split
 * @conf: what the socket asks for, a SOCK_COPY_CONF()
 * @from: the data of the caller
 *
 * Context: process context, the socket locked. May sleep: it pins the first batch of the
 * buffer of the caller.
 *
 * Return: the copy. NULL if the send copies by itself: the socket asks for nothing, the
 * send is short or not from user memory, or nothing could be pinned or allocated.
 */
struct sock_copy *sock_copy_begin(u32 conf, struct iov_iter *from)
{
	struct sock_copy *copy;

	if (!conf || !user_backed_iter(from) || iov_iter_count(from) < SOCK_COPY_MIN)
		return NULL;
	copy = kmalloc(sizeof(*copy), GFP_KERNEL | __GFP_NOWARN);
	if (!copy)
		return NULL;
	copy->from = from;
	copy->rest = *from;
	copy->first = SOCK_COPY_FIRST(conf);
	copy->nr = min_t(u32, SOCK_COPY_NR(conf), SOCK_COPY_MAX);
	copy->native = false;
	copy->nr_pages = 0;
	copy->unpin = false;
	memset(copy->piece, 0, sizeof(copy->piece));
	if (!sock_copy_pin(copy)) {
		kfree(copy);
		return NULL;
	}
	return copy;
}

/**
 * sock_copy_plan() - plan the copy of the next @len bytes of the send to @dst
 * @copy: the copy of the send
 * @dst: where the bytes go, in a mapping of the kernel
 * @len: the number of bytes
 *
 * The iterator of the caller moves on by @len. The next sock_copy_run() copies the bytes.
 * Once the rest of the buffer could not be pinned, the caller copies them here.
 *
 * Return: 0. -EFAULT where that copy of the caller faults.
 */
int sock_copy_plan(struct sock_copy *copy, void *dst, size_t len)
{
	while (len) {
		size_t n;

		if (copy->native)
			return copy_from_iter_full(dst, len, copy->from) ? 0 : -EFAULT;
		if (copy->planned == copy->pinned) {
			sock_copy_run(copy);
			if (!sock_copy_pin(copy)) {
				copy->native = true;
				continue;
			}
		}
		if (copy->nr_segs == SOCK_COPY_SEGS) {
			sock_copy_run(copy);
			copy->nr_segs = 0;
		}
		n = min(len, copy->pinned - copy->planned);
		copy->seg[copy->nr_segs].dst = dst;
		copy->seg[copy->nr_segs].off = copy->planned;
		copy->seg[copy->nr_segs].len = n;
		copy->nr_segs++;
		copy->planned += n;
		iov_iter_advance(copy->from, n);
		dst += n;
		len -= n;
	}
	return 0;
}

/*
 * Copy a piece: from the pinned pages to the segments that it covers. It does not fault and
 * does not sleep.
 */
static void sock_copy_piece_run(struct sock_copy_piece *piece)
{
	struct sock_copy *copy = piece->copy;
	size_t off = piece->off, left = piece->len;
	struct iov_iter it = copy->src;
	unsigned int i = 0;

	iov_iter_advance(&it, off);
	while (copy->seg[i].off + copy->seg[i].len <= off)
		i++;
	while (left) {
		size_t skip = off - copy->seg[i].off;
		size_t n = min(copy->seg[i].len - skip, left);

		/* The pages are pinned, so all of it is copied. */
		WARN_ON_ONCE(copy_from_iter(copy->seg[i].dst + skip, n, &it) != n);
		off += n;
		left -= n;
		i++;
	}
}

/*
 * Cut what a run copies into the piece of the sender and @nr others at most. A piece has
 * SOCK_COPY_PIECE_MIN bytes or more, so a short run has fewer pieces. Each piece but the
 * last ends at a cache line of the batch.
 */
static void sock_copy_cut(struct sock_copy *copy, u32 nr)
{
	size_t total = copy->planned - copy->done, each, off;
	unsigned int pieces, i;

	pieces = clamp_t(size_t, total / SOCK_COPY_PIECE_MIN, 1, min_t(u32, nr, SOCK_COPY_MAX) + 1);
	each = round_up(DIV_ROUND_UP(total, pieces), L1_CACHE_BYTES);
	copy->piece[0].len = min(each, total);

	for (i = 1, off = copy->done + each; i < pieces && off < copy->planned; i++, off += each) {
		struct sock_copy_piece *piece = &copy->piece[i];

		piece->copy = copy;
		piece->off = off;
		piece->len = min(each, copy->planned - off);
		piece->index = i;
		copy->pieces = i + 1;
	}
}

/**
 * sock_copy_run() - copy what the send has planned and not copied
 * @copy: the copy of the send
 *
 * The bytes are cut into pieces, and the sender copies them. Returns when all are copied.
 *
 * Context: process context, the socket locked.
 */
void sock_copy_run(struct sock_copy *copy)
{
	size_t total = copy->planned - copy->done;
	unsigned int i;

	if (!total)
		return;
	/* The sender has all bytes until the run is cut. */
	copy->piece[0].copy = copy;
	copy->piece[0].off = copy->done;
	copy->piece[0].len = total;
	copy->pieces = 1;

	sock_copy_cut(copy, copy->nr);
	for (i = 0; i < copy->pieces; i++)
		sock_copy_piece_run(&copy->piece[i]);
	copy->done = copy->planned;
}

/**
 * sock_copy_end() - finish a send whose copy is split
 * @copy: the copy of the send, which is freed here
 *
 * Copies what is planned and not copied, and lets go of the pinned pages.
 */
void sock_copy_end(struct sock_copy *copy)
{
	sock_copy_run(copy);
	sock_copy_unpin(copy);
	kfree(copy);
}
