// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

#include <linux/bpf.h>
#include <linux/bpf_computation_graph.h>
#include <linux/bpf_coro.h>
#include <linux/bpf_coro_queue.h>
#include <linux/bpf_verifier.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/cache.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/sched/clock.h>
#include <linux/slab.h>
#include <linux/uio.h>
#include <net/sock_copy.h>

#include "sock_copy_graph.h"

/*
 * The copy of a send, split into pieces that BPF threads copy.
 *
 * A send copies the data of its caller into the buffers of the socket. It does that in the
 * system call of the caller, with the socket locked, on one CPU. A socket can ask for a
 * split copy: its protocol keeps a SOCK_COPY_CONF(), which a sockops program sets. The copy
 * of a large send of such a socket is cut into pieces. The sender copies one piece, and an
 * extension places the others at BPF threads, which copy them at the same time.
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
 * A run. sock_copy_run() copies what is planned and not copied. It is one invocation of the
 * path "sock_copy", and each piece but the piece of the sender is one invocation of the
 * path "sock_copy_piece". net/core/sock_copy_graph.h has the two graphs, and says what a
 * program may do at each node. The verifier holds every program to them, see
 * Documentation/bpf/computation_graph.rst. An extension is a struct bpf_sock_copy_ops:
 *
 *	run(copy):
 *		bpf_sock_copy_cut(copy, nr);		the kernel calls piece() for each piece
 *		bpf_sock_copy_finish(copy);		the join
 *	piece(piece):
 *		frame = bpf_coro_frame_alloc_sock_copy_piece(size, piece);
 *		if (bpf_sock_copy_enqueue(frame, queue))
 *			return;				the piece waits for a thread
 *		bpf_sock_copy_piece_run(piece);		declined: the sender copies it
 *	the continuation of the frame, which a thread calls:
 *		bpf_sock_copy_piece_run(piece);		the thread copies the piece
 *
 * The join. The sender does not return before every piece is copied. It copies its own
 * piece and the pieces that were left to it. Then it waits for the others, see
 * sock_copy_join(). A piece that is still pending in its queue SOCK_COPY_KEEP_NS later goes
 * back to the sender, which copies it. So a thread that is slow or asleep costs the sender
 * that wait and no more. The sender waits for a piece that a thread took out: the thread
 * does not sleep with it, and copies it or drops it.
 *
 * The queue "copy". The keeper of the kernel keeps it, see <linux/bpf_coro_queue.h>. It has
 * SOCK_COPY_QUEUES instances, and a program names one by its index. The extension chooses
 * the thread that serves an instance. An instance holds SOCK_COPY_QUEUE_CAP pieces and
 * declines the next one. A thread takes a continuation out with bpf_sock_copy_dequeue(), and
 * calls it or drops it with bpf_sock_copy_drop(). The frame of a piece is in the piece, so
 * the kernel can take a pending piece back without the program. The threads hold nothing of
 * a socket.
 *
 * A thread that ends. The keeper remembers the server of an instance: the BPF thread that
 * last found it empty, as a thread does that asks until nothing is left before it parks.
 * When the body of that thread ends, the keeper gives back the pieces that are pending in
 * the instance, and the kernel copies them, see sock_copy_dropped(). The instance declines
 * every piece from then on, until a program asks it for a continuation again. So a server
 * that is gone costs a sender no wait: the sender copies what the instance declines. A
 * thread that never found the instance empty is not its server. The pieces that it leaves
 * behind wait for their senders, which take them back at the join. The path has no code for
 * this.
 *
 * The protocol. A protocol compiles its send twice: as it is, and with the plan. A socket
 * that asks for the split gets a protocol with the second send, as sockmap and kTLS give a
 * socket a protocol of their own. The send of every other socket is the one that was
 * compiled before.
 *
 * No program. A socket keeps what it asked for when the programs are gone. Each graph names
 * a static key, which is on while a program that takes part in its path is loaded: a
 * member, a program whose threads serve a queue, a sockops program that asks. While both
 * keys are off, the second send begins no split and copies as the first does, see
 * sock_copy_begin().
 */

/* The extension. One is attached at a time. */
static struct bpf_sock_copy_ops __rcu *sock_copy_ops;
/* Serializes the attachment of extensions, and the closing of the instances. */
static DEFINE_MUTEX(sock_copy_mutex);

static void sock_copy_dropped(struct bpf_coro_instance *inst, struct bpf_coro_link *link,
			      enum bpf_coro_queue_cause cause);

/* The queue "copy" of the graph, as the keeper keeps it. */
static struct bpf_coro_queue sock_copy_kept = {
	.graph = &sock_copy_piece_graph,
	.queue = PIECE_Q_COPY,
	.drop = sock_copy_dropped,
};

/* The instances of the queue. Senders and threads of different instances share no line. */
static struct sock_copy_queue {
	struct bpf_coro_instance inst;
} ____cacheline_aligned_in_smp sock_copy_queues[SOCK_COPY_QUEUES];

/*
 * How long a piece stays pending once its sender is at the join: the keep of the batch, which
 * the graph states.
 */
static u64 sock_copy_keep_ns __ro_after_init;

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

	/*
	 * The direct map is contiguous where the memory is: the pages of a folio, and any
	 * others that happen to be next to each other.
	 */
	copy->nr_runs = 0;
	if (!IS_ENABLED(CONFIG_HIGHMEM)) {
		unsigned int i, r = 0;

		for (i = 0; i < nr; i++) {
			void *addr = page_address(copy->bvec[i].bv_page) + copy->bvec[i].bv_offset;

			if (r && copy->run[r - 1].addr + copy->run[r - 1].len == addr) {
				copy->run[r - 1].len += copy->bvec[i].bv_len;
				continue;
			}
			copy->run[r].addr = addr;
			copy->run[r].len = copy->bvec[i].bv_len;
			r++;
		}
		copy->nr_runs = r;
	}
	return true;
}

/*
 * Start a send whose copy is split, see sock_copy_begin(), which calls this while a program
 * of the paths is loaded.
 */
struct sock_copy *__sock_copy_begin(u32 conf, struct iov_iter *from,
				    struct sock_copy_stats *stats)
{
	struct sock_copy *copy;

	if (!conf || !user_backed_iter(from) || iov_iter_count(from) < SOCK_COPY_MIN)
		return NULL;
	copy = kmalloc(sizeof(*copy), GFP_KERNEL | __GFP_NOWARN);
	if (!copy)
		return NULL;
	copy->from = from;
	copy->rest = *from;
	copy->stats = stats;
	copy->first = SOCK_COPY_FIRST(conf);
	copy->nr = min_t(u32, SOCK_COPY_NR(conf), SOCK_COPY_MAX);
	copy->ops = NULL;
	copy->native = false;
	copy->nr_pages = 0;
	copy->unpin = false;
	/* An idle link is zero. The keeper writes the links from here on. */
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
	struct iov_iter it;
	unsigned int i = 0;

	if (copy->nr_runs) {
		size_t base = 0;
		unsigned int r = 0;

		/*
		 * One memcpy() for each stretch that is in one run and one segment. The
		 * iterator would make one for each page.
		 */
		while (base + copy->run[r].len <= off)
			base += copy->run[r++].len;
		while (copy->seg[i].off + copy->seg[i].len <= off)
			i++;
		while (left) {
			size_t sskip = off - copy->seg[i].off, rskip = off - base;
			size_t n = min3(left, copy->seg[i].len - sskip, copy->run[r].len - rskip);

			memcpy(copy->seg[i].dst + sskip, copy->run[r].addr + rskip, n);
			off += n;
			left -= n;
			if (off == copy->seg[i].off + copy->seg[i].len)
				i++;
			if (off == base + copy->run[r].len)
				base += copy->run[r++].len;
		}
		return;
	}

	it = copy->src;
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
 * Copy a piece that was suspended into a queue. A thread took it out, or the keeper gives it
 * back. The sender waits for it.
 */
static void sock_copy_piece_done(struct sock_copy_piece *piece)
{
	struct sock_copy *copy = piece->copy;

	sock_copy_piece_run(piece);
	/*
	 * The last access to the piece and its copy. The sender may free them once it sees
	 * the count drop.
	 */
	atomic_dec_return_release(&copy->pending);
}

/* The piece whose frame @frame is. */
static struct sock_copy_piece *sock_copy_frame_piece(void *frame)
{
	return bpf_coro_frame_host(frame, struct sock_copy_piece, bpf_frame);
}

/*
 * The keeper gives a piece back: the extension goes away with the piece pending, or the
 * thread that served its instance ended. This is the drop path of the queue, which
 * completes the piece for every cause. It runs in the work of the instance, in a read
 * section of RCU. The copy of a piece does not sleep.
 */
static void sock_copy_dropped(struct bpf_coro_instance *inst, struct bpf_coro_link *link,
			      enum bpf_coro_queue_cause cause)
{
	sock_copy_piece_done(container_of(link, struct sock_copy_piece, link));
}

/*
 * Cut what a run copies into the piece of the sender and @nr others at most, and let the
 * extension place the others. A piece has SOCK_COPY_PIECE_MIN bytes or more, so a short run
 * has fewer pieces. Each piece but the last ends at a cache line of the batch.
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
		piece->handed = false;
		copy->pieces = i + 1;
		/* The member owns the piece: it suspends it, or leaves it to the sender. */
		copy->ops->piece(piece);
	}
}

/*
 * The join of a run. The sender copies its own piece and the pieces that were left to it,
 * and waits for the others.
 *
 * A piece that is pending in a queue goes back to the sender when it has waited for the keep
 * of the batch. The time counts from here, where the sender has nothing else to copy: until
 * then a pending piece costs the sender nothing. The sender does not take back a piece that
 * a thread took out. The thread copies or drops it without sleeping.
 */
static void sock_copy_join(struct sock_copy *copy)
{
	unsigned int i, taken = 0;
	u64 own_done, since;

	for (i = 0; i < copy->pieces; i++)
		if (!copy->piece[i].handed)
			sock_copy_piece_run(&copy->piece[i]);

	/* Pairs with the release in sock_copy_piece_done(): a piece that is done is copied. */
	own_done = since = local_clock();
	while (atomic_read_acquire(&copy->pending)) {
		if (local_clock() - since > sock_copy_keep_ns) {
			for (i = 1; i < copy->pieces; i++) {
				struct sock_copy_piece *piece = &copy->piece[i];

				if (!piece->handed ||
				    !bpf_coro_queue_take_back(&piece->link))
					continue;
				sock_copy_piece_run(piece);
				atomic_dec(&copy->pending);
				taken++;
			}
			/* A thread has what is left, and it may be preempted. */
			cond_resched();
			since = local_clock();
		}
		cpu_relax();
	}
	if (copy->stats) {
		copy->stats->runs++;
		copy->stats->wait_ns += local_clock() - own_done;
		copy->stats->taken += taken;
	}
}

/**
 * sock_copy_run() - copy what the send has planned and not copied
 * @copy: the copy of the send
 *
 * One invocation of the path "sock_copy". An extension cuts the bytes into pieces and places
 * them. Without an extension the sender copies all bytes. Returns when all are copied.
 *
 * Context: process context, the socket locked.
 */
void sock_copy_run(struct sock_copy *copy)
{
	size_t total = copy->planned - copy->done;
	const struct bpf_sock_copy_ops *ops;

	if (!total)
		return;
	/* The sender has all bytes until the run is cut. */
	copy->piece[0].copy = copy;
	copy->piece[0].off = copy->done;
	copy->piece[0].len = total;
	copy->pieces = 1;
	atomic_set(&copy->pending, 0);

	rcu_read_lock();
	ops = rcu_dereference(sock_copy_ops);
	if (ops) {
		copy->ops = ops;
		/* The member owns the run: it ends it with bpf_sock_copy_finish(). */
		if (ops->run)
			ops->run(copy);
		else
			sock_copy_cut(copy, copy->nr);
		copy->ops = NULL;
	}
	rcu_read_unlock();

	/*
	 * The end of the invocation completes here, after the member has returned: a member
	 * runs in a read section of RCU, and the join waits.
	 */
	sock_copy_join(copy);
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

__bpf_kfunc_start_defs();

/**
 * bpf_sock_copy_cut - cut a run into pieces
 * @copy: the invocation, at the node "planned"
 * @nr: the number of pieces besides the piece of the sender, SOCK_COPY_MAX at most
 *
 * The edge from "planned" to "cut". The bytes of the run are cut into @nr + 1 pieces of the
 * same size. A piece has SOCK_COPY_PIECE_MIN bytes or more, so a short run has fewer. The
 * kernel calls bpf_sock_copy_ops.piece() for each piece but the first, before the kfunc
 * returns. The sender copies the first piece at the join.
 */
__bpf_kfunc void bpf_sock_copy_cut(struct sock_copy *copy, u32 nr)
{
	sock_copy_cut(copy, nr);
}

/**
 * bpf_sock_copy_finish - end a run: the sender copies its pieces and waits for the others
 * @copy: the invocation, at any node
 *
 * The join of the run. At "planned" nothing was cut, and the sender copies all bytes. The
 * sender copies and waits when run() has returned, see sock_copy_join().
 */
__bpf_kfunc void bpf_sock_copy_finish(struct sock_copy *copy)
{
}

/**
 * bpf_coro_frame_alloc_sock_copy_piece - the coroutine frame of a piece, in the piece
 * @size__k: the size of the frame, which the verifier checked against SOCK_COPY_PIECE_FRAME
 * @piece__coro_host: the invocation, at the node "cut"
 * @aux: the program
 *
 * The frame is there for as long as the program has the piece, and nothing frees it.
 * Returns the frame. Returns NULL for a program whose last reference is gone.
 */
__bpf_kfunc void *bpf_coro_frame_alloc_sock_copy_piece(u64 size__k,
						       struct sock_copy_piece *piece__coro_host,
						       struct bpf_prog_aux *aux)
{
	return bpf_coro_frame_in(piece__coro_host->bpf_frame, aux);
}

/**
 * bpf_sock_copy_enqueue - offer a piece to an instance of the queue "copy"
 * @frame__coro_offer: the frame of the piece, from bpf_coro_frame_alloc_sock_copy_piece(),
 *	with the invocation in one of its slots
 * @queue: the index of the instance, below SOCK_COPY_QUEUES
 * @aux: the program
 *
 * The edge from "cut" to "handed". Returns true if the piece waits in the instance. The
 * kernel keeps the frame in the piece. A program that is bound to this one takes the
 * continuation out with bpf_sock_copy_dequeue() and calls it, or the sender takes the piece
 * back at the join. The kfunc never resumes the frame itself.
 *
 * Returns false if the instance declines: it holds SOCK_COPY_QUEUE_CAP pieces, the thread
 * that served it ended and no program has asked it for a continuation since, the extension
 * is going away, or @queue is out of range. Nothing has happened to the piece then, and the
 * program goes on with it at "cut".
 *
 * The kfunc wakes nobody. The program wakes the thread that serves the instance with
 * bpf_task_wake(). A piece that waits is in the instance when the call returns, in order
 * with every bpf_sock_copy_dequeue() of the instance. So a thread can store that it stops
 * looking and then ask the instance once more, and a program that reads here after the call
 * that the thread still looks can leave the wake out. The kfunc ends with no memory barrier
 * for that, see bpf_coro_queue_enqueue_hosted().
 */
__bpf_kfunc bool bpf_sock_copy_enqueue(void *frame__coro_offer, u32 queue,
				       struct bpf_prog_aux *aux)
{
	struct sock_copy_piece *piece = sock_copy_frame_piece(frame__coro_offer);
	struct sock_copy *copy = piece->copy;

	if (queue >= SOCK_COPY_QUEUES)
		return false;
	/* Before a thread can find the piece: it reads the flag, and drops the count. */
	piece->handed = true;
	atomic_inc(&copy->pending);
	if (bpf_coro_queue_enqueue_hosted(&sock_copy_queues[queue].inst, &piece->link,
					  frame__coro_offer, 0, aux->prog)) {
		atomic_dec(&copy->pending);
		piece->handed = false;
		return false;
	}
	return true;
}

/**
 * bpf_sock_copy_dequeue - take a continuation out of an instance of the queue "copy"
 * @queue: the index of the instance
 * @aux: the program
 *
 * Returns the continuation of the first piece in the instance whose frame @aux may resume,
 * see bpf_coro_prog_resumed_by(). Returns NULL if there is none, or if @queue is out of
 * range. The program calls the continuation or drops it with bpf_sock_copy_drop(), and does
 * not sleep before: a sender waits for the piece.
 */
__bpf_kfunc struct bpf_sock_copy_cont *bpf_sock_copy_dequeue(u32 queue, struct bpf_prog_aux *aux)
{
	struct bpf_coro_link *link;

	if (queue >= SOCK_COPY_QUEUES)
		return NULL;
	link = bpf_coro_queue_dequeue(&sock_copy_queues[queue].inst, aux);
	return link ? link->frame : NULL;
}

/**
 * bpf_sock_copy_drop - give a continuation back without calling it
 * @cont: the handle from bpf_sock_copy_dequeue()
 *
 * The drop path of the queue completes the piece: the kfunc copies it. Every frame of the
 * queue is in its piece, so the kfunc ends the piece in line and needs no work item.
 */
__bpf_kfunc void bpf_sock_copy_drop(struct bpf_sock_copy_cont *cont)
{
	struct sock_copy_piece *piece = sock_copy_frame_piece(cont);

	/*
	 * A thread can drop a continuation outside any read section of RCU. A detach waits
	 * for the kfuncs that took pieces from programs, and it does so by waiting for their
	 * read sections, see bpf_coro_instance_shut().
	 */
	guard(rcu)();
	if (bpf_coro_queue_done(&piece->link))
		sock_copy_piece_done(piece);
}

/**
 * bpf_sock_copy_piece_run - end the invocation of a piece
 * @piece: the invocation, at any node
 *
 * At "handed" the kfunc copies the piece, in the thread that called the continuation. At
 * "cut" it leaves the piece to the sender, which copies it at the join. It does not fault
 * and does not sleep, and needs no context.
 */
__bpf_kfunc void bpf_sock_copy_piece_run(struct sock_copy_piece *piece)
{
	/* The keeper learns here that the call of the continuation is over. */
	if (!bpf_coro_queue_done(&piece->link))
		return;
	if (piece->handed)
		sock_copy_piece_done(piece);
}

__bpf_kfunc_end_defs();

static void bpf_sock_copy_ops__run(struct sock_copy *copy__ref)
{
}

static void bpf_sock_copy_ops__piece(struct sock_copy_piece *piece__ref)
{
}

static struct bpf_sock_copy_ops __bpf_sock_copy_ops_stubs = {
	.run = bpf_sock_copy_ops__run,
	.piece = bpf_sock_copy_ops__piece,
};

/*
 * The kfuncs of the paths "sock_copy" and "sock_copy_piece". The graphs say which of them a
 * program may call, and at which node. An entry is a struct_ops program. A continuation is
 * verified as code of a syscall program, which a thread that takes it out is as well. So the
 * set is registered for both types, with no filter.
 *
 * An extension places the pieces of every socket that asks for the split, and its threads
 * run with the credentials of the kernel. So the graphs state CAP_NET_ADMIN, and the verifier
 * loads a program that takes part in a path for a task that has it in the initial user
 * namespace. The attachment has no check of its own.
 */
BTF_KFUNCS_START(sock_copy_kfunc_ids)
BTF_ID_FLAGS(func, bpf_sock_copy_cut)
BTF_ID_FLAGS(func, bpf_sock_copy_finish, KF_RELEASE)
BTF_ID_FLAGS(func, bpf_coro_frame_alloc_sock_copy_piece,
	     KF_ACQUIRE | KF_RET_NULL | KF_IMPLICIT_ARGS)
BTF_ID_FLAGS(func, bpf_sock_copy_enqueue, KF_CORO_ENQ | KF_IMPLICIT_ARGS)
BTF_ID_FLAGS(func, bpf_sock_copy_dequeue,
	     KF_CORO_DEQ | KF_ACQUIRE | KF_RET_NULL | KF_IMPLICIT_ARGS)
BTF_ID_FLAGS(func, bpf_sock_copy_drop, KF_RELEASE)
BTF_ID_FLAGS(func, bpf_sock_copy_piece_run, KF_RELEASE)
BTF_KFUNCS_END(sock_copy_kfunc_ids)

BTF_ID_LIST_SINGLE(sock_copy_alloc_id, func, bpf_coro_frame_alloc_sock_copy_piece)

static const struct btf_kfunc_id_set sock_copy_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &sock_copy_kfunc_ids,
};

static const struct bpf_verifier_ops bpf_sock_copy_verifier_ops = {
	.get_func_proto = bpf_base_func_proto,
	.is_valid_access = bpf_tracing_btf_ctx_access,
};

static int bpf_sock_copy_ops_init(struct btf *btf)
{
	return 0;
}

static int bpf_sock_copy_ops_init_member(const struct btf_type *t,
					 const struct btf_member *member,
					 void *kdata, const void *udata)
{
	return 0;
}

/* piece() places the pieces. An extension without it would split nothing. */
static int bpf_sock_copy_ops_validate(void *kdata)
{
	struct bpf_sock_copy_ops *ops = kdata;

	return ops->piece ? 0 : -EINVAL;
}

static int bpf_sock_copy_ops_reg(void *kdata, struct bpf_link *link)
{
	int err = 0;
	u32 i;

	mutex_lock(&sock_copy_mutex);
	if (rcu_access_pointer(sock_copy_ops)) {
		err = -EBUSY;
	} else {
		for (i = 0; i < SOCK_COPY_QUEUES; i++)
			bpf_coro_instance_open(&sock_copy_queues[i].inst);
		rcu_assign_pointer(sock_copy_ops, kdata);
	}
	mutex_unlock(&sock_copy_mutex);
	return err;
}

static void bpf_sock_copy_ops_unreg(void *kdata, struct bpf_link *link)
{
	bool wait = false;
	u32 i;

	mutex_lock(&sock_copy_mutex);
	if (rcu_access_pointer(sock_copy_ops) == kdata) {
		rcu_assign_pointer(sock_copy_ops, NULL);
		/* No entry runs any more, so no piece is suspended from here on. */
		synchronize_rcu();
		/*
		 * The pieces that are pending go back to the kernel, which copies them. The
		 * shut of an instance waits for the pieces that threads took out. The kfuncs
		 * that copy them may still run then, and one wait is for those of every
		 * instance.
		 */
		for (i = 0; i < SOCK_COPY_QUEUES; i++)
			wait |= bpf_coro_instance_shut(&sock_copy_queues[i].inst);
		if (wait)
			bpf_coro_queue_synchronize(&sock_copy_kept);
	}
	mutex_unlock(&sock_copy_mutex);
}

static struct bpf_struct_ops bpf_bpf_sock_copy_ops = {
	.verifier_ops = &bpf_sock_copy_verifier_ops,
	.reg = bpf_sock_copy_ops_reg,
	.unreg = bpf_sock_copy_ops_unreg,
	.validate = bpf_sock_copy_ops_validate,
	.init_member = bpf_sock_copy_ops_init_member,
	.init = bpf_sock_copy_ops_init,
	.name = "bpf_sock_copy_ops",
	.cfi_stubs = &__bpf_sock_copy_ops_stubs,
	.owner = THIS_MODULE,
};

/*
 * The graphs come first: no program must get a copy or a piece before the verifier knows the
 * graphs, and the keeper reads the rules of the queue from the registered graph. The path of
 * a piece comes before the path that opens it.
 */
static int __init sock_copy_init(void)
{
	int ret;
	u32 i;

	ret = bpf_computation_graph_register(&sock_copy_piece_graph);
	ret = ret ?: bpf_computation_graph_register(&sock_copy_graph);
	ret = ret ?: bpf_coro_queue_init(&sock_copy_kept);
	if (ret)
		return ret;
	sock_copy_keep_ns = bpf_computation_graph_lease(&sock_copy_piece_graph, PIECE_CUT);
	for (i = 0; i < SOCK_COPY_QUEUES; i++)
		bpf_coro_instance_init(&sock_copy_queues[i].inst, &sock_copy_kept);
	ret = register_btf_kfunc_id_set(BPF_PROG_TYPE_STRUCT_OPS, &sock_copy_kfunc_set);
	ret = ret ?: register_btf_kfunc_id_set(BPF_PROG_TYPE_SYSCALL, &sock_copy_kfunc_set);
	ret = ret ?: bpf_coro_register_host_type(sock_copy_alloc_id[0], SOCK_COPY_PIECE_FRAME,
						 false, BPF_PROG_TYPE_SYSCALL);
	return ret ?: register_bpf_struct_ops(&bpf_bpf_sock_copy_ops, bpf_sock_copy_ops);
}
late_initcall(sock_copy_init);
