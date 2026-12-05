// SPDX-License-Identifier: GPL-2.0
/*
 * Programs that the verifier does not load because they leave the computation graphs of the
 * paths "sock_copy" and "sock_copy_piece", see net/core/sock_copy_graph.h. Each struct_ops
 * program has a map of its own, so that the programs load one at a time. See
 * prog_tests/sock_copy.c.
 */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"

extern void *bpf_coro_frame_alloc(__u64 size, void *ctx) __ksym;

char _license[] SEC("license") = "GPL";

__u64 sum;

#define RUN_EXT(prog)							\
	SEC(".struct_ops.link")						\
	struct bpf_sock_copy_ops ext_##prog = {				\
		.run = (void *)prog,					\
	}

#define PIECE_EXT(prog)							\
	SEC(".struct_ops.link")						\
	struct bpf_sock_copy_ops ext_##prog = {				\
		.piece = (void *)prog,					\
	}

/* The frame of a piece: the resume function, the destroy function, and the piece. */
#define PIECE_FRAME_SIZE 24

/*
 * The function of a frame that follows the graph: it copies the piece at "handed". It serves
 * as the resume function and as the destroy function. A thread calls either one.
 */
static __noinline __used void copy_fn(void *frame)
{
	__u64 *f = frame;

	bpf_sock_copy_piece_run((struct sock_copy_piece *)f[2]);
}

/* The frame of the piece with these functions, or NULL with the invocation ended */
static __always_inline __u64 *frame_of(struct sock_copy_piece *piece, void *resume, void *destroy)
{
	__u64 *f = bpf_coro_frame_alloc_sock_copy_piece(PIECE_FRAME_SIZE, piece);

	if (!f) {
		bpf_sock_copy_piece_run(piece);
		return NULL;
	}
	f[0] = (__u64)resume;
	f[1] = (__u64)destroy;
	f[2] = (__u64)piece;
	return f;
}

/* run() returns with the run. The sender would never get to the join. */
SEC("struct_ops/run")
__failure __msg("Unreleased reference")
void BPF_PROG(run_keeps, struct sock_copy *copy)
{
	bpf_sock_copy_cut(copy, 1);
}
RUN_EXT(run_keeps);

/* run() cuts the run twice. The pieces of the first cut are open at "cut". */
SEC("struct_ops/run")
__failure
__msg("kfunc bpf_sock_copy_cut cannot be called while the invocation is at node cut of path sock_copy")
void BPF_PROG(cuts_twice, struct sock_copy *copy)
{
	bpf_sock_copy_cut(copy, 1);
	bpf_sock_copy_cut(copy, 1);
	bpf_sock_copy_finish(copy);
}
RUN_EXT(cuts_twice);

/* run() ends the run twice. The first end took the copy from the program. */
SEC("struct_ops/run")
__failure __msg("resource release invalidated this pointer")
void BPF_PROG(finishes_twice, struct sock_copy *copy)
{
	bpf_sock_copy_finish(copy);
	bpf_sock_copy_finish(copy);
}
RUN_EXT(finishes_twice);

/* run() cannot sleep: the sender has the socket locked, and the kernel calls it under RCU. */
SEC("struct_ops.s/run")
__failure __msg("member run of struct bpf_sock_copy_ops cannot be sleepable")
void BPF_PROG(run_sleeps, struct sock_copy *copy)
{
	bpf_sock_copy_finish(copy);
}
RUN_EXT(run_sleeps);

/* piece() returns with the piece. Nobody would copy it. */
SEC("struct_ops/piece")
__failure __msg("Unreleased reference")
void BPF_PROG(piece_keeps, struct sock_copy_piece *piece)
{
	sum += piece->len;
}
PIECE_EXT(piece_keeps);

/* The queue declined the piece, and piece() returns with it. */
SEC("struct_ops/piece")
__failure __msg("Unreleased reference")
void BPF_PROG(declined_keeps, struct sock_copy_piece *piece)
{
	__u64 *f = frame_of(piece, copy_fn, copy_fn);

	if (!f)
		return;
	if (!bpf_sock_copy_enqueue(f, 0))
		sum++;
}
PIECE_EXT(declined_keeps);

/*
 * The queue took the piece, and piece() reads it. A thread may have copied the piece by
 * then, and the sender may have freed it.
 */
SEC("struct_ops/piece")
__failure __msg("invalid mem access 'scalar'")
void BPF_PROG(taken_reads, struct sock_copy_piece *piece)
{
	__u64 *f = frame_of(piece, copy_fn, copy_fn);

	if (!f)
		return;
	if (bpf_sock_copy_enqueue(f, 0)) {
		sum += piece->len;
		return;
	}
	bpf_sock_copy_piece_run(piece);
}
PIECE_EXT(taken_reads);

/* The queue took the piece, and piece() ends it as well. */
SEC("struct_ops/piece")
__failure __msg("R1 type=scalar expected=ptr_, trusted_ptr_, rcu_ptr_")
void BPF_PROG(taken_runs, struct sock_copy_piece *piece)
{
	__u64 *f = frame_of(piece, copy_fn, copy_fn);

	if (!f)
		return;
	bpf_sock_copy_enqueue(f, 0);
	bpf_sock_copy_piece_run(piece);
}
PIECE_EXT(taken_runs);

/* The continuation returns with the piece. */
static __noinline __used void no_copy_fn(void *frame)
{
	__u64 *f = frame;

	sum += f[2] != 0;
}

SEC("struct_ops/piece")
__failure __msg("Unreleased reference")
void BPF_PROG(cont_keeps, struct sock_copy_piece *piece)
{
	__u64 *f = frame_of(piece, no_copy_fn, copy_fn);

	if (f && !bpf_sock_copy_enqueue(f, 0))
		bpf_sock_copy_piece_run(piece);
}
PIECE_EXT(cont_keeps);

/* The continuation offers the piece once more. No edge leaves "handed" for a queue. */
static __noinline __used void again_fn(void *frame)
{
	__u64 *f = frame;

	if (!bpf_sock_copy_enqueue(frame, 1))
		bpf_sock_copy_piece_run((struct sock_copy_piece *)f[2]);
}

SEC("struct_ops/piece")
__failure
__msg("kfunc bpf_sock_copy_enqueue cannot suspend the invocation at node handed of path sock_copy_piece")
void BPF_PROG(cont_enqueues, struct sock_copy_piece *piece)
{
	__u64 *f = frame_of(piece, again_fn, copy_fn);

	if (f && !bpf_sock_copy_enqueue(f, 0))
		bpf_sock_copy_piece_run(piece);
}
PIECE_EXT(cont_enqueues);

/* The continuation asks the piece for a frame. The piece lends its frame at "cut". */
static __noinline __used void allocs_fn(void *frame)
{
	__u64 *f = frame, *g;

	g = bpf_coro_frame_alloc_sock_copy_piece(PIECE_FRAME_SIZE, (struct sock_copy_piece *)f[2]);
	if (g)
		g[0] = 0;
	bpf_sock_copy_piece_run((struct sock_copy_piece *)f[2]);
}

SEC("struct_ops/piece")
__failure
__msg("kfunc bpf_coro_frame_alloc_sock_copy_piece cannot be called while the invocation is at node handed of path sock_copy_piece")
void BPF_PROG(cont_allocs, struct sock_copy_piece *piece)
{
	__u64 *f = frame_of(piece, allocs_fn, copy_fn);

	if (f && !bpf_sock_copy_enqueue(f, 0))
		bpf_sock_copy_piece_run(piece);
}
PIECE_EXT(cont_allocs);

/* A frame with no destroy function. A thread that holds the continuation may call one. */
SEC("struct_ops/piece")
__failure __msg("parked coro_frame has no destroy function in its second slot")
void BPF_PROG(no_destroy, struct sock_copy_piece *piece)
{
	__u64 *f = frame_of(piece, copy_fn, NULL);

	if (f && !bpf_sock_copy_enqueue(f, 0))
		bpf_sock_copy_piece_run(piece);
}
PIECE_EXT(no_destroy);

/*
 * The destroy function asks the piece for a frame. A thread that holds the continuation
 * calls the function, so it has the piece at "handed" like the continuation, and not at
 * "cut", where piece() offered it. The kernel never calls it for a frame in a piece.
 */
SEC("struct_ops/piece")
__failure
__msg("kfunc bpf_coro_frame_alloc_sock_copy_piece cannot be called while the invocation is at node handed of path sock_copy_piece")
void BPF_PROG(destroy_allocs, struct sock_copy_piece *piece)
{
	__u64 *f = frame_of(piece, copy_fn, allocs_fn);

	if (f && !bpf_sock_copy_enqueue(f, 0))
		bpf_sock_copy_piece_run(piece);
}
PIECE_EXT(destroy_allocs);

/* The destroy function returns with the piece. It ends the invocation, as a continuation does. */
SEC("struct_ops/piece")
__failure __msg("Unreleased reference")
void BPF_PROG(destroy_keeps, struct sock_copy_piece *piece)
{
	__u64 *f = frame_of(piece, copy_fn, no_copy_fn);

	if (f && !bpf_sock_copy_enqueue(f, 0))
		bpf_sock_copy_piece_run(piece);
}
PIECE_EXT(destroy_keeps);

/* A frame from the cache of the program is not in the piece, where the kernel keeps a frame. */
SEC("struct_ops/piece")
__failure __msg("deferred coro_frame is not in memory of a host")
void BPF_PROG(cached, struct sock_copy_piece *piece)
{
	__u64 *f = bpf_coro_frame_alloc(PIECE_FRAME_SIZE, NULL);

	if (!f) {
		bpf_sock_copy_piece_run(piece);
		return;
	}
	f[0] = (__u64)copy_fn;
	f[1] = (__u64)copy_fn;
	f[2] = (__u64)piece;
	if (!bpf_sock_copy_enqueue(f, 0))
		bpf_sock_copy_piece_run(piece);
}
PIECE_EXT(cached);

/* A frame that is larger than the room that a piece has for one */
SEC("struct_ops/piece")
__failure __msg("coro_frame of 64 bytes does not fit in its host")
void BPF_PROG(too_big, struct sock_copy_piece *piece)
{
	__u64 *f = bpf_coro_frame_alloc_sock_copy_piece(64, piece);

	if (f)
		f[0] = 0;
	bpf_sock_copy_piece_run(piece);
}
PIECE_EXT(too_big);

/* A kfunc of the path of a run, called with a piece */
SEC("struct_ops/piece")
__failure
__msg("bpf_sock_copy_finish R1 expected pointer to STRUCT sock_copy but R1 has a pointer to STRUCT sock_copy_piece")
void BPF_PROG(piece_finishes, struct sock_copy_piece *piece)
{
	bpf_sock_copy_finish((void *)piece);
}
PIECE_EXT(piece_finishes);

/*
 * A thread sleeps with a continuation in its hands. The sender of the piece waits at the
 * join with its socket locked, and cannot take the piece back.
 */
SEC("syscall")
__failure __msg("cannot sleep with a continuation of queue copy")
int handle_sleeps(void *ctx)
{
	struct bpf_sock_copy_cont *cont = bpf_sock_copy_dequeue(0);

	if (!cont)
		return 0;
	bpf_task_park(1000, 0);
	bpf_sock_copy_drop(cont);
	return 0;
}

/* A thread returns with a continuation that it neither called nor dropped. */
SEC("syscall")
__failure __msg("Unreleased reference")
int handle_leaks(void *ctx)
{
	struct bpf_sock_copy_cont *cont = bpf_sock_copy_dequeue(0);

	return cont != NULL;
}

/* The queue is resumed by syscall programs. An XDP program gets nothing out of it. */
SEC("xdp")
__failure __msg("calling kernel function bpf_sock_copy_dequeue is not allowed")
int xdp_dequeues(struct xdp_md *ctx)
{
	struct bpf_sock_copy_cont *cont = bpf_sock_copy_dequeue(0);

	if (cont)
		bpf_sock_copy_drop(cont);
	return XDP_PASS;
}
