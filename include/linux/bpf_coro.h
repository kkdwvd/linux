/* SPDX-License-Identifier: GPL-2.0 */
/*
 * BPF coroutine frames, and their resumption from the kernel.
 *
 * bpf_coro_frame_alloc() gives a program the frame that the compiler-generated code of a
 * coroutine keeps its state in. Whoever frees a frame does so with bpf_coro_frame_free().
 * A frame takes no reference on its program: whoever can resume it holds the program, see
 * kernel/bpf/coro.c, and so does whoever frees it, until bpf_coro_frame_free() has returned:
 * the program keeps the frame for its next one.
 *
 * A kfunc that takes a frame through a __coro_suspend argument owns the frame from then on,
 * and takes a reference on the frame's program, bpf_coro_frame_prog(), before it returns,
 * with bpf_prog_inc_not_zero(): the program is the caller's, and its last reference may be
 * gone. The kfunc frees the frame at once then. It puts the reference when it has resumed or
 * freed the frame, with a pointer to the program that it took before: the frame is gone.
 * The frame's first slot holds the address of the coroutine's resume function, a subprogram
 * taking the frame as its only argument, which the verifier checked as the continuation of
 * the suspend point. Once the event that the kfunc waits for has happened, the kfunc resumes
 * the coroutine exactly once with bpf_coro_run(), and the continuation owns the frame then.
 * It does so later, from kernel context in which the kfuncs of every type of program that
 * may call the kfunc are valid: softirq, irq_work or a workqueue, as the kfunc arranges. Its
 * caller may be the continuation of a frame that was parked for a program of another type
 * than the one it is in, see kernel/bpf/coro.c, and the next continuation is verified as code
 * of that type. Never inside an invocation of a
 * program, in the call that took the frame or in another kfunc that a program calls, also
 * when the kfunc fails after it took the frame. bpf_coro_run() returns true when the
 * continuation did not return: the kernel unwound it, or the program's own unwinding left it.
 * Or the kfunc frees the frame with bpf_coro_frame_free() without resuming it, which does not
 * release the references that the coroutine keeps in the slots of the frame.
 */
#ifndef _LINUX_BPF_CORO_H
#define _LINUX_BPF_CORO_H

#include <linux/bpf.h>
#include <linux/container_of.h>
#include <linux/llist.h>
#include <linux/types.h>
#include <uapi/linux/bpf.h>

struct bpf_coro_frame_cache;
struct bpf_coro_reserve;

/* What a coroutine frame has in front of it, see struct bpf_coro_frame_hdr */
#define BPF_CORO_FRAME_HDR	24

/*
 * In front of every frame. The program gets the address behind it: the verifier bounds the
 * accesses through a PTR_TO_CORO_FRAME by the frame, and passes only the start of the frame
 * to a __coro_frame argument. The header is BPF_CORO_FRAME_HDR bytes on every architecture,
 * which is what a host that lends memory counts in front of the frame: its fields take 8
 * bytes also where a pointer has 4, see __bpf_md_ptr(). And kmalloc aligns the allocation to
 * ARCH_KMALLOC_MINALIGN, 8 bytes at least on the architectures whose JITs call kfuncs: the
 * frame has the 8-byte alignment that the accesses of the program need.
 *
 * The fields are those of kernel/bpf/coro.c. The code of a queue uses the functions below.
 */
struct bpf_coro_frame_hdr {
	/*
	 * Where the frame goes when it is freed, see "The frame cache" in kernel/bpf/coro.c.
	 * It is the cache of the program that allocated the frame, which is there for as long
	 * as the frame is. A program has one cache, so this says whose frame it is.
	 */
	__bpf_md_ptr(struct bpf_coro_frame_cache __percpu *, cache);
	/*
	 * A parked frame that the kernel is to destroy, see bpf_coro_drop(). Or a free one
	 * beside the cache, see bpf_coro_frame_free_slow().
	 */
	__bpf_md_ptr(struct llist_node, drop);
	/* its size class there. 0: none, the memory is that of a host, see "Hosts" there */
	u8 class;
	/*
	 * The kernel destroys the frame soon, and its program has no reference left. See
	 * bpf_coro_keep(), which writes the field whenever the kernel takes the frame.
	 */
	u8 doomed;
} __aligned(8);

static_assert(sizeof(struct bpf_coro_frame_hdr) == BPF_CORO_FRAME_HDR);

static inline struct bpf_coro_frame_hdr *bpf_coro_frame_hdr(void *frame)
{
	return frame - sizeof(struct bpf_coro_frame_hdr);
}

/**
 * bpf_coro_frame_host - the object that lends a frame its memory
 * @frame: the frame, which bpf_coro_frame_in() made in @member of the object
 * @type: the type of the object
 * @member: the member of @type that has the header and the frame behind it
 *
 * For the kfuncs and the callbacks of a host that get nothing but the frame: an argument
 * with the suffix __coro_defer or __coro_offer, or a continuation. A bare frame has no header
 * in front of it, and container_of() finds its host.
 */
#define bpf_coro_frame_host(frame, type, member) \
	container_of((void *)(frame) - BPF_CORO_FRAME_HDR, type, member)

/**
 * bpf_coro_keep_held - keep a frame with the reference that its queue holds for the run
 * @frame: the frame, which the code that the queue runs has suspended
 * @prog: the program that the queue holds for the run
 *
 * bpf_coro_keep() for a queue whose continuations suspend into it again. The queue resumed
 * a frame and holds its program, @prog, until it puts it after the run. A frame of @prog
 * that the run suspends needs that same reference. So the reference moves to @frame, and
 * the queue neither takes one nor puts one: no atomic operation, and no call.
 *
 * Call it between the suspension and the put, in the kfunc that takes the frame or after
 * the run. The reference moves once: the caller gives it to one frame of a run.
 *
 * What makes it sound:
 * - The caller holds @prog. So the cache of @prog is the one that its frames name: it
 *   changes only when the last reference is gone, see bpf_coro_frames_stop().
 * - The test reads the header of @frame as it is now, and compares programs. The address
 *   says nothing: a run can free the frame that was resumed and suspend a new one at the
 *   same address. And the frame can be that of another program, which runs inside the run.
 * - It writes what bpf_coro_keep() writes for a frame whose program is held. So
 *   bpf_coro_destroy(), or a put after bpf_coro_run(), gives the reference up.
 *
 * Returns true if @frame has the reference: it can wait for any time, and the caller does
 * not put @prog. Returns false if @frame is not a frame of @prog. Nothing has changed then:
 * the caller calls bpf_coro_keep() for @frame, and still puts @prog.
 */
static inline bool bpf_coro_keep_held(void *frame, const struct bpf_prog *prog)
{
	struct bpf_coro_frame_hdr *hdr = bpf_coro_frame_hdr(frame);

	if (unlikely(hdr->cache != prog->aux->coro_cache))
		return false;
	hdr->doomed = 0;
	return true;
}

/* The most programs that one program is bound to, see coro_prog_fds of BPF_PROG_LOAD */
#define BPF_CORO_PROGS_MAX	8

#ifdef CONFIG_BPF_SYSCALL
void bpf_coro_frame_free(void *frame);
u64 bpf_coro_frame_size(struct bpf_prog_aux *aux, u64 size);
void bpf_coro_frames_hosted(struct bpf_prog_aux *aux);
int bpf_coro_register_host_type(u32 kfunc, u32 room, bool bare, enum bpf_prog_type kept);
int bpf_coro_register_host(u32 kfunc, u32 room);
int bpf_coro_register_bare_host(u32 kfunc, u32 room);
int bpf_coro_host_room(u32 kfunc);
bool bpf_coro_host_bare(u32 kfunc);
enum bpf_prog_type bpf_coro_host_kept(u32 kfunc);
void *bpf_coro_frame_in(void *mem, const struct bpf_prog_aux *aux);
struct bpf_coro_reserve *bpf_coro_reserve_new(u32 nr, u32 size);
void bpf_coro_reserve_free(struct bpf_coro_reserve *r);
void *bpf_coro_reserve_take(struct bpf_coro_reserve *r);
void bpf_coro_reserve_put(struct bpf_coro_reserve *r, void *slot);
bool bpf_coro_reserve_owns(const struct bpf_coro_reserve *r, const void *p);
int bpf_coro_frames_init(struct bpf_prog *prog);
void bpf_coro_frames_stop(struct bpf_prog *prog);
void bpf_coro_frames_free(struct bpf_prog *prog);
struct bpf_prog *bpf_coro_frame_prog(void *frame);
bool bpf_coro_run(void *frame);
bool bpf_coro_run_sleepable(void *frame);
bool bpf_coro_keep(void *frame);
bool bpf_coro_destroy(void *frame);
void bpf_coro_destroy_later(void *frame, struct llist_head *list);
void bpf_coro_destroy_list(struct llist_head *list);
bool bpf_coro_prog_resumed_by(const struct bpf_prog *prog, const struct bpf_prog_aux *aux);
bool bpf_coro_resumed_by(void *frame, const struct bpf_prog_aux *aux);
bool bpf_coro_run_bh(const struct bpf_prog *prog, void *frame);
bool bpf_coro_run_task(const struct bpf_prog *prog, void *frame);
void *bpf_coro_defer_resume(const struct bpf_prog *prog);
bool bpf_coro_is_parked_dtor(void (*dtor)(void *));
void bpf_coro_prog_disown(struct bpf_prog *prog);
void bpf_coro_prog_release(struct bpf_prog *prog);
#else
static inline void bpf_coro_frame_free(void *frame)
{
}

static inline void bpf_coro_frames_free(struct bpf_prog *prog)
{
}

/*
 * What the code of a queue calls on a frame, so that it builds without an #ifdef. No program
 * runs, so no frame is suspended and none of them is reached with one.
 */
static inline struct bpf_prog *bpf_coro_frame_prog(void *frame)
{
	return NULL;
}

static inline bool bpf_coro_run(void *frame)
{
	return false;
}

static inline bool bpf_coro_run_sleepable(void *frame)
{
	return false;
}

static inline bool bpf_coro_keep(void *frame)
{
	return false;
}

static inline bool bpf_coro_destroy(void *frame)
{
	return false;
}

static inline void bpf_coro_destroy_later(void *frame, struct llist_head *list)
{
}

static inline void bpf_coro_destroy_list(struct llist_head *list)
{
}

static inline bool bpf_coro_is_parked_dtor(void (*dtor)(void *))
{
	return false;
}

static inline void bpf_coro_prog_disown(struct bpf_prog *prog)
{
}

static inline void bpf_coro_prog_release(struct bpf_prog *prog)
{
}
#endif

#endif /* _LINUX_BPF_CORO_H */
