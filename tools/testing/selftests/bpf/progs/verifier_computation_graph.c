// SPDX-License-Identifier: GPL-2.0
/*
 * What the verifier says about programs that follow, or do not follow, the computation graph
 * of the path "testmod_job" of bpf_testmod, see test_kmods/bpf_testmod_graph.h.
 *
 * Each case is a struct_ops map of its own. prog_tests/verifier_computation_graph.c loads one
 * map at a time and has the message that it expects.
 */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"
#include "../test_kmods/bpf_testmod.h"
#include "../test_kmods/bpf_testmod_kfunc.h"

extern void *bpf_coro_frame_alloc(__u64 size, void *ctx) __ksym;
extern void bpf_coro_frame_free(void *frame) __ksym;

char _license[] SEC("license") = "GPL";

#define CASE(name, ...)							\
	SEC(".struct_ops") struct bpf_testmod_job_ops name = { __VA_ARGS__ }
#define START(prog)	.start = (void *)(prog)
#define SERVE(prog)	.serve = (void *)(prog)

/* What a compiler emits for a coroutine handle: the function is in the frame. */
#define coro_resume(coro)	((void (*)(void *))((void **)(coro))[0])(coro)

int counter;

/* The destroy function of every frame: it ends the job that the frame holds. */
static __noinline __used void destroy(void *frame)
{
	__u64 *f = frame;

	bpf_testmod_job_abandon((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

/* A continuation that ends the job where it is. */
static __noinline __used void resume_abandon(void *frame)
{
	__u64 *f = frame;

	bpf_testmod_job_abandon((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

/*
 * Suspend the job with @suspend, in a frame with the functions @resume and @destroy. The
 * job is ended instead if there is no frame.
 */
#define SUSPEND(job, suspend, resume, destroy)				\
	({								\
		__u64 *__f = bpf_coro_frame_alloc(24, NULL);		\
									\
		if (__f) {						\
			__f[0] = (__u64)(resume);			\
			__f[1] = (__u64)(destroy);			\
			__f[2] = (__u64)(job);				\
			suspend(__f);					\
		} else {						\
			bpf_testmod_job_abandon(job);			\
		}							\
	})

/* The program ends the job at the node where it got it. */
SEC("struct_ops/start")
int BPF_PROG(ok_end, struct bpf_testmod_job *job)
{
	bpf_testmod_job_abandon(job);
	return 0;
}
CASE(case_ok_end, START(ok_end));

/* The whole path: every step is an edge from the node that the job is at. */
static __noinline __used void ok_served(void *frame)
{
	__u64 *f = frame;

	bpf_testmod_job_done((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

static __noinline __used void ok_later(void *frame)
{
	__u64 *f = frame;

	f[0] = (__u64)ok_served;
	bpf_testmod_job_hand(frame);
}

SEC("struct_ops/start")
int BPF_PROG(ok_path, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, bpf_testmod_job_defer, ok_later, destroy);
	return 0;
}

SEC("struct_ops/serve")
void BPF_PROG(ok_serve)
{
	struct bpf_testmod_job_cont *cont = bpf_testmod_job_next();

	if (cont)
		coro_resume(cont);
}
CASE(case_ok_path, START(ok_path), SERVE(ok_serve));

/* The job is a reference: the program cannot return with it. */
SEC("struct_ops/start")
int BPF_PROG(leak, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	return 0;
}
CASE(case_leak, START(leak));

/* bpf_testmod_job_pin() is an edge from "ready", and the job is at "new". */
SEC("struct_ops/start")
int BPF_PROG(op_wrong_node, struct bpf_testmod_job *job)
{
	bpf_testmod_job_pin(job);
	bpf_testmod_job_abandon(job);
	return 0;
}
CASE(case_op_wrong_node, START(op_wrong_node));

/* The edge needs bottom halves disabled, and start() runs in a task. */
SEC("struct_ops/start")
int BPF_PROG(op_wrong_ctx, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	bpf_testmod_job_pin(job);
	bpf_testmod_job_unpin(job);
	bpf_testmod_job_abandon(job);
	return 0;
}
CASE(case_op_wrong_ctx, START(op_wrong_ctx));

/* bpf_testmod_job_done() is an edge from "served". */
SEC("struct_ops/start")
int BPF_PROG(end_wrong_node, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	bpf_testmod_job_done(job);
	return 0;
}
CASE(case_end_wrong_node, START(end_wrong_node));

/* The job is gone after its end. */
SEC("struct_ops/start")
int BPF_PROG(op_after_end, struct bpf_testmod_job *job)
{
	bpf_testmod_job_abandon(job);
	bpf_testmod_job_prepare(job);
	return 0;
}
CASE(case_op_after_end, START(op_after_end));

/*
 * The operation may decline. The job is still at "new" then, and bpf_testmod_job_defer()
 * is an edge from "ready".
 */
SEC("struct_ops/start")
int BPF_PROG(declined_ignored, struct bpf_testmod_job *job)
{
	bpf_testmod_job_try_prepare(job);
	SUSPEND(job, bpf_testmod_job_defer, resume_abandon, destroy);
	return 0;
}
CASE(case_declined_ignored, START(declined_ignored));

/* No suspension edge leaves "new". */
SEC("struct_ops/start")
int BPF_PROG(suspend_wrong_node, struct bpf_testmod_job *job)
{
	SUSPEND(job, bpf_testmod_job_defer, resume_abandon, destroy);
	return 0;
}
CASE(case_suspend_wrong_node, START(suspend_wrong_node));

/* The kfunc suspends a job, and the frame holds none. */
SEC("struct_ops/start")
int BPF_PROG(suspend_no_job, struct bpf_testmod_job *job)
{
	__u64 *f;

	bpf_testmod_job_prepare(job);
	f = bpf_coro_frame_alloc(24, NULL);
	if (f) {
		f[0] = (__u64)resume_abandon;
		f[1] = (__u64)destroy;
		f[2] = 0;
		bpf_testmod_job_defer(f);
	}
	bpf_testmod_job_abandon(job);
	return 0;
}
CASE(case_suspend_no_job, START(suspend_no_job));

/* The kernel can take the job back, and needs the destroy function for that. */
SEC("struct_ops/start")
int BPF_PROG(suspend_no_destroy, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, bpf_testmod_job_defer, resume_abandon, 0);
	return 0;
}
CASE(case_suspend_no_destroy, START(suspend_no_destroy));

/* The continuation has to end the job like any code that holds it. */
static __noinline __used void resume_leak(void *frame)
{
	bpf_coro_frame_free(frame);
}

SEC("struct_ops/start")
int BPF_PROG(cont_leak, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, bpf_testmod_job_defer, resume_leak, destroy);
	return 0;
}
CASE(case_cont_leak, START(cont_leak));

/* And so has the destroy function. */
SEC("struct_ops/start")
int BPF_PROG(destroy_leak, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, bpf_testmod_job_defer, resume_abandon, resume_leak);
	return 0;
}
CASE(case_destroy_leak, START(destroy_leak));

/* The destroy function ends the job: it cannot suspend it again. */
static __noinline __used void destroy_suspends_fn(void *frame)
{
	bpf_testmod_job_hand(frame);
}

SEC("struct_ops/start")
int BPF_PROG(destroy_suspends, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, bpf_testmod_job_defer, resume_abandon, destroy_suspends_fn);
	return 0;
}
CASE(case_destroy_suspends, START(destroy_suspends));

/*
 * The continuation runs where the queue is served, in softirq context, with the job at
 * "later". bpf_testmod_job_done() is an edge from "served".
 */
static __noinline __used void resume_done(void *frame)
{
	__u64 *f = frame;

	bpf_testmod_job_done((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

SEC("struct_ops/start")
int BPF_PROG(cont_wrong_node, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, bpf_testmod_job_defer, resume_done, destroy);
	return 0;
}
CASE(case_cont_wrong_node, START(cont_wrong_node));

/* The module resumes it in softirq context, and the kfunc needs a task. */
static __noinline __used void later_reads_task(void *frame)
{
	__u64 *f = frame;
	struct bpf_testmod_job *job = (struct bpf_testmod_job *)f[2];

	bpf_testmod_job_tid(job);
	bpf_testmod_job_abandon(job);
	bpf_coro_frame_free(frame);
}

SEC("struct_ops/start")
int BPF_PROG(cont_wrong_ctx, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, bpf_testmod_job_defer, later_reads_task, destroy);
	return 0;
}
CASE(case_cont_wrong_ctx, START(cont_wrong_ctx));

/* The member serve() resumes it in a task, so the kfunc can be called there. */
static __noinline __used void served_reads_task(void *frame)
{
	__u64 *f = frame;
	struct bpf_testmod_job *job = (struct bpf_testmod_job *)f[2];

	bpf_testmod_job_tid(job);
	bpf_testmod_job_done(job);
	bpf_coro_frame_free(frame);
}

static __noinline __used void later_hands_reader(void *frame)
{
	__u64 *f = frame;

	f[0] = (__u64)served_reads_task;
	bpf_testmod_job_hand(frame);
}

SEC("struct_ops/start")
int BPF_PROG(ok_cont_ctx, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, bpf_testmod_job_defer, later_hands_reader, destroy);
	return 0;
}
CASE(case_ok_cont_ctx, START(ok_cont_ctx), SERVE(ok_serve));

/* A continuation that a program took out is a reference: it is called or dropped. */
SEC("struct_ops/serve")
void BPF_PROG(handle_leak)
{
	bpf_testmod_job_next();
}
CASE(case_handle_leak, START(ok_end), SERVE(handle_leak));

SEC("struct_ops/serve")
void BPF_PROG(ok_handle_drop)
{
	struct bpf_testmod_job_cont *cont = bpf_testmod_job_next();

	if (cont)
		bpf_testmod_job_cont_drop(cont);
}
CASE(case_ok_handle_drop, START(ok_end), SERVE(ok_handle_drop));

/* The queue is ordered: one continuation at a time. */
SEC("struct_ops/serve")
void BPF_PROG(two_handles)
{
	struct bpf_testmod_job_cont *a, *b;

	a = bpf_testmod_job_next();
	if (!a)
		return;
	b = bpf_testmod_job_next();
	if (b)
		bpf_testmod_job_cont_drop(b);
	bpf_testmod_job_cont_drop(a);
}
CASE(case_two_handles, START(ok_end), SERVE(two_handles));

/* One after the other is fine. */
SEC("struct_ops/serve")
void BPF_PROG(ok_two_handles)
{
	struct bpf_testmod_job_cont *cont;

	cont = bpf_testmod_job_next();
	if (cont)
		coro_resume(cont);
	cont = bpf_testmod_job_next();
	if (cont)
		coro_resume(cont);
}
CASE(case_ok_two_handles, START(ok_path), SERVE(ok_two_handles));

/* The pointer is good for one call. */
SEC("struct_ops/serve")
void BPF_PROG(handle_twice)
{
	struct bpf_testmod_job_cont *cont = bpf_testmod_job_next();

	if (!cont)
		return;
	coro_resume(cont);
	coro_resume(cont);
}
CASE(case_handle_twice, START(ok_path), SERVE(handle_twice));

/* The members of the struct_ops serve the queue: a program of another type cannot. */
SEC("syscall")
int not_struct_ops(void *ctx)
{
	struct bpf_testmod_job_cont *cont = bpf_testmod_job_next();

	if (cont)
		bpf_testmod_job_cont_drop(cont);
	return 0;
}

/* Nor can a member of another struct_ops. */
SEC("struct_ops/test_1")
int BPF_PROG(not_a_member)
{
	struct bpf_testmod_job_cont *cont = bpf_testmod_job_next();

	if (cont)
		bpf_testmod_job_cont_drop(cont);
	return 0;
}

SEC(".struct_ops")
struct bpf_testmod_ops case_not_a_member = {
	.test_1 = (void *)not_a_member,
};

/* A kfunc that is no edge of the graph cannot take a frame with the job in it. */
#define suspend_elsewhere_kfunc(frame)	bpf_kfunc_coro_suspend(0, frame)

SEC("struct_ops/start")
int BPF_PROG(suspend_elsewhere, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, suspend_elsewhere_kfunc, resume_abandon, destroy);
	return 0;
}
CASE(case_suspend_elsewhere, START(suspend_elsewhere));

/* A function of the program moves the job like the program itself. */
static __noinline void prepare(struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
}

SEC("struct_ops/start")
int BPF_PROG(ok_subprog, struct bpf_testmod_job *job)
{
	prepare(job);
	SUSPEND(job, bpf_testmod_job_defer, resume_abandon, destroy);
	return 0;
}
CASE(case_ok_subprog, START(ok_subprog));

/* It moves the job on one of its paths only: the caller has it at "new" on the other. */
static __noinline void prepare_maybe(struct bpf_testmod_job *job)
{
	if (counter)
		bpf_testmod_job_prepare(job);
}

SEC("struct_ops/start")
int BPF_PROG(subprog_maybe, struct bpf_testmod_job *job)
{
	prepare_maybe(job);
	SUSPEND(job, bpf_testmod_job_defer, resume_abandon, destroy);
	return 0;
}
CASE(case_subprog_maybe, START(subprog_maybe));

/* A function can end the job for its caller. */
static __noinline void end(struct bpf_testmod_job *job)
{
	bpf_testmod_job_abandon(job);
}

SEC("struct_ops/start")
int BPF_PROG(ok_subprog_ends, struct bpf_testmod_job *job)
{
	prepare(job);
	end(job);
	return 0;
}
CASE(case_ok_subprog_ends, START(ok_subprog_ends));

/* The job of a callback's caller: an edge is taken once, whatever the loop does. */
static int loop_prepare(__u32 i, void *ctx)
{
	struct bpf_testmod_job **job = ctx;

	bpf_testmod_job_prepare(*job);
	return 0;
}

SEC("struct_ops/start")
int BPF_PROG(loop_op, struct bpf_testmod_job *job)
{
	bpf_loop(2, loop_prepare, &job, 0);
	bpf_testmod_job_abandon(job);
	return 0;
}
CASE(case_loop_op, START(loop_op));

/* The landing pad of a program that holds a continuation drops it. */
SEC("struct_ops/serve")
void BPF_PROG(ok_throw_handle)
{
	struct bpf_testmod_job_cont *cont = bpf_testmod_job_next();

	if (!cont)
		return;
	if (counter)
		bpf_throw(0);
	coro_resume(cont);
}
CASE(case_ok_throw_handle, START(ok_path), SERVE(ok_throw_handle));

/* The kernel unwinds the program: its landing pad ends the job with a kfunc of the graph. */
SEC("struct_ops/start")
int BPF_PROG(ok_throw, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	if (counter)
		bpf_throw(0);
	bpf_testmod_job_abandon(job);
	return 0;
}
CASE(case_ok_throw, START(ok_throw));

/*
 * The queue "sys" is resumed by syscall programs, so a continuation of it is code of a
 * syscall program. Such code can park the job in a queue of its own where the graph has a
 * park edge. The program keeps the pointer to the parked frame in a map.
 */
struct kept {
	struct bpf_coro_syscall __kptr *coro;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct kept);
} kept SEC(".maps");

/* Keep a parked frame in the map, and drop the frame that was there. */
static __always_inline void keep(struct bpf_coro_syscall *coro)
{
	struct kept *k;
	__u32 idx = 0;

	k = bpf_map_lookup_elem(&kept, &idx);
	if (k)
		coro = bpf_kptr_xchg(&k->coro, coro);
	if (coro)
		bpf_coro_drop_syscall(coro);
}

/* The job is at "sent". The graph has a park edge from there to "kept". */
static __noinline __used void ok_sent(void *frame)
{
	__u64 *f = frame;

	f[0] = (__u64)resume_abandon;
	keep(bpf_coro_park_syscall(frame));
}

SEC("struct_ops/start")
int BPF_PROG(ok_park, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, bpf_testmod_job_send, ok_sent, destroy);
	return 0;
}
CASE(case_ok_park, START(ok_park));

/*
 * A program that takes continuations out of a queue is bound to the programs whose
 * continuations they are, as an executor is. prog_tests loads one program at a time, and no
 * member with it, so the syscall programs below that serve a queue are bound to this
 * program, which stands for a member.
 */
SEC("syscall")
int owner(void *ctx)
{
	return 0;
}

/* A syscall program takes a continuation out of the queue "sys" and calls it. */
SEC("syscall")
__coro_prog(owner)
int ok_sys_resumes(void *ctx)
{
	struct bpf_testmod_job_sys *cont = bpf_testmod_job_sys_next();

	if (!cont)
		return 0;
	bpf_rcu_read_lock();
	coro_resume(cont);
	bpf_rcu_read_unlock();
	return 0;
}

/*
 * The queue hands a continuation to the program that suspended it, to a member of the same
 * struct_ops map, and to a program that is bound to the program that suspended it. This
 * program is none of them: it is no member, it is bound to no program, and it sends no job
 * to the queue. It would take nothing at any call, so it is not loaded. A member that takes
 * a continuation out is bound to nothing either, like ok_serve() above, and so is a program
 * that takes out what it suspended itself, like ok_round_in_region() below. Both load.
 */
SEC("syscall")
int sys_takes_unbound(void *ctx)
{
	struct bpf_testmod_job_sys *cont = bpf_testmod_job_sys_next();

	if (cont)
		bpf_testmod_job_sys_drop(cont);
	return 0;
}

/* It takes the parked frame out of its map and calls it. */
SEC("syscall")
int ok_sys_resumes_kept(void *ctx)
{
	struct bpf_coro_syscall *coro;
	struct kept *k;
	__u32 idx = 0;

	k = bpf_map_lookup_elem(&kept, &idx);
	if (!k)
		return 0;
	coro = bpf_kptr_xchg(&k->coro, NULL);
	if (!coro)
		return 0;
	bpf_rcu_read_lock();
	coro_resume(coro);
	bpf_rcu_read_unlock();
	return 0;
}

/* A member of the struct_ops is not a syscall program: the queue "sys" is not for it. */
SEC("struct_ops/serve")
void BPF_PROG(sys_wrong_type)
{
	struct bpf_testmod_job_sys *cont = bpf_testmod_job_sys_next();

	if (cont)
		coro_resume(cont);
}
CASE(case_sys_wrong_type, START(ok_park), SERVE(sys_wrong_type));

/* The job is at "kept" in the continuation of the parked frame. No park edge leaves "kept". */
static __noinline __used void kept_parks(void *frame)
{
	keep(bpf_coro_park_syscall(frame));
}

static __noinline __used void sent_parks_twice(void *frame)
{
	__u64 *f = frame;

	f[0] = (__u64)kept_parks;
	keep(bpf_coro_park_syscall(frame));
}

SEC("struct_ops/start")
int BPF_PROG(park_no_edge, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, bpf_testmod_job_send, sent_parks_twice, destroy);
	return 0;
}
CASE(case_park_no_edge, START(park_no_edge));

/* The queue "kept" is one of syscall programs. The frame is parked for XDP programs here. */
static __noinline __used void sent_parks_xdp(void *frame)
{
	__u64 *f = frame;
	struct bpf_coro_xdp *coro;

	f[0] = (__u64)resume_abandon;
	coro = bpf_coro_park_xdp(frame);
	if (coro)
		bpf_coro_drop_xdp(coro);
}

SEC("struct_ops/start")
int BPF_PROG(park_wrong_type, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, bpf_testmod_job_send, sent_parks_xdp, destroy);
	return 0;
}
CASE(case_park_wrong_type, START(park_wrong_type));

/*
 * A syscall program can call a parked frame from a callback of a timer too, so the
 * continuation of the parked frame cannot rely on a task. The end that needs one is
 * refused, and the job at "kept" has to end another way.
 */
static __noinline __used void kept_done(void *frame)
{
	__u64 *f = frame;

	bpf_testmod_job_done((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

static __noinline __used void sent_parks_done(void *frame)
{
	__u64 *f = frame;

	f[0] = (__u64)kept_done;
	keep(bpf_coro_park_syscall(frame));
}

SEC("struct_ops/start")
int BPF_PROG(park_cont_ctx, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, bpf_testmod_job_send, sent_parks_done, destroy);
	return 0;
}
CASE(case_park_cont_ctx, START(park_cont_ctx));

/* A parked frame holds its job: a frame at "sent" needs a destroy function like any other. */
static __noinline __used void sent_parks_no_destroy(void *frame)
{
	__u64 *f = frame;

	f[0] = (__u64)resume_abandon;
	f[1] = 0;
	keep(bpf_coro_park_syscall(frame));
}

SEC("struct_ops/start")
int BPF_PROG(park_no_destroy, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, bpf_testmod_job_send, sent_parks_no_destroy, destroy);
	return 0;
}
CASE(case_park_no_destroy, START(park_no_destroy));

/*
 * A kfunc that may decline returns a bool, which is the low byte of R0. The other bits of
 * R0 are not defined. A test of all 64 bits does not tell the two outcomes apart, so the
 * code behind it is checked for both: bpf_testmod_job_prepare() runs with the job at
 * "ready" as well.
 */
SEC("struct_ops/start")
__naked int declined_wide(void)
{
	asm volatile ("					\
	r6 = *(u64 *)(r1 + 0);				\
	r1 = r6;					\
	call %[bpf_testmod_job_try_prepare];		\
	if r0 == 1 goto 1f;				\
	r1 = r6;					\
	call %[bpf_testmod_job_prepare];		\
1:	r1 = r6;					\
	call %[bpf_testmod_job_abandon];		\
	r0 = 0;						\
	exit;						\
"	:
	: __imm(bpf_testmod_job_try_prepare),
	  __imm(bpf_testmod_job_prepare),
	  __imm(bpf_testmod_job_abandon)
	: __clobber_all);
}
CASE(case_declined_wide, START(declined_wide));

/* The program narrows R0 to the bool first, as a compiler does. */
SEC("struct_ops/start")
__naked int ok_declined_narrow(void)
{
	asm volatile ("					\
	r6 = *(u64 *)(r1 + 0);				\
	r1 = r6;					\
	call %[bpf_testmod_job_try_prepare];		\
	w0 &= 1;					\
	if r0 == 1 goto 1f;				\
	r1 = r6;					\
	call %[bpf_testmod_job_prepare];		\
1:	r1 = r6;					\
	call %[bpf_testmod_job_abandon];		\
	r0 = 0;						\
	exit;						\
"	:
	: __imm(bpf_testmod_job_try_prepare),
	  __imm(bpf_testmod_job_prepare),
	  __imm(bpf_testmod_job_abandon)
	: __clobber_all);
}
CASE(case_ok_declined_narrow, START(ok_declined_narrow));

/*
 * The destroy function is verified at each node at which it can run. The kernel runs it when
 * it takes the job back. The job never went to "served" then: it is still at "later", where
 * bpf_testmod_job_hand() suspended it. The member serve() can call it too, for a job that it
 * took out of the queue, which is at "served". The resume function ends the job with
 * bpf_testmod_job_done(), and the destroy function cannot: that edge does not leave "later".
 */
static __noinline __used void destroy_done(void *frame)
{
	__u64 *f = frame;

	bpf_testmod_job_done((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

static __noinline __used void later_hands(void *frame)
{
	__u64 *f = frame;

	f[0] = (__u64)ok_served;
	f[1] = (__u64)destroy_done;
	bpf_testmod_job_hand(frame);
}

SEC("struct_ops/start")
int BPF_PROG(destroy_wrong_node, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, bpf_testmod_job_defer, later_hands, destroy);
	return 0;
}
CASE(case_destroy_wrong_node, START(destroy_wrong_node));

/*
 * Only the module resumes the queue "later", so only the module runs the destroy function
 * of a frame there, for a job that it takes back at "ready". The function can use an edge
 * that leaves "ready".
 */
static __noinline __used void pins_and_ends(void *frame)
{
	__u64 *f = frame;

	bpf_testmod_job_pin((struct bpf_testmod_job *)f[2]);
	bpf_testmod_job_unpin((struct bpf_testmod_job *)f[2]);
	bpf_testmod_job_abandon((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

SEC("struct_ops/start")
int BPF_PROG(ok_destroy_source, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, bpf_testmod_job_defer, resume_abandon, pins_and_ends);
	return 0;
}
CASE(case_ok_destroy_source, START(ok_destroy_source));

/*
 * A function that is in both slots is the resume function too. The module resumes it with
 * the job at "later", and bpf_testmod_job_pin() does not leave "later".
 */
SEC("struct_ops/start")
int BPF_PROG(one_function_source, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, bpf_testmod_job_defer, pins_and_ends, pins_and_ends);
	return 0;
}
CASE(case_one_function_source, START(one_function_source));

/*
 * A syscall program that holds a continuation of the queue "sys" can call the destroy
 * function, with the job at "sent". The module runs it for a job that it takes back, at
 * "ready". Both nodes end the job with bpf_testmod_job_abandon(), in the function and in a
 * landing pad of it.
 */
static __noinline __used void destroy_throws(void *frame)
{
	__u64 *f = frame;

	if (counter)
		bpf_throw(0);
	bpf_testmod_job_abandon((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

SEC("struct_ops/start")
int BPF_PROG(ok_destroy_two_nodes, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, bpf_testmod_job_send, resume_abandon, destroy_throws);
	return 0;
}
CASE(case_ok_destroy_two_nodes, START(ok_destroy_two_nodes));

/*
 * The destroy function of a parked frame starts with the job at "kept", like the resume
 * function: the program that holds the frame calls it, or the kernel does when the program
 * goes. bpf_testmod_job_done() leaves "kept", so the node does not refuse it. The edge needs
 * a task, which the function of a parked frame cannot rely on.
 */
static __noinline __used void sent_parks_destroy_done(void *frame)
{
	__u64 *f = frame;

	f[0] = (__u64)resume_abandon;
	f[1] = (__u64)kept_done;
	keep(bpf_coro_park_syscall(frame));
}

SEC("struct_ops/start")
int BPF_PROG(park_destroy_node, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, bpf_testmod_job_send, sent_parks_destroy_done, destroy);
	return 0;
}
CASE(case_park_destroy_node, START(park_destroy_node));

/*
 * The queue "served" is ordered: the next continuation comes out when the previous one
 * has returned. A continuation of the queue runs while its caller has not come back from
 * it, so it cannot take the next one out, not even to drop it.
 */
static __noinline __used void served_takes(void *frame)
{
	struct bpf_testmod_job_cont *cont;
	__u64 *f = frame;

	cont = bpf_testmod_job_next();
	if (cont)
		bpf_testmod_job_cont_drop(cont);
	bpf_testmod_job_done((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

static __noinline __used void later_hands_takes(void *frame)
{
	__u64 *f = frame;

	f[0] = (__u64)served_takes;
	bpf_testmod_job_hand(frame);
}

SEC("struct_ops/start")
int BPF_PROG(cont_takes_ordered, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, bpf_testmod_job_defer, later_hands_takes, destroy);
	return 0;
}
CASE(case_cont_takes_ordered, START(cont_takes_ordered));

/*
 * A global function is checked without its caller, which may hold a continuation of the
 * ordered queue. So it cannot take one out.
 */
__noinline int take_and_drop(void)
{
	struct bpf_testmod_job_cont *cont = bpf_testmod_job_next();

	if (cont)
		bpf_testmod_job_cont_drop(cont);
	return 0;
}

SEC("struct_ops/serve")
void BPF_PROG(global_takes_ordered)
{
	struct bpf_testmod_job_cont *cont = bpf_testmod_job_next();

	if (!cont)
		return;
	take_and_drop();
	coro_resume(cont);
}
CASE(case_global_takes_ordered, START(ok_path), SERVE(global_takes_ordered));

/* The landing pad releases the iterator with a kfunc that may sleep. */
SEC("syscall")
int ok_pad_sleeps(void *ctx)
{
	struct bpf_iter_kmem_cache it;

	bpf_iter_kmem_cache_new(&it);
	if (counter)
		bpf_throw(0);
	bpf_iter_kmem_cache_destroy(&it);
	return 0;
}

/*
 * Queues that are served where code may sleep, see BPF_COMPUTE_Q_SLEEPS. The module resumes
 * the queue "nap", and the continuation sleeps and hands the job to the queue "slow". A
 * sleepable member takes it out and calls it outside a read section of RCU, and that
 * continuation sleeps too. The member that suspends is not sleepable.
 */
#define coro_destroy(coro)	((void (*)(void *))((void **)(coro))[1])(coro)

static __noinline __used void ok_slow(void *frame)
{
	__u64 *f = frame;

	bpf_testmod_job_wait((struct bpf_testmod_job *)f[2]);
	bpf_testmod_job_done((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

static __noinline __used void ok_napped(void *frame)
{
	__u64 *f = frame;

	bpf_testmod_job_wait((struct bpf_testmod_job *)f[2]);
	f[0] = (__u64)ok_slow;
	bpf_testmod_job_hand_slow(frame);
}

SEC("struct_ops/start")
int BPF_PROG(ok_sleeps, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, bpf_testmod_job_rest, ok_napped, destroy);
	return 0;
}

SEC("struct_ops.s/serve")
void BPF_PROG(ok_slow_serve)
{
	struct bpf_testmod_job_slow *cont = bpf_testmod_job_slow_next();

	if (cont)
		coro_resume(cont);
}
CASE(case_ok_sleeps, START(ok_sleeps), SERVE(ok_slow_serve));

/* The member drops the continuation, or calls its destroy function in a read section of RCU. */
SEC("struct_ops.s/serve")
void BPF_PROG(ok_slow_drop)
{
	struct bpf_testmod_job_slow *cont = bpf_testmod_job_slow_next();

	if (!cont)
		return;
	if (counter) {
		bpf_testmod_job_slow_drop(cont);
		return;
	}
	bpf_rcu_read_lock();
	coro_destroy(cont);
	bpf_rcu_read_unlock();
}
CASE(case_ok_slow_drop, START(ok_sleeps), SERVE(ok_slow_drop));

/* A syscall program serves the queue "sys_slow". Its continuation is code of that type. */
static __noinline __used void ok_sent_slow(void *frame)
{
	__u64 *f = frame;

	bpf_testmod_job_wait((struct bpf_testmod_job *)f[2]);
	bpf_testmod_job_done((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

SEC("struct_ops/start")
int BPF_PROG(ok_send_slow, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, bpf_testmod_job_send_slow, ok_sent_slow, destroy);
	return 0;
}
CASE(case_ok_send_slow, START(ok_send_slow));

SEC("syscall")
__coro_prog(owner)
int ok_sys_slow_resumes(void *ctx)
{
	struct bpf_testmod_job_sys_slow *cont = bpf_testmod_job_sys_slow_next();

	if (cont)
		coro_resume(cont);
	return 0;
}

/* The queue "sys" is served in a task, but it does not say that its continuations sleep. */
static __noinline __used void sent_sleeps(void *frame)
{
	__u64 *f = frame;

	bpf_testmod_job_wait((struct bpf_testmod_job *)f[2]);
	bpf_testmod_job_abandon((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

SEC("struct_ops/start")
int BPF_PROG(cont_sleeps, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, bpf_testmod_job_send, sent_sleeps, destroy);
	return 0;
}
CASE(case_cont_sleeps, START(cont_sleeps));

/* The destroy function does not sleep, also in a queue whose continuations do. */
static __noinline __used void destroy_waits(void *frame)
{
	__u64 *f = frame;

	bpf_testmod_job_wait((struct bpf_testmod_job *)f[2]);
	bpf_testmod_job_abandon((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

SEC("struct_ops/start")
int BPF_PROG(destroy_sleeps, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, bpf_testmod_job_rest, ok_napped, destroy_waits);
	return 0;
}
CASE(case_destroy_sleeps, START(destroy_sleeps));

/* The continuation may sleep, and the member calls it in a read section of RCU. */
SEC("struct_ops.s/serve")
void BPF_PROG(slow_in_rcu)
{
	struct bpf_testmod_job_slow *cont = bpf_testmod_job_slow_next();

	if (!cont)
		return;
	bpf_rcu_read_lock();
	coro_resume(cont);
	bpf_rcu_read_unlock();
}
CASE(case_slow_in_rcu, START(ok_sleeps), SERVE(slow_in_rcu));

/* A syscall program calls it in a region with bottom halves disabled. */
SEC("syscall")
int sys_slow_bh_off(void *ctx)
{
	struct bpf_testmod_job_sys_slow *cont = bpf_testmod_job_sys_slow_next();

	if (!cont)
		return 0;
	bpf_local_bh_disable();
	coro_resume(cont);
	bpf_local_bh_enable();
	return 0;
}

/* The member is not sleepable. */
SEC("struct_ops/serve")
void BPF_PROG(slow_not_sleepable)
{
	struct bpf_testmod_job_slow *cont = bpf_testmod_job_slow_next();

	if (cont)
		coro_resume(cont);
}
CASE(case_slow_not_sleepable, START(ok_sleeps), SERVE(slow_not_sleepable));

/* The destroy function was verified as code in a read section of RCU, and is called so. */
SEC("struct_ops.s/serve")
void BPF_PROG(slow_destroy_no_rcu)
{
	struct bpf_testmod_job_slow *cont = bpf_testmod_job_slow_next();

	if (cont)
		coro_destroy(cont);
}
CASE(case_slow_destroy_no_rcu, START(ok_sleeps), SERVE(slow_destroy_no_rcu));

/*
 * A program does not sleep with a continuation in its hands, whatever its queue. The kernel
 * cannot take the job back from the program.
 */
SEC("struct_ops.s/serve")
void BPF_PROG(handle_sleeps)
{
	struct bpf_testmod_job_cont *cont = bpf_testmod_job_next();

	if (!cont)
		return;
	bpf_testmod_job_sync();
	bpf_rcu_read_lock();
	coro_resume(cont);
	bpf_rcu_read_unlock();
}
CASE(case_handle_sleeps, START(ok_path), SERVE(handle_sleeps));

/* The call of a continuation that sleeps is a sleep with the other one. */
SEC("struct_ops.s/serve")
void BPF_PROG(slow_two_handles)
{
	struct bpf_testmod_job_slow *a, *b;

	a = bpf_testmod_job_slow_next();
	if (!a)
		return;
	b = bpf_testmod_job_slow_next();
	if (!b) {
		coro_resume(a);
		return;
	}
	coro_resume(a);
	coro_resume(b);
}
CASE(case_slow_two_handles, START(ok_sleeps), SERVE(slow_two_handles));

/* The program drops the other one first. */
SEC("struct_ops.s/serve")
void BPF_PROG(ok_slow_two)
{
	struct bpf_testmod_job_slow *a, *b;

	a = bpf_testmod_job_slow_next();
	if (!a)
		return;
	b = bpf_testmod_job_slow_next();
	if (b)
		bpf_testmod_job_slow_drop(b);
	coro_resume(a);
}
CASE(case_ok_slow_two, START(ok_sleeps), SERVE(ok_slow_two));

/* A helper that may sleep. */
SEC("syscall")
int sys_handle_helper_sleeps(void *ctx)
{
	struct bpf_testmod_job_sys_slow *cont = bpf_testmod_job_sys_slow_next();
	char c;

	if (!cont)
		return 0;
	bpf_copy_from_user(&c, sizeof(c), NULL);
	coro_resume(cont);
	return 0;
}

/* A global function that may sleep. */
__noinline int global_sleeps(void)
{
	bpf_testmod_job_sync();
	return 0;
}

SEC("struct_ops.s/serve")
void BPF_PROG(handle_global_sleeps)
{
	struct bpf_testmod_job_slow *cont = bpf_testmod_job_slow_next();

	if (!cont)
		return;
	global_sleeps();
	coro_resume(cont);
}
CASE(case_handle_global_sleeps, START(ok_sleeps), SERVE(handle_global_sleeps));

/*
 * A global function that does not sleep. It is verified for a caller that holds a
 * continuation, as sleepable code that cannot sleep.
 */
__noinline int global_counts(void)
{
	counter++;
	return 0;
}

SEC("struct_ops.s/serve")
void BPF_PROG(ok_handle_global)
{
	struct bpf_testmod_job_slow *cont = bpf_testmod_job_slow_next();

	if (!cont)
		return;
	global_counts();
	coro_resume(cont);
}
CASE(case_ok_handle_global, START(ok_sleeps), SERVE(ok_handle_global));

/*
 * The landing pad may drop the continuation after it has destroyed the iterator, which
 * sleeps. So the program is refused.
 */
SEC("syscall")
int sys_handle_pad_sleeps(void *ctx)
{
	struct bpf_testmod_job_sys_slow *cont;
	struct bpf_iter_kmem_cache it;

	bpf_iter_kmem_cache_new(&it);
	cont = bpf_testmod_job_sys_slow_next();
	if (cont) {
		if (counter)
			bpf_throw(0);
		bpf_testmod_job_sys_slow_drop(cont);
	}
	bpf_iter_kmem_cache_destroy(&it);
	return 0;
}

/*
 * A program that is no member of the struct_ops gets its job from the open kfunc. The job
 * is at "ready" once the program has checked the pointer. The program ends the job or
 * suspends it, like a job that the kernel passed in.
 */
SEC("syscall")
int ok_open(void *ctx)
{
	struct bpf_testmod_job *job = bpf_testmod_job_open(0);

	if (job)
		bpf_testmod_job_abandon(job);
	return 0;
}

/* The worker of the module resumes the job at "worked", in a task. */
static __noinline __used void ok_worked(void *frame)
{
	__u64 *f = frame;

	bpf_testmod_job_done((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

#define job_work_first(frame)	bpf_testmod_job_work(0, frame)

SEC("syscall")
int ok_open_suspends(void *ctx)
{
	struct bpf_testmod_job *job = bpf_testmod_job_open(0);

	if (!job)
		return 0;
	SUSPEND(job, job_work_first, ok_worked, destroy);
	return 0;
}

/* The landing pad ends a job that the program opened. */
SEC("syscall")
int ok_open_throws(void *ctx)
{
	struct bpf_testmod_job *job = bpf_testmod_job_open(0);

	if (!job)
		return 0;
	if (counter)
		bpf_throw(0);
	bpf_testmod_job_abandon(job);
	return 0;
}

/* The pad tests the pointer first if the program has not: the kfunc may have returned NULL. */
SEC("syscall")
int ok_open_throws_unchecked(void *ctx)
{
	struct bpf_testmod_job *job = bpf_testmod_job_open(0);

	if (counter)
		bpf_throw(0);
	if (job)
		bpf_testmod_job_abandon(job);
	return 0;
}

/* A member of the struct_ops can open a second job, to make a request of the path. */
SEC("struct_ops/start")
int BPF_PROG(ok_member_opens, struct bpf_testmod_job *job)
{
	struct bpf_testmod_job *req = bpf_testmod_job_open(1);

	if (req)
		bpf_testmod_job_abandon(req);
	bpf_testmod_job_abandon(job);
	return 0;
}
CASE(case_ok_member_opens, START(ok_member_opens));

/* The job that the program opened is a reference: the program cannot return with it. */
SEC("syscall")
int open_leak(void *ctx)
{
	struct bpf_testmod_job *job = bpf_testmod_job_open(0);

	if (!job)
		return 0;
	counter++;
	return 0;
}

/* The kfunc may return NULL: the program has no job before it has checked. */
SEC("syscall")
int open_no_check(void *ctx)
{
	struct bpf_testmod_job *job = bpf_testmod_job_open(0);

	bpf_testmod_job_abandon(job);
	return 0;
}

/* The job starts at "ready", and bpf_testmod_job_prepare() is an edge from "new". */
SEC("syscall")
int open_wrong_node(void *ctx)
{
	struct bpf_testmod_job *job = bpf_testmod_job_open(0);

	if (!job)
		return 0;
	bpf_testmod_job_prepare(job);
	bpf_testmod_job_abandon(job);
	return 0;
}

/* The open edge needs a task, and nothing is known about where a tc program runs. */
SEC("tc")
int open_wrong_ctx(struct __sk_buff *skb)
{
	struct bpf_testmod_job *job = bpf_testmod_job_open(0);

	if (job)
		bpf_testmod_job_abandon(job);
	return 0;
}

/* A frame holds one job: not the job of the member and one that the member opened. */
SEC("struct_ops/start")
int BPF_PROG(open_two_in_frame, struct bpf_testmod_job *job)
{
	struct bpf_testmod_job *req;
	__u64 *f;

	bpf_testmod_job_prepare(job);
	req = bpf_testmod_job_open(1);
	if (!req) {
		bpf_testmod_job_abandon(job);
		return 0;
	}
	f = bpf_coro_frame_alloc(32, NULL);
	if (!f) {
		bpf_testmod_job_abandon(req);
		bpf_testmod_job_abandon(job);
		return 0;
	}
	f[0] = (__u64)resume_abandon;
	f[1] = (__u64)destroy;
	f[2] = (__u64)job;
	f[3] = (__u64)req;
	bpf_testmod_job_defer(f);
	return 0;
}
CASE(case_open_two_in_frame, START(open_two_in_frame));

/*
 * The members of the struct_ops resume the queue "served". A syscall program has a job of
 * its own now, but it still cannot suspend it into that queue.
 */
SEC("syscall")
int open_hands_served(void *ctx)
{
	struct bpf_testmod_job *job = bpf_testmod_job_open(0);

	if (!job)
		return 0;
	SUSPEND(job, bpf_testmod_job_defer, ok_later, destroy);
	return 0;
}

/* A helper that only a syscall program has. */
static __always_inline void syscall_helper(void)
{
	static const char name[] = "bpf_coro_run";
	__u64 addr;

	bpf_kallsyms_lookup_name(name, sizeof(name), 0, &addr);
}

/*
 * The queue "worker" states the type of a syscall program. Its continuation is code of
 * such a program, also in a frame of the member start(): it calls a helper that only a
 * syscall program has, and it takes a continuation out of the queue "sys".
 */
static __noinline __used void worked_as_syscall(void *frame)
{
	struct bpf_testmod_job_sys *cont;
	__u64 *f = frame;

	syscall_helper();
	cont = bpf_testmod_job_sys_next();
	if (cont)
		bpf_testmod_job_sys_drop(cont);
	bpf_testmod_job_done((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

SEC("struct_ops/start")
int BPF_PROG(ok_queue_type, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, job_work_first, worked_as_syscall, destroy);
	return 0;
}
CASE(case_ok_queue_type, START(ok_queue_type));

/* The destroy function of such a frame is code of a syscall program too. */
static __noinline __used void destroy_as_syscall(void *frame)
{
	__u64 *f = frame;

	syscall_helper();
	bpf_testmod_job_abandon((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

SEC("struct_ops/start")
int BPF_PROG(ok_queue_type_destroy, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, job_work_first, ok_worked, destroy_as_syscall);
	return 0;
}
CASE(case_ok_queue_type_destroy, START(ok_queue_type_destroy));

/* It is not code of a member any more, so the queue "served" is not for it. */
static __noinline __used void worked_takes_served(void *frame)
{
	struct bpf_testmod_job_cont *cont = bpf_testmod_job_next();
	__u64 *f = frame;

	if (cont)
		bpf_testmod_job_cont_drop(cont);
	bpf_testmod_job_done((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

SEC("struct_ops/start")
int BPF_PROG(queue_type_not_member, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, job_work_first, worked_takes_served, destroy);
	return 0;
}
CASE(case_queue_type_not_member, START(queue_type_not_member));

/*
 * The queue "later" states no type. Its continuation is code of the program that suspended
 * the job, here a member of the struct_ops, which does not have the helper.
 */
static __noinline __used void later_as_syscall(void *frame)
{
	__u64 *f = frame;

	syscall_helper();
	bpf_testmod_job_abandon((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

SEC("struct_ops/start")
int BPF_PROG(queue_no_type, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, bpf_testmod_job_defer, later_as_syscall, destroy);
	return 0;
}
CASE(case_queue_no_type, START(queue_no_type));

/* Nor can such code take a continuation out of the queue "sys". */
static __noinline __used void later_takes_sys(void *frame)
{
	struct bpf_testmod_job_sys *cont = bpf_testmod_job_sys_next();
	__u64 *f = frame;

	if (cont)
		bpf_testmod_job_sys_drop(cont);
	bpf_testmod_job_abandon((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

SEC("struct_ops/start")
int BPF_PROG(queue_no_type_sys, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, bpf_testmod_job_defer, later_takes_sys, destroy);
	return 0;
}
CASE(case_queue_no_type_sys, START(queue_no_type_sys));

/*
 * Regions with bottom halves off, see bpf_local_bh_disable(). A graph states context
 * conditions and adds no context. Inside a region the code of a syscall program has bh_off
 * as well as task. So it can take an edge that needs bh_off there, and it can call a
 * continuation of a queue that states bh_off there.
 */

/* A syscall program opens a job and pins it inside a region. */
SEC("syscall")
int ok_region_pin(void *ctx)
{
	struct bpf_testmod_job *job = bpf_testmod_job_open(0);

	if (!job)
		return 0;
	bpf_local_bh_disable();
	bpf_testmod_job_pin(job);
	bpf_testmod_job_unpin(job);
	bpf_local_bh_enable();
	bpf_testmod_job_abandon(job);
	return 0;
}

/* The outer one of two regions keeps the context. */
SEC("syscall")
int ok_region_pin_outer(void *ctx)
{
	struct bpf_testmod_job *job = bpf_testmod_job_open(0);

	if (!job)
		return 0;
	bpf_local_bh_disable();
	bpf_local_bh_disable();
	bpf_testmod_job_pin(job);
	bpf_local_bh_enable();
	bpf_testmod_job_unpin(job);
	bpf_local_bh_enable();
	bpf_testmod_job_abandon(job);
	return 0;
}

/* A static function is in the region of its caller. */
static __noinline void pin_and_unpin(struct bpf_testmod_job *job)
{
	bpf_testmod_job_pin(job);
	bpf_testmod_job_unpin(job);
}

SEC("syscall")
int ok_region_pin_callee(void *ctx)
{
	struct bpf_testmod_job *job = bpf_testmod_job_open(0);

	if (!job)
		return 0;
	bpf_local_bh_disable();
	pin_and_unpin(job);
	bpf_local_bh_enable();
	bpf_testmod_job_abandon(job);
	return 0;
}

/* The kernel unwinds the program in the region. The pad leaves the region and ends the job. */
SEC("syscall")
int ok_region_throw(void *ctx)
{
	struct bpf_testmod_job *job = bpf_testmod_job_open(0);

	if (!job)
		return 0;
	bpf_local_bh_disable();
	bpf_testmod_job_pin(job);
	bpf_testmod_job_unpin(job);
	if (counter)
		bpf_throw(0);
	bpf_local_bh_enable();
	bpf_testmod_job_abandon(job);
	return 0;
}

/*
 * The kernel cannot unwind the program while the job is pinned. A landing pad leaves the
 * region first and ends the job then, where the program has no bottom halves off, and the pin
 * needs them off for as long as the job has it.
 */
SEC("syscall")
int region_pin_throw(void *ctx)
{
	struct bpf_testmod_job *job = bpf_testmod_job_open(0);

	if (!job)
		return 0;
	bpf_local_bh_disable();
	bpf_testmod_job_pin(job);
	if (counter)
		bpf_throw(0);
	bpf_testmod_job_unpin(job);
	bpf_local_bh_enable();
	bpf_testmod_job_abandon(job);
	return 0;
}

/* A syscall program runs in a task. Outside a region nothing gives it bh_off. */
SEC("syscall")
int pin_no_region(void *ctx)
{
	struct bpf_testmod_job *job = bpf_testmod_job_open(0);

	if (!job)
		return 0;
	bpf_testmod_job_pin(job);
	bpf_testmod_job_unpin(job);
	bpf_testmod_job_abandon(job);
	return 0;
}

/*
 * The pin needs bottom halves off for as long as the job has it, not only where the program
 * takes it. So the region does not end with a pinned job: the program would hold the pin
 * behind it, here across a sleep.
 */
SEC("syscall")
int pin_outlives_region(void *ctx)
{
	struct bpf_testmod_job *job = bpf_testmod_job_open(0);
	char buf[8];

	if (!job)
		return 0;
	bpf_local_bh_disable();
	bpf_testmod_job_pin(job);
	bpf_local_bh_enable();
	bpf_copy_from_user(buf, sizeof(buf), NULL);
	bpf_local_bh_disable();
	bpf_testmod_job_unpin(job);
	bpf_local_bh_enable();
	bpf_testmod_job_abandon(job);
	return 0;
}

/* .. and here until the job ends, with an edge that needs no bottom halves off. */
SEC("syscall")
int pin_outlives_region_end(void *ctx)
{
	struct bpf_testmod_job *job = bpf_testmod_job_open(0);

	if (!job)
		return 0;
	bpf_local_bh_disable();
	bpf_testmod_job_pin(job);
	bpf_local_bh_enable();
	bpf_testmod_job_abandon(job);
	return 0;
}

/* The job ends in the region, pinned. */
SEC("syscall")
int ok_region_pin_ends(void *ctx)
{
	struct bpf_testmod_job *job = bpf_testmod_job_open(0);

	if (!job)
		return 0;
	bpf_local_bh_disable();
	bpf_testmod_job_pin(job);
	bpf_testmod_job_abandon(job);
	bpf_local_bh_enable();
	return 0;
}

/* A section with preemption off is no region with bottom halves off. */
SEC("syscall")
int pin_preempt_off(void *ctx)
{
	struct bpf_testmod_job *job = bpf_testmod_job_open(0);

	if (!job)
		return 0;
	bpf_preempt_disable();
	bpf_testmod_job_pin(job);
	bpf_testmod_job_unpin(job);
	bpf_preempt_enable();
	bpf_testmod_job_abandon(job);
	return 0;
}

/* A pinned job must not wait: no suspension edge leaves "pinned". */
SEC("syscall")
int region_suspend_pinned(void *ctx)
{
	struct bpf_testmod_job *job = bpf_testmod_job_open(0);

	if (!job)
		return 0;
	bpf_local_bh_disable();
	bpf_testmod_job_pin(job);
	SUSPEND(job, bpf_testmod_job_send, resume_abandon, destroy);
	bpf_local_bh_enable();
	return 0;
}

/*
 * Syscall programs have the two kfuncs. A member of the struct_ops does not: its entry says
 * that it runs in a task, which does not say that IRQs are on there.
 */
SEC("struct_ops/start")
int BPF_PROG(member_region, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	bpf_local_bh_disable();
	bpf_testmod_job_pin(job);
	bpf_testmod_job_unpin(job);
	bpf_local_bh_enable();
	bpf_testmod_job_abandon(job);
	return 0;
}
CASE(case_member_region, START(member_region));

/*
 * The continuation of the queue "sys" is code of a syscall program, also in a frame of the
 * member. So it has a region.
 */
static __noinline __used void sent_region(void *frame)
{
	__u64 *f = frame;

	bpf_local_bh_disable();
	bpf_testmod_job_abandon((struct bpf_testmod_job *)f[2]);
	bpf_local_bh_enable();
	bpf_coro_frame_free(frame);
}

SEC("struct_ops/start")
int BPF_PROG(ok_member_cont_region, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, bpf_testmod_job_send, sent_region, destroy);
	return 0;
}
CASE(case_ok_member_cont_region, START(ok_member_cont_region));

/*
 * The program suspends a job inside a region and leaves the region before it returns. The
 * region belongs to the code that opened it: nothing of it waits in the queue with the frame.
 */
SEC("syscall")
int ok_region_suspends(void *ctx)
{
	struct bpf_testmod_job *job = bpf_testmod_job_open(0);

	if (!job)
		return 0;
	bpf_local_bh_disable();
	SUSPEND(job, bpf_testmod_job_send, resume_abandon, destroy);
	bpf_local_bh_enable();
	return 0;
}

/*
 * What a coroutine compiles to that suspends inside a region. The code before the
 * suspension returns in the region, and the continuation leaves a region that it is not in.
 * Each of the two is refused.
 */
static __noinline __used void resume_leaves_region(void *frame)
{
	__u64 *f = frame;

	bpf_local_bh_enable();
	bpf_testmod_job_abandon((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

SEC("syscall")
int region_suspended(void *ctx)
{
	struct bpf_testmod_job *job = bpf_testmod_job_open(0);

	if (!job)
		return 0;
	bpf_local_bh_disable();
	SUSPEND(job, bpf_testmod_job_send, resume_leaves_region, destroy);
	return 0;
}

SEC("syscall")
int region_suspended_returns(void *ctx)
{
	struct bpf_testmod_job *job = bpf_testmod_job_open(0);

	if (!job)
		return 0;
	bpf_local_bh_disable();
	SUSPEND(job, bpf_testmod_job_send, resume_abandon, destroy);
	return 0;
}

SEC("syscall")
int region_suspended_cont(void *ctx)
{
	struct bpf_testmod_job *job = bpf_testmod_job_open(0);

	if (!job)
		return 0;
	bpf_local_bh_disable();
	SUSPEND(job, bpf_testmod_job_send, resume_leaves_region, destroy);
	bpf_local_bh_enable();
	return 0;
}

/*
 * The path "testmod_turn". Its queue "round" states bh_off: a continuation runs with bottom
 * halves off, and it ends the turn with an edge that needs that.
 */
static __noinline __used void turn_destroy(void *frame)
{
	__u64 *f = frame;

	bpf_testmod_turn_abandon((struct bpf_testmod_turn *)f[2]);
	bpf_coro_frame_free(frame);
}

static __noinline __used void turn_round(void *frame)
{
	__u64 *f = frame;

	bpf_testmod_turn_done((struct bpf_testmod_turn *)f[2]);
	bpf_coro_frame_free(frame);
}

/* Open a turn and suspend it into the queue "round", with the continuation @resume. */
#define TURN_WAIT(resume)						\
	({								\
		struct bpf_testmod_turn *__t = bpf_testmod_turn_open();	\
		__u64 *__f = bpf_coro_frame_alloc(24, NULL);		\
									\
		if (__f) {						\
			__f[0] = (__u64)(resume);			\
			__f[1] = (__u64)turn_destroy;			\
			__f[2] = (__u64)__t;				\
			bpf_testmod_turn_wait(__f);			\
		} else {						\
			bpf_testmod_turn_abandon(__t);			\
		}							\
	})

/* A syscall program takes a continuation out of the queue and calls it inside a region. */
SEC("syscall")
int ok_round_in_region(void *ctx)
{
	struct bpf_testmod_turn_cont *cont;

	TURN_WAIT(turn_round);
	bpf_local_bh_disable();
	cont = bpf_testmod_turn_next();
	if (cont)
		coro_resume(cont);
	bpf_local_bh_enable();
	return 0;
}

/* Outside a region the program is in a task. A read section of RCU does not change that. */
SEC("syscall")
int round_no_region(void *ctx)
{
	struct bpf_testmod_turn_cont *cont;

	TURN_WAIT(turn_round);
	cont = bpf_testmod_turn_next();
	if (!cont)
		return 0;
	bpf_rcu_read_lock();
	coro_resume(cont);
	bpf_rcu_read_unlock();
	return 0;
}

/* The program takes the continuation out inside a region and calls it behind the region. */
SEC("syscall")
int round_region_left(void *ctx)
{
	struct bpf_testmod_turn_cont *cont;

	TURN_WAIT(turn_round);
	bpf_local_bh_disable();
	cont = bpf_testmod_turn_next();
	bpf_local_bh_enable();
	if (!cont)
		return 0;
	bpf_rcu_read_lock();
	coro_resume(cont);
	bpf_rcu_read_unlock();
	return 0;
}

/* The continuation has a region of its own, inside the one of the program that calls it. */
static __noinline __used void turn_round_region(void *frame)
{
	__u64 *f = frame;

	bpf_local_bh_disable();
	bpf_testmod_turn_done((struct bpf_testmod_turn *)f[2]);
	bpf_local_bh_enable();
	bpf_coro_frame_free(frame);
}

SEC("syscall")
int ok_round_cont_region(void *ctx)
{
	TURN_WAIT(turn_round_region);
	return 0;
}

/*
 * The continuation has bh_off from its queue, and is in no region of its own. So it cannot
 * leave the region of the program that calls it, also not on some paths only.
 */
static __noinline __used void turn_round_leaves(void *frame)
{
	__u64 *f = frame;

	bpf_testmod_turn_done((struct bpf_testmod_turn *)f[2]);
	bpf_coro_frame_free(frame);
	if (counter)
		bpf_local_bh_enable();
}

SEC("syscall")
int round_cont_leaves_region(void *ctx)
{
	TURN_WAIT(turn_round_leaves);
	return 0;
}

/* The continuation leaves a region of its own on some paths only. */
static __noinline __used void turn_round_region_kept(void *frame)
{
	__u64 *f = frame;

	bpf_local_bh_disable();
	bpf_testmod_turn_done((struct bpf_testmod_turn *)f[2]);
	bpf_coro_frame_free(frame);
	if (counter)
		bpf_local_bh_enable();
}

SEC("syscall")
int round_cont_region_kept(void *ctx)
{
	TURN_WAIT(turn_round_region_kept);
	return 0;
}

/*
 * A marked turn must not wait: its mark has a keep time of 0. No edge suspends it, and the
 * program that holds it does not sleep, or the turn would wait as long in the program.
 */

/* The program sleeps when it has taken the mark off. */
SEC("syscall")
int ok_mark_off_sleeps(void *ctx)
{
	struct bpf_testmod_turn *turn = bpf_testmod_turn_open();
	char buf[8];

	bpf_testmod_turn_mark(turn);
	bpf_testmod_turn_unmark(turn);
	bpf_copy_from_user(buf, sizeof(buf), NULL);
	bpf_testmod_turn_abandon(turn);
	return 0;
}

SEC("syscall")
int mark_helper_sleeps(void *ctx)
{
	struct bpf_testmod_turn *turn = bpf_testmod_turn_open();
	char buf[8];

	bpf_testmod_turn_mark(turn);
	bpf_copy_from_user(buf, sizeof(buf), NULL);
	bpf_testmod_turn_unmark(turn);
	bpf_testmod_turn_abandon(turn);
	return 0;
}

/* bpf_task_park() is a sleep like any other. */
SEC("syscall")
int mark_parks(void *ctx)
{
	struct bpf_testmod_turn *turn = bpf_testmod_turn_open();

	bpf_testmod_turn_mark(turn);
	bpf_task_park(0, 0);
	bpf_testmod_turn_unmark(turn);
	bpf_testmod_turn_abandon(turn);
	return 0;
}

/* A global function is verified alone: the call says whether it may sleep. */
SEC("syscall")
int mark_global_sleeps(void *ctx)
{
	struct bpf_testmod_turn *turn = bpf_testmod_turn_open();

	bpf_testmod_turn_mark(turn);
	global_sleeps();
	bpf_testmod_turn_unmark(turn);
	bpf_testmod_turn_abandon(turn);
	return 0;
}

SEC("syscall")
int ok_mark_global(void *ctx)
{
	struct bpf_testmod_turn *turn = bpf_testmod_turn_open();

	bpf_testmod_turn_mark(turn);
	global_counts();
	bpf_testmod_turn_unmark(turn);
	bpf_testmod_turn_abandon(turn);
	return 0;
}

/* The turn waits in the queue "round" from "open", not from "marked". */
SEC("syscall")
int mark_waits(void *ctx)
{
	struct bpf_testmod_turn *turn = bpf_testmod_turn_open();
	__u64 *f = bpf_coro_frame_alloc(24, NULL);

	if (!f) {
		bpf_testmod_turn_abandon(turn);
		return 0;
	}
	f[0] = (__u64)turn_round;
	f[1] = (__u64)turn_destroy;
	f[2] = (__u64)turn;
	bpf_testmod_turn_mark(turn);
	bpf_testmod_turn_wait(f);
	return 0;
}

/*
 * A continuation runs on top of whoever resumes it: the kernel, or a program that calls it.
 * A kfunc that may return on another CPU would move its caller along. The continuation of
 * the queue "sys_slow" may sleep and is code of a syscall program, which has such kfuncs.
 */
static __noinline __used void sent_slow_migrates(void *frame)
{
	__u64 *f = frame;

	bpf_kthread_stop(bpf_get_current_task_btf(), 0);
	bpf_testmod_job_done((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

SEC("struct_ops/start")
int BPF_PROG(cont_migrates, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, bpf_testmod_job_send_slow, sent_slow_migrates, destroy);
	return 0;
}
CASE(case_cont_migrates, START(cont_migrates));

/* The same in a function that the continuation calls. */
static __noinline int stops_itself(void)
{
	return bpf_kthread_stop(bpf_get_current_task_btf(), 0);
}

static __noinline __used void sent_slow_calls_migrates(void *frame)
{
	__u64 *f = frame;

	stops_itself();
	bpf_testmod_job_done((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

SEC("struct_ops/start")
int BPF_PROG(cont_calls_migrates, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, bpf_testmod_job_send_slow, sent_slow_calls_migrates, destroy);
	return 0;
}
CASE(case_cont_calls_migrates, START(cont_calls_migrates));

/* A syscall program calls the same function itself: it is no continuation. */
SEC("syscall")
int ok_sys_migrates(void *ctx)
{
	return stops_itself();
}

/*
 * A BPF kthread serves a queue that syscall programs resume. Its body is code of the
 * syscall program that creates the thread, in the context of a task. It calls a
 * continuation of the queue "sys_slow" where it may sleep itself, or drops it, and waits in
 * bpf_task_park() with no continuation in its hands.
 */
#define KTHREAD(body)							\
	({								\
		struct task_struct *__t = bpf_kthread_create(body, 0, 0);	\
									\
		if (__t)						\
			bpf_task_release(__t);				\
		0;							\
	})

static int kthread_slow(__u64 arg)
{
	struct bpf_testmod_job_sys_slow *cont;

	bpf_repeat(BPF_MAX_LOOPS) {
		if (bpf_kthread_should_stop())
			break;
		cont = bpf_testmod_job_sys_slow_next();
		if (!cont) {
			bpf_task_park(0, 0);
			continue;
		}
		if (counter) {
			bpf_testmod_job_sys_slow_drop(cont);
			continue;
		}
		coro_resume(cont);
	}
	return 0;
}

SEC("syscall")
__coro_prog(owner)
int ok_kthread_slow(void *ctx)
{
	return KTHREAD(kthread_slow);
}

/* A continuation of the queue "sys" does not sleep: the body calls it in a read section. */
static int kthread_sys(__u64 arg)
{
	struct bpf_testmod_job_sys *cont;

	bpf_repeat(BPF_MAX_LOOPS) {
		if (bpf_kthread_should_stop())
			break;
		cont = bpf_testmod_job_sys_next();
		if (!cont) {
			bpf_task_park(0, 0);
			continue;
		}
		bpf_rcu_read_lock();
		coro_resume(cont);
		bpf_rcu_read_unlock();
	}
	return 0;
}

SEC("syscall")
__coro_prog(owner)
int ok_kthread_sys(void *ctx)
{
	return KTHREAD(kthread_sys);
}

/* The body does not wait for work with a continuation in its hands. */
static int kthread_parks(__u64 arg)
{
	struct bpf_testmod_job_sys_slow *cont = bpf_testmod_job_sys_slow_next();

	if (!cont)
		return 0;
	bpf_task_park(0, 0);
	coro_resume(cont);
	return 0;
}

SEC("syscall")
int kthread_handle_parks(void *ctx)
{
	return KTHREAD(kthread_parks);
}

/* Nor in a global function that parks. Weak, so that the compiler does not inline it. */
__noinline __weak int global_parks(void)
{
	return bpf_task_park(0, 0);
}

static int kthread_parks_global(__u64 arg)
{
	struct bpf_testmod_job_sys *cont = bpf_testmod_job_sys_next();

	if (!cont)
		return 0;
	global_parks();
	bpf_rcu_read_lock();
	coro_resume(cont);
	bpf_rcu_read_unlock();
	return 0;
}

SEC("syscall")
int kthread_handle_parks_global(void *ctx)
{
	return KTHREAD(kthread_parks_global);
}

/* A continuation that may sleep is called outside a read section of RCU. */
static int kthread_slow_rcu(__u64 arg)
{
	struct bpf_testmod_job_sys_slow *cont = bpf_testmod_job_sys_slow_next();

	if (!cont)
		return 0;
	bpf_rcu_read_lock();
	coro_resume(cont);
	bpf_rcu_read_unlock();
	return 0;
}

SEC("syscall")
int kthread_slow_in_rcu(void *ctx)
{
	return KTHREAD(kthread_slow_rcu);
}

/* A continuation that does not sleep is called inside one. The body has none of its own. */
static int kthread_sys_plain(__u64 arg)
{
	struct bpf_testmod_job_sys *cont = bpf_testmod_job_sys_next();

	if (cont)
		coro_resume(cont);
	return 0;
}

SEC("syscall")
int kthread_sys_no_rcu(void *ctx)
{
	return KTHREAD(kthread_sys_plain);
}

/* The body is code of a syscall program: it does not serve a queue of the struct_ops. */
static int kthread_struct_ops(__u64 arg)
{
	struct bpf_testmod_job_slow *cont = bpf_testmod_job_slow_next();

	if (cont)
		coro_resume(cont);
	return 0;
}

SEC("syscall")
int kthread_wrong_type(void *ctx)
{
	return KTHREAD(kthread_struct_ops);
}

/*
 * The body of a thread is code of a syscall program, so it has the region of
 * bpf_local_bh_disable(). It serves the queue "round" in one, and waits for work outside.
 */
static int kthread_round(__u64 arg)
{
	struct bpf_testmod_turn_cont *cont;

	bpf_repeat(BPF_MAX_LOOPS) {
		if (bpf_kthread_should_stop())
			break;
		bpf_local_bh_disable();
		cont = bpf_testmod_turn_next();
		if (cont)
			coro_resume(cont);
		bpf_local_bh_enable();
		if (!cont)
			bpf_task_park(0, 0);
	}
	return 0;
}

SEC("syscall")
__coro_prog(owner)
int ok_kthread_round(void *ctx)
{
	return KTHREAD(kthread_round);
}

/*
 * Only the body of a thread has the context of a task. Another async callback has none: a
 * timer calls this one from a softirq.
 */
struct timer_elem {
	struct bpf_timer timer;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct timer_elem);
} timers SEC(".maps");

static int timer_serves(void *map, __u32 *key, struct timer_elem *elem)
{
	struct bpf_testmod_job_sys *cont = bpf_testmod_job_sys_next();

	if (cont)
		coro_resume(cont);
	return 0;
}

SEC("syscall")
int timer_no_task(void *ctx)
{
	struct timer_elem *elem;
	__u32 key = 0;

	elem = bpf_map_lookup_elem(&timers, &key);
	if (!elem)
		return 0;
	bpf_timer_init(&elem->timer, &timers, 1 /* CLOCK_MONOTONIC */);
	bpf_timer_set_callback(&elem->timer, timer_serves);
	return 0;
}

/*
 * The kfuncs are those of the type too. bpf_testmod has bpf_kfunc_coro_result() for syscall
 * programs alone: the continuation of the queue "worker" calls it in a frame of the member
 * start(),
 */
static __noinline __used void worked_calls_result(void *frame)
{
	__u64 *f = frame;

	bpf_kfunc_coro_result(0);
	bpf_testmod_job_done((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

SEC("struct_ops/start")
int BPF_PROG(ok_queue_type_kfunc, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, job_work_first, worked_calls_result, destroy);
	return 0;
}
CASE(case_ok_queue_type_kfunc, START(ok_queue_type_kfunc));

/* and the continuation of the queue "later", which is code of the member, cannot. */
static __noinline __used void later_calls_result(void *frame)
{
	__u64 *f = frame;

	bpf_kfunc_coro_result(0);
	bpf_testmod_job_abandon((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

SEC("struct_ops/start")
int BPF_PROG(queue_no_type_kfunc, struct bpf_testmod_job *job)
{
	bpf_testmod_job_prepare(job);
	SUSPEND(job, bpf_testmod_job_defer, later_calls_result, destroy);
	return 0;
}
CASE(case_queue_no_type_kfunc, START(queue_no_type_kfunc));

/*
 * A program of a computation graph makes no tail call. The target is another program, which
 * was verified with the context of its own entry: it sees neither the node of an invocation
 * that its caller holds nor a continuation, and the caller does not come back to end them.
 */
struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 1);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u32));
} jmp SEC(".maps");

/*
 * A member that the path lists. The member that starts a job has a __ref argument, which
 * allows no tail call anyway.
 */
SEC("struct_ops/serve")
void BPF_PROG(serve_tail_calls)
{
	bpf_tail_call(ctx, &jmp, 0);
}
CASE(case_serve_tail_calls, START(ok_end), SERVE(serve_tail_calls));

/* A program that calls a kfunc of a path. */
SEC("syscall")
int open_tail_calls(void *ctx)
{
	struct bpf_testmod_job *job = bpf_testmod_job_open(0);

	if (job)
		bpf_testmod_job_abandon(job);
	bpf_tail_call(ctx, &jmp, 0);
	return 0;
}

/* A program with a coroutine frame, here in a global function that it calls. */
__noinline int global_tail_calls(void *ctx __arg_ctx)
{
	bpf_tail_call(ctx, &jmp, 0);
	return 0;
}

SEC("syscall")
int frame_tail_calls(void *ctx)
{
	void *frame = bpf_coro_frame_alloc(24, NULL);

	if (frame)
		bpf_coro_frame_free(frame);
	return global_tail_calls(ctx);
}
