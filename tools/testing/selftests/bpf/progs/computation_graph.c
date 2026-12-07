// SPDX-License-Identifier: GPL-2.0
/*
 * A path with a computation graph, from its entry to its ends. bpf_testmod has the path
 * "testmod_job", see test_kmods/bpf_testmod_graph.h. The member start() gets a job and
 * follows the graph with it, as a coroutine would: it suspends the job into the queue that
 * the module resumes, the continuation suspends it into the queue that the member serve()
 * resumes, and the last continuation ends it. See prog_tests/computation_graph.c.
 *
 * A job can also go to the queue that syscall programs resume. Its continuation is code of
 * a syscall program then. It parks the job in a map, which is a queue of the program's own,
 * and a syscall program takes it out and resumes it.
 *
 * The member start_other() is a second program that sends jobs to that queue. A syscall
 * program that is bound to both members resumes the frames of both.
 *
 * A syscall program is no member of the struct_ops. It opens a job of its own and suspends
 * it into the queue "worker", which a worker of the module resumes.
 * That queue states that its continuations are code of a syscall program, also for a job
 * that start() suspends into it.
 * The queue has levels, and the test says at which level a job waits.
 *
 * A syscall program gets bottom halves off from a region of bpf_local_bh_disable(). There it
 * pins a job, and it serves the queue of the path "testmod_turn", which states them off.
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

/* The program throws while it holds a job with this id, in start() or in a continuation. */
#define JOB_ID_THROW		10
#define JOB_ID_THROW_LATER	12
#define JOB_ID_THROW_SERVED	16
/* A job with this id goes to the queue that syscall programs resume. */
#define JOB_ID_SEND	18
/* The continuation of a job with this id throws at "worked". */
#define JOB_ID_THROW_WORKED	20
/* start() suspends a job with this id into the queue "worker". */
#define JOB_ID_WORK	22
/* A syscall program pins the job with this id. */
#define JOB_ID_PIN	2

__u32 job_id;
/* serve() drops the continuations that it takes out, it does not call them. */
bool drop_served;
/* serve() throws with a continuation in its hands: the landing pad drops it. */
bool throw_served;
__u64 declined, later, served, destroyed, dropped;
/* The jobs that a continuation ended itself, with bpf_testmod_job_done(). */
__u64 finished;
/* The jobs that a syscall program resumed from the queue "sys", and then from the map. */
__u64 sent, kept_resumed;
/* The jobs of start_other() that a syscall program resumed from the queue "sys". */
__u64 sent_other;
/* open_job() throws before it has checked the pointer that the open kfunc returned. */
bool throw_unchecked;
/* The level at which the next job waits in the queue "worker". */
__u32 work_level;
/* take_turn() leaves its turn in the queue "round". */
bool leave_turn;
/* The turns that a continuation ended, and those that the destroy function ended. */
__u64 turns_done, turns_destroyed;
/* The jobs that the worker of the module resumed. */
__u64 worked;
/* Their ids in the order in which it resumed them, one byte each. */
__u64 worked_ids;

/* The queue of the program: one parked job. */
struct kept {
	struct bpf_coro_syscall __kptr *coro;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct kept);
} kept SEC(".maps");

/*
 * The frame of a job, as a compiler lays out the frame of a coroutine: the resume function,
 * the destroy function, and then what the coroutine keeps, which is the job.
 */
#define JOB_FRAME_SIZE	24

/* The kernel takes the job back, or a program drops its continuation. */
static __noinline __used void job_destroy(void *frame)
{
	__u64 *f = frame;

	destroyed++;
	bpf_testmod_job_abandon((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

/* serve() called the continuation, in a kernel thread: the job is done. */
static __noinline __used void job_served(void *frame)
{
	__u64 *f = frame;

	served++;
	/* The landing pad ends the job with the end that the graph has for "served". */
	if (bpf_testmod_job_id((struct bpf_testmod_job *)f[2]) == JOB_ID_THROW_SERVED)
		bpf_throw(0);
	finished++;
	bpf_testmod_job_done((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

/* A syscall program took the parked job out of the map and called it: the job ends. */
static __noinline __used void job_kept(void *frame)
{
	__u64 *f = frame;

	kept_resumed++;
	bpf_testmod_job_abandon((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

/*
 * A syscall program took the job out of the queue "sys" and called it. The job is parked:
 * the pointer to the frame goes into the map, with bpf_kptr_xchg().
 */
static __noinline __used void job_sent(void *frame)
{
	struct bpf_coro_syscall *coro;
	__u64 *f = frame;
	struct kept *k;
	__u32 idx = 0;

	sent++;
	f[0] = (__u64)job_kept;
	coro = bpf_coro_park_syscall(frame);
	k = bpf_map_lookup_elem(&kept, &idx);
	if (k)
		coro = bpf_kptr_xchg(&k->coro, coro);
	if (coro)
		bpf_coro_drop_syscall(coro);
}

/* The module resumed the job, in softirq context. It goes on to the queue "served". */
static __noinline __used void job_later(void *frame)
{
	__u64 *f = frame;

	later++;
	/* The landing pad ends the job and frees the frame. */
	if (bpf_testmod_job_id((struct bpf_testmod_job *)f[2]) == JOB_ID_THROW_LATER)
		bpf_throw(0);
	f[0] = (__u64)job_served;
	bpf_testmod_job_hand(frame);
}

/* The worker of the module resumed the job, in a kernel thread. */
static __noinline __used void job_worked(void *frame)
{
	static const char name[] = "bpf_coro_run";
	__u64 *f = frame;
	__u32 id = bpf_testmod_job_id((struct bpf_testmod_job *)f[2]);
	__u64 addr;

	worked++;
	worked_ids = worked_ids << 8 | id;
	/*
	 * The queue states that this is code of a syscall program, in a frame of the member
	 * start() as well. So it can call a helper that only a syscall program has.
	 */
	bpf_kallsyms_lookup_name(name, sizeof(name), 0, &addr);
	/* The landing pad ends the job with the end that the graph has for "worked". */
	if (id == JOB_ID_THROW_WORKED)
		bpf_throw(0);
	finished++;
	bpf_testmod_job_done((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

SEC("struct_ops/start")
int BPF_PROG(job_start, struct bpf_testmod_job *job)
{
	__u64 *f;

	/* The module declines to prepare a job with an odd id. */
	if (!bpf_testmod_job_try_prepare(job)) {
		declined++;
		bpf_testmod_job_abandon(job);
		return 0;
	}
	/* The landing pad ends the job with the kfunc that the graph has for "ready". */
	if (bpf_testmod_job_id(job) == JOB_ID_THROW)
		bpf_throw(0);
	f = bpf_coro_frame_alloc(JOB_FRAME_SIZE, NULL);
	if (!f) {
		bpf_testmod_job_abandon(job);
		return -1;
	}
	f[0] = (__u64)job_later;
	f[1] = (__u64)job_destroy;
	f[2] = (__u64)job;
	if (bpf_testmod_job_id(job) == JOB_ID_SEND) {
		f[0] = (__u64)job_sent;
		bpf_testmod_job_send(f);
		return 0;
	}
	if (bpf_testmod_job_id(job) == JOB_ID_WORK) {
		f[0] = (__u64)job_worked;
		bpf_testmod_job_work(work_level, f);
		return 0;
	}
	bpf_testmod_job_defer(f);
	return 0;
}

SEC("struct_ops/serve")
void BPF_PROG(job_serve)
{
	struct bpf_testmod_job_cont *cont;

	cont = bpf_testmod_job_next();
	if (!cont)
		return;
	if (drop_served) {
		dropped++;
		bpf_testmod_job_cont_drop(cont);
		return;
	}
	if (throw_served)
		bpf_throw(0);
	/* What a compiler emits for a coroutine handle: the function is in the frame. */
	((void (*)(void *))((void **)cont)[0])(cont);
}

/* A syscall program took a job of start_other() out of the queue "sys": the job ends. */
static __noinline __used void job_sent_other(void *frame)
{
	__u64 *f = frame;

	sent_other++;
	bpf_testmod_job_abandon((struct bpf_testmod_job *)f[2]);
	bpf_coro_frame_free(frame);
}

/* Another program than start(): every job goes to the queue that syscall programs resume. */
SEC("struct_ops/start_other")
int BPF_PROG(job_start_other, struct bpf_testmod_job *job)
{
	__u64 *f;

	bpf_testmod_job_prepare(job);
	f = bpf_coro_frame_alloc(JOB_FRAME_SIZE, NULL);
	if (!f) {
		bpf_testmod_job_abandon(job);
		return -1;
	}
	f[0] = (__u64)job_sent_other;
	f[1] = (__u64)job_destroy;
	f[2] = (__u64)job;
	bpf_testmod_job_send(f);
	return 0;
}

SEC(".struct_ops.link")
struct bpf_testmod_job_ops job_ops = {
	.start = (void *)job_start,
	.serve = (void *)job_serve,
	.start_other = (void *)job_start_other,
};

/*
 * Take a job out of the queue "sys" and resume it. The program is bound to the member
 * start(), whose frames it calls. Returns 1 if the queue has nothing for it.
 */
SEC("syscall")
__coro_prog(job_start)
int take_job(void *ctx)
{
	struct bpf_testmod_job_sys *cont = bpf_testmod_job_sys_next();

	if (!cont)
		return 1;
	bpf_rcu_read_lock();
	((void (*)(void *))((void **)cont)[0])(cont);
	bpf_rcu_read_unlock();
	return 0;
}

/*
 * The same program, bound to run_job(), which sends no job to the queue: the queue has no
 * frame that it may call. A program that is bound to no program at all is not loaded, see
 * sys_takes_unbound() in verifier_computation_graph.c.
 */
SEC("syscall")
__coro_prog(run_job)
int take_job_stranger(void *ctx)
{
	struct bpf_testmod_job_sys *cont = bpf_testmod_job_sys_next();

	if (!cont)
		return 1;
	bpf_rcu_read_lock();
	((void (*)(void *))((void **)cont)[0])(cont);
	bpf_rcu_read_unlock();
	return 0;
}

static __always_inline struct bpf_coro_syscall *take_kept(void)
{
	struct kept *k;
	__u32 idx = 0;

	k = bpf_map_lookup_elem(&kept, &idx);
	return k ? bpf_kptr_xchg(&k->coro, NULL) : NULL;
}

/* Resume the job that is parked in the map. Returns 1 if there is none. */
SEC("syscall")
__coro_prog(job_start)
int resume_kept(void *ctx)
{
	struct bpf_coro_syscall *coro = take_kept();

	if (!coro)
		return 1;
	bpf_rcu_read_lock();
	((void (*)(void *))((void **)coro)[0])(coro);
	bpf_rcu_read_unlock();
	return 0;
}

/* Drop the job that is parked in the map: the kernel destroys its frame. Bound as well. */
SEC("syscall")
__coro_prog(job_start)
int drop_kept(void *ctx)
{
	struct bpf_coro_syscall *coro = take_kept();

	if (!coro)
		return 1;
	bpf_coro_drop_syscall(coro);
	return 0;
}

SEC("syscall")
int run_job(void *ctx)
{
	return bpf_testmod_job_run(job_id);
}

SEC("syscall")
int hold_jobs(void *ctx)
{
	bpf_testmod_job_hold(true);
	return 0;
}

SEC("syscall")
int release_jobs(void *ctx)
{
	bpf_testmod_job_hold(false);
	return 0;
}

/* Returns the number of jobs that have not ended. */
SEC("syscall")
int sync_jobs(void *ctx)
{
	bpf_testmod_job_sync();
	return bpf_testmod_job_pending();
}

SEC("syscall")
int flush_jobs(void *ctx)
{
	bpf_testmod_job_flush();
	return bpf_testmod_job_pending();
}

SEC("syscall")
int job_result(void *ctx)
{
	return bpf_testmod_job_result(job_id);
}

SEC("syscall")
int run_job_other(void *ctx)
{
	return bpf_testmod_job_run_other(job_id);
}

static __always_inline int take_one(void)
{
	struct bpf_testmod_job_sys *cont = bpf_testmod_job_sys_next();

	if (!cont)
		return 0;
	bpf_rcu_read_lock();
	((void (*)(void *))((void **)cont)[0])(cont);
	bpf_rcu_read_unlock();
	return 1;
}

/*
 * Take two jobs out of the queue "sys" and resume them. The program is bound to the members
 * start() and start_other(): it calls the frames of both. Returns the number of jobs that the
 * queue had for it.
 */
SEC("syscall")
__coro_prog(job_start)
__coro_prog(job_start_other)
int take_jobs(void *ctx)
{
	int n = take_one();

	return n + take_one();
}

/*
 * The queue "sys" is for syscall programs. A program of another type takes nothing out of
 * it, also when it is bound to the programs of the frames.
 */
SEC("tc")
int take_job_tc(struct __sk_buff *skb)
{
	struct bpf_testmod_job_sys *cont = bpf_testmod_job_sys_next();

	if (cont)
		bpf_testmod_job_sys_drop(cont);
	return 0;
}

/*
 * Open a job and suspend it into the queue "worker", at the level that the test asks for.
 * A syscall program gets its job from the open kfunc, at the node "ready". Returns 1 if the
 * module has no job with this id.
 */
SEC("syscall")
int open_job(void *ctx)
{
	struct bpf_testmod_job *job = bpf_testmod_job_open(job_id);
	__u64 *f;

	/* The landing pad tests the pointer first: the kfunc may have returned NULL. */
	if (throw_unchecked)
		bpf_throw(0);
	if (!job)
		return 1;
	/* The landing pad ends the job with the kfunc that the graph has for "ready". */
	if (job_id == JOB_ID_THROW)
		bpf_throw(0);
	f = bpf_coro_frame_alloc(JOB_FRAME_SIZE, NULL);
	if (!f) {
		bpf_testmod_job_abandon(job);
		return -1;
	}
	f[0] = (__u64)job_worked;
	f[1] = (__u64)job_destroy;
	f[2] = (__u64)job;
	bpf_testmod_job_work(work_level, f);
	return 0;
}

/*
 * Open a job and pin it for a while. The two pin edges need bottom halves off. A syscall
 * program runs in a task, so it pins the job inside a region of bpf_local_bh_disable().
 * Returns 1 if the module has no job with this id.
 */
SEC("syscall")
int pin_job(void *ctx)
{
	struct bpf_testmod_job *job = bpf_testmod_job_open(JOB_ID_PIN);

	if (!job)
		return 1;
	bpf_local_bh_disable();
	bpf_testmod_job_pin(job);
	bpf_testmod_job_unpin(job);
	bpf_local_bh_enable();
	bpf_testmod_job_abandon(job);
	return 0;
}

/* The kernel takes the turn back. */
static __noinline __used void turn_destroy(void *frame)
{
	__u64 *f = frame;

	turns_destroyed++;
	bpf_testmod_turn_abandon((struct bpf_testmod_turn *)f[2]);
	bpf_coro_frame_free(frame);
}

/*
 * A program called the continuation, with bottom halves off as the queue "round" states.
 * The end of the turn needs them off.
 */
static __noinline __used void turn_round(void *frame)
{
	__u64 *f = frame;

	turns_done++;
	bpf_testmod_turn_done((struct bpf_testmod_turn *)f[2]);
	bpf_coro_frame_free(frame);
}

/*
 * Open a turn of the path "testmod_turn", suspend it into the queue "round" and serve the
 * queue. The program takes the continuation out and calls it inside a region of
 * bpf_local_bh_disable(). Returns the number of turns that it resumed, which is 0 if the
 * test asks it to leave the turn in the queue.
 */
SEC("syscall")
int take_turn(void *ctx)
{
	struct bpf_testmod_turn *turn = bpf_testmod_turn_open();
	struct bpf_testmod_turn_cont *cont;
	int n = 0;
	__u64 *f;

	f = bpf_coro_frame_alloc(JOB_FRAME_SIZE, NULL);
	if (!f) {
		bpf_testmod_turn_abandon(turn);
		return -1;
	}
	f[0] = (__u64)turn_round;
	f[1] = (__u64)turn_destroy;
	f[2] = (__u64)turn;
	bpf_testmod_turn_wait(f);
	if (leave_turn)
		return 0;
	bpf_local_bh_disable();
	cont = bpf_testmod_turn_next();
	if (cont) {
		((void (*)(void *))((void **)cont)[0])(cont);
		n++;
	}
	bpf_local_bh_enable();
	return n;
}

/* How the last turn ended, or -EBUSY while a turn waits. */
SEC("syscall")
int turn_result(void *ctx)
{
	return bpf_testmod_turn_result();
}

/* The graph that graph_lists() asks the module to register, an enum bpf_testmod_graph_list. */
__u32 list_how;

/* Returns what the registration of that graph returned. */
SEC("syscall")
int graph_lists(void *ctx)
{
	return bpf_testmod_graph_lists(list_how);
}

/* The graph that graph_spawns() asks the module to register, an enum bpf_testmod_graph_spawn. */
__u32 spawn_how;

/* Returns what the registration of that graph returned, and 1 if it registered. */
SEC("syscall")
int graph_spawns(void *ctx)
{
	return bpf_testmod_graph_spawns(spawn_how);
}

/* The graph that graph_openers() asks the module to register, an enum bpf_testmod_graph_opener. */
__u32 opener_how;

/* Returns what the registration of that graph returned. */
SEC("syscall")
int graph_openers(void *ctx)
{
	return bpf_testmod_graph_openers(opener_how);
}
