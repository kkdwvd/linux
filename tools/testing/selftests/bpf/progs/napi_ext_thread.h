/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Programs that serve the queue "thread" of the path "napi", see net/core/napi_graph.h. An
 * extension suspends the poll of a NAPI into that queue. A server takes the poll out with
 * bottom halves off, and calls the continuation, drops it, or calls its destroy function.
 * The body of a BPF kthread is a server, and so is a syscall program that the test runs in
 * its own task.
 *
 * The servers call the frames of the member schedule() of an extension, so they are in the
 * object of that extension: progs/napi_ext.c and progs/napi_ext_null.c include this file.
 * The two programs that take a poll out name the program of schedule() with __coro_prog(),
 * and libbpf binds them to it where it loads the object. The file that includes this one
 * says which program that is, in NAPI_EXT_SERVES. See prog_tests/napi_ext.c.
 */
#ifndef __NAPI_EXT_THREAD_H
#define __NAPI_EXT_THREAD_H

#include <errno.h>
#include "bpf_experimental.h"
#include "napi_ext.h"

extern struct bpf_napi_cont *bpf_napi_dequeue(__u32 napi_id) __ksym;
extern void bpf_napi_drop(struct bpf_napi_cont *cont) __ksym;

/* Longer than a test waits, so that a lost wake fails the test. */
#define SERVER_PARK_NS	(10ULL * 1000 * 1000 * 1000)

/* __coro_prog() makes a string of its argument as it is written. This one expands it first. */
#define __serves(prog)	__coro_prog(prog)

/* What a compiler emits for a coroutine handle: the functions are in the frame. */
#define coro_resume(coro)	((void (*)(void *))((void **)(coro))[0])(coro)
#define coro_destroy(coro)	((void (*)(void *))((void **)(coro))[1])(coro)

struct server_slot {
	struct task_struct __kptr *task;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct server_slot);
} servers SEC(".maps");

/* The context of the syscall programs below, as progs/bpf_napi.c has it. */
struct napi_args {
	__u32 idx;
	__u32 napi_id;
	__u64 flags;
};

/* Set by the test: the NAPI that the thread serves, and what a server does with a poll. */
__u32 server_napi_id;
__u32 server_how;
/* Set by the test: the thread parks and does not ask the queue. */
__u32 server_paused;
/*
 * Set by the test: the thread also calls bpf_napi_poll(), as a pool of threads does. Behind
 * each turn the call gives it the work of the poll that the continuation ran. Where the
 * queue is empty the call polls what is pending for the thread natively, with no frame.
 */
__u32 server_polls_too;
/* Set by the test: the flags of the call behind a turn */
__u64 server_flags;
/* The thread, as its body read it */
__u32 server_tid;
/* The polls that a server took out of the queue */
__u64 server_taken;
/*
 * The calls of bpf_napi_poll() by the thread, see enum napi_ext_call: how many, and what the
 * last one returned. Of those that returned no error: how many, their work in sum, and how
 * many said BPF_NAPI_POLL_MORE.
 */
__u64 server_calls[NR_CALLS], server_ok[NR_CALLS], server_work[NR_CALLS], server_more[NR_CALLS];
__s64 server_last[NR_CALLS];
/*
 * Of those that returned no error: how many said BPF_NAPI_POLL_MORE with no work. A call
 * that polled nothing because a poll waits in the queue returns that. So does a poll that
 * did no work and left the NAPI scheduled. The tests that count this have no such poll where
 * the thread finds the queue empty.
 */
__u64 server_none[NR_CALLS];

/* What the test set, as it is now */
static __u32 fresh(__u32 *p)
{
	return *(volatile __u32 *)p;
}

/*
 * Serve the queue "thread" of a NAPI once. Bottom halves are off from the dequeue to the end
 * of the continuation, which is the context that the graph gives the queue. A drop asks for
 * no context, so a program may leave the region first. Returns whether a poll waited.
 */
static __always_inline bool serve_one(__u32 id)
{
	struct bpf_napi_cont *cont;

	bpf_local_bh_disable();
	cont = bpf_napi_dequeue(id);
	if (!cont) {
		bpf_local_bh_enable();
		return false;
	}
	__sync_fetch_and_add(&server_taken, 1);
	switch (fresh(&server_how)) {
	case SERVE_DROPS:
		bpf_napi_drop(cont);
		break;
	case SERVE_DROPS_LATE:
		bpf_local_bh_enable();
		bpf_napi_drop(cont);
		return true;
	case SERVE_DESTROYS:
		coro_destroy(cont);
		break;
	default:
		coro_resume(cont);
	}
	bpf_local_bh_enable();
	return true;
}

/* The thread calls bpf_napi_poll() for its NAPI. Returns whether the NAPI wants it again. */
static __always_inline bool poll_one(__u32 id, __u64 flags, int call)
{
	int ret = bpf_napi_poll(id, flags);

	server_last[call] = ret;
	__sync_fetch_and_add(&server_calls[call], 1);
	if (ret < 0)
		return false;
	__sync_fetch_and_add(&server_ok[call], 1);
	__sync_fetch_and_add(&server_work[call], ret & BPF_NAPI_POLL_WORK_MASK);
	if (!(ret & BPF_NAPI_POLL_MORE))
		return false;
	__sync_fetch_and_add(&server_more[call], 1);
	if (ret == BPF_NAPI_POLL_MORE)
		__sync_fetch_and_add(&server_none[call], 1);
	return true;
}

/*
 * The body of the thread that a NAPI is bound to. It serves the queue until it finds it
 * empty, and parks until the next poll that is suspended wakes it. It holds no continuation
 * where it parks.
 *
 * A thread that also polls calls bpf_napi_poll() behind each turn. If the continuation ran
 * the driver's poll, the call polls nothing and returns the result of that poll. Where the
 * queue is empty, the call polls what is pending for the thread natively. It leaves a poll
 * that came into the queue meanwhile and says "more": the thread comes again, and takes that
 * poll out.
 */
static int serve(__u64 arg)
{
	server_tid = bpf_get_current_pid_tgid();
	bpf_repeat(BPF_MAX_LOOPS) {
		if (bpf_kthread_should_stop())
			return 0;
		if (fresh(&server_paused)) {
			bpf_task_park(SERVER_PARK_NS, 0);
			continue;
		}
		if (serve_one(fresh(&server_napi_id))) {
			if (fresh(&server_polls_too))
				poll_one(fresh(&server_napi_id), *(volatile __u64 *)&server_flags,
					 CALL_TURN);
			continue;
		}
		if (fresh(&server_polls_too) && poll_one(fresh(&server_napi_id), 0, CALL_EMPTY))
			continue;
		bpf_task_park(SERVER_PARK_NS, 0);
	}
	return -ETIME;
}

static void publish(struct task_struct *task)
{
	struct server_slot *slot;
	__u32 idx = 0;

	slot = bpf_map_lookup_elem(&servers, &idx);
	if (slot)
		task = bpf_kptr_xchg(&slot->task, task);
	if (task)
		bpf_task_release(task);
}

static struct task_struct *take(void)
{
	struct server_slot *slot;
	__u32 idx = 0;

	slot = bpf_map_lookup_elem(&servers, &idx);
	if (!slot)
		return NULL;
	return bpf_kptr_xchg(&slot->task, NULL);
}

/* Create the thread and start it. Its body calls the frames of the program of schedule(). */
SEC("syscall")
__serves(NAPI_EXT_SERVES)
int create_server(struct napi_args *args)
{
	struct task_struct *task;
	int ret;

	task = bpf_kthread_create(serve, 0, 0);
	if (!task)
		return -EAGAIN;
	ret = bpf_kthread_start(task, 0);
	if (ret) {
		bpf_kthread_stop(task, 0);
		bpf_task_release(task);
		return ret;
	}
	publish(task);
	return 0;
}

/* Stop the thread and wait for it. Returns what its body returned. */
SEC("syscall")
int stop_server(struct napi_args *args)
{
	struct task_struct *task;
	int ret;

	task = take();
	if (!task)
		return -ESRCH;
	ret = bpf_kthread_stop(task, 0);
	bpf_task_release(task);
	return ret;
}

/* Wake the thread from its park: it asks the queue again. */
SEC("syscall")
int wake_server(struct napi_args *args)
{
	struct server_slot *slot;
	struct task_struct *task;
	int ret = -ESRCH;
	__u32 idx = 0;

	slot = bpf_map_lookup_elem(&servers, &idx);
	if (!slot)
		return -ENOENT;
	bpf_rcu_read_lock();
	task = slot->task;
	if (task)
		ret = bpf_task_wake(task, 0);
	bpf_rcu_read_unlock();
	return ret;
}

/* Bind args->napi_id to the thread. */
SEC("syscall")
int bind_server(struct napi_args *args)
{
	struct task_struct *task;
	int ret;

	task = take();
	if (!task)
		return -ESRCH;
	ret = bpf_napi_bind(args->napi_id, task, 0);
	publish(task);
	return ret;
}

SEC("syscall")
int unbind_server(struct napi_args *args)
{
	return bpf_napi_unbind(args->napi_id);
}

/*
 * The task of the test serves the queue of args->napi_id once. Returns whether a poll waited.
 */
SEC("syscall")
__serves(NAPI_EXT_SERVES)
int serve_once(struct napi_args *args)
{
	return serve_one(args->napi_id);
}

#endif
