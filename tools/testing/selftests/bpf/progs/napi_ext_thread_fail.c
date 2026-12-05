// SPDX-License-Identifier: GPL-2.0
/*
 * Syscall programs that the verifier does not load because they do not serve the queue
 * "thread" of the path "napi" as its computation graph says, see net/core/napi_graph.h. A
 * program takes the pending poll of a NAPI out with bottom halves off, and calls or drops
 * the continuation there. See progs/napi_ext_thread.h for programs that do, and
 * prog_tests/napi_ext.c.
 */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"

extern struct bpf_napi_cont *bpf_napi_dequeue(__u32 napi_id) __ksym;
extern void bpf_napi_drop(struct bpf_napi_cont *cont) __ksym;

char _license[] SEC("license") = "GPL";

/* What a compiler emits for a coroutine handle: the function is in the frame. */
#define coro_resume(coro)	((void (*)(void *))((void **)(coro))[0])(coro)

/* The program asks the queue where bottom halves are on. */
SEC("syscall")
__failure __msg("kfunc bpf_napi_dequeue needs a context with bh_off")
int server_dequeues_bh_on(void *ctx)
{
	struct bpf_napi_cont *cont = bpf_napi_dequeue(1);

	if (cont)
		bpf_napi_drop(cont);
	return 0;
}

/* A continuation that a program took out is called or dropped. */
SEC("syscall")
__failure __msg("Unreleased reference")
int server_keeps(void *ctx)
{
	bpf_local_bh_disable();
	bpf_napi_dequeue(1);
	bpf_local_bh_enable();
	return 0;
}

/*
 * The program leaves the region with the continuation in hand, and calls it then. The
 * continuation was verified for a context with bottom halves off.
 */
SEC("syscall")
__failure __msg("a continuation of queue thread needs a context with bh_off")
int server_calls_bh_on(void *ctx)
{
	struct bpf_napi_cont *cont;

	bpf_local_bh_disable();
	cont = bpf_napi_dequeue(1);
	bpf_local_bh_enable();
	if (cont)
		coro_resume(cont);
	return 0;
}

/*
 * The program leaves the region with the continuation in hand, and sleeps. The NAPI is
 * scheduled, and an unbind of the NAPI waits for the program.
 */
SEC("syscall")
__failure __msg("cannot sleep with a continuation of queue thread")
int server_sleeps(void *ctx)
{
	struct bpf_napi_cont *cont;

	bpf_local_bh_disable();
	cont = bpf_napi_dequeue(1);
	bpf_local_bh_enable();
	if (!cont)
		return 0;
	bpf_napi_poll(1, 0);
	bpf_napi_drop(cont);
	return 0;
}

/* The call of the continuation took it from the program. */
SEC("syscall")
__failure __msg("resource release invalidated this pointer")
int server_calls_twice(void *ctx)
{
	struct bpf_napi_cont *cont;

	bpf_local_bh_disable();
	cont = bpf_napi_dequeue(1);
	if (cont) {
		coro_resume(cont);
		bpf_napi_drop(cont);
	}
	bpf_local_bh_enable();
	return 0;
}
