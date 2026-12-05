// SPDX-License-Identifier: GPL-2.0
/*
 * The null extensions on the path "napi", and nothing else. The first suspends every poll
 * into the queue "softirq", and its continuation polls. The second is the entry alone: it
 * ends every poll natively. The third ends every poll at the queue 'where', with no frame.
 * The fourth suspends every poll into the queue "thread", and its continuation polls where
 * a thread of progs/napi_ext_thread.h calls it. The syscall programs drive the test NAPI of
 * bpf_testmod. prog_tests/napi_ext.c measures with them what the crossing costs, and which
 * half of it.
 */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "bpf_misc.h"
#include "../test_kmods/bpf_testmod_kfunc.h"
/* The servers call the frames of schedule_thread(), whose polls wait for a thread. */
#define NAPI_EXT_SERVES	schedule_thread
#include "napi_ext_thread.h"

extern void *bpf_coro_frame_alloc_napi(__u64 size, struct napi_struct *napi) __ksym;
extern void bpf_napi_enqueue_softirq(void *frame) __ksym;
extern bool bpf_napi_enqueue_thread(void *frame) __ksym;
extern void bpf_napi_poll_native(struct napi_struct *napi) __ksym;
extern int bpf_napi_poll_run(struct napi_struct *napi) __ksym;
extern void bpf_napi_poll_at(struct napi_struct *napi, __u32 where) __ksym;

char _license[] SEC("license") = "GPL";

int where;

static __noinline __used void poll_fn(void *frame)
{
	__u64 *f = frame;

	bpf_napi_poll_run((struct napi_struct *)f[2]);
}

SEC("struct_ops/schedule")
void BPF_PROG(schedule, struct napi_struct *napi, __u32 reason)
{
	__u64 *f = bpf_coro_frame_alloc_napi(24, napi);

	if (!f) {
		bpf_napi_poll_native(napi);
		return;
	}
	f[0] = (__u64)poll_fn;
	f[1] = 0;
	f[2] = (__u64)napi;
	bpf_napi_enqueue_softirq(f);
}

SEC(".struct_ops.link")
struct bpf_napi_ops napi_null = {
	.schedule = (void *)schedule,
};

/* The entry alone: the kernel's own choice for every poll, with no frame and no resume */
SEC("struct_ops/schedule")
void BPF_PROG(schedule_native, struct napi_struct *napi, __u32 reason)
{
	bpf_napi_poll_native(napi);
}

SEC(".struct_ops.link")
struct bpf_napi_ops napi_entry = {
	.schedule = (void *)schedule_native,
};

/* The entry names the queue, and the kernel polls there natively: no frame */
SEC("struct_ops/schedule")
void BPF_PROG(schedule_at, struct napi_struct *napi, __u32 reason)
{
	bpf_napi_poll_at(napi, where);
}

SEC(".struct_ops.link")
struct bpf_napi_ops napi_at = {
	.schedule = (void *)schedule_at,
};

/* A frame that waits for programs has a destroy function, which hands the poll back. */
static __noinline __used void thread_destroy(void *frame)
{
	__u64 *f = frame;

	bpf_napi_poll_native((struct napi_struct *)f[2]);
}

static __noinline __used void thread_fn(void *frame)
{
	__u64 *f = frame;

	bpf_napi_poll_run((struct napi_struct *)f[2]);
}

/* Every poll waits for a thread, with its frame in the NAPI. Natively where none takes it. */
SEC("struct_ops/schedule")
void BPF_PROG(schedule_thread, struct napi_struct *napi, __u32 reason)
{
	__u64 *f = bpf_coro_frame_alloc_napi(24, napi);

	if (!f) {
		bpf_napi_poll_native(napi);
		return;
	}
	f[0] = (__u64)thread_fn;
	f[1] = (__u64)thread_destroy;
	f[2] = (__u64)napi;
	if (!bpf_napi_enqueue_thread(f))
		bpf_napi_poll_native(napi);
}

SEC(".struct_ops.link")
struct bpf_napi_ops napi_thread = {
	.schedule = (void *)schedule_thread,
};

struct test_args {
	__u32 arg;
	__u32 pad;
	__u64 ret;
};

SEC("syscall")
int test_dev(struct test_args *args)
{
	return bpf_kfunc_napi_test_dev(args->arg);
}

SEC("syscall")
int test_id(struct test_args *args)
{
	return bpf_kfunc_napi_test_id();
}

SEC("syscall")
int test_run(struct test_args *args)
{
	args->ret = bpf_kfunc_napi_test_run(args->arg);
	return 0;
}

SEC("syscall")
int test_ctl(struct test_args *args)
{
	args->ret = bpf_kfunc_napi_test_ctl(args->arg);
	return 0;
}
