// SPDX-License-Identifier: GPL-2.0
/*
 * The capability of a path. The path "testmod_job" of bpf_testmod states CAP_NET_ADMIN, see
 * test_kmods/bpf_testmod_graph.h. Each program here takes part in the path in one way, and
 * the test loads each with the capability and without it, see
 * prog_tests/computation_graph.c. prog_tests/computation_graph_key.c loads them one at a time
 * too, and watches the static key of the path.
 */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "../test_kmods/bpf_testmod.h"
#include "../test_kmods/bpf_testmod_kfunc.h"

char _license[] SEC("license") = "GPL";

/*
 * An extension program replaces it, see progs/computation_graph_cap_ext.c. A syscall program
 * may sleep, and an extension runs in a read section of RCU, so it is called in one.
 */
__noinline int cap_global(int x)
{
	return x + 1;
}

static __always_inline int call_cap_global(int x)
{
	bpf_rcu_read_lock();
	x = cap_global(x);
	bpf_rcu_read_unlock();
	return x;
}

/* A server of the path. It calls no kfunc of it. */
SEC("struct_ops/serve")
void BPF_PROG(cap_server)
{
}

SEC(".struct_ops")
struct bpf_testmod_job_ops cap_ops = {
	.serve = (void *)cap_server,
};

/* It calls kfuncs that are edges of the path: it opens a job and ends it. */
SEC("syscall")
int cap_opens(void *ctx)
{
	struct bpf_testmod_job *job = bpf_testmod_job_open(0);

	if (job)
		bpf_testmod_job_abandon(job);
	return call_cap_global(0);
}

/* The test binds it to the server. It does nothing of the path itself. */
SEC("syscall")
int cap_bound(void *ctx)
{
	return 0;
}

/* It takes no part in the path. */
SEC("syscall")
int cap_none(void *ctx)
{
	return call_cap_global(1);
}

/* It calls a kfunc that takes no job and that the graph lists, and nothing else of the path. */
SEC("syscall")
int cap_flushes(void *ctx)
{
	bpf_testmod_job_flush();
	return 0;
}

/* It calls a kfunc of the module that the graph does not have, so it takes no part. */
SEC("syscall")
int cap_counts(void *ctx)
{
	return bpf_testmod_job_pending();
}

/* It asks if the static key of the path is on. It takes no part, so it does not count. */
SEC("syscall")
int cap_active(void *ctx)
{
	return bpf_testmod_job_active();
}
