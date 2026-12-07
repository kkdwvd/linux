// SPDX-License-Identifier: GPL-2.0
/* Two programs that are bound to each other. Neither can be loaded first: the object does not load. */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>

SEC("syscall")
__coro_prog(second)
int first(void *ctx)
{
	return 0;
}

SEC("syscall")
__coro_prog(first)
int second(void *ctx)
{
	return 0;
}

char _license[] SEC("license") = "GPL";
