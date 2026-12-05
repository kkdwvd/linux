// SPDX-License-Identifier: GPL-2.0
/* A function that is no program is bound to a program: the object does not open. */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>

SEC("syscall")
int owner(void *ctx)
{
	return 0;
}

__coro_prog(owner)
__noinline int subprog(int x)
{
	return x + 1;
}

SEC("syscall")
int calls(void *ctx)
{
	return subprog(1);
}

char _license[] SEC("license") = "GPL";
