// SPDX-License-Identifier: GPL-2.0
/* A program that is bound to a program which its object does not have: the object does not open. */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>

SEC("syscall")
__coro_prog(no_such_program)
int bound(void *ctx)
{
	return 0;
}

char _license[] SEC("license") = "GPL";
