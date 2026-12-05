// SPDX-License-Identifier: GPL-2.0
/*
 * An extension program with a region of bpf_local_bh_disable(). The callers of the function
 * that it replaces were verified with what that function may do, see prog_tests/local_bh.c.
 */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>

SEC("freplace")
int ext_with_region(int x)
{
	bpf_local_bh_disable();
	x += 5;
	bpf_local_bh_enable();
	return x;
}

char _license[] SEC("license") = "GPL";
