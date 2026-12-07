// SPDX-License-Identifier: GPL-2.0
/*
 * An extension program for cap_global() of the programs in progs/computation_graph_cap.c.
 * An extension program is code of the program that it extends, so it needs the capability
 * of the paths of that program.
 */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>

SEC("freplace")
int cap_ext(int x)
{
	return x + 2;
}

char _license[] SEC("license") = "GPL";
