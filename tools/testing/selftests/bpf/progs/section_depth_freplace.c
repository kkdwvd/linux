// SPDX-License-Identifier: GPL-2.0
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include "bpf_misc.h"

/* Extensions for the global functions of ext_target() in section_depth.c */

#define P1	bpf_preempt_disable();
#define P4	P1 P1 P1 P1
#define P8	P4 P4
#define E1	bpf_preempt_enable();
#define E4	E1 E1 E1 E1
#define E8	E4 E4

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 1);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u32));
} jmp_table SEC(".maps");

SEC("?freplace")
int ext_opens_8(struct __sk_buff *skb)
{
	P8
	E8
	return 8;
}

SEC("?freplace")
int ext_opens_9(struct __sk_buff *skb)
{
	P8 P1
	E1 E8
	return 9;
}

SEC("?freplace")
int ext_tail_call(struct __sk_buff *skb)
{
	bpf_tail_call(skb, &jmp_table, 0);
	return 10;
}

char _license[] SEC("license") = "GPL";
