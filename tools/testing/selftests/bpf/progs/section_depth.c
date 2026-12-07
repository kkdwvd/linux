// SPDX-License-Identifier: GPL-2.0
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include "bpf_misc.h"

/*
 * A program has at most 16 RCU and preempt sections open at a time, over all its functions that
 * are on the stack, see BPF_MAX_SECTION_DEPTH.
 */

#define P1	bpf_preempt_disable();
#define P4	P1 P1 P1 P1
#define P8	P4 P4
#define P16	P8 P8
#define E1	bpf_preempt_enable();
#define E4	E1 E1 E1 E1
#define E8	E4 E4
#define E16	E8 E8

#define R1	bpf_rcu_read_lock();
#define R4	R1 R1 R1 R1
#define R8	R4 R4
#define R16	R8 R8
#define U1	bpf_rcu_read_unlock();
#define U4	U1 U1 U1 U1
#define U8	U4 U4
#define U16	U8 U8

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 1);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u32));
} jmp_table SEC(".maps");

SEC("?syscall")
__description("16 preempt sections")
__success __retval(0)
int preempt_16(void *ctx)
{
	P16
	E16
	return 0;
}

SEC("?syscall")
__description("17 preempt sections")
__failure
__msg("too many nested RCU and preempt sections (kernel function bpf_preempt_disable): at most 16 are open at a time")
int preempt_17(void *ctx)
{
	P16 P1
	E1 E16
	return 0;
}

SEC("?syscall")
__description("16 RCU sections")
__success __retval(0)
int rcu_16(void *ctx)
{
	R16
	U16
	return 0;
}

SEC("?syscall")
__description("17 RCU sections")
__failure
__msg("too many nested RCU and preempt sections (kernel function bpf_rcu_read_lock): at most 16 are open at a time")
int rcu_17(void *ctx)
{
	R16 R1
	U1 U16
	return 0;
}

SEC("?syscall")
__description("8 RCU sections and 8 preempt sections")
__success __retval(0)
int rcu_8_preempt_8(void *ctx)
{
	R4 P4 R4 P4
	E4 U4 E4 U4
	return 0;
}

SEC("?syscall")
__description("8 RCU sections and 9 preempt sections")
__failure __msg("too many nested RCU and preempt sections")
int rcu_8_preempt_9(void *ctx)
{
	R8 P8 P1
	E1 E8 U8
	return 0;
}

SEC("?syscall")
__description("sections one after another")
__success __retval(0)
int sections_in_a_row(void *ctx)
{
	int i;

	for (i = 0; i < 100; i++) {
		P8 R8
		U8 E8
	}
	return 0;
}

static __noinline int static_opens_8(int x)
{
	P8
	x += 8;
	E8
	return x;
}

SEC("?syscall")
__description("static function: 8 sections in 8 of the caller")
__success __retval(8)
int static_8_in_8(void *ctx)
{
	int x;

	R8
	x = static_opens_8(0);
	U8
	return x;
}

SEC("?syscall")
__description("static function: 8 sections in 9 of the caller")
__failure __msg("too many nested RCU and preempt sections")
int static_8_in_9(void *ctx)
{
	int x;

	R8 R1
	x = static_opens_8(0);
	U1 U8
	return x;
}

__noinline __weak int global_opens_8(int x)
{
	P8
	x += 8;
	E8
	return x;
}

SEC("?syscall")
__description("global function: 8 sections in 8 of the caller")
__success __retval(8)
int global_8_in_8(void *ctx)
{
	int x;

	R8
	x = global_opens_8(0);
	U8
	return x;
}

SEC("?syscall")
__description("global function: 8 sections in 9 of the caller")
__failure
__msg("global_opens_8() nests RCU and preempt sections 17 deep with those of its callers, the limit is 16")
int global_8_in_9(void *ctx)
{
	int x;

	R8 R1
	x = global_opens_8(0);
	U1 U8
	return x;
}

/* The sections of the callers of its caller count too. */
__noinline __weak int global_calls_opens_8(int x)
{
	P1
	x = global_opens_8(x);
	E1
	return x;
}

SEC("?syscall")
__description("global function: 8 sections in 1 of its caller in 7 of the main program")
__success __retval(8)
int global_8_in_1_in_7(void *ctx)
{
	int x;

	R4 R1 R1 R1
	x = global_calls_opens_8(0);
	U1 U1 U1 U4
	return x;
}

SEC("?syscall")
__description("global function: 8 sections in 1 of its caller in 8 of the main program")
__failure __msg("global_opens_8() nests RCU and preempt sections 17 deep")
int global_8_in_1_in_8(void *ctx)
{
	int x;

	R8
	x = global_calls_opens_8(0);
	U8
	return x;
}

/* Each function of the chain holds one section across its call of the next one. */
#define CHAIN(n, next)					\
__noinline __weak int chain_##n(int x)			\
{							\
	bpf_preempt_disable();				\
	x = next(x + 1);				\
	bpf_preempt_enable();				\
	return x;					\
}

__noinline __weak int chain_16(int x)
{
	bpf_preempt_disable();
	x++;
	bpf_preempt_enable();
	return x;
}

CHAIN(15, chain_16)
CHAIN(14, chain_15)
CHAIN(13, chain_14)
CHAIN(12, chain_13)
CHAIN(11, chain_12)
CHAIN(10, chain_11)
CHAIN(9, chain_10)
CHAIN(8, chain_9)
CHAIN(7, chain_8)
CHAIN(6, chain_7)
CHAIN(5, chain_6)
CHAIN(4, chain_5)
CHAIN(3, chain_4)
CHAIN(2, chain_3)
CHAIN(1, chain_2)
CHAIN(0, chain_1)

SEC("?syscall")
__description("chain of 16 global functions with a section each")
__success __retval(16)
int chain_of_16(void *ctx)
{
	return chain_1(0);
}

SEC("?syscall")
__description("chain of 17 global functions with a section each")
__failure __msg("chain_16() nests RCU and preempt sections 17 deep with those of its callers")
int chain_of_17(void *ctx)
{
	return chain_0(0);
}

__noinline __weak int recursion_out_of_section(int x)
{
	if (x >= 100)
		return x;
	bpf_preempt_disable();
	x++;
	bpf_preempt_enable();
	return recursion_out_of_section(x);
}

SEC("?syscall")
__description("recursive global function, the call is in no section")
__success __retval(100)
int recursion_no_section(void *ctx)
{
	return recursion_out_of_section(0);
}

__noinline __weak int recursion_in_section(int x)
{
	if (x >= 100)
		return x;
	bpf_preempt_disable();
	x = recursion_in_section(x + 1);
	bpf_preempt_enable();
	return x;
}

SEC("?syscall")
__description("recursive global function, the call is in a section")
__failure
__msg("recursion_in_section() nests RCU and preempt sections 17 deep with those of its callers")
int recursion_section(void *ctx)
{
	return recursion_in_section(0);
}

__noinline __weak int mutual_b(int x);

__noinline __weak int mutual_a(int x)
{
	if (x >= 100)
		return x;
	bpf_rcu_read_lock();
	x = mutual_b(x + 1);
	bpf_rcu_read_unlock();
	return x;
}

__noinline __weak int mutual_b(int x)
{
	return mutual_a(x + 1);
}

SEC("?syscall")
__description("two global functions that call each other, one call is in a section")
__failure __msg("nests RCU and preempt sections 17 deep with those of its callers")
int mutual_recursion_section(void *ctx)
{
	return mutual_a(0);
}

static int callback_opens_8(u64 i, void *ctx)
{
	P8
	E8
	return 0;
}

SEC("?syscall")
__description("callback: 8 sections in 8 of the caller")
__success __retval(0)
int callback_8_in_8(void *ctx)
{
	R8
	bpf_loop(1, callback_opens_8, NULL, 0);
	U8
	return 0;
}

SEC("?syscall")
__description("callback: 8 sections in 9 of the caller")
__failure __msg("too many nested RCU and preempt sections")
int callback_8_in_9(void *ctx)
{
	R8 R1
	bpf_loop(1, callback_opens_8, NULL, 0);
	U1 U8
	return 0;
}

static int callback_calls_global(u64 i, void *ctx)
{
	global_opens_8(0);
	return 0;
}

SEC("?syscall")
__description("callback: global function with 8 sections in 9 of the caller")
__failure __msg("global_opens_8() nests RCU and preempt sections 17 deep")
int callback_global_8_in_9(void *ctx)
{
	R8 R1
	bpf_loop(1, callback_calls_global, NULL, 0);
	U1 U8
	return 0;
}

/*
 * The target of a tail call opens up to 16 sections of its own. It returns to the caller of the
 * function that made the tail call.
 */
__noinline __weak int global_tail_call(struct __sk_buff *skb)
{
	bpf_rcu_read_lock();
	bpf_rcu_read_unlock();
	bpf_tail_call(skb, &jmp_table, 0);
	return 0;
}

static __noinline int static_tail_call(struct __sk_buff *skb)
{
	bpf_tail_call(skb, &jmp_table, 0);
	return 0;
}

__noinline __weak int global_calls_static_tail_call(struct __sk_buff *skb)
{
	return static_tail_call(skb);
}

__noinline __weak int global_calls_global_tail_call(struct __sk_buff *skb)
{
	return global_tail_call(skb);
}

SEC("?tc")
__description("tail call of a global function that is called in no section")
__success
int tail_call_no_section(struct __sk_buff *skb)
{
	int ret;

	bpf_rcu_read_lock();
	bpf_preempt_disable();
	ret = skb->len;
	bpf_preempt_enable();
	bpf_rcu_read_unlock();
	return ret + global_tail_call(skb) + global_calls_static_tail_call(skb) +
	       global_calls_global_tail_call(skb);
}

SEC("?tc")
__description("tail call of a global function that is called in an RCU section")
__failure __msg("tail call in global_tail_call(), which is called in an RCU or preempt section")
int tail_call_rcu_section(struct __sk_buff *skb)
{
	bpf_rcu_read_lock();
	global_tail_call(skb);
	bpf_rcu_read_unlock();
	return 0;
}

SEC("?tc")
__description("tail call of a global function that is called with preemption off")
__failure __msg("tail call in global_tail_call(), which is called in an RCU or preempt section")
int tail_call_preempt_off(struct __sk_buff *skb)
{
	bpf_preempt_disable();
	global_tail_call(skb);
	bpf_preempt_enable();
	return 0;
}

SEC("?tc")
__description("tail call of a static function, its global caller is called in a section")
__failure __msg("tail call in static_tail_call(), which is called in an RCU or preempt section")
int tail_call_static_below_global(struct __sk_buff *skb)
{
	bpf_preempt_disable();
	global_calls_static_tail_call(skb);
	bpf_preempt_enable();
	return 0;
}

SEC("?tc")
__description("tail call of a global function, its global caller is called in a section")
__failure __msg("tail call in global_tail_call(), which is called in an RCU or preempt section")
int tail_call_global_below_global(struct __sk_buff *skb)
{
	bpf_rcu_read_lock();
	global_calls_global_tail_call(skb);
	bpf_rcu_read_unlock();
	return 0;
}

/*
 * An extension starts in the sections of the callers of the function that it replaces. The
 * functions change packet data, as an extension that makes a tail call does.
 */
__noinline __weak int replaced_in_8(struct __sk_buff *skb)
{
	return bpf_skb_pull_data(skb, 0) ? 1 : 0;
}

__noinline __weak int replaced_in_none(struct __sk_buff *skb)
{
	return bpf_skb_pull_data(skb, 0) ? 1 : 0;
}

SEC("?tc")
__description("global functions for extensions, in 8 sections and in none")
__success
int ext_target(struct __sk_buff *skb)
{
	int ret;

	R4 P4
	ret = replaced_in_8(skb);
	E4 U4
	return ret + replaced_in_none(skb);
}

char _license[] SEC("license") = "GPL";
