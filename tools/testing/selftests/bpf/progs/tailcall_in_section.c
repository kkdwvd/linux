// SPDX-License-Identifier: GPL-2.0
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include "bpf_misc.h"

/*
 * The program array of a sleepable program holds sleepable programs. The target of a tail call
 * that a global function makes returns to the caller of the function. So it sleeps where the
 * function is called.
 */

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 1);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u32));
} jmp_table SEC(".maps");

__noinline __weak int global_tail_call(void *ctx __arg_ctx)
{
	bpf_tail_call(ctx, &jmp_table, 0);
	return 0;
}

static __noinline int static_tail_call(void *ctx)
{
	bpf_tail_call(ctx, &jmp_table, 0);
	return 0;
}

__noinline __weak int global_calls_static(void *ctx __arg_ctx)
{
	return static_tail_call(ctx);
}

__noinline __weak int global_calls_global(void *ctx __arg_ctx)
{
	return global_tail_call(ctx);
}

SEC("?syscall")
__description("sleepable: tail call of a global function in no section")
__success
int sleepable_no_section(void *ctx)
{
	return global_tail_call(ctx) + global_calls_static(ctx) + global_calls_global(ctx);
}

SEC("?syscall")
__description("sleepable: tail call of a global function with preemption off")
__failure __msg("sleepable global function global_tail_call() called in non-preemptible region")
int sleepable_preempt_off(void *ctx)
{
	bpf_preempt_disable();
	global_tail_call(ctx);
	bpf_preempt_enable();
	return 0;
}

SEC("?syscall")
__description("sleepable: tail call of a global function in an RCU section")
__failure __msg("sleepable global function global_tail_call() called in rcu_read_lock region")
int sleepable_rcu_section(void *ctx)
{
	bpf_rcu_read_lock();
	global_tail_call(ctx);
	bpf_rcu_read_unlock();
	return 0;
}

SEC("?syscall")
__description("sleepable: tail call of a global function with IRQs off")
__failure __msg("sleepable global function global_tail_call() called in IRQ-disabled region")
int sleepable_irqs_off(void *ctx)
{
	unsigned long flags;

	bpf_local_irq_save(&flags);
	global_tail_call(ctx);
	bpf_local_irq_restore(&flags);
	return 0;
}

SEC("?syscall")
__description("sleepable: tail call of a static function below a global one, IRQs off")
__failure __msg("sleepable global function global_calls_static() called in IRQ-disabled region")
int sleepable_static_below_global(void *ctx)
{
	unsigned long flags;

	bpf_local_irq_save(&flags);
	global_calls_static(ctx);
	bpf_local_irq_restore(&flags);
	return 0;
}

SEC("?syscall")
__description("sleepable: tail call of a global function below a global one, IRQs off")
__failure __msg("sleepable global function global_calls_global() called in IRQ-disabled region")
int sleepable_global_below_global(void *ctx)
{
	unsigned long flags;

	bpf_local_irq_save(&flags);
	global_calls_global(ctx);
	bpf_local_irq_restore(&flags);
	return 0;
}

/* the program array of a program that is not sleepable holds no program that sleeps */
SEC("?tc")
__description("not sleepable: tail call of a global function with IRQs off")
__success
int not_sleepable_irqs_off(struct __sk_buff *skb)
{
	unsigned long flags;

	bpf_local_irq_save(&flags);
	global_tail_call(skb);
	bpf_local_irq_restore(&flags);
	return 0;
}

char _license[] SEC("license") = "GPL";
