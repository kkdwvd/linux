/* SPDX-License-Identifier: GPL-2.0 */

#include <linux/linkage.h>

/*
 * The BPF JIT calls a function that takes an arena pointer through here when
 * the function may fault in arena before it saves x30 in a frame record, see
 * emit_func_call(). The function is in x16. The frame record of the thunk then
 * holds the return address into BPF code, where bpf_arch_cancel_caller() can
 * change it. No tracer may touch that record, so the thunk is not traced or
 * probed, and it pushes nothing to the shadow call stack.
 */
SYM_FUNC_START(bpf_arena_call_thunk)
#ifdef CONFIG_ARM64_PTR_AUTH_KERNEL
	hint	#25			// paciasp
#endif
	stp	x29, x30, [sp, #-16]!
	mov	x29, sp
	blr	x16
	ldp	x29, x30, [sp], #16
#ifdef CONFIG_ARM64_PTR_AUTH_KERNEL
	hint	#29			// autiasp
#endif
	ret
SYM_FUNC_END(bpf_arena_call_thunk)
NOKPROBE(bpf_arena_call_thunk)
