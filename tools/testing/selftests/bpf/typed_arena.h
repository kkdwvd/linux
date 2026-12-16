/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __SELFTESTS_TYPED_ARENA_H
#define __SELFTESTS_TYPED_ARENA_H

#include <stdbool.h>

/*
 * Programs that use typed arenas are in SEC("typed_arena") sections. Register
 * the libbpf handler of these sections, which puts the type IDs of
 * bpf_arena_type_cast() into the instructions, see bpf_experimental.h. Return
 * whether the kernel and the compiler of the objects support typed arenas, and
 * skip the test if not. Call this before opening an object with such programs.
 * Defined in prog_tests/typed_arena.c, which a build with BPF_STRICT_BUILD=0
 * leaves out of test_progs if it fails to compile, hence weak.
 */
bool typed_arena_setup(void) __attribute__((weak));

#endif
