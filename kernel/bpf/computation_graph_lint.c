// SPDX-License-Identifier: GPL-2.0
/*
 * Check computation graphs while the kernel builds.
 *
 * This is a program for the build host. It runs the checks of computation_graph_check.c, the
 * same code that bpf_computation_graph_register() runs, on the graphs of one header. A graph
 * that would fail to register then fails the build, with the same messages.
 *
 * scripts/Makefile.computation_graph compiles this file once for each header that a Makefile
 * lists in 'computation-graphs', and runs the result. The header defines its graphs and the
 * macro BPF_COMPUTATION_GRAPHS, which lists their addresses. A child path comes before the
 * path that opens it. The header only uses <linux/bpf_computation_graph.h>, so that it
 * compiles for the host and for the kernel:
 *
 *	static struct bpf_computation_graph foo_graph = { ... };
 *	#define BPF_COMPUTATION_GRAPHS &foo_graph
 *
 * The names of kfuncs, types and struct_ops are not checked here. They need BTF, and
 * registration checks them.
 */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include <linux/bpf_computation_graph.h>

#include "computation_graph_check.c"

#ifndef BPF_COMPUTATION_GRAPHS
#error "the header must define BPF_COMPUTATION_GRAPHS"
#endif

static struct bpf_computation_graph *const graphs[] = { BPF_COMPUTATION_GRAPHS };

struct lint {
	const char *file;
	/* The graphs before this one have passed, and a later graph can open them. */
	unsigned int checked;
};

static const struct bpf_computation_graph *lint_find(void *arg, const char *name)
{
	struct lint *lint = arg;
	unsigned int i;

	for (i = 0; i < lint->checked; i++)
		if (!strcmp(graphs[i]->name, name))
			return graphs[i];
	return NULL;
}

static const struct bpf_computation_graph *lint_next(void *arg,
						     const struct bpf_computation_graph *prev)
{
	struct lint *lint = arg;
	unsigned int i = 0;

	if (prev)
		for (i = 1; graphs[i - 1] != prev; i++)
			;
	return i < lint->checked ? graphs[i] : NULL;
}

static void lint_report(void *arg, const struct bpf_computation_graph *g, const char *fmt, ...)
{
	struct lint *lint = arg;
	va_list ap;

	fprintf(stderr, "%s: computation graph %s: ", lint->file, g->name ? g->name : "(no name)");
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
}

int main(int argc, char **argv)
{
	struct lint lint = { .file = argc > 1 ? argv[1] : "computation graph" };
	const struct bpf_compute_check_ops ops = {
		.find = lint_find,
		.report = lint_report,
		.next = lint_next,
		.arg = &lint,
	};
	struct bpf_compute_derived d;
	int err = 0;

	for (; lint.checked < sizeof(graphs) / sizeof(graphs[0]); lint.checked++)
		if (bpf_computation_graph_check(graphs[lint.checked], &d, &ops))
			err = 1;
	return err;
}
