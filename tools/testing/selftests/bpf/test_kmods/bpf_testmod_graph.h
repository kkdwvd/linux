/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The computation graph of the jobs of bpf_testmod. bpf_testmod_graph.c has the code.
 *
 * A job starts in the struct_ops member start(). The program prepares it and suspends it
 * into the queue "later", which the module resumes in softirq context. From there the
 * program can suspend it again into the queue "served". The struct_ops member serve() takes
 * the continuations out of that queue and calls them. Code that runs with bottom halves
 * off can pin a prepared job for a while. The pin is a resource that needs bottom halves off,
 * so they stay off for as long as the job is pinned.
 *
 * The program can also suspend a prepared job into the queue "sys", which syscall programs
 * resume. The continuation is code of a syscall program then, and it can park the job in a
 * queue of its own, "kept".
 *
 * The member start_other() starts a job like start(). It is another program, so the queue
 * "sys" can hold the frames of two programs, and one syscall program that is bound to both
 * resumes them.
 *
 * Three queues are served where code may sleep, see BPF_COMPUTE_Q_SLEEPS. The module resumes
 * the queue "nap" from a kernel thread. The member serve() resumes the queue "slow", and
 * syscall programs resume the queue "sys_slow". A continuation of these queues can call
 * bpf_testmod_job_wait(), which sleeps.
 *
 * A program that is no member of the struct_ops opens a job with bpf_testmod_job_open(). A
 * syscall program can pin such a job inside a region of bpf_local_bh_disable(). A prepared
 * job can wait in the queue "worker", which a worker of the module resumes. That queue
 * states that its continuations are code of a syscall program, whichever program suspends
 * the job. It has two levels, and a job of the lower level leaves first.
 *
 * The path states CAP_NET_ADMIN, so only a task with that capability loads a program that
 * takes part in it. The module has no check of its own.
 *
 * bpf_testmod_job_flush() takes back the jobs that wait in the queues. It takes no job, so
 * it is no edge, and the graph lists it: a program that calls it takes part in the path too.
 * The other kfuncs that take no job only drive the tests, and the graph does not have them.
 *
 * The path has a static key, which is on while a program that takes part in it is loaded.
 * bpf_testmod_job_active() tests it.
 *
 * A second path, "testmod_turn", has one queue whose continuations run with bottom halves
 * off. Its graph is at the end of this file. It states no capability.
 *
 * This file uses nothing but <linux/bpf_computation_graph.h>. The build compiles it for the
 * host as well, to check the graphs, see scripts/Makefile.computation_graph.
 */
#ifndef _BPF_TESTMOD_GRAPH_H
#define _BPF_TESTMOD_GRAPH_H

#include <linux/bpf_computation_graph.h>

/* nodes */
enum {
	JOB_NEW,	/* start() gets the job here */
	JOB_READY,	/* prepared */
	JOB_PINNED,	/* pinned, which needs bottom halves off: it must not wait */
	JOB_LATER,	/* resumed by the module */
	JOB_SERVED,	/* resumed by serve() */
	JOB_SENT,	/* resumed by a syscall program */
	JOB_KEPT,	/* parked by that program, and resumed by it again */
	JOB_NAPPED,	/* resumed by the module, where it may sleep */
	JOB_SLOW,	/* resumed by serve(), where it may sleep */
	JOB_SENT_SLOW,	/* resumed by a syscall program, where it may sleep */
	JOB_WORKED,	/* resumed by the worker of the module, as code of a syscall program */
};

/* resources */
enum {
	JOB_BUF,
	JOB_PIN,
};

/* queues */
enum {
	JOB_Q_LATER,
	JOB_Q_SERVED,
	JOB_Q_SYS,
	JOB_Q_KEPT,
	JOB_Q_NAP,
	JOB_Q_SLOW,
	JOB_Q_SYS_SLOW,
	JOB_Q_WORKER,
};

/* The room of each queue of the module. A job that finds a queue full is taken back. */
#define JOB_Q_CAP	16
#define JOB_Q_POLICY	.cap = JOB_Q_CAP, .full = BPF_COMPUTE_DROP_NEW, .drop = BPF_COMPUTE_ABANDON
/* The levels of the queue "worker". */
#define JOB_Q_LEVELS	2

static const char *const bpf_testmod_job_nodes[] = {
	[JOB_NEW] = "new",
	[JOB_READY] = "ready",
	[JOB_PINNED] = "pinned",
	[JOB_LATER] = "later",
	[JOB_SERVED] = "served",
	[JOB_SENT] = "sent",
	[JOB_KEPT] = "kept",
	[JOB_NAPPED] = "napped",
	[JOB_SLOW] = "slow",
	[JOB_SENT_SLOW] = "sent_slow",
	[JOB_WORKED] = "worked",
};

static const struct bpf_compute_resource bpf_testmod_job_res[] = {
	[JOB_BUF] = BPF_COMPUTE_RESOURCE("buf", BPF_COMPUTE_KEEP_INF),
	[JOB_PIN] = BPF_COMPUTE_RESOURCE("pin", 0, .ctx = BPF_COMPUTE_CTX_BH_OFF),
};

static const struct bpf_compute_queue bpf_testmod_job_queues[] = {
	[JOB_Q_LATER] = BPF_COMPUTE_KERNEL_QUEUE("later", BPF_COMPUTE_CTX_BH_OFF, JOB_Q_POLICY),
	[JOB_Q_SERVED] = BPF_COMPUTE_PROG_QUEUE("served", BPF_COMPUTE_CTX_TASK,
						BPF_PROG_TYPE_STRUCT_OPS, "bpf_testmod_job_cont",
						.flags = BPF_COMPUTE_Q_ORDERED, JOB_Q_POLICY),
	[JOB_Q_SYS] = BPF_COMPUTE_PROG_QUEUE("sys", BPF_COMPUTE_CTX_TASK, BPF_PROG_TYPE_SYSCALL,
					     "bpf_testmod_job_sys", JOB_Q_POLICY),
	[JOB_Q_KEPT] = BPF_COMPUTE_CUSTOM_QUEUE("kept", BPF_PROG_TYPE_SYSCALL),
	[JOB_Q_NAP] = BPF_COMPUTE_KERNEL_QUEUE("nap", BPF_COMPUTE_CTX_TASK,
					       .flags = BPF_COMPUTE_Q_SLEEPS, JOB_Q_POLICY),
	[JOB_Q_SLOW] = BPF_COMPUTE_PROG_QUEUE("slow", BPF_COMPUTE_CTX_TASK,
					      BPF_PROG_TYPE_STRUCT_OPS, "bpf_testmod_job_slow",
					      .flags = BPF_COMPUTE_Q_SLEEPS, JOB_Q_POLICY),
	[JOB_Q_SYS_SLOW] = BPF_COMPUTE_PROG_QUEUE("sys_slow", BPF_COMPUTE_CTX_TASK,
						  BPF_PROG_TYPE_SYSCALL, "bpf_testmod_job_sys_slow",
						  .flags = BPF_COMPUTE_Q_SLEEPS, JOB_Q_POLICY),
	[JOB_Q_WORKER] = BPF_COMPUTE_KERNEL_QUEUE("worker", BPF_COMPUTE_CTX_TASK,
						  .type = BPF_PROG_TYPE_SYSCALL,
						  .levels = JOB_Q_LEVELS, JOB_Q_POLICY),
};

static const struct bpf_compute_edge bpf_testmod_job_edges[] = {
	BPF_COMPUTE_OP("bpf_testmod_job_prepare", JOB_NEW, JOB_READY, .acq = BIT(JOB_BUF)),
	BPF_COMPUTE_OP("bpf_testmod_job_try_prepare", JOB_NEW, JOB_READY, .acq = BIT(JOB_BUF),
		       .flags = BPF_COMPUTE_E_DECLINES),
	BPF_COMPUTE_OP("bpf_testmod_job_pin", JOB_READY, JOB_PINNED, .acq = BIT(JOB_PIN)),
	BPF_COMPUTE_OP("bpf_testmod_job_unpin", JOB_PINNED, JOB_READY, .rel = BIT(JOB_PIN)),
	BPF_COMPUTE_READ("bpf_testmod_job_id"),
	BPF_COMPUTE_READ("bpf_testmod_job_tid", .ctx = BPF_COMPUTE_CTX_TASK),
	BPF_COMPUTE_ENQ("bpf_testmod_job_defer", JOB_READY, JOB_LATER, JOB_Q_LATER),
	BPF_COMPUTE_ENQ("bpf_testmod_job_hand", JOB_LATER, JOB_SERVED, JOB_Q_SERVED),
	BPF_COMPUTE_DEQ("bpf_testmod_job_next", JOB_Q_SERVED, .ctx = BPF_COMPUTE_CTX_TASK),
	BPF_COMPUTE_DROP("bpf_testmod_job_cont_drop", JOB_Q_SERVED),
	BPF_COMPUTE_ENQ("bpf_testmod_job_send", JOB_READY, JOB_SENT, JOB_Q_SYS),
	BPF_COMPUTE_DEQ("bpf_testmod_job_sys_next", JOB_Q_SYS, .ctx = BPF_COMPUTE_CTX_TASK),
	BPF_COMPUTE_DROP("bpf_testmod_job_sys_drop", JOB_Q_SYS),
	BPF_COMPUTE_PARK(JOB_SENT, JOB_KEPT, JOB_Q_KEPT),
	BPF_COMPUTE_END("bpf_testmod_job_done", JOB_SERVED, .ctx = BPF_COMPUTE_CTX_TASK),
	BPF_COMPUTE_END("bpf_testmod_job_done", JOB_KEPT, .ctx = BPF_COMPUTE_CTX_TASK),
	BPF_COMPUTE_END("bpf_testmod_job_abandon", BPF_COMPUTE_ANY,
			.flags = BPF_COMPUTE_E_ABANDON),
	BPF_COMPUTE_READ("bpf_testmod_job_wait", .ctx = BPF_COMPUTE_CTX_TASK),
	BPF_COMPUTE_ENQ("bpf_testmod_job_rest", JOB_READY, JOB_NAPPED, JOB_Q_NAP),
	BPF_COMPUTE_ENQ("bpf_testmod_job_hand_slow", JOB_READY, JOB_SLOW, JOB_Q_SLOW),
	BPF_COMPUTE_ENQ("bpf_testmod_job_hand_slow", JOB_NAPPED, JOB_SLOW, JOB_Q_SLOW),
	BPF_COMPUTE_DEQ("bpf_testmod_job_slow_next", JOB_Q_SLOW, .ctx = BPF_COMPUTE_CTX_TASK),
	BPF_COMPUTE_DROP("bpf_testmod_job_slow_drop", JOB_Q_SLOW),
	BPF_COMPUTE_ENQ("bpf_testmod_job_send_slow", JOB_READY, JOB_SENT_SLOW, JOB_Q_SYS_SLOW),
	BPF_COMPUTE_DEQ("bpf_testmod_job_sys_slow_next", JOB_Q_SYS_SLOW,
			.ctx = BPF_COMPUTE_CTX_TASK),
	BPF_COMPUTE_DROP("bpf_testmod_job_sys_slow_drop", JOB_Q_SYS_SLOW),
	BPF_COMPUTE_END("bpf_testmod_job_done", JOB_NAPPED, .ctx = BPF_COMPUTE_CTX_TASK),
	BPF_COMPUTE_END("bpf_testmod_job_done", JOB_SLOW, .ctx = BPF_COMPUTE_CTX_TASK),
	BPF_COMPUTE_END("bpf_testmod_job_done", JOB_SENT_SLOW, .ctx = BPF_COMPUTE_CTX_TASK),
	BPF_COMPUTE_OPEN("bpf_testmod_job_open", JOB_READY, .acq = BIT(JOB_BUF),
			 .ctx = BPF_COMPUTE_CTX_TASK),
	BPF_COMPUTE_ENQ("bpf_testmod_job_work", JOB_READY, JOB_WORKED, JOB_Q_WORKER),
	BPF_COMPUTE_END("bpf_testmod_job_done", JOB_WORKED, .ctx = BPF_COMPUTE_CTX_TASK),
};

static const struct bpf_compute_entry bpf_testmod_job_entries[] = {
	BPF_COMPUTE_ENTRY("bpf_testmod_job_ops", "start", JOB_NEW, BPF_COMPUTE_CTX_TASK),
	BPF_COMPUTE_SERVER("bpf_testmod_job_ops", "serve", BPF_COMPUTE_CTX_TASK),
	BPF_COMPUTE_ENTRY("bpf_testmod_job_ops", "start_other", JOB_NEW, BPF_COMPUTE_CTX_TASK),
};

/* The kfuncs of the path that take no job. */
static const char *const bpf_testmod_job_kfuncs[] = {
	"bpf_testmod_job_flush",
};

DEFINE_BPF_COMPUTE_KEY(testmod_job);

static struct bpf_computation_graph bpf_testmod_job_graph = {
	.name = "testmod_job",
	.obj = "bpf_testmod_job",
	BPF_COMPUTE_NODES(bpf_testmod_job_nodes),
	BPF_COMPUTE_RESOURCES(bpf_testmod_job_res),
	BPF_COMPUTE_QUEUES(bpf_testmod_job_queues),
	BPF_COMPUTE_EDGES(bpf_testmod_job_edges),
	BPF_COMPUTE_ENTRIES(bpf_testmod_job_entries),
	.capability = CAP_NET_ADMIN,
	BPF_COMPUTE_KFUNCS(bpf_testmod_job_kfuncs),
	BPF_COMPUTE_KEY(testmod_job),
};

/*
 * The computation graph of the turns of bpf_testmod.
 *
 * A syscall program opens a turn with bpf_testmod_turn_open() and suspends it into the queue
 * "round". The queue states that bottom halves are off where its continuations run. A
 * syscall program runs in a task, so it takes a continuation out and calls it inside a
 * region of bpf_local_bh_disable(). The continuation ends the turn with
 * bpf_testmod_turn_done(), and that edge needs bottom halves off too.
 *
 * A program can mark an open turn. A marked turn must not wait: its mark has a keep time of
 * 0 and needs no context, so code in a task may hold it, and does not sleep with it.
 */

/* nodes */
enum {
	TURN_OPEN,	/* bpf_testmod_turn_open() returns the turn here */
	TURN_ROUND,	/* resumed by a syscall program, with bottom halves off */
	TURN_MARKED,	/* marked: it must not wait */
};

/* resources */
enum {
	TURN_MARK,
};

/* queues */
enum {
	TURN_Q_ROUND,
};

static const char *const bpf_testmod_turn_nodes[] = {
	[TURN_OPEN] = "open",
	[TURN_ROUND] = "round",
	[TURN_MARKED] = "marked",
};

static const struct bpf_compute_resource bpf_testmod_turn_res[] = {
	[TURN_MARK] = BPF_COMPUTE_RESOURCE("mark", 0),
};

static const struct bpf_compute_queue bpf_testmod_turn_queues[] = {
	[TURN_Q_ROUND] = BPF_COMPUTE_PROG_QUEUE("round", BPF_COMPUTE_CTX_BH_OFF,
						BPF_PROG_TYPE_SYSCALL, "bpf_testmod_turn_cont",
						JOB_Q_POLICY),
};

static const struct bpf_compute_edge bpf_testmod_turn_edges[] = {
	BPF_COMPUTE_OPEN("bpf_testmod_turn_open", TURN_OPEN, .ctx = BPF_COMPUTE_CTX_TASK),
	BPF_COMPUTE_ENQ("bpf_testmod_turn_wait", TURN_OPEN, TURN_ROUND, TURN_Q_ROUND),
	BPF_COMPUTE_DEQ("bpf_testmod_turn_next", TURN_Q_ROUND, .ctx = BPF_COMPUTE_CTX_TASK),
	BPF_COMPUTE_DROP("bpf_testmod_turn_drop", TURN_Q_ROUND),
	BPF_COMPUTE_END("bpf_testmod_turn_done", TURN_ROUND, .ctx = BPF_COMPUTE_CTX_BH_OFF),
	BPF_COMPUTE_END("bpf_testmod_turn_abandon", BPF_COMPUTE_ANY,
			.flags = BPF_COMPUTE_E_ABANDON),
	BPF_COMPUTE_OP("bpf_testmod_turn_mark", TURN_OPEN, TURN_MARKED, .acq = BIT(TURN_MARK)),
	BPF_COMPUTE_OP("bpf_testmod_turn_unmark", TURN_MARKED, TURN_OPEN, .rel = BIT(TURN_MARK)),
};

static struct bpf_computation_graph bpf_testmod_turn_graph = {
	.name = "testmod_turn",
	.obj = "bpf_testmod_turn",
	BPF_COMPUTE_NODES(bpf_testmod_turn_nodes),
	BPF_COMPUTE_RESOURCES(bpf_testmod_turn_res),
	BPF_COMPUTE_QUEUES(bpf_testmod_turn_queues),
	BPF_COMPUTE_EDGES(bpf_testmod_turn_edges),
};

#define BPF_COMPUTATION_GRAPHS &bpf_testmod_job_graph, &bpf_testmod_turn_graph

#endif /* _BPF_TESTMOD_GRAPH_H */
