/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The computation graphs of the receive side: the poll of a NAPI, and the path of a packet
 * from the driver to the stack. net/core/napi_bpf.c has the code.
 *
 * This file uses nothing but <linux/bpf_computation_graph.h>. The build compiles it for the
 * host as well, to check the graphs, see scripts/Makefile.computation_graph.
 */
#ifndef _NET_CORE_NAPI_GRAPH_H
#define _NET_CORE_NAPI_GRAPH_H

#include <linux/bpf_computation_graph.h>

/*
 * The path "napi": one poll that the kernel owes a NAPI.
 *
 * An invocation starts when the NAPI is scheduled and ends when the driver's poll is
 * called. It holds NAPI_STATE_SCHED for that time, so the interrupt of the NAPI stays
 * masked while the poll waits.
 *
 * The kernel calls bpf_napi_ops.schedule() with the NAPI at "owed". What a program may do
 * at each node:
 *
 * "owed": the NAPI is scheduled, and nobody was chosen to poll it.
 * - bpf_coro_frame_alloc_napi() gives the frame of the poll, in the NAPI.
 * - bpf_napi_enqueue_softirq() suspends the poll into the queue "softirq". Softirq of this
 *   CPU resumes the continuation at "due".
 * - bpf_napi_enqueue_thread() suspends the poll into the queue "thread" of the NAPI. A
 *   thread resumes the continuation at "due". The kfunc declines where no thread takes
 *   the poll, and the program goes on with the NAPI and the frame.
 * - bpf_napi_poll_at() ends the invocation and names a queue: softirq of this CPU, or the
 *   BPF kthread that the NAPI is bound to. The kernel polls natively at that queue. This
 *   is the end "natively at queue q", for a program that has nothing to do where the NAPI
 *   is polled. It needs no frame and no continuation.
 * - bpf_napi_poll_native() ends the invocation with the kernel's own choice of queue.
 *
 * "due": softirq or a thread got to the NAPI, with bottom halves off.
 * - bpf_napi_poll_run() calls the driver's poll. This ends the invocation: the driver may
 *   complete the NAPI, and the next schedule is a new invocation.
 * - bpf_napi_poll_native() hands the poll back: the kernel calls the driver's poll, in
 *   softirq.
 *
 * bpf_napi_poll_native() is the end that a landing pad calls. It needs no context.
 *
 * The queue "thread" is served by programs. The body of a BPF kthread, or any syscall
 * program that is bound to the program of schedule(), disables bottom halves, takes the
 * pending poll of a NAPI out with bpf_napi_dequeue(), and calls the continuation. Or it
 * drops the continuation with bpf_napi_drop(), and softirq polls natively. The thread that
 * the NAPI is bound to is woken for each poll, and any thread of the program may serve.
 *
 * A thread polls the NAPIs that are pending natively at it with bpf_napi_poll(), which is
 * no edge: it takes no invocation and resumes no code of a program. It leaves a poll that
 * waits in the queue "thread" to the next bpf_napi_dequeue(), and says BPF_NAPI_POLL_MORE.
 */

/* nodes */
enum {
	NAPI_OWED,	/* schedule() gets the NAPI here */
	NAPI_DUE,	/* resumed by softirq, or by a thread */
};

/* resources */
enum {
	NAPI_RES_SCHED,
};

/* queues */
enum {
	NAPI_Q_SOFTIRQ,
	NAPI_Q_THREAD,
};

/*
 * How long a NAPI may stay scheduled with nobody polling it, in seconds. Its interrupt is
 * masked meanwhile. The kernel takes a poll back that waits in the queue "thread" for this
 * long: the lease of the queue. A poll that is pending natively at a thread has the same
 * time, see NAPI_BPF_STALL in net/core/dev.c.
 */
#define NAPI_SCHED_KEEP_SECS	1

/*
 * One poll is pending for each NAPI, so the capacity counts for each NAPI. A schedule of a
 * NAPI that is scheduled sets NAPI_STATE_MISSED and folds into the poll that is pending. A
 * poll that the kernel takes back is the kernel's own: it calls the driver.
 */
#define NAPI_Q_POLICY	.cap = 1, .full = BPF_COMPUTE_FOLD, .drop = BPF_COMPUTE_HANDBACK

static const char *const napi_nodes[] = {
	[NAPI_OWED] = "owed",
	[NAPI_DUE] = "due",
};

static const struct bpf_compute_resource napi_res[] = {
	/* NAPI_STATE_SCHED */
	[NAPI_RES_SCHED] = BPF_COMPUTE_RESOURCE("sched", NAPI_SCHED_KEEP_SECS * 1000000000ULL),
};

static const struct bpf_compute_queue napi_queues[] = {
	/* softnet_data::poll_list of the CPU that the entry runs on */
	[NAPI_Q_SOFTIRQ] = BPF_COMPUTE_KERNEL_QUEUE("softirq", BPF_COMPUTE_CTX_ATOMIC,
						    NAPI_Q_POLICY),
	/*
	 * napi_bpf_thread::inst. A syscall program resumes with bottom halves off. It has
	 * no network context: bpf_napi_poll_run() sets one up around the driver's poll.
	 */
	[NAPI_Q_THREAD] = BPF_COMPUTE_PROG_QUEUE("thread", BPF_COMPUTE_CTX_BH_OFF,
						 BPF_PROG_TYPE_SYSCALL, "bpf_napi_cont",
						 NAPI_Q_POLICY),
};

static const struct bpf_compute_edge napi_edges[] = {
	BPF_COMPUTE_OP("bpf_coro_frame_alloc_napi", NAPI_OWED, NAPI_OWED),
	BPF_COMPUTE_ENQ("bpf_napi_enqueue_softirq", NAPI_OWED, NAPI_DUE, NAPI_Q_SOFTIRQ),
	BPF_COMPUTE_ENQ("bpf_napi_enqueue_thread", NAPI_OWED, NAPI_DUE, NAPI_Q_THREAD,
			.flags = BPF_COMPUTE_E_DECLINES),
	BPF_COMPUTE_DEQ("bpf_napi_dequeue", NAPI_Q_THREAD, .ctx = BPF_COMPUTE_CTX_BH_OFF),
	BPF_COMPUTE_DROP("bpf_napi_drop", NAPI_Q_THREAD),
	BPF_COMPUTE_END("bpf_napi_poll_run", NAPI_DUE, .ctx = BPF_COMPUTE_CTX_BH_OFF),
	BPF_COMPUTE_END("bpf_napi_poll_at", NAPI_OWED),
	BPF_COMPUTE_END("bpf_napi_poll_native", BPF_COMPUTE_ANY),
};

static const struct bpf_compute_entry napi_entries[] = {
	/*
	 * The NAPI was scheduled, with interrupts off, or a poll used its budget, with bottom
	 * halves off. So the entry promises nothing.
	 */
	BPF_COMPUTE_ENTRY("bpf_napi_ops", "schedule", NAPI_OWED, 0),
};

/*
 * On while a program of the path is loaded. net/core/dev.c tests it where a thread polls its
 * NAPI, see napi_ext_loaded().
 */
DEFINE_BPF_COMPUTE_KEY(napi);

static struct bpf_computation_graph napi_graph = {
	.name = "napi",
	.obj = "napi_struct",
	/* The extension gets the polls of every NAPI of its device, whoever owns the device. */
	.capability = CAP_NET_ADMIN,
	.held = BIT(NAPI_RES_SCHED),
	BPF_COMPUTE_NODES(napi_nodes),
	BPF_COMPUTE_RESOURCES(napi_res),
	BPF_COMPUTE_QUEUES(napi_queues),
	BPF_COMPUTE_EDGES(napi_edges),
	BPF_COMPUTE_ENTRIES(napi_entries),
	BPF_COMPUTE_KEY(napi),
};

/*
 * The path "rx": one packet from the driver to the stack.
 *
 * The kernel calls bpf_rx_ops.arrive() with the packet at "arrived", in the poll of its
 * NAPI. Every node is in a receive path with bottom halves off, and the packet asks for
 * that context wherever a program gives it back. What a program may do at each node:
 *
 * "arrived": the driver handed the packet to napi_gro_receive(). GRO has not seen it.
 * - bpf_coro_frame_alloc_skb() gives the frame of the packet's path, in its head.
 * - bpf_rx_gro() suspends the packet into the queue "gro". The kernel runs GRO once
 *   arrive() has returned. GRO merges the packet into one that it holds, and then the
 *   frame is over. Or GRO holds the packet, and its flush resumes the continuation at
 *   "complete". Or GRO has no use for the packet, and the kernel resumes the continuation
 *   at "complete" at once.
 *
 * "complete": the packet is behind GRO. A flushed packet stands for all that were merged
 * into it.
 * - bpf_coro_frame_alloc_skb() gives the frame to bpf_rx_ops.complete(), which has the
 *   packet with no frame. A continuation has its frame, and the head lends no second one.
 *
 * "steered": the packet came off the backlog of the CPU that it was steered to.
 *
 * At every node:
 * - bpf_rx_backlog() suspends the packet into the queue "backlog" of a CPU, as RPS does.
 *   process_backlog() resumes the continuation there at "steered". The kfunc declines if
 *   the backlog is full, the CPU is not online or the device is down.
 * - bpf_rx_deliver() ends the invocation and hands the packet to the stack, past GRO: on
 *   the batch of its NAPI in a poll, by __netif_receive_skb() in process_backlog().
 * - bpf_rx_native() ends the invocation with the kernel's own remainder of the path. For a
 *   packet at "arrived" that is GRO, with no frame. Elsewhere it is bpf_rx_deliver().
 * - bpf_rx_state() and bpf_rx_set_state() read and write the word of state that the
 *   packet has beside its frame.
 *
 * bpf_rx_native() is the end that a landing pad calls. No end abandons: an extension
 * cannot drop a packet.
 *
 * bpf_rx_ops.merge() combines the words of state of two packets where GRO merges them. It
 * gets no invocation, so it calls no kfunc of the path.
 *
 * bpf_rx_ops.complete() is a second entry, at "complete", and an extension has one of the
 * two. GRO is the kernel's for such an extension: a packet that only passes through GRO
 * and is merged there starts no invocation, and pays no call and no frame. The kernel calls
 * complete() with each packet that comes out of GRO, at once or at its flush.
 */

/* nodes */
enum {
	RX_ARRIVED,	/* arrive() gets the packet here */
	RX_COMPLETE,	/* resumed by GRO, and complete() gets the packet here */
	RX_STEERED,	/* resumed by process_backlog() */
};

/* resources */
enum {
	RX_RES_PACKET,
};

/* queues */
enum {
	RX_Q_GRO,
	RX_Q_BACKLOG,
};

/* The packets that the node of a NAPI holds at most: GRO_HASH_BUCKETS * MAX_GRO_SKBS */
#define RX_GRO_CAP	64
/* The default of the sysctl netdev_max_backlog, which is the limit of a backlog */
#define RX_BACKLOG_CAP	1000

static const char *const rx_nodes[] = {
	[RX_ARRIVED] = "arrived",
	[RX_COMPLETE] = "complete",
	[RX_STEERED] = "steered",
};

static const struct bpf_compute_resource rx_res[] = {
	/*
	 * The packet, with its device and its memory of a page pool. The keep time is
	 * nominal: only queues of the kernel take a packet, and GRO's flush and the softirq
	 * of the backlog's CPU bound the wait. It is finite so that a program cannot park a
	 * packet in a queue of its own.
	 */
	[RX_RES_PACKET] = BPF_COMPUTE_RESOURCE("packet", 1000000000ULL,
					       .ctx = BPF_COMPUTE_CTX_ATOMIC),
};

static const struct bpf_compute_queue rx_queues[] = {
	/*
	 * The node of a NAPI holds one packet for each flow, and the capacity counts for
	 * each node. A packet of a flow that is held folds into the held one. A node that
	 * is full flushes its oldest packet early. A packet that the kernel takes back at
	 * a detach goes the rest of the path natively.
	 */
	[RX_Q_GRO] = BPF_COMPUTE_KERNEL_QUEUE("gro", BPF_COMPUTE_CTX_ATOMIC, .cap = RX_GRO_CAP,
					      .full = BPF_COMPUTE_FOLD,
					      .drop = BPF_COMPUTE_COMPLETE),
	/* softnet_data::input_pkt_queue of a CPU, and the capacity counts for each CPU */
	[RX_Q_BACKLOG] = BPF_COMPUTE_KERNEL_QUEUE("backlog", BPF_COMPUTE_CTX_ATOMIC,
						  .cap = RX_BACKLOG_CAP,
						  .full = BPF_COMPUTE_DECLINE,
						  .drop = BPF_COMPUTE_COMPLETE),
};

static const struct bpf_compute_edge rx_edges[] = {
	BPF_COMPUTE_OP("bpf_coro_frame_alloc_skb", RX_ARRIVED, RX_ARRIVED),
	/* For complete(), which has the packet with no frame. A continuation has lent its head. */
	BPF_COMPUTE_OP("bpf_coro_frame_alloc_skb", RX_COMPLETE, RX_COMPLETE),
	BPF_COMPUTE_READ("bpf_rx_state"),
	BPF_COMPUTE_READ("bpf_rx_set_state"),
	BPF_COMPUTE_ENQ("bpf_rx_gro", RX_ARRIVED, RX_COMPLETE, RX_Q_GRO),
	BPF_COMPUTE_ENQ("bpf_rx_backlog", RX_ARRIVED, RX_STEERED, RX_Q_BACKLOG,
			.flags = BPF_COMPUTE_E_DECLINES),
	BPF_COMPUTE_ENQ("bpf_rx_backlog", RX_COMPLETE, RX_STEERED, RX_Q_BACKLOG,
			.flags = BPF_COMPUTE_E_DECLINES),
	BPF_COMPUTE_ENQ("bpf_rx_backlog", RX_STEERED, RX_STEERED, RX_Q_BACKLOG,
			.flags = BPF_COMPUTE_E_DECLINES),
	/* The first end from every node is the one that a landing pad calls. */
	BPF_COMPUTE_END("bpf_rx_native", BPF_COMPUTE_ANY),
	BPF_COMPUTE_END("bpf_rx_deliver", BPF_COMPUTE_ANY),
};

static const struct bpf_compute_entry rx_entries[] = {
	BPF_COMPUTE_ENTRY("bpf_rx_ops", "arrive", RX_ARRIVED, BPF_COMPUTE_CTX_ATOMIC),
	BPF_COMPUTE_ENTRY("bpf_rx_ops", "complete", RX_COMPLETE, BPF_COMPUTE_CTX_ATOMIC),
};

static struct bpf_computation_graph rx_graph = {
	.name = "rx",
	.obj = "sk_buff",
	/* The extension gets every packet of its device. */
	.capability = CAP_NET_ADMIN,
	.held = BIT(RX_RES_PACKET),
	BPF_COMPUTE_NODES(rx_nodes),
	BPF_COMPUTE_RESOURCES(rx_res),
	BPF_COMPUTE_QUEUES(rx_queues),
	BPF_COMPUTE_EDGES(rx_edges),
	BPF_COMPUTE_ENTRIES(rx_entries),
};

#define BPF_COMPUTATION_GRAPHS &napi_graph, &rx_graph

#endif /* _NET_CORE_NAPI_GRAPH_H */
