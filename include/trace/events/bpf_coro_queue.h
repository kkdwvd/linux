/* SPDX-License-Identifier: GPL-2.0 */
#undef TRACE_SYSTEM
#define TRACE_SYSTEM bpf_coro_queue

#if !defined(_TRACE_BPF_CORO_QUEUE_H) || defined(TRACE_HEADER_MULTI_READ)
#define _TRACE_BPF_CORO_QUEUE_H

#include <linux/bpf_computation_graph.h>
#include <linux/bpf_coro_queue.h>
#include <linux/tracepoint.h>

#define BPF_CORO_QUEUE_CAUSES				\
	EM(BPF_CORO_QUEUE_LEASE,	"lease")	\
	EM(BPF_CORO_QUEUE_CLOSE,	"close")	\
	EM(BPF_CORO_QUEUE_DROP,		"drop")		\
	EM(BPF_CORO_QUEUE_REFUSED,	"refused")	\
	EMe(BPF_CORO_QUEUE_SERVER,	"server")

/* The causes are enum values, which user space cannot read out of the format without this. */
#undef EM
#undef EMe
#define EM(a, b)	TRACE_DEFINE_ENUM(a);
#define EMe(a, b)	TRACE_DEFINE_ENUM(a);

BPF_CORO_QUEUE_CAUSES

#undef EM
#undef EMe
#define EM(a, b)	{ a, b },
#define EMe(a, b)	{ a, b }

/*
 * The keeper of a queue gives an object back to the subsystem, which ends it by the drop path
 * of the queue: the lease of its invocation ran out, its instance was closed, the thread that
 * served the instance ended, a program dropped the handle, or the invocation could not wait.
 * See @drop of struct bpf_coro_queue. The event comes before that callback, from the work of
 * the instance, once for each object. The link is idle, and the destroy function of the frame
 * has run.
 */
TRACE_EVENT(bpf_coro_queue_back,

	TP_PROTO(const struct bpf_coro_queue *q, const struct bpf_coro_instance *inst,
		 const struct bpf_coro_link *link, enum bpf_coro_queue_cause cause),

	TP_ARGS(q, inst, link, cause),

	TP_STRUCT__entry(
		__string(graph, q->graph->name)
		__string(queue, q->graph->queues[q->queue].name)
		__field(const void *, inst)
		__field(const void *, link)
		__field(u32, cause)
	),

	TP_fast_assign(
		__assign_str(graph);
		__assign_str(queue);
		__entry->inst = inst;
		__entry->link = link;
		__entry->cause = cause;
	),

	TP_printk("graph=%s queue=%s inst=%p link=%p cause=%s",
		  __get_str(graph), __get_str(queue), __entry->inst, __entry->link,
		  __print_symbolic(__entry->cause, BPF_CORO_QUEUE_CAUSES))
);

#endif /* _TRACE_BPF_CORO_QUEUE_H */

#include <trace/define_trace.h>
