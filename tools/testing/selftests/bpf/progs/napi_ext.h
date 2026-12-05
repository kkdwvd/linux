/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __NAPI_EXT_H
#define __NAPI_EXT_H

/* What the extension of progs/napi_ext.c does with a poll, see prog_tests/napi_ext.c */
enum napi_ext_mode {
	MODE_ENQUEUE,	/* suspends it into the queue "softirq", and its continuation polls */
	MODE_NATIVE,	/* ends it: the kernel chooses the queue */
	MODE_AT,	/* ends it at the queue 'where', with no frame */
	MODE_HANDS_BACK, /* suspends it, and the continuation hands the poll back to the kernel */
	MODE_DIVES,	/* suspends it, and the kernel unwinds the continuation before the poll */
	MODE_ENTRY_DIVES, /* the kernel unwinds the entry with the frame in hand */
	MODE_INSIDE,	/* softirq, or the thread if softirq is what schedules the NAPI */
	MODE_THREAD,	/* suspends it into the queue "thread", or "softirq" if that one declines */
	MODE_INSIDE_THREAD, /* "softirq", or "thread" if softirq is what schedules the NAPI */
};

/* What a server of the queue "thread" does with a poll that it took out, see progs/napi_ext_thread.h */
enum napi_ext_serve {
	SERVE_CALLS,	/* calls the continuation */
	SERVE_DROPS,	/* drops it with bpf_napi_drop() */
	SERVE_DROPS_LATE, /* leaves the region with bottom halves off, and drops it then */
	SERVE_DESTROYS,	/* calls the destroy function of the frame */
};

/* Where the thread of progs/napi_ext_thread.h calls bpf_napi_poll() */
enum napi_ext_call {
	CALL_TURN,	/* behind a poll that it took out of the queue, for the result of that turn */
	CALL_EMPTY,	/* where it found the queue empty, for a poll that is pending natively */
	NR_CALLS,
};

#endif
