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
};

#endif
