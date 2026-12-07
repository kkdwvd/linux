// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

/*
 * A module that relies on the body of a BPF kthread, as a driver does that binds a queue to
 * the thread which serves it. The module learns from the notifier of
 * bpf_kthread_end_notifier_register() when the body of a thread is over. It registers the
 * notifier when it is loaded and unregisters it when it is unloaded. No call of the notifier
 * runs behind the unregister, so the code of the module can go.
 *
 * The test watches one thread at a time. This file is a part of bpf_testmod.c.
 */
#include <linux/mutex.h>
#include <linux/notifier.h>

/* The notifier keeps a slow thread for this long, so that an unregister finds a call running. */
#define BPF_TESTMOD_KTHREAD_SLOW_MS	100

/* The thread that the test watches. The pointer is compared, and never followed. */
static struct task_struct *bpf_testmod_kthread_watched;
static bool bpf_testmod_kthread_slow;
/* The calls of the notifier for the watched thread, or -EINVAL if a call found its context wrong. */
static int bpf_testmod_kthread_ends;
/* A call of the notifier for the watched thread is running. */
static bool bpf_testmod_kthread_calling;
/* The notifier is registered. The mutex orders the kfunc that changes this and the unload. */
static bool bpf_testmod_kthread_registered;
static DEFINE_MUTEX(bpf_testmod_kthread_mutex);

static int bpf_testmod_kthread_end(struct notifier_block *nb, unsigned long action, void *data)
{
	if (data != READ_ONCE(bpf_testmod_kthread_watched))
		return NOTIFY_DONE;
	WRITE_ONCE(bpf_testmod_kthread_calling, true);
	if (READ_ONCE(bpf_testmod_kthread_slow))
		mdelay(BPF_TESTMOD_KTHREAD_SLOW_MS);
	/* The call is in the thread, behind its body, and in a read section of RCU. */
	if (data != current || !in_task() || !rcu_read_lock_held() || bpf_kthread_in_body())
		WRITE_ONCE(bpf_testmod_kthread_ends, -EINVAL);
	else
		WRITE_ONCE(bpf_testmod_kthread_ends, bpf_testmod_kthread_ends + 1);
	WRITE_ONCE(bpf_testmod_kthread_calling, false);
	return NOTIFY_DONE;
}

static struct notifier_block bpf_testmod_kthread_nb = {
	.notifier_call = bpf_testmod_kthread_end,
};

__bpf_kfunc_start_defs();

/* Watch @task from here on. The notifier keeps a thread that is @slow for a while. */
__bpf_kfunc void bpf_testmod_kthread_watch(struct task_struct *task, u32 slow)
{
	WRITE_ONCE(bpf_testmod_kthread_slow, slow);
	WRITE_ONCE(bpf_testmod_kthread_ends, 0);
	WRITE_ONCE(bpf_testmod_kthread_watched, task);
}

/* What a module sees of its caller: is it the body of a BPF kthread? */
__bpf_kfunc int bpf_testmod_kthread_in_body(void)
{
	return bpf_kthread_in_body();
}

/* The calls of the notifier for the watched thread, or -EINVAL if a call found its context wrong. */
__bpf_kfunc int bpf_testmod_kthread_ended(void)
{
	return READ_ONCE(bpf_testmod_kthread_ends);
}

/* Is a call of the notifier for the watched thread running? */
__bpf_kfunc int bpf_testmod_kthread_in_call(void)
{
	return READ_ONCE(bpf_testmod_kthread_calling);
}

/*
 * Register the notifier if @on, and unregister it if not. Returns what the kernel returned,
 * and -EBUSY for an unregister behind which a call for the watched thread still runs. The
 * module does not register twice: the kernel warns about that.
 */
__bpf_kfunc int bpf_testmod_kthread_notify(u32 on)
{
	int ret;

	mutex_lock(&bpf_testmod_kthread_mutex);
	if (on) {
		ret = bpf_testmod_kthread_registered ? -EEXIST :
		      bpf_kthread_end_notifier_register(&bpf_testmod_kthread_nb);
		if (!ret)
			bpf_testmod_kthread_registered = true;
	} else {
		ret = bpf_kthread_end_notifier_unregister(&bpf_testmod_kthread_nb);
		if (!ret) {
			bpf_testmod_kthread_registered = false;
			if (READ_ONCE(bpf_testmod_kthread_calling))
				ret = -EBUSY;
		}
	}
	mutex_unlock(&bpf_testmod_kthread_mutex);
	return ret;
}

__bpf_kfunc_end_defs();

/*
 * The load of the module. Nothing that can fail comes behind this. A module has one set of
 * kfuncs for a program type, so the kfuncs above are in the set of bpf_testmod.c.
 */
static int bpf_testmod_kthread_init(void)
{
	int ret;

	ret = bpf_kthread_end_notifier_register(&bpf_testmod_kthread_nb);
	if (!ret)
		bpf_testmod_kthread_registered = true;
	return ret;
}

/* The unload of the module. No call of the notifier runs when the unregister has returned. */
static void bpf_testmod_kthread_exit(void)
{
	mutex_lock(&bpf_testmod_kthread_mutex);
	if (bpf_testmod_kthread_registered)
		bpf_kthread_end_notifier_unregister(&bpf_testmod_kthread_nb);
	bpf_testmod_kthread_registered = false;
	mutex_unlock(&bpf_testmod_kthread_mutex);
}
