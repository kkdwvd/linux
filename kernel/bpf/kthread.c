// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/cgroup.h>
#include <linux/cpumask.h>
#include <linux/cpuset.h>
#include <linux/filter.h>
#include <linux/kthread.h>
#include <linux/notifier.h>
#include <linux/rcupdate_trace.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>

/*
 * A BPF kthread is a kernel thread whose thread function is one callback of
 * the program that created it, run once. The callback is the body of the
 * thread: it loops, sleeps in bpf_task_park() and returns on its own, and its
 * return ends the thread. The kernel adds nothing in between.
 *
 * The thread is known to the program by its task_struct. bpf_kthread_create()
 * returns it as a referenced pointer, and the control kfuncs take it back, so
 * the program keeps it wherever it keeps task pointers: a kptr in a map value,
 * a graph node, or a register until
 * bpf_task_release(). Nothing else is handed out, and nothing else needs a
 * lifetime of its own.
 *
 * Every thread is on one global list, which is how a control kfunc tells a
 * BPF kthread from any other task it is given, and how the thread's object is
 * found without reading through a task that may have exited. Whoever takes a
 * thread off the list under the lock owns its teardown.
 *
 * A thread does not hold a reference on its program. If it did, a program
 * whose user dropped every file descriptor would live on through its own
 * threads, with nothing left that could stop them. Instead the release of the
 * program's last reference stops the threads it still has, before anything
 * their callback could be using is released, and creation fails once the
 * program has no reference left. A program's threads thus end with its last
 * user, the way a timer or a work item ends with the last user of its map.
 * The one exception is a thread that bpf_kthread_stop() has taken off the
 * lists but that has not exited yet: its stopper holds the program for it.
 *
 * Four of the kfuncs wait for another task. Creation waits for kthreadd,
 * bpf_kthread_stop() for the thread's exit, and bpf_kthread_bind() and
 * bpf_kthread_attach_cgroup() for a running thread's next migrate_enable(),
 * which is what set_cpus_allowed_ptr() waits for on any migration-disabled
 * task. The kernel assumes that a task which has disabled migration enables
 * it again soon, and waits for that while holding locks: cpuset attach under
 * cgroup_mutex, cpus_read_lock() and the threadgroup rwsem, a cpuset.cpus
 * write under cpuset_mutex, CPU offline in balance_hotplug_wait(). kthreadd's
 * fork read-locks the global threadgroup rwsem as well, which a cgroup move
 * holds in the default lock mode; under favordynmods the move holds the moved
 * process's own, but a subtree_control write still takes the global one. A
 * sleepable program is migration-disabled for its whole run and a thread body
 * for its life outside the park, so a wait made while pinned can close a cycle
 * through any of those: a task moved into a cpuset while it creates a thread,
 * a thread blocked in a stop being bound by the thread it waits for, a thread
 * on a CPU going offline taking cpus_read_lock(). Each of the four waits
 * therefore runs with migration enabled and the Tasks Trace read section kept.
 * Nothing the read section protects depends on the CPU: the program, its maps
 * and its context are held as before, per-CPU memory stays valid memory, and
 * neither runner keeps per-CPU state across the program. A program that keeps
 * such state of its own, a stack in arena, is refused these kfuncs as it is
 * refused the park, and the time slice of its may_goto, which is kept per CPU
 * as well, starts over when one of them returns. The caller may return on
 * another CPU, the contract bpf_task_park() already carries, so a per-CPU map
 * value pointer or a CPU id obtained before such a call names the CPU of the
 * lookup. Unlike the park, the waits keep the program's protection, so the
 * verifier has nothing to invalidate across them.
 */

struct bpf_kthread {
	struct list_head node;		/* on bpf_kthreads */
	struct list_head prog_node;	/* on aux->kthreads */
	struct task_struct *task;	/* holds one reference for this object */
	struct bpf_prog_aux *aux;	/* the program whose callback this is */
	struct bpf_kthread *waits_for;	/* the thread this one is stopping, under the lock */
	bool exiting;			/* past its callback, under the lock */
	void *callback_fn;
	u64 arg;
	bool in_body;			/* its callback runs; the thread alone writes and reads it */
};

/*
 * Kernel code that relies on the body of a thread, as a queue relies on the
 * thread that takes work out of it, has to learn when the body is over: nobody
 * does that work from then on, and the task may stay for as long as its
 * program lives. The chain is called in the thread, where its callback has
 * returned. See bpf_kthread_end_notifier_register().
 */
static ATOMIC_NOTIFIER_HEAD(bpf_kthread_end_notifiers);

/*
 * Both lists, and every object on them, are under this lock. It is a raw lock
 * taken with IRQs disabled because bpf_kthread_start() is not sleepable: a
 * timer callback calls it from softirq, and a program may call it with IRQs
 * or preemption disabled.
 */
static LIST_HEAD(bpf_kthreads);
static DEFINE_RAW_SPINLOCK(bpf_kthreads_lock);

/*
 * A NAPI bound to a thread is polled by nobody once the thread's callback has
 * returned, and nobody transmits for the sockets on a TCP xmit queue bound to
 * it, so the thread gives both back to the kernel on its way out. This
 * runs in the thread, not in whoever stops it: a thread whose callback
 * returned on its own may stay unstopped for as long as its program lives.
 *
 * A bind publishes the thread in the NAPI or the queue and then asks
 * bpf_kthread_alive(), and the thread sets ->exiting and then looks for what
 * is bound to it, both under the lock. So a bind that was told the thread is
 * alive has published something the walk finds, and any later bind is told
 * otherwise and undoes itself.
 */
static void bpf_kthread_release_work(struct bpf_kthread *kthread)
{
	unsigned long irqflags;

	raw_spin_lock_irqsave(&bpf_kthreads_lock, irqflags);
	kthread->exiting = true;
	raw_spin_unlock_irqrestore(&bpf_kthreads_lock, irqflags);

	napi_bpf_release_task(current);
	tcp_bpf_tx_release_task(current);
}

static int bpf_kthread_fn(void *data)
{
	struct bpf_kthread *kthread = data;
	bpf_callback_t callback_fn = kthread->callback_fn;
	unsigned int pflags;
	int ret;

	/*
	 * Stopped before it was started: the callback does not run. A NAPI
	 * can have been bound to the thread all the same.
	 */
	if (kthread_should_stop()) {
		bpf_kthread_release_work(kthread);
		return -EINTR;
	}

	/*
	 * The callback runs as the body of a sleepable program does, with
	 * migration disabled under a Tasks Trace RCU read section, except
	 * while it sleeps in bpf_task_park(), which drops both for the sleep
	 * and takes them again before it returns, and while it waits in one
	 * of the kfuncs the comment at the top names, which drop migration
	 * disable alone. That is
	 * safe here for the reason it is safe in a syscall program: this
	 * function keeps nothing across the callback, and the program, with
	 * its maps and code, is held until the thread has exited, since the
	 * release of its last reference stops the thread first. The verifier
	 * checks the callback as a sleepable callback in which the park is
	 * allowed.
	 */
	/*
	 * A task work queued for this thread with TWA_SIGNAL sets
	 * TIF_NOTIFY_SIGNAL, which a kernel thread never gets to clear, since
	 * the work runs on the return to user mode or at exit. Left alone it
	 * would end every sleep of the body at once from then on.
	 */
	pflags = no_notify_signal_save();
	rcu_read_lock_trace();
	migrate_disable();
	/* The body is an invocation of its own, and no caller of it sets its time slice. */
	bpf_timed_may_goto_rearm(kthread->aux);
	kthread->in_body = true;
	ret = callback_fn(kthread->arg, 0, 0, 0, 0);
	kthread->in_body = false;
	/* The body is over, however it ended. Tell whoever relied on it. */
	atomic_notifier_call_chain(&bpf_kthread_end_notifiers, 0, current);
	migrate_enable();
	rcu_read_unlock_trace();
	no_notify_signal_restore(pflags);
	bpf_kthread_release_work(kthread);
	return ret;
}

/*
 * The end of a wait that a kfunc made with migration enabled: pin the caller
 * again and start the time slice of its may_goto over, on the CPU it is on by
 * now. A kfunc that does this is a kfunc that may migrate for the verifier.
 */
static void bpf_kthread_wait_end(struct bpf_prog_aux *aux)
{
	migrate_disable();
	bpf_timed_may_goto_rearm(aux);
}

/* The BPF kthread whose task is @task, if any. Call with bpf_kthreads_lock held. */
static struct bpf_kthread *bpf_kthread_find(struct task_struct *task)
{
	struct bpf_kthread *kthread;

	lockdep_assert_held(&bpf_kthreads_lock);
	list_for_each_entry(kthread, &bpf_kthreads, node)
		if (kthread->task == task)
			return kthread;
	return NULL;
}

/**
 * bpf_kthread_alive - Whether a task is a BPF kthread that can still poll
 * @task: any task
 *
 * For kernel code that hands a BPF kthread work only the thread's callback can
 * do, and that the thread gives back when the callback is over, see
 * bpf_kthread_release_work().
 *
 * Return: true if @task is a BPF kthread whose callback has not returned and
 * that is not being stopped.
 */
bool bpf_kthread_alive(struct task_struct *task)
{
	struct bpf_kthread *kthread;
	unsigned long irqflags;
	bool alive;

	raw_spin_lock_irqsave(&bpf_kthreads_lock, irqflags);
	kthread = bpf_kthread_find(task);
	alive = kthread && !kthread->exiting;
	raw_spin_unlock_irqrestore(&bpf_kthreads_lock, irqflags);
	return alive;
}

/* Take a thread off both lists. Call with bpf_kthreads_lock held. */
static void bpf_kthread_unlink(struct bpf_kthread *kthread)
{
	lockdep_assert_held(&bpf_kthreads_lock);
	list_del(&kthread->node);
	list_del(&kthread->prog_node);
}

/*
 * The object of the calling thread, if it is a BPF kthread that has not begun
 * to exit. An exiting thread still runs its task work, which may be a program's
 * callback, and its object is freed as soon as whoever stops it has seen it
 * exit, which is before that. Nothing waits for such a thread any more, so it
 * needs no record of what it waits for.
 */
static struct bpf_kthread *bpf_kthread_self(void)
{
	if (kthread_func(current) != bpf_kthread_fn || (current->flags & PF_EXITING))
		return NULL;
	return kthread_data(current);
}

/**
 * bpf_kthread_in_body - Whether the caller is the body of a BPF kthread
 *
 * For kernel code that a program calls and that relies on its caller to call
 * again, as a queue relies on the thread that takes work out of it. Such code
 * learns from the notifier of bpf_kthread_end_notifier_register() when the
 * body is over.
 *
 * Return: true in the task context of a BPF kthread whose callback runs. False
 * in an interrupt on top of it, before the callback is called, and once it has
 * returned. It is false in the notifier too, so nothing comes to rely on a body
 * that is over.
 */
bool bpf_kthread_in_body(void)
{
	struct bpf_kthread *kthread = bpf_kthread_self();

	return kthread && kthread->in_body && in_task();
}
EXPORT_SYMBOL_GPL(bpf_kthread_in_body);

/**
 * bpf_kthread_end_notifier_register - Learn when the body of a BPF kthread ends
 * @nb: the notifier
 *
 * The notifier is called in every BPF kthread whose callback has returned: on
 * its own, after a stop, or unwound by an exception or a cancellation. The body
 * is over then, and the task may stay long after that, until bpf_kthread_stop()
 * collects it, so the exit of the task is the wrong moment for whoever waits
 * for the body's work. The data of the call is the task of the thread, which is
 * current. A thread that was stopped before it was started has no body, and no
 * call is made for it.
 *
 * The notifier runs in the task context of the thread, with migration disabled,
 * in a read section of RCU and in the Tasks Trace read section of the body. It
 * does not sleep. It may take spinlocks, queue work and wake tasks. It may run
 * in several threads at once. It does not unregister itself, because
 * bpf_kthread_end_notifier_unregister() waits for it. It returns NOTIFY_DONE:
 * a notifier that stops the chain hides the end of the body from the notifiers
 * behind it. The task is safe to use until the notifier returns. Whoever needs
 * it for longer takes a reference.
 *
 * A module unregisters the notifier before its code goes, see
 * bpf_kthread_end_notifier_unregister().
 *
 * Return: 0, or -EEXIST if @nb is registered already.
 */
int bpf_kthread_end_notifier_register(struct notifier_block *nb)
{
	return atomic_notifier_chain_register(&bpf_kthread_end_notifiers, nb);
}
EXPORT_SYMBOL_GPL(bpf_kthread_end_notifier_register);

/**
 * bpf_kthread_end_notifier_unregister - Stop learning when bodies end
 * @nb: the notifier
 *
 * Takes @nb off the chain, and waits for a grace period of RCU. Every call of
 * the notifier is in a read section of RCU. So when this returns, no call of
 * @nb is running in any thread, and none starts. A module calls it in its exit
 * function, and its code may go behind it.
 *
 * The call does not wait for the bodies. A thread whose body runs on ends
 * later without a call of @nb, so the caller undoes by itself what relied on
 * such a thread.
 *
 * Process context, and the call sleeps. Not from the notifier.
 *
 * Return: 0, or -ENOENT if @nb is not registered.
 */
int bpf_kthread_end_notifier_unregister(struct notifier_block *nb)
{
	return atomic_notifier_chain_unregister(&bpf_kthread_end_notifiers, nb);
}
EXPORT_SYMBOL_GPL(bpf_kthread_end_notifier_unregister);

/*
 * Whether a stop of @kthread would wait, through the chain of threads each of
 * them is stopping, for the calling thread. Call with bpf_kthreads_lock held.
 * Every object on the chain is alive: a thread clears waits_for under the lock
 * before it frees the object it points to.
 */
static bool bpf_kthread_waits_for_current(struct bpf_kthread *kthread)
{
	lockdep_assert_held(&bpf_kthreads_lock);
	for (; kthread; kthread = kthread->waits_for)
		if (kthread->task == current)
			return true;
	return false;
}

/*
 * Stop a thread that has been taken off the lists and free its object. Waits
 * for the thread to exit, and returns what its callback returned, or -EINTR if
 * the callback never ran. Returns at once for a thread that has exited.
 */
static int bpf_kthread_stop_and_free(struct bpf_kthread *kthread)
{
	int ret;

	ret = kthread_stop_put(kthread->task);
	kfree(kthread);
	return ret;
}

/*
 * Stop every thread of @aux. Called when the program's last reference goes,
 * before its code, maps and BTF are released, and before the Tasks Trace RCU
 * grace period that release waits for, which a thread still inside its
 * callback would hold up. May block.
 */
void bpf_prog_free_kthreads(struct bpf_prog_aux *aux)
{
	struct bpf_kthread *kthread, *tmp;
	unsigned long irqflags;
	LIST_HEAD(kthreads);

	/*
	 * Nothing joins a program's list once its last reference is gone, so
	 * an empty list stays empty. The release path takes the lock only for
	 * a program with threads, from a work item, never from the direct
	 * path it may take in softirq context for a program without.
	 */
	if (list_empty(&aux->kthreads))
		return;

	raw_spin_lock_irqsave(&bpf_kthreads_lock, irqflags);
	list_for_each_entry_safe(kthread, tmp, &aux->kthreads, prog_node) {
		list_del(&kthread->node);
		list_move_tail(&kthread->prog_node, &kthreads);
	}
	raw_spin_unlock_irqrestore(&bpf_kthreads_lock, irqflags);

	list_for_each_entry_safe(kthread, tmp, &kthreads, prog_node)
		bpf_kthread_stop_and_free(kthread);
}

__bpf_kfunc_start_defs();

/**
 * bpf_kthread_create - Create a kernel thread that runs a BPF callback
 * @callback_fn: the thread's body, run once; its return ends the thread
 * @arg: passed to @callback_fn as its only argument
 * @flags: must be 0
 * @aux: the calling program, set by the verifier
 *
 * Creates a kernel thread named bpfk/<program id>:<index> without starting it,
 * the index counting the program's creations so that its threads are told
 * apart in ps, top and traces; the prefix is short so that both numbers fit
 * the comm that tracepoints and perf report as long as they have nine digits
 * between them, where /proc shows the full name in any case. bpf_kthread_start()
 * runs @callback_fn on it with @arg. The thread ends when the callback returns,
 * when bpf_kthread_stop() stops it, or with the last reference on the program
 * that created it. A thread whose callback has returned keeps its return value
 * until bpf_kthread_stop() collects it.
 *
 * The creation waits for kthreadd with migration enabled, so the caller may
 * return on another CPU.
 *
 * Return: the thread's task with a reference the program must release, or NULL
 * if @flags is not 0, the thread could not be created, or the program is being
 * freed.
 */
__bpf_kfunc struct task_struct *bpf_kthread_create(int (callback_fn)(u64 arg), u64 arg,
						   u64 flags, struct bpf_prog_aux *aux)
{
	struct bpf_kthread *kthread;
	unsigned long irqflags;
	struct task_struct *task;
	struct bpf_prog *prog;

	if (flags)
		return NULL;

	kthread = kzalloc_obj(*kthread, GFP_KERNEL_ACCOUNT);
	if (!kthread)
		return NULL;
	kthread->aux = aux;
	kthread->callback_fn = callback_fn;
	kthread->arg = arg;

	/*
	 * The creation waits for kthreadd, and kthreadd's fork takes the
	 * threadgroup rwsem that a cgroup move of this task holds while it
	 * waits for this task to enable migration: see the comment at the top.
	 */
	migrate_enable();
	task = kthread_create(bpf_kthread_fn, kthread, "bpfk/%u:%u", aux->id,
			      atomic_fetch_inc(&aux->kthread_seq));
	if (IS_ERR(task)) {
		bpf_kthread_wait_end(aux);
		kfree(kthread);
		return NULL;
	}
	kthread->task = get_task_struct(task);
	/*
	 * The program's reference is the kind bpf_task_acquire() takes and
	 * bpf_task_release() drops; the object's own, above, is the kind
	 * kthread_stop_put() drops. Take it before the thread is published:
	 * from then on any program may stop it, and a stopped thread's exit
	 * drops the last reference the task had of its own.
	 */
	refcount_inc(&task->rcu_users);

	/*
	 * Run the thread up to its park. The generic kthread prologue, which
	 * runs first, resets the affinity to the default for the thread's
	 * node, so that an affinity set from now on sticks.
	 */
	kthread_park(task);
	bpf_kthread_wait_end(aux);

	/*
	 * Publish the thread while the program has a reference left to take.
	 * Once it has none, the release of its last reference is pending or
	 * under way, and a thread published after that release looked would
	 * survive the program. The reference taken here is dropped again at
	 * once: the release cannot start before it is, and the thread is on
	 * the lists by then.
	 */
	raw_spin_lock_irqsave(&bpf_kthreads_lock, irqflags);
	prog = bpf_prog_inc_not_zero(aux->prog);
	if (IS_ERR(prog)) {
		raw_spin_unlock_irqrestore(&bpf_kthreads_lock, irqflags);
		migrate_enable();
		bpf_kthread_stop_and_free(kthread);
		bpf_kthread_wait_end(aux);
		put_task_struct_rcu_user(task);
		return NULL;
	}
	list_add_tail(&kthread->node, &bpf_kthreads);
	list_add_tail(&kthread->prog_node, &aux->kthreads);
	raw_spin_unlock_irqrestore(&bpf_kthreads_lock, irqflags);
	bpf_prog_put(prog);
	return task;
}

/**
 * bpf_kthread_start - Run the callback of a BPF kthread
 * @task: a thread created by bpf_kthread_create()
 * @flags: must be 0
 *
 * Starts the thread, which then runs its callback. Does nothing for a thread
 * that has been started already.
 *
 * Return: 0 on success, -EINVAL if @flags is not 0, -ESRCH if @task is not a
 * BPF kthread or has been stopped.
 */
__bpf_kfunc int bpf_kthread_start(struct task_struct *task, u64 flags)
{
	unsigned long irqflags;
	bool found;

	if (flags)
		return -EINVAL;

	raw_spin_lock_irqsave(&bpf_kthreads_lock, irqflags);
	found = !!bpf_kthread_find(task);
	raw_spin_unlock_irqrestore(&bpf_kthreads_lock, irqflags);
	if (!found)
		return -ESRCH;

	kthread_unpark(task);
	return 0;
}

/**
 * bpf_kthread_bind - Restrict a BPF kthread to one CPU
 * @task: a thread created by bpf_kthread_create()
 * @cpu: the CPU the thread is to run on
 * @flags: must be 0
 * @aux: the calling program, set by the verifier
 *
 * Sets the thread's affinity to @cpu. A thread that has not been started wakes
 * on @cpu; one that has moves there at its next park or return, since its
 * callback runs with migration disabled, and the call waits for that with
 * migration enabled, so the caller may return on another CPU and a thread may
 * bind itself.
 *
 * Unlike kthread_bind(), this leaves the affinity changeable from user space
 * and subject to cpusets, as sched_setaffinity() does for any task. @cpu has
 * to be one the cpuset of the thread's cgroup allows, which for a thread in
 * the root cgroup leaves out the CPUs of cpuset partitions, isolated ones
 * included; move the thread into the cgroup first to bind it to one of its
 * CPUs. A SCHED_DEADLINE thread under admission control cannot be bound to
 * one CPU.
 *
 * The binding is lost when @cpu goes offline or when the cpuset of the
 * thread's cgroup changes its CPUs: the thread is moved, or placed elsewhere
 * at its next wakeup, and its affinity reset to the cpuset's CPUs, as a user
 * task's is after an offline. It is also lost when the housekeeping CPUs
 * change, which resets the affinity of every kernel thread that is not bound
 * for good. A program that needs the binding re-applies it.
 *
 * Return: 0 on success, -EINVAL if @flags is not 0, or @cpu is not a possible
 * CPU, is offline or is outside the thread's cpuset, -EBUSY if the thread is a
 * SCHED_DEADLINE task under admission control, -ENOMEM, -ESRCH if @task is
 * not a BPF kthread or has been stopped.
 */
__bpf_kfunc int bpf_kthread_bind(struct task_struct *task, u32 cpu, u64 flags,
				 struct bpf_prog_aux *aux)
{
	cpumask_var_t allowed;
	unsigned long irqflags;
	bool found;
	int ret;

	if (flags)
		return -EINVAL;
	if (cpu >= nr_cpu_ids || !cpu_possible(cpu))
		return -EINVAL;

	raw_spin_lock_irqsave(&bpf_kthreads_lock, irqflags);
	found = !!bpf_kthread_find(task);
	raw_spin_unlock_irqrestore(&bpf_kthreads_lock, irqflags);
	if (!found)
		return -ESRCH;

	if (!alloc_cpumask_var(&allowed, GFP_KERNEL))
		return -ENOMEM;

	/*
	 * set_cpus_allowed_ptr() is the kernel's own interface and takes any
	 * online CPU for a kernel thread. The CPU here is the program's choice,
	 * so check it the way __sched_setaffinity() checks a user's: against
	 * the thread's cpuset, before and after, since a cpuset update between
	 * the two would have its mask overwritten, and against the admission
	 * control of a deadline task.
	 */
	cpuset_cpus_allowed(task, allowed);
	if (!cpumask_test_cpu(cpu, allowed)) {
		ret = -EINVAL;
		goto out;
	}
	ret = dl_task_check_affinity(task, cpumask_of(cpu));
	if (ret)
		goto out;

	/* A running thread moves at its next park: see the comment at the top. */
	migrate_enable();
	ret = set_cpus_allowed_ptr(task, cpumask_of(cpu));
	if (!ret) {
		cpuset_cpus_allowed(task, allowed);
		if (!cpumask_test_cpu(cpu, allowed)) {
			set_cpus_allowed_ptr(task, allowed);
			ret = -EINVAL;
		}
	}
	bpf_kthread_wait_end(aux);
out:
	free_cpumask_var(allowed);
	return ret;
}

#ifdef CONFIG_CGROUPS
/**
 * bpf_kthread_attach_cgroup - Move a BPF kthread into a cgroup
 * @task: a thread created by bpf_kthread_create()
 * @cgrp: the cgroup to move it into
 * @flags: must be 0
 * @aux: the calling program, set by the verifier
 *
 * Moves the thread into @cgrp, started or not, so that its CPU time and the
 * pressure it causes are accounted to @cgrp and its affinity follows @cgrp's
 * cpuset. Until then it runs in the root cgroup, as a kernel thread does.
 * Kernel memory the thread allocates is still not charged to @cgrp, since
 * the allocations of a kernel thread are charged to no memory cgroup. The
 * thread is a member of @cgrp like any process: @cgrp cannot be removed until
 * the thread leaves or exits, and @cgrp has to be able to host processes, so
 * on cgroup v2 it may not have controllers enabled in its children. Like any
 * kernel thread it is not frozen with @cgrp, which then never reports frozen.
 * A cpuset applies its CPUs to the thread as it joins, so bind the
 * thread with bpf_kthread_bind() afterwards, not before. A running thread
 * joins a cpuset at its next park, and the move waits for that with
 * migration enabled, holding cgroup_mutex meanwhile, so the caller may return
 * on another CPU and a thread may move itself. A thread whose callback has
 * returned but that has not been stopped is left where it is and the call
 * reports success, as cgroup.procs does for an exiting task.
 *
 * Return: 0 on success, -EINVAL if @flags is not 0, -ESRCH if @task is not a
 * BPF kthread or has been stopped, -ENODEV if @cgrp is being removed, -EBUSY
 * or -EOPNOTSUPP if @cgrp cannot host processes, or an error of the move.
 */
__bpf_kfunc int bpf_kthread_attach_cgroup(struct task_struct *task, struct cgroup *cgrp,
					  u64 flags, struct bpf_prog_aux *aux)
{
	unsigned long irqflags;
	bool found;
	int ret;

	if (flags)
		return -EINVAL;

	raw_spin_lock_irqsave(&bpf_kthreads_lock, irqflags);
	found = !!bpf_kthread_find(task);
	raw_spin_unlock_irqrestore(&bpf_kthreads_lock, irqflags);
	if (!found)
		return -ESRCH;

	/* A running thread joins at its next park: see the comment at the top. */
	migrate_enable();
	ret = cgroup_attach_kthread(cgrp, task);
	bpf_kthread_wait_end(aux);
	return ret;
}
#endif

/**
 * bpf_kthread_stop - Stop a BPF kthread and wait for it to exit
 * @task: a thread created by bpf_kthread_create()
 * @flags: must be 0
 * @aux: the calling program, set by the verifier
 *
 * Makes bpf_kthread_should_stop() return true in the thread, ends the sleep it
 * is in, and waits for its callback to return. A thread that has not been
 * started exits without running its callback. The thread is gone afterwards;
 * the reference the program holds on @task stays its own to release.
 *
 * The wait ends when the callback returns, which the callback decides by
 * polling bpf_kthread_should_stop(); the kernel cannot end it sooner. It is
 * made with migration enabled, so the caller may return on another CPU, but
 * under the Tasks Trace read section, which every Tasks Trace grace period
 * then waits for, so a thread should stop threads that return promptly, as
 * one that sleeps in bpf_task_park() does. Two threads stopping each other, or
 * a longer ring of them, would wait forever; the stop that would close such a
 * ring is refused instead.
 *
 * Return: what the thread's callback returned, or -EINTR if it never ran.
 * -EINVAL if @flags is not 0, -EDEADLK if @task is the calling thread or is,
 * through the threads it is itself stopping, waiting for the calling thread,
 * -ESRCH if @task is not a BPF kthread, has been stopped already, or is being
 * stopped by the release of its program.
 */
__bpf_kfunc int bpf_kthread_stop(struct task_struct *task, u64 flags, struct bpf_prog_aux *aux)
{
	struct bpf_kthread *kthread, *self;
	unsigned long irqflags;
	struct bpf_prog *prog;
	int ret;

	if (flags)
		return -EINVAL;
	if (task == current)
		return -EDEADLK;

	raw_spin_lock_irqsave(&bpf_kthreads_lock, irqflags);
	kthread = bpf_kthread_find(task);
	if (!kthread) {
		raw_spin_unlock_irqrestore(&bpf_kthreads_lock, irqflags);
		return -ESRCH;
	}
	if (bpf_kthread_waits_for_current(kthread)) {
		raw_spin_unlock_irqrestore(&bpf_kthreads_lock, irqflags);
		return -EDEADLK;
	}
	/*
	 * Hold the program while the thread is off the lists and not yet
	 * gone. The release of the program's last reference stops only the
	 * threads it finds on its list, and this one may be asleep in
	 * bpf_task_park(), outside the read section that otherwise keeps the
	 * program for it, so without the reference it could wake into a freed
	 * program. A program with no reference left is being released, and
	 * that release is stopping the thread.
	 */
	prog = bpf_prog_inc_not_zero(kthread->aux->prog);
	if (IS_ERR(prog)) {
		raw_spin_unlock_irqrestore(&bpf_kthreads_lock, irqflags);
		return -ESRCH;
	}
	bpf_kthread_unlink(kthread);
	self = bpf_kthread_self();
	if (self)
		self->waits_for = kthread;
	raw_spin_unlock_irqrestore(&bpf_kthreads_lock, irqflags);

	/* The wait for the exit: see the comment at the top. */
	migrate_enable();
	ret = kthread_stop_put(kthread->task);
	bpf_kthread_wait_end(aux);

	if (self) {
		raw_spin_lock_irqsave(&bpf_kthreads_lock, irqflags);
		self->waits_for = NULL;
		raw_spin_unlock_irqrestore(&bpf_kthreads_lock, irqflags);
	}
	kfree(kthread);
	bpf_prog_put(prog);
	return ret;
}

/**
 * bpf_kthread_should_stop - Whether the calling BPF kthread was asked to stop
 *
 * The callback of a BPF kthread checks this in its loop and returns when it is
 * set, as a kernel thread function does; bpf_kthread_stop() waits for that.
 *
 * Return: true in a kernel thread that was asked to stop, by bpf_kthread_stop()
 * or by the release of its program, false otherwise, including for every
 * thread of a user process.
 */
__bpf_kfunc bool bpf_kthread_should_stop(void)
{
	return (current->flags & PF_KTHREAD) && kthread_should_stop();
}

__bpf_kfunc_end_defs();

BTF_KFUNCS_START(bpf_kthread_kfunc_ids)
BTF_ID_FLAGS(func, bpf_kthread_create, KF_ACQUIRE | KF_RET_NULL | KF_SLEEPABLE | KF_IMPLICIT_ARGS)
BTF_ID_FLAGS(func, bpf_kthread_start, KF_RCU)
BTF_ID_FLAGS(func, bpf_kthread_bind, KF_SLEEPABLE | KF_IMPLICIT_ARGS)
#ifdef CONFIG_CGROUPS
BTF_ID_FLAGS(func, bpf_kthread_attach_cgroup, KF_SLEEPABLE | KF_IMPLICIT_ARGS)
#endif
BTF_ID_FLAGS(func, bpf_kthread_stop, KF_SLEEPABLE | KF_IMPLICIT_ARGS)
BTF_ID_FLAGS(func, bpf_kthread_should_stop)
BTF_KFUNCS_END(bpf_kthread_kfunc_ids)

static const struct btf_kfunc_id_set bpf_kthread_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &bpf_kthread_kfunc_ids,
};

/*
 * Whether @kfunc_id, an id of vmlinux BTF, is one of the kfuncs above. The
 * verifier asks: all of them take CAP_SYS_ADMIN, see check_kfunc_call().
 */
bool bpf_is_kthread_kfunc(u32 kfunc_id)
{
	return btf_id_set8_contains(&bpf_kthread_kfunc_ids, kfunc_id);
}

static int __init bpf_kthread_kfunc_init(void)
{
	return register_btf_kfunc_id_set(BPF_PROG_TYPE_SYSCALL, &bpf_kthread_kfunc_set);
}
late_initcall(bpf_kthread_kfunc_init);
