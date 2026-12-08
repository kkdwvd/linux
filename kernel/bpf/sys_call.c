// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

/*
 * System calls made by a syscall program, for a thread of the process that
 * runs it.
 *
 * A syscall program runs in the task that runs it with BPF_PROG_RUN, and can
 * already make two system calls as that task, bpf() and close(), through
 * helpers. bpf_sys_call() makes any call of a list, for that task or for
 * another thread of its process. It is the kernel's half of exception-less
 * system calls: a thread of the process stays in a program, takes the calls
 * that the other threads post to memory they share with the program, and
 * makes them, with no mode switch on either side.
 *
 * A call made for a task is made as that task would make it, or not at all.
 * The thread that makes it is a thread of the task's process, so it has the
 * task's address space: user pointers in the arguments mean what they mean
 * to the task. Its file table, its root, working directory and umask, and
 * its namespaces are those of the task, or the call is refused: threads share
 * them unless one of them unshared or entered a namespace, and a call that
 * would resolve a descriptor, a path or a socket's namespace in the wrong
 * place is not made. Its credentials are the task's: the call runs with the
 * thread's own when they are the task's, which is what a process whose
 * threads never changed their credentials apart has, and otherwise with the
 * task's objective credentials in their place, never the temporary ones that
 * the task may have overridden its own with inside a call of its own.
 *
 * Nothing borrows anything: a kernel thread has none of the process's
 * identity, so it cannot make a call for a task at all. Making a call for a
 * task from a kernel thread would mean borrowing the address space, files,
 * fs, namespaces, credentials and limits one by one, and any that is missed
 * is a hole.
 *
 * The call goes through the system call table, without what the entry of a
 * trap does around it. Two of those things are policy, and a call is not made
 * where either applies: a seccomp filter, of the calling thread or of the
 * task, whose actions act on the thread that trapped; and syscall auditing,
 * which records calls at the entry. What is skipped otherwise is
 * observation: ptrace's system call stops and the system call tracepoints
 * do not see the call. Signals are not delivered in a call; a call that a
 * signal interrupts returns the kernel's -ERESTART* code to the program,
 * which must not hand it to user space, see bpf_sys_call().
 *
 * Which calls: those that act on the process, its descriptors, files,
 * sockets and memory, for any of its threads; a few that act on the calling
 * thread itself, its futex waits, its CPU and its sleep, for the calling
 * thread only; none that end, clone or replace the thread, return to user
 * mode in its place, or change its signals, credentials, namespaces or
 * filters. x86-64 only.
 */
#include <linux/audit.h>
#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/cred.h>
#include <linux/filter.h>
#include <linux/nospec.h>
#include <linux/rcupdate_trace.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/seccomp.h>
#include <linux/task_work.h>
#include <asm/syscall.h>
#include <asm/unistd.h>

/* Calls for any thread of the process. */
static const u16 bpf_sys_call_process[] __initconst = {
	__NR_read, __NR_write, __NR_pread64, __NR_pwrite64, __NR_readv, __NR_writev,
	__NR_preadv, __NR_pwritev, __NR_preadv2, __NR_pwritev2,
	__NR_sendfile, __NR_splice, __NR_tee, __NR_copy_file_range,
	__NR_lseek, __NR_close, __NR_dup, __NR_dup2, __NR_dup3, __NR_fcntl, __NR_flock,
	__NR_fsync, __NR_fdatasync, __NR_sync_file_range, __NR_truncate, __NR_ftruncate,
	__NR_fallocate, __NR_fadvise64,
	__NR_open, __NR_openat, __NR_openat2, __NR_creat, __NR_stat, __NR_fstat, __NR_lstat,
	__NR_newfstatat, __NR_statx, __NR_statfs, __NR_fstatfs, __NR_access, __NR_faccessat,
	__NR_faccessat2, __NR_getdents64, __NR_getcwd, __NR_mkdir, __NR_mkdirat, __NR_rmdir,
	__NR_unlink, __NR_unlinkat, __NR_rename, __NR_renameat, __NR_renameat2, __NR_link,
	__NR_linkat, __NR_symlink, __NR_symlinkat, __NR_readlink, __NR_readlinkat,
	__NR_chmod, __NR_fchmod, __NR_fchmodat, __NR_chown, __NR_fchown, __NR_lchown,
	__NR_fchownat, __NR_utimensat, __NR_memfd_create,
	__NR_socket, __NR_socketpair, __NR_bind, __NR_listen, __NR_accept, __NR_accept4,
	__NR_connect, __NR_shutdown, __NR_sendto, __NR_recvfrom, __NR_sendmsg, __NR_recvmsg,
	__NR_sendmmsg, __NR_recvmmsg, __NR_setsockopt, __NR_getsockopt, __NR_getsockname,
	__NR_getpeername,
	__NR_pipe, __NR_pipe2, __NR_eventfd, __NR_eventfd2, __NR_epoll_create,
	__NR_epoll_create1, __NR_epoll_ctl, __NR_epoll_wait, __NR_poll, __NR_select,
	__NR_mmap, __NR_munmap, __NR_mprotect, __NR_madvise, __NR_mremap, __NR_msync,
	__NR_mincore, __NR_mlock, __NR_munlock, __NR_brk,
	__NR_getpid, __NR_getppid, __NR_getuid, __NR_geteuid, __NR_getgid, __NR_getegid,
	__NR_getrandom, __NR_uname, __NR_sysinfo, __NR_clock_gettime, __NR_clock_getres,
	__NR_gettimeofday, __NR_time,
};

/*
 * Calls for the calling thread only: made for another one, they would wait,
 * sleep, move or answer for the wrong thread, or record its id as an owner.
 */
static const u16 bpf_sys_call_self[] __initconst = {
	__NR_futex, __NR_gettid, __NR_getcpu, __NR_getrusage, __NR_sched_yield,
	__NR_sched_setaffinity, __NR_sched_getaffinity, __NR_nanosleep, __NR_clock_nanosleep,
};

static DECLARE_BITMAP(bpf_sys_call_for_process, NR_syscalls) __ro_after_init;
static DECLARE_BITMAP(bpf_sys_call_for_self, NR_syscalls) __ro_after_init;

/*
 * Whether @task has what a call made by the current thread would use in its
 * place: the file table, the fs and the namespaces, and no filter or audit
 * that the call would pass by. The pointers are compared, not followed: each
 * changes only by its own thread, and a call that raced with such a change
 * was made before it.
 */
/* struct seccomp has no mode without CONFIG_SECCOMP, and no task a filter */
static bool bpf_sys_call_seccomp(struct task_struct *task)
{
#ifdef CONFIG_SECCOMP
	return READ_ONCE(task->seccomp.mode);
#else
	return false;
#endif
}

static int bpf_sys_call_check(struct task_struct *task)
{
	if (task != current) {
		if (!same_thread_group(task, current))
			return -EPERM;
		if (READ_ONCE(task->flags) & PF_EXITING)
			return -ESRCH;
		if (READ_ONCE(task->files) != current->files ||
		    READ_ONCE(task->fs) != current->fs ||
		    READ_ONCE(task->nsproxy) != current->nsproxy)
			return -EPERM;
	}
	if (bpf_sys_call_seccomp(current) || bpf_sys_call_seccomp(task))
		return -EPERM;
	if (!audit_dummy_context())
		return -EPERM;
	return 0;
}

/*
 * The work that the return to user mode would run for the calling thread:
 * the release of a file whose last reference a call dropped, above all,
 * which would otherwise wait until the thread leaves the program. io threads run theirs
 * the same way, see io_run_task_work().
 */
static void bpf_sys_call_task_work(void)
{
	if (test_thread_flag(TIF_NOTIFY_SIGNAL))
		clear_notify_signal();
	if (task_work_pending(current)) {
		__set_current_state(TASK_RUNNING);
		task_work_run();
	}
}

__bpf_kfunc_start_defs();

/**
 * bpf_sys_call - Make a system call for a thread of the caller's process
 * @task: the thread the call is made for, the calling thread or another one
 *	  of its process
 * @nr: the system call's number
 * @args: its six arguments
 * @args__sz: the size of @args, 48
 * @aux: the calling program, set by the verifier
 *
 * Makes system call @nr in the calling thread, a thread of a user process
 * running a syscall program, as @task would make it: see the comment at the
 * top for what is the task's and what is refused. Pointers in @args are user
 * addresses of the process.
 *
 * For the verifier the call is a park, see bpf_task_park(): the program
 * leaves its Tasks Trace RCU read section and may migrate for the time of the
 * call, which may sleep for as long as the system call does, and the time
 * slice of its loops starts over when it returns.
 *
 * Signals are delivered on the return to user mode, which the call does not
 * make. A call that a signal interrupted returns -ERESTARTSYS,
 * -ERESTARTNOINTR, -ERESTARTNOHAND or -ERESTART_RESTARTBLOCK, as the system
 * call gave it: it did nothing, and the program makes it again once the
 * thread has been to user mode, or completes it with -EINTR. The program does
 * not hand those codes to user space. A call is not begun while a signal is
 * pending: that returns -ERESTARTNOINTR. Work queued for the thread's return
 * to user mode, the release of a file whose last reference a call dropped
 * among it, is run before and after the call.
 *
 * Return: what the system call returned, or -EINVAL if @args__sz is not 48,
 * -ENOSYS if @nr is not a call that may be made for @task, -EPERM if the
 * calling thread is not a thread of a user process, @task is not of its
 * process or does not have its files, fs or namespaces, or a seccomp filter
 * or syscall auditing applies, -ESRCH if @task is exiting, and
 * -ERESTARTNOINTR if a signal is pending.
 */
__bpf_kfunc long bpf_sys_call(struct task_struct *task, u32 nr, const u64 *args, u32 args__sz,
			      struct bpf_prog_aux *aux)
{
	const struct cred *cred = NULL, *old;
	struct pt_regs regs = {};
	long ret;

	if (args__sz != 6 * sizeof(u64))
		return -EINVAL;
	if (!current->mm || (current->flags & (PF_KTHREAD | PF_USER_WORKER)))
		return -EPERM;
	if (nr >= NR_syscalls)
		return -ENOSYS;
	nr = array_index_nospec(nr, NR_syscalls);
	if (!test_bit(nr, bpf_sys_call_for_process) &&
	    !(task == current && test_bit(nr, bpf_sys_call_for_self)))
		return -ENOSYS;
	ret = bpf_sys_call_check(task);
	if (ret)
		return ret;

	regs.orig_ax = nr;
	regs.di = args[0];
	regs.si = args[1];
	regs.dx = args[2];
	regs.r10 = args[3];
	regs.r8 = args[4];
	regs.r9 = args[5];

	/* What bpf_task_park() does for its sleep, and for the same reasons. */
	migrate_enable();
	rcu_read_unlock_trace();

	bpf_sys_call_task_work();
	if (signal_pending(current)) {
		ret = -ERESTARTNOINTR;
		goto out;
	}
	/*
	 * The task's objective credentials: its subjective ones may be an
	 * override that a call of its own made for itself for a while.
	 */
	if (task != current && rcu_access_pointer(task->real_cred) != current_cred())
		cred = get_task_cred(task);
	if (cred)
		old = override_creds(cred);
	ret = sys_call_table[nr](&regs);
	if (cred) {
		revert_creds(old);
		put_cred(cred);
	}
	bpf_sys_call_task_work();
out:
	rcu_read_lock_trace();
	migrate_disable();
	bpf_timed_may_goto_rearm(aux);
	return ret;
}

__bpf_kfunc_end_defs();

BTF_KFUNCS_START(bpf_sys_call_kfunc_ids)
BTF_ID_FLAGS(func, bpf_sys_call, KF_SLEEPABLE | KF_IMPLICIT_ARGS)
BTF_KFUNCS_END(bpf_sys_call_kfunc_ids)

static const struct btf_kfunc_id_set bpf_sys_call_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &bpf_sys_call_kfunc_ids,
};

static int __init bpf_sys_call_init(void)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(bpf_sys_call_process); i++)
		__set_bit(bpf_sys_call_process[i], bpf_sys_call_for_process);
	for (i = 0; i < ARRAY_SIZE(bpf_sys_call_self); i++)
		__set_bit(bpf_sys_call_self[i], bpf_sys_call_for_self);
	return register_btf_kfunc_id_set(BPF_PROG_TYPE_SYSCALL, &bpf_sys_call_kfunc_set);
}
late_initcall(bpf_sys_call_init);
