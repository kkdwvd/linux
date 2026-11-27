// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

#include <test_progs.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include "sys_call.skel.h"
#include "verifier_sys_call.skel.h"

enum { WHO_SELF, WHO_OWNER, WHO_INIT };

struct call_ctx {
	__u32 nr;
	__u32 who;
	__u64 args[6];
	__s64 ret;
	__u32 nr2;
	__u32 pad;
	__u64 args2[6];
	__s64 ret2;
};

static int run_prog(struct bpf_program *prog, void *ctx, size_t size, __u32 *retval)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts, .ctx_in = ctx, .ctx_size_in = size);
	int err;

	err = bpf_prog_test_run_opts(bpf_program__fd(prog), &opts);
	if (!err && retval)
		*retval = opts.retval;
	return err;
}

/* Make call @nr for @who and return what it returned, or a test failure's -1000. */
static long call(struct sys_call *skel, __u32 who, long nr, __u64 a0, __u64 a1, __u64 a2,
		 __u64 a3)
{
	struct call_ctx ctx = { .nr = nr, .who = who, .args = { a0, a1, a2, a3 } };

	if (!ASSERT_OK(run_prog(skel->progs.call, &ctx, sizeof(ctx), NULL), "run call"))
		return -1000;
	return ctx.ret;
}

/*
 * An owner: a thread that sets itself up, registers, and stays until the
 * test is done with it, so that its task is that of a live thread.
 */
enum setup { PLAIN, FSUID, UNSHARE_FILES, UNSHARE_FS, UNSHARE_NET, SECCOMP };

struct owner {
	struct sys_call *skel;
	enum setup setup;
	pthread_t thread;
	int setup_err;
	int registered;	/* 1 when registered, -1 on failure */
	int release;
};

static int allow_all_filter(void)
{
	struct sock_filter insns[] = { BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW) };
	struct sock_fprog prog = { .len = 1, .filter = insns };

	return syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog);
}

static int owner_setup(enum setup setup)
{
	switch (setup) {
	case PLAIN:
		return 0;
	case FSUID:
		/* the raw call: glibc's setfsuid() is per thread too, but say so */
		syscall(SYS_setfsuid, 4242);
		return syscall(SYS_setfsuid, -1) == 4242 ? 0 : -1;
	case UNSHARE_FILES:
		return unshare(CLONE_FILES);
	case UNSHARE_FS:
		return unshare(CLONE_FS);
	case UNSHARE_NET:
		return unshare(CLONE_NEWNET);
	case SECCOMP:
		return allow_all_filter();
	}
	return -1;
}

static void *owner_fn(void *arg)
{
	struct owner *o = arg;
	__u32 retval = -1;

	o->setup_err = owner_setup(o->setup);
	if (o->setup_err || run_prog(o->skel->progs.register_owner, NULL, 0, &retval) || retval) {
		__atomic_store_n(&o->registered, -1, __ATOMIC_RELEASE);
		return NULL;
	}
	__atomic_store_n(&o->registered, 1, __ATOMIC_RELEASE);
	while (!__atomic_load_n(&o->release, __ATOMIC_ACQUIRE))
		usleep(1000);
	return NULL;
}

static bool start_owner(struct owner *o, struct sys_call *skel, enum setup setup)
{
	int state;

	memset(o, 0, sizeof(*o));
	o->skel = skel;
	o->setup = setup;
	if (!ASSERT_OK(pthread_create(&o->thread, NULL, owner_fn, o), "pthread_create"))
		return false;
	while (!(state = __atomic_load_n(&o->registered, __ATOMIC_ACQUIRE)))
		usleep(1000);
	if (state < 0) {
		pthread_join(o->thread, NULL);
		ASSERT_OK(o->setup_err, "owner setup");
		return false;
	}
	return true;
}

static void end_owner(struct owner *o)
{
	__atomic_store_n(&o->release, 1, __ATOMIC_RELEASE);
	pthread_join(o->thread, NULL);
	run_prog(o->skel->progs.drop_owner, NULL, 0, NULL);
}

/* For the thread itself: the calls it makes are its own. */
static void test_self(struct sys_call *skel)
{
	char out[] = "self", in[8] = {};
	int fds[2];

	ASSERT_EQ(call(skel, WHO_SELF, SYS_getppid, 0, 0, 0, 0), getppid(), "getppid");
	ASSERT_EQ(call(skel, WHO_SELF, SYS_gettid, 0, 0, 0, 0), syscall(SYS_gettid), "gettid");
	if (!ASSERT_OK(pipe(fds), "pipe"))
		return;
	ASSERT_EQ(call(skel, WHO_SELF, SYS_write, fds[1], (__u64)out, sizeof(out), 0), sizeof(out),
		  "write");
	ASSERT_EQ(read(fds[0], in, sizeof(in)), sizeof(out), "read");
	ASSERT_STREQ(in, out, "data");
	close(fds[0]);
	close(fds[1]);
}

/* For a sibling thread: its process's calls, with its credentials. */
static void test_owner(struct sys_call *skel)
{
	char out[] = "owner", in[8] = {};
	struct owner o;
	int fds[2];

	if (!start_owner(&o, skel, PLAIN))
		return;
	ASSERT_EQ(call(skel, WHO_OWNER, SYS_getpid, 0, 0, 0, 0), getpid(), "getpid");
	if (ASSERT_OK(pipe(fds), "pipe")) {
		ASSERT_EQ(call(skel, WHO_OWNER, SYS_write, fds[1], (__u64)out, sizeof(out), 0),
			  sizeof(out), "write");
		ASSERT_EQ(read(fds[0], in, sizeof(in)), sizeof(out), "read");
		ASSERT_STREQ(in, out, "data");
		close(fds[0]);
		close(fds[1]);
	}
	/* calls that act on the calling thread are made for it alone */
	ASSERT_EQ(call(skel, WHO_OWNER, SYS_gettid, 0, 0, 0, 0), -ENOSYS, "gettid");
	ASSERT_EQ(call(skel, WHO_OWNER, SYS_sched_yield, 0, 0, 0, 0), -ENOSYS, "sched_yield");
	end_owner(&o);
}

/* A file the owner's call creates is the owner's, whose fsuid differs from ours. */
static void test_creds(struct sys_call *skel)
{
	char dir[] = "/tmp/sys_call_XXXXXX", path[64];
	struct stat st;
	struct owner o;
	long fd;

	if (!ASSERT_OK_PTR(mkdtemp(dir), "mkdtemp"))
		return;
	chmod(dir, 0777);
	snprintf(path, sizeof(path), "%s/owner", dir);
	if (start_owner(&o, skel, FSUID)) {
		fd = call(skel, WHO_OWNER, SYS_openat, AT_FDCWD, (__u64)path, O_CREAT | O_WRONLY, 0600);
		if (ASSERT_GE(fd, 0, "openat owner")) {
			ASSERT_OK(fstat(fd, &st), "fstat");
			ASSERT_EQ(st.st_uid, 4242, "owner uid");
			close(fd);
		}
		unlink(path);
		/* and the call for the thread itself still has ours */
		fd = call(skel, WHO_SELF, SYS_openat, AT_FDCWD, (__u64)path, O_CREAT | O_WRONLY, 0600);
		if (ASSERT_GE(fd, 0, "openat self")) {
			ASSERT_OK(fstat(fd, &st), "fstat");
			ASSERT_EQ(st.st_uid, getuid(), "self uid");
			close(fd);
		}
		unlink(path);
		end_owner(&o);
	}
	rmdir(dir);
}

/* A sibling that no longer shares what the call would use gets no call made for it. */
static void test_unshared(struct sys_call *skel)
{
	static const struct {
		enum setup setup;
		const char *name;
	} cases[] = {
		{ UNSHARE_FILES, "files" },
		{ UNSHARE_FS, "fs" },
		{ UNSHARE_NET, "netns" },
		{ SECCOMP, "seccomp" },
	};
	struct owner o;
	int i;

	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		if (!start_owner(&o, skel, cases[i].setup))
			continue;
		ASSERT_EQ(call(skel, WHO_OWNER, SYS_getpid, 0, 0, 0, 0), -EPERM, cases[i].name);
		end_owner(&o);
	}
}

/* An owner that exited, a task of another process, calls that are never made. */
static void test_refused(struct sys_call *skel)
{
	struct call_ctx ctx = { .nr = SYS_getppid };
	struct owner o;

	if (start_owner(&o, skel, PLAIN)) {
		__atomic_store_n(&o.release, 1, __ATOMIC_RELEASE);
		pthread_join(o.thread, NULL);
		ASSERT_EQ(call(skel, WHO_OWNER, SYS_getpid, 0, 0, 0, 0), -ESRCH, "exited");
		run_prog(skel->progs.drop_owner, NULL, 0, NULL);
	}
	ASSERT_EQ(call(skel, WHO_INIT, SYS_getpid, 0, 0, 0, 0), -EPERM, "other process");
	ASSERT_EQ(call(skel, WHO_SELF, SYS_exit_group, 0, 0, 0, 0), -ENOSYS, "exit_group");
	ASSERT_EQ(call(skel, WHO_SELF, SYS_clone, 0, 0, 0, 0), -ENOSYS, "clone");
	ASSERT_EQ(call(skel, WHO_SELF, SYS_execve, 0, 0, 0, 0), -ENOSYS, "execve");
	ASSERT_EQ(call(skel, WHO_SELF, SYS_rt_sigreturn, 0, 0, 0, 0), -ENOSYS, "rt_sigreturn");
	ASSERT_EQ(call(skel, WHO_SELF, SYS_bpf, 0, 0, 0, 0), -ENOSYS, "bpf");
	ASSERT_EQ(call(skel, WHO_SELF, SYS_setuid, 0, 0, 0, 0), -ENOSYS, "setuid");
	ASSERT_EQ(call(skel, WHO_SELF, 4096, 0, 0, 0, 0), -ENOSYS, "out of range");
	if (ASSERT_OK(run_prog(skel->progs.short_args, &ctx, sizeof(ctx), NULL), "short_args"))
		ASSERT_EQ(ctx.ret, -EINVAL, "short args");
}

/* A BPF kthread has nobody's identity: refused, for itself too. */
static void test_kthread(struct sys_call *skel)
{
	__u32 retval;
	int i;

	skel->bss->kthread_nr = SYS_getpid;
	if (!ASSERT_OK(run_prog(skel->progs.call_from_kthread, NULL, 0, &retval), "create") ||
	    !ASSERT_OK(retval, "create ret"))
		return;
	for (i = 0; i < 5000 && __atomic_load_n(&skel->data->kthread_ret, __ATOMIC_ACQUIRE) == 1; i++)
		usleep(1000);
	ASSERT_EQ(skel->data->kthread_ret, -EPERM, "kthread");
	run_prog(skel->progs.stop_kthread, NULL, 0, NULL);
}

/* With a seccomp filter on the calling thread, nothing is made: fork, as a filter stays. */
static void test_seccomp_caller(struct sys_call *skel)
{
	int status;
	pid_t pid;

	pid = fork();
	if (!ASSERT_GE(pid, 0, "fork"))
		return;
	if (!pid) {
		if (allow_all_filter())
			_exit(1);
		_exit(call(skel, WHO_SELF, SYS_getppid, 0, 0, 0, 0) == -EPERM ? 0 : 2);
	}
	ASSERT_EQ(waitpid(pid, &status, 0), pid, "waitpid");
	ASSERT_TRUE(WIFEXITED(status), "exited");
	ASSERT_EQ(WEXITSTATUS(status), 0, "seccomp caller");
}

static void on_signal(int sig)
{
}

struct blocked {
	struct sys_call *skel;
	struct call_ctx ctx;
	pid_t tid;
	int done;
};

static void *blocked_fn(void *arg)
{
	struct blocked *b = arg;

	__atomic_store_n(&b->tid, syscall(SYS_gettid), __ATOMIC_RELEASE);
	run_prog(b->skel->progs.call_twice, &b->ctx, sizeof(b->ctx), NULL);
	__atomic_store_n(&b->done, 1, __ATOMIC_RELEASE);
	return NULL;
}

/* Whether thread @tid of process @pid sleeps: 'S' in its stat, past the comm. */
static bool sleeping(pid_t pid, pid_t tid)
{
	char path[64], buf[512], *p;
	int fd, n;

	snprintf(path, sizeof(path), "/proc/%d/task/%d/stat", pid, tid);
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return false;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return false;
	buf[n] = 0;
	p = strrchr(buf, ')');
	return p && p[1] == ' ' && p[2] == 'S';
}

/*
 * A signal ends a call that sleeps, which did nothing and says so with the
 * kernel's restart code, and the next call is not begun while it is pending.
 */
static void test_signal(struct sys_call *skel)
{
	struct sigaction sa = { .sa_handler = on_signal }, old;
	struct blocked b = { .skel = skel };
	pthread_t thread;
	char buf[1];
	int fds[2], i;

	if (!ASSERT_OK(pipe(fds), "pipe"))
		return;
	sigaction(SIGUSR1, &sa, &old);
	b.ctx = (struct call_ctx){ .nr = SYS_read, .who = WHO_SELF,
				   .args = { fds[0], (__u64)buf, 1 }, .nr2 = SYS_getppid };
	if (!ASSERT_OK(pthread_create(&thread, NULL, blocked_fn, &b), "pthread_create"))
		goto out;
	for (i = 0; i < 5000; i++) {
		pid_t tid = __atomic_load_n(&b.tid, __ATOMIC_ACQUIRE);

		if (tid && sleeping(getpid(), tid))
			break;
		usleep(1000);
	}
	syscall(SYS_tgkill, getpid(), b.tid, SIGUSR1);
	pthread_join(thread, NULL);
	ASSERT_EQ(b.ctx.ret, -512, "read: -ERESTARTSYS");
	ASSERT_EQ(b.ctx.ret2, -513, "pending: -ERESTARTNOINTR");
out:
	sigaction(SIGUSR1, &old, NULL);
	close(fds[0]);
	close(fds[1]);
}

/*
 * A file whose last reference a call drops is released before the next call,
 * not when the thread leaves the program: dup2() over the write end of a pipe
 * drops it, which close() would release itself, and the read end reads end of
 * file at once.
 */
static void test_release(struct sys_call *skel)
{
	struct call_ctx ctx = { .who = WHO_SELF };
	char buf[1];
	int fds[2];

	if (!ASSERT_OK(pipe2(fds, O_NONBLOCK), "pipe2"))
		return;
	ctx.nr = SYS_dup2;
	ctx.args[0] = fds[0];
	ctx.args[1] = fds[1];
	ctx.nr2 = SYS_read;
	ctx.args2[0] = fds[0];
	ctx.args2[1] = (__u64)buf;
	ctx.args2[2] = 1;
	if (ASSERT_OK(run_prog(skel->progs.call_twice, &ctx, sizeof(ctx), NULL), "call_twice")) {
		ASSERT_EQ(ctx.ret, fds[1], "dup2");
		ASSERT_EQ(ctx.ret2, 0, "read: end of file");
	}
	close(fds[0]);
	close(fds[1]);
}

/* A process killed while a thread sleeps in a call goes: the call ends with it. */
static void test_teardown(struct sys_call *skel)
{
	int status, fds[2], i;
	pid_t pid;

	if (!ASSERT_OK(pipe(fds), "pipe"))
		return;
	pid = fork();
	if (!ASSERT_GE(pid, 0, "fork"))
		goto out;
	if (!pid) {
		char buf[1];

		close(fds[1]);
		call(skel, WHO_SELF, SYS_read, fds[0], (__u64)buf, 1, 0);
		_exit(3);
	}
	for (i = 0; i < 5000 && !sleeping(pid, pid); i++)
		usleep(1000);
	ASSERT_TRUE(sleeping(pid, pid), "child sleeps in the call");
	kill(pid, SIGKILL);
	ASSERT_EQ(waitpid(pid, &status, 0), pid, "waitpid");
	ASSERT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL, "killed");
out:
	close(fds[0]);
	close(fds[1]);
}

void test_sys_call(void)
{
	struct sys_call *skel;

	skel = sys_call__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		return;
	if (test__start_subtest("self"))
		test_self(skel);
	if (test__start_subtest("owner"))
		test_owner(skel);
	if (test__start_subtest("creds"))
		test_creds(skel);
	if (test__start_subtest("unshared"))
		test_unshared(skel);
	if (test__start_subtest("refused"))
		test_refused(skel);
	if (test__start_subtest("kthread"))
		test_kthread(skel);
	if (test__start_subtest("seccomp_caller"))
		test_seccomp_caller(skel);
	if (test__start_subtest("signal"))
		test_signal(skel);
	if (test__start_subtest("release"))
		test_release(skel);
	if (test__start_subtest("teardown"))
		test_teardown(skel);
	sys_call__destroy(skel);

	RUN_TESTS(verifier_sys_call);
}
