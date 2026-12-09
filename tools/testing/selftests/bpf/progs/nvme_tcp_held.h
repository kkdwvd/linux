/* SPDX-License-Identifier: GPL-2.0 */
/*
 * What prog_tests/nvme_tcp_held.c and progs/nvme_tcp_held.c share, and the kfuncs of nvme-tcp
 * for progs/nvme_tcp_turn.c and progs/verifier_nvme_tcp.c.
 */
#ifndef NVME_TCP_HELD_H
#define NVME_TCP_HELD_H

/* What arrive() does with a request */
enum {
	MODE_PASS,		/* sends it */
	MODE_HOLD,		/* holds it, at the level that its block and level_base give */
	MODE_HOLD_TWICE,	/* the same, and the continuation holds it once more */
	MODE_THROW,		/* throws with it */
	MODE_THROW_FRAME,	/* throws with it and with its frame */
};

/* Why a request had no frame */
enum {
	NOFRAME_FLUSH,
	NOFRAME_FUA,		/* a write with FUA or a flush in front of it */
	NOFRAME_DISCARD,	/* or a write of zeroes */
	NOFRAME_POLLED,
	NOFRAME_OTHER,		/* a read or write: an elevator, or a sequence of flushes */
	NOFRAME_KINDS,
};

/* What the executor's thread does between the turns of its queue */
enum {
	EXEC_SERVE,		/* turns until the queue owes nothing, then it parks */
	EXEC_RESUME,		/* turns, and it resumes what is held; it never parks */
	EXEC_RESUME_PARK,	/* the same, and it parks for a short time with nothing to do */
	EXEC_THROW,		/* turns, and it throws with a continuation in its hands */
	EXEC_OWED,		/* turns, then it takes what is held; it parks if nothing is owed */
	EXEC_LATE,		/* the same, but it parks without a look at the queue */
	EXEC_ASK,		/* turns, and it asks the queue once: it serves and takes nothing */
	EXEC_COUNT,		/* turns, and it takes as many held ones out as the count says */
};

/* What a program does with a continuation that it took out of the queue */
enum {
	TAKE_RESUME,		/* calls its resume function */
	TAKE_DESTROY,		/* calls its destroy function */
	TAKE_DROP,		/* gives it back with bpf_nvme_tcp_drop() */
};

#define NR_ORDER	256
/* How long the executor parks with EXEC_LATE */
#define LATE_PARK_MS	200

/* The context of the syscall programs */
struct held_args {
	__u32 ctrl;
	__u32 qid;
	__u32 n;
};

#ifdef __bpf__
/* The binding of a queue to a BPF thread, as the kernel has it in the BTF of nvme_tcp */
struct nvme_tcp_exec {
};

/* The struct_ops of the module, as the kernel has it in the BTF of nvme_tcp */
struct bpf_nvme_tcp_ops {
	void (*arrive)(struct request *rq);
	__u32 ctrl;
	__u32 flags;
	void (*kick)(struct nvme_tcp_exec *exec);
};

/* The bounds of the queue "held". The values are the kernel's, see bpf_core_enum_value(). */
enum bpf_nvme_tcp_held {
	BPF_NVME_TCP_HELD_LEVELS,
	BPF_NVME_TCP_HELD_MAX,
	BPF_NVME_TCP_HELD_MS,
};

/* The handle of a continuation that bpf_nvme_tcp_dequeue() took out of the queue "held" */
struct bpf_nvme_tcp_cont {
};

/* The handle of a continuation that bpf_nvme_tcp_take() took out of the queue "thread" */
struct bpf_nvme_tcp_turn_cont {
};

void *bpf_coro_frame_alloc_rq(__u64 size, struct request *rq) __ksym;
void bpf_nvme_tcp_send(struct request *rq) __ksym;
bool bpf_nvme_tcp_hold(void *frame, __u32 level) __ksym;
struct bpf_nvme_tcp_cont *bpf_nvme_tcp_dequeue(__u32 ctrl, __u32 qid) __ksym;
void bpf_nvme_tcp_drop(struct bpf_nvme_tcp_cont *cont) __ksym;
int bpf_nvme_tcp_held(__u32 ctrl, __u32 qid) __ksym;
__u64 bpf_nvme_tcp_held_age(__u32 ctrl, __u32 qid) __ksym;
int bpf_nvme_tcp_bind(__u32 ctrl, __u32 qid, struct task_struct *task) __ksym;
int bpf_nvme_tcp_unbind(__u32 ctrl, __u32 qid) __ksym;
int bpf_nvme_tcp_round(__u32 ctrl, __u32 qid, __u32 budget) __ksym;
int bpf_nvme_tcp_owed(__u32 ctrl, __u32 qid) __ksym;
void *bpf_coro_frame_alloc_turn(__u64 size, struct blk_mq_turn_host *turn) __ksym;
bool bpf_nvme_tcp_owe(void *frame) __ksym;
struct bpf_nvme_tcp_turn_cont *bpf_nvme_tcp_take(__u32 ctrl, __u32 qid) __ksym;
void bpf_nvme_tcp_turn_drop(struct bpf_nvme_tcp_turn_cont *cont) __ksym;
void bpf_nvme_tcp_turn_native(struct nvme_tcp_exec *exec) __ksym;
int bpf_nvme_tcp_turn_run(struct nvme_tcp_exec *exec, __u32 budget) __ksym;

/* What a compiler emits for a coroutine handle: the functions are in the frame. */
#define coro_resume(coro)	((void (*)(void *))((void **)(coro))[0])(coro)
#define coro_destroy(coro)	((void (*)(void *))((void **)(coro))[1])(coro)
#endif

#endif /* NVME_TCP_HELD_H */
