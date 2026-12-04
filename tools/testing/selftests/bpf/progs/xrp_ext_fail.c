// SPDX-License-Identifier: GPL-2.0
/*
 * What the verifier refuses of programs that do not follow the computation graph of XRP
 * chains, the path "xrp" of drivers/nvme/host/xrp_graph.h. See progs/xrp_ext.c for programs
 * that follow it.
 *
 * A request is at one of four nodes. "taken": a syscall or an XDP program has it and nothing
 * is read. "done": a read of that chain is over, and the code is that of an XRP program.
 * "done_user": the same for a chain of read_xrp(). "bh": softirq, and the code is that of an
 * XDP program.
 */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include "bpf_misc.h"

char _license[] SEC("license") = "GPL";

/* In vmlinux.h only when the NVMe driver is built in. */
struct bpf_xrp_dev;

extern void *bpf_coro_frame_alloc(__u64 size, void *ctx) __ksym;
extern void bpf_coro_frame_free(void *frame) __ksym;
extern struct bpf_coro_syscall *bpf_coro_park_syscall(void *frame) __ksym;
extern void bpf_coro_drop_syscall(struct bpf_coro_syscall *coro) __ksym;
extern struct bpf_xrp_dev *bpf_xrp_dev_get(int fd) __ksym;
extern void bpf_xrp_dev_put(struct bpf_xrp_dev *dev) __ksym;
extern struct bpf_xrp_req *bpf_xrp_req_alloc(struct bpf_xrp_dev *dev) __ksym;
extern struct bpf_xrp_req *bpf_xrp_req_from_ctx(struct bpf_xrp *ctx) __ksym;
extern void bpf_xrp_req_free(struct bpf_xrp_req *req) __ksym;
extern void bpf_xrp_submit(struct bpf_xrp_req *req, __u64 addr, void *frame) __ksym;
extern void bpf_xrp_resubmit(struct bpf_xrp_req *req, __u64 addr, void *frame) __ksym;
extern void bpf_xrp_bh(struct bpf_xrp_req *req, void *frame) __ksym;
extern __u8 *bpf_xrp_data(struct bpf_xrp_req *req, __u32 off, const int rdonly_buf_size) __ksym;
extern __u8 *bpf_xrp_scratch(struct bpf_xrp_req *req, const int rdwr_buf_size) __ksym;

__u64 sink;

#define REQ(frame)	((struct bpf_xrp_req *)((__u64 *)(frame))[2])

/* The destroy function of every frame: it ends the chain that the frame holds. */
static __noinline __used void destroy(void *frame)
{
	bpf_xrp_req_free(REQ(frame));
	bpf_coro_frame_free(frame);
}

/* A continuation that ends the chain where it is. */
static __noinline __used void ends(void *frame)
{
	bpf_xrp_req_free(REQ(frame));
	bpf_coro_frame_free(frame);
}

/* A syscall program opens a chain at "taken". */
static __always_inline struct bpf_xrp_req *open_chain(void)
{
	struct bpf_xrp_dev *dev = bpf_xrp_dev_get(0);
	struct bpf_xrp_req *req;

	if (!dev)
		return NULL;
	req = bpf_xrp_req_alloc(dev);
	bpf_xrp_dev_put(dev);
	return req;
}

/* Suspend @req with @suspend, in a frame with the functions @resume and @destroy. */
#define SUSPEND(req, suspend, resume, destroy, ...)			\
	({								\
		__u64 *__f = bpf_coro_frame_alloc(24, NULL);		\
									\
		if (__f) {						\
			__f[0] = (__u64)(resume);			\
			__f[1] = (__u64)(destroy);			\
			__f[2] = (__u64)(req);				\
			suspend(req, ##__VA_ARGS__, __f);		\
		} else {						\
			bpf_xrp_req_free(req);				\
		}							\
	})

/* A syscall program that starts a chain. @resume runs at "done". */
#define CHAIN(name, resume)						\
int name(void *ctx)							\
{									\
	struct bpf_xrp_req *req = open_chain();				\
									\
	if (req)							\
		SUSPEND(req, bpf_xrp_submit, resume, destroy, 0);	\
	return 0;							\
}

/* The program of a read_xrp() that takes the request of its read. @resume runs at "done_user". */
#define READ(name, resume)						\
int name(struct bpf_xrp *ctx)						\
{									\
	struct bpf_xrp_req *req = bpf_xrp_req_from_ctx(ctx);		\
									\
	if (req)							\
		SUSPEND(req, bpf_xrp_resubmit, resume, destroy, 512);	\
	return 0;							\
}

/* A continuation at "done" that goes on to softirq. @resume runs at "bh". */
#define TO_BH(name, resume)						\
static __noinline __used void name(void *frame)				\
{									\
	((__u64 *)frame)[0] = (__u64)(resume);				\
	bpf_xrp_bh(REQ(frame), frame);					\
}

/* The whole path of a chain that a program starts: taken, done, done, bh. */
static __noinline __used void ok_reads_on(void *frame)
{
	__u8 *b = bpf_xrp_data(REQ(frame), 0, 16);

	if (b && b[0]) {
		bpf_xrp_resubmit(REQ(frame), 512, frame);
		return;
	}
	((__u64 *)frame)[0] = (__u64)ends;
	bpf_xrp_bh(REQ(frame), frame);
}

SEC("syscall")
__success
CHAIN(ok_chain, ok_reads_on)

/* The whole path of a chain of read_xrp(): done_user, done_user. */
static __noinline __used void ok_reads_user(void *frame)
{
	__u8 *b = bpf_xrp_data(REQ(frame), 0, 16);
	__u8 *s = bpf_xrp_scratch(REQ(frame), 16);

	if (b && s && b[0]) {
		s[0] = b[0];
		bpf_xrp_resubmit(REQ(frame), 512, frame);
		return;
	}
	bpf_xrp_req_free(REQ(frame));
	bpf_coro_frame_free(frame);
}

SEC("xrp")
__success
READ(ok_read, ok_reads_user)

/* A program opens a chain on a namespace, and a read_xrp() has its own. */
SEC("xrp")
__failure __msg("calling kernel function bpf_xrp_req_alloc is not allowed")
int alloc_in_xrp(struct bpf_xrp *ctx)
{
	struct bpf_xrp_req *req = bpf_xrp_req_alloc(NULL);

	if (req)
		bpf_xrp_req_free(req);
	return 0;
}

/* Only the program of a read_xrp() has a read to take the request of. */
SEC("syscall")
__failure __msg("calling kernel function bpf_xrp_req_from_ctx is not allowed")
int from_ctx_in_syscall(void *ctx)
{
	struct bpf_xrp_req *req = bpf_xrp_req_from_ctx(ctx);

	if (req)
		bpf_xrp_req_free(req);
	return 0;
}

/*
 * The request of a read is in the context of its program, and no other memory stands in for
 * the context.
 */
SEC("xrp")
__failure __msg("R1 type=fp expected=ctx")
int from_ctx_of_memory(struct bpf_xrp *ctx)
{
	struct bpf_xrp fake = {};
	struct bpf_xrp_req *req = bpf_xrp_req_from_ctx(&fake);

	if (req)
		bpf_xrp_req_free(req);
	return 0;
}

/*
 * A continuation has no context. In a chain that a syscall program started, the continuation
 * at "done" is code of an XRP program, so the kfunc wants the context of one, and the frame
 * is none.
 */
static __noinline __used void opens_with_frame(void *frame)
{
	struct bpf_xrp_req *req = bpf_xrp_req_from_ctx(frame);

	if (req)
		bpf_xrp_req_free(req);
	bpf_xrp_req_free(REQ(frame));
	bpf_coro_frame_free(frame);
}

SEC("syscall")
__failure __msg("R1 type=coro_frame expected=ctx")
CHAIN(from_ctx_in_continuation, opens_with_frame)

/* In a chain of read_xrp() the argument is a context, and the frame is none. */
static __noinline __used void opens_with_frame_user(void *frame)
{
	struct bpf_xrp_req *req = bpf_xrp_req_from_ctx(frame);

	if (req)
		bpf_xrp_req_free(req);
	bpf_xrp_req_free(REQ(frame));
	bpf_coro_frame_free(frame);
}

SEC("xrp")
__failure __msg("R1 type=coro_frame expected=ctx")
READ(from_ctx_in_continuation_user, opens_with_frame_user)

/*
 * The continuation at "done" is code of an XRP program, whatever program suspended it. A
 * syscall program may open a chain, and its continuation there may not.
 */
static __noinline __used void opens_at_done(void *frame)
{
	struct bpf_xrp_req *req = bpf_xrp_req_alloc(NULL);

	if (req)
		bpf_xrp_req_free(req);
	bpf_xrp_req_free(REQ(frame));
	bpf_coro_frame_free(frame);
}

SEC("syscall")
__failure __msg("calling kernel function bpf_xrp_req_alloc is not allowed")
CHAIN(done_is_xrp_code, opens_at_done)

/* The continuation at "bh" is code of an XDP program. It cannot get a namespace. */
static __noinline __used void gets_dev_at_bh(void *frame)
{
	struct bpf_xrp_dev *dev = bpf_xrp_dev_get(0);

	if (dev)
		bpf_xrp_dev_put(dev);
	bpf_xrp_req_free(REQ(frame));
	bpf_coro_frame_free(frame);
}

TO_BH(to_gets_dev, gets_dev_at_bh)

SEC("syscall")
__failure __msg("calling kernel function bpf_xrp_dev_get is not allowed")
CHAIN(bh_is_xdp_code, to_gets_dev)

/* The request is a reference. The program cannot return with it. */
SEC("syscall")
__failure __msg("Unreleased reference")
int request_leaks(void *ctx)
{
	struct bpf_xrp_req *req = open_chain();

	if (req)
		sink++;
	return 0;
}

/* Nor can a continuation: it ends the chain or suspends it again. */
static __noinline __used void returns_with_request(void *frame)
{
	sink++;
}

SEC("syscall")
__failure __msg("Unreleased reference")
CHAIN(continuation_leaks, returns_with_request)

/* The same at "bh", where only the end of the chain is left. */
TO_BH(to_returns, returns_with_request)

SEC("syscall")
__failure __msg("Unreleased reference")
CHAIN(bh_leaks, to_returns)

/* The destroy function ends the chain that the driver takes back. */
static __noinline __used void destroy_keeps_request(void *frame)
{
	sink++;
}

SEC("syscall")
__failure __msg("Unreleased reference")
int destroy_leaks(void *ctx)
{
	struct bpf_xrp_req *req = open_chain();

	if (req)
		SUSPEND(req, bpf_xrp_submit, ends, destroy_keeps_request, 0);
	return 0;
}

/* A suspension gives the request to the driver. The program has it no more. */
SEC("syscall")
__failure __msg("R1 type=scalar expected=ptr_")
int request_after_suspension(void *ctx)
{
	struct bpf_xrp_req *req = open_chain();
	__u64 *f;

	if (!req)
		return 0;
	f = bpf_coro_frame_alloc(24, NULL);
	if (!f) {
		bpf_xrp_req_free(req);
		return 0;
	}
	f[0] = (__u64)ends;
	f[1] = (__u64)destroy;
	f[2] = (__u64)req;
	bpf_xrp_submit(req, 0, f);
	bpf_xrp_req_free(req);
	return 0;
}

/* At "taken" nothing is read, so there is no block. */
SEC("syscall")
__failure __msg("kfunc bpf_xrp_data cannot be called while the invocation is at node taken of path xrp")
int data_at_taken(void *ctx)
{
	struct bpf_xrp_req *req = open_chain();
	__u8 *b;

	if (!req)
		return 0;
	b = bpf_xrp_data(req, 0, 8);
	if (b)
		sink = b[0];
	bpf_xrp_req_free(req);
	return 0;
}

/* The next read of a chain is for code that runs where a read completed. */
SEC("syscall")
__failure __msg("kfunc bpf_xrp_resubmit cannot suspend the invocation at node taken of path xrp")
int resubmit_at_taken(void *ctx)
{
	struct bpf_xrp_req *req = open_chain();

	if (req)
		SUSPEND(req, bpf_xrp_resubmit, ends, destroy, 512);
	return 0;
}

/* Softirq follows a read. A chain that has read nothing has no reason to go there. */
SEC("syscall")
__failure __msg("kfunc bpf_xrp_bh cannot suspend the invocation at node taken of path xrp")
int bh_at_taken(void *ctx)
{
	struct bpf_xrp_req *req = open_chain();

	if (req)
		SUSPEND(req, bpf_xrp_bh, ends, destroy);
	return 0;
}

/* The command of a chain is issued once. The driver reissues it for the reads that follow. */
static __noinline __used void submits_at_done(void *frame)
{
	bpf_xrp_submit(REQ(frame), 512, frame);
}

SEC("syscall")
__failure __msg("kfunc bpf_xrp_submit cannot suspend the invocation at node done of path xrp")
CHAIN(submit_at_done, submits_at_done)

/* Only a chain of read_xrp() has a scratch page. */
static __noinline __used void scratch_at_done_resume(void *frame)
{
	__u8 *s = bpf_xrp_scratch(REQ(frame), 8);

	if (s)
		sink = s[0];
	bpf_xrp_req_free(REQ(frame));
	bpf_coro_frame_free(frame);
}

SEC("syscall")
__failure __msg("kfunc bpf_xrp_scratch cannot be called while the invocation is at node done of path xrp")
CHAIN(scratch_at_done, scratch_at_done_resume)

/* A chain of read_xrp() ends where its read completes: its caller waits for the block. */
static __noinline __used void bh_at_done_user_resume(void *frame)
{
	bpf_xrp_bh(REQ(frame), frame);
}

SEC("xrp")
__failure __msg("kfunc bpf_xrp_bh cannot suspend the invocation at node done_user of path xrp")
READ(bh_at_done_user, bh_at_done_user_resume)

/* At "bh" the request has ended: no read follows, and its block is gone. */
static __noinline __used void resubmits_at_bh(void *frame)
{
	bpf_xrp_resubmit(REQ(frame), 512, frame);
}

TO_BH(to_resubmits, resubmits_at_bh)

SEC("syscall")
__failure __msg("kfunc bpf_xrp_resubmit cannot suspend the invocation at node bh of path xrp")
CHAIN(resubmit_at_bh, to_resubmits)

static __noinline __used void data_at_bh_resume(void *frame)
{
	__u8 *b = bpf_xrp_data(REQ(frame), 0, 8);

	if (b)
		sink = b[0];
	bpf_xrp_req_free(REQ(frame));
	bpf_coro_frame_free(frame);
}

TO_BH(to_data, data_at_bh_resume)

SEC("syscall")
__failure __msg("kfunc bpf_xrp_data cannot be called while the invocation is at node bh of path xrp")
CHAIN(data_at_bh, to_data)

/* The driver takes a chain that cannot go on back with the destroy function. */
SEC("syscall")
__failure __msg("the coro_frame needs a destroy function in its second slot, so that queue cq can take the invocation back")
int no_destroy(void *ctx)
{
	struct bpf_xrp_req *req = open_chain();

	if (req)
		SUSPEND(req, bpf_xrp_submit, ends, 0, 0);
	return 0;
}

/* The frame holds the request, so that its continuation and its destroy function have it. */
SEC("syscall")
__failure __msg("kfunc bpf_xrp_submit suspends an invocation of path xrp, which the coro_frame must hold")
int frame_without_request(void *ctx)
{
	struct bpf_xrp_req *req = open_chain();
	__u64 *f;

	if (!req)
		return 0;
	f = bpf_coro_frame_alloc(24, NULL);
	if (!f) {
		bpf_xrp_req_free(req);
		return 0;
	}
	f[0] = (__u64)ends;
	f[1] = (__u64)destroy;
	f[2] = 0;
	bpf_xrp_submit(req, 0, f);
	return 0;
}

/* The same for the read that follows one. */
SEC("xrp")
__failure __msg("kfunc bpf_xrp_resubmit suspends an invocation of path xrp, which the coro_frame must hold")
int resubmit_without_request(struct bpf_xrp *ctx)
{
	struct bpf_xrp_req *req = bpf_xrp_req_from_ctx(ctx);
	__u64 *f;

	if (!req)
		return 0;
	f = bpf_coro_frame_alloc(24, NULL);
	if (!f) {
		bpf_xrp_req_free(req);
		return 0;
	}
	f[0] = (__u64)ends;
	f[1] = (__u64)destroy;
	f[2] = 0;
	bpf_xrp_resubmit(req, 512, f);
	return 0;
}

/* The request that the kfunc reads with is the one that the frame holds. */
SEC("syscall")
__failure __msg("kfunc bpf_xrp_submit suspends an invocation of path xrp, which the coro_frame must hold")
int frame_of_another_chain(void *ctx)
{
	struct bpf_xrp_req *req = open_chain(), *other;
	__u64 *f;

	if (!req)
		return 0;
	other = open_chain();
	if (!other) {
		bpf_xrp_req_free(req);
		return 0;
	}
	f = bpf_coro_frame_alloc(24, NULL);
	if (!f) {
		bpf_xrp_req_free(other);
		bpf_xrp_req_free(req);
		return 0;
	}
	f[0] = (__u64)ends;
	f[1] = (__u64)destroy;
	f[2] = (__u64)other;
	bpf_xrp_submit(req, 0, f);
	bpf_xrp_req_free(req);
	return 0;
}

/* A frame follows one chain. */
SEC("syscall")
__failure __msg("a suspended coro_frame cannot hold two invocations")
int two_requests(void *ctx)
{
	struct bpf_xrp_req *req = open_chain(), *other;
	__u64 *f;

	if (!req)
		return 0;
	other = open_chain();
	if (!other) {
		bpf_xrp_req_free(req);
		return 0;
	}
	f = bpf_coro_frame_alloc(32, NULL);
	if (!f) {
		bpf_xrp_req_free(other);
		bpf_xrp_req_free(req);
		return 0;
	}
	f[0] = (__u64)ends;
	f[1] = (__u64)destroy;
	f[2] = (__u64)req;
	f[3] = (__u64)other;
	bpf_xrp_submit(req, 0, f);
	return 0;
}

/* The path has no park edge: a frame with a request waits in a queue of the driver, or nowhere. */
SEC("syscall")
__failure __msg("the coro_frame holds an invocation at node taken of path xrp, and no edge of the path suspends it here")
int park_with_request(void *ctx)
{
	struct bpf_xrp_req *req = open_chain();
	struct bpf_coro_syscall *coro;
	__u64 *f;

	if (!req)
		return 0;
	f = bpf_coro_frame_alloc(24, NULL);
	if (!f) {
		bpf_xrp_req_free(req);
		return 0;
	}
	f[0] = (__u64)ends;
	f[1] = (__u64)destroy;
	f[2] = (__u64)req;
	coro = bpf_coro_park_syscall(f);
	bpf_coro_drop_syscall(coro);
	return 0;
}

/* The block is for the run that the driver resumes with it. */
static __noinline __used void keeps_block(void *frame)
{
	__u64 *f = frame;
	__u8 *b = bpf_xrp_data(REQ(frame), 0, 8);

	f[3] = (__u64)b;
	bpf_xrp_resubmit(REQ(frame), 512, frame);
}

SEC("syscall")
__failure __msg("coro_frame slot 3 holds")
int block_across_suspension(void *ctx)
{
	struct bpf_xrp_req *req = open_chain();
	__u64 *f;

	if (!req)
		return 0;
	f = bpf_coro_frame_alloc(32, NULL);
	if (!f) {
		bpf_xrp_req_free(req);
		return 0;
	}
	f[0] = (__u64)keeps_block;
	f[1] = (__u64)destroy;
	f[2] = (__u64)req;
	f[3] = 0;
	bpf_xrp_submit(req, 0, f);
	return 0;
}
