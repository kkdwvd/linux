// SPDX-License-Identifier: GPL-2.0
/*
 * XRP chains that a coroutine follows: invocations of the path "xrp" of the NVMe driver, see
 * drivers/nvme/host/xrp_graph.h. A frame suspends into a read and the driver resumes it
 * where the read completes.
 *
 * The frames are written by hand, as a compiler lays them out: the resume function in slot
 * 0, the destroy function in slot 1. Slot 2 has the request, which is the invocation. See
 * prog_tests/xrp_ext.c.
 */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"
#include "xrp_ext.h"

char _license[] SEC("license") = "GPL";

/* In vmlinux.h only when the NVMe driver is built in. */
struct bpf_xrp_dev;

extern void *bpf_coro_frame_alloc(__u64 size, void *ctx) __ksym;
extern void bpf_coro_frame_free(void *frame) __ksym;
extern void *bpf_coro_frame_alloc_xdp(__u64 size, struct xdp_md *ctx) __ksym;
extern struct xdp_frame *bpf_xdp_frame_steal(struct xdp_md *ctx) __ksym;
extern void bpf_xdp_frame_release(struct xdp_frame *frame) __ksym;
extern int bpf_xdp_frame_xmit(struct xdp_frame *frame, __u64 flags) __ksym;
extern int bpf_dynptr_from_xdp_frame(struct xdp_frame *frame, __u64 flags,
				     struct bpf_dynptr *ptr) __ksym;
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

struct dev_slot {
	struct bpf_xrp_dev __kptr *dev;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct dev_slot);
} devs SEC(".maps");

struct work_elem {
	struct bpf_wq wq;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct work_elem);
} works SEC(".maps");

/* User space writes 1. The callback of the bpf_wq then submits its frame. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} go SEC(".maps");

int dev_fd;
/*
 * A count that a continuation carries across a suspension starts from a value that the
 * verifier does not know. From a literal, its range would grow with each suspension that the
 * verifier checks.
 */
__u64 opaque_zero;
__u64 start_addr;
__u32 start_id;

/* For each chain that a program started: how it ended, its hops, its last block. */
__u64 chain_end[NR_CHAINS];
__u64 chain_hops[NR_CHAINS];
__u64 chain_last[NR_CHAINS];
/* How often each chain ended. */
__u64 chain_ends[NR_CHAINS];
__u64 started;

/* The callback of the bpf_wq has its frame. It has suspended it. */
__u64 wq_holds, wq_done;

/* read_xrp(): the program got the request of its read a second time. */
__u64 opened_twice;

/* The lookups that came in through XDP. */
__u64 xdp_kept, xdp_replied, xdp_hops, xdp_nodata, xdp_destroyed, xdp_no_req;
__s64 xdp_xmit_err;

SEC("syscall")
int dev_get(void *ctx)
{
	struct bpf_xrp_dev *dev;
	struct dev_slot *slot;
	__u32 zero = 0;

	slot = bpf_map_lookup_elem(&devs, &zero);
	if (!slot)
		return -1;
	dev = bpf_xrp_dev_get(dev_fd);
	if (!dev)
		return -2;
	dev = bpf_kptr_xchg(&slot->dev, dev);
	if (dev)
		bpf_xrp_dev_put(dev);
	return 0;
}

/* Open a chain on the device of the map. The device stays in the map. */
static __always_inline struct bpf_xrp_req *req_alloc(void)
{
	struct bpf_xrp_dev *dev;
	struct bpf_xrp_req *req;
	struct dev_slot *slot;
	__u32 zero = 0;

	slot = bpf_map_lookup_elem(&devs, &zero);
	if (!slot)
		return NULL;
	dev = bpf_kptr_xchg(&slot->dev, NULL);
	if (!dev)
		return NULL;
	req = bpf_xrp_req_alloc(dev);
	dev = bpf_kptr_xchg(&slot->dev, dev);
	if (dev)
		bpf_xrp_dev_put(dev);
	return req;
}

static __always_inline void chain_ended(__u64 *f, __u64 how)
{
	__u32 id = f[3] & (NR_CHAINS - 1);

	chain_end[id] = how;
	chain_ends[id]++;
}

/* The driver took the chain back. The destroy function ends it. */
static __noinline __used void chain_destroy(void *frame)
{
	__u64 *f = frame;

	chain_ended(f, END_DESTROYED);
	bpf_xrp_req_free((struct bpf_xrp_req *)f[2]);
	bpf_coro_frame_free(frame);
}

/* Follows the chain at the node "done": where a read completes, as code of an XRP program. */
static __noinline __used void chain_resume(void *frame)
{
	__u64 *f = frame;
	struct bpf_xrp_req *req = (struct bpf_xrp_req *)f[2];
	struct xrp_block *b = (void *)bpf_xrp_data(req, 0, sizeof(*b));
	__u32 id = f[3] & (NR_CHAINS - 1);

	if (!b) {
		chain_ended(f, END_NODATA);
		bpf_xrp_req_free(req);
		bpf_coro_frame_free(frame);
		return;
	}
	f[4]++;
	chain_hops[id] = f[4];
	chain_last[id] = b->index;
	if (b->magic != XRP_MAGIC || !b->next) {
		chain_ended(f, END_DATA);
		bpf_xrp_req_free(req);
		bpf_coro_frame_free(frame);
		return;
	}
	bpf_xrp_resubmit(req, b->next, frame);
}

/* A frame that follows the chain start_id with @req. */
static __always_inline __u64 *chain_frame(struct bpf_xrp_req *req)
{
	__u64 *f = bpf_coro_frame_alloc(40, NULL);

	if (!f)
		return NULL;
	f[0] = (__u64)chain_resume;
	f[1] = (__u64)chain_destroy;
	f[2] = (__u64)req;
	f[3] = start_id;
	f[4] = opaque_zero;
	return f;
}

/* Starts the chain start_id at start_addr. */
SEC("syscall")
int start(void *ctx)
{
	struct bpf_xrp_req *req;
	__u64 *f;

	req = req_alloc();
	if (!req)
		return -1;
	f = chain_frame(req);
	if (!f) {
		bpf_xrp_req_free(req);
		return -2;
	}
	started++;
	bpf_xrp_submit(req, start_addr, f);
	return 0;
}

/* Takes a request and gives it back. */
SEC("syscall")
int req_round_trip(void *ctx)
{
	struct bpf_xrp_req *req = req_alloc();

	if (!req)
		return -1;
	bpf_xrp_req_free(req);
	return 0;
}

/*
 * The callback of a bpf_wq is code of the syscall program. It runs in a read section of RCU
 * Tasks Trace, and with no reference to the program once the bpf_wq is gone. It takes a
 * request and a frame while the program is there, and waits until user space says go, or
 * for five seconds. The last reference of the program goes meanwhile. Then it suspends the
 * frame into the first read. The driver cannot keep the frame of a program that is going
 * away, so it takes the chain back with the destroy function.
 */
static int wq_submits(void *map, int *key, void *value)
{
	__u64 begin = bpf_ktime_get_ns(), *gop;
	struct bpf_xrp_req *req;
	bool stop = false;
	__u32 idx = 0;
	__u64 *f;
	int i, j;

	req = req_alloc();
	if (!req)
		return 0;
	f = chain_frame(req);
	if (!f) {
		bpf_xrp_req_free(req);
		return 0;
	}
	wq_holds = 1;
	bpf_for(i, 0, 1000) {
		bpf_for(j, 0, 1000000) {
			gop = bpf_map_lookup_elem(&go, &idx);
			if ((gop && *gop) || bpf_ktime_get_ns() - begin > 5000000000ULL) {
				stop = true;
				break;
			}
		}
		if (stop)
			break;
	}
	bpf_xrp_submit(req, start_addr, f);
	wq_done = 1;
	return 0;
}

SEC("syscall")
int start_wq(void *ctx)
{
	struct work_elem init = {}, *w;
	__u32 idx = 0;

	bpf_map_update_elem(&works, &idx, &init, 0);
	w = bpf_map_lookup_elem(&works, &idx);
	if (!w)
		return -1;
	if (bpf_wq_init(&w->wq, &works, 0))
		return -2;
	if (bpf_wq_set_callback(&w->wq, wq_submits, 0))
		return -3;
	return bpf_wq_start(&w->wq, 0) ? -4 : 0;
}

static __noinline __used void scratch_destroy(void *frame)
{
	__u64 *f = frame;

	bpf_xrp_req_free((struct bpf_xrp_req *)f[2]);
	bpf_coro_frame_free(frame);
}

/*
 * The chain of read_xrp() after its first block, at the node "done_user". The state is in
 * the scratch page.
 */
static __noinline __used void scratch_resume(void *frame)
{
	__u64 *f = frame;
	struct bpf_xrp_req *req = (struct bpf_xrp_req *)f[2];
	struct xrp_block *b = (void *)bpf_xrp_data(req, 0, sizeof(*b));
	struct xrp_state *s = (void *)bpf_xrp_scratch(req, sizeof(*s));
	__u64 hops;

	if (!b || !s) {
		bpf_xrp_req_free(req);
		bpf_coro_frame_free(frame);
		return;
	}
	hops = s->hops;
	if (hops < MAX_INDEX)
		s->index[hops] = b->index;
	s->hops = hops + 1;
	if (b->magic != XRP_MAGIC || !b->next) {
		bpf_xrp_req_free(req);
		bpf_coro_frame_free(frame);
		return;
	}
	bpf_xrp_resubmit(req, b->next, frame);
}

/*
 * The program of read_xrp(). It takes the request of the read on the first block and starts
 * the coroutine on it.
 */
SEC("xrp")
int read_entry(struct bpf_xrp *ctx)
{
	struct xrp_block *b = (void *)ctx->data;
	struct xrp_state *s = (void *)ctx->scratch;
	struct bpf_xrp_req *req;
	__u64 next = b->next;
	__u64 *f;

	s->hops = 1;
	s->index[0] = b->index;
	if (b->magic != XRP_MAGIC || !next) {
		ctx->done = 1;
		return 0;
	}
	req = bpf_xrp_req_from_ctx(ctx);
	if (!req) {
		ctx->done = 1;
		return 0;
	}
	f = bpf_coro_frame_alloc(24, NULL);
	if (!f) {
		bpf_xrp_req_free(req);
		return 0;
	}
	f[0] = (__u64)scratch_resume;
	f[1] = (__u64)scratch_destroy;
	f[2] = (__u64)req;
	bpf_xrp_resubmit(req, next, f);
	return 0;
}

/* A read has one request. The program gets it once, also after it has ended the chain. */
SEC("xrp")
int read_twice(struct bpf_xrp *ctx)
{
	struct xrp_state *s = (void *)ctx->scratch;
	struct bpf_xrp_req *req, *again;

	s->hops = 1;
	req = bpf_xrp_req_from_ctx(ctx);
	if (!req)
		return 0;
	again = bpf_xrp_req_from_ctx(ctx);
	if (again) {
		opened_twice++;
		bpf_xrp_req_free(again);
	}
	bpf_xrp_req_free(req);
	again = bpf_xrp_req_from_ctx(ctx);
	if (again) {
		opened_twice++;
		bpf_xrp_req_free(again);
	}
	/* The driver does not look at this: the program took the request. */
	ctx->next_addr[0] = 512;
	return 0;
}

/* The node "bh": softirq, as code of an XDP program again. The packet goes back. */
static __noinline __used void xdp_reply(void *frame)
{
	__u64 *f = frame;

	xdp_replied++;
	xdp_hops += f[3];
	bpf_xrp_req_free((struct bpf_xrp_req *)f[2]);
	xdp_xmit_err = bpf_xdp_frame_xmit((struct xdp_frame *)f[4], 0);
}

static __noinline __used void xdp_destroy(void *frame)
{
	__u64 *f = frame;

	xdp_destroyed++;
	bpf_xrp_req_free((struct bpf_xrp_req *)f[2]);
	bpf_xdp_frame_release((struct xdp_frame *)f[4]);
}

/*
 * The lookup at the node "done", where a read completes. The reply is written into the
 * packet there. The completion cannot send it, so the frame goes on to softirq.
 */
static __noinline __used void xdp_resume(void *frame)
{
	__u64 *f = frame;
	struct bpf_xrp_req *req = (struct bpf_xrp_req *)f[2];
	struct xrp_block *b = (void *)bpf_xrp_data(req, 0, sizeof(*b));
	struct bpf_dynptr ptr;
	__u64 index;

	if (!b) {
		xdp_nodata++;
		f[0] = (__u64)xdp_reply;
		bpf_xrp_bh(req, frame);
		return;
	}
	f[3]++;
	if (b->magic == XRP_MAGIC && b->next) {
		bpf_xrp_resubmit(req, b->next, frame);
		return;
	}
	index = b->index;
	if (!bpf_dynptr_from_xdp_frame((struct xdp_frame *)f[4], 0, &ptr))
		bpf_dynptr_write(&ptr, 0, &index, sizeof(index), 0);
	f[0] = (__u64)xdp_reply;
	bpf_xrp_bh(req, frame);
}

/* A lookup off the wire. The frame is in the packet, and it keeps the packet. */
SEC("xdp")
int xdp_lookup(struct xdp_md *ctx)
{
	struct bpf_xrp_req *req;
	struct xdp_frame *p;
	__u64 *f;

	f = bpf_coro_frame_alloc_xdp(40, ctx);
	if (!f)
		return XDP_DROP;
	req = req_alloc();
	if (!req) {
		xdp_no_req++;
		return XDP_DROP;
	}
	p = bpf_xdp_frame_steal(ctx);
	if (!p) {
		bpf_xrp_req_free(req);
		return XDP_DROP;
	}
	f[0] = (__u64)xdp_resume;
	f[1] = (__u64)xdp_destroy;
	f[2] = (__u64)req;
	f[3] = opaque_zero;
	f[4] = (__u64)p;
	xdp_kept++;
	bpf_xrp_submit(req, start_addr, f);
	return XDP_CONSUME;
}
