// SPDX-License-Identifier: GPL-2.0
/*
 * NVMe over Fabrics TCP host.
 * Copyright (c) 2018 Lightbits Labs. All rights reserved.
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt
#include <linux/module.h>
#include <linux/init.h>
#include <linux/jiffies.h>
#include <linux/slab.h>
#include <linux/async.h>
#include <linux/err.h>
#include <linux/crc32.h>
#include <linux/nvme-tcp.h>
#include <linux/nvme-keyring.h>
#include <net/sock.h>
#include <net/tcp.h>
#include <net/tls.h>
#include <net/tls_prot.h>
#include <net/handshake.h>
#include <linux/blk-mq.h>
#include <net/busy_poll.h>
#include <trace/events/sock.h>

#include "nvme.h"
#include "fabrics.h"

/* What the driver has for BPF programs needs struct_ops, see "The struct_ops of a controller". */
#if defined(CONFIG_BPF_JIT) && defined(CONFIG_BPF_SYSCALL)
#define NVME_TCP_BPF
#include <linux/bpf.h>
#include <linux/bpf_coro_queue.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/notifier.h>
#include <linux/sched/task.h>
#include <linux/static_call.h>
#include <linux/xarray.h>
#include "tcp_graph.h"
#endif

struct nvme_tcp_queue;

/*
 * Define the socket priority to use for connections where it is desirable
 * that the NIC consider performing optimized packet processing or filtering.
 * A non-zero value being sufficient to indicate general consideration of any
 * possible optimization.  Making it a module param allows for alternative
 * values that may be unique for some NIC implementations.
 */
static int so_priority;
module_param(so_priority, int, 0644);
MODULE_PARM_DESC(so_priority, "nvme tcp socket optimize priority");

/*
 * Use the unbound workqueue for nvme_tcp_wq, then we can set the cpu affinity
 * from sysfs.
 */
static bool wq_unbound;
module_param(wq_unbound, bool, 0644);
MODULE_PARM_DESC(wq_unbound, "Use unbound workqueue for nvme-tcp IO context (default false)");

/*
 * TLS handshake timeout
 */
static unsigned int tls_handshake_timeout = 10;
#ifdef CONFIG_NVME_TCP_TLS
static int tls_handshake_timeout_set(const char *val,
				     const struct kernel_param *kp)
{
	return param_set_uint_minmax(val, kp, 0,
		min_t(unsigned long, UINT_MAX / MSEC_PER_SEC,
		      MAX_JIFFY_OFFSET / HZ));
}

static const struct kernel_param_ops tls_handshake_timeout_ops = {
	.set = tls_handshake_timeout_set,
	.get = param_get_uint,
};

module_param_cb(tls_handshake_timeout, &tls_handshake_timeout_ops,
		&tls_handshake_timeout, 0644);
__MODULE_PARM_TYPE(tls_handshake_timeout, "uint");
MODULE_PARM_DESC(tls_handshake_timeout,
		 "nvme TLS handshake timeout in seconds (default 10)");
#endif

/* read a TLS control record in chunks of this size */
#define NVME_TCP_TLS_REC_CHUNK 256

/* TLS records read while waiting for the ICResp, the ICResp included */
#define NVME_TCP_ICRESP_MAX_RECORDS 8

/* control message buffer for the TLS record type */
union nvme_tcp_tls_cmsg {
	struct cmsghdr	cmsg;
	u8		buf[CMSG_SPACE(sizeof(u8))];
};

static int nvme_tcp_cpu_queues[NR_CPUS];
static DEFINE_SPINLOCK(nvme_tcp_cpu_queues_lock);

enum nvme_tcp_send_state {
	NVME_TCP_SEND_CMD_PDU = 0,
	NVME_TCP_SEND_H2C_PDU,
	NVME_TCP_SEND_DATA,
	NVME_TCP_SEND_DDGST,
};

struct nvme_tcp_request {
	struct nvme_request	req;
	void			*pdu;
	struct nvme_tcp_queue	*queue;
	u32			data_len;
	u32			pdu_len;
	u32			pdu_sent;
	u32			h2cdata_left;
	u32			h2cdata_offset;
	u16			ttag;
	__le16			status;
	struct list_head	entry;
	struct llist_node	lentry;
	__le32			ddgst;

	struct bio		*curr_bio;
	struct iov_iter		iter;
	u32			data_recvd;

	/* send state */
	size_t			offset;
	size_t			data_sent;
	enum nvme_tcp_send_state state;

#ifdef NVME_TCP_BPF
	/* see "The struct_ops of a controller" */
	struct bpf_coro_link	held;
	bool			*arrive;
#endif
};

enum nvme_tcp_queue_flags {
	NVME_TCP_Q_ALLOCATED	= 0,
	NVME_TCP_Q_LIVE		= 1,
	NVME_TCP_Q_POLLING	= 2,
	NVME_TCP_Q_IO_CPU_SET	= 3,
	NVME_TCP_Q_TLS_RECORD	= 4,
};

#define NVME_TCP_OPT_NR_QUEUES(opts) ((opts)->nr_io_queues + \
	(opts)->nr_write_queues + (opts)->nr_poll_queues + 1)

enum nvme_tcp_recv_state {
	NVME_TCP_RECV_PDU = 0,
	NVME_TCP_RECV_DATA,
	NVME_TCP_RECV_DDGST,
};

struct nvme_tcp_ctrl;
struct nvme_tcp_exec;
struct nvme_tcp_queue {
	struct socket		*sock;
	struct work_struct	io_work;
	int			io_cpu;

	struct mutex		queue_lock;
	struct mutex		send_mutex;
	struct mutex		pf_cache_lock;
	struct llist_head	req_list;
	struct list_head	send_list;

	/* recv state */
	void			*pdu;
	int			pdu_remaining;
	int			pdu_offset;
	size_t			data_remaining;
	size_t			ddgst_remaining;
	unsigned int		nr_cqe;

	/* send state */
	struct nvme_tcp_request *request;

	u32			maxh2cdata;
	size_t			cmnd_capsule_len;
	struct nvme_tcp_ctrl	*ctrl;
	unsigned long		flags;
	bool			rd_enabled;

	bool			hdr_digest;
	bool			data_digest;
	bool			tls_enabled;
	u32			rcv_crc;
	u32			snd_crc;
	__le32			exp_ddgst;
	__le32			recv_ddgst;
	int                     tls_err;
	struct completion       tls_complete;
#ifdef NVME_TCP_BPF
	/*
	 * The binding of the queue to a BPF thread, or NULL, see "The work of a queue on a BPF
	 * thread". A kick reads it, behind nvme_tcp_exec_key and in a read section of RCU, and the
	 * binding is freed after RCU. bpf_nvme_tcp_bind() sets it. An unbind and the free of the
	 * queue clear it, and so does the work item that unbinds the queues of a thread whose body
	 * is over. Each of them holds nvme_tcp_exec_mutex.
	 *
	 * A kick that races with an unbind finds the binding or finds none. If it finds the
	 * binding, it marks the queue owed and wakes the thread. The thread runs no turn: the turns
	 * of the binding ended before the pointer was cleared. The unbind queues io_work a grace
	 * period after it cleared the pointer, and io_work does what that kick asked for. If the
	 * kick finds none, it queues io_work itself. A queue that stops keeps its binding until it
	 * is freed. A kick marks it owed, and no turn runs for a queue that is not live.
	 *
	 * The body of the thread ends before its queues are unbound. A kick in between finds the
	 * binding. It marks the queue owed and wakes a thread that runs no more turns, or it
	 * queues io_work if the task exits by then. The unbind queues io_work for the first.
	 *
	 * The pointer has the eight bytes that tls_err and its padding had, and tls_err has the
	 * padding after recv_ddgst. So no other field moved, and the queue has the size that it had.
	 * The fields around the pointer are written when a queue is set up and when it goes:
	 * tls_complete, pf_cache and the callbacks of the socket.
	 */
	struct nvme_tcp_exec __rcu *exec;
#endif
	struct page_frag_cache	pf_cache;

	void (*state_change)(struct sock *);
	void (*data_ready)(struct sock *);
	void (*write_space)(struct sock *);
};

static DEFINE_MUTEX(nvme_tcp_ctrl_mutex);
static LIST_HEAD_GUARDED(nvme_tcp_ctrl_list, nvme_tcp_ctrl_mutex);

struct nvme_tcp_queue_setup_ctx {
	struct nvme_ctrl	*ctrl;
	int			qid;
	int			*err;
};

struct nvme_tcp_ctrl {
	/* read only in the hot path */
	struct nvme_tcp_queue	*queues;
	struct blk_mq_tag_set	tag_set;

	/* other member variables */
	struct list_head	list
		__guarded_by(&nvme_tcp_ctrl_mutex);
	struct blk_mq_tag_set	admin_tag_set;
	struct sockaddr_storage addr;
	struct sockaddr_storage src_addr;
	struct nvme_ctrl	ctrl;

	struct work_struct	err_work;
	struct delayed_work	connect_work;
	struct nvme_tcp_request async_req;
	u32			io_queues[HCTX_MAX_TYPES];
	unsigned int		nr_allocated_queues;
	struct net		*net;
};

static struct workqueue_struct *nvme_tcp_wq;
static const struct blk_mq_ops nvme_tcp_mq_ops;
static const struct blk_mq_ops nvme_tcp_admin_mq_ops;
static int nvme_tcp_try_send(struct nvme_tcp_queue *queue);

#ifdef NVME_TCP_BPF
/* A struct_ops is entered with each request, see "The struct_ops of a controller". */
static DEFINE_STATIC_KEY_FALSE(nvme_tcp_ext_key);
/*
 * Programs had requests or the work of a queue since the module loaded, see
 * nvme_tcp_bpf_stop_queue().
 */
static DEFINE_STATIC_KEY_FALSE(nvme_tcp_bpf_key);
static void nvme_tcp_ext_arrive(struct request *rq, bool last);
static void nvme_tcp_bpf_stop_queue(struct nvme_tcp_queue *queue);
static void nvme_tcp_bpf_wait_queue(struct nvme_tcp_queue *queue);
static void nvme_tcp_ext_start_queue(struct nvme_tcp_queue *queue);
static void nvme_tcp_ext_bound(u32 ctrl, u32 qid, struct task_struct *task);
static bool nvme_tcp_ext_timeout(struct request *rq);
/* The work of some queue runs on a BPF thread, see "The work of a queue on a BPF thread". */
static DEFINE_STATIC_KEY_FALSE(nvme_tcp_exec_key);
static void nvme_tcp_exec_kick(struct work_struct *work);
static void nvme_tcp_exec_stop(struct nvme_tcp_queue *queue);
static void nvme_tcp_exec_free_ctrl(struct nvme_tcp_ctrl *ctrl);
#endif

/*
 * Have the work of the queue run: by io_work on io_cpu, or by the BPF thread that the queue is
 * bound to, which is woken instead. While no queue is bound, this is queue_work_on() behind a
 * jump label. nvme_tcp_exec_kick() queues io_work itself for a queue that is not bound. So the
 * call is the last thing on its path, and a tail call where queue_work_on() is one. It takes
 * what queue_work_on() takes last, so no other value is kept for it. The code around the call
 * stays as it was compiled while nothing is bound.
 */
static __always_inline void nvme_tcp_kick(struct nvme_tcp_queue *queue)
{
#ifdef NVME_TCP_BPF
	if (static_branch_unlikely(&nvme_tcp_exec_key)) {
		nvme_tcp_exec_kick(&queue->io_work);
		return;
	}
#endif
	queue_work_on(queue->io_cpu, nvme_tcp_wq, &queue->io_work);
}

#ifdef CONFIG_DEBUG_LOCK_ALLOC
/* lockdep can detect a circular dependency of the form
 *   sk_lock -> mmap_lock (page fault) -> fs locks -> sk_lock
 * because dependencies are tracked for both nvme-tcp and user contexts. Using
 * a separate class prevents lockdep from conflating nvme-tcp socket use with
 * user-space socket API use.
 */
static struct lock_class_key nvme_tcp_sk_key[2];
static struct lock_class_key nvme_tcp_slock_key[2];

static void nvme_tcp_reclassify_socket(struct socket *sock)
{
	struct sock *sk = sock->sk;

	if (WARN_ON_ONCE(!sock_allow_reclassification(sk)))
		return;

	switch (sk->sk_family) {
	case AF_INET:
		sock_lock_init_class_and_name(sk, "slock-AF_INET-NVME",
					      &nvme_tcp_slock_key[0],
					      "sk_lock-AF_INET-NVME",
					      &nvme_tcp_sk_key[0]);
		break;
	case AF_INET6:
		sock_lock_init_class_and_name(sk, "slock-AF_INET6-NVME",
					      &nvme_tcp_slock_key[1],
					      "sk_lock-AF_INET6-NVME",
					      &nvme_tcp_sk_key[1]);
		break;
	default:
		WARN_ON_ONCE(1);
	}
}
#else
static void nvme_tcp_reclassify_socket(struct socket *sock) { }
#endif

static inline struct nvme_tcp_ctrl *to_tcp_ctrl(struct nvme_ctrl *ctrl)
{
	return container_of(ctrl, struct nvme_tcp_ctrl, ctrl);
}

static inline int nvme_tcp_queue_id(struct nvme_tcp_queue *queue)
{
	return queue - queue->ctrl->queues;
}

static inline bool nvme_tcp_recv_pdu_supported(enum nvme_tcp_pdu_type type)
{
	switch (type) {
	case nvme_tcp_c2h_term:
	case nvme_tcp_c2h_data:
	case nvme_tcp_r2t:
	case nvme_tcp_rsp:
		return true;
	default:
		return false;
	}
}

/*
 * Check if the queue is TLS encrypted
 */
static inline bool nvme_tcp_queue_tls(struct nvme_tcp_queue *queue)
{
	if (!IS_ENABLED(CONFIG_NVME_TCP_TLS))
		return 0;

	return queue->tls_enabled;
}

/*
 * Check if TLS is configured for the controller.
 */
static inline bool nvme_tcp_tls_configured(struct nvme_ctrl *ctrl)
{
	if (!IS_ENABLED(CONFIG_NVME_TCP_TLS))
		return 0;

	return ctrl->opts->tls || ctrl->opts->concat;
}

static inline struct blk_mq_tags *nvme_tcp_tagset(struct nvme_tcp_queue *queue)
{
	u32 queue_idx = nvme_tcp_queue_id(queue);

	if (queue_idx == 0)
		return queue->ctrl->admin_tag_set.tags[queue_idx];
	return queue->ctrl->tag_set.tags[queue_idx - 1];
}

static inline u8 nvme_tcp_hdgst_len(struct nvme_tcp_queue *queue)
{
	return queue->hdr_digest ? NVME_TCP_DIGEST_LENGTH : 0;
}

static inline u8 nvme_tcp_ddgst_len(struct nvme_tcp_queue *queue)
{
	return queue->data_digest ? NVME_TCP_DIGEST_LENGTH : 0;
}

static inline void *nvme_tcp_req_cmd_pdu(struct nvme_tcp_request *req)
{
	return req->pdu;
}

static inline void *nvme_tcp_req_data_pdu(struct nvme_tcp_request *req)
{
	/* use the pdu space in the back for the data pdu */
	return req->pdu + sizeof(struct nvme_tcp_cmd_pdu) -
		sizeof(struct nvme_tcp_data_pdu);
}

static inline size_t nvme_tcp_inline_data_size(struct nvme_tcp_request *req)
{
	if (nvme_is_fabrics(req->req.cmd))
		return NVME_TCP_ADMIN_CCSZ;
	return req->queue->cmnd_capsule_len - sizeof(struct nvme_command);
}

static inline bool nvme_tcp_async_req(struct nvme_tcp_request *req)
{
	return req == &req->queue->ctrl->async_req;
}

static inline bool nvme_tcp_has_inline_data(struct nvme_tcp_request *req)
{
	struct request *rq;

	if (unlikely(nvme_tcp_async_req(req)))
		return false; /* async events don't have a request */

	rq = blk_mq_rq_from_pdu(req);

	return rq_data_dir(rq) == WRITE && req->data_len &&
		req->data_len <= nvme_tcp_inline_data_size(req);
}

static inline struct page *nvme_tcp_req_cur_page(struct nvme_tcp_request *req)
{
	return req->iter.bvec->bv_page;
}

static inline size_t nvme_tcp_req_cur_offset(struct nvme_tcp_request *req)
{
	return req->iter.bvec->bv_offset + req->iter.iov_offset;
}

static inline size_t nvme_tcp_req_cur_length(struct nvme_tcp_request *req)
{
	return min_t(size_t, iov_iter_single_seg_count(&req->iter),
			req->pdu_len - req->pdu_sent);
}

static inline size_t nvme_tcp_pdu_data_left(struct nvme_tcp_request *req)
{
	return rq_data_dir(blk_mq_rq_from_pdu(req)) == WRITE ?
			req->pdu_len - req->pdu_sent : 0;
}

static inline size_t nvme_tcp_pdu_last_send(struct nvme_tcp_request *req,
		int len)
{
	return nvme_tcp_pdu_data_left(req) <= len;
}

static void nvme_tcp_init_iter(struct nvme_tcp_request *req,
		unsigned int dir)
{
	struct request *rq = blk_mq_rq_from_pdu(req);

	if (rq->rq_flags & RQF_SPECIAL_PAYLOAD) {
		iov_iter_bvec(&req->iter, dir, &rq->special_vec, 1,
				blk_rq_payload_bytes(rq));
		req->iter.iov_offset = 0;
	} else {
		struct bio *bio = req->curr_bio;
		struct bvec_iter bi;
		struct bio_vec bv;
		int nr_bvec = 0;

		bio_for_each_bvec(bv, bio, bi)
			nr_bvec++;

		iov_iter_bvec(&req->iter, dir,
			__bvec_iter_bvec(bio->bi_io_vec, bio->bi_iter), nr_bvec,
			bio->bi_iter.bi_size);
		req->iter.iov_offset = bio->bi_iter.bi_offset;
	}
}

static inline void nvme_tcp_advance_req(struct nvme_tcp_request *req,
		int len)
{
	req->data_sent += len;
	req->pdu_sent += len;
	iov_iter_advance(&req->iter, len);
	if (!iov_iter_count(&req->iter) &&
	    req->data_sent < req->data_len) {
		req->curr_bio = req->curr_bio->bi_next;
		nvme_tcp_init_iter(req, ITER_SOURCE);
	}
}

static inline void nvme_tcp_send_all(struct nvme_tcp_queue *queue)
{
	int ret;

	/* drain the send queue as much as we can... */
	do {
		ret = nvme_tcp_try_send(queue);
	} while (ret > 0);
}

static inline bool nvme_tcp_queue_has_pending(struct nvme_tcp_queue *queue)
{
	return !list_empty(&queue->send_list) ||
		!llist_empty(&queue->req_list);
}

static inline bool nvme_tcp_queue_more(struct nvme_tcp_queue *queue)
{
	return !nvme_tcp_queue_tls(queue) &&
		nvme_tcp_queue_has_pending(queue);
}

static __always_inline void nvme_tcp_queue_request(struct nvme_tcp_request *req,
		bool last)
{
	struct nvme_tcp_queue *queue = req->queue;
	bool empty;

	empty = llist_add(&req->lentry, &queue->req_list) &&
		list_empty(&queue->send_list) && !queue->request;

	/*
	 * if we're the first on the send_list and we can try to send
	 * directly, otherwise queue io_work. Also, only do that if we
	 * are on the same cpu, so we don't introduce contention.
	 *
	 * TLS kTLS send takes ctx->tx_lock while blk_mq holds set->srcu.
	 * lockdep reports circular locking via elevator_lock.  Defer TLS
	 * sends to the io workqueue instead of inline from this path.
	 */
	if (queue->io_cpu == raw_smp_processor_id() &&
	    !nvme_tcp_queue_tls(queue) &&
	    empty && mutex_trylock(&queue->send_mutex)) {
		nvme_tcp_send_all(queue);
		mutex_unlock(&queue->send_mutex);
	}

	if (last && nvme_tcp_queue_has_pending(queue))
		nvme_tcp_kick(queue);
}

static void nvme_tcp_process_req_list(struct nvme_tcp_queue *queue)
{
	struct nvme_tcp_request *req;
	struct llist_node *node;

	for (node = llist_del_all(&queue->req_list); node; node = node->next) {
		req = llist_entry(node, struct nvme_tcp_request, lentry);
		list_add(&req->entry, &queue->send_list);
	}
}

static inline struct nvme_tcp_request *
nvme_tcp_fetch_request(struct nvme_tcp_queue *queue)
{
	struct nvme_tcp_request *req;

	req = list_first_entry_or_null(&queue->send_list,
			struct nvme_tcp_request, entry);
	if (!req) {
		nvme_tcp_process_req_list(queue);
		req = list_first_entry_or_null(&queue->send_list,
				struct nvme_tcp_request, entry);
		if (unlikely(!req))
			return NULL;
	}

	list_del_init(&req->entry);
	init_llist_node(&req->lentry);
	return req;
}

#define NVME_TCP_CRC_SEED (~0)

static inline void nvme_tcp_ddgst_update(u32 *crcp,
		struct page *page, size_t off, size_t len)
{
	page += off / PAGE_SIZE;
	off %= PAGE_SIZE;
	while (len) {
		const void *vaddr = kmap_local_page(page);
		size_t n = min(len, (size_t)PAGE_SIZE - off);

		*crcp = crc32c(*crcp, vaddr + off, n);
		kunmap_local(vaddr);
		page++;
		off = 0;
		len -= n;
	}
}

static inline __le32 nvme_tcp_ddgst_final(u32 crc)
{
	return cpu_to_le32(~crc);
}

static inline __le32 nvme_tcp_hdgst(const void *pdu, size_t len)
{
	return cpu_to_le32(~crc32c(NVME_TCP_CRC_SEED, pdu, len));
}

static inline void nvme_tcp_set_hdgst(void *pdu, size_t len)
{
	*(__le32 *)(pdu + len) = nvme_tcp_hdgst(pdu, len);
}

static int nvme_tcp_verify_hdgst(struct nvme_tcp_queue *queue,
		void *pdu, size_t pdu_len)
{
	struct nvme_tcp_hdr *hdr = pdu;
	__le32 recv_digest;
	__le32 exp_digest;

	if (unlikely(!(hdr->flags & NVME_TCP_F_HDGST))) {
		dev_err(queue->ctrl->ctrl.device,
			"queue %d: header digest flag is cleared\n",
			nvme_tcp_queue_id(queue));
		return -EPROTO;
	}

	recv_digest = *(__le32 *)(pdu + hdr->hlen);
	exp_digest = nvme_tcp_hdgst(pdu, pdu_len);
	if (recv_digest != exp_digest) {
		dev_err(queue->ctrl->ctrl.device,
			"header digest error: recv %#x expected %#x\n",
			le32_to_cpu(recv_digest), le32_to_cpu(exp_digest));
		return -EIO;
	}

	return 0;
}

static int nvme_tcp_check_ddgst(struct nvme_tcp_queue *queue, void *pdu)
{
	struct nvme_tcp_hdr *hdr = pdu;
	u8 digest_len = nvme_tcp_hdgst_len(queue);
	u32 len;

	len = le32_to_cpu(hdr->plen) - hdr->hlen -
		((hdr->flags & NVME_TCP_F_HDGST) ? digest_len : 0);

	if (unlikely(len && !(hdr->flags & NVME_TCP_F_DDGST))) {
		dev_err(queue->ctrl->ctrl.device,
			"queue %d: data digest flag is cleared\n",
		nvme_tcp_queue_id(queue));
		return -EPROTO;
	}
	queue->rcv_crc = NVME_TCP_CRC_SEED;

	return 0;
}

static void nvme_tcp_exit_request(struct blk_mq_tag_set *set,
		struct request *rq, unsigned int hctx_idx)
{
	struct nvme_tcp_request *req = blk_mq_rq_to_pdu(rq);

	page_frag_free(req->pdu);
}

static int nvme_tcp_init_request(struct blk_mq_tag_set *set,
		struct request *rq, unsigned int hctx_idx,
		int numa_node)
{
	struct nvme_tcp_ctrl *ctrl = to_tcp_ctrl(set->driver_data);
	struct nvme_tcp_request *req = blk_mq_rq_to_pdu(rq);
	struct nvme_tcp_cmd_pdu *pdu;
	int queue_idx = (set == &ctrl->tag_set) ? hctx_idx + 1 : 0;
	struct nvme_tcp_queue *queue = &ctrl->queues[queue_idx];
	u8 hdgst = nvme_tcp_hdgst_len(queue);

	mutex_lock(&queue->pf_cache_lock);
	req->pdu = page_frag_alloc(&queue->pf_cache,
		sizeof(struct nvme_tcp_cmd_pdu) + hdgst,
		GFP_KERNEL | __GFP_ZERO);
	mutex_unlock(&queue->pf_cache_lock);
	if (!req->pdu)
		return -ENOMEM;

	pdu = req->pdu;
	req->queue = queue;
	nvme_req(rq)->ctrl = &ctrl->ctrl;
	nvme_req(rq)->cmd = &pdu->cmd;
	init_llist_node(&req->lentry);
	INIT_LIST_HEAD(&req->entry);
#ifdef NVME_TCP_BPF
	memset(&req->held, 0, sizeof(req->held));
	req->arrive = NULL;
#endif

	return 0;
}

static int nvme_tcp_init_hctx(struct blk_mq_hw_ctx *hctx, void *data,
		unsigned int hctx_idx)
{
	struct nvme_tcp_ctrl *ctrl = to_tcp_ctrl(data);
	struct nvme_tcp_queue *queue = &ctrl->queues[hctx_idx + 1];

	hctx->driver_data = queue;
	return 0;
}

static int nvme_tcp_init_admin_hctx(struct blk_mq_hw_ctx *hctx, void *data,
		unsigned int hctx_idx)
{
	struct nvme_tcp_ctrl *ctrl = to_tcp_ctrl(data);
	struct nvme_tcp_queue *queue = &ctrl->queues[0];

	hctx->driver_data = queue;
	return 0;
}

static enum nvme_tcp_recv_state
nvme_tcp_recv_state(struct nvme_tcp_queue *queue)
{
	return  (queue->pdu_remaining) ? NVME_TCP_RECV_PDU :
		(queue->ddgst_remaining) ? NVME_TCP_RECV_DDGST :
		NVME_TCP_RECV_DATA;
}

static void nvme_tcp_init_recv_ctx(struct nvme_tcp_queue *queue)
{
	queue->pdu_remaining = sizeof(struct nvme_tcp_rsp_pdu) +
				nvme_tcp_hdgst_len(queue);
	queue->pdu_offset = 0;
	queue->data_remaining = -1;
	queue->ddgst_remaining = 0;
}

static void nvme_tcp_error_recovery(struct nvme_ctrl *ctrl)
{
	if (!nvme_change_ctrl_state(ctrl, NVME_CTRL_RESETTING))
		return;

	dev_warn(ctrl->device, "starting error recovery\n");
	queue_work(nvme_reset_wq, &to_tcp_ctrl(ctrl)->err_work);
}

/*
 * NVMe has no short read: a read that completes successfully must
 * have transferred everything it asked for.
 */
static bool nvme_tcp_data_in_short(struct nvme_tcp_queue *queue,
				   struct request *rq)
{
	struct nvme_tcp_request *req = blk_mq_rq_to_pdu(rq);

	if (le16_to_cpu(req->status) >> 1)
		return false;
	if (req_op(rq) != REQ_OP_READ || !req->data_len)
		return false;
	if (likely(req->data_recvd == req->data_len))
		return false;

	dev_err(queue->ctrl->ctrl.device,
		"queue %d tag %#x short data-in: got %u of %u\n",
		nvme_tcp_queue_id(queue), rq->tag,
		req->data_recvd, req->data_len);
	return true;
}

static int nvme_tcp_process_nvme_cqe(struct nvme_tcp_queue *queue,
		struct nvme_completion *cqe)
{
	struct nvme_tcp_request *req;
	struct request *rq;

	rq = nvme_find_rq(nvme_tcp_tagset(queue), cqe->command_id);
	if (!rq) {
		dev_err(queue->ctrl->ctrl.device,
			"got bad cqe.command_id %#x on queue %d\n",
			cqe->command_id, nvme_tcp_queue_id(queue));
		nvme_tcp_error_recovery(&queue->ctrl->ctrl);
		return -EINVAL;
	}

	req = blk_mq_rq_to_pdu(rq);
	if (req->status == cpu_to_le16(NVME_SC_SUCCESS))
		req->status = cqe->status;

	if (unlikely(nvme_tcp_data_in_short(queue, rq)))
		return -EPROTO;

	if (!nvme_try_complete_req(rq, req->status, cqe->result))
		nvme_complete_rq(rq);
	queue->nr_cqe++;

	return 0;
}

static int nvme_tcp_handle_c2h_data(struct nvme_tcp_queue *queue,
		struct nvme_tcp_data_pdu *pdu)
{
	struct nvme_tcp_request *req;
	struct request *rq;

	rq = nvme_find_rq(nvme_tcp_tagset(queue), pdu->command_id);
	if (!rq) {
		dev_err(queue->ctrl->ctrl.device,
			"got bad c2hdata.command_id %#x on queue %d\n",
			pdu->command_id, nvme_tcp_queue_id(queue));
		return -ENOENT;
	}

	if (rq_data_dir(rq) != READ) {
		dev_err(queue->ctrl->ctrl.device,
			"queue %d tag %#x unexpected data for a write\n",
			nvme_tcp_queue_id(queue), rq->tag);
		return -EPROTO;
	}

	req = blk_mq_rq_to_pdu(rq);
	if (!blk_rq_payload_bytes(rq) || !req->curr_bio || !req->data_len) {
		dev_err(queue->ctrl->ctrl.device,
			"queue %d tag %#x unexpected data\n",
			nvme_tcp_queue_id(queue), rq->tag);
		return -EIO;
	}

	queue->data_remaining = le32_to_cpu(pdu->data_length);

	if (pdu->hdr.flags & NVME_TCP_F_DATA_SUCCESS &&
	    unlikely(!(pdu->hdr.flags & NVME_TCP_F_DATA_LAST))) {
		dev_err(queue->ctrl->ctrl.device,
			"queue %d tag %#x SUCCESS set but not last PDU\n",
			nvme_tcp_queue_id(queue), rq->tag);
		nvme_tcp_error_recovery(&queue->ctrl->ctrl);
		return -EPROTO;
	}

	return 0;
}

static int nvme_tcp_handle_comp(struct nvme_tcp_queue *queue,
		struct nvme_tcp_rsp_pdu *pdu)
{
	struct nvme_completion *cqe = &pdu->cqe;
	int ret = 0;

	/*
	 * AEN requests are special as they don't time out and can
	 * survive any kind of queue freeze and often don't respond to
	 * aborts.  We don't even bother to allocate a struct request
	 * for them but rather special case them here.
	 */
	if (unlikely(nvme_is_aen_req(nvme_tcp_queue_id(queue),
				     cqe->command_id)))
		nvme_complete_async_event(&queue->ctrl->ctrl, cqe->status,
				&cqe->result);
	else
		ret = nvme_tcp_process_nvme_cqe(queue, cqe);

	return ret;
}

static void nvme_tcp_setup_h2c_data_pdu(struct nvme_tcp_request *req)
{
	struct nvme_tcp_data_pdu *data = nvme_tcp_req_data_pdu(req);
	struct nvme_tcp_queue *queue = req->queue;
	struct request *rq = blk_mq_rq_from_pdu(req);
	u32 h2cdata_sent = req->pdu_len;
	u8 hdgst = nvme_tcp_hdgst_len(queue);
	u8 ddgst = nvme_tcp_ddgst_len(queue);

	req->state = NVME_TCP_SEND_H2C_PDU;
	req->offset = 0;
	req->pdu_len = min(req->h2cdata_left, queue->maxh2cdata);
	req->pdu_sent = 0;
	req->h2cdata_left -= req->pdu_len;
	req->h2cdata_offset += h2cdata_sent;

	memset(data, 0, sizeof(*data));
	data->hdr.type = nvme_tcp_h2c_data;
	if (!req->h2cdata_left)
		data->hdr.flags = NVME_TCP_F_DATA_LAST;
	if (queue->hdr_digest)
		data->hdr.flags |= NVME_TCP_F_HDGST;
	if (queue->data_digest)
		data->hdr.flags |= NVME_TCP_F_DDGST;
	data->hdr.hlen = sizeof(*data);
	data->hdr.pdo = data->hdr.hlen + hdgst;
	data->hdr.plen =
		cpu_to_le32(data->hdr.hlen + hdgst + req->pdu_len + ddgst);
	data->ttag = req->ttag;
	data->command_id = nvme_cid(rq);
	data->data_offset = cpu_to_le32(req->h2cdata_offset);
	data->data_length = cpu_to_le32(req->pdu_len);
}

static int nvme_tcp_handle_r2t(struct nvme_tcp_queue *queue,
		struct nvme_tcp_r2t_pdu *pdu)
{
	struct nvme_tcp_request *req;
	struct request *rq;
	u32 r2t_length = le32_to_cpu(pdu->r2t_length);
	u32 r2t_offset = le32_to_cpu(pdu->r2t_offset);

	rq = nvme_find_rq(nvme_tcp_tagset(queue), pdu->command_id);
	if (!rq) {
		dev_err(queue->ctrl->ctrl.device,
			"got bad r2t.command_id %#x on queue %d\n",
			pdu->command_id, nvme_tcp_queue_id(queue));
		return -ENOENT;
	}
	req = blk_mq_rq_to_pdu(rq);

	if (unlikely(rq_data_dir(rq) != WRITE)) {
		dev_err(queue->ctrl->ctrl.device,
			"req %d unexpected r2t for a non-write command\n",
			rq->tag);
		return -EPROTO;
	}

	if (unlikely(!r2t_length)) {
		dev_err(queue->ctrl->ctrl.device,
			"req %d r2t len is %u, probably a bug...\n",
			rq->tag, r2t_length);
		return -EPROTO;
	}

	if (unlikely(req->data_sent + r2t_length > req->data_len)) {
		dev_err(queue->ctrl->ctrl.device,
			"req %d r2t len %u exceeded data len %u (%zu sent)\n",
			rq->tag, r2t_length, req->data_len, req->data_sent);
		return -EPROTO;
	}

	if (unlikely(r2t_offset != req->data_sent)) {
		dev_err(queue->ctrl->ctrl.device,
			"req %d unexpected r2t offset %u (expected %zu)\n",
			rq->tag, r2t_offset, req->data_sent);
		return -EPROTO;
	}

	if (llist_on_list(&req->lentry) ||
	    !list_empty(&req->entry)) {
		dev_err(queue->ctrl->ctrl.device,
			"req %d unexpected r2t while processing request\n",
			rq->tag);
		return -EPROTO;
	}

	req->pdu_len = 0;
	req->h2cdata_left = r2t_length;
	req->h2cdata_offset = r2t_offset;
	req->ttag = pdu->ttag;

	nvme_tcp_setup_h2c_data_pdu(req);

	llist_add(&req->lentry, &queue->req_list);
	queue_work_on(queue->io_cpu, nvme_tcp_wq, &queue->io_work);

	return 0;
}

static void nvme_tcp_handle_c2h_term(struct nvme_tcp_queue *queue,
		struct nvme_tcp_term_pdu *pdu)
{
	u16 fes;
	const char *msg;
	u32 plen = le32_to_cpu(pdu->hdr.plen);

	static const char * const msg_table[] = {
		[NVME_TCP_FES_INVALID_PDU_HDR] = "Invalid PDU Header Field",
		[NVME_TCP_FES_PDU_SEQ_ERR] = "PDU Sequence Error",
		[NVME_TCP_FES_HDR_DIGEST_ERR] = "Header Digest Error",
		[NVME_TCP_FES_DATA_OUT_OF_RANGE] = "Data Transfer Out Of Range",
		[NVME_TCP_FES_DATA_LIMIT_EXCEEDED] = "Data Transfer Limit Exceeded",
		[NVME_TCP_FES_UNSUPPORTED_PARAM] = "Unsupported Parameter",
	};

	if (plen < NVME_TCP_MIN_C2HTERM_PLEN ||
	    plen > NVME_TCP_MAX_C2HTERM_PLEN) {
		dev_err(queue->ctrl->ctrl.device,
			"Received a malformed C2HTermReq PDU (plen = %u)\n",
			plen);
		return;
	}

	fes = le16_to_cpu(pdu->fes);
	if (fes && fes < ARRAY_SIZE(msg_table))
		msg = msg_table[fes];
	else
		msg = "Unknown";

	dev_err(queue->ctrl->ctrl.device,
		"Received C2HTermReq (FES = %s)\n", msg);
}

static int nvme_tcp_recv_pdu(struct nvme_tcp_queue *queue, struct sk_buff *skb,
		unsigned int *offset, size_t *len)
{
	struct nvme_tcp_hdr *hdr;
	char *pdu = queue->pdu;
	size_t rcv_len = min_t(size_t, *len, queue->pdu_remaining);
	int ret;

	ret = skb_copy_bits(skb, *offset,
		&pdu[queue->pdu_offset], rcv_len);
	if (unlikely(ret))
		return ret;

	queue->pdu_remaining -= rcv_len;
	queue->pdu_offset += rcv_len;
	*offset += rcv_len;
	*len -= rcv_len;
	if (queue->pdu_remaining)
		return 0;

	hdr = queue->pdu;
	if (unlikely(hdr->hlen != sizeof(struct nvme_tcp_rsp_pdu))) {
		if (!nvme_tcp_recv_pdu_supported(hdr->type))
			goto unsupported_pdu;

		dev_err(queue->ctrl->ctrl.device,
			"pdu type %d has unexpected header length (%d)\n",
			hdr->type, hdr->hlen);
		return -EPROTO;
	}

	if (unlikely(hdr->type == nvme_tcp_c2h_term)) {
		/*
		 * C2HTermReq never includes Header or Data digests.
		 * Skip the checks.
		 */
		nvme_tcp_handle_c2h_term(queue, (void *)queue->pdu);
		return -EINVAL;
	}

	if (queue->hdr_digest) {
		ret = nvme_tcp_verify_hdgst(queue, queue->pdu, hdr->hlen);
		if (unlikely(ret))
			return ret;
	}


	if (queue->data_digest) {
		ret = nvme_tcp_check_ddgst(queue, queue->pdu);
		if (unlikely(ret))
			return ret;
	}

	switch (hdr->type) {
	case nvme_tcp_c2h_data:
		return nvme_tcp_handle_c2h_data(queue, (void *)queue->pdu);
	case nvme_tcp_rsp:
		nvme_tcp_init_recv_ctx(queue);
		return nvme_tcp_handle_comp(queue, (void *)queue->pdu);
	case nvme_tcp_r2t:
		nvme_tcp_init_recv_ctx(queue);
		return nvme_tcp_handle_r2t(queue, (void *)queue->pdu);
	default:
		goto unsupported_pdu;
	}

unsupported_pdu:
	dev_err(queue->ctrl->ctrl.device,
		"unsupported pdu type (%d)\n", hdr->type);
	return -EINVAL;
}

static inline void nvme_tcp_end_request(struct request *rq, u16 status)
{
	union nvme_result res = {};

	if (!nvme_try_complete_req(rq, cpu_to_le16(status << 1), res))
		nvme_complete_rq(rq);
}

static int nvme_tcp_recv_data(struct nvme_tcp_queue *queue, struct sk_buff *skb,
			      unsigned int *offset, size_t *len)
{
	struct nvme_tcp_data_pdu *pdu = (void *)queue->pdu;
	struct request *rq =
		nvme_cid_to_rq(nvme_tcp_tagset(queue), pdu->command_id);
	struct nvme_tcp_request *req = blk_mq_rq_to_pdu(rq);

	while (true) {
		int recv_len, ret;

		recv_len = min_t(size_t, *len, queue->data_remaining);
		if (!recv_len)
			break;

		if (!iov_iter_count(&req->iter)) {
			req->curr_bio = req->curr_bio->bi_next;

			/*
			 * If we don't have any bios it means the controller
			 * sent more data than we requested, hence error
			 */
			if (!req->curr_bio) {
				dev_err(queue->ctrl->ctrl.device,
					"queue %d no space in request %#x",
					nvme_tcp_queue_id(queue), rq->tag);
				nvme_tcp_init_recv_ctx(queue);
				return -EIO;
			}
			nvme_tcp_init_iter(req, ITER_DEST);
		}

		/* we can read only from what is left in this bio */
		recv_len = min_t(size_t, recv_len,
				iov_iter_count(&req->iter));

		if (queue->data_digest)
			ret = skb_copy_and_crc32c_datagram_iter(skb, *offset,
				&req->iter, recv_len, &queue->rcv_crc);
		else
			ret = skb_copy_datagram_iter(skb, *offset,
					&req->iter, recv_len);
		if (ret) {
			dev_err(queue->ctrl->ctrl.device,
				"queue %d failed to copy request %#x data",
				nvme_tcp_queue_id(queue), rq->tag);
			return ret;
		}

		*len -= recv_len;
		*offset += recv_len;
		queue->data_remaining -= recv_len;
		req->data_recvd += recv_len;
	}

	if (!queue->data_remaining) {
		if (queue->data_digest) {
			queue->exp_ddgst = nvme_tcp_ddgst_final(queue->rcv_crc);
			queue->ddgst_remaining = NVME_TCP_DIGEST_LENGTH;
		} else {
			if (pdu->hdr.flags & NVME_TCP_F_DATA_SUCCESS) {
				if (unlikely(nvme_tcp_data_in_short(queue, rq)))
					return -EPROTO;
				nvme_tcp_end_request(rq,
						le16_to_cpu(req->status));
				queue->nr_cqe++;
			}
			nvme_tcp_init_recv_ctx(queue);
		}
	}

	return 0;
}

static int nvme_tcp_recv_ddgst(struct nvme_tcp_queue *queue,
		struct sk_buff *skb, unsigned int *offset, size_t *len)
{
	struct nvme_tcp_data_pdu *pdu = (void *)queue->pdu;
	char *ddgst = (char *)&queue->recv_ddgst;
	size_t recv_len = min_t(size_t, *len, queue->ddgst_remaining);
	off_t off = NVME_TCP_DIGEST_LENGTH - queue->ddgst_remaining;
	int ret;

	ret = skb_copy_bits(skb, *offset, &ddgst[off], recv_len);
	if (unlikely(ret))
		return ret;

	queue->ddgst_remaining -= recv_len;
	*offset += recv_len;
	*len -= recv_len;
	if (queue->ddgst_remaining)
		return 0;

	if (queue->recv_ddgst != queue->exp_ddgst) {
		struct request *rq = nvme_cid_to_rq(nvme_tcp_tagset(queue),
					pdu->command_id);
		struct nvme_tcp_request *req = blk_mq_rq_to_pdu(rq);

		req->status = cpu_to_le16(NVME_SC_DATA_XFER_ERROR);

		dev_err(queue->ctrl->ctrl.device,
			"data digest error: recv %#x expected %#x\n",
			le32_to_cpu(queue->recv_ddgst),
			le32_to_cpu(queue->exp_ddgst));
	}

	if (pdu->hdr.flags & NVME_TCP_F_DATA_SUCCESS) {
		struct request *rq = nvme_cid_to_rq(nvme_tcp_tagset(queue),
					pdu->command_id);
		struct nvme_tcp_request *req = blk_mq_rq_to_pdu(rq);

		if (unlikely(nvme_tcp_data_in_short(queue, rq)))
			return -EPROTO;

		nvme_tcp_end_request(rq, le16_to_cpu(req->status));
		queue->nr_cqe++;
	}

	nvme_tcp_init_recv_ctx(queue);
	return 0;
}

static int nvme_tcp_recv_skb(read_descriptor_t *desc, struct sk_buff *skb,
			     unsigned int offset, size_t len)
{
	struct nvme_tcp_queue *queue = desc->arg.data;
	size_t consumed = len;
	int result;

	if (unlikely(!queue->rd_enabled))
		return -EFAULT;

	while (len) {
		switch (nvme_tcp_recv_state(queue)) {
		case NVME_TCP_RECV_PDU:
			result = nvme_tcp_recv_pdu(queue, skb, &offset, &len);
			break;
		case NVME_TCP_RECV_DATA:
			result = nvme_tcp_recv_data(queue, skb, &offset, &len);
			break;
		case NVME_TCP_RECV_DDGST:
			result = nvme_tcp_recv_ddgst(queue, skb, &offset, &len);
			break;
		default:
			result = -EFAULT;
		}
		if (result) {
			dev_err(queue->ctrl->ctrl.device,
				"receive failed:  %d\n", result);
			queue->rd_enabled = false;
			nvme_tcp_error_recovery(&queue->ctrl->ctrl);
			return result;
		}
	}

	return consumed;
}

static void nvme_tcp_data_ready(struct sock *sk)
{
	struct nvme_tcp_queue *queue;

	trace_sk_data_ready(sk);

	read_lock_bh(&sk->sk_callback_lock);
	queue = sk->sk_user_data;
	if (likely(queue && queue->rd_enabled) &&
	    !test_bit(NVME_TCP_Q_POLLING, &queue->flags))
		nvme_tcp_kick(queue);
	read_unlock_bh(&sk->sk_callback_lock);
}

static void nvme_tcp_write_space(struct sock *sk)
{
	struct nvme_tcp_queue *queue;

	read_lock_bh(&sk->sk_callback_lock);
	queue = sk->sk_user_data;
	if (likely(queue && sk_stream_is_writeable(sk))) {
		sk_clear_nospace(sk);
		/* Ensure pending TLS partial records are retried */
		if (nvme_tcp_queue_tls(queue))
			queue->write_space(sk);
		nvme_tcp_kick(queue);
	}
	read_unlock_bh(&sk->sk_callback_lock);
}

static void nvme_tcp_state_change(struct sock *sk)
{
	struct nvme_tcp_queue *queue;

	read_lock_bh(&sk->sk_callback_lock);
	queue = sk->sk_user_data;
	if (!queue)
		goto done;

	switch (sk->sk_state) {
	case TCP_CLOSE:
	case TCP_CLOSE_WAIT:
	case TCP_LAST_ACK:
	case TCP_FIN_WAIT1:
	case TCP_FIN_WAIT2:
		nvme_tcp_error_recovery(&queue->ctrl->ctrl);
		break;
	default:
		dev_info(queue->ctrl->ctrl.device,
			"queue %d socket state %d\n",
			nvme_tcp_queue_id(queue), sk->sk_state);
	}

	queue->state_change(sk);
done:
	read_unlock_bh(&sk->sk_callback_lock);
}

static inline void nvme_tcp_done_send_req(struct nvme_tcp_queue *queue)
{
	queue->request = NULL;
}

static void nvme_tcp_fail_request(struct nvme_tcp_request *req)
{
	if (nvme_tcp_async_req(req)) {
		union nvme_result res = {};

		nvme_complete_async_event(&req->queue->ctrl->ctrl,
				cpu_to_le16(NVME_SC_HOST_PATH_ERROR), &res);
	} else {
		nvme_tcp_end_request(blk_mq_rq_from_pdu(req),
				NVME_SC_HOST_PATH_ERROR);
	}
}

static int nvme_tcp_try_send_data(struct nvme_tcp_request *req)
{
	struct nvme_tcp_queue *queue = req->queue;
	int req_data_len = req->data_len;
	u32 h2cdata_left = req->h2cdata_left;

	while (true) {
		struct bio_vec bvec;
		struct msghdr msg = {
			.msg_flags = MSG_DONTWAIT | MSG_SPLICE_PAGES,
		};
		struct page *page = nvme_tcp_req_cur_page(req);
		size_t offset = nvme_tcp_req_cur_offset(req);
		size_t len = nvme_tcp_req_cur_length(req);
		bool last = nvme_tcp_pdu_last_send(req, len);
		int req_data_sent = req->data_sent;
		int ret;

		if (last && !queue->data_digest && !nvme_tcp_queue_more(queue))
			msg.msg_flags |= MSG_EOR;
		else
			msg.msg_flags |= MSG_MORE;

		if (!sendpages_ok(page, len, offset))
			msg.msg_flags &= ~MSG_SPLICE_PAGES;

		bvec_set_page(&bvec, page, len, offset);
		iov_iter_bvec(&msg.msg_iter, ITER_SOURCE, &bvec, 1, len);
		ret = sock_sendmsg(queue->sock, &msg);
		if (ret <= 0)
			return ret;

		if (queue->data_digest)
			nvme_tcp_ddgst_update(&queue->snd_crc, page,
					offset, ret);

		/*
		 * update the request iterator except for the last payload send
		 * in the request where we don't want to modify it as we may
		 * compete with the RX path completing the request.
		 */
		if (req_data_sent + ret < req_data_len)
			nvme_tcp_advance_req(req, ret);

		/* fully successful last send in current PDU */
		if (last && ret == len) {
			if (queue->data_digest) {
				req->ddgst =
					nvme_tcp_ddgst_final(queue->snd_crc);
				req->state = NVME_TCP_SEND_DDGST;
				req->offset = 0;
			} else {
				if (h2cdata_left)
					nvme_tcp_setup_h2c_data_pdu(req);
				else
					nvme_tcp_done_send_req(queue);
			}
			return 1;
		}
	}
	return -EAGAIN;
}

static int nvme_tcp_try_send_cmd_pdu(struct nvme_tcp_request *req)
{
	struct nvme_tcp_queue *queue = req->queue;
	struct nvme_tcp_cmd_pdu *pdu = nvme_tcp_req_cmd_pdu(req);
	struct bio_vec bvec;
	struct msghdr msg = { .msg_flags = MSG_DONTWAIT | MSG_SPLICE_PAGES, };
	bool inline_data = nvme_tcp_has_inline_data(req);
	u8 hdgst = nvme_tcp_hdgst_len(queue);
	int len = sizeof(*pdu) + hdgst - req->offset;
	int ret;

	if (inline_data || nvme_tcp_queue_more(queue))
		msg.msg_flags |= MSG_MORE;
	else
		msg.msg_flags |= MSG_EOR;

	if (queue->hdr_digest && !req->offset)
		nvme_tcp_set_hdgst(pdu, sizeof(*pdu));

	bvec_set_virt(&bvec, (void *)pdu + req->offset, len);
	iov_iter_bvec(&msg.msg_iter, ITER_SOURCE, &bvec, 1, len);
	ret = sock_sendmsg(queue->sock, &msg);
	if (unlikely(ret <= 0))
		return ret;

	len -= ret;
	if (!len) {
		if (inline_data) {
			req->state = NVME_TCP_SEND_DATA;
			if (queue->data_digest)
				queue->snd_crc = NVME_TCP_CRC_SEED;
		} else {
			nvme_tcp_done_send_req(queue);
		}
		return 1;
	}
	req->offset += ret;

	return -EAGAIN;
}

static int nvme_tcp_try_send_data_pdu(struct nvme_tcp_request *req)
{
	struct nvme_tcp_queue *queue = req->queue;
	struct nvme_tcp_data_pdu *pdu = nvme_tcp_req_data_pdu(req);
	struct bio_vec bvec;
	struct msghdr msg = { .msg_flags = MSG_DONTWAIT | MSG_MORE, };
	u8 hdgst = nvme_tcp_hdgst_len(queue);
	int len = sizeof(*pdu) - req->offset + hdgst;
	int ret;

	if (queue->hdr_digest && !req->offset)
		nvme_tcp_set_hdgst(pdu, sizeof(*pdu));

	if (!req->h2cdata_left)
		msg.msg_flags |= MSG_SPLICE_PAGES;

	bvec_set_virt(&bvec, (void *)pdu + req->offset, len);
	iov_iter_bvec(&msg.msg_iter, ITER_SOURCE, &bvec, 1, len);
	ret = sock_sendmsg(queue->sock, &msg);
	if (unlikely(ret <= 0))
		return ret;

	len -= ret;
	if (!len) {
		req->state = NVME_TCP_SEND_DATA;
		if (queue->data_digest)
			queue->snd_crc = NVME_TCP_CRC_SEED;
		return 1;
	}
	req->offset += ret;

	return -EAGAIN;
}

static int nvme_tcp_try_send_ddgst(struct nvme_tcp_request *req)
{
	struct nvme_tcp_queue *queue = req->queue;
	size_t offset = req->offset;
	u32 h2cdata_left = req->h2cdata_left;
	int ret;
	struct msghdr msg = { .msg_flags = MSG_DONTWAIT };
	struct kvec iov = {
		.iov_base = (u8 *)&req->ddgst + req->offset,
		.iov_len = NVME_TCP_DIGEST_LENGTH - req->offset
	};

	if (nvme_tcp_queue_more(queue))
		msg.msg_flags |= MSG_MORE;
	else
		msg.msg_flags |= MSG_EOR;

	ret = kernel_sendmsg(queue->sock, &msg, &iov, 1, iov.iov_len);
	if (unlikely(ret <= 0))
		return ret;

	if (offset + ret == NVME_TCP_DIGEST_LENGTH) {
		if (h2cdata_left)
			nvme_tcp_setup_h2c_data_pdu(req);
		else
			nvme_tcp_done_send_req(queue);
		return 1;
	}

	req->offset += ret;
	return -EAGAIN;
}

static int nvme_tcp_try_send(struct nvme_tcp_queue *queue)
{
	struct nvme_tcp_request *req;
	unsigned int noreclaim_flag;
	int ret = 1;

	if (!queue->request) {
		queue->request = nvme_tcp_fetch_request(queue);
		if (!queue->request)
			return 0;
	}
	req = queue->request;

	noreclaim_flag = memalloc_noreclaim_save();
	if (req->state == NVME_TCP_SEND_CMD_PDU) {
		ret = nvme_tcp_try_send_cmd_pdu(req);
		if (ret <= 0)
			goto done;
		if (!nvme_tcp_has_inline_data(req))
			goto out;
	}

	if (req->state == NVME_TCP_SEND_H2C_PDU) {
		ret = nvme_tcp_try_send_data_pdu(req);
		if (ret <= 0)
			goto done;
	}

	if (req->state == NVME_TCP_SEND_DATA) {
		ret = nvme_tcp_try_send_data(req);
		if (ret <= 0)
			goto done;
	}

	if (req->state == NVME_TCP_SEND_DDGST)
		ret = nvme_tcp_try_send_ddgst(req);
done:
	if (ret == -EAGAIN) {
		ret = 0;
	} else if (ret < 0) {
		dev_err(queue->ctrl->ctrl.device,
			"failed to send request %d\n", ret);
		nvme_tcp_fail_request(queue->request);
		nvme_tcp_done_send_req(queue);
	}
out:
	memalloc_noreclaim_restore(noreclaim_flag);
	return ret;
}

static int nvme_tcp_recv_tls_record(struct nvme_tcp_queue *queue);

static int nvme_tcp_try_recv(struct nvme_tcp_queue *queue)
{
	struct socket *sock = queue->sock;
	struct sock *sk = sock->sk;
	read_descriptor_t rd_desc;
	int consumed;

	rd_desc.arg.data = queue;
	rd_desc.count = 1;
	lock_sock(sk);
	queue->nr_cqe = 0;
	consumed = sock->ops->read_sock(sk, &rd_desc, nvme_tcp_recv_skb);
	/*
	 * kTLS cannot pass a TLS record without application data to
	 * nvme_tcp_recv_skb(). It returns -EINVAL and leaves the record at
	 * the head of the receive queue. recvmsg() takes the socket lock,
	 * so read the record without it.
	 */
	if (unlikely(consumed == -EINVAL && nvme_tcp_queue_tls(queue) &&
		     queue->rd_enabled)) {
		/*
		 * On a poll queue, nvme_tcp_poll() and nvme_tcp_io_work() can
		 * both get here for the same record. Only one of them reads it.
		 */
		if (test_and_set_bit(NVME_TCP_Q_TLS_RECORD, &queue->flags)) {
			consumed = 0;
		} else {
			release_sock(sk);
			consumed = nvme_tcp_recv_tls_record(queue);
			lock_sock(sk);
			clear_bit(NVME_TCP_Q_TLS_RECORD, &queue->flags);
		}
	}
	/*
	 * nvme_tcp_recv_skb() handles its own errors, so a queue that is
	 * still enabled failed inside read_sock() or while reading a TLS
	 * record. Handle it before release_sock() processes the backlog.
	 */
	if (unlikely(consumed < 0 && consumed != -EAGAIN &&
		     queue->rd_enabled)) {
		dev_err(queue->ctrl->ctrl.device,
			"queue %d: receive failed: %d\n",
			nvme_tcp_queue_id(queue), consumed);
		queue->rd_enabled = false;
		nvme_tcp_error_recovery(&queue->ctrl->ctrl);
	}
	release_sock(sk);
	return consumed == -EAGAIN ? 0 : consumed;
}

static void nvme_tcp_io_work(struct work_struct *w)
{
	struct nvme_tcp_queue *queue =
		container_of(w, struct nvme_tcp_queue, io_work);
	unsigned long deadline = jiffies + msecs_to_jiffies(1);

	do {
		bool pending = false;
		bool got_send_mutex = false;
		int result;

		if (mutex_trylock(&queue->send_mutex)) {
			got_send_mutex = true;
			result = nvme_tcp_try_send(queue);
			mutex_unlock(&queue->send_mutex);
			if (result > 0)
				pending = true;
			else if (unlikely(result < 0))
				break;
		}

		result = nvme_tcp_try_recv(queue);
		if (result > 0)
			pending = true;
		else if (unlikely(result < 0))
			return;

		/*
		 * did we get some space after spending time in recv?
		 * Only check this if we could take send_mutex. Otherwise
		 * the task holding it sends the requests and queues io_work
		 * again after it releases the mutex.
		 */
		if (got_send_mutex && nvme_tcp_queue_has_pending(queue) &&
		    sk_stream_is_writeable(queue->sock->sk))
			pending = true;

		if (!pending || !queue->rd_enabled)
			return;

	} while (!time_after(jiffies, deadline)); /* quota is exhausted */

	nvme_tcp_kick(queue);
}

static void nvme_tcp_free_async_req(struct nvme_tcp_ctrl *ctrl)
{
	struct nvme_tcp_request *async = &ctrl->async_req;

	page_frag_free(async->pdu);
}

static int nvme_tcp_alloc_async_req(struct nvme_tcp_ctrl *ctrl)
{
	struct nvme_tcp_queue *queue = &ctrl->queues[0];
	struct nvme_tcp_request *async = &ctrl->async_req;
	u8 hdgst = nvme_tcp_hdgst_len(queue);

	mutex_lock(&queue->pf_cache_lock);
	async->pdu = page_frag_alloc(&queue->pf_cache,
		sizeof(struct nvme_tcp_cmd_pdu) + hdgst,
		GFP_KERNEL | __GFP_ZERO);
	mutex_unlock(&queue->pf_cache_lock);
	if (!async->pdu)
		return -ENOMEM;

	async->queue = &ctrl->queues[0];
	return 0;
}

static void nvme_tcp_free_queue(struct nvme_ctrl *nctrl, int qid)
{
	struct nvme_tcp_ctrl *ctrl = to_tcp_ctrl(nctrl);
	struct nvme_tcp_queue *queue = &ctrl->queues[qid];
	unsigned int noio_flag;

	if (!test_and_clear_bit(NVME_TCP_Q_ALLOCATED, &queue->flags))
		return;

#ifdef NVME_TCP_BPF
	/* The binding to a BPF thread ends before the socket goes. */
	if (static_branch_unlikely(&nvme_tcp_exec_key))
		nvme_tcp_exec_stop(queue);
#endif
	page_frag_cache_drain(&queue->pf_cache);

	/**
	 * Prevent memory reclaim from triggering block I/O during socket
	 * teardown. The socket release path fput -> tcp_close ->
	 * tcp_disconnect -> tcp_send_active_reset may allocate memory, and
	 * allowing reclaim to issue I/O could deadlock if we're being called
	 * from block device teardown (e.g., del_gendisk -> elevator cleanup)
	 * which holds locks that the I/O completion path needs.
	 */
	noio_flag = memalloc_noio_save();

	/**
	 * Release the socket synchronously. During reset in
	 * nvme_reset_ctrl_work(), queue teardown is immediately followed by
	 * re-allocation. fput() defers socket cleanup to delayed_fput_work
	 * in workqueue context, which can race with new queue setup.
	 *
	 * Clear queue->sock under the queue lock so that a sysfs reader in
	 * nvme_tcp_get_address() either observes the NVME_TCP_Q_LIVE bit
	 * cleared or a still valid socket.  The queue lock itself is owned
	 * by the controller and only destroyed when the controller is
	 * freed, so readers blocked on it cannot race its teardown.
	 */
	mutex_lock(&queue->queue_lock);
	__fput_sync(queue->sock->file);
	queue->sock = NULL;
	mutex_unlock(&queue->queue_lock);
	memalloc_noio_restore(noio_flag);

	kfree(queue->pdu);
}

static int nvme_tcp_recv_tls_alert(struct nvme_tcp_queue *queue,
				   struct msghdr *msg, int len)
{
	struct sock *sk = queue->sock->sk;
	u8 level, description;

	if (len < 2) {
		dev_err(queue->ctrl->ctrl.device,
			"queue %d: truncated TLS alert\n",
			nvme_tcp_queue_id(queue));
		return -ENOTCONN;
	}

	/* tls_alert_recv() reads through the iterator */
	iov_iter_revert(&msg->msg_iter, len);
	tls_alert_recv(sk, msg, &level, &description);

	if (level == TLS_ALERT_LEVEL_FATAL) {
		dev_err(queue->ctrl->ctrl.device,
			"queue %d: fatal TLS alert %u\n",
			nvme_tcp_queue_id(queue), description);
		return -ENOTCONN;
	}

	/* a peer shutting down normally is not worth a warning */
	if (description == TLS_ALERT_DESC_CLOSE_NOTIFY)
		dev_dbg(queue->ctrl->ctrl.device,
			"queue %d: TLS close_notify\n",
			nvme_tcp_queue_id(queue));
	else
		dev_warn(queue->ctrl->ctrl.device,
			 "queue %d: TLS alert %u\n",
			 nvme_tcp_queue_id(queue), description);

	return 0;
}

/*
 * Read the rest of a TLS record whose first part was read into @msg.
 *
 * Returns the bytes read, or a negative errno.
 */
static int nvme_tcp_drain_tls_record(struct nvme_tcp_queue *queue,
				     struct msghdr *msg, int flags)
{
	u8 buf[NVME_TCP_TLS_REC_CHUNK];
	int ret, drained = 0;

	while (!(msg->msg_flags & MSG_EOR)) {
		struct kvec iov = {
			.iov_base = buf,
			.iov_len = sizeof(buf),
		};
		union nvme_tcp_tls_cmsg u = {};
		/* kTLS fails a control record read without a cmsg buffer */
		struct msghdr drain = {
			.msg_control = &u,
			.msg_controllen = sizeof(u),
		};

		ret = kernel_recvmsg(queue->sock, &drain, &iov, 1, sizeof(buf),
				     flags);
		if (ret <= 0) {
			pr_warn("queue %d: failed to drain TLS record: %d\n",
				nvme_tcp_queue_id(queue), ret);
			return ret ? : -ECONNRESET;
		}
		drained += ret;
		msg->msg_flags = drain.msg_flags;
	}

	return drained;
}

/*
 * Consume a TLS record without application data. The first @len bytes of
 * the record were read into @msg and @data.
 *
 * A KeyUpdate needs new keys that nothing here can supply. Other handshake
 * messages, such as a NewSessionTicket, are discarded.
 *
 * Returns the bytes read after the first @len, or a negative errno if the
 * connection cannot continue.
 */
static int nvme_tcp_consume_tls_record(struct nvme_tcp_queue *queue,
				       struct msghdr *msg, u8 ctype,
				       const u8 *data, int len, int flags)
{
	int ret;

	switch (ctype) {
	case TLS_RECORD_TYPE_HANDSHAKE:
		if (data[0] == TLS_HANDSHAKE_KEYUPDATE) {
			dev_err(queue->ctrl->ctrl.device,
				"queue %d: TLS KeyUpdate is not supported\n",
				nvme_tcp_queue_id(queue));
			return -EKEYEXPIRED;
		}
		break;
	case TLS_RECORD_TYPE_ALERT:
		ret = nvme_tcp_recv_tls_alert(queue, msg, len);
		if (ret)
			return ret;
		break;
	default:
		dev_err(queue->ctrl->ctrl.device,
			"queue %d: unexpected TLS record %u\n",
			nvme_tcp_queue_id(queue), ctype);
		return -EPROTO;
	}

	return nvme_tcp_drain_tls_record(queue, msg, flags);
}

/*
 * Read the TLS record that read_sock() could not pass to
 * nvme_tcp_recv_skb(). The caller must not hold the socket lock.
 *
 * Returns the bytes consumed, or a negative errno if the connection cannot
 * continue.
 */
static int nvme_tcp_recv_tls_record(struct nvme_tcp_queue *queue)
{
	u8 buf[NVME_TCP_TLS_REC_CHUNK];
	union nvme_tcp_tls_cmsg u = {};
	struct kvec iov = {
		.iov_base = buf,
		.iov_len = sizeof(buf),
	};
	struct msghdr msg = {
		.msg_control = &u,
		.msg_controllen = sizeof(u),
	};
	int len, ret;
	u8 ctype;

	len = kernel_recvmsg(queue->sock, &msg, &iov, 1, sizeof(buf),
			     MSG_DONTWAIT);
	if (len <= 0)
		goto fail;

	ctype = tls_get_record_type(queue->sock->sk, &u.cmsg);
	ret = nvme_tcp_consume_tls_record(queue, &msg, ctype, buf, len,
					  MSG_DONTWAIT);
	if (ret < 0) {
		len = ret;
		goto fail;
	}

	return len + ret;

fail:
	/* read_sock() left a whole record, so none of it can be missing */
	if (len == -EAGAIN)
		return -EPROTO;

	return len ? : -ECONNRESET;
}

/*
 * Receive the ICResp. Over TLS, skip the records that a peer may send
 * ahead of it.
 *
 * Returns the length received, or a negative errno.
 */
static int nvme_tcp_recv_icresp(struct nvme_tcp_queue *queue,
				struct nvme_tcp_icresp_pdu *icresp)
{
	union nvme_tcp_tls_cmsg u;
	struct msghdr msg;
	struct kvec iov;
	u8 ctype;
	int i, ret;

	for (i = 0; i < NVME_TCP_ICRESP_MAX_RECORDS; i++) {
		memset(&msg, 0, sizeof(msg));
		memset(&u, 0, sizeof(u));
		iov.iov_base = icresp;
		iov.iov_len = sizeof(*icresp);
		if (nvme_tcp_queue_tls(queue)) {
			msg.msg_control = &u;
			msg.msg_controllen = sizeof(u);
		}
		msg.msg_flags = MSG_WAITALL;
		ret = kernel_recvmsg(queue->sock, &msg, &iov, 1,
				     iov.iov_len, msg.msg_flags);
		if (ret <= 0 || !nvme_tcp_queue_tls(queue))
			return ret;

		ctype = tls_get_record_type(queue->sock->sk, &u.cmsg);
		if (ctype == TLS_RECORD_TYPE_DATA)
			return ret;

		/* the ICResp is in a later record */
		ret = nvme_tcp_consume_tls_record(queue, &msg, ctype,
						  (const u8 *)icresp, ret, 0);
		if (ret < 0)
			return ret;
	}

	pr_err("queue %d: too many TLS records before the ICResp\n",
	       nvme_tcp_queue_id(queue));
	return -EPROTO;
}

static int nvme_tcp_init_connection(struct nvme_tcp_queue *queue)
{
	struct nvme_tcp_icreq_pdu *icreq;
	struct nvme_tcp_icresp_pdu *icresp;
	struct msghdr msg = {};
	struct kvec iov;
	bool ctrl_hdgst, ctrl_ddgst;
	u32 maxh2cdata;
	int ret;

	icreq = kzalloc_obj(*icreq);
	if (!icreq)
		return -ENOMEM;

	icresp = kzalloc_obj(*icresp);
	if (!icresp) {
		ret = -ENOMEM;
		goto free_icreq;
	}

	icreq->hdr.type = nvme_tcp_icreq;
	icreq->hdr.hlen = sizeof(*icreq);
	icreq->hdr.pdo = 0;
	icreq->hdr.plen = cpu_to_le32(icreq->hdr.hlen);
	icreq->pfv = cpu_to_le16(NVME_TCP_PFV_1_0);
	icreq->maxr2t = 0; /* single inflight r2t supported */
	icreq->hpda = 0; /* no alignment constraint */
	if (queue->hdr_digest)
		icreq->digest |= NVME_TCP_HDR_DIGEST_ENABLE;
	if (queue->data_digest)
		icreq->digest |= NVME_TCP_DATA_DIGEST_ENABLE;

	iov.iov_base = icreq;
	iov.iov_len = sizeof(*icreq);
	ret = kernel_sendmsg(queue->sock, &msg, &iov, 1, iov.iov_len);
	if (ret < 0) {
		pr_warn("queue %d: failed to send icreq, error %d\n",
			nvme_tcp_queue_id(queue), ret);
		goto free_icresp;
	}

	ret = nvme_tcp_recv_icresp(queue, icresp);
	if (ret >= 0 && ret < sizeof(*icresp))
		ret = -ECONNRESET;
	if (ret < 0) {
		pr_warn("queue %d: failed to receive icresp, error %d\n",
			nvme_tcp_queue_id(queue), ret);
		goto free_icresp;
	}
	ret = -EINVAL;
	if (icresp->hdr.type != nvme_tcp_icresp) {
		pr_err("queue %d: bad type returned %d\n",
			nvme_tcp_queue_id(queue), icresp->hdr.type);
		goto free_icresp;
	}

	if (le32_to_cpu(icresp->hdr.plen) != sizeof(*icresp)) {
		pr_err("queue %d: bad pdu length returned %d\n",
			nvme_tcp_queue_id(queue), icresp->hdr.plen);
		goto free_icresp;
	}

	if (icresp->pfv != NVME_TCP_PFV_1_0) {
		pr_err("queue %d: bad pfv returned %d\n",
			nvme_tcp_queue_id(queue), icresp->pfv);
		goto free_icresp;
	}

	ctrl_ddgst = !!(icresp->digest & NVME_TCP_DATA_DIGEST_ENABLE);
	if ((queue->data_digest && !ctrl_ddgst) ||
	    (!queue->data_digest && ctrl_ddgst)) {
		pr_err("queue %d: data digest mismatch host: %s ctrl: %s\n",
			nvme_tcp_queue_id(queue),
			queue->data_digest ? "enabled" : "disabled",
			ctrl_ddgst ? "enabled" : "disabled");
		goto free_icresp;
	}

	ctrl_hdgst = !!(icresp->digest & NVME_TCP_HDR_DIGEST_ENABLE);
	if ((queue->hdr_digest && !ctrl_hdgst) ||
	    (!queue->hdr_digest && ctrl_hdgst)) {
		pr_err("queue %d: header digest mismatch host: %s ctrl: %s\n",
			nvme_tcp_queue_id(queue),
			queue->hdr_digest ? "enabled" : "disabled",
			ctrl_hdgst ? "enabled" : "disabled");
		goto free_icresp;
	}

	if (icresp->cpda != 0) {
		pr_err("queue %d: unsupported cpda returned %d\n",
			nvme_tcp_queue_id(queue), icresp->cpda);
		goto free_icresp;
	}

	maxh2cdata = le32_to_cpu(icresp->maxdata);
	if ((maxh2cdata % 4) || (maxh2cdata < NVME_TCP_MIN_MAXH2CDATA)) {
		pr_err("queue %d: invalid maxh2cdata returned %u\n",
		       nvme_tcp_queue_id(queue), maxh2cdata);
		goto free_icresp;
	}
	queue->maxh2cdata = maxh2cdata;

	ret = 0;
free_icresp:
	kfree(icresp);
free_icreq:
	kfree(icreq);
	return ret;
}

static bool nvme_tcp_admin_queue(struct nvme_tcp_queue *queue)
{
	return nvme_tcp_queue_id(queue) == 0;
}

static bool nvme_tcp_default_queue(struct nvme_tcp_queue *queue)
{
	struct nvme_tcp_ctrl *ctrl = queue->ctrl;
	int qid = nvme_tcp_queue_id(queue);

	return !nvme_tcp_admin_queue(queue) &&
		qid < 1 + ctrl->io_queues[HCTX_TYPE_DEFAULT];
}

static bool nvme_tcp_read_queue(struct nvme_tcp_queue *queue)
{
	struct nvme_tcp_ctrl *ctrl = queue->ctrl;
	int qid = nvme_tcp_queue_id(queue);

	return !nvme_tcp_admin_queue(queue) &&
		!nvme_tcp_default_queue(queue) &&
		qid < 1 + ctrl->io_queues[HCTX_TYPE_DEFAULT] +
			  ctrl->io_queues[HCTX_TYPE_READ];
}

static bool nvme_tcp_poll_queue(struct nvme_tcp_queue *queue)
{
	struct nvme_tcp_ctrl *ctrl = queue->ctrl;
	int qid = nvme_tcp_queue_id(queue);

	return !nvme_tcp_admin_queue(queue) &&
		!nvme_tcp_default_queue(queue) &&
		!nvme_tcp_read_queue(queue) &&
		qid < 1 + ctrl->io_queues[HCTX_TYPE_DEFAULT] +
			  ctrl->io_queues[HCTX_TYPE_READ] +
			  ctrl->io_queues[HCTX_TYPE_POLL];
}

/*
 * Track the number of queues assigned to each cpu using a global per-cpu
 * counter and select the least used cpu from the mq_map. Our goal is to spread
 * different controllers I/O threads across different cpu cores.
 *
 * Note that the accounting is not 100% perfect, but we don't need to be, we're
 * simply putting our best effort to select the best candidate cpu core that we
 * find at any given point.
 */
static void nvme_tcp_set_queue_io_cpu(struct nvme_tcp_queue *queue)
{
	struct nvme_tcp_ctrl *ctrl = queue->ctrl;
	struct blk_mq_tag_set *set = &ctrl->tag_set;
	int qid = nvme_tcp_queue_id(queue) - 1;
	unsigned int *mq_map = NULL;
	int cpu, min_queues = INT_MAX, io_cpu;

	if (wq_unbound)
		goto out;

	if (nvme_tcp_default_queue(queue))
		mq_map = set->map[HCTX_TYPE_DEFAULT].mq_map;
	else if (nvme_tcp_read_queue(queue))
		mq_map = set->map[HCTX_TYPE_READ].mq_map;
	else if (nvme_tcp_poll_queue(queue))
		mq_map = set->map[HCTX_TYPE_POLL].mq_map;

	if (WARN_ON(!mq_map))
		goto out;

	/* Search for the least used cpu from the mq_map */
	spin_lock(&nvme_tcp_cpu_queues_lock);
	io_cpu = WORK_CPU_UNBOUND;
	for_each_online_cpu(cpu) {
		int num_queues = nvme_tcp_cpu_queues[cpu];

		if (mq_map[cpu] != qid)
			continue;
		if (num_queues < min_queues) {
			io_cpu = cpu;
			min_queues = num_queues;
		}
	}
	if (io_cpu != WORK_CPU_UNBOUND) {
		queue->io_cpu = io_cpu;
		nvme_tcp_cpu_queues[io_cpu]++;
		set_bit(NVME_TCP_Q_IO_CPU_SET, &queue->flags);
	}
	spin_unlock(&nvme_tcp_cpu_queues_lock);
out:
	dev_dbg(ctrl->ctrl.device, "queue %d: using cpu %d\n",
		qid, queue->io_cpu);
}

static void nvme_tcp_tls_done(void *data, int status, key_serial_t pskid)
{
	struct nvme_tcp_queue *queue = data;
	struct nvme_tcp_ctrl *ctrl = queue->ctrl;
	int qid = nvme_tcp_queue_id(queue);
	struct key *tls_key;

	dev_dbg(ctrl->ctrl.device, "queue %d: TLS handshake done, key %x, status %d\n",
		qid, pskid, status);

	if (status) {
		queue->tls_err = status;
		goto out_complete;
	}

	tls_key = nvme_tls_key_lookup(pskid);
	if (IS_ERR(tls_key)) {
		dev_warn(ctrl->ctrl.device, "queue %d: Invalid key %x\n",
			 qid, pskid);
		queue->tls_err = -ENOKEY;
	} else {
		queue->tls_enabled = true;
		if (qid == 0)
			ctrl->ctrl.tls_pskid = key_serial(tls_key);
		key_put(tls_key);
		queue->tls_err = 0;
	}

out_complete:
	complete(&queue->tls_complete);
}

static int nvme_tcp_start_tls(struct nvme_ctrl *nctrl,
			      struct nvme_tcp_queue *queue,
			      key_serial_t pskid)
{
	int qid = nvme_tcp_queue_id(queue);
	int ret;
	long wait_ret;
	struct tls_handshake_args args;
	unsigned int timeout = READ_ONCE(tls_handshake_timeout);
	unsigned long tmo = (unsigned long)timeout * HZ;
	key_serial_t keyring = nvme_keyring_id();

	dev_dbg(nctrl->device, "queue %d: start TLS with key %x\n",
		qid, pskid);
	memset(&args, 0, sizeof(args));
	args.ta_sock = queue->sock;
	args.ta_done = nvme_tcp_tls_done;
	args.ta_data = queue;
	args.ta_my_peerids[0] = pskid;
	args.ta_num_peerids = 1;
	if (nctrl->opts->keyring)
		keyring = key_serial(nctrl->opts->keyring);
	args.ta_keyring = keyring;
	args.ta_timeout_ms = timeout * MSEC_PER_SEC;
	queue->tls_err = -EOPNOTSUPP;
	init_completion(&queue->tls_complete);
	ret = tls_client_hello_psk(&args, GFP_KERNEL);
	if (ret) {
		dev_err(nctrl->device, "queue %d: failed to start TLS: %d\n",
			qid, ret);
		return ret;
	}
	wait_ret = wait_for_completion_interruptible_timeout(&queue->tls_complete,
							     tmo);
	if (wait_ret <= 0) {
		ret = wait_ret < 0 ? -ERESTARTSYS : -ETIMEDOUT;

		dev_err(nctrl->device,
			"queue %d: TLS handshake failed, error %d\n",
			qid, ret);
		if (!tls_handshake_cancel(queue->sock->sk))
			wait_for_completion(&queue->tls_complete);
	} else {
		if (queue->tls_err) {
			dev_err(nctrl->device,
				"queue %d: TLS handshake complete, error %d\n",
				qid, queue->tls_err);
		} else {
			dev_dbg(nctrl->device,
				"queue %d: TLS handshake complete\n", qid);
		}
		ret = queue->tls_err;
	}
	return ret;
}

static void nvme_tcp_init_queue(struct nvme_tcp_ctrl *ctrl, int qid)
{
	struct nvme_tcp_queue *queue = &ctrl->queues[qid];

	queue->ctrl = ctrl;
	mutex_init(&queue->queue_lock);
	mutex_init(&queue->send_mutex);
	mutex_init(&queue->pf_cache_lock);
	INIT_WORK(&queue->io_work, nvme_tcp_io_work);
	queue->hdr_digest = ctrl->ctrl.opts->hdr_digest;
	queue->data_digest = ctrl->ctrl.opts->data_digest;
}

static void nvme_tcp_exit_queue(struct nvme_tcp_ctrl *ctrl, int qid)
{
	struct nvme_tcp_queue *queue = &ctrl->queues[qid];

	mutex_destroy(&queue->queue_lock);
	mutex_destroy(&queue->send_mutex);
	mutex_destroy(&queue->pf_cache_lock);
}

static int nvme_tcp_alloc_queue(struct nvme_ctrl *nctrl, int qid,
				key_serial_t pskid)
{
	struct nvme_tcp_ctrl *ctrl = to_tcp_ctrl(nctrl);
	struct nvme_tcp_queue *queue = &ctrl->queues[qid];
	int ret, rcv_pdu_size;
	struct file *sock_file;

	init_llist_head(&queue->req_list);
	INIT_LIST_HEAD(&queue->send_list);

	if (qid > 0)
		queue->cmnd_capsule_len = nctrl->ioccsz * 16;
	else
		queue->cmnd_capsule_len = sizeof(struct nvme_command) +
						NVME_TCP_ADMIN_CCSZ;

	ret = sock_create_kern(ctrl->net,
			ctrl->addr.ss_family, SOCK_STREAM,
			IPPROTO_TCP, &queue->sock);
	if (ret) {
		dev_err(nctrl->device,
			"failed to create socket: %d\n", ret);
		return ret;
	}

	sock_file = sock_alloc_file(queue->sock, O_CLOEXEC, NULL);
	if (IS_ERR(sock_file))
		return PTR_ERR(sock_file);

	sk_net_refcnt_upgrade(queue->sock->sk);

	/* Single syn retry */
	tcp_sock_set_syncnt(queue->sock->sk, 1);

	/* Set TCP no delay */
	tcp_sock_set_nodelay(queue->sock->sk);

	/*
	 * Cleanup whatever is sitting in the TCP transmit queue on socket
	 * close. This is done to prevent stale data from being sent should
	 * the network connection be restored before TCP times out.
	 */
	sock_no_linger(queue->sock->sk);

	if (so_priority > 0)
		sock_set_priority(queue->sock->sk, so_priority);

	/* Set socket type of service */
	if (nctrl->opts->tos >= 0)
		ip_sock_set_tos(queue->sock->sk, nctrl->opts->tos);

	/* Set 10 seconds timeout for icresp recvmsg */
	queue->sock->sk->sk_rcvtimeo = 10 * HZ;

	queue->sock->sk->sk_allocation = GFP_ATOMIC;
	queue->sock->sk->sk_use_task_frag = false;
	queue->io_cpu = WORK_CPU_UNBOUND;
	queue->request = NULL;
	queue->data_remaining = 0;
	queue->ddgst_remaining = 0;
	queue->pdu_remaining = 0;
	queue->pdu_offset = 0;
	sk_set_memalloc(queue->sock->sk);

	if (nctrl->opts->mask & NVMF_OPT_HOST_TRADDR) {
		ret = kernel_bind(queue->sock, (struct sockaddr_unsized *)&ctrl->src_addr,
			sizeof(ctrl->src_addr));
		if (ret) {
			dev_err(nctrl->device,
				"failed to bind queue %d socket %d\n",
				qid, ret);
			goto err_sock;
		}
	}

	if (nctrl->opts->mask & NVMF_OPT_HOST_IFACE) {
		char *iface = nctrl->opts->host_iface;
		sockptr_t optval = KERNEL_SOCKPTR(iface);

		ret = sock_setsockopt(queue->sock, SOL_SOCKET, SO_BINDTODEVICE,
				      optval, strlen(iface));
		if (ret) {
			dev_err(nctrl->device,
			  "failed to bind to interface %s queue %d err %d\n",
			  iface, qid, ret);
			goto err_sock;
		}
	}

	rcv_pdu_size = sizeof(struct nvme_tcp_rsp_pdu) +
			nvme_tcp_hdgst_len(queue);
	queue->pdu = kmalloc(rcv_pdu_size, GFP_KERNEL);
	if (!queue->pdu) {
		ret = -ENOMEM;
		goto err_sock;
	}

	dev_dbg(nctrl->device, "connecting queue %d\n",
			nvme_tcp_queue_id(queue));

	ret = kernel_connect(queue->sock, (struct sockaddr_unsized *)&ctrl->addr,
		sizeof(ctrl->addr), 0);
	if (ret) {
		dev_err(nctrl->device,
			"failed to connect socket: %d\n", ret);
		goto err_rcv_pdu;
	}

	/* If PSKs are configured try to start TLS */
	if (nvme_tcp_tls_configured(nctrl) && pskid) {
		ret = nvme_tcp_start_tls(nctrl, queue, pskid);
		if (ret)
			goto err_init_connect;
	}

	nvme_tcp_reclassify_socket(queue->sock);

	ret = nvme_tcp_init_connection(queue);
	if (ret)
		goto err_init_connect;

	set_bit(NVME_TCP_Q_ALLOCATED, &queue->flags);

	return 0;

err_init_connect:
	kernel_sock_shutdown(queue->sock, SHUT_RDWR);
err_rcv_pdu:
	kfree(queue->pdu);
err_sock:
	/* Use sync variant - see nvme_tcp_free_queue() for explanation */
	__fput_sync(queue->sock->file);
	queue->sock = NULL;
	return ret;
}

static void nvme_tcp_restore_sock_ops(struct nvme_tcp_queue *queue)
{
	struct socket *sock = queue->sock;

	write_lock_bh(&sock->sk->sk_callback_lock);
	sock->sk->sk_user_data  = NULL;
	sock->sk->sk_data_ready = queue->data_ready;
	sock->sk->sk_state_change = queue->state_change;
	sock->sk->sk_write_space  = queue->write_space;
	write_unlock_bh(&sock->sk->sk_callback_lock);
}

static void __nvme_tcp_stop_queue(struct nvme_tcp_queue *queue)
{
	kernel_sock_shutdown(queue->sock, SHUT_RDWR);
	nvme_tcp_restore_sock_ops(queue);
	cancel_work_sync(&queue->io_work);
}

static void nvme_tcp_stop_queue_nowait(struct nvme_ctrl *nctrl, int qid)
{
	struct nvme_tcp_ctrl *ctrl = to_tcp_ctrl(nctrl);
	struct nvme_tcp_queue *queue = &ctrl->queues[qid];

	if (!test_bit(NVME_TCP_Q_ALLOCATED, &queue->flags))
		return;

	if (test_and_clear_bit(NVME_TCP_Q_IO_CPU_SET, &queue->flags)) {
		spin_lock(&nvme_tcp_cpu_queues_lock);
		nvme_tcp_cpu_queues[queue->io_cpu]--;
		spin_unlock(&nvme_tcp_cpu_queues_lock);
	}

	mutex_lock(&queue->queue_lock);
	if (test_and_clear_bit(NVME_TCP_Q_LIVE, &queue->flags))
		__nvme_tcp_stop_queue(queue);
	/* Stopping the queue will disable TLS */
	queue->tls_enabled = false;
	mutex_unlock(&queue->queue_lock);
#ifdef NVME_TCP_BPF
	if (static_branch_unlikely(&nvme_tcp_bpf_key))
		nvme_tcp_bpf_stop_queue(queue);
#endif
}

static void nvme_tcp_wait_queue(struct nvme_ctrl *nctrl, int qid)
{
	struct nvme_tcp_ctrl *ctrl = to_tcp_ctrl(nctrl);
	struct nvme_tcp_queue *queue = &ctrl->queues[qid];
	int timeout = 100;

#ifdef NVME_TCP_BPF
	if (static_branch_unlikely(&nvme_tcp_bpf_key))
		nvme_tcp_bpf_wait_queue(queue);
#endif
	while (timeout > 0) {
		if (!test_bit(NVME_TCP_Q_ALLOCATED, &queue->flags) ||
		    !sk_wmem_alloc_get(queue->sock->sk))
			return;
		msleep(2);
		timeout -= 2;
	}
	dev_warn(nctrl->device,
		 "qid %d: timeout draining sock wmem allocation expired\n",
		 qid);
}

static void nvme_tcp_stop_queue(struct nvme_ctrl *nctrl, int qid)
{
	nvme_tcp_stop_queue_nowait(nctrl, qid);
	nvme_tcp_wait_queue(nctrl, qid);
}


static void nvme_tcp_setup_sock_ops(struct nvme_tcp_queue *queue)
{
	write_lock_bh(&queue->sock->sk->sk_callback_lock);
	queue->sock->sk->sk_user_data = queue;
	queue->state_change = queue->sock->sk->sk_state_change;
	queue->data_ready = queue->sock->sk->sk_data_ready;
	queue->write_space = queue->sock->sk->sk_write_space;
	queue->sock->sk->sk_data_ready = nvme_tcp_data_ready;
	queue->sock->sk->sk_state_change = nvme_tcp_state_change;
	queue->sock->sk->sk_write_space = nvme_tcp_write_space;
#ifdef CONFIG_NET_RX_BUSY_POLL
	queue->sock->sk->sk_ll_usec = 1;
#endif
	write_unlock_bh(&queue->sock->sk->sk_callback_lock);
}

static int nvme_tcp_start_queue(struct nvme_ctrl *nctrl, int idx)
{
	struct nvme_tcp_ctrl *ctrl = to_tcp_ctrl(nctrl);
	struct nvme_tcp_queue *queue = &ctrl->queues[idx];
	int ret;

	queue->rd_enabled = true;
	nvme_tcp_init_recv_ctx(queue);
	nvme_tcp_setup_sock_ops(queue);

	if (idx) {
		nvme_tcp_set_queue_io_cpu(queue);
		ret = nvmf_connect_io_queue(nctrl, idx);
	} else
		ret = nvmf_connect_admin_queue(nctrl);

	if (!ret) {
		set_bit(NVME_TCP_Q_LIVE, &queue->flags);
#ifdef NVME_TCP_BPF
		if (static_branch_unlikely(&nvme_tcp_ext_key))
			nvme_tcp_ext_start_queue(queue);
#endif
	} else {
		if (test_bit(NVME_TCP_Q_ALLOCATED, &queue->flags))
			__nvme_tcp_stop_queue(queue);
		dev_err(nctrl->device,
			"failed to connect queue: %d ret=%d\n", idx, ret);
	}
	return ret;
}

static void nvme_tcp_free_admin_queue(struct nvme_ctrl *ctrl)
{
	if (to_tcp_ctrl(ctrl)->async_req.pdu) {
		cancel_work_sync(&ctrl->async_event_work);
		nvme_tcp_free_async_req(to_tcp_ctrl(ctrl));
		to_tcp_ctrl(ctrl)->async_req.pdu = NULL;
	}

	nvme_tcp_free_queue(ctrl, 0);
}

static void nvme_tcp_free_io_queues(struct nvme_ctrl *ctrl)
{
	int i;

	for (i = 1; i < ctrl->queue_count; i++)
		nvme_tcp_free_queue(ctrl, i);
}

static void nvme_tcp_stop_io_queues(struct nvme_ctrl *ctrl)
{
	int i;

	for (i = 1; i < ctrl->queue_count; i++)
		nvme_tcp_stop_queue_nowait(ctrl, i);
	for (i = 1; i < ctrl->queue_count; i++)
		nvme_tcp_wait_queue(ctrl, i);
}

static int nvme_tcp_alloc_admin_queue(struct nvme_ctrl *ctrl)
{
	int ret;
	key_serial_t pskid = 0;

	if (nvme_tcp_tls_configured(ctrl)) {
		if (ctrl->opts->tls_key)
			pskid = key_serial(ctrl->opts->tls_key);
		else if (ctrl->opts->tls) {
			pskid = nvme_tls_psk_default(ctrl->opts->keyring,
						      ctrl->opts->host->nqn,
						      ctrl->opts->subsysnqn);
			if (!pskid) {
				dev_err(ctrl->device, "no valid PSK found\n");
				return -ENOKEY;
			}
		}
	}

	ret = nvme_tcp_alloc_queue(ctrl, 0, pskid);
	if (ret)
		return ret;

	ret = nvme_tcp_alloc_async_req(to_tcp_ctrl(ctrl));
	if (ret)
		goto out_free_queue;

	return 0;

out_free_queue:
	nvme_tcp_free_queue(ctrl, 0);
	return ret;
}

static int nvme_tcp_tls_check_psk(struct nvme_ctrl *ctrl)
{
	if (nvme_tcp_tls_configured(ctrl)) {
		if (ctrl->opts->concat) {
			/*
			 * The generated PSK is stored in the
			 * fabric options
			 */
			if (!ctrl->opts->tls_key) {
				dev_err(ctrl->device, "no PSK generated\n");
				return -ENOKEY;
			}
			if (ctrl->tls_pskid &&
			    ctrl->tls_pskid != key_serial(ctrl->opts->tls_key)) {
				dev_err(ctrl->device, "Stale PSK id %08x\n", ctrl->tls_pskid);
				ctrl->tls_pskid = 0;
			}
		} else if (!ctrl->tls_pskid) {
			dev_err(ctrl->device, "no PSK negotiated\n");
			return -ENOKEY;
		}
	}

	return 0;
}

static void nvme_tcp_setup_queue_async(void *data, async_cookie_t cookie)
{
	struct nvme_tcp_queue_setup_ctx *ctx = data;
	struct nvme_ctrl *ctrl = ctx->ctrl;
	int ret;

	ret = nvme_tcp_alloc_queue(ctrl, ctx->qid, ctrl->tls_pskid);
	if (ret)
		goto out_err;

	ret = nvme_tcp_start_queue(ctrl, ctx->qid);
	if (ret)
		goto out_err;

	return;

out_err:
	WRITE_ONCE(*ctx->err, ret);
}

static int nvme_tcp_setup_io_queues(struct nvme_ctrl *ctrl, unsigned int first,
		unsigned int last)
{
	ASYNC_DOMAIN_EXCLUSIVE(queue_domain);
	struct nvme_tcp_queue_setup_ctx *ctxs;
	int nr_queues = last - first;
	int err = 0, i, ret;

	if (first >= last)
		return 0;

	ctxs = kmalloc_objs(*ctxs, nr_queues);
	if (!ctxs)
		return -ENOMEM;

	for (i = 0; i < nr_queues; i++) {
		ctxs[i].ctrl = ctrl;
		ctxs[i].qid = first + i;
		ctxs[i].err = &err;
		async_schedule_domain(nvme_tcp_setup_queue_async, &ctxs[i],
				&queue_domain);
	}

	async_synchronize_full_domain(&queue_domain);
	kfree(ctxs);

	ret = READ_ONCE(err);
	if (ret)
		goto out_free_queues;

	return 0;

out_free_queues:
	for (i = first; i < last; i++) {
		struct nvme_tcp_queue *queue = &to_tcp_ctrl(ctrl)->queues[i];

		if (test_bit(NVME_TCP_Q_LIVE, &queue->flags))
			nvme_tcp_stop_queue(ctrl, i);
		if (test_bit(NVME_TCP_Q_ALLOCATED, &queue->flags))
			nvme_tcp_free_queue(ctrl, i);
	}

	return ret;
}

static int nvme_tcp_set_io_queue_count(struct nvme_ctrl *ctrl)
{
	unsigned int nr_io_queues;
	int ret;

	nr_io_queues = nvmf_nr_io_queues(ctrl->opts);
	ret = nvme_set_queue_count(ctrl, &nr_io_queues);
	if (ret)
		return ret;

	if (nr_io_queues == 0) {
		dev_err(ctrl->device,
			"unable to set any I/O queues\n");
		return -ENOMEM;
	}

	ctrl->queue_count = nr_io_queues + 1;
	dev_info(ctrl->device,
		"creating %d I/O queues.\n", nr_io_queues);

	nvmf_set_io_queues(ctrl->opts, nr_io_queues,
			   to_tcp_ctrl(ctrl)->io_queues);
	return 0;
}

static int nvme_tcp_configure_io_queues(struct nvme_ctrl *ctrl, bool new)
{
	int ret, nr_queues;

	ret = nvme_tcp_set_io_queue_count(ctrl);
	if (ret)
		return ret;

	ret = nvme_tcp_tls_check_psk(ctrl);
	if (ret)
		return ret;

	if (new) {
		ret = nvme_alloc_io_tag_set(ctrl, &to_tcp_ctrl(ctrl)->tag_set,
				&nvme_tcp_mq_ops,
				ctrl->opts->nr_poll_queues ? HCTX_MAX_TYPES : 2,
				sizeof(struct nvme_tcp_request));
		if (ret)
			goto out_free_io_queues;
	}

	/*
	 * Only setup IO queues for which we have allocated the tagset
	 * and limited it to the available queues. On reconnects, the
	 * queue number might have changed.
	 */
	nr_queues = min(ctrl->tagset->nr_hw_queues + 1, ctrl->queue_count);
	ret = nvme_tcp_setup_io_queues(ctrl, 1, nr_queues);
	if (ret)
		goto out_cleanup_connect_q;

	if (!new) {
		nvme_start_freeze(ctrl);
		nvme_unquiesce_io_queues(ctrl);
		if (!nvme_wait_freeze_timeout(ctrl)) {
			/*
			 * If we timed out waiting for freeze we are likely to
			 * be stuck.  Fail the controller initialization just
			 * to be safe.
			 */
			ret = -ENODEV;
			nvme_unfreeze(ctrl);
			goto out_wait_freeze_timed_out;
		}
		blk_mq_update_nr_hw_queues(ctrl->tagset,
			ctrl->queue_count - 1);
		nvme_unfreeze(ctrl);
	}

	/*
	 * If the number of queues has increased (reconnect case)
	 * setup all new queues now.
	 */
	ret = nvme_tcp_setup_io_queues(ctrl, nr_queues,
				       ctrl->tagset->nr_hw_queues + 1);
	if (ret)
		goto out_wait_freeze_timed_out;

	return 0;

out_wait_freeze_timed_out:
	nvme_quiesce_io_queues(ctrl);
	nvme_sync_io_queues(ctrl);
	nvme_tcp_stop_io_queues(ctrl);
out_cleanup_connect_q:
	nvme_cancel_tagset(ctrl);
	if (new)
		nvme_remove_io_tag_set(ctrl);
out_free_io_queues:
	nvme_tcp_free_io_queues(ctrl);
	return ret;
}

static int nvme_tcp_configure_admin_queue(struct nvme_ctrl *ctrl, bool new)
{
	int error;

	error = nvme_tcp_alloc_admin_queue(ctrl);
	if (error)
		return error;

	if (new) {
		error = nvme_alloc_admin_tag_set(ctrl,
				&to_tcp_ctrl(ctrl)->admin_tag_set,
				&nvme_tcp_admin_mq_ops,
				sizeof(struct nvme_tcp_request));
		if (error)
			goto out_free_queue;
	}

	error = nvme_tcp_start_queue(ctrl, 0);
	if (error)
		goto out_cleanup_tagset;

	if (ctrl->opts->concat && !ctrl->tls_pskid)
		return 0;

	error = nvme_enable_ctrl(ctrl);
	if (error)
		goto out_stop_queue;

	nvme_unquiesce_admin_queue(ctrl);

	error = nvme_init_ctrl_finish(ctrl, false);
	if (error)
		goto out_quiesce_queue;

	return 0;

out_quiesce_queue:
	nvme_quiesce_admin_queue(ctrl);
	blk_sync_queue(ctrl->admin_q);
out_stop_queue:
	nvme_tcp_stop_queue(ctrl, 0);
	nvme_cancel_admin_tagset(ctrl);
out_cleanup_tagset:
	if (new)
		nvme_remove_admin_tag_set(ctrl);
out_free_queue:
	nvme_tcp_free_admin_queue(ctrl);
	return error;
}

static void nvme_tcp_teardown_admin_queue(struct nvme_ctrl *ctrl,
		bool remove)
{
	nvme_quiesce_admin_queue(ctrl);
	blk_sync_queue(ctrl->admin_q);
	nvme_tcp_stop_queue(ctrl, 0);
	nvme_cancel_admin_tagset(ctrl);
	if (remove) {
		nvme_unquiesce_admin_queue(ctrl);
		nvme_remove_admin_tag_set(ctrl);
	}
	nvme_tcp_free_admin_queue(ctrl);
	if (ctrl->tls_pskid) {
		dev_dbg(ctrl->device, "Wipe negotiated TLS_PSK %08x\n",
			ctrl->tls_pskid);
		ctrl->tls_pskid = 0;
	}
}

static void nvme_tcp_teardown_io_queues(struct nvme_ctrl *ctrl,
		bool remove)
{
	if (ctrl->queue_count <= 1)
		return;
	nvme_quiesce_io_queues(ctrl);
	nvme_sync_io_queues(ctrl);
	nvme_tcp_stop_io_queues(ctrl);
	nvme_cancel_tagset(ctrl);
	if (remove) {
		nvme_unquiesce_io_queues(ctrl);
		nvme_remove_io_tag_set(ctrl);
	}
	nvme_tcp_free_io_queues(ctrl);
}

static void nvme_tcp_reconnect_or_remove(struct nvme_ctrl *ctrl,
		int status)
{
	enum nvme_ctrl_state state = nvme_ctrl_state(ctrl);

	/* If we are resetting/deleting then do nothing */
	if (state != NVME_CTRL_CONNECTING) {
		WARN_ON_ONCE(state == NVME_CTRL_NEW || state == NVME_CTRL_LIVE);
		return;
	}

	if (nvmf_should_reconnect(ctrl, status)) {
		dev_info(ctrl->device, "Reconnecting in %d seconds...\n",
			ctrl->opts->reconnect_delay);
		queue_delayed_work(nvme_wq, &to_tcp_ctrl(ctrl)->connect_work,
				ctrl->opts->reconnect_delay * HZ);
	} else {
		dev_info(ctrl->device, "Removing controller (%d)...\n",
			 status);
		nvme_delete_ctrl(ctrl);
	}
}

/*
 * The TLS key is set by secure concatenation after negotiation has been
 * completed on the admin queue. We need to revoke the key when:
 * - concatenation is enabled (otherwise it's a static key set by the user)
 * and
 * - the generated key is present in ctrl->tls_key (otherwise there's nothing
 *   to revoke)
 * and
 * - a valid PSK key ID has been set in ctrl->tls_pskid (otherwise TLS
 *   negotiation has not run).
 *
 * We cannot always revoke the key as nvme_tcp_alloc_admin_queue() is called
 * twice during secure concatenation, once on a 'normal' connection to run the
 * DH-HMAC-CHAP negotiation (which generates the key, so it _must not_ be set),
 * and once after the negotiation (which uses the key, so it _must_ be set).
 */
static bool nvme_tcp_key_revoke_needed(struct nvme_ctrl *ctrl)
{
	return ctrl->opts->concat && ctrl->opts->tls_key && ctrl->tls_pskid;
}

static int nvme_tcp_setup_ctrl(struct nvme_ctrl *ctrl, bool new)
{
	struct nvmf_ctrl_options *opts = ctrl->opts;
	int ret;

	ret = nvme_tcp_configure_admin_queue(ctrl, new);
	if (ret)
		return ret;

	if (ctrl->opts->concat && !ctrl->tls_pskid) {
		/* See comments for nvme_tcp_key_revoke_needed() */
		dev_dbg(ctrl->device, "restart admin queue for secure concatenation\n");
		nvme_stop_keep_alive(ctrl);
		nvme_tcp_teardown_admin_queue(ctrl, false);
		ret = nvme_tcp_configure_admin_queue(ctrl, false);
		if (ret)
			goto destroy_admin;
	}

	if (ctrl->icdoff) {
		ret = -EOPNOTSUPP;
		dev_err(ctrl->device, "icdoff is not supported!\n");
		goto destroy_admin;
	}

	if (!nvme_ctrl_sgl_supported(ctrl)) {
		ret = -EOPNOTSUPP;
		dev_err(ctrl->device, "Mandatory sgls are not supported!\n");
		goto destroy_admin;
	}

	if (opts->queue_size > ctrl->sqsize + 1)
		dev_warn(ctrl->device,
			"queue_size %zu > ctrl sqsize %u, clamping down\n",
			opts->queue_size, ctrl->sqsize + 1);

	if (ctrl->sqsize + 1 > ctrl->maxcmd) {
		dev_warn(ctrl->device,
			"sqsize %u > ctrl maxcmd %u, clamping down\n",
			ctrl->sqsize + 1, ctrl->maxcmd);
		ctrl->sqsize = ctrl->maxcmd - 1;
	}

	if (ctrl->queue_count > 1) {
		ret = nvme_tcp_configure_io_queues(ctrl, new);
		if (ret)
			goto destroy_admin;
	}

	if (!nvme_change_ctrl_state(ctrl, NVME_CTRL_LIVE)) {
		/*
		 * state change failure is ok if we started ctrl delete,
		 * unless we're during creation of a new controller to
		 * avoid races with teardown flow.
		 */
		enum nvme_ctrl_state state = nvme_ctrl_state(ctrl);

		WARN_ON_ONCE(state != NVME_CTRL_DELETING &&
			     state != NVME_CTRL_DELETING_NOIO);
		WARN_ON_ONCE(new);
		ret = -EINVAL;
		goto destroy_io;
	}

	nvme_start_ctrl(ctrl);
	return 0;

destroy_io:
	if (ctrl->queue_count > 1) {
		nvme_quiesce_io_queues(ctrl);
		nvme_sync_io_queues(ctrl);
		nvme_tcp_stop_io_queues(ctrl);
		nvme_cancel_tagset(ctrl);
		if (new)
			nvme_remove_io_tag_set(ctrl);
		nvme_tcp_free_io_queues(ctrl);
	}
destroy_admin:
	nvme_stop_keep_alive(ctrl);
	nvme_tcp_teardown_admin_queue(ctrl, new);
	return ret;
}

static void nvme_tcp_reconnect_ctrl_work(struct work_struct *work)
{
	struct nvme_tcp_ctrl *tcp_ctrl = container_of(to_delayed_work(work),
			struct nvme_tcp_ctrl, connect_work);
	struct nvme_ctrl *ctrl = &tcp_ctrl->ctrl;
	int ret;

	++ctrl->nr_reconnects;

	ret = nvme_tcp_setup_ctrl(ctrl, false);
	if (ret)
		goto requeue;

	dev_info(ctrl->device, "Successfully reconnected (attempt %d/%d)\n",
		 ctrl->nr_reconnects, ctrl->opts->max_reconnects);

	/* accumulate reconnect attempts before resetting it to zero */
	atomic_long_add(ctrl->nr_reconnects, &ctrl->acc_reconnects);
	ctrl->nr_reconnects = 0;

	return;

requeue:
	dev_info(ctrl->device, "Failed reconnect attempt %d/%d\n",
		 ctrl->nr_reconnects, ctrl->opts->max_reconnects);
	nvme_tcp_reconnect_or_remove(ctrl, ret);
}

static void nvme_tcp_error_recovery_work(struct work_struct *work)
{
	struct nvme_tcp_ctrl *tcp_ctrl = container_of(work,
				struct nvme_tcp_ctrl, err_work);
	struct nvme_ctrl *ctrl = &tcp_ctrl->ctrl;

	if (nvme_tcp_key_revoke_needed(ctrl))
		nvme_auth_revoke_tls_key(ctrl);
	nvme_stop_keep_alive(ctrl);
	flush_work(&ctrl->async_event_work);
	nvme_tcp_teardown_io_queues(ctrl, false);
	/* unquiesce to fail fast pending requests */
	nvme_unquiesce_io_queues(ctrl);
	nvme_tcp_teardown_admin_queue(ctrl, false);
	nvme_unquiesce_admin_queue(ctrl);
	nvme_auth_stop(ctrl);

	if (!nvme_change_ctrl_state(ctrl, NVME_CTRL_CONNECTING)) {
		/* state change failure is ok if we started ctrl delete */
		enum nvme_ctrl_state state = nvme_ctrl_state(ctrl);

		WARN_ON_ONCE(state != NVME_CTRL_DELETING &&
			     state != NVME_CTRL_DELETING_NOIO);
		return;
	}

	nvme_tcp_reconnect_or_remove(ctrl, 0);
}

static void nvme_tcp_teardown_ctrl(struct nvme_ctrl *ctrl, bool shutdown)
{
	nvme_tcp_teardown_io_queues(ctrl, shutdown);
	nvme_quiesce_admin_queue(ctrl);
	nvme_disable_ctrl(ctrl, shutdown);
	nvme_tcp_teardown_admin_queue(ctrl, shutdown);
}

static void nvme_tcp_delete_ctrl(struct nvme_ctrl *ctrl)
{
	nvme_tcp_teardown_ctrl(ctrl, true);
}

static void nvme_reset_ctrl_work(struct work_struct *work)
{
	struct nvme_ctrl *ctrl =
		container_of(work, struct nvme_ctrl, reset_work);
	int ret;

	if (nvme_tcp_key_revoke_needed(ctrl))
		nvme_auth_revoke_tls_key(ctrl);
	nvme_stop_ctrl(ctrl);
	nvme_tcp_teardown_ctrl(ctrl, false);

	if (!nvme_change_ctrl_state(ctrl, NVME_CTRL_CONNECTING)) {
		/* state change failure is ok if we started ctrl delete */
		enum nvme_ctrl_state state = nvme_ctrl_state(ctrl);

		WARN_ON_ONCE(state != NVME_CTRL_DELETING &&
			     state != NVME_CTRL_DELETING_NOIO);
		return;
	}

	ret = nvme_tcp_setup_ctrl(ctrl, false);
	if (ret)
		goto out_fail;

	return;

out_fail:
	++ctrl->nr_reconnects;
	nvme_tcp_reconnect_or_remove(ctrl, ret);
}

static void nvme_tcp_stop_ctrl(struct nvme_ctrl *ctrl)
{
	flush_work(&to_tcp_ctrl(ctrl)->err_work);
	cancel_delayed_work_sync(&to_tcp_ctrl(ctrl)->connect_work);
}

static void nvme_tcp_free_ctrl(struct nvme_ctrl *nctrl)
{
	struct nvme_tcp_ctrl *ctrl = to_tcp_ctrl(nctrl);
	unsigned int i;

	if (list_empty_careful(&ctrl->list))
		goto free_ctrl;

	mutex_lock(&nvme_tcp_ctrl_mutex);
	list_del(&ctrl->list);
	mutex_unlock(&nvme_tcp_ctrl_mutex);

	nvmf_free_options(nctrl->opts);
free_ctrl:
	put_net(ctrl->net);
#ifdef NVME_TCP_BPF
	if (static_branch_unlikely(&nvme_tcp_exec_key))
		nvme_tcp_exec_free_ctrl(ctrl);
#endif
	for (i = 0; i < ctrl->nr_allocated_queues; i++)
		nvme_tcp_exit_queue(ctrl, i);
	kfree(ctrl->queues);
	kfree(ctrl);
}

static void nvme_tcp_set_sg_null(struct nvme_command *c)
{
	struct nvme_sgl_desc *sg = &c->common.dptr.sgl;

	sg->addr = 0;
	sg->length = 0;
	sg->type = (NVME_TRANSPORT_SGL_DATA_DESC << 4) |
			NVME_SGL_FMT_TRANSPORT_A;
}

static void nvme_tcp_set_sg_inline(struct nvme_tcp_queue *queue,
		struct nvme_command *c, u32 data_len)
{
	struct nvme_sgl_desc *sg = &c->common.dptr.sgl;

	sg->addr = cpu_to_le64(queue->ctrl->ctrl.icdoff);
	sg->length = cpu_to_le32(data_len);
	sg->type = (NVME_SGL_FMT_DATA_DESC << 4) | NVME_SGL_FMT_OFFSET;
}

static void nvme_tcp_set_sg_host_data(struct nvme_command *c,
		u32 data_len)
{
	struct nvme_sgl_desc *sg = &c->common.dptr.sgl;

	sg->addr = 0;
	sg->length = cpu_to_le32(data_len);
	sg->type = (NVME_TRANSPORT_SGL_DATA_DESC << 4) |
			NVME_SGL_FMT_TRANSPORT_A;
}

static void nvme_tcp_submit_async_event(struct nvme_ctrl *arg)
{
	struct nvme_tcp_ctrl *ctrl = to_tcp_ctrl(arg);
	struct nvme_tcp_queue *queue = &ctrl->queues[0];
	struct nvme_tcp_cmd_pdu *pdu = ctrl->async_req.pdu;
	struct nvme_command *cmd = &pdu->cmd;
	u8 hdgst = nvme_tcp_hdgst_len(queue);

	memset(pdu, 0, sizeof(*pdu));
	pdu->hdr.type = nvme_tcp_cmd;
	if (queue->hdr_digest)
		pdu->hdr.flags |= NVME_TCP_F_HDGST;
	pdu->hdr.hlen = sizeof(*pdu);
	pdu->hdr.plen = cpu_to_le32(pdu->hdr.hlen + hdgst);

	cmd->common.opcode = nvme_admin_async_event;
	cmd->common.command_id = NVME_AQ_BLK_MQ_DEPTH;
	cmd->common.flags |= NVME_CMD_SGL_METABUF;
	nvme_tcp_set_sg_null(cmd);

	ctrl->async_req.state = NVME_TCP_SEND_CMD_PDU;
	ctrl->async_req.offset = 0;
	ctrl->async_req.curr_bio = NULL;
	ctrl->async_req.data_len = 0;
	init_llist_node(&ctrl->async_req.lentry);
	INIT_LIST_HEAD(&ctrl->async_req.entry);

	nvme_tcp_queue_request(&ctrl->async_req, true);
}

static void nvme_tcp_complete_timed_out(struct request *rq)
{
	struct nvme_tcp_request *req = blk_mq_rq_to_pdu(rq);
	struct nvme_ctrl *ctrl = &req->queue->ctrl->ctrl;

	nvme_tcp_stop_queue(ctrl, nvme_tcp_queue_id(req->queue));
	nvmf_complete_timed_out_request(rq);
}

static enum blk_eh_timer_return nvme_tcp_timeout(struct request *rq)
{
	struct nvme_tcp_request *req = blk_mq_rq_to_pdu(rq);
	struct nvme_ctrl *ctrl = &req->queue->ctrl->ctrl;
	struct nvme_tcp_cmd_pdu *pdu = nvme_tcp_req_cmd_pdu(req);
	struct nvme_command *cmd = &pdu->cmd;
	int qid = nvme_tcp_queue_id(req->queue);

	dev_warn(ctrl->device,
		 "I/O tag %d (%04x) type %d opcode %#x (%s) QID %d timeout\n",
		 rq->tag, nvme_cid(rq), pdu->hdr.type, cmd->common.opcode,
		 nvme_fabrics_opcode_str(qid, cmd), qid);

#ifdef NVME_TCP_BPF
	/* A request that an extension holds was never sent, see nvme_tcp_ext_timeout(). */
	if (static_branch_unlikely(&nvme_tcp_ext_key) && nvme_tcp_ext_timeout(rq))
		return BLK_EH_RESET_TIMER;
#endif
	if (nvme_ctrl_state(ctrl) != NVME_CTRL_LIVE) {
		/*
		 * If we are resetting, connecting or deleting we should
		 * complete immediately because we may block controller
		 * teardown or setup sequence
		 * - ctrl disable/shutdown fabrics requests
		 * - connect requests
		 * - initialization admin requests
		 * - I/O requests that entered after unquiescing and
		 *   the controller stopped responding
		 *
		 * All other requests should be cancelled by the error
		 * recovery work, so it's fine that we fail it here.
		 */
		nvme_tcp_complete_timed_out(rq);
		return BLK_EH_DONE;
	}

	/*
	 * LIVE state should trigger the normal error recovery which will
	 * handle completing this request.
	 */
	nvme_tcp_error_recovery(ctrl);
	return BLK_EH_RESET_TIMER;
}

static blk_status_t nvme_tcp_map_data(struct nvme_tcp_queue *queue,
			struct request *rq)
{
	struct nvme_tcp_request *req = blk_mq_rq_to_pdu(rq);
	struct nvme_tcp_cmd_pdu *pdu = nvme_tcp_req_cmd_pdu(req);
	struct nvme_command *c = &pdu->cmd;

	c->common.flags |= NVME_CMD_SGL_METABUF;

	if (!blk_rq_nr_phys_segments(rq))
		nvme_tcp_set_sg_null(c);
	else if (rq_data_dir(rq) == WRITE &&
	    req->data_len <= nvme_tcp_inline_data_size(req))
		nvme_tcp_set_sg_inline(queue, c, req->data_len);
	else
		nvme_tcp_set_sg_host_data(c, req->data_len);

	return 0;
}

static blk_status_t nvme_tcp_setup_cmd_pdu(struct nvme_ns *ns,
		struct request *rq)
{
	struct nvme_tcp_request *req = blk_mq_rq_to_pdu(rq);
	struct nvme_tcp_cmd_pdu *pdu = nvme_tcp_req_cmd_pdu(req);
	struct nvme_tcp_queue *queue = req->queue;
	u8 hdgst = nvme_tcp_hdgst_len(queue), ddgst = 0;
	blk_status_t ret;

	ret = nvme_setup_cmd(ns, rq);
	if (ret)
		return ret;

	req->state = NVME_TCP_SEND_CMD_PDU;
	req->status = cpu_to_le16(NVME_SC_SUCCESS);
	req->offset = 0;
	req->data_sent = 0;
	req->data_recvd = 0;
	req->pdu_len = 0;
	req->pdu_sent = 0;
	req->h2cdata_left = 0;
	req->data_len = blk_rq_nr_phys_segments(rq) ?
				blk_rq_payload_bytes(rq) : 0;
	req->curr_bio = rq->bio;
	if (req->curr_bio && req->data_len)
		nvme_tcp_init_iter(req, rq_data_dir(rq));

	if (rq_data_dir(rq) == WRITE &&
	    req->data_len <= nvme_tcp_inline_data_size(req))
		req->pdu_len = req->data_len;

	pdu->hdr.type = nvme_tcp_cmd;
	pdu->hdr.flags = 0;
	if (queue->hdr_digest)
		pdu->hdr.flags |= NVME_TCP_F_HDGST;
	if (queue->data_digest && req->pdu_len) {
		pdu->hdr.flags |= NVME_TCP_F_DDGST;
		ddgst = nvme_tcp_ddgst_len(queue);
	}
	pdu->hdr.hlen = sizeof(*pdu);
	pdu->hdr.pdo = req->pdu_len ? pdu->hdr.hlen + hdgst : 0;
	pdu->hdr.plen =
		cpu_to_le32(pdu->hdr.hlen + hdgst + req->pdu_len + ddgst);

	ret = nvme_tcp_map_data(queue, rq);
	if (unlikely(ret)) {
		nvme_cleanup_cmd(rq);
		dev_err(queue->ctrl->ctrl.device,
			"Failed to map data (%d)\n", ret);
		return ret;
	}

	return 0;
}

static void nvme_tcp_commit_rqs(struct blk_mq_hw_ctx *hctx)
{
	struct nvme_tcp_queue *queue = hctx->driver_data;

	if (!llist_empty(&queue->req_list))
		nvme_tcp_kick(queue);
}

static blk_status_t nvme_tcp_queue_rq(struct blk_mq_hw_ctx *hctx,
		const struct blk_mq_queue_data *bd)
{
	struct nvme_ns *ns = hctx->queue->queuedata;
	struct nvme_tcp_queue *queue = hctx->driver_data;
	struct request *rq = bd->rq;
	struct nvme_tcp_request *req = blk_mq_rq_to_pdu(rq);
	bool queue_ready = test_bit(NVME_TCP_Q_LIVE, &queue->flags);
	blk_status_t ret;

	if (!nvme_check_ready(&queue->ctrl->ctrl, rq, queue_ready))
		return nvme_fail_nonready_command(&queue->ctrl->ctrl, rq);

	ret = nvme_tcp_setup_cmd_pdu(ns, rq);
	if (unlikely(ret))
		return ret;

	nvme_start_request(rq);

#ifdef NVME_TCP_BPF
	if (static_branch_unlikely(&nvme_tcp_ext_key)) {
		nvme_tcp_ext_arrive(rq, bd->last);
		return BLK_STS_OK;
	}
#endif
	nvme_tcp_queue_request(req, bd->last);

	return BLK_STS_OK;
}

static void nvme_tcp_map_queues(struct blk_mq_tag_set *set)
{
	struct nvme_tcp_ctrl *ctrl = to_tcp_ctrl(set->driver_data);

	nvmf_map_queues(set, &ctrl->ctrl, ctrl->io_queues);
}

static int nvme_tcp_poll(struct blk_mq_hw_ctx *hctx, struct io_comp_batch *iob)
{
	struct nvme_tcp_queue *queue = hctx->driver_data;
	struct sock *sk = queue->sock->sk;
	int ret;

	if (!test_bit(NVME_TCP_Q_LIVE, &queue->flags))
		return 0;

	set_bit(NVME_TCP_Q_POLLING, &queue->flags);
	if (sk_can_busy_loop(sk) && skb_queue_empty_lockless(&sk->sk_receive_queue))
		sk_busy_loop(sk, true);
	ret = nvme_tcp_try_recv(queue);
	clear_bit(NVME_TCP_Q_POLLING, &queue->flags);
	return ret < 0 ? ret : queue->nr_cqe;
}

static int nvme_tcp_get_address(struct nvme_ctrl *ctrl, char *buf, int size)
{
	struct nvme_tcp_queue *queue = &to_tcp_ctrl(ctrl)->queues[0];
	struct sockaddr_storage src_addr;
	int ret, len;

	len = nvmf_get_address(ctrl, buf, size);

	mutex_lock(&queue->queue_lock);

	if (test_bit(NVME_TCP_Q_LIVE, &queue->flags)) {
		ret = kernel_getsockname(queue->sock,
				(struct sockaddr *)&src_addr);
		if (ret > 0) {
			if (len > 0)
				len--; /* strip trailing newline */
			len += scnprintf(buf + len, size - len,
					"%ssrc_addr=%pISc\n",
					(len) ? "," : "", &src_addr);
		}
	}

	mutex_unlock(&queue->queue_lock);

	return len;
}

static const struct blk_mq_ops nvme_tcp_mq_ops = {
	.queue_rq	= nvme_tcp_queue_rq,
	.commit_rqs	= nvme_tcp_commit_rqs,
	.complete	= nvme_complete_rq,
	.init_request	= nvme_tcp_init_request,
	.exit_request	= nvme_tcp_exit_request,
	.init_hctx	= nvme_tcp_init_hctx,
	.timeout	= nvme_tcp_timeout,
	.map_queues	= nvme_tcp_map_queues,
	.poll		= nvme_tcp_poll,
};

static const struct blk_mq_ops nvme_tcp_admin_mq_ops = {
	.queue_rq	= nvme_tcp_queue_rq,
	.complete	= nvme_complete_rq,
	.init_request	= nvme_tcp_init_request,
	.exit_request	= nvme_tcp_exit_request,
	.init_hctx	= nvme_tcp_init_admin_hctx,
	.timeout	= nvme_tcp_timeout,
};

static const struct nvme_ctrl_ops nvme_tcp_ctrl_ops = {
	.name			= "tcp",
	.module			= THIS_MODULE,
	.flags			= NVME_F_FABRICS | NVME_F_BLOCKING,
	.reg_read32		= nvmf_reg_read32,
	.reg_read64		= nvmf_reg_read64,
	.reg_write32		= nvmf_reg_write32,
	.subsystem_reset	= nvmf_subsystem_reset,
	.free_ctrl		= nvme_tcp_free_ctrl,
	.submit_async_event	= nvme_tcp_submit_async_event,
	.delete_ctrl		= nvme_tcp_delete_ctrl,
	.get_address		= nvme_tcp_get_address,
	.stop_ctrl		= nvme_tcp_stop_ctrl,
	.get_virt_boundary	= nvmf_get_virt_boundary,
};

static bool
nvme_tcp_existing_controller(struct nvmf_ctrl_options *opts)
{
	struct nvme_tcp_ctrl *ctrl;
	bool found = false;

	mutex_lock(&nvme_tcp_ctrl_mutex);
	list_for_each_entry(ctrl, &nvme_tcp_ctrl_list, list) {
		found = nvmf_ip_options_match(&ctrl->ctrl, opts);
		if (found)
			break;
	}
	mutex_unlock(&nvme_tcp_ctrl_mutex);

	return found;
}

static struct nvme_tcp_ctrl *nvme_tcp_alloc_ctrl(struct device *dev,
		struct nvmf_ctrl_options *opts)
{
	struct nvme_tcp_ctrl *ctrl;
	int ret, i;

	ctrl = kzalloc_obj(*ctrl);
	if (!ctrl)
		return ERR_PTR(-ENOMEM);

	/*
	 * Safe to init list while allocating ctrl object.
	 */
	context_unsafe(INIT_LIST_HEAD(&ctrl->list));
	ctrl->ctrl.opts = opts;
	ctrl->ctrl.queue_count = NVME_TCP_OPT_NR_QUEUES(opts);
	ctrl->ctrl.sqsize = opts->queue_size - 1;
	ctrl->ctrl.kato = opts->kato;

	INIT_DELAYED_WORK(&ctrl->connect_work,
			nvme_tcp_reconnect_ctrl_work);
	INIT_WORK(&ctrl->err_work, nvme_tcp_error_recovery_work);
	INIT_WORK(&ctrl->ctrl.reset_work, nvme_reset_ctrl_work);

	if (!(opts->mask & NVMF_OPT_TRSVCID)) {
		opts->trsvcid =
			kstrdup(__stringify(NVME_TCP_DISC_PORT), GFP_KERNEL);
		if (!opts->trsvcid) {
			ret = -ENOMEM;
			goto out_free_ctrl;
		}
		opts->mask |= NVMF_OPT_TRSVCID;
	}

	ret = inet_pton_with_scope(&init_net, AF_UNSPEC,
			opts->traddr, opts->trsvcid, &ctrl->addr);
	if (ret) {
		pr_err("malformed address passed: %s:%s\n",
			opts->traddr, opts->trsvcid);
		goto out_free_ctrl;
	}

	if (opts->mask & NVMF_OPT_HOST_TRADDR) {
		ret = inet_pton_with_scope(&init_net, AF_UNSPEC,
			opts->host_traddr, NULL, &ctrl->src_addr);
		if (ret) {
			pr_err("malformed src address passed: %s\n",
			       opts->host_traddr);
			goto out_free_ctrl;
		}
	}

	if (opts->mask & NVMF_OPT_HOST_IFACE) {
		if (!__dev_get_by_name(current->nsproxy->net_ns,
				       opts->host_iface)) {
			pr_err("invalid interface passed: %s\n",
			       opts->host_iface);
			ret = -ENODEV;
			goto out_free_ctrl;
		}
	}

	if (!opts->duplicate_connect && nvme_tcp_existing_controller(opts)) {
		ret = -EALREADY;
		goto out_free_ctrl;
	}

	ctrl->nr_allocated_queues = ctrl->ctrl.queue_count;
	ctrl->queues = kzalloc_objs(*ctrl->queues, ctrl->nr_allocated_queues);
	if (!ctrl->queues) {
		ret = -ENOMEM;
		goto out_free_ctrl;
	}

	for (i = 0; i < ctrl->nr_allocated_queues; i++)
		nvme_tcp_init_queue(ctrl, i);

	ctrl->net = get_net(current->nsproxy->net_ns);
	ret = nvme_init_ctrl(&ctrl->ctrl, dev, &nvme_tcp_ctrl_ops, 0);
	if (ret)
		goto out_kfree_queues;

	return ctrl;
out_kfree_queues:
	put_net(ctrl->net);
	kfree(ctrl->queues);
out_free_ctrl:
	kfree(ctrl);
	return ERR_PTR(ret);
}

static struct nvme_ctrl *nvme_tcp_create_ctrl(struct device *dev,
		struct nvmf_ctrl_options *opts)
{
	struct nvme_tcp_ctrl *ctrl;
	int ret;

	ctrl = nvme_tcp_alloc_ctrl(dev, opts);
	if (IS_ERR(ctrl))
		return ERR_CAST(ctrl);

	ret = nvme_add_ctrl(&ctrl->ctrl);
	if (ret)
		goto out_put_ctrl;

	if (!nvme_change_ctrl_state(&ctrl->ctrl, NVME_CTRL_CONNECTING)) {
		WARN_ON_ONCE(1);
		ret = -EINTR;
		goto out_uninit_ctrl;
	}

	ret = nvme_tcp_setup_ctrl(&ctrl->ctrl, true);
	if (ret)
		goto out_uninit_ctrl;

	dev_info(ctrl->ctrl.device, "new ctrl: NQN \"%s\", addr %pISp, hostnqn: %s\n",
		nvmf_ctrl_subsysnqn(&ctrl->ctrl), &ctrl->addr, opts->host->nqn);

	mutex_lock(&nvme_tcp_ctrl_mutex);
	list_add_tail(&ctrl->list, &nvme_tcp_ctrl_list);
	mutex_unlock(&nvme_tcp_ctrl_mutex);

	return &ctrl->ctrl;

out_uninit_ctrl:
	nvme_uninit_ctrl(&ctrl->ctrl);
out_put_ctrl:
	nvme_put_ctrl(&ctrl->ctrl);
	if (ret > 0)
		ret = -EIO;
	return ERR_PTR(ret);
}

static struct nvmf_transport_ops nvme_tcp_transport = {
	.name		= "tcp",
	.module		= THIS_MODULE,
	.required_opts	= NVMF_OPT_TRADDR,
	.allowed_opts	= NVMF_OPT_TRSVCID | NVMF_OPT_RECONNECT_DELAY |
			  NVMF_OPT_HOST_TRADDR | NVMF_OPT_CTRL_LOSS_TMO |
			  NVMF_OPT_HDR_DIGEST | NVMF_OPT_DATA_DIGEST |
			  NVMF_OPT_NR_WRITE_QUEUES | NVMF_OPT_NR_POLL_QUEUES |
			  NVMF_OPT_TOS | NVMF_OPT_HOST_IFACE | NVMF_OPT_TLS |
			  NVMF_OPT_KEYRING | NVMF_OPT_TLS_KEY | NVMF_OPT_CONCAT,
	.create_ctrl	= nvme_tcp_create_ctrl,
};

#ifdef NVME_TCP_BPF
/*
 * The work of a queue on a BPF thread.
 *
 * A program can run the send and receive work of an I/O queue on one of its BPF kernel
 * threads, in place of io_work on io_cpu. A syscall program binds the queue to the thread with
 * bpf_nvme_tcp_bind(). From then on, every place that would queue io_work marks the queue
 * owed and wakes the thread, see nvme_tcp_kick(). The thread runs the work one turn at a time
 * with bpf_nvme_tcp_round(), between the turns of its other queues and in the order that it
 * chooses. A turn is one pass of the loop of io_work: the sends of what the queue has queued if
 * nobody else is sending, and a receive, each of which a budget may cut short, see
 * nvme_tcp_exec_send(). The task that dispatches a request still sends in
 * line where it would have, see nvme_tcp_queue_request().
 *
 * A turn is work of the kernel, and it takes no request from a program. So the kfuncs of the
 * binding are not edges of a graph. An extension can make each turn that the queue is owed an
 * invocation of its own, which the thread resumes, see "The turns of a queue" below.
 *
 * The queue goes back to io_work when it is unbound, when it is freed, and when the body of
 * its thread ends, see nvme_tcp_exec_thread_end(). The binding ends before the socket of the
 * queue goes. A queue that stops takes no new turn, and the stop waits for a turn that is
 * under way, see nvme_tcp_bpf_stop_queue(). While the thread exits, a kick queues io_work. A
 * turn and the end of the binding exclude each other through the mutex of the binding. io_work
 * that was queued before the binding, or by an R2T, runs beside a turn as it runs beside a
 * poll of a poll queue: it sends under send_mutex and receives under the lock of the socket.
 */
enum {
	NVME_TCP_EXEC_OWED,		/* a kick came since the last turn began */
	NVME_TCP_EXEC_ENDED,		/* the body of the thread is over, the binding goes */
	NVME_TCP_EXEC_INVOKED,		/* kick() has the owed turn, see nvme_tcp_turn_enter() */
	NVME_TCP_EXEC_RESULT,		/* @result is of a turn that the thread ran in a continuation */
};

/* What bpf_nvme_tcp_round() returns for a turn that ran, or that waits. */
enum bpf_nvme_tcp_round {
	BPF_NVME_TCP_TURN	= 1,	/* and left nothing */
	BPF_NVME_TCP_MORE	= 2,	/* and left work: the queue stays owed */
	BPF_NVME_TCP_WAITS	= 3,	/* it waits in the queue "thread": take it out */
};

struct nvme_tcp_exec {
	/* The frame of the turn that the queue is owed. First: see struct blk_mq_turn_host. */
	struct blk_mq_turn_host	host;
	struct nvme_tcp_queue	*queue;		/* NULL once its turns have ended, under @lock */
	struct nvme_tcp_queue	*unbound;	/* @queue, for the unbind that ended the turns */
	struct task_struct	*task;		/* the thread, a reference is held */
	unsigned long		flags;
	unsigned long		id;		/* in nvme_tcp_exec_ids */
	struct mutex		lock;		/* a turn, against the end of the binding */
	refcount_t		ref;		/* the binding, and each turn */
	struct list_head	ended;		/* in nvme_tcp_exec_ended_work() */
	struct rcu_head		rcu;
	/* See "The turns of a queue". */
	struct bpf_coro_link	turn;		/* of the owed turn, in @turns */
	struct bpf_coro_instance turns;		/* the queue "thread" of the binding */
	int			result;		/* of the last turn of a continuation, for the thread */
};

static struct bpf_coro_queue nvme_tcp_turn_queue;
static bool nvme_tcp_turn_enter(struct nvme_tcp_exec *exec, struct nvme_tcp_queue *queue);

/*
 * Make @queue owed, which is bound to @exec. A kick that finds it owed folds into the turn that
 * it is owed. Returns true if the caller is to wake the thread: the queue was not owed, and no
 * turn of the path "nvme_tcp_turn" has it. The ends of such a turn wake the thread. In a read
 * section of RCU.
 */
static bool nvme_tcp_exec_owe(struct nvme_tcp_exec *exec, struct nvme_tcp_queue *queue)
{
	if (test_and_set_bit(NVME_TCP_EXEC_OWED, &exec->flags))
		return false;
	return !nvme_tcp_turn_enter(exec, queue);
}

/*
 * The bindings by controller and queue number, for the kfuncs. A kick finds the binding in its
 * queue, see @exec of struct nvme_tcp_queue.
 */
static DEFINE_XARRAY(nvme_tcp_exec_ids);
static DEFINE_MUTEX(nvme_tcp_exec_mutex);	/* binds and unbinds */

static unsigned long nvme_tcp_exec_id(u32 ctrl, u32 qid)
{
	return (unsigned long)ctrl << 16 | (qid & 0xffff);
}

static void nvme_tcp_exec_free(struct rcu_head *rcu)
{
	struct nvme_tcp_exec *exec = container_of(rcu, struct nvme_tcp_exec, rcu);

	put_task_struct(exec->task);
	kfree(exec);
}

static void nvme_tcp_exec_put(struct nvme_tcp_exec *exec)
{
	if (refcount_dec_and_test(&exec->ref))
		call_rcu(&exec->rcu, nvme_tcp_exec_free);
}

static noinline void nvme_tcp_exec_kick(struct work_struct *work)
{
	struct nvme_tcp_queue *queue = container_of(work, struct nvme_tcp_queue, io_work);
	struct nvme_tcp_exec *exec;
	bool bound = false;

	rcu_read_lock();
	exec = rcu_dereference(queue->exec);
	if (exec && !(READ_ONCE(exec->task->flags) & PF_EXITING)) {
		/*
		 * The thread itself makes the queue owed: in a turn, in a continuation or a destroy
		 * function that sends a request, or with a continuation that it drops. It looks at
		 * its queues again before it parks, see bpf_nvme_tcp_bind(), and a wake of itself
		 * would only end its next park at once. An interrupt on top of the thread wakes it:
		 * the thread may be about to park. A kick that finds the queue owed wakes nobody:
		 * whoever made it owed woke the thread, or was the thread.
		 */
		if (nvme_tcp_exec_owe(exec, queue) && !(in_task() && current == exec->task))
			bpf_task_wake_direct(exec->task);
		bound = true;
	}
	rcu_read_unlock();
	if (!bound)
		queue_work_on(queue->io_cpu, nvme_tcp_wq, &queue->io_work);
}

/*
 * End the binding. With nvme_tcp_exec_mutex held, and @exec in neither the array nor its queue.
 * The turn that waits in the queue "thread" goes back, and a continuation that a program holds
 * ends first, see bpf_coro_instance_shut().
 */
static void nvme_tcp_exec_end(struct nvme_tcp_exec *exec)
{
	mutex_lock(&exec->lock);
	exec->queue = NULL;
	mutex_unlock(&exec->lock);
	bpf_coro_instance_shut(&exec->turns);
	static_branch_dec(&nvme_tcp_exec_key);
	nvme_tcp_exec_put(exec);
}

/*
 * The first half of an unbind: end the turns of the binding, and take it out of the array and
 * out of its queue. With nvme_tcp_exec_mutex held, which also keeps the queue: a queue that is
 * freed looks for its binding under the mutex first.
 *
 * The turns end while the queue still has the binding. A queue that stops waits for a turn
 * that is under way through the binding that it finds, see nvme_tcp_exec_wait(). So a binding
 * that it does not find has no turn. A kick that found the binding has marked the queue owed
 * a grace period after this. The shut of the queue "thread" ends the turns of continuations as
 * well: no turn waits there after it, and every continuation has ended.
 */
static void nvme_tcp_exec_unlist(struct nvme_tcp_exec *exec)
{
	exec->unbound = exec->queue;
	mutex_lock(&exec->lock);
	exec->queue = NULL;
	mutex_unlock(&exec->lock);
	bpf_coro_instance_shut(&exec->turns);
	xa_erase(&nvme_tcp_exec_ids, exec->id);
	RCU_INIT_POINTER(exec->unbound->exec, NULL);
}

/*
 * The second half of an unbind: io_work has the work of the queue again, and the binding
 * ends. With nvme_tcp_exec_mutex held, a grace period after nvme_tcp_exec_unlist().
 */
static void nvme_tcp_exec_give_back(struct nvme_tcp_exec *exec)
{
	struct nvme_tcp_queue *queue = exec->unbound;

	/*
	 * io_work runs once, whether the queue is owed or not: a round that found the binding
	 * after its turns had ended took the mark and ran no turn. A queue that has stopped keeps
	 * its binding until it is freed, and its io_work must not run again: the stop cancelled
	 * it, under queue_lock.
	 */
	mutex_lock(&queue->queue_lock);
	if (test_bit(NVME_TCP_Q_LIVE, &queue->flags))
		queue_work_on(queue->io_cpu, nvme_tcp_wq, &queue->io_work);
	mutex_unlock(&queue->queue_lock);
	static_branch_dec(&nvme_tcp_exec_key);
	nvme_tcp_exec_put(exec);
}

/*
 * Unbind the queues of the threads whose body is over. One grace period serves all of them: a
 * thread may end with every queue of a controller bound to it.
 */
static void nvme_tcp_exec_ended_work(struct work_struct *work)
{
	struct nvme_tcp_exec *exec, *next;
	unsigned long id;
	LIST_HEAD(ended);

	mutex_lock(&nvme_tcp_exec_mutex);
	xa_for_each(&nvme_tcp_exec_ids, id, exec) {
		if (!test_bit(NVME_TCP_EXEC_ENDED, &exec->flags))
			continue;
		nvme_tcp_exec_unlist(exec);
		list_add_tail(&exec->ended, &ended);
	}
	if (!list_empty(&ended)) {
		synchronize_rcu();
		list_for_each_entry_safe(exec, next, &ended, ended)
			nvme_tcp_exec_give_back(exec);
	}
	mutex_unlock(&nvme_tcp_exec_mutex);
}

static DECLARE_WORK(nvme_tcp_exec_ended, nvme_tcp_exec_ended_work);

/*
 * The body of a BPF kernel thread is over: it returned, or the kernel unwound it. Nobody runs
 * the turns of the queues that are bound to the thread from now on. Their work would wait for
 * the exit of the task, after which a kick queues io_work, and what was owed by then would
 * wait for the next kick. So the binding ends with the body, as an unbind ends it.
 *
 * The thread itself calls this, in a read section of RCU, and an unbind sleeps. So the
 * bindings are marked here, and a work item unbinds them. It runs on the workqueue of
 * io_work: memory reclaim may wait for the queue. A kick in between marks the queue owed, and
 * the unbind queues io_work. The mark is on the binding and not on the queue, so a new
 * binding of the same queue is never taken for one of the thread that ended.
 *
 * A task that is no BPF kernel thread has no body that ends. A queue that is bound to one has
 * its io_work once the task exits, and its binding until an unbind.
 */
static int nvme_tcp_exec_thread_end(struct notifier_block *nb, unsigned long action, void *data)
{
	struct task_struct *task = data;
	struct nvme_tcp_exec *exec;
	bool ended = false;
	unsigned long id;

	xa_for_each(&nvme_tcp_exec_ids, id, exec) {
		if (exec->task != task)
			continue;
		set_bit(NVME_TCP_EXEC_ENDED, &exec->flags);
		ended = true;
	}
	if (ended)
		queue_work(nvme_tcp_wq, &nvme_tcp_exec_ended);
	return NOTIFY_DONE;
}

static struct notifier_block nvme_tcp_exec_end_nb = {
	.notifier_call = nvme_tcp_exec_thread_end,
};

static noinline void nvme_tcp_exec_stop(struct nvme_tcp_queue *queue)
{
	struct nvme_tcp_exec *exec;

	mutex_lock(&nvme_tcp_exec_mutex);
	exec = rcu_dereference_protected(queue->exec, lockdep_is_held(&nvme_tcp_exec_mutex));
	if (exec) {
		RCU_INIT_POINTER(queue->exec, NULL);
		xa_erase(&nvme_tcp_exec_ids, exec->id);
		nvme_tcp_exec_end(exec);
	}
	mutex_unlock(&nvme_tcp_exec_mutex);
}

/* The controller goes: no binding may outlive its queues. */
static noinline void nvme_tcp_exec_free_ctrl(struct nvme_tcp_ctrl *ctrl)
{
	unsigned int i;

	for (i = 1; i < ctrl->nr_allocated_queues; i++)
		nvme_tcp_exec_stop(&ctrl->queues[i]);
}

/*
 * Wait for a turn of @queue that is under way. The queue is not live, so none begins after
 * this: bpf_nvme_tcp_round() looks under the mutex of the binding.
 */
static void nvme_tcp_exec_wait(struct nvme_tcp_queue *queue)
{
	struct nvme_tcp_exec *exec;

	rcu_read_lock();
	exec = rcu_dereference(queue->exec);
	if (exec && !refcount_inc_not_zero(&exec->ref))
		exec = NULL;
	rcu_read_unlock();
	if (!exec)
		return;
	mutex_lock(&exec->lock);
	mutex_unlock(&exec->lock);
	nvme_tcp_exec_put(exec);
}

static int nvme_tcp_recv_skb_budget(read_descriptor_t *desc, struct sk_buff *skb,
				    unsigned int offset, size_t len)
{
	int ret;

	if (!desc->count)
		return 0;
	ret = nvme_tcp_recv_skb(desc, skb, offset, min_t(size_t, len, desc->count));
	if (ret > 0)
		desc->count -= min_t(size_t, ret, desc->count);
	return ret;
}

/* nvme_tcp_try_recv() of at most @budget bytes, for a queue without TLS. */
static int nvme_tcp_try_recv_budget(struct nvme_tcp_queue *queue, u32 budget)
{
	struct socket *sock = queue->sock;
	struct sock *sk = sock->sk;
	read_descriptor_t rd_desc;
	int consumed;

	rd_desc.arg.data = queue;
	rd_desc.count = budget;
	lock_sock(sk);
	queue->nr_cqe = 0;
	consumed = sock->ops->read_sock(sk, &rd_desc, nvme_tcp_recv_skb_budget);
	if (unlikely(consumed < 0 && consumed != -EAGAIN && queue->rd_enabled)) {
		dev_err(queue->ctrl->ctrl.device, "queue %d: receive failed: %d\n",
			nvme_tcp_queue_id(queue), consumed);
		queue->rd_enabled = false;
		nvme_tcp_error_recovery(&queue->ctrl->ctrl);
	}
	release_sock(sk);
	return consumed == -EAGAIN ? 0 : consumed;
}

/*
 * Send what the queue has queued, up to @budget bytes, or all of it for a @budget of 0. Each
 * request but the last goes with MSG_MORE, see nvme_tcp_queue_more(), so requests that were
 * queued together leave in as few segments as fit them. A policy that holds requests to
 * release them in batches gets that. io_work sends one request a pass instead, with a receive
 * in between that nearly always finds nothing, and a thread would take a turn for each.
 */
static int nvme_tcp_exec_send(struct nvme_tcp_queue *queue, u32 budget)
{
	struct tcp_sock *tp = tcp_sk(queue->sock->sk);
	u32 seq = READ_ONCE(tp->write_seq);
	int result;

	do {
		result = nvme_tcp_try_send(queue);
	} while (result > 0 && (!budget || READ_ONCE(tp->write_seq) - seq < budget));
	return result;
}

/*
 * One pass of the loop of nvme_tcp_io_work(), which sends all that it may, see
 * nvme_tcp_exec_send(). Returns above 0 if the pass left work that no
 * kick owes the queue: data that a budget left in the socket, or a request to send with room
 * for it. io_work passes again after any progress, and the pass after a receive nearly always
 * finds nothing, which costs a thread a turn. Data that arrives later kicks the queue, and so
 * do room that a full socket gets and a request that a sender queues while the pass sends.
 */
static int nvme_tcp_exec_turn(struct nvme_tcp_queue *queue, u32 budget)
{
	struct sock *sk = queue->sock->sk;
	bool sent = false;
	int result;

	if (mutex_trylock(&queue->send_mutex)) {
		sent = true;
		result = nvme_tcp_exec_send(queue, budget);
		mutex_unlock(&queue->send_mutex);
		if (unlikely(result < 0))
			return result;
	}

	result = budget ? nvme_tcp_try_recv_budget(queue, budget) : nvme_tcp_try_recv(queue);
	if (unlikely(result < 0))
		return result;

	if (!queue->rd_enabled)
		return 0;
	if (!skb_queue_empty_lockless(&sk->sk_receive_queue))
		return 1;
	return sent && (queue->request || nvme_tcp_queue_has_pending(queue)) &&
	       sk_stream_is_writeable(sk);
}

__bpf_kfunc_start_defs();

/**
 * bpf_nvme_tcp_bind - Have a thread run the work of an nvme-tcp queue
 * @ctrl: the instance of the controller, the N of /dev/nvmeN
 * @qid: an I/O queue of the controller, 1 to the number of I/O queues
 * @task: the thread: a BPF kernel thread of the program, which parks in bpf_task_park()
 *
 * From now on, where the driver would queue the io_work of the queue, it marks the queue owed
 * and wakes @task. @task runs the work with bpf_nvme_tcp_round(). The task that dispatches a
 * request still sends in line where it would. A queue with TLS cannot be bound.
 *
 * The binding ends with bpf_nvme_tcp_unbind() and when the queue is freed. If @task is a BPF
 * kernel thread, it also ends when the body of the thread ends, however it ends. The kernel
 * does what an unbind does then, soon after the end and without a call of the program: io_work
 * has the work of the queue again, and a later bpf_nvme_tcp_unbind() finds no binding. A
 * thread whose body is over when it is bound runs no turn, and its binding stays. While a
 * task that a queue is bound to exits, and after that, the driver queues io_work as before.
 *
 * The driver does not wake @task for what @task itself makes owed, outside of an interrupt: a
 * turn of it, a continuation or a destroy function that it called and that sent a request, and
 * a continuation that it dropped. The queue is owed all the same, and a kick from elsewhere
 * that finds it owed wakes nobody either. So @task parks only when none of its queues is owed:
 * bpf_nvme_tcp_round() or bpf_nvme_tcp_owed() returned 0 for each of them after the last turn
 * that @task ran and the last continuation that it called or dropped. A pass in which no round
 * ran a turn is not enough if @task called or dropped a continuation after the round of a
 * queue. The kernel does not check what @task is, and a task that runs no turns leaves the
 * work of the queue undone until the binding ends.
 *
 * The bind also ends a stall of the queue "held" of @qid, if an extension is attached to the
 * controller, see bpf_nvme_tcp_hold(). A thread that takes the work of a queue serves its held
 * requests as well, and it is driven by kicks: a stalled queue declines every hold, a declined
 * hold kicks nobody, and so nothing would make the thread ask.
 *
 * A BPF kernel thread that binds the queue to itself, in its body, is also the server of the
 * queue "held" from then on, and of the queue "thread" of the binding, see "The turns of a
 * queue": when its body ends, the kernel takes back at once what waits there. A thread that another task binds is the server once it has asked the queue for a
 * continuation and found none. An extension that is attached after the bind has no server
 * until then.
 *
 * Return: 0. -ENOENT if there is no such queue or it is not live. -EBUSY if the queue is
 * bound already. -EOPNOTSUPP for a queue with TLS. -ENOMEM.
 */
__bpf_kfunc int bpf_nvme_tcp_bind(u32 ctrl, u32 qid, struct task_struct *task)
{
	struct nvme_tcp_queue *queue = NULL;
	struct nvme_tcp_ctrl *tctrl;
	struct nvme_tcp_exec *exec;
	int ret;

	exec = kzalloc(sizeof(*exec), GFP_KERNEL);
	if (!exec)
		return -ENOMEM;
	mutex_init(&exec->lock);
	refcount_set(&exec->ref, 1);
	exec->task = get_task_struct(task);
	exec->id = nvme_tcp_exec_id(ctrl, qid);
	bpf_coro_instance_init(&exec->turns, &nvme_tcp_turn_queue);
	/*
	 * What io_work had before the binding, and anything since, is one turn away. The queue is
	 * owed before the binding can be found: an unbind may end the binding as soon as it can
	 * be, so the bind does not touch it after that.
	 */
	__set_bit(NVME_TCP_EXEC_OWED, &exec->flags);

	mutex_lock(&nvme_tcp_ctrl_mutex);
	list_for_each_entry(tctrl, &nvme_tcp_ctrl_list, list) {
		if (tctrl->ctrl.instance == ctrl && qid >= 1 && qid < tctrl->ctrl.queue_count &&
		    qid < tctrl->nr_allocated_queues) {
			queue = &tctrl->queues[qid];
			break;
		}
	}
	ret = -ENOENT;
	if (!queue)
		goto unlock;
	ret = -EOPNOTSUPP;
	if (nvme_tcp_queue_tls(queue))
		goto unlock;
	exec->queue = queue;

	mutex_lock(&nvme_tcp_exec_mutex);
	/*
	 * The keys are on before the binding can be found: a queue that is stopped or freed from
	 * here on looks for the binding, see nvme_tcp_bpf_stop_queue() and nvme_tcp_free_queue().
	 */
	static_branch_enable(&nvme_tcp_bpf_key);
	static_branch_inc(&nvme_tcp_exec_key);
	ret = xa_insert(&nvme_tcp_exec_ids, exec->id, exec, GFP_KERNEL);
	if (!ret) {
		rcu_assign_pointer(queue->exec, exec);
		/*
		 * A queue that stops clears LIVE and then looks for its binding. The bind sets the
		 * pointer and then looks at LIVE. So the queue finds this binding, or the test
		 * below sees the queue stopped, if each side reads after its write is seen:
		 * test_and_clear_bit() orders the stop's, and the barrier orders the bind's.
		 */
		smp_mb();
		if (!test_bit(NVME_TCP_Q_LIVE, &queue->flags)) {
			RCU_INIT_POINTER(queue->exec, NULL);
			xa_erase(&nvme_tcp_exec_ids, exec->id);
			ret = -ENOENT;
		} else if (task == current) {
			/* A thread that binds the queue to itself serves its turns, see below. */
			bpf_coro_instance_serve(&exec->turns);
		}
	}
	if (ret)
		static_branch_dec(&nvme_tcp_exec_key);
	mutex_unlock(&nvme_tcp_exec_mutex);
unlock:
	mutex_unlock(&nvme_tcp_ctrl_mutex);
	if (ret) {
		/*
		 * A kick may have found the binding in between, so it is freed after RCU. Such a
		 * kick may have given a turn to the queue "thread" of the binding: it goes back.
		 */
		bpf_coro_instance_shut(&exec->turns);
		nvme_tcp_exec_put(exec);
		return ret;
	}
	nvme_tcp_ext_bound(ctrl, qid, task);
	bpf_task_wake_direct(task);
	return 0;
}

/**
 * bpf_nvme_tcp_unbind - Give the work of an nvme-tcp queue back to io_work
 * @ctrl: the instance of the controller
 * @qid: the queue
 *
 * io_work is queued, for what the queue was owed. A turn that is under way ends first.
 *
 * Return: 0, or -ENOENT if the queue is not bound: also once the queue was freed, and once
 * the body of the BPF kernel thread that it was bound to is over.
 */
__bpf_kfunc int bpf_nvme_tcp_unbind(u32 ctrl, u32 qid)
{
	struct nvme_tcp_exec *exec;

	mutex_lock(&nvme_tcp_exec_mutex);
	exec = xa_load(&nvme_tcp_exec_ids, nvme_tcp_exec_id(ctrl, qid));
	if (!exec) {
		mutex_unlock(&nvme_tcp_exec_mutex);
		return -ENOENT;
	}
	nvme_tcp_exec_unlist(exec);
	/* A kick that found the binding marks the queue owed before this returns. */
	synchronize_rcu();
	nvme_tcp_exec_give_back(exec);
	mutex_unlock(&nvme_tcp_exec_mutex);
	return 0;
}

/**
 * bpf_nvme_tcp_round - Run one turn of the work of a bound nvme-tcp queue, if it is owed
 * @ctrl: the instance of the controller
 * @qid: the queue
 * @budget: the most bytes that the turn sends and that it receives, or 0 for all that the
 *	queue has queued and the socket has
 *
 * For the thread that the queue is bound to, between the turns of its other queues. A turn
 * that leaves work leaves the queue owed, for the thread to come back to: it sent, it
 * received, or it stopped at its budget. A kick that comes while the turn runs makes the queue
 * owed as well, whatever the turn returns, so only a return of 0 says that nothing is owed.
 *
 * Where kick() of an extension has the owed turn, see "The turns of a queue", the call runs no
 * turn. The turn waits in the queue "thread", or a program has it. The call says
 * BPF_NVME_TCP_WAITS, and the thread takes the turn out with bpf_nvme_tcp_take(). The thread
 * may have run a turn of the queue in a continuation since its last call. Then the call returns
 * what that turn returned, and runs none. So a thread that calls this behind each continuation
 * of the queue learns what every turn did, as if it had run it here.
 *
 * Return: 0 if nothing was owed. BPF_NVME_TCP_TURN if a turn ran and left nothing.
 * BPF_NVME_TCP_MORE if it left work. BPF_NVME_TCP_WAITS if the turn waits for the thread.
 * -ENOENT if the queue is not bound. -ENODEV if it is stopping. Otherwise the error that the
 * turn met.
 */
__bpf_kfunc int bpf_nvme_tcp_round(u32 ctrl, u32 qid, u32 budget)
{
	struct nvme_tcp_queue *queue;
	struct nvme_tcp_exec *exec;
	int ret;

	rcu_read_lock();
	exec = xa_load(&nvme_tcp_exec_ids, nvme_tcp_exec_id(ctrl, qid));
	if (exec && !refcount_inc_not_zero(&exec->ref))
		exec = NULL;
	rcu_read_unlock();
	if (!exec)
		return -ENOENT;
	/* Only the thread runs a turn and calls this, so @result needs no order. */
	if (current == exec->task && test_and_clear_bit(NVME_TCP_EXEC_RESULT, &exec->flags)) {
		ret = exec->result;
		nvme_tcp_exec_put(exec);
		return ret;
	}
	if (test_bit(NVME_TCP_EXEC_INVOKED, &exec->flags)) {
		nvme_tcp_exec_put(exec);
		return BPF_NVME_TCP_WAITS;
	}
	if (!test_and_clear_bit(NVME_TCP_EXEC_OWED, &exec->flags)) {
		nvme_tcp_exec_put(exec);
		return 0;
	}
	mutex_lock(&exec->lock);
	queue = exec->queue;
	if (!queue || !test_bit(NVME_TCP_Q_LIVE, &queue->flags)) {
		ret = -ENODEV;
	} else {
		ret = nvme_tcp_exec_turn(queue, budget);
		if (ret > 0) {
			set_bit(NVME_TCP_EXEC_OWED, &exec->flags);
			ret = BPF_NVME_TCP_MORE;
		} else if (!ret) {
			ret = BPF_NVME_TCP_TURN;
		}
	}
	mutex_unlock(&exec->lock);
	nvme_tcp_exec_put(exec);
	return ret;
}

/**
 * bpf_nvme_tcp_owed - Whether a bound nvme-tcp queue has work owed
 * @ctrl: the instance of the controller
 * @qid: the queue
 *
 * Return: 1 if a kick came since its last turn began, 0 if not, -ENOENT if the queue is not
 * bound.
 */
__bpf_kfunc int bpf_nvme_tcp_owed(u32 ctrl, u32 qid)
{
	struct nvme_tcp_exec *exec;
	int ret = -ENOENT;

	rcu_read_lock();
	exec = xa_load(&nvme_tcp_exec_ids, nvme_tcp_exec_id(ctrl, qid));
	if (exec)
		ret = test_bit(NVME_TCP_EXEC_OWED, &exec->flags);
	rcu_read_unlock();
	return ret;
}

__bpf_kfunc_end_defs();

BTF_KFUNCS_START(nvme_tcp_exec_kfunc_ids)
BTF_ID_FLAGS(func, bpf_nvme_tcp_bind, KF_SLEEPABLE)
BTF_ID_FLAGS(func, bpf_nvme_tcp_unbind, KF_SLEEPABLE)
BTF_ID_FLAGS(func, bpf_nvme_tcp_round, KF_SLEEPABLE)
BTF_ID_FLAGS(func, bpf_nvme_tcp_owed)
BTF_KFUNCS_END(nvme_tcp_exec_kfunc_ids)

/*
 * The work of a queue runs with the credentials of the kernel: the loader must be the admin. The
 * graph in tcp_graph.h lists these kfuncs and states the capability, so the verifier asks it of
 * a program that calls one, and the set has no filter.
 */
static const struct btf_kfunc_id_set nvme_tcp_exec_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &nvme_tcp_exec_kfunc_ids,
};

/* Syscall programs create BPF kernel threads, and the body of a thread is code of one. */
static void __init nvme_tcp_exec_init(void)
{
	if (register_btf_kfunc_id_set(BPF_PROG_TYPE_SYSCALL, &nvme_tcp_exec_kfunc_set))
		pr_warn("no BPF threads for queues: the kfuncs did not register\n");
	bpf_kthread_end_notifier_register(&nvme_tcp_exec_end_nb);
}

/*
 * The controllers are gone, and every binding went with its queue. No thread calls the
 * notifier once it is unregistered, and the work item finds no binding. A binding is freed
 * after RCU by a function of this module, so the code of the module stays until the last one
 * is.
 */
static void __exit nvme_tcp_exec_exit(void)
{
	bpf_kthread_end_notifier_unregister(&nvme_tcp_exec_end_nb);
	cancel_work_sync(&nvme_tcp_exec_ended);
	rcu_barrier();
}

/*
 * The struct_ops of a controller.
 *
 * A struct_ops program can decide what happens to the requests of the I/O queues of one
 * controller. struct bpf_nvme_tcp_ops is attached to the controller, and nvme_tcp_queue_rq()
 * enters its arrive() with each request where the request would join the list of its queue.
 * tcp_graph.h has the computation graph of this path. It says what a program may do with a
 * request, and the verifier holds every program to it.
 *
 * The program gets the request as a reference, which it has to give up. bpf_nvme_tcp_send()
 * takes the reference. The kernel then queues the request as it would have without the
 * program, and sends it in line where the native code does.
 *
 * The program can also hold the request at its queue. It takes the frame that the request
 * lends, see bpf_coro_frame_alloc_rq() in block/blk-mq-bpf.c, and suspends the request into
 * the queue "held" of the graph with bpf_nvme_tcp_hold():
 *
 *	frame = bpf_coro_frame_alloc_rq(size, rq);
 *	if (frame && bpf_nvme_tcp_hold(frame, level))
 *		return;				the queue has the request
 *	bpf_nvme_tcp_send(rq);			it declined, and the request goes now
 *	...
 *	bpf_nvme_tcp_send(rq);			the continuation
 *
 * The keeper of the kernel keeps the queue "held", see <linux/bpf_coro_queue.h>. It enforces
 * the capacity, the levels and the lease that the graph states. The link of a request is in
 * the request. The attachment has one instance of the queue for each queue of the controller,
 * so a queue of the driver does not grow. A syscall program takes a continuation out with
 * bpf_nvme_tcp_dequeue() and calls it, with bottom halves off. The continuation sends the
 * request or holds it again.
 *
 * A request that leaves the hands of a program outside of arrive() joins the list of its
 * queue, and the work of the queue sends it, see nvme_tcp_ext_queue(). A continuation sends
 * the request like this, and so does a program that drops a continuation. The kernel does the
 * same with a request that it takes back. The frame holds nothing but the request, so no code
 * of the program runs for that. The kernel takes a request back when:
 * - The lease of the request runs out, after NVME_TCP_HELD_NS. The programs did not serve the
 *   queue in time. A freeze of the request queue waits no longer than this for a held request.
 * - The queue stops, for error recovery, a reset or a deletion, see nvme_tcp_bpf_stop_queue().
 * - The request times out, see nvme_tcp_ext_timeout().
 * - The extension is detached.
 *
 * One extension is attached at a time, to one controller. It holds the controller while it is
 * attached. arrive() is called as the function of the program, with no trampoline in between.
 * Bottom halves are off around the call, which makes it a read section of RCU for the
 * attachment and for the program.
 */

/**
 * struct bpf_nvme_tcp_ops - an extension that the requests of a controller pass
 * @arrive: A request of an I/O queue of the controller is about to be queued. It is started,
 *	and its command is set up. Every command of the queue comes here, not only reads and
 *	writes. The program gives @rq up with bpf_nvme_tcp_send(), or it holds the request at
 *	its queue with bpf_nvme_tcp_hold(). The member runs in the task that dispatches the
 *	request, with bottom halves off, and cannot sleep.
 * @ctrl: the instance of the controller, the N of /dev/nvmeN
 * @flags: 0
 * @kick: A queue of the controller that is bound to a BPF thread, see bpf_nvme_tcp_bind(), is
 *	owed a turn. The program gives the turn to the thread with bpf_nvme_tcp_owe(), or
 *	leaves it to bpf_nvme_tcp_round() with bpf_nvme_tcp_turn_native(), see "The turns of a
 *	queue". The member runs where the driver would queue io_work, in softirq or in a task,
 *	and cannot sleep.
 *
 * An extension has arrive(), kick() or both.
 */
struct bpf_nvme_tcp_ops {
	void (*arrive)(struct request *rq);
	u32 ctrl;
	u32 flags;
	void (*kick)(struct nvme_tcp_exec *exec);
};

/* The index of kick() among the members, which is its expected_attach_type. */
#define NVME_TCP_OPS_KICK	3

/**
 * enum bpf_nvme_tcp_held - the bounds of the queue "held", for the code of an extension
 * @BPF_NVME_TCP_HELD_LEVELS: the levels of bpf_nvme_tcp_hold(). Level 0 leaves first.
 * @BPF_NVME_TCP_HELD_MAX: the most requests that wait at one queue
 * @BPF_NVME_TCP_HELD_MS: the lease, in milliseconds. The kernel takes a request back that
 *	waited for this long.
 */
enum bpf_nvme_tcp_held {
	BPF_NVME_TCP_HELD_LEVELS	= NVME_TCP_HELD_LEVELS,
	BPF_NVME_TCP_HELD_MAX		= NVME_TCP_HELD_MAX,
	BPF_NVME_TCP_HELD_MS		= NVME_TCP_HELD_NS / NSEC_PER_MSEC,
};

/* The handle of a continuation that bpf_nvme_tcp_dequeue() took out of the queue "held". */
struct bpf_nvme_tcp_cont {
};

/* The handle of a continuation that bpf_nvme_tcp_take() took out of the queue "thread". */
struct bpf_nvme_tcp_turn_cont {
};

/* The attached extension. */
struct nvme_tcp_ext {
	const struct bpf_nvme_tcp_ops *ops;
	struct nvme_tcp_ctrl *ctrl;	/* a reference is held */
	const struct bpf_prog *prog;	/* arrive(), or NULL */
	const struct bpf_prog *kick;	/* kick(), or NULL */
	u32 nr_queues;
	/* The instances of the queue "held", by qid. The admin queue does not use its one. */
	struct bpf_coro_instance held[];
};

static struct nvme_tcp_ext __rcu *nvme_tcp_ext;
/* Serializes attach and detach, and the stop and the start of a queue with them. */
static DEFINE_MUTEX(nvme_tcp_ext_mutex);

static void nvme_tcp_held_back(struct bpf_coro_instance *inst, struct bpf_coro_link *link,
			       enum bpf_coro_queue_cause cause);

/*
 * The queue "held" of the graph. The keeper takes requests back on the workqueue of the
 * driver: it sends the requests then, and a queue that stops flushes the work from the
 * workqueues of error recovery and of block timeouts, which free memory for reclaim.
 */
static struct bpf_coro_queue nvme_tcp_held_queue = {
	.graph = &nvme_tcp_rq_graph,
	.queue = NVME_TCP_Q_HELD,
	.drop = nvme_tcp_held_back,
};

static unsigned int nvme_tcp_ext_no_arrive(const void *ctx, const struct bpf_insn *insn)
{
	return 0;
}

/* arrive() of the attached extension: the function of the program. */
DEFINE_STATIC_CALL(nvme_tcp_ext_arrive_call, nvme_tcp_ext_no_arrive);

/*
 * The end of nvme_tcp_queue_rq() while an extension is attached. Enter arrive() of the
 * extension with @rq, if it is a request of an I/O queue of the controller of the extension.
 * @last is what blk-mq says about the request. Queue the request as nvme_tcp_queue_rq() does,
 * unless the program holds it.
 *
 * nvme_tcp_queue_rq() ends here and takes nothing back: its code for a request with no
 * extension keeps no value for this call and reads no result of it. That code is the code
 * of a driver without the hook, with the jump label in it.
 *
 * A held request can be resumed, sent and completed on another CPU before the program
 * returns, so nothing of the request says what the program did. bpf_nvme_tcp_hold() writes
 * it through @arrive of the request instead, which points here while arrive() has the request.
 */
static noinline void nvme_tcp_ext_arrive(struct request *rq, bool last)
{
	struct nvme_tcp_request *req = blk_mq_rq_to_pdu(rq);
	struct nvme_tcp_queue *queue = req->queue;
	/* The context of a struct_ops program is the arguments of its member. */
	u64 ctx[1] = { (unsigned long)rq };
	struct nvme_tcp_ext *ext;
	bool held = false;

	local_bh_disable();
	ext = rcu_dereference_bh(nvme_tcp_ext);
	/*
	 * The requests of the admin queue come through nvme_tcp_queue_rq() too. The key may have
	 * been on for an extension that went, and the one that came since may have no arrive().
	 */
	if (ext && ext->prog && ext->ctrl == queue->ctrl && nvme_tcp_queue_id(queue)) {
		req->arrive = &held;
		static_call(nvme_tcp_ext_arrive_call)(ctx, ext->prog->insnsi);
		if (!held) {
			/* The verifier lets no program return with its request. */
			WARN_ON_ONCE(req->arrive);
			req->arrive = NULL;
		}
	}
	local_bh_enable();
	if (!held) {
		nvme_tcp_queue_request(req, last);
		return;
	}
	/* The requests of the batch in front of a held one wait for the kick of the last one. */
	if (last && nvme_tcp_queue_has_pending(queue))
		nvme_tcp_kick(queue);
}

/*
 * Queue a request that left the hands of a program outside of arrive(), or that the kernel
 * took back. It joins the list of its queue as if the program had sent it in arrive(), and
 * the work of the queue sends it. A queue that is not live gets no work. Its requests wait on
 * the list until the tag set is cancelled, like requests that were queued and not sent.
 *
 * The caller is in a read section of RCU, or it is a callback of the keeper. A queue that
 * stops waits for both before it cancels its work for the last time, see
 * nvme_tcp_bpf_stop_queue() and nvme_tcp_bpf_wait_queue().
 */
static void nvme_tcp_ext_queue(struct nvme_tcp_request *req)
{
	struct nvme_tcp_queue *queue = req->queue;

	llist_add(&req->lentry, &queue->req_list);
	if (test_bit(NVME_TCP_Q_LIVE, &queue->flags))
		nvme_tcp_kick(queue);
}

/*
 * A program gives @req up outside of arrive(): a continuation or a destroy function sends
 * it, or a program drops the continuation. The keeper learns that the request left the hands
 * of the program, and the request is queued.
 *
 * The caller is in a read section of RCU. A continuation and a destroy function run with
 * bottom halves off, and bpf_nvme_tcp_drop() enters one. The keeper stops counting the
 * request where bpf_coro_queue_done() returns. The stop of the queue and a detach wait for
 * these sections behind the shut of the instance, see bpf_coro_queue_synchronize().
 */
static void nvme_tcp_ext_give(struct nvme_tcp_request *req)
{
	if (bpf_coro_queue_done(&req->held))
		nvme_tcp_ext_queue(req);
}

/*
 * The keeper gives a request back: its lease ran out, the thread that served its instance
 * ended, or its instance was closed. The kernel sends the request whatever the cause. The call
 * is in a read section of RCU and does not sleep.
 */
static void nvme_tcp_held_back(struct bpf_coro_instance *inst, struct bpf_coro_link *link,
			       enum bpf_coro_queue_cause cause)
{
	nvme_tcp_ext_queue(container_of(link, struct nvme_tcp_request, held));
}

/* The extension that is attached, for a caller that holds nvme_tcp_ext_mutex. */
static struct nvme_tcp_ext *nvme_tcp_ext_locked(void)
{
	return rcu_dereference_protected(nvme_tcp_ext, lockdep_is_held(&nvme_tcp_ext_mutex));
}

/*
 * The instance of the queue "held" for queue @qid of the controller with instance @ctrl. NULL
 * if no extension is attached to that controller, or if it has no such I/O queue. In a read
 * section of RCU.
 */
static struct bpf_coro_instance *nvme_tcp_held_of(u32 ctrl, u32 qid)
{
	struct nvme_tcp_ext *ext = rcu_dereference_all(nvme_tcp_ext);

	if (!ext || ext->ctrl->ctrl.instance != ctrl || !qid || qid >= ext->nr_queues)
		return NULL;
	return &ext->held[qid];
}

/*
 * The state of RCU after the last shut of an instance of the queue "held" at the stop of a
 * queue, see nvme_tcp_bpf_wait_queue(). Written with nvme_tcp_ext_mutex held, so it only moves
 * on.
 */
static unsigned long nvme_tcp_ext_shut;

/*
 * A queue stops. LIVE is clear, the socket is shut down, and the work of the queue was
 * cancelled. An extension may have requests of the queue: they wait in the queue "held", or a
 * program has them in its hands. They have to be on the list of the queue before the tag set
 * is cancelled, and nothing of the extension may queue the work of the queue after the stop.
 *
 * The stop has two steps, like the driver's: nvme_tcp_stop_io_queues() stops every queue, and
 * then waits for every queue. This is the first step. It shuts the instance of the queue. The
 * keeper gives back what waits, and it waits for the programs that hold a continuation. A
 * program does not sleep with a continuation, so that wait is short. The second step is
 * nvme_tcp_bpf_wait_queue().
 *
 * A shut instance takes no request, and bpf_nvme_tcp_hold() declines for a queue that is not
 * live, so nothing of the queue waits or is in the hands of a program after this.
 *
 * A BPF thread that the queue is bound to may be in a turn of the queue. The turn sends and
 * completes requests, and it queues the work of the queue for an R2T. So the stop waits for
 * the turn first.
 *
 * Both steps run for every queue that stops once an extension was attached or a queue was
 * bound, also when nothing is attached or bound now. A detach or an unbind has waited for the
 * same things then, but the work that was queued in between may have come after the
 * cancellation by the driver.
 */
static noinline void nvme_tcp_bpf_stop_queue(struct nvme_tcp_queue *queue)
{
	int qid = nvme_tcp_queue_id(queue);
	struct nvme_tcp_ext *ext;

	if (!qid)
		return;
	nvme_tcp_exec_wait(queue);
	mutex_lock(&nvme_tcp_ext_mutex);
	ext = nvme_tcp_ext_locked();
	if (ext && ext->ctrl == queue->ctrl) {
		bpf_coro_instance_shut(&ext->held[qid]);
		WRITE_ONCE(nvme_tcp_ext_shut, get_state_synchronize_rcu());
	}
	mutex_unlock(&nvme_tcp_ext_mutex);
}

/*
 * The second step of the stop of a queue. Code that had a request of the queue when its
 * instance was shut may still queue the request, in a read section of RCU: a kfunc that took
 * it from a program, and a timeout that took it back, see nvme_tcp_ext_timeout(). So wait for
 * a grace period since the shut. Then cancel the work once more: code that saw the queue live
 * may have queued it.
 *
 * nvme_tcp_ext_shut is the state of RCU after the last shut of any queue, and a grace period
 * since then is one since the shut of this queue. The queues of a controller are shut one
 * after the other before the first of them comes here. So the first one waits for the grace
 * period, and the others find that it has passed: a controller stops with one grace period,
 * however many queues it has.
 */
static noinline void nvme_tcp_bpf_wait_queue(struct nvme_tcp_queue *queue)
{
	if (!nvme_tcp_queue_id(queue) || !test_bit(NVME_TCP_Q_ALLOCATED, &queue->flags))
		return;
	cond_synchronize_rcu(READ_ONCE(nvme_tcp_ext_shut));
	cancel_work_sync(&queue->io_work);
}

/* A queue is live again. The extension of its controller may hold requests at it. */
static noinline void nvme_tcp_ext_start_queue(struct nvme_tcp_queue *queue)
{
	int qid = nvme_tcp_queue_id(queue);
	struct nvme_tcp_ext *ext;

	if (!qid)
		return;
	mutex_lock(&nvme_tcp_ext_mutex);
	ext = nvme_tcp_ext_locked();
	if (ext && ext->ctrl == queue->ctrl)
		bpf_coro_instance_open(&ext->held[qid]);
	mutex_unlock(&nvme_tcp_ext_mutex);
}

/*
 * @task was bound to queue @qid of the controller with instance @ctrl. The queue "held" of it
 * may be stalled: the thread that served it ended, or a lease ran out. It takes no request
 * then until a program asks it for one. The new thread waits for kicks, and nothing kicks it for
 * a hold that was declined. So the bind ends the stall: it says who serves the queue now. A
 * thread that takes nothing out lets a lease run out, and the queue stalls again.
 *
 * A BPF kernel thread that binds the queue to itself, in its body, is the server of the queue
 * "held" from here on, see bpf_coro_instance_serve(): where its body ends, the keeper gives
 * back at once what waits. A thread that a count drives never finds its queue empty, which is
 * the other way to be the server. The keeper takes the caller for the server and no task that
 * a caller names, since only a body knows that it has not ended yet. So a bind by another
 * task, as by the loader, ends the stall and names nobody.
 *
 * bpf_coro_instance_open() also opens a closed instance, and only the instance of a live queue
 * is open. A stop clears LIVE before it shuts the instance under the mutex, so a queue that is
 * live here is shut after this, if it stops. For the same reason the instance is open where
 * the thread is named.
 */
static noinline void nvme_tcp_ext_bound(u32 ctrl, u32 qid, struct task_struct *task)
{
	struct nvme_tcp_ext *ext;

	mutex_lock(&nvme_tcp_ext_mutex);
	ext = nvme_tcp_ext_locked();
	if (ext && ext->ctrl->ctrl.instance == ctrl && qid < ext->nr_queues &&
	    test_bit(NVME_TCP_Q_LIVE, &ext->ctrl->queues[qid].flags)) {
		if (task == current)
			bpf_coro_instance_serve(&ext->held[qid]);
		else
			bpf_coro_instance_open(&ext->held[qid]);
	}
	mutex_unlock(&nvme_tcp_ext_mutex);
}

/*
 * A request timed out while an extension is attached. If the request waits in the queue
 * "held", it was never sent: take it back and queue it. Returns true then, and the request
 * has its time again. A request that a program has in its hands is not taken back, and the
 * driver handles its timeout as if it had been sent.
 *
 * The keeper finds the instance through the link of the request. The read section keeps the
 * instance there: a detach frees the instances a grace period after it closed them, see
 * bpf_nvme_tcp_ops_unreg(). The link of a request that never waited is idle, also that of a
 * request of another controller: nvme_tcp_init_request() clears every link.
 */
static noinline bool nvme_tcp_ext_timeout(struct request *rq)
{
	struct nvme_tcp_request *req = blk_mq_rq_to_pdu(rq);
	bool held;

	rcu_read_lock();
	held = bpf_coro_queue_take_back(&req->held);
	if (held)
		nvme_tcp_ext_queue(req);
	rcu_read_unlock();
	return held;
}

/*
 * The turns of a queue.
 *
 * An extension with kick() makes each turn that a bound queue is owed an invocation of the path
 * "nvme_tcp_turn" in tcp_graph.h. Where the driver makes the queue owed, the kernel enters
 * kick() with the binding, see nvme_tcp_turn_enter(). The program suspends the turn into the
 * queue "thread" of the binding with bpf_nvme_tcp_owe(), which wakes the thread. The thread
 * takes the continuation out with bpf_nvme_tcp_take() and calls it, and the continuation runs
 * the turn with bpf_nvme_tcp_turn_run(). So the work of the queue reaches the thread as a
 * continuation, which the thread resumes.
 *
 * A binding has one turn of the path at a time, and hosts its frame. NVME_TCP_EXEC_INVOKED is
 * set from the entry of kick() to the end of the turn. A kick that finds the queue owed folds
 * into the turn that is owed, as with io_work. A kick that comes while a turn of the path runs
 * makes the queue owed, and the turn enters kick() for it once it is over. A turn that leaves
 * work does the same.
 *
 * A turn that a program ends with bpf_nvme_tcp_turn_native() or drops stays owed, and the
 * thread runs it with bpf_nvme_tcp_round(), as without the extension. So does a turn that the
 * kernel takes back: when its lease runs out, when the thread that served the instance ends,
 * when the binding ends and when the extension is detached.
 */
static DEFINE_STATIC_KEY_FALSE(nvme_tcp_turn_key);	/* an extension with kick() is attached */

static void nvme_tcp_turn_back(struct bpf_coro_instance *inst, struct bpf_coro_link *link,
			       enum bpf_coro_queue_cause cause);

/*
 * The queue "thread" of the graph. Its continuations sleep, so the keeper takes turns back on
 * a workqueue of kernel threads. It is one of its own: the work that ends the bindings of a
 * thread runs on that of the driver and shuts their instances, which flushes the work of the
 * keeper, and no work may flush another of its own workqueue, whose rescuer runs one at a
 * time. A turn that the keeper takes back goes to the thread, which memory reclaim may wait
 * for, so the workqueue has a rescuer too.
 */
static struct workqueue_struct *nvme_tcp_turn_wq;
static struct bpf_coro_queue nvme_tcp_turn_queue = {
	.graph = &nvme_tcp_turn_graph,
	.queue = NVME_TCP_Q_THREAD,
	.drop = nvme_tcp_turn_back,
};

/* The binding that hosts @frame, see struct blk_mq_turn_host. */
static struct nvme_tcp_exec *nvme_tcp_turn_exec(void *frame)
{
	return container_of(frame, struct nvme_tcp_exec, host.frame);
}

/* Wake the thread of @exec, unless it is the caller, see nvme_tcp_exec_kick(). */
static void nvme_tcp_turn_wake(struct nvme_tcp_exec *exec)
{
	if (!(in_task() && current == exec->task))
		bpf_task_wake_direct(exec->task);
}

/*
 * @queue of @exec was made owed. Enter kick() of the extension with the binding, if the
 * extension has kick() and is attached to the controller of @queue. Returns false if the thread
 * is to run the turn with bpf_nvme_tcp_round(): there is no such kick(), or the queue is not
 * live. Returns true if a turn of the path has the queue: this one, or one that runs, which
 * enters kick() again once it is over, see nvme_tcp_turn_over(). The ends of the turn wake the
 * thread. In a read section of RCU.
 *
 * kick() is called as the function of the program, with no trampoline in between, as arrive()
 * is. A trampoline skips a program that it finds running on the CPU, and a turn that no program
 * ends would stay with the path.
 */
static bool nvme_tcp_turn_enter(struct nvme_tcp_exec *exec, struct nvme_tcp_queue *queue)
{
	/* The context of a struct_ops program is the arguments of its member. */
	u64 ctx[1] = { (unsigned long)exec };
	struct nvme_tcp_ext *ext;

	if (!static_branch_unlikely(&nvme_tcp_turn_key))
		return false;
	ext = rcu_dereference(nvme_tcp_ext);
	if (!ext || !ext->kick || ext->ctrl != queue->ctrl ||
	    !test_bit(NVME_TCP_Q_LIVE, &queue->flags))
		return false;
	if (test_and_set_bit(NVME_TCP_EXEC_INVOKED, &exec->flags))
		return true;
	migrate_disable();
	bpf_prog_run(ext->kick, ctx);
	migrate_enable();
	return true;
}

/*
 * The turn of @exec left the path without a turn that ran: the thread runs it with
 * bpf_nvme_tcp_round(). The queue is owed: the kick that entered kick() made it so.
 */
static void nvme_tcp_turn_leave(struct nvme_tcp_exec *exec)
{
	clear_bit(NVME_TCP_EXEC_INVOKED, &exec->flags);
	nvme_tcp_turn_wake(exec);
}

/*
 * The turn of a continuation is over. A kick that came while it ran found the turn on the path
 * and left the queue owed, and so did a turn that left work. Enter kick() for it now. The
 * kick looks at INVOKED after it made the queue owed, and this looks at OWED after it cleared
 * INVOKED: one of the two sees the other, and enters kick(). @queue is NULL once the binding
 * has ended. With the mutex of the binding held, in a read section of RCU.
 */
static void nvme_tcp_turn_over(struct nvme_tcp_exec *exec, struct nvme_tcp_queue *queue)
{
	clear_bit(NVME_TCP_EXEC_INVOKED, &exec->flags);
	smp_mb__after_atomic();
	if (queue && test_bit(NVME_TCP_EXEC_OWED, &exec->flags) &&
	    !nvme_tcp_turn_enter(exec, queue))
		nvme_tcp_turn_wake(exec);
}

/* The keeper took a turn back, see "The turns of a queue". */
static void nvme_tcp_turn_back(struct bpf_coro_instance *inst, struct bpf_coro_link *link,
			       enum bpf_coro_queue_cause cause)
{
	nvme_tcp_turn_leave(container_of(link, struct nvme_tcp_exec, turn));
}

/*
 * The extension with kick() goes from @ctrl, and runs no kick() any more. Take back every turn
 * that waits for a thread of its queues, and wait for the continuations that the threads hold,
 * while the code of the frames is there. The instances take turns again for the next extension.
 * With nvme_tcp_ext_mutex held.
 */
static void nvme_tcp_turn_reset(struct nvme_tcp_ctrl *ctrl)
{
	struct nvme_tcp_exec *exec;
	unsigned long id;

	mutex_lock(&nvme_tcp_exec_mutex);
	xa_for_each(&nvme_tcp_exec_ids, id, exec) {
		if (id >> 16 != ctrl->ctrl.instance)
			continue;
		bpf_coro_instance_shut(&exec->turns);
		bpf_coro_instance_open(&exec->turns);
	}
	mutex_unlock(&nvme_tcp_exec_mutex);
	bpf_coro_queue_synchronize(&nvme_tcp_turn_queue);
}

/* The programs of the members, by their expected_attach_type. */
struct nvme_tcp_ext_progs {
	const struct bpf_prog *arrive;
	const struct bpf_prog *kick;
};

static int nvme_tcp_ext_prog(struct bpf_prog *prog, void *data)
{
	struct nvme_tcp_ext_progs *progs = data;

	if (prog->expected_attach_type == NVME_TCP_OPS_KICK)
		progs->kick = prog;
	else
		progs->arrive = prog;
	return 0;
}

/* Find the controller with @instance and take a reference on it. */
static struct nvme_tcp_ctrl *nvme_tcp_ext_get_ctrl(u32 instance)
{
	struct nvme_tcp_ctrl *ctrl, *found = NULL;

	mutex_lock(&nvme_tcp_ctrl_mutex);
	list_for_each_entry(ctrl, &nvme_tcp_ctrl_list, list) {
		/* A controller is on the list until it is freed, so its last reference may be gone. */
		if (ctrl->ctrl.instance == instance &&
		    nvme_ctrl_state(&ctrl->ctrl) < NVME_CTRL_DELETING &&
		    kobject_get_unless_zero(&ctrl->ctrl.device->kobj)) {
			found = ctrl;
			break;
		}
	}
	mutex_unlock(&nvme_tcp_ctrl_mutex);
	return found;
}

/*
 * Every instance starts open. A queue that is not live holds nothing all the same, see
 * bpf_nvme_tcp_hold(), and a queue that stops from here on shuts its instance: the key of
 * nvme_tcp_bpf_stop_queue() is on before the attachment is published.
 */
static int bpf_nvme_tcp_ops_reg(void *kdata, struct bpf_link *link)
{
	struct nvme_tcp_ext_progs progs = {};
	struct bpf_nvme_tcp_ops *ops = kdata;
	struct nvme_tcp_ctrl *ctrl;
	struct nvme_tcp_ext *ext;
	int err = 0;
	u32 qid;

	bpf_struct_ops_for_each_prog(kdata, nvme_tcp_ext_prog, &progs);
	if (!progs.arrive && !progs.kick)
		return -EINVAL;
	ctrl = nvme_tcp_ext_get_ctrl(ops->ctrl);
	if (!ctrl)
		return -ENODEV;
	ext = kvzalloc(struct_size(ext, held, ctrl->nr_allocated_queues), GFP_KERNEL);
	if (!ext) {
		nvme_put_ctrl(&ctrl->ctrl);
		return -ENOMEM;
	}
	ext->ops = ops;
	ext->ctrl = ctrl;
	ext->prog = progs.arrive;
	ext->kick = progs.kick;
	ext->nr_queues = ctrl->nr_allocated_queues;
	for (qid = 0; qid < ext->nr_queues; qid++)
		bpf_coro_instance_init(&ext->held[qid], &nvme_tcp_held_queue);

	mutex_lock(&nvme_tcp_ext_mutex);
	if (nvme_tcp_ext_locked()) {
		err = -EBUSY;
	} else {
		if (ext->prog) {
			static_call_update(nvme_tcp_ext_arrive_call, ext->prog->bpf_func);
			static_branch_inc(&nvme_tcp_ext_key);
		}
		if (ext->kick)
			static_branch_inc(&nvme_tcp_turn_key);
		static_branch_enable(&nvme_tcp_bpf_key);
		rcu_assign_pointer(nvme_tcp_ext, ext);
	}
	mutex_unlock(&nvme_tcp_ext_mutex);
	if (err) {
		nvme_put_ctrl(&ctrl->ctrl);
		kvfree(ext);
	}
	return err;
}

/*
 * The extension goes. No arrive() runs once it is unpublished and its readers are gone. The
 * keeper then gives back every request that waits, and waits for the programs that hold a
 * continuation, while the code of the frames is there: bpf_coro_instance_shut() for each
 * instance. One grace period behind the last shut is the wait for all of them. It is for the
 * kfuncs that still queue a request that they gave up, see bpf_coro_queue_synchronize(). So
 * the controller and its queues may go once this returns.
 *
 * A timeout finds an instance through the link of its request, in a read section of RCU, see
 * nvme_tcp_ext_timeout(). No link leads to a shut instance, so the instances are freed after
 * that grace period too, whether a shut asked for it or not.
 *
 * The turns that the bound queues of the controller owe kick() go back the same way, see
 * nvme_tcp_turn_reset().
 */
static void bpf_nvme_tcp_ops_unreg(void *kdata, struct bpf_link *link)
{
	struct nvme_tcp_ext *ext;
	u32 qid;

	mutex_lock(&nvme_tcp_ext_mutex);
	ext = nvme_tcp_ext_locked();
	if (!ext || ext->ops != kdata) {
		mutex_unlock(&nvme_tcp_ext_mutex);
		return;
	}
	RCU_INIT_POINTER(nvme_tcp_ext, NULL);
	synchronize_rcu();
	for (qid = 1; qid < ext->nr_queues; qid++)
		bpf_coro_instance_shut(&ext->held[qid]);
	bpf_coro_queue_synchronize(&nvme_tcp_held_queue);
	if (ext->kick) {
		nvme_tcp_turn_reset(ext->ctrl);
		static_branch_dec(&nvme_tcp_turn_key);
	}
	if (ext->prog) {
		static_branch_dec(&nvme_tcp_ext_key);
		static_call_update(nvme_tcp_ext_arrive_call, nvme_tcp_ext_no_arrive);
	}
	mutex_unlock(&nvme_tcp_ext_mutex);
	nvme_put_ctrl(&ext->ctrl->ctrl);
	kvfree(ext);
}

static void bpf_nvme_tcp_ops__arrive(struct request *rq__ref)
{
}

static void bpf_nvme_tcp_ops__kick(struct nvme_tcp_exec *exec__ref)
{
}

static struct bpf_nvme_tcp_ops __bpf_nvme_tcp_ops_stubs = {
	.arrive = bpf_nvme_tcp_ops__arrive,
	.kick = bpf_nvme_tcp_ops__kick,
};

static bool bpf_nvme_tcp_ops_is_valid_access(int off, int size, enum bpf_access_type type,
					     const struct bpf_prog *prog,
					     struct bpf_insn_access_aux *info)
{
	return bpf_tracing_btf_ctx_access(off, size, type, prog, info);
}

static const struct bpf_verifier_ops bpf_nvme_tcp_verifier_ops = {
	.get_func_proto = bpf_base_func_proto,
	.is_valid_access = bpf_nvme_tcp_ops_is_valid_access,
};

static int bpf_nvme_tcp_ops_init(struct btf *btf)
{
	return 0;
}

/* arrive() runs with bottom halves off, and kick() also runs in softirq. */
static int bpf_nvme_tcp_ops_check_member(const struct btf_type *t,
					 const struct btf_member *member,
					 const struct bpf_prog *prog)
{
	return prog->sleepable ? -EINVAL : 0;
}

static int bpf_nvme_tcp_ops_init_member(const struct btf_type *t,
					const struct btf_member *member,
					void *kdata, const void *udata)
{
	const struct bpf_nvme_tcp_ops *uops = udata;
	struct bpf_nvme_tcp_ops *ops = kdata;

	switch (__btf_member_bit_offset(t, member) / 8) {
	case offsetof(struct bpf_nvme_tcp_ops, ctrl):
		ops->ctrl = uops->ctrl;
		return 1;
	case offsetof(struct bpf_nvme_tcp_ops, flags):
		if (uops->flags)
			return -EINVAL;
		return 1;
	}
	return 0;
}

static int bpf_nvme_tcp_ops_validate(void *kdata)
{
	struct bpf_nvme_tcp_ops *ops = kdata;

	return ops->arrive || ops->kick ? 0 : -EINVAL;
}

static struct bpf_struct_ops bpf_bpf_nvme_tcp_ops = {
	.verifier_ops = &bpf_nvme_tcp_verifier_ops,
	.init = bpf_nvme_tcp_ops_init,
	.check_member = bpf_nvme_tcp_ops_check_member,
	.init_member = bpf_nvme_tcp_ops_init_member,
	.validate = bpf_nvme_tcp_ops_validate,
	.reg = bpf_nvme_tcp_ops_reg,
	.unreg = bpf_nvme_tcp_ops_unreg,
	.cfi_stubs = &__bpf_nvme_tcp_ops_stubs,
	.name = "bpf_nvme_tcp_ops",
	.owner = THIS_MODULE,
};

__bpf_kfunc_start_defs();

/**
 * bpf_nvme_tcp_send - Give a request to the kernel, which sends it
 * @rq: the request
 *
 * The end of the path. The kernel queues the request as it would have without the program.
 * In arrive() the task that dispatches the request does so when the program returns, and it
 * sends in line where the native code does. In a continuation the request joins the list of
 * its queue, and the work of the queue sends it.
 */
__bpf_kfunc void bpf_nvme_tcp_send(struct request *rq)
{
	struct nvme_tcp_request *req = blk_mq_rq_to_pdu(rq);

	if (req->arrive) {
		req->arrive = NULL;
		return;
	}
	nvme_tcp_ext_give(req);
}

/**
 * bpf_nvme_tcp_hold - Hold a request at its queue
 * @frame__coro_offer: the frame of the coroutine, which is in the request, see
 *	bpf_coro_frame_alloc_rq()
 * @level: the level to wait at, below BPF_NVME_TCP_HELD_LEVELS. Level 0 leaves first.
 * @aux: the program that calls, which the verifier passes
 *
 * Suspends the request into the queue "held" of its nvme-tcp queue. The request waits there
 * with its tag, and its timeout runs. It waits until a program takes the continuation out
 * with bpf_nvme_tcp_dequeue(), or until the kernel takes the request back and sends it.
 *
 * Return: true if the queue has the request. False if the kfunc declines, and the program
 * goes on with the request and the frame. It declines for a queue that is not live, a queue
 * that holds BPF_NVME_TCP_HELD_MAX requests, a level out of range, a queue that is stalled,
 * and an extension that is being detached. A queue is stalled when a lease ran out in it, and
 * when the thread that served it ended. It is until a program asks it for a continuation with
 * bpf_nvme_tcp_dequeue(), or a thread is bound to the nvme-tcp queue.
 */
__bpf_kfunc bool bpf_nvme_tcp_hold(void *frame__coro_offer, u32 level, struct bpf_prog_aux *aux)
{
	struct nvme_tcp_request *req = blk_mq_rq_to_pdu(blk_mq_frame_rq(frame__coro_offer));
	struct nvme_tcp_queue *queue = req->queue;
	struct nvme_tcp_ext *ext;
	bool *arrive;

	ext = rcu_dereference_bh(nvme_tcp_ext);
	if (!ext || ext->ctrl != queue->ctrl || !test_bit(NVME_TCP_Q_LIVE, &queue->flags))
		return false;
	/* A continuation can have the request before the keeper returns, so forget arrive() first. */
	arrive = req->arrive;
	req->arrive = NULL;
	if (bpf_coro_queue_enqueue_hosted(&ext->held[nvme_tcp_queue_id(queue)], &req->held,
					  frame__coro_offer, level, aux->prog)) {
		req->arrive = arrive;
		return false;
	}
	if (arrive)
		*arrive = true;
	return true;
}

/**
 * bpf_nvme_tcp_dequeue - Take a continuation out of the queue "held" of an nvme-tcp queue
 * @ctrl: the instance of the controller that the extension is attached to
 * @qid: the I/O queue
 * @aux: the program that calls, which the verifier passes
 *
 * Lower levels leave first, and the requests of one level leave in the order in which they
 * came. The program calls the continuation, or it gives it back with bpf_nvme_tcp_drop(). It
 * does both with bottom halves off, and it does not sleep in between.
 *
 * Return: the continuation, or NULL. There is none if no request waits that the program may
 * resume: it resumes the frames of the struct_ops program that it is bound to.
 */
__bpf_kfunc struct bpf_nvme_tcp_cont *bpf_nvme_tcp_dequeue(u32 ctrl, u32 qid,
							   struct bpf_prog_aux *aux)
{
	struct bpf_coro_instance *inst = nvme_tcp_held_of(ctrl, qid);
	struct bpf_coro_link *link;

	link = inst ? bpf_coro_queue_dequeue(inst, aux) : NULL;
	return link ? link->frame : NULL;
}

/**
 * bpf_nvme_tcp_drop - Give a continuation back without calling it
 * @cont: the continuation
 *
 * The kernel sends the request, as if the continuation had called bpf_nvme_tcp_send().
 */
__bpf_kfunc void bpf_nvme_tcp_drop(struct bpf_nvme_tcp_cont *cont)
{
	/*
	 * The kfunc ends the request in line, like bpf_nvme_tcp_send(). A program can drop a
	 * continuation in no read section, and what follows the shut of the instance waits for
	 * a read section of RCU, see bpf_coro_instance_shut().
	 */
	rcu_read_lock();
	nvme_tcp_ext_give(blk_mq_rq_to_pdu(blk_mq_frame_rq(cont)));
	rcu_read_unlock();
}

/**
 * bpf_nvme_tcp_held - How many requests wait in the queue "held" of an nvme-tcp queue
 * @ctrl: the instance of the controller that the extension is attached to
 * @qid: the I/O queue
 *
 * A stalled queue answers apart from an empty one, so that the thread that serves it knows to
 * ask: the queue takes no request until a program calls bpf_nvme_tcp_dequeue() for it, see
 * bpf_nvme_tcp_hold(). It may still have requests then, whose leases have not run out.
 *
 * Return: the number, which is a snapshot. -ETIMEDOUT if the queue is stalled. -ENOENT if no
 * extension is attached to the controller, or if it has no such I/O queue.
 */
__bpf_kfunc int bpf_nvme_tcp_held(u32 ctrl, u32 qid)
{
	struct bpf_coro_instance *inst;
	int ret = -ENOENT;

	rcu_read_lock();
	inst = nvme_tcp_held_of(ctrl, qid);
	if (inst)
		ret = bpf_coro_instance_stalled(inst) ? -ETIMEDOUT : bpf_coro_instance_pending(inst);
	rcu_read_unlock();
	return ret;
}

/**
 * bpf_nvme_tcp_held_age - How long the oldest request of the queue "held" has waited
 * @ctrl: the instance of the controller that the extension is attached to
 * @qid: the I/O queue
 *
 * For a thread that bounds the wait of a request below the lease. It takes requests out while
 * the age is above its bound, and it parks for no longer than the bound less the age. The age
 * is that of the request that waits longest, at whatever level, and it counts from the last
 * hold of that request.
 *
 * The kfunc takes the lock of the queue "held" unless the queue is empty, so it is not for the
 * path of every request. The thread that serves the queue calls it once in a pass over the
 * queue. arrive() cannot call it: the kfunc is for syscall programs only.
 *
 * Return: the time in ns since that hold, 1 at least. 0 if no request waits, also when no
 * extension is attached to the controller or it has no such I/O queue.
 */
__bpf_kfunc u64 bpf_nvme_tcp_held_age(u32 ctrl, u32 qid)
{
	struct bpf_coro_instance *inst;
	u64 age = 0;

	rcu_read_lock();
	inst = nvme_tcp_held_of(ctrl, qid);
	if (inst)
		age = bpf_coro_instance_age(inst);
	rcu_read_unlock();
	return age;
}

/**
 * bpf_nvme_tcp_owe - Give the turn that a queue is owed to the thread that it is bound to
 * @frame__coro_offer: the frame of the coroutine, which is in the binding, see
 *	bpf_coro_frame_alloc_turn()
 * @aux: the program that calls, which the verifier passes
 *
 * Suspends the turn into the queue "thread" of the binding, and wakes the thread, unless the
 * thread is the caller. The thread takes the continuation out with bpf_nvme_tcp_take(), and
 * the continuation runs the turn with bpf_nvme_tcp_turn_run().
 *
 * Return: true if the queue "thread" has the turn. False if the kfunc declines, and the program
 * goes on with the binding and the frame. It declines for a queue that is not live, and for an
 * instance that is stalled or shut: the lease of a turn ran out, the thread that served it
 * ended, or the binding is ending.
 */
__bpf_kfunc bool bpf_nvme_tcp_owe(void *frame__coro_offer, struct bpf_prog_aux *aux)
{
	struct nvme_tcp_exec *exec = nvme_tcp_turn_exec(frame__coro_offer);
	struct nvme_tcp_queue *queue = READ_ONCE(exec->queue);

	if (!queue || !test_bit(NVME_TCP_Q_LIVE, &queue->flags))
		return false;
	if (bpf_coro_queue_enqueue_hosted(&exec->turns, &exec->turn, frame__coro_offer, 0,
					  aux->prog))
		return false;
	/* The read section of the kick keeps the binding, and the binding keeps the task. */
	nvme_tcp_turn_wake(exec);
	return true;
}

/**
 * bpf_nvme_tcp_take - Take the turn that a bound queue is owed out of its queue "thread"
 * @ctrl: the instance of the controller
 * @qid: the queue
 * @aux: the program that calls, which the verifier passes
 *
 * The program calls the continuation, or gives it back with bpf_nvme_tcp_turn_drop(). Where
 * kick() gave the queue a turn, bpf_nvme_tcp_round() runs none and says BPF_NVME_TCP_WAITS:
 * the thread takes the turn out with this.
 *
 * Return: the continuation, or NULL. There is none if no turn waits that the program may
 * resume: it resumes the frames of the struct_ops program that it is bound to.
 */
__bpf_kfunc struct bpf_nvme_tcp_turn_cont *bpf_nvme_tcp_take(u32 ctrl, u32 qid,
							     struct bpf_prog_aux *aux)
{
	struct bpf_coro_link *link = NULL;
	struct nvme_tcp_exec *exec;

	rcu_read_lock();
	exec = xa_load(&nvme_tcp_exec_ids, nvme_tcp_exec_id(ctrl, qid));
	if (exec)
		link = bpf_coro_queue_dequeue(&exec->turns, aux);
	rcu_read_unlock();
	return link ? link->frame : NULL;
}

/**
 * bpf_nvme_tcp_turn_drop - Give a turn back without calling its continuation
 * @cont: the continuation
 *
 * The queue stays owed, and the thread runs the turn with bpf_nvme_tcp_round().
 */
__bpf_kfunc void bpf_nvme_tcp_turn_drop(struct bpf_nvme_tcp_turn_cont *cont)
{
	struct nvme_tcp_exec *exec = nvme_tcp_turn_exec(cont);

	/* The shut of the instance stops waiting at the done: the binding goes after RCU. */
	rcu_read_lock();
	if (bpf_coro_queue_done(&exec->turn))
		nvme_tcp_turn_leave(exec);
	rcu_read_unlock();
}

/**
 * bpf_nvme_tcp_turn_native - End a turn of the path with the kernel's own
 * @exec: the binding
 *
 * The queue stays owed, and the thread runs the turn with bpf_nvme_tcp_round(), as if no
 * extension had kick(). It is the end at every node, and the end that a landing pad calls.
 */
__bpf_kfunc void bpf_nvme_tcp_turn_native(struct nvme_tcp_exec *exec)
{
	rcu_read_lock();
	if (bpf_coro_queue_done(&exec->turn))
		nvme_tcp_turn_leave(exec);
	rcu_read_unlock();
}

/**
 * bpf_nvme_tcp_turn_run - Run the turn that a bound queue is owed
 * @exec: the binding
 * @budget: as for bpf_nvme_tcp_round()
 *
 * The turn of bpf_nvme_tcp_round(): the sends of what the queue has queued if nobody else is
 * sending, and a receive, each of up to @budget bytes, 0 for no limit. It ends the invocation. A turn that leaves work, and a kick
 * that came while it ran, leave the queue owed, and the kfunc enters kick() for that: the next
 * invocation. If the caller is the thread that the queue is bound to, its next call of
 * bpf_nvme_tcp_round() for the queue returns what this returned, and runs no turn.
 *
 * Return: as bpf_nvme_tcp_round(), but never 0 or BPF_NVME_TCP_WAITS.
 */
__bpf_kfunc int bpf_nvme_tcp_turn_run(struct nvme_tcp_exec *exec, u32 budget)
{
	struct nvme_tcp_queue *queue;
	int ret;

	/* The shut of the instance stops waiting at the done, and the turn sleeps. */
	refcount_inc(&exec->ref);
	if (!bpf_coro_queue_done(&exec->turn)) {
		nvme_tcp_exec_put(exec);
		return -ESTALE;
	}
	clear_bit(NVME_TCP_EXEC_OWED, &exec->flags);
	mutex_lock(&exec->lock);
	queue = exec->queue;
	if (!queue || !test_bit(NVME_TCP_Q_LIVE, &queue->flags)) {
		ret = -ENODEV;
	} else {
		ret = nvme_tcp_exec_turn(queue, budget);
		if (ret > 0) {
			set_bit(NVME_TCP_EXEC_OWED, &exec->flags);
			ret = BPF_NVME_TCP_MORE;
		} else if (!ret) {
			ret = BPF_NVME_TCP_TURN;
		}
	}
	if (current == exec->task) {
		exec->result = ret;
		set_bit(NVME_TCP_EXEC_RESULT, &exec->flags);
	}
	rcu_read_lock();
	nvme_tcp_turn_over(exec, queue);
	rcu_read_unlock();
	mutex_unlock(&exec->lock);
	nvme_tcp_exec_put(exec);
	return ret;
}

__bpf_kfunc_end_defs();

/*
 * The graph says who may call the edges: a kfunc of the path needs an invocation or a
 * continuation of the path. arrive() and its continuations call them, and the continuations
 * are code of syscall programs, which also serve the queue. The graph also says what the load
 * of a program that calls a kfunc of the path needs, CAP_SYS_ADMIN, so the set has no filter.
 */
BTF_KFUNCS_START(nvme_tcp_ext_kfunc_ids)
BTF_ID_FLAGS(func, bpf_nvme_tcp_send, KF_RELEASE)
BTF_ID_FLAGS(func, bpf_nvme_tcp_hold, KF_CORO_ENQ | KF_IMPLICIT_ARGS)
BTF_ID_FLAGS(func, bpf_nvme_tcp_dequeue, KF_CORO_DEQ | KF_ACQUIRE | KF_RET_NULL | KF_IMPLICIT_ARGS)
BTF_ID_FLAGS(func, bpf_nvme_tcp_drop, KF_RELEASE)
BTF_ID_FLAGS(func, bpf_nvme_tcp_held)
BTF_KFUNCS_END(nvme_tcp_ext_kfunc_ids)

static const struct btf_kfunc_id_set nvme_tcp_ext_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &nvme_tcp_ext_kfunc_ids,
};

/*
 * What only the thread that serves a queue calls: the kfunc takes the lock of an instance, and
 * arrive() has every request. So it is not registered for struct_ops programs. A function of a
 * frame is code of a syscall program, and the thread calls it.
 */
BTF_KFUNCS_START(nvme_tcp_serve_kfunc_ids)
BTF_ID_FLAGS(func, bpf_nvme_tcp_held_age)
BTF_KFUNCS_END(nvme_tcp_serve_kfunc_ids)

static const struct btf_kfunc_id_set nvme_tcp_serve_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &nvme_tcp_serve_kfunc_ids,
};

/*
 * The edges of the path "nvme_tcp_turn", for kick() and for the continuations of its queue,
 * which are code of syscall programs. The graph says where code may call each of them.
 */
BTF_KFUNCS_START(nvme_tcp_turn_kfunc_ids)
BTF_ID_FLAGS(func, bpf_nvme_tcp_owe, KF_CORO_ENQ | KF_IMPLICIT_ARGS)
BTF_ID_FLAGS(func, bpf_nvme_tcp_take, KF_CORO_DEQ | KF_ACQUIRE | KF_RET_NULL | KF_IMPLICIT_ARGS)
BTF_ID_FLAGS(func, bpf_nvme_tcp_turn_drop, KF_RELEASE)
BTF_ID_FLAGS(func, bpf_nvme_tcp_turn_native, KF_RELEASE)
BTF_ID_FLAGS(func, bpf_nvme_tcp_turn_run, KF_RELEASE | KF_SLEEPABLE)
BTF_KFUNCS_END(nvme_tcp_turn_kfunc_ids)

static const struct btf_kfunc_id_set nvme_tcp_turn_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &nvme_tcp_turn_kfunc_ids,
};

/*
 * The graph comes first: no program must get a request before the verifier knows the graph,
 * and the keeper reads the rules of the queue "held" from the registered graph. The driver
 * works without the extension, so a failure here only says so.
 */
static void __init nvme_tcp_ext_init(void)
{
	int err;

	/* The code of an extension reads the bounds of the queue "held" from BTF. */
	BTF_TYPE_EMIT_ENUM(BPF_NVME_TCP_HELD_LEVELS);
	/* No instance was shut yet, and a queue that stops waits for no grace period. */
	nvme_tcp_ext_shut = get_completed_synchronize_rcu();
	nvme_tcp_rq_graph.owner = THIS_MODULE;
	nvme_tcp_turn_graph.owner = THIS_MODULE;
	nvme_tcp_held_queue.wq = nvme_tcp_wq;
	nvme_tcp_turn_wq = alloc_workqueue("nvme_tcp_turn_wq", WQ_MEM_RECLAIM | WQ_UNBOUND, 0);
	nvme_tcp_turn_queue.wq = nvme_tcp_turn_wq;
	err = nvme_tcp_turn_wq ? 0 : -ENOMEM;
	err = err ?: bpf_computation_graph_register(&nvme_tcp_rq_graph);
	err = err ?: bpf_computation_graph_register(&nvme_tcp_turn_graph);
	err = err ?: bpf_coro_queue_init(&nvme_tcp_held_queue);
	err = err ?: bpf_coro_queue_init(&nvme_tcp_turn_queue);
	err = err ?: register_btf_kfunc_id_set(BPF_PROG_TYPE_STRUCT_OPS, &nvme_tcp_ext_kfunc_set);
	err = err ?: register_btf_kfunc_id_set(BPF_PROG_TYPE_SYSCALL, &nvme_tcp_ext_kfunc_set);
	err = err ?: register_btf_kfunc_id_set(BPF_PROG_TYPE_SYSCALL, &nvme_tcp_serve_kfunc_set);
	err = err ?: register_btf_kfunc_id_set(BPF_PROG_TYPE_STRUCT_OPS, &nvme_tcp_turn_kfunc_set);
	err = err ?: register_btf_kfunc_id_set(BPF_PROG_TYPE_SYSCALL, &nvme_tcp_turn_kfunc_set);
	err = err ?: register_bpf_struct_ops(&bpf_bpf_nvme_tcp_ops, bpf_nvme_tcp_ops);
	if (err)
		pr_warn("no struct_ops for the requests of a controller (%d)\n", err);
}

static void __exit nvme_tcp_ext_exit(void)
{
	bpf_computation_graph_unregister(&nvme_tcp_turn_graph);
	bpf_computation_graph_unregister(&nvme_tcp_rq_graph);
	if (nvme_tcp_turn_wq)
		destroy_workqueue(nvme_tcp_turn_wq);
}
#else
static inline void nvme_tcp_exec_init(void)
{
}

static inline void nvme_tcp_exec_exit(void)
{
}

static inline void nvme_tcp_ext_init(void)
{
}

static inline void nvme_tcp_ext_exit(void)
{
}
#endif /* NVME_TCP_BPF */

static int __init nvme_tcp_init_module(void)
{
	unsigned int wq_flags = WQ_MEM_RECLAIM | WQ_HIGHPRI | WQ_SYSFS;
	int cpu;

	BUILD_BUG_ON(sizeof(struct nvme_tcp_hdr) != 8);
	BUILD_BUG_ON(sizeof(struct nvme_tcp_cmd_pdu) != 72);
	BUILD_BUG_ON(sizeof(struct nvme_tcp_data_pdu) != 24);
	BUILD_BUG_ON(sizeof(struct nvme_tcp_rsp_pdu) != 24);
	BUILD_BUG_ON(sizeof(struct nvme_tcp_r2t_pdu) != 24);
	BUILD_BUG_ON(sizeof(struct nvme_tcp_icreq_pdu) != 128);
	BUILD_BUG_ON(sizeof(struct nvme_tcp_icresp_pdu) != 128);
	BUILD_BUG_ON(sizeof(struct nvme_tcp_term_pdu) != 24);

	if (wq_unbound)
		wq_flags |= WQ_UNBOUND;
	else
		wq_flags |= WQ_PERCPU;

	nvme_tcp_wq = alloc_workqueue("nvme_tcp_wq", wq_flags, 0);
	if (!nvme_tcp_wq)
		return -ENOMEM;

	for_each_possible_cpu(cpu)
		nvme_tcp_cpu_queues[cpu] = 0;

	nvme_tcp_ext_init();
	nvme_tcp_exec_init();
	nvmf_register_transport(&nvme_tcp_transport);
	return 0;
}

static void __exit nvme_tcp_cleanup_module(void)
{
	struct nvme_tcp_ctrl *ctrl;

	nvmf_unregister_transport(&nvme_tcp_transport);

	mutex_lock(&nvme_tcp_ctrl_mutex);
	list_for_each_entry(ctrl, &nvme_tcp_ctrl_list, list)
		nvme_delete_ctrl(&ctrl->ctrl);
	mutex_unlock(&nvme_tcp_ctrl_mutex);
	flush_workqueue(nvme_delete_wq);

	nvme_tcp_exec_exit();
	nvme_tcp_ext_exit();
	destroy_workqueue(nvme_tcp_wq);
}

module_init(nvme_tcp_init_module);
module_exit(nvme_tcp_cleanup_module);

MODULE_DESCRIPTION("NVMe host TCP transport driver");
MODULE_LICENSE("GPL v2");
MODULE_ALIAS("nvme-tcp");
