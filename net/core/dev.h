/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef _NET_CORE_DEV_H
#define _NET_CORE_DEV_H

#include <linux/bpf_computation_graph.h>
#include <linux/bpf_coro_queue.h>
#include <linux/cleanup.h>
#include <linux/types.h>
#include <linux/rwsem.h>
#include <linux/netdevice.h>
#include <net/netdev_lock.h>

struct net;
struct netlink_ext_ack;
struct netdev_queue_config;
struct cpumask;
struct pp_memory_provider_params;

/* Random bits of netdevice that don't need to be exposed */
#define FLOW_LIMIT_HISTORY	(1 << 7)  /* must be ^2 and !overflow buckets */
struct sd_flow_limit {
	struct rcu_head		rcu;
	unsigned int		count;
	u8			log_buckets;
	unsigned int		history_head;
	u16			history[FLOW_LIMIT_HISTORY];
	u8			buckets[];
};

extern int netdev_flow_limit_table_len;

struct napi_struct *
netdev_napi_by_id_lock(struct net *net, unsigned int napi_id);
struct napi_struct *napi_by_id(unsigned int napi_id);
struct net_device *dev_get_by_napi_id(unsigned int napi_id);

struct net_device *netdev_put_lock(struct net_device *dev, struct net *net,
				   netdevice_tracker *tracker);

static inline struct net_device *
__netdev_put_lock(struct net_device *dev, struct net *net)
{
	return netdev_put_lock(dev, net, NULL);
}

struct net_device *
netdev_xa_find_lock(struct net *net, struct net_device *dev,
		    unsigned long *index);

DEFINE_FREE(netdev_unlock, struct net_device *, if (_T) netdev_unlock(_T));

#define for_each_netdev_lock_scoped(net, var_name, ifindex)		\
	for (struct net_device *var_name __free(netdev_unlock) = NULL;	\
	     (var_name = netdev_xa_find_lock(net, var_name, &ifindex)); \
	     ifindex++)

struct net_device *
netdev_get_by_index_lock_ops_compat(struct net *net, int ifindex);
struct net_device *
netdev_xa_find_lock_ops_compat(struct net *net, struct net_device *dev,
			       unsigned long *index);

DEFINE_FREE(netdev_unlock_ops_compat, struct net_device *,
	    if (_T) netdev_unlock_ops_compat(_T));

#define for_each_netdev_lock_ops_compat_scoped(net, var_name, ifindex)	\
	for (struct net_device *var_name __free(netdev_unlock_ops_compat) = NULL; \
	     (var_name = netdev_xa_find_lock_ops_compat(net, var_name,	\
							&ifindex));	\
	     ifindex++)

#ifdef CONFIG_PROC_FS
int __init dev_proc_init(void);
#else
#define dev_proc_init() 0
#endif

void linkwatch_init_dev(struct net_device *dev);
void linkwatch_run_queue(void);

void dev_addr_flush(struct net_device *dev);
int dev_addr_init(struct net_device *dev);
void dev_addr_check(struct net_device *dev);
void __hw_addr_flush(struct netdev_hw_addr_list *list);

#if IS_ENABLED(CONFIG_NET_SHAPER)
void net_shaper_flush_netdev(struct net_device *dev);
void net_shaper_set_real_num_tx_queues(struct net_device *dev,
				       unsigned int txq);
#else
static inline void net_shaper_flush_netdev(struct net_device *dev) {}
static inline void net_shaper_set_real_num_tx_queues(struct net_device *dev,
						     unsigned int txq) {}
#endif

/* sysctls not referred to from outside net/core/ */
extern int		netdev_unregister_timeout_secs;
extern int		weight_p;
extern int		dev_weight_rx_bias;
extern int		dev_weight_tx_bias;
extern u8		netdev_rss_key[NETDEV_RSS_KEY_LEN] __read_mostly;
extern bool		netdev_rss_key_initialized;

extern struct rw_semaphore dev_addr_sem;

/* rtnl helpers */
extern struct list_head net_todo_list;
void netdev_run_todo(void);

int netdev_alloc_config(struct net_device *dev);
void __netdev_free_config(struct netdev_config *cfg);
void netdev_free_config(struct net_device *dev);
int netdev_reconfig_start(struct net_device *dev);

int netdev_queue_config_validate(struct net_device *dev, int rxq_idx,
				 struct netdev_queue_config *qcfg,
				 struct netlink_ext_ack *extack);
int netdev_queue_config_revalidate(struct net_device *dev,
				   struct netlink_ext_ack *extack);

bool netif_rxq_has_mp(struct net_device *dev, unsigned int rxq_idx);
bool netif_rxq_is_leased(struct net_device *dev, unsigned int rxq_idx);
bool netif_is_queue_leasee(const struct net_device *dev);

void __netif_mp_uninstall_rxq(struct netdev_rx_queue *rxq,
			      const struct pp_memory_provider_params *p);

void netif_rxq_cleanup_unlease(struct netdev_rx_queue *phys_rxq,
			       struct netdev_rx_queue *virt_rxq);

/* netdev management, shared between various uAPI entry points */
struct netdev_name_node {
	struct hlist_node hlist;
	struct list_head list;
	struct net_device *dev;
	const char *name;
	struct rcu_head rcu;
};

int netdev_get_name(struct net *net, char *name, int ifindex);
int netif_change_name(struct net_device *dev, const char *newname);
int dev_change_name(struct net_device *dev, const char *newname);

#define netdev_for_each_altname(dev, namenode)				\
	list_for_each_entry((namenode), &(dev)->name_node->list, list)
#define netdev_for_each_altname_safe(dev, namenode, next)		\
	list_for_each_entry_safe((namenode), (next), &(dev)->name_node->list, \
				 list)

int netdev_name_node_alt_create(struct net_device *dev, const char *name);
int netdev_name_node_alt_destroy(struct net_device *dev, const char *name);

int dev_validate_mtu(struct net_device *dev, int mtu,
		     struct netlink_ext_ack *extack);
int netif_set_mtu_ext(struct net_device *dev, int new_mtu,
		      struct netlink_ext_ack *extack);

int dev_get_phys_port_id(struct net_device *dev,
			 struct netdev_phys_item_id *ppid);
int dev_get_phys_port_name(struct net_device *dev,
			   char *name, size_t len);

int netif_change_proto_down(struct net_device *dev, bool proto_down);
int dev_change_proto_down(struct net_device *dev, bool proto_down);
void netdev_change_proto_down_reason_locked(struct net_device *dev,
					    unsigned long mask, u32 value);

typedef int (*bpf_op_t)(struct net_device *dev, struct netdev_bpf *bpf);
int dev_change_xdp_fd(struct net_device *dev, struct netlink_ext_ack *extack,
		      int fd, int expected_fd, u32 flags);

int netif_change_tx_queue_len(struct net_device *dev, unsigned long new_len);
int dev_change_tx_queue_len(struct net_device *dev, unsigned long new_len);
void netif_set_group(struct net_device *dev, int new_group);
void dev_set_group(struct net_device *dev, int new_group);
int netif_change_carrier(struct net_device *dev, bool new_carrier);
int dev_change_carrier(struct net_device *dev, bool new_carrier);

void __dev_set_rx_mode(struct net_device *dev);
int __dev_set_promiscuity(struct net_device *dev, int inc, bool notify);
void netif_rx_mode_init(struct net_device *dev);
void netif_rx_mode_run(struct net_device *dev);
void netif_rx_mode_sync(struct net_device *dev);
void netif_rx_mode_cancel_retry(struct net_device *dev);

/* Events for the async netdev work, tracked in netdev->work_core_pending. */
enum netdev_work_core {
	NETDEV_WORK_RX_MODE	= BIT(0),	/* run the rx_mode update */
};

void __netdev_work_core_sched(struct net_device *dev, unsigned long event);
unsigned long
__netdev_work_core_cancel(struct net_device *dev, unsigned long mask);
void netdev_work_cancel_all(struct net_device *dev);

void __dev_notify_flags(struct net_device *dev, unsigned int old_flags,
			unsigned int gchanges, u32 portid,
			const struct nlmsghdr *nlh);

void unregister_netdevice_many_notify(struct list_head *head,
				      u32 portid, const struct nlmsghdr *nlh);

static inline void netif_set_up(struct net_device *dev, bool value)
{
	if (value)
		dev->flags |= IFF_UP;
	else
		dev->flags &= ~IFF_UP;

	if (!netdev_need_ops_lock(dev))
		netdev_lock(dev);
	dev->up = value;
	if (!netdev_need_ops_lock(dev))
		netdev_unlock(dev);
}

static inline void netif_set_gso_max_size(struct net_device *dev,
					  unsigned int size)
{
	/* dev->gso_max_size is read locklessly from sk_setup_caps() */
	WRITE_ONCE(dev->gso_max_size, size);
	if (size <= GSO_LEGACY_MAX_SIZE)
		WRITE_ONCE(dev->gso_ipv4_max_size, size);
}

static inline void netif_set_gso_max_segs(struct net_device *dev,
					  unsigned int segs)
{
	/* dev->gso_max_segs is read locklessly from sk_setup_caps() */
	WRITE_ONCE(dev->gso_max_segs, segs);
}

static inline void netif_set_gro_max_size(struct net_device *dev,
					  unsigned int size)
{
	/* This pairs with the READ_ONCE() in skb_gro_receive() */
	WRITE_ONCE(dev->gro_max_size, size);
	if (size <= GRO_LEGACY_MAX_SIZE)
		WRITE_ONCE(dev->gro_ipv4_max_size, size);
}

static inline void netif_set_gso_ipv4_max_size(struct net_device *dev,
					       unsigned int size)
{
	/* dev->gso_ipv4_max_size is read locklessly from sk_setup_caps() */
	WRITE_ONCE(dev->gso_ipv4_max_size, size);
}

static inline void netif_set_gro_ipv4_max_size(struct net_device *dev,
					       unsigned int size)
{
	/* This pairs with the READ_ONCE() in skb_gro_receive() */
	WRITE_ONCE(dev->gro_ipv4_max_size, size);
}

/**
 * napi_get_defer_hard_irqs - get the NAPI's defer_hard_irqs
 * @n: napi struct to get the defer_hard_irqs field from
 *
 * Return: the per-NAPI value of the defar_hard_irqs field.
 */
static inline u32 napi_get_defer_hard_irqs(const struct napi_struct *n)
{
	return READ_ONCE(n->defer_hard_irqs);
}

/**
 * napi_set_defer_hard_irqs - set the defer_hard_irqs for a napi
 * @n: napi_struct to set the defer_hard_irqs field
 * @defer: the value the field should be set to
 */
static inline void napi_set_defer_hard_irqs(struct napi_struct *n, u32 defer)
{
	WRITE_ONCE(n->defer_hard_irqs, defer);
}

/**
 * netdev_set_defer_hard_irqs - set defer_hard_irqs for all NAPIs of a netdev
 * @netdev: the net_device for which all NAPIs will have defer_hard_irqs set
 * @defer: the defer_hard_irqs value to set
 */
static inline void netdev_set_defer_hard_irqs(struct net_device *netdev,
					      u32 defer)
{
	unsigned int count = max(netdev->num_rx_queues,
				 netdev->num_tx_queues);
	struct napi_struct *napi;
	int i;

	WRITE_ONCE(netdev->napi_defer_hard_irqs, defer);
	list_for_each_entry(napi, &netdev->napi_list, dev_list)
		napi_set_defer_hard_irqs(napi, defer);

	for (i = 0; i < count; i++)
		netdev->napi_config[i].defer_hard_irqs = defer;
}

/**
 * napi_get_gro_flush_timeout - get the gro_flush_timeout
 * @n: napi struct to get the gro_flush_timeout from
 *
 * Return: the per-NAPI value of the gro_flush_timeout field.
 */
static inline unsigned long
napi_get_gro_flush_timeout(const struct napi_struct *n)
{
	return READ_ONCE(n->gro_flush_timeout);
}

/**
 * napi_set_gro_flush_timeout - set the gro_flush_timeout for a napi
 * @n: napi struct to set the gro_flush_timeout
 * @timeout: timeout value to set
 *
 * napi_set_gro_flush_timeout sets the per-NAPI gro_flush_timeout
 */
static inline void napi_set_gro_flush_timeout(struct napi_struct *n,
					      unsigned long timeout)
{
	WRITE_ONCE(n->gro_flush_timeout, timeout);
}

/**
 * netdev_set_gro_flush_timeout - set gro_flush_timeout of a netdev's NAPIs
 * @netdev: the net_device for which all NAPIs will have gro_flush_timeout set
 * @timeout: the timeout value to set
 */
static inline void netdev_set_gro_flush_timeout(struct net_device *netdev,
						unsigned long timeout)
{
	unsigned int count = max(netdev->num_rx_queues,
				 netdev->num_tx_queues);
	struct napi_struct *napi;
	int i;

	WRITE_ONCE(netdev->gro_flush_timeout, timeout);
	list_for_each_entry(napi, &netdev->napi_list, dev_list)
		napi_set_gro_flush_timeout(napi, timeout);

	for (i = 0; i < count; i++)
		netdev->napi_config[i].gro_flush_timeout = timeout;
}

/**
 * napi_get_irq_suspend_timeout - get the irq_suspend_timeout
 * @n: napi struct to get the irq_suspend_timeout from
 *
 * Return: the per-NAPI value of the irq_suspend_timeout field.
 */
static inline unsigned long
napi_get_irq_suspend_timeout(const struct napi_struct *n)
{
	return READ_ONCE(n->irq_suspend_timeout);
}

/**
 * napi_set_irq_suspend_timeout - set the irq_suspend_timeout for a napi
 * @n: napi struct to set the irq_suspend_timeout
 * @timeout: timeout value to set
 *
 * napi_set_irq_suspend_timeout sets the per-NAPI irq_suspend_timeout
 */
static inline void napi_set_irq_suspend_timeout(struct napi_struct *n,
						unsigned long timeout)
{
	WRITE_ONCE(n->irq_suspend_timeout, timeout);
}

static inline enum netdev_napi_threaded napi_get_threaded(struct napi_struct *n)
{
	/* A BPF kthread polls it, the kernel's threaded mode is off. */
	if (test_bit(NAPI_STATE_BPF, &n->state))
		return NETDEV_NAPI_THREADED_DISABLED;

	if (test_bit(NAPI_STATE_THREADED_BUSY_POLL, &n->state))
		return NETDEV_NAPI_THREADED_BUSY_POLL;

	if (test_bit(NAPI_STATE_THREADED, &n->state))
		return NETDEV_NAPI_THREADED_ENABLED;

	return NETDEV_NAPI_THREADED_DISABLED;
}

static inline enum netdev_napi_threaded
napi_get_threaded_config(struct net_device *dev, struct napi_struct *n)
{
	if (n->config)
		return n->config->threaded;
	return dev->threaded;
}

int napi_set_threaded(struct napi_struct *n,
		      enum netdev_napi_threaded threaded);

#ifdef CONFIG_BPF_SYSCALL
int napi_bpf_bind_locked(struct napi_struct *napi, struct task_struct *task);
void napi_bpf_unbind_locked(struct napi_struct *napi);
void napi_bpf_unbind_dev(struct net_device *dev);
void napi_bpf_unbind_stop(struct net_device *dev);
struct napi_struct *napi_bpf_by_id_lock(unsigned int napi_id);
int napi_bpf_poll(unsigned int napi_id, u64 flags);
bool napi_bpf_schedule(struct napi_struct *napi);
bool napi_bpf_thread_takes(const struct napi_struct *napi);
void napi_bpf_wake(const struct napi_struct *napi);
void napi_bpf_claim_owned(struct napi_struct *napi);
int napi_bpf_poll_owned(struct napi_struct *napi);
void napi_bpf_leave_work(struct napi_struct *napi, int work);
void napi_schedule_local(struct napi_struct *napi);
void napi_schedule_native(struct napi_struct *napi);
void backlog_schedule(void);

/*
 * The queue "thread" of a NAPI, for the BPF kthread that the NAPI is bound to. The first bind
 * of the NAPI allocates it, see napi_ext_bind_alloc(), so a NAPI that is never bound pays for
 * a pointer. It stays through an unbind and a new bind, and goes with the NAPI, see
 * napi_ext_del().
 *
 * napi_struct::bpf_thread is NULL until the first bind. That bind sets it before the bits
 * that say that the NAPI is bound, see napi_bpf_bind_locked(). Only the deletion of the NAPI
 * clears it, behind the unbind, and the memory is freed a grace period later.
 *
 * So two readers need no test. One owns a poll of a NAPI and has seen the bits: the NAPI is
 * not deleted under it, and it orders its load of the bits before its load of the pointer
 * with smp_rmb(). The other holds a poll that it took out of the queue: the unbind waits for
 * it. A reader that has only a read section of RCU, or the lock of the device, tests the
 * pointer: the NAPI may never have been bound, and without the lock it may be deleted
 * meanwhile.
 *
 * @inst: The queue "thread" of the NAPI: a poll that waits with a frame for the thread. The
 * keeper of <linux/bpf_coro_queue.h> keeps it.
 * @link: The place of that poll in @inst.
 * @napi: The NAPI.
 * @rcu: Frees the memory.
 */
struct napi_bpf_thread {
	struct bpf_coro_instance inst;
	struct bpf_coro_link link;
	struct napi_struct *napi;
	struct rcu_head rcu;
};

/* The kernel took @napi, or a poll of it, from its thread: no turn of the thread has a result. */
static inline void napi_bpf_forget_work(struct napi_struct *napi)
{
	atomic64_set(&napi->bpf_thread_work, 0);
}
#else
static inline void napi_bpf_unbind_locked(struct napi_struct *napi)
{
}

static inline void napi_bpf_unbind_dev(struct net_device *dev)
{
}

static inline void napi_bpf_unbind_stop(struct net_device *dev)
{
}

static inline bool napi_bpf_schedule(struct napi_struct *napi)
{
	return false;
}
#endif

int netif_set_threaded(struct net_device *dev,
		       enum netdev_napi_threaded threaded);

int rps_cpumask_housekeeping(struct cpumask *mask);

#if defined(CONFIG_DEBUG_NET) && defined(CONFIG_BPF_SYSCALL)
void xdp_do_check_flushed(struct napi_struct *napi);
#else
static inline void xdp_do_check_flushed(struct napi_struct *napi) { }
#endif

/* Best effort check that NAPI is not idle (can't be scheduled to run) */
static inline void napi_assert_will_not_race(const struct napi_struct *napi)
{
	/* uninitialized instance, can't race */
	if (!napi->poll_list.next)
		return;

	/* SCHED bit is set on disabled instances */
	WARN_ON(!test_bit(NAPI_STATE_SCHED, &napi->state));
	WARN_ON(READ_ONCE(napi->list_owner) != -1);
}

struct skb_defer_node;
void skb_defer_node_flush(struct skb_defer_node *sdn);
void kick_defer_list_purge(unsigned int cpu);

int dev_set_hwtstamp_phylib(struct net_device *dev,
			    struct kernel_hwtstamp_config *cfg,
			    struct netlink_ext_ack *extack);
int dev_get_hwtstamp_phylib(struct net_device *dev,
			    struct kernel_hwtstamp_config *cfg);
int net_hwtstamp_validate(const struct kernel_hwtstamp_config *cfg);

/*
 * The extension at the step where a NAPI is scheduled: the path "napi" of net/core/napi_bpf.c.
 * napi_ext_enter() returns one of these if the extension took the poll, and 0 if not.
 * NAPI_EXT_REPOLLS: the poller keeps the NAPI and polls it again.
 */
#define NAPI_EXT_ENTERED	1
#define NAPI_EXT_REPOLLS	2
#if defined(CONFIG_BPF_SYSCALL) && defined(CONFIG_BPF_JIT)
DECLARE_STATIC_KEY_FALSE(napi_ext_key);
DECLARE_STATIC_KEY_FALSE(napi_poll_hook_key);
int napi_ext_enter(struct napi_struct *napi, u32 reason);
int napi_ext_poll(struct napi_struct *napi);
void napi_ext_add(struct napi_struct *napi);
void napi_ext_del(struct napi_struct *napi);
int napi_ext_bind_alloc(struct napi_struct *napi);
void napi_ext_bind(struct napi_struct *napi);
bool napi_ext_unbind(struct napi_struct *napi);
void napi_ext_unbound(void);

/* Is an extension attached, to some device? */
static inline bool napi_ext_attached(void)
{
	return static_branch_unlikely(&napi_ext_key);
}

DECLARE_BPF_COMPUTE_KEY(napi);

/*
 * Is a program of the path "napi" loaded? The key of the graph says so, see
 * DEFINE_BPF_COMPUTE_KEY(). Only such a program suspends a poll into the queue "thread" of a
 * NAPI, and only the thread that runs one gets the result of a turn. So a thread that polls
 * its NAPI while no such program is loaded looks for neither.
 */
static inline bool napi_ext_loaded(void)
{
	return bpf_compute_path_active(napi);
}

/*
 * Does the extension that is attached get the polls that the kernel owes @napi? Not while
 * the NAPI is in the kernel's threaded mode, which its administrator chose for it.
 */
static inline bool napi_ext_on(const struct napi_struct *napi)
{
	unsigned long val = READ_ONCE(napi->state);

	return (val & NAPIF_STATE_EXT) &&
	       (val & (NAPIF_STATE_THREADED | NAPIF_STATE_BPF)) != NAPIF_STATE_THREADED;
}

/* Is a poll of @napi pending with a frame? The caller owns the NAPI. See napi_ext_poll(). */
static inline bool napi_ext_has_poll(const struct napi_struct *napi)
{
	return static_branch_unlikely(&napi_ext_key) && napi->bpf_poll_gen;
}

/*
 * Does a poll of @napi wait in the queue "thread"? Read under the lock of the queue, in order
 * with bpf_napi_enqueue_thread(): see bpf_coro_instance_look(). For the bind, which has
 * stored the thread that the enqueue wakes. The NAPI has its queue by then.
 */
static inline bool napi_ext_look(struct napi_struct *napi)
{
	return bpf_coro_instance_look(&napi->bpf_thread->inst);
}

/*
 * Does a poll of @napi wait in the queue "thread" with a frame? A snapshot. The callers found
 * the NAPI by its ID in a read section of RCU, or have the lock of its device, so the pointer
 * is tested: see struct napi_bpf_thread. A hint: the read takes no lock and is in no order
 * with bpf_napi_enqueue_thread(). A caller that the enqueue must not miss looks with
 * napi_ext_look().
 */
static inline bool napi_ext_waits(const struct napi_struct *napi)
{
	const struct napi_bpf_thread *t;

	if (!napi_ext_loaded())
		return false;
	t = READ_ONCE(napi->bpf_thread);
	return t && bpf_coro_instance_pending(&t->inst);
}

/* The round of the CPU, see net/core/napi_bpf.c */
DECLARE_PER_CPU(bool, napi_round_due);
void napi_round_run(struct napi_struct *napi, bool completed);

/*
 * The poll of @napi is over, and the driver let the NAPI go if @completed: the round, if a
 * program asked for one on this CPU. Only where the poll has more to do than the kernel's own.
 */
static inline void napi_round_poll(struct napi_struct *napi, bool completed)
{
	if (unlikely(__this_cpu_read(napi_round_due)))
		napi_round_run(napi, completed);
}
#else
static inline int napi_ext_enter(struct napi_struct *napi, u32 reason)
{
	return 0;
}

static inline bool napi_ext_attached(void)
{
	return false;
}

static inline bool napi_ext_loaded(void)
{
	return false;
}

static inline int napi_ext_poll(struct napi_struct *napi)
{
	return -1;
}

static inline void napi_ext_add(struct napi_struct *napi)
{
}

static inline void napi_ext_del(struct napi_struct *napi)
{
}

static inline int napi_ext_bind_alloc(struct napi_struct *napi)
{
	return 0;
}

static inline bool napi_ext_has_poll(const struct napi_struct *napi)
{
	return false;
}

static inline void napi_ext_bind(struct napi_struct *napi)
{
}

static inline bool napi_ext_unbind(struct napi_struct *napi)
{
	return false;
}

static inline void napi_ext_unbound(void)
{
}

static inline bool napi_ext_look(struct napi_struct *napi)
{
	return false;
}

static inline bool napi_ext_waits(const struct napi_struct *napi)
{
	return false;
}

static inline void napi_round_poll(struct napi_struct *napi, bool completed)
{
}
#endif

/*
 * The extension on the path of a packet: the path "rx" of net/core/napi_bpf.c. That file is
 * built under CONFIG_BPF_JIT, so net/core/gro.c asks RX_EXT before it names any of this.
 */
#define RX_EXT	(IS_ENABLED(CONFIG_BPF_SYSCALL) && IS_ENABLED(CONFIG_BPF_JIT))
DECLARE_STATIC_KEY_FALSE(rx_ext_key);
extern u32 rx_ext_gen;
gro_result_t rx_ext_arrive(struct gro_node *gro, struct sk_buff *skb);
bool rx_ext_resume(struct gro_node *gro, struct sk_buff *skb);
enum gro_result rx_ext_gro_receive(struct gro_node *gro, struct sk_buff *skb);

/* The NAPI that @gro is the node of. Not for a node of its own, which has no id. */
#define gro_napi(node)	container_of_const(node, struct napi_struct, gro)

DECLARE_STATIC_KEY_FALSE(rx_ext_merge_key);
int rx_ext_merge(struct sk_buff *p, struct sk_buff *skb);

bool rx_ext_steered(struct sk_buff *skb);
bool backlog_enqueue(struct sk_buff *skb, int cpu);

/*
 * The control block of a packet that waits in the queue "backlog" with a frame suspended in
 * its head. Nothing else stores the address in @owner there.
 */
struct rx_ext_cb {
	const void *owner;
	u32 gen;	/* the attachment of the frame, see rx_ext_gen */
};

#define RX_EXT_CB(skb)	((struct rx_ext_cb *)(skb)->cb)

/* Did an extension put @skb, which comes off a backlog, there? */
static inline bool rx_ext_backlogged(const struct sk_buff *skb)
{
	return RX_EXT && static_branch_unlikely(&rx_ext_key) &&
	       RX_EXT_CB(skb)->owner == &rx_ext_gen;
}

#endif
