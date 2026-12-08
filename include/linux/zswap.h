/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_ZSWAP_H
#define _LINUX_ZSWAP_H

#include <linux/types.h>
#include <linux/mm_types.h>

struct lruvec;

extern atomic_long_t zswap_stored_pages;

/* zswap_store() in pieces, see mm/zswap.c */
struct zswap_store_state {
	struct obj_cgroup *objcg;
	struct zswap_pool *pool;
};

#ifdef CONFIG_ZSWAP

struct zswap_lruvec_state {
	/*
	 * Number of swapped in pages from disk, i.e not found in the zswap pool.
	 *
	 * This is consumed and subtracted from the lru size in
	 * zswap_shrinker_count() to penalize past overshrinking that led to disk
	 * swapins. The idea is that had we considered this many more pages in the
	 * LRU active/protected and not written them back, we would not have had to
	 * swapped them in.
	 */
	atomic_long_t nr_disk_swapins;
};

unsigned long zswap_total_pages(void);
bool zswap_store(struct folio *folio);
int zswap_load(struct folio *folio);
bool zswap_store_begin(struct folio *folio, struct zswap_store_state *st);
bool zswap_store_pages(struct folio *folio, long first, long nr,
		       struct zswap_store_state *st);
bool zswap_store_end(struct folio *folio, struct zswap_store_state *st, bool ok);
void zswap_invalidate(int type, pgoff_t offset, unsigned long nr_entries);
int zswap_swapon(int type, unsigned long nr_pages);
void zswap_swapoff(int type);
void zswap_memcg_offline_cleanup(struct mem_cgroup *memcg);
void zswap_lruvec_state_init(struct lruvec *lruvec);
void zswap_folio_swapin(struct folio *folio);
bool zswap_is_enabled(void);
bool zswap_never_enabled(void);
#else

struct zswap_lruvec_state {};

static inline bool zswap_store(struct folio *folio)
{
	return false;
}

static inline bool zswap_store_begin(struct folio *folio, struct zswap_store_state *st)
{
	return false;
}

static inline bool zswap_store_pages(struct folio *folio, long first, long nr,
				     struct zswap_store_state *st)
{
	return false;
}

static inline bool zswap_store_end(struct folio *folio, struct zswap_store_state *st, bool ok)
{
	return ok;
}

static inline int zswap_load(struct folio *folio)
{
	return -ENOENT;
}

static inline void zswap_invalidate(int type, pgoff_t offset,
		unsigned long nr_entries)
{
}

static inline int zswap_swapon(int type, unsigned long nr_pages)
{
	return 0;
}
static inline void zswap_swapoff(int type) {}
static inline void zswap_memcg_offline_cleanup(struct mem_cgroup *memcg) {}
static inline void zswap_lruvec_state_init(struct lruvec *lruvec) {}
static inline void zswap_folio_swapin(struct folio *folio) {}

static inline bool zswap_is_enabled(void)
{
	return false;
}

static inline bool zswap_never_enabled(void)
{
	return true;
}

#endif

#endif /* _LINUX_ZSWAP_H */
