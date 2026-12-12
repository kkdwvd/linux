// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (c) 2024 Meta Platforms, Inc. and affiliates. */
#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/cacheflush.h>
#include <linux/err.h>
#include <linux/irq_work.h>
#include "linux/filter.h"
#include <linux/llist.h>
#include <linux/mman.h>
#include <linux/btf_ids.h>
#include <linux/vmalloc.h>
#include <linux/pagemap.h>
#include <linux/printk.h>
#include <linux/ratelimit.h>
#include <linux/rbtree_latch.h>
#include <linux/rcupdate_wait.h>
#include <linux/xarray.h>
#include <linux/pgalloc.h>
#include <asm/tlbflush.h>
#include "range_tree.h"

/*
 * bpf_arena is a sparsely populated shared memory region between bpf program and
 * user space process.
 *
 * For example on x86-64 the values could be:
 * user_vm_start 7f7d26200000     // picked by mmap()
 * kern_vm_start ffffc90001e69000 // picked by get_vm_area()
 * For user space all pointers within the arena are normal 8-byte addresses.
 * In this example 7f7d26200000 is the address of the first page (pgoff=0).
 * The bpf program will access it as: kern_vm_start + lower_32bit_of_user_ptr
 * (u32)7f7d26200000 -> 26200000
 * hence
 * ffffc90001e69000 + 26200000 == ffffc90028069000 is "pgoff=0" within 4Gb
 * kernel memory region.
 *
 * BPF JITs generate the following code to access arena:
 *   mov eax, eax  // eax has lower 32-bit of user pointer
 *   mov word ptr [rax + r12 + off], bx
 * where r12 == kern_vm_start and off is s16.
 * Hence allocate 4Gb + GUARD_SZ/2 on each side.
 *
 * The arena frees the PTE tables of its band when the map is destroyed, so
 * the PMD slots the band touches must belong to this arena alone: a slot
 * shared with a neighbouring vmalloc area would hold that neighbour's PTEs in
 * the same table. get_vm_area() only page-aligns, so the area is 2 * PMD_SIZE
 * larger than needed and kern_vm_start is rounded up to PMD_SIZE, which keeps
 * the lower guard and every slot the band touches inside the area.
 *
 * Initially kernel vm_area and user vma are not populated.
 * User space can fault-in any address which will insert the page
 * into kernel and user vma.
 * bpf program can allocate a page via bpf_arena_alloc_pages() kfunc
 * which will insert it into kernel vm_area.
 * The later fault-in from user space will populate that page into user vma.
 */

/* number of bytes addressable by LDX/STX insn with 16-bit 'off' field */
#define GUARD_SZ round_up(1ull << sizeof_field(struct bpf_insn, off) * 8, PAGE_SIZE << 1)
/* 4G + guards, plus the slack to make the band's PMD slots exclusive, see above */
#define KERN_VM_SZ (SZ_4G + GUARD_SZ + 2 * PMD_SIZE)
/* the part of the band kernel-fault recovery covers: 4G + the upper half-guard */
#define RECOVERY_SZ (SZ_4G + GUARD_SZ / 2)

static struct latch_tree_root arena_tree;
static DEFINE_SPINLOCK(arena_tree_lock);

/*
 * PTE tables are allocated on demand wherever every writer of the band can get
 * a table into an empty PMD slot. The kernel-fault handler is the lockless
 * writer and needs pmdp_try_populate_kernel(); architectures without
 * ptep_try_set() never reach the fault handler and are served by the generic
 * helpers under the arena lock. What remains (arm64 with two page-table levels,
 * 32-bit x86) populates every table at map creation as before, through the
 * arena's own allocator so that the tables are charged, counted and freed like
 * the on-demand ones.
 */
#if defined(pmdp_try_populate_kernel) || !defined(ptep_try_set)
#define ARENA_LAZY_PT 1
#else
#define ARENA_LAZY_PT 0
#endif

static void arena_free_pages(struct bpf_arena *arena, long uaddr, long page_cnt, bool sleepable);
static void arena_free_pgtables(struct bpf_arena *arena);

struct bpf_arena {
	struct bpf_map map;
	struct latch_tree_node tnode;
	struct rcu_work destroy_work;
	u64 user_vm_start;
	u64 user_vm_end;
	struct vm_struct *kern_vm;
	struct page *scratch_page;
	/* a PTE table whose every entry maps scratch_page, see arena_install_scratch() */
	pte_t *scratch_pt;
	struct range_tree rt;
	/* protects rt, nr_pages and nr_pt_pages */
	rqspinlock_t spinlock;
	/* number of pages currently populated in the arena */
	u64 nr_pages;
	/* number of PTE tables allocated for the band, scratch_pt excluded */
	u64 nr_pt_pages;
	struct list_head vma_list;
	struct list_head typed_arenas;
	atomic64_t typed_arena_mem;
	/* protects vma_list and typed_arenas */
	struct mutex lock;
	u64 zap_gen;
	struct mutex zap_mutex;
	struct irq_work     free_irq;
	struct work_struct  free_work;
	struct llist_head   free_spans;
	struct arena_stacks __percpu *stacks;
	/* Replaced scratch PMDs that may still be cached. PMD_SIZE can vary at boot. */
	unsigned long stale_pts[];
};

/*
 * The stack in arena, see BPF_REG_ARENA_SP. An invocation of a program takes one
 * when it starts and gives it back when it exits.
 *
 * Nothing here is in arena: the program and user space can write there.
 *
 * Invocations on a cpu don't nest: a program that is preempted or sleeps can exit
 * before the one that started later. Hence a bit per stack and not a counter.
 * Programs don't migrate, so the stack is returned on the cpu it was taken on.
 *
 * Most of the time there is one invocation on a cpu. It takes the stack of
 * the cpu, see struct bpf_arena_cpu_stack, and doesn't need these.
 */
#define ARENA_STACK_SLOTS 16

struct arena_stack {
	u32 base;	/* low 32 bits of r12 when the main program starts */
	u32 size;	/* 0 until the first use */
};

struct arena_stacks {
	struct bpf_arena_cpu_stack cpu;
	unsigned long busy;
	struct arena_stack slot[ARENA_STACK_SLOTS];
};

static void arena_free_worker(struct work_struct *work);
static void arena_free_irq(struct irq_work *iw);

struct arena_free_span {
	struct llist_node node;
	unsigned long uaddr;
	u32 page_cnt;
};

u64 bpf_arena_get_kern_vm_start(struct bpf_arena *arena)
{
	return arena ? ALIGN((u64) (long) arena->kern_vm->addr + GUARD_SZ / 2, PMD_SIZE) : 0;
}

u64 bpf_arena_get_user_vm_start(struct bpf_arena *arena)
{
	return arena ? arena->user_vm_start : 0;
}

/**
 * bpf_arena_map_kern_vm_start - kern_vm_start lookup by struct bpf_map *
 * @map: a BPF_MAP_TYPE_ARENA map
 *
 * Return @map's kern_vm_start.
 */
u64 bpf_arena_map_kern_vm_start(struct bpf_map *map)
{
	return bpf_arena_get_kern_vm_start(container_of(map, struct bpf_arena, map));
}

/**
 * bpf_prog_arena - return the bpf_map of the arena referenced by @prog
 * @prog: a loaded BPF program
 *
 * The verifier enforces at most one arena per program and stores it in
 * prog->aux->arena. Return that arena's underlying bpf_map, or NULL if
 * @prog does not reference an arena.
 */
struct bpf_map *bpf_prog_arena(struct bpf_prog *prog)
{
	struct bpf_arena *arena = prog->aux->arena;

	return arena ? &arena->map : NULL;
}

static __always_inline bool arena_tree_less(struct latch_tree_node *a,
					   struct latch_tree_node *b)
{
	struct bpf_arena *arena_a = container_of(a, struct bpf_arena, tnode);
	struct bpf_arena *arena_b = container_of(b, struct bpf_arena, tnode);

	return bpf_arena_get_kern_vm_start(arena_a) < bpf_arena_get_kern_vm_start(arena_b);
}

static __always_inline int arena_tree_comp(void *key, struct latch_tree_node *node)
{
	struct bpf_arena *arena = container_of(node, struct bpf_arena, tnode);
	unsigned long kbase = bpf_arena_get_kern_vm_start(arena);
	unsigned long addr = (unsigned long)key;

	if (addr < kbase)
		return -1;
	if (addr >= kbase + RECOVERY_SZ)
		return 1;
	return 0;
}

static const struct latch_tree_ops arena_tree_ops = {
	.less = arena_tree_less,
	.comp = arena_tree_comp,
};

static long arena_map_peek_elem(struct bpf_map *map, void *value)
{
	return -EOPNOTSUPP;
}

static long arena_map_push_elem(struct bpf_map *map, void *value, u64 flags)
{
	return -EOPNOTSUPP;
}

static long arena_map_pop_elem(struct bpf_map *map, void *value)
{
	return -EOPNOTSUPP;
}

static long arena_map_delete_elem(struct bpf_map *map, void *value)
{
	return -EOPNOTSUPP;
}

static int arena_map_get_next_key(struct bpf_map *map, void *key, void *next_key)
{
	return -EOPNOTSUPP;
}

static long compute_pgoff(struct bpf_arena *arena, long uaddr)
{
	return (u32)(uaddr - (u32)arena->user_vm_start) >> PAGE_SHIFT;
}

struct apply_range_data {
	struct bpf_arena *arena;
	struct llist_head *pages;
	int i;
	bool can_flush;	/* the caller can flush TLB of all cpus after it drops the lock */
	bool flush;
};

struct clear_range_data {
	struct bpf_arena *arena;
	struct llist_head *free_pages;
};

static int apply_range_set_cb(pte_t *pte, unsigned long addr, void *data)
{
	struct apply_range_data *d = data;
	struct llist_node *node;
	struct page *page;
	pte_t pteval;

	node = READ_ONCE(d->pages->first);
	if (WARN_ON_ONCE(!node))
		return -EINVAL;
	page = llist_entry(node, struct page, pcp_llist);
	/* paranoia, similar to vmap_pages_pte_range() */
	if (WARN_ON_ONCE(!pfn_valid(page_to_pfn(page))))
		return -EINVAL;

	pteval = mk_pte(page, PAGE_KERNEL);
#ifdef ptep_try_set
	/*
	 * Kernel-fault recovery may have installed the scratch page here, and
	 * some architectures (arm64) prohibit valid->valid PTE transitions.
	 * Install atomically into a none slot. If scratch is present, clear it
	 * and flush_tlb_before_set() (break-before-make) before retrying.
	 */
	while (!ptep_try_set(pte, pteval)) {
		pte_t old = ptep_get(pte);

		if (pte_none(old))
			continue;
		if (WARN_ON_ONCE(pte_page(old) != d->arena->scratch_page))
			return -EBUSY;
#ifndef flush_tlb_before_set
		/* The scratch page is in TLB, and it takes an IPI to flush it */
		if (!d->can_flush)
			return -EBUSY;
		d->flush = true;
#endif
		ptep_get_and_clear(&init_mm, addr, pte);
		flush_tlb_before_set(addr);
	}
#else
	/*
	 * Without ptep_try_set() there is no atomic installer, but such arches
	 * also do not wire up bpf_arena_handle_page_fault(), so no scratch page
	 * is ever installed and the slot is always none here.
	 */
	if (unlikely(!pte_none(ptep_get(pte))))
		return -EBUSY;
	set_pte_at(&init_mm, addr, pte, pteval);
#endif
	WARN_ON_ONCE(llist_del_first(d->pages) != node);
	d->i++;
	WRITE_ONCE(d->arena->nr_pages, d->arena->nr_pages + 1);
	return 0;
}

static void flush_vmap_cache(unsigned long start, unsigned long size)
{
	flush_cache_vmap(start, start + size);
}

static int apply_range_clear_cb(pte_t *pte, unsigned long addr, void *data)
{
	struct clear_range_data *d = data;
	pte_t old_pte;
	struct page *page;

	/*
	 * Pairs with ptep_try_set() in the kernel-fault scratch installer.
	 * Both sides must be atomic.
	 */
	old_pte = ptep_get_and_clear(&init_mm, addr, pte);
	if (pte_none(old_pte) || !pte_present(old_pte))
		return 0;

	page = pte_page(old_pte);
	if (WARN_ON_ONCE(!page))
		return -EINVAL;

	/*
	 * Skip the per-arena scratch page. A kernel fault on an unallocated uaddr
	 * scratches its PTE. A later bpf_arena_free_pages() over that range walks
	 * here. Without the skip, scratch_page would be freed.
	 */
	if (page == d->arena->scratch_page)
		return 0;

	__llist_add(&page->pcp_llist, d->free_pages);
	WRITE_ONCE(d->arena->nr_pages, d->arena->nr_pages - 1);
	return 0;
}

/*
 * PTE tables.
 *
 * The arena allocates its own PTE tables: plain zeroed pages with the page-table
 * constructor applied, charged to the map's memcg like its data pages. They are
 * never freed before the map is destroyed, so a table named by a PMD entry can
 * be used without holding anything.
 */
static pte_t *arena_alloc_pt(struct bpf_arena *arena, bool sleepable)
{
	struct page *page = bpf_alloc_page(arena->map.numa_node, sleepable);
	struct ptdesc *ptdesc;
	pte_t *pt;

	if (!page)
		return NULL;
	ptdesc = page_ptdesc(page);
	/* init_mm tables have no split ptlock, so the constructor cannot fail */
	pagetable_pte_ctor(&init_mm, ptdesc);
	ptdesc_set_kernel(ptdesc);
	pt = ptdesc_address(ptdesc);
	/*
	 * A zeroed page is an empty table only where the none encoding is zero.
	 * On s390 it is _PAGE_INVALID, and a zero entry is a valid translation
	 * of page frame 0, which is why that architecture's own allocator fills
	 * a new table. The loop is compiled out everywhere else.
	 */
	if (!pte_none(__pte(0))) {
		unsigned long i;

		for (i = 0; i < PTRS_PER_PTE; i++)
			pte_clear(&init_mm, 0, &pt[i]);
	}
	return pt;
}

/*
 * Free a table that was never installed, or that was detached from its PMD
 * entry and whose translations were flushed. Safe in any context, like the
 * allocation.
 */
static void arena_discard_pt(pte_t *pt)
{
	struct ptdesc *ptdesc = virt_to_ptdesc(pt);

	pagetable_dtor(ptdesc);
	ptdesc_clear_kernel(ptdesc);
	free_pages_nolock(ptdesc_page(ptdesc), 0);
}

/*
 * A PMD slot of the band is in one of three states: none, holding the arena's
 * scratch table, or holding a real table. The scratch table maps every page of
 * its slot to the scratch page. Kernel-fault recovery installs it into a none
 * slot, which keeps that path allocation-free: it runs from any context,
 * including NMI, under memory exhaustion and with the arena lock held, and must
 * never oops. The price is that one stray kernel access to an empty slot now
 * backs 2 MB with scratch rather than one page; nothing real can live there,
 * because a real page is only ever installed into a real table.
 */
static bool arena_pmd_is_scratch(struct bpf_arena *arena, pmd_t pmd)
{
	return (pte_t *)pmd_page_vaddr(pmd) == arena->scratch_pt;
}

/*
 * The scratch table exists where the fault handler can install it, which is
 * where pmdp_try_populate_kernel() is the lockless installer. Elsewhere a none
 * slot is never hit by a recovered kernel access, either because the fault
 * handler is not reached at all or because every table is populated at map
 * creation, and scratch_pt stays NULL. The table is filled with set_pte(), the
 * writer those architectures use for their own not-yet-live tables; it is not
 * generic (powerpc, sparc64 and 32-bit arm only provide set_ptes()), hence the
 * same #ifdef as the installer.
 */
static int arena_alloc_scratch_pt(struct bpf_arena *arena)
{
#ifdef pmdp_try_populate_kernel
	pte_t pteval = mk_pte(arena->scratch_page, PAGE_KERNEL);
	unsigned long i;

	arena->scratch_pt = arena_alloc_pt(arena, true);
	if (!arena->scratch_pt)
		return -ENOMEM;
	for (i = 0; i < PTRS_PER_PTE; i++)
		set_pte(&arena->scratch_pt[i], pteval);
	/*
	 * The table is published much later, by the atomic PMD install in the
	 * fault handler, which orders these stores before the entry becomes
	 * visible. Make that explicit here, where the table is filled.
	 */
	smp_wmb();
#endif
	return 0;
}

/*
 * Page-table walks.
 *
 * The arena writes the PTEs of its band itself, under its spinlock or, for the
 * kernel-fault scratch install, locklessly from any context. The walks over
 * those PTEs are arena-owned too: the levels above the PTE tables are populated
 * at map creation and stay until the map is destroyed, so looking up a PMD
 * entry never allocates and never fails, and a PTE table named by a PMD entry
 * is never freed while the map lives, so a PMD value read once can be used
 * without re-reading the entry.
 */
typedef int (*arena_pte_fn_t)(pte_t *pte, unsigned long addr, void *data);

/*
 * The PMD entry of @addr's slot. The levels above the PTE tables are populated
 * at map creation and never freed before destruction, so this neither
 * allocates nor fails, except for the slots a failed creation left without
 * upper levels.
 */
static pmd_t *arena_pmd_offset(unsigned long addr)
{
	pgd_t *pgd = pgd_offset_k(addr);
	p4d_t *p4d;
	pud_t *pud;

	if (pgd_none(*pgd))
		return NULL;
	p4d = p4d_offset(pgd, addr);
	if (p4d_none(*p4d))
		return NULL;
	pud = pud_offset(p4d, addr);
	if (pud_none(*pud))
		return NULL;
	return pmd_offset(pud, addr);
}

static pte_t *arena_pte_offset(pmd_t pmd, unsigned long addr)
{
	return (pte_t *)pmd_page_vaddr(pmd) + pte_index(addr);
}

/* Call @fn on every PTE of [addr, end) within the slot whose table is @table. */
static int arena_walk_slot(pte_t *table, unsigned long addr, unsigned long end,
			   arena_pte_fn_t fn, void *data)
{
	pte_t *pte = table + pte_index(addr);
	int err;

	do {
		err = fn(pte, addr, data);
		if (err)
			return err;
	} while (pte++, addr += PAGE_SIZE, addr != end);
	return 0;
}

static unsigned long arena_slot_index(struct bpf_arena *arena, unsigned long addr)
{
	return (addr - bpf_arena_get_kern_vm_start(arena)) >> PMD_SHIFT;
}

/*
 * On x86 a PMD replacement needs an IPI, which must wait until after
 * unlocking. A second mapper of a different page in that slot can get
 * here first. Either can flush the entire slot and clear the bit because
 * a real table stays installed for the rest of the map's lifetime.
 */
static void arena_flush_stale_pts(struct bpf_arena *arena, unsigned long start, unsigned long end)
{
	unsigned long addr;

	for (addr = start & PMD_MASK; addr < end; addr += PMD_SIZE) {
		unsigned long i = arena_slot_index(arena, addr);

		if (test_bit(i, arena->stale_pts)) {
			flush_tlb_kernel_pgtable_range(addr, addr + PMD_SIZE);
			clear_bit_unlock(i, arena->stale_pts);
		}
	}
}

/*
 * Called with the arena lock held or at creation. A fault can install
 * scratch into an empty slot without taking the lock. Retry if it wins
 * the race, even between clearing scratch and installing a private table.
 */
static pte_t *arena_ensure_pt(struct bpf_arena *arena, pmd_t *pmdp, unsigned long addr,
			      struct llist_head *tables)
{
	unsigned long slot = addr & PMD_MASK;
	bool replaced = false;
	struct llist_node *node;
	pte_t *new;
	pmd_t pmd;

	pmd = pmdp_get(pmdp);
	if (!pmd_none(pmd) && !arena_pmd_is_scratch(arena, pmd))
		return (pte_t *)pmd_page_vaddr(pmd);

	node = tables ? llist_del_first(tables) : NULL;
	if (node) {
		new = page_address(llist_entry(node, struct page, pcp_llist));
	} else {
		new = arena_alloc_pt(arena, false);
		if (!new)
			return NULL;
	}

	for (;;) {
		if (pmd_none(pmd)) {
			if (pmdp_try_populate_kernel(&init_mm, pmdp, new)) {
				if (replaced)
					set_bit(arena_slot_index(arena, addr), arena->stale_pts);
				WRITE_ONCE(arena->nr_pt_pages, arena->nr_pt_pages + 1);
				return new;
			}
		} else if (WARN_ON_ONCE(!arena_pmd_is_scratch(arena, pmd))) {
			/* a real table cannot appear under the lock */
			arena_discard_pt(new);
			return (pte_t *)pmd_page_vaddr(pmd);
		} else if (pmdp_try_clear(pmdp, pmd)) {
			flush_tlb_before_set_range(slot, slot + PMD_SIZE);
#ifndef flush_tlb_before_set_range
			replaced = true;
#endif
		}
		pmd = pmdp_get(pmdp);
	}
}

/*
 * Call @fn on every PTE of [start, end), one PMD slot at a time. Without
 * @tables, slots that hold no real table are skipped: a none slot has nothing
 * to visit, and the scratch table must not be visited at all, as clearing its
 * entries would corrupt it for every other slot it serves. With @tables, such
 * a slot gets a real table first, see arena_ensure_pt(), and the walk fails
 * with -ENOMEM if it cannot, which the callers that map pages rely on to not
 * lose any.
 */
static int arena_walk_ptes(struct bpf_arena *arena, unsigned long start, unsigned long end,
			   struct llist_head *tables, arena_pte_fn_t fn, void *data)
{
	unsigned long addr = start, next;
	pte_t *table;
	int err;

	do {
		pmd_t *pmdp = arena_pmd_offset(addr);
		pmd_t pmd;

		next = pmd_addr_end(addr, end);
		if (WARN_ON_ONCE(!pmdp))
			return -EINVAL;
		if (tables) {
			struct apply_range_data *d = data;

			table = arena_ensure_pt(arena, pmdp, addr, tables);
			if (!table)
				return -ENOMEM;
			if (d && test_bit_acquire(arena_slot_index(arena, addr), arena->stale_pts)) {
				if (!d->can_flush)
					return -EBUSY;
				d->flush = true;
			}
		} else {
			pmd = pmdp_get(pmdp);
			if (pmd_none(pmd) || arena_pmd_is_scratch(arena, pmd))
				continue;
			table = (pte_t *)pmd_page_vaddr(pmd);
		}
		if (!fn)
			continue;
		err = arena_walk_slot(table, addr, next, fn, data);
		if (err)
			return err;
	} while (addr = next, addr != end);
	return 0;
}

/* The slots of [start, end) without a real table. Lockless, so a hint. */
static unsigned int arena_count_missing_pts(struct bpf_arena *arena, unsigned long start,
					    unsigned long end)
{
	unsigned long addr;
	unsigned int n = 0;

	for (addr = start; addr != end; addr = pmd_addr_end(addr, end)) {
		pmd_t *pmdp = arena_pmd_offset(addr);
		pmd_t pmd;

		if (!pmdp)
			continue;
		pmd = pmdp_get(pmdp);
		if (pmd_none(pmd) || arena_pmd_is_scratch(arena, pmd))
			n++;
	}
	return n;
}

/*
 * Preallocate, outside the lock, the tables that mapping [start, end) is
 * expected to need, for sleepable callers: a sleeping allocation can reclaim,
 * which the non-blocking one inside the walk cannot. The count is an upper
 * bound taken without the lock: a concurrent allocation only adds tables, and
 * a concurrent kernel fault turns a none slot into a scratch slot, which needs
 * a table just the same. The walk falls back to the non-blocking allocator if
 * the list runs dry and the caller frees what is left over.
 */
static void arena_prealloc_pts(struct bpf_arena *arena, unsigned long start, unsigned long end,
			       struct llist_head *tables)
{
	unsigned int n = arena_count_missing_pts(arena, start, end);

	while (n--) {
		pte_t *pt = arena_alloc_pt(arena, true);

		if (!pt)
			break;
		llist_add(&virt_to_page(pt)->pcp_llist, tables);
	}
}

static void arena_free_pts(struct llist_head *tables)
{
	struct llist_node *pos, *t;

	llist_for_each_safe(pos, t, __llist_del_all(tables))
		arena_discard_pt(page_address(llist_entry(pos, struct page, pcp_llist)));
}

/*
 * The page mapped at kernel address @addr, or NULL. Replaces vmalloc_to_page()
 * for the arena, which cannot tell the arena's page-table states apart: a
 * scratch slot is reported as unmapped (NULL), not as the scratch page, so that
 * a user fault there proceeds with its lazy allocation instead of treating the
 * whole slot as poisoned. Only a per-PTE scratch entry in a real table is
 * reported as the scratch page, which keeps the page poisoned for user faults
 * as before.
 */
static struct page *arena_lookup_page(struct bpf_arena *arena, unsigned long addr)
{
	pmd_t *pmdp = arena_pmd_offset(addr);
	pmd_t pmd;
	pte_t pte;

	if (!pmdp)
		return NULL;
	pmd = pmdp_get(pmdp);
	if (pmd_none(pmd) || arena_pmd_is_scratch(arena, pmd))
		return NULL;
	pte = ptep_get(arena_pte_offset(pmd, addr));
	return pte_present(pte) ? pte_page(pte) : NULL;
}

/*
 * Kernel-fault recovery: back the faulting page with the scratch page. Lockless
 * and allocation-free, from any context. A slot without a table gets the whole
 * scratch table; a slot with a real table gets a scratch PTE. Either install is
 * best effort: losing the race to another installer (a real allocation or a
 * concurrent fault) is fine, because the winner's entry is valid too and the
 * access retry succeeds. Seeing the scratch table already in place is fine as
 * well: the fault came from a stale "not mapped" TLB entry or a lost race. The
 * retry can fault once more if arena_ensure_pt() detached that scratch table
 * in the meantime (its break-before-make window); the next run through here
 * resolves it, and once the allocator is done the slot holds a real table. No
 * TLB flush: stale "not mapped" entries just cause one extra re-fault through
 * this same path. Returns false only if the slot cannot be made valid at all,
 * in which case the fault must not be retried.
 */
static bool arena_install_scratch(struct bpf_arena *arena, unsigned long addr)
{
	pmd_t *pmdp = arena_pmd_offset(addr);
	pmd_t pmd;
	pte_t *pte;

	if (!pmdp)
		return false;
	pmd = pmdp_get(pmdp);
	if (pmd_none(pmd)) {
#ifdef pmdp_try_populate_kernel
		pmdp_try_populate_kernel(&init_mm, pmdp, arena->scratch_pt);
		return true;
#else
		/*
		 * Without an atomic installer there is no scratch table either,
		 * and none is needed: a none slot is never hit by a recovered
		 * kernel access here, because the fault handler is either not
		 * reached at all or every table is populated at map creation.
		 */
		return false;
#endif
	}
	if (arena_pmd_is_scratch(arena, pmd))
		return true;
	pte = arena_pte_offset(pmd, addr);
	if (!pte_none(ptep_get(pte)))
		return true;
	ptep_try_set(pte, mk_pte(arena->scratch_page, PAGE_KERNEL));
	return true;
}

/*
 * Populate the levels above the PTE tables for the recovery band, so that no
 * walk ever allocates above the PTE level: those allocations sleep and take
 * init_mm.page_table_lock, which the arena's writers cannot do. This is about
 * 24 KB for 4 GB, left to vmalloc like any other vmalloc page table. Track the
 * modified levels the way mm/pgalloc-track.h does and sync them where the
 * architecture needs it: on x86-64 a new P4D or PUD table under init_mm must
 * be copied into every process pgd (sync_global_pgds()), which
 * apply_to_page_range() did on the arena's behalf until now.
 */
static int arena_populate_upper_levels(unsigned long start, unsigned long end)
{
	pgtbl_mod_mask mask = 0;
	unsigned long addr;
	int err = 0;

	for (addr = start; addr != end; addr = pmd_addr_end(addr, end)) {
		pgd_t *pgd = pgd_offset_k(addr);
		p4d_t *p4d;
		pud_t *pud;
		pmd_t *pmdp, pmd;

		if (pgd_none(*pgd)) {
			if (__p4d_alloc(&init_mm, pgd, addr)) {
				err = -ENOMEM;
				break;
			}
			mask |= PGTBL_PGD_MODIFIED;
		}
		p4d = p4d_offset(pgd, addr);
		if (p4d_none(*p4d)) {
			if (__pud_alloc(&init_mm, p4d, addr)) {
				err = -ENOMEM;
				break;
			}
			mask |= PGTBL_P4D_MODIFIED;
		}
		pud = pud_offset(p4d, addr);
		if (pud_none(*pud)) {
			if (__pmd_alloc(&init_mm, pud, addr)) {
				err = -ENOMEM;
				break;
			}
			mask |= PGTBL_PUD_MODIFIED;
		}

		/*
		 * vmalloc can leave an empty PTE table behind. The entire PMD
		 * slot belongs to this region. Return inherited tables to their
		 * architecture allocator so every table we later find belongs
		 * to the arena and follows its accounting and teardown rules.
		 */
		pmdp = pmd_offset(pud, addr);
		pmd = pmdp_get(pmdp);
		if (!pmd_none(pmd)) {
			pmd_clear(pmdp);
			flush_tlb_kernel_pgtable_range(addr, addr + PMD_SIZE);
			pte_free_kernel(&init_mm, (pte_t *)pmd_page_vaddr(pmd));
		}
	}
	if (mask & ARCH_PAGE_TABLE_SYNC_MASK)
		arch_sync_kernel_mappings(start, end);
	return err;
}

static int arena_populate_pgtables(struct bpf_arena *arena)
{
	unsigned long start = bpf_arena_get_kern_vm_start(arena), end = start + RECOVERY_SZ;
	LLIST_HEAD(tables);
	int err;

	err = arena_populate_upper_levels(start, end);
	if (err || ARENA_LAZY_PT)
		return err;

	/* every slot gets its table now; nothing runs concurrently at creation */
	arena_prealloc_pts(arena, start, end, &tables);
	err = arena_walk_ptes(arena, start, end, &tables, NULL, NULL);
	arena_free_pts(&tables);
	if (err)
		arena_free_pgtables(arena);
	return err;
}

/*
 * Each (arena, program BTF, type ID) has its own 2 GiB of kernel VA. The
 * verifier rounds a value to a slot of this region. A slot is a power of two
 * and a unit, the larger of a slot and a page, fits in one PMD. In particular
 * even a multi-page object starts at the same offset in its unit everywhere.
 *
 * Real and scratch mappings compete only for *empty* entries. A fault can
 * install a whole scratch table, or one of its entries in a private table.
 * Nothing replaces either kind of scratch mapping while the region lives.
 * In particular the raw arena's scratch replacement path is never used here.
 */
struct typed_region {
	struct bpf_typed_arena ta;
	struct bpf_arena *arena;
	struct vm_struct *vm;
	struct list_head node;
	/* Protected by arena->lock. One pin suffices for all successful loads. */
	refcount_t loads;
	bool pinned;

	const struct btf_record *record;
	struct btf_record **page_records;
	pte_t *scratch_pt;
	pte_t **owned_pts;
	u64 fixed_mem;

	/*
	 * Protected by arena->spinlock. Busy includes committed units, units
	 * awaiting release, and scratch mappings discovered by the allocator.
	 * Only committed units can be released. A release moves them from
	 * allocated to pending, which the worker swaps with draining.
	 */
	unsigned long *busy;
	unsigned long *allocated;
	unsigned long *pending;
	unsigned long *draining;
	struct irq_work irq;
	struct work_struct work;
};

static DEFINE_XARRAY(typed_regions);

static unsigned long typed_nr_units(const struct typed_region *r)
{
	return bpf_typed_arena_size(&r->ta) >> r->ta.chunk_shift;
}

static unsigned int typed_unit_pages(const struct typed_region *r)
{
	return bpf_typed_arena_chunk(&r->ta) >> PAGE_SHIFT;
}

static bool typed_scratch_pt(const struct typed_region *r, pmd_t pmd)
{
	return (pte_t *)pmd_page_vaddr(pmd) == r->scratch_pt;
}

/*
 * Called under RCU. Native typed accesses can fault in kernel code as well
 * as in the JIT. A fault must make progress even in NMI and with the arena
 * lock held. All tables we might observe here live until after xa_erase()
 * and its grace period. Losing an install to another CPU is harmless, the
 * instruction retries with the winning mapping.
 */
static bool typed_arena_handle_page_fault(struct bpf_prog *prog, unsigned long addr, bool write,
					  unsigned long fault_ip)
{
	static DEFINE_RATELIMIT_STATE(rs, DEFAULT_RATELIMIT_INTERVAL, DEFAULT_RATELIMIT_BURST);
	struct typed_region *r = xa_load(&typed_regions, addr >> ilog2(SZ_2G));
	const struct btf_type *t;
	pmd_t *pmdp, pmd;

	if (!r)
		return false;
	pmdp = arena_pmd_offset(addr);
	pmd = pmdp_get(pmdp);
	if (pmd_none(pmd)) {
		pmdp_try_populate_kernel(&init_mm, pmdp, r->scratch_pt);
	} else if (!typed_scratch_pt(r, pmd)) {
		pte_t *ptep = arena_pte_offset(pmd, addr);

		/*
		 * The release worker may have just cleared a real mapping
		 * and still owe its TLB flush. Observe the break before
		 * installing scratch on architectures requiring BBM.
		 */
		if (pte_none(ptep_get(ptep))) {
			flush_tlb_before_set(addr & PAGE_MASK);
			ptep_try_set(ptep, ptep_get(&r->scratch_pt[pte_index(addr)]));
		}
	}
	flush_vmap_cache(addr & PAGE_MASK, PAGE_SIZE);

	if (prog && prog->aux->arena == r->arena) {
		struct bpf_stream_stage ss;

		prog = bpf_prog_find_main(prog);
		t = btf_type_by_id(r->ta.btf, r->ta.btf_id);
		bpf_stream_stage(ss, prog, BPF_STDERR, ({
			bpf_stream_printk(ss, "ERROR: Typed arena %s access to unallocated struct %s at 0x%lx\n",
					  write ? "WRITE" : "READ",
					  btf_name_by_offset(r->ta.btf, t->name_off),
					  round_down(addr, bpf_typed_arena_slot(&r->ta)));
			bpf_stream_dump_stack(ss);
		}));
	} else if (__ratelimit(&rs)) {
		printk_deferred(KERN_ERR "BPF typed arena %u: %s fault in type %u at offset 0x%lx, IP %pS\n",
				r->arena->map.id, write ? "WRITE" : "READ", r->ta.btf_id,
				addr - (unsigned long)r->ta.base, (void *)fault_ip);
	}
	return true;
}

/*
 * Only the allocator installs private tables. Keep their addresses so
 * teardown can free them after detaching all PMDs and flushing once.
 */
static pte_t *typed_get_pt(struct typed_region *r, unsigned long addr, bool sleepable)
{
	pmd_t *pmdp = arena_pmd_offset(addr);
	pmd_t pmd = pmdp_get(pmdp);
	pte_t *pt;

	if (!pmd_none(pmd))
		return (pte_t *)pmd_page_vaddr(pmd);

	pt = arena_alloc_pt(r->arena, sleepable);
	if (!pt)
		return NULL;
	if (!pmdp_try_populate_kernel(&init_mm, pmdp, pt)) {
		arena_discard_pt(pt);
		return r->scratch_pt;
	}
	r->owned_pts[(addr - (unsigned long)r->ta.base) >> PMD_SHIFT] = pt;
	atomic64_add(PAGE_SIZE, &r->arena->typed_arena_mem);
	return pt;
}

/*
 * The pages of a large slot are independent order-0 allocations. After
 * unmapping, each can only be accessed through its own direct mapping.
 * Split the sorted BTF fields into page-relative records at registration.
 * The records borrow all references from the BTF retained by the region.
 */
static int typed_page_records(struct typed_region *r)
{
	const struct btf_record *rec = r->record;
	unsigned int nr = typed_unit_pages(r);
	unsigned int i = 0;

	if (nr == 1)
		return 0;
	r->page_records = kvcalloc(nr, sizeof(*r->page_records), GFP_KERNEL_ACCOUNT);
	if (!r->page_records)
		return -ENOMEM;
	r->fixed_mem += nr * sizeof(*r->page_records);
	while (i < rec->cnt) {
		u32 index = rec->fields[i].offset >> PAGE_SHIFT;
		struct btf_record *sub;
		unsigned int first = i;
		size_t size;

		if (index >= nr || r->page_records[index])
			return -EINVAL;
		do {
			i++;
		} while (i < rec->cnt && rec->fields[i].offset >> PAGE_SHIFT == index);

		size = struct_size(sub, fields, i - first);
		sub = kvzalloc(size, GFP_KERNEL_ACCOUNT);
		if (!sub)
			return -ENOMEM;
		r->page_records[index] = sub;
		r->fixed_mem += size;
		for (; first < i; first++) {
			struct btf_field *f = &sub->fields[sub->cnt++];

			*f = rec->fields[first];
			f->offset = offset_in_page(f->offset);
			sub->field_mask |= f->type;
		}
	}
	return 0;
}

static void typed_free_page(struct typed_region *r, struct page *page, unsigned int index)
{
	u32 off;

	/* A kptr can own an object allocated by bpf_obj_new(). */
	migrate_disable();
	if (r->page_records) {
		bpf_obj_free_fields(r->page_records[index], page_address(page));
	} else {
		for (off = 0; off < PAGE_SIZE; off += bpf_typed_arena_slot(&r->ta))
			bpf_obj_free_fields(r->record, page_address(page) + off);
	}
	migrate_enable();
	__free_page(page);
}

/*
 * Unmap real pages, including the prefix of a failed allocation. The
 * allocator cannot touch these units until after the flush. A fault can
 * install scratch as soon as we clear a PTE, but never replaces a real
 * page. Remember each page's position within the unit for its destructors.
 * At teardown the fault handler is gone, so detach scratch and private
 * tables as well. The aligned region owns each PMD in its entirety.
 */
static void typed_unmap(struct typed_region *r, unsigned long start, unsigned long end, bool final)
{
	unsigned long addr = start, next, index;
	struct page *page, *tmp;
	unsigned long count = 0;
	LLIST_HEAD(pages);

	flush_cache_vunmap(start, end);
	for (; addr < end; addr = next) {
		pmd_t *pmdp = arena_pmd_offset(addr);
		pmd_t pmd = pmdp_get(pmdp);

		next = pmd_addr_end(addr, end);
		if (pmd_none(pmd))
			continue;
		if (final)
			pmd_clear(pmdp);
		if (typed_scratch_pt(r, pmd))
			continue;
		for (; addr < next; addr += PAGE_SIZE) {
			pte_t *ptep = arena_pte_offset(pmd, addr);
			pte_t pte = ptep_get(ptep);

			if (pte_none(pte))
				continue;
			page = pte_page(pte);
			if (page == pte_page(ptep_get(&r->scratch_pt[pte_index(addr)]))) {
				/*
				 * A fault won midway through this unit. Keep
				 * it busy after draining its real pages so the
				 * next search skips the entire unit.
				 */
				if (!final) {
					index = (addr - (unsigned long)r->ta.base) >> r->ta.chunk_shift;
					__clear_bit(index, r->draining);
				}
				continue;
			}
			ptep_get_and_clear(&init_mm, addr, ptep);
			set_page_private(page, pte_index(addr) & (typed_unit_pages(r) - 1));
			__llist_add(&page->pcp_llist, &pages);
			count++;
		}
		cond_resched();
	}
	if (final)
		flush_tlb_kernel_pgtable_range(start, end);
	else if (count)
		flush_tlb_kernel_range(start, end);

	llist_for_each_entry_safe(page, tmp, pages.first, pcp_llist) {
		index = page_private(page);
		set_page_private(page, 0);
		typed_free_page(r, page, index);
		cond_resched();
	}
	atomic64_sub(count << PAGE_SHIFT, &r->arena->typed_arena_mem);
}

static void typed_free_irq(struct irq_work *irq)
{
	struct typed_region *r = container_of(irq, struct typed_region, irq);

	schedule_work(&r->work);
}

static void typed_free_worker(struct work_struct *work)
{
	struct typed_region *r = container_of(work, struct typed_region, work);
	unsigned long first, end, flags, base = (unsigned long)r->ta.base;

	/*
	 * Every request in this batch must precede both grace periods.
	 * Requests arriving later are handled by another invocation.
	 */
	while (raw_res_spin_lock_irqsave(&r->arena->spinlock, flags))
		cond_resched();
	swap(r->pending, r->draining);
	raw_res_spin_unlock_irqrestore(&r->arena->spinlock, flags);

	if (bitmap_empty(r->draining, typed_nr_units(r)))
		return;
	synchronize_rcu_mult(call_rcu_hurry, call_rcu_tasks_trace);
	for_each_set_bitrange(first, end, r->draining, typed_nr_units(r))
		typed_unmap(r, base + (first << r->ta.chunk_shift),
			    base + (end << r->ta.chunk_shift), false);

	while (raw_res_spin_lock_irqsave(&r->arena->spinlock, flags))
		cond_resched();
	bitmap_andnot(r->busy, r->busy, r->draining, typed_nr_units(r));
	bitmap_zero(r->draining, typed_nr_units(r));
	raw_res_spin_unlock_irqrestore(&r->arena->spinlock, flags);
}

/*
 * Only architectures with native kernel fault recovery and lockless PMD
 * and PTE installation can keep an arbitrary typed pointer dereferenceable.
 */
static bool typed_arena_supported(void)
{
#if defined(pmdp_try_populate_kernel) && defined(ptep_try_set)
	return IS_ENABLED(CONFIG_X86_64) || IS_ENABLED(CONFIG_ARM64);
#else
	return false;
#endif
}

/*
 * A single scratch unit per type. Repeat the unit in phase across the
 * scratch table so a kptr can only alias a kptr of exactly the same type.
 */
static int typed_alloc_scratch(struct typed_region *r)
{
	unsigned int nr = typed_unit_pages(r);
	unsigned int i;

	r->scratch_pt = arena_alloc_pt(r->arena, true);
	if (!r->scratch_pt)
		return -ENOMEM;
	for (i = 0; i < PTRS_PER_PTE; i++) {
		struct page *page;

		if (i < nr) {
			page = bpf_alloc_page(r->arena->map.numa_node, true);
			if (!page)
				return -ENOMEM;
		} else {
			page = pte_page(r->scratch_pt[i % nr]);
		}
		/* Private until xa_insert() publishes the fully populated table. */
		set_pte_at(&init_mm, (unsigned long)r->vm->addr + i * PAGE_SIZE,
			   &r->scratch_pt[i], mk_pte(page, PAGE_KERNEL));
	}
	return 0;
}

static void typed_destroy(struct typed_region *r)
{
	unsigned long start = (unsigned long)r->ta.base;
	unsigned int i;

	if (start) {
		irq_work_sync(&r->irq);
		flush_work(&r->work);
		typed_unmap(r, start, start + SZ_2G, true);
		for (i = 0; i < SZ_2G / PMD_SIZE; i++) {
			if (!r->owned_pts[i])
				continue;
			pagetable_dtor_free(virt_to_ptdesc(r->owned_pts[i]));
			atomic64_sub(PAGE_SIZE, &r->arena->typed_arena_mem);
		}
		atomic64_sub(r->fixed_mem, &r->arena->typed_arena_mem);
	}
	if (r->vm)
		free_vm_area(r->vm);
	if (r->scratch_pt) {
		for (i = 0; i < typed_unit_pages(r); i++) {
			pte_t pte = r->scratch_pt[i];

			if (pte_present(pte))
				typed_free_page(r, pte_page(pte), i);
		}
		pagetable_dtor_free(virt_to_ptdesc(r->scratch_pt));
	}
	if (r->page_records) {
		for (i = 0; i < typed_unit_pages(r); i++)
			kvfree(r->page_records[i]);
		kvfree(r->page_records);
	}
	kvfree(r->owned_pts);
	kvfree(r->busy);
	btf_put(r->ta.btf);
	kfree(r);
}

static int typed_init(struct typed_region *r, u32 size)
{
	unsigned long start, words;
	int err;

	r->ta.slot_shift = order_base_2(size);
	r->ta.chunk_shift = max_t(u8, r->ta.slot_shift, PAGE_SHIFT);
	words = BITS_TO_LONGS(typed_nr_units(r));
	r->busy = kvcalloc(4 * words, sizeof(*r->busy), GFP_KERNEL_ACCOUNT);
	r->owned_pts = kvcalloc(SZ_2G / PMD_SIZE, sizeof(*r->owned_pts), GFP_KERNEL_ACCOUNT);
	if (!r->busy || !r->owned_pts)
		return -ENOMEM;
	r->allocated = r->busy + words;
	r->pending = r->allocated + words;
	r->draining = r->pending + words;
	r->fixed_mem = sizeof(*r) + 4 * words * sizeof(*r->busy) +
		       SZ_2G / PMD_SIZE * sizeof(*r->owned_pts) +
		       PAGE_SIZE + bpf_typed_arena_chunk(&r->ta);
	init_irq_work(&r->irq, typed_free_irq);
	INIT_WORK(&r->work, typed_free_worker);

	err = typed_page_records(r);
	if (err)
		return err;

	r->vm = get_vm_area_align(SZ_2G, SZ_2G, VM_SPARSE);
	if (!r->vm)
		return -ENOMEM;
	start = (unsigned long)r->vm->addr;
	err = arena_populate_upper_levels(start, start + SZ_2G);
	if (err)
		return err;

	/*
	 * From here on all PMD entries can be walked, even if creation
	 * fails. NULL dereferences land in slot zero. Give that section a
	 * private table so one stray access cannot claim the whole section.
	 */
	err = typed_alloc_scratch(r);
	if (err)
		return err;
	r->ta.base = r->vm->addr;
	atomic64_add(r->fixed_mem, &r->arena->typed_arena_mem);
	if (!typed_get_pt(r, start, true))
		return -ENOMEM;
	return xa_insert(&typed_regions, start >> ilog2(SZ_2G), r, GFP_KERNEL_ACCOUNT);
}

struct bpf_typed_arena *bpf_typed_arena_get(struct bpf_map *map, struct btf *btf, u32 btf_id,
					    const struct btf_record *record)
{
	struct bpf_arena *arena = container_of(map, struct bpf_arena, map);
	const struct btf_type *t = btf_type_by_id(btf, btf_id);
	struct mem_cgroup *old_memcg, *new_memcg;
	struct typed_region *r;
	int err = -ENOMEM;

	if (!typed_arena_supported() || !(map->map_flags & BPF_F_TYPED_ARENA))
		return ERR_PTR(-EOPNOTSUPP);
	if (!t || !t->size || !record)
		return ERR_PTR(-EINVAL);
	if (t->size > PMD_SIZE)
		return ERR_PTR(-E2BIG);

	guard(mutex)(&arena->lock);
	list_for_each_entry(r, &arena->typed_arenas, node) {
		if (r->ta.btf == btf && r->ta.btf_id == btf_id) {
			refcount_inc(&r->loads);
			return &r->ta;
		}
	}

	bpf_map_memcg_enter(map, &old_memcg, &new_memcg);
	r = kzalloc(sizeof(*r), GFP_KERNEL_ACCOUNT);
	if (r) {
		r->arena = arena;
		btf_get(btf);
		r->ta.btf = btf;
		r->ta.btf_id = btf_id;
		r->record = record;
		refcount_set(&r->loads, 1);
		err = typed_init(r, t->size);
	}
	bpf_map_memcg_exit(old_memcg, new_memcg);
	if (err) {
		if (r)
			typed_destroy(r);
		return ERR_PTR(err);
	}
	list_add(&r->node, &arena->typed_arenas);
	return &r->ta;
}

/*
 * Transfer the first successful load's reference to the map. All other
 * loads, successful or otherwise, drop theirs. A region seen only by
 * failed loads can therefore be retracted as soon as the last one ends.
 */
void bpf_typed_arena_put(struct bpf_map *map, struct bpf_typed_arena *ta, bool success)
{
	struct typed_region *r = container_of(ta, struct typed_region, ta);
	struct bpf_arena *arena = container_of(map, struct bpf_arena, map);

	guard(mutex)(&arena->lock);
	if (success && !r->pinned) {
		r->pinned = true;
		return;
	}
	if (!refcount_dec_and_test(&r->loads))
		return;
	list_del(&r->node);
	xa_erase(&typed_regions, (unsigned long)ta->base >> ilog2(SZ_2G));
	synchronize_rcu();
	typed_destroy(r);
}

static void typed_arenas_free(struct bpf_arena *arena)
{
	struct typed_region *r, *tmp;

	if (list_empty(&arena->typed_arenas))
		return;
	list_for_each_entry(r, &arena->typed_arenas, node)
		xa_erase(&typed_regions, (unsigned long)r->ta.base >> ilog2(SZ_2G));
	synchronize_rcu();
	list_for_each_entry_safe(r, tmp, &arena->typed_arenas, node) {
		list_del(&r->node);
		typed_destroy(r);
	}
}

/*
 * A free needs no allocation, including in the failure path of an allocation
 * under a BPF spin lock. Queue from preallocated bitmaps and leave busy set
 * until the worker has unmapped the range, flushed and dropped its fields.
 */
static void typed_queue_free(struct typed_region *r, unsigned long first, unsigned long count)
{
	bitmap_set(r->pending, first, count);
	irq_work_queue(&r->irq);
}

/*
 * Install order-0 pages from @pages under arena->spinlock. The bitmaps
 * serialize allocators, but a fault ignores them. Cache a collision with
 * scratch in busy, so a search can skip that unit (or whole section).
 * Never give a page that was briefly visible back to the allocator here.
 */
static unsigned long typed_map_pages(struct typed_region *r, unsigned long addr,
				     unsigned long units, struct llist_head *pages)
{
	unsigned long base = (unsigned long)r->ta.base;
	unsigned long first, start, end, pos, i;
	pte_t *pt = NULL;
	bool collision;

	first = addr ? (addr - base) >> r->ta.chunk_shift : 0;
retry:
	if (addr) {
		if (find_next_bit(r->busy, first + units, first) < first + units)
			return 0;
	} else {
		first = bitmap_find_next_zero_area(r->busy, typed_nr_units(r), first, units, 0);
		if (first >= typed_nr_units(r))
			return 0;
	}
	start = base + (first << r->ta.chunk_shift);
	end = start + (units << r->ta.chunk_shift);
	collision = false;
	for (pos = start; pos < end; pos += PAGE_SIZE) {
		struct page *page = llist_entry(pages->first, struct page, pcp_llist);

		if (pos == start || !pte_index(pos)) {
			pt = typed_get_pt(r, pos, false);
			if (!pt)
				break;
			if (pt == r->scratch_pt) {
				i = ((pos & PMD_MASK) - base) >> r->ta.chunk_shift;
				bitmap_set(r->busy, i, PMD_SIZE >> r->ta.chunk_shift);
				collision = true;
				break;
			}
		}
		if (!ptep_try_set(pt + pte_index(pos), mk_pte(page, PAGE_KERNEL))) {
			i = (pos - base) >> r->ta.chunk_shift;
			__set_bit(i, r->busy);
			collision = true;
			break;
		}
		llist_del_first(pages);
	}

	if (pos == start) {
		if (collision && !addr) {
			first++;
			goto retry;
		}
		return 0;
	}

	flush_vmap_cache(start, pos - start);
	atomic64_add(pos - start, &r->arena->typed_arena_mem);
	if (pos != end) {
		/* Include a partially installed last unit, even on a scratch race. */
		units = DIV_ROUND_UP(pos - start, bpf_typed_arena_chunk(&r->ta));
		bitmap_set(r->busy, first, units);
		typed_queue_free(r, first, units);
		return 0;
	}
	bitmap_set(r->busy, first, units);
	bitmap_set(r->allocated, first, units);
	return start;
}

/*
 * The hint names any object of the first unit. Count from the beginning
 * of that unit on both allocation and release, so releasing one page via
 * the second object on it never releases the following page too.
 */
static unsigned long typed_units(struct typed_region *r, unsigned long addr, u32 pages)
{
	unsigned long count = DIV_ROUND_UP((unsigned long)pages, typed_unit_pages(r));
	unsigned long off = addr - (unsigned long)r->ta.base;

	if (!pages || off >= bpf_typed_arena_size(&r->ta) ||
	    count > typed_nr_units(r) - (off >> r->ta.chunk_shift))
		return 0;
	return count;
}

__bpf_kfunc_start_defs();

/*
 * The verifier substitutes the registered typed arena for the program-local
 * type ID at the call. page_cnt receives the granted number of pages, rounded
 * up to a whole number of units.
 */
__bpf_kfunc void *bpf_typed_arena_alloc_pages(void *p__map, u64 local_type_id__k, void *addr__ign,
					      u32 *page_cnt, int node_id)
{
	struct bpf_typed_arena *ta = (struct bpf_typed_arena *)local_type_id__k;
	struct typed_region *r = container_of(ta, struct typed_region, ta);
	struct mem_cgroup *old_memcg, *new_memcg;
	unsigned long flags, units, start = 0;
	LLIST_HEAD(pages);

	if (&r->arena->map != p__map)
		return NULL;
	if (node_id != NUMA_NO_NODE &&
	    ((unsigned int)node_id >= nr_node_ids || !node_online(node_id)))
		return NULL;
	units = typed_units(r, (unsigned long)(addr__ign ?: ta->base), READ_ONCE(*page_cnt));
	if (!units)
		return NULL;
	bpf_map_memcg_enter(&r->arena->map, &old_memcg, &new_memcg);
	if (bpf_alloc_pages(node_id, units * typed_unit_pages(r), &pages, false))
		goto out;
	if (!raw_res_spin_lock_irqsave(&r->arena->spinlock, flags)) {
		start = typed_map_pages(r, (unsigned long)addr__ign, units, &pages);
		raw_res_spin_unlock_irqrestore(&r->arena->spinlock, flags);
	}
	bpf_free_pages(&pages);
out:
	bpf_map_memcg_exit(old_memcg, new_memcg);
	if (start)
		WRITE_ONCE(*page_cnt, units * typed_unit_pages(r));
	return (void *)start;
}

__bpf_kfunc void bpf_typed_arena_free_pages(void *p__map, u64 local_type_id__k, void *ptr__ign,
					    u32 page_cnt)
{
	struct bpf_typed_arena *ta = (struct bpf_typed_arena *)local_type_id__k;
	struct typed_region *r = container_of(ta, struct typed_region, ta);
	unsigned long flags, units, first, addr = (unsigned long)ptr__ign;

	if (&r->arena->map != p__map)
		return;
	units = typed_units(r, addr, page_cnt);
	if (!units)
		return;
	first = (addr - (unsigned long)ta->base) >> ta->chunk_shift;
	if (raw_res_spin_lock_irqsave(&r->arena->spinlock, flags))
		return;
	if (find_next_zero_bit(r->allocated, first + units, first) == first + units) {
		bitmap_clear(r->allocated, first, units);
		typed_queue_free(r, first, units);
	}
	raw_res_spin_unlock_irqrestore(&r->arena->spinlock, flags);
}

__bpf_kfunc_end_defs();

static struct bpf_map *arena_map_alloc(union bpf_attr *attr)
{
	unsigned long slots = DIV_ROUND_UP(RECOVERY_SZ, PMD_SIZE);
	struct vm_struct *kern_vm;
	int numa_node = bpf_map_attr_numa_node(attr);
	struct bpf_arena *arena;
	u64 vm_range;
	int err = -ENOMEM;

	if (!bpf_jit_supports_arena() ||
	    ((attr->map_flags & BPF_F_TYPED_ARENA) && !typed_arena_supported()))
		return ERR_PTR(-EOPNOTSUPP);

	if (attr->key_size || attr->value_size || attr->max_entries == 0 ||
	    /* BPF_F_MMAPABLE must be set */
	    !(attr->map_flags & BPF_F_MMAPABLE) ||
	    /* No unsupported flags present */
	    (attr->map_flags & ~(BPF_F_SEGV_ON_FAULT | BPF_F_MMAPABLE | BPF_F_NO_USER_CONV |
				     BPF_F_TYPED_ARENA)))
		return ERR_PTR(-EINVAL);

	if (attr->map_extra & ~PAGE_MASK)
		/* If non-zero the map_extra is an expected user VMA start address */
		return ERR_PTR(-EINVAL);

	vm_range = (u64)attr->max_entries * PAGE_SIZE;
	if (vm_range > SZ_4G)
		return ERR_PTR(-E2BIG);

	if ((attr->map_extra >> 32) != ((attr->map_extra + vm_range - 1) >> 32))
		/* user vma must not cross 32-bit boundary */
		return ERR_PTR(-ERANGE);

	kern_vm = get_vm_area(KERN_VM_SZ, VM_SPARSE | VM_USERMAP);
	if (!kern_vm)
		return ERR_PTR(-ENOMEM);

	arena = bpf_map_area_alloc(struct_size(arena, stale_pts, BITS_TO_LONGS(slots)), numa_node);
	if (!arena)
		goto err;

	arena->kern_vm = kern_vm;
	arena->user_vm_start = attr->map_extra;
	if (arena->user_vm_start)
		arena->user_vm_end = arena->user_vm_start + vm_range;

	INIT_LIST_HEAD(&arena->vma_list);
	INIT_LIST_HEAD(&arena->typed_arenas);
	init_llist_head(&arena->free_spans);
	init_irq_work(&arena->free_irq, arena_free_irq);
	INIT_WORK(&arena->free_work, arena_free_worker);
	bpf_map_init_from_attr(&arena->map, attr);

	arena->scratch_page = bpf_alloc_page(NUMA_NO_NODE, true);
	if (!arena->scratch_page)
		goto err_free_arena;
	err = arena_alloc_scratch_pt(arena);
	if (err)
		goto err_free_scratch;

	range_tree_init(&arena->rt);
	err = range_tree_set(&arena->rt, 0, attr->max_entries);
	if (err)
		goto err_free_scratch_pt;
	mutex_init(&arena->lock);
	mutex_init(&arena->zap_mutex);
	raw_res_spin_lock_init(&arena->spinlock);
	err = arena_populate_pgtables(arena);
	if (err)
		goto err_destroy_rt;

	spin_lock(&arena_tree_lock);
	latch_tree_insert(&arena->tnode, &arena_tree, &arena_tree_ops);
	spin_unlock(&arena_tree_lock);

	return &arena->map;

err_destroy_rt:
	range_tree_destroy(&arena->rt);
err_free_scratch_pt:
	if (arena->scratch_pt)
		arena_discard_pt(arena->scratch_pt);
err_free_scratch:
	__free_page(arena->scratch_page);
err_free_arena:
	bpf_map_area_free(arena);
err:
	free_vm_area(kern_vm);
	return ERR_PTR(err);
}

/* Free the data page a PTE of a detached table maps, if any. */
static void arena_free_pte_page(struct bpf_arena *arena, pte_t pte)
{
	struct page *page;

	if (!pte_present(pte))
		return;
	page = pte_page(pte);
	/*
	 * Skip the scratch page. The walk is page-table-driven, not range-tree-driven,
	 * so it can visit scratch PTEs at uaddrs the BPF program never allocated.
	 */
	if (page == arena->scratch_page)
		return;
	__free_page(page);
}

/*
 * Free a table that was detached from its PMD entry and whose translations
 * were flushed. The table is a page the arena allocated, so it goes through
 * pagetable_dtor_free() rather than pte_free_kernel(): the same call on x86
 * and arm64, but where the architecture allocates PTE tables as fragments of
 * a page (s390, powerpc) pte_free_kernel() expects one of its own. The kernel
 * page-table mark set at allocation keeps the kernel's freeing policy
 * (asynchronous after an IOMMU invalidation where configured).
 */
static void arena_free_pt(struct bpf_arena *arena, pte_t *table)
{
	unsigned long i;

	for (i = 0; i < PTRS_PER_PTE; i++)
		arena_free_pte_page(arena, ptep_get(&table[i]));
	pagetable_dtor_free(virt_to_ptdesc(table));
}

/*
 * Detach and free every PTE table of the band, with the data pages they still
 * map. Nothing else is alive: no program runs, no user vma exists (the caller
 * checks) and the deferred frees have been drained, so a plain pmd_clear()
 * detaches a table and the kernel-fault handler cannot interfere. Clear every
 * slot first, flush once, and only then free anything: no stale TLB entry or
 * walk-cache entry can reach a freed data page or a freed table. The flush
 * must cover the walk-cache entries that name the detached tables, which a
 * plain range flush does not on arm64 (a last-level invalidation), hence
 * flush_tlb_kernel_pgtable_range(). The tables are remembered in an array
 * rather than through their struct pages; without the array each table is
 * flushed and freed on its own, slower but correct. Also used to undo a failed
 * map creation, where some slots may lack their upper levels.
 */
static void arena_free_pgtables(struct bpf_arena *arena)
{
	unsigned long start = bpf_arena_get_kern_vm_start(arena);
	unsigned long end = start + RECOVERY_SZ;
	unsigned long area_start = (unsigned long)arena->kern_vm->addr;
	unsigned long area_end = area_start + get_vm_area_size(arena->kern_vm);
	unsigned long addr, i, nr = 0;
	pte_t **tables;

	tables = kvmalloc_array(DIV_ROUND_UP(end - start, PMD_SIZE) + 1, sizeof(*tables),
				GFP_KERNEL);

	for (addr = start; addr != end; addr = pmd_addr_end(addr, end)) {
		unsigned long slot = addr & PMD_MASK;
		pmd_t *pmdp = arena_pmd_offset(addr);
		pte_t *table;
		pmd_t pmd;

		if (!pmdp)
			continue;
		pmd = pmdp_get(pmdp);
		if (pmd_none(pmd))
			continue;
		/*
		 * The band is placed so that every slot it touches lies inside
		 * the arena's own area. A table in a slot shared with a
		 * neighbouring vmalloc area could hold that neighbour's PTEs;
		 * it must be left alone.
		 */
		if (WARN_ON_ONCE(slot < area_start || slot + PMD_SIZE > area_end))
			continue;
		table = (pte_t *)pmd_page_vaddr(pmd);
		pmd_clear(pmdp);
#ifdef CONFIG_PPC_64S_HASH_MMU
		/*
		 * On hash MMUs flush_tlb_kernel_range() is a no-op. Evict
		 * the HPTEs using the detached table, while it still holds
		 * the hash slot for each mapping. All users are gone, so
		 * no hash fault can repopulate the entries.
		 */
		if (!radix_enabled())
			flush_hash_table_pmd_range(&init_mm, &pmd, slot);
#endif
		/* the scratch table is only detached here; the caller frees it once */
		if (arena_pmd_is_scratch(arena, pmd))
			continue;
		if (tables) {
			tables[nr++] = table;
			continue;
		}
		/* no array: flush and free one table at a time */
		flush_tlb_kernel_pgtable_range(slot, slot + PMD_SIZE);
		arena_free_pt(arena, table);
	}

	/* every slot is detached, the scratch ones included; now nothing can reach them */
	flush_tlb_kernel_pgtable_range(start, ALIGN(end, PMD_SIZE));
	for (i = 0; i < nr; i++)
		arena_free_pt(arena, tables[i]);
	kvfree(tables);
}

static void arena_map_destroy(struct work_struct *work)
{
	struct bpf_arena *arena = container_of(to_rcu_work(work), struct bpf_arena,
					     destroy_work);

	/* Fault handlers that found the arena before its removal have finished. */
	typed_arenas_free(arena);
	arena_free_pgtables(arena);
	free_vm_area(arena->kern_vm);
	range_tree_destroy(&arena->rt);
	if (arena->scratch_pt)
		pagetable_dtor_free(virt_to_ptdesc(arena->scratch_pt));
	__free_page(arena->scratch_page);
	free_percpu(arena->stacks);
	bpf_map_area_free(arena);
}

static void arena_map_free(struct bpf_map *map)
{
	struct bpf_arena *arena = container_of(map, struct bpf_arena, map);

	/*
	 * Check that user vma-s are not around when bpf map is freed.
	 * mmap() holds vm_file which holds bpf_map refcnt.
	 * munmap() must have happened on vma followed by arena_vm_close()
	 * which would clear arena->vma_list.
	 */
	if (WARN_ON_ONCE(!list_empty(&arena->vma_list)))
		return;

	spin_lock(&arena_tree_lock);
	latch_tree_erase(&arena->tnode, &arena_tree, &arena_tree_ops);
	spin_unlock(&arena_tree_lock);

	/* Ensure no pending deferred frees */
	irq_work_sync(&arena->free_irq);
	flush_work(&arena->free_work);

	INIT_RCU_WORK(&arena->destroy_work, arena_map_destroy);
	queue_rcu_work(system_dfl_wq, &arena->destroy_work);
}

static void *arena_map_lookup_elem(struct bpf_map *map, void *key)
{
	return ERR_PTR(-EINVAL);
}

static long arena_map_update_elem(struct bpf_map *map, void *key,
				  void *value, u64 flags)
{
	return -EOPNOTSUPP;
}

static int arena_map_check_btf(struct bpf_map *map, const struct btf *btf,
			       const struct btf_type *key_type, const struct btf_type *value_type)
{
	return 0;
}

static u64 arena_map_mem_usage(const struct bpf_map *map)
{
	struct bpf_arena *arena = container_of(map, struct bpf_arena, map);

	/* data pages and the PTE tables that map them; the scratch page and table are overhead */
	return ((READ_ONCE(arena->nr_pages) + READ_ONCE(arena->nr_pt_pages)) << PAGE_SHIFT) +
	       atomic64_read(&arena->typed_arena_mem);
}

struct vma_list {
	struct vm_area_struct *vma;
	struct list_head head;
	refcount_t mmap_count;
	u64 zap_gen;
};

static int remember_vma(struct bpf_arena *arena, struct vm_area_struct *vma)
{
	struct vma_list *vml;

	vml = kmalloc_obj(*vml);
	if (!vml)
		return -ENOMEM;
	refcount_set(&vml->mmap_count, 1);
	vma->vm_private_data = vml;
	vml->vma = vma;
	vml->zap_gen = 0;
	list_add(&vml->head, &arena->vma_list);
	return 0;
}

static void arena_vm_open(struct vm_area_struct *vma)
{
	struct vma_list *vml = vma->vm_private_data;

	refcount_inc(&vml->mmap_count);
}

static int arena_vm_may_split(struct vm_area_struct *vma, unsigned long addr)
{
	return -EINVAL;
}

static int arena_vm_mremap(struct vm_area_struct *vma)
{
	return -EINVAL;
}

static void arena_vm_close(struct vm_area_struct *vma)
{
	struct bpf_map *map = vma->vm_file->private_data;
	struct bpf_arena *arena = container_of(map, struct bpf_arena, map);
	struct vma_list *vml = vma->vm_private_data;

	if (!refcount_dec_and_test(&vml->mmap_count))
		return;
	guard(mutex)(&arena->lock);
	/* update link list under lock */
	list_del(&vml->head);
	vma->vm_private_data = NULL;
	kfree(vml);
}

static vm_fault_t arena_vm_fault(struct vm_fault *vmf)
{
	struct bpf_map *map = vmf->vma->vm_file->private_data;
	struct bpf_arena *arena = container_of(map, struct bpf_arena, map);
	struct mem_cgroup *new_memcg, *old_memcg;
	LLIST_HEAD(pages);
	LLIST_HEAD(tables);
	struct page *page, *new_page = NULL;
	struct apply_range_data data = {};
	vm_fault_t fault_ret;
	long kbase, kaddr;
	unsigned long flags;
	int ret;

	kbase = bpf_arena_get_kern_vm_start(arena);
	kaddr = kbase + (u32)(vmf->address);

	page = arena_lookup_page(arena, kaddr);
	if (!page && !(arena->map.map_flags & BPF_F_SEGV_ON_FAULT)) {
		/*
		 * Preallocate outside the lock so the allocation can reclaim;
		 * __GFP_RETRY_MAYFAIL keeps the OOM killer out of it. The same
		 * goes for the PTE table the page may need.
		 */
		bpf_map_memcg_enter(&arena->map, &old_memcg, &new_memcg);
		new_page = alloc_pages_node(map->numa_node,
					    GFP_KERNEL | __GFP_ZERO |
					    __GFP_ACCOUNT | __GFP_NOWARN |
					    __GFP_RETRY_MAYFAIL, 0);
		arena_prealloc_pts(arena, kaddr, kaddr + PAGE_SIZE, &tables);
		bpf_map_memcg_exit(old_memcg, new_memcg);
	}

	if (raw_res_spin_lock_irqsave(&arena->spinlock, flags)) {
		/*
		 * A failed lock means a possible deadlock was detected. Don't
		 * return VM_FAULT_RETRY: this handler never took mmap_lock, but
		 * the fault path would re-take it on retry and deadlock. Fail.
		 */
		if (new_page)
			free_pages_nolock(new_page, 0);
		arena_free_pts(&tables);
		return VM_FAULT_SIGBUS;
	}

	page = arena_lookup_page(arena, kaddr);
	if (page) {
		if (page == arena->scratch_page) {
			/* BPF triggered scratch here; don't lazy-alloc over it */
			fault_ret = (arena->map.map_flags & BPF_F_SEGV_ON_FAULT)
				    ? VM_FAULT_SIGSEGV : VM_FAULT_SIGBUS;
			goto out_err_locked;
		}
		/* already have a page vmap-ed */
		goto out;
	}

	if (arena->map.map_flags & BPF_F_SEGV_ON_FAULT) {
		/*
		 * User space requested to segfault when page is not allocated
		 * by bpf prog
		 */
		fault_ret = VM_FAULT_SIGSEGV;
		goto out_err_locked;
	}

	if (is_range_tree_set(&arena->rt, vmf->pgoff, 1)) {
		/* Allocated without a page: reserved or being freed */
		fault_ret = VM_FAULT_SIGBUS;
		goto out_err_locked;
	}

	bpf_map_memcg_enter(&arena->map, &old_memcg, &new_memcg);

	if (!new_page) {
		/*
		 * The probed page was freed meanwhile or preallocation failed;
		 * try the non-blocking allocator, we cannot sleep here.
		 */
		new_page = bpf_alloc_page(map->numa_node, false);
		if (!new_page) {
			fault_ret = VM_FAULT_SIGBUS;
			goto out_err_locked_memcg;
		}
	}

	ret = range_tree_clear(&arena->rt, vmf->pgoff, 1);
	if (ret) {
		fault_ret = VM_FAULT_SIGBUS;
		goto out_err_locked_memcg;
	}
	llist_add(&new_page->pcp_llist, &pages);
	data.arena = arena;
	data.can_flush = true;
	data.pages = &pages;
	data.i = 0;

	ret = arena_walk_ptes(arena, kaddr, kaddr + PAGE_SIZE, &tables, apply_range_set_cb, &data);
	if (ret) {
		llist_del_first(&pages);
		range_tree_set(&arena->rt, vmf->pgoff, 1);
		fault_ret = VM_FAULT_SIGBUS;
		goto out_err_locked_memcg;
	}
	flush_vmap_cache(kaddr, PAGE_SIZE);
	bpf_map_memcg_exit(old_memcg, new_memcg);
	/* new_page was consumed */
	page = new_page;
	new_page = NULL;
out:
	page_ref_add(page, 1);
	raw_res_spin_unlock_irqrestore(&arena->spinlock, flags);
	arena_flush_stale_pts(arena, kaddr, kaddr + PAGE_SIZE);
	if (data.flush)
		flush_tlb_kernel_range(kaddr, kaddr + PAGE_SIZE);
	if (new_page)
		free_pages_nolock(new_page, 0);
	arena_free_pts(&tables);

	/*
	 * A free clears the kernel pte and then takes the page lock before it
	 * zaps user vma-s. Either it waits for this fault and zaps its pte, or
	 * the page is gone from here.
	 */
	lock_page(page);
	if (arena_lookup_page(arena, kaddr) == page && !PageHWPoison(page)) {
		vmf->page = page;
		return VM_FAULT_LOCKED;
	}
	/* The page was freed meanwhile. Let the fault start over. */
	fault_ret = PageHWPoison(page) ? VM_FAULT_HWPOISON : VM_FAULT_NOPAGE;
	unlock_page(page);
	put_page(page);
	return fault_ret;

out_err_locked_memcg:
	bpf_map_memcg_exit(old_memcg, new_memcg);
out_err_locked:
	raw_res_spin_unlock_irqrestore(&arena->spinlock, flags);
	if (new_page)
		free_pages_nolock(new_page, 0);
	arena_free_pts(&tables);
	return fault_ret;
}

static const struct vm_operations_struct arena_vm_ops = {
	.open		= arena_vm_open,
	.may_split	= arena_vm_may_split,
	.mremap		= arena_vm_mremap,
	.close		= arena_vm_close,
	.fault          = arena_vm_fault,
};

static unsigned long arena_get_unmapped_area(struct file *filp, unsigned long addr,
					     unsigned long len, unsigned long pgoff,
					     unsigned long flags)
{
	struct bpf_map *map = filp->private_data;
	struct bpf_arena *arena = container_of(map, struct bpf_arena, map);
	unsigned long ret;

	if (pgoff)
		return -EINVAL;
	if (len > (u64)map->max_entries * PAGE_SIZE)
		return -E2BIG;
	/* each page in the range tree needs an address */
	if (len < (u64)map->max_entries * PAGE_SIZE)
		return -EINVAL;

	/* if user_vm_start was specified at arena creation time */
	if (arena->user_vm_start && addr != arena->user_vm_start)
		return -EINVAL;

	/*
	 * Without MAP_FIXED the mm finds a free range. Ask for twice the
	 * length, so that there is room for round_up(). With MAP_FIXED the mm
	 * does no search, and the caller wants this address. Thus the range
	 * cannot move.
	 */
	ret = mm_get_unmapped_area(filp, addr, flags & MAP_FIXED ? len : len * 2, 0, flags);
	if (IS_ERR_VALUE(ret))
		return ret;
	if (!ret)
		/* user_vm_start == 0 means that the user range is not set yet */
		return -EINVAL;
	if ((ret >> 32) == ((ret + len - 1) >> 32))
		return ret;
	if (flags & MAP_FIXED)
		return -EINVAL;
	return round_up(ret, SZ_4G);
}

static int arena_map_mmap(struct bpf_map *map, struct vm_area_struct *vma)
{
	struct bpf_arena *arena = container_of(map, struct bpf_arena, map);

	guard(mutex)(&arena->lock);
	if (arena->user_vm_start && arena->user_vm_start != vma->vm_start)
		/*
		 * If map_extra was not specified at arena creation time then
		 * 1st user process can do mmap(NULL, ...) to pick user_vm_start
		 * 2nd user process must pass the same addr to mmap(addr, MAP_FIXED..);
		 *   or
		 * specify addr in map_extra and
		 * use the same addr later with mmap(addr, MAP_FIXED..);
		 */
		return -EBUSY;

	if (arena->user_vm_end && arena->user_vm_end != vma->vm_end)
		/* all user processes must have the same size of mmap-ed region */
		return -EBUSY;

	/* Earlier checks should prevent this */
	if (WARN_ON_ONCE(vma_pages(vma) > map->max_entries || vma->vm_pgoff))
		return -EFAULT;

	if (remember_vma(arena, vma))
		return -ENOMEM;

	arena->user_vm_start = vma->vm_start;
	arena->user_vm_end = vma->vm_end;
	/*
	 * bpf_map_mmap() checks that it's being mmaped as VM_SHARED and
	 * clears VM_MAYEXEC. Set VM_DONTEXPAND to avoid potential change
	 * of user_vm_start. Set VM_DONTCOPY to prevent arena VMA from
	 * being copied into the child process on fork.
	 * This is a kernel page so set VM_MIXEDMAP.
	 */
	vm_flags_set(vma, VM_MIXEDMAP | VM_DONTEXPAND | VM_DONTCOPY);
	vma->vm_ops = &arena_vm_ops;
	return 0;
}

static int arena_map_direct_value_addr(const struct bpf_map *map, u64 *imm, u32 off)
{
	struct bpf_arena *arena = container_of(map, struct bpf_arena, map);

	if ((u64)off >= arena->user_vm_end - arena->user_vm_start)
		return -ERANGE;
	*imm = (unsigned long)arena->user_vm_start;
	return 0;
}

BTF_ID_LIST_SINGLE(bpf_arena_map_btf_ids, struct, bpf_arena)
const struct bpf_map_ops arena_map_ops = {
	.map_meta_equal = bpf_map_meta_equal,
	.map_alloc = arena_map_alloc,
	.map_free = arena_map_free,
	.map_direct_value_addr = arena_map_direct_value_addr,
	.map_mmap = arena_map_mmap,
	.map_get_unmapped_area = arena_get_unmapped_area,
	.map_get_next_key = arena_map_get_next_key,
	.map_push_elem = arena_map_push_elem,
	.map_peek_elem = arena_map_peek_elem,
	.map_pop_elem = arena_map_pop_elem,
	.map_lookup_elem = arena_map_lookup_elem,
	.map_update_elem = arena_map_update_elem,
	.map_delete_elem = arena_map_delete_elem,
	.map_check_btf = arena_map_check_btf,
	.map_mem_usage = arena_map_mem_usage,
	.map_btf_id = &bpf_arena_map_btf_ids[0],
};

static u64 clear_lo32(u64 val)
{
	return val & ~(u64)~0U;
}

static int arena_adjust_tree(struct bpf_arena *arena, long uaddr, long page_cnt, long *pgoff)
{
	int ret;

	/* Special case where user is requesting specific range. */
	if (uaddr) {
		ret = is_range_tree_set(&arena->rt, *pgoff, page_cnt);
		if (ret)
			return ret;
		return range_tree_clear(&arena->rt, *pgoff, page_cnt);
	}

	ret = range_tree_find(&arena->rt, page_cnt);
	if (ret < 0)
		return ret;

	*pgoff = ret;

	return range_tree_clear(&arena->rt, *pgoff, page_cnt);
}

/*
 * Allocate pages and vmap them into kernel vmalloc area.
 * Later the pages will be mmaped into user space vma.
 */
static long arena_alloc_pages(struct bpf_arena *arena, long uaddr, long page_cnt, int node_id,
			      bool sleepable)
{
	/* user_vm_end/start are fixed before bpf prog runs */
	long page_cnt_max = (arena->user_vm_end - arena->user_vm_start) >> PAGE_SHIFT;
	u64 kern_vm_start = bpf_arena_get_kern_vm_start(arena);
	struct mem_cgroup *new_memcg, *old_memcg;
	struct apply_range_data data;
	LLIST_HEAD(pages);
	LLIST_HEAD(tables);
	long mapped = 0;
	unsigned long flags;
	long pgoff = 0;
	u32 uaddr32;
	long addr = 0;
	int ret;

	if (node_id != NUMA_NO_NODE &&
	    ((unsigned int)node_id >= nr_node_ids || !node_online(node_id)))
		return 0;

	if (page_cnt > page_cnt_max)
		return 0;

	if (uaddr) {
		if (uaddr & ~PAGE_MASK)
			return 0;
		pgoff = compute_pgoff(arena, uaddr);
		if (pgoff > page_cnt_max - page_cnt)
			/* requested address will be outside of user VMA */
			return 0;
	}
	bpf_map_memcg_enter(&arena->map, &old_memcg, &new_memcg);

	ret = bpf_alloc_pages(node_id, page_cnt, &pages, sleepable);
	if (ret)
		goto out_memcg;

	if (sleepable) {
		/*
		 * Preallocate the PTE tables the range may need, like the pages.
		 * The address-less variant learns its range only under the lock:
		 * ask the range tree where the pages would land now. The answer
		 * can change before the walk runs, so the count is a hint; the
		 * walk falls back to the non-blocking allocator if it runs dry.
		 * A lock that cannot be taken for the peek is no hint either.
		 */
		long peek = pgoff;

		if (!uaddr) {
			if (raw_res_spin_lock_irqsave(&arena->spinlock, flags)) {
				peek = -1;
			} else {
				peek = range_tree_find(&arena->rt, page_cnt);
				raw_res_spin_unlock_irqrestore(&arena->spinlock, flags);
			}
		}
		if (peek >= 0) {
			u64 start = kern_vm_start + (u32)(arena->user_vm_start + peek * PAGE_SIZE);

			arena_prealloc_pts(arena, start, start + (page_cnt << PAGE_SHIFT), &tables);
		}
	}

	data.arena = arena;
	data.can_flush = sleepable;
	data.flush = false;
	data.pages = &pages;
	data.i = 0;

	if (raw_res_spin_lock_irqsave(&arena->spinlock, flags))
		goto out_free_pages;

	ret = arena_adjust_tree(arena, uaddr, page_cnt, &pgoff);
	if (ret) {
		raw_res_spin_unlock_irqrestore(&arena->spinlock, flags);
		goto out_free_pages;
	}

	uaddr32 = (u32)(arena->user_vm_start + pgoff * PAGE_SIZE);

	/*
	 * Earlier checks made sure that uaddr32 + page_cnt * PAGE_SIZE - 1
	 * will not overflow 32-bit. Lower 32-bit need to represent
	 * contiguous user address range.
	 * Map these pages at kern_vm_start base.
	 * kern_vm_start + uaddr32 + page_cnt * PAGE_SIZE - 1 can overflow
	 * lower 32-bit and it's ok.
	 */
	ret = arena_walk_ptes(arena, kern_vm_start + uaddr32,
			      kern_vm_start + uaddr32 + (page_cnt << PAGE_SHIFT), &tables,
			      apply_range_set_cb, &data);
	mapped = data.i;
	if (ret)
		goto out_unmap;

	flush_vmap_cache(kern_vm_start + uaddr32, mapped << PAGE_SHIFT);
	raw_res_spin_unlock_irqrestore(&arena->spinlock, flags);
	if (data.flush) {
		unsigned long start = kern_vm_start + uaddr32;

		arena_flush_stale_pts(arena, start, start + (mapped << PAGE_SHIFT));
		flush_tlb_kernel_range(start, start + (mapped << PAGE_SHIFT));
	}

	addr = clear_lo32(arena->user_vm_start) + uaddr32;
	goto out_memcg;

out_unmap:
	/* Error handling: Undo partial mappings, unmap the scratch page. */
	flush_vmap_cache(kern_vm_start + uaddr32, mapped << PAGE_SHIFT);
	raw_res_spin_unlock_irqrestore(&arena->spinlock, flags);
	arena_free_pages(arena, uaddr32, page_cnt, sleepable);

out_free_pages:
	/* Error handling: Free back any unmapped pages. */
	bpf_free_pages(&pages);

out_memcg:
	/* the tables the walk did not need */
	arena_free_pts(&tables);
	bpf_map_memcg_exit(old_memcg, new_memcg);

	return addr;
}

/*
 * If page is present in vmalloc area, unmap it from vmalloc area,
 * unmap it from all user space vma-s,
 * and free it.
 */
static void zap_pages(struct bpf_arena *arena, long uaddr, long page_cnt)
{
	unsigned long size = (unsigned long)page_cnt << PAGE_SHIFT;
	struct vm_area_struct *vma;
	struct mm_struct *mm;
	struct vma_list *vml;
	unsigned long vm_start;
	u64 my_gen;

	/*
	 * Taking mmap_read_lock() under arena->lock would deadlock against
	 * arena_vm_close(), which runs with mmap_write_lock held and then
	 * acquires arena->lock. Drop arena->lock for mmap_read_lock().
	 *
	 * Use per-call my_gen, recorded in vml->zap_gen, to remember which
	 * vmls this invocation has already processed across the lock drop.
	 * Hold zap_mutex around the whole walk so concurrent zap_pages()
	 * callers cannot overwrite each other's marks on shared vmls --
	 * otherwise call B's mark would make call A skip a vml that A has
	 * not yet zapped for A's uaddr range.
	 */
	lockdep_assert_held(&arena->zap_mutex);
	mutex_lock(&arena->lock);
	my_gen = ++arena->zap_gen;
	for (;;) {
		mm = NULL;
		list_for_each_entry(vml, &arena->vma_list, head) {
			if (vml->zap_gen >= my_gen)
				continue;
			vml->zap_gen = my_gen;
			if (!mmget_not_zero(vml->vma->vm_mm))
				continue;
			mm = vml->vma->vm_mm;
			vm_start = vml->vma->vm_start;
			break;
		}
		if (!mm)
			break;
		mutex_unlock(&arena->lock);

		mmap_read_lock(mm);
		/*
		 * Re-resolve: while we waited the VMA could have been unmapped
		 * and a different mapping installed at the same address.
		 */
		vma = find_vma(mm, vm_start);
		if (vma && vma->vm_start == vm_start &&
		    vma->vm_file && vma->vm_file->private_data == &arena->map)
			zap_vma_range(vma, uaddr, size);
		mmap_read_unlock(mm);
		mmput(mm);

		mutex_lock(&arena->lock);
	}
	mutex_unlock(&arena->lock);
}

/*
 * The range stays allocated in the range tree until the pages are unmapped
 * from vmalloc area and from all user space vma-s, so that nobody can
 * populate it while stale TLB entries or user ptes are still around.
 */
static int arena_free_range(struct bpf_arena *arena, long uaddr, long page_cnt)
{
	u64 full_uaddr = clear_lo32(arena->user_vm_start) + uaddr;
	long kaddr = bpf_arena_get_kern_vm_start(arena) + uaddr;
	long pgoff = compute_pgoff(arena, uaddr);
	struct clear_range_data cdata;
	struct llist_node *pos, *t;
	LLIST_HEAD(free_pages);
	unsigned long flags;
	struct page *page;
	int ret;

	/* An overlapping free must not release the range before this one is done */
	guard(mutex)(&arena->zap_mutex);

	ret = raw_res_spin_lock_irqsave(&arena->spinlock, flags);
	if (ret)
		return ret;

	/*
	 * Take the free pages of the range too. It allocates, and can fail,
	 * only when the whole range is free. Then there is nothing to do.
	 */
	if (range_tree_clear(&arena->rt, pgoff, page_cnt)) {
		raw_res_spin_unlock_irqrestore(&arena->spinlock, flags);
		return 0;
	}

	cdata.arena = arena;
	cdata.free_pages = &free_pages;
	/* clear ptes and collect struct pages */
	arena_walk_ptes(arena, kaddr, kaddr + (page_cnt << PAGE_SHIFT), NULL,
			apply_range_clear_cb, &cdata);

	/* drop the lock to do the tlb flush and zap pages */
	raw_res_spin_unlock_irqrestore(&arena->spinlock, flags);

	/* wait for arena_vm_fault() that found the page before its pte was cleared */
	llist_for_each_entry(page, free_pages.first, pcp_llist) {
		lock_page(page);
		unlock_page(page);
	}

	/* Also finish a PMD replacement a non-sleepable allocation could not flush. */
	arena_flush_stale_pts(arena, kaddr, kaddr + (page_cnt * PAGE_SIZE));
	flush_tlb_kernel_range(kaddr, kaddr + (page_cnt * PAGE_SIZE));

	if (page_cnt > 1)
		/* bulk zap if multiple pages being freed */
		zap_pages(arena, full_uaddr, page_cnt);

	llist_for_each_safe(pos, t, __llist_del_all(&free_pages)) {
		page = llist_entry(pos, struct page, pcp_llist);
		if (page_cnt == 1 && page_ref_count(page) > 1) /* maybe mapped by user space */
			/* Optimization for the common case of page_cnt==1:
			 * If page wasn't mapped into some user vma there
			 * is no need to call zap_pages which is slow. When
			 * page_cnt is big it's faster to do the batched zap.
			 */
			zap_pages(arena, full_uaddr, 1);
		__free_page(page);
	}

	/* The callers hold no other rqspinlock, so this one can only time out */
	while (raw_res_spin_lock_irqsave(&arena->spinlock, flags))
		cond_resched();
	range_tree_set(&arena->rt, pgoff, page_cnt);
	raw_res_spin_unlock_irqrestore(&arena->spinlock, flags);
	return 0;
}

static void arena_free_pages(struct bpf_arena *arena, long uaddr, long page_cnt, bool sleepable)
{
	/* The first mmap() may be setting the user range right now */
	u64 user_vm_start = READ_ONCE(arena->user_vm_start);
	struct mem_cgroup *new_memcg, *old_memcg;
	u64 full_uaddr, uaddr_end;
	struct arena_free_span *s;

	/* only aligned lower 32-bit are relevant */
	uaddr = (u32)uaddr;
	uaddr &= PAGE_MASK;
	full_uaddr = clear_lo32(user_vm_start) + uaddr;
	if (!user_vm_start || full_uaddr < user_vm_start)
		return;
	uaddr_end = min(arena->user_vm_end, full_uaddr + (page_cnt << PAGE_SHIFT));
	if (full_uaddr >= uaddr_end)
		return;

	page_cnt = (uaddr_end - full_uaddr) >> PAGE_SHIFT;
	bpf_map_memcg_enter(&arena->map, &old_memcg, &new_memcg);

	/* Can't proceed without holding the spinlock so defer the free */
	if (!sleepable || arena_free_range(arena, uaddr, page_cnt))
		goto defer;

	bpf_map_memcg_exit(old_memcg, new_memcg);
	return;

defer:
	s = kmalloc_nolock(sizeof(struct arena_free_span), __GFP_ACCOUNT, -1);
	bpf_map_memcg_exit(old_memcg, new_memcg);
	if (!s)
		/*
		 * If allocation fails in non-sleepable context, pages are intentionally left
		 * inaccessible (leaked) until the arena is destroyed. Cleanup or retries are not
		 * possible here, so we intentionally omit them for safety.
		 */
		return;

	s->page_cnt = page_cnt;
	s->uaddr = uaddr;
	llist_add(&s->node, &arena->free_spans);
	irq_work_queue(&arena->free_irq);
}

/* Called when a program that uses BPF_REG_ARENA_SP is loaded */
int bpf_arena_stack_init(struct bpf_arena *arena)
{
	struct arena_stacks __percpu *stacks;

	if (READ_ONCE(arena->stacks))
		return 0;
	stacks = bpf_map_alloc_percpu(&arena->map, sizeof(*stacks), __alignof__(*stacks),
				      GFP_USER | __GFP_NOWARN);
	if (!stacks)
		return -ENOMEM;
	if (cmpxchg(&arena->stacks, NULL, stacks))
		free_percpu(stacks);
	return 0;
}

void __percpu *bpf_arena_stack_percpu(struct bpf_arena *arena)
{
	return arena->stacks;
}

/*
 * Called at the start of the main program or of a callback, in any context. When
 * @busy is 0 the program has taken the stack of the cpu and it's too small.
 * Returns the low 32 bits of r12 with bit 32 set, or 0 when there is no memory.
 * The program doesn't run then.
 */
u64 bpf_arena_stack_get(struct bpf_prog_aux *aux, u64 busy)
{
	struct arena_stacks *stacks = this_cpu_ptr(aux->arena->stacks);
	struct bpf_arena_cpu_stack *cpu = &stacks->cpu;
	struct bpf_arena *arena = aux->arena;
	u32 size = aux->arena_stack_size;
	struct arena_stack *st = NULL, old;
	struct bpf_stream_stage ss;
	long addr;
	int i;

	if (!busy) {
		/* It's not there yet, or programs that used it needed less */
		addr = arena_alloc_pages(arena, 0, size >> PAGE_SHIFT, NUMA_NO_NODE, false);
		if (!addr) {
			WRITE_ONCE(cpu->busy, 0);
			goto err;
		}
		old = (struct arena_stack){ cpu->base, cpu->size };
		/* r12 is not 0: neither at the start of the stack nor at the end */
		cpu->base = addr + 32;
		cpu->size = size - 64;
		if (old.size)
			arena_free_pages(arena, old.base, (old.size + 64) >> PAGE_SHIFT, false);
		return BIT_ULL(32) | cpu->base;
	}

	while ((i = ffz(READ_ONCE(stacks->busy))) < ARENA_STACK_SLOTS) {
		if (test_and_set_bit(i, &stacks->busy))
			continue;
		st = &stacks->slot[i];
		if (st->size >= size)
			return BIT_ULL(32) | st->base;
		break;
	}

	/*
	 * It's the first use of the slot, or programs that used it needed less,
	 * or all slots are busy and bpf_arena_stack_put() is going to free the pages.
	 */
	addr = arena_alloc_pages(arena, 0, size >> PAGE_SHIFT, NUMA_NO_NODE, false);
	if (!addr) {
		if (st)
			clear_bit(i, &stacks->busy);
		goto err;
	}
	if (!st)
		return BIT_ULL(32) | (u32)(addr + BPF_ARENA_STACK_SLOW);

	/*
	 * bpf_arena_stack_put() finds a slot by its base. No slot may name pages that
	 * another run can get.
	 */
	old = *st;
	st->base = addr + BPF_ARENA_STACK_SLOW;
	st->size = size;
	if (old.size)
		arena_free_pages(arena, old.base, old.size >> PAGE_SHIFT, false);
	return BIT_ULL(32) | st->base;

err:
	bpf_prog_inc_misses_counter(aux->prog);
	bpf_stream_stage(ss, aux->prog, BPF_STDERR, ({
		bpf_stream_printk(ss, "ERROR: No memory for the stack in arena. The program didn't run\n");
	}));
	bpf_may_goto_clear_cnt(aux->prog);
	return 0;
}

/*
 * Called before the main program or a callback exits with a stack that is not
 * the stack of the cpu: BPF_ARENA_STACK_SLOW is set in @base.
 */
void bpf_arena_stack_put(struct bpf_prog_aux *aux, u32 base)
{
	struct arena_stacks *stacks = this_cpu_ptr(aux->arena->stacks);
	u32 size = aux->arena_stack_size;
	int i;

	for (i = 0; i < ARENA_STACK_SLOTS; i++) {
		if (stacks->slot[i].base != base || !stacks->slot[i].size)
			continue;
		clear_bit(i, &stacks->busy);
		return;
	}
	arena_free_pages(aux->arena, base, size >> PAGE_SHIFT, false);
}

/*
 * Reserve an arena virtual address range without populating it. This call stops
 * bpf_arena_alloc_pages from adding pages to this range.
 */
static int arena_reserve_pages(struct bpf_arena *arena, long uaddr, u32 page_cnt)
{
	long page_cnt_max = (arena->user_vm_end - arena->user_vm_start) >> PAGE_SHIFT;
	struct mem_cgroup *new_memcg, *old_memcg;
	unsigned long flags;
	long pgoff;
	int ret;

	if (uaddr & ~PAGE_MASK)
		return 0;

	pgoff = compute_pgoff(arena, uaddr);
	if (pgoff + page_cnt > page_cnt_max)
		return -EINVAL;

	if (raw_res_spin_lock_irqsave(&arena->spinlock, flags))
		return -EBUSY;

	/* Cannot guard already allocated pages. */
	ret = is_range_tree_set(&arena->rt, pgoff, page_cnt);
	if (ret) {
		ret = -EBUSY;
		goto out;
	}

	/* "Allocate" the region to prevent it from being allocated. */
	bpf_map_memcg_enter(&arena->map, &old_memcg, &new_memcg);
	ret = range_tree_clear(&arena->rt, pgoff, page_cnt);
	bpf_map_memcg_exit(old_memcg, new_memcg);
out:
	raw_res_spin_unlock_irqrestore(&arena->spinlock, flags);
	return ret;
}

static void arena_free_worker(struct work_struct *work)
{
	struct bpf_arena *arena = container_of(work, struct bpf_arena, free_work);
	struct mem_cgroup *new_memcg, *old_memcg;
	struct llist_node *pos, *t;
	struct arena_free_span *s;

	bpf_map_memcg_enter(&arena->map, &old_memcg, &new_memcg);

	llist_for_each_safe(pos, t, llist_del_all(&arena->free_spans)) {
		s = llist_entry(pos, struct arena_free_span, node);
		while (arena_free_range(arena, s->uaddr, s->page_cnt))
			cond_resched();
		kfree_nolock(s);
	}

	bpf_map_memcg_exit(old_memcg, new_memcg);
}

static void arena_free_irq(struct irq_work *iw)
{
	struct bpf_arena *arena = container_of(iw, struct bpf_arena, free_irq);

	schedule_work(&arena->free_work);
}

__bpf_kfunc_start_defs();

__bpf_kfunc void *bpf_arena_alloc_pages(void *p__map, void *addr__ign, u32 page_cnt,
					int node_id, u64 flags)
{
	struct bpf_map *map = p__map;
	struct bpf_arena *arena = container_of(map, struct bpf_arena, map);

	if (map->map_type != BPF_MAP_TYPE_ARENA || flags || !page_cnt)
		return NULL;

	return (void *)arena_alloc_pages(arena, (long)addr__ign, page_cnt, node_id, true);
}

void *bpf_arena_alloc_pages_non_sleepable(void *p__map, void *addr__ign, u32 page_cnt,
					  int node_id, u64 flags)
{
	struct bpf_map *map = p__map;
	struct bpf_arena *arena = container_of(map, struct bpf_arena, map);

	if (map->map_type != BPF_MAP_TYPE_ARENA || flags || !page_cnt)
		return NULL;

	return (void *)arena_alloc_pages(arena, (long)addr__ign, page_cnt, node_id, false);
}

void *bpf_arena_alloc_pages_sleepable(void *p__map, void *addr__ign, u32 page_cnt,
				      int node_id, u64 flags)
{
	struct bpf_map *map = p__map;
	struct bpf_arena *arena = container_of(map, struct bpf_arena, map);

	if (map->map_type != BPF_MAP_TYPE_ARENA || flags || !page_cnt)
		return NULL;

	return (void *)arena_alloc_pages(arena, (long)addr__ign, page_cnt, node_id, true);
}

__bpf_kfunc void bpf_arena_free_pages(void *p__map, void *ptr__ign, u32 page_cnt)
{
	struct bpf_map *map = p__map;
	struct bpf_arena *arena = container_of(map, struct bpf_arena, map);

	if (map->map_type != BPF_MAP_TYPE_ARENA || !page_cnt || !ptr__ign)
		return;
	arena_free_pages(arena, (long)ptr__ign, page_cnt, true);
}

void bpf_arena_free_pages_non_sleepable(void *p__map, void *ptr__ign, u32 page_cnt)
{
	struct bpf_map *map = p__map;
	struct bpf_arena *arena = container_of(map, struct bpf_arena, map);

	if (map->map_type != BPF_MAP_TYPE_ARENA || !page_cnt || !ptr__ign)
		return;
	arena_free_pages(arena, (long)ptr__ign, page_cnt, false);
}

__bpf_kfunc int bpf_arena_reserve_pages(void *p__map, void *ptr__ign, u32 page_cnt)
{
	struct bpf_map *map = p__map;
	struct bpf_arena *arena = container_of(map, struct bpf_arena, map);

	if (map->map_type != BPF_MAP_TYPE_ARENA)
		return -EINVAL;

	if (!page_cnt)
		return 0;

	return arena_reserve_pages(arena, (long)ptr__ign, page_cnt);
}
__bpf_kfunc_end_defs();

BTF_KFUNCS_START(arena_kfuncs)
BTF_ID_FLAGS(func, bpf_arena_alloc_pages,
	     KF_ARENA_RET | KF_ARENA_ARG2 | KF_SPINLOCK_SAFE | KF_PERFMON)
BTF_ID_FLAGS(func, bpf_arena_free_pages, KF_ARENA_ARG2 | KF_SPINLOCK_SAFE | KF_PERFMON)
BTF_ID_FLAGS(func, bpf_arena_reserve_pages, KF_ARENA_ARG2 | KF_SPINLOCK_SAFE | KF_PERFMON)
BTF_ID_FLAGS(func, bpf_typed_arena_alloc_pages, KF_RET_NULL | KF_SPINLOCK_SAFE | KF_PERFMON)
BTF_ID_FLAGS(func, bpf_typed_arena_free_pages, KF_SPINLOCK_SAFE | KF_PERFMON)
BTF_KFUNCS_END(arena_kfuncs)

static const struct btf_kfunc_id_set common_kfunc_set = {
	.owner = THIS_MODULE,
	.set   = &arena_kfuncs,
};

static int __init kfunc_init(void)
{
	return register_btf_kfunc_id_set(BPF_PROG_TYPE_UNSPEC, &common_kfunc_set);
}
late_initcall(kfunc_init);

static void __bpf_prog_report_arena_violation(struct bpf_prog *prog, bool write,
					      unsigned long addr, unsigned long fault_ip,
					      bool unwound)
{
	struct bpf_stream_stage ss;
	u64 user_vm_start;

	/* Use main prog for stream access */
	prog = bpf_prog_find_main(prog);

	user_vm_start = bpf_arena_get_user_vm_start(prog->aux->arena);
	addr += clear_lo32(user_vm_start);

	bpf_stream_stage(ss, prog, BPF_STDERR, ({
		bpf_stream_printk(ss, "ERROR: Arena %s access at unmapped address 0x%lx%s\n",
				  write ? "WRITE" : "READ", addr,
				  unwound ? ". The program is unwound" : "");
		bpf_stream_dump_stack(ss);
	}));
}

bool bpf_arena_handle_page_fault(unsigned long addr, bool is_write, unsigned long fault_ip)
{
	static DEFINE_RATELIMIT_STATE(rs, DEFAULT_RATELIMIT_INTERVAL,
				     DEFAULT_RATELIMIT_BURST);
	struct latch_tree_node *node;
	struct bpf_arena *arena;
	struct bpf_prog *prog;
	unsigned long kbase;
	unsigned long page_addr = addr & PAGE_MASK;
	bool handled = false;

	/*
	 * Recovery covers the 4 GiB mappable band plus the upper half-guard.
	 * Lower guard is unreachable from kfuncs; an address there indicates
	 * a different bug class - leave it to the regular kernel oops path.
	 */
	rcu_read_lock();
	prog = bpf_prog_find_from_stack();
	arena = prog ? prog->aux->arena : NULL;
	if (!arena || arena_tree_comp((void *)page_addr, &arena->tnode)) {
		node = latch_tree_find((void *)page_addr, &arena_tree, &arena_tree_ops);
		if (!node) {
			handled = typed_arena_handle_page_fault(prog, addr, is_write, fault_ip);
			goto out;
		}
		arena = container_of(node, struct bpf_arena, tnode);
	}
	kbase = bpf_arena_get_kern_vm_start(arena);

	if (!arena_install_scratch(arena, page_addr))
		goto out;
	flush_vmap_cache(page_addr, PAGE_SIZE);

	if (prog && prog->aux->arena == arena)
		__bpf_prog_report_arena_violation(prog, is_write,
						  page_addr - kbase, fault_ip, false);
	else if (__ratelimit(&rs))
		printk_deferred(KERN_ERR "BPF arena %u: %s fault at offset 0x%lx, IP %pS\n",
				arena->map.id, is_write ? "WRITE" : "READ",
				page_addr - kbase, (void *)fault_ip);
	handled = true;
out:
	rcu_read_unlock();
	return handled;
}

/*
 * JITed code faulted at @fault_ip in an access to arena at @addr. Report the fault and return where
 * the program continues: at prog->aux->fault_pad if @unwinds, else at the landing pad of the
 * unwind_goto after the access. Without either, the access is skipped and the program continues at
 * @end, where the code of the insn ends.
 */
unsigned long bpf_arena_fault(bool write, unsigned long addr, unsigned long fault_ip,
			      unsigned long end, bool unwinds)
{
	unsigned long pad = unwinds ? end : bpf_fault_unwind_target(end);
	struct bpf_prog *prog;

	/*
	 * The RCU read lock is held to safely traverse the latch tree, but we
	 * don't need its protection when accessing the prog, since it will not
	 * disappear while we are handling the fault.
	 */
	rcu_read_lock();
	prog = bpf_prog_ksym_find(fault_ip);
	rcu_read_unlock();
	if (prog && unwinds)
		pad = prog->aux->fault_pad;
	if (prog)
		__bpf_prog_report_arena_violation(prog, write, addr, fault_ip, pad != end);
	return pad;
}
