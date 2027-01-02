// SPDX-License-Identifier: GPL-2.0
#include <kunit/test.h>

/* Included here to exercise the queue repair without exporting its helpers. */
static void rqcna_restore_test(struct kunit *test)
{
	unsigned int secondary, primary, state, stale;

	for (secondary = 1; secondary <= 2; secondary++) {
		for (primary = 0; primary <= 1; primary++) {
			for (state = 0; state < 8; state++) {
				for (stale = 0; stale <= !primary; stale++) {
					struct rqnode saved[RQ_MAX_NODES], *nodes;
					struct mcs_spinlock *head, *a, *b, *next;
					rqspinlock_t lock;
					unsigned long flags;
					u32 bits, tail, want_tail;
					bool repaired, rejected = true;
					int cpu, other, i;

					bits = (state & 1 ? RQ_LOCKED_VAL : 0) |
					       (state & 2 ? RQ_PENDING_VAL : 0) |
					       (RQ_OWNER_BITS && state & 4 ? 128U << RQ_OWNER_OFFSET : 0);
					preempt_disable();
					local_irq_save(flags);
					nodes = this_cpu_ptr(&rqnodes[0]);
					if (nodes[0].mcs.count) {
						local_irq_restore(flags);
						preempt_enable();
						KUNIT_FAIL(test, "queue nodes already in use");
						return;
					}
					memcpy(saved, nodes, sizeof(saved));
					/* An NMI must use the existing no-node fallback. */
					nodes[0].mcs.count = RQ_MAX_NODES;
					cpu = smp_processor_id();
					other = cpumask_any_but(cpu_possible_mask, cpu);
					for (i = 0; i < RQ_MAX_NODES; i++) {
						struct cna_node *cn = (struct cna_node *)&nodes[i];

						cn->mcs.next = NULL;
						cn->mcs.locked = 0;
						cn->encoded_tail = rq_encode_tail(cpu, i);
					}
					head = &nodes[0].mcs;
					a = &nodes[1].mcs;
					b = &nodes[secondary].mcs;
					/*
					 * The primary successor is never dereferenced by repair.
					 * Use a remote address without touching that CPU's nodes.
					 */
					next = primary && other < nr_cpu_ids ?
						per_cpu_ptr(&rqnodes[0].mcs, other) : NULL;
					if (primary && !next) {
						memcpy(nodes, saved, sizeof(saved));
						local_irq_restore(flags);
						preempt_enable();
						continue;
					}
					tail = rq_encode_tail(cpu, 0);
					want_tail = primary ? rq_encode_tail(other, 0) : rq_encode_tail(cpu, secondary);
					head->locked = rq_encode_tail(cpu, secondary);
					head->next = next;
					a->next = b;
					b->next = a;
					atomic_set(&lock.val, (primary ? want_tail : tail) | bits);
					if (stale) {
						u32 old = (tail | bits) ^ RQ_PENDING_VAL;

						rejected = !__cna_splice_head(&lock.val, old, head, NULL, bits) &&
							   b->next == a;
					}
					rqcna_restore_queue(&lock, head, tail);
					repaired = head->locked == 1 && head->next == a &&
						   a->next == (secondary == 2 ? b : next) &&
						   b->next == next &&
						   atomic_read(&lock.val) == (want_tail | bits);
					memcpy(nodes, saved, sizeof(saved));
					local_irq_restore(flags);
					preempt_enable();
					KUNIT_EXPECT_TRUE_MSG(test, repaired && rejected,
						"secondary=%u primary=%u bits=%x stale=%u",
						secondary, primary, bits, stale);
				}
			}
		}
	}
}

static void rqcna_timeout_baton_test(struct kunit *test)
{
	struct mcs_spinlock next, node = { .locked = RES_TIMEOUT_VAL, .next = &next };
	rqspinlock_t lock = {};

	rqcna_restore_queue(&lock, &node, 0);
	KUNIT_EXPECT_EQ(test, node.locked, RES_TIMEOUT_VAL);
	KUNIT_EXPECT_PTR_EQ(test, node.next, &next);
	KUNIT_EXPECT_EQ(test, atomic_read(&lock.val), 0);
}

static void rqcna_pending_timeout_test(struct kunit *test)
{
	rqspinlock_t lock;
	u32 owner = (RQ_OWNER_BITS ? 128U << RQ_OWNER_OFFSET : 0) | RQ_LOCKED_VAL;
	u64 start, elapsed;
	bool restored;
	int ret;

	preempt_disable();
	if (this_cpu_read(rqspinlock_held_locks.cnt)) {
		preempt_enable();
		KUNIT_FAIL(test, "held table already in use");
		return;
	}
	/* A stalled remote owner with no other lock held by this CPU. */
	atomic_set(&lock.val, owner);
	start = ktime_get_mono_fast_ns();
	ret = res_spin_lock(&lock);
	elapsed = ktime_get_mono_fast_ns() - start;
	if (!ret)
		res_spin_unlock(&lock);
	restored = !this_cpu_read(rqspinlock_held_locks.cnt) &&
		   !this_cpu_read(rqspinlock_held_locks.locks[0]);
	preempt_enable();

	KUNIT_EXPECT_EQ(test, ret, -ETIMEDOUT);
	KUNIT_EXPECT_GE(test, elapsed, (u64)RES_DEF_TIMEOUT);
	KUNIT_EXPECT_EQ(test, atomic_read(&lock.val), owner);
	KUNIT_EXPECT_TRUE(test, restored);
}

static void rqcna_owner_word_test(struct kunit *test)
{
	u32 residue = RQ_OWNER_BITS ? 128U << RQ_OWNER_OFFSET : 0;
	u32 owner, tail, acquired, released, pending, cancelled, queued, handed;
	unsigned long flags;
	rqspinlock_t lock;
	int ret, tried;

	preempt_disable();
	local_irq_save(flags);
	owner = rq_locked_val();
	tail = rq_encode_tail(smp_processor_id(), 0);
	/* Reacquire a word released by an owner in another upper-byte group. */
	atomic_set(&lock.val, residue);
	ret = res_spin_lock(&lock);
	acquired = atomic_read(&lock.val);
	if (!ret)
		res_spin_unlock(&lock);
	released = atomic_read(&lock.val);
	atomic_set(&lock.val, residue);
	tried = rq_trylock(&lock);
	/* Cancel our pending claim without discarding the former owner. */
	atomic_set(&lock.val, tail | residue | RQ_PENDING_VAL);
	rq_clear_pending(&lock, tail | residue);
	cancelled = atomic_read(&lock.val);
	/* A speculative pending setter may race with a non-last head. */
	atomic_set(&lock.val, tail | residue | RQ_PENDING_VAL);
	rq_set_locked(&lock, tail | residue);
	queued = atomic_read(&lock.val);
	rq_try_cmpxchg_tail(&lock, tail, 0);
	pending = atomic_read(&lock.val);
	/* A real pending owner replaces the complete low-halfword owner. */
	atomic_set(&lock.val, tail | residue | RQ_PENDING_VAL);
	rq_clear_pending_set_locked(&lock);
	handed = atomic_read(&lock.val);
	local_irq_restore(flags);
	preempt_enable();

	KUNIT_EXPECT_EQ(test, ret, 0);
	KUNIT_EXPECT_EQ(test, acquired, owner);
	KUNIT_EXPECT_EQ(test, released, owner & RQ_OWNER_RESIDUE_MASK);
	KUNIT_EXPECT_EQ(test, tried, 1);
	KUNIT_EXPECT_EQ(test, cancelled, tail | residue);
	KUNIT_EXPECT_EQ(test, queued, tail | owner | RQ_PENDING_VAL);
	KUNIT_EXPECT_EQ(test, pending, owner | RQ_PENDING_VAL);
	KUNIT_EXPECT_EQ(test, handed, tail | owner);
	KUNIT_EXPECT_EQ(test, rq_lock_owner(RQ_LOCKED_VAL), RQ_OWNER_BITS ? 0 : -1);
	if (RQ_OWNER_BITS)
		KUNIT_EXPECT_EQ(test, rq_lock_owner(residue | RQ_LOCKED_VAL), 128);
}

static struct kunit_case rqcna_cases[] = {
	KUNIT_CASE(rqcna_restore_test),
	KUNIT_CASE(rqcna_timeout_baton_test),
	KUNIT_CASE(rqcna_pending_timeout_test),
	KUNIT_CASE(rqcna_owner_word_test),
	{}
};

static struct kunit_suite rqcna_suite = {
	.name = "rqspinlock_cna",
	.test_cases = rqcna_cases,
};
kunit_test_suite(rqcna_suite);
