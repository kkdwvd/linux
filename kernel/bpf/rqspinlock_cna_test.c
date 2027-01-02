// SPDX-License-Identifier: GPL-2.0
#include <kunit/test.h>

/* Included here to exercise the queue repair without exporting its helpers. */
static void rqcna_restore_test(struct kunit *test)
{
	unsigned int secondary, primary, state, stale;

	for (secondary = 1; secondary <= 2; secondary++) {
		for (primary = 0; primary <= 1; primary++) {
			for (state = 0; state < 4; state++) {
				for (stale = 0; stale <= !primary; stale++) {
					struct qnode saved[_Q_MAX_NODES], *nodes;
					struct mcs_spinlock *head, *a, *b, *next;
					struct qspinlock lock;
					unsigned long flags;
					u32 bits, tail, want_tail;
					bool repaired, rejected = true;
					int cpu, i;

					bits = (state & 1 ? _Q_LOCKED_VAL : 0) |
					       (state & 2 ? _Q_PENDING_VAL : 0);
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
					nodes[0].mcs.count = _Q_MAX_NODES;
					cpu = smp_processor_id();
					for (i = 0; i < _Q_MAX_NODES; i++) {
						struct cna_node *cn = (struct cna_node *)&nodes[i];

						cn->mcs.next = NULL;
						cn->mcs.locked = 0;
						cn->encoded_tail = encode_tail(cpu, i);
					}
					head = &nodes[0].mcs;
					a = &nodes[1].mcs;
					b = &nodes[secondary].mcs;
					next = primary ? &nodes[3].mcs : NULL;
					tail = encode_tail(cpu, 0);
					want_tail = encode_tail(cpu, primary ? 3 : secondary);
					head->locked = encode_tail(cpu, secondary);
					head->next = next;
					a->next = b;
					b->next = a;
					atomic_set(&lock.val, (primary ? want_tail : tail) | bits);
					if (stale) {
						u32 old = (tail | bits) ^ _Q_PENDING_VAL;

						rejected = !__cna_splice_head(&lock, old, head, NULL, bits) &&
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
	struct qspinlock lock = __ARCH_SPIN_LOCK_UNLOCKED;

	rqcna_restore_queue(&lock, &node, 0);
	KUNIT_EXPECT_EQ(test, node.locked, RES_TIMEOUT_VAL);
	KUNIT_EXPECT_PTR_EQ(test, node.next, &next);
	KUNIT_EXPECT_EQ(test, atomic_read(&lock.val), 0);
}

static void rqcna_pending_timeout_test(struct kunit *test)
{
	struct qspinlock lock;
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
	atomic_set(&lock.val, _Q_LOCKED_VAL);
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
	KUNIT_EXPECT_EQ(test, atomic_read(&lock.val), _Q_LOCKED_VAL);
	KUNIT_EXPECT_TRUE(test, restored);
}

static struct kunit_case rqcna_cases[] = {
	KUNIT_CASE(rqcna_restore_test),
	KUNIT_CASE(rqcna_timeout_baton_test),
	KUNIT_CASE(rqcna_pending_timeout_test),
	{}
};

static struct kunit_suite rqcna_suite = {
	.name = "rqspinlock_cna",
	.test_cases = rqcna_cases,
};
kunit_test_suite(rqcna_suite);
