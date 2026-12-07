// SPDX-License-Identifier: GPL-2.0-only
/*
 * Landing pads that the verifier generates.
 *
 * The kernel can cancel a BPF program: it ends the program before the program's own code returns. A
 * SITE is an insn at which that can happen:
 *   - a may_goto of the verifier or of the program, when the time of the program is up
 *     (BPF_SITE_GUARD, BPF_SITE_MAY_GOTO)
 *   - the stack check at the start of a recursive function (BPF_SITE_RECURSION)
 *   - an access to arena that faults (BPF_SITE_FAULT)
 *   - a call of bpf_throw() (BPF_SITE_THROW)
 *   - a call whose callee was cancelled (BPF_SITE_CANCEL_CALL)
 * A LANDING PAD is code that the verifier generates for a site. It releases what the frame holds at
 * the site and leaves the frame. Here the loop gets a may_goto, which jumps to the pad when the
 * time is up, and the program ends without reading '*p'. '+' marks what the verifier adds:
 *
 *	bpf_rcu_read_lock();				   call bpf_rcu_read_lock
 *	do {						1: ...
 *		p = bpf_map_lookup_elem(&map, &key);	   call bpf_map_lookup_elem
 *	} while (!p);				   +	   may_goto pad
 *	v = *p;						   if r0 == 0 goto 1b
 *	bpf_rcu_read_unlock();				   ...
 *	return v;					   exit
 *						   + pad:  call bpf_rcu_read_unlock
 *						   +	   r0 = 0; exit
 *
 * The verifier does not verify a landing pad, and no insn stands for it in the main pass:
 *   1. In the main pass, a state that reaches a site is cancelled there. bpf_pad_visit() adds what
 *      its frame holds to the record of the site (struct bpf_pad_plan). unwind_frame() in
 *      verifier.c does to the state what the pad will do, and the state continues in the caller,
 *      whose call is a site in turn.
 *   2. When a pass ends without an error, bpf_pads_settle() decides for each site that the program
 *      keeps whether one pad serves all states that reached it. If none does, that is an error of
 *      the pass, like an insn that the pass could not prove: a later pass that keeps more states
 *      apart may not have it, and if it stays, the program is rejected.
 *   3. After the main pass, bpf_insert_sites() in fixups.c emits the pads after the last insn of
 *      their function, with the insns that bpf_pad_insns() makes from the record.
 * A pad is a fixed list of calls, so it has to be right for every state at its site, also for a
 * state that was pruned or joined on the way and never got there. It is, because a record uses only
 * what the verifier compares before it lets one state stand for another: the numbers of sections,
 * the references, and the registers and stack slots that are live at the site.
 *
 * A pad releases what its own frame holds and nothing of the callers. For RCU and preempt sections
 * the record has a count. Every other resource is one release of the record (struct bpf_pad_ent): a
 * call, and for each argument a LOCATION (struct bpf_pad_place). A location is a register or a
 * stack slot of the program that holds the pointer at the site, plus a constant offset. For a frame
 * that keeps a task in R6 the pad is 'r1 = r6; call bpf_task_release; r0 = 0; exit'. A pointer into
 * a map value is a location for the lock in that value, and R10 is one for an object in the stack
 * of the frame. A slot of a coroutine frame that holds the pointer is a location too: the pad reads
 * it through a register or a stack slot that points to the frame, see find_frame_cands(). Such a
 * frame is one more kind of stack, and the address of a lock can be there as well. The frame can be
 * a few frames away, each in a slot of the one before. A location has to be live at the site,
 * because later passes reuse dead registers and remove dead stores, see find_cands(). The type of a
 * pointer says which function releases it, see ref_release().
 *
 * All states at a site have to share a location for each release, and the pad has to know whether
 * the resource is held. If all states hold it, the pad releases it without a test. If a location is
 * 0 in all states that do not hold it, the pad tests the location first, as a program tests a
 * pointer for NULL before it releases it. For a slot of a coroutine frame a 0 anywhere on the way
 * to the slot will do: the pad tests each step. Otherwise the function gets hidden slots.
 *
 * A HIDDEN SLOT is a stack slot that the verifier adds below the stack of a function, where no
 * access of the program reaches. Stores on the normal path record in the slot what the frame holds,
 * and the pad releases what it finds there. Here only the program knows what 'own' means, and
 * wait() can be cancelled:
 *
 *	t = bpf_task_from_pid(pid);		   +	   *(u64 *)(r10 - 8) = 0
 *	own = !!t;					   call bpf_task_from_pid
 *	if (!t)					   +	   ax = *(u64 *)(r10 - 8)
 *		t = bpf_get_current_task_btf();	   +	   if ax != 0 goto +1
 *	v = wait(t);				   +	   *(u64 *)(r10 - 8) = r0
 *	if (own)					   ...
 *		bpf_task_release(t);			   call wait
 *						   +	   cancel_goto pad
 *							   ...
 *						   +	   ax = *(u64 *)(r10 - 8)
 *						   +	   if ax != r1 goto +1
 *						   +	   *(u64 *)(r10 - 8) = 0
 *							   call bpf_task_release
 *						   + pad:  r1 = *(u64 *)(r10 - 8)
 *						   +	   if r1 == 0 goto +1
 *						   +	   call bpf_task_release
 *						   +	   r0 = 0; exit
 *
 * Each call that acquires has a slot of its own, and a release finds its slot by comparing at run
 * time. The stores follow from what the main pass records at each call (struct bpf_pad_note), see
 * bpf_pad_note_acquire(). They never follow from the states at a site, because the verifier does
 * not compare which insn acquired a reference when it merges two states. Slots go by group (enum
 * bpf_pad_group): RCU sections, preempt sections, locks and irq flags, references. A function gets
 * slots for a group only if one of its sites cannot do without them, see settle_slots(). All its
 * pads then release that group through the slots alone. The store of a reference tests its slot
 * first, see set_insns().
 *
 * The frames of a program are cancelled one at a time. The pad of a function that the program calls
 * ends in cancel_exit. That returns to the cancel_goto after the call, which leads to the pad of
 * the caller. Like unwind_goto, cancel_goto is an exception table entry and no code:
 *
 *       wait:                                   main:
 *         1: ...                                        call bpf_rcu_read_lock
 *    +       may_goto pad ------.                       call wait
 *            if r0 == 0 goto 1b |          .---> +      cancel_goto pad -----------.
 *            ...                |          |            ...                        |
 *            exit               |          |            exit                       |
 *    + pad:  r0 = 0; r2 = 0 <---'          |     + pad: call bpf_rcu_read_unlock <-'
 *    +       cancel_exit ------------------'     +      r0 = 0; exit
 *
 * A helper that calls a callback is a C frame between the callback and its caller. It passes a
 * cancellation on from its unwind label to the cancel_goto after its own call, see bpf_call_cb().
 * The frame that the kernel called leaves with exit, and the program returns the value of the
 * cancellation: bpf_cancelled_retval(), which goes by the program type, or the argument of
 * bpf_throw(). In a program with bpf_throw() the pad after a call passes on the R0 that it is
 * entered with, and keeps it over its calls in a hidden word, the value word.
 * The exception callback is not called a second time. The program returns what the callback throws
 * itself, and bpf_cancelled_retval() when the callback is cancelled in any other way, see
 * bpf_site_has_value().
 *
 * A program has its own insns for unwinding, in C++ or Rust: unwind_exit returns to the unwind_goto
 * after the call, where the program has a landing pad of its own. cancel_exit never returns to an
 * unwind_goto, so no landing pad of the program can catch a cancellation and continue running.
 * Where a callee leaves with unwind_exit and the call has no unwind_goto (BPF_SITE_CALL), the
 * verifier adds one, with a pad that leaves with unwind_exit in turn.
 *
 * A frame can be in fewer sections than it was called in. Its pad enters the sections that the
 * frame left, so that the caller is in the sections of its call wherever the callee is cancelled.
 * Here grow() is called with preemption disabled, and its load from arena can fault. The fault
 * handler finds the pad through the unwind_goto after the load:
 *
 *	static void *grow(struct pool *pool)		grow:
 *	{						   call bpf_preempt_enable
 *		unlock(pool);				   ...
 *		p = bpf_arena_alloc_pages(...);		   r1 = *(u64 *)(r0 + 0)
 *		v = *p;				   +	   unwind_goto pad
 *		lock(pool);				   call bpf_preempt_disable
 *		return p;				   exit
 *	}					   + pad:  call bpf_preempt_disable
 *						   +	   r0 = 0; r2 = 0; cancel_exit
 *
 * A subprog can acquire or release for its caller, as lock() and unlock() functions do. Where the
 * caller has hidden slots, the call stands for what the subprog does, like the call of a kfunc. The
 * stores are in the caller, after the call, see bpf_pad_note_return().
 *
 * A call can also HAND a reference OVER: the callee owns it from its entry, as long as the call
 * lasts, and the pads of the callee release it. This serves a caller that passes a pointer to a
 * subprog which releases it, and keeps no copy. Take 'consume(t)', where consume() waits in a loop
 * and then calls bpf_task_release(t): the pad of the loop in consume() releases t, and the pad
 * after the call of consume() releases nothing. A hand-over is tried only after a pass had no
 * landing pad for the call, see bpf_pad_handed_ref() and do_check_all() in verifier.c.
 */
#include <linux/bpf.h>
#include <linux/bpf_computation_graph.h>
#include <linux/bpf_verifier.h>
#include <linux/btf_ids.h>
#include <linux/filter.h>

#define verbose(env, fmt, args...) bpf_verifier_log_write(env, fmt, ##args)

/* The kfuncs that release a resource, indexed by enum bpf_pad_class */
BTF_ID_LIST(pad_kfuncs)
BTF_ID(func, bpf_rcu_read_unlock)
BTF_ID(func, bpf_preempt_enable)
BTF_ID(func, bpf_local_bh_enable)
BTF_ID(func, bpf_local_irq_restore)
BTF_ID(func, bpf_res_spin_unlock)
BTF_ID(func, bpf_res_spin_unlock_irqrestore)

/* The kfuncs that enter a section, indexed by enum bpf_pad_class */
BTF_ID_LIST(pad_enter_kfuncs)
BTF_ID(func, bpf_rcu_read_lock)
BTF_ID(func, bpf_preempt_disable)
BTF_ID(func, bpf_local_bh_disable)

BTF_ID_LIST(pad_obj_drop)
BTF_ID(func, bpf_obj_drop)
BTF_ID(func, bpf_percpu_obj_drop)

/* Releases the dynptr of bpf_dynptr_from_file() */
BTF_ID_LIST_SINGLE(pad_file_discard, func, bpf_dynptr_file_discard)

/* Frees a coroutine frame, see kernel/bpf/coro.c */
BTF_ID_LIST_SINGLE(pad_coro_frame_free, func, bpf_coro_frame_free)

static struct bpf_insn helper_call(enum bpf_func_id func_id)
{
	return BPF_RAW_INSN(BPF_JMP | BPF_CALL, 0, 0, 0, func_id);
}

/* The call that releases a section, a lock or irq flags of @class */
static struct bpf_insn release_call(enum bpf_pad_class class)
{
	if (class == BPF_PAD_SPIN_LOCK)
		return helper_call(BPF_FUNC_spin_unlock);
	return BPF_CALL_KFUNC(0, pad_kfuncs[class]);
}

static struct bpf_insn enter_call(enum bpf_pad_class class)
{
	return BPF_CALL_KFUNC(0, pad_enter_kfuncs[class]);
}

static bool is_obj_drop(const struct bpf_insn *insn)
{
	return bpf_pseudo_kfunc_call(insn) && !insn->off &&
	       (insn->imm == pad_obj_drop[0] || insn->imm == pad_obj_drop[1]);
}

/* Does the helper that @insn calls take flags as its second argument? */
static bool takes_flags(const struct bpf_insn *insn)
{
	if (!bpf_helper_call(insn))
		return false;
	switch (insn->imm) {
	case BPF_FUNC_ringbuf_discard:
	case BPF_FUNC_ringbuf_discard_dynptr:
		return true;
	}
	return false;
}

/*
 * Returns the BTF id of bpf_iter_<type>_destroy() for the iterator whose first slot is @iter, or a
 * negative errno. For a type of a module, *@off gets the index of its BTF in fd_array. It is taken
 * from @insn, which has to be a call of a kfunc of the same BTF.
 */
static s32 iter_destroy_kfunc(struct bpf_verifier_env *env, const struct bpf_reg_state *iter,
			      const struct bpf_insn *insn, s16 *off)
{
	const struct btf *btf = iter->iter.btf;
	const struct btf_type *t = btf_type_by_id(btf, iter->iter.btf_id);
	struct bpf_call_arg_meta meta;
	char name[128];

	*off = 0;
	if (btf_is_module(btf)) {
		if (!bpf_pseudo_kfunc_call(insn) || !insn->imm ||
		    bpf_fetch_kfunc_arg_meta(env, insn->imm, insn->off, &meta) || meta.btf != btf)
			return -ENOENT;
		*off = insn->off;
	}
	snprintf(name, sizeof(name), "%s_destroy", btf_name_by_offset(btf, t->name_off));
	return btf_find_by_name_kind(btf, name, BTF_KIND_FUNC);
}

/* Does bpf_sk_release() take @reg: a socket, or what a helper has cast a socket to? */
static bool reg_is_sock(const struct bpf_reg_state *reg)
{
	if (type_is_sk_pointer(base_type(reg->type)))
		return true;
#ifdef CONFIG_NET
	if (base_type(reg->type) == PTR_TO_BTF_ID && btf_is_vmlinux(reg->btf))
		for (int i = 0; i < MAX_BTF_SOCK_TYPE; i++)
			if (reg->btf_id == btf_sock_ids[i])
				return true;
#endif
	return false;
}

/*
 * Set *@release to the call that releases the pointer in @reg, by its type alone: an object of the
 * program is freed, and so is a coroutine frame, and for a kernel object btf_find_release_kfunc()
 * finds the kfunc, in the BTF of a module before that of vmlinux. @off is the index in fd_array of
 * the BTF of the module whose kfunc returned the pointer, or 0. Returns 0, or a negative errno if
 * nothing releases the pointer.
 */
static int type_release(struct bpf_verifier_env *env, const struct bpf_reg_state *reg, s16 off,
			struct bpf_insn *release)
{
	const struct btf *btf = reg->btf;
	struct bpf_prog view;
	s32 id = -ENOENT;

	/*
	 * A coroutine frame of bpf_coro_frame_alloc() is no object of a BTF type: one kfunc of
	 * vmlinux frees any frame, in any context
	 */
	if (base_type(reg->type) == PTR_TO_CORO_FRAME) {
		*release = BPF_CALL_KFUNC(0, pad_coro_frame_free[0]);
		return 0;
	}
	if (base_type(reg->type) != PTR_TO_BTF_ID)
		return -ENOENT;
	if (!btf_is_kernel(btf)) {
		*release = BPF_CALL_KFUNC(0, pad_obj_drop[!!(reg->type & MEM_PERCPU)]);
		return 0;
	}
	if (btf_is_module(btf)) {
		id = btf_find_release_kfunc(btf, reg->btf_id, bpf_state_prog(env, &view));
		/* the module has the kfunc, and nothing says where its BTF is in fd_array */
		if (id >= 0 && !off)
			return -ENOENT;
		if (id < 0) {
			btf = btf_base_btf(btf);
			off = 0;
		}
	}
	/* what a program of the type that the state is verified as calls, see bpf_state_prog() */
	if (id < 0)
		id = btf_find_release_kfunc(btf, reg->btf_id, bpf_state_prog(env, &view));
	*release = BPF_CALL_KFUNC(off, id);
	return min(id, 0);
}

/*
 * Set *@release to the kfunc that gives back @ref of @st, if @ref is an invocation or a
 * continuation of a computation graph. See "Computation graphs" in verifier.c.
 *
 * An end kfunc that is valid at the node of the invocation ends it. A drop kfunc of the queue
 * drops a continuation. The kfunc must not need more context than the code of @st started in.
 * A region with bottom halves off that the code is in does not count, see
 * bpf_state_compute_ctx() in verifier.c: the pad leaves the regions of its frame before it
 * releases a pointer, see enum pad_turn. So nothing ends an invocation that holds a resource
 * which needs bottom halves off in code that has them off by a region only: an end hands
 * over what the invocation holds and needs the context of each resource. A site where the
 * kernel may cancel such code is a conflict, BPF_CONFLICT_NO_RELEASE.
 *
 * The choice depends on the role of @ref in the graph and on the context of the first frame.
 * The verifier compares both before it merges two states, see same_refs() and the join_key.
 *
 * A destroy function that is verified at two nodes reaches each of its sites once for each
 * node, see compute_destroy_at() in verifier.c. One pad serves both. So the two nodes have to
 * give the same kfunc here, or no pad can be generated for the site, see settle_ent().
 *
 * Returns 0, or 1 if the type of the pointer decides as for any other reference, or a negative
 * errno if nothing releases @ref.
 */
static int compute_release(struct bpf_verifier_env *env, const struct bpf_verifier_state *st,
			   const struct bpf_reference_state *ref, struct bpf_insn *release)
{
	u32 ctx = st->frame[0] ? st->frame[0]->compute_ctx : 0;
	const struct btf *btf;
	int off;
	s32 id;

	if (ref->type != REF_TYPE_PTR)
		return 1;
	switch (ref->compute.kind) {
	case BPF_COMPUTE_REF_INVOCATION:
		id = bpf_compute_end_kfunc(ref->compute.path, ref->compute.node, ctx, &btf);
		break;
	case BPF_COMPUTE_REF_HANDLE:
		id = bpf_compute_drop_kfunc(ref->compute.path, ref->compute.queue, ctx, &btf);
		break;
	default:
		return 1;
	}
	if (id < 0)
		return id;
	/* A kfunc of a module is called through the BTF of the module in fd_array. */
	off = bpf_kfunc_btf_offset(env, btf);
	if (off < 0)
		return off;
	*release = BPF_CALL_KFUNC(off, id);
	return 0;
}

/*
 * Set *@release to the call that releases the reference @ref, whose pointer is in @reg. For an
 * object in the stack @reg is its first slot, and @iter says that it is an iterator. Returns 0, or
 * a negative errno if nothing releases it.
 *
 * The choice depends only on what the verifier compares before it merges two states: the type in
 * @reg, the kind of the object, and whether @ref is a __ref argument of struct_ops. The insn that
 * acquired @ref is not compared. It only says which helper made a socket or a record of a ring
 * buffer, which is believed only if @reg has the type that the helper returns, and where the BTF of
 * a module is in fd_array. get_release() looks a kfunc up there like any call of the program.
 */
static int ref_release(struct bpf_verifier_env *env, const struct bpf_reference_state *ref,
		       const struct bpf_reg_state *reg, bool iter, struct bpf_insn *release)
{
	const struct bpf_insn *insn = &env->prog->insnsi[ref->insn_idx];
	s16 off;
	s32 id;

	if (iter) {
		id = iter_destroy_kfunc(env, reg, insn, &off);
		*release = BPF_CALL_KFUNC(off, id);
		return min(id, 0);
	}
	if (reg->type == CONST_PTR_TO_DYNPTR) {
		if (reg->dynptr.type == BPF_DYNPTR_TYPE_FILE)
			*release = BPF_CALL_KFUNC(0, pad_file_discard[0]);
		else if (reg->dynptr.type == BPF_DYNPTR_TYPE_RINGBUF)
			*release = helper_call(BPF_FUNC_ringbuf_discard_dynptr);
		else
			return -ENOENT;
		return 0;
	}
	/* no insn acquired a __ref argument of struct_ops */
	if (ref->ctx_arg)
		return type_release(env, reg, 0, release);
	if (bpf_pseudo_kfunc_call(insn))
		return type_release(env, reg, insn->off, release);
	if (!bpf_helper_call(insn))
		return type_release(env, reg, 0, release);
	switch (insn->imm) {
	case BPF_FUNC_sk_lookup_tcp:
	case BPF_FUNC_sk_lookup_udp:
	case BPF_FUNC_skc_lookup_tcp:
	case BPF_FUNC_map_lookup_elem:
		if (!reg_is_sock(reg))
			break;
		*release = helper_call(BPF_FUNC_sk_release);
		return 0;
	case BPF_FUNC_ringbuf_reserve:
		if (base_type(reg->type) != PTR_TO_MEM || !(reg->type & MEM_RINGBUF))
			break;
		*release = helper_call(BPF_FUNC_ringbuf_discard);
		return 0;
	case BPF_FUNC_kptr_xchg:
		return type_release(env, reg, 0, release);
	}
	return -ENOENT;
}

/*
 * Check that the program may call what @insn calls, and add the kfunc descriptor that the passes
 * after the emission look up. No state is at hand when this asks, and what a program may call
 * depends on the type that the state which held the resource was verified as: @type, see
 * bpf_state_prog(). 0 is the type of the program. Returns 0, BPF_CONFLICT_NO_RELEASE or -ENOMEM.
 */
static int get_release(struct bpf_verifier_env *env, const struct bpf_insn *insn, int type)
{
	const struct bpf_func_proto *fn;
	u32 log_level = env->log.level;
	struct bpf_call_arg_meta meta;
	int err;

	env->pad_prog_type = type;
	if (bpf_helper_call(insn)) {
		err = bpf_get_helper_proto(env, insn->imm, &fn) ? BPF_CONFLICT_NO_RELEASE : 0;
		env->pad_prog_type = 0;
		return err;
	}
	env->log.level = 0;
	err = bpf_add_kfunc_call(env, insn->imm, insn->off);
	err = err ?: bpf_fetch_kfunc_arg_meta(env, insn->imm, insn->off, &meta);
	/* the pad calls it as code of @type */
	err = err ?: bpf_kfunc_desc_as_state(env, insn->imm, insn->off);
	env->log.level = log_level;
	env->pad_prog_type = 0;
	if (err == -ENOMEM)
		return err;
	return err ? BPF_CONFLICT_NO_RELEASE : 0;
}

static bool call_sleeps(struct bpf_verifier_env *env, const struct bpf_insn *insn)
{
	const struct bpf_func_proto *fn;
	struct bpf_call_arg_meta meta;

	if (bpf_helper_call(insn))
		return !bpf_get_helper_proto(env, insn->imm, &fn) && fn->might_sleep;
	return !bpf_fetch_kfunc_arg_meta(env, insn->imm, insn->off, &meta) &&
	       bpf_is_kfunc_sleepable(&meta);
}

struct bpf_pad_plan *bpf_pad_plan(const struct bpf_insn_aux_data *aux, enum bpf_site_kind kind)
{
	struct bpf_pad_plan *plan;

	for (plan = aux->pad_plans; plan; plan = plan->next)
		if (plan->kind == kind)
			return plan;
	return NULL;
}

/* Charge the memory of @plan to env->mem. Call it again when @plan has grown. */
static void charge_plan(struct bpf_verifier_env *env, struct bpf_pad_plan *plan)
{
	u32 bytes = sizeof(*plan);

	if (plan->ents)
		bytes += BPF_PAD_MAX_ENTS * sizeof(*plan->ents);
	if (plan->frames)
		bytes += BPF_PAD_MAX_FRAMES * sizeof(*plan->frames);
	if (plan->nr_callees)
		bytes += roundup_pow_of_two(plan->nr_callees) * sizeof(*plan->callee);
	env->mem += bytes - (s64)plan->bytes;
	plan->bytes = bytes;
}

/* Add @callee, which came back to the call at @call_idx, to the sorted list of @plan */
static int plan_add_callee(struct bpf_verifier_env *env, struct bpf_pad_plan *plan, int call_idx,
			   u32 callee)
{
	u32 n = plan->nr_callees, mid, lo = 0, hi = n, *list;

	while (lo < hi) {
		mid = (lo + hi) / 2;
		if (plan->callee[mid] < callee)
			lo = mid + 1;
		else
			hi = mid;
	}
	if (lo < n && plan->callee[lo] == callee)
		return 0;
	/* the list has room for the next power of two */
	if (!(n & (n - 1))) {
		list = krealloc_array(plan->callee, n ? 2 * n : 1, sizeof(*list), BPF_VERIFIER_GFP);
		if (!list)
			return -ENOMEM;
		plan->callee = list;
	}
	/* callx can have many callees, and each new one moves those above it */
	bpf_add_cost(env, (n - lo) * sizeof(*list) / 64, BPF_COST_SCAN);
	memmove(&plan->callee[lo + 1], &plan->callee[lo], (n - lo) * sizeof(*list));
	plan->callee[lo] = callee;
	plan->nr_callees++;
	/* what bpf_pad_skip_faults() found below the function of the call is no longer all */
	if (bpf_find_containing_subprog(env, call_idx)->skip_gen)
		env->pad_skip_gen++;
	charge_plan(env, plan);
	return 0;
}

/* Returns the record of the site, which is allocated empty if there is none, or NULL */
struct bpf_pad_plan *bpf_pad_plan_get(struct bpf_verifier_env *env, int insn_idx,
				      enum bpf_site_kind kind)
{
	struct bpf_insn_aux_data *aux = &env->insn_aux_data[insn_idx];
	struct bpf_pad_plan *plan = bpf_pad_plan(aux, kind);

	if (plan)
		return plan;
	plan = kzalloc_obj(*plan, BPF_VERIFIER_GFP);
	if (!plan)
		return NULL;
	plan->kind = kind;
	plan->nulls.regs = U16_MAX;
	bitmap_fill(plan->nulls.slots, MAX_BPF_STACK_SLOTS);
	plan->next = aux->pad_plans;
	aux->pad_plans = plan;
	charge_plan(env, plan);
	return plan;
}

/* Record that @callee came back to the call at @call_idx, a site of @kind, without returning */
int bpf_pad_note_callee(struct bpf_verifier_env *env, int call_idx, int callee,
			enum bpf_site_kind kind)
{
	struct bpf_pad_plan *plan = bpf_pad_plan_get(env, call_idx, kind);

	if (!plan)
		return -ENOMEM;
	return plan_add_callee(env, plan, call_idx, callee);
}

/*
 * What the call at @call_idx called is no function of the program: the continuation of a parked
 * coroutine frame, which the program called through the pointer in the frame, see
 * check_coro_callx() in verifier.c. The kernel may cancel it wherever it cancels a function, and
 * it comes back to the call with cancel_exit: a site of @kind, BPF_SITE_CANCEL_CALL, with no callee
 * to ask where it was cancelled, and none that has to be.
 */
int bpf_pad_note_external(struct bpf_verifier_env *env, int call_idx, enum bpf_site_kind kind)
{
	struct bpf_pad_plan *plan = bpf_pad_plan_get(env, call_idx, kind);

	if (!plan)
		return -ENOMEM;
	plan->external = true;
	return 0;
}

/* Free a list of records. Returns the bytes that they had charged to env->mem. */
static size_t free_plans(struct bpf_pad_plan *plan)
{
	struct bpf_pad_plan *next;
	size_t bytes = 0;

	for (; plan; plan = next) {
		next = plan->next;
		bytes += plan->bytes;
		kfree(plan->ents);
		kfree(plan->frames);
		kfree(plan->callee);
		kfree(plan);
	}
	return bytes;
}

/* Free the records of an insn. Returns the bytes that they had charged to env->mem. */
size_t bpf_pad_plans_free(struct bpf_insn_aux_data *aux)
{
	size_t bytes = free_plans(aux->pad_plans);

	aux->pad_plans = NULL;
	return bytes;
}

/* Free the notes of an insn. Returns the bytes that they had charged to env->mem. */
size_t bpf_pad_note_free(struct bpf_pad_note *note)
{
	struct bpf_pad_note *next;
	size_t bytes = 0;

	for (; note; note = next) {
		next = note->next;
		bytes += sizeof(*note);
		kfree(note);
	}
	return bytes;
}

/* A pass or a path-sensitive run begins */
void bpf_pads_new_round(struct bpf_verifier_env *env)
{
	struct bpf_insn_aux_data *aux = env->insn_aux_data;
	int i;

	env->pads_late = false;
	env->pad_skip_gen++;
	for (i = 0; i < env->prog->len; i++, aux++) {
		env->mem -= bpf_pad_plans_free(aux);
		env->mem -= bpf_pad_note_free(aux->pad_note);
		aux->pad_note = NULL;
	}
}

/*
 * The records and the notes are results of a pass, so they move with the snapshot of the pass, see
 * copy_snapshot(): to @moved, which has an element per insn, if @save, and back otherwise. What was
 * at the destination is freed.
 */
void bpf_pads_move(struct bpf_verifier_env *env, struct bpf_pads_moved *moved, bool save)
{
	struct bpf_insn_aux_data *aux = env->insn_aux_data;
	int i;

	env->pad_skip_gen++;
	for (i = 0; i < env->prog->len; i++, aux++, moved++) {
		if (save) {
			env->mem -= free_plans(moved->plans);
			env->mem -= bpf_pad_note_free(moved->note);
			moved->plans = aux->pad_plans;
			moved->note = aux->pad_note;
			aux->pad_plans = NULL;
			aux->pad_note = NULL;
		} else {
			env->mem -= free_plans(aux->pad_plans);
			env->mem -= bpf_pad_note_free(aux->pad_note);
			aux->pad_plans = moved->plans;
			aux->pad_note = moved->note;
			moved->plans = NULL;
			moved->note = NULL;
		}
	}
}

/* Free what a snapshot keeps in @moved for @cnt insns. Returns the bytes charged to env->mem. */
size_t bpf_pads_free_moved(struct bpf_pads_moved *moved, u32 cnt)
{
	size_t bytes = 0;
	u32 i;

	for (i = 0; i < cnt; i++) {
		bytes += free_plans(moved[i].plans);
		bytes += bpf_pad_note_free(moved[i].note);
	}
	return bytes;
}

/* How many sections of @class the state was in when @frame was called */
static int call_sections(const struct bpf_func_state *frame, enum bpf_pad_class class)
{
	if (class == BPF_PAD_RCU)
		return frame->call_rcu_locks;
	if (class == BPF_PAD_BH)
		return frame->call_bh_locks;
	return frame->call_preempt_locks;
}

/* How many sections of @class @st is in */
static int active_sections(const struct bpf_verifier_state *st, enum bpf_pad_class class)
{
	if (class == BPF_PAD_RCU)
		return st->active_rcu_locks;
	if (class == BPF_PAD_BH)
		return st->active_bh_locks;
	return st->active_preempt_locks;
}

/*
 * Returns how many sections of @class the current frame of @st is in beyond those of its call. The
 * number is negative if the frame has left sections of its callers.
 */
static int frame_sections(const struct bpf_verifier_state *st, enum bpf_pad_class class)
{
	return active_sections(st, class) - call_sections(st->frame[st->curframe], class);
}

/*
 * Returns how many sections of @class of its callers the current frame of @st is still in. Its pad
 * is in that many when it releases pointers.
 */
static int caller_sections(const struct bpf_verifier_state *st, enum bpf_pad_class class)
{
	return min(active_sections(st, class), call_sections(st->frame[st->curframe], class));
}

/*
 * Can the pad of the current frame of @st call a function that may sleep, when it releases
 * pointers? It has released the locks of the frame and left its sections by then. So the program
 * has to be sleepable, and the callers must hold no lock or irq flags and be in no section. With
 * @leaves the pad leaves the sections of the callers too, see bpf_pad_visit(). It may do that only
 * if the frame has left each of them since its call: entry_rcu_locks, entry_preempt_locks and
 * entry_bh_locks are 0.
 *
 * It cannot sleep either if the code of the state started in a context that a computation graph
 * calls atomic, see BPF_COMPUTE_CTX_ATOMIC.
 *
 * The same holds while the program has a continuation that it took out of a queue, or an
 * invocation with a resource that must not wait. Code does not sleep with one, see
 * check_compute_sleep() in verifier.c, and the pad may give it back after it has released another
 * pointer.
 */
static bool pad_can_sleep(const struct bpf_verifier_env *env, const struct bpf_verifier_state *st,
			  bool leaves)
{
	const struct bpf_func_state *frame = st->frame[st->curframe];
	int i;

	if (!st->in_sleepable || frame->entry_rcu_locks || frame->entry_preempt_locks ||
	    frame->entry_bh_locks)
		return false;
	if (st->frame[0]->compute_ctx & BPF_COMPUTE_CTX_ATOMIC)
		return false;
	if (bpf_state_no_sleep(env, st))
		return false;
	for (i = 0; i <= st->curframe; i++)
		if (st->frame[i]->in_rcu_callback_fn)
			return false;
	for (i = 0; i < frame->entry_refs; i++)
		if (st->refs[i].type != REF_TYPE_PTR)
			return false;
	return leaves || (!caller_sections(st, BPF_PAD_RCU) && !caller_sections(st, BPF_PAD_PREEMPT) &&
			  !caller_sections(st, BPF_PAD_BH));
}

/*
 * A coroutine frame in memory of its host, see REF_TYPE_HOSTED: no call releases it. So it is no
 * release of a pad, has no hidden slot, and is of no class. Its slots are locations like those of
 * any frame, for as long as the host is there, see frame_ent().
 */
static bool ref_is_hosted(const struct bpf_reference_state *ref)
{
	return ref->type == REF_TYPE_HOSTED;
}

static int ref_class(const struct bpf_reference_state *ref)
{
	switch (ref->type) {
	case REF_TYPE_PTR:
		return BPF_PAD_REF;
	case REF_TYPE_IRQ:
		return BPF_PAD_IRQ;
	case REF_TYPE_LOCK:
		return BPF_PAD_SPIN_LOCK;
	case REF_TYPE_RES_LOCK:
		return BPF_PAD_RES_LOCK;
	case REF_TYPE_RES_LOCK_IRQ:
		return BPF_PAD_RES_LOCK_IRQ;
	default:
		return -ENOENT;
	}
}

/* Returns the offset of the lock of @class in the type that @rec describes, or -ENOENT */
static int lock_off(const struct btf_record *rec, enum bpf_pad_class class)
{
	if (class == BPF_PAD_SPIN_LOCK)
		return btf_record_has_field(rec, BPF_SPIN_LOCK) ? rec->spin_lock_off : -ENOENT;
	return btf_record_has_field(rec, BPF_RES_SPIN_LOCK) ? rec->res_spin_lock_off : -ENOENT;
}

/*
 * Add (@loc, @at) to @cand if @reg, which is there, points at a constant offset into the map value
 * or the object that the lock @ref is in, as process_spin_lock() asks of an unlock.
 */
static void add_lock_cand(struct bpf_pad_place *cand, int *nr, const struct bpf_reg_state *reg,
			  const struct bpf_reference_state *ref, enum bpf_place_loc loc, int at)
{
	const struct btf_struct_meta *meta;
	const struct btf_record *rec;
	s64 delta;
	int off;

	if (*nr == BPF_PAD_MAX_CANDS || reg->id != ref->id || !tnum_is_const(reg->var_off))
		return;
	if (reg->type == PTR_TO_MAP_VALUE && reg->map_ptr == ref->ptr) {
		rec = reg->map_ptr->record;
	} else if (reg->type == (PTR_TO_BTF_ID | MEM_ALLOC) && reg->btf == ref->ptr) {
		meta = btf_find_struct_meta(reg->btf, reg->btf_id);
		rec = meta ? meta->record : NULL;
	} else {
		return;
	}
	off = lock_off(rec, ref_class(ref));
	delta = (s64)reg->var_off.value - off;
	if (off < 0 || delta < -S32_MAX || delta > S32_MAX)
		return;
	cand[(*nr)++] = (struct bpf_pad_place){ .loc = loc, .at = at, .delta = delta };
}

/*
 * Add (@loc, @at) to @cand if @reg, which is there, is the pointer of @ref plus a constant: a copy,
 * a pointer to a node in the object, a socket that a helper has cast. The result of
 * bpf_skc_to_mptcp_sock() does not count: it has the id of the socket and is another socket.
 */
static void add_ref_cand(struct bpf_pad_place *cand, int *nr, const struct bpf_reg_state *reg,
			 const struct bpf_reference_state *ref, enum bpf_place_loc loc, int at)
{
	s64 delta = reg->var_off.value;

	if (*nr == BPF_PAD_MAX_CANDS || reg->id != ref->id || reg->type == SCALAR_VALUE ||
	    reg->type == NOT_INIT || !tnum_is_const(reg->var_off) ||
	    delta < -S32_MAX || delta > S32_MAX)
		return;
#ifdef CONFIG_NET
	if (base_type(reg->type) == PTR_TO_BTF_ID && btf_is_vmlinux(reg->btf) &&
	    reg->btf_id == btf_sock_ids[BTF_SOCK_TYPE_MPTCP])
		return;
#endif
	cand[(*nr)++] = (struct bpf_pad_place){ .loc = loc, .at = at, .delta = delta,
						.maybe_null = type_may_be_null(reg->type) };
}

/* Add (@loc, @at) to @cand if @reg points to the stack of the frame of @obj at a constant offset */
static void add_obj_cand(struct bpf_pad_place *cand, int *nr, const struct bpf_reg_state *reg,
			 const struct bpf_reg_state *obj, enum bpf_place_loc loc, int at)
{
	s64 delta = reg->var_off.value - obj->var_off.value;

	if (*nr == BPF_PAD_MAX_CANDS || reg->type != PTR_TO_STACK || reg->frameno != obj->frameno ||
	    !tnum_is_const(reg->var_off) || delta < -S32_MAX || delta > S32_MAX)
		return;
	cand[(*nr)++] = (struct bpf_pad_place){ .loc = loc, .at = at, .delta = delta };
}

static void add_cand(struct bpf_pad_place *cand, int *nr, const struct bpf_reg_state *reg,
		     const struct bpf_reference_state *ref, const struct bpf_reg_state *obj,
		     enum bpf_place_loc loc, int at)
{
	if (obj)
		add_obj_cand(cand, nr, reg, obj, loc, at);
	else if (ref->type == REF_TYPE_PTR)
		add_ref_cand(cand, nr, reg, ref, loc, at);
	else
		add_lock_cand(cand, nr, reg, ref, loc, at);
}

/*
 * Find the locations in the current frame of @st that hold the pointer of @ref at @insn_idx: R6-R9
 * and stack slots, then R0-R5, which a call clobbers. @obj is the address of @ref if that is an
 * object in the stack of a caller. Returns the number of candidates in @cand.
 *
 * A register or a stack slot that is not live at @insn_idx is no location: later passes reuse such
 * a register and remove the store to such a slot. Nor is a register of which only the lower half is
 * live: the pad reads 64 bits, and 'w6 = 0' is zero extended only if the program reads the upper
 * half, see zext_dst. Nor is the slot of a bpf_fastcall spill, which is removed unless the main
 * pass sees another access to it.
 */
static int find_cands(struct bpf_verifier_env *env, const struct bpf_verifier_state *st,
		      int insn_idx, const struct bpf_reference_state *ref,
		      const struct bpf_reg_state *obj, struct bpf_pad_place *cand)
{
	const struct bpf_insn_aux_data *aux = &env->insn_aux_data[insn_idx];
	const struct bpf_func_state *frame = st->frame[st->curframe];
	int fastcall_off = env->subprog_info[frame->subprogno].fastcall_stack_off;
	const struct bpf_stack_state *slot;
	int i, off, nr = 0;

	for (i = BPF_REG_6; i < BPF_REG_FP; i++)
		if (aux->live_hi32_before & BIT(i))
			add_cand(cand, &nr, &frame->regs[i], ref, obj, BPF_PLACE_REG, i);
	for (i = 0; i < bpf_stack_nr_slots(frame); i++) {
		slot = bpf_stack_slot(frame, i);
		off = -(i + 1) * BPF_REG_SIZE;
		if (test_bit(i, aux->live_stack_before) && bpf_spill_size(slot) == BPF_REG_SIZE &&
		    off >= fastcall_off)
			add_cand(cand, &nr, &slot->spilled_ptr, ref, obj, BPF_PLACE_SPILL, off);
	}
	for (i = BPF_REG_0; i < BPF_REG_6; i++)
		if (aux->live_hi32_before & BIT(i))
			add_cand(cand, &nr, &frame->regs[i], ref, obj, BPF_PLACE_REG, i);
	return nr;
}

/* The candidates for the address of the lock @ref: a constant address, then find_cands() */
static int find_lock_cands(struct bpf_verifier_env *env, const struct bpf_verifier_state *st,
			   int insn_idx, const struct bpf_reference_state *ref,
			   struct bpf_pad_place *cand)
{
	struct bpf_pad_place kept[BPF_PAD_MAX_CANDS];
	const struct bpf_map *map;
	int i, off, nr = 0, nr_kept;
	u64 addr;

	/* a lock in a global variable has no id: the only value of an array, a constant address */
	for (i = 0; !ref->id && i < env->used_map_cnt; i++) {
		map = env->used_maps[i];
		off = lock_off(map->record, ref_class(ref));
		if (map != ref->ptr || map->map_type != BPF_MAP_TYPE_ARRAY || off < 0 ||
		    map->ops->map_direct_value_addr(map, &addr, off))
			continue;
		cand[nr++] = (struct bpf_pad_place){ .loc = BPF_PLACE_MAP_VALUE, .at = i,
						     .delta = -off };
	}
	/* one insn may take one of several such locks: the program keeps the address to unlock */
	nr_kept = min(find_cands(env, st, insn_idx, ref, NULL, kept), BPF_PAD_MAX_CANDS - nr);
	memcpy(&cand[nr], kept, nr_kept * sizeof(*cand));
	return nr + nr_kept;
}

/*
 * Returns a register of the current frame of @st, spilled or not, live or not, that holds the
 * pointer of @ref: it tells the type. R0-R5 are tried last, and after them the slots of the
 * coroutine frames that @st holds, see find_frame_cands(). NULL if there is none.
 */
static const struct bpf_reg_state *ref_reg(const struct bpf_verifier_state *st,
					   const struct bpf_reference_state *ref)
{
	const struct bpf_func_state *frame = st->frame[st->curframe];
	const struct bpf_stack_state *slot;
	const struct bpf_reg_state *reg;
	int i, j;

	for (i = 0; i < bpf_stack_nr_slots(frame); i++) {
		slot = bpf_stack_slot(frame, i);
		if (bpf_is_spilled_reg(slot) && slot->spilled_ptr.id == ref->id)
			return &slot->spilled_ptr;
	}
	for (i = BPF_REG_9; i >= BPF_REG_0; i--)
		if (frame->regs[i].type != NOT_INIT && frame->regs[i].id == ref->id)
			return &frame->regs[i];
	for (i = 0; i < st->acquired_refs; i++)
		bpf_for_each_ref_slot_reg(j, &st->refs[i], reg, BIT(STACK_SPILL))
			if (reg && reg->type != SCALAR_VALUE && reg->id == ref->id)
				return reg;
	return NULL;
}

/*
 * The locations of the current frame of @st through which a pad gets to the coroutine frame @frame
 * at @insn_idx, to @out: a register or a stack slot that points to it, which find_cands() would
 * take for a location, and with @hops left a slot of another coroutine frame that points to it, for
 * every location of that frame. 'delta' of each is what the pad has there more than the address of
 * @frame. A pointer that is not checked yet is no way to a frame: the pad would follow it.
 * Returns how many there are.
 */
static int frame_places(struct bpf_verifier_env *env, const struct bpf_verifier_state *st,
			int insn_idx, const struct bpf_reference_state *frame, int hops,
			struct bpf_pad_place *out)
{
	struct bpf_reference_state fref = { .id = frame->id, .type = REF_TYPE_PTR };
	struct bpf_pad_place outer[BPF_PAD_MAX_CANDS], slot, *place;
	const struct bpf_reference_state *other;
	const struct bpf_reg_state *ptr;
	int i, j, k, m, n, one;
	s64 off;

	m = find_cands(env, st, insn_idx, &fref, NULL, outer);
	for (j = 0, n = 0; j < m; j++)
		if (!outer[j].maybe_null)
			out[n++] = outer[j];
	for (i = 0; hops && i < st->acquired_refs && n < BPF_PAD_MAX_CANDS; i++) {
		other = &st->refs[i];
		if (!other->slots || other == frame)
			continue;
		m = -1;
		bpf_for_each_ref_slot_reg(k, other, ptr, BIT(STACK_SPILL)) {
			one = 0;
			if (ptr && bpf_spill_size(&other->slots[k]) == BPF_REG_SIZE)
				add_ref_cand(&slot, &one, ptr, &fref, 0, 0);
			if (!one || slot.maybe_null)
				continue;
			/* the frame has a pointer to @frame: the ways to it are asked once */
			if (m < 0)
				m = frame_places(env, st, insn_idx, other, hops - 1, outer);
			for (j = 0; j < m && n < BPF_PAD_MAX_CANDS; j++) {
				/* the offset of a load: the pointer may be far from the slot */
				off = k * BPF_REG_SIZE - (s64)outer[j].delta;
				if (off != (s16)off)
					continue;
				place = &out[n++];
				*place = outer[j];
				place->hop[place->hops++] = off;
				place->delta = slot.delta;
			}
		}
	}
	return n;
}

/*
 * A resource whose pointer is in a slot of a coroutine frame: the continuation of a suspended
 * coroutine has what the frame carried across the suspension there and nowhere else, see
 * push_coro_resume_cb() in verifier.c, and a program keeps what a coroutine holds there, as a
 * function keeps it in its stack. Such a frame is another kind of stack to a pad: for every slot
 * of a frame that has the pointer of @ref, a pointer or the address of a lock, each way that the
 * current frame of @st has to the frame at @insn_idx, see frame_places(), makes one more location.
 * The pad loads the pointer to the frame, and the pointer of @ref from the slot. Such locations go
 * to @cand after the @nr that are there.
 *
 * The slots of a coroutine frame are no xregs. A state has the frame with its slots, which
 * bpf_state_subsumes() compares and bpf_states_join() joins whatever is live, and the pointers
 * in them are a part of the join_key, see same_ref_slots(): what a state has there every state
 * that it stands for has. A function that writes to them gets a pointer to the frame, and is
 * verified in the frames of its callers, see func_is_on_its_own(): what it does shows in the state
 * that comes back to a call, which the record of the call is made from. So the slot has the pointer
 * when the pad runs, as long as the frame is not freed: a frame that the current frame holds is
 * freed by its pad after what is read through it, see visit_refs(), and one of a caller by the pad
 * of the caller, later.
 * And a slot that is 0 in a state is 0 when the pad runs, which is how the pad tells whether it
 * has to release what is there when not all states hold it, see visit_frames().
 * Returns the new number of candidates.
 */
static int find_frame_cands(struct bpf_verifier_env *env, const struct bpf_verifier_state *st,
			    int insn_idx, const struct bpf_reference_state *ref,
			    struct bpf_pad_place *cand, int nr)
{
	struct bpf_pad_place outer[BPF_PAD_MAX_CANDS], slot, *place;
	const struct bpf_reference_state *frame;
	const struct bpf_reg_state *ptr;
	int i, j, k, n, one;
	s64 off;

	for (i = 0; i < st->acquired_refs && nr < BPF_PAD_MAX_CANDS; i++) {
		frame = &st->refs[i];
		if (!frame->slots || frame == ref)
			continue;
		n = -1;
		bpf_for_each_ref_slot_reg(k, frame, ptr, BIT(STACK_SPILL)) {
			one = 0;
			if (ptr && bpf_spill_size(&frame->slots[k]) == BPF_REG_SIZE)
				add_cand(&slot, &one, ptr, ref, NULL, 0, 0);
			if (!one)
				continue;
			if (n < 0)
				n = frame_places(env, st, insn_idx, frame, BPF_PAD_MAX_HOPS - 1,
						 outer);
			for (j = 0; j < n && nr < BPF_PAD_MAX_CANDS; j++) {
				off = k * BPF_REG_SIZE - (s64)outer[j].delta;
				if (off != (s16)off)
					continue;
				place = &cand[nr++];
				*place = outer[j];
				place->hop[place->hops++] = off;
				place->delta = slot.delta;
				place->maybe_null = slot.maybe_null;
			}
		}
	}
	return nr;
}

/*
 * Slot @spi of @frame is the first slot of an iterator. Does its destructor accept it? Not if the
 * program wrote to another of its slots, or left what protects an iterator that RCU protects.
 */
static bool iter_is_valid(const struct bpf_func_state *frame, int spi)
{
	const struct bpf_reg_state *reg = &bpf_stack_slot(frame, spi)->spilled_ptr;
	const struct btf_type *t = btf_type_by_id(reg->iter.btf, reg->iter.btf_id);

	return !bpf_iter_slots_valid_init(frame, spi, reg->iter.btf, reg->iter.btf_id,
					  t->size / BPF_REG_SIZE);
}

/*
 * Is slot @spi of @frame the first slot of the object @ref: irq flags, an iterator or a dynptr? A
 * store to a slot of irq flags or of a dynptr leaves nothing of them.
 */
static bool slot_is_obj(const struct bpf_func_state *frame, int spi,
			const struct bpf_reference_state *ref)
{
	const struct bpf_reg_state *reg = &bpf_stack_slot(frame, spi)->spilled_ptr;

	switch (bpf_stack_slot(frame, spi)->slot_type[BPF_REG_SIZE - 1]) {
	case STACK_IRQ_FLAG:
		return reg->id == ref->id;
	case STACK_ITER:
		return reg->id == ref->id && iter_is_valid(frame, spi);
	case STACK_DYNPTR:
		/* any other dynptr is made from a pointer, and @ref is that pointer */
		return reg->dynptr.first_slot && reg->parent_id == ref->id &&
		       (reg->dynptr.type == BPF_DYNPTR_TYPE_RINGBUF ||
			reg->dynptr.type == BPF_DYNPTR_TYPE_FILE);
	}
	return false;
}

/*
 * If @ref is an object in the stack, find the locations of its address at @insn_idx and set *@obj
 * to its first slot. The location is R10 if the current frame of @st has the object. If a caller
 * has it, the function got a pointer to it, like the constructor of a guard, which find_cands()
 * finds. A clone of a dynptr is one more location. Returns the number of candidates in @cand.
 */
static int find_obj_cands(struct bpf_verifier_env *env, const struct bpf_verifier_state *st,
			  int insn_idx, const struct bpf_reference_state *ref,
			  struct bpf_pad_place *cand, const struct bpf_stack_state **obj)
{
	const struct bpf_func_state *frame;
	struct bpf_reg_state addr;
	int f, i, nr = 0;

	for (f = st->curframe; f >= 0 && !nr; f--) {
		frame = st->frame[f];
		for (i = 0; i < bpf_stack_nr_slots(frame) && nr < BPF_PAD_MAX_CANDS; i++) {
			if (!slot_is_obj(frame, i, ref))
				continue;
			*obj = nr ? *obj : bpf_stack_slot(frame, i);
			if (f == st->curframe) {
				cand[nr++] = (struct bpf_pad_place){ .loc = BPF_PLACE_REG,
								     .at = BPF_REG_FP,
								     .delta = (i + 1) * BPF_REG_SIZE };
				continue;
			}
			addr = frame->regs[BPF_REG_FP];
			addr.var_off = tnum_const(-(i + 1) * BPF_REG_SIZE);
			return find_cands(env, st, insn_idx, ref, &addr, cand);
		}
	}
	return nr;
}

static bool reg_is_null(const struct bpf_reg_state *reg)
{
	return reg->type == SCALAR_VALUE && tnum_equals_const(reg->var_off, 0);
}

/* The 8 bytes of @slot, of the stack or of a coroutine frame, are 0 */
static bool slot_is_null(const struct bpf_stack_state *slot)
{
	int j;

	for (j = 0; j < BPF_REG_SIZE && slot->slot_type[j] == STACK_ZERO; j++)
		;
	return j == BPF_REG_SIZE ||
	       (bpf_spill_size(slot) == BPF_REG_SIZE && reg_is_null(&slot->spilled_ptr));
}

static void find_nulls(const struct bpf_func_state *frame, struct bpf_pad_nulls *nulls)
{
	int i;

	memset(nulls, 0, sizeof(*nulls));
	for (i = BPF_REG_0; i < BPF_REG_FP; i++)
		if (reg_is_null(&frame->regs[i]))
			nulls->regs |= BIT(i);
	for (i = 0; i < bpf_stack_nr_slots(frame); i++)
		if (slot_is_null(bpf_stack_slot(frame, i)))
			__set_bit(i, nulls->slots);
}

/*
 * An address in the stack and the address of a map value are never 0. For a location of the
 * function itself. One in a coroutine frame: see place_was_null() and place_null_now().
 */
static bool place_is_null(const struct bpf_pad_nulls *nulls, const struct bpf_pad_place *place)
{
	if (place->hops)
		return false;
	if (place->loc == BPF_PLACE_REG)
		return nulls->regs & BIT(place->at);
	return place->loc == BPF_PLACE_SPILL &&
	       test_bit(-place->at / BPF_REG_SIZE - 1, nulls->slots);
}

/* What walk_place() ends in */
enum pad_walk {
	PAD_WALK_NULL,		/* a 0, there or on the way: a pad that tests each step stops */
	PAD_WALK_REG,		/* a register, spilled or not */
	PAD_WALK_OTHER,		/* nothing that a pad can be sure of */
};

/*
 * What a pad finds when it follows @place for @hops of its hops in the current frame of @st: what
 * is at (loc, at), and then for each hop the slot of the coroutine frame that the pointer before
 * it points to. The register that is there goes to *@regp. A frame is one that @st holds, so
 * its memory is there when the pad runs, and its slots are as the state has them.
 */
static enum pad_walk walk_place(const struct bpf_verifier_state *st,
				const struct bpf_pad_place *place, int hops,
				const struct bpf_reg_state **regp)
{
	const struct bpf_func_state *frame = st->frame[st->curframe];
	const struct bpf_reference_state *ref;
	const struct bpf_stack_state *slot;
	const struct bpf_reg_state *reg;
	int i, spi;
	s64 off;

	if (place->loc == BPF_PLACE_REG && place->at < BPF_REG_FP) {
		reg = &frame->regs[place->at];
		if (reg_is_null(reg))
			return PAD_WALK_NULL;
	} else if (place->loc == BPF_PLACE_SPILL) {
		spi = -place->at / BPF_REG_SIZE - 1;
		if (spi >= bpf_stack_nr_slots(frame))
			return PAD_WALK_OTHER;
		slot = bpf_stack_slot(frame, spi);
		if (slot_is_null(slot))
			return PAD_WALK_NULL;
		if (bpf_spill_size(slot) != BPF_REG_SIZE)
			return PAD_WALK_OTHER;
		reg = &slot->spilled_ptr;
	} else {
		return PAD_WALK_OTHER;
	}
	for (i = 0; i < hops; i++) {
		if (reg->type == SCALAR_VALUE || reg->type == NOT_INIT ||
		    type_may_be_null(reg->type) || !tnum_is_const(reg->var_off))
			return PAD_WALK_OTHER;
		ref = bpf_find_ref_slots(st, reg->id);
		off = (s64)reg->var_off.value + place->hop[i];
		if (!ref || off < 0 || off % BPF_REG_SIZE || off / BPF_REG_SIZE >= ref->nr_slots)
			return PAD_WALK_OTHER;
		slot = &ref->slots[off / BPF_REG_SIZE];
		if (slot_is_null(slot))
			return PAD_WALK_NULL;
		if (bpf_spill_size(slot) != BPF_REG_SIZE)
			return PAD_WALK_OTHER;
		reg = &slot->spilled_ptr;
	}
	*regp = reg;
	return PAD_WALK_REG;
}

/* Do @a and @b begin at the same register or stack slot and take the same first @hops hops? */
static bool same_way(const struct bpf_pad_place *a, const struct bpf_pad_place *b, int hops)
{
	return a->loc == b->loc && a->at == b->at &&
	       !memcmp(a->hop, b->hop, hops * sizeof(a->hop[0]));
}

/*
 * The coroutine frame that @st has at the end of the way @at, which is one that a plan follows,
 * see struct bpf_pad_frame. NULL if the way does not end at such a frame, with as much between
 * the pointer and the frame as @at says. *@null: it ends in a 0.
 */
static const struct bpf_reference_state *frame_at(const struct bpf_verifier_state *st,
						  const struct bpf_pad_place *at, bool *null)
{
	const struct bpf_reg_state *reg;
	enum pad_walk walk = walk_place(st, at, at->hops, &reg);

	*null = walk == PAD_WALK_NULL;
	if (walk != PAD_WALK_REG || reg->type == SCALAR_VALUE || reg->type == NOT_INIT ||
	    type_may_be_null(reg->type) || !tnum_is_const(reg->var_off) ||
	    (s64)reg->var_off.value != at->delta)
		return NULL;
	return bpf_find_ref_slots(st, reg->id);
}

/* The slot of the frame @frame that the last hop of @place reads. -1 if it reads no slot. */
static int last_hop_slot(const struct bpf_pad_frame *frame, const struct bpf_pad_place *place)
{
	s64 off = (s64)frame->at.delta + place->hop[place->hops - 1];

	if (off < 0 || off % BPF_REG_SIZE || off / BPF_REG_SIZE >= BPF_MAX_REF_SLOTS)
		return -1;
	return off / BPF_REG_SIZE;
}

/*
 * Was @place 0 on all visits of @plan so far? For a place in a coroutine frame that is: every
 * visit had a 0 on the way to the slot or in the slot. The pad tests each step of the way.
 */
static bool place_was_null(const struct bpf_pad_plan *plan, const struct bpf_pad_place *place)
{
	const struct bpf_pad_frame *frame;
	int i, k;

	if (!place->hops)
		return place_is_null(&plan->nulls, place);
	for (i = 0; i < plan->nr_frames; i++) {
		frame = &plan->frames[i];
		if (frame->at.hops != place->hops - 1 ||
		    !same_way(&frame->at, place, place->hops - 1))
			continue;
		k = last_hop_slot(frame, place);
		if (k >= 0 && (frame->zero & BIT_ULL(k)))
			return true;
	}
	return false;
}

/* Is @place 0 where @st, whose current frame has @nulls, visits? See place_was_null(). */
static bool place_null_now(const struct bpf_verifier_state *st, const struct bpf_pad_nulls *nulls,
			   const struct bpf_pad_place *place)
{
	const struct bpf_reg_state *reg;

	if (!place->hops)
		return place_is_null(nulls, place);
	return walk_place(st, place, place->hops, &reg) == PAD_WALK_NULL;
}

/*
 * @st visits @plan and has a way @at to a coroutine frame. The plan follows it from here on: what
 * is 0 in the frame at its end. What it would have noted on the visits so far is known. None of
 * them had a frame there, or the plan would follow the way already: each had a 0 on the way, and
 * then every slot counts as 0, or it had not, and then none does. For a pointer in a register
 * or a stack slot the nulls of the plan tell. For one in a slot of a frame the frame that has
 * the slot tells, which the plan follows since this visit at the latest: the caller comes with
 * the short ways first.
 */
static void follow_frame(struct bpf_pad_plan *plan, const struct bpf_verifier_state *st,
			 const struct bpf_pad_place *at)
{
	struct bpf_pad_frame *frame, *parent;
	struct bpf_pad_place key = *at;
	bool was_null = false, null;
	int i, k;

	key.maybe_null = false;
	key.null = false;
	for (i = 0; i < plan->nr_frames; i++) {
		frame = &plan->frames[i];
		if (frame->at.hops == key.hops && frame->at.delta == key.delta &&
		    same_way(&frame->at, &key, key.hops))
			return;
	}
	if (plan->nr_frames == BPF_PAD_MAX_FRAMES)
		return;
	if (!plan->frames)
		plan->frames = kzalloc_objs(*plan->frames, BPF_PAD_MAX_FRAMES, BPF_VERIFIER_GFP);
	/* without it no slot of a frame is known to be 0, and a pad tests none */
	if (!plan->frames)
		return;
	if (!key.hops) {
		was_null = place_is_null(&plan->nulls, &key);
	} else {
		for (i = 0; i < plan->nr_frames && !was_null; i++) {
			parent = &plan->frames[i];
			if (parent->at.hops != key.hops - 1 ||
			    !same_way(&parent->at, &key, key.hops - 1) ||
			    !frame_at(st, &parent->at, &null))
				continue;
			k = last_hop_slot(parent, &key);
			was_null = k >= 0 && (parent->zero & BIT_ULL(k));
		}
	}
	frame = &plan->frames[plan->nr_frames++];
	frame->at = key;
	frame->zero = was_null ? U64_MAX : 0;
}

/*
 * The coroutine frames that the current frame of @st has a way to at @insn_idx are noted in @plan,
 * the short ways first, see follow_frame(). What is 0 in them on this visit is noted when the
 * visit is over, see note_frame_nulls(): until then the plan says what the visits before had.
 */
static void visit_frames(struct bpf_verifier_env *env, struct bpf_pad_plan *plan,
			 const struct bpf_verifier_state *st, int insn_idx)
{
	struct bpf_pad_place place[BPF_PAD_MAX_CANDS];
	int i, j, n, hops;

	for (hops = 0; hops < BPF_PAD_MAX_HOPS; hops++) {
		for (i = 0; i < st->acquired_refs; i++) {
			if (!st->refs[i].slots)
				continue;
			n = frame_places(env, st, insn_idx, &st->refs[i], hops, place);
			for (j = 0; j < n; j++)
				if (place[j].hops == hops)
					follow_frame(plan, st, &place[j]);
		}
	}
}

/* The visit of @st is over: what the frames that @plan follows have of 0 on all visits */
static void note_frame_nulls(struct bpf_pad_plan *plan, const struct bpf_verifier_state *st)
{
	const struct bpf_reference_state *ref;
	struct bpf_pad_frame *frame;
	u64 zero;
	bool null;
	int i, k;

	for (i = 0; i < plan->nr_frames; i++) {
		frame = &plan->frames[i];
		ref = frame_at(st, &frame->at, &null);
		/* a 0 on the way: the pad does not get to the frame */
		if (null)
			continue;
		zero = 0;
		for (k = 0; ref && k < ref->nr_slots; k++)
			if (slot_is_null(&ref->slots[k]))
				zero |= BIT_ULL(k);
		frame->zero &= zero;
	}
}

/* Copy the candidates for argument @arg that @ent and @new share to @cand. Returns their number. */
static int common_cands(const struct bpf_pad_ent *ent, const struct bpf_pad_ent *new, int arg,
			struct bpf_pad_place *cand)
{
	const struct bpf_pad_place *old = ent->cand[arg], *place = new->cand[arg];
	int i, j, n = 0;

	for (i = 0; i < ent->nr_cands[arg]; i++) {
		for (j = 0; j < new->nr_cands[arg]; j++) {
			if (old[i].delta != place[j].delta || old[i].hops != place[j].hops ||
			    !same_way(&old[i], &place[j], old[i].hops))
				continue;
			cand[n] = old[i];
			cand[n++].maybe_null |= place[j].maybe_null;
			break;
		}
	}
	return n;
}

/*
 * Can a pad free an object of type @btf_id of the program with the call @release? The free runs the
 * destructors of the fields. A program that may run in NMI context must not do that to fields that
 * are not NMI safe, see check_kfunc_call(). And bpf_fixup_kfunc_call() takes bpf_percpu_obj_drop()
 * of a type with special fields for a verifier bug.
 */
static bool can_free_obj(struct bpf_verifier_env *env, const struct bpf_insn *release, u32 btf_id)
{
	const struct btf *btf = env->prog->aux->btf;
	const struct btf_struct_meta *meta = btf_find_struct_meta(btf, btf_id);

	if (meta && release->imm == pad_obj_drop[1])
		return false;
	if (meta && bpf_prog_may_run_in_nmi(env) && btf_record_has_nmi_unsafe_fields(meta->record))
		return false;
	return true;
}

/*
 * Can a pad of @frame make the call of @ent, which releases a pointer, an iterator or a dynptr,
 * under the locks that are held then? The pad has released the locks of its own frame, so those are
 * the locks of the callers, in the first entry_refs of refs[] of @st. An iterator that RCU protects
 * is destroyed first, see enum pad_turn, so every lock in refs[] counts for it. Under a lock a pad
 * calls what the program may call there, a kfunc that is KF_SPINLOCK_SAFE. It also frees an object
 * of the program if that runs no destructor of a field and only gives the memory back, see
 * bpf_obj_free_runs_dtor().
 */
static bool can_release_under_lock(struct bpf_verifier_env *env,
				   const struct bpf_verifier_state *st,
				   const struct bpf_func_state *frame, const struct bpf_pad_ent *ent)
{
	u32 i, nr = ent->rcu ? st->acquired_refs : frame->entry_refs;
	struct bpf_call_arg_meta meta;

	if (ent->class < BPF_PAD_REF)
		return true;
	for (i = 0; i < nr && !(st->refs[i].type & REF_TYPE_LOCK_MASK); i++)
		;
	if (i == nr)
		return true;
	if (is_obj_drop(&ent->release))
		return !bpf_obj_free_runs_dtor(env->prog->aux->btf, ent->obj_type);
	return bpf_pseudo_kfunc_call(&ent->release) &&
	       !bpf_fetch_kfunc_arg_meta(env, ent->release.imm, ent->release.off, &meta) &&
	       (meta.kfunc_flags & KF_SPINLOCK_SAFE);
}

/*
 * Set what the release of @ent needs beside the pointer, which is in @reg: 0 for the flags of a
 * helper, and for a free of an object of the program the BTF id of its type. The type is aux data
 * of the call, see kptr_struct_meta, so one call of a pad frees one type. Returns 0 or why the pad
 * cannot be generated.
 */
static int ent_imm(struct bpf_verifier_env *env, struct bpf_pad_ent *ent,
		   const struct bpf_reg_state *reg)
{
	if (is_obj_drop(&ent->release)) {
		if (reg->btf != env->prog->aux->btf)
			return BPF_CONFLICT_NO_PLACE;
		if (!can_free_obj(env, &ent->release, reg->btf_id))
			return BPF_CONFLICT_NO_RELEASE;
		ent->obj_type = reg->btf_id;
	}
	if (takes_flags(&ent->release))
		ent->cand[1][ent->nr_cands[1]++] = (struct bpf_pad_place){ .loc = BPF_PLACE_IMM };
	return 0;
}

/* The part of ref_ent() for @ref that is a pointer */
static int ptr_ent(struct bpf_verifier_env *env, struct bpf_pad_ent *ent,
		   const struct bpf_verifier_state *st, int insn_idx,
		   const struct bpf_reference_state *ref)
{
	const struct bpf_reg_state *regs = st->frame[st->curframe]->regs, *reg = ref_reg(st, ref);
	int err;

	if (!reg)
		return BPF_CONFLICT_NO_PLACE;
	err = compute_release(env, st, ref, &ent->release);
	if (err > 0)
		err = ref_release(env, ref, reg, false, &ent->release);
	if (err)
		return BPF_CONFLICT_NO_RELEASE;
	ent->nr_cands[0] = find_cands(env, st, insn_idx, ref, NULL, ent->cand[0]);
	ent->nr_cands[0] = find_frame_cands(env, st, insn_idx, ref, ent->cand[0], ent->nr_cands[0]);
	if (!ent->nr_cands[0] && reg >= &regs[BPF_REG_0] && reg <= &regs[BPF_REG_5])
		return BPF_CONFLICT_CALLER_SAVED;
	return ent_imm(env, ent, reg);
}

/* The part of ref_ent() for @ref that is an iterator or a dynptr. @slot is its first slot. */
static int obj_ent(struct bpf_verifier_env *env, struct bpf_pad_ent *ent,
		   const struct bpf_reference_state *ref, const struct bpf_stack_state *slot)
{
	if (ref_release(env, ref, &slot->spilled_ptr, slot->slot_type[0] == STACK_ITER, &ent->release))
		return BPF_CONFLICT_NO_RELEASE;
	if (slot->slot_type[0] == STACK_ITER) {
		ent->class = BPF_PAD_ITER;
		ent->rcu = slot->spilled_ptr.type & MEM_RCU;
	} else {
		ent->class = BPF_PAD_DYNPTR;
	}
	return ent_imm(env, ent, &slot->spilled_ptr);
}

/*
 * Fill @ent with the release of @ref, one of refs[] of @st, for a pad at @insn_idx: the call that
 * releases it, and the candidate locations of its arguments in the current frame. Returns 0, the
 * enum bpf_pad_conflict that says why the pad cannot be generated, or a negative errno.
 */
static int ref_ent(struct bpf_verifier_env *env, struct bpf_pad_ent *ent,
		   const struct bpf_verifier_state *st, int insn_idx,
		   const struct bpf_reference_state *ref)
{
	const struct bpf_stack_state *obj = NULL;
	int class = ref_class(ref), err = 0;

	if (verifier_bug_if(class < 0, env, "no landing pad releases reference type %d", ref->type))
		return -EFAULT;
	memset(ent, 0, sizeof(*ent));
	ent->origin = ref->origin;
	ent->class = class;
	ent->prog_type = st->frame[0] ? st->frame[0]->coro_prog_type : 0;
	if (class != BPF_PAD_REF)
		ent->release = release_call(class);
	if (class == BPF_PAD_REF || class == BPF_PAD_IRQ) {
		ent->nr_cands[0] = find_obj_cands(env, st, insn_idx, ref, ent->cand[0], &obj);
	} else {
		/* the address of the lock can be in a slot of a coroutine frame too */
		ent->nr_cands[0] = find_lock_cands(env, st, insn_idx, ref, ent->cand[0]);
		ent->nr_cands[0] = find_frame_cands(env, st, insn_idx, ref, ent->cand[0],
						    ent->nr_cands[0]);
	}
	if (class == BPF_PAD_REF && obj)
		err = obj_ent(env, ent, ref, obj);
	else if (class == BPF_PAD_REF)
		err = ptr_ent(env, ent, st, insn_idx, ref);
	if (class == BPF_PAD_RES_LOCK_IRQ) {
		/* the same insn saved irq flags, the next of refs[]: the second argument */
		if (verifier_bug_if(ref + 1 == st->refs + st->acquired_refs ||
				    ref[1].type != REF_TYPE_IRQ || ref[1].insn_idx != ref->insn_idx,
				    env, "no irq flags after the lock of insn %d", ref->insn_idx))
			return -EFAULT;
		ent->nr_cands[1] = find_obj_cands(env, st, insn_idx, ref + 1, ent->cand[1], &obj);
		if (!ent->nr_cands[1])
			return BPF_CONFLICT_NO_PLACE;
	}
	if (!err && !can_release_under_lock(env, st, st->frame[st->curframe], ent))
		return BPF_CONFLICT_NO_RELEASE;
	if (!err && !ent->nr_cands[0])
		return BPF_CONFLICT_NO_PLACE;
	return err;
}

/*
 * Is @ref irq flags in the stack of a caller of the current frame of @st? The function got their
 * address in an argument and saved the flags there, like a function that takes a lock for its
 * caller. The compiler keeps the argument no longer than the function reads it, so a later site has
 * no location for the address, and a hidden slot has to provide it, see bpf_pad_note_acquire(). The
 * flags are still there when the pad runs: states are merged only if the same stack slots hold irq
 * flags.
 */
static bool irq_in_caller(const struct bpf_verifier_state *st, const struct bpf_reference_state *ref)
{
	int f, i;

	if (ref->type != REF_TYPE_IRQ)
		return false;
	for (f = st->curframe - 1; f >= 0; f--)
		for (i = 0; i < bpf_stack_nr_slots(st->frame[f]); i++)
			if (slot_is_obj(st->frame[f], i, ref))
				return true;
	return false;
}

/* Returns the release of @plan that refs[@ref] of the current state was matched with, or NULL */
static struct bpf_pad_ent *held_ent(const struct bpf_pad_plan *plan, int ref)
{
	int i;

	for (i = 0; i < plan->nr_ents; i++)
		if (plan->ents[i].ref == ref)
			return &plan->ents[i];
	return NULL;
}

/*
 * Returns a release of @plan that can stand for @new too, or NULL: no other reference of the
 * current state is matched with it, the same call releases both, and they share a candidate for
 * each argument. With @origin the same insn brought both to the frame.
 */
static struct bpf_pad_ent *match_ent(const struct bpf_pad_plan *plan, const struct bpf_pad_ent *new,
				     bool origin)
{
	struct bpf_pad_place cand[BPF_PAD_MAX_CANDS];
	struct bpf_pad_ent *ent;
	int i, arg;

	for (i = 0; i < plan->nr_ents; i++) {
		ent = &plan->ents[i];
		if (ent->ref >= 0 || (origin && ent->origin != new->origin) ||
		    memcmp(&ent->release, &new->release, sizeof(ent->release)) ||
		    ent->obj_type != new->obj_type || ent->rcu != new->rcu)
			continue;
		for (arg = 0; arg < BPF_PAD_MAX_ARGS; arg++)
			if (new->nr_cands[arg] && !common_cands(ent, new, arg, cand))
				break;
		if (arg == BPF_PAD_MAX_ARGS)
			return ent;
	}
	return NULL;
}

/*
 * Insert @new into the releases of @plan at @pos. No state that reached the site before held it.
 * Returns the new release, or NULL if there is no memory.
 */
static struct bpf_pad_ent *add_ent(struct bpf_pad_plan *plan, const struct bpf_pad_ent *new,
				   int pos)
{
	struct bpf_pad_ent *ent;
	int i;

	if (!plan->ents)
		plan->ents = kzalloc_objs(*plan->ents, BPF_PAD_MAX_ENTS, BPF_VERIFIER_GFP);
	if (!plan->ents)
		return NULL;
	ent = &plan->ents[pos];
	memmove(ent + 1, ent, (plan->nr_ents++ - pos) * sizeof(*ent));
	*ent = *new;
	ent->always = !plan->visited;
	/* the address of an object in the stack does not tell whether the object is set up */
	if (ent->class == BPF_PAD_IRQ || ent->class >= BPF_PAD_ITER)
		return ent;
	for (i = 0; i < ent->nr_cands[0]; i++)
		ent->cand[0][i].null = place_was_null(plan, &ent->cand[0][i]);
	return ent;
}

/*
 * A state holds the releases @a and @b of @plan and needs @b released before @a. Record that @a
 * stands before @b. Returns false if another state needs the opposite, directly or through other
 * releases: no order suits both.
 */
static bool put_before(struct bpf_pad_plan *plan, int a, int b)
{
	int i;

	if (plan->before[b] & BIT(a))
		return false;
	for (i = 0; i < plan->nr_ents; i++)
		if (i == a || (plan->before[i] & BIT(a)))
			plan->before[i] |= BIT(b) | plan->before[b];
	return true;
}

/* Is @place one of R0-R5, which the calls of a pad clobber? */
static bool place_is_caller_saved(const struct bpf_pad_place *place)
{
	return place->loc == BPF_PLACE_REG && place->at < BPF_REG_6;
}

/* Is the candidate that settle_ent() is going to take for @ent one of R0-R5? */
static bool ent_is_clobbered(const struct bpf_pad_ent *ent)
{
	int i;

	for (i = 0; i < ent->nr_cands[0] && !ent->always && !ent->cand[0][i].null; i++)
		;
	return i < ent->nr_cands[0] && place_is_caller_saved(&ent->cand[0][i]);
}

/*
 * Does @a stand before @b where no state orders the two? The pad releases the last one first, and
 * that has to be the one whose pointer is in R0-R5, see released_first(). Otherwise the one that
 * came to the frame at the lower insn stands first.
 */
static bool ent_stands_before(const struct bpf_pad_ent *a, const struct bpf_pad_ent *b)
{
	bool a_clobbered = ent_is_clobbered(a), b_clobbered = ent_is_clobbered(b);

	return a_clobbered != b_clobbered ? b_clobbered : a->origin < b->origin;
}

/*
 * All states have reached the site of @plan: sort its releases into an order that suits each state,
 * see visit_refs(). One exists, because put_before() refused what would close a cycle. Where the
 * states leave a choice, ent_stands_before() decides, whichever state came first.
 */
static int order_ents(struct bpf_verifier_env *env, struct bpf_pad_plan *plan)
{
	int i, j, k, n = plan->nr_ents, next;
	u8 row, bit;

	if (plan->ordered)
		return 0;
	plan->ordered = true;
	for (k = 0; k < n; k++) {
		next = -1;
		for (i = k; i < n; i++) {
			for (j = k; j < n; j++)
				if (plan->before[j] & BIT(i))
					break;
			if (j == n && (next < 0 ||
				       ent_stands_before(&plan->ents[i], &plan->ents[next])))
				next = i;
		}
		/* put_before() keeps cycles out */
		if (verifier_bug_if(next < 0, env, "the entries of a landing pad have no order"))
			return -EFAULT;
		if (next == k)
			continue;
		/* swap the two releases, and their rows and columns in 'before' */
		swap(plan->ents[k], plan->ents[next]);
		swap(plan->before[k], plan->before[next]);
		for (i = 0; i < n; i++) {
			row = plan->before[i];
			bit = (!!(row & BIT(k)) << next) | (!!(row & BIT(next)) << k);
			plan->before[i] = (row & ~(BIT(k) | BIT(next))) | bit;
		}
	}
	return 0;
}

/*
 * Returns the release of @plan that frees the coroutine frame which @place gets to in this state
 * after @hops of its hops, see find_frame_cands(): the frame, or the reference that hosts it, in
 * whose memory it is. NULL if the way does not get there, or the current frame of @st does not
 * hold that: a caller does, or the frame is in memory of the program context.
 */
static struct bpf_pad_ent *frame_ent(const struct bpf_pad_plan *plan,
				     const struct bpf_verifier_state *st,
				     const struct bpf_pad_place *place, int hops)
{
	const struct bpf_reg_state *reg;
	int i, id;

	if (walk_place(st, place, hops, &reg) != PAD_WALK_REG || reg->type == SCALAR_VALUE ||
	    reg->type == NOT_INIT)
		return NULL;
	for (i = 0; i < st->acquired_refs; i++)
		if (st->refs[i].slots && st->refs[i].id == reg->id)
			break;
	if (i == st->acquired_refs)
		return NULL;
	if (!ref_is_hosted(&st->refs[i]))
		return held_ent(plan, i);
	id = st->refs[i].parent_id;
	for (i = 0; id && i < st->acquired_refs; i++)
		if (st->refs[i].type == REF_TYPE_PTR && st->refs[i].id == id)
			return held_ent(plan, i);
	return NULL;
}

/* Was refs[@child] of @st made from the pointer refs[@parent]? See invalidate_reference(). */
static bool ref_is_child(const struct bpf_verifier_state *st, int child, int parent)
{
	return st->refs[child].type == REF_TYPE_PTR && st->refs[parent].type == REF_TYPE_PTR &&
	       st->refs[child].parent_id == st->refs[parent].id;
}

/*
 * Add to @plan what the current frame of @st holds at @insn_idx beside its sections: refs[] from
 * entry_refs on. Returns 0, the enum bpf_pad_conflict that says why the pad cannot be generated, or
 * a negative errno.
 *
 * Each reference is matched with a release of @plan. Two references are one release if the same
 * call releases them and they share a location, whichever insn acquired them: an iterator that is
 * destroyed and created again is one release, two nodes that one insn in a loop took off a list are
 * two. A release need not be held in all states, see settle_ent().
 *
 * The pad releases locks and irq flags in the reverse of the order in which a state took them, and
 * what was made from a pointer before the pointer. Each state records the order of the releases
 * that it holds, see put_before(), and order_ents() sorts them when all states have been here.
 */
static int visit_refs(struct bpf_verifier_env *env, struct bpf_pad_plan *plan,
		      const struct bpf_verifier_state *st, int insn_idx)
{
	const struct bpf_reference_state *ref;
	struct bpf_pad_ent new, *ent, *prev;
	struct bpf_pad_nulls nulls;
	int i, j, k, arg, pass, pos, err;

	/* the pad of a call runs after it: its locations are what is live at the next insn */
	insn_idx += bpf_site_is_call(plan->kind);
	for (i = 0; i < plan->nr_ents; i++)
		plan->ents[i].ref = -1;
	visit_frames(env, plan, st, insn_idx);
	/*
	 * Each reference needs a release of its own, also a pointer without a location, which takes
	 * a hidden slot. A loop that acquires in each trip and has no exit but this site is
	 * rejected here: no state of it reaches an exit, where a leak is found.
	 */
	for (i = st->frame[st->curframe]->entry_refs, pos = 0; i < st->acquired_refs; i++)
		pos += !ref_is_hosted(&st->refs[i]) &&
		       (!i || st->refs[i - 1].type != REF_TYPE_RES_LOCK_IRQ);
	if (pos > BPF_PAD_MAX_ENTS)
		return BPF_CONFLICT_TOO_MUCH;
	for (pass = 0; pass < 2; pass++) {
		for (i = st->frame[st->curframe]->entry_refs; i < st->acquired_refs; i++) {
			ref = &st->refs[i];
			/* nothing releases it */
			if (ref_is_hosted(ref))
				continue;
			/* irq flags that a lock saved are an argument of its release */
			if (i && ref[-1].type == REF_TYPE_RES_LOCK_IRQ)
				continue;
			if (held_ent(plan, i))
				continue;
			err = ref_ent(env, &new, st, insn_idx, ref);
			/* no location: a hidden slot may hold it, see plan_needs_slots() */
			if (ref->type == REF_TYPE_PTR &&
			    (err == BPF_CONFLICT_NO_PLACE || err == BPF_CONFLICT_CALLER_SAVED)) {
				plan->no_place = err;
				/* nothing here says what releases it: see settle_plan() */
				plan->no_place_atomic |= !pad_can_sleep(env, st, false);
				continue;
			}
			/* the same for irq flags that a caller has, see irq_in_caller() */
			if (err == BPF_CONFLICT_NO_PLACE && irq_in_caller(st, ref)) {
				plan->no_irq_place = err;
				continue;
			}
			if (err)
				return err;
			ent = match_ent(plan, &new, !pass);
			if (!ent && !pass)
				continue;
			/* the states together need more releases than a pad has */
			if (!ent && plan->nr_ents == BPF_PAD_MAX_ENTS)
				return BPF_CONFLICT_PLAN_FULL;
			if (!ent)
				ent = add_ent(plan, &new, plan->nr_ents);
			if (!ent)
				return -ENOMEM;
			ent->ref = i;
			/* the lowest insn that brought it to the frame, in whichever state */
			ent->origin = min(ent->origin, new.origin);
			for (arg = 0; arg < BPF_PAD_MAX_ARGS; arg++)
				ent->nr_cands[arg] = common_cands(ent, &new, arg, ent->cand[arg]);
		}
	}
	prev = NULL;
	for (i = st->frame[st->curframe]->entry_refs; i < st->acquired_refs; i++) {
		ent = held_ent(plan, i);
		if (!ent || ent->class >= BPF_PAD_REF)
			continue;
		if (prev && !put_before(plan, prev - plan->ents, ent - plan->ents))
			return BPF_CONFLICT_ORDER_DIFFERS;
		prev = ent;
	}
	for (i = 0; i < plan->nr_ents; i++)
		for (j = 0; j < plan->nr_ents; j++)
			if (plan->ents[i].ref >= 0 && plan->ents[j].ref >= 0 &&
			    ref_is_child(st, plan->ents[j].ref, plan->ents[i].ref) &&
			    !put_before(plan, i, j))
				return BPF_CONFLICT_ORDER_DIFFERS;
	/*
	 * A handle that the pad reads through a coroutine frame is read before the frame is freed:
	 * each frame on the way stands before the entry, on this visit for each candidate in a
	 * frame. Also where the visit does not hold the entry: the pad reads the slot all the
	 * same, to find the 0 in it. For a frame in memory of a reference that reference stands
	 * before the entry, see frame_ent(): its release is the end of the frame. The reference
	 * itself may be what the pad reads there.
	 */
	for (i = 0; i < plan->nr_ents; i++) {
		ent = &plan->ents[i];
		for (j = 0; j < ent->nr_cands[0]; j++) {
			for (k = 0; k < ent->cand[0][j].hops; k++) {
				prev = frame_ent(plan, st, &ent->cand[0][j], k);
				if (prev && prev != ent && !put_before(plan, prev - plan->ents, i))
					return BPF_CONFLICT_ORDER_DIFFERS;
			}
		}
	}
	find_nulls(st->frame[st->curframe], &nulls);
	for (i = 0; i < plan->nr_ents; i++) {
		ent = &plan->ents[i];
		if (ent->ref >= 0)
			continue;
		ent->always = false;
		for (j = 0; j < ent->nr_cands[0]; j++)
			ent->cand[0][j].null &= place_null_now(st, &nulls, &ent->cand[0][j]);
	}
	plan->nulls.regs &= nulls.regs;
	bitmap_and(plan->nulls.slots, plan->nulls.slots, nulls.slots, MAX_BPF_STACK_SLOTS);
	note_frame_nulls(plan, st);
	return 0;
}

/* @sub gets no hidden slots for @groups */
static void sub_no_slots(struct bpf_subprog_info *sub, u8 groups)
{
	sub->no_slots |= groups;
}

/*
 * A frame of @st has released locks of the frames in @took and leaves without a return to the
 * stores after its call, see took_lock_of_caller(). The hidden slots of those frames would keep the
 * addresses, so their functions get no hidden slots for locks.
 */
static void took_locks_no_slots(struct bpf_verifier_env *env, const struct bpf_verifier_state *st,
				u32 took)
{
	int f;

	for (f = 0; took; f++, took >>= 1)
		if (took & 1)
			sub_no_slots(&env->subprog_info[st->frame[f]->subprogno],
				     BIT(BPF_PAD_GROUP_LOCKS));
}

/*
 * The verifier is about to let one of @a and @b stand for both. It does not compare what their
 * frames recorded about the arguments of their calls and about the references that they released
 * for their callers, and the stores after a call rely on both, see took_ref_of_caller(). Where
 * 'took_arg' differs, the function of the caller gets no hidden slots for references. Where the
 * arguments differ, no call of that function can clear a slot for what its callee releases
 * ('arg_refs_differ'). bpf_state_subsumes() also calls this where no state is dropped, which only
 * costs slots.
 */
void bpf_pad_states_meet(struct bpf_verifier_env *env, const struct bpf_verifier_state *a,
			 const struct bpf_verifier_state *b)
{
	const struct bpf_func_state *fa, *fb;
	struct bpf_subprog_info *sub;
	int j;

	for (j = 1; j <= a->curframe; j++) {
		fa = a->frame[j];
		fb = b->frame[j];
		sub = &env->subprog_info[a->frame[j - 1]->subprogno];
		if (fa->took_arg != fb->took_arg)
			sub_no_slots(sub, BIT(BPF_PAD_GROUP_REFS));
		if (fa->args_off != fb->args_off ||
		    memcmp(fa->arg_refs, fb->arg_refs, sizeof(fa->arg_refs)))
			sub->arg_refs_differ = true;
	}
}

/*
 * The current frame of @st is about to be cancelled at the site of @kind at @insn_idx. Add what it
 * holds to the record of the site, also if it holds nothing. Returns the record, whose 'conflict'
 * says why the pad cannot be generated, or an ERR_PTR().
 *
 * The pad leaves as many sections as the frame has entered and enters as many as the frame has left
 * of its callers, see frame_sections(). These calls are code of the pad, so the number has to be
 * the same in all states, or the function needs hidden slots. If a release may sleep while the
 * frame is back in a section of a caller, the pad leaves the sections of the callers too before it
 * releases pointers, and enters them again afterwards ('outside' of the record). pad_can_sleep()
 * says whether it may.
 */
struct bpf_pad_plan *bpf_pad_visit(struct bpf_verifier_env *env,
				   const struct bpf_verifier_state *st, int insn_idx,
				   enum bpf_site_kind kind)
{
	const struct bpf_pad_ent *ent;
	struct bpf_pad_plan *plan;
	int i, class, nr, out, err;
	bool sleeps = false;

	plan = bpf_pad_plan_get(env, insn_idx, kind);
	if (!plan)
		return ERR_PTR(-ENOMEM);
	/* the frame is cancelled before it returns to the stores after its call */
	took_locks_no_slots(env, st, st->frame[st->curframe]->took_locks);
	if (plan->conflict)
		return plan;
	err = visit_refs(env, plan, st, insn_idx);
	charge_plan(env, plan);
	if (err < 0)
		return ERR_PTR(err);
	plan->conflict = err;
	for (i = 0; !err && i < plan->nr_ents; i++) {
		ent = &plan->ents[i];
		if (ent->ref < 0 || ent->class < BPF_PAD_REF || !call_sleeps(env, &ent->release))
			continue;
		sleeps = true;
		/* an iterator that RCU protects is destroyed first, where the pad cannot sleep */
		if (ent->rcu || !pad_can_sleep(env, st, true))
			plan->conflict = BPF_CONFLICT_NO_RELEASE;
	}
	for (class = 0; class < BPF_PAD_NR_SECTIONS; class++) {
		nr = frame_sections(st, class);
		out = sleeps ? caller_sections(st, class) : 0;
		if (abs(nr) + 2 * out > BPF_PAD_MAX_SECTIONS)
			plan->conflict = BPF_CONFLICT_TOO_MANY_SECTIONS;
		else if (plan->visited && plan->sections[class] != nr)
			plan->sections_differ |= BIT(class);
		/* no hidden slot tells how many sections of its callers a frame is in */
		if (plan->visited && plan->outside[class] != out && !plan->conflict)
			plan->conflict = BPF_CONFLICT_SECTIONS_DIFFER;
		plan->sections[class] = nr;
		plan->outside[class] = out;
		/* a state that turns bottom halves can call what the pad calls for them */
		if (class == BPF_PAD_BH && (nr || out))
			plan->prog_type = st->frame[0]->coro_prog_type;
	}
	/*
	 * On PREEMPT_RT bottom halves go on and off with preemption on, see
	 * bpf_local_bh_disable(). The program turns them so, and the pad leaves the sections of
	 * preemption that the frame counts before it gets to bottom halves, see enum pad_turn.
	 * What the count does not tell: a frame that has left a section with preemption off of a
	 * caller, turned bottom halves and turned preemption off again is in as many such sections
	 * as at its call, and its pad would turn bottom halves with preemption off.
	 */
	if (IS_ENABLED(CONFIG_PREEMPT_RT) &&
	    (frame_sections(st, BPF_PAD_BH) || plan->outside[BPF_PAD_BH]) &&
	    caller_sections(st, BPF_PAD_PREEMPT) > plan->outside[BPF_PAD_PREEMPT])
		plan->conflict = BPF_CONFLICT_BH_PREEMPT;
	plan->visited = true;
	return plan;
}

static bool same_release(const struct bpf_pad_ent *a, const struct bpf_pad_ent *b)
{
	return a->class == b->class && a->rcu == b->rcu && a->obj_type == b->obj_type &&
	       !memcmp(&a->release, &b->release, sizeof(a->release));
}

static int class_group(int class)
{
	if (class < BPF_PAD_NR_SECTIONS)
		return class;
	return class < BPF_PAD_REF ? BPF_PAD_GROUP_LOCKS : BPF_PAD_GROUP_REFS;
}

/* Returns how many of refs[@from] to refs[@to - 1] of @st are of @group */
static int count_refs(const struct bpf_verifier_state *st, int from, int to, int group)
{
	int i, n = 0;

	for (i = from; i < to; i++)
		n += !ref_is_hosted(&st->refs[i]) &&
		     class_group(ref_class(&st->refs[i])) == group;
	return n;
}

/* Returns the note of the insn, which is allocated if there is none, or NULL */
static struct bpf_pad_note *pad_note_get(struct bpf_verifier_env *env, int insn_idx)
{
	struct bpf_insn_aux_data *aux = &env->insn_aux_data[insn_idx];

	if (!aux->pad_note) {
		aux->pad_note = kzalloc_obj(*aux->pad_note, BPF_VERIFIER_GFP);
		if (aux->pad_note)
			env->mem += sizeof(*aux->pad_note);
	}
	return aux->pad_note;
}

/* One more note for the insn of @head. NULL if there is no memory. */
static struct bpf_pad_note *chain_note(struct bpf_verifier_env *env, struct bpf_pad_note *head)
{
	struct bpf_pad_note *note = kzalloc_obj(*note, BPF_VERIFIER_GFP);

	if (!note)
		return NULL;
	env->mem += sizeof(*note);
	note->next = head->next;
	head->next = note;
	return note;
}

/*
 * Returns the note of the insn at @insn_idx for what it acquires of @group, or NULL if there is no
 * memory. An insn has one note. With @chain, for the call of a subprog, it has one per group: the
 * subprog can return in a section and with irq flags, and each has slots of its own.
 */
static struct bpf_pad_note *acquire_note_get(struct bpf_verifier_env *env, int insn_idx, int group,
					     bool chain)
{
	struct bpf_pad_note *head = pad_note_get(env, insn_idx), *note;

	if (!head || !chain)
		return head;
	for (note = head; note; note = note->next)
		if (!note->entry && (!note->acquires || class_group(note->ent.class) == group))
			return note;
	return chain_note(env, head);
}

/* Does the insn of @aux acquire something of @group, itself or through its callee? */
static bool insn_acquires(const struct bpf_insn_aux_data *aux, int group)
{
	const struct bpf_pad_note *note;

	for (note = aux->pad_note; note; note = note->next)
		if (note->acquires && !note->entry && class_group(note->ent.class) == group)
			return true;
	return false;
}

/*
 * The current insn changes a resource of @group that a caller of its frame holds, and no store in
 * the caller can follow that. Another frame may hold the same object as well. So no function on the
 * stack gets hidden slots for @group.
 */
void bpf_pad_no_slots(struct bpf_verifier_env *env, enum bpf_pad_group group)
{
	const struct bpf_verifier_state *st = env->cur_state;
	int f;

	for (f = 0; f <= st->curframe; f++)
		env->subprog_info[st->frame[f]->subprogno].no_slots |= BIT(group);
}

/*
 * The current insn releases refs[@idx], a reference that a caller of its frame holds. Record in
 * 'releases_args' each function, from the callee of that caller down to this frame, that got the
 * pointer in an argument which its call could hand over, see bpf_pad_handed_ref(). Such a function
 * can own the argument from the next pass on, see note_causes(). A function that got the pointer in
 * another way ends the walk.
 */
static void released_arg_of_caller(struct bpf_verifier_env *env, int idx)
{
	const struct bpf_verifier_state *st = env->cur_state;
	const struct bpf_func_state *frame;
	int f, k;

	for (f = st->curframe; f >= 0 && st->frame[f]->entry_refs > idx; f--)
		;
	/* the function is verified separately: no frame of the state holds the reference */
	if (f < 0)
		return;
	for (f++; f <= st->curframe; f++) {
		frame = st->frame[f];
		for (k = 0; k < MAX_BPF_FUNC_REG_ARGS && frame->arg_refs[k] != idx + 1; k++)
			;
		if (k == MAX_BPF_FUNC_REG_ARGS)
			return;
		env->subprog_info[frame->subprogno].releases_args |= BIT(k);
	}
}

/*
 * The current insn leaves a section of @class that a caller of its frame entered. From here on the
 * function is in one section less than it was called in, which no hidden slot can say, so it gets
 * none for the class. Its callers keep theirs: if the frame is cancelled, its pad enters the
 * section again, and if it returns, the call stands for the release, see bpf_pad_note_return().
 */
static void left_of_caller(struct bpf_verifier_env *env, enum bpf_pad_class class)
{
	const struct bpf_verifier_state *st = env->cur_state;

	sub_no_slots(&env->subprog_info[st->frame[st->curframe]->subprogno], BIT(class));
}

/*
 * The current insn releases refs[@idx], a lock or irq flags that a caller of its frame acquired. A
 * hidden slot of that caller may hold the address, and the store that clears it is in the caller,
 * after the call. So every frame between the two is marked ('took_locks'), and
 * bpf_pad_note_return() looks at the mark of the frame that returns to the caller. If a marked
 * frame is cancelled instead, the slot is not cleared, see bpf_pad_visit().
 */
static void took_lock_of_caller(struct bpf_verifier_env *env, int idx)
{
	struct bpf_verifier_state *st = env->cur_state;
	int f, j;

	for (f = st->curframe - 1; f > 0 && st->frame[f]->entry_refs > idx; f--)
		;
	/*
	 * The function is verified separately, and no frame of this state holds the lock. The
	 * frames are marked when the call is verified again in the frames of its caller.
	 */
	if (f < 0 || st->frame[f]->entry_refs > idx)
		return;
	for (j = f + 1; j <= st->curframe; j++)
		st->frame[j]->took_locks |= BIT(f);
}

/* Does @reg hold the pointer of @ref at offset 0, as a hidden slot does? See add_ref_cand(). */
bool bpf_pad_reg_is_handle(const struct bpf_reg_state *reg, const struct bpf_reference_state *ref)
{
	struct bpf_pad_place place;
	int nr = 0;

	add_ref_cand(&place, &nr, reg, ref, BPF_PLACE_REG, 0);
	return nr && !place.delta;
}

/*
 * The current insn releases refs[@idx], a pointer that a caller of its frame holds. If the call
 * that this caller made had the pointer in an argument register, see hand_over_refs() in
 * verifier.c, the call is what clears the hidden slot of the caller when the callee returns, as
 * it is for a lock, see took_lock_of_caller(): the callee notes the register, 'took_arg'. Nothing
 * else tells the slot at run time: the register waits in the pending word of the caller, and the
 * store behind the call looks for the slot that has the same, see bpf_pad_note_return().
 * The callee can be left before it returns, by itself or because a frame below it is unwound.
 * Then the slot is not cleared and the reference is gone: see bpf_pad_note_return().
 * False if the call cannot do that: no frame of this state holds the reference, no argument had
 * the pointer at offset 0, the call took another reference before, or a callback is on the way,
 * which returns to a helper.
 * And false until take_refs() in verifier.c turns it on, after a pass failed at a landing pad
 * because of a reference: these are stores on the normal path, and a call that hands the
 * reference over needs none in its caller, so the hand-over is tried first.
 */
static bool took_ref_of_caller(struct bpf_verifier_env *env, int idx)
{
	struct bpf_verifier_state *st = env->cur_state;
	struct bpf_func_state *callee;
	int f, j, k;

	for (f = st->curframe - 1; f > 0 && st->frame[f]->entry_refs > idx; f--)
		;
	if (f < 0 || st->frame[f]->entry_refs > idx)
		return false;
	callee = st->frame[f + 1];
	for (k = 0; k < MAX_BPF_FUNC_REG_ARGS && callee->arg_refs[k] != idx + 1; k++)
		;
	if (k == MAX_BPF_FUNC_REG_ARGS || (callee->args_off & BIT(k)) || callee->took_arg)
		return false;
	for (j = f + 1; j <= st->curframe; j++)
		if (st->frame[j]->in_callback_fn)
			return false;
	/* take_refs() has something to turn on, if a landing pad turns out to need it */
	env->could_take_refs = true;
	if (!env->takes_refs)
		return false;
	callee->took_arg = BPF_REG_1 + k;
	return true;
}

/*
 * Fill @ent with the release of @ref, one of refs[] of @st, through a hidden slot. The slot gets
 * what is in @reg: the pointer that the release takes, plus a constant. @by_type: no insn of the
 * function acquired @ref, so its type alone says what releases it. Returns false if nothing does.
 */
static bool slot_ent(struct bpf_verifier_env *env, struct bpf_pad_ent *ent,
		     const struct bpf_verifier_state *st, const struct bpf_reference_state *ref,
		     const struct bpf_reg_state *reg, bool by_type)
{
	s64 off = reg->var_off.value;
	int err = 0;

	if (!tnum_is_const(reg->var_off))
		return false;
	/*
	 * A hidden slot fixes the release when it is filled. An invocation moves from node to
	 * node afterwards, and each node can have another kfunc that ends it. So a pad releases
	 * an invocation from a location, with the release of the state at the site, see ptr_ent().
	 */
	if (ref->type == REF_TYPE_PTR && ref->compute.kind == BPF_COMPUTE_REF_INVOCATION)
		return false;
	memset(ent, 0, sizeof(*ent));
	ent->ref = -1;
	ent->class = ref_class(ref);
	ent->prog_type = st->frame[0] ? st->frame[0]->coro_prog_type : 0;
	ent->nr_cands[0] = 1;
	ent->cand[0][0] = (struct bpf_pad_place){ .loc = BPF_PLACE_SPILL, .null = true };
	if (ent->class == BPF_PAD_RES_LOCK_IRQ)
		ent->cand[1][ent->nr_cands[1]++] = ent->cand[0][0];
	if (ent->class != BPF_PAD_REF) {
		ent->release = release_call(ent->class);
	} else if (reg->type == PTR_TO_STACK) {
		err = obj_ent(env, ent, ref, bpf_stack_slot(st->frame[reg->frameno],
							    -off / BPF_REG_SIZE - 1));
	} else {
		ent->cand[0][0].delta = off;
		err = compute_release(env, st, ref, &ent->release);
		if (err > 0)
			err = by_type ? type_release(env, reg, 0, &ent->release) :
					ref_release(env, ref, reg, false, &ent->release);
		err = err ?: ent_imm(env, ent, reg);
		err = err ?: off != (s16)off;
	}
	return !err;
}

/*
 * Record in @note that the insn at @insn_idx, in @sub, acquires @ent while the frame holds @held of
 * the same group, with the pointer in R@src. The stores are code, so all states at the insn have to
 * agree on them, or @sub gets no hidden slots for the group. It gets none for locks either if a
 * frame can hold two of them at once: slots do not record the order of release.
 */
static void note_fill(struct bpf_subprog_info *sub, struct bpf_pad_note *note, int insn_idx,
		      const struct bpf_pad_ent *ent, int src, int held, bool by_callee)
{
	int group = class_group(ent->class);

	if (!note) {
		sub->no_slots |= BIT(group);
		return;
	}
	if (!note->acquires) {
		note->acquires = true;
		note->by_callee = by_callee;
		note->src = src;
		note->ent = *ent;
		note->ent.origin = insn_idx;
	}
	if (note->src != src || note->by_callee != by_callee ||
	    note->ent.class != ent->class || note->ent.rcu != ent->rcu ||
	    memcmp(&note->ent.release, &ent->release, sizeof(ent->release)) ||
	    note->ent.obj_type != ent->obj_type ||
	    note->ent.cand[0][0].delta != ent->cand[0][0].delta ||
	    held >= BPF_PAD_MAX_ENTS || (held && group == BPF_PAD_GROUP_LOCKS))
		sub->no_slots |= BIT(group) | BIT(class_group(note->ent.class));
	else
		note->held = max_t(int, note->held, held);
}

static void note_acquire(struct bpf_verifier_env *env, struct bpf_subprog_info *sub, int insn_idx,
			 const struct bpf_pad_ent *ent, int src, int held, bool chain, bool by_callee)
{
	note_fill(sub, acquire_note_get(env, insn_idx, class_group(ent->class), chain), insn_idx,
		  ent, src, held, by_callee);
}

/*
 * The call that created the current frame of @st hands refs[@idx] over in R@regno, see
 * hand_over_refs() in verifier.c. No insn of the function acquires that reference. If the function
 * has hidden slots for references, its first insns fill a slot from the register, and its pads
 * release the pointer by its type. The store runs however the function is entered, so every call
 * has to hand the argument over, or the function gets no such slots, see enter_empty_handed() in
 * verifier.c.
 */
void bpf_pad_note_entry(struct bpf_verifier_env *env, const struct bpf_verifier_state *st,
			int regno, int idx)
{
	const struct bpf_func_state *callee = st->frame[st->curframe];
	struct bpf_subprog_info *sub = &env->subprog_info[callee->subprogno];
	const struct bpf_reg_state *reg = &st->frame[st->curframe - 1]->regs[regno];
	struct bpf_pad_note *head = pad_note_get(env, sub->start), *note;
	struct bpf_pad_place place;
	struct bpf_pad_ent ent;
	int nr = 0;

	for (note = head; note && !(note->entry && note->src == regno); note = note->next)
		;
	if (head && !note) {
		note = chain_note(env, head);
		if (note) {
			note->entry = true;
			note->src = regno;
		}
	}
	/* not another socket with the id of the reference, see add_ref_cand() */
	add_ref_cand(&place, &nr, reg, &st->refs[idx], BPF_PLACE_REG, regno);
	if (!nr || !slot_ent(env, &ent, st, &st->refs[idx], reg, true) ||
	    !can_release_under_lock(env, st, callee, &ent))
		sub->no_slots |= BIT(BPF_PAD_GROUP_REFS);
	else
		note_fill(sub, note, sub->start, &ent, regno, 0, false);
}

/*
 * The current insn acquired the youngest of refs[]. Record it for the hidden slots. @reg holds the
 * pointer that the release takes: R0, or the argument with the address of the lock or of the object
 * in the stack. The function gets no slots for the group if the argument is in the stack, if the
 * reference was made from another one, which has to be released after it, or if the insn calls
 * bpf_map_lookup_elem(), which acquires only if the map has sockets.
 */
void bpf_pad_note_acquire(struct bpf_verifier_env *env, const struct bpf_reg_state *reg)
{
	const struct bpf_insn *insn = &env->prog->insnsi[env->insn_idx];
	const struct bpf_verifier_state *st = env->cur_state;
	const struct bpf_func_state *frame = st->frame[st->curframe];
	const struct bpf_reference_state *ref = &st->refs[st->acquired_refs - 1];
	struct bpf_subprog_info *sub = &env->subprog_info[frame->subprogno];
	int group = class_group(ref_class(ref));
	struct bpf_pad_ent ent;

	if (reg < &frame->regs[BPF_REG_0] || reg > &frame->regs[BPF_REG_5] ||
	    (ref->type == REF_TYPE_PTR && ref->parent_id) ||
	    (bpf_helper_call(insn) && insn->imm == BPF_FUNC_map_lookup_elem) ||
	    !slot_ent(env, &ent, st, ref, reg, false) ||
	    !can_release_under_lock(env, st, frame, &ent))
		sub->no_slots |= BIT(group);
	else
		note_acquire(env, sub, env->insn_idx, &ent, reg - frame->regs,
			     count_refs(st, frame->entry_refs, st->acquired_refs - 1, group),
			     false, false);
}

/* If @ref is an object in the stack: its first slot, with its address in *@addr. Else NULL. */
static const struct bpf_stack_state *find_obj(const struct bpf_verifier_state *st,
					      const struct bpf_reference_state *ref,
					      struct bpf_reg_state *addr)
{
	int f, i;

	for (f = st->curframe; f >= 0 && !(ref->type & REF_TYPE_LOCK_MASK); f--) {
		for (i = 0; i < bpf_stack_nr_slots(st->frame[f]); i++) {
			if (!slot_is_obj(st->frame[f], i, ref))
				continue;
			*addr = st->frame[f]->regs[BPF_REG_FP];
			addr->var_off = tnum_const(-(i + 1) * BPF_REG_SIZE);
			return bpf_stack_slot(st->frame[f], i);
		}
	}
	return NULL;
}

/* Record that the current insn releases a resource of @group whose pointer is R@reg - @delta */
static void note_release(struct bpf_verifier_env *env, struct bpf_subprog_info *sub, int group,
			 int reg, int delta)
{
	struct bpf_pad_note *note = pad_note_get(env, env->insn_idx);

	if (!note) {
		sub->no_slots |= BIT(group);
		return;
	}
	if (!note->releases) {
		note->releases = true;
		note->group = group;
		note->reg = reg;
		note->delta = delta;
	}
	/* the search for the slot is code: it would run for the reference of a caller too */
	if (note->group != group || note->reg != reg || note->delta != delta || note->for_caller)
		sub->no_slots |= BIT(group) | BIT(note->group);
}

/*
 * The current insn releases refs[@idx] of the current state. Record for the hidden slots which of
 * R1-R5 holds the pointer, so that the insns before the call can find the slot at run time. Only a
 * register that the insn reads counts: a dead one can hold anything in a state that was pruned.
 *
 * A resource of a caller is in no slot of this frame. The call of that caller clears the slot, see
 * took_lock_of_caller() and took_ref_of_caller(), or no function on the stack gets slots for the
 * group. That includes a function that is verified separately, see call_func_on_its_own() in
 * verifier.c: what it releases for its caller belongs to no frame.
 */
void bpf_pad_note_release(struct bpf_verifier_env *env, int idx)
{
	const struct bpf_verifier_state *st = env->cur_state;
	const struct bpf_func_state *frame = st->frame[st->curframe];
	const struct bpf_reference_state *ref = &st->refs[idx];
	struct bpf_subprog_info *sub = &env->subprog_info[frame->subprogno];
	int r, nr = 0, group = class_group(ref_class(ref));
	const struct bpf_stack_state *obj;
	struct bpf_pad_place place = {};
	struct bpf_pad_note *note;
	struct bpf_reg_state addr;

	if (env->pad_releases)
		return;
	if (idx < frame->entry_refs && group == BPF_PAD_GROUP_LOCKS) {
		took_lock_of_caller(env, idx);
		return;
	}
	if (idx < frame->entry_refs) {
		if (took_ref_of_caller(env, idx)) {
			/* no slot of this frame is cleared: it may hold the same object itself */
			note = pad_note_get(env, env->insn_idx);
			if (!note || note->releases)
				sub->no_slots |= BIT(group);
			if (note)
				note->for_caller = true;
		} else {
			bpf_pad_no_slots(env, group);
		}
		released_arg_of_caller(env, idx);
		return;
	}
	obj = find_obj(st, ref, &addr);
	/* irq flags that a lock saved are the second word of its slot */
	if (ref->type == REF_TYPE_IRQ && obj && obj->spilled_ptr.irq.kfunc_class == IRQ_LOCK_KFUNC)
		return;
	for (r = BPF_REG_1; r <= BPF_REG_5 && !nr; r++)
		if (env->insn_aux_data[env->insn_idx].live_regs_before & BIT(r))
			add_cand(&place, &nr, &frame->regs[r], ref, obj ? &addr : NULL,
				 BPF_PLACE_REG, r);
	if (!nr || place.delta != (s16)place.delta)
		sub->no_slots |= BIT(group);
	else
		note_release(env, sub, group, place.at, place.delta);
}

/* The current insn enters a section of @class, or leaves one. It has not changed the state yet. */
void bpf_pad_note_section(struct bpf_verifier_env *env, enum bpf_pad_class class, bool enter)
{
	const struct bpf_verifier_state *st = env->cur_state;
	struct bpf_subprog_info *sub = &env->subprog_info[st->frame[st->curframe]->subprogno];
	struct bpf_pad_ent ent = {
		.ref = -1,
		.class = class,
		.prog_type = st->frame[0]->coro_prog_type,
		.release = release_call(class),
		.nr_cands[0] = 1,
		.cand[0][0] = { .loc = BPF_PLACE_SPILL, .null = true },
	};

	if (enter)
		note_acquire(env, sub, env->insn_idx, &ent, 0, max(frame_sections(st, class), 0),
			     false, false);
	else if (frame_sections(st, class) > 0)
		note_release(env, sub, class, 0, 0);
	else
		left_of_caller(env, class);
}

/*
 * Record in @callee what R1-R5 of @caller hold at the call, as far as bpf_pad_note_return() needs
 * it: a pointer to the stack at a constant offset can be the address of irq flags that the callee
 * saves for its caller. The verifier compares this before it merges two states of the callee: the
 * callee stops reading an argument long before it returns, and a state that had something else in
 * the register must not stand for one that had the address. @caller is NULL for a function that is
 * verified separately.
 */
void bpf_pad_note_args(struct bpf_func_state *callee, const struct bpf_func_state *caller)
{
	const struct bpf_reg_state *reg;
	struct bpf_pad_arg *arg;
	int i;

	memset(callee->call_args, 0, sizeof(callee->call_args));
	for (i = 0; caller && i < MAX_BPF_FUNC_REG_ARGS; i++) {
		reg = &caller->regs[BPF_REG_1 + i];
		arg = &callee->call_args[i];
		if (reg->type != PTR_TO_STACK || !tnum_is_const(reg->var_off) ||
		    (s64)reg->var_off.value != (s16)reg->var_off.value)
			continue;
		arg->stack = true;
		arg->frame = reg->frameno;
		arg->off = reg->var_off.value;
	}
}

/*
 * A call of @subprog out of @caller, a frame of @st, has a pointer in R@regno whose reference
 * @caller holds: its index in refs[], which is what the call can HAND OVER, see the comment at the
 * top. -1 if there is none, or if it is not one that changes frames without more:
 *   - A pointer that can be NULL: nothing is held where it is.
 *   - An object in the stack, a reference that was made from another one, and one that another
 *     one was made from: they are released in the order of refs[].
 *   - @subprog is recursive: the check at its entry takes a frame that holds something for one
 *     that got there by a jump, see check_recursion_guard() in verifier.c.
 */
int bpf_pad_handed_ref(struct bpf_verifier_env *env, const struct bpf_verifier_state *st,
		       const struct bpf_func_state *caller, int subprog, int regno)
{
	const struct bpf_subprog_info *sub = &env->subprog_info[subprog];
	const struct bpf_reg_state *reg = &caller->regs[regno];
	u32 i, idx, end = st->acquired_refs;
	struct bpf_reg_state addr;

	if (!(env->insn_aux_data[sub->start].live_regs_before & BIT(regno)) || sub->recursive ||
	    !reg->id || reg->type == SCALAR_VALUE || type_may_be_null(reg->type))
		return -1;
	/* @caller cannot hand over what a frame below it acquired */
	if (caller->frameno < st->curframe)
		end = st->frame[caller->frameno + 1]->entry_refs;
	for (idx = caller->entry_refs; idx < end; idx++)
		if (st->refs[idx].type == REF_TYPE_PTR && st->refs[idx].id == reg->id)
			break;
	if (idx >= end || st->refs[idx].parent_id || find_obj(st, &st->refs[idx], &addr))
		return -1;
	for (i = 0; i < st->acquired_refs; i++)
		if (ref_is_child(st, i, idx))
			return -1;
	return idx;
}

/* What is known about the lower half of R0 at a return: BPF_RET_ZERO, NONZERO or UNKNOWN */
static u8 ret_class(const struct bpf_reg_state *r0)
{
	if (r0->type != SCALAR_VALUE)
		return BPF_RET_UNKNOWN;
	if (tnum_subreg_is_const(r0->var_off) && !tnum_subreg(r0->var_off).value)
		return BPF_RET_ZERO;
	if (reg_u32_min(r0) > 0 || reg_s32_max(r0) < 0 || reg_s32_min(r0) > 0)
		return BPF_RET_NONZERO;
	return BPF_RET_UNKNOWN;
}

/*
 * The release of a section of @class through a hidden slot, without the offset of the slot. @st is
 * the state that brings it, whose type of program has the release, see get_release().
 */
static void section_ent(struct bpf_pad_ent *ent, const struct bpf_verifier_state *st,
			enum bpf_pad_class class)
{
	*ent = (struct bpf_pad_ent){
		.ref = -1,
		.class = class,
		.prog_type = st->frame[0]->coro_prog_type,
		.release = release_call(class),
		.nr_cands[0] = 1,
		.cand[0][0] = { .loc = BPF_PLACE_SPILL, .null = true },
	};
}

/*
 * The frame @callee of @st returns with the irq flags @ref, which it saved for its caller. Returns
 * the argument register that had their address at the call, with what it had beyond the address in
 * *@delta, or -1. An argument that had the address itself is preferred to one that pointed
 * elsewhere into the same frame, like the address of a guard that contains the flags. Every state
 * that this one stands for had the same in that register, see bpf_pad_note_args().
 */
static int irq_arg(const struct bpf_verifier_state *st, const struct bpf_func_state *callee,
		   const struct bpf_reference_state *ref, int *delta)
{
	const struct bpf_stack_state *obj;
	const struct bpf_pad_arg *arg;
	struct bpf_reg_state addr;
	int k, pass;

	if (ref->type != REF_TYPE_IRQ)
		return -1;
	obj = find_obj(st, ref, &addr);
	if (!obj || obj->spilled_ptr.irq.kfunc_class != IRQ_NATIVE_KFUNC ||
	    addr.frameno >= callee->frameno)
		return -1;
	for (pass = 0; pass < 2; pass++) {
		for (k = 0; k < MAX_BPF_FUNC_REG_ARGS; k++) {
			arg = &callee->call_args[k];
			if (!arg->stack || arg->frame != addr.frameno)
				continue;
			*delta = arg->off - (int)addr.var_off.value;
			if (*delta != (s16)*delta || (!pass && *delta))
				continue;
			return BPF_REG_1 + k;
		}
	}
	return -1;
}

/*
 * The current frame of @st returns to the call at @call_idx in @caller with what it acquired and
 * did not release. @plain: it returns with exit and is no callback. For the hidden slots of the
 * caller the call stands for what the subprog does, like the call of a kfunc. The stores are in the
 * caller, after the call, where only a normal return gets. Here lock(l, &flags) returns 0 with irq
 * flags saved and preemption disabled, or -EBUSY:
 *
 *	*(u64 *)(r10 - 32) = r2		r2 is &flags: the pending word
 *	call lock
 *	if w0 != 0 goto +1
 *	*(u64 *)(r10 - 16) = 1		the slot of the section
 *	if w0 != 0 goto +2
 *	r1 = *(u64 *)(r10 - 32)
 *	*(u64 *)(r10 - 24) = r1		the slot of the irq flags
 *
 * A slot is filled if the subprog returns with one pointer in R0, in one section more, or with irq
 * flags that it saved where an argument of the call points, see irq_arg(). A slot is cleared if the
 * subprog has left a section of the frame, or has released the lock or the irq flags of the frame,
 * or a pointer of the frame that an argument register of the call had, see took_ref_of_caller(). An
 * argument register is dead after the call, so what it had waits over the call in a hidden word of
 * the function, the PENDING WORD.
 *
 * A subprog that returns with something, or releases a pointer, on some returns only has to tell by
 * R0: its lower half is 0 on all returns of one kind and not 0 on all others. Each return is
 * recorded here, and subprog_take_slots() decides when all are known. What a call cannot stand for
 * costs the function its slots for the group: two pointers, an iterator, a lock, or a lock or a
 * section that is released on some returns only.
 */
void bpf_pad_note_return(struct bpf_verifier_env *env, const struct bpf_verifier_state *st,
			 const struct bpf_func_state *caller, int call_idx, bool plain)
{
	const struct bpf_func_state *callee = st->frame[st->curframe];
	const struct bpf_reference_state *ref = &st->refs[callee->entry_refs], *lock = NULL, *ptr = NULL;
	struct bpf_subprog_info *sub = &env->subprog_info[caller->subprogno];
	struct bpf_insn_aux_data *aux = &env->insn_aux_data[call_idx];
	const struct bpf_reg_state *r0 = &callee->regs[BPF_REG_0];
	int i, d, before, delta, arg, nr = st->acquired_refs - callee->entry_refs, in_r0 = 0;
	int nr_locks = 0, nr_refs = 0;
	u8 brings = 0, takes = 0, keeps = 0, cls;
	struct bpf_pad_note *head;
	struct bpf_pad_place place;
	struct bpf_pad_ent ent;

	head = plain ? pad_note_get(env, call_idx) : NULL;
	/*
	 * No store follows this return: the frame is a callback, which returns to its helper, or
	 * it left with unwind_exit. The caller gets no slots for what the frame returns with, nor
	 * for a lock that the frame has released for it. Without memory for the note the return is
	 * not recorded, and the caller gets no slots at all.
	 */
	if (!head) {
		/* the stores after the call would be made from the other returns alone */
		if (plain)
			sub->no_slots |= GENMASK(BPF_PAD_NR_GROUPS - 1, 0);
		for (i = 0; i < BPF_PAD_NR_SECTIONS; i++)
			if (frame_sections(st, i))
				sub_no_slots(sub, BIT(i));
		for (i = 0; i < nr; i++)
			if (!ref_is_hosted(&ref[i]))
				sub_no_slots(sub, BIT(class_group(ref_class(&ref[i]))));
		took_locks_no_slots(env, st, callee->took_locks & BIT(caller->frameno));
		/* the same for a reference that the frame has released for the caller */
		if (callee->took_arg)
			sub_no_slots(sub, BIT(BPF_PAD_GROUP_REFS));
		goto out;
	}
	for (i = 0; i < nr; i++) {
		/* it comes back with nothing that a pad would release */
		if (ref_is_hosted(&ref[i]))
			continue;
		if (class_group(ref_class(&ref[i])) == BPF_PAD_GROUP_LOCKS) {
			lock = &ref[i];
			nr_locks++;
		} else {
			ptr = &ref[i];
			nr_refs++;
		}
	}

	for (i = 0; i < BPF_PAD_NR_SECTIONS; i++) {
		/* the change of the number of sections, and how many the caller had entered */
		d = frame_sections(st, i);
		before = call_sections(callee, i) - call_sections(caller, i);
		if (d == -1 && before > 0) {
			takes |= BIT(i);
			continue;
		}
		keeps |= BIT(i);
		if (d == 1) {
			brings |= BIT(i);
			section_ent(&ent, st, i);
			note_acquire(env, sub, call_idx, &ent, 0, max(before, 0), true, true);
		} else if (d) {
			sub_no_slots(sub, BIT(i));
		}
	}

	arg = nr_locks == 1 ? irq_arg(st, callee, lock, &delta) : -1;
	if (arg >= 0) {
		brings |= BIT(BPF_PAD_GROUP_LOCKS);
		section_ent(&ent, st, BPF_PAD_IRQ);
		ent.cand[0][0].delta = delta;
		note_acquire(env, sub, call_idx, &ent, arg,
			     count_refs(st, caller->entry_refs, callee->entry_refs,
					BPF_PAD_GROUP_LOCKS), true, true);
	} else if (nr_locks) {
		sub_no_slots(sub, BIT(BPF_PAD_GROUP_LOCKS));
	}
	if (callee->took_locks & BIT(caller->frameno))
		takes |= BIT(BPF_PAD_GROUP_LOCKS);
	else
		keeps |= BIT(BPF_PAD_GROUP_LOCKS);
	if (callee->took_arg) {
		takes |= BIT(BPF_PAD_GROUP_REFS);
		/* one register goes to the pending word */
		if (head->take_arg && head->take_arg != callee->took_arg)
			sub->no_slots |= BIT(BPF_PAD_GROUP_REFS);
		head->take_arg = callee->took_arg;
	} else {
		keeps |= BIT(BPF_PAD_GROUP_REFS);
	}

	if (nr_refs == 1 && ptr->type == REF_TYPE_PTR && !ptr->parent_id)
		add_ref_cand(&place, &in_r0, r0, ptr, BPF_PLACE_REG, BPF_REG_0);
	if (in_r0 && slot_ent(env, &ent, st, ptr, r0, true) &&
	    can_release_under_lock(env, st, caller, &ent)) {
		note_acquire(env, sub, call_idx, &ent, BPF_REG_0,
			     count_refs(st, caller->entry_refs, callee->entry_refs,
					BPF_PAD_GROUP_REFS), true, false);
	} else {
		if (nr_refs)
			sub->no_slots |= BIT(BPF_PAD_GROUP_REFS);
		aux->call_brings_nothing |= !reg_is_null(r0);
	}

	cls = ret_class(r0);
	for (i = 0; i < BPF_PAD_NR_GROUPS; i++) {
		if (brings & BIT(i))
			head->hold_r0[i] |= cls;
		else
			head->nohold_r0[i] |= cls;
	}
	/* two bits: one that is not known is both */
	if (cls == BPF_RET_UNKNOWN)
		cls = BPF_RET_ZERO | BPF_RET_NONZERO;
	if (takes & BIT(BPF_PAD_GROUP_REFS))
		head->take_r0 |= cls;
	else
		head->keep_r0 |= cls;
	head->takes |= takes;
	head->keeps |= keeps;
out:
	if (aux->call_brings_nothing && insn_acquires(aux, BPF_PAD_GROUP_REFS))
		sub->no_slots |= BIT(BPF_PAD_GROUP_REFS);
}

/* Does the pad test the location of @ent for 0 before the release? */
static bool ent_is_tested(const struct bpf_pad_ent *ent)
{
	return !ent->always || ent->cand[0][0].maybe_null;
}

/* The insn of a pad that skips a release when it finds 0, see load_handle() */
static bool is_handle_test(const struct bpf_insn *insn)
{
	return insn->code == (BPF_JMP | BPF_JEQ | BPF_K) && !insn->imm;
}

/*
 * Emit the insns that load into R@reg the pointer that is at @place. With @test the pad jumps if
 * the location has 0, and the caller sets the offset of the jump, see is_handle_test(). The test
 * comes before the constant offset of the location is subtracted.
 * For a pointer in a coroutine frame the pad follows the pointers to the slot, and with @test each
 * of them is tested like the pointer: a state that does not hold the resource may have a 0
 * anywhere on the way, see walk_place().
 * Returns the number of insns.
 */
static int load_handle(struct bpf_verifier_env *env, struct bpf_insn *buf,
		       struct bpf_insn_aux_data *aux, int reg, const struct bpf_pad_place *place,
		       bool test)
{
	const struct bpf_map *map;
	int i, n = 0, from = reg;
	u64 addr = 0;

	switch (place->loc) {
	case BPF_PLACE_REG:
		/* the first load of the way to a coroutine frame reads through the register */
		if (place->hops)
			from = place->at;
		else
			buf[n++] = BPF_MOV64_REG(reg, place->at);
		break;
	case BPF_PLACE_SPILL:
		buf[n++] = BPF_LDX_MEM(BPF_DW, reg, BPF_REG_FP, place->at);
		break;
	case BPF_PLACE_MAP_VALUE:
		/* what check_and_resolve_insns() makes of such an insn */
		map = env->used_maps[place->at];
		map->ops->map_direct_value_addr(map, &addr, -place->delta);
		addr -= place->delta;
		aux[n].map_index = place->at;
		aux[n].map_off = -place->delta;
		buf[n++] = BPF_RAW_INSN(BPF_LD | BPF_DW | BPF_IMM, reg, BPF_PSEUDO_MAP_VALUE, 0,
					(u32)addr);
		buf[n++] = BPF_RAW_INSN(0, 0, 0, 0, addr >> 32);
		return n;
	case BPF_PLACE_IMM:
		buf[n++] = BPF_MOV64_IMM(reg, place->delta);
		return n;
	}
	for (i = 0; i < place->hops; i++) {
		if (test)
			buf[n++] = BPF_JMP_IMM(BPF_JEQ, from, 0, 0);
		buf[n++] = BPF_LDX_MEM(BPF_DW, reg, from, place->hop[i]);
		from = reg;
	}
	if (test)
		buf[n++] = BPF_JMP_IMM(BPF_JEQ, reg, 0, 0);
	if (place->delta)
		buf[n++] = BPF_ALU64_IMM(BPF_ADD, reg, -place->delta);
	return n;
}

/*
 * The order of the releases in a pad. Few functions may be called under a lock, and a release may
 * sleep. So locks and irq flags go first, then the pad leaves the sections, and pointers and
 * objects go last. An iterator that RCU protects goes before all of them, under the locks of the
 * frame: a section or irq flags may be all that protects it, see in_rcu_cs().
 * The hidden slots of RCU and of preemption are entries of the locks' turn: after the irq flags,
 * see plan_take_slots().
 * The sections are left in one order, RCU, preemption, bottom halves, whether the plan counts them
 * or hidden slots tell, and those of the callers are entered again in the order bottom halves,
 * RCU, preemption. Bottom halves go on and off outside of preemption then: on PREEMPT_RT that is
 * the reverse of the program's order, which turns them with preemption on only, and elsewhere it
 * is an order that the program may take as well, see bpf_pad_visit(). Their slots have a turn of
 * their own for that, after the sections that the plan counts.
 */
enum pad_turn {
	/* the sections of the callers that the frame left are entered after all four */
	PAD_TURN_RCU_ITERS,
	PAD_TURN_LOCKS,
	/* here the pad leaves the sections that it counts, see bpf_pad_insns() */
	PAD_TURN_BH,
	PAD_TURN_POINTERS,
};

static enum pad_turn release_turn(const struct bpf_pad_ent *ent)
{
	if (ent->rcu)
		return PAD_TURN_RCU_ITERS;
	if (ent->class == BPF_PAD_BH)
		return PAD_TURN_BH;
	return ent->class < BPF_PAD_REF ? PAD_TURN_LOCKS : PAD_TURN_POINTERS;
}

/*
 * Returns how many sections of @class the pad of @plan leaves before it releases pointers: those
 * that the frame entered, and those of its callers if a release may sleep
 */
static int pad_leaves(const struct bpf_pad_plan *plan, enum bpf_pad_class class)
{
	return max(plan->sections[class], 0) + plan->outside[class];
}

/*
 * Returns how many sections of @class the pad of @plan enters after the pointers: those of its
 * callers that the frame left, and those that the pad left for a release that may sleep
 */
static int pad_enters(const struct bpf_pad_plan *plan, enum bpf_pad_class class)
{
	return max(-plan->sections[class], 0) + plan->outside[class];
}

/* Emit the releases of @plan whose turn it is, the last one first. Returns the number of insns. */
static int release_ents(struct bpf_verifier_env *env, const struct bpf_pad_plan *plan,
			enum pad_turn turn, struct bpf_insn *buf, struct bpf_insn_aux_data *aux)
{
	const struct bpf_pad_ent *ent;
	int i, j, arg, first, n = 0;

	for (i = plan->nr_ents - 1; i >= 0; i--) {
		ent = &plan->ents[i];
		if (release_turn(ent) != turn)
			continue;
		first = n;
		for (arg = 0; arg < BPF_PAD_MAX_ARGS && ent->nr_cands[arg]; arg++)
			n += load_handle(env, &buf[n], &aux[n], BPF_REG_1 + arg, &ent->cand[arg][0],
					 !arg && ent_is_tested(ent));
		if (is_obj_drop(&ent->release))
			aux[n].kptr_struct_meta = btf_find_struct_meta(env->prog->aux->btf,
								       ent->obj_type);
		/* a helper is that of the type which get_release() asked for, see the fixups */
		aux[n].helper_prog_type = ent->prog_type;
		buf[n++] = ent->release;
		/* each test of the first argument skips the call */
		for (j = first; ent_is_tested(ent) && j < n - 1; j++)
			if (is_handle_test(&buf[j]))
				buf[j].off = n - j - 1;
	}
	return n;
}

/*
 * Does a pad of @subprog tell the struct_ops that the program was cancelled, see
 * bpf_prog_report_cancelled()? Only a pad that ends the invocation with exit does, at every kind of
 * site: in the main program, and in an async callback that cannot leave with cancel_exit.
 *
 * An async callback that may have a caller in the program has pads that end in cancel_exit and
 * cannot tell who called. There cancel_exit itself reports when it returns to the kernel, see
 * bpf_prog_cancelled_to_kernel(). The exception callback does not report: the pad of the main
 * program that calls it has reported already.
 */
static bool pad_reports(const struct bpf_verifier_env *env, int subprog)
{
	const struct bpf_struct_ops *st_ops = env->prog->aux->st_ops;
	const struct bpf_subprog_info *sub = &env->subprog_info[subprog];

	if (!st_ops || !st_ops->cancelled || sub->is_exception_cb)
		return false;
	return !subprog || (sub->is_async_cb && !sub->bail_unwinds);
}

/*
 * Does the pad of a site of @kind in @subprog pass R2 on with R0, see bpf_pad_passes_on()? Only in
 * a subprog that returns two registers. Its other pads leave with 0 in R2.
 */
bool bpf_pad_passes_r2(struct bpf_verifier_env *env, int subprog, enum bpf_site_kind kind)
{
	return bpf_pad_passes_on(env, subprog, kind) && bpf_ret_reg_pair(env, subprog);
}

/* Does the pad of @plan keep the value in the value word, because its calls clobber R0? */
static bool plan_saves_value(struct bpf_verifier_env *env, const struct bpf_pad_plan *plan,
			     int subprog)
{
	return (bpf_site_has_value(env, subprog, plan->kind) ||
		bpf_pad_passes_on(env, subprog, plan->kind)) &&
	       (plan->nr_ents || plan->sections[BPF_PAD_RCU] || plan->sections[BPF_PAD_PREEMPT] ||
		plan->sections[BPF_PAD_BH] || pad_reports(env, subprog));
}


/*
 * Emit the insns of the pad of @plan, a site in @subprog, except the last one, which leaves the
 * frame. The main pass does not see these insns, so the aux data that later passes look up for them
 * goes to @aux, one element per insn. Returns the number of insns, at most BPF_PAD_MAX_INSNS.
 */
int bpf_pad_insns(struct bpf_verifier_env *env, const struct bpf_pad_plan *plan, int subprog,
		  struct bpf_insn *buf, struct bpf_insn_aux_data *aux)
{
	struct bpf_insn ld_aux[2] = { BPF_LD_IMM64(BPF_REG_1, (long)env->prog->aux) };
	int value_off = env->subprog_info[subprog].value_off;
	int src = bpf_site_value_reg(plan->kind), dst = BPF_REG_0;
	bool passes_on = bpf_pad_passes_on(env, subprog, plan->kind);
	bool pair = bpf_pad_passes_r2(env, subprog, plan->kind);
	int class, i, n = 0;

	/* the main program hands the value to the exception callback */
	if (!subprog && env->exception_callback_subprog)
		dst = BPF_REG_1;
	if (plan_saves_value(env, plan, subprog)) {
		buf[n++] = BPF_STX_MEM(BPF_DW, BPF_REG_FP, src, value_off);
		if (pair)
			buf[n++] = BPF_STX_MEM(BPF_DW, BPF_REG_FP, BPF_REG_2,
					       value_off + BPF_REG_SIZE);
	}
	n += release_ents(env, plan, PAD_TURN_RCU_ITERS, &buf[n], &aux[n]);
	n += release_ents(env, plan, PAD_TURN_LOCKS, &buf[n], &aux[n]);
	for (class = 0; class < BPF_PAD_NR_SECTIONS; class++)
		for (i = 0; i < pad_leaves(plan, class); i++)
			buf[n++] = release_call(class);
	n += release_ents(env, plan, PAD_TURN_BH, &buf[n], &aux[n]);
	n += release_ents(env, plan, PAD_TURN_POINTERS, &buf[n], &aux[n]);
	/*
	 * The sections of the callers: last, a release of a pointer may sleep. Bottom halves ahead
	 * of the others, the other way round than the pad left them, see enum pad_turn.
	 */
	for (i = 0; i < pad_enters(plan, BPF_PAD_BH); i++)
		buf[n++] = enter_call(BPF_PAD_BH);
	for (class = 0; class < BPF_PAD_BH; class++)
		for (i = 0; i < pad_enters(plan, class); i++)
			buf[n++] = enter_call(class);
	if (pad_reports(env, subprog)) {
		buf[n++] = ld_aux[0];
		buf[n++] = ld_aux[1];
		buf[n++] = BPF_EMIT_KERNEL_CALL(bpf_prog_report_cancelled);
	}
	if (plan_saves_value(env, plan, subprog)) {
		buf[n++] = BPF_LDX_MEM(BPF_DW, dst, BPF_REG_FP, value_off);
		if (pair)
			buf[n++] = BPF_LDX_MEM(BPF_DW, BPF_REG_2, BPF_REG_FP,
					       value_off + BPF_REG_SIZE);
	} else if (passes_on) {
		/* no call: R0 and R2 are what unwind_exit left */
	} else if (!bpf_site_has_value(env, subprog, plan->kind)) {
		buf[n++] = BPF_MOV64_IMM(dst, bpf_cancelled_retval(env));
	} else if (src != dst) {
		buf[n++] = BPF_MOV64_REG(dst, src);
	}
	/*
	 * R2 is 0 at every cancel_exit, so that the code after a cancel_goto reads nothing of the
	 * cancelled frame. Every other pad of a subprog that returns two registers also clears R2,
	 * unless it passes R2 on.
	 */
	if (bpf_pad_cancel_exits(env, subprog, plan->kind) ||
	    (!pair && bpf_ret_reg_pair(env, subprog)))
		buf[n++] = BPF_MOV64_IMM(BPF_REG_2, 0);
	return n;
}

/* Is the release of @ent the first call of the pad of @plan? See bpf_pad_insns(). */
static bool released_first(const struct bpf_pad_plan *plan, const struct bpf_pad_ent *ent)
{
	const struct bpf_pad_ent *other;
	int i;

	for (i = 0; i < plan->nr_ents; i++) {
		other = &plan->ents[i];
		if (release_turn(other) < release_turn(ent) ||
		    (release_turn(other) == release_turn(ent) && other > ent))
			return false;
	}
	/* the pad leaves the sections that it counts before these turns, see bpf_pad_insns() */
	if (release_turn(ent) < PAD_TURN_BH)
		return true;
	for (i = 0; i < BPF_PAD_NR_SECTIONS; i++)
		if (pad_leaves(plan, i))
			return false;
	return true;
}

/*
 * Decide how the pad of @plan tells whether @ent is held, see the comment at the top of this file,
 * and put the candidate that the pad uses first. Returns 0 or why the pad cannot be generated.
 */
static int settle_ent(struct bpf_verifier_env *env, const struct bpf_pad_plan *plan,
		      struct bpf_pad_ent *ent)
{
	struct bpf_pad_place *cand = ent->cand[0];
	int i;

	for (i = 0; i < ent->nr_cands[0] && !ent->always && !cand[i].null; i++)
		;
	if (i == ent->nr_cands[0])
		return BPF_CONFLICT_NOT_ALWAYS_HELD;
	swap(cand[0], cand[i]);
	if (place_is_caller_saved(&cand[0]) && !released_first(plan, ent))
		return BPF_CONFLICT_CALLER_SAVED;
	/* R1 is loaded first */
	if (ent->nr_cands[1] && place_is_caller_saved(&ent->cand[1][0]))
		return BPF_CONFLICT_CALLER_SAVED;
	return get_release(env, &ent->release, ent->prog_type);
}

/* All states have reached the site of @plan. Returns 0 or why its pad cannot be generated. */
static int settle_plan(struct bpf_verifier_env *env, struct bpf_pad_plan *plan)
{
	int i, class, type, err = plan->conflict;
	struct bpf_insn release;

	if (!err && plan->sections_differ)
		err = BPF_CONFLICT_SECTIONS_DIFFER;
	err = err ?: plan->no_place;
	err = err ?: plan->no_irq_place;
	for (i = 0; !err && i < plan->nr_ents; i++)
		err = settle_ent(env, plan, &plan->ents[i]);
	/*
	 * A pointer that had no location is released through its hidden slot. In a state that had
	 * such a pointer the pad could not sleep, so no release of the pad may sleep.
	 */
	for (i = 0; !err && plan->no_place_atomic && i < plan->nr_ents; i++)
		if (plan->ents[i].class >= BPF_PAD_REF && call_sleeps(env, &plan->ents[i].release))
			err = BPF_CONFLICT_NO_RELEASE;
	for (class = 0; !err && class < BPF_PAD_NR_SECTIONS; class++) {
		/* only a program of some types has the kfuncs of bottom halves */
		type = class == BPF_PAD_BH ? plan->prog_type : 0;
		release = release_call(class);
		if (pad_leaves(plan, class))
			err = get_release(env, &release, type);
		release = enter_call(class);
		if (!err && pad_enters(plan, class))
			err = get_release(env, &release, type);
	}
	return err;
}

/*
 * Is the pad the only way to continue at the site of @plan? It is not at an access to arena, which
 * can be skipped when it faults, nor at a may_goto of the program, which can jump where the program
 * says. That is what they do in a function whose frames cannot be cancelled, which is marked
 * 'stuck': for example the callback of a helper that has no unwind label. A call has another way
 * too if its callees were cancelled at such insns only.
 */
bool bpf_pad_must_unwind(struct bpf_verifier_env *env, const struct bpf_pad_plan *plan)
{
	const struct bpf_subprog_info *sub;
	int s;

	if (!bpf_site_is_call(plan->kind))
		return plan->kind != BPF_SITE_FAULT && plan->kind != BPF_SITE_MAY_GOTO;
	/*
	 * The continuation of a parked coroutine frame leaves with cancel_exit where the kernel
	 * cancels it, see bpf_pad_note_external(): it did not do what it was verified to do, and
	 * nothing continues after its call.
	 */
	if (plan->external)
		return true;
	/* the callees came back cancelled or with unwind_exit, by the kind of the site */
	bpf_pad_for_each_callee(plan, s) {
		sub = &env->subprog_info[s];
		if (bpf_site_is_cancel(plan->kind) ? sub->must_cancel : sub->must_unwind)
			return true;
	}
	return false;
}

/*
 * Compute 'must_unwind' and 'must_cancel' of the subprogs again from the records of their calls:
 * the main pass can find a site in a callee after it has cancelled the callers. Callees come first,
 * and callx and a cycle of calls need more rounds.
 */
int bpf_pads_must_unwind(struct bpf_verifier_env *env)
{
	struct bpf_subprog_info *sub;
	const struct bpf_pad_plan *plan;
	bool changed, must, must_cancel;
	int i, k, err;

	do {
		changed = false;
		err = bpf_add_cost_and_check(env, env->prog->len, BPF_COST_SCAN);
		if (err)
			return err;
		for (k = 0; k < env->subprog_cnt; k++) {
			sub = &env->subprog_info[env->subprog_topo_order[k]];
			must = sub->must_unwind;
			must_cancel = sub->must_cancel;
			for (i = sub->start; i < sub[1].start && !(must && must_cancel); i++) {
				for (plan = env->insn_aux_data[i].pad_plans; plan; plan = plan->next) {
					if (!bpf_site_is_call(plan->kind) ||
					    !bpf_pad_must_unwind(env, plan))
						continue;
					if (bpf_site_is_cancel(plan->kind))
						must_cancel = true;
					else
						must = true;
				}
			}
			changed |= must != sub->must_unwind || must_cancel != sub->must_cancel;
			sub->must_unwind = must;
			sub->must_cancel = must_cancel;
		}
	} while (changed);
	return 0;
}

static const char * const site_kind[] = {
	[BPF_SITE_GUARD]		= "may_goto",
	[BPF_SITE_RECURSION]		= "recursion check",
	[BPF_SITE_CALL]			= "call",
	[BPF_SITE_FAULT]		= "arena access",
	[BPF_SITE_THROW]		= "bpf_throw",
	[BPF_SITE_MAY_GOTO]		= "may_goto of the program",
	[BPF_SITE_CANCEL_CALL]		= "call",
};

/* A bit of 'left_at' that is no kind of site: the subprog has an unwind_exit of the program */
#define LEFT_AT_UNWIND_EXIT	BIT(15)
/*
 * Another: the kernel cancelled what is not the program's, the continuation of a parked coroutine
 * frame, see bpf_pad_note_external()
 */
#define LEFT_AT_EXTERNAL	BIT(14)

/*
 * Returns the bits of @kinds, 'left_at' of a callee, that count at the call of @plan: the sites of
 * a cancellation, or LEFT_AT_UNWIND_EXIT if the record is for the program's own unwinding
 */
static u16 kinds_of_plan(const struct bpf_pad_plan *plan, u16 kinds)
{
	return plan->kind == BPF_SITE_CANCEL_CALL ? kinds & ~LEFT_AT_UNWIND_EXIT
						  : kinds & LEFT_AT_UNWIND_EXIT;
}

/*
 * Compute 'left_at' of each subprog: the kinds of site at which the program leaves it, in the
 * subprog itself and in the callees that come back to its calls, as bits by enum bpf_site_kind. The
 * main pass records them as states leave, see bpf_pad_note_left(). This computes them again from
 * the sites that the program keeps. Callees come first, as in bpf_pads_must_unwind().
 */
static int sites_of_subprogs(struct bpf_verifier_env *env)
{
	const struct bpf_insn_aux_data *aux = env->insn_aux_data;
	const struct bpf_pad_plan *plan;
	struct bpf_subprog_info *sub;
	int i, k, s, c, err;
	bool changed;
	u16 kinds;

	for (s = 0; s < env->subprog_cnt; s++) {
		sub = &env->subprog_info[s];
		sub->left_at = sub->can_unwind && s ? LEFT_AT_UNWIND_EXIT : 0;
	}
	do {
		changed = false;
		err = bpf_add_cost_and_check(env, env->prog->len, BPF_COST_SCAN);
		if (err)
			return err;
		for (k = 0; k < env->subprog_cnt; k++) {
			sub = &env->subprog_info[env->subprog_topo_order[k]];
			kinds = sub->left_at;
			for (i = sub->start; i < sub[1].start; i++) {
				if (aux[i].loop_guard)
					kinds |= BIT(BPF_SITE_GUARD);
				if (aux[i].fault_empty && !aux[i].fault_skips)
					kinds |= BIT(BPF_SITE_FAULT);
				for (plan = aux[i].pad_plans; plan; plan = plan->next) {
					if (!plan->used)
						continue;
					if (!bpf_site_is_call(plan->kind)) {
						kinds |= BIT(plan->kind);
						continue;
					}
					bpf_pad_for_each_callee(plan, c)
						kinds |= kinds_of_plan(plan,
								       env->subprog_info[c].left_at);
					/* wherever the kernel cancels what is not the program's */
					if (plan->external)
						kinds |= LEFT_AT_EXTERNAL;
				}
			}
			changed |= kinds != sub->left_at;
			sub->left_at = kinds;
		}
	} while (changed);
	return 0;
}

/*
 * Returns the kinds of site at which the callees that came back to the call of @plan leave. The
 * main pass asks before sites_of_subprogs() has run, so the program's unwind_exit is added here.
 */
static u16 sites_below(struct bpf_verifier_env *env, const struct bpf_pad_plan *plan)
{
	u16 kinds = 0;
	int s;

	bpf_pad_for_each_callee(plan, s) {
		kinds |= env->subprog_info[s].left_at;
		if (env->subprog_info[s].can_unwind)
			kinds |= LEFT_AT_UNWIND_EXIT;
	}
	if (plan->external)
		kinds |= LEFT_AT_EXTERNAL;
	return kinds_of_plan(plan, kinds);
}

/*
 * Log why the call of @plan at insn @i is a site: the kinds of site at which its callees leave. The
 * line goes before the line of the error, which ends the log.
 */
static void print_sites_below(struct bpf_verifier_env *env, int i, const struct bpf_pad_plan *plan)
{
	u16 kinds;
	int k;

	if (!bpf_site_is_call(plan->kind))
		return;
	kinds = sites_below(env, plan);
	verbose(env, "what the call at %d calls is left at:", i);
	for (k = 0; k <= BPF_SITE_MAY_GOTO; k++)
		if (kinds & BIT(k))
			verbose(env, " %s%s", site_kind[k], kinds >> (k + 1) ? "," : "");
	if (kinds & LEFT_AT_EXTERNAL)
		verbose(env, " a parked coro_frame");
	if (kinds & LEFT_AT_UNWIND_EXIT)
		verbose(env, " unwind_exit");
	verbose(env, "\n");
}

/* The frame at the site of @plan cannot be cancelled, so there is no pad to generate */
static bool plan_is_stuck(const struct bpf_pad_plan *plan)
{
	return plan->conflict == BPF_CONFLICT_CANNOT_UNWIND ||
	       plan->conflict == BPF_CONFLICT_NO_EXIT;
}

/*
 * Is the conflict of @plan an error? It is one at every site. No state took the jump of a may_goto
 * of the program, so a prog that goes on there was not verified. A prog that goes on from an
 * access that faulted was verified, but then a prog that loads would not tell which of its faults
 * end it. The conflict is no error where the frame cannot unwind and the site has another way out,
 * see bpf_pad_must_unwind(): what comes back to a call there is stuck, see bpf_pad_skip_faults().
 */
static bool plan_rejects(struct bpf_verifier_env *env, const struct bpf_pad_plan *plan)
{
	return plan->conflict && (bpf_pad_must_unwind(env, plan) || !plan_is_stuck(plan));
}

/*
 * Does an insn of @sub acquire an iterator or a dynptr? If none does, a reference of its frame that
 * has no location is always a pointer, and the hidden slot of the call that returned it holds it.
 * Otherwise it can stand for an object in the stack that the program has overwritten.
 */
static bool acquires_stack_obj(struct bpf_verifier_env *env, const struct bpf_subprog_info *sub)
{
	const struct bpf_pad_note *note;
	int i;

	for (i = sub->start; i < sub[1].start; i++)
		for (note = env->insn_aux_data[i].pad_note; note; note = note->next)
			if (note->acquires && note->ent.class > BPF_PAD_REF)
				return true;
	return false;
}

/*
 * Returns the groups for which the pad of @plan needs hidden slots: it cannot tell whether a
 * resource is held, or it has no location for it. Slots are stores on the normal path, so a site
 * that the program does not keep asks for none. @all_ptrs: see acquires_stack_obj().
 */
static u8 plan_needs_slots(struct bpf_verifier_env *env, const struct bpf_pad_plan *plan,
			   bool all_ptrs)
{
	u8 groups = plan->sections_differ;
	int i, err;

	if (!plan->used || plan->conflict)
		return 0;
	if (plan->no_place && all_ptrs)
		groups |= BIT(BPF_PAD_GROUP_REFS);
	if (plan->no_irq_place)
		groups |= BIT(BPF_PAD_GROUP_LOCKS);
	for (i = 0; i < plan->nr_ents; i++) {
		err = settle_ent(env, plan, &plan->ents[i]);
		if (err == BPF_CONFLICT_NOT_ALWAYS_HELD || err == BPF_CONFLICT_CALLER_SAVED)
			groups |= BIT(class_group(plan->ents[i].class));
	}
	return groups;
}

/*
 * Is the pad of @plan impossible because of a reference, BPF_PAD_GROUP_REFS: no location holds the
 * pointer, or nothing tells whether it is held? 'no_place' is always about a pointer. Otherwise the
 * reason is that of the first release at which settle_plan() stopped. A frame that holds more than
 * a pad releases counts too: it holds one reference less if its call hands a pointer over.
 */
static bool conflict_of_ref(struct bpf_verifier_env *env, const struct bpf_pad_plan *plan)
{
	int i;

	switch (plan->conflict) {
	case BPF_CONFLICT_TOO_MUCH:
		return true;
	case BPF_CONFLICT_NO_PLACE:
		return plan->no_place;
	case BPF_CONFLICT_CALLER_SAVED:
		if (plan->no_place)
			return true;
		fallthrough;
	case BPF_CONFLICT_NOT_ALWAYS_HELD:
		for (i = 0; i < plan->nr_ents; i++)
			if (settle_ent(env, plan, &plan->ents[i]) == plan->conflict)
				return class_group(plan->ents[i].class) == BPF_PAD_GROUP_REFS;
		return false;
	default:
		return false;
	}
}

/* The slot of bpf_res_spin_lock_irqsave() has a second word, for the irq flags */
static int slot_words(const struct bpf_pad_note *note)
{
	return note->ent.class == BPF_PAD_RES_LOCK_IRQ ? 2 : 1;
}

/* Does the pad of @plan run in a frame that has set up its hidden slots? */
static bool plan_has_slots(const struct bpf_pad_plan *plan)
{
	return plan->kind != BPF_SITE_RECURSION && !plan->conflict;
}

/* Does @plan have room for @slots releases instead of those that it has of @group? */
static bool plan_has_room(const struct bpf_pad_plan *plan, int group, int slots)
{
	int i;

	for (i = 0; i < plan->nr_ents; i++)
		slots += class_group(plan->ents[i].class) != group;
	return slots <= BPF_PAD_MAX_ENTS;
}

/*
 * Make the pad of @plan release what the frame holds of @group through the hidden slots of the @nr
 * calls in @notes, and in no other way. Each slot becomes a release that is tested for 0. To fit
 * the order of enum pad_turn, the slots of sections go before all other releases, those of
 * references after them, and those of locks and irq flags last. @all_ptrs: the slots hold every
 * reference of the frame. Returns 0 or -ENOMEM.
 */
static int plan_take_slots(struct bpf_pad_plan *plan, int group, struct bpf_pad_note **notes,
			   int nr, bool all_ptrs)
{
	struct bpf_pad_ent new, *ent;
	int i, k, pos = 0;

	for (i = 0, k = 0; i < plan->nr_ents; i++)
		if (class_group(plan->ents[i].class) != group)
			plan->ents[k++] = plan->ents[i];
	plan->nr_ents = k;
	if (group < BPF_PAD_NR_SECTIONS) {
		plan->sections[group] = 0;
		plan->sections_differ &= ~BIT(group);
	}
	if (all_ptrs)
		plan->no_place = 0;
	if (group == BPF_PAD_GROUP_LOCKS) {
		plan->no_irq_place = 0;
		pos = plan->nr_ents;
	}
	while (group == BPF_PAD_GROUP_REFS && pos < plan->nr_ents &&
	       plan->ents[pos].class < BPF_PAD_NR_SECTIONS)
		pos++;
	for (i = 0; i < nr; i++) {
		for (k = 0; k < notes[i]->nr_slots; k++) {
			new = notes[i]->ent;
			new.cand[0][0].at = notes[i]->off - k * BPF_REG_SIZE;
			if (slot_words(notes[i]) == 2)
				new.cand[1][0].at = notes[i]->off - BPF_REG_SIZE;
			ent = add_ent(plan, &new, pos++);
			if (!ent)
				return -ENOMEM;
			ent->always = false;
			ent->cand[0][0].null = true;
		}
	}
	return 0;
}

/*
 * Can the calls of @a and @b share a hidden slot? A frame with slots for locks holds one lock or
 * one set of irq flags at a time, see note_fill(), so two calls that acquire the same kind never
 * need a slot at the same time. The same holds for the sections of a class if no call enters one
 * while the frame is in one. A function that takes a lock at sixteen calls has one slot for it.
 */
static bool notes_share_slot(const struct bpf_pad_note *a, const struct bpf_pad_note *b)
{
	int group = class_group(a->ent.class);

	if (group == BPF_PAD_GROUP_REFS || a->held || b->held)
		return false;
	return same_release(&a->ent, &b->ent) &&
	       a->ent.cand[0][0].delta == b->ent.cand[0][0].delta;
}

/*
 * Give subprog @s hidden slots for all that it acquires of @group. A call outside of a loop gets
 * one slot. A call in a loop can run again while the frame holds what it acquired before, so it
 * gets one slot more than the frame holds of the group when it gets there. Returns 1, 0 if the
 * subprog cannot have the slots, or a negative errno.
 */
static int subprog_take_slots(struct bpf_verifier_env *env, int s, int group)
{
	struct bpf_subprog_info *sub = &env->subprog_info[s];
	struct bpf_insn_aux_data *aux = env->insn_aux_data;
	struct bpf_pad_note *head, *note, *notes[BPF_PAD_MAX_ENTS];
	bool all_ptrs = group == BPF_PAD_GROUP_REFS && !acquires_stack_obj(env, sub);
	int i, k, err, nr = 0, slots = 0, words = 0, pend_off = 0;
	struct bpf_pad_plan *plan;
	u8 hold, nohold;

	for (i = sub->start; i < sub[1].start; i++) {
		head = aux[i].pad_note;
		/* a lock or section was released on some returns only: no store fits all returns */
		if (head && (head->takes & head->keeps & BIT(group)) && group != BPF_PAD_GROUP_REFS)
			return 0;
		/* a pointer that the call had in a register: R0 has to tell */
		if (head && (head->takes & BIT(group)) && group == BPF_PAD_GROUP_REFS) {
			if (sub->arg_refs_differ)
				return 0;
			if (!(head->keeps & BIT(group)))
				head->take_cond = BPF_PAD_ALWAYS;
			else if (head->take_r0 == BPF_RET_ZERO && head->keep_r0 == BPF_RET_NONZERO)
				head->take_cond = BPF_PAD_IF_ZERO;
			else if (head->take_r0 == BPF_RET_NONZERO && head->keep_r0 == BPF_RET_ZERO)
				head->take_cond = BPF_PAD_IF_NONZERO;
			else
				return 0;
			/* the pending word has the address of the irq flags over this call */
			for (note = head; note; note = note->next)
				if (note->by_callee && note->ent.class == BPF_PAD_IRQ)
					return 0;
			pend_off = -1;
		}
		for (note = head; note; note = note->next) {
			if (!note->acquires || class_group(note->ent.class) != group)
				continue;
			err = get_release(env, &note->ent.release, note->ent.prog_type);
			if (err)
				return min(err, 0);
			/* when does the subprog return with it? See bpf_pad_note_return(). */
			hold = head->hold_r0[group];
			nohold = head->nohold_r0[group];
			if (!note->by_callee || !nohold)
				note->cond = BPF_PAD_ALWAYS;
			else if (hold == BPF_RET_ZERO && nohold == BPF_RET_NONZERO)
				note->cond = BPF_PAD_IF_ZERO;
			else if (hold == BPF_RET_NONZERO && nohold == BPF_RET_ZERO)
				note->cond = BPF_PAD_IF_NONZERO;
			else
				return 0;
			/* the address of irq flags waits in the pending word over the call */
			if (note->by_callee && note->ent.class == BPF_PAD_IRQ)
				pend_off = -1;
			note->nr_slots = bpf_loop_at_index(env, i) < 0 ? 1 : 1 + note->held;
			for (k = 0; k < nr && !notes_share_slot(notes[k], note); k++)
				;
			if (k < nr) {
				note->off = notes[k]->off;
				continue;
			}
			if (nr == BPF_PAD_MAX_ENTS)
				return 0;
			notes[nr++] = note;
			note->off = -(int)bpf_stack_depth_with_slots(sub) -
				    (words + 1) * BPF_REG_SIZE;
			slots += note->nr_slots;
			words += note->nr_slots * slot_words(note);
		}
	}
	if (!nr)
		return 0;
	/* one pending word per function: it is written before a call and read after it */
	if (pend_off)
		pend_off = sub->pend_off ?:
			   -(int)bpf_stack_depth_with_slots(sub) - ++words * BPF_REG_SIZE;
	for (i = sub->start; i < sub[1].start; i++)
		for (plan = aux[i].pad_plans; plan; plan = plan->next)
			if (plan->used && plan_has_slots(plan) &&
			    !plan_has_room(plan, group, slots))
				return 0;
	sub->hidden_words += words;
	err = bpf_hidden_slots_fit(env);
	if (err <= 0) {
		sub->hidden_words -= words;
		return err;
	}
	if (pend_off)
		sub->pend_off = pend_off;
	for (i = sub->start; i < sub[1].start; i++) {
		for (plan = aux[i].pad_plans; plan; plan = plan->next) {
			/* the program does not have its site */
			if (plan_has_slots(plan) && !plan_has_room(plan, group, slots))
				plan->conflict = BPF_CONFLICT_SLOTS_FULL;
			err = plan_has_slots(plan) ?
			      plan_take_slots(plan, group, notes, nr, all_ptrs) : 0;
			charge_plan(env, plan);
			if (err)
				return err;
		}
	}
	sub->slots |= BIT(group);
	return 1;
}

/*
 * Hidden slots are the fallback: a subprog gets them for the groups that one of its sites needs
 * them for, see plan_needs_slots(). The release of a slot can become the first call of a pad, which
 * is the only call that R0-R5 serve, so ask again after each group. A subprog that cannot have the
 * slots keeps its records as they are.
 */
static int settle_slots(struct bpf_verifier_env *env)
{
	struct bpf_insn_aux_data *aux = env->insn_aux_data;
	struct bpf_subprog_info *sub;
	struct bpf_pad_plan *plan;
	int i, s, err;
	bool all_ptrs;
	u8 need;

	for (s = 0; s < env->subprog_cnt; s++) {
		env->subprog_info[s].slots = 0;
		env->subprog_info[s].hidden_words = 0;
		env->subprog_info[s].value_off = 0;
		env->subprog_info[s].pend_off = 0;
	}
	for (s = 0; s < env->subprog_cnt; s++) {
		sub = &env->subprog_info[s];
		all_ptrs = !acquires_stack_obj(env, sub);
		do {
			if (bpf_must_abort())
				return -EINTR;
			need = 0;
			for (i = sub->start; i < sub[1].start; i++)
				for (plan = aux[i].pad_plans; plan; plan = plan->next)
					need |= plan_needs_slots(env, plan, all_ptrs);
			need &= ~sub->no_slots;
			err = need ? subprog_take_slots(env, s, __ffs(need)) : 0;
			if (err < 0)
				return err;
			if (need && !err)
				sub->no_slots |= BIT(__ffs(need));
		} while (need);
	}
	return 0;
}

static bool note_has_slots(const struct bpf_subprog_info *sub, const struct bpf_pad_note *note)
{
	return note && note->acquires && (sub->slots & BIT(class_group(note->ent.class)));
}

/*
 * Collect in @notes, which has room for BPF_PAD_MAX_ENTS, the calls of subprog @s that have hidden
 * slots, one call for each slot. A slot is a release of every pad of the subprog, so there are no
 * more than that, and BPF_PAD_MAX_SLOT_INSNS is sized for as many. Returns how many there are, or
 * -EFAULT if there are more.
 */
int bpf_pad_slot_notes(struct bpf_verifier_env *env, int s, const struct bpf_pad_note **notes)
{
	const struct bpf_subprog_info *sub = &env->subprog_info[s];
	const struct bpf_pad_note *note;
	int i, k, nr = 0, slots = 0;

	for (i = sub->start; i < sub[1].start; i++) {
		for (note = env->insn_aux_data[i].pad_note; note; note = note->next) {
			if (!note_has_slots(sub, note))
				continue;
			/* only the first of the calls that share a slot, see notes_share_slot() */
			for (k = 0; k < nr && notes[k]->off != note->off; k++)
				;
			if (k < nr)
				continue;
			slots += note->nr_slots;
			if (verifier_bug_if(slots > BPF_PAD_MAX_ENTS, env,
					    "func#%d has %d hidden slots, a landing pad has %d entries",
					    s, slots, BPF_PAD_MAX_ENTS))
				return -EFAULT;
			notes[nr++] = note;
		}
	}
	return nr;
}

/*
 * The entry of a function: all words of its hidden slots are 0. The frame holds nothing of its own,
 * and a pad reads all slots, also at a site that is before the calls that fill them. But for the
 * slot of a reference that the call hands over: it takes the argument register.
 */
int bpf_pad_entry_insns(const struct bpf_pad_note **notes, int nr, struct bpf_insn *buf)
{
	int i, k, n = 0;

	for (i = 0; i < nr; i++) {
		/* what the call handed over, see bpf_pad_note_entry() */
		if (notes[i]->entry) {
			buf[n++] = BPF_STX_MEM(BPF_DW, BPF_REG_FP, notes[i]->src, notes[i]->off);
			continue;
		}
		for (k = 0; k < notes[i]->nr_slots * slot_words(notes[i]); k++)
			buf[n++] = BPF_ST_MEM(BPF_DW, BPF_REG_FP, notes[i]->off - k * BPF_REG_SIZE,
					      0);
	}
	return n;
}

/*
 * Emit the stores that fill a hidden slot of the call of @note with R@src, the pointer that the
 * release takes. The slot of a section takes 1. The store does not test R@src: 0 in R0 means that
 * nothing was acquired, and 0 in a slot means the same. If the call has several slots, the first
 * one that is 0 is filled. One is free, because the frame holds no more than 'held' of the group.
 * A reference is stored only into a slot that is 0, also if the call has one slot.
 */
static int set_insns(const struct bpf_pad_note *note, int src, struct bpf_insn *buf)
{
	int k, n = 0, nr = note->nr_slots, off = note->off;

	for (k = 0; k < nr; k++, off -= BPF_REG_SIZE) {
		/* a subprog that returns NULL does not count in 'held': keep what the slot has */
		if (nr > 1 || note->ent.class == BPF_PAD_REF) {
			buf[n++] = BPF_LDX_MEM(BPF_DW, BPF_REG_AX, BPF_REG_FP, off);
			buf[n++] = BPF_JMP_IMM(BPF_JNE, BPF_REG_AX, 0, k == nr - 1 ? 1 : 2);
		}
		if (note->ent.class < BPF_PAD_NR_SECTIONS)
			buf[n++] = BPF_ST_MEM(BPF_DW, BPF_REG_FP, off, 1);
		else
			buf[n++] = BPF_STX_MEM(BPF_DW, BPF_REG_FP, src, off);
		if (k < nr - 1)
			buf[n++] = BPF_JMP_A((nr - 1 - k) * 4 - 1);
	}
	/* the irq flags, the next argument: the pad reads the word if the slot is not 0 */
	if (slot_words(note) == 2)
		buf[n++] = BPF_STX_MEM(BPF_DW, BPF_REG_FP, src + 1, off);
	return n;
}

/*
 * Emit the insns that clear the hidden slot of what the call of @rel releases: the slot of the
 * group that holds the same pointer, whichever call filled it. The search stops at the first match:
 * two references to one object are the same pointer in two slots, and one of them is released.
 * Without a match the call was given NULL. For a section the first slot that is not 0 is cleared.
 * @scratch is a register that is dead here.
 */
static int clear_insns(const struct bpf_pad_note **notes, int nr, const struct bpf_pad_note *rel,
		       int scratch, struct bpf_insn *buf)
{
	int i, k, n = 0, off, delta, reg;

	for (i = 0; i < nr; i++) {
		if (class_group(notes[i]->ent.class) != rel->group)
			continue;
		delta = rel->delta - notes[i]->ent.cand[0][0].delta;
		/*
		 * The offset is a constant of the program. It is added in @scratch, where a JIT
		 * blinds it like any other constant of the program. An insn on AX is not blinded.
		 */
		reg = delta ? scratch : BPF_REG_AX;
		for (k = 0; k < notes[i]->nr_slots; k++) {
			off = notes[i]->off - k * BPF_REG_SIZE;
			buf[n++] = BPF_LDX_MEM(BPF_DW, reg, BPF_REG_FP, off);
			if (delta)
				buf[n++] = BPF_ALU64_IMM(BPF_ADD, reg, delta);
			if (rel->group < BPF_PAD_NR_SECTIONS)
				buf[n++] = BPF_JMP_IMM(BPF_JEQ, reg, 0, 2);
			else
				buf[n++] = BPF_JMP_REG(BPF_JNE, reg, rel->reg, 2);
			buf[n++] = BPF_ST_MEM(BPF_DW, BPF_REG_FP, off, 0);
			buf[n++] = BPF_JMP_A(0);
		}
	}
	/* nothing follows the last slot */
	buf[--n - 2].off = 1;
	for (i = 0; i < n; i++)
		if (buf[i].code == (BPF_JMP | BPF_JA))
			buf[i].off = n - i - 1;
	return n;
}

/*
 * Emit the insns that go before the insn of @note, the first note of an insn in @sub. @notes are
 * the @nr calls that have slots. Returns the number of insns.
 */
int bpf_pad_insns_before(const struct bpf_subprog_info *sub, const struct bpf_pad_note **notes,
			 int nr, const struct bpf_pad_note *note, struct bpf_insn *buf)
{
	int n = 0;

	/* a call is about to clobber R0 */
	if (note && note->releases && (sub->slots & BIT(note->group)))
		n = clear_insns(notes, nr, note, BPF_REG_0, buf);
	/* the pointer that the callee may release waits in the pending word */
	if (note && (note->takes & sub->slots & BIT(BPF_PAD_GROUP_REFS)))
		buf[n++] = BPF_STX_MEM(BPF_DW, BPF_REG_FP, note->take_arg, sub->pend_off);
	for (; note; note = note->next) {
		if (!note_has_slots(sub, note) || note->entry)
			continue;
		/*
		 * The callee saves irq flags where the argument points. The address waits in the
		 * pending word until the callee has returned with them, see bpf_pad_insns_after().
		 */
		if (note->by_callee && note->ent.class == BPF_PAD_IRQ)
			buf[n++] = BPF_STX_MEM(BPF_DW, BPF_REG_FP, note->src, sub->pend_off);
		/* the call takes the address, and the resource is held when the call returns */
		else if (!note->by_callee && note->ent.class != BPF_PAD_REF)
			n += set_insns(note, note->src, &buf[n]);
	}
	return n;
}

/*
 * Emit the insns that go after the insn of @note, the first note of an insn in @sub. @notes are the
 * @nr calls that have slots. After the call of a subprog, see bpf_pad_note_return(), the slots of
 * what the subprog released are cleared, and then the slots of what it returned with are filled,
 * under a test of R0 where needed. R1 and R3-R5 are dead there, and R1 takes what waited in the
 * pending word. R2 can be the second half of what the subprog returns.
 */
int bpf_pad_insns_after(const struct bpf_subprog_info *sub, const struct bpf_pad_note **notes,
			int nr, const struct bpf_pad_note *note, struct bpf_insn *buf)
{
	struct bpf_pad_note rel = {};
	int g, i, k, n = 0, first;
	u8 takes;

	if (!note)
		return 0;
	takes = note->takes & sub->slots;
	for (g = 0; g < BPF_PAD_NR_SECTIONS; g++) {
		if (!(takes & BIT(g)))
			continue;
		rel.group = g;
		n += clear_insns(notes, nr, &rel, BPF_REG_3, &buf[n]);
	}
	if (takes & BIT(BPF_PAD_GROUP_REFS)) {
		first = n;
		/* the upper half of an int is not defined */
		if (note->take_cond != BPF_PAD_ALWAYS)
			buf[n++] = BPF_JMP32_IMM(note->take_cond == BPF_PAD_IF_ZERO ?
						 BPF_JNE : BPF_JEQ, BPF_REG_0, 0, 0);
		buf[n++] = BPF_LDX_MEM(BPF_DW, BPF_REG_1, BPF_REG_FP, sub->pend_off);
		rel.group = BPF_PAD_GROUP_REFS;
		rel.reg = BPF_REG_1;
		n += clear_insns(notes, nr, &rel, BPF_REG_3, &buf[n]);
		if (note->take_cond != BPF_PAD_ALWAYS)
			buf[first].off = n - first - 1;
	}
	/* the frame holds one lock or set of irq flags at a time: whichever slot had it */
	for (i = 0; (takes & BIT(BPF_PAD_GROUP_LOCKS)) && i < nr; i++) {
		if (class_group(notes[i]->ent.class) != BPF_PAD_GROUP_LOCKS)
			continue;
		for (k = 0; k < notes[i]->nr_slots * slot_words(notes[i]); k++)
			buf[n++] = BPF_ST_MEM(BPF_DW, BPF_REG_FP,
					      notes[i]->off - k * BPF_REG_SIZE, 0);
	}
	for (; note; note = note->next) {
		if (!note_has_slots(sub, note) || note->entry)
			continue;
		if (note->by_callee) {
			first = n;
			if (note->cond != BPF_PAD_ALWAYS)
				buf[n++] = BPF_JMP32_IMM(note->cond == BPF_PAD_IF_ZERO ?
							 BPF_JNE : BPF_JEQ, BPF_REG_0, 0, 0);
			if (note->ent.class == BPF_PAD_IRQ)
				buf[n++] = BPF_LDX_MEM(BPF_DW, BPF_REG_1, BPF_REG_FP, sub->pend_off);
			n += set_insns(note, BPF_REG_1, &buf[n]);
			if (note->cond != BPF_PAD_ALWAYS)
				buf[first].off = n - first - 1;
		} else if (note->ent.class == BPF_PAD_REF) {
			n += set_insns(note, note->src, &buf[n]);
		} else if (note->ent.class == BPF_PAD_RES_LOCK ||
			   note->ent.class == BPF_PAD_RES_LOCK_IRQ) {
			/* the lock was not taken if the lower half of R0 is not 0 */
			buf[n++] = BPF_JMP32_IMM(BPF_JEQ, BPF_REG_0, 0, 1);
			buf[n++] = BPF_ST_MEM(BPF_DW, BPF_REG_FP, note->off, 0);
		}
	}
	return n;
}

/*
 * Sites whose pads have the same insns share one pad. A pad that frees an object of the program is
 * not shared: the same insns free another type at another site, see ent_imm().
 */
bool bpf_pad_can_be_shared(const struct bpf_pad_plan *plan)
{
	int i;

	for (i = 0; i < plan->nr_ents; i++)
		if (is_obj_drop(&plan->ents[i].release))
			return false;
	return true;
}

/*
 * Print a release like 'spin_lock@5(r6-8)': what insn 5 brought to the frame, and the locations of
 * the arguments of its release. 'ref@3([r6+16])': the pointer is in a slot of the coroutine frame
 * that r6 points to. 'if not 0' follows if the pad tests the first one.
 */
static void print_ent(struct bpf_verifier_env *env, const struct bpf_pad_ent *ent)
{
	static const char * const class[] = {
		[BPF_PAD_RCU]			= "rcu",
		[BPF_PAD_PREEMPT]		= "preempt",
		[BPF_PAD_BH]			= "bh",
		[BPF_PAD_IRQ]			= "irq",
		[BPF_PAD_RES_LOCK]		= "res_lock",
		[BPF_PAD_RES_LOCK_IRQ]		= "res_lock_irq",
		[BPF_PAD_SPIN_LOCK]		= "spin_lock",
		[BPF_PAD_REF]			= "ref",
		[BPF_PAD_ITER]			= "iter",
		[BPF_PAD_DYNPTR]		= "dynptr",
	};
	const struct bpf_pad_place *place;
	int arg, i;

	verbose(env, "%s@%d(", class[ent->class], ent->origin);
	for (arg = 0; arg < BPF_PAD_MAX_ARGS && ent->nr_cands[arg]; arg++) {
		place = &ent->cand[arg][0];
		/* '[r6+16]': in a slot of the coroutine frame that r6 points to */
		verbose(env, "%s%.*s", arg ? ", " : "", place->hops, "[[[");
		if (place->loc == BPF_PLACE_SPILL)
			verbose(env, "*fp%d", place->at);
		else if (place->loc == BPF_PLACE_MAP_VALUE)
			verbose(env, "map#%d", place->at);
		else if (place->loc == BPF_PLACE_IMM)
			verbose(env, "%d", place->delta);
		else if (place->at == BPF_REG_FP)
			verbose(env, "fp");
		else
			verbose(env, "r%d", place->at);
		for (i = 0; i < place->hops; i++)
			verbose(env, "%+d]", place->hop[i]);
		if (place->delta && place->loc != BPF_PLACE_IMM)
			verbose(env, "%+d", -place->delta);
	}
	verbose(env, ")%s ", ent_is_tested(ent) ? " if not 0" : "");
}

/* Print what the pad of the site at insn @i releases, or why it cannot be generated */
static void print_plan(struct bpf_verifier_env *env, int i, const struct bpf_pad_plan *plan)
{
	static const char * const why[] = {
		[BPF_CONFLICT_SECTIONS_DIFFER]	= "the number of sections differs",
		[BPF_CONFLICT_TOO_MUCH]		= "too much is held",
		[BPF_CONFLICT_TOO_MANY_SECTIONS] = "too much is held",
		[BPF_CONFLICT_PLAN_FULL]	=
			"the paths to the site hold more different things than a pad releases",
		[BPF_CONFLICT_SLOTS_FULL]	=
			"the function has more hidden slots than a pad has entries",
		[BPF_CONFLICT_NO_RELEASE]	= "the program can call nothing that releases a resource",
		[BPF_CONFLICT_NOT_ALWAYS_HELD]	= "a resource is held on some paths only",
		[BPF_CONFLICT_NO_PLACE]		= "no place has the handle on all paths",
		[BPF_CONFLICT_ORDER_DIFFERS]	= "the order of the releases differs",
		[BPF_CONFLICT_CANNOT_UNWIND]	=
			"the JIT or the helper that calls the function cannot unwind it",
		[BPF_CONFLICT_NO_EXIT]		= "the function has no exit",
		[BPF_CONFLICT_NO_PERFMON]	= "the program is loaded without CAP_PERFMON",
		[BPF_CONFLICT_CALLER_SAVED]	= "a handle is in R0-R5 only",
		[BPF_CONFLICT_NO_VALUE]		= "the value of unwind_exit is not a number",
		[BPF_CONFLICT_NO_ROOM]		= "no room in the stack for the value",
		[BPF_CONFLICT_BH_PREEMPT]	=
			"bottom halves would go on or off with preemption off",
	};
	static const char * const section[BPF_PAD_NR_SECTIONS] = {
		[BPF_PAD_RCU]			= "rcu",
		[BPF_PAD_PREEMPT]		= "preempt",
		[BPF_PAD_BH]			= "bh",
	};
	int j;

	/* a call has one for a cancellation, and one for unwind_exit of the program */
	verbose(env, "landing pad of %s at %d%s: ", site_kind[plan->kind], i,
		plan->kind == BPF_SITE_CALL ? " for unwind_exit" : "");
	for (j = plan->nr_ents - 1; !plan->conflict && j >= 0; j--)
		print_ent(env, &plan->ents[j]);
	if (plan->conflict == BPF_CONFLICT_TOO_MANY_SECTIONS) {
		/* the plan has the counts of the state that was in too many, see bpf_pad_visit() */
		for (j = 0; j < BPF_PAD_NR_SECTIONS - 1; j++)
			if (abs(plan->sections[j]) + 2 * plan->outside[j] > BPF_PAD_MAX_SECTIONS)
				break;
		verbose(env, "conflict: %s: more than %d sections of %s\n", why[plan->conflict],
			BPF_PAD_MAX_SECTIONS, section[j]);
		return;
	}
	if (plan->conflict) {
		verbose(env, "conflict: %s\n", why[plan->conflict]);
		return;
	}
	verbose(env, "rcu=%d preempt=%d", plan->sections[BPF_PAD_RCU],
		plan->sections[BPF_PAD_PREEMPT]);
	/* a program without the kfuncs of bottom halves has the log that it had */
	if (plan->sections[BPF_PAD_BH] || plan->outside[BPF_PAD_BH])
		verbose(env, " bh=%d", plan->sections[BPF_PAD_BH]);
	if (plan->outside[BPF_PAD_RCU] || plan->outside[BPF_PAD_PREEMPT] ||
	    plan->outside[BPF_PAD_BH]) {
		verbose(env, " sleeps outside rcu=%d preempt=%d", plan->outside[BPF_PAD_RCU],
			plan->outside[BPF_PAD_PREEMPT]);
		if (plan->outside[BPF_PAD_BH])
			verbose(env, " bh=%d", plan->outside[BPF_PAD_BH]);
	}
	verbose(env, "\n");
}

/*
 * Log that @subprog owns the references that its calls hand over in the argument registers @args,
 * see bpf_pad_handed_ref(). The log of an error about a reference at one of its sites says so,
 * because no insn of the function acquired what its pad has to release.
 */
void bpf_pad_log_handed_over(struct bpf_verifier_env *env, int subprog, u8 args)
{
	int k;

	for (k = 0; k < MAX_BPF_FUNC_REG_ARGS; k++)
		if (args & BIT(k))
			verbose(env, "func#%d holds the reference that its call hands over in R%d\n",
				subprog, BPF_REG_1 + k);
}

/* Log what the pad of the site of @plan at @insn_idx releases, or why it cannot be generated */
void bpf_pad_log(struct bpf_verifier_env *env, int insn_idx, const struct bpf_pad_plan *plan)
{
	const struct bpf_subprog_info *sub = bpf_find_containing_subprog(env, insn_idx);

	if (plan->conflict) {
		print_sites_below(env, insn_idx, plan);
		/* a release that the pad may not make is one of a pointer or of an object */
		if (sub->owns_args && (plan->conflict == BPF_CONFLICT_NO_RELEASE ||
				       conflict_of_ref(env, plan)))
			bpf_pad_log_handed_over(env, sub - env->subprog_info, sub->owns_args);
	}
	print_plan(env, insn_idx, plan);
}

/*
 * A state leaves a frame of @sub at the site of @plan, which is of @kind. Record the kind in
 * 'left_at', for the callers. bpf_pads_settle() computes it again for the sites that are kept.
 * There is no @plan at an access to arena where no state holds anything.
 */
void bpf_pad_note_left(struct bpf_verifier_env *env, struct bpf_subprog_info *sub,
		       struct bpf_pad_plan *plan, enum bpf_site_kind kind)
{
	sub->left_at |= bpf_site_is_call(kind) ? sites_below(env, plan) : BIT(kind);
	if (plan)
		plan->left = true;
}

/* Did bpf_pad_skip_faults() walk @sub, and has no call in or below it got a new callee since? */
static bool skip_walked(const struct bpf_verifier_env *env, const struct bpf_subprog_info *sub)
{
	return sub->skip_gen && sub->skip_gen == env->pad_skip_gen;
}

/*
 * The frame of the call of @plan, at @insn_idx, cannot be cancelled, and the callees that came back
 * to the call were cancelled only at accesses to arena and at may_gotos of the program. Mark those
 * callees as stuck, see bpf_pad_must_unwind(), and the callees of their calls in turn. The main
 * pass does most of this where a call is made, see stuck_frame_calls() in verifier.c. This is for a
 * state that left its function before that. If a subprog is marked here for the first time, the
 * pass is repeated, see check_funcs().
 */
int bpf_pad_skip_faults(struct bpf_verifier_env *env, const struct bpf_pad_plan *plan,
			int insn_idx)
{
	struct bpf_insn_aux_data *aux = env->insn_aux_data;
	int i, s, c, err = 0, cnt = env->subprog_cnt;
	struct bpf_subprog_info *sub;
	unsigned long *todo, *done;
	bool walked = true;

	if (verifier_bug_if(!bpf_site_is_call(plan->kind), env,
			    "a site that is no call has a frame that cannot unwind"))
		return -EFAULT;
	/*
	 * Many states can come back to calls of the same subprogs. What was walked is not walked
	 * again while no call in it got a new callee, see plan_add_callee().
	 */
	bpf_pad_for_each_callee(plan, c)
		walked &= skip_walked(env, &env->subprog_info[c]);
	if (walked)
		return 0;
	todo = bitmap_zalloc(cnt, BPF_VERIFIER_GFP);
	done = bitmap_zalloc(cnt, BPF_VERIFIER_GFP);
	if (!todo || !done) {
		bitmap_free(todo);
		bitmap_free(done);
		return -ENOMEM;
	}
	bpf_pad_for_each_callee(plan, c)
		__set_bit(c, todo);
	while ((s = find_first_bit(todo, cnt)) < cnt) {
		__clear_bit(s, todo);
		sub = &env->subprog_info[s];
		if (skip_walked(env, sub) || __test_and_set_bit(s, done))
			continue;
		/* the search in the bitmap, and each insn of the subprog */
		err = bpf_add_cost_and_check(env, cnt / BITS_PER_LONG + sub[1].start - sub->start,
					     BPF_COST_SCAN);
		if (err)
			break;
		env->faults_late |= !sub->stuck;
		/* the log names the call at @insn_idx also for a subprog further down */
		bpf_subprog_set_stuck(sub, BPF_STUCK_CAME_BACK, insn_idx);
		for (i = sub->start; i < sub[1].start; i++)
			for (plan = aux[i].pad_plans; plan; plan = plan->next)
				if (bpf_site_is_call(plan->kind))
					bpf_pad_for_each_callee(plan, c)
						__set_bit(c, todo);
	}
	/* a walk that got to its end has all that is below what it walked */
	if (!err)
		for_each_set_bit(s, done, cnt)
			env->subprog_info[s].skip_gen = env->pad_skip_gen;
	bitmap_free(todo);
	bitmap_free(done);
	return err;
}

/*
 * The pads of @sub keep the value over their calls in a hidden word of the frame, below the
 * hidden slots. Nothing else writes it. A subprog whose pads pass on R2 has a second word above
 * it, see bpf_pad_passes_r2(). Returns the reason of a conflict.
 */
static int take_value_word(struct bpf_verifier_env *env, struct bpf_subprog_info *sub)
{
	int words = 1 + bpf_pad_passes_r2(env, sub - env->subprog_info, BPF_SITE_CALL);
	int err;

	if (sub->value_off)
		return 0;
	sub->hidden_words += words;
	err = bpf_hidden_slots_fit(env);
	if (err <= 0) {
		sub->hidden_words -= words;
		return err ?: BPF_CONFLICT_NO_ROOM;
	}
	sub->value_off = -(int)bpf_stack_depth_with_slots(sub);
	return 0;
}

/*
 * Mark the records of the sites that the program keeps ('used'). The main pass cancels states at
 * more sites than that: the first pass takes the edge of may_goto in every loop that nothing else
 * stops, and a loop that turns out to have a trip count gets no may_goto. The states that were
 * cancelled there went on to the callers and were recorded at the calls. Only the records that are
 * marked here are settled, and what a state found at any other site does not count.
 */
void bpf_pads_mark_used(struct bpf_verifier_env *env)
{
	struct bpf_pad_plan *plan;
	int i;

	for (i = 0; i < env->prog->len; i++)
		for (plan = env->insn_aux_data[i].pad_plans; plan; plan = plan->next)
			plan->used = bpf_site_is_used(env, i, plan);
}

/*
 * The site of @plan at insn @i has no pad, which is an error. It is raised only if the hidden words
 * that were given without a check fit: if they do not, the pass is repeated, and a real check per
 * subprog decides which sites have no pad. Returns 1 if the error is raised, 0 if the pass is
 * repeated.
 */
static int reject_plan(struct bpf_verifier_env *env, int i, const struct bpf_pad_plan *plan)
{
	int err = bpf_hidden_slots_settle(env);

	if (err)
		return min(err, 0);
	bpf_pad_log(env, i, plan);
	return 1;
}

/*
 * A pass that counts is over: all states have visited the plans. A state whose visit made a
 * conflict ended at the site, see unwind_frame(): as an unproven insn if the program has the site
 * for sure. A conflict that shows only now, at a site that the program has, is an error of the
 * pass as well, and its site is an unproven insn for the next one, see
 * bpf_find_unproven_after_pass(). Only the first such site is: the sites behind it are settled
 * for the hand-overs that their calls ask for ('behind'), see note_causes().
 */
int bpf_pads_settle(struct bpf_verifier_env *env)
{
	struct bpf_subprog_info *sub;
	struct bpf_pad_plan *plan;
	bool failed = false;
	int i, s, err;

	err = bpf_pads_must_unwind(env) ?: sites_of_subprogs(env);
	if (err)
		return err;
	/* sort the releases first: hidden slots are inserted into that order */
	for (i = 0; i < env->prog->len; i++) {
		for (plan = env->insn_aux_data[i].pad_plans; plan; plan = plan->next) {
			err = order_ents(env, plan);
			if (err)
				return err;
		}
	}
	err = settle_slots(env);
	if (err)
		return err;
	for (i = 0; i < env->prog->len; i++) {
		if (env->insn_aux_data[i].pad_plans && bpf_must_abort())
			return -EINTR;
		for (plan = env->insn_aux_data[i].pad_plans; plan; plan = plan->next) {
			if (!plan->used)
				continue;
			err = settle_plan(env, plan);
			sub = bpf_find_containing_subprog(env, i);
			if (!err && !failed && plan_saves_value(env, plan, sub - env->subprog_info))
				err = take_value_word(env, sub);
			if (err < 0)
				return err;
			if (failed) {
				plan->behind = err && !plan->conflict;
				plan->conflict = err;
				continue;
			}
			plan->conflict = err;
			if (plan_rejects(env, plan)) {
				err = reject_plan(env, i, plan);
				if (err <= 0)
					return err;
				failed = true;
				continue;
			}
			if (!plan->conflict)
				continue;
			/*
			 * The frame cannot unwind and the site has another way out. The main pass
			 * made what came back stuck, and no run that finds a subprog stuck late
			 * gets here. So the program still has the site, and no pad.
			 */
			err = bpf_pad_skip_faults(env, plan, i);
			if (err)
				return err;
			if (!env->faults_late) {
				err = reject_plan(env, i, plan);
				return err > 0 ? -EINVAL : err;
			}
		}
	}
	if (failed)
		return -EINVAL;
	if (env->faults_late)
		return 0;
	err = bpf_hidden_slots_settle(env);
	if (err)
		return min(err, 0);
	/* all accesses of the program to its stack are known: the hidden words go below them */
	for (s = 0; s < env->subprog_cnt; s++) {
		sub = &env->subprog_info[s];
		if (sub->hidden_words)
			bpf_stack_take_hidden_words(sub);
	}
	return 0;
}

/* Does a site at the insn of @aux reject the program, see bpf_pads_settle()? */
bool bpf_pads_conflict(struct bpf_verifier_env *env, const struct bpf_insn_aux_data *aux)
{
	const struct bpf_pad_plan *plan;

	for (plan = aux->pad_plans; plan; plan = plan->next)
		if (plan->used && !plan->behind && plan_rejects(env, plan))
			return true;
	return false;
}

static bool loop_is_in(struct bpf_verifier_env *env, int l, int h)
{
	return l == h || bpf_is_nested_loop(env, l, h);
}

/*
 * Is @n a conditional jump that leaves the loop @h? Unlike bpf_insn_leaves_loop(), this counts a
 * jump in a loop inside @h: a loop can have its only exit there.
 */
static bool jump_leaves_loop(struct bpf_verifier_env *env, int h, int n)
{
	const struct bpf_insn *insn = &env->prog->insnsi[n];

	if (!bpf_insn_is_cond_jump(insn->code) || BPF_OP(insn->code) == BPF_JCOND ||
	    !loop_is_in(env, bpf_loop_at_index(env, n), h))
		return false;
	return !loop_is_in(env, bpf_loop_at_index(env, n + insn->off + 1), h) ||
	       !loop_is_in(env, bpf_loop_at_index(env, n + 1), h);
}

/*
 * Did the pass cancel a frame at the insn of @aux, an access to arena or a may_goto of the program?
 * An access at which no frame holds anything has no record, see check_arena_site().
 */
static bool left_at_insn(const struct bpf_insn_aux_data *aux)
{
	const struct bpf_pad_plan *plan;

	if (aux->fault_skips)
		return false;
	if (aux->fault_empty)
		return true;
	for (plan = aux->pad_plans; plan; plan = plan->next)
		if (plan->visited &&
		    (plan->kind == BPF_SITE_FAULT || plan->kind == BPF_SITE_MAY_GOTO))
			return true;
	return false;
}

/*
 * The pad of @plan, the record of a site at @insn_idx, cannot be generated, and that is an error of
 * the pass. Mark what can make the next pass succeed.
 *
 * The callees that were cancelled at the call are marked for note_causes_below(). A function is
 * verified once for several of its calls, and two calls that each give a loop a trip count can be
 * joined into a state that gives it none. The loop then gets a may_goto, and the calls become
 * sites:
 *
 *	static long count(long step, long end)		count(1, 1000000);
 *	{						count(-1, -999993);
 *		long i = 0;
 *		do i += step; while (i != end);
 *		return i;
 *	}
 *
 * Kept apart, neither call is cancelled. The calls do not say what to keep apart, because their
 * arguments are constants, so the causes are recorded in the callee.
 *
 * An access to arena that faults leaves a function as well, and so does may_goto of the program.
 * The dependencies of the next pass know exit, unwind_exit and bpf_throw() as the ways out of a
 * function, and none of these stands for such an insn. Where only the calls together get to it,
 * the jumps that can skip it are the cause: the insn is noted, and they are what controls it.
 *
 * No pass that keeps more apart gives the frame of the call a place for a pointer that it passed
 * on and kept no copy of, or a way to tell whether the callee has released it. Where that is the
 * conflict, see conflict_of_ref(), and the callee is one that releases what the call could hand
 * over, the callee asks for it, see hand_over_more() in verifier.c. It asks also where another
 * site is the error of the pass ('behind'). Otherwise take_refs() in verifier.c would come before
 * the hand-over for a call whose site is not the first one that fails, and the order of the
 * sites would decide which of the two a call gets.
 * @insn_idx: the site of @plan.
 */
static void note_causes(struct bpf_verifier_env *env, int insn_idx, const struct bpf_pad_plan *plan)
{
	struct bpf_subprog_info *sub = env->subprog_info;
	int s;

	if ((plan->kind == BPF_SITE_CALL || plan->kind == BPF_SITE_CANCEL_CALL) &&
	    conflict_of_ref(env, plan)) {
		bpf_pad_for_each_callee(plan, s)
			sub[s].asks_args |= sub[s].releases_args;
	}
	if (plan->behind)
		return;
	/* what take_refs() and try_more() in verifier.c are for, see 'ref_conflict' */
	env->ref_conflict |= conflict_of_ref(env, plan) ||
			     plan->conflict == BPF_CONFLICT_NO_RELEASE;
	if (plan->kind != BPF_SITE_CANCEL_CALL)
		return;
	bpf_pad_for_each_callee(plan, s)
		sub[s].below_conflict = true;
}

/*
 * Record the causes of the errors of the pass in the functions that note_causes() marked, and in
 * the functions that were cancelled below them: the calls, accesses to arena and may_gotos of the
 * program at which a function is cancelled, and the conditional jumps that leave a loop which has
 * a may_goto of the verifier. One walk serves all errors.
 */
static void note_causes_below(struct bpf_verifier_env *env)
{
	const struct bpf_insn_aux_data *aux = env->insn_aux_data;
	struct bpf_subprog_info *sub = env->subprog_info;
	int i, n, h, s, c, top = 0, cnt = env->subprog_cnt;
	const struct bpf_pad_plan *below;
	bool guards;
	int *stack;

	for (s = 0; s < cnt && !sub[s].below_conflict; s++)
		;
	if (s == cnt)
		return;
	/* a function is pushed once, when it gets its mark */
	stack = kvmalloc_array(cnt, sizeof(*stack), BPF_VERIFIER_GFP);
	if (!stack) {
		env->no_mem = true;
		return;
	}
	for (; s < cnt; s++)
		if (sub[s].below_conflict)
			stack[top++] = s;
	while (top) {
		s = stack[--top];
		/*
		 * A signal ends the walk. The budget of the pass does not: the pass that has the
		 * error can be over it already, and the next passes need the causes all the same.
		 */
		bpf_add_cost(env, sub[s + 1].start - sub[s].start, BPF_COST_SCAN);
		env->aborted |= bpf_must_abort();
		if (env->aborted)
			break;
		for (i = sub[s].start; i < sub[s + 1].start; i++) {
			for (below = aux[i].pad_plans; below; below = below->next) {
				if (below->kind != BPF_SITE_CANCEL_CALL || !below->visited)
					continue;
				/*
				 * The frame is left at this call, whatever what it calls
				 * was left at: the check of a recursion is no insn to
				 * note. The jumps that can skip the call are a cause.
				 */
				bpf_note_controlled_cause(env, i);
				bpf_pad_for_each_callee(below, c) {
					if (sub[c].below_conflict)
						continue;
					sub[c].below_conflict = true;
					stack[top++] = c;
				}
			}
		}
	}
	kvfree(stack);
	for (s = 0; s < cnt; s++) {
		guards = false;
		for (i = sub[s].start; sub[s].below_conflict && i < sub[s + 1].start; i++) {
			if (left_at_insn(&aux[i]))
				bpf_note_controlled_cause(env, i);
			if (!aux[i].loop_guard || bpf_flow_guard_is_guess(env, i))
				continue;
			h = bpf_loop_at_index(env, i);
			aux[h].loop->guard_is_cause = guards = true;
		}
		if (!guards)
			continue;
		/* a jump is asked about the marked loops that it is in: LOOP_STACK_SIZE at most */
		bpf_add_cost(env, sub[s + 1].start - sub[s].start, BPF_COST_SCAN);
		for (n = sub[s].start; n < sub[s + 1].start; n++) {
			for (h = bpf_loop_at_index(env, n); h >= 0; h = aux[h].loop_header) {
				if (!aux[h].loop->guard_is_cause || !jump_leaves_loop(env, h, n))
					continue;
				bpf_note_unproven_cause(env, n);
				break;
			}
		}
		for (n = sub[s].start; n < sub[s + 1].start; n++)
			if (aux[n].loop)
				aux[n].loop->guard_is_cause = false;
	}
}

/*
 * The pass is over and has an error. Note the causes of the conflicts that are one: those that a
 * state made an error where it visited, see unwind_frame() and check_arena_site(), and those that
 * bpf_pads_settle() found.
 */
void bpf_pads_note_causes(struct bpf_verifier_env *env)
{
	const struct bpf_pad_plan *plan;
	int i, s;

	for (s = 0; s < env->subprog_cnt; s++) {
		env->subprog_info[s].below_conflict = false;
		env->subprog_info[s].asks_args = 0;
	}
	env->ref_conflict = false;
	for (i = 0; i < env->prog->len; i++)
		for (plan = env->insn_aux_data[i].pad_plans; plan; plan = plan->next)
			if (plan->failed || (plan->used && plan_rejects(env, plan)))
				note_causes(env, i, plan);
	note_causes_below(env);
	/*
	 * The caller checks the limits before the next pass. This is for a load that ends here. A
	 * pass that went over a limit after its first error has that error in the log, not the limit.
	 */
	if (!env->over_limit)
		bpf_check_limits(env);
}

/*
 * Log that subprog @s cannot be cancelled, and the insn at which it was marked. The mark is kept
 * for later passes, see check_funcs(), and the pass that is loaded may not reach that insn.
 */
static void print_stuck(struct bpf_verifier_env *env, int s)
{
	const struct bpf_subprog_info *sub = &env->subprog_info[s];
	int by = bpf_find_containing_subprog(env, sub->stuck_insn) - env->subprog_info;

	verbose(env, "func#%d cannot unwind", s);
	switch (sub->stuck_by) {
	case BPF_STUCK_NO_PAD:
		verbose(env, ", the call at %u cannot pass on a callback that unwinds",
			sub->stuck_insn);
		break;
	case BPF_STUCK_CALLED:
		verbose(env, ", func#%d calls it at %u and cannot unwind", by, sub->stuck_insn);
		break;
	case BPF_STUCK_CAME_BACK:
		verbose(env, ", it came back to the call at %u in func#%d, which cannot unwind",
			sub->stuck_insn, by);
		break;
	default:
		verbose(env, " at %u", sub->stuck_insn);
		break;
	}
	verbose(env, ": its may_goto jumps, its arena accesses are skipped\n");
}

/*
 * Log at level 2 the pads of the sites that the program keeps, the functions that cannot be
 * cancelled, and the functions that have hidden slots
 */
void bpf_pads_log(struct bpf_verifier_env *env)
{
	static const char * const group[] = {
		[BPF_PAD_GROUP_RCU]	= "rcu",
		[BPF_PAD_GROUP_PREEMPT]	= "preempt",
		[BPF_PAD_GROUP_BH]	= "bh",
		[BPF_PAD_GROUP_LOCKS]	= "locks",
		[BPF_PAD_GROUP_REFS]	= "refs",
	};
	const struct bpf_subprog_info *sub;
	const struct bpf_pad_plan *plan;
	int i, s, g;

	if (!(env->log.level & BPF_LOG_LEVEL2))
		return;
	for (i = 0; i < env->prog->len; i++)
		for (plan = env->insn_aux_data[i].pad_plans; plan; plan = plan->next)
			if (plan->used)
				print_plan(env, i, plan);
	for (s = 0; s < env->subprog_cnt; s++) {
		sub = &env->subprog_info[s];
		if (sub->stuck)
			print_stuck(env, s);
		if (!sub->slots)
			continue;
		verbose(env, "func#%d has hidden slots for:", s);
		for (g = 0; g < BPF_PAD_NR_GROUPS; g++)
			if (sub->slots & BIT(g))
				verbose(env, " %s", group[g]);
		verbose(env, "\n");
	}
}
