// SPDX-License-Identifier: GPL-2.0
/*
 * Computation graphs: the registry of paths, and the lookups that the verifier uses.
 *
 * A subsystem registers the graph of a path (see <linux/bpf_computation_graph.h>).
 * bpf_computation_graph_check() checks everything that does not need the kernel and derives the
 * resources held at each node. This file then resolves the names in the graph against the
 * BTF of the owner: the kfuncs, the struct of the invocation, the handles of the queues and
 * the struct_ops members that are entries. It keeps the result for the verifier. A kfunc
 * belongs to one path, a handle type belongs to one queue, and a struct_ops member is the
 * entry of one path.
 *
 * The verifier identifies a path by 1 plus its index in bpf_compute_paths[]. An index is
 * reused after its path is unregistered. This is safe because a path cannot go away while
 * a program is verified against it: if a module owns the path, its kfuncs and struct_ops
 * are in the BTF of that module, and a program that uses one of them holds the module from
 * the first check of that use. Paths of the kernel are never unregistered.
 */
#include <linux/bpf.h>
#include <linux/bpf_computation_graph.h>
#include <linux/btf.h>
#include <linux/debugfs.h>
#include <linux/hashtable.h>
#include <linux/init.h>
#include <linux/module.h>
#include <linux/rwsem.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/string_choices.h>

/* A type or a function, named by the BTF that defines it: vmlinux or a module. */
struct compute_id {
	const struct btf *btf;
	u32 id;
};

struct compute_kfunc {
	struct hlist_node node;
	struct compute_id id;
	u8 path;
	u8 kind;
};

/* The kind of a kfunc that its path lists and that is no edge, see @kfuncs of the graph. */
#define COMPUTE_KIND_LISTED	U8_MAX

struct bpf_computation_graph_info {
	struct bpf_compute_derived d;
	struct btf *btf;	/* the BTF of the owner */
	struct compute_id obj;
	struct compute_id handle[BPF_COMPUTE_MAX_QUEUES];
	/* For each entry: the struct_ops and the index of the member. */
	struct compute_id ops[BPF_COMPUTE_MAX_ENTRIES];
	u32 member[BPF_COMPUTE_MAX_ENTRIES];
	/* For each edge: its kfunc. One edge per kfunc is also in bpf_compute_kfuncs. */
	struct compute_id edge[BPF_COMPUTE_MAX_EDGES];
	struct compute_kfunc kfunc[BPF_COMPUTE_MAX_EDGES];
	/*
	 * The end and drop edges that a landing pad can call: the kfunc takes only the
	 * reference and returns nothing.
	 */
	DECLARE_BITMAP(pad, BPF_COMPUTE_MAX_EDGES);
	u8 path;
	/* For each kfunc that the graph lists: its entry in bpf_compute_kfuncs. */
	struct compute_kfunc listed[BPF_COMPUTE_MAX_KFUNCS];
};

static DECLARE_RWSEM(bpf_compute_sem);
static struct bpf_computation_graph *bpf_compute_paths[BPF_COMPUTE_MAX_PATHS];
/*
 * For each path: the loaded programs that take part in it, see bpf_compute_prog_get(). The
 * key of the path is on while there is one. A program that is being freed can outlive the
 * path: a struct_ops program gives up the module of its struct_ops before the work that
 * frees it runs. The number of the path is not given to another path before such a program
 * is gone, so that it is never counted for a path that it is not of.
 */
static u32 bpf_compute_progs[BPF_COMPUTE_MAX_PATHS];
static DEFINE_HASHTABLE(bpf_compute_kfuncs, 8);
/* The number of queues with a handle. Most programs never touch a handle, so 0 is a fast path. */
static u32 bpf_compute_nr_handles;

static struct compute_id compute_id(const struct btf *btf, u32 id)
{
	const struct btf *base = btf_base_btf(btf);

	/* The BTF of a module refers to types of vmlinux by their vmlinux ids. */
	if (base && id < btf_nr_types(base))
		btf = base;
	return (struct compute_id){ .btf = btf, .id = id };
}

static bool compute_id_eq(struct compute_id a, struct compute_id b)
{
	return a.btf == b.btf && a.id == b.id;
}

static u32 compute_id_hash(struct compute_id id)
{
	return hash_ptr(id.btf, 32) ^ id.id;
}

static struct compute_kfunc *compute_find_kfunc(struct compute_id id)
{
	struct compute_kfunc *k;

	hash_for_each_possible(bpf_compute_kfuncs, k, node, compute_id_hash(id))
		if (compute_id_eq(k->id, id))
			return k;
	return NULL;
}

static void compute_report(void *arg, const struct bpf_computation_graph *g, const char *fmt, ...)
{
	struct va_format vaf;
	va_list args;

	va_start(args, fmt);
	vaf.fmt = fmt;
	vaf.va = &args;
	pr_warn("computation graph %s: %pV\n", g->name ?: "(no name)", &vaf);
	va_end(args);
}

static const struct bpf_computation_graph *compute_find(void *arg, const char *name)
{
	u32 i;

	for (i = 0; i < BPF_COMPUTE_MAX_PATHS; i++)
		if (bpf_compute_paths[i] && !strcmp(bpf_compute_paths[i]->name, name))
			return bpf_compute_paths[i];
	return NULL;
}

static const struct bpf_computation_graph *compute_next(void *arg,
							const struct bpf_computation_graph *prev)
{
	/* The number of a path is its slot plus one, so it is the slot to go on from. */
	u32 i = prev ? prev->info->path : 0;

	for (; i < BPF_COMPUTE_MAX_PATHS; i++)
		if (bpf_compute_paths[i])
			return bpf_compute_paths[i];
	return NULL;
}

/* Return the struct that @type points to, as an id of @btf. 0 if it is not such a pointer. */
static u32 compute_ptr_struct(const struct btf *btf, u32 type)
{
	const struct btf_type *t = btf_type_skip_modifiers(btf, type, NULL);
	u32 id;

	if (!t || !btf_type_is_ptr(t))
		return 0;
	t = btf_type_skip_modifiers(btf, t->type, &id);
	return t && __btf_type_is_struct(t) ? id : 0;
}

/*
 * Count the parameters of the function prototype @proto that point to struct @type. The
 * index of the last one is stored in *@arg.
 */
static u32 compute_count_args(const struct btf *btf, const struct btf_type *proto, u32 type,
			      u32 *arg)
{
	u32 i, n = 0;

	for (i = 0; i < btf_type_vlen(proto); i++) {
		if (compute_ptr_struct(btf, btf_params(proto)[i].type) != type)
			continue;
		*arg = i;
		n++;
	}
	return n;
}

static const struct btf_type *compute_func_proto(const struct btf *btf, u32 func)
{
	return btf_type_by_id(btf, btf_type_by_id(btf, func)->type);
}

/* Does the kfunc take a frame that it may decline, in a __coro_offer argument? */
static bool compute_kfunc_offers(const struct btf *btf, const struct btf_type *proto)
{
	const char *name, *suffix = "__coro_offer";
	u32 i;

	for (i = 0; i < btf_type_vlen(proto); i++) {
		name = btf_name_by_offset(btf, btf_params(proto)[i].name_off);
		if (name && strlen(name) >= strlen(suffix) &&
		    !strcmp(name + strlen(name) - strlen(suffix), suffix))
			return true;
	}
	return false;
}

/*
 * If a module owns the path, its kfuncs and struct_ops must be defined in that module. A
 * program that uses them then holds the module, and so the path stays registered.
 */
static bool compute_of_owner(const struct bpf_computation_graph *g, const struct btf *btf,
			     struct compute_id id)
{
	return !g->owner || id.btf == btf;
}

static int compute_resolve_types(struct bpf_computation_graph *g,
				 struct bpf_computation_graph_info *info)
{
	const struct btf *btf = info->btf;
	const struct bpf_computation_graph *o;
	u32 i, j, k;
	bool used;
	s32 id;

	id = btf_find_by_name_kind(btf, g->obj, BTF_KIND_STRUCT);
	if (id < 0) {
		compute_report(NULL, g, "struct %s does not exist", g->obj);
		return -ENOENT;
	}
	info->obj = compute_id(btf, id);
	for (i = 0; i < g->nr_queues; i++) {
		if (!g->queues[i].handle)
			continue;
		id = btf_find_by_name_kind(btf, g->queues[i].handle, BTF_KIND_STRUCT);
		if (id < 0) {
			compute_report(NULL, g, "struct %s does not exist", g->queues[i].handle);
			return -ENOENT;
		}
		info->handle[i] = compute_id(btf, id);
		/*
		 * The verifier recognizes a handle by its type alone. So the type cannot be
		 * the invocation struct, and it cannot be a parked frame.
		 */
		if (compute_id_eq(info->handle[i], info->obj) ||
		    !strcmp(g->queues[i].handle, "bpf_coro_xdp") ||
		    !strcmp(g->queues[i].handle, "bpf_coro_syscall")) {
			compute_report(NULL, g, "struct %s cannot be the handle of queue %s",
				       g->queues[i].handle, g->queues[i].name);
			return -EINVAL;
		}
	}
	/* A handle type must not be the handle or the invocation struct of another path. */
	for (j = 0; j < BPF_COMPUTE_MAX_PATHS; j++) {
		o = bpf_compute_paths[j];
		if (!o)
			continue;
		used = false;
		for (i = 0; i < g->nr_queues; i++) {
			if (!g->queues[i].handle)
				continue;
			used |= compute_id_eq(info->handle[i], o->info->obj);
			for (k = 0; k < o->nr_queues; k++)
				used |= o->queues[k].handle &&
					compute_id_eq(info->handle[i], o->info->handle[k]);
		}
		for (k = 0; k < o->nr_queues; k++)
			used |= o->queues[k].handle &&
				compute_id_eq(info->obj, o->info->handle[k]);
		if (used) {
			compute_report(NULL, g, "a handle type is already in use by path %s",
				       o->name);
			return -EEXIST;
		}
	}
	return 0;
}

/* Check the prototype of the kfunc of edge @i against the kind of the edge. */
static int compute_check_proto(struct bpf_computation_graph *g,
			       struct bpf_computation_graph_info *info, u32 i, u32 func)
{
	const struct bpf_compute_edge *e = &g->edges[i];
	const struct btf *btf = info->btf;
	const struct btf_type *proto = compute_func_proto(btf, func);
	u32 arg = 0, objs, handles = 0;
	bool only, offers;

	objs = compute_count_args(btf, proto, info->obj.id, &arg);
	if (objs && arg >= MAX_BPF_FUNC_REG_ARGS)
		goto bad;
	if (e->kind == BPF_COMPUTE_DROP) {
		handles = compute_count_args(btf, proto, info->handle[e->queue].id, &arg);
		if (handles && arg >= MAX_BPF_FUNC_REG_ARGS)
			goto bad;
	}
	/* Can a landing pad call the kfunc? It must take one argument and return nothing. */
	only = btf_type_vlen(proto) == 1 && btf_type_is_void(btf_type_by_id(btf, proto->type));

	switch (e->kind) {
	case BPF_COMPUTE_OP:
	case BPF_COMPUTE_END:
		/* The kfunc acts on one invocation. */
		if (objs != 1)
			goto bad;
		if (e->kind == BPF_COMPUTE_END && only)
			__set_bit(i, info->pad);
		break;
	case BPF_COMPUTE_ENQ:
		/* The invocation is in the frame. The kfunc may take it as an argument too. */
		if (objs > 1)
			goto bad;
		offers = compute_kfunc_offers(btf, proto);
		if (offers != !!(e->flags & BPF_COMPUTE_E_DECLINES)) {
			compute_report(NULL, g, "kfunc %s %s a __coro_offer argument, so it %s BPF_COMPUTE_E_DECLINES",
				       e->kfunc, offers ? "has" : "does not have",
				       offers ? "needs" : "must not set");
			return -EINVAL;
		}
		break;
	case BPF_COMPUTE_DEQ:
		if (objs || compute_ptr_struct(btf, proto->type) != info->handle[e->queue].id)
			goto bad;
		break;
	case BPF_COMPUTE_DROP:
		if (objs || handles != 1)
			goto bad;
		if (only)
			__set_bit(i, info->pad);
		break;
	case BPF_COMPUTE_OPEN:
		/* The kfunc acts on no invocation. It returns a new one. */
		if (objs || compute_ptr_struct(btf, proto->type) != info->obj.id)
			goto bad;
		break;
	}
	return 0;
bad:
	compute_report(NULL, g, "the arguments or the return type of kfunc %s do not fit its edge",
		       e->kfunc);
	return -EINVAL;
}

static int compute_resolve_kfuncs(struct bpf_computation_graph *g,
				  struct bpf_computation_graph_info *info)
{
	const struct btf *btf = info->btf;
	const struct bpf_compute_edge *e;
	u32 i, j, pads = 0, queues = 0;
	s32 id;
	int err;

	for (i = 0, e = g->edges; i < g->nr_edges; i++, e++) {
		if (!e->kfunc)
			continue;
		id = btf_find_by_name_kind(btf, e->kfunc, BTF_KIND_FUNC);
		if (id < 0) {
			compute_report(NULL, g, "function %s does not exist", e->kfunc);
			return -ENOENT;
		}
		info->edge[i] = compute_id(btf, id);
		if (!compute_of_owner(g, btf, info->edge[i])) {
			compute_report(NULL, g, "kfunc %s is not defined in the module that owns the path",
				       e->kfunc);
			return -EINVAL;
		}
		if (compute_find_kfunc(info->edge[i])) {
			compute_report(NULL, g, "kfunc %s already belongs to another path", e->kfunc);
			return -EEXIST;
		}
		err = compute_check_proto(g, info, i, id);
		if (err)
			return err;
	}
	/*
	 * When a program is cancelled, its landing pad gives back what the program holds.
	 * The pad can only call a kfunc that takes the reference and nothing else. Make sure
	 * there is one for every node where a program can hold an invocation, and for every
	 * queue with a handle. The verifier checks the context when it builds the pad, see
	 * bpf_compute_end_kfunc().
	 */
	for (i = 0, e = g->edges; i < g->nr_edges; i++, e++) {
		if (!test_bit(i, info->pad))
			continue;
		if (e->kind == BPF_COMPUTE_DROP) {
			queues |= BIT(e->queue);
			continue;
		}
		for (j = 0; j < g->nr_nodes; j++)
			if (e->from == BPF_COMPUTE_ANY || e->from == j)
				pads |= BIT(j);
	}
	for (i = 0; i < g->nr_nodes; i++) {
		if ((info->d.prog_nodes & BIT(i)) && !(pads & BIT(i))) {
			compute_report(NULL, g, "node %s needs an end kfunc that a landing pad can call",
				       g->nodes[i]);
			return -EINVAL;
		}
	}
	for (i = 0; i < g->nr_queues; i++) {
		if (g->queues[i].handle && !(queues & BIT(i))) {
			compute_report(NULL, g, "queue %s needs a drop kfunc that a landing pad can call",
				       g->queues[i].name);
			return -EINVAL;
		}
	}
	return 0;
}

/*
 * Resolve the kfuncs that the graph lists, see @kfuncs. Such a kfunc takes no invocation and
 * no handle of a queue, and returns none. One that does is an edge: the edge says what
 * becomes of the invocation, and the verifier follows it. A kfunc belongs to one path.
 */
static int compute_resolve_listed(struct bpf_computation_graph *g,
				  struct bpf_computation_graph_info *info)
{
	const struct btf *btf = info->btf;
	const struct btf_type *proto;
	u32 i, j, arg, type, ret;
	const char *name;
	s32 id;

	for (i = 0; i < g->nr_kfuncs; i++) {
		name = g->kfuncs[i];
		id = btf_find_by_name_kind(btf, name, BTF_KIND_FUNC);
		if (id < 0) {
			compute_report(NULL, g, "function %s does not exist", name);
			return -ENOENT;
		}
		info->listed[i].id = compute_id(btf, id);
		if (!compute_of_owner(g, btf, info->listed[i].id)) {
			compute_report(NULL, g, "kfunc %s is not defined in the module that owns the path",
				       name);
			return -EINVAL;
		}
		proto = compute_func_proto(btf, id);
		ret = compute_ptr_struct(btf, proto->type);
		for (j = 0; j <= g->nr_queues; j++) {
			type = j < g->nr_queues ? info->handle[j].id : info->obj.id;
			if (type && (ret == type || compute_count_args(btf, proto, type, &arg)))
				break;
		}
		if (j <= g->nr_queues) {
			compute_report(NULL, g, "listed kfunc %s takes or returns an invocation or a handle",
				       name);
			return -EINVAL;
		}
		if (compute_find_kfunc(info->listed[i].id)) {
			compute_report(NULL, g, "kfunc %s already belongs to another path", name);
			return -EEXIST;
		}
	}
	return 0;
}

static int compute_resolve_entries(struct bpf_computation_graph *g,
				   struct bpf_computation_graph_info *info)
{
	const struct btf *btf = info->btf;
	const struct bpf_compute_entry *n;
	const struct bpf_computation_graph *o;
	const struct btf_member *member;
	const struct btf_type *t;
	u32 i, j, k, arg;
	s32 id;

	for (i = 0, n = g->entries; i < g->nr_entries; i++, n++) {
		id = btf_find_by_name_kind(btf, n->ops, BTF_KIND_STRUCT);
		if (id < 0) {
			compute_report(NULL, g, "struct %s does not exist", n->ops);
			return -ENOENT;
		}
		info->ops[i] = compute_id(btf, id);
		if (!compute_of_owner(g, btf, info->ops[i])) {
			compute_report(NULL, g, "struct %s is not defined in the module that owns the path",
				       n->ops);
			return -EINVAL;
		}
		info->member[i] = U32_MAX;
		for_each_member(j, btf_type_by_id(btf, id), member)
			if (!strcmp(btf_name_by_offset(btf, member->name_off), n->member))
				info->member[i] = j;
		if (info->member[i] == U32_MAX) {
			compute_report(NULL, g, "struct %s has no member %s", n->ops, n->member);
			return -ENOENT;
		}
		/*
		 * The invocation is an argument of the member that points to the struct. The
		 * verifier picks the one that is a __ref argument, see compute_enter().
		 */
		member = &btf_type_member(btf_type_by_id(btf, id))[info->member[i]];
		t = btf_type_skip_modifiers(btf, member->type, NULL);
		t = t && btf_type_is_ptr(t) ? btf_type_skip_modifiers(btf, t->type, NULL) : NULL;
		if (!t || !btf_type_is_func_proto(t) ||
		    (n->node != BPF_COMPUTE_NONE &&
		     !compute_count_args(btf, t, info->obj.id, &arg))) {
			compute_report(NULL, g, "%s.%s must be a function with a struct %s * argument",
				       n->ops, n->member, g->obj);
			return -EINVAL;
		}
		for (j = 0; j < BPF_COMPUTE_MAX_PATHS; j++) {
			o = bpf_compute_paths[j];
			for (k = 0; o && k < o->nr_entries; k++) {
				if (compute_id_eq(info->ops[i], o->info->ops[k]) &&
				    info->member[i] == o->info->member[k]) {
					compute_report(NULL, g, "%s.%s is already an entry of path %s",
						       n->ops, n->member, o->name);
					return -EEXIST;
				}
			}
		}
	}
	return 0;
}

/**
 * bpf_computation_graph_register - register the computation graph of a path
 * @g: the graph. It must not change until it is unregistered.
 *
 * Checks @g (see bpf_computation_graph_check()) and resolves its names against the BTF of its
 * owner. After this call, the verifier checks every program that gets an invocation of the
 * path or calls one of its kfuncs against the graph.
 *
 * Register the graph before the kfuncs and the struct_ops of the path become available to
 * programs: call this first in the init function of the owner, and call
 * bpf_computation_graph_unregister() last in its exit function.
 *
 * Returns 0, or a negative errno after a warning that explains the problem.
 */
int bpf_computation_graph_register(struct bpf_computation_graph *g)
{
	const struct bpf_compute_check_ops ops = {
		.find = compute_find,
		.report = compute_report,
		.next = compute_next,
	};
	struct bpf_computation_graph_info *info;
	struct btf *btf;
	u32 i, j, path;
	int err;

	if (!g->name)
		return -EINVAL;
	btf = btf_get_module_btf(g->owner);
	if (IS_ERR(btf))
		return PTR_ERR(btf);
	if (!btf)
		return -EOPNOTSUPP;
	info = kzalloc_obj(*info);
	if (!info) {
		btf_put(btf);
		return -ENOMEM;
	}
	info->btf = btf;

	down_write(&bpf_compute_sem);
	for (path = 0; path < BPF_COMPUTE_MAX_PATHS &&
	     (bpf_compute_paths[path] || bpf_compute_progs[path]); path++)
		;
	err = -ENOSPC;
	if (path == BPF_COMPUTE_MAX_PATHS)
		goto out;
	err = -EEXIST;
	if (compute_find(NULL, g->name))
		goto out;
	err = bpf_computation_graph_check(g, &info->d, &ops);
	err = err ?: compute_resolve_types(g, info);
	err = err ?: compute_resolve_kfuncs(g, info);
	err = err ?: compute_resolve_listed(g, info);
	err = err ?: compute_resolve_entries(g, info);
	if (err)
		goto out;
	info->path = path + 1;
	for (i = 0; i < g->nr_edges; i++) {
		if (!g->edges[i].kfunc)
			continue;
		for (j = 0; j < i; j++)
			if (g->edges[j].kfunc && compute_id_eq(info->edge[i], info->edge[j]))
				break;
		if (j < i)
			continue;
		info->kfunc[i].id = info->edge[i];
		info->kfunc[i].path = info->path;
		info->kfunc[i].kind = g->edges[i].kind;
		hash_add(bpf_compute_kfuncs, &info->kfunc[i].node, compute_id_hash(info->edge[i]));
	}
	for (i = 0; i < g->nr_kfuncs; i++) {
		info->listed[i].path = info->path;
		info->listed[i].kind = COMPUTE_KIND_LISTED;
		hash_add(bpf_compute_kfuncs, &info->listed[i].node,
			 compute_id_hash(info->listed[i].id));
	}
	for (i = 0; i < g->nr_queues; i++)
		bpf_compute_nr_handles += !!g->queues[i].handle;
	g->info = info;
	bpf_compute_paths[path] = g;
out:
	up_write(&bpf_compute_sem);
	if (err) {
		kfree(info);
		btf_put(btf);
	}
	return err;
}
EXPORT_SYMBOL_GPL(bpf_computation_graph_register);

/**
 * bpf_computation_graph_unregister - remove the computation graph of a path
 * @g: the graph, or one whose registration failed
 *
 * The caller makes sure that no program that uses the path is loaded or being loaded. This
 * holds when the owner of the path is going away.
 */
void bpf_computation_graph_unregister(struct bpf_computation_graph *g)
{
	struct bpf_computation_graph_info *info = g->info;
	u32 i;

	if (!info)
		return;
	down_write(&bpf_compute_sem);
	for (i = 0; i < g->nr_edges; i++)
		if (info->kfunc[i].path)
			hash_del(&info->kfunc[i].node);
	for (i = 0; i < g->nr_kfuncs; i++)
		hash_del(&info->listed[i].node);
	for (i = 0; i < g->nr_queues; i++)
		bpf_compute_nr_handles -= !!g->queues[i].handle;
	/*
	 * The key is off again, and it may go away with the owner. A program of the path that
	 * is not freed yet keeps the number of the path, and no longer counts for the key.
	 */
	for (i = 0; g->key && i < bpf_compute_progs[info->path - 1]; i++)
		static_branch_dec(g->key);
	bpf_compute_paths[info->path - 1] = NULL;
	g->info = NULL;
	up_write(&bpf_compute_sem);
	btf_put(info->btf);
	kfree(info);
}
EXPORT_SYMBOL_GPL(bpf_computation_graph_unregister);

/**
 * bpf_computation_graph_lease - how long an invocation may stay pending at a node
 * @g: the graph, which is registered
 * @node: the node
 *
 * Returns the smallest keep time, in ns, of the resources that an invocation holds at
 * @node, or BPF_COMPUTE_KEEP_INF if none of them has a limit. The subsystem resumes or ends
 * an invocation that is suspended at @node within this time.
 */
u64 bpf_computation_graph_lease(const struct bpf_computation_graph *g, u8 node)
{
	return node < g->nr_nodes ? g->info->d.lease[node] : 0;
}
EXPORT_SYMBOL_GPL(bpf_computation_graph_lease);

/**
 * bpf_computation_graph_held - the resources that an invocation holds at a node
 * @g: the graph, which is registered
 * @node: the node
 *
 * Returns one bit for each resource of @g.
 */
u32 bpf_computation_graph_held(const struct bpf_computation_graph *g, u8 node)
{
	return node < g->nr_nodes ? g->info->d.held[node] : 0;
}
EXPORT_SYMBOL_GPL(bpf_computation_graph_held);

/*
 * The functions below are for the verifier. The pointers they return stay valid while the
 * program that is being verified holds the BTF it asked with, see the top of this file.
 */
const struct bpf_computation_graph *bpf_compute_path(u8 path)
{
	const struct bpf_computation_graph *g;

	if (!path || path > BPF_COMPUTE_MAX_PATHS)
		return NULL;
	down_read(&bpf_compute_sem);
	g = bpf_compute_paths[path - 1];
	up_read(&bpf_compute_sem);
	return g;
}

const struct bpf_compute_derived *bpf_compute_derived(u8 path)
{
	const struct bpf_computation_graph *g = bpf_compute_path(path);

	return g ? &g->info->d : NULL;
}

u8 bpf_compute_of_kfunc(const struct btf *btf, u32 kfunc, u8 *kind)
{
	struct compute_kfunc *k;
	u8 path = 0;

	down_read(&bpf_compute_sem);
	k = compute_find_kfunc(compute_id(btf, kfunc));
	if (k && k->kind != COMPUTE_KIND_LISTED) {
		path = k->path;
		*kind = k->kind;
	}
	up_read(&bpf_compute_sem);
	return path;
}

u8 bpf_compute_of_listed_kfunc(const struct btf *btf, u32 kfunc)
{
	struct compute_kfunc *k;
	u8 path = 0;

	down_read(&bpf_compute_sem);
	k = compute_find_kfunc(compute_id(btf, kfunc));
	if (k && k->kind == COMPUTE_KIND_LISTED)
		path = k->path;
	up_read(&bpf_compute_sem);
	return path;
}

void bpf_compute_prog_get(u8 path)
{
	const struct bpf_computation_graph *g;

	down_write(&bpf_compute_sem);
	g = bpf_compute_paths[path - 1];
	bpf_compute_progs[path - 1]++;
	if (g && g->key)
		static_branch_inc(g->key);
	up_write(&bpf_compute_sem);
}

void bpf_compute_progs_put(u32 paths)
{
	const struct bpf_computation_graph *g;
	u32 i;

	down_write(&bpf_compute_sem);
	for (; paths; paths &= ~BIT(i)) {
		i = __ffs(paths);
		g = bpf_compute_paths[i];
		bpf_compute_progs[i]--;
		if (g && g->key)
			static_branch_dec(g->key);
	}
	up_write(&bpf_compute_sem);
}

static const struct bpf_compute_edge *compute_edge(u8 path, const struct btf *btf, u32 kfunc,
						   u8 node, bool any)
{
	const struct bpf_computation_graph *g = bpf_compute_path(path);
	struct compute_id id = compute_id(btf, kfunc);
	const struct bpf_compute_edge *e;
	u32 i;

	for (i = 0, e = g ? g->edges : NULL; g && i < g->nr_edges; i++, e++)
		if (e->kfunc && compute_id_eq(g->info->edge[i], id) &&
		    (any || e->from == node || e->from == BPF_COMPUTE_ANY))
			return e;
	return NULL;
}

const struct bpf_compute_edge *bpf_compute_step(u8 path, const struct btf *btf, u32 kfunc, u8 node)
{
	return compute_edge(path, btf, kfunc, node, false);
}

const struct bpf_compute_edge *bpf_compute_edge_of(u8 path, const struct btf *btf, u32 kfunc)
{
	return compute_edge(path, btf, kfunc, 0, true);
}

const struct bpf_compute_queue *bpf_compute_enq_queue(const struct btf *btf, u32 kfunc)
{
	const struct bpf_compute_edge *e;
	u8 path, kind;

	path = bpf_compute_of_kfunc(btf, kfunc, &kind);
	if (!path || kind != BPF_COMPUTE_ENQ)
		return NULL;
	e = bpf_compute_edge_of(path, btf, kfunc);
	return e ? &bpf_compute_path(path)->queues[e->queue] : NULL;
}

const struct bpf_compute_edge *bpf_compute_park(u8 path, u8 node, enum bpf_prog_type type)
{
	const struct bpf_computation_graph *g = bpf_compute_path(path);
	const struct bpf_compute_edge *e;
	u32 i;

	for (i = 0, e = g ? g->edges : NULL; g && i < g->nr_edges; i++, e++)
		if (e->kind == BPF_COMPUTE_PARK && e->from == node &&
		    g->queues[e->queue].type == type)
			return e;
	return NULL;
}

u8 bpf_compute_find_entry(const struct btf *btf, u32 ops, u32 member,
			  const struct bpf_compute_entry **entry)
{
	struct compute_id id = compute_id(btf, ops);
	const struct bpf_computation_graph *g;
	u8 path = 0;
	u32 i, j;

	down_read(&bpf_compute_sem);
	for (i = 0; i < BPF_COMPUTE_MAX_PATHS && !path; i++) {
		g = bpf_compute_paths[i];
		for (j = 0; g && j < g->nr_entries; j++) {
			if (compute_id_eq(g->info->ops[j], id) && g->info->member[j] == member) {
				*entry = &g->entries[j];
				path = i + 1;
				break;
			}
		}
	}
	up_read(&bpf_compute_sem);
	return path;
}

u8 bpf_compute_handle(const struct btf *btf, u32 btf_id, u8 *queue)
{
	const struct bpf_computation_graph *g;
	struct compute_id id;
	u8 path = 0;
	u32 i, j;

	if (!READ_ONCE(bpf_compute_nr_handles))
		return 0;
	id = compute_id(btf, btf_id);
	down_read(&bpf_compute_sem);
	for (i = 0; i < BPF_COMPUTE_MAX_PATHS && !path; i++) {
		g = bpf_compute_paths[i];
		for (j = 0; g && j < g->nr_queues; j++) {
			if (g->queues[j].handle && compute_id_eq(g->info->handle[j], id)) {
				*queue = j;
				path = i + 1;
				break;
			}
		}
	}
	up_read(&bpf_compute_sem);
	return path;
}

bool bpf_compute_is_obj(u8 path, const struct btf *btf, u32 btf_id)
{
	const struct bpf_computation_graph *g = bpf_compute_path(path);

	return g && compute_id_eq(g->info->obj, compute_id(btf, btf_id));
}

/*
 * Pick the kfunc that a landing pad calls to end an invocation at @node. The code at the
 * pad was verified for context @ctx. The pad needs an end edge from @node whose kfunc takes
 * only the invocation and requires nothing beyond @ctx.
 *
 * If several ends qualify, the choice is made in this order:
 *
 * 1. An end that lets the kernel finish the path, before one that ends the invocation for
 *    good.
 * 2. An end from every node, before one from @node only. Two states can reach the same
 *    instruction with the invocation at different nodes, and one pad must serve both. An
 *    end from every node is the same kfunc for both.
 * 3. The first edge in the table.
 *
 * Returns the BTF id of the kfunc and sets *@btf, or returns -ENOENT.
 */
int bpf_compute_end_kfunc(u8 path, u8 node, u32 ctx, const struct btf **btf)
{
	const struct bpf_computation_graph *g = bpf_compute_path(path);
	const struct bpf_compute_edge *e;
	u32 i, pass;

	if (!g || node >= g->nr_nodes)
		return -ENOENT;
	for (pass = 0; pass < 4; pass++) {
		for (i = 0, e = g->edges; i < g->nr_edges; i++, e++) {
			if (e->kind != BPF_COMPUTE_END || !test_bit(i, g->info->pad) ||
			    !(e->flags & BPF_COMPUTE_E_ABANDON) != (pass < 2) ||
			    (e->from == BPF_COMPUTE_ANY) != !(pass & 1) ||
			    (e->from != node && e->from != BPF_COMPUTE_ANY) ||
			    (bpf_compute_edge_ctx(g, &g->info->d, e, node) & ~ctx))
				continue;
			*btf = g->info->edge[i].btf;
			return g->info->edge[i].id;
		}
	}
	return -ENOENT;
}

/* The same for a continuation that the program took out of @queue. */
int bpf_compute_drop_kfunc(u8 path, u8 queue, u32 ctx, const struct btf **btf)
{
	const struct bpf_computation_graph *g = bpf_compute_path(path);
	const struct bpf_compute_edge *e;
	u32 i;

	for (i = 0, e = g ? g->edges : NULL; g && i < g->nr_edges; i++, e++) {
		if (e->kind != BPF_COMPUTE_DROP || !test_bit(i, g->info->pad) ||
		    e->queue != queue || (e->ctx & ~ctx))
			continue;
		*btf = g->info->edge[i].btf;
		return g->info->edge[i].id;
	}
	return -ENOENT;
}

const char *bpf_compute_node_name(u8 path, u8 node)
{
	const struct bpf_computation_graph *g = bpf_compute_path(path);

	return g && node < g->nr_nodes ? g->nodes[node] : "?";
}

static const char * const compute_ctx_names[] = {
	[0] = "task", [1] = "bh_off", [2] = "net", [3] = "cpu", [4] = "mm", [16] = "self",
};

/* Write the names of the properties in @ctx to @buf. */
const char *bpf_compute_ctx_str(u32 ctx, char *buf, size_t len)
{
	size_t n = 0;
	u32 i;

	if (!ctx)
		return "none";
	buf[0] = 0;
	for (i = 0; i < 32 && n < len; i++) {
		if (!(ctx & BIT(i)))
			continue;
		if (i < ARRAY_SIZE(compute_ctx_names) && compute_ctx_names[i])
			n += scnprintf(buf + n, len - n, "%s%s", n ? "|" : "", compute_ctx_names[i]);
		else
			n += scnprintf(buf + n, len - n, "%sbit%u", n ? "|" : "", i);
	}
	return buf;
}

#ifdef CONFIG_DEBUG_FS
static void compute_show_res(struct seq_file *m, const struct bpf_computation_graph *g, u32 res)
{
	bool first = true;
	u32 i;

	if (!res) {
		seq_puts(m, "-");
		return;
	}
	for (i = 0; i < g->nr_res; i++) {
		if (!(res & BIT(i)))
			continue;
		seq_printf(m, "%s%s", first ? "" : ",", g->res[i].name);
		first = false;
	}
}

static void compute_show_ns(struct seq_file *m, u64 ns)
{
	if (ns == BPF_COMPUTE_KEEP_INF)
		seq_puts(m, "inf");
	else
		seq_printf(m, "%lluns", ns);
}

static const char *compute_node(const struct bpf_computation_graph *g, u8 node)
{
	if (node == BPF_COMPUTE_ANY)
		return "*";
	return node < g->nr_nodes ? g->nodes[node] : "-";
}

static void compute_show(struct seq_file *m, const struct bpf_computation_graph *g)
{
	static const char * const kinds[] = { "op", "end", "enq", "park", "deq", "drop", "open" };
	static const char * const drops[] = { "complete", "handback", "abandon" };
	static const char * const fulls[] = { "decline", "fold", "drop", "wait" };
	const struct bpf_compute_derived *d = &g->info->d;
	const struct bpf_compute_resource *r;
	const struct bpf_compute_queue *q;
	const struct bpf_compute_entry *n;
	const struct bpf_compute_edge *e;
	const struct bpf_compute_spawn *s;
	char buf[80];
	u32 i;

	seq_printf(m, "path %u %s of struct %s", g->info->path, g->name, g->obj);
	if (g->capability)
		seq_printf(m, " capability=%u", g->capability);
	seq_printf(m, " progs=%u", bpf_compute_progs[g->info->path - 1]);
	if (g->key)
		seq_printf(m, " key=%s", str_on_off(static_key_enabled(g->key)));
	seq_puts(m, "\n");
	for (i = 0, r = g->res; i < g->nr_res; i++, r++) {
		seq_printf(m, "  resource %s%s ctx=%s keep=", r->name, r->borrowed ? " borrowed" : "",
			   bpf_compute_ctx_str(r->ctx, buf, sizeof(buf)));
		compute_show_ns(m, r->keep_ns);
		seq_puts(m, "\n");
	}
	for (i = 0; i < g->nr_nodes; i++) {
		seq_printf(m, "  node %s%s%s holds=", g->nodes[i],
			   (d->boundaries & BIT(i)) ? " boundary" : "",
			   (d->prog_nodes & BIT(i)) ? " prog" : "");
		compute_show_res(m, g, d->held[i]);
		seq_puts(m, " lease=");
		compute_show_ns(m, d->lease[i]);
		seq_puts(m, "\n");
	}
	for (i = 0, q = g->queues; i < g->nr_queues; i++, q++) {
		seq_printf(m, "  queue %s%s%s ctx=%s", q->name,
			   (q->flags & BPF_COMPUTE_Q_ORDERED) ? " ordered" : "",
			   (q->flags & BPF_COMPUTE_Q_CUSTOM) ? " custom" : "",
			   bpf_compute_ctx_str(q->ctx, buf, sizeof(buf)));
		if (!(q->flags & BPF_COMPUTE_Q_CUSTOM))
			seq_printf(m, " cap=%u full=%s drop=%s", q->cap, fulls[q->full],
				   drops[q->drop]);
		if (q->levels)
			seq_printf(m, " levels=%u", q->levels);
		if (q->type)
			seq_printf(m, " type=%u", q->type);
		if (q->handle)
			seq_printf(m, " handle=%s", q->handle);
		seq_puts(m, "\n");
	}
	for (i = 0, e = g->edges; i < g->nr_edges; i++, e++) {
		seq_printf(m, "  %s %s %s -> %s", kinds[e->kind], e->kfunc ?: "-",
			   compute_node(g, e->from), compute_node(g, e->to));
		if (e->kind >= BPF_COMPUTE_ENQ && e->kind <= BPF_COMPUTE_DROP)
			seq_printf(m, " queue=%s", g->queues[e->queue].name);
		seq_printf(m, " ctx=%s", bpf_compute_ctx_str(e->ctx, buf, sizeof(buf)));
		if (e->acq) {
			seq_puts(m, " acq=");
			compute_show_res(m, g, e->acq);
		}
		if (e->rel) {
			seq_puts(m, " rel=");
			compute_show_res(m, g, e->rel);
		}
		seq_printf(m, "%s%s%s%s\n", (e->flags & BPF_COMPUTE_E_ABANDON) ? " abandon" : "",
			   (e->flags & BPF_COMPUTE_E_BATCHED) ? " batched" : "",
			   (e->flags & BPF_COMPUTE_E_DECLINES) ? " declines" : "",
			   test_bit(i, g->info->pad) ? " pad" : "");
	}
	for (i = 0, n = g->entries; i < g->nr_entries; i++, n++)
		seq_printf(m, "  entry %s.%s at %s ctx=%s%s\n", n->ops, n->member,
			   compute_node(g, n->node), bpf_compute_ctx_str(n->ctx, buf, sizeof(buf)),
			   n->opener ? " opener" : "");
	for (i = 0, s = g->spawns; i < g->nr_spawns; i++, s++) {
		seq_printf(m, "  spawn %s by %s", s->child, s->kfunc ?: "-");
		if (!s->kfunc)
			seq_printf(m, " %s -> %s", compute_node(g, s->from),
				   compute_node(g, s->to));
		seq_puts(m, " borrows=");
		compute_show_res(m, g, s->borrows);
		seq_puts(m, "\n");
	}
	for (i = 0; i < g->nr_kfuncs; i++)
		seq_printf(m, "  kfunc %s\n", g->kfuncs[i]);
}

/*
 * /sys/kernel/debug/bpf_computation_graphs lists the registered paths together with the derived
 * data: the resources held at each node, the lease, the boundaries, and the nodes where a
 * program can hold an invocation.
 */
static int computation_graphs_show(struct seq_file *m, void *v)
{
	u32 i;

	down_read(&bpf_compute_sem);
	for (i = 0; i < BPF_COMPUTE_MAX_PATHS; i++)
		if (bpf_compute_paths[i])
			compute_show(m, bpf_compute_paths[i]);
	up_read(&bpf_compute_sem);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(computation_graphs);

static int __init bpf_computation_graph_init(void)
{
	debugfs_create_file("bpf_computation_graphs", 0400, NULL, NULL, &computation_graphs_fops);
	return 0;
}
late_initcall(bpf_computation_graph_init);
#endif
