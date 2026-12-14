// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */
#include <vmlinux.h>
#include <errno.h>
#include <bpf/bpf_helpers.h>
#include "bpf_experimental.h"
#include "bpf_arena_common.h"

#define CLOCK_MONOTONIC 1
#define ONE_HOUR_NS (3600ULL * 1000000000)

struct {
	__uint(type, BPF_MAP_TYPE_ARENA);
	__uint(map_flags, BPF_F_MMAPABLE | BPF_F_TYPED_ARENA);
	__uint(max_entries, 2);
#ifdef __TARGET_ARCH_arm64
	__ulong(map_extra, 1ULL << 32);
#else
	__ulong(map_extra, 1ULL << 44);
#endif
} arena SEC(".maps");

struct async_obj {
	__u64 cookie;
	struct bpf_timer timer;
	struct bpf_wq wq;
	struct bpf_task_work tw;
};

#define TYPE_ID bpf_core_type_id_local(struct async_obj)
#define SLOT_SIZE 64

int timer_fired, wq_fired, tw_fired;
__u64 timer_key, wq_key, tw_key;
void *ptr;

static __always_inline bool valid_args(void *map, struct async_obj *obj)
{
	return map == &arena && obj == ptr && obj->cookie == 42;
}

static int timer_cb(void *map, int *key, struct async_obj *obj)
{
	timer_key = (__u64)key;
	if (!valid_args(map, obj))
		timer_fired = -1;
	else if (++timer_fired == 1 && bpf_timer_start(&obj->timer, 0, 0))
		timer_fired = -2;
	return 0;
}

static int wq_cb(void *map, int *key, void *value)
{
	wq_key = (__u64)key;
	wq_fired = valid_args(map, value) ? 1 : -1;
	return 0;
}

static int tw_cb(struct bpf_map *map, void *key, void *value)
{
	tw_key = (__u64)key;
	tw_fired = valid_args(map, value) ? 1 : -1;
	return 0;
}

SEC("typed_arena")
int alloc_init(void *ctx)
{
	struct async_obj *hint, *obj;
	__u32 cnt = 1;
	void *page;

	hint = bpf_typed_arena_cast(0, struct async_obj);
	page = bpf_typed_arena_alloc_pages(&arena, TYPE_ID, hint, &cnt, NUMA_NO_NODE);
	if (!page)
		return 1;
	/* Use the second slot so a callback handed the page base fails the check. */
	obj = bpf_typed_arena_cast(page + SLOT_SIZE, struct async_obj);
	ptr = obj;
	obj->cookie = 42;
	if (bpf_timer_init(&obj->timer, &arena, CLOCK_MONOTONIC) ||
	    bpf_timer_set_callback(&obj->timer, timer_cb))
		return 2;
	if (bpf_wq_init(&obj->wq, &arena, 0) || bpf_wq_set_callback(&obj->wq, wq_cb, 0))
		return 3;
	return 0;
}

SEC("typed_arena")
int start_callbacks(void *ctx)
{
	struct async_obj *obj = bpf_typed_arena_cast(ptr, struct async_obj);
	struct task_struct *task = bpf_get_current_task_btf();

	if (bpf_timer_start(&obj->timer, 0, 0))
		return 1;
	if (bpf_wq_start(&obj->wq, 0))
		return 2;
	return bpf_task_work_schedule_signal(task, &obj->tw, &arena, tw_cb);
}

static __always_inline int check_closed(struct async_obj *obj)
{
	struct task_struct *task = bpf_get_current_task_btf();

	if (bpf_timer_init(&obj->timer, &arena, CLOCK_MONOTONIC) != -ENOENT)
		return 1;
	if (bpf_wq_init(&obj->wq, &arena, 0) != -ENOENT)
		return 2;
	if (bpf_task_work_schedule_resume(task, &obj->tw, &arena, tw_cb) != -ENOENT)
		return 3;
	return 0;
}

SEC("typed_arena")
int on_scratch(void *ctx)
{
	struct async_obj *obj = bpf_typed_arena_cast(__PAGE_SIZE, struct async_obj);

	WRITE_ONCE(obj->cookie, 1);
	return check_closed(obj);
}

SEC("typed_arena")
int release_pending(void *ctx)
{
	struct async_obj *obj = bpf_typed_arena_cast(ptr, struct async_obj);

	if (bpf_timer_start(&obj->timer, ONE_HOUR_NS, 0))
		return 4;
	bpf_typed_arena_free_pages(&arena, TYPE_ID, obj, 1);
	/*
	 * The worker must wait for this invocation. Check both the initialized
	 * object and a fresh slot on the same page while it is still mapped.
	 */
	if (bpf_timer_start(&obj->timer, 0, 0) != -ENOENT)
		return 5;
	if (bpf_wq_start(&obj->wq, 0) != -ENOENT)
		return 6;
	return check_closed(bpf_typed_arena_cast(0, struct async_obj));
}

static int release_cb(void *map, int *key, void *value)
{
	struct async_obj *obj = value;

	bpf_typed_arena_free_pages(&arena, TYPE_ID, obj, 1);
	/* The callback can still read the object but cannot operate on its timer. */
	wq_fired = bpf_timer_cancel(&obj->timer) == -ENOENT && obj->cookie == 42 ? 1 : -1;
	return 0;
}

SEC("typed_arena")
int release_from_wq(void *ctx)
{
	struct async_obj *obj = bpf_typed_arena_cast(ptr, struct async_obj);

	if (bpf_wq_set_callback(&obj->wq, release_cb, 0))
		return 1;
	return bpf_wq_start(&obj->wq, 0);
}

SEC("typed_arena")
int arm_pending(void *ctx)
{
	struct async_obj *obj = bpf_typed_arena_cast(ptr, struct async_obj);

	return bpf_timer_start(&obj->timer, ONE_HOUR_NS, 0);
}

SEC("typed_arena")
int reopen_timer(void *ctx)
{
	struct async_obj *fresh = bpf_typed_arena_cast(0, struct async_obj);
	struct async_obj *old = bpf_typed_arena_cast(ptr, struct async_obj);
	int ret;

	/*
	 * The last close must have detached the second slot's timer before
	 * admitting a fresh timer in the first slot. Otherwise its cleanup
	 * could still cancel the new timer.
	 */
	ret = bpf_timer_init(&fresh->timer, &arena, CLOCK_MONOTONIC);
	if (ret)
		return ret;
	if (bpf_timer_set_callback(&fresh->timer, timer_cb))
		return 1;
	if (bpf_timer_start(&old->timer, ONE_HOUR_NS, 0) != -EINVAL)
		return 2;
	if (bpf_timer_start(&fresh->timer, ONE_HOUR_NS, 0))
		return 3;
	return 0;
}

char _license[] SEC("license") = "GPL";
