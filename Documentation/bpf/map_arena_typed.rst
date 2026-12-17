.. SPDX-License-Identifier: GPL-2.0-only
.. Copyright (c) 2026 Meta Platforms, Inc. and affiliates.

================================
BPF_MAP_TYPE_ARENA: typed arenas
================================

The memory of an arena map that programs and user space share is the *raw
arena*. Either side can write any value at any address there, so the verifier
cannot rely on a layout, and a program cannot keep kptrs, timers or other
special fields in it. A *typed arena* holds objects of one struct from the
program's BTF, and the verifier checks accesses to them against the fields of
the struct, as it does for a map value.

Layout
======

A typed arena is a region of 4 GiB of kernel address space, aligned to its
size, that belongs to the arena map. User space does not map it. The region is
an array of slots, each the size of the struct rounded up to a power of two.
Pages are allocated and freed in *chunks*, each the larger of a slot and a page,
so a slot has all its pages or none. With 4 KiB pages, a struct of 500 bytes
has slots of 512 bytes and chunks of one page, and a struct of 10000 bytes has
slots and chunks of 16 KiB.

Objects are one slot apart, not ``sizeof`` apart. The macro
``bpf_typed_arena_slot_size()`` in ``bpf_helpers.h`` gives the slot size of a
struct as a constant, so the object after ``p`` is at
``(void *)p + bpf_typed_arena_slot_size(struct node)``.

Like the raw arena, a typed arena holds up to ``max_entries`` pages: only the
chunks that fit in the first ``max_entries`` pages of the region are allocated.
A map with N typed arenas can thus hold up to (N + 1) * ``max_entries`` pages.

Since the region is aligned to 4 GiB and the slot size is a power of two,
``base + ((u32)value & ~(slot - 1))`` is the start of a slot for any value,
where ``base`` is the start of the region. The ``arena_type_cast`` instruction
uses this to turn any value into a pointer to an object, see
:doc:`linux-notes`.

An arena map gets a typed arena for each struct with special fields that its
programs use, when a program load first casts to the struct or allocates it.
The typed arena belongs to the BTF object of the load: programs loaded from one
object file share it, and two loads of the same file get separate ones, even
when they share the arena map. Once a load that uses it succeeds, the map keeps
the typed arena until the map is freed.

Pointers to objects
===================

A program gets a pointer to an object from ``arena_type_cast``, from
``bpf_typed_arena_alloc_pages()``, and as the value argument of a timer,
workqueue or task work callback, see below. A pointer member of an object loads
as a scalar, whatever its declared type, and so does a pointer that the program
reads from the raw arena. The program casts it before it dereferences it. A cast
of NULL gives the first object, so the program tests for NULL first::

  next = node->next;
  if (!next)
          break;
  node = bpf_arena_type_cast(next, struct node);

Through such a pointer the program reads and writes the members of the struct,
at constant offsets and at bounded variable offsets into an array, also with
atomic instructions where the JIT supports them for arena. It does not access
the padding of the slot, and it does not write the special fields: it moves a
kptr in and out with ``bpf_kptr_xchg()`` or the atomic exchange instruction,
and uses a timer, workqueue or task work through its helpers. A plain 8-byte
load reads a kptr as from a map value.
Helpers that take memory and kfuncs that take a pointer to a struct, such as
``bpf_obj_drop()``, do not take a typed arena object.

Faults
======

A pointer can point to an object without a page: the cast accepts any value,
and a program can keep the address of an object that is freed. An access by the
program to such an object cancels the program, see Cancellation in
:doc:`verifier`. When a helper or kfunc that the program gives such an object
touches it, the kernel maps scratch memory there, so that the function can
finish, and cancels the program when the function returns. Scratch memory has
the layout of an object: page ``i`` of every chunk gets the same scratch page
``i``. It stays, with what the function left in it, until the typed arena is
destroyed, and its chunk is never allocated. The fault is reported in the
stderr stream of the program with the name of the struct. A fault by kernel
code that does not run for a call of the program, for example in an interrupt,
is only reported.

Pages
=====

::

  void *bpf_typed_arena_alloc_pages(void *map, u64 local_type_id, void *addr,
                                    u32 *page_cnt, int node_id);
  void bpf_typed_arena_free_pages(void *map, void *ptr, u32 page_cnt);

``bpf_typed_arena_alloc_pages()`` allocates zeroed pages for objects of the
struct with special fields whose ID in the program's BTF is ``local_type_id``,
which the program gets with ``bpf_core_type_id_local()``. ``page_cnt`` points
to the number of pages wanted, in memory that the program can write. The kfunc
rounds it up to whole chunks, which start at the chunk that holds ``addr``, or
anywhere if ``addr`` is NULL. It returns a pointer to the first object and
stores the number of pages that it mapped in ``*page_cnt``. These pages hold
``*page_cnt * PAGE_SIZE / bpf_typed_arena_slot_size(type)`` objects. It returns
NULL and leaves ``*page_cnt`` alone for no pages, when a chunk of the range is
taken or holds scratch memory, when the range does not fit in the first
``max_entries`` pages of the region, and when ``addr`` is not in the region of
the struct. The verifier replaces the type ID with the typed arena, so a call
must pass the same type on all paths.

``bpf_typed_arena_free_pages()`` frees the chunks that ``page_cnt`` pages cover
from the start of the chunk that holds ``ptr``, in any typed arena of the map,
up to the last chunk of the typed arena. Like ``bpf_arena_free_pages()``, it
returns nothing, and it does nothing for an address outside the typed arenas of
the map or past their last chunk, for no pages, and when it is out of memory.
The free takes effect after the programs that run at the time of the call have
finished. Until then they can use the objects, and their chunks are not
allocated again. The kernel then unmaps the chunks, frees the special fields of
their objects, releasing kptrs and cancelling timers, and gives the chunks back.
A pointer kept after that points to a new object or to a slot without a page.

Both kfuncs need ``CAP_PERFMON``, do not sleep, and can be called from any
program type and under a BPF spin lock.

Timers, workqueues and task work
================================

The struct can hold a ``struct bpf_timer``, ``struct bpf_wq`` or
``struct bpf_task_work``. Their helpers and kfuncs take a pointer to the field
in an object and the arena map as the map. The callback gets the arena map as
the map, NULL as the key and a pointer to the object as the value. A callback
is set and task work is scheduled only on an allocated object. A free cancels
these fields in the objects that it frees. As for other maps, the release of
the last user reference to the arena map cancels them in all objects, and a
callback can be set only while user space holds the map or it is pinned.

Limits
======

- The struct is at most 2 MiB, and its slot must fit in ``max_entries`` pages.
- Kptrs, ``bpf_timer``, ``bpf_wq`` and ``bpf_task_work`` are the special fields
  supported. A struct with a ``bpf_spin_lock``, ``bpf_res_spin_lock``, list or
  rbtree head or node, ``bpf_refcount``, ``bpf_rcu_head`` or uptr is rejected.
- Special fields must be 8-byte aligned in the struct and must not cross a page
  boundary.
- Typed arenas need the BPF JIT, on x86-64 or arm64.
- Each typed arena reserves 4 GiB of kernel address space and allocates the
  page tables for all of it when it is created, 8 MiB with 4 KiB pages. The
  memory usage of the map in fdinfo counts them.
- A new load of an object file against a pinned arena map gets new typed
  arenas, and the earlier ones stay until the map is freed.
