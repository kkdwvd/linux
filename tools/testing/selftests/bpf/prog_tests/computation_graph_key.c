// SPDX-License-Identifier: GPL-2.0
/*
 * The static key of a path. The path "testmod_job" of bpf_testmod names a key, see
 * test_kmods/bpf_testmod_graph.h, and the kernel keeps it on while a program that takes part
 * in the path is loaded: a server, a program that calls edges, and a program that only calls
 * a kfunc that the graph lists. The key is off before the load and once the program is
 * freed, also if the verifier refused it. A program that takes no part leaves it off.
 *
 * The other tests of the path load programs that turn the key on, so this one runs alone.
 */
#include <test_progs.h>
#include "cap_helpers.h"
#include "computation_graph_cap.skel.h"

/* Load the program @name of progs/computation_graph_cap.c alone. NULL with *@err if it fails. */
static struct computation_graph_cap *load_one(const char *name, int *err)
{
	struct computation_graph_cap *skel = computation_graph_cap__open();
	struct bpf_program *prog, *other;

	*err = -ENOENT;
	if (!ASSERT_OK_PTR(skel, "open"))
		return NULL;
	prog = bpf_object__find_program_by_name(skel->obj, name);
	if (!ASSERT_OK_PTR(prog, name))
		goto err;
	bpf_object__for_each_program(other, skel->obj)
		bpf_program__set_autoload(other, other == prog);
	/* The member is loaded with its map. */
	bpf_map__set_autocreate(skel->maps.cap_ops, prog == skel->progs.cap_server);
	*err = computation_graph_cap__load(skel);
	if (!*err)
		return skel;
err:
	computation_graph_cap__destroy(skel);
	return NULL;
}

/* Is the key of the path on? */
static int key_on(struct computation_graph_cap *reader)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts);
	int err;

	err = bpf_prog_test_run_opts(bpf_program__fd(reader->progs.cap_active), &opts);
	if (!ASSERT_OK(err, "cap_active"))
		return -1;
	return opts.retval;
}

/*
 * A program stops counting where it is freed: in a work item, after a grace period. Poll the
 * key @polls times, a millisecond apart. Returns true once it is off.
 */
static bool key_goes_off(struct computation_graph_cap *reader, int polls)
{
	int i;

	for (i = 0; i < polls; i++) {
		if (key_on(reader) <= 0)
			return true;
		usleep(1000);
	}
	return false;
}

#define KEY_POLLS	10000

void serial_test_computation_graph_key(void)
{
	static const char * const parts[] = { "cap_server", "cap_opens", "cap_flushes" };
	struct computation_graph_cap *reader, *skel, *other;
	__u64 caps = 0;
	int i, err;

	reader = load_one("cap_active", &err);
	if (!ASSERT_OK_PTR(reader, "cap_active"))
		return;
	/* The programs of the tests before this one are freed by now, or soon. */
	if (!ASSERT_TRUE(key_goes_off(reader, KEY_POLLS), "off before a load"))
		goto out;

	/* cap_opens calls two kfuncs of the path, and counts once. */
	for (i = 0; i < ARRAY_SIZE(parts); i++) {
		skel = load_one(parts[i], &err);
		if (!ASSERT_OK_PTR(skel, parts[i]))
			goto out;
		ASSERT_EQ(key_on(reader), 1, "on while the program is loaded");
		computation_graph_cap__destroy(skel);
		if (!ASSERT_TRUE(key_goes_off(reader, KEY_POLLS), "off after the program is freed"))
			goto out;
	}

	/* The key is on until the last program is freed. */
	skel = load_one("cap_opens", &err);
	other = load_one("cap_flushes", &err);
	if (ASSERT_OK_PTR(skel, "cap_opens") && ASSERT_OK_PTR(other, "cap_flushes")) {
		computation_graph_cap__destroy(skel);
		skel = NULL;
		ASSERT_FALSE(key_goes_off(reader, 200), "on while the other program is loaded");
	}
	computation_graph_cap__destroy(skel);
	computation_graph_cap__destroy(other);
	if (!ASSERT_TRUE(key_goes_off(reader, KEY_POLLS), "off after both are freed"))
		goto out;

	skel = load_one("cap_counts", &err);
	if (ASSERT_OK_PTR(skel, "cap_counts"))
		ASSERT_EQ(key_on(reader), 0, "off with a program that takes no part");
	computation_graph_cap__destroy(skel);

	/* The verifier counts the program, and then refuses it for the capability. */
	if (!ASSERT_OK(cap_disable_effective(1ULL << CAP_NET_ADMIN, &caps), "drop CAP_NET_ADMIN"))
		goto out;
	skel = load_one("cap_flushes", &err);
	ASSERT_OK(cap_enable_effective(caps, NULL), "restore CAP_NET_ADMIN");
	if (!ASSERT_NULL(skel, "cap_flushes without the capability"))
		computation_graph_cap__destroy(skel);
	ASSERT_EQ(err, -EPERM, "cap_flushes without the capability");
	ASSERT_TRUE(key_goes_off(reader, KEY_POLLS), "off after a load that failed");
out:
	computation_graph_cap__destroy(reader);
}
