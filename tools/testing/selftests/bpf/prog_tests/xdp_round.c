// SPDX-License-Identifier: GPL-2.0
/*
 * The round, see progs/xdp_round.c: a link attaches it, one at a time, and
 * nothing else attaches it; over a veth pair it answers a UDP client from
 * the request's turns in rounds, which follow one another at once where
 * nothing arrives, and come by the polls that the kernel keeps owed beyond
 * the bound of that.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <pthread.h>
#include <sched.h>
#include <test_progs.h>
#include <network_helpers.h>
#include <net/if.h>
#include <linux/if_link.h>
#include "xdp_round.skel.h"
#include "xdp_round_fail.skel.h"

#define NS_SRV		"xdp_round_srv"
#define NS_CLI		"xdp_round_cli"
#define DEV_SRV		"rdsrv"
#define DEV_CLI		"rdcli"
#define MAC_SRV		"02:00:00:00:79:01"
#define MAC_CLI		"02:00:00:00:79:02"
#define IP_SRV		"192.168.79.1"
#define IP_CLI		"192.168.79.2"
#define PORT		7779
#define TURNS		3
#define NR_REQUESTS	16
/* more rounds than follow one another at once, NAPI_ROUND_AGAIN, in net/core/napi_bpf.c */
#define TURNS_OWED	1000
#define ROUND_AGAIN	64
/* a long request's turns, and the work of each, some tens of microseconds; short ones beside it */
#define TURNS_LONG	2000
#define SPIN		50000
#define NR_SHORTS	5
#define TIMEOUT_MS	2000

/* The object with the program that parks loaded, and the others bound to it */
static struct xdp_round *load(void)
{
	struct xdp_round *skel = xdp_round__open();
	struct bpf_program *prog;

	if (!ASSERT_OK_PTR(skel, "xdp_round__open"))
		return NULL;
	bpf_object__for_each_program(prog, skel->obj)
		if (prog != skel->progs.round_owner &&
		    !ASSERT_OK(bpf_program__set_load_strategy(prog, BPF_PROG_LOAD_STRATEGY_MANUAL),
			       "set_load_strategy"))
			goto err;
	if (!ASSERT_OK(xdp_round__load(skel), "xdp_round__load"))
		goto err;
	bpf_object__for_each_program(prog, skel->obj) {
		if (prog == skel->progs.round_owner)
			continue;
		if (!ASSERT_OK(bpf_program__set_coro_prog_fd(prog, bpf_program__fd(skel->progs.round_owner)),
			       "set_coro_prog_fd") ||
		    !ASSERT_OK(bpf_program__load(prog), bpf_program__name(prog)))
			goto err;
	}
	return skel;
err:
	xdp_round__destroy(skel);
	return NULL;
}

/* What bpf_xdp_round_due() answers now */
static int ask(struct xdp_round *skel)
{
	char data[64] = {};
	LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = data, .data_size_in = sizeof(data), .repeat = 1);

	skel->data->due_ret = 1;
	if (!ASSERT_OK(bpf_prog_test_run_opts(bpf_program__fd(skel->progs.round_ask), &opts), "test_run"))
		return 1;
	return skel->data->due_ret;
}

/* A link attaches the round, one at a time, and nothing else attaches it. */
static void test_attach(void)
{
	struct xdp_round *skel = load();
	struct bpf_link *link = NULL, *again;
	int fd, err;

	if (!skel)
		return;
	ASSERT_EQ(ask(skel), -ENOENT, "due with no round");
	link = bpf_program__attach_xdp_round(skel->progs.round_entry);
	if (!ASSERT_OK_PTR(link, "attach round"))
		goto out;
	ASSERT_EQ(ask(skel), 0, "due");
	again = bpf_program__attach_xdp_round(skel->progs.round_entry);
	ASSERT_ERR_PTR(again, "attach a second round");
	ASSERT_EQ(libbpf_get_error(again), -EBUSY, "-EBUSY");
	/* a program of another attach type is no round */
	fd = bpf_link_create(bpf_program__fd(skel->progs.round_ask), 0, BPF_XDP_ROUND, NULL);
	ASSERT_EQ(fd, -EINVAL, "attach an XDP program as the round");
	if (fd >= 0)
		close(fd);
	/* nor is the round a device's program */
	err = bpf_xdp_attach(1, bpf_program__fd(skel->progs.round_entry), XDP_FLAGS_SKB_MODE, NULL);
	ASSERT_EQ(err, -EINVAL, "attach the round to a device");
	bpf_link__destroy(link);
	ASSERT_EQ(ask(skel), -ENOENT, "due once the round is gone");
	/* and it can be attached again */
	link = bpf_program__attach_xdp_round(skel->progs.round_entry);
	ASSERT_OK_PTR(link, "attach round again");
out:
	bpf_link__destroy(link);
	xdp_round__destroy(skel);
}

static int attach(const char *ns, const char *dev, struct bpf_program *prog)
{
	struct nstoken *tok = open_netns(ns);
	int ifindex, err;

	if (!ASSERT_OK_PTR(tok, "open_netns"))
		return -1;
	ifindex = if_nametoindex(dev);
	err = bpf_xdp_attach(ifindex, bpf_program__fd(prog), XDP_FLAGS_DRV_MODE, NULL);
	close_netns(tok);
	if (!ASSERT_GT(ifindex, 0, "if_nametoindex") || !ASSERT_OK(err, "bpf_xdp_attach"))
		return -1;
	return ifindex;
}

static int open_client(void)
{
	struct timeval tv = { .tv_sec = TIMEOUT_MS / 1000 };
	struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_port = htons(PORT),
	};
	struct nstoken *tok;
	int fd, one = 1;

	tok = open_netns(NS_CLI);
	if (!ASSERT_OK_PTR(tok, "open_netns cli"))
		return -1;
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	close_netns(tok);
	if (!ASSERT_GE(fd, 0, "socket"))
		return -1;
	inet_pton(AF_INET, IP_SRV, &addr.sin_addr);
	if (!ASSERT_OK(setsockopt(fd, SOL_SOCKET, SO_NO_CHECK, &one, sizeof(one)), "SO_NO_CHECK") ||
	    !ASSERT_OK(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)), "SO_RCVTIMEO") ||
	    !ASSERT_OK(connect(fd, (struct sockaddr *)&addr, sizeof(addr)), "connect")) {
		close(fd);
		return -1;
	}
	return fd;
}

/*
 * The client sends a datagram at a time and waits for it to come back: the request has its
 * first turn in the round after the poll that brought it, and its others in rounds that follow
 * at once, since nothing else arrives. Then several at once. With @owed one request has more
 * turns than rounds follow one another, and has the rest by polls that the kernel keeps owed.
 */
static void echo(bool owed)
{
	struct netns_obj *ns_srv = NULL, *ns_cli = NULL;
	struct xdp_round *skel = load();
	struct bpf_link *link = NULL;
	char buf[32], want[32];
	int fd = -1, i, len, n;

	if (!skel)
		return;
	skel->bss->port = PORT;
	skel->bss->turns = owed ? TURNS_OWED : TURNS;
	skel->links.round_polls = bpf_program__attach(skel->progs.round_polls);
	if (!ASSERT_OK_PTR(skel->links.round_polls, "attach round_polls"))
		goto out;
	ns_srv = netns_new(NS_SRV, false);
	ns_cli = netns_new(NS_CLI, false);
	if (!ASSERT_OK_PTR(ns_srv, "netns_new srv") || !ASSERT_OK_PTR(ns_cli, "netns_new cli"))
		goto out;
	SYS(out, "ip link add %s address %s netns %s type veth peer name %s address %s netns %s",
	    DEV_SRV, MAC_SRV, NS_SRV, DEV_CLI, MAC_CLI, NS_CLI);
	if (attach(NS_CLI, DEV_CLI, skel->progs.round_pass) < 0)
		goto out;
	SYS(out, "ip -n %s addr add %s/24 dev %s", NS_CLI, IP_CLI, DEV_CLI);
	SYS(out, "ip -n %s link set dev %s up", NS_CLI, DEV_CLI);
	SYS(out, "ip -n %s link set dev %s up", NS_SRV, DEV_SRV);
	SYS(out, "ip -n %s neigh add %s lladdr %s dev %s nud permanent", NS_CLI, IP_SRV, MAC_SRV,
	    DEV_CLI);
	if (attach(NS_SRV, DEV_SRV, skel->progs.round_owner) < 0)
		goto out;
	link = bpf_program__attach_xdp_round(skel->progs.round_entry);
	if (!ASSERT_OK_PTR(link, "attach round"))
		goto out;
	fd = open_client();
	if (fd < 0)
		goto out;

	if (owed) {
		__u64 polls = skel->bss->polls;

		len = snprintf(want, sizeof(want), "long request");
		if (!ASSERT_EQ(send(fd, want, len, 0), len, "send"))
			goto out;
		n = recv(fd, buf, sizeof(buf), 0);
		if (!ASSERT_EQ(n, len, "recv") || !ASSERT_MEMEQ(buf, want, len, "payload"))
			goto out;
		ASSERT_EQ(skel->bss->resumed, TURNS_OWED, "resumed");
		ASSERT_EQ(skel->bss->sent, 1, "sent");
		/* the poll that brought it, and an owed one for each ROUND_AGAIN rounds after the first */
		ASSERT_GE(skel->bss->polls - polls, TURNS_OWED / ROUND_AGAIN, "polls");
		ASSERT_EQ(skel->bss->refused, 0, "refused");
		goto out;
	}
	for (i = 0; i < NR_REQUESTS; i++) {
		len = snprintf(want, sizeof(want), "request %d", i);
		if (!ASSERT_EQ(send(fd, want, len, 0), len, "send"))
			goto out;
		n = recv(fd, buf, sizeof(buf), 0);
		if (!ASSERT_EQ(n, len, "recv") || !ASSERT_MEMEQ(buf, want, len, "payload"))
			goto out;
	}
	ASSERT_EQ(skel->bss->parked, NR_REQUESTS, "parked");
	ASSERT_EQ(skel->bss->resumed, NR_REQUESTS * TURNS, "resumed");
	ASSERT_EQ(skel->bss->sent, NR_REQUESTS, "sent");
	ASSERT_GE(skel->bss->rounds, NR_REQUESTS * TURNS, "rounds");
	ASSERT_EQ(skel->data->due_ret, 0, "due");
	ASSERT_EQ(skel->bss->refused, 0, "refused");
	ASSERT_EQ(skel->bss->send_failed, 0, "send_failed");

	/* several at once: each has its turns, in rounds that serve them all */
	for (i = 0; i < 4; i++) {
		len = snprintf(want, sizeof(want), "burst %d", i);
		if (!ASSERT_EQ(send(fd, want, len, 0), len, "send burst"))
			goto out;
	}
	for (i = 0; i < 4; i++) {
		n = recv(fd, buf, sizeof(buf), 0);
		if (!ASSERT_EQ(n, strlen("burst 0"), "recv burst"))
			goto out;
	}
	ASSERT_EQ(skel->bss->resumed, (NR_REQUESTS + 4) * TURNS, "resumed, burst");
	ASSERT_EQ(skel->bss->sent, NR_REQUESTS + 4, "sent, burst");
	ASSERT_EQ(skel->bss->destroyed, 0, "destroyed");
out:
	if (fd >= 0)
		close(fd);
	bpf_link__destroy(link);
	netns_free(ns_cli);
	netns_free(ns_srv);
	xdp_round__destroy(skel);
}

/* The NAPI thread of the server's device, which polls it in the kernel's threaded mode */
static int napi_thread(void)
{
	char path[64], comm[32];
	struct dirent *d;
	int pid = -1;
	DIR *dir;
	FILE *f;

	dir = opendir("/proc");
	if (!dir)
		return -1;
	while (pid < 0 && (d = readdir(dir))) {
		snprintf(path, sizeof(path), "/proc/%s/comm", d->d_name);
		f = fopen(path, "r");
		if (!f)
			continue;
		if (fgets(comm, sizeof(comm), f) && !strncmp(comm, "napi/" DEV_SRV "-", strlen("napi/" DEV_SRV "-")))
			pid = atoi(d->d_name);
		fclose(f);
	}
	closedir(dir);
	return pid;
}

/* Pin the caller to @cpu; false if it cannot be */
static bool pin(int cpu)
{
	cpu_set_t set;

	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	return !sched_setaffinity(0, sizeof(set), &set);
}

/* The first two CPUs the caller may run on, or false */
static bool two_cpus(cpu_set_t *allowed, int cpus[2])
{
	int i, nr = 0;

	if (sched_getaffinity(0, sizeof(*allowed), allowed))
		return false;
	for (i = 0; i < CPU_SETSIZE && nr < 2; i++)
		if (CPU_ISSET(i, allowed))
			cpus[nr++] = i;
	return nr == 2;
}

/* The pair, the program that parks on the server's end, the round, and a client */
static struct xdp_round *pair(struct netns_obj **ns_srv, struct netns_obj **ns_cli, struct bpf_link **link,
			      int *fd)
{
	struct xdp_round *skel = load();

	if (!skel)
		return NULL;
	skel->bss->port = PORT;
	skel->bss->turns = TURNS_LONG;
	skel->bss->spin = SPIN;
	*ns_srv = netns_new(NS_SRV, false);
	*ns_cli = netns_new(NS_CLI, false);
	if (!ASSERT_OK_PTR(*ns_srv, "netns_new srv") || !ASSERT_OK_PTR(*ns_cli, "netns_new cli"))
		return skel;
	SYS(out, "ip link add %s address %s netns %s type veth peer name %s address %s netns %s",
	    DEV_SRV, MAC_SRV, NS_SRV, DEV_CLI, MAC_CLI, NS_CLI);
	if (attach(NS_CLI, DEV_CLI, skel->progs.round_pass) < 0)
		goto out;
	SYS(out, "ip -n %s addr add %s/24 dev %s", NS_CLI, IP_CLI, DEV_CLI);
	SYS(out, "ip -n %s link set dev %s up", NS_CLI, DEV_CLI);
	SYS(out, "ip -n %s link set dev %s up", NS_SRV, DEV_SRV);
	SYS(out, "ip -n %s neigh add %s lladdr %s dev %s nud permanent", NS_CLI, IP_SRV, MAC_SRV,
	    DEV_CLI);
	if (attach(NS_SRV, DEV_SRV, skel->progs.round_owner) < 0)
		goto out;
	*link = bpf_program__attach_xdp_round(skel->progs.round_entry);
	if (!ASSERT_OK_PTR(*link, "attach round")) {
		*link = NULL;
		goto out;
	}
	*fd = open_client();
out:
	return skel;
}

/* The long request's reply, once it has had all its turns */
static void long_done(struct xdp_round *skel, int fd)
{
	char buf[32];
	int n;

	ASSERT_LT(skel->bss->resumed, TURNS_LONG, "the long request is not done yet");
	n = recv(fd, buf, sizeof(buf), 0);
	if (ASSERT_EQ(n, 4, "recv long") && ASSERT_MEMEQ(buf, "long", 4, "long payload"))
		ASSERT_EQ(skel->bss->resumed, TURNS_LONG, "resumed");
}

struct pinger {
	struct xdp_round *skel;
	int cpu, tx, rx;
	int fails;
	__u64 turns[NR_SHORTS];
};

/* From another CPU, while the long request has its turns: a datagram over loopback, and back */
static void *ping(void *arg)
{
	struct pinger *p = arg;
	char buf[8];
	__u64 at;
	int i;

	if (!pin(p->cpu)) {
		p->fails++;
		return NULL;
	}
	for (i = 0; i < NR_SHORTS; i++) {
		while (READ_ONCE(p->skel->bss->resumed) < (i + 1) * TURNS_LONG / (2 * NR_SHORTS))
			usleep(100);
		at = READ_ONCE(p->skel->bss->resumed);
		if (send(p->tx, "ping", 4, 0) != 4 || recv(p->rx, buf, sizeof(buf), 0) != 4) {
			p->fails++;
			return NULL;
		}
		p->turns[i] = READ_ONCE(p->skel->bss->resumed) - at;
	}
	return NULL;
}

/*
 * A packet that arrives while a long request has its turns in rounds one behind the other, in
 * softirq, is polled before the next of them: the kernel looks between two rounds at what
 * net_rx_action() would poll next. The rounds run on one CPU, where the client sent the long
 * request; from another a thread sends datagrams over loopback, whose RPS has that CPU take
 * them: the IPI puts its backlog on the CPU's poll list, as an interrupt puts a device's NAPI,
 * and raises no softirq while net_rx_action() runs.
 */
static void test_arrival(void)
{
	struct netns_obj *ns_srv = NULL, *ns_cli = NULL;
	struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_port = htons(PORT + 1),
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	struct pinger p = { .tx = -1, .rx = -1 };
	struct timeval tv = { .tv_sec = TIMEOUT_MS / 1000 };
	struct bpf_link *link = NULL;
	struct xdp_round *skel;
	struct nstoken *tok;
	cpu_set_t allowed;
	pthread_t thread;
	int fd = -1, cpus[2], i;

	if (!two_cpus(&allowed, cpus)) {
		test__skip();
		return;
	}
	skel = pair(&ns_srv, &ns_cli, &link, &fd);
	if (!skel || fd < 0)
		goto out;
	p.skel = skel;
	p.cpu = cpus[1];
	SYS(out, "ip -n %s link set dev lo up", NS_CLI);
	SYS(out, "ip netns exec %s sh -c 'echo %x > /sys/class/net/lo/queues/rx-0/rps_cpus'", NS_CLI,
	    1 << cpus[0]);
	tok = open_netns(NS_CLI);
	if (!ASSERT_OK_PTR(tok, "open_netns cli"))
		goto out;
	p.rx = socket(AF_INET, SOCK_DGRAM, 0);
	p.tx = socket(AF_INET, SOCK_DGRAM, 0);
	close_netns(tok);
	if (!ASSERT_GE(p.rx, 0, "socket") || !ASSERT_GE(p.tx, 0, "socket") ||
	    !ASSERT_OK(bind(p.rx, (struct sockaddr *)&addr, sizeof(addr)), "bind") ||
	    !ASSERT_OK(setsockopt(p.rx, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)), "SO_RCVTIMEO") ||
	    !ASSERT_OK(connect(p.tx, (struct sockaddr *)&addr, sizeof(addr)), "connect"))
		goto out;
	/* the server's device takes the long request on this CPU, in softirq, as it sends it */
	if (!ASSERT_TRUE(pin(cpus[0]), "pin the client"))
		goto out;
	if (!ASSERT_OK(pthread_create(&thread, NULL, ping, &p), "pthread_create"))
		goto out;
	if (!ASSERT_EQ(send(fd, "long", 4, 0), 4, "send long")) {
		pthread_join(thread, NULL);
		goto out;
	}
	pthread_join(thread, NULL);
	if (!ASSERT_EQ(p.fails, 0, "pings"))
		goto out;
	/* the turn in hand when it came, and the next one at most, as the pinger wakes */
	for (i = 0; i < NR_SHORTS; i++)
		ASSERT_LE(p.turns[i], 2, "turns while a ping went to and fro");
	long_done(skel, fd);
out:
	sched_setaffinity(0, sizeof(allowed), &allowed);
	if (p.rx >= 0)
		close(p.rx);
	if (p.tx >= 0)
		close(p.tx);
	if (fd >= 0)
		close(fd);
	bpf_link__destroy(link);
	netns_free(ns_cli);
	netns_free(ns_srv);
	xdp_round__destroy(skel);
}

/*
 * The same for a threaded NAPI: its thread, which has a CPU of its own, has one round after a
 * poll and polls the NAPI again before the next, so a short request that arrives on it while a
 * long one has its turns waits for one turn at most. The client sends from another CPU; the
 * short requests are counted and dropped, so that nothing comes back to the CPU of the rounds.
 */
static void test_arrival_threaded(void)
{
	struct netns_obj *ns_srv = NULL, *ns_cli = NULL;
	struct bpf_link *link = NULL;
	struct xdp_round *skel;
	int fd = -1, i, thread, cpus[2];
	cpu_set_t allowed, set;
	__u64 at, shorts;

	if (!two_cpus(&allowed, cpus)) {
		test__skip();
		return;
	}
	skel = pair(&ns_srv, &ns_cli, &link, &fd);
	if (!skel || fd < 0)
		goto out;
	SYS(out, "ip netns exec %s sh -c 'echo 1 > /sys/class/net/%s/threaded'", NS_SRV, DEV_SRV);
	thread = napi_thread();
	if (!ASSERT_GT(thread, 0, "napi thread"))
		goto out;
	CPU_ZERO(&set);
	CPU_SET(cpus[0], &set);
	if (!ASSERT_OK(sched_setaffinity(thread, sizeof(set), &set), "pin the napi thread") ||
	    !ASSERT_TRUE(pin(cpus[1]), "pin the client"))
		goto out;
	if (!ASSERT_EQ(send(fd, "long", 4, 0), 4, "send long"))
		goto out;
	for (i = 0; i < NR_SHORTS; i++) {
		while (READ_ONCE(skel->bss->resumed) < (i + 1) * TURNS_LONG / (2 * NR_SHORTS))
			usleep(100);
		shorts = READ_ONCE(skel->bss->shorts);
		at = READ_ONCE(skel->bss->resumed);
		if (!ASSERT_EQ(send(fd, "short", 5, 0), 5, "send short"))
			goto out;
		while (READ_ONCE(skel->bss->shorts) == shorts && READ_ONCE(skel->bss->resumed) < TURNS_LONG)
			usleep(10);
		/* the turn in hand when it came, and the next one at most */
		ASSERT_LE(skel->bss->short_at - at, 2, "turns before the short request");
	}
	ASSERT_EQ(skel->bss->shorts, NR_SHORTS, "shorts");
	long_done(skel, fd);
out:
	sched_setaffinity(0, sizeof(allowed), &allowed);
	if (fd >= 0)
		close(fd);
	bpf_link__destroy(link);
	netns_free(ns_cli);
	netns_free(ns_srv);
	xdp_round__destroy(skel);
}

void test_xdp_round(void)
{
	if (test__start_subtest("attach"))
		test_attach();
	if (test__start_subtest("echo"))
		echo(false);
	if (test__start_subtest("owed"))
		echo(true);
	if (test__start_subtest("arrival"))
		test_arrival();
	if (test__start_subtest("arrival_threaded"))
		test_arrival_threaded();
}

void test_xdp_round_verifier(void)
{
	RUN_TESTS(xdp_round_fail);
}
