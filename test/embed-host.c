// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — a host that embeds the engine the way a NetworkExtension provider
 * does, for run-embed-test.sh
 *
 * Only include/uvpn.h and libdco's packet interface: no tun device.  The
 * engine runs on a thread of its own; the tunnel's packets come and go
 * through callbacks, and this file is the tunnel's whole IP stack.  It
 * answers ICMP echo requests to the address the engine committed and
 * sends its own to a peer through the tunnel.
 *
 * Twice, to check that the engine can be started again in one process:
 *
 *   1. start the engine, wait for a committed set with an address;
 *   2. ping PEER through the tunnel;
 *   3. the first time: wait for ANSWER echo requests from the far end
 *      (the script pings the address the server pushed), ask for a
 *      reload and ping again;
 *   4. stop it: the empty set must be committed and the engine return 0.
 *
 * Every step prints an "embed-host:" line; the last one is "embed-host:
 * PASS" and the exit status 0, or a reason and 1.
 *
 * Usage: embed-host CONFIG PEER ANSWER
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "libdco.h"
#include "uvpn.h"

#define ICMP_ID	  0x5576
#define PING_LEN  (20 + 8 + 32)
#define RUNS	  2

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cond = PTHREAD_COND_INITIALIZER;

/* What the callbacks saw, under g_lock */
static struct {
	int commits;
	bool empty; /* the last set committed is empty */
	uint32_t addr; /* its IPv4 address, network order; 0: none */
	int replies; /* echo replies to our requests */
	int answered; /* echo requests answered */
	int sockets; /* socket_created calls */
	bool engine_done;
	int engine_rc;
} g;

static const char *g_config;

static void fail(const char *why)
{
	printf("embed-host: FAIL: %s\n", why);
	exit(1);
}

static uint16_t csum(const uint8_t *p, size_t len)
{
	uint32_t sum = 0;

	for (size_t i = 0; i + 1 < len; i += 2)
		sum += (uint32_t)(p[i] << 8 | p[i + 1]);
	if (len & 1)
		sum += (uint32_t)(p[len - 1] << 8);
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return (uint16_t)~sum;
}

static void put16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)v;
}

/* An echo request or reply from @src to @dst, checksums included */
static void make_icmp(uint8_t *pkt, size_t len, uint32_t src, uint32_t dst,
		      uint8_t type)
{
	pkt[0] = 0x45;
	pkt[1] = 0;
	put16(pkt + 2, (uint16_t)len);
	pkt[8] = 64; /* ttl */
	pkt[9] = IPPROTO_ICMP;
	memcpy(pkt + 12, &src, 4);
	memcpy(pkt + 16, &dst, 4);
	put16(pkt + 10, 0);
	put16(pkt + 10, csum(pkt, 20));
	pkt[20] = type;
	pkt[21] = 0;
	put16(pkt + 22, 0);
	put16(pkt + 22, csum(pkt + 20, len - 20));
}

/* --- the packet interface: the tunnel ------------------------------- */

static void on_rx(const uint8_t *pkt, size_t len, void *user_data)
{
	uint8_t reply[2048];
	size_t ihl;
	uint32_t src, dst;

	(void)user_data;
	if (len < 20 || pkt[0] >> 4 != 4)
		return;
	ihl = (size_t)(pkt[0] & 0xf) * 4;
	if (pkt[9] != IPPROTO_ICMP || len < ihl + 8 || len > sizeof(reply))
		return;
	memcpy(&src, pkt + 12, 4);
	memcpy(&dst, pkt + 16, 4);

	pthread_mutex_lock(&g_lock);
	if (pkt[ihl] == 0 && (pkt[ihl + 4] << 8 | pkt[ihl + 5]) == ICMP_ID &&
	    dst == g.addr) {
		g.replies++;
		pthread_cond_broadcast(&g_cond);
	} else if (pkt[ihl] == 8 && g.addr && dst == g.addr) {
		/* the same id, sequence and data back, from us, without
		 * the request's IP options
		 */
		size_t n = 20 + len - ihl;

		memset(reply, 0, 20);
		memcpy(reply + 20, pkt + ihl, len - ihl);
		make_icmp(reply, n, dst, src, 0);
		if (ldco_userspace_tx(reply, n) == 0)
			g.answered++;
		pthread_cond_broadcast(&g_cond);
	}
	pthread_mutex_unlock(&g_lock);
}

static const struct ldco_packet_io packet_io = {
	.rx = on_rx,
};

/* --- the platform table -------------------------------------------- */

static int on_commit(const struct uvpn_netset *s)
{
	static char set[UVPN_NETSET_TEXT_MAX];
	const char *line;
	char *save = NULL;
	uint32_t addr = 0;
	int records = 0;

	if (uvpn_netset_format(s, set, sizeof(set)) < 0) {
		printf("embed-host: set too large to format\n");
		return -1;
	}
	for (line = strtok_r(set, "\n", &save); line;
	     line = strtok_r(NULL, "\n", &save)) {
		printf("embed-host: set %s\n", line);
		records++;
		if (!addr && !strncmp(line, "addr=", 5)) {
			char a[INET6_ADDRSTRLEN];
			struct in_addr in;

			snprintf(a, sizeof(a), "%.*s",
				 (int)strcspn(line + 5, "/"), line + 5);
			if (inet_pton(AF_INET, a, &in) == 1)
				addr = in.s_addr;
		}
	}
	printf("embed-host: commit %d\n", records);

	pthread_mutex_lock(&g_lock);
	g.commits++;
	g.empty = records == 0;
	g.addr = addr;
	pthread_cond_broadcast(&g_cond);
	pthread_mutex_unlock(&g_lock);
	return 0;
}

static void on_socket(int fd)
{
	(void)fd;
	pthread_mutex_lock(&g_lock);
	g.sockets++;
	pthread_mutex_unlock(&g_lock);
}

static const struct uvpn_platform_ops platform_ops = {
	.commit = on_commit,
	.socket_created = on_socket,
};

static void on_log(const char *line, void *user_data)
{
	(void)user_data;
	printf("engine: %s", line);
}

/* --- the engine thread ---------------------------------------------- */

static void *engine(void *arg)
{
	char *argv[] = { "uvpn", "--config", (char *)g_config, NULL };
	int rc;

	(void)arg;
	rc = uvpn_main(3, argv);
	pthread_mutex_lock(&g_lock);
	g.engine_rc = rc;
	g.engine_done = true;
	pthread_cond_broadcast(&g_cond);
	pthread_mutex_unlock(&g_lock);
	return NULL;
}

/* Wait, under g_lock, until @cond holds or @secs pass: whether it holds */
#define WAIT_FOR(cond, secs)                                                  \
	({                                                                    \
		struct timespec dl_;                                          \
		clock_gettime(CLOCK_REALTIME, &dl_);                          \
		dl_.tv_sec += (secs);                                         \
		while (!(cond) &&                                             \
		       pthread_cond_timedwait(&g_cond, &g_lock, &dl_) == 0)   \
			;                                                     \
		(cond);                                                       \
	})

/* Ping @peer until 3 replies come, at most 25 requests 200 ms apart */
static void ping(uint32_t peer, const char *what)
{
	uint8_t pkt[PING_LEN];
	int start, got = 0;

	pthread_mutex_lock(&g_lock);
	start = g.replies;
	pthread_mutex_unlock(&g_lock);
	for (int seq = 0; seq < 25 && got < 3; seq++) {
		uint32_t src;
		int ret;

		pthread_mutex_lock(&g_lock);
		src = g.addr;
		pthread_mutex_unlock(&g_lock);
		memset(pkt, 0, sizeof(pkt));
		put16(pkt + 24, ICMP_ID);
		put16(pkt + 26, (uint16_t)seq);
		make_icmp(pkt, sizeof(pkt), src, peer, 8);
		ret = ldco_userspace_tx(pkt, sizeof(pkt));
		if (ret < 0 && ret != -EAGAIN) {
			printf("embed-host: ldco_userspace_tx: %s\n",
			       strerror(-ret));
			fail("the engine refused a packet");
		}
		usleep(200 * 1000);
		pthread_mutex_lock(&g_lock);
		got = g.replies - start;
		pthread_mutex_unlock(&g_lock);
	}
	printf("embed-host: %s: %d replies\n", what, got);
	if (got < 3)
		fail("no replies through the tunnel");
}

int main(int argc, char **argv)
{
	struct in_addr peer;
	int answer;

	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc != 4 || inet_pton(AF_INET, argv[2], &peer) != 1) {
		fprintf(stderr, "usage: %s CONFIG PEER ANSWER\n", argv[0]);
		return 2;
	}
	g_config = argv[1];
	answer = atoi(argv[3]);

	/* what a provider does before it starts the engine */
	setenv("LIBDCO_BACKEND", "userspace", 1);
	ldco_userspace_set_packet_io(&packet_io, NULL);
	uvpn_set_log_sink(on_log, NULL);
	uvpn_set_platform_ops(&platform_ops);

	for (int run = 1; run <= RUNS; run++) {
		pthread_t tid;
		bool ok;

		pthread_mutex_lock(&g_lock);
		g.commits = 0;
		g.addr = 0;
		g.replies = g.answered = g.sockets = 0;
		g.engine_done = false;
		pthread_mutex_unlock(&g_lock);
		if (pthread_create(&tid, NULL, engine, NULL))
			fail("cannot start the engine thread");

		pthread_mutex_lock(&g_lock);
		ok = WAIT_FOR(g.addr || g.engine_done, 30);
		ok = ok && !g.engine_done;
		pthread_mutex_unlock(&g_lock);
		if (!ok)
			fail("no tunnel address committed");
		printf("embed-host: up, run %d\n", run);

		ping(peer.s_addr, "ping");
		if (run == 1) {
			pthread_mutex_lock(&g_lock);
			ok = WAIT_FOR(g.answered >= answer, 20);
			printf("embed-host: answered %d\n", g.answered);
			pthread_mutex_unlock(&g_lock);
			if (!ok)
				fail("the far end's pings were not answered");

			uvpn_request_reload();
			sleep(2);
			ping(peer.s_addr, "ping after reload");
		}

		uvpn_request_stop();
		pthread_join(tid, NULL);
		pthread_mutex_lock(&g_lock);
		printf("embed-host: stopped, run %d: rc %d, %d commits, %d sockets\n",
		       run, g.engine_rc, g.commits, g.sockets);
		ok = g.engine_rc == 0 && g.empty && g.sockets > 0;
		pthread_mutex_unlock(&g_lock);
		if (!ok)
			fail("not a clean stop: an exit status, no empty set or no socket report");
		if (ldco_userspace_tx((const uint8_t *)"x", 1) != -ENODEV)
			fail("the packet interface takes packets with no engine");
	}
	printf("embed-host: PASS\n");
	return 0;
}
