// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn: platform operations, the default ip(8) implementation and the
 * managed-tun (embedder-owned device) implementation.  On Windows the
 * default table sets addresses and routes through the IP Helper API
 * instead of ip(8) (platform_win.c).  Elsewhere it has none to set them
 * with: there uvpn runs embedded, with the embedder's table.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */
#define _POSIX_C_SOURCE 200809L /* popen */

#include "compat.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "log.h"
#include "netset.h"
#include "platform.h"
#ifdef _WIN32
#include "platform_win.h"
#endif

static char dev[64];

void platform_set_ifname(const char *ifname)
{
	snprintf(dev, sizeof(dev), "%s", ifname);
}

/* ------------------------------------------------------------------ */
/* Default ops: shell out to ip(8), the standalone daemon               */
/* ------------------------------------------------------------------ */

#ifdef __linux__
static int run(const char *fmt, ...)
{
	char cmd[320];
	va_list ap;
	int ret;

	va_start(ap, fmt);
	vsnprintf(cmd, sizeof(cmd), fmt, ap);
	va_end(ap);
	ret = system(cmd);
	if (ret != 0)
		logmsg("uvpn: failed: %s\n", cmd);
	return ret == 0 ? 0 : -1;
}

/* Whether the command @fmt prints anything */
static bool shows(const char *fmt, ...)
{
	char cmd[320], line[256];
	va_list ap;
	FILE *f;
	bool any;

	va_start(ap, fmt);
	vsnprintf(cmd, sizeof(cmd), fmt, ap);
	va_end(ap);
	f = popen(cmd, "r");
	if (!f)
		return false;
	any = fgets(line, sizeof(line), f) != NULL;
	pclose(f);
	return any;
}

/* "add" fails on what is there already: uvpn never takes over an
 * address or route it did not add, and leaves out one the system has
 */
static const char *const ip_verb[] = { "del", "add", "replace" };

static int left_out(const char *what, const char *ip, int prefix)
{
	logmsg("uvpn: %s %s/%d is the system's: left out\n", what, ip, prefix);
	return 1;
}

static int ip_addr(void *ctx, enum netset_op op, const struct netset_addr *a)
{
	char s[NETSET_ADDRLEN];

	(void)ctx;
	netset_ip_str(&a->ip, s);
	if (run("ip addr %s %s/%d dev %s", ip_verb[op], s, a->prefix, dev) == 0)
		return 0;
	if (op == NETSET_ADD &&
	    shows("ip -o addr show dev %s to %s/%d", dev, s,
		  a->ip.fam == AF_INET6 ? 128 : 32))
		return left_out("address", s, a->prefix);
	return -1;
}

/* "via <gateway>" lets the kernel ovpn MP path resolve a routed subnet to
 * a peer (next hop: the peer's VPN address); "src" picks this session's
 * own address when the device carries one per server
 */
static int ip_route(void *ctx, enum netset_op op,
		    const struct netset_route *r)
{
	char d[NETSET_ADDRLEN], g[NETSET_ADDRLEN], s[NETSET_ADDRLEN];

	(void)ctx;
	netset_ip_str(&r->dst, d);
	if (op == NETSET_REMOVE)
		return run("ip route del %s/%d dev %s", d, r->prefix, dev);
	if (run("ip route %s %s/%d%s%s dev %s%s%s", ip_verb[op], d, r->prefix,
		r->gw.fam ? " via " : "",
		r->gw.fam ? netset_ip_str(&r->gw, g) : "", dev,
		r->src.fam ? " src " : "",
		r->src.fam ? netset_ip_str(&r->src, s) : "") == 0)
		return 0;
	if (op == NETSET_ADD &&
	    shows("ip -%d route show exact %s/%d",
		  r->dst.fam == AF_INET6 ? 6 : 4, d, r->prefix))
		return left_out("route", d, r->prefix);
	return -1;
}
#elif !defined(_WIN32)
static int no_way(enum netset_op op)
{
	if (op == NETSET_REMOVE)
		return 0;
	logmsg("uvpn: no way to set addresses and routes on this system: it takes an embedder's platform table\n");
	return -1;
}

static int no_addr(void *ctx, enum netset_op op, const struct netset_addr *a)
{
	(void)ctx;
	(void)a;
	return no_way(op);
}

static int no_route(void *ctx, enum netset_op op, const struct netset_route *r)
{
	(void)ctx;
	(void)r;
	return no_way(op);
}
#endif

/* Replacing the host's default route and its resolver is not done by the
 * daemon
 */
static int ip_redirect(void *ctx, enum netset_op op,
		       const struct netset_redirect *r)
{
	char g[NETSET_ADDRLEN];

	(void)ctx;
	if (op != NETSET_REMOVE)
		logmsg("uvpn: redirect-gateway IPv%d via %s: not supported here, ignored\n",
		       r->fam == AF_INET6 ? 6 : 4, netset_ip_str(&r->gw, g));
	return 0;
}

static int ip_dns(void *ctx, enum netset_op op, const struct netset_dns *d)
{
	char s[NETSET_ADDRLEN];

	(void)ctx;
	if (op != NETSET_REMOVE)
		logmsg("uvpn: ignoring DNS %s%s%s (unsupported here)\n",
		       netset_ip_str(&d->servers[0], s),
		       d->ndomains ? " for " : "",
		       d->ndomains ? d->domains[0] : "");
	return 0;
}

static const struct netset_ops ip_netops = {
#ifdef _WIN32
	.addr = win_addr,
	.route = win_route,
#elif defined(__linux__)
	.addr = ip_addr,
	.route = ip_route,
#else
	.addr = no_addr,
	.route = no_route,
#endif
	.redirect = ip_redirect,
	.dns = ip_dns,
};

static int ip_commit(const struct uvpn_netset *s)
{
	static struct uvpn_netset cur, none;

	/* nothing in effect: a new device, at the start of a run */
	netset_init(&none);
#ifdef _WIN32
	if (netset_equal(&cur, &none) && win_link_up(dev) < 0)
		return -1;
#elif defined(__linux__)
	if (netset_equal(&cur, &none) && run("ip link set dev %s up", dev) < 0)
		return -1;
#endif
	return netset_apply(&cur, s, &ip_netops, dev) < 0 ? -1 : 0;
}

static void ip_socket_created(int fd)
{
	(void)fd; /* nothing to do on plain Linux */
}

static void ip_auth_pending(const char *peer, const char *extra,
			    unsigned timeout_secs)
{
	/* the daemon cannot open a browser; log the URL/challenge so a human
	 * running it can act on it (and reply on stdin for CR_TEXT) */
	logmsg("uvpn: %s: off-band authentication required (%us): %s\n",
	       peer, timeout_secs, extra);
}

static const struct uvpn_platform_ops ip_ops = {
	.commit = ip_commit,
	.socket_created = ip_socket_created,
	.auth_pending = ip_auth_pending,
};

/* ------------------------------------------------------------------ */
/* Managed-tun ops: the embedder owns the device, report, don't act     */
/* ------------------------------------------------------------------ */

/*
 * Parseable lines.  A commit is "managed-tun: set <record>" per record,
 * in the wire form of src/netset.h, then "managed-tun: commit <count>":
 * the embedder (re-)establishes its device with that set, none when it
 * is empty.
 */
static int mt_commit(const struct uvpn_netset *s)
{
	static char buf[UVPN_NETSET_TEXT_MAX];
	int n = 0;

	if (netset_format(s, buf, sizeof(buf)) < 0)
		return -1;
	for (char *l = buf, *e; *l; l = e + 1, n++) {
		e = strchr(l, '\n');
		*e = '\0';
		logmsg("managed-tun: set %s\n", l);
	}
	logmsg("managed-tun: commit %d\n", n);
	return 0;
}

static void mt_socket_created(int fd)
{
	/* the embedder must protect()/police this fd; the log line carries
	 * the fd number for harnesses, a JNI bridge overrides the table
	 */
	logmsg("managed-tun: socket-created %d\n", fd);
}

static void mt_peer_status(const struct uvpn_peer *peers, int count)
{
	static const char *const state[] = { "down", "connecting", "up",
					     "waiting" };

	for (int i = 0; i < count; i++) {
		const struct uvpn_peer *p = &peers[i];

		logmsg("managed-tun: peer-status %s remote=%s proto=%s state=%s server=%d redirect4=%d redirect6=%d uptime=%u retry=%u rx_bytes=%llu tx_bytes=%llu addr=%s dns=%s domains=%s routes=%s\n",
		       p->name, p->remote, p->proto, state[p->state], p->server,
		       p->redirect4, p->redirect6, p->uptime_secs,
		       p->retry_secs, (unsigned long long)p->rx_bytes,
		       (unsigned long long)p->tx_bytes, p->addr ? p->addr : "",
		       p->dns ? p->dns : "",
		       p->domains ? p->domains : "",
		       p->routes ? p->routes : "");
	}
}

static void mt_auth_pending(const char *peer, const char *extra,
			    unsigned timeout_secs)
{
	/* parseable line the embedder forwards to its UI (browser/code) */
	logmsg("managed-tun: auth-pending %s %u %s\n", peer, timeout_secs, extra);
}

static const struct uvpn_platform_ops managed_tun_ops = {
	.commit = mt_commit,
	.peer_status = mt_peer_status,
	.socket_created = mt_socket_created,
	.auth_pending = mt_auth_pending,
};

/* ------------------------------------------------------------------ */

const struct uvpn_platform_ops *platform = &ip_ops;
static bool platform_helper; /* platform_use_helper() */

void platform_use_managed_tun(void)
{
	platform = &managed_tun_ops;
	platform_helper = false;
}

void uvpn_set_platform_ops(const struct uvpn_platform_ops *ops)
{
	platform = ops ? ops : &ip_ops;
	platform_helper = false;
}

void platform_use_helper(const struct uvpn_platform_ops *ops)
{
	platform = ops;
	platform_helper = true;
}

int uvpn_netset_format(const struct uvpn_netset *s, char *buf, size_t len)
{
	return netset_format(s, buf, len);
}

bool platform_is_managed_tun(void)
{
	return platform != &ip_ops && !platform_helper;
}
