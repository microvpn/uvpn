// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — platform operations: default ip(8) implementation and the
 * managed-tun (embedder-owned device) implementation.  On Windows the
 * default table configures the adapter through the IP Helper API instead
 * of ip(8) (platform_win.c).
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#include <stdio.h>
#include <stdlib.h>

#include "log.h"
#include "platform.h"
#ifdef _WIN32
#include "platform_win.h"
#endif

/* ------------------------------------------------------------------ */
/* Default ops: shell out to ip(8), the standalone-daemon behaviour     */
/* ------------------------------------------------------------------ */

#ifndef _WIN32
static int run(const char *cmd)
{
	int ret = system(cmd);

	if (ret != 0)
		logmsg("uvpn: failed: %s\n", cmd);
	return ret == 0 ? 0 : -1;
}

static int ip_link_up(const char *ifname)
{
	char cmd[160];

	snprintf(cmd, sizeof(cmd), "ip link set dev %s up", ifname);
	return run(cmd);
}

static int ip_addr_add(const char *ifname, const char *addr, int prefix)
{
	char cmd[192];

	snprintf(cmd, sizeof(cmd), "ip addr add %s/%d dev %s", addr, prefix,
		 ifname);
	return run(cmd);
}

static int ip_addr_del(const char *ifname, const char *addr, int prefix)
{
	char cmd[192];

	snprintf(cmd, sizeof(cmd), "ip addr del %s/%d dev %s", addr, prefix,
		 ifname);
	return run(cmd);
}

static int ip_route_add(const char *ifname, const char *dst, int prefix,
			const char *gateway, const char *src)
{
	char cmd[256];

	/* via <gateway> is what lets the kernel ovpn MP path resolve a
	 * routed subnet to a peer (next-hop = the peer's VPN address); an
	 * on-link route to the peer itself passes gateway == NULL.
	 */
	snprintf(cmd, sizeof(cmd), "ip route add %s/%d%s%s dev %s%s%s", dst,
		 prefix, gateway ? " via " : "", gateway ? gateway : "",
		 ifname, src ? " src " : "", src ? src : "");
	return run(cmd);
}

static int ip_route_del(const char *ifname, const char *dst, int prefix)
{
	char cmd[192];

	snprintf(cmd, sizeof(cmd), "ip route del %s/%d dev %s", dst, prefix,
		 ifname);
	return run(cmd);
}
#endif /* !_WIN32 */

static void ip_socket_created(int fd)
{
	(void)fd; /* nothing to do on plain Linux */
}

static void ip_dns_add(const char *addr, const char *domains)
{
	/* resolv.conf/resolved integration is out of scope for the
	 * standalone daemon */
	logmsg("uvpn: ignoring pushed DNS %s%s%s (unsupported here)\n", addr,
	       *domains ? " for " : "", domains);
}

static void ip_redirect_gateway(const char *ifname, bool ipv4, bool ipv6)
{
	/* replacing the host's default route (incl. the bypass route to
	 * the VPN server) is deliberately not done by the daemon */
	logmsg("uvpn: ignoring pushed redirect-gateway via %s (ipv4=%d ipv6=%d, unsupported here)\n",
	       ifname, ipv4, ipv6);
}

static void ip_configured(const char *ifname)
{
	(void)ifname; /* the device is configured in place; nothing to do */
}

static void ip_stats(uint64_t rx_bytes, uint64_t tx_bytes, uint64_t rx_pkts,
		     uint64_t tx_pkts)
{
	/* the standalone daemon does not surface periodic counters */
	(void)rx_bytes;
	(void)tx_bytes;
	(void)rx_pkts;
	(void)tx_pkts;
}

static void ip_auth_pending(const char *peer, const char *extra,
			    unsigned timeout_secs)
{
	/* the daemon cannot open a browser; log the URL/challenge so a human
	 * running it can act on it (and reply on stdin for CR_TEXT) */
	logmsg("uvpn: %s: off-band authentication required (%us): %s\n",
	       peer, timeout_secs, extra);
}

static const struct platform_ops ip_ops = {
#ifdef _WIN32
	.link_up = win_link_up,
	.addr_add = win_addr_add,
	.addr_del = win_addr_del,
	.route_add = win_route_add,
	.route_del = win_route_del,
#else
	.link_up = ip_link_up,
	.addr_add = ip_addr_add,
	.addr_del = ip_addr_del,
	.route_add = ip_route_add,
	.route_del = ip_route_del,
#endif
	.dns_add = ip_dns_add,
	.redirect_gateway = ip_redirect_gateway,
	.configured = ip_configured,
	.stats = ip_stats,
	.socket_created = ip_socket_created,
	.auth_pending = ip_auth_pending,
};

/* ------------------------------------------------------------------ */
/* Managed-tun ops: the embedder owns the device — report, don't act    */
/* ------------------------------------------------------------------ */

/*
 * One parseable line per event.  An embedder watching the log (or a JNI
 * bridge overriding the table) translates these into its own facility,
 * e.g. VpnService.Builder.addAddress()/addRoute() on Android.
 */

static int mt_link_up(const char *ifname)
{
	logmsg("managed-tun: link-up %s\n", ifname);
	return 0;
}

static int mt_addr_add(const char *ifname, const char *addr, int prefix)
{
	logmsg("managed-tun: addr-add %s %s/%d\n", ifname, addr, prefix);
	return 0;
}

static int mt_addr_del(const char *ifname, const char *addr, int prefix)
{
	logmsg("managed-tun: addr-del %s %s/%d\n", ifname, addr, prefix);
	return 0;
}

static int mt_route_add(const char *ifname, const char *dst, int prefix,
			const char *gateway, const char *src)
{
	logmsg("managed-tun: route-add %s %s/%d%s%s%s%s\n", ifname, dst, prefix,
	       gateway ? " via " : "", gateway ? gateway : "",
	       src ? " src " : "", src ? src : "");
	return 0;
}

static int mt_route_del(const char *ifname, const char *dst, int prefix)
{
	logmsg("managed-tun: route-del %s %s/%d\n", ifname, dst, prefix);
	return 0;
}

static void mt_socket_created(int fd)
{
	/* the embedder must protect()/police this fd; the log line carries
	 * the fd number for harnesses, a JNI bridge overrides the table
	 */
	logmsg("managed-tun: socket-created %d\n", fd);
}

static void mt_dns_add(const char *addr, const char *domains)
{
	char d[512];

	/* one token: "domains=a,b" */
	snprintf(d, sizeof(d), "%s", domains);
	for (char *c = d; *c; c++)
		if (*c == ' ')
			*c = ',';
	logmsg("managed-tun: dns-add %s%s%s\n", addr, *d ? " domains=" : "",
	       d);
}

static void mt_redirect_gateway(const char *ifname, bool ipv4, bool ipv6)
{
	logmsg("managed-tun: redirect-gateway %s ipv4=%d ipv6=%d\n", ifname,
	       ipv4, ipv6);
}

static void mt_configured(const char *ifname)
{
	logmsg("managed-tun: configured %s\n", ifname);
}

static void mt_tun_address(const char *ifname, const char *v4,
			   const char *v6)
{
	logmsg("managed-tun: tun-address %s %s %s\n", ifname, v4, v6);
}

static void mt_server_info(const char *server, const char *addr,
			   const char *routes, const char *dns)
{
	logmsg("managed-tun: server-info %s addr=[%s] routes=[%s] dns=[%s]\n",
	       server, addr, routes, dns);
}

static void mt_stats(uint64_t rx_bytes, uint64_t tx_bytes, uint64_t rx_pkts,
		     uint64_t tx_pkts)
{
	logmsg("managed-tun: stats rx_bytes=%llu tx_bytes=%llu rx_pkts=%llu tx_pkts=%llu\n",
	       (unsigned long long)rx_bytes, (unsigned long long)tx_bytes,
	       (unsigned long long)rx_pkts, (unsigned long long)tx_pkts);
}

static void mt_peer_status(const struct platform_peer *peers, int count)
{
	static const char *const state[] = { "down", "connecting", "up",
					     "waiting" };

	for (int i = 0; i < count; i++) {
		const struct platform_peer *p = &peers[i];

		logmsg("managed-tun: peer-status %s remote=%s proto=%s state=%s server=%d redirect4=%d redirect6=%d uptime=%u retry=%u rx_bytes=%llu tx_bytes=%llu\n",
		       p->name, p->remote, p->proto, state[p->state], p->server,
		       p->redirect4, p->redirect6, p->uptime_secs,
		       p->retry_secs, (unsigned long long)p->rx_bytes,
		       (unsigned long long)p->tx_bytes);
	}
}

static void mt_auth_pending(const char *peer, const char *extra,
			    unsigned timeout_secs)
{
	/* parseable line the embedder forwards to its UI (browser/code) */
	logmsg("managed-tun: auth-pending %s %u %s\n", peer, timeout_secs, extra);
}

static const struct platform_ops managed_tun_ops = {
	.link_up = mt_link_up,
	.addr_add = mt_addr_add,
	.addr_del = mt_addr_del,
	.route_add = mt_route_add,
	.route_del = mt_route_del,
	.dns_add = mt_dns_add,
	.redirect_gateway = mt_redirect_gateway,
	.configured = mt_configured,
	.tun_address = mt_tun_address,
	.server_info = mt_server_info,
	.stats = mt_stats,
	.peer_status = mt_peer_status,
	.socket_created = mt_socket_created,
	.auth_pending = mt_auth_pending,
};

/* ------------------------------------------------------------------ */

const struct platform_ops *platform = &ip_ops;
static bool platform_helper; /* platform_use_helper() */

void platform_use_managed_tun(void)
{
	platform = &managed_tun_ops;
	platform_helper = false;
}

void platform_set_ops(const struct platform_ops *ops)
{
	platform = ops ? ops : &ip_ops;
	platform_helper = false;
}

void platform_use_helper(const struct platform_ops *ops)
{
	platform = ops;
	platform_helper = true;
}

bool platform_is_managed_tun(void)
{
	return platform != &ip_ops && !platform_helper;
}
