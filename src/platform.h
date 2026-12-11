/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn — platform operations (tun/route configuration, socket hooks)
 *
 * Everything uvpn does to the system besides moving packets goes through
 * this table, so an embedder can take those duties over.  Two built-in
 * implementations:
 *
 *   - the default ("ip" ops): shell out to ip(8), exactly the historical
 *     behaviour of the standalone Linux daemon;
 *
 *   - managed-tun ops (--tun-fd): the tunnel device is created, configured
 *     and owned by the embedder (e.g. Android VpnService + Builder), so
 *     address/route/link calls don't touch the system — they only emit
 *     parseable "managed-tun:" log lines, which are the embedder's signal
 *     to apply the corresponding configuration (a JNI bridge forwards them
 *     as callbacks; a test harness reads them from the log).
 *
 * socket_created() fires for every transport socket (UDP, the TCP
 * listener, each TCP connection) before it carries traffic: an Android
 * embedder must VpnService.protect() the fd there so tunnel transport
 * escapes the VPN's own routes.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */
#ifndef UVPN_PLATFORM_H
#define UVPN_PLATFORM_H

#include <stdbool.h>
#include <stdint.h>

enum platform_peer_state {
	PLATFORM_PEER_DOWN,
	PLATFORM_PEER_CONNECTING,
	PLATFORM_PEER_UP,
	PLATFORM_PEER_WAITING, /* a <peer> without remotes, not connected */
};

struct sockaddr;

/* One peer, as the embedder shows it.  The counters restart from 0 when
 * the peer reconnects (uptime restarts with them).
 */
struct platform_peer {
	const char *name; /* display name, the same as in the log */
	const char *remote; /* transport address, "host:port"; "" if none */
	const char *proto; /* "udp" or "tcp" */
	enum platform_peer_state state;
	bool server; /* a server we pull from, else a mesh peer */
	bool redirect4, redirect6; /* default route(s) through this peer */
	unsigned int uptime_secs; /* time UP */
	unsigned int retry_secs; /* DOWN: time to the next attempt, 0 if none */
	uint64_t rx_bytes, tx_bytes; /* tunnel payload while UP */
	uint64_t rx_pkts, tx_pkts;
	/* what its session's transport address is; NULL without a session */
	const struct sockaddr *addr;
	const char *vpn4, *vpn6; /* UP: its VPN addresses, or NULL */
};

/* What one pulled server pushed that is system policy rather than data
 * plane, for platform_ops.server_up()
 */
struct server_config {
	const char *name; /* the server's display name, as in the logs */
	/* its transport address, to keep outside a redirect */
	const struct sockaddr *remote;
	/* the server's VPN addresses, the next hop of a redirect; NULL when
	 * none
	 */
	const char *gw4;
	const char *gw6;
	/* ours, as it assigned them; NULL when none */
	const char *addr4;
	const char *addr6;
	bool redirect4; /* redirect-gateway, per family */
	bool redirect6;
	bool block_dns; /* block-outside-dns, in the profile or pushed */
	/* DNS servers, NULL-terminated, and for each the space-separated
	 * domains it is for ("": all names)
	 */
	const char *const *dns;
	const char *const *dns_domains;
};

struct platform_ops {
	/* bring the tunnel device up */
	int (*link_up)(const char *ifname);

	/* add/remove an address on the tunnel device */
	int (*addr_add)(const char *ifname, const char *addr, int prefix);
	int (*addr_del)(const char *ifname, const char *addr, int prefix);

	/* add/remove a route over the tunnel device.  @gateway is the
	 * next-hop VPN address (the route-gateway / peer VPN IP), required so
	 * the kernel ovpn MP path can resolve a routed subnet to a peer; NULL
	 * for an on-link host route to the peer itself.  @src is an optional
	 * source-address hint (may be NULL).  Both may be NULL.
	 */
	int (*route_add)(const char *ifname, const char *dst, int prefix,
			 const char *gateway, const char *src);
	int (*route_del)(const char *ifname, const char *dst, int prefix);

	/* a server-pushed DNS server, for the space-separated @domains, or
	 * for all names when @domains is "" (no teardown counterpart: Linux
	 * ops ignore it, an embedder's device dies with its fd).  Optional.
	 */
	void (*dns_add)(const char *addr, const char *domains);

	/* server pushed redirect-gateway: send the default route through the
	 * tunnel for the requested families (@ipv4 and/or @ipv6).  Optional.
	 */
	void (*redirect_gateway)(const char *ifname, bool ipv4, bool ipv6);

	/* address/routes/DNS are all reported — the signal an embedder
	 * (re-)establishes its device on: once per session, at startup when
	 * there is a static address (no session up yet), and after a reload
	 * removed a link
	 */
	void (*configured)(const char *ifname);

	/* managed-tun, once at startup, before anything else is reported: the
	 * one address of each family the embedder's device must carry — the
	 * static ifconfig / ifconfig-ipv6 one, else a placeholder never
	 * reported otherwise.  Every other address reported is a server's,
	 * to be routed into the device, not added: uvpn source-NATs the
	 * servers' traffic from these.  Optional (may be NULL).
	 */
	void (*tun_address)(const char *ifname, const char *v4,
			    const char *v6);

	/* one-shot per session: a summary of what THIS server pushed — its VPN
	 * address(es), routes and DNS, as space-separated token strings (empty
	 * when none), tagged with the server's display name (@server).  Lets an
	 * embedder show one info section per connected server.  Optional (may be
	 * NULL); a multi-server session fires it once per server.
	 */
	void (*server_info)(const char *server, const char *addr,
			    const char *routes, const char *dns);

	/* periodic (every few seconds) cumulative tunnel-payload counters,
	 * summed across the active peers; the consumer derives throughput
	 * from successive deltas
	 */
	void (*stats)(uint64_t rx_bytes, uint64_t tx_bytes, uint64_t rx_pkts,
		      uint64_t tx_pkts);

	/* periodic, with stats, and right away when a peer's state changes
	 * (before a lost server's server_down()): every configured remote,
	 * every other live session and every <peer> waiting for one, in a
	 * stable order.  A peer missing from the list is gone.  The array
	 * and its strings are valid only during the call.  Optional (may be
	 * NULL).
	 */
	void (*peer_status)(const struct platform_peer *peers, int count);

	/* a transport socket (UDP, TCP listener or connection) was created */
	void (*socket_created)(int fd);

	/* The server deferred authentication and requires off-band MFA.
	 * @extra is the raw INFO_PRE payload, exactly as stock OpenVPN emits
	 * to its management interface as >INFOMSG, so an embedder dispatches
	 * on the prefix:
	 *   "WEB_AUTH:<flags>:<url>" / "OPEN_URL:<url>"  open the URL (browser);
	 *   "CR_TEXT:<flags>:<challenge>"                prompt for a code, then
	 *                                                call uvpn_submit_cr_response().
	 * @timeout_secs is the window (in seconds) the user has to complete the
	 * off-band step before uvpn reaps the session — the server's requested
	 * value or a default when it sends none — so the embedder can show a
	 * countdown.  Fired at most once per session.  webauth/openurl need no
	 * response (the server pushes PUSH_REPLY/AUTH_FAILED unsolicited).
	 */
	void (*auth_pending)(const char *peer, const char *extra,
			     unsigned timeout_secs);

	/* Optional, for a system service that applies DNS and redirect-gateway
	 * itself: a pulled server's settings, once its addresses and routes
	 * are in place, and the end of that server's session (by name), if
	 * server_up() succeeded for it.  server_up() returns 0, or -1 when
	 * the settings could not be applied (it undoes what it applied): the
	 * session then fails.
	 */
	int (*server_up)(const struct server_config *c);
	void (*server_down)(const char *name);
};

/* The active table; never NULL (defaults to the "ip" ops). */
extern const struct platform_ops *platform;

/* Select the built-in managed-tun ops (see above). */
void platform_use_managed_tun(void);

/* Install a custom table (embedder/JNI); pass NULL to restore defaults. */
void platform_set_ops(const struct platform_ops *ops);

/* Install the table of a privileged helper (docs/PRIVSEP.md), which
 * configures a device uvpn's own: unlike platform_set_ops(), the device
 * does not count as embedder-owned (platform_is_managed_tun())
 */
void platform_use_helper(const struct platform_ops *ops);

/* True unless the standalone daemon's default ("ip" ops) is active, i.e. the
 * tun device is embedder-owned (managed-tun or a custom table).  Such a device
 * carries a single address and cannot express a per-route source, so a
 * multi-server session needs data-plane source-NAT instead (ldco_peer_set_snat).
 */
bool platform_is_managed_tun(void);

#endif /* UVPN_PLATFORM_H */
