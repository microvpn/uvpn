/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn — platform operations (tun/route configuration, socket hooks)
 *
 * Everything uvpn does to the system besides moving packets goes through
 * this table, so an embedder can take those duties over.  Two built-in
 * implementations:
 *
 *   - the default ("ip" ops): shell out to ip(8), the standalone Linux
 *     daemon;
 *
 *   - managed-tun ops (--tun-fd): the tunnel device is created, configured
 *     and owned by the embedder (e.g. Android VpnService + Builder), so a
 *     commit does not touch the system: it emits parseable "managed-tun:"
 *     log lines, the embedder's signal to apply the set (a JNI bridge
 *     installs its own table; a test harness reads the log).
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
	/* its session's transport address; NULL without a session */
	const struct sockaddr *transport;
	const char *vpn4, *vpn6; /* UP: its VPN addresses, or NULL */
	/* comma-separated, while UP: a server's pushed addresses, or a mesh
	 * peer's VPN addresses, "addr/prefix", IPv4 first; what a server
	 * pushed: its DNS servers and the domains they are for (none: all
	 * names); and its routes, "dst/prefix": a server's pushed ones, or
	 * the networks behind a mesh peer (its iroutes).  NULL when none.
	 */
	const char *addr, *dns, *domains, *routes;
};

struct netset;

struct platform_ops {
	/* Make the network settings @s (src/netset.h): the complete set in
	 * effect, on every change and at the start, the empty set at the end.
	 * 0, or -1 when it could not.  A failure must not leave less in the
	 * tunnel than before or than @s: uvpn then ends the session whose
	 * settings failed and commits again.  An embedder applies the set
	 * whole, e.g. in one VpnService.Builder.establish() on Android,
	 * keeping the old device on failure.  The device carries the set's
	 * addresses; managed-tun: one per family the tunnel carries, so a
	 * family without one stays out of the tunnel, and the servers'
	 * addresses come as routes into it (uvpn source-NATs their traffic).
	 */
	int (*commit)(const struct netset *s);

	/* every few seconds, and right away when a peer's state changes:
	 * every configured remote, every other live session and every <peer>
	 * waiting for one, in a stable order.  A peer missing from the list
	 * is gone.  The array and its strings are valid only during the call.
	 * Optional (may be NULL), as is auth_pending.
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
};

/* The active table; never NULL (defaults to the "ip" ops). */
extern const struct platform_ops *platform;

/* Select the built-in managed-tun ops (see above). */
void platform_use_managed_tun(void);

/* Install a custom table (embedder/JNI); pass NULL to restore defaults. */
void platform_set_ops(const struct platform_ops *ops);

/* The tunnel device the default ops configure */
void platform_set_ifname(const char *ifname);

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
