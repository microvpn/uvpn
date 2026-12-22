/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn — the interface for an application that runs the engine itself
 *
 * The standalone daemon is a main() around uvpn_main().  An embedder (the
 * Android app's JNI bridge, a NetworkExtension provider) runs uvpn_main()
 * on a thread of its own instead, after taking over what uvpn would do to
 * the system: its network settings, through a platform table, and its log,
 * through a sink.  Everything here may be called from any thread unless
 * said otherwise.
 *
 * One engine per process: the table, the sink and the stop and reload
 * requests are process-global.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */
#ifndef UVPN_H
#define UVPN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Raised whenever this interface changes */
#define UVPN_API_VERSION 2

/*
 * Run the engine with the daemon's command line (argv[0] is ignored),
 * until it stops: on uvpn_request_stop(), or on a fatal error.  Returns
 * the daemon's exit status, 0 after a requested stop.  It may be run
 * again once it returned.
 */
int uvpn_main(int argc, char **argv);

/*
 * Ask the engine to stop: its sessions are torn down, telling each peer,
 * and uvpn_main() returns.  Async-signal-safe.
 */
void uvpn_request_stop(void);

/*
 * Ask the engine to read its config file again and apply what changed,
 * adding and removing servers and peers without disturbing the links that
 * stay.  Rewrite the file first.  Taken up within a second.
 */
void uvpn_request_reload(void);

/*
 * Check the config file @path as a start would, without starting anything:
 * it is parsed, its wire filters found and every key, certificate and
 * credential it names loaded.  The errors and warnings, one per line, go
 * to @out (@outlen bytes, NUL-terminated, truncated when full), never to
 * the log.  Also while the engine runs.  0 if the config is valid, else
 * -1.
 */
int uvpn_check_config(const char *path, char *out, size_t outlen);

/*
 * Answer the challenge an auth_pending() call announced with "CR_TEXT"
 * (@text: what the user typed, such as a one-time code, at most 511
 * bytes).  Ignored while the engine is not running.
 */
void uvpn_submit_cr_response(const char *text);

/*
 * Send every log line to @fn instead of stderr; NULL goes back to stderr.
 * @line is what stderr would get: a "YYYY-MM-DD HH:MM:SS.mmm " timestamp,
 * the "<peer>: " prefix of a line about one peer, the message and '\n'.
 * At most 511 bytes: a longer line is cut, and loses its '\n'.  Called
 * from the engine's threads.
 */
typedef void (*uvpn_log_fn)(const char *line, void *user_data);
void uvpn_set_log_sink(uvpn_log_fn fn, void *user_data);

enum uvpn_peer_state {
	UVPN_PEER_DOWN,
	UVPN_PEER_CONNECTING,
	UVPN_PEER_UP,
	UVPN_PEER_WAITING, /* a <peer> without remotes, not connected */
};

struct sockaddr;

/* One peer, as the embedder shows it.  The counters restart from 0 when
 * the peer reconnects (uptime restarts with them).
 */
struct uvpn_peer {
	const char *name; /* display name, which starts its lines in the log */
	const char *remote; /* transport address, "host:port"; "" if none */
	const char *proto; /* "udp" or "tcp" */
	enum uvpn_peer_state state;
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

/* The network settings in effect, as one set */
struct uvpn_netset;

/* Bytes the text of any set takes, NUL included */
#define UVPN_NETSET_TEXT_MAX 65536

/*
 * Write @s into @buf (@len bytes, NUL-terminated) as text: one "key=value"
 * line per address, route, default route, bypassed address and DNS record,
 * as docs/PRIVSEP.md describes under net-set.  The text's length, or -1
 * when @buf is too small, which UVPN_NETSET_TEXT_MAX bytes never are.
 */
int uvpn_netset_format(const struct uvpn_netset *s, char *buf, size_t len);

/* What uvpn would do to the system, done by the embedder instead.  Called
 * from the engine's thread, which waits for each call to return.
 */
struct uvpn_platform_ops {
	/* Make the network settings @s: the complete set in effect, on every
	 * change and at the start, the empty set at the end.  0, or -1 when
	 * it could not.  A failure must not leave less in the tunnel than
	 * before or than @s: uvpn then ends the session whose settings failed
	 * and commits again.  An embedder applies the set whole, e.g. in one
	 * VpnService.Builder.establish() on Android, keeping the old device
	 * on failure.  The device carries the set's addresses, one per family
	 * the tunnel carries, so a family without one stays out of the
	 * tunnel, and the servers' addresses come as routes into it (uvpn
	 * source-NATs their traffic).  @s is valid only during the call.
	 */
	int (*commit)(const struct uvpn_netset *s);

	/* every few seconds, and right away when a peer's state changes:
	 * every configured remote, every other live session and every <peer>
	 * waiting for one, in a stable order.  A peer missing from the list
	 * is gone.  The array and its strings are valid only during the call.
	 * Optional (may be NULL), as is auth_pending.
	 */
	void (*peer_status)(const struct uvpn_peer *peers, int count);

	/* A transport socket (UDP, TCP listener or connection) was created,
	 * before it carries traffic: where the system routes the embedder's
	 * own sockets into the tunnel, exempt it here (Android:
	 * VpnService.protect()).
	 */
	void (*socket_created)(int fd);

	/* The server deferred authentication and requires off-band MFA.
	 * @extra is the raw INFO_PRE payload, as an OpenVPN-compatible server
	 * sends it, so an embedder dispatches on the prefix:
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

	/* For a device that cannot send names to DNS servers by domain
	 * (Android): DNS query @query (@len bytes) for a name no pushed DNS
	 * record holds, to resolve out of the tunnel, answered with
	 * uvpn_dns_answer(@id, ...), or not at all (the client asks again).
	 * Returns at once; @query is valid only during the call.  NULL on a
	 * device that scopes DNS itself, which is then told the domains.
	 */
	void (*resolve_outside)(uint32_t id, const uint8_t *query, size_t len);
};

/*
 * The answer @msg (@len bytes) from out of the tunnel to the query
 * resolve_outside handed over as @id.  From any thread.  0, or -1 when it
 * cannot be taken (none is awaited, or too many wait).
 */
int uvpn_dns_answer(uint32_t id, const uint8_t *msg, size_t len);

/*
 * Take over the system's network settings with @ops, kept by reference
 * (NULL: uvpn configures its own tun device again).  Before uvpn_main().
 */
void uvpn_set_platform_ops(const struct uvpn_platform_ops *ops);

/*
 * Make wire filter @f (include/uvpn_plugin.h), compiled into the
 * application, known by its name to 'wire-filter' lines, as a plugin's
 * filters are.  @f is kept by reference.  Before uvpn_main().  0, or -1 on
 * an incomplete @f or a name already taken (logged).  The registration
 * lasts for the process, every later run included; registering @f again
 * does nothing.  An application loads no 'wire-plugin': it registers its
 * filters.  An embedder that owns the tun lowers its MTU by the largest
 * max_overhead of the filters in use.
 */
struct uvpn_wire_filter;
int uvpn_register_wire_filter(const struct uvpn_wire_filter *f);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_H */
