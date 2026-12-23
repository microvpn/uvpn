/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn — per-peer connection state machine
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */
#ifndef UVPN_SESSION_H
#define UVPN_SESSION_H

#include "compat.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include <openssl/ssl.h>

#include "config.h" /* struct peer_iroute */
#include "crypto.h"
#include "proto.h"
#include "reliable.h"
#include "tls_wrap.h"

/* Forward declarations */
typedef struct ldco_context ldco_context_t;
typedef struct ldco_socket ldco_socket_t;
struct session;

/* ------------------------------------------------------------------ */
/* Session configuration (caller fills in before session_init())        */
/* ------------------------------------------------------------------ */

struct session_cfg {
	/* True when we initiate the connection (send HARD_RESET_CLIENT).
	 * The initiator is OpenVPN's "client" for all protocol and crypto
	 * purposes; the responder is the "server".
	 */
	bool is_initiator;

	/* Network: the session's libdco socket.  For UDP, the shared (or
	 * per-remote) datagram socket; when @tcp, the session's own
	 * connection, on which libdco frames control and data packets onto
	 * one stream.
	 */
	ldco_socket_t *sock;
	bool tcp;
	struct sockaddr_storage peer_addr;
	socklen_t peer_addrlen;

	/* Configured "host[:port]" of an initiated remote, used as the log
	 * prefix for this session; NULL for a responder, where the transport
	 * peer_addr is formatted instead.
	 */
	const char *peer_spec;
	/* The address dialed, when peer_spec is another one: added to the
	 * log prefix. NULL otherwise. */
	const char *peer_via;

	/* TLS credentials: either a file path or inline PEM material
	 * (the *_inline variant wins when both are set)
	 */
	const char *cert_file, *cert_inline;
	const char *key_file, *key_inline;
	const char *ca_file, *ca_inline; /* unused when fingerprints set */

	/* Table of acceptable peer certificate fingerprints (SHA-256).
	 * Shared by all sessions; any match is accepted.
	 * NULL / 0 means "use CA instead".
	 */
	const uint8_t (*peer_fingerprints)[32];
	int peer_fingerprint_count;

	/* remote-cert-tls server: the peer's certificate must be a TLS server
	 * certificate (keyUsage present, EKU serverAuth).  Set for pulled
	 * servers only.
	 */
	bool remote_cert_tls_server;

	/* Raw-key (WireGuard-style) identity.  When privkey_b64 is set our
	 * ML-DSA-65 key is presented to <peer>s as an RFC 7250 raw public
	 * key, instead of the cert/key fields above.  Both are 44
	 * base64 characters: the seed and the hash of the public key.
	 */
	const char *privkey_b64;
	const char *pubkey_b64;
	/* Mesh peers (<peer> blocks): when @peer_count points at a non-zero
	 * count, the peer is authenticated by its public key or certificate
	 * fingerprint against @peers (any match accepted), adopting that
	 * peer's name as the session identity.  The count is read live: a
	 * reload rewrites the table in place.
	 */
	const struct peer_id *peers;
	const int *peer_count;

	/* auth-user-pass credentials announced in key_method_2 (pull mode);
	 * NULL = send empty strings.  A server-pushed auth-token replaces
	 * the password on renegotiations (see struct session).
	 */
	const char *auth_user;
	const char *auth_pass;

	/* tls-crypt keys.  Both directional variants are provided so a
	 * session can flip its role (and thus its key direction) on a
	 * simultaneous open — two peers each configured to initiate toward
	 * the other.  @wrap_key is the active one for the current role and
	 * is selected from these by session_init() / the role flip; callers
	 * fill @wrap_key_initiator and @wrap_key_responder.
	 */
	struct tls_wrap_key wrap_key;
	struct tls_wrap_key wrap_key_initiator;
	struct tls_wrap_key wrap_key_responder;

	/* DCO handle (must be initialised before session_init()) */
	ldco_context_t *dco;

	/* Peer ID this session registers with DCO (locally unique).
	 * Announced to the peer via IV_ID: it must stamp this id on the
	 * data packets it sends to us.
	 */
	uint32_t dco_peer_id;

	/* tun interface name, for per-peer host route management */
	const char *ifname;

	/* Local VPN IPs announced to the peer via IV_IPV4 / IV_IPV6
	 * (either may be NULL: nothing is announced then)
	 */
	const char *local_vpn_ip4;
	const char *local_vpn_ip6;

	/* managed-tun: the tun's own address of each family, which a
	 * pulled server's traffic is source-NAT'd from */
	const char *tun_addr4, *tun_addr6;

	/* Static fallback for the peer's VPN IP (the optional second
	 * --ifconfig / --ifconfig-ipv6 argument, OpenVPN p2p style): used
	 * when the peer announces no IV_IPV4 / IV_IPV6, e.g. stock OpenVPN.
	 * NULL = none.
	 */
	const char *static_peer_vpn4;
	const char *static_peer_vpn6;

	/* Keepalive (seconds; 0 = disabled) */
	int keepalive_interval;
	int keepalive_timeout;

	/* Periodic data-channel key renegotiation (seconds; 0 = disabled) */
	int reneg_sec;

	/* The key-exchange groups to offer (tls-groups); NULL = the hybrid
	 * ML-KEM ones.  A session on a group outside those is logged.
	 */
	const char *tls_groups;

	/* The data ciphers to offer, in order (data-ciphers); NULL = the
	 * default */
	const char *data_ciphers;

	/* Pull mode, for a server (a 'remote' or <pull> block) in
	 * --mode server: after key_method_2 send PUSH_REQUEST and apply the
	 * server's PUSH_REPLY (ifconfig, peer-id, cipher, route-gateway,
	 * keepalive) before installing keys.  Initiated sessions only.
	 */
	bool pull;

	/* Locally-configured redirect-gateway (client-side --redirect-gateway):
	 * request the default route(s) through the tunnel. As in the stock
	 * OpenVPN-compatible client, a pushed redirect-gateway works on the
	 * same flags: it sets the IPv4 one, adds IPv6 with "ipv6", and with
	 * "!ipv4" takes the local IPv4 redirect back.
	 */
	bool redirect_gw4;
	bool redirect_gw6;

	/* Called once per session, on the initial negotiation only, when the
	 * peer has fully authenticated (TLS + key_method_2, and PUSH_REPLY in
	 * pull mode) and right before its keys, VPN IPs and routes are
	 * installed.  The owner uses it to retire a session this one
	 * supersedes (a peer restart) and to veto conflicting claims: a
	 * negative return fails the session instead of activating it.
	 * NULL = no hook.
	 */
	int (*pre_activate)(struct session *sess, void *arg);
	/* Called once on a responder, when its initiator has echoed our
	 * session id and right before the first TLS data is taken in: the
	 * point where answering starts to cost.  False fails the session.
	 * NULL = no hook.
	 */
	bool (*tls_start)(struct session *sess, void *arg);
	/* The session's network settings went into (sess->net_order set) or
	 * out of the ones in effect.  A negative return when they went in
	 * fails the session, whose settings then have not.  NULL = no hook.
	 */
	int (*net_changed)(struct session *sess, void *arg);
	void *hook_arg;
};

/* ------------------------------------------------------------------ */
/* Session state machine                                              */
/* ------------------------------------------------------------------ */

/* Seconds a session may sit in the handshake before being reaped; also the
 * floor for the pending-auth window the server may request (cap below).
 */
#define UVPN_HANDSHAKE_WINDOW 30

typedef enum {
	SESS_INIT = 0,
	SESS_RESET_SENT, /* initiator: sent HARD_RESET, awaiting reply     */
	SESS_RESET_RCVD, /* responder: received HARD_RESET, sent our reset */
	SESS_TLS_HANDSHAKE, /* TLS handshake in progress                      */
	SESS_KEY_EXCHANGE, /* TLS up; exchanging key_method_2 material       */
	SESS_PULL, /* pull mode: waiting for the server's PUSH_REPLY */
	SESS_AUTH_PENDING, /* server deferred auth; waiting on off-band MFA  */
	SESS_ACTIVE, /* data-channel keys installed in DCO             */
	SESS_ERROR,
} sess_state_t;

/* What a session's pinned identity is */
enum session_id_kind {
	SESSION_ID_NONE, /* none: a CA-verified server, or not yet */
	SESSION_ID_CERT, /* the SHA-256 fingerprint of a certificate */
	SESSION_ID_RAWKEY, /* the SHA-256 of a raw key's DER SPKI */
};

/* How a server we pull from ended a session */
enum pushed_end {
	PUSHED_END_NONE, /* it did not: reconnect as usual */
	PUSHED_END_RESTART, /* "RESTART": reconnect to the same remote */
	PUSHED_END_RESTART_NEXT, /* "RESTART,[N]": to the next remote */
	PUSHED_END_HALT, /* "HALT": do not reconnect */
};

struct session {
	sess_state_t state;
	struct session_cfg cfg;

	/* Our session ID and the peer's */
	uint8_t session_id[SESSION_ID_SIZE];
	uint8_t peer_session_id[SESSION_ID_SIZE];
	bool peer_session_id_known;
	/* Responder: the initiator has acknowledged our reset under our
	 * session id, so it sees what we send to its address */
	bool peer_echoed_sid;
	/* Responder: the tls_start hook has let the handshake begin */
	bool tls_started;

	/* Remote's IP/hostname: the session's name in status. In raw-key
	 * mode it is replaced, once the handshake completes, by the matched
	 * <peer>'s configured name (see matched_peer_name).
	 */
	char peer_name[64];
	/* Prefixed to this session's log messages: peer_name, and the
	 * address dialed if peer_name is another address */
	char log_name[160];

	/* Raw-key mode: true when this session authenticates by public key;
	 * matched_peer_name is filled by the verify callback with the name
	 * of the <peer> whose pubkey the remote presented.
	 */
	bool rawkey_mode;
	char matched_peer_name[64];

	/* The networks behind the matched <peer>, as the config had them
	 * when the peer was matched or last reloaded: routed to the peer,
	 * those of a family it has a VPN address of, while it is up.
	 */
	struct peer_iroute iroutes[MAX_IROUTES];
	int iroute_count;

	/* The pinned identity this session authenticated against (recorded
	 * by the verify callback): a certificate fingerprint or a raw-key
	 * hash, never confused for one another.  It lets a rekey be held to
	 * the same identity and a runtime trust revocation find the affected
	 * session.
	 */
	enum session_id_kind matched_id_kind;
	uint8_t matched_id[32];

	/* OpenSSL context */
	SSL_CTX *ssl_ctx;
	SSL *ssl;
	BIO *bio_in; /* we write peer data here; SSL reads from here  */
	BIO *bio_out; /* SSL writes here; we read and send over network */

	/* Reliability layer (one per direction) */
	struct reliable rel_send;
	struct reliable rel_recv;

	/* tls-crypt packet IDs: our send stream, and replay protection for
	 * the peer's (both span the whole session, rekeys included)
	 */
	struct tls_crypt_pid wrap_pid;
	struct tls_crypt_replay wrap_replay;

	/* Current key-exchange key_id (0-7) */
	uint8_t key_id;

	/* Soft-reset renegotiation in progress: the control channel runs a
	 * fresh handshake while the data plane stays on the old key
	 */
	bool rekeying;

	/* Our data ciphers, in order, and the peer's (its IV_CIPHERS: those
	 * we know, in its order) */
	ldco_cipher_t ciphers[MAX_DATA_CIPHERS];
	int cipher_count;
	ldco_cipher_t peer_ciphers[MAX_DATA_CIPHERS];
	int peer_cipher_count;
	/* The data cipher, chosen on the initial negotiation and kept */
	ldco_cipher_t cipher;

	/* When the current data-channel keys were installed (reneg timer) */
	time_t keys_installed_at;

	/* Pull mode: when the last PUSH_REQUEST went out (resend timer) */
	time_t last_push_req;

	/* Pending auth (off-band MFA): wall-clock deadline by which the
	 * browser/challenge auth must complete, else the session is reaped
	 * (overrides the normal handshake-age timeout); 0 = not pending.
	 * auth_pending_reported guards the one-shot platform->auth_pending();
	 * cr_pending is set while a CR_TEXT response is awaited from the user.
	 */
	time_t pending_auth_until;
	bool auth_pending_reported;
	bool cr_pending;

	/* Pull mode: the local VPN address(es) from the server's PUSH_REPLY,
	 * one per family (ifconfig / ifconfig-ipv6).  Also the source of the
	 * session's routes.
	 */
	char pushed_addr4[INET_ADDRSTRLEN];
	int pushed_prefix4;
	bool addr4_pushed;
	char pushed_addr6[INET6_ADDRSTRLEN];
	int pushed_prefix6;
	bool addr6_pushed;

	/* Peer registration state with DCO */
	bool dco_peer_registered;

	/* Learned from the peer's IV_ID: the id we must stamp on outgoing
	 * data packets (kernel tx_id)
	 */
	uint32_t peer_tx_id;
	bool peer_tx_id_set;

	/* The id the peer stamps on data packets it sends us, when it is
	 * NOT our locally-chosen dco_peer_id (kernel rx_id): a pulled
	 * server stamps the peer-id it pushed; a stock p2p peer stamps the
	 * exporter-derived p2p peer-id.  Sharing an rx_id across sessions is
	 * fine as long as each uses its own socket.
	 */
	uint32_t peer_rx_id;
	bool peer_rx_id_set;

	/* Learned from the peer's IV_IPV4 / IV_IPV6 */
	struct in_addr peer_vpn4;
	bool peer_vpn4_set;
	struct in6_addr peer_vpn6;
	bool peer_vpn6_set;
	char peer_vpn4_str[INET_ADDRSTRLEN];
	char peer_vpn6_str[INET6_ADDRSTRLEN];
	/* the VPN IPs above came from the peer's own IV_IPV4 / IV_IPV6 (not a
	 * static fallback or a pushed gateway): a rekey must repeat them, and
	 * no two sessions may hold the same one
	 */
	bool peer_vpn4_announced;
	bool peer_vpn6_announced;

	/* The identity the peer authenticated as on the initial negotiation
	 * (<peer> name and matched identity); every rekey handshake must
	 * present the same one.
	 */
	bool auth_identity_set;
	char auth_peer_name[64];
	enum session_id_kind auth_id_kind;
	uint8_t auth_id[32];

	/* Server-pushed auth-token (and optional auth-token-user): used in
	 * place of the configured password (username) in the key_method_2
	 * of every later renegotiation, exactly like stock OpenVPN.
	 */
	char auth_token[256];
	bool auth_token_set;
	char auth_token_user[128];
	bool auth_token_user_set;

	/* A PUSH_REPLY split by the server into parts ("push-continuation 2"
	 * on every part but the last): the options gathered so far, applied
	 * as one reply once the last part arrives.  Heap; NULL when idle.
	 */
	char *push_acc;
	size_t push_acc_len;

	/* Once up: the start of the message being read, kept as reads may
	 * cut it */
	char msg_head[32];
	uint8_t msg_head_len;

	/* What our server's RESTART or HALT asked for its link */
	enum pushed_end pushed_end;
	/* Its link stays down: a reconnect would fail the same way */
	bool no_reconnect;

	/* Server-pushed routes ("route"/"route-ipv6"), installed with the
	 * data channel and removed at teardown
	 */
#define MAX_PUSHED_ROUTES 256
	struct pushed_route {
		char dst[INET6_ADDRSTRLEN];
		int prefix;
	} pushed_routes[MAX_PUSHED_ROUTES];
	int pushed_route_count;
#define MAX_PUSHED_DNS 8
	/* server-pushed DNS resolvers, MAX_PUSHED_DNS in all, grouped by
	 * the names they are for
	 */
	struct pushed_dns {
		char domains[512]; /* space-separated; "" for all */
		char addr[MAX_PUSHED_DNS][INET6_ADDRSTRLEN];
		int count;
	} pushed_dns[MAX_PUSHED_DNS];
	int pushed_dns_count; /* groups */
	/* server pushed redirect-gateway: which default route(s) to send
	 * through the tunnel.  Per OpenVPN: redirect-gateway alone means IPv4
	 * only; the "!ipv4" flag drops IPv4, the "ipv6" flag adds IPv6.
	 */
	bool redirect_gw4;
	bool redirect_gw6;
	/* its addresses, routes and DNS are in the network settings, the
	 * net_order-th of any session to go in; 0: not
	 */
	uint64_t net_order;

	/* Start of the current negotiation (session creation or rekey),
	 * for handshake-age timeouts
	 */
	time_t created_at;

	/* first reached ACTIVE (0 before); rekeys keep it */
	time_t up_since;
	/* tunnel payload, refreshed by each stats poll */
	uint64_t rx_bytes, tx_bytes;
	uint64_t rx_pkts, tx_pkts;
};

/* ------------------------------------------------------------------ */
/* Public API                                                           */
/* ------------------------------------------------------------------ */

/*
 * session_init - initialise the session from cfg.
 * Returns 0 on success, -1 on error.
 */
int session_init(struct session *sess, const struct session_cfg *cfg);

/* Whether @groups is a tls-groups list of plain group names the TLS
 * library takes: 0, or -1
 */
int session_check_groups(const char *groups);

/* The most bytes a wire filter adds to a packet, which every control
 * packet leaves room for; 0 without filters.  Before any session. */
void session_set_wire_overhead(size_t bytes);

/*
 * session_free - release all resources.
 * Calls session_teardown(sess, false) first.
 */
void session_free(struct session *sess);

/*
 * session_teardown - remove the DCO peer and host routes.
 *
 * Idempotent: a second call is a no-op.  Pass @from_kernel = true when
 * the kernel already deleted the peer (peer_del notification) so that
 * ldco_del_peer() is not called again.
 */
void session_teardown(struct session *sess, bool from_kernel);

/* Whether the peer of @sess can serve network @r (a VPN address of its
 * family)
 */
bool session_iroute_routable(const struct session *sess,
			     const struct peer_iroute *r);

/*
 * Take the @n networks @r as the ones behind the peer of @sess (a reload):
 * those new are mapped to the peer in the data plane at once, those no
 * longer listed are copied to @gone (*@ngone of them), still mapped, for
 * session_drop_iroutes() once the network settings no longer route them.
 * Returns whether the list changed.
 */
bool session_set_iroutes(struct session *sess, const struct peer_iroute *r,
			 int n, struct peer_iroute *gone, int *ngone);
void session_drop_iroutes(struct session *sess, const struct peer_iroute *gone,
			  int ngone);

/*
 * session_start - send the initial HARD_RESET (initiator) or wait
 * (responder).  Call once after session_init().
 */
int session_start(struct session *sess);

/*
 * session_rekey_start - begin an OpenVPN-style soft-reset renegotiation
 * (P_CONTROL_SOFT_RESET_V1): a complete fresh TLS handshake and
 * key_method_2 exchange under the next key_id while the data channel
 * keeps running on the old key.  The new key is staged in the secondary
 * DCO slot and atomically swapped in on completion.
 * No-op unless the session is ACTIVE.  Returns 0 on success.
 */
int session_rekey_start(struct session *sess);

/*
 * session_set_wrap_keys - give a session that has not exchanged a packet
 * yet its tls-crypt keys: @ini and @resp, the initiator and responder views.
 */
void session_set_wrap_keys(struct session *sess, const struct tls_wrap_key *ini,
			   const struct tls_wrap_key *resp);

/*
 * session_recv_packet - process one incoming UDP payload.
 * @buf / @len: raw UDP payload (including tls-crypt header)
 * @src: source address of the UDP datagram
 *
 * Returns 0 on success, -1 on error.
 */
int session_recv_packet(struct session *sess, const uint8_t *buf, size_t len,
			const struct sockaddr *src, socklen_t srclen);

/*
 * session_tick - drive retransmission timers and flush pending TLS output.
 * Should be called on every event-loop iteration, which must come at least
 * every second and by the earliest control retransmission deadline.
 */
void session_tick(struct session *sess);

/*
 * session_send_cr_response - answer a pending crtext challenge.
 * Sends CR_RESPONSE,<base64(@text)> on the control channel; valid only
 * while the session awaits a response (cr_pending).  Returns 0, -1 on error.
 */
int session_send_cr_response(struct session *sess, const char *text);

/*
 * session_is_active - true when the data-channel is up.
 */
static inline bool session_is_active(const struct session *sess)
{
	return sess->state == SESS_ACTIVE;
}

/* Data-channel keys are installed: ACTIVE, or renegotiating from it (the
 * data plane keeps the current keys until the new ones are in).
 */
static inline bool session_has_keys(const struct session *sess)
{
	return sess->state == SESS_ACTIVE || sess->rekeying;
}

/*
 * session_handshake_stalled - true when the session has not reached
 * ACTIVE within @max_secs of its creation.  While waiting on off-band
 * auth (pending_auth_until set) the server's longer deadline applies
 * instead, so a browser/MFA flow is not reaped at the normal timeout.
 */
static inline bool session_handshake_stalled(const struct session *sess,
					     time_t now, int max_secs)
{
	if (sess->state == SESS_ACTIVE)
		return false;
	if (sess->pending_auth_until)
		return now >= sess->pending_auth_until;
	return now - sess->created_at >= max_secs;
}

#endif /* UVPN_SESSION_H */
