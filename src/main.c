// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — minimal mesh-capable OpenVPN daemon
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 *
 * Every instance binds --port and accepts inbound connections; it
 * additionally keeps one session per peer it connects to, using one of
 * that peer's remotes at a time (they are alternatives).  Peers exchange
 * their VPN IP (IV_IPV4/IV_IPV6) and the peer-id to stamp on data
 * packets (IV_ID) in-band during the key exchange.
 *
 * Configuration comes from the command line and/or an OpenVPN-style
 * config file (--config FILE) with inline <cert>/<key>/... blocks; see
 * config.c and usage() for the option list.
 *
 * Note: configure each peer pair in ONE direction only (exactly one of
 * the two nodes lists the other as a remote); simultaneous connect
 * creates two redundant sessions.
 */

#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <openssl/ssl.h> /* OPENSSL_cleanse (OpenSSL and wolfSSL compat) */
#include <openssl/rand.h>

#include "libdco.h"
#include "config.h"
#include "clock.h"
#include "log.h"
#include "platform.h"
#include "proto.h"
#include "rawkey.h"
#include "session.h"
#include "tls_wrap.h"
#include "version.h" /* UVPN_GIT, generated at build time */

#ifndef UVPN_VERSION
#define UVPN_VERSION "dev"
#endif
#ifndef UVPN_GIT
#define UVPN_GIT "unknown"
#endif

#define MAX_SESSIONS 32
/* seconds before a stalled session dies (one source of truth in session.h) */
#define HANDSHAKE_TIMEOUT UVPN_HANDSHAKE_WINDOW
#define BACKOFF_INITIAL 1 /* reconnect backoff, seconds            */
#define BACKOFF_MAX 60

/* Inbound (responder) sessions are admitted before the peer has proven
 * anything, so they are rationed: at most PREAUTH_PER_HOST not yet
 * authenticated ones per source host, and one that has not delivered a
 * single valid control packet within PREAUTH_TIMEOUT (an idle TCP
 * connection) is reaped.  See admit_responder().
 */
#define PREAUTH_PER_HOST 4
#define PREAUTH_TIMEOUT 5 /* seconds */

#define AUTH_USER_MAX 128
#define AUTH_PASS_MAX 256

/* ------------------------------------------------------------------ */
/* Globals / signal handling                                            */
/* ------------------------------------------------------------------ */

static volatile sig_atomic_t g_stop;
static volatile sig_atomic_t g_reload;

/* Self-pipe for delivering an off-band crtext challenge response into the
 * poll loop from another thread (the embedding uvpn_submit_cr_response API).
 * The write side is a single atomic write of the NUL-terminated text.
 */
static int g_crresp_pipe[2] = { -1, -1 };

static void on_signal(int sig)
{
	if (sig == SIGHUP)
		g_reload = 1; /* re-read config, diff, apply the delta */
	else
		g_stop = 1;
	/* SIGHUP/SIGINT interrupt poll() with EINTR, so the loop notices the
	 * flag on its next iteration without any extra wakeup machinery.
	 */
}

/* ------------------------------------------------------------------ */
/* Remote endpoint resolution                                           */
/* ------------------------------------------------------------------ */

/*
 * Resolve a remote into a sockaddr.  @host is a bare IP literal or
 * hostname (no brackets, no embedded port) and @port is the UDP port —
 * exactly as OpenVPN's space-separated "remote HOST PORT" provides them,
 * so an IPv6 literal like "2001:db8::1" is passed through verbatim.
 *
 * @family is the bound socket's family: on a dual-stack AF_INET6
 * socket, IPv4 destinations must become v4-mapped IPv6 addresses.  Those
 * are mapped by hand rather than with AI_V4MAPPED, which Android's bionic
 * rejects and Windows applies only to names with no AAAA record at all:
 * resolving AF_UNSPEC keeps the system's address order (RFC 6724), which
 * puts IPv4 first on a host without IPv6 connectivity.
 */
static int resolve_remote(const char *host, int port, int family, int socktype,
			  struct sockaddr_storage *addr, socklen_t *addrlen)
{
	char port_str[8];

	snprintf(port_str, sizeof(port_str), "%d", port);

	struct addrinfo hints = {
		.ai_socktype = socktype,
		.ai_family = family == AF_INET6 ? AF_UNSPEC : family,
	};
	struct addrinfo *res = NULL;
	int err = getaddrinfo(host, port_str, &hints, &res);

	if (err) {
		plogmsg(host, "cannot resolve: %s\n", gai_strerror(err));
		return -1;
	}

	if (family == AF_INET6 && res->ai_family == AF_INET) {
		/* manual ::ffff:a.b.c.d mapping for the dual-stack socket */
		const struct sockaddr_in *v4 =
			(const struct sockaddr_in *)res->ai_addr;
		struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)addr;

		memset(v6, 0, sizeof(*v6));
		v6->sin6_family = AF_INET6;
		v6->sin6_port = v4->sin_port;
		v6->sin6_addr.s6_addr[10] = 0xff;
		v6->sin6_addr.s6_addr[11] = 0xff;
		memcpy(&v6->sin6_addr.s6_addr[12], &v4->sin_addr, 4);
		*addrlen = sizeof(*v6);
		freeaddrinfo(res);
		return 0;
	}

	memcpy(addr, res->ai_addr, res->ai_addrlen);
	*addrlen = (socklen_t)res->ai_addrlen;
	freeaddrinfo(res);
	return 0;
}

/* ------------------------------------------------------------------ */
/* UDP socket setup: always bind the listen port                        */
/* ------------------------------------------------------------------ */

/* Size of the transport sockets' send/receive buffers.  The userspace data
 * plane (udco) carries data packets over these sockets; the ~200 KB default
 * rmem/wmem overflows on a fast link and the kernel drops datagrams (seen as
 * TCP retransmits / UDP loss).  libdco uses SO_*BUFFORCE, which bypasses the
 * net.core.*mem_max cap when we hold CAP_NET_ADMIN (uvpn's netns), falling
 * back to the capped SO_*BUF.  Only the udco data plane rides these sockets
 * (the kernel backend keeps data off them), so this is a udco throughput/loss
 * knob and harmless otherwise.  Tunable via UVPN_UDP_BUF (bytes; 0 disables).
 */
static int udp_buf_size(void)
{
	const char *env = getenv("UVPN_UDP_BUF");

	return env ? atoi(env) : (4 * 1024 * 1024);
}

/* A dual-stack UDP socket owned by libdco, bound to @port (0 = ephemeral).
 * libdco polls and drains it and delivers its control packets to
 * on_control_rx(). */
static ldco_socket_t *create_udp_socket(ldco_context_t *dco, int port,
					int *family)
{
	ldco_socket_t *sock = ldco_udp_open(dco, (uint16_t)port, udp_buf_size());

	if (!sock) {
		logmsg("udp socket (port %d): %s\n", port, strerror(errno));
		return NULL;
	}
	*family = ldco_socket_family(sock);
	return sock;
}

/* ------------------------------------------------------------------ */
/* Local TUN configuration (once, at startup)                           */
/* ------------------------------------------------------------------ */

static int configure_local_tun(const struct args *a)
{
	if (a->local_vpn4 && platform->addr_add(a->dev, a->local_vpn4, 32) != 0)
		return -1;
	if (a->local_vpn6 &&
	    platform->addr_add(a->dev, a->local_vpn6, 128) != 0)
		return -1;
	return platform->link_up(a->dev);
}

/* ------------------------------------------------------------------ */
/* Application context: session table + reconnect bookkeeping           */
/* ------------------------------------------------------------------ */

struct remote_slot {
	bool used; /* slot occupied (runtime add/remove reuses free slots) */
	bool owned; /* creds were heap-allocated by a runtime add (free them) */
	const char *host; /* remote host (IP literal or hostname) */
	int port; /* remote UDP port */
	int proto; /* enum uvpn_proto, resolved (per-remote or global) */
	/* "host:port" / "[host]:port": names it in logs and on reload; room
	 * for any DNS name, so that two never share one
	 */
	char label[272];
	/* The peer it is a remote of: "@name", or the label of a mesh
	 * remote given outside a <peer> block.  A peer's remotes are
	 * alternatives: one at a time has a session or a retry scheduled.
	 */
	char group[272];
	int order; /* its place among the peer's remotes: failover order */
	bool random; /* the peer has remote-random */
	bool pull; /* a server we pull from */
	bool remote_cert_tls; /* the server must prove it is one */
	const char *tls_groups; /* NULL = the hybrid ML-KEM groups */
	int poll_timeout; /* server-poll-timeout, seconds; 0 = none */
	bool groups_hinted; /* the tls-groups hint was logged */
	int slot; /* index into slots[], -1 when down */
	int backoff; /* current reconnect backoff, seconds */
	time_t retry_at; /* 0 = no retry scheduled */

	/* Pull mode: every pulled remote gets a dedicated UDP socket.
	 * Stock servers assign peer-ids independently (the first client is
	 * always 0) and stamp them on the data packets they send us, so the
	 * kernel needs the receiving socket to tell same-rx_id server peers
	 * apart on the shared MP device.
	 */
	ldco_socket_t *udp_sock; /* NULL for a mesh peer */

	/* Credentials this remote's sessions present, resolved once at
	 * startup from its peer's settings (and a <connection>'s own)
	 */
	const char *cert_file, *cert_inline;
	const char *key_file, *key_inline;
	const char *ca_file, *ca_inline;
	/* a copy, sorted: a reload replaces the configuration's.  Freed by
	 * remote_free_creds.
	 */
	struct fp_list fps;
	struct tls_wrap_key initiator_key, responder_key;
	/* auth-user-pass sent to this (pulled) server; empty = none.  Wiped
	 * by remote_free_creds.
	 */
	char auth_user[AUTH_USER_MAX];
	char auth_pass[AUTH_PASS_MAX];
};

struct app_ctx {
	struct session *slots[MAX_SESSIONS]; /* NULL = free */
	bool was_active[MAX_SESSIONS];
	/* per-session TCP connection (owned by libdco); NULL for UDP */
	ldco_socket_t *tcp_socks[MAX_SESSIONS];
	bool tcp_dead[MAX_SESSIONS]; /* socket_closed: reap after the pass */

	struct remote_slot remotes[MAX_REMOTES];
	int remote_count;

	uint32_t next_peer_id;

	/* shared immutable config */
	const struct args *args;
	int proto; /* enum uvpn_proto: this instance's listener transport */
	ldco_socket_t *udp_sock; /* shared UDP socket (UDP listener mode);
				  * NULL in TCP mode */
	ldco_socket_t *tcp_listen; /* TCP listener (TCP mode); NULL in UDP */
	int udp_family; /* AF_INET or AF_INET6 (dual-stack); also resolve family */
	ldco_context_t *dco;
	struct tls_wrap_key initiator_key, responder_key;
	/* inbound sessions allowed: responder_key holds a tls-crypt key
	 * (never a tls-crypt-v2 client key, which is outbound only)
	 */
	bool responder_ok;

	/* Per-poll traffic accumulator: zeroed before each stats poll, then
	 * summed across the active peers by on_peer_stats()
	 */
	uint64_t stats_rx_bytes, stats_tx_bytes;
	uint64_t stats_rx_pkts, stats_tx_pkts;
};

static int find_free_slot(const struct app_ctx *ctx)
{
	for (int i = 0; i < MAX_SESSIONS; i++)
		if (!ctx->slots[i])
			return i;
	return -1;
}

static int slot_of_remote(const struct app_ctx *ctx, int slot)
{
	for (int i = 0; i < MAX_REMOTES; i++)
		if (ctx->remotes[i].used && ctx->remotes[i].slot == slot)
			return i;
	return -1;
}

/* The next remote of @r's peer after @r, in failover order and wrapping
 * around; @wrapped tells whether it went past the end (or is @r itself).
 */
static int next_remote(const struct app_ctx *ctx, int r, bool *wrapped)
{
	const struct remote_slot *rs = &ctx->remotes[r];
	int next = -1, first = -1;

	for (int i = 0; i < MAX_REMOTES; i++) {
		const struct remote_slot *q = &ctx->remotes[i];

		if (!q->used || strcmp(q->group, rs->group))
			continue;
		if (q->order > rs->order &&
		    (next < 0 || q->order < ctx->remotes[next].order))
			next = i;
		if (first < 0 || q->order < ctx->remotes[first].order)
			first = i;
	}
	*wrapped = next < 0;
	return next >= 0 ? next : first;
}

/* A session to @r came up: its peer starts afresh next time */
static void reset_backoff(struct app_ctx *ctx, int r)
{
	for (int i = 0; i < MAX_REMOTES; i++)
		if (ctx->remotes[i].used &&
		    !strcmp(ctx->remotes[i].group, ctx->remotes[r].group))
			ctx->remotes[i].backoff = BACKOFF_INITIAL;
}

/* Remote @r failed (or never answered): move on to its peer's next remote at
 * once, or, once every remote has been tried, after the back-off.
 */
static void failover_next(struct app_ctx *ctx, int r)
{
	struct remote_slot *rs = &ctx->remotes[r];
	bool wrapped;
	int n;

	rs->slot = -1;
	rs->retry_at = 0;
	n = next_remote(ctx, r, &wrapped);
	if (n < 0)
		return;

	struct remote_slot *ns = &ctx->remotes[n];

	if (!wrapped) {
		plogmsg(rs->label, "trying the next remote, %s\n", ns->label);
		ns->retry_at = now_secs();
		return;
	}
	ns->retry_at = now_secs() + ns->backoff;
	plogmsg(ns->label, "will reconnect in %ds\n", ns->backoff);
	ns->backoff = ns->backoff * 2 > BACKOFF_MAX ? BACKOFF_MAX :
						      ns->backoff * 2;
}

/* Start every peer that has neither a session nor a retry scheduled (at
 * start, or after a reload) with its first remote
 */
static void failover_kick(struct app_ctx *ctx)
{
	for (int f = 0; f < MAX_REMOTES; f++) {
		const struct remote_slot *fs = &ctx->remotes[f];
		bool busy = false, first = true;

		if (!fs->used)
			continue;
		for (int i = 0; i < MAX_REMOTES && !busy; i++) {
			const struct remote_slot *rs = &ctx->remotes[i];

			if (!rs->used || strcmp(rs->group, fs->group))
				continue;
			if (rs->order < fs->order)
				first = false;
			busy = rs->slot >= 0 || rs->retry_at != 0;
		}
		if (first && !busy)
			ctx->remotes[f].retry_at = now_secs();
	}
}

/* How long the main loop may wait: not at all while a remote is due */
static int loop_timeout_ms(const struct app_ctx *ctx)
{
	time_t now = now_secs();

	for (int i = 0; i < MAX_REMOTES; i++) {
		const struct remote_slot *rs = &ctx->remotes[i];

		if (rs->used && rs->slot < 0 && rs->retry_at != 0 &&
		    now >= rs->retry_at)
			return 0;
	}
	return 1000;
}

/* remote-random: shuffle the failover order of a peer's @n remotes, @t */
static void shuffle_group(struct remote_slot *t, int n)
{
	for (int i = n - 1; i > 0; i--) {
		uint32_t rnd;

		if (RAND_bytes((unsigned char *)&rnd, sizeof(rnd)) != 1)
			return;

		int j = (int)(rnd % (uint32_t)(i + 1));
		int tmp = t[i].order;

		t[i].order = t[j].order;
		t[j].order = tmp;
	}
}

/* A free remote slot for a runtime add, or -1 if the table is full. */
static int find_free_remote(const struct app_ctx *ctx)
{
	for (int i = 0; i < MAX_REMOTES; i++)
		if (!ctx->remotes[i].used)
			return i;
	return -1;
}

/* ------------------------------------------------------------------ */
/* auth-user-pass credentials (two lines: username, password)           */
/* ------------------------------------------------------------------ */

static void auth_creds_parse(const char *text, char *user, char *pass)
{
	/* first line: username, second line: password */
	const char *nl = strchr(text, '\n');

	if (!nl)
		return;
	size_t ulen = strcspn(text, "\r\n"); /* a CRLF file, too */

	if (ulen >= AUTH_USER_MAX)
		ulen = AUTH_USER_MAX - 1;
	memcpy(user, text, ulen);
	user[ulen] = '\0';

	const char *pw = nl + 1;
	size_t plen = strcspn(pw, "\r\n");

	if (plen >= AUTH_PASS_MAX)
		plen = AUTH_PASS_MAX - 1;
	memcpy(pass, pw, plen);
	pass[plen] = '\0';
}

/* Load credentials from @inline_text (wins) or @file into @user/@pass
 * (AUTH_USER_MAX / AUTH_PASS_MAX).  Nothing configured is fine (0); a
 * configured source yielding no username is an error. */
static int auth_creds_load(const char *file, const char *inline_text,
			   char *user, char *pass)
{
	if (inline_text) {
		auth_creds_parse(inline_text, user, pass);
	} else if (file) {
		FILE *f = fopen(file, "r");
		char buf[512];
		size_t n;

		if (!f) {
			logmsg("uvpn: cannot open auth-user-pass file %s\n",
			       file);
			return -1;
		}
		n = fread(buf, 1, sizeof(buf) - 1, f);
		fclose(f);
		buf[n] = '\0';
		auth_creds_parse(buf, user, pass);
		OPENSSL_cleanse(buf, sizeof(buf));
	}
	if ((inline_text || file) && !user[0]) {
		logmsg("uvpn: auth-user-pass: no credentials found (need two lines: user, pass)\n");
		return -1;
	}
	return 0;
}

static void remote_label(char *out, size_t n, const char *host, int port);

/*
 * Load the tls-crypt key of @c, a tls-crypt-v2 client key or a tls-crypt
 * key (a file, base64, or an inline block), into both directional views;
 * a tls-crypt-v2 key has no responder view.  Returns 1 when loaded, 0
 * when @c has none, -1 on error.
 */
static int tls_wrap_key_load_conn(const struct conn_cfg *c,
				  struct tls_wrap_key *initiator_key,
				  struct tls_wrap_key *responder_key)
{
	int r;

	if (c->tls_crypt_v2)
		r = tls_wrap_key_load_v2(c->tls_crypt_v2, initiator_key);
	else if (c->tls_crypt_inline)
		r = tls_wrap_key_load_both_mem(c->tls_crypt_inline,
					       initiator_key, responder_key);
	else if (c->tls_crypt)
		r = tls_wrap_key_load_both_auto(c->tls_crypt, initiator_key,
						responder_key);
	else
		return 0;
	return r < 0 ? -1 : 1;
}

/*
 * Fill @rs for the remote @r of the peer @pe: the peer's settings, or the
 * <connection>'s own (which already hold what it did not set itself), and
 * check them.  Returns 0, or -1 on a missing or bad setting (logged).
 */
static int setup_remote(struct app_ctx *ctx, struct remote_slot *rs,
			const struct peer_cfg *pe, const struct remote_cfg *r)
{
	const struct args *a = ctx->args;
	const struct conn_cfg *c = r->own ? r->own : &pe->conn;

	/* nothing of what the slot held before may carry over */
	memset(rs, 0, sizeof(*rs));
	rs->host = r->host;
	rs->port = r->port ? r->port : pe->port ? pe->port : a->port;
	/* the remote's proto, else its peer's, else --proto, else UDP */
	rs->proto = r->proto != UVPN_PROTO_UNSET ? r->proto :
		    c->proto != UVPN_PROTO_UNSET ? c->proto :
		    a->proto != UVPN_PROTO_UNSET ? a->proto :
						   UVPN_PROTO_UDP;
	remote_label(rs->label, sizeof(rs->label), rs->host, rs->port);
	/* "@name": apart from the labels, which never start with '@' */
	if (pe->name)
		snprintf(rs->group, sizeof(rs->group), "@%s", pe->name);
	else
		snprintf(rs->group, sizeof(rs->group), "%s", rs->label);
	rs->slot = -1;
	rs->backoff = BACKOFF_INITIAL;
	rs->udp_sock = NULL;
	rs->pull = pe->pull;
	rs->remote_cert_tls = c->remote_cert_tls_server;
	rs->tls_groups = c->tls_groups;
	rs->poll_timeout = pe->pull ? c->server_poll_timeout : 0;

	rs->cert_inline = c->cert_inline;
	rs->cert_file = c->cert_inline ? NULL : c->cert_file;
	rs->key_inline = c->key_inline;
	rs->key_file = c->key_inline ? NULL : c->key_file;
	rs->ca_inline = c->ca_inline;
	rs->ca_file = c->ca_inline ? NULL : c->ca_file;
	if (fp_list_copy(&rs->fps, &c->fps) < 0) {
		logmsg("uvpn: %s: out of memory\n", rs->label);
		return -1;
	}

	if ((c->tls_crypt || c->tls_crypt_inline) && c->tls_crypt_v2) {
		logmsg("uvpn: %s: use either tls-crypt or tls-crypt-v2\n",
		       rs->label);
		return -1;
	}
	if (c->tls_groups && session_check_groups(c->tls_groups) < 0) {
		logmsg("uvpn: %s: tls-groups %s: not a list the TLS library takes\n",
		       rs->label, c->tls_groups);
		return -1;
	}
	if (c->tls_crypt_v2 && !pe->pull) {
		logmsg("uvpn: %s: tls-crypt-v2 requires pull\n", rs->label);
		return -1;
	}

	int k = tls_wrap_key_load_conn(c, &rs->initiator_key,
				       &rs->responder_key);

	if (k < 0) {
		logmsg("uvpn: %s: failed to load tls-crypt key\n", rs->label);
		return -1;
	}
	if (k > 0 && c->no_tls_crypt) {
		logmsg("uvpn: %s: no-tls-crypt, yet a tls-crypt key\n",
		       rs->label);
		return -1;
	}
	if (k == 0 && (!pe->pull || !c->no_tls_crypt)) {
		logmsg(pe->pull ? "uvpn: %s: tls-crypt is required (or no-tls-crypt)\n" :
				  "uvpn: %s: tls-crypt is required\n",
		       rs->label);
		return -1;
	}
	if (k == 0) {
		/* no-tls-crypt, to a server without tls-crypt or tls-auth, as
		 * stock allows: TLS still authenticates it, but anyone can
		 * start a handshake
		 */
		plogmsg(rs->label, "no tls-crypt: control channel not wrapped\n");
		rs->initiator_key.none = true;
		rs->responder_key.none = true;
	}

	/* credentials, for a server we pull from */
	if (pe->pull &&
	    auth_creds_load(c->auth_user_pass_file, c->auth_user_pass_inline,
			    rs->auth_user, rs->auth_pass) < 0) {
		logmsg("uvpn: %s: bad auth-user-pass\n", rs->label);
		return -1;
	}

	/* X.509 credential checks only apply in cert mode; raw-key (privkey)
	 * authenticates with our keypair and the trusted <peer>s, so a remote
	 * carries no cert/key/ca of its own there.
	 */
	if (!a->privkey_b64) {
		if ((!rs->cert_file && !rs->cert_inline) ||
		    (!rs->key_file && !rs->key_inline)) {
			logmsg("uvpn: %s: cert and key are required\n",
			       rs->label);
			return -1;
		}
		if (!rs->ca_file && !rs->ca_inline && rs->fps.count == 0) {
			logmsg("uvpn: %s: ca or peer-fingerprint is required\n",
			       rs->label);
			return -1;
		}
	}
	return 0;
}

static char *own_str(const char *s)
{
	return s ? strdup(s) : NULL;
}

/*
 * Deep-copy a runtime-added remote's retained credential strings so they
 * outlive the reload's temporary config buffer (startup remotes instead point
 * into the process-lifetime config buffer and are never owned).  The tls-crypt
 * material is already loaded into the slot's keys by setup_remote, so only the
 * fields a (re)connect re-reads need owning: host and cert/key/ca, and the
 * fingerprints, which the slot it was copied from frees.  Freed by
 * remote_free_creds on removal.
 */
static void remote_own_creds(struct remote_slot *rs)
{
	struct fp_list fps = rs->fps;

	if (fp_list_copy(&rs->fps, &fps) < 0)
		memset(&rs->fps, 0, sizeof(rs->fps)); /* trusts none: fails closed */
	rs->host = own_str(rs->host);
	rs->cert_file = own_str(rs->cert_file);
	rs->cert_inline = own_str(rs->cert_inline);
	rs->key_file = own_str(rs->key_file);
	rs->key_inline = own_str(rs->key_inline);
	rs->ca_file = own_str(rs->ca_file);
	rs->ca_inline = own_str(rs->ca_inline);
	rs->owned = true;
}

static void remote_free_creds(struct remote_slot *rs)
{
	OPENSSL_cleanse(rs->auth_user, sizeof(rs->auth_user));
	OPENSSL_cleanse(rs->auth_pass, sizeof(rs->auth_pass));
	fp_list_free(&rs->fps);
	if (!rs->owned)
		return; /* startup creds live in the config buffer; never freed */
	free((void *)rs->host);
	free((void *)rs->cert_file);
	free((void *)rs->cert_inline);
	free((void *)rs->key_file);
	free((void *)rs->key_inline);
	free((void *)rs->ca_file);
	free((void *)rs->ca_inline);
	rs->owned = false;
}

/*
 * Create a session in a free slot.  @remote is the index of the
 * initiating remote (-1 for responder sessions): in pull mode it
 * selects the remote's dedicated P2P device and socket.  @tcp is the
 * TCP connection (connecting or accepted) for a TCP session, or NULL for
 * UDP (which uses the shared/per-remote datagram socket).  On success the
 * session owns @tcp; on failure session_create closes it.
 * Returns the slot index, -1 on error.
 */
static int on_pre_activate(struct session *sess, void *arg);

static int session_create(struct app_ctx *ctx, bool is_initiator,
			  const struct sockaddr *peer, socklen_t plen,
			  int remote, ldco_socket_t *tcp)
{
	int slot = find_free_slot(ctx);

	if (slot < 0) {
		logmsg(
			"uvpn: session table full (%d), dropping peer\n",
			MAX_SESSIONS);
		ldco_socket_close(ctx->dco, tcp);
		return -1;
	}

	struct session *sess = calloc(1, sizeof(*sess));

	if (!sess) {
		ldco_socket_close(ctx->dco, tcp);
		return -1;
	}

	/* An initiated remote (remote >= 0) carries its own resolved
	 * credentials and tls-crypt keys; an inbound responder (remote < 0)
	 * uses the settings at the top of the config.  A pulled remote also
	 * talks over its own UDP socket (the kernel needs it to tell
	 * same-rx_id servers apart).
	 */
	const struct conn_cfg *top = &ctx->args->conn;
	const struct remote_slot *cr = remote >= 0 ? &ctx->remotes[remote] : NULL;
	const struct remote_slot *rs = cr && cr->pull ? cr : NULL;

	struct session_cfg cfg = {
		.is_initiator = is_initiator,
		/* UDP: the shared/per-remote datagram socket; TCP: the
		 * session's own connection
		 */
		.sock = tcp ? tcp : (rs ? rs->udp_sock : ctx->udp_sock),
		.tcp = tcp != NULL,
		.peer_addrlen = plen,
		/* an initiated remote logs under its configured host[:port]; a
		 * responder (remote < 0) logs under its source address
		 */
		.peer_spec = remote >= 0 ? ctx->remotes[remote].label : NULL,
		.cert_file = cr ? cr->cert_file : top->cert_file,
		.cert_inline = cr ? cr->cert_inline : top->cert_inline,
		.key_file = cr ? cr->key_file : top->key_file,
		.key_inline = cr ? cr->key_inline : top->key_inline,
		.ca_file = cr ? cr->ca_file : top->ca_file,
		.ca_inline = cr ? cr->ca_inline : top->ca_inline,
		.peer_fps = cr ? &cr->fps : &top->fps,
		/* only a server we pull from must prove it is a server */
		.remote_cert_tls_server = rs && rs->remote_cert_tls,
		.tls_groups = cr ? cr->tls_groups : top->tls_groups,
		/* raw-key (mesh) auth is the instance's own; it cannot be
		 * combined with <connection> credentials
		 */
		.privkey_b64 = ctx->args->privkey_b64,
		.pubkey_b64 = ctx->args->pubkey_b64,
		.mesh = ctx->args,
		/* both directions; session_init selects the active one by role,
		 * and a simultaneous-open role flip reselects it
		 */
		.wrap_key_initiator = cr ? cr->initiator_key : ctx->initiator_key,
		.wrap_key_responder = cr ? cr->responder_key : ctx->responder_key,
		.dco = ctx->dco,
		.dco_peer_id = ctx->next_peer_id++,
		.ifname = ctx->args->dev,
		.local_vpn_ip4 = ctx->args->local_vpn4,
		.local_vpn_ip6 = ctx->args->local_vpn6,
		.static_peer_vpn4 = ctx->args->peer_vpn4,
		.static_peer_vpn6 = ctx->args->peer_vpn6,
		.keepalive_interval = ctx->args->keepalive_interval,
		.keepalive_timeout = ctx->args->keepalive_timeout,
		.reneg_sec = ctx->args->reneg_sec,
		.pull = rs != NULL,
		.redirect_gw4 = ctx->args->redirect_gw4,
		.redirect_gw6 = ctx->args->redirect_gw6,
		/* credentials go to a server we pull from, nobody else */
		.auth_user = rs && rs->auth_user[0] ? rs->auth_user : NULL,
		.auth_pass = rs && rs->auth_user[0] ? rs->auth_pass : NULL,
		.pre_activate = on_pre_activate,
		.hook_arg = ctx,
	};
	memcpy(&cfg.peer_addr, peer, plen);

	if (session_init(sess, &cfg) < 0 || session_start(sess) < 0) {
		session_free(sess);
		free(sess);
		ldco_socket_close(ctx->dco, tcp);
		return -1;
	}

	ctx->slots[slot] = sess;
	ctx->tcp_socks[slot] = tcp; /* NULL for UDP */
	ctx->tcp_dead[slot] = false;
	ctx->was_active[slot] = false;
	return slot;
}

/*
 * Destroy the session in @slot.  @from_kernel: the kernel already
 * removed the DCO peer (peer_del notification).
 * The slot is cleared BEFORE ldco_del_peer runs so that the kernel's
 * REASON_USERSPACE echo finds no matching slot.
 */
static void session_destroy(struct app_ctx *ctx, int slot, bool from_kernel)
{
	struct session *sess = ctx->slots[slot];

	if (!sess)
		return;

	ctx->slots[slot] = NULL;
	ctx->was_active[slot] = false;

	/* Teardown sends EXIT through the connection (still open), then
	 * drops the DCO peer; only afterwards do we close the transport.
	 */
	session_teardown(sess, from_kernel);
	session_free(sess);
	free(sess);

	if (ctx->tcp_socks[slot]) {
		int ret = ldco_socket_close(ctx->dco, ctx->tcp_socks[slot]);

		/* -EBUSY would mean libdco still records a peer on it */
		if (ret < 0)
			logmsg("uvpn: closing a tcp connection: %s\n",
			       strerror(-ret));
		ctx->tcp_socks[slot] = NULL;
	}
	ctx->tcp_dead[slot] = false;
}

/* Schedule a reconnect for the remote owning @slot (if any) */
static void schedule_reconnect(struct app_ctx *ctx, int slot)
{
	int r = slot_of_remote(ctx, slot);

	if (r < 0)
		return; /* responder session: the peer will re-initiate */

	failover_next(ctx, r);
}

/* Connect (or reconnect) remote @r; returns 0 on success */
static int remote_connect(struct app_ctx *ctx, int r)
{
	struct remote_slot *rs = &ctx->remotes[r];
	struct sockaddr_storage addr;
	socklen_t addrlen;
	bool tcp = rs->proto == UVPN_PROTO_TCP;

	plogmsg(rs->label, "connecting\n");

	if (resolve_remote(rs->host, rs->port, ctx->udp_family,
			   tcp ? SOCK_STREAM : SOCK_DGRAM, &addr, &addrlen) < 0)
		return -1;

	/* TCP gets its own connecting socket per remote (a stream socket can
	 * neither be the shared listener nor be reused across peers); UDP
	 * sessions ride the shared (or pull per-remote) datagram socket.
	 */
	ldco_socket_t *conn = NULL;

	if (tcp) {
		conn = ldco_tcp_connect(ctx->dco, (struct sockaddr *)&addr,
					addrlen);
		if (!conn) {
			plogmsg(rs->label, "tcp connect: %s\n", strerror(errno));
			return -1;
		}
	}

	int slot = session_create(ctx, true, (struct sockaddr *)&addr, addrlen,
				  r, conn);
	if (slot < 0)
		return -1; /* session_create closed conn on failure */

	rs->slot = slot;
	rs->retry_at = 0;
	return 0;
}

/* Format a remote's stable identity ("[host]:port" / "host:port"), the key by
 * which a reload matches a desired remote against a running one. */
static void remote_label(char *out, size_t n, const char *host, int port)
{
	snprintf(out, n, strchr(host, ':') ? "[%s]:%d" : "%s:%d", host, port);
}

static bool str_same(const char *a, const char *b)
{
	return a == b || (a && b && !strcmp(a, b));
}

/* Whether a reload left the remote @a as it was (@b, freshly resolved) */
static bool remote_same(const struct remote_slot *a,
			const struct remote_slot *b)
{
	return !strcmp(a->label, b->label) && a->proto == b->proto &&
	       a->pull == b->pull && a->random == b->random &&
	       a->remote_cert_tls == b->remote_cert_tls &&
	       str_same(a->tls_groups, b->tls_groups) &&
	       a->poll_timeout == b->poll_timeout &&
	       str_same(a->cert_file, b->cert_file) &&
	       str_same(a->cert_inline, b->cert_inline) &&
	       str_same(a->key_file, b->key_file) &&
	       str_same(a->key_inline, b->key_inline) &&
	       str_same(a->ca_file, b->ca_file) &&
	       str_same(a->ca_inline, b->ca_inline) &&
	       fp_list_same(&a->fps, &b->fps) &&
	       !CRYPTO_memcmp(&a->initiator_key, &b->initiator_key,
			      sizeof(a->initiator_key)) &&
	       !CRYPTO_memcmp(&a->responder_key, &b->responder_key,
			      sizeof(a->responder_key)) &&
	       !CRYPTO_memcmp(a->auth_user, b->auth_user,
			      sizeof(a->auth_user)) &&
	       !CRYPTO_memcmp(a->auth_pass, b->auth_pass,
			      sizeof(a->auth_pass));
}

/*
 * Whether the peer @group is the same in the running table and in the
 * reloaded one, @nr (@nn remotes): the same remotes, in the same order
 * (in any, with remote-random), with the same settings.
 */
static bool group_same(const struct app_ctx *ctx,
		       const struct remote_slot *nr, int nn, const char *group)
{
	bool taken[MAX_REMOTES] = { false }; /* each old matches one new */
	int n_old = 0, n_new = 0;

	for (int i = 0; i < MAX_REMOTES; i++)
		if (ctx->remotes[i].used && !strcmp(ctx->remotes[i].group, group))
			n_old++;
	for (int j = 0; j < nn; j++) {
		const struct remote_slot *b = &nr[j];
		bool found = false;

		if (strcmp(b->group, group))
			continue;
		n_new++;
		for (int i = 0; i < MAX_REMOTES && !found; i++) {
			const struct remote_slot *a = &ctx->remotes[i];

			found = !taken[i] && a->used &&
				!strcmp(a->group, group) &&
				!strcmp(a->label, b->label) &&
				(b->random || a->order == b->order) &&
				remote_same(a, b);
			if (found)
				taken[i] = true;
		}
		if (!found)
			return false;
	}
	return n_old == n_new;
}

static bool str_eq_null(const char *a, const char *b)
{
	return a == b || (a && b && !strcmp(a, b));
}

/* @pe (a mesh peer of the running config) is still trusted, with the same
 * VPN IP pins — a changed pin revokes the live session like a removed <peer>
 * (it may hold an address it is no longer allowed). */
static bool peer_present(const struct args *na, const struct peer_cfg *pe)
{
	const struct peer_cfg *q = config_peer_by_name(na, pe->name);

	return q && !strcmp(q->pubkey_b64, pe->pubkey_b64) &&
	       str_eq_null(q->vpn_ip4, pe->vpn_ip4) &&
	       str_eq_null(q->vpn_ip6, pe->vpn_ip6);
}

/* Drop the live session in @slot because its authenticating credential was
 * revoked; an initiated remote is left free to reconnect (and fail until
 * re-trusted), an inbound responder simply will not re-establish. */
static void revoke_session(struct app_ctx *ctx, int slot, const char *why)
{
	plogmsg(ctx->slots[slot]->peer_name, "reload: %s, dropping session\n",
		why);
	session_destroy(ctx, slot, false);
	schedule_reconnect(ctx, slot); /* no-op for responder sessions */
}

/*
 * Reconcile the inbound mesh trust set (peer-fingerprints and raw-key <peer>s)
 * with the new config: a credential dropped from the config revokes any live
 * session that authenticated against it, then the new trust set is adopted so
 * future inbound handshakes use it: the running config takes @na's peers, their
 * indexes and the top's peer-fingerprints, and @na the ones they replace, for
 * config_free.  The trust strings live in the (leaked, process-lifetime)
 * config buffer, like the startup ones.
 */
static void reload_trust(struct app_ctx *ctx, struct args *na)
{
	struct args *la = (struct args *)ctx->args;

	for (int i = 0; i < la->conn.fps.count; i++) {
		if (fp_list_has(&na->conn.fps, la->conn.fps.fp[i]))
			continue;
		for (int s = 0; s < MAX_SESSIONS; s++) {
			struct session *ss = ctx->slots[s];
			int r = slot_of_remote(ctx, s);

			if (!ss || !ss->matched_fp_set ||
			    memcmp(ss->matched_fp, la->conn.fps.fp[i], 32))
				continue;
			/* a remote that trusts it itself keeps it (one whose
			 * trust changed was replaced); an inbound session,
			 * adopted by a remote or not, goes
			 */
			if (r >= 0 &&
			    fp_list_has(&ctx->remotes[r].fps, ss->matched_fp))
				continue;
			revoke_session(ctx, s, "peer-fingerprint revoked");
		}
	}
	for (int i = 0; i < la->peer_count; i++) {
		if (!la->peers[i].pubkey_b64 || peer_present(na, &la->peers[i]))
			continue;
		for (int s = 0; s < MAX_SESSIONS; s++) {
			struct session *ss = ctx->slots[s];

			if (ss && ss->rawkey_mode && ss->matched_peer_name[0] &&
			    !strcmp(ss->matched_peer_name, la->peers[i].name))
				revoke_session(ctx, s, "<peer> revoked");
		}
	}

	/* the top's tls-groups, which inbound sessions use: they restart
	 * with the new list (a remote's own was compared with its settings)
	 */
	if (!str_same(la->conn.tls_groups, na->conn.tls_groups)) {
		for (int s = 0; s < MAX_SESSIONS; s++)
			if (ctx->slots[s] && !ctx->slots[s]->cfg.is_initiator)
				revoke_session(ctx, s, "tls-groups changed");
		la->conn.tls_groups = na->conn.tls_groups;
	}

	struct args old = *la;

	la->conn.fps = na->conn.fps;
	la->peers = na->peers;
	la->peer_count = na->peer_count;
	la->peer_cap = na->peer_cap;
	la->keys = na->keys;
	la->key_count = na->key_count;
	la->names = na->names;
	la->name_count = na->name_count;
	na->conn.fps = old.conn.fps;
	na->peers = old.peers;
	na->peer_count = old.peer_count;
	na->peer_cap = old.peer_cap;
	na->keys = old.keys;
	na->key_count = old.key_count;
	na->names = old.names;
	na->name_count = old.name_count;
}

/*
 * Re-read the configuration and apply the difference to the running topology:
 * remotes present only in the new config are added, remotes gone from it are
 * torn down (EXIT notify + per-session route/peer cleanup), and remotes present
 * in both (matched by label) are left strictly untouched.  A parse failure
 * keeps the current topology intact.  Inbound trust is reconciled separately.
 * Runs in the poll-loop thread (the only safe mutation point), so no locking.
 */
static void apply_reload(struct app_ctx *ctx, int argc, char **argv)
{
	struct args na;

	if (parse_args(argc, argv, &na) < 0) {
		logmsg("uvpn: reload: config parse failed, keeping current topology\n");
		return;
	}
	if (na.conn.tls_groups && session_check_groups(na.conn.tls_groups) < 0) {
		logmsg("uvpn: reload: tls-groups %s: not a list the TLS library takes, keeping current topology\n",
		       na.conn.tls_groups);
		config_wipe_inline_creds(&na);
		config_free(&na);
		return;
	}
	logmsg("uvpn: reload: reconciling topology\n");

	/* The new remote table, resolved as at startup, with the reloaded
	 * config's --port and --proto.  A peer whose remotes and settings
	 * are all unchanged keeps its remotes and session; any other is
	 * replaced: what changed (credentials, trust, order) applies now.
	 */
	struct remote_slot *nr = calloc(MAX_REMOTES, sizeof(*nr));
	bool keep[MAX_REMOTES] = { false }, same[MAX_REMOTES] = { false };
	const struct args *running = ctx->args;
	int nn = 0, servers = 0;

	if (!nr) {
		logmsg("uvpn: reload: out of memory, keeping current topology\n");
		config_wipe_inline_creds(&na);
		config_free(&na);
		return;
	}
	ctx->args = &na;
	for (int p = 0; p < na.peer_count; p++)
		servers += na.peers[p].pull;
	for (int p = 0; p < na.peer_count; p++) {
		const struct peer_cfg *pe = &na.peers[p];
		int first = nn, order = 0;
		bool bad = false;

		for (int d = 0; d < pe->remote_count && !bad; d++) {
			struct remote_slot *rs = &nr[nn];
			if (nn >= MAX_REMOTES ||
			    setup_remote(ctx, rs, pe, &pe->remotes[d]) < 0) {
				if (nn < MAX_REMOTES) {
					remote_free_creds(rs);
					memset(rs, 0, sizeof(*rs));
				}
				bad = true;
				continue;
			}
			rs->used = true;
			rs->order = order++;
			rs->random = pe->remote_random;
			nn++;
		}
		if (bad) {
			for (int j = first; j < nn; j++) {
				remote_free_creds(&nr[j]);
				memset(&nr[j], 0, sizeof(nr[j]));
			}
			nn = first;
			logmsg("uvpn: reload: %s: left out\n",
			       pe->name ? pe->name : "peer");
			continue;
		}
		if (pe->remote_random)
			shuffle_group(nr + first, nn - first);
	}
	ctx->args = running;

	for (int j = 0; j < nn; j++) {
		if (same[j] || !group_same(ctx, nr, nn, nr[j].group))
			continue;
		for (int k = j; k < nn; k++)
			if (!strcmp(nr[k].group, nr[j].group))
				same[k] = true;
		for (int i = 0; i < MAX_REMOTES; i++)
			if (ctx->remotes[i].used &&
			    !strcmp(ctx->remotes[i].group, nr[j].group))
				keep[i] = true;
	}

	/* The sockets of new servers' remotes, before anything is torn down:
	 * a peer one cannot be opened for is left out, as a bad setting
	 */
	for (int j = 0; j < nn; j++) {
		int fam;

		if (same[j] || !nr[j].used || !nr[j].pull ||
		    nr[j].proto == UVPN_PROTO_TCP)
			continue;
		nr[j].udp_sock = create_udp_socket(ctx->dco, 0, &fam);
		if (nr[j].udp_sock)
			continue;
		logmsg("uvpn: reload: socket for %s failed, %s left out\n",
		       nr[j].label, nr[j].group);
		for (int k = 0; k < nn; k++) {
			if (k == j || strcmp(nr[k].group, nr[j].group))
				continue;
			ldco_socket_close(ctx->dco, nr[k].udp_sock);
			nr[k].udp_sock = NULL;
			nr[k].used = false;
		}
		nr[j].used = false;
	}

	/* A client fails closed, as at startup: when none of the servers it
	 * is given can be used, it keeps those it has.  Trust still updates.
	 */
	bool usable = false;

	for (int j = 0; j < nn; j++)
		usable |= nr[j].used && nr[j].pull;
	if (servers && !usable) {
		logmsg("uvpn: reload: no server can be used, keeping current topology (the servers keep their trust)\n");
		for (int j = 0; j < nn; j++)
			if (!same[j])
				ldco_socket_close(ctx->dco, nr[j].udp_sock);
		nn = 0;
		memset(keep, 1, sizeof(keep));
	}

	/* Remotes no longer in the config: tear down without touching others. */
	bool removed_any = false;

	for (int i = 0; i < MAX_REMOTES; i++) {
		struct remote_slot *rs = &ctx->remotes[i];

		if (!rs->used || keep[i])
			continue;
		plogmsg(rs->label, "reload: removing\n");
		if (rs->slot >= 0)
			session_destroy(ctx, rs->slot, false);
		ldco_socket_close(ctx->dco, rs->udp_sock);
		remote_free_creds(rs);
		memset(rs, 0, sizeof(*rs)); /* used = false */
		removed_any = true;
	}

	for (int j = 0; j < nn; j++) {
		struct remote_slot *rs;
		int idx;

		if (same[j] || !nr[j].used)
			continue;
		idx = find_free_remote(ctx);
		if (idx < 0) {
			logmsg("uvpn: reload: remote table full, cannot add %s\n",
			       nr[j].label);
			ldco_socket_close(ctx->dco, nr[j].udp_sock);
			continue;
		}
		rs = &ctx->remotes[idx];
		*rs = nr[j];
		remote_own_creds(rs);
		plogmsg(rs->label, "reload: added\n");
	}
	for (int j = 0; j < nn; j++)
		remote_free_creds(&nr[j]); /* wipes; the added own copies */
	OPENSSL_cleanse(nr, MAX_REMOTES * sizeof(*nr));
	free(nr);

	failover_kick(ctx);

	/* added remotes copied their credentials; the rest never will */
	config_wipe_inline_creds(&na);

	/* Reconcile the inbound mesh trust set (add/revoke peers); @na then
	 * holds the trust it replaced
	 */
	reload_trust(ctx, &na);
	config_free(&na);

	/* A removal shrinks the tun's address/route set; the teardown above
	 * already emitted the addr_del/route_del callbacks, so nudge the embedder
	 * to re-establish its device with what remains (a no-op for a pure add,
	 * whose new session fires configured on its own).  Runs on the poll
	 * thread, keeping the embedder's re-establish on the uvpn thread.
	 */
	if (removed_any && platform->configured)
		platform->configured(ctx->args->dev);
}

/* ------------------------------------------------------------------ */
/* DCO callbacks                                                        */
/* ------------------------------------------------------------------ */

static int slot_by_peer_id(const struct app_ctx *ctx, uint32_t peer_id)
{
	for (int i = 0; i < MAX_SESSIONS; i++)
		if (ctx->slots[i] && ctx->slots[i]->cfg.dco_peer_id == peer_id)
			return i;
	return -1;
}

/* Route an off-band crtext response to the session awaiting one.  At most
 * one session is in a pending crtext challenge at a time (the user is acting
 * on it), so target the first such slot.
 */
static void deliver_cr_response(struct app_ctx *ctx, const char *text)
{
	for (int i = 0; i < MAX_SESSIONS; i++) {
		struct session *s = ctx->slots[i];

		if (s && s->cr_pending) {
			session_send_cr_response(s, text);
			return;
		}
	}
}

/* Fired synchronously from each ldco_get_peer_stats() during a stats poll;
 * sums the tunnel-payload counters across the active peers.
 */
static void on_peer_stats(uint32_t peer_id, const struct ldco_peer_stats *st,
			  void *user_data)
{
	struct app_ctx *ctx = user_data;
	(void)peer_id;

	ctx->stats_rx_bytes += st->vpn_rx_bytes;
	ctx->stats_tx_bytes += st->vpn_tx_bytes;
	ctx->stats_rx_pkts += st->vpn_rx_packets;
	ctx->stats_tx_pkts += st->vpn_tx_packets;
}

/* "udco" when the data plane runs in userspace, "kernel" otherwise.  Reliable
 * once the backend is selected: ldco_get_version() reports "userspace" for udco.
 */
static const char *dco_backend_label(void)
{
	return strcmp(ldco_get_version(), "userspace") == 0 ? "udco" : "kernel";
}

static void on_peer_del(uint32_t peer_id, ldco_del_peer_reason_t reason,
			void *user_data)
{
	struct app_ctx *ctx = user_data;

	int slot = slot_by_peer_id(ctx, peer_id);

	if (slot < 0)
		return; /* already torn down (e.g. our own ldco_del_peer echo) */

	plogmsg(ctx->slots[slot]->peer_name,
		"%s deleted peer %u (reason %d)\n", dco_backend_label(),
		peer_id, (int)reason);

	session_destroy(ctx, slot, true);
	schedule_reconnect(ctx, slot);
}

/* The data plane asks for a key rotation (data-channel packet-id space for
 * the current key is running out): renegotiate ahead of the timer.
 */
static void on_key_swap_needed(uint32_t peer_id, int key_id, void *user_data)
{
	struct app_ctx *ctx = user_data;
	(void)key_id;

	int slot = slot_by_peer_id(ctx, peer_id);

	if (slot < 0)
		return;

	plogmsg(ctx->slots[slot]->peer_name,
		"%s requests key rotation for peer %u\n", dco_backend_label(),
		peer_id);
	session_rekey_start(ctx->slots[slot]);
}

static void on_peer_float(uint32_t peer_id, const struct sockaddr *addr,
			  socklen_t addrlen, void *user_data)
{
	struct app_ctx *ctx = user_data;

	int slot = slot_by_peer_id(ctx, peer_id);

	if (slot < 0 || addrlen > sizeof(ctx->slots[slot]->cfg.peer_addr))
		return;

	memcpy(&ctx->slots[slot]->cfg.peer_addr, addr, addrlen);
	ctx->slots[slot]->cfg.peer_addrlen = addrlen;
}

/* ------------------------------------------------------------------ */
/* Inbound packet demux                                                 */
/* ------------------------------------------------------------------ */

/*
 * Compare two socket addresses by (family, address, port), normalizing
 * v4-mapped IPv6 to plain IPv4 so that a resolved "192.168.99.2" and the
 * kernel-reported "::ffff:192.168.99.2" compare equal.  A raw memcmp
 * would be defeated by flowinfo/scope_id and the mapped form.
 */
static void sockaddr_norm(const struct sockaddr *sa, int *family,
			  const uint8_t **ip, size_t *iplen, uint16_t *port)
{
	if (sa->sa_family == AF_INET6) {
		const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)sa;

		if (IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr)) {
			*family = AF_INET;
			*ip = s6->sin6_addr.s6_addr + 12;
			*iplen = 4;
		} else {
			*family = AF_INET6;
			*ip = s6->sin6_addr.s6_addr;
			*iplen = 16;
		}
		*port = s6->sin6_port;
	} else {
		const struct sockaddr_in *s4 = (const struct sockaddr_in *)sa;
		*family = AF_INET;
		*ip = (const uint8_t *)&s4->sin_addr;
		*iplen = 4;
		*port = s4->sin_port;
	}
}

static bool sockaddr_equal(const struct sockaddr_storage *a, socklen_t alen,
			   const struct sockaddr *b, socklen_t blen)
{
	if (alen == 0 || blen == 0)
		return false;

	int fa, fb;
	const uint8_t *ipa, *ipb;
	size_t la, lb;
	uint16_t pa, pb;

	sockaddr_norm((const struct sockaddr *)a, &fa, &ipa, &la, &pa);
	sockaddr_norm(b, &fb, &ipb, &lb, &pb);

	return fa == fb && la == lb && pa == pb && memcmp(ipa, ipb, la) == 0;
}

/* True if the session in @slot rides the shared UDP socket, i.e. its
 * datagrams are demuxed by session id / source address (not a pulled
 * remote's own socket, not a TCP connection).
 */
static bool on_shared_socket(const struct app_ctx *ctx, int slot)
{
	const struct session *s = ctx->slots[slot];

	return s && !ctx->tcp_socks[slot] && ctx->udp_sock &&
	       s->cfg.sock == ctx->udp_sock;
}

static bool sockaddr_same_host(const struct sockaddr_storage *a,
			       const struct sockaddr *b)
{
	int fa, fb;
	const uint8_t *ipa, *ipb;
	size_t la, lb;
	uint16_t pa, pb;

	sockaddr_norm((const struct sockaddr *)a, &fa, &ipa, &la, &pa);
	sockaddr_norm(b, &fb, &ipb, &lb, &pb);
	return fa == fb && la == lb && memcmp(ipa, ipb, la) == 0;
}

/* A responder session still short of an authenticated peer (TLS
 * handshake not completed yet) */
static bool session_preauth(const struct session *s)
{
	return !s->cfg.is_initiator && s->state < SESS_KEY_EXCHANGE;
}

/*
 * May a new inbound session from @src take a slot?  Two rations keep
 * unauthenticated peers from starving the table:
 *
 * - every configured remote that is currently down keeps a slot in
 *   reserve, so inbound traffic can never block our own (re)connects;
 * - at most PREAUTH_PER_HOST sessions per source host may be awaiting
 *   authentication at once (a TCP connection flood from one host, or a
 *   tls-crypt key holder spraying resets).
 */
static bool admit_responder(const struct app_ctx *ctx,
			    const struct sockaddr *src)
{
	int free_slots = 0, reserved = 0, preauth = 0;

	for (int i = 0; i < MAX_SESSIONS; i++) {
		const struct session *s = ctx->slots[i];

		if (!s)
			free_slots++;
		else if (session_preauth(s) &&
			 sockaddr_same_host(&s->cfg.peer_addr, src))
			preauth++;
	}
	/* one slot for each peer with no session: its remotes are
	 * alternatives, so only one of them ever needs it
	 */
	for (int i = 0; i < MAX_REMOTES; i++) {
		const struct remote_slot *r = &ctx->remotes[i];
		bool first = true, busy = false;

		if (!r->used)
			continue;
		for (int j = 0; j < MAX_REMOTES; j++) {
			const struct remote_slot *q = &ctx->remotes[j];

			if (!q->used || strcmp(q->group, r->group))
				continue;
			if (j < i)
				first = false;
			if (q->slot >= 0)
				busy = true;
		}
		if (first && !busy)
			reserved++;
	}

	static time_t last_log; /* rate-limit: a flood must not flood the log */
	bool log = now_secs() != last_log;

	if (free_slots <= reserved) {
		if (log)
			logmsg("uvpn: session table full (%d, %d reserved for remotes), dropping inbound peer\n",
			       MAX_SESSIONS, reserved);
	} else if (preauth >= PREAUTH_PER_HOST) {
		if (log)
			logmsg("uvpn: too many unauthenticated sessions from one host, dropping inbound peer\n");
	} else {
		return true;
	}
	if (log)
		last_log = now_secs();
	return false;
}

static int slot_of_session(const struct app_ctx *ctx,
			   const struct session *sess)
{
	for (int i = 0; i < MAX_SESSIONS; i++)
		if (ctx->slots[i] == sess)
			return i;
	return -1;
}

/*
 * session_cfg.pre_activate hook: @sess has just fully authenticated on
 * its initial negotiation and is about to install its keys and routes.
 *
 * Session takeover: any other session on the shared socket with the same
 * peer transport address is a stale predecessor — the peer restarted and
 * re-initiated with a new session id — and is retired now, before the
 * newcomer's DCO peer, VPN IPs and routes go in.  Deferring this to the
 * point of authentication (rather than acting on the bare
 * HARD_RESET_CLIENT, see demux()) means neither a spoofed nor a replayed
 * reset can kill a live session.
 *
 * VPN IP uniqueness: an announced VPN IP is held by one session only.  A
 * newcomer claiming the address of another live session takes it over
 * if both authenticated as the same identity (the same peer, back from a
 * new address after a NAT rebinding or over a new TCP connection, while
 * its old session awaits the keepalive timeout); otherwise it is
 * rejected — first come, first served, and <peer> 'vpn-ip' pins make the
 * assignment authoritative.
 *
 * If a retired predecessor was an initiated remote's session, the remote
 * adopts the newcomer instead of reconnecting: the peer is already up,
 * and a reconnect would only make the far end supersede its session in
 * turn.
 */
static void retire_superseded(struct app_ctx *ctx, int old_slot, int self,
			      const char *why)
{
	struct session *old = ctx->slots[old_slot];
	int r = slot_of_remote(ctx, old_slot);

	plogmsg(old->peer_name,
		"peer %u superseded by authenticated session %u (%s)\n",
		old->cfg.dco_peer_id, ctx->slots[self]->cfg.dco_peer_id, why);
	session_destroy(ctx, old_slot, false);
	if (r < 0)
		return;
	if (slot_of_remote(ctx, self) < 0) {
		ctx->remotes[r].slot = self;
		ctx->remotes[r].retry_at = 0;
	} else {
		schedule_reconnect(ctx, old_slot);
	}
}

static bool same_identity(const struct session *a, const struct session *b)
{
	if (!a->auth_identity_set || !b->auth_identity_set)
		return false;
	if (a->auth_fp_set || b->auth_fp_set)
		return a->auth_fp_set && b->auth_fp_set &&
		       !memcmp(a->auth_fp, b->auth_fp, sizeof(a->auth_fp));
	return a->auth_peer_name[0] &&
	       !strcmp(a->auth_peer_name, b->auth_peer_name);
}

static int on_pre_activate(struct session *sess, void *arg)
{
	struct app_ctx *ctx = arg;
	int self = slot_of_session(ctx, sess);

	if (self < 0)
		return 0;

	for (int i = 0; on_shared_socket(ctx, self) && i < MAX_SESSIONS; i++) {
		struct session *old = ctx->slots[i];

		if (i != self && old && on_shared_socket(ctx, i) &&
		    sockaddr_equal(&old->cfg.peer_addr, old->cfg.peer_addrlen,
				   (const struct sockaddr *)&sess->cfg.peer_addr,
				   sess->cfg.peer_addrlen))
			retire_superseded(ctx, i, self, "peer restart");
	}

	for (int i = 0; i < MAX_SESSIONS; i++) {
		const struct session *o = ctx->slots[i];

		if (i == self || !o ||
		    !((sess->peer_vpn4_announced && o->peer_vpn4_announced &&
		       !memcmp(&sess->peer_vpn4, &o->peer_vpn4, 4)) ||
		      (sess->peer_vpn6_announced && o->peer_vpn6_announced &&
		       !memcmp(&sess->peer_vpn6, &o->peer_vpn6, 16))))
			continue;
		if (!same_identity(sess, o)) {
			plogmsg(sess->peer_name,
				"peer %u claims a VPN IP already held by %s, rejected\n",
				sess->cfg.dco_peer_id, o->peer_name);
			return -1;
		}
		retire_superseded(ctx, i, self, "same identity, new transport");
	}
	return 0;
}

/*
 * Find the session a datagram belongs to, or create a responder
 * session for a fresh HARD_RESET.  Returns the slot index or -1.
 *
 * Wire cleartext: buf[0] = opcode/key_id, buf[1..8] = sender session-id.
 */
static int demux(struct app_ctx *ctx, const uint8_t *buf, size_t len,
		 const struct sockaddr *src, socklen_t srclen)
{
	if (len < 1 + SESSION_ID_SIZE)
		return -1;

	uint8_t opcode, key_id;

	pkt_header_decode(buf[0], &opcode, &key_id);
	const uint8_t *sender_sid = buf + 1;

	/* 1. Match by the peer's session-id (survives address float) */
	for (int i = 0; i < MAX_SESSIONS; i++) {
		struct session *s = ctx->slots[i];

		if (s && s->peer_session_id_known &&
		    memcmp(s->peer_session_id, sender_sid, SESSION_ID_SIZE) ==
			    0)
			return i;
	}

	/* 2. Match by source address: a nascent handshake whose peer sid is
	 * not known yet (an initiator awaiting HARD_RESET_SERVER, or a
	 * simultaneous open).  Only sessions on this shared socket qualify —
	 * pulled remotes and TCP peers have their own transport.  A session
	 * with a known sid is never matched here: anything from it carries
	 * that sid and was matched in step 1.
	 */
	int addr_slot = -1;

	for (int i = 0; i < MAX_SESSIONS; i++) {
		struct session *s = ctx->slots[i];

		if (s && !s->peer_session_id_known &&
		    on_shared_socket(ctx, i) &&
		    sockaddr_equal(&s->cfg.peer_addr, s->cfg.peer_addrlen, src,
				   srclen)) {
			addr_slot = i;
			break;
		}
	}

	if (addr_slot >= 0 || opcode != P_CONTROL_HARD_RESET_CLIENT_V2)
		return addr_slot; /* -1 = stray packet, dropped by caller */

	/*
	 * A HARD_RESET_CLIENT_V2 for no known session: a new inbound peer,
	 * or a known one that restarted (new sid from the same address).
	 *
	 * Nothing so far was authenticated, so verify the packet under the
	 * responder tls-crypt key before committing any state: otherwise a
	 * keyless attacker could fill the session table with spoofed resets,
	 * one per source address.  A session an authentic reset seems to
	 * supersede is NOT torn down here either — the reset may be a replay
	 * of a recorded one.  The new session runs its handshake alongside,
	 * and only once it has fully authenticated does on_pre_activate()
	 * retire the old one (the way stock promotes an untrusted session).
	 */
	uint8_t scratch[MAX_PKT_SIZE];
	size_t scratch_len;

	if (!ctx->responder_ok || len > sizeof(scratch) + TLS_CRYPT_OVERHEAD ||
	    tls_crypt_unwrap(&ctx->responder_key, buf, len, scratch,
			     &scratch_len) < 0)
		return -1;

	if (!admit_responder(ctx, src))
		return -1;

	/* UDP responder: rides the shared datagram socket (no conn).  TCP
	 * responders are created from accept() instead, with their own conn.
	 */
	return session_create(ctx, false, src, srclen, -1, NULL);
}

/* ------------------------------------------------------------------ */
/* Receive                                                              */
/* ------------------------------------------------------------------ */

/*
 * libdco owns the sockets, UDP and TCP, and drains them from
 * ldco_process_events().  Data packets never get here: the userspace data
 * plane (udco) decrypts and delivers them itself, and on the kernel backend
 * they never surface.  Only the (rare) control-channel packets come back,
 * and we route them to their session: a TCP connection and a pull-mode
 * per-remote socket each carry one session (no demux), the shared UDP socket
 * is demuxed by session id / source address.
 */
static void on_control_rx(ldco_socket_t *sock, const uint8_t *pkt, size_t len,
			  const struct sockaddr *src, socklen_t srclen,
			  void *user_data)
{
	struct app_ctx *ctx = user_data;

	for (int i = 0; i < MAX_SESSIONS; i++) {
		if (ctx->tcp_socks[i] != sock)
			continue;
		if (ctx->slots[i])
			session_recv_packet(ctx->slots[i], pkt, len, src,
					    srclen);
		return;
	}

	for (int i = 0; i < MAX_REMOTES; i++) {
		struct remote_slot *rs = &ctx->remotes[i];

		if (!rs->used || rs->udp_sock != sock)
			continue;
		if (rs->slot >= 0)
			session_recv_packet(ctx->slots[rs->slot], pkt, len, src,
					    srclen);
		return;
	}

	if (sock != ctx->udp_sock)
		return; /* a socket being closed: nothing listens on it */

	int slot = demux(ctx, pkt, len, src, srclen);

	if (slot >= 0)
		session_recv_packet(ctx->slots[slot], pkt, len, src, srclen);
}

/* Every socket libdco opens for us, UDP or TCP: let the platform act on it
 * (Android's VpnService.protect() keeps it out of the tunnel). */
static void on_socket_created(int fd, void *user_data)
{
	(void)user_data;
	platform->socket_created(fd);
}

/* ------------------------------------------------------------------ */
/* TCP transport: accept, reaping                                       */
/* ------------------------------------------------------------------ */

/* The TCP listener accepted @conn: it becomes a responder session on its own
 * connection (no demux), unless admission control turns it away. */
static void on_tcp_accept(ldco_socket_t *listener, ldco_socket_t *conn,
			  const struct sockaddr *src, socklen_t srclen,
			  void *user_data)
{
	struct app_ctx *ctx = user_data;

	(void)listener;
	if (!ctx->responder_ok || !admit_responder(ctx, src)) {
		ldco_socket_close(ctx->dco, conn);
		return;
	}
	/* session_create takes ownership of conn (closes it on failure) */
	session_create(ctx, false, src, srclen, -1, conn);
}

/* A TCP connection is gone (connect failure, EOF, error, bad framing).  The
 * session is torn down after the event pass, by reap_dead_conns(). */
static void on_socket_closed(ldco_socket_t *sock, int err, void *user_data)
{
	struct app_ctx *ctx = user_data;

	for (int i = 0; i < MAX_SESSIONS; i++) {
		if (ctx->tcp_socks[i] != sock)
			continue;
		if (err)
			plogmsg(ctx->slots[i] ? ctx->slots[i]->peer_name : NULL,
				"tcp connection: %s\n", strerror(-err));
		ctx->tcp_dead[i] = true;
		return;
	}
}

/* Tear down any TCP session whose connection has died, and schedule a
 * reconnect. */
static void reap_dead_conns(struct app_ctx *ctx)
{
	for (int i = 0; i < MAX_SESSIONS; i++) {
		if (!ctx->tcp_dead[i])
			continue;
		plogmsg(ctx->slots[i] ? ctx->slots[i]->peer_name : NULL,
			"tcp connection closed\n");
		session_destroy(ctx, i, false);
		schedule_reconnect(ctx, i);
	}
}

/* ------------------------------------------------------------------ */
/* auth-user-pass credentials (two lines: username, password)           */
/* ------------------------------------------------------------------ */

/* ------------------------------------------------------------------ */
/* Main                                                                 */
/* ------------------------------------------------------------------ */

static int uvpn_run(int argc, char **argv)
{
	struct args a;
	int rc = 0;

	/* re-entry (embedded engine restart): clear a previous stop or
	 * reload request
	 */
	g_stop = 0;
	g_reload = 0;

	/* One-shot: generate a raw Ed25519 keypair and exit.  Handled before
	 * parse_args (which is strict and would reject the bare option) and
	 * before any device/socket setup. */
	if (argc == 2 && !strcmp(argv[1], "--genkey"))
		return rawkey_genkey_main();
	if (argc == 2 && !strcmp(argv[1], "--genkey-tls-crypt"))
		return tls_wrap_genkey_main();

	logmsg("uvpn " UVPN_VERSION "+" UVPN_GIT
	       " starting up — mesh OpenVPN control channel over DCO\n");

	if (parse_args(argc, argv, &a) < 0) {
		usage(argv[0]);
		return 1;
	}
	/* the top's, for inbound and mesh sessions; a server's own is
	 * checked with its other settings
	 */
	if (a.conn.tls_groups && session_check_groups(a.conn.tls_groups) < 0) {
		logmsg("uvpn: tls-groups %s: not a list the TLS library takes\n",
		       a.conn.tls_groups);
		config_wipe_inline_creds(&a);
		config_free(&a);
		return 1;
	}

	/* Raw-key mode: validate every key up front so an unparseable key is
	 * a clear startup error, not a handshake that silently never
	 * authenticates.
	 */
	if (a.privkey_b64) {
		EVP_PKEY *k = rawkey_privkey_from_b64(a.privkey_b64);

		if (!k) {
			logmsg("uvpn: privkey is not a valid base64 key\n");
			config_wipe_inline_creds(&a);
			config_free(&a);
			return 1;
		}
		EVP_PKEY_free(k); /* the <peer> keys were checked by parse_args */
	}

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	signal(SIGHUP, on_signal); /* re-read config + apply topology delta */

	if (a.tun_fd >= 0) {
		/* Managed-tun mode: the embedder created (and configures)
		 * the tunnel device; run the userspace data plane over its
		 * fd and report config via "managed-tun:" log lines instead
		 * of touching the system (see platform.h).
		 */
		platform_use_managed_tun();
		setenv("LIBDCO_BACKEND", "userspace", 1);
		ldco_userspace_set_tun_fd(a.tun_fd);
		logmsg("uvpn: managed-tun mode, fd %d\n", a.tun_fd);
	}

	static struct app_ctx ctx;

	/* ctx is static: start each run (an embedder may restart us) clean */
	memset(&ctx, 0, sizeof(ctx));
	ctx.args = &a;
	ctx.next_peer_id = 1;
	ctx.udp_sock = NULL;
	ctx.tcp_listen = NULL;
	/* This instance's listener transport (the global --proto, default UDP) */
	ctx.proto = a.proto != UVPN_PROTO_UNSET ? a.proto : UVPN_PROTO_UDP;
	/* Load the global tls-crypt key (both directional variants).  It is
	 * the default for bare remotes and inbound responders; <connection>
	 * blocks may override it per remote.  Loaded here (before the remote
	 * table) so each remote can copy or fall back to it.
	 */
	int tk = tls_wrap_key_load_conn(&a.conn, &ctx.initiator_key,
					&ctx.responder_key);

	if (tk < 0) {
		logmsg("uvpn: failed to load tls-crypt key\n");
		rc = 1;
		goto out;
	}
	/* Inbound peers are answered with the settings at the top: a tls-crypt
	 * key (a tls-crypt-v2 client key is outbound only) and something to
	 * verify them against.
	 */
	const struct conn_cfg *top = &a.conn;
	bool can_verify = a.privkey_b64 ||
			  ((top->cert_file || top->cert_inline) &&
			   (top->key_file || top->key_inline) &&
			   (top->ca_file || top->ca_inline || top->fps.count));

	ctx.responder_ok = tk > 0 && !top->tls_crypt_v2 && can_verify;
	if (tk > 0 && !top->tls_crypt_v2 && !can_verify)
		logmsg("uvpn: no cert, key and ca or peer-fingerprint at the top: inbound peers are not answered\n");

	/* The remote table: every remote of every peer, with the settings
	 * resolved (see setup_remote).  Label is "[host]:port" for an IPv6
	 * literal, "host:port" otherwise.
	 */
	ctx.remote_count = 0;
	int good = 0;

	for (int p = 0; p < a.peer_count; p++) {
		const struct peer_cfg *pe = &a.peers[p];
		int usable = 0, first = ctx.remote_count;
		bool bad = false;

		for (int j = 0; j < pe->remote_count && !bad; j++) {
			struct remote_slot *rs = &ctx.remotes[ctx.remote_count];

			if (setup_remote(&ctx, rs, pe, &pe->remotes[j]) < 0) {
				remote_free_creds(rs);
				memset(rs, 0, sizeof(*rs));
				bad = true;
				continue;
			}
			rs->used = true;
			rs->order = usable++;
			rs->random = pe->remote_random;
			ctx.remote_count++;
		}
		/* One peer that cannot be used does not stop the others */
		if (bad) {
			for (int i = first; i < ctx.remote_count; i++) {
				remote_free_creds(&ctx.remotes[i]);
				memset(&ctx.remotes[i], 0, sizeof(ctx.remotes[i]));
			}
			ctx.remote_count = first;
			logmsg("uvpn: %s: left out\n",
			       pe->name ? pe->name : "peer");
			continue;
		}
		good++;
		if (pe->remote_random)
			shuffle_group(ctx.remotes + first, usable);
	}
	if (a.peer_count && !good) { /* none at all: it only answers */
		logmsg("uvpn: no peer can be used\n");
		rc = 1;
		goto out;
	}
	/* every remote now holds its own copy of its credentials */
	config_wipe_inline_creds(&a);

	/* DCO callbacks; libdco owns every socket, UDP and TCP */
	struct ldco_callbacks dco_cbs = {
		.peer_del = on_peer_del,
		.peer_float = on_peer_float,
		.key_swap_needed = on_key_swap_needed,
		.peer_stats = on_peer_stats,
		.control_rx = on_control_rx,
		.tcp_accept = on_tcp_accept,
		.socket_closed = on_socket_closed,
		.socket_created = on_socket_created,
	};

	/* Create the ovpn interface in multi-peer mode */
	if (a.dev) {
		ctx.dco = ldco_new(a.dev, LDCO_MODE_MP, &dco_cbs, &ctx);
		if (!ctx.dco && errno == EEXIST) {
			/* A previous instance crashed without cleaning up: its
			 * ovpn interface (with stale peers and keys) is still
			 * around.  Delete and recreate it, but only if it really
			 * is an ovpn link, never someone else's interface.
			 */
			logmsg(
				"uvpn: stale %s interface found (previous crash?), recreating\n",
				a.dev);
			char cmd[192];

			snprintf(cmd, sizeof(cmd),
				 "ip -d link show dev %s | grep -qw ovpn && ip link del dev %s",
				 a.dev, a.dev);
			if (system(cmd) == 0)
				ctx.dco = ldco_new(a.dev, LDCO_MODE_MP, &dco_cbs,
						  &ctx);
		}
	} else {
		/* No --dev: use the first uvpnX name that is free.  Try to
		 * create each in turn and advance on EEXIST rather than
		 * checking availability first (which would race with another
		 * instance grabbing the name between check and create).  A
		 * name in use is left alone (it may be another live uvpn).
		 */
		static char devname[IFNAMSIZ];

		for (int i = 0; i < 256; i++) {
			snprintf(devname, sizeof(devname), "uvpn%d", i);
			a.dev = devname;
			ctx.dco = ldco_new(a.dev, LDCO_MODE_MP, &dco_cbs, &ctx);
			if (ctx.dco || errno != EEXIST)
				break;
		}
		if (ctx.dco)
			logmsg("uvpn: using interface %s\n", a.dev);
	}
	if (!ctx.dco) {
		logmsg("uvpn: ldco_new(%s) failed: %s\n", a.dev,
			strerror(errno));
		rc = 1;
		goto out;
	}

	/* Bind the listener for this instance's transport.  TCP and UDP use
	 * different socket types, so exactly one of udp_sock / tcp_listen is
	 * created; ctx.udp_family is the address family used for resolving
	 * remotes (dual-stack AF_INET6 with v4-mapping, or AF_INET fallback).
	 */
	if (ctx.proto == UVPN_PROTO_TCP) {
		ctx.tcp_listen = ldco_tcp_listen(ctx.dco, (uint16_t)a.port);
		if (!ctx.tcp_listen) {
			logmsg("uvpn: tcp listen on port %d: %s\n", a.port,
			       strerror(errno));
			goto err_dco;
		}
		ctx.udp_family = ldco_socket_family(ctx.tcp_listen);
	} else {
		ctx.udp_sock = create_udp_socket(ctx.dco, a.port,
						 &ctx.udp_family);
		if (!ctx.udp_sock)
			goto err_dco;
	}

	/* (tls-crypt keys were loaded with the remote table, above.) */

	/* Local VPN address + link up (per-peer routes come later) */
	if (configure_local_tun(&a) < 0)
		goto err_udp;
	logmsg("uvpn: tunnel %s is up (%s data plane)\n", a.dev, dco_backend_label());

	/* A server we pull from gets a dedicated UDP socket per remote (see
	 * struct remote_slot for the peer-id collision rationale).  A TCP
	 * remote needs none: its own connection is already per-remote.
	 */
	for (int i = 0; i < ctx.remote_count; i++) {
		struct remote_slot *rs = &ctx.remotes[i];
		int fam;

		if (!rs->pull || rs->proto == UVPN_PROTO_TCP)
			continue;
		rs->udp_sock = create_udp_socket(ctx.dco, 0, &fam); /* ephemeral */
		if (!rs->udp_sock)
			goto err_pull;
	}

	/* Each peer starts with its first remote */
	failover_kick(&ctx);

	/* Self-pipe for off-band crtext responses from uvpn_submit_cr_response */
	if (pipe2(g_crresp_pipe, O_NONBLOCK | O_CLOEXEC) < 0)
		g_crresp_pipe[0] = g_crresp_pipe[1] = -1; /* feature unavailable */

	/* Event loop: the DCO fd, the crtext self-pipe and (while a challenge
	 * is pending) stdin.  The DCO fd also covers every socket, UDP and TCP
	 * (libdco owns them and drains them in ldco_process_events).  Rebuilt
	 * every iteration (cheap).
	 */
	struct pollfd fds[3];

	time_t last_stats_at = 0; /* cumulative-counter poll cadence */

	while (!g_stop) {
		if (g_reload) {
			g_reload = 0;
			apply_reload(&ctx, argc, argv);
		}

		int nfds = 0;

		/* fds[0]: DCO events and every socket */
		fds[nfds].fd = ldco_get_fd(ctx.dco);
		fds[nfds].events = POLLIN;
		nfds++;

		/* crtext response sources: the embedding self-pipe (always) and,
		 * while a session awaits a challenge answer, stdin (CLI use).
		 */
		int crresp_idx = -1, stdin_idx = -1;

		if (g_crresp_pipe[0] >= 0) {
			fds[nfds].fd = g_crresp_pipe[0];
			fds[nfds].events = POLLIN;
			crresp_idx = nfds++;
		}
		bool cr_waiting = false;

		for (int i = 0; i < MAX_SESSIONS; i++)
			if (ctx.slots[i] && ctx.slots[i]->cr_pending)
				cr_waiting = true;
		if (cr_waiting) {
			fds[nfds].fd = STDIN_FILENO;
			fds[nfds].events = POLLIN;
			stdin_idx = nfds++;
		}

		int n = poll(fds, (nfds_t)nfds, loop_timeout_ms(&ctx));

		if (n < 0) {
			if (errno == EINTR)
				continue;
			logmsg("poll: %s\n", strerror(errno));
			break;
		}

		/* DCO events, control packets (on_control_rx), accepted and
		 * closed TCP connections; any of them may destroy slots
		 * (on_peer_del, a session failing) */
		if (fds[0].revents & POLLIN)
			ldco_process_events(ctx.dco);

		/* crtext challenge response: from the embedding self-pipe, or
		 * from stdin for CLI use.  The text is delivered to the session
		 * awaiting a response, which sends it as CR_RESPONSE.
		 */
		if (crresp_idx >= 0 && (fds[crresp_idx].revents & POLLIN)) {
			char text[512];
			ssize_t r = read(g_crresp_pipe[0], text, sizeof(text) - 1);

			if (r > 0) {
				text[r] = '\0';
				deliver_cr_response(&ctx, text);
			}
		}
		if (stdin_idx >= 0 && (fds[stdin_idx].revents & POLLIN)) {
			char line[512];
			ssize_t r = read(STDIN_FILENO, line, sizeof(line) - 1);

			if (r > 0) {
				line[r] = '\0';
				line[strcspn(line, "\r\n")] = '\0';
				if (line[0])
					deliver_cr_response(&ctx, line);
			}
		}

		/* Per-second housekeeping */
		time_t now = now_secs();

		for (int i = 0; i < MAX_SESSIONS; i++) {
			struct session *s = ctx.slots[i];

			if (!s)
				continue;

			session_tick(s);

			/* ACTIVE transition: log + reset the remote's backoff */
			if (!ctx.was_active[i] && session_is_active(s)) {
				ctx.was_active[i] = true;
				plogmsg(s->peer_name, "peer %u (%s) is up\n",
					s->cfg.dco_peer_id,
					s->peer_vpn4_set ? s->peer_vpn4_str :
					s->peer_vpn6_set ? s->peer_vpn6_str :
							   "no VPN IP");
				int r = slot_of_remote(&ctx, i);

				if (r >= 0)
					reset_backoff(&ctx, r);
			}

			/* Failed or stalled sessions */
			bool idle = !s->cfg.is_initiator &&
				    s->state == SESS_INIT &&
				    now - s->created_at >= PREAUTH_TIMEOUT;
			/* server-poll-timeout: the server never answered */
			int rr = slot_of_remote(&ctx, i);
			int poll_to = rr >= 0 ? ctx.remotes[rr].poll_timeout : 0;
			bool silent = poll_to && s->state == SESS_RESET_SENT &&
				      now - s->created_at >= poll_to;

			if (s->state == SESS_ERROR || idle || silent ||
			    session_handshake_stalled(s, now,
						      HANDSHAKE_TIMEOUT)) {
				const char *why =
					s->state == SESS_ERROR ? "failed" :
					idle ? "sent nothing valid, dropped" :
					silent ? "did not answer" :
					s->pending_auth_until ?
						"off-band auth timed out" :
						"timed out during handshake";

				plogmsg(s->peer_name,
					"session for peer %u %s\n",
					s->cfg.dco_peer_id, why);
				/* a server without ML-KEM leaves our
				 * ClientHello unanswered: say so, once
				 */
				if (s->state == SESS_TLS_HANDSHAKE && rr >= 0 &&
				    s->cfg.pull && !s->cfg.tls_groups &&
				    !ctx.remotes[rr].groups_hinted) {
					plogmsg(s->peer_name,
						"a server without post-quantum key exchange (ML-KEM) does not answer: for such a server, add \"tls-groups X25519MLKEM768:X25519\" to its settings\n");
					ctx.remotes[rr].groups_hinted = true;
				}
				session_destroy(&ctx, i, false);
				schedule_reconnect(&ctx, i);
			}
		}

		/* Traffic counters every 2s: poll each active peer (the
		 * stats callback fires synchronously and accumulates), then
		 * report the tunnel total for the embedder's UI.
		 */
		if (now - last_stats_at >= 2) {
			last_stats_at = now;
			ctx.stats_rx_bytes = ctx.stats_tx_bytes = 0;
			ctx.stats_rx_pkts = ctx.stats_tx_pkts = 0;
			bool any = false;

			for (int i = 0; i < MAX_SESSIONS; i++) {
				struct session *s = ctx.slots[i];

				if (s && session_is_active(s)) {
					ldco_get_peer_stats(ctx.dco,
							   s->cfg.dco_peer_id);
					any = true;
				}
			}
			if (any)
				platform->stats(ctx.stats_rx_bytes,
						ctx.stats_tx_bytes,
						ctx.stats_rx_pkts,
						ctx.stats_tx_pkts);
		}

		/* Reap TCP sessions whose connection died (socket_closed
		 * reported it this tick).
		 */
		reap_dead_conns(&ctx);

		/* Reconnect scheduler */
		for (int i = 0; i < MAX_REMOTES; i++) {
			struct remote_slot *rs = &ctx.remotes[i];

			if (rs->used && rs->slot < 0 && rs->retry_at != 0 &&
			    now >= rs->retry_at) {
				if (remote_connect(&ctx, i) < 0)
					failover_next(&ctx, i);
			}
		}
	}

	logmsg("uvpn: shutting down\n");
	for (int i = 0; i < MAX_SESSIONS; i++)
		if (ctx.slots[i])
			session_destroy(&ctx, i, false);

	if (g_crresp_pipe[0] >= 0)
		close(g_crresp_pipe[0]);
	if (g_crresp_pipe[1] >= 0)
		close(g_crresp_pipe[1]);
	/* a late uvpn_submit_cr_response must not write the user's answer
	 * into whatever fd reuses the number */
	g_crresp_pipe[0] = g_crresp_pipe[1] = -1;

err_pull:
	for (int i = 0; i < MAX_REMOTES; i++) {
		ldco_socket_close(ctx.dco, ctx.remotes[i].udp_sock);
		/* ctx is static: a later run must not close it again */
		ctx.remotes[i].udp_sock = NULL;
	}
err_udp:
	ldco_socket_close(ctx.dco, ctx.udp_sock);
	ldco_socket_close(ctx.dco, ctx.tcp_listen);
	ctx.tcp_listen = NULL;
err_dco:
	ldco_free(ctx.dco);
out:
	/* every exit: no credential or key of this run outlives it */
	for (int i = 0; i < MAX_REMOTES; i++)
		remote_free_creds(&ctx.remotes[i]);
	config_wipe_inline_creds(&a);
	config_free(&a);
	OPENSSL_cleanse(&ctx, sizeof(ctx));
	return rc;
}

/*
 * Engine entry point (the daemon's main(), and the embedders' restartable
 * engine thread).  Credentials live in the remote table only, which is
 * wiped on every exit path of a run.
 */
int uvpn_main(int argc, char **argv)
{
	return uvpn_run(argc, argv);
}

/* Embedding API (JNI bridge): ask the main loop to exit cleanly — sessions
 * are torn down (sending the EXIT notify) and the DCO context freed.
 * Async-signal-safe and callable from any thread.
 */
void uvpn_request_stop(void)
{
	g_stop = 1;
}

/* Embedding API (JNI bridge): ask the main loop to re-read its config and
 * apply the topology delta (add/remove servers & peers) without disturbing
 * unchanged links.  The embedder rewrites the config file first, then calls
 * this.  Callable from any thread; the loop picks it up within one tick.
 */
void uvpn_request_reload(void)
{
	g_reload = 1;
}

/* Embedding API (JNI bridge): hand a crtext challenge response (the plaintext
 * the user typed, e.g. a TOTP code) to the running daemon, which sends it as
 * CR_RESPONSE on the pending session's control channel.  Callable from any
 * thread: a single atomic write to the self-pipe the poll loop drains.
 */
void uvpn_submit_cr_response(const char *text)
{
	if (g_crresp_pipe[1] < 0 || !text)
		return;
	size_t len = strlen(text) + 1; /* include the NUL as the record sep */

	if (len > 512)
		return;
	(void)!write(g_crresp_pipe[1], text, len);
}

#ifndef UVPN_NO_MAIN
int main(int argc, char **argv)
{
	return uvpn_main(argc, argv);
}
#endif
