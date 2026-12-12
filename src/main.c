// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — minimal mesh-capable OpenVPN daemon
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 *
 * Every instance binds --port and accepts inbound connections; it
 * additionally initiates one session per --remote.  Peers exchange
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

#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/ssl.h> /* OPENSSL_cleanse (OpenSSL and wolfSSL compat) */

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

/* Set with -Dmax-sessions; the default matches libdco udco's peer limit */
#ifndef MAX_SESSIONS
#define MAX_SESSIONS 32
#endif
_Static_assert(MAX_SESSIONS > 0 && MAX_SESSIONS <= (1 << 20),
	       "MAX_SESSIONS out of range");
/* seconds before a stalled session dies (one source of truth in session.h) */
#define HANDSHAKE_TIMEOUT UVPN_HANDSHAKE_WINDOW
/* seconds before a server that has not answered is given up on */
#define SERVER_POLL_TIMEOUT 10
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
/* ... and at most PREAUTH_MAX of them in all, whatever the table size */
#ifndef PREAUTH_MAX
#define PREAUTH_MAX 256
#endif
/* ... and at most PREAUTH_TCP_MAX of them on TCP: each holds one of libdco's
 * LDCO_MAX_SOCKETS sockets, which our own remotes need too
 */
#define PREAUTH_TCP_MAX (LDCO_MAX_SOCKETS / 4)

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
	bool server; /* a server we pull from, else a mesh peer */
	/* the <peer> this remote dials, the only one trusted on its sessions
	 * (a copy: a reload rewrites the config's table); unset = any */
	struct peer_id peer;
	bool has_peer;
	/* failover alternatives (port and proto resolved), in config order,
	 * tried in the order of order[]: a failed or lost session moves on
	 * to the next one
	 */
	struct remote_addr alts[MAX_ALTS];
	int alt_count;
	int order[MAX_ALTS]; /* the order to try them in: indices into alts */
	int cur; /* the position in order[] in use */
	bool remote_random; /* order[] is shuffled */
	char label[80]; /* stable name, for logs: the block's name, else the
			 * first alternative */
	char addr[80]; /* the alternative in use, "host:port" */
	int slot; /* index into slots[], -1 when down */
	int backoff; /* current reconnect backoff, seconds */
	time_t retry_at; /* 0 = no retry scheduled */

	/* Pull mode: every pulled remote gets a dedicated UDP socket.
	 * Stock servers assign peer-ids independently (the first client is
	 * always 0) and stamp them on the data packets they send us, so the
	 * kernel needs the receiving socket to tell same-rx_id server peers
	 * apart on the shared MP device.  Opened on the first UDP connect.
	 */
	ldco_socket_t *udp_sock; /* NULL when not in pull mode */

	/* Credentials this remote's sessions present, resolved once at
	 * startup: a <pull> block's own field where set, otherwise the global
	 * default.  The server of the bare remotes and the <peer> links
	 * resolve entirely to the globals.
	 */
	const char *cert_file, *cert_inline;
	const char *key_file, *key_inline;
	const char *ca_file, *ca_inline;
	const uint8_t (*fps)[32];
	int fp_count;
	bool remote_cert_tls; /* the server must present a server cert */
	const char *tls_groups; /* NULL = the hybrid ML-KEM groups */
	bool groups_hinted; /* the tls-groups hint was logged */
	struct tls_wrap_key initiator_key, responder_key;
	/* auth-user-pass sent to this (pulled) server: a <pull>'s own, or
	 * the global one for the main server; empty = none.  Wiped by
	 * remote_free_creds.
	 */
	char auth_user[AUTH_USER_MAX];
	char auth_pass[AUTH_PASS_MAX];
};

/*
 * Session slots grow on demand up to MAX_SESSIONS.  Per-slot bookkeeping
 * (struct slot_meta) carries the hash-chain links and list positions that
 * keep the per-packet and per-wakeup paths independent of the table size:
 *
 *   by_peer_id  dco_peer_id -> slot  (DCO callbacks, slot_of_session)
 *   by_sid      peer session id -> slot  (control-packet demux)
 *   nascent     shared-socket sessions whose peer session id is not known
 *               yet (demux by source address)
 *   tcp         slots with a TCP connection, in slot order (closed-socket
 *               lookup, reaping)
 *   touched     slots that saw activity since the last tick
 *   preauth     responder sessions not yet authenticated (admission)
 *   retx        slots with a control packet awaiting its ACK (the wakeup
 *               deadline, and which sessions it must drive)
 *
 * The session-id hash is keyed per process: the id is chosen by the peer.
 */
enum { SL_NASCENT, SL_TCP, SL_TOUCHED, SL_PREAUTH, SL_RETX, SL_COUNT };

struct slot_meta {
	ldco_socket_t *tcp; /* the session's TCP connection; NULL for UDP */
	bool tcp_dead; /* socket_closed: reap after the pass */
	bool was_active;
	bool cr_seen; /* counted in app_ctx.cr_count */
	bool sid_indexed; /* linked in by_sid */
	int pos[SL_COUNT]; /* index in the list, -1 = absent */
	uint32_t next_pid, next_sid; /* hash chains, slot + 1, 0 = end */
};

struct slot_list {
	int *items;
	int n;
};

static bool session_preauth(const struct session *s);

struct app_ctx {
	struct session **slots; /* [cap], NULL = free */
	struct slot_meta *meta; /* [cap] */
	int cap; /* slots allocated: a power of two, grows to MAX_SESSIONS */
	int nsessions;
	int free_hint; /* every slot below it is in use */
	uint32_t *pid_head, *sid_head; /* [cap] hash buckets, slot + 1 */
	struct slot_list lists[SL_COUNT];
	int *touch_spare; /* [cap] the touched list's second buffer */
	uint64_t sid_k0, sid_k1; /* session-id hash key */
	int cr_count; /* sessions awaiting a crtext response */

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
	bool have_global_tc; /* the two keys above are loaded */
	/* managed-tun: the tun's own address of each family (the static one,
	 * else a placeholder), which servers' traffic is source-NAT'd from */
	char tun_addr4[INET_ADDRSTRLEN], tun_addr6[INET6_ADDRSTRLEN];
	/* the config buffers of applied reloads, which live state points
	 * into: released on exit */
	struct config_files kept[4];
	int kept_count;
	struct config_files *kept_more; /* beyond kept[], one per reload */
	int kept_more_count;

	/* Per-poll traffic accumulator: zeroed before each stats poll, then
	 * summed across the active peers by on_peer_stats()
	 */
	uint64_t stats_rx_bytes, stats_tx_bytes;
	uint64_t stats_rx_pkts, stats_tx_pkts;
	struct session *stats_sess; /* the session being polled */
};

static uint32_t mix32(uint32_t h)
{
	h ^= h >> 16;
	h *= 0x85ebca6bu;
	h ^= h >> 13;
	h *= 0xc2b2ae35u;
	h ^= h >> 16;
	return h;
}

/* Hash bucket of @key; ctx->cap is a power of two */
static uint32_t slot_bucket(const struct app_ctx *ctx, uint32_t key)
{
	return mix32(key) & (uint32_t)(ctx->cap - 1);
}

#define SIP_ROTL(x, b) (((x) << (b)) | ((x) >> (64 - (b))))
#define SIP_ROUND()                                                    \
	do {                                                           \
		v0 += v1; v1 = SIP_ROTL(v1, 13); v1 ^= v0;             \
		v0 = SIP_ROTL(v0, 32);                                 \
		v2 += v3; v3 = SIP_ROTL(v3, 16); v3 ^= v2;             \
		v0 += v3; v3 = SIP_ROTL(v3, 21); v3 ^= v0;             \
		v2 += v1; v1 = SIP_ROTL(v1, 17); v1 ^= v2;             \
		v2 = SIP_ROTL(v2, 32);                                 \
	} while (0)

/* SipHash-2-4 of the 8-byte session id under the per-process key */
static uint32_t sid_key(const struct app_ctx *ctx, const uint8_t *sid)
{
	uint64_t m, v0 = 0x736f6d6570736575ull ^ ctx->sid_k0,
		    v1 = 0x646f72616e646f6dull ^ ctx->sid_k1,
		    v2 = 0x6c7967656e657261ull ^ ctx->sid_k0,
		    v3 = 0x7465646279746573ull ^ ctx->sid_k1;
	const uint64_t b = (uint64_t)SESSION_ID_SIZE << 56;

	_Static_assert(SESSION_ID_SIZE == 8, "session id is one SipHash word");
	memcpy(&m, sid, 8);
	v3 ^= m;
	SIP_ROUND();
	SIP_ROUND();
	v0 ^= m;
	v3 ^= b;
	SIP_ROUND();
	SIP_ROUND();
	v0 ^= b;
	v2 ^= 0xff;
	SIP_ROUND();
	SIP_ROUND();
	SIP_ROUND();
	SIP_ROUND();
	return (uint32_t)(v0 ^ v1 ^ v2 ^ v3);
}

/* Lists are unordered (O(1) swap removal) except the TCP list, which
 * stays in slot order so its sockets are served in the order the fixed
 * table served them; it changes only on TCP connect and teardown.
 */
static void list_add(struct app_ctx *ctx, int l, int slot)
{
	struct slot_list *sl = &ctx->lists[l];
	int p = sl->n;

	if (ctx->meta[slot].pos[l] >= 0)
		return;
	if (l == SL_TCP) {
		while (p > 0 && sl->items[p - 1] > slot) {
			sl->items[p] = sl->items[p - 1];
			ctx->meta[sl->items[p]].pos[l] = p;
			p--;
		}
	}
	sl->items[p] = slot;
	ctx->meta[slot].pos[l] = p;
	sl->n++;
}

static void list_del(struct app_ctx *ctx, int l, int slot)
{
	struct slot_list *sl = &ctx->lists[l];
	int p = ctx->meta[slot].pos[l];

	if (p < 0)
		return;
	ctx->meta[slot].pos[l] = -1;
	sl->n--;
	if (l == SL_TCP) {
		for (; p < sl->n; p++) {
			sl->items[p] = sl->items[p + 1];
			ctx->meta[sl->items[p]].pos[l] = p;
		}
		return;
	}
	if (p < sl->n) {
		int last = sl->items[sl->n];

		sl->items[p] = last;
		ctx->meta[last].pos[l] = p;
	}
}

static void pid_link(struct app_ctx *ctx, int slot)
{
	uint32_t b = slot_bucket(ctx, ctx->slots[slot]->cfg.dco_peer_id);

	ctx->meta[slot].next_pid = ctx->pid_head[b];
	ctx->pid_head[b] = (uint32_t)slot + 1;
}

static void sid_link(struct app_ctx *ctx, int slot)
{
	uint32_t b = slot_bucket(ctx,
				 sid_key(ctx, ctx->slots[slot]->peer_session_id));

	ctx->meta[slot].next_sid = ctx->sid_head[b];
	ctx->sid_head[b] = (uint32_t)slot + 1;
	ctx->meta[slot].sid_indexed = true;
}

/* Remove @slot from a chain starting at @head, linked through @next_of */
static void chain_del(struct app_ctx *ctx, uint32_t *head, int slot, bool sid)
{
	uint32_t *link = head;

	while (*link && *link != (uint32_t)slot + 1) {
		struct slot_meta *m = &ctx->meta[*link - 1];

		link = sid ? &m->next_sid : &m->next_pid;
	}
	if (*link)
		*link = sid ? ctx->meta[slot].next_sid :
			      ctx->meta[slot].next_pid;
}

/* Double the slot table, re-linking the hash chains; 0 or -1 */
static int slots_grow(struct app_ctx *ctx)
{
	int old = ctx->cap, cap = old ? old * 2 : 64;

	if (old >= MAX_SESSIONS)
		return -1;
	if (!old && RAND_bytes((unsigned char *)&ctx->sid_k0,
			       sizeof(ctx->sid_k0)) != 1)
		return -1;
	if (!old && RAND_bytes((unsigned char *)&ctx->sid_k1,
			       sizeof(ctx->sid_k1)) != 1)
		return -1;

	struct session **slots = realloc(ctx->slots, cap * sizeof(*slots));

	if (!slots)
		return -1;
	ctx->slots = slots;

	struct slot_meta *meta = realloc(ctx->meta, cap * sizeof(*meta));

	if (!meta)
		return -1;
	ctx->meta = meta;

	for (int l = 0; l < SL_COUNT; l++) {
		int *items = realloc(ctx->lists[l].items, cap * sizeof(*items));

		if (!items)
			return -1;
		ctx->lists[l].items = items;
	}

	int *spare = realloc(ctx->touch_spare, cap * sizeof(*spare));

	if (!spare)
		return -1;
	ctx->touch_spare = spare;

	uint32_t *pid_head = calloc(cap, sizeof(*pid_head));
	uint32_t *sid_head = calloc(cap, sizeof(*sid_head));

	if (!pid_head || !sid_head) {
		free(pid_head);
		free(sid_head);
		return -1;
	}

	for (int i = old; i < cap; i++) {
		ctx->slots[i] = NULL;
		memset(&ctx->meta[i], 0, sizeof(ctx->meta[i]));
		for (int l = 0; l < SL_COUNT; l++)
			ctx->meta[i].pos[l] = -1;
	}
	free(ctx->pid_head);
	free(ctx->sid_head);
	ctx->pid_head = pid_head;
	ctx->sid_head = sid_head;
	ctx->cap = cap;
	for (int i = 0; i < old; i++) {
		if (!ctx->slots[i])
			continue;
		pid_link(ctx, i);
		if (ctx->meta[i].sid_indexed)
			sid_link(ctx, i);
	}
	return 0;
}

static void slots_free(struct app_ctx *ctx)
{
	free(ctx->slots);
	free(ctx->meta);
	free(ctx->pid_head);
	free(ctx->sid_head);
	for (int l = 0; l < SL_COUNT; l++)
		free(ctx->lists[l].items);
	free(ctx->touch_spare);
	ctx->touch_spare = NULL;
	ctx->slots = NULL;
	ctx->meta = NULL;
	ctx->pid_head = ctx->sid_head = NULL;
	memset(ctx->lists, 0, sizeof(ctx->lists));
	ctx->cap = ctx->nsessions = ctx->free_hint = ctx->cr_count = 0;
}

/* The lowest free slot (growing the table if needed), or -1 when full */
static int find_free_slot(struct app_ctx *ctx)
{
	if (ctx->nsessions >= MAX_SESSIONS)
		return -1;
	for (;;) {
		for (int i = ctx->free_hint; i < ctx->cap; i++) {
			if (!ctx->slots[i]) {
				ctx->free_hint = i;
				return i;
			}
		}
		ctx->free_hint = ctx->cap;
		if (slots_grow(ctx) < 0)
			return -1;
	}
}

/* Keep cr_count and the preauth and retx lists in step with the session */
static void sync_state(struct app_ctx *ctx, int slot)
{
	struct session *s = ctx->slots[slot];
	bool pending = s && s->cr_pending;

	if (pending != ctx->meta[slot].cr_seen) {
		ctx->cr_count += pending ? 1 : -1;
		ctx->meta[slot].cr_seen = pending;
	}
	if (s && session_preauth(s))
		list_add(ctx, SL_PREAUTH, slot);
	else
		list_del(ctx, SL_PREAUTH, slot);
	if (s && reliable_next_retx(&s->rel_send))
		list_add(ctx, SL_RETX, slot);
	else
		list_del(ctx, SL_RETX, slot);
}

static int cmp_int(const void *a, const void *b)
{
	int x = *(const int *)a, y = *(const int *)b;

	return (x > y) - (x < y);
}

static void touch(struct app_ctx *ctx, int slot)
{
	if (slot >= 0 && slot < ctx->cap && ctx->slots[slot])
		list_add(ctx, SL_TOUCHED, slot);
}

/* After a session in @slot processed a packet: index its peer session id
 * once it is known and mark the slot for this wakeup's tick. */
static void after_recv(struct app_ctx *ctx, int slot)
{
	struct session *s = ctx->slots[slot];

	if (!s)
		return;
	if (s->peer_session_id_known && !ctx->meta[slot].sid_indexed) {
		sid_link(ctx, slot);
		list_del(ctx, SL_NASCENT, slot);
	}
	sync_state(ctx, slot);
	touch(ctx, slot);
}

static int slot_of_remote(const struct app_ctx *ctx, int slot)
{
	for (int i = 0; i < MAX_REMOTES; i++)
		if (ctx->remotes[i].used && ctx->remotes[i].slot == slot)
			return i;
	return -1;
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

/* What a link inherits from the config it is set up from: its options,
 * and its global tls-crypt key and auth-user-pass, loaded */
struct link_globals {
	const struct args *a;
	bool have_tc;
	struct tls_wrap_key initiator_key, responder_key;
	/* the servers' tls-crypt-v2 client key, in place of the above:
	 * outbound only, so it has no responder view */
	bool have_v2;
	struct tls_wrap_key v2_key;
	char auth_user[AUTH_USER_MAX];
	char auth_pass[AUTH_PASS_MAX];
};

/* Load @g from config @a.  Returns 0, or -1 on an unreadable key or
 * credential (logged). */
static int link_globals_load(struct link_globals *g, const struct args *a)
{
	memset(g, 0, sizeof(*g));
	g->a = a;
	g->have_tc = a->tls_crypt_file || a->tls_crypt_inline;
	if (g->have_tc &&
	    (a->tls_crypt_inline ?
		     tls_wrap_key_load_both_mem(a->tls_crypt_inline,
						&g->initiator_key,
						&g->responder_key) :
		     tls_wrap_key_load_both_auto(a->tls_crypt_file,
						 &g->initiator_key,
						 &g->responder_key)) < 0) {
		logmsg("uvpn: failed to load tls-crypt key\n");
		return -1;
	}
	/* the global one; a <pull>'s own is checked with its link */
	if (a->tls_groups && session_check_groups(a->tls_groups) < 0) {
		logmsg("uvpn: tls-groups %s: not a list the TLS library takes\n",
		       a->tls_groups);
		return -1;
	}
	g->have_v2 = a->tls_crypt_v2_file || a->tls_crypt_v2_inline;
	if (g->have_v2 &&
	    tls_wrap_key_load_v2(a->tls_crypt_v2_inline ?
					 a->tls_crypt_v2_inline :
					 a->tls_crypt_v2_file,
				 &g->v2_key) < 0) {
		logmsg("uvpn: failed to load tls-crypt-v2 key\n");
		return -1;
	}
	return auth_creds_load(a->auth_user_pass_file, a->auth_user_pass_inline,
			       g->auth_user, g->auth_pass);
}

/* Format a remote's "host:port" ("[host]:port" for an IPv6 literal) */
static void remote_label(char *out, size_t n, const char *host, int port)
{
	snprintf(out, n, strchr(host, ':') ? "[%s]:%d" : "%s:%d", host, port);
}

/* Fill @out from @in with the port and proto inheritance applied: the
 * remote's own, else the block's (@blk_proto), else the global ones. */
static void resolve_alt(struct remote_addr *out, const struct remote_addr *in,
			int blk_proto, const struct args *a)
{
	out->host = in->host;
	out->port = in->port ? in->port : a->port;
	out->proto = in->proto != UVPN_PROTO_UNSET  ? in->proto :
		     blk_proto != UVPN_PROTO_UNSET  ? blk_proto :
		     a->proto != UVPN_PROTO_UNSET   ? a->proto :
						      UVPN_PROTO_UDP;
}

/* Describe the remote dialing <peer> @pe in @cc, labelled with its name;
 * false if @pe lists no remote (it dials us). */
static bool peer_link(const struct peer_id *pe, struct conn_creds *cc)
{
	*cc = (struct conn_creds){
		.name = pe->name,
		.remote_count = pe->remote_count,
	};
	memcpy(cc->remotes, pe->remotes, sizeof(cc->remotes));
	return pe->remote_count > 0;
}

/* The alternative in use */
static const struct remote_addr *remote_cur(const struct remote_slot *rs)
{
	return &rs->alts[rs->order[rs->cur]];
}

/* Make the alternative at position @i of the failover order the one the
 * next connect uses */
static void remote_select(struct remote_slot *rs, int i)
{
	rs->cur = i;
	remote_label(rs->addr, sizeof(rs->addr), remote_cur(rs)->host,
		     remote_cur(rs)->port);
}

/* Shuffle the @n indices of @v uniformly; left as is if no randomness */
static void shuffle(int *v, int n)
{
	for (int i = n - 1; i > 0; i--) {
		uint32_t r;
		int j, t;

		if (RAND_bytes((unsigned char *)&r, sizeof(r)) != 1)
			return;
		j = (int)(r % (uint32_t)(i + 1));
		t = v[i];
		v[i] = v[j];
		v[j] = t;
	}
}

/* What a link is: it decides which global credentials it may use */
enum link_kind {
	LINK_MAIN, /* the server of the bare remotes */
	LINK_PULL, /* a <pull> server */
	LINK_PEER, /* a mesh <peer> */
};

/*
 * Fill @rs from the link descriptor @cc, a link of @kind: each
 * cert/key/ca field is inline > file > global default (@g), the tls-crypt
 * key is the block's own (file or base64) or the global one, and the
 * result is validated.  The main server and a <peer> link are a @cc with
 * only addresses set, so this one helper serves every link, at startup
 * and on reload.  Returns 0, or -1 on a missing/incomplete credential set
 * (logged).
 */
static int setup_remote(const struct link_globals *g, struct remote_slot *rs,
			const struct conn_creds *cc, enum link_kind kind)
{
	const struct args *a = g->a;
	bool server = kind != LINK_PEER;

	rs->server = server;
	rs->tls_groups = server && cc->tls_groups ? cc->tls_groups :
						    a->tls_groups;
	rs->alt_count = cc->remote_count;
	for (int i = 0; i < cc->remote_count; i++) {
		resolve_alt(&rs->alts[i], &cc->remotes[i], cc->proto, a);
		rs->order[i] = i;
	}
	rs->remote_random = cc->remote_random;
	if (cc->remote_random)
		shuffle(rs->order, rs->alt_count);
	remote_select(rs, 0);
	if (cc->name)
		snprintf(rs->label, sizeof(rs->label), "%s", cc->name);
	else
		remote_label(rs->label, sizeof(rs->label), rs->alts[0].host,
			     rs->alts[0].port);
	if (rs->tls_groups && session_check_groups(rs->tls_groups) < 0) {
		logmsg("uvpn: %s: tls-groups %s: not a list the TLS library takes\n",
		       rs->label, rs->tls_groups);
		return -1;
	}
	rs->slot = -1;
	rs->backoff = BACKOFF_INITIAL;
	rs->udp_sock = NULL;

	if (cc->cert_inline || cc->cert_file) {
		rs->cert_inline = cc->cert_inline;
		rs->cert_file = cc->cert_inline ? NULL : cc->cert_file;
	} else {
		rs->cert_inline = a->cert_inline;
		rs->cert_file = a->cert_file;
	}
	if (cc->key_inline || cc->key_file) {
		rs->key_inline = cc->key_inline;
		rs->key_file = cc->key_inline ? NULL : cc->key_file;
	} else {
		rs->key_inline = a->key_inline;
		rs->key_file = a->key_file;
	}
	/* the server's trust is inherited whole: a block's own ca or
	 * fingerprints replace both global ones (fingerprints would else
	 * override its ca) */
	if (cc->ca_inline || cc->ca_file || cc->fp_count) {
		rs->ca_inline = cc->ca_inline;
		rs->ca_file = cc->ca_inline ? NULL : cc->ca_file;
		rs->fps = cc->fp_count ? cc->fps : NULL;
		rs->fp_count = cc->fp_count;
	} else {
		rs->ca_inline = a->ca_inline;
		rs->ca_file = a->ca_file;
		rs->fps = a->fp_count ? a->fps : NULL;
		rs->fp_count = a->fp_count;
	}

	/* a server: the block's key, else the global tls-crypt-v2 key, else
	 * the global tls-crypt one; a mesh peer: the global tls-crypt key */
	if (cc->tls_crypt_v2 || cc->tls_crypt_v2_inline) {
		/* inline wins, as for the other credentials */
		if (tls_wrap_key_load_v2(cc->tls_crypt_v2_inline ?
						 cc->tls_crypt_v2_inline :
						 cc->tls_crypt_v2,
					 &rs->initiator_key) < 0) {
			logmsg("uvpn: %s: failed to load tls-crypt-v2 key\n",
			       rs->label);
			return -1;
		}
	} else if (cc->tls_crypt || cc->tls_crypt_inline) {
		if ((cc->tls_crypt_inline ?
			     tls_wrap_key_load_both_mem(cc->tls_crypt_inline,
							&rs->initiator_key,
							&rs->responder_key) :
			     tls_wrap_key_load_both_auto(cc->tls_crypt,
							 &rs->initiator_key,
							 &rs->responder_key)) < 0) {
			logmsg("uvpn: %s: failed to load tls-crypt key\n",
			       rs->label);
			return -1;
		}
	} else if (server && g->have_v2) {
		rs->initiator_key = g->v2_key;
	} else if (g->have_tc) {
		rs->initiator_key = g->initiator_key;
		rs->responder_key = g->responder_key;
	} else {
		logmsg("uvpn: %s: tls-crypt required (no global default)\n",
		       rs->label);
		return -1;
	}

	/* auth-user-pass: a <pull> sends its own only (credentials are per
	 * server, and the global ones must not reach another server), the
	 * main server the global ones, a mesh peer none */
	if (!server) {
		/* a mesh peer never receives credentials */
	} else if (cc->auth_user_pass_inline || cc->auth_user_pass_file) {
		if (auth_creds_load(cc->auth_user_pass_file,
				    cc->auth_user_pass_inline, rs->auth_user,
				    rs->auth_pass) < 0) {
			logmsg("uvpn: %s: bad auth-user-pass\n", rs->label);
			return -1;
		}
	} else if (kind == LINK_MAIN) {
		memcpy(rs->auth_user, g->auth_user, sizeof(rs->auth_user));
		memcpy(rs->auth_pass, g->auth_pass, sizeof(rs->auth_pass));
	}

	/* A server is always X.509 and verified by a CA or fingerprint.  A
	 * mesh peer presents the raw key when there is one (else a cert/key),
	 * and the config parser checks its trust.
	 */
	if (server || !a->privkey_b64) {
		if ((!rs->cert_file && !rs->cert_inline) ||
		    (!rs->key_file && !rs->key_inline)) {
			logmsg("uvpn: %s: cert and key are required\n",
			       rs->label);
			return -1;
		}
	}
	if (server) {
		if (!rs->ca_file && !rs->ca_inline && rs->fp_count == 0) {
			logmsg("uvpn: %s: ca or peer-fingerprint is required\n",
			       rs->label);
			return -1;
		}
		rs->remote_cert_tls = cc->remote_cert_tls ||
				      a->remote_cert_tls_server;
	} else {
		/* a mesh peer is verified by its <peer>, never by these */
		rs->ca_file = rs->ca_inline = NULL;
		rs->fps = NULL;
		rs->fp_count = 0;
		/* and is shown the raw key, when there is one */
		if (a->privkey_b64) {
			rs->cert_file = rs->cert_inline = NULL;
			rs->key_file = rs->key_inline = NULL;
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
 * do not depend on the reload's config buffer (startup remotes instead point
 * into the startup config buffer and are never owned).  The tls-crypt
 * material is already loaded into the slot's keys by setup_remote, so only the
 * fields a (re)connect re-reads need owning: hosts and cert/key/ca and the
 * fingerprint table.  Freed by remote_free_creds on removal.
 */
static void remote_own_creds(struct remote_slot *rs)
{
	for (int i = 0; i < rs->alt_count; i++)
		rs->alts[i].host = own_str(rs->alts[i].host);
	rs->cert_file = own_str(rs->cert_file);
	rs->cert_inline = own_str(rs->cert_inline);
	rs->key_file = own_str(rs->key_file);
	rs->key_inline = own_str(rs->key_inline);
	rs->ca_file = own_str(rs->ca_file);
	rs->ca_inline = own_str(rs->ca_inline);
	if (rs->fp_count) {
		uint8_t (*fps)[32] = malloc((size_t)rs->fp_count * 32);

		if (fps) {
			memcpy(fps, rs->fps, (size_t)rs->fp_count * 32);
			rs->fps = fps;
		} else {
			rs->fp_count = 0;
			rs->fps = NULL;
		}
	}
	rs->owned = true;
}

static void remote_free_creds(struct remote_slot *rs)
{
	OPENSSL_cleanse(rs->auth_user, sizeof(rs->auth_user));
	OPENSSL_cleanse(rs->auth_pass, sizeof(rs->auth_pass));
	if (!rs->owned)
		return; /* startup creds live in the config buffer */
	for (int i = 0; i < rs->alt_count; i++)
		free((void *)rs->alts[i].host);
	free((void *)rs->cert_file);
	free((void *)rs->cert_inline);
	free((void *)rs->key_file);
	free((void *)rs->key_inline);
	free((void *)rs->ca_file);
	free((void *)rs->ca_inline);
	free((void *)rs->fps);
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
static bool on_shared_socket(const struct app_ctx *ctx, int slot);

/*
 * Fill the identity, trust and addressing of a session for remote @remote
 * (-1: an inbound responder).  An initiated remote carries its own resolved
 * credentials and tls-crypt keys (block overrides merged over the globals
 * at startup); a responder uses the global defaults.  A mesh peer is trusted
 * by the <peer> it was dialed as, else by any <peer>, never by the
 * peer-fingerprints or CA, which are the servers'.  A server never sees the
 * mesh identity, trust or VPN addresses.
 */
static void session_cfg_trust(const struct app_ctx *ctx, int remote,
			      struct session_cfg *cfg)
{
	static const int one = 1;
	const struct args *a = ctx->args;
	const struct remote_slot *cr = remote >= 0 ? &ctx->remotes[remote] :
						     NULL;
	const struct remote_slot *rs = cr && cr->server ? cr : NULL;

	cfg->cert_file = cr ? cr->cert_file : a->cert_file;
	cfg->cert_inline = cr ? cr->cert_inline : a->cert_inline;
	cfg->key_file = cr ? cr->key_file : a->key_file;
	cfg->key_inline = cr ? cr->key_inline : a->key_inline;
	cfg->ca_file = cr ? cr->ca_file : a->ca_file;
	cfg->ca_inline = cr ? cr->ca_inline : a->ca_inline;
	/* both directions; the session selects the active one by role, and
	 * a simultaneous-open role flip reselects it */
	cfg->wrap_key_initiator = cr ? cr->initiator_key : ctx->initiator_key;
	cfg->wrap_key_responder = cr ? cr->responder_key : ctx->responder_key;

	/* A server by its own fingerprints or CA; a mesh peer by <peer> only:
	 * the one it was dialed as, else any (counted live, as a reload
	 * rewrites the table) */
	if (rs) {
		cfg->peers = NULL;
		cfg->peer_count = NULL;
		cfg->peer_fingerprints = rs->fps;
		cfg->peer_fingerprint_count = rs->fp_count;
	} else {
		if (cr && cr->has_peer) {
			cfg->peers = &cr->peer;
			cfg->peer_count = &one;
		} else {
			cfg->peers = a->peers;
			cfg->peer_count = &a->peer_count;
		}
		cfg->peer_fingerprints = NULL;
		cfg->peer_fingerprint_count = 0;
		cfg->ca_file = NULL;
		cfg->ca_inline = NULL;
	}

	/* only a server we pull from must prove it is a server */
	cfg->remote_cert_tls_server = rs && rs->remote_cert_tls;
	cfg->tls_groups = cr ? cr->tls_groups : a->tls_groups;
	/* the raw key is the (global) mesh identity */
	cfg->privkey_b64 = rs ? NULL : a->privkey_b64;
	cfg->pubkey_b64 = rs ? NULL : a->pubkey_b64;
	cfg->local_vpn_ip4 = rs ? NULL : a->local_vpn4;
	cfg->local_vpn_ip6 = rs ? NULL : a->local_vpn6;
	cfg->static_peer_vpn4 = rs ? NULL : a->peer_vpn4;
	cfg->static_peer_vpn6 = rs ? NULL : a->peer_vpn6;
	cfg->pull = rs != NULL;
	/* credentials go to a server we pull from, nobody else */
	cfg->auth_user = rs && rs->auth_user[0] ? rs->auth_user : NULL;
	cfg->auth_pass = rs && rs->auth_user[0] ? rs->auth_pass : NULL;
}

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

	/* A pulled remote talks over its own UDP socket (the kernel needs it
	 * to tell same-rx_id servers apart). */
	const struct remote_slot *rs =
		(remote >= 0 && ctx->remotes[remote].server) ?
			&ctx->remotes[remote] : NULL;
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
		.dco = ctx->dco,
		.dco_peer_id = ctx->next_peer_id++,
		.ifname = ctx->args->dev,
		.keepalive_interval = ctx->args->keepalive_interval,
		.keepalive_timeout = ctx->args->keepalive_timeout,
		.reneg_sec = ctx->args->reneg_sec,
		.redirect_gw4 = ctx->args->redirect_gw4,
		.redirect_gw6 = ctx->args->redirect_gw6,
		.tun_addr4 = ctx->tun_addr4,
		.tun_addr6 = ctx->tun_addr6,
		.pre_activate = on_pre_activate,
		.hook_arg = ctx,
	};
	session_cfg_trust(ctx, remote, &cfg);
	memcpy(&cfg.peer_addr, peer, plen);

	if (session_init(sess, &cfg) < 0 || session_start(sess) < 0) {
		session_free(sess);
		free(sess);
		ldco_socket_close(ctx->dco, tcp);
		return -1;
	}

	ctx->slots[slot] = sess;
	ctx->meta[slot].tcp = tcp; /* NULL for UDP */
	ctx->meta[slot].tcp_dead = false;
	ctx->meta[slot].was_active = false;
	ctx->meta[slot].sid_indexed = false;
	ctx->meta[slot].cr_seen = false;
	ctx->nsessions++;
	pid_link(ctx, slot);
	if (tcp)
		list_add(ctx, SL_TCP, slot);
	if (!sess->peer_session_id_known && on_shared_socket(ctx, slot))
		list_add(ctx, SL_NASCENT, slot);
	after_recv(ctx, slot);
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

	chain_del(ctx, &ctx->pid_head[slot_bucket(ctx, sess->cfg.dco_peer_id)],
		  slot, false);
	if (ctx->meta[slot].sid_indexed)
		chain_del(ctx,
			  &ctx->sid_head[slot_bucket(ctx,
						     sid_key(ctx, sess->peer_session_id))],
			  slot, true);
	ctx->meta[slot].sid_indexed = false;
	for (int l = 0; l < SL_COUNT; l++)
		if (l != SL_TCP)
			list_del(ctx, l, slot);
	if (ctx->meta[slot].cr_seen) {
		ctx->cr_count--;
		ctx->meta[slot].cr_seen = false;
	}
	ctx->slots[slot] = NULL;
	ctx->meta[slot].was_active = false;
	ctx->nsessions--;
	if (slot < ctx->free_hint)
		ctx->free_hint = slot;

	/* Teardown sends EXIT through the connection (still open), then
	 * drops the DCO peer; only afterwards do we close the transport.
	 */
	session_teardown(sess, from_kernel);
	session_free(sess);
	free(sess);

	if (ctx->meta[slot].tcp) {
		int ret = ldco_socket_close(ctx->dco, ctx->meta[slot].tcp);

		/* -EBUSY would mean libdco still records a peer on it */
		if (ret < 0)
			logmsg("uvpn: closing a tcp connection: %s\n",
			       strerror(-ret));
		ctx->meta[slot].tcp = NULL;
	}
	ctx->meta[slot].tcp_dead = false;
	list_del(ctx, SL_TCP, slot);
}

/*
 * Schedule the next attempt of remote @rs after a failure or a lost session:
 * move on to the next alternative at once, and back off only once every
 * alternative has failed in turn.
 */
static void remote_retry(struct remote_slot *rs)
{
	int next = (rs->cur + 1) % rs->alt_count;
	int delay = BACKOFF_INITIAL;

	if (next == 0) {
		delay = rs->backoff;
		rs->backoff = rs->backoff * 2 > BACKOFF_MAX ? BACKOFF_MAX :
							      rs->backoff * 2;
	}
	if (next != rs->cur)
		plogmsg(rs->label, "trying the next remote\n");
	remote_select(rs, next);
	rs->retry_at = now_secs() + delay;
	plogmsg(rs->label, "will connect in %ds\n", delay);
}

/* Schedule a reconnect for the remote owning @slot (if any) */
static void schedule_reconnect(struct app_ctx *ctx, int slot)
{
	int r = slot_of_remote(ctx, slot);

	if (r < 0)
		return; /* responder session: the peer will re-initiate */

	ctx->remotes[r].slot = -1;
	remote_retry(&ctx->remotes[r]);
}

/* Connect (or reconnect) remote @r; returns 0 on success */
static int remote_connect(struct app_ctx *ctx, int r)
{
	struct remote_slot *rs = &ctx->remotes[r];
	const struct remote_addr *ra = remote_cur(rs);
	struct sockaddr_storage addr;
	socklen_t addrlen;
	bool tcp = ra->proto == UVPN_PROTO_TCP;

	plogmsg(rs->label, "connecting to %s\n", rs->addr);

	if (resolve_remote(ra->host, ra->port, ctx->udp_family,
			   tcp ? SOCK_STREAM : SOCK_DGRAM, &addr, &addrlen) < 0)
		return -1;

	/* a pulled server's own UDP socket (see struct remote_slot) */
	if (!tcp && rs->server && !rs->udp_sock) {
		int fam;

		rs->udp_sock = create_udp_socket(ctx->dco, 0, &fam);
		if (!rs->udp_sock)
			return -1;
	}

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

static bool fp_present(const uint8_t (*fps)[32], int n, const uint8_t *fp)
{
	for (int i = 0; i < n; i++)
		if (memcmp(fps[i], fp, 32) == 0)
			return true;
	return false;
}

static bool str_eq_null(const char *a, const char *b)
{
	return a == b || (a && b && !strcmp(a, b));
}

/* Are links @x and @y the same: kind, name, alternatives (in order) and
 * every credential they present or verify with (files by path, tls-crypt
 * keys and auth-user-pass by content)?  The key by which a reload matches a
 * desired link against a running one: any difference replaces it.  Its
 * <peer>'s keys are not part of it: a changed one is revoked instead. */
static bool link_same(const struct remote_slot *x, const struct remote_slot *y)
{
	if (x->server != y->server || x->has_peer != y->has_peer ||
	    x->remote_random != y->remote_random || strcmp(x->label, y->label) ||
	    x->alt_count != y->alt_count || x->fp_count != y->fp_count ||
	    x->remote_cert_tls != y->remote_cert_tls ||
	    !str_eq_null(x->tls_groups, y->tls_groups))
		return false;
	/* fingerprints as a set (the parser refuses none twice) */
	for (int i = 0; i < x->fp_count; i++)
		if (!fp_present(y->fps, y->fp_count, x->fps[i]))
			return false;
	for (int i = 0; i < x->alt_count; i++)
		if (strcmp(x->alts[i].host, y->alts[i].host) ||
		    x->alts[i].port != y->alts[i].port ||
		    x->alts[i].proto != y->alts[i].proto)
			return false;
	return str_eq_null(x->cert_file, y->cert_file) &&
	       str_eq_null(x->cert_inline, y->cert_inline) &&
	       str_eq_null(x->key_file, y->key_file) &&
	       str_eq_null(x->key_inline, y->key_inline) &&
	       str_eq_null(x->ca_file, y->ca_file) &&
	       str_eq_null(x->ca_inline, y->ca_inline) &&
	       !CRYPTO_memcmp(&x->initiator_key, &y->initiator_key,
			      sizeof(x->initiator_key)) &&
	       !CRYPTO_memcmp(&x->responder_key, &y->responder_key,
			      sizeof(x->responder_key)) &&
	       !strcmp(x->auth_user, y->auth_user) &&
	       !strcmp(x->auth_pass, y->auth_pass);
}

/* Add link @link (set up from the reloaded config) at runtime: take a free
 * slot, own copies of its credentials (its fingerprints may live in the
 * parsed config) and connect.  No effect on existing links. */
static void reload_add_remote(struct app_ctx *ctx,
			      const struct remote_slot *link, bool *keep)
{
	int idx = find_free_remote(ctx);

	if (idx < 0) {
		logmsg("uvpn: reload: remote table full, cannot add %s\n",
		       link->label);
		return;
	}

	struct remote_slot *rs = &ctx->remotes[idx];

	*rs = *link;
	remote_own_creds(rs);
	rs->used = true;
	keep[idx] = true;

	plogmsg(rs->label, "reload: added\n");
	if (remote_connect(ctx, idx) < 0)
		remote_retry(rs);
}

/* @pe (from the running config) is still trusted, with the same VPN IP
 * pins — a changed pin revokes the live session like a removed <peer>
 * (it may hold an address it is no longer allowed). */
static bool peer_present(const struct peer_id *peers, int n,
			 const struct peer_id *pe)
{
	for (int i = 0; i < n; i++)
		if (!strcmp(peers[i].name, pe->name) &&
		    str_eq_null(peers[i].pubkey_b64, pe->pubkey_b64) &&
		    peers[i].has_fp == pe->has_fp &&
		    !memcmp(peers[i].fp, pe->fp, sizeof(pe->fp)) &&
		    str_eq_null(peers[i].vpn_ip4, pe->vpn_ip4) &&
		    str_eq_null(peers[i].vpn_ip6, pe->vpn_ip6))
			return true;
	return false;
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
 * Reconcile the trust set (the servers' peer-fingerprints and the <peer>s)
 * with the new config: a credential dropped from the config revokes any live
 * session that authenticated against it, then the new trust set is adopted so
 * future handshakes use it.  The trust strings live in the reload's config
 * buffer, kept until the run ends, like the startup ones.
 */
static void reload_trust(struct app_ctx *ctx, const struct args *na)
{
	struct args *la = (struct args *)ctx->args;

	for (int i = 0; i < la->fp_count; i++) {
		if (fp_present(na->fps, na->fp_count, la->fps[i]))
			continue;
		for (int s = 0; s < ctx->cap; s++) {
			struct session *ss = ctx->slots[s];

			/* a <peer> session answers to its <peer> (below) */
			if (ss && ss->matched_fp_set &&
			    !ss->matched_peer_name[0] &&
			    memcmp(ss->matched_fp, la->fps[i], 32) == 0)
				revoke_session(ctx, s, "peer-fingerprint revoked");
		}
	}
	for (int i = 0; i < la->peer_count; i++) {
		if (peer_present(na->peers, na->peer_count, &la->peers[i]))
			continue;
		for (int s = 0; s < ctx->cap; s++) {
			struct session *ss = ctx->slots[s];

			if (ss && ss->matched_peer_name[0] &&
			    !strcmp(ss->matched_peer_name, la->peers[i].name))
				revoke_session(ctx, s, "<peer> revoked");
		}
	}

	memcpy(la->fps, na->fps, sizeof(la->fps));
	la->fp_count = na->fp_count;
	memcpy(la->peers, na->peers, sizeof(la->peers));
	la->peer_count = na->peer_count;
}

/* The links a config wants, each set up as it would run: the server of
 * the bare remotes or <connection> blocks, the <pull> blocks, then the
 * <peer>s to dial (their total is capped at MAX_REMOTES by the parser). */
struct reload_plan {
	struct remote_slot link[MAX_REMOTES];
	const struct peer_id *peer[MAX_REMOTES]; /* a <peer> link's peer */
	bool add[MAX_REMOTES]; /* not running yet */
	int n;
};

/*
 * Fill @p with the links config @g wants.  The descriptors the links are
 * set up from are the config's own or local ones, whose fingerprints no
 * link keeps.  Returns 0, or -1 on a link that cannot be set up (logged).
 */
static int plan_links(const struct link_globals *g, struct reload_plan *p)
{
	const struct args *a = g->a;
	struct conn_creds cc;

	memset(p, 0, sizeof(*p));
	if (a->remote_count || a->connection_count) {
		/* the server: every remote, bare or in a <connection>, is one
		 * of its failover alternatives; it uses the global
		 * credentials */
		memset(&cc, 0, sizeof(cc));
		cc.remote_random = a->remote_random;
		for (int i = 0; i < a->remote_count; i++)
			cc.remotes[cc.remote_count++] = a->remotes[i];
		for (int i = 0; i < a->connection_count; i++) {
			const struct conn_creds *co = &a->connections[i];

			for (int j = 0; j < co->remote_count; j++) {
				struct remote_addr ra = co->remotes[j];

				if (ra.proto == UVPN_PROTO_UNSET)
					ra.proto = co->proto;
				cc.remotes[cc.remote_count++] = ra;
			}
		}
		if (setup_remote(g, &p->link[p->n++], &cc, LINK_MAIN) < 0)
			return -1;
	}
	for (int i = 0; i < a->pull_count; i++)
		if (setup_remote(g, &p->link[p->n++], &a->pulls[i],
				 LINK_PULL) < 0)
			return -1;
	for (int i = 0; i < a->peer_count; i++) {
		if (!peer_link(&a->peers[i], &cc))
			continue; /* it dials us */

		struct remote_slot *rs = &p->link[p->n];

		p->peer[p->n++] = &a->peers[i];
		if (setup_remote(g, rs, &cc, LINK_PEER) < 0)
			return -1;
		rs->peer = a->peers[i];
		rs->has_peer = true;
	}
	return 0;
}

/* Wipe the credentials @p's links hold */
static void plan_wipe(struct reload_plan *p)
{
	OPENSSL_cleanse(p->link, sizeof(p->link));
}

/*
 * Match the links @p wants against the running ones: an identical one is
 * marked in @keep and left alone, but trusts its <peer> as now configured
 * (a changed key is revoked afterwards); any other wanted link is to be
 * added.
 */
static void plan_match(struct app_ctx *ctx, struct reload_plan *p, bool *keep)
{
	for (int d = 0; d < p->n; d++) {
		p->add[d] = true;
		for (int i = 0; i < MAX_REMOTES; i++) {
			struct remote_slot *rs = &ctx->remotes[i];

			if (!rs->used || keep[i] || !link_same(rs, &p->link[d]))
				continue;
			if (p->peer[d])
				rs->peer = *p->peer[d];
			keep[i] = true;
			p->add[d] = false;
			break;
		}
	}
}

/* Fill the empty link table from the startup config @g (not connected
 * yet).  Returns 0, or -1 on an invalid link (logged). */
static int start_links(struct app_ctx *ctx, const struct link_globals *g)
{
	struct reload_plan p;
	int ret = plan_links(g, &p);

	if (ret == 0) {
		for (int d = 0; d < p.n; d++) {
			ctx->remotes[d] = p.link[d];
			ctx->remotes[d].used = true;
		}
		ctx->remote_count = p.n;
	}
	plan_wipe(&p);
	return ret;
}

/*
 * The managed tun's address of each family, which the embedder sets and
 * pulled servers' traffic is source-NAT'd from: the static ifconfig /
 * ifconfig-ipv6 one, which mesh peers see as is, else a fixed placeholder,
 * never on a server's wire (192.0.0.8 is the RFC 7600 dummy address).
 */
#define UVPN_MT_PLACEHOLDER4 "192.0.0.8"
#define UVPN_MT_PLACEHOLDER6 "fd00:6e:706e::1"

static void tun_addrs(const struct args *a, char *v4, size_t n4, char *v6,
		      size_t n6)
{
	snprintf(v4, n4, "%s", a->local_vpn4 ? a->local_vpn4 :
					       UVPN_MT_PLACEHOLDER4);
	snprintf(v6, n6, "%s", a->local_vpn6 ? a->local_vpn6 :
					       UVPN_MT_PLACEHOLDER6);
}

/* Wipe the secrets every link and the inbound side hold (on any exit) */
static void links_wipe(struct app_ctx *ctx)
{
	for (int i = 0; i < MAX_REMOTES; i++) {
		struct remote_slot *rs = &ctx->remotes[i];

		OPENSSL_cleanse(rs->auth_user, sizeof(rs->auth_user));
		OPENSSL_cleanse(rs->auth_pass, sizeof(rs->auth_pass));
		OPENSSL_cleanse(&rs->initiator_key, sizeof(rs->initiator_key));
		OPENSSL_cleanse(&rs->responder_key, sizeof(rs->responder_key));
	}
	OPENSSL_cleanse(&ctx->initiator_key, sizeof(ctx->initiator_key));
	OPENSSL_cleanse(&ctx->responder_key, sizeof(ctx->responder_key));
}

/* Is every raw key of @a valid?  Logs the first that is not. */
static bool keys_valid(const struct args *a)
{
	if (a->privkey_b64) {
		EVP_PKEY *k = rawkey_privkey_from_b64(a->privkey_b64);

		if (!k) {
			logmsg("uvpn: privkey is not a valid base64 key\n");
			return false;
		}
		EVP_PKEY_free(k);
	}
	for (int i = 0; i < a->peer_count; i++) {
		EVP_PKEY *p;

		if (a->peers[i].has_fp)
			continue;
		p = rawkey_pubkey_from_b64(a->peers[i].pubkey_b64);
		if (!p) {
			logmsg("uvpn: <peer> '%s': invalid base64 pubkey\n",
			       a->peers[i].name);
			return false;
		}
		EVP_PKEY_free(p);
	}
	return true;
}

/* A node-wide option a reload cannot apply (the listener, the tun and the
 * mesh identity are set up once): its name, or NULL */
static const char *reload_restart_option(const struct args *o,
					 const struct args *n)
{
	if (!str_eq_null(o->dev, n->dev))
		return "dev";
	if (o->port != n->port)
		return "port";
	if (o->proto != n->proto)
		return "proto";
	if (o->tun_fd != n->tun_fd)
		return "tun-fd";
	if (!str_eq_null(o->local_vpn4, n->local_vpn4) ||
	    !str_eq_null(o->peer_vpn4, n->peer_vpn4))
		return "ifconfig";
	if (!str_eq_null(o->local_vpn6, n->local_vpn6) ||
	    !str_eq_null(o->peer_vpn6, n->peer_vpn6))
		return "ifconfig-ipv6";
	if (!str_eq_null(o->privkey_b64, n->privkey_b64) ||
	    !str_eq_null(o->pubkey_b64, n->pubkey_b64))
		return "privkey";
	return NULL;
}

/* The node-wide options a reload applies to new sessions: timers, the
 * redirect, and the identity inbound sessions present (links carry their
 * own, compared like any credential) */
static void reload_adopt_options(struct args *la, const struct args *na)
{
	la->keepalive_interval = na->keepalive_interval;
	la->keepalive_timeout = na->keepalive_timeout;
	la->reneg_sec = na->reneg_sec;
	la->redirect_gw4 = na->redirect_gw4;
	la->redirect_gw6 = na->redirect_gw6;
	la->remote_cert_tls_server = na->remote_cert_tls_server;
	la->tls_groups = na->tls_groups;
	la->cert_file = na->cert_file;
	la->cert_inline = na->cert_inline;
	la->key_file = na->key_file;
	la->key_inline = na->key_inline;
}

/* Keep the config buffers of applied reload @na until exit */
static void keep_config(struct app_ctx *ctx, const struct args *na)
{
	struct config_files *k;

	if (ctx->kept_count < (int)(sizeof(ctx->kept) / sizeof(ctx->kept[0]))) {
		k = &ctx->kept[ctx->kept_count++];
	} else {
		k = realloc(ctx->kept_more,
			    (size_t)(ctx->kept_more_count + 1) * sizeof(*k));
		if (!k)
			return; /* left to the process' end */
		ctx->kept_more = k;
		k = &ctx->kept_more[ctx->kept_more_count++];
	}
	*k = na->files;
}

static void release_kept(struct app_ctx *ctx)
{
	for (int i = 0; i < ctx->kept_count; i++)
		config_files_release(&ctx->kept[i]);
	for (int i = 0; i < ctx->kept_more_count; i++)
		config_files_release(&ctx->kept_more[i]);
	free(ctx->kept_more);
	ctx->kept_more = NULL;
	ctx->kept_count = ctx->kept_more_count = 0;
}

/* Is session slot @s an inbound one, owned by no link? */
static bool slot_inbound(const struct app_ctx *ctx, int s)
{
	for (int i = 0; i < MAX_REMOTES; i++)
		if (ctx->remotes[i].used && ctx->remotes[i].slot == s)
			return false;
	return true;
}

/*
 * Re-read the configuration and apply the difference to the running topology:
 * links only in the new config are added, links gone from it or changed in
 * any way (alternatives, name, credentials, inherited globals) are torn down
 * (EXIT notify + per-session route/peer cleanup), and identical links are
 * left strictly untouched.  A config that fails to parse or to set up, or
 * changes a node-wide option only a restart applies, keeps the current
 * topology intact.  Inbound trust is reconciled separately, and the other
 * node-wide options apply to new sessions.
 * Runs in the poll-loop thread (the only safe mutation point), so no locking.
 */
static void apply_reload(struct app_ctx *ctx, int argc, char **argv)
{
	struct args na;
	struct link_globals ng;
	struct reload_plan plan;

	if (parse_args(argc, argv, &na) < 0) {
		config_release(&na);
		logmsg("uvpn: reload: config parse failed, keeping current topology\n");
		return;
	}
	const char *opt = reload_restart_option(ctx->args, &na);

	if (opt) {
		config_release(&na);
		logmsg("uvpn: reload: '%s' changed, which needs a restart: keeping current topology\n",
		       opt);
		return;
	}
	memset(&plan, 0, sizeof(plan));
	if (!keys_valid(&na) || link_globals_load(&ng, &na) < 0 ||
	    plan_links(&ng, &plan) < 0) {
		OPENSSL_cleanse(&ng, sizeof(ng));
		plan_wipe(&plan);
		config_release(&na);
		logmsg("uvpn: reload: invalid config, keeping current topology\n");
		return;
	}
	logmsg("uvpn: reload: reconciling topology\n");

	bool keep[MAX_REMOTES] = { false };

	plan_match(ctx, &plan, keep);

	/* Links no longer wanted: tear down without touching others, before
	 * any addition (which might dial the same address). */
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
		OPENSSL_cleanse(rs, sizeof(*rs)); /* used = false */
		removed_any = true;
	}

	for (int d = 0; d < plan.n; d++)
		if (plan.add[d])
			reload_add_remote(ctx, &plan.link[d], keep);
	plan_wipe(&plan);

	/* inbound <peer>s use the new global tls-crypt key: those secured
	 * by the old one go */
	if (CRYPTO_memcmp(&ctx->initiator_key, &ng.initiator_key,
			  sizeof(ng.initiator_key)) ||
	    CRYPTO_memcmp(&ctx->responder_key, &ng.responder_key,
			  sizeof(ng.responder_key)))
		for (int s = 0; s < ctx->cap; s++)
			if (ctx->slots[s] && slot_inbound(ctx, s))
				revoke_session(ctx, s, "tls-crypt key changed");
	ctx->initiator_key = ng.initiator_key;
	ctx->responder_key = ng.responder_key;
	ctx->have_global_tc = ng.have_tc;
	OPENSSL_cleanse(&ng, sizeof(ng));

	/* inbound sessions offer the global tls-groups: those on the old
	 * list go (a dialed link compared its own with its settings) */
	if (!str_eq_null(ctx->args->tls_groups, na.tls_groups))
		for (int s = 0; s < ctx->cap; s++)
			if (ctx->slots[s] && slot_inbound(ctx, s))
				revoke_session(ctx, s, "tls-groups changed");

	/* Reconcile the trust set (add/revoke peers). */
	reload_trust(ctx, &na);
	reload_adopt_options((struct args *)ctx->args, &na);

	/* added remotes copied their credentials; the rest never will */
	config_wipe_inline_creds(&na);
	keep_config(ctx, &na);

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
	if (!ctx->cap)
		return -1;
	for (uint32_t i = ctx->pid_head[slot_bucket(ctx, peer_id)]; i;
	     i = ctx->meta[i - 1].next_pid)
		if (ctx->slots[i - 1]->cfg.dco_peer_id == peer_id)
			return (int)i - 1;
	return -1;
}

/* Route an off-band crtext response to the session awaiting one.  At most
 * one session is in a pending crtext challenge at a time (the user is acting
 * on it), so target the first such slot.
 */
static void deliver_cr_response(struct app_ctx *ctx, const char *text)
{
	for (int i = 0; i < ctx->cap; i++) {
		struct session *s = ctx->slots[i];

		if (s && s->cr_pending) {
			session_send_cr_response(s, text);
			after_recv(ctx, i);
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
	if (ctx->stats_sess) {
		ctx->stats_sess->rx_bytes = st->vpn_rx_bytes;
		ctx->stats_sess->tx_bytes = st->vpn_tx_bytes;
	}
}

/* Fill @p from session @s (NULL when the remote has none) */
static void peer_from_session(struct platform_peer *p, const struct session *s,
			      time_t now)
{
	if (!s)
		return;
	p->name = s->peer_name;
	p->proto = s->cfg.tcp ? "tcp" : "udp";
	p->server = s->cfg.pull;
	p->redirect4 = s->redirect_gw4 && s->addr4_pushed;
	p->redirect6 = s->redirect_gw6 && s->addr6_pushed;
	if (session_has_keys(s)) {
		p->state = PLATFORM_PEER_UP;
		p->uptime_secs = now > s->up_since ? now - s->up_since : 0;
		p->rx_bytes = s->rx_bytes;
		p->tx_bytes = s->tx_bytes;
	} else {
		p->state = PLATFORM_PEER_CONNECTING;
	}
}

/* Report every configured remote, then every session not tied to one */
static void report_peer_status(struct app_ctx *ctx, time_t now)
{
	struct platform_peer *peers;
	char (*remote)[INET6_ADDRSTRLEN + 10];
	int n = 0, nr = 0;

	if (!platform->peer_status)
		return;
	/* sized by the live table: MAX_SESSIONS may be far larger */
	peers = calloc(MAX_REMOTES + ctx->nsessions, sizeof(*peers));
	remote = calloc(ctx->nsessions ? ctx->nsessions : 1, sizeof(*remote));
	if (!peers || !remote) {
		free(peers);
		free(remote);
		return;
	}

	for (int i = 0; i < MAX_REMOTES; i++) {
		const struct remote_slot *rs = &ctx->remotes[i];
		struct platform_peer *p;

		if (!rs->used)
			continue;
		p = &peers[n++];
		*p = (struct platform_peer){
			.name = rs->label,
			.remote = rs->addr,
			.proto = remote_cur(rs)->proto == UVPN_PROTO_TCP ?
					 "tcp" : "udp",
			.state = PLATFORM_PEER_DOWN,
			.server = rs->server,
		};
		if (rs->slot >= 0)
			peer_from_session(p, ctx->slots[rs->slot], now);
		else if (rs->retry_at > now)
			p->retry_secs = rs->retry_at - now;
	}

	for (int i = 0; i < ctx->cap; i++) {
		const struct session *s = ctx->slots[i];
		char host[INET6_ADDRSTRLEN], port[8];
		struct platform_peer *p;

		if (!s || slot_of_remote(ctx, i) >= 0)
			continue;
		p = &peers[n++];
		*p = (struct platform_peer){ .remote = "" };
		peer_from_session(p, s, now);
		if (getnameinfo((const struct sockaddr *)&s->cfg.peer_addr,
				s->cfg.peer_addrlen, host, sizeof(host), port,
				sizeof(port), NI_NUMERICHOST | NI_NUMERICSERV) == 0) {
			snprintf(remote[nr], sizeof(remote[nr]),
				 strchr(host, ':') ? "[%s]:%s" : "%s:%s", host,
				 port);
			p->remote = remote[nr++];
		}
	}

	platform->peer_status(peers, n);
	free(remote);
	free(peers);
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
	after_recv(ctx, slot);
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

	return s && !ctx->meta[slot].tcp && ctx->udp_sock &&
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
/* Can an inbound peer be authenticated at all?  Only a <peer> may dial us,
 * under the global tls-crypt key (the live trust set: a reload may change
 * it).  Otherwise the config only ever dials out. */
static bool inbound_enabled(const struct app_ctx *ctx)
{
	const struct args *a = ctx->args;

	return ctx->have_global_tc && a->peer_count > 0;
}

static bool admit_responder(const struct app_ctx *ctx,
			    const struct sockaddr *src, bool tcp)
{
	int free_slots = MAX_SESSIONS - ctx->nsessions, reserved = 0,
	    preauth = 0, preauth_tcp = 0;
	const struct slot_list *pl = &ctx->lists[SL_PREAUTH];

	if (!inbound_enabled(ctx))
		return false;

	for (int k = 0; k < pl->n; k++) {
		const struct session *s = ctx->slots[pl->items[k]];

		if (sockaddr_same_host(&s->cfg.peer_addr, src))
			preauth++;
		if (ctx->meta[pl->items[k]].tcp)
			preauth_tcp++;
	}
	for (int i = 0; i < MAX_REMOTES; i++)
		if (ctx->remotes[i].used && ctx->remotes[i].slot < 0)
			reserved++;

	static time_t last_log; /* rate-limit: a flood must not flood the log */
	bool log = now_secs() != last_log;

	if (free_slots <= reserved) {
		if (log)
			logmsg("uvpn: session table full (%d, %d reserved for remotes), dropping inbound peer\n",
			       MAX_SESSIONS, reserved);
	} else if (preauth >= PREAUTH_PER_HOST) {
		if (log)
			logmsg("uvpn: too many unauthenticated sessions from one host, dropping inbound peer\n");
	} else if (pl->n >= PREAUTH_MAX) {
		if (log)
			logmsg("uvpn: too many unauthenticated sessions (%d), dropping inbound peer\n",
			       PREAUTH_MAX);
	} else if (tcp && preauth_tcp >= PREAUTH_TCP_MAX) {
		if (log)
			logmsg("uvpn: too many unauthenticated TCP sessions (%d), dropping inbound peer\n",
			       PREAUTH_TCP_MAX);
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
	int i = slot_by_peer_id(ctx, sess->cfg.dco_peer_id);

	return i >= 0 && ctx->slots[i] == sess ? i : -1;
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
/* May remote @rs take over session @s as its own?  A <peer> link adopts
 * only a session of its own peer. */
static bool link_adopts(const struct remote_slot *rs, const struct session *s)
{
	return !rs->has_peer || !strcmp(s->auth_peer_name, rs->peer.name);
}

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
	if (slot_of_remote(ctx, self) < 0 &&
	    link_adopts(&ctx->remotes[r], ctx->slots[self])) {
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

	for (int i = 0; on_shared_socket(ctx, self) && i < ctx->cap; i++) {
		struct session *old = ctx->slots[i];

		if (i != self && old && on_shared_socket(ctx, i) &&
		    sockaddr_equal(&old->cfg.peer_addr, old->cfg.peer_addrlen,
				   (const struct sockaddr *)&sess->cfg.peer_addr,
				   sess->cfg.peer_addrlen))
			retire_superseded(ctx, i, self, "peer restart");
	}

	for (int i = 0; i < ctx->cap; i++) {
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

	/* 1. Match by the peer's session-id (survives address float); the
	 * lowest slot wins, as when the table was scanned in order
	 */
	int sid_slot = -1;

	if (ctx->cap) {
		for (uint32_t i = ctx->sid_head[slot_bucket(ctx,
							    sid_key(ctx, sender_sid))];
		     i; i = ctx->meta[i - 1].next_sid) {
			const struct session *s = ctx->slots[i - 1];

			if (memcmp(s->peer_session_id, sender_sid,
				   SESSION_ID_SIZE) == 0 &&
			    (sid_slot < 0 || (int)i - 1 < sid_slot))
				sid_slot = (int)i - 1;
		}
	}
	if (sid_slot >= 0)
		return sid_slot;

	/* 2. Match by source address: a nascent handshake whose peer sid is
	 * not known yet (an initiator awaiting HARD_RESET_SERVER, or a
	 * simultaneous open).  Only sessions on this shared socket qualify —
	 * pulled remotes and TCP peers have their own transport.  A session
	 * with a known sid is never matched here: anything from it carries
	 * that sid and was matched in step 1.
	 */
	int addr_slot = -1;

	for (int k = 0; k < ctx->lists[SL_NASCENT].n; k++) {
		int i = ctx->lists[SL_NASCENT].items[k];
		struct session *s = ctx->slots[i];

		if (!s->peer_session_id_known && on_shared_socket(ctx, i) &&
		    sockaddr_equal(&s->cfg.peer_addr, s->cfg.peer_addrlen, src,
				   srclen) &&
		    (addr_slot < 0 || i < addr_slot))
			addr_slot = i;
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

	if (!inbound_enabled(ctx) || len > sizeof(scratch) + TLS_CRYPT_OVERHEAD ||
	    tls_crypt_unwrap(&ctx->responder_key, buf, len, scratch,
			     &scratch_len) < 0)
		return -1;

	if (!admit_responder(ctx, src, false))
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

	/* a TCP connection is never the shared UDP socket */
	for (int k = 0; sock != ctx->udp_sock && k < ctx->lists[SL_TCP].n;
	     k++) {
		int i = ctx->lists[SL_TCP].items[k];

		if (ctx->meta[i].tcp != sock)
			continue;
		if (ctx->slots[i]) {
			session_recv_packet(ctx->slots[i], pkt, len, src,
					    srclen);
			after_recv(ctx, i);
		}
		return;
	}

	for (int i = 0; i < MAX_REMOTES; i++) {
		struct remote_slot *rs = &ctx->remotes[i];

		if (!rs->used || rs->udp_sock != sock)
			continue;
		/* not after a failover to TCP: a late UDP reply is stray */
		if (rs->slot >= 0 && ctx->slots[rs->slot]->cfg.sock == sock) {
			int slot = rs->slot;

			session_recv_packet(ctx->slots[slot], pkt, len, src,
					    srclen);
			after_recv(ctx, slot);
		}
		return;
	}

	if (sock != ctx->udp_sock)
		return; /* a socket being closed: nothing listens on it */

	int slot = demux(ctx, pkt, len, src, srclen);

	if (slot >= 0) {
		session_recv_packet(ctx->slots[slot], pkt, len, src, srclen);
		after_recv(ctx, slot);
	}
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
	if (!admit_responder(ctx, src, true)) {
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

	for (int k = 0; k < ctx->lists[SL_TCP].n; k++) {
		int i = ctx->lists[SL_TCP].items[k];

		if (ctx->meta[i].tcp != sock)
			continue;
		if (err)
			plogmsg(ctx->slots[i] ? ctx->slots[i]->peer_name : NULL,
				"tcp connection: %s\n", strerror(-err));
		ctx->meta[i].tcp_dead = true;
		return;
	}
}

/* Tear down any TCP session whose connection has died, and schedule a
 * reconnect. */
static void reap_dead_conns(struct app_ctx *ctx)
{
	/* in slot order; session_destroy shifts the later entries down */
	for (int k = 0; k < ctx->lists[SL_TCP].n;) {
		int i = ctx->lists[SL_TCP].items[k];

		if (!ctx->meta[i].tcp_dead) {
			k++;
			continue;
		}
		plogmsg(ctx->slots[i] ? ctx->slots[i]->peer_name : NULL,
			"tcp connection closed\n");
		session_destroy(ctx, i, false);
		schedule_reconnect(ctx, i);
	}
}

/* ------------------------------------------------------------------ */
/* Main                                                                 */
/* ------------------------------------------------------------------ */

/*
 * Engine entry point (the daemon's main(), and the embedders' restartable
 * engine thread).  Credentials never outlive a run: each one loads its own
 * into its links and wipes them on every exit path, so a profile without
 * auth-user-pass can never send the previous profile's credentials to a
 * different server.
 */
int uvpn_main(int argc, char **argv)
{
	struct args a;

	/* re-entry (engine restart): clear stale stop/reload requests */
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
	       " starting up — mesh OpenVPN-compatible control channel over DCO\n");

	if (parse_args(argc, argv, &a) < 0) {
		config_release(&a);
		usage(argv[0]);
		return 1;
	}

	/* Validate every raw key up front so an unparseable key is a clear
	 * startup error, not a handshake that silently never authenticates.
	 */
	if (!keys_valid(&a)) {
		config_release(&a);
		return 1;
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

	/* an embedder may run uvpn again in the same process: start clean */
	slots_free(&ctx);
	memset(&ctx, 0, sizeof(ctx));
	if (slots_grow(&ctx) < 0) {
		logmsg("uvpn: out of memory\n");
		return 1;
	}
	ctx.args = &a;
	ctx.next_peer_id = 1;
	ctx.udp_sock = NULL;
	ctx.tcp_listen = NULL;
	/* This instance's listener transport (the global --proto, default UDP) */
	ctx.proto = a.proto != UVPN_PROTO_UNSET ? a.proto : UVPN_PROTO_UDP;
	/* Load the global tls-crypt key (both directional variants) and
	 * auth-user-pass.  The key is the server's, the <peer>s' and the
	 * default for <pull> blocks, which may carry their own, and secures
	 * inbound handshakes.
	 */
	static struct link_globals g;

	if (link_globals_load(&g, &a) < 0) {
		OPENSSL_cleanse(&g, sizeof(g));
		config_release(&a);
		return 1;
	}
	ctx.initiator_key = g.initiator_key;
	ctx.responder_key = g.responder_key;
	ctx.have_global_tc = g.have_tc;
	tun_addrs(&a, ctx.tun_addr4, sizeof(ctx.tun_addr4), ctx.tun_addr6,
		  sizeof(ctx.tun_addr6));
	if (!inbound_enabled(&ctx))
		logmsg("uvpn: no <peer> blocks: inbound peers are refused\n");

	/* Build the initiated-remote table.  The server of the bare
	 * `remote`s and the <peer> links use the global credentials and
	 * tls-crypt key; <pull> blocks use their own, inheriting the globals
	 * for any field they omit.
	 */
	int lret = start_links(&ctx, &g);

	OPENSSL_cleanse(&g, sizeof(g));
	if (lret < 0) {
		links_wipe(&ctx);
		config_release(&a);
		return 1;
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
		links_wipe(&ctx);
		config_release(&a);
		return 1;
	}
	if (platform_is_managed_tun() && platform->tun_address)
		platform->tun_address(a.dev, ctx.tun_addr4, ctx.tun_addr6);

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
	/* An embedder's tun is set up on 'configured', which sessions fire:
	 * with a static address it is complete now, before any peer is up,
	 * and a node that only accepts peers needs it to. */
	if (platform_is_managed_tun() && (a.local_vpn4 || a.local_vpn6) &&
	    platform->configured)
		platform->configured(a.dev);
	logmsg("uvpn: tunnel %s is up (%s data plane)\n", a.dev, dco_backend_label());

	/* Initiate a session per configured remote */
	for (int i = 0; i < ctx.remote_count; i++) {
		if (remote_connect(&ctx, i) < 0) {
			/* schedule a retry rather than aborting */
			plogmsg(ctx.remotes[i].label, "initial connect failed\n");
			remote_retry(&ctx.remotes[i]);
		}
	}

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
	time_t last_tick_at = 0; /* last full session_tick pass */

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
		if (ctx.cr_count > 0) {
			fds[nfds].fd = STDIN_FILENO;
			fds[nfds].events = POLLIN;
			stdin_idx = nfds++;
		}

		/* 1-second tick, sooner for a due control retransmission */
		int timeout = 1000;
		int64_t tnow = now_ms();

		for (int k = 0; k < ctx.lists[SL_RETX].n; k++) {
			int i = ctx.lists[SL_RETX].items[k];
			int64_t due = reliable_next_retx(&ctx.slots[i]->rel_send);

			if (due && due - tnow < timeout)
				timeout = due > tnow ? (int)(due - tnow) : 0;
		}

		int n = poll(fds, (nfds_t)nfds, timeout);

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

		/* Housekeeping.  Every session is ticked once per second (its
		 * other timers have one-second resolution); in between, only
		 * the sessions that saw activity this wakeup, or have a control
		 * retransmission due, need their state machine driven.  The
		 * touched list is taken as a snapshot (and emptied) first, so
		 * the pass may destroy sessions freely.
		 */
		int64_t due_ms = now_ms();

		for (int k = 0; k < ctx.lists[SL_RETX].n; k++) {
			int i = ctx.lists[SL_RETX].items[k];
			int64_t due = reliable_next_retx(&ctx.slots[i]->rel_send);

			if (due && due <= due_ms)
				touch(&ctx, i);
		}

		time_t now = now_secs();
		bool full_pass = now != last_tick_at;
		struct slot_list *tl = &ctx.lists[SL_TOUCHED];
		int *snap = tl->items, nsnap = tl->n;

		tl->items = ctx.touch_spare;
		ctx.touch_spare = snap;
		tl->n = 0;
		for (int k = 0; k < nsnap; k++)
			ctx.meta[snap[k]].pos[SL_TOUCHED] = -1;
		qsort(snap, nsnap, sizeof(*snap), cmp_int); /* slot order */

		last_tick_at = now;
		for (int k = 0; k < (full_pass ? ctx.cap : nsnap); k++) {
			int i = full_pass ? k : snap[k];
			struct session *s = ctx.slots[i];

			if (!s)
				continue;

			session_tick(s);
			sync_state(&ctx, i);

			/* ACTIVE transition: log + reset the remote's backoff */
			if (!ctx.meta[i].was_active && session_is_active(s)) {
				ctx.meta[i].was_active = true;
				plogmsg(s->peer_name, "peer %u (%s) is up\n",
					s->cfg.dco_peer_id,
					s->peer_vpn4_set ? s->peer_vpn4_str :
					s->peer_vpn6_set ? s->peer_vpn6_str :
							   "no VPN IP");
				int r = slot_of_remote(&ctx, i);

				if (r >= 0)
					ctx.remotes[r].backoff =
						BACKOFF_INITIAL;
			}

			/* Failed or stalled sessions */
			bool idle = !s->cfg.is_initiator &&
				    s->state == SESS_INIT &&
				    now - s->created_at >= PREAUTH_TIMEOUT;
			/* a server that never answered: try its next remote */
			int rr = slot_of_remote(&ctx, i);
			bool silent = rr >= 0 && ctx.remotes[rr].server &&
				      s->state == SESS_RESET_SENT &&
				      now - s->created_at >= SERVER_POLL_TIMEOUT;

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

			for (int i = 0; i < ctx.cap; i++) {
				struct session *s = ctx.slots[i];

				if (s && session_has_keys(s)) {
					ctx.stats_sess = s;
					ldco_get_peer_stats(ctx.dco,
							   s->cfg.dco_peer_id);
					any = true;
				}
			}
			ctx.stats_sess = NULL;
			if (any)
				platform->stats(ctx.stats_rx_bytes,
						ctx.stats_tx_bytes,
						ctx.stats_rx_pkts,
						ctx.stats_tx_pkts);
			report_peer_status(&ctx, now);
		}

		/* Reap TCP sessions whose connection died (socket_closed
		 * reported it this tick).
		 */
		reap_dead_conns(&ctx);

		/* Reconnect scheduler */
		for (int i = 0; i < MAX_REMOTES; i++) {
			struct remote_slot *rs = &ctx.remotes[i];

			if (rs->used && rs->slot < 0 && rs->retry_at != 0 &&
			    now >= rs->retry_at &&
			    remote_connect(&ctx, i) < 0)
				remote_retry(rs);
		}
	}

	logmsg("uvpn: shutting down\n");
	for (int i = 0; i < ctx.cap; i++)
		if (ctx.slots[i])
			session_destroy(&ctx, i, false);

	if (g_crresp_pipe[0] >= 0)
		close(g_crresp_pipe[0]);
	if (g_crresp_pipe[1] >= 0)
		close(g_crresp_pipe[1]);
	/* a late uvpn_submit_cr_response must not write the user's answer
	 * into whatever fd reuses the number */
	g_crresp_pipe[0] = g_crresp_pipe[1] = -1;

	for (int i = 0; i < MAX_REMOTES; i++) {
		ldco_socket_close(ctx.dco, ctx.remotes[i].udp_sock);
		/* ctx is static: a later run must not close it again */
		ctx.remotes[i].udp_sock = NULL;
		remote_free_creds(&ctx.remotes[i]);
	}
err_udp:
	ldco_socket_close(ctx.dco, ctx.udp_sock);
	ldco_socket_close(ctx.dco, ctx.tcp_listen);
	ctx.tcp_listen = NULL;
err_dco:
	ldco_free(ctx.dco);
	links_wipe(&ctx);
	/* the config buffers, startup's and applied reloads' */
	release_kept(&ctx);
	config_release(&a);
	slots_free(&ctx);
	return 0;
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

enum pem_kind { PEM_CERT, PEM_KEY };

/* never prompt for an encrypted key's passphrase */
static int no_passphrase(char *buf, int size, int rw, void *u)
{
	(void)buf, (void)size, (void)rw, (void)u;
	return 0;
}

/* Does @pem, else the file @file, hold a @kind?  Logs if not. */
static bool pem_ok(const char *label, const char *what, const char *file,
		   const char *pem, enum pem_kind kind)
{
	BIO *b;
	bool ok = false;

	if (!file && !pem)
		return true;
	b = pem ? BIO_new_mem_buf(pem, -1) : BIO_new_file(file, "r");
	if (b && kind == PEM_KEY) {
		EVP_PKEY *k = PEM_read_bio_PrivateKey(b, NULL, no_passphrase,
						      NULL);

		ok = k != NULL;
		EVP_PKEY_free(k);
	} else if (b) {
		X509 *x = PEM_read_bio_X509(b, NULL, NULL, NULL);

		ok = x != NULL;
		X509_free(x);
	}
	BIO_free(b);
	ERR_clear_error();
	if (!ok)
		logmsg("uvpn: %s: unreadable %s%s%s\n", label, what,
		       pem ? "" : " ", pem ? "" : file);
	return ok;
}

/*
 * Can every link of @p, and the inbound side of @a, load the PEM files it
 * would?  Fingerprints replace a link's ca; a raw key, the inbound cert.
 */
static bool pems_ok(const struct args *a, const struct reload_plan *p)
{
	bool ok = true;

	if (a->peer_count && !a->privkey_b64)
		ok = pem_ok("inbound", "cert", a->cert_file, a->cert_inline,
			    PEM_CERT) &&
		     pem_ok("inbound", "key", a->key_file, a->key_inline,
			    PEM_KEY);
	for (int i = 0; ok && i < p->n; i++) {
		const struct remote_slot *rs = &p->link[i];

		ok = pem_ok(rs->label, "cert", rs->cert_file, rs->cert_inline,
			    PEM_CERT) &&
		     pem_ok(rs->label, "key", rs->key_file, rs->key_inline,
			    PEM_KEY) &&
		     (rs->fp_count ||
		      pem_ok(rs->label, "ca", rs->ca_file, rs->ca_inline,
			     PEM_CERT));
	}
	return ok;
}

/*
 * Embedding API: check the config file @path as a start would, without
 * starting anything: parse it, validate its raw keys, load its tls-crypt
 * keys and auth-user-pass, set up every link and read every cert, key and
 * ca it would present or verify with.  The messages the check logs (errors
 * and warnings, one per line, no timestamps) go to @out (@outlen bytes,
 * NUL-terminated, truncated when full), never to the log.  Nothing of the
 * config is kept.  Callable from any thread, also while uvpn runs.  Returns
 * 0 if the config is valid, else -1.
 */
int uvpn_check_config(const char *path, char *out, size_t outlen)
{
	char *argv[] = { "uvpn", "--config", (char *)path, NULL };
	struct args *a = calloc(1, sizeof(*a));
	struct link_globals *g = calloc(1, sizeof(*g));
	struct reload_plan *p = calloc(1, sizeof(*p));
	char discard[256];
	int ret = -1;

	if (out && outlen)
		log_capture(out, outlen);
	else
		log_capture(discard, sizeof(discard));
	if (!path)
		logmsg("uvpn: no config file\n");
	else if (!a || !g || !p)
		logmsg("uvpn: out of memory\n");
	else if (parse_args(3, argv, a) == 0 && keys_valid(a) &&
		 link_globals_load(g, a) == 0 && plan_links(g, p) == 0 &&
		 pems_ok(a, p))
		ret = 0;
	log_capture(NULL, 0);
	if (p) {
		plan_wipe(p);
		free(p);
	}
	if (g) {
		OPENSSL_cleanse(g, sizeof(*g));
		free(g);
	}
	if (a) {
		config_release(a);
		free(a);
	}
	return ret;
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
