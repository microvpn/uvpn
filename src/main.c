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

#include "compat.h"
#ifndef _WIN32
#include <fcntl.h>
#include <net/if.h>
#include <poll.h>
#include <sys/ioctl.h>
#endif
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/ssl.h> /* OPENSSL_cleanse */

#include "libdco.h"
#include "config.h"
#include "clock.h"
#include "log.h"
#include "netconf.h"
#include "netset.h"
#include "platform.h"
#include "plugin.h"
#include "proto.h"
#include "rawkey.h"
#include "resolve.h"
#include "session.h"
#include "tls_wrap.h"
#include "win.h" /* empty except on Windows */
#include "helper.h" /* likewise */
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

/* The longest answer written to the self-pipe, its NUL included */
#define CRRESP_MAX 512

/* The answer being put together from what is read from the self-pipe:
 * a read may end inside one, or hold several
 */
struct crresp {
	char text[CRRESP_MAX];
	size_t len;
};

#ifdef _WIN32
static volatile LONG g_done; /* the run has cleaned up */

/* Ctrl+C, Ctrl+Break, console close, logoff and shutdown all stop uvpn.
 * Unlike a CRT signal() handler, this one stays: a second Ctrl+C during
 * a slow shutdown does not kill the process before its cleanup.  Windows
 * ends the process when the handler returns from a close, logoff or
 * shutdown, so it waits for the cleanup then, for as long as Windows
 * allows (5 seconds).
 */
static BOOL WINAPI on_console(DWORD type)
{
	g_stop = 1;
	if (type == CTRL_CLOSE_EVENT || type == CTRL_LOGOFF_EVENT ||
	    type == CTRL_SHUTDOWN_EVENT)
		for (int i = 0; i < 45 && !g_done; i++)
			Sleep(100);
	return TRUE;
}
#else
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
#endif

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
/* Application context: session table + reconnect bookkeeping           */
/* ------------------------------------------------------------------ */

/* A <peer>'s tls-crypt key, in both directional views */
struct peer_key {
	struct tls_wrap_key initiator_key, responder_key;
	int first; /* the first <peer> with the same key, maybe this one */
};

static bool wrap_key_eq(const struct tls_wrap_key *x,
			const struct tls_wrap_key *y);

/* The filter of a 'wire-filter' line, created once per distinct line */
struct wire_state {
	const struct uvpn_wire_filter *f;
	const struct wire_conf *conf;
	void *user;
};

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
	char label[80]; /* stable name, for logs and status: the block's
			 * name, else the first alternative */
	bool named; /* the label is the block's name */
	char addr[80]; /* the alternative in use, "host:port" */
	/* the address last dialed: a reset from it most likely comes under
	 * this <peer>'s key */
	struct sockaddr_storage dial_addr;
	socklen_t dial_addrlen;
	int slot; /* index into slots[], -1 when down */
	int backoff; /* current reconnect backoff, seconds */
	time_t retry_at; /* 0 = no retry scheduled */
	unsigned resolving; /* its host's lookup under way (resolve.h), or 0 */

	/* Pull mode: every pulled remote gets a dedicated UDP socket.
	 * Stock servers assign peer-ids independently (the first client is
	 * always 0) and stamp them on the data packets they send us, so the
	 * kernel needs the receiving socket to tell same-rx_id server peers
	 * apart on the shared MP device.  Opened on the first UDP connect.
	 */
	ldco_socket_t *udp_sock; /* NULL when not in pull mode */
	bool new_port; /* reopen udp_sock before the next connect */
	/* the wire filter of its sockets: a <pull>'s own line (NULL: the
	 * global one), and its state (NULL: none) */
	const struct wire_conf *wire_conf;
	const struct wire_state *wire;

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

/* A token bucket: credit in thousandths of a token, as of @at (ms) */
struct bucket {
	int64_t credit, at, warn_at;
};

/* Take @cost tokens from @b, which refills at @rate a second up to @burst,
 * as of @now (ms).  Returns whether it held them. */
static bool bucket_take(struct bucket *b, int64_t now, int rate, int burst,
			int cost)
{
	const int64_t max = (int64_t)burst * 1000;
	int64_t c;

	if (now < b->at)
		b->at = now; /* the clock went back */
	c = b->credit + (now - b->at) * rate;
	b->at = now;
	b->credit = c < max ? c : max;
	if (b->credit < (int64_t)cost * 1000)
		return false;
	b->credit -= (int64_t)cost * 1000;
	return true;
}

/* Is a refusal by @b due to be logged at @now?  At most once a minute. */
static bool bucket_warn(struct bucket *b, int64_t now)
{
	if (b->warn_at && now - b->warn_at < 60000)
		return false;
	b->warn_at = now;
	return true;
}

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
	bool wrap_unbound; /* accepted TCP: its first packet picks the key */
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
	const struct session **net_up; /* [cap] net_build()'s scratch */
	uint64_t sid_k0, sid_k1; /* session-id hash key */
	int cr_count; /* sessions awaiting a crtext response */

	struct remote_slot remotes[MAX_REMOTES];
	int remote_count;
	/* a peer's state changed: report it at the end of this pass */
	bool peers_changed;
	bool quitting; /* shutting down: no more peer states */

	uint32_t next_peer_id;

	/* shared immutable config */
	const struct args *args;
	int proto; /* enum uvpn_proto: this instance's listener transport */
	ldco_socket_t *udp_sock; /* shared UDP socket (UDP listener mode);
				  * NULL in TCP mode */
	ldco_socket_t *tcp_listen; /* TCP listener (TCP mode); NULL in UDP */
	int udp_family; /* AF_INET or AF_INET6 (dual-stack); also resolve family */
	ldco_context_t *dco;
	/* each <peer>'s tls-crypt key (indexed as args->peers), which
	 * secures its inbound handshakes */
	struct peer_key peer_keys[MAX_PEERS];
	/* the budget of extra unwraps for resets */
	struct bucket key_tries;
	/* the budget of inbound handshakes started */
	struct bucket responder_starts;
	/* the tun's own address of each family, "" if none (tun_addrs) */
	char tun_addr4[INET_ADDRSTRLEN], tun_addr6[INET6_ADDRSTRLEN];
	/* the config buffers of applied reloads, which live state points
	 * into: released on exit */
	struct config_files kept[4];
	int kept_count;
	struct config_files *kept_more; /* beyond kept[], one per reload */
	int kept_more_count;

	struct session *stats_sess; /* the session being polled */

	struct crresp crresp; /* from the crtext self-pipe */

	/* the wire filters configured; that of the listener and of every
	 * link but a <pull> with its own (NULL: none) */
	struct wire_state wire[1 + MAX_REMOTES];
	int wire_count;
	const struct wire_state *wire_global;

	/* The network settings in effect, if net_known (not before the
	 * first commit nor after a failed one)
	 */
	struct uvpn_netset net;
	bool net_known;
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

	const struct session **up = realloc(ctx->net_up, cap * sizeof(*up));

	if (!up)
		return -1;
	ctx->net_up = up;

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
	free(ctx->net_up);
	ctx->net_up = NULL;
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
	const struct session *s = ctx->slots[slot];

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
		/* straight into buf: stdio would keep a copy of its own */
		setvbuf(f, NULL, _IONBF, 0);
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
	/* each <peer>'s key, indexed as a->peers: its own, else the global */
	struct peer_key peer_keys[MAX_PEERS];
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

/* Load a tls-crypt key, the inline PEM @inl or else @file (a file or
 * base64; base64 only in a profile from the helper, @a->keys_only), in
 * both directional views.  Returns 0 or -1. */
static int tc_load(const struct args *a, const char *file, const char *inl,
		   struct tls_wrap_key *ini, struct tls_wrap_key *resp)
{
	if (inl)
		return tls_wrap_key_load_both_mem(inl, ini, resp);
	return a->keys_only ? tls_wrap_key_load_both_b64(file, ini, resp) :
			      tls_wrap_key_load_both_auto(file, ini, resp);
}

/* Load @g from config @a.  Returns 0, or -1 on an unreadable key or
 * credential (logged). */
static int link_globals_load(struct link_globals *g, const struct args *a)
{
	memset(g, 0, sizeof(*g));
	g->a = a;
	g->have_tc = a->tls_crypt_file || a->tls_crypt_inline;
	if (g->have_tc &&
	    tc_load(a, a->tls_crypt_file, a->tls_crypt_inline,
		    &g->initiator_key, &g->responder_key) < 0) {
		logmsg("uvpn: failed to load tls-crypt key\n");
		return -1;
	}
	for (int i = 0; i < a->peer_count; i++) {
		const struct peer_id *pe = &a->peers[i];
		struct peer_key *pk = &g->peer_keys[i];

		if (pe->tls_crypt_file || pe->tls_crypt_inline) {
			if (tc_load(a, pe->tls_crypt_file, pe->tls_crypt_inline,
				    &pk->initiator_key,
				    &pk->responder_key) < 0) {
				logmsg("uvpn: <peer> %s: failed to load tls-crypt key\n",
				       pe->name);
				return -1;
			}
		} else if (g->have_tc) {
			pk->initiator_key = g->initiator_key;
			pk->responder_key = g->responder_key;
		} else {
			logmsg("uvpn: <peer> %s: tls-crypt required (no global default)\n",
			       pe->name);
			return -1;
		}
		pk->first = i;
		for (int j = 0; j < i && pk->first == i; j++)
			if (wrap_key_eq(&g->peer_keys[j].responder_key,
					&pk->responder_key))
				pk->first = j;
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
		.tls_crypt = pe->tls_crypt_file,
		.tls_crypt_inline = pe->tls_crypt_inline,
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

/* The address @rs dials, when its label is another address; else NULL */
static const char *remote_via(const struct remote_slot *rs)
{
	return !rs->named && strcmp(rs->addr, rs->label) ? rs->addr : NULL;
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
	rs->alt_count = 0;
	for (int i = 0; i < cc->remote_count; i++) {
		struct remote_addr *ra = &rs->alts[rs->alt_count];

		resolve_alt(ra, &cc->remotes[i], cc->proto, a);
#ifdef _WIN32 /* ovpn-dco-win carries UDP only; udco has TCP too */
		if (ra->proto == UVPN_PROTO_TCP && !ldco_is_userspace(NULL)) {
			logmsg("uvpn: %s %d: TCP is not supported on Windows, skipping\n",
			       ra->host, ra->port);
			continue;
		}
#endif
		rs->order[rs->alt_count] = rs->alt_count;
		rs->alt_count++;
	}
	if (rs->alt_count == 0) {
		logmsg("uvpn: %s: none of its remotes can be used here\n",
		       cc->name ? cc->name : "server");
		return -1;
	}
	rs->remote_random = cc->remote_random;
	if (cc->remote_random)
		shuffle(rs->order, rs->alt_count);
	remote_select(rs, 0);
	rs->named = cc->name != NULL;
	if (rs->named)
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
	rs->wire_conf = kind == LINK_PULL ? &cc->wire : NULL;
	rs->wire = NULL;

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

	/* the block's (or <peer>'s) own key, else for a server the global
	 * tls-crypt-v2 key, else the global tls-crypt one */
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
		if (tc_load(g->a, cc->tls_crypt, cc->tls_crypt_inline,
			    &rs->initiator_key, &rs->responder_key) < 0) {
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
static bool on_tls_start(struct session *sess, void *arg);
static int on_net_changed(struct session *sess, void *arg);
static bool on_shared_socket(const struct app_ctx *ctx, int slot);

/*
 * Fill the identity, trust and addressing of a session for remote @remote
 * (-1: an inbound responder).  An initiated remote carries its own resolved
 * credentials and tls-crypt keys (block overrides merged over the globals
 * at startup); a responder uses the global defaults, and the tls-crypt key
 * of the <peer> its first packet opens under.  A mesh peer is trusted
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
	 * a simultaneous-open role flip reselects it.  A responder's are
	 * those of the <peer> key its first packet opens under. */
	if (cr) {
		cfg->wrap_key_initiator = cr->initiator_key;
		cfg->wrap_key_responder = cr->responder_key;
	}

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
			  int remote, ldco_socket_t *tcp,
			  const struct peer_key *pk)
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
		.peer_via = remote >= 0 ? remote_via(&ctx->remotes[remote]) :
					  NULL,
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
		.tls_start = on_tls_start,
		.net_changed = on_net_changed,
		.hook_arg = ctx,
	};
	session_cfg_trust(ctx, remote, &cfg);
	if (pk) {
		cfg.wrap_key_initiator = pk->initiator_key;
		cfg.wrap_key_responder = pk->responder_key;
	}
	memcpy(&cfg.peer_addr, peer, plen);

	if (session_init(sess, &cfg) < 0 || session_start(sess) < 0) {
		session_free(sess);
		free(sess);
		ldco_socket_close(ctx->dco, tcp);
		return -1;
	}

	ctx->slots[slot] = sess;
	ctx->peers_changed = true;
	ctx->meta[slot].tcp = tcp; /* NULL for UDP */
	ctx->meta[slot].tcp_dead = false;
	ctx->meta[slot].was_active = false;
	ctx->meta[slot].sid_indexed = false;
	ctx->meta[slot].cr_seen = false;
	ctx->meta[slot].wrap_unbound = remote < 0 && !pk;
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
static void report_peer_status(struct app_ctx *ctx, time_t now);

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
	/* the change away from up comes before its settings go */
	if (!ctx->quitting)
		report_peer_status(ctx, now_secs());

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

/* The backoff before the next attempt of @rs, doubled for the one after */
static int backoff_take(struct remote_slot *rs)
{
	int delay = rs->backoff;

	rs->backoff = rs->backoff * 2 > BACKOFF_MAX ? BACKOFF_MAX :
						      rs->backoff * 2;
	return delay;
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

	if (next == 0)
		delay = backoff_take(rs);
	if (next != rs->cur)
		plogmsg(rs->label, "trying the next remote\n");
	remote_select(rs, next);
	rs->retry_at = now_secs() + delay;
	plogmsg(rs->label, "will connect in %ds\n", delay);
}

/*
 * The session in @slot ends: reconnect its remote (if any) to the next
 * alternative, or as its server asked. A halted link, or one a reconnect
 * cannot help, stays down until a reload changes it or uvpn restarts.
 */
static void schedule_reconnect(struct app_ctx *ctx, int slot)
{
	const struct session *s = ctx->slots[slot];
	enum pushed_end end = s ? s->pushed_end : PUSHED_END_NONE;
	int r = slot_of_remote(ctx, slot);
	struct remote_slot *rs;
	int delay;

	if (r < 0)
		return; /* responder session: the peer will re-initiate */

	rs = &ctx->remotes[r];
	rs->slot = -1;
	/* after a restart, from a new port, as a stock server refuses a
	 * session from the old one while the killed one lingers, for
	 * seconds; still, if the old one would not close last time. Left
	 * set on a halted link, which only a reload brings back, as a new
	 * link */
	rs->new_port = rs->new_port || end == PUSHED_END_RESTART ||
		       end == PUSHED_END_RESTART_NEXT;
	if (end == PUSHED_END_HALT || (s && s->no_reconnect)) {
		rs->retry_at = 0;
		return;
	}
	switch (end) {
	case PUSHED_END_RESTART:
		/* back off: a server may restart every session before
		 * it is up */
		delay = backoff_take(rs);
		rs->retry_at = now_secs() + delay;
		plogmsg(rs->label, "will connect in %ds\n", delay);
		break;
	default:
		remote_retry(rs);
		break;
	}
}

/* Put @w (NULL: none) on @sock, which has carried nothing yet: 0, or -1
 * (logged, under @who) */
static int wire_attach(struct app_ctx *ctx, ldco_socket_t *sock,
		       const struct wire_state *w, const char *who)
{
	int ret;

	if (!w)
		return 0;
	ret = ldco_socket_set_wire(ctx->dco, sock, w->f->ops, w->user);
	if (ret < 0)
		plogmsg(who, "wire-filter %s: %s\n", w->f->name, strerror(-ret));
	return ret < 0 ? -1 : 0;
}

/* Connect remote @r to @addr, what its host resolved to: 0, or -1 */
static int remote_connect_to(struct app_ctx *ctx, int r,
			     struct sockaddr_storage *addr, socklen_t addrlen)
{
	struct remote_slot *rs = &ctx->remotes[r];
	bool tcp = remote_cur(rs)->proto == UVPN_PROTO_TCP;

	rs->dial_addr = *addr;
	rs->dial_addrlen = addrlen;

	if (rs->new_port && rs->udp_sock) {
		int ret = ldco_socket_close(ctx->dco, rs->udp_sock);

		/* still open (-EBUSY: libdco still records a peer on it):
		 * keep it, and try again on the next connect */
		if (ret < 0 && ret != -EBADF)
			plogmsg(rs->label,
				"closing the old socket: %s; staying on it\n",
				strerror(-ret));
		else
			rs->udp_sock = NULL;
	}
	rs->new_port = rs->new_port && rs->udp_sock;

	/* a pulled server's own UDP socket (see struct remote_slot) */
	if (!tcp && rs->server && !rs->udp_sock) {
		int fam;

		rs->udp_sock = create_udp_socket(ctx->dco, 0, &fam);
		if (!rs->udp_sock)
			return -1;
		if (wire_attach(ctx, rs->udp_sock, rs->wire, rs->label) < 0) {
			ldco_socket_close(ctx->dco, rs->udp_sock);
			rs->udp_sock = NULL;
			return -1;
		}
	}

	/* TCP gets its own connecting socket per remote (a stream socket can
	 * neither be the shared listener nor be reused across peers); UDP
	 * sessions ride the shared (or pull per-remote) datagram socket.
	 */
	ldco_socket_t *conn = NULL;

	if (tcp) {
		conn = ldco_tcp_connect(ctx->dco, (struct sockaddr *)addr,
					addrlen);
		if (!conn) {
			plogmsg(rs->label, "tcp connect: %s\n", strerror(errno));
			return -1;
		}
		if (wire_attach(ctx, conn, rs->wire, rs->label) < 0) {
			ldco_socket_close(ctx->dco, conn);
			return -1;
		}
	}

	int slot = session_create(ctx, true, (struct sockaddr *)addr, addrlen,
				  r, conn, NULL);
	if (slot < 0)
		return -1; /* session_create closed conn on failure */

	rs->slot = slot;
	rs->retry_at = 0;
	ctx->peers_changed = true;
	return 0;
}

/*
 * Connect (or reconnect) remote @r: 0 when it connects, or its host is
 * being looked up (remotes_resolved() goes on from there); -1 on failure.
 * A name is looked up on a thread: the loop, and with the userspace data
 * plane every tunnel's traffic, must not wait for DNS, whose query may go
 * through one of those tunnels.
 */
static int remote_connect(struct app_ctx *ctx, int r)
{
	struct remote_slot *rs = &ctx->remotes[r];
	const struct remote_addr *ra = remote_cur(rs);
	struct sockaddr_storage addr;
	socklen_t addrlen;
	int type = ra->proto == UVPN_PROTO_TCP ? SOCK_STREAM : SOCK_DGRAM;

	plogmsg(rs->label, "connecting to %s\n", rs->addr);
	rs->retry_at = 0;
	if (resolve_now(ra->host, ra->port, ctx->udp_family, type, true, &addr,
			&addrlen) == 0)
		return remote_connect_to(ctx, r, &addr, addrlen);

	rs->resolving = resolve_start(ra->host, ra->port, ctx->udp_family, type);
	ctx->peers_changed = true; /* connecting, while it is looked up */
	if (!rs->resolving) {
		plogmsg(rs->label, "cannot resolve: no thread to look it up\n");
		return -1;
	}
	return 0;
}

/* Go on with each remote whose host's lookup finished */
static void remotes_resolved(struct app_ctx *ctx)
{
	struct resolve_result res;

	while (resolve_take(&res)) {
		int r = 0;

		while (r < MAX_REMOTES && !(ctx->remotes[r].used &&
					    ctx->remotes[r].resolving == res.id))
			r++;
		if (r == MAX_REMOTES)
			continue; /* removed by a reload */
		ctx->remotes[r].resolving = 0;
		ctx->peers_changed = true;
		if (res.err) {
			plogmsg(ctx->remotes[r].label, "cannot resolve %s: %s\n",
				ctx->remotes[r].addr, gai_strerror(res.err));
			remote_retry(&ctx->remotes[r]);
		} else if (remote_connect_to(ctx, r, &res.addr,
					     res.addrlen) < 0) {
			remote_retry(&ctx->remotes[r]);
		}
	}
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

static bool wire_conf_eq(const struct wire_conf *x, const struct wire_conf *y)
{
	if (!str_eq_null(x->name, y->name) || x->argc != y->argc)
		return false;
	for (int i = 0; i < x->argc; i++)
		if (strcmp(x->argv[i], y->argv[i]))
			return false;
	return true;
}

/* Is @c a filter, not none? */
static bool wire_wanted(const struct wire_conf *c)
{
	return c->name && strcmp(c->name, "none");
}

/* The state of line @c, or NULL */
static const struct wire_state *wire_lookup(const struct app_ctx *ctx,
					    const struct wire_conf *c)
{
	for (int i = 0; i < ctx->wire_count; i++)
		if (wire_conf_eq(ctx->wire[i].conf, c))
			return &ctx->wire[i];
	return NULL;
}

/*
 * Give each of the @n @links the state of its filter.  -1 if one has a
 * line no state was created for: a new filter, which needs a restart.
 */
static int links_wire(const struct app_ctx *ctx, struct remote_slot *links,
		      int n)
{
	for (int i = 0; i < n; i++) {
		const struct wire_conf *c = links[i].wire_conf;

		/* a reload's line dies with it */
		links[i].wire_conf = NULL;
		links[i].wire = ctx->wire_global;
		if (!c || !c->name)
			continue;
		links[i].wire = wire_wanted(c) ? wire_lookup(ctx, c) : NULL;
		if (wire_wanted(c) && !links[i].wire)
			return -1;
	}
	return 0;
}

/* Create the filter state of line @c, unless it has one: 0, or -1 */
static int wire_create(struct app_ctx *ctx, const struct wire_conf *c)
{
	const struct uvpn_wire_filter *f;
	struct wire_state *w;

	if (!wire_wanted(c) || wire_lookup(ctx, c))
		return 0;
	f = wire_filter_find(c->name);
	if (!f) {
		logmsg("uvpn: wire-filter %s: no such filter\n", c->name);
		return -1;
	}
	w = &ctx->wire[ctx->wire_count];
	w->user = f->create(c->argc, c->argv);
	if (!w->user) {
		logmsg("uvpn: wire-filter %s: refused its arguments\n",
		       c->name);
		return -1;
	}
	w->f = f;
	w->conf = c;
	ctx->wire_count++;
	return 0;
}

/* Load the plugins and create the state of every 'wire-filter' line of
 * @a: 0, or -1 (logged) */
static int wire_setup(struct app_ctx *ctx, const struct args *a)
{
	for (int i = 0; i < a->wire_plugin_count; i++)
		if (plugin_load(a->wire_plugins[i]) < 0)
			return -1;
	if (wire_create(ctx, &a->wire) < 0)
		return -1;
	for (int i = 0; i < a->pull_count; i++)
		if (wire_create(ctx, &a->pulls[i].wire) < 0)
			return -1;
	ctx->wire_global = wire_wanted(&a->wire) ? wire_lookup(ctx, &a->wire) :
						   NULL;
	return links_wire(ctx, ctx->remotes, ctx->remote_count);
}

/* Would a start refuse @a's plugins or filter names?  Plugins are checked,
 * not loaded: with one, the names are known only once it is.  Logs. */
static bool wire_ok(const struct args *a)
{
	bool ok = true;

	for (int i = 0; i < a->wire_plugin_count; i++)
		if (plugin_check(a->wire_plugins[i]) < 0)
			return false;
	if (a->wire_plugin_count)
		return true;
	for (int i = -1; i < a->pull_count; i++) {
		const struct wire_conf *c = i < 0 ? &a->wire : &a->pulls[i].wire;

		if (wire_wanted(c) && !wire_filter_find(c->name)) {
			logmsg("uvpn: wire-filter %s: no such filter\n",
			       c->name);
			ok = false;
		}
	}
	return ok;
}

/* Does @a put a filter anywhere? */
static bool wire_in_use(const struct args *a)
{
	for (int i = 0; i < a->pull_count; i++)
		if (wire_wanted(&a->pulls[i].wire))
			return true;
	return wire_wanted(&a->wire);
}

/* The most bytes a filter adds to a packet: every link loses them */
static size_t wire_overhead(const struct app_ctx *ctx)
{
	size_t max = 0;

	for (int i = 0; i < ctx->wire_count; i++)
		if (ctx->wire[i].f->ops->max_overhead > max)
			max = ctx->wire[i].f->ops->max_overhead;
	return max;
}

#define WIRE_TUN_MTU 1416 /* a udco tun's, as libdco creates it */
#define WIRE_MIN_MTU 1280 /* what IPv6 needs */

/* Can the tun uvpn owns lose the filters' overhead from @mtu and still
 * carry IPv6?  Logs if not. */
static bool wire_mtu_ok(const struct app_ctx *ctx, int mtu)
{
	size_t over = wire_overhead(ctx);

	if (!over || platform_is_managed_tun() ||
	    mtu - (int)over >= WIRE_MIN_MTU)
		return true;
	logmsg("uvpn: wire filters adding %zu bytes leave a tun MTU of %d, under the %d IPv6 needs\n",
	       over, mtu - (int)over, WIRE_MIN_MTU);
	return false;
}

/* Lower the MTU of the tun uvpn owns by what the filters add; an embedder
 * lowers that of its own.  -1 (logged) if that leaves too little. */
static int wire_tun_mtu(const struct app_ctx *ctx, const char *dev)
{
#ifndef _WIN32
	size_t over = wire_overhead(ctx);
	struct ifreq ifr;
	int s;

	if (!over || platform_is_managed_tun())
		return 0;
	memset(&ifr, 0, sizeof(ifr));
	strncpy(ifr.ifr_name, dev, IFNAMSIZ - 1);
	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s >= 0 && ioctl(s, SIOCGIFMTU, &ifr) == 0) {
		if (!wire_mtu_ok(ctx, ifr.ifr_mtu)) {
			close(s);
			return -1;
		}
		ifr.ifr_mtu -= (int)over;
		if (ioctl(s, SIOCSIFMTU, &ifr) == 0) {
			logmsg("uvpn: %s: MTU %d, for wire filters adding %zu bytes\n",
			       dev, ifr.ifr_mtu, over);
			close(s);
			return 0;
		}
	}
	logmsg("uvpn: %s: cannot lower the MTU by %zu bytes: %s\n", dev, over,
	       strerror(errno));
	if (s >= 0)
		close(s);
#else
	(void)ctx;
	(void)dev;
#endif
	return 0;
}

/* After the sockets are closed */
static void wire_free(struct app_ctx *ctx)
{
	for (int i = 0; i < ctx->wire_count; i++)
		if (ctx->wire[i].f->destroy)
			ctx->wire[i].f->destroy(ctx->wire[i].user);
	ctx->wire_count = 0;
	ctx->wire_global = NULL;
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
	    x->remote_cert_tls != y->remote_cert_tls || x->wire != y->wire ||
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

/* Are @x and @y the same tls-crypt (v1) key? */
static bool wrap_key_eq(const struct tls_wrap_key *x,
			const struct tls_wrap_key *y)
{
	return !CRYPTO_memcmp(x, y, offsetof(struct tls_wrap_key, wkc_len));
}

/*
 * Does mesh session @s run under the key config @a gives its peer, @keys
 * being the <peer>s' keys?  Once it has authenticated, its own <peer>'s;
 * before, any <peer>'s.
 */
static bool peer_key_current(const struct args *a,
			     const struct peer_key *keys,
			     const struct session *s)
{
	const char *name = s->matched_peer_name;

	for (int i = 0; i < a->peer_count; i++) {
		if (name[0] && strcmp(a->peers[i].name, name))
			continue;
		if (wrap_key_eq(&keys[i].responder_key,
				&s->cfg.wrap_key_responder))
			return true;
		if (name[0])
			return false;
	}
	return false;
}

/* Drop the live session in @slot because its authenticating credential was
 * revoked; an initiated remote is left free to reconnect (and fail until
 * re-trusted), an inbound responder simply will not re-establish. */
static void revoke_session(struct app_ctx *ctx, int slot, const char *why)
{
	plogmsg(ctx->slots[slot]->log_name, "reload: %s, dropping session\n",
		why);
	schedule_reconnect(ctx, slot); /* no-op for responder sessions */
	session_destroy(ctx, slot, false);
}

/* The <peer> other than @s's own that pins a VPN IP @s announces, or has
 * it in an iroute: both are that peer's alone, up or not.  NULL if none.
 * (No iroute holds a pin, so none holds what @s's own <peer> pins.) */
static const char *owned_elsewhere(const struct args *a,
				   const struct session *s)
{
	const char *other = NULL;

	for (int i = 0; i < a->peer_count; i++) {
		const struct peer_id *pe = &a->peers[i];
		uint8_t b[16];

		if (!(s->peer_vpn4_announced && pe->vpn_ip4 &&
		      inet_pton(AF_INET, pe->vpn_ip4, b) == 1 &&
		      !memcmp(b, &s->peer_vpn4, 4)) &&
		    !(s->peer_vpn6_announced && pe->vpn_ip6 &&
		      inet_pton(AF_INET6, pe->vpn_ip6, b) == 1 &&
		      !memcmp(b, &s->peer_vpn6, 16)))
			continue;
		if (!strcmp(pe->name, s->matched_peer_name))
			return NULL;
		other = pe->name;
	}
	for (int i = 0; !other && i < a->peer_count; i++) {
		const struct peer_id *pe = &a->peers[i];

		for (int r = 0; r < pe->iroute_count; r++)
			if ((s->peer_vpn4_announced &&
			     netconf_in_iroute(&pe->iroutes[r], AF_INET,
					       &s->peer_vpn4)) ||
			    (s->peer_vpn6_announced &&
			     netconf_in_iroute(&pe->iroutes[r], AF_INET6,
					       &s->peer_vpn6)))
				other = pe->name;
	}
	return other;
}

/*
 * Reconcile the trust set (the servers' peer-fingerprints and the <peer>s)
 * with the new config: a credential dropped from the config revokes any live
 * session that authenticated against it, then the new trust set is adopted so
 * future handshakes use it, and a session holding an address the new config
 * pins to another <peer>, or routes behind it, is dropped.  The trust strings
 * live in the reload's config buffer, kept until the run ends, like the
 * startup ones.
 */
static void reload_trust(struct app_ctx *ctx, const struct args *na)
{
	struct args *la = (struct args *)ctx->args;

	for (int i = 0; i < la->fp_count; i++) {
		if (fp_present(na->fps, na->fp_count, la->fps[i]))
			continue;
		for (int s = 0; s < ctx->cap; s++) {
			const struct session *ss = ctx->slots[s];

			/* a <peer> session answers to its <peer> (below) */
			if (ss && ss->matched_id_kind == SESSION_ID_CERT &&
			    !ss->matched_peer_name[0] &&
			    memcmp(ss->matched_id, la->fps[i], 32) == 0)
				revoke_session(ctx, s, "peer-fingerprint revoked");
		}
	}
	for (int i = 0; i < la->peer_count; i++) {
		if (peer_present(na->peers, na->peer_count, &la->peers[i]))
			continue;
		for (int s = 0; s < ctx->cap; s++) {
			const struct session *ss = ctx->slots[s];

			if (ss && ss->matched_peer_name[0] &&
			    !strcmp(ss->matched_peer_name, la->peers[i].name))
				revoke_session(ctx, s, "<peer> revoked");
		}
	}

	memcpy(la->fps, na->fps, sizeof(la->fps));
	la->fp_count = na->fp_count;
	memcpy(la->peers, na->peers, sizeof(la->peers));
	la->peer_count = na->peer_count;

	/* a pin or iroute the reload brought takes its address back */
	for (int s = 0; s < ctx->cap; s++)
		if (ctx->slots[s] && owned_elsewhere(la, ctx->slots[s]))
			revoke_session(ctx, s, "VPN IP now another <peer>'s");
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
 * The tun's own address of each family: the static ifconfig /
 * ifconfig-ipv6 one, else none.  A managed tun has one of each, which
 * pulled servers' traffic is source-NAT'd from: without a static one, a
 * fixed placeholder, never on a server's wire (192.0.0.8 is the RFC 7600
 * dummy address).
 */
#define UVPN_MT_PLACEHOLDER4 "192.0.0.8"
#define UVPN_MT_PLACEHOLDER6 "fd00:6e:706e::1"

static void tun_addrs(const struct args *a, char *v4, size_t n4, char *v6,
		      size_t n6)
{
	bool mt = platform_is_managed_tun();

	snprintf(v4, n4, "%s", a->local_vpn4 ? a->local_vpn4 :
			       mt ? UVPN_MT_PLACEHOLDER4 : "");
	snprintf(v6, n6, "%s", a->local_vpn6 ? a->local_vpn6 :
			       mt ? UVPN_MT_PLACEHOLDER6 : "");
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
	OPENSSL_cleanse(ctx->peer_keys, sizeof(ctx->peer_keys));
}

/*
 * Is the one-line tls-crypt value @tc (of @where) one of the raw-key values
 * of @a?  All are 32 bytes in base64 and parse wherever pasted, so a mix-up
 * would go unnoticed: a public tls-crypt key, or a privkey given away with
 * the tls-crypt key.  Raw-key values have one spelling, so text compares.
 * @own_pub is our derived pubkey, or NULL.  Logs a match.
 */
static bool tc_mixed_up(const struct args *a, const char *tc,
			const char *own_pub, const char *where)
{
	char canon[RAWKEY_B64_LEN + 1];
	bool mixed = false;

	if (!tc)
		return false;
	/* raw-key values have one spelling; a tls-crypt one may have two */
	if (rawkey_canonical(tc, canon) == 0)
		tc = canon;
	if (a->privkey_b64 && !strcmp(tc, a->privkey_b64)) {
		logmsg("uvpn: %s: the tls-crypt key is our privkey\n", where);
		mixed = true;
	} else if (own_pub && !strcmp(tc, own_pub)) {
		logmsg("uvpn: %s: the tls-crypt key is our pubkey\n", where);
		mixed = true;
	}
	for (int i = 0; !mixed && i < a->peer_count; i++) {
		const char *pub = a->peers[i].pubkey_b64;

		if (pub && !strcmp(tc, pub)) {
			logmsg("uvpn: %s: the tls-crypt key is the pubkey of <peer> '%s'\n",
			       where, a->peers[i].name);
			mixed = true;
		}
	}
	OPENSSL_cleanse(canon, sizeof(canon));
	return mixed;
}

/* Is every raw key of @a valid, and kept apart from the tls-crypt keys?
 * Logs the first that is not. */
static bool keys_valid(const struct args *a)
{
	char own_pub[RAWKEY_B64_LEN + 1], where[96];
	const char *pub = NULL; /* own_pub, once derived */

	if (a->privkey_b64) {
		EVP_PKEY *k = rawkey_privkey_load(a->privkey_b64);
		uint8_t want[RAWKEY_LEN], got[RAWKEY_LEN];
		bool ok;

		if (!k)
			return false;
		ok = rawkey_pub_hash(k, got) == 0;
		EVP_PKEY_free(k);
		if (!ok)
			return false;
		rawkey_encode(got, own_pub);
		pub = own_pub;
		/* a stated pubkey catches a privkey pasted from another node */
		ok = !a->pubkey_b64 ||
		     (rawkey_decode(a->pubkey_b64, want, "pubkey") == 0 &&
		      !memcmp(want, got, RAWKEY_LEN));
		if (!ok) {
			logmsg("uvpn: pubkey does not match privkey\n");
			return false;
		}
	}
	for (int i = 0; i < a->peer_count; i++) {
		const struct peer_id *pe = &a->peers[i];
		uint8_t pin[RAWKEY_LEN];

		snprintf(where, sizeof(where), "<peer> '%s'", pe->name);
		if (!pe->has_fp) {
			if (rawkey_decode(pe->pubkey_b64, pin, where) < 0)
				return false;
			/* our privkey handed out as our pubkey */
			if (a->privkey_b64 &&
			    !strcmp(pe->pubkey_b64, a->privkey_b64)) {
				logmsg("uvpn: %s: the pubkey is our privkey\n",
				       where);
				return false;
			}
		}
		if (tc_mixed_up(a, pe->tls_crypt_file, pub, where))
			return false;
	}
	if (tc_mixed_up(a, a->tls_crypt_file, pub, "tls-crypt"))
		return false;
	for (int i = 0; i < a->pull_count; i++) {
		const struct conn_creds *cc = &a->pulls[i];

		snprintf(where, sizeof(where), "<pull> '%s'",
			 cc->name ? cc->name : cc->remotes[0].host);
		if (tc_mixed_up(a, cc->tls_crypt, pub, where))
			return false;
	}
	return true;
}

/* A node-wide option a reload cannot apply (the listener, the tun and the
 * mesh identity are set up once): its name, or NULL */
static const char *reload_restart_option(const struct args *o,
					 const struct args *n)
{
	if (!str_eq_null(o->dev_conf, n->dev_conf))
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
	/* our pubkey follows from it */
	if (!str_eq_null(o->privkey_b64, n->privkey_b64))
		return "privkey";
	/* the backend, and the filters of sockets in use; a <pull> may
	 * take a line already in use, checked with the links */
	if (o->wire_plugin_count != n->wire_plugin_count)
		return "wire-plugin";
	for (int i = 0; i < o->wire_plugin_count; i++)
		if (strcmp(o->wire_plugins[i], n->wire_plugins[i]))
			return "wire-plugin";
	if (!wire_conf_eq(&o->wire, &n->wire))
		return "wire-filter";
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
static int net_sync(struct app_ctx *ctx);

/*
 * The live mesh sessions take their <peer>'s networks as the reloaded
 * config has them, without a bounce: the new ones go into the data plane,
 * then the settings are committed, then the ones gone leave the data
 * plane, so that nothing routed into the tunnel is without a peer.
 */
static void reload_iroutes(struct app_ctx *ctx)
{
	const int cap = ctx->cap;
	struct peer_iroute (*gone)[MAX_IROUTES] = calloc(cap, sizeof(*gone));
	int *ngone = calloc(cap, sizeof(*ngone));
	bool changed = false;

	if (!gone || !ngone) {
		logmsg("uvpn: reload: out of memory for the iroute changes\n");
		goto out;
	}
	for (int s = 0; s < cap; s++) {
		struct session *ss = ctx->slots[s];
		const struct peer_id *pe = NULL;

		if (!ss || ss->cfg.pull || !ss->matched_peer_name[0])
			continue;
		for (int i = 0; i < ctx->args->peer_count; i++)
			if (!strcmp(ctx->args->peers[i].name,
				    ss->matched_peer_name))
				pe = &ctx->args->peers[i];
		if (pe && session_set_iroutes(ss, pe->iroutes, pe->iroute_count,
					      gone[s], &ngone[s])) {
			plogmsg(ss->log_name,
				"reload: %d iroute(s) now, %d gone\n",
				pe->iroute_count, ngone[s]);
			changed = true;
		}
	}
	if (changed) {
		net_sync(ctx);
		for (int s = 0; s < cap; s++)
			if (ctx->slots[s])
				session_drop_iroutes(ctx->slots[s], gone[s],
						     ngone[s]);
	}
out:
	free(gone);
	free(ngone);
}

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
	if (links_wire(ctx, plan.link, plan.n) < 0) {
		OPENSSL_cleanse(&ng, sizeof(ng));
		plan_wipe(&plan);
		config_release(&na);
		logmsg("uvpn: reload: a <pull> has a new wire-filter, which needs a restart: keeping current topology\n");
		return;
	}
	logmsg("uvpn: reload: reconciling topology\n");

	bool keep[MAX_REMOTES] = { false };

	plan_match(ctx, &plan, keep);

	/* Links no longer wanted: tear down without touching others, before
	 * any addition (which might dial the same address). */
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
	}

	for (int d = 0; d < plan.n; d++)
		if (plan.add[d])
			reload_add_remote(ctx, &plan.link[d], keep);
	plan_wipe(&plan);

	/* inbound sessions offer the global tls-groups: those on the old
	 * list go (a dialed link compared its own with its settings) */
	if (!str_eq_null(ctx->args->tls_groups, na.tls_groups))
		for (int s = 0; s < ctx->cap; s++)
			if (ctx->slots[s] && slot_inbound(ctx, s))
				revoke_session(ctx, s, "tls-groups changed");

	/* Reconcile the trust set (add/revoke peers), then the networks
	 * behind those that stay. */
	reload_trust(ctx, &na);
	reload_iroutes(ctx);
	memcpy(ctx->peer_keys, ng.peer_keys, sizeof(ctx->peer_keys));
	OPENSSL_cleanse(&ng, sizeof(ng));

	/* an inbound session runs under its <peer>'s key: if that changed,
	 * it goes (a dialed link compared its own with its settings) */
	for (int s = 0; s < ctx->cap; s++)
		if (ctx->slots[s] && !ctx->slots[s]->cfg.pull &&
		    !ctx->meta[s].wrap_unbound && slot_inbound(ctx, s) &&
		    !peer_key_current(ctx->args, ctx->peer_keys, ctx->slots[s]))
			revoke_session(ctx, s, "tls-crypt key changed");
	reload_adopt_options((struct args *)ctx->args, &na);
	ctx->peers_changed = true; /* peers added or gone */

	/* added remotes copied their credentials; the rest never will */
	config_wipe_inline_creds(&na);
	keep_config(ctx, &na);
	/* the system's routes and addresses are in place: what waits for a
	 * reload waits for this line */
	logmsg("uvpn: reload: applied\n");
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

/*
 * Add @c, read from the self-pipe, to the answer @q. Returns true when
 * that completes it: @q->text then holds the answer, which the caller
 * takes before setting @q->len back to 0.
 */
static bool crresp_byte(struct crresp *q, char c)
{
	/* longer than anything written there: dropped, up to its NUL */
	if (q->len == sizeof(q->text)) {
		if (!c)
			q->len = 0;
		return false;
	}
	q->text[q->len++] = c;
	if (c && q->len == sizeof(q->text)) {
		/* no room left for its NUL: too long, so wiped already */
		OPENSSL_cleanse(q->text, sizeof(q->text));
		return false;
	}
	return !c;
}

/* Deliver every answer completed by the @n bytes @in read from the
 * self-pipe, where each ends with a NUL
 */
static void crresp_take(struct app_ctx *ctx, const char *in, size_t n)
{
	struct crresp *q = &ctx->crresp;

	for (size_t i = 0; i < n; i++) {
		if (!crresp_byte(q, in[i]))
			continue;
		deliver_cr_response(ctx, q->text);
		OPENSSL_cleanse(q, sizeof(*q));
	}
}

/* Fired synchronously from each ldco_get_peer_stats() during a stats poll:
 * the polled session's tunnel-payload counters.
 */
static void on_peer_stats(uint32_t peer_id, const struct ldco_peer_stats *st,
			  void *user_data)
{
	struct app_ctx *ctx = user_data;
	(void)peer_id;

	if (ctx->stats_sess) {
		ctx->stats_sess->rx_bytes = st->vpn_rx_bytes;
		ctx->stats_sess->tx_bytes = st->vpn_tx_bytes;
		ctx->stats_sess->rx_pkts = st->vpn_rx_packets;
		ctx->stats_sess->tx_pkts = st->vpn_tx_packets;
	}
}

/* Fill @p from session @s (NULL when the remote has none) */
static void peer_from_session(struct uvpn_peer *p, const struct session *s,
			      time_t now)
{
	if (!s)
		return;
	p->name = s->peer_name;
	p->proto = s->cfg.tcp ? "tcp" : "udp";
	p->server = s->cfg.pull;
	p->redirect4 = s->redirect_gw4 && s->addr4_pushed;
	p->redirect6 = s->redirect_gw6 && s->addr6_pushed;
	p->transport = (const struct sockaddr *)&s->cfg.peer_addr;
	if (session_has_keys(s)) {
		p->state = UVPN_PEER_UP;
		p->uptime_secs = now > s->up_since ?
					 (unsigned int)(now - s->up_since) : 0;
		p->rx_bytes = s->rx_bytes;
		p->tx_bytes = s->tx_bytes;
		p->rx_pkts = s->rx_pkts;
		p->tx_pkts = s->tx_pkts;
		p->vpn4 = s->peer_vpn4_set ? s->peer_vpn4_str : NULL;
		p->vpn6 = s->peer_vpn6_set ? s->peer_vpn6_str : NULL;
		netconf_peer_pushed(p, s);
	} else {
		p->state = UVPN_PEER_CONNECTING;
	}
}

/* The session not tied to a remote that authenticated as <peer> @name */
static const struct session *inbound_of(const struct app_ctx *ctx,
					const char *name)
{
	for (int i = 0; i < ctx->cap; i++)
		if (ctx->slots[i] && slot_of_remote(ctx, i) < 0 &&
		    !strcmp(ctx->slots[i]->matched_peer_name, name))
			return ctx->slots[i];
	return NULL;
}

/* Report every configured remote, then every session not tied to one, then
 * every <peer> without remotes that has none: one entry per name.
 */
static void report_peer_status(struct app_ctx *ctx, time_t now)
{
	struct uvpn_peer *peers;
	char (*remote)[INET6_ADDRSTRLEN + 10];
	int n = 0, nr = 0;

	ctx->peers_changed = false;
	if (!platform->peer_status)
		return;
	/* sized by the live table: MAX_SESSIONS may be far larger */
	peers = calloc(MAX_REMOTES + ctx->nsessions + ctx->args->peer_count,
		       sizeof(*peers));
	remote = calloc(ctx->nsessions ? ctx->nsessions : 1, sizeof(*remote));
	if (!peers || !remote) {
		free(peers);
		free(remote);
		return;
	}

	for (int i = 0; i < MAX_REMOTES; i++) {
		const struct remote_slot *rs = &ctx->remotes[i];
		struct uvpn_peer *p;

		if (!rs->used)
			continue;
		p = &peers[n++];
		*p = (struct uvpn_peer){
			.name = rs->label,
			.remote = rs->addr,
			.proto = remote_cur(rs)->proto == UVPN_PROTO_TCP ?
					 "tcp" : "udp",
			.state = UVPN_PEER_DOWN,
			.server = rs->server,
		};
		const struct session *s =
			rs->slot >= 0 ? ctx->slots[rs->slot] : NULL;
		const struct session *in =
			rs->has_peer ? inbound_of(ctx, rs->peer.name) : NULL;

		/* its <peer> may have dialed in instead: that one is up */
		if (in && (!s || !session_has_keys(s)))
			s = in;
		if (s) {
			peer_from_session(p, s, now);
			p->name = rs->label;
		} else if (rs->resolving) {
			/* its name is being looked up: nothing failed yet */
			p->state = UVPN_PEER_CONNECTING;
		} else if (rs->retry_at > now) {
			p->retry_secs = (unsigned int)(rs->retry_at - now);
		}
	}

	for (int i = 0; i < ctx->cap; i++) {
		const struct session *s = ctx->slots[i];
		char host[INET6_ADDRSTRLEN], port[8];
		struct uvpn_peer *p;

		bool listed = false;

		if (!s || slot_of_remote(ctx, i) >= 0)
			continue;
		/* a <peer> already listed, by its link or another session */
		for (int k = 0; k < n && !listed; k++)
			listed = !strcmp(peers[k].name, s->peer_name);
		if (listed)
			continue;
		p = &peers[n++];
		*p = (struct uvpn_peer){ .remote = "" };
		peer_from_session(p, s, now);
		/* only an authenticated node's address is reported */
		if (p->state != UVPN_PEER_UP)
			p->transport = NULL;
		if (getnameinfo((const struct sockaddr *)&s->cfg.peer_addr,
				s->cfg.peer_addrlen, host, sizeof(host), port,
				sizeof(port), NI_NUMERICHOST | NI_NUMERICSERV) == 0) {
			snprintf(remote[nr], sizeof(remote[nr]),
				 strchr(host, ':') ? "[%s]:%s" : "%s:%s", host,
				 port);
			p->remote = remote[nr++];
		}
	}

	for (int i = 0; i < ctx->args->peer_count; i++) {
		const struct peer_id *pe = &ctx->args->peers[i];
		bool linked = false;

		for (int k = 0; k < ctx->cap && !linked; k++)
			linked = ctx->slots[k] &&
				 !strcmp(ctx->slots[k]->matched_peer_name,
					 pe->name);
		if (pe->remote_count || linked)
			continue;
		peers[n++] = (struct uvpn_peer){
			.name = pe->name,
			.remote = "",
			.proto = ctx->proto == UVPN_PROTO_TCP ? "tcp" : "udp",
			.state = UVPN_PEER_WAITING,
		};
	}

	platform->peer_status(peers, n);
	for (int i = 0; i < n; i++)
		netconf_peer_free(&peers[i]);
	free(remote);
	free(peers);
}

/* "udco" when the data plane of @dco runs in userspace, "kernel" otherwise */
static const char *dco_backend_label(const ldco_context_t *dco)
{
	return ldco_is_userspace(dco) ? "udco" : "kernel";
}

static void on_peer_del(uint32_t peer_id, ldco_del_peer_reason_t reason,
			void *user_data)
{
	struct app_ctx *ctx = user_data;

	int slot = slot_by_peer_id(ctx, peer_id);

	if (slot < 0)
		return; /* already torn down (e.g. our own ldco_del_peer echo) */

	plogmsg(ctx->slots[slot]->log_name, "%s deleted peer %u (reason %d)\n",
		dco_backend_label(ctx->dco), peer_id, (int)reason);

	schedule_reconnect(ctx, slot);
	session_destroy(ctx, slot, true);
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

	plogmsg(ctx->slots[slot]->log_name,
		"%s requests key rotation for peer %u\n",
		dco_backend_label(ctx->dco), peer_id);
	session_rekey_start(ctx->slots[slot]);
	after_recv(ctx, slot);
}

static void on_peer_float(uint32_t peer_id, const struct sockaddr *addr,
			  socklen_t addrlen, void *user_data)
{
	struct app_ctx *ctx = user_data;

	int slot = slot_by_peer_id(ctx, peer_id);

	if (slot < 0 ||
	    (size_t)addrlen > sizeof(ctx->slots[slot]->cfg.peer_addr))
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
 * under its tls-crypt key (the live trust set: a reload may change it).
 * Otherwise the config only ever dials out. */
static bool inbound_enabled(const struct app_ctx *ctx)
{
	return ctx->args->peer_count > 0;
}

/*
 * A client reset carries no TLS data: at most an ACK array, a message id
 * and a few bytes of options.  Anything larger is dropped before any key
 * is tried.
 */
#define MAX_RESET_SIZE 256

/* True if <peer> @k's key opens @buf */
static bool key_opens(struct app_ctx *ctx, int k, const uint8_t *buf,
		      size_t len)
{
	uint8_t scratch[MAX_RESET_SIZE];
	size_t scratch_len;
	bool ok;

	if (len > MAX_RESET_SIZE)
		return false;
	ok = tls_crypt_unwrap(&ctx->peer_keys[k].responder_key, buf, len,
			      scratch, &scratch_len) == 0;
	OPENSSL_cleanse(scratch, sizeof(scratch));
	return ok;
}

/*
 * The <peer> a reset from @src most likely comes from: the one a link dials
 * at that address, or -1.
 */
static int hinted_peer(const struct app_ctx *ctx, const struct sockaddr *src,
		       socklen_t srclen)
{
	for (int r = 0; r < MAX_REMOTES; r++) {
		const struct remote_slot *rs = &ctx->remotes[r];

		if (!rs->used || !rs->has_peer ||
		    !sockaddr_equal(&rs->dial_addr, rs->dial_addrlen, src,
				    srclen))
			continue;
		for (int i = 0; i < ctx->args->peer_count; i++)
			if (!strcmp(ctx->args->peers[i].name, rs->peer.name))
				return i;
	}
	return -1;
}

/*
 * The <peer> whose key opens @buf, or -1.  Each distinct key is tried once,
 * as many <peer>s share the global one; so is none equal to <peer> @skip's,
 * already tried (-1: none).
 */
static int inbound_key(struct app_ctx *ctx, const uint8_t *buf, size_t len,
		       int skip)
{
	const struct peer_key *pk = ctx->peer_keys;

	for (int i = 0; i < ctx->args->peer_count; i++)
		if (pk[i].first == i && (skip < 0 || pk[skip].first != i) &&
		    key_opens(ctx, i, buf, len))
			return i;
	return -1;
}

/*
 * A reset is tried against every distinct <peer> key, an unwrap each.  The
 * first try is what any responder pays; the others are rationed, so that a
 * flood of keyless resets cannot take the thread: a budget of unwraps a
 * second, under 1% of a core.  With one distinct key nothing is.
 */
#define KEY_TRY_RATE 32768 /* extra unwraps a second */
#define KEY_TRY_BURST KEY_TRY_RATE

/* Spend @cost extra unwraps, if the budget holds them */
static bool key_tries_allowed(struct app_ctx *ctx, int64_t now, int cost)
{
	if (cost <= 0 ||
	    bucket_take(&ctx->key_tries, now, KEY_TRY_RATE, KEY_TRY_BURST, cost))
		return true;
	if (bucket_warn(&ctx->key_tries, now))
		logmsg("uvpn: too many resets to try, dropping some\n");
	return false;
}

/*
 * The <peer> key a reset with no session, from @src, opens under, or -1: a
 * peer we dial reconnecting is tried under its own key first, then, as the
 * budget allows, the others.
 */
static int reset_key(struct app_ctx *ctx, const uint8_t *buf, size_t len,
		     const struct sockaddr *src, socklen_t srclen, int64_t now)
{
	int h = hinted_peer(ctx, src, srclen), keys = 0;

	if (len > MAX_RESET_SIZE)
		return -1;
	if (h >= 0 && key_opens(ctx, h, buf, len))
		return h;
	for (int i = 0; i < ctx->args->peer_count; i++)
		keys += ctx->peer_keys[i].first == i;
	if (!key_tries_allowed(ctx, now, keys - 1))
		return -1;
	return inbound_key(ctx, buf, len, h);
}

/*
 * A responder signs its first flight before it sees who the initiator is:
 * an ML-DSA-65 signature, about half a millisecond, on the thread that
 * also carries the userspace data plane.  The per-host cap bounds how many
 * handshakes run at once, not how often a holder of a tls-crypt key may
 * start one, so their rate is rationed too: under 4% of a core, and many
 * times what MAX_PEERS peers reconnecting together need.  A handshake is
 * counted on its first TLS data, which only an initiator that sees our
 * replies sends: replayed or spoofed resets cannot use up the budget.
 */
#define RESPONDER_START_RATE 64 /* inbound handshakes a second */
#define RESPONDER_START_BURST RESPONDER_START_RATE

/* Start one more inbound handshake, if the budget allows */
static bool responder_start_allowed(struct app_ctx *ctx, int64_t now)
{
	if (bucket_take(&ctx->responder_starts, now, RESPONDER_START_RATE,
			RESPONDER_START_BURST, 1))
		return true;
	if (bucket_warn(&ctx->responder_starts, now))
		logmsg("uvpn: too many inbound handshakes, dropping some\n");
	return false;
}

/* session_cfg.tls_start hook: ration the handshakes that reach TLS */
static bool on_tls_start(struct session *sess, void *arg)
{
	(void)sess;
	return responder_start_allowed(arg, now_ms());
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

	plogmsg(old->log_name,
		"peer %u superseded by authenticated session %u (%s)\n",
		old->cfg.dco_peer_id, ctx->slots[self]->cfg.dco_peer_id, why);
	if (r >= 0 && slot_of_remote(ctx, self) < 0 &&
	    link_adopts(&ctx->remotes[r], ctx->slots[self])) {
		ctx->remotes[r].slot = self;
		ctx->remotes[r].retry_at = 0;
	} else {
		schedule_reconnect(ctx, old_slot);
	}
	session_destroy(ctx, old_slot, false);
}

static bool same_identity(const struct session *a, const struct session *b)
{
	if (!a->auth_identity_set || !b->auth_identity_set)
		return false;
	if (a->auth_id_kind != SESSION_ID_NONE ||
	    b->auth_id_kind != SESSION_ID_NONE)
		return a->auth_id_kind == b->auth_id_kind &&
		       !memcmp(a->auth_id, b->auth_id, sizeof(a->auth_id));
	return a->auth_peer_name[0] &&
	       !strcmp(a->auth_peer_name, b->auth_peer_name);
}

/* ------------------------------------------------------------------ */
/* Network settings: built from the sessions, committed on change       */
/* ------------------------------------------------------------------ */

/* The network settings now into @s: the static addresses, then each
 * session's in the order they went in, the newest logged if @loud.  -1
 * if the newest's could not go in (as it goes in, the only one that can).
 */
static int net_build(struct app_ctx *ctx, struct uvpn_netset *s, bool loud)
{
	const struct session **up = ctx->net_up;
	int n = 0;

	/* the sessions in the settings, by net_order: the earlier gets what
	 * two want, and the newest, last, is the one a conflict refuses
	 */
	for (int i = 0; i < ctx->cap; i++) {
		const struct session *ss = ctx->slots[i];
		int j = n;

		if (!ss || !ss->net_order)
			continue;
		for (; j > 0 && up[j - 1]->net_order > ss->net_order; j--)
			up[j] = up[j - 1];
		up[j] = ss;
		n++;
	}

	/* the tun's own address of each family the tunnel carries: a static
	 * one, or one a server pushed, so an embedder's device takes exactly
	 * the families in use
	 */
	bool carry4 = ctx->args->local_vpn4 != NULL;
	bool carry6 = ctx->args->local_vpn6 != NULL;

	for (int i = 0; i < n; i++) {
		carry4 |= up[i]->addr4_pushed;
		carry6 |= up[i]->addr6_pushed;
	}
	netset_init(s);
	if (carry4 && *ctx->tun_addr4)
		netset_add_addr(s, ctx->tun_addr4, 32);
	if (carry6 && *ctx->tun_addr6)
		netset_add_addr(s, ctx->tun_addr6, 128);
	return netconf_add(s, up, n, ctx->slots, ctx->cap, loud);
}

/* Commit @want unless it is known in effect: -1 if the platform could not */
static int net_apply(struct app_ctx *ctx, const struct uvpn_netset *want)
{
	if (ctx->net_known && netset_equal(want, &ctx->net))
		return 0;
	ctx->net_known = platform->commit(want) == 0;
	if (!ctx->net_known) {
		logmsg("uvpn: the network settings could not be applied\n");
		return -1;
	}
	ctx->net = *want;
	return 0;
}

/* Bring the settings in effect in line with the sessions: as a session's
 * go in or out, and on every tick, which retries a failed commit and follows
 * the transport addresses kept outside the tunnel
 */
static int net_sync(struct app_ctx *ctx)
{
	static struct uvpn_netset want;

	net_build(ctx, &want, false);
	return net_apply(ctx, &want);
}

/* At the end: none */
static void net_clear(struct app_ctx *ctx)
{
	static struct uvpn_netset none;

	netset_init(&none);
	net_apply(ctx, &none);
}

/* session_cfg.net_changed hook: a session's settings went in or out */
/* cppcheck-suppress constParameterCallback ; the hook's signature */
static int on_net_changed(struct session *sess, void *arg)
{
	struct app_ctx *ctx = arg;
	static struct uvpn_netset want;
	bool in = sess->net_order;

	if (net_build(ctx, &want, in) < 0 && in) {
		plogmsg(sess->log_name,
			"its network settings conflict with those in effect\n");
		return -1;
	}
	return net_apply(ctx, &want);
}

static int on_pre_activate(struct session *sess, void *arg)
{
	struct app_ctx *ctx = arg;
	int self = slot_of_session(ctx, sess);

	if (self < 0)
		return 0;

	/* a <peer> comes in under its own key, which no other peer opens */
	if (!sess->cfg.pull &&
	    !peer_key_current(ctx->args, ctx->peer_keys, sess)) {
		plogmsg(sess->log_name,
			"peer %u not under its own tls-crypt key, rejected\n",
			sess->cfg.dco_peer_id);
		return -1;
	}

	for (int i = 0; on_shared_socket(ctx, self) && i < ctx->cap; i++) {
		struct session *old = ctx->slots[i];

		if (i != self && old && on_shared_socket(ctx, i) &&
		    sockaddr_equal(&old->cfg.peer_addr, old->cfg.peer_addrlen,
				   (const struct sockaddr *)&sess->cfg.peer_addr,
				   sess->cfg.peer_addrlen))
			retire_superseded(ctx, i, self, "peer restart");
	}

	const char *owner = owned_elsewhere(ctx->args, sess);

	if (owner) {
		plogmsg(sess->log_name,
			"peer %u claims a VPN IP of <peer> '%s', rejected\n",
			sess->cfg.dco_peer_id, owner);
		return -1;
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
			plogmsg(sess->log_name,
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

	/* 1. Match by the peer's session-id (survives address float); the
	 * lowest slot wins, as when the table was scanned in order
	 */
	int sid_slot = -1;

	if (ctx->cap) {
		const uint8_t *sender_sid = buf + 1;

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
	int k = inbound_enabled(ctx) ?
			reset_key(ctx, buf, len, src, srclen, now_ms()) :
			-1;

	if (k < 0 || !admit_responder(ctx, src, false))
		return -1;

	/* UDP responder: rides the shared datagram socket (no conn).  TCP
	 * responders are created from accept() instead, with their own conn.
	 */
	return session_create(ctx, false, src, srclen, -1, NULL,
			      &ctx->peer_keys[k]);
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
/* cppcheck-suppress constParameterCallback ; libdco's callback signature */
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
		if (!ctx->slots[i])
			return;
		if (ctx->meta[i].wrap_unbound) {
			/* an accepted connection: its reset picks the
			 * <peer> key, or no key opens it and it goes */
			int key = inbound_key(ctx, pkt, len, -1);

			if (key < 0) {
				ctx->meta[i].tcp_dead = true;
				return;
			}
			session_set_wrap_keys(ctx->slots[i],
					      &ctx->peer_keys[key].initiator_key,
					      &ctx->peer_keys[key].responder_key);
			ctx->meta[i].wrap_unbound = false;
		}
		session_recv_packet(ctx->slots[i], pkt, len, src, srclen);
		after_recv(ctx, i);
		return;
	}

	for (int i = 0; i < MAX_REMOTES; i++) {
		const struct remote_slot *rs = &ctx->remotes[i];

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
	/* session_create takes ownership of conn (closes it on failure); its
	 * first packet picks the key */
	session_create(ctx, false, src, srclen, -1, conn, NULL);
}

/* A TCP connection is gone (connect failure, EOF, error, bad framing).  The
 * session is torn down after the event pass, by reap_dead_conns(). */
/* cppcheck-suppress constParameterCallback ; libdco's callback signature */
static void on_socket_closed(ldco_socket_t *sock, int err, void *user_data)
{
	struct app_ctx *ctx = user_data;

	for (int k = 0; k < ctx->lists[SL_TCP].n; k++) {
		int i = ctx->lists[SL_TCP].items[k];

		if (ctx->meta[i].tcp != sock)
			continue;
		if (err)
			plogmsg(ctx->slots[i] ? ctx->slots[i]->log_name : NULL,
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
		plogmsg(ctx->slots[i] ? ctx->slots[i]->log_name : NULL,
			"tcp connection closed\n");
		schedule_reconnect(ctx, i);
		session_destroy(ctx, i, false);
	}
}

/* ------------------------------------------------------------------ */
/* Main                                                                 */
/* ------------------------------------------------------------------ */

/* the loop's wait: a 1-second tick, sooner for a due control
 * retransmission */
static int loop_timeout(const struct app_ctx *ctx)
{
	int timeout = 1000;
	int64_t now = now_ms();

	for (int k = 0; k < ctx->lists[SL_RETX].n; k++) {
		int i = ctx->lists[SL_RETX].items[k];
		int64_t due = reliable_next_retx(&ctx->slots[i]->rel_send);

		if (due && due - now < timeout)
			timeout = due > now ? (int)(due - now) : 0;
	}
	return timeout;
}

#ifdef _WIN32
/*
 * One event-loop wait on Windows, in place of the poll() block in
 * uvpn_run().  libdco's handles cover the driver's events, every socket
 * and, for udco, its reads from the adapter: they are what to wait on,
 * along with the helper's channel when there is one, and the event of a
 * finished name lookup (resolve.h).  The crtext self-pipe cannot be
 * waited on, so it is read every tick; while a challenge is pending, a
 * thread feeds it the lines typed on stdin.
 */
static int loop_wait_win(struct app_ctx *ctx)
{
	HANDLE h[LDCO_MAX_WAIT_HANDLES + 2];
	int nd = ldco_get_wait_handles(ctx->dco, h, LDCO_MAX_WAIT_HANDLES);
	HANDLE lookup = resolve_wake();
	DWORD n, helper_i = 0;
	DWORD w;

	if (nd < 1) {
		logmsg("wait: no libdco handles: %d\n", nd);
		return -1;
	}
	n = (DWORD)nd;
	if (ctx->args->helper) {
		helper_i = n;
		h[n++] = helper_wait_handle();
	}
	if (lookup)
		h[n++] = lookup; /* taken after the wait, in uvpn_run() */
	w = WaitForMultipleObjects(n, h, FALSE, (DWORD)loop_timeout(ctx));

	if (w == WAIT_FAILED) {
		logmsg("wait: error %lu\n", (unsigned long)GetLastError());
		return -1;
	}
	if (w < WAIT_OBJECT_0 + (DWORD)nd &&
	    ldco_process_events(ctx->dco) == -ENODEV) {
		logmsg("uvpn: lost the adapter\n");
		return -1;
	}
	/* Every tick, not only when the channel signals: a shutdown that came
	 * while a request waited for its reply (at startup) was taken then,
	 * and the channel will not signal for it again.
	 */
	if (helper_i && helper_process())
		g_stop = 1; /* ev=shutdown, or the helper is gone */

	/* under the helper, answers come from it, not whatever stdin is */
	if (!ctx->args->helper && ctx->cr_count > 0)
		win_stdin_lines(uvpn_submit_cr_response);

	if (g_crresp_pipe[0] >= 0) {
		char in[CRRESP_MAX];
		ssize_t r = win_pipe_read(g_crresp_pipe[0], in, sizeof(in));

		if (r > 0) {
			crresp_take(ctx, in, (size_t)r);
			OPENSSL_cleanse(in, sizeof(in));
		}
	}
	return 0;
}
#endif

#ifndef _WIN32
/* The engine, on the userspace backend whatever LIBDCO_BACKEND says when a
 * wire filter needs it */
static ldco_context_t *dco_new(struct app_ctx *ctx, const char *dev,
			       const struct ldco_callbacks *cbs)
{
	if (ctx->wire_count)
		return ldco_new_userspace(dev, LDCO_MODE_MP, cbs, ctx);
	return ldco_new(dev, LDCO_MODE_MP, cbs, ctx);
}
#endif

static int check_main(int argc, char **argv);

/*
 * One run of the engine.  Credentials never outlive a run: each one loads
 * its own into its links and wipes them on every exit path, so a profile
 * without auth-user-pass can never send the previous profile's credentials
 * to a different server.
 */
static int uvpn_run(int argc, char **argv)
{
	struct args a;

	/* re-entry (engine restart): clear stale stop/reload requests */
	g_stop = 0;
	g_reload = 0;

#ifndef _WIN32
	/* Started with stdin, stdout or stderr closed: whatever is opened
	 * next takes its number, and would be read for a challenge's
	 * answer or written the log. Give each /dev/null instead, here,
	 * before anything is opened: open() takes the lowest free number.
	 */
	for (int fd = 0; fd <= 2; fd++)
		if (fcntl(fd, F_GETFD) == -1 && errno == EBADF)
			(void)open("/dev/null", O_RDWR);
#endif

	/* One-shot: generate a raw ML-DSA-65 key and exit.  Handled before
	 * parse_args (which is strict and would reject the bare option) and
	 * before any device/socket setup. */
	if (argc == 2 && !strcmp(argv[1], "--genkey"))
		return rawkey_genkey_main();
	if (argc == 2 && !strcmp(argv[1], "--pubkey"))
		return rawkey_pubkey_main();
	if (argc == 2 && !strcmp(argv[1], "--genkey-tls-crypt"))
		return tls_wrap_genkey_main();
	if (argc == 2 && !strcmp(argv[1], "--tls-crypt-export"))
		return tls_wrap_export_main();
	/* One-shot: check the options after it as a start with them would */
	if (argc >= 2 && !strcmp(argv[1], "--check"))
		return check_main(argc - 1, argv + 1);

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
#ifdef _WIN32
	/* Run by a privileged helper (docs/PRIVSEP.md): it does what needs
	 * privileges, and provides the adapter, opened (--dco-handle)
	 */
	static char helper_ifname[256];

	if (a.dco_handle && !a.helper) {
		logmsg("uvpn: --dco-handle needs --helper\n");
		config_release(&a);
		return 1;
	}
	if (a.helper &&
	    helper_attach(a.helper, helper_ifname, sizeof(helper_ifname)) < 0) {
		config_release(&a);
		return 1;
	}
	/* nothing here sets addresses and routes: the helper does, or an
	 * embedder's platform table
	 */
	if (!a.helper && !platform_is_managed_tun()) {
		logmsg("uvpn: on Windows uvpn runs under uvpn-service, which sets up the network (docs/PRIVSEP.md)\n");
		config_release(&a);
		return 1;
	}
#endif

#ifdef _WIN32
	SetConsoleCtrlHandler(on_console, TRUE);
#else
	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	signal(SIGHUP, on_signal); /* re-read config + apply topology delta */
#endif

	if (wire_in_use(&a)) {
#ifdef _WIN32
		/* the first libdco call picks the backend for the process */
		setenv("LIBDCO_BACKEND", "userspace", 1);
#endif
		logmsg("uvpn: wire filters configured: the data plane runs in userspace\n");
	}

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
	int rc = 0;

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
	/* Load the global tls-crypt key (both directional variants), each
	 * <peer>'s (its own, else the global one) and auth-user-pass.  The
	 * global key is the server's and the default for <pull> blocks,
	 * which may carry their own; the <peer>s' secure inbound handshakes.
	 */
	static struct link_globals g;

	if (link_globals_load(&g, &a) < 0) {
		OPENSSL_cleanse(&g, sizeof(g));
		config_release(&a);
		return 1;
	}
	memcpy(ctx.peer_keys, g.peer_keys, sizeof(ctx.peer_keys));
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

	if (wire_setup(&ctx, &a) < 0 || !wire_mtu_ok(&ctx, WIRE_TUN_MTU)) {
		wire_free(&ctx);
		links_wipe(&ctx);
		config_release(&a);
		return 1;
	}
	session_set_wire_overhead(wire_overhead(&ctx));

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

#ifdef _WIN32
	/* Windows: ldco_new() creates nothing.  It opens an existing
	 * ovpn-dco adapter: the one --dev names (friendly name or GUID), or
	 * else the first one no other process holds.
	 */
	if (a.dco_handle) {
		/* the helper opened it, and named it in its hello */
		ctx.dco = ldco_new_handle(a.dco_handle, LDCO_MODE_MP, &dco_cbs,
					  &ctx);
		if (ctx.dco)
			a.dev = helper_ifname;
		else
			logmsg("uvpn: cannot use --dco-handle: %s\n",
			       strerror(errno));
	} else if (ldco_is_userspace(NULL)) {
		/* udco opens no adapter: it would run without a tunnel */
		logmsg("uvpn: the userspace backend needs --helper and --dco-handle\n");
	} else {
		ctx.dco = ldco_new(a.dev, LDCO_MODE_MP, &dco_cbs, &ctx);
		if (ctx.dco)
			a.dev = ldco_get_ifname(ctx.dco);
		else
			logmsg("uvpn: cannot open %s: %s\n",
			       a.dev ? a.dev : "an ovpn-dco adapter",
			       errno == EBUSY ? "in use" : strerror(errno));
	}
	if (ctx.dco)
		logmsg("uvpn: using adapter \"%s\"\n", a.dev);
#else
	/* Create the ovpn interface in multi-peer mode */
	if (a.dev) {
		ctx.dco = dco_new(&ctx, a.dev, &dco_cbs);
#ifdef __linux__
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
				ctx.dco = dco_new(&ctx, a.dev, &dco_cbs);
		}
#endif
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
			ctx.dco = dco_new(&ctx, a.dev, &dco_cbs);
			if (ctx.dco || errno != EEXIST)
				break;
		}
		if (ctx.dco)
			logmsg("uvpn: using interface %s\n", a.dev);
	}
	if (!ctx.dco)
		logmsg("uvpn: ldco_new(%s) failed: %s\n", a.dev,
			strerror(errno));
#endif /* _WIN32 */
	/* the one above is only for the log, and not on Windows */
	/* cppcheck-suppress duplicateCondition */
	if (!ctx.dco) {
		wire_free(&ctx);
		links_wipe(&ctx);
		config_release(&a);
		return 1;
	}
	platform_set_ifname(a.dev);
	if (wire_tun_mtu(&ctx, a.dev) < 0) {
		rc = 1;
		goto err_dco;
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
	/* accepted connections take the listener's */
	if (wire_attach(&ctx, ctx.udp_sock ? ctx.udp_sock : ctx.tcp_listen,
			ctx.wire_global, "listener") < 0)
		goto err_udp;

	/* (tls-crypt keys were loaded with the remote table, above.) */

#ifdef _WIN32
	/* A shutdown a startup request took while waiting for its reply */
	if (a.helper && helper_process()) {
		logmsg("uvpn: stopping before the tunnel comes up\n");
		goto err_udp;
	}
#endif

	/* The static addresses, before any peer is up: a node that only
	 * accepts peers needs them
	 */
	if (net_sync(&ctx) < 0)
		goto err_udp;
	logmsg("uvpn: tunnel %s is up (%s data plane)\n", a.dev,
	       dco_backend_label(ctx.dco));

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
#ifndef _WIN32
	struct pollfd fds[4];
	/* stdin is not polled before this (now_ms()): see where it is set */
	int64_t stdin_retry_at = 0;
#endif

	time_t last_stats_at = 0; /* cumulative-counter poll cadence */
	time_t last_tick_at = 0; /* last full session_tick pass */

	while (!g_stop) {
		if (g_reload) {
			g_reload = 0;
			apply_reload(&ctx, argc, argv);
		}

#ifdef _WIN32
		if (loop_wait_win(&ctx) < 0) {
			rc = 1;
			break;
		}
#else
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
		/* a finished name lookup: taken by remotes_resolved() */
		if (resolve_wake() >= 0) {
			fds[nfds].fd = resolve_wake();
			fds[nfds].events = POLLIN;
			nfds++;
		}
		if (ctx.cr_count > 0 && now_ms() >= stdin_retry_at) {
			fds[nfds].fd = STDIN_FILENO;
			fds[nfds].events = POLLIN;
			stdin_idx = nfds++;
		}

		int n = poll(fds, (nfds_t)nfds, loop_timeout(&ctx));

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
			char in[CRRESP_MAX];
			ssize_t r = read(g_crresp_pipe[0], in, sizeof(in));

			if (r > 0) {
				crresp_take(&ctx, in, (size_t)r);
				OPENSSL_cleanse(in, sizeof(in));
			}
		}
		/* At its end (/dev/null, a closed pipe) stdin polls as ready
		 * every time: leave it for a second, or the loop spins. Not
		 * for good: a terminal or a FIFO has more to say after an
		 * end-of-file.
		 */
		if (stdin_idx >= 0 && (fds[stdin_idx].revents & POLLIN)) {
			char line[512];
			ssize_t r = read(STDIN_FILENO, line, sizeof(line) - 1);

			if (r > 0) {
				line[r] = '\0';
				line[strcspn(line, "\r\n")] = '\0';
				if (line[0])
					deliver_cr_response(&ctx, line);
				OPENSSL_cleanse(line, sizeof(line));
			} else if (r == 0 ||
				   (errno != EINTR && errno != EAGAIN)) {
				stdin_retry_at = now_ms() + 1000;
			}
		} else if (stdin_idx >= 0 && fds[stdin_idx].revents) {
			/* POLLHUP alone, a closed pipe, or an error: nothing
			 * to read, and read() could block the loop if a
			 * writer came back just now
			 */
			stdin_retry_at = now_ms() + 1000;
		}
#endif /* _WIN32 */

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
				plogmsg(s->log_name, "peer %u (%s) is up\n",
					s->cfg.dco_peer_id,
					s->peer_vpn4_set ? s->peer_vpn4_str :
					s->peer_vpn6_set ? s->peer_vpn6_str :
							   "no VPN IP");
				int r = slot_of_remote(&ctx, i);

				if (r >= 0)
					ctx.remotes[r].backoff =
						BACKOFF_INITIAL;
				ctx.peers_changed = true;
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

				plogmsg(s->log_name, "session for peer %u %s\n",
					s->cfg.dco_peer_id, why);
				/* a server without ML-KEM leaves our
				 * ClientHello unanswered: say so, once
				 */
				if (s->state == SESS_TLS_HANDSHAKE && rr >= 0 &&
				    s->cfg.pull && !s->cfg.tls_groups &&
				    !ctx.remotes[rr].groups_hinted) {
					plogmsg(s->log_name,
						"a server without post-quantum key exchange (ML-KEM) does not answer: for such a server, add \"tls-groups X25519MLKEM768:X25519\" to its settings\n");
					ctx.remotes[rr].groups_hinted = true;
				}
				schedule_reconnect(&ctx, i);
				session_destroy(&ctx, i, false);
			}
		}

		/* Every 2s: poll each active peer's traffic counters (the
		 * stats callback fires synchronously) and report the peers
		 * for the embedder's UI; sync the network settings.
		 */
		if (now - last_stats_at >= 2) {
			last_stats_at = now;
			for (int i = 0; i < ctx.cap; i++) {
				struct session *s = ctx.slots[i];

				if (s && session_has_keys(s)) {
					ctx.stats_sess = s;
					ldco_get_peer_stats(ctx.dco,
							   s->cfg.dco_peer_id);
				}
			}
			ctx.stats_sess = NULL;
			report_peer_status(&ctx, now);
			net_sync(&ctx);
		}

		/* Reap TCP sessions whose connection died (socket_closed
		 * reported it this tick).
		 */
		reap_dead_conns(&ctx);

		/* Reconnect scheduler, after the lookups that finished */
		remotes_resolved(&ctx);
		for (int i = 0; i < MAX_REMOTES; i++) {
			struct remote_slot *rs = &ctx.remotes[i];

			if (rs->used && rs->slot < 0 && rs->retry_at != 0 &&
			    now >= rs->retry_at &&
			    remote_connect(&ctx, i) < 0)
				remote_retry(rs);
		}

		if (ctx.peers_changed)
			report_peer_status(&ctx, now);
	}

	logmsg("uvpn: shutting down\n");
	ctx.quitting = true;
	/* all settings go at once: the empty set, before the teardowns */
	for (int i = 0; i < ctx.cap; i++)
		if (ctx.slots[i])
			ctx.slots[i]->net_order = 0;
	net_clear(&ctx);
	for (int i = 0; i < ctx.cap; i++)
		if (ctx.slots[i])
			session_destroy(&ctx, i, false);

#ifdef _WIN32
	win_pipe_close(g_crresp_pipe);
#else
	if (g_crresp_pipe[0] >= 0)
		close(g_crresp_pipe[0]);
	if (g_crresp_pipe[1] >= 0)
		close(g_crresp_pipe[1]);
#endif
	/* a late uvpn_submit_cr_response must not write the user's answer
	 * into whatever fd reuses the number */
	g_crresp_pipe[0] = g_crresp_pipe[1] = -1;
	OPENSSL_cleanse(&ctx.crresp, sizeof(ctx.crresp)); /* part of one */

	for (int i = 0; i < MAX_REMOTES; i++) {
		ldco_socket_close(ctx.dco, ctx.remotes[i].udp_sock);
		/* ctx is static: a later run must not close it again */
		ctx.remotes[i].udp_sock = NULL;
		remote_free_creds(&ctx.remotes[i]);
	}
err_udp:
	net_clear(&ctx);
	ldco_socket_close(ctx.dco, ctx.udp_sock);
	ldco_socket_close(ctx.dco, ctx.tcp_listen);
	ctx.tcp_listen = NULL;
err_dco:
	ldco_free(ctx.dco);
	wire_free(&ctx);
	links_wipe(&ctx);
	tls_wrap_release();
	/* the config buffers, startup's and applied reloads' */
	release_kept(&ctx);
	config_release(&a);
	slots_free(&ctx);
	return rc;
}

/*
 * Engine entry point (the daemon's main(), and the embedders' restartable
 * engine thread): one run.
 */
int uvpn_main(int argc, char **argv)
{
#ifdef _WIN32
	/* no OpenSSL config file: its default path may be one any user can
	 * create, OPENSSL_CONF is the caller's, and it can load modules;
	 * uvpn needs nothing from it.  First, before any other OpenSSL call.
	 */
	if (!OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) ||
	    win_sockets_init() < 0)
		return 1;
	g_done = 0;

	int rc = uvpn_run(argc, argv);

	/* the console handler may be waiting for this */
	g_done = 1;
	SetConsoleCtrlHandler(on_console, FALSE);
	return rc;
#else
	return uvpn_run(argc, argv);
#endif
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
	(void)buf;
	(void)size;
	(void)rw;
	(void)u;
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

/* The check uvpn_check_config() describes, of a command line (@argv[0]
 * is not read).  What it has to say, it logs.  Returns 0, -1 if it is
 * refused, -2 if it could not be checked: its config was not read.
 */
static int check_args(int argc, char **argv)
{
	struct args *a = calloc(1, sizeof(*a));
	struct link_globals *g = calloc(1, sizeof(*g));
	struct reload_plan *p = calloc(1, sizeof(*p));
	int ret = -1;

	if (!a || !g || !p) {
		logmsg("uvpn: out of memory\n");
		ret = -2;
	} else if (parse_args(argc, argv, a) < 0) {
		ret = a->unread ? -2 : -1;
	} else if (keys_valid(a) && wire_ok(a) &&
		   link_globals_load(g, a) == 0 && plan_links(g, p) == 0 &&
		   pems_ok(a, p)) {
		ret = 0;
	}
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

/* --check: what the check has to say goes to stdout, as
 * uvpn_check_config() gives it, and not to the log
 */
static int check_main(int argc, char **argv)
{
	static char out[4096];
	int ret;

	log_capture(out, sizeof(out));
	ret = check_args(argc, argv);
	log_capture(NULL, 0);
	fputs(out, stdout);
	return ret == -2 ? 2 : ret < 0;
}

/*
 * Embedding API: check the config file @path as a start would, without
 * starting anything: parse it, validate its raw keys, find its wire
 * filters, load its tls-crypt keys and auth-user-pass, set up every link
 * and read every cert, key and ca it would present or verify with.  A
 * wire-plugin is checked, not loaded.  The messages the check logs (errors
 * and warnings, one per line, no timestamps) go to @out (@outlen bytes,
 * NUL-terminated, truncated when full), never to the log.  Nothing of the
 * config is kept.  Callable from any thread, also while uvpn runs.  Returns
 * 0 if the config is valid, else -1.
 */
int uvpn_check_config(const char *path, char *out, size_t outlen)
{
	/* the log goes here until log_capture(NULL, 0) below */
	/* cppcheck-suppress variableScope */
	char discard[256];
	int ret = -1;

	if (out && outlen)
		log_capture(out, outlen);
	else
		log_capture(discard, sizeof(discard));
	if (!path)
		logmsg("uvpn: no config file\n");
	else
		ret = check_args(3, (char *[]){ "uvpn", "--config",
						(char *)path, NULL });
	log_capture(NULL, 0);
	return ret < 0 ? -1 : 0;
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

	if (len > CRRESP_MAX)
		return;
#ifdef _WIN32
	/* the loop thread calls this too (an answer from the helper), and
	 * it is the pipe's only reader: never block
	 */
	if (win_pipe_write(g_crresp_pipe, text, len) < 0)
		logmsg("uvpn: challenge answer dropped: too many waiting\n");
#else
	(void)!write(g_crresp_pipe[1], text, len);
#endif
}
