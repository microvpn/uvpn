// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — P2P connection state machine
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#define _GNU_SOURCE

#include "compat.h"
#include <errno.h>
#ifdef UVPN_TRACE
#include <stdarg.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include "config.h" /* struct peer_id (raw-key trusted peers) */
#include "libdco.h"
#include "clock.h"
#include "log.h"
#include "platform.h"
#include "rawkey.h"
#include "session.h"

/* The only key-exchange groups accepted: TLS 1.3 hybrid ML-KEM */
#define TLS_PQ_GROUPS "X25519MLKEM768:SecP384r1MLKEM1024"

/* The groups @sess offers: its tls-groups, else the hybrid ML-KEM ones */
static const char *tls_groups(const struct session *sess)
{
	return sess->cfg.tls_groups ? sess->cfg.tls_groups : TLS_PQ_GROUPS;
}

int session_check_groups(const char *groups)
{
	/* plain names, ':'-separated: the negotiated group is checked
	 * against them by name (tls_group_in), so the library's prefixes,
	 * tuples, aliases and DEFAULT are refused here
	 */
	for (const char *p = groups;;) {
		size_t len = strspn(p, "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
				       "abcdefghijklmnopqrstuvwxyz0123456789_");

		if (!len || (len == 7 && !strncasecmp(p, "DEFAULT", 7)))
			return -1;
		p += len;
		if (!*p)
			break;
		if (*p++ != ':')
			return -1;
	}

	SSL_CTX *ctx = SSL_CTX_new(TLS_method());
	int ok = ctx && SSL_CTX_set1_groups_list(ctx, groups) == 1;

	SSL_CTX_free(ctx);
	return ok ? 0 : -1;
}

/* Index used to attach the session pointer to the SSL_CTX */
static int g_ssl_ctx_idx = -1;

/*
 * Send one already-wrapped control packet to the peer.  UDP sends a datagram
 * straight to peer_addr; over TCP libdco queues it on the connection's
 * framed, ordered send queue (shared with the data channel) and ignores the
 * address.  Returns 0 on success, -1 on a transport error.
 */
static int link_send(struct session *sess, const uint8_t *buf, int len)
{
	int ret = ldco_socket_send(sess->cfg.dco, sess->cfg.sock, buf,
				   (size_t)len,
				   (const struct sockaddr *)&sess->cfg.peer_addr,
				   sess->cfg.peer_addrlen);
	/* test-session's stand-in never fails */
	/* cppcheck-suppress knownConditionTrueFalse */
	return ret < 0 ? -1 : 0;
}

/* ------------------------------------------------------------------ */
/* Timestamped trace logging (ms since first call)                      */
/*                                                                      */
/* Compiled in only with -DUVPN_TRACE (meson: -Dtrace=true); otherwise */
/* every trace() call is a no-op and generates no code.                 */
/* ------------------------------------------------------------------ */

#ifdef UVPN_TRACE
static void trace(const char *fmt, ...)
{
	static struct timespec t0;
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	if (t0.tv_sec == 0 && t0.tv_nsec == 0)
		t0 = now;

	long ms = (now.tv_sec - t0.tv_sec) * 1000 +
		  (now.tv_nsec - t0.tv_nsec) / 1000000;

	fprintf(stderr, "[%6ld.%03lds] ", ms / 1000, ms % 1000);

	va_list ap;

	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
}
#else
#define trace(...) \
	do {       \
	} while (0)
#endif

/* ------------------------------------------------------------------ */
/* Helpers: send a control packet over UDP                              */
/* ------------------------------------------------------------------ */

/*
 * Build and send a tls-crypt-wrapped control packet.
 *
 * @sess:       session context
 * @opcode:     control opcode (e.g. P_CONTROL_V1)
 * @key_id:     key ID (0-7)
 * @payload:    TLS ciphertext or key-exchange bytes to send (may be NULL)
 * @payload_len: length of @payload
 * @packet_id:  reliability-layer packet ID to embed in the packet header
 */
static int send_control_pkt(struct session *sess, uint8_t opcode,
			    uint8_t key_id, const uint8_t *payload,
			    size_t payload_len, uint32_t packet_id)
{
	/* tls-crypt-v2: the initial reset (and its retransmits) is a
	 * HARD_RESET_CLIENT_V3, with the wrapped client key appended after
	 * the wrapped packet, so the server can recover our key.  Without
	 * early negotiation (our first tls-crypt packet-id is 1), the server
	 * keeps that key, so later packets need not carry it again.
	 */
	const struct tls_wrap_key *wk = &sess->cfg.wrap_key;
	bool v3 = opcode == P_CONTROL_HARD_RESET_CLIENT_V2 && wk->wkc_len;

	if (v3)
		opcode = P_CONTROL_HARD_RESET_CLIENT_V3;

	/*
	 * Control packet structure before tls-crypt wrapping:
	 *   [opcode/key_id(1)] [session_id(8)] [ack_block] [packet_id(4)] [payload]
	 *
	 * After wrapping:
	 *   [opcode/key_id(1)] [session_id(8)] [wrap_pid(8)] [tag(32)] [ciph]
	 */
	uint8_t plain[MAX_PKT_SIZE];
	size_t pos = 0;

	/* Header */
	plain[pos++] = pkt_header_encode(opcode, key_id);
	memcpy(plain + pos, sess->session_id, SESSION_ID_SIZE);
	pos += SESSION_ID_SIZE;

	/*
	 * A stateless server (OpenVPN 2.6's HMAC-cookie three-way handshake)
	 * creates session state only from a control packet whose ACK block
	 * echoes the server's session-id "cookie".  The ACK block (and the
	 * remote session id it carries) is only emitted when an ACK is
	 * pending, and we drain that after the first packet — so when the TLS
	 * ClientHello is split across several control packets, only the first
	 * carries the cookie.  If the wire reorders them and an ACK-less chunk
	 * arrives first, the server builds a half-open session and rejects
	 * every subsequent packet ("TLS Error: Unroutable control packet").
	 * Until the session is established, re-ACK the peer's last in-order
	 * packet on every control packet, so the cookie is present whatever
	 * the arrival order.
	 */
	if (sess->state != SESS_ACTIVE && sess->peer_session_id_known &&
	    sess->rel_recv.pending_acks.n == 0 && sess->rel_recv.recv_next_id > 0)
		reliable_queue_ack(&sess->rel_recv,
				   sess->rel_recv.recv_next_id - 1);

	/* ACK block: piggyback any pending ACKs */
	size_t ack_bytes = reliable_write_ack_block(
		&sess->rel_recv,
		sess->peer_session_id_known ?
			sess->peer_session_id :
			(const uint8_t *)"\0\0\0\0\0\0\0\0",
		plain + pos, sizeof(plain) - pos);
	pos += ack_bytes;

	/* Reliability-layer packet ID (4 bytes, network order) */
	uint32_t pid_net = htonl(packet_id);

	memcpy(plain + pos, &pid_net, 4);
	pos += 4;

	/* Payload */
	if (payload && payload_len) {
		if (pos + payload_len > sizeof(plain))
			return -1;
		memcpy(plain + pos, payload, payload_len);
		pos += payload_len;
	}

	/* tls-crypt wrap */
	uint8_t out[MAX_PKT_SIZE + 64 + TLS_CRYPT_V2_MAX_WKC_LEN];
	int out_len = tls_crypt_wrap(&sess->cfg.wrap_key, &sess->wrap_pid,
				     plain, pos, out,
				     sizeof(out) - TLS_CRYPT_V2_MAX_WKC_LEN);
	if (out_len < 0) {
		plogmsg(sess->log_name, "tls_crypt_wrap failed\n");
		return -1;
	}
	if (v3) {
		memcpy(out + out_len, wk->wkc, wk->wkc_len);
		out_len += wk->wkc_len;
	}

	/* Send over the transport (UDP datagram or framed onto the TCP stream) */
	/* test-session's stand-in never fails */
	/* cppcheck-suppress knownConditionTrueFalse */
	if (link_send(sess, out, out_len) < 0) {
		plogmsg(sess->log_name, "link send: %s\n", strerror(errno));
		return -1;
	}
	trace("TX op=%u pid=%u payload=%zu wire=%d", opcode, packet_id,
	      payload_len, out_len);
	return 0;
}

/* Send an ACK-only packet (no reliability payload, no TLS data) */
static int send_ack_pkt(struct session *sess)
{
	if (!sess->peer_session_id_known)
		return 0; /* nothing to ACK yet */

	uint8_t plain[MAX_PKT_SIZE];
	size_t pos = 0;

	plain[pos++] = pkt_header_encode(P_ACK_V1, sess->key_id);
	memcpy(plain + pos, sess->session_id, SESSION_ID_SIZE);
	pos += SESSION_ID_SIZE;

	size_t ack_bytes =
		reliable_write_ack_block(&sess->rel_recv, sess->peer_session_id,
					 plain + pos, sizeof(plain) - pos);
	if (ack_bytes == 0 || plain[pos] == 0)
		return 0; /* nothing to ACK */
	pos += ack_bytes;

	uint8_t out[MAX_PKT_SIZE + 64];
	int out_len = tls_crypt_wrap(&sess->cfg.wrap_key, &sess->wrap_pid,
				     plain, pos, out, sizeof(out));
	if (out_len < 0)
		return -1;

	link_send(sess, out, out_len);
	trace("TX ACK-only");
	return 0;
}

/* ------------------------------------------------------------------ */
/* Flush TLS output BIO → reliability layer → network                  */
/* ------------------------------------------------------------------ */

static size_t wire_overhead;

void session_set_wire_overhead(size_t bytes)
{
	wire_overhead = bytes;
}

static void flush_tls_output(struct session *sess)
{
	/* TLS bytes per packet, so the wire size, with what a wire filter
	 * adds, stays within CTL_MAX_WIRE */
	const int chunk = CTL_MAX_WIRE - CTL_MAX_OVERHEAD - (int)wire_overhead;

	for (;;) {
		/* Check window capacity BEFORE reading from the BIO so that
		 * data is never consumed without being enqueued.
		 */
		if (reliable_send_window_full(&sess->rel_send))
			break;

		uint8_t tmp[MAX_PKT_SIZE];
		int n = BIO_read(sess->bio_out, tmp, chunk);

		if (n <= 0)
			break;

		int pid = reliable_enqueue(&sess->rel_send, tmp, (size_t)n,
					   P_CONTROL_V1);
		if (pid < 0)
			break;

		send_control_pkt(sess, P_CONTROL_V1, sess->key_id, tmp,
				 (size_t)n, (uint32_t)pid);
	}
}

/* ------------------------------------------------------------------ */
/* Key-method 2: write/read                                             */
/* ------------------------------------------------------------------ */

/*
 * OCC options-string proto token (e.g. "UDPv4", "TCPv4_CLIENT"), reflecting
 * this session's transport, address family and role.  Stock OpenVPN compares
 * it in its options-consistency check, where a TCP client/server pair is
 * treated as consistent; uvpn itself does not validate the peer's copy.  A
 * v4-mapped IPv6 transport address counts as IPv4, as stock reports it.
 */
static const char *occ_proto(const struct session *sess)
{
	const struct sockaddr_in6 *s6 =
		(const struct sockaddr_in6 *)&sess->cfg.peer_addr;
	bool v6 = sess->cfg.peer_addr.ss_family == AF_INET6 &&
		  !IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr);

	if (!sess->cfg.tcp)
		return v6 ? "UDPv6" : "UDPv4";
	if (sess->cfg.is_initiator)
		return v6 ? "TCPv6_CLIENT" : "TCPv4_CLIENT";
	return v6 ? "TCPv6_SERVER" : "TCPv4_SERVER";
}

/*
 * Build and write the key_method_2 TLS payload for this side,
 * wire-identical to stock OpenVPN's key_method_2_write():
 *
 *   [uint32 0][uint8 2]            km2 introducer
 *   [pre_master(48)]               TLS client (initiator) only
 *   [random1(32)][random2(32)]
 *   [len(2,BE)][options_str]       length includes the NUL
 *   [len(2,BE)=0][len(2,BE)=0]     empty username + password
 *   [len(2,BE)][peer_info]         length includes the NUL
 */
/* key_method_2 payload scratch size (both directions) */
#define KM2_BUF 1024

static int km2_write_buf(struct session *sess, uint8_t *buf)
{
	size_t pos = 0;

	/* km2 introducer: literal uint32 zero + key-method byte */
	memset(buf + pos, 0, 4);
	pos += 4;
	buf[pos++] = 0x02;

	/* pre_master (initiator only) and random1/random2: required by the
	 * wire format but unused, as data keys come from the TLS exporter
	 */
	size_t rnd = (sess->cfg.is_initiator ? 48u : 0u) + 32 + 32;

	if (RAND_bytes(buf + pos, (int)rnd) != 1)
		return -1;
	pos += rnd;

	/* Options string: announce AES-256-GCM + DATA_V2.  The proto token
	 * reflects the actual transport/family/role (see occ_proto).
	 */
	char opts[160];

	snprintf(opts, sizeof(opts),
		 "V4,dev-type tun,link-mtu 1549,tun-mtu 1500,proto %s,auth SHA256,keysize 256,key-method 2,tls-client",
		 occ_proto(sess));
	uint16_t opts_len = (uint16_t)(strlen(opts) + 1); /* include NUL */
	uint16_t opts_net = htons(opts_len);

	if (pos + 2 + opts_len > KM2_BUF)
		return -1;
	memcpy(buf + pos, &opts_net, 2);
	pos += 2;
	memcpy(buf + pos, opts, opts_len);
	pos += opts_len;

	/* Username and password (auth-user-pass), length-prefixed with the
	 * NUL included, empty (len 0) when unconfigured.  After the server
	 * pushed an auth-token it replaces the password — and auth-token-user
	 * the username — on every later renegotiation, as in stock.
	 */
	const char *user = sess->auth_token_user_set ? sess->auth_token_user :
						       sess->cfg.auth_user;
	const char *pass = sess->auth_token_set ? sess->auth_token :
						  sess->cfg.auth_pass;

	/* Only a server we pull from gets credentials (stock: auth-user-pass
	 * requires pull) — never a mesh peer, whichever side initiated.
	 * main.c already hands them to pull sessions only; this keeps a
	 * misconfigured caller from leaking them.
	 */
	if (!sess->cfg.pull || !sess->cfg.is_initiator)
		user = pass = NULL;

	for (int cred = 0; cred < 2; cred++) {
		const char *v = cred == 0 ? user : pass;
		uint16_t vlen = v ? (uint16_t)(strlen(v) + 1) : 0;
		uint16_t vnet = htons(vlen);

		if (pos + 2 + vlen > KM2_BUF)
			return -1;
		memcpy(buf + pos, &vnet, 2);
		pos += 2;
		if (vlen) {
			memcpy(buf + pos, v, vlen);
			pos += vlen;
		}
	}

	/*
	 * Peer-info:
	 *   IV_PROTO=174 DATA_V2 (2) + REQUEST_PUSH (4) + TLS_KEY_EXPORT (8) +
	 *                NCP_P2P (32) + CC_EXIT_NOTIFY (128).  TLS_KEY_EXPORT
	 *                is mandatory: data keys come only from the TLS
	 *                exporter.  NCP_P2P makes a stock OpenVPN p2p peer
	 *                negotiate the cipher from IV_CIPHERS and enable
	 *                DATA_V2 with the p2p peer-id; REQUEST_PUSH lets a
	 *                --mode server peer send its PUSH_REPLY without
	 *                waiting for our PUSH_REQUEST; CC_EXIT_NOTIFY
	 *                announces that we understand control-channel EXIT.
	 *                When pulling, DROP NCP_P2P and add AUTH_PENDING_KW
	 *                (16) and DNS_OPTION_V2 (2048) -> 2206: a --mode
	 *                server that sees NCP_P2P
	 *                treats the peer as a point-to-point node ("will not
	 *                negotiate ciphers with this server"), which mis-keys
	 *                the data channel even though the control channel and
	 *                PUSH succeed (observed against OpenVPN Access
	 *                Server); without it we present as a normal pull
	 *                client, and AUTH_PENDING_KW lets the server send
	 *                "AUTH_PENDING,timeout N" for off-band MFA, and
	 *                DNS_OPTION_V2 asks for "dns" rather than
	 *                "dhcp-option" DNS settings.
	 *   IV_ID        the peer-id the remote must stamp on data packets
	 *                sent to us (our locally-chosen DCO peer id);
	 *                uvpn extension, ignored by stock OpenVPN
	 *   IV_UVPN_NCP  (mesh only) we install the cipher IV_CIPHERS
	 *                negotiates; see choose_cipher()
	 *   IV_IPV4/6    our VPN IP, so the remote can install a host route
	 *                and the kernel inner-IP mapping (optional)
	 *   IV_SSO       (pull only) off-band auth methods we can surface:
	 *                a URL for the browser (openurl/webauth) or an inline
	 *                text challenge (crtext, answered via CR_RESPONSE)
	 */
	bool pulling = sess->cfg.pull && sess->cfg.is_initiator;
	char ciphers[64] = "";
	char peerinfo[320];

	for (int i = 0; i < sess->cipher_count; i++)
		snprintf(ciphers + strlen(ciphers),
			 sizeof(ciphers) - strlen(ciphers), "%s%s",
			 i ? ":" : "", data_cipher_name(sess->ciphers[i]));
	int pi = snprintf(peerinfo, sizeof(peerinfo),
			  "IV_VER=2.7.0-micro\nIV_PLAT=linux\nIV_PROTO=%d\n"
			  "IV_CIPHERS=%s\nIV_ID=%u\n",
			  pulling ? 2206 : 174, ciphers, sess->cfg.dco_peer_id);
	if (pi < 0 || (size_t)pi >= sizeof(peerinfo))
		return -1;
	if (pulling) {
		int w = snprintf(peerinfo + pi, sizeof(peerinfo) - (size_t)pi,
				 "IV_SSO=openurl,webauth,crtext\n");
		if (w < 0 || (size_t)(pi + w) >= sizeof(peerinfo))
			return -1;
		pi += w;
	}
	if (!pulling) {
		int w = snprintf(peerinfo + pi, sizeof(peerinfo) - (size_t)pi,
				 "IV_UVPN_NCP=1\n");
		if (w < 0 || (size_t)(pi + w) >= sizeof(peerinfo))
			return -1;
		pi += w;
	}
	if (sess->cfg.local_vpn_ip4) {
		int w = snprintf(peerinfo + pi, sizeof(peerinfo) - (size_t)pi,
				 "IV_IPV4=%s\n", sess->cfg.local_vpn_ip4);
		if (w < 0 || (size_t)(pi + w) >= sizeof(peerinfo))
			return -1;
		pi += w;
	}
	if (sess->cfg.local_vpn_ip6) {
		int w = snprintf(peerinfo + pi, sizeof(peerinfo) - (size_t)pi,
				 "IV_IPV6=%s\n", sess->cfg.local_vpn_ip6);
		if (w < 0 || (size_t)(pi + w) >= sizeof(peerinfo))
			return -1;
		pi += w;
	}

	uint16_t pi_len = (uint16_t)(pi + 1); /* include NUL */
	uint16_t pi_net = htons(pi_len);

	if (pos + 2 + pi_len > KM2_BUF)
		return -1;
	memcpy(buf + pos, &pi_net, 2);
	pos += 2;
	memcpy(buf + pos, peerinfo, pi_len);
	pos += pi_len;

	int ret = SSL_write(sess->ssl, buf, (int)pos);

	return (ret > 0) ? 0 : -1;
}

/* km2_write - send our key_method_2 payload; the scratch buffer holds
 * the credentials, so it is wiped on every path. */
static int km2_write(struct session *sess)
{
	uint8_t buf[KM2_BUF];
	int ret = km2_write_buf(sess, buf);

	OPENSSL_cleanse(buf, sizeof(buf));
	return ret;
}

/*
 * Extract the value of a "KEY=" line from a peer-info blob.
 *
 * @pi / @pi_len: the blob (newline-separated KEY=VALUE entries, not
 *                necessarily NUL-terminated — every access is bounded)
 * @key:          including the '=' sign, e.g. "IV_ID="
 * @val / @val_max: output buffer; value is NUL-terminated on success
 *
 * Returns true when the key was found and fits @val.
 */
static bool peerinfo_get(const uint8_t *pi, size_t pi_len, const char *key,
			 char *val, size_t val_max)
{
	size_t klen = strlen(key);
	size_t i = 0;

	while (i < pi_len) {
		/* Does this line start with @key? */
		if (pi_len - i > klen && memcmp(pi + i, key, klen) == 0) {
			i += klen;
			size_t v = 0;

			while (i < pi_len && pi[i] != '\n' && pi[i] != '\0') {
				if (v + 1 >= val_max)
					return false; /* value too long */
				val[v++] = (char)pi[i++];
			}
			val[v] = '\0';
			return v > 0;
		}
		/* Skip to the next line */
		while (i < pi_len && pi[i] != '\n')
			i++;
		if (i < pi_len)
			i++; /* skip the '\n' itself */
	}
	return false;
}

/* km2_read() return codes */
#define KM2_OK 0 /* parsed successfully                       */
#define KM2_ERR -1 /* fatal: malformed payload or TLS error     */
#define KM2_WANT_MORE -2 /* no/partial data yet — retry later         */

/* VPN IPs a peer claims in-band (IV_IPV4 / IV_IPV6) */
struct vpn_claim {
	bool has4, has6;
	struct in_addr a4;
	struct in6_addr a6;
};

static bool vpn4_routable(const struct in_addr *a)
{
	uint8_t b0 = ((const uint8_t *)&a->s_addr)[0];

	/* 0/8 "this network", 127/8 loopback, 224/4 multicast, 240/4
	 * reserved and limited broadcast
	 */
	return b0 != 0 && b0 != 127 && b0 < 224;
}

static bool vpn6_routable(const struct in6_addr *a)
{
	return !IN6_IS_ADDR_UNSPECIFIED(a) && !IN6_IS_ADDR_LOOPBACK(a) &&
	       !IN6_IS_ADDR_MULTICAST(a) && !IN6_IS_ADDR_LINKLOCAL(a) &&
	       !IN6_IS_ADDR_V4MAPPED(a);
}

static bool addr_is(int af, const void *addr, const char *str)
{
	uint8_t buf[16];

	return str && inet_pton(af, str, buf) == 1 &&
	       memcmp(buf, addr, af == AF_INET ? 4 : 16) == 0;
}

/*
 * Vet the VPN IPs a peer claims in-band before anything is installed for
 * them: each one becomes a host route on our tun and the peer's inner
 * address in the data plane, so an authenticated but hostile peer could
 * otherwise pull arbitrary traffic to itself (8.8.8.8, our resolver,
 * another peer's address).
 *
 * - never a non-unicast/special address, nor one of our own;
 * - if the matched <peer> pins its VPN IP(s) ('vpn-ip'),
 *   the pins are authoritative (WireGuard AllowedIPs style): a claim must
 *   equal the pin of its family, a family without a pin cannot be
 *   claimed, and a pinned address the peer does not announce is adopted.
 *
 * Uniqueness across sessions, and the pins and iroutes of the other
 * <peer>s (a dialed session knows its own <peer> only), are enforced by the owner's
 * pre_activate hook.  Returns 0, or -1 (logged) to fail the negotiation.
 */
static int vpn_claim_resolve(struct session *sess, struct vpn_claim *c)
{
	char s[INET6_ADDRSTRLEN];

	if (c->has4 &&
	    (!vpn4_routable(&c->a4) ||
	     addr_is(AF_INET, &c->a4, sess->cfg.local_vpn_ip4))) {
		plogmsg(sess->log_name, "peer claims unacceptable VPN IP %s\n",
			inet_ntop(AF_INET, &c->a4, s, sizeof(s)));
		return -1;
	}
	if (c->has6 &&
	    (!vpn6_routable(&c->a6) ||
	     addr_is(AF_INET6, &c->a6, sess->cfg.local_vpn_ip6))) {
		plogmsg(sess->log_name, "peer claims unacceptable VPN IP %s\n",
			inet_ntop(AF_INET6, &c->a6, s, sizeof(s)));
		return -1;
	}

	const struct peer_id *pe = NULL;

	if (sess->matched_peer_name[0])
		for (int i = 0;
		     sess->cfg.peer_count && i < *sess->cfg.peer_count; i++)
			if (!strcmp(sess->cfg.peers[i].name,
				    sess->matched_peer_name)) {
				pe = &sess->cfg.peers[i];
				break;
			}
	if (!pe || (!pe->vpn_ip4 && !pe->vpn_ip6))
		return 0; /* nothing pinned */

	if ((c->has4 && !addr_is(AF_INET, &c->a4, pe->vpn_ip4)) ||
	    (c->has6 && !addr_is(AF_INET6, &c->a6, pe->vpn_ip6))) {
		plogmsg(sess->log_name,
			"peer claims a VPN IP not pinned to <peer> '%s'\n",
			pe->name);
		return -1;
	}
	if (!c->has4 && pe->vpn_ip4)
		c->has4 = inet_pton(AF_INET, pe->vpn_ip4, &c->a4) == 1;
	if (!c->has6 && pe->vpn_ip6)
		c->has6 = inet_pton(AF_INET6, pe->vpn_ip6, &c->a6) == 1;
	return 0;
}

static bool cipher_in(const ldco_cipher_t *list, int n, ldco_cipher_t c)
{
	for (int i = 0; i < n; i++)
		if (list[i] == c)
			return true;
	return false;
}

/*
 * Take the peer's IV_CIPHERS from peer-info @pi (@pi_len bytes) and, but
 * from a server we pull from (it pushes its choice), choose the data
 * cipher as a stock p2p peer does: the TLS server's first that the TLS
 * client offers too. A peer that names none is taken to offer
 * AES-256-GCM, and so is a uvpn peer (IV_ID) without IV_UVPN_NCP: an older
 * one, which offers ChaCha20-Poly1305 but always installs AES-256-GCM.
 * Returns 0, or -1 if there is no cipher in common.
 */
static int choose_cipher(struct session *sess, const uint8_t *pi, size_t pi_len)
{
	char list[1024];
	const ldco_cipher_t *srv, *cli;
	int nsrv, ncli;
	char val[64];
	bool aes_only = peerinfo_get(pi, pi_len, "IV_ID=", val, sizeof(val)) &&
			!peerinfo_get(pi, pi_len, "IV_UVPN_NCP=", val,
				      sizeof(val));

	if (!aes_only &&
	    peerinfo_get(pi, pi_len, "IV_CIPHERS=", list, sizeof(list))) {
		sess->peer_cipher_count =
			data_ciphers_from_peer(list, sess->peer_ciphers);
	} else {
		sess->peer_ciphers[0] = LDCO_CIPHER_AES_GCM;
		sess->peer_cipher_count = 1;
	}
	if (sess->cfg.pull && sess->cfg.is_initiator)
		return 0;

	if (SSL_is_server(sess->ssl)) {
		srv = sess->ciphers, nsrv = sess->cipher_count;
		cli = sess->peer_ciphers, ncli = sess->peer_cipher_count;
	} else {
		srv = sess->peer_ciphers, nsrv = sess->peer_cipher_count;
		cli = sess->ciphers, ncli = sess->cipher_count;
	}
	for (int i = 0; i < nsrv; i++)
		if (cipher_in(cli, ncli, srv[i])) {
			sess->cipher = srv[i];
			return 0;
		}
	plogmsg(sess->log_name,
		"no data cipher in common with the peer (data-ciphers)\n");
	return -1;
}

/*
 * Read and parse the key_method_2 payload from the peer (the stock
 * OpenVPN wire format documented at km2_write()).
 *
 * Extracts the IV_ID / IV_PROTO / IV_IPV4 / IV_IPV6 peer-info variables.
 *
 * Returns KM2_OK, KM2_WANT_MORE (the peer's km2 hasn't arrived yet), or
 * KM2_ERR.  WANT_MORE is decided here, at the SSL_read() call, with that
 * call's own return value (the only correct input to SSL_get_error()).
 */
static int km2_read_buf(struct session *sess, uint8_t *buf)
{
	int ret = SSL_read(sess->ssl, buf, KM2_BUF);

	if (ret <= 0) {
		int err = SSL_get_error(sess->ssl, ret);

		return (err == SSL_ERROR_WANT_READ ||
			err == SSL_ERROR_WANT_WRITE) ?
			       KM2_WANT_MORE :
			       KM2_ERR;
	}
	size_t n = (size_t)ret;

	/* introducer + (pre_master when the peer is the TLS client) + r1/r2 */
	if (n < 5 + (sess->cfg.is_initiator ? 0u : 48u) + 32 + 32 + 2)
		return -1;

	/* km2 introducer: uint32 zero + key-method 2 */
	if (buf[0] || buf[1] || buf[2] || buf[3] || buf[4] != 0x02)
		return -1;
	size_t pos = 5;

	/* pre_master (sent by the TLS client only) and random1/random2:
	 * unused, data keys come from the TLS exporter
	 */
	pos += (sess->cfg.is_initiator ? 0u : 48u) + 32 + 32;

	/* Options string: length-prefixed; skip (not validated) */
	if (pos + 2 > n)
		return -1;
	uint16_t opts_len;

	memcpy(&opts_len, buf + pos, 2);
	pos += 2;
	opts_len = ntohs(opts_len);
	if (opts_len > n - pos)
		return -1;
	pos += opts_len;

	/* Username and password: length-prefixed, empty (len 0, or just the
	 * NUL) unless the peer uses auth-user-pass, which we never verify.  A
	 * peer that sends them anyway is leaking a secret meant for a server:
	 * say so (without logging it).
	 */
	/* A message that ends early is tolerated; it simply announces
	 * nothing, and the checks below still apply.
	 */
	bool truncated = false;

	for (int i = 0; i < 2 && !truncated; i++) {
		if (pos + 2 > n) {
			truncated = true;
			break;
		}
		uint16_t l;

		memcpy(&l, buf + pos, 2);
		pos += 2;
		l = ntohs(l);
		if (l > n - pos)
			return -1;
		if (i == 0 && l > 1 && buf[pos])
			plogmsg(sess->log_name,
				"peer sent auth-user-pass credentials (ignored)\n");
		pos += l;
	}

	/* Peer-info: length-prefixed KEY=VALUE blob, possibly absent */
	const uint8_t *pi = buf;
	uint16_t pi_len = 0;

	if (!truncated && pos + 2 <= n) {
		memcpy(&pi_len, buf + pos, 2);
		pos += 2;
		pi_len = ntohs(pi_len);
		if (pi_len > n - pos)
			return -1;
		pi = buf + pos;
	}
	char val[64];

	/* IV_ID: the peer-id to stamp on data packets we send to this peer */
	if (peerinfo_get(pi, pi_len, "IV_ID=", val, sizeof(val))) {
		char *end;
		unsigned long id = strtoul(val, &end, 10);

		if (*end != '\0' || id > 16777215) {
			plogmsg(sess->log_name,
				"peer sent invalid IV_ID '%s'\n", val);
			return -1;
		}
		sess->peer_tx_id = (uint32_t)id;
		sess->peer_tx_id_set = true;
	}

	/* IV_PROTO: data keys come only from the TLS exporter, so a p2p peer
	 * must announce EKM on the initial negotiation; a pulled server
	 * confirms it in its PUSH_REPLY instead
	 */
	if (!(sess->cfg.pull && sess->cfg.is_initiator) && !sess->rekeying) {
		const unsigned long need = IV_PROTO_NCP_P2P |
					   IV_PROTO_TLS_KEY_EXPORT;

		if (!peerinfo_get(pi, pi_len, "IV_PROTO=", val, sizeof(val)) ||
		    (strtoul(val, NULL, 10) & need) != need) {
			plogmsg(sess->log_name,
				"peer did not announce p2p NCP with TLS-EKM, refusing\n");
			return -1;
		}
	}

	/* IV_CIPHERS: the data cipher, chosen once, as a stock peer does */
	if (!sess->rekeying && choose_cipher(sess, pi, pi_len) < 0)
		return -1;

	/* IV_IPV4 / IV_IPV6: the peer's VPN IP (string form kept in
	 * canonical inet_ntop spelling, for route add/del commands)
	 */
	struct vpn_claim c = { 0 };

	if (peerinfo_get(pi, pi_len, "IV_IPV4=", val, sizeof(val))) {
		if (inet_pton(AF_INET, val, &c.a4) != 1) {
			plogmsg(sess->log_name,
				"peer sent invalid IV_IPV4 '%s'\n", val);
			return -1;
		}
		c.has4 = true;
	}
	if (peerinfo_get(pi, pi_len, "IV_IPV6=", val, sizeof(val))) {
		if (inet_pton(AF_INET6, val, &c.a6) != 1) {
			plogmsg(sess->log_name,
				"peer sent invalid IV_IPV6 '%s'\n", val);
			return -1;
		}
		c.has6 = true;
	}
	if (vpn_claim_resolve(sess, &c) < 0)
		return -1;

	if (sess->rekeying) {
		/* the addresses (and routes) granted on the initial
		 * negotiation stay; a peer may not move them mid-session
		 */
		if (c.has4 != sess->peer_vpn4_announced ||
		    c.has6 != sess->peer_vpn6_announced ||
		    (c.has4 && memcmp(&c.a4, &sess->peer_vpn4, 4)) ||
		    (c.has6 && memcmp(&c.a6, &sess->peer_vpn6, 16))) {
			plogmsg(sess->log_name,
				"peer changed its VPN IP on rekey, dropping\n");
			return -1;
		}
		return 0;
	}

	if (c.has4) {
		sess->peer_vpn4 = c.a4;
		inet_ntop(AF_INET, &sess->peer_vpn4, sess->peer_vpn4_str,
			  sizeof(sess->peer_vpn4_str));
		sess->peer_vpn4_set = true;
		sess->peer_vpn4_announced = true;
	}
	if (c.has6) {
		sess->peer_vpn6 = c.a6;
		inet_ntop(AF_INET6, &sess->peer_vpn6, sess->peer_vpn6_str,
			  sizeof(sess->peer_vpn6_str));
		sess->peer_vpn6_set = true;
		sess->peer_vpn6_announced = true;
	}

	return 0;
}

/* km2_read - read the peer's key_method_2 payload (see km2_read_buf);
 * the scratch buffer may hold the peer's credentials, wiped on every
 * path. */
static int km2_read(struct session *sess)
{
	uint8_t buf[KM2_BUF];
	int ret = km2_read_buf(sess, buf);

	OPENSSL_cleanse(buf, sizeof(buf));
	return ret;
}

/* ------------------------------------------------------------------ */
/* Managed-tun source-NAT (multi-server on an embedder-owned device)    */
/* ------------------------------------------------------------------ */

/*
 * An embedder's tun (Android's VpnService) carries a single address per
 * family and cannot express a per-route source (unlike the daemon's
 * `ip route ... src`), so the OS sources every packet from that one address.
 * For a pull session that means a server would drop our traffic (wrong inner
 * source).  So EVERY server's traffic is source-NAT'd from the tun's address
 * to that server's own pushed address (ldco_peer_set_snat): TX rewrites the
 * source, RX the destination back.  The tun's address is the static
 * (mesh) one when configured, which mesh peers then see as is, else a fixed
 * placeholder (never on the wire): either way all servers are symmetric, so
 * removing any one live leaves the others intact.  Only in managed-tun mode:
 * the daemon uses per-route src hints and ldco_peer_set_snat is a no-op on
 * the kernel backend.
 */
static void session_apply_snat(struct session *sess)
{
	if (!platform_is_managed_tun())
		return;

	if (sess->addr4_pushed && sess->cfg.tun_addr4) {
		struct in_addr t, a;

		if (inet_pton(AF_INET, sess->cfg.tun_addr4, &t) == 1 &&
		    inet_pton(AF_INET, sess->pushed_addr4, &a) == 1)
			ldco_peer_set_snat(sess->cfg.dco, sess->cfg.dco_peer_id,
					  AF_INET, &t, &a);
	}
	if (sess->addr6_pushed && sess->cfg.tun_addr6) {
		struct in6_addr t, a;

		if (inet_pton(AF_INET6, sess->cfg.tun_addr6, &t) == 1 &&
		    inet_pton(AF_INET6, sess->pushed_addr6, &a) == 1)
			ldco_peer_set_snat(sess->cfg.dco, sess->cfg.dco_peer_id,
					  AF_INET6, &t, &a);
	}
}

/* Whether the peer of @sess serves network @r: it has a VPN address of
 * its family, by which its traffic is routed to it
 */
bool session_iroute_routable(const struct session *sess,
			     const struct peer_iroute *r)
{
	return r->fam == AF_INET ? sess->peer_vpn4_set : sess->peer_vpn6_set;
}

/* Map the @n networks @list behind the peer of @sess to it in the data
 * plane, or take them away (@add false); a no-op on the kernel backend,
 * which routes by the system table
 */
static void iroutes_to_dco(struct session *sess,
			   const struct peer_iroute *list, int n, bool add)
{
	for (int i = 0; i < n; i++) {
		const struct peer_iroute *r = &list[i];
		const struct in_addr *d4 = NULL;
		const struct in6_addr *d6 = NULL;
		int ret;

		if (!session_iroute_routable(sess, r))
			continue;
		if (r->fam == AF_INET)
			d4 = (const struct in_addr *)r->net;
		else
			d6 = (const struct in6_addr *)r->net;
		ret = add ? ldco_route_add(sess->cfg.dco, sess->cfg.dco_peer_id,
					  d4, d6, r->prefix) :
			    ldco_route_del(sess->cfg.dco, sess->cfg.dco_peer_id,
					  d4, d6, r->prefix);
		if (ret < 0 && !(ret == -ENOENT && !add))
			plogmsg(sess->log_name, "iroute %s/%d: %s: %s\n",
				r->dst, r->prefix,
				add ? "cannot add" : "cannot remove",
				strerror(-ret));
	}
}

static bool iroute_listed(const struct peer_iroute *r,
			  const struct peer_iroute *list, int n)
{
	for (int i = 0; i < n; i++)
		if (list[i].fam == r->fam && list[i].prefix == r->prefix &&
		    !memcmp(list[i].net, r->net, sizeof(r->net)))
			return true;
	return false;
}

bool session_set_iroutes(struct session *sess, const struct peer_iroute *r,
			 int n, struct peer_iroute *gone, int *ngone)
{
	bool changed = n != sess->iroute_count;

	*ngone = 0;
	for (int i = 0; i < sess->iroute_count; i++)
		if (!iroute_listed(&sess->iroutes[i], r, n)) {
			gone[(*ngone)++] = sess->iroutes[i];
			changed = true;
		}
	if (!changed)
		return false;
	/* the new ones only: the others are in already */
	for (int i = 0; sess->dco_peer_registered && i < n; i++)
		if (!iroute_listed(&r[i], sess->iroutes, sess->iroute_count))
			iroutes_to_dco(sess, &r[i], 1, true);
	memcpy(sess->iroutes, r, n * sizeof(*r));
	sess->iroute_count = n;
	return true;
}

void session_drop_iroutes(struct session *sess, const struct peer_iroute *gone,
			  int ngone)
{
	if (sess->dco_peer_registered)
		iroutes_to_dco(sess, gone, ngone, false);
}

/* ------------------------------------------------------------------ */
/* Key installation into DCO                                            */
/* ------------------------------------------------------------------ */

static int install_keys(struct session *sess)
{
	uint8_t key_mat[KEY_MATERIAL_LEN];

	/*
	 * Interop fallbacks for peers that are not uvpn — i.e. announce no
	 * IV_ID / IV_IPV4 in their peer-info, like stock OpenVPN in p2p
	 * mode:
	 *
	 * - peer-id: a stock p2p peer ignores our IV_ID and stamps the p2p
	 *   peer-id derived from the TLS exporter on its DATA_V2 packets, so
	 *   match that id on RX (kernel rx_id) and stamp it on our packets
	 *   too.  The local dco_peer_id stays our own unique handle.
	 * - VPN IP: taken from the optional second --ifconfig argument
	 *   (OpenVPN p2p "--ifconfig local remote" semantics) so that the
	 *   kernel inner-IP mapping and the host route can be installed.
	 */
	if (!sess->dco_peer_registered && !sess->peer_tx_id_set) {
		uint8_t eid[3];
		uint32_t id;

		if (SSL_export_keying_material(sess->ssl, eid, sizeof(eid),
					       EKM_LABEL_P2P_PEER_ID,
					       strlen(EKM_LABEL_P2P_PEER_ID),
					       NULL, 0, 0) != 1) {
			plogmsg(sess->log_name,
				"TLS export of the p2p peer-id failed\n");
			return -1;
		}
		id = ((uint32_t)eid[0] << 16) | ((uint32_t)eid[1] << 8) | eid[2];
		plogmsg(sess->log_name,
			"peer %u announced no IV_ID — assuming stock OpenVPN p2p, using peer-id 0x%06x\n",
			sess->cfg.dco_peer_id, id);
		sess->peer_tx_id = id;
		sess->peer_tx_id_set = true;
		sess->peer_rx_id = id;
		sess->peer_rx_id_set = true;
	}
	if (!sess->peer_vpn4_set && sess->cfg.static_peer_vpn4 &&
	    inet_pton(AF_INET, sess->cfg.static_peer_vpn4, &sess->peer_vpn4) ==
		    1) {
		inet_ntop(AF_INET, &sess->peer_vpn4, sess->peer_vpn4_str,
			  sizeof(sess->peer_vpn4_str));
		sess->peer_vpn4_set = true;
	}
	if (!sess->peer_vpn6_set && sess->cfg.static_peer_vpn6 &&
	    inet_pton(AF_INET6, sess->cfg.static_peer_vpn6, &sess->peer_vpn6) ==
		    1) {
		inet_ntop(AF_INET6, &sess->peer_vpn6, sess->peer_vpn6_str,
			  sizeof(sess->peer_vpn6_str));
		sess->peer_vpn6_set = true;
	}

	if (SSL_export_keying_material(sess->ssl, key_mat, sizeof(key_mat),
				       EKM_LABEL_DATA_KEYS,
				       strlen(EKM_LABEL_DATA_KEYS), NULL, 0,
				       0) != 1) {
		plogmsg(sess->log_name, "TLS export of the data keys failed\n");
		return -1;
	}
	plogmsg(sess->log_name, "data keys from TLS-EKM, %s\n",
		data_cipher_name(sess->cipher));

	uint8_t enc_key[CIPHER_KEY_LEN], enc_nonce[NONCE_TAIL_LEN];
	uint8_t dec_key[CIPHER_KEY_LEN], dec_nonce[NONCE_TAIL_LEN];

	key_material_split(key_mat, !sess->cfg.is_initiator, enc_key, enc_nonce,
			   dec_key, dec_nonce);

	/* Register the peer with DCO if not done yet */
	if (!sess->dco_peer_registered) {
		if (!sess->peer_vpn4_set && !sess->peer_vpn6_set)
			plogmsg(sess->log_name,
				"peer %u announced no VPN IP — no data-plane reachability (MP mode routes by inner IP)\n",
				sess->cfg.dco_peer_id);

		uint32_t tx_id = sess->peer_tx_id_set ? sess->peer_tx_id :
							sess->cfg.dco_peer_id;
		uint32_t rx_id = sess->peer_rx_id_set ? sess->peer_rx_id :
							sess->cfg.dco_peer_id;
		const struct in_addr *vpn4 =
			sess->peer_vpn4_set ? &sess->peer_vpn4 : NULL;
		const struct in6_addr *vpn6 =
			sess->peer_vpn6_set ? &sess->peer_vpn6 : NULL;
		int ret;

		/* local addr NULL: let the kernel pick.  TCP: the connection
		 * gives the remote (the kernel rejects a remote address on a
		 * TCP peer and udco does not need one).  UDP: the remote is
		 * the peer's address.
		 */
		ret = ldco_new_peer(
			sess->cfg.dco, sess->cfg.dco_peer_id, tx_id, rx_id,
			sess->cfg.sock, NULL,
			sess->cfg.tcp ?
				NULL :
				(const struct sockaddr *)&sess->cfg.peer_addr,
			vpn4, vpn6);
		if (ret == -EOPNOTSUPP && rx_id != sess->cfg.dco_peer_id) {
			plogmsg(sess->log_name,
				"peer-id %u needs an ovpn module with rx_id "
				"support, which mainline lacks: load one, or "
				"set LIBDCO_BACKEND=userspace; "
				"not reconnecting\n",
				rx_id);
			sess->no_reconnect = true;
			return -1;
		}
		if (ret < 0) {
			plogmsg(sess->log_name, "ldco_new_peer failed: %s\n",
				strerror(-ret));
			return -1;
		}
		sess->dco_peer_registered = true;

		/* a server we pulled routes every address when alone */
		if (sess->cfg.pull && sess->cfg.is_initiator)
			ldco_peer_set_router(sess->cfg.dco,
					     sess->cfg.dco_peer_id, 1);

		/* Managed-tun multi-server: map this session's assigned address
		 * onto the device's single canonical one in the data plane.
		 */
		session_apply_snat(sess);
	}

	/* Install the keys.  The initial negotiation fills the primary slot
	 * directly; a renegotiation stages the new key in the secondary slot
	 * and atomically swaps it in — the old key then keeps decrypting
	 * in-flight packets from the secondary slot until the next rekey
	 * overwrites it (data packets carry the key_id, so the kernel picks
	 * the right key on RX).
	 */
	ldco_key_slot_t slot = sess->rekeying ? LDCO_KEY_SLOT_SECONDARY :
					       LDCO_KEY_SLOT_PRIMARY;
	int ret = ldco_new_key(sess->cfg.dco, sess->cfg.dco_peer_id,
			       sess->key_id, slot, sess->cipher, enc_key,
			       CIPHER_KEY_LEN, enc_nonce, dec_key,
			       CIPHER_KEY_LEN, dec_nonce);
	if (ret < 0) {
		plogmsg(sess->log_name, "ldco_new_key failed: %s\n",
			strerror(-ret));
		return -1;
	}
	if (sess->rekeying) {
		ret = ldco_swap_keys(sess->cfg.dco, sess->cfg.dco_peer_id);
		if (ret < 0) {
			plogmsg(sess->log_name, "ldco_swap_keys failed: %s\n",
				strerror(-ret));
			return -1;
		}
	}

	/* The data plane first: tell it which subnets this peer serves (a
	 * no-op on the kernel backend, which uses the FIB), then the system's
	 * routes go in with the session's network settings, below.
	 */
	for (int i = 0; i < sess->pushed_route_count; i++) {
		struct pushed_route *r = &sess->pushed_routes[i];
		bool v6 = strchr(r->dst, ':') != NULL;
		struct in_addr d4;
		struct in6_addr d6;

		if (v6 && inet_pton(AF_INET6, r->dst, &d6) == 1)
			ldco_route_add(sess->cfg.dco, sess->cfg.dco_peer_id,
				      NULL, &d6, r->prefix);
		else if (!v6 && inet_pton(AF_INET, r->dst, &d4) == 1)
			ldco_route_add(sess->cfg.dco, sess->cfg.dco_peer_id, &d4,
				      NULL, r->prefix);
	}
	iroutes_to_dco(sess, sess->iroutes, sess->iroute_count, true);

	/* redirect-gateway: a default route per requested family (IPv4 by
	 * default, IPv6 with the "ipv6" flag, IPv4 dropped by "!ipv4"),
	 * gated on actually having an address of that family.
	 */
	bool rg4 = sess->redirect_gw4 && sess->addr4_pushed;
	bool rg6 = sess->redirect_gw6 && sess->addr6_pushed;

	if (rg4 || rg6) {
		if (rg4) {
			struct in_addr any4 = { 0 };

			ldco_route_add(sess->cfg.dco, sess->cfg.dco_peer_id,
				      &any4, NULL, 0);
		}
		if (rg6) {
			struct in6_addr any6 = { 0 };

			ldco_route_add(sess->cfg.dco, sess->cfg.dco_peer_id,
				      NULL, &any6, 0);
		}
	}

	/* Once: the session's addresses, routes and DNS go into the network
	 * settings.  A failure fails the session, whose teardown takes them
	 * out again.
	 */
	if (!sess->net_order) {
		static uint64_t order;

		sess->net_order = ++order;
		if (sess->cfg.net_changed &&
		    sess->cfg.net_changed(sess, sess->cfg.hook_arg) < 0) {
			sess->net_order = 0;
			return -1;
		}
	}

	return 0;
}

/* ------------------------------------------------------------------ */
/* Activation: install keys + keepalive, enter ACTIVE                   */
/* ------------------------------------------------------------------ */

static int session_activate(struct session *sess)
{
	if (!sess->rekeying && sess->cfg.pre_activate &&
	    sess->cfg.pre_activate(sess, sess->cfg.hook_arg) < 0)
		return -1;

	if (install_keys(sess) < 0)
		return -1;

	/* Configure DCO keepalive */
	ldco_set_peer(sess->cfg.dco, sess->cfg.dco_peer_id,
		     sess->cfg.keepalive_interval, sess->cfg.keepalive_timeout,
		     0);

	sess->state = SESS_ACTIVE;
	sess->keys_installed_at = now_secs();
	if (!sess->up_since)
		sess->up_since = sess->keys_installed_at;
	trace("STATE: -> ACTIVE (keys installed, key_id %u)", sess->key_id);
	if (sess->rekeying) {
		sess->rekeying = false;
		plogmsg(sess->log_name,
			"peer %u rekey complete (key_id %u, %s)\n",
			sess->cfg.dco_peer_id, sess->key_id, sess->cfg.ifname);
	} else {
		plogmsg(sess->log_name, "data channel active (%s)\n",
			sess->cfg.ifname);
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* Pull mode: PUSH_REQUEST / PUSH_REPLY (OpenVPN --mode server)         */
/* ------------------------------------------------------------------ */

static void send_push_request(struct session *sess)
{
	/* NUL-terminated, exactly as stock clients send it */
	if (SSL_write(sess->ssl, "PUSH_REQUEST", 13) > 0) {
		flush_tls_output(sess);
		trace("TX PUSH_REQUEST");
	}
	sess->last_push_req = now_secs();
}

/*
 * crtext (off-band MFA): send the user's challenge response as the control
 * message CR_RESPONSE,<base64(text)>, exactly as stock OpenVPN's management
 * "cr-response" does.  Fire-and-forget: the session stays in
 * SESS_AUTH_PENDING waiting for the server's PUSH_REPLY/AUTH_FAILED.
 */
int session_send_cr_response(struct session *sess, const char *text)
{
	size_t tlen = strlen(text);

	if (!sess->cr_pending)
		return -1; /* no challenge outstanding */
	if (tlen > 512)
		return -1; /* a challenge answer is a short code/string */

	char out[768];
	int pfx = snprintf(out, sizeof(out), "CR_RESPONSE,");
	/* EVP_EncodeBlock writes base64 + NUL and returns the length sans NUL */
	int b64 = EVP_EncodeBlock((uint8_t *)(out + pfx),
				  (const uint8_t *)text, (int)tlen);

	/* include the NUL, as for other ctrl msgs */
	bool sent = b64 >= 0 && SSL_write(sess->ssl, out, pfx + b64 + 1) > 0;

	/* the answer in base64 is still the answer */
	OPENSSL_cleanse(out, sizeof(out));
	if (!sent)
		return -1;
	flush_tls_output(sess);
	sess->cr_pending = false;
	plogmsg(sess->log_name, "sent challenge response\n");
	trace("TX CR_RESPONSE");
	return 0;
}

/* Dotted-quad netmask to prefix length; -1 if not a valid netmask */
static int netmask_to_prefix(const char *mask)
{
	struct in_addr a;

	if (inet_pton(AF_INET, mask, &a) != 1)
		return -1;

	uint32_t m = ntohl(a.s_addr);
	int p = 0;

	while (p < 32 && (m & 0x80000000u)) {
		m <<= 1;
		p++;
	}
	return m == 0 ? p : -1;
}

/* Record a pulled local VPN address, which the network settings carry
 * while the session is up.  @v6 selects the family slot (a server may
 * push both an IPv4 and an IPv6 address).
 */
static void pull_set_addr(struct session *sess, bool v6, const char *addr,
			  int prefix)
{
	if (prefix < 0 || prefix > (v6 ? 128 : 32)) {
		plogmsg(sess->log_name,
			"pull: ignoring pushed address '%s/%d'\n", addr,
			prefix);
		return;
	}
	if (v6) {
		snprintf(sess->pushed_addr6, sizeof(sess->pushed_addr6), "%s",
			 addr);
		sess->pushed_prefix6 = prefix;
		sess->addr6_pushed = true;
	} else {
		snprintf(sess->pushed_addr4, sizeof(sess->pushed_addr4), "%s",
			 addr);
		sess->pushed_prefix4 = prefix;
		sess->addr4_pushed = true;
	}
}

/*
 * Apply the option list of a PUSH_REPLY (the part after "PUSH_REPLY,",
 * comma-separated).  Only what uvpn needs is understood — everything
 * else is ignored:
 *
 *   ifconfig IP NETMASK            our assigned VPN IPv4 (subnet topology)
 *   ifconfig-ipv6 ADDR/PLEN [PEER] our assigned VPN IPv6 (+ server's)
 *   peer-id N                      the DATA_V2 peer-id, stamped in both
 *                                  directions (RX lookup id and TX id)
 *   cipher NAME                    one of data-ciphers
 *   route-gateway IP               the server's VPN IPv4: kernel inner
 *                                  route + host route target
 *   route-ipv6-gateway IP          the server's VPN IPv6 (same purpose)
 *   ping N / ping-restart N        server keepalive; overrides ours
 *
 * peer-id and at least one ifconfig (v4 or v6) are required: without
 * them there is no data plane.  Returns 0 on success, -1 on a fatal
 * problem.
 */
/* Queue a pushed route for installation alongside the data channel */
static void pull_add_route(struct session *sess, const char *dst, int prefix)
{
	struct in_addr a4;
	struct in6_addr a6;

	if (prefix < 0 || sess->pushed_route_count >= MAX_PUSHED_ROUTES ||
	    (!(inet_pton(AF_INET, dst, &a4) == 1 && prefix <= 32) &&
	     !(inet_pton(AF_INET6, dst, &a6) == 1 && prefix <= 128))) {
		plogmsg(sess->log_name,
			"pull: ignoring unusable pushed route '%s/%d'\n", dst,
			prefix);
		return;
	}

	struct pushed_route *r =
		&sess->pushed_routes[sess->pushed_route_count++];

	snprintf(r->dst, sizeof(r->dst), "%s", dst);
	r->prefix = prefix;
}

/*
 * Use a pushed DNS server, "A", "A:port" or "[A6]:port", for @domains
 * ("" for all names).  False if it is unusable.
 */
static bool pull_add_dns(struct session *sess, const char *spec,
			 const char *domains)
{
	char addr[INET6_ADDRSTRLEN + 8], canon[INET6_ADDRSTRLEN];
	const char *port = NULL;
	uint8_t bin[sizeof(struct in6_addr)];
	struct pushed_dns *g;
	int af = AF_INET, total = 0;
	char *c;

	if (strlen(spec) >= sizeof(addr))
		goto bad;
	snprintf(addr, sizeof(addr), "%s", spec);
	if (addr[0] == '[' && (c = strchr(addr, ']'))) {
		*c = '\0';
		if (c[1] == ':')
			port = spec + (c - addr) + 2;
		memmove(addr, addr + 1, strlen(addr + 1) + 1);
	} else if ((c = strchr(addr, ':')) && !strchr(c + 1, ':')) {
		*c = '\0';
		port = spec + (c - addr) + 1;
	}
	if (inet_pton(AF_INET, addr, bin) != 1) {
		af = AF_INET6;
		if (inet_pton(AF_INET6, addr, bin) != 1)
			goto bad;
	}
	/* in canonical form, so that a server pushed twice is seen */
	inet_ntop(af, bin, canon, sizeof(canon));
	for (int i = 0; i < sess->pushed_dns_count; i++) {
		g = &sess->pushed_dns[i];
		for (int j = 0; j < g->count; j++)
			if (!strcmp(g->addr[j], canon))
				return true;
		total += g->count;
	}
	if (total == MAX_PUSHED_DNS) {
		plogmsg(sess->log_name,
			"pull: too many DNS servers, ignoring '%s'\n", spec);
		return false;
	}
	if (port && strcmp(port, "53"))
		plogmsg(sess->log_name,
			"pull: DNS server '%s': port not supported, using 53\n",
			spec);
	for (g = sess->pushed_dns; g < sess->pushed_dns + sess->pushed_dns_count;
	     g++)
		if (!strcmp(g->domains, domains))
			break;
	if (g == sess->pushed_dns + sess->pushed_dns_count) {
		snprintf(g->domains, sizeof(g->domains), "%s", domains);
		sess->pushed_dns_count++;
	}
	snprintf(g->addr[g->count++], sizeof(g->addr[0]), "%s", canon);
	return true;

bad:
	plogmsg(sess->log_name, "pull: ignoring unusable DNS server '%s'\n",
		spec);
	return false;
}

/* One "dns server PRIO ..." of stock 2.7's --dns, from its options */
struct dns_server {
	long prio;
	char addrs[512]; /* "address": "A[:port] ..." */
	char domains[512]; /* "resolve-domains"; "" for all names */
	bool plain; /* "transport": plain DNS, not DoT or DoH */
};

#define MAX_DNS_SERVERS 8

/*
 * Note a "dns server PRIO KEY VALUE" option in @ds (@n in use).  False
 * when it is not one uvpn uses: dnssec, sni, a value too long, too many
 * servers.
 */
static bool dns_server_opt(struct dns_server *ds, int *n, const char *o)
{
	struct dns_server *s = NULL;
	char key[32];
	long prio;
	int off = 0;
	char *dst;

	if (sscanf(o + 11, "%ld %31s %n", &prio, key, &off) != 2 || !off)
		return false;
	o += 11 + off;
	for (int i = 0; i < *n && !s; i++)
		if (ds[i].prio == prio)
			s = &ds[i];
	if (!s) {
		if (*n == MAX_DNS_SERVERS)
			return false;
		s = &ds[(*n)++];
		memset(s, 0, sizeof(*s));
		s->prio = prio;
		s->plain = true;
	}
	if (!strcmp(key, "transport")) {
		s->plain = !strcmp(o, "plain");
		return true;
	}
	if (!strcmp(key, "address"))
		dst = s->addrs;
	else if (!strcmp(key, "resolve-domains"))
		dst = s->domains;
	else
		return false;
	if (strlen(o) >= sizeof(s->addrs))
		return false;
	snprintf(dst, sizeof(s->addrs), "%s", o);
	return true;
}

/*
 * Keep the domain names of space-separated @list that are valid.  False
 * if it had names and none was: the server is not for all names either.
 */
static bool dns_domains(const struct session *sess, char *list)
{
	char out[sizeof(((struct dns_server *)0)->domains)] = "";
	bool had = *list;
	char *save = NULL;

	for (char *d = strtok_r(list, " ", &save); d;
	     d = strtok_r(NULL, " ", &save)) {
		if (strspn(d, "abcdefghijklmnopqrstuvwxyz"
			      "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_") !=
			    strlen(d) ||
		    strlen(d) > 253) {
			plogmsg(sess->log_name,
				"pull: ignoring DNS domain '%s'\n", d);
			continue;
		}
		snprintf(out + strlen(out), sizeof(out) - strlen(out), "%s%s",
			 *out ? " " : "", d);
	}
	strcpy(list, out);
	return !had || *out;
}

/*
 * Use the "dns server"s in @ds, lowest PRIO first, as stock does.  False
 * if none had a usable address.
 */
static bool pull_use_dns_servers(struct session *sess, struct dns_server *ds,
				 int n)
{
	bool used = false;

	for (int i = 1; i < n; i++) {
		struct dns_server t = ds[i];
		int j = i;

		for (; j > 0 && ds[j - 1].prio > t.prio; j--)
			ds[j] = ds[j - 1];
		ds[j] = t;
	}
	for (int i = 0; i < n; i++) {
		char *save = NULL;

		if (!ds[i].addrs[0])
			continue;
		if (!ds[i].plain) {
			plogmsg(sess->log_name,
				"pull: dns server %ld: only plain DNS is supported, not using it\n",
				ds[i].prio);
			continue;
		}
		if (!dns_domains(sess, ds[i].domains))
			continue;
		for (const char *a = strtok_r(ds[i].addrs, " ", &save); a;
		     a = strtok_r(NULL, " ", &save))
			used |= pull_add_dns(sess, a, ds[i].domains);
	}
	return used;
}

static int apply_push_reply(struct session *sess, char *opts)
{
	char ip[64] = "", mask[64] = ""; /* IPv4 ifconfig */
	char ip6[80] = "";
	int prefix6 = -1; /* IPv6 ifconfig-ipv6 */
	bool got_peer_id = false;
	bool got_ekm = false;
	bool got_cipher = false;
	char *save = NULL;
	struct dns_server dns[MAX_DNS_SERVERS];
	int n_dns = 0;
	/* dhcp-option DNS/DNS6, used only without a usable "dns server" */
	const char *dhcp_dns[MAX_PUSHED_DNS];
	int n_dhcp_dns = 0;

	for (char *o = strtok_r(opts, ",", &save); o;
	     o = strtok_r(NULL, ",", &save)) {
		bool handled = true;

		if (!strncmp(o, "ifconfig ", 9)) {
			if (sscanf(o + 9, "%63s %63s", ip, mask) != 2)
				return -1;
		} else if (!strncmp(o, "ifconfig-ipv6 ", 14)) {
			/* "ifconfig-ipv6 <local>/<plen> [<remote>]" */
			char local[80] = "", remote[80] = "";

			if (sscanf(o + 14, "%79s %79s", local, remote) < 1)
				return -1;
			char *slash = strchr(local, '/');

			if (slash) {
				*slash = '\0';
				prefix6 = atoi(slash + 1);
			}
			snprintf(ip6, sizeof(ip6), "%s", local);
			/* the remote (if any) is the server's VPN IPv6 (gateway) */
			if (remote[0] && inet_pton(AF_INET6, remote,
						   &sess->peer_vpn6) == 1) {
				inet_ntop(AF_INET6, &sess->peer_vpn6,
					  sess->peer_vpn6_str,
					  sizeof(sess->peer_vpn6_str));
				sess->peer_vpn6_set = true;
			}
		} else if (!strncmp(o, "peer-id ", 8)) {
			char *end;
			unsigned long id = strtoul(o + 8, &end, 10);

			if (*end != '\0' || id > 16777215)
				return -1;
			/* The server stamps the assigned id in both directions; our
			 * local dco_peer_id stays the unique kernel handle.  Several
			 * servers may assign the same id — that is fine, each pulled
			 * session has its own socket and the kernel tells the peers
			 * apart by (rx_id, receiving socket).
			 */
			sess->peer_tx_id = (uint32_t)id;
			sess->peer_tx_id_set = true;
			sess->peer_rx_id = (uint32_t)id;
			sess->peer_rx_id_set = true;
			got_peer_id = true;
		} else if (!strncmp(o, "cipher ", 7)) {
			ldco_cipher_t c[MAX_DATA_CIPHERS];

			if (strchr(o + 7, ':') ||
			    data_ciphers_from_peer(o + 7, c) != 1 ||
			    !cipher_in(sess->ciphers, sess->cipher_count,
				       c[0])) {
				plogmsg(sess->log_name,
					"pull: server pushed cipher '%s', "
					"which data-ciphers does not offer\n",
					o + 7);
				return -1;
			}
			sess->cipher = c[0];
			got_cipher = true;
		} else if (!strcmp(o, "key-derivation tls-ekm")) {
			got_ekm = true;
		} else if (!strncmp(o, "protocol-flags ", 15)) {
			char *fsave = NULL;

			for (const char *f = strtok_r(o + 15, " ", &fsave); f;
			     f = strtok_r(NULL, " ", &fsave))
				if (!strcmp(f, "tls-ekm"))
					got_ekm = true;
		} else if (!strncmp(o, "route-gateway ", 14)) {
			if (inet_pton(AF_INET, o + 14, &sess->peer_vpn4) == 1) {
				inet_ntop(AF_INET, &sess->peer_vpn4,
					  sess->peer_vpn4_str,
					  sizeof(sess->peer_vpn4_str));
				sess->peer_vpn4_set = true;
			}
		} else if (!strncmp(o, "route-ipv6-gateway ", 19)) {
			if (inet_pton(AF_INET6, o + 19, &sess->peer_vpn6) ==
			    1) {
				inet_ntop(AF_INET6, &sess->peer_vpn6,
					  sess->peer_vpn6_str,
					  sizeof(sess->peer_vpn6_str));
				sess->peer_vpn6_set = true;
			}
		} else if (!strncmp(o, "ping-restart ", 13)) {
			sess->cfg.keepalive_timeout = atoi(o + 13);
		} else if (!strncmp(o, "ping ", 5)) {
			sess->cfg.keepalive_interval = atoi(o + 5);
		} else if (!strncmp(o, "auth-token ", 11)) {
			snprintf(sess->auth_token, sizeof(sess->auth_token),
				 "%s", o + 11);
			sess->auth_token_set = true;
		} else if (!strncmp(o, "auth-token-user ", 16)) {
			/* base64-encoded username for token renegotiations.
			 * EVP_DecodeBlock writes (b64len/4)*3 bytes; a malicious
			 * server could otherwise push a long token and overflow
			 * the fixed buffer, so bound the *output* size BEFORE
			 * decoding (and decode into scratch of the same size).
			 */
			const char *b64 = o + 16;
			size_t b64len = strlen(b64);

			if (b64len > 0 && b64len % 4 == 0 &&
			    (b64len / 4) * 3 < sizeof(sess->auth_token_user)) {
				uint8_t tmp[sizeof(sess->auth_token_user)];
				int dlen = EVP_DecodeBlock(
					tmp, (const uint8_t *)b64, (int)b64len);

				if (dlen > 0 &&
				    dlen < (int)sizeof(sess->auth_token_user)) {
					/* EVP_DecodeBlock keeps padding NULs; the
					 * string is NUL-terminated either way
					 */
					memcpy(sess->auth_token_user, tmp,
					       (size_t)dlen);
					sess->auth_token_user[dlen] = '\0';
					sess->auth_token_user_set = true;
				}
			}
		} else if (!strncmp(o, "route ", 6)) {
			/* "route NETWORK [NETMASK [GATEWAY]]" — installed as
			 * an interface route; the gateway is the tun peer
			 */
			char net[64] = "", nm[64] = "255.255.255.255";

			if (sscanf(o + 6, "%63s %63s", net, nm) >= 1)
				pull_add_route(sess, net,
					       netmask_to_prefix(nm));
		} else if (!strncmp(o, "route-ipv6 ", 11)) {
			/* "route-ipv6 PREFIX/PLEN [GATEWAY]" */
			char pfx[80] = "";

			if (sscanf(o + 11, "%79s", pfx) == 1) {
				char *slash = strchr(pfx, '/');
				int plen = 128;

				if (slash) {
					*slash = '\0';
					plen = atoi(slash + 1);
				}
				pull_add_route(sess, pfx, plen);
			}
		} else if (!strncmp(o, "dhcp-option DNS ", 16) ||
			   !strncmp(o, "dhcp-option DNS6 ", 17)) {
			if (n_dhcp_dns < MAX_PUSHED_DNS)
				dhcp_dns[n_dhcp_dns++] =
					o + (o[15] == ' ' ? 16 : 17);
		} else if (!strncmp(o, "dns server ", 11)) {
			handled = dns_server_opt(dns, &n_dns, o);
		} else if (!strncmp(o, "redirect-gateway", 16)) {
			/* default redirects IPv4; the "!ipv4" flag disables
			 * it and the "ipv6" flag additionally redirects IPv6
			 */
			sess->redirect_gw4 = strstr(o, "!ipv4") == NULL;
			if (strstr(o, "ipv6"))
				sess->redirect_gw6 = true;
		} else {
			handled = false;
		}

		/* Log every pushed directive so the user can see exactly what
		 * the server wanted to inject, including options uvpn does not
		 * implement (tagged so it is clear they had no effect).  The
		 * auth-token value is a credential (it stands in for the
		 * password on renegotiation), so only its name is logged;
		 * auth-token-user names the user, so it is left out too.
		 */
		if (!strncmp(o, "auth-token ", 11))
			plogmsg(sess->log_name,
				"pull: server pushed 'auth-token [redacted]'\n");
		else if (!strncmp(o, "auth-token-user ", 16))
			plogmsg(sess->log_name,
				"pull: server pushed 'auth-token-user [redacted]'\n");
		else
			plogmsg(sess->log_name, "pull: server pushed '%s'%s\n",
				o, handled ? "" : " (unsupported — ignored)");
	}

	if (!got_peer_id || !got_ekm || (!ip[0] && !ip6[0])) {
		plogmsg(sess->log_name, "pull: PUSH_REPLY lacks %s\n",
			!got_peer_id ? "peer-id" :
			!got_ekm     ? "tls-ekm key derivation" :
				       "ifconfig");
		return -1;
	}
	/* one that pushes no cipher is taken to use AES-256-GCM */
	if (!got_cipher &&
	    !cipher_in(sess->ciphers, sess->cipher_count, sess->cipher)) {
		plogmsg(sess->log_name,
			"pull: server pushed no cipher, and "
			"data-ciphers does not offer AES-256-GCM\n");
		return -1;
	}

	/* A server pushes dhcp-option DNS too, for older clients: as in stock
	 * 2.6+, it is used only when no "dns server" is
	 */
	if (!pull_use_dns_servers(sess, dns, n_dns)) {
		for (int i = 0; i < n_dhcp_dns; i++)
			pull_add_dns(sess, dhcp_dns[i], "");
	} else if (n_dhcp_dns) {
		plogmsg(sess->log_name,
			"pull: dhcp-option DNS ignored: 'dns server' pushed\n");
	}

	if (ip[0]) {
		int prefix = netmask_to_prefix(mask);
		struct in_addr addr;

		if (prefix < 0 || inet_pton(AF_INET, ip, &addr) != 1) {
			plogmsg(sess->log_name,
				"pull: unsupported ifconfig '%s %s' (only topology subnet is supported)\n",
				ip, mask);
			return -1;
		}
		char canon[INET_ADDRSTRLEN];

		inet_ntop(AF_INET, &addr, canon, sizeof(canon));
		pull_set_addr(sess, false, canon, prefix);
	}
	if (ip6[0]) {
		struct in6_addr addr6;

		if (prefix6 < 0 || prefix6 > 128 ||
		    inet_pton(AF_INET6, ip6, &addr6) != 1) {
			plogmsg(sess->log_name,
				"pull: unsupported ifconfig-ipv6 '%s/%d'\n",
				ip6, prefix6);
			return -1;
		}
		char canon6[INET6_ADDRSTRLEN];

		inet_ntop(AF_INET6, &addr6, canon6, sizeof(canon6));
		pull_set_addr(sess, true, canon6, prefix6);
	}

	/* Connection summary for the screen: the local (assigned) VPN IP, the
	 * remote (server/gateway) VPN IP and the peer-id the server handed us.
	 */
	if (sess->addr4_pushed)
		plogmsg(sess->log_name,
			"pull: connected: local IP %s/%d, remote IP %s, peer-id %u (%s)\n",
			sess->pushed_addr4, sess->pushed_prefix4,
			sess->peer_vpn4_set ? sess->peer_vpn4_str : "none",
			sess->peer_rx_id, sess->cfg.ifname);
	if (sess->addr6_pushed)
		plogmsg(sess->log_name,
			"pull: connected: local IP %s/%d, remote IP %s, peer-id %u (%s)\n",
			sess->pushed_addr6, sess->pushed_prefix6,
			sess->peer_vpn6_set ? sess->peer_vpn6_str : "none",
			sess->peer_rx_id, sess->cfg.ifname);
	return 0;
}

/* ------------------------------------------------------------------ */
/* Teardown: remove DCO peer and host routes (idempotent)               */
/* ------------------------------------------------------------------ */

void session_teardown(struct session *sess, bool from_kernel)
{
	/* Tell a live peer we are going away so it can reconnect right away
	 * instead of waiting for its keepalive timeout.  Like OpenVPN's
	 * control-channel exit notification, this is the string "EXIT"
	 * (incl. NUL) sent as a TLS control-channel message, carried by a
	 * regular P_CONTROL_V1 packet — authenticated and bound to this TLS
	 * session.  Fire-and-forget: the session is going down, so the
	 * reliable layer will not retransmit it; a lost notification merely
	 * degrades to the keepalive-timeout path.
	 * Skipped when the teardown was triggered by the peer itself (the
	 * received EXIT sets the session to SESS_ERROR first — no echo) or
	 * by the kernel.
	 */
	if (!from_kernel && sess->state == SESS_ACTIVE) {
		if (SSL_write(sess->ssl, "EXIT", 5) > 0) {
			flush_tls_output(sess);
			trace("TX EXIT (control channel)");
		}
		sess->state =
			SESS_ERROR; /* also makes a repeated call a no-op */
	}

	/* Its settings leave the network settings before the data plane
	 * forgets the peer.  A reconnect may be assigned other addresses.
	 */
	if (sess->net_order) {
		sess->net_order = 0;
		if (sess->cfg.net_changed)
			sess->cfg.net_changed(sess, sess->cfg.hook_arg);
	}
	sess->addr4_pushed = sess->addr6_pushed = false;

	if (sess->dco_peer_registered) {
		if (!from_kernel) {
			iroutes_to_dco(sess, sess->iroutes, sess->iroute_count,
				       false);
			int ret = ldco_del_peer(sess->cfg.dco,
					       sess->cfg.dco_peer_id);
			if (ret < 0 && ret != -ENOENT)
				plogmsg(sess->log_name,
					"ldco_del_peer(%u) failed: %s\n",
					sess->cfg.dco_peer_id, strerror(-ret));
		}
		sess->dco_peer_registered = false;
	}
}

/* ------------------------------------------------------------------ */
/* TLS peer certificate fingerprint verification callback               */
/* ------------------------------------------------------------------ */

/* id-kp-serverAuth, "TLS Web Server Authentication" */
#define OID_SERVER_AUTH "1.3.6.1.5.5.7.3.1"

/*
 * remote-cert-tls server, with stock OpenVPN's semantics: the peer's
 * certificate must carry a keyUsage extension (its value is the TLS
 * library's business) and an extendedKeyUsage listing serverAuth.  Only
 * a server's certificate qualifies, so a fellow client of the same CA —
 * which also holds the shared tls-crypt key — cannot pose as the server
 * we pull from (and receive our credentials, push us routes and DNS).
 *
 * Applies only when cfg.remote_cert_tls_server is set (pulled servers;
 * uvpn never verifies a client this way).  Returns true if acceptable.
 */
static bool remote_cert_tls_ok(const struct session *sess, X509 *cert)
{
	if (!sess->cfg.remote_cert_tls_server)
		return true;

	ASN1_BIT_STRING *ku = X509_get_ext_d2i(cert, NID_key_usage, NULL, NULL);
	EXTENDED_KEY_USAGE *eku =
		X509_get_ext_d2i(cert, NID_ext_key_usage, NULL, NULL);
	bool ok = false;

	for (int i = 0; ku && eku && !ok && i < sk_ASN1_OBJECT_num(eku); i++) {
		char oid[64];

		ok = OBJ_obj2txt(oid, sizeof(oid), sk_ASN1_OBJECT_value(eku, i),
				 1) > 0 &&
		     !strcmp(oid, OID_SERVER_AUTH);
	}
	if (ku)
		ASN1_BIT_STRING_free(ku);
	if (eku)
		sk_ASN1_OBJECT_pop_free(eku, ASN1_OBJECT_free);

	if (!ok)
		plogmsg(sess->log_name,
			"remote-cert-tls server: peer certificate is not a TLS server certificate (%s), rejected\n",
			!ku  ? "no keyUsage" :
			!eku ? "no extendedKeyUsage" :
			       "no serverAuth EKU");
	return ok;
}

static int verify_peer_fingerprint_cb(int preverify_ok, X509_STORE_CTX *ctx)
{
	(void)preverify_ok;
	/* We only care about the leaf certificate (depth 0) */
	if (X509_STORE_CTX_get_error_depth(ctx) != 0)
		return 1;

	SSL *ssl = X509_STORE_CTX_get_ex_data(
		ctx, SSL_get_ex_data_X509_STORE_CTX_idx());
	SSL_CTX *ssl_ctx = SSL_get_SSL_CTX(ssl);
	struct session *sess = SSL_CTX_get_ex_data(ssl_ctx, g_ssl_ctx_idx);

	if (!sess)
		return 0;

	X509 *cert = X509_STORE_CTX_get_current_cert(ctx);
	uint8_t digest[32];
	unsigned int dlen = sizeof(digest);

	if (!X509_digest(cert, EVP_sha256(), digest, &dlen) || dlen != 32)
		return 0;

	/* Accept the certificate if it matches ANY configured fingerprint;
	 * record which one so a runtime revocation can target this session.
	 */
	for (int i = 0; i < sess->cfg.peer_fingerprint_count; i++) {
		if (CRYPTO_memcmp(digest, sess->cfg.peer_fingerprints[i], 32) ==
		    0) {
			if (!remote_cert_tls_ok(sess, cert))
				return 0;
			memcpy(sess->matched_id, digest, 32);
			sess->matched_id_kind = SESSION_ID_CERT;
			return 1;
		}
	}

	plogmsg(sess->log_name,
		"peer certificate matches no configured fingerprint\n");
	return 0;
}

/*
 * CA-mode verification callback, installed only when remote-cert-tls
 * server applies: the chain verdict stays OpenSSL's, and a leaf that
 * passed it must additionally be a TLS server certificate.
 */
static int verify_peer_ca_cb(int preverify_ok, X509_STORE_CTX *ctx)
{
	if (!preverify_ok || X509_STORE_CTX_get_error_depth(ctx) != 0)
		return preverify_ok;

	SSL *ssl = X509_STORE_CTX_get_ex_data(
		ctx, SSL_get_ex_data_X509_STORE_CTX_idx());
	const struct session *sess =
		SSL_CTX_get_ex_data(SSL_get_SSL_CTX(ssl), g_ssl_ctx_idx);

	return sess && remote_cert_tls_ok(sess,
					  X509_STORE_CTX_get_current_cert(ctx));
}

/* ------------------------------------------------------------------ */
/* TLS peer raw public-key verification callback (WireGuard-style)       */
/* ------------------------------------------------------------------ */

/* Adopt <peer> @pe as this session's identity, with its networks */
static void peer_entry_adopt(struct session *sess, const struct peer_id *pe)
{
	snprintf(sess->matched_peer_name, sizeof(sess->matched_peer_name),
		 "%s", pe->name);
	memcpy(sess->iroutes, pe->iroutes, sizeof(sess->iroutes));
	sess->iroute_count = pe->iroute_count;
}

/*
 * Accept the peer's raw public key @rpk if it is ML-DSA-65 and its hash is
 * pinned by a configured <peer>, and adopt that peer.  The algorithm is
 * checked first: a pin alone does not show which algorithm is behind it.
 * Returns 1 if accepted, else 0 (logged).
 */
static int peer_entry_accept_rpk(struct session *sess, EVP_PKEY *rpk)
{
	uint8_t hash[RAWKEY_LEN];

	if (!EVP_PKEY_is_a(rpk, "ML-DSA-65")) {
		plogmsg(sess->log_name,
			"peer presented a raw key that is not ML-DSA-65\n");
		return 0;
	}
	if (rawkey_pub_hash(rpk, hash) < 0)
		return 0;
	for (int i = 0; sess->cfg.peer_count && i < *sess->cfg.peer_count;
	     i++) {
		const struct peer_id *pe = &sess->cfg.peers[i];
		uint8_t pin[RAWKEY_LEN];

		if (pe->has_fp ||
		    rawkey_decode(pe->pubkey_b64, pin, pe->name) < 0 ||
		    CRYPTO_memcmp(hash, pin, RAWKEY_LEN))
			continue;
		peer_entry_adopt(sess, pe);
		memcpy(sess->matched_id, hash, RAWKEY_LEN);
		sess->matched_id_kind = SESSION_ID_RAWKEY;
		return 1;
	}
	plogmsg(sess->log_name, "peer matches no configured <peer>\n");
	return 0;
}

/*
 * Accept the peer's leaf @cert if it matches the fingerprint of ANY
 * configured <peer>, and adopt that peer's name as this session's identity.
 * A pubkey <peer> is matched only by a raw key.  Returns 1 if accepted,
 * else 0 (a certificate matching no <peer> is logged).
 */
static int peer_entry_accept(struct session *sess, X509 *cert)
{
	uint8_t digest[32];
	unsigned int dlen = sizeof(digest);

	if (!cert || !X509_digest(cert, EVP_sha256(), digest, &dlen) ||
	    dlen != 32)
		return 0;

	for (int i = 0; sess->cfg.peer_count && i < *sess->cfg.peer_count;
	     i++) {
		const struct peer_id *pe = &sess->cfg.peers[i];

		if (!pe->has_fp || CRYPTO_memcmp(digest, pe->fp, 32))
			continue;
		peer_entry_adopt(sess, pe);
		memcpy(sess->matched_id, digest, 32);
		sess->matched_id_kind = SESSION_ID_CERT;
		return 1;
	}

	plogmsg(sess->log_name, "peer matches no configured <peer>\n");
	return 0;
}

/*
 * The verdict is ours alone: OpenSSL reports a raw key as untrusted
 * (@preverify_ok is 0), so accept only on a <peer> match, and refuse a
 * peer that presented neither a raw key nor a certificate.
 */
static int verify_peer_entry_cb(int preverify_ok, X509_STORE_CTX *ctx)
{
	(void)preverify_ok;
	SSL *ssl = X509_STORE_CTX_get_ex_data(
		ctx, SSL_get_ex_data_X509_STORE_CTX_idx());
	SSL_CTX *ssl_ctx = SSL_get_SSL_CTX(ssl);
	struct session *sess = SSL_CTX_get_ex_data(ssl_ctx, g_ssl_ctx_idx);

	if (!sess)
		return 0;
	EVP_PKEY *rpk = X509_STORE_CTX_get0_rpk(ctx);

	if (rpk)
		return peer_entry_accept_rpk(sess, rpk);
	/* We only care about the leaf certificate (depth 0) */
	if (X509_STORE_CTX_get_error_depth(ctx) != 0)
		return 1;

	return peer_entry_accept(sess, X509_STORE_CTX_get_current_cert(ctx));
}

/* ------------------------------------------------------------------ */
/* Inline (in-memory PEM) credential loading                            */
/* ------------------------------------------------------------------ */

static int use_cert_inline(SSL_CTX *ctx, const char *pem)
{
	BIO *b = BIO_new_mem_buf(pem, -1);
	X509 *x = b ? PEM_read_bio_X509(b, NULL, NULL, NULL) : NULL;
	int ok = x && SSL_CTX_use_certificate(ctx, x) == 1;

	X509_free(x);
	BIO_free(b);
	if (!ok) {
		logmsg("failed to load inline certificate\n");
		ERR_print_errors_fp(stderr);
		return -1;
	}
	return 0;
}

static int use_key_inline(SSL_CTX *ctx, const char *pem)
{
	BIO *b = BIO_new_mem_buf(pem, -1);
	EVP_PKEY *pk = b ? PEM_read_bio_PrivateKey(b, NULL, NULL, NULL) : NULL;
	int ok = pk && SSL_CTX_use_PrivateKey(ctx, pk) == 1;

	EVP_PKEY_free(pk);
	BIO_free(b);
	if (!ok) {
		logmsg("failed to load inline private key\n");
		ERR_print_errors_fp(stderr);
		return -1;
	}
	return 0;
}

static int use_ca_inline(SSL_CTX *ctx, const char *pem)
{
	X509_STORE *store = SSL_CTX_get_cert_store(ctx);
	BIO *b = BIO_new_mem_buf(pem, -1);
	int loaded = 0;

	if (b) {
		X509 *x;

		while ((x = PEM_read_bio_X509(b, NULL, NULL, NULL)) != NULL) {
			if (X509_STORE_add_cert(store, x) == 1)
				loaded++;
			X509_free(x);
		}
		/* The read loop always ends with a "no start line" error */
		ERR_clear_error();
	}
	BIO_free(b);

	if (loaded == 0) {
		logmsg("no usable certificate in inline CA\n");
		return -1;
	}
	return 0;
}

/* Raw-key mode: load our ML-DSA-65 key alone; it is presented as an
 * RFC 7250 raw public key, with no certificate around it.
 */
static int use_rawkey(SSL_CTX *ctx, const struct session_cfg *cfg)
{
	EVP_PKEY *pkey = rawkey_privkey_load(cfg->privkey_b64);
	int ok = pkey && SSL_CTX_use_PrivateKey(ctx, pkey) == 1;

	EVP_PKEY_free(pkey); /* the context took its own reference */
	if (!ok) {
		logmsg("rawkey: failed to load the private key\n");
		ERR_print_errors_fp(stderr);
		return -1;
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* Session initialisation                                               */
/* ------------------------------------------------------------------ */

/*
 * (Re)create the SSL object with fresh memory BIOs.  Used at session
 * creation and again for every soft-reset renegotiation, which runs a
 * complete new TLS handshake.  The SSL object owns the only reference
 * to both BIOs: SSL_free releases them (sess->bio_* are only valid
 * while sess->ssl is alive).
 */
/*
 * A mesh session presents a raw public key when we have one, else our
 * certificate, and takes either from the peer: its <peer> decides.  The
 * two extensions name what the client sends and what the server sends,
 * so which one carries our own type depends on the role: set per SSL,
 * as a simultaneous open may swap it.
 */
static int set_mesh_cert_types(SSL *ssl, bool rawkey, bool initiator)
{
	static const unsigned char either[] = { TLSEXT_cert_type_rpk,
						TLSEXT_cert_type_x509 };
	const unsigned char ours[] = { rawkey ? TLSEXT_cert_type_rpk :
						TLSEXT_cert_type_x509 };
	const unsigned char *client = initiator ? ours : either;
	const unsigned char *server = initiator ? either : ours;
	size_t client_len = initiator ? sizeof(ours) : sizeof(either);
	size_t server_len = initiator ? sizeof(either) : sizeof(ours);

	if (SSL_set1_client_cert_type(ssl, client, client_len) != 1 ||
	    SSL_set1_server_cert_type(ssl, server, server_len) != 1) {
		ERR_print_errors_fp(stderr);
		return -1;
	}
	return 0;
}

static int session_ssl_new(struct session *sess)
{
	if (sess->ssl) {
		SSL_free(sess->ssl); /* also frees the previous BIOs */
		sess->ssl = NULL;
	}

	sess->bio_in = BIO_new(BIO_s_mem());
	sess->bio_out = BIO_new(BIO_s_mem());
	sess->msg_head_len = 0; /* a new stream starts with a new message */
	sess->ssl = (sess->bio_in && sess->bio_out) ? SSL_new(sess->ssl_ctx) :
						      NULL;
	if (!sess->ssl) {
		BIO_free(sess->bio_in);
		BIO_free(sess->bio_out);
		sess->bio_in = sess->bio_out = NULL;
		return -1;
	}

	/* BIO ownership transfers to SSL */
	SSL_set_bio(sess->ssl, sess->bio_in, sess->bio_out);

	if (sess->cfg.is_initiator)
		SSL_set_connect_state(sess->ssl);
	else
		SSL_set_accept_state(sess->ssl);

	if (sess->cfg.peer_count && *sess->cfg.peer_count > 0 &&
	    set_mesh_cert_types(sess->ssl, sess->rawkey_mode,
				sess->cfg.is_initiator) < 0)
		return -1;
	return 0;
}

/*
 * Compute the remote's display name (sess->peer_name): the configured
 * "host[:port]" for an initiated remote, or the formatted transport
 * address for a responder.
 */
static void format_peer_name(struct session *sess)
{
	char host[INET6_ADDRSTRLEN];
	char port[8];

	if (sess->cfg.peer_spec) {
		snprintf(sess->peer_name, sizeof(sess->peer_name), "%s",
			 sess->cfg.peer_spec);
		return;
	}
	if (getnameinfo((const struct sockaddr *)&sess->cfg.peer_addr,
			sess->cfg.peer_addrlen, host, sizeof(host), port,
			sizeof(port), NI_NUMERICHOST | NI_NUMERICSERV) != 0) {
		snprintf(sess->peer_name, sizeof(sess->peer_name), "peer");
		return;
	}
	/* Bracket IPv6 literals so "[addr]:port" stays unambiguous */
	snprintf(sess->peer_name, sizeof(sess->peer_name),
		 strchr(host, ':') ? "[%s]:%s" : "%s:%s", host, port);
}

/* The log prefix: the name, and the address dialed if the name is another
 * address, so that it is never mistaken for the one in use */
static void format_log_name(struct session *sess)
{
	snprintf(sess->log_name, sizeof(sess->log_name),
		 sess->cfg.peer_via ? "%s via %s" : "%s", sess->peer_name,
		 sess->cfg.peer_via);
}

int session_init(struct session *sess, const struct session_cfg *cfg)
{
	memset(sess, 0, sizeof(*sess));
	sess->cfg = *cfg;
	/* Seed the redirect-gateway state from a local --redirect-gateway; a
	 * server-pushed one (apply_push_reply) later OR-combines onto these,
	 * and the emit path (install_keys) reports the union to the embedder.
	 */
	sess->redirect_gw4 = cfg->redirect_gw4;
	sess->redirect_gw6 = cfg->redirect_gw6;
	sess->state = SESS_INIT;
	sess->created_at = now_secs();
	format_peer_name(sess);
	format_log_name(sess);

	/* offer only what the data plane can use */
	ldco_cipher_t dc[MAX_DATA_CIPHERS];
	int ndc = data_ciphers_parse(cfg->data_ciphers, dc, false);

	for (int i = 0; i < ndc; i++)
		if (ldco_cipher_supported(dc[i]))
			sess->ciphers[sess->cipher_count++] = dc[i];
	if (!sess->cipher_count) {
		plogmsg(sess->log_name,
			"the data plane supports none of data-ciphers\n");
		return -1;
	}
	/* what a server that pushes none is taken to use */
	sess->cipher = LDCO_CIPHER_AES_GCM;

	/* Select the tls-crypt key matching our starting role; a later
	 * role flip (simultaneous open) reselects it.
	 */
	sess->cfg.wrap_key = cfg->is_initiator ? cfg->wrap_key_initiator :
						 cfg->wrap_key_responder;

	/* Generate our 8-byte session ID */
	if (RAND_bytes(sess->session_id, SESSION_ID_SIZE) != 1)
		return -1;

	reliable_init(&sess->rel_send);
	reliable_init(&sess->rel_recv);
	sess->rel_send.fixed_timeout = sess->cfg.tcp;

	/* Allocate SSL context index once */
	if (g_ssl_ctx_idx < 0)
		g_ssl_ctx_idx =
			SSL_CTX_get_ex_new_index(0, NULL, NULL, NULL, NULL);

	/* Role-agnostic context: the client/server role is set per-SSL via
	 * SSL_set_connect_state()/SSL_set_accept_state() in session_ssl_new().
	 * Using TLS_method() (not TLS_{client,server}_method()) lets a
	 * session flip roles on a simultaneous open without recreating the
	 * context.
	 */
	sess->ssl_ctx = SSL_CTX_new(TLS_method());
	if (!sess->ssl_ctx) {
		ERR_print_errors_fp(stderr);
		return -1;
	}

	SSL_CTX_set_ex_data(sess->ssl_ctx, g_ssl_ctx_idx, sess);

	/* TLS 1.3, the hybrid ML-KEM groups unless tls-groups lists others,
	 * and no session tickets so that every handshake runs a full key
	 * exchange.
	 */
	if (SSL_CTX_set_min_proto_version(sess->ssl_ctx, TLS1_3_VERSION) != 1 ||
	    SSL_CTX_set1_groups_list(sess->ssl_ctx, tls_groups(sess)) != 1) {
		plogmsg(sess->log_name,
			"TLS library cannot enforce TLS 1.3 with the groups %s\n",
			tls_groups(sess));
		ERR_print_errors_fp(stderr);
		goto err;
	}
	SSL_CTX_set_num_tickets(sess->ssl_ctx, 0);
	SSL_CTX_set_options(sess->ssl_ctx, SSL_OP_NO_TICKET);

	/* Our identity: a raw ML-DSA-65 key (WireGuard-style), or a certificate
	 * and key (inline PEM wins over a path) */
	if (cfg->privkey_b64) {
		sess->rawkey_mode = true;
		if (use_rawkey(sess->ssl_ctx, cfg) < 0)
			goto err;
	} else if (cfg->cert_inline) {
		if (use_cert_inline(sess->ssl_ctx, cfg->cert_inline) < 0)
			goto err;
	} else if (cfg->cert_file &&
		   SSL_CTX_use_certificate_file(sess->ssl_ctx, cfg->cert_file,
						SSL_FILETYPE_PEM) != 1) {
		ERR_print_errors_fp(stderr);
		goto err;
	}
	if (cfg->privkey_b64) {
		/* loaded with the certificate above */
	} else if (cfg->key_inline) {
		if (use_key_inline(sess->ssl_ctx, cfg->key_inline) < 0)
			goto err;
	} else if (cfg->key_file &&
		   SSL_CTX_use_PrivateKey_file(sess->ssl_ctx, cfg->key_file,
					       SSL_FILETYPE_PEM) != 1) {
		ERR_print_errors_fp(stderr);
		goto err;
	}

	/* Peer verification: a mesh peer against the <peer> list, a server
	 * against its peer-fingerprints or CA */
	if (cfg->peer_count && *cfg->peer_count > 0) {
		SSL_CTX_set_verify(sess->ssl_ctx,
				   SSL_VERIFY_PEER |
					   SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
				   verify_peer_entry_cb);
	} else if (cfg->peer_fingerprint_count > 0) {
		/* Custom fingerprint-based verification: no CA needed */
		SSL_CTX_set_verify(sess->ssl_ctx,
				   SSL_VERIFY_PEER |
					   SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
				   verify_peer_fingerprint_cb);
	} else if (cfg->ca_inline || cfg->ca_file) {
		if (cfg->ca_inline) {
			if (use_ca_inline(sess->ssl_ctx, cfg->ca_inline) < 0)
				goto err;
		} else if (SSL_CTX_load_verify_locations(
				   sess->ssl_ctx, cfg->ca_file, NULL) != 1) {
			ERR_print_errors_fp(stderr);
			goto err;
		}
		SSL_CTX_set_verify(sess->ssl_ctx,
				   SSL_VERIFY_PEER |
					   SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
				   cfg->remote_cert_tls_server ?
					   verify_peer_ca_cb :
					   NULL);
	} else {
		/* never a handshake that verifies nobody */
		plogmsg(sess->log_name,
			"no ca or peer-fingerprint to verify the peer with\n");
		goto err;
	}

	/* Create the SSL object with memory BIOs */
	if (session_ssl_new(sess) < 0)
		goto err;

	return 0;

err:
	session_free(sess);
	return -1;
}

static void push_acc_free(struct session *sess);

void session_free(struct session *sess)
{
	session_teardown(sess, false);

	if (sess->ssl) {
		SSL_free(sess->ssl);
		sess->ssl = NULL;
	}
	if (sess->ssl_ctx) {
		SSL_CTX_free(sess->ssl_ctx);
		sess->ssl_ctx = NULL;
	}
	/* BIOs are freed by SSL_free when owned by SSL */

	/* key material and credentials must not linger in freed memory */
	OPENSSL_cleanse(sess->auth_token, sizeof(sess->auth_token));
	OPENSSL_cleanse(sess->auth_token_user, sizeof(sess->auth_token_user));
	sess->auth_token_set = sess->auth_token_user_set = false;
	push_acc_free(sess);
}

/* ------------------------------------------------------------------ */
/* Initiate handshake                                                   */
/* ------------------------------------------------------------------ */

int session_start(struct session *sess)
{
	if (!sess->cfg.is_initiator) {
		/* Responder waits for the initiator's HARD_RESET */
		sess->state = SESS_INIT;
		return 0;
	}

	/* Initiator sends HARD_RESET_CLIENT_V2 */
	if (reliable_send_window_full(&sess->rel_send))
		return -1;

	/* Empty payload for HARD_RESET */
	int pid = reliable_enqueue(&sess->rel_send, NULL, 0,
				   P_CONTROL_HARD_RESET_CLIENT_V2);
	if (pid < 0)
		return -1;

	int ret = send_control_pkt(sess, P_CONTROL_HARD_RESET_CLIENT_V2,
				   sess->key_id, NULL, 0, (uint32_t)pid);
	if (ret < 0)
		return -1;

	sess->state = SESS_RESET_SENT;
	return 0;
}

/* Off-band auth can take a human a while (open a browser, complete SSO), so
 * the pending window is much longer than the normal handshake timeout, yet
 * still hard-capped so a server cannot pin a slot indefinitely.
 */
#define UVPN_AUTH_PENDING_DEFAULT 60 /* bare AUTH_PENDING (no timeout given) */
#define UVPN_AUTH_PENDING_MAX 600 /* hard cap on the server-requested window */

/*
 * Length of the pending-auth window from an AUTH_PENDING control string:
 * the server's ",timeout N" (or a default when bare), clamped to
 * [1, UVPN_AUTH_PENDING_MAX].
 */
static int pending_auth_secs(const char *rec)
{
	const char *t = strstr(rec, "timeout ");
	long n = t ? strtol(t + 8, NULL, 10) : 0;

	if (n < 1)
		n = UVPN_AUTH_PENDING_DEFAULT;
	if (n > UVPN_AUTH_PENDING_MAX)
		n = UVPN_AUTH_PENDING_MAX;
	return (int)n;
}

/*
 * Pull mode: read and dispatch the server's post-key-exchange control
 * messages.  TLS coalesces records, so walk every NUL-terminated string in
 * the read buffer (AUTH_PENDING and INFO_PRE typically arrive together):
 *   PUSH_REPLY,...   apply + activate
 *   AUTH_FAILED      give up
 *   AUTH_PENDING[,timeout N]   defer (off-band MFA), extend the reap window
 *   INFO_PRE,<EXTRA> / INFO,<EXTRA>   surface a URL/challenge once
 * Shared by the SESS_PULL and SESS_AUTH_PENDING states.
 */
#define PUSH_ACC_MAX 65536

static void push_acc_free(struct session *sess)
{
	if (sess->push_acc) {
		OPENSSL_cleanse(sess->push_acc, sess->push_acc_len);
		free(sess->push_acc);
	}
	sess->push_acc = NULL;
	sess->push_acc_len = 0;
}

/*
 * Add one PUSH_REPLY part (@opts, the text after "PUSH_REPLY,") to
 * sess->push_acc.  A server splits a long reply into parts that end in
 * "push-continuation 2", except the last, which ends in
 * "push-continuation 1" (an unsplit reply has neither).  Returns 1 when
 * more parts follow, 0 when sess->push_acc holds the whole reply, -1 on
 * error.
 */
static int push_collect(struct session *sess, char *opts)
{
	char *last = strrchr(opts, ',');
	const char *lo = last ? last + 1 : opts;
	bool more = false;

	if (!strncmp(lo, "push-continuation ", 18)) {
		more = !strcmp(lo + 18, "2");
		if (last)
			*last = '\0';
		else
			*opts = '\0';
	}

	size_t len = strlen(opts);

	if (sess->push_acc_len + len + 2 > PUSH_ACC_MAX) {
		plogmsg(sess->log_name, "pull: PUSH_REPLY too long\n");
		return -1;
	}
	/* not realloc(): the old buffer, which may hold an auth-token, is
	 * wiped before it is freed
	 */
	char *p = malloc(sess->push_acc_len + len + 2);

	if (!p)
		return -1;
	if (sess->push_acc) {
		memcpy(p, sess->push_acc, sess->push_acc_len);
		OPENSSL_cleanse(sess->push_acc, sess->push_acc_len + 1);
		free(sess->push_acc);
	}
	sess->push_acc = p;
	if (sess->push_acc_len && len)
		p[sess->push_acc_len++] = ',';
	memcpy(p + sess->push_acc_len, opts, len);
	sess->push_acc_len += len;
	p[sess->push_acc_len] = '\0';
	return more ? 1 : 0;
}

/* Whether @msg, @len bytes so far, has just come to start with @word */
static bool msg_starts(const char *msg, size_t len, const char *word)
{
	return len == strlen(word) && !memcmp(msg, word, len);
}

/*
 * End the session if @msg (@len bytes) from our server is "RESTART" or
 * "HALT", and return true. A stock client exits on a halt; uvpn leaves
 * the link down and runs on, as it may run with no link at all.
 */
static bool server_pushed_end(struct session *sess, const char *msg,
			      size_t len)
{
	bool halt = len >= 4 && !memcmp(msg, "HALT", 4);
	const char *m = msg + (halt ? 4 : 7);
	size_t n = len - (halt ? 4 : 7);

	if (!halt && !(len >= 7 && !memcmp(msg, "RESTART", 7)))
		return false;

	sess->pushed_end = halt ? PUSHED_END_HALT : PUSHED_END_RESTART;
	/* "[N]" after the comma asks for the next remote */
	if (!halt && n >= 2 && m[0] == ',' && m[1] == '[')
		for (size_t i = 2; i < n && m[i] != ']'; i++)
			if (m[i] == 'N')
				sess->pushed_end = PUSHED_END_RESTART_NEXT;

	trace("RX %s (control channel)", halt ? "HALT" : "RESTART");
	plogmsg(sess->log_name, "%s\n",
		halt ? "server pushed a halt: not reconnecting" :
		sess->pushed_end == PUSHED_END_RESTART_NEXT ?
		       "server pushed a restart: reconnecting to the next remote" :
		       "server pushed a restart: reconnecting");
	sess->state = SESS_ERROR; /* reaped by main */
	return true;
}

static void handle_pull_messages(struct session *sess)
{
	char buf[4096];
	int n;

	/* drain every complete record: one packet can complete several */
	while ((n = SSL_read(sess->ssl, buf, sizeof(buf) - 1)) > 0) {
		buf[n] = '\0';

		for (int off = 0; off < n; off += (int)strlen(buf + off) + 1) {
			char *rec = buf + off;

			if (*rec == '\0')
				continue;

			if (strncmp(rec, "PUSH_REPLY,", 11) == 0) {
				trace("RX PUSH_REPLY");
				int more = push_collect(sess, rec + 11);

				if (more > 0)
					continue; /* wait for the next part */
				if (more < 0 ||
				    apply_push_reply(sess, sess->push_acc) < 0 ||
				    session_activate(sess) < 0)
					sess->state = SESS_ERROR;
				push_acc_free(sess);
				return; /* keys installed (or failed): done */
			} else if (strncmp(rec, "AUTH_FAILED", 11) == 0) {
				plogmsg(sess->log_name,
					"server rejected authentication\n");
				sess->state = SESS_ERROR;
				return;
			} else if (server_pushed_end(sess, rec, strlen(rec))) {
				return;
			} else if (strncmp(rec, "AUTH_PENDING", 12) == 0 &&
				   (rec[12] == '\0' || rec[12] == ',')) {
				int secs = pending_auth_secs(rec);

				sess->pending_auth_until = now_secs() + secs;
				if (sess->state != SESS_AUTH_PENDING) {
					trace("STATE: PULL -> AUTH_PENDING (%ds)", secs);
					sess->state = SESS_AUTH_PENDING;
				}
			} else if (strncmp(rec, "INFO_PRE,", 9) == 0 ||
				   strncmp(rec, "INFO,", 5) == 0) {
				const char *extra = rec + (rec[4] == '_' ? 9 : 5);
				bool cr = strncmp(extra, "CR_TEXT:", 8) == 0;

				/* Surface only methods we can complete: a URL (browser)
				 * or an inline text challenge (answered via CR_RESPONSE).
				 */
				if (cr || strncmp(extra, "WEB_AUTH:", 9) == 0 ||
				    strncmp(extra, "OPEN_URL:", 9) == 0) {
					if (cr)
						sess->cr_pending = true;
					if (!sess->auth_pending_reported &&
					    platform->auth_pending) {
						/* Stock sends AUTH_PENDING before
						 * INFO_PRE, so pending_auth_until is
						 * already set; fall back to the default
						 * window if it somehow is not. */
						time_t nowt = now_secs();
						unsigned tsecs =
						    sess->pending_auth_until > nowt
						    ? (unsigned)(sess->pending_auth_until
								 - nowt)
						    : UVPN_AUTH_PENDING_DEFAULT;

						platform->auth_pending(sess->peer_name,
								       extra, tsecs);
						sess->auth_pending_reported = true;
					}
				} else {
					trace("RX INFO ignored");
				}
			}
		}
	}
}

/*
 * Control messages once the session is up. "EXIT" is acted on at once;
 * from our server, "RESTART" and "HALT" at their end, as flags may
 * follow. Anything else is skipped, wherever reads cut it, as one of
 * these may come right behind it.
 */
static void handle_active_messages(struct session *sess)
{
	char buf[1024];
	int n;

	/* drain every complete record: one packet can complete several */
	while ((n = SSL_read(sess->ssl, buf, sizeof(buf))) > 0) {
		for (int i = 0; i < n; i++) {
			const char *h = sess->msg_head;
			size_t len;

			if (!buf[i]) {
				len = sess->msg_head_len;
				sess->msg_head_len = 0; /* the next one starts */
				if (sess->cfg.pull &&
				    server_pushed_end(sess, h, len))
					return;
				continue;
			}
			if (sess->msg_head_len == sizeof(sess->msg_head))
				continue; /* past every word looked for */
			sess->msg_head[sess->msg_head_len++] = buf[i];
			len = sess->msg_head_len;

			if (msg_starts(h, len, "EXIT")) {
				trace("RX EXIT (control channel)");
				plogmsg(sess->log_name,
					"peer %u announced exit\n",
					sess->cfg.dco_peer_id);
				/* reaped by main; no exit echo */
				sess->state = SESS_ERROR;
				return;
			}
		}
	}
}

/* ------------------------------------------------------------------ */
/* Drive the TLS handshake and key-exchange state machine               */
/* ------------------------------------------------------------------ */

/*
 * Record the identity the peer authenticated as on the initial
 * negotiation; on a rekey, require the very same one.  The verify
 * callbacks accept ANY trusted fingerprint / <peer>, so without this a
 * renegotiation could silently swap the session over to a different
 * trusted identity — keeping the VPN IP, routes and peer-id that were
 * granted to the first one.
 */
static int session_check_identity(struct session *sess)
{
	if (!sess->auth_identity_set) {
		snprintf(sess->auth_peer_name, sizeof(sess->auth_peer_name),
			 "%s", sess->matched_peer_name);
		sess->auth_id_kind = sess->matched_id_kind;
		memcpy(sess->auth_id, sess->matched_id, sizeof(sess->auth_id));
		sess->auth_identity_set = true;
		return 0;
	}
	if (strcmp(sess->auth_peer_name, sess->matched_peer_name) != 0 ||
	    sess->auth_id_kind != sess->matched_id_kind ||
	    (sess->auth_id_kind != SESSION_ID_NONE &&
	     memcmp(sess->auth_id, sess->matched_id, sizeof(sess->auth_id)))) {
		plogmsg(sess->log_name,
			"peer %u presented a different identity on rekey, dropping\n",
			sess->cfg.dco_peer_id);
		return -1;
	}
	return 0;
}

/* Name of the key-exchange group the handshake settled on */
static const char *tls_group_name(SSL *ssl)
{
	const char *name = SSL_get0_group_name(ssl);
	return name ? name : "unknown";
}

/* Whether @name is one of the colon-separated @groups */
static bool tls_group_in(const char *groups, const char *name)
{
	size_t n = strlen(name);

	for (const char *p = groups; *p;) {
		size_t len = strcspn(p, ":");

		if (len == n && !strncasecmp(p, name, n))
			return true;
		p += len;
		if (*p)
			p++;
	}
	return false;
}

static void drive_state_machine(struct session *sess)
{
	int ssl_ret;

	switch (sess->state) {
	case SESS_TLS_HANDSHAKE: {
		ssl_ret = SSL_do_handshake(sess->ssl);
		flush_tls_output(sess);

		if (ssl_ret == 1) {
			/* Handshake complete */
			trace("STATE: TLS handshake complete -> KEY_EXCHANGE");
			sess->state = SESS_KEY_EXCHANGE;

			if (session_check_identity(sess) < 0) {
				sess->state = SESS_ERROR;
				return;
			}

			/* The verify callback recorded which
			 * <peer> the remote authenticated as; adopt that name
			 * as the session identity for all further logging
			 * (re-fires on each rekey handshake).
			 */
			if (sess->matched_peer_name[0]) {
				snprintf(sess->peer_name,
					 sizeof(sess->peer_name), "%s",
					 sess->matched_peer_name);
				snprintf(sess->log_name, sizeof(sess->log_name),
					 "%s", sess->peer_name);
			}

			plogmsg(sess->log_name, "%s, key exchange %s\n",
				SSL_get_version(sess->ssl),
				tls_group_name(sess->ssl));

			/* Refuse a group the context did not offer, should
			 * the library disagree.
			 */
			const char *group = tls_group_name(sess->ssl);

			if (!tls_group_in(tls_groups(sess), group)) {
				plogmsg(sess->log_name,
					"rejected: key exchange %s was not offered\n",
					group);
				sess->state = SESS_ERROR;
				return;
			}
			if (!tls_group_in(TLS_PQ_GROUPS, group))
				plogmsg(sess->log_name,
					"WARNING: key exchange %s, no post-quantum protection\n",
					group);

			if (sess->cfg.is_initiator) {
				/* The initiator writes key material first */
				if (km2_write(sess) < 0) {
					sess->state = SESS_ERROR;
					return;
				}
				flush_tls_output(sess);
			}
		} else {
			int err = SSL_get_error(sess->ssl, ssl_ret);

			if (err != SSL_ERROR_WANT_READ &&
			    err != SSL_ERROR_WANT_WRITE) {
				ERR_print_errors_fp(stderr);
				sess->state = SESS_ERROR;
			}
		}
		break;
	}

	case SESS_KEY_EXCHANGE: {
		/* Try to read key material from the peer */
		ssl_ret = km2_read(sess);
		if (ssl_ret == KM2_WANT_MORE)
			return; /* not here yet; stay in KEY_EXCHANGE */
		if (ssl_ret != KM2_OK) {
			sess->state = SESS_ERROR;
			return;
		}

		/* The responder writes its key material in response */
		if (!sess->cfg.is_initiator) {
			if (km2_write(sess) < 0) {
				sess->state = SESS_ERROR;
				return;
			}
			flush_tls_output(sess);
		}

		/* Pull mode: on the initial negotiation, defer key install
		 * until the server's PUSH_REPLY — a --mode server peer only
		 * generates its data keys when it sends it, and it carries our
		 * VPN IP and peer-id.  Renegotiations skip the exchange (the
		 * pushed options are already in effect).
		 */
		if (sess->cfg.pull && sess->cfg.is_initiator &&
		    !sess->rekeying) {
			trace("STATE: KEY_EXCHANGE -> PULL");
			sess->state = SESS_PULL;
			send_push_request(sess);
			return;
		}

		/* Both sides now have enough material to derive keys */
		if (session_activate(sess) < 0)
			sess->state = SESS_ERROR;
		break;
	}

	/* Pull: wait for PUSH_REPLY, or a deferred-auth (AUTH_PENDING + URL/
	 * challenge); SESS_AUTH_PENDING is the same wait once auth is deferred.
	 */
	case SESS_PULL:
	case SESS_AUTH_PENDING:
		handle_pull_messages(sess);
		break;

	case SESS_ACTIVE:
		handle_active_messages(sess);
		break;

	default:
		break;
	}
}

/* ------------------------------------------------------------------ */
/* Soft-reset renegotiation (periodic rekey)                            */
/* ------------------------------------------------------------------ */

/*
 * The next key_id: 3-bit wire field where 0 marks the initial
 * negotiation and is never reused, so the counter wraps 7 -> 1
 * (as in OpenVPN).  Both sides advance in lockstep — every completed
 * rekey bumps both ends — so a receiver can derive the expected id.
 */
static uint8_t next_key_id(uint8_t cur)
{
	uint8_t next = (cur + 1) & P_KEY_ID_MASK;

	return next ? next : 1;
}

/*
 * Reset the control channel for a new negotiation under the next
 * key_id: a fresh TLS handshake over fresh reliability streams.
 * Session ids, the tls-crypt stream and the DCO peer (with its current
 * data-channel key) carry over untouched — the data plane keeps
 * running while the new key is negotiated.
 */
static int rekey_begin(struct session *sess)
{
	sess->key_id = next_key_id(sess->key_id);
	sess->rekeying = true;
	sess->created_at = now_secs(); /* restart the handshake-age timeout */
	/* renegs skip the pull/auth exchange; clear any pending-auth state */
	sess->pending_auth_until = 0;
	sess->auth_pending_reported = false;
	sess->cr_pending = false;

	reliable_restart(&sess->rel_send);
	reliable_restart(&sess->rel_recv);

	if (session_ssl_new(sess) < 0) {
		sess->state = SESS_ERROR;
		return -1;
	}

	sess->state = SESS_TLS_HANDSHAKE;
	return 0;
}

int session_rekey_start(struct session *sess)
{
	if (sess->state != SESS_ACTIVE)
		return 0; /* only an established session can renegotiate */

	plogmsg(sess->log_name, "peer %u rekey: renegotiating (key_id %u)\n",
		sess->cfg.dco_peer_id, next_key_id(sess->key_id));

	if (rekey_begin(sess) < 0)
		return -1;

	/* The SOFT_RESET announces the new key_id as packet 0 of the fresh
	 * send stream — the counterpart consumes it before its reliability
	 * window, exactly like a HARD_RESET starts a stream.
	 */
	int pid = reliable_enqueue(&sess->rel_send, NULL, 0,
				   P_CONTROL_SOFT_RESET_V1);
	if (pid < 0) { /* cannot happen: the window was just reset */
		sess->state = SESS_ERROR;
		return -1;
	}
	send_control_pkt(sess, P_CONTROL_SOFT_RESET_V1, sess->key_id, NULL, 0,
			 (uint32_t)pid);
	trace("TX SOFT_RESET (key_id %u)", sess->key_id);

	/* As TLS client our first flight goes out right away; as TLS
	 * server this is a no-op until the peer's flight arrives.
	 */
	drive_state_machine(sess);
	return 0;
}

/*
 * Process an incoming P_CONTROL_SOFT_RESET_V1 (tls-crypt authenticated,
 * so only the real peer can trigger this).
 *
 * Handled OUTSIDE the reliability window: the reset is packet 0 of the
 * peer's NEW stream, which the old receive window would discard as a
 * duplicate.  Legitimate cases:
 *
 *  - ACTIVE and key_id is the successor of ours: the peer started a
 *    renegotiation — join it.  No SOFT_RESET echo is sent; the ACK
 *    (and, as TLS client, our first flight) is answer enough.
 *  - already renegotiating and key_id matches ours: a retransmission
 *    of the reset that started this rekey — or the peer started
 *    simultaneously (both ends bump to the same key_id, so the streams
 *    stay aligned).  Consume packet 0 and (re-)ACK it.
 *  - ACTIVE and key_id matches ours: a retransmission of the reset of
 *    the rekey that has already completed here.  (Re-)ACK it.
 *  - anything else: stale or out of place, drop.
 *
 * Packets the peer sent after its reset may already sit in the receive
 * window; the caller delivers them once packet 0 is consumed.
 */
static void handle_soft_reset(struct session *sess, uint8_t key_id,
			      uint32_t pkt_id)
{
	if (pkt_id != 0)
		return; /* a reset is always packet 0 of a fresh stream */

	if (sess->state == SESS_ACTIVE && key_id == next_key_id(sess->key_id)) {
		trace("RX SOFT_RESET (key_id %u): joining rekey", key_id);
		plogmsg(sess->log_name,
			"peer %u rekey: peer renegotiates (key_id %u)\n",
			sess->cfg.dco_peer_id, key_id);
		if (rekey_begin(sess) < 0)
			return;
		/* Packet 0 of the peer's new stream was the reset itself */
		sess->rel_recv.recv_next_id = 1;
		reliable_queue_ack(&sess->rel_recv, 0);
		/* Mirror the reset as packet 0 of our fresh stream, like stock
		 * OpenVPN (every new key state opens with a SOFT_RESET); the
		 * ACK queued above rides along in its ACK block.
		 */
		int pid = reliable_enqueue(&sess->rel_send, NULL, 0,
					   P_CONTROL_SOFT_RESET_V1);
		if (pid >= 0)
			send_control_pkt(sess, P_CONTROL_SOFT_RESET_V1,
					 sess->key_id, NULL, 0, (uint32_t)pid);
		/* As TLS client the first flight follows at packet 1+; as TLS
		 * server this is a no-op until the peer's flight arrives.
		 */
		drive_state_machine(sess);
		send_ack_pkt(sess);
	} else if (sess->rekeying && key_id == sess->key_id) {
		trace("RX SOFT_RESET (key_id %u): duplicate, re-ACK", key_id);
		if (sess->rel_recv.recv_next_id == 0)
			sess->rel_recv.recv_next_id =
				1; /* simultaneous reset */
		reliable_queue_ack(&sess->rel_recv, 0);
		send_ack_pkt(sess);
	} else if (sess->state == SESS_ACTIVE && key_id == sess->key_id) {
		/* Our ACK of the reset was lost; without a fresh one the peer
		 * keeps retransmitting it.
		 */
		trace("RX SOFT_RESET (key_id %u): already rekeyed, re-ACK",
		      key_id);
		reliable_queue_ack(&sess->rel_recv, 0);
		send_ack_pkt(sess);
	} else {
		trace("RX DROP: SOFT_RESET key_id=%u state=%d", key_id,
		      sess->state);
	}
}

/* ------------------------------------------------------------------ */
/* Process one incoming reliability-layer payload                       */
/* ------------------------------------------------------------------ */

static void handle_control_payload(struct session *sess, const uint8_t *buf,
				   size_t len, uint8_t opcode)
{
	switch (opcode) {
	case P_CONTROL_HARD_RESET_CLIENT_V2:
		if (sess->cfg.is_initiator)
			break; /* unexpected: we initiated this session */

		if (sess->state == SESS_INIT ||
		    sess->state == SESS_RESET_RCVD) {
			sess->state = SESS_RESET_RCVD;

			/* Send HARD_RESET_SERVER_V2 */
			int pid = reliable_enqueue(
				&sess->rel_send, NULL, 0,
				P_CONTROL_HARD_RESET_SERVER_V2);
			if (pid >= 0)
				send_control_pkt(sess,
						 P_CONTROL_HARD_RESET_SERVER_V2,
						 sess->key_id, NULL, 0,
						 (uint32_t)pid);
		}
		break;

	case P_CONTROL_HARD_RESET_SERVER_V2:
		if (!sess->cfg.is_initiator)
			break; /* unexpected: we are the responder */

		if (sess->state == SESS_RESET_SENT) {
			sess->state = SESS_TLS_HANDSHAKE;
			/* Kick off TLS */
			drive_state_machine(sess);
		}
		break;

	case P_CONTROL_V1:
		if (sess->state == SESS_RESET_RCVD) {
			/* First CONTROL_V1 from client means TLS is starting */
			sess->state = SESS_TLS_HANDSHAKE;
		}
		/* Feed TLS ciphertext into the BIO */
		BIO_write(sess->bio_in, buf, (int)len);
		drive_state_machine(sess);
		break;

	default:
		break;
	}
	(void)buf;
	(void)len;
}

/* ------------------------------------------------------------------ */
/* Simultaneous open (both peers configured to initiate)                */
/* ------------------------------------------------------------------ */

/*
 * Flip an initiator session to the responder (TLS-server) role.  Used
 * on a simultaneous open, before any TLS/key state exists (still in
 * RESET_SENT): switch the tls-crypt key to the responder direction,
 * recreate the SSL object in accept state, and restart the reliability
 * streams so the session can answer the peer's HARD_RESET_CLIENT with a
 * HARD_RESET_SERVER.  Session id, peer session id, socket, peer address
 * and DCO peer id all carry over.
 */
static void session_become_responder(struct session *sess)
{
	sess->cfg.is_initiator = false;
	sess->cfg.wrap_key = sess->cfg.wrap_key_responder;
	/* wrap_pid carries on: the peer never accepted anything we sent
	 * under the initiator key, and a restarted counter would replay ids.
	 * Nothing from the peer was accepted yet either (it could not
	 * decrypt for us as a fellow initiator).
	 */
	memset(&sess->wrap_replay, 0, sizeof(sess->wrap_replay));
	sess->peer_echoed_sid = false;
	sess->tls_started = false;

	reliable_restart(&sess->rel_send);
	reliable_restart(&sess->rel_recv);

	if (session_ssl_new(sess) < 0) {
		sess->state = SESS_ERROR;
		return;
	}
	sess->state = SESS_INIT;
	sess->created_at = now_secs(); /* fresh handshake-age budget */
}

/*
 * Resolve a simultaneous open: both peers were configured to initiate
 * toward each other, so both sent HARD_RESET_CLIENT_V2 and both are TLS
 * clients — which can neither complete a handshake nor (with tls-crypt)
 * even decrypt each other, the static key's two halves being
 * direction-split.  Break the tie deterministically by session id: the
 * peer with the higher id becomes the server (responder role + tls-crypt
 * responder key direction); the lower stays the client.
 *
 * Reached BEFORE the regular tls_crypt_unwrap, which would fail on the
 * wrong-direction key until the winner has flipped.  The tie-break reads
 * the cleartext outer header, but nothing is acted on unauthenticated: a
 * peer's HARD_RESET_CLIENT is wrapped with the initiator-direction key,
 * which is exactly our responder key's decrypt half, so the packet is
 * first verified under it (into the caller's @scratch buffer) and ignored
 * if it does not authenticate.  Otherwise a single spoofed datagram from
 * the remote's address could flip us into a role the real peer's
 * HARD_RESET_SERVER no longer decrypts under, stalling the session until
 * the handshake timeout.  A pulled server never sends HARD_RESET_CLIENT,
 * so pull sessions never flip.
 *
 * Returns true if @sess should keep processing this packet (it is either
 * unaffected, or it just became the responder and can now unwrap the
 * HARD_RESET_CLIENT); false if the packet must be ignored (we remain the
 * client and keep waiting for the peer's HARD_RESET_SERVER, or it did not
 * authenticate).
 */
static bool simopen_resolve(struct session *sess, uint8_t opcode,
			    const uint8_t *buf, size_t len, uint8_t *scratch)
{
	const uint8_t *sender_sid = buf + 1;
	size_t scratch_len;

	if (opcode != P_CONTROL_HARD_RESET_CLIENT_V2 ||
	    !sess->cfg.is_initiator || sess->state != SESS_RESET_SENT)
		return true; /* not a simultaneous-open situation */

	if (sess->cfg.pull)
		return false; /* servers never initiate */

	if (tls_crypt_unwrap(&sess->cfg.wrap_key_responder, buf, len, scratch,
			     &scratch_len) < 0) {
		trace("SIMOPEN: HARD_RESET_CLIENT failed to authenticate");
		return false;
	}

	if (memcmp(sess->session_id, sender_sid, SESSION_ID_SIZE) <= 0) {
		/* our id is lower (or equal): stay the client and keep waiting
		 * for the peer — which will become the server — to reply
		 */
		trace("SIMOPEN: lower session id, staying client");
		return false;
	}

	plogmsg(sess->log_name,
		"peer %u simultaneous open — becoming responder (higher session id)\n",
		sess->cfg.dco_peer_id);
	session_become_responder(sess);
	return sess->state != SESS_ERROR;
}

/* ------------------------------------------------------------------ */
/* Receive a UDP packet                                                  */
/* ------------------------------------------------------------------ */

void session_set_wrap_keys(struct session *sess, const struct tls_wrap_key *ini,
			   const struct tls_wrap_key *resp)
{
	sess->cfg.wrap_key_initiator = *ini;
	sess->cfg.wrap_key_responder = *resp;
	sess->cfg.wrap_key = sess->cfg.is_initiator ? *ini : *resp;
}

/*
 * Does the ACK block opening @plain (@len bytes) acknowledge packets of
 * session @sid?  1 if so, 0 if it carries no ACKs, -1 if it names another
 * session or is cut short.
 */
static int ack_names_session(const uint8_t *plain, size_t len,
			     const uint8_t *sid)
{
	size_t off;

	if (len < 1)
		return -1;
	if (!plain[0])
		return 0;
	off = 1 + (size_t)plain[0] * 4;
	if (len < off + SESSION_ID_SIZE)
		return -1;
	return memcmp(plain + off, sid, SESSION_ID_SIZE) ? -1 : 1;
}

/*
 * May control payload @opcode reach the TLS stream?  A responder feeds
 * none until the initiator has acknowledged our reset under our session
 * id: an initiator that cannot see our replies, behind a spoofed source
 * address, must not draw our first flight, many times its own size and
 * signed at some cost, to that address.
 */
static bool control_payload_allowed(const struct session *sess,
				    uint8_t opcode)
{
	return sess->cfg.is_initiator || sess->peer_echoed_sid ||
	       opcode != P_CONTROL_V1;
}

/*
 * Let a responder's TLS handshake begin on its first TLS data, if the
 * owner allows: false fails the session.
 */
static bool tls_start_allowed(struct session *sess, uint8_t opcode)
{
	if (sess->cfg.is_initiator || sess->tls_started ||
	    opcode != P_CONTROL_V1)
		return true;
	if (sess->cfg.tls_start &&
	    !sess->cfg.tls_start(sess, sess->cfg.hook_arg)) {
		sess->state = SESS_ERROR;
		return false;
	}
	sess->tls_started = true;
	return true;
}

int session_recv_packet(struct session *sess, const uint8_t *buf, size_t len,
			const struct sockaddr *src, socklen_t srclen)
{
	uint8_t plain[MAX_PKT_SIZE];
	size_t plain_len;

	/* a failed session only awaits teardown: it takes nothing more, so
	 * neither asks its owner again nor acknowledges */
	if (sess->state == SESS_ERROR)
		return 0;
	if (len < 1 + SESSION_ID_SIZE)
		return 0;
	/* Anything larger than MAX_PKT_SIZE plus the tls-crypt overhead
	 * cannot be ours and would overflow plain[].
	 */
	if (len > MAX_PKT_SIZE + TLS_CRYPT_OVERHEAD) {
		trace("RX DROP: oversized datagram (wire=%zu)", len);
		return 0;
	}

	/* The opcode/key-id and sender session-id are cleartext in the
	 * tls-crypt wire header (as relied on by the main.c demux).
	 */
	uint8_t opcode, key_id;

	pkt_header_decode(buf[0], &opcode, &key_id);
	const uint8_t *peer_sid = buf + 1;

	/* Resolve a simultaneous open before unwrapping: the role (and thus
	 * the tls-crypt key direction) may have to flip first, and the
	 * triggering HARD_RESET_CLIENT will not decrypt under our current
	 * (client-direction) key.
	 */
	if (!simopen_resolve(sess, opcode, buf, len, plain))
		return 0;

	if (tls_crypt_unwrap(&sess->cfg.wrap_key, buf, len, plain, &plain_len) <
	    0) {
		/* silent drop: invalid auth tag */
		trace("RX DROP: tls-crypt auth failure (wire=%zu)", len);
		return 0;
	}

	/* A renegotiation moves the control channel to a new key_id:
	 * traffic still in flight from a previous negotiation must not
	 * contaminate the fresh reliability windows or TLS stream.  Only a
	 * SOFT_RESET may carry a key_id other than the current one (it
	 * announces the next).  Checked before the ACK block is parsed —
	 * stale ACK ids could otherwise clear unrelated entries in the new
	 * send window.
	 */
	if (opcode != P_CONTROL_SOFT_RESET_V1 && key_id != sess->key_id) {
		trace("RX DROP: op=%u stale key_id=%u (current %u)", opcode,
		      key_id, sess->key_id);
		return 0;
	}

	/* The peer's session id is fixed once learned: a packet from any
	 * other session belongs elsewhere (the tls-crypt key is shared by
	 * every session, so authenticating proves nothing about which one).
	 */
	if (sess->peer_session_id_known &&
	    memcmp(sess->peer_session_id, peer_sid, SESSION_ID_SIZE) != 0) {
		trace("RX DROP: foreign peer session id");
		return 0;
	}

	/* Replay protection: an authentic but already-seen packet (captured
	 * and re-injected, possibly from another address) must not reach
	 * the reliability layer, a SOFT_RESET handler or the address float.
	 */
	if (!tls_crypt_replay_check(&sess->wrap_replay, buf, len)) {
		trace("RX DROP: tls-crypt replay");
		return 0;
	}
	tls_crypt_replay_update(&sess->wrap_replay, buf);

	if (!sess->peer_session_id_known) {
		memcpy(sess->peer_session_id, peer_sid, SESSION_ID_SIZE);
		sess->peer_session_id_known = true;
	}

	/* Remember peer address in case it floated (fresh packets only) */
	if (src && (size_t)srclen <= sizeof(sess->cfg.peer_addr)) {
		memcpy(&sess->cfg.peer_addr, src, srclen);
		sess->cfg.peer_addrlen = srclen;
	}

	/* ACK-only packets have nothing after the session ID (and ACK block) */
	if (opcode == P_ACK_V1) {
		/* The ACK block was processed in reliable_parse_ack_block below */
		/* plain is the re-decrypted payload which might just be empty */
		/* parse ack block from original plain decrypted content */
		/* Actually for P_ACK_V1 the payload from tls_crypt_unwrap is the
		 * ack block + nothing — handled below
		 */
	}

	/*
	 * The unwrapped plaintext (plain, plain_len) is:
	 *   [ack_count(1)] [ack_ids × n] [remote_sid(8)] [packet_id(4)] [control_payload]
	 * for CONTROL packets, or just [ack_block] for ACK packets.
	 */
	const uint8_t *p = plain;
	size_t remaining = plain_len;

	switch (ack_names_session(plain, plain_len, sess->session_id)) {
	case -1:
		trace("RX DROP: ACK for another session");
		return 0;
	case 1:
		sess->peer_echoed_sid = true;
		break;
	}

	/* Parse ACK block (may free slots in the send window) */
	if (!reliable_parse_ack_block(&sess->rel_send, &p, &remaining))
		return 0;

	/* If the ACK freed send-window space, drain any pending BIO data now
	 * rather than waiting for the next session_tick().
	 */
	if (sess->state == SESS_TLS_HANDSHAKE ||
	    sess->state == SESS_KEY_EXCHANGE || sess->state == SESS_PULL ||
	    sess->state == SESS_AUTH_PENDING)
		flush_tls_output(sess);

	if (opcode == P_ACK_V1)
		return 0; /* ACK-only, done */

	/* Packet ID (4 bytes) */
	if (remaining < 4)
		return 0;
	uint32_t pkt_id;

	memcpy(&pkt_id, p, 4);
	pkt_id = ntohl(pkt_id);
	p += 4;
	remaining -= 4;

	trace("RX op=%u pid=%u payload=%zu state=%d", opcode, pkt_id, remaining,
	      sess->state);

	/* SOFT_RESET starts the peer's new stream: handle it before the
	 * (old) receive window, which would discard packet 0 as a
	 * duplicate of the previous stream.  Then fall through to the
	 * delivery loop: packets 1+ that overtook the reset are already
	 * buffered (and ACKed, so the peer will not send them again).
	 */
	if (opcode == P_CONTROL_SOFT_RESET_V1) {
		handle_soft_reset(sess, key_id, pkt_id);
	} else {
		/* Unacknowledged too, so that it is sent again once allowed */
		if (!control_payload_allowed(sess, opcode)) {
			trace("RX DROP: op=%u before our session id was echoed",
			      opcode);
			return 0;
		}
		if (!tls_start_allowed(sess, opcode))
			return 0;

		/* Feed into receive window (the per-packet opcode is stored
		 * with it, so out-of-order delivery keeps each payload's own
		 * opcode rather than the opcode of whichever datagram
		 * happened to flush it).
		 */
		enum rel_recv r = reliable_recv(&sess->rel_recv, pkt_id,
						opcode, p, remaining);

		/* Not ACKed, so that the peer sends it again */
		if (r == REL_RECV_DROPPED) {
			trace("RX DROP: pid=%u beyond the recv window", pkt_id);
			return 0;
		}

		reliable_queue_ack(&sess->rel_recv, pkt_id);

		if (r == REL_RECV_DUPLICATE) {
			trace("RX DROP: pid=%u duplicate", pkt_id);
			/* A duplicate means our ACK was lost: re-send it now,
			 * or the peer keeps retransmitting. A responder waits
			 * for the session id echo first, so that a spoofed
			 * source cannot draw a reply per repeated reset.
			 */
			if (sess->cfg.is_initiator || sess->peer_echoed_sid)
				send_ack_pkt(sess);
			return 0;
		}
	}

	/* Deliver in-order payloads */
	size_t plen;
	uint8_t pop_opcode;
	const uint8_t *payload;

	while ((payload = reliable_next_inorder(&sess->rel_recv, &plen,
						&pop_opcode)) != NULL) {
		handle_control_payload(sess, payload, plen, pop_opcode);
	}

	/* Send any pending ACKs */
	send_ack_pkt(sess);
	return 0;
}

/* ------------------------------------------------------------------ */
/* Tick: retransmit + flush TLS output                                  */
/* ------------------------------------------------------------------ */

void session_tick(struct session *sess)
{
	time_t now = now_secs();

	/* Retransmit overdue send-window entries */
	const struct rel_entry *e;

	while ((e = reliable_retransmit(&sess->rel_send, now_ms())) != NULL) {
		trace("RETX op=%u pid=%u (timeout now %dms)", e->opcode,
		      e->packet_id, e->timeout_ms);
		send_control_pkt(sess, e->opcode, sess->key_id, e->buf, e->len,
				 e->packet_id);
	}

	/* Drive any pending TLS state transitions and flush residual BIO output.
	 * The flush covers the case where the send window was full during a
	 * previous flush_tls_output() call and data was left in the BIO.
	 */
	if (sess->state == SESS_TLS_HANDSHAKE ||
	    sess->state == SESS_KEY_EXCHANGE || sess->state == SESS_PULL ||
	    sess->state == SESS_AUTH_PENDING) {
		flush_tls_output(sess);
		drive_state_machine(sess);
	}

	/* Pull: ask again until the server pushes our options.  Stops once
	 * auth is deferred (SESS_AUTH_PENDING): the server withholds the reply
	 * on purpose and pushes it unsolicited (REQUEST_PUSH) when ready.
	 */
	if (sess->state == SESS_PULL && !sess->push_acc &&
	    now - sess->last_push_req >= 2)
		send_push_request(sess);

	/* Periodic renegotiation: replace the data-channel keys in-band
	 * without disturbing the data plane.  Both sides run the timer
	 * (as in OpenVPN); whoever fires first starts the rekey, and a
	 * simultaneous start converges on the same key_id.
	 */
	if (sess->state == SESS_ACTIVE && sess->cfg.reneg_sec > 0 &&
	    now - sess->keys_installed_at >= sess->cfg.reneg_sec)
		session_rekey_start(sess);
}
