// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — configuration parsing (command line and config file)
 *
 * The config file uses OpenVPN's format: one option per line (without
 * the "--" prefix), whitespace-separated arguments, '#' or ';' comments,
 * and inline credential blocks:
 *
 *   <cert>
 *   -----BEGIN CERTIFICATE-----
 *   ...
 *   -----END CERTIFICATE-----
 *   </cert>
 *
 * Supported blocks: <ca> <cert> <key> <tls-crypt> <tls-crypt-v2>
 * <peer-fingerprint>
 * (the latter holding one fingerprint per line, as in OpenVPN 2.6) and
 * <peer> (raw-key auth: a 'name' and a 'pubkey' line per trusted peer,
 * plus optional 'vpn-ip' lines pinning the VPN IPs it may claim).
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#define _GNU_SOURCE

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include <openssl/ssl.h> /* OPENSSL_cleanse (OpenSSL and wolfSSL compat) */

#include "config.h"
#include "log.h"
#include "rawkey.h"

#define MAX_CONFIG_DEPTH 5 /* nested "config" includes */
#define MAX_LINE_TOKENS 8

/* apply_option()/store_inline() sentinel: the option/inline tag is not
 * one uvpn understands.  In a config file these are skipped (so a stock
 * OpenVPN config can be fed unmodified); on the command line they are an
 * error. */
#define OPT_UNKNOWN (-2)

/*
 * Find the closing line of the inline block <@tag> whose content starts at
 * @content: a line that is "</tag>", with nothing around it but blanks.
 * Stock ignores the rest of that line; uvpn must not parse it as
 * an option either, so trailing text is an error.  On success the content
 * ends there and *@next is where parsing resumes.
 *
 * @return  0, -1 if there is no closing line, -2 if it has trailing text
 */
static int block_end(char *content, const char *tag, char **next)
{
	char closing[40];

	snprintf(closing, sizeof(closing), "</%s>", tag);
	for (char *q = content; (q = strstr(q, closing)) != NULL; q++) {
		char *b = q;

		while (b > content && (b[-1] == ' ' || b[-1] == '\t'))
			b--;
		if (b != content && b[-1] != '\n')
			continue;

		char *r = q + strlen(closing);

		while (*r == ' ' || *r == '\t')
			r++;
		if (*r && *r != '\n')
			return -2;
		*b = '\0';
		*next = *r ? r + 1 : r;
		return 0;
	}
	return -1;
}

void usage(const char *prog)
{
	logmsg(
		"Usage: %s [--config FILE] [OPTIONS]\n"
		"\n"
		"Options (as --opt on the command line, or one 'opt args' per\n"
		"line in a config file):\n"
		"  config FILE                 load options from FILE\n"
		"  port N                      UDP port to bind (default 1194)\n"
		"  dev IFACE                   ovpn interface name (optional;\n"
		"                              default: first free uvpnX)\n"
		"  remote HOST [PORT]          peer to connect to, OpenVPN style\n"
		"                              (repeatable; PORT space-separated,\n"
		"                              defaults to --port; IPv6 host bare)\n"
		"  tls-crypt FILE|BASE64       tls-crypt static key: a file, or\n"
		"                              (if not a file) a base64 key\n"
		"  no-tls-crypt                a server we pull from has none\n"
		"  tls-crypt-v2 FILE           tls-crypt-v2 client key (pull only)\n"
		"  cert FILE | key FILE        own certificate / private key\n"
		"  ca FILE                     CA bundle for peer verification\n"
		"  peer-fingerprint SHA256:..  acceptable peer cert (repeatable)\n"
		"  privkey BASE64              own Ed25519 private key (raw-key\n"
		"                              auth; base64 DER PKCS#8, see\n"
		"                              --genkey)\n"
		"  pubkey BASE64               own Ed25519 public key (base64\n"
		"                              DER SPKI)\n"
		"  ifconfig VPN_IPV4 [PEER]    local VPN IPv4 (announced in-band);\n"
		"                              optional peer VPN IPv4 for peers\n"
		"                              that announce none (OpenVPN p2p)\n"
		"  ifconfig-ipv6 VPN_IPV6 [PEER]  local VPN IPv6 (announced\n"
		"                              in-band); optional peer VPN IPv6\n"
		"                              for peers that announce none\n"
		"  keepalive INTERVAL TIMEOUT  data-channel keepalive (seconds)\n"
		"  reneg-sec N                 renegotiate data keys every N\n"
		"                              seconds (default 3600, 0 = off)\n"
		"  tls-groups LIST             key-exchange groups to offer, by\n"
		"                              name, ':'-separated (default: the hybrid\n"
		"                              ML-KEM X25519MLKEM768:\n"
		"                              SecP384r1MLKEM1024); others warn\n"
		"  pull                        request and apply server-pushed\n"
		"                              options (connect to OpenVPN\n"
		"                              servers in --mode server); each\n"
		"                              remote talks over its own UDP\n"
		"                              socket\n"
		"  remote-random               with pull, try the remotes in a\n"
		"                              random order\n"
		"  server-poll-timeout N       with pull, move on to the next\n"
		"                              remote when one does not answer\n"
		"                              within N seconds\n"
		"\n"
		"In a config file, ca/cert/key/tls-crypt/peer-fingerprint may be\n"
		"given inline as OpenVPN-style <tag>...</tag> blocks.  Raw-key auth\n"
		"lists trusted peers as <peer> blocks holding 'name' and 'pubkey'\n"
		"lines, plus optional 'vpn-ip' lines pinning the VPN IPs the peer\n"
		"may claim (mutually exclusive with cert/ca/peer-fingerprint).\n"
		"A peer's remotes are alternatives, tried in turn; a <connection>\n"
		"block is a remote with settings of its own.  To connect to another\n"
		"server at the same time, give it a <peer> block with 'name',\n"
		"'client', its remotes and its settings, inline or as 'config FILE'.\n"
		"\n"
		"One-shot:\n"
		"  --genkey                    print a fresh Ed25519 keypair as\n"
		"                              'privkey'/'pubkey' config directives\n"
		"                              and exit\n"
		"  --genkey-tls-crypt          print a fresh tls-crypt static key as\n"
		"                              a 'tls-crypt BASE64' config directive\n"
		"                              and exit\n",
		prog);
}

static int parse_fingerprint(const char *str, uint8_t out[32])
{
	/* Accept "SHA256:AB:CD:..." or "AB:CD:..." */
	if (strncasecmp(str, "SHA256:", 7) == 0)
		str += 7;

	int n = 0;

	while (*str && n < 32) {
		unsigned int b;

		if (sscanf(str, "%02x", &b) != 1)
			return -1;
		out[n++] = (uint8_t)b;
		str += 2;
		if (*str == ':')
			str++;
	}
	return (n == 32) ? 0 : -1;
}

/*
 * Parse a transport-protocol token, accepting OpenVPN's spellings.  uvpn is
 * role-symmetric, so the client/server suffix carries no extra meaning here:
 * any tcp* spelling selects TCP, any udp* spelling UDP.  Returns 0 and sets
 * *out on success, -1 on an unrecognised token.
 */
static int parse_proto(const char *s, int *out)
{
	if (!strcmp(s, "udp") || !strcmp(s, "udp4") || !strcmp(s, "udp6")) {
		*out = UVPN_PROTO_UDP;
		return 0;
	}
	if (!strcmp(s, "tcp") || !strcmp(s, "tcp4") || !strcmp(s, "tcp6") ||
	    !strcmp(s, "tcp-client") || !strcmp(s, "tcp4-client") ||
	    !strcmp(s, "tcp6-client") || !strcmp(s, "tcp-server") ||
	    !strcmp(s, "tcp4-server") || !strcmp(s, "tcp6-server")) {
		*out = UVPN_PROTO_TCP;
		return 0;
	}
	return -1;
}

static bool is_number(const char *s)
{
	if (!*s)
		return false;
	for (; *s; s++)
		if (!isdigit((unsigned char)*s))
			return false;
	return true;
}

/*
 * @v (@n of @cap elements of @size used) with room for one more: @v itself,
 * or a larger copy of it; NULL when out of memory (@v is left as it was).
 */
static void *grow(void *v, int n, int *cap, size_t size)
{
	if (n < *cap)
		return v;

	int nc = *cap ? *cap * 2 : 16;
	void *p = realloc(v, (size_t)nc * size);

	if (p)
		*cap = nc;
	return p;
}

static int add_fingerprint(struct conn_cfg *c, const char *what,
			   const char *str)
{
	struct fp_list *l = &c->fps;

	if (l->count >= MAX_FPS) {
		logmsg("config: %s: too many fingerprints (max %d)\n", what,
		       MAX_FPS);
		return -1;
	}

	void *p = grow(l->fp, l->count, &l->cap, sizeof(*l->fp));

	if (!p) {
		logmsg("config: %s: out of memory\n", what);
		return -1;
	}
	l->fp = p;
	if (parse_fingerprint(str, l->fp[l->count]) < 0) {
		logmsg("config: %s: invalid fingerprint: %s\n", what, str);
		return -1;
	}
	l->count++;
	return 0;
}

/*
 * The next entry of @a->peers, uninitialised, or NULL (logged) when there
 * can be no more.  It moves the peers: a pointer to one is good until then.
 */
static struct peer_cfg *peer_slot(struct args *a)
{
	if (a->peer_count >= MAX_PEERS) {
		logmsg("config: too many peers (max %d)\n", MAX_PEERS);
		return NULL;
	}

	void *p = grow(a->peers, a->peer_count, &a->peer_cap,
		       sizeof(*a->peers));

	if (!p) {
		logmsg("config: out of memory\n");
		return NULL;
	}
	a->peers = p;
	return &a->peers[a->peer_count++];
}

/* A new peer at the end of @a->peers, or NULL (logged) */
static struct peer_cfg *new_peer(struct args *a)
{
	struct peer_cfg *pe = peer_slot(a);

	if (pe)
		memset(pe, 0, sizeof(*pe));
	return pe;
}

/* The profile's own peer, which holds the remotes given at the top: created
 * where its first remote appears.  NULL (logged) when the peers are full.
 */
static struct peer_cfg *top_peer(struct args *a)
{
	for (int i = 0; i < a->peer_count; i++)
		if (a->peers[i].top)
			return &a->peers[i];

	struct peer_cfg *pe = new_peer(a);

	if (pe) {
		pe->name = "profile";
		pe->top = true;
	}
	return pe;
}

/* A new remote of @pe, or NULL (logged) when its remotes are full */
static struct remote_cfg *new_remote(struct peer_cfg *pe)
{
	if (pe->remote_count >= MAX_PEER_REMOTES) {
		logmsg("config: too many remotes (max %d)\n",
		       MAX_PEER_REMOTES);
		return NULL;
	}

	struct remote_cfg *r = &pe->remotes[pe->remote_count++];

	memset(r, 0, sizeof(*r));
	return r;
}

static int add_remote(struct args *a, const char *host, int port, int proto)
{
	struct peer_cfg *pe = top_peer(a);
	struct remote_cfg *r = pe ? new_remote(pe) : NULL;

	if (!r)
		return -1;
	if (strlen(host) > REMOTE_HOST_MAX) {
		logmsg("config: remote: host name too long\n");
		return -1;
	}
	r->host = host;
	r->port = port;
	r->proto = proto;
	return 0;
}

/* A no-argument flag token of --redirect-gateway (besides "ipv6"/"!ipv4",
 * which carry meaning).  Recognized so CLI parsing consumes them and stops at
 * the next "--option"; their behaviour is host-specific and not modelled here.
 */
static bool is_redirect_flag(const char *s)
{
	static const char *const flags[] = {
		"def1",	     "bypass-dhcp", "bypass-dns",	 "local",
		"autolocal", "block-local", "block-local-dns", NULL,
	};

	for (int i = 0; flags[i]; i++)
		if (!strcmp(s, flags[i]))
			return true;
	return false;
}

static int config_load_depth(const char *path, struct args *a, int depth);
static int conn_item(struct conn_cfg *c, const char *what, const char *tag,
		     const char *dir, char *val);

/*
 * Apply one option with its arguments.
 *
 * @opt:   option name without the "--" prefix
 * @rest:  following tokens that MAY belong to this option
 * @nrest: how many of them are available
 * @depth: config-file include depth (for the "config" option)
 *
 * Returns the number of tokens consumed from @rest, or -1 on error.
 */
static int apply_option(struct args *a, const char *opt, char *const *rest,
			int nrest, int depth)
{
#define NEED(n)                                                                \
	do {                                                                   \
		if (nrest < (n)) {                                             \
			logmsg("config: missing argument for '%s'\n", \
				opt);                                          \
			return -1;                                             \
		}                                                              \
	} while (0)

	if (!strcmp(opt, "config")) {
		NEED(1);
		if (config_load_depth(rest[0], a, depth + 1) < 0)
			return -1;
		return 1;
	} else if (!strcmp(opt, "remote")) {
		NEED(1);
		/* OpenVPN style: "remote HOST [PORT] [PROTO]", space-separated.
		 * The port is a separate token (not "HOST:PORT"); when omitted
		 * the --port default applies.  An IPv6 host is given bare (no
		 * brackets).  An optional trailing proto token (udp/tcp...)
		 * sets this remote's transport, overriding the global --proto.
		 */
		int consumed = 1, port = 0, proto = UVPN_PROTO_UNSET;

		if (nrest >= 2 && is_number(rest[1])) {
			port = atoi(rest[1]);
			consumed = 2;
		}
		/* Optionally consume a trailing proto token (udp/tcp...).  Only
		 * when it actually parses as one: on the command line the next
		 * token is usually the following "--option", which must be left
		 * for the main loop (a config file ignores any surplus).
		 */
		if (nrest > consumed && parse_proto(rest[consumed], &proto) == 0)
			consumed++;
		return add_remote(a, rest[0], port, proto) < 0 ? -1 : consumed;
	} else if (!strcmp(opt, "port")) {
		NEED(1);
		a->port = atoi(rest[0]);
		return 1;
	} else if (!strcmp(opt, "proto")) {
		NEED(1);
		if (parse_proto(rest[0], &a->proto) < 0) {
			logmsg("config: unknown proto '%s'\n", rest[0]);
			return -1;
		}
		return 1;
	} else if (!strcmp(opt, "dev")) {
		NEED(1);
		a->dev = rest[0];
		return 1;
	} else if (!strcmp(opt, "tls-crypt") || !strcmp(opt, "tls-crypt-v2") ||
		   !strcmp(opt, "cert") || !strcmp(opt, "key") ||
		   !strcmp(opt, "ca") || !strcmp(opt, "peer-fingerprint") ||
		   !strcmp(opt, "remote-cert-tls") ||
		   !strcmp(opt, "tls-groups") ||
		   !strcmp(opt, "server-poll-timeout") ||
		   !strcmp(opt, "connect-timeout")) {
		/* settings for connecting: the top's (see struct args) */
		NEED(1);
		return conn_item(&a->conn, "config", NULL, opt, rest[0]) < 0 ?
			       -1 :
			       1;
	} else if (!strcmp(opt, "privkey")) {
		/* our own Ed25519 private key (base64 DER PKCS#8) — selects
		 * raw-key authentication (see <peer> blocks) */
		NEED(1);
		a->privkey_b64 = rest[0];
		return 1;
	} else if (!strcmp(opt, "pubkey")) {
		/* our own Ed25519 public key (base64 DER SPKI) */
		NEED(1);
		a->pubkey_b64 = rest[0];
		return 1;
	} else if (!strcmp(opt, "ifconfig")) {
		NEED(1);
		a->local_vpn4 = rest[0];
		/* Optional second address: the peer's VPN IPv4, as in OpenVPN's
		 * p2p "--ifconfig local remote".  Static fallback for peers
		 * that announce no IV_IPV4 (e.g. stock OpenVPN).
		 */
		struct in_addr dummy;

		if (nrest >= 2 && inet_pton(AF_INET, rest[1], &dummy) == 1) {
			a->peer_vpn4 = rest[1];
			return 2;
		}
		return 1;
	} else if (!strcmp(opt, "ifconfig-ipv6")) {
		NEED(1);
		a->local_vpn6 = rest[0];
		/* Optional second address: the peer's VPN IPv6 (OpenVPN p2p
		 * "--ifconfig-ipv6 local remote").  Static fallback for peers
		 * that announce no IV_IPV6.
		 */
		struct in6_addr dummy6;

		if (nrest >= 2 && inet_pton(AF_INET6, rest[1], &dummy6) == 1) {
			a->peer_vpn6 = rest[1];
			return 2;
		}
		return 1;
	} else if (!strcmp(opt, "keepalive")) {
		NEED(2);
		a->keepalive_interval = atoi(rest[0]);
		a->keepalive_timeout = atoi(rest[1]);
		return 2;
	} else if (!strcmp(opt, "reneg-sec")) {
		NEED(1);
		a->reneg_sec = atoi(rest[0]);
		return 1;
	} else if (!strcmp(opt, "pull") || !strcmp(opt, "client")) {
		/* Stock OpenVPN's "client" expands to "tls-client" + "pull".
		 * uvpn has no client/server split (see is_initiator), so the
		 * pull half is the only part that matters here — accepting the
		 * alias lets a stock client config be used unmodified.
		 */
		a->pull = 1;
		return 0;
	} else if (!strcmp(opt, "no-tls-crypt")) {
		a->conn.no_tls_crypt = true;
		return 0;
	} else if (!strcmp(opt, "remote-random")) {
		struct peer_cfg *pe = top_peer(a);

		if (!pe)
			return -1;
		pe->remote_random = true;
		return 0;
	} else if (!strcmp(opt, "auth-user-pass")) {
		/* optional FILE argument; bare form expects the credentials
		 * inline (<auth-user-pass> block) or injected by an embedder
		 */
		if (nrest >= 1) {
			a->conn.auth_user_pass_file = rest[0];
			return 1;
		}
		return 0;
	} else if (!strcmp(opt, "tun-fd")) {
		/* Managed-tun mode: run the data plane over this externally
		 * created and configured tun fd instead of creating/owning
		 * the device.  Used when embedding uvpn (Android VpnService:
		 * the fd from establish().detachFd()); implies the userspace
		 * libdco backend.  See struct platform_ops.
		 */
		NEED(1);
		a->tun_fd = atoi(rest[0]);
		return 1;
	} else if (!strcmp(opt, "redirect-gateway") ||
		   !strcmp(opt, "redirect-gateway-ipv6")) {
		/* Locally send the default route through the tunnel (like stock
		 * OpenVPN's client-side --redirect-gateway).  OpenVPN semantics:
		 * IPv4 is redirected by default, the "ipv6" flag adds IPv6, the
		 * "!ipv4" flag drops IPv4.  Same flag handling as a pushed
		 * redirect-gateway (see apply_push_reply); other host-specific
		 * flags are accepted and ignored.
		 */
		int consumed = 0;

		a->redirect_gw4 = true;
		if (!strcmp(opt, "redirect-gateway-ipv6"))
			a->redirect_gw6 = true;
		for (; consumed < nrest; consumed++) {
			if (!strcmp(rest[consumed], "ipv6"))
				a->redirect_gw6 = true;
			else if (!strcmp(rest[consumed], "!ipv4"))
				a->redirect_gw4 = false;
			else if (!is_redirect_flag(rest[consumed]))
				break; /* not a flag: the next option */
		}
		return consumed;
	}

	return OPT_UNKNOWN;
#undef NEED
}

/* ------------------------------------------------------------------ */
/* Config file                                                          */
/* ------------------------------------------------------------------ */

/*
 * Read the file @fp (named @path in messages) whole, drop CRs from its
 * line ends (as a config written on Windows has), and close it.  The
 * buffer is intentionally never freed: option arguments and inline blocks
 * point straight into it and are used for the whole process lifetime.
 */
/* room for MAX_PEERS <peer> blocks of a hundred bytes or so */
#define CONFIG_FILE_MAX (16 * 1024 * 1024)

static char *config_read_fp(FILE *fp, const char *path)
{
	fseek(fp, 0, SEEK_END);
	long size = ftell(fp);

	fseek(fp, 0, SEEK_SET);
	if (size < 0 || size > CONFIG_FILE_MAX) {
		logmsg("config: %s: unreasonable file size\n", path);
		fclose(fp);
		return NULL;
	}

	char *buf = malloc((size_t)size + 1);

	if (!buf || fread(buf, 1, (size_t)size, fp) != (size_t)size) {
		logmsg("config: failed to read %s\n", path);
		free(buf);
		fclose(fp);
		return NULL;
	}
	buf[size] = '\0';
	fclose(fp);

	char *w = buf;

	for (const char *r = buf; *r; r++)
		if (*r != '\r')
			*w++ = *r;
	*w = '\0';
	return buf;
}

static char *config_read_path(const char *path)
{
	/* binary: in text mode Windows would shrink CRLFs, so the read would
	 * come up short of the size ftell() reports
	 */
	FILE *fp = fopen(path, "rb");

	if (!fp) {
		logmsg("%s: %s\n", path, strerror(errno));
		return NULL;
	}
	return config_read_fp(fp, path);
}

/* ------------------------------------------------------------------ */
/* Block bodies: <connection> and <peer>                                */
/* ------------------------------------------------------------------ */

/*
 * block_next - the next item of the block body at *@pp: a directive line,
 * split into @dir and @val (the rest of the line, possibly empty), or a
 * nested <tag>...</tag> block, with @dir NULL, @tag its name and @val its
 * content, taken verbatim.  Blank and comment lines are skipped.  Returns
 * 1 per item, 0 at the end, -1 on a malformed block (logged, naming @what).
 */
static int block_next(char **pp, const char *what, char *tag, size_t tagsz,
		      char **dir, char **val)
{
	char *p = *pp;

	while (*p) {
		char *l = p;
		char *nl = strchr(p, '\n');

		if (nl) {
			*nl = '\0';
			p = nl + 1;
		} else {
			p += strlen(p);
		}

		/* trim surrounding whitespace (incl. a trailing CR) */
		while (isspace((unsigned char)*l))
			l++;
		size_t ll = strlen(l);

		while (ll && isspace((unsigned char)l[ll - 1]))
			l[--ll] = '\0';
		if (*l == '\0' || *l == '#' || *l == ';')
			continue;

		if (l[0] == '<' && l[1] != '/' && l[ll - 1] == '>') {
			size_t tl = ll - 2;
			char *content = p;
			int e;

			if (tl == 0 || tl >= tagsz) {
				logmsg("config: <%s>: bad tag\n", what);
				return -1;
			}
			memcpy(tag, l + 1, tl);
			tag[tl] = '\0';
			e = block_end(content, tag, &p);
			if (e < 0) {
				logmsg(e == -2 ?
				       "config: <%s>: text after </%s>\n" :
				       "config: <%s>: unterminated <%s> block\n",
				       what, tag);
				return -1;
			}
			*dir = NULL;
			*val = content;
			*pp = p;
			return 1;
		}

		char *v = l;

		while (*v && !isspace((unsigned char)*v))
			v++;
		if (*v) {
			*v++ = '\0';
			while (isspace((unsigned char)*v))
				v++;
		}
		*dir = l;
		*val = v;
		*pp = p;
		return 1;
	}
	*pp = p;
	return 0;
}

/* "HOST [PORT] [PROTO]", the value of a remote line in a block, into @r */
static int parse_remote_val(char *val, const char *what, struct remote_cfg *r)
{
	char *sp = val;

	while (*sp && !isspace((unsigned char)*sp))
		sp++;
	if (*sp) {
		*sp++ = '\0';
		while (isspace((unsigned char)*sp))
			sp++;

		/* sp: the first extra token; split a possible second off */
		char *tok2 = sp;

		while (*tok2 && !isspace((unsigned char)*tok2))
			tok2++;
		if (*tok2) {
			*tok2++ = '\0';
			while (isspace((unsigned char)*tok2))
				tok2++;
		}
		if (is_number(sp)) {
			r->port = atoi(sp);
			if (*tok2 && parse_proto(tok2, &r->proto) < 0) {
				logmsg("config: <%s>: unknown proto '%s'\n",
				       what, tok2);
				return -1;
			}
		} else if (*sp && parse_proto(sp, &r->proto) < 0) {
			logmsg("config: <%s>: unknown proto '%s'\n", what, sp);
			return -1;
		}
	}
	if (!*val) {
		logmsg("config: <%s>: remote needs a host\n", what);
		return -1;
	}
	if (strlen(val) > REMOTE_HOST_MAX) {
		logmsg("config: <%s>: remote host name too long\n", what);
		return -1;
	}
	r->host = val;
	return 0;
}

/*
 * One setting for connecting to a server or peer, given in a block or at
 * the top of the config: @dir with its value @val, or, with @dir NULL, a
 * nested block named @tag with its content @val.  Returns 0 when taken,
 * OPT_UNKNOWN when it is none of these, -1 on a bad value (logged).
 */
static int conn_item(struct conn_cfg *c, const char *what, const char *tag,
		     const char *dir, char *val)
{
	if (!dir) {
		if (!strcmp(tag, "cert")) {
			c->cert_inline = val;
		} else if (!strcmp(tag, "key")) {
			c->key_inline = val;
		} else if (!strcmp(tag, "ca")) {
			c->ca_inline = val;
		} else if (!strcmp(tag, "auth-user-pass")) {
			c->auth_user_pass_inline = val;
		} else if (!strcmp(tag, "tls-crypt")) {
			c->tls_crypt_inline = val;
		} else if (!strcmp(tag, "tls-crypt-v2")) {
			/* shares the one-line form's field, which is a file
			 * unless it holds the key: so the key it must be
			 */
			if (!strstr(val, "-----BEGIN OpenVPN tls-crypt-v2 client key-----")) {
				logmsg("config: %s: <tls-crypt-v2> holds no client key\n",
				       what);
				return -1;
			}
			c->tls_crypt_v2 = val;
		} else if (!strcmp(tag, "peer-fingerprint")) {
			/* one per line (OpenVPN 2.6 block form) */
			char *save = NULL;

			for (char *l = strtok_r(val, "\n", &save); l;
			     l = strtok_r(NULL, "\n", &save)) {
				while (isspace((unsigned char)*l))
					l++;
				if (*l && add_fingerprint(c, what, l) < 0)
					return -1;
			}
		} else {
			return OPT_UNKNOWN;
		}
		return 0;
	}

	if (!strcmp(dir, "proto")) {
		if (parse_proto(val, &c->proto) < 0) {
			logmsg("config: %s: unknown proto '%s'\n", what, val);
			return -1;
		}
	} else if (!strcmp(dir, "cert")) {
		c->cert_file = val;
	} else if (!strcmp(dir, "key")) {
		c->key_file = val;
	} else if (!strcmp(dir, "ca")) {
		c->ca_file = val;
	} else if (!strcmp(dir, "tls-crypt")) {
		c->tls_crypt = val;
	} else if (!strcmp(dir, "tls-crypt-v2")) {
		c->tls_crypt_v2 = val;
	} else if (!strcmp(dir, "auth-user-pass")) {
		/* bare form: credentials in an <auth-user-pass> block, or
		 * injected by an embedder
		 */
		if (*val)
			c->auth_user_pass_file = val;
	} else if (!strcmp(dir, "peer-fingerprint")) {
		return add_fingerprint(c, what, val);
	} else if (!strcmp(dir, "no-tls-crypt")) {
		c->no_tls_crypt = true;
	} else if (!strcmp(dir, "tls-groups")) {
		c->tls_groups = val;
	} else if (!strcmp(dir, "remote-cert-tls")) {
		/* Only the server variant: uvpn connects to servers (pull)
		 * and to mesh peers, never to clients it would vet this way.
		 */
		if (strcmp(val, "server") != 0) {
			logmsg("config: %s: remote-cert-tls %s: only 'server' is supported\n",
			       what, val);
			return -1;
		}
		c->remote_cert_tls_server = true;
	} else if (!strcmp(dir, "server-poll-timeout") ||
		   !strcmp(dir, "connect-timeout")) {
		/* connect-timeout is stock's older name for it */
		c->server_poll_timeout = atoi(val);
		if (c->server_poll_timeout <= 0) {
			logmsg("config: %s: %s must be positive\n", what, dir);
			return -1;
		}
	} else {
		return OPT_UNKNOWN;
	}
	return 0;
}

/* Give @c whatever @base sets and it does not */
static void conn_inherit(struct conn_cfg *c, const struct conn_cfg *base)
{
	if (!c->cert_file && !c->cert_inline) {
		c->cert_file = base->cert_file;
		c->cert_inline = base->cert_inline;
	}
	if (!c->key_file && !c->key_inline) {
		c->key_file = base->key_file;
		c->key_inline = base->key_inline;
	}
	/* what to trust (ca, peer-fingerprints) and the control channel
	 * key (or no-tls-crypt) are each taken whole or not at all
	 */
	if (!c->ca_file && !c->ca_inline && !c->fps.count) {
		c->ca_file = base->ca_file;
		c->ca_inline = base->ca_inline;
		c->fps = base->fps; /* shared; neither grows any more */
	}
	if (!c->tls_crypt && !c->tls_crypt_inline && !c->tls_crypt_v2 &&
	    !c->no_tls_crypt) {
		c->tls_crypt = base->tls_crypt;
		c->tls_crypt_inline = base->tls_crypt_inline;
		c->tls_crypt_v2 = base->tls_crypt_v2;
		c->no_tls_crypt = base->no_tls_crypt;
	}
	if (!c->auth_user_pass_file && !c->auth_user_pass_inline) {
		c->auth_user_pass_file = base->auth_user_pass_file;
		c->auth_user_pass_inline = base->auth_user_pass_inline;
	}
	c->remote_cert_tls_server |= base->remote_cert_tls_server;
	if (!c->tls_groups)
		c->tls_groups = base->tls_groups;
	if (!c->server_poll_timeout)
		c->server_poll_timeout = base->server_poll_timeout;
	if (c->proto == UVPN_PROTO_UNSET)
		c->proto = base->proto;
}

/*
 * A <connection> block: a remote of @pe, with settings of its own (a uvpn
 * extension; stock takes it as one of the alternatives).  Anything it does
 * not know is an error at the top; in a <peer> (a profile) it is skipped,
 * as it is there outside the block.
 */
static int parse_connection(struct peer_cfg *pe, char *content, bool lenient)
{
	struct remote_cfg *r = new_remote(pe);
	struct conn_cfg *own = calloc(1, sizeof(*own));
	char *p = content;
	char tag[32];
	char *dir, *val;
	int n;

	if (!r || !own) {
		free(own);
		return -1;
	}
	r->own = own; /* like the config buffer, kept for the process */
	while ((n = block_next(&p, "connection", tag, sizeof(tag), &dir,
			       &val)) > 0) {
		int c;

		if (dir && !strcmp(dir, "remote"))
			c = parse_remote_val(val, "connection", r);
		else
			c = conn_item(own, "<connection>", tag, dir, val);
		if (c == OPT_UNKNOWN && lenient) {
			logmsg(dir ? "config: <connection>: ignoring '%s'\n" :
				     "config: <connection>: ignoring <%s> block\n",
			       dir ? dir : tag);
			continue;
		}
		if (c == OPT_UNKNOWN) {
			if (dir)
				logmsg("config: <connection>: unknown directive '%s'\n",
				       dir);
			else
				logmsg("config: <connection>: unsupported inline <%s> block\n",
				       tag);
			return -1;
		}
		if (c < 0)
			return -1;
	}
	if (n < 0)
		return -1;
	if (!r->host) {
		logmsg("config: <connection> requires a 'remote'\n");
		return -1;
	}
	return 0;
}

static int peer_walk(struct peer_cfg *pe, char *content, int depth,
		     bool *unknown);

/* One item of a <peer> body; see parse_peer() */
static int peer_item(struct peer_cfg *pe, const char *tag, char *dir,
		     char *val, int depth, bool *unknown)
{
	int c;

	if (!dir) {
		if (!strcmp(tag, "connection"))
			return parse_connection(pe, val, true);
	} else if (!strcmp(dir, "name")) {
		pe->name = val;
		return 0;
	} else if (!strcmp(dir, "pubkey")) {
		pe->pubkey_b64 = val;
		return 0;
	} else if (!strcmp(dir, "vpn-ip")) {
		/* pin the VPN IP this peer may claim (one per family); see
		 * vpn_claim_resolve()
		 */
		uint8_t buf[16];

		if (inet_pton(AF_INET, val, buf) == 1 && !pe->vpn_ip4) {
			pe->vpn_ip4 = val;
		} else if (inet_pton(AF_INET6, val, buf) == 1 &&
			   !pe->vpn_ip6) {
			pe->vpn_ip6 = val;
		} else {
			logmsg("config: <peer>: bad or duplicate vpn-ip '%s'\n",
			       val);
			return -1;
		}
		return 0;
	} else if (!strcmp(dir, "pull") || !strcmp(dir, "client")) {
		pe->pull = true;
		return 0;
	} else if (!strcmp(dir, "remote-random")) {
		pe->remote_random = true;
		return 0;
	} else if (!strcmp(dir, "port") || !strcmp(dir, "rport")) {
		/* in a profile, the server's port */
		int port = atoi(val);

		if (port < 1 || port > 65535) {
			logmsg("config: <peer>: bad port '%s'\n", val);
			return -1;
		}
		pe->port = port;
		return 0;
	} else if (!strcmp(dir, "remote")) {
		struct remote_cfg *r = new_remote(pe);

		return r ? parse_remote_val(val, "peer", r) : -1;
	} else if (!strcmp(dir, "config")) {
		/* a profile file: its settings are this peer's */
		if (depth + 1 >= MAX_CONFIG_DEPTH) {
			logmsg("config: include depth limit reached at %s\n",
			       val);
			return -1;
		}

		char *buf = config_read_path(val);

		return buf ? peer_walk(pe, buf, depth + 1, unknown) : -1;
	}

	c = conn_item(&pe->conn, "<peer>", tag, dir, val);
	if (c == OPT_UNKNOWN) {
		/* instance-wide options (dev, port, verb, ...) and what uvpn
		 * does not know are skipped, as in a config file
		 */
		if (dir)
			logmsg("config: <peer>: ignoring '%s'\n", dir);
		else
			logmsg("config: <peer>: ignoring <%s> block\n", tag);
		*unknown = true;
		return 0;
	}
	return c;
}

static int peer_walk(struct peer_cfg *pe, char *content, int depth,
		     bool *unknown)
{
	char *p = content;
	char tag[32];
	char *dir, *val;
	int n;

	while ((n = block_next(&p, "peer", tag, sizeof(tag), &dir, &val)) > 0)
		if (peer_item(pe, tag, dir, val, depth, unknown) < 0)
			return -1;
	return n;
}

static bool conn_set(const struct conn_cfg *c)
{
	static const struct conn_cfg none;

	return memcmp(c, &none, sizeof(none)) != 0;
}

/*
 * A <peer> block: a mesh node, trusted by its raw public key (name, pubkey,
 * optional vpn-ip pins); or, with pull, a server, with its remotes and its
 * own settings, given inline or with 'config FILE' (a profile of its own:
 * nothing is taken from the top of this config).
 */
static int parse_peer(struct args *a, char *content, int depth)
{
	struct peer_cfg *pe = new_peer(a);
	bool unknown = false;

	if (!pe || peer_walk(pe, content, depth, &unknown) < 0)
		return -1;

	if (!pe->name || !*pe->name) {
		logmsg("config: <peer> requires a 'name'\n");
		return -1;
	}
	if (strlen(pe->name) > PEER_NAME_MAX) {
		logmsg("config: <peer> name longer than %d characters\n",
		       PEER_NAME_MAX);
		return -1;
	}
	if (!strcmp(pe->name, "profile")) {
		/* the profile's own server */
		logmsg("config: <peer>: the name 'profile' is reserved\n");
		return -1;
	}
	if (pe->pull) {
		if (pe->pubkey_b64 || pe->vpn_ip4 || pe->vpn_ip6) {
			logmsg("config: <peer> %s: pubkey and vpn-ip are for mesh peers, not for a server (pull)\n",
			       pe->name);
			return -1;
		}
		if (!pe->remote_count) {
			logmsg("config: <peer> %s: a server needs a 'remote'\n",
			       pe->name);
			return -1;
		}
		for (int i = 0; i < pe->remote_count; i++)
			if (pe->remotes[i].own)
				conn_inherit(pe->remotes[i].own, &pe->conn);
		return 0;
	}

	if (pe->remote_count || pe->remote_random || conn_set(&pe->conn)) {
		logmsg("config: <peer> %s: remotes and credentials are for a server (pull); a mesh peer takes name, pubkey and vpn-ip\n",
		       pe->name);
		return -1;
	}
	/* silently dropping a peer key is security-relevant */
	if (unknown) {
		logmsg("config: <peer> %s: unknown directive (see above)\n",
		       pe->name);
		return -1;
	}
	if (!pe->pubkey_b64 || !*pe->pubkey_b64) {
		logmsg("config: <peer> requires both 'name' and 'pubkey'\n");
		return -1;
	}
	return 0;
}

/* An inline block at the top of a config file */
static int store_inline(struct args *a, const char *tag, char *content,
			int depth)
{
	if (!strcmp(tag, "peer"))
		return parse_peer(a, content, depth);
	if (!strcmp(tag, "connection")) {
		struct peer_cfg *pe = top_peer(a);

		return pe ? parse_connection(pe, content, false) : -1;
	}
	return conn_item(&a->conn, "config", tag, NULL, content);
}

/*
 * The peers, once the whole config is read.  The settings given at the top
 * become the profile's own server's (with pull); without pull, each remote
 * given at the top is a mesh peer of its own, as it always was.  A
 * <connection> takes what it does not set from its peer.
 */
static int config_peers(struct args *a)
{
	struct peer_cfg *old = a->peers;
	int n = a->peer_count;

	a->peers = NULL;
	a->peer_count = 0;
	a->peer_cap = 0;

	for (int i = 0; i < n; i++) {
		struct peer_cfg *pe = &old[i];

		struct peer_cfg *m;

		if (!pe->top) {
			m = peer_slot(a);
			if (!m)
				goto fail;
			*m = *pe;
			continue;
		}
		for (int j = 0; j < pe->remote_count; j++)
			if (pe->remotes[j].own)
				conn_inherit(pe->remotes[j].own, &a->conn);
		if (a->pull) {
			if (pe->remote_count) {
				pe->pull = true;
				pe->conn = a->conn;
				m = peer_slot(a);
				if (!m)
					goto fail;
				*m = *pe;
			}
			continue;
		}
		for (int j = 0; j < pe->remote_count; j++) {
			m = peer_slot(a);
			if (!m)
				goto fail;
			memset(m, 0, sizeof(*m));
			m->conn = a->conn;
			m->remotes[0] = pe->remotes[j];
			m->remote_count = 1;
		}
	}
	free(old);

	int total = 0;

	for (int i = 0; i < a->peer_count; i++)
		total += a->peers[i].remote_count;
	if (total > MAX_REMOTES) {
		logmsg("config: too many remotes (max %d in all)\n",
		       MAX_REMOTES);
		return -1;
	}
	return 0;
fail:
	free(old);
	return -1;
}

static int config_load_buf(char *buf, const char *path, struct args *a,
			   int depth);

static int config_load_depth(const char *path, struct args *a, int depth)
{
	if (depth >= MAX_CONFIG_DEPTH) {
		logmsg("config: include depth limit reached at %s\n",
			path);
		return -1;
	}

	char *buf = config_read_path(path);

	return buf ? config_load_buf(buf, path, a, depth) : -1;
}

/* Parse the config text @buf, read from @path (named in messages) by
 * config_read_fp()
 */
static int config_load_buf(char *buf, const char *path, struct args *a,
			   int depth)
{
	int lineno = 0;
	char *p = buf;

	while (*p) {
		/* Carve out one line */
		char *line = p;
		char *nl = strchr(p, '\n');

		if (nl) {
			*nl = '\0';
			p = nl + 1;
		} else {
			p = line + strlen(line);
		}
		lineno++;

		/* Trim */
		while (isspace((unsigned char)*line))
			line++;
		size_t llen = strlen(line);

		while (llen > 0 && isspace((unsigned char)line[llen - 1]))
			line[--llen] = '\0';

		/* Skip blanks and comments */
		if (llen == 0 || line[0] == '#' || line[0] == ';')
			continue;

		/* Inline block opener: "<tag>" */
		if (line[0] == '<' && line[1] != '/' && line[llen - 1] == '>') {
			char tag[32];

			if (llen - 2 >= sizeof(tag)) {
				logmsg("%s:%d: bad tag\n", path,
					lineno);
				return -1;
			}
			memcpy(tag, line + 1, llen - 2);
			tag[llen - 2] = '\0';

			/* Content runs from the next line to the "</tag>" line */
			char *content = p;
			int e = block_end(content, tag, &p);

			if (e < 0) {
				logmsg(e == -2 ? "%s:%d: text after </%s>\n" :
						 "%s:%d: unterminated <%s> block\n",
				       path, lineno, tag);
				return -1;
			}
			/* Count the block's lines for accurate error reporting */
			for (char *q = content; *q; q++)
				if (*q == '\n')
					lineno++;
			lineno++; /* the closing tag line */

			int r = store_inline(a, tag, content, depth);

			if (r == OPT_UNKNOWN) {
				logmsg(
					"%s:%d: ignoring unsupported <%s> block\n",
					path, lineno, tag);
				continue;
			}
			if (r < 0)
				return -1;
			continue;
		}

		/* Regular "opt arg..." line */
		char *tokens[MAX_LINE_TOKENS];
		int ntok = 0;
		char *save = NULL;

		for (char *t = strtok_r(line, " \t", &save);
		     t && ntok < MAX_LINE_TOKENS;
		     t = strtok_r(NULL, " \t", &save))
			tokens[ntok++] = t;

		int used =
			apply_option(a, tokens[0], tokens + 1, ntok - 1, depth);
		if (used == OPT_UNKNOWN) {
			/* Unsupported by uvpn: skip the whole line so a stock
			 * OpenVPN config can be used as-is.
			 */
			logmsg("%s:%d: ignoring unsupported option '%s'\n",
				path, lineno, tokens[0]);
			continue;
		}
		if (used < 0) {
			logmsg("%s:%d: in option '%s'\n", path, lineno,
				tokens[0]);
			return -1;
		}
		if (used != ntok - 1) {
			/* A known option carrying extra args we do not use (e.g.
			 * "remote host port proto"): ignore the surplus rather
			 * than reject the line.
			 */
			logmsg(
				"%s:%d: ignoring extra arguments after '%s'\n",
				path, lineno, tokens[0]);
		}
	}

	return 0;
}

int config_load(const char *path, struct args *a)
{
	return config_load_depth(path, a, 0);
}

/* ------------------------------------------------------------------ */
/* Command line                                                         */
/* ------------------------------------------------------------------ */

static void wipe_str(const char **s)
{
	if (*s) /* the config buffer is ours and writable */
		OPENSSL_cleanse((char *)*s, strlen(*s));
	*s = NULL;
}

void config_wipe_inline_creds(struct args *a)
{
	wipe_str(&a->conn.auth_user_pass_inline);
	for (int i = 0; i < a->peer_count; i++) {
		struct peer_cfg *pe = &a->peers[i];

		wipe_str(&pe->conn.auth_user_pass_inline);
		for (int j = 0; j < pe->remote_count; j++)
			if (pe->remotes[j].own)
				wipe_str(&pe->remotes[j].own
						  ->auth_user_pass_inline);
	}
}

/* ------------------------------------------------------------------ */
/* Peer-fingerprints and the mesh peers' indexes                        */
/* ------------------------------------------------------------------ */

static int fp_cmp(const void *x, const void *y)
{
	return memcmp(x, y, 32);
}

static void fp_list_sort(struct fp_list *l)
{
	if (l->count > 1)
		qsort(l->fp, (size_t)l->count, sizeof(*l->fp), fp_cmp);
}

bool fp_list_has(const struct fp_list *l, const uint8_t *fp)
{
	return l->count &&
	       bsearch(fp, l->fp, (size_t)l->count, sizeof(*l->fp), fp_cmp);
}

bool fp_list_same(const struct fp_list *a, const struct fp_list *b)
{
	return a->count == b->count &&
	       (!a->count ||
		!memcmp(a->fp, b->fp, (size_t)a->count * sizeof(*a->fp)));
}

int fp_list_copy(struct fp_list *dst, const struct fp_list *src)
{
	memset(dst, 0, sizeof(*dst));
	if (!src->count)
		return 0;
	dst->fp = malloc((size_t)src->count * sizeof(*dst->fp));
	if (!dst->fp)
		return -1;
	memcpy(dst->fp, src->fp, (size_t)src->count * sizeof(*dst->fp));
	dst->count = dst->cap = src->count;
	return 0;
}

void fp_list_free(struct fp_list *l)
{
	free(l->fp);
	memset(l, 0, sizeof(*l));
}

/* By hash, then by position in the config: the first of equal keys wins */
static int key_cmp(const void *x, const void *y)
{
	const struct peer_key *a = x, *b = y;
	int c = memcmp(a->hash, b->hash, sizeof(a->hash));

	return c ? c : (a->peer > b->peer) - (a->peer < b->peer);
}

static int name_cmp(const void *x, const void *y)
{
	const struct peer_name *a = x, *b = y;

	return strcmp(a->name, b->name);
}

/*
 * Once the peers are final: sort every peer-fingerprint list, check that no
 * two <peer> blocks share a name, and index the mesh peers by key and by
 * name.  Returns 0, or -1 (logged).
 */
static int config_index(struct args *a)
{
	int nk = 0, nn = 0;

	fp_list_sort(&a->conn.fps);
	for (int i = 0; i < a->peer_count; i++) {
		struct peer_cfg *pe = &a->peers[i];

		/* a shared list is sorted again: harmless */
		fp_list_sort(&pe->conn.fps);
		for (int j = 0; j < pe->remote_count; j++)
			if (pe->remotes[j].own)
				fp_list_sort(&pe->remotes[j].own->fps);
		nk += pe->pubkey_b64 != NULL;
		nn += pe->name && !pe->top;
	}

	a->keys = nk ? malloc((size_t)nk * sizeof(*a->keys)) : NULL;
	a->names = nn ? malloc((size_t)nn * sizeof(*a->names)) : NULL;
	if ((nk && !a->keys) || (nn && !a->names)) {
		logmsg("config: out of memory\n");
		return -1;
	}
	for (int i = 0; i < a->peer_count; i++) {
		const struct peer_cfg *pe = &a->peers[i];

		if (pe->name && !pe->top)
			a->names[a->name_count++] =
				(struct peer_name){ .name = pe->name, .peer = i };
		if (!pe->pubkey_b64)
			continue;

		/* an unusable key is a config error, not a peer that can
		 * never authenticate
		 */
		EVP_PKEY *k = rawkey_pubkey_from_b64(pe->pubkey_b64);
		struct peer_key *pk = &a->keys[a->key_count];

		if (!k || rawkey_pubkey_hash(k, pk->hash) < 0) {
			EVP_PKEY_free(k);
			logmsg("config: <peer> '%s': invalid base64 pubkey\n",
			       pe->name);
			return -1;
		}
		EVP_PKEY_free(k);
		pk->peer = i;
		a->key_count++;
	}
	if (a->key_count > 1)
		qsort(a->keys, (size_t)a->key_count, sizeof(*a->keys),
		      key_cmp);
	if (a->name_count > 1)
		qsort(a->names, (size_t)a->name_count, sizeof(*a->names),
		      name_cmp);
	for (int i = 1; i < a->name_count; i++) {
		if (!strcmp(a->names[i - 1].name, a->names[i].name)) {
			logmsg("config: <peer> %s: name used twice\n",
			       a->names[i].name);
			return -1;
		}
	}
	return 0;
}

const struct peer_cfg *config_peer_by_key(const struct args *a,
					  const uint8_t *hash)
{
	int lo = 0, hi = a->key_count;

	while (lo < hi) { /* the first entry not below @hash */
		int mid = lo + (hi - lo) / 2;

		if (memcmp(a->keys[mid].hash, hash, 32) < 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	if (lo < a->key_count && !memcmp(a->keys[lo].hash, hash, 32))
		return &a->peers[a->keys[lo].peer];
	return NULL;
}

const struct peer_cfg *config_peer_by_name(const struct args *a,
					   const char *name)
{
	struct peer_name want = { .name = name };
	const struct peer_name *n;

	if (!a->name_count)
		return NULL;
	n = bsearch(&want, a->names, (size_t)a->name_count, sizeof(*a->names),
		    name_cmp);
	if (!n || !a->peers[n->peer].pubkey_b64)
		return NULL; /* a server: no key, no pins */
	return &a->peers[n->peer];
}

void config_free(struct args *a)
{
	/* each fingerprint list once: a copy of a conn_cfg shares its list.
	 * A <connection>'s own settings belong to the one remote that has them.
	 */
	for (int i = 0; i < a->peer_count; i++) {
		struct peer_cfg *pe = &a->peers[i];

		for (int j = 0; j < pe->remote_count; j++) {
			struct conn_cfg *own = pe->remotes[j].own;

			if (own && own->fps.fp != pe->conn.fps.fp &&
			    own->fps.fp != a->conn.fps.fp)
				fp_list_free(&own->fps);
			free(own);
		}
		if (pe->conn.fps.fp != a->conn.fps.fp)
			fp_list_free(&pe->conn.fps);
	}
	free(a->peers);
	free(a->keys);
	free(a->names);
	a->peers = NULL;
	a->keys = NULL;
	a->names = NULL;
	a->peer_count = a->peer_cap = a->key_count = a->name_count = 0;
	fp_list_free(&a->conn.fps);
}

static int parse_args_do(int argc, char **argv, struct args *a)
{
	memset(a, 0, sizeof(*a));
	a->port = 1194;
	a->keepalive_interval = 10;
	a->keepalive_timeout = 60;
	a->reneg_sec = 3600;
	a->tun_fd = -1;

	for (int i = 1; i < argc; i++) {
		if (strncmp(argv[i], "--", 2) != 0) {
			logmsg("uvpn: unexpected argument: %s\n",
				argv[i]);
			return -1;
		}

		const char *opt = argv[i] + 2;
		int used = apply_option(a, opt, argv + i + 1, argc - i - 1, 0);

		if (!strcmp(opt, "auth-user-pass"))
			a->auth_user_pass_cli = true;

		/* On the command line (uvpn's own interface) an unknown
		 * option is a typo, not a stock-config compatibility case, so
		 * keep it strict. */
		if (used == OPT_UNKNOWN) {
			logmsg("uvpn: unknown option: --%s\n", opt);
			return -1;
		}
		if (used < 0)
			return -1;
		i += used;
	}

	/* What the config holds: the remotes at the top (some <connection>
	 * blocks with settings of their own?), servers in <peer> blocks, and
	 * mesh peers trusted by their public key
	 */
	struct peer_cfg *top = NULL;
	bool servers = false, top_own = false, top_auth = false;
	int trusted = 0;

	for (int i = 0; i < a->peer_count; i++) {
		struct peer_cfg *pe = &a->peers[i];

		if (pe->top)
			top = pe;
		else if (pe->pull)
			servers = true;
		else if (pe->pubkey_b64)
			trusted++;
	}
	for (int i = 0; top && i < top->remote_count; i++) {
		const struct conn_cfg *own = top->remotes[i].own;

		if (own)
			top_own = true;
		if (own && (own->auth_user_pass_file ||
			    own->auth_user_pass_inline))
			top_auth = true;
	}

	int top_n = top ? top->remote_count : 0;
	const struct conn_cfg *c = &a->conn;
	bool tc = c->tls_crypt || c->tls_crypt_inline || c->tls_crypt_v2;

	/* a peer trusted by its key means nothing with certificates; left
	 * in, it would stand for a peer that does not exist
	 */
	if (trusted && !a->privkey_b64) {
		logmsg("uvpn: a <peer> with a pubkey needs privkey (raw-key mode)\n");
		return -1;
	}

	/* Servers in <peer> blocks.  Mixing them with mesh peers is still to
	 * come: for now the remotes at the top, if any, must be a server too.
	 */
	if (servers) {
		if (a->privkey_b64) {
			logmsg("uvpn: servers in <peer> blocks cannot be combined with raw-key mode yet\n");
			return -1;
		}
		if (!a->pull && top_n) {
			logmsg("uvpn: with servers in <peer> blocks, the remotes at the top must be a server too (pull)\n");
			return -1;
		}
		a->pull = 1;
	}

	/* Credential validation.  dev is optional (a free uvpnX name is
	 * auto-assigned when omitted).  A remote with settings of its own,
	 * and a server in a <peer> block, is validated when it is set up
	 * (main.c), so then the top's may be partial or absent here.
	 */
	if (a->privkey_b64) {
		/* Raw-key (WireGuard-style) mesh mode: mutually exclusive with
		 * the X.509 credentials and with <connection> blocks; needs
		 * our pubkey plus at least one trusted <peer>.
		 */
		if (top_own) {
			logmsg("uvpn: <connection> blocks cannot be combined with raw-key mode\n");
			return -1;
		}
		if (c->cert_file || c->cert_inline || c->key_file ||
		    c->key_inline || c->ca_file || c->ca_inline || c->fps.count) {
			logmsg("uvpn: privkey (raw-key mode) is mutually exclusive with cert/key/ca/peer-fingerprint\n");
			return -1;
		}
		if (!a->pubkey_b64) {
			logmsg("uvpn: privkey requires pubkey\n");
			return -1;
		}
		if (!trusted) {
			logmsg("uvpn: raw-key mode requires at least one <peer> block\n");
			return -1;
		}
		if (!tc) {
			logmsg("uvpn: tls-crypt is required\n");
			return -1;
		}
	} else if (!top_own && (top_n || !servers)) {
		/* the settings at the top are used as they are: complete.  A
		 * server we pull from may go without tls-crypt, when told so.
		 */
		if (!tc && !(a->pull && c->no_tls_crypt)) {
			logmsg("uvpn: tls-crypt is required\n");
			return -1;
		}
		if ((!c->cert_file && !c->cert_inline) ||
		    (!c->key_file && !c->key_inline)) {
			logmsg("uvpn: cert and key (or privkey) are required\n");
			return -1;
		}
		if (!c->ca_file && !c->ca_inline && c->fps.count == 0) {
			logmsg("uvpn: one of ca or peer-fingerprint is required\n");
			return -1;
		}
	}

	/* auth-user-pass is for a server we pull from (stock refuses it
	 * without pull, too): never sent to mesh peers.  A command-line typo
	 * is fatal; in a (possibly third-party) config file it is ignored.
	 */
	if (!a->pull && (a->auth_user_pass_cli || c->auth_user_pass_file ||
			 c->auth_user_pass_inline || top_auth)) {
		if (a->auth_user_pass_cli) {
			logmsg("uvpn: --auth-user-pass requires --pull\n");
			return -1;
		}
		logmsg("uvpn: warning: auth-user-pass without pull ignored (credentials are only sent to a server we pull from)\n");
		config_wipe_inline_creds(a);
		a->conn.auth_user_pass_file = NULL;
		for (int i = 0; top && i < top->remote_count; i++)
			if (top->remotes[i].own)
				top->remotes[i].own->auth_user_pass_file = NULL;
	}

	/* tls-crypt-v2: only a client key is supported, which only works
	 * toward a server; uvpn cannot unwrap other clients' keys
	 */
	if (c->tls_crypt_v2) {
		if (!a->pull) {
			logmsg("uvpn: tls-crypt-v2 requires pull\n");
			return -1;
		}
		if (c->tls_crypt || c->tls_crypt_inline) {
			logmsg("uvpn: use either tls-crypt or tls-crypt-v2\n");
			return -1;
		}
	}

	if (!a->pull && ((top && top->remote_random) || c->server_poll_timeout))
		logmsg("uvpn: warning: remote-random and server-poll-timeout only apply with pull; mesh peers are all connected at once\n");

	if (c->remote_cert_tls_server && !a->pull)
		logmsg("uvpn: warning: remote-cert-tls server only applies to servers we pull from; ignored for mesh peers\n");

	if (!a->local_vpn4 && !a->local_vpn6 && !a->pull)
		logmsg(
			"uvpn: warning: no ifconfig — peers will have no route to this node\n");
	if (config_peers(a) < 0)
		return -1;
	return config_index(a);
}

int parse_args(int argc, char **argv, struct args *a)
{
	int ret = parse_args_do(argc, argv, a);

	if (ret < 0) { /* what was read so far is not used: wipe it */
		config_wipe_inline_creds(a);
		config_free(a);
	}
	return ret;
}
