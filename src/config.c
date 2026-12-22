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
 * (the latter holding one fingerprint per line, as OpenVPN-compatible 2.6 configs do), plus
 * <connection>, <pull> and <peer>, described in the --help text.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#define _GNU_SOURCE

#include "compat.h"
#include <ctype.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/ssl.h> /* OPENSSL_cleanse */

#include "config.h"
#include "log.h"
#ifdef _WIN32
#include <fcntl.h> /* _O_BINARY */
#include "win.h"
#endif

#define MAX_CONFIG_DEPTH 5 /* nested "config" includes */
#define MAX_LINE_TOKENS 8

/* apply_option()/store_inline() sentinel: the option/inline tag is not
 * one uvpn understands.  In a config file these are skipped (so a stock
 * OpenVPN config can be fed unmodified); on the command line they are an
 * error. */
#define OPT_UNKNOWN (-2)

/*
 * Set while the profile from --config-handle is read: the helper opened it
 * for uvpn and checked it, and nothing in it may make uvpn open a file or
 * take a descriptor of its own (see docs/PRIVSEP.md).
 */
static bool handle_profile;

/* Is @val a tls-crypt key in base64: a 32-byte seed (44 characters, as
 * --genkey-tls-crypt prints it) or a 256-byte key (344)?
 */
static bool tls_crypt_key(const char *val)
{
	size_t n = strlen(val), pad = n == 44 ? 1 : n == 344 ? 2 : 0;

	if (!pad)
		return false;
	for (size_t i = 0; i < n - pad; i++)
		if (!isalnum((unsigned char)val[i]) && val[i] != '+' &&
		    val[i] != '/')
			return false;
	return val[n - 1] == '=' && (pad == 1 || val[n - 2] == '=');
}

/* Does option @opt with argument @val (or "") name a file?  The one-line
 * forms of these do; a one-line tls-crypt in a profile from the helper is
 * a key, and only a key.
 */
static bool names_file(const char *opt, const char *val)
{
	return !strcmp(opt, "cert") || !strcmp(opt, "key") ||
	       !strcmp(opt, "ca") ||
	       (!strcmp(opt, "tls-crypt") && !tls_crypt_key(val)) ||
	       !strcmp(opt, "tls-crypt-v2") ||
	       !strcmp(opt, "tls-crypt-v2-server") || !strcmp(opt, "wire-plugin") ||
	       (!strcmp(opt, "auth-user-pass") && *val);
}

/* For an option that names a file, where a profile from the helper has
 * it: refuse it.  @what is the block it is in, or NULL.  Returns -1.
 */
static int refuse_in_handle_profile(const char *what, const char *dir)
{
	logmsg("config: %s%s'%s FILE' is not allowed in a profile from the helper: give it inline\n",
	       what ? what : "", what ? ": " : "", dir);
	return -1;
}

/*
 * Find the closing line of the inline block <@tag> whose content starts at
 * @content: a line that is "</tag>", with nothing around it but blanks.
 * Stock ignores the rest of that line; uvpn must not parse it as an option
 * either, so trailing text is an error.  On success *@end is where the
 * content ends (not yet terminated) and *@next where parsing resumes.
 *
 * @return  0, -1 if there is no closing line, -2 if it has trailing text
 */
static int block_end(char *content, const char *tag, char **end, char **next)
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
		*end = b;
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
		"  remote HOST [PORT] [PROTO]  the server to pull from; repeated, its\n"
		"                              failover addresses (PORT defaults to\n"
		"                              --port; IPv6 host bare), as in\n"
		"                              OpenVPN-compatible configs\n"
		"  remote-random               try the server's remotes in a\n"
		"                              random order\n"
		"  tls-groups LIST             key-exchange groups to offer, by\n"
		"                              name, ':'-separated (default: the\n"
		"                              hybrid ML-KEM X25519MLKEM768:\n"
		"                              SecP384r1MLKEM1024); others warn\n"
		"  tls-crypt FILE|BASE64       tls-crypt static key: a file, or\n"
		"                              (if not a file) a base64 key\n"
		"  tls-crypt-v2 FILE           tls-crypt-v2 client key, for the\n"
		"                              servers in place of tls-crypt\n"
		"  tls-crypt-v2-server FILE    own tls-crypt-v2 server key, for\n"
		"                              the <peer>s with a tls-crypt-v2 key\n"
		"  cert FILE | key FILE        own certificate / private key\n"
		"  ca FILE                     CA bundle to verify servers by\n"
		"  peer-fingerprint SHA256:..  acceptable server cert\n"
		"                              (repeatable)\n"
		"  privkey BASE64              own ML-DSA-65 key (raw-key auth;\n"
		"                              the 32-byte seed, see --genkey)\n"
		"  pubkey BASE64               hash of own public key (optional;\n"
		"                              checked against privkey)\n"
		"  ifconfig VPN_IPV4 [PEER]    local VPN IPv4 (announced in-band);\n"
		"                              optional peer VPN IPv4 for peers\n"
		"                              that announce none (OpenVPN p2p)\n"
		"  ifconfig-ipv6 VPN_IPV6[/BITS] [PEER[/BITS]]  local VPN IPv6 (announced\n"
		"                              in-band); optional peer VPN IPv6\n"
		"                              for peers that announce none\n"
		"  keepalive INTERVAL TIMEOUT  data-channel keepalive (seconds)\n"
		"  reneg-sec N                 renegotiate data keys every N\n"
		"                              seconds (default 3600, 0 = off)\n"
		"  wire-plugin PATH            load the wire filters of the shared\n"
		"                              object PATH (absolute; repeatable)\n"
		"  wire-filter NAME [ARGS]     put wire filter NAME on every\n"
		"                              socket (the data plane then runs\n"
		"                              in userspace)\n"
		"\n"
		"In a config file, ca/cert/key/tls-crypt/tls-crypt-v2/\n"
		"tls-crypt-v2-server/peer-fingerprint may be\n"
		"given inline as OpenVPN-compatible <tag>...</tag> blocks.\n"
		"\n"
		"Servers: the bare 'remote' lines, or <connection> blocks (each\n"
		"holding 'remote' and 'proto' lines), are failover addresses of\n"
		"one server, which uses the global credentials.  Each <pull>\n"
		"block is one more server: its 'remote' lines, 'remote-random',\n"
		"'tls-groups', an optional 'name' and its own cert/key/ca/\n"
		"peer-fingerprint/tls-crypt (or tls-crypt-v2)/auth-user-pass/\n"
		"remote-cert-tls/wire-filter ('wire-filter none': unfiltered);\n"
		"omitted fields inherit the globals (ca and peer-fingerprint\n"
		"together, as its trust), except auth-user-pass: a <pull>\n"
		"sends only its own.\n"
		"\n"
		"Mesh peers: one <peer> block each, holding a 'name', its 'pubkey'\n"
		"(raw key) or 'peer-fingerprint' (certificate), optional 'remote'\n"
		"lines to dial it at (else it dials us), optional 'vpn-ip'\n"
		"lines pinning the VPN IPs it may claim and optional 'iroute\n"
		"PREFIX/LEN' lines for the networks behind it (each needs a\n"
		"vpn-ip of its family).  We present privkey/\n"
		"pubkey to them if given, else cert/key.  A peer uses its own\n"
		"'tls-crypt' key (file or base64, or a nested <tls-crypt>\n"
		"block) if it has one, else the global one.  Or its own\n"
		"'tls-crypt-v2' key (file, or a nested <tls-crypt-v2> block),\n"
		"made by its --genkey-tls-crypt-v2-client for our identity: it\n"
		"then sends its own, made by ours.  A <peer> shares the\n"
		"listener, and so the global wire-filter.\n"
		"\n"
#ifdef _WIN32
		"Run by a privileged helper (docs/PRIVSEP.md; command line only,\n"
		"each H an inherited handle's value in decimal):\n"
		"  --helper H                  the channel to the helper\n"
		"  --config-handle H           the config file, opened by it\n"
		"  --dco-handle H              the ovpn-dco device, opened by it\n"
		"\n"
#endif
		"One-shot:\n"
		"  --check OPTIONS             check OPTIONS, a --config FILE among\n"
		"                              them, as a start with them would,\n"
		"                              print what there is to say of them,\n"
		"                              and exit: with 1 if they are refused,\n"
		"                              2 if they could not be checked\n"
		"  --genkey                    print a fresh ML-DSA-65 key as\n"
		"                              'privkey'/'pubkey' config directives\n"
		"                              and exit\n"
		"  --pubkey                    read a privkey on stdin and print\n"
		"                              the pubkey peers pin for it\n"
		"  --genkey-tls-crypt          print a fresh tls-crypt key, as a\n"
		"                              32-byte seed in a 'tls-crypt BASE64'\n"
		"                              config directive, and exit\n"
		"  --tls-crypt-export          read a tls-crypt seed on stdin and\n"
		"                              print the static key it stands for,\n"
		"                              for peers that need the full key\n"
		"  --genkey-tls-crypt-v2-server\n"
		"                              print a fresh tls-crypt-v2 server\n"
		"                              key, this node's own\n"
		"  --genkey-tls-crypt-v2-client ID\n"
		"                              read a server key on stdin and print\n"
		"                              a client key wrapped under it, for\n"
		"                              the <peer> of identity ID (its pubkey,\n"
		"                              or its fingerprint in base64)\n",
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

		/* two digits each: sscanf() takes one, and str += 2 would then
		 * step over the string's end
		 */
		if (!isxdigit((unsigned char)str[0]) ||
		    !isxdigit((unsigned char)str[1]) ||
		    sscanf(str, "%02x", &b) != 1)
			return -1;
		out[n++] = (uint8_t)b;
		str += 2;
		if (*str == ':')
			str++;
	}
	return (n == 32) ? 0 : -1;
}

static int add_fingerprint(struct args *a, const char *str)
{
	if (a->fp_count >= MAX_FPS) {
		logmsg("config: too many fingerprints (max %d)\n",
			MAX_FPS);
		return -1;
	}
	if (parse_fingerprint(str, a->fps[a->fp_count]) < 0) {
		logmsg("config: invalid fingerprint: %s\n", str);
		return -1;
	}
	a->fp_count++;
	return 0;
}

/*
 * Fill @w from the 'wire-filter' arguments @tok, @n of them with the name
 * first; @what is the block, as a message prefix.  Returns 0, or -1
 * (logged).
 */
static int parse_wire(struct wire_conf *w, char *const *tok, int n,
		      const char *what)
{
	if (w->name) {
		logmsg("config: %sduplicate wire-filter\n", what);
		return -1;
	}
	if (n < 1 || n - 1 > MAX_WIRE_ARGS) {
		logmsg("config: %swire-filter needs a name and at most %d arguments\n",
		       what, MAX_WIRE_ARGS);
		return -1;
	}
	if (!strcmp(tok[0], "none") && n > 1) {
		logmsg("config: %swire-filter none takes no arguments\n", what);
		return -1;
	}
	w->name = tok[0];
	for (int i = 1; i < n; i++)
		w->argv[w->argc++] = tok[i];
	return 0;
}

static int add_remote(struct args *a, const char *host, int port, int proto)
{
	if (a->remote_count >= MAX_ALTS) {
		logmsg("config: too many remotes (max %d)\n", MAX_ALTS);
		return -1;
	}
	a->remotes[a->remote_count++] =
		(struct remote_addr){ .host = host, .port = port, .proto = proto };
	return 0;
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

/* Whether network @r holds the address @addr (NULL: no) */
static bool iroute_covers(const struct peer_iroute *r, const char *addr)
{
	uint8_t a[16];

	if (!addr || inet_pton(r->fam, addr, a) != 1)
		return false;
	for (int i = 0; i < r->prefix; i++) {
		uint8_t m = 0x80 >> (i % 8);

		if ((a[i / 8] & m) != (r->net[i / 8] & m))
			return false;
	}
	return true;
}

static bool iroute_same(const struct peer_iroute *x,
			const struct peer_iroute *y)
{
	return x->fam == y->fam && x->prefix == y->prefix &&
	       !memcmp(x->net, y->net, sizeof(x->net));
}

/*
 * Parse an 'iroute PREFIX/LEN' line of <peer> @pe: a network, without host
 * bits, of a length the network settings carry (IPv4 /8-/32, IPv6
 * /16-/128).  Returns 0, or -1 (logged).
 */
static int parse_iroute(struct peer_id *pe, const char *val)
{
	struct peer_iroute r = { 0 };
	char addr[64], *end;
	const char *slash = strchr(val, '/');
	size_t n = slash ? (size_t)(slash - val) : 0;
	long prefix;

	if (pe->iroute_count >= MAX_IROUTES) {
		logmsg("config: <peer>: too many iroutes (max %d)\n",
		       MAX_IROUTES);
		return -1;
	}
	if (!slash || !n || n >= sizeof(addr) || !isdigit((unsigned char)slash[1]))
		goto bad;
	memcpy(addr, val, n);
	addr[n] = '\0';
	errno = 0;
	prefix = strtol(slash + 1, &end, 10);
	if (*end || errno)
		goto bad;
	r.fam = strchr(addr, ':') ? AF_INET6 : AF_INET;
	if (inet_pton(r.fam, addr, r.net) != 1)
		goto bad;
	if (r.fam == AF_INET ? prefix < 8 || prefix > 32 :
			       prefix < 16 || prefix > 128) {
		logmsg("config: <peer>: iroute '%s': the prefix length must be /8-/32 (IPv4) or /16-/128 (IPv6)\n",
		       val);
		return -1;
	}
	r.prefix = (int)prefix;
	for (int i = r.prefix; i < (r.fam == AF_INET ? 32 : 128); i++)
		if (r.net[i / 8] & (0x80 >> (i % 8))) {
			logmsg("config: <peer>: iroute '%s' has host bits set\n",
			       val);
			return -1;
		}
	inet_ntop(r.fam, r.net, r.dst, sizeof(r.dst));
	for (int i = 0; i < pe->iroute_count; i++)
		if (iroute_same(&pe->iroutes[i], &r)) {
			logmsg("config: <peer>: duplicate iroute '%s'\n", val);
			return -1;
		}
	pe->iroutes[pe->iroute_count++] = r;
	return 0;
bad:
	logmsg("config: <peer>: bad iroute '%s' (want PREFIX/LEN)\n", val);
	return -1;
}

/*
 * Parse the value of a 'remote' line inside a block, "HOST [PORT] [PROTO]",
 * into @ra, splitting the line in place.  @blk names the block for errors.
 * Returns 0, or -1 (logged).
 */
static int parse_block_remote(char *val, struct remote_addr *ra,
			      const char *blk)
{
	char *tok[3] = { NULL, NULL, NULL };
	int n = 0;

	for (char *t = val; *t && n < 3;) {
		tok[n++] = t;
		while (*t && !isspace((unsigned char)*t))
			t++;
		if (*t) {
			*t++ = '\0';
			while (isspace((unsigned char)*t))
				t++;
		}
	}
	*ra = (struct remote_addr){ .host = tok[0] };
	if (!ra->host) {
		logmsg("config: <%s>: 'remote' needs a host\n", blk);
		return -1;
	}

	const char *pr = tok[1];

	if (pr && is_number(pr)) {
		ra->port = atoi(pr);
		pr = tok[2];
	}
	if (pr && parse_proto(pr, &ra->proto) < 0) {
		logmsg("config: <%s>: unknown proto '%s'\n", blk, pr);
		return -1;
	}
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
static char *config_read_fp(FILE *fp, const char *path, struct args *a);
static int config_load_buf(char *buf, const char *path, struct args *a,
			   int depth);
#ifdef _WIN32
static int config_load_handle(const char *s, struct args *a);
#endif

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

	if (handle_profile) {
		/* an embedder's, and the helper's own: never a profile's */
		if (!strcmp(opt, "tun-fd") || !strcmp(opt, "helper") ||
		    !strcmp(opt, "config-handle") ||
		    !strcmp(opt, "dco-handle")) {
			logmsg("config: '%s' is not allowed in a profile from the helper\n",
			       opt);
			return -1;
		}
		if (!strcmp(opt, "config") ||
		    names_file(opt, nrest ? rest[0] : ""))
			return refuse_in_handle_profile(NULL, opt);
	}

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
	} else if (!strcmp(opt, "dev-type")) {
		NEED(1);
		a->dev_type = rest[0];
		return 1;
	} else if (!strcmp(opt, "tls-crypt")) {
		NEED(1);
		a->tls_crypt_file = rest[0];
		return 1;
	} else if (!strcmp(opt, "tls-crypt-v2")) {
		NEED(1);
		a->tls_crypt_v2_file = rest[0];
		return 1;
	} else if (!strcmp(opt, "tls-crypt-v2-server")) {
		NEED(1);
		a->tls_crypt_v2_server_file = rest[0];
		return 1;
	} else if (!strcmp(opt, "cert")) {
		NEED(1);
		a->cert_file = rest[0];
		return 1;
	} else if (!strcmp(opt, "key")) {
		NEED(1);
		a->key_file = rest[0];
		return 1;
	} else if (!strcmp(opt, "ca")) {
		NEED(1);
		a->ca_file = rest[0];
		return 1;
	} else if (!strcmp(opt, "peer-fingerprint")) {
		NEED(1);
		return add_fingerprint(a, rest[0]) < 0 ? -1 : 1;
	} else if (!strcmp(opt, "privkey")) {
		/* our own ML-DSA-65 key, as its 32-byte seed — selects
		 * raw-key authentication (see <peer> blocks) */
		NEED(1);
		a->privkey_b64 = rest[0];
		return 1;
	} else if (!strcmp(opt, "pubkey")) {
		/* the hash of our own public key: optional, checked against
		 * privkey */
		NEED(1);
		a->pubkey_b64 = rest[0];
		return 1;
	} else if (!strcmp(opt, "ifconfig")) {
		struct in_addr v4;

		NEED(1);
		if (inet_pton(AF_INET, rest[0], &v4) != 1) {
			logmsg("config: ifconfig: invalid IPv4 address '%s'\n",
			       rest[0]);
			return -1;
		}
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
		struct in6_addr v6;

		NEED(1);
		/* a stock "addr/bits": uvpn routes each peer, the bits go */
		rest[0][strcspn(rest[0], "/")] = '\0';
		if (inet_pton(AF_INET6, rest[0], &v6) != 1) {
			logmsg("config: ifconfig-ipv6: invalid IPv6 address '%s'\n",
			       rest[0]);
			return -1;
		}
		a->local_vpn6 = rest[0];
		/* Optional second address: the peer's VPN IPv6 (OpenVPN p2p
		 * "--ifconfig-ipv6 local remote").  Static fallback for peers
		 * that announce no IV_IPV6.
		 */
		struct in6_addr dummy6;

		if (nrest >= 2)
			rest[1][strcspn(rest[1], "/")] = '\0';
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
	} else if (!strcmp(opt, "remote-random")) {
		a->remote_random = true;
		return 0;
	} else if (!strcmp(opt, "tls-groups")) {
		NEED(1);
		a->tls_groups = rest[0];
		return 1;
	} else if (!strcmp(opt, "remote-cert-tls")) {
		/* Only the server variant: uvpn connects to servers (pull)
		 * and to mesh peers, never to clients it would vet this way.
		 */
		NEED(1);
		if (strcmp(rest[0], "server") != 0) {
			logmsg("config: remote-cert-tls %s: only 'server' is supported\n",
			       rest[0]);
			return -1;
		}
		a->remote_cert_tls_server = true;
		return 1;
	} else if (!strcmp(opt, "auth-user-pass")) {
		/* optional FILE argument; bare form expects the credentials
		 * inline (<auth-user-pass> block) or injected by an embedder.
		 * On the command line the next option is not the FILE.
		 */
		if (nrest >= 1 && (depth || strncmp(rest[0], "--", 2))) {
			a->auth_user_pass_file = rest[0];
			return 1;
		}
		return 0;
#ifdef _WIN32
	} else if (!strcmp(opt, "config-handle") && depth == 0) {
		/* the privileged helper's: see docs/PRIVSEP.md (command line
		 * only, like the two below)
		 */
		NEED(1);
		if (config_load_handle(rest[0], a) < 0)
			return -1;
		return 1;
	} else if (!strcmp(opt, "helper") && depth == 0) {
		NEED(1);
		a->helper = win_handle_arg(rest[0]);
		if (!a->helper) {
			logmsg("uvpn: bad --helper %s\n", rest[0]);
			return -1;
		}
		return 1;
	} else if (!strcmp(opt, "dco-handle") && depth == 0) {
		NEED(1);
		a->dco_handle = win_handle_arg(rest[0]);
		if (!a->dco_handle) {
			logmsg("uvpn: bad --dco-handle %s\n", rest[0]);
			return -1;
		}
		return 1;
#endif
	} else if (!strcmp(opt, "wire-plugin")) {
		NEED(1);
		if (a->wire_plugin_count == MAX_WIRE_PLUGINS) {
			logmsg("config: too many wire-plugins (max %d)\n",
			       MAX_WIRE_PLUGINS);
			return -1;
		}
		a->wire_plugins[a->wire_plugin_count++] = rest[0];
		return 1;
	} else if (!strcmp(opt, "wire-filter")) {
		/* on the command line, the arguments run to the next option */
		int n = 0;

		while (n < nrest && (depth || strncmp(rest[n], "--", 2)))
			n++;
		if (n && !strcmp(rest[0], "none")) {
			logmsg("config: wire-filter none is for a <pull>: without a global wire-filter there is none\n");
			return -1;
		}
		return parse_wire(&a->wire, rest, n, "") < 0 ? -1 : n;
	} else if (!strcmp(opt, "tun-fd")) {
		/* Managed-tun mode: run the data plane over this externally
		 * created and configured tun fd instead of creating/owning
		 * the device.  Used when embedding uvpn (Android VpnService:
		 * the fd from establish().detachFd()); implies the userspace
		 * libdco backend.  See struct uvpn_platform_ops.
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

/* Store an inline block's content in the right args field */
static int store_inline(struct args *a, const char *tag, char *content)
{
	if (!strcmp(tag, "ca")) {
		a->ca_inline = content;
	} else if (!strcmp(tag, "cert")) {
		a->cert_inline = content;
	} else if (!strcmp(tag, "key")) {
		a->key_inline = content;
	} else if (!strcmp(tag, "tls-crypt")) {
		a->tls_crypt_inline = content;
	} else if (!strcmp(tag, "tls-crypt-v2")) {
		/* the key itself, never a path to open */
		if (!strstr(content,
			    "-----BEGIN OpenVPN tls-crypt-v2 client key-----")) {
			logmsg("config: <tls-crypt-v2> holds no client key\n");
			return -1;
		}
		a->tls_crypt_v2_inline = content;
	} else if (!strcmp(tag, "tls-crypt-v2-server")) {
		if (!strstr(content,
			    "-----BEGIN OpenVPN tls-crypt-v2 server key-----")) {
			logmsg("config: <tls-crypt-v2-server> holds no server key\n");
			return -1;
		}
		a->tls_crypt_v2_server_inline = content;
	} else if (!strcmp(tag, "auth-user-pass")) {
		a->auth_user_pass_inline = content;
	} else if (!strcmp(tag, "peer-fingerprint")) {
		/* One fingerprint per line (OpenVPN 2.6 block form) */
		char *save = NULL;

		for (const char *l = strtok_r(content, "\n", &save); l;
		     l = strtok_r(NULL, "\n", &save)) {
			while (isspace((unsigned char)*l))
				l++;
			if (*l == '\0')
				continue;
			if (add_fingerprint(a, l) < 0)
				return -1;
		}
	} else if (!strcmp(tag, "peer")) {
		/* A trusted mesh peer.  The block body holds a 'name' and
		 * either a 'pubkey' (raw-key) or a 'peer-fingerprint' (X.509),
		 * plus optional 'vpn-ip' pins, failover 'remote's to dial it
		 * at and its own tls-crypt key ('tls-crypt FILE|BASE64' or a
		 * nested <tls-crypt> block), one sub-directive per line; an
		 * unknown sub-directive or a missing field is a hard error
		 * (silently dropping a peer key is security-relevant).
		 */
		if (a->peer_count >= MAX_PEERS) {
			logmsg("config: too many <peer> blocks (max %d)\n",
				MAX_PEERS);
			return -1;
		}

		struct peer_id *pe = &a->peers[a->peer_count];
		char *p = content;

		/* line by line, as a nested block spans several */
		while (*p) {
			char *l = p;
			char *nl = strchr(p, '\n');

			if (nl) {
				*nl = '\0';
				p = nl + 1;
			} else {
				p += strlen(p);
			}
			while (isspace((unsigned char)*l))
				l++;
			/* and trailing whitespace, a CR included */
			size_t ll = strlen(l);

			while (ll && isspace((unsigned char)l[ll - 1]))
				l[--ll] = '\0';
			if (*l == '\0' || *l == '#' || *l == ';')
				continue;

			if (!strcmp(l, "<tls-crypt>")) {
				char *bend = NULL;
				char *bcontent = p;
				int e = block_end(bcontent, "tls-crypt", &bend,
						  &p);

				if (e < 0) {
					logmsg("config: <peer>: %s <tls-crypt> block\n",
					       e == -2 ? "text after the" :
							 "unterminated");
					return -1;
				}
				*bend = '\0';
				if (pe->tls_crypt_inline || pe->tls_crypt_file) {
					logmsg("config: <peer>: duplicate tls-crypt\n");
					return -1;
				}
				pe->tls_crypt_inline = bcontent;
				continue;
			}
			if (!strcmp(l, "<tls-crypt-v2>")) {
				char *bend = NULL;
				char *bcontent = p;
				int e = block_end(bcontent, "tls-crypt-v2",
						  &bend, &p);

				if (e < 0) {
					logmsg("config: <peer>: %s <tls-crypt-v2> block\n",
					       e == -2 ? "text after the" :
							 "unterminated");
					return -1;
				}
				*bend = '\0';
				if (pe->tls_crypt_v2_inline || pe->tls_crypt_v2_file) {
					logmsg("config: <peer>: duplicate tls-crypt-v2\n");
					return -1;
				}
				if (!strstr(bcontent,
					    "-----BEGIN OpenVPN tls-crypt-v2 client key-----")) {
					logmsg("config: <peer>: <tls-crypt-v2> holds no client key\n");
					return -1;
				}
				pe->tls_crypt_v2_inline = bcontent;
				continue;
			}

			/* split the first token (sub-directive) from its value */
			char *val = l;

			while (*val && !isspace((unsigned char)*val))
				val++;
			if (*val) {
				*val++ = '\0';
				while (isspace((unsigned char)*val))
					val++;
			}

			if (!strcmp(l, "name"))
				pe->name = val;
			else if (!strcmp(l, "pubkey"))
				pe->pubkey_b64 = val;
			else if (!strcmp(l, "peer-fingerprint")) {
				if (pe->has_fp ||
				    parse_fingerprint(val, pe->fp) < 0) {
					logmsg("config: <peer>: bad or duplicate peer-fingerprint '%s'\n",
					       val);
					return -1;
				}
				pe->has_fp = true;
			} else if (!strcmp(l, "remote")) {
				if (pe->remote_count >= MAX_ALTS) {
					logmsg("config: <peer>: too many remotes (max %d)\n",
					       MAX_ALTS);
					return -1;
				}
				if (parse_block_remote(
					    val, &pe->remotes[pe->remote_count],
					    tag) < 0)
					return -1;
				pe->remote_count++;
			} else if (!strcmp(l, "tls-crypt")) {
				if (!*val || pe->tls_crypt_inline ||
				    pe->tls_crypt_file) {
					logmsg("config: <peer>: bad or duplicate tls-crypt\n");
					return -1;
				}
				if (handle_profile && names_file(l, val))
					return refuse_in_handle_profile("<peer>",
									l);
				pe->tls_crypt_file = val;
			} else if (!strcmp(l, "tls-crypt-v2")) {
				if (!*val || pe->tls_crypt_v2_inline ||
				    pe->tls_crypt_v2_file) {
					logmsg("config: <peer>: bad or duplicate tls-crypt-v2\n");
					return -1;
				}
				if (handle_profile && names_file(l, val))
					return refuse_in_handle_profile("<peer>",
									l);
				pe->tls_crypt_v2_file = val;
			} else if (!strcmp(l, "iroute")) {
				if (parse_iroute(pe, val) < 0)
					return -1;
			} else if (!strcmp(l, "wire-filter")) {
				logmsg("config: <peer>: no wire-filter here: a <peer> shares the listener, and its filter, with every other\n");
				return -1;
			} else if (!strcmp(l, "vpn-ip")) {
				/* pin the VPN IP this peer may claim (one per
				 * family) */
				uint8_t buf[16];

				if (inet_pton(AF_INET, val, buf) == 1 &&
				    !pe->vpn_ip4) {
					pe->vpn_ip4 = val;
				} else if (inet_pton(AF_INET6, val, buf) == 1 &&
					   !pe->vpn_ip6) {
					pe->vpn_ip6 = val;
				} else {
					logmsg("config: <peer>: bad or duplicate vpn-ip '%s'\n",
					       val);
					return -1;
				}
			} else {
				logmsg("config: <peer>: unknown directive '%s'\n",
					l);
				return -1;
			}
		}
		bool has_pub = pe->pubkey_b64 && *pe->pubkey_b64;

		if (!pe->name || !*pe->name || has_pub == pe->has_fp) {
			logmsg("config: <peer> requires a 'name' and either a 'pubkey' or a 'peer-fingerprint'\n");
			return -1;
		}
		/* the peer serving a network is found by its VPN IP */
		for (int i = 0; i < pe->iroute_count; i++) {
			const struct peer_iroute *r = &pe->iroutes[i];

			if (!(r->fam == AF_INET ? pe->vpn_ip4 : pe->vpn_ip6)) {
				logmsg("config: <peer> %s: iroute %s/%d needs a vpn-ip of its family\n",
				       pe->name, r->dst, r->prefix);
				return -1;
			}
		}
		a->peer_count++;
	} else if (!strcmp(tag, "connection") || !strcmp(tag, "pull")) {
		/* <pull>: one more server, with an optional 'name', failover
		 * 'remote's, 'remote-random' and the cert/key/ca/
		 * peer-fingerprint/tls-crypt/auth-user-pass to use; omitted
		 * fields inherit the global defaults (the trust as a whole),
		 * auth-user-pass excepted.
		 * <connection>: one failover alternative of the main server, as
		 * in OpenVPN-compatible configs: its 'remote's and 'proto' only.
		 * An unknown sub-directive or a missing 'remote' is a hard
		 * error.
		 */
		bool is_pull = !strcmp(tag, "pull");
		int *count = is_pull ? &a->pull_count : &a->connection_count;
		int max = is_pull ? MAX_REMOTES : MAX_ALTS;

		if (*count >= max) {
			logmsg("config: too many <%s> blocks (max %d)\n", tag,
			       max);
			return -1;
		}

		struct conn_creds *cc =
			is_pull ? &a->pulls[*count] : &a->connections[*count];
		char *p = content;

		/* Walk the body line by line (not strtok, because nested inline
		 * blocks span several lines and their content is taken verbatim).
		 */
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

			/* Nested inline credential block: <cert>/<key>/<ca>/
			 * <tls-crypt>/<tls-crypt-v2> ... </tag>.  Capture the inner PEM verbatim (as the global
			 * <cert> blocks do) and store it as the *_inline field.
			 */
			if (l[0] == '<' && l[1] != '/' && l[ll - 1] == '>') {
				char btag[16];
				size_t tl = ll - 2;
				char *bcontent = p;
				char *bend = NULL;
				int e;

				if (tl >= sizeof(btag)) {
					logmsg("config: <%s>: bad tag\n", tag);
					return -1;
				}
				memcpy(btag, l + 1, tl);
				btag[tl] = '\0';

				e = block_end(bcontent, btag, &bend, &p);
				if (e == -2) {
					logmsg("config: <%s>: text after </%s>\n",
					       tag, btag);
					return -1;
				}
				if (e < 0) {
					logmsg("config: <%s>: unterminated <%s> block\n",
					       tag, btag);
					return -1;
				}
				*bend = '\0';

				const char **field;

				if (!strcmp(btag, "cert"))
					field = &cc->cert_inline;
				else if (!strcmp(btag, "key"))
					field = &cc->key_inline;
				else if (!strcmp(btag, "ca"))
					field = &cc->ca_inline;
				else if (!strcmp(btag, "auth-user-pass"))
					field = &cc->auth_user_pass_inline;
				else if (!strcmp(btag, "tls-crypt"))
					field = &cc->tls_crypt_inline;
				else if (!strcmp(btag, "tls-crypt-v2"))
					field = &cc->tls_crypt_v2_inline;
				else {
					logmsg("config: <%s>: unsupported inline <%s> block\n",
					       tag, btag);
					return -1;
				}
				if (*field) {
					logmsg("config: <%s>: duplicate <%s> block\n",
					       tag, btag);
					return -1;
				}
				*field = bcontent;
				continue;
			}

			/* split the directive from the rest of the line */
			char *val = l;

			while (*val && !isspace((unsigned char)*val))
				val++;
			if (*val) {
				*val++ = '\0';
				while (isspace((unsigned char)*val))
					val++;
			}

			if (handle_profile && names_file(l, val)) {
				char what[16];

				snprintf(what, sizeof(what), "<%s>", tag);
				return refuse_in_handle_profile(what, l);
			}

			if (!strcmp(l, "remote")) {
				if (cc->remote_count >= MAX_ALTS) {
					logmsg("config: <%s>: too many remotes (max %d)\n",
					       tag, MAX_ALTS);
					return -1;
				}
				if (parse_block_remote(
					    val, &cc->remotes[cc->remote_count],
					    tag) < 0)
					return -1;
				cc->remote_count++;
			} else if (is_pull && !strcmp(l, "name")) {
				cc->name = val;
			} else if (is_pull && !strcmp(l, "remote-random")) {
				cc->remote_random = true;
			} else if (is_pull && !strcmp(l, "remote-cert-tls")) {
				if (strcmp(val, "server")) {
					logmsg("config: <pull>: remote-cert-tls %s: only 'server' is supported\n",
					       val);
					return -1;
				}
				cc->remote_cert_tls = true;
			} else if (!strcmp(l, "proto")) {
				if (parse_proto(val, &cc->proto) < 0) {
					logmsg("config: <%s>: unknown proto '%s'\n",
					       tag, val);
					return -1;
				}
			} else if (!strcmp(l, "cert")) {
				cc->cert_file = val;
			} else if (!strcmp(l, "key")) {
				cc->key_file = val;
			} else if (!strcmp(l, "ca")) {
				cc->ca_file = val;
			} else if (!strcmp(l, "tls-crypt")) {
				cc->tls_crypt = val;
			} else if (!strcmp(l, "tls-crypt-v2")) {
				cc->tls_crypt_v2 = val;
			} else if (is_pull && !strcmp(l, "tls-groups")) {
				cc->tls_groups = val;
			} else if (is_pull && !strcmp(l, "wire-filter")) {
				/* one more than fits, to refuse it */
				char *tok[MAX_WIRE_ARGS + 2], *ws = NULL;
				int n = 0;

				for (char *t = strtok_r(val, " \t", &ws);
				     t && n < MAX_WIRE_ARGS + 2;
				     t = strtok_r(NULL, " \t", &ws))
					tok[n++] = t;
				/* it reads the @n it was given */
				/* cppcheck-suppress uninitvar */
				if (parse_wire(&cc->wire, tok, n, "<pull>: ") < 0)
					return -1;
			} else if (!strcmp(l, "auth-user-pass")) {
				/* bare form: credentials in a nested
				 * <auth-user-pass> block */
				if (*val)
					cc->auth_user_pass_file = val;
			} else if (!strcmp(l, "peer-fingerprint")) {
				if (cc->fp_count >= MAX_FPS) {
					logmsg("config: <%s>: too many peer-fingerprints (max %d)\n",
					       tag, MAX_FPS);
					return -1;
				}
				if (parse_fingerprint(
					    val, cc->fps[cc->fp_count]) < 0) {
					logmsg("config: <%s>: invalid fingerprint: %s\n",
					       tag, val);
					return -1;
				}
				cc->fp_count++;
			} else {
				logmsg("config: <%s>: unknown directive '%s'\n",
				       tag, l);
				return -1;
			}
		}
		if (cc->remote_count == 0) {
			logmsg("config: <%s> requires a 'remote'\n", tag);
			return -1;
		}
		if (cc->tls_crypt_v2_inline &&
		    !strstr(cc->tls_crypt_v2_inline,
			    "-----BEGIN OpenVPN tls-crypt-v2 client key-----")) {
			logmsg("config: <%s>: <tls-crypt-v2> holds no client key\n",
			       tag);
			return -1;
		}
		if ((cc->tls_crypt || cc->tls_crypt_inline) &&
		    (cc->tls_crypt_v2 || cc->tls_crypt_v2_inline)) {
			logmsg("config: <%s>: use either tls-crypt or tls-crypt-v2\n",
			       tag);
			return -1;
		}
		if (!is_pull &&
		    (cc->cert_file || cc->cert_inline || cc->key_file ||
		     cc->key_inline || cc->ca_file || cc->ca_inline ||
		     cc->tls_crypt || cc->tls_crypt_inline ||
		     cc->tls_crypt_v2 || cc->tls_crypt_v2_inline || cc->fp_count ||
		     cc->auth_user_pass_file || cc->auth_user_pass_inline)) {
			logmsg("config: <connection> holds only 'remote' and 'proto': give another server its own credentials in a <pull> block\n");
			return -1;
		}
		(*count)++;
	} else {
		return OPT_UNKNOWN;
	}
	return 0;
}

static int config_load_depth(const char *path, struct args *a, int depth)
{
	if (depth >= MAX_CONFIG_DEPTH) {
		logmsg("config: include depth limit reached at %s\n",
			path);
		return -1;
	}

	/* binary: in text mode Windows would shrink CRLFs, so the read would
	 * come up short of the size ftell() reports
	 */
	FILE *fp = fopen(path, "rb");

	if (!fp) {
		logmsg("%s: %s\n", path, strerror(errno));
		a->unread = depth == 1;
		return -1;
	}

	char *buf = config_read_fp(fp, path, a);

	return buf ? config_load_buf(buf, path, a, depth) : -1;
}

#ifdef _WIN32
/*
 * --config-handle H: the configuration file, opened for reading by the
 * service that started uvpn, which cannot open it itself (see
 * docs/PRIVSEP.md).  @s is the inherited handle's value, in decimal.
 */
static int config_load_handle(const char *s, struct args *a)
{
	HANDLE h = win_handle_arg(s);
	int fd = h ? _open_osfhandle((intptr_t)h, _O_RDONLY | _O_BINARY) : -1;
	FILE *fp = fd >= 0 ? _fdopen(fd, "rb") : NULL;

	if (!fp) {
		logmsg("config: bad --config-handle %s\n", s);
		a->unread = true;
		if (fd >= 0)
			_close(fd);
		return -1;
	}
	char *buf = config_read_fp(fp, "config-handle", a);

	return buf ? config_load_helper_text(buf, a) : -1;
}
#endif

int config_load_helper_text(char *text, struct args *a)
{
	int r;

	handle_profile = true;
	a->keys_only = true;
	r = config_load_buf(text, "config-handle", a, 1);
	handle_profile = false;
	return r;
}

/*
 * Read all of @fp (named @path in messages), which it closes, with its CRs
 * dropped.  The text is recorded in @a, as option arguments and inline
 * blocks point into it.  Returns it, or NULL (logged).
 */
static char *config_read_fp(FILE *fp, const char *path, struct args *a)
{
	/* Read the whole file.  Option arguments and inline blocks point
	 * straight into it: it is recorded in @a, for config_release once
	 * the run ends. It is read straight into there: stdio would keep
	 * a copy of its own, of the keys and passwords in it too.
	 */
	setvbuf(fp, NULL, _IONBF, 0);
	fseek(fp, 0, SEEK_END);
	long size = ftell(fp);

	fseek(fp, 0, SEEK_SET);
	if (size < 0 || size > 1024 * 1024) {
		logmsg("config: %s: unreasonable file size\n", path);
		fclose(fp);
		return NULL;
	}

	if (a->files.count >= MAX_CONFIG_FILES) {
		logmsg("config: too many config files (max %d)\n",
		       MAX_CONFIG_FILES);
		fclose(fp);
		return NULL;
	}

	char *buf = malloc((size_t)size + 1);

	if (!buf || fread(buf, 1, (size_t)size, fp) != (size_t)size) {
		logmsg("config: failed to read %s\n", path);
		a->unread = true;
		if (buf)
			OPENSSL_cleanse(buf, (size_t)size); /* a part of it */
		free(buf);
		fclose(fp);
		return NULL;
	}
	buf[size] = '\0';
	fclose(fp);
	a->files.file[a->files.count].data = buf;
	a->files.file[a->files.count++].len = (size_t)size + 1;

	/* what follows a NUL would go unread */
	if (memchr(buf, '\0', (size_t)size)) {
		logmsg("config: %s: a NUL byte in it\n", path);
		return NULL;
	}

	/* CRLF line ends, as a config written on Windows has: drop the CRs */
	char *w = buf;

	for (const char *r = buf; *r; r++)
		if (*r != '\r')
			*w++ = *r;
	*w = '\0';
	return buf;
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
			char *end = NULL;
			int e = block_end(content, tag, &end, &p);

			if (e == -2) {
				logmsg("%s:%d: text after </%s>\n", path, lineno,
				       tag);
				return -1;
			}
			if (e < 0) {
				logmsg(
					"%s:%d: unterminated <%s> block\n",
					path, lineno, tag);
				return -1;
			}

			*end = '\0';
			/* Count the block's lines for accurate error reporting */
			for (char *q = content; *q; q++)
				if (*q == '\n')
					lineno++;
			lineno++; /* the closing tag line */

			size_t clen = end - content;
			int r = store_inline(a, tag, content);

			if (r == OPT_UNKNOWN) {
				logmsg(
					"%s:%d: ignoring unsupported <%s> block\n",
					path, lineno, tag);
				continue;
			}
			if (r < 0) {
				/* a refused block may hold credentials not
				 * yet pointed to: erase all of it */
				OPENSSL_cleanse(content, clen);
				return -1;
			}
			a->file_opts++;
			continue;
		}

		/* Regular "opt arg..." line */
		char *tokens[MAX_LINE_TOKENS];
		int ntok = 0;
		char *save = NULL, *t;

		for (t = strtok_r(line, " \t", &save);
		     t && ntok < MAX_LINE_TOKENS;
		     t = strtok_r(NULL, " \t", &save))
			tokens[ntok++] = t;
		/* tokens past those are dropped: no filter argument may be */
		if (t && !strcmp(tokens[0], "wire-filter")) {
			logmsg("%s:%d: wire-filter takes at most %d arguments\n",
			       path, lineno, MAX_WIRE_ARGS);
			return -1;
		}

		/* a trimmed line that is not blank has one at least */
		int used =
			/* cppcheck-suppress uninitvar */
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
		/* an include is counted by what it holds */
		if (strcmp(tokens[0], "config"))
			a->file_opts++;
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
	/* depth 1, as from --config: depth 0 is the command line's own */
	return config_load_depth(path, a, 1);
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
	wipe_str(&a->auth_user_pass_inline);
	for (int i = 0; i < a->pull_count; i++)
		wipe_str(&a->pulls[i].auth_user_pass_inline);
}

void config_files_release(struct config_files *f)
{
	for (int i = 0; i < f->count; i++) {
		OPENSSL_cleanse(f->file[i].data, f->file[i].len);
		free(f->file[i].data);
		f->file[i].data = NULL;
	}
	f->count = 0;
}

void config_release(struct args *a)
{
	config_files_release(&a->files);
}

int parse_args(int argc, char **argv, struct args *a)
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

	/* tun only.  As stock tells a tap: by dev-type, else by the name */
	if (a->dev_type ? strcmp(a->dev_type, "tun") :
			  a->dev && !strncmp(a->dev, "tap", 3)) {
		logmsg("uvpn: '%s %s' is not supported: uvpn is tun only\n",
		       a->dev_type ? "dev-type" : "dev",
		       a->dev_type ? a->dev_type : a->dev);
		return -1;
	}

	/* The server's failover remotes: bare 'remote's or <connection>
	 * blocks, the two OpenVPN-compatible ways to list them, which do not mix */
	if (a->connection_count && a->remote_count) {
		logmsg("uvpn: bare 'remote' and <connection> blocks cannot be combined\n");
		return -1;
	}
	int alts = a->remote_count;

	for (int i = 0; i < a->connection_count; i++)
		alts += a->connections[i].remote_count;
	if (alts > MAX_ALTS) {
		logmsg("uvpn: too many remotes for the server (max %d)\n",
		       MAX_ALTS);
		return -1;
	}

	bool server = alts > 0;
	int links = server + a->pull_count;

	for (int i = 0; i < a->peer_count; i++) {
		const char *n = a->peers[i].name;

		/* the session identity it becomes is at most 63 characters */
		if (strlen(n) >= 64 || strpbrk(n, " \t")) {
			logmsg("uvpn: <peer> name '%s': must be 1-63 characters without spaces\n",
			       n);
			return -1;
		}
		if (a->peers[i].remote_count)
			links++;
		for (int j = 0; j < i; j++) {
			const struct peer_id *x = &a->peers[j], *y = &a->peers[i];

			if (!strcmp(x->name, y->name)) {
				logmsg("uvpn: duplicate <peer> name '%s'\n",
				       y->name);
				return -1;
			}
			/* a network behind two peers: which one serves it */
			for (int k = 0; k < y->iroute_count; k++)
				for (int m = 0; m < x->iroute_count; m++)
					if (iroute_same(&y->iroutes[k],
							&x->iroutes[m])) {
						logmsg("uvpn: iroute %s/%d behind both <peer> %s and %s\n",
						       y->iroutes[k].dst,
						       y->iroutes[k].prefix,
						       x->name, y->name);
						return -1;
					}
			/* the same identity twice: the first would always
			 * match, and its tls-crypt key with it */
			if ((x->pubkey_b64 && y->pubkey_b64 &&
			     !strcmp(x->pubkey_b64, y->pubkey_b64)) ||
			    (x->has_fp && y->has_fp &&
			     !memcmp(x->fp, y->fp, sizeof(x->fp)))) {
				logmsg("uvpn: <peer> %s and %s: the same identity\n",
				       x->name, y->name);
				return -1;
			}
		}
	}
	/* a network behind a peer must not take our own or a peer's VPN
	 * address with it */
	for (int i = 0; i < a->peer_count; i++) {
		const struct peer_id *pe = &a->peers[i];

		for (int k = 0; k < pe->iroute_count; k++) {
			const struct peer_iroute *r = &pe->iroutes[k];
			const char *own = r->fam == AF_INET ? a->local_vpn4 :
							      a->local_vpn6;

			if (iroute_covers(r, own)) {
				logmsg("uvpn: <peer> %s: iroute %s/%d covers our own address %s\n",
				       pe->name, r->dst, r->prefix, own);
				return -1;
			}
			for (int j = 0; j < a->peer_count; j++) {
				const struct peer_id *o = &a->peers[j];
				const char *pin = r->fam == AF_INET ?
							  o->vpn_ip4 :
							  o->vpn_ip6;

				if (iroute_covers(r, pin)) {
					logmsg("uvpn: <peer> %s: iroute %s/%d covers the vpn-ip %s of <peer> %s\n",
					       pe->name, r->dst, r->prefix, pin,
					       o->name);
					return -1;
				}
			}
		}
	}
	if (links > MAX_REMOTES) {
		logmsg("uvpn: too many servers and dialed <peer> blocks (max %d)\n",
		       MAX_REMOTES);
		return -1;
	}
	/* a <pull> name labels the server in logs and in the embedder's
	 * whitespace-separated status lines */
	for (int i = 0; i < a->pull_count; i++) {
		const char *n = a->pulls[i].name;

		if (!n)
			continue;
		if (!*n || strlen(n) >= 64 || strpbrk(n, " \t")) {
			logmsg("uvpn: <pull> name '%s': must be 1-63 characters without spaces\n",
			       n);
			return -1;
		}
		for (int j = 0; j < i; j++)
			if (a->pulls[j].name && !strcmp(a->pulls[j].name, n)) {
				logmsg("uvpn: duplicate <pull> name '%s'\n", n);
				return -1;
			}
	}
	/* stand-by: a node with nobody to connect to yet runs, its tun up,
	 * and answers nothing until a reload adds someone.  A reload re-reads
	 * the config file, so there must be one, holding something uvpn
	 * knows: a bare command line, or an unrelated file, stays an error */
	bool standby = !server && !a->pull_count && !a->peer_count;

	if (standby && !a->files.count) {
		logmsg("uvpn: nothing to connect to: give a 'remote', a <pull> or a <peer>, or a --config a reload can add them to\n");
		return -1;
	}
	if (standby && !a->file_opts) {
		logmsg("uvpn: nothing to connect to, and no option uvpn knows in the config\n");
		return -1;
	}
	if (standby)
		logmsg("uvpn: warning: nothing to connect to: waiting for a reload to add a 'remote', a <pull> or a <peer>\n");

	/* Credential validation.  dev is optional (a free uvpnX name is
	 * auto-assigned when omitted).  A <pull> block has its credentials
	 * (its own fields merged over the globals) validated at startup, so
	 * without a bare server the globals may be partial or absent here.
	 */
	bool tc = a->tls_crypt_file || a->tls_crypt_inline;
	bool tc_v2 = a->tls_crypt_v2_file || a->tls_crypt_v2_inline;

	if (server && !tc && !tc_v2) {
		logmsg("uvpn: tls-crypt is required\n");
		return -1;
	}
	/* every <peer> needs a key: its own tls-crypt or tls-crypt-v2 one,
	 * else the global tls-crypt one.  The global tls-crypt-v2 client
	 * key only works toward a server.  A <peer>'s tls-crypt-v2 key needs
	 * our server key, which its own comes wrapped under */
	for (int i = 0; i < a->peer_count; i++) {
		const struct peer_id *pe = &a->peers[i];
		bool own = pe->tls_crypt_file || pe->tls_crypt_inline;
		bool v2 = pe->tls_crypt_v2_file || pe->tls_crypt_v2_inline;

		if (own && v2) {
			logmsg("uvpn: <peer> %s: use either tls-crypt or tls-crypt-v2\n",
			       pe->name);
			return -1;
		}
		if (v2 && !a->tls_crypt_v2_server_file &&
		    !a->tls_crypt_v2_server_inline) {
			logmsg("uvpn: <peer> %s: tls-crypt-v2 needs our tls-crypt-v2-server key\n",
			       pe->name);
			return -1;
		}
		if (!tc && !own && !v2) {
			logmsg("uvpn: <peer> %s: tls-crypt is required, its own or a global one%s\n",
			       pe->name,
			       tc_v2 ? " (tls-crypt-v2 is for servers only)" : "");
			return -1;
		}
	}
	if (server) {
		if ((!a->cert_file && !a->cert_inline) ||
		    (!a->key_file && !a->key_inline)) {
			logmsg("uvpn: cert and key are required for the server\n");
			return -1;
		}
		if (!a->ca_file && !a->ca_inline && a->fp_count == 0) {
			logmsg("uvpn: one of ca or peer-fingerprint is required for the server\n");
			return -1;
		}
	}
	if (a->privkey_b64) {
		/* Raw-key (WireGuard-style) mesh identity: it may wait for its
		 * first <peer>, which a reload adds.  Our pubkey is derived
		 * from privkey, so it is optional.  Any X.509 credentials are
		 * for the servers, which never see the raw key.
		 */
		if (a->peer_count == 0 && !standby)
			logmsg("uvpn: warning: privkey without a <peer>: unused until a reload adds one\n");
	} else if (a->peer_count &&
		   ((!a->cert_file && !a->cert_inline) ||
		    (!a->key_file && !a->key_inline))) {
		/* the mesh identity presented to every <peer> */
		logmsg("uvpn: <peer> blocks need privkey/pubkey or cert/key\n");
		return -1;
	}

	/* The global auth-user-pass is for the server of the bare remotes
	 * (stock refuses it without pull, too): never sent to a <pull>,
	 * which sends only its own, nor to mesh peers.  A command-line typo
	 * is fatal; in a (possibly third-party) config file it is ignored.
	 */
	bool servers = server || a->pull_count;

	if (!server && (a->auth_user_pass_cli || a->auth_user_pass_file ||
			a->auth_user_pass_inline)) {
		if (a->auth_user_pass_cli) {
			logmsg("uvpn: --auth-user-pass requires a server (a remote; a <pull> block takes its own)\n");
			return -1;
		}
		if (a->pull_count)
			logmsg("uvpn: warning: global auth-user-pass ignored: it only goes to the server of the bare remotes, and a <pull> block needs its own\n");
		else
			logmsg("uvpn: warning: auth-user-pass without a server ignored (credentials are only sent to servers)\n");
		wipe_str(&a->auth_user_pass_inline);
		a->auth_user_pass_file = NULL;
	}

	if (a->remote_cert_tls_server && !servers)
		logmsg("uvpn: warning: remote-cert-tls server only applies to servers; ignored for mesh peers\n");

	/* a server pushes our addresses: a static one with only a server
	 * looks like a mesh config of old, where 'remote' meant a peer */
	if (server && !a->peer_count && (a->local_vpn4 || a->local_vpn6))
		logmsg("uvpn: warning: static ifconfig with only a server: 'remote' is a server to pull from; declare mesh peers in <peer> blocks\n");
	if (a->peer_count && !a->local_vpn4 && !a->local_vpn6)
		logmsg("uvpn: warning: no ifconfig — mesh peers will have no route to this node\n");
	a->dev_conf = a->dev;
	return 0;
}
