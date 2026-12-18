// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn: network settings as one set (netset.h)
 *
 * Self-contained: the privileged helper compiles it as it is.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <sys/socket.h>
#include <arpa/inet.h>
#endif
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "netset.h"

/* ------------------------------------------------------------------ */
/* Addresses                                                            */
/* ------------------------------------------------------------------ */

static int ip_parse(const char *s, struct netset_ip *a)
{
	memset(a, 0, sizeof(*a));
	if (!s || !*s)
		return 0; /* none */
	if (inet_pton(AF_INET, s, a->b) == 1)
		a->fam = AF_INET;
	else if (inet_pton(AF_INET6, s, a->b) == 1)
		a->fam = AF_INET6;
	else
		return -1;
	return 0;
}

const char *netset_ip_str(const struct netset_ip *a, char *buf)
{
	if (!a->fam || !inet_ntop(a->fam, a->b, buf, NETSET_ADDRLEN))
		snprintf(buf, NETSET_ADDRLEN, "-");
	return buf;
}

#define ip_str netset_ip_str

static bool ip_eq(const struct netset_ip *a, const struct netset_ip *b)
{
	return !memcmp(a, b, sizeof(*a));
}

/* The prefix of the non-unicast block @a is in: unspecified, loopback,
 * multicast and up, link-local or v4-mapped; 0 if unicast
 */
static int non_unicast(const struct netset_ip *a)
{
	static const unsigned char z[16] = { 0 };
	const unsigned char *b = a->b;

	if (a->fam == AF_INET) {
		if (b[0] == 0 || b[0] == 127)
			return 8;
		if (b[0] >= 224)
			return 3;
		if (b[0] == 169 && b[1] == 254)
			return 16;
		return 0;
	}
	if (!memcmp(b, z, 15))
		return 120;
	if (b[0] == 0xff)
		return 8;
	if (b[0] == 0xfe && (b[1] & 0xc0) == 0x80)
		return 10;
	if (!memcmp(b, z, 10) && b[10] == 0xff && b[11] == 0xff)
		return 96;
	return 0;
}

static bool ip_unicast(const struct netset_ip *a)
{
	return (a->fam == AF_INET || a->fam == AF_INET6) && !non_unicast(a);
}

static bool bit(const struct netset_ip *a, int i)
{
	return a->b[i / 8] & (0x80 >> (i % 8));
}

/* Whether @a is in @net/@prefix */
static bool ip_in(const struct netset_ip *a, const struct netset_ip *net,
		  int prefix)
{
	if (prefix < 0 || prefix > (net->fam == AF_INET ? 32 : 128))
		return false;
	for (int i = 0; i < prefix; i++)
		if (bit(a, i) != bit(net, i))
			return false;
	return a->fam == net->fam;
}

/* An address's prefix: /8 to /32, /16 to /128 */
static bool prefix_ok(int fam, int prefix)
{
	return (fam == AF_INET && prefix >= 8 && prefix <= 32) ||
	       (fam == AF_INET6 && prefix >= 16 && prefix <= 128);
}

/* Labels of 1 to 63 of [a-z0-9_-], neither starting nor ending with '-' */
static bool domain_ok(const char *d)
{
	size_t n = strlen(d);

	if (!n || n >= NETSET_DOMLEN ||
	    strspn(d, "abcdefghijklmnopqrstuvwxyz0123456789.-_") != n)
		return false;
	for (const char *l = d; l <= d + n;) {
		size_t len = strcspn(l, ".");

		if (!len || len > 63 || l[0] == '-' || l[len - 1] == '-')
			return false;
		l += len + 1;
	}
	return true;
}

/* ------------------------------------------------------------------ */
/* Building                                                             */
/* ------------------------------------------------------------------ */

void netset_init(struct uvpn_netset *s)
{
	memset(s, 0, sizeof(*s));
}

int netset_add_addr(struct uvpn_netset *s, const char *addr, int prefix)
{
	struct netset_addr *r = &s->addr[s->naddr];

	if (s->naddr == NETSET_MAX_ADDR || ip_parse(addr, &r->ip) < 0)
		return -1;
	r->prefix = prefix;
	s->naddr++;
	s->last = 0;
	return 0;
}

int netset_add_route(struct uvpn_netset *s, const char *dst, int prefix,
		     const char *gw, const char *src)
{
	struct netset_route *r = &s->route[s->nroute];

	if (s->nroute == NETSET_MAX_ROUTE || ip_parse(dst, &r->dst) < 0 ||
	    ip_parse(gw, &r->gw) < 0 || ip_parse(src, &r->src) < 0)
		return -1;
	r->prefix = prefix;
	s->nroute++;
	s->last = 2;
	return 0;
}

int netset_add_redirect(struct uvpn_netset *s, bool ipv6, const char *gw)
{
	struct netset_redirect *r = &s->redirect[s->nredirect];

	if (s->nredirect == 2 || ip_parse(gw, &r->gw) < 0)
		return -1;
	r->fam = ipv6 ? AF_INET6 : AF_INET;
	s->nredirect++;
	s->last = 3;
	return 0;
}

int netset_add_bypass(struct uvpn_netset *s, const char *addr)
{
	if (s->nbypass == NETSET_MAX_BYPASS ||
	    ip_parse(addr, &s->bypass[s->nbypass]) < 0)
		return -1;
	s->nbypass++;
	s->last = 1;
	return 0;
}

int netset_add_dns(struct uvpn_netset *s, const char *const *servers,
		   int nservers, const char *const *domains, int ndomains)
{
	struct netset_dns *r = &s->dns[s->ndns];

	if (s->ndns == NETSET_MAX_DNS || nservers > NETSET_MAX_DNS_SERVERS ||
	    ndomains > NETSET_MAX_DNS_DOMAINS)
		return -1;
	memset(r, 0, sizeof(*r));
	for (int i = 0; i < nservers; i++)
		if (ip_parse(servers[i], &r->servers[r->nservers++]) < 0)
			return -1;
	for (int i = 0; domains && i < ndomains; i++) {
		char *d = r->domains[r->ndomains];

		if (!*domains[i])
			continue;
		if (strlen(domains[i]) >= NETSET_DOMLEN)
			return -1;
		for (int k = 0; domains[i][k]; k++) {
			char c = domains[i][k];

			d[k] = c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c;
		}
		if (!domain_ok(d))
			return -1;
		r->ndomains++;
	}
	s->ndns++;
	s->last = 4;
	return 0;
}

/* ------------------------------------------------------------------ */
/* The rules                                                            */
/* ------------------------------------------------------------------ */

static int fail(char *err, size_t len, const char *fmt, ...)
{
	if (err && len) {
		va_list ap;

		va_start(ap, fmt);
		vsnprintf(err, len, fmt, ap);
		va_end(ap);
	}
	return -1;
}

/* Reached on the tunnel's link: in an address's subnet, or the
 * destination of a route without a gateway
 */
static bool on_link(const struct uvpn_netset *s, const struct netset_ip *a)
{
	for (int i = 0; i < s->naddr; i++)
		if (ip_in(a, &s->addr[i].ip, s->addr[i].prefix))
			return true;
	for (int i = 0; i < s->nroute; i++)
		if (!s->route[i].gw.fam &&
		    ip_in(a, &s->route[i].dst, s->route[i].prefix))
			return true;
	return false;
}

static bool in_tunnel(const struct uvpn_netset *s, const struct netset_ip *a)
{
	for (int i = 0; i < s->nredirect; i++)
		if (s->redirect[i].fam == a->fam)
			return true;
	for (int i = 0; i < s->nroute; i++)
		if (ip_in(a, &s->route[i].dst, s->route[i].prefix))
			return true;
	return on_link(s, a);
}

bool netset_covers(const struct uvpn_netset *s, const char *addr)
{
	struct netset_ip a;

	return ip_parse(addr, &a) == 0 && in_tunnel(s, &a);
}

static bool is_addr(const struct uvpn_netset *s, const struct netset_ip *a)
{
	for (int i = 0; i < s->naddr; i++)
		if (ip_eq(&s->addr[i].ip, a))
			return true;
	return false;
}

/* A gateway: none, or a unicast address of @fam on the tunnel's link */
static bool gw_ok(const struct uvpn_netset *s, const struct netset_ip *gw, int fam)
{
	return !gw->fam || (gw->fam == fam && ip_unicast(gw) &&
			    on_link(s, gw) && !is_addr(s, gw));
}


static bool domain_seen(const struct uvpn_netset *s, int i, int k)
{
	for (int j = 0; j <= i; j++)
		for (int m = 0; m < (j < i ? s->dns[j].ndomains : k); m++)
			if (!strcmp(s->dns[j].domains[m], s->dns[i].domains[k]))
				return true;
	return false;
}

int netset_check(const struct uvpn_netset *s, char *err, size_t len)
{
	char a[46], b[46];
	int all = 0;

	for (int i = 0; i < s->naddr; i++) {
		const struct netset_addr *r = &s->addr[i];

		if (!ip_unicast(&r->ip) || !prefix_ok(r->ip.fam, r->prefix))
			return fail(err, len, "bad address %s/%d",
				    ip_str(&r->ip, a), r->prefix);
		for (int j = 0; j < i; j++)
			if (ip_eq(&s->addr[j].ip, &r->ip))
				return fail(err, len, "address %s twice",
					    ip_str(&r->ip, a));
	}
	for (int i = 0; i < s->nroute; i++) {
		const struct netset_route *r = &s->route[i];
		const char *d = ip_str(&r->dst, a);

		/* any width */
		if (r->prefix < 0 || r->prefix > (r->dst.fam == AF_INET ? 32 : 128))
			return fail(err, len, "bad route %s/%d", d, r->prefix);
		for (int k = r->prefix; k < (r->dst.fam == AF_INET ? 32 : 128); k++)
			if (bit(&r->dst, k))
				return fail(err, len,
					    "route %s/%d has host bits", d,
					    r->prefix);
		/* only one wholly in a non-unicast block is refused, so
		 * 0.0.0.0/1 or ::/0 is fine
		 */
		if (non_unicast(&r->dst) && r->prefix >= non_unicast(&r->dst))
			return fail(err, len, "bad route %s/%d", d, r->prefix);
		if (!gw_ok(s, &r->gw, r->dst.fam))
			return fail(err, len, "route %s/%d: bad gateway %s", d,
				    r->prefix, ip_str(&r->gw, b));
		if (r->src.fam && (r->src.fam != r->dst.fam || !is_addr(s, &r->src)))
			return fail(err, len,
				    "route %s/%d: source %s is not an address of the set",
				    d, r->prefix, ip_str(&r->src, b));
		for (int j = 0; j < i; j++)
			if (!memcmp(&s->route[j], r,
				    offsetof(struct netset_route, gw)))
				return fail(err, len, "two routes to %s/%d", d,
					    r->prefix);
	}
	for (int i = 0; i < s->nredirect; i++) {
		const struct netset_redirect *r = &s->redirect[i];
		bool addr = false;

		for (int j = 0; j < s->naddr; j++)
			addr |= s->addr[j].ip.fam == r->fam;
		if (!addr || (i && s->redirect[0].fam == r->fam) ||
		    !gw_ok(s, &r->gw, r->fam))
			return fail(err, len, "bad redirect via %s",
				    ip_str(&r->gw, a));
	}
	for (int i = 0; i < s->nbypass; i++) {
		if (!ip_unicast(&s->bypass[i]))
			return fail(err, len, "bad bypass %s",
				    ip_str(&s->bypass[i], a));
		for (int j = 0; j < i; j++)
			if (ip_eq(&s->bypass[j], &s->bypass[i]))
				return fail(err, len, "bypass %s twice",
					    ip_str(&s->bypass[i], a));
	}
	for (int i = 0; i < s->ndns; i++) {
		const struct netset_dns *r = &s->dns[i];

		if (r->nservers < 1)
			return fail(err, len, "DNS without a server");
		for (int k = 0; k < r->nservers; k++) {
			const struct netset_ip *v = &r->servers[k];

			bool out = !ip_unicast(v) || !in_tunnel(s, v);

			/* a bypass goes outside, whatever covers it */
			for (int m = 0; !out && m < s->nbypass; m++)
				out = ip_eq(&s->bypass[m], v);
			if (out)
				return fail(err, len,
					    "DNS server %s is outside the tunnel",
					    ip_str(v, a));
			for (int m = 0; m < k; m++)
				if (ip_eq(&r->servers[m], v))
					return fail(err, len,
						    "DNS server %s twice",
						    ip_str(v, a));
		}
		for (int k = 0; k < r->ndomains; k++)
			if (!domain_ok(r->domains[k]) || domain_seen(s, i, k))
				return fail(err, len, "bad or repeated domain '%s'",
					    r->domains[k]);
		all += !r->ndomains;
	}
	if (all > 1)
		return fail(err, len, "two DNS records for all names");
	if (s->dns_block && !all)
		return fail(err, len, "DNS block without DNS for all names");
	return 0;
}

/* ------------------------------------------------------------------ */
/* Records by kind                                                      */
/* ------------------------------------------------------------------ */

/* The kinds, in the order they are added; each record starts with its key.
 * The DNS block, last, has no array.
 */
static const struct kind {
	size_t arr, n, size, key;
	int max;
} kinds[] = {
	{ offsetof(struct uvpn_netset, addr), offsetof(struct uvpn_netset, naddr),
	  sizeof(struct netset_addr), sizeof(struct netset_ip),
	  NETSET_MAX_ADDR },
	{ offsetof(struct uvpn_netset, bypass), offsetof(struct uvpn_netset, nbypass),
	  sizeof(struct netset_ip), sizeof(struct netset_ip),
	  NETSET_MAX_BYPASS },
	{ offsetof(struct uvpn_netset, route), offsetof(struct uvpn_netset, nroute),
	  sizeof(struct netset_route), offsetof(struct netset_route, gw),
	  NETSET_MAX_ROUTE },
	{ offsetof(struct uvpn_netset, redirect), offsetof(struct uvpn_netset, nredirect),
	  sizeof(struct netset_redirect), sizeof(int), 2 },
	{ offsetof(struct uvpn_netset, dns), offsetof(struct uvpn_netset, ndns),
	  sizeof(struct netset_dns), offsetof(struct netset_dns, servers),
	  NETSET_MAX_DNS },
	{ 0, 0, 0, 0, 1 },
};

#define NKINDS (sizeof(kinds) / sizeof(kinds[0]))
#define BLOCK  (NKINDS - 1)

int netset_keep(struct uvpn_netset *s, int ret, char *err, size_t len)
{
	if (ret < 0)
		return fail(err, len, "no room or a bad address");
	if (netset_check(s, err, len) == 0)
		return 0;
	(*(int *)((char *)s + kinds[s->last].n))--;
	return -1;
}

static int count(const struct uvpn_netset *s, size_t k)
{
	return k == BLOCK ? s->dns_block :
			    *(const int *)((const char *)s + kinds[k].n);
}

static const void *at(const struct uvpn_netset *s, size_t k, int i)
{
	return k == BLOCK ? NULL :
			    (const char *)s + kinds[k].arr + i * kinds[k].size;
}

/* The index in @s of the record with @r's key: -1 when none */
static int find(const struct uvpn_netset *s, size_t k, const void *r)
{
	for (int i = 0; i < count(s, k); i++)
		if (k == BLOCK || !memcmp(at(s, k, i), r, kinds[k].key))
			return i;
	return -1;
}

/* Whether @b has @a's record @i as it is */
static bool has(const struct uvpn_netset *b, const struct uvpn_netset *a, size_t k,
		int i)
{
	int j = find(b, k, at(a, k, i));

	return j >= 0 &&
	       (k == BLOCK || !memcmp(at(a, k, i), at(b, k, j), kinds[k].size));
}

bool netset_equal(const struct uvpn_netset *a, const struct uvpn_netset *b)
{
	for (size_t k = 0; k < NKINDS; k++) {
		if (count(a, k) != count(b, k))
			return false;
		for (int i = 0; i < count(a, k); i++)
			if (!has(b, a, k, i))
				return false;
	}
	return true;
}

/* ------------------------------------------------------------------ */
/* Wire form                                                            */
/* ------------------------------------------------------------------ */

static void put(char *buf, size_t len, size_t *n, const char *fmt, ...)
{
	va_list ap;
	int r;

	if (*n >= len)
		return;
	va_start(ap, fmt);
	r = vsnprintf(buf + *n, len - *n, fmt, ap);
	va_end(ap);
	*n = r < 0 ? len : *n + (size_t)r;
}

int netset_format(const struct uvpn_netset *s, char *buf, size_t len)
{
	char a[46], b[46];
	size_t n = 0;

	if (len)
		buf[0] = '\0';
	for (int i = 0; i < s->naddr; i++)
		put(buf, len, &n, "addr=%s/%d\n", ip_str(&s->addr[i].ip, a),
		    s->addr[i].prefix);
	for (int i = 0; i < s->nroute; i++) {
		const struct netset_route *r = &s->route[i];

		put(buf, len, &n, "route=%s/%d", ip_str(&r->dst, a), r->prefix);
		if (r->gw.fam)
			put(buf, len, &n, " via %s", ip_str(&r->gw, b));
		if (r->src.fam)
			put(buf, len, &n, " src %s", ip_str(&r->src, b));
		put(buf, len, &n, "\n");
	}
	for (int i = 0; i < s->nredirect; i++) {
		const struct netset_redirect *r = &s->redirect[i];

		put(buf, len, &n, "redirect=%d", r->fam == AF_INET6 ? 6 : 4);
		if (r->gw.fam)
			put(buf, len, &n, " via %s", ip_str(&r->gw, a));
		put(buf, len, &n, "\n");
	}
	for (int i = 0; i < s->nbypass; i++)
		put(buf, len, &n, "bypass=%s\n", ip_str(&s->bypass[i], a));
	for (int i = 0; i < s->ndns; i++) {
		const struct netset_dns *d = &s->dns[i];

		put(buf, len, &n, "dns=");
		for (int k = 0; k < d->nservers; k++)
			put(buf, len, &n, "%s%s", k ? "," : "",
			    ip_str(&d->servers[k], a));
		for (int k = 0; k < d->ndomains; k++)
			put(buf, len, &n, " %s", d->domains[k]);
		put(buf, len, &n, "\n");
	}
	if (s->dns_block)
		put(buf, len, &n, "dns-block=1\n");
	return n < len ? (int)n : -1;
}

#define TOKLEN NETSET_DOMLEN

/* @v split at @sep into @tok, at most @max: their number, -1 when they do
 * not fit or one is empty
 */
static int split(const char *v, char sep, char (*tok)[TOKLEN], int max)
{
	int n = 0;

	while (*v) {
		const char *e = strchr(v, sep);
		size_t l = e ? (size_t)(e - v) : strlen(v);

		if (n == max || !l || l >= TOKLEN || (e && !e[1]))
			return -1;
		memcpy(tok[n], v, l);
		tok[n++][l] = '\0';
		v += l + (e ? 1 : 0);
	}
	return n;
}

/* "ADDR/PREFIX" in @t: @t becomes ADDR; -1 when malformed */
/* cppcheck-suppress constParameterPointer ; the slash in it is cut */
static int cidr(char *t, int *prefix)
{
	char *slash = strchr(t, '/'), *end;

	if (!slash || slash[1] < '0' || slash[1] > '9' || strlen(slash) > 4)
		return -1;
	*slash = '\0';
	*prefix = (int)strtol(slash + 1, &end, 10);
	return *end ? -1 : 0;
}

static int parse_dns(struct uvpn_netset *s, const char *value)
{
	char t[1 + NETSET_MAX_DNS_DOMAINS][TOKLEN];
	char sv[NETSET_MAX_DNS_SERVERS][TOKLEN];
	const char *svp[NETSET_MAX_DNS_SERVERS], *dmp[NETSET_MAX_DNS_DOMAINS];
	int n = split(value, ' ', t, 1 + NETSET_MAX_DNS_DOMAINS), ns;

	if (n < 1)
		return -1;
	ns = split(t[0], ',', sv, NETSET_MAX_DNS_SERVERS);
	if (ns < 1)
		return -1;
	for (int i = 0; i < ns; i++)
		svp[i] = sv[i];
	for (int i = 1; i < n; i++)
		dmp[i - 1] = t[i];
	/* it reads the n - 1 set */
	/* cppcheck-suppress uninitvar */
	return netset_add_dns(s, svp, ns, dmp, n - 1);
}

int netset_parse(struct uvpn_netset *s, const char *key, const char *value)
{
	char t[5][TOKLEN];
	int n, prefix;

	if (!strcmp(key, "dns"))
		return parse_dns(s, value);
	if (!strcmp(key, "dns-block")) {
		if (strcmp(value, "1"))
			return -1;
		s->dns_block = true;
		return 0;
	}
	n = split(value, ' ', t, 5);
	if (!strcmp(key, "addr"))
		return n == 1 && cidr(t[0], &prefix) == 0 ?
			       netset_add_addr(s, t[0], prefix) :
			       -1;
	if (!strcmp(key, "bypass"))
		return n == 1 ? netset_add_bypass(s, t[0]) : -1;
	if (!strcmp(key, "redirect")) {
		if ((n != 1 && (n != 3 || strcmp(t[1], "via"))) ||
		    (strcmp(t[0], "4") && strcmp(t[0], "6")))
			return -1;
		return netset_add_redirect(s, t[0][0] == '6',
					   n == 3 ? t[2] : NULL);
	}
	if (!strcmp(key, "route")) {
		const char *gw = NULL, *src = NULL;

		if (n < 1 || !(n & 1) || cidr(t[0], &prefix) < 0)
			return -1;
		for (int i = 1; i < n; i += 2) {
			if (!strcmp(t[i], "via") && !gw && !src)
				gw = t[i + 1];
			else if (!strcmp(t[i], "src") && !src)
				src = t[i + 1];
			else
				return -1;
		}
		return netset_add_route(s, t[0], prefix, gw, src);
	}
	return -1;
}

/* ------------------------------------------------------------------ */
/* Applying                                                             */
/* ------------------------------------------------------------------ */

static int op(const struct netset_ops *o, void *ctx, size_t k,
	      enum netset_op what, const void *r)
{
	switch (k) {
	case 0:
		return o->addr ? o->addr(ctx, what, r) : 0;
	case 1:
		return o->bypass ? o->bypass(ctx, what, r) : 0;
	case 2:
		return o->route ? o->route(ctx, what, r) : 0;
	case 3:
		return o->redirect ? o->redirect(ctx, what, r) : 0;
	case 4:
		return o->dns ? o->dns(ctx, what, r) : 0;
	default:
		return o->dns_block ? o->dns_block(ctx, what) : 0;
	}
}

/* Make @r the record for its key in @s, which has room */
static void put_rec(struct uvpn_netset *s, size_t k, const void *r)
{
	int *n = (int *)((char *)s + kinds[k].n);
	int i = find(s, k, r);

	if (k == BLOCK) {
		s->dns_block = true;
		return;
	}
	if (i < 0)
		i = (*n)++;
	memcpy((char *)s + kinds[k].arr + i * kinds[k].size, r, kinds[k].size);
}

/* Drop the record of @s with @r's key */
static void del_rec(struct uvpn_netset *s, size_t k, const void *r)
{
	int *n = (int *)((char *)s + kinds[k].n);
	int i = find(s, k, r);

	if (k == BLOCK) {
		s->dns_block = false;
	} else if (i >= 0) {
		char *arr = (char *)s + kinds[k].arr;

		memmove(arr + i * kinds[k].size, arr + --(*n) * kinds[k].size,
			kinds[k].size);
	}
}

int netset_apply(struct uvpn_netset *cur, const struct uvpn_netset *want,
		 const struct netset_ops *ops, void *ctx)
{
	struct uvpn_netset *in = malloc(sizeof(*in)); /* what is in force */
	int changed = 0;

	if (!in)
		return -1;
	*in = *cur;
	for (size_t k = 0; k < NKINDS; k++) {
		for (int i = 0; i < count(want, k); i++) {
			const void *r = at(want, k, i);
			int j = find(in, k, r), ret;

			if (has(cur, want, k, i))
				continue;
			/* no room to record it: a record that failed to go stays */
			if (j < 0 && count(in, k) == kinds[k].max)
				ret = -1;
			else
				ret = op(ops, ctx, k,
					 j < 0 ? NETSET_ADD : NETSET_REPLACE, r);
			if (ret < 0) {
				changed = -1;
				goto out;
			}
			/* the system's own: not recorded, so never removed */
			if (ret > 0)
				continue;
			put_rec(in, k, r);
			changed++;
		}
	}
	for (size_t k = NKINDS; k-- > 0;) {
		for (int i = count(cur, k) - 1; i >= 0; i--) {
			const void *r = at(cur, k, i);

			if (find(want, k, r) >= 0)
				continue;
			/* a failure stays in force, to be tried again */
			if (op(ops, ctx, k, NETSET_REMOVE, r) == 0) {
				del_rec(in, k, r);
				changed++;
			}
		}
	}
out:
	*cur = *in;
	free(in);
	return changed;
}
