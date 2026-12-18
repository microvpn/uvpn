// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn: unit tests of netset: the rules, the wire form and applying a
 * set
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#define _POSIX_C_SOURCE 200809L /* mkdtemp */

#include "src/netset.c"

#include "unit.h"

static char err[256];
static struct uvpn_netset sa, sb;

/* Parse the lines of @text into @s */
static int parse_all(struct uvpn_netset *s, const char *text)
{
	char line[512];

	netset_init(s);
	while (*text) {
		const char *e = strchr(text, '\n');
		size_t n = e ? (size_t)(e - text) : strlen(text);
		char *eq;

		memcpy(line, text, n);
		line[n] = '\0';
		text += n + (e ? 1 : 0);
		eq = strchr(line, '=');
		if (!eq)
			return -1;
		*eq = '\0';
		if (netset_parse(s, line, eq + 1) < 0)
			return -1;
	}
	return 0;
}

/* Whether the set of @text parses and passes the rules */
static bool ok(const char *text)
{
	return parse_all(&sb, text) == 0 && netset_check(&sb, err, sizeof(err)) == 0;
}

static void test_rules(void)
{
	CHECK(ok(""));
	CHECK(ok("addr=10.8.0.6/24\naddr=fd00::6/64"));
	CHECK(!ok("addr=10.8.0.6/24\naddr=10.8.0.6/16"));
	CHECK(!ok("addr=127.0.0.1/8"));
	CHECK(!ok("addr=fe80::1/64"));
	CHECK(!ok("addr=10.8.0.6/7"));
	CHECK(!ok("addr=10.8.0.6/33"));
	/* routes */
	CHECK(ok("addr=10.8.0.6/24\nroute=10.20.0.0/16 via 10.8.0.1 src 10.8.0.6"));
	CHECK(ok("addr=10.8.0.6/24\nroute=0.0.0.0/1"));
	CHECK(ok("addr=fd00::6/64\nroute=2000::/3"));
	CHECK(ok("addr=fd00::6/64\nroute=fc00::/7"));
	CHECK(ok("addr=10.8.0.6/24\nroute=0.0.0.0/0"));
	CHECK(ok("addr=fd00::6/64\nroute=::/1\nroute=8000::/1"));
	CHECK(!ok("addr=10.8.0.6/24\nroute=10.0.0.0/33"));
	CHECK(ok("addr=10.8.0.6/24\nroute=0.0.0.0/1\nroute=128.0.0.0/1"));
	/* refused only wholly in a non-unicast block: each at its edge */
	CHECK(!ok("addr=10.8.0.6/24\nroute=0.0.0.0/8"));
	CHECK(ok("addr=10.8.0.6/24\nroute=0.0.0.0/7"));
	CHECK(!ok("addr=10.8.0.6/24\nroute=127.0.0.0/8"));
	CHECK(ok("addr=10.8.0.6/24\nroute=126.0.0.0/7"));
	CHECK(!ok("addr=10.8.0.6/24\nroute=224.0.0.0/3"));
	CHECK(ok("addr=10.8.0.6/24\nroute=192.0.0.0/2"));
	CHECK(!ok("addr=10.8.0.6/24\nroute=169.254.0.0/16"));
	CHECK(ok("addr=10.8.0.6/24\nroute=169.254.0.0/15"));
	CHECK(!ok("addr=fd00::6/64\nroute=::/120"));
	CHECK(ok("addr=fd00::6/64\nroute=::/119"));
	CHECK(!ok("addr=fd00::6/64\nroute=ff00::/8"));
	CHECK(ok("addr=fd00::6/64\nroute=fe00::/7"));
	CHECK(!ok("addr=fd00::6/64\nroute=fe80::/10"));
	CHECK(ok("addr=fd00::6/64\nroute=fe80::/9"));
	CHECK(!ok("addr=fd00::6/64\nroute=::ffff:0.0.0.0/96"));
	CHECK(ok("addr=fd00::6/64\nroute=::/96"));
	CHECK(!ok("addr=10.8.0.6/24\nroute=10.30.1.0/16"));
	CHECK(!ok("addr=10.8.0.6/24\nroute=10.40.0.0/16 via 10.9.0.1"));
	CHECK(!ok("addr=10.8.0.6/24\nroute=10.40.0.0/16 src 10.8.0.7"));
	CHECK(!ok("addr=10.8.0.6/24\nroute=10.20.0.0/16\nroute=10.20.0.0/16 via 10.8.0.1"));
	/* a mesh /32: a peer is on-link by its host route, in any order */
	CHECK(ok("route=10.50.0.0/16 via 10.99.0.2\nroute=10.99.0.2/32\naddr=10.99.0.1/32"));
	CHECK(!ok("addr=10.99.0.1/32\nroute=10.50.0.0/16 via 10.99.0.2"));
	/* redirects */
	CHECK(ok("addr=10.8.0.6/24\nredirect=4 via 10.8.0.1"));
	CHECK(!ok("addr=10.8.0.6/24\nredirect=6"));
	CHECK(!ok("addr=10.8.0.6/24\nredirect=4 via 10.9.0.1"));
	CHECK(!ok("addr=10.8.0.6/24\nredirect=4\nredirect=4 via 10.8.0.1"));
	CHECK(!ok("addr=10.8.0.6/24\nredirect=4 via 10.8.0.6"));
	/* hostile prefixes, checked in any order */
	CHECK(!ok("addr=10.8.0.6/24\nroute=10.20.0.0/16 via 10.99.0.1\n"
		  "route=10.99.0.1/999"));
	CHECK(parse_all(&sb, "addr=10.8.0.6/4294967320") < 0);
	CHECK(parse_all(&sb, "addr=10.8.0.6/-1") < 0);
	/* bypass */
	CHECK(ok("bypass=198.51.100.7"));
	CHECK(!ok("bypass=198.51.100.7\nbypass=198.51.100.7"));
	CHECK(!ok("bypass=127.0.0.1"));
}

static void test_dns_rules(void)
{
	const char *base = "addr=10.8.0.6/24\nroute=10.20.0.0/16 via 10.8.0.1\n";
	char t[512];

#define WITH(x) (snprintf(t, sizeof(t), "%s%s", base, x), t)
	CHECK(ok(WITH("dns=10.20.0.53,10.8.0.1 corp.example lab.example")));
	CHECK(!ok(WITH("dns=192.0.2.53")));
	CHECK(strstr(err, "outside") != NULL);
	CHECK(ok(WITH("redirect=4\ndns=192.0.2.53")));
	CHECK(!ok(WITH("dns=10.20.0.53 corp.example\ndns=10.8.0.1 corp.example")));
	CHECK(!ok(WITH("dns=10.20.0.53 a.example a.example")));
	CHECK(!ok(WITH("dns=10.20.0.53\ndns=10.8.0.1")));
	CHECK(!ok(WITH("dns=10.20.0.53,10.20.0.53")));
	CHECK(ok(WITH("dns=10.20.0.53 Corp.example")));
	CHECK(!ok(WITH("dns=10.20.0.53 x.example\ndns-block=1")));
	CHECK(ok(WITH("dns=10.20.0.53 x.example\ndns=10.8.0.1\ndns-block=1")));
	/* a bypass goes outside, redirect or not */
	CHECK(!ok(WITH("redirect=4\nbypass=192.0.2.53\ndns=192.0.2.53")));
	CHECK(!ok(WITH("dns=10.20.0.53 a..b")));
	CHECK(!ok(WITH("dns=10.20.0.53 -a.example")));
#undef WITH
	/* the builder takes domains in any case */
	netset_init(&sa);
	netset_add_addr(&sa, "10.8.0.6", 24);
	CHECK(netset_add_dns(&sa, (const char *[]){ "10.8.0.1" }, 1,
			     (const char *[]){ "Corp.Example" }, 1) == 0);
	CHECK(!strcmp(sa.dns[0].domains[0], "corp.example"));
	CHECK(netset_check(&sa, err, sizeof(err)) == 0);
	/* nor any bytes that would break the wire form */
	CHECK(netset_add_dns(&sa, (const char *[]){ "10.8.0.1" }, 1,
			     (const char *[]){ "x\nredirect=4" }, 1) < 0);
}

static void test_parse_bad(void)
{
	CHECK(parse_all(&sb, "addr=10.8.0.6") < 0);
	CHECK(parse_all(&sb, "addr=10.8.0.6/") < 0);
	CHECK(parse_all(&sb, "addr=10.8.0.6/x") < 0);
	CHECK(parse_all(&sb, "addr=10.8.0.6/24 x") < 0);
	CHECK(parse_all(&sb, "route=10.20.0.0/16 src 10.8.0.6 via 10.8.0.1") < 0);
	CHECK(parse_all(&sb, "route=10.20.0.0/16 via") < 0);
	CHECK(parse_all(&sb, "redirect=5") < 0);
	CHECK(parse_all(&sb, "dns=10.8.0.1,,10.8.0.2") < 0);
	CHECK(parse_all(&sb, "dns=10.8.0.1  x.example") < 0);
	CHECK(parse_all(&sb, "dns-block=yes") < 0 && !sb.dns_block);
	CHECK(parse_all(&sb, "dev=tun0") < 0);
}

static void full_set(struct uvpn_netset *s)
{
	CHECK(parse_all(s, "addr=10.8.0.6/24\naddr=fd00::6/64\n"
			   "route=10.20.0.0/16 via 10.8.0.1 src 10.8.0.6\n"
			   "route=fd00:20::/48 via fd00::1\n"
			   "redirect=4 via 10.8.0.1\nredirect=6\n"
			   "bypass=198.51.100.7\n"
			   "dns=10.20.0.53,10.20.0.54 corp.example lab.example\n"
			   "dns=10.8.0.1\ndns-block=1\n") == 0);
	CHECK(netset_check(s, err, sizeof(err)) == 0);
}

/* @buf: a distinct IPv6 address, @n, with the longest text one has */
static const char *long6(char *buf, int n)
{
	snprintf(buf, NETSET_ADDRLEN, "fd01:2345:6789:abcd:ef01:2345:%04x:%04x",
		 0x1000 + n, 0x1000 + n);
	return buf;
}

/* The largest set there is, as long as its text gets, fits in
 * UVPN_NETSET_TEXT_MAX
 */
static void test_text_max(void)
{
	static char buf[UVPN_NETSET_TEXT_MAX];
	char x[NETSET_ADDRLEN], gw[NETSET_ADDRLEN], src[NETSET_ADDRLEN];
	char srv[NETSET_MAX_DNS_SERVERS][NETSET_ADDRLEN];
	const char *srvp[NETSET_MAX_DNS_SERVERS], *domp[NETSET_MAX_DNS_DOMAINS];
	char dom[NETSET_DOMLEN];
	int n = 0, len;

	/* a name of NETSET_DOMLEN - 1 characters, in labels of 63 */
	memset(dom, 'a', sizeof(dom) - 1);
	dom[sizeof(dom) - 1] = '\0';
	for (int i = 63; i < (int)sizeof(dom) - 1; i += 64)
		dom[i] = '.';
	for (int i = 0; i < NETSET_MAX_DNS_DOMAINS; i++)
		domp[i] = dom;

	netset_init(&sa);
	for (int i = 0; i < NETSET_MAX_ADDR; i++)
		CHECK(netset_add_addr(&sa, long6(x, n++), 128) == 0);
	CHECK(netset_add_addr(&sa, long6(x, n++), 128) < 0);
	for (int i = 0; i < NETSET_MAX_ROUTE; i++, n += 3)
		CHECK(netset_add_route(&sa, long6(x, n), 128, long6(gw, n + 1),
				       long6(src, n + 2)) == 0);
	CHECK(netset_add_route(&sa, long6(x, n++), 128, NULL, NULL) < 0);
	CHECK(netset_add_redirect(&sa, false, long6(gw, n++)) == 0);
	CHECK(netset_add_redirect(&sa, true, long6(gw, n++)) == 0);
	for (int i = 0; i < NETSET_MAX_BYPASS; i++)
		CHECK(netset_add_bypass(&sa, long6(x, n++)) == 0);
	CHECK(netset_add_bypass(&sa, long6(x, n++)) < 0);
	for (int i = 0; i < NETSET_MAX_DNS; i++) {
		for (int k = 0; k < NETSET_MAX_DNS_SERVERS; k++)
			srvp[k] = long6(srv[k], n++);
		CHECK(netset_add_dns(&sa, srvp, NETSET_MAX_DNS_SERVERS, domp,
				     NETSET_MAX_DNS_DOMAINS) == 0);
	}
	CHECK(netset_add_dns(&sa, srvp, 1, NULL, 0) < 0);
	sa.dns_block = true;

	len = netset_format(&sa, buf, sizeof(buf));
	/* about 58000: the bound is not loose */
	CHECK(len > 50000 && len < UVPN_NETSET_TEXT_MAX);
	CHECK(strlen(dom) == NETSET_DOMLEN - 1 && strstr(buf, dom));
}

static void test_wire_round_trip(void)
{
	char buf[4096];

	full_set(&sa);
	CHECK(netset_format(&sa, buf, sizeof(buf)) > 0);
	CHECK(!strcmp(buf, "addr=10.8.0.6/24\naddr=fd00::6/64\n"
			   "route=10.20.0.0/16 via 10.8.0.1 src 10.8.0.6\n"
			   "route=fd00:20::/48 via fd00::1\n"
			   "redirect=4 via 10.8.0.1\nredirect=6\n"
			   "bypass=198.51.100.7\n"
			   "dns=10.20.0.53,10.20.0.54 corp.example lab.example\n"
			   "dns=10.8.0.1\ndns-block=1\n"));
	CHECK(parse_all(&sb, buf) == 0 && netset_equal(&sa, &sb));
	CHECK(netset_format(&sa, buf, 16) < 0);
	/* equal whatever the order */
	CHECK(parse_all(&sb, "addr=fd00::6/64\naddr=10.8.0.6/24") == 0);
	CHECK(parse_all(&sa, "addr=10.8.0.6/24\naddr=fd00::6/64") == 0);
	CHECK(netset_equal(&sa, &sb));
	CHECK(parse_all(&sb, "addr=fd00::6/64\naddr=10.8.0.6/16") == 0);
	CHECK(!netset_equal(&sa, &sb));
}

/* A platform that logs its calls and fails the one named */
static char calls[4096];
static const char *fail_on, *system_has;

/* a line per call: "+" add, "~" replace, "-" remove */
static int rec(enum netset_op how, const char *what,
	       const struct netset_ip *ip)
{
	char line[160], s[46];

	snprintf(line, sizeof(line), "%c %s %s\n", "-+~"[how], what,
		 ip_str(ip, s));
	if (fail_on && !strcmp(line, fail_on))
		return -1;
	if (system_has && !strcmp(line, system_has))
		return 1;
	strncat(calls, line, sizeof(calls) - strlen(calls) - 1);
	return 0;
}

static int f_addr(void *c, enum netset_op how, const struct netset_addr *r)
{
	(void)c;
	return rec(how, "addr", &r->ip);
}

static int f_bypass(void *c, enum netset_op how, const struct netset_ip *r)
{
	(void)c;
	return rec(how, "bypass", r);
}

static int f_route(void *c, enum netset_op how, const struct netset_route *r)
{
	char w[64], s[46];

	(void)c;
	snprintf(w, sizeof(w), "route %s/%d via", ip_str(&r->dst, s), r->prefix);
	return rec(how, w, &r->gw);
}

static int f_redirect(void *c, enum netset_op how,
		      const struct netset_redirect *r)
{
	(void)c;
	return rec(how, r->fam == AF_INET6 ? "redirect6" : "redirect4", &r->gw);
}

static int f_dns(void *c, enum netset_op how, const struct netset_dns *d)
{
	(void)c;
	return rec(how, "dns", &d->servers[0]);
}

static int f_block(void *c, enum netset_op how)
{
	static const struct netset_ip none;

	(void)c;
	return rec(how, "dns-block", &none);
}

static const struct netset_ops fops = { f_addr, f_bypass, f_route,
					f_redirect, f_dns, f_block };

static void test_apply_order(void)
{
	static struct uvpn_netset cur, want;

	netset_init(&cur);
	full_set(&want);
	calls[0] = '\0';
	fail_on = NULL;
	CHECK(netset_apply(&cur, &want, &fops, NULL) == 10);
	CHECK(!strcmp(calls, "+ addr 10.8.0.6\n+ addr fd00::6\n"
			     "+ bypass 198.51.100.7\n"
			     "+ route 10.20.0.0/16 via 10.8.0.1\n"
			     "+ route fd00:20::/48 via fd00::1\n"
			     "+ redirect4 10.8.0.1\n+ redirect6 -\n"
			     "+ dns 10.20.0.53\n+ dns 10.8.0.1\n"
			     "+ dns-block -\n"));
	CHECK(netset_equal(&cur, &want));
	calls[0] = '\0';
	CHECK(netset_apply(&cur, &want, &fops, NULL) == 0);
	CHECK(!calls[0]);
	/* the empty set: everything, the other way round */
	netset_init(&want);
	CHECK(netset_apply(&cur, &want, &fops, NULL) == 10);
	CHECK(!strncmp(calls, "- dns-block -\n- dns 10.8.0.1\n", 29));
	CHECK(cur.naddr == 0 && !cur.dns_block);
}

/* Another IPv4 redirect gateway, a route replaced by another */
static void changed_set(struct uvpn_netset *s)
{
	full_set(s);
	ip_parse("10.8.0.2", &s->redirect[0].gw);
	ip_parse("10.30.0.0", &s->route[0].dst);
}

static void test_apply_replace(void)
{
	static struct uvpn_netset cur, want;

	full_set(&cur);
	changed_set(&want);
	calls[0] = '\0';
	fail_on = NULL;
	CHECK(netset_apply(&cur, &want, &fops, NULL) == 3);
	/* added before the old one goes; a key of uvpn's is replaced, not
	 * added, nor removed
	 */
	CHECK(!strcmp(calls, "+ route 10.30.0.0/16 via 10.8.0.1\n"
			     "~ redirect4 10.8.0.2\n"
			     "- route 10.20.0.0/16 via 10.8.0.1\n"));
	CHECK(netset_equal(&cur, &want));
}

/* A route of uvpn's to the same destination, by another gateway */
static void test_apply_route_replace(void)
{
	static struct uvpn_netset cur, want;

	full_set(&cur);
	full_set(&want);
	ip_parse("10.8.0.2", &want.route[0].gw);
	calls[0] = '\0';
	fail_on = NULL;
	CHECK(netset_apply(&cur, &want, &fops, NULL) == 1);
	CHECK(!strcmp(calls, "~ route 10.20.0.0/16 via 10.8.0.2\n"));
	CHECK(netset_equal(&cur, &want));
}

/* What the system has already: left out, the rest goes on, and it is
 * never removed
 */
static void test_apply_system_has(void)
{
	static struct uvpn_netset cur, want;

	full_set(&cur);
	changed_set(&want);
	calls[0] = '\0';
	fail_on = NULL;
	system_has = "+ route 10.30.0.0/16 via 10.8.0.1\n";
	CHECK(netset_apply(&cur, &want, &fops, NULL) == 2);
	CHECK(!strcmp(calls, "~ redirect4 10.8.0.2\n"
			     "- route 10.20.0.0/16 via 10.8.0.1\n"));
	CHECK(cur.nroute == 1 && !netset_equal(&cur, &want));
	/* tried again on the next call; the empty set leaves it alone */
	calls[0] = '\0';
	CHECK(netset_apply(&cur, &want, &fops, NULL) == 0 && !calls[0]);
	system_has = NULL;
	netset_init(&want);
	CHECK(netset_apply(&cur, &want, &fops, NULL) > 0);
	CHECK(!strstr(calls, "route 10.30.0.0"));
}

/* A failed add stops: what went in stays recorded, nothing is removed */
static void test_apply_partial(void)
{
	static struct uvpn_netset cur, want;

	full_set(&cur);
	changed_set(&want);
	ip_parse("10.20.0.55", &want.dns[0].servers[1]);
	calls[0] = '\0';
	fail_on = "~ dns 10.20.0.53\n";
	CHECK(netset_apply(&cur, &want, &fops, NULL) < 0);
	CHECK(!strcmp(calls, "+ route 10.30.0.0/16 via 10.8.0.1\n"
			     "~ redirect4 10.8.0.2\n"));
	/* both routes in force, the new redirect, the old DNS */
	CHECK(cur.nroute == 3 && cur.ndns == 2);
	CHECK(ip_eq(&cur.redirect[0].gw, &want.redirect[0].gw));
	CHECK(!ip_eq(&cur.dns[0].servers[1], &want.dns[0].servers[1]));
	/* the next call goes on from there */
	fail_on = NULL;
	calls[0] = '\0';
	CHECK(netset_apply(&cur, &want, &fops, NULL) == 2);
	CHECK(!strcmp(calls, "~ dns 10.20.0.53\n"
			     "- route 10.20.0.0/16 via 10.8.0.1\n"));
	CHECK(netset_equal(&cur, &want));
}

/* Records that fail to go and a full new set: no room to record more */
static void test_apply_full(void)
{
	static struct uvpn_netset cur, want;
	char d[32];

	netset_init(&cur);
	netset_init(&want);
	for (int i = 0; i < NETSET_MAX_DNS; i++) {
		const char *dm = d;

		snprintf(d, sizeof(d), "a%d.example", i);
		netset_add_dns(&cur, (const char *[]){ "10.8.0.1" }, 1, &dm, 1);
		snprintf(d, sizeof(d), "b%d.example", i);
		netset_add_dns(&want, (const char *[]){ "10.8.0.1" }, 1, &dm, 1);
	}
	fail_on = "- dns 10.8.0.1\n";
	calls[0] = '\0';
	/* the first add finds no room */
	CHECK(netset_apply(&cur, &want, &fops, NULL) < 0);
	CHECK(!calls[0] && cur.ndns == NETSET_MAX_DNS);
	fail_on = NULL;
}

static void test_apply_failed_remove(void)
{
	static struct uvpn_netset cur, want;

	full_set(&cur);
	full_set(&want);
	want.nbypass = 0;
	fail_on = "- bypass 198.51.100.7\n";
	CHECK(netset_apply(&cur, &want, &fops, NULL) == 0);
	CHECK(cur.nbypass == 1); /* still in force: tried again */
	fail_on = NULL;
	CHECK(netset_apply(&cur, &want, &fops, NULL) == 1);
	CHECK(cur.nbypass == 0);
}

static void test_apply_unsupported(void)
{
	static const struct netset_ops few = { .addr = f_addr };
	static struct uvpn_netset cur, want;

	netset_init(&cur);
	full_set(&want);
	calls[0] = '\0';
	fail_on = NULL;
	CHECK(netset_apply(&cur, &want, &few, NULL) == 10);
	CHECK(!strcmp(calls, "+ addr 10.8.0.6\n+ addr fd00::6\n"));
	CHECK(netset_equal(&cur, &want));
}

/* netset_keep: a record that breaks a rule goes, the rest stays */
static void test_keep(void)
{
	const char *dns[] = { "192.0.2.53" };

	netset_init(&sa);
	CHECK(netset_keep(&sa, netset_add_addr(&sa, "10.8.0.2", 24), err,
			  sizeof(err)) == 0);
	CHECK(netset_keep(&sa, netset_add_route(&sa, "10.9.0.0", 16, "10.8.0.1",
					       NULL),
			  err, sizeof(err)) == 0);
	/* outside the tunnel */
	CHECK(netset_keep(&sa, netset_add_dns(&sa, dns, 1, NULL, 0), err,
			  sizeof(err)) < 0 && sa.ndns == 0);
	/* gateway not on-link */
	CHECK(netset_keep(&sa, netset_add_route(&sa, "10.10.0.0", 16,
					       "172.16.0.1", NULL),
			  err, sizeof(err)) < 0 && sa.nroute == 1);
	CHECK(netset_keep(&sa, netset_add_addr(&sa, "bad", 24), err,
			  sizeof(err)) < 0 && sa.naddr == 1);
	CHECK(netset_keep(&sa, netset_add_bypass(&sa, "224.0.0.1"), err,
			  sizeof(err)) < 0 && sa.nbypass == 0);
	/* no IPv6 address */
	CHECK(netset_keep(&sa, netset_add_redirect(&sa, true, NULL), err,
			  sizeof(err)) < 0 && sa.nredirect == 0);
	CHECK(netset_keep(&sa, netset_add_redirect(&sa, false, "10.8.0.1"), err,
			  sizeof(err)) == 0 && sa.nredirect == 1);
	CHECK(netset_check(&sa, err, sizeof(err)) == 0);
}

int main(void)
{
	unit_init();
	RUN(test_rules);
	RUN(test_dns_rules);
	RUN(test_parse_bad);
	RUN(test_wire_round_trip);
	RUN(test_text_max);
	RUN(test_apply_order);
	RUN(test_apply_replace);
	RUN(test_apply_route_replace);
	RUN(test_apply_system_has);
	RUN(test_apply_partial);
	RUN(test_apply_full);
	RUN(test_apply_failed_remove);
	RUN(test_apply_unsupported);
	RUN(test_keep);
	return unit_done();
}
