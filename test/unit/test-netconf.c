// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn: unit tests of netconf: the transport addresses kept outside the
 * tunnel, pushed DNS servers and routes
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#include "src/netconf.c"

#include "unit.h"

static struct uvpn_netset s;
static struct session ss;
static char errbuf[256];

/* Add @ss's bypass for @addr of @fam (0: none) to @s; its count */
static int bypass(int fam, const char *addr)
{
	/* not looked at: a redirect keeps every transport address out */
	static const struct uvpn_netset none;

	memset(&ss.cfg.peer_addr, 0, sizeof(ss.cfg.peer_addr));
	ss.cfg.peer_addr.ss_family = fam;
	if (fam == AF_INET)
		inet_pton(fam, addr,
			  &((struct sockaddr_in *)&ss.cfg.peer_addr)->sin_addr);
	else if (fam == AF_INET6)
		inet_pton(fam, addr,
			  &((struct sockaddr_in6 *)&ss.cfg.peer_addr)->sin6_addr);
	add_bypass(&s, &ss, true, &none);
	return s.nbypass;
}

static bool last_is(const char *want)
{
	char buf[NETSET_ADDRLEN];

	return s.nbypass &&
	       !strcmp(netset_ip_str(&s.bypass[s.nbypass - 1], buf), want);
}

static void test_bypass(void)
{
	netset_init(&s);
	CHECK(bypass(AF_INET, "198.51.100.1") == 1 && last_is("198.51.100.1"));
	CHECK(bypass(AF_INET6, "2001:db8::1") == 2 && last_is("2001:db8::1"));
	/* a v4-mapped peer, reached over IPv4 */
	CHECK(bypass(AF_INET6, "::ffff:203.0.113.7") == 3 &&
	      last_is("203.0.113.7"));

	/* none for no address, nor for one a default route cannot capture */
	CHECK(bypass(0, NULL) == 3);
	CHECK(bypass(AF_INET, "127.0.0.1") == 3);
	CHECK(bypass(AF_INET, "169.254.1.1") == 3);
	CHECK(bypass(AF_INET6, "::1") == 3);
	CHECK(bypass(AF_INET6, "fe80::1") == 3);
	CHECK(bypass(AF_INET6, "::ffff:127.0.0.1") == 3);
	CHECK(netset_check(&s, errbuf, sizeof(errbuf)) == 0);
}

/* Whether @s has the record @want, in its wire form */
static bool has_rec(const char *want)
{
	static char buf[8192];

	netset_format(&s, buf, sizeof(buf));
	return strstr(buf, want) != NULL;
}

/* A server that pushed 10.8.0.2/24, its VPN address 10.8.0.1, and the DNS
 * servers @addr for @domains
 */
static void pushed(const char *domains, int n, const char *const *addr)
{
	memset(&ss, 0, sizeof(ss));
	snprintf(ss.peer_name, sizeof(ss.peer_name), "srv");
	ss.addr4_pushed = true;
	snprintf(ss.pushed_addr4, sizeof(ss.pushed_addr4), "10.8.0.2");
	ss.pushed_prefix4 = 24;
	ss.peer_vpn4_set = true;
	snprintf(ss.peer_vpn4_str, sizeof(ss.peer_vpn4_str), "10.8.0.1");
	ss.pushed_dns_count = 1;
	snprintf(ss.pushed_dns[0].domains, sizeof(ss.pushed_dns[0].domains),
		 "%s", domains);
	for (int i = 0; i < n; i++)
		snprintf(ss.pushed_dns[0].addr[i],
			 sizeof(ss.pushed_dns[0].addr[i]), "%s", addr[i]);
	ss.pushed_dns[0].count = n;
	netset_init(&s);
}

static struct session *const all[] = { &ss };

static void test_dns_route(void)
{
	static const char *const in[] = { "10.8.0.53" },
			       *const out[] = { "192.0.2.53", "10.8.0.53" },
			       *const v6[] = { "2001:db8::53" },
			       *const bad[] = { "127.0.0.53" };

	/* on the tunnel's subnet: no route needed */
	pushed("corp.example", 1, in);
	CHECK(add_session(&s, &ss, all, 1, true) == 0);
	CHECK(s.nroute == 1 && s.ndns == 1);

	/* none covers it: a host route via the server, then the record */
	pushed("corp.example", 2, out);
	CHECK(add_session(&s, &ss, all, 1, true) == 0);
	CHECK(has_rec("route=192.0.2.53/32 via 10.8.0.1"));
	CHECK(has_rec("dns=192.0.2.53,10.8.0.53 corp.example"));
	CHECK(netset_check(&s, errbuf, sizeof(errbuf)) == 0);

	/* no IPv6 in the tunnel, or not unicast: left out, no route */
	unit_log_reset();
	pushed("", 1, v6);
	CHECK(add_session(&s, &ss, all, 1, true) == 0);
	CHECK(s.nroute == 1 && s.ndns == 0);
	CHECK_LOG("leaving out DNS 2001:db8::53");
	pushed("", 1, bad);
	CHECK(add_session(&s, &ss, all, 1, true) == 0);
	CHECK(s.nroute == 1 && s.ndns == 0);

	/* a server's transport address stays outside the tunnel */
	pushed("", 1, out);
	netset_add_bypass(&s, "192.0.2.53");
	CHECK(add_session(&s, &ss, all, 1, true) == 0);
	CHECK(s.nroute == 1 && s.ndns == 0);

	/* nor a route into the tunnel to where the session's packets go */
	pushed("", 1, out);
	inet_pton(AF_INET, "192.0.2.53",
		  &((struct sockaddr_in *)&ss.cfg.peer_addr)->sin_addr);
	ss.cfg.peer_addr.ss_family = AF_INET;
	CHECK(add_session(&s, &ss, all, 1, true) == 0);
	CHECK(s.nroute == 1 && s.ndns == 0);
}

/* A pushed route to the subnet of the address: on-link already */
static void test_own_subnet(void)
{
	pushed("", 0, NULL);
	snprintf(ss.pushed_routes[0].dst, sizeof(ss.pushed_routes[0].dst),
		 "10.8.0.0");
	ss.pushed_routes[0].prefix = 24;
	snprintf(ss.pushed_routes[1].dst, sizeof(ss.pushed_routes[1].dst),
		 "10.9.0.0");
	ss.pushed_routes[1].prefix = 24;
	ss.pushed_route_count = 2;
	CHECK(add_session(&s, &ss, all, 1, true) == 0);
	CHECK(s.nroute == 2 && !has_rec("route=10.8.0.0/24"));
	CHECK(has_rec("route=10.9.0.0/24 via 10.8.0.1"));
}

/* Add the pushed route @dst/@prefix to ss */
static void route(const char *dst, int prefix)
{
	struct pushed_route *r = &ss.pushed_routes[ss.pushed_route_count++];

	snprintf(r->dst, sizeof(r->dst), "%s", dst);
	r->prefix = prefix;
}

/* Also an IPv6 address, fd00::2/64, the server's fd00::1 */
static void pushed6(void)
{
	pushed("", 0, NULL);
	ss.addr6_pushed = true;
	snprintf(ss.pushed_addr6, sizeof(ss.pushed_addr6), "fd00::2");
	ss.pushed_prefix6 = 64;
	ss.peer_vpn6_set = true;
	snprintf(ss.peer_vpn6_str, sizeof(ss.peer_vpn6_str), "fd00::1");
}

/* Routes of any width go in as routes, as pushed */
static void test_wide_routes(void)
{
	const struct session *up[] = { &ss };

	pushed6();
	route("0.0.0.0", 1);
	route("128.0.0.0", 1);
	route("2000::", 3);
	route("fc00::", 7);
	CHECK(netconf_add(&s, up, 1, all, 1, true) == 0);
	CHECK(has_rec("route=0.0.0.0/1 via 10.8.0.1"));
	CHECK(has_rec("route=128.0.0.0/1 via 10.8.0.1"));
	CHECK(has_rec("route=2000::/3 via fd00::1"));
	CHECK(has_rec("route=fc00::/7 via fd00::1"));
	CHECK(!has_rec("redirect="));
}

/* A route of a family the server pushed no address of stays out */
static void test_route_family(void)
{
	const struct session *up[] = { &ss };

	pushed("", 0, NULL);
	route("192.0.2.0", 24);
	route("2001:db8::", 32);
	CHECK(netconf_add(&s, up, 1, all, 1, true) == 0);
	CHECK(has_rec("route=192.0.2.0/24 via 10.8.0.1"));
	CHECK(!has_rec("route=2001:db8::/32"));
	CHECK(unit_log_has("leaving out route 2001:db8::/32: no IPv6 address pushed"));

	pushed6();
	route("2001:db8::", 32);
	CHECK(netconf_add(&s, up, 1, all, 1, true) == 0);
	CHECK(has_rec("route=2001:db8::/32 via fd00::1"));
}

/* @ss as mesh peer "b" at 10.8.0.1, fd00::1 if @v6, over 203.0.113.9 */
static void mesh(bool v6)
{
	memset(&ss, 0, sizeof(ss));
	snprintf(ss.peer_name, sizeof(ss.peer_name), "b");
	ss.peer_vpn4_set = true;
	snprintf(ss.peer_vpn4_str, sizeof(ss.peer_vpn4_str), "10.8.0.1");
	inet_pton(AF_INET, "10.8.0.1", &ss.peer_vpn4);
	if (v6) {
		ss.peer_vpn6_set = true;
		snprintf(ss.peer_vpn6_str, sizeof(ss.peer_vpn6_str), "fd00::1");
		inet_pton(AF_INET6, "fd00::1", &ss.peer_vpn6);
	}
	ss.cfg.peer_addr.ss_family = AF_INET;
	inet_pton(AF_INET, "203.0.113.9",
		  &((struct sockaddr_in *)&ss.cfg.peer_addr)->sin_addr);
	netset_init(&s);
}

/* An iroute @dst/@prefix behind ss */
static void iroute(const char *dst, int prefix)
{
	struct peer_iroute *r = &ss.iroutes[ss.iroute_count++];

	r->fam = strchr(dst, ':') ? AF_INET6 : AF_INET;
	inet_pton(r->fam, dst, r->net);
	snprintf(r->dst, sizeof(r->dst), "%s", dst);
	r->prefix = prefix;
}

/* The networks behind a mesh peer are routed via its VPN address */
static void test_iroutes(void)
{
	const struct session *up[] = { &ss };

	mesh(true);
	iroute("192.0.2.0", 24);
	iroute("2001:db8:b::", 48);
	CHECK(netconf_add(&s, up, 1, all, 1, true) == 0);
	CHECK(has_rec("route=10.8.0.1/32"));
	CHECK(has_rec("route=192.0.2.0/24 via 10.8.0.1"));
	CHECK(has_rec("route=2001:db8:b::/48 via fd00::1"));

	/* gone with the session */
	netset_init(&s);
	CHECK(netconf_add(&s, up, 0, all, 1, true) == 0);
	CHECK(!has_rec("route=192.0.2.0/24"));
}

/* Left out, logged: one of a family the peer has no VPN address of, one
 * holding a peer's transport address, one holding a tunnel address */
static void test_iroute_skipped(void)
{
	const struct session *up[] = { &ss };

	mesh(false);
	iroute("2001:db8:b::", 48);
	iroute("203.0.113.0", 24);
	iroute("192.0.2.0", 24);
	netset_add_addr(&s, "192.0.2.1", 32);
	iroute("198.51.100.0", 24);
	CHECK(netconf_add(&s, up, 1, all, 1, true) == 0);
	CHECK(!has_rec("route=2001:db8:b::/48"));
	CHECK(unit_log_has("leaving out iroute 2001:db8:b::/48: the peer has no VPN address of its family"));
	CHECK(!has_rec("route=203.0.113.0/24"));
	CHECK(unit_log_has("leaving out iroute 203.0.113.0/24: it holds a peer's transport address"));
	CHECK(!has_rec("route=192.0.2.0/24"));
	CHECK(unit_log_has("leaving out iroute 192.0.2.0/24: it holds an address of the tunnel"));
	CHECK(has_rec("route=198.51.100.0/24 via 10.8.0.1"));
}

/* A server's session routes no iroutes, whatever it holds */
static void test_iroute_not_for_servers(void)
{
	const struct session *up[] = { &ss };

	pushed("", 0, NULL);
	ss.cfg.pull = true;
	iroute("198.51.100.0", 24);
	CHECK(netconf_add(&s, up, 1, all, 1, true) == 0);
	CHECK(!has_rec("route=198.51.100.0/24"));
}

/* Set @ss's transport address to the IPv4 @addr */
static void transport4(const char *addr)
{
	memset(&ss.cfg.peer_addr, 0, sizeof(ss.cfg.peer_addr));
	ss.cfg.peer_addr.ss_family = AF_INET;
	inet_pton(AF_INET, addr,
		  &((struct sockaddr_in *)&ss.cfg.peer_addr)->sin_addr);
}

/* A route that covers the server's own address keeps it outside, as a
 * redirect does; one that does not covers nothing
 */
static void test_route_bypass(void)
{
	const struct session *up[] = { &ss };
	static const char *const dns[] = { "198.51.100.1" };

	pushed("", 0, NULL);
	transport4("198.51.100.1");
	route("10.9.0.0", 16);
	CHECK(netconf_add(&s, up, 1, all, 1, true) == 0);
	CHECK(s.nbypass == 0);

	pushed("", 0, NULL);
	transport4("198.51.100.1");
	route("0.0.0.0", 1);
	route("128.0.0.0", 1);
	CHECK(netconf_add(&s, up, 1, all, 1, true) == 0);
	CHECK(has_rec("bypass=198.51.100.1"));
	CHECK(has_rec("route=128.0.0.0/1 via 10.8.0.1"));
	CHECK(netset_check(&s, errbuf, sizeof(errbuf)) == 0);

	/* a DNS server there is outside then: left out, not a failure */
	pushed("", 1, dns);
	transport4("198.51.100.1");
	route("198.51.100.0", 24);
	CHECK(netconf_add(&s, up, 1, all, 1, true) == 0);
	CHECK(has_rec("bypass=198.51.100.1") && s.ndns == 0);
	CHECK(netset_check(&s, errbuf, sizeof(errbuf)) == 0);
}

/* DNS for all names brings the block; DNS for some domains does not */
static void test_dns_block(void)
{
	const struct session *up[] = { &ss };
	static const char *const one[] = { "10.8.0.53" };

	pushed("corp.example", 1, one);
	CHECK(netconf_add(&s, up, 1, all, 1, true) == 0);
	CHECK(has_rec("dns=10.8.0.53 corp.example"));
	CHECK(!s.dns_block);

	pushed("", 1, one);
	CHECK(netconf_add(&s, up, 1, all, 1, true) == 0);
	CHECK(has_rec("dns=10.8.0.53"));
	CHECK(s.dns_block && has_rec("dns-block=1"));
}

int main(void)
{
	unit_init();
	RUN(test_bypass);
	RUN(test_route_bypass);
	RUN(test_dns_route);
	RUN(test_own_subnet);
	RUN(test_wide_routes);
	RUN(test_route_family);
	RUN(test_iroutes);
	RUN(test_iroute_skipped);
	RUN(test_iroute_not_for_servers);
	RUN(test_dns_block);
	return unit_done();
}
