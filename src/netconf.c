// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn: the network settings of the sessions (netset.h)
 *
 * The daemon's device carries each server's address and sources the
 * server's routes from it.  An embedder's carries one address per family
 * (the static one or a placeholder, added by main.c), so a server's
 * address comes as a route to its subnet and the data plane source-NATs.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#define _POSIX_C_SOURCE 200809L /* strtok_r */

#include "compat.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "log.h"
#include "netconf.h"
#include "netset.h"
#include "platform.h"
#include "session.h"

/* Keep the record just added (@ret: its builder's result) if the rules
 * allow it, else leave it out, logged for @who
 */
static bool keep(struct uvpn_netset *s, int ret, const char *who, const char *fmt,
		 ...)
{
	char err[160];

	if (netset_keep(s, ret, err, sizeof(err)) == 0)
		return true;
	if (who) {
		char what[96];
		va_list ap;

		va_start(ap, fmt);
		vsnprintf(what, sizeof(what), fmt, ap);
		va_end(ap);
		plogmsg(who, "leaving out %s: %s\n", what, err);
	}
	return false;
}

/* @addr/@prefix with the host bits cleared, into @out */
static bool net_of(const char *addr, int prefix, char *out, size_t len)
{
	int fam = strchr(addr, ':') ? AF_INET6 : AF_INET;
	int bits = fam == AF_INET6 ? 128 : 32;
	unsigned char b[16];

	if (prefix < 0 || prefix > bits || inet_pton(fam, addr, b) != 1)
		return false;
	for (int i = prefix; i < bits; i++)
		b[i / 8] &= (unsigned char)~(0x80 >> (i % 8));
	return inet_ntop(fam, b, out, len) != NULL;
}

/* Whether @a and @b are on the same /@prefix */
static bool same_net(const char *a, const char *b, int prefix)
{
	char na[INET6_ADDRSTRLEN], nb[INET6_ADDRSTRLEN];

	return net_of(a, prefix, na, sizeof(na)) &&
	       net_of(b, prefix, nb, sizeof(nb)) && !strcmp(na, nb);
}

/* Whether @s routes @dst/@prefix on-link already */
static bool has_route(const struct uvpn_netset *s, const char *dst, int prefix)
{
	static struct uvpn_netset t;

	netset_init(&t);
	if (netset_add_route(&t, dst, prefix, NULL, NULL) < 0)
		return false;
	for (int i = 0; i < s->nroute; i++)
		if (!memcmp(&s->route[i], &t.route[0], sizeof(t.route[0])))
			return true;
	return false;
}

/* Whether DNS server @one for @doms goes into @s as a record of its own,
 * else why not into @err
 */
static bool dns_fits(struct uvpn_netset *s, const char *one, const char **doms,
		     int nd, char *err, size_t len)
{
	if (netset_keep(s, netset_add_dns(s, &one, 1, doms, nd), err, len) < 0)
		return false;
	s->ndns--; /* only a try */
	return true;
}

/* @ss's transport address into *@a, a v4-mapped one as IPv4: its family,
 * 0 if none yet
 */
static int transport(const struct session *ss, const void **a)
{
	const struct sockaddr_storage *sa = &ss->cfg.peer_addr;
	const struct in6_addr *a6 =
		&((const struct sockaddr_in6 *)sa)->sin6_addr;

	*a = &((const struct sockaddr_in *)sa)->sin_addr;
	if (sa->ss_family != AF_INET6)
		return sa->ss_family == AF_INET ? AF_INET : 0;
	if (!IN6_IS_ADDR_V4MAPPED(a6)) {
		*a = a6;
		return AF_INET6;
	}
	*a = &a6->s6_addr[12];
	return AF_INET;
}

/* Whether @addr is the transport address of one of @all */
static bool is_transport(struct session *const *all, int nall,
			 const char *addr)
{
	unsigned char b[16];
	const void *a;

	for (int i = 0; i < nall; i++) {
		int fam = all[i] ? transport(all[i], &a) : 0;

		if (fam && inet_pton(fam, addr, b) == 1 &&
		    !memcmp(a, b, fam == AF_INET ? 4 : 16))
			return true;
	}
	return false;
}

/* Whether network @r holds the address @a of family @fam */
bool netconf_in_iroute(const struct peer_iroute *r, int fam, const void *a)
{
	const unsigned char *b = a;

	if (fam != r->fam)
		return false;
	for (int i = 0; i < r->prefix; i++) {
		unsigned char m = 0x80 >> (i % 8);

		if ((b[i / 8] & m) != (r->net[i / 8] & m))
			return false;
	}
	return true;
}

/* Why network @r cannot go into the tunnel, NULL if it can: it holds a
 * peer's transport address, which the tunnel would then carry itself, or
 * one of the tunnel's own addresses in @s
 */
static const char *iroute_conflict(const struct uvpn_netset *s,
				   const struct peer_iroute *r,
				   struct session *const *all, int nall)
{
	const void *a;

	for (int i = 0; i < nall; i++) {
		int fam = all[i] ? transport(all[i], &a) : 0;

		if (fam && netconf_in_iroute(r, fam, a))
			return "it holds a peer's transport address";
	}
	for (int i = 0; i < s->naddr; i++)
		if (netconf_in_iroute(r, s->addr[i].ip.fam, s->addr[i].ip.b))
			return "it holds an address of the tunnel";
	return NULL;
}

static bool has_redirect(const struct uvpn_netset *s, int v6)
{
	for (int i = 0; i < s->nredirect; i++)
		if ((s->redirect[i].fam == AF_INET6) == v6)
			return true;
	return false;
}

/* The settings of @ss into @s: -1, adding none, if its addresses or its
 * redirect cannot go in.  @all: every session, whose transport addresses
 * no route of @ss's may capture.
 */
static int add_session(struct uvpn_netset *s, const struct session *ss,
		       struct session *const *all, int nall, bool loud)
{
	static struct uvpn_netset before;
	const char *who = loud ? ss->log_name : NULL;
	const char *peer[2] = { ss->peer_vpn4_set ? ss->peer_vpn4_str : NULL,
				ss->peer_vpn6_set ? ss->peer_vpn6_str : NULL };
	const bool has[2] = { ss->addr4_pushed, ss->addr6_pushed };
	const char *addr[2] = { ss->pushed_addr4, ss->pushed_addr6 };
	int prefix[2] = { ss->pushed_prefix4, ss->pushed_prefix6 };
	const char *src[2] = { NULL, NULL };
	bool mt = platform_is_managed_tun();
	char net[INET6_ADDRSTRLEN];

	before = *s;
	for (int v6 = 0; v6 < 2; v6++) {
		int ret;

		if (!has[v6])
			continue;
		if (!mt)
			ret = netset_add_addr(s, addr[v6], prefix[v6]);
		else if (!net_of(addr[v6], prefix[v6], net, sizeof(net)))
			ret = -1;
		else if (has_route(s, net, prefix[v6]))
			continue; /* another server's subnet too */
		else
			ret = netset_add_route(s, net, prefix[v6], NULL, NULL);
		if (!keep(s, ret, who, "address %s/%d", addr[v6], prefix[v6]))
			goto fail;
		if (!mt)
			src[v6] = addr[v6];
	}
	if (!mt && !src[0])
		src[0] = ss->cfg.local_vpn_ip4;
	if (!mt && !src[1])
		src[1] = ss->cfg.local_vpn_ip6;

	/* the peer's own VPN address, on-link */
	for (int v6 = 0; v6 < 2; v6++)
		if (peer[v6])
			keep(s,
			     netset_add_route(s, peer[v6], v6 ? 128 : 32, NULL,
					      src[v6]),
			     who, "route %s/%d", peer[v6], v6 ? 128 : 32);

	/* the networks behind a mesh peer go via its VPN address too, those
	 * of a family it has one of
	 */
	for (int i = 0; !ss->cfg.pull && i < ss->iroute_count; i++) {
		const struct peer_iroute *r = &ss->iroutes[i];
		int v6 = r->fam == AF_INET6;
		const char *why = session_iroute_routable(ss, r) ?
					  iroute_conflict(s, r, all, nall) :
					  "the peer has no VPN address of its family";

		if (why) {
			if (who)
				plogmsg(who, "leaving out iroute %s/%d: %s\n",
					r->dst, r->prefix, why);
			continue;
		}
		keep(s, netset_add_route(s, r->dst, r->prefix, peer[v6], src[v6]),
		     who, "iroute %s/%d", r->dst, r->prefix);
	}

	/* pushed routes go via the peer's VPN address, so that the kernel
	 * ovpn MP path resolves the subnet's next hop to the peer; one to its
	 * address's own subnet is on-link already
	 */
	for (int i = 0; i < ss->pushed_route_count; i++) {
		const struct pushed_route *r = &ss->pushed_routes[i];
		int v6 = strchr(r->dst, ':') != NULL;

		if (!has[v6]) {
			/* no source for it: nothing it carries could return */
			if (who)
				plogmsg(who, "leaving out route %s/%d: no IPv%d address pushed\n",
					r->dst, r->prefix, v6 ? 6 : 4);
			continue;
		}
		if (r->prefix == prefix[v6] &&
		    same_net(r->dst, addr[v6], r->prefix))
			continue;
		keep(s, netset_add_route(s, r->dst, r->prefix, peer[v6], src[v6]),
		     who, "route %s/%d", r->dst, r->prefix);
	}

	/* redirect-gateway, on an address of the family: the oldest
	 * session's; a later one's takes over when that one goes
	 */
	for (int v6 = 0; v6 < 2; v6++) {
		if (!has[v6] || !(v6 ? ss->redirect_gw6 : ss->redirect_gw4))
			continue;
		if (has_redirect(s, v6)) {
			if (who)
				plogmsg(who, "the IPv%d default route stays with an earlier server\n",
					v6 ? 6 : 4);
			continue;
		}
		if (!keep(s, netset_add_redirect(s, v6, peer[v6]), who,
			  "the IPv%d redirect", v6 ? 6 : 4))
			goto fail;
	}

	/* DNS: a record per set of domains, with those of its servers the
	 * rules allow (each would break the same one in any record).  One
	 * that no route covers goes into the tunnel by a host route, as a
	 * pushed route does, if the tunnel carries its family.
	 */
	for (int i = 0; i < ss->pushed_dns_count; i++) {
		const struct pushed_dns *g = &ss->pushed_dns[i];
		const char *srv[MAX_PUSHED_DNS], *doms[NETSET_MAX_DNS_DOMAINS + 1];
		char d[sizeof(g->domains)], *sp;
		int ns = 0, nd = 0;

		snprintf(d, sizeof(d), "%s", g->domains);
		for (const char *t = strtok_r(d, " ", &sp);
		     t && nd <= NETSET_MAX_DNS_DOMAINS; t = strtok_r(NULL, " ", &sp))
			doms[nd++] = t;
		for (int j = 0; j < g->count; j++) {
			const char *one = g->addr[j];
			int v6 = strchr(one, ':') != NULL;
			int nroute = s->nroute;
			char err[160], e[160];

			if (dns_fits(s, one, doms, nd, err, sizeof(err))) {
				srv[ns++] = one;
				continue;
			}
			/* none covers it: a host route into the tunnel, but
			 * not to where a session's own packets go
			 */
			if ((has[v6] || src[v6]) &&
			    !is_transport(all, nall, one) &&
			    keep(s,
				 netset_add_route(s, one, v6 ? 128 : 32,
						  peer[v6], src[v6]),
				 NULL, "") &&
			    dns_fits(s, one, doms, nd, e, sizeof(e))) {
				srv[ns++] = one;
				continue;
			}
			s->nroute = nroute;
			if (who)
				plogmsg(who, "leaving out DNS %s%s%.40s: %s\n",
					one, nd ? " for " : "",
					nd ? doms[0] : "", err);
		}
		if (ns)
			netset_add_dns(s, srv, ns, doms, nd);
	}
	return 0;

fail:
	*s = before;
	return -1;
}

/* @ss's transport address, kept outside the tunnel: always with @all
 * (a redirect), else when @in would send it in.  None for one that no
 * route into the tunnel can capture.
 */
static void add_bypass(struct uvpn_netset *s, const struct session *ss, bool all,
		       const struct uvpn_netset *in)
{
	char host[INET6_ADDRSTRLEN];
	const void *a;
	int fam = transport(ss, &a);

	/* one not unicast (loopback, link-local): netset_check refuses it */
	if (fam && inet_ntop(fam, a, host, sizeof(host)) &&
	    (all || netset_covers(in, host)))
		keep(s, netset_add_bypass(s, host), NULL, "");
}

int netconf_add(struct uvpn_netset *s, const struct session *const *up, int nup,
		struct session *const *all, int nall, bool loud)
{
	static struct uvpn_netset trial; /* too big for the stack */
	int ret = 0;
	bool redirect = false;

	/* Keep a server's transport address outside the tunnel when a
	 * redirect or a route of the set would send it in.  The bypasses go
	 * in before the sessions, so that a DNS server at such an address is
	 * left out rather than failing the set.  Which addresses the routes
	 * cover comes from a trial run of the sessions, not logged.
	 */
	for (int i = 0; i < nup && !redirect; i++)
		redirect = (up[i]->redirect_gw4 && up[i]->addr4_pushed) ||
			   (up[i]->redirect_gw6 && up[i]->addr6_pushed);
	trial = *s;
	for (int i = 0; !redirect && i < nup; i++)
		add_session(&trial, up[i], all, nall, false);
	for (int i = 0; i < nall; i++)
		if (all[i])
			add_bypass(s, all[i], redirect, &trial);

	for (int i = 0; i < nup; i++)
		ret = add_session(s, up[i], all, nall, loud && i == nup - 1);

	/* DNS for all names: none outside the tunnel either, in a split
	 * tunnel too, so that what does its own DNS does not leak
	 */
	for (int i = 0; i < s->ndns; i++)
		if (!s->dns[i].ndomains)
			s->dns_block = true;
	return ret;
}

/* Append @str to the comma-separated heap list *@l, unless there */
static void list_add(char **l, const char *str)
{
	size_t n = *l ? strlen(*l) : 0, m = strlen(str) + 2;
	char *t;

	for (const char *c = *l; c; c = strchr(c, ','), c = c ? c + 1 : NULL)
		if (!strncmp(c, str, m - 2) && (c[m - 2] == ',' || !c[m - 2]))
			return;
	t = realloc(*l, n + m);
	if (!t)
		return;
	snprintf(t + n, m, "%s%s", n ? "," : "", str);
	*l = t;
}

void netconf_peer_pushed(struct uvpn_peer *p, const struct session *sess)
{
	char *addr = NULL, *dns = NULL, *dom = NULL, *routes = NULL;
	char a[INET6_ADDRSTRLEN + 5];

	if (sess->cfg.pull) {
		if (sess->addr4_pushed) {
			snprintf(a, sizeof(a), "%s/%d", sess->pushed_addr4,
				 sess->pushed_prefix4);
			list_add(&addr, a);
		}
		if (sess->addr6_pushed) {
			snprintf(a, sizeof(a), "%s/%d", sess->pushed_addr6,
				 sess->pushed_prefix6);
			list_add(&addr, a);
		}
	} else {
		if (sess->peer_vpn4_set) {
			snprintf(a, sizeof(a), "%s/32", sess->peer_vpn4_str);
			list_add(&addr, a);
		}
		if (sess->peer_vpn6_set) {
			snprintf(a, sizeof(a), "%s/128", sess->peer_vpn6_str);
			list_add(&addr, a);
		}
	}

	for (int i = 0; i < sess->pushed_dns_count; i++) {
		const struct pushed_dns *g = &sess->pushed_dns[i];
		char d[sizeof(g->domains)], *sp;

		for (int j = 0; j < g->count; j++)
			list_add(&dns, g->addr[j]);
		snprintf(d, sizeof(d), "%s", g->domains);
		for (const char *t = strtok_r(d, " ", &sp); t;
		     t = strtok_r(NULL, " ", &sp))
			list_add(&dom, t);
	}
	for (int i = 0; i < sess->pushed_route_count; i++) {
		char r[INET6_ADDRSTRLEN + 5];

		snprintf(r, sizeof(r), "%s/%d", sess->pushed_routes[i].dst,
			 sess->pushed_routes[i].prefix);
		list_add(&routes, r);
	}
	/* a mesh peer's: the networks behind it it serves */
	for (int i = 0; !sess->cfg.pull && i < sess->iroute_count; i++) {
		const struct peer_iroute *ir = &sess->iroutes[i];
		char r[INET6_ADDRSTRLEN + 5];

		if (!session_iroute_routable(sess, ir))
			continue;
		snprintf(r, sizeof(r), "%s/%d", ir->dst, ir->prefix);
		list_add(&routes, r);
	}
	p->addr = addr;
	p->dns = dns;
	p->domains = dom;
	p->routes = routes;
}

void netconf_peer_free(struct uvpn_peer *p)
{
	free((char *)p->addr);
	free((char *)p->dns);
	free((char *)p->domains);
	free((char *)p->routes);
}
