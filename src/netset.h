/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn: network settings as one set
 *
 * uvpn builds the complete settings in effect into a struct uvpn_netset and
 * hands it to the platform in one call (platform_ops.commit); one that
 * fails is tried again.  The privileged helper on
 * Windows compiles this file too: it parses the set uvpn sends, checks it
 * with the same rules and applies it with netset_apply().
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_NETSET_H
#define UVPN_NETSET_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NETSET_MAX_ADDR	       16
#define NETSET_MAX_ROUTE       256
#define NETSET_MAX_BYPASS      64
#define NETSET_MAX_DNS	       8
#define NETSET_MAX_DNS_SERVERS 8
#define NETSET_MAX_DNS_DOMAINS 8
#define NETSET_DOMLEN	       254
#define NETSET_ADDRLEN	       46 /* INET6_ADDRSTRLEN */

/* Records are compared bytewise, keys first: keep them zeroed */
struct netset_ip {
	int fam; /* AF_INET, AF_INET6; 0: none */
	unsigned char b[16];
};

struct netset_addr {
	struct netset_ip ip;
	int prefix;
};

struct netset_route {
	struct netset_ip dst;
	int prefix;
	struct netset_ip gw; /* none: on-link */
	struct netset_ip src; /* none: the system picks */
};

/* A family's default route into the tunnel */
struct netset_redirect {
	int fam;
	struct netset_ip gw; /* none: on-link */
};

struct netset_dns {
	char domains[NETSET_MAX_DNS_DOMAINS][NETSET_DOMLEN];
	int ndomains; /* 0: for all names */
	struct netset_ip servers[NETSET_MAX_DNS_SERVERS];
	int nservers;
};

struct uvpn_netset {
	struct netset_addr addr[NETSET_MAX_ADDR];
	int naddr;
	struct netset_route route[NETSET_MAX_ROUTE];
	int nroute;
	struct netset_redirect redirect[2];
	int nredirect;
	/* peers' transport addresses, kept outside the tunnel */
	struct netset_ip bypass[NETSET_MAX_BYPASS];
	int nbypass;
	struct netset_dns dns[NETSET_MAX_DNS];
	int ndns;
	bool dns_block; /* DNS outside the tunnel blocked */
	int last; /* the kind added last, for netset_keep() */
};

/*
 * Building: each call appends one record, 0, or -1 when an address does
 * not parse or there is no room.  Rules are netset_check()'s, for the
 * whole set; netset_keep() leaves out a record that breaks one.
 * Domains: "" or none for all names.
 */
void netset_init(struct uvpn_netset *s);
int netset_add_addr(struct uvpn_netset *s, const char *addr, int prefix);
int netset_add_route(struct uvpn_netset *s, const char *dst, int prefix,
		     const char *gw, const char *src);
int netset_add_redirect(struct uvpn_netset *s, bool ipv6, const char *gw);
int netset_add_bypass(struct uvpn_netset *s, const char *addr);

/* Would @s send @addr into the tunnel: a redirect of its family, a route
 * or the tunnel's own subnet?  Bypasses aside.
 */
bool netset_covers(const struct uvpn_netset *s, const char *addr);
int netset_add_dns(struct uvpn_netset *s, const char *const *servers,
		   int nservers, const char *const *domains, int ndomains);

/* Whether @s satisfies every rule: 0, or -1 with the reason in @err */
int netset_check(const struct uvpn_netset *s, char *err, size_t errlen);

/* After a builder call with result @ret: keep the record it added if @s
 * still satisfies every rule, 0; else take it out, -1 with the reason in
 * @err
 */
int netset_keep(struct uvpn_netset *s, int ret, char *err, size_t errlen);

bool netset_equal(const struct uvpn_netset *a, const struct uvpn_netset *b);

/* @a as text into @buf, NETSET_ADDRLEN bytes: "-" when none */
const char *netset_ip_str(const struct netset_ip *a, char *buf);

/*
 * The wire form, a key=value line per record:
 * netset_format() writes @s, -1 when it does not fit; netset_parse()
 * takes one line's key and value.  Run netset_check() on the result.
 */
int netset_format(const struct uvpn_netset *s, char *buf, size_t len);
int netset_parse(struct uvpn_netset *s, const char *key, const char *value);

/*
 * Changing the system, for a platform that does it itself.  Each record
 * has a key (an address, a route's destination, a family, a DNS record's
 * domain list):
 *   NETSET_REMOVE   uvpn's record, which goes
 *   NETSET_ADD      a key not uvpn's: 1 if the system has it already,
 *                   which is then left out, not taken over
 *   NETSET_REPLACE  uvpn's record for the key, which this one replaces
 * so that uvpn never takes over nor removes what it did not add (in the
 * order of a bool "add", for callers that test it as one).  A DNS record
 * is one unit: one with other domains is another record, added before
 * the old one is removed, so the two may cover a domain for a moment.
 * 0, that 1, or -1 on failure.  A NULL operation is a setting the
 * platform does not apply.
 */
enum netset_op { NETSET_REMOVE, NETSET_ADD, NETSET_REPLACE };

struct netset_ops {
	int (*addr)(void *ctx, enum netset_op op, const struct netset_addr *a);
	int (*bypass)(void *ctx, enum netset_op op, const struct netset_ip *a);
	int (*route)(void *ctx, enum netset_op op,
		     const struct netset_route *r);
	int (*redirect)(void *ctx, enum netset_op op,
			const struct netset_redirect *r);
	int (*dns)(void *ctx, enum netset_op op, const struct netset_dns *d);
	int (*dns_block)(void *ctx, enum netset_op op);
};

/*
 * Make the system go from @cur, what is in force, to @want: adds in the
 * order of struct netset_ops, then removes in the opposite order, so that
 * a failure leaves too much in the tunnel, never too little.  The first
 * failed add stops it: -1.  A record the system has already is left out
 * and it goes on; a failed remove stays.  Either way @cur becomes what is
 * in force, and the next call goes on from there.
 * Returns the number of records added or removed, or -1.
 */
int netset_apply(struct uvpn_netset *cur, const struct uvpn_netset *want,
		 const struct netset_ops *ops, void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_NETSET_H */
