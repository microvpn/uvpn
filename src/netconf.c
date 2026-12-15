// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn: the network settings of the sessions
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#define _POSIX_C_SOURCE 200809L /* strtok_r */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "netconf.h"
#include "platform.h"
#include "session.h"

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

void netconf_peer_pushed(struct platform_peer *p, const struct session *sess)
{
	char *dns = NULL, *dom = NULL, *routes = NULL;

	for (int i = 0; i < sess->pushed_dns_count; i++) {
		const struct pushed_dns *g = &sess->pushed_dns[i];
		char d[sizeof(g->domains)], *sp;

		for (int j = 0; j < g->count; j++)
			list_add(&dns, g->addr[j]);
		snprintf(d, sizeof(d), "%s", g->domains);
		for (char *t = strtok_r(d, " ", &sp); t;
		     t = strtok_r(NULL, " ", &sp))
			list_add(&dom, t);
	}
	for (int i = 0; i < sess->pushed_route_count; i++) {
		char r[INET6_ADDRSTRLEN + 5];

		snprintf(r, sizeof(r), "%s/%d", sess->pushed_routes[i].dst,
			 sess->pushed_routes[i].prefix);
		list_add(&routes, r);
	}
	p->dns = dns;
	p->domains = dom;
	p->routes = routes;
}

void netconf_peer_free(struct platform_peer *p)
{
	free((char *)p->dns);
	free((char *)p->domains);
	free((char *)p->routes);
}
