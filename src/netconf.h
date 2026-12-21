/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn: the network settings of the sessions (netset.h)
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_NETCONF_H
#define UVPN_NETCONF_H

#include <stdbool.h>

struct uvpn_netset;
struct uvpn_peer;
struct session;
struct peer_iroute;

/* Add to @s the settings of the sessions @up, oldest first, the newest
 * logged if @loud; when one asks for a default route, the transport
 * addresses of @all (NULL entries skipped) go first, kept outside the
 * tunnel.  A session whose addresses or redirect cannot go in adds none
 * of its settings; -1 if that is the newest.
 */
int netconf_add(struct uvpn_netset *s, const struct session *const *up, int nup,
		struct session *const *all, int nall, bool loud);

/* Whether network @r holds the address @a of family @fam */
bool netconf_in_iroute(const struct peer_iroute *r, int fam, const void *a);

/* The addresses of @sess's peer and what its server pushed, or the
 * networks behind a mesh peer, into @p's addr/dns/domains/routes (heap,
 * NULL when none), released by netconf_peer_free()
 */
void netconf_peer_pushed(struct uvpn_peer *p, const struct session *sess);
void netconf_peer_free(struct uvpn_peer *p);

#endif /* UVPN_NETCONF_H */
