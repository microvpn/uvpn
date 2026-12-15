/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn: the network settings of the sessions
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_NETCONF_H
#define UVPN_NETCONF_H

struct platform_peer;
struct session;

/* What the server of @sess pushed, into @p's dns/domains/routes (heap,
 * NULL when none), released by netconf_peer_free()
 */
void netconf_peer_pushed(struct platform_peer *p, const struct session *sess);
void netconf_peer_free(struct platform_peer *p);

#endif /* UVPN_NETCONF_H */
