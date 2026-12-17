/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn — platform operations (tun/route configuration, socket hooks)
 *
 * Everything uvpn does to the system besides moving packets goes through
 * this table, so an embedder can take those duties over.  Two built-in
 * implementations:
 *
 *   - the default ("ip" ops): shell out to ip(8), the standalone Linux
 *     daemon;
 *
 *   - managed-tun ops (--tun-fd): the tunnel device is created, configured
 *     and owned by the embedder (e.g. Android VpnService + Builder), so a
 *     commit does not touch the system: it emits parseable "managed-tun:"
 *     log lines, the embedder's signal to apply the set (a JNI bridge
 *     installs its own table; a test harness reads the log).
 *
 * socket_created() fires for every transport socket (UDP, the TCP
 * listener, each TCP connection) before it carries traffic: an Android
 * embedder must VpnService.protect() the fd there so tunnel transport
 * escapes the VPN's own routes.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */
#ifndef UVPN_PLATFORM_H
#define UVPN_PLATFORM_H

#include <stdbool.h>

#include "uvpn.h"

/* The active table; never NULL (defaults to the "ip" ops). */
extern const struct uvpn_platform_ops *platform;

/* Select the built-in managed-tun ops (see above). */
void platform_use_managed_tun(void);

/* The tunnel device the default ops configure */
void platform_set_ifname(const char *ifname);

/* Install the table of a privileged helper (docs/PRIVSEP.md), which
 * configures a device uvpn's own: unlike uvpn_set_platform_ops(), the
 * device does not count as embedder-owned (platform_is_managed_tun())
 */
void platform_use_helper(const struct uvpn_platform_ops *ops);

/* True unless the standalone daemon's default ("ip" ops) is active, i.e. the
 * tun device is embedder-owned (managed-tun or a custom table).  Such a device
 * carries a single address and cannot express a per-route source, so a
 * multi-server session needs data-plane source-NAT instead (ldco_peer_set_snat).
 */
bool platform_is_managed_tun(void);

#endif /* UVPN_PLATFORM_H */
