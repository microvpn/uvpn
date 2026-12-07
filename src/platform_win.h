/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn: the default platform ops that touch the system, on Windows
 *
 * platform.c's default table uses these in place of its ip(8) calls: the
 * address and route operations of netset_apply(), on the adapter named
 * by the context (a const char *).
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_PLATFORM_WIN_H
#define UVPN_PLATFORM_WIN_H

#include "netset.h"

int win_link_up(const char *ifname);
int win_addr(void *ifname, enum netset_op op, const struct netset_addr *a);
int win_route(void *ifname, enum netset_op op, const struct netset_route *r);

#endif /* UVPN_PLATFORM_WIN_H */
