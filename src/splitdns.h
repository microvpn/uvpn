/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn — split DNS on an embedder's device
 *
 * iOS and macOS take one DNS server set per tunnel, Android takes no
 * domains at all.  With more than one DNS record, or a record for some
 * names on a device that cannot scope DNS, the system is told one
 * resolver per family and dnssplit/ sends each query to the server of its
 * record, from libdco's inner filter.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */
#ifndef UVPN_SPLITDNS_H
#define UVPN_SPLITDNS_H

#include <libdco.h>

struct uvpn_netset;

/* Fit the DNS records of @s, about to be committed, to what the system can
 * take, and set the filter on @dco to match
 */
void splitdns_fit(ldco_context_t *dco, struct uvpn_netset *s);

/* Hand the answers from outside that wait to the tunnel */
void splitdns_take(ldco_context_t *dco);

/* Readable while an answer waits; -1 when there is none */
int splitdns_wake(void);

/* Drop the answers waiting and the wake pipe, at the end of a run */
void splitdns_stop(void);

#endif /* UVPN_SPLITDNS_H */
