/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn — the channel to a privileged helper (docs/PRIVSEP.md)
 *
 * Run by a helper, uvpn has no privileges, and asks the helper over a
 * private channel for what needs them: addresses, routes, redirect-gateway
 * and DNS.  It also tells it what the GUI shows (notices), and is told to
 * stop (ev=shutdown).  Windows only for now: the channel is an inherited
 * message-mode named pipe, opened for overlapped I/O.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_HELPER_H
#define UVPN_HELPER_H

#ifdef _WIN32
#include <stdbool.h>
#include <stddef.h>

/*
 * Take the channel (@pipe, an inherited handle), say hello, and install
 * the helper's platform ops.  @ifname gets the interface the helper
 * provides.  Returns 0, or -1 (logged).
 */
int helper_attach(void *pipe, char *ifname, size_t ifname_len);

/* Signaled while a message from the helper is waiting: for the event loop */
void *helper_wait_handle(void);

/*
 * Handle what the helper sent.  Returns true once it asked uvpn to stop
 * (ev=shutdown), or the channel is gone.
 */
bool helper_process(void);

/* uvpn is stopping: as its servers go, none takes over the redirect */
void helper_quitting(void);
#endif

#endif /* UVPN_HELPER_H */
