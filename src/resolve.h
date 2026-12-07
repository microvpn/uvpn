/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn — name lookups off the event loop
 *
 * getaddrinfo() blocks, and with the userspace data plane the event loop
 * is the data plane: a lookup whose query goes into one of uvpn's own
 * tunnels (a server's DNS for all names) would wait for the thread that
 * has to encrypt it.  So each lookup runs on a thread of its own, and the
 * loop takes the answer when resolve_wake() signals.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_RESOLVE_H
#define UVPN_RESOLVE_H

#include <stdbool.h>

#include "compat.h"

struct resolve_result {
	unsigned id; /* resolve_start()'s */
	int err; /* 0, or getaddrinfo()'s error: gai_strerror() names it */
	struct sockaddr_storage addr;
	socklen_t addrlen;
};

/*
 * Look up @host for a socket of @family and @socktype, with @port.  @host
 * is a bare IP literal or name, as "remote HOST PORT" gives it, so an IPv6
 * literal is passed through verbatim.  On a dual-stack AF_INET6 socket an
 * IPv4 answer becomes a v4-mapped address, mapped by hand rather than with
 * AI_V4MAPPED, which Android's bionic rejects and Windows applies only to
 * names with no AAAA record at all: resolving AF_UNSPEC keeps the system's
 * address order (RFC 6724).  @numeric: only an address literal, which
 * never blocks.  0, or an EAI_ error.
 */
int resolve_now(const char *host, int port, int family, int socktype,
		bool numeric, struct sockaddr_storage *addr, socklen_t *addrlen);

/* Start that lookup on a thread: its id, never 0; 0 when it could not
 * start
 */
unsigned resolve_start(const char *host, int port, int family, int socktype);

/* Take a finished lookup: true with *@r filled, false when none waits */
bool resolve_take(struct resolve_result *r);

/* Signalled while a finished lookup waits: readable (poll() POLLIN), or
 * an event to wait on.  -1 or NULL when there is none: then answers are
 * taken only when the loop wakes for something else.
 */
#ifdef _WIN32
HANDLE resolve_wake(void);
#else
int resolve_wake(void);
#endif

#endif /* UVPN_RESOLVE_H */
