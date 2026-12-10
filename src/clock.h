/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn — time source for timers
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#ifndef UVPN_CLOCK_H
#define UVPN_CLOCK_H

#include <stdint.h>
#include <time.h>

#include "compat.h" /* clock_gettime() on Windows */

/*
 * now_secs - seconds on the clock every uvpn timer runs on.
 *
 * All timeouts, retransmissions, backoffs and cadences are intervals, so
 * they must not follow wall-clock steps (NTP, RTC, manual date changes):
 * a forward step would reap every handshaking session at once, a backward
 * one would freeze reaping and reconnects for the size of the step.
 *
 * CLOCK_BOOTTIME is monotonic *and* keeps counting across system suspend
 * (unlike CLOCK_MONOTONIC), so after a resume the timers see the real time
 * that elapsed: a stalled handshake is reaped and a due reconnect fires at
 * once, instead of the deadlines silently stretching by the sleep length.
 * It matches libdco's keepalive clock.  Platforms without it fall back to
 * CLOCK_MONOTONIC.
 *
 * The result is offset by one so it is never 0: several timestamps use 0
 * as their "unset" sentinel.
 *
 * Only for intervals — never put it on the wire or in a log as a date
 * (the tls-crypt packet-id timestamp stays wall-clock time).
 */
static inline time_t now_secs(void)
{
	struct timespec ts;

#ifdef CLOCK_BOOTTIME
	if (clock_gettime(CLOCK_BOOTTIME, &ts) == 0)
		return ts.tv_sec + 1;
#endif
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + 1;
}

/* now_ms - the same clock in milliseconds, for sub-second timers */
static inline int64_t now_ms(void)
{
	struct timespec ts;

#ifdef CLOCK_BOOTTIME
	if (clock_gettime(CLOCK_BOOTTIME, &ts) == 0)
		return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000 + 1000;
#endif
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000 + 1000;
}

#endif /* UVPN_CLOCK_H */
