// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — timestamped logging to stderr (or an embedder-provided sink)
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#define _GNU_SOURCE

#include "compat.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "log.h"
#include "uvpn.h"

/* Optional sink: when set, every formatted line goes there instead of
 * stderr (the JNI bridge forwards lines to logcat / the app).
 */
static uvpn_log_fn g_sink;
static void *g_sink_data;
static _Thread_local char *t_capture;
static _Thread_local size_t t_capture_len;

void log_capture(char *buf, size_t len)
{
	t_capture = len ? buf : NULL;
	t_capture_len = len;
	if (t_capture)
		*t_capture = '\0';
}

void uvpn_set_log_sink(uvpn_log_fn fn, void *user_data)
{
	g_sink = fn;
	g_sink_data = user_data;
}

static void vlogmsg(const char *peer, const char *fmt, va_list ap)
{
	struct timespec ts;
	struct tm tm;
	char buf[24];

	if (t_capture) {
		size_t n = strlen(t_capture);

		if (peer && n < t_capture_len)
			n += (size_t)snprintf(t_capture + n, t_capture_len - n,
					      "%s: ", peer);
		if (n < t_capture_len)
			vsnprintf(t_capture + n, t_capture_len - n, fmt, ap);
		return;
	}

	/* Same wall-clock prefix for both paths, so an embedder's log (the JNI
	 * bridge / app) reads like the daemon's stderr and shows time passing.
	 */
	clock_gettime(CLOCK_REALTIME, &ts);
	localtime_r(&ts.tv_sec, &tm);
	strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tm);

	if (g_sink) {
		char line[512];
		int n;

		n = snprintf(line, sizeof(line), "%s.%03ld ", buf,
			     ts.tv_nsec / 1000000);
		if (peer && n < (int)sizeof(line))
			n += snprintf(line + n, sizeof(line) - (size_t)n,
				      "%s: ", peer);
		if (n < (int)sizeof(line))
			vsnprintf(line + n, sizeof(line) - (size_t)n, fmt, ap);
		g_sink(line, g_sink_data);
		return;
	}

	fprintf(stderr, "%s.%03ld ", buf, ts.tv_nsec / 1000000);
	if (peer)
		fprintf(stderr, "%s: ", peer);

	vfprintf(stderr, fmt, ap);
}

void logmsg(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vlogmsg(NULL, fmt, ap);
	va_end(ap);
}

void plogmsg(const char *peer, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vlogmsg(peer, fmt, ap);
	va_end(ap);
}
