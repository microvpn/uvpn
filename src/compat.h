/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn: what differs between POSIX and Windows, in one place
 *
 * Every source file includes this instead of the socket and POSIX headers.
 * On Windows it maps the few POSIX calls uvpn uses onto their MSVC or
 * Winsock counterparts; elsewhere it only includes the POSIX headers.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_COMPAT_H
#define UVPN_COMPAT_H

#ifdef _WIN32

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <io.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <basetsd.h>

typedef SSIZE_T ssize_t;

#define strtok_r(s, d, save) strtok_s((s), (d), (save))
#define strncasecmp(a, b, n) _strnicmp((a), (b), (n))
#define strcasecmp(a, b)     _stricmp((a), (b))
#define access(path, mode)   _access((path), (mode))
#ifndef R_OK
#define R_OK 4
#endif

static inline int setenv(const char *name, const char *value, int overwrite)
{
	if (!overwrite && getenv(name))
		return 0;
	return _putenv_s(name, value) == 0 ? 0 : -1;
}

/* clock_gettime() for the two clocks uvpn reads */
#ifndef CLOCK_REALTIME
#define CLOCK_REALTIME 0
#endif
#ifndef CLOCK_MONOTONIC
#define CLOCK_MONOTONIC 1
#endif

static inline int uvpn_clock_gettime(int clk, struct timespec *ts)
{
	if (clk == CLOCK_MONOTONIC) {
		static LARGE_INTEGER freq;
		LARGE_INTEGER now;

		if (!freq.QuadPart)
			QueryPerformanceFrequency(&freq);
		QueryPerformanceCounter(&now);
		ts->tv_sec = (time_t)(now.QuadPart / freq.QuadPart);
		ts->tv_nsec = (long)((now.QuadPart % freq.QuadPart) *
				     1000000000 / freq.QuadPart);
		return 0;
	}
	return timespec_get(ts, TIME_UTC) == TIME_UTC ? 0 : -1;
}
#define clock_gettime(clk, ts) uvpn_clock_gettime((clk), (ts))

static inline struct tm *localtime_r(const time_t *t, struct tm *tm)
{
	return localtime_s(tm, t) == 0 ? tm : NULL;
}

#else /* POSIX */

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

#endif

#endif /* UVPN_COMPAT_H */
