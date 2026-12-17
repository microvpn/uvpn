/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn: what differs between POSIX and Windows, in one place
 *
 * Every source file includes this instead of the socket and POSIX headers.
 * On Windows it maps the few POSIX calls uvpn uses onto their MSVC (or
 * mingw-w64) or Winsock counterparts; elsewhere it only includes the POSIX
 * headers.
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
#ifdef _MSC_VER /* mingw-w64 has them */
#define strncasecmp(a, b, n) _strnicmp((a), (b), (n))
#define strcasecmp(a, b)     _stricmp((a), (b))
#endif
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

/* clock_gettime() for the clocks uvpn reads.  CLOCK_BOOTTIME keeps
 * counting across suspend, as GetTickCount64() does (see clock.h). */
#ifndef CLOCK_REALTIME
#define CLOCK_REALTIME 0
#endif
#ifndef CLOCK_MONOTONIC
#define CLOCK_MONOTONIC 1
#endif
#ifndef CLOCK_BOOTTIME
#define CLOCK_BOOTTIME 7
#endif

static inline int uvpn_clock_gettime(int clk, struct timespec *ts)
{
	if (clk == CLOCK_BOOTTIME) {
		ULONGLONG ms = GetTickCount64();

		ts->tv_sec = (time_t)(ms / 1000);
		ts->tv_nsec = (long)(ms % 1000) * 1000000;
		return 0;
	}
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
	{
		/* 100 ns since 1601 */
		FILETIME ft;
		ULONGLONG t;

		GetSystemTimePreciseAsFileTime(&ft);
		t = ((ULONGLONG)ft.dwHighDateTime << 32 | ft.dwLowDateTime) -
		    116444736000000000ULL;
		ts->tv_sec = (time_t)(t / 10000000);
		ts->tv_nsec = (long)(t % 10000000) * 100;
		return 0;
	}
}
#define clock_gettime(clk, ts) uvpn_clock_gettime((clk), (ts))

#ifndef _POSIX_THREAD_SAFE_FUNCTIONS /* mingw-w64 may have it */
static inline struct tm *localtime_r(const time_t *t, struct tm *tm)
{
	return localtime_s(tm, t) == 0 ? tm : NULL;
}
#endif

/* The crtext self-pipe: a CRT pipe.  It cannot be waited on, so the
 * Windows event loop checks it every tick (win_pipe_read() in win.h). */
#include <fcntl.h>
#ifndef O_NONBLOCK
#define O_NONBLOCK 0
#endif
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

#define WIN_PIPE_SIZE 4096

/* O_NONBLOCK is not taken: win_pipe_write() never blocks instead */
static inline int pipe2(int fds[2], int flags)
{
	(void)flags;
	return _pipe(fds, WIN_PIPE_SIZE, _O_BINARY | _O_NOINHERIT);
}

/* the CRT's read() and write() count in unsigned int */
#define read(fd, buf, n)  _read((fd), (buf), (unsigned int)(n))
#define write(fd, buf, n) _write((fd), (buf), (unsigned int)(n))

#else /* POSIX */

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

#ifdef __APPLE__
#include <fcntl.h>

/*
 * Darwin has pipe2() only since macOS 27 and iOS 27, later than uvpn runs
 * on, and the SDKs that declare it clash with a static one of that name:
 * pipe2 names uvpn_pipe2() instead, built on pipe().  It sets the flags
 * uvpn passes on each end once the pipe exists, so not atomically as
 * against a fork() on another thread.
 * uvpn's own forks (system(), popen()) run on the thread that makes its
 * one pipe, at start-up, and its other threads (the resolver's) never
 * fork; a thread of an embedding app that forks meanwhile could leak the
 * pipe into the child.  A new caller must keep to that.
 */
static inline int uvpn_pipe2(int fds[2], int flags)
{
	if (pipe(fds) < 0)
		return -1;
	for (int i = 0; i < 2; i++)
		if (((flags & O_CLOEXEC) &&
		     fcntl(fds[i], F_SETFD, FD_CLOEXEC) < 0) ||
		    ((flags & O_NONBLOCK) &&
		     fcntl(fds[i], F_SETFL,
			   fcntl(fds[i], F_GETFL) | O_NONBLOCK) < 0)) {
			close(fds[0]);
			close(fds[1]);
			return -1;
		}
	return 0;
}
#define pipe2 uvpn_pipe2
#endif

#endif

#endif /* UVPN_COMPAT_H */
