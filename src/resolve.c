// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — name lookups off the event loop (see resolve.h)
 *
 * One detached thread per lookup: lookups are rare (a remote connecting),
 * and one that hangs then holds up nothing else.  A finished one goes on a
 * list under a lock and signals the wake handle, a pipe or an event.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "resolve.h"

#ifndef _WIN32
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <unistd.h>
#endif

struct job {
	struct job *next;
	struct resolve_result r;
	int port, family, socktype;
	char host[];
};

static struct job *done_head, *done_tail;
static unsigned last_id;

#ifdef _WIN32
static SRWLOCK lock = SRWLOCK_INIT;
static HANDLE wake_ev;

static void lock_take(void)
{
	AcquireSRWLockExclusive(&lock);
}

static void lock_give(void)
{
	ReleaseSRWLockExclusive(&lock);
}

static void wake_open(void)
{
	if (!wake_ev)
		wake_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
}

static void wake_set(void)
{
	if (wake_ev)
		SetEvent(wake_ev);
}

static void wake_clear(void)
{
	if (wake_ev)
		ResetEvent(wake_ev);
}
#else
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static int wake_fd[2] = { -1, -1 };

static void lock_take(void)
{
	pthread_mutex_lock(&lock);
}

static void lock_give(void)
{
	pthread_mutex_unlock(&lock);
}

static void wake_open(void)
{
	if (wake_fd[0] >= 0 || pipe(wake_fd) < 0)
		return;
	for (int i = 0; i < 2; i++) {
		fcntl(wake_fd[i], F_SETFL, fcntl(wake_fd[i], F_GETFL) | O_NONBLOCK);
		fcntl(wake_fd[i], F_SETFD, FD_CLOEXEC);
	}
}

static void wake_set(void)
{
	char c = 0;

	if (wake_fd[1] >= 0 && write(wake_fd[1], &c, 1) < 0) {
		/* full: it is readable already */
	}
}

static void wake_clear(void)
{
	char buf[64];

	while (wake_fd[0] >= 0 && read(wake_fd[0], buf, sizeof(buf)) > 0)
		;
}
#endif

int resolve_now(const char *host, int port, int family, int socktype,
		bool numeric, struct sockaddr_storage *addr, socklen_t *addrlen)
{
	char port_str[8];
	struct addrinfo hints = {
		.ai_socktype = socktype,
		.ai_family = family == AF_INET6 ? AF_UNSPEC : family,
		.ai_flags = numeric ? AI_NUMERICHOST : 0,
	};
	struct addrinfo *res = NULL;
	int err;

	snprintf(port_str, sizeof(port_str), "%d", port);
	err = getaddrinfo(host, port_str, &hints, &res);
	if (err)
		return err;

	if (family == AF_INET6 && res->ai_family == AF_INET) {
		/* manual ::ffff:a.b.c.d mapping for the dual-stack socket */
		const struct sockaddr_in *v4 =
			(const struct sockaddr_in *)res->ai_addr;
		struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)addr;

		memset(v6, 0, sizeof(*v6));
		v6->sin6_family = AF_INET6;
		v6->sin6_port = v4->sin_port;
		v6->sin6_addr.s6_addr[10] = 0xff;
		v6->sin6_addr.s6_addr[11] = 0xff;
		memcpy(&v6->sin6_addr.s6_addr[12], &v4->sin_addr, 4);
		*addrlen = sizeof(*v6);
		freeaddrinfo(res);
		return 0;
	}

	memcpy(addr, res->ai_addr, res->ai_addrlen);
	*addrlen = (socklen_t)res->ai_addrlen;
	freeaddrinfo(res);
	return 0;
}

static void finish(struct job *j)
{
	j->r.err = resolve_now(j->host, j->port, j->family, j->socktype, false,
			       &j->r.addr, &j->r.addrlen);
	lock_take();
	if (done_tail)
		done_tail->next = j;
	else
		done_head = j;
	done_tail = j;
	wake_set();
	lock_give();
}

#ifdef _WIN32
static DWORD WINAPI run(LPVOID arg)
{
	finish(arg);
	return 0;
}

static int thread_start(struct job *j)
{
	HANDLE t = CreateThread(NULL, 0, run, j, 0, NULL);

	if (!t)
		return -1;
	CloseHandle(t);
	return 0;
}
#else
static void *run(void *arg)
{
	finish(arg);
	return NULL;
}

/* With every signal blocked, so that SIGINT and SIGHUP still interrupt the
 * event loop's poll()
 */
static int thread_start(struct job *j)
{
	pthread_attr_t attr;
	pthread_t t;
	sigset_t all, old;
	int err;

	if (pthread_attr_init(&attr))
		return -1;
	pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
	sigfillset(&all);
	pthread_sigmask(SIG_SETMASK, &all, &old);
	err = pthread_create(&t, &attr, run, j);
	pthread_sigmask(SIG_SETMASK, &old, NULL);
	pthread_attr_destroy(&attr);
	return err ? -1 : 0;
}
#endif

unsigned resolve_start(const char *host, int port, int family, int socktype)
{
	size_t n = strlen(host) + 1;
	struct job *j = calloc(1, sizeof(*j) + n);
	unsigned id;

	if (!j)
		return 0;
	memcpy(j->host, host, n);
	j->port = port;
	j->family = family;
	j->socktype = socktype;

	lock_take();
	wake_open();
	/* 0 is no id: skip it when the counter wraps */
	/* cppcheck-suppress knownConditionTrueFalse */
	if (!++last_id)
		++last_id;
	id = j->r.id = last_id;
	lock_give();

	/* the job is the thread's from here: it may be taken and freed */
	if (thread_start(j) < 0) {
		free(j);
		return 0;
	}
	return id;
}

bool resolve_take(struct resolve_result *r)
{
	struct job *j;

	lock_take();
	j = done_head;
	if (j) {
		done_head = j->next;
		if (!done_head)
			done_tail = NULL;
	}
	if (!done_head)
		wake_clear();
	lock_give();

	if (!j)
		return false;
	*r = j->r;
	free(j);
	return true;
}

#ifdef _WIN32
HANDLE resolve_wake(void)
{
	HANDLE h;

	lock_take();
	wake_open();
	h = wake_ev;
	lock_give();
	return h;
}
#else
int resolve_wake(void)
{
	int fd;

	lock_take();
	wake_open();
	fd = wake_fd[0];
	lock_give();
	return fd;
}
#endif
