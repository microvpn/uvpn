/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn — minimal unit-test harness: CHECK assertions, a test runner and a
 * capture of everything logged, to assert on the reason of a rejection.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */
#ifndef UVPN_UNIT_H
#define UVPN_UNIT_H

#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "src/log.h"
#include "uvpn.h"

static int unit_failures;
static char unit_dir[64];
static int unit_files;
static char unit_log[16384];
static size_t unit_log_len;

static void unit_log_sink(const char *line, void *data)
{
	size_t n = strlen(line);

	(void)data;
	if (unit_log_len + n < sizeof(unit_log)) {
		memcpy(unit_log + unit_log_len, line, n + 1);
		unit_log_len += n;
	}
}

static inline void unit_log_reset(void)
{
	unit_log[0] = '\0';
	unit_log_len = 0;
}

static inline bool unit_log_has(const char *s)
{
	return strstr(unit_log, s) != NULL;
}

#define CHECK(c)                                                          \
	do {                                                              \
		if (!(c)) {                                               \
			fprintf(stderr, "  %s:%d: CHECK(%s) failed\n",    \
				__FILE__, __LINE__, #c);                  \
			unit_failures++;                                  \
		}                                                         \
	} while (0)

/* CHECK that the log captured since the last reset contains @s */
#define CHECK_LOG(s)                                                      \
	do {                                                              \
		if (!unit_log_has(s)) {                                   \
			fprintf(stderr,                                   \
				"  %s:%d: log lacks \"%s\"; it holds:\n%s", \
				__FILE__, __LINE__, s, unit_log);         \
			unit_failures++;                                  \
		}                                                         \
	} while (0)

#define RUN(fn)                                                           \
	do {                                                              \
		int f0 = unit_failures;                                   \
		unit_log_reset();                                         \
		fn();                                                     \
		printf("%s %s\n", unit_failures == f0 ? "ok  " : "FAIL",  \
		       #fn);                                              \
	} while (0)

/* Remove the temporary files, at exit too (a test may abort) */
static void unit_cleanup(void)
{
	char path[96];

	if (!unit_dir[0])
		return;
	for (int i = 0; i < unit_files; i++) {
		snprintf(path, sizeof(path), "%s/f%d", unit_dir, i);
		unlink(path);
	}
	rmdir(unit_dir);
	unit_dir[0] = '\0';
	unit_files = 0;
}

static inline void unit_init(void)
{
	uvpn_set_log_sink(unit_log_sink, NULL);
	atexit(unit_cleanup);
}

static inline int unit_done(void)
{
	unit_cleanup();
	if (unit_failures)
		printf("%d check(s) failed\n", unit_failures);
	return unit_failures ? 1 : 0;
}

/*
 * Write @text to a fresh file in a private temporary directory and return
 * its path (static storage: valid until the next call).  The config parser
 * reads the whole file up front, so the caller may unlink it right after.
 */
static inline const char *unit_write_file(const char *text)
{
	static char path[96];
	FILE *f;

	if (!unit_dir[0]) {
		snprintf(unit_dir, sizeof(unit_dir), "/tmp/uvpn-unit-XXXXXX");
		if (!mkdtemp(unit_dir)) {
			perror("mkdtemp");
			exit(2);
		}
	}
	snprintf(path, sizeof(path), "%s/f%d", unit_dir, unit_files++);
	f = fopen(path, "w");
	if (!f || fputs(text, f) < 0 || fclose(f)) {
		perror(path);
		exit(2);
	}
	return path;
}

/*
 * Run @fn with stdout sent to a temporary file and return what it printed
 * (static storage: valid until the next call); *ret gets its result.
 */
static inline const char *unit_capture_stdout(int (*fn)(void), int *ret)
{
	static char out[8192];
	const char *path = unit_write_file("");
	int saved, fd;
	FILE *f;
	size_t n;

	fflush(stdout);
	saved = dup(STDOUT_FILENO);
	fd = open(path, O_WRONLY | O_TRUNC);
	if (saved < 0 || fd < 0 || dup2(fd, STDOUT_FILENO) < 0) {
		perror("capture");
		exit(2);
	}
	close(fd);
	*ret = fn();
	fflush(stdout);
	dup2(saved, STDOUT_FILENO);
	close(saved);
	f = fopen(path, "r");
	n = f ? fread(out, 1, sizeof(out) - 1, f) : 0;
	if (f)
		fclose(f);
	out[n] = '\0';
	unlink(path);
	return out;
}

/* Make @text what the code under test reads from stdin */
static inline void unit_set_stdin(const char *text)
{
	const char *path = unit_write_file(text);

	if (!freopen(path, "r", stdin)) {
		perror(path);
		exit(2);
	}
	unlink(path);
}

#endif /* UVPN_UNIT_H */
