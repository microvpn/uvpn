/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn — Windows-only helpers for the event loop (src/win.c)
 *
 * Linux needs none of this: poll() waits on the self-pipe and stdin there.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_WIN_H
#define UVPN_WIN_H

#ifdef _WIN32

#include "compat.h"

/*
 * Initialise Winsock, without which getaddrinfo() and every other socket
 * call fails.  Call before anything else; there is no counterpart, the
 * process ending is the cleanup.
 *
 * @return  0, or -1 (logged)
 */
int win_sockets_init(void);

/*
 * Read whatever @fd, the read end of a CRT pipe, holds right now, up to
 * @len bytes, without blocking.
 *
 * @return  bytes read; 0 when the pipe is empty; -1 on error
 */
ssize_t win_pipe_read(int fd, void *buf, size_t len);
/* Write all of @buf to the pipe2() pair @fds, or nothing (-1) when it
 * does not fit: never blocks.  From any thread.
 */
int win_pipe_write(const int fds[2], const void *buf, size_t len);
/* Close both ends, marking them -1, never while a win_pipe_write() runs */
void win_pipe_close(int fds[2]);

/*
 * Start, once per process, a thread that reads stdin line by line and
 * hands every non-empty line, without its line ending, to @deliver.  The
 * console cannot be waited on the way poll() waits on stdin, so this is
 * how a crtext challenge answer typed at the console reaches the loop.
 */
void win_stdin_lines(void (*deliver)(const char *line));

/* An inherited handle given on the command line as its value in decimal
 * (--helper, --config-handle, --dco-handle); NULL if @s is not one
 */
HANDLE win_handle_arg(const char *s);

#endif /* _WIN32 */

#endif /* UVPN_WIN_H */
