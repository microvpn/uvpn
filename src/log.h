/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn — timestamped logging to stderr
 *
 * Every line is prefixed with a wall-clock timestamp
 * ("YYYY-MM-DD HH:MM:SS.mmm ") so the relative timing of events
 * (handshakes, rekeys, reconnects) can be read straight off the log.
 * The format string carries its own trailing '\n', exactly as the
 * fprintf(stderr, ...) calls it replaces did.
 */

#ifndef UVPN_LOG_H
#define UVPN_LOG_H

#include <stddef.h>

/* printf-style format checking, where the compiler has it */
#if defined(__MINGW32__) /* C99 formats: __USE_MINGW_ANSI_STDIO */
#define UVPN_PRINTF(f, a) __attribute__((format(gnu_printf, f, a)))
#elif defined(__GNUC__) || defined(__clang__)
#define UVPN_PRINTF(f, a) __attribute__((format(printf, f, a)))
#else
#define UVPN_PRINTF(f, a)
#endif

void logmsg(const char *fmt, ...) UVPN_PRINTF(1, 2);

/*
 * Like logmsg(), but for a message about a specific remote: the line is
 * prefixed (after the timestamp) with @peer, the remote's IP/hostname, as
 * in "<ts> <peer>: <message>".
 */
void plogmsg(const char *peer, const char *fmt, ...) UVPN_PRINTF(2, 3);

/*
 * Capture this thread's log lines into @buf (@len bytes, NUL-terminated,
 * lines without timestamps, truncated when full) instead of logging them;
 * other threads log as before.  A NULL @buf ends the capture.
 */
void log_capture(char *buf, size_t len);

#endif /* UVPN_LOG_H */
