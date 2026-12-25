/* SPDX-License-Identifier: MPL-2.0 */
/*
 * phost under a fuzzer: any bytes as a provider's request, a press, a text,
 * a volume's name.
 * Nothing may crash or read past what it was given (build with
 * -fsanitize=fuzzer,address), and what phost accepts must hold its rules.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "phost.h"

/* an output with a buffer of its own, and its emptying */
#define OUT(name, size)        \
	char name##_buf[size]; \
	struct ph_out name;    \
	ph_out_init(&name, name##_buf, sizeof(name##_buf))

static void reset(struct ph_out *o)
{
	ph_out_init(o, o->p, o->cap);
}

/* The rules once more, written another way than phost has them */

/* the first @key of the message's head, as a number written plainly; -1 */
static long number(const char *msg, size_t len, const char *key)
{
	size_t k = strlen(key), i = 0;
	while (i < len) {
		size_t e = i;
		while (e < len && msg[e] != '\n')
			e++;
		size_t n = e - i;
		if (n && msg[e - 1] == '\r')
			n--;
		if (!n)
			return -1;
		if (n > k && !memcmp(msg + i, key, k)) {
			long v = 0;
			if (n > k + 9 || (msg[i + k] == '0' && n > k + 1))
				return -1;
			for (size_t j = i + k; j < i + n; j++) {
				if (msg[j] < '0' || msg[j] > '9')
					return -1;
				v = v * 10 + (msg[j] - '0');
			}
			return v;
		}
		i = e + 1;
	}
	return -1;
}

/* a page the GUI may open: its host and port as a browser would write them */
static int page_ok(const char *u)
{
	char scheme[9] = "", host[PH_URL + 1];
	size_t i, n;
	for (i = 0; i < 8 && u[i]; i++)
		scheme[i] =
			(char)(u[i] >= 'A' && u[i] <= 'Z' ? u[i] + 32 : u[i]);
	int tls = !memcmp(scheme, "https://", 8);
	if (!tls && memcmp(scheme, "http://", 7))
		return 0;
	u += tls ? 8 : 7;
	n = strcspn(u, "/?#");
	memcpy(host, u, n);
	host[n] = '\0';
	for (const char *c = u; *c; c++)
		if (*c <= ' ' || *c > '~' || strchr("\\\"<>^`{|}", *c))
			return 0;
	char *port = strrchr(host, ':');
	if (port && !strchr(port, ']')) {
		*port++ = '\0';
		if (*port < '1' || *port > '9' || strlen(port) > 5 ||
		    strspn(port, "0123456789") != strlen(port) ||
		    atoi(port) > 65535 || atoi(port) == (tls ? 443 : 80))
			return 0;
	}
	if (!strcmp(host, "[::1]") || !strcmp(host, "127.0.0.1"))
		return 1;
	n = strlen(host);
	if (!tls || !n || n > 253 || host[0] == '.' || host[n - 1] == '.' ||
	    strstr(host, ".."))
		return 0;
	for (i = 0; i < n; i++)
		if (!(host[i] >= 'a' && host[i] <= 'z') &&
		    !(host[i] >= '0' && host[i] <= '9') &&
		    !strchr("-._", host[i]))
			return 0;
	const char *last = strrchr(host, '.');
	last = last ? last + 1 : host;
	if (last[strspn(last, "0123456789")] &&
	    !(!memcmp(last, "0x", 2) &&
	      !last[2 + strspn(last + 2, "0123456789abcdef")]))
		return 1;
	/* an address: the same once read and written again */
	unsigned a[4];
	char again[64];
	if (n > 15 ||
	    sscanf(host, "%3u.%3u.%3u.%3u", &a[0], &a[1], &a[2], &a[3]) != 4)
		return 0;
	snprintf(again, sizeof(again), "%u.%u.%u.%u", a[0], a[1], a[2], a[3]);
	return !strcmp(host, again) && a[0] < 256 && a[1] < 256 && a[2] < 256 &&
	       a[3] < 256;
}

/* a zero byte before the body */
static int zero_in_head(const char *msg, size_t len)
{
	size_t start = 0; /* the line's */
	for (size_t i = 0; i < len; i++) {
		if (!msg[i])
			return 1;
		if (msg[i] != '\n')
			continue;
		if (i == start || (i == start + 1 && msg[start] == '\r'))
			return 0;
		start = i + 1;
	}
	return 0;
}

/* no line break or control, Unicode's too, in what is shown */
static int shown_ok(const char *s)
{
	static const char *const none[] = {
		"\xe2\x80\xa8", "\xe2\x80\xa9", "\xe2\x80\xaa", "\xe2\x80\xab",
		"\xe2\x80\xac", "\xe2\x80\xad", "\xe2\x80\xae", "\xe2\x81\xa6",
		"\xe2\x81\xa7", "\xe2\x81\xa8", "\xe2\x81\xa9", "\xe2\x80\x8e",
		"\xe2\x80\x8f", "\xd8\x9c",
	};
	for (size_t i = 0; i < sizeof(none) / sizeof(*none); i++)
		if (strstr(s, none[i]))
			return 0;
	for (; *s; s++) {
		unsigned char c = (unsigned char)*s, d = (unsigned char)s[1];
		if (c < 0x20 || c == 0x7f || (c == 0xc2 && d < 0xa0) ||
		    c == 0xc0 || c == 0xc1 || c > 0xf4)
			return 0;
	}
	return 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static struct ph_host h, was;
	static uint64_t now = 1000;
	static int ready;
	if (!ready || (size && data[0] == 0xff)) {
		ph_init(&h);
		ready = 1;
	}
	uint8_t mode = size ? data[0] : 0;
	const char *msg = (const char *)data + (size ? 1 : 0);
	size_t len = size ? size - 1 : 0;

	/* the request, against any tunnel; a press now and then */
	static const char *const presses[] = { "sign-in",	"connect",
					       "cancel",	"sign-out",
					       "remove-device", "disconnect",
					       "bogus",		"connect" };
	struct ph_tunnel t = { (enum ph_state)(mode % 3),
			       (enum ph_owner)((mode >> 2) % 3),
			       (mode >> 4) & 1 };
	/* its caller: who is there, one who is not, or none */
	static const char *const users[] = { "S-1-5-21-1", "S-1-5-21-1",
					     "S-1-5-21-2", NULL };
	const char *user = users[(mode ^ (mode >> 3)) & 3];
	struct ph_reply r;
	/* sometimes longer than a sign-in may take */
	now += mode == 0xfb ? PH_BUSY_MS + 1 : mode;
	if (mode & 0x20) {
		was = h;
		ph_press(&h, user, presses[(mode >> 2) & 7], &t, now, &r);
		/* a stop holds; a press's event is a whole event */
		if (r.action == PH_STOP && !h.held)
			abort();
		if (r.event.len && strncmp(r.event.p, "ev=user\naction=", 15))
			abort();
		/* a Sign in's page is not the last one's */
		if (!strncmp(r.event.p, "ev=user\naction=sign-in", 22) &&
		    r.event.len && (h.url[0] || !h.url_due))
			abort();
		if (r.event.len && h.seats != !!strstr(r.event.p, "\nseat="))
			abort();
		/* every output fits its PH_*_MAX: failed is phost's bug */
		if (r.text.failed || r.event.failed)
			abort();
		/* with seats only the seat's user presses anything */
		if (h.seats && (!user || strcmp(user, h.user_id)) &&
		    (memcmp(&was, &h, sizeof(h)) || r.event.len ||
		     r.action != PH_NONE))
			abort();
	}
	/* the seat changes hands now and then */
	if (mode >= 0xfc && mode <= 0xfe) {
		static const char *const next[] = { "S-1-5-21-1", "S-1-5-21-2",
						    NULL };
		was = h;
		ph_seat(&h, next[mode - 0xfc]);
		if (h.seat != was.seat + 1 || h.heard || h.user[0] ||
		    h.url[0] || h.url_due || h.reason[0] ||
		    h.state != PH_SIGNED_OUT)
			abort();
		/* nor is why the last user's tunnel ends, come up or not */
		struct ph_host c = h;
		OUT(end, PH_MSG_MAX);
		if (mode & 1)
			ph_tunnel_up(&c);
		ph_tunnel_failed(&c, &t, "why", &end);
		if (c.reason[0] || strstr(end.p, "why"))
			abort();
		/* the same user's stop stays theirs */
		if (h.user_id[0] && !strcmp(h.user_id, was.user_id) &&
		    h.held != was.held)
			abort();
	}
	/* the numbers the generated messages name, turn about */
	h.seat = (h.seat - 1) % 3 + 1;
	h.press = h.press ? (h.press - 1) % 3 + 1 : 0;
	if (mode == 0xfa)
		ph_gone(&h);
	else if (mode & 2)
		h.gone = 0;
	h.opens_url = mode & 1;
	int held = h.held;
	was = h;
	h.reads = mode & 0x80 ? PH_READS_DISK : 0;
	was.reads = h.reads;
	ph_request(&h, msg, len, &t, mode & 0x40 ? "refused" : NULL, now, &r);
	/* a read: answered later, so nothing now */
	int read = r.action == PH_READ_DISK;
	if ((read && r.text.len) || r.text.failed || r.event.failed)
		abort();
	/* a start: never held, never over someone else's tunnel, within the
	 * request */
	if (r.action == PH_START &&
	    (held || t.owner == PH_OTHER || r.profile < msg ||
	     r.profile + r.profile_len > msg + len))
		abort();

	/* with seats, only what names the seat of now */
	if (h.seats && !read && number(msg, len, "seat=") != (long)h.seat &&
	    (memcmp(&was, &h, sizeof(h)) || r.action != PH_NONE || r.log[0]))
		abort();
	/* with nobody there, only the device's facts and the provider's log */
	was.log_since = h.log_since;
	was.log_lines = h.log_lines;
	if (h.seats && !read && !h.user_id[0] &&
	    (memcmp(&was, &h, sizeof(h)) || r.action != PH_NONE))
		abort();
	/* no reader takes a value for another than phost does */
	was.heard = h.heard;
	if (zero_in_head(msg, len) &&
	    (memcmp(&was, &h, sizeof(h)) || r.action != PH_NONE || read ||
	     strncmp(r.text.p, "status=error\n", 13)))
		abort();
	/* while a sign-in the user pressed for goes on, only what names it is
	 * a word on it */
	if (h.opens_url && was.pressed && was.state == PH_SIGNING_IN &&
	    number(msg, len, "press=") != (long)was.press &&
	    (h.state != was.state || strcmp(h.text, was.text) ||
	     h.busy_since != was.busy_since || strcmp(h.url, was.url)))
		abort();
	/* over: what the provider begins itself is no press's */
	if (h.state != PH_SIGNING_IN && was.state == PH_SIGNING_IN && h.pressed)
		abort();
	/* what follows a Sign in before the last one changes nothing */
	if (h.opens_url && number(msg, len, "press=") >= 0 &&
	    number(msg, len, "press=") != (long)h.press && h.state != was.state)
		abort();
	/* a page to open: while signing in, one a press, for that press and in
	 * its time */
	if (h.url[0] && (h.state != PH_SIGNING_IN || !page_ok(h.url)))
		abort();
	if (h.url[0] && strcmp(h.url, was.url) &&
	    (!was.url_due || h.url_due || !h.opens_url ||
	     now - was.pressed > PH_BUSY_MS ||
	     number(msg, len, "press=") != (long)h.press))
		abort();

	/* the last user's tunnel stopped: not this one's to see */
	if (was.old_tunnel && r.action == PH_STOP && !was.reason[0] &&
	    !strcmp(h.reason, "signed-out"))
		abort();
	/* no start is prepared against the user's stop, or with no account */
	if (!strcmp(h.reason, "starting") &&
	    (h.held || h.state == PH_SIGNED_OUT || h.state == PH_REMOVING))
		abort();

	OUT(s, PH_STATUS_MAX);
	ph_status(&h, user, now, &s);
	if (h.seats && (!user || strcmp(user, h.user_id)) && s.len)
		abort();
	/* one line a value: a value never breaks the status's lines */
	if (s.failed || strchr(s.p, '\r') || strstr(s.p, "\n\n") ||
	    strstr(s.p, "\xe2\x80\xa8") || strstr(s.p, "\xc2\x85"))
		abort();

	/* the rules alone, on a NUL-ended copy */
	char *z = malloc(len + 1);
	if (!z)
		return 0;
	memcpy(z, msg, len);
	z[len] = '\0';
	/* the read's answer, with the bytes as names and codes: its body is
	 * one line a volume */
	if (read) {
		const struct ph_volume v[2] = { { z, 1, 1, 1, NULL },
						{ z, 0, 0, 0, z } };
		OUT(o, PH_READ_MAX);
		/* a restart, or phost's timeout, first now and then: the
		 * answer is dropped */
		OUT(ev, PH_MSG_MAX);
		if (len & 1)
			ph_restarted(&h);
		if (len & 2)
			ph_tick(&h, now + PH_READ_MS, &ev, &o);
		if (ev.failed || (ev.len && strncmp(ev.p, "ev=", 3)))
			abort();
		reset(&ev);
		if (o.failed || ((len & 3) && o.len && strncmp(o.p, "id=", 3)))
			abort();
		reset(&o);
		ph_read_done(&h, r.read, mode & 1 ? z : NULL, v, 2, &o);
		if ((len & 3) && o.len)
			abort();
		const char *b = strstr(o.p, "\n\n");
		if (o.failed || strchr(o.p, '\r') ||
		    (b && strstr(b + 2, "\n\n")))
			abort();
	}
	char out[300];
	size_t n = ph_clean(z, len, out, sizeof(out));
	if (n >= sizeof(out) || out[n] != '\0')
		abort();
	if (!shown_ok(out))
		abort();
	/* what is clean stays as it is */
	char again[300];
	if (ph_clean(out, n, again, sizeof(again)) != n ||
	    memcmp(out, again, n))
		abort();
	/* a page's address is in no log */
	ph_summary(msg, len, out, sizeof(out));
	if (strstr(out, "url=http"))
		abort();
	free(z);
	return 0;
}
