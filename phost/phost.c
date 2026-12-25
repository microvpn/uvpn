/* SPDX-License-Identifier: MPL-2.0 */
/*
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#include "phost.h"

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* Output */

void ph_out_init(struct ph_out *o, char *buf, size_t cap)
{
	o->p = buf;
	o->cap = cap;
	o->len = 0;
	o->failed = 0;
	if (cap)
		buf[0] = '\0';
}

static void out_add(struct ph_out *o, const char *s, size_t n)
{
	if (o->failed)
		return;
	if (!o->cap || n >= o->cap - o->len) {
		o->failed = 1;
		return;
	}
	memcpy(o->p + o->len, s, n);
	o->len += n;
	o->p[o->len] = '\0';
}

/* key=value and a line break.  Values here are cleaned or checked, so hold
 * no line break; any is dropped all the same */
static void out_kv(struct ph_out *o, const char *key, const char *value)
{
	out_add(o, key, strlen(key));
	out_add(o, "=", 1);
	for (const char *v = value; *v; v++)
		if (*v != '\n' && *v != '\r')
			out_add(o, v, 1);
	out_add(o, "\n", 1);
}

static void reply_init(struct ph_reply *r)
{
	memset(r, 0, sizeof(*r));
}

/* key=value appended to @m, through a ph_out over it for the call */
static void msg_kv(struct ph_msg *m, const char *key, const char *value)
{
	struct ph_out o = { m->p, m->len, sizeof(m->p), m->failed };

	out_kv(&o, key, value);
	m->len = o.len;
	m->failed = o.failed;
}

static void ok(struct ph_reply *r)
{
	msg_kv(&r->text, "status", "ok");
}

/* @why may be the platform's (a profile check): one line, cut, as any
 * shown text, so that a reply fits in PH_MSG_MAX */
static void refused(struct ph_reply *r, const char *err, const char *why)
{
	char msg[PH_TEXT + 1];
	ph_clean(why, strlen(why), msg, sizeof(msg));
	msg_kv(&r->text, "status", "error");
	msg_kv(&r->text, "errno", err);
	msg_kv(&r->text, "message", msg);
}

/* ------------------------------------------------------------------ */
/* Input */

/* The value of @key, before any body, into @out: 1 if there; 0 if not.
 * Cut to fit, which only a text is (a check refuses a cut code: it is
 * given room for the longest valid one and a byte more) */
static int get(const char *msg, size_t len, const char *key, char *out,
	       size_t cap)
{
	size_t klen = strlen(key), pos = 0;
	out[0] = '\0';
	while (pos < len) {
		const char *nl = memchr(msg + pos, '\n', len - pos);
		size_t end = nl ? (size_t)(nl - msg) : len, line = end - pos;
		if (line && msg[end - 1] == '\r')
			line--;
		if (!line)
			return 0; /* the body starts */
		if (line > klen && !memcmp(msg + pos, key, klen) &&
		    msg[pos + klen] == '=') {
			size_t n = line - klen - 1;
			if (n >= cap)
				n = cap - 1;
			memcpy(out, msg + pos + klen + 1, n);
			out[n] = '\0';
			return 1;
		}
		pos = end + 1;
	}
	return 0;
}

void ph_body(const char *msg, size_t len, const char **p, size_t *n)
{
	*p = NULL;
	*n = 0;
	size_t pos = 0;
	while (pos < len) {
		const char *nl = memchr(msg + pos, '\n', len - pos);
		if (!nl)
			return;
		size_t end = (size_t)(nl - msg);
		if (end == pos || (end == pos + 1 && msg[pos] == '\r')) {
			*p = nl + 1;
			*n = len - (end + 1);
			return;
		}
		pos = end + 1;
	}
}

/* The wire's names of phost's enums, in their order */
static const char *const account_names[] = { "signed-out", "signing-in",
					     "signed-in", "removing", NULL };
static const char *const state_names[] = { "down", "connecting", "up" };
static const char *const owner_names[] = { "none", "self", "other" };

/* @s's place in the NULL-ended @set; -1 if not there */
static int find(const char *s, const char *const *set)
{
	for (int i = 0; set[i]; i++)
		if (!strcmp(s, set[i]))
			return i;
	return -1;
}

static void copy(char *dst, size_t cap, const char *src)
{
	snprintf(dst, cap, "%s", src);
}

/* ------------------------------------------------------------------ */
/* The rules */

/* The character at @s, of @n bytes left: its length, 0 if it is not UTF-8
 * (a stray or missing byte, a longer form than needed, a surrogate) */
static size_t utf8(const char *s, size_t n, uint32_t *ch)
{
	static const uint32_t least[] = { 0, 0, 0x80, 0x800, 0x10000 };
	const unsigned char *u = (const unsigned char *)s;
	size_t len = u[0] < 0x80	   ? 1 :
		     (u[0] & 0xe0) == 0xc0 ? 2 :
		     (u[0] & 0xf0) == 0xe0 ? 3 :
		     (u[0] & 0xf8) == 0xf0 ? 4 :
					     0;
	if (!len || len > n)
		return 0;
	*ch = len == 1 ? u[0] : u[0] & (0x7fu >> len);
	for (size_t i = 1; i < len; i++) {
		if ((u[i] & 0xc0) != 0x80)
			return 0;
		*ch = *ch << 6 | (u[i] & 0x3f);
	}
	if (*ch < least[len] || *ch > 0x10ffff ||
	    (*ch >= 0xd800 && *ch <= 0xdfff))
		return 0;
	return len;
}

size_t ph_clean(const char *s, size_t n, char *out, size_t cap)
{
	size_t o = 0, len;
	if (!cap)
		return 0;
	for (size_t i = 0; i < n; i += len) {
		uint32_t c = 0;
		len = utf8(s + i, n - i, &c);
		if (!len) {
			len = 1; /* no character: dropped */
			continue;
		}
		/* what breaks a line, Unicode's own too */
		int space = c == '\t' || c == '\n' || c == '\r' || c == 0x85 ||
			    c == 0x2028 || c == 0x2029;
		/* controls, and those that turn the text around them */
		if (!space && (c < 0x20 || (c >= 0x7f && c <= 0x9f) ||
			       c == 0x61c || c == 0x200e || c == 0x200f ||
			       (c >= 0x202a && c <= 0x202e) ||
			       (c >= 0x2066 && c <= 0x2069)))
			continue;
		if (o + (space ? 1 : len) >= cap)
			break; /* cut, the last character whole */
		if (space) {
			out[o++] = ' ';
		} else {
			memcpy(out + o, s + i, len);
			o += len;
		}
	}
	out[o] = '\0';
	return o;
}

int ph_valid_code(const char *s)
{
	size_t n = strlen(s);
	if (!n || n > 32)
		return 0;
	for (; *s; s++)
		if (!(*s >= 'a' && *s <= 'z') && !(*s >= '0' && *s <= '9') &&
		    *s != '-')
			return 0;
	return 1;
}

/* ------------------------------------------------------------------ */
/* The state */

/* why the tunnel last went down, for the GUI; NULL: no reason (it is up) */
static void ph_tunnel_reason(struct ph_host *h, const char *reason,
			     const char *message);

/* the provider prepares a start: its tunnel-down said reason=starting */
static int preparing(const struct ph_host *h)
{
	return !strcmp(h->reason, "starting");
}

/* that start is given up; any other reason stays */
static void drop_start(struct ph_host *h)
{
	if (preparing(h))
		ph_tunnel_reason(h, NULL, NULL);
}

/* the sign-in is over: its page goes, and no other may come */
static void drop_url(struct ph_host *h)
{
	h->url[0] = '\0';
	h->url_due = 0;
}

void ph_init(struct ph_host *h)
{
	memset(h, 0, sizeof(*h));
	h->state = PH_SIGNED_OUT;
}

void ph_restarted(struct ph_host *h)
{
	h->heard = 0;
	h->gone = 0;
	/* a read under way is the old provider's: its answer is dropped */
	h->read_since = 0;
	/* so is a start it prepared, and the page of a sign-in it began */
	drop_start(h);
	drop_url(h);
	h->pressed = 0; /* it was not told of it */
}

void ph_gone(struct ph_host *h)
{
	ph_restarted(h);
	h->gone = 1;
}

void ph_init_seats(struct ph_host *h, uint32_t first)
{
	ph_init(h);
	h->seats = 1;
	h->seat = first;
	h->gone = 1;
}

/* who is there, on a host with seats, is @user_id */
static int is_there(const struct ph_host *h, const char *user_id)
{
	return user_id && h->user_id[0] && !strcmp(h->user_id, user_id);
}

/* The seat's user leaves: whether the hold is on is kept for them */
static void keep_hold(struct ph_host *h)
{
	int i = 0;

	while (i < PH_HELD - 1 && strcmp(h->held_ids[i], h->user_id))
		i++;
	/* theirs, or the oldest, goes; the ones before it move down */
	if (h->held) {
		memmove(h->held_ids[1], h->held_ids[0],
			(size_t)i * sizeof(h->held_ids[0]));
		memcpy(h->held_ids[0], h->user_id, sizeof(h->held_ids[0]));
	} else if (!strcmp(h->held_ids[i], h->user_id)) {
		memmove(h->held_ids[i], h->held_ids[i + 1],
			(size_t)(PH_HELD - 1 - i) * sizeof(h->held_ids[0]));
		memset(h->held_ids[PH_HELD - 1], 0, sizeof(h->held_ids[0]));
	}
}

int ph_seat(struct ph_host *h, const char *user_id)
{
	char id[PH_USER_ID + 1] = "";
	int fits = 1;

	/* cut, or with a line break dropped, it would name another user */
	if (user_id &&
	    (strlen(user_id) > PH_USER_ID || strpbrk(user_id, "\r\n")))
		fits = 0;
	else if (user_id)
		copy(id, sizeof(id), user_id);
	if (h->user_id[0])
		keep_hold(h);
	/* the user's part, as ph_init leaves it */
	memset(h, 0, offsetof(struct ph_host, log_since));
	h->state = PH_SIGNED_OUT;
	h->old_tunnel = 1;
	h->seats = 1;
	h->seat++; /* round past the last */
	memset(h->user_id, 0, sizeof(h->user_id));
	copy(h->user_id, sizeof(h->user_id), id);
	for (int i = 0; id[0] && i < PH_HELD; i++)
		if (!strcmp(h->held_ids[i], id))
			h->held = 1;
	return fits;
}

/* signing-in and removing wait for the provider, for PH_BUSY_MS at most */
static int waiting(enum ph_account s)
{
	return s == PH_SIGNING_IN || s == PH_REMOVING;
}

static void expire(struct ph_host *h, uint64_t now)
{
	if (h->busy_since && now > h->busy_since &&
	    now - h->busy_since > PH_BUSY_MS && waiting(h->state)) {
		/* the provider is told to stop signing in (ph_tick) */
		h->cancel_due = h->state == PH_SIGNING_IN;
		h->state = PH_SIGNED_OUT;
		copy(h->error, sizeof(h->error), "timeout");
		h->text[0] = '\0';
		h->busy_since = 0;
		h->pressed = 0;
		drop_start(h);
		drop_url(h);
	}
}

/* A shown text of the message: one line, cut */
static void text_of(const char *msg, size_t len, const char *key, char *out,
		    size_t cap)
{
	char raw[PH_TEXT * 2];
	get(msg, len, key, raw, sizeof(raw));
	ph_clean(raw, strlen(raw), out, cap);
}

/* tunnel-up: start the managed tunnel, or replace the provider's own */
static void tunnel_up(struct ph_host *h, const char *msg, size_t len,
		      const struct ph_tunnel *t, const char *profile_error,
		      struct ph_reply *r)
{
	const char *profile;
	size_t plen;
	ph_body(msg, len, &profile, &plen);
	/* the user's stop holds until the user connects or signs in, and
	 * keeps its reason */
	if (h->held) {
		refused(r, "EPERM", "the user stopped the tunnel");
		return;
	}
	/* another tunnel ends a start prepared: the provider can neither
	 * make it nor say why not */
	if (t->owner == PH_OTHER) {
		drop_start(h);
		refused(r, "EBUSY", "another tunnel is up");
		return;
	}
	/* a profile that cannot run: the GUI says why, unless a tunnel of
	 * the provider's, or a start, goes on */
	if (!plen || profile_error) {
		const char *why = plen ? profile_error : "no profile";
		if (!t->starting && (h->old_tunnel || !(t->owner == PH_SELF &&
							t->state != PH_DOWN)))
			ph_tunnel_reason(h, "error", why);
		refused(r, "EINVAL", why);
		return;
	}
	h->old_tunnel = 0; /* from here on it is this user's */
	r->action = PH_START;
	r->profile = profile;
	r->profile_len = plen;
	ok(r);
}

/* tunnel-down: the provider stops its tunnel and stays signed in, saying
 * why (its controller suspended the user, say).  No hold: its own
 * tunnel-up brings the tunnel back when the controller allows it */
static void tunnel_down(struct ph_host *h, const char *msg, size_t len,
			const struct ph_tunnel *t, struct ph_reply *r)
{
	char reason[40], text[PH_TEXT + 1];
	get(msg, len, "reason", reason, sizeof(reason));
	/* user and signed-out are the host's own reasons */
	if (!ph_valid_code(reason) || !strcmp(reason, "user") ||
	    !strcmp(reason, "signed-out")) {
		refused(r, "EINVAL", "reason: a code of the provider's");
		return;
	}
	/* a start is not prepared against the user's stop, which keeps its
	 * reason, nor with no account to start it for */
	if (!strcmp(reason, "starting")) {
		if (h->held) {
			refused(r, "EPERM", "the user stopped the tunnel");
			return;
		}
		if (h->state == PH_SIGNED_OUT || h->state == PH_REMOVING) {
			refused(r, "EINVAL", "starting: not signed in");
			return;
		}
	}
	if (t->owner == PH_OTHER && !t->starting) {
		drop_start(h);
		refused(r, "EBUSY", "another tunnel is up");
		return;
	}
	text_of(msg, len, "message", text, sizeof(text));
	ph_tunnel_reason(h, reason, text[0] ? text : NULL);
	if (t->owner == PH_SELF || t->starting)
		r->action = PH_STOP;
	ok(r);
}

/* @prefix, in any case, at the start of @s: its length, or 0 */
static size_t begins(const char *s, const char *prefix)
{
	size_t i;
	for (i = 0; prefix[i]; i++)
		if ((s[i] >= 'A' && s[i] <= 'Z' ? s[i] + 32 : s[i]) !=
		    prefix[i])
			return 0;
	return i;
}

#define LOWER "abcdefghijklmnopqrstuvwxyz"
#define UPPER "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
#define DIGIT "0123456789"

/* four decimal numbers, as an address is written */
static int ipv4(const char *s, size_t n)
{
	int dots = 0;
	for (size_t i = 0;; dots++) {
		unsigned v = 0;
		size_t d = 0;
		for (; i < n && d < 3 && s[i] >= '0' && s[i] <= '9'; i++, d++)
			v = v * 10 + (unsigned)(s[i] - '0');
		if (!d || v > 255 || (d > 1 && s[i - d] == '0'))
			return 0;
		if (i == n)
			return dots == 3;
		if (s[i++] != '.')
			return 0;
	}
}

/* A name, or an IPv4 address, as a browser itself would write it: it makes
 * capitals small (paypaI.com is paypai.com), and takes a name whose last label
 * is a number for an address (2130706433 is 127.0.0.1) */
static int valid_host(const char *s, size_t n)
{
	size_t label = 0;

	if (!n || n > 253)
		return 0;
	for (size_t i = 0; i <= n; i++) {
		if (i < n && s[i] != '.')
			continue;
		/* empty, or punycode of nothing */
		if (i == label || (i - label == 4 && begins(s + label, "xn--")))
			return 0;
		if (i < n)
			label = i + 1;
	}
	/* a number, 0x7f too */
	size_t digits = strspn(s + label, DIGIT);
	if (label + digits >= n)
		return ipv4(s, n);
	return strncmp(s + label, "0x", 2) ||
	       label + 2 + strspn(s + label + 2, DIGIT "abcdef") < n;
}

/* A page the GUI may open: https, or http of a listener on this device by its
 * address (a name may lead elsewhere).  The GUI shows the host and port, and
 * they must be where the browser goes, written its way: a plain host, no
 * user@, a port only if it is not the scheme's own, and only the characters of
 * RFC 3986.  Of IPv6 only this device's: one address has many spellings */
static int valid_url(const char *s)
{
	static const char here4[] = "127.0.0.1", here6[] = "[::1]";
	size_t n, i = begins(s, "https://");
	int http = !i;

	if (strlen(s) > PH_URL)
		return 0;
	if (http && !(i = begins(s, "http://")))
		return 0;
	s += i;
	if (!strncmp(s, here6, sizeof(here6) - 1)) {
		n = sizeof(here6) - 1;
	} else {
		n = strspn(s, LOWER DIGIT "-._");
		if (!valid_host(s, n))
			return 0;
		if (http && (n != sizeof(here4) - 1 || memcmp(s, here4, n)))
			return 0;
	}
	s += n;
	if (*s == ':') {
		n = strspn(s + 1, DIGIT);
		if (!n || n > 5 || s[1] == '0')
			return 0;
		long port = strtol(s + 1, NULL, 10);
		if (port > 65535 || port == (http ? 80 : 443))
			return 0;
		s += n + 1;
	}
	if (*s && !strchr("/?#", *s))
		return 0;
	return !s[strspn(s, LOWER UPPER DIGIT "-._~:/?#[]@!$&'()*+,;=%")];
}

static void account_set(struct ph_host *h, const char *msg, size_t len,
			const struct ph_tunnel *t, uint64_t now,
			struct ph_reply *r)
{
	char name[16], enrolled[4], error[40], url[PH_URL + 2];
	char press[12], last[12]; /* 10 digits, and a byte to see an 11th */
	get(msg, len, "state", name, sizeof(name));
	int state = find(name, account_names);
	if (state < 0) {
		refused(r, "EINVAL",
			"state: signed-out, signing-in, signed-in or removing");
		return;
	}
	int e = get(msg, len, "enrolled", enrolled, sizeof(enrolled));
	if (e && strcmp(enrolled, "0") && strcmp(enrolled, "1")) {
		refused(r, "EINVAL", "enrolled: 0 or 1");
		return;
	}
	if (get(msg, len, "error", error, sizeof(error)) &&
	    (state != PH_SIGNED_OUT || !ph_valid_code(error))) {
		refused(r, "EINVAL", "error: a code, with signed-out only");
		return;
	}
	/* it names the Sign in it follows, where that is told: a late word on
	 * one the user gave up does not end, or answer, the next */
	int named = h->opens_url &&
		    get(msg, len, "press", press, sizeof(press));
	snprintf(last, sizeof(last), "%lu", (unsigned long)h->press);
	if (named && strcmp(press, last)) {
		refused(r, "ESTALE", "press: Sign in was pressed since");
		return;
	}
	/* nor does one that does not say which it follows */
	if (h->pressed && h->state == PH_SIGNING_IN && !named) {
		refused(r, "EINVAL", "press: which Sign in it follows");
		return;
	}
	if (get(msg, len, "url", url, sizeof(url))) {
		if (!h->opens_url) {
			refused(r, "ENOTSUP", "url: open the page yourself");
			return;
		}
		if (state != PH_SIGNING_IN || !valid_url(url)) {
			refused(r, "EINVAL",
				"url: https://, or http:// on 127.0.0.1, while signing in");
			return;
		}
		if (!named) {
			refused(r, "EINVAL", "url: with the press it follows");
			return;
		}
		/* the GUI asks the user about each: no more than they pressed
		 * for, and while they wait.  The same one again is no news */
		if (strcmp(url, h->url)) {
			if (!h->url_due || (now > h->pressed &&
					    now - h->pressed > PH_BUSY_MS)) {
				refused(r, "EPERM", "url: one a Sign in");
				return;
			}
			copy(h->url, sizeof(h->url), url);
			h->url_due = 0;
		}
	}
	if (state != PH_SIGNING_IN) {
		drop_url(h);
		h->pressed = 0;
	}
	h->heard = 1;
	h->state = (enum ph_account)state;
	if (e)
		h->enrolled = !strcmp(enrolled, "1");
	copy(h->error, sizeof(h->error), error);
	text_of(msg, len, "user", h->user, sizeof(h->user));
	text_of(msg, len, "organisation", h->org, sizeof(h->org));
	/* a message: why it is signed out, or while signing in what to do */
	h->text[0] = '\0';
	if (state == PH_SIGNED_OUT || state == PH_SIGNING_IN)
		text_of(msg, len, "message", h->text, sizeof(h->text));
	h->busy_since = waiting(h->state) ? now : 0;
	h->cancel_due = 0;
	/* signed out is disconnected: its tunnel goes, or the start it
	 * prepared */
	if (state == PH_SIGNED_OUT || state == PH_REMOVING) {
		if (t->owner == PH_SELF || t->starting) {
			ph_tunnel_reason(h, h->old_tunnel ? NULL : "signed-out",
					 NULL);
			r->action = PH_STOP;
		} else {
			drop_start(h);
		}
	}
	ok(r);
}

/* log: a line of the provider's own, for the platform's log; a few at a
 * time, so that it cannot flood it */
static void log_line(struct ph_host *h, const char *msg, size_t len,
		     uint64_t now, struct ph_reply *r)
{
	if (!h->log_since || now < h->log_since ||
	    now - h->log_since >= PH_LOG_MS) {
		h->log_since = now ? now : 1;
		h->log_lines = 0;
	}
	if (h->log_lines >= PH_LOG_LINES) {
		refused(r, "EAGAIN", "too many log lines");
		return;
	}
	text_of(msg, len, "text", r->log, sizeof(r->log));
	if (!r->log[0]) {
		refused(r, "EINVAL", "no text");
		return;
	}
	h->log_lines++;
	ok(r);
}

/* disk-encryption: the platform reads it, and answers with ph_read_done */
static void read_disk(struct ph_host *h, const char *id, uint64_t now,
		      struct ph_reply *r)
{
	if (!(h->reads & PH_READS_DISK)) {
		refused(r, "ENOTSUP", "not read on this platform");
		return;
	}
	/* the reply comes later: only its id says what it answers */
	if (!id[0]) {
		refused(r, "EINVAL", "no id");
		return;
	}
	if (h->read_since) {
		refused(r, "EBUSY", "a read is under way");
		return;
	}
	h->read_since = now ? now : 1;
	if (!++h->read_gen) /* 0 is never a read's */
		h->read_gen = 1;
	r->read = h->read_gen;
	copy(h->read_id, sizeof(h->read_id), id);
	/* the reply is ph_read_done's */
	memset(&r->text, 0, sizeof(r->text));
	r->action = PH_READ_DISK;
}

/* a read's errors, and their messages, in this order */
enum { READ_NOTSUP, READ_TIMEDOUT, READ_IO };
static const char *const read_errs[] = { "ENOTSUP", "ETIMEDOUT", "EIO", NULL };
static const char *const read_whys[] = { "not read on this platform",
					 "the read took too long",
					 "the read failed" };

static void read_answer(const struct ph_host *h, int err, struct ph_out *out)
{
	out_kv(out, "id", h->read_id);
	out_kv(out, "status", "error");
	out_kv(out, "errno", read_errs[err]);
	out_kv(out, "message", read_whys[err]);
}

/* @s cleaned, without spaces at either end; its length */
static size_t clean_name(const char *s, char *out, size_t cap)
{
	size_t n = ph_clean(s ? s : "", s ? strlen(s) : 0, out, cap), i = 0;
	while (n && out[n - 1] == ' ')
		out[--n] = '\0';
	while (out[i] == ' ')
		i++;
	memmove(out, out + i, n - i + 1);
	return n - i;
}

/* @v[i] as a line, the name last (it takes the rest of the line, spaces
 * too); 0 if it has no name */
static int volume_line(const struct ph_volume *v, struct ph_out *out)
{
	char name[PH_TEXT + 1], line[64];
	if (!clean_name(v->name, name, sizeof(name)))
		return 0;
	if (!out)
		return 1;
	const char *e = v->error;
	int sys = !!v->system;
	if (e)
		snprintf(line, sizeof(line), "system=%d error=%s volume=", sys,
			 ph_valid_code(e) ? e : "unreadable");
	else
		snprintf(line, sizeof(line),
			 "system=%d protection=%u conversion=%u volume=", sys,
			 v->protection, v->conversion);
	out_add(out, line, strlen(line));
	out_add(out, name, strlen(name));
	out_add(out, "\n", 1);
	return 1;
}

void ph_read_done(struct ph_host *h, uint32_t read, const char *err,
		  const struct ph_volume *v, size_t n, struct ph_out *out)
{
	if (!h->read_since || read != h->read_gen)
		return;
	h->read_since = 0;
	if (err || (n && !v)) {
		int i = err ? find(err, read_errs) : -1;
		read_answer(h, i < 0 ? READ_IO : i, out);
		return;
	}
	/* more=1 comes before the lines: count the named ones first */
	size_t named = 0;
	for (size_t i = 0; i < n && named <= PH_VOLUMES; i++)
		named += volume_line(&v[i], NULL);
	out_kv(out, "id", h->read_id);
	out_kv(out, "status", "ok");
	if (named > PH_VOLUMES)
		out_kv(out, "more", "1");
	out_add(out, "\n", 1);
	for (size_t i = 0, lines = 0; i < n && lines < PH_VOLUMES; i++)
		lines += volume_line(&v[i], out);
	/* a buffer under PH_READ_MAX: a short answer all the same */
	if (out->failed) {
		ph_out_init(out, out->p, out->cap);
		read_answer(h, READ_IO, out);
	}
}

void ph_summary(const char *msg, size_t len, char *out, size_t cap)
{
	const char *body;
	size_t blen, head;
	ph_body(msg, len, &body, &blen);
	head = blen ? (size_t)(body - msg) : len;
	if (!cap)
		return;
	size_t n = 0;
	out[0] = '\0';
	for (size_t pos = 0, line; pos < head; pos += line) {
		const char *p = msg + pos, *nl = memchr(p, '\n', head - pos);
		line = nl ? (size_t)(nl - p) + 1 : head - pos;
		char *shown = out + n;
		n += ph_clean(p, line, shown, cap - n);
		/* account-set's, and the GUI's status.  Looked for in what is
		 * shown, anywhere: a malformed line may come to have it */
		const char *url = strstr(shown, "url=");
		if (url) {
			size_t key = 0, v = line;
			for (size_t i = 4; i <= line && !key; i++)
				if (!memcmp(p + i - 4, "url=", 4))
					key = i;
			while (v > key &&
			       (p[v - 1] == '\n' || p[v - 1] == '\r'))
				v--;
			char size[32];
			snprintf(size, sizeof(size), "(%zu bytes) ", v - key);
			n = (size_t)(url - out) + 4;
			n += ph_clean(size, strlen(size), out + n, cap - n);
		}
	}
	while (n && out[n - 1] == ' ')
		out[--n] = '\0';
	if (blen)
		snprintf(out + n, cap - n, " (a profile, %zu bytes)", blen);
}

/* On a host with seats: is the message the user's who is there now?  One
 * the provider sent before it heard of a change is the last user's */
static int of_seat(const struct ph_host *h, const char *msg, size_t len)
{
	char seat[12], now[12]; /* 10 digits, and a byte to see an 11th */

	get(msg, len, "seat", seat, sizeof(seat));
	snprintf(now, sizeof(now), "%lu", (unsigned long)h->seat);
	return !strcmp(seat, now);
}

static void add_seat(const struct ph_host *h, struct ph_out *ev)
{
	char seat[12];

	snprintf(seat, sizeof(seat), "%lu", (unsigned long)h->seat);
	out_kv(ev, "seat", seat);
}

void ph_request(struct ph_host *h, const char *msg, size_t len,
		const struct ph_tunnel *t, const char *profile_error,
		uint64_t now, struct ph_reply *r)
{
	static const char *const ops[] = { "tunnel-up",	      "tunnel-down",
					   "account-set",     "log",
					   "disk-encryption", NULL };
	char op[32], id[34];
	reply_init(r);
	/* with seats only an account-set is an answer for the new user: before
	 * it there is no account to show */
	if (!h->seats)
		h->heard = 1;
	/* a key's value would end there for phost, not for another reader; an
	 * id's too, so the reply has none */
	const char *body;
	size_t blen;
	ph_body(msg, len, &body, &blen);
	if (memchr(msg, 0, body ? (size_t)(body - msg) : len)) {
		refused(r, "EINVAL", "a zero byte");
		return;
	}
	/* an id longer than 32 bytes cut would answer another request */
	get(msg, len, "id", id, sizeof(id));
	if (strlen(id) > 32) {
		refused(r, "EINVAL", "id: at most 32 bytes");
		return;
	}
	if (id[0])
		msg_kv(&r->text, "id", id);
	get(msg, len, "op", op, sizeof(op));
	if (find(op, ops) < 0) {
		refused(r, "ENOTSUP", "unknown op");
		return;
	}
	/* a fact of the device's, not of its user's: no seat needed */
	if (!strcmp(op, "disk-encryption")) {
		read_disk(h, id, now, r);
		return;
	}
	/* a line for the log may be the provider's own, with nobody there */
	if (h->seats &&
	    (!of_seat(h, msg, len) || (!h->user_id[0] && strcmp(op, "log")))) {
		refused(r, "ESTALE", "seat: not who is there now");
		return;
	}
	if (!strcmp(op, "tunnel-up"))
		tunnel_up(h, msg, len, t, profile_error, r);
	else if (!strcmp(op, "tunnel-down"))
		tunnel_down(h, msg, len, t, r);
	else if (!strcmp(op, "account-set"))
		account_set(h, msg, len, t, now, r);
	else
		log_line(h, msg, len, now, r);
}

/* It names its seat: a late one must not unenroll the next user */
static void event_user(const struct ph_host *h, const char *action,
		       struct ph_out *ev)
{
	out_kv(ev, "ev", "user");
	out_kv(ev, "action", action);
	if (h->opens_url && !strcmp(action, "sign-in")) {
		char press[12];
		snprintf(press, sizeof(press), "%lu", (unsigned long)h->press);
		out_kv(ev, "press", press);
	}
	if (h->seats)
		add_seat(h, ev);
}

void ph_press(struct ph_host *h, const char *user_id, const char *action,
	      const struct ph_tunnel *t, uint64_t now, struct ph_reply *r)
{
	static const char *const actions[] = {
		"sign-in",	 "cancel",     "connect", "sign-out",
		"remove-device", "disconnect", NULL
	};
	reply_init(r);
	if (find(action, actions) < 0) {
		refused(r, "EINVAL", "unknown command");
		return;
	}
	if (h->seats && !is_there(h, user_id)) {
		refused(r, "ESTALE", "not who is there now");
		return;
	}
	/* the provider would not hear of it, and then say the account as it
	 * was: only the disconnect is the host's alone */
	if (h->gone && strcmp(action, "disconnect")) {
		refused(r, "EAGAIN", "no provider is connected");
		return;
	}
	int stop = !strcmp(action, "sign-out") ||
		   !strcmp(action, "remove-device") ||
		   !strcmp(action, "disconnect");
	/* something of the provider's to stop: a start it prepares too */
	int had = t->owner == PH_SELF || t->starting || preparing(h);
	if (stop) {
		/* the user can always stop it, provider or not, and it stays
		 * stopped until the user's connect or sign-in */
		h->held = 1;
		if (!strcmp(action, "remove-device")) {
			h->state = PH_REMOVING;
			h->busy_since = now;
		} else if (!strcmp(action, "sign-out")) {
			/* signed out now, whatever the provider says or not */
			h->state = PH_SIGNED_OUT;
			h->error[0] = h->text[0] = '\0';
			h->busy_since = 0;
		}
		if (strcmp(action, "disconnect")) {
			drop_url(h);
			h->pressed = 0;
		}
		if (had)
			ph_tunnel_reason(h,
					 strcmp(action, "disconnect") ?
						 "signed-out" :
						 "user",
					 NULL);
		r->action = PH_STOP;
		/* the user's disconnect of another tunnel holds the provider
		 * back too (it must not start one at once); the provider is
		 * not told, as nothing of its own stopped */
		if (!strcmp(action, "disconnect") && (!had || h->gone)) {
			ok(r);
			return;
		}
	} else if (!h->heard) {
		refused(r, "EAGAIN", "the provider is starting");
		return;
	} else if (!strcmp(action, "connect") && t->owner != PH_NOBODY) {
		refused(r, "EBUSY", "a tunnel is up: disconnect first");
		return;
	} else if (!strcmp(action, "cancel")) {
		/* passed on: the provider stops signing in */
		drop_url(h);
	} else {
		if (!strcmp(action, "sign-in")) {
			h->state = PH_SIGNING_IN;
			h->error[0] = h->text[0] = h->url[0] = '\0';
			h->url_due = 1;
			h->pressed = h->opens_url ? now : 0;
			h->press++;
			h->cancel_due = 0; /* the last one's */
			h->busy_since = now;
		}
		h->held = 0;
	}
	struct ph_out ev;
	ph_out_init(&ev, r->event.p, sizeof(r->event.p));
	event_user(h, action, &ev);
	r->event.len = ev.len;
	r->event.failed = ev.failed;
	ok(r);
}

void ph_tunnel_failed(struct ph_host *h, const struct ph_tunnel *t,
		      const char *why, struct ph_out *ev)
{
	ph_event_tunnel(t, ev);
	if (h->old_tunnel)
		return;
	ph_tunnel_reason(h, "error", why);
	if (h->reason_text[0])
		out_kv(ev, "error", h->reason_text);
}

void ph_tunnel_up(struct ph_host *h)
{
	ph_tunnel_reason(h, NULL, NULL);
}

void ph_tick(struct ph_host *h, uint64_t now, struct ph_out *ev,
	     struct ph_out *reply)
{
	expire(h, now);
	if (h->cancel_due) {
		h->cancel_due = 0;
		if (!h->gone)
			event_user(h, "cancel", ev);
	}
	/* a platform that never answers holds no read for ever.  A @reply
	 * under PH_MSG_MAX loses the answer, as holding the read would hold
	 * EBUSY for ever */
	if (h->read_since && now > h->read_since &&
	    now - h->read_since >= PH_READ_MS) {
		read_answer(h, READ_TIMEDOUT, reply);
		h->read_since = 0;
	}
}

void ph_event_tunnel(const struct ph_tunnel *t, struct ph_out *ev)
{
	out_kv(ev, "ev", "tunnel");
	out_kv(ev, "state", state_names[t->state]);
	out_kv(ev, "owner", owner_names[t->owner]);
}

void ph_event_shutdown(struct ph_out *ev)
{
	out_kv(ev, "ev", "shutdown");
}

void ph_event_seat(const struct ph_host *h, struct ph_out *ev)
{
	out_kv(ev, "ev", "seat");
	add_seat(h, ev);
	if (h->user_id[0])
		out_kv(ev, "user-id", h->user_id);
}

static void ph_tunnel_reason(struct ph_host *h, const char *reason,
			     const char *message)
{
	h->reason[0] = h->reason_text[0] = '\0';
	if (!reason)
		return;
	copy(h->reason, sizeof(h->reason), reason);
	if (message)
		ph_clean(message, strlen(message), h->reason_text,
			 sizeof(h->reason_text));
}

void ph_status(struct ph_host *h, const char *user_id, uint64_t now,
	       struct ph_out *out)
{
	if (h->seats && !is_there(h, user_id))
		return;
	out_kv(out, "managed", "1");
	if (h->gone) {
		out_kv(out, "account", "no-provider");
		return;
	}
	if (!h->heard) {
		out_kv(out, "account", "starting");
		return;
	}
	expire(h, now);
	int signed_out = h->state == PH_SIGNED_OUT;
	int texted = signed_out || h->state == PH_SIGNING_IN;
	out_kv(out, "account", account_names[h->state]);
	if (h->enrolled)
		out_kv(out, "account-enrolled", "1");
	if (h->user[0])
		out_kv(out, "account-user", h->user);
	if (h->org[0])
		out_kv(out, "account-org", h->org);
	if (signed_out && h->error[0])
		out_kv(out, "account-error", h->error);
	if (texted && h->text[0])
		out_kv(out, "account-text", h->text);
	if (h->state == PH_SIGNING_IN && h->url[0])
		out_kv(out, "account-url", h->url);
	if (h->reason[0]) {
		out_kv(out, "tunnel-reason", h->reason);
		if (h->reason_text[0])
			out_kv(out, "tunnel-text", h->reason_text);
	}
}
