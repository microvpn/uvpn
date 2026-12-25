/* SPDX-License-Identifier: MPL-2.0 */
/*
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#include "phost.h"

#include <stdio.h>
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

size_t ph_clean(const char *s, size_t n, char *out, size_t cap)
{
	size_t i, o = 0;
	if (!cap)
		return 0;
	for (i = 0; i < n && o + 1 < cap; i++) {
		unsigned char c = (unsigned char)s[i];
		if (c == '\t' || c == '\n' || c == '\r')
			c = ' ';
		else if (c < 0x20 || c == 0x7f)
			continue;
		out[o++] = (char)c;
	}
	/* cut: the last character goes whole if it was cut in two */
	if (i < n && o && ((unsigned char)s[i] & 0xc0) == 0x80) {
		while (o && ((unsigned char)out[o - 1] & 0xc0) == 0x80)
			o--;
		if (o)
			o--; /* its first byte */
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

void ph_init(struct ph_host *h)
{
	memset(h, 0, sizeof(*h));
	h->state = PH_SIGNED_OUT;
}

void ph_restarted(struct ph_host *h)
{
	h->heard = 0;
	/* a read under way is the old provider's: its answer is dropped */
	h->read_since = 0;
	/* so is a start it prepared */
	drop_start(h);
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
		drop_start(h);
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
		if (!t->starting &&
		    !(t->owner == PH_SELF && t->state != PH_DOWN))
			ph_tunnel_reason(h, "error", why);
		refused(r, "EINVAL", why);
		return;
	}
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

static void account_set(struct ph_host *h, const char *msg, size_t len,
			const struct ph_tunnel *t, uint64_t now,
			struct ph_reply *r)
{
	char name[16], enrolled[4], error[40];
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
	h->state = (enum ph_account)state;
	if (e)
		h->enrolled = !strcmp(enrolled, "1");
	copy(h->error, sizeof(h->error), error);
	text_of(msg, len, "user", h->user, sizeof(h->user));
	text_of(msg, len, "organisation", h->org, sizeof(h->org));
	/* a message: why it is signed out, or while signing in what to do
	 * (the provider opens the sign-in page itself) */
	h->text[0] = '\0';
	if (state == PH_SIGNED_OUT || state == PH_SIGNING_IN)
		text_of(msg, len, "message", h->text, sizeof(h->text));
	h->busy_since = waiting(h->state) ? now : 0;
	h->cancel_due = 0;
	/* signed out is disconnected: its tunnel goes, or the start it
	 * prepared */
	if (state == PH_SIGNED_OUT || state == PH_REMOVING) {
		if (t->owner == PH_SELF || t->starting) {
			ph_tunnel_reason(h, "signed-out", NULL);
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
	size_t n = ph_clean(msg, head, out, cap);
	while (n && out[n - 1] == ' ')
		out[--n] = '\0';
	if (blen)
		snprintf(out + n, cap - n, " (a profile, %zu bytes)", blen);
}

void ph_request(struct ph_host *h, const char *msg, size_t len,
		const struct ph_tunnel *t, const char *profile_error,
		uint64_t now, struct ph_reply *r)
{
	char op[32], id[34];
	reply_init(r);
	h->heard = 1;
	/* an id longer than 32 bytes cut would answer another request */
	get(msg, len, "id", id, sizeof(id));
	if (strlen(id) > 32) {
		refused(r, "EINVAL", "id: at most 32 bytes");
		return;
	}
	if (id[0])
		msg_kv(&r->text, "id", id);
	get(msg, len, "op", op, sizeof(op));
	if (!strcmp(op, "tunnel-up"))
		tunnel_up(h, msg, len, t, profile_error, r);
	else if (!strcmp(op, "tunnel-down"))
		tunnel_down(h, msg, len, t, r);
	else if (!strcmp(op, "account-set"))
		account_set(h, msg, len, t, now, r);
	else if (!strcmp(op, "log"))
		log_line(h, msg, len, now, r);
	else if (!strcmp(op, "disk-encryption"))
		read_disk(h, id, now, r);
	else
		refused(r, "ENOTSUP", "unknown op");
}

void ph_press(struct ph_host *h, const char *action, const struct ph_tunnel *t,
	      uint64_t now, struct ph_reply *r)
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
		if (!had && !strcmp(action, "disconnect")) {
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
	} else {
		if (!strcmp(action, "sign-in")) {
			h->state = PH_SIGNING_IN;
			h->cancel_due = 0; /* the last one's */
			h->error[0] = h->text[0] = '\0';
			h->busy_since = now;
		}
		h->held = 0;
	}
	msg_kv(&r->event, "ev", "user");
	msg_kv(&r->event, "action", action);
	ok(r);
}

void ph_tunnel_failed(struct ph_host *h, const struct ph_tunnel *t,
		      const char *why, struct ph_out *ev)
{
	ph_tunnel_reason(h, "error", why);
	ph_event_tunnel(t, ev);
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
		out_kv(ev, "ev", "user");
		out_kv(ev, "action", "cancel");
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

void ph_status(struct ph_host *h, uint64_t now, struct ph_out *out)
{
	out_kv(out, "managed", "1");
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
	if (h->reason[0]) {
		out_kv(out, "tunnel-reason", h->reason);
		if (h->reason_text[0])
			out_kv(out, "tunnel-text", h->reason_text);
	}
}
