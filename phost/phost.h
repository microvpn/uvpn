/* SPDX-License-Identifier: MPL-2.0 */
/*
 * phost: the host's side of a provider.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 *
 * The rules a provider's host holds it to (docs/PROVIDER.md), with no
 * platform in them.  Tested on its own (test/phost_test.c,
 * test/fuzz/phost_fuzz.c).
 *
 * A provider asks its host for things: the account the GUI shows, the
 * managed tunnel, and facts it cannot read as the user (PH_READ_DISK); it
 * opens its own sign-in page.  phost decides what it may have, keeps the
 * account, says what the GUI shows of it (docs/GUI-CONTRACT.md section 1),
 * and writes the provider's events.  It starts, stops and reads nothing
 * itself: it tells the platform to (PH_START, PH_STOP, PH_READ_DISK).  No
 * threads, no clock (times are given: a monotonic clock in ms, never 0), no
 * allocation: it writes into the caller's buffers; every length bounded.
 * The platform holds one struct ph_host per provider, under its own lock.
 *
 * An in-tree interface for clients that build uvpn as a subproject
 * (dependency('uvpn-phost')): each pins a uvpn commit and follows its
 * changes; no stable API or ABI is promised.
 *
 * Messages are the provider protocol's: "key=value" lines, and for a
 * profile an empty line and the body, over the platform's transport (a
 * pipe on Windows).
 */
#ifndef PHOST_H
#define PHOST_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PH_TEXT 256 /* a shown text: a message, a name */
#define PH_BUSY_MS (2 * 60 * 1000ULL) /* signing-in, removing: then timeout */
#define PH_LOG_LINES 30 /* op=log: at most so many lines ... */
#define PH_LOG_MS 10000ULL /* ... in so long */
#define PH_VOLUMES 64 /* op=disk-encryption: at most so many volumes */
#define PH_READ_MS 30000ULL /* a read the platform never answered */

/* What the platform reads for the provider that it cannot as the user:
 * flags of ph_host.reads */
#define PH_READS_DISK 1u /* op=disk-encryption */

/* The most a message phost writes can be, with its NUL: a buffer this
 * size always holds it */
#define PH_MSG_MAX 1024 /* a reply or an event */
#define PH_STATUS_MAX 2048 /* ph_status */
#define PH_READ_MAX 24576 /* ph_read_done: PH_VOLUMES lines of a name each */

/* An output: text appended to the caller's buffer, NUL-ended.  One that
 * phost fills for the provider is one message: send it as one, if not
 * empty.  It points at the buffer, which the caller keeps alive */
struct ph_out {
	char *p;
	size_t len, cap;
	/* did not fit, a buffer under its PH_*_MAX: the text is cut, even
	 * within a line, so send nothing.  It stays set */
	int failed;
};
/* @o empty, writing into @buf of @cap bytes (at least 1) */
void ph_out_init(struct ph_out *o, char *buf, size_t cap);

/* The account, as account-set names it (on the wire: signed-out, ...) */
enum ph_account { PH_SIGNED_OUT, PH_SIGNING_IN, PH_SIGNED_IN, PH_REMOVING };

/* One provider's state, as the host keeps it.  Its fields are phost's */
struct ph_host {
	int heard; /* it sent anything since it (re)started */
	enum ph_account state;
	int enrolled;
	char user[PH_TEXT + 1], org[PH_TEXT + 1], error[33], text[PH_TEXT + 1];
	uint64_t busy_since; /* signing-in or removing: when */
	char reason[33],
		reason_text[PH_TEXT + 1]; /* why the tunnel last went down */
	/* The user's last action was Disconnect, Sign out or Remove this
	 * device: tunnel-up, and tunnel-down reason=starting, are refused
	 * until the user's Connect or Sign in.  A restart of the provider
	 * keeps it; a new login session is a new ph_host */
	int held;
	int cancel_due; /* signing in timed out: the provider not told yet */
	uint64_t log_since; /* op=log: the window's start, and its lines */
	unsigned log_lines;
	/* The platform's, after ph_init: what it reads (PH_READS_*).  Any
	 * other read is answered ENOTSUP */
	unsigned reads;
	uint64_t read_since; /* a read under way: since when; 0 if none */
	uint32_t read_gen; /* its number, as the platform was given it */
	char read_id[33];
};

/* Once a host: a read under way for a host made anew is not told apart */
void ph_init(struct ph_host *h);
/* The provider (re)started.  The user's hold stays; a start it prepared
 * (reason=starting) does not */
void ph_restarted(struct ph_host *h);

/* The tunnel, as the platform sees it */
enum ph_state { PH_DOWN, PH_CONNECTING, PH_UP };
enum ph_owner {
	PH_NOBODY, /* no tunnel at all */
	PH_SELF, /* the provider's own managed tunnel */
	PH_OTHER, /* anyone else's, or one its user connected by hand */
};
struct ph_tunnel {
	enum ph_state state; /* a tunnel on its way down is PH_DOWN, owned */
	enum ph_owner owner;
	int starting; /* the platform is starting one for the provider */
};

/* What the platform does after a request or a press */
enum ph_action {
	PH_NONE,
	PH_START, /* start the managed tunnel with the profile, or replace it */
	PH_STOP, /* stop it, and any start not made yet */
	PH_READ_DISK, /* read each fixed volume's encryption: ph_read_done */
};

/* A message held whole: p NUL-ended, failed as a ph_out's.  It points at
 * nothing, so a struct holding it may be copied or returned */
struct ph_msg {
	size_t len;
	int failed;
	char p[PH_MSG_MAX];
};

/* What a request or a press comes to.  Copied or returned it says the
 * same, but profile: valid only as long as the request is */
struct ph_reply {
	/* to the requester: the provider, or for a press the GUI */
	struct ph_msg text;
	/* for a press: to the provider, if anything (ph_event's) */
	struct ph_msg event;
	enum ph_action action;
	const char *profile; /* PH_START: into the request's own memory */
	size_t profile_len;
	/* op=log: the provider's line, for the platform's log; empty if none */
	char log[PH_TEXT + 1];
	uint32_t read; /* PH_READ_DISK: the read's number, for ph_read_done */
};

/* The body of a message, after its first empty line; none: length 0 */
void ph_body(const char *msg, size_t len, const char **body, size_t *n);

/* A message as one line for a log: its keys, and of a body (a profile,
 * which holds keys) only its size.  Into @out, @cap with its NUL */
void ph_summary(const char *msg, size_t len, char *out, size_t cap);

/* A provider's request: the reply (with the request's id=) in r->text.
 * @profile_error: the platform's check of a tunnel-up's profile (ph_body),
 * NULL if it may run.  For PH_READ_DISK r->text is empty: the reply comes
 * from ph_read_done.  @r needs no setting up, and no freeing */
void ph_request(struct ph_host *h, const char *msg, size_t len,
		const struct ph_tunnel *t, const char *profile_error,
		uint64_t now, struct ph_reply *r);

/* The user pressed @action in the GUI (GUI-CONTRACT.md section 2):
 * sign-in, cancel, connect, sign-out, remove-device, disconnect.  The
 * GUI's reply in r->text, the provider's event in r->event, and PH_STOP
 * for disconnect, sign-out and remove-device, which hold the provider back
 * until the user's connect or sign-in.  For disconnect @t is the tunnel
 * the platform stopped for the user (PH_NOBODY if none); the provider is
 * told if it was its own, or if it prepares a start (reason=starting) */
void ph_press(struct ph_host *h, const char *action, const struct ph_tunnel *t,
	      uint64_t now, struct ph_reply *r);

/* The managed tunnel failed: a start that failed, or a tunnel that ended
 * by itself.  Why, for the GUI, and the event for the provider in @ev
 * (PH_MSG_MAX) */
void ph_tunnel_failed(struct ph_host *h, const struct ph_tunnel *t,
		      const char *why, struct ph_out *ev);
/* A tunnel is up: the last reason goes */
void ph_tunnel_up(struct ph_host *h);

/* One volume as the platform read it */
struct ph_volume {
	const char *name; /* C:, a mount point */
	int system; /* the volume the system boots from */
	unsigned protection, conversion; /* the platform's own numbers */
	const char *error; /* not read: a code, [a-z0-9-]; NULL if read */
};

/* The platform's answer to PH_READ_DISK number @read: @err NULL with @n
 * volumes, or ENOTSUP, ETIMEDOUT or EIO.  The reply for the provider in
 * @out, empty, of PH_READ_MAX (a smaller one gets EIO for a long answer).
 * Nothing to send (@out's len 0) if the answer is no longer wanted: phost
 * answered itself (ph_tick), the provider restarted, or a newer read is
 * under way.
 *
 * Call it once a read, from wherever the read ends; an answer for a read
 * given up on is dropped.  A new PH_READ_DISK can come while the worker of
 * one given up on still runs, and phost cannot bound them: the platform
 * runs one worker at a time for each ph_host, and a new read waits for the
 * old worker, or takes its result, answering with the new read's number.
 * Names are cleaned and trimmed, a volume with none left out; past
 * PH_VOLUMES the reply says more=1 */
void ph_read_done(struct ph_host *h, uint32_t read, const char *err,
		  const struct ph_volume *v, size_t n, struct ph_out *out);

/* Now and then (a second or so): a sign-in that timed out tells the
 * provider to stop (ev=user action=cancel) in @ev, and a read with no
 * answer for PH_READ_MS is answered ETIMEDOUT in @reply.  Two messages, in
 * two empty buffers of PH_MSG_MAX: send each that is not empty */
void ph_tick(struct ph_host *h, uint64_t now, struct ph_out *ev,
	     struct ph_out *reply);

/* Events for the provider, appended to @ev, of PH_MSG_MAX if empty */
void ph_event_tunnel(const struct ph_tunnel *t, struct ph_out *ev);
void ph_event_shutdown(struct ph_out *ev);

/* The GUI's fields for the provider's user, appended as "key=value" lines:
 * managed=1, the account (starting until the provider is heard from) and
 * the tunnel's last reason.  Not tunnel-owner, which the platform knows.
 * phost's lines need PH_STATUS_MAX; the platform's own, before or after,
 * need room on top.  On failed, none of it is to be sent */
void ph_status(struct ph_host *h, uint64_t now, struct ph_out *out);

/* For tests and for the platform */
/* @s as one line of text into @out (@cap with its NUL): control characters
 * dropped, tabs and line breaks as spaces, cut on a UTF-8 character.
 * Returns its length */
size_t ph_clean(const char *s, size_t n, char *out, size_t cap);
/* [a-z0-9-], 1 to 32 */
int ph_valid_code(const char *s);

#ifdef __cplusplus
}
#endif

#endif
