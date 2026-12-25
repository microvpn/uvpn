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
 * managed tunnel, facts it may have no right to read (PH_READ_DISK), and its
 * sign-in page opened where it cannot itself (opens_url).  phost decides what
 * it may have, keeps the account, says what the GUI shows of it
 * (docs/GUI-CONTRACT.md section 1), and writes the provider's events.  It
 * starts, stops and reads nothing itself: it tells the platform to (PH_START, PH_STOP, PH_READ_DISK).  No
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
#define PH_USER_ID 184 /* a seat's user, as the platform names one */
#define PH_HELD 8 /* with seats: the users whose stop is remembered */
#define PH_URL 2048 /* a sign-in page's address */
#define PH_BUSY_MS (2 * 60 * 1000ULL) /* signing-in, removing: then timeout */
#define PH_LOG_LINES 30 /* op=log: at most so many lines ... */
#define PH_LOG_MS 10000ULL /* ... in so long */
#define PH_VOLUMES 64 /* op=disk-encryption: at most so many volumes */
#define PH_READ_MS 30000ULL /* a read the platform never answered */

/* What the platform reads for the provider, which may have no right to:
 * flags of ph_host.reads */
#define PH_READS_DISK 1u /* op=disk-encryption */

/* The most a message phost writes can be, with its NUL: a buffer this
 * size always holds it */
#define PH_MSG_MAX 1024 /* a reply or an event */
#define PH_STATUS_MAX 4096 /* ph_status */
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
	int heard; /* it sent anything since it (re)started; with seats, an
		    * account-set for the user who is there */
	enum ph_account state;
	int enrolled;
	char user[PH_TEXT + 1], org[PH_TEXT + 1], error[33], text[PH_TEXT + 1];
	char url[PH_URL + 1]; /* signing in: the page the GUI opens */
	int url_due; /* the user pressed Sign in: one page may follow */
	uint64_t pressed; /* when they did, while that sign-in goes on and
			   * the provider knows of it; else 0 */
	uint64_t busy_since; /* signing-in or removing: when */
	char reason[33],
		reason_text[PH_TEXT + 1]; /* why the tunnel last went down */
	/* The user's last action was Disconnect, Sign out or Remove this
	 * device: tunnel-up, and tunnel-down reason=starting, are refused
	 * until the user's Connect or Sign in.  A restart of the provider
	 * keeps it; a new login session is a new ph_host.  With seats it is
	 * kept for each user (held_ids) */
	int held;
	int cancel_due; /* signing in timed out: the provider not told yet */
	/* with seats: a managed tunnel there still is was the last user's,
	 * and why it ends is not this one's to see */
	int old_tunnel;
	/* All above is the user's: ph_seat clears it.  What is below stays */
	uint64_t log_since; /* op=log: the window's start, and its lines */
	unsigned log_lines;
	/* The platform's, after ph_init: what it reads (PH_READS_*).  Any
	 * other read is answered ENOTSUP */
	unsigned reads;
	/* The platform's too: the GUI opens account-url.  Else account-set's
	 * url is answered ENOTSUP, and the provider opens its page itself */
	int opens_url;
	/* ph_init_seats: one provider for every user.  The seat's number, and
	 * its user, "" for nobody */
	int seats;
	uint32_t seat;
	char user_id[PH_USER_ID + 1];
	/* the users whose last action was a stop, the latest first */
	char held_ids[PH_HELD][PH_USER_ID + 1];
	int gone; /* no provider is connected (ph_gone) */
	uint32_t press; /* the number of the last Sign in */
	uint64_t read_since; /* a read under way: since when; 0 if none */
	uint32_t read_gen; /* its number, as the platform was given it */
	char read_id[33];
};

/* Once a host: a read under way for a host made anew is not told apart */
void ph_init(struct ph_host *h);
/* The provider (re)started, or connected again.  The user's hold stays; a
 * start it prepared (reason=starting) does not */
void ph_restarted(struct ph_host *h);

/* In place of ph_init, for a host whose one provider serves every user of the
 * device (PROVIDER.md, Seats).  Nobody is there and no provider is connected
 * yet.  The seats are numbered from @first: a random number, so that what a
 * provider kept from before the host restarted is not taken for a user of now */
void ph_init_seats(struct ph_host *h, uint32_t first);
/* The seat is now @user_id's, or nobody's (NULL or ""); the same user's new
 * login session is a change too.  All that was the last user's goes; what is
 * the platform's stays, and so does a read under way, as the provider is the
 * same one.  A user's stop is kept for when they are back, of the last PH_HELD
 * who made one.  Around it the platform, in this order:
 * - stops the managed tunnel, and drops a profile it has not started yet;
 * - sends what the last user pressed, which the provider must hear;
 * - calls this, and sends ph_event_seat, then ph_event_tunnel.
 * Until the last user's managed tunnel is down it is PH_SELF: it is the
 * provider's, and a tunnel-up for the new user replaces it.  Its end is no
 * news to the new user: phost shows no reason for it, until a tunnel-up of
 * theirs is taken.  From then on it is told of that one's alone.
 * 0 if @user_id cannot be one, too long or with a line break: nobody is there */
int ph_seat(struct ph_host *h, const char *user_id);
/* No provider is connected, until ph_restarted: for a provider that the
 * platform does not start itself.  Its tunnel goes on.  Presses but disconnect
 * are refused, and no event is written; an event the platform still has to send
 * is dropped, as the provider starts from anew */
void ph_gone(struct ph_host *h);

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
 * which holds keys) and of a url (it may hold a sign-in's secret) only the
 * size.  Into @out, @cap with its NUL */
void ph_summary(const char *msg, size_t len, char *out, size_t cap);

/* A provider's request: the reply (with the request's id=) in r->text.
 * @profile_error: the platform's check of a tunnel-up's profile (ph_body),
 * NULL if it may run.  For PH_READ_DISK r->text is empty: the reply comes
 * from ph_read_done.  @r needs no setting up, and no freeing */
void ph_request(struct ph_host *h, const char *msg, size_t len,
		const struct ph_tunnel *t, const char *profile_error,
		uint64_t now, struct ph_reply *r);

/* The user @user_id pressed @action in the GUI (GUI-CONTRACT.md section 2).
 * With seats it must be the one who is there, else ESTALE: the GUI of a user
 * switched away from still runs.  Without seats it is not looked at, and may
 * be NULL.  The actions: sign-in, cancel, connect, sign-out, remove-device,
 * disconnect; with no provider connected all but the last are refused.  The
 * GUI's reply in r->text, the provider's event in r->event, and PH_STOP for
 * disconnect, sign-out and remove-device, which hold the provider back until
 * the user's connect or sign-in.  For disconnect @t is the tunnel the platform
 * stopped for the user (PH_NOBODY if none); the provider is told if it was its
 * own, or if it prepares a start (reason=starting) */
void ph_press(struct ph_host *h, const char *user_id, const char *action,
	      const struct ph_tunnel *t, uint64_t now, struct ph_reply *r);

/* The managed tunnel failed: a start that failed, or a tunnel that ended
 * by itself.  Why, for the GUI, and the event for the provider in @ev
 * (PH_MSG_MAX).  The last user's (old_tunnel) is only down, with no why.
 * Not for a tunnel that a tunnel-up has replaced: phost cannot tell it from
 * the new one, and would show its why, which may be the last user's */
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
/* The seat as it is: after each ph_seat, and first of all to a provider that
 * (re)connected */
void ph_event_seat(const struct ph_host *h, struct ph_out *ev);

/* The GUI's fields for the user @user_id, whose GUI asks.  With seats nothing
 * is written for one who is not there: the platform says managed=other.
 * Without seats it is not looked at, and may be NULL.  Lines "key=value":
 * managed=1, the account (no-provider with none connected, starting until it
 * is heard from) and the tunnel's last reason.  Not tunnel-owner, which the platform knows.
 * phost's lines need PH_STATUS_MAX; the platform's own, before or after,
 * need room on top.  On failed, none of it is to be sent */
void ph_status(struct ph_host *h, const char *user_id, uint64_t now,
	       struct ph_out *out);

/* For tests and for the platform */
/* @s as one line of text into @out (@cap with its NUL): tabs and line breaks,
 * Unicode's too, as spaces; other controls, those of the text's direction and
 * what is not UTF-8 dropped; cut on a character.  Returns its length */
size_t ph_clean(const char *s, size_t n, char *out, size_t cap);
/* [a-z0-9-], 1 to 32 */
int ph_valid_code(const char *s);

#ifdef __cplusplus
}
#endif

#endif
