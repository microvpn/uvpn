/* SPDX-License-Identifier: MPL-2.0 */
/*
 * phost, the host's side of a provider: its rules and its protocol.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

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

static int g_checks, g_failed;

#define CHECK(cond)                                                            \
	do {                                                                   \
		g_checks++;                                                    \
		if (!(cond)) {                                                 \
			g_failed++;                                            \
			fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, \
				__LINE__, #cond);                              \
		}                                                              \
	} while (0)

static const struct ph_tunnel DOWN = { PH_DOWN, PH_NOBODY, 0 };
static const struct ph_tunnel UP = { PH_UP, PH_SELF, 0 };
static const struct ph_tunnel OTHER = { PH_UP, PH_OTHER, 0 };
static const struct ph_tunnel STARTING = { PH_DOWN, PH_NOBODY, 1 };

/* the last reply, event and status, as text */
static char g_reply[4096], g_event[4096], g_status[PH_STATUS_MAX];
static struct ph_reply g_r;

/* the platform's check: a profile that starts "bad" may not run */
static const char *check_profile(const char *msg)
{
	const char *p;
	size_t n;
	ph_body(msg, strlen(msg), &p, &n);
	return n >= 4 && !memcmp(p, "bad\n", 4) ? "a bad profile" : NULL;
}

/* g_r's texts into g_reply and g_event; its errno returned ("" if ok) */
static const char *took(void)
{
	static char err[32];
	snprintf(g_reply, sizeof(g_reply), "%s", g_r.text.p);
	snprintf(g_event, sizeof(g_event), "%s", g_r.event.p);
	const char *e = strstr(g_reply, "errno=");
	err[0] = '\0';
	if (e) {
		size_t n = strcspn(e + 6, "\n");
		if (n >= sizeof(err))
			n = sizeof(err) - 1;
		memcpy(err, e + 6, n);
		err[n] = '\0';
	}
	return err;
}

/* the user's press of @action, with the tunnel @t */
static const char *press(struct ph_host *h, const char *action,
			 const struct ph_tunnel *t, uint64_t now)
{
	ph_press(h, h->user_id, action, t, now, &g_r);
	return took();
}

/* @msg as a request; the reply in g_reply, its errno returned ("" if ok) */
static const char *req(struct ph_host *h, const char *msg,
		       const struct ph_tunnel *t, uint64_t now)
{
	ph_request(h, msg, strlen(msg), t, check_profile(msg), now, &g_r);
	return took();
}

static const char *status(struct ph_host *h, uint64_t now)
{
	OUT(o, PH_STATUS_MAX);
	ph_status(h, h->user_id, now, &o);
	snprintf(g_status, sizeof(g_status), "%s", o.p);
	return g_status;
}

static int has(const char *text, const char *line)
{
	return strstr(text, line) != NULL;
}

static const char TUNNEL[] = "op=tunnel-up\nid=1\n\nremote x\n";

static void test_rules(void)
{
	/* text: one line, no controls */
	char out[64];
	ph_clean("a\tb\x01"
		 "c\nd\r",
		 9, out, sizeof(out));
	CHECK(!strcmp(out, "a bc d "));
	/* cut on a character: room for 3 bytes keeps one e-acute, not one and
	 * a half */
	ph_clean("\xc3\xa9\xc3\xa9", 4, out, 4);
	CHECK(!strcmp(out, "\xc3\xa9"));
	ph_clean("ab\xe2\x82\xac", 5, out, 4);
	CHECK(!strcmp(out, "ab"));
	/* Unicode's line breaks and controls: no GUI may see a new line */
	char uni[32];
	ph_clean("a\xe2\x80\xa8"
		 "b\xe2\x80\xa9"
		 "c\xc2\x85"
		 "d\xc2\x9b"
		 "e\xc2\xa0\xe2\x80\xa6",
		 20, uni, sizeof(uni));
	CHECK(!strcmp(uni, "a b c de\xc2\xa0\xe2\x80\xa6"));
	/* nor what turns the text around, or is no UTF-8: a stray byte, a
	 * longer form than needed, a surrogate, past the last, cut */
	ph_clean("a\xd8\x9c\xe2\x80\x8e\xe2\x80\x8f", 9, uni, sizeof(uni));
	CHECK(!strcmp(uni, "a"));
	ph_clean("a\xe2\x80\xae"
		 "b\xe2\x81\xa6"
		 "c\x85"
		 "d\xc0\xaf"
		 "e\xe0\x80\xaf"
		 "f",
		 18, uni, sizeof(uni));
	CHECK(!strcmp(uni, "abcdef"));
	ph_clean("a\xed\xa0\x80"
		 "b\xf4\x90\x80\x80"
		 "c\xf8"
		 "d\xf0\x9f\x98\x80\xe2\x80",
		 18, uni, sizeof(uni));
	CHECK(!strcmp(uni, "abcd\xf0\x9f\x98\x80"));
	ph_clean("abc", 3, out, 4);
	CHECK(!strcmp(out, "abc"));
	char none[1] = { 'x' };
	CHECK(ph_clean("abc", 3, none, 0) == 0 && none[0] == 'x');

	CHECK(ph_valid_code("network-down") && !ph_valid_code("Net") &&
	      !ph_valid_code("") &&
	      !ph_valid_code("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
}

static void test_tunnel(void)
{
	struct ph_host h;
	ph_init(&h);
	uint64_t t = 1000;
	CHECK(has(status(&h, t), "managed=1\naccount=starting\n"));

	/* anything heard ends "starting"; an unknown op is refused */
	CHECK(!strcmp(req(&h, "op=hello\n", &DOWN, t), "ENOTSUP"));
	CHECK(has(status(&h, t), "account=signed-out\n"));

	/* a start: the profile, for the platform */
	CHECK(!strcmp(req(&h, TUNNEL, &DOWN, t), "") &&
	      g_r.action == PH_START && g_r.profile_len == 9 &&
	      !memcmp(g_r.profile, "remote x\n", 9));
	/* over its own tunnel: a start too, which replaces it */
	CHECK(!strcmp(req(&h, TUNNEL, &UP, t), "") && g_r.action == PH_START);
	/* never over anyone else's */
	CHECK(!strcmp(req(&h, TUNNEL, &OTHER, t), "EBUSY") &&
	      g_r.action == PH_NONE);
	/* the profile: there, and as the platform allows */
	/* ... and a refused one shows why */
	CHECK(!strcmp(req(&h, "op=tunnel-up\n", &DOWN, t), "EINVAL") &&
	      has(g_reply, "message=no profile\n"));
	CHECK(!strcmp(req(&h, "op=tunnel-up\n\nbad\n", &DOWN, t), "EINVAL") &&
	      has(g_reply, "message=a bad profile\n"));
	CHECK(has(status(&h, t),
		  "tunnel-reason=error\ntunnel-text=a bad profile\n"));
	ph_tunnel_up(&h);
	CHECK(!has(status(&h, t), "tunnel-reason"));
	/* tunnel-down: stopped, signed in still, why shown, and no hold */
	CHECK(!strcmp(req(&h, "op=account-set\nstate=signed-in\n", &UP, t),
		      "") &&
	      g_r.action == PH_NONE);
	CHECK(!strcmp(req(&h,
			  "op=tunnel-down\nreason=suspended\nmessage=Paused\tby IT\n",
			  &UP, t),
		      "") &&
	      g_r.action == PH_STOP);
	CHECK(has(status(&h, t), "account=signed-in\n") &&
	      has(g_status,
		  "tunnel-reason=suspended\ntunnel-text=Paused by IT\n"));
	CHECK(!strcmp(req(&h, TUNNEL, &DOWN, t), "") && g_r.action == PH_START);
	/* a start not made yet goes too; with no tunnel, only the reason */
	CHECK(!strcmp(req(&h, "op=tunnel-down\nreason=posture\n", &STARTING, t),
		      "") &&
	      g_r.action == PH_STOP);
	CHECK(!strcmp(req(&h, "op=tunnel-down\nreason=suspended\n", &DOWN, t),
		      "") &&
	      g_r.action == PH_NONE &&
	      has(status(&h, t), "tunnel-reason=suspended\n") &&
	      !has(g_status, "tunnel-text"));
	/* never anyone else's; the host's own reasons and no code refused */
	CHECK(!strcmp(req(&h, "op=tunnel-down\nreason=suspended\n", &OTHER, t),
		      "EBUSY") &&
	      g_r.action == PH_NONE);
	CHECK(!strcmp(req(&h, "op=tunnel-down\nreason=user\n", &UP, t),
		      "EINVAL") &&
	      g_r.action == PH_NONE);
	CHECK(!strcmp(req(&h, "op=tunnel-down\nreason=signed-out\n", &UP, t),
		      "EINVAL"));
	CHECK(!strcmp(req(&h, "op=tunnel-down\n", &UP, t), "EINVAL"));
	CHECK(!strcmp(req(&h, "op=tunnel-down\nreason=Bad\n", &UP, t),
		      "EINVAL"));
	ph_tunnel_up(&h);
	CHECK(!strcmp(req(&h,
			  "op=account-set\nstate=signed-out\nerror=revoked\n",
			  &UP, t),
		      "") &&
	      g_r.action == PH_STOP);
	CHECK(has(status(&h, t), "account-error=revoked\n") &&
	      has(g_status, "tunnel-reason=signed-out\n"));
	/* ... a start not made yet too; with no tunnel of its own, nothing */
	CHECK(!strcmp(req(&h, "op=account-set\nstate=removing\n", &STARTING, t),
		      "") &&
	      g_r.action == PH_STOP);
	CHECK(!strcmp(req(&h, "op=account-set\nstate=signed-out\n", &OTHER, t),
		      "") &&
	      g_r.action == PH_NONE);
	CHECK(!strcmp(req(&h, "op=account-set\nstate=signed-in\n", &UP, t),
		      "") &&
	      g_r.action == PH_NONE);
	/* a tunnel that failed: why, for the GUI, and the provider's event */
	OUT(ev, PH_MSG_MAX);
	ph_tunnel_failed(&h, &DOWN, "no\nroute", &ev);
	CHECK(has(status(&h, t),
		  "tunnel-reason=error\ntunnel-text=no route\n"));
	CHECK(!strcmp(ev.p,
		      "ev=tunnel\nstate=down\nowner=none\nerror=no route\n"));
	reset(&ev);
	ph_event_tunnel(&UP, &ev);
	CHECK(!strcmp(ev.p, "ev=tunnel\nstate=up\nowner=self\n"));
	reset(&ev);
	ph_event_shutdown(&ev);
	CHECK(!strcmp(ev.p, "ev=shutdown\n"));
	reset(&ev);

	/* a reply carries its request's id */
	req(&h, "op=account-set\nid=42\nstate=signed-in\n", &DOWN, t);
	CHECK(!strncmp(g_reply, "id=42\nstatus=ok\n", 16));
}

static void test_hold(void)
{
	struct ph_host h;
	ph_init(&h);
	uint64_t t = 1000;

	/* the provider may sign out, and start again: nothing held */
	req(&h, "op=account-set\nstate=signed-out\n", &UP, t);
	CHECK(!h.held && !strcmp(req(&h, TUNNEL, &DOWN, t), ""));

	/* the user's Disconnect: none is taken */
	press(&h, "disconnect", &DOWN, t);
	CHECK(h.held && !strcmp(req(&h, TUNNEL, &DOWN, t), "EPERM") &&
	      has(g_reply, "message=the user stopped the tunnel\n") &&
	      g_r.action == PH_NONE);
	/* until Connect, or Sign in */
	press(&h, "connect", &DOWN, t);
	CHECK(!strcmp(req(&h, TUNNEL, &DOWN, t), ""));
	press(&h, "disconnect", &DOWN, t);
	press(&h, "sign-in", &DOWN, t);
	CHECK(!strcmp(req(&h, TUNNEL, &DOWN, t), ""));

	/* Sign out and Remove this device: the same */
	press(&h, "sign-out", &DOWN, t);
	CHECK(!strcmp(req(&h, TUNNEL, &DOWN, t), "EPERM"));
	press(&h, "sign-in", &DOWN, t);
	press(&h, "remove-device", &DOWN, t);
	CHECK(!strcmp(req(&h, TUNNEL, &DOWN, t), "EPERM"));

	/* a restart of the provider keeps it; cancel leaves it */
	ph_restarted(&h);
	press(&h, "cancel", &DOWN, t);
	CHECK(h.held && !strcmp(req(&h, TUNNEL, &DOWN, t), "EPERM"));
}

static void test_account(void)
{
	struct ph_host h;
	ph_init(&h);
	uint64_t t = 1000;

	CHECK(!strcmp(req(&h, "op=account-set\nstate=lost\n", &DOWN, t),
		      "EINVAL"));
	CHECK(!strcmp(req(&h, "op=account-set\nstate=signed-in\nerror=x\n",
			  &DOWN, t),
		      "EINVAL"));
	CHECK(!strcmp(req(&h, "op=account-set\nstate=signed-out\nerror=Bad!\n",
			  &DOWN, t),
		      "EINVAL"));
	CHECK(!strcmp(req(&h, "op=account-set\nstate=signed-in\nenrolled=2\n",
			  &DOWN, t),
		      "EINVAL"));
	CHECK(!strcmp(
		req(&h,
		    "op=account-set\nstate=signed-in\nenrolled=1\nuser=ann\x07\n"
		    "organisation=Example\n",
		    &DOWN, t),
		""));
	status(&h, t);
	CHECK(has(g_status,
		  "account=signed-in\naccount-enrolled=1\naccount-user=ann\n"
		  "account-org=Example\n"));
	/* a message and an error with signed-out; a message with signing-in */
	req(&h,
	    "op=account-set\nstate=signed-out\nerror=network\nmessage=no\troute\n",
	    &DOWN, t);
	CHECK(has(status(&h, t),
		  "account-error=network\naccount-text=no route\n") &&
	      has(g_status, "account-enrolled=1\n"));

	/* sign-in: signing in, and timeout after 2 minutes of nothing */
	press(&h, "sign-in", &DOWN, t);
	CHECK(has(status(&h, t), "account=signing-in\n") &&
	      !has(g_status, "account-error"));
	CHECK(has(status(&h, t + PH_BUSY_MS + 1), "account=signed-out\n") &&
	      has(g_status, "account-error=timeout\n"));
	/* ... and the provider is told to stop, once */
	OUT(ev, PH_MSG_MAX);
	OUT(rep, PH_MSG_MAX);
	ph_tick(&h, t + PH_BUSY_MS + 2, &ev, &rep);
	CHECK(!strcmp(ev.p, "ev=user\naction=cancel\n"));
	reset(&ev);
	ph_tick(&h, t + PH_BUSY_MS + 3, &ev, &rep);
	CHECK(!ev.len && !rep.len);
	/* a word from the provider ends the wait; while signing in it may say
	 * what to do, as it opens the page itself */
	press(&h, "sign-in", &DOWN, t);
	req(&h,
	    "op=account-set\nstate=signing-in\nmessage=Continue in your browser.\n",
	    &DOWN, t + PH_BUSY_MS);
	CHECK(has(status(&h, t + PH_BUSY_MS + 2),
		  "account=signing-in\naccount-enrolled=1\n"
		  "account-text=Continue in your browser.\n"));
	/* signed in: no message */
	req(&h, "op=account-set\nstate=signed-in\nmessage=hi\n", &DOWN,
	    t + PH_BUSY_MS);
	CHECK(!has(status(&h, t + PH_BUSY_MS), "account-text"));
	/* remove-device: removing, until the provider says */
	press(&h, "remove-device", &DOWN, t);
	CHECK(has(status(&h, t), "account=removing\n"));
	/* a clock gone back expires nothing */
	CHECK(has(status(&h, t - 1), "account=removing\n"));

	/* a restart: starting again until it is heard from */
	ph_restarted(&h);
	CHECK(has(status(&h, t), "account=starting\n") &&
	      !has(g_status, "account-user"));
}

/* Framing, limits, a status that grows */
static void test_edges(void)
{
	struct ph_host h;
	ph_init(&h);
	uint64_t t = 1000;

	/* CRLF lines; a key only in the body is not a key */
	CHECK(!strcmp(req(&h, "op=account-set\r\nstate=signed-in\r\n", &DOWN,
			  t),
		      ""));
	CHECK(!strcmp(req(&h, "op=account-set\n\nstate=signed-in\n", &DOWN, t),
		      "EINVAL"));
	CHECK(!strcmp(req(&h, "op=tunnel-up\r\n\r\nremote x\n", &DOWN, t),
		      "") &&
	      g_r.profile_len == 9);
	/* no final line break, no body */
	CHECK(!strcmp(req(&h, "op=tunnel-up", &DOWN, t), "EINVAL"));

	/* long texts: each cut to 256, and the status grows past its first
	 * buffer */
	char msg[2100];
	int n = snprintf(msg, sizeof(msg),
			 "op=account-set\nstate=signing-in\nuser=");
	memset(msg + n, 'u', 600);
	n += 600;
	n += snprintf(msg + n, sizeof(msg) - (size_t)n, "\norganisation=");
	memset(msg + n, 'o', 600);
	n += 600;
	n += snprintf(msg + n, sizeof(msg) - (size_t)n, "\nmessage=");
	memset(msg + n, 'm', 600);
	n += 600;
	memcpy(msg + n, "\n", 2);
	CHECK(!strcmp(req(&h, msg, &DOWN, t), "") &&
	      strlen(h.user) == PH_TEXT && strlen(h.org) == PH_TEXT &&
	      strlen(h.text) == PH_TEXT);
	OUT(o, PH_STATUS_MAX);
	ph_status(&h, NULL, t, &o);
	CHECK(!o.failed && o.len > 3 * PH_TEXT &&
	      strstr(o.p, "account-user=uuuu") &&
	      strstr(o.p, "account-org=oooo") &&
	      strstr(o.p, "account-text=mmmm"));
}

/* What the user's presses do: the GUI's answer, the provider's event, a stop */
static void test_presses(void)
{
	struct ph_host h;
	ph_init(&h);
	uint64_t t = 1000;

	CHECK(!strcmp(press(&h, "jump", &DOWN, t), "EINVAL") && !g_event[0]);
	/* before the provider is heard from: only the stops */
	CHECK(!strcmp(press(&h, "sign-in", &DOWN, t), "EAGAIN") &&
	      !g_event[0] &&
	      has(g_reply, "message=the provider is starting\n"));
	/* sign-out and remove-device reach it all the same, and stop */
	CHECK(!strcmp(press(&h, "remove-device", &STARTING, t), "") &&
	      g_r.action == PH_STOP &&
	      !strcmp(g_event, "ev=user\naction=remove-device\n"));
	CHECK(has(status(&h, t), "account=starting\n"));
	req(&h, "op=account-set\nstate=signed-out\n", &DOWN, t);

	/* passed on: sign-in, cancel, connect */
	CHECK(!strcmp(press(&h, "sign-in", &DOWN, t), "") &&
	      g_r.action == PH_NONE &&
	      !strcmp(g_event, "ev=user\naction=sign-in\n"));
	CHECK(!strcmp(press(&h, "cancel", &DOWN, t), "") &&
	      !strcmp(g_event, "ev=user\naction=cancel\n"));
	/* connect with a tunnel up, anyone's: disconnect first */
	CHECK(!strcmp(press(&h, "connect", &OTHER, t), "EBUSY") && !g_event[0]);
	CHECK(!strcmp(press(&h, "connect", &DOWN, t), "") &&
	      !strcmp(g_event, "ev=user\naction=connect\n"));

	/* the stops: the reason shown when its tunnel was up or starting */
	CHECK(!strcmp(press(&h, "sign-out", &UP, t), "") &&
	      g_r.action == PH_STOP &&
	      !strcmp(g_event, "ev=user\naction=sign-out\n"));
	/* signed out at once, whatever the provider says or not */
	CHECK(has(status(&h, t), "account=signed-out\n"));
	CHECK(has(status(&h, t), "tunnel-reason=signed-out\n"));
	press(&h, "connect", &DOWN, t);
	CHECK(!strcmp(press(&h, "disconnect", &UP, t), "") &&
	      g_r.action == PH_STOP &&
	      !strcmp(g_event, "ev=user\naction=disconnect\n"));
	CHECK(has(status(&h, t), "tunnel-reason=user\n"));
	press(&h, "connect", &DOWN, t);
	CHECK(!strcmp(press(&h, "disconnect", &STARTING, t), "") &&
	      !strcmp(g_event, "ev=user\naction=disconnect\n"));
	/* a disconnect of nothing of its own: held, but not its business */
	press(&h, "connect", &DOWN, t);
	ph_tunnel_up(&h);
	CHECK(!strcmp(press(&h, "disconnect", &DOWN, t), "") &&
	      g_r.action == PH_STOP && !g_event[0] && h.held &&
	      !has(status(&h, t), "tunnel-reason"));
}

/* a provider that prepares a start, with no tunnel up */
static void prepare(struct ph_host *h)
{
	ph_init(h);
	req(h, "op=account-set\nstate=signed-in\n", &DOWN, 1000);
	CHECK(!strcmp(req(h,
			  "op=tunnel-down\nreason=starting\n"
			  "message=Checking\n",
			  &DOWN, 1000),
		      "") &&
	      g_r.action == PH_NONE);
	CHECK(has(status(h, 1000),
		  "tunnel-reason=starting\ntunnel-text=Checking\n"));
}

/* a sign-in that timed out is not told to stop once there is another */
static void test_late_cancel(void)
{
	struct ph_host h;

	ph_init(&h);
	req(&h, "op=account-set\nstate=signed-out\n", &DOWN, 1000);
	press(&h, "sign-in", &DOWN, 1000);
	CHECK(has(status(&h, 1001 + PH_BUSY_MS), "account-error=timeout"));
	press(&h, "sign-in", &DOWN, 1002 + PH_BUSY_MS);
	OUT(ev, PH_MSG_MAX);
	OUT(reply, PH_MSG_MAX);
	ph_tick(&h, 1003 + PH_BUSY_MS, &ev, &reply);
	CHECK(!ev.len && has(status(&h, 1003 + PH_BUSY_MS), "signing-in"));
}

/* tunnel-down reason=starting: the user can stop it; what ends it */
static void test_starting(void)
{
	struct ph_host h;
	uint64_t t = 1000;

	/* the user's Disconnect reaches the provider, and holds */
	prepare(&h);
	CHECK(!strcmp(press(&h, "disconnect", &DOWN, t), "") &&
	      g_r.action == PH_STOP &&
	      !strcmp(g_event, "ev=user\naction=disconnect\n"));
	CHECK(has(status(&h, t), "tunnel-reason=user\n") &&
	      !has(g_status, "tunnel-text"));
	CHECK(!strcmp(req(&h, TUNNEL, &DOWN, t), "EPERM"));
	/* once: a second one stops nothing of the provider's */
	CHECK(!strcmp(press(&h, "disconnect", &DOWN, t), "") && !g_event[0]);
	CHECK(!strcmp(press(&h, "connect", &DOWN, t), "") && !h.held);
	CHECK(!strcmp(req(&h, TUNNEL, &DOWN, t), "") && g_r.action == PH_START);

	/* another reason is no start: the provider is not told */
	req(&h, "op=tunnel-down\nreason=posture\n", &DOWN, t);
	CHECK(!strcmp(press(&h, "disconnect", &DOWN, t), "") && !g_event[0] &&
	      h.held && has(status(&h, t), "tunnel-reason=posture\n"));

	/* the tunnel up, or failed; another reason */
	prepare(&h);
	ph_tunnel_up(&h);
	CHECK(!has(status(&h, t), "tunnel-reason"));
	prepare(&h);
	OUT(ev, PH_MSG_MAX);
	ph_tunnel_failed(&h, &DOWN, "no route", &ev);
	CHECK(has(status(&h, t),
		  "tunnel-reason=error\ntunnel-text=no route\n"));
	prepare(&h);
	req(&h, "op=tunnel-down\nreason=posture\n", &DOWN, t);
	CHECK(has(status(&h, t), "tunnel-reason=posture\n") &&
	      !has(g_status, "tunnel-text"));

	/* a profile that cannot run: its reason instead */
	prepare(&h);
	CHECK(!strcmp(req(&h, "op=tunnel-up\n\nbad\n", &DOWN, t), "EINVAL") &&
	      g_r.action == PH_NONE);
	CHECK(has(status(&h, t),
		  "tunnel-reason=error\ntunnel-text=a bad profile\n"));
	/* ... but not while the platform starts one: that start goes on */
	prepare(&h);
	req(&h, TUNNEL, &DOWN, t);
	CHECK(!strcmp(req(&h, "op=tunnel-up\n\nbad\n", &STARTING, t),
		      "EINVAL") &&
	      g_r.action == PH_NONE &&
	      has(status(&h, t), "tunnel-reason=starting\n"));

	/* the user's other stops */
	static const char *const stops[] = { "sign-out", "remove-device" };
	for (int i = 0; i < 2; i++) {
		prepare(&h);
		CHECK(!strcmp(press(&h, stops[i], &DOWN, t), "") &&
		      has(g_event, stops[i]));
		CHECK(has(status(&h, t), "tunnel-reason=signed-out\n"));
	}

	/* the account gone, or the provider restarted: no reason left, and
	 * no other reason touched */
	static const char *const gone[] = {
		"op=account-set\nstate=signed-out\n",
		"op=account-set\nstate=removing\n", NULL
	};
	for (int i = 0; i < 3; i++) {
		for (int other = 0; other < 2; other++) {
			prepare(&h);
			if (other)
				req(&h, "op=tunnel-down\nreason=posture\n",
				    &DOWN, t);
			if (gone[i]) {
				CHECK(!strcmp(req(&h, gone[i], &DOWN, t), "") &&
				      g_r.action == PH_NONE);
			} else {
				ph_restarted(&h);
				req(&h, "op=hello\n", &DOWN, t);
			}
			CHECK(has(status(&h, t), "tunnel-reason") == other &&
			      !has(g_status, "tunnel-text"));
		}
	}
	/* signing in timed out: the same */
	for (int other = 0; other < 2; other++) {
		prepare(&h);
		req(&h, "op=account-set\nstate=signing-in\n", &DOWN, t);
		if (other)
			req(&h, "op=tunnel-down\nreason=posture\n", &DOWN, t);
		CHECK(has(status(&h, t + PH_BUSY_MS), "tunnel-reason="));
		CHECK(has(status(&h, t + PH_BUSY_MS + 1),
			  "account-error=timeout\n") &&
		      has(g_status, "tunnel-reason=posture\n") == other &&
		      !has(g_status, "tunnel-reason=starting"));
	}
	/* another tunnel up: refused, and the start is over */
	static const char *const busied[] = {
		TUNNEL, "op=tunnel-down\nreason=posture\n",
		"op=tunnel-down\nreason=starting\n"
	};
	for (int i = 0; i < 3; i++) {
		prepare(&h);
		CHECK(!strcmp(req(&h, busied[i], &OTHER, t), "EBUSY") &&
		      !has(status(&h, t), "tunnel-reason"));
	}
	/* ... until then a Disconnect of it is the provider's business */
	prepare(&h);
	press(&h, "disconnect", &OTHER, t);
	CHECK(!strcmp(g_event, "ev=user\naction=disconnect\n") &&
	      has(status(&h, t), "tunnel-reason=user\n"));
	/* the hold of that Disconnect outlives a restart */
	ph_restarted(&h);
	CHECK(h.held && !strcmp(req(&h, TUNNEL, &DOWN, t), "EPERM"));

	/* Connect meanwhile is passed on, and the start goes on */
	prepare(&h);
	CHECK(!strcmp(press(&h, "connect", &DOWN, t), "") &&
	      !strcmp(g_event, "ev=user\naction=connect\n") &&
	      has(status(&h, t), "tunnel-reason=starting\n"));
	/* as any tunnel-down, it stops a tunnel that is up */
	CHECK(!strcmp(req(&h, "op=tunnel-down\nreason=starting\n", &UP, t),
		      "") &&
	      g_r.action == PH_STOP);
	/* an account still signed in keeps it */
	prepare(&h);
	req(&h, "op=account-set\nstate=signed-in\n", &DOWN, t);
	CHECK(has(status(&h, t), "tunnel-reason=starting\n"));
}

/* reason=starting with no account to start for: refused */
static void test_starting_account(void)
{
	static const char START[] = "op=tunnel-down\nreason=starting\n";
	static const char *const none[] = {
		"op=account-set\nstate=signed-out\n",
		"op=account-set\nstate=removing\n"
	};
	struct ph_host h;
	uint64_t t = 1000;

	for (int i = 0; i < 2; i++) {
		for (int other = 0; other < 2; other++) {
			ph_init(&h);
			if (other)
				req(&h, "op=tunnel-down\nreason=posture\n",
				    &DOWN, t);
			req(&h, none[i], &DOWN, t);
			CHECK(!strcmp(req(&h, START, &DOWN, t), "EINVAL") &&
			      g_r.action == PH_NONE);
			/* the reason is as it was */
			CHECK(has(status(&h, t), "tunnel-reason=posture\n") ==
				      other &&
			      !has(g_status, "tunnel-reason=starting"));
		}
	}
	/* the hold is the first to refuse */
	press(&h, "disconnect", &DOWN, t);
	CHECK(!strcmp(req(&h, START, &DOWN, t), "EPERM"));

	/* one refused is not shown after the next sign-in */
	ph_init(&h);
	req(&h, none[0], &DOWN, t);
	req(&h, START, &DOWN, t);
	press(&h, "sign-in", &DOWN, t);
	req(&h, "op=account-set\nstate=signed-in\n", &DOWN, t);
	CHECK(!has(status(&h, t), "tunnel-reason"));

	/* taken while signing in, and kept once signed in */
	ph_init(&h);
	req(&h, none[0], &DOWN, t);
	press(&h, "sign-in", &DOWN, t);
	CHECK(!strcmp(req(&h, START, &DOWN, t), "") &&
	      has(status(&h, t), "account=signing-in\n") &&
	      has(g_status, "tunnel-reason=starting\n"));
	req(&h, "op=account-set\nstate=signed-in\n", &DOWN, t);
	CHECK(has(status(&h, t), "account=signed-in\n") &&
	      has(g_status, "tunnel-reason=starting\n"));

	/* a Disconnect after a restart, the provider not heard yet: the
	 * start was the old one's, so nothing to pass on, but it holds */
	ph_restarted(&h);
	CHECK(!strcmp(press(&h, "disconnect", &DOWN, t), "") &&
	      g_r.action == PH_STOP && !g_event[0]);
	CHECK(!strcmp(req(&h, START, &DOWN, t), "EPERM") &&
	      !strcmp(req(&h, TUNNEL, &DOWN, t), "EPERM"));
}

/* reason=starting while the user's stop holds: refused */
static void test_starting_held(void)
{
	static const char START[] = "op=tunnel-down\nreason=starting\n";
	struct ph_host h;
	uint64_t t = 1000;

	/* a Disconnect the provider was not told of: nothing up, or down for
	 * a failed check */
	for (int posture = 0; posture < 2; posture++) {
		ph_init(&h);
		req(&h, "op=account-set\nstate=signed-in\n", &DOWN, t);
		if (posture)
			req(&h, "op=tunnel-down\nreason=posture\n", &DOWN, t);
		press(&h, "disconnect", &DOWN, t);
		CHECK(!g_event[0] && h.held);
		CHECK(!strcmp(req(&h, START, &DOWN, t), "EPERM") &&
		      g_r.action == PH_NONE);
		CHECK(has(status(&h, t), "tunnel-reason=posture\n") ==
			      posture &&
		      !has(g_status, "tunnel-reason=starting"));
		press(&h, "connect", &DOWN, t);
		CHECK(!strcmp(req(&h, START, &DOWN, t), "") &&
		      has(status(&h, t), "tunnel-reason=starting\n"));
	}

	/* one that crossed it: the user's reason stays */
	press(&h, "disconnect", &UP, t);
	CHECK(!strcmp(req(&h, START, &DOWN, t), "EPERM") &&
	      has(status(&h, t), "tunnel-reason=user\n"));
	/* any other reason is taken while held */
	CHECK(!strcmp(req(&h, "op=tunnel-down\nreason=posture\n", &DOWN, t),
		      "") &&
	      has(status(&h, t), "tunnel-reason=posture\n"));
}

/* op=log: one line for the platform's log, a few at a time; any message
 * as one line, a profile only by its size */
static void test_log(void)
{
	struct ph_host h;
	ph_init(&h);
	uint64_t t = 1000;
	CHECK(!strcmp(req(&h, "op=log\nid=3\ntext=opened\tthe\x01 page\n",
			  &DOWN, t),
		      "") &&
	      !strcmp(g_r.log, "opened the page") && g_r.action == PH_NONE &&
	      has(g_reply, "id=3\nstatus=ok\n"));
	CHECK(!strcmp(req(&h, "op=log\n", &DOWN, t), "EINVAL") && !g_r.log[0]);
	/* a flood: refused after PH_LOG_LINES, until the next window */
	int i;
	for (i = 1; i < PH_LOG_LINES; i++)
		req(&h, "op=log\ntext=x\n", &DOWN, t);
	CHECK(!strcmp(req(&h, "op=log\ntext=x\n", &DOWN, t + 1), "EAGAIN") &&
	      !g_r.log[0]);
	CHECK(!strcmp(req(&h, "op=log\ntext=x\n", &DOWN, t + PH_LOG_MS), ""));

	char line[64];
	ph_summary(TUNNEL, strlen(TUNNEL), line, sizeof(line));
	CHECK(!strcmp(line, "op=tunnel-up id=1 (a profile, 9 bytes)"));
	const char *ev = "ev=user\naction=sign-in\n";
	ph_summary(ev, strlen(ev), line, sizeof(line));
	CHECK(!strcmp(line, "ev=user action=sign-in"));
	const char *as =
		"op=account-set\nstate=signed-in\nuser=a very long name indeed\n";
	ph_summary(as, strlen(as), line, 20);
	CHECK(strlen(line) == 19);
	/* a page's address may hold a secret: its size only, of the GUI's
	 * status too */
	const char *page = "op=x\nurl=https://a.example/\nstate=y\n";
	ph_summary(page, strlen(page), line, sizeof(line));
	CHECK(!strcmp(line, "op=x url=(18 bytes) state=y"));
	page = "account=x\naccount-url=https://a.example/\r\n";
	ph_summary(page, strlen(page), line, sizeof(line));
	CHECK(!strcmp(line, "account=x account-url=(18 bytes)"));
	/* in a line that is none, too */
	page = "op=x\rurl=https://a.example/\nid=1\n";
	ph_summary(page, strlen(page), line, sizeof(line));
	CHECK(!strcmp(line, "op=x url=(18 bytes) id=1"));
	page = "\x01url=https://a.example/";
	ph_summary(page, strlen(page), line, sizeof(line));
	CHECK(!strcmp(line, "url=(18 bytes)"));
	/* a byte that is dropped does not hide the key: the line's size */
	page = "ur\xffl=https://a.example/\n";
	ph_summary(page, strlen(page), line, sizeof(line));
	CHECK(!strcmp(line, "url=(23 bytes)"));
	/* no room: cut, and no address */
	page = "url=https://a.example/";
	for (size_t cap = 1; cap < 20; cap++) {
		ph_summary(page, strlen(page), line, cap);
		CHECK(strlen(line) < cap && !strstr(line, "http"));
	}
}

/* What sets the tunnel's reason, and the limit of an id */
static void test_reason_and_id(void)
{
	struct ph_host h;
	OUT(ev, PH_MSG_MAX);
	char msg[128];

	/* a bad profile while held: EPERM, and the user's reason stays */
	ph_init(&h);
	req(&h, "op=account-set\nstate=signed-in\n", &DOWN, 1000);
	press(&h, "disconnect", &UP, 1000);
	CHECK(!strcmp(req(&h, "op=tunnel-up\n\nbad\n", &DOWN, 1000), "EPERM"));
	CHECK(strstr(status(&h, 1000), "tunnel-reason=user\n") != NULL);

	/* a bad replace while its own tunnel is up: EINVAL, no reason */
	press(&h, "connect", &DOWN, 1000);
	ph_tunnel_up(&h);
	CHECK(!strcmp(req(&h, "op=tunnel-up\n\nbad\n", &UP, 1000), "EINVAL"));
	CHECK(strstr(status(&h, 1000), "tunnel-reason") == NULL);

	/* nor while a start is under way, or another's tunnel is up */
	CHECK(!strcmp(req(&h, "op=tunnel-up\n\nbad\n", &STARTING, 1000),
		      "EINVAL"));
	CHECK(!strcmp(req(&h, "op=tunnel-up\n\nbad\n", &OTHER, 1000), "EBUSY"));
	CHECK(strstr(status(&h, 1000), "tunnel-reason") == NULL);

	/* an id of 32 bytes comes back; 33 is refused, without an id */
	snprintf(msg, sizeof(msg), "op=log\nid=%.32s\ntext=x\n",
		 "0123456789abcdef0123456789abcdef");
	CHECK(!strcmp(req(&h, msg, &UP, 2000), ""));
	CHECK(strstr(g_reply, "id=0123456789abcdef0123456789abcdef\n"));
	snprintf(msg, sizeof(msg), "op=log\nid=%.33s\ntext=x\n",
		 "0123456789abcdef0123456789abcdefg");
	CHECK(!strcmp(req(&h, msg, &UP, 2000), "EINVAL"));
	CHECK(strstr(g_reply, "id=") == NULL);

	/* a failure with no text: no empty error= */
	ph_tunnel_failed(&h, &DOWN, NULL, &ev);
	CHECK(strstr(ev.p, "error=") == NULL);
}

/* op=disk-encryption: a read the platform makes, answered later */
static void test_disk(void)
{
	struct ph_host h;
	OUT(o, PH_READ_MAX);
	OUT(ev, PH_MSG_MAX);
	const char *rd = "op=disk-encryption\nid=7\n";
	uint32_t n7, n9;
	ph_init(&h);
	/* a platform that reads nothing */
	CHECK(!strcmp(req(&h, rd, &DOWN, 1000), "ENOTSUP"));
	CHECK(has(g_reply, "id=7"));
	CHECK(g_r.action == PH_NONE);

	/* one that does: no reply now, one read at a time, an id needed */
	h.reads = PH_READS_DISK;
	CHECK(!strcmp(req(&h, "op=disk-encryption\n", &DOWN, 1000), "EINVAL"));
	CHECK(!strcmp(req(&h, rd, &DOWN, 1000), ""));
	CHECK(g_r.action == PH_READ_DISK && !g_r.text.len);
	n7 = g_r.read;
	CHECK(!strcmp(req(&h, "op=disk-encryption\nid=8\n", &DOWN, 1000),
		      "EBUSY"));
	CHECK(has(g_reply, "id=8"));

	/* its answer: the facts, one volume a line, the name last and
	 * trimmed; a bad code is unreadable, a volume with no name left out */
	const struct ph_volume v[] = {
		{ "C:", 1, 1, 1, NULL },     { " D:\tdata ", 0, 2, 3, NULL },
		{ "E:", 1, 0, 0, "locked" }, { "F:", 0, 0, 0, "Bad Code" },
		{ "\x01", 0, 0, 0, NULL },   { " \t ", 0, 0, 0, NULL },
		{ NULL, 0, 0, 0, NULL },
	};
	ph_read_done(&h, n7, NULL, v, 7, &o);
	CHECK(!strcmp(o.p, "id=7\nstatus=ok\n\n"
			   "system=1 protection=1 conversion=1 volume=C:\n"
			   "system=0 protection=2 conversion=3 volume=D: data\n"
			   "system=1 error=locked volume=E:\n"
			   "system=0 error=unreadable volume=F:\n"));
	reset(&o);
	/* answered once; an answer with no read, or read 0, goes nowhere */
	ph_read_done(&h, n7, NULL, v, 1, &o);
	CHECK(!o.len);
	ph_read_done(&h, 0, NULL, v, 1, &o);
	CHECK(!o.len);

	/* errors: the platform's, or EIO for any other */
	CHECK(!strcmp(req(&h, rd, &DOWN, 2000), ""));
	ph_read_done(&h, g_r.read, "ETIMEDOUT", NULL, 0, &o);
	CHECK(has(o.p, "id=7") && has(o.p, "errno=ETIMEDOUT"));
	reset(&o);
	CHECK(!strcmp(req(&h, rd, &DOWN, 2000), ""));
	CHECK(g_r.read != n7);
	ph_read_done(&h, g_r.read, "EWHAT", NULL, 0, &o);
	CHECK(has(o.p, "errno=EIO"));
	reset(&o);
	/* volumes promised and not given */
	CHECK(!strcmp(req(&h, rd, &DOWN, 2000), ""));
	ph_read_done(&h, g_r.read, NULL, NULL, 3, &o);
	CHECK(has(o.p, "errno=EIO"));
	reset(&o);

	/* no volumes; past PH_VOLUMES named ones, more=1 */
	CHECK(!strcmp(req(&h, rd, &DOWN, 3000), ""));
	ph_read_done(&h, g_r.read, NULL, NULL, 0, &o);
	CHECK(!strcmp(o.p, "id=7\nstatus=ok\n\n"));
	reset(&o);
	struct ph_volume many[PH_VOLUMES + 2];
	for (int i = 0; i < PH_VOLUMES + 2; i++)
		many[i] = v[0];
	many[3] = v[4]; /* no name: 64 named ones fit */
	CHECK(!strcmp(req(&h, rd, &DOWN, 3000), ""));
	ph_read_done(&h, g_r.read, NULL, many, PH_VOLUMES + 1, &o);
	CHECK(!has(o.p, "more=1"));
	size_t lines = 0;
	for (const char *c = o.p; (c = strstr(c, "volume=")); c++)
		lines++;
	CHECK(lines == PH_VOLUMES);
	reset(&o);
	CHECK(!strcmp(req(&h, rd, &DOWN, 3000), ""));
	ph_read_done(&h, g_r.read, NULL, many, PH_VOLUMES + 2, &o);
	CHECK(has(o.p, "status=ok\nmore=1\n\n"));
	reset(&o);

	/* the provider restarted: the new one may read at once, and the old
	 * read's answer goes nowhere */
	CHECK(!strcmp(req(&h, rd, &DOWN, 4000), ""));
	n7 = g_r.read;
	ph_restarted(&h);
	CHECK(!strcmp(req(&h, "op=disk-encryption\nid=9\n", &DOWN, 4000), ""));
	n9 = g_r.read;
	ph_read_done(&h, n7, NULL, v, 1, &o);
	CHECK(!o.len);
	ph_read_done(&h, n9, NULL, v, 1, &o);
	CHECK(has(o.p, "id=9\nstatus=ok"));
	reset(&o);

	/* no answer for PH_READ_MS: phost answers, apart from an event in
	 * the same tick; the late answer is dropped, even once a new read
	 * is under way */
	CHECK(!strcmp(req(&h, rd, &DOWN, 5000), ""));
	press(&h, "sign-in", &DOWN, 5000);
	ph_tick(&h, 5000 + PH_READ_MS - 1, &ev, &o);
	CHECK(!o.len && !ev.len);
	ph_tick(&h, 5000 + PH_READ_MS, &ev, &o);
	CHECK(has(o.p, "errno=ETIMEDOUT") && !ev.len);
	reset(&o);
	CHECK(!strcmp(req(&h, rd, &DOWN, 5000), ""));
	n7 = g_r.read;
	ph_tick(&h, 5000 + PH_BUSY_MS + 1, &ev, &o);
	CHECK(!strcmp(o.p, "id=7\nstatus=error\nerrno=ETIMEDOUT\n"
			   "message=the read took too long\n"));
	CHECK(!strcmp(ev.p, "ev=user\naction=cancel\n"));
	reset(&o);
	reset(&ev);
	CHECK(!strcmp(req(&h, "op=disk-encryption\nid=9\n", &DOWN, 200000),
		      ""));
	n9 = g_r.read;
	ph_read_done(&h, n7, NULL, many, 1, &o);
	CHECK(!o.len);
	ph_read_done(&h, n9, NULL, v, 1, &o);
	CHECK(has(o.p, "id=9\nstatus=ok"));
	reset(&o);

	/* an id too long is refused before the read */
	CHECK(!strcmp(req(&h,
			  "op=disk-encryption\n"
			  "id=123456789012345678901234567890123\n",
			  &DOWN, 300000),
		      "EINVAL"));
	CHECK(g_r.action == PH_NONE && h.read_since == 0);
}

/* a reply returned by value, as a C++ caller may */
static struct ph_reply pressed(struct ph_host *h, const char *action)
{
	struct ph_reply r;
	ph_press(h, NULL, action, &DOWN, 1000, &r);
	return r;
}

/* no provider connected: what it must do is refused, not lost */
static void test_gone(void)
{
	static const char *const its[] = { "sign-in", "cancel", "connect",
					   "sign-out", "remove-device" };
	struct ph_host h;

	ph_init(&h);
	req(&h, "op=account-set\nstate=signed-in\nuser=ann\n", &DOWN, 1000);
	req(&h, "op=tunnel-down\nreason=starting\n", &DOWN, 1000);
	ph_gone(&h);
	CHECK(!strcmp(status(&h, 1000), "managed=1\naccount=no-provider\n"));
	/* the start it prepared is none */
	CHECK(!h.reason[0]);
	for (size_t i = 0; i < sizeof(its) / sizeof(*its); i++) {
		const struct ph_host was = h;
		CHECK(!strcmp(press(&h, its[i], &UP, 1000), "EAGAIN"));
		CHECK(g_r.action == PH_NONE && !g_event[0]);
		CHECK(!memcmp(&was, &h, sizeof(h)));
	}
	/* the disconnect is the host's own, and tells nobody */
	CHECK(!strcmp(press(&h, "disconnect", &UP, 1000), "") && h.held);
	CHECK(g_r.action == PH_STOP && !g_event[0]);

	/* back: it starts from anew, and the hold stays */
	ph_restarted(&h);
	CHECK(!strcmp(status(&h, 1000), "managed=1\naccount=starting\n"));
	CHECK(!strcmp(req(&h, TUNNEL, &DOWN, 1000), "EPERM"));

	/* a sign-in that times out meanwhile is told to nobody */
	req(&h, "op=account-set\nstate=signed-out\n", &DOWN, 1000);
	press(&h, "sign-in", &DOWN, 1000);
	ph_gone(&h);
	OUT(ev, PH_MSG_MAX);
	OUT(reply, PH_MSG_MAX);
	ph_tick(&h, 1001 + PH_BUSY_MS, &ev, &reply);
	CHECK(!ev.len && h.state == PH_SIGNED_OUT);
	ph_restarted(&h);
	reset(&ev);
	ph_tick(&h, 1002 + PH_BUSY_MS, &ev, &reply);
	CHECK(!ev.len);
}

static const char *seat_event(const struct ph_host *h)
{
	OUT(o, PH_MSG_MAX);
	ph_event_seat(h, &o);
	snprintf(g_event, sizeof(g_event), "%s", o.failed ? "" : o.p);
	return g_event;
}

/* one provider for every user: whose a message is */
static void test_seat(void)
{
	static const char ANN[] = "S-1-5-21-1-2-3-1001";
	static const char BOB[] = "S-1-5-21-1-2-3-1002";
	static const char *const others[] = {
		"op=log\ntext=x\nseat=1\n",
		"op=account-set\nstate=signed-in\nuser=ann\nseat=1\n",
		"op=tunnel-down\nreason=posture\nseat=1\n",
		"op=tunnel-up\nseat=1\n\nremote x\n",
		/* none, and not quite the number */
		"op=account-set\nstate=signed-in\n",
		"op=account-set\nstate=signed-in\nseat=\n",
		"op=account-set\nstate=signed-in\nseat=03\n",
		"op=account-set\nstate=signed-in\nseat=30\n",
		"op=account-set\nstate=signed-in\nseat=3x\n",
		"op=account-set\nstate=signed-in\nseat=4294967299\n",
		"op=account-set\nstate=signed-in\nseat=300000000000000\n",
		/* the first of two counts */
		"op=account-set\nstate=signed-in\nseat=1\nseat=3\n",
		/* a body's is not the message's */
		"op=tunnel-up\n\nseat=3\n",
	};
	struct ph_host h, fresh;

	/* before anyone is there: nobody, and no provider */
	ph_init_seats(&h, 0);
	h.reads = PH_READS_DISK;
	h.opens_url = 1;
	CHECK(!strcmp(seat_event(&h), "ev=seat\nseat=0\n"));
	CHECK(!status(&h, 1000)[0]);
	CHECK(!strcmp(req(&h, TUNNEL, &DOWN, 1000), "ESTALE"));
	/* a line of the provider's own, before anyone signs in */
	CHECK(!strcmp(req(&h, "op=log\ntext=boot\nseat=0\n", &DOWN, 1000),
		      "") &&
	      !strcmp(g_r.log, "boot"));
	h.log_since = h.log_lines = 0;
	CHECK(!strcmp(req(&h, "op=tunnel-up\nseat=0\n\nremote x\n", &DOWN,
			  1000),
		      "ESTALE") &&
	      g_r.action == PH_NONE);
	CHECK(!strcmp(press(&h, "remove-device", &DOWN, 1000), "ESTALE") &&
	      !g_event[0] && !h.held);

	ph_seat(&h, ANN);
	CHECK(has(status(&h, 1000), "account=no-provider"));
	ph_restarted(&h);
	CHECK(!strcmp(seat_event(&h),
		      "ev=seat\nseat=1\nuser-id=S-1-5-21-1-2-3-1001\n"));
	CHECK(!strcmp(status(&h, 1000), "managed=1\naccount=starting\n"));
	/* a line for the log is no word on the account */
	CHECK(!strcmp(req(&h, "op=log\ntext=x\nseat=1\n", &DOWN, 1000), ""));
	CHECK(!strcmp(status(&h, 1000), "managed=1\naccount=starting\n"));
	CHECK(!strcmp(req(&h,
			  "op=account-set\nstate=signed-in\nenrolled=1\n"
			  "user=ann\norganisation=x\nseat=1\n",
			  &DOWN, 1000),
		      ""));
	CHECK(has(status(&h, 1000), "account-user=ann"));
	/* a press names its seat, one phost makes itself too */
	CHECK(!strcmp(press(&h, "disconnect", &UP, 1000), "") && h.held);
	CHECK(!strcmp(g_event, "ev=user\naction=disconnect\nseat=1\n"));
	CHECK(!strcmp(press(&h, "sign-in", &DOWN, 1000), ""));
	OUT(ev, PH_MSG_MAX);
	OUT(none, PH_MSG_MAX);
	ph_tick(&h, 1001 + PH_BUSY_MS, &ev, &none);
	CHECK(!strcmp(ev.p, "ev=user\naction=cancel\nseat=1\n"));
	press(&h, "remove-device", &UP, 1000);
	CHECK(!strcmp(g_event, "ev=user\naction=remove-device\nseat=1\n"));
	press(&h, "sign-in", &DOWN, 1000);
	CHECK(!strcmp(g_event, "ev=user\naction=sign-in\npress=2\nseat=1\n"));
	press(&h, "disconnect", &DOWN, 1000);

	/* to Bob: all is as it would be with no Ann before him */
	ph_seat(&h, BOB);
	ph_init_seats(&fresh, 1);
	fresh.reads = PH_READS_DISK;
	fresh.opens_url = 1;
	ph_restarted(&fresh);
	ph_seat(&fresh, BOB);
	fresh.log_since = h.log_since; /* the provider's, not Ann's */
	fresh.log_lines = h.log_lines;
	fresh.press = 2; /* a number is never one's before */
	CHECK(!strcmp(h.held_ids[0], ANN));
	memcpy(fresh.held_ids[0], h.held_ids[0], sizeof(fresh.held_ids[0]));
	CHECK(h.log_lines == 1 && !memcmp(&h, &fresh, sizeof(h)));
	CHECK(!strcmp(seat_event(&h),
		      "ev=seat\nseat=2\nuser-id=S-1-5-21-1-2-3-1002\n"));
	/* Ann's GUI still runs: it sees nothing of Bob's, and presses nothing */
	req(&h, "op=account-set\nstate=signed-in\nuser=bob\nseat=2\n", &DOWN,
	    1000);
	static const char *const callers[] = { ANN, "", NULL,
					       "S-1-5-21-1-2-3-10022" };
	static const char *const actions[] = { "sign-in",	"cancel",
					       "connect",	"sign-out",
					       "remove-device", "disconnect" };
	for (size_t i = 0; i < sizeof(callers) / sizeof(*callers); i++) {
		const struct ph_host was = h;
		OUT(o, PH_STATUS_MAX);
		ph_status(&h, callers[i], 1000, &o);
		CHECK(!o.len && !o.failed);
		for (size_t j = 0; j < sizeof(actions) / sizeof(*actions);
		     j++) {
			ph_press(&h, callers[i], actions[j], &UP, 1000, &g_r);
			CHECK(!strcmp(took(), "ESTALE") && !g_event[0] &&
			      g_r.action == PH_NONE);
		}
		CHECK(!memcmp(&was, &h, sizeof(h)));
	}
	CHECK(has(status(&h, 1000), "account-user=bob"));

	/* and back: what Ann stopped stays stopped, until she connects */
	CHECK(!strcmp(req(&h, "op=tunnel-up\nseat=2\n\nremote x\n", &DOWN,
			  1000),
		      ""));
	ph_seat(&h, ANN);
	CHECK(h.seat == 3 && h.held);
	CHECK(!strcmp(req(&h, "op=tunnel-up\nseat=3\n\nremote x\n", &DOWN,
			  1000),
		      "EPERM"));
	h.heard = 1;
	CHECK(!strcmp(press(&h, "connect", &DOWN, 1000), "") && !h.held);
	h.heard = 0;

	/* what was sent for the seat before, or for none, changes nothing: the
	 * same user's too */
	for (size_t i = 0; i < sizeof(others) / sizeof(*others); i++) {
		const struct ph_host was = h;
		CHECK(!strcmp(req(&h, others[i], &UP, 1000), "ESTALE"));
		CHECK(g_r.action == PH_NONE && !g_r.log[0]);
		CHECK(!memcmp(&was, &h, sizeof(h)));
	}
	/* an op not known is that, whoever is there */
	CHECK(!strcmp(req(&h, "op=bogus\n", &UP, 1000), "ENOTSUP"));
	CHECK(!strcmp(press(&h, "sign-in", &DOWN, 1000), "EAGAIN"));
	CHECK(!strcmp(req(&h, "op=tunnel-up\nseat=3\n\nremote x\n", &DOWN,
			  1000),
		      "") &&
	      g_r.action == PH_START);
	/* the last user's tunnel, up or on its way down, is no news of this
	 * one's: not that it goes, nor that it fails.  It is replaced */
	const struct ph_tunnel going = { PH_DOWN, PH_SELF, 0 };
	struct ph_host next;
	for (int i = 0; i < 2; i++) {
		next = h;
		ph_seat(&next, BOB);
		CHECK(!strcmp(req(&next,
				  "op=account-set\nstate=signed-out\nseat=4\n",
				  i ? &UP : &going, 1000),
			      "") &&
		      g_r.action == PH_STOP && !next.reason[0]);
		OUT(failed, PH_MSG_MAX);
		ph_tunnel_failed(&next, &DOWN, "Ann's secret", &failed);
		CHECK(!has(failed.p, "error=") && has(failed.p, "state=down") &&
		      !next.reason[0]);
		/* nor if it had just come up */
		ph_tunnel_up(&next);
		reset(&failed);
		ph_tunnel_failed(&next, &DOWN, "Ann's secret", &failed);
		CHECK(!has(failed.p, "error=") && !next.reason[0]);
		/* this one's own is */
		req(&next, "op=tunnel-up\nseat=4\n\nbad\n", &UP, 1000);
		CHECK(!strcmp(next.reason, "error"));
		req(&next, "op=tunnel-up\nseat=4\n\nremote x\n", &going, 1000);
		reset(&failed);
		ph_tunnel_failed(&next, &DOWN, "no route", &failed);
		CHECK(has(failed.p, "error=no route") &&
		      !strcmp(next.reason, "error"));
		ph_tunnel_up(&next);
		req(&next, "op=account-set\nstate=signed-out\nseat=4\n", &UP,
		    1000);
		CHECK(!strcmp(next.reason, "signed-out"));
	}
	/* an id that would be sent as another's is nobody's */
	next = h;
	CHECK(!ph_seat(&next, "S-1-5-21-1\n2") && !next.user_id[0]);
	CHECK(ph_seat(&next, "") && ph_seat(&next, NULL) && !next.user_id[0]);
	CHECK(!strcmp(req(&h, "op=tunnel-up\nseat=3\n\nremote x\n", &going,
			  1000),
		      "") &&
	      g_r.action == PH_START);
	CHECK(!strcmp(press(&h, "disconnect", &UP, 1000), "") && h.held);

	/* the provider gone, and back: the seat and the hold stay */
	ph_gone(&h);
	CHECK(!strcmp(status(&h, 1000), "managed=1\naccount=no-provider\n"));
	CHECK(!strcmp(press(&h, "connect", &DOWN, 1000), "EAGAIN"));
	/* what the provider must do is refused, not lost; the disconnect is
	 * the host's own, and tells nobody */
	CHECK(!strcmp(press(&h, "sign-out", &UP, 1000), "EAGAIN") &&
	      g_r.action == PH_NONE);
	CHECK(!strcmp(press(&h, "remove-device", &UP, 1000), "EAGAIN") &&
	      h.state != PH_REMOVING);
	h.held = 0;
	CHECK(!strcmp(press(&h, "disconnect", &UP, 1000), "") && h.held &&
	      g_r.action == PH_STOP && !g_r.event.len);
	/* nor is a sign-in that timed out told */
	h.cancel_due = 1;
	OUT(tick, PH_MSG_MAX);
	OUT(tock, PH_MSG_MAX);
	ph_tick(&h, 1000, &tick, &tock);
	CHECK(!tick.len && !h.cancel_due);
	ph_restarted(&h);
	CHECK(h.seat == 3 && h.held && has(seat_event(&h), "seat=3\n"));
	CHECK(has(status(&h, 1000), "account=starting"));

	/* the stops of the last PH_HELD users are kept, the oldest goes */
	next = h;
	for (int i = 0; i <= PH_HELD; i++) {
		char u[8];
		snprintf(u, sizeof(u), "u%d", i);
		ph_seat(&next, u);
		press(&next, "disconnect", &DOWN, 1000);
	}
	ph_seat(&next, "u1");
	CHECK(next.held);
	next.held = 0; /* and one taken back is not kept */
	ph_seat(&next, "u0");
	CHECK(!next.held);
	ph_seat(&next, "u1");
	CHECK(!next.held);
	ph_seat(&next, "u2");
	CHECK(next.held);
	ph_seat(&next, "u8");
	CHECK(next.held);

	/* nobody: no message is anyone's */
	ph_seat(&h, NULL);
	CHECK(!strcmp(seat_event(&h), "ev=seat\nseat=4\n"));
	CHECK(!strcmp(req(&h, "op=account-set\nstate=signed-in\nseat=4\n",
			  &DOWN, 1000),
		      "ESTALE") &&
	      !h.heard);

	/* one too long names nobody, rather than someone else */
	char id[PH_USER_ID + 2];
	memset(id, '1', sizeof(id));
	id[PH_USER_ID + 1] = '\0';
	CHECK(!ph_seat(&h, id) && !h.user_id[0]);
	id[PH_USER_ID] = '\0';
	CHECK(ph_seat(&h, id));
	CHECK(!strcmp(h.user_id, id) && has(seat_event(&h), id));

	/* any number is one, the last and 0 too */
	ph_init_seats(&h, UINT32_MAX - 1);
	ph_restarted(&h);
	ph_seat(&h, ANN);
	CHECK(!strcmp(req(&h,
			  "op=account-set\nstate=signed-in\n"
			  "seat=4294967295\n",
			  &DOWN, 1000),
		      ""));
	ph_seat(&h, BOB);
	CHECK(!strcmp(req(&h,
			  "op=account-set\nstate=signed-in\n"
			  "seat=4294967295\n",
			  &DOWN, 1000),
		      "ESTALE"));
	CHECK(!strcmp(req(&h, "op=account-set\nstate=signed-in\n", &DOWN, 1000),
		      "ESTALE"));
	CHECK(!strcmp(req(&h, "op=account-set\nstate=signed-in\nseat=0\n",
			  &DOWN, 1000),
		      ""));

	/* without seats a seat= is a key not known, and a press has none */
	ph_init(&h);
	CHECK(!strcmp(req(&h, "op=account-set\nstate=signed-in\nseat=9\n",
			  &DOWN, 1000),
		      ""));
	press(&h, "disconnect", &UP, 1000);
	CHECK(!strcmp(g_event, "ev=user\naction=disconnect\n"));
}

/* the disks are the device's: read with nobody there, and over a change */
static void test_seat_disk(void)
{
	static const struct ph_volume v = { "C:", 1, 1, 1, NULL };
	struct ph_host h;

	ph_init_seats(&h, 7);
	h.reads = PH_READS_DISK;
	ph_restarted(&h);
	CHECK(!strcmp(req(&h, "op=disk-encryption\nid=7\n", &DOWN, 1000), "") &&
	      g_r.action == PH_READ_DISK);
	uint32_t n = g_r.read;
	ph_seat(&h, "S-1-5-21-1");
	CHECK(!h.heard);
	CHECK(!strcmp(req(&h, "op=disk-encryption\nid=8\n", &DOWN, 1000),
		      "EBUSY"));
	OUT(o, PH_READ_MAX);
	ph_read_done(&h, n, NULL, &v, 1, &o);
	CHECK(has(o.p, "id=7\nstatus=ok\n") && has(o.p, "volume=C:"));
	/* nor is it a word on the account */
	CHECK(has(status(&h, 1000), "account=starting"));

	/* one never answered times out over a change too */
	CHECK(!strcmp(req(&h, "op=disk-encryption\nid=9\n", &DOWN, 2000), ""));
	ph_seat(&h, NULL);
	OUT(ev, PH_MSG_MAX);
	reset(&o);
	ph_tick(&h, 2000 + PH_READ_MS, &ev, &o);
	CHECK(!ev.len && has(o.p, "id=9\n") && has(o.p, "errno=ETIMEDOUT"));

	/* a provider that has gone waits for no answer */
	req(&h, "op=disk-encryption\nid=10\n", &DOWN, 3000);
	n = g_r.read;
	ph_gone(&h);
	reset(&o);
	ph_read_done(&h, n, NULL, &v, 1, &o);
	CHECK(!o.len);

	/* a flood of log lines gets no new allowance from a change */
	ph_seat(&h, "S-1-5-21-1");
	h.log_since = 1000;
	h.log_lines = PH_LOG_LINES;
	ph_seat(&h, "S-1-5-21-2");
	char msg[64];
	snprintf(msg, sizeof(msg), "op=log\ntext=x\nseat=%u\n", h.seat);
	CHECK(!strcmp(req(&h, msg, &DOWN, 1001), "EAGAIN"));
}

/* the page of the last Sign in, as the provider sends it */
static const char *set_url(struct ph_host *h, const char *url)
{
	char msg[PH_URL + 100];
	snprintf(msg, sizeof(msg),
		 "op=account-set\nstate=signing-in\npress=%u\nurl=%s\n",
		 (unsigned)h->press, url);
	return req(h, msg, &DOWN, 1000);
}

/* the provider's word on the end of the last Sign in; @named: with its press */
static const char *ended(struct ph_host *h, const char *state, int named)
{
	char msg[100], press_line[24] = "";
	if (named)
		snprintf(press_line, sizeof(press_line), "press=%u\n",
			 (unsigned)h->press);
	snprintf(msg, sizeof(msg), "op=account-set\nstate=%s\n%s", state,
		 press_line);
	return req(h, msg, &DOWN, 1000);
}

/* a sign-in the user pressed for */
static void sign_in(struct ph_host *h)
{
	h->heard = 1;
	press(h, "sign-in", &DOWN, 1000);
}

/* the sign-in page, for the GUI to open */
static void test_url(void)
{
	static const char *const good[] = {
		"https://login.example.com/a?b=c&d=%40#e",
		"HTTPS://example.com",
		"https://example.com:8443/@user",
		"https://example.com?a",
		"https://[::1]:8443/",
		"https://127.0.0.1:80/",
		"http://127.0.0.1:443/",
		"https://example.com:1/",
		"https://xn--e1afmkfd.example/A%2fB",
		"http://127.0.0.1:5000/",
		"HTTP://127.0.0.1",
		"http://[::1]:5000/a",
		"https://192.0.2.1/",
		"https://foo.1a/",
		"https://foo.0xg/",
		"https://1.2.3.4a/",
		"https://3com.example_1.xn--p1ai:65535",
		"https://example.com?a=b@c",
	};
	static const char *const bad[] = {
		"",
		"https://",
		"https:///x",
		"https://?x",
		"https://:443/",
		"http://example.com/",
		"file:///c:/x",
		"javascript:alert(1)",
		"example.com",
		"https:/example.com",
		" https://example.com/",
		"https://example.com/a b",
		"https://example.com/\x01",
		"https://example.com/\x7f",
		"https://ex\xc3\xa4mple.com/",
		"https://good.com@evil.com/",
		"https://evil.com\\@good.com/",
		"https://good.com:443@evil.com/",
		"https://example.com/\\x",
		"https://example.com/\"",
		"https://example.com/<x>",
		"https://example.com/{|}",
		"https://example.com/^`",
		"https://example.com:/",
		"https://example.com:123456/",
		"https://example.com:x/",
		"https://ex%41mple.com/",
		"https://[]/",
		"https://[::1",
		"https://[::1]x/",
		/* not this device's, or a name that may not be */
		"http://127.0.0.1.evil.com/",
		"http://127.0.0.1@evil.com/",
		"http://127.0.0.1:80@evil.com/",
		"http://127.0.0.2/",
		"http://127.1/",
		"http://localhost/",
		"http://[::2]/",
		/* a host a browser rewrites, or none can read */
		"https://paypaI.com/",
		"https://XN--e1afmkfd.example/",
		"https://[2001:db8::1]/",
		"https://[2001:DB8::1]/",
		"https://[0:0:0:0:0:0:0:1]/",
		"http://[0:0:0:0:0:0:0:1]/",
		"https://[::ffff:1.2.3.4]/",
		"https://[:]/",
		"https://xn--/",
		"https://a.xn--.com/",
		"https://example.com:443/",
		"https://example.com:00443/",
		"https://example.com:08443/",
		"https://example.com:0/",
		"http://127.0.0.1:80/",
		"http://127.0.0.1:/",
		"https://2130706433/",
		"https://0x7f000001/",
		"https://127.1/",
		"https://0177.0.0.1/",
		"https://1.2.3.256/",
		"https://1.2.3.04/",
		"https://foo.0x/",
		"https://foo.0x1f/",
		"https://1.2.3/",
		"https://1.2.3.4.5/",
		"https://example.1/",
		"https://./",
		"https://a..b/",
		"https://example.com./",
		"https://[example.com]/",
		"https://[abc]/",
		"https://example.com:65536/",
	};
	static const char A[] = "https://a.example/";
	static const char B[] = "https://b.example/";
	char url[PH_URL + 2], line[PH_URL + 100];
	struct ph_host h;

	ph_init(&h);
	sign_in(&h);
	CHECK(!strcmp(set_url(&h, "https://example.com/"), "ENOTSUP"));
	h.opens_url = 1;
	for (size_t i = 0; i < sizeof(good) / sizeof(*good); i++) {
		sign_in(&h);
		CHECK(!strcmp(set_url(&h, good[i]), ""));
		snprintf(line, sizeof(line), "account-url=%s\n", good[i]);
		CHECK(has(status(&h, 1000), line));
	}
	for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); i++) {
		sign_in(&h);
		CHECK(!strcmp(set_url(&h, bad[i]), "EINVAL"));
		/* it did not use up the press */
		CHECK(!strcmp(set_url(&h, good[0]), ""));
	}

	/* the longest, and one more: never cut.  A host's is 253 */
	memset(url, 'a', sizeof(url));
	memcpy(url, "https://b/", 10);
	url[PH_URL + 1] = '\0';
	sign_in(&h);
	CHECK(!strcmp(set_url(&h, url), "EINVAL"));
	url[PH_URL] = '\0';
	CHECK(!strcmp(set_url(&h, url), "") && !strcmp(h.url, url));
	url[9] = 'a';
	url[8 + 254] = '\0';
	sign_in(&h);
	CHECK(!strcmp(set_url(&h, url), "EINVAL"));
	url[8 + 253] = '\0';
	CHECK(!strcmp(set_url(&h, url), ""));

	/* one a press: the same again is no news, one without it keeps it,
	 * another is refused and changes nothing */
	sign_in(&h);
	CHECK(!strcmp(ended(&h, "signing-in", 1), ""));
	CHECK(!strcmp(set_url(&h, A), "") && !strcmp(set_url(&h, A), ""));
	CHECK(!strcmp(ended(&h, "signing-in", 1), "") && !strcmp(h.url, A));
	CHECK(!strcmp(set_url(&h, B), "EPERM") && !strcmp(h.url, A));
	/* a disconnect is not the sign-in's end */
	press(&h, "disconnect", &DOWN, 1000);
	CHECK(!strcmp(h.url, A));
	/* another Sign in is: its page is not there yet */
	sign_in(&h);
	CHECK(!has(status(&h, 1000), "account-url"));

	/* a cancel not told yet is the last sign-in's, not the next one's */
	sign_in(&h);
	status(&h, 1001 + PH_BUSY_MS);
	CHECK(h.cancel_due);
	press(&h, "sign-in", &DOWN, 2000 + PH_BUSY_MS);
	OUT(tick, PH_MSG_MAX);
	OUT(tock, PH_MSG_MAX);
	ph_tick(&h, 2001 + PH_BUSY_MS, &tick, &tock);
	CHECK(!tick.len && h.state == PH_SIGNING_IN);

	/* it goes with the sign-in, however that ends, and no other comes
	 * until the user presses Sign in again */
	for (int i = 0; i < 9; i++) {
		sign_in(&h);
		/* half of them with the page not sent yet */
		for (int sent = 0; sent < 2; sent++) {
			sign_in(&h);
			if (sent)
				CHECK(!strcmp(set_url(&h, A), ""));
			switch (i) {
			case 0:
				ended(&h, "signed-in", 1);
				break;
			case 1:
				ended(&h, "signed-out", 1);
				break;
			case 2:
				press(&h, "cancel", &DOWN, 1000);
				break;
			case 3:
				press(&h, "sign-out", &DOWN, 1000);
				break;
			case 4:
				press(&h, "remove-device", &DOWN, 1000);
				break;
			case 5:
				ph_restarted(&h);
				break;
			case 6:
				ph_gone(&h);
				ph_restarted(&h);
				break;
			case 7:
				status(&h, 1001 + PH_BUSY_MS);
				break;
			default:
				ended(&h, "removing", 1);
			}
			CHECK(!has(status(&h, 1000), "account-url"));
			CHECK(!strcmp(set_url(&h, A), "EPERM") && !h.url[0]);
		}
	}
	/* a page says which press it follows: a late one of a sign-in given up
	 * is not the next one's, and does not take its turn */
	static const struct {
		const char *msg, *err;
	} late[] = {
		{ "state=signing-in\npress=7\nurl=https://old.example/",
		  "ESTALE" },
		{ "state=signing-in\npress=7", "ESTALE" },
		{ "state=signed-out\npress=7", "ESTALE" },
		{ "state=signing-in\npress=\nurl=https://old.example/",
		  "ESTALE" },
		{ "state=signing-in\npress=08\nurl=https://old.example/",
		  "ESTALE" },
		{ "state=signing-in\nurl=https://old.example/", "EINVAL" },
		{ "state=signing-in\nmessage=old", "EINVAL" },
		{ "state=signing-in\npress=8\nurl=https://a.example/", "" },
	};
	h.press = 6;
	sign_in(&h);
	CHECK(!strcmp(g_event, "ev=user\naction=sign-in\npress=7\n"));
	press(&h, "cancel", &DOWN, 1000);
	CHECK(!strcmp(g_event, "ev=user\naction=cancel\n"));
	sign_in(&h);
	for (size_t i = 0; i < sizeof(late) / sizeof(*late); i++) {
		const struct ph_host was = h;
		snprintf(line, sizeof(line), "op=account-set\n%s\n",
			 late[i].msg);
		CHECK(!strcmp(req(&h, line, &DOWN, 1000), late[i].err));
		if (late[i].err[0])
			CHECK(!memcmp(&was, &h, sizeof(h)));
	}
	CHECK(!strcmp(h.url, A));

	/* what ends a sign-in the user pressed for names it: a late word on
	 * another neither ends it nor takes its page's turn */
	static const char *const ends[] = { "signed-out", "signed-in",
					    "removing" };
	for (size_t i = 0; i < sizeof(ends) / sizeof(*ends); i++) {
		for (int sent = 0; sent < 2; sent++) {
			sign_in(&h);
			if (sent)
				set_url(&h, A);
			CHECK(!strcmp(ended(&h, ends[i], 0), "EINVAL"));
			CHECK(!strcmp(set_url(&h, A), ""));
			/* the cancel it is told of does not end it either */
			press(&h, "cancel", &DOWN, 1000);
			CHECK(!strcmp(ended(&h, ends[i], 0), "EINVAL"));
			CHECK(!strcmp(ended(&h, ends[i], 1), ""));
			/* over: the next word needs none */
			CHECK(!strcmp(ended(&h, ends[i], 0), ""));
			/* nor one the provider begins itself */
			CHECK(!strcmp(ended(&h, "signing-in", 0), ""));
			CHECK(!strcmp(ended(&h, ends[i], 0), ""));
		}
	}
	/* nor does one it does not know of, or that it began itself */
	sign_in(&h);
	ph_restarted(&h);
	CHECK(!strcmp(ended(&h, "signed-out", 0), ""));
	CHECK(!strcmp(ended(&h, "signing-in", 0), ""));
	CHECK(!strcmp(ended(&h, "signed-in", 0), ""));
	sign_in(&h);
	press(&h, "sign-out", &DOWN, 1000);
	CHECK(!strcmp(ended(&h, "signing-in", 0), ""));
	CHECK(!strcmp(ended(&h, "signed-out", 0), ""));
	sign_in(&h);
	status(&h, 1001 + PH_BUSY_MS);
	CHECK(!strcmp(ended(&h, "signing-in", 0), ""));
	CHECK(!strcmp(ended(&h, "signed-out", 0), ""));

	/* it is a signing-in's alone */
	static const char *const not_in[] = { "signed-out", "signed-in",
					      "removing" };
	for (size_t i = 0; i < sizeof(not_in) / sizeof(*not_in); i++) {
		sign_in(&h);
		snprintf(line, sizeof(line),
			 "op=account-set\nstate=%s\npress=%u\nurl=%s\n",
			 not_in[i], (unsigned)h.press, A);
		CHECK(!strcmp(req(&h, line, &DOWN, 1000), "EINVAL") &&
		      h.state == PH_SIGNING_IN);
	}

	/* and it comes while the user waits, however often the provider says
	 * that it is still at it; the same one may be said again later */
	for (int in_time = 0; in_time < 2; in_time++) {
		uint64_t t = 1000;
		sign_in(&h);
		if (in_time)
			CHECK(!strcmp(set_url(&h, A), ""));
		for (int i = 0; i < 3; i++) {
			t += PH_BUSY_MS / 2 + 1;
			CHECK(has(status(&h, t), "account=signing-in"));
			snprintf(line, sizeof(line),
				 "op=account-set\nstate=signing-in\npress=%u\n",
				 (unsigned)h.press);
			CHECK(!strcmp(req(&h, line, &DOWN, t), ""));
		}
		snprintf(line, sizeof(line),
			 "op=account-set\nstate=signing-in\npress=%u\nurl=%s\n",
			 (unsigned)h.press, A);
		CHECK(!strcmp(req(&h, line, &DOWN, t), in_time ? "" : "EPERM"));
	}

	/* a new user has pressed nothing */
	sign_in(&h);
	set_url(&h, A);
	ph_seat(&h, "S-1-5-21-1");
	CHECK(!h.url[0]);
	snprintf(line, sizeof(line),
		 "op=account-set\nstate=signing-in\nseat=1\npress=%u\nurl=%s\n",
		 (unsigned)h.press, A);
	CHECK(!strcmp(req(&h, line, &DOWN, 1000), "EPERM"));

	/* a host that opens no page tells no press, and looks at none */
	ph_init(&h);
	sign_in(&h);
	CHECK(!strcmp(g_event, "ev=user\naction=sign-in\n"));
	CHECK(!strcmp(req(&h, "op=account-set\nstate=signing-in\npress=9\n",
			  &DOWN, 1000),
		      ""));
}

/* a reply holds its messages: copied or returned, it says the same */
static void test_copy(void)
{
	struct ph_host h;
	ph_init(&h);
	req(&h, "op=account-set\nstate=signed-out\n", &DOWN, 1000);
	/* filled in place, copied, the original overwritten: an old reply,
	 * pointing into itself, would say xxx */
	struct ph_reply r, c;
	ph_press(&h, NULL, "sign-in", &DOWN, 1000, &r);
	CHECK(!strcmp(r.event.p, "ev=user\naction=sign-in\n") &&
	      r.event.len == strlen(r.event.p) && !r.event.failed);
	CHECK(has(r.text.p, "status=ok"));
	c = r;
	memset(&r, 'x', sizeof(r));
	CHECK(!strcmp(c.event.p, "ev=user\naction=sign-in\n"));
	CHECK(has(c.text.p, "status=ok") && c.text.len == strlen(c.text.p));
	/* returned by value (the old one fails this under ASan only) */
	req(&h, "op=account-set\nstate=signed-out\n", &DOWN, 1000);
	c = pressed(&h, "sign-in");
	CHECK(!strcmp(c.event.p, "ev=user\naction=sign-in\n"));
}

/* every output's worst case fits its PH_*_MAX, and one that does not is
 * marked, never cut off unsaid */
static void test_sizes(void)
{
	struct ph_host h;
	char big[2000], id[40];
	memset(big, 'x', sizeof(big) - 1);
	big[sizeof(big) - 1] = '\0';
	snprintf(id, sizeof(id), "id=%032d\n", 0);

	/* the status: every text at its longest */
	ph_init(&h);
	h.heard = 1;
	h.state = PH_SIGNED_OUT;
	h.enrolled = 1;
	memset(h.user, 'u', PH_TEXT);
	memset(h.org, 'o', PH_TEXT);
	memset(h.text, 't', PH_TEXT);
	memset(h.error, 'e', 32);
	memset(h.reason, 'r', 32);
	memset(h.reason_text, 'w', PH_TEXT);
	OUT(st, PH_STATUS_MAX);
	ph_status(&h, NULL, 1000, &st);
	CHECK(!st.failed && st.len > 4 * PH_TEXT);
	h.state = PH_SIGNING_IN;
	memset(h.url, 'h', PH_URL);
	reset(&st);
	ph_status(&h, NULL, 1000, &st);
	CHECK(!st.failed && st.len > 4 * PH_TEXT + PH_URL);

	/* a reply: the longest id, a platform's message of any length */
	char msg[2100];
	snprintf(msg, sizeof(msg), "op=tunnel-up\n%s\nbad\n", id);
	ph_init(&h);
	ph_request(&h, msg, strlen(msg), &DOWN, big, 1000, &g_r);
	CHECK(!g_r.text.failed && has(g_r.text.p, "errno=EINVAL"));

	/* an event: a failure's text at its longest */
	OUT(ev, PH_MSG_MAX);
	const struct ph_tunnel longest = { PH_CONNECTING, PH_OTHER, 0 };
	ph_tunnel_failed(&h, &longest, big, &ev);
	CHECK(!ev.failed && ev.len > PH_TEXT);

	/* a read's answer: PH_VOLUMES and more, each at its longest */
	static struct ph_volume v[PH_VOLUMES + 1];
	char name[PH_TEXT + 1];
	memset(name, 'n', PH_TEXT);
	name[PH_TEXT] = '\0';
	for (int i = 0; i <= PH_VOLUMES; i++)
		v[i] = (struct ph_volume){ name, 1, 4294967295u, 4294967295u,
					   NULL };
	h.reads = PH_READS_DISK;
	snprintf(msg, sizeof(msg), "op=disk-encryption\n%s", id);
	ph_request(&h, msg, strlen(msg), &DOWN, NULL, 1000, &g_r);
	uint32_t n = g_r.read;
	OUT(rd, PH_READ_MAX);
	ph_read_done(&h, n, NULL, v, PH_VOLUMES + 1, &rd);
	CHECK(!rd.failed && has(rd.p, "more=1") &&
	      rd.len > PH_VOLUMES * PH_TEXT);

	/* a buffer too small for it: a short EIO, not half an answer */
	ph_request(&h, msg, strlen(msg), &DOWN, NULL, 2000, &g_r);
	OUT(small, PH_MSG_MAX);
	ph_read_done(&h, g_r.read, NULL, v, PH_VOLUMES, &small);
	CHECK(!small.failed && has(small.p, "errno=EIO") &&
	      !has(small.p, "volume="));

	/* each size of buffer around a known output: it fits whole, or is
	 * marked failed with nothing past its end, and stops at the failure */
	const char want[] = "ev=tunnel\nstate=connecting\nowner=other\n";
	char buf[sizeof(want) + 4];
	for (size_t cap = 0; cap <= sizeof(want) + 2; cap++) {
		struct ph_out o;
		memset(buf, '#', sizeof(buf));
		ph_out_init(&o, buf, cap);
		ph_event_tunnel(&longest, &o);
		CHECK(buf[cap] == '#');
		if (cap < sizeof(want)) {
			CHECK(o.failed && o.len < cap + !cap);
		} else {
			CHECK(!o.failed && !strcmp(buf, want));
		}
	}
	struct ph_out o;
	ph_out_init(&o, buf, 12);
	ph_event_tunnel(&longest, &o);
	CHECK(o.failed && !strcmp(buf, "ev=tunnel\n"));
}

/* a zero byte in the head: phost would read a value to there, and another
 * reader past it.  In a profile it is the platform's check's */
static void test_zero(void)
{
	static const char head[] = "op=account-set\nid=3\nstate=signed-in\0x\n";
	static const char bare[] = "op=account-set\nstate=signed-in\n\0";
	static const char in_id[] = "op=log\nid=ab\0cd\ntext=x\n";
	static const char body[] = "op=tunnel-up\n\nremote x\0y\n";
	struct ph_host h;

	ph_init(&h);
	ph_request(&h, head, sizeof(head) - 1, &DOWN, NULL, 1000, &g_r);
	CHECK(!strcmp(took(), "EINVAL") && !has(g_reply, "id=") &&
	      h.state == PH_SIGNED_OUT);
	/* one in the id would answer another request */
	ph_request(&h, in_id, sizeof(in_id) - 1, &DOWN, NULL, 1000, &g_r);
	CHECK(!strcmp(took(), "EINVAL") && !has(g_reply, "id="));
	ph_request(&h, bare, sizeof(bare) - 1, &DOWN, NULL, 1000, &g_r);
	CHECK(!strcmp(took(), "EINVAL"));
	ph_request(&h, body, sizeof(body) - 1, &DOWN, NULL, 1000, &g_r);
	CHECK(!strcmp(took(), "") && g_r.action == PH_START);
}

int main(void)
{
	test_rules();
	test_tunnel();
	test_hold();
	test_account();
	test_presses();
	test_late_cancel();
	test_starting();
	test_starting_account();
	test_starting_held();
	test_edges();
	test_log();
	test_reason_and_id();
	test_disk();
	test_gone();
	test_seat();
	test_seat_disk();
	test_url();
	test_sizes();
	test_zero();
	test_copy();
	printf("%d checks, %d failed\n", g_checks, g_failed);
	return g_failed ? 1 : 0;
}
