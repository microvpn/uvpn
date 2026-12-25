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
static char g_reply[4096], g_event[4096], g_status[4096];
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
	ph_press(h, action, t, now, &g_r);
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
	ph_status(h, now, &o);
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
	ph_status(&h, t, &o);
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
	ph_press(h, action, &DOWN, 1000, &r);
	return r;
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
	ph_press(&h, "sign-in", &DOWN, 1000, &r);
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
	ph_status(&h, 1000, &st);
	CHECK(!st.failed && st.len > 4 * PH_TEXT);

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
	test_sizes();
	test_copy();
	printf("%d checks, %d failed\n", g_checks, g_failed);
	return g_failed ? 1 : 0;
}
