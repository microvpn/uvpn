// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn: the channel to a privileged helper, on Windows (docs/PRIVSEP.md)
 *
 * The helper (uvpn-service) starts uvpn without privileges and passes it
 * one end of a message-mode named pipe, opened for overlapped I/O.  uvpn
 * sends a request and waits for its reply; the only message that comes
 * unasked is an event (ev=shutdown, ev=cr-response).  One read is always
 * posted, so the event loop can wait on its event.
 *
 * Messages are UTF-8 text, one key=value per line.  No value may hold a
 * newline: a request with one is not sent.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#include "compat.h"

#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/crypto.h> /* OPENSSL_cleanse */

#include "helper.h"
#include "log.h"
#include "netset.h"
#include "platform.h"

#define MSG_MAX 65536
#define REPLY_TIMEOUT_MS 10000
#define VERSION "3"

void uvpn_submit_cr_response(const char *text); /* main.c */

static HANDLE ch = INVALID_HANDLE_VALUE;
static OVERLAPPED rd; /* the one posted read */
static HANDLE wr_ev;
static char rd_buf[MSG_MAX];
static char in[MSG_MAX];
static bool gone; /* the channel closed or broke */
static bool stop; /* ev=shutdown */
static unsigned next_id = 1;

static void channel_lost(DWORD err)
{
	if (!gone)
		logmsg("uvpn: helper channel closed (error %lu)\n",
		       (unsigned long)err);
	gone = true;
	SetEvent(rd.hEvent); /* so that the event loop notices */
}

static void post_read(void)
{
	if (gone)
		return;
	ResetEvent(rd.hEvent);
	if (!ReadFile(ch, rd_buf, MSG_MAX - 1, NULL, &rd) &&
	    GetLastError() != ERROR_IO_PENDING)
		channel_lost(GetLastError());
}

/*
 * Take the message the posted read got into in[], waiting up to @wait_ms.
 * 1: got one; 0: none yet; -1: the channel is gone.
 */
static int take(DWORD wait_ms)
{
	DWORD n;

	if (gone)
		return -1;
	if (wait_ms && WaitForSingleObject(rd.hEvent, wait_ms) != WAIT_OBJECT_0)
		return 0;
	if (!GetOverlappedResult(ch, &rd, &n, FALSE)) {
		DWORD err = GetLastError();

		if (err == ERROR_IO_INCOMPLETE)
			return 0;
		channel_lost(err); /* ERROR_MORE_DATA too: over MSG_MAX */
		return -1;
	}
	memcpy(in, rd_buf, n);
	in[n] = '\0';
	OPENSSL_cleanse(rd_buf, n); /* a challenge answer, maybe */
	post_read();
	return 1;
}

/* The value of @key in the message @msg, into @out; false if absent */
static bool value(const char *msg, const char *key, char *out, size_t len)
{
	size_t klen = strlen(key);

	for (const char *l = msg; *l;) {
		const char *end = strchr(l, '\n');
		size_t llen = end ? (size_t)(end - l) : strlen(l);

		if (llen > klen && !strncmp(l, key, klen) && l[klen] == '=') {
			size_t vlen = llen - klen - 1;

			if (vlen >= len)
				vlen = len - 1;
			memcpy(out, l + klen + 1, vlen);
			out[vlen] = '\0';
			return true;
		}
		if (!end)
			break;
		l = end + 1;
	}
	return false;
}

static void on_event(const char *msg)
{
	char ev[64], text[512];

	value(msg, "ev", ev, sizeof(ev));
	if (!strcmp(ev, "shutdown")) {
		if (!value(msg, "reason", text, sizeof(text)))
			text[0] = '\0';
		logmsg("uvpn: the helper asks to stop%s%s\n",
		       text[0] ? ": " : "", text);
		stop = true;
	} else if (!strcmp(ev, "cr-response")) {
		if (value(msg, "text", text, sizeof(text)))
			uvpn_submit_cr_response(text);
		OPENSSL_cleanse(text, sizeof(text));
		OPENSSL_cleanse(in, sizeof(in)); /* msg */
	} else {
		logmsg("uvpn: ignoring helper event '%s'\n", ev);
	}
}

/* ------------------------------------------------------------------ */
/* Requests                                                             */
/* ------------------------------------------------------------------ */

static struct {
	char b[MSG_MAX];
	size_t n;
	bool bad;
} m;

/* Append "@line\n" to the request */
static void m_line(const char *line, size_t len)
{
	if (len + 2 > sizeof(m.b) - m.n) {
		logmsg("uvpn: helper: request too long\n");
		m.bad = true;
		return;
	}
	memcpy(m.b + m.n, line, len);
	m.n += len;
	m.b[m.n++] = '\n';
	m.b[m.n] = '\0';
}

static void m_add(const char *key, const char *fmt, ...)
{
	static char v[16384]; /* a peer's routes, 256 of them */
	va_list ap;
	int len;

	va_start(ap, fmt);
	len = vsnprintf(v, sizeof(v), fmt, ap);
	va_end(ap);
	if (len < 0 || (size_t)len >= sizeof(v) || strpbrk(v, "\r\n")) {
		logmsg("uvpn: helper: unusable %s value\n", key);
		m.bad = true;
		return;
	}
	len = snprintf(m.b + m.n, sizeof(m.b) - m.n, "%s=%s\n", key, v);
	if (len < 0 || (size_t)len >= sizeof(m.b) - m.n) {
		logmsg("uvpn: helper: request too long\n");
		m.bad = true;
		return;
	}
	m.n += (size_t)len;
}

static void m_start(const char *op)
{
	m.n = 0;
	m.bad = false;
	m_add("op", "%s", op);
	m_add("id", "%u", next_id);
}

static int send_msg(const char *msg, size_t len)
{
	OVERLAPPED wo = { .hEvent = wr_ev };
	DWORD n;

	if (gone)
		return -1;
	if (!WriteFile(ch, msg, (DWORD)len, NULL, &wo) &&
	    GetLastError() != ERROR_IO_PENDING) {
		channel_lost(GetLastError());
		return -1;
	}
	if (WaitForSingleObject(wr_ev, REPLY_TIMEOUT_MS) != WAIT_OBJECT_0) {
		CancelIoEx(ch, &wo);
		GetOverlappedResult(ch, &wo, &n, TRUE);
		channel_lost(ERROR_TIMEOUT);
		return -1;
	}
	if (!GetOverlappedResult(ch, &wo, &n, FALSE) || n != len) {
		channel_lost(GetLastError());
		return -1;
	}
	return 0;
}

/* Send the request built in m and wait for its reply, left in in[] */
static int m_send(void)
{
	unsigned id = next_id;

	/* ids run 1..999999, as docs/PRIVSEP.md says, then wrap */
	next_id = next_id < 999999 ? next_id + 1 : 1;
	char op[64] = "", v[512];
	DWORD start = GetTickCount();

	value(m.b, "op", op, sizeof(op));
	if (m.bad || send_msg(m.b, m.n) < 0)
		goto fail;
	for (;;) {
		DWORD spent = GetTickCount() - start;
		int r;

		if (spent >= REPLY_TIMEOUT_MS) {
			/* it may still apply it: out of step, so stop, and
			 * the helper undoes everything when uvpn exits
			 */
			logmsg("uvpn: helper: no reply to %s\n", op);
			channel_lost(ERROR_TIMEOUT);
			return -1;
		}
		r = take(REPLY_TIMEOUT_MS - spent);
		if (r < 0)
			goto fail;
		if (r == 0)
			continue;
		if (value(in, "ev", v, sizeof(v))) {
			on_event(in);
			continue;
		}
		if (!value(in, "id", v, sizeof(v)) ||
		    strtoul(v, NULL, 10) != id)
			continue; /* a late reply to an earlier request */
		if (value(in, "status", v, sizeof(v)) && !strcmp(v, "ok"))
			return 0;
		if (!value(in, "message", v, sizeof(v)))
			v[0] = '\0';
		logmsg("uvpn: helper refused %s: %s\n", op, v);
		return -1;
	}
fail:
	if (!gone) /* once it is, the helper undoes everything anyway */
		logmsg("uvpn: helper: %s not sent\n", op);
	return -1;
}

/* ------------------------------------------------------------------ */
/* Platform ops                                                         */
/* ------------------------------------------------------------------ */

/*
 * The whole set in one net-set, its records as lines in netset.h's wire
 * form: the helper checks it and applies the difference to what it has
 * in force.  None of them name the interface: it is the one the helper
 * provides.
 */
static int h_commit(const struct netset *s)
{
	static char buf[MSG_MAX];

	if (netset_format(s, buf, sizeof(buf)) < 0) {
		logmsg("uvpn: helper: network settings too large\n");
		return -1;
	}
	m_start("net-set");
	for (char *l = buf, *e; *l; l = e + 1) {
		e = strchr(l, '\n');
		m_line(l, (size_t)(e - l));
	}
	return m_send();
}

/*
 * @extra as stock has it: "WEB_AUTH:<flags>:<url>",
 * "OPEN_URL:<url>" or "CR_TEXT:<flags>:<challenge>"
 */
static void h_auth_pending(const char *peer, const char *extra,
			   unsigned timeout_secs)
{
	const char *url = NULL, *challenge = NULL, *p;
	bool echo = false;

	if (!strncmp(extra, "OPEN_URL:", 9)) {
		url = extra + 9;
	} else if (!strncmp(extra, "WEB_AUTH:", 9) &&
		   (p = strchr(extra + 9, ':'))) {
		url = p + 1;
	} else if (!strncmp(extra, "CR_TEXT:", 8) &&
		   (p = strchr(extra + 8, ':'))) {
		challenge = p + 1;
		/* flags "R,E": E lets the answer be shown as it is typed */
		echo = memchr(extra + 8, 'E', (size_t)(p - extra - 8)) != NULL;
	}
	if (!url && !challenge) {
		logmsg("uvpn: %s: unsupported off-band authentication: %s\n",
		       peer, extra);
		return;
	}
	m_start("notice-auth-pending");
	m_add("name", "%s", peer);
	m_add("peer", "%s", peer);
	if (url) {
		m_add("url", "%s", url);
	} else {
		m_add("challenge", "%s", challenge);
		m_add("echo", "%d", echo);
	}
	m_add("timeout", "%u", timeout_secs);
	m_send();
}

/* A peer's transport address; an IPv4-mapped one as plain IPv4 */
static void remote_str(const struct sockaddr *sa, char *buf, size_t len)
{
	buf[0] = '\0';
	if (sa->sa_family == AF_INET) {
		inet_ntop(AF_INET, &((const struct sockaddr_in *)sa)->sin_addr,
			  buf, len);
	} else if (sa->sa_family == AF_INET6) {
		const struct in6_addr *a =
			&((const struct sockaddr_in6 *)sa)->sin6_addr;

		if (IN6_IS_ADDR_V4MAPPED(a))
			inet_ntop(AF_INET, &a->s6_addr[12], buf, len);
		else
			inet_ntop(AF_INET6, a, buf, len);
	}
}

/* What the GUI was last told of each peer */
#define MAX_TOLD 128
static struct told {
	char name[80];
	bool server;
	enum platform_peer_state state;
	char remote[80], proto[4];
	char addr[INET6_ADDRSTRLEN], vpn4[INET6_ADDRSTRLEN];
	char vpn6[INET6_ADDRSTRLEN];
	bool redirect4, redirect6;
	char *dns, *domains, *routes; /* heap, "" when none */
	ULONGLONG retry_at; /* DOWN: the next attempt, in seconds */
	uint64_t rx_bytes, tx_bytes, rx_pkts, tx_pkts;
	bool seen;
} told[MAX_TOLD];
static int told_n;

static void told_free(struct told *t)
{
	free(t->dns);
	free(t->domains);
	free(t->routes);
}

/* Add the comma-separated @list as @key, its first @max items: the helper
 * takes no more
 */
static void m_list(const char *key, const char *list, int max)
{
	const char *e = list;

	for (int i = 0; e && i < max; i++) {
		e = strchr(e, ',');
		e = e ? e + 1 : NULL;
	}
	if (e)
		logmsg("uvpn: helper: %s: only the first %d sent\n", key,
		       max);
	m_add(key, "%.*s", e ? (int)(e - list - 1) : (int)strlen(list),
	      list);
}

static void notice_peer(const struct told *t, const char *state,
			unsigned int retry)
{
	m_start("notice-peer");
	m_add("peer", "%s", t->name);
	m_add("kind", "%s", t->server ? "server" : "mesh");
	m_add("state", "%s", state);
	if (t->remote[0]) {
		m_add("remote", "%s", t->remote);
		m_add("proto", "%s", t->proto);
	}
	if (t->addr[0])
		m_add("addr", "%s", t->addr);
	if (t->vpn4[0])
		m_add("vpn4", "%s", t->vpn4);
	if (t->vpn6[0])
		m_add("vpn6", "%s", t->vpn6);
	m_add("redirect4", "%d", t->redirect4);
	m_add("redirect6", "%d", t->redirect6);
	if (t->dns && t->dns[0])
		m_list("dns", t->dns, 64);
	if (t->domains && t->domains[0])
		m_list("domains", t->domains, 64);
	if (t->routes && t->routes[0])
		m_list("routes", t->routes, 256);
	if (!strcmp(state, "down"))
		m_add("retry", "%u", retry);
	m_send();
}

/* notice-peer for each peer whose state changed since the last report (and
 * "removed" for one gone), notice-stats for each one up whose counters did
 */
static void h_peer_status(const struct platform_peer *peers, int count)
{
	static const char *const state[] = { "down", "connecting", "up",
					     "waiting" };
	ULONGLONG now = GetTickCount64() / 1000;

	for (int i = 0; i < told_n; i++)
		told[i].seen = false;
	for (int i = 0; i < count; i++) {
		const struct platform_peer *p = &peers[i];
		struct told t = { .server = p->server, .state = p->state,
				  .redirect4 = p->redirect4,
				  .redirect6 = p->redirect6, .seen = true };
		int k;

		snprintf(t.name, sizeof(t.name), "%s", p->name);
		snprintf(t.remote, sizeof(t.remote), "%s", p->remote);
		snprintf(t.proto, sizeof(t.proto), "%s", p->proto);
		if (p->transport)
			remote_str(p->transport, t.addr, sizeof(t.addr));
		snprintf(t.vpn4, sizeof(t.vpn4), "%s", p->vpn4 ? p->vpn4 : "");
		snprintf(t.vpn6, sizeof(t.vpn6), "%s", p->vpn6 ? p->vpn6 : "");
		if (p->state == PLATFORM_PEER_DOWN && p->retry_secs)
			t.retry_at = now + p->retry_secs;
		t.dns = strdup(p->dns ? p->dns : "");
		t.domains = strdup(p->domains ? p->domains : "");
		t.routes = strdup(p->routes ? p->routes : "");
		if (!t.dns || !t.domains || !t.routes) {
			told_free(&t);
			continue;
		}

		for (k = 0; k < told_n; k++)
			if (!strcmp(told[k].name, t.name) &&
			    told[k].server == t.server && !told[k].seen)
				break;
		bool fresh = k == told_n;

		if (fresh) {
			if (told_n == MAX_TOLD) {
				told_free(&t);
				continue;
			}
			told_n++;
			told[k] = t;
			told[k].dns = told[k].domains = told[k].routes = NULL;
		} else {
			t.rx_bytes = told[k].rx_bytes;
			t.tx_bytes = told[k].tx_bytes;
			t.rx_pkts = told[k].rx_pkts;
			t.tx_pkts = told[k].tx_pkts;
		}
		/* a retry a second off is the same one, counted down */
		ULONGLONG d = t.retry_at > told[k].retry_at ?
				      t.retry_at - told[k].retry_at :
				      told[k].retry_at - t.retry_at;

		if (fresh || told[k].state != t.state ||
		    strcmp(told[k].remote, t.remote) ||
		    strcmp(told[k].proto, t.proto) ||
		    strcmp(told[k].addr, t.addr) ||
		    strcmp(told[k].vpn4, t.vpn4) ||
		    strcmp(told[k].vpn6, t.vpn6) ||
		    told[k].redirect4 != t.redirect4 ||
		    told[k].redirect6 != t.redirect6 ||
		    !told[k].dns || strcmp(told[k].dns, t.dns) ||
		    strcmp(told[k].domains, t.domains) ||
		    strcmp(told[k].routes, t.routes) || d > 1)
			notice_peer(&t, state[p->state], p->retry_secs);

		if (p->state == PLATFORM_PEER_UP &&
		    (p->rx_bytes != t.rx_bytes || p->tx_bytes != t.tx_bytes ||
		     p->rx_pkts != t.rx_pkts || p->tx_pkts != t.tx_pkts)) {
			t.rx_bytes = p->rx_bytes;
			t.tx_bytes = p->tx_bytes;
			t.rx_pkts = p->rx_pkts;
			t.tx_pkts = p->tx_pkts;
			m_start("notice-stats");
			m_add("peer", "%s", t.name);
			m_add("rx-bytes", "%llu",
			      (unsigned long long)t.rx_bytes);
			m_add("tx-bytes", "%llu",
			      (unsigned long long)t.tx_bytes);
			m_add("rx-packets", "%llu",
			      (unsigned long long)t.rx_pkts);
			m_add("tx-packets", "%llu",
			      (unsigned long long)t.tx_pkts);
			m_send();
		}
		told_free(&told[k]);
		told[k] = t;
	}

	/* the peers gone, in order; the rest move down */
	int w = 0;

	for (int i = 0; i < told_n; i++) {
		if (told[i].seen)
			told[w++] = told[i];
		else {
			notice_peer(&told[i], "removed", 0);
			told_free(&told[i]);
		}
	}
	told_n = w;
}

static void h_socket_created(int fd)
{
	(void)fd;
}

static const struct platform_ops helper_ops = {
	.commit = h_commit,
	.socket_created = h_socket_created,
	.auth_pending = h_auth_pending,
	.peer_status = h_peer_status,
};

/* ------------------------------------------------------------------ */

int helper_attach(void *pipe, char *ifname, size_t ifname_len)
{
	DWORD mode = PIPE_READMODE_MESSAGE;
	char v[256];

	ch = pipe;
	rd.hEvent = CreateEvent(NULL, TRUE, FALSE, NULL);
	wr_ev = CreateEvent(NULL, TRUE, FALSE, NULL);
	if (!rd.hEvent || !wr_ev) {
		logmsg("uvpn: helper: cannot create events\n");
		return -1;
	}
	if (!SetNamedPipeHandleState(ch, &mode, NULL, NULL)) {
		logmsg("uvpn: --helper is not a message-mode pipe (error %lu)\n",
		       (unsigned long)GetLastError());
		return -1;
	}
	post_read();

	m_start("hello");
	m_add("version", "%s", VERSION);
	if (m_send() < 0)
		return -1;
	if (!value(in, "version", v, sizeof(v)) || strcmp(v, VERSION)) {
		logmsg("uvpn: helper speaks another protocol version\n");
		return -1;
	}
	if (!value(in, "ifname", v, sizeof(v)) || !v[0])
		snprintf(v, sizeof(v), "%s", "uvpn");
	for (char *c = v; *c; c++)
		if ((unsigned char)*c < 0x20)
			*c = '?';
	snprintf(ifname, ifname_len, "%s", v);

	platform_use_helper(&helper_ops);
	return 0;
}

void *helper_wait_handle(void)
{
	return rd.hEvent;
}

bool helper_process(void)
{
	char v[16];
	int r;

	while ((r = take(0)) > 0) {
		if (value(in, "ev", v, sizeof(v)))
			on_event(in);
		/* anything else is a late reply: dropped */
	}
	return stop || gone;
}
