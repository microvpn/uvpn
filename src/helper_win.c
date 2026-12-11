// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — the channel to a privileged helper, on Windows (docs/PRIVSEP.md)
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
#include "platform.h"

#define MSG_MAX 65536
#define REPLY_TIMEOUT_MS 10000
#define MAX_DNS_NAMES 8

void uvpn_submit_cr_response(const char *text); /* main.c */

static HANDLE ch = INVALID_HANDLE_VALUE;
static OVERLAPPED rd; /* the one posted read */
static HANDLE wr_ev;
static char rd_buf[MSG_MAX];
static char in[MSG_MAX];
static bool gone; /* the channel closed or broke */
static bool stop; /* ev=shutdown */
static unsigned next_id = 1;

/* What this process asked for, to undo it per server */
static char dns_names[MAX_DNS_NAMES][128];
/* those of dns_names whose servers are for all names (no domain) */
static char dns_all_names[MAX_DNS_NAMES][128];
static char redirect_owner[128];
/* Servers that pushed redirect-gateway while another had it, in order:
 * the first takes it over when the owner goes
 */
struct redirect_req {
	char name[128];
	char remote[INET6_ADDRSTRLEN];
	char gw4[INET6_ADDRSTRLEN];
	char gw6[INET6_ADDRSTRLEN];
	bool v4, v6;
};
static struct redirect_req redirect_wait[MAX_DNS_NAMES];
static int redirect_waiting;
static struct redirect_req redirect_cur; /* the owner's */
static bool quitting; /* helper_quitting() */

/* Whether @a's families include all of @b's */
static bool redirect_covers(const struct redirect_req *a,
			    const struct redirect_req *b)
{
	return (!b->v4 || a->v4) && (!b->v6 || a->v6);
}

void helper_quitting(void)
{
	quitting = true;
}
/* servers that asked for block-outside-dns and have DNS for all names */
static char block_names[MAX_DNS_NAMES][128];
/* the name DNS outside the tunnel is blocked for; empty when not */
static char block_name[128];

/* Record @name in the first free slot of @names */
static void name_add(char names[][128], const char *name)
{
	for (int i = 0; i < MAX_DNS_NAMES; i++) {
		if (!names[i][0]) {
			snprintf(names[i], sizeof(names[i]), "%s", name);
			return;
		}
	}
}

/* Forget @name in @names; false when it was not there */
static bool name_del(char names[][128], const char *name)
{
	for (int i = 0; i < MAX_DNS_NAMES; i++) {
		if (names[i][0] && !strcmp(names[i], name)) {
			names[i][0] = '\0';
			return true;
		}
	}
	return false;
}

static bool names_any(char names[][128])
{
	for (int i = 0; i < MAX_DNS_NAMES; i++)
		if (names[i][0])
			return true;
	return false;
}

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
	char b[8192];
	size_t n;
	bool bad;
} m;

static void m_add(const char *key, const char *fmt, ...)
{
	char v[1024];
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

/* None of them name the interface: it is the one the helper provides */

static int h_link_up(const char *ifname)
{
	(void)ifname;
	m_start("link-up");
	return m_send();
}

static int req_addr(const char *op, const char *addr, int prefix)
{
	m_start(op);
	m_add("addr", "%s", addr);
	m_add("prefix", "%d", prefix);
	return m_send();
}

static int h_addr_add(const char *ifname, const char *addr, int prefix)
{
	(void)ifname;
	if (prefix < (strchr(addr, ':') ? 16 : 8)) {
		/* the helper's floor, as for routes */
		logmsg("uvpn: address %s/%d is wider than the helper takes\n",
		       addr, prefix);
		return -1;
	}
	return req_addr("addr-add", addr, prefix);
}

static int h_addr_del(const char *ifname, const char *addr, int prefix)
{
	(void)ifname;
	return req_addr("addr-del", addr, prefix);
}

static int h_route_add(const char *ifname, const char *dst, int prefix,
		       const char *gateway, const char *src)
{
	(void)ifname;
	(void)src; /* no per-route source on Windows */
	if (prefix < (strchr(dst, ':') ? 16 : 8)) {
		/* the helper's floor: all traffic goes in by redirect-on */
		logmsg("uvpn: route %s/%d is wider than the helper takes; a full tunnel needs redirect-gateway\n",
		       dst, prefix);
		return -1;
	}
	m_start("route-add");
	m_add("dst", "%s", dst);
	m_add("prefix", "%d", prefix);
	if (gateway)
		m_add("gateway", "%s", gateway);
	return m_send();
}

static int h_route_del(const char *ifname, const char *dst, int prefix)
{
	(void)ifname;
	m_start("route-del");
	m_add("dst", "%s", dst);
	m_add("prefix", "%d", prefix);
	return m_send();
}

/* A server's transport address; an IPv4-mapped one as plain IPv4 */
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

/* Whether @dns_name is one of server @name's: "name", or "name#N" */
static bool dns_name_of(const char *dns_name, const char *name)
{
	size_t n = strlen(name);

	return !strncmp(dns_name, name, n) &&
	       (!dns_name[n] || dns_name[n] == '#');
}

/*
 * Use @c's DNS servers: one dns-set for each group of them that is for the
 * same domains, named c->name, then c->name#2 and so on.  dns_names
 * records each, so that h_server_down() can clear them.
 */
static int dns_set(const struct server_config *c)
{
	const char *groups[MAX_DNS_NAMES]; /* their distinct domain lists */
	int n = 0, nfree = 0;

	for (int i = 0; c->dns[i] && n < MAX_DNS_NAMES; i++) {
		int g = 0;

		while (g < n && strcmp(groups[g], c->dns_domains[i]))
			g++;
		if (g == n)
			groups[n++] = c->dns_domains[i];
	}
	for (int i = 0; i < MAX_DNS_NAMES; i++)
		nfree += !dns_names[i][0];
	if (n > nfree) {
		/* they could not be cleared */
		logmsg("uvpn: %s: too many servers with DNS, ignoring its DNS\n",
		       c->name);
		return 0;
	}
	for (int g = 0; g < n; g++) {
		char name[128], doms[512];
		char *save = NULL;
		int nd = 0;

		if (g)
			snprintf(name, sizeof(name), "%s#%d", c->name, g + 1);
		else
			snprintf(name, sizeof(name), "%s", c->name);
		m_start("dns-set");
		m_add("name", "%s", name);
		for (int i = 0; c->dns[i]; i++)
			if (!strcmp(c->dns_domains[i], groups[g]))
				m_add("server", "%s", c->dns[i]);
		snprintf(doms, sizeof(doms), "%s", groups[g]);
		for (char *d = strtok_r(doms, " ", &save); d;
		     d = strtok_r(NULL, " ", &save)) {
			if (nd++ == 8) { /* the helper's limit */
				logmsg("uvpn: %s: too many DNS domains, ignoring '%s'\n",
				       c->name, d);
				continue;
			}
			m_add("domain", "%s", d);
		}
		if (m_send() < 0)
			return -1;
		name_add(dns_names, name);
		if (!*groups[g])
			name_add(dns_all_names, name);
	}
	return 0;
}

/*
 * Block DNS outside the tunnel while everything goes through it: a
 * redirect-gateway is in force and some server's DNS is for all names.
 * The system resolver then uses the tunnel already (NRPT), so the block
 * stops only applications doing their own DNS: leaks.  The block is
 * held under the redirect owner's name.  -1 when the helper refused it.
 */
static int block_update(void)
{
	bool want = (redirect_owner[0] && names_any(dns_all_names)) ||
		    names_any(block_names);
	const char *holder = redirect_owner;

	for (int i = 0; !holder[0] && i < MAX_DNS_NAMES; i++)
		holder = block_names[i];
	if (want && !block_name[0]) {
		m_start("dns-block");
		m_add("name", "%s", holder);
		if (m_send() < 0)
			return -1;
		snprintf(block_name, sizeof(block_name), "%s", holder);
		logmsg("uvpn: blocking DNS outside the tunnel: all names go through it\n");
	} else if (!want && block_name[0]) {
		m_start("dns-unblock");
		m_add("name", "%s", block_name);
		if (m_send() < 0)
			return 0; /* still blocked: tried again next time */
		block_name[0] = '\0';
		logmsg("uvpn: unblocking DNS outside the tunnel: not all names go through it\n");
	}
	return 0;
}

static int redirect_on(const struct redirect_req *r)
{
	m_start("redirect-on");
	m_add("remote", "%s", r->remote);
	if (r->gw4[0])
		m_add("gw4", "%s", r->gw4);
	if (r->gw6[0])
		m_add("gw6", "%s", r->gw6);
	m_add("ipv4", "%d", r->v4);
	m_add("ipv6", "%d", r->v6);
	return m_send();
}

/* Undo what was applied for server @name */
static void server_clear(const char *name)
{
	for (int i = 0; i < MAX_DNS_NAMES; i++) {
		if (dns_names[i][0] && dns_name_of(dns_names[i], name)) {
			m_start("dns-clear");
			m_add("name", "%s", dns_names[i]);
			m_send();
			name_del(dns_all_names, dns_names[i]);
			dns_names[i][0] = '\0';
		}
	}
	name_del(block_names, name);
	for (int i = 0; i < redirect_waiting; i++) {
		if (!strcmp(redirect_wait[i].name, name)) {
			memmove(&redirect_wait[i], &redirect_wait[i + 1],
				(size_t)(--redirect_waiting - i) *
					sizeof(redirect_wait[0]));
			break;
		}
	}
	if (redirect_owner[0] && !strcmp(redirect_owner, name)) {
		m_start("redirect-off");
		m_send();
		redirect_owner[0] = '\0';
		/* not at the end: every server goes then */
		if (redirect_waiting && !quitting && !gone) {
			struct redirect_req r = redirect_wait[0];

			memmove(&redirect_wait[0], &redirect_wait[1],
				(size_t)--redirect_waiting *
					sizeof(redirect_wait[0]));
			redirect_cur = r;
			if (redirect_on(&r) == 0) {
				snprintf(redirect_owner, sizeof(redirect_owner),
					 "%s", r.name);
				logmsg("uvpn: %s: takes over the redirect\n",
				       r.name);
			}
			/* a server reported up must keep its full tunnel:
			 * when one cannot, stop, and the helper undoes all
			 */
			for (int i = -1; !stop && i < redirect_waiting; i++) {
				if (i < 0 ? !redirect_owner[0] :
					    !redirect_covers(&redirect_cur,
							     &redirect_wait[i])) {
					logmsg("uvpn: %s: its redirect cannot be taken over, stopping\n",
					       i < 0 ? r.name :
						       redirect_wait[i].name);
					stop = true;
				}
			}
		}
	}
	block_update();
}

/* A refused request fails the session: a full tunnel must not be
 * reported up with its traffic or DNS outside it
 */
static int h_server_up(const struct server_config *c)
{
	char remote[INET6_ADDRSTRLEN];

	remote_str(c->remote, remote, sizeof(remote));

	/* first: the helper takes DNS servers the tunnel reaches */
	if (c->redirect4 || c->redirect6) {
		struct redirect_req r = { .v4 = c->redirect4,
					  .v6 = c->redirect6 };

		snprintf(r.name, sizeof(r.name), "%s", c->name);
		snprintf(r.remote, sizeof(r.remote), "%s", remote);
		snprintf(r.gw4, sizeof(r.gw4), "%s", c->gw4 ? c->gw4 : "");
		snprintf(r.gw6, sizeof(r.gw6), "%s", c->gw6 ? c->gw6 : "");
		if (!redirect_owner[0]) {
			if (redirect_on(&r) < 0)
				goto fail;
			snprintf(redirect_owner, sizeof(redirect_owner), "%s",
				 c->name);
			redirect_cur = r;
		} else if (redirect_waiting == MAX_DNS_NAMES) {
			logmsg("uvpn: %s: too many servers wait for the redirect\n",
			       c->name);
			goto fail;
		} else if (redirect_covers(&redirect_cur, &r)) {
			redirect_wait[redirect_waiting++] = r;
		} else if (redirect_covers(&r, &redirect_cur)) {
			/* it covers more: it takes the redirect, the owner
			 * waits first in line
			 */
			struct redirect_req old = redirect_cur;

			m_start("redirect-off");
			m_send();
			if (redirect_on(&r) < 0) {
				if (redirect_on(&old) < 0) {
					logmsg("uvpn: %s: its redirect cannot be restored, stopping\n",
					       old.name);
					stop = true;
				}
				goto fail;
			}
			memmove(&redirect_wait[1], &redirect_wait[0],
				(size_t)redirect_waiting++ *
					sizeof(redirect_wait[0]));
			redirect_wait[0] = old;
			redirect_cur = r;
			snprintf(redirect_owner, sizeof(redirect_owner), "%s",
				 c->name);
			logmsg("uvpn: %s: takes over the redirect from %s\n",
			       c->name, old.name);
		} else {
			/* its traffic would stay outside the tunnel */
			logmsg("uvpn: %s: %s holds the redirect, for other families\n",
			       c->name, redirect_owner);
			goto fail;
		}
	}

	if (dns_set(c) < 0)
		goto fail;
	for (int i = 0; c->block_dns && i < MAX_DNS_NAMES; i++) {
		if (dns_all_names[i][0] &&
		    dns_name_of(dns_all_names[i], c->name)) {
			name_add(block_names, c->name);
			break;
		}
	}
	if (block_update() < 0)
		goto fail;

	m_start("notice-connected");
	m_add("name", "%s", c->name);
	m_add("peer", "%s", c->name);
	m_add("remote", "%s", remote);
	if (c->addr4)
		m_add("addr4", "%s", c->addr4);
	if (c->addr6)
		m_add("addr6", "%s", c->addr6);
	if (c->gw4)
		m_add("gw4", "%s", c->gw4);
	if (c->gw6)
		m_add("gw6", "%s", c->gw6);
	m_send();
	return 0;

fail:
	logmsg("uvpn: %s: the helper did not apply its settings\n", c->name);
	server_clear(c->name);
	return -1;
}

static void h_server_down(const char *name)
{
	server_clear(name);
	m_start("notice-disconnected");
	m_add("name", "%s", name);
	m_add("peer", "%s", name);
	m_send();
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

static void h_stats(uint64_t rx_bytes, uint64_t tx_bytes, uint64_t rx_pkts,
		    uint64_t tx_pkts)
{
	m_start("notice-stats");
	m_add("rx-bytes", "%llu", (unsigned long long)rx_bytes);
	m_add("tx-bytes", "%llu", (unsigned long long)tx_bytes);
	m_add("rx-packets", "%llu", (unsigned long long)rx_pkts);
	m_add("tx-packets", "%llu", (unsigned long long)tx_pkts);
	m_send();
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
	ULONGLONG retry_at; /* DOWN: the next attempt, in seconds */
	uint64_t rx_bytes, tx_bytes, rx_pkts, tx_pkts;
	bool seen;
} told[MAX_TOLD];
static int told_n;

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
				  .seen = true };
		int k;

		snprintf(t.name, sizeof(t.name), "%s", p->name);
		snprintf(t.remote, sizeof(t.remote), "%s", p->remote);
		snprintf(t.proto, sizeof(t.proto), "%s", p->proto);
		if (p->addr)
			remote_str(p->addr, t.addr, sizeof(t.addr));
		snprintf(t.vpn4, sizeof(t.vpn4), "%s", p->vpn4 ? p->vpn4 : "");
		snprintf(t.vpn6, sizeof(t.vpn6), "%s", p->vpn6 ? p->vpn6 : "");
		if (p->state == PLATFORM_PEER_DOWN && p->retry_secs)
			t.retry_at = now + p->retry_secs;

		for (k = 0; k < told_n; k++)
			if (!strcmp(told[k].name, t.name) &&
			    told[k].server == t.server && !told[k].seen)
				break;
		bool fresh = k == told_n;

		if (fresh) {
			if (told_n == MAX_TOLD)
				continue;
			told_n++;
			told[k] = t;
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
		    strcmp(told[k].vpn6, t.vpn6) || d > 1)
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
		told[k] = t;
	}

	/* the peers gone, in order; the rest move down */
	int w = 0;

	for (int i = 0; i < told_n; i++) {
		if (told[i].seen)
			told[w++] = told[i];
		else
			notice_peer(&told[i], "removed", 0);
	}
	told_n = w;
}

static void h_configured(const char *ifname)
{
	(void)ifname;
}

static void h_socket_created(int fd)
{
	(void)fd;
}

static const struct platform_ops helper_ops = {
	.link_up = h_link_up,
	.addr_add = h_addr_add,
	.addr_del = h_addr_del,
	.route_add = h_route_add,
	.route_del = h_route_del,
	.server_up = h_server_up,
	.server_down = h_server_down,
	.configured = h_configured,
	.stats = h_stats,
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
	m_add("version", "2");
	if (m_send() < 0)
		return -1;
	if (!value(in, "version", v, sizeof(v)) || strcmp(v, "2")) {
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
