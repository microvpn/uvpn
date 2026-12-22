// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — split DNS on an embedder's device
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#include "compat.h"

#include <stdlib.h>
#include <string.h>

#include "clock.h"
#include "dnssplit.h"
#include "log.h"
#include "netset.h"
#include "platform.h"
#include "splitdns.h"

#ifndef _WIN32
#include <fcntl.h>
#include <pthread.h>
#include <unistd.h>
#endif

#define MAX_ANSWERS 64

_Static_assert(NETSET_DOMLEN == DNSSPLIT_NAMELEN, "domain length");
_Static_assert(NETSET_MAX_DNS <= DNSSPLIT_MAX_RECORDS, "record count");
_Static_assert(NETSET_MAX_DNS_DOMAINS <= DNSSPLIT_MAX_DOMAINS, "domain count");

static struct {
	bool on;
	struct dnssplit ds;
} g;

/* the largest packet libdco writes to the tun */
static uint8_t g_out[4096];

static enum ldco_inner_verdict on_tx(uint8_t *pkt, size_t len, void *user)
{
	struct dnssplit_out o = { .buf = g_out, .cap = sizeof(g_out) };

	switch (dnssplit_tx(&g.ds, pkt, len, now_ms, &o)) {
	case DNSSPLIT_PASS:
		return LDCO_INNER_PASS;
	case DNSSPLIT_DROP:
		break;
	case DNSSPLIT_ANSWER:
		ldco_inner_deliver(user, o.buf, o.len);
		break;
	case DNSSPLIT_OUTSIDE:
		platform->resolve_outside(o.id, o.buf, o.len);
		break;
	}
	return LDCO_INNER_DROP;
}

static enum ldco_inner_verdict on_rx(uint8_t *pkt, size_t len, void *user)
{
	(void)user;
	dnssplit_rx(&g.ds, pkt, len, now_ms);
	return LDCO_INNER_PASS;
}

static const struct ldco_inner_ops inner_ops = {
	.size = sizeof(struct ldco_inner_ops),
	.tx = on_tx,
	.rx = on_rx,
};

/* @s's records as dnssplit's, each with its first server of a family */
static int records(const struct uvpn_netset *s, struct dnssplit_rec *rec)
{
	int n = s->ndns;

	memset(rec, 0, DNSSPLIT_MAX_RECORDS * sizeof(*rec));
	for (int i = 0; i < n; i++) {
		const struct netset_dns *d = &s->dns[i];
		struct dnssplit_rec *r = &rec[i];

		for (int k = 0; k < d->ndomains; k++)
			memcpy(r->domains[k], d->domains[k], NETSET_DOMLEN);
		r->ndomains = d->ndomains;
		for (int k = 0; k < d->nservers; k++) {
			const struct netset_ip *v = &d->servers[k];

			if (v->fam == AF_INET && !r->has4) {
				memcpy(r->srv4, v->b, 4);
				r->has4 = true;
			} else if (v->fam == AF_INET6 && !r->has6) {
				memcpy(r->srv6, v->b, 16);
				r->has6 = true;
			}
		}
	}
	return n;
}

/* The one record the system is told: A for the names the records hold.
 * Whether some domains did not fit.
 */
static bool view(struct uvpn_netset *s)
{
	struct netset_dns v;
	bool all = false, full = false;

	memset(&v, 0, sizeof(v));
	if (g.ds.has_a4) {
		v.servers[v.nservers].fam = AF_INET;
		memcpy(v.servers[v.nservers++].b, g.ds.a4, 4);
	}
	if (g.ds.has_a6) {
		v.servers[v.nservers].fam = AF_INET6;
		memcpy(v.servers[v.nservers++].b, g.ds.a6, 16);
	}
	for (int i = 0; i < s->ndns; i++)
		all |= s->dns[i].ndomains == 0;
	for (int i = 0; i < s->ndns && !all; i++)
		for (int k = 0; k < s->dns[i].ndomains; k++) {
			const char *dom = s->dns[i].domains[k];
			bool seen = false;

			for (int m = 0; m < v.ndomains && !seen; m++)
				seen = !strcmp(v.domains[m], dom);
			if (seen)
				continue;
			if (v.ndomains == NETSET_MAX_DNS_DOMAINS) {
				full = true;
				continue;
			}
			memcpy(v.domains[v.ndomains++], dom, NETSET_DOMLEN);
		}
	memset(s->dns, 0, sizeof(s->dns));
	s->dns[0] = v;
	s->ndns = 1;
	return full;
}

void splitdns_fit(ldco_context_t *dco, struct uvpn_netset *s)
{
#ifdef _WIN32
	bool outside = false; /* no answers come back */
#else
	bool outside = platform->resolve_outside != NULL;
#endif
	bool scoped = s->ndns == 1 && s->dns[0].ndomains > 0;
	bool on = platform_is_managed_tun() && ldco_is_userspace(dco) &&
		  (s->ndns > 1 || (outside && scoped));
	struct dnssplit_rec rec[DNSSPLIT_MAX_RECORDS];
	enum dnssplit_unmatched unmatched =
		outside ? DNSSPLIT_ASK_OUTSIDE : DNSSPLIT_ASK_A;

	if (!on) {
		if (g.on) {
			ldco_set_inner(dco, NULL, NULL);
			g.on = false;
			logmsg("uvpn: split DNS off\n");
		}
		return;
	}
	int n = records(s, rec);
	/* the same records keep the queries in flight */
	bool changed = !g.on || n != g.ds.nrec ||
		       unmatched != g.ds.unmatched ||
		       memcmp(rec, g.ds.rec, sizeof(rec));

	if (changed) {
		dnssplit_init(&g.ds, rec, n, unmatched);
		logmsg("uvpn: split DNS over %d records\n", n);
	}
	if (!g.on) {
		int ret = ldco_set_inner(dco, &inner_ops, dco);

		if (ret < 0) {
			logmsg("uvpn: split DNS: %s\n", strerror(-ret));
			return; /* the records as they are */
		}
		g.on = true;
	}
	/* the system asks its own resolver for names under the rest */
	if (view(s) && changed && !outside)
		logmsg("uvpn: split DNS: more than %d domains, the others are resolved outside the tunnel\n",
		       NETSET_MAX_DNS_DOMAINS);
}

/* ------------------------------------------------------------------ */
/* Answers from outside, from any thread                                */
/* ------------------------------------------------------------------ */

#ifndef _WIN32
struct answer {
	struct answer *next;
	uint32_t id;
	size_t len;
	uint8_t msg[];
};

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static struct answer *head, **tail = &head;
static int count;
static int wake_fd[2] = { -1, -1 };

int uvpn_dns_answer(uint32_t id, const uint8_t *msg, size_t len)
{
	struct answer *a;
	int ret = -1;

	if (!msg || len < 12 || len > 65535)
		return -1;
	a = malloc(sizeof(*a) + len);
	if (!a)
		return -1;
	a->next = NULL;
	a->id = id;
	a->len = len;
	memcpy(a->msg, msg, len);
	pthread_mutex_lock(&lock);
	if (wake_fd[1] >= 0 && count < MAX_ANSWERS) {
		*tail = a;
		tail = &a->next;
		count++;
		a = NULL;
		ret = 0;
		if (write(wake_fd[1], "", 1) < 0) {
			/* full: a wake is pending already */
		}
	}
	pthread_mutex_unlock(&lock);
	free(a);
	return ret;
}

void splitdns_take(ldco_context_t *dco)
{
	struct answer *list;
	char buf[64];

	pthread_mutex_lock(&lock);
	while (wake_fd[0] >= 0 && read(wake_fd[0], buf, sizeof(buf)) > 0)
		;
	list = head;
	head = NULL;
	tail = &head;
	count = 0;
	pthread_mutex_unlock(&lock);
	while (list) {
		struct answer *a = list;
		struct dnssplit_out o = { .buf = g_out, .cap = sizeof(g_out) };

		list = a->next;
		if (g.on &&
		    dnssplit_answer(&g.ds, a->id, a->msg, a->len, now_ms(),
				    &o) == 0)
			ldco_inner_deliver(dco, o.buf, o.len);
		free(a);
	}
}

int splitdns_wake(void)
{
	pthread_mutex_lock(&lock);
	if (wake_fd[0] < 0 && platform->resolve_outside &&
	    pipe(wake_fd) == 0) {
		for (int i = 0; i < 2; i++) {
			fcntl(wake_fd[i], F_SETFL,
			      fcntl(wake_fd[i], F_GETFL) | O_NONBLOCK);
			fcntl(wake_fd[i], F_SETFD, FD_CLOEXEC);
		}
	}
	pthread_mutex_unlock(&lock);
	return wake_fd[0];
}

void splitdns_stop(void)
{
	struct answer *list;

	pthread_mutex_lock(&lock);
	list = head;
	head = NULL;
	tail = &head;
	count = 0;
	for (int i = 0; i < 2; i++) {
		if (wake_fd[i] >= 0)
			close(wake_fd[i]);
		wake_fd[i] = -1;
	}
	pthread_mutex_unlock(&lock);
	while (list) {
		struct answer *a = list;

		list = a->next;
		free(a);
	}
	g.on = false;
}
#else
/* Windows has split DNS of its own (NRPT) */
int uvpn_dns_answer(uint32_t id, const uint8_t *msg, size_t len)
{
	(void)id;
	(void)msg;
	(void)len;
	return -1;
}

void splitdns_take(ldco_context_t *dco)
{
	(void)dco;
}

int splitdns_wake(void)
{
	return -1;
}

void splitdns_stop(void)
{
	g.on = false;
}
#endif
