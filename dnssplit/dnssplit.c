// SPDX-License-Identifier: MPL-2.0
/*
 * dnssplit: per-domain DNS servers for a system that knows one resolver.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#include <string.h>

#include "dnssplit.h"

#define DNS_HDR 12

static uint16_t be16(const uint8_t *p)
{
	return (uint16_t)(p[0] << 8 | p[1]);
}

static char lower(char c)
{
	return c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c;
}

/*
 * The one question of @msg: its name into @name, the offset past its type
 * and class, or -1.  Flags are the caller's.
 */
static int question(const uint8_t *msg, size_t len, char *name)
{
	size_t off = DNS_HDR, n = 0;

	if (len < DNS_HDR || be16(msg + 4) != 1)
		return -1;
	for (;;) {
		if (off >= len)
			return -1;
		uint8_t l = msg[off++];

		if (l == 0)
			break;
		if (l > 63 || len - off < l) /* a pointer, or past the end */
			return -1;
		/* a separator, the label and the NUL fit */
		if (n + (n ? 1 : 0) + l + 1 > DNSSPLIT_NAMELEN)
			return -1;
		if (n)
			name[n++] = '.';
		for (uint8_t i = 0; i < l; i++) {
			char c = (char)msg[off + i];

			if (c < 0x21 || c > 0x7e || c == '.')
				return -1;
			name[n++] = lower(c);
		}
		off += l;
	}
	name[n] = '\0';
	if (len - off < 4) /* type and class */
		return -1;
	return (int)(off + 4);
}

int dnssplit_query_name(const uint8_t *msg, size_t len, char *name)
{
	/* QR clear, opcode QUERY */
	if (len < DNS_HDR || (msg[2] & 0xf8) != 0)
		return -1;
	return question(msg, len, name);
}

/* @domain's length without a final dot */
static size_t dom_len(const char *domain)
{
	size_t l = strlen(domain);

	return l && domain[l - 1] == '.' ? l - 1 : l;
}

bool dnssplit_name_in(const char *name, const char *domain)
{
	size_t nl = strlen(name), dl = dom_len(domain);

	if (dl == 0)
		return true;
	if (dl > nl || (dl < nl && name[nl - dl - 1] != '.'))
		return false;
	for (size_t i = 0; i < dl; i++)
		if (lower(name[nl - dl + i]) != lower(domain[i]))
			return false;
	return true;
}

int dnssplit_pick(const struct dnssplit_rec *rec, int n, const char *name)
{
	int best = -1, all = -1;
	size_t best_len = 0;

	for (int r = 0; r < n; r++) {
		if (rec[r].ndomains == 0) {
			if (all < 0)
				all = r;
			continue;
		}
		for (int d = 0; d < rec[r].ndomains; d++) {
			const char *dom = rec[r].domains[d];
			size_t l = dom_len(dom);

			if ((best < 0 || l > best_len) &&
			    dnssplit_name_in(name, dom)) {
				best = r;
				best_len = l;
			}
		}
	}
	return best >= 0 ? best : all;
}

/* ------------------------------------------------------------------ */
/* The filter                                                           */
/* ------------------------------------------------------------------ */

#define DNS_PORT 53
#define DOT_PORT 853
#define RC_SERVFAIL 2

static void put16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)v;
}

static size_t alen(int fam)
{
	return fam == 4 ? 4 : 16;
}

static size_t iphdr(int fam)
{
	return fam == 4 ? 20 : 40;
}

/* An IP packet of transport @proto, not a later fragment, with no IPv6
 * extension header
 */
struct l4 {
	int fam; /* the IP version */
	size_t off; /* the transport header's */
	size_t iplen; /* the packet's, by its header */
	uint8_t *src, *dst;
};

static bool l4_of(uint8_t *p, size_t len, int proto, struct l4 *l)
{
	if (len < 20)
		return false;
	l->fam = p[0] >> 4;
	if (l->fam == 4) {
		l->off = (size_t)(p[0] & 0x0f) * 4;
		l->iplen = be16(p + 2);
		/* neither a later fragment nor one with more */
		if (l->off < 20 || p[9] != proto || (be16(p + 6) & 0x3fff))
			return false;
		l->src = p + 12;
		l->dst = p + 16;
	} else if (l->fam == 6 && len >= 40) {
		l->off = 40;
		l->iplen = 40 + (size_t)be16(p + 4);
		if (p[6] != proto)
			return false;
		l->src = p + 8;
		l->dst = p + 24;
	} else {
		return false;
	}
	return l->iplen <= len && l->iplen >= l->off + 4;
}

/* A UDP datagram */
struct udp {
	int fam;
	size_t l4; /* the UDP header's offset */
	size_t ulen; /* UDP length, header included */
	uint8_t *src, *dst;
	uint16_t sport, dport;
};

static bool udp_of(uint8_t *p, size_t len, struct udp *u)
{
	struct l4 l;

	if (!l4_of(p, len, 17, &l) || l.iplen < l.off + 8)
		return false;
	u->fam = l.fam;
	u->l4 = l.off;
	u->src = l.src;
	u->dst = l.dst;
	u->ulen = be16(p + l.off + 4);
	if (u->ulen < 8 || u->ulen > l.iplen - l.off)
		return false;
	u->sport = be16(p + l.off);
	u->dport = be16(p + l.off + 2);
	return true;
}

/* Ones' complement sum of @len bytes added to @sum */
static uint32_t sum16(uint32_t sum, const uint8_t *p, size_t len)
{
	for (size_t i = 0; i + 1 < len; i += 2)
		sum += be16(p + i);
	if (len & 1)
		sum += (uint32_t)p[len - 1] << 8;
	return sum;
}

static uint16_t fold(uint32_t sum)
{
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return (uint16_t)~sum;
}

/* RFC 1624: the checksum at @c once @old became @neu (@n bytes) */
static void csum_fix(uint8_t *c, const uint8_t *old, const uint8_t *neu,
		     size_t n)
{
	uint32_t sum = (uint16_t)~be16(c);

	for (size_t i = 0; i < n; i += 2) {
		sum += (uint16_t)~be16(old + i);
		sum += be16(neu + i);
	}
	put16(c, fold(sum));
}

/* A UDP checksum of zero is sent as all ones */
static void csum_nonzero(uint8_t *c)
{
	if (!be16(c))
		put16(c, 0xffff);
}

/* Set address @at of datagram @p (@u) to @neu, checksums following */
static void readdress(uint8_t *p, const struct udp *u, uint8_t *at,
		      const uint8_t *neu)
{
	size_t n = alen(u->fam);
	uint8_t old[16];
	uint8_t *uc = p + u->l4 + 6;

	memcpy(old, at, n);
	if (u->fam == 4)
		csum_fix(p + 10, old, neu, 4);
	/* an IPv4 UDP checksum of zero is none */
	if (u->fam == 6 || be16(uc)) {
		csum_fix(uc, old, neu, n);
		csum_nonzero(uc);
	}
	memcpy(at, neu, n);
}

/*
 * A datagram from @from:53 to @to:@dport carrying @mlen bytes of @msg into
 * @out, its UDP checksum still to fill: the DNS message in it, or NULL
 * when it does not fit
 */
static uint8_t *datagram(int fam, const uint8_t *from, const uint8_t *to,
			 uint16_t dport, const uint8_t *msg, size_t mlen,
			 struct dnssplit_out *out)
{
	size_t ip = iphdr(fam), n = ip + 8 + mlen;
	uint8_t *o = out->buf;

	if (n > out->cap || n > 0xffff)
		return NULL;
	memset(o, 0, ip + 8);
	if (fam == 4) {
		o[0] = 0x45;
		put16(o + 2, (uint16_t)n);
		o[6] = 0x40; /* DF */
		o[8] = 64;
		o[9] = 17;
		memcpy(o + 12, from, 4);
		memcpy(o + 16, to, 4);
		put16(o + 10, fold(sum16(0, o, 20)));
	} else {
		o[0] = 0x60;
		put16(o + 4, (uint16_t)(8 + mlen));
		o[6] = 17;
		o[7] = 64;
		memcpy(o + 8, from, 16);
		memcpy(o + 24, to, 16);
	}
	put16(o + ip, DNS_PORT);
	put16(o + ip + 2, dport);
	put16(o + ip + 4, (uint16_t)(8 + mlen));
	memcpy(o + ip + 8, msg, mlen);
	out->len = n;
	return o + ip + 8;
}

static void udp_csum(int fam, struct dnssplit_out *out)
{
	size_t ip = iphdr(fam), ulen = out->len - ip;
	uint8_t *o = out->buf;
	uint32_t sum = sum16(0, o + (fam == 4 ? 12 : 8), alen(fam) * 2);

	sum += 17 + (uint32_t)ulen;
	put16(o + ip + 6, fold(sum16(sum, o + ip, ulen)));
	csum_nonzero(o + ip + 6);
}

/* The empty SERVFAIL reply to query @dns (its question @qend bytes) from
 * datagram @u, coming from @a
 */
static enum dnssplit_verdict servfail(const struct udp *u, const uint8_t *dns,
				      size_t qend, const uint8_t *a,
				      struct dnssplit_out *out)
{
	uint8_t *m = datagram(u->fam, a, u->src, u->sport, dns, qend, out);

	if (!m)
		return DNSSPLIT_PASS;
	m[2] = (uint8_t)(0x80 | (dns[2] & 0x01)); /* QR, RD as asked */
	m[3] = 0x80 | RC_SERVFAIL; /* RA */
	memset(m + 6, 0, 6); /* no answer, authority or additional */
	udp_csum(u->fam, out);
	return DNSSPLIT_ANSWER;
}

static const uint8_t *resolver(const struct dnssplit *d, int fam)
{
	if (fam == 4)
		return d->has_a4 ? d->a4 : NULL;
	return d->has_a6 ? d->a6 : NULL;
}

static const uint8_t *server(const struct dnssplit_rec *r, int fam)
{
	if (fam == 4)
		return r->has4 ? r->srv4 : NULL;
	return r->has6 ? r->srv6 : NULL;
}

void dnssplit_init(struct dnssplit *d, const struct dnssplit_rec *rec, int n,
		   enum dnssplit_unmatched unmatched)
{
	uint32_t next_id = d->next_id;

	memset(d, 0, sizeof(*d));
	d->next_id = next_id;
	if (n > DNSSPLIT_MAX_RECORDS)
		n = DNSSPLIT_MAX_RECORDS;
	if (n > 0)
		memcpy(d->rec, rec, (size_t)n * sizeof(*rec));
	d->nrec = n < 0 ? 0 : n;
	d->unmatched = unmatched;
	d->all = -1;
	for (int r = 0; r < d->nrec && d->all < 0; r++)
		if (d->rec[r].ndomains == 0)
			d->all = r;
	for (int fam = 4; fam <= 6; fam += 2) {
		const uint8_t *a = NULL;

		if (d->all >= 0)
			a = server(&d->rec[d->all], fam);
		for (int r = 0; r < d->nrec && !a; r++)
			a = server(&d->rec[r], fam);
		if (a && fam == 4) {
			memcpy(d->a4, a, 4);
			d->has_a4 = true;
		} else if (a) {
			memcpy(d->a6, a, 16);
			d->has_a6 = true;
		}
	}
}

static bool live(int64_t t, int64_t now)
{
	return t && now - t <= DNSSPLIT_TIMEOUT_MS;
}

/* TCP to A:853 */
static bool to_dot(const struct dnssplit *d, uint8_t *pkt, size_t len)
{
	struct l4 l;
	const uint8_t *a;

	if (!l4_of(pkt, len, 6, &l) || be16(pkt + l.off + 2) != DOT_PORT)
		return false;
	a = resolver(d, l.fam);
	return a && !memcmp(l.dst, a, alen(l.fam));
}

/* A query for a name no record holds, kept for its answer from outside */
static enum dnssplit_verdict outside(struct dnssplit *d, const struct udp *u,
				     const uint8_t *dns, size_t dlen,
				     size_t qend, const char *name,
				     int64_t now, struct dnssplit_out *out)
{
	struct dnssplit_pend *pe = &d->pend[0];

	if (dlen > out->cap)
		return DNSSPLIT_PASS;
	/* a free entry, else the oldest */
	for (size_t i = 0; i < DNSSPLIT_PENDING; i++) {
		if (!live(d->pend[i].t, now)) {
			pe = &d->pend[i];
			break;
		}
		if (d->pend[i].t < pe->t)
			pe = &d->pend[i];
	}
	if (++d->next_id == 0)
		d->next_id = 1;
	pe->t = now;
	pe->id = d->next_id;
	pe->fam = u->fam;
	memcpy(pe->client, u->src, alen(u->fam));
	pe->cport = u->sport;
	pe->qid = be16(dns);
	memcpy(pe->name, name, DNSSPLIT_NAMELEN);
	memcpy(pe->tc, dns + qend - 4, 4);
	memcpy(out->buf, dns, dlen);
	out->len = dlen;
	out->id = pe->id;
	return DNSSPLIT_OUTSIDE;
}

enum dnssplit_verdict dnssplit_tx(struct dnssplit *d, uint8_t *pkt,
				  size_t len, int64_t (*now)(void),
				  struct dnssplit_out *out)
{
	struct udp u;
	char name[DNSSPLIT_NAMELEN];

	if (!udp_of(pkt, len, &u) || u.dport != DNS_PORT)
		return to_dot(d, pkt, len) ? DNSSPLIT_DROP : DNSSPLIT_PASS;
	const uint8_t *a = resolver(d, u.fam);
	size_t n = alen(u.fam);

	if (!a || memcmp(u.dst, a, n))
		return DNSSPLIT_PASS;

	const uint8_t *dns = pkt + u.l4 + 8;
	size_t dlen = u.ulen - 8;
	int qend = dnssplit_query_name(dns, dlen, name);

	if (qend < 0)
		return d->unmatched == DNSSPLIT_ASK_OUTSIDE && d->all < 0 ?
			       DNSSPLIT_DROP :
			       DNSSPLIT_PASS;

	int r = dnssplit_pick(d->rec, d->nrec, name);

	if (r < 0 && d->unmatched == DNSSPLIT_ASK_OUTSIDE)
		return outside(d, &u, dns, dlen, (size_t)qend, name, now(),
			       out);
	if (r < 0)
		return DNSSPLIT_PASS;

	const uint8_t *s = server(&d->rec[r], u.fam);

	if (!s) /* the record has no server of this family */
		return servfail(&u, dns, (size_t)qend, a, out);
	if (!memcmp(s, a, n))
		return DNSSPLIT_PASS;

	int64_t t = now();
	struct dnssplit_flow *f = &d->flow[0];

	for (size_t i = 0; i < DNSSPLIT_FLOWS; i++) {
		if (!live(d->flow[i].t, t)) {
			f = &d->flow[i];
			break;
		}
		if (d->flow[i].t < f->t)
			f = &d->flow[i];
	}
	f->t = t;
	f->fam = u.fam;
	memcpy(f->client, u.src, n);
	memcpy(f->server, s, n);
	f->cport = u.sport;
	f->qid = be16(dns);
	readdress(pkt, &u, u.dst, s);
	return DNSSPLIT_PASS;
}

void dnssplit_rx(struct dnssplit *d, uint8_t *pkt, size_t len,
		 int64_t (*now)(void))
{
	struct udp u;

	if (!udp_of(pkt, len, &u) || u.sport != DNS_PORT || u.ulen < 8 + 2)
		return;
	const uint8_t *a = resolver(d, u.fam);
	size_t n = alen(u.fam);
	uint16_t qid = be16(pkt + u.l4 + 8);
	int64_t t;

	if (!a)
		return;
	t = now();
	for (size_t i = 0; i < DNSSPLIT_FLOWS; i++) {
		struct dnssplit_flow *f = &d->flow[i];

		if (!live(f->t, t) || f->fam != u.fam || f->cport != u.dport ||
		    f->qid != qid || memcmp(f->server, u.src, n) ||
		    memcmp(f->client, u.dst, n))
			continue;
		f->t = 0;
		readdress(pkt, &u, u.src, a);
		return;
	}
}

int dnssplit_answer(struct dnssplit *d, uint32_t id, const uint8_t *msg,
		    size_t len, int64_t now, struct dnssplit_out *out)
{
	struct dnssplit_pend *pe = NULL;
	char name[DNSSPLIT_NAMELEN];
	int qend;

	for (size_t i = 0; i < DNSSPLIT_PENDING && !pe; i++)
		if (live(d->pend[i].t, now) && d->pend[i].id == id)
			pe = &d->pend[i];
	if (!pe || len < DNS_HDR || be16(msg) != pe->qid || !(msg[2] & 0x80))
		return -1;
	/* the answer to the question asked */
	qend = question(msg, len, name);
	if (qend < 0 || strcmp(name, pe->name) ||
	    memcmp(msg + qend - 4, pe->tc, 4))
		return -1;

	const uint8_t *a = resolver(d, pe->fam);
	uint8_t *m;

	if (!a)
		return -1;
	m = datagram(pe->fam, a, pe->client, pe->cport, msg, len, out);
	if (!m) {
		/* too large: its header and question, SERVFAIL */
		m = datagram(pe->fam, a, pe->client, pe->cport, msg,
			     (size_t)qend, out);
		if (!m)
			return -1;
		m[2] &= (uint8_t)~0x02;
		m[3] = (uint8_t)((m[3] & 0xf0) | RC_SERVFAIL);
		memset(m + 6, 0, 6);
	}
	udp_csum(pe->fam, out);
	pe->t = 0;
	return 0;
}
