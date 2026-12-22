/* SPDX-License-Identifier: MPL-2.0 */
/*
 * dnssplit: the query name, the domain match, the filter and its tables.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "dnssplit.h"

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

#define T0    1000
#define CPORT 40000

static const uint8_t C4[4] = { 192, 0, 0, 8 };
static const uint8_t C4B[4] = { 192, 0, 0, 9 };
static const uint8_t S0_4[4] = { 10, 0, 0, 53 };
static const uint8_t S1_4[4] = { 10, 1, 0, 53 };
static const uint8_t S2_4[4] = { 10, 2, 0, 53 };
static const uint8_t X4[4] = { 10, 9, 9, 9 };
static const uint8_t C6[16] = { 0xfd, 0, [15] = 8 };
static const uint8_t S0_6[16] = { 0xfd, 0, [15] = 0x53 };
static const uint8_t S1_6[16] = { 0xfd, 1, [15] = 0x53 };
static const uint8_t S3_6[16] = { 0xfd, 3, [15] = 0x53 };

static uint16_t be16(const uint8_t *p)
{
	return (uint16_t)(p[0] << 8 | p[1]);
}

static void put16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)v;
}

static uint32_t sum16(uint32_t s, const uint8_t *p, size_t n)
{
	for (size_t i = 0; i + 1 < n; i += 2)
		s += be16(p + i);
	if (n & 1)
		s += (uint32_t)p[n - 1] << 8;
	return s;
}

static uint16_t fold(uint32_t s)
{
	while (s >> 16)
		s = (s & 0xffff) + (s >> 16);
	return (uint16_t)(s ^ 0xffff);
}

/* The UDP checksum of datagram @p (its header at @l4), folded: 0 if it holds */
static uint16_t udp_fold(const uint8_t *p, size_t l4)
{
	int fam = p[0] >> 4;
	size_t al = fam == 4 ? 4 : 16, ulen = be16(p + l4 + 4);
	uint32_t s = sum16(0, p + (fam == 4 ? 12 : 8), 2 * al);

	s += 17 + (uint32_t)ulen;
	return fold(sum16(s, p + l4, ulen));
}

static void set_udp_csum(uint8_t *p, size_t l4)
{
	uint16_t c;

	put16(p + l4 + 6, 0);
	c = udp_fold(p, l4);
	put16(p + l4 + 6, c ? c : 0xffff);
}

/* Whether the checksums of @p (UDP header at @l4) hold, from scratch */
static bool csums_ok(const uint8_t *p, size_t l4)
{
	/* within the smallest buffer here, whatever a broken filter wrote */
	if (l4 + be16(p + l4 + 4) > 600)
		return false;
	if (p[0] >> 4 == 4) {
		if (fold(sum16(0, p, l4)) != 0)
			return false;
		if (!be16(p + l4 + 6))
			return true; /* none */
	}
	return be16(p + l4 + 6) != 0 && udp_fold(p, l4) == 0;
}

/* A query for @name ("" the root), id @id, flags byte @f2, into @m: length */
static size_t query(uint8_t *m, const char *name, uint16_t id, uint8_t f2)
{
	size_t n = 12;

	memset(m, 0, 12);
	put16(m, id);
	m[2] = f2;
	put16(m + 4, 1);
	while (*name) {
		size_t l = strcspn(name, ".");

		m[n++] = (uint8_t)l;
		memcpy(m + n, name, l);
		n += l;
		name += l;
		if (*name == '.')
			name++;
	}
	m[n++] = 0;
	put16(m + n, 1);
	put16(m + n + 2, 1);
	return n + 4;
}

/* @m (@ml) made an answer with one A record, into @a: length */
static size_t answer_of(uint8_t *a, const uint8_t *m, size_t ml)
{
	static const uint8_t rr[] = { 0xc0, 0x0c, 0, 1, 0, 1, 0, 0,
				      0,    60,   0, 4, 1, 2, 3, 4 };

	memcpy(a, m, ml);
	a[2] |= 0x80;
	a[3] = 0x80;
	put16(a + 6, 1);
	memcpy(a + ml, rr, sizeof(rr));
	return ml + sizeof(rr);
}

/* A UDP datagram of family @fam carrying @msg: its length */
static size_t mkudp(uint8_t *p, int fam, const uint8_t *src, const uint8_t *dst,
		    uint16_t sport, uint16_t dport, const uint8_t *msg,
		    size_t mlen, bool csum)
{
	size_t ip = fam == 4 ? 20 : 40;

	memset(p, 0, ip + 8);
	if (fam == 4) {
		p[0] = 0x45;
		put16(p + 2, (uint16_t)(ip + 8 + mlen));
		p[8] = 64;
		p[9] = 17;
		memcpy(p + 12, src, 4);
		memcpy(p + 16, dst, 4);
		put16(p + 10, fold(sum16(0, p, 20)));
	} else {
		p[0] = 0x60;
		put16(p + 4, (uint16_t)(8 + mlen));
		p[6] = 17;
		p[7] = 64;
		memcpy(p + 8, src, 16);
		memcpy(p + 24, dst, 16);
	}
	put16(p + ip, sport);
	put16(p + ip + 2, dport);
	put16(p + ip + 4, (uint16_t)(8 + mlen));
	memcpy(p + ip + 8, msg, mlen);
	if (csum || fam == 6)
		set_udp_csum(p, ip);
	return ip + 8 + mlen;
}

static struct dnssplit_rec mkrec(const char *d0, const char *d1,
				 const uint8_t *s4, const uint8_t *s6)
{
	struct dnssplit_rec r;

	memset(&r, 0, sizeof(r));
	if (d0)
		snprintf(r.domains[r.ndomains++], DNSSPLIT_NAMELEN, "%s", d0);
	if (d1)
		snprintf(r.domains[r.ndomains++], DNSSPLIT_NAMELEN, "%s", d1);
	if (s4) {
		memcpy(r.srv4, s4, 4);
		r.has4 = true;
	}
	if (s6) {
		memcpy(r.srv6, s6, 16);
		r.has6 = true;
	}
	return r;
}

static struct dnssplit g_d;
static uint8_t g_obuf[2048];
static struct dnssplit_out g_o;

static int64_t g_now;

static int64_t clock_ms(void)
{
	return g_now;
}

/* The filter at @now */
static enum dnssplit_verdict tx(uint8_t *pkt, size_t len, int64_t now,
				struct dnssplit_out *out)
{
	g_now = now;
	return dnssplit_tx(&g_d, pkt, len, clock_ms, out);
}

static void rx(uint8_t *pkt, size_t len, int64_t now)
{
	g_now = now;
	dnssplit_rx(&g_d, pkt, len, clock_ms);
}

static void reset_out(void)
{
	memset(g_obuf, 0xee, sizeof(g_obuf));
	g_o = (struct dnssplit_out){ .buf = g_obuf, .cap = sizeof(g_obuf) };
}

/*
 * A record for every name second, so A is its server, not the first
 * record's: S0 for all names, S1 for corp.example, only IPv6 for
 * v6only.example, only IPv4 for v4only.example, A itself for same.example
 */
static void setup_split(void)
{
	struct dnssplit_rec r[5];

	r[0] = mkrec("corp.example", NULL, S1_4, S1_6);
	r[1] = mkrec(NULL, NULL, S0_4, S0_6);
	r[2] = mkrec("v6only.example", NULL, NULL, S3_6);
	r[3] = mkrec("v4only.example", NULL, S2_4, NULL);
	r[4] = mkrec("same.example", NULL, S0_4, S0_6);
	dnssplit_init(&g_d, r, 5, DNSSPLIT_ASK_A);
	reset_out();
}

/* No record for every name: A is corp.example's S1 */
static void setup_scoped(enum dnssplit_unmatched u)
{
	struct dnssplit_rec r[2];

	r[0] = mkrec("corp.example", NULL, S1_4, S1_6);
	r[1] = mkrec("v4only.example", NULL, S2_4, NULL);
	dnssplit_init(&g_d, r, 2, u);
	reset_out();
}

/* ------------------------------------------------------------------ */

static void test_query_name(void)
{
	uint8_t m[600];
	char name[DNSSPLIT_NAMELEN];
	size_t n;

	n = query(m, "www.Example.COM", 7, 0x01);
	CHECK(dnssplit_query_name(m, n, name) == (int)n);
	CHECK(!strcmp(name, "www.example.com"));

	/* trailing bytes past the question are not looked at */
	m[n] = 0xff;
	CHECK(dnssplit_query_name(m, n + 1, name) == (int)n);

	n = query(m, "", 7, 0);
	CHECK(dnssplit_query_name(m, n, name) == 17);
	CHECK(!strcmp(name, ""));

	/* printable edges */
	n = query(m, "!~", 7, 0);
	CHECK(dnssplit_query_name(m, n, name) == (int)n && !strcmp(name, "!~"));

	n = query(m, "a.b", 7, 0x01);
	m[2] = 0x81; /* QR */
	CHECK(dnssplit_query_name(m, n, name) == -1);
	m[2] = 0x08; /* opcode 1 */
	CHECK(dnssplit_query_name(m, n, name) == -1);
	m[2] = 0x10; /* opcode 2 */
	CHECK(dnssplit_query_name(m, n, name) == -1);
	m[2] = 0x07; /* AA, TC, RD: still a query */
	CHECK(dnssplit_query_name(m, n, name) == (int)n);
	m[2] = 0;
	put16(m + 4, 0);
	CHECK(dnssplit_query_name(m, n, name) == -1);
	put16(m + 4, 2);
	CHECK(dnssplit_query_name(m, n, name) == -1);
	put16(m + 4, 0x0101);
	CHECK(dnssplit_query_name(m, n, name) == -1);
	put16(m + 4, 1);

	/* a compression pointer, as the name or after a label */
	memcpy(m + 12, "\xc0\x0c\x00\x01\x00\x01", 6);
	CHECK(dnssplit_query_name(m, 18, name) == -1);
	memcpy(m + 12, "\x01x\xc0\x0c\x00\x01\x00\x01", 8);
	CHECK(dnssplit_query_name(m, 20, name) == -1);
	/* 0x40: the reserved label type */
	memcpy(m + 12, "\x40", 1);
	CHECK(dnssplit_query_name(m, 18, name) == -1);

	/* labels of 63 and 64 */
	char lab[80];

	memset(lab, 'a', 63);
	lab[63] = '\0';
	n = query(m, lab, 7, 0);
	CHECK(dnssplit_query_name(m, n, name) == (int)n && strlen(name) == 63);
	memset(lab, 'a', 64);
	lab[64] = '\0';
	n = query(m, lab, 7, 0);
	CHECK(dnssplit_query_name(m, n, name) == -1);

	/* names of 253 and 254 characters */
	char big[300];

	memset(big, 'b', sizeof(big));
	big[63] = big[127] = big[191] = '.';
	big[253] = '\0';
	n = query(m, big, 7, 0);
	CHECK(dnssplit_query_name(m, n, name) == (int)n);
	CHECK(strlen(name) == 253 && !memcmp(name, big, 254));
	big[253] = 'b';
	big[254] = '\0';
	n = query(m, big, 7, 0);
	CHECK(dnssplit_query_name(m, n, name) == -1);
	/* many short labels past 253 */
	char dots[400];

	for (int i = 0; i < 127; i++)
		memcpy(dots + 2 * i, "a.", 2);
	dots[253] = '\0'; /* 127 labels: 253 characters */
	n = query(m, dots, 7, 0);
	CHECK(dnssplit_query_name(m, n, name) == (int)n);
	memcpy(dots + 253, ".a", 3);
	n = query(m, dots, 7, 0);
	CHECK(dnssplit_query_name(m, n, name) == -1);

	/* bytes a name may not have */
	static const uint8_t bad[] = { 0x00, 0x09, 0x20, 0x7f, 0x80, 0xff, '.' };

	for (size_t i = 0; i < sizeof(bad); i++) {
		n = query(m, "abc.def", 7, 0);
		m[14] = bad[i];
		CHECK(dnssplit_query_name(m, n, name) == -1);
	}

	/* truncated at every byte */
	n = query(m, "www.example.com", 7, 0x01);
	for (size_t l = 0; l < n; l++)
		CHECK(dnssplit_query_name(m, l, name) == -1);
}

static void test_name_in(void)
{
	CHECK(dnssplit_name_in("corp.com", "corp.com"));
	CHECK(dnssplit_name_in("a.corp.com", "corp.com"));
	CHECK(dnssplit_name_in("a.b.corp.com", "corp.com"));
	CHECK(!dnssplit_name_in("evilcorp.com", "corp.com"));
	CHECK(!dnssplit_name_in("corp.com.evil", "corp.com"));
	CHECK(!dnssplit_name_in("com", "corp.com"));
	CHECK(!dnssplit_name_in("corp.com", "a.corp.com"));
	CHECK(!dnssplit_name_in("", "corp.com"));
	CHECK(dnssplit_name_in("a.corp.com", "CORP.Com"));
	CHECK(dnssplit_name_in("A.CORP.COM", "corp.com"));
	CHECK(dnssplit_name_in("a.corp.com", "corp.com."));
	CHECK(dnssplit_name_in("corp.com", "corp.com."));
	CHECK(!dnssplit_name_in("evilcorp.com", "corp.com."));
	CHECK(dnssplit_name_in("anything", ""));
	CHECK(dnssplit_name_in("anything", "."));
	CHECK(dnssplit_name_in("", ""));
	CHECK(dnssplit_name_in("", "."));
}

static void test_pick(void)
{
	struct dnssplit_rec r[4];

	/* the longer domain in a later record still wins */
	r[0] = mkrec("example", "corp.example", S1_4, NULL);
	r[1] = mkrec(NULL, NULL, S0_4, NULL);
	r[2] = mkrec("dev.corp.example", NULL, S2_4, NULL);
	r[3] = mkrec(NULL, NULL, X4, NULL);
	CHECK(dnssplit_pick(r, 4, "x.dev.corp.example") == 2);
	CHECK(dnssplit_pick(r, 4, "dev.corp.example") == 2);
	CHECK(dnssplit_pick(r, 4, "x.corp.example") == 0);
	CHECK(dnssplit_pick(r, 4, "x.example") == 0);
	CHECK(dnssplit_pick(r, 4, "X.DEV.Corp.Example") == 2);
	/* the first record for every name */
	CHECK(dnssplit_pick(r, 4, "other.org") == 1);
	CHECK(dnssplit_pick(r, 4, "") == 1);
	CHECK(dnssplit_pick(r, 4, "evildev.corp.example") == 0);
	/* none for every name */
	CHECK(dnssplit_pick(r + 2, 1, "other.org") == -1);
	CHECK(dnssplit_pick(r, 0, "x.corp.example") == -1);
	/* the longer domain in an earlier record */
	r[0] = mkrec("dev.corp.example", NULL, S2_4, NULL);
	r[1] = mkrec("corp.example", NULL, S1_4, NULL);
	CHECK(dnssplit_pick(r, 2, "a.dev.corp.example") == 0);
	CHECK(dnssplit_pick(r, 2, "a.corp.example") == 1);
	/* a tie: the first */
	r[0] = mkrec("corp.example", NULL, S2_4, NULL);
	r[1] = mkrec("corp.example.", NULL, S1_4, NULL);
	CHECK(dnssplit_pick(r, 2, "a.corp.example") == 0);
}

static void test_init(void)
{
	struct dnssplit_rec r[9];

	/* the first record for every name, not the first record */
	r[0] = mkrec("corp.example", NULL, S1_4, S1_6);
	r[1] = mkrec(NULL, NULL, S0_4, NULL);
	r[2] = mkrec(NULL, NULL, X4, S3_6);
	dnssplit_init(&g_d, r, 3, DNSSPLIT_ASK_OUTSIDE);
	CHECK(g_d.nrec == 3 && g_d.unmatched == DNSSPLIT_ASK_OUTSIDE);
	CHECK(g_d.has_a4 && !memcmp(g_d.a4, S0_4, 4));

	r[0] = mkrec("v6.example", NULL, NULL, S3_6);
	r[1] = mkrec("corp.example", NULL, S1_4, S1_6);
	dnssplit_init(&g_d, r, 2, DNSSPLIT_ASK_A);
	CHECK(g_d.has_a4 && !memcmp(g_d.a4, S1_4, 4));
	CHECK(g_d.has_a6 && !memcmp(g_d.a6, S3_6, 16));

	r[0] = mkrec("x.example", NULL, NULL, NULL);
	dnssplit_init(&g_d, r, 1, DNSSPLIT_ASK_A);
	CHECK(!g_d.has_a4 && !g_d.has_a6);

	dnssplit_init(&g_d, r, -1, DNSSPLIT_ASK_A);
	CHECK(g_d.nrec == 0 && !g_d.has_a4 && !g_d.has_a6);
	dnssplit_init(&g_d, NULL, 0, DNSSPLIT_ASK_A);
	CHECK(g_d.nrec == 0 && !g_d.has_a4);

	/* past DNSSPLIT_MAX_RECORDS: the ninth is not taken */
	for (int i = 0; i < 8; i++)
		r[i] = mkrec("x.example", NULL, NULL, NULL);
	r[8] = mkrec(NULL, NULL, S0_4, S0_6);
	dnssplit_init(&g_d, r, 9, DNSSPLIT_ASK_A);
	CHECK(g_d.nrec == DNSSPLIT_MAX_RECORDS);
	CHECK(!g_d.has_a4 && !g_d.has_a6);
}

/* A comes from the first record for every name, else from the first
 * record with a server of the family
 */
static void test_init_fallback(void)
{
	struct dnssplit_rec r[3];

	r[0] = mkrec("corp.example", NULL, S1_4, S1_6);
	r[1] = mkrec(NULL, NULL, S0_4, NULL);
	r[2] = mkrec(NULL, NULL, X4, S3_6);
	dnssplit_init(&g_d, r, 3, DNSSPLIT_ASK_A);
	CHECK(g_d.has_a4 && !memcmp(g_d.a4, S0_4, 4));
	CHECK(g_d.has_a6 && !memcmp(g_d.a6, S1_6, 16));
	CHECK(g_d.all == 1);

	r[1] = mkrec("lab.example", NULL, NULL, S0_6);
	dnssplit_init(&g_d, r, 2, DNSSPLIT_ASK_A);
	CHECK(g_d.has_a4 && !memcmp(g_d.a4, S1_4, 4));
	CHECK(g_d.has_a6 && !memcmp(g_d.a6, S1_6, 16));
}

/* ids go on across a change of records */
static void test_init_ids(void)
{
	struct dnssplit_rec r[1];

	r[0] = mkrec("corp.example", NULL, S1_4, S1_6);
	g_d.next_id = 41;
	dnssplit_init(&g_d, r, 1, DNSSPLIT_ASK_OUTSIDE);
	CHECK(g_d.next_id == 41);
}

/* TCP to A:853 is dropped; to other ports or hosts it is not */
static void test_tx_dot(void)
{
	uint8_t p[60];

	setup_split();
	memset(p, 0, sizeof(p));
	p[0] = 0x45;
	put16(p + 2, 40);
	p[8] = 64;
	p[9] = 6;
	memcpy(p + 12, C4, 4);
	memcpy(p + 16, S0_4, 4);
	put16(p + 20, CPORT);
	put16(p + 22, 853);
	p[32] = 0x50;
	CHECK(tx(p, 40, T0, &g_o) == DNSSPLIT_DROP);
	put16(p + 22, 443);
	CHECK(tx(p, 40, T0, &g_o) == DNSSPLIT_PASS);
	put16(p + 22, 853);
	memcpy(p + 16, X4, 4);
	CHECK(tx(p, 40, T0, &g_o) == DNSSPLIT_PASS);
	/* a later fragment */
	memcpy(p + 16, S0_4, 4);
	put16(p + 6, 1);
	CHECK(tx(p, 40, T0, &g_o) == DNSSPLIT_PASS);
}

/* A query it cannot read goes to A, unless A holds only some names and the
 * rest are asked outside
 */
static void test_tx_unreadable(void)
{
	uint8_t m[512], p[600];
	size_t ml, n;

	ml = query(m, "www.corp.example", 0x7070, 0x01);
	put16(m + 4, 2); /* two questions */
	setup_scoped(DNSSPLIT_ASK_OUTSIDE);
	n = mkudp(p, 4, C4, S1_4, CPORT, 53, m, ml, true);
	CHECK(tx(p, n, T0, &g_o) == DNSSPLIT_DROP);
	setup_scoped(DNSSPLIT_ASK_A);
	n = mkudp(p, 4, C4, S1_4, CPORT, 53, m, ml, true);
	CHECK(tx(p, n, T0, &g_o) == DNSSPLIT_PASS);
	setup_split();
	g_d.unmatched = DNSSPLIT_ASK_OUTSIDE;
	n = mkudp(p, 4, C4, S0_4, CPORT, 53, m, ml, true);
	CHECK(tx(p, n, T0, &g_o) == DNSSPLIT_PASS);
}

/* A query to A for a name under corp.example goes to S1, checksums right */
static void test_tx_redirect(void)
{
	uint8_t m[512], p[600], o[600];
	size_t ml, n;

	setup_split();
	ml = query(m, "www.Corp.Example", 0x1234, 0x01);
	n = mkudp(p, 4, C4, S0_4, CPORT, 53, m, ml, true);
	memcpy(o, p, n);
	CHECK(tx(p, n, T0, &g_o) == DNSSPLIT_PASS);
	CHECK(!memcmp(p + 16, S1_4, 4));
	CHECK(!memcmp(p, o, 10) && !memcmp(p + 12, o + 12, 4));
	CHECK(!memcmp(p + 20, o + 20, 6)); /* ports and length */
	CHECK(!memcmp(p + 28, m, ml));
	CHECK(csums_ok(p, 20));

	/* no UDP checksum: none after */
	setup_split();
	n = mkudp(p, 4, C4, S0_4, CPORT, 53, m, ml, false);
	CHECK(tx(p, n, T0, &g_o) == DNSSPLIT_PASS);
	CHECK(!memcmp(p + 16, S1_4, 4));
	CHECK(be16(p + 26) == 0);
	CHECK(csums_ok(p, 20) && !memcmp(p + 28, m, ml));

	/* IPv6 */
	setup_split();
	n = mkudp(p, 6, C6, S0_6, CPORT, 53, m, ml, true);
	memcpy(o, p, n);
	CHECK(tx(p, n, T0, &g_o) == DNSSPLIT_PASS);
	CHECK(!memcmp(p + 24, S1_6, 16));
	CHECK(!memcmp(p, o, 24) && !memcmp(p + 40, o + 40, 6));
	CHECK(!memcmp(p + 48, m, ml));
	CHECK(csums_ok(p, 40));

	/* an IPv4 header with options */
	setup_split();
	n = mkudp(p + 4, 4, C4, S0_4, CPORT, 53, m, ml, true);
	memmove(p, p + 4, 20);
	memcpy(p + 20, "\x01\x01\x01\x00", 4); /* NOP NOP NOP EOL */
	p[0] = 0x46;
	put16(p + 2, (uint16_t)(n + 4));
	put16(p + 10, 0);
	put16(p + 10, fold(sum16(0, p, 24)));
	set_udp_csum(p, 24);
	n += 4;
	CHECK(csums_ok(p, 24));
	CHECK(tx(p, n, T0, &g_o) == DNSSPLIT_PASS);
	CHECK(!memcmp(p + 16, S1_4, 4) && !memcmp(p + 32, m, ml));
	CHECK(csums_ok(p, 24));

	/* bytes past the IP length, and a UDP length short of the IP
	 * payload: the checksum covers the UDP length only
	 */
	setup_split();
	n = mkudp(p, 4, C4, S0_4, CPORT, 53, m, ml, false);
	memset(p + n, 0xab, 8); /* past the IP length */
	put16(p + 2, (uint16_t)(n + 4)); /* 4 bytes of IP padding */
	put16(p + 10, 0);
	put16(p + 10, fold(sum16(0, p, 20)));
	set_udp_csum(p, 20);
	memcpy(o, p, n + 8);
	CHECK(tx(p, n + 8, T0, &g_o) == DNSSPLIT_PASS);
	CHECK(!memcmp(p + 16, S1_4, 4) && csums_ok(p, 20));
	CHECK(!memcmp(p + 20, o + 20, 6));
	CHECK(!memcmp(p + 28, o + 28, n + 8 - 28));
}

/* Every IP and UDP checksum stays right, 0xffff in place of a zero sum */
static void test_tx_csum_sweep(void)
{
	uint8_t m[512], p[600], rp[600];
	int bad = 0, ffff = 0, rbad = 0, rffff = 0, missed = 0;

	setup_split();
	for (uint32_t q = 0; q <= 0xffff; q++) {
		size_t ml = query(m, "a.corp.example", (uint16_t)q, 0x01);
		size_t n = mkudp(p, 4, C4, S0_4, CPORT, 53, m, ml, true);
		tx(p, n, T0, &g_o);
		if (memcmp(p + 16, S1_4, 4) || !csums_ok(p, 20))
			bad++;
		ffff += be16(p + 26) == 0xffff;

		m[2] |= 0x80;
		n = mkudp(rp, 4, S1_4, C4, 53, CPORT, m, ml, true);
		rx(rp, n, T0);
		if (memcmp(rp + 12, S0_4, 4))
			missed++;
		else if (!csums_ok(rp, 20))
			rbad++;
		rffff += be16(rp + 26) == 0xffff;
	}
	CHECK(bad == 0 && rbad == 0 && missed == 0);
	CHECK(ffff > 0 && rffff > 0);
}

/* What is not a plain UDP query to A:53 is left alone */
static void test_tx_passes(void)
{
	uint8_t m[512], p[600], o[600];
	size_t ml, n;

	setup_split();
	ml = query(m, "www.corp.example", 0x1234, 0x01);

#define UNCHANGED(len)                                                         \
	do {                                                                   \
		memcpy(o, p, len);                                             \
		CHECK(tx(p, len, T0, &g_o) == DNSSPLIT_PASS);   \
		CHECK(!memcmp(p, o, len));                                     \
	} while (0)

	/* not to A */
	n = mkudp(p, 4, C4, X4, CPORT, 53, m, ml, true);
	UNCHANGED(n);
	n = mkudp(p, 4, C4, S1_4, CPORT, 53, m, ml, true);
	UNCHANGED(n);
	n = mkudp(p, 6, C6, S3_6, CPORT, 53, m, ml, true);
	UNCHANGED(n);
	/* not port 53 */
	n = mkudp(p, 4, C4, S0_4, CPORT, 5353, m, ml, true);
	UNCHANGED(n);
	/* fragments: more to come, a later one, the last one */
	n = mkudp(p, 4, C4, S0_4, CPORT, 53, m, ml, true);
	p[6] = 0x20;
	UNCHANGED(n);
	p[6] = 0x00;
	p[7] = 0x01;
	UNCHANGED(n);
	p[6] = 0x20;
	UNCHANGED(n);
	/* DF alone is no fragment */
	n = mkudp(p, 4, C4, S0_4, CPORT, 53, m, ml, true);
	p[6] = 0x40;
	put16(p + 10, 0);
	put16(p + 10, fold(sum16(0, p, 20)));
	CHECK(tx(p, n, T0, &g_o) == DNSSPLIT_PASS);
	CHECK(!memcmp(p + 16, S1_4, 4) && csums_ok(p, 20));
	/* not UDP */
	n = mkudp(p, 4, C4, S0_4, CPORT, 53, m, ml, true);
	p[9] = 6;
	UNCHANGED(n);
	/* an IPv6 extension header */
	n = mkudp(p, 6, C6, S0_6, CPORT, 53, m, ml, true);
	p[6] = 0;
	UNCHANGED(n);
	p[6] = 44;
	UNCHANGED(n);
	/* truncated: shorter than the IP length, or the UDP one */
	n = mkudp(p, 4, C4, S0_4, CPORT, 53, m, ml, true);
	UNCHANGED(n - 1);
	put16(p + 24, (uint16_t)(8 + ml + 1));
	UNCHANGED(n);
	put16(p + 24, 7);
	UNCHANGED(n);
	UNCHANGED(19);
	UNCHANGED(0);
	n = mkudp(p, 6, C6, S0_6, CPORT, 53, m, ml, true);
	UNCHANGED(39);
	UNCHANGED(n - 1);
	/* IP version 5 */
	n = mkudp(p, 4, C4, S0_4, CPORT, 53, m, ml, true);
	p[0] = 0x55;
	UNCHANGED(n);
	/* IHL under 5 */
	n = mkudp(p, 4, C4, S0_4, CPORT, 53, m, ml, true);
	p[0] = 0x44;
	UNCHANGED(n);

	/* a message it cannot read: a reply, a compressed name */
	m[2] |= 0x80;
	n = mkudp(p, 4, C4, S0_4, CPORT, 53, m, ml, true);
	UNCHANGED(n);
	query(m, "www.corp.example", 0x1234, 0x01);
	memcpy(m + 12, "\xc0\x0c\x00\x01\x00\x01", 6);
	n = mkudp(p, 4, C4, S0_4, CPORT, 53, m, 18, true);
	UNCHANGED(n);

	/* the record's server is A: no flow taken for it */
	setup_split();
	ml = query(m, "x.same.example", 0x77, 0x01);
	n = mkudp(p, 4, C4, S0_4, CPORT, 53, m, ml, true);
	UNCHANGED(n);
	for (int i = 0; i < DNSSPLIT_FLOWS; i++)
		CHECK(g_d.flow[i].t == 0);
	/* the record for every name, A's own */
	ml = query(m, "other.org", 0x78, 0x01);
	n = mkudp(p, 4, C4, S0_4, CPORT, 53, m, ml, true);
	UNCHANGED(n);

	/* no IPv6 resolver: IPv6 passes */
	setup_scoped(DNSSPLIT_ASK_A);
	g_d.has_a6 = false;
	ml = query(m, "www.corp.example", 0x1234, 0x01);
	n = mkudp(p, 6, C6, S1_6, CPORT, 53, m, ml, true);
	UNCHANGED(n);
#undef UNCHANGED
}

/* Check @out is an empty reply from @a with @rc to query @m (@ml, its
 * question @qend bytes) sent by @c:CPORT
 */
static void check_empty_reply(int fam, const uint8_t *a, const uint8_t *c,
			      const uint8_t *m, size_t qend, uint8_t rc)
{
	size_t ip = fam == 4 ? 20 : 40, al = fam == 4 ? 4 : 16;
	const uint8_t *o = g_o.buf, *r = o + ip + 8;

	CHECK(g_o.len == ip + 8 + qend);
	CHECK(o[0] >> 4 == fam);
	if (fam == 4) {
		CHECK(be16(o + 2) == g_o.len && o[9] == 17);
		CHECK(!memcmp(o + 12, a, 4) && !memcmp(o + 16, c, 4));
	} else {
		CHECK(be16(o + 4) == g_o.len - 40 && o[6] == 17);
		CHECK(!memcmp(o + 8, a, al) && !memcmp(o + 24, c, al));
	}
	CHECK(be16(o + ip) == 53 && be16(o + ip + 2) == CPORT);
	CHECK(be16(o + ip + 4) == 8 + qend);
	CHECK(csums_ok(o, ip) && be16(o + ip + 6) != 0);
	CHECK(be16(r) == be16(m)); /* id */
	CHECK(r[2] == (0x80 | (m[2] & 0x01)));
	CHECK(r[3] == (0x80 | rc));
	CHECK(be16(r + 4) == 1);
	CHECK(be16(r + 6) == 0 && be16(r + 8) == 0 && be16(r + 10) == 0);
	CHECK(!memcmp(r + 12, m + 12, qend - 12));
}

static void test_tx_servfail(void)
{
	uint8_t m[512], p[600];
	size_t ml, n;

	/* a record with no IPv4 server, asked over IPv4; RD set */
	setup_split();
	ml = query(m, "x.v6only.example", 0x4242, 0x01);
	n = mkudp(p, 4, C4, S0_4, CPORT, 53, m, ml, true);
	CHECK(tx(p, n, T0, &g_o) == DNSSPLIT_ANSWER);
	check_empty_reply(4, S0_4, C4, m, ml, 2);

	/* RD clear, an OPT record that is not copied */
	setup_split();
	ml = query(m, "x.v6only.example", 0x4343, 0x00);
	memcpy(m + ml, "\x00\x00\x29\x10\x00\x00\x00\x00\x00\x00\x00", 11);
	put16(m + 10, 1);
	n = mkudp(p, 4, C4, S0_4, CPORT, 53, m, ml + 11, true);
	CHECK(tx(p, n, T0, &g_o) == DNSSPLIT_ANSWER);
	check_empty_reply(4, S0_4, C4, m, ml, 2);

	/* a record with no IPv6 server, asked over IPv6 */
	setup_split();
	ml = query(m, "x.v4only.example", 0x4444, 0x01);
	n = mkudp(p, 6, C6, S0_6, CPORT, 53, m, ml, true);
	CHECK(tx(p, n, T0, &g_o) == DNSSPLIT_ANSWER);
	check_empty_reply(6, S0_6, C6, m, ml, 2);

	/* a reply that does not fit: the query goes on to A */
	setup_split();
	ml = query(m, "x.v6only.example", 0x4242, 0x01);
	n = mkudp(p, 4, C4, S0_4, CPORT, 53, m, ml, true);
	g_o.cap = n - 1;
	CHECK(tx(p, n, T0, &g_o) == DNSSPLIT_PASS);
	CHECK(!memcmp(p + 16, S0_4, 4));
}

static void test_tx_unmatched(void)
{
	uint8_t m[512], p[600], o[600];
	size_t ml, n;

	/* A itself */
	setup_scoped(DNSSPLIT_ASK_A);
	ml = query(m, "zzz.org", 0x5151, 0x01);
	n = mkudp(p, 4, C4, S1_4, CPORT, 53, m, ml, true);
	memcpy(o, p, n);
	CHECK(tx(p, n, T0, &g_o) == DNSSPLIT_PASS);
	CHECK(!memcmp(p, o, n));
	/* matched, to its own server A: untouched too */
	ml = query(m, "a.corp.example", 0x5152, 0x01);
	n = mkudp(p, 4, C4, S1_4, CPORT, 53, m, ml, true);
	memcpy(o, p, n);
	CHECK(tx(p, n, T0, &g_o) == DNSSPLIT_PASS);
	CHECK(!memcmp(p, o, n));
	/* matched to another: redirected */
	ml = query(m, "a.v4only.example", 0x5153, 0x01);
	n = mkudp(p, 4, C4, S1_4, CPORT, 53, m, ml, true);
	CHECK(tx(p, n, T0, &g_o) == DNSSPLIT_PASS);
	CHECK(!memcmp(p + 16, S2_4, 4) && csums_ok(p, 20));

	/* out of the tunnel: the message and an id */
	setup_scoped(DNSSPLIT_ASK_OUTSIDE);
	ml = query(m, "zzz.org", 0x5454, 0x01);
	n = mkudp(p, 4, C4, S1_4, CPORT, 53, m, ml, true);
	CHECK(tx(p, n, T0, &g_o) == DNSSPLIT_OUTSIDE);
	CHECK(g_o.len == ml && !memcmp(g_o.buf, m, ml));
	uint32_t id1 = g_o.id;

	CHECK(id1 != 0);
	reset_out();
	n = mkudp(p, 6, C6, S1_6, CPORT, 53, m, ml, true);
	CHECK(tx(p, n, T0, &g_o) == DNSSPLIT_OUTSIDE);
	CHECK(g_o.len == ml && !memcmp(g_o.buf, m, ml));
	CHECK(g_o.id != 0 && g_o.id != id1);
	/* one that does not fit out->buf goes to A */
	reset_out();
	g_o.cap = ml - 1;
	n = mkudp(p, 4, C4, S1_4, CPORT, 53, m, ml, true);
	memcpy(o, p, n);
	CHECK(tx(p, n, T0, &g_o) == DNSSPLIT_PASS);
	CHECK(!memcmp(p, o, n));

	/* the id never 0, also when it wraps */
	setup_scoped(DNSSPLIT_ASK_OUTSIDE);
	g_d.next_id = UINT32_MAX;
	n = mkudp(p, 4, C4, S1_4, CPORT, 53, m, ml, true);
	CHECK(tx(p, n, T0, &g_o) == DNSSPLIT_OUTSIDE);
	CHECK(g_o.id == 1);
}

/* A reply from @srv to @cli:@cport for @qid, @fam, into @p: its length */
static size_t reply(uint8_t *p, int fam, const uint8_t *srv,
		    const uint8_t *cli, uint16_t sport, uint16_t cport,
		    uint16_t qid, uint8_t *m, size_t *mlp)
{
	uint8_t q[512];
	size_t ql = query(q, "www.corp.example", qid, 0x01);
	size_t ml = answer_of(m, q, ql);

	*mlp = ml;
	return mkudp(p, fam, srv, cli, sport, cport, m, ml, true);
}

/* Redirect a v@fam query for www.corp.example with @qid from @cli at @now */
static void redirect(int fam, const uint8_t *cli, uint16_t qid, int64_t now)
{
	uint8_t m[512], p[600];
	size_t ml = query(m, "www.corp.example", qid, 0x01);
	size_t n = mkudp(p, fam, cli, fam == 4 ? S0_4 : S0_6, CPORT, 53, m,
			 ml, true);

	CHECK(tx(p, n, now, &g_o) == DNSSPLIT_PASS);
	CHECK(!memcmp(p + (fam == 4 ? 16 : 24), fam == 4 ? S1_4 : S1_6,
		      fam == 4 ? 4 : 16));
}

/* Whether the reply is rewritten back to A, checksums right */
static bool comes_back(int fam, const uint8_t *srv, const uint8_t *cli,
		       uint16_t sport, uint16_t cport, uint16_t qid,
		       int64_t now)
{
	uint8_t p[600], o[600], m[600];
	size_t ml, n = reply(p, fam, srv, cli, sport, cport, qid, m, &ml);
	size_t ip = fam == 4 ? 20 : 40, al = fam == 4 ? 4 : 16;
	const uint8_t *a = fam == 4 ? S0_4 : S0_6;
	size_t at = fam == 4 ? 12 : 8;

	memcpy(o, p, n);
	rx(p, n, now);
	if (!memcmp(p, o, n))
		return false;
	CHECK(!memcmp(p + at, a, al));
	CHECK(!memcmp(p + at + al, o + at + al, al)); /* the client */
	CHECK(!memcmp(p + ip, o + ip, 6));
	CHECK(!memcmp(p + ip + 8, m, ml));
	CHECK(csums_ok(p, ip));
	return true;
}

static void test_rx(void)
{
	setup_split();
	redirect(4, C4, 0x100, T0);
	/* wrong port, query id, server, client, source port */
	CHECK(!comes_back(4, S1_4, C4, 53, CPORT + 1, 0x100, T0));
	CHECK(!comes_back(4, S1_4, C4, 53, CPORT, 0x101, T0));
	CHECK(!comes_back(4, S2_4, C4, 53, CPORT, 0x100, T0));
	CHECK(!comes_back(4, S0_4, C4, 53, CPORT, 0x100, T0));
	CHECK(!comes_back(4, S1_4, C4B, 53, CPORT, 0x100, T0));
	CHECK(!comes_back(4, S1_4, C4, 54, CPORT, 0x100, T0));
	/* the other family */
	CHECK(!comes_back(6, S1_6, C6, 53, CPORT, 0x100, T0));
	/* the match, once */
	CHECK(comes_back(4, S1_4, C4, 53, CPORT, 0x100, T0 + 10));
	CHECK(!comes_back(4, S1_4, C4, 53, CPORT, 0x100, T0 + 10));

	/* IPv6 */
	redirect(6, C6, 0x200, T0);
	CHECK(!comes_back(6, S1_6, C6, 53, CPORT, 0x201, T0));
	CHECK(comes_back(6, S1_6, C6, 53, CPORT, 0x200, T0));
	CHECK(!comes_back(6, S1_6, C6, 53, CPORT, 0x200, T0));

	/* the timeout, to the ms */
	redirect(4, C4, 0x300, T0);
	redirect(4, C4, 0x301, T0);
	CHECK(comes_back(4, S1_4, C4, 53, CPORT, 0x300,
			 T0 + DNSSPLIT_TIMEOUT_MS));
	CHECK(!comes_back(4, S1_4, C4, 53, CPORT, 0x301,
			  T0 + DNSSPLIT_TIMEOUT_MS + 1));

	/* a reply without a query id */
	uint8_t p[64], o[64];
	size_t n = mkudp(p, 4, S1_4, C4, 53, CPORT, (const uint8_t *)"\x03", 1,
			 true);

	redirect(4, C4, 0x0300, T0);
	memcpy(o, p, n);
	rx(p, n, T0);
	CHECK(!memcmp(p, o, n));

	/* init forgets the queries in flight */
	setup_split();
	redirect(4, C4, 0x400, T0);
	setup_split();
	CHECK(!comes_back(4, S1_4, C4, 53, CPORT, 0x400, T0));
}

static void test_flow_bound(void)
{
	setup_split();
	for (int i = 0; i <= DNSSPLIT_FLOWS; i++)
		redirect(4, C4, (uint16_t)(0x1000 + i), T0 + i);
	/* the oldest went for the last */
	CHECK(!comes_back(4, S1_4, C4, 53, CPORT, 0x1000, T0 + 300));
	CHECK(comes_back(4, S1_4, C4, 53, CPORT, 0x1001, T0 + 300));
	CHECK(comes_back(4, S1_4, C4, 53, CPORT,
			 (uint16_t)(0x1000 + DNSSPLIT_FLOWS), T0 + 300));

	/* an expired entry is taken before the oldest live one */
	setup_split();
	redirect(4, C4, 0x2000, T0);
	for (int i = 1; i < DNSSPLIT_FLOWS; i++)
		redirect(4, C4, (uint16_t)(0x2000 + i),
			 T0 + DNSSPLIT_TIMEOUT_MS);
	redirect(4, C4, 0x3000, T0 + DNSSPLIT_TIMEOUT_MS + 1);
	CHECK(comes_back(4, S1_4, C4, 53, CPORT, 0x2001,
			 T0 + DNSSPLIT_TIMEOUT_MS + 1));
	CHECK(comes_back(4, S1_4, C4, 53, CPORT, 0x3000,
			 T0 + DNSSPLIT_TIMEOUT_MS + 1));
}

/* Hand a v@fam query for @name with @qid from @cli out at @now: its id */
static uint32_t outside(int fam, const uint8_t *cli, const char *name,
			uint16_t qid, int64_t now, uint8_t *m, size_t *mlp)
{
	uint8_t p[600];
	size_t ml = query(m, name, qid, 0x01);
	size_t n = mkudp(p, fam, cli, fam == 4 ? S1_4 : S1_6, CPORT, 53, m,
			 ml, true);

	*mlp = ml;
	reset_out();
	CHECK(tx(p, n, now, &g_o) == DNSSPLIT_OUTSIDE);
	uint32_t id = g_o.id;

	reset_out();
	return id;
}

static void test_answer(void)
{
	uint8_t m[512], a[600];
	size_t ml, al;
	uint32_t id;

	setup_scoped(DNSSPLIT_ASK_OUTSIDE);
	reset_out();
	{
		uint8_t p[600];

		ml = query(m, "zzz.org", 0x6161, 0x01);
		size_t n = mkudp(p, 4, C4, S1_4, CPORT, 53, m, ml, true);

		CHECK(tx(p, n, T0, &g_o) == DNSSPLIT_OUTSIDE);
		id = g_o.id;
	}
	al = answer_of(a, m, ml);
	reset_out();
	/* not this query's id, not an answer, too short, unknown id */
	put16(a, 0x6162);
	CHECK(dnssplit_answer(&g_d, id, a, al, T0, &g_o) == -1);
	put16(a, 0x6161);
	a[2] &= 0x7f;
	CHECK(dnssplit_answer(&g_d, id, a, al, T0, &g_o) == -1);
	a[2] |= 0x80;
	CHECK(dnssplit_answer(&g_d, id, a, 11, T0, &g_o) == -1);
	CHECK(dnssplit_answer(&g_d, id + 1000, a, al, T0, &g_o) == -1);
	CHECK(dnssplit_answer(&g_d, 0, a, al, T0, &g_o) == -1);
	/* the answer, from A to the client */
	CHECK(dnssplit_answer(&g_d, id, a, al, T0 + DNSSPLIT_TIMEOUT_MS,
			      &g_o) == 0);
	CHECK(g_o.len == 28 + al);
	CHECK(g_obuf[0] == 0x45 && be16(g_obuf + 2) == g_o.len);
	CHECK(g_obuf[6] == 0x40 && g_obuf[9] == 17);
	CHECK(!memcmp(g_obuf + 12, S1_4, 4) && !memcmp(g_obuf + 16, C4, 4));
	CHECK(be16(g_obuf + 20) == 53 && be16(g_obuf + 22) == CPORT);
	CHECK(be16(g_obuf + 24) == 8 + al);
	CHECK(!memcmp(g_obuf + 28, a, al));
	CHECK(csums_ok(g_obuf, 20) && be16(g_obuf + 26) != 0);
	/* once */
	reset_out();
	CHECK(dnssplit_answer(&g_d, id, a, al, T0, &g_o) == -1);

	/* late */
	id = outside(4, C4, "zzz.org", 0x6262, T0, m, &ml);
	al = answer_of(a, m, ml);
	CHECK(dnssplit_answer(&g_d, id, a, al, T0 + DNSSPLIT_TIMEOUT_MS + 1,
			      &g_o) == -1);

	/* IPv6 */
	id = outside(6, C6, "zzz.org", 0x6363, T0, m, &ml);
	al = answer_of(a, m, ml);
	CHECK(dnssplit_answer(&g_d, id, a, al, T0, &g_o) == 0);
	CHECK(g_o.len == 48 + al && g_obuf[0] >> 4 == 6);
	CHECK(be16(g_obuf + 4) == 8 + al && g_obuf[6] == 17);
	CHECK(!memcmp(g_obuf + 8, S1_6, 16) && !memcmp(g_obuf + 24, C6, 16));
	CHECK(be16(g_obuf + 40) == 53 && be16(g_obuf + 42) == CPORT);
	CHECK(!memcmp(g_obuf + 48, a, al) && csums_ok(g_obuf, 40));

	/* too large: header and question, SERVFAIL, no records */
	id = outside(4, C4, "zzz.org", 0x6464, T0, m, &ml);
	al = answer_of(a, m, ml);
	g_o.cap = 28 + ml;
	CHECK(dnssplit_answer(&g_d, id, a, al, T0, &g_o) == 0);
	CHECK(g_o.len == 28 + ml && be16(g_obuf + 2) == 28 + ml);
	CHECK(be16(g_obuf + 24) == 8 + ml);
	CHECK(be16(g_obuf + 28) == 0x6464);
	CHECK(g_obuf[30] == (0x80 | 0x01) && g_obuf[31] == (0x80 | 2));
	CHECK(be16(g_obuf + 32) == 1 && be16(g_obuf + 34) == 0);
	CHECK(be16(g_obuf + 36) == 0 && be16(g_obuf + 38) == 0);
	CHECK(!memcmp(g_obuf + 40, m + 12, ml - 12));
	CHECK(csums_ok(g_obuf, 20));

	/* not even that fits */
	id = outside(4, C4, "zzz.org", 0x6565, T0, m, &ml);
	al = answer_of(a, m, ml);
	g_o.cap = 28 + ml - 1;
	CHECK(dnssplit_answer(&g_d, id, a, al, T0, &g_o) == -1);
	/* the id still waits */
	g_o.cap = sizeof(g_obuf);
	CHECK(dnssplit_answer(&g_d, id, a, al, T0, &g_o) == 0);

	/* an answer to another question, of another type */
	id = outside(4, C4, "zzz.org", 0x6868, T0, m, &ml);
	al = answer_of(a, m, ml);
	a[12 + 1] = 'y';
	CHECK(dnssplit_answer(&g_d, id, a, al, T0, &g_o) == -1);
	a[12 + 1] = 'z';
	a[ml - 3] ^= 1;
	CHECK(dnssplit_answer(&g_d, id, a, al, T0, &g_o) == -1);
	a[ml - 3] ^= 1;
	CHECK(dnssplit_answer(&g_d, id, a, al, T0, &g_o) == 0);

	/* too large, and a question it cannot read */
	id = outside(4, C4, "zzz.org", 0x6666, T0, m, &ml);
	al = answer_of(a, m, ml);
	memcpy(a + 12, "\xc0\x0c", 2);
	g_o.cap = 28 + ml;
	CHECK(dnssplit_answer(&g_d, id, a, al, T0, &g_o) == -1);

	/* no IPv4 resolver any more */
	id = outside(4, C4, "zzz.org", 0x6767, T0, m, &ml);
	al = answer_of(a, m, ml);
	g_d.has_a4 = false;
	CHECK(dnssplit_answer(&g_d, id, a, al, T0, &g_o) == -1);
}

static void test_pending_bound(void)
{
	uint8_t m[512], a[600];
	size_t ml, al;
	uint32_t ids[DNSSPLIT_PENDING + 1];

	setup_scoped(DNSSPLIT_ASK_OUTSIDE);
	for (int i = 0; i <= DNSSPLIT_PENDING; i++)
		ids[i] = outside(4, C4, "zzz.org", (uint16_t)(0x7000 + i),
				 T0 + i, m, &ml);
	ml = query(m, "zzz.org", 0x7000, 0x01);
	al = answer_of(a, m, ml);
	CHECK(dnssplit_answer(&g_d, ids[0], a, al, T0 + 100, &g_o) == -1);
	put16(a, 0x7001);
	CHECK(dnssplit_answer(&g_d, ids[1], a, al, T0 + 100, &g_o) == 0);
	reset_out();
	put16(a, (uint16_t)(0x7000 + DNSSPLIT_PENDING));
	CHECK(dnssplit_answer(&g_d, ids[DNSSPLIT_PENDING], a, al, T0 + 100,
			      &g_o) == 0);
}

int main(void)
{
	test_query_name();
	test_name_in();
	test_pick();
	test_init();
	test_init_fallback();
	test_init_ids();
	test_tx_dot();
	test_tx_unreadable();
	test_tx_redirect();
	test_tx_csum_sweep();
	test_tx_passes();
	test_tx_servfail();
	test_tx_unmatched();
	test_rx();
	test_flow_bound();
	test_answer();
	test_pending_bound();
	printf("%d checks, %d failed\n", g_checks, g_failed);
	return g_failed ? 1 : 0;
}
