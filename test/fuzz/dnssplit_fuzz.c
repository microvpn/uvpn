/* SPDX-License-Identifier: MPL-2.0 */
/*
 * dnssplit under a fuzzer: any bytes as a DNS query, as the datagram that
 * carries it, as a reply and as an answer from outside.  Nothing may crash
 * or read past what it was given (build with -fsanitize=fuzzer,address); a
 * name it accepts must be one the matching can trust, and every packet it
 * changes or makes must still carry valid checksums.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "dnssplit.h"

static const struct dnssplit_rec recs[] = {
	{ .domains = { "corp.example", "lab." }, .ndomains = 2,
	  .has4 = true, .srv4 = { 10, 0, 0, 2 } },
	{ .domains = { "dev.corp.example" }, .ndomains = 1,
	  .has6 = true, .srv6 = { 0xfd, [15] = 2 } },
	{ .ndomains = 0, .has4 = true, .srv4 = { 10, 0, 0, 1 },
	  .has6 = true, .srv6 = { 0xfd, [15] = 1 } },
};

static uint16_t be16(const uint8_t *p)
{
	return (uint16_t)(p[0] << 8 | p[1]);
}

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
	return (uint16_t)sum;
}

/* The checksums of a plain UDP datagram verify; others are not checked */
static void check(const uint8_t *p, size_t len)
{
	size_t ip, ulen;
	uint32_t sum;

	if (len < 28)
		return;
	if (p[0] == 0x45 && p[9] == 17 && !(be16(p + 6) & 0x3fff)) {
		ip = 20;
		if (fold(sum16(0, p, 20)) != 0xffff)
			abort();
		sum = sum16(0, p + 12, 8);
	} else if (p[0] >> 4 == 6 && len >= 48 && p[6] == 17) {
		ip = 40;
		sum = sum16(0, p + 8, 32);
	} else {
		return;
	}
	ulen = be16(p + ip + 4);
	if (ulen < 8 || ip + ulen > len)
		return;
	if (ip == 20 && be16(p + ip + 6) == 0)
		return; /* IPv4 without a UDP checksum */
	sum += 17 + (uint32_t)ulen;
	if (fold(sum16(sum, p + ip, ulen)) != 0xffff)
		abort();
}

static void put16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)v;
}

/* @c, a UDP checksum's place, set from @sum, zero sent as all ones */
static void put_csum(uint8_t *c, uint32_t sum)
{
	put16(c, (uint16_t)~fold(sum));
	if (!be16(c))
		put16(c, 0xffff);
}

static int64_t g_now;

static int64_t clock_ms(void)
{
	return g_now;
}

/* @msg in a datagram from a client to A:53, checksums right */
static size_t wrap(uint8_t *o, size_t cap, int fam, const uint8_t *msg,
		   size_t len)
{
	size_t ip = fam == 4 ? 20 : 40, n = ip + 8 + len;
	uint32_t sum;

	if (n > cap)
		return 0;
	memset(o, 0, ip + 8);
	if (fam == 4) {
		static const uint8_t h[] = { 10, 0, 0, 9, 10, 0, 0, 1 };

		o[0] = 0x45;
		put16(o + 2, (uint16_t)n);
		o[8] = 64;
		o[9] = 17;
		memcpy(o + 12, h, 8);
		put16(o + 10, (uint16_t)~fold(sum16(0, o, 20)));
		sum = sum16(0, o + 12, 8);
	} else {
		o[0] = 0x60;
		put16(o + 4, (uint16_t)(8 + len));
		o[6] = 17;
		o[7] = 64;
		o[8] = 0xfd;
		o[23] = 9;
		o[24] = 0xfd;
		o[39] = 1;
		sum = sum16(0, o + 8, 32);
	}
	put16(o + ip, 40000);
	put16(o + ip + 2, 53);
	put16(o + ip + 4, (uint16_t)(8 + len));
	memcpy(o + ip + 8, msg, len);
	sum += 17 + (uint32_t)(8 + len);
	put_csum(o + ip + 6, sum16(sum, o + ip, 8 + len));
	return n;
}

/* The reply a server would send to datagram @q (@n): addresses and ports
 * swapped, QR set, checksums made again
 */
static void mirror(uint8_t *p, size_t n)
{
	size_t ip = p[0] >> 4 == 4 ? 20 : 40, al = ip == 20 ? 4 : 16;
	size_t src = ip == 20 ? 12 : 8;
	uint8_t t[16];
	uint32_t sum;

	memcpy(t, p + src, al);
	memcpy(p + src, p + src + al, al);
	memcpy(p + src + al, t, al);
	memcpy(t, p + ip, 2);
	memcpy(p + ip, p + ip + 2, 2);
	memcpy(p + ip + 2, t, 2);
	if (n > ip + 8 + 2)
		p[ip + 8 + 2] |= 0x80;
	if (ip == 20) {
		put16(p + 10, 0);
		put16(p + 10, (uint16_t)~fold(sum16(0, p, 20)));
	}
	sum = sum16(0, p + src, al * 2) + 17 + (uint32_t)(n - ip);
	put16(p + ip + 6, 0);
	put_csum(p + ip + 6, sum16(sum, p + ip, n - ip));
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static struct dnssplit d;
	static uint8_t pkt[70000], out[70000];
	char name[DNSSPLIT_NAMELEN];
	uint8_t mode = size ? data[0] : 0;
	const uint8_t *msg = size ? data + 1 : data;
	size_t len = size ? size - 1 : 0, n;

	dnssplit_init(&d, recs, (int)(mode >> 6), mode & 0x10 ?
		      DNSSPLIT_ASK_OUTSIDE : DNSSPLIT_ASK_A);

	int end = dnssplit_query_name(msg, len, name);

	if (end >= 0) {
		size_t nl = strlen(name);

		/* lowercase printable labels, none empty, within bounds */
		if ((size_t)end > len || nl >= DNSSPLIT_NAMELEN ||
		    (nl && (name[0] == '.' || name[nl - 1] == '.')) ||
		    strstr(name, ".."))
			abort();
		for (size_t i = 0; i < nl; i++)
			if (name[i] < 0x21 || name[i] > 0x7e ||
			    (name[i] >= 'A' && name[i] <= 'Z'))
				abort();
		int r = dnssplit_pick(recs, 3, name);

		if (r < 0 || r > 2)
			abort();
		if (r == 1 && !dnssplit_name_in(name, "dev.corp.example"))
			abort();
	}

	switch (mode & 3) {
	case 0:
		return 0;
	case 1:
		n = wrap(pkt, sizeof(pkt), 4, msg, len);
		break;
	case 2:
		n = wrap(pkt, sizeof(pkt), 6, msg, len);
		break;
	default:
		n = len < sizeof(pkt) ? len : 0;
		memcpy(pkt, msg, n);
		break;
	}
	if (!n)
		return 0;

	struct dnssplit_out o = { .buf = out, .cap = n };
	g_now = 1000;
	enum dnssplit_verdict v = dnssplit_tx(&d, pkt, n, clock_ms, &o);

	if (v == DNSSPLIT_DROP)
		return 0;
	if (v != DNSSPLIT_PASS && o.len > o.cap)
		abort();
	if ((mode & 3) != 3)
		check(pkt, n);
	if (v == DNSSPLIT_ANSWER)
		check(out, o.len);
	if (v == DNSSPLIT_OUTSIDE) {
		/* the answer, as large as the input lets it be */
		size_t ol = o.len;
		struct dnssplit_out a = { .buf = pkt, .cap = mode & 8 ? 60 :
								sizeof(pkt) };

		out[2] |= 0x80;
		if (dnssplit_answer(&d, o.id, out, ol, 2000, &a) == 0) {
			if (a.len > a.cap)
				abort();
			check(pkt, a.len);
		}
		return 0;
	}
	/* a reply to what went out */
	if ((mode & 3) != 3 && v == DNSSPLIT_PASS) {
		mirror(pkt, n);
		g_now = 1500;
		dnssplit_rx(&d, pkt, n, clock_ms);
		check(pkt, n);
	}
	dnssplit_rx(&d, pkt, n, clock_ms);
	return 0;
}
