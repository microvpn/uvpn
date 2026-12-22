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
