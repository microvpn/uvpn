// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — sample wire-filter plugin: XOR with a repeating key
 *
 * A demo of the plugin interface, not security: it hides nothing from
 * anyone who looks.  'wire-filter xor HEXKEY', a key of 1 to 32 bytes;
 * 'wire-filter xor-pad HEXKEY' also appends XOR_PAD bytes of noise.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#include <stdlib.h>
#include <string.h>

#include "uvpn_plugin.h"

#define XOR_PAD 16

struct xor_state {
	size_t len;
	uint8_t key[32];
	uint32_t noise;
};

static const struct uvpn_plugin_host *host;

/* The same both ways; one state for every socket that uses it */
/* cppcheck-suppress constParameterCallback ; the ops' signature */
static enum ldco_wire_verdict xor_pkt(struct ldco_wire_pkt *p, void *user)
{
	const struct xor_state *x = user;

	for (size_t i = 0; i < p->len; i++)
		p->data[i] ^= x->key[i % x->len];
	return LDCO_WIRE_PASS;
}

static const struct ldco_wire_ops xor_ops = {
	.size = sizeof(struct ldco_wire_ops),
	.tx = xor_pkt,
	.rx = xor_pkt,
};

static enum ldco_wire_verdict pad_tx(struct ldco_wire_pkt *p, void *user)
{
	struct xor_state *x = user;

	xor_pkt(p, x);
	/* libdco leaves XOR_PAD bytes around the packet, not all after it */
	if (p->tailroom < XOR_PAD) {
		size_t back = XOR_PAD - p->tailroom;

		memmove(p->data - back, p->data, p->len);
		p->data -= back;
	}
	for (int i = 0; i < XOR_PAD; i++) {
		/* xorshift: noise, not secrecy */
		x->noise ^= x->noise << 13;
		x->noise ^= x->noise >> 17;
		x->noise ^= x->noise << 5;
		p->data[p->len++] = (uint8_t)x->noise;
	}
	return LDCO_WIRE_PASS;
}

/* cppcheck-suppress constParameterCallback ; the ops' signature */
static enum ldco_wire_verdict pad_rx(struct ldco_wire_pkt *p, void *user)
{
	if (p->len < XOR_PAD)
		return LDCO_WIRE_DROP;
	p->len -= XOR_PAD;
	return xor_pkt(p, user);
}

static const struct ldco_wire_ops pad_ops = {
	.size = sizeof(struct ldco_wire_ops),
	.max_overhead = XOR_PAD,
	.tx = pad_tx,
	.rx = pad_rx,
};

static int hex(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

static void *xor_create(int argc, const char *const *argv)
{
	struct xor_state *x;
	size_t n;

	n = argc == 1 ? strlen(argv[0]) : 0;
	if (!n || n % 2 || n / 2 > sizeof(x->key)) {
		host->log("xor: want one key of 1 to 32 bytes, in hex\n");
		return NULL;
	}
	x = calloc(1, sizeof(*x));
	if (!x)
		return NULL;
	for (size_t i = 0; i < n; i += 2) {
		int hi = hex(argv[0][i]), lo = hex(argv[0][i + 1]);

		if (hi < 0 || lo < 0) {
			host->log("xor: the key is not hex\n");
			free(x);
			return NULL;
		}
		x->key[i / 2] = (uint8_t)(hi << 4 | lo);
	}
	x->len = n / 2;
	x->noise = 0x2545f491;
	return x;
}

static void xor_destroy(void *state)
{
	free(state);
}

static const struct uvpn_wire_filter xor_filters[] = {
	{
		.size = sizeof(struct uvpn_wire_filter),
		.name = "xor",
		.ops = &xor_ops,
		.create = xor_create,
		.destroy = xor_destroy,
	},
	{
		.size = sizeof(struct uvpn_wire_filter),
		.name = "xor-pad",
		.ops = &pad_ops,
		.create = xor_create,
		.destroy = xor_destroy,
	},
};

static const struct uvpn_plugin xor_plugin = {
	.size = sizeof(struct uvpn_plugin),
	.name = "xor",
	.version = "1",
	.filters = xor_filters,
	.nfilters = 2,
};

const struct uvpn_plugin *uvpn_plugin_init_v1(const struct uvpn_plugin_host *h)
{
	if (h->size < sizeof(*h))
		return NULL;
	host = h;
	return &xor_plugin;
}
