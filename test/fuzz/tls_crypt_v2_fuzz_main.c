/* SPDX-License-Identifier: MPL-2.0 */
/*
 * The tls-crypt-v2 fuzz target without libFuzzer: generated inputs, the
 * same every run, so every build runs it as a test.  Resets whose WKc
 * opens, changed, cut and lengthened at random; noise with a WKc's length
 * at its end; key PEM text built of base64 and line breaks.  Each input
 * is passed in a buffer of its own size, for ASan to see an over-read.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tls_crypt_v2_fuzz.h"
#include "uvpn.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static uint32_t g_seed = 1;

static uint32_t rnd(void)
{
	g_seed = g_seed * 1103515245u + 12345u;
	return g_seed >> 8;
}

static const char *const parts[] = {
	"AAAA", "////", "+/+/", "Zm9v", "QUJD", "=", "==", "\n", "\r\n", " ",
	"\t", "-----END OpenVPN tls-crypt-v2 server key-----\n",
	"-----END OpenVPN tls-crypt-v2 client key-----\n",
	"-----BEGIN OpenVPN tls-crypt-v2 client key-----\n", "!", "\xff",
};

/* the loaders log each refusal: not to the test's output */
static void quiet(const char *line, void *data)
{
	(void)line;
	(void)data;
}

/* @data, @size bytes, given to the target in an allocation that size */
static void run(const uint8_t *data, size_t size)
{
	uint8_t *p = malloc(size ? size : 1);

	if (!p)
		abort();
	memcpy(p, data, size);
	LLVMFuzzerTestOneInput(p, size);
	free(p);
}

/* resets with no payload, a few bytes, and as much as one takes */
static const size_t seed_plen[] = { 0, 5, 64, 200 };
#define SEEDS (sizeof(seed_plen) / sizeof(*seed_plen))

int main(void)
{
	static uint8_t seeds[SEEDS][1024], buf[2048];
	size_t seed_lens[SEEDS];

	uvpn_set_log_sink(quiet, NULL);

	/* each seed itself opens: the target checks what it gives */
	for (size_t s = 0; s < SEEDS; s++) {
		seed_lens[s] = v2_fuzz_seed(seeds[s], sizeof(seeds[s]),
					    seed_plen[s]);
		buf[0] = 0;
		memcpy(buf + 1, seeds[s], seed_lens[s]);
		run(buf, seed_lens[s] + 1);
	}

	for (int i = 0; i < 100000; i++) {
		size_t n = 1;
		uint32_t kind = rnd() % 4;

		buf[0] = (uint8_t)(rnd() % 2); /* a reset */
		if (kind < 2) {
			/* a seed: bytes changed, the end cut or extended, or
			 * the front cut */
			size_t s = rnd() % SEEDS, seed_len = seed_lens[s];
			const uint8_t *seed = seeds[s];

			memcpy(buf + 1, seed, seed_len);
			n += seed_len;
			for (int j = (int)(rnd() % 3); j > 0; j--)
				buf[1 + rnd() % seed_len] ^= (uint8_t)(1 + rnd() % 255);
			if (rnd() % 4 == 0)
				n = 1 + rnd() % seed_len;
			else if (rnd() % 4 == 0)
				for (int j = (int)(rnd() % 64); j > 0 &&
								 n < sizeof(buf);
				     j--)
					buf[n++] = (uint8_t)rnd();
			if (n > 2 && rnd() % 8 == 0) {
				size_t cut = rnd() % (n - 2);

				memmove(buf + 1, buf + 1 + cut, n - 1 - cut);
				n -= cut;
			}
		} else if (kind == 2) {
			/* noise ending in a WKc's length */
			n += rnd() % 600;
			for (size_t j = 1; j < n; j++)
				buf[j] = (uint8_t)rnd();
			if (n > 3) {
				buf[n - 2] = 0x01;
				buf[n - 1] = 0x43;
			}
		} else {
			/* key PEM text */
			buf[0] = (uint8_t)(2 + rnd() % 2);
			for (int k = (int)(rnd() % 160); k > 0; k--) {
				const char *p =
					parts[rnd() %
					      (sizeof(parts) / sizeof(*parts))];
				size_t l = strlen(p);

				if (n + l > sizeof(buf))
					break;
				memcpy(buf + n, p, l);
				n += l;
			}
		}
		run(buf, n);
	}
	printf("100000 inputs\n");
	return 0;
}
