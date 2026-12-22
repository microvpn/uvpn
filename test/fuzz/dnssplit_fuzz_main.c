/* SPDX-License-Identifier: MPL-2.0 */
/*
 * The fuzz target without libFuzzer: generated inputs, the same every run,
 * so every build runs it as a test.  Queries built from labels, then cut
 * and changed at random, and plain noise.  Each input gets an allocation
 * of its exact size, so that a read past it is seen.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static uint32_t g_seed = 1;

static uint32_t rnd(void)
{
	g_seed = g_seed * 1103515245u + 12345u;
	return g_seed >> 8;
}

static const char *const labels[] = {
	"corp", "example", "dev", "lab", "CORP", "www", "a", "xn--bcher-kva",
	"evilcorp", "_srv", "",
};

int main(void)
{
	uint8_t buf[600];

	for (int i = 0; i < 200000; i++) {
		size_t n = 13;

		memset(buf, 0, 13);
		buf[0] = (uint8_t)rnd(); /* the mode byte */
		buf[1] = (uint8_t)rnd(); /* id */
		buf[3] = rnd() % 8 ? 0x01 : (uint8_t)rnd(); /* RD, or noise */
		buf[6] = rnd() % 8 ? 1 : (uint8_t)rnd(); /* QDCOUNT */
		for (int k = (int)(rnd() % 6); k > 0; k--) {
			const char *l =
				labels[rnd() % (sizeof(labels) / sizeof(*labels))];
			size_t ll = strlen(l);

			if (n + 1 + ll > sizeof(buf) - 5)
				break;
			buf[n++] = (uint8_t)ll;
			memcpy(buf + n, l, ll);
			n += ll;
		}
		buf[n++] = rnd() % 16 ? 0 : 0xc0; /* the root, or a pointer */
		memcpy(buf + n, "\x00\x01\x00\x01", 4);
		n += 4;
		for (int j = (int)(rnd() % 3); j > 0; j--)
			buf[rnd() % n] = (uint8_t)rnd();
		if (rnd() % 4 == 0)
			n = rnd() % (n + 1);

		uint8_t *in = malloc(n ? n : 1);

		if (!in)
			return 1;
		memcpy(in, buf, n);
		LLVMFuzzerTestOneInput(in, n);
		free(in);
	}
	printf("200000 inputs\n");
	return 0;
}
