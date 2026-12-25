/* SPDX-License-Identifier: MPL-2.0 */
/*
 * The fuzz target without libFuzzer: generated inputs, the same every run,
 * so every build runs it as a test.  Messages built from the protocol's
 * own keys and values, cut and changed at random, and plain noise.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static uint32_t g_seed = 1;

static uint32_t rnd(void)
{
	g_seed = g_seed * 1103515245u + 12345u;
	return g_seed >> 8;
}

static const char *const parts[] = {
	"op=tunnel-up\n",
	"op=account-set\n",
	"op=account-set\n",
	"op=bogus\n",
	"op=disk-encryption\n",
	"op=tunnel-down\n",
	"reason=suspended\n",
	"reason=user\n",
	"reason=starting\n",
	"id=7\n",
	"error=revoked\n",
	"state=removing\n",
	"state=signed-in\n",
	"state=signed-out\n",
	"state=removing\n",
	"enrolled=1\n",
	"error=network\n",
	"user=ann\n",
	"organisation=Example\n",
	"message=no\troute\n",
	"state=signing-in\n",
	"\n",
	"\r\n",
	"remote x\n",
	"!bad\n",
	"\xc3\xa9",
	"\x01",
	"=",
	"\xff",
};

int main(void)
{
	uint8_t buf[512];
	for (int i = 0; i < 200000; i++) {
		size_t n = 0;
		buf[n++] = (uint8_t)rnd(); /* the mode byte */
		int k = (int)(rnd() % 8);
		for (int j = 0; j < k; j++) {
			const char *p =
				parts[rnd() % (sizeof(parts) / sizeof(*parts))];
			size_t l = strlen(p);
			if (n + l > sizeof(buf))
				break;
			memcpy(buf + n, p, l);
			n += l;
		}
		/* a few bytes changed, and the end cut */
		for (int j = (int)(rnd() % 3); j > 0 && n > 1; j--)
			buf[1 + rnd() % (n - 1)] = (uint8_t)rnd();
		if (n > 1 && rnd() % 4 == 0)
			n = 1 + rnd() % n;
		LLVMFuzzerTestOneInput(buf, n);
	}
	printf("200000 inputs\n");
	return 0;
}
