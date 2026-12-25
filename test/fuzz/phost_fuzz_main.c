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
	"seat=1\n",
	"seat=2\n",
	"url=https://example.com/a\n",
	"url=http://example.com/\n",
	"url=http://127.0.0.1:1/\n",
	"url=http://127.0.0.1.example.com/\n",
	"press=1\n",
	"press=2\n",
	"press=3\n",
	"seat=3\n",
	"op=log\ntext=x\n",
	"op=account-set\nstate=signing-in\nseat=1\npress=1\nurl=https://example.com/b\n",
	"op=account-set\nstate=signing-in\nseat=2\npress=2\nurl=https://192.0.2.1:8443/b\n",
	"op=account-set\nstate=signing-in\nseat=3\npress=1\nurl=http://[::1]:1/\n",
	"op=account-set\nstate=signing-in\nseat=1\npress=1\nurl=https://example.com:0443/\n",
	"op=account-set\nstate=signing-in\nseat=1\npress=1\nurl=https://a..b/\n",
	"op=account-set\nstate=signing-in\nseat=1\npress=1\nurl=https://a.b/\\x\n",
	"user=ann\xe2\x80\xa8"
	"account-url=x\n",
	"message=a\xc2\x85"
	"b\n",
	/* the start of a page's message, for the next line to end */
	"op=account-set\nstate=signing-in\nseat=1\npress=1\nurl=",
	"op=account-set\nstate=signing-in\nseat=2\npress=1\nurl=",
	"op=account-set\nstate=signing-in\nseat=1\npress=2\nurl=",
	"https://exampIe.com/\n",
	"https://a@example.com/\n",
	"https://example.com:443/\n",
	"https://example.com:0443/\n",
	"http://127.0.0.1:80/\n",
	"https://[::1]/\n",
	"https://[2001:db8::1]/\n",
	"https://2130706433/\n",
	"https://a..b/\n",
	"https://example.com\\x\n",
	"http://localhost/\n",
	"op=account-set\nstate=signing-in\nseat=1\nmessage=late\n",
	"op=account-set\nstate=signed-out\nseat=1\n",
	"\rurl=http://a.example/\n",
	"\xe2\x80\xa9",
	"\xe2\x80\xae",
	"\xe2\x81\xa7",
	"\xe2\x80\x8f",
	"\xd8\x9c",
	"\xc2\x9b",
	"\xc0\xaf",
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
		if (n > 1 && rnd() % 8 == 0)
			buf[1 + rnd() % (n - 1)] = 0;
		if (n > 1 && rnd() % 4 == 0)
			n = 1 + rnd() % n;
		LLVMFuzzerTestOneInput(buf, n);
	}
	printf("200000 inputs\n");
	return 0;
}
