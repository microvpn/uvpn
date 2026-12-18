// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — unit tests of ML-DSA-65 raw keys: the seed → key pair → pinned
 * hash derivation, and which 44-character values are accepted.  The
 * source is included so its static helpers are reachable.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */
#define _GNU_SOURCE /* mkdtemp, in the harness */
#include "src/rawkey.c"

#include "unit.h"

/* Seed 00..1f and the SHA-256 of the DER SPKI of the ML-DSA-65 key it
 * generates, computed independently with "openssl genpkey -algorithm
 * ML-DSA-65 -pkeyopt hexseed:..." */
#define KAT_SEED "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
#define KAT_PUB "uLYhMb++hEM++yJz1/W4f3oihUos/TZvwq6thtg3xS0="

static void test_encode_roundtrip(void)
{
	uint8_t in[RAWKEY_LEN], out[RAWKEY_LEN];
	char b64[RAWKEY_B64_LEN + 1];

	for (int i = 0; i < RAWKEY_LEN; i++)
		in[i] = (uint8_t)(255 - i * 3);
	rawkey_encode(in, b64);
	CHECK(strlen(b64) == RAWKEY_B64_LEN);
	CHECK(rawkey_decode(b64, out, "pubkey") == 0);
	CHECK(!memcmp(in, out, sizeof(in)));
}

static void test_decode_refused(void)
{
	uint8_t out[RAWKEY_LEN];
	const char *bad[] = {
		"",
		"short",
		"not base64 at all, but forty-four chars!!!!",
		/* 33 and 31 bytes */
		"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g",
		"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHg==",
		/* the KAT seed with the unused low bits of its last
		 * character set: the same bytes, spelled differently */
		"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9=",
	};

	for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		unit_log_reset();
		CHECK(rawkey_decode(bad[i], out, "pubkey") < 0);
		CHECK_LOG("pubkey: not a 44-character base64 key");
	}
}

static void test_canonical(void)
{
	char out[RAWKEY_B64_LEN + 1];

	CHECK(rawkey_canonical(KAT_SEED, out) == 0 && !strcmp(out, KAT_SEED));
	/* spare low bits set: the same bytes */
	CHECK(rawkey_canonical("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9=",
			       out) == 0 &&
	      !strcmp(out, KAT_SEED));
	/* not 32 bytes, or not base64: refused without a word */
	unit_log_reset();
	CHECK(rawkey_canonical("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHg==",
			       out) < 0);
	CHECK(rawkey_canonical("not base64 at all, but forty-four chars!!!!",
			       out) < 0);
	CHECK(rawkey_canonical("/etc/uvpn/tc.key", out) < 0);
	CHECK(!unit_log_has("uvpn"));
}

static void test_reserved_tag(void)
{
	uint8_t out[RAWKEY_LEN];

	CHECK(rawkey_decode("mldsa87:" KAT_SEED, out, "privkey") < 0);
	CHECK_LOG("privkey: algorithm tags are reserved for future use");
}

#ifndef UVPN_WOLFSSL
static void test_kat(void)
{
	uint8_t seed[RAWKEY_LEN], hash[RAWKEY_LEN];
	char pub[RAWKEY_B64_LEN + 1];
	EVP_PKEY *k;

	CHECK(rawkey_decode(KAT_SEED, seed, "privkey") == 0);
	for (int i = 0; i < RAWKEY_LEN; i++)
		CHECK(seed[i] == i);
	k = rawkey_from_seed(seed);
	CHECK(k && EVP_PKEY_is_a(k, "ML-DSA-65"));
	CHECK(k && rawkey_pub_hash(k, hash) == 0);
	rawkey_encode(hash, pub);
	CHECK(!strcmp(pub, KAT_PUB));
	EVP_PKEY_free(k);
}

/* The same seed always gives the same key; another seed another key */
static void test_seed_deterministic(void)
{
	uint8_t seed[RAWKEY_LEN] = { 7 }, h1[RAWKEY_LEN], h2[RAWKEY_LEN];
	EVP_PKEY *a = rawkey_from_seed(seed), *b = rawkey_from_seed(seed);

	CHECK(a && b && rawkey_pub_hash(a, h1) == 0 &&
	      rawkey_pub_hash(b, h2) == 0);
	CHECK(!memcmp(h1, h2, sizeof(h1)));
	EVP_PKEY_free(b);
	seed[0] = 8;
	b = rawkey_from_seed(seed);
	CHECK(b && rawkey_pub_hash(b, h2) == 0);
	CHECK(memcmp(h1, h2, sizeof(h1)));
	EVP_PKEY_free(a);
	EVP_PKEY_free(b);
}

/* --pubkey prints the pin of the key on stdin, given alone or as the
 * line --genkey prints */
static void test_pubkey(void)
{
	int ret;
	const char *out;

	unit_set_stdin(KAT_SEED "\n");
	out = unit_capture_stdout(rawkey_pubkey_main, &ret);
	CHECK(ret == 0 && !strcmp(out, KAT_PUB "\n"));

	unit_set_stdin("privkey " KAT_SEED "\npubkey whatever\n");
	out = unit_capture_stdout(rawkey_pubkey_main, &ret);
	CHECK(ret == 0 && !strcmp(out, KAT_PUB "\n"));

	unit_set_stdin("pubkey " KAT_SEED "\n");
	unit_log_reset();
	out = unit_capture_stdout(rawkey_pubkey_main, &ret);
	CHECK(ret != 0 && !out[0]);
	CHECK_LOG("expected a privkey");

	unit_set_stdin("privkey AAAA\n");
	unit_log_reset();
	out = unit_capture_stdout(rawkey_pubkey_main, &ret);
	CHECK(ret != 0 && !out[0]);
	CHECK_LOG("privkey: not a 44-character base64 key");
}

/* --genkey prints a seed and the pin --pubkey derives from it */
static void test_genkey(void)
{
	char priv[64], pub[64], line[128];
	int ret;
	const char *out = unit_capture_stdout(rawkey_genkey_main, &ret);

	CHECK(ret == 0);
	CHECK(sscanf(out, "privkey %63s\npubkey %63s", priv, pub) == 2);
	CHECK(strlen(priv) == RAWKEY_B64_LEN && strlen(pub) == RAWKEY_B64_LEN);
	snprintf(line, sizeof(line), "privkey %s\n", priv);
	unit_set_stdin(line);
	out = unit_capture_stdout(rawkey_pubkey_main, &ret);
	CHECK(ret == 0 && !strncmp(out, pub, RAWKEY_B64_LEN));
}

#endif

int main(void)
{
	unit_init();
	RUN(test_encode_roundtrip);
	RUN(test_decode_refused);
	RUN(test_reserved_tag);
	RUN(test_canonical);
	/* the rest needs ML-DSA-65, which only OpenSSL builds have */
#ifndef UVPN_WOLFSSL
	RUN(test_kat);
	RUN(test_seed_deterministic);
	RUN(test_pubkey);
	RUN(test_genkey);
#endif
	return unit_done();
}
