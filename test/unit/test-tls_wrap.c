// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — unit tests of tls-crypt key loading: the 32-byte seed form and
 * how it is told apart from the other inline forms.  The source is
 * included so its static helpers are reachable.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */
#define _GNU_SOURCE /* mkdtemp, in the harness */
#include "src/tls_wrap.c"

#include "unit.h"

/* HKDF-SHA256(IKM = 00..1f, salt = empty, info = "uvpn tls-crypt v1 key",
 * L = 256), computed independently with "openssl kdf ... HKDF" */
static const char *kat_hex =
	"0cfa881c50d4df583075039d8eeb1c99284d87cbc064137f960c72e1f05646f2"
	"8be368d93df221f8ca37b0e89baff4a0ed18f09dffb8613a072ffce7bac2bbd6"
	"f20e284610569f8e461986912475bbfff734270b8d521626e9b420688f681d33"
	"21fc037517a8355f7b08b3dc265c16d040bf73805f7170c9d7bfdb939c8b7936"
	"17f2748e35993f9c820598cbb49088ffd088b9f6e8203c37d2bc4cffa1fdca40"
	"ab9a4f715862669892130e46ebd9b3bd6b09629f9a348ee2364fe2bf255638a0"
	"c268ccf2dbfef6ce516cee8cc91e1e928208dd1e67811ffd03190b578bb40165"
	"56a456c35ebbc4353cba271c9ad9eaf4e78ec2c433314347daf490f4f7f09a74";

static void kat_seed(uint8_t seed[TLS_CRYPT_SEED_LEN])
{
	for (int i = 0; i < TLS_CRYPT_SEED_LEN; i++)
		seed[i] = (uint8_t)i;
}

static void unhex(const char *hex, uint8_t *out, size_t n)
{
	for (size_t i = 0; i < n; i++) {
		unsigned int b;

		sscanf(hex + 2 * i, "%02x", &b);
		out[i] = (uint8_t)b;
	}
}

/* base64 of @n bytes of @in (static storage: valid until the next call) */
static const char *b64(const uint8_t *in, size_t n)
{
	static char out[1024];

	EVP_EncodeBlock((unsigned char *)out, in, (int)n);
	return out;
}

/* The static-key PEM text of the 256 bytes @raw (static storage) */
static const char *pem(const uint8_t raw[256])
{
	static char out[1024];
	size_t o = 0;

	o += sprintf(out + o, "-----BEGIN OpenVPN Static key V1-----\n");
	for (int i = 0; i < 256; i++)
		o += sprintf(out + o, "%02x%s", raw[i], i % 16 == 15 ? "\n" : "");
	sprintf(out + o, "-----END OpenVPN Static key V1-----\n");
	return out;
}

static bool keys_equal(const struct tls_wrap_key *a,
		       const struct tls_wrap_key *b)
{
	return !memcmp(a->ka_enc, b->ka_enc, 32) &&
	       !memcmp(a->ke_enc, b->ke_enc, 32) &&
	       !memcmp(a->ka_dec, b->ka_dec, 32) &&
	       !memcmp(a->ke_dec, b->ke_dec, 32);
}

static void test_seed_kat(void)
{
	uint8_t seed[TLS_CRYPT_SEED_LEN], out[256], want[256];

	kat_seed(seed);
	unhex(kat_hex, want, sizeof(want));
	CHECK(seed_expand(seed, out) == 0);
	CHECK(!memcmp(out, want, sizeof(want)));
}

/* A base64 seed loads as the key it expands to, in both views */
static void test_seed_load(void)
{
	uint8_t seed[TLS_CRYPT_SEED_LEN], want[256];
	struct tls_wrap_key ini, resp, ini_ref, resp_ref;

	kat_seed(seed);
	unhex(kat_hex, want, sizeof(want));
	CHECK(tls_wrap_key_load_both_auto(b64(seed, sizeof(seed)), &ini,
					  &resp) == 0);
	CHECK(tls_wrap_key_load_both_mem(pem(want), &ini_ref, &resp_ref) == 0);
	CHECK(keys_equal(&ini, &ini_ref));
	CHECK(keys_equal(&resp, &resp_ref));
	CHECK(!keys_equal(&ini, &resp));
}

/* 256 decoded bytes are still the key itself, not a seed */
static void test_full_key_not_expanded(void)
{
	uint8_t raw[256];
	struct tls_wrap_key ini, resp, ini_ref, resp_ref;

	for (int i = 0; i < 256; i++)
		raw[i] = (uint8_t)(i * 7 + 1);
	CHECK(tls_wrap_key_load_both_auto(b64(raw, sizeof(raw)), &ini,
					  &resp) == 0);
	CHECK(tls_wrap_key_load_both_mem(pem(raw), &ini_ref, &resp_ref) == 0);
	CHECK(keys_equal(&ini, &ini_ref));
	CHECK(keys_equal(&resp, &resp_ref));
}

static void test_other_lengths_refused(void)
{
	const uint8_t buf[300] = { 0 };
	struct tls_wrap_key ini, resp;
	const size_t lens[] = { 31, 33, 64, 255 };

	for (size_t i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
		unit_log_reset();
		CHECK(tls_wrap_key_load_both_auto(b64(buf, lens[i]), &ini,
						  &resp) < 0);
		CHECK_LOG("unexpected size");
	}
}

/* The generated line is a 44-character seed that loads */
static void test_genkey(void)
{
	struct tls_wrap_key ini, resp;
	char val[64];
	int ret;
	const char *out = unit_capture_stdout(tls_wrap_genkey_main, &ret);

	CHECK(ret == 0);
	CHECK(sscanf(out, "tls-crypt %63s", val) == 1);
	CHECK(strlen(val) == 44);
	CHECK(out[strlen("tls-crypt ") + 44] == '\n');
	CHECK(tls_wrap_key_load_both_auto(val, &ini, &resp) == 0);
}

/* The export prints the PEM of the key a seed expands to */
static void test_export(void)
{
	uint8_t seed[TLS_CRYPT_SEED_LEN], want[256];
	char line[128];
	int ret;
	const char *out;

	kat_seed(seed);
	unhex(kat_hex, want, sizeof(want));
	unit_set_stdin(b64(seed, sizeof(seed)));
	out = unit_capture_stdout(tls_wrap_export_main, &ret);
	CHECK(ret == 0);
	CHECK(!strcmp(out, pem(want)));

	/* a whole config line, as --genkey-tls-crypt prints it */
	snprintf(line, sizeof(line), "  tls-crypt\t%s \n",
		 b64(seed, sizeof(seed)));
	unit_set_stdin(line);
	out = unit_capture_stdout(tls_wrap_export_main, &ret);
	CHECK(ret == 0);
	CHECK(!strcmp(out, pem(want)));
}

static void test_export_refused(void)
{
	uint8_t buf[256] = { 0 };
	char line[512];
	int ret;
	const char *out;
	const char *bad[] = {
		"",
		"tls-crypt\n",
		"not-base64!\n",
		"privkey AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
	};

	for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		unit_log_reset();
		unit_set_stdin(bad[i]);
		out = unit_capture_stdout(tls_wrap_export_main, &ret);
		CHECK(ret != 0);
		CHECK(out[0] == '\0');
		CHECK_LOG("expected a tls-crypt seed");
	}

	/* a full key is not a seed */
	unit_set_stdin(b64(buf, sizeof(buf)));
	out = unit_capture_stdout(tls_wrap_export_main, &ret);
	CHECK(ret != 0 && out[0] == '\0');

	/* nor is a seed followed by more text */
	snprintf(line, sizeof(line), "%s extra\n", b64(buf, 32));
	unit_set_stdin(line);
	out = unit_capture_stdout(tls_wrap_export_main, &ret);
	CHECK(ret != 0 && out[0] == '\0');
}

int main(void)
{
	unit_init();
	RUN(test_seed_kat);
	RUN(test_seed_load);
	RUN(test_full_key_not_expanded);
	RUN(test_other_lengths_refused);
	RUN(test_genkey);
	RUN(test_export);
	RUN(test_export_refused);
	return unit_done();
}
