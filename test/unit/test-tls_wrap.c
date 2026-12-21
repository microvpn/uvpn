// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — unit tests of tls-crypt key loading: the 32-byte seed form and
 * how it is told apart from the other inline forms, and the opening of a
 * tls-crypt-v2 client key.  The source is included so its static helpers
 * are reachable.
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

/* By stock: "openvpn --genkey tls-crypt-v2-server", then
 * "openvpn --tls-crypt-v2 srv.key --genkey tls-crypt-v2-client cli.key
 * AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=" (the identity 01..20) */
static const char *v2_server_pem =
	"-----BEGIN OpenVPN tls-crypt-v2 server key-----\n"
	"Byv2Ol+NUSFsW2Y+j8YIc8P3c6WQcd3TUjPssxFAHVr7gJTs4IIhJrkg8aP+EcgX\n"
	"UmI3t9AOsRTN1uXQPopcHLukDwXp5Svmtu5WG224QWCFVxsyRBjUSsbPKO+2u36D\n"
	"1iE1F80LuZOBjOJpf1dzRunhZJJHhOXPj05Up3xuo8A=\n"
	"-----END OpenVPN tls-crypt-v2 server key-----\n";

static const char *v2_client_pem =
	"-----BEGIN OpenVPN tls-crypt-v2 client key-----\n"
	"v5PxyPEpA/0l4z7Nh6HEyt2OYTULvJTigy+NpWtqUK/SKESEEJdZeXjuG7cSiJ14\n"
	"yfhRi2yfkcbaLRRO5dIRVL7XtGBveYGmepKlcXR2xqJlvmuUNJFtGcBEJIv1qz+P\n"
	"RRU8nnpBSizp2K+B4RP2eOqF0NN9Sjiu9j2CNHqiN13FUhYqmFqyAH6ktM9jbi+G\n"
	"akd4G4GGUN/rgvort1pkZ6+E7yt0CZpgmRd89PFBjBFBl6Vp3THXF21AppP+MgBn\n"
	"FB+SHCst4eLVe5OeaUv7StbGrXP/RjBN4hq6+TrA7ki4LQ4jXhhPwRki+H370R7V\n"
	"b8UAz8XShGZELNqgRV+hO28Y0nAPvCOMwWjdDXiWFNqliC+iFv87ZbYl6OEHmImc\n"
	"XWeIdw6ZvYtn6RUGwZu3WK47H+IgTRfGXlX3QPzHm8+COeXakxoaEJbxaMkI8DWe\n"
	"JVuc36AVGKGN8AuiDbEQSYsFei9XbBzPQ6pgd5hmC0Dww4RZidxOL9OP7v6OHx/W\n"
	"HwUiY36J0joxKNmPBoKW+eQ0MnQrCA5vSxuxcHlgqLZxstDXjI75povhW5lJ+FXo\n"
	"C7E9ezprPXyqHAfGn/gmUJFpEdhW4gILAmoGrC3rSRHpNRz0lWv5am41wX36qveP\n"
	"li03ByQcVjnLOeB9VVGRYGwYpL27AJEyVSUAx8FLncghA1Ba3GKGxi/pSrUcAL7S\n"
	"yo8gOrK1IxIG5P/UQKi8DFcPTcNPyOvNUn8v+SsdNxbXnmhsuONRDNz4/JD+1cBJ\n"
	"4AFD\n"
	"-----END OpenVPN tls-crypt-v2 client key-----\n";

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

/* A reset wrapped with the client key of @cli, its WKc appended, into
 * @pkt; returns its length and the length of the wrapped part in @inner */
static size_t v2_reset(const struct tls_wrap_key *cli, uint8_t *pkt,
		       size_t *inner)
{
	uint8_t plain[1 + SESSION_ID_SIZE + 5] = { 0x38, 1, 2, 3, 4, 5, 6, 7, 8 };
	struct tls_crypt_pid pid = { 0 };
	int n;

	memcpy(plain + 1 + SESSION_ID_SIZE, "hello", 5);
	n = tls_crypt_wrap(cli, &pid, plain, sizeof(plain), pkt, 256);
	CHECK(n > 0);
	*inner = (size_t)n;
	memcpy(pkt + n, cli->wkc, cli->wkc_len);
	return (size_t)n + cli->wkc_len;
}

static void test_v2_open(void)
{
	struct tls_crypt_v2_server srv;
	struct tls_wrap_key cli = { 0 }, rx = { 0 };
	uint8_t pkt[1024], id[TLS_CRYPT_V2_ID_LEN], plain[256];
	size_t inner, len, plain_len;

	CHECK(tls_crypt_v2_server_load(v2_server_pem, &srv) == 0);
	CHECK(tls_wrap_key_load_v2(v2_client_pem, &cli) == 0);
	CHECK(cli.wkc_len == 323);
	len = v2_reset(&cli, pkt, &inner);

	rx.no_rx = true;
	CHECK(tls_crypt_v2_open(&srv, pkt, len, &rx, id) == (int)inner);
	CHECK(!rx.no_rx);
	for (int i = 0; i < TLS_CRYPT_V2_ID_LEN; i++)
		CHECK(id[i] == i + 1);
	/* the receiving half opens what the client key wrapped */
	CHECK(tls_crypt_unwrap(&rx, pkt, inner, plain, &plain_len) == 0);
	CHECK(plain_len == 5 && !memcmp(plain, "hello", 5));

	/* nor does it once the incoming half is marked unknown */
	rx.no_rx = true;
	CHECK(tls_crypt_unwrap(&rx, pkt, inner, plain, &plain_len) < 0);
}

static void test_v2_open_refused(void)
{
	struct tls_crypt_v2_server srv, other;
	struct tls_wrap_key cli = { 0 }, rx = { 0 }, wkc_rx = { 0 };
	uint8_t pkt[1024], id[TLS_CRYPT_V2_ID_LEN];
	size_t inner, len;

	CHECK(tls_crypt_v2_server_load(v2_server_pem, &srv) == 0);
	CHECK(tls_wrap_key_load_v2(v2_client_pem, &cli) == 0);
	len = v2_reset(&cli, pkt, &inner);

	/* any byte of the WKc but its length: tag, key or metadata */
	for (size_t i = inner; i < len - 2; i++) {
		pkt[i] ^= 1;
		CHECK(tls_crypt_v2_open(&srv, pkt, len, &rx, id) < 0);
		CHECK(tls_crypt_v2_open_wkc(&srv, pkt, len, &rx, id) < 0);
		pkt[i] ^= 1;
	}
	/* a valid WKc on a reset its key does not authenticate: the WKc
	 * alone still opens */
	pkt[inner - 1] ^= 1;
	CHECK(tls_crypt_v2_open(&srv, pkt, len, &wkc_rx, id) < 0);
	CHECK(tls_crypt_v2_open_wkc(&srv, pkt, len, &wkc_rx, id) == (int)inner);
	pkt[inner - 1] ^= 1;
	CHECK(tls_crypt_v2_open(&srv, pkt, len, &rx, id) == (int)inner);
	CHECK(!memcmp(rx.ka_dec, wkc_rx.ka_dec, 32) &&
	      !memcmp(rx.ke_dec, wkc_rx.ke_dec, 32) && id[0] == 1);
	/* a length other than an identity's WKc */
	pkt[len - 1] ^= 1;
	CHECK(tls_crypt_v2_open(&srv, pkt, len, &rx, id) < 0);
	pkt[len - 1] ^= 1;
	/* no room for a packet before the WKc */
	CHECK(tls_crypt_v2_open(&srv, pkt + inner - 1, len - inner + 1, &rx,
				id) < 0);
	/* another server key */
	other = srv;
	other.ka[0] ^= 1;
	CHECK(tls_crypt_v2_open(&other, pkt, len, &rx, id) < 0);
	/* a client key that is not a server key */
	CHECK(tls_crypt_v2_server_load(v2_client_pem, &other) < 0);
}

/* the identity 01..20 */
static int genkey_client(void)
{
	return tls_crypt_v2_genkey_client_main(
		"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=");
}

static void test_v2_genkey(void)
{
	struct tls_crypt_v2_server srv;
	struct tls_wrap_key cli = { 0 }, rx = { 0 };
	uint8_t pkt[1024], id[TLS_CRYPT_V2_ID_LEN];
	char server[1024];
	const char *out;
	size_t inner, len;
	int ret;

	out = unit_capture_stdout(tls_crypt_v2_genkey_server_main, &ret);
	CHECK(ret == 0 && tls_crypt_v2_server_load(out, &srv) == 0);
	snprintf(server, sizeof(server), "%s", out);

	unit_set_stdin(server);
	out = unit_capture_stdout(genkey_client, &ret);
	CHECK(ret == 0 && tls_wrap_key_load_v2(out, &cli) == 0);
	len = v2_reset(&cli, pkt, &inner);
	CHECK(tls_crypt_v2_open(&srv, pkt, len, &rx, id) == (int)inner);
	for (int i = 0; i < TLS_CRYPT_V2_ID_LEN; i++)
		CHECK(id[i] == i + 1);

	/* no server key, or an identity of another size */
	unit_set_stdin(v2_client_pem);
	out = unit_capture_stdout(genkey_client, &ret);
	CHECK(ret != 0 && out[0] == '\0');
	unit_set_stdin(server);
	CHECK(tls_crypt_v2_genkey_client_main("AQID") != 0);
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
	RUN(test_v2_open);
	RUN(test_v2_open_refused);
	RUN(test_v2_genkey);
	return unit_done();
}
