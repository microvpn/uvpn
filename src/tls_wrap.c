// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — tls-crypt control-channel packet wrapping
 *
 * Wire format (tls-crypt):
 *   [opcode/key_id (1)] [session_id (8)] [packet_id (8)] [auth_tag (32)]
 *   [AES-256-CTR ciphertext of original payload]
 *
 * SIV construction:
 *   auth_tag = HMAC-SHA256(Ka, header(9) ‖ packet_id(8) ‖ plaintext_payload)
 *   IV       = auth_tag[0:16]
 *   ciph     = AES-256-CTR(Ke, IV, plaintext_payload)
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#include "compat.h"
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/ssl.h> /* OPENSSL_cleanse */

#include "cli.h"
#include "log.h"
#include "proto.h"
#include "tls_wrap.h"

/* Packet-ID wire size: 4-byte id + 4-byte timestamp */
#define PID_SIZE 8
/* HMAC-SHA256 output size */
#define TAG_SIZE 32
/* Minimum tls-crypt packet: opcode(1) + sid(8) + pid(8) + tag(32) */
#define MIN_CRYPT_PKT (1 + SESSION_ID_SIZE + PID_SIZE + TAG_SIZE)

/* ------------------------------------------------------------------ */
/* Key file parser                                                      */
/* ------------------------------------------------------------------ */

/*
 * The static key file is a PEM-like wrapper around hex: 16 lines of 32
 * characters, 16 bytes each, 256 bytes in all. key_split() says which of
 * them are used, and for what.
 */
/* Parse static key material from memory.  Returns 0 on success. */
static int key_data_parse(const char *data, uint8_t raw[512])
{
	bool in_block = false;
	const char *p = data;
	char line[256];
	int raw_len = 0;
	int ret = -1;

	while (*p) {
		/* Carve out one line (bounded copy; input is read-only) */
		size_t l = strcspn(p, "\n");
		size_t cp = l < sizeof(line) - 1 ? l : sizeof(line) - 1;

		memcpy(line, p, cp);
		line[cp] = '\0';
		p += l;
		if (*p == '\n')
			p++;

		if (strstr(line, "-----BEGIN OpenVPN Static key")) {
			in_block = true;
			continue;
		}
		if (strstr(line, "-----END OpenVPN Static key"))
			break;
		if (!in_block)
			continue;

		size_t llen = strlen(line);

		for (size_t i = 0; i + 1 < llen && raw_len < 512; i += 2) {
			unsigned int byte;

			if (sscanf(line + i, "%02x", &byte) != 1) {
				logmsg(
					"tls_wrap: invalid hex in key material\n");
				goto out;
			}
			raw[raw_len++] = (uint8_t)byte;
		}
	}

	if (raw_len < 256)
		logmsg("tls_wrap: key material too short (%d bytes)\n",
			raw_len);
	else
		ret = 0;
out:
	OPENSSL_cleanse(line, sizeof(line)); /* a line of the key */
	return ret;
}

/* The text of a key file is read into this much: a tls-crypt key file
 * is ~1.3 KB, a tls-crypt-v2 one less than twice that
 */
#define KEY_TEXT_MAX 8192

/* Read the key file @fp, which it closes, into @data as a string, with
 * no copy of it left in stdio's own buffer
 */
static void key_text_read(FILE *fp, char data[KEY_TEXT_MAX])
{
	size_t n;

	setvbuf(fp, NULL, _IONBF, 0);
	n = fread(data, 1, KEY_TEXT_MAX - 1, fp);
	fclose(fp);
	data[n] = '\0';
}

/* Parse the static key file @fp, which it closes, into its raw bytes,
 * leaving no copy of its text behind. Returns 0 on success.
 */
static int key_stream_parse(FILE *fp, uint8_t raw[512])
{
	char data[KEY_TEXT_MAX];
	int ret;

	key_text_read(fp, data);
	ret = key_data_parse(data, raw);
	OPENSSL_cleanse(data, sizeof(data));
	return ret;
}

/* Parse the static key file into its raw bytes.  Returns 0 on success. */
static int key_file_parse(const char *path, uint8_t raw[512])
{
	FILE *fp = fopen(path, "r");

	if (!fp) {
		logmsg("%s: %s\n", path, strerror(errno));
		return -1;
	}

	return key_stream_parse(fp, raw);
}

/* Decode single-line base64 into @out (capacity @outcap); *outlen gets the
 * true decoded length.  Returns 0 on success, -1 on error.
 *
 * EVP_DecodeBlock writes inlen/4*3 bytes and reports that length, padding
 * included, so derive the true length from the input's padding. */
static int b64_decode(const char *b64, uint8_t *out, size_t outcap,
		      size_t *outlen)
{
	size_t inlen = strlen(b64);

	if (inlen < 4 || inlen % 4 != 0)
		return -1;

	size_t rounded = inlen / 4 * 3;

	if (rounded > outcap)
		return -1;

	int pad = 0;

	if (b64[inlen - 1] == '=')
		pad++;
	if (b64[inlen - 2] == '=')
		pad++;
	if (EVP_DecodeBlock(out, (const unsigned char *)b64, (int)inlen) < 0)
		return -1;
	*outlen = rounded - (size_t)pad;
	return 0;
}

static int seed_expand(const uint8_t seed[TLS_CRYPT_SEED_LEN],
		       uint8_t out[256]);

/*
 * Parse a tls-crypt key given as the "tls-crypt PARAM" argument: try to open
 * PARAM as a file first, and only if that open fails treat PARAM as a
 * base64-encoded key.  The base64 may encode the static-key file text
 * (e.g. "base64 ta.key"), the raw key bytes, or a 32-byte seed the key is
 * derived from.
 * Returns 0 on success, -1 on error.
 */
static int key_b64_parse(const char *param, uint8_t raw[512]);

static int key_param_parse(const char *param, uint8_t raw[512])
{
	FILE *fp = fopen(param, "r");

	if (fp)
		return key_stream_parse(fp, raw);
	/* Not a readable file: treat the argument as a base64-encoded key. */
	return key_b64_parse(param, raw);
}

/* @param as a base64-encoded key, of the forms key_param_parse() takes */
static int key_b64_parse(const char *param, uint8_t raw[512])
{
	uint8_t dec[8192];
	size_t declen = 0;
	int ret = -1;

	if (b64_decode(param, dec, sizeof(dec) - 1, &declen) < 0) {
		logmsg("tls_wrap: tls-crypt argument is neither a readable file nor valid base64\n");
		goto out;
	}
	dec[declen] = '\0';

	if (strstr((const char *)dec, "-----BEGIN OpenVPN Static key")) {
		/* base64 of the static-key file text (PEM/hex wrapper). */
		ret = key_data_parse((const char *)dec, raw);
	} else if (declen == TLS_CRYPT_SEED_LEN) {
		/* a seed, expanded into the first 256 bytes of a static key */
		memset(raw, 0, 512);
		ret = seed_expand(dec, raw);
	} else if (declen >= 256 && declen <= 512) {
		/* base64 of the raw key bytes (key_split uses the first 256). */
		memset(raw, 0, 512);
		memcpy(raw, dec, declen);
		ret = 0;
	} else {
		logmsg("tls_wrap: base64 tls-crypt key has unexpected size (%zu bytes)\n",
		       declen);
	}
out:
	/* whatever was decoded, a key in one form or another */
	OPENSSL_cleanse(dec, sizeof(dec));
	return ret;
}

/*
 * key2[0]: cipher = raw[0..63],   hmac = raw[64..127]
 * key2[1]: cipher = raw[128..191], hmac = raw[192..255]
 *
 * Direction mapping per stock tls_crypt_init_key():
 *   tls-server: KEY_DIRECTION_NORMAL  — enc=key2[0], dec=key2[1]
 *   tls-client: KEY_DIRECTION_INVERSE — enc=key2[1], dec=key2[0]
 */
static void key_split(const uint8_t raw[512], bool is_server,
		      struct tls_wrap_key *key)
{
	const uint8_t *k1_cipher = raw + 128;
	const uint8_t *k1_hmac = raw + 192;
	const uint8_t *k0_hmac = raw + 64;
	const uint8_t *k0_cipher = raw;

	key->no_rx = false;

	if (is_server) {
		memcpy(key->ke_enc, k0_cipher, 32);
		memcpy(key->ka_enc, k0_hmac, 32);
		memcpy(key->ke_dec, k1_cipher, 32);
		memcpy(key->ka_dec, k1_hmac, 32);
	} else {
		memcpy(key->ke_enc, k1_cipher, 32);
		memcpy(key->ka_enc, k1_hmac, 32);
		memcpy(key->ke_dec, k0_cipher, 32);
		memcpy(key->ka_dec, k0_hmac, 32);
	}
}

int tls_wrap_key_load(const char *path, bool is_server,
		      struct tls_wrap_key *key)
{
	uint8_t raw[512];
	int ret = key_file_parse(path, raw);

	if (ret == 0)
		key_split(raw, is_server, key);
	OPENSSL_cleanse(raw, sizeof(raw));
	return ret;
}

/* Give both views of the key @raw, if parsing it went well (@ret 0), and
 * wipe it either way: a parse that failed may have filled part of it.
 * Returns @ret.
 */
static int key_split_both(uint8_t raw[512], int ret,
			  struct tls_wrap_key *initiator_key,
			  struct tls_wrap_key *responder_key)
{
	if (ret == 0) {
		key_split(raw, false, initiator_key);
		key_split(raw, true, responder_key);
	}
	OPENSSL_cleanse(raw, 512);
	return ret;
}

int tls_wrap_key_load_both(const char *path, struct tls_wrap_key *initiator_key,
			   struct tls_wrap_key *responder_key)
{
	uint8_t raw[512];
	int ret = key_file_parse(path, raw);

	return key_split_both(raw, ret, initiator_key, responder_key);
}

int tls_wrap_key_load_both_mem(const char *data,
			       struct tls_wrap_key *initiator_key,
			       struct tls_wrap_key *responder_key)
{
	uint8_t raw[512];
	int ret = key_data_parse(data, raw);

	return key_split_both(raw, ret, initiator_key, responder_key);
}

int tls_wrap_key_load_both_auto(const char *param,
				struct tls_wrap_key *initiator_key,
				struct tls_wrap_key *responder_key)
{
	uint8_t raw[512];
	int ret = key_param_parse(param, raw);

	return key_split_both(raw, ret, initiator_key, responder_key);
}

int tls_wrap_key_load_both_b64(const char *param,
			       struct tls_wrap_key *initiator_key,
			       struct tls_wrap_key *responder_key)
{
	uint8_t raw[512];
	int ret = key_b64_parse(param, raw);

	return key_split_both(raw, ret, initiator_key, responder_key);
}

/* ------------------------------------------------------------------ */
/* tls-crypt-v2 client key                                              */
/* ------------------------------------------------------------------ */

/*
 * The key file is PEM: base64 of Kc (256 bytes, laid out like a tls-crypt
 * key) followed by WKc, the client key wrapped by the server key, which
 * ends with its own length (16 bits, network order).  Only the server can
 * unwrap WKc; the client just sends it along (stock's
 * doc/tls-crypt-v2.txt).
 */
#define V2_CLIENT_PEM "tls-crypt-v2 client key"
#define V2_KC_LEN 256
/* WKc: tag (32) || encrypted Kc (256) and metadata || length (2) */
#define V2_WKC_MIN_LEN (32 + V2_KC_LEN + 2)

/* The length the WKc ending at @end gives itself */
static size_t wkc_len_at(const uint8_t *end)
{
	return (size_t)end[-2] << 8 | end[-1];
}

/* Decode the base64 body of the PEM block "OpenVPN @name" in @text into
 * @out (@cap bytes).  Returns its length, or -1 (logged). */
static int pem_decode(const char *text, const char *name, uint8_t *out,
		      size_t cap)
{
	char begin[64], end[64], b64[2048];
	const char *b, *e;
	size_t n = 0, len = 0;
	int ret = -1;

	snprintf(begin, sizeof(begin), "-----BEGIN OpenVPN %s-----", name);
	snprintf(end, sizeof(end), "-----END OpenVPN %s-----", name);
	b = strstr(text, begin);
	e = b ? strstr(b, end) : NULL;
	if (!e) {
		logmsg("tls_wrap: no %s found\n", name);
		return -1;
	}
	for (const char *p = b + strlen(begin); p < e; p++) {
		if (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
			continue;
		if (n == sizeof(b64) - 1)
			goto out;
		b64[n++] = *p;
	}
	b64[n] = '\0';
	if (b64_decode(b64, out, cap, &len) == 0)
		ret = (int)len;
out:
	if (ret < 0)
		logmsg("tls_wrap: malformed %s\n", name);
	OPENSSL_cleanse(b64, sizeof(b64));
	return ret;
}

/* Decode the PEM block "OpenVPN @name" of @param, the PEM text itself or
 * a file holding it, into @out (@cap bytes) */
static int pem_load(const char *param, const char *name, uint8_t *out,
		    size_t cap)
{
	char data[KEY_TEXT_MAX];
	FILE *fp;
	int ret;

	if (strstr(param, "-----BEGIN OpenVPN "))
		return pem_decode(param, name, out, cap);
	fp = fopen(param, "r");
	if (!fp) {
		logmsg("tls_wrap: cannot open %s %s: %s\n", name, param,
		       strerror(errno));
		return -1;
	}
	key_text_read(fp, data);
	ret = pem_decode(data, name, out, cap);
	OPENSSL_cleanse(data, sizeof(data));
	return ret;
}

int tls_wrap_key_load_v2(const char *param, struct tls_wrap_key *initiator_key)
{
	uint8_t dec[V2_KC_LEN + TLS_CRYPT_V2_MAX_WKC_LEN + 4];
	uint8_t raw[512] = { 0 };
	int n = pem_load(param, V2_CLIENT_PEM, dec, sizeof(dec));
	size_t declen = n < 0 ? 0 : (size_t)n, wkc_len;
	int ret = -1;

	if (n < 0)
		goto out;
	if (declen < V2_KC_LEN + V2_WKC_MIN_LEN ||
	    declen - V2_KC_LEN > TLS_CRYPT_V2_MAX_WKC_LEN ||
	    wkc_len_at(dec + declen) != declen - V2_KC_LEN) {
		logmsg("tls_wrap: malformed %s\n", V2_CLIENT_PEM);
		goto out;
	}
	wkc_len = declen - V2_KC_LEN;

	memcpy(raw, dec, V2_KC_LEN);
	key_split(raw, false, initiator_key);
	memcpy(initiator_key->wkc, dec + V2_KC_LEN, wkc_len);
	initiator_key->wkc_len = (uint16_t)wkc_len;
	ret = 0;
out:
	OPENSSL_cleanse(raw, sizeof(raw));
	OPENSSL_cleanse(dec, sizeof(dec));
	return ret;
}

/* The server key is a cipher key (64) and an HMAC key (64), of which the
 * first 32 bytes each are used */
#define V2_SERVER_PEM "tls-crypt-v2 server key"
#define V2_SERVER_LEN 128

/* Take the server key from the @n bytes of @raw, a decoded PEM body (-1:
 * none), and wipe them.  Returns 0 or -1. */
static int server_key_set(uint8_t raw[V2_SERVER_LEN + 4], int n,
			  struct tls_crypt_v2_server *srv)
{
	if (n == V2_SERVER_LEN) {
		memcpy(srv->ke, raw, 32);
		memcpy(srv->ka, raw + 64, 32);
	} else if (n >= 0) {
		logmsg("tls_wrap: malformed %s\n", V2_SERVER_PEM);
	}
	OPENSSL_cleanse(raw, V2_SERVER_LEN + 4);
	return n == V2_SERVER_LEN ? 0 : -1;
}

int tls_crypt_v2_server_load(const char *param,
			     struct tls_crypt_v2_server *srv)
{
	uint8_t raw[V2_SERVER_LEN + 4];
	int n = pem_load(param, V2_SERVER_PEM, raw, sizeof(raw));

	return server_key_set(raw, n, srv);
}

/* ------------------------------------------------------------------ */
/* --genkey-tls-crypt                                                   */
/* ------------------------------------------------------------------ */

int tls_wrap_genkey_main(void)
{
	/* a seed is the shortest form the loader accepts */
	uint8_t seed[TLS_CRYPT_SEED_LEN];

	if (RAND_priv_bytes(seed, sizeof(seed)) != 1) {
		logmsg("uvpn: --genkey-tls-crypt: random generation failed\n");
		return 1;
	}

	/* 4 chars per 3 bytes + NUL, no embedded newlines. */
	char b64[4 * ((sizeof(seed) + 2) / 3) + 1];

	EVP_EncodeBlock((unsigned char *)b64, seed, (int)sizeof(seed));
	OPENSSL_cleanse(seed, sizeof(seed));

	/* Ready-to-paste config directive on stdout (errors go to stderr via
	 * logmsg, keeping stdout clean for piping). */
	printf("tls-crypt %s\n", b64);
	OPENSSL_cleanse(b64, sizeof(b64));
	return 0;
}

/* ------------------------------------------------------------------ */
/* --tls-crypt-export                                                   */
/* ------------------------------------------------------------------ */

int tls_wrap_export_main(void)
{
	char b64[64];
	uint8_t seed[TLS_CRYPT_SEED_LEN + 4], raw[256];
	size_t len = 0;
	int ret = 1;

	if (cli_read_value("tls-crypt", b64, sizeof(b64)) < 0 ||
	    b64_decode(b64, seed, sizeof(seed), &len) < 0 ||
	    len != TLS_CRYPT_SEED_LEN) {
		logmsg("uvpn: --tls-crypt-export: expected a tls-crypt seed (44 base64 characters) on stdin\n");
		goto out;
	}
	if (seed_expand(seed, raw) < 0) {
		logmsg("uvpn: --tls-crypt-export: key derivation failed\n");
		goto out;
	}

	/* the layout stock implementations write: 16 lines of 16 bytes */
	printf("-----BEGIN OpenVPN Static key V1-----\n");
	for (size_t i = 0; i < sizeof(raw); i++)
		printf("%02x%s", raw[i], i % 16 == 15 ? "\n" : "");
	printf("-----END OpenVPN Static key V1-----\n");
	ret = 0;
out:
	OPENSSL_cleanse(b64, sizeof(b64));
	OPENSSL_cleanse(seed, sizeof(seed));
	OPENSSL_cleanse(raw, sizeof(raw));
	return ret;
}

/* ------------------------------------------------------------------ */
/* AES-256-CTR helper                                                   */
/* ------------------------------------------------------------------ */

/*
 * Setting a context up (provider lookup, allocation) costs more
 * than running it over a control packet, so each thread keeps one per
 * primitive, set up once and re-keyed per call.
 */
static _Thread_local EVP_CIPHER_CTX *ctr_ctx;
static _Thread_local EVP_MAC_CTX *mac_ctx;

void tls_wrap_release(void)
{
	EVP_CIPHER_CTX_free(ctr_ctx);
	ctr_ctx = NULL;
	EVP_MAC_CTX_free(mac_ctx);
	mac_ctx = NULL;
}

static int aes256ctr(const uint8_t *key, const uint8_t *iv, const uint8_t *in,
		     size_t len, uint8_t *out)
{
	int outl = 0;

	if (!ctr_ctx) {
		EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();

		if (!c || !EVP_EncryptInit_ex(c, EVP_aes_256_ctr(), NULL, NULL,
					      NULL)) {
			EVP_CIPHER_CTX_free(c);
			return -1;
		}
		ctr_ctx = c;
	}
	return EVP_EncryptInit_ex(ctr_ctx, NULL, NULL, key, iv) &&
			       EVP_EncryptUpdate(ctr_ctx, out, &outl, in,
						 (int)len) ?
		       0 :
		       -1;
}

/* ------------------------------------------------------------------ */
/* HMAC-SHA256 helper                                                   */
/* ------------------------------------------------------------------ */

/* HMAC over data1 ‖ data2 ‖ data3 (any may be NULL) */
static int hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *data1,
		       size_t dlen1, const uint8_t *data2, size_t dlen2,
		       const uint8_t *data3, size_t dlen3, uint8_t *out)
{
	size_t outl = 0;

	if (!mac_ctx) {
		EVP_MAC *mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
		EVP_MAC_CTX *c = mac ? EVP_MAC_CTX_new(mac) : NULL;
		OSSL_PARAM p[] = {
			OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST,
							 "SHA256", 0),
			OSSL_PARAM_construct_end(),
		};

		EVP_MAC_free(mac); /* the context holds its own reference */
		if (!c || !EVP_MAC_CTX_set_params(c, p)) {
			EVP_MAC_CTX_free(c);
			return -1;
		}
		mac_ctx = c;
	}
	if (!EVP_MAC_init(mac_ctx, key, klen, NULL) ||
	    (data1 && !EVP_MAC_update(mac_ctx, data1, dlen1)) ||
	    (data2 && !EVP_MAC_update(mac_ctx, data2, dlen2)) ||
	    (data3 && !EVP_MAC_update(mac_ctx, data3, dlen3)) ||
	    !EVP_MAC_final(mac_ctx, out, &outl, 32))
		return -1;
	return outl == 32 ? 0 : -1;
}

/* ------------------------------------------------------------------ */
/* tls-crypt seed                                                       */
/* ------------------------------------------------------------------ */

#define SEED_INFO "uvpn tls-crypt v1 key"

/*
 * Expand a seed into a 256-byte static key with HKDF-SHA256 (RFC 5869):
 * empty salt, info SEED_INFO.  Returns 0 or -1.
 */
static int seed_expand(const uint8_t seed[TLS_CRYPT_SEED_LEN],
		       uint8_t out[256])
{
	static const uint8_t zero_salt[32];
	uint8_t prk[32], t[32];
	int ret = -1;

	if (hmac_sha256(zero_salt, sizeof(zero_salt), seed, TLS_CRYPT_SEED_LEN,
			NULL, 0, NULL, 0, prk) < 0)
		goto out;
	for (uint8_t i = 1; i <= 256 / 32; i++) {
		if (hmac_sha256(prk, sizeof(prk), i > 1 ? t : NULL,
				i > 1 ? sizeof(t) : 0,
				(const uint8_t *)SEED_INFO, strlen(SEED_INFO),
				&i, 1, t) < 0)
			goto out;
		memcpy(out + (i - 1) * 32, t, 32);
	}
	ret = 0;
out:
	OPENSSL_cleanse(prk, sizeof(prk));
	OPENSSL_cleanse(t, sizeof(t));
	return ret;
}

/* ------------------------------------------------------------------ */
/* SIV                                                                  */
/* ------------------------------------------------------------------ */

/*
 * The SIV construction of tls-crypt: @tag = HMAC-SHA256(@ka, @ad1 ‖ @ad2 ‖
 * plaintext), and its first 16 bytes are the IV of AES-256-CTR under @ke.
 * The HMAC covers the plaintext, so opening decrypts first.
 */
static int siv_seal(const uint8_t ka[32], const uint8_t ke[32],
		    const uint8_t *ad1, size_t ad1_len, const uint8_t *ad2,
		    size_t ad2_len, const uint8_t *in, size_t len,
		    uint8_t tag[TAG_SIZE], uint8_t *out)
{
	if (hmac_sha256(ka, 32, ad1, ad1_len, ad2, ad2_len, in, len, tag) < 0)
		return -1;
	return aes256ctr(ke, tag, in, len, out);
}

/* Open what the above sealed: 0 if @tag authenticates it, else -1 */
static int siv_open(const uint8_t ka[32], const uint8_t ke[32],
		    const uint8_t *ad1, size_t ad1_len, const uint8_t *ad2,
		    size_t ad2_len, const uint8_t *in, size_t len,
		    const uint8_t tag[TAG_SIZE], uint8_t *out)
{
	uint8_t check[TAG_SIZE];

	if (aes256ctr(ke, tag, in, len, out) < 0 ||
	    hmac_sha256(ka, 32, ad1, ad1_len, ad2, ad2_len, out, len, check) <
		    0)
		return -1;
	return CRYPTO_memcmp(check, tag, TAG_SIZE) ? -1 : 0;
}

/* ------------------------------------------------------------------ */
/* Wrap / unwrap                                                        */
/* ------------------------------------------------------------------ */

int tls_crypt_wrap(const struct tls_wrap_key *key, struct tls_crypt_pid *pid,
		   const uint8_t *plain, size_t plain_len, uint8_t *out,
		   size_t out_max)
{
	/*
	 * plain layout: [opcode/key_id(1)][session_id(8)][payload...]
	 * out layout:   [opcode/key_id(1)][session_id(8)][pid(8)][tag(32)][ciph]
	 */
	if (plain_len < 1 + SESSION_ID_SIZE)
		return -1;

	size_t payload_len = plain_len - 1 - SESSION_ID_SIZE;
	size_t out_need =
		1 + SESSION_ID_SIZE + PID_SIZE + TAG_SIZE + payload_len;
	if (out_need > out_max)
		return -1;

	/* Header: opcode/key_id + session_id */
	const uint8_t *header = plain;
	const uint8_t *payload = plain + 1 + SESSION_ID_SIZE;

	/* Build packet ID: 4-byte counter + 4-byte timestamp (network order).
	 * The timestamp is fixed when the stream starts (see struct
	 * tls_crypt_pid); a counter wrap moves to a new, later epoch.
	 */
	uint8_t pid_buf[PID_SIZE];

	if (!pid->time)
		pid->time = (uint32_t)time(NULL);
	if (++pid->id == 0) {
		pid->time++;
		pid->id = 1;
	}
	uint32_t id_net = htonl(pid->id);
	uint32_t ts_net = htonl(pid->time);

	memcpy(pid_buf, &id_net, 4);
	memcpy(pid_buf + 4, &ts_net, 4);

	uint8_t tag[TAG_SIZE];
	uint8_t *ciph = out + 1 + SESSION_ID_SIZE + PID_SIZE + TAG_SIZE;

	if (siv_seal(key->ka_enc, key->ke_enc, header, 1 + SESSION_ID_SIZE,
		     pid_buf, PID_SIZE, payload, payload_len, tag, ciph) < 0)
		return -1;

	/* Assemble output */
	size_t pos = 0;

	memcpy(out + pos, header, 1 + SESSION_ID_SIZE);
	pos += 1 + SESSION_ID_SIZE;
	memcpy(out + pos, pid_buf, PID_SIZE);
	pos += PID_SIZE;
	memcpy(out + pos, tag, TAG_SIZE);
	/* ciph is already in place, after the tag */

	return (int)(out_need);
}

int tls_crypt_unwrap(const struct tls_wrap_key *key, const uint8_t *pkt,
		     size_t pkt_len, uint8_t *plain_out, size_t *plain_len)
{
	if (pkt_len < MIN_CRYPT_PKT || key->no_rx)
		return -1;

	const uint8_t *header = pkt; /* opcode+sid: 9 bytes */
	const uint8_t *pid_buf = pkt + 1 + SESSION_ID_SIZE; /* 8 bytes */
	const uint8_t *tag_in = pid_buf + PID_SIZE; /* 32 bytes */
	const uint8_t *ciph = tag_in + TAG_SIZE;
	size_t ciph_len = pkt_len - MIN_CRYPT_PKT;

	if (siv_open(key->ka_dec, key->ke_dec, header, 1 + SESSION_ID_SIZE,
		     pid_buf, PID_SIZE, ciph, ciph_len, tag_in, plain_out) < 0)
		return -1;

	*plain_len = ciph_len;
	return 0;
}

/* The WKc of a mesh peer: its metadata is a type byte and the identity */
#define V2_META_USER 0x00
#define V2_ID_WKC_LEN TLS_CRYPT_V2_ID_WKC_LEN
_Static_assert(V2_ID_WKC_LEN ==
		       TAG_SIZE + V2_KC_LEN + 1 + TLS_CRYPT_V2_ID_LEN + 2,
	       "an identity's WKc");

int tls_crypt_v2_open_wkc(const struct tls_crypt_v2_server *srv,
			  const uint8_t *pkt, size_t len,
			  struct tls_wrap_key *key,
			  uint8_t id[TLS_CRYPT_V2_ID_LEN])
{
	uint8_t plain[V2_KC_LEN + 1 + TLS_CRYPT_V2_ID_LEN];
	uint8_t raw[512] = { 0 };
	struct tls_wrap_key k;
	const uint8_t *wkc;
	size_t n;
	int ret = -1;

	if (len < MIN_CRYPT_PKT + V2_ID_WKC_LEN ||
	    len - V2_ID_WKC_LEN > MAX_PKT_SIZE ||
	    wkc_len_at(pkt + len) != V2_ID_WKC_LEN)
		return -1;
	n = len - V2_ID_WKC_LEN;
	wkc = pkt + n;
	if (siv_open(srv->ka, srv->ke, wkc + V2_ID_WKC_LEN - 2, 2, NULL, 0,
		     wkc + TAG_SIZE, sizeof(plain), wkc, plain) < 0 ||
	    plain[V2_KC_LEN] != V2_META_USER)
		goto out;

	/* the client's sending half, as a server's receiving one */
	memcpy(raw, plain, V2_KC_LEN);
	key_split(raw, true, &k);
	memcpy(key->ka_dec, k.ka_dec, sizeof(key->ka_dec));
	memcpy(key->ke_dec, k.ke_dec, sizeof(key->ke_dec));
	key->no_rx = false;
	memcpy(id, plain + V2_KC_LEN + 1, TLS_CRYPT_V2_ID_LEN);
	ret = (int)n;
out:
	OPENSSL_cleanse(plain, sizeof(plain));
	OPENSSL_cleanse(raw, sizeof(raw));
	OPENSSL_cleanse(&k, sizeof(k));
	return ret;
}

int tls_crypt_v2_open(const struct tls_crypt_v2_server *srv,
		      const uint8_t *pkt, size_t len, struct tls_wrap_key *key,
		      uint8_t id[TLS_CRYPT_V2_ID_LEN])
{
	uint8_t scratch[MAX_PKT_SIZE], kid[TLS_CRYPT_V2_ID_LEN];
	struct tls_wrap_key k = { 0 };
	size_t scratch_len;
	int n = tls_crypt_v2_open_wkc(srv, pkt, len, &k, kid);

	if (n >= 0 && tls_crypt_unwrap(&k, pkt, (size_t)n, scratch,
				       &scratch_len) < 0)
		n = -1;
	if (n >= 0) {
		memcpy(key->ka_dec, k.ka_dec, sizeof(key->ka_dec));
		memcpy(key->ke_dec, k.ke_dec, sizeof(key->ke_dec));
		key->no_rx = false;
		memcpy(id, kid, sizeof(kid));
	}
	OPENSSL_cleanse(&k, sizeof(k));
	OPENSSL_cleanse(scratch, sizeof(scratch));
	return n;
}

/* ------------------------------------------------------------------ */
/* --genkey-tls-crypt-v2-server / --genkey-tls-crypt-v2-client          */
/* ------------------------------------------------------------------ */

/* Print @n bytes of @raw as the PEM block "OpenVPN @name" */
static void pem_print(const char *name, const uint8_t *raw, size_t n)
{
	char b64[4 * ((V2_KC_LEN + V2_ID_WKC_LEN + 2) / 3) + 1];
	int len = EVP_EncodeBlock((unsigned char *)b64, raw, (int)n);

	printf("-----BEGIN OpenVPN %s-----\n", name);
	for (int i = 0; i < len; i += 64)
		printf("%.*s\n", len - i < 64 ? len - i : 64, b64 + i);
	printf("-----END OpenVPN %s-----\n", name);
	OPENSSL_cleanse(b64, sizeof(b64));
}

int tls_crypt_v2_genkey_server_main(void)
{
	uint8_t raw[V2_SERVER_LEN];

	if (RAND_priv_bytes(raw, sizeof(raw)) != 1) {
		logmsg("uvpn: --genkey-tls-crypt-v2-server: random generation failed\n");
		return 1;
	}
	pem_print(V2_SERVER_PEM, raw, sizeof(raw));
	OPENSSL_cleanse(raw, sizeof(raw));
	return 0;
}

int tls_crypt_v2_genkey_client_main(const char *id_b64)
{
	struct tls_crypt_v2_server srv = { 0 };
	char text[KEY_TEXT_MAX];
	uint8_t raw[V2_SERVER_LEN + 4];
	/* Kc || WKc, the client key file; WKc = tag || ciphertext || length */
	uint8_t out[V2_KC_LEN + V2_ID_WKC_LEN];
	uint8_t plain[V2_KC_LEN + 1 + TLS_CRYPT_V2_ID_LEN];
	uint8_t *wkc = out + V2_KC_LEN, id[TLS_CRYPT_V2_ID_LEN + 2];
	size_t n, idlen = 0;
	int klen, ret = 1;

	if (b64_decode(id_b64, id, sizeof(id), &idlen) < 0 ||
	    idlen != TLS_CRYPT_V2_ID_LEN) {
		logmsg("uvpn: --genkey-tls-crypt-v2-client: the identity is 32 bytes in base64, as a <peer> pubkey\n");
		return 1;
	}
	/* the server key is secret: from stdin, past no stdio buffer */
	setvbuf(stdin, NULL, _IONBF, 0);
	n = fread(text, 1, sizeof(text) - 1, stdin);
	text[n] = '\0';
	klen = pem_decode(text, V2_SERVER_PEM, raw, sizeof(raw));
	if (server_key_set(raw, klen, &srv) < 0)
		goto out;

	if (RAND_priv_bytes(plain, V2_KC_LEN) != 1)
		goto out;
	plain[V2_KC_LEN] = V2_META_USER;
	memcpy(plain + V2_KC_LEN + 1, id, TLS_CRYPT_V2_ID_LEN);
	wkc[V2_ID_WKC_LEN - 2] = V2_ID_WKC_LEN >> 8;
	wkc[V2_ID_WKC_LEN - 1] = V2_ID_WKC_LEN & 0xff;
	if (siv_seal(srv.ka, srv.ke, wkc + V2_ID_WKC_LEN - 2, 2, NULL, 0, plain,
		     sizeof(plain), wkc, wkc + TAG_SIZE) < 0)
		goto out;
	memcpy(out, plain, V2_KC_LEN);
	pem_print(V2_CLIENT_PEM, out, sizeof(out));
	ret = 0;
out:
	if (ret)
		logmsg("uvpn: --genkey-tls-crypt-v2-client: failed\n");
	OPENSSL_cleanse(&srv, sizeof(srv));
	OPENSSL_cleanse(text, sizeof(text));
	OPENSSL_cleanse(out, sizeof(out));
	OPENSSL_cleanse(plain, sizeof(plain));
	return ret;
}

/* ------------------------------------------------------------------ */
/* Replay protection                                                    */
/* ------------------------------------------------------------------ */

static void replay_pid_get(const uint8_t *pkt, uint32_t *id, uint32_t *time)
{
	const uint8_t *p = pkt + 1 + SESSION_ID_SIZE;

	*id = (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 |
	      (uint32_t)p[2] << 8 | p[3];
	*time = (uint32_t)p[4] << 24 | (uint32_t)p[5] << 16 |
		(uint32_t)p[6] << 8 | p[7];
}

bool tls_crypt_replay_check(const struct tls_crypt_replay *rec,
			    const uint8_t *pkt, size_t pkt_len)
{
	uint32_t id, time;

	if (pkt_len < MIN_CRYPT_PKT)
		return false;
	replay_pid_get(pkt, &id, &time);

	if (id == 0)
		return false;
	if (!rec->init || time > rec->time)
		return true; /* first packet, or a new epoch */
	if (time < rec->time)
		return false; /* epoch went backwards */
	if (id > rec->id)
		return true;

	uint32_t diff = rec->id - id;

	if (diff >= TLS_CRYPT_REPLAY_WINDOW)
		return false; /* too old to tell: reject */
	return !(rec->seen & ((uint64_t)1 << diff));
}

void tls_crypt_replay_update(struct tls_crypt_replay *rec, const uint8_t *pkt)
{
	uint32_t id, time;

	replay_pid_get(pkt, &id, &time);

	if (!rec->init || time > rec->time) {
		rec->init = true;
		rec->time = time;
		rec->id = id;
		rec->seen = 1;
	} else if (id > rec->id) {
		uint32_t shift = id - rec->id;

		rec->seen = shift >= TLS_CRYPT_REPLAY_WINDOW ?
				    0 :
				    rec->seen << shift;
		rec->seen |= 1;
		rec->id = id;
	} else if (rec->id - id < TLS_CRYPT_REPLAY_WINDOW) {
		rec->seen |= (uint64_t)1 << (rec->id - id);
	}
}
