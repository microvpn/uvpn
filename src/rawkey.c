// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — raw ML-DSA-65 key authentication (WireGuard-style)
 *
 * See rawkey.h for the contract.  This module is the only place that
 * touches the X.509/PKCS#8 OpenSSL surface beyond what session.c needs for
 * the TLS handshake; crypto.c stays on the classic shared API.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#ifndef UVPN_WOLFSSL
#include <openssl/core_names.h>
#include <openssl/params.h>
#endif

#include "cli.h"
#include "log.h"
#include "rawkey.h"

/* ------------------------------------------------------------------ */
/* base64 (single line, no newlines)                                    */
/* ------------------------------------------------------------------ */

/* Decode @b64 into a malloc'd buffer (*out, freed with free()); *outlen
 * gets the true decoded length.  Returns 0 on success, -1 on error.
 *
 * EVP_DecodeBlock rounds the output up to a multiple of 3 and does not
 * report the real length, so recompute it from the trailing '=' padding. */
static int b64_decode(const char *b64, unsigned char **out, int *outlen)
{
	size_t inlen = strlen(b64);

	if (inlen == 0 || inlen % 4 != 0)
		return -1;

	int pad = 0;

	if (b64[inlen - 1] == '=')
		pad++;
	if (inlen >= 2 && b64[inlen - 2] == '=')
		pad++;

	unsigned char *buf = malloc(inlen / 4 * 3);

	if (!buf)
		return -1;

	int n = EVP_DecodeBlock(buf, (const unsigned char *)b64, (int)inlen);

	if (n < 0) {
		free(buf);
		return -1;
	}
	/* EVP_DecodeBlock's return value is not portable: OpenSSL reports the
	 * length rounded up to a multiple of 3 (padding included), wolfSSL the
	 * already-de-padded length.  Derive the true length from the input
	 * (standard base64) so the decode works against either backend. */
	*outlen = (int)(inlen / 4 * 3) - pad;
	*out = buf;
	return 0;
}

/* ------------------------------------------------------------------ */
/* ML-DSA-65 keys                                                       */
/* ------------------------------------------------------------------ */

int rawkey_decode(const char *b64, uint8_t out[RAWKEY_LEN], const char *where)
{
	unsigned char *der = NULL;
	char canon[RAWKEY_B64_LEN + 1];
	int len = 0, ret = -1;

	/* reserved for naming another algorithm: "<alg>:<base64>" */
	if (strchr(b64, ':')) {
		logmsg("uvpn: %s: algorithm tags are reserved for future use\n",
		       where);
		return -1;
	}
	if (b64_decode(b64, &der, &len) < 0 || len != RAWKEY_LEN)
		goto bad;
	/* one spelling per value, so equal keys compare equal as text */
	rawkey_encode(der, canon);
	if (strcmp(canon, b64))
		goto bad;
	memcpy(out, der, RAWKEY_LEN);
	ret = 0;
	goto out;
bad:
	logmsg("uvpn: %s: not a 44-character base64 key\n", where);
out:
	if (der) {
		OPENSSL_cleanse(der, (size_t)len);
		free(der);
	}
	OPENSSL_cleanse(canon, sizeof(canon));
	return ret;
}

void rawkey_encode(const uint8_t in[RAWKEY_LEN], char out[RAWKEY_B64_LEN + 1])
{
	EVP_EncodeBlock((unsigned char *)out, in, RAWKEY_LEN);
}

int rawkey_canonical(const char *b64, char out[RAWKEY_B64_LEN + 1])
{
	unsigned char *der = NULL;
	int len = 0, ret = -1;

	if (strlen(b64) == RAWKEY_B64_LEN && b64_decode(b64, &der, &len) == 0 &&
	    len == RAWKEY_LEN) {
		rawkey_encode(der, out);
		ret = 0;
	}
	if (der) {
		OPENSSL_cleanse(der, (size_t)len);
		free(der);
	}
	return ret;
}

EVP_PKEY *rawkey_from_seed(const uint8_t seed[RAWKEY_LEN])
{
#ifndef UVPN_WOLFSSL
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-65", NULL);
	OSSL_PARAM params[] = {
		OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED,
						  (void *)seed, RAWKEY_LEN),
		OSSL_PARAM_construct_end(),
	};
	EVP_PKEY *pkey = NULL;

	if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0 ||
	    EVP_PKEY_CTX_set_params(ctx, params) <= 0 ||
	    EVP_PKEY_generate(ctx, &pkey) <= 0) {
		logmsg("rawkey: cannot build an ML-DSA-65 key\n");
		pkey = NULL;
	}
	EVP_PKEY_CTX_free(ctx);
	return pkey;
#else
	(void)seed;
	logmsg("rawkey: raw keys need a build with OpenSSL\n");
	return NULL;
#endif
}

int rawkey_pub_hash(EVP_PKEY *pkey, uint8_t out[RAWKEY_LEN])
{
	unsigned char *der = NULL;
	unsigned int n = 0;
	int len = i2d_PUBKEY(pkey, &der);
	int ok = len > 0 &&
		 EVP_Digest(der, (size_t)len, out, &n, EVP_sha256(), NULL) &&
		 n == RAWKEY_LEN;

	OPENSSL_free(der);
	return ok ? 0 : -1;
}

EVP_PKEY *rawkey_privkey_load(const char *b64)
{
	uint8_t seed[RAWKEY_LEN];
	EVP_PKEY *pkey = NULL;

	if (rawkey_decode(b64, seed, "privkey") == 0)
		pkey = rawkey_from_seed(seed);
	OPENSSL_cleanse(seed, sizeof(seed));
	return pkey;
}

/* ------------------------------------------------------------------ */
/* --genkey                                                             */
/* ------------------------------------------------------------------ */

int rawkey_genkey_main(void)
{
	uint8_t seed[RAWKEY_LEN], hash[RAWKEY_LEN];
	char priv[RAWKEY_B64_LEN + 1], pub[RAWKEY_B64_LEN + 1];
	EVP_PKEY *pkey = NULL;
	int rc = 1;

	if (cli_secret_bytes(seed, sizeof(seed)) != 1)
		goto out;
	pkey = rawkey_from_seed(seed);
	if (!pkey || rawkey_pub_hash(pkey, hash) < 0)
		goto out;
	rawkey_encode(seed, priv);
	rawkey_encode(hash, pub);

	/* Ready-to-paste config directives, on stdout (the banner and any
	 * error go to stderr via logmsg, so stdout stays clean for piping). */
	printf("privkey %s\n", priv);
	printf("pubkey %s\n", pub);
	rc = 0;

out:
	if (rc)
		logmsg("uvpn: --genkey: key generation failed\n");
	OPENSSL_cleanse(seed, sizeof(seed));
	OPENSSL_cleanse(priv, sizeof(priv));
	EVP_PKEY_free(pkey);
	return rc;
}

/* ------------------------------------------------------------------ */
/* --pubkey                                                             */
/* ------------------------------------------------------------------ */

int rawkey_pubkey_main(void)
{
	char priv[RAWKEY_B64_LEN + 2], pub[RAWKEY_B64_LEN + 1];
	uint8_t hash[RAWKEY_LEN];
	EVP_PKEY *pkey = NULL;
	int rc = 1;

	if (cli_read_value("privkey", priv, sizeof(priv)) < 0) {
		logmsg("uvpn: --pubkey: expected a privkey (44 base64 characters) on stdin\n");
		goto out;
	}
	pkey = rawkey_privkey_load(priv);
	if (!pkey || rawkey_pub_hash(pkey, hash) < 0)
		goto out;
	rawkey_encode(hash, pub);
	printf("%s\n", pub);
	rc = 0;
out:
	OPENSSL_cleanse(priv, sizeof(priv));
	EVP_PKEY_free(pkey);
	return rc;
}
