// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — raw Ed25519 key authentication (WireGuard-style)
 *
 * See rawkey.h for the contract.  This module is the only place that
 * touches the X.509/PKCS#8 OpenSSL surface beyond what session.c needs for
 * the TLS handshake; crypto.c stays on the classic shared API.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>
#include <openssl/x509.h>

#include "log.h"
#include "rawkey.h"

/* Ed25519 may be absent from a wolfSSL built without --enable-ed25519
 * (its EVP_PKEY_ED25519 constant is then undeclared).  OpenSSL always has
 * it.  When absent, uvpn still builds — only key generation is stubbed
 * out, so raw-key mode reports cleanly as unavailable at runtime (the
 * other helpers use generic EVP/X509 APIs and compile regardless).
 */
#if defined(UVPN_WOLFSSL) && !defined(HAVE_ED25519)
#define UVPN_HAVE_ED25519 0
#else
#define UVPN_HAVE_ED25519 1
#endif

/* ------------------------------------------------------------------ */
/* base64 (single line, no newlines)                                    */
/* ------------------------------------------------------------------ */

static char *b64_encode(const unsigned char *data, int len)
{
	if (len < 0)
		return NULL;

	/* EVP_EncodeBlock: 4 output chars per 3 input bytes, plus NUL, no
	 * embedded newlines. */
	size_t outlen = 4 * (((size_t)len + 2) / 3) + 1;
	char *out = malloc(outlen);

	if (!out)
		return NULL;
	EVP_EncodeBlock((unsigned char *)out, data, len);
	return out;
}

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
/* Key generation and (de)serialisation                                 */
/* ------------------------------------------------------------------ */

EVP_PKEY *rawkey_generate(void)
{
#if UVPN_HAVE_ED25519
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
	EVP_PKEY *pkey = NULL;

	if (!ctx)
		return NULL;
	if (EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_keygen(ctx, &pkey) <= 0)
		pkey = NULL;
	EVP_PKEY_CTX_free(ctx);
	return pkey;
#else
	logmsg("rawkey: built without Ed25519 support (raw-key auth unavailable)\n");
	return NULL;
#endif
}

char *rawkey_pubkey_b64(EVP_PKEY *pkey)
{
	unsigned char *der = NULL;
	int len = i2d_PUBKEY(pkey, &der);

	if (len <= 0)
		return NULL;

	char *b64 = b64_encode(der, len);

	OPENSSL_free(der);
	return b64;
}

char *rawkey_privkey_b64(EVP_PKEY *pkey)
{
	PKCS8_PRIV_KEY_INFO *p8 = EVP_PKEY2PKCS8(pkey);
	unsigned char *der = NULL;

	if (!p8)
		return NULL;

	int len = i2d_PKCS8_PRIV_KEY_INFO(p8, &der);

	PKCS8_PRIV_KEY_INFO_free(p8);
	if (len <= 0)
		return NULL;

	char *b64 = b64_encode(der, len);

	OPENSSL_free(der);
	return b64;
}

EVP_PKEY *rawkey_pubkey_from_b64(const char *b64)
{
	unsigned char *der = NULL;
	int len = 0;

	if (b64_decode(b64, &der, &len) < 0)
		return NULL;

	const unsigned char *p = der;
	EVP_PKEY *pkey = d2i_PUBKEY(NULL, &p, len);

	free(der);
	return pkey;
}

EVP_PKEY *rawkey_privkey_from_b64(const char *b64)
{
	unsigned char *der = NULL;
	int len = 0;

	if (b64_decode(b64, &der, &len) < 0)
		return NULL;

	/* The encoding is unencrypted PKCS#8 PrivateKeyInfo; d2i_AutoPrivateKey
	 * detects it.  (Going via d2i_PKCS8_PRIV_KEY_INFO + EVP_PKCS82PKEY is
	 * not portable: on wolfSSL it strips the key to its inner octet string,
	 * leaving a private key that cannot be re-loaded.) */
	const unsigned char *p = der;
	EVP_PKEY *pkey = d2i_AutoPrivateKey(NULL, &p, len);

	free(der);
	return pkey;
}

/* ------------------------------------------------------------------ */
/* In-memory self-signed certificate                                    */
/* ------------------------------------------------------------------ */

X509 *rawkey_self_signed_cert(EVP_PKEY *pkey, const char *cn)
{
	X509 *x = X509_new();

	if (!x)
		return NULL;

	X509_NAME *name = X509_get_subject_name(x);

	X509_set_version(x, 2); /* v3 */
	ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
	X509_gmtime_adj(X509_getm_notBefore(x), 0);
	X509_gmtime_adj(X509_getm_notAfter(x), (long)60 * 60 * 24 * 3650);
	X509_set_pubkey(x, pkey);
	X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
				   (const unsigned char *)cn, -1, -1, 0);
	X509_set_issuer_name(x, name); /* self-signed: issuer == subject */

	/* Ed25519 carries its own hash: X509_sign must be given a NULL md. */
	if (!X509_sign(x, pkey, NULL)) {
		X509_free(x);
		return NULL;
	}
	return x;
}

int rawkey_cert_pubkey_matches(X509 *cert, const char *peer_pubkey_b64)
{
	EVP_PKEY *want = rawkey_pubkey_from_b64(peer_pubkey_b64);

	if (!want)
		return -1;

	/* Canonicalise both sides through i2d_PUBKEY so the comparison does
	 * not depend on the input encoding's framing.  X509_get0_pubkey
	 * returns a borrowed reference (no free). */
	unsigned char *want_der = NULL, *got_der = NULL;
	int want_len = i2d_PUBKEY(want, &want_der);
	int got_len = i2d_PUBKEY(X509_get0_pubkey(cert), &got_der);
	int match = want_len > 0 && want_len == got_len &&
		    CRYPTO_memcmp(want_der, got_der, want_len) == 0;

	OPENSSL_free(want_der);
	OPENSSL_free(got_der);
	EVP_PKEY_free(want);
	return match ? 1 : 0;
}

int rawkey_pubkey_hash(EVP_PKEY *pkey, uint8_t *out)
{
	unsigned char *der = NULL;
	unsigned int len = 0;
	int der_len = pkey ? i2d_PUBKEY(pkey, &der) : -1;
	int ok = der_len > 0 &&
		 EVP_Digest(der, (size_t)der_len, out, &len, EVP_sha256(),
			    NULL) &&
		 len == 32;

	OPENSSL_free(der);
	return ok ? 0 : -1;
}

/* ------------------------------------------------------------------ */
/* --genkey                                                             */
/* ------------------------------------------------------------------ */

int rawkey_genkey_main(void)
{
	EVP_PKEY *pkey = rawkey_generate();
	char *priv = NULL, *pub = NULL;
	int rc = 1;

	if (!pkey)
		goto out;
	priv = rawkey_privkey_b64(pkey);
	pub = rawkey_pubkey_b64(pkey);
	if (!priv || !pub)
		goto out;

	/* Ready-to-paste config directives, on stdout (the banner and any
	 * error go to stderr via logmsg, so stdout stays clean for piping). */
	printf("privkey %s\n", priv);
	printf("pubkey %s\n", pub);
	rc = 0;

out:
	if (rc)
		logmsg("uvpn: --genkey: key generation failed\n");
	free(priv);
	free(pub);
	EVP_PKEY_free(pkey);
	return rc;
}
