/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn — raw Ed25519 key authentication (WireGuard-style)
 *
 * Instead of X.509 certificate files, a node may authenticate with a raw
 * Ed25519 keypair given as base64 text in the config (privkey/pubkey), and
 * trust peers by their public key (<peer> blocks).  The OpenVPN control
 * channel is still TLS, so each node wraps its keypair in an in-memory
 * self-signed certificate; trust is decided by pinning the peer's
 * presented public key rather than validating a chain.  See session.c.
 *
 * Encoding: pubkey = base64 of the DER SubjectPublicKeyInfo; privkey =
 * base64 of the DER PKCS#8 PrivateKeyInfo.  Single line each.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */
#ifndef UVPN_RAWKEY_H
#define UVPN_RAWKEY_H

#include <stdint.h>

#include <openssl/evp.h>
#include <openssl/x509.h>

/* Generate a fresh Ed25519 keypair.  Returns an owned EVP_PKEY (free with
 * EVP_PKEY_free), or NULL on error. */
EVP_PKEY *rawkey_generate(void);

/* Encode a key to a single-line base64 string (malloc'd; free with free()):
 *   pubkey  = base64(DER SubjectPublicKeyInfo)
 *   privkey = base64(DER PKCS#8 PrivateKeyInfo, unencrypted)
 * Return NULL on error. */
char *rawkey_pubkey_b64(EVP_PKEY *pkey);
char *rawkey_privkey_b64(EVP_PKEY *pkey);

/* Decode a base64 key string back to an owned EVP_PKEY (EVP_PKEY_free), or
 * NULL on error.  rawkey_pubkey_from_b64 is also used to validate a
 * configured peer key up front. */
EVP_PKEY *rawkey_privkey_from_b64(const char *b64);
EVP_PKEY *rawkey_pubkey_from_b64(const char *b64);

/* Build an in-memory self-signed X.509 carrying @pkey, with subject and
 * issuer CN = @cn.  Returns an owned X509 (X509_free), or NULL on error.
 * Ed25519 signs with a NULL digest. */
X509 *rawkey_self_signed_cert(EVP_PKEY *pkey, const char *cn);

/* Does @cert's public key equal the key encoded in @peer_pubkey_b64?
 * Returns 1 on match, 0 on mismatch, -1 if @peer_pubkey_b64 is unparseable.
 * The comparison is on canonical SPKI DER, so it is independent of how the
 * configured base64 was produced. */
int rawkey_cert_pubkey_matches(X509 *cert, const char *peer_pubkey_b64);

/* The SHA-256 of @pkey's DER SubjectPublicKeyInfo, in @out (32 bytes): the
 * key under which a <peer> is indexed.  Returns 0, or -1 on error. */
int rawkey_pubkey_hash(EVP_PKEY *pkey, uint8_t *out);

/* One-shot --genkey: generate a keypair and print it to stdout as
 * ready-to-paste config directives ("privkey ..." / "pubkey ...").
 * Returns 0 on success, 1 on error. */
int rawkey_genkey_main(void);

#endif /* UVPN_RAWKEY_H */
