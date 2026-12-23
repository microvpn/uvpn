// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — data-channel key layout
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#include <string.h>

#include "compat.h"
#include "crypto.h"
#include "log.h"

/* ------------------------------------------------------------------ */
/* Directional key split                                               */
/* ------------------------------------------------------------------ */

/*
 * key_mat is OpenVPN's struct key2: keys[0] (client→server) and keys[1]
 * (server→client), each a 64-byte cipher key block followed by a
 * 64-byte HMAC key block.  For AEAD ciphers the cipher key is the first
 * CIPHER_KEY_LEN bytes of the cipher block and the implicit-IV nonce
 * tail is the first NONCE_TAIL_LEN bytes of the HMAC block — identical
 * to stock OpenVPN's key_ctx_update_implicit_iv().
 */
void key_material_split(const uint8_t *key_mat, int is_server, uint8_t *enc_key,
			uint8_t *enc_nonce, uint8_t *dec_key,
			uint8_t *dec_nonce)
{
	const uint8_t *c2s_key = key_mat; /* keys[0].cipher */
	const uint8_t *c2s_nonce = key_mat + 64; /* keys[0].hmac   */
	const uint8_t *s2c_key = key_mat + 128; /* keys[1].cipher */
	const uint8_t *s2c_nonce = key_mat + 192; /* keys[1].hmac   */

	if (!is_server) {
		/* client: encrypt = c2s, decrypt = s2c */
		memcpy(enc_key, c2s_key, CIPHER_KEY_LEN);
		memcpy(enc_nonce, c2s_nonce, NONCE_TAIL_LEN);
		memcpy(dec_key, s2c_key, CIPHER_KEY_LEN);
		memcpy(dec_nonce, s2c_nonce, NONCE_TAIL_LEN);
	} else {
		/* server: encrypt = s2c, decrypt = c2s */
		memcpy(enc_key, s2c_key, CIPHER_KEY_LEN);
		memcpy(enc_nonce, s2c_nonce, NONCE_TAIL_LEN);
		memcpy(dec_key, c2s_key, CIPHER_KEY_LEN);
		memcpy(dec_nonce, c2s_nonce, NONCE_TAIL_LEN);
	}
}

/* ------------------------------------------------------------------ */
/* Data ciphers                                                         */
/* ------------------------------------------------------------------ */

/* In the default order */
static const struct {
	const char *name;
	ldco_cipher_t c;
} data_ciphers[MAX_DATA_CIPHERS] = {
	{ "AES-256-GCM", LDCO_CIPHER_AES_GCM },
	{ "CHACHA20-POLY1305", LDCO_CIPHER_CHACHA20_POLY1305 },
};

const char *data_cipher_name(ldco_cipher_t c)
{
	for (int i = 0; i < MAX_DATA_CIPHERS; i++)
		if (data_ciphers[i].c == c)
			return data_ciphers[i].name;
	return "?";
}

/* Is @name (@len bytes) @want, in any case? */
static bool name_is(const char *name, size_t len, const char *want)
{
	return strlen(want) == len && !strncasecmp(name, want, len);
}

/* Append to @out, of @n ciphers, the one named @name (@len bytes), unless it
 * is there already: false if uvpn has none of that name */
static bool cipher_append(const char *name, size_t len, ldco_cipher_t *out,
			  int *n)
{
	for (int i = 0; i < MAX_DATA_CIPHERS; i++) {
		if (!name_is(name, len, data_ciphers[i].name))
			continue;
		for (int k = 0; k < *n; k++)
			if (out[k] == data_ciphers[i].c)
				return true;
		out[(*n)++] = data_ciphers[i].c;
		return true;
	}
	return false;
}

int data_ciphers_parse(const char *list, ldco_cipher_t *out, bool warn)
{
	int n = 0;

	if (!list)
		list = "DEFAULT";
	for (const char *p = list; *p;) {
		size_t len = strcspn(p, ":");
		const char *name = p;
		size_t nlen = len;

		/* stock's mark for a cipher it may lack: we skip those anyway */
		if (*name == '?')
			name++, nlen--;
		if (name_is(name, nlen, "DEFAULT")) {
			/* stock's, but for the AES-GCM sizes uvpn cannot use */
			for (int i = 0; i < MAX_DATA_CIPHERS; i++)
				cipher_append(data_ciphers[i].name,
					      strlen(data_ciphers[i].name), out,
					      &n);
		} else if (!cipher_append(name, nlen, out, &n) && warn &&
			   nlen) {
			logmsg("uvpn: data-ciphers: skipping %.*s, "
			       "which uvpn cannot use\n",
			       (int)nlen, name);
		}
		p += len;
		if (*p == ':')
			p++;
	}
	return n;
}

int data_ciphers_from_peer(const char *list, ldco_cipher_t *out)
{
	int n = 0;

	for (const char *p = list; *p;) {
		size_t len = strcspn(p, ":");

		cipher_append(p, len, out, &n);
		p += len;
		if (*p == ':')
			p++;
	}
	return n;
}
