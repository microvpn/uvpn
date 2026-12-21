/* SPDX-License-Identifier: MPL-2.0 */
/*
 * tls-crypt-v2 under a fuzzer: any bytes as a reset ending in a WKc, or as
 * the PEM text of a server or client key.  Nothing may crash or read past
 * what it was given (build with -fsanitize=fuzzer,address), and what is
 * accepted must hold the format's rules.  The source is included for its
 * static helpers, to build the seed.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#include "src/tls_wrap.c"

#include "tls_crypt_v2_fuzz.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static void fuzz_server(struct tls_crypt_v2_server *srv)
{
	for (int i = 0; i < 32; i++) {
		srv->ke[i] = (uint8_t)(i + 1);
		srv->ka[i] = (uint8_t)(0x80 + i);
	}
}

size_t v2_fuzz_seed(uint8_t *out, size_t cap, size_t plen)
{
	struct tls_crypt_v2_server srv;
	struct tls_wrap_key k = { 0 };
	struct tls_crypt_pid pid = { 0 };
	uint8_t plain[V2_KC_LEN + 1 + TLS_CRYPT_V2_ID_LEN], raw[512] = { 0 };
	uint8_t hdr[1 + SESSION_ID_SIZE + 512] = {
		P_CONTROL_HARD_RESET_CLIENT_V3 << 3
	};
	uint8_t *wkc;
	int n;

	if (plen > sizeof(hdr) - 1 - SESSION_ID_SIZE)
		abort();
	fuzz_server(&srv);
	for (size_t i = 0; i < sizeof(plain); i++)
		plain[i] = (uint8_t)(i * 13);
	plain[V2_KC_LEN] = V2_META_USER;
	memcpy(raw, plain, V2_KC_LEN);
	key_split(raw, false, &k);
	for (size_t i = 0; i < plen; i++)
		hdr[1 + SESSION_ID_SIZE + i] = (uint8_t)i;
	n = tls_crypt_wrap(&k, &pid, hdr, 1 + SESSION_ID_SIZE + plen, out, cap);
	if (n < 0 || (size_t)n + V2_ID_WKC_LEN > cap)
		abort();
	wkc = out + n;
	wkc[V2_ID_WKC_LEN - 2] = V2_ID_WKC_LEN >> 8;
	wkc[V2_ID_WKC_LEN - 1] = V2_ID_WKC_LEN & 0xff;
	if (hmac_sha256(srv.ka, 32, wkc + V2_ID_WKC_LEN - 2, 2, plain,
			sizeof(plain), NULL, 0, wkc) < 0 ||
	    aes256ctr(srv.ke, wkc, plain, sizeof(plain), wkc + TAG_SIZE) < 0)
		abort();
	/* it must open, or the driver fuzzes nothing past the tag check */
	if (tls_crypt_v2_open(&srv, out, (size_t)n + V2_ID_WKC_LEN, &k, raw) !=
	    n)
		abort();
	return (size_t)n + V2_ID_WKC_LEN;
}

/* @x and @y field by field, padding aside */
static bool wrap_key_eq_all(const struct tls_wrap_key *x,
			    const struct tls_wrap_key *y)
{
	return !memcmp(x->ka_enc, y->ka_enc, sizeof(x->ka_enc)) &&
	       !memcmp(x->ke_enc, y->ke_enc, sizeof(x->ke_enc)) &&
	       !memcmp(x->ka_dec, y->ka_dec, sizeof(x->ka_dec)) &&
	       !memcmp(x->ke_dec, y->ke_dec, sizeof(x->ke_dec)) &&
	       x->wkc_len == y->wkc_len && x->no_rx == y->no_rx;
}

/* A reset: opened, it gives the packet before the WKc and its key; its
 * WKc alone opens with any packet before it */
static void fuzz_open(const uint8_t *pkt, size_t len)
{
	static const struct tls_wrap_key none = { .no_rx = true };
	struct tls_crypt_v2_server srv;
	struct tls_wrap_key k = none, w = none;
	uint8_t id[TLS_CRYPT_V2_ID_LEN], wid[TLS_CRYPT_V2_ID_LEN];
	uint8_t plain[MAX_PKT_SIZE];
	size_t plain_len;
	int n, nw;

	fuzz_server(&srv);
	n = tls_crypt_v2_open(&srv, pkt, len, &k, id);
	nw = tls_crypt_v2_open_wkc(&srv, pkt, len, &w, wid);
	if (nw < 0) {
		if (n >= 0 || !wrap_key_eq_all(&w, &none))
			abort();
	} else if ((size_t)nw != len - V2_ID_WKC_LEN || nw < MIN_CRYPT_PKT ||
		   w.no_rx) {
		abort();
	}
	if (n < 0) {
		if (!wrap_key_eq_all(&k, &none))
			abort(); /* a refusal changes nothing */
		if (nw >= 0 &&
		    tls_crypt_unwrap(&w, pkt, (size_t)nw, plain, &plain_len) == 0)
			abort(); /* refused, yet the reset authenticates */
		return;
	}
	if (n != nw || !wrap_key_eq_all(&k, &w) || memcmp(id, wid, sizeof(id)))
		abort();
	if (tls_crypt_unwrap(&k, pkt, (size_t)n, plain, &plain_len) < 0)
		abort();
}

/* A key's PEM text, after its BEGIN line */
static void fuzz_pem(bool server, const uint8_t *data, size_t size)
{
	const char *begin = server ?
				    "-----BEGIN OpenVPN tls-crypt-v2 server key-----\n" :
				    "-----BEGIN OpenVPN tls-crypt-v2 client key-----\n";
	size_t b = strlen(begin);
	struct tls_crypt_v2_server srv;
	struct tls_wrap_key k = { 0 };
	char *text;

	if (size > 4096)
		size = 4096;
	text = malloc(b + size + 1);
	if (!text)
		abort();
	memcpy(text, begin, b);
	memcpy(text + b, data, size);
	text[b + size] = '\0';
	if (server) {
		tls_crypt_v2_server_load(text, &srv);
	} else if (tls_wrap_key_load_v2(text, &k) == 0 &&
		   (k.wkc_len < V2_WKC_MIN_LEN ||
		    k.wkc_len > TLS_CRYPT_V2_MAX_WKC_LEN ||
		    (k.wkc[k.wkc_len - 2] << 8 | k.wkc[k.wkc_len - 1]) !=
			    k.wkc_len)) {
		abort();
	}
	free(text);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	uint8_t mode = size ? data[0] : 0;

	if (!size)
		return 0;
	switch (mode % 4) {
	case 0:
	case 1:
		fuzz_open(data + 1, size - 1);
		break;
	default:
		fuzz_pem(mode % 4 == 2, data + 1, size - 1);
		break;
	}
	return 0;
}
