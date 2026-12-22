/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn — tls-crypt control-channel packet wrapping
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */
#ifndef UVPN_TLS_WRAP_H
#define UVPN_TLS_WRAP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * tls-crypt key material.
 *
 * The static key file holds 256 bytes: two 128-byte key2 entries, of
 * which the first 32 bytes of each cipher and HMAC key are used:
 *   key2[0]: bytes   0-63 = cipher key, bytes  64-127 = HMAC key
 *   key2[1]: bytes 128-191 = cipher key, bytes 192-255 = HMAC key
 *
 * Direction convention (matching stock):
 *   Server: encrypts with key2[0], decrypts with key2[1]
 *   Client: encrypts with key2[1], decrypts with key2[0]
 *
 * Separate enc/dec fields carry the two halves so wrap() and unwrap() can
 * use the correct key without needing to know the direction at call time.
 */
#define TLS_CRYPT_V2_MAX_WKC_LEN 1024

/* A tls-crypt key may be given as a seed of this many bytes, from which
 * the static key is derived */
#define TLS_CRYPT_SEED_LEN 32

struct tls_wrap_key {
	uint8_t ka_enc[32]; /* HMAC key for outgoing (wrapping)   */
	uint8_t ke_enc[32]; /* cipher key for outgoing            */
	uint8_t ka_dec[32]; /* HMAC key for incoming (unwrapping) */
	uint8_t ke_dec[32]; /* cipher key for incoming            */
	/* tls-crypt-v2 client: the wrapped client key (WKc), sent with the
	 * initial reset so the server can recover this key; 0 for tls-crypt
	 */
	uint16_t wkc_len;
	uint8_t wkc[TLS_CRYPT_V2_MAX_WKC_LEN];
	/* the incoming half is not known yet: nothing unwraps under it */
	bool no_rx;
};

/*
 * tls_wrap_key_load - parse a tls-crypt key file and extract directional keys.
 *
 * @path:      path to the key file (PEM-like hex format, 256 bytes)
 * @is_server: true for the server's view of the key, false for the client's
 * @key:       output
 *
 * Returns 0 on success, -1 on error.
 */
int tls_wrap_key_load(const char *path, bool is_server,
		      struct tls_wrap_key *key);

/*
 * tls_wrap_key_load_both - load the static key in both directional variants.
 *
 * Fills @initiator_key with the client's (initiator's) view and
 * @responder_key with the server's (responder's) view, so a mesh
 * node can run sessions in either role from a single key file.
 *
 * Returns 0 on success, -1 on error.
 */
int tls_wrap_key_load_both(const char *path, struct tls_wrap_key *initiator_key,
			   struct tls_wrap_key *responder_key);

/*
 * tls_wrap_key_load_both_mem - like tls_wrap_key_load_both, but parses
 * the key material from a NUL-terminated in-memory string (e.g. an
 * inline <tls-crypt> config block).
 */
int tls_wrap_key_load_both_mem(const char *data,
			       struct tls_wrap_key *initiator_key,
			       struct tls_wrap_key *responder_key);

/*
 * tls_wrap_key_load_both_auto - load from the "tls-crypt PARAM" argument.
 *
 * Tries to open PARAM as a key file; if that open fails, parses PARAM as a
 * base64-encoded key: the static-key file text, the raw key bytes, or a
 * TLS_CRYPT_SEED_LEN-byte seed expanded into the key with HKDF-SHA256.
 * Fills both directional views like tls_wrap_key_load_both.
 *
 * Returns 0 on success, -1 on error.
 */
int tls_wrap_key_load_both_auto(const char *param,
				struct tls_wrap_key *initiator_key,
				struct tls_wrap_key *responder_key);

/* The same, but PARAM is only ever a base64-encoded key: no file is opened */
int tls_wrap_key_load_both_b64(const char *param,
			       struct tls_wrap_key *initiator_key,
			       struct tls_wrap_key *responder_key);

/*
 * tls_wrap_key_load_v2 - load a tls-crypt-v2 client key, from a file or
 * from the PEM text itself (an inline <tls-crypt-v2> block), into
 * @initiator_key with the wrapped key (WKc) a client sends.  There is no
 * responder view: a client key is only for connecting to a server.
 * Returns 0 on success, -1 on error.
 */
int tls_wrap_key_load_v2(const char *param, struct tls_wrap_key *initiator_key);

/* The metadata of a mesh peer's tls-crypt-v2 key: the identity its <peer>
 * pins, a pubkey hash or a certificate fingerprint */
#define TLS_CRYPT_V2_ID_LEN 32
/* The WKc of such a key: tag, Kc, metadata type, identity, length */
#define TLS_CRYPT_V2_ID_WKC_LEN (32 + 256 + 1 + TLS_CRYPT_V2_ID_LEN + 2)

/* A tls-crypt-v2 server key: unwraps the client keys wrapped under it */
struct tls_crypt_v2_server {
	uint8_t ke[32]; /* AES-256-CTR */
	uint8_t ka[32]; /* HMAC-SHA256 */
};

/* Load a tls-crypt-v2 server key, from a file or from the PEM text
 * itself.  Returns 0 or -1. */
int tls_crypt_v2_server_load(const char *param,
			     struct tls_crypt_v2_server *srv);

/*
 * tls_crypt_v2_open_wkc - unwrap with @srv the WKc ending the reset @pkt
 * (@len bytes), its metadata an identity.  Sets the incoming half of @key
 * to the client key it carries and @id to the identity, the reset itself
 * not authenticated.  Returns the length of @pkt without the WKc, or -1.
 */
int tls_crypt_v2_open_wkc(const struct tls_crypt_v2_server *srv,
			  const uint8_t *pkt, size_t len,
			  struct tls_wrap_key *key,
			  uint8_t id[TLS_CRYPT_V2_ID_LEN]);

/* tls_crypt_v2_open - open the WKc as above, and authenticate the reset
 * under the key it carries.  Returns as above. */
int tls_crypt_v2_open(const struct tls_crypt_v2_server *srv,
		      const uint8_t *pkt, size_t len, struct tls_wrap_key *key,
		      uint8_t id[TLS_CRYPT_V2_ID_LEN]);

/* One-shot --genkey-tls-crypt-v2-server: print a fresh server key.
 * Returns 0, or non-zero on error. */
int tls_crypt_v2_genkey_server_main(void);

/* One-shot --genkey-tls-crypt-v2-client: print a fresh client key
 * wrapped, with the identity @id_b64 (base64), under the server key read
 * on stdin.  Returns 0, or non-zero on error. */
int tls_crypt_v2_genkey_client_main(const char *id_b64);

/*
 * tls_wrap_genkey_main - one-shot --genkey-tls-crypt: generate a fresh
 * tls-crypt static key and print it to stdout in the shortest inline form:
 *
 *   tls-crypt <base64>
 *
 * (a random TLS_CRYPT_SEED_LEN-byte seed, base64-encoded: 44 characters,
 * ready to paste into a config file).
 *
 * Returns 0 on success, non-zero on error.
 */
int tls_wrap_genkey_main(void);

/*
 * tls_wrap_export_main - one-shot --tls-crypt-export: read a tls-crypt seed
 * from stdin (alone or as a "tls-crypt <seed>" line) and print the static
 * key derived from it as PEM, for peers that only take the full key.
 *
 * Returns 0 on success, non-zero on error.
 */
int tls_wrap_export_main(void);

/* Free the calling thread's cached crypto contexts (they are set up
 * again on next use) */
void tls_wrap_release(void);

/* Wire bytes tls-crypt adds around a payload: opcode/key_id (1),
 * session id (8), packet-id (8), auth tag (32).
 */
#define TLS_CRYPT_OVERHEAD 49

/*
 * tls-crypt packet-id (the 8-byte "long form" of stock): a 32-bit
 * counter followed by a 32-bit timestamp, both authenticated by the tag.
 *
 * Send side: like stock, the timestamp is the wall-clock time the stream
 * started and stays constant for the stream's lifetime (one per session,
 * across rekeys); it only moves (forward) if the counter would wrap.  A
 * per-packet timestamp would make the receiver treat a packet reordered
 * across a second boundary as a replay.
 */
struct tls_crypt_pid {
	uint32_t id; /* last id sent; the first packet carries 1 */
	uint32_t time; /* 0 = not started yet */
};

/*
 * Receive-side replay protection for one peer's tls-crypt stream, after
 * stock's packet_id_test()/packet_id_add() in backtrack mode: ids within
 * a timestamp epoch must be new, and may arrive reordered by up to
 * TLS_CRYPT_REPLAY_WINDOW; a newer timestamp starts a fresh epoch, an
 * older one is rejected; id 0 is never valid.
 */
#define TLS_CRYPT_REPLAY_WINDOW 64

struct tls_crypt_replay {
	bool init;
	uint32_t time; /* current epoch */
	uint32_t id; /* highest id seen in the epoch */
	uint64_t seen; /* bit n set: id - n already accepted */
};

/*
 * tls_crypt_replay_check - true if the packet-id of the (already
 * authenticated) tls-crypt packet @pkt is fresh for @rec.  Does not
 * record it; call tls_crypt_replay_update() once the packet is accepted.
 * @pkt_len must be at least the minimum tls-crypt packet size, which a
 * successful tls_crypt_unwrap() guarantees.
 */
bool tls_crypt_replay_check(const struct tls_crypt_replay *rec,
			    const uint8_t *pkt, size_t pkt_len);

/* tls_crypt_replay_update - record @pkt's packet-id as seen in @rec. */
void tls_crypt_replay_update(struct tls_crypt_replay *rec,
			     const uint8_t *pkt);

/*
 * tls_crypt_wrap - encrypt and authenticate a control packet.
 *
 * Input layout expected in @plain / @plain_len:
 *   [opcode/key_id (1)] [session_id (8)] [payload ...]
 *
 * Output layout written to @out:
 *   [opcode/key_id (1)] [session_id (8)] [packet_id (8)]
 *   [auth_tag (32)] [encrypted payload]
 *
 * @pid is advanced on each call (see struct tls_crypt_pid).
 *
 * Returns number of bytes written to @out, or -1 on error.
 */
int tls_crypt_wrap(const struct tls_wrap_key *key, struct tls_crypt_pid *pid,
		   const uint8_t *plain, size_t plain_len, uint8_t *out,
		   size_t out_max);

/*
 * tls_crypt_unwrap - verify and decrypt an incoming tls-crypt packet.
 *
 * @pkt / @pkt_len: raw UDP payload
 * @plain_out:      output buffer (caller-allocated, must be >= pkt_len)
 * @plain_len:      number of bytes written (plaintext payload only, without
 *                  the opcode/session_id header)
 *
 * Returns 0 on success, -1 on authentication or decryption failure.
 */
int tls_crypt_unwrap(const struct tls_wrap_key *key, const uint8_t *pkt,
		     size_t pkt_len, uint8_t *plain_out, size_t *plain_len);

#endif /* UVPN_TLS_WRAP_H */
