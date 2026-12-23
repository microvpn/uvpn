/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn — trust lists: peer-fingerprints and <peer> blocks, indexed
 *
 * A handshake finds its peer by lookup, not by a scan of the list, so a
 * list of thousands costs a handshake no more than a list of one.
 */
#ifndef UVPN_TRUST_H
#define UVPN_TRUST_H

#include <stdbool.h>
#include <stdint.h>

struct peer_id;
struct peer_iroute;

/*
 * A list of SHA-256 fingerprints, on the heap.  fp_list_sort sorts it and
 * drops repeats, making it a set, which fp_list_has and fp_list_same need.
 */
struct fp_list {
	uint8_t (*fp)[32];
	int count;
	int cap;
};

/* Append @fp; -1 when out of memory or past @max entries */
int fp_list_add(struct fp_list *l, const uint8_t fp[32], int max);
void fp_list_sort(struct fp_list *l);
bool fp_list_has(const struct fp_list *l, const uint8_t fp[32]);
/* the same set: both sorted */
bool fp_list_same(const struct fp_list *x, const struct fp_list *y);
/* @dst = a copy of @src (emptied first); -1 when out of memory */
int fp_list_copy(struct fp_list *dst, const struct fp_list *src);
void fp_list_free(struct fp_list *l);

struct peer_ref {
	uint8_t hash[32];
	int peer; /* index in peer_table.list */
};

struct peer_name_ref {
	const char *name;
	int peer;
};

/* A vpn-ip (@r NULL), or the network of iroute @r */
struct peer_addr_ref {
	int fam;
	uint8_t addr[16];
	const struct peer_iroute *r;
	int peer;
};

/*
 * The <peer> blocks, in config order, and their indexes: by_hash holds
 * each one's SHA-256, of its DER SubjectPublicKeyInfo for a raw-key one,
 * else its certificate fingerprint; by_name holds each one's name; pins
 * and nets hold their vpn-ips and iroutes, by address.
 */
struct peer_table {
	struct peer_id *list;
	int count;
	int cap;
	struct peer_ref *by_hash;
	int nhash;
	struct peer_name_ref *by_name;
	struct peer_addr_ref *pins, *nets;
	int npin, nnet;
};

/* A new zeroed entry at the end; NULL when out of memory or full (@max) */
struct peer_id *peer_table_add(struct peer_table *t, int max);
/* Build the name index; -1 on a name used twice (logged) */
int peer_table_index_names(struct peer_table *t);
/* Build the vpn-ip and iroute indexes; -1 when out of memory (logged) */
int peer_table_index_addrs(struct peer_table *t);
/* The first vpn-ip at or above @addr, as an index in t->pins */
int peer_table_pin_from(const struct peer_table *t, int fam,
			const uint8_t addr[16]);
/*
 * The <peer> other than @self that pins VPN IP @addr (zero-padded) or has it
 * in an iroute.  NULL if none, or if @self pins it too.
 */
const struct peer_id *peer_table_addr_owner(const struct peer_table *t, int fam,
					    const uint8_t addr[16],
					    const char *self);
/* -1 if two <peer>s name one identity, a pubkey or a fingerprint (logged) */
int peer_table_check_identities(const struct peer_table *t);
/*
 * Build the identity index, decoding each pubkey once; -1 on one that is
 * not valid (logged).  peer_table_match needs it.
 */
int peer_table_index_keys(struct peer_table *t);
/*
 * The <peer> whose identity is @id: the hash of its raw public key, or if
 * @fp the SHA-256 of its certificate.  NULL if none.
 */
const struct peer_id *peer_table_match(const struct peer_table *t,
				       const uint8_t id[32], bool fp);
/* Whether @pe alone has the identity @id (as above) */
bool peer_id_matches(const struct peer_id *pe, const uint8_t id[32], bool fp);
const struct peer_id *peer_table_by_name(const struct peer_table *t,
					 const char *name);
void peer_table_free(struct peer_table *t);

#endif /* UVPN_TRUST_H */
