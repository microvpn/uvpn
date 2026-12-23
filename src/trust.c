// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — trust lists: peer-fingerprints and <peer> blocks, indexed
 *
 * See trust.h for the contract.
 */
#include "compat.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/crypto.h>

#include "config.h"
#include "log.h"
#include "rawkey.h"
#include "trust.h"

/* Make room for one more element of @size in @*arr; -1 past @max */
static int grow(void **arr, int *cap, int count, size_t size, int max)
{
	if (count < *cap)
		return 0;
	if (count >= max)
		return -1;

	int ncap = *cap ? *cap * 2 : 16;

	if (ncap > max)
		ncap = max;

	void *n = realloc(*arr, (size_t)ncap * size);

	if (!n)
		return -1;
	*arr = n;
	*cap = ncap;
	return 0;
}

static int fp_cmp(const void *a, const void *b)
{
	return memcmp(a, b, 32);
}

int fp_list_add(struct fp_list *l, const uint8_t fp[32], int max)
{
	if (grow((void **)&l->fp, &l->cap, l->count, 32, max) < 0)
		return -1;
	memcpy(l->fp[l->count++], fp, 32);
	return 0;
}

void fp_list_sort(struct fp_list *l)
{
	int n = 0;

	if (l->count < 2)
		return;
	qsort(l->fp, (size_t)l->count, 32, fp_cmp);
	for (int i = 0; i < l->count; i++)
		if (!n || memcmp(l->fp[n - 1], l->fp[i], 32))
			memmove(l->fp[n++], l->fp[i], 32);
	l->count = n;
}

bool fp_list_has(const struct fp_list *l, const uint8_t fp[32])
{
	return l->count &&
	       bsearch(fp, l->fp, (size_t)l->count, 32, fp_cmp) != NULL;
}

bool fp_list_same(const struct fp_list *x, const struct fp_list *y)
{
	if (x->count != y->count)
		return false;
	return !x->count || !memcmp(x->fp, y->fp, (size_t)x->count * 32);
}

int fp_list_copy(struct fp_list *dst, const struct fp_list *src)
{
	fp_list_free(dst);
	if (!src->count)
		return 0;
	dst->fp = malloc((size_t)src->count * 32);
	if (!dst->fp)
		return -1;
	memcpy(dst->fp, src->fp, (size_t)src->count * 32);
	dst->count = dst->cap = src->count;
	return 0;
}

void fp_list_free(struct fp_list *l)
{
	free(l->fp);
	memset(l, 0, sizeof(*l));
}

struct peer_id *peer_table_add(struct peer_table *t, int max)
{
	if (grow((void **)&t->list, &t->cap, t->count, sizeof(*t->list),
		 max) < 0)
		return NULL;

	struct peer_id *pe = &t->list[t->count++];

	memset(pe, 0, sizeof(*pe));
	return pe;
}

/* by hash, then by position: the first of equal keys is the first in the
 * config */
static int ref_cmp(const void *a, const void *b)
{
	const struct peer_ref *x = a, *y = b;
	int c = memcmp(x->hash, y->hash, 32);

	return c ? c : (x->peer > y->peer) - (x->peer < y->peer);
}

static int name_cmp(const void *a, const void *b)
{
	const struct peer_name_ref *x = a, *y = b;

	return strcmp(x->name, y->name);
}

static void drop_keys(struct peer_table *t)
{
	free(t->by_hash);
	t->by_hash = NULL;
	t->nhash = 0;
}

int peer_table_index_names(struct peer_table *t)
{
	free(t->by_name);
	t->by_name = NULL;
	if (!t->count)
		return 0;
	t->by_name = malloc((size_t)t->count * sizeof(*t->by_name));
	if (!t->by_name) {
		logmsg("config: out of memory\n");
		return -1;
	}
	for (int i = 0; i < t->count; i++)
		t->by_name[i] = (struct peer_name_ref){ t->list[i].name, i };
	qsort(t->by_name, (size_t)t->count, sizeof(*t->by_name), name_cmp);
	for (int i = 1; i < t->count; i++)
		if (!strcmp(t->by_name[i - 1].name, t->by_name[i].name)) {
			logmsg("uvpn: duplicate <peer> name '%s'\n",
			       t->by_name[i].name);
			free(t->by_name);
			t->by_name = NULL;
			return -1;
		}
	return 0;
}

/* By identity, then config order */
static int ident_cmp(const void *a, const void *b)
{
	const struct peer_id *x = *(const struct peer_id *const *)a;
	const struct peer_id *y = *(const struct peer_id *const *)b;
	int c = (x->has_fp > y->has_fp) - (x->has_fp < y->has_fp);

	if (!c)
		c = x->has_fp ? memcmp(x->fp, y->fp, sizeof(x->fp)) :
				strcmp(x->pubkey_b64, y->pubkey_b64);
	return c ? c : (x > y) - (x < y);
}

int peer_table_check_identities(const struct peer_table *t)
{
	const struct peer_id **by_id;
	int ret = 0;

	if (t->count < 2)
		return 0;
	by_id = malloc((size_t)t->count * sizeof(*by_id));
	if (!by_id) {
		logmsg("config: out of memory\n");
		return -1;
	}
	for (int i = 0; i < t->count; i++)
		by_id[i] = &t->list[i];
	qsort(by_id, (size_t)t->count, sizeof(*by_id), ident_cmp);
	for (int i = 1; i < t->count; i++) {
		const struct peer_id *x = by_id[i - 1], *y = by_id[i];

		/* the first would always match, its tls-crypt key with it */
		if (x->has_fp == y->has_fp &&
		    (x->has_fp ? !memcmp(x->fp, y->fp, sizeof(x->fp)) :
				 !strcmp(x->pubkey_b64, y->pubkey_b64))) {
			logmsg("uvpn: <peer> %s and %s: the same identity\n",
			       x->name, y->name);
			ret = -1;
			break;
		}
	}
	free(by_id);
	return ret;
}

int peer_table_index_keys(struct peer_table *t)
{
	drop_keys(t);
	if (!t->count)
		return 0;
	t->by_hash = malloc((size_t)t->count * sizeof(*t->by_hash));
	if (!t->by_hash) {
		logmsg("uvpn: out of memory\n");
		return -1;
	}
	for (int i = 0; i < t->count; i++) {
		const struct peer_id *pe = &t->list[i];
		struct peer_ref *r = &t->by_hash[t->nhash];

		if (pe->has_fp) {
			memcpy(r->hash, pe->fp, 32);
		} else if (!pe->pubkey_b64) {
			continue; /* nothing to match it by */
		} else {
			char where[96];

			snprintf(where, sizeof(where), "<peer> '%s'", pe->name);
			if (rawkey_decode(pe->pubkey_b64, r->hash, where) < 0) {
				drop_keys(t);
				return -1;
			}
		}
		r->peer = i;
		t->nhash++;
	}
	qsort(t->by_hash, (size_t)t->nhash, sizeof(*t->by_hash), ref_cmp);
	return 0;
}

const struct peer_id *peer_table_match(const struct peer_table *t,
				       const uint8_t id[32], bool fp)
{
	int lo = 0, hi = t->nhash;

	while (lo < hi) {
		int mid = lo + (hi - lo) / 2;

		if (memcmp(t->by_hash[mid].hash, id, 32) < 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	/* a pubkey hash and a fingerprint never match each other */
	for (; lo < t->nhash && !memcmp(t->by_hash[lo].hash, id, 32); lo++)
		if (t->list[t->by_hash[lo].peer].has_fp == fp)
			return &t->list[t->by_hash[lo].peer];
	return NULL;
}

bool peer_id_matches(const struct peer_id *pe, const uint8_t id[32], bool fp)
{
	uint8_t pin[RAWKEY_LEN];

	if (pe->has_fp != fp)
		return false;
	if (fp)
		return CRYPTO_memcmp(id, pe->fp, 32) == 0;
	return rawkey_decode(pe->pubkey_b64, pin, pe->name) == 0 &&
	       CRYPTO_memcmp(id, pin, RAWKEY_LEN) == 0;
}

const struct peer_id *peer_table_by_name(const struct peer_table *t,
					 const char *name)
{
	int lo = 0, hi = t->by_name ? t->count : 0;

	while (lo < hi) {
		int mid = lo + (hi - lo) / 2;
		int c = strcmp(t->by_name[mid].name, name);

		if (!c)
			return &t->list[t->by_name[mid].peer];
		if (c < 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	return NULL;
}

static int addr_cmp(const struct peer_addr_ref *a, int fam,
		    const uint8_t addr[16])
{
	int c = (a->fam > fam) - (a->fam < fam);

	return c ? c : memcmp(a->addr, addr, sizeof(a->addr));
}

/* By address, then prefix length, then config order */
static int addr_ref_cmp(const void *x, const void *y)
{
	const struct peer_addr_ref *a = x, *b = y;
	int c = addr_cmp(a, b->fam, b->addr);

	if (!c && a->r && b->r)
		c = (a->r->prefix > b->r->prefix) -
		    (a->r->prefix < b->r->prefix);
	return c ? c : (a->peer > b->peer) - (a->peer < b->peer);
}

/* The first of the @n refs in @v at or above @addr; @n if none */
static int addr_from(const struct peer_addr_ref *v, int n, int fam,
		     const uint8_t addr[16])
{
	int lo = 0, hi = n;

	while (lo < hi) {
		int mid = lo + (hi - lo) / 2;

		if (addr_cmp(&v[mid], fam, addr) < 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo;
}

static void drop_addrs(struct peer_table *t)
{
	free(t->pins);
	free(t->nets);
	t->pins = t->nets = NULL;
	t->npin = t->nnet = 0;
}

int peer_table_index_addrs(struct peer_table *t)
{
	size_t npin = 0, nnet = 0;

	drop_addrs(t);
	for (int i = 0; i < t->count; i++) {
		npin += !!t->list[i].vpn_ip4 + !!t->list[i].vpn_ip6;
		nnet += (size_t)t->list[i].iroute_count;
	}
	if (npin)
		t->pins = calloc(npin, sizeof(*t->pins));
	if (nnet)
		t->nets = calloc(nnet, sizeof(*t->nets));
	if ((npin && !t->pins) || (nnet && !t->nets)) {
		drop_addrs(t);
		logmsg("config: out of memory\n");
		return -1;
	}
	for (int i = 0; i < t->count; i++) {
		const struct peer_id *pe = &t->list[i];
		const char *pin[2] = { pe->vpn_ip4, pe->vpn_ip6 };

		for (int f = 0; f < 2; f++) {
			struct peer_addr_ref q = {
				.fam = f ? AF_INET6 : AF_INET, .peer = i
			};

			if (pin[f] && inet_pton(q.fam, pin[f], q.addr) == 1)
				t->pins[t->npin++] = q;
		}
		for (int k = 0; k < pe->iroute_count; k++) {
			struct peer_addr_ref *q = &t->nets[t->nnet++];

			q->fam = pe->iroutes[k].fam;
			memcpy(q->addr, pe->iroutes[k].net, sizeof(q->addr));
			q->r = &pe->iroutes[k];
			q->peer = i;
		}
	}
	if (t->npin)
		qsort(t->pins, (size_t)t->npin, sizeof(*t->pins), addr_ref_cmp);
	if (t->nnet)
		qsort(t->nets, (size_t)t->nnet, sizeof(*t->nets), addr_ref_cmp);
	return 0;
}

int peer_table_pin_from(const struct peer_table *t, int fam,
			const uint8_t addr[16])
{
	return addr_from(t->pins, t->npin, fam, addr);
}

const struct peer_id *peer_table_addr_owner(const struct peer_table *t, int fam,
					    const uint8_t addr[16],
					    const char *self)
{
	const struct peer_id *owner = NULL;
	uint8_t net[16];

	for (int i = peer_table_pin_from(t, fam, addr);
	     i < t->npin && !addr_cmp(&t->pins[i], fam, addr); i++) {
		owner = &t->list[t->pins[i].peer];
		if (!strcmp(owner->name, self))
			return NULL;
	}
	if (owner || !t->nnet)
		return owner;

	/* the networks that can hold @addr are @addr cut to each length */
	memcpy(net, addr, sizeof(net));
	for (int len = fam == AF_INET ? 32 : 128; len >= 0; len--) {
		if (len < 128)
			net[len / 8] &= (uint8_t)~(0x80 >> (len % 8));
		for (int i = addr_from(t->nets, t->nnet, fam, net);
		     i < t->nnet && !addr_cmp(&t->nets[i], fam, net); i++)
			if (t->nets[i].r->prefix == len)
				return &t->list[t->nets[i].peer];
	}
	return NULL;
}

void peer_table_free(struct peer_table *t)
{
	drop_keys(t);
	drop_addrs(t);
	free(t->by_name);
	for (int i = 0; i < t->count; i++)
		free(t->list[i].iroutes);
	free(t->list);
	memset(t, 0, sizeof(*t));
}
