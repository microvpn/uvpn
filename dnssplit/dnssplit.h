/* SPDX-License-Identifier: MPL-2.0 */
/*
 * dnssplit: per-domain DNS servers for a system that knows one resolver.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 *
 * Plain C over DNS records and raw IP packets: no platform, no threads, no
 * allocation, every length bounded.  Tested on its own
 * (test/dnssplit_test.c, test/fuzz/dnssplit_fuzz.c).
 *
 * It parses what any local app sends, in the process that holds the keys:
 * a message it does not fully understand is left alone.
 */
#ifndef DNSSPLIT_H
#define DNSSPLIT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DNSSPLIT_NAMELEN     254 /* a name as text, NUL included */
#define DNSSPLIT_MAX_RECORDS 8
#define DNSSPLIT_MAX_DOMAINS 8

/* One record: its servers, one per family, for its domains */
struct dnssplit_rec {
	char domains[DNSSPLIT_MAX_DOMAINS][DNSSPLIT_NAMELEN];
	int ndomains; /* 0: every name */
	bool has4, has6;
	uint8_t srv4[4], srv6[16];
};

/*
 * The name asked by DNS message @msg (@len bytes) into @name
 * (DNSSPLIT_NAMELEN bytes): lowercase, dotted, no final dot, "" for the
 * root.  The offset just past the question, or -1 unless @msg is a
 * standard query with one question whose name has printable labels and no
 * compression.
 */
int dnssplit_query_name(const uint8_t *msg, size_t len, char *name);

/* Whether @name is @domain or under it: whole labels, case ignored.
 * @domain may end in a dot; "" and "." hold every name.
 */
bool dnssplit_name_in(const char *name, const char *domain);

/* The record of @rec (@n) whose domain holds @name longest, else the first
 * for every name, else -1
 */
int dnssplit_pick(const struct dnssplit_rec *rec, int n, const char *name);

/*
 * The filter.  The system knows one resolver per family, A: the first
 * server of that family of the record for every name, else of the first
 * record that has one.  A UDP query to A:53 goes to its record's server of
 * the same family (the family of the packet, not of the record type
 * asked); a reply from that server to a query sent so comes back from A.
 * The DNS message is never changed.  A query it cannot read goes to A, or
 * is dropped when A holds only some names and the rest are asked outside.
 * TCP to A:853 is dropped: DNS over TLS to A would pass the records by.
 * Times are a monotonic clock in ms, never 0, read only for DNS.
 */
#define DNSSPLIT_FLOWS	    256
#define DNSSPLIT_PENDING    64
#define DNSSPLIT_TIMEOUT_MS 5000

/* What a name no record holds gets */
enum dnssplit_unmatched {
	DNSSPLIT_ASK_A, /* A itself */
	DNSSPLIT_ASK_OUTSIDE, /* the system's resolver, out of the tunnel */
};

struct dnssplit_flow {
	int64_t t; /* 0: free */
	int fam; /* the IP version */
	uint8_t client[16], server[16];
	uint16_t cport, qid;
};

struct dnssplit_pend {
	int64_t t; /* 0: free */
	uint32_t id;
	int fam;
	uint8_t client[16];
	uint16_t cport, qid;
	char name[DNSSPLIT_NAMELEN]; /* the question, its type and class */
	uint8_t tc[4];
};

struct dnssplit {
	struct dnssplit_rec rec[DNSSPLIT_MAX_RECORDS];
	int nrec;
	int all; /* the record for every name; -1: none */
	bool has_a4, has_a6;
	uint8_t a4[4], a6[16];
	enum dnssplit_unmatched unmatched;
	struct dnssplit_flow flow[DNSSPLIT_FLOWS];
	struct dnssplit_pend pend[DNSSPLIT_PENDING];
	uint32_t next_id;
};

/* Set @d to @rec (@n, at most DNSSPLIT_MAX_RECORDS taken), forgetting the
 * queries in flight; ids go on from the last
 */
void dnssplit_init(struct dnssplit *d, const struct dnssplit_rec *rec, int n,
		   enum dnssplit_unmatched unmatched);

/* What @d does with a packet going into the tunnel */
enum dnssplit_verdict {
	DNSSPLIT_PASS, /* go on with it, maybe rewritten */
	DNSSPLIT_DROP, /* drop it */
	DNSSPLIT_ANSWER, /* drop it: out->buf holds the reply for the tun */
	DNSSPLIT_OUTSIDE, /* drop it: resolve out->buf as query out->id */
};

struct dnssplit_out {
	uint8_t *buf; /* the caller's */
	size_t cap; /* at least the packet's length */
	size_t len;
	uint32_t id;
};

/* @pkt (@len bytes), an IP packet from the system.  OUTSIDE puts the DNS
 * message in out->buf.
 */
enum dnssplit_verdict dnssplit_tx(struct dnssplit *d, uint8_t *pkt,
				  size_t len, int64_t (*now)(void),
				  struct dnssplit_out *out);

/* @pkt (@len bytes), an IP packet for the system: a reply to a redirected
 * query gets A as its source
 */
void dnssplit_rx(struct dnssplit *d, uint8_t *pkt, size_t len,
		 int64_t (*now)(void));

/*
 * DNS message @msg (@len bytes), the answer to query @id from out of the
 * tunnel, as an IP packet from A into out->buf, out->cap bytes at most: one
 * too large becomes an empty SERVFAIL, as a retry over TCP would go into
 * the tunnel.  0, or -1 for an id unknown, late or already answered, or an
 * answer to another question.
 */
int dnssplit_answer(struct dnssplit *d, uint32_t id, const uint8_t *msg,
		    size_t len, int64_t now, struct dnssplit_out *out);

#ifdef __cplusplus
}
#endif

#endif /* DNSSPLIT_H */
