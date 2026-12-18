// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — reliability layer (ARQ) for the control channel
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#define _POSIX_C_SOURCE 200809L

#include "compat.h"
#include <string.h>

#include "clock.h"
#include "reliable.h"

void reliable_init(struct reliable *rel)
{
	memset(rel, 0, sizeof(*rel));
}

void reliable_restart(struct reliable *rel)
{
	int srtt = rel->srtt_ms;
	bool fixed = rel->fixed_timeout;

	reliable_init(rel);
	rel->srtt_ms = srtt;
	rel->fixed_timeout = fixed;
}

/* The timeout a packet starts with */
static int initial_timeout(const struct reliable *rel)
{
	int t = rel->srtt_ms * REL_RTT_FACTOR;

	if (rel->fixed_timeout || !rel->srtt_ms || t > REL_INITIAL_TIMEOUT_MS)
		return REL_INITIAL_TIMEOUT_MS;
	return t < REL_MIN_TIMEOUT_MS ? REL_MIN_TIMEOUT_MS : t;
}

bool reliable_send_window_full(const struct reliable *rel)
{
	for (int i = 0; i < REL_SEND_CAPACITY; i++)
		if (!rel->send[i].active)
			return false;
	return true;
}

int reliable_enqueue(struct reliable *rel, const uint8_t *buf, size_t len,
		     uint8_t opcode)
{
	if (len > MAX_PKT_SIZE)
		return -1; /* would not fit a slot buffer */

	for (int i = 0; i < REL_SEND_CAPACITY; i++) {
		struct rel_entry *e = &rel->send[i];

		if (e->active)
			continue;

		e->active = true;
		e->packet_id = rel->send_next_id++;
		e->opcode = opcode;
		e->len = len;
		if (len)
			memcpy(e->buf, buf, len);
		e->sent_ms = now_ms();
		e->timeout_ms = initial_timeout(rel);
		e->next_retx_ms = e->sent_ms + e->timeout_ms;
		e->retransmitted = false;
		return (int)e->packet_id;
	}
	return -1; /* window full */
}

/* Fold a round-trip sample into the estimate (weight 1/8, as TCP) */
static void rtt_sample(struct reliable *rel, int64_t rtt)
{
	if (rtt < 0)
		return;
	if (rtt > REL_MAX_TIMEOUT_MS)
		rtt = REL_MAX_TIMEOUT_MS;
	if (!rel->srtt_ms)
		rel->srtt_ms = rtt ? (int)rtt : 1;
	else
		rel->srtt_ms = (int)((7 * (int64_t)rel->srtt_ms + rtt) / 8);
	if (!rel->srtt_ms)
		rel->srtt_ms = 1;
}

void reliable_process_acks(struct reliable *rel, const uint32_t *ack_ids, int n,
			   int64_t now)
{
	for (int a = 0; a < n; a++) {
		for (int i = 0; i < REL_SEND_CAPACITY; i++) {
			struct rel_entry *e = &rel->send[i];

			if (e->active && e->packet_id == ack_ids[a]) {
				/* an ACK of a resent packet may answer either copy */
				if (!e->retransmitted)
					rtt_sample(rel, now - e->sent_ms);
				e->active = false;
				break;
			}
		}
	}
}

enum rel_recv reliable_recv(struct reliable *rel, uint32_t packet_id,
			    uint8_t opcode, const uint8_t *buf, size_t len)
{
	/* Defensive: never copy more than a slot holds (callers already cap
	 * to MAX_PKT_SIZE, but keep the primitive self-contained).
	 */
	if (len > MAX_PKT_SIZE)
		return REL_RECV_DROPPED;

	/* Already delivered */
	if (packet_id < rel->recv_next_id)
		return REL_RECV_DUPLICATE;

	/* Beyond the window. Taking it could leave no slot for the packet
	 * due next, which would then never be delivered.
	 */
	if (packet_id - rel->recv_next_id >= REL_RECV_CAPACITY)
		return REL_RECV_DROPPED;

	/* Already held */
	for (int i = 0; i < REL_RECV_CAPACITY; i++)
		if (rel->recv[i].active && rel->recv[i].packet_id == packet_id)
			return REL_RECV_DUPLICATE;

	/* Find a free slot: the window has one for each of its ids */
	for (int i = 0; i < REL_RECV_CAPACITY; i++) {
		struct rel_entry *e = &rel->recv[i];

		if (e->active)
			continue;
		e->active = true;
		e->packet_id = packet_id;
		e->opcode = opcode;
		e->len = len;
		if (len)
			memcpy(e->buf, buf, len);
		return REL_RECV_KEPT;
	}
	return REL_RECV_DROPPED;
}

const uint8_t *reliable_next_inorder(struct reliable *rel, size_t *len_out,
				     uint8_t *opcode_out)
{
	for (int i = 0; i < REL_RECV_CAPACITY; i++) {
		struct rel_entry *e = &rel->recv[i];

		if (e->active && e->packet_id == rel->recv_next_id) {
			*len_out = e->len;
			*opcode_out = e->opcode;
			rel->recv_next_id++;
			e->active = false;
			return e->buf;
		}
	}
	return NULL;
}

struct rel_entry *reliable_retransmit(struct reliable *rel, int64_t now)
{
	for (int i = 0; i < REL_SEND_CAPACITY; i++) {
		struct rel_entry *e = &rel->send[i];

		if (!e->active || now < e->next_retx_ms)
			continue;
		/* Exponential backoff */
		e->timeout_ms *= 2;
		if (e->timeout_ms > REL_MAX_TIMEOUT_MS)
			e->timeout_ms = REL_MAX_TIMEOUT_MS;
		e->next_retx_ms = now + e->timeout_ms;
		e->retransmitted = true;
		rel->srtt_ms = 0;
		return e;
	}
	return NULL;
}

int64_t reliable_next_retx(const struct reliable *rel)
{
	int64_t next = 0;

	for (int i = 0; i < REL_SEND_CAPACITY; i++) {
		const struct rel_entry *e = &rel->send[i];

		if (e->active && (!next || e->next_retx_ms < next))
			next = e->next_retx_ms;
	}
	return next;
}

void reliable_queue_ack(struct reliable *rel, uint32_t packet_id)
{
	struct rel_ack_queue *q = &rel->pending_acks;

	if (q->n >= REL_MAX_ACKS)
		return; /* drop oldest? for now just ignore — sender will retransmit */
	q->ids[q->n++] = packet_id;
}

size_t reliable_write_ack_block(struct reliable *rel, const uint8_t *remote_sid,
				uint8_t *out, size_t out_max)
{
	struct rel_ack_queue *q = &rel->pending_acks;
	size_t need = 1u + (size_t)q->n * 4u + SESSION_ID_SIZE;

	if (need > out_max || q->n == 0) {
		/* Write a zero-ack block (ack_count=0, no session_id needed) */
		if (out_max >= 1) {
			out[0] = 0;
			q->n = 0;
			return 1;
		}
		return 0;
	}

	size_t pos = 0;

	out[pos++] = (uint8_t)q->n;
	for (int i = 0; i < q->n; i++) {
		uint32_t id_net = htonl(q->ids[i]);

		memcpy(out + pos, &id_net, 4);
		pos += 4;
	}
	memcpy(out + pos, remote_sid, SESSION_ID_SIZE);
	pos += SESSION_ID_SIZE;
	q->n = 0;
	return pos;
}

bool reliable_parse_ack_block(struct reliable *rel, const uint8_t **buf,
			      size_t *len)
{
	if (*len < 1)
		return false;

	uint8_t n_acks = (*buf)[0];
	(*buf)++;
	(*len)--;

	if (n_acks == 0)
		return true;

	/* Each ACK is 4 bytes + trailing 8-byte remote session ID */
	size_t need = (size_t)n_acks * 4u + SESSION_ID_SIZE;

	if (*len < need)
		return false;

	uint32_t ack_ids[REL_MAX_ACKS];
	int n = (n_acks > REL_MAX_ACKS) ? REL_MAX_ACKS : (int)n_acks;

	for (int i = 0; i < n; i++) {
		uint32_t id_net;

		memcpy(&id_net, *buf + i * 4, 4);
		ack_ids[i] = ntohl(id_net);
	}

	/* it reads the @n read in */
	/* cppcheck-suppress uninitvar */
	reliable_process_acks(rel, ack_ids, n, now_ms());

	*buf += need;
	*len -= need;
	return true;
}
