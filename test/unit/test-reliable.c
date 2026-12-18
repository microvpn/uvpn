// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — unit tests of the control channel's retransmission timing: the
 * initial timeout, the one derived from the measured round trip, Karn's
 * rule and the backoff.  The reliability source is included so its static
 * helpers are reachable.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */
#include "src/reliable.c"
#include "src/session.h" /* UVPN_HANDSHAKE_WINDOW */

#include "unit.h"

static const uint8_t payload[4] = { 1, 2, 3, 4 };

/* Enqueue a packet as if first sent at @sent; returns its slot */
static struct rel_entry *send_at(struct reliable *rel, int64_t sent)
{
	int pid = reliable_enqueue(rel, payload, sizeof(payload), 4);

	if (pid < 0)
		exit(2);
	for (int i = 0; i < REL_SEND_CAPACITY; i++) {
		struct rel_entry *e = &rel->send[i];

		if (e->active && e->packet_id == (uint32_t)pid) {
			e->next_retx_ms = sent + e->timeout_ms;
			e->sent_ms = sent;
			return e;
		}
	}
	exit(2);
}

/* ACK @e at @now */
static void ack_at(struct reliable *rel, const struct rel_entry *e,
		   int64_t now)
{
	uint32_t id = e->packet_id;

	reliable_process_acks(rel, &id, 1, now);
}

static void test_initial_timeout(void)
{
	struct reliable rel;

	reliable_init(&rel);
	const struct rel_entry *e = send_at(&rel, 1000);

	CHECK(e->timeout_ms == REL_INITIAL_TIMEOUT_MS);
	CHECK(reliable_next_retx(&rel) == 1000 + REL_INITIAL_TIMEOUT_MS);
	CHECK(!reliable_retransmit(&rel, 1000 + REL_INITIAL_TIMEOUT_MS - 1));
}

static void test_timeout_from_rtt(void)
{
	struct reliable rel;

	/* 200 ms round trip: 3x */
	reliable_init(&rel);
	ack_at(&rel, send_at(&rel, 1000), 1200);
	CHECK(rel.srtt_ms == 200);
	CHECK(send_at(&rel, 2000)->timeout_ms == 600);

	/* a fast path is floored */
	reliable_init(&rel);
	ack_at(&rel, send_at(&rel, 1000), 1040);
	CHECK(send_at(&rel, 2000)->timeout_ms == REL_MIN_TIMEOUT_MS);

	/* a slow one never waits longer than before any sample */
	reliable_init(&rel);
	ack_at(&rel, send_at(&rel, 1000), 2500);
	CHECK(send_at(&rel, 3000)->timeout_ms == REL_INITIAL_TIMEOUT_MS);

	/* later samples are smoothed */
	reliable_init(&rel);
	ack_at(&rel, send_at(&rel, 1000), 1200);
	ack_at(&rel, send_at(&rel, 2000), 2600);
	CHECK(rel.srtt_ms == (7 * 200 + 600) / 8);
}

static void test_karn(void)
{
	struct reliable rel;

	reliable_init(&rel);
	const struct rel_entry *e = send_at(&rel, 1000);

	CHECK(reliable_retransmit(&rel, 1000 + REL_INITIAL_TIMEOUT_MS) == e);
	CHECK(e->retransmitted);
	ack_at(&rel, e, 3100);
	CHECK(rel.srtt_ms == 0);
	CHECK(reliable_next_retx(&rel) == 0);
}

static void test_retransmit_discards_estimate(void)
{
	struct reliable rel;

	/* a path that got slower than the estimate */
	reliable_init(&rel);
	ack_at(&rel, send_at(&rel, 1000), 1050);
	const struct rel_entry *e = send_at(&rel, 2000);

	CHECK(e->timeout_ms == REL_MIN_TIMEOUT_MS);
	CHECK(reliable_retransmit(&rel, 2000 + REL_MIN_TIMEOUT_MS) == e);
	CHECK(rel.srtt_ms == 0);
	CHECK(send_at(&rel, 2400)->timeout_ms == REL_INITIAL_TIMEOUT_MS);
	ack_at(&rel, e, 2800);
	CHECK(rel.srtt_ms == 0);
}

static void test_mixed_ack(void)
{
	struct reliable rel;

	/* one ACK block naming a resent packet and a fresh one */
	reliable_init(&rel);
	const struct rel_entry *a = send_at(&rel, 1000);

	reliable_retransmit(&rel, 1000 + REL_INITIAL_TIMEOUT_MS);
	const struct rel_entry *b = send_at(&rel, 3000);
	const uint32_t ids[2] = { a->packet_id, b->packet_id };

	reliable_process_acks(&rel, ids, 2, 3100);
	CHECK(rel.srtt_ms == 100);
	CHECK(reliable_next_retx(&rel) == 0);
}

static void test_zero_rtt_sample(void)
{
	struct reliable rel;

	reliable_init(&rel);
	ack_at(&rel, send_at(&rel, 1000), 1000);
	CHECK(rel.srtt_ms == 1);
	CHECK(send_at(&rel, 2000)->timeout_ms == REL_MIN_TIMEOUT_MS);
}

static void test_fixed_timeout(void)
{
	struct reliable rel;

	/* a stream transport never shortens it */
	reliable_init(&rel);
	rel.fixed_timeout = true;
	ack_at(&rel, send_at(&rel, 1000), 1050);
	CHECK(send_at(&rel, 2000)->timeout_ms == REL_INITIAL_TIMEOUT_MS);
	reliable_restart(&rel);
	CHECK(rel.fixed_timeout);
	CHECK(send_at(&rel, 3000)->timeout_ms == REL_INITIAL_TIMEOUT_MS);
}

static void test_backoff(void)
{
	struct reliable rel;
	int64_t now = 1000;

	reliable_init(&rel);
	ack_at(&rel, send_at(&rel, now), now + 100);
	const struct rel_entry *e = send_at(&rel, now);

	CHECK(e->timeout_ms == 300);
	for (int i = 0; i < 20; i++) {
		now = reliable_next_retx(&rel);
		CHECK(reliable_retransmit(&rel, now) == e);
	}
	CHECK(e->timeout_ms == REL_MAX_TIMEOUT_MS);
	CHECK(reliable_next_retx(&rel) == now + REL_MAX_TIMEOUT_MS);
}

/* A packet sent as a handshake starts, never ACKed, gets a dozen tries
 * before the handshake window closes, the last well before it does */
static void test_tries_in_handshake_window(void)
{
	struct reliable rel;
	int64_t start = 1000, end = start + UVPN_HANDSHAKE_WINDOW * 1000;
	int64_t last = start;
	int tries = 1;

	reliable_init(&rel);
	const struct rel_entry *e = send_at(&rel, start);

	for (;;) {
		int64_t now = reliable_next_retx(&rel);

		if (now >= end)
			break;
		CHECK(reliable_retransmit(&rel, now) == e);
		CHECK(now - last <= REL_MAX_TIMEOUT_MS);
		last = now;
		tries++;
	}
	CHECK(tries >= 12);
	CHECK(end - last >= REL_MAX_TIMEOUT_MS / 2);
}

static void test_restart_keeps_rtt(void)
{
	struct reliable rel;

	reliable_init(&rel);
	ack_at(&rel, send_at(&rel, 1000), 1200);
	send_at(&rel, 2000);
	reliable_restart(&rel);
	CHECK(rel.srtt_ms == 200);
	CHECK(rel.send_next_id == 0);
	CHECK(reliable_next_retx(&rel) == 0);
	CHECK(send_at(&rel, 3000)->timeout_ms == 600);
}

static void test_next_retx_earliest(void)
{
	struct reliable rel;

	reliable_init(&rel);
	CHECK(reliable_next_retx(&rel) == 0);
	send_at(&rel, 5000);
	send_at(&rel, 1000);
	send_at(&rel, 3000);
	CHECK(reliable_next_retx(&rel) == 1000 + REL_INITIAL_TIMEOUT_MS);
}

/* How many packets @rel holds received, not yet delivered */
static int recv_held(const struct reliable *rel)
{
	int n = 0;

	for (int i = 0; i < REL_RECV_CAPACITY; i++)
		n += rel->recv[i].active;
	return n;
}

/* The receive window always has room for the packet due next: one beyond
 * it is dropped, to be sent again, and not kept in that packet's place */
static void test_recv_window(void)
{
	struct reliable rel;
	size_t len;
	uint8_t op;
	int n = 0;

	reliable_init(&rel);

	/* packet 0 is lost; those after it fill the window but for its slot */
	for (uint32_t id = 1; id < REL_RECV_CAPACITY; id++)
		CHECK(reliable_recv(&rel, id, 4, payload, sizeof(payload)) ==
		      REL_RECV_KEPT);
	CHECK(recv_held(&rel) == REL_RECV_CAPACITY - 1);

	/* further ones are dropped, each time they come */
	CHECK(reliable_recv(&rel, REL_RECV_CAPACITY, 4, payload,
			    sizeof(payload)) == REL_RECV_DROPPED);
	CHECK(reliable_recv(&rel, REL_RECV_CAPACITY + 1, 4, payload,
			    sizeof(payload)) == REL_RECV_DROPPED);
	CHECK(recv_held(&rel) == REL_RECV_CAPACITY - 1);

	/* one held already is a duplicate */
	CHECK(reliable_recv(&rel, 1, 4, payload, sizeof(payload)) ==
	      REL_RECV_DUPLICATE);

	/* packet 0, sent again, has its slot: all are delivered in order */
	CHECK(reliable_recv(&rel, 0, 4, payload, sizeof(payload)) ==
	      REL_RECV_KEPT);
	while (reliable_next_inorder(&rel, &len, &op))
		n++;
	CHECK(n == REL_RECV_CAPACITY && recv_held(&rel) == 0);

	/* a delivered one is a duplicate, and the window has moved on */
	CHECK(reliable_recv(&rel, 0, 4, payload, sizeof(payload)) ==
	      REL_RECV_DUPLICATE);
	CHECK(reliable_recv(&rel, REL_RECV_CAPACITY, 4, payload,
			    sizeof(payload)) == REL_RECV_KEPT);

	/* one longer than a slot is dropped */
	CHECK(reliable_recv(&rel, REL_RECV_CAPACITY + 1, 4, payload,
			    MAX_PKT_SIZE + 1) == REL_RECV_DROPPED);
}

int main(void)
{
	unit_init();
	RUN(test_initial_timeout);
	RUN(test_timeout_from_rtt);
	RUN(test_karn);
	RUN(test_retransmit_discards_estimate);
	RUN(test_mixed_ack);
	RUN(test_zero_rtt_sample);
	RUN(test_fixed_timeout);
	RUN(test_backoff);
	RUN(test_tries_in_handshake_window);
	RUN(test_restart_keeps_rtt);
	RUN(test_next_retx_earliest);
	RUN(test_recv_window);
	return unit_done();
}
