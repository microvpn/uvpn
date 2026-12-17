/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn — reliability layer (ARQ) for the control channel
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */
#ifndef UVPN_RELIABLE_H
#define UVPN_RELIABLE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "proto.h"

/* Send window capacity */
#define REL_SEND_CAPACITY 6
/* Receive window capacity */
#define REL_RECV_CAPACITY 12
/* Maximum ACKs we append to one outgoing packet */
#define REL_MAX_ACKS 8

/*
 * Retransmission timeouts (ms).  Until the first round trip is measured
 * a packet waits REL_INITIAL_TIMEOUT_MS; afterwards REL_RTT_FACTOR times
 * the smoothed round-trip time, within [REL_MIN_TIMEOUT_MS,
 * REL_INITIAL_TIMEOUT_MS].  Each retransmission doubles it, up to
 * REL_MAX_TIMEOUT_MS, and discards the estimate: a path that got slower
 * would otherwise see every packet resent before its ACK, and so never
 * yield the clean sample that corrects it.
 *
 * The cap is low because a handshake, a rekey's too, must end within
 * UVPN_HANDSHAKE_WINDOW (30 s): doubling on to a minute left a packet
 * four tries in it, the fifth due as it closed, so one packet lost four
 * times dropped the session.  Capped at the initial timeout, it gets
 * fifteen.
 */
#define REL_INITIAL_TIMEOUT_MS 2000
#define REL_MIN_TIMEOUT_MS 300
#define REL_MAX_TIMEOUT_MS REL_INITIAL_TIMEOUT_MS
#define REL_RTT_FACTOR 3

/* A single slot in the send or receive window */
struct rel_entry {
	bool active;
	uint32_t packet_id;
	uint8_t opcode; /* control opcode of the (send or recv) packet */
	uint8_t buf[MAX_PKT_SIZE];
	size_t len;
	/* send window only */
	int64_t sent_ms; /* first transmission */
	int64_t next_retx_ms; /* next retransmission deadline */
	int timeout_ms; /* current retransmission timeout */
	bool retransmitted; /* no round-trip sample from its ACK (Karn) */
};

/* Pending ACKs to be written into the next outgoing packet */
struct rel_ack_queue {
	int n;
	uint32_t ids[REL_MAX_ACKS];
};

struct reliable {
	/* Send side */
	struct rel_entry send[REL_SEND_CAPACITY];
	uint32_t send_next_id; /* next packet_id to assign */

	/* Receive side */
	struct rel_entry recv[REL_RECV_CAPACITY];
	uint32_t recv_next_id; /* next in-order id expected */

	/* Pending ACKs to piggyback on outgoing packets */
	struct rel_ack_queue pending_acks;

	/* Smoothed round-trip time (ms) of the send side, 0 until measured */
	int srtt_ms;
	/* Always start at REL_INITIAL_TIMEOUT_MS (a stream transport, where
	 * an early resend only queues a duplicate behind a stall) */
	bool fixed_timeout;
};

void reliable_init(struct reliable *rel);

/*
 * reliable_restart - empty both windows and restart the packet ids, as for
 * a new key; the round-trip estimate and timeout mode are kept (same peer,
 * same path).
 */
void reliable_restart(struct reliable *rel);

/*
 * reliable_enqueue - copy payload into a send slot and assign a packet_id.
 * Returns the assigned packet_id, or -1 if the send window is full.
 */
int reliable_enqueue(struct reliable *rel, const uint8_t *buf, size_t len,
		     uint8_t opcode);

/*
 * reliable_process_acks - remove send-window entries acknowledged by the peer.
 * @ack_ids: array of acknowledged packet IDs from the remote
 * @n:       number of entries in @ack_ids
 */
void reliable_process_acks(struct reliable *rel, const uint32_t *ack_ids,
			   int n, int64_t now);

/* What reliable_recv() did with a packet */
enum rel_recv {
	REL_RECV_KEPT, /* new: held for in-order delivery */
	REL_RECV_DUPLICATE, /* delivered or held already */
	REL_RECV_DROPPED, /* beyond the window, or too long: not to be ACKed */
};

/*
 * reliable_recv - hand an incoming packet to the receive window.
 *
 * The window is the REL_RECV_CAPACITY packet ids from the next one due, so
 * a packet inside it always has a slot. One beyond it is dropped: the
 * caller must not ACK it, so that the peer sends it again.
 *
 * After REL_RECV_KEPT the caller delivers what is now in order: it calls
 * reliable_next_inorder() until it returns NULL.
 */
enum rel_recv reliable_recv(struct reliable *rel, uint32_t packet_id,
			    uint8_t opcode, const uint8_t *buf, size_t len);

/*
 * reliable_next_inorder - return the next in-order received payload, if any.
 * The returned pointer is valid until the next call.  Returns NULL when no
 * in-order packet is ready.
 */
const uint8_t *reliable_next_inorder(struct reliable *rel, size_t *len_out,
				     uint8_t *opcode_out);

/*
 * reliable_retransmit - return a send-window entry whose deadline has passed.
 * Returns NULL when nothing needs retransmission.  Bumps the timeout on return.
 * Call in a loop until NULL.
 */
struct rel_entry *reliable_retransmit(struct reliable *rel, int64_t now);

/*
 * reliable_next_retx - the earliest retransmission deadline (ms, on the
 * timer clock), or 0 when nothing awaits an ACK.
 */
int64_t reliable_next_retx(const struct reliable *rel);

/*
 * reliable_send_window_full - true when no more outgoing slots are available.
 */
bool reliable_send_window_full(const struct reliable *rel);

/*
 * reliable_queue_ack - remember that we need to ACK @packet_id in the next
 * outgoing control packet.
 */
void reliable_queue_ack(struct reliable *rel, uint32_t packet_id);

/*
 * reliable_write_ack_block - serialise pending ACKs into @out.
 * Format: ack_count(1) [packet_id(4) × n] remote_session_id(8)
 * Returns number of bytes written.
 */
size_t reliable_write_ack_block(struct reliable *rel, const uint8_t *remote_sid,
				uint8_t *out, size_t out_max);

/*
 * reliable_parse_ack_block - parse the ACK block at the start of an incoming
 * control packet.  Advances *buf / *len past the ACK block.
 * Returns true on success.
 */
bool reliable_parse_ack_block(struct reliable *rel, const uint8_t **buf,
			      size_t *len);

#endif /* UVPN_RELIABLE_H */
