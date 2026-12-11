/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn — minimal P2P OpenVPN implementation
 * Protocol constants and packet header helpers
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */
#ifndef UVPN_PROTO_H
#define UVPN_PROTO_H

#include <stdint.h>
#include <stddef.h>

/* Control-channel opcodes (bits 7-3 of the first packet byte) */
#define P_CONTROL_HARD_RESET_CLIENT_V1 1
#define P_CONTROL_HARD_RESET_SERVER_V1 2
#define P_CONTROL_SOFT_RESET_V1 3
#define P_CONTROL_V1 4
#define P_ACK_V1 5
#define P_DATA_V1 6
#define P_CONTROL_HARD_RESET_CLIENT_V2 7
#define P_CONTROL_HARD_RESET_SERVER_V2 8
#define P_DATA_V2 9
/* HARD_RESET_CLIENT_V2 with a tls-crypt-v2 wrapped client key appended */
#define P_CONTROL_HARD_RESET_CLIENT_V3 10

#define P_OPCODE_SHIFT 3
#define P_KEY_ID_MASK 0x07u

/* Peer supports deriving data keys from the TLS keying-material exporter */
#define IV_PROTO_TLS_KEY_EXPORT (1u << 3)

/* Peer negotiates p2p parameters (cipher, DATA_V2, EKM) from peer-info */
#define IV_PROTO_NCP_P2P (1u << 5)

/* Exporter labels: data-channel keys, and the p2p DATA_V2 peer-id */
#define EKM_LABEL_DATA_KEYS "EXPORTER-OpenVPN-datakeys"
#define EKM_LABEL_P2P_PEER_ID "EXPORTER-OpenVPN-p2p-peerid"

/* Session identifier length in bytes */
#define SESSION_ID_SIZE 8

/* Packet-ID (sequence number) size in bytes, used in the reliability layer */
#define PACKET_ID_SIZE 4

/*
 * Maximum UDP payload we will ever send.
 * OpenVPN uses 1500 by default; we keep the same limit.
 */
#define MAX_PKT_SIZE 1500

/* Encode the first byte of a control packet */
static inline uint8_t pkt_header_encode(uint8_t opcode, uint8_t key_id)
{
	return (uint8_t)((opcode << P_OPCODE_SHIFT) | (key_id & P_KEY_ID_MASK));
}

/* Decode the first byte of a control packet */
static inline void pkt_header_decode(uint8_t byte, uint8_t *opcode,
				     uint8_t *key_id)
{
	*opcode = byte >> P_OPCODE_SHIFT;
	*key_id = byte & P_KEY_ID_MASK;
}

#endif /* UVPN_PROTO_H */
