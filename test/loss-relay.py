#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# loss-relay.py LPORT SERVER_IP SERVER_PORT MODE — a UDP relay that loses
# chosen control packets. For run-ctl-loss-test.sh.
#
# The client talks to 127.0.0.1:LPORT, the relay to the server. The first
# byte of a datagram is (opcode << 3) | key_id and stays in the clear
# under tls-crypt, so the relay can tell the packets apart.
#
# MODE:
#   last-ack    once the client has sent its PUSH_REQUEST, drop its next
#               ACK-only packet: the ACK of the server's last packet, the
#               PUSH_REPLY. The PUSH_REQUEST is the short P_CONTROL_V1
#               that answers one of the server's: the short last packet
#               of a TLS flight follows the client's own, longer ones
#   ack-burst   drop the client's ACK-only packets until the server sends
#               a control packet a second after its last one: a
#               retransmission by timer
#   first-data  drop the server's first P_CONTROL_V1, the start of its TLS
#               flight
#
# Everything else passes, retransmissions included. Each control packet
# is logged: time, direction, opcode, length and what became of it.
import select
import socket
import sys
import time

P_CONTROL_V1, P_ACK_V1 = 4, 5
CONTROL = {3, 4, 5, 7, 8, 10, 11}
PUSH_REQUEST_MAX = 150  # on the wire; a packet of TLS handshake is longer
RETRANSMIT_GAP = 1.0

lport = int(sys.argv[1])
server = (sys.argv[2], int(sys.argv[3]))
mode = sys.argv[4]
if mode not in ("last-ack", "ack-burst", "first-data"):
    sys.exit("loss-relay.py: unknown mode " + mode)

c_side = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
c_side.bind(("127.0.0.1", lport))
s_side = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
client = None
t0 = time.monotonic()
dropping = mode == "ack-burst"  # of the client's ACK-only packets
dropped = 0
last_server_control = None
server_spoke_last = False  # of the two ends' P_CONTROL_V1


def log(direction, op, size, what):
    print("%7.3f %s op=%d len=%d %s"
          % (time.monotonic() - t0, direction, op, size, what), flush=True)


while True:
    ready, _, _ = select.select([c_side, s_side], [], [])
    for s in ready:
        data, addr = s.recvfrom(65535)
        if not data:
            continue
        op = data[0] >> 3
        what = "pass"
        if s is c_side:
            client = addr
            if op == P_ACK_V1 and dropping:
                what = "DROP"
                dropped += 1
                if mode == "last-ack":
                    dropping = False
            elif (mode == "last-ack" and op == P_CONTROL_V1 and not dropped
                  and not dropping and server_spoke_last
                  and len(data) < PUSH_REQUEST_MAX):
                dropping = True
                what = "pass PUSH_REQUEST"
            if op == P_CONTROL_V1:
                server_spoke_last = False
            if op in CONTROL:
                log("C>S", op, len(data), what)
            if what != "DROP":
                s_side.sendto(data, server)
            continue
        if client is None:
            continue
        if op in CONTROL and op != P_ACK_V1:
            now = time.monotonic()
            if (mode == "ack-burst" and dropping and dropped and
                    last_server_control is not None and
                    now - last_server_control >= RETRANSMIT_GAP):
                dropping = False
                what = "pass RETRANSMISSION"
            last_server_control = now
        if op == P_CONTROL_V1:
            server_spoke_last = True
        if mode == "first-data" and op == P_CONTROL_V1 and not dropped:
            what = "DROP"
            dropped += 1
        if op in CONTROL:
            log("S>C", op, len(data), what)
        if what != "DROP":
            c_side.sendto(data, client)
