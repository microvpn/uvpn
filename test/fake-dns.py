#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# fake-dns.py ADDR [BIND] — a DNS server on BIND (default all addresses)
# port 53 that answers every A query with ADDR, and any other type with no
# records.  For run-resolve-test.sh and run-splitdns-test.sh.
import socket
import struct
import sys

addr = socket.inet_aton(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[2] if len(sys.argv) > 2 else "0.0.0.0", 53))
while True:
    q, peer = s.recvfrom(512)
    if len(q) < 12:
        continue
    end = 12
    while end < len(q) and q[end]:
        end += 1 + q[end]
    end += 5  # the root label, then QTYPE and QCLASS
    if end > len(q):
        continue
    qtype = struct.unpack("!H", q[end - 4:end - 2])[0]
    ans = b""
    if qtype == 1:
        ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + addr
    hdr = q[:2] + b"\x81\x80" + struct.pack("!HHHH", 1, 1 if ans else 0, 0, 0)
    s.sendto(hdr + q[12:end] + ans, peer)
