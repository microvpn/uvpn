#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-rawkey-loss-test.sh — raw-key handshakes across a lossy link
#
# Copyright (C) 2026 Clavenza Srl
# Author: Antonio Quartulli <antonio@clavenza.it>
#
# An ML-DSA-65 handshake sends flights of several kilobytes, each split
# over several control packets.  Two raw-key nodes on a veth pair that
# drops 25% of packets each way (netem), over UDP and then over TCP:
#
#   [uvpn-lossA] transport 192.168.98.1  VPN 10.98.0.1   (dials B)
#   [uvpn-lossB] transport 192.168.98.2  VPN 10.98.0.2   (listens)
#
# Checks, per transport:
#   1. the tunnel comes up and passes traffic
#   2. an in-band rekey (reneg-sec) completes without bouncing the session.
#      Only A rekeys: two rekeys colliding on a lossy link is a separate
#      problem (microvpn/uvpn#23)
#   3. the link really dropped packets (netem counters), handshake
#      packets among them: some before the tunnel came up (summed over
#      both transports, so a lucky run cannot pass vacuously)
#
# Runs UNPRIVILEGED (unshare -r -m -n).  Skips without netem.
#
# Usage:  bash test/run-rawkey-loss-test.sh

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[loss] ERROR: cannot create user namespaces"
        exit 1
    fi
    export UVPN_TEST_UNSHARED=1
    exec unshare -r -m -n bash "$0" "$@"
fi

mount -t tmpfs tmpfs /run

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
UVPN="${UVPN_BIN:-$SCRIPT_DIR/../build/uvpn}"

LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
if [ -d "$LIBDCO_BUILD" ]; then
    export LD_LIBRARY_PATH="$LIBDCO_BUILD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

A_NS=uvpn-lossA
B_NS=uvpn-lossB
A_XPORT=192.168.98.1
B_XPORT=192.168.98.2
A_VPN=10.98.0.1
B_VPN=10.98.0.2
VPN_PORT=1194
LOSS=25%
HS_DROPS=0
CONNECT_TIMEOUT=120 # heavy loss may cost a whole handshake attempt
RENEG_SEC=15
REKEY_TIMEOUT=90

TMP=$(mktemp -d /tmp/uvpn-loss-XXXXXX)
A_PID="" B_PID=""

cleanup() {
    local rc=$?
    [ -n "$A_PID" ] && kill "$A_PID" 2>/dev/null || true
    [ -n "$B_PID" ] && kill "$B_PID" 2>/dev/null || true
    sleep 0.3
    ip netns del "$A_NS" 2>/dev/null || true
    ip netns del "$B_NS" 2>/dev/null || true
    if [ $rc -eq 0 ]; then
        echo "[loss] ✓ PASSED"
    else
        echo "[loss] ✗ FAILED (exit code $rc)"
        for f in "$TMP"/*.log; do
            [ -f "$f" ] || continue
            echo; echo "=== $(basename "$f") ==="; cat "$f"
        done
    fi
    rm -rf "$TMP"
    exit $rc
}
trap cleanup EXIT

[ -x "$UVPN" ] || { echo "[loss] ERROR: $UVPN not found — run ninja first"; exit 1; }
[ -c /dev/net/tun ] || { echo "[loss] ERROR: /dev/net/tun missing"; exit 1; }

ip netns add "$A_NS"
ip netns add "$B_NS"
ip link add vethA netns "$A_NS" type veth peer name vethB netns "$B_NS"
ip -n "$A_NS" addr add "$A_XPORT/24" dev vethA
ip -n "$A_NS" link set vethA up; ip -n "$A_NS" link set lo up
ip -n "$B_NS" addr add "$B_XPORT/24" dev vethB
ip -n "$B_NS" link set vethB up; ip -n "$B_NS" link set lo up
if ! ip netns exec "$A_NS" tc qdisc add dev vethA root netem loss "$LOSS" 2>/dev/null; then
    echo "[loss] SKIP: netem is not available"
    exit 0
fi
ip netns exec "$B_NS" tc qdisc add dev vethB root netem loss "$LOSS"

out=$("$UVPN" --genkey)
A_PRIV=$(awk '/^privkey /{print $2}' <<<"$out")
A_PUB=$(awk '/^pubkey /{print $2}' <<<"$out")
out=$("$UVPN" --genkey)
B_PRIV=$(awk '/^privkey /{print $2}' <<<"$out")
B_PUB=$(awk '/^pubkey /{print $2}' <<<"$out")
TC=$("$UVPN" --genkey-tls-crypt | awk '/^tls-crypt /{print $2}')

# write_conf <file> <proto> <vpn> <privkey> <reneg-sec> <peer name>
#            <peer pubkey> [remote]
write_conf() {
    {
        echo "port $VPN_PORT"
        echo "proto $2"
        echo "dev tun0"
        echo "ifconfig $3"
        echo "keepalive 2 20"
        echo "reneg-sec $5"
        echo "privkey $4"
        echo "tls-crypt $TC"
        echo "<peer>"
        echo "name $6"
        echo "pubkey $7"
        [ -z "${8:-}" ] || echo "remote $8 $VPN_PORT"
        echo "</peer>"
    } > "$1"
    chmod 600 "$1"
}

# dropped: packets netem dropped so far, both ways
dropped() {
    local a b
    a=$(ip netns exec "$A_NS" tc -s qdisc show dev vethA | sed -n 's/.*dropped \([0-9]*\).*/\1/p' | head -1)
    b=$(ip netns exec "$B_NS" tc -s qdisc show dev vethB | sed -n 's/.*dropped \([0-9]*\).*/\1/p' | head -1)
    echo $(( ${a:-0} + ${b:-0} ))
}

run_proto() {
    local proto=$1 a_log="$TMP/$1-a.log" b_log="$TMP/$1-b.log" d0 start up c

    echo "[loss] --- $proto, $LOSS loss each way ---"
    d0=$(dropped)
    write_conf "$TMP/$proto-a.conf" "$proto" "$A_VPN" "$A_PRIV" "$RENEG_SEC" \
        node-B "$B_PUB" "$B_XPORT"
    write_conf "$TMP/$proto-b.conf" "$proto" "$B_VPN" "$B_PRIV" 0 \
        node-A "$A_PUB"
    ip netns exec "$B_NS" "$UVPN" --config "$TMP/$proto-b.conf" >"$b_log" 2>&1 &
    B_PID=$!
    ip netns exec "$A_NS" "$UVPN" --config "$TMP/$proto-a.conf" >"$a_log" 2>&1 &
    A_PID=$!

    # 1. up, and passing traffic
    start=$SECONDS up=0
    while [ $((SECONDS - start)) -lt "$CONNECT_TIMEOUT" ]; do
        kill -0 "$A_PID" 2>/dev/null || { echo "[loss] ERROR: A died"; exit 1; }
        kill -0 "$B_PID" 2>/dev/null || { echo "[loss] ERROR: B died"; exit 1; }
        if grep -q 'node-B: .*is up' "$a_log" && grep -q 'node-A: .*is up' "$b_log"; then
            up=1; break
        fi
        sleep 1
    done
    [ "$up" = 1 ] || { echo "[loss] ERROR: no tunnel after ${CONNECT_TIMEOUT}s"; exit 1; }
    c=$(( $(dropped) - d0 ))
    HS_DROPS=$((HS_DROPS + c))
    echo "[loss] Tunnel up after $((SECONDS - start))s ($c packets dropped during the handshake)."
    ip netns exec "$A_NS" ping -c 20 -i 0.2 -W 1 "$B_VPN" >/dev/null 2>&1 ||
        { echo "[loss] ERROR: no traffic across the tunnel"; exit 1; }

    # 2. a rekey, no bounce
    start=$SECONDS
    until grep -q 'rekey complete' "$a_log" && grep -q 'rekey complete' "$b_log"; do
        if [ $((SECONDS - start)) -ge "$REKEY_TIMEOUT" ]; then
            echo "[loss] ERROR: no rekey within ${REKEY_TIMEOUT}s"; exit 1
        fi
        sleep 1
    done
    for f in "$a_log" "$b_log"; do
        c=$(grep -Ec 'peer [0-9]+ .* is up' "$f" || true)
        [ "$c" -eq 1 ] || { echo "[loss] ERROR: the session bounced ($(basename "$f"))"; exit 1; }
    done
    ip netns exec "$A_NS" ping -c 20 -i 0.2 -W 1 "$B_VPN" >/dev/null 2>&1 ||
        { echo "[loss] ERROR: no traffic after the rekey"; exit 1; }
    echo "[loss] Rekey complete, no bounce."

    # 3. the loss was real
    c=$(( $(dropped) - d0 ))
    [ "$c" -gt 0 ] || { echo "[loss] ERROR: netem dropped nothing"; exit 1; }
    echo "[loss] netem dropped $c packets."

    kill "$A_PID" "$B_PID" 2>/dev/null || true
    wait "$A_PID" "$B_PID" 2>/dev/null || true
    A_PID="" B_PID=""
}

run_proto udp
run_proto tcp
[ "$HS_DROPS" -gt 0 ] || { echo "[loss] ERROR: no handshake packet was dropped"; exit 1; }
