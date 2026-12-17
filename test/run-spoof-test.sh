#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-spoof-test.sh — forged and replayed control packets must not hurt
#
# Copyright (C) 2026 Clavenza Srl
# Author: Antonio Quartulli <antonio@clavenza.it>
#
# Topology: two uvpn nodes on a veth pair; A initiates to B, and also to
# 10.0.0.3, where nothing answers (that session sits in RESET_SENT):
#
#   [uvpn-spa] uvpn  transport 10.0.0.1  VPN 172.16.0.1  <peer>s: B, dead (.3)
#   [uvpn-spb] uvpn  transport 10.0.0.2  VPN 172.16.0.2  <peer> A (listens)
#
# An attacker without the tls-crypt key forges datagrams with arbitrary
# source addresses (raw sockets, test/spoof.py); an on-path one replays
# A's genuine HARD_RESET_CLIENT.  Checks performed:
#   1. a forged HARD_RESET_CLIENT from A's address with a new session id
#      does not tear down B's live session ("peer restart" recycling)
#   2. a flood of forged resets from many source ports allocates no
#      session (no "session table full")
#   3. a forged HARD_RESET_CLIENT does not flip A's RESET_SENT initiator
#      to the responder role (simultaneous-open resolution)
#   4. replaying the live session's own HARD_RESET is dropped
#   5. a genuine restart of A (kill -9: no EXIT) is taken over by the new
#      authenticated session ("superseded"), tunnel back up
#   6. replaying the previous incarnation's HARD_RESET (authentic, but
#      stale) does not affect the new session
#   7. a holder of the tls-crypt key flooding B with authentic resets from
#      many spoofed hosts gets the surplus refused, while the established
#      tunnel keeps passing traffic and its session stays up
#
# Runs UNPRIVILEGED, like the other tests (unshare -r -m -n).
#
# Usage:  bash test/run-spoof-test.sh

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[spoof] ERROR: cannot create user namespaces (unshare -r -m -n failed)"
        exit 1
    fi
    export UVPN_TEST_UNSHARED=1
    exec unshare -r -m -n bash "$0" "$@"
fi

mount -t tmpfs tmpfs /run

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
UVPN="${UVPN_BIN:-$SCRIPT_DIR/../build/uvpn}"
CERTS_DIR="$SCRIPT_DIR/certs"
SPOOF="python3 $SCRIPT_DIR/spoof.py"

LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
if [ -d "$LIBDCO_BUILD" ]; then
    export LD_LIBRARY_PATH="$LIBDCO_BUILD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

A_NS="uvpn-spa"
B_NS="uvpn-spb"
VPN_PORT=1194
CONNECT_TIMEOUT=30

A_TRANSPORT=10.0.0.1
B_TRANSPORT=10.0.0.2
DEAD_TRANSPORT=10.0.0.3
A_VPN=172.16.0.1
B_VPN=172.16.0.2

TMP=$(mktemp -d /tmp/uvpn-spoof-XXXXXX)
A_LOG="$TMP/a.log"
B_LOG="$TMP/b.log"
A_PID=""
B_PID=""
SNIFF_PID=""

cleanup() {
    local rc=$?
    [ -n "$A_PID" ] && kill "$A_PID" 2>/dev/null || true
    [ -n "$B_PID" ] && kill "$B_PID" 2>/dev/null || true
    [ -n "$SNIFF_PID" ] && kill "$SNIFF_PID" 2>/dev/null || true
    sleep 0.3
    ip netns del "$A_NS" 2>/dev/null || true
    ip netns del "$B_NS" 2>/dev/null || true
    if [ $rc -eq 0 ]; then
        echo "[spoof] ✓ PASSED"
    else
        echo "[spoof] ✗ FAILED (exit code $rc)"
        echo; echo "=== node A log ==="; cat "$A_LOG" 2>/dev/null || echo "  (empty)"
        echo; echo "=== node B log ==="; cat "$B_LOG" 2>/dev/null || echo "  (empty)"
    fi
    rm -rf "$TMP"
    exit $rc
}
trap cleanup EXIT

check_prereqs() {
    local ok=1
    [ -x "$UVPN" ] || { echo "[spoof] ERROR: $UVPN not found — run 'ninja -C build' first"; ok=0; }
    for cmd in ip ping python3; do
        command -v "$cmd" >/dev/null 2>&1 || { echo "[spoof] ERROR: '$cmd' not found"; ok=0; }
    done
    [ -c /dev/net/tun ] || { echo "[spoof] ERROR: /dev/net/tun not available"; ok=0; }
    [ "$ok" -eq 1 ]
}

ensure_certs() {
    if [ ! -f "$CERTS_DIR/nodeA.crt" ] || [ ! -f "$CERTS_DIR/tc.key" ]; then
        echo "[spoof] Generating test credentials..."
        bash "$SCRIPT_DIR/gen-certs.sh"
    fi
}

setup_namespaces() {
    echo "[spoof] Setting up network namespaces..."
    ip netns add "$A_NS"
    ip netns add "$B_NS"
    ip link add vethA netns "$A_NS" type veth peer name vethB netns "$B_NS"
    ip -n "$A_NS" addr add "$A_TRANSPORT/24" dev vethA
    ip -n "$A_NS" link set vethA up; ip -n "$A_NS" link set lo up
    ip -n "$B_NS" addr add "$B_TRANSPORT/24" dev vethB
    ip -n "$B_NS" link set vethB up; ip -n "$B_NS" link set lo up
    ip netns exec "$A_NS" ping -c1 -W2 "$B_TRANSPORT" >/dev/null 2>&1 \
        || { echo "[spoof] ERROR: transport link failed"; return 1; }
}

# peer_conf <file> <name> <fp-node> [remote-addr]: append a <peer> block
peer_conf() {
    {
        echo "<peer>"
        echo "name $2"
        echo "peer-fingerprint $(cat "$CERTS_DIR/node$3.fp")"
        [ -z "${4:-}" ] || echo "remote $4 $VPN_PORT"
        echo "</peer>"
    } >> "$1"
    chmod 600 "$1"
}

start_a() {
    # Two separate <peer>s: B, and a "dead" one nothing answers for
    rm -f "$TMP/a.conf"
    peer_conf "$TMP/a.conf" node-B B "$B_TRANSPORT"
    peer_conf "$TMP/a.conf" dead C "$DEAD_TRANSPORT"
    ip netns exec "$A_NS" "$UVPN" \
        --config "$TMP/a.conf" \
        --port "$VPN_PORT" --dev tun0 --ifconfig "$A_VPN" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --cert "$CERTS_DIR/nodeA.crt" --key "$CERTS_DIR/nodeA.key" \
        --keepalive 2 10 >>"$A_LOG" 2>&1 &
    A_PID=$!
}

start_b() {
    rm -f "$TMP/b.conf"
    peer_conf "$TMP/b.conf" node-A A
    ip netns exec "$B_NS" "$UVPN" \
        --config "$TMP/b.conf" \
        --port "$VPN_PORT" --dev tun0 --ifconfig "$B_VPN" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --cert "$CERTS_DIR/nodeB.crt" --key "$CERTS_DIR/nodeB.key" \
        --keepalive 2 10 >>"$B_LOG" 2>&1 &
    B_PID=$!
}

# sniff <file>: capture A's next HARD_RESET_CLIENT as seen by B
sniff() {
    rm -f "$1"
    ip netns exec "$B_NS" $SPOOF sniff vethB "$A_TRANSPORT" "$VPN_PORT" "$1" &
    SNIFF_PID=$!
    sleep 0.5
}

wait_file() {
    local i
    for i in $(seq 1 50); do [ -s "$1" ] && return 0; sleep 0.1; done
    echo "[spoof] ERROR: no HARD_RESET captured"
    return 1
}

both_alive() {
    kill -0 "$A_PID" 2>/dev/null || { echo "[spoof] ERROR: node A died"; return 1; }
    kill -0 "$B_PID" 2>/dev/null || { echo "[spoof] ERROR: node B died"; return 1; }
}

wait_for_tunnel() {
    local start=$SECONDS
    while [ $((SECONDS - start)) -lt "$CONNECT_TIMEOUT" ]; do
        both_alive || return 1
        if ip netns exec "$A_NS" ping -c1 -W1 "$B_VPN" >/dev/null 2>&1 \
           && ip netns exec "$B_NS" ping -c1 -W1 "$A_VPN" >/dev/null 2>&1; then
            echo "[spoof] Tunnel up after $((SECONDS - start))s."
            return 0
        fi
        sleep 1
    done
    echo "[spoof] ERROR: timeout waiting for the tunnel"
    return 1
}

ping_both() {
    ip netns exec "$A_NS" ping -c2 -W2 -i0.3 "$B_VPN" >/dev/null &&
    ip netns exec "$B_NS" ping -c2 -W2 -i0.3 "$A_VPN" >/dev/null || {
        echo "[spoof] ERROR: tunnel broken ($1)"; return 1; }
}

ups() { grep -Ec 'peer [0-9]+ .* is up' "$1" || true; }

# expect_count <file> <pattern> <n> <what>
expect_count() {
    local n
    n=$(grep -Ec "$2" "$1" || true)
    [ "$n" -eq "$3" ] || { echo "[spoof] ERROR: $4 (got $n, want $3)"; return 1; }
}

echo "=================================================="
echo " uvpn forged / replayed control packet test"
echo "=================================================="
echo

check_prereqs
ensure_certs
setup_namespaces
start_b
sniff "$TMP/reset1.hex"
start_a
wait_file "$TMP/reset1.hex"
wait_for_tunnel

echo "[spoof] --- forged reset vs. RESET_SENT initiator (role flip) ---"
# the check below is only meaningful while A dials the dead address
grep -q "dead: connecting to $DEAD_TRANSPORT:$VPN_PORT" "$A_LOG" ||
    { echo "[spoof] ERROR: A never dialed the dead <peer>"; exit 1; }
for _ in 1 2 3 4 5 6; do
    ip netns exec "$B_NS" $SPOOF reset "$DEAD_TRANSPORT" "$VPN_PORT" \
        "$A_TRANSPORT" "$VPN_PORT" 1 0000000000000000
    sleep 0.3
done
sleep 0.5
expect_count "$A_LOG" 'becoming responder' 0 "forged reset flipped A's initiator"
echo "[spoof] A's initiator kept its role."

echo "[spoof] --- forged reset from A's address with a new session id ---"
ip netns exec "$A_NS" $SPOOF reset "$A_TRANSPORT" "$VPN_PORT" \
    "$B_TRANSPORT" "$VPN_PORT" 3
sleep 1
both_alive
ping_both "after forged reset"
expect_count "$B_LOG" 'recycling|superseded|is down|failed' 0 \
    "forged reset disturbed B's session"
echo "[spoof] B's session survived."

echo "[spoof] --- flood of forged resets from 40 source ports ---"
ip netns exec "$A_NS" $SPOOF reset "$A_TRANSPORT" 3000 \
    "$B_TRANSPORT" "$VPN_PORT" 40
sleep 1
expect_count "$B_LOG" 'session table full' 0 "forged resets allocated sessions"
ping_both "after flood"
echo "[spoof] No session allocated for unauthenticated resets."

echo "[spoof] --- replay of the live session's own reset ---"
ip netns exec "$A_NS" $SPOOF replay "$A_TRANSPORT" "$VPN_PORT" \
    "$B_TRANSPORT" "$VPN_PORT" "$TMP/reset1.hex"
sleep 1
ping_both "after live replay"
[ "$(ups "$B_LOG")" -eq 1 ] || { echo "[spoof] ERROR: B's session bounced"; exit 1; }
echo "[spoof] Replay dropped."

echo "[spoof] --- genuine restart of A (kill -9, no EXIT) ---"
kill -9 "$A_PID"; wait "$A_PID" 2>/dev/null || true
sniff "$TMP/reset2.hex"
start_a
wait_file "$TMP/reset2.hex"
wait_for_tunnel
expect_count "$B_LOG" 'superseded' 1 "restart not taken over"
echo "[spoof] New authenticated session superseded the old one."

echo "[spoof] --- replay of the previous incarnation's reset ---"
ip netns exec "$A_NS" $SPOOF replay "$A_TRANSPORT" "$VPN_PORT" \
    "$B_TRANSPORT" "$VPN_PORT" "$TMP/reset1.hex"
ip netns exec "$A_NS" $SPOOF replay "$A_TRANSPORT" "$VPN_PORT" \
    "$B_TRANSPORT" "$VPN_PORT" "$TMP/reset2.hex"
sleep 2
both_alive
ping_both "after stale replay"
expect_count "$B_LOG" 'superseded' 1 "stale replay superseded the session"
[ "$(ups "$B_LOG")" -eq 2 ] || { echo "[spoof] ERROR: B's session bounced"; exit 1; }
echo "[spoof] Stale replay did not affect the live session."

echo "[spoof] --- authentic resets from many spoofed hosts ---"
if python3 -c 'import cryptography' 2>/dev/null; then
    ip netns exec "$A_NS" ping -c20 -i0.2 -W2 "$B_VPN" > "$TMP/flood-ping" &
    PING_PID=$!
    ip netns exec "$A_NS" $SPOOF keyreset "$CERTS_DIR/tc.key" 10.0.0 \
        "$B_TRANSPORT" "$VPN_PORT" 150
    wait "$PING_PID" || { cat "$TMP/flood-ping"; echo "[spoof] ERROR: tunnel stalled during the flood"; exit 1; }
    both_alive
    ping_both "after the flood"
    grep -q 'session table full' "$B_LOG" \
        || { echo "[spoof] ERROR: the flood was not refused"; exit 1; }
    [ "$(ups "$B_LOG")" -eq 2 ] || { echo "[spoof] ERROR: B's session bounced"; exit 1; }
    echo "[spoof] Flood refused, tunnel unaffected."
else
    echo "[spoof] SKIP (partial): python3 cryptography missing, no flood check"
fi
