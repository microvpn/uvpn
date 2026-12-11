#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-admission-test.sh — a peer's alternatives do not hold session slots
#
# uvpn A pulls from two servers in <peer> blocks, each with 16 alternative
# remotes (32, the remote table's limit; all unreachable), and answers
# mesh peers with its top-level settings.  Only one slot per peer is held
# back for its remotes, so a mesh peer B dialling A still gets a session.
#
# Runs UNPRIVILEGED (unshare -r -m -n).
# Usage:  bash test/run-admission-test.sh

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[admit] ERROR: cannot create user namespaces"
        exit 1
    fi
    export UVPN_TEST_UNSHARED=1
    exec unshare -r -m -n bash "$0" "$@"
fi

mount -t tmpfs tmpfs /run

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
UVPN="${UVPN_BIN:-$SCRIPT_DIR/../build/uvpn}"
CERTS_DIR="$SCRIPT_DIR/certs"

LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
if [ -d "$LIBDCO_BUILD" ]; then
    export LD_LIBRARY_PATH="$LIBDCO_BUILD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

A_NS="uvpn-admA"
B_NS="uvpn-admB"
VPN_PORT=1194
A_TRANSPORT=192.168.91.1
B_TRANSPORT=192.168.91.2
B_VPN=10.91.0.2
CONNECT_TIMEOUT=20

A_LOG="/tmp/uvpn-adm-a-$$.log"
B_LOG="/tmp/uvpn-adm-b-$$.log"
A_CONF="/tmp/uvpn-adm-a-$$.conf"
A_PID=""
B_PID=""

cleanup() {
    local rc=$?

    [ -n "$B_PID" ] && kill "$B_PID" 2>/dev/null || true
    [ -n "$A_PID" ] && kill "$A_PID" 2>/dev/null || true
    sleep 0.3
    ip netns del "$A_NS" 2>/dev/null || true
    ip netns del "$B_NS" 2>/dev/null || true

    if [ $rc -eq 0 ]; then
        echo "[admit] ✓ PASSED"
    else
        echo "[admit] ✗ FAILED (exit code $rc)"
        echo; echo "=== A log (tail) ==="; tail -25 "$A_LOG" 2>/dev/null || true
        echo; echo "=== B log (tail) ==="; tail -25 "$B_LOG" 2>/dev/null || true
    fi
    rm -f "$A_LOG" "$B_LOG" "$A_CONF"
    exit $rc
}
trap cleanup EXIT

[ -x "$UVPN" ] || { echo "[admit] ERROR: $UVPN not found"; exit 1; }
[ -f "$CERTS_DIR/nodeA.crt" ] || bash "$SCRIPT_DIR/gen-certs.sh"

ip netns add "$A_NS"
ip netns add "$B_NS"
ip link add vethA type veth peer name vethB
ip link set vethA netns "$A_NS"
ip link set vethB netns "$B_NS"
ip -n "$A_NS" addr add "$A_TRANSPORT/24" dev vethA
ip -n "$B_NS" addr add "$B_TRANSPORT/24" dev vethB
for ns in "$A_NS" "$B_NS"; do
    ip -n "$ns" link set lo up
done
ip -n "$A_NS" link set vethA up
ip -n "$B_NS" link set vethB up

# server_block NAME NET: a server with 16 alternatives in NET.0/24
server_block() {
    echo "<peer>"
    echo "name $1"
    echo "client"
    for i in $(seq 1 16); do
        echo "remote $2.$i $VPN_PORT"
    done
    echo "tls-crypt $CERTS_DIR/tc.key"
    echo "cert $CERTS_DIR/nodeA.crt"
    echo "key $CERTS_DIR/nodeA.key"
    echo "peer-fingerprint $(cat "$CERTS_DIR/nodeC.fp")"
    echo "</peer>"
}

{
    echo "dev tun0"
    echo "port $VPN_PORT"
    echo "keepalive 2 10"
    echo "tls-crypt $CERTS_DIR/tc.key"
    echo "cert $CERTS_DIR/nodeA.crt"
    echo "key $CERTS_DIR/nodeA.key"
    echo "peer-fingerprint $(cat "$CERTS_DIR/nodeB.fp")"
    server_block s1 192.0.2
    server_block s2 198.51.100
} > "$A_CONF"

echo "[admit] Starting A (two servers, 16 alternatives each)..."
ip netns exec "$A_NS" "$UVPN" --config "$A_CONF" >>"$A_LOG" 2>&1 &
A_PID=$!
sleep 2

echo "[admit] Starting mesh peer B -> A..."
ip netns exec "$B_NS" "$UVPN" \
    --port "$VPN_PORT" --dev tun0 --ifconfig "$B_VPN" \
    --tls-crypt "$CERTS_DIR/tc.key" \
    --cert "$CERTS_DIR/nodeB.crt" --key "$CERTS_DIR/nodeB.key" \
    --peer-fingerprint "$(cat "$CERTS_DIR/nodeA.fp")" \
    --keepalive 2 10 \
    --remote "$A_TRANSPORT" "$VPN_PORT" \
    >>"$B_LOG" 2>&1 &
B_PID=$!

start=$SECONDS
until grep -Eq 'peer [0-9]+ .* is up' "$B_LOG"; do
    if [ $((SECONDS - start)) -ge "$CONNECT_TIMEOUT" ]; then
        echo "[admit] ERROR: B got no session with A"
        grep -m1 "session table full" "$A_LOG" || true
        exit 1
    fi
    kill -0 "$A_PID" 2>/dev/null || { echo "[admit] ERROR: A died"; exit 1; }
    sleep 1
done
echo "[admit] B has a session with A, next to 32 alternatives."
