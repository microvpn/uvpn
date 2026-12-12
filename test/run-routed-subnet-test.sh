#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-routed-subnet-test.sh — reach a host BEHIND the server, through it
#
# Every other test only pings the peer's own VPN address (which the
# userspace data plane matches directly), so none of them exercised
# forwarding traffic THROUGH a peer to a destination beyond it — a pushed
# subnet, another client, or the internet under redirect-gateway.  That
# path was silently broken in udco (it routed by exact inner-destination
# match against registered peer addresses and dropped everything else);
# this test guards it.
#
# Topology: stock OpenVPN --server with a host address that lives behind
# it (192.0.2.1, local on the server) and a pushed route to that subnet.
# uvpn pulls from it and must ping 192.0.2.1 — a destination that is
# NOT the peer's VPN address — through the tunnel:
#
#   client 10.96.0.2  ──tunnel──>  server 10.96.0.1 ──local──> 192.0.2.1
#
# Runs on BOTH backends (kernel DCO and udco); the bug was udco-only but
# the test is valid for both.  Runs UNPRIVILEGED (unshare -r -m -n).
#
# Usage:  bash test/run-routed-subnet-test.sh

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[routed] ERROR: cannot create user namespaces"
        exit 1
    fi
    export UVPN_TEST_UNSHARED=1
    exec unshare -r -m -n bash "$0" "$@"
fi

mount -t tmpfs tmpfs /run

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="$SCRIPT_DIR/../build"
UVPN="${UVPN_BIN:-$BUILD_DIR/uvpn}"
CERTS_DIR="$SCRIPT_DIR/certs"

source "$SCRIPT_DIR/lib-openvpn.sh"
OPENVPN_BIN="$(openvpn_pick "${OPENVPN_BIN:-}" || true)"

LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
if [ -d "$LIBDCO_BUILD" ]; then
    export LD_LIBRARY_PATH="$LIBDCO_BUILD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

SRV_NS="uvpn-rtsrv"
CLI_NS="uvpn-rtcli"
VPN_PORT=1194
CONNECT_TIMEOUT=30

SRV_TRANSPORT=192.168.93.1
CLI_TRANSPORT=192.168.93.2
SRV_VPN=10.96.0.1
CLI_VPN=10.96.0.2
BEHIND=192.0.2.1            # a host living behind the server
BEHIND_NET="192.0.2.0 255.255.255.0"

SRV_LOG="/tmp/uvpn-routed-srv-$$.log"
CLI_LOG="/tmp/uvpn-routed-cli-$$.log"
SRV_PID=""
CLI_PID=""

cleanup() {
    local rc=$?

    [ -n "$CLI_PID" ] && kill "$CLI_PID" 2>/dev/null || true
    [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null || true
    sleep 0.3
    ip netns del "$SRV_NS" 2>/dev/null || true
    ip netns del "$CLI_NS" 2>/dev/null || true
    if [ $rc -eq 0 ]; then
        echo "[routed] ✓ PASSED"
    else
        echo "[routed] ✗ FAILED (exit code $rc)"
        echo; echo "=== server log ==="; tail -20 "$SRV_LOG" 2>/dev/null || true
        echo; echo "=== uvpn log ==="; tail -20 "$CLI_LOG" 2>/dev/null || true
    fi
    rm -f "$SRV_LOG" "$CLI_LOG"
    exit $rc
}
trap cleanup EXIT

[ -x "$UVPN" ] || { echo "[routed] ERROR: $UVPN not found"; exit 1; }
[ -n "$OPENVPN_BIN" ] || { echo "[routed] ERROR: no stock OpenVPN >= 2.7.0"; exit 1; }
[ -c /dev/net/tun ] || { echo "[routed] ERROR: /dev/net/tun missing"; exit 1; }
[ -f "$CERTS_DIR/nodeA.crt" ] || bash "$SCRIPT_DIR/gen-certs.sh"

echo "[routed] Using $("$OPENVPN_BIN" --version | head -1 | awk '{print $1, $2}')"

# --- namespaces ------------------------------------------------------ #
ip netns add "$SRV_NS"; ip netns add "$CLI_NS"
ip link add vethS type veth peer name vethC
ip link set vethS netns "$SRV_NS"; ip link set vethC netns "$CLI_NS"
ip netns exec "$SRV_NS" ip addr add "$SRV_TRANSPORT/24" dev vethS
ip netns exec "$SRV_NS" ip link set vethS up
ip netns exec "$SRV_NS" ip link set lo up
ip netns exec "$CLI_NS" ip addr add "$CLI_TRANSPORT/24" dev vethC
ip netns exec "$CLI_NS" ip link set vethC up
ip netns exec "$CLI_NS" ip link set lo up
# the host that lives behind the server (local on the server, reachable
# only by routing through it)
ip netns exec "$SRV_NS" ip addr add "$BEHIND/32" dev lo

# --- stock server: pushes a route to the behind-the-server subnet ---- #
echo "[routed] Starting openvpn --server (pushes route $BEHIND_NET)..."
ip netns exec "$SRV_NS" "$OPENVPN_BIN" \
    --dev tun0 --dev-type tun \
    --proto udp --lport "$VPN_PORT" \
    --server 10.96.0.0 255.255.255.0 \
    --topology subnet \
    --dh none \
    --cert "$CERTS_DIR/nodeB.crt" \
    --key  "$CERTS_DIR/nodeB.key" \
    --peer-fingerprint "$(sed 's/^SHA256://' "$CERTS_DIR/nodeA.fp")" \
    --tls-crypt "$CERTS_DIR/tc.key" \
    --data-ciphers AES-256-GCM \
    --push "route $BEHIND_NET" \
    --keepalive 2 10 \
    --disable-dco \
    --verb 3 \
    >>"$SRV_LOG" 2>&1 &
SRV_PID=$!

# --- uvpn (pulling) ------------------------------------------------- #
echo "[routed] Starting uvpn (pulling)..."
ip netns exec "$CLI_NS" "$UVPN" \
    --port "$VPN_PORT" --dev tun0 \
    --remote "$SRV_TRANSPORT" "$VPN_PORT" \
    --tls-crypt "$CERTS_DIR/tc.key" \
    --cert "$CERTS_DIR/nodeA.crt" --key "$CERTS_DIR/nodeA.key" \
    --peer-fingerprint "$(cat "$CERTS_DIR/nodeB.fp")" \
    --keepalive 2 10 --reneg-sec 0 \
    >>"$CLI_LOG" 2>&1 &
CLI_PID=$!

# --- wait for the tunnel (ping the gateway, a peer address) ---------- #
echo "[routed] Waiting for the tunnel..."
up=0
deadline=$(( $(date +%s) + CONNECT_TIMEOUT ))
while [ "$(date +%s)" -lt "$deadline" ]; do
    ip netns exec "$CLI_NS" ping -c1 -W1 "$SRV_VPN" >/dev/null 2>&1 && { up=1; break; }
    sleep 1
done
[ "$up" = 1 ] || { echo "[routed] ERROR: tunnel did not come up (gateway unreachable)"; exit 1; }
echo "[routed] Tunnel up; gateway $SRV_VPN reachable."

# uvpn must have installed the pushed route
# grep -q exits at the first match, so a producer still writing dies of SIGPIPE
# and pipefail fails the check; capture the output first, then grep it.
routes=$(ip netns exec "$CLI_NS" ip route show || true)
grep -q "192.0.2.0/24" <<<"$routes" \
    || { echo "[routed] ERROR: pushed route 192.0.2.0/24 not installed on the client"; exit 1; }

# --- the actual test: reach a host BEHIND the server ----------------- #
echo "[routed] Pinging $BEHIND (behind the server, not the peer address)..."
ip netns exec "$CLI_NS" ping -c3 -W2 -i0.3 "$BEHIND" >/dev/null 2>&1 \
    || { echo "[routed] ERROR: $BEHIND unreachable — routed traffic not forwarded through the tunnel"; exit 1; }
echo "[routed] Reached $BEHIND through the tunnel — routed forwarding works."