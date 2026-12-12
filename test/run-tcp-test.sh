#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-tcp-test.sh — uvpn over TCP transport (two nodes)
#
# Topology: two uvpn nodes on a veth pair.  Node A initiates a TCP
# connection to node B (which listens with --proto tcp); every packet
# (control AND data) travels over the one TCP byte stream with OpenVPN's
# 2-byte length prefix.  Each node announces its VPN IPv4 in-band
# (IV_IPV4, --ifconfig), so the peer installs a /32 host route.
#
#   [uvpn-tcpa] transport 10.55.0.1  VPN 10.99.0.1   (initiator)
#   [uvpn-tcpb] transport 10.55.0.2  VPN 10.99.0.2   (listener)
#
# Checks performed:
#   1. the tunnel comes up over TCP
#   2. the /32 host routes are learned in-band, both nodes
#   3. the data plane works both directions (exercises the udco data_tx
#      path: encrypted data packets are framed onto the TCP stream)
#   4. an in-band rekey (reneg-sec) does not bounce the session
#   5. an idle-connection flood from one host is capped and reaped
#   6. crash + reconnect: killing the listener drops A's connection
#      (TCP EOF/error), and A reconnects with backoff once B is back
#
# Runs UNPRIVILEGED, like the other tests (unshare -r -m -n).
#
# Usage:  bash test/run-tcp-test.sh
#         LIBDCO_BACKEND=userspace bash test/run-tcp-test.sh   (udco)

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[tcp] ERROR: cannot create user namespaces (unshare -r -m -n failed)"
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

A_NS="uvpn-tcpa"
B_NS="uvpn-tcpb"
VPN_PORT=1194
CONNECT_TIMEOUT=30

A_XPORT=10.55.0.1
B_XPORT=10.55.0.2
A_VPN=10.99.0.1
B_VPN=10.99.0.2

A_LOG="/tmp/uvpn-tcp-a-$$.log"
B_LOG="/tmp/uvpn-tcp-b-$$.log"
A_PID=""
B_PID=""
A_CONF="/tmp/uvpn-tcp-a-$$.conf"
B_CONF="/tmp/uvpn-tcp-b-$$.conf"

cleanup() {
    local rc=$?
    [ -n "$A_PID" ] && kill "$A_PID" 2>/dev/null || true
    [ -n "$B_PID" ] && kill "$B_PID" 2>/dev/null || true
    sleep 0.3
    ip netns del "$A_NS" 2>/dev/null || true
    ip netns del "$B_NS" 2>/dev/null || true
    if [ $rc -eq 0 ]; then
        echo "[tcp] ✓ PASSED"
    else
        echo "[tcp] ✗ FAILED (exit code $rc)"
        echo; echo "=== node A log ==="; cat "$A_LOG" 2>/dev/null || echo "  (empty)"
        echo; echo "=== node B log ==="; cat "$B_LOG" 2>/dev/null || echo "  (empty)"
    fi
    rm -f "$A_LOG" "$B_LOG" "$A_CONF" "$B_CONF"
    exit $rc
}
trap cleanup EXIT

check_prereqs() {
    local ok=1
    [ -x "$UVPN" ] || { echo "[tcp] ERROR: $UVPN not found — run 'ninja -C build' first"; ok=0; }
    for cmd in ip ping; do
        command -v "$cmd" >/dev/null 2>&1 || { echo "[tcp] ERROR: '$cmd' not found"; ok=0; }
    done
    [ -c /dev/net/tun ] || { echo "[tcp] ERROR: /dev/net/tun not available"; ok=0; }
    [ "$ok" -eq 1 ]
}

ensure_certs() {
    if [ ! -f "$CERTS_DIR/nodeA.crt" ] || [ ! -f "$CERTS_DIR/tc.key" ]; then
        echo "[tcp] Generating test credentials..."
        bash "$SCRIPT_DIR/gen-certs.sh"
    else
        echo "[tcp] Using existing credentials in $CERTS_DIR/"
    fi
}

setup_namespaces() {
    echo "[tcp] Setting up network namespaces..."
    ip netns del "$A_NS" 2>/dev/null || true
    ip netns del "$B_NS" 2>/dev/null || true
    ip netns add "$A_NS"
    ip netns add "$B_NS"
    ip link add vethA netns "$A_NS" type veth peer name vethB netns "$B_NS"
    ip -n "$A_NS" addr add "$A_XPORT/24" dev vethA
    ip -n "$A_NS" link set vethA up; ip -n "$A_NS" link set lo up
    ip -n "$B_NS" addr add "$B_XPORT/24" dev vethB
    ip -n "$B_NS" link set vethB up; ip -n "$B_NS" link set lo up
    sleep 0.3
    ip netns exec "$A_NS" ping -c1 -W2 "$B_XPORT" >/dev/null 2>&1 \
        || { echo "[tcp] ERROR: transport link failed"; return 1; }
    echo "[tcp] Transport link OK."
}

# start_node <ns> <vpn4> <remote-xport|-> <cert-node> <peer-fp-node> <reneg> <log> <conf>
# The other node is a <peer> (config file only); the rest stays on the CLI.
start_node() {
    local ns=$1 v4=$2 raddr=$3 node=$4 fp=$5 reneg=$6 log=$7 conf=$8
    {
        echo "<peer>"
        echo "name node-$fp"
        echo "peer-fingerprint $(cat "$CERTS_DIR/node$fp.fp")"
        [ "$raddr" != "-" ] && echo "remote $raddr $VPN_PORT tcp"
        echo "</peer>"
    } > "$conf"
    chmod 600 "$conf"
    ip netns exec "$ns" "$UVPN" \
        --config "$conf" \
        --proto tcp \
        --port "$VPN_PORT" --dev tun0 \
        --ifconfig "$v4" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --cert "$CERTS_DIR/node$node.crt" \
        --key  "$CERTS_DIR/node$node.key" \
        --reneg-sec "$reneg" \
        --keepalive 2 10 \
        >>"$log" 2>&1 &
}

start_A() { start_node "$A_NS" "$A_VPN" "$B_XPORT" A B "${1:-0}" "$A_LOG" "$A_CONF"; A_PID=$!; }
start_B() { start_node "$B_NS" "$B_VPN" "-"        B A "${1:-0}" "$B_LOG" "$B_CONF"; B_PID=$!; }

a_alive() { kill -0 "$A_PID" 2>/dev/null || { echo "[tcp] ERROR: node A died"; return 1; }; }
b_alive() { kill -0 "$B_PID" 2>/dev/null || { echo "[tcp] ERROR: node B died"; return 1; }; }

wait_for_tunnel() {
    echo "[tcp] Waiting for the tunnel (up to ${CONNECT_TIMEOUT}s)..."
    local start=$SECONDS
    while [ $((SECONDS - start)) -lt "$CONNECT_TIMEOUT" ]; do
        a_alive || return 1; b_alive || return 1
        if ip netns exec "$A_NS" ping -c1 -W1 "$B_VPN" >/dev/null 2>&1; then
            echo "[tcp] Tunnel up after $((SECONDS - start))s."
            return 0
        fi
        sleep 1
    done
    echo "[tcp] ERROR: timeout waiting for the tunnel"
    return 1
}

wait_route() {
    local ns=$1 addr=$2 start=$SECONDS
    while [ $((SECONDS - start)) -lt 5 ]; do
        # grep -q exits at the first match, so a producer still writing dies of SIGPIPE
        # and pipefail fails the check; capture the output first, then grep it.
        routes=$(ip netns exec "$ns" ip route show dev tun0 || true)
        grep -q "^$addr " <<<"$routes" \
            && return 0
        sleep 1
    done
    return 1
}

route_checks() {
    echo
    echo "[tcp] --- Host route check (learned in-band via IV_IPV4) ---"
    wait_route "$A_NS" "$B_VPN" \
        || { echo "[tcp] ERROR: A missing /32 route to $B_VPN"; return 1; }
    wait_route "$B_NS" "$A_VPN" \
        || { echo "[tcp] ERROR: B missing /32 route to $A_VPN"; return 1; }
    echo "[tcp] /32 host routes present on both nodes."
}

data_plane() {
    echo
    echo "[tcp] --- Data plane over the TCP transport ---"
    ip netns exec "$A_NS" ping -c3 -W3 -i0.3 "$B_VPN" >/dev/null
    ip netns exec "$B_NS" ping -c3 -W3 -i0.3 "$A_VPN" >/dev/null
    echo "[tcp] Data plane OK both directions."
}

rekey_check() {
    echo
    echo "[tcp] --- In-band rekey (reneg-sec) must not bounce the session ---"
    # A runs reneg-sec 10; wait past one renegotiation and confirm the
    # data plane still works on the fresh key, over the same TCP stream.
    sleep 13
    a_alive || return 1; b_alive || return 1
    ip netns exec "$A_NS" ping -c2 -W3 -i0.3 "$B_VPN" >/dev/null \
        || { echo "[tcp] ERROR: data plane broke across rekey"; return 1; }
    grep -qi "rekey\|soft.reset\|renegoti" "$A_LOG" "$B_LOG" 2>/dev/null \
        && echo "[tcp] rekey observed in logs." || true
    echo "[tcp] Session survived the rekey."
}

# Idle-connection flood: 20 TCP connections from one host that never send
# a byte.  B must cap the unauthenticated sessions per host, reap the idle
# ones after a few seconds, and keep the live tunnel untouched.
slowloris_check() {
    echo "[tcp] Opening 20 idle TCP connections to B..."
    ip netns exec "$A_NS" python3 -c '
import socket, sys, time
socks = []
for _ in range(20):
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])))
    socks.append(s)
time.sleep(7)
' "$B_XPORT" "$VPN_PORT"
    b_alive || return 1
    grep -q 'too many unauthenticated sessions' "$B_LOG" \
        || { echo "[tcp] ERROR: idle connections were not capped per host"; return 1; }
    grep -q 'sent nothing valid, dropped' "$B_LOG" \
        || { echo "[tcp] ERROR: idle connections were not reaped"; return 1; }
    ip netns exec "$A_NS" ping -c2 -W2 -i0.3 "$B_VPN" >/dev/null \
        || { echo "[tcp] ERROR: tunnel broken by idle connections"; return 1; }
    echo "[tcp] Idle connections capped and reaped; tunnel unaffected."
}

reconnect_check() {
    echo
    echo "[tcp] --- Crash + reconnect: kill the listener, A must recover ---"
    kill "$B_PID" 2>/dev/null || true
    wait "$B_PID" 2>/dev/null || true
    B_PID=""
    sleep 2
    a_alive || { echo "[tcp] ERROR: A died when B went away"; return 1; }
    echo "[tcp] Restarting node B..."
    start_B 0
    local start=$SECONDS
    while [ $((SECONDS - start)) -lt "$CONNECT_TIMEOUT" ]; do
        a_alive || return 1; b_alive || return 1
        if ip netns exec "$A_NS" ping -c1 -W1 "$B_VPN" >/dev/null 2>&1; then
            echo "[tcp] Reconnected after $((SECONDS - start))s."
            return 0
        fi
        sleep 1
    done
    echo "[tcp] ERROR: timeout waiting for reconnect"
    return 1
}

echo "=================================================="
echo " uvpn TCP transport test (control + data over TCP)"
echo "=================================================="
echo

check_prereqs
ensure_certs
setup_namespaces
echo "[tcp] Starting both nodes (A initiates TCP to B; reneg-sec 10 on A)..."
start_A 10
start_B 0
echo "[tcp] PIDs: A=$A_PID B=$B_PID"
wait_for_tunnel
route_checks
data_plane
rekey_check
slowloris_check
reconnect_check
data_plane
