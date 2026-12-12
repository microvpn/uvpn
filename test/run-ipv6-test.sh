#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-ipv6-test.sh — uvpn IPv6-only (no IPv4 anywhere)
#
# Topology: two uvpn nodes on a veth pair with an IPv6-only (ULA)
# transport segment — there is NO IPv4 address on any interface.  Node A
# initiates to node B via an IPv6 literal <peer> remote.  Each node announces
# only an IPv6 VPN address in-band (IV_IPV6, --ifconfig-ipv6), so the
# peer installs a /128 host route and the kernel DCO inner-IP map for
# IPv6.  This exercises IPv6 as a first-class, standalone transport and
# data-plane family.
#
#   [uvpn-v6a] transport fd00:0:0:1::1  VPN fd00:0:0:9::1
#   [uvpn-v6b] transport fd00:0:0:1::2  VPN fd00:0:0:9::2
#
# Checks performed:
#   1. the tunnel comes up over the IPv6-only transport ("[addr]:port")
#   2. the /128 IPv6 host routes are learned in-band, both nodes
#   3. data plane works for the IPv6 VPN IPs, both directions
#
# Runs UNPRIVILEGED, like the other tests (unshare -r -m -n).
#
# Usage:  bash test/run-ipv6-test.sh

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[ipv6] ERROR: cannot create user namespaces (unshare -r -m -n failed)"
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

A_NS="uvpn-v6a"
B_NS="uvpn-v6b"
VPN_PORT=1194
CONNECT_TIMEOUT=30

A_XPORT=fd00:0:0:1::1
B_XPORT=fd00:0:0:1::2
A_VPN6=fd00:0:0:9::1;  B_VPN6=fd00:0:0:9::2

A_LOG="/tmp/uvpn-ipv6-a-$$.log"
B_LOG="/tmp/uvpn-ipv6-b-$$.log"
A_PID=""
B_PID=""
A_CONF="/tmp/uvpn-ipv6-a-$$.conf"
B_CONF="/tmp/uvpn-ipv6-b-$$.conf"

cleanup() {
    local rc=$?
    [ -n "$A_PID" ] && kill "$A_PID" 2>/dev/null || true
    [ -n "$B_PID" ] && kill "$B_PID" 2>/dev/null || true
    sleep 0.3
    ip netns del "$A_NS" 2>/dev/null || true
    ip netns del "$B_NS" 2>/dev/null || true
    if [ $rc -eq 0 ]; then
        echo "[ipv6] ✓ PASSED"
    else
        echo "[ipv6] ✗ FAILED (exit code $rc)"
        echo; echo "=== node A log ==="; cat "$A_LOG" 2>/dev/null || echo "  (empty)"
        echo; echo "=== node B log ==="; cat "$B_LOG" 2>/dev/null || echo "  (empty)"
    fi
    rm -f "$A_LOG" "$B_LOG" "$A_CONF" "$B_CONF"
    exit $rc
}
trap cleanup EXIT

check_prereqs() {
    local ok=1
    [ -x "$UVPN" ] || { echo "[ipv6] ERROR: $UVPN not found — run 'ninja -C build' first"; ok=0; }
    for cmd in ip ping; do
        command -v "$cmd" >/dev/null 2>&1 || { echo "[ipv6] ERROR: '$cmd' not found"; ok=0; }
    done
    [ -c /dev/net/tun ] || { echo "[ipv6] ERROR: /dev/net/tun not available"; ok=0; }
    [ "$ok" -eq 1 ]
}

ensure_certs() {
    if [ ! -f "$CERTS_DIR/nodeA.crt" ] || [ ! -f "$CERTS_DIR/tc.key" ]; then
        echo "[ipv6] Generating test credentials..."
        bash "$SCRIPT_DIR/gen-certs.sh"
    else
        echo "[ipv6] Using existing credentials in $CERTS_DIR/"
    fi
}

setup_namespaces() {
    echo "[ipv6] Setting up IPv6 network namespaces..."
    ip netns del "$A_NS" 2>/dev/null || true
    ip netns del "$B_NS" 2>/dev/null || true
    ip netns add "$A_NS"
    ip netns add "$B_NS"
    # disable DAD so the ULA transport addresses are usable immediately
    for ns in "$A_NS" "$B_NS"; do
        ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.accept_dad=0 \
                                       net.ipv6.conf.default.accept_dad=0 >/dev/null
    done
    ip link add vethA netns "$A_NS" type veth peer name vethB netns "$B_NS"
    ip -n "$A_NS" addr add "$A_XPORT/64" dev vethA nodad
    ip -n "$A_NS" link set vethA up; ip -n "$A_NS" link set lo up
    ip -n "$B_NS" addr add "$B_XPORT/64" dev vethB nodad
    ip -n "$B_NS" link set vethB up; ip -n "$B_NS" link set lo up
    sleep 0.5
    ip netns exec "$A_NS" ping -6 -c1 -W2 "$B_XPORT" >/dev/null 2>&1 \
        || { echo "[ipv6] ERROR: IPv6 transport link failed"; return 1; }
    echo "[ipv6] IPv6 transport link OK."
}

# start_node <ns> <vpn6> <remote-xport|-> <cert-node> <peer-fp-node> <log> <conf>
# The other node is a <peer> (config file only); the rest stays on the CLI.
start_node() {
    local ns=$1 v6=$2 raddr=$3 node=$4 fp=$5 log=$6 conf=$7
    {
        echo "<peer>"
        echo "name node-$fp"
        echo "peer-fingerprint $(cat "$CERTS_DIR/node$fp.fp")"
        [ "$raddr" != "-" ] && echo "remote $raddr $VPN_PORT"
        echo "</peer>"
    } > "$conf"
    chmod 600 "$conf"
    ip netns exec "$ns" "$UVPN" \
        --config "$conf" \
        --port "$VPN_PORT" --dev tun0 \
        --ifconfig-ipv6 "$v6" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --cert "$CERTS_DIR/node$node.crt" \
        --key  "$CERTS_DIR/node$node.key" \
        --keepalive 2 10 \
        >>"$log" 2>&1 &
}

start_both() {
    echo "[ipv6] Starting both nodes (A initiates to B over IPv6-only)..."
    start_node "$A_NS" "$A_VPN6" "$B_XPORT" A B "$A_LOG" "$A_CONF"; A_PID=$!
    start_node "$B_NS" "$B_VPN6" "-"       B A "$B_LOG" "$B_CONF"; B_PID=$!
    echo "[ipv6] PIDs: A=$A_PID B=$B_PID"
}

both_alive() {
    kill -0 "$A_PID" 2>/dev/null || { echo "[ipv6] ERROR: node A died"; return 1; }
    kill -0 "$B_PID" 2>/dev/null || { echo "[ipv6] ERROR: node B died"; return 1; }
}

wait_for_tunnel() {
    echo "[ipv6] Waiting for the tunnel (up to ${CONNECT_TIMEOUT}s)..."
    local start=$SECONDS
    while [ $((SECONDS - start)) -lt "$CONNECT_TIMEOUT" ]; do
        both_alive || return 1
        if ip netns exec "$A_NS" ping -6 -c1 -W1 "$B_VPN6" >/dev/null 2>&1; then
            echo "[ipv6] Tunnel up after $((SECONDS - start))s."
            return 0
        fi
        sleep 1
    done
    echo "[ipv6] ERROR: timeout waiting for the tunnel"
    return 1
}

# Poll for a /128 host route on <ns> to <addr> (the in-band route is
# installed right as the session goes ACTIVE, so allow a brief window).
wait_route() {
    local ns=$1 addr=$2 start=$SECONDS
    while [ $((SECONDS - start)) -lt 5 ]; do
        # grep -q exits at the first match, so a producer still writing dies of SIGPIPE
        # and pipefail fails the check; capture the output first, then grep it.
        routes=$(ip netns exec "$ns" ip -6 route show dev tun0 || true)
        grep -q "^$addr " <<<"$routes" \
            && return 0
        sleep 1
    done
    return 1
}

route_checks() {
    echo
    echo "[ipv6] --- Host route check (learned in-band) ---"
    wait_route "$A_NS" "$B_VPN6" \
        || { echo "[ipv6] ERROR: A missing /128 route to $B_VPN6"; return 1; }
    wait_route "$B_NS" "$A_VPN6" \
        || { echo "[ipv6] ERROR: B missing /128 route to $A_VPN6"; return 1; }
    # Sanity: there must be no IPv4 anywhere in this IPv6-only setup
    addrs=$(ip netns exec "$A_NS" ip -4 addr show dev tun0 || true)
    if grep -q "inet " <<<"$addrs"; then
        echo "[ipv6] ERROR: unexpected IPv4 address on tun0 (should be v6-only)"
        return 1
    fi
    echo "[ipv6] /128 host routes present; no IPv4 on the tun (v6-only)."
}

data_plane() {
    echo
    echo "[ipv6] --- Data plane over the IPv6-only transport ---"
    echo "[ipv6] IPv6 VPN: A->B ($B_VPN6) and B->A ($A_VPN6)"
    ip netns exec "$A_NS" ping -6 -c3 -W3 -i0.3 "$B_VPN6" >/dev/null
    ip netns exec "$B_NS" ping -6 -c3 -W3 -i0.3 "$A_VPN6" >/dev/null
    echo "[ipv6] Data plane OK over IPv6."
}

echo "=================================================="
echo " uvpn IPv6 test (IPv6 transport + dual-stack VPN)"
echo "=================================================="
echo

check_prereqs
ensure_certs
setup_namespaces
start_both
wait_for_tunnel
route_checks
data_plane
