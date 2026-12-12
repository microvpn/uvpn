#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-multi-server-test.sh — uvpn connected to TWO OpenVPN servers
#
# Topology: one uvpn client namespace with a dedicated veth link to
# each of two independent stock OpenVPN --server instances (each a
# stock OpenVPN >= 2.7.0; OPENVPN_BIN / OPENVPN_BIN2 may point them at
# different builds):
#
#   [uvpn-ms1] openvpn --server 10.95.0.0/24   transport 192.168.95.1
#   [uvpn-ms2] openvpn --server 10.94.0.0/24   transport 192.168.94.1
#   [uvpn-msc] uvpn: bare remote S1, <pull> block S2
#
# Both servers assign their first client peer-id 0 and stamp it on the
# data packets they send.  Both sessions live on the ONE MP ovpn device
# (tun0): each pulled remote gets its own UDP socket, the peers are
# registered with unique local ids but rx-id 0, and the kernel tells
# them apart by (rx-id, receiving socket) — the OVPN_A_PEER_RX_ID
# kernel feature.  Each server's pushed address lands on tun0, as
# usual.
#
# Checks performed:
#   1. both tunnels up simultaneously; both servers pushed peer-id 0
#      (the collision case) and their pool addresses ended up on the
#      single tun0 — no per-remote devices exist
#   2. bidirectional data plane on both tunnels
#   3. independent rekeys: each server renegotiates its own session
#      (reneg-sec 15/18); no session may bounce
#   4. independence on failure: restarting S2 must not disturb the S1
#      tunnel; the S2 session recovers via keepalive timeout +
#      reconnect, and its pushed address is cleanly re-installed
#      (removed at teardown, added back on reconnect — no duplicates)
#
# Runs UNPRIVILEGED, like the other tests (unshare -r -m -n).
#
# Usage:  bash test/run-multi-server-test.sh

set -euo pipefail

# ------------------------------------------------------------------ #
# Privilege setup: re-exec inside an unprivileged user namespace       #
# ------------------------------------------------------------------ #

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[multi-srv] ERROR: cannot create user namespaces (unshare -r -m -n failed)"
        exit 1
    fi
    export UVPN_TEST_UNSHARED=1
    exec unshare -r -m -n bash "$0" "$@"
fi

mount -t tmpfs tmpfs /run

# ------------------------------------------------------------------ #
# Paths and constants                                                  #
# ------------------------------------------------------------------ #

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="$SCRIPT_DIR/../build"
UVPN="${UVPN_BIN:-$BUILD_DIR/uvpn}"
CERTS_DIR="$SCRIPT_DIR/certs"

source "$SCRIPT_DIR/lib-openvpn.sh"
# Both servers must be stock OpenVPN >= 2.7.0.  S1 and S2 may be
# different binaries (set OPENVPN_BIN / OPENVPN_BIN2); each defaults to
# the first available >= 2.7.0 binary.
OPENVPN_BIN="$(openvpn_pick "${OPENVPN_BIN:-}" || true)"
OPENVPN_BIN2="$(openvpn_pick "${OPENVPN_BIN2:-}" || true)"

LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
if [ -d "$LIBDCO_BUILD" ]; then
    export LD_LIBRARY_PATH="$LIBDCO_BUILD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

S1_NS="uvpn-ms1"
S2_NS="uvpn-ms2"
CLI_NS="uvpn-msc"
VPN_PORT=1194
CONNECT_TIMEOUT=30
REKEY_TIMEOUT=60
RECOVER_TIMEOUT=45

S1_TRANSPORT=192.168.95.1
S2_TRANSPORT=192.168.94.1
C1_TRANSPORT=192.168.95.2
C2_TRANSPORT=192.168.94.2

S1_VPN=10.95.0.1
S2_VPN=10.94.0.1
C1_VPN=10.95.0.2                # first pool client of S1 (tun0p0)
C2_VPN=10.94.0.2                # first pool client of S2 (tun0p1)

S1_RENEG=15
S2_RENEG=18

S1_LOG="/tmp/uvpn-msrv-s1-$$.log"
S2_LOG="/tmp/uvpn-msrv-s2-$$.log"
CLI_LOG="/tmp/uvpn-msrv-cli-$$.log"
CLI_CONF="/tmp/uvpn-msrv-cli-$$.conf"
S1_PID=""
S2_PID=""
CLI_PID=""

# ------------------------------------------------------------------ #
# Cleanup on exit                                                      #
# ------------------------------------------------------------------ #

cleanup() {
    local rc=$?

    [ -n "$CLI_PID" ] && kill "$CLI_PID" 2>/dev/null || true
    [ -n "$S1_PID" ]  && kill "$S1_PID"  2>/dev/null || true
    [ -n "$S2_PID" ]  && kill "$S2_PID"  2>/dev/null || true
    sleep 0.3

    ip netns del "$S1_NS"  2>/dev/null || true
    ip netns del "$S2_NS"  2>/dev/null || true
    ip netns del "$CLI_NS" 2>/dev/null || true

    if [ $rc -eq 0 ]; then
        echo "[multi-srv] ✓ PASSED"
    else
        echo "[multi-srv] ✗ FAILED (exit code $rc)"
        for f in "$S1_LOG" "$S2_LOG" "$CLI_LOG"; do
            echo
            echo "=== $f ==="
            cat "$f" 2>/dev/null || echo "  (empty)"
        done
    fi
    rm -f "$S1_LOG" "$S2_LOG" "$CLI_LOG" "$CLI_CONF"
    exit $rc
}
trap cleanup EXIT

# ------------------------------------------------------------------ #
# Prerequisites                                                        #
# ------------------------------------------------------------------ #

check_prereqs() {
    local ok=1

    [ -x "$UVPN" ] \
        || { echo "[multi-srv] ERROR: $UVPN not found — run 'ninja -C build' first"; ok=0; }
    [ -n "$OPENVPN_BIN" ] && [ -n "$OPENVPN_BIN2" ] \
        || { echo "[multi-srv] ERROR: need stock OpenVPN >= 2.7.0 (set OPENVPN_BIN/OPENVPN_BIN2)"; ok=0; }
    for cmd in ip ping; do
        command -v "$cmd" >/dev/null 2>&1 \
            || { echo "[multi-srv] ERROR: '$cmd' not found"; ok=0; }
    done
    [ -c /dev/net/tun ] \
        || { echo "[multi-srv] ERROR: /dev/net/tun not available"; ok=0; }

    if [ "$ok" -eq 1 ]; then
        echo "[multi-srv] S1: $("$OPENVPN_BIN" --version | head -1)"
        echo "[multi-srv] S2: $("$OPENVPN_BIN2" --version | head -1)"
    fi
}

ensure_certs() {
    if [ ! -f "$CERTS_DIR/nodeA.crt" ] || [ ! -f "$CERTS_DIR/tc.key" ]; then
        echo "[multi-srv] Generating test credentials..."
        bash "$SCRIPT_DIR/gen-certs.sh"
    else
        echo "[multi-srv] Using existing credentials in $CERTS_DIR/"
    fi
}

# ------------------------------------------------------------------ #
# Network namespaces: client with one veth link per server             #
# ------------------------------------------------------------------ #

setup_namespaces() {
    echo "[multi-srv] Setting up network namespaces..."

    for ns in "$S1_NS" "$S2_NS" "$CLI_NS"; do
        ip netns del "$ns" 2>/dev/null || true
        ip netns add "$ns"
        ip netns exec "$ns" ip link set lo up
    done

    ip link add veth1s type veth peer name veth1c
    ip link set veth1s netns "$S1_NS"
    ip link set veth1c netns "$CLI_NS"
    ip netns exec "$S1_NS"  ip addr add "$S1_TRANSPORT/24" dev veth1s
    ip netns exec "$S1_NS"  ip link set veth1s up
    ip netns exec "$CLI_NS" ip addr add "$C1_TRANSPORT/24" dev veth1c
    ip netns exec "$CLI_NS" ip link set veth1c up

    ip link add veth2s type veth peer name veth2c
    ip link set veth2s netns "$S2_NS"
    ip link set veth2c netns "$CLI_NS"
    ip netns exec "$S2_NS"  ip addr add "$S2_TRANSPORT/24" dev veth2s
    ip netns exec "$S2_NS"  ip link set veth2s up
    ip netns exec "$CLI_NS" ip addr add "$C2_TRANSPORT/24" dev veth2c
    ip netns exec "$CLI_NS" ip link set veth2c up

    ip netns exec "$CLI_NS" ping -c1 -W2 "$S1_TRANSPORT" >/dev/null 2>&1 \
        || { echo "[multi-srv] ERROR: transport to S1 failed"; return 1; }
    ip netns exec "$CLI_NS" ping -c1 -W2 "$S2_TRANSPORT" >/dev/null 2>&1 \
        || { echo "[multi-srv] ERROR: transport to S2 failed"; return 1; }
    echo "[multi-srv] Transport links OK."
}

# ------------------------------------------------------------------ #
# Start the endpoints                                                  #
# ------------------------------------------------------------------ #

# A distinct network living behind each server, so we can verify the
# data plane routes a destination to the RIGHT peer (not just to either).
S1_BEHIND_NET="198.51.100.0 255.255.255.0"; S1_BEHIND_HOST=198.51.100.1
S2_BEHIND_NET="203.0.113.0 255.255.255.0";  S2_BEHIND_HOST=203.0.113.1

# start_openvpn_server <bin> <ns> <net> <cert-node> <reneg> <logfile> <behind-net>
start_openvpn_server() {
    local bin=$1 ns=$2 net=$3 node=$4 reneg=$5 log=$6 behind=$7

    ip netns exec "$ns" "$bin" \
        --dev tun0 --dev-type tun \
        --proto udp --lport "$VPN_PORT" \
        --server "$net" 255.255.255.0 \
        --topology subnet \
        --dh none \
        --cert "$CERTS_DIR/node$node.crt" \
        --key  "$CERTS_DIR/node$node.key" \
        --peer-fingerprint "$(sed 's/^SHA256://' "$CERTS_DIR/nodeA.fp")" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --data-ciphers AES-256-GCM \
        --push "route $behind" \
        --keepalive 2 10 \
        --reneg-sec "$reneg" \
        --disable-dco \
        --verb 4 \
        >>"$log" 2>&1 &
}

start_servers() {
    # each server hosts its behind-network address locally (reachable only
    # by routing through that server)
    ip netns exec "$S1_NS" ip addr add "$S1_BEHIND_HOST/32" dev lo
    ip netns exec "$S2_NS" ip addr add "$S2_BEHIND_HOST/32" dev lo
    echo "[multi-srv] Starting S1 ($S1_VPN, cert B, reneg-sec $S1_RENEG)..."
    start_openvpn_server "$OPENVPN_BIN"  "$S1_NS" 10.95.0.0 B "$S1_RENEG" "$S1_LOG" "$S1_BEHIND_NET"
    S1_PID=$!
    echo "[multi-srv] Starting S2 ($S2_VPN, cert C, reneg-sec $S2_RENEG)..."
    start_openvpn_server "$OPENVPN_BIN2" "$S2_NS" 10.94.0.0 C "$S2_RENEG" "$S2_LOG" "$S2_BEHIND_NET"
    S2_PID=$!
    echo "[multi-srv] Server PIDs: S1=$S1_PID S2=$S2_PID"
}

start_client() {
    # S1 is the server of the bare remote; S2, a second simultaneous
    # server, needs its own <pull> block (several bare remotes would be
    # failover addresses of ONE server).  Both use the global credentials.
    printf '<pull>\nname s2\nremote %s %s\n</pull>\n' \
        "$S2_TRANSPORT" "$VPN_PORT" > "$CLI_CONF"
    chmod 600 "$CLI_CONF"
    echo "[multi-srv] Starting uvpn (servers: S1 bare remote, S2 <pull>)..."
    ip netns exec "$CLI_NS" \
        "$UVPN" \
            --config    "$CLI_CONF" \
            --port      "$VPN_PORT" \
            --dev       tun0 \
            --remote    "$S1_TRANSPORT" "$VPN_PORT" \
            --tls-crypt "$CERTS_DIR/tc.key" \
            --cert      "$CERTS_DIR/nodeA.crt" \
            --key       "$CERTS_DIR/nodeA.key" \
            --peer-fingerprint "$(cat "$CERTS_DIR/nodeB.fp")" \
            --peer-fingerprint "$(cat "$CERTS_DIR/nodeC.fp")" \
            --keepalive 2 10 \
            --reneg-sec 0 \
        >>"$CLI_LOG" 2>&1 &
    CLI_PID=$!
    echo "[multi-srv] uvpn PID: $CLI_PID"
}

# ------------------------------------------------------------------ #
# Checks                                                               #
# ------------------------------------------------------------------ #

all_alive() {
    kill -0 "$CLI_PID" 2>/dev/null || { echo "[multi-srv] ERROR: uvpn died"; return 1; }
    kill -0 "$S1_PID"  2>/dev/null || { echo "[multi-srv] ERROR: S1 died"; return 1; }
    kill -0 "$S2_PID"  2>/dev/null || { echo "[multi-srv] ERROR: S2 died"; return 1; }
}

# ping_tunnel <ns> <target> [count]
ping_tunnel() {
    ip netns exec "$1" ping -c"${3:-1}" -W2 -i0.3 "$2" >/dev/null 2>&1
}

both_tunnels_up() {
    ping_tunnel "$CLI_NS" "$S1_VPN" && ping_tunnel "$CLI_NS" "$S2_VPN"
}

wait_for_tunnels() {
    echo "[multi-srv] Waiting for both tunnels (up to ${CONNECT_TIMEOUT}s)..."
    local start=$SECONDS
    while [ $((SECONDS - start)) -lt "$CONNECT_TIMEOUT" ]; do
        all_alive || return 1
        if both_tunnels_up; then
            echo "[multi-srv] Both tunnels up after $((SECONDS - start))s."
            return 0
        fi
        sleep 1
    done
    echo "[multi-srv] ERROR: timeout waiting for the tunnels"
    return 1
}

push_checks() {
    echo
    echo "[multi-srv] --- Push / single-device checks ---"

    # Both servers assigned their first-client peer-id 0: the collision
    # the kernel rx-id attribute resolves (per-remote sockets + rx-id 0
    # on unique local peer ids, all on the one MP device).
    if ! grep -q "pull: connected: local IP $C1_VPN/24, remote IP $S1_VPN, peer-id 0 (tun0)" "$CLI_LOG" \
       || ! grep -q "pull: connected: local IP $C2_VPN/24, remote IP $S2_VPN, peer-id 0 (tun0)" "$CLI_LOG"; then
        echo "[multi-srv] ERROR: pushed options not applied as expected"
        grep 'pull:' "$CLI_LOG" || echo "  (no pull lines at all)"
        return 1
    fi
    echo "[multi-srv] Both servers pushed peer-id 0 — demuxed by rx-id + socket on one device."

    # No per-remote devices: everything lives on tun0
    if ip -n "$CLI_NS" link show tun0p0 >/dev/null 2>&1 \
       || ip -n "$CLI_NS" link show tun0p1 >/dev/null 2>&1; then
        echo "[multi-srv] ERROR: per-remote tunnel devices exist (expected only tun0)"
        return 1
    fi
    for addr in "$C1_VPN" "$C2_VPN"; do
        # grep -q exits at the first match, so a producer still writing dies of SIGPIPE
        # and pipefail fails the check; capture the output first, then grep it.
        addrs=$(ip netns exec "$CLI_NS" ip -4 addr show dev tun0 || true)
        if ! grep -q "inet $addr/24" <<<"$addrs"; then
            echo "[multi-srv] ERROR: $addr not configured on tun0"
            ip netns exec "$CLI_NS" ip -4 addr show || true
            return 1
        fi
    done
    echo "[multi-srv] Both pushed addresses on the single tun0 ($C1_VPN, $C2_VPN)."
}

data_plane_check() {
    echo
    echo "[multi-srv] --- Data plane (both tunnels, both directions) ---"
    echo "[multi-srv] ping uvpn -> S1 ($S1_VPN) and S1 -> uvpn ($C1_VPN)"
    ping_tunnel "$CLI_NS" "$S1_VPN" 3 && ping_tunnel "$S1_NS" "$C1_VPN" 3 \
        || { echo "[multi-srv] ERROR: S1 tunnel broken"; return 1; }
    echo "[multi-srv] ping uvpn -> S2 ($S2_VPN) and S2 -> uvpn ($C2_VPN)"
    ping_tunnel "$CLI_NS" "$S2_VPN" 3 && ping_tunnel "$S2_NS" "$C2_VPN" 3 \
        || { echo "[multi-srv] ERROR: S2 tunnel broken"; return 1; }
    echo "[multi-srv] Data plane OK on both tunnels."
}

# Reach a host BEHIND each server: the data plane must route each
# destination to the CORRECT peer (its own per-destination lookup, not a
# single default).  This is the multi-peer routing-table check.
routed_subnet_check() {
    echo
    echo "[multi-srv] --- Per-peer routing (networks behind each server) ---"
    routes=$(ip netns exec "$CLI_NS" ip route show || true)
    grep -q "198.51.100.0/24" <<<"$routes" \
        && grep -q "203.0.113.0/24" <<<"$routes" \
        || { echo "[multi-srv] ERROR: pushed routes not installed"; return 1; }
    ping_tunnel "$CLI_NS" "$S1_BEHIND_HOST" 3 \
        || { echo "[multi-srv] ERROR: host behind S1 ($S1_BEHIND_HOST) unreachable"; return 1; }
    echo "[multi-srv] Reached $S1_BEHIND_HOST behind S1."
    ping_tunnel "$CLI_NS" "$S2_BEHIND_HOST" 3 \
        || { echo "[multi-srv] ERROR: host behind S2 ($S2_BEHIND_HOST) unreachable"; return 1; }
    echo "[multi-srv] Reached $S2_BEHIND_HOST behind S2 — each subnet routed to its own peer."
}

# Each server renegotiates its own session on its own schedule; the
# rekey-complete log lines carry the local peer id for attribution
# (sessions are created in server order: S1 = peer 1, S2 = peer 2 —
# the LOCAL kernel handles, distinct from the pushed peer-id 0).
rekey_check() {
    echo
    echo "[multi-srv] --- Independent rekeys (S1 reneg $S1_RENEG, S2 reneg $S2_RENEG) ---"

    local start=$SECONDS
    while :; do
        all_alive || return 1
        if grep -q "peer 1 rekey complete" "$CLI_LOG" \
           && grep -q "peer 2 rekey complete" "$CLI_LOG"; then
            break
        fi
        if [ $((SECONDS - start)) -ge "$REKEY_TIMEOUT" ]; then
            echo "[multi-srv] ERROR: timeout waiting for rekeys on both tunnels"
            grep 'rekey' "$CLI_LOG" || true
            return 1
        fi
        sleep 1
    done
    echo "[multi-srv] Both sessions rekeyed after $((SECONDS - start))s."

    local ups
    ups=$(grep -c 'data channel active' "$CLI_LOG" || true)
    if [ "$ups" -ne 2 ]; then
        echo "[multi-srv] ERROR: a session bounced during the rekeys ($ups activations)"
        return 1
    fi
    both_tunnels_up || { echo "[multi-srv] ERROR: tunnels broken after rekeys"; return 1; }
    echo "[multi-srv] Rekeys independent and seamless; both tunnels OK on new keys."
}

# Restarting one server must not disturb the other tunnel.  The dead
# session is reaped by the DCO keepalive timeout, reconnects with
# backoff, and the pushed address is removed + cleanly re-installed.
independence_check() {
    echo
    echo "[multi-srv] --- Independence: restart S2, S1 must stay up ---"

    kill "$S2_PID"
    wait "$S2_PID" 2>/dev/null || true
    sleep 1
    echo "[multi-srv] Restarting S2..."
    start_openvpn_server "$OPENVPN_BIN2" "$S2_NS" 10.94.0.0 C "$S2_RENEG" "$S2_LOG" "$S2_BEHIND_NET"
    S2_PID=$!

    # S1 must work while S2's session is down
    ping_tunnel "$CLI_NS" "$S1_VPN" 2 \
        || { echo "[multi-srv] ERROR: S1 tunnel degraded by the S2 restart"; return 1; }
    echo "[multi-srv] S1 tunnel unaffected during the S2 outage."

    echo "[multi-srv] Waiting for the S2 tunnel to recover (up to ${RECOVER_TIMEOUT}s)..."
    local start=$SECONDS
    while ! ping_tunnel "$CLI_NS" "$S2_VPN"; do
        all_alive || return 1
        if [ $((SECONDS - start)) -ge "$RECOVER_TIMEOUT" ]; then
            echo "[multi-srv] ERROR: S2 tunnel never recovered"
            return 1
        fi
        sleep 1
    done
    echo "[multi-srv] S2 tunnel recovered after $((SECONDS - start))s."

    # Exactly one extra activation (the S2 reconnect), and the pushed
    # address re-installed exactly once (teardown removed the old one)
    local ups naddr
    ups=$(grep -c 'data channel active' "$CLI_LOG" || true)
    if [ "$ups" -ne 3 ]; then
        echo "[multi-srv] ERROR: unexpected activations ($ups, expected 3:" \
             "two initial + one S2 reconnect)"
        return 1
    fi
    naddr=$(ip netns exec "$CLI_NS" ip -4 addr show dev tun0 \
                | grep -c "inet $C2_VPN/24" || true)
    if [ "$naddr" -ne 1 ]; then
        echo "[multi-srv] ERROR: $C2_VPN present $naddr times on tun0 (expected 1)"
        return 1
    fi
    ping_tunnel "$CLI_NS" "$S1_VPN" 2 && ping_tunnel "$CLI_NS" "$S2_VPN" 2 \
        || { echo "[multi-srv] ERROR: tunnels broken after recovery"; return 1; }
    echo "[multi-srv] Recovery clean: address re-installed once, both tunnels OK."
}

# ------------------------------------------------------------------ #
# Main                                                                 #
# ------------------------------------------------------------------ #

echo "========================================================"
echo " uvpn multi-server test (two stock OpenVPN --server)"
echo "========================================================"
echo

check_prereqs
ensure_certs
setup_namespaces
start_servers
start_client
wait_for_tunnels
push_checks
data_plane_check
routed_subnet_check
rekey_check
independence_check
