#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-interop-test.sh — interoperability test: uvpn vs stock OpenVPN
#
# Topology: two namespaces connected by a veth pair.  Stock OpenVPN
# (assumed installed on the system) plays the "server": a p2p TLS
# listener (--tls-server without --mode server, so no push/pull), the
# configuration stock supports that matches uvpn's feature set:
#
#   [uvpn-osrv] stock openvpn   transport 192.168.97.1, VPN 10.97.0.1
#   [uvpn-ocli] uvpn           transport 192.168.97.2, VPN 10.97.0.2
#                                (initiates the connection; the stock
#                                node is a mesh <peer> it dials)
#
# Since stock announces no IV_ID / IV_IPV4, this exercises uvpn's
# interop fallbacks: the p2p DATA_V2 peer-id derived from the TLS
# exporter and the static peer VPN IP from "ifconfig LOCAL PEER".
# Addressing is configured statically and compatibly on both sides
# (stock p2p "--ifconfig local remote", mirrored on uvpn).  uvpn's
# tls-crypt key is a seed from --genkey-tls-crypt; stock gets the static
# key --tls-crypt-export prints for it.
#
# Checks performed:
#   1. handshake completes on both sides (TLS + key_method_2 interop)
#   2. bidirectional data plane: ping uvpn -> stock and stock -> uvpn
#      (kernel DCO on the uvpn side, userspace tun on the stock side)
#   3. uvpn applied the stock-p2p fallbacks (peer-id, host route)
#   4. rekey interop, uvpn-initiated: uvpn runs with the shorter
#      reneg-sec, so it starts the soft resets and stock joins.  (The
#      faster side always wins: a completed rekey resets both timers,
#      so only one direction can be observed per session.)
#   5. rekey interop, stock-initiated: uvpn is restarted with
#      reneg-sec 0 — which also exercises session takeover by a
#      restarted peer — and stock then starts the soft resets.
#   In both phases the session must never bounce and the tunnel must
#   keep working on the renegotiated keys.
#
# Runs UNPRIVILEGED, like run-test.sh: re-executes itself inside an
# unprivileged user namespace (unshare -r -m -n).  Stock OpenVPN's
# /dev/net/tun usage and the ovpn netlink family both accept
# namespace-local CAP_NET_ADMIN.
#
# Set UVPN_DATA_CIPHERS to the cipher stock is to use (default
# AES-256-GCM); stock, the TLS server, picks it from uvpn's offer.
#
# Usage:  bash test/run-interop-test.sh
#         UVPN_DATA_CIPHERS=CHACHA20-POLY1305 bash test/run-interop-test.sh

set -euo pipefail

# ------------------------------------------------------------------ #
# Privilege setup: re-exec inside an unprivileged user namespace       #
# ------------------------------------------------------------------ #

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[interop] ERROR: cannot create user namespaces (unshare -r -m -n failed)"
        exit 1
    fi
    export UVPN_TEST_UNSHARED=1
    exec unshare -r -m -n bash "$0" "$@"
fi

# Private /run so `ip netns add` never touches the host's namespace dir
mount -t tmpfs tmpfs /run

# ------------------------------------------------------------------ #
# Paths and constants                                                  #
# ------------------------------------------------------------------ #

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="$SCRIPT_DIR/../build"
UVPN="${UVPN_BIN:-$BUILD_DIR/uvpn}"
CERTS_DIR="$SCRIPT_DIR/certs"

source "$SCRIPT_DIR/lib-openvpn.sh"
# Interop must be validated against stock OpenVPN >= 2.7.0.
OPENVPN_BIN="$(openvpn_pick "${OPENVPN_BIN:-}" || true)"

LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
if [ -d "$LIBDCO_BUILD" ]; then
    export LD_LIBRARY_PATH="$LIBDCO_BUILD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

SRV_NS="uvpn-osrv"             # stock openvpn
CLI_NS="uvpn-ocli"             # uvpn
VPN_PORT=1194
CONNECT_TIMEOUT=30
REKEY_TIMEOUT=60

SRV_TRANSPORT=192.168.97.1
CLI_TRANSPORT=192.168.97.2
SRV_VPN=10.97.0.1
CLI_VPN=10.97.0.2

SRV_RENEG=20                    # stock's timer; fires only in phase 2
CIPHER="${UVPN_DATA_CIPHERS:-AES-256-GCM}"
CLI_RENEG=12                    # uvpn's timer; the faster side wins

SRV_LOG="/tmp/uvpn-interop-srv-$$.log"
CLI_LOG="/tmp/uvpn-interop-cli1-$$.log"
CLI_LOG2="/tmp/uvpn-interop-cli2-$$.log"
CLI_CONF="/tmp/uvpn-interop-cli-$$.conf"
TC_SEED="/tmp/uvpn-interop-seed-$$"
TC_PEM="/tmp/uvpn-interop-tc-$$.key"
SRV_PID=""
CLI_PID=""

# ------------------------------------------------------------------ #
# Cleanup on exit                                                      #
# ------------------------------------------------------------------ #

cleanup() {
    local rc=$?

    [ -n "$CLI_PID" ] && kill "$CLI_PID" 2>/dev/null || true
    [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null || true
    sleep 0.3

    ip netns del "$SRV_NS" 2>/dev/null || true
    ip netns del "$CLI_NS" 2>/dev/null || true

    if [ $rc -eq 0 ]; then
        echo "[interop] ✓ PASSED"
    else
        echo "[interop] ✗ FAILED (exit code $rc)"
        echo
        echo "=== stock openvpn log ==="
        cat "$SRV_LOG" 2>/dev/null || echo "  (empty)"
        echo
        echo "=== uvpn log (phase 1) ==="
        cat "$CLI_LOG" 2>/dev/null || echo "  (empty)"
        echo
        echo "=== uvpn log (phase 2) ==="
        cat "$CLI_LOG2" 2>/dev/null || echo "  (empty)"
    fi
    rm -f "$SRV_LOG" "$CLI_LOG" "$CLI_LOG2" "$CLI_CONF" "$TC_SEED" "$TC_PEM"
    exit $rc
}
trap cleanup EXIT

# ------------------------------------------------------------------ #
# Prerequisites                                                        #
# ------------------------------------------------------------------ #

check_prereqs() {
    local ok=1

    if [ ! -x "$UVPN" ]; then
        echo "[interop] ERROR: $UVPN not found — run 'ninja -C build' first"
        ok=0
    fi
    if [ -z "$OPENVPN_BIN" ]; then
        echo "[interop] ERROR: no stock OpenVPN >= 2.7.0 found (set OPENVPN_BIN)"
        ok=0
    fi
    for cmd in ip ping; do
        if ! command -v "$cmd" >/dev/null 2>&1; then
            echo "[interop] ERROR: '$cmd' not found"
            ok=0
        fi
    done
    if [ ! -c /dev/net/tun ]; then
        echo "[interop] ERROR: /dev/net/tun not available"
        ok=0
    fi

    [ "$ok" -eq 1 ] && echo "[interop] Using $("$OPENVPN_BIN" --version | head -1)"
}

ensure_certs() {
    if [ ! -f "$CERTS_DIR/nodeA.crt" ] || [ ! -f "$CERTS_DIR/tc.key" ]; then
        echo "[interop] Generating test credentials..."
        bash "$SCRIPT_DIR/gen-certs.sh"
    else
        echo "[interop] Using existing credentials in $CERTS_DIR/"
    fi
    # a fresh tls-crypt seed, and the static key it stands for
    "$UVPN" --genkey-tls-crypt | awk '/^tls-crypt /{print $2}' > "$TC_SEED"
    "$UVPN" --tls-crypt-export < "$TC_SEED" > "$TC_PEM"
    chmod 600 "$TC_SEED" "$TC_PEM"
    grep -q 'BEGIN OpenVPN Static key V1' "$TC_PEM" \
        || { echo "[interop] ERROR: --tls-crypt-export printed no static key"; return 1; }
}

# ------------------------------------------------------------------ #
# Network namespaces: two nodes, direct veth link                      #
# ------------------------------------------------------------------ #

setup_namespaces() {
    echo "[interop] Setting up network namespaces..."

    ip netns del "$SRV_NS" 2>/dev/null || true
    ip netns del "$CLI_NS" 2>/dev/null || true
    ip netns add "$SRV_NS"
    ip netns add "$CLI_NS"

    ip link add vethS type veth peer name vethC
    ip link set vethS netns "$SRV_NS"
    ip link set vethC netns "$CLI_NS"

    ip netns exec "$SRV_NS" ip addr add "$SRV_TRANSPORT/24" dev vethS
    ip netns exec "$SRV_NS" ip link set vethS up
    ip netns exec "$SRV_NS" ip link set lo up
    ip netns exec "$CLI_NS" ip addr add "$CLI_TRANSPORT/24" dev vethC
    ip netns exec "$CLI_NS" ip link set vethC up
    ip netns exec "$CLI_NS" ip link set lo up

    ip netns exec "$CLI_NS" ping -c1 -W2 "$SRV_TRANSPORT" >/dev/null 2>&1 \
        || { echo "[interop] ERROR: transport link failed"; return 1; }
    echo "[interop] Transport link OK."
}

# ------------------------------------------------------------------ #
# Start the two endpoints                                              #
# ------------------------------------------------------------------ #

# Stock OpenVPN as a p2p TLS listener ("server"):
#  - tls-server + static p2p --ifconfig (no --mode server: uvpn does
#    not implement push/pull, and in p2p mode data keys are derived
#    right after the key_method_2 exchange, as uvpn expects)
#  - tls-crypt + peer-fingerprint, matching uvpn's security model
#    (stock wants the bare hex fingerprint, without the SHA256: prefix)
#  - $CIPHER alone, which P2P NCP must pick from uvpn's IV_CIPHERS
#  - disable-occ: uvpn does not answer OCC data-channel probes
#  - disable-dco: the in-tree ovpn module speaks a different netlink
#    family than the ovpn-dco ABI 2.6 knows; force userspace tun
start_server() {
    echo "[interop] Starting stock openvpn (p2p tls-server, reneg-sec $SRV_RENEG)..."
    ip netns exec "$SRV_NS" "$OPENVPN_BIN" \
        --dev tun0 --dev-type tun \
        --proto udp --lport "$VPN_PORT" \
        --tls-server --dh none \
        --cert "$CERTS_DIR/nodeB.crt" \
        --key  "$CERTS_DIR/nodeB.key" \
        --peer-fingerprint "$(sed 's/^SHA256://' "$CERTS_DIR/nodeA.fp")" \
        --tls-crypt "$TC_PEM" \
        --ifconfig "$SRV_VPN" "$CLI_VPN" \
        --cipher "$CIPHER" --data-ciphers "$CIPHER" \
        --auth SHA256 \
        --keepalive 2 10 \
        --reneg-sec "$SRV_RENEG" \
        --disable-occ \
        --disable-dco \
        --verb 4 \
        >>"$SRV_LOG" 2>&1 &
    SRV_PID=$!
    echo "[interop] stock openvpn PID: $SRV_PID"
}

# start_client <reneg-sec> <logfile>
start_client() {
    local reneg=$1 log=$2

    # the stock node is a mesh <peer> that uvpn dials
    printf '<peer>\nname stock\npeer-fingerprint %s\nremote %s %s\n</peer>\n' \
        "$(cat "$CERTS_DIR/nodeB.fp")" "$SRV_TRANSPORT" "$VPN_PORT" >"$CLI_CONF"
    chmod 600 "$CLI_CONF"

    echo "[interop] Starting uvpn (initiator, reneg-sec $reneg)..."
    ip netns exec "$CLI_NS" \
        "$UVPN" \
            --port      "$VPN_PORT" \
            --dev       tun0 \
            --config    "$CLI_CONF" \
            --tls-crypt "$(cat "$TC_SEED")" \
            --cert      "$CERTS_DIR/nodeA.crt" \
            --key       "$CERTS_DIR/nodeA.key" \
            --ifconfig  "$CLI_VPN" "$SRV_VPN" \
            --keepalive 2 10 \
            --reneg-sec "$reneg" \
        >>"$log" 2>&1 &
    CLI_PID=$!
    echo "[interop] uvpn PID: $CLI_PID"
}

# ------------------------------------------------------------------ #
# Checks                                                               #
# ------------------------------------------------------------------ #

both_alive() {
    kill -0 "$SRV_PID" 2>/dev/null || { echo "[interop] ERROR: stock openvpn died"; return 1; }
    kill -0 "$CLI_PID" 2>/dev/null || { echo "[interop] ERROR: uvpn died"; return 1; }
}

# ping_both <count> <timeout>: uvpn -> stock and stock -> uvpn
ping_both() {
    local count=$1 wait=$2
    ip netns exec "$CLI_NS" ping -c"$count" -W"$wait" -i0.3 "$SRV_VPN" >/dev/null 2>&1 \
        && ip netns exec "$SRV_NS" ping -c"$count" -W"$wait" -i0.3 "$CLI_VPN" >/dev/null 2>&1
}

wait_for_tunnel() {
    echo "[interop] Waiting for the tunnel (up to ${CONNECT_TIMEOUT}s)..."
    local start=$SECONDS
    while [ $((SECONDS - start)) -lt "$CONNECT_TIMEOUT" ]; do
        both_alive || return 1
        if ping_both 1 1; then
            echo "[interop] Tunnel up after $((SECONDS - start))s."
            return 0
        fi
        sleep 1
    done
    echo "[interop] ERROR: timeout waiting for the tunnel"
    return 1
}

handshake_checks() {
    echo
    echo "[interop] --- Handshake / fallback checks ---"

    if ! grep -q "Initialization Sequence Completed" "$SRV_LOG"; then
        echo "[interop] ERROR: stock never completed initialization"
        return 1
    fi
    if ! grep -q "data channel active" "$CLI_LOG"; then
        echo "[interop] ERROR: uvpn never activated the data channel"
        return 1
    fi
    if ! grep -q "assuming stock OpenVPN p2p" "$CLI_LOG"; then
        echo "[interop] ERROR: uvpn did not detect the stock peer (IV_ID fallback)"
        return 1
    fi
    if ! grep -q "data keys from TLS-EKM, $CIPHER" "$CLI_LOG"; then
        echo "[interop] ERROR: uvpn did not take $CIPHER"
        grep 'data keys' "$CLI_LOG" || true
        return 1
    fi
    if ! ip netns exec "$CLI_NS" ip route show dev tun0 | grep "^$SRV_VPN " >/dev/null; then
        echo "[interop] ERROR: uvpn did not install the host route to $SRV_VPN"
        return 1
    fi
    echo "[interop] Handshake interop OK (stock-p2p peer-id + static peer IP applied)."
}

data_plane_check() {
    echo
    echo "[interop] --- Data plane (bidirectional) ---"
    echo "[interop] ping uvpn -> stock ($SRV_VPN)"
    ip netns exec "$CLI_NS" ping -c3 -W3 -i0.3 "$SRV_VPN" >/dev/null
    echo "[interop] ping stock -> uvpn ($CLI_VPN)"
    ip netns exec "$SRV_NS" ping -c3 -W3 -i0.3 "$CLI_VPN" >/dev/null
    echo "[interop] Data plane OK in both directions."
}

# wait_for_rekeys <log> <marker> <min-count> <label>
#
# Wait until <log> shows at least <min-count> 'rekey complete' lines AND
# at least one <marker> line, then verify the session never bounced
# (the 'data channel active' count must not grow during the wait) and
# that the tunnel still works on the renegotiated keys.
wait_for_rekeys() {
    local log=$1 marker=$2 min=$3 label=$4
    local start=$SECONDS count=0
    local ups_before
    ups_before=$(grep -c 'data channel active' "$log" || true)

    while :; do
        both_alive || return 1
        count=$(grep -c 'rekey complete' "$log" || true)
        if [ "$count" -ge "$min" ] && grep -q "$marker" "$log"; then
            break
        fi
        if [ $((SECONDS - start)) -ge "$REKEY_TIMEOUT" ]; then
            echo "[interop] ERROR: timeout waiting for $label rekeys" \
                 "($count/$min complete, marker '$marker':" \
                 "$(grep -c "$marker" "$log" || true))"
            return 1
        fi
        sleep 1
    done
    echo "[interop] $label rekeys observed after $((SECONDS - start))s ($count complete)."

    # Seamless: the session never bounced during the rekeys...
    local ups_after
    ups_after=$(grep -c 'data channel active' "$log" || true)
    if [ "$ups_after" -ne "$ups_before" ]; then
        echo "[interop] ERROR: session bounced during $label rekeys" \
             "($ups_before -> $ups_after activations)"
        return 1
    fi
    # ... and the tunnel still works on the renegotiated keys.
    ping_both 2 2 || { echo "[interop] ERROR: tunnel broken after $label rekeys"; return 1; }
    echo "[interop] $label rekey interop OK: session stable, tunnel works on new keys."
}

# Phase 1: uvpn has the shorter reneg-sec, so it initiates the soft
# resets and stock joins them.
rekey_uvpn_initiated_check() {
    echo
    echo "[interop] --- Rekey interop, uvpn-initiated (uvpn reneg-sec $CLI_RENEG < stock $SRV_RENEG) ---"
    wait_for_rekeys "$CLI_LOG" 'rekey: renegotiating' 2 "uvpn-initiated"
}

# Phase 2: restart uvpn with reneg-sec 0.  The restarted instance
# takes over the session on the stock side (new hard reset), and from
# then on only stock's timer runs, so stock initiates the soft resets.
rekey_stock_initiated_check() {
    echo
    echo "[interop] --- Rekey interop, stock-initiated (uvpn restarted with reneg-sec 0) ---"

    kill "$CLI_PID"
    wait "$CLI_PID" 2>/dev/null || true
    CLI_PID=""
    sleep 1

    start_client 0 "$CLI_LOG2"

    echo "[interop] Waiting for session takeover (up to ${CONNECT_TIMEOUT}s)..."
    local start=$SECONDS
    while ! ping_both 1 1; do
        both_alive || return 1
        if [ $((SECONDS - start)) -ge "$CONNECT_TIMEOUT" ]; then
            echo "[interop] ERROR: timeout waiting for session takeover"
            return 1
        fi
        sleep 1
    done
    echo "[interop] Session takeover OK after $((SECONDS - start))s."

    wait_for_rekeys "$CLI_LOG2" 'rekey: peer renegotiates' 1 "stock-initiated"

    # With reneg-sec 0 uvpn must never have initiated on its own
    if grep -q 'rekey: renegotiating' "$CLI_LOG2"; then
        echo "[interop] ERROR: uvpn initiated a rekey despite reneg-sec 0"
        return 1
    fi
}

# ------------------------------------------------------------------ #
# Main                                                                 #
# ------------------------------------------------------------------ #

echo "==============================================="
echo " uvpn <-> stock OpenVPN interoperability test"
echo "==============================================="
echo

check_prereqs
ensure_certs
setup_namespaces
start_server
start_client "$CLI_RENEG" "$CLI_LOG"
wait_for_tunnel
handshake_checks
data_plane_check
rekey_uvpn_initiated_check
rekey_stock_initiated_check
