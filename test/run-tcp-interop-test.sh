#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-tcp-interop-test.sh — interop over TCP: uvpn vs stock OpenVPN
#
# Same shape as run-interop-test.sh but the transport is TCP: stock
# OpenVPN is a p2p TLS listener with --proto tcp-server, and uvpn
# dials it over tcp as a mesh <peer>.  Every packet (control + data) rides one
# TCP stream with OpenVPN's 2-byte length prefix; this validates that
# uvpn's TCP framing is wire-compatible with stock's.
#
#   [uvpn-tcpisrv] stock openvpn  transport 192.168.96.1, VPN 10.96.0.1
#   [uvpn-tcpicli] uvpn          transport 192.168.96.2, VPN 10.96.0.2
#
# Checks: TCP handshake interop (TLS + key_method_2 over TCP), the
# stock-p2p fallbacks (p2p peer-id + static peer IP), bidirectional
# data plane, and a uvpn-initiated rekey that does not bounce the
# session.  Stock runs --disable-dco (userspace tun); uvpn runs the
# udco backend here, so the whole test works unprivileged in the
# sandbox.  On a real host, drop LIBDCO_BACKEND to use kernel DCO.
#
# Usage:  LIBDCO_BACKEND=userspace bash test/run-tcp-interop-test.sh

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[tcp-interop] ERROR: cannot create user namespaces"
        exit 1
    fi
    export UVPN_TEST_UNSHARED=1
    exec unshare -r -m -n bash "$0" "$@"
fi

mount -t tmpfs tmpfs /run

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
UVPN="${UVPN_BIN:-$SCRIPT_DIR/../build/uvpn}"
CERTS_DIR="$SCRIPT_DIR/certs"

source "$SCRIPT_DIR/lib-openvpn.sh"
OPENVPN_BIN="$(openvpn_pick "${OPENVPN_BIN:-}" || true)"

LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
if [ -d "$LIBDCO_BUILD" ]; then
    export LD_LIBRARY_PATH="$LIBDCO_BUILD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

SRV_NS="uvpn-tcpisrv"
CLI_NS="uvpn-tcpicli"
VPN_PORT=1194
CONNECT_TIMEOUT=30
REKEY_TIMEOUT=60

SRV_TRANSPORT=192.168.96.1
CLI_TRANSPORT=192.168.96.2
SRV_VPN=10.96.0.1
CLI_VPN=10.96.0.2

CLI_RENEG=12

SRV_LOG="/tmp/uvpn-tcpi-srv-$$.log"
CLI_LOG="/tmp/uvpn-tcpi-cli-$$.log"
CLI_CONF="/tmp/uvpn-tcpi-cli-$$.conf"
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
        echo "[tcp-interop] ✓ PASSED"
    else
        echo "[tcp-interop] ✗ FAILED (exit code $rc)"
        echo; echo "=== stock openvpn log ==="; cat "$SRV_LOG" 2>/dev/null || echo "  (empty)"
        echo; echo "=== uvpn log ==="; cat "$CLI_LOG" 2>/dev/null || echo "  (empty)"
    fi
    rm -f "$SRV_LOG" "$CLI_LOG" "$CLI_CONF"
    exit $rc
}
trap cleanup EXIT

check_prereqs() {
    local ok=1
    [ -x "$UVPN" ] || { echo "[tcp-interop] ERROR: $UVPN not found — run 'ninja -C build'"; ok=0; }
    [ -n "$OPENVPN_BIN" ] || { echo "[tcp-interop] ERROR: no stock OpenVPN >= 2.7.0 (set OPENVPN_BIN)"; ok=0; }
    for cmd in ip ping; do command -v "$cmd" >/dev/null 2>&1 || { echo "[tcp-interop] ERROR: '$cmd' not found"; ok=0; }; done
    [ -c /dev/net/tun ] || { echo "[tcp-interop] ERROR: /dev/net/tun not available"; ok=0; }
    [ "$ok" -eq 1 ] && echo "[tcp-interop] Using $("$OPENVPN_BIN" --version | head -1)"
}

ensure_certs() {
    if [ ! -f "$CERTS_DIR/nodeA.crt" ] || [ ! -f "$CERTS_DIR/tc.key" ]; then
        echo "[tcp-interop] Generating test credentials..."
        bash "$SCRIPT_DIR/gen-certs.sh"
    else
        echo "[tcp-interop] Using existing credentials in $CERTS_DIR/"
    fi
}

setup_namespaces() {
    echo "[tcp-interop] Setting up network namespaces..."
    ip netns del "$SRV_NS" 2>/dev/null || true
    ip netns del "$CLI_NS" 2>/dev/null || true
    ip netns add "$SRV_NS"; ip netns add "$CLI_NS"
    ip link add vethS type veth peer name vethC
    ip link set vethS netns "$SRV_NS"; ip link set vethC netns "$CLI_NS"
    ip netns exec "$SRV_NS" ip addr add "$SRV_TRANSPORT/24" dev vethS
    ip netns exec "$SRV_NS" ip link set vethS up; ip netns exec "$SRV_NS" ip link set lo up
    ip netns exec "$CLI_NS" ip addr add "$CLI_TRANSPORT/24" dev vethC
    ip netns exec "$CLI_NS" ip link set vethC up; ip netns exec "$CLI_NS" ip link set lo up
    ip netns exec "$CLI_NS" ping -c1 -W2 "$SRV_TRANSPORT" >/dev/null 2>&1 \
        || { echo "[tcp-interop] ERROR: transport link failed"; return 1; }
    echo "[tcp-interop] Transport link OK."
}

start_server() {
    echo "[tcp-interop] Starting stock openvpn (p2p tls-server over TCP)..."
    ip netns exec "$SRV_NS" "$OPENVPN_BIN" \
        --dev tun0 --dev-type tun \
        --proto tcp-server --lport "$VPN_PORT" \
        --tls-server --dh none \
        --cert "$CERTS_DIR/nodeB.crt" \
        --key  "$CERTS_DIR/nodeB.key" \
        --peer-fingerprint "$(sed 's/^SHA256://' "$CERTS_DIR/nodeA.fp")" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --ifconfig "$SRV_VPN" "$CLI_VPN" \
        --cipher AES-256-GCM --data-ciphers AES-256-GCM \
        --auth SHA256 \
        --keepalive 2 10 \
        --disable-occ \
        --disable-dco \
        --verb 4 \
        >>"$SRV_LOG" 2>&1 &
    SRV_PID=$!
    echo "[tcp-interop] stock openvpn PID: $SRV_PID"
}

start_client() {
    local reneg=$1
    # the stock node is a mesh <peer> that uvpn dials over TCP
    printf '<peer>\nname stock\npeer-fingerprint %s\nremote %s %s tcp\n</peer>\n' \
        "$(cat "$CERTS_DIR/nodeB.fp")" "$SRV_TRANSPORT" "$VPN_PORT" >"$CLI_CONF"
    chmod 600 "$CLI_CONF"
    echo "[tcp-interop] Starting uvpn (initiator over TCP, reneg-sec $reneg)..."
    ip netns exec "$CLI_NS" "$UVPN" \
        --proto     tcp \
        --port      "$VPN_PORT" \
        --dev       tun0 \
        --config    "$CLI_CONF" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --cert      "$CERTS_DIR/nodeA.crt" \
        --key       "$CERTS_DIR/nodeA.key" \
        --ifconfig  "$CLI_VPN" "$SRV_VPN" \
        --keepalive 2 10 \
        --reneg-sec "$reneg" \
        >>"$CLI_LOG" 2>&1 &
    CLI_PID=$!
    echo "[tcp-interop] uvpn PID: $CLI_PID"
}

both_alive() {
    kill -0 "$SRV_PID" 2>/dev/null || { echo "[tcp-interop] ERROR: stock openvpn died"; return 1; }
    kill -0 "$CLI_PID" 2>/dev/null || { echo "[tcp-interop] ERROR: uvpn died"; return 1; }
}

ping_both() {
    local count=$1 wait=$2
    ip netns exec "$CLI_NS" ping -c"$count" -W"$wait" -i0.3 "$SRV_VPN" >/dev/null 2>&1 \
        && ip netns exec "$SRV_NS" ping -c"$count" -W"$wait" -i0.3 "$CLI_VPN" >/dev/null 2>&1
}

wait_for_tunnel() {
    echo "[tcp-interop] Waiting for the tunnel (up to ${CONNECT_TIMEOUT}s)..."
    local start=$SECONDS
    while [ $((SECONDS - start)) -lt "$CONNECT_TIMEOUT" ]; do
        both_alive || return 1
        if ping_both 1 1; then
            echo "[tcp-interop] Tunnel up after $((SECONDS - start))s."
            return 0
        fi
        sleep 1
    done
    echo "[tcp-interop] ERROR: timeout waiting for the tunnel"
    return 1
}

handshake_checks() {
    echo
    echo "[tcp-interop] --- Handshake / fallback checks ---"
    grep -q "Initialization Sequence Completed" "$SRV_LOG" \
        || { echo "[tcp-interop] ERROR: stock never completed initialization"; return 1; }
    grep -q "data channel active" "$CLI_LOG" \
        || { echo "[tcp-interop] ERROR: uvpn never activated the data channel"; return 1; }
    grep -q "assuming stock OpenVPN p2p" "$CLI_LOG" \
        || { echo "[tcp-interop] ERROR: uvpn did not detect the stock peer (IV_ID fallback)"; return 1; }
    # grep -q exits at the first match, so a producer still writing dies of SIGPIPE
    # and pipefail fails the check; capture the output first, then grep it.
    routes=$(ip netns exec "$CLI_NS" ip route show dev tun0 || true)
    grep -q "^$SRV_VPN " <<<"$routes" \
        || { echo "[tcp-interop] ERROR: uvpn did not install the host route to $SRV_VPN"; return 1; }
    echo "[tcp-interop] Handshake interop OK over TCP (peer-id + static peer IP applied)."
}

data_plane_check() {
    echo
    echo "[tcp-interop] --- Data plane (bidirectional, over TCP) ---"
    ip netns exec "$CLI_NS" ping -c3 -W3 -i0.3 "$SRV_VPN" >/dev/null
    ip netns exec "$SRV_NS" ping -c3 -W3 -i0.3 "$CLI_VPN" >/dev/null
    echo "[tcp-interop] Data plane OK in both directions."
}

rekey_check() {
    echo
    echo "[tcp-interop] --- Rekey interop, uvpn-initiated (reneg-sec $CLI_RENEG) ---"
    local start=$SECONDS
    local ups_before
    ups_before=$(grep -c 'data channel active' "$CLI_LOG" || true)
    while :; do
        both_alive || return 1
        if [ "$(grep -c 'rekey complete' "$CLI_LOG" || true)" -ge 1 ] &&
           grep -q 'rekey: renegotiating' "$CLI_LOG"; then
            break
        fi
        [ $((SECONDS - start)) -ge "$REKEY_TIMEOUT" ] && {
            echo "[tcp-interop] ERROR: timeout waiting for uvpn-initiated rekey"; return 1; }
        sleep 1
    done
    local ups_after
    ups_after=$(grep -c 'data channel active' "$CLI_LOG" || true)
    [ "$ups_after" -eq "$ups_before" ] \
        || { echo "[tcp-interop] ERROR: session bounced during rekey ($ups_before -> $ups_after)"; return 1; }
    ping_both 2 2 || { echo "[tcp-interop] ERROR: tunnel broken after rekey"; return 1; }
    echo "[tcp-interop] Rekey interop OK over TCP: session stable, tunnel works on new keys."
}

echo "==============================================="
echo " uvpn <-> stock OpenVPN TCP interoperability"
echo "==============================================="
echo

check_prereqs
ensure_certs
setup_namespaces
start_server
start_client "$CLI_RENEG"
wait_for_tunnel
handshake_checks
data_plane_check
rekey_check
