#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-redirect-test.sh — redirect-gateway flag parsing (per-family)
#
# OpenVPN's redirect-gateway takes optional flags: by default it redirects
# the IPv4 default route only; "!ipv4" drops IPv4, "ipv6" adds IPv6.  uvpn
# must honour them rather than treating any redirect-gateway as "everything".
#
# A dual-stack stock --server (--server + --server-ipv6) assigns the client
# both a v4 and a v6 VPN address, and pushes a redirect-gateway variant.
# uvpn (pulling) logs the parsed decision
#   "... redirect-gateway via <dev> (ipv4=<0|1> ipv6=<0|1> ...)"
# (the standalone daemon reports it and otherwise leaves the host's default
# route alone), which this test asserts for each variant:
#
#   redirect-gateway            -> ipv4=1 ipv6=0   (default: IPv4 only)
#   redirect-gateway !ipv4 ipv6 -> ipv4=0 ipv6=1   (IPv6 only)
#   redirect-gateway ipv6       -> ipv4=1 ipv6=1   (both)
#
# Runs UNPRIVILEGED (unshare -r -m -n).  Both backends (the parse is
# backend-independent).
#
# Usage:  bash test/run-redirect-test.sh

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[redirect] ERROR: cannot create user namespaces"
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

SRV_NS="uvpn-rgsrv"
CLI_NS="uvpn-rgcli"
VPN_PORT=1194
CONNECT_TIMEOUT=30
SRV_TRANSPORT=192.168.92.1
CLI_TRANSPORT=192.168.92.2
SRV_VPN=10.92.0.1

SRV_LOG="/tmp/uvpn-rg-srv-$$.log"
CLI_LOG="/tmp/uvpn-rg-cli-$$.log"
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
        echo "[redirect] ✓ PASSED"
    else
        echo "[redirect] ✗ FAILED (exit code $rc)"
        echo; echo "=== server log ==="; tail -15 "$SRV_LOG" 2>/dev/null || true
        echo; echo "=== uvpn log ==="; tail -20 "$CLI_LOG" 2>/dev/null || true
    fi
    rm -f "$SRV_LOG" "$CLI_LOG"
    exit $rc
}
trap cleanup EXIT

[ -x "$UVPN" ] || { echo "[redirect] ERROR: $UVPN not found"; exit 1; }
[ -n "$OPENVPN_BIN" ] || { echo "[redirect] ERROR: no stock OpenVPN >= 2.7.0"; exit 1; }
[ -c /dev/net/tun ] || { echo "[redirect] ERROR: /dev/net/tun missing"; exit 1; }
[ -f "$CERTS_DIR/nodeA.crt" ] || bash "$SCRIPT_DIR/gen-certs.sh"

echo "[redirect] Using $("$OPENVPN_BIN" --version | head -1 | awk '{print $1, $2}')"

setup_ns() {
    ip netns del "$SRV_NS" 2>/dev/null || true
    ip netns del "$CLI_NS" 2>/dev/null || true
    ip netns add "$SRV_NS"; ip netns add "$CLI_NS"
    ip link add vethS type veth peer name vethC
    ip link set vethS netns "$SRV_NS"; ip link set vethC netns "$CLI_NS"
    ip netns exec "$SRV_NS" ip addr add "$SRV_TRANSPORT/24" dev vethS
    ip netns exec "$SRV_NS" ip link set vethS up
    ip netns exec "$SRV_NS" ip link set lo up
    ip netns exec "$CLI_NS" ip addr add "$CLI_TRANSPORT/24" dev vethC
    ip netns exec "$CLI_NS" ip link set vethC up
    ip netns exec "$CLI_NS" ip link set lo up
}

# check_variant "<pushed redirect-gateway string>" <want_v4> <want_v6>
check_variant() {
    local push=$1 want4=$2 want6=$3
    : > "$SRV_LOG"; : > "$CLI_LOG"
    setup_ns

    ip netns exec "$SRV_NS" "$OPENVPN_BIN" \
        --dev tun0 --dev-type tun --proto udp --lport "$VPN_PORT" \
        --server 10.92.0.0 255.255.255.0 \
        --server-ipv6 2001:db8:92::/64 \
        --topology subnet --dh none \
        --cert "$CERTS_DIR/nodeB.crt" --key "$CERTS_DIR/nodeB.key" \
        --peer-fingerprint "$(sed 's/^SHA256://' "$CERTS_DIR/nodeA.fp")" \
        --tls-crypt "$CERTS_DIR/tc.key" --data-ciphers AES-256-GCM \
        --push "$push" \
        --keepalive 2 10 --disable-dco --verb 3 >>"$SRV_LOG" 2>&1 &
    SRV_PID=$!

    ip netns exec "$CLI_NS" "$UVPN" \
        --port "$VPN_PORT" --dev tun0 \
        --remote "$SRV_TRANSPORT" "$VPN_PORT" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --cert "$CERTS_DIR/nodeA.crt" --key "$CERTS_DIR/nodeA.key" \
        --peer-fingerprint "$(cat "$CERTS_DIR/nodeB.fp")" \
        --keepalive 2 10 --reneg-sec 0 >>"$CLI_LOG" 2>&1 &
    CLI_PID=$!

    local up=0 deadline=$(( $(date +%s) + CONNECT_TIMEOUT ))
    while [ "$(date +%s)" -lt "$deadline" ]; do
        ip netns exec "$CLI_NS" ping -c1 -W1 "$SRV_VPN" >/dev/null 2>&1 && { up=1; break; }
        sleep 1
    done
    [ "$up" = 1 ] || { echo "[redirect] ERROR: tunnel did not come up for '$push'"; return 1; }

    # the parsed decision is logged by the redirect_gateway platform op
    # (grep finds nothing in the no-redirect case — that must not trip set -e)
    local line
    line=$(grep -o "redirect-gateway via [^ ]* (ipv4=[01] ipv6=[01]" "$CLI_LOG" | tail -1 || true)
    if [ "$want4$want6" = "00" ]; then
        # nothing to redirect: the op must NOT have been called
        [ -z "$line" ] \
            || { echo "[redirect] '$push': expected no redirect, got '$line'"; return 1; }
        echo "[redirect] '$push' -> not redirected (as expected)"
    else
        # grep -q exits at the first match, so a producer still writing dies of SIGPIPE
        # and pipefail fails the check; capture the output first, then grep it.
        grep -q "ipv4=$want4 ipv6=$want6" <<<"$line" \
            || { echo "[redirect] '$push': expected ipv4=$want4 ipv6=$want6, got '$line'"; return 1; }
        echo "[redirect] '$push' -> ipv4=$want4 ipv6=$want6"
    fi

    kill "$CLI_PID" "$SRV_PID" 2>/dev/null || true
    CLI_PID=""; SRV_PID=""
    sleep 0.5
}

check_variant "redirect-gateway"            1 0
check_variant "redirect-gateway !ipv4 ipv6" 0 1
check_variant "redirect-gateway ipv6"       1 1
check_variant "redirect-gateway !ipv4"      0 0
