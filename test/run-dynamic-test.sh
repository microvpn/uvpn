#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-dynamic-test.sh — add/remove pulled servers at RUNTIME (SIGHUP reload)
# without disturbing the links that stay.
#
# Topology mirrors run-multi-server-test.sh: one uvpn client with a
# dedicated veth link to each of two stock OpenVPN --server instances.  But
# uvpn starts connected to S1 only, driven by a CONFIG FILE we rewrite live
# (one <pull> block per server):
#
#   1. start: config lists S1 only            -> S1 tunnel up
#   2. rewrite to add S2, SIGHUP              -> S2 comes up, S1 NEVER bounces
#      (and to change data-ciphers            -> S2 runs on the new one, S1
#                                                keeps its own over a rekey)
#   3. rewrite to drop S1 (S2 only), SIGHUP   -> S1 torn down, S2 keeps running
#
# The no-disturbance guarantee is checked by counting "data channel active"
# (must be exactly 2 after the add: S1's original + S2's new, i.e. S1 was not
# re-activated) and by pinging S1 continuously across the reload.
#
# Runs UNPRIVILEGED (unshare -r -m -n).  Usage: bash test/run-dynamic-test.sh

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[dyn] ERROR: cannot create user namespaces"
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
OPENVPN_BIN2="$(openvpn_pick "${OPENVPN_BIN2:-}" || true)"

LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
[ -d "$LIBDCO_BUILD" ] && export LD_LIBRARY_PATH="$LIBDCO_BUILD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

S1_NS="uvpn-dy1"; S2_NS="uvpn-dy2"; CLI_NS="uvpn-dyc"
VPN_PORT=1194
TIMEOUT=30

S1_TRANSPORT=192.168.95.1; C1_TRANSPORT=192.168.95.2
S2_TRANSPORT=192.168.94.1; C2_TRANSPORT=192.168.94.2
S1_VPN=10.95.0.1; S2_VPN=10.94.0.1

CONF="/tmp/uvpn-dyn-$$.conf"
S1_LOG="/tmp/uvpn-dyn-s1-$$.log"; S2_LOG="/tmp/uvpn-dyn-s2-$$.log"
CLI_LOG="/tmp/uvpn-dyn-cli-$$.log"
S1_PID=""; S2_PID=""; CLI_PID=""

cleanup() {
    local rc=$?
    [ -n "$CLI_PID" ] && kill "$CLI_PID" 2>/dev/null || true
    [ -n "$S1_PID" ] && kill "$S1_PID" 2>/dev/null || true
    [ -n "$S2_PID" ] && kill "$S2_PID" 2>/dev/null || true
    sleep 0.3
    ip netns del "$S1_NS" 2>/dev/null || true
    ip netns del "$S2_NS" 2>/dev/null || true
    ip netns del "$CLI_NS" 2>/dev/null || true
    if [ $rc -eq 0 ]; then
        echo "[dyn] ✓ PASSED"
    else
        echo "[dyn] ✗ FAILED (rc=$rc)"
        echo "=== client log ==="; cat "$CLI_LOG" 2>/dev/null | tail -50
    fi
    rm -f "$CONF" "$S1_LOG" "$S2_LOG" "$CLI_LOG"
    exit $rc
}
trap cleanup EXIT

[ -x "$UVPN" ] || { echo "[dyn] build first: ninja -C build"; exit 1; }
[ -n "$OPENVPN_BIN" ] && [ -n "$OPENVPN_BIN2" ] || { echo "[dyn] need stock OpenVPN >= 2.7.0"; exit 1; }
[ -c /dev/net/tun ] || { echo "[dyn] /dev/net/tun missing"; exit 1; }
[ -f "$CERTS_DIR/nodeA.crt" ] || bash "$SCRIPT_DIR/gen-certs.sh"

# ------------------------------------------------------------------ #
setup_namespaces() {
    echo "[dyn] setting up namespaces..."
    for ns in "$S1_NS" "$S2_NS" "$CLI_NS"; do
        ip netns del "$ns" 2>/dev/null || true
        ip netns add "$ns"; ip netns exec "$ns" ip link set lo up
    done
    ip link add veth1s type veth peer name veth1c
    ip link set veth1s netns "$S1_NS"; ip link set veth1c netns "$CLI_NS"
    ip netns exec "$S1_NS" ip addr add "$S1_TRANSPORT/24" dev veth1s
    ip netns exec "$S1_NS" ip link set veth1s up
    ip netns exec "$CLI_NS" ip addr add "$C1_TRANSPORT/24" dev veth1c
    ip netns exec "$CLI_NS" ip link set veth1c up
    ip link add veth2s type veth peer name veth2c
    ip link set veth2s netns "$S2_NS"; ip link set veth2c netns "$CLI_NS"
    ip netns exec "$S2_NS" ip addr add "$S2_TRANSPORT/24" dev veth2s
    ip netns exec "$S2_NS" ip link set veth2s up
    ip netns exec "$CLI_NS" ip addr add "$C2_TRANSPORT/24" dev veth2c
    ip netns exec "$CLI_NS" ip link set veth2c up
}

# start_server <bin> <ns> <net> <cert-node> <log>
start_server() {
    ip netns exec "$2" "$1" \
        --dev tun0 --dev-type tun --proto udp --lport "$VPN_PORT" \
        --server "$3" 255.255.255.0 --topology subnet --dh none \
        --cert "$CERTS_DIR/node$4.crt" --key "$CERTS_DIR/node$4.key" \
        --peer-fingerprint "$(sed 's/^SHA256://' "$CERTS_DIR/nodeA.fp")" \
        --tls-crypt "$CERTS_DIR/tc.key" --data-ciphers AES-256-GCM:CHACHA20-POLY1305 \
        --keepalive 2 10 --reneg-sec 10 --disable-dco --verb 3 \
        >>"$5" 2>&1 &
}

CIPHERS=AES-256-GCM             # uvpn's data-ciphers

# write_config <servers...>  (each s1 or s2): one named <pull> block per
# server (several bare remotes would be failover addresses of ONE server)
write_config() {
    {
        echo "dev tun0"; echo "port $VPN_PORT"
        echo "keepalive 2 10"; echo "reneg-sec 0"
        echo "data-ciphers $CIPHERS"
        echo "tls-crypt $CERTS_DIR/tc.key"
        echo "cert $CERTS_DIR/nodeA.crt"; echo "key $CERTS_DIR/nodeA.key"
        # both server certs are trusted globally; each server matches one
        echo "peer-fingerprint $(cat "$CERTS_DIR/nodeB.fp")"
        echo "peer-fingerprint $(cat "$CERTS_DIR/nodeC.fp")"
        local s h
        for s in "$@"; do
            case $s in s1) h=$S1_TRANSPORT ;; s2) h=$S2_TRANSPORT ;; esac
            printf '<pull>\nname %s\nremote %s %s\n</pull>\n' "$s" "$h" "$VPN_PORT"
        done
    } > "$CONF"
}

ping_t() { ip netns exec "$1" ping -c"${3:-1}" -W2 -i0.3 "$2" >/dev/null 2>&1; }

active_count() { grep -c 'data channel active' "$CLI_LOG" || true; }

wait_ping() { # <ns> <ip> <timeout>
    local t=$SECONDS
    while ! ping_t "$1" "$2"; do
        [ $((SECONDS - t)) -ge "${3:-$TIMEOUT}" ] && return 1
        sleep 1
    done
}

# ------------------------------------------------------------------ #
echo "========================================================"
echo " uvpn dynamic add/remove (SIGHUP reload) test"
echo "========================================================"
setup_namespaces
ip netns exec "$S1_NS" ip addr add 10.95.0.1/32 dev lo 2>/dev/null || true
echo "[dyn] S1: $("$OPENVPN_BIN" --version | head -1)"
start_server "$OPENVPN_BIN"  "$S1_NS" 10.95.0.0 B "$S1_LOG"; S1_PID=$!
start_server "$OPENVPN_BIN2" "$S2_NS" 10.94.0.0 C "$S2_LOG"; S2_PID=$!

# --- 1. start with S1 only ---
echo "[dyn] --- phase 1: start with S1 only ---"
write_config s1
ip netns exec "$CLI_NS" "$UVPN" --config "$CONF" >>"$CLI_LOG" 2>&1 &
CLI_PID=$!
wait_ping "$CLI_NS" "$S1_VPN" || { echo "[dyn] ERROR: S1 never came up"; exit 1; }
echo "[dyn] S1 up; data-channel activations so far: $(active_count)"
[ "$(active_count)" -eq 1 ] || { echo "[dyn] ERROR: expected 1 activation"; exit 1; }

# --- 2. add S2 at runtime; S1 must not bounce ---
echo "[dyn] --- phase 2: add S2 via SIGHUP ---"
CIPHERS=CHACHA20-POLY1305
write_config s1 s2
kill -HUP "$CLI_PID"
wait_ping "$CLI_NS" "$S2_VPN" || { echo "[dyn] ERROR: S2 did not come up after reload"; exit 1; }
ping_t "$CLI_NS" "$S1_VPN" 3 || { echo "[dyn] ERROR: S1 broke when S2 was added"; exit 1; }
n=$(active_count)
[ "$n" -eq 2 ] || { echo "[dyn] ERROR: S1 bounced (activations=$n, expected 2)"; exit 1; }
grep -q "data keys from TLS-EKM, $CIPHERS" "$CLI_LOG" || { echo "[dyn] ERROR: S2 was not dialed with the reloaded data-ciphers"; exit 1; }
grep -q "reload: added" "$CLI_LOG" || { echo "[dyn] ERROR: no 'reload: added' log"; exit 1; }
grep -q "reload: removing" "$CLI_LOG" && { echo "[dyn] ERROR: unexpected removal during add"; exit 1; }
# S1 rekeys (the server's reneg-sec: it refuses a client's for the first
# minute) on the cipher it has, not on the reloaded list
s1_rekeyed() { sed '1,/reload: applied/d' "$CLI_LOG" | grep "s1: .*rekey complete" >/dev/null; }
t=$SECONDS
until s1_rekeyed; do
    [ $((SECONDS - t)) -ge "$TIMEOUT" ] && { echo "[dyn] ERROR: S1 did not rekey after the reload"; exit 1; }
    sleep 1
done
if grep "s1: data keys from TLS-EKM" "$CLI_LOG" | grep -v AES-256-GCM >/dev/null; then
    echo "[dyn] ERROR: S1's rekey changed its cipher"; exit 1
fi
ping_t "$CLI_NS" "$S1_VPN" 3 || { echo "[dyn] ERROR: S1 broke on its rekey"; exit 1; }
[ "$(active_count)" -eq 2 ] || { echo "[dyn] ERROR: a session bounced over the rekey"; exit 1; }
echo "[dyn] S2 added; S1 still up and never re-activated (activations=$n)."

# --- 3. remove S1 at runtime; S2 must keep running ---
echo "[dyn] --- phase 3: remove S1 via SIGHUP ---"
write_config s2
kill -HUP "$CLI_PID"
t=$SECONDS
while ping_t "$CLI_NS" "$S1_VPN"; do
    [ $((SECONDS - t)) -ge "$TIMEOUT" ] && { echo "[dyn] ERROR: S1 still reachable after removal"; exit 1; }
    sleep 1
done
ping_t "$CLI_NS" "$S2_VPN" 3 || { echo "[dyn] ERROR: S2 broke when S1 was removed"; exit 1; }
grep -q "reload: removing" "$CLI_LOG" || { echo "[dyn] ERROR: no 'reload: removing' log"; exit 1; }
# S1's pushed address must be gone from the shared tun0
if ip netns exec "$CLI_NS" ip -4 addr show dev tun0 | grep "inet 10.95.0.2" >/dev/null; then
    echo "[dyn] ERROR: S1's pulled address still on tun0"; exit 1
fi
echo "[dyn] S1 removed (address withdrawn, unreachable); S2 unaffected."
