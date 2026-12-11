#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-failover-test.sh — a profile's remotes are alternatives, as in stock
#
# Topology: one uvpn client namespace with a veth link to each of two
# stock --server instances that stand for the same service:
#
#   [uvpn-fo1] openvpn --server 10.93.0.0/24   transport 192.168.93.1
#   [uvpn-fo2] openvpn --server 10.92.0.0/24   transport 192.168.92.1
#   [uvpn-foc] uvpn, a client profile listing S1 then S2
#
# Checks performed:
#   1. S1 is down at start: uvpn gives up on it after server-poll-timeout
#      and connects to S2, and only to S2 (one session, one pushed
#      address)
#   2. S1 comes up while S2 serves: uvpn stays on S2 and opens no
#      second session
#   3. S2 goes down: uvpn notices (keepalive), moves on to S1, removes
#      S2's address and installs S1's
#   4. a reload with a config that makes the server unusable (a missing
#      tls-crypt key) keeps the session: a client of one server fails
#      closed, as at startup
#
# Set UVPN_FAILOVER_PEER=1 to give the two remotes in a <peer> block, in a
# config file with CRLF line ends (run-failover-peer-test).  There each is
# a <connection> that overrides what it inherits: its own tls-crypt over
# the peer's no-tls-crypt, and for S2 its own ca over the peer's
# fingerprint, which is S1's only.
#
# Runs UNPRIVILEGED, like the other tests (unshare -r -m -n).
#
# Usage:  bash test/run-failover-test.sh
#         UVPN_FAILOVER_PEER=1 bash test/run-failover-test.sh

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[failover] ERROR: cannot create user namespaces (unshare -r -m -n failed)"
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

S1_NS="uvpn-fo1"
S2_NS="uvpn-fo2"
CLI_NS="uvpn-foc"
VPN_PORT=1194
POLL_TIMEOUT=3
CONNECT_TIMEOUT=30
RECOVER_TIMEOUT=45

S1_TRANSPORT=192.168.93.1
S2_TRANSPORT=192.168.92.1
C1_TRANSPORT=192.168.93.2
C2_TRANSPORT=192.168.92.2

S1_VPN=10.93.0.1
S2_VPN=10.92.0.1
C1_VPN=10.93.0.2
C2_VPN=10.92.0.2

S1_LOG="/tmp/uvpn-fo-s1-$$.log"
S2_LOG="/tmp/uvpn-fo-s2-$$.log"
CLI_LOG="/tmp/uvpn-fo-cli-$$.log"
CLI_CONF="/tmp/uvpn-fo-cli-$$.conf"
S1_PID=""
S2_PID=""
CLI_PID=""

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
        echo "[failover] ✓ PASSED"
    else
        echo "[failover] ✗ FAILED (exit code $rc)"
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

check_prereqs() {
    [ -x "$UVPN" ] \
        || { echo "[failover] ERROR: $UVPN not found — run 'ninja -C build' first"; return 1; }
    [ -n "$OPENVPN_BIN" ] \
        || { echo "[failover] ERROR: need stock OpenVPN >= 2.7.0 (set OPENVPN_BIN)"; return 1; }
    [ -c /dev/net/tun ] \
        || { echo "[failover] ERROR: /dev/net/tun not available"; return 1; }
    echo "[failover] servers: $("$OPENVPN_BIN" --version | head -1)"
    if [ ! -f "$CERTS_DIR/nodeA.crt" ] || [ ! -f "$CERTS_DIR/tc.key" ]; then
        bash "$SCRIPT_DIR/gen-certs.sh"
    fi
}

setup_namespaces() {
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
}

# start_server <ns> <net> <cert-node> <logfile>
start_server() {
    ip netns exec "$1" "$OPENVPN_BIN" \
        --dev tun0 --dev-type tun \
        --proto udp --lport "$VPN_PORT" \
        --server "$2" 255.255.255.0 \
        --topology subnet \
        --dh none \
        --cert "$CERTS_DIR/node$3.crt" \
        --key  "$CERTS_DIR/node$3.key" \
        --peer-fingerprint "$(sed 's/^SHA256://' "$CERTS_DIR/nodeA.fp")" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --data-ciphers AES-256-GCM \
        --keepalive 2 10 \
        --disable-dco \
        --verb 4 \
        >>"$4" 2>&1 &
}

# A stock client profile: both remotes for one service, tried in order
start_client() {
    local server
    server=$(cat <<EOF
remote $S1_TRANSPORT $VPN_PORT
remote $S2_TRANSPORT $VPN_PORT
server-poll-timeout $POLL_TIMEOUT
cert $CERTS_DIR/nodeA.crt
key $CERTS_DIR/nodeA.key
peer-fingerprint $(cat "$CERTS_DIR/nodeB.fp")
peer-fingerprint $(cat "$CERTS_DIR/nodeC.fp")
tls-crypt $CERTS_DIR/tc.key
EOF
)
    if [ "${UVPN_FAILOVER_PEER:-0}" = 1 ]; then
        cat <<EOF | sed 's/$/\r/' >"$CLI_CONF"
dev tun0
keepalive 2 10
reneg-sec 0

<peer>
name svc
client
server-poll-timeout $POLL_TIMEOUT
cert $CERTS_DIR/nodeA.crt
key $CERTS_DIR/nodeA.key
peer-fingerprint $(cat "$CERTS_DIR/nodeB.fp")
no-tls-crypt
<connection>
remote $S1_TRANSPORT $VPN_PORT
tls-crypt $CERTS_DIR/tc.key
</connection>
<connection>
remote $S2_TRANSPORT $VPN_PORT
tls-crypt $CERTS_DIR/tc.key
ca $CERTS_DIR/nodeC.crt
</connection>
</peer>
EOF
    else
        printf 'client\ndev tun0\n%s\nkeepalive 2 10\nreneg-sec 0\n' \
            "$server" >"$CLI_CONF"
    fi
    ip netns exec "$CLI_NS" "$UVPN" --config "$CLI_CONF" >>"$CLI_LOG" 2>&1 &
    CLI_PID=$!
}

ping_tunnel() {
    ip netns exec "$CLI_NS" ping -c"${2:-1}" -W2 -i0.3 "$1" >/dev/null 2>&1
}

# wait_up <vpn-ip> <timeout> <what>
wait_up() {
    local start=$SECONDS
    while ! ping_tunnel "$1"; do
        kill -0 "$CLI_PID" 2>/dev/null || { echo "[failover] ERROR: uvpn died"; return 1; }
        if [ $((SECONDS - start)) -ge "$2" ]; then
            echo "[failover] ERROR: timeout waiting for $3"
            return 1
        fi
        sleep 1
    done
    echo "[failover] $3 up after $((SECONDS - start))s."
}

# addr_count <vpn-ip>: how often the address is on tun0
addr_count() {
    ip netns exec "$CLI_NS" ip -4 addr show dev tun0 2>/dev/null \
        | grep -c "inet $1/24" || true
}

# expect <count> <regex> <what>: the client log has exactly <count> matches
expect() {
    local n
    n=$(grep -cE "$2" "$CLI_LOG" || true)
    if [ "$n" -ne "$1" ]; then
        echo "[failover] ERROR: $3: $n, expected $1"
        grep -E "$2" "$CLI_LOG" || true
        return 1
    fi
}

echo "========================================================"
echo " uvpn failover test (a profile's remotes are alternatives)"
echo "========================================================"

check_prereqs
setup_namespaces

echo
echo "[failover] --- 1. S1 down at start: uvpn must use S2 only ---"
start_server "$S2_NS" 10.92.0.0 C "$S2_LOG"
S2_PID=$!
start_client
wait_up "$S2_VPN" "$CONNECT_TIMEOUT" "the tunnel to S2"
grep -q "$S1_TRANSPORT:$VPN_PORT.*did not answer" "$CLI_LOG" \
    || { echo "[failover] ERROR: no server-poll-timeout on S1"; exit 1; }
expect 1 'data channel active' "sessions up"
[ "$(addr_count "$C2_VPN")" -eq 1 ] && [ "$(addr_count "$C1_VPN")" -eq 0 ] \
    || { echo "[failover] ERROR: expected only S2's address on tun0"; exit 1; }
echo "[failover] One session, to S2; S1 was given up after ${POLL_TIMEOUT}s."

echo
echo "[failover] --- 2. S1 comes up: uvpn stays on S2 ---"
start_server "$S1_NS" 10.93.0.0 B "$S1_LOG"
S1_PID=$!
sleep 8
ping_tunnel "$S2_VPN" 3 || { echo "[failover] ERROR: S2 tunnel broken"; exit 1; }
expect 1 'data channel active' "sessions up"
if grep -q "Peer Connection Initiated" "$S1_LOG"; then
    echo "[failover] ERROR: uvpn connected to S1 while S2 served"
    exit 1
fi
echo "[failover] Still one session, to S2."

echo
echo "[failover] --- 3. S2 goes down: uvpn moves to S1 ---"
kill "$S2_PID"
wait "$S2_PID" 2>/dev/null || true
S2_PID=""
wait_up "$S1_VPN" "$RECOVER_TIMEOUT" "the tunnel to S1"
expect 2 'data channel active' "sessions up in total"
[ "$(addr_count "$C1_VPN")" -eq 1 ] && [ "$(addr_count "$C2_VPN")" -eq 0 ] \
    || { echo "[failover] ERROR: expected only S1's address on tun0"; exit 1; }
ping_tunnel "$S1_VPN" 3 || { echo "[failover] ERROR: S1 tunnel broken"; exit 1; }
echo "[failover] Moved to S1; S2's address removed, S1's installed."

echo
echo "[failover] --- 4. reload with the server unusable: session kept ---"
sed -i "s|^tls-crypt .*|tls-crypt /nonexistent/tc.key|" "$CLI_CONF"
kill -HUP "$CLI_PID"
sleep 4
grep -q "no server can be used, keeping current topology" "$CLI_LOG" \
    || { echo "[failover] ERROR: the reload dropped the only server"; exit 1; }
ping_tunnel "$S1_VPN" 3 || { echo "[failover] ERROR: S1 tunnel lost on reload"; exit 1; }
echo "[failover] The reload kept the session to S1."
