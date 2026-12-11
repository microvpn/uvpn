#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-server-interop-test.sh — uvpn as client of an OpenVPN --server
#
# Topology: two namespaces connected by a veth pair.  Stock OpenVPN
# (2.7+/git: override the binary with OPENVPN_BIN, default below) runs
# a regular multi-client server (--server, i.e. --mode server + pool +
# push), uvpn connects with --pull:
#
#   [uvpn-ossrv] openvpn --server   transport 192.168.96.1
#                                    VPN 10.96.0.1 (route-gateway)
#   [uvpn-oscli] uvpn --pull       transport 192.168.96.2
#                                    VPN assigned from the pool
#                                    (first client: 10.96.0.2)
#
# uvpn's pull support is intentionally minimal ("reduce the gaps"):
# it sends PUSH_REQUEST after key_method_2 and applies ifconfig (subnet
# topology), peer-id, cipher, route-gateway and ping/ping-restart from
# the PUSH_REPLY; everything else the server pushes is ignored.
#
# Checks performed:
#   1. handshake + push exchange complete: uvpn applies the pushed
#      address/peer-id/gateway, the server logs the connection
#   2. bidirectional data plane: ping uvpn -> server and back
#      (kernel DCO on the uvpn side, userspace tun on the server side)
#   3. rekey interop: the server's reneg-sec triggers soft resets; the
#      session must never bounce and the tunnel must keep working
#      (renegotiations skip the push exchange, as in stock)
#
# Runs UNPRIVILEGED, like the other tests (unshare -r -m -n).
#
# Set UVPN_SERVER_IPV6=1 to also enable --server-ipv6 on the server and
# verify uvpn pulls and uses the assigned IPv6 address.
#
# Set UVPN_TLS_CRYPT_V2=1 to use tls-crypt-v2 instead of tls-crypt: the
# server gets a fresh server key and uvpn a client key wrapped by it, as an
# inline <tls-crypt-v2> block of its config file.  The test then also checks
# that the client key opens no inbound session: a mesh peer using it as a
# plain tls-crypt key must not get a session up (run-tls-crypt-v2-test).
#
# Set UVPN_NO_TLS_CRYPT=1 to use neither: plain TLS on the control channel,
# as stock allows with a server that has no tls-crypt or tls-auth.  uvpn
# must be told so with no-tls-crypt; without it, it refuses to start.
#
# Usage:  bash test/run-server-interop-test.sh
#         UVPN_SERVER_IPV6=1 bash test/run-server-interop-test.sh
#         UVPN_TLS_CRYPT_V2=1 bash test/run-server-interop-test.sh
#         UVPN_NO_TLS_CRYPT=1 bash test/run-server-interop-test.sh

set -euo pipefail

# ------------------------------------------------------------------ #
# Privilege setup: re-exec inside an unprivileged user namespace       #
# ------------------------------------------------------------------ #

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[srv-interop] ERROR: cannot create user namespaces (unshare -r -m -n failed)"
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
# Interop must be validated against stock OpenVPN >= 2.7.0.
OPENVPN_BIN="$(openvpn_pick "${OPENVPN_BIN:-}" || true)"

LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
if [ -d "$LIBDCO_BUILD" ]; then
    export LD_LIBRARY_PATH="$LIBDCO_BUILD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

SRV_NS="uvpn-ossrv"
CLI_NS="uvpn-oscli"
VPN_PORT=1194
CONNECT_TIMEOUT=30
REKEY_TIMEOUT=60

SRV_TRANSPORT=192.168.96.1
CLI_TRANSPORT=192.168.96.2
VPN_NET=10.96.0.0
VPN_MASK=255.255.255.0
SRV_VPN=10.96.0.1               # --server always takes the first address
CLI_VPN=10.96.0.2               # first (only) pool client

# Set UVPN_SERVER_IPV6=1 to also run --server-ipv6 and verify the pulled
# IPv6 address / data plane (the server's first v6 pool addr is ::1000).
SERVER_IPV6="${UVPN_SERVER_IPV6:-0}"
VPN6_NET=2001:db8:96::/64
SRV_VPN6=2001:db8:96::1
CLI_VPN6=2001:db8:96::1000

SRV_RENEG=15                    # server drives the soft resets

TLS_CRYPT_V2="${UVPN_TLS_CRYPT_V2:-0}"
NO_TLS_CRYPT="${UVPN_NO_TLS_CRYPT:-0}"
PUSH_ROUTES=80
V2_SRV_KEY="/tmp/uvpn-srvinterop-v2srv-$$.key"
V2_CLI_KEY="/tmp/uvpn-srvinterop-v2cli-$$.key"
V2_AS_TC="/tmp/uvpn-srvinterop-v2tc-$$.key"
INB_LOG="/tmp/uvpn-srvinterop-inb-$$.log"
INB_PID=""

SRV_LOG="/tmp/uvpn-srvinterop-srv-$$.log"
CLI_LOG="/tmp/uvpn-srvinterop-cli-$$.log"
CLI_CONF="/tmp/uvpn-srvinterop-cli-$$.conf"
SRV_PID=""
CLI_PID=""

# ------------------------------------------------------------------ #
# Cleanup on exit                                                      #
# ------------------------------------------------------------------ #

cleanup() {
    local rc=$?

    [ -n "$INB_PID" ] && kill "$INB_PID" 2>/dev/null || true
    [ -n "$CLI_PID" ] && kill "$CLI_PID" 2>/dev/null || true
    [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null || true
    sleep 0.3

    ip netns del "$SRV_NS" 2>/dev/null || true
    ip netns del "$CLI_NS" 2>/dev/null || true

    if [ $rc -eq 0 ]; then
        echo "[srv-interop] ✓ PASSED"
    else
        echo "[srv-interop] ✗ FAILED (exit code $rc)"
        echo
        echo "=== openvpn server log ==="
        cat "$SRV_LOG" 2>/dev/null || echo "  (empty)"
        echo
        echo "=== uvpn log ==="
        cat "$CLI_LOG" 2>/dev/null || echo "  (empty)"
    fi
    rm -f "$SRV_LOG" "$CLI_LOG" "$CLI_CONF" "$V2_SRV_KEY" "$V2_CLI_KEY" \
          "$V2_AS_TC" "$INB_LOG"
    exit $rc
}
trap cleanup EXIT

# ------------------------------------------------------------------ #
# Prerequisites                                                        #
# ------------------------------------------------------------------ #

check_prereqs() {
    local ok=1

    if [ ! -x "$UVPN" ]; then
        echo "[srv-interop] ERROR: $UVPN not found — run 'ninja -C build' first"
        ok=0
    fi
    if [ -z "$OPENVPN_BIN" ]; then
        echo "[srv-interop] ERROR: no stock OpenVPN >= 2.7.0 found (set OPENVPN_BIN)"
        ok=0
    fi
    for cmd in ip ping; do
        command -v "$cmd" >/dev/null 2>&1 \
            || { echo "[srv-interop] ERROR: '$cmd' not found"; ok=0; }
    done
    [ -c /dev/net/tun ] \
        || { echo "[srv-interop] ERROR: /dev/net/tun not available"; ok=0; }

    [ "$ok" -eq 1 ] \
        && echo "[srv-interop] Using $("$OPENVPN_BIN" --version | head -1)"
}

ensure_certs() {
    if [ ! -f "$CERTS_DIR/nodeA.crt" ] || [ ! -f "$CERTS_DIR/tc.key" ]; then
        echo "[srv-interop] Generating test credentials..."
        bash "$SCRIPT_DIR/gen-certs.sh"
    else
        echo "[srv-interop] Using existing credentials in $CERTS_DIR/"
    fi
}

# ------------------------------------------------------------------ #
# Network namespaces                                                   #
# ------------------------------------------------------------------ #

setup_namespaces() {
    echo "[srv-interop] Setting up network namespaces..."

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
        || { echo "[srv-interop] ERROR: transport link failed"; return 1; }
    echo "[srv-interop] Transport link OK."
}

# ------------------------------------------------------------------ #
# Start the two endpoints                                              #
# ------------------------------------------------------------------ #

start_server() {
    local v6=() tc=(--tls-crypt "$CERTS_DIR/tc.key")
    [ "$SERVER_IPV6" = 1 ] && v6=(--server-ipv6 "$VPN6_NET")
    if [ "$TLS_CRYPT_V2" = 1 ]; then
        "$OPENVPN_BIN" --genkey tls-crypt-v2-server "$V2_SRV_KEY" >/dev/null
        "$OPENVPN_BIN" --tls-crypt-v2 "$V2_SRV_KEY" \
            --genkey tls-crypt-v2-client "$V2_CLI_KEY" >/dev/null
        tc=(--tls-crypt-v2 "$V2_SRV_KEY")
        echo "[srv-interop] Using tls-crypt-v2 (fresh server and client keys)."
    elif [ "$NO_TLS_CRYPT" = 1 ]; then
        tc=()
        echo "[srv-interop] No tls-crypt: plain TLS control channel."
    fi
    # Enough routes that the server splits its PUSH_REPLY into several
    # parts (push-continuation), as large real deployments do.
    local push=() i
    for i in $(seq 0 $((PUSH_ROUTES - 1))); do
        push+=(--push "route 10.200.$i.0 255.255.255.0")
    done
    echo "[srv-interop] Starting openvpn --server (reneg-sec $SRV_RENEG${SERVER_IPV6:+, server-ipv6=$SERVER_IPV6})..."
    ip netns exec "$SRV_NS" "$OPENVPN_BIN" \
        --dev tun0 --dev-type tun \
        --proto udp --lport "$VPN_PORT" \
        --server "$VPN_NET" "$VPN_MASK" \
        "${v6[@]}" \
        --topology subnet \
        --dh none \
        --cert "$CERTS_DIR/nodeB.crt" \
        --key  "$CERTS_DIR/nodeB.key" \
        --peer-fingerprint "$(sed 's/^SHA256://' "$CERTS_DIR/nodeA.fp")" \
        "${tc[@]}" \
        "${push[@]}" \
        --data-ciphers AES-256-GCM \
        --keepalive 2 10 \
        --reneg-sec "$SRV_RENEG" \
        --disable-dco \
        --verb 4 \
        >>"$SRV_LOG" 2>&1 &
    SRV_PID=$!
    echo "[srv-interop] openvpn server PID: $SRV_PID"
}

start_client() {
    echo "[srv-interop] Starting uvpn (pull via a stock \"client\" config line)..."
    # Enable pull through the config file's "client" directive (the stock
    # OpenVPN spelling) rather than --pull, to exercise that alias against
    # a real --server.  Everything else still comes from the command line.
    local tc=(--tls-crypt "$CERTS_DIR/tc.key")

    echo "client" > "$CLI_CONF"
    if [ "$TLS_CRYPT_V2" = 1 ]; then
        # inline, as in a profile a server hands out
        { echo "<tls-crypt-v2>"; cat "$V2_CLI_KEY"; echo "</tls-crypt-v2>"; } \
            >> "$CLI_CONF"
        tc=()
    elif [ "$NO_TLS_CRYPT" = 1 ]; then
        tc=(--no-tls-crypt)
    fi
    ip netns exec "$CLI_NS" \
        "$UVPN" \
            --config    "$CLI_CONF" \
            --port      "$VPN_PORT" \
            --dev       tun0 \
            --remote    "$SRV_TRANSPORT" "$VPN_PORT" \
            "${tc[@]}" \
            --cert      "$CERTS_DIR/nodeA.crt" \
            --key       "$CERTS_DIR/nodeA.key" \
            --peer-fingerprint "$(cat "$CERTS_DIR/nodeB.fp")" \
            --keepalive 2 10 \
            --reneg-sec 0 \
        >>"$CLI_LOG" 2>&1 &
    CLI_PID=$!
    echo "[srv-interop] uvpn PID: $CLI_PID"
}

# ------------------------------------------------------------------ #
# Checks                                                               #
# ------------------------------------------------------------------ #

# Without tls-crypt and without no-tls-crypt, uvpn must not start
no_tls_crypt_refused() {
    local out
    if out=$(ip netns exec "$CLI_NS" timeout 5 "$UVPN" --pull --dev tun9 \
            --port "$VPN_PORT" --remote "$SRV_TRANSPORT" "$VPN_PORT" \
            --cert "$CERTS_DIR/nodeA.crt" --key "$CERTS_DIR/nodeA.key" \
            --peer-fingerprint "$(cat "$CERTS_DIR/nodeB.fp")" 2>&1); then
        echo "[srv-interop] ERROR: uvpn ran without tls-crypt or no-tls-crypt"
        return 1
    fi
    grep -q "tls-crypt is required" <<<"$out" || {
        echo "[srv-interop] ERROR: uvpn failed, but not for want of tls-crypt:"
        echo "$out" | tail -3
        return 1
    }
    echo "[srv-interop] Without no-tls-crypt, uvpn refuses to start."
}

both_alive() {
    kill -0 "$SRV_PID" 2>/dev/null || { echo "[srv-interop] ERROR: openvpn server died"; return 1; }
    kill -0 "$CLI_PID" 2>/dev/null || { echo "[srv-interop] ERROR: uvpn died"; return 1; }
}

ping_both() {
    local count=$1 wait=$2
    ip netns exec "$CLI_NS" ping -c"$count" -W"$wait" -i0.3 "$SRV_VPN" >/dev/null 2>&1 \
        && ip netns exec "$SRV_NS" ping -c"$count" -W"$wait" -i0.3 "$CLI_VPN" >/dev/null 2>&1
}

wait_for_tunnel() {
    echo "[srv-interop] Waiting for the tunnel (up to ${CONNECT_TIMEOUT}s)..."
    local start=$SECONDS
    while [ $((SECONDS - start)) -lt "$CONNECT_TIMEOUT" ]; do
        both_alive || return 1
        if ping_both 1 1; then
            echo "[srv-interop] Tunnel up after $((SECONDS - start))s."
            return 0
        fi
        sleep 1
    done
    echo "[srv-interop] ERROR: timeout waiting for the tunnel"
    return 1
}

push_checks() {
    echo
    echo "[srv-interop] --- Push exchange checks ---"

    if ! grep -q "pull: connected: local IP $CLI_VPN/24, remote IP $SRV_VPN, peer-id 0" "$CLI_LOG"; then
        echo "[srv-interop] ERROR: uvpn did not apply the expected pushed options"
        grep 'pull:' "$CLI_LOG" || echo "  (no pull lines at all)"
        return 1
    fi
    if ! grep -q "data channel active" "$CLI_LOG"; then
        echo "[srv-interop] ERROR: uvpn never activated the data channel"
        return 1
    fi
    if ! grep -q "Peer Connection Initiated" "$SRV_LOG"; then
        echo "[srv-interop] ERROR: server never reported the connection"
        return 1
    fi
    if ! grep -q "push-continuation 2" "$SRV_LOG"; then
        echo "[srv-interop] ERROR: server did not split its PUSH_REPLY"
        return 1
    fi
    local last="10.200.$((PUSH_ROUTES - 1)).0"
    if ! ip netns exec "$CLI_NS" ip route show | grep -q "^$last/24"; then
        echo "[srv-interop] ERROR: route $last/24 from the last PUSH_REPLY part not installed"
        return 1
    fi
    # In tls-crypt-v2 mode the server holds only the v2 server key, so the
    # connection above can only have come up through P_CONTROL_HARD_RESET_CLIENT_V3.
    if [ "$SERVER_IPV6" = 1 ]; then
        if ! grep -q "pull: connected: local IP $CLI_VPN6/64, remote IP $SRV_VPN6, peer-id 0" "$CLI_LOG"; then
            echo "[srv-interop] ERROR: uvpn did not apply the pushed IPv6 ifconfig"
            grep 'pull:' "$CLI_LOG" || echo "  (no pull lines at all)"
            return 1
        fi
        echo "[srv-interop] Push exchange OK (ifconfig $CLI_VPN/24 + ifconfig-ipv6 $CLI_VPN6/64)."
    else
        echo "[srv-interop] Push exchange OK (ifconfig $CLI_VPN/24, peer-id 0, gateway $SRV_VPN)."
    fi
}

data_plane_check() {
    echo
    echo "[srv-interop] --- Data plane (bidirectional) ---"
    echo "[srv-interop] ping uvpn -> server ($SRV_VPN)"
    ip netns exec "$CLI_NS" ping -c3 -W3 -i0.3 "$SRV_VPN" >/dev/null
    echo "[srv-interop] ping server -> uvpn ($CLI_VPN)"
    ip netns exec "$SRV_NS" ping -c3 -W3 -i0.3 "$CLI_VPN" >/dev/null
    if [ "$SERVER_IPV6" = 1 ]; then
        echo "[srv-interop] ping uvpn -> server IPv6 ($SRV_VPN6)"
        ip netns exec "$CLI_NS" ping -6 -c3 -W3 -i0.3 "$SRV_VPN6" >/dev/null
        echo "[srv-interop] ping server -> uvpn IPv6 ($CLI_VPN6)"
        ip netns exec "$SRV_NS" ping -6 -c3 -W3 -i0.3 "$CLI_VPN6" >/dev/null
    fi
    echo "[srv-interop] Data plane OK in both directions."
}

# The server's reneg-sec drives the soft resets (uvpn runs with
# reneg-sec 0).  Renegotiations must skip the push exchange and never
# bounce the session.
rekey_check() {
    echo
    echo "[srv-interop] --- Rekey interop (server reneg-sec $SRV_RENEG) ---"

    local start=$SECONDS count=0
    while :; do
        both_alive || return 1
        count=$(grep -c 'rekey complete' "$CLI_LOG" || true)
        if [ "$count" -ge 2 ] && grep -q 'rekey: peer renegotiates' "$CLI_LOG"; then
            break
        fi
        if [ $((SECONDS - start)) -ge "$REKEY_TIMEOUT" ]; then
            echo "[srv-interop] ERROR: timeout waiting for rekeys ($count/2 complete)"
            return 1
        fi
        sleep 1
    done
    echo "[srv-interop] Server-initiated rekeys observed after $((SECONDS - start))s ($count complete)."

    local ups
    ups=$(grep -c 'data channel active' "$CLI_LOG" || true)
    if [ "$ups" -ne 1 ]; then
        echo "[srv-interop] ERROR: session bounced during rekeys ($ups activations)"
        return 1
    fi
    ping_both 2 2 || { echo "[srv-interop] ERROR: tunnel broken after rekeys"; return 1; }
    echo "[srv-interop] Rekey interop OK: session stable, tunnel works on new keys."
}

# A tls-crypt-v2 client key is only for connecting to the server.  A mesh
# peer that holds it (the server operator, say) as a plain tls-crypt key,
# with a certificate uvpn trusts, must still get no session up.
inbound_check() {
    echo
    echo "[srv-interop] --- tls-crypt-v2 key opens no inbound session ---"
    { echo "-----BEGIN OpenVPN Static key V1-----"
      { sed '/-----/d' "$V2_CLI_KEY" | base64 -d | head -c 256
        head -c 256 /dev/zero; } | od -An -v -tx1 | tr -d ' \n' | fold -w32
      echo
      echo "-----END OpenVPN Static key V1-----"; } > "$V2_AS_TC"

    local ups
    ups=$(grep -Ec 'peer [0-9]+ .* is up' "$CLI_LOG" || true)
    ip netns exec "$SRV_NS" \
        "$UVPN" \
            --port      $((VPN_PORT + 1)) \
            --dev       tun1 \
            --ifconfig  10.97.9.2 \
            --tls-crypt "$V2_AS_TC" \
            --cert      "$CERTS_DIR/nodeB.crt" \
            --key       "$CERTS_DIR/nodeB.key" \
            --peer-fingerprint "$(cat "$CERTS_DIR/nodeA.fp")" \
            --keepalive 2 10 \
            --remote    "$CLI_TRANSPORT" "$VPN_PORT" \
        >>"$INB_LOG" 2>&1 &
    INB_PID=$!
    sleep 6
    if grep -Eq 'peer [0-9]+ .* is up' "$INB_LOG" ||
       [ "$(grep -Ec 'peer [0-9]+ .* is up' "$CLI_LOG" || true)" != "$ups" ]; then
        echo "[srv-interop] ERROR: a session came up on the tls-crypt-v2 key"
        cat "$INB_LOG"
        return 1
    fi
    kill "$INB_PID" 2>/dev/null || true
    INB_PID=""
    echo "[srv-interop] No inbound session on the client key."
}

# ------------------------------------------------------------------ #
# Main                                                                 #
# ------------------------------------------------------------------ #

echo "======================================================="
echo " uvpn client <-> stock OpenVPN --server interop test"
echo "======================================================="
echo

check_prereqs
ensure_certs
setup_namespaces
start_server
[ "$NO_TLS_CRYPT" = 1 ] && no_tls_crypt_refused
start_client
wait_for_tunnel
push_checks
data_plane_check
rekey_check
if [ "$TLS_CRYPT_V2" = 1 ]; then
    inbound_check
fi
