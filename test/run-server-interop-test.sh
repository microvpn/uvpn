#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-server-interop-test.sh — uvpn as client of an OpenVPN --server
#
# Topology: two namespaces connected by a veth pair.  Stock OpenVPN
# (2.7+/git: override the binary with OPENVPN_BIN, default below) runs
# a regular multi-client server (--server, i.e. --mode server + pool +
# push), uvpn pulls from it (a bare --remote is always a server):
#
#   [uvpn-ossrv] openvpn --server   transport 192.168.96.1
#                                    VPN 10.96.0.1 (route-gateway)
#   [uvpn-oscli] uvpn              transport 192.168.96.2
#                                    VPN assigned from the pool
#                                    (first client: 10.96.0.2)
#
# uvpn's pull support is intentionally minimal ("reduce the gaps"):
# it sends PUSH_REQUEST after key_method_2 and applies ifconfig (subnet
# topology), peer-id, cipher, route-gateway and ping/ping-restart from
# the PUSH_REPLY; everything else the server pushes is ignored.
#
# uvpn runs from a genuine stock client config file alone (no other
# command line options): "client" (ignored with a warning), "dev tun",
# "remote HOST PORT udp <surplus>", inline <cert>/<key>/<tls-crypt>
# and the server's trust as an OpenVPN-compatible 2.6 style inline
# <peer-fingerprint> block (one fingerprint per line).
#
# Set UVPN_TLS_CRYPT_V2=1 to use tls-crypt-v2 instead of tls-crypt: the
# server gets a fresh server key and uvpn a client key wrapped by it, as an
# inline <tls-crypt-v2> block of its config file.  The server holds only
# the v2 server key, so the session can only come up through
# P_CONTROL_HARD_RESET_CLIENT_V3.
#
#         UVPN_TLS_CRYPT_V2=1 bash test/run-server-interop-test.sh
#
# Checks performed:
#   1. stock config: "client" and the surplus remote argument are
#      ignored with a warning, everything else takes effect
#   2. handshake + push exchange complete: uvpn applies the pushed
#      address/peer-id/gateway, the server logs the connection
#   3. bidirectional data plane: ping uvpn -> server and back
#      (kernel DCO on the uvpn side, userspace tun on the server side)
#   4. rekey interop: the server's reneg-sec triggers soft resets; the
#      session must never bounce and the tunnel must keep working
#      (renegotiations skip the push exchange, as in stock)
#   5. failover (bare remotes): uvpn restarts with a dead address
#      (nothing answers) listed first and the real server second; it
#      must give up on the first, log "trying the next remote", connect
#      to the second and pass traffic
#   6. failover (<connection> blocks): the same, with the two addresses
#      given as two <connection> blocks
#   7. the server's client-kill: RESTART must bring uvpn back to the
#      same server, not the dead one listed first, and from a new port,
#      as the server keeps the killed client's for a few seconds; after
#      HALT, uvpn must keep running without reconnecting
#
# Runs UNPRIVILEGED, like the other tests (unshare -r -m -n).
#
# Set UVPN_SERVER_IPV6=1 to also enable --server-ipv6 on the server and
# verify uvpn pulls and uses the assigned IPv6 address.
#
# Set UVPN_DATA_CIPHERS to the server's data-ciphers (default
# AES-256-GCM); uvpn offers both its ciphers and takes the pushed one.
#
# Usage:  bash test/run-server-interop-test.sh
#         UVPN_SERVER_IPV6=1 bash test/run-server-interop-test.sh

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
MGMT_PORT=7505                  # the server's management, for client-kill
CONNECT_TIMEOUT=30
REKEY_TIMEOUT=60

SRV_TRANSPORT=192.168.96.1
CLI_TRANSPORT=192.168.96.2
DEAD_TRANSPORT=192.168.96.99    # unused address on the link: nothing answers
FAILOVER_TIMEOUT=90             # dead remote's handshake window + connect
POLL_TIMEOUT=10                 # uvpn gives up on a silent server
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

PUSH_ROUTES=80
TLS_CRYPT_V2="${UVPN_TLS_CRYPT_V2:-0}"
CIPHER="${UVPN_DATA_CIPHERS:-AES-256-GCM}"
V2_SRV_KEY="/tmp/uvpn-srvinterop-v2srv-$$.key"
V2_CLI_KEY="/tmp/uvpn-srvinterop-v2cli-$$.key"

SRV_LOG="/tmp/uvpn-srvinterop-srv-$$.log"
CLI_LOG_BASE="/tmp/uvpn-srvinterop-cli-$$"
CLI_LOG="$CLI_LOG_BASE.log"     # the current phase's uvpn log
CLI_CONF="/tmp/uvpn-srvinterop-cli-$$.conf"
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
        echo "[srv-interop] ✓ PASSED"
    else
        echo "[srv-interop] ✗ FAILED (exit code $rc)"
        echo
        echo "=== openvpn server log ==="
        cat "$SRV_LOG" 2>/dev/null || echo "  (empty)"
        echo
        echo "=== uvpn config (credential blocks elided) ==="
        sed '/^<\(cert\|key\|tls-crypt\|tls-crypt-v2\)>$/,/^<\/\(cert\|key\|tls-crypt\|tls-crypt-v2\)>$/d' \
            "$CLI_CONF" 2>/dev/null || echo "  (none)"
        echo
        echo "=== uvpn log ($CLI_LOG) ==="
        cat "$CLI_LOG" 2>/dev/null || echo "  (empty)"
    fi
    rm -f "$SRV_LOG" "$CLI_LOG_BASE"*.log "$CLI_CONF" "$V2_SRV_KEY" \
        "$V2_CLI_KEY"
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
    local v6=()
    [ "$SERVER_IPV6" = 1 ] && v6=(--server-ipv6 "$VPN6_NET")
    # Enough routes that the server splits its PUSH_REPLY into several
    # parts (push-continuation), as large real deployments do.
    local tc=(--tls-crypt "$CERTS_DIR/tc.key")
    if [ "$TLS_CRYPT_V2" = 1 ]; then
        "$OPENVPN_BIN" --genkey tls-crypt-v2-server "$V2_SRV_KEY" >/dev/null
        "$OPENVPN_BIN" --tls-crypt-v2 "$V2_SRV_KEY" \
            --genkey tls-crypt-v2-client "$V2_CLI_KEY" >/dev/null
        tc=(--tls-crypt-v2 "$V2_SRV_KEY")
        echo "[srv-interop] Using tls-crypt-v2 (fresh server and client keys)."
    fi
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
        --data-ciphers "$CIPHER" \
        --keepalive 2 10 \
        --reneg-sec "$SRV_RENEG" \
        --disable-dco \
        --management 127.0.0.1 "$MGMT_PORT" \
        --verb 4 \
        >>"$SRV_LOG" 2>&1 &
    SRV_PID=$!
    echo "[srv-interop] openvpn server PID: $SRV_PID"
}

# Write uvpn's config: an ordinary stock client config.  A stock "client"
# directive is not needed (a bare remote is always the server to pull
# from) and must just be ignored with a warning.  $1 selects how the
# server is listed: "plain" (one remote line), "failover-remote" (two
# bare remote lines, the dead address first) or "failover-connection"
# (the same two addresses as <connection> blocks).
write_client_config() {
    local mode=$1
    {
        echo "# an ordinary stock client config"
        echo "client"                   # unsupported: ignored
        echo "dev tun"
        echo "proto udp"
        echo "nobind"
        case "$mode" in
        plain)
            # the 4th token is surplus and ignored
            echo "remote $SRV_TRANSPORT $VPN_PORT udp surplus-ignored"
            ;;
        failover-remote)
            echo "remote $DEAD_TRANSPORT $VPN_PORT udp"
            echo "remote $SRV_TRANSPORT $VPN_PORT udp surplus-ignored"
            ;;
        failover-connection)
            printf '<connection>\nremote %s %s\nproto udp\n</connection>\n' \
                "$DEAD_TRANSPORT" "$VPN_PORT"
            printf '<connection>\nremote %s %s udp\n</connection>\n' \
                "$SRV_TRANSPORT" "$VPN_PORT"
            ;;
        esac
        echo "resolv-retry infinite"
        echo "persist-key"
        echo "persist-tun"
        echo "data-ciphers AES-256-GCM:CHACHA20-POLY1305"
        echo "reneg-sec 0"              # the server drives the rekeys
        echo "verb 3"
        echo "<peer-fingerprint>"       # OpenVPN-compatible 2.6 style: one per line
        sed 's/^SHA256://' "$CERTS_DIR/nodeB.fp"
        echo "</peer-fingerprint>"
        if [ "$TLS_CRYPT_V2" = 1 ]; then
            echo "<tls-crypt-v2>"
            cat "$V2_CLI_KEY"
            echo "</tls-crypt-v2>"
        else
            echo "<tls-crypt>"
            cat "$CERTS_DIR/tc.key"
            echo "</tls-crypt>"
        fi
        echo "<cert>"
        cat "$CERTS_DIR/nodeA.crt"
        echo "</cert>"
        echo "<key>"
        cat "$CERTS_DIR/nodeA.key"
        echo "</key>"
    } > "$CLI_CONF"
    chmod 600 "$CLI_CONF"
}

start_client() {
    local mode=${1:-plain}
    write_client_config "$mode"
    echo "[srv-interop] Starting uvpn from a stock client config ($mode)..."
    ip netns exec "$CLI_NS" "$UVPN" --config "$CLI_CONF" >>"$CLI_LOG" 2>&1 &
    CLI_PID=$!
    echo "[srv-interop] uvpn PID: $CLI_PID"
}

stop_client() {
    kill "$CLI_PID" 2>/dev/null || true
    wait "$CLI_PID" 2>/dev/null || true
    CLI_PID=""
}

# ------------------------------------------------------------------ #
# Checks                                                               #
# ------------------------------------------------------------------ #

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

    if ! grep -q "ignoring unsupported option 'client'" "$CLI_LOG"; then
        echo "[srv-interop] ERROR: uvpn did not ignore the stock \"client\" line"
        return 1
    fi
    if ! grep -q "ignoring extra arguments after 'remote'" "$CLI_LOG"; then
        echo "[srv-interop] ERROR: uvpn did not ignore the surplus remote argument"
        return 1
    fi

    if ! grep -q "pull: connected: local IP $CLI_VPN/24, remote IP $SRV_VPN, peer-id 0" "$CLI_LOG"; then
        echo "[srv-interop] ERROR: uvpn did not apply the expected pushed options"
        grep 'pull:' "$CLI_LOG" || echo "  (no pull lines at all)"
        return 1
    fi
    if ! grep -q "data channel active" "$CLI_LOG"; then
        echo "[srv-interop] ERROR: uvpn never activated the data channel"
        return 1
    fi
    if ! grep -q "data keys from TLS-EKM, $CIPHER" "$CLI_LOG"; then
        echo "[srv-interop] ERROR: uvpn did not take the pushed $CIPHER"
        grep 'data keys' "$CLI_LOG" || true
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
    if ! ip netns exec "$CLI_NS" ip route show | grep "^$last/24" >/dev/null; then
        echo "[srv-interop] ERROR: route $last/24 from the last PUSH_REPLY part not installed"
        return 1
    fi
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

# Restart uvpn with the dead address listed before the real server
# ($1: failover-remote or failover-connection): it must try the dead one
# first, move on to the real one and bring the tunnel up through it.
failover_check() {
    local mode=$1
    echo
    echo "[srv-interop] --- Failover ($mode): $DEAD_TRANSPORT first, then $SRV_TRANSPORT ---"
    stop_client
    CLI_LOG="$CLI_LOG_BASE-$mode.log"
    start_client "$mode"

    local start=$SECONDS
    while ! grep -q "data channel active" "$CLI_LOG"; do
        both_alive || return 1
        if [ $((SECONDS - start)) -ge "$FAILOVER_TIMEOUT" ]; then
            echo "[srv-interop] ERROR: no failover to $SRV_TRANSPORT within ${FAILOVER_TIMEOUT}s"
            return 1
        fi
        sleep 1
    done
    local took=$((SECONDS - start))

    local order
    order=$(grep -o "connecting to [0-9.]*\|trying the next remote" "$CLI_LOG" \
                | sed -n '1,3p' | tr '\n' '|')
    if [ "$order" != "connecting to $DEAD_TRANSPORT|trying the next remote|connecting to $SRV_TRANSPORT|" ]; then
        echo "[srv-interop] ERROR: unexpected connection sequence: $order"
        return 1
    fi
    if ! grep -q "pull: connected: local IP $CLI_VPN/24, remote IP $SRV_VPN" "$CLI_LOG"; then
        echo "[srv-interop] ERROR: uvpn did not apply the pushed options after failover"
        grep 'pull:' "$CLI_LOG" || echo "  (no pull lines at all)"
        return 1
    fi
    if [ "$mode" = failover-connection ]; then
        if ! grep -q "did not answer" "$CLI_LOG" ||
           [ "$took" -gt $((POLL_TIMEOUT + 10)) ]; then
            echo "[srv-interop] ERROR: silent remote not given up on after ${POLL_TIMEOUT}s (took ${took}s)"
            return 1
        fi
    fi
    echo "[srv-interop] Failed over to $SRV_TRANSPORT after ${took}s."

    start=$SECONDS
    while ! ping_both 1 1; do
        both_alive || return 1
        if [ $((SECONDS - start)) -ge "$CONNECT_TIMEOUT" ]; then
            echo "[srv-interop] ERROR: no data plane after failover"
            return 1
        fi
        sleep 1
    done
    data_plane_check
}

# Ask the server's management to client-kill our client with message $1,
# and print its answer; with no $1, print our client's address instead.
server_kill() {
    ip netns exec "$SRV_NS" python3 -I - "$MGMT_PORT" "${1:-}" <<'EOF_PY'
import socket, sys

f = socket.create_connection(("127.0.0.1", int(sys.argv[1])),
                             timeout=5).makefile("rw", newline="\n")

def ask(cmd, ends):
    f.write(cmd + "\n")
    f.flush()
    lines = []
    while not lines or not lines[-1].startswith(ends):
        lines.append(f.readline().rstrip("\r\n"))
    return lines

f.readline()  # the greeting
# the newest: a killed client stays listed for a few seconds
cid, addr = max((int(c[10]), c[2]) for c in
                (l.split(",") for l in ask("status 2", ("END",)))
                if c[0] == "CLIENT_LIST")
if sys.argv[2]:
    print(ask("client-kill %s %s" % (cid, sys.argv[2]),
              ("SUCCESS", "ERROR"))[-1])
else:
    print(addr)
EOF_PY
}

kill_check() {
    echo
    echo "[srv-interop] --- Server client-kill: RESTART, then HALT ---"
    local ups reply after tries addr start=$SECONDS
    ups=$(grep -c 'data channel active' "$CLI_LOG" || true)
    addr=$(server_kill) || return 1
    reply=$(server_kill RESTART) || return 1
    echo "[srv-interop] client-kill RESTART: $reply"
    while [ "$(grep -c 'data channel active' "$CLI_LOG" || true)" -le "$ups" ]; do
        both_alive || return 1
        if [ $((SECONDS - start)) -ge "$CONNECT_TIMEOUT" ]; then
            echo "[srv-interop] ERROR: uvpn did not come back after RESTART"
            return 1
        fi
        sleep 1
    done
    after=$(sed -n '/server pushed a restart: reconnecting$/,$p' "$CLI_LOG")
    if [ -z "$after" ]; then
        echo "[srv-interop] ERROR: uvpn did not log the RESTART"
        return 1
    fi
    if grep -q "connecting to $DEAD_TRANSPORT\|trying the next remote" <<<"$after"; then
        echo "[srv-interop] ERROR: uvpn left $SRV_TRANSPORT after RESTART"
        return 1
    fi
    if [ "$(server_kill)" = "$addr" ]; then
        echo "[srv-interop] ERROR: uvpn came back from the same address, $addr"
        return 1
    fi
    ip netns exec "$CLI_NS" ping -c2 -W2 -i0.3 "$SRV_VPN" >/dev/null 2>&1 \
        || { echo "[srv-interop] ERROR: no data plane after RESTART"; return 1; }
    echo "[srv-interop] Back on $SRV_TRANSPORT after $((SECONDS - start))s, from $(server_kill) (was $addr)."

    tries=$(grep -c "connecting to" "$CLI_LOG" || true)
    reply=$(server_kill HALT) || return 1
    echo "[srv-interop] client-kill HALT: $reply"
    sleep 6
    if ! grep -q "server pushed a halt: not reconnecting" "$CLI_LOG" ||
       [ "$(grep -c "connecting to" "$CLI_LOG" || true)" -ne "$tries" ]; then
        echo "[srv-interop] ERROR: uvpn did not stay off after HALT"
        return 1
    fi
    both_alive || return 1
    echo "[srv-interop] After HALT, uvpn runs on without reconnecting."
}

# ------------------------------------------------------------------ #
# Main                                                               #
# ------------------------------------------------------------------ #

echo "======================================================="
echo " uvpn client <-> stock OpenVPN --server interop test"
echo "======================================================="
echo

check_prereqs
ensure_certs
setup_namespaces
start_server
start_client
wait_for_tunnel
push_checks
data_plane_check
rekey_check
failover_check failover-remote
failover_check failover-connection
kill_check
