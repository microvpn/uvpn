#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-ctl-loss-test.sh — the control channel must survive lost packets
#
# uvpn connects through a small UDP relay (loss-relay.py) that loses
# chosen control packets. The server's certificate is padded to 15 KB,
# so that its TLS flight is some 15 control packets long: longer than
# stock OpenVPN's send window (6) and than uvpn's receive window (12).
#
#   [uvpn-clS] the server: stock openvpn --server, or a uvpn node
#   [uvpn-clC] uvpn  --remote 127.0.0.1:1195
#               loss-relay 127.0.0.1:1195 -> 192.168.87.1:1194
#
# Four cases, each from a fresh start:
#
#   1. Stock server, the ACK of its PUSH_REPLY is lost. Stock sends the
#      PUSH_REPLY again: uvpn must ACK the duplicate at once, or stock
#      keeps sending it until the next rekey.
#   2. Stock server, uvpn's ACKs of the TLS flight are lost. Stock sends
#      6 packets and waits for their ACKs, then sends them again: uvpn
#      must ACK the duplicates, or the handshake never completes.
#   3. Stock server, the first packet of its TLS flight is lost. Stock
#      never runs more than 5 packets ahead of it, so uvpn's receive
#      window is not exceeded: the session must just come up.
#   4. uvpn server, the same packet is lost. uvpn does run ahead, by 14
#      packets: the client must hold the 11 that fit its window behind
#      the lost one and leave the rest unACKed, so that they are sent
#      again once the lost one has arrived. ACKing what it drops stalls
#      the handshake until it times out.
#
# Runs UNPRIVILEGED (unshare -r -m -n). Usage: bash test/run-ctl-loss-test.sh

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[ctl-loss] ERROR: cannot create user namespaces"
        exit 1
    fi
    export UVPN_TEST_UNSHARED=1
    exec unshare -r -m -n bash "$0" "$@"
fi

mount -t tmpfs tmpfs /run

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
UVPN="${UVPN_BIN:-$SCRIPT_DIR/../build/uvpn}"
CERTS_DIR="$SCRIPT_DIR/certs"
RELAY_PY="$SCRIPT_DIR/loss-relay.py"

source "$SCRIPT_DIR/lib-openvpn.sh"
# Interop must be validated against stock OpenVPN >= 2.7.0.
OPENVPN_BIN="$(openvpn_pick "${OPENVPN_BIN:-}" || true)"

LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
if [ -d "$LIBDCO_BUILD" ]; then
    export LD_LIBRARY_PATH="$LIBDCO_BUILD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

SRV_NS="uvpn-clS"
CLI_NS="uvpn-clC"
VPN_PORT=1194
RELAY_PORT=1195
SRV_TRANSPORT=192.168.87.1
CLI_TRANSPORT=192.168.87.2
SRV_VPN=10.87.0.1
CLI_VPN=10.87.0.2
CONNECT_TIMEOUT=20      # cases 1 and 2: stock sends again after 2s or so
PROMPT_LIMIT=20         # cases 3 and 4: a stalled handshake takes 30s
RETRANSMIT_TIMEOUT=15   # case 1: the PUSH_REPLY is sent again
QUIET_SECS=10           # case 1: and then never again
BIG_CERT_MIN=14000      # DER bytes: 13 control packets or more

TMP=$(mktemp -d /tmp/uvpn-ctlloss-XXXXXX)
BIG_CRT="$TMP/big.crt"
BIG_KEY="$TMP/big.key"
SRV_LOG="$TMP/server.log"
CLI_LOG="$TMP/client.log"
RELAY_LOG="$TMP/relay.log"
SRV_CONF="$TMP/server.conf"
CLI_CONF="$TMP/client.conf"
SRV_PID=""; CLI_PID=""; RELAY_PID=""
CASE=""

stop_all() {
    local p
    for p in "$CLI_PID" "$SRV_PID" "$RELAY_PID"; do
        [ -n "$p" ] || continue
        kill "$p" 2>/dev/null || true
        wait "$p" 2>/dev/null || true
    done
    SRV_PID=""; CLI_PID=""; RELAY_PID=""
}

cleanup() {
    local rc=$?
    stop_all
    ip netns del "$SRV_NS" 2>/dev/null || true
    ip netns del "$CLI_NS" 2>/dev/null || true
    if [ $rc -eq 0 ]; then
        echo "[ctl-loss] ✓ PASSED"
    else
        echo "[ctl-loss] ✗ FAILED (exit code $rc) in case: $CASE"
        echo "=== relay ==="; cat "$RELAY_LOG" 2>/dev/null || echo "  (empty)"
        echo "=== server ==="; tail -40 "$SRV_LOG" 2>/dev/null || echo "  (empty)"
        echo "=== uvpn client ==="; tail -40 "$CLI_LOG" 2>/dev/null || echo "  (empty)"
    fi
    rm -rf "$TMP"
    exit $rc
}
trap cleanup EXIT

check_prereqs() {
    [ -x "$UVPN" ] || { echo "[ctl-loss] ERROR: $UVPN not found"; return 1; }
    [ -n "$OPENVPN_BIN" ] \
        || { echo "[ctl-loss] ERROR: no stock OpenVPN >= 2.7.0 found (set OPENVPN_BIN)"; return 1; }
    command -v python3 >/dev/null \
        || { echo "[ctl-loss] ERROR: python3 needed for the relay"; return 1; }
    [ -c /dev/net/tun ] || { echo "[ctl-loss] ERROR: /dev/net/tun missing"; return 1; }
    if [ ! -f "$CERTS_DIR/nodeA.crt" ] || [ ! -f "$CERTS_DIR/tc.key" ]; then
        bash "$SCRIPT_DIR/gen-certs.sh"
    fi
    echo "[ctl-loss] Using $("$OPENVPN_BIN" --version | sed -n 1p)"
}

# The server's certificate: self-signed like the others, with a comment
# extension of random bytes to make it big.
make_big_cert() {
    {
        printf '[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n'
        printf '[dn]\nCN=uvpn-big\n[ext]\nnsComment=%s\n' \
            "$(openssl rand -base64 11000 | tr -d '\n')"
    } > "$TMP/big.cnf"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
        -keyout "$BIG_KEY" -out "$BIG_CRT" -days 30 -nodes \
        -config "$TMP/big.cnf" 2>/dev/null
    chmod 600 "$BIG_KEY"
    openssl x509 -in "$BIG_CRT" -fingerprint -sha256 -noout \
        | sed 's/.*Fingerprint=//' > "$TMP/big.fp"

    local size
    size=$(openssl x509 -in "$BIG_CRT" -outform der | wc -c)
    [ "$size" -ge "$BIG_CERT_MIN" ] \
        || { echo "[ctl-loss] ERROR: the server certificate is only $size bytes"; return 1; }
    echo "[ctl-loss] Server certificate: $size bytes."
}

setup_namespaces() {
    echo "[ctl-loss] Setting up namespaces..."
    ip netns del "$SRV_NS" 2>/dev/null || true
    ip netns del "$CLI_NS" 2>/dev/null || true
    ip netns add "$SRV_NS"; ip netns add "$CLI_NS"
    ip link add vethS netns "$SRV_NS" type veth peer name vethC netns "$CLI_NS"
    ip -n "$SRV_NS" addr add "$SRV_TRANSPORT/24" dev vethS
    ip -n "$SRV_NS" link set vethS up; ip -n "$SRV_NS" link set lo up
    ip -n "$CLI_NS" addr add "$CLI_TRANSPORT/24" dev vethC
    ip -n "$CLI_NS" link set vethC up; ip -n "$CLI_NS" link set lo up
    ip netns exec "$CLI_NS" ping -c1 -W2 "$SRV_TRANSPORT" >/dev/null 2>&1 \
        || { echo "[ctl-loss] ERROR: transport link failed"; return 1; }
}

inline_tls_crypt() {
    echo "<tls-crypt>"
    cat "$CERTS_DIR/tc.key"
    echo "</tls-crypt>"
}

# start_server stock|uvpn
start_server() {
    if [ "$1" = stock ]; then
        ip netns exec "$SRV_NS" "$OPENVPN_BIN" \
            --dev tun0 --dev-type tun \
            --proto udp --lport "$VPN_PORT" \
            --server 10.87.0.0 255.255.255.0 \
            --topology subnet \
            --dh none \
            --cert "$BIG_CRT" --key "$BIG_KEY" \
            --peer-fingerprint "$(sed 's/^SHA256://' "$CERTS_DIR/nodeA.fp")" \
            --tls-crypt "$CERTS_DIR/tc.key" \
            --data-ciphers AES-256-GCM \
            --keepalive 2 20 \
            --reneg-sec 0 \
            --disable-dco \
            --verb 4 \
            >"$SRV_LOG" 2>&1 &
    else
        {
            echo "port $VPN_PORT"
            echo "dev tun0"
            echo "ifconfig $SRV_VPN"
            echo "keepalive 2 20"
            echo "reneg-sec 0"
            echo "<peer>"
            echo "name client"
            echo "peer-fingerprint $(cat "$CERTS_DIR/nodeA.fp")"
            echo "</peer>"
            inline_tls_crypt
        } > "$SRV_CONF"
        chmod 600 "$SRV_CONF"
        ip netns exec "$SRV_NS" "$UVPN" --config "$SRV_CONF" \
            --cert "$BIG_CRT" --key "$BIG_KEY" >"$SRV_LOG" 2>&1 &
    fi
    SRV_PID=$!
}

# start_client stock|uvpn: what it connects to, through the relay
start_client() {
    {
        echo "dev tun0"
        echo "reneg-sec 0"
        if [ "$1" = stock ]; then
            echo "remote 127.0.0.1 $RELAY_PORT udp"
            echo "peer-fingerprint $(cat "$TMP/big.fp")"
        else
            echo "ifconfig $CLI_VPN"
            echo "keepalive 2 20"
            echo "<peer>"
            echo "name server"
            echo "peer-fingerprint $(cat "$TMP/big.fp")"
            echo "remote 127.0.0.1 $RELAY_PORT"
            echo "</peer>"
        fi
        inline_tls_crypt
    } > "$CLI_CONF"
    chmod 600 "$CLI_CONF"
    ip netns exec "$CLI_NS" "$UVPN" --config "$CLI_CONF" \
        --cert "$CERTS_DIR/nodeA.crt" --key "$CERTS_DIR/nodeA.key" \
        >"$CLI_LOG" 2>&1 &
    CLI_PID=$!
}

# start_case <name> <server: stock|uvpn> <relay mode>
start_case() {
    CASE=$1
    echo
    echo "[ctl-loss] --- $CASE ---"
    stop_all
    start_server "$2"
    ip netns exec "$CLI_NS" python3 "$RELAY_PY" "$RELAY_PORT" \
        "$SRV_TRANSPORT" "$VPN_PORT" "$3" >"$RELAY_LOG" 2>&1 &
    RELAY_PID=$!
    sleep 1
    start_client "$2"
}

alive() {
    kill -0 "$SRV_PID" 2>/dev/null && kill -0 "$CLI_PID" 2>/dev/null \
        && kill -0 "$RELAY_PID" 2>/dev/null \
        || { echo "[ctl-loss] ERROR: a process died"; return 1; }
}

# wait_for_tunnel <seconds>: the client pings the server within them
wait_for_tunnel() {
    local t0=$EPOCHREALTIME t
    while :; do
        alive
        if ip netns exec "$CLI_NS" ping -c1 -W1 "$SRV_VPN" >/dev/null 2>&1; then
            t=$(awk -v a="$t0" -v b="$EPOCHREALTIME" 'BEGIN { printf "%.1f", b - a }')
            echo "[ctl-loss] Tunnel up after ${t}s."
            return 0
        fi
        t=$(awk -v a="$t0" -v b="$EPOCHREALTIME" 'BEGIN { printf "%d", b - a }')
        if [ "$t" -ge "$1" ]; then
            echo "[ctl-loss] ERROR: no tunnel after ${1}s"
            return 1
        fi
        sleep 0.2
    done
}

# The relay must have lost what the case is about, or it proves nothing
relay_dropped() {
    grep -q ' DROP$' "$RELAY_LOG" \
        || { echo "[ctl-loss] ERROR: the relay dropped nothing (test did not bite)"; return 1; }
    echo "[ctl-loss] Relay dropped $(grep -c ' DROP$' "$RELAY_LOG") packet(s)."
}

no_handshake_timeout() {
    if grep -q 'timed out during handshake\|did not answer' "$CLI_LOG"; then
        echo "[ctl-loss] ERROR: the client gave up on a handshake"
        return 1
    fi
}

# The server's control packets (but ACKs) after the relay's first drop
resent() {
    awk '/ DROP$/ { f = 1; next }
         f && /S>C/ && !/op=5 / { n++ }
         END { print n + 0 }' "$RELAY_LOG"
}

# The client's ACK-only packets that passed after the relay's first drop
acks_after_drop() {
    awk '/ DROP$/ { f = 1; next }
         f && /C>S op=5 .* pass$/ { n++ }
         END { print n + 0 }' "$RELAY_LOG"
}

case_last_ack() {
    start_case "stock server, the ACK of its PUSH_REPLY lost" stock last-ack
    wait_for_tunnel "$CONNECT_TIMEOUT"
    relay_dropped
    # what the relay took for the PUSH_REQUEST, should the case misfire
    echo "[ctl-loss] Relay: $(grep 'PUSH_REQUEST' "$RELAY_LOG")"

    echo "[ctl-loss] Waiting for the server to send its PUSH_REPLY again..."
    local start=$SECONDS
    until [ "$(resent)" -ge 1 ]; do
        alive
        if [ $((SECONDS - start)) -ge "$RETRANSMIT_TIMEOUT" ]; then
            echo "[ctl-loss] ERROR: the server sent nothing again (test did not bite)"
            return 1
        fi
        sleep 0.2
    done

    echo "[ctl-loss] Sent again; it must be the last time for ${QUIET_SECS}s..."
    sleep "$QUIET_SECS"
    alive
    if [ "$(acks_after_drop)" -lt 1 ]; then
        echo "[ctl-loss] ERROR: uvpn did not ACK the duplicate PUSH_REPLY"
        return 1
    fi
    if [ "$(resent)" -ne 1 ]; then
        echo "[ctl-loss] ERROR: the server sent its PUSH_REPLY again $(resent) times"
        return 1
    fi
    echo "[ctl-loss] uvpn ACKed the duplicate; the server stopped sending it."
}

case_ack_burst() {
    start_case "stock server, the ACKs of its TLS flight lost" stock ack-burst
    wait_for_tunnel "$CONNECT_TIMEOUT"
    relay_dropped
    grep -q 'RETRANSMISSION' "$RELAY_LOG" \
        || { echo "[ctl-loss] ERROR: the server sent nothing again (test did not bite)"; return 1; }
    no_handshake_timeout
    echo "[ctl-loss] uvpn ACKed the flight sent again; the handshake completed."
}

case_first_data_stock() {
    start_case "stock server, the first packet of its TLS flight lost" \
        stock first-data
    wait_for_tunnel "$PROMPT_LIMIT"
    relay_dropped
    no_handshake_timeout
}

case_first_data_uvpn() {
    start_case "uvpn server, the first packet of its TLS flight lost" \
        uvpn first-data
    wait_for_tunnel "$PROMPT_LIMIT"
    relay_dropped
    no_handshake_timeout
    if grep -q 'timed out during handshake' "$SRV_LOG"; then
        echo "[ctl-loss] ERROR: the server's handshake timed out"
        return 1
    fi
    # the flight must have been longer than the client's receive window
    local sent
    sent=$(grep -c 'S>C op=4 ' "$RELAY_LOG")
    [ "$sent" -ge 14 ] \
        || { echo "[ctl-loss] ERROR: only $sent packets from the server (test did not bite)"; return 1; }
    echo "[ctl-loss] The server sent $sent TLS packets, one lost; no stall."
}

echo "=================================================="
echo " uvpn control channel with packets lost"
echo "=================================================="
echo
check_prereqs
make_big_cert
setup_namespaces
case_last_ack
case_ack_burst
case_first_data_stock
case_first_data_uvpn
