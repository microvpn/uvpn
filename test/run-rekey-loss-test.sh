#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-rekey-loss-test.sh — a periodic rekey must survive the loss of the
# joining side's SOFT_RESET.
#
# A rekey opens a fresh reliability stream on each side, with a
# SOFT_RESET as its packet 0.  When the joining side's reset is lost but
# its later control packets (1, 2, ...) arrive, the initiator ACKs and
# buffers them out of order.  The joiner never resends ACKed packets, so
# once the retransmitted reset arrives the initiator must deliver the
# buffered packets behind it; if it does not, the handshake sits idle
# until the handshake timeout (~30s) tears the session down
# ("timed out during handshake") and it reconnects.
#
# Two uvpn nodes talk through a small userspace UDP relay that drops
# exactly the first SOFT_RESET sent by B and passes everything else, so
# B's next packets reach A before the reset's retransmission.  Only A
# runs a short reneg-sec, so A always starts the rekey and B joins it.
# The first byte of every datagram is (opcode << 3) | key_id and stays in
# the clear under tls-crypt, so the relay can pick out opcode 3.
#
#   [uvpn-rkA] uvpn A  --remote 127.0.0.1:1195 (reneg-sec 6)
#               rekey-relay 127.0.0.1:1195 -> 192.168.93.2:1194
#   [uvpn-rkB] uvpn B  listener (default reneg-sec)
#
# Checks: the rekey completes on both ends within REKEY_LIMIT seconds of
# A's "rekey: renegotiating", no "timed out during handshake" is logged,
# the relay really dropped a reset, and the tunnel still pings afterwards.
#
# Runs UNPRIVILEGED (unshare -r -m -n).  Usage: bash test/run-rekey-loss-test.sh

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[rekey-loss] ERROR: cannot create user namespaces"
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

A_NS="uvpn-rkA"
B_NS="uvpn-rkB"
VPN_PORT=1194
RELAY_PORT=1195
CONNECT_TIMEOUT=30
RENEG_SEC=6                   # A only; B keeps the default
REKEY_START_TIMEOUT=30        # tunnel up -> A starts the rekey
REKEY_LIMIT=10                # rekey start -> "rekey complete" on both ends
A_TRANSPORT=192.168.93.1
B_TRANSPORT=192.168.93.2
A_VPN=10.93.0.1
B_VPN=10.93.0.2

A_LOG="/tmp/uvpn-rekeyloss-A-$$.log"
B_LOG="/tmp/uvpn-rekeyloss-B-$$.log"
RELAY_LOG="/tmp/uvpn-rekeyloss-relay-$$.log"
RELAY_PY="/tmp/uvpn-rekeyloss-relay-$$.py"
A_CONF="/tmp/uvpn-rekeyloss-A-$$.conf"
B_CONF="/tmp/uvpn-rekeyloss-B-$$.conf"
A_PID=""; B_PID=""; RELAY_PID=""

cleanup() {
    local rc=$?
    [ -n "$A_PID" ] && kill "$A_PID" 2>/dev/null || true
    [ -n "$B_PID" ] && kill "$B_PID" 2>/dev/null || true
    [ -n "$RELAY_PID" ] && kill "$RELAY_PID" 2>/dev/null || true
    sleep 0.3
    ip netns del "$A_NS" 2>/dev/null || true
    ip netns del "$B_NS" 2>/dev/null || true
    if [ $rc -eq 0 ]; then
        echo "[rekey-loss] ✓ PASSED"
    else
        echo "[rekey-loss] ✗ FAILED (exit code $rc)"
        echo "=== relay ==="; cat "$RELAY_LOG" 2>/dev/null || echo "  (empty)"
        echo "=== node A ==="; tail -30 "$A_LOG" 2>/dev/null || echo "  (empty)"
        echo "=== node B ==="; tail -30 "$B_LOG" 2>/dev/null || echo "  (empty)"
    fi
    rm -f "$A_LOG" "$B_LOG" "$RELAY_LOG" "$RELAY_PY" "$A_CONF" "$B_CONF"
    exit $rc
}
trap cleanup EXIT

check_prereqs() {
    [ -x "$UVPN" ] || { echo "[rekey-loss] ERROR: $UVPN not found"; return 1; }
    command -v python3 >/dev/null || { echo "[rekey-loss] ERROR: python3 needed for the relay"; return 1; }
    [ -c /dev/net/tun ] || { echo "[rekey-loss] ERROR: /dev/net/tun missing"; return 1; }
    if [ ! -f "$CERTS_DIR/nodeA.crt" ] || [ ! -f "$CERTS_DIR/nodeB.crt" ] ||
       [ ! -f "$CERTS_DIR/tc.key" ]; then
        bash "$SCRIPT_DIR/gen-certs.sh"
    fi
}

setup_namespaces() {
    echo "[rekey-loss] Setting up namespaces..."
    ip netns del "$A_NS" 2>/dev/null || true
    ip netns del "$B_NS" 2>/dev/null || true
    ip netns add "$A_NS"; ip netns add "$B_NS"
    ip link add vethA netns "$A_NS" type veth peer name vethB netns "$B_NS"
    ip -n "$A_NS" addr add "$A_TRANSPORT/24" dev vethA
    ip -n "$A_NS" link set vethA up; ip -n "$A_NS" link set lo up
    ip -n "$B_NS" addr add "$B_TRANSPORT/24" dev vethB
    ip -n "$B_NS" link set vethB up; ip -n "$B_NS" link set lo up
    ip netns exec "$A_NS" ping -c1 -W2 "$B_TRANSPORT" >/dev/null 2>&1 \
        || { echo "[rekey-loss] ERROR: transport link failed"; return 1; }
}

write_relay() {
    cat > "$RELAY_PY" <<'PY'
import socket, select, sys
lport = int(sys.argv[1]); baddr = (sys.argv[2], int(sys.argv[3]))
a_side = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
a_side.bind(("127.0.0.1", lport))
b_side = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
a_addr = None; dropped = False
SOFT_RESET = 3
while True:
    r, _, _ = select.select([a_side, b_side], [], [])
    for s in r:
        data, addr = s.recvfrom(65535)
        if s is a_side:
            a_addr = addr
            b_side.sendto(data, baddr)
            continue
        if a_addr is None:
            continue
        # Drop B's first SOFT_RESET (the reset it mirrors when joining
        # A's rekey); everything after it, its retransmission included,
        # passes.
        if not dropped and data and data[0] >> 3 == SOFT_RESET:
            dropped = True
            print("DROP SOFT_RESET from B (key_id %d, %d bytes)"
                  % (data[0] & 7, len(data)), flush=True)
            continue
        a_side.sendto(data, a_addr)
PY
}

# write_conf <file> <vpn-ip> <peer-node> <reneg-sec or ""> [remote-ip remote-port]
write_conf() {
    local conf=$1 ip=$2 peer=$3 reneg=$4
    {
        echo "port $VPN_PORT"
        echo "dev tun0"
        echo "ifconfig $ip"
        echo "keepalive 2 10"
        [ -n "$reneg" ] && echo "reneg-sec $reneg"
        echo "<peer>"
        echo "name node-$peer"
        echo "peer-fingerprint $(cat "$CERTS_DIR/node$peer.fp")"
        [ $# -ge 6 ] && echo "remote $5 $6"
        echo "</peer>"
        echo "<tls-crypt>"
        cat "$CERTS_DIR/tc.key"
        echo "</tls-crypt>"
    } > "$conf"
    chmod 600 "$conf"
}

start_all() {
    write_conf "$B_CONF" "$B_VPN" A ""
    write_conf "$A_CONF" "$A_VPN" B "$RENEG_SEC" 127.0.0.1 "$RELAY_PORT"

    echo "[rekey-loss] Starting node B (listener, default reneg-sec)..."
    ip netns exec "$B_NS" "$UVPN" --config "$B_CONF" \
        --cert "$CERTS_DIR/nodeB.crt" --key "$CERTS_DIR/nodeB.key" \
        >>"$B_LOG" 2>&1 &
    B_PID=$!
    echo "[rekey-loss] Starting the relay (drops B's first SOFT_RESET)..."
    ip netns exec "$A_NS" python3 "$RELAY_PY" "$RELAY_PORT" \
        "$B_TRANSPORT" "$VPN_PORT" >>"$RELAY_LOG" 2>&1 &
    RELAY_PID=$!
    sleep 0.5
    echo "[rekey-loss] Starting node A (reneg-sec $RENEG_SEC, through the relay)..."
    ip netns exec "$A_NS" "$UVPN" --config "$A_CONF" \
        --cert "$CERTS_DIR/nodeA.crt" --key "$CERTS_DIR/nodeA.key" \
        >>"$A_LOG" 2>&1 &
    A_PID=$!
}

alive() {
    kill -0 "$A_PID" 2>/dev/null && kill -0 "$B_PID" 2>/dev/null \
        && kill -0 "$RELAY_PID" 2>/dev/null \
        || { echo "[rekey-loss] ERROR: a process died"; return 1; }
}

wait_for_tunnel() {
    echo "[rekey-loss] Waiting for the tunnel..."
    local start=$SECONDS
    while [ $((SECONDS - start)) -lt "$CONNECT_TIMEOUT" ]; do
        alive
        if ip netns exec "$A_NS" ping -c1 -W1 "$B_VPN" >/dev/null 2>&1; then
            echo "[rekey-loss] Tunnel up after $((SECONDS - start))s."
            return 0
        fi
        sleep 1
    done
    echo "[rekey-loss] ERROR: tunnel never came up"
    return 1
}

rekey_check() {
    echo "[rekey-loss] Waiting for A to start the rekey..."
    local start=$SECONDS
    until grep -q 'rekey: renegotiating' "$A_LOG"; do
        alive
        if [ $((SECONDS - start)) -ge "$REKEY_START_TIMEOUT" ]; then
            echo "[rekey-loss] ERROR: A never started a rekey"
            return 1
        fi
        sleep 0.2
    done
    if grep -q 'rekey: renegotiating' "$B_LOG"; then
        echo "[rekey-loss] ERROR: B started a rekey of its own (test assumes A initiates)"
        return 1
    fi

    echo "[rekey-loss] Rekey started; waiting up to ${REKEY_LIMIT}s for both ends..."
    local t0=$EPOCHREALTIME t
    while :; do
        alive
        if grep -q 'rekey complete' "$A_LOG" && grep -q 'rekey complete' "$B_LOG"; then
            break
        fi
        t=$(awk -v a="$t0" -v b="$EPOCHREALTIME" 'BEGIN { printf "%d", b - a }')
        if [ "$t" -ge "$REKEY_LIMIT" ]; then
            echo "[rekey-loss] ERROR: rekey not complete ${REKEY_LIMIT}s after it started" \
                 "(stalled handshake?)"
            return 1
        fi
        sleep 0.1
    done
    t=$(awk -v a="$t0" -v b="$EPOCHREALTIME" 'BEGIN { printf "%.1f", b - a }')
    echo "[rekey-loss] Rekey complete on both ends after ${t}s."

    if ! grep -q 'DROP SOFT_RESET' "$RELAY_LOG"; then
        echo "[rekey-loss] ERROR: the relay never dropped a SOFT_RESET (test did not bite)"
        return 1
    fi
    echo "[rekey-loss] Relay: $(grep 'DROP SOFT_RESET' "$RELAY_LOG")"

    if grep -q 'timed out during handshake' "$A_LOG" "$B_LOG"; then
        echo "[rekey-loss] ERROR: a session timed out during the handshake"
        return 1
    fi

    ip netns exec "$A_NS" ping -c3 -W2 -i0.3 "$B_VPN" >/dev/null \
        || { echo "[rekey-loss] ERROR: tunnel broken after the rekey"; return 1; }
    echo "[rekey-loss] Tunnel pings on the new keys."
}

echo "=================================================="
echo " uvpn rekey with the joiner's SOFT_RESET lost"
echo "=================================================="
echo
check_prereqs
setup_namespaces
write_relay
start_all
wait_for_tunnel
rekey_check
