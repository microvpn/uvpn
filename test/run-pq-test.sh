#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-pq-test.sh — post-quantum key exchange, others only with tls-groups
#
# By default uvpn accepts nothing but TLS 1.3 with the hybrid ML-KEM groups
# X25519MLKEM768 and SecP384r1MLKEM1024, and derives data keys only from
# the TLS keying-material exporter (EKM).  A reference OpenVPN-compatible
# p2p peer is restricted in turn to:
#
#   default groups             -> accepted, X25519MLKEM768 + EKM, and
#                                 every rekey stays post-quantum
#   SecP384r1MLKEM1024 only    -> accepted (HelloRetryRequest path)
#   X25519 only (classical)    -> rejected
#   SecP256r1MLKEM768 only     -> rejected (excluded hybrid)
#   TLS 1.2 at most            -> rejected
#
# Each case runs with uvpn initiating, and the refusal is also checked with
# uvpn responding.  Pulling from a server:
#
#   default groups             -> accepted, X25519MLKEM768
#   X25519 only (classical)    -> rejected
#   X25519 only, and uvpn has tls-groups X25519MLKEM768:X25519
#                              -> accepted, with a warning
#   the same with tls-groups in the server's <pull> block only
#                              -> accepted, with a warning: it is the
#                                 server's own setting
#   the same with the global tls-groups, and the server in a <pull>
#   block that has its own (the default) list
#                              -> rejected
#
# A tls-groups list that is not plain group names the TLS library takes
# stops uvpn at start.
#
# A rejected case must end in a TLS alert, with both
# sides still running, and never activate a data channel or derive keys.
#
# Runs UNPRIVILEGED (unshare -r -m -n), like the other interop tests.
#
# Usage:  bash test/run-pq-test.sh

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[pq] ERROR: cannot create user namespaces (unshare -r -m -n failed)"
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

REF_NS="uvpn-pqref"
CLI_NS="uvpn-pqcli"
VPN_PORT=1194
CONNECT_TIMEOUT=30
REJECT_WAIT=15
REKEY_TIMEOUT=60
CLI_RENEG=8

REF_TRANSPORT=192.168.95.1
CLI_TRANSPORT=192.168.95.2
REF_VPN=10.95.0.1
CLI_VPN=10.95.0.2
PQ_GROUPS='X25519MLKEM768|SecP384r1MLKEM1024'

REF_LOG="/tmp/uvpn-pq-ref-$$.log"
CLI_LOG="/tmp/uvpn-pq-cli-$$.log"
CLI_CONF="/tmp/uvpn-pq-cli-$$.conf"
REF_PID=""
CLI_PID=""
CASE=""

stop_peers() {
    [ -n "$CLI_PID" ] && kill "$CLI_PID" 2>/dev/null || true
    [ -n "$REF_PID" ] && kill "$REF_PID" 2>/dev/null || true
    [ -n "$CLI_PID" ] && wait "$CLI_PID" 2>/dev/null || true
    [ -n "$REF_PID" ] && wait "$REF_PID" 2>/dev/null || true
    CLI_PID=""
    REF_PID=""
}

cleanup() {
    local rc=$?

    stop_peers
    ip netns del "$REF_NS" 2>/dev/null || true
    ip netns del "$CLI_NS" 2>/dev/null || true
    if [ $rc -eq 0 ]; then
        echo "[pq] ✓ PASSED"
    else
        echo "[pq] ✗ FAILED in case '$CASE' (exit code $rc)"
        echo; echo "=== reference peer log ==="; cat "$REF_LOG" 2>/dev/null || true
        echo; echo "=== uvpn log ==="; cat "$CLI_LOG" 2>/dev/null || true
    fi
    rm -f "$REF_LOG" "$CLI_LOG" "$CLI_CONF"
    exit $rc
}
trap cleanup EXIT

[ -x "$UVPN" ] || { echo "[pq] ERROR: $UVPN not found"; exit 1; }
[ -n "$OPENVPN_BIN" ] || { echo "[pq] ERROR: no OpenVPN-compatible reference >= 2.7.0 (set OPENVPN_BIN)"; exit 1; }
[ -f "$CERTS_DIR/nodeA.crt" ] && [ -f "$CERTS_DIR/tc.key" ] || bash "$SCRIPT_DIR/gen-certs.sh"

ip netns add "$REF_NS"
ip netns add "$CLI_NS"
ip link add vethR type veth peer name vethC
ip link set vethR netns "$REF_NS"
ip link set vethC netns "$CLI_NS"
ip netns exec "$REF_NS" ip addr add "$REF_TRANSPORT/24" dev vethR
ip netns exec "$REF_NS" ip link set vethR up
ip netns exec "$REF_NS" ip link set lo up
ip netns exec "$CLI_NS" ip addr add "$CLI_TRANSPORT/24" dev vethC
ip netns exec "$CLI_NS" ip link set vethC up
ip netns exec "$CLI_NS" ip link set lo up

# start_ref <init|resp|pull|pullblock> <extra args...>: reference p2p
# tls-server when uvpn initiates, p2p tls-client connecting to uvpn when it
# responds, and a --server when uvpn pulls
start_ref() {
    local role

    case "$1" in
    init)
        role=(--lport "$VPN_PORT" --tls-server --dh none
              --ifconfig "$REF_VPN" "$CLI_VPN") ;;
    pull|pullblock)
        role=(--lport "$VPN_PORT" --dh none --topology subnet
              --server "${REF_VPN%.*}.0" 255.255.255.0) ;;
    *)
        role=(--nobind --remote "$CLI_TRANSPORT" "$VPN_PORT" --tls-client
              --ifconfig "$REF_VPN" "$CLI_VPN") ;;
    esac
    shift
    # a reference server takes no renegotiation for its first key until
    # min(hand-window, reneg-sec/2) has passed (60s here by default): uvpn
    # starts one after CLI_RENEG
    ip netns exec "$REF_NS" "$OPENVPN_BIN" \
        --dev tun0 --dev-type tun --proto udp "${role[@]}" \
        --hand-window 10 \
        --cert "$CERTS_DIR/nodeB.crt" --key "$CERTS_DIR/nodeB.key" \
        --peer-fingerprint "$(sed 's/^SHA256://' "$CERTS_DIR/nodeA.fp")" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --cipher AES-256-GCM --data-ciphers AES-256-GCM \
        --keepalive 2 10 --reneg-sec 0 \
        --disable-occ --disable-dco --verb 4 \
        "$@" >"$REF_LOG" 2>&1 &
    REF_PID=$!
}

# start_cli <init|resp|pull|pullblock>: uvpn dials the reference, or only
# listens, the reference a <peer> (config file only); or it pulls from the
# reference as its server ('remote'), or as a <pull> block with
# $PULL_GROUPS as its tls-groups.  The rest stays on the CLI, with
# $CLI_ARGS added.
CLI_ARGS=()
start_cli() {
    local ifc=(--ifconfig "$CLI_VPN" "$REF_VPN")

    case "$1" in
    init|resp)
        {
            echo "<peer>"
            echo "name ref"
            echo "peer-fingerprint $(cat "$CERTS_DIR/nodeB.fp")"
            [ "$1" = init ] && echo "remote $REF_TRANSPORT $VPN_PORT"
            echo "</peer>"
        } > "$CLI_CONF" ;;
    pull)
        ifc=()
        {
            echo "remote $REF_TRANSPORT $VPN_PORT"
            echo "peer-fingerprint $(cat "$CERTS_DIR/nodeB.fp")"
        } > "$CLI_CONF" ;;
    pullblock)
        ifc=()
        {
            echo "<pull>"
            echo "name srv"
            echo "remote $REF_TRANSPORT $VPN_PORT"
            echo "peer-fingerprint $(cat "$CERTS_DIR/nodeB.fp")"
            [ -n "${PULL_GROUPS:-}" ] && echo "tls-groups $PULL_GROUPS"
            echo "</pull>"
        } > "$CLI_CONF" ;;
    esac
    chmod 600 "$CLI_CONF"
    ip netns exec "$CLI_NS" "$UVPN" \
        --config "$CLI_CONF" \
        --port "$VPN_PORT" --dev tun0 \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --cert "$CERTS_DIR/nodeA.crt" --key "$CERTS_DIR/nodeA.key" \
        "${ifc[@]}" "${CLI_ARGS[@]}" \
        --keepalive 2 10 --reneg-sec "$CLI_RENEG" \
        >"$CLI_LOG" 2>&1 &
    CLI_PID=$!
}

tunnel_up() {
    ip netns exec "$CLI_NS" ping -c1 -W1 "$REF_VPN" >/dev/null 2>&1 &&
        ip netns exec "$REF_NS" ping -c1 -W1 "$CLI_VPN" >/dev/null 2>&1
}

# Every handshake uvpn logged must be TLS 1.3 on an allowed group
all_handshakes_pq() {
    local bad

    bad=$(grep -E ', key exchange ' "$CLI_LOG" |
          grep -v -E "TLSv1\.3, key exchange ($PQ_GROUPS)$" || true)
    [ -z "$bad" ] || { echo "[pq] ERROR: non post-quantum handshake: $bad"; return 1; }
}

# expect_accept <expected group> <rekeys to observe>
expect_accept() {
    local group=$1 rekeys=$2 start=$SECONDS

    until tunnel_up; do
        if [ $((SECONDS - start)) -ge "$CONNECT_TIMEOUT" ]; then
            echo "[pq] ERROR: tunnel did not come up"
            return 1
        fi
        sleep 1
    done
    # OpenSSL names some groups in lower case (x25519)
    grep -qi "TLSv1.3, key exchange $group\$" "$CLI_LOG" ||
        { echo "[pq] ERROR: expected key exchange $group"; return 1; }
    grep -q "data keys from TLS-EKM" "$CLI_LOG" ||
        { echo "[pq] ERROR: data keys not derived via EKM"; return 1; }
    if [ "$rekeys" -gt 0 ]; then
        start=$SECONDS
        until [ "$(grep -c 'rekey complete' "$CLI_LOG" || true)" -ge "$rekeys" ]; do
            if [ $((SECONDS - start)) -ge "$REKEY_TIMEOUT" ]; then
                echo "[pq] ERROR: timeout waiting for $rekeys rekeys"
                return 1
            fi
            sleep 1
        done
        tunnel_up || { echo "[pq] ERROR: tunnel broken after rekey"; return 1; }
    fi
    if [ "$group" = X25519 ]; then
        grep -qi "WARNING: key exchange X25519, no post-quantum protection" "$CLI_LOG" ||
            { echo "[pq] ERROR: no warning for X25519"; return 1; }
        return 0
    fi
    all_handshakes_pq
}

expect_reject() {
    sleep "$REJECT_WAIT"
    if tunnel_up || grep -q -E 'data channel active|data keys from' "$CLI_LOG"; then
        echo "[pq] ERROR: classical or excluded key exchange was accepted"
        return 1
    fi
    kill -0 "$CLI_PID" 2>/dev/null ||
        { echo "[pq] ERROR: uvpn died instead of refusing the peer"; return 1; }
    kill -0 "$REF_PID" 2>/dev/null ||
        { echo "[pq] ERROR: reference peer exited (bad option?)"; return 1; }
    grep -q -E 'alert:? (handshake failure|protocol version)|no suitable key share|unsupported protocol' \
        "$CLI_LOG" "$REF_LOG" ||
        { echo "[pq] ERROR: no TLS alert logged for the refusal"; return 1; }
}

# run_case <name> <init|resp> <accept GROUP REKEYS | reject> -- <reference args...>
run_case() {
    CASE=$1
    local dir=$2
    shift 2
    local mode=$1 group="" rekeys=0
    shift
    if [ "$mode" = accept ]; then
        group=$1 rekeys=$2
        shift 2
    fi
    [ "$1" = "--" ] && shift

    local who=initiates
    [ "$dir" = resp ] && who=responds
    [ "$dir" = pull ] && who=pulls
    [ "$dir" = pullblock ] && who="pulls (a <pull>)"
    echo "[pq] case: $CASE, uvpn $who (expect $mode)"
    start_ref "$dir" "$@"
    start_cli "$dir"
    if [ "$mode" = accept ]; then
        expect_accept "$group" "$rekeys"
    else
        expect_reject
    fi
    stop_peers
    echo "[pq]   ok"
}

echo "[pq] Using $("$OPENVPN_BIN" --version | head -1)"
run_case "default groups"          init accept X25519MLKEM768 2     --
run_case "SecP384r1MLKEM1024 only" init accept SecP384r1MLKEM1024 0 -- --tls-groups SecP384r1MLKEM1024
run_case "X25519 only"             init reject                      -- --tls-groups X25519
run_case "SecP256r1MLKEM768 only"  init reject                      -- --tls-groups SecP256r1MLKEM768
run_case "TLS 1.2 at most"         init reject                      -- --tls-version-max 1.2
run_case "default groups"          resp accept X25519MLKEM768 0     --
run_case "X25519 only"             resp reject                      -- --tls-groups X25519
run_case "TLS 1.2 at most"         resp reject                      -- --tls-version-max 1.2
run_case "default groups"          pull accept X25519MLKEM768 0     --
run_case "X25519 only"             pull reject                      -- --tls-groups X25519
CLI_ARGS=(--tls-groups X25519MLKEM768:X25519)
run_case "X25519 only, allowed"    pull accept X25519 0             -- --tls-groups X25519
CLI_ARGS=()
PULL_GROUPS=X25519MLKEM768:X25519
run_case "X25519 only, allowed for the server" pullblock accept X25519 0 -- --tls-groups X25519
PULL_GROUPS=X25519MLKEM768 CLI_ARGS=(--tls-groups X25519MLKEM768:X25519)
run_case "X25519 only, the <pull>'s own list" pullblock reject -- --tls-groups X25519
PULL_GROUPS="" CLI_ARGS=()

# bad_groups LIST: uvpn, answering only (no server to set up), must stop
bad_groups() {
    local out

    echo "[pq] case: tls-groups $1 stops uvpn at start"
    printf '<peer>\nname ref\npeer-fingerprint %s\n</peer>\n' \
        "$(cat "$CERTS_DIR/nodeB.fp")" > "$CLI_CONF"
    if out=$(ip netns exec "$CLI_NS" timeout 5 "$UVPN" --config "$CLI_CONF" \
            --port "$VPN_PORT" --dev tun0 --tls-crypt "$CERTS_DIR/tc.key" \
            --cert "$CERTS_DIR/nodeA.crt" --key "$CERTS_DIR/nodeA.key" \
            --ifconfig "$CLI_VPN" "$REF_VPN" \
            --tls-groups "$1" 2>&1); then
        echo "[pq] ERROR: uvpn started with tls-groups $1"
        exit 1
    fi
    grep -qF "tls-groups $1: not a list" <<<"$out" ||
        { echo "[pq] ERROR: no tls-groups error: $(tail -1 <<<"$out")"; exit 1; }
    echo "[pq]   ok"
}
bad_groups NoSuchGroup
bad_groups '*X25519MLKEM768:X25519'
