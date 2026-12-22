#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-splitdns-test.sh — split DNS on an embedder's device
#
# embed-host (see run-embed-test.sh) against a stock OpenVPN-compatible
# --server pushing more than one "dns server", each served by fake-dns.py
# answering a distinct address.  Each query goes to the one resolver the
# embedder is told, A, and must be answered by its record's server, the
# reply coming from A:
#
#   1. a record for all names (A) and one for corp.example: the system is
#      told A alone, a corp.example name is answered by the second
#      server, another name by A;
#   2. records for lab.example (A) and corp.example only, with the
#      platform table resolving out of the tunnel: corp.example and
#      lab.example names are answered by their servers, any other by the
#      server outside, through resolve_outside and uvpn_dns_answer.
#
# Each in two runs of the engine in one process.  Runs UNPRIVILEGED
# (unshare -r -m -n).
#
# Usage:  bash test/run-splitdns-test.sh

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[splitdns] ERROR: cannot create user namespaces"
        exit 1
    fi
    export UVPN_TEST_UNSHARED=1
    exec unshare -r -m -n bash "$0" "$@"
fi

mount -t tmpfs tmpfs /run

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="$SCRIPT_DIR/../build"
UVPN="${UVPN_BIN:-$BUILD_DIR/uvpn}"
HOST="$(dirname "$UVPN")/embed-host"
CERTS_DIR="$SCRIPT_DIR/certs"

source "$SCRIPT_DIR/lib-openvpn.sh"
OPENVPN_BIN="$(openvpn_pick "${OPENVPN_BIN:-}" || true)"

LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
if [ -d "$LIBDCO_BUILD" ]; then
    export LD_LIBRARY_PATH="$LIBDCO_BUILD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

SRV_NS="uvpn-sdsrv"
CLI_NS="uvpn-sdcli"
VPN_PORT=1194
CONNECT_TIMEOUT=30

SRV_TRANSPORT=192.168.95.1
CLI_TRANSPORT=192.168.95.2
SRV_VPN=10.95.0.1
DNS_A=10.95.0.53
DNS_B=10.95.0.54
# what each fake server answers
ANS_A=198.51.100.53
ANS_B=198.51.100.54
ANS_OUT=198.51.100.99

SRV_LOG="/tmp/uvpn-sd-srv-$$.log"
CLI_LOG="/tmp/uvpn-sd-cli-$$.log"
CONF="/tmp/uvpn-sd-$$.conf"
SRV_PID=""
CLI_PID=""
DNS_PIDS=()

cleanup() {
    local rc=$?

    [ -n "$CLI_PID" ] && kill "$CLI_PID" 2>/dev/null || true
    [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null || true
    for p in "${DNS_PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
    sleep 0.3
    ip netns del "$SRV_NS" 2>/dev/null || true
    ip netns del "$CLI_NS" 2>/dev/null || true

    if [ $rc -eq 0 ]; then
        echo "[splitdns] ✓ PASSED"
    else
        echo "[splitdns] ✗ FAILED (exit code $rc)"
        echo; echo "=== openvpn server log ==="; cat "$SRV_LOG" 2>/dev/null || true
        echo; echo "=== embed-host log ==="; cat "$CLI_LOG" 2>/dev/null || true
    fi
    rm -f "$SRV_LOG" "$CLI_LOG" "$CONF"
    exit $rc
}
trap cleanup EXIT

check_prereqs() {
    local ok=1

    [ -x "$HOST" ] || { echo "[splitdns] ERROR: $HOST not found"; ok=0; }
    [ -n "$OPENVPN_BIN" ] \
        || { echo "[splitdns] ERROR: no stock OpenVPN-compatible server >= 2.7.0"; ok=0; }
    command -v python3 >/dev/null \
        || { echo "[splitdns] ERROR: no python3"; ok=0; }
    [ -f "$CERTS_DIR/nodeA.crt" ] || bash "$SCRIPT_DIR/gen-certs.sh"
    [ "$ok" -eq 1 ]
}
check_prereqs

# --- namespaces ---------------------------------------------------- #
ip netns add "$SRV_NS"; ip netns add "$CLI_NS"
ip link add vethS type veth peer name vethC
ip link set vethS netns "$SRV_NS"; ip link set vethC netns "$CLI_NS"
ip netns exec "$SRV_NS" ip addr add "$SRV_TRANSPORT/24" dev vethS
ip netns exec "$SRV_NS" ip link set vethS up
ip netns exec "$SRV_NS" ip link set lo up
ip netns exec "$CLI_NS" ip addr add "$CLI_TRANSPORT/24" dev vethC
ip netns exec "$CLI_NS" ip link set vethC up
ip netns exec "$CLI_NS" ip link set lo up

# the DNS servers: two in the tunnel's subnet, behind the server, and one
# outside it, on the transport network
ip netns exec "$SRV_NS" ip addr add "$DNS_A/32" dev lo
ip netns exec "$SRV_NS" ip addr add "$DNS_B/32" dev lo
for s in "$ANS_A $DNS_A" "$ANS_B $DNS_B" "$ANS_OUT $SRV_TRANSPORT"; do
    # shellcheck disable=SC2086
    ip netns exec "$SRV_NS" python3 "$SCRIPT_DIR/fake-dns.py" $s &
    DNS_PIDS+=($!)
done

cat >"$CONF" <<EOF
port $VPN_PORT
remote $SRV_TRANSPORT $VPN_PORT
tls-crypt $CERTS_DIR/tc.key
cert $CERTS_DIR/nodeA.crt
key $CERTS_DIR/nodeA.key
peer-fingerprint $(cat "$CERTS_DIR/nodeB.fp")
keepalive 2 10
reneg-sec 0
EOF

# start_server PUSH... — a stock server pushing each option given
start_server() {
    local push=()

    for p in "$@"; do push+=(--push "$p"); done
    : >"$SRV_LOG"
    ip netns exec "$SRV_NS" "$OPENVPN_BIN" \
        --dev tun0 --dev-type tun \
        --proto udp --lport "$VPN_PORT" \
        --server 10.95.0.0 255.255.255.0 \
        --topology subnet \
        --dh none \
        --cert "$CERTS_DIR/nodeB.crt" \
        --key  "$CERTS_DIR/nodeB.key" \
        --peer-fingerprint "$(sed 's/^SHA256://' "$CERTS_DIR/nodeA.fp")" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --data-ciphers AES-256-GCM \
        "${push[@]}" \
        --keepalive 2 10 \
        --disable-dco \
        --verb 3 \
        >>"$SRV_LOG" 2>&1 &
    SRV_PID=$!
}

stop_server() {
    kill "$SRV_PID" 2>/dev/null || true
    wait "$SRV_PID" 2>/dev/null || true
    SRV_PID=""
}

# run_host NAMES [OUTSIDE] — embed-host asking for NAMES; 0 if it passed
run_host() {
    local rc=0

    : >"$CLI_LOG"
    EMBED_DNS="$1" EMBED_DNS_OUTSIDE="${2:-}" \
        ip netns exec "$CLI_NS" "$HOST" "$CONF" "$SRV_VPN" 0 >>"$CLI_LOG" 2>&1 &
    CLI_PID=$!
    wait "$CLI_PID" || rc=$?
    CLI_PID=""
    [ "$rc" = 0 ] && grep "^embed-host: PASS$" "$CLI_LOG" >/dev/null
}

# answered NAME ADDR — NAME answered ADDR, from A, in both runs
answered() {
    [ "$(grep -c "^embed-host: dns $1: $2 from $DNS_A$" "$CLI_LOG")" = 2 ] \
        || { echo "[splitdns] ERROR: $1 not answered $2 from $DNS_A:"; grep "^embed-host: dns $1:" "$CLI_LOG"; exit 1; }
    echo "[splitdns] $1: $2, from $DNS_A."
}

# the DNS records of each set committed with an address
dns_sets() {
    grep "^embed-host: set dns" "$CLI_LOG" | LC_ALL=C sort -u
}

# --- 1: a record for all names and one for corp.example ------------- #
echo "[splitdns] 1: records for all names and for corp.example"
start_server \
    "dns server 1 address $DNS_A" \
    "dns server 2 address $DNS_B" \
    "dns server 2 resolve-domains corp.example"
run_host "www.corp.example www.example.org" \
    || { echo "[splitdns] ERROR: embed-host failed"; exit 1; }
stop_server

want="embed-host: set dns-block=1
embed-host: set dns=$DNS_A"
[ "$(dns_sets)" = "$want" ] \
    || { echo "[splitdns] ERROR: DNS committed:"; dns_sets; exit 1; }
echo "[splitdns] the system is told $DNS_A alone."
answered www.corp.example "$ANS_B"
answered www.example.org "$ANS_A"
grep "uvpn: split DNS over 2 records" "$CLI_LOG" >/dev/null \
    || { echo "[splitdns] ERROR: split DNS not on"; exit 1; }

# --- 2: records for some names only, the rest outside ---------------- #
echo "[splitdns] 2: records for lab.example and corp.example, the rest outside"
start_server \
    "dns server 1 address $DNS_A" \
    "dns server 1 resolve-domains lab.example" \
    "dns server 2 address $DNS_B" \
    "dns server 2 resolve-domains corp.example"
run_host "www.corp.example www.lab.example www.example.org" "$SRV_TRANSPORT" \
    || { echo "[splitdns] ERROR: embed-host failed"; exit 1; }
stop_server

want="embed-host: set dns=$DNS_A lab.example corp.example"
[ "$(dns_sets)" = "$want" ] \
    || { echo "[splitdns] ERROR: DNS committed:"; dns_sets; exit 1; }
echo "[splitdns] the system is told $DNS_A for both domains."
answered www.corp.example "$ANS_B"
answered www.lab.example "$ANS_A"
answered www.example.org "$ANS_OUT"
[ "$(grep -c "^embed-host: outside: query [0-9]*: answer taken: 0$" "$CLI_LOG")" -ge 2 ] \
    || { echo "[splitdns] ERROR: the answers from outside:"; grep "^embed-host: outside" "$CLI_LOG"; exit 1; }
echo "[splitdns] the other name resolved outside, its answer from $DNS_A."
