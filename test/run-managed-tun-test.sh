#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-managed-tun-test.sh — the Android embedding contract, on Linux
#
# Exercises uvpn's managed-tun mode (--tun-fd) against a stock OpenVPN
# --server, faithfully mimicking what the Android VpnService/JNI layer
# does, with this script playing the Java side:
#
#   1. tun-fd-helper.c (compiled here) creates the tun device and execs
#      uvpn with only the FD — like VpnService.establish().detachFd()
#   2. uvpn runs pull over the userspace data plane on that fd and, since
#      it does not own the device, reports interface configuration as
#      parseable "managed-tun:" log lines instead of running ip(8)
#   3. this script reacts to those lines exactly like the Kotlin service
#      would react to the JNI callbacks: it applies the pushed address,
#      brings the link up and installs the gateway route
#   4. the tunnel must then carry traffic both ways, and a SIGTERM must
#      tear it down cleanly (addr-del/route-del lines)
#
# Also checked: the socket-created hook fires (Android would protect()
# the fd there), and uvpn itself never touches the system (no address
# appears before this script installs it).
#
# Runs UNPRIVILEGED (unshare -r -m -n).  Needs a C compiler for the
# helper.
#
# Usage:  bash test/run-managed-tun-test.sh

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[managed-tun] ERROR: cannot create user namespaces"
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

SRV_NS="uvpn-mtsrv"
CLI_NS="uvpn-mtcli"
VPN_PORT=1194
CONNECT_TIMEOUT=30

SRV_TRANSPORT=192.168.97.1
CLI_TRANSPORT=192.168.97.2
VPN_NET=10.97.0.0
VPN_MASK=255.255.255.0
SRV_VPN=10.97.0.1
CLI_VPN=10.97.0.2
TUN_IF=mtun0
TUN_MTU=1416
# Single-address placeholder the embedder puts on the tun (MUST match uvpn's
# UVPN_MT_PLACEHOLDER4 and UvpnVpnService.PLACEHOLDER_V4). uvpn source-NATs it
# to/from each server's pushed address in the data plane; on the kernel backend
# the SNAT is a no-op and the pushed address would also work, but the userspace
# (udco) backend rewrites it — so the tun MUST carry the placeholder, exactly
# as the Android VpnService does.
PLACEHOLDER_V4=192.0.0.8

SRV_LOG="/tmp/uvpn-mt-srv-$$.log"
CLI_LOG="/tmp/uvpn-mt-cli-$$.log"
HELPER="/tmp/uvpn-mt-helper-$$"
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
        echo "[managed-tun] ✓ PASSED"
    else
        echo "[managed-tun] ✗ FAILED (exit code $rc)"
        echo; echo "=== openvpn server log ==="; cat "$SRV_LOG" 2>/dev/null || true
        echo; echo "=== uvpn log ==="; cat "$CLI_LOG" 2>/dev/null || true
    fi
    rm -f "$SRV_LOG" "$CLI_LOG" "$HELPER"
    exit $rc
}
trap cleanup EXIT

check_prereqs() {
    local ok=1

    [ -x "$UVPN" ] || { echo "[managed-tun] ERROR: $UVPN not found"; ok=0; }
    [ -n "$OPENVPN_BIN" ] \
        || { echo "[managed-tun] ERROR: no stock OpenVPN >= 2.7.0"; ok=0; }
    command -v cc >/dev/null \
        || { echo "[managed-tun] ERROR: no C compiler"; ok=0; }
    [ -c /dev/net/tun ] \
        || { echo "[managed-tun] ERROR: /dev/net/tun missing"; ok=0; }
    [ -f "$CERTS_DIR/nodeA.crt" ] || bash "$SCRIPT_DIR/gen-certs.sh"
    [ "$ok" -eq 1 ]
}

echo "[managed-tun] Building tun-fd-helper..."
check_prereqs
cc -O2 -o "$HELPER" "$SCRIPT_DIR/tun-fd-helper.c"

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

# --- stock server -------------------------------------------------- #
echo "[managed-tun] Starting $("$OPENVPN_BIN" --version | head -1 | awk '{print $1, $2}') --server..."
ip netns exec "$SRV_NS" "$OPENVPN_BIN" \
    --dev tun0 --dev-type tun \
    --proto udp --lport "$VPN_PORT" \
    --server "$VPN_NET" "$VPN_MASK" \
    --topology subnet \
    --dh none \
    --cert "$CERTS_DIR/nodeB.crt" \
    --key  "$CERTS_DIR/nodeB.key" \
    --peer-fingerprint "$(sed 's/^SHA256://' "$CERTS_DIR/nodeA.fp")" \
    --tls-crypt "$CERTS_DIR/tc.key" \
    --data-ciphers AES-256-GCM \
    --push "route 172.16.99.0 255.255.255.0" \
    --push "dhcp-option DNS 10.97.0.1" \
    --push "dns server 2 address 10.97.0.53 [FD00:97:0::53]:5353" \
    --push "dns server 1 address 10.97.0.54" \
    --push "dns server 1 resolve-domains corp.example vpn.example" \
    --push "dns server 3 address 10.97.0.53" \
    --push "dns server 4 address 10.97.0.55" \
    --push "dns server 4 transport DoT" \
    --keepalive 2 10 \
    --disable-dco \
    --verb 3 \
    >>"$SRV_LOG" 2>&1 &
SRV_PID=$!

# --- uvpn behind the helper (the "VpnService") ---------------------- #
echo "[managed-tun] Starting uvpn over an externally-created tun fd..."
ip netns exec "$CLI_NS" "$HELPER" "$TUN_IF" "$TUN_MTU" \
    "$UVPN" \
        --tun-fd FD \
        --port "$VPN_PORT" \
        --dev "$TUN_IF" \
        --remote "$SRV_TRANSPORT" "$VPN_PORT" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --cert "$CERTS_DIR/nodeA.crt" \
        --key "$CERTS_DIR/nodeA.key" \
        --peer-fingerprint "$(cat "$CERTS_DIR/nodeB.fp")" \
        --keepalive 2 10 \
        --reneg-sec 0 \
    >>"$CLI_LOG" 2>&1 &
CLI_PID=$!

# --- wait for uvpn to report the pushed configuration --------------- #
echo "[managed-tun] Waiting for the pushed config to be reported (up to ${CONNECT_TIMEOUT}s)..."
deadline=$(( $(date +%s) + CONNECT_TIMEOUT ))
while ! grep -q "managed-tun: configured" "$CLI_LOG" 2>/dev/null; do
    [ "$(date +%s)" -lt "$deadline" ] \
        || { echo "[managed-tun] ERROR: no managed-tun configured report within ${CONNECT_TIMEOUT}s"; exit 1; }
    kill -0 "$CLI_PID" 2>/dev/null \
        || { echo "[managed-tun] ERROR: uvpn died"; exit 1; }
    sleep 0.5
done

echo
echo "[managed-tun] --- Contract checks ---"

# socket-created hook (Android: protect() the transport socket here)
grep -q "managed-tun: socket-created [0-9]" "$CLI_LOG" \
    || { echo "[managed-tun] ERROR: no socket-created report"; exit 1; }
echo "[managed-tun] socket-created hook fired."

# uvpn must NOT have configured the system itself
# grep -q exits at the first match, so a producer still writing dies of SIGPIPE
# and pipefail fails the check; capture the output first, then grep it.
addrs=$(ip netns exec "$CLI_NS" ip addr show dev "$TUN_IF" || true)
if grep -q "inet " <<<"$addrs"; then
    echo "[managed-tun] ERROR: an address appeared without the embedder installing it"
    exit 1
fi
echo "[managed-tun] device untouched by uvpn (embedder owns it)."

# --- act on the reports, exactly like UvpnVpnService would ---------- #
# The service puts the FIXED placeholder on its single-address tun (not the
# server's pushed address) and lets uvpn source-NAT it; the addr-add report
# only tells the embedder an address was assigned (and its family).
ADDR=$(grep -o "managed-tun: addr-add $TUN_IF [0-9./]*" "$CLI_LOG" | awk 'NR==1 {print $4}')
ROUTE=$(grep -o "managed-tun: route-add $TUN_IF [0-9./]*" "$CLI_LOG" | awk 'NR==1 {print $4}')
[ -n "$ADDR" ] || { echo "[managed-tun] ERROR: no addr-add report"; exit 1; }
[ -n "$ROUTE" ] || { echo "[managed-tun] ERROR: no route-add report"; exit 1; }
[ "${ADDR%%/*}" = "$CLI_VPN" ] \
    || { echo "[managed-tun] ERROR: pushed addr $ADDR != expected $CLI_VPN"; exit 1; }
echo "[managed-tun] reported: addr $ADDR, route $ROUTE — applying placeholder $PLACEHOLDER_V4 (the 'Builder' role)..."
ip netns exec "$CLI_NS" ip addr add "$PLACEHOLDER_V4/32" dev "$TUN_IF"
ip netns exec "$CLI_NS" ip link set "$TUN_IF" up
ip netns exec "$CLI_NS" ip route add "$ROUTE" dev "$TUN_IF" src "$PLACEHOLDER_V4"

# server-pushed route, DNS and the one-shot configured signal
grep -q "managed-tun: route-add $TUN_IF 172.16.99.0/24" "$CLI_LOG" \
    || { echo "[managed-tun] ERROR: pushed route not reported"; exit 1; }
# "dns server"s pushed: lowest N first, each with its domains, an address
# pushed twice once, DoT not used; and, as in stock 2.6+, no dhcp-option DNS
DNS_GOT=$(grep -o "managed-tun: dns-add .*" "$CLI_LOG" | cut -d' ' -f3- | paste -sd'|')
DNS_WANT="10.97.0.54 domains=corp.example,vpn.example|10.97.0.53|fd00:97::53"
[ "$DNS_GOT" = "$DNS_WANT" ] \
    || { echo "[managed-tun] ERROR: DNS reported as '$DNS_GOT', want '$DNS_WANT'"; exit 1; }
[ "$(grep -c "managed-tun: configured" "$CLI_LOG")" = 1 ] \
    || { echo "[managed-tun] ERROR: configured signal missing or repeated"; exit 1; }
echo "[managed-tun] pushed route + DNS + configured reported."
ip netns exec "$CLI_NS" ip route add 172.16.99.0/24 dev "$TUN_IF" src "$PLACEHOLDER_V4"

# --- data plane ------------------------------------------------------ #
echo
echo "[managed-tun] --- Data plane (bidirectional) ---"
ip netns exec "$CLI_NS" ping -c3 -W2 -i0.3 "$SRV_VPN" >/dev/null \
    || { echo "[managed-tun] ERROR: ping client -> server failed"; exit 1; }
ip netns exec "$SRV_NS" ping -c3 -W2 -i0.3 "$CLI_VPN" >/dev/null \
    || { echo "[managed-tun] ERROR: ping server -> client failed"; exit 1; }
echo "[managed-tun] Data plane OK in both directions."

# --- traffic counters ------------------------------------------------ #
# the engine reports cumulative tunnel-payload counters every 2s; after the
# pings both directions must be non-zero
echo
echo "[managed-tun] --- Traffic counters ---"
stats_ok=0
for _ in $(seq 1 6); do
    line=$(grep "managed-tun: stats " "$CLI_LOG" | tail -1 || true)
    if [ -n "$line" ]; then
        rxb=$(echo "$line" | sed -n 's/.*rx_bytes=\([0-9]*\).*/\1/p')
        txb=$(echo "$line" | sed -n 's/.*tx_bytes=\([0-9]*\).*/\1/p')
        if [ "${rxb:-0}" -gt 0 ] && [ "${txb:-0}" -gt 0 ]; then
            stats_ok=1
            break
        fi
    fi
    sleep 2
done
[ "$stats_ok" = 1 ] \
    || { echo "[managed-tun] ERROR: no non-zero traffic counters reported"; exit 1; }
echo "[managed-tun] Counters reported (rx_bytes=$rxb tx_bytes=$txb)."

# the same poll reports the server's own state and counters
line=$(grep "managed-tun: peer-status " "$CLI_LOG" | tail -1 || true)
echo "$line" | grep -q "state=up server=1 " \
    && ! echo "$line" | grep -q "rx_bytes=0 " \
    || { echo "[managed-tun] ERROR: no peer-status up line: $line"; exit 1; }
echo "[managed-tun] Peer status reported."

# --- clean shutdown --------------------------------------------------- #
echo
echo "[managed-tun] --- Clean shutdown (SIGTERM) ---"
kill -TERM "$CLI_PID"
for _ in $(seq 1 20); do
    kill -0 "$CLI_PID" 2>/dev/null || break
    sleep 0.5
done
kill -0 "$CLI_PID" 2>/dev/null \
    && { echo "[managed-tun] ERROR: uvpn did not exit on SIGTERM"; exit 1; }
CLI_PID=""
grep -q "managed-tun: addr-del" "$CLI_LOG" \
    || { echo "[managed-tun] ERROR: no addr-del report at teardown"; exit 1; }
grep -q "managed-tun: route-del" "$CLI_LOG" \
    || { echo "[managed-tun] ERROR: no route-del report at teardown"; exit 1; }
grep -q "managed-tun: route-del $TUN_IF 172.16.99.0/24" "$CLI_LOG" \
    || { echo "[managed-tun] ERROR: pushed route not removed at teardown"; exit 1; }
echo "[managed-tun] teardown reported addr-del/route-del."
