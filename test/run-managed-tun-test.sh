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
#      it does not own the device, commits the network settings as
#      parseable "managed-tun: set" lines instead of running ip(8)
#   3. this script applies the set exactly like the Kotlin service would
#      on the JNI commit: the tun address, link up, the routes
#   4. the tunnel must then carry traffic both ways, and a SIGTERM must
#      commit the empty set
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
    --push "route-ipv6 fd00:99::/64" \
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

# The records of the last committed set, one per line
last_set() {
    awk '/managed-tun: set /  { sub(/.*managed-tun: set /, ""); b = b $0 "\n"; next }
         /managed-tun: commit / { last = b; b = "" }
         END { printf "%s", last }' "$CLI_LOG"
}

# --- wait for uvpn to commit the pushed settings ---------------------- #
echo "[managed-tun] Waiting for the pushed settings (up to ${CONNECT_TIMEOUT}s)..."
deadline=$(( $(date +%s) + CONNECT_TIMEOUT ))
until last_set | grep "^route=172.16.99.0/24" >/dev/null; do
    [ "$(date +%s)" -lt "$deadline" ] \
        || { echo "[managed-tun] ERROR: no committed settings within ${CONNECT_TIMEOUT}s"; exit 1; }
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
if ip netns exec "$CLI_NS" ip addr show dev "$TUN_IF" | grep "inet " >/dev/null; then
    echo "[managed-tun] ERROR: an address appeared without the embedder installing it"
    exit 1
fi
echo "[managed-tun] device untouched by uvpn (embedder owns it)."

# The set: the FIXED placeholder as the tun's address of each family the
# tunnel carries, IPv4 only (uvpn source-NATs it to the server's pushed
# address), the server's subnet as a route, its VPN address, the pushed
# route via it, the pushed IPv6 route left out (no IPv6 address pushed);
# "dns server"s pushed: lowest N first, each with its domains, an address
# pushed twice once, DoT not used, fd00:97::53 left out (no IPv6 in the
# tunnel) and, as in stock 2.6+, no dhcp-option DNS: two records, which
# split DNS tells the system as the one for all names; it brings the DNS
# block.  Nothing else.
GOT=$(last_set)
WANT="addr=$PLACEHOLDER_V4/32
route=10.97.0.0/24
route=10.97.0.1/32
route=172.16.99.0/24 via 10.97.0.1
dns=10.97.0.53
dns-block=1"
grep -q "uvpn: split DNS over 2 records" "$CLI_LOG" \
    || { echo "[managed-tun] ERROR: split DNS not on over the two records"; exit 1; }
[ "$(sort <<<"$GOT")" = "$(sort <<<"$WANT")" ] \
    || { echo "[managed-tun] ERROR: committed set:"; echo "$GOT"; echo "want:"; echo "$WANT"; exit 1; }
grep -q "leaving out route fd00:99::/64: no IPv6 address pushed" "$CLI_LOG" \
    || { echo "[managed-tun] ERROR: the IPv6 route without an IPv6 address was not left out"; exit 1; }
grep -q "leaving out DNS fd00:97::53" "$CLI_LOG" \
    || { echo "[managed-tun] ERROR: the left-out DNS server was not logged"; exit 1; }
# the empty set at the start (no static address), then the session's
[ "$(grep -c "managed-tun: commit " "$CLI_LOG")" = 2 ] \
    && grep -m1 "managed-tun: commit " "$CLI_LOG" | grep "commit 0$" >/dev/null \
    || { echo "[managed-tun] ERROR: commits:"; grep "managed-tun: commit " "$CLI_LOG"; exit 1; }
echo "[managed-tun] the set committed once, complete."

# --- apply it, exactly like UvpnVpnService would --------------------- #
echo "[managed-tun] applying the set (the 'Builder' role)..."
ip netns exec "$CLI_NS" ip addr add "$PLACEHOLDER_V4/32" dev "$TUN_IF"
ip netns exec "$CLI_NS" ip link set "$TUN_IF" up
while read -r dst _; do
    ip netns exec "$CLI_NS" ip route replace "$dst" dev "$TUN_IF" src "$PLACEHOLDER_V4"
done < <(last_set | sed -n 's/^route=\([0-9.]*\/[0-9]*\).*/\1/p')

# --- data plane ------------------------------------------------------ #
echo
echo "[managed-tun] --- Data plane (bidirectional) ---"
ip netns exec "$CLI_NS" ping -c3 -W2 -i0.3 "$SRV_VPN" >/dev/null \
    || { echo "[managed-tun] ERROR: ping client -> server failed"; exit 1; }
ip netns exec "$SRV_NS" ping -c3 -W2 -i0.3 "$CLI_VPN" >/dev/null \
    || { echo "[managed-tun] ERROR: ping server -> client failed"; exit 1; }
echo "[managed-tun] Data plane OK in both directions."

# --- peer status ------------------------------------------------------ #
# every 2s: the server's state, its counters (non-zero after the pings),
# its pushed address and what else it pushed
echo
echo "[managed-tun] --- Peer status ---"
ok=0
for _ in $(seq 1 6); do
    line=$(grep "managed-tun: peer-status " "$CLI_LOG" | tail -1 || true)
    if echo "$line" | grep "state=up server=1 " >/dev/null &&
       ! echo "$line" | grep "rx_bytes=0 \|tx_bytes=0 " >/dev/null; then
        ok=1
        break
    fi
    sleep 2
done
[ "$ok" = 1 ] || { echo "[managed-tun] ERROR: no peer-status up line: $line"; exit 1; }
echo "$line" | grep " addr=$CLI_VPN/24 dns=10.97.0.54,10.97.0.53,fd00:97::53 domains=corp.example,vpn.example routes=172.16.99.0/24,fd00:99::/64$" >/dev/null \
    || { echo "[managed-tun] ERROR: peer-status pushed settings: $line"; exit 1; }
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
grep "managed-tun: commit " "$CLI_LOG" | tail -1 | grep "commit 0$" >/dev/null \
    || { echo "[managed-tun] ERROR: the empty set not committed at teardown"; exit 1; }
echo "[managed-tun] teardown committed the empty set."
