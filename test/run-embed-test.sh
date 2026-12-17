#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-embed-test.sh — the engine embedded over libdco's packet interface
#
# What a NetworkExtension provider on Darwin does, on Linux: embed-host
# (built with uvpn) links the engine, includes only include/uvpn.h, and
# runs uvpn_main() on a thread with libdco's packet interface in place of
# a tun device; its packet callback is the tunnel's IP stack.  Against a
# stock OpenVPN --server it must:
#
#   - commit the set an embedder gets: the placeholder address, the
#     server's subnet and the pushed route, after the empty set;
#   - carry pings both ways, source-NATed between the placeholder and
#     the pushed address: its own to the server, and the server's to the
#     address it pushed, which embed-host answers;
#   - apply a reload, and carry them again after it;
#   - stop cleanly, committing the empty set, and run again in the same
#     process;
#   - leave the system alone: no device appears.
#
# Runs UNPRIVILEGED (unshare -r -m -n).
#
# Usage:  bash test/run-embed-test.sh

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[embed] ERROR: cannot create user namespaces"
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

SRV_NS="uvpn-emsrv"
CLI_NS="uvpn-emcli"
VPN_PORT=1194
CONNECT_TIMEOUT=30

SRV_TRANSPORT=192.168.96.1
CLI_TRANSPORT=192.168.96.2
SRV_VPN=10.96.0.1
CLI_VPN=10.96.0.2
# the address uvpn gives an embedder's tunnel (UVPN_MT_PLACEHOLDER4)
PLACEHOLDER_V4=192.0.0.8

SRV_LOG="/tmp/uvpn-em-srv-$$.log"
CLI_LOG="/tmp/uvpn-em-cli-$$.log"
CONF="/tmp/uvpn-em-$$.conf"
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
        echo "[embed] ✓ PASSED"
    else
        echo "[embed] ✗ FAILED (exit code $rc)"
        echo; echo "=== openvpn server log ==="; cat "$SRV_LOG" 2>/dev/null || true
        echo; echo "=== embed-host log ==="; cat "$CLI_LOG" 2>/dev/null || true
    fi
    rm -f "$SRV_LOG" "$CLI_LOG" "$CONF"
    exit $rc
}
trap cleanup EXIT

check_prereqs() {
    local ok=1

    [ -x "$HOST" ] || { echo "[embed] ERROR: $HOST not found (built with a libdco that has the packet interface)"; ok=0; }
    [ -n "$OPENVPN_BIN" ] \
        || { echo "[embed] ERROR: no stock OpenVPN >= 2.7.0"; ok=0; }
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

# --- stock server -------------------------------------------------- #
echo "[embed] Starting $("$OPENVPN_BIN" --version | head -1 | awk '{print $1, $2}') --server..."
ip netns exec "$SRV_NS" "$OPENVPN_BIN" \
    --dev tun0 --dev-type tun \
    --proto udp --lport "$VPN_PORT" \
    --server 10.96.0.0 255.255.255.0 \
    --topology subnet \
    --dh none \
    --cert "$CERTS_DIR/nodeB.crt" \
    --key  "$CERTS_DIR/nodeB.key" \
    --peer-fingerprint "$(sed 's/^SHA256://' "$CERTS_DIR/nodeA.fp")" \
    --tls-crypt "$CERTS_DIR/tc.key" \
    --data-ciphers AES-256-GCM \
    --push "route 172.16.96.0 255.255.255.0" \
    --keepalive 2 10 \
    --disable-dco \
    --verb 3 \
    >>"$SRV_LOG" 2>&1 &
SRV_PID=$!

# --- the embedder --------------------------------------------------- #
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

echo "[embed] Starting embed-host (engine over the packet interface)..."
ip netns exec "$CLI_NS" "$HOST" "$CONF" "$SRV_VPN" 3 >>"$CLI_LOG" 2>&1 &
CLI_PID=$!

echo "[embed] Waiting for the tunnel (up to ${CONNECT_TIMEOUT}s)..."
deadline=$(( $(date +%s) + CONNECT_TIMEOUT ))
until grep -q "embed-host: up, run 1" "$CLI_LOG"; do
    [ "$(date +%s)" -lt "$deadline" ] \
        || { echo "[embed] ERROR: no tunnel within ${CONNECT_TIMEOUT}s"; exit 1; }
    kill -0 "$CLI_PID" 2>/dev/null \
        || { echo "[embed] ERROR: embed-host exited"; exit 1; }
    sleep 0.5
done

# with the tunnel up, uvpn has created no device: the namespace holds
# only lo and the veth
links=$(ip netns exec "$CLI_NS" ip -o link show | awk -F': ' '{print $2}' | sed 's/@.*//' | sort | tr '\n' ' ')
[ "$links" = "lo vethC " ] \
    || { echo "[embed] ERROR: links in the embedder's namespace: $links"; exit 1; }
echo "[embed] no device created."

# the server pings the address it pushed: embed-host answers as the
# placeholder, which the data plane NATs back
echo "[embed] Pinging the embedder from the server..."
ip netns exec "$SRV_NS" ping -c 5 -i 0.3 -W 2 "$CLI_VPN" >/dev/null \
    || { echo "[embed] ERROR: ping server -> embedder failed"; exit 1; }

echo "[embed] Waiting for embed-host to finish its runs..."
rc=0
wait "$CLI_PID" || rc=$?
CLI_PID=""
[ "$rc" = 0 ] && grep -q "^embed-host: PASS$" "$CLI_LOG" \
    || { echo "[embed] ERROR: embed-host exited with $rc"; exit 1; }

echo
echo "[embed] --- Checks ---"
# the first run's sets: the empty one, then the session's
first_set=$(awk '/^embed-host: up, run 1/ { exit } /^embed-host: set / { sub(/^embed-host: set /, ""); print }' "$CLI_LOG")
for want in "addr=$PLACEHOLDER_V4/32" "route=10.96.0.0/24" "route=$SRV_VPN/32" \
            "route=172.16.96.0/24 via $SRV_VPN"; do
    grep -qxF "$want" <<<"$first_set" \
        || { echo "[embed] ERROR: '$want' not committed:"; echo "$first_set"; exit 1; }
done
grep -m1 "^embed-host: commit " "$CLI_LOG" | grep -q "commit 0$" \
    || { echo "[embed] ERROR: the first set was not the empty one"; exit 1; }
echo "[embed] the set: placeholder address, server subnet, pushed route."

grep -q "^embed-host: answered [3-9]" "$CLI_LOG" \
    || { echo "[embed] ERROR: the server's pings were not answered"; exit 1; }
[ "$(grep -c "^embed-host: ping: [3-9] replies" "$CLI_LOG")" = 2 ] \
    && grep -q "^embed-host: ping after reload: [3-9] replies" "$CLI_LOG" \
    || { echo "[embed] ERROR: pings to the server"; exit 1; }
echo "[embed] pings both ways, after a reload, and in the second run."

# the reload was applied, not refused: no dev is configured, so the
# device's name is uvpn's own and no change
grep -q "reload: reconciling topology" "$CLI_LOG" \
    && ! grep -q "reload: .* needs a restart" "$CLI_LOG" \
    || { echo "[embed] ERROR: the reload was not applied:"; grep "reload:" "$CLI_LOG"; exit 1; }
echo "[embed] reload applied."

[ "$(grep -c "^embed-host: stopped, run [12]: rc 0" "$CLI_LOG")" = 2 ] \
    || { echo "[embed] ERROR: a run did not stop cleanly"; exit 1; }
echo "[embed] two clean runs in one process, each ending with the empty set."
