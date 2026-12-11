#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-restart-test.sh — nothing of one run reaches the next
#
# An embedder restarts uvpn by calling uvpn_main() again in the same
# process (uvpn-restart-harness does that).  Run 1 is a profile with
# auth-user-pass and two alternative remotes that fails early: its port
# is taken.  Run 2 is a different profile, with one remote and no
# credentials.  Checks:
#
#   1. the server never receives run 1's username from run 2
#   2. run 2 never dials a remote of run 1
#   3. run 2 connects
#
# Runs UNPRIVILEGED (unshare -r -m -n).
# Usage:  bash test/run-restart-test.sh

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[restart] ERROR: cannot create user namespaces"
        exit 1
    fi
    export UVPN_TEST_UNSHARED=1
    exec unshare -r -m -n bash "$0" "$@"
fi

mount -t tmpfs tmpfs /run

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="$SCRIPT_DIR/../build"
HARNESS="${UVPN_HARNESS:-$BUILD_DIR/uvpn-restart-harness}"
CERTS_DIR="$SCRIPT_DIR/certs"

source "$SCRIPT_DIR/lib-openvpn.sh"
OPENVPN_BIN="$(openvpn_pick "${OPENVPN_BIN:-}" || true)"

LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
if [ -d "$LIBDCO_BUILD" ]; then
    export LD_LIBRARY_PATH="$LIBDCO_BUILD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

SRV_NS="uvpn-rstsrv"
CLI_NS="uvpn-rstcli"
VPN_PORT=1194
SRV_TRANSPORT=192.168.92.1
CLI_TRANSPORT=192.168.92.2
OLD_ALT=192.0.2.3          # run 1's second remote, unreachable
RUN2_SECS=20

SRV_LOG="/tmp/uvpn-rst-srv-$$.log"
CLI_LOG="/tmp/uvpn-rst-cli-$$.log"
VERIFY="/tmp/uvpn-rst-verify-$$.sh"
USERS="/tmp/uvpn-rst-users-$$"
CONF1="/tmp/uvpn-rst-1-$$.conf"
CONF2="/tmp/uvpn-rst-2-$$.conf"
SRV_PID=""
BLOCK_PID=""

cleanup() {
    local rc=$?

    [ -n "$BLOCK_PID" ] && kill "$BLOCK_PID" 2>/dev/null || true
    [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null || true
    sleep 0.3
    ip netns del "$SRV_NS" 2>/dev/null || true
    ip netns del "$CLI_NS" 2>/dev/null || true

    if [ $rc -eq 0 ]; then
        echo "[restart] ✓ PASSED"
    else
        echo "[restart] ✗ FAILED (exit code $rc)"
        echo; echo "=== server log (tail) ==="; tail -25 "$SRV_LOG" 2>/dev/null || true
        echo; echo "=== uvpn log ==="; cat "$CLI_LOG" 2>/dev/null || true
    fi
    rm -f "$SRV_LOG" "$CLI_LOG" "$VERIFY" "$USERS" "$CONF1" "$CONF2"
    exit $rc
}
trap cleanup EXIT

[ -x "$HARNESS" ] || { echo "[restart] ERROR: $HARNESS not found"; exit 1; }
[ -n "$OPENVPN_BIN" ] || { echo "[restart] ERROR: no stock OpenVPN >= 2.7.0"; exit 1; }
[ -f "$CERTS_DIR/nodeA.crt" ] || bash "$SCRIPT_DIR/gen-certs.sh"

ip netns add "$SRV_NS"
ip netns add "$CLI_NS"
ip link add vethS type veth peer name vethC
ip link set vethS netns "$SRV_NS"
ip link set vethC netns "$CLI_NS"
ip -n "$SRV_NS" addr add "$SRV_TRANSPORT/24" dev vethS
ip -n "$CLI_NS" addr add "$CLI_TRANSPORT/24" dev vethC
for ns in "$SRV_NS" "$CLI_NS"; do
    ip -n "$ns" link set lo up
done
ip -n "$SRV_NS" link set vethS up
ip -n "$CLI_NS" link set vethC up

# Records every username the server is sent; accepts all, and clients
# without credentials too (auth-user-pass-optional)
cat > "$VERIFY" <<EOF
#!/bin/sh
head -1 "\$1" >> "$USERS"
exit 0
EOF
chmod 755 "$VERIFY"
: > "$USERS"

ip netns exec "$SRV_NS" "$OPENVPN_BIN" \
    --dev tun0 --dev-type tun --proto udp --lport "$VPN_PORT" \
    --server 10.92.0.0 255.255.255.0 --topology subnet --dh none \
    --cert "$CERTS_DIR/nodeB.crt" --key "$CERTS_DIR/nodeB.key" \
    --peer-fingerprint "$(sed 's/^SHA256://' "$CERTS_DIR/nodeA.fp")" \
    --tls-crypt "$CERTS_DIR/tc.key" --data-ciphers AES-256-GCM \
    --auth-user-pass-verify "$VERIFY" via-file --auth-user-pass-optional \
    --script-security 3 --keepalive 2 10 --disable-dco --verb 3 \
    >>"$SRV_LOG" 2>&1 &
SRV_PID=$!

# Run 1: credentials, two alternatives, and a port that is taken
cat > "$CONF1" <<EOF
dev tun0
port $VPN_PORT
<peer>
name old
client
remote $SRV_TRANSPORT $VPN_PORT
remote $OLD_ALT $VPN_PORT
tls-crypt $CERTS_DIR/tc.key
cert $CERTS_DIR/nodeA.crt
key $CERTS_DIR/nodeA.key
peer-fingerprint $(cat "$CERTS_DIR/nodeB.fp")
<auth-user-pass>
run1-user
run1-pass
</auth-user-pass>
</peer>
EOF
# Run 2: another profile, no credentials
cat > "$CONF2" <<EOF
dev tun0
port $((VPN_PORT + 1))
<peer>
name new
client
remote $SRV_TRANSPORT $VPN_PORT
tls-crypt $CERTS_DIR/tc.key
cert $CERTS_DIR/nodeA.crt
key $CERTS_DIR/nodeA.key
peer-fingerprint $(cat "$CERTS_DIR/nodeB.fp")
</peer>
EOF

ip netns exec "$CLI_NS" python3 -c '
import socket, time
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.bind(("::", '"$VPN_PORT"'))
time.sleep(600)' &
BLOCK_PID=$!
sleep 1

echo "[restart] run 1 (port taken, credentials), then run 2 (none)..."
ip netns exec "$CLI_NS" "$HARNESS" 1 "$CONF1" "$RUN2_SECS" "$CONF2" \
    >"$CLI_LOG" 2>&1

grep -q "restart-harness: run 2 returned" "$CLI_LOG" ||
    { echo "[restart] ERROR: run 2 did not finish"; exit 1; }
if grep -q "run1-user" "$USERS"; then
    echo "[restart] ERROR: run 2 sent run 1's credentials"
    exit 1
fi
echo "[restart] run 1's credentials stayed with run 1."
if sed -n '/restart-harness: run 2 (/,$p' "$CLI_LOG" | grep -q "$OLD_ALT"; then
    echo "[restart] ERROR: run 2 dialled a remote of run 1"
    exit 1
fi
echo "[restart] run 2 dialled none of run 1's remotes."
sed -n '/restart-harness: run 2 (/,$p' "$CLI_LOG" | grep -q "pull: connected" ||
    { echo "[restart] ERROR: run 2 did not connect"; exit 1; }
echo "[restart] run 2 connected."
