#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-auth-test.sh — auth-user-pass + auth-token against a stock server
#
# Topology as in run-server-interop-test.sh (stock --server, uvpn pulling
# over a veth pair), but the server additionally requires username/password
# authentication and issues renegotiation tokens:
#
#   --auth-user-pass-verify SCRIPT via-file   credentials check
#   --auth-gen-token                          token for renegotiations
#   --reneg-sec 15                            force rekeys quickly
#
# Checks:
#   1. uvpn authenticates with the configured credentials (file form, with
#      CRLF line ends) and the tunnel comes up
#   2. server-driven renegotiations succeed using the PUSHED TOKEN: the
#      verify script must have run exactly ONCE (token renegs bypass it),
#      the session must not bounce, and the tunnel must still work
#   3. the credentials stay with the server: an inbound mesh peer of the
#      pulling uvpn (a second uvpn dialing its --port) completes a session
#      but never receives them (it would log "sent auth-user-pass")
#   4. wrong credentials are rejected: uvpn reports AUTH_FAILED and never
#      gets a data plane
#
# Runs UNPRIVILEGED (unshare -r -m -n).
# Usage:  bash test/run-auth-test.sh

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[auth] ERROR: cannot create user namespaces"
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

SRV_NS="uvpn-authsrv"
CLI_NS="uvpn-authcli"
VPN_PORT=1194
CONNECT_TIMEOUT=30
SRV_RENEG=15

SRV_TRANSPORT=192.168.95.1
CLI_TRANSPORT=192.168.95.2
SRV_VPN=10.95.9.1
CLI_VPN=10.95.9.2

AUTH_USER=testuser
AUTH_PASS=testpass

SRV_LOG="/tmp/uvpn-auth-srv-$$.log"
CLI_LOG="/tmp/uvpn-auth-cli-$$.log"
MESH_LOG="/tmp/uvpn-auth-mesh-$$.log"
VERIFY="/tmp/uvpn-auth-verify-$$.sh"
COUNTER="/tmp/uvpn-auth-count-$$"
CREDS="/tmp/uvpn-auth-creds-$$"
CLI_CONF="/tmp/uvpn-auth-cli-$$.conf"
MESH_CONF="/tmp/uvpn-auth-mesh-$$.conf"
SRV_PID=""
CLI_PID=""
MESH_PID=""

cleanup() {
    local rc=$?

    [ -n "$CLI_PID" ] && kill "$CLI_PID" 2>/dev/null || true
    [ -n "$MESH_PID" ] && kill "$MESH_PID" 2>/dev/null || true
    [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null || true
    sleep 0.3
    ip netns del "$SRV_NS" 2>/dev/null || true
    ip netns del "$CLI_NS" 2>/dev/null || true

    if [ $rc -eq 0 ]; then
        echo "[auth] ✓ PASSED"
    else
        echo "[auth] ✗ FAILED (exit code $rc)"
        echo; echo "=== server log (tail) ==="; tail -25 "$SRV_LOG" 2>/dev/null || true
        echo; echo "=== uvpn log (tail) ==="; tail -25 "$CLI_LOG" 2>/dev/null || true
        echo; echo "=== mesh peer log (tail) ==="; tail -25 "$MESH_LOG" 2>/dev/null || true
    fi
    rm -f "$SRV_LOG" "$CLI_LOG" "$MESH_LOG" "$VERIFY" "$COUNTER" "$CREDS" \
        "$CLI_CONF" "$MESH_CONF"
    exit $rc
}
trap cleanup EXIT

check_prereqs() {
    [ -x "$UVPN" ] || { echo "[auth] ERROR: $UVPN not found"; exit 1; }
    [ -n "$OPENVPN_BIN" ] || { echo "[auth] ERROR: no stock OpenVPN >= 2.7.0"; exit 1; }
    [ -c /dev/net/tun ] || { echo "[auth] ERROR: /dev/net/tun missing"; exit 1; }
    [ -f "$CERTS_DIR/nodeA.crt" ] || bash "$SCRIPT_DIR/gen-certs.sh"
}

start_server() {
    ip netns exec "$SRV_NS" "$OPENVPN_BIN" \
        --dev tun0 --dev-type tun \
        --proto udp --lport "$VPN_PORT" \
        --server 10.95.9.0 255.255.255.0 \
        --topology subnet \
        --dh none \
        --cert "$CERTS_DIR/nodeB.crt" \
        --key  "$CERTS_DIR/nodeB.key" \
        --peer-fingerprint "$(sed 's/^SHA256://' "$CERTS_DIR/nodeA.fp")" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --data-ciphers AES-256-GCM \
        --auth-user-pass-verify "$VERIFY" via-file \
        --auth-gen-token 3600 120 \
        --script-security 3 \
        --keepalive 2 10 \
        --reneg-sec "$SRV_RENEG" \
        --disable-dco \
        --verb 3 \
        >>"$SRV_LOG" 2>&1 &
    SRV_PID=$!
}

start_client() {  # $1 = password
    : > "$CLI_LOG"
    printf '%s\r\n%s\r\n' "$AUTH_USER" "$1" > "$CREDS"
    # the mesh peer of phase 3 (nodeB identity), which dials us
    printf '<peer>\nname mesh\npeer-fingerprint %s\n</peer>\n' \
        "$(cat "$CERTS_DIR/nodeB.fp")" > "$CLI_CONF"
    chmod 600 "$CLI_CONF"
    ip netns exec "$CLI_NS" "$UVPN" \
        --config "$CLI_CONF" \
        --port "$VPN_PORT" \
        --dev tun0 \
        --remote "$SRV_TRANSPORT" "$VPN_PORT" \
        --auth-user-pass "$CREDS" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --cert "$CERTS_DIR/nodeA.crt" \
        --key "$CERTS_DIR/nodeA.key" \
        --peer-fingerprint "$(cat "$CERTS_DIR/nodeB.fp")" \
        --keepalive 2 10 \
        --reneg-sec 0 \
        >>"$CLI_LOG" 2>&1 &
    CLI_PID=$!
}

echo "[auth] Using $("$OPENVPN_BIN" --version | head -1 | awk '{print $1, $2}')"
check_prereqs

# credentials-verify script: counts invocations, accepts only USER/PASS
cat > "$VERIFY" <<EOF
#!/bin/sh
echo x >> "$COUNTER"
[ "\$(sed -n 1p "\$1")" = "$AUTH_USER" ] && [ "\$(sed -n 2p "\$1")" = "$AUTH_PASS" ]
EOF
chmod +x "$VERIFY"

# --- namespaces ------------------------------------------------------ #
ip netns add "$SRV_NS"; ip netns add "$CLI_NS"
ip link add vethS type veth peer name vethC
ip link set vethS netns "$SRV_NS"; ip link set vethC netns "$CLI_NS"
ip netns exec "$SRV_NS" ip addr add "$SRV_TRANSPORT/24" dev vethS
ip netns exec "$SRV_NS" ip link set vethS up
ip netns exec "$SRV_NS" ip link set lo up
ip netns exec "$CLI_NS" ip addr add "$CLI_TRANSPORT/24" dev vethC
ip netns exec "$CLI_NS" ip link set vethC up
ip netns exec "$CLI_NS" ip link set lo up

echo "[auth] Starting openvpn --server (auth-user-pass-verify + auth-gen-token, reneg-sec $SRV_RENEG)..."
start_server

# --- phase 1: correct credentials ------------------------------------- #
echo "[auth] Starting uvpn with correct credentials..."
start_client "$AUTH_PASS"

up=0
deadline=$(( $(date +%s) + CONNECT_TIMEOUT ))
while [ "$(date +%s)" -lt "$deadline" ]; do
    ip netns exec "$CLI_NS" ping -c1 -W1 "$SRV_VPN" >/dev/null 2>&1 && { up=1; break; }
    sleep 1
done
[ "$up" = 1 ] || { echo "[auth] ERROR: tunnel did not come up with valid credentials"; exit 1; }
[ "$(wc -l < "$COUNTER" 2>/dev/null)" = 1 ] \
    || { echo "[auth] ERROR: verify script ran $(wc -l < "$COUNTER" 2>/dev/null || echo 0) times after connect (expected 1)"; exit 1; }
grep -q "push.*auth-token\|auth-token" "$CLI_LOG" 2>/dev/null || true  # informational
echo "[auth] Authenticated; tunnel up."

# --- phase 2: token renegotiations ------------------------------------ #
echo "[auth] Waiting for two server-driven rekeys (~$((2 * SRV_RENEG + 10))s)..."
deadline=$(( $(date +%s) + 2 * SRV_RENEG + 25 ))
while [ "$(date +%s)" -lt "$deadline" ]; do
    [ "$(grep -c "rekey complete" "$CLI_LOG" 2>/dev/null || echo 0)" -ge 2 ] && break
    sleep 2
done
rekeys=$(grep -c "rekey complete" "$CLI_LOG" 2>/dev/null || echo 0)
[ "$rekeys" -ge 2 ] || { echo "[auth] ERROR: only $rekeys rekeys completed"; exit 1; }

# the verify script must NOT have run again: renegotiations authenticate
# with the pushed token
calls=$(wc -l < "$COUNTER")
[ "$calls" = 1 ] || { echo "[auth] ERROR: verify script ran $calls times ($((calls - 1)) reneg(s) hit it — token not used)"; exit 1; }

# the session must never have bounced
[ "$(grep -c "pull: connected" "$CLI_LOG")" = 1 ] \
    || { echo "[auth] ERROR: session reconnected during rekeys"; exit 1; }
ip netns exec "$CLI_NS" ping -c3 -W2 -i0.3 "$SRV_VPN" >/dev/null \
    || { echo "[auth] ERROR: tunnel dead after rekeys"; exit 1; }
echo "[auth] $rekeys rekeys completed on the pushed token (verify script ran once); tunnel OK."

# --- phase 3: credentials never reach a mesh peer --------------------- #
# A uvpn mesh peer next to the server (own port, nodeB identity, which the
# pulling uvpn trusts) dials the pulling uvpn's --port.  As the responder of
# that session the pulling uvpn used to put its server credentials into the
# key_method_2 it sends; the peer logs it if any arrive.
echo "[auth] Starting a mesh peer dialing the pulling uvpn..."
printf '<peer>\nname pulling\npeer-fingerprint %s\nremote %s %s\n</peer>\n' \
    "$(cat "$CERTS_DIR/nodeA.fp")" "$CLI_TRANSPORT" "$VPN_PORT" > "$MESH_CONF"
chmod 600 "$MESH_CONF"
ip netns exec "$SRV_NS" "$UVPN" \
    --config "$MESH_CONF" \
    --port $((VPN_PORT + 1)) --dev tun1 \
    --ifconfig 10.96.0.9 \
    --tls-crypt "$CERTS_DIR/tc.key" \
    --cert "$CERTS_DIR/nodeB.crt" \
    --key "$CERTS_DIR/nodeB.key" \
    --keepalive 2 10 \
    >>"$MESH_LOG" 2>&1 &
MESH_PID=$!
deadline=$(( $(date +%s) + CONNECT_TIMEOUT ))
while [ "$(date +%s)" -lt "$deadline" ]; do
    grep -Eq 'peer [0-9]+ .* is up' "$MESH_LOG" && break
    sleep 1
done
grep -Eq 'peer [0-9]+ .* is up' "$MESH_LOG" \
    || { echo "[auth] ERROR: mesh peer never came up"; exit 1; }
if grep -q "sent auth-user-pass credentials" "$MESH_LOG"; then
    echo "[auth] ERROR: the pulling uvpn sent its server credentials to a mesh peer"
    exit 1
fi
kill "$MESH_PID" 2>/dev/null || true; MESH_PID=""
echo "[auth] Mesh peer connected without receiving the credentials."

kill "$CLI_PID" 2>/dev/null || true; sleep 1; CLI_PID=""

# --- phase 4: wrong credentials ---------------------------------------- #
echo "[auth] Restarting uvpn with a wrong password..."
start_client "wrong-$AUTH_PASS"

deadline=$(( $(date +%s) + CONNECT_TIMEOUT ))
rejected=0
while [ "$(date +%s)" -lt "$deadline" ]; do
    grep -q "server rejected authentication" "$CLI_LOG" && { rejected=1; break; }
    sleep 1
done
[ "$rejected" = 1 ] || { echo "[auth] ERROR: no AUTH_FAILED report with wrong credentials"; exit 1; }
ip netns exec "$CLI_NS" ping -c1 -W1 "$SRV_VPN" >/dev/null 2>&1 \
    && { echo "[auth] ERROR: data plane exists despite failed auth"; exit 1; }
echo "[auth] Wrong credentials rejected (AUTH_FAILED), no data plane."
