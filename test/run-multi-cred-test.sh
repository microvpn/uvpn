#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-multi-cred-test.sh — uvpn to TWO servers with PER-REMOTE credentials
#
# Like run-multi-server-test.sh, but each server demands a DIFFERENT client
# identity, a DIFFERENT tls-crypt key and DIFFERENT auth-user-pass
# credentials, so one credential set cannot satisfy both.  uvpn reaches
# both via two <peer> blocks, each a server with its own cert/key,
# peer-fingerprint, tls-crypt and auth-user-pass:
#
#   [uvpn-mc1] openvpn --server 10.95.0.0/24  cert S1, pins CL1, tls-crypt TC1,
#                                             user1/pass1
#   [uvpn-mc2] openvpn --server 10.94.0.0/24  cert S2, pins CL2, tls-crypt TC2,
#                                             user2/pass2
#   [uvpn-mcc] uvpn, two <peer> blocks:
#                  s1: cert CL1, pin S1, tls-crypt TC1, auth file
#                  s2: cert CL2, pin S2, tls-crypt TC2, inline auth
#
# Certs are self-signed (EC P-256) and pinned by fingerprint both ways; CL1
# is trusted ONLY by S1, CL2 ONLY by S2, and TC1 != TC2.  All credentials
# are generated fresh into a temp dir (this test does not touch certs/).
#
# Checks performed:
#   1. both tunnels up simultaneously, each on its own identity + tls-crypt
#   2. bidirectional data plane on both tunnels
#   3. each server was offered only its own username (per-<peer>
#      auth-user-pass: no server sees another server's credentials)
#   4. negative control: the same two <peer> blocks, both with S1's
#      credentials (CL1 + TC1), reach only S1 — S2 rejects the wrong
#      client fingerprint and tls-crypt key.  This proves the per-<peer>
#      credentials in (1) are what made both tunnels work.
#
# Runs UNPRIVILEGED, like the other tests (unshare -r -m -n).
#
# Usage:  bash test/run-multi-cred-test.sh

set -euo pipefail

# ------------------------------------------------------------------ #
# Privilege setup: re-exec inside an unprivileged user namespace       #
# ------------------------------------------------------------------ #

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[multi-cred] ERROR: cannot create user namespaces (unshare -r -m -n failed)"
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

source "$SCRIPT_DIR/lib-openvpn.sh"
# Both servers must be stock OpenVPN >= 2.7.0 (OPENVPN_BIN / OPENVPN_BIN2).
OPENVPN_BIN="$(openvpn_pick "${OPENVPN_BIN:-}" || true)"
OPENVPN_BIN2="$(openvpn_pick "${OPENVPN_BIN2:-}" || true)"

LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
if [ -d "$LIBDCO_BUILD" ]; then
    export LD_LIBRARY_PATH="$LIBDCO_BUILD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

S1_NS="uvpn-mc1"
S2_NS="uvpn-mc2"
CLI_NS="uvpn-mcc"
VPN_PORT=1194
CONNECT_TIMEOUT=30
NEG_TIMEOUT=20

S1_TRANSPORT=192.168.95.1
S2_TRANSPORT=192.168.94.1
C1_TRANSPORT=192.168.95.2
C2_TRANSPORT=192.168.94.2

S1_VPN=10.95.0.1
S2_VPN=10.94.0.1
C1_VPN=10.95.0.2                # first pool client of S1
C2_VPN=10.94.0.2                # first pool client of S2

CRED_DIR=""
CONF=""
S1_LOG="/tmp/uvpn-mcred-s1-$$.log"
S2_LOG="/tmp/uvpn-mcred-s2-$$.log"
CLI_LOG="/tmp/uvpn-mcred-cli-$$.log"
S1_PID=""
S2_PID=""
CLI_PID=""

# ------------------------------------------------------------------ #
# Cleanup on exit                                                      #
# ------------------------------------------------------------------ #

cleanup() {
    local rc=$?

    [ -n "$CLI_PID" ] && kill "$CLI_PID" 2>/dev/null || true
    [ -n "$S1_PID" ]  && kill "$S1_PID"  2>/dev/null || true
    [ -n "$S2_PID" ]  && kill "$S2_PID"  2>/dev/null || true
    sleep 0.3

    ip netns del "$S1_NS"  2>/dev/null || true
    ip netns del "$S2_NS"  2>/dev/null || true
    ip netns del "$CLI_NS" 2>/dev/null || true

    if [ $rc -eq 0 ]; then
        echo "[multi-cred] ✓ PASSED"
    else
        echo "[multi-cred] ✗ FAILED (exit code $rc)"
        for f in "$S1_LOG" "$S2_LOG" "$CLI_LOG"; do
            echo
            echo "=== $f ==="
            cat "$f" 2>/dev/null || echo "  (empty)"
        done
    fi
    rm -f "$S1_LOG" "$S2_LOG" "$CLI_LOG"
    [ -n "$CRED_DIR" ] && rm -rf "$CRED_DIR"
    exit $rc
}
trap cleanup EXIT

# ------------------------------------------------------------------ #
# Prerequisites                                                        #
# ------------------------------------------------------------------ #

check_prereqs() {
    local ok=1

    [ -x "$UVPN" ] \
        || { echo "[multi-cred] ERROR: $UVPN not found — run 'ninja -C build' first"; ok=0; }
    [ -n "$OPENVPN_BIN" ] && [ -n "$OPENVPN_BIN2" ] \
        || { echo "[multi-cred] ERROR: need stock OpenVPN >= 2.7.0 (set OPENVPN_BIN/OPENVPN_BIN2)"; ok=0; }
    for cmd in ip ping openssl; do
        command -v "$cmd" >/dev/null 2>&1 \
            || { echo "[multi-cred] ERROR: '$cmd' not found"; ok=0; }
    done
    [ -c /dev/net/tun ] \
        || { echo "[multi-cred] ERROR: /dev/net/tun not available"; ok=0; }

    [ "$ok" -eq 1 ] || exit 1
    echo "[multi-cred] S1: $("$OPENVPN_BIN" --version | head -1)"
    echo "[multi-cred] S2: $("$OPENVPN_BIN2" --version | head -1)"
}

# gen_cert <name> — self-signed EC P-256 cert + key into $CRED_DIR
gen_cert() {
    openssl req -x509 \
        -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
        -keyout "$CRED_DIR/$1.key" \
        -out    "$CRED_DIR/$1.crt" \
        -days   3650 -nodes \
        -subj   "/CN=uvpn-$1" \
        2>/dev/null
    chmod 600 "$CRED_DIR/$1.key"
}

# fp <name> — print the cert's SHA256 fingerprint as colon-hex (no prefix)
fp() {
    openssl x509 -in "$CRED_DIR/$1.crt" -fingerprint -sha256 -noout \
        | sed 's/.*Fingerprint=//'
}

# gen_tc <name> — fresh 256-byte OpenVPN static key
gen_tc() {
    openssl rand -hex 256 \
        | fold -w 32 \
        | awk 'BEGIN { print "-----BEGIN OpenVPN Static key V1-----" }
                     { print }
               END   { print "-----END OpenVPN Static key V1-----"   }' \
        > "$CRED_DIR/$1.key"
    chmod 600 "$CRED_DIR/$1.key"
}

gen_creds() {
    CRED_DIR="$(mktemp -d /tmp/uvpn-mcred-certs-$$.XXXXXX)"
    echo "[multi-cred] Generating per-remote credentials in $CRED_DIR..."
    gen_cert s1; gen_cert s2          # server identities
    gen_cert cl1; gen_cert cl2        # client identities (cl1 != cl2)
    gen_tc tc1; gen_tc tc2            # distinct tls-crypt keys
}

# ------------------------------------------------------------------ #
# Network namespaces: client with one veth link per server             #
# ------------------------------------------------------------------ #

setup_namespaces() {
    echo "[multi-cred] Setting up network namespaces..."

    for ns in "$S1_NS" "$S2_NS" "$CLI_NS"; do
        ip netns del "$ns" 2>/dev/null || true
        ip netns add "$ns"
        ip netns exec "$ns" ip link set lo up
    done

    ip link add veth1s type veth peer name veth1c
    ip link set veth1s netns "$S1_NS"
    ip link set veth1c netns "$CLI_NS"
    ip netns exec "$S1_NS"  ip addr add "$S1_TRANSPORT/24" dev veth1s
    ip netns exec "$S1_NS"  ip link set veth1s up
    ip netns exec "$CLI_NS" ip addr add "$C1_TRANSPORT/24" dev veth1c
    ip netns exec "$CLI_NS" ip link set veth1c up

    ip link add veth2s type veth peer name veth2c
    ip link set veth2s netns "$S2_NS"
    ip link set veth2c netns "$CLI_NS"
    ip netns exec "$S2_NS"  ip addr add "$S2_TRANSPORT/24" dev veth2s
    ip netns exec "$S2_NS"  ip link set veth2s up
    ip netns exec "$CLI_NS" ip addr add "$C2_TRANSPORT/24" dev veth2c
    ip netns exec "$CLI_NS" ip link set veth2c up

    ip netns exec "$CLI_NS" ping -c1 -W2 "$S1_TRANSPORT" >/dev/null 2>&1 \
        || { echo "[multi-cred] ERROR: transport to S1 failed"; return 1; }
    ip netns exec "$CLI_NS" ping -c1 -W2 "$S2_TRANSPORT" >/dev/null 2>&1 \
        || { echo "[multi-cred] ERROR: transport to S2 failed"; return 1; }
    echo "[multi-cred] Transport links OK."
}

# ------------------------------------------------------------------ #
# Start the endpoints                                                  #
# ------------------------------------------------------------------ #

# write_verify <n>: auth-user-pass-verify script for server n — accepts only
# user<n>/pass<n> and records every username offered in seen<n>
write_verify() {
    cat > "$CRED_DIR/verify$1.sh" <<EOF
#!/bin/sh
u=\$(sed -n 1p "\$1"); p=\$(sed -n 2p "\$1")
echo "\$u" >> "$CRED_DIR/seen$1"
[ "\$u" = user$1 ] && [ "\$p" = pass$1 ]
EOF
    chmod 755 "$CRED_DIR/verify$1.sh"
    : > "$CRED_DIR/seen$1"
}

# start_server <bin> <ns> <net> <srv-cert> <client-fp> <tc-key> <logfile> <n>
start_server() {
    local bin=$1 ns=$2 net=$3 srv=$4 clfp=$5 tc=$6 log=$7 n=$8

    write_verify "$n"

    ip netns exec "$ns" "$bin" \
        --dev tun0 --dev-type tun \
        --proto udp --lport "$VPN_PORT" \
        --server "$net" 255.255.255.0 \
        --topology subnet \
        --dh none \
        --cert "$CRED_DIR/$srv.crt" \
        --key  "$CRED_DIR/$srv.key" \
        --peer-fingerprint "$clfp" \
        --tls-crypt "$CRED_DIR/$tc.key" \
        --data-ciphers AES-256-GCM \
        --auth-user-pass-verify "$CRED_DIR/verify$n.sh" via-file \
        --script-security 2 \
        --keepalive 2 10 \
        --reneg-sec 0 \
        --disable-dco \
        --verb 4 \
        >>"$log" 2>&1 &
}

start_servers() {
    echo "[multi-cred] Starting S1 (cert s1, pins cl1, tls-crypt tc1)..."
    start_server "$OPENVPN_BIN"  "$S1_NS" 10.95.0.0 s1 "$(fp cl1)" tc1 "$S1_LOG" 1
    S1_PID=$!
    echo "[multi-cred] Starting S2 (cert s2, pins cl2, tls-crypt tc2)..."
    start_server "$OPENVPN_BIN2" "$S2_NS" 10.94.0.0 s2 "$(fp cl2)" tc2 "$S2_LOG" 2
    S2_PID=$!
    echo "[multi-cred] Server PIDs: S1=$S1_PID S2=$S2_PID"
}

# Build the uvpn config: two <peer> blocks, each a server with its own identity.
write_conn_config() {
    CONF="$CRED_DIR/uvpn-conn.conf"
    # Two <peer> blocks covering BOTH credential forms: S1 references
    # its cert/key by file path, S2 carries them as nested inline <cert>/<key>
    # blocks (no files) — the Android/inline case.  Likewise for
    # auth-user-pass: a file for S1, a nested inline block for S2.
    printf 'user1\npass1\n' > "$CRED_DIR/auth1.txt"
    cat > "$CONF" <<EOF
dev tun0
port $VPN_PORT
keepalive 2 10
reneg-sec 0

<peer>
name s1
client
remote $S1_TRANSPORT $VPN_PORT
cert $CRED_DIR/cl1.crt
key $CRED_DIR/cl1.key
peer-fingerprint SHA256:$(fp s1)
tls-crypt $CRED_DIR/tc1.key
auth-user-pass $CRED_DIR/auth1.txt
</peer>

<peer>
name s2
client
remote $S2_TRANSPORT $VPN_PORT
peer-fingerprint SHA256:$(fp s2)
tls-crypt $CRED_DIR/tc2.key
<cert>
$(cat "$CRED_DIR/cl2.crt")
</cert>
<key>
$(cat "$CRED_DIR/cl2.key")
</key>
auth-user-pass
<auth-user-pass>
user2
pass2
</auth-user-pass>
</peer>
EOF
}

start_client_conn() {
    write_conn_config
    echo "[multi-cred] Starting uvpn (--config with two <peer> blocks)..."
    ip netns exec "$CLI_NS" "$UVPN" --config "$CONF" >>"$CLI_LOG" 2>&1 &
    CLI_PID=$!
    echo "[multi-cred] uvpn PID: $CLI_PID"
}

# ------------------------------------------------------------------ #
# Checks                                                               #
# ------------------------------------------------------------------ #

all_alive() {
    kill -0 "$CLI_PID" 2>/dev/null || { echo "[multi-cred] ERROR: uvpn died"; return 1; }
    kill -0 "$S1_PID"  2>/dev/null || { echo "[multi-cred] ERROR: S1 died"; return 1; }
    kill -0 "$S2_PID"  2>/dev/null || { echo "[multi-cred] ERROR: S2 died"; return 1; }
}

# ping_tunnel <ns> <target> [count]
ping_tunnel() {
    ip netns exec "$1" ping -c"${3:-1}" -W2 -i0.3 "$2" >/dev/null 2>&1
}

both_tunnels_up() {
    ping_tunnel "$CLI_NS" "$S1_VPN" && ping_tunnel "$CLI_NS" "$S2_VPN"
}

wait_for_tunnels() {
    echo "[multi-cred] Waiting for both tunnels (up to ${CONNECT_TIMEOUT}s)..."
    local start=$SECONDS
    while [ $((SECONDS - start)) -lt "$CONNECT_TIMEOUT" ]; do
        all_alive || return 1
        if both_tunnels_up; then
            echo "[multi-cred] Both tunnels up after $((SECONDS - start))s — each on its own identity + tls-crypt."
            return 0
        fi
        sleep 1
    done
    echo "[multi-cred] ERROR: timeout waiting for the tunnels"
    return 1
}

data_plane_check() {
    echo
    echo "[multi-cred] --- Data plane (both tunnels, both directions) ---"
    ping_tunnel "$CLI_NS" "$S1_VPN" 3 && ping_tunnel "$S1_NS" "$C1_VPN" 3 \
        || { echo "[multi-cred] ERROR: S1 tunnel broken"; return 1; }
    echo "[multi-cred] S1 tunnel OK (cl1/s1/tc1)."
    ping_tunnel "$CLI_NS" "$S2_VPN" 3 && ping_tunnel "$S2_NS" "$C2_VPN" 3 \
        || { echo "[multi-cred] ERROR: S2 tunnel broken"; return 1; }
    echo "[multi-cred] S2 tunnel OK (cl2/s2/tc2)."

    echo "[multi-cred] --- Per-server auth-user-pass ---"
    [ "$(sort -u "$CRED_DIR/seen1")" = user1 ] \
        || { echo "[multi-cred] ERROR: S1 was offered: $(sort -u "$CRED_DIR/seen1" | tr '\n' ' ')"; return 1; }
    [ "$(sort -u "$CRED_DIR/seen2")" = user2 ] \
        || { echo "[multi-cred] ERROR: S2 was offered: $(sort -u "$CRED_DIR/seen2" | tr '\n' ' ')"; return 1; }
    echo "[multi-cred] Each server got only its own credentials."
}

# Negative control: prove the per-<peer> creds are what made both work.
# Restart uvpn with the same two <peer> blocks, both holding S1's credentials
# (cl1 + tc1, pinning BOTH servers).  S1 accepts them; S2 must reject them (it
# pins cl2 and uses tc2), so only S1 comes up.
negative_control() {
    echo
    echo "[multi-cred] --- Negative control: S1's credentials for both ---"
    kill "$CLI_PID" 2>/dev/null || true
    wait "$CLI_PID" 2>/dev/null || true
    CLI_PID=""
    : > "$CLI_LOG"

    local neg="$CRED_DIR/uvpn-neg.conf"
    {
        printf 'dev tun0\nport %s\nkeepalive 2 10\nreneg-sec 0\n' "$VPN_PORT"
        for h in "$S1_TRANSPORT" "$S2_TRANSPORT"; do
            cat <<EOF
<peer>
name $h
client
remote $h $VPN_PORT
cert $CRED_DIR/cl1.crt
key $CRED_DIR/cl1.key
peer-fingerprint SHA256:$(fp s1)
peer-fingerprint SHA256:$(fp s2)
tls-crypt $CRED_DIR/tc1.key
auth-user-pass $CRED_DIR/auth1.txt
</peer>
EOF
        done
    } > "$neg"
    ip netns exec "$CLI_NS" "$UVPN" --config "$neg" >>"$CLI_LOG" 2>&1 &
    CLI_PID=$!

    echo "[multi-cred] Waiting for S1 only (up to ${NEG_TIMEOUT}s)..."
    local start=$SECONDS
    while ! ping_tunnel "$CLI_NS" "$S1_VPN"; do
        kill -0 "$CLI_PID" 2>/dev/null || { echo "[multi-cred] ERROR: uvpn died"; return 1; }
        if [ $((SECONDS - start)) -ge "$NEG_TIMEOUT" ]; then
            echo "[multi-cred] ERROR: S1 (the matching server) never came up"
            return 1
        fi
        sleep 1
    done
    echo "[multi-cred] S1 up on its own creds, as expected."

    if ping_tunnel "$CLI_NS" "$S2_VPN"; then
        echo "[multi-cred] ERROR: S2 came up with the WRONG creds — per-remote creds not enforced"
        return 1
    fi
    echo "[multi-cred] S2 stays down with mismatched cert/tls-crypt — per-remote creds confirmed."
}

# ------------------------------------------------------------------ #
# Main                                                                 #
# ------------------------------------------------------------------ #

echo "========================================================"
echo " uvpn multi-credential test (per-<peer> identity)"
echo "========================================================"
echo

check_prereqs
gen_creds
setup_namespaces
start_servers
start_client_conn
wait_for_tunnels
data_plane_check
negative_control
