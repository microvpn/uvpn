#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-multi-server-test.sh — uvpn connected to TWO OpenVPN servers
#
# Topology: one uvpn client namespace with a dedicated veth link to
# each of two independent stock OpenVPN --server instances (each a
# stock OpenVPN >= 2.7.0; OPENVPN_BIN / OPENVPN_BIN2 may point them at
# different builds):
#
#   [uvpn-ms1] openvpn --server 10.95.0.0/24   transport 192.168.95.1
#   [uvpn-ms2] openvpn --server 10.94.0.0/24   transport 192.168.94.1
#   [uvpn-msc] uvpn, a <peer> block for each server
#
# Both servers assign their first client peer-id 0 and stamp it on the
# data packets they send.  Both sessions live on the ONE MP ovpn device
# (tun0): each pulled remote gets its own UDP socket, the peers are
# registered with unique local ids but rx-id 0, and the kernel tells
# them apart by (rx-id, receiving socket) — the OVPN_A_PEER_RX_ID
# kernel feature.  Each server's pushed address lands on tun0, as
# usual.
#
# Checks performed:
#   1. both tunnels up simultaneously; both servers pushed peer-id 0
#      (the collision case) and their pool addresses ended up on the
#      single tun0 — no per-remote devices exist
#   2. bidirectional data plane on both tunnels
#   3. independent rekeys: each server renegotiates its own session
#      (reneg-sec 15/18); no session may bounce
#   4. independence on failure: restarting S2 must not disturb the S1
#      tunnel; the S2 session recovers via keepalive timeout +
#      reconnect, and its pushed address is cleanly re-installed
#      (removed at teardown, added back on reconnect — no duplicates)
#   5. a third <peer> that cannot be set up (its tls-crypt key file is
#      missing) is left out, without stopping the other two
#   6. the top level has tls-crypt, cert and key but no ca or
#      peer-fingerprint: uvpn answers no inbound peer, so a mesh peer
#      with a certificate nobody trusts (nodeR) gets no session up
#   7. a reload that inserts a server before s2, with S1's fingerprint,
#      leaves s2 with its own: after S2 restarts, s2 reconnects
#   8. a reload that gives s2 S1's fingerprint instead of S2's ends its
#      session: a changed setting applies, and removed trust is revoked
#
# Runs UNPRIVILEGED, like the other tests (unshare -r -m -n).
#
# Usage:  bash test/run-multi-server-test.sh

set -euo pipefail

# ------------------------------------------------------------------ #
# Privilege setup: re-exec inside an unprivileged user namespace       #
# ------------------------------------------------------------------ #

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[multi-srv] ERROR: cannot create user namespaces (unshare -r -m -n failed)"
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
CERTS_DIR="$SCRIPT_DIR/certs"

source "$SCRIPT_DIR/lib-openvpn.sh"
# Both servers must be stock OpenVPN >= 2.7.0.  S1 and S2 may be
# different binaries (set OPENVPN_BIN / OPENVPN_BIN2); each defaults to
# the first available >= 2.7.0 binary.
OPENVPN_BIN="$(openvpn_pick "${OPENVPN_BIN:-}" || true)"
OPENVPN_BIN2="$(openvpn_pick "${OPENVPN_BIN2:-}" || true)"

LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
if [ -d "$LIBDCO_BUILD" ]; then
    export LD_LIBRARY_PATH="$LIBDCO_BUILD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

S1_NS="uvpn-ms1"
S2_NS="uvpn-ms2"
CLI_NS="uvpn-msc"
VPN_PORT=1194
S2_PORT=1196 # given to s2 as a profile does: port, then a bare remote
CONNECT_TIMEOUT=30
REKEY_TIMEOUT=60
RECOVER_TIMEOUT=45

S1_TRANSPORT=192.168.95.1
S2_TRANSPORT=192.168.94.1
C1_TRANSPORT=192.168.95.2
C2_TRANSPORT=192.168.94.2

S1_VPN=10.95.0.1
S2_VPN=10.94.0.1
C1_VPN=10.95.0.2                # first pool client of S1 (tun0p0)
C2_VPN=10.94.0.2                # first pool client of S2 (tun0p1)

S1_RENEG=15
S2_RENEG=18

S1_LOG="/tmp/uvpn-msrv-s1-$$.log"
S2_LOG="/tmp/uvpn-msrv-s2-$$.log"
CLI_LOG="/tmp/uvpn-msrv-cli-$$.log"
CLI_CONF="/tmp/uvpn-msrv-cli-$$.conf"
ROGUE_LOG="/tmp/uvpn-msrv-rogue-$$.log"
S1_PID=""
S2_PID=""
CLI_PID=""
ROGUE_PID=""

# ------------------------------------------------------------------ #
# Cleanup on exit                                                      #
# ------------------------------------------------------------------ #

cleanup() {
    local rc=$?

    [ -n "$ROGUE_PID" ] && kill "$ROGUE_PID" 2>/dev/null || true
    [ -n "$CLI_PID" ] && kill "$CLI_PID" 2>/dev/null || true
    [ -n "$S1_PID" ]  && kill "$S1_PID"  2>/dev/null || true
    [ -n "$S2_PID" ]  && kill "$S2_PID"  2>/dev/null || true
    sleep 0.3

    ip netns del "$S1_NS"  2>/dev/null || true
    ip netns del "$S2_NS"  2>/dev/null || true
    ip netns del "$CLI_NS" 2>/dev/null || true

    if [ $rc -eq 0 ]; then
        echo "[multi-srv] ✓ PASSED"
    else
        echo "[multi-srv] ✗ FAILED (exit code $rc)"
        for f in "$S1_LOG" "$S2_LOG" "$CLI_LOG"; do
            echo
            echo "=== $f ==="
            cat "$f" 2>/dev/null || echo "  (empty)"
        done
    fi
    rm -f "$S1_LOG" "$S2_LOG" "$CLI_LOG" "$CLI_CONF" "$ROGUE_LOG"
    exit $rc
}
trap cleanup EXIT

# ------------------------------------------------------------------ #
# Prerequisites                                                        #
# ------------------------------------------------------------------ #

check_prereqs() {
    local ok=1

    [ -x "$UVPN" ] \
        || { echo "[multi-srv] ERROR: $UVPN not found — run 'ninja -C build' first"; ok=0; }
    [ -n "$OPENVPN_BIN" ] && [ -n "$OPENVPN_BIN2" ] \
        || { echo "[multi-srv] ERROR: need stock OpenVPN >= 2.7.0 (set OPENVPN_BIN/OPENVPN_BIN2)"; ok=0; }
    for cmd in ip ping; do
        command -v "$cmd" >/dev/null 2>&1 \
            || { echo "[multi-srv] ERROR: '$cmd' not found"; ok=0; }
    done
    [ -c /dev/net/tun ] \
        || { echo "[multi-srv] ERROR: /dev/net/tun not available"; ok=0; }

    if [ "$ok" -eq 1 ]; then
        echo "[multi-srv] S1: $("$OPENVPN_BIN" --version | head -1)"
        echo "[multi-srv] S2: $("$OPENVPN_BIN2" --version | head -1)"
    fi
}

ensure_certs() {
    if [ ! -f "$CERTS_DIR/nodeA.crt" ] || [ ! -f "$CERTS_DIR/tc.key" ]; then
        echo "[multi-srv] Generating test credentials..."
        bash "$SCRIPT_DIR/gen-certs.sh"
    else
        echo "[multi-srv] Using existing credentials in $CERTS_DIR/"
    fi
}

# ------------------------------------------------------------------ #
# Network namespaces: client with one veth link per server             #
# ------------------------------------------------------------------ #

setup_namespaces() {
    echo "[multi-srv] Setting up network namespaces..."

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
        || { echo "[multi-srv] ERROR: transport to S1 failed"; return 1; }
    ip netns exec "$CLI_NS" ping -c1 -W2 "$S2_TRANSPORT" >/dev/null 2>&1 \
        || { echo "[multi-srv] ERROR: transport to S2 failed"; return 1; }
    echo "[multi-srv] Transport links OK."
}

# ------------------------------------------------------------------ #
# Start the endpoints                                                  #
# ------------------------------------------------------------------ #

# A distinct network living behind each server, so we can verify the
# data plane routes a destination to the RIGHT peer (not just to either).
S1_BEHIND_NET="198.51.100.0 255.255.255.0"; S1_BEHIND_HOST=198.51.100.1
S2_BEHIND_NET="203.0.113.0 255.255.255.0";  S2_BEHIND_HOST=203.0.113.1

# start_openvpn_server <bin> <ns> <net> <cert-node> <reneg> <logfile> <behind-net> [port]
start_openvpn_server() {
    local bin=$1 ns=$2 net=$3 node=$4 reneg=$5 log=$6 behind=$7 port=${8:-$VPN_PORT}

    ip netns exec "$ns" "$bin" \
        --dev tun0 --dev-type tun \
        --proto udp --lport "$port" \
        --server "$net" 255.255.255.0 \
        --topology subnet \
        --dh none \
        --cert "$CERTS_DIR/node$node.crt" \
        --key  "$CERTS_DIR/node$node.key" \
        --peer-fingerprint "$(sed 's/^SHA256://' "$CERTS_DIR/nodeA.fp")" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --data-ciphers AES-256-GCM \
        --push "route $behind" \
        --keepalive 2 10 \
        --reneg-sec "$reneg" \
        --disable-dco \
        --verb 4 \
        >>"$log" 2>&1 &
}

start_servers() {
    # each server hosts its behind-network address locally (reachable only
    # by routing through that server)
    ip netns exec "$S1_NS" ip addr add "$S1_BEHIND_HOST/32" dev lo
    ip netns exec "$S2_NS" ip addr add "$S2_BEHIND_HOST/32" dev lo
    echo "[multi-srv] Starting S1 ($S1_VPN, cert B, reneg-sec $S1_RENEG)..."
    start_openvpn_server "$OPENVPN_BIN"  "$S1_NS" 10.95.0.0 B "$S1_RENEG" "$S1_LOG" "$S1_BEHIND_NET"
    S1_PID=$!
    echo "[multi-srv] Starting S2 ($S2_VPN, cert C, reneg-sec $S2_RENEG)..."
    start_openvpn_server "$OPENVPN_BIN2" "$S2_NS" 10.94.0.0 C "$S2_RENEG" "$S2_LOG" "$S2_BEHIND_NET" "$S2_PORT"
    S2_PID=$!
    echo "[multi-srv] Server PIDs: S1=$S1_PID S2=$S2_PID"
}

start_client() {
    echo "[multi-srv] Starting uvpn (two <peer> blocks: S1 S2)..."
    # Each server is a peer of its own, with its own settings, so both are
    # connected at once.  (Remotes listed together at the top would be
    # alternatives for one server.)
    # The top has no ca or peer-fingerprint, so no inbound peer is
    # answered (check 6).  s2 is written as a profile may be: port, a
    # <connection> with an option uvpn skips, an indented closing tag.
    cat >"$CLI_CONF" <<EOF
dev tun0
port $VPN_PORT
keepalive 2 10
reneg-sec 0
tls-crypt $CERTS_DIR/tc.key
cert $CERTS_DIR/nodeA.crt
key $CERTS_DIR/nodeA.key

<peer>
name s1
client
remote $S1_TRANSPORT $VPN_PORT
tls-crypt $CERTS_DIR/tc.key
cert $CERTS_DIR/nodeA.crt
key $CERTS_DIR/nodeA.key
peer-fingerprint $(cat "$CERTS_DIR/nodeB.fp")
</peer>

<peer>
name s2
client
port $S2_PORT
<connection>
remote $S2_TRANSPORT
explicit-exit-notify 1
  </connection>
tls-crypt $CERTS_DIR/tc.key
cert $CERTS_DIR/nodeA.crt
key $CERTS_DIR/nodeA.key
peer-fingerprint $(cat "$CERTS_DIR/nodeC.fp")
</peer>

<peer>
name broken
client
remote 192.0.2.1 $VPN_PORT
tls-crypt /nonexistent/tc.key
cert $CERTS_DIR/nodeA.crt
key $CERTS_DIR/nodeA.key
peer-fingerprint $(cat "$CERTS_DIR/nodeC.fp")
</peer>
EOF
    ip netns exec "$CLI_NS" "$UVPN" --config "$CLI_CONF" >>"$CLI_LOG" 2>&1 &
    CLI_PID=$!
    echo "[multi-srv] uvpn PID: $CLI_PID"
}

# ------------------------------------------------------------------ #
# Checks                                                               #
# ------------------------------------------------------------------ #

all_alive() {
    kill -0 "$CLI_PID" 2>/dev/null || { echo "[multi-srv] ERROR: uvpn died"; return 1; }
    kill -0 "$S1_PID"  2>/dev/null || { echo "[multi-srv] ERROR: S1 died"; return 1; }
    kill -0 "$S2_PID"  2>/dev/null || { echo "[multi-srv] ERROR: S2 died"; return 1; }
}

# ping_tunnel <ns> <target> [count]
ping_tunnel() {
    ip netns exec "$1" ping -c"${3:-1}" -W2 -i0.3 "$2" >/dev/null 2>&1
}

both_tunnels_up() {
    ping_tunnel "$CLI_NS" "$S1_VPN" && ping_tunnel "$CLI_NS" "$S2_VPN"
}

wait_for_tunnels() {
    echo "[multi-srv] Waiting for both tunnels (up to ${CONNECT_TIMEOUT}s)..."
    local start=$SECONDS
    while [ $((SECONDS - start)) -lt "$CONNECT_TIMEOUT" ]; do
        all_alive || return 1
        if both_tunnels_up; then
            echo "[multi-srv] Both tunnels up after $((SECONDS - start))s."
            return 0
        fi
        sleep 1
    done
    echo "[multi-srv] ERROR: timeout waiting for the tunnels"
    return 1
}

push_checks() {
    echo
    echo "[multi-srv] --- Push / single-device checks ---"

    # Both servers assigned their first-client peer-id 0: the collision
    # the kernel rx-id attribute resolves (per-remote sockets + rx-id 0
    # on unique local peer ids, all on the one MP device).
    if ! grep -q "pull: connected: local IP $C1_VPN/24, remote IP $S1_VPN, peer-id 0 (tun0)" "$CLI_LOG" \
       || ! grep -q "pull: connected: local IP $C2_VPN/24, remote IP $S2_VPN, peer-id 0 (tun0)" "$CLI_LOG"; then
        echo "[multi-srv] ERROR: pushed options not applied as expected"
        grep 'pull:' "$CLI_LOG" || echo "  (no pull lines at all)"
        return 1
    fi
    echo "[multi-srv] Both servers pushed peer-id 0 — demuxed by rx-id + socket on one device."

    if ! grep -q "uvpn: broken: left out" "$CLI_LOG"; then
        echo "[multi-srv] ERROR: the broken <peer> was not left out"
        return 1
    fi
    echo "[multi-srv] The broken <peer> was left out; S1 and S2 are up regardless."

    # No per-remote devices: everything lives on tun0
    if ip -n "$CLI_NS" link show tun0p0 >/dev/null 2>&1 \
       || ip -n "$CLI_NS" link show tun0p1 >/dev/null 2>&1; then
        echo "[multi-srv] ERROR: per-remote tunnel devices exist (expected only tun0)"
        return 1
    fi
    for addr in "$C1_VPN" "$C2_VPN"; do
        if ! ip netns exec "$CLI_NS" ip -4 addr show dev tun0 \
                | grep -q "inet $addr/24"; then
            echo "[multi-srv] ERROR: $addr not configured on tun0"
            ip netns exec "$CLI_NS" ip -4 addr show || true
            return 1
        fi
    done
    echo "[multi-srv] Both pushed addresses on the single tun0 ($C1_VPN, $C2_VPN)."
}

data_plane_check() {
    echo
    echo "[multi-srv] --- Data plane (both tunnels, both directions) ---"
    echo "[multi-srv] ping uvpn -> S1 ($S1_VPN) and S1 -> uvpn ($C1_VPN)"
    ping_tunnel "$CLI_NS" "$S1_VPN" 3 && ping_tunnel "$S1_NS" "$C1_VPN" 3 \
        || { echo "[multi-srv] ERROR: S1 tunnel broken"; return 1; }
    echo "[multi-srv] ping uvpn -> S2 ($S2_VPN) and S2 -> uvpn ($C2_VPN)"
    ping_tunnel "$CLI_NS" "$S2_VPN" 3 && ping_tunnel "$S2_NS" "$C2_VPN" 3 \
        || { echo "[multi-srv] ERROR: S2 tunnel broken"; return 1; }
    echo "[multi-srv] Data plane OK on both tunnels."
}

# Reach a host BEHIND each server: the data plane must route each
# destination to the CORRECT peer (its own per-destination lookup, not a
# single default).  This is the multi-peer routing-table check.
routed_subnet_check() {
    echo
    echo "[multi-srv] --- Per-peer routing (networks behind each server) ---"
    ip netns exec "$CLI_NS" ip route show | grep -q "198.51.100.0/24" \
        && ip netns exec "$CLI_NS" ip route show | grep -q "203.0.113.0/24" \
        || { echo "[multi-srv] ERROR: pushed routes not installed"; return 1; }
    ping_tunnel "$CLI_NS" "$S1_BEHIND_HOST" 3 \
        || { echo "[multi-srv] ERROR: host behind S1 ($S1_BEHIND_HOST) unreachable"; return 1; }
    echo "[multi-srv] Reached $S1_BEHIND_HOST behind S1."
    ping_tunnel "$CLI_NS" "$S2_BEHIND_HOST" 3 \
        || { echo "[multi-srv] ERROR: host behind S2 ($S2_BEHIND_HOST) unreachable"; return 1; }
    echo "[multi-srv] Reached $S2_BEHIND_HOST behind S2 — each subnet routed to its own peer."
}

# Each server renegotiates its own session on its own schedule; the
# rekey-complete log lines carry the local peer id for attribution
# (sessions are created in remote order: S1 = peer 1, S2 = peer 2 —
# the LOCAL kernel handles, distinct from the pushed peer-id 0).
rekey_check() {
    echo
    echo "[multi-srv] --- Independent rekeys (S1 reneg $S1_RENEG, S2 reneg $S2_RENEG) ---"

    local start=$SECONDS
    while :; do
        all_alive || return 1
        if grep -q "peer 1 rekey complete" "$CLI_LOG" \
           && grep -q "peer 2 rekey complete" "$CLI_LOG"; then
            break
        fi
        if [ $((SECONDS - start)) -ge "$REKEY_TIMEOUT" ]; then
            echo "[multi-srv] ERROR: timeout waiting for rekeys on both tunnels"
            grep 'rekey' "$CLI_LOG" || true
            return 1
        fi
        sleep 1
    done
    echo "[multi-srv] Both sessions rekeyed after $((SECONDS - start))s."

    local ups
    ups=$(grep -c 'data channel active' "$CLI_LOG" || true)
    if [ "$ups" -ne 2 ]; then
        echo "[multi-srv] ERROR: a session bounced during the rekeys ($ups activations)"
        return 1
    fi
    both_tunnels_up || { echo "[multi-srv] ERROR: tunnels broken after rekeys"; return 1; }
    echo "[multi-srv] Rekeys independent and seamless; both tunnels OK on new keys."
}

# Restarting one server must not disturb the other tunnel.  The dead
# session is reaped by the DCO keepalive timeout, reconnects with
# backoff, and the pushed address is removed + cleanly re-installed.
independence_check() {
    echo
    echo "[multi-srv] --- Independence: restart S2, S1 must stay up ---"

    kill "$S2_PID"
    wait "$S2_PID" 2>/dev/null || true
    sleep 1
    echo "[multi-srv] Restarting S2..."
    start_openvpn_server "$OPENVPN_BIN2" "$S2_NS" 10.94.0.0 C "$S2_RENEG" "$S2_LOG" "$S2_BEHIND_NET" "$S2_PORT"
    S2_PID=$!

    # S1 must work while S2's session is down
    ping_tunnel "$CLI_NS" "$S1_VPN" 2 \
        || { echo "[multi-srv] ERROR: S1 tunnel degraded by the S2 restart"; return 1; }
    echo "[multi-srv] S1 tunnel unaffected during the S2 outage."

    echo "[multi-srv] Waiting for the S2 tunnel to recover (up to ${RECOVER_TIMEOUT}s)..."
    local start=$SECONDS
    while ! ping_tunnel "$CLI_NS" "$S2_VPN"; do
        all_alive || return 1
        if [ $((SECONDS - start)) -ge "$RECOVER_TIMEOUT" ]; then
            echo "[multi-srv] ERROR: S2 tunnel never recovered"
            return 1
        fi
        sleep 1
    done
    echo "[multi-srv] S2 tunnel recovered after $((SECONDS - start))s."

    # Exactly one extra activation (the S2 reconnect), and the pushed
    # address re-installed exactly once (teardown removed the old one)
    local ups naddr
    ups=$(grep -c 'data channel active' "$CLI_LOG" || true)
    if [ "$ups" -ne 3 ]; then
        echo "[multi-srv] ERROR: unexpected activations ($ups, expected 3:" \
             "two initial + one S2 reconnect)"
        return 1
    fi
    naddr=$(ip netns exec "$CLI_NS" ip -4 addr show dev tun0 \
                | grep -c "inet $C2_VPN/24" || true)
    if [ "$naddr" -ne 1 ]; then
        echo "[multi-srv] ERROR: $C2_VPN present $naddr times on tun0 (expected 1)"
        return 1
    fi
    ping_tunnel "$CLI_NS" "$S1_VPN" 2 && ping_tunnel "$CLI_NS" "$S2_VPN" 2 \
        || { echo "[multi-srv] ERROR: tunnels broken after recovery"; return 1; }
    echo "[multi-srv] Recovery clean: address re-installed once, both tunnels OK."
}

# A mesh peer with the tls-crypt key but a certificate nobody trusts
# dials uvpn, whose top level has nothing to verify it against.
inbound_check() {
    echo
    echo "[multi-srv] --- No inbound peer without a ca or fingerprint ---"
    local ups
    ups=$(grep -Ec 'peer [0-9]+ .* is up' "$CLI_LOG" || true)
    ip netns exec "$S1_NS" "$UVPN" \
        --port $((VPN_PORT + 1)) --dev tun1 --ifconfig 10.93.0.9 \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --cert "$CERTS_DIR/nodeR.crt" --key "$CERTS_DIR/nodeR.key" \
        --peer-fingerprint "$(cat "$CERTS_DIR/nodeA.fp")" \
        --keepalive 2 10 \
        --remote "$C1_TRANSPORT" "$VPN_PORT" \
        >>"$ROGUE_LOG" 2>&1 &
    ROGUE_PID=$!
    sleep 6
    if grep -Eq 'peer [0-9]+ .* is up' "$ROGUE_LOG" ||
       [ "$(grep -Ec 'peer [0-9]+ .* is up' "$CLI_LOG" || true)" != "$ups" ]; then
        echo "[multi-srv] ERROR: the untrusted mesh peer got a session"
        cat "$ROGUE_LOG"
        return 1
    fi
    kill "$ROGUE_PID" 2>/dev/null || true
    ROGUE_PID=""
    grep -q "inbound peers are not answered" "$CLI_LOG" ||
        { echo "[multi-srv] ERROR: uvpn did not say it answers no inbound peer"; return 1; }
    echo "[multi-srv] The untrusted mesh peer got no session."
}

# Insert a peer s0 before s2 that pins S1's certificate, reload, then
# restart S2: s2 must still verify S2 against its own fingerprint.
reload_check() {
    echo
    echo "[multi-srv] --- Reload: a peer inserted before s2 ---"
    awk -v r="remote 192.0.2.2 $VPN_PORT" -v d="$CERTS_DIR" \
        -v fp="$(cat "$CERTS_DIR/nodeB.fp")" '
        /^name s2$/ && !done {
            print "name s0"; print "client"; print r
            print "tls-crypt " d "/tc.key"; print "cert " d "/nodeA.crt"
            print "key " d "/nodeA.key"; print "peer-fingerprint " fp
            print "</peer>"; print ""; print "<peer>"; done = 1
        }
        { print }' "$CLI_CONF" > "$CLI_CONF.new"
    mv "$CLI_CONF.new" "$CLI_CONF"
    kill -HUP "$CLI_PID"
    sleep 2
    grep -q "reload: reconciling" "$CLI_LOG" ||
        { echo "[multi-srv] ERROR: uvpn did not reload"; return 1; }

    kill "$S2_PID"
    wait "$S2_PID" 2>/dev/null || true
    sleep 1
    start_openvpn_server "$OPENVPN_BIN2" "$S2_NS" 10.94.0.0 C "$S2_RENEG" "$S2_LOG" "$S2_BEHIND_NET" "$S2_PORT"
    S2_PID=$!
    local start=$SECONDS
    while ! ping_tunnel "$CLI_NS" "$S2_VPN"; do
        all_alive || return 1
        if [ $((SECONDS - start)) -ge "$RECOVER_TIMEOUT" ]; then
            echo "[multi-srv] ERROR: s2 never reconnected after the reload"
            grep -E "s2|fingerprint" "$CLI_LOG" | tail -5
            return 1
        fi
        sleep 1
    done
    echo "[multi-srv] s2 reconnected after the reload, on its own fingerprint."
}

# Swap s2's fingerprint for S1's and reload: s2's session must end, as
# S2 is no longer trusted for it
trust_reload_check() {
    echo
    echo "[multi-srv] --- Reload: s2's fingerprint replaced ---"
    local fp_b fp_c n
    fp_b=$(cat "$CERTS_DIR/nodeB.fp")
    fp_c=$(cat "$CERTS_DIR/nodeC.fp")
    n=$(grep -c "reload: reconciling" "$CLI_LOG" || true)
    awk -v b="$fp_b" -v c="$fp_c" '
        /^name / { name = $2 }
        name == "s2" && $0 == "peer-fingerprint " c { $0 = "peer-fingerprint " b }
        { print }' "$CLI_CONF" > "$CLI_CONF.new"
    mv "$CLI_CONF.new" "$CLI_CONF"
    kill -HUP "$CLI_PID"
    local start=$SECONDS
    while ping_tunnel "$CLI_NS" "$S2_VPN"; do
        if [ $((SECONDS - start)) -ge 15 ]; then
            echo "[multi-srv] ERROR: s2 kept its session on the old trust"
            return 1
        fi
        sleep 1
    done
    [ "$(grep -c "reload: reconciling" "$CLI_LOG")" -gt "$n" ] ||
        { echo "[multi-srv] ERROR: uvpn did not reload"; return 1; }
    ping_tunnel "$CLI_NS" "$S1_VPN" 2 ||
        { echo "[multi-srv] ERROR: S1 tunnel broken by the reload"; return 1; }
    echo "[multi-srv] s2's session ended; S1 unaffected."
}

# ------------------------------------------------------------------ #
# Main                                                                 #
# ------------------------------------------------------------------ #

echo "========================================================"
echo " uvpn multi-server test (two stock OpenVPN --server)"
echo "========================================================"
echo

check_prereqs
ensure_certs
setup_namespaces
start_servers
start_client
wait_for_tunnels
push_checks
data_plane_check
routed_subnet_check
rekey_check
independence_check
inbound_check
reload_check
trust_reload_check
