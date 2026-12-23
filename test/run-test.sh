#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-test.sh — end-to-end mesh connectivity test for uvpn
#
# Topology: three nodes on a shared L2 transport segment (bridge in a
# dedicated "switch" netns), asymmetric remote counts:
#
#   node A (uvpn-A): transport 192.168.99.1, VPN 10.99.0.1
#                     remotes: B and C        (2 initiated sessions)
#   node B (uvpn-B): transport 192.168.99.2, VPN 10.99.0.2
#                     remotes: C              (1 initiated session)
#   node C (uvpn-C): transport 192.168.99.3, VPN 10.99.0.3
#                     remotes: none           (pure listener)
#
#   [uvpn-A] vethA --+
#   [uvpn-B] vethB --+-- br0 (netns uvpn-sw)
#   [uvpn-C] vethC --+
#
# Each pair has exactly one direct session (A-B, A-C, B-C), so the full
# 6-way directed ping matrix must pass.  Peer VPN IPs and peer-ids are
# negotiated in-band (IV_IPV4 / IV_ID).
#
# Checks performed:
#   1. full 6-way directed ping matrix (initial mesh)
#   2. per-node /32 host routes learned via IV_IPV4
#   3. per-node established-session counts (asymmetric initiator counts)
#   4. seamless periodic rekey: every node runs with reneg-sec 15, so
#      each session must renegotiate its data-channel keys in-band
#      (soft reset) shortly after coming up — without bouncing the
#      session (peer-up count unchanged) and with the matrix intact
#   5. rogue node R with an untrusted certificate is rejected by C and
#      the mesh stays intact
#   6. graceful B restart (SIGTERM): explicit exit notify lets A and C
#      drop the session immediately; recovery within a few seconds
#   7. B crash (SIGKILL): no exit notify — A recovers via the DCO
#      keepalive timeout + backoff; matrix, routes, counts re-verified
#
# The short reneg-sec also keeps rekeys firing in the background during
# the restart checks, exercising rekey/reconnect interactions.
#
# Runs UNPRIVILEGED: the whole test re-executes itself inside an
# unprivileged user namespace (unshare -r -m -n) where the current user
# maps to root and holds CAP_NET_ADMIN over the test's network
# namespaces.  This relies on the ovpn kernel module accepting
# namespace-local CAP_NET_ADMIN for its netlink commands.
#
# Set UVPN_DATA_CIPHERS to give every node that data-ciphers list: each
# session must then run on its first cipher.
#
# Usage:  bash test/run-test.sh

set -euo pipefail

# ------------------------------------------------------------------ #
# Privilege setup: re-exec inside an unprivileged user namespace       #
# ------------------------------------------------------------------ #

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[test] ERROR: cannot create user namespaces (unshare -r -m -n failed)"
        exit 1
    fi
    export UVPN_TEST_UNSHARED=1
    # user ns (root mapping) + mount ns (private /run/netns) + fresh
    # "root" network ns to keep the host's networking untouched
    exec unshare -r -m -n bash "$0" "$@"
fi

# Private /run so `ip netns add` never touches the host's namespace dir
mount -t tmpfs tmpfs /run

# ------------------------------------------------------------------ #
# Paths and constants                                                  #
# ------------------------------------------------------------------ #

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="$SCRIPT_DIR/../build"
UVPN="${UVPN_BIN:-$BUILD_DIR/uvpn}"
CERTS_DIR="$SCRIPT_DIR/certs"

# When uvpn is linked against an uninstalled libdco build (sibling repo),
# the dynamic linker needs to find libdco.so there.  Override with
# LIBDCO_BUILD if your libdco build directory lives elsewhere.
LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
if [ -d "$LIBDCO_BUILD" ]; then
    export LD_LIBRARY_PATH="$LIBDCO_BUILD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

NODES=(A B C)
ALL_NS=(A B C R)              # R = rogue node (untrusted cert)
SW_NS="uvpn-sw"
VPN_PORT=1194
CONNECT_TIMEOUT=30
RECONNECT_TIMEOUT=40
RENEG_SEC=15                  # short rekey interval (see check 4)
REKEY_TIMEOUT=45

declare -A TRANSPORT=( [A]=192.168.99.1 [B]=192.168.99.2 [C]=192.168.99.3
                       [R]=192.168.99.9 )
declare -A VPN=(       [A]=10.99.0.1    [B]=10.99.0.2    [C]=10.99.0.3
                       [R]=10.99.0.9    )
declare -A PID=()
declare -A LOG=()
for n in "${ALL_NS[@]}"; do
    LOG[$n]="/tmp/uvpn-$n-$$.log"
done

# ------------------------------------------------------------------ #
# Cleanup on exit                                                      #
# ------------------------------------------------------------------ #

cleanup() {
    local rc=$?

    for n in "${ALL_NS[@]}"; do
        [ -n "${PID[$n]:-}" ] && kill "${PID[$n]}" 2>/dev/null || true
    done
    sleep 0.3

    for n in "${ALL_NS[@]}"; do
        ip netns del "uvpn-$n" 2>/dev/null || true
    done
    ip netns del "$SW_NS" 2>/dev/null || true

    rm -f /tmp/uvpn-*-$$.conf

    if [ $rc -eq 0 ]; then
        echo "[test] ✓ PASSED"
        rm -f "${LOG[@]}"
    else
        echo "[test] ✗ FAILED (exit code $rc)"
        for n in "${ALL_NS[@]}"; do
            echo
            echo "=== Node $n log ==="
            cat "${LOG[$n]}" 2>/dev/null || echo "  (empty)"
        done
        rm -f "${LOG[@]}"
    fi
    exit $rc
}
trap cleanup EXIT

# ------------------------------------------------------------------ #
# Prerequisites                                                        #
# ------------------------------------------------------------------ #

check_prereqs() {
    local ok=1

    if [ ! -x "$UVPN" ]; then
        echo "[test] ERROR: $UVPN not found — run 'ninja -C build' first"
        ok=0
    fi

    for cmd in ip ping; do
        if ! command -v "$cmd" >/dev/null 2>&1; then
            echo "[test] ERROR: '$cmd' not found"
            ok=0
        fi
    done

    [ "$ok" -eq 1 ]
}

# ------------------------------------------------------------------ #
# Certificate generation                                               #
# ------------------------------------------------------------------ #

ensure_certs() {
    local missing=0
    for n in "${ALL_NS[@]}"; do
        [ -f "$CERTS_DIR/node$n.crt" ] || missing=1
    done
    [ -f "$CERTS_DIR/tc.key" ] || missing=1

    if [ "$missing" -eq 1 ]; then
        echo "[test] Generating test credentials..."
        bash "$SCRIPT_DIR/gen-certs.sh"
    else
        echo "[test] Using existing credentials in $CERTS_DIR/"
    fi
}

# ------------------------------------------------------------------ #
# Network namespace setup: 3 nodes + 1 bridge ("switch") namespace      #
# ------------------------------------------------------------------ #

setup_namespaces() {
    echo "[test] Setting up network namespaces..."

    # Clean up any stale state from a previous run
    for n in "${ALL_NS[@]}"; do
        ip netns del "uvpn-$n" 2>/dev/null || true
    done
    ip netns del "$SW_NS" 2>/dev/null || true

    ip netns add "$SW_NS"
    ip netns exec "$SW_NS" ip link add br0 type bridge
    ip netns exec "$SW_NS" ip link set br0 up
    ip netns exec "$SW_NS" ip link set lo up

    for n in "${ALL_NS[@]}"; do
        ip netns add "uvpn-$n"

        ip link add "veth$n" type veth peer name "veth$n-br"
        ip link set "veth$n"    netns "uvpn-$n"
        ip link set "veth$n-br" netns "$SW_NS"

        ip netns exec "uvpn-$n" ip addr add "${TRANSPORT[$n]}/24" dev "veth$n"
        ip netns exec "uvpn-$n" ip link set "veth$n" up
        ip netns exec "uvpn-$n" ip link set lo up

        ip netns exec "$SW_NS" ip link set "veth$n-br" master br0
        ip netns exec "$SW_NS" ip link set "veth$n-br" up
    done

    # Sanity-check: full transport-level mesh (incl. the rogue node)
    for x in "${ALL_NS[@]}"; do
        for y in "${ALL_NS[@]}"; do
            [ "$x" = "$y" ] && continue
            ip netns exec "uvpn-$x" ping -c1 -W2 "${TRANSPORT[$y]}" >/dev/null 2>&1 \
                || { echo "[test] ERROR: transport $x -> $y failed"; return 1; }
        done
    done
    echo "[test] Transport layer OK (full mesh)"
}

# ------------------------------------------------------------------ #
# Start uvpn nodes                                                    #
# ------------------------------------------------------------------ #

# start_node <name> [remote-node ...]
#
# Nodes A/B/C are configured via an OpenVPN-style config file with ALL
# credentials inline (<cert>/<key>/<tls-crypt>), plus one <peer> block per
# other node (its fingerprint, and a 'remote' for each node dialed).
start_node() {
    local n=$1; shift
    local conf="/tmp/uvpn-$n-$$.conf"

    {
        echo "# uvpn mesh test — node $n"
        echo "port $VPN_PORT"
        echo "dev tun0"
        echo "ifconfig ${VPN[$n]}"
        echo "keepalive 2 10"
        echo "reneg-sec $RENEG_SEC"
        [ -n "${UVPN_DATA_CIPHERS:-}" ] &&
            echo "data-ciphers $UVPN_DATA_CIPHERS"
        # One <peer> per other node, trusted by fingerprint; a 'remote'
        # only for the nodes this one dials
        for o in "${NODES[@]}"; do
            [ "$o" = "$n" ] && continue
            echo "<peer>"
            echo "name node-$o"
            echo "peer-fingerprint $(cat "$CERTS_DIR/node$o.fp")"
            for r in "$@"; do
                [ "$r" = "$o" ] && echo "remote ${TRANSPORT[$r]} $VPN_PORT"
            done
            echo "</peer>"
        done
        echo "<tls-crypt>"
        cat "$CERTS_DIR/tc.key"
        echo "</tls-crypt>"
        echo "<cert>"
        cat "$CERTS_DIR/node$n.crt"
        echo "</cert>"
        echo "<key>"
        cat "$CERTS_DIR/node$n.key"
        echo "</key>"
    } > "$conf"
    chmod 600 "$conf"

    echo "[test] Starting node $n (remotes: ${*:-none})..."
    ip netns exec "uvpn-$n" \
        "$UVPN" --config "$conf" \
        >>"${LOG[$n]}" 2>&1 &
    PID[$n]=$!
    echo "[test] Node $n PID: ${PID[$n]}"
}

start_all() {
    # Listeners first to minimize initial retransmissions
    start_node C
    start_node B C
    start_node A B C
}

# ------------------------------------------------------------------ #
# Connectivity matrix                                                  #
# ------------------------------------------------------------------ #

# ping_matrix <count> <timeout-per-ping>: all 6 directed pings
ping_matrix() {
    local count=$1 wait=$2 x y
    for x in "${NODES[@]}"; do
        for y in "${NODES[@]}"; do
            [ "$x" = "$y" ] && continue
            ip netns exec "uvpn-$x" \
                ping -c"$count" -W"$wait" -i0.3 "${VPN[$y]}" >/dev/null 2>&1 \
                || return 1
        done
    done
    return 0
}

wait_for_mesh() {
    local timeout=$1 label=$2
    echo "[test] Waiting for $label (up to ${timeout}s)..."

    # Wall-clock elapsed time: a failing matrix iteration costs more than
    # one second (ping timeouts), so count real seconds, not iterations.
    local start=$SECONDS
    while [ $((SECONDS - start)) -lt "$timeout" ]; do
        for n in "${NODES[@]}"; do
            if ! kill -0 "${PID[$n]}" 2>/dev/null; then
                echo "[test] ERROR: node $n died"
                return 1
            fi
        done

        if ping_matrix 1 1; then
            echo "[test] $label OK after $((SECONDS - start))s"
            return 0
        fi

        sleep 1
    done

    echo "[test] ERROR: timeout waiting for $label"
    return 1
}

run_full_matrix() {
    echo
    echo "[test] --- Connectivity matrix (6 directed paths) ---"
    local x y
    for x in "${NODES[@]}"; do
        for y in "${NODES[@]}"; do
            [ "$x" = "$y" ] && continue
            echo "[test] ping $x -> $y (${VPN[$y]})"
            ip netns exec "uvpn-$x" ping -c2 -W3 -i0.3 "${VPN[$y]}" >/dev/null
        done
    done
    echo "[test] Full matrix passed."
}

# ------------------------------------------------------------------ #
# Mesh state assertions                                                #
# ------------------------------------------------------------------ #

# Every node must have learned a /32 host route (via IV_IPV4) to each
# of its two peers.
check_routes() {
    echo
    echo "[test] --- Host route check (learned via IV_IPV4) ---"
    local x y
    for x in "${NODES[@]}"; do
        for y in "${NODES[@]}"; do
            [ "$x" = "$y" ] && continue
            if ! ip netns exec "uvpn-$x" ip route show dev tun0 \
                    | grep "^${VPN[$y]} " >/dev/null; then
                echo "[test] ERROR: node $x is missing the host route to ${VPN[$y]}"
                ip netns exec "uvpn-$x" ip route show dev tun0 || true
                return 1
            fi
        done
    done
    echo "[test] All 6 host routes present."
}

# With UVPN_DATA_CIPHERS, every session runs on its first cipher
check_cipher() {
    [ -n "${UVPN_DATA_CIPHERS:-}" ] || return 0
    local want=${UVPN_DATA_CIPHERS%%:*}
    echo
    echo "[test] --- Data cipher check ($want) ---"
    for n in "${NODES[@]}"; do
        if ! grep -q "data keys from TLS-EKM, $want" "${LOG[$n]}" ||
           grep "data keys from TLS-EKM" "${LOG[$n]}" |
               grep -v "$want" >/dev/null; then
            echo "[test] ERROR: node $n is not on $want only"
            grep 'data keys' "${LOG[$n]}" || true
            return 1
        fi
    done
    echo "[test] Every session runs on $want."
}

# Every node must have an established session with each of the other
# two nodes — A initiated 2, B initiated 1 + accepted 1, C accepted 2.
# (>= because logs accumulate across the reconnect check.)
check_peer_counts() {
    echo
    echo "[test] --- Per-node session count check ---"
    local n count
    for n in "${NODES[@]}"; do
        count=$(grep -Ec 'peer [0-9]+ .* is up' "${LOG[$n]}" || true)
        if [ "$count" -lt 2 ]; then
            echo "[test] ERROR: node $n reports only $count peer(s) up (expected 2)"
            return 1
        fi
        echo "[test] node $n: $count peer-up event(s)"
    done
}

# ------------------------------------------------------------------ #
# Rekey: with reneg-sec 15 every session must renegotiate its keys     #
# in-band (soft reset) shortly after coming up — seamlessly.           #
# ------------------------------------------------------------------ #

rekey_check() {
    echo
    echo "[test] --- Rekey check (reneg-sec $RENEG_SEC, soft reset) ---"

    # Each node holds 2 sessions and both ends of a session log
    # "rekey complete", so every node must show at least 2 of them.
    local start=$SECONDS n count
    while :; do
        local ok=1
        for n in "${NODES[@]}"; do
            count=$(grep -c 'rekey complete' "${LOG[$n]}" || true)
            if [ "$count" -lt 2 ]; then
                ok=0
                break
            fi
        done
        [ "$ok" -eq 1 ] && break

        if [ $((SECONDS - start)) -ge "$REKEY_TIMEOUT" ]; then
            echo "[test] ERROR: timeout waiting for rekeys (node $n: $count/2)"
            return 1
        fi
        sleep 1
    done
    echo "[test] All sessions rekeyed (after $((SECONDS - start))s)."

    # Seamless means the sessions never bounced: a failed rekey would
    # tear the session down and reconnect, adding peer-up events ...
    for n in "${NODES[@]}"; do
        count=$(grep -Ec 'peer [0-9]+ .* is up' "${LOG[$n]}" || true)
        if [ "$count" -ne 2 ]; then
            echo "[test] ERROR: node $n has $count peer-up events after the" \
                 "rekey (expected exactly 2 — did a session bounce?)"
            return 1
        fi
    done

    # ... and the data plane still works on the new keys.
    ping_matrix 2 2 || { echo "[test] ERROR: matrix broken after rekey"; return 1; }
    echo "[test] Rekey seamless: no session bounced, matrix OK on the new keys."
}

# ------------------------------------------------------------------ #
# Rogue node: valid tls-crypt key but a certificate nobody trusts.     #
# Its connection to C must be rejected; the mesh must stay intact.     #
# ------------------------------------------------------------------ #

rogue_check() {
    echo
    echo "[test] --- Rogue node check (untrusted certificate) ---"

    # R trusts and dials C, but C lists no <peer> for R
    local conf="/tmp/uvpn-R-$$.conf"
    {
        echo "port $VPN_PORT"
        echo "dev tun0"
        echo "tls-crypt $CERTS_DIR/tc.key"
        echo "cert $CERTS_DIR/nodeR.crt"
        echo "key $CERTS_DIR/nodeR.key"
        echo "ifconfig ${VPN[R]}"
        echo "keepalive 2 10"
        echo "<peer>"
        echo "name node-C"
        echo "peer-fingerprint $(cat "$CERTS_DIR/nodeC.fp")"
        echo "remote ${TRANSPORT[C]} $VPN_PORT"
        echo "</peer>"
    } > "$conf"
    chmod 600 "$conf"

    echo "[test] Starting rogue node R -> C..."
    ip netns exec "uvpn-R" "$UVPN" --config "$conf" \
        >>"${LOG[R]}" 2>&1 &
    PID[R]=$!

    sleep 5

    if grep -Eq 'peer [0-9]+ .* is up' "${LOG[R]}"; then
        echo "[test] ERROR: rogue node established a session!"
        return 1
    fi
    if ! grep -q "matches no configured <peer>" "${LOG[C]}"; then
        echo "[test] ERROR: node C never rejected the rogue certificate"
        return 1
    fi
    if ip netns exec "uvpn-C" ip route show dev tun0 \
            | grep "^${VPN[R]} " >/dev/null; then
        echo "[test] ERROR: node C installed a route for the rogue node"
        return 1
    fi

    kill "${PID[R]}" 2>/dev/null || true
    PID[R]=""
    echo "[test] Rogue node correctly rejected."

    # The mesh must be unaffected
    ping_matrix 1 2 || { echo "[test] ERROR: mesh degraded after rogue attempt"; return 1; }
    echo "[test] Mesh unaffected by rogue attempt."
}

# ------------------------------------------------------------------ #
# Reconnect checks: restart node B, gracefully and by crash            #
# ------------------------------------------------------------------ #

# Graceful restart (SIGTERM): B sends explicit exit notifications, so A
# and C drop their sessions immediately and A reconnects within ~1-3s —
# no keepalive timeout involved.
graceful_restart_check() {
    echo
    echo "[test] --- Reconnect check 1: graceful restart of node B (exit notify) ---"
    kill "${PID[B]}"
    wait "${PID[B]}" 2>/dev/null || true
    PID[B]=""
    sleep 1

    start_node B C
    wait_for_mesh "$RECONNECT_TIMEOUT" "mesh recovery after graceful B restart"

    if ! grep -q "peer .* announced exit" "${LOG[A]}"; then
        echo "[test] ERROR: node A never received B's exit notification"
        return 1
    fi
    echo "[test] Exit notification confirmed in A's log."
}

# Crash restart (SIGKILL): no exit notification is sent; A's stale
# session must die via the DCO keepalive timeout (~10s with
# --keepalive 2 10) before its backoff reconnect kicks in.
crash_restart_check() {
    echo
    echo "[test] --- Reconnect check 2: crash of node B (keepalive timeout) ---"
    kill -9 "${PID[B]}"
    wait "${PID[B]}" 2>/dev/null || true
    PID[B]=""
    sleep 1

    start_node B C
    wait_for_mesh "$RECONNECT_TIMEOUT" "mesh recovery after B crash"
}

# ------------------------------------------------------------------ #
# Main                                                                 #
# ------------------------------------------------------------------ #

echo "========================================"
echo " uvpn 3-node mesh integration test"
echo "========================================"
echo

check_prereqs
ensure_certs
setup_namespaces
start_all
wait_for_mesh "$CONNECT_TIMEOUT" "initial mesh"
run_full_matrix
check_routes
check_peer_counts
check_cipher
rekey_check
rogue_check
graceful_restart_check
crash_restart_check
run_full_matrix
check_routes
check_peer_counts
