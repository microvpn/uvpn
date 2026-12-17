#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-iroute-test.sh — reach a network behind a mesh peer (iroute)
#
# Node A fronts a host H on 192.0.2.0/24 and 2001:db8:b::/64 and forwards
# for it.  B lists A's networks as iroutes in its <peer> node-A block (with
# A's vpn-ip pins); a third node C is B's other mesh peer, so that B's
# data plane holds more than one peer and checks every inner source.
#
#   [uvpn-H] 192.0.2.10, 2001:db8:b::10 --vethH-- [uvpn-A] fronts H
#   [uvpn-A] vethA --+
#   [uvpn-B] vethB --+-- br0 (netns uvpn-sw)    A and C dial B
#   [uvpn-C] vethC --+
#
# Checks:
#   1. B reaches H through A, both families; B's system routes the two
#      networks via A's VPN addresses
#   2. B takes a packet from A sourced inside A's iroutes and drops one
#      sourced outside them, before its tun
#   3. reload: B swaps 192.0.2.0/24 for 203.0.113.0/24 behind A without a
#      bounce; the old network goes from the routes and the data plane,
#      the new one comes in both
#   4. A stops: its networks leave B's routes with its session
#
# Runs UNPRIVILEGED (unshare -r -m -n); backend-independent (run under
# LIBDCO_BACKEND=userspace too).
#
# Usage:  bash test/run-iroute-test.sh
#
# Copyright (C) 2026 Clavenza Srl
# Author: Antonio Quartulli <antonio@clavenza.it>

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[iroute] ERROR: cannot create user namespaces"
        exit 1
    fi
    export UVPN_TEST_UNSHARED=1
    exec unshare -r -m -n bash "$0" "$@"
fi

mount -t tmpfs tmpfs /run

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
UVPN="${UVPN_BIN:-$SCRIPT_DIR/../build/uvpn}"
CERTS_DIR="$SCRIPT_DIR/certs"

LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
if [ -d "$LIBDCO_BUILD" ]; then
    export LD_LIBRARY_PATH="$LIBDCO_BUILD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

NODES=(A B C)
SW_NS="uvpn-sw"
H_NS="uvpn-H"
VPN_PORT=1194
CONNECT_TIMEOUT=30

declare -A TRANSPORT=( [A]=192.168.92.1 [B]=192.168.92.2 [C]=192.168.92.3 )
declare -A VPN=(  [A]=10.92.0.1  [B]=10.92.0.2  [C]=10.92.0.3 )
declare -A VPN6=( [A]=fd00:92::1 [B]=fd00:92::2 [C]=fd00:92::3 )
declare -A PID=() LOG=() PRIV=() PUB=()
for n in "${NODES[@]}"; do
    LOG[$n]="/tmp/uvpn-iroute-$n-$$.log"
done

NET4=192.0.2.0/24     # behind A, as B's config has it
NET6=2001:db8:b::/48  # behind A (H's link is a /64 of it)
NEW4=203.0.113.0/24   # behind A after the reload
H4=192.0.2.10
H6=2001:db8:b::10
A_H4=192.0.2.1        # A's address on H's link, inside NET4
A_NEW=203.0.113.1     # A's address inside NEW4
A_OUT=198.51.100.7    # A's address outside every iroute

fail() { echo "[iroute] ERROR: $*"; exit 1; }

cleanup() {
    local rc=$?
    for n in "${NODES[@]}"; do
        [ -n "${PID[$n]:-}" ] && kill "${PID[$n]}" 2>/dev/null || true
    done
    sleep 0.3
    for n in "${NODES[@]}"; do
        ip netns del "uvpn-$n" 2>/dev/null || true
    done
    ip netns del "$SW_NS" 2>/dev/null || true
    ip netns del "$H_NS" 2>/dev/null || true
    rm -f /tmp/uvpn-iroute-*-$$.conf
    if [ $rc -eq 0 ]; then
        echo "[iroute] ✓ PASSED"
    else
        echo "[iroute] ✗ FAILED (exit code $rc)"
        for n in "${NODES[@]}"; do
            echo; echo "=== Node $n log ==="; cat "${LOG[$n]}" 2>/dev/null || true
        done
        echo; echo "=== B's routes ==="
        ip -n uvpn-B route 2>/dev/null || true
        ip -n uvpn-B -6 route 2>/dev/null || true
    fi
    rm -f "${LOG[@]}"
    exit $rc
}
trap cleanup EXIT

[ -x "$UVPN" ] || fail "$UVPN not found — run ninja first"
[ -c /dev/net/tun ] || fail "/dev/net/tun missing"
[ -f "$CERTS_DIR/tc.key" ] || bash "$SCRIPT_DIR/gen-certs.sh"

if ! "$UVPN" --genkey | grep -q '^privkey '; then
    echo "[iroute] SKIP: crypto backend has no ML-DSA-65 keygen (OpenSSL-only)"
    exit 0
fi
for n in "${NODES[@]}"; do
    keys=$("$UVPN" --genkey)
    PRIV[$n]=$(awk '/^privkey /{print $2}' <<<"$keys")
    PUB[$n]=$(awk '/^pubkey /{print $2}' <<<"$keys")
done

# --- topology --------------------------------------------------------- #
ip netns add "$SW_NS"
ip netns exec "$SW_NS" ip link add br0 type bridge
ip netns exec "$SW_NS" ip link set br0 up
for n in "${NODES[@]}"; do
    ip netns add "uvpn-$n"
    ip link add "veth$n" type veth peer name "veth$n-br"
    ip link set "veth$n"    netns "uvpn-$n"
    ip link set "veth$n-br" netns "$SW_NS"
    ip -n "uvpn-$n" addr add "${TRANSPORT[$n]}/24" dev "veth$n"
    ip -n "uvpn-$n" link set "veth$n" up
    ip -n "uvpn-$n" link set lo up
    ip -n "$SW_NS" link set "veth$n-br" master br0
    ip -n "$SW_NS" link set "veth$n-br" up
done

# H behind A, A forwarding for it
ip netns add "$H_NS"
ip link add vethH netns "$H_NS" type veth peer name vethH netns uvpn-A
ip -n "$H_NS" link set lo up
ip -n "$H_NS" link set vethH up
ip -n uvpn-A link set vethH up
ip -n "$H_NS" addr add "$H4/24" dev vethH
ip -n "$H_NS" addr add "$H6/64" dev vethH nodad
ip -n uvpn-A addr add "$A_H4/24" dev vethH
ip -n uvpn-A addr add 2001:db8:b::1/64 dev vethH nodad
ip -n "$H_NS" route add default via "$A_H4"
ip -n "$H_NS" -6 route add default via 2001:db8:b::1
ip netns exec uvpn-A sysctl -qw net.ipv4.ip_forward=1
ip netns exec uvpn-A sysctl -qw net.ipv6.conf.all.forwarding=1
# A's addresses inside the new network and outside every iroute
ip -n uvpn-A addr add "$A_NEW/32" dev lo
ip -n uvpn-A addr add "$A_OUT/32" dev lo

# --- configs ------------------------------------------------------------ #
common() {
    echo "port $VPN_PORT"
    echo "dev tun0"
    echo "ifconfig ${VPN[$1]}"
    echo "ifconfig-ipv6 ${VPN6[$1]}"
    echo "keepalive 2 10"
    echo "reneg-sec 0"
    echo "privkey ${PRIV[$1]}"
    echo "pubkey ${PUB[$1]}"
    echo "<tls-crypt>"
    cat "$CERTS_DIR/tc.key"
    echo "</tls-crypt>"
}

start() {
    local n=$1 conf="/tmp/uvpn-iroute-$1-$$.conf"
    chmod 600 "$conf"
    ip netns exec "uvpn-$n" "$UVPN" --config "$conf" >>"${LOG[$n]}" 2>&1 &
    PID[$n]=$!
}

# B's config, with the iroutes behind node-A given as arguments
b_conf() {
    {
        common B
        printf '<peer>\nname node-A\npubkey %s\nvpn-ip %s\nvpn-ip %s\n' \
            "${PUB[A]}" "${VPN[A]}" "${VPN6[A]}"
        for r in "$@"; do echo "iroute $r"; done
        echo "</peer>"
        printf '<peer>\nname node-C\npubkey %s\n</peer>\n' "${PUB[C]}"
    } > "/tmp/uvpn-iroute-B-$$.conf"
}

b_conf "$NET4" "$NET6"; start B
for n in A C; do
    {
        common "$n"
        printf '<peer>\nname node-B\npubkey %s\nremote %s %s\n</peer>\n' \
            "${PUB[B]}" "${TRANSPORT[B]}" "$VPN_PORT"
    } > "/tmp/uvpn-iroute-$n-$$.conf"
    start "$n"
done

ping_ok() { ip netns exec "uvpn-$1" ping -c1 -W1 "${@:2}" >/dev/null 2>&1; }
wait_ping() {
    local t=$SECONDS
    until ping_ok "$@"; do
        for n in "${NODES[@]}"; do
            kill -0 "${PID[$n]}" 2>/dev/null || fail "node $n died"
        done
        [ $((SECONDS - t)) -lt "$CONNECT_TIMEOUT" ] || fail "no ping from $1 to ${*: -1}"
        sleep 1
    done
}
# B's route to $1, of its family
b_route() {
    case $1 in *:*) ip -n uvpn-B -6 route show "$1" ;; *) ip -n uvpn-B route show "$1" ;; esac
}
b_tun_rx() {
    ip -n uvpn-B -s link show dev tun0 | awk '/RX:/ { getline; print $2; exit }'
}
a_ups() { grep -cE "node-A: peer [0-9]+ .*is up" "${LOG[B]}" || true; }

# --- 1. B reaches H through A ------------------------------------------ #
echo "[iroute] --- 1. B reaches the network behind A ---"
wait_ping B "${VPN[A]}"
wait_ping B "${VPN[C]}"
wait_ping B "$H4"
wait_ping B "$H6"
echo "[iroute] B -> H ($H4, $H6) through A."
b_route "$NET4" | grep -q "via ${VPN[A]} dev tun0" \
    || fail "$NET4 is not routed via ${VPN[A]}: $(b_route "$NET4")"
b_route "$NET6" | grep -q "via ${VPN6[A]} dev tun0" \
    || fail "$NET6 is not routed via ${VPN6[A]}: $(b_route "$NET6")"
b_route "$NET4" | sed 's/^/  /'
b_route "$NET6" | sed 's/^/  /'

# --- 2. the inner source of A's packets --------------------------------- #
echo "[iroute] --- 2. sources inside and outside A's iroutes ---"
ping_ok A -I "$A_H4" "${VPN[B]}" \
    || fail "B did not answer A from $A_H4, inside $NET4"
rx=$(b_tun_rx)
ping_ok A -c3 -I "$A_OUT" "${VPN[B]}" && fail "B answered A from $A_OUT"
[ "$(b_tun_rx)" = "$rx" ] \
    || fail "a packet from $A_OUT, outside A's iroutes, reached B's tun"
echo "[iroute] B takes A's packets from $A_H4 and drops those from $A_OUT."

# --- 3. reload: another network behind A, no bounce --------------------- #
echo "[iroute] --- 3. reload: $NET4 -> $NEW4 behind A ---"
ups=$(a_ups)
b_conf "$NEW4" "$NET6"
applied=$(grep -c "reload: applied" "${LOG[B]}" || true)
kill -HUP "${PID[B]}"
t=$SECONDS
# the routes are in place once the reload says so, not at its first line
until [ "$(grep -c "reload: applied" "${LOG[B]}" || true)" -gt "$applied" ]; do
    [ $((SECONDS - t)) -lt 10 ] || fail "B did not apply the reload"
    sleep 0.5
done
grep -q "node-A: reload: 2 iroute(s) now, 1 gone" "${LOG[B]}" \
    || fail "B did not take the new iroutes"
wait_ping B "$A_NEW"
[ -z "$(ip -n uvpn-B route show "$NET4")" ] \
    || fail "$NET4 still routed after the reload: $(b_route "$NET4")"
b_route "$NEW4" | grep -q "via ${VPN[A]} dev tun0" \
    || fail "$NEW4 is not routed via ${VPN[A]}: $(b_route "$NEW4")"
ping_ok B "$H6" || fail "B lost $H6 behind A in the reload"
rx=$(b_tun_rx)
ping_ok A -c3 -I "$A_H4" "${VPN[B]}" && fail "B answered A from $A_H4 after the reload"
[ "$(b_tun_rx)" = "$rx" ] \
    || fail "a packet from $A_H4 reached B's tun after $NET4 went"
[ "$(a_ups)" = "$ups" ] || fail "node-A's session bounced in the reload"
grep -q "node-A: reload:.*dropping session" "${LOG[B]}" && fail "the reload dropped node-A"
echo "[iroute] Reloaded without a bounce: $NEW4 in, $NET4 out of routes and data plane."

# --- 4. A stops: its networks go ---------------------------------------- #
echo "[iroute] --- 4. A stops ---"
kill "${PID[A]}"
wait "${PID[A]}" 2>/dev/null || true
unset 'PID[A]'
t=$SECONDS
while [ -n "$(b_route "$NEW4")$(b_route "$NET6")" ]; do
    [ $((SECONDS - t)) -lt "$CONNECT_TIMEOUT" ] \
        || fail "A's networks still routed after it stopped: $(b_route "$NEW4") $(b_route "$NET6")"
    sleep 1
done
ping_ok B "${VPN[C]}" || fail "B <-> C broke when A stopped"
echo "[iroute] A's networks left B's routes with its session; C stays up."
