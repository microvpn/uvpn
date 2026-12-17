#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-standby-test.sh — stand-by: a node with nobody to connect to starts,
# answers nothing, and takes its peers by reload (and loses the last one)
#
# B starts with its address and raw key but no <peer>; A and C dial it (each
# has <peer> node-B with a remote).  B's config is rewritten and reloaded:
#
#   1. B trusts nobody     -> B runs, its tun is up and addressed; A gets
#                              no session
#   2. reload B to {A}     -> A connects
#   3. reload B to {A,C}   -> C connects, A untouched
#   4. reload B to {A}     -> C revoked, A stays
#   5. reload B to {}      -> the last <peer>, A, revoked; B keeps running
#   6. reload B to {A} with another ifconfig -> refused (needs a restart),
#                              B stays in stand-by
#   7. X.509: B restarts with no cert/key and no <peer>; a reload adds
#      cert/key and <peer> node-A (by fingerprint), and A (nodeA) connects
#
# Runs UNPRIVILEGED (unshare -r -m -n).  Usage: bash test/run-standby-test.sh
#
# Copyright (C) 2026 Clavenza Srl
# Author: Antonio Quartulli <antonio@clavenza.it>

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[standby] ERROR: cannot create user namespaces"; exit 1
    fi
    export UVPN_TEST_UNSHARED=1
    exec unshare -r -m -n bash "$0" "$@"
fi
mount -t tmpfs tmpfs /run

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
UVPN="${UVPN_BIN:-$SCRIPT_DIR/../build/uvpn}"
CERTS_DIR="$SCRIPT_DIR/certs"
LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
[ -d "$LIBDCO_BUILD" ] && export LD_LIBRARY_PATH="$LIBDCO_BUILD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

SW_NS="uvpn-sb-sw"
PORT=1194; TIMEOUT=40
declare -A T=([A]=192.168.91.1 [B]=192.168.91.2 [C]=192.168.91.3)
declare -A VPN=([A]=10.9.0.1 [B]=10.9.0.2 [C]=10.9.0.3)
declare -A CONF LOG PID PRIV PUB
for n in A B C; do
    CONF[$n]="/tmp/uvpn-sb-$n-$$.conf"; LOG[$n]="/tmp/uvpn-sb-$n-$$.log"
    PID[$n]=""
done

cleanup() {
    local rc=$?
    for n in A B C; do
        [ -n "${PID[$n]}" ] && kill "${PID[$n]}" 2>/dev/null || true
    done
    sleep 0.3
    for n in A B C; do ip netns del "uvpn-sb-$n" 2>/dev/null || true; done
    ip netns del "$SW_NS" 2>/dev/null || true
    if [ $rc -eq 0 ]; then echo "[standby] ✓ PASSED"; else
        echo "[standby] ✗ FAILED (rc=$rc)"
        for n in B A C; do
            echo "=== $n log ==="; tail -30 "${LOG[$n]}" 2>/dev/null || true
        done
    fi
    rm -f "${CONF[@]}" "${LOG[@]}"
    exit $rc
}
trap cleanup EXIT

[ -x "$UVPN" ] || { echo "[standby] build first: ninja -C build"; exit 1; }
[ -c /dev/net/tun ] || { echo "[standby] /dev/net/tun missing"; exit 1; }
[ -f "$CERTS_DIR/nodeA.crt" ] || bash "$SCRIPT_DIR/gen-certs.sh"
if ! "$UVPN" --genkey | grep '^privkey ' >/dev/null; then
    echo "[standby] SKIP: crypto backend has no ML-DSA-65 keygen (OpenSSL-only)"
    exit 0
fi
for n in A B C; do
    keys=$("$UVPN" --genkey)
    PRIV[$n]=$(awk '/^privkey /{print $2}' <<<"$keys")
    PUB[$n]=$(awk '/^pubkey /{print $2}' <<<"$keys")
done

echo "[standby] setting up namespaces..."
ip netns add "$SW_NS"
ip netns exec "$SW_NS" ip link add br0 type bridge
ip netns exec "$SW_NS" ip link set br0 up
for n in A B C; do
    ip netns add "uvpn-sb-$n"
    ip link add "veth$n" type veth peer name "veth$n-br"
    ip link set "veth$n" netns "uvpn-sb-$n"
    ip link set "veth$n-br" netns "$SW_NS"
    ip netns exec "uvpn-sb-$n" ip addr add "${T[$n]}/24" dev "veth$n"
    ip netns exec "uvpn-sb-$n" ip link set "veth$n" up
    ip netns exec "uvpn-sb-$n" ip link set lo up
    ip netns exec "$SW_NS" ip link set "veth$n-br" master br0
    ip netns exec "$SW_NS" ip link set "veth$n-br" up
done

# common <node> [ifconfig address]: the shared part of a config
common() {
    echo "dev tun0"; echo "port $PORT"
    echo "ifconfig ${2:-${VPN[$1]}} 255.255.255.0"
    echo "keepalive 2 10"; echo "reneg-sec 0"
    echo "tls-crypt $CERTS_DIR/tc.key"
}

# write_b <ifconfig> <trusted-node...>: B with its raw key, a <peer> per
# listed node (no remote: they dial B)
write_b() {
    local ifc=$1; shift
    {
        common B "$ifc"
        echo "privkey ${PRIV[B]}"
        for n in "$@"; do
            printf '<peer>\nname node-%s\npubkey %s\n</peer>\n' "$n" "${PUB[$n]}"
        done
    } > "${CONF[B]}"
    chmod 600 "${CONF[B]}"
}

# a dialer: its raw key, <peer> node-B with B's address
write_dialer() {
    {
        common "$1"
        echo "privkey ${PRIV[$1]}"
        printf '<peer>\nname node-B\npubkey %s\nremote %s %s\n</peer>\n' \
            "${PUB[B]}" "${T[B]}" "$PORT"
    } > "${CONF[$1]}"
    chmod 600 "${CONF[$1]}"
}

start() {
    ip netns exec "uvpn-sb-$1" "$UVPN" --config "${CONF[$1]}" >>"${LOG[$1]}" 2>&1 &
    PID[$1]=$!
}

stop() {
    kill "${PID[$1]}" 2>/dev/null || true
    wait "${PID[$1]}" 2>/dev/null || true
    PID[$1]=""
}

ping_t() { ip netns exec "uvpn-sb-$1" ping -c1 -W2 "${VPN[$2]}" >/dev/null 2>&1; }

alive() {
    kill -0 "${PID[$1]}" 2>/dev/null || { echo "[standby] ERROR: $1 died"; exit 1; }
}

# reload_b: SIGHUP B and wait until the reload is over: applied, or
# refused (a refusal logs its own line, "... keeping current topology")
RELOAD_END='reload: applied|keeping current topology'
reload_b() {
    local before
    before=$(grep -Ec "$RELOAD_END" "${LOG[B]}" || true)
    kill -HUP "${PID[B]}"
    for _ in $(seq 50); do
        [ "$(grep -Ec "$RELOAD_END" "${LOG[B]}" || true)" -gt "$before" ] && return 0
        sleep 0.1
    done
    echo "[standby] ERROR: B did not act on the reload"; exit 1
}

wait_up() {
    local t=$SECONDS
    until ping_t "$1" B; do
        alive "$1"; alive B
        [ $((SECONDS - t)) -ge "$TIMEOUT" ] && { echo "[standby] ERROR: $1 never reached B"; exit 1; }
        sleep 1
    done
}

wait_down() {
    local t=$SECONDS
    while ping_t "$1" B; do
        [ $((SECONDS - t)) -ge "$TIMEOUT" ] && { echo "[standby] ERROR: $1 still reaches B"; exit 1; }
        sleep 1
    done
}

# ---------------------------------------------------------------- #
echo "[standby] --- phase 1: B trusts nobody ---"
write_b "${VPN[B]}"
start B
sleep 1
alive B
grep -q 'warning: nothing to connect to: waiting for a reload' "${LOG[B]}" \
    || { echo "[standby] ERROR: B did not warn about stand-by"; exit 1; }
ip netns exec uvpn-sb-B ip -o addr show dev tun0 | grep "inet ${VPN[B]}/" >/dev/null \
    || { echo "[standby] ERROR: B's tun0 has no address"; exit 1; }
ip netns exec uvpn-sb-B ip -o link show dev tun0 | grep ',UP' >/dev/null \
    || { echo "[standby] ERROR: B's tun0 is not up"; exit 1; }
write_dialer A; start A
write_dialer C; start C
sleep 6
alive B
if ping_t A B; then echo "[standby] ERROR: A reached B in stand-by"; exit 1; fi
if grep -q 'node-\|session up\|handshake' "${LOG[B]}"; then
    echo "[standby] ERROR: B started a session in stand-by"; exit 1
fi
echo "[standby] B up and addressed, answering nobody."

echo "[standby] --- phase 2: reload B to {A} ---"
write_b "${VPN[B]}" A
reload_b
wait_up A
if ping_t C B; then echo "[standby] ERROR: C reached B untrusted"; exit 1; fi
echo "[standby] A connected."

echo "[standby] --- phase 3: reload B to {A,C} ---"
write_b "${VPN[B]}" A C
reload_b
wait_up C
ping_t A B || { echo "[standby] ERROR: A lost B when C was added"; exit 1; }
echo "[standby] C connected, A untouched."

echo "[standby] --- phase 4: reload B to {A} ---"
write_b "${VPN[B]}" A
reload_b
wait_down C
ping_t A B || { echo "[standby] ERROR: A lost B when C was revoked"; exit 1; }
echo "[standby] C revoked, A stays."

echo "[standby] --- phase 5: reload B to {} (the last <peer>) ---"
revoked=$(grep -c '<peer> revoked' "${LOG[B]}" || true)
write_b "${VPN[B]}"
reload_b
wait_down A
[ "$(grep -c '<peer> revoked' "${LOG[B]}" || true)" -gt "$revoked" ] \
    || { echo "[standby] ERROR: B did not revoke its last <peer>"; exit 1; }
if grep -q 'config parse failed' "${LOG[B]}"; then
    echo "[standby] ERROR: B refused the reload to no <peer>"; exit 1
fi
sleep 4
alive B
if ping_t A B; then echo "[standby] ERROR: A came back"; exit 1; fi
echo "[standby] last <peer> revoked; B running in stand-by."

echo "[standby] --- phase 6: a reload changing ifconfig is refused ---"
write_b 10.9.0.20 A
reload_b
grep -q "'ifconfig' changed, which needs a restart" "${LOG[B]}" \
    || { echo "[standby] ERROR: B took an ifconfig change by reload"; exit 1; }
sleep 6
alive B
if ping_t A B; then echo "[standby] ERROR: A reached B after a refused reload"; exit 1; fi
echo "[standby] refused; B still in stand-by."

echo "[standby] --- phase 7: X.509 identity by reload ---"
stop A; stop C; stop B
{ common B; } > "${CONF[B]}"; chmod 600 "${CONF[B]}"
start B
sleep 1
alive B
{
    common A
    echo "cert $CERTS_DIR/nodeA.crt"; echo "key $CERTS_DIR/nodeA.key"
    printf '<peer>\nname node-B\npeer-fingerprint %s\nremote %s %s\n</peer>\n' \
        "$(cat "$CERTS_DIR/nodeB.fp")" "${T[B]}" "$PORT"
} > "${CONF[A]}"
chmod 600 "${CONF[A]}"
start A
sleep 4
if ping_t A B; then echo "[standby] ERROR: A reached B with no identity"; exit 1; fi
{
    common B
    echo "cert $CERTS_DIR/nodeB.crt"; echo "key $CERTS_DIR/nodeB.key"
    printf '<peer>\nname node-A\npeer-fingerprint %s\n</peer>\n' \
        "$(cat "$CERTS_DIR/nodeA.fp")"
} > "${CONF[B]}"
reload_b
wait_up A
echo "[standby] cert/key and <peer> added by reload; A connected."
