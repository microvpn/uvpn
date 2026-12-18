#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-peer-test.sh — mesh peers declared in <peer> blocks
#
# Every node lists its mesh peers as <peer> blocks: a name, the peer's
# identity (a raw 'pubkey' or an X.509 'peer-fingerprint') and, for a peer
# it dials, the 'remote' to dial it at.  No bare 'remote' and no global
# peer-fingerprint is used.
#
#   [uvpn-A] X.509 (nodeA)  <peer> node-B: pubkey B, remote B
#                           <peer> node-C: fingerprint C, remote B (wrong!)
#   [uvpn-B] raw key        <peer> node-A: fingerprint A
#   [uvpn-C] X.509 (nodeC)  <peer> node-A: fingerprint A, remote A
#
# Checks:
#   1. A <-> B: a certificate node and a raw-key node trust each other,
#      each in its own form: A pins B's raw key, B A's certificate
#   2. A <-> C: certificate fingerprints; C dials A, A accepts it inbound
#   3. identity adoption: sessions are logged under the <peer> names
#   4. a <peer>'s remote is bound to its identity: A dials node-C at B's
#      address, where B — trusted by A as node-B — answers; A refuses it
#
# Runs UNPRIVILEGED (unshare -r -m -n); backend-independent.
#
# Usage:  bash test/run-peer-test.sh

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[peer] ERROR: cannot create user namespaces"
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

ALL_NS=(A B C)
SW_NS="uvpn-sw"
VPN_PORT=1194
CONNECT_TIMEOUT=30

declare -A TRANSPORT=( [A]=192.168.93.1 [B]=192.168.93.2 [C]=192.168.93.3 )
declare -A VPN=(       [A]=10.93.0.1    [B]=10.93.0.2    [C]=10.93.0.3 )
declare -A PID=() LOG=()
for n in "${ALL_NS[@]}"; do
    LOG[$n]="/tmp/uvpn-peer-$n-$$.log"
done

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
    rm -f /tmp/uvpn-peer-*-$$.conf
    if [ $rc -eq 0 ]; then
        echo "[peer] ✓ PASSED"
    else
        echo "[peer] ✗ FAILED (exit code $rc)"
        for n in "${ALL_NS[@]}"; do
            echo; echo "=== Node $n log ==="; cat "${LOG[$n]}" 2>/dev/null || true
        done
    fi
    rm -f "${LOG[@]}"
    exit $rc
}
trap cleanup EXIT

[ -x "$UVPN" ] || { echo "[peer] ERROR: $UVPN not found — run ninja first"; exit 1; }
[ -c /dev/net/tun ] || { echo "[peer] ERROR: /dev/net/tun missing"; exit 1; }
[ -f "$CERTS_DIR/nodeA.crt" ] || bash "$SCRIPT_DIR/gen-certs.sh"

keys=$("$UVPN" --genkey)
PRIV_B=$(awk '/^privkey /{print $2}' <<<"$keys")
PUB_B=$(awk '/^pubkey /{print $2}' <<<"$keys")
FP_A=$(cat "$CERTS_DIR/nodeA.fp")
FP_C=$(cat "$CERTS_DIR/nodeC.fp")

ip netns add "$SW_NS"
ip netns exec "$SW_NS" ip link add br0 type bridge
ip netns exec "$SW_NS" ip link set br0 up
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

# common <node> [own identity lines...]: the shared part of a config
common() {
    echo "port $VPN_PORT"
    echo "dev tun0"
    echo "ifconfig ${VPN[$1]}"
    echo "keepalive 2 10"
    echo "<tls-crypt>"
    cat "$CERTS_DIR/tc.key"
    echo "</tls-crypt>"
}

x509_identity() {
    echo "cert $CERTS_DIR/node$1.crt"
    echo "key $CERTS_DIR/node$1.key"
}

start() {
    local n=$1 conf="/tmp/uvpn-peer-$1-$$.conf"
    chmod 600 "$conf"
    ip netns exec "uvpn-$n" "$UVPN" --config "$conf" >>"${LOG[$n]}" 2>&1 &
    PID[$n]=$!
}

{
    common B
    echo "privkey $PRIV_B"
    echo "pubkey $PUB_B"
    printf '<peer>\nname node-A\npeer-fingerprint %s\n</peer>\n' "$FP_A"
} > "/tmp/uvpn-peer-B-$$.conf"; start B

{
    common C
    x509_identity C
    printf '<peer>\nname node-A\npeer-fingerprint %s\nremote %s %s\n</peer>\n' \
        "$FP_A" "${TRANSPORT[A]}" "$VPN_PORT"
} > "/tmp/uvpn-peer-C-$$.conf"; start C

{
    common A
    x509_identity A
    printf '<peer>\nname node-B\npubkey %s\nremote %s %s\n</peer>\n' \
        "$PUB_B" "${TRANSPORT[B]}" "$VPN_PORT"
    # node-C is dialed at B's address: B must not pass for node-C
    printf '<peer>\nname node-C\npeer-fingerprint %s\nremote %s %s\n</peer>\n' \
        "$FP_C" "${TRANSPORT[B]}" "$VPN_PORT"
} > "/tmp/uvpn-peer-A-$$.conf"; start A

ping_pair() {
    ip netns exec "uvpn-$1" ping -c1 -W1 "${VPN[$2]}" >/dev/null 2>&1 &&
    ip netns exec "uvpn-$2" ping -c1 -W1 "${VPN[$1]}" >/dev/null 2>&1
}

for pair in "A B" "A C"; do
    set -- $pair
    start_t=$SECONDS up=0
    while [ $((SECONDS - start_t)) -lt "$CONNECT_TIMEOUT" ]; do
        for n in "${ALL_NS[@]}"; do
            kill -0 "${PID[$n]}" 2>/dev/null ||
                { echo "[peer] ERROR: node $n died"; exit 1; }
        done
        if ping_pair "$1" "$2"; then up=1; break; fi
        sleep 1
    done
    [ "$up" = 1 ] || { echo "[peer] ERROR: $1 <-> $2 did not come up"; exit 1; }
    echo "[peer] $1 <-> $2 connectivity OK."
done

grep -Eq '^.* node-B: peer [0-9]+ .* is up' "${LOG[A]}" &&
grep -Eq '^.* node-C: peer [0-9]+ .* is up' "${LOG[A]}" &&
grep -Eq '^.* node-A: peer [0-9]+ .* is up' "${LOG[B]}" &&
grep -Eq '^.* node-A: peer [0-9]+ .* is up' "${LOG[C]}" ||
    { echo "[peer] ERROR: sessions not logged under their <peer> names"; exit 1; }
echo "[peer] Sessions adopt their <peer> names."

refused=0
for _ in $(seq "$CONNECT_TIMEOUT"); do
    if grep -q 'node-C: peer matches no configured <peer>' "${LOG[A]}"; then
        refused=1
        break
    fi
    sleep 1
done
[ "$refused" = 1 ] ||
    { echo "[peer] ERROR: A did not refuse B answering as node-C"; exit 1; }
ping_pair A B ||
    { echo "[peer] ERROR: A <-> B broken by the refused node-C dial"; exit 1; }
echo "[peer] A <peer>'s remote only accepts that peer's identity."
