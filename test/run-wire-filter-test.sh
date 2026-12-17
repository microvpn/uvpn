#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-wire-filter-test.sh — a wire filter from a plugin, end to end
#
# A and B load the sample XOR plugin (plugins/xor) and put its filter on
# their sockets: 'xor-pad KEY', which adds 16 bytes, over UDP, then 'xor
# KEY' over TCP.  C runs without it, and so does S, a stock
# OpenVPN-compatible client:
#
#   [uvpn-A] vethA --+                 A: filtered, dials B
#   [uvpn-B] vethB --+-- br0 (uvpn-sw) B: filtered, listens
#   [uvpn-C] vethC --+                 C: unfiltered, dials B
#   [uvpn-S] vethS --+                 S: stock, unfiltered, dials B
#
# Checks, for each transport:
#   1. A and B load the plugin, and run the data plane in userspace
#   2. A <-> B VPN connectivity both ways, through the filter
#   3. their tun MTU is 1416 less the filter's overhead, and pings of
#      that size with DF set pass
#   4. C, trusted by B but without the filter, gets no session
#   5. S never gets a valid packet from B
#
# Then, over UDP:
#   6. A, its global filter on, also pulls from S, a stock server, in a
#      <pull> with 'wire-filter none'
#   7. an unknown filter name, and a plugin in a directory others can
#      write, fail the start
#
# 5 and 6 need a stock binary, 2.7.0 or later (lib-openvpn.sh): skipped
# without one, unless OPENVPN_BIN names one, which must then work.
#
# The plugin must pass uvpn's ownership check: it is copied to a
# root-owned 0755 directory, and every directory above it must belong to
# root too, as when the suite runs as root; otherwise the test skips.
#
# Runs UNPRIVILEGED (unshare -r -m -n); the data plane is userspace
# whatever the backend.
#
# Usage:  bash test/run-wire-filter-test.sh
#         UVPN_XOR_PLUGIN=path/to/xor.so (default: next to the uvpn binary)

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[wire] ERROR: cannot create user namespaces"
        exit 1
    fi
    export UVPN_TEST_UNSHARED=1
    exec unshare -r -m -n bash "$0" "$@"
fi

# 0755, not tmpfs' 1777: the plugin's directory lives under it
mount -t tmpfs -o mode=0755 tmpfs /run

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
UVPN="${UVPN_BIN:-$SCRIPT_DIR/../build/uvpn}"
XOR_SO="${UVPN_XOR_PLUGIN:-$(dirname "$UVPN")/xor.so}"

LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
if [ -d "$LIBDCO_BUILD" ]; then
    export LD_LIBRARY_PATH="$LIBDCO_BUILD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

# shellcheck source=test/lib-openvpn.sh
. "$SCRIPT_DIR/lib-openvpn.sh"
STOCK="$(openvpn_pick "${OPENVPN_BIN:-}" || true)"
CERTS_DIR="$SCRIPT_DIR/certs"

ALL_NS=(A B C S)
SW_NS="uvpn-sw"
VPN_PORT=1194
CONNECT_TIMEOUT=30
PLUGIN_DIR=/run/uvpn-plugins
KEY=5a3c0ff1e2d4b6a8

declare -A TRANSPORT=( [A]=192.168.91.1 [B]=192.168.91.2 [C]=192.168.91.3
                       [S]=192.168.91.4 )
declare -A VPN=(       [A]=10.91.0.1    [B]=10.91.0.2    [C]=10.91.0.3
                       [S]=10.91.0.4 )
declare -A FILTER=(    [udp]=xor-pad    [tcp]=xor )
declare -A OVERHEAD=(  [xor-pad]=16     [xor]=0 )
# the stock server's pool, for 6
POOL=10.92.0
declare -A NAME=(      [A]=node-A       [B]=node-B       [C]=node-C )
declare -A PRIV=() PUB=() PID=() LOG=()
for n in "${ALL_NS[@]}"; do
    LOG[$n]="/tmp/uvpn-wire-$n-$$.log"
done

# stop every node, and wait for each to remove its tun0
stop_nodes() {
    for n in "${ALL_NS[@]}"; do
        [ -n "${PID[$n]:-}" ] && kill "${PID[$n]}" 2>/dev/null || true
    done
    for n in "${ALL_NS[@]}"; do
        [ -n "${PID[$n]:-}" ] && wait "${PID[$n]}" 2>/dev/null || true
        PID[$n]=""
    done
}

cleanup() {
    local rc=$?
    stop_nodes
    for n in "${ALL_NS[@]}"; do
        ip netns del "uvpn-$n" 2>/dev/null || true
    done
    ip netns del "$SW_NS" 2>/dev/null || true
    rm -f /tmp/uvpn-wire-*-$$.conf /tmp/uvpn-wire-tc-$$.pem
    if [ $rc -eq 0 ]; then
        echo "[wire] ✓ PASSED"
        rm -f "${LOG[@]}"
    else
        echo "[wire] ✗ FAILED (exit code $rc)"
        for n in "${ALL_NS[@]}"; do
            echo; echo "=== Node $n log ==="; cat "${LOG[$n]}" 2>/dev/null || true
        done
        rm -f "${LOG[@]}"
    fi
    exit $rc
}
trap cleanup EXIT

[ -x "$UVPN" ] || { echo "[wire] ERROR: $UVPN not found — run ninja first"; exit 1; }
[ -f "$XOR_SO" ] || { echo "[wire] ERROR: $XOR_SO not found — run ninja first"; exit 1; }
[ -c /dev/net/tun ] || { echo "[wire] ERROR: /dev/net/tun missing"; exit 1; }

if [ "$(stat -c %u /)" != 0 ]; then
    echo "[wire] SKIP: / is not root's in this namespace (run as root): no path passes the plugin check"
    exit 0
fi
if ! "$UVPN" --genkey | grep '^privkey ' >/dev/null; then
    echo "[wire] SKIP: crypto backend has no ML-DSA-65 keygen (OpenSSL-only)"
    exit 0
fi

if [ -n "${OPENVPN_BIN:-}" ] && [ -z "$STOCK" ]; then
    echo "[wire] ERROR: OPENVPN_BIN=$OPENVPN_BIN is not a stock binary 2.7.0 or later"
    exit 1
fi
if [ -z "$STOCK" ]; then
    echo "[wire] SKIP (partial): no stock OpenVPN-compatible binary (set OPENVPN_BIN): checks 5 and 6 left out"
elif [ ! -f "$CERTS_DIR/nodeC.crt" ]; then
    bash "$SCRIPT_DIR/gen-certs.sh" >/dev/null
fi

mkdir -m 0755 "$PLUGIN_DIR"
install -m 0644 "$XOR_SO" "$PLUGIN_DIR/xor.so"

for n in "${ALL_NS[@]}"; do
    out=$("$UVPN" --genkey)
    PRIV[$n]=$(awk '/^privkey /{print $2}' <<<"$out")
    PUB[$n]=$(awk '/^pubkey /{print $2}' <<<"$out")
done
TC=$("$UVPN" --genkey-tls-crypt | awk '/^tls-crypt /{print $2}')
# the static key the seed stands for, as stock takes it
TC_PEM=/tmp/uvpn-wire-tc-$$.pem
"$UVPN" --tls-crypt-export <<<"$TC" >"$TC_PEM"
chmod 600 "$TC_PEM"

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

# start_node <name> <proto> <filter, or ""> "<dialed node>" "<trusted nodes>"
#            [<more config>]
start_node() {
    local n=$1 proto=$2 filter=$3 dial=$4 trusted=$5 more=${6:-}
    local conf="/tmp/uvpn-wire-$n-$$.conf"
    {
        echo "port $VPN_PORT"
        echo "proto $proto"
        echo "dev tun0"
        echo "ifconfig ${VPN[$n]}"
        echo "keepalive 2 10"
        echo "privkey ${PRIV[$n]}"
        for t in $trusted; do
            echo "<peer>"
            echo "name ${NAME[$t]}"
            echo "pubkey ${PUB[$t]}"
            [ "$t" = "$dial" ] && echo "remote ${TRANSPORT[$t]} $VPN_PORT"
            echo "</peer>"
        done
        echo "tls-crypt $TC"
        if [ -n "$filter" ]; then
            echo "wire-plugin $PLUGIN_DIR/xor.so"
            echo "wire-filter $filter $KEY"
        fi
        [ -n "$more" ] && echo "$more"
    } > "$conf"
    chmod 600 "$conf"
    ip netns exec "uvpn-$n" "$UVPN" --config "$conf" >>"${LOG[$n]}" 2>&1 &
    PID[$n]=$!
}

# start_stock <proto>: S dials B, with B's tls-crypt key and no filter
start_stock() {
    local sproto=udp

    [ "$1" = tcp ] && sproto=tcp-client
    ip netns exec uvpn-S "$STOCK" \
        --dev tun0 --dev-type tun --nobind \
        --proto "$sproto" --remote "${TRANSPORT[B]}" "$VPN_PORT" \
        --tls-client \
        --cert "$CERTS_DIR/nodeC.crt" --key "$CERTS_DIR/nodeC.key" \
        --peer-fingerprint "$(sed 's/^SHA256://' "$CERTS_DIR/nodeB.fp")" \
        --tls-crypt "$TC_PEM" \
        --ifconfig "${VPN[S]}" "${VPN[B]}" \
        --cipher AES-256-GCM --data-ciphers AES-256-GCM --auth SHA256 \
        --connect-retry 1 --disable-occ --disable-dco --verb 4 \
        >>"${LOG[S]}" 2>&1 &
    PID[S]=$!
}

# start_stock_server: S serves the pool, to A's certificate
start_stock_server() {
    ip netns exec uvpn-S "$STOCK" \
        --dev tun0 --dev-type tun --proto udp --lport "$VPN_PORT" \
        --dh none --topology subnet --server "$POOL.0" 255.255.255.0 \
        --cert "$CERTS_DIR/nodeC.crt" --key "$CERTS_DIR/nodeC.key" \
        --peer-fingerprint "$(sed 's/^SHA256://' "$CERTS_DIR/nodeA.fp")" \
        --tls-crypt "$TC_PEM" \
        --cipher AES-256-GCM --data-ciphers AES-256-GCM \
        --keepalive 2 10 --disable-occ --disable-dco --verb 4 \
        >>"${LOG[S]}" 2>&1 &
    PID[S]=$!
}

# wait_up <what> <command...>: until the command succeeds, while A and B run
wait_up() {
    local what=$1 start=$SECONDS

    shift
    while [ $((SECONDS - start)) -lt "$CONNECT_TIMEOUT" ]; do
        for n in A B; do
            kill -0 "${PID[$n]}" 2>/dev/null || { echo "[wire] ERROR: node $n died"; exit 1; }
        done
        "$@" && return 0
        sleep 1
    done
    echo "[wire] ERROR: $what did not come up"
    exit 1
}

# start_fails <what> <config line...>: A, with these, must exit non-zero
start_fails() {
    local what=$1 conf="/tmp/uvpn-wire-fail-$$.conf" rc=0

    shift
    printf '%s\n' "port $VPN_PORT" "dev tun0" "ifconfig ${VPN[A]}" \
        "privkey ${PRIV[A]}" "<peer>" "name ${NAME[B]}" "pubkey ${PUB[B]}" \
        "remote ${TRANSPORT[B]} $VPN_PORT" "</peer>" "tls-crypt $TC" "$@" \
        >"$conf"
    chmod 600 "$conf"
    : >"${LOG[A]}"
    timeout 10 ip netns exec uvpn-A "$UVPN" --config "$conf" \
        >>"${LOG[A]}" 2>&1 || rc=$?
    if [ "$rc" = 0 ] || [ "$rc" = 124 ]; then
        echo "[wire] ERROR: $what: uvpn started (exit $rc)"; exit 1
    fi
}

ping_ab() {
    ip netns exec uvpn-A ping -c"${1:-2}" -W"${2:-2}" -i0.3 "${VPN[B]}" >/dev/null 2>&1 &&
    ip netns exec uvpn-B ping -c"${1:-2}" -W"${2:-2}" -i0.3 "${VPN[A]}" >/dev/null 2>&1
}

for proto in udp tcp; do
    f=${FILTER[$proto]}
    for n in "${ALL_NS[@]}"; do : >"${LOG[$n]}"; done
    echo "[wire] $proto: starting A and B with filter $f..."
    start_node B "$proto" "$f" "" "A C"
    start_node A "$proto" "$f" B "B"

    # 1-2. the plugin, userspace, and A <-> B through the filter
    wait_up "$proto: A<->B" ping_ab 1 1
    for n in A B; do
        grep -F "plugin xor 1 ($PLUGIN_DIR/xor.so)" "${LOG[$n]}" >/dev/null ||
            { echo "[wire] ERROR: $n did not log the plugin"; exit 1; }
        grep "udco data plane" "${LOG[$n]}" >/dev/null ||
            { echo "[wire] ERROR: $n does not run the data plane in userspace"; exit 1; }
    done
    echo "[wire] $proto: A <-> B up through the filter."

    # 3. the MTU, less the overhead, and full-size packets through it
    mtu=$((1416 - ${OVERHEAD[$f]}))
    for n in A B; do
        o=B
        [ "$n" = B ] && o=A
        ip -n "uvpn-$n" link show tun0 | grep " mtu $mtu " >/dev/null ||
            { echo "[wire] ERROR: $proto: $n's tun0 MTU is not $mtu"; exit 1; }
        ip netns exec "uvpn-$n" ping -c2 -W2 -i0.3 -M "do" \
            -s $((mtu - 28)) "${VPN[$o]}" >/dev/null ||
            { echo "[wire] ERROR: $proto: $n: $mtu-byte pings with DF fail"; exit 1; }
    done
    echo "[wire] $proto: tun MTU $mtu, and full-size pings pass."

    # 4-5. unfiltered nodes get nowhere
    echo "[wire] $proto: starting C${STOCK:+ and stock S} without the filter..."
    start_node C "$proto" "" B "B"
    [ -n "$STOCK" ] && start_stock "$proto"
    sleep 8
    if grep -E "node-C: .*is up" "${LOG[B]}" >/dev/null ||
       grep -E "peer [0-9]+ .* is up" "${LOG[C]}" >/dev/null; then
        echo "[wire] ERROR: $proto: C got a session without the filter"; exit 1
    fi
    if [ -n "$STOCK" ]; then
        kill -0 "${PID[S]}" 2>/dev/null || { echo "[wire] ERROR: stock S died"; exit 1; }
        # stock logs the first valid packet of its peer
        if grep -E "Initial packet from|Initialization Sequence Completed" \
                "${LOG[S]}" >/dev/null; then
            echo "[wire] ERROR: $proto: stock S got through without the filter"; exit 1
        fi
    fi
    ping_ab 1 2 || { echo "[wire] ERROR: $proto: A<->B degraded"; exit 1; }
    echo "[wire] $proto: C${STOCK:+ and stock S}, unfiltered, got nowhere."
    stop_nodes
done

# 6. a <pull> without the global filter, to a stock server
if [ -n "$STOCK" ]; then
    for n in "${ALL_NS[@]}"; do : >"${LOG[$n]}"; done
    echo "[wire] udp: A pulls from stock S with 'wire-filter none'..."
    start_stock_server
    start_node B udp xor "" "A"
    start_node A udp xor B "B" "<pull>
name srv
remote ${TRANSPORT[S]} $VPN_PORT
cert $CERTS_DIR/nodeA.crt
key $CERTS_DIR/nodeA.key
peer-fingerprint $(cat "$CERTS_DIR/nodeC.fp")
wire-filter none
</pull>"
    wait_up "udp: A<->stock S" ip netns exec uvpn-A ping -c1 -W1 "$POOL.1"
    ping_ab 1 2 || { echo "[wire] ERROR: udp: A<->B down next to the <pull>"; exit 1; }
    echo "[wire] udp: the <pull> runs unfiltered next to the filtered mesh."
    stop_nodes
fi

# 7. failed starts
start_fails "an unknown filter" "wire-plugin $PLUGIN_DIR/xor.so" \
    "wire-filter nosuch"
grep -q "wire-filter nosuch: no such filter" "${LOG[A]}" ||
    { echo "[wire] ERROR: no error for an unknown filter"; exit 1; }
mkdir -m 0777 "$PLUGIN_DIR/open"
install -m 0644 "$XOR_SO" "$PLUGIN_DIR/open/xor.so"
start_fails "a plugin others can replace" \
    "wire-plugin $PLUGIN_DIR/open/xor.so" "wire-filter xor $KEY"
grep -q "$PLUGIN_DIR/open is writable by group or others" "${LOG[A]}" ||
    { echo "[wire] ERROR: no error for a writable plugin directory"; exit 1; }
echo "[wire] an unknown filter and an unsafe plugin fail the start."
