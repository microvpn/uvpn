#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-many-peers-test.sh — one listener with as many peers as its session
# table holds
#
# Topology: a hub and N spokes (default 32), each in its own namespace,
# on one L2 segment (bridge in a "switch" namespace):
#
#   [uvpn-mp-hub]  transport 192.168.97.1      VPN 10.97.0.1   listener
#   [uvpn-mp-<i>]  transport 192.168.97.(9+i)  VPN 10.97.1.i   remote: hub
#
# Every spoke connects to the hub over the hub's single shared UDP socket,
# so the hub demuxes N concurrent handshakes from N source addresses.
#
# Trust mode (UVPN_MANY_PEERS_AUTH), what the hub's <peer> blocks hold:
#   shared       every spoke presents one certificate; the hub has one
#                <peer> with that fingerprint (default)
#   fingerprint  one self-signed certificate per spoke; the hub has one
#                <peer> block per spoke, with its fingerprint
#   peer         raw keys: one ML-DSA-65 keypair per spoke; the hub has one
#                <peer> block per spoke, pinning its VPN IP
# Each spoke dials the hub from a <peer> block of its own.
#
# Checks performed:
#   1. the hub brings every spoke's session up (N "is up" lines)
#   2. each spoke pings the hub over its tunnel
#   3. the hub pings every spoke (the hub's data plane picks the right
#      peer out of N by destination)
#   4. churn: a quarter of the spokes stop, the rest keep working; the
#      stopped ones restart from the same address with a new session id,
#      so the hub replaces their old sessions and all N answer again
#
# Runs UNPRIVILEGED (unshare -r -m -n).
# Usage: bash test/run-many-peers-test.sh      (UVPN_MANY_PEERS=N to resize)
#
# The default, 32, is the default -Dmax-sessions (16 for fingerprint and
# peer, the size of those lists).  With a build configured
# with -Dmax-sessions=100 or more (and, on the userspace data plane, a libdco
# that holds as many peers), UVPN_MANY_PEERS=100 makes the hub grow the table
# past its initial 64 slots while it is serving packets; -Db_sanitize=address
# then turns any stale pointer across that growth into a hard failure
# instead of an occasional crash.

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[many] ERROR: cannot create user namespaces"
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

AUTH="${UVPN_MANY_PEERS_AUTH:-shared}"
case "$AUTH" in
    shared) DEFAULT_N=32 ;;
    fingerprint|peer) DEFAULT_N=16 ;;
    *) echo "[many] UVPN_MANY_PEERS_AUTH must be shared, fingerprint or peer"; exit 1 ;;
esac
N="${UVPN_MANY_PEERS:-$DEFAULT_N}"
[ "$N" -ge 1 ] && [ "$N" -le 200 ] || { echo "[many] UVPN_MANY_PEERS must be 1..200"; exit 1; }

SW_NS=uvpn-mp-sw
HUB_NS=uvpn-mp-hub
VPN_PORT=1194
HUB_TRANSPORT=192.168.97.1
HUB_VPN=10.97.0.1
UP_TIMEOUT=60
DOWN_TIMEOUT=30

TMP="/tmp/uvpn-many-$$"
mkdir -p "$TMP"
HUB_LOG="$TMP/hub.log"
declare -A PID

spoke_ns() { echo "uvpn-mp-$1"; }
spoke_transport() { echo "192.168.97.$((9 + $1))"; }
spoke_vpn() { echo "10.97.1.$1"; }

cleanup() {
    local rc=$?

    for p in "${PID[@]}"; do kill "$p" 2>/dev/null || true; done
    sleep 0.5
    for i in $(seq 1 "$N"); do ip netns del "$(spoke_ns "$i")" 2>/dev/null || true; done
    ip netns del "$HUB_NS" 2>/dev/null || true
    ip netns del "$SW_NS" 2>/dev/null || true

    if [ $rc -eq 0 ]; then
        echo "[many] ✓ PASSED"
    else
        echo "[many] ✗ FAILED (exit code $rc)"
        echo "=== hub log (last 60 lines) ==="
        tail -60 "$HUB_LOG" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit $rc
}
trap cleanup EXIT

[ -x "$UVPN" ] || { echo "[many] build first: ninja -C build"; exit 1; }
for f in nodeA.crt nodeA.fp nodeB.crt nodeB.fp tc.key; do
    [ -f "$CERTS_DIR/$f" ] || { bash "$SCRIPT_DIR/gen-certs.sh"; break; }
done

# ------------------------------------------------------------------ #
# Namespaces: hub + N spokes on one bridge                             #
# ------------------------------------------------------------------ #

attach() { # attach <ns> <ifname> <addr>
    ip netns add "$1"
    ip netns exec "$1" ip link set lo up
    ip link add "$2" type veth peer name "$2-br"
    ip link set "$2" netns "$1"
    ip link set "$2-br" netns "$SW_NS"
    ip netns exec "$1" ip addr add "$3/24" dev "$2"
    ip netns exec "$1" ip link set "$2" up
    ip netns exec "$SW_NS" ip link set "$2-br" master br0
    ip netns exec "$SW_NS" ip link set "$2-br" up
}

ip netns add "$SW_NS"
ip netns exec "$SW_NS" ip link add br0 type bridge
ip netns exec "$SW_NS" ip link set br0 up
attach "$HUB_NS" vmh "$HUB_TRANSPORT"
for i in $(seq 1 "$N"); do
    attach "$(spoke_ns "$i")" "vm$i" "$(spoke_transport "$i")"
done

# ------------------------------------------------------------------ #
# Nodes: the hub is nodeA; the spokes' identities depend on the mode   #
# ------------------------------------------------------------------ #

CREDS="$TMP/creds"
mkdir -p "$CREDS"

# self-signed EC P-256 certificate: <name> -> $CREDS/<name>.{key,crt,fp}
gen_cert() {
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
        -keyout "$CREDS/$1.key" -out "$CREDS/$1.crt" \
        -days 3650 -nodes -subj "/CN=uvpn-$1" 2>/dev/null
    openssl x509 -in "$CREDS/$1.crt" -fingerprint -sha256 -noout \
        | sed 's/.*Fingerprint=/SHA256:/' >"$CREDS/$1.fp"
}

case "$AUTH" in
    fingerprint)
        gen_cert hub
        for i in $(seq 1 "$N"); do gen_cert "s$i"; done ;;
    peer)
        for n in hub $(seq 1 "$N" | sed 's/^/s/'); do
            out=$("$UVPN" --genkey)
            awk '/^privkey /{print $2}' <<<"$out" >"$CREDS/$n.priv"
            awk '/^pubkey /{print $2}' <<<"$out" >"$CREDS/$n.pub"
        done ;;
esac

# peer_block <name> <trust line> [remote]: a <peer> block, dialed at the
# remote if one is given
peer_block() {
    echo "<peer>"
    echo "name $1"
    echo "$2"
    [ -n "${3:-}" ] && echo "remote $3 $VPN_PORT"
    echo "</peer>"
}

# write_conf <file> <vpn> <hub | spoke index> [remote]
write_conf() {
    local who=$3 me
    [ "$who" = hub ] && me=hub || me="s$who"
    {
        echo "port $VPN_PORT"
        echo "dev tun0"
        echo "ifconfig $2"
        echo "keepalive 2 10"
        echo "<tls-crypt>"; cat "$CERTS_DIR/tc.key"; echo "</tls-crypt>"
        case "$AUTH" in
            shared)
                # hub is nodeA, every spoke is nodeB
                local own=B peer=A
                [ "$who" = hub ] && { own=A; peer=B; }
                local name=hub
                [ "$who" = hub ] && name=spokes
                peer_block "$name" "peer-fingerprint $(cat "$CERTS_DIR/node$peer.fp")" "${4:-}"
                echo "<cert>"; cat "$CERTS_DIR/node$own.crt"; echo "</cert>"
                echo "<key>"; cat "$CERTS_DIR/node$own.key"; echo "</key>" ;;
            fingerprint)
                if [ "$who" = hub ]; then
                    for i in $(seq 1 "$N"); do
                        peer_block "spoke$i" "peer-fingerprint $(cat "$CREDS/s$i.fp")"
                    done
                else
                    peer_block hub "peer-fingerprint $(cat "$CREDS/hub.fp")" "${4:-}"
                fi
                echo "<cert>"; cat "$CREDS/$me.crt"; echo "</cert>"
                echo "<key>"; cat "$CREDS/$me.key"; echo "</key>" ;;
            peer)
                echo "privkey $(cat "$CREDS/$me.priv")"
                echo "pubkey $(cat "$CREDS/$me.pub")"
                if [ "$who" = hub ]; then
                    for i in $(seq 1 "$N"); do
                        echo "<peer>"
                        echo "name spoke$i"
                        echo "pubkey $(cat "$CREDS/s$i.pub")"
                        echo "vpn-ip $(spoke_vpn "$i")"
                        echo "</peer>"
                    done
                else
                    peer_block hub "pubkey $(cat "$CREDS/hub.pub")" "${4:-}"
                fi ;;
        esac
    } >"$1"
    chmod 600 "$1"
}

start_spoke() {
    local i=$1 conf="$TMP/spoke$1.conf"

    [ -f "$conf" ] || write_conf "$conf" "$(spoke_vpn "$i")" "$i" "$HUB_TRANSPORT"
    ip netns exec "$(spoke_ns "$i")" "$UVPN" --config "$conf" \
        >>"$TMP/spoke$i.log" 2>&1 &
    PID[s$i]=$!
}

hub_up() { grep -Ec 'peer [0-9]+ .* is up' "$HUB_LOG" || true; }

up_at_least() { [ "$(hub_up)" -ge "$1" ]; }

wait_for() { # wait_for <timeout> <cmd...>
    local t=$1; shift
    for _ in $(seq 1 $((t * 2))); do "$@" && return 0; sleep 0.5; done
    return 1
}

write_conf "$TMP/hub.conf" "$HUB_VPN" hub
ip netns exec "$HUB_NS" "$UVPN" --config "$TMP/hub.conf" >>"$HUB_LOG" 2>&1 &
PID[hub]=$!
sleep 0.5

echo "[many] trust mode $AUTH, starting $N spokes..."
for i in $(seq 1 "$N"); do start_spoke "$i"; done

# 1. every session up on the hub
if ! wait_for "$UP_TIMEOUT" up_at_least "$N"; then
    echo "[many] ERROR: hub has $(hub_up) of $N sessions up"
    exit 1
fi
echo "[many] hub: $(hub_up)/$N sessions up"

ping_ok() { ip netns exec "$1" ping -c1 -W2 "$2" >/dev/null 2>&1 ||
            ip netns exec "$1" ping -c2 -W2 -i0.3 "$2" >/dev/null 2>&1; }

check_all_pings() {
    local bad=0
    for i in $(seq 1 "$N"); do
        ping_ok "$(spoke_ns "$i")" "$HUB_VPN" || { echo "[many] ERROR: spoke $i -> hub"; bad=1; }
        ping_ok "$HUB_NS" "$(spoke_vpn "$i")" || { echo "[many] ERROR: hub -> spoke $i"; bad=1; }
    done
    return $bad
}

# 2 + 3. data plane both ways, every spoke
check_all_pings
echo "[many] data plane OK: $N spokes <-> hub"

# 4. churn: stop a quarter of the spokes, then bring them back
Q=$(( (N + 3) / 4 ))
echo "[many] stopping spokes 1..$Q"
for i in $(seq 1 "$Q"); do kill "${PID[s$i]}" 2>/dev/null || true; done
for i in $(seq 1 "$Q"); do wait "${PID[s$i]}" 2>/dev/null || true; unset "PID[s$i]"; done

# the hub must reach each stopped spoke no more (keepalive timeout 10s)
gone_all() {
    for i in $(seq 1 "$Q"); do
        ping_ok "$HUB_NS" "$(spoke_vpn "$i")" && return 1
    done
    return 0
}
wait_for "$DOWN_TIMEOUT" gone_all || { echo "[many] ERROR: a stopped spoke still answers"; exit 1; }
# the remaining spokes are unaffected
for i in $(seq $((Q + 1)) "$N"); do
    ping_ok "$HUB_NS" "$(spoke_vpn "$i")" || { echo "[many] ERROR: hub -> spoke $i after churn"; exit 1; }
done
echo "[many] churn: $Q spokes gone, $((N - Q)) still up"

before=$(hub_up)
for i in $(seq 1 "$Q"); do start_spoke "$i"; done
if ! wait_for "$UP_TIMEOUT" up_at_least $((before + Q)); then
    echo "[many] ERROR: only $(( $(hub_up) - before )) of $Q restarted spokes came back"
    exit 1
fi
check_all_pings
echo "[many] churn: $Q spokes reconnected, all $N reachable"
