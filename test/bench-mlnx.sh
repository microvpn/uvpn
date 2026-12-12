#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# bench-mlnx.sh — uvpn data-plane performance over a REAL NIC path.
#
# Unlike bench-backends.sh (two netns joined by a loopback-fast veth, so the
# numbers are pure CPU/data-plane efficiency), this joins the two netns with
# the host's two physically-interconnected Mellanox SFP ports: mlnx0 goes into
# one namespace, mlnx1 into the other, and the traffic actually crosses the
# card (PCIe, hardware offloads, real interrupts).  It shows how the uvpn data
# plane behaves against a genuine high-speed link rather than veth.
#
# Configurations, each measured with iperf3 (TCP goodput + retransmits, UDP
# unlimited-rate flood goodput + loss) and ping RTT through the path:
#   raw mlnx          no tunnel — the link/host ceiling across the card
#   udco              uvpn, userspace data plane (LIBDCO_BACKEND=userspace)
#   kernel DCO        uvpn, ovpn kernel module (skipped if unavailable)
#   stock userspace   two stock OpenVPN, p2p TLS, --disable-dco (if >= 2.7)
#
# Needs REAL root: moving a physical interface into a network namespace
# requires CAP_NET_ADMIN in the host netns (the unprivileged unshare path the
# other tests use cannot do it).  The two Mellanox ports must be cabled to each
# other and otherwise unused; they are restored to the host on exit.
#
# Usage:   sudo bash test/bench-mlnx.sh
# Knobs:   MLNX0/MLNX1 (iface names), MLNX_MTU (default 1500), BENCH_DUR (10),
#          BENCH_ITERS (1), UVPN_BIN, LIBDCO_BUILD, OPENVPN_BIN.

set -euo pipefail

MLNX0="${MLNX0:-mlnx0}"; MLNX1="${MLNX1:-mlnx1}"
A_NS=mlnx-a; B_NS=mlnx-b
A_XPORT=10.77.0.1; B_XPORT=10.77.0.2
A_VPN=172.31.0.1;  B_VPN=172.31.0.2
VPN_PORT=1194
DUR="${BENCH_DUR:-10}"; ITERS="${BENCH_ITERS:-1}"
MLNX_MTU="${MLNX_MTU:-1500}"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
UVPN="${UVPN_BIN:-$SCRIPT_DIR/../build/uvpn}"
CERTS_DIR="$SCRIPT_DIR/certs"
source "$SCRIPT_DIR/lib-openvpn.sh"
OPENVPN_BIN="$(openvpn_pick "${OPENVPN_BIN:-}" || true)"
LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
[ -d "$LIBDCO_BUILD" ] && \
    export LD_LIBRARY_PATH="$LIBDCO_BUILD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

[ "$(id -u)" = 0 ] || { echo "[mlnx] ERROR: must run as root (moves physical NICs into netns)"; exit 1; }
for d in "$MLNX0" "$MLNX1"; do
    ip link show "$d" >/dev/null 2>&1 || { echo "[mlnx] ERROR: interface $d not found"; exit 1; }
done
[ -x "$UVPN" ] || { echo "[mlnx] ERROR: $UVPN not found (ninja -C build)"; exit 1; }
command -v iperf3 >/dev/null || { echo "[mlnx] ERROR: iperf3 not found"; exit 1; }
[ -c /dev/net/tun ] || { echo "[mlnx] ERROR: /dev/net/tun missing"; exit 1; }
[ -f "$CERTS_DIR/nodeA.crt" ] || bash "$SCRIPT_DIR/gen-certs.sh"

A_PID=""; B_PID=""
SRV_LOG="/tmp/mlnx-srv-$$.log"; CLI_LOG="/tmp/mlnx-cli-$$.log"
A_PEERS="/tmp/mlnx-A-$$.conf"; B_PEERS="/tmp/mlnx-B-$$.conf"   # <peer> blocks

teardown_ns() {
    # return the physical ports to the host, then drop the namespaces
    ip -n "$A_NS" link set "$MLNX0" netns 1 2>/dev/null || true
    ip -n "$B_NS" link set "$MLNX1" netns 1 2>/dev/null || true
    ip netns del "$A_NS" 2>/dev/null || true
    ip netns del "$B_NS" 2>/dev/null || true
    ip link set "$MLNX0" down 2>/dev/null || true
    ip link set "$MLNX1" down 2>/dev/null || true
}
cleanup() {
    [ -n "$A_PID" ] && kill "$A_PID" 2>/dev/null || true
    [ -n "$B_PID" ] && kill "$B_PID" 2>/dev/null || true
    sleep 0.3
    teardown_ns
    rm -f "$SRV_LOG" "$CLI_LOG" "$A_PEERS" "$B_PEERS"
}
trap cleanup EXIT

# Move one Mellanox port into each namespace, address them and wait for the
# physical link + L2 reachability.  Done once; uvpn is (re)started per backend.
setup_link() {
    teardown_ns
    ip netns add "$A_NS"; ip netns add "$B_NS"
    ip link set "$MLNX0" netns "$A_NS"
    ip link set "$MLNX1" netns "$B_NS"
    ip -n "$A_NS" link set lo up; ip -n "$B_NS" link set lo up
    ip -n "$A_NS" link set "$MLNX0" mtu "$MLNX_MTU"
    ip -n "$B_NS" link set "$MLNX1" mtu "$MLNX_MTU"
    ip -n "$A_NS" addr add "$A_XPORT/24" dev "$MLNX0"
    ip -n "$B_NS" addr add "$B_XPORT/24" dev "$MLNX1"
    ip -n "$A_NS" link set "$MLNX0" up
    ip -n "$B_NS" link set "$MLNX1" up

    local up=0
    for _ in $(seq 1 30); do
        # grep -q exits at the first match, so a producer still writing dies of SIGPIPE
        # and pipefail fails the check; capture the output first, then grep it.
        link=$(ip -n "$A_NS" link show "$MLNX0" || true)
        if grep -q "state UP" <<<"$link" &&
           ip netns exec "$A_NS" ping -c1 -W1 "$B_XPORT" >/dev/null 2>&1; then
            up=1; break
        fi
        sleep 1
    done
    if [ "$up" != 1 ]; then
        echo "[mlnx] ERROR: link/ping across $MLNX0 <-> $MLNX1 did not come up"
        ip -n "$A_NS" link show "$MLNX0" || true
        exit 1
    fi
    local spd
    spd=$(ip netns exec "$A_NS" ethtool "$MLNX0" 2>/dev/null | awk -F': ' '/Speed:/{print $2}')
    echo "[mlnx] link up: $MLNX0 <-> $MLNX1, speed ${spd:-?}, mtu $MLNX_MTU"
}

# remove any leftover tun from a previous backend
clean_tun() {
    ip -n "$A_NS" link del tun0 2>/dev/null || true
    ip -n "$B_NS" link del tun0 2>/dev/null || true
}

# bench <label> <target-ip>: TCP, UDP-flood and ping RTT against <target-ip>
bench() {
    local label=$1 dst=$2

    ip netns exec "$B_NS" iperf3 -s -1 -p 5301 >"$SRV_LOG" 2>&1 &
    sleep 0.5
    ip netns exec "$A_NS" iperf3 -c "$dst" -p 5301 -t "$DUR" >"$CLI_LOG" 2>&1 || true
    sleep 0.5
    local tcp_rx tcp_retr
    tcp_rx=$(grep "receiver" "$SRV_LOG" | awk '{print $(NF-2), $(NF-1)}' || true)
    tcp_retr=$(grep "sender" "$CLI_LOG" | awk '{print $(NF-1)}' || true)

    ip netns exec "$B_NS" iperf3 -s -1 -p 5302 >"$SRV_LOG" 2>&1 &
    sleep 0.5
    ip netns exec "$A_NS" iperf3 -c "$dst" -p 5302 -u -b 0 -l 1380 -t "$DUR" \
        >"$CLI_LOG" 2>&1 || true
    sleep 0.5
    local udp_rx udp_loss
    udp_rx=$(grep "receiver" "$SRV_LOG" | tail -1 | awk \
        '{for(i=1;i<=NF;i++) if($i ~ /bits\/sec/){printf "%s %s", $(i-1), $i}}' || true)
    udp_loss=$(grep "receiver" "$SRV_LOG" | tail -1 | grep -oE "\([0-9.e+-]+%\)" || true)

    local rtt
    rtt=$(ip netns exec "$A_NS" ping -c 1000 -i 0.002 -q "$dst" 2>/dev/null \
          | grep rtt | cut -d= -f2 || true)

    printf "%-20s TCP rx %-15s (retr %-7s)  UDP rx %s loss %-9s rtt%s\n" \
           "$label" "$tcp_rx" "$tcp_retr" "$udp_rx" "$udp_loss" "$rtt"
}

# run_backend <label> <env...>: uvpn p2p tunnel over the mlnx link, then bench
run_backend() {
    local label=$1; shift
    clean_tun
    # mesh peers live in <peer> blocks: A dials node-B, B accepts node-A
    printf '<peer>\nname node-B\npeer-fingerprint %s\nremote %s %s\n</peer>\n' \
        "$(cat "$CERTS_DIR/nodeB.fp")" "$B_XPORT" "$VPN_PORT" >"$A_PEERS"
    printf '<peer>\nname node-A\npeer-fingerprint %s\n</peer>\n' \
        "$(cat "$CERTS_DIR/nodeA.fp")" >"$B_PEERS"
    chmod 600 "$A_PEERS" "$B_PEERS"
    ip netns exec "$A_NS" env "$@" "$UVPN" --port "$VPN_PORT" --dev tun0 \
        --ifconfig "$A_VPN" --config "$A_PEERS" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --cert "$CERTS_DIR/nodeA.crt" --key "$CERTS_DIR/nodeA.key" \
        --keepalive 10 60 --reneg-sec 0 >/dev/null 2>&1 &
    A_PID=$!
    ip netns exec "$B_NS" env "$@" "$UVPN" --port "$VPN_PORT" --dev tun0 \
        --ifconfig "$B_VPN" --config "$B_PEERS" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --cert "$CERTS_DIR/nodeB.crt" --key "$CERTS_DIR/nodeB.key" \
        --keepalive 10 60 --reneg-sec 0 >/dev/null 2>&1 &
    B_PID=$!

    local up=0
    for _ in $(seq 1 10); do
        ip netns exec "$A_NS" ping -c1 -W1 "$B_VPN" >/dev/null 2>&1 && { up=1; break; }
        sleep 1
    done
    if [ "$up" = 1 ]; then
        bench "$label" "$B_VPN"
    else
        printf "%-20s SKIP (tunnel did not come up)\n" "$label"
    fi
    kill "$A_PID" "$B_PID" 2>/dev/null || true
    A_PID=""; B_PID=""
    sleep 0.5
    clean_tun
}

# run_stock <label>: stock OpenVPN <-> stock OpenVPN, p2p TLS, userspace tun
run_stock() {
    local label=$1
    [ -n "$OPENVPN_BIN" ] || { printf "%-20s SKIP (no stock openvpn >= 2.7)\n" "$label"; return 0; }
    clean_tun
    ip netns exec "$B_NS" "$OPENVPN_BIN" \
        --dev tun0 --dev-type tun --tun-mtu 1416 \
        --proto udp --lport "$VPN_PORT" --tls-server --dh none \
        --cert "$CERTS_DIR/nodeB.crt" --key "$CERTS_DIR/nodeB.key" \
        --peer-fingerprint "$(sed 's/^SHA256://' "$CERTS_DIR/nodeA.fp")" \
        --tls-crypt "$CERTS_DIR/tc.key" --ifconfig "$B_VPN" "$A_VPN" \
        --cipher AES-256-GCM --data-ciphers AES-256-GCM --auth SHA256 \
        --keepalive 10 60 --reneg-sec 0 --disable-occ --disable-dco --verb 2 \
        >/dev/null 2>&1 &
    A_PID=$!
    ip netns exec "$A_NS" "$OPENVPN_BIN" \
        --dev tun0 --dev-type tun --tun-mtu 1416 \
        --proto udp --lport "$VPN_PORT" --remote "$B_XPORT" "$VPN_PORT" \
        --tls-client --dh none \
        --cert "$CERTS_DIR/nodeA.crt" --key "$CERTS_DIR/nodeA.key" \
        --peer-fingerprint "$(sed 's/^SHA256://' "$CERTS_DIR/nodeB.fp")" \
        --tls-crypt "$CERTS_DIR/tc.key" --ifconfig "$A_VPN" "$B_VPN" \
        --cipher AES-256-GCM --data-ciphers AES-256-GCM --auth SHA256 \
        --keepalive 10 60 --reneg-sec 0 --disable-occ --disable-dco --verb 2 \
        >/dev/null 2>&1 &
    B_PID=$!

    local up=0
    for _ in $(seq 1 15); do
        ip netns exec "$A_NS" ping -c1 -W1 "$B_VPN" >/dev/null 2>&1 && { up=1; break; }
        sleep 1
    done
    if [ "$up" = 1 ]; then
        bench "$label" "$B_VPN"
    else
        printf "%-20s SKIP (tunnel did not come up)\n" "$label"
    fi
    kill "$A_PID" "$B_PID" 2>/dev/null || true
    A_PID=""; B_PID=""
    sleep 0.5
    clean_tun
}

echo "======================================================"
echo " uvpn data-plane benchmark over Mellanox $MLNX0<->$MLNX1"
echo " (${DUR}s per measurement)"
echo "======================================================"
setup_link
bench "raw mlnx" "$B_XPORT"
if [ -n "${UVPN_UDP_BUF_SWEEP:-}" ]; then
    # tuning curve: udco across transport socket buffer sizes, link set up once
    for b in $UVPN_UDP_BUF_SWEEP; do
        run_backend "udco buf=$((b/1024))K" LIBDCO_BACKEND=userspace UVPN_UDP_BUF="$b"
    done
else
    for i in $(seq 1 "$ITERS"); do
        sfx=""; [ "$ITERS" -gt 1 ] && sfx=" #$i"
        run_backend "udco$sfx"            LIBDCO_BACKEND=userspace
        run_backend "kernel DCO$sfx"      -u LIBDCO_BACKEND
        run_stock   "stock userspace$sfx"
    done
fi
