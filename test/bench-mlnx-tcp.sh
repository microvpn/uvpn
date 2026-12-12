#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# bench-mlnx-tcp.sh — uvpn TCP-transport throughput/latency over a REAL NIC path.
#
# Like bench-mlnx.sh, this joins two netns with the host's two physically-
# interconnected Mellanox SFP ports (mlnx0/mlnx1, cabled together) so traffic
# actually crosses the card.  Unlike bench-mlnx.sh (UDP transport), every uvpn
# instance here runs with `--proto tcp`, so control AND data ride one TCP byte
# stream (owned by libdco), which sets TCP_NODELAY on it unconditionally.
#
# measured for each data-plane backend:
#   udco        uvpn userspace data plane (LIBDCO_BACKEND=userspace)
#   kernel DCO  uvpn over the ovpn kernel module (skipped if unavailable)
#
# Each config is measured with iperf3 (TCP goodput + retransmits, UDP flood
# goodput + loss) and ping RTT through the tunnel.
#
# Needs REAL root: moving a physical interface into a netns requires
# CAP_NET_ADMIN in the host netns (the unprivileged unshare path the normal
# tests use cannot do it).  The two Mellanox ports must be cabled to each other
# and otherwise unused; they are restored to the host on exit.
#
# A request/response latency probe (rr-probe.py, a netperf TCP_RR stand-in) runs
# per config too: TCP_RR over the tunnel, TCP_NODELAY on the probe's own sockets
# so it measures the transport, not the inner socket's Nagle.  Set
# MLNX_NETEM_DELAY (e.g. 10ms) to emulate a WAN RTT; in that mode only the
# latency probe runs (the throughput rows are BDP-capped and uninteresting).
#
# Usage:   sudo bash test/bench-mlnx-tcp.sh
#          sudo MLNX_NETEM_DELAY=10ms bash test/bench-mlnx-tcp.sh   # WAN emulation
# Knobs:   MLNX0/MLNX1 (iface names), MLNX_MTU (1500), BENCH_DUR (10),
#          BENCH_ITERS (1), MLNX_NETEM_DELAY (unset), RR_COUNT, RR_PAYLOAD (1),
#          UVPN_BIN, LIBDCO_BUILD.

set -euo pipefail

MLNX0="${MLNX0:-mlnx0}"; MLNX1="${MLNX1:-mlnx1}"
A_NS=mlnx-a; B_NS=mlnx-b
A_XPORT=10.77.0.1; B_XPORT=10.77.0.2
A_VPN=172.31.0.1;  B_VPN=172.31.0.2
VPN_PORT=1194
DUR="${BENCH_DUR:-10}"; ITERS="${BENCH_ITERS:-1}"
MLNX_MTU="${MLNX_MTU:-1500}"
NETEM="${MLNX_NETEM_DELAY:-}"
RR_PAYLOAD="${RR_PAYLOAD:-1}"; RR_PORT=5303
# Fewer transactions when each costs a WAN RTT, else the run takes minutes.
RR_COUNT="${RR_COUNT:-$([ -n "$NETEM" ] && echo 1000 || echo 20000)}"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
RR_PROBE="$SCRIPT_DIR/rr-probe.py"
UVPN="${UVPN_BIN:-$SCRIPT_DIR/../build/uvpn}"
CERTS_DIR="$SCRIPT_DIR/certs"
LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
[ -d "$LIBDCO_BUILD" ] && \
    export LD_LIBRARY_PATH="$LIBDCO_BUILD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

[ "$(id -u)" = 0 ] || { echo "[mlnx-tcp] ERROR: must run as root (moves physical NICs into netns)"; exit 1; }
for d in "$MLNX0" "$MLNX1"; do
    ip link show "$d" >/dev/null 2>&1 || { echo "[mlnx-tcp] ERROR: interface $d not found"; exit 1; }
done
[ -x "$UVPN" ] || { echo "[mlnx-tcp] ERROR: $UVPN not found (ninja -C build)"; exit 1; }
command -v iperf3 >/dev/null || { echo "[mlnx-tcp] ERROR: iperf3 not found"; exit 1; }
command -v python3 >/dev/null || { echo "[mlnx-tcp] ERROR: python3 not found (rr-probe)"; exit 1; }
[ -f "$RR_PROBE" ] || { echo "[mlnx-tcp] ERROR: $RR_PROBE not found"; exit 1; }
[ -z "$NETEM" ] || command -v tc >/dev/null || { echo "[mlnx-tcp] ERROR: tc not found (MLNX_NETEM_DELAY set)"; exit 1; }
[ -c /dev/net/tun ] || { echo "[mlnx-tcp] ERROR: /dev/net/tun missing"; exit 1; }
[ -f "$CERTS_DIR/nodeA.crt" ] || bash "$SCRIPT_DIR/gen-certs.sh"

A_PID=""; B_PID=""
SRV_LOG="/tmp/mlnx-tcp-srv-$$.log"; CLI_LOG="/tmp/mlnx-tcp-cli-$$.log"
A_PEERS="/tmp/mlnx-tcp-A-$$.conf"; B_PEERS="/tmp/mlnx-tcp-B-$$.conf"   # <peer> blocks

teardown_ns() {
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
        echo "[mlnx-tcp] ERROR: link/ping across $MLNX0 <-> $MLNX1 did not come up"
        ip -n "$A_NS" link show "$MLNX0" || true
        exit 1
    fi
    local spd
    spd=$(ip netns exec "$A_NS" ethtool "$MLNX0" 2>/dev/null | awk -F': ' '/Speed:/{print $2}')
    echo "[mlnx-tcp] link up: $MLNX0 <-> $MLNX1, speed ${spd:-?}, mtu $MLNX_MTU"

    if [ -n "$NETEM" ]; then
        # Emulate a WAN: add one-way delay on each port's egress, so the
        # transport RTT ~= 2 x NETEM and the Nagle x delayed-ACK stall can show.
        ip netns exec "$A_NS" tc qdisc add dev "$MLNX0" root netem delay "$NETEM"
        ip netns exec "$B_NS" tc qdisc add dev "$MLNX1" root netem delay "$NETEM"
        echo "[mlnx-tcp] netem: +$NETEM each way (transport RTT ~$NETEM x2)"
    fi
}

clean_tun() {
    ip -n "$A_NS" link del tun0 2>/dev/null || true
    ip -n "$B_NS" link del tun0 2>/dev/null || true
}

# bench <label> <target-ip>: TCP goodput, UDP-flood goodput/loss and ping RTT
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

    printf "%-24s TCP rx %-15s (retr %-7s)  UDP rx %s loss %-9s rtt%s\n" \
           "$label" "$tcp_rx" "$tcp_retr" "$udp_rx" "$udp_loss" "$rtt"
}

# latency <label> <target-ip>: TCP request/response probe through the tunnel.
latency() {
    local label=$1 dst=$2
    ip netns exec "$B_NS" python3 "$RR_PROBE" server "$dst" "$RR_PORT" "$RR_PAYLOAD" \
        >/dev/null 2>&1 &
    local sp=$!
    sleep 0.5
    local out
    out=$(ip netns exec "$A_NS" python3 "$RR_PROBE" client "$dst" "$RR_PORT" \
          "$RR_PAYLOAD" "$RR_COUNT" 2>/dev/null || true)
    kill "$sp" 2>/dev/null || true
    printf "  %-22s rr(%dB): %s\n" "$label" "$RR_PAYLOAD" "${out:-FAILED}"
}

# run_backend <label> <env...>: uvpn --proto tcp p2p tunnel over the mlnx link.
# The listener (B) and the connecting side (A) both use TCP transport; A dials
# B through the 'remote' in its <peer> node-B; B accepts its <peer> node-A.
# Extra env (LIBDCO_BACKEND) is passed through to both uvpn processes.
run_backend() {
    local label=$1; shift
    clean_tun
    printf '<peer>\nname node-B\npeer-fingerprint %s\nremote %s %s tcp\n</peer>\n' \
        "$(cat "$CERTS_DIR/nodeB.fp")" "$B_XPORT" "$VPN_PORT" >"$A_PEERS"
    printf '<peer>\nname node-A\npeer-fingerprint %s\n</peer>\n' \
        "$(cat "$CERTS_DIR/nodeA.fp")" >"$B_PEERS"
    chmod 600 "$A_PEERS" "$B_PEERS"
    ip netns exec "$A_NS" env "$@" "$UVPN" --proto tcp --port "$VPN_PORT" \
        --dev tun0 --ifconfig "$A_VPN" --config "$A_PEERS" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --cert "$CERTS_DIR/nodeA.crt" --key "$CERTS_DIR/nodeA.key" \
        --keepalive 10 60 --reneg-sec 0 >/dev/null 2>&1 &
    A_PID=$!
    ip netns exec "$B_NS" env "$@" "$UVPN" --proto tcp --port "$VPN_PORT" \
        --dev tun0 --ifconfig "$B_VPN" --config "$B_PEERS" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --cert "$CERTS_DIR/nodeB.crt" --key "$CERTS_DIR/nodeB.key" \
        --keepalive 10 60 --reneg-sec 0 >/dev/null 2>&1 &
    B_PID=$!

    local up=0
    for _ in $(seq 1 15); do
        ip netns exec "$A_NS" ping -c1 -W1 "$B_VPN" >/dev/null 2>&1 && { up=1; break; }
        sleep 1
    done
    if [ "$up" = 1 ]; then
        # Under netem the throughput rows are BDP-capped and uninteresting; the
        # WAN case is about latency, so run only the request/response probe.
        [ -n "$NETEM" ] || bench "$label" "$B_VPN"
        latency "$label" "$B_VPN"
    else
        printf "%-24s SKIP (tunnel did not come up)\n" "$label"
    fi
    kill "$A_PID" "$B_PID" 2>/dev/null || true
    A_PID=""; B_PID=""
    sleep 0.5
    clean_tun
}

echo "======================================================"
echo " uvpn TCP-transport benchmark over Mellanox $MLNX0<->$MLNX1"
echo " --proto tcp, TCP_NODELAY always on  (${DUR}s per measurement)"
if [ -n "$NETEM" ]; then
    echo " mode: latency only (netem +$NETEM/way), rr count=$RR_COUNT payload=${RR_PAYLOAD}B"
else
    echo " throughput + rr (count=$RR_COUNT payload=${RR_PAYLOAD}B)"
fi
echo "======================================================"
setup_link
[ -n "$NETEM" ] || bench "raw mlnx" "$B_XPORT"
latency "raw mlnx" "$B_XPORT"
for i in $(seq 1 "$ITERS"); do
    sfx=""; [ "$ITERS" -gt 1 ] && sfx=" #$i"
    run_backend "udco$sfx"      LIBDCO_BACKEND=userspace
    run_backend "kernel$sfx"    -u LIBDCO_BACKEND
done
