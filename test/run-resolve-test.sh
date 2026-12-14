#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-resolve-test.sh — a name looked up through uvpn's own tunnel
#
# Topology: one uvpn client namespace with a veth link to each of two
# stock --server instances:
#
#   [uvpn-rs1] openvpn --server 10.97.0.0/24, and the only DNS server,
#              on its VPN address: every name is S2's transport address
#   [uvpn-rs2] openvpn --server 10.96.0.0/24
#   [uvpn-rsc] uvpn, userspace data plane (udco)
#
# Checks performed:
#   1. uvpn connects to S1 (an address); then a reload adds S2 by name.
#      The query goes into S1's tunnel, which uvpn's event loop carries:
#      the lookup must not hold up that loop.  S2 connects.
#   2. S1's tunnel carried traffic all along
#
# Runs UNPRIVILEGED, like the other tests (unshare -r -m -n).
#
# Usage:  bash test/run-resolve-test.sh

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[resolve] ERROR: cannot create user namespaces (unshare -r -m -n failed)"
        exit 1
    fi
    export UVPN_TEST_UNSHARED=1
    exec unshare -r -m -n bash "$0" "$@"
fi

mount -t tmpfs tmpfs /run

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="$SCRIPT_DIR/../build"
UVPN="${UVPN_BIN:-$BUILD_DIR/uvpn}"
CERTS_DIR="$SCRIPT_DIR/certs"

source "$SCRIPT_DIR/lib-openvpn.sh"
OPENVPN_BIN="$(openvpn_pick "${OPENVPN_BIN:-}" || true)"

LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
if [ -d "$LIBDCO_BUILD" ]; then
    export LD_LIBRARY_PATH="$LIBDCO_BUILD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi
# the kernel data plane encrypts the query itself: the case is udco's
export LIBDCO_BACKEND=userspace

S1_NS="uvpn-rs1"
S2_NS="uvpn-rs2"
CLI_NS="uvpn-rsc"
S1_PORT=1194
S2_PORT=1196
CONNECT_TIMEOUT=30

S1_TRANSPORT=192.168.97.1
S2_TRANSPORT=192.168.96.1
C1_TRANSPORT=192.168.97.2
C2_TRANSPORT=192.168.96.2
S1_VPN=10.97.0.1
C1_VPN=10.97.0.2
C2_VPN=10.96.0.2

S1_LOG="/tmp/uvpn-rs-s1-$$.log"
S2_LOG="/tmp/uvpn-rs-s2-$$.log"
DNS_LOG="/tmp/uvpn-rs-dns-$$.log"
CLI_LOG="/tmp/uvpn-rs-cli-$$.log"
CLI_CONF="/tmp/uvpn-rs-cli-$$.conf"
RESOLV="/tmp/uvpn-rs-resolv-$$.conf"
PIDS=()
CLI_PID=""

cleanup() {
    local rc=$?

    [ -n "$CLI_PID" ] && kill "$CLI_PID" 2>/dev/null || true
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
    sleep 0.3
    for ns in "$S1_NS" "$S2_NS" "$CLI_NS"; do
        ip netns del "$ns" 2>/dev/null || true
    done

    if [ $rc -eq 0 ]; then
        echo "[resolve] ✓ PASSED"
    else
        echo "[resolve] ✗ FAILED (exit code $rc)"
        for f in "$S1_LOG" "$S2_LOG" "$DNS_LOG" "$CLI_LOG"; do
            echo
            echo "=== $f ==="
            cat "$f" 2>/dev/null || echo "  (empty)"
        done
    fi
    rm -f "$S1_LOG" "$S2_LOG" "$DNS_LOG" "$CLI_LOG" "$CLI_CONF" "$RESOLV"
    exit $rc
}
trap cleanup EXIT

[ -x "$UVPN" ] \
    || { echo "[resolve] ERROR: $UVPN not found — run 'ninja -C build' first"; exit 1; }
[ -n "$OPENVPN_BIN" ] \
    || { echo "[resolve] ERROR: need stock OpenVPN >= 2.7.0 (set OPENVPN_BIN)"; exit 1; }
command -v python3 >/dev/null \
    || { echo "[resolve] ERROR: python3 not found"; exit 1; }
if [ ! -f "$CERTS_DIR/nodeA.crt" ] || [ ! -f "$CERTS_DIR/tc.key" ]; then
    bash "$SCRIPT_DIR/gen-certs.sh"
fi

# The client's resolver: S1's VPN address only.  /etc/resolv.conf may
# link into the /run just hidden: then the link's target is written.
printf 'nameserver %s\noptions timeout:2 attempts:2\n' "$S1_VPN" > "$RESOLV"
if ! mount --bind "$RESOLV" /etc/resolv.conf 2>/dev/null; then
    target="$(readlink -f /etc/resolv.conf)"
    mkdir -p "$(dirname "$target")"
    cp "$RESOLV" "$target"
fi

for ns in "$S1_NS" "$S2_NS" "$CLI_NS"; do
    ip netns del "$ns" 2>/dev/null || true
    ip netns add "$ns"
    ip netns exec "$ns" ip link set lo up
done
link() { # link <n> <server-ns> <server-addr> <client-addr>
    ip link add "veth$1s" type veth peer name "veth$1c"
    ip link set "veth$1s" netns "$2"
    ip link set "veth$1c" netns "$CLI_NS"
    ip netns exec "$2" ip addr add "$3/24" dev "veth$1s"
    ip netns exec "$2" ip link set "veth$1s" up
    ip netns exec "$CLI_NS" ip addr add "$4/24" dev "veth$1c"
    ip netns exec "$CLI_NS" ip link set "veth$1c" up
}
link 1 "$S1_NS" "$S1_TRANSPORT" "$C1_TRANSPORT"
link 2 "$S2_NS" "$S2_TRANSPORT" "$C2_TRANSPORT"

server() { # server <ns> <net> <cert-node> <port> <log>
    ip netns exec "$1" "$OPENVPN_BIN" \
        --dev tun0 --dev-type tun --proto udp --lport "$4" \
        --server "$2" 255.255.255.0 --topology subnet --dh none \
        --cert "$CERTS_DIR/node$3.crt" --key "$CERTS_DIR/node$3.key" \
        --peer-fingerprint "$(sed 's/^SHA256://' "$CERTS_DIR/nodeA.fp")" \
        --tls-crypt "$CERTS_DIR/tc.key" --data-ciphers AES-256-GCM \
        --keepalive 2 10 --disable-dco --verb 3 >>"$5" 2>&1 &
    PIDS+=($!)
}
server "$S1_NS" 10.97.0.0 B "$S1_PORT" "$S1_LOG"
server "$S2_NS" 10.96.0.0 C "$S2_PORT" "$S2_LOG"
ip netns exec "$S1_NS" python3 "$SCRIPT_DIR/fake-dns.py" "$S2_TRANSPORT" \
    >>"$DNS_LOG" 2>&1 &
PIDS+=($!)

pull() { # pull <name> <remote> <port>
    printf '\n<pull>\nname %s\nremote %s %s\n</pull>\n' "$1" "$2" "$3"
}
{
    printf 'dev tun0\nport %s\nkeepalive 2 10\nreneg-sec 0\n' "$S1_PORT"
    printf 'tls-crypt %s\ncert %s\nkey %s\n' "$CERTS_DIR/tc.key" \
        "$CERTS_DIR/nodeA.crt" "$CERTS_DIR/nodeA.key"
    printf 'peer-fingerprint %s\n' "$(cat "$CERTS_DIR/nodeB.fp")" \
        "$(cat "$CERTS_DIR/nodeC.fp")"
    pull s1 "$S1_TRANSPORT" "$S1_PORT"
} > "$CLI_CONF"
chmod 600 "$CLI_CONF"

wait_log() { # wait_log <pattern> <timeout>
    for _ in $(seq "$2"); do
        grep -q "$1" "$CLI_LOG" 2>/dev/null && return 0
        sleep 1
    done
    return 1
}

ip netns exec "$CLI_NS" "$UVPN" --config "$CLI_CONF" >>"$CLI_LOG" 2>&1 &
CLI_PID=$!
wait_log "local IP $C1_VPN/24" "$CONNECT_TIMEOUT" \
    || { echo "[resolve] ERROR: S1 did not connect"; exit 1; }
echo "[resolve] S1 up"

# the name resolves at all, through S1's tunnel (a check of the setup)
ip netns exec "$CLI_NS" getent ahostsv4 s2.test | grep -q "$S2_TRANSPORT" \
    || { echo "[resolve] ERROR: s2.test does not resolve through S1"; exit 1; }

# Check 1: a reload adds S2 by name
pull s2 s2.test "$S2_PORT" >> "$CLI_CONF"
kill -HUP "$CLI_PID"
ping_lost=0
for _ in $(seq "$CONNECT_TIMEOUT"); do
    # Check 2, meanwhile: S1's tunnel carries traffic
    ip netns exec "$CLI_NS" ping -c1 -W1 "$S1_VPN" >/dev/null 2>&1 \
        || ping_lost=$((ping_lost + 1))
    grep -q "local IP $C2_VPN/24" "$CLI_LOG" && break
    sleep 1
done
grep -q "local IP $C2_VPN/24" "$CLI_LOG" \
    || { echo "[resolve] ERROR: S2, by name, did not connect"; exit 1; }
echo "[resolve] S2 up, by name through S1's tunnel"
[ "$ping_lost" -le 1 ] \
    || { echo "[resolve] ERROR: S1's tunnel lost $ping_lost pings meanwhile"; exit 1; }
ip netns exec "$CLI_NS" ping -c2 -W2 "$S1_VPN" >/dev/null \
    || { echo "[resolve] ERROR: S1's tunnel down after S2 connected"; exit 1; }
