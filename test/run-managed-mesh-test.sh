#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-managed-mesh-test.sh — managed-tun (Android) node pulling AND meshing
#
# Copyright (C) 2026 Clavenza Srl
# Author: Antonio Quartulli <antonio@clavenza.it>
#
# Node A runs uvpn in managed-tun mode over a tun fd created by
# tun-fd-helper.c (the VpnService stand-in).  It pulls from a stock
# OpenVPN-compatible --server S (bare 'remote', X.509 verified by a
# throw-away CA) and is at the same time a raw-key mesh node with the static
# address 10.89.0.1 and a <peer> B that it only accepts (no 'remote').  B is
# a normal raw-key uvpn node (10.89.0.2) that dials A.
#
#   [uvpn-mmS] openvpn --server 10.88.0.0/24     transport 192.168.89.10
#   [uvpn-mmA] uvpn --tun-fd: remote S + <peer> B transport 192.168.89.1
#   [uvpn-mmB] uvpn: <peer> A (dials it)         transport 192.168.89.2
#
# This script plays the Android side for A exactly like UvpnVpnService: the
# tun gets ONE IPv4 address, the one in the network settings uvpn commits
# (the static ifconfig), and every route of the set (the pushed address's
# subnet among them) becomes a route on the tun.
#
# Checks:
#   1. the tun address is the static 10.89.0.1 (not the 192.0.0.8
#      placeholder) and it is committed at startup, before any session on
#      A is up (B and S are only started afterwards)
#   2. A <-> S both ways although A's tun has no pushed address: S sees A's
#      traffic from the pushed address (the data plane's source NAT)
#   3. A <-> B over 10.89.0.x, accepted inbound only; B sees A's mesh
#      traffic from 10.89.0.1 (no NAT on mesh sessions); 192.0.0.8 never
#      shows up anywhere
#   4. clean SIGTERM shutdown, committing the empty set
#
# Runs UNPRIVILEGED (unshare -r -m -n).  Needs a C compiler for the helper
# and python3 for the source-address probes.
#
# Usage:  bash test/run-managed-mesh-test.sh

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[managed-mesh] ERROR: cannot create user namespaces"
        exit 1
    fi
    export UVPN_TEST_UNSHARED=1
    exec unshare -r -m -n bash "$0" "$@"
fi

mount -t tmpfs tmpfs /run

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
UVPN="${UVPN_BIN:-$SCRIPT_DIR/../build/uvpn}"
CERTS_DIR="$SCRIPT_DIR/certs"

source "$SCRIPT_DIR/lib-openvpn.sh"
OPENVPN_BIN="$(openvpn_pick "${OPENVPN_BIN:-}" || true)"

LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
if [ -d "$LIBDCO_BUILD" ]; then
    export LD_LIBRARY_PATH="$LIBDCO_BUILD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

SW_NS="uvpn-mmsw"
SRV_NS="uvpn-mmS"
A_NS="uvpn-mmA"
B_NS="uvpn-mmB"
VPN_PORT=1194
TIMEOUT=30

SRV_TRANSPORT=192.168.89.10
A_TRANSPORT=192.168.89.1
B_TRANSPORT=192.168.89.2
SRV_VPN=10.88.0.1
A_VPN=10.89.0.1
B_VPN=10.89.0.2
B_NET=192.0.2.0/24 # behind B, as A's config has it (nothing there)
PLACEHOLDER_V4=192.0.0.8
TUN_IF=mtun0
TUN_MTU=1416

TMP=$(mktemp -d /tmp/uvpn-mmesh-XXXXXX)
SRV_LOG="$TMP/srv.log"
A_LOG="$TMP/A.log"
B_LOG="$TMP/B.log"
HELPER="$TMP/tun-fd-helper"
SRV_PID=""
A_PID=""
B_PID=""
APPLIED=0       # lines of A's log already acted upon
PUSHED=""       # A's pushed address (from its log)

cleanup() {
    local rc=$?
    for p in "$A_PID" "$B_PID" "$SRV_PID"; do
        [ -n "$p" ] && kill "$p" 2>/dev/null || true
    done
    sleep 0.3
    for ns in "$A_NS" "$B_NS" "$SRV_NS" "$SW_NS"; do
        ip netns del "$ns" 2>/dev/null || true
    done
    if [ $rc -eq 0 ]; then
        echo "[managed-mesh] ✓ PASSED"
    else
        echo "[managed-mesh] ✗ FAILED (exit code $rc)"
        echo; echo "=== server log (tail) ==="; tail -40 "$SRV_LOG" 2>/dev/null || true
        echo; echo "=== node A (managed-tun) log ==="; cat "$A_LOG" 2>/dev/null || true
        echo; echo "=== node B log ==="; cat "$B_LOG" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit $rc
}
trap cleanup EXIT

fail() { echo "[managed-mesh] ERROR: $*"; exit 1; }

[ -x "$UVPN" ] || fail "$UVPN not found — run ninja first"
[ -n "$OPENVPN_BIN" ] || fail "need a stock OpenVPN-compatible server >= 2.7.0 (set OPENVPN_BIN)"
command -v cc >/dev/null || fail "no C compiler"
command -v python3 >/dev/null || fail "no python3"
[ -c /dev/net/tun ] || fail "/dev/net/tun missing"
[ -f "$CERTS_DIR/tc.key" ] || bash "$SCRIPT_DIR/gen-certs.sh"


echo "[managed-mesh] Building tun-fd-helper..."
cc -O2 -o "$HELPER" "$SCRIPT_DIR/tun-fd-helper.c"
echo "[managed-mesh] S: $("$OPENVPN_BIN" --version | head -1)"

# ------------------------------------------------------------------ #
# Credentials: throw-away CA for S and A's server link, raw keys      #
# ------------------------------------------------------------------ #

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -nodes -days 30 -subj "/CN=mmesh-ca" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout "$TMP/ca.key" -out "$TMP/ca.crt" 2>/dev/null

# gen_leaf <name> <EKU>
gen_leaf() {
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -nodes -subj "/CN=mmesh-$1" \
        -keyout "$TMP/$1.key" -out "$TMP/$1.csr" 2>/dev/null
    printf 'keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=%s\n' \
        "$2" > "$TMP/$1.ext"
    openssl x509 -req -in "$TMP/$1.csr" -CA "$TMP/ca.crt" \
        -CAkey "$TMP/ca.key" -CAcreateserial -days 30 \
        -extfile "$TMP/$1.ext" -out "$TMP/$1.crt" 2>/dev/null
    chmod 600 "$TMP/$1.key"
}
gen_leaf srv serverAuth
gen_leaf cli clientAuth

declare -A PRIV=() PUB=()
for n in A B; do
    out=$("$UVPN" --genkey)
    PRIV[$n]=$(awk '/^privkey /{print $2}' <<<"$out")
    PUB[$n]=$(awk '/^pubkey /{print $2}'  <<<"$out")
    [ -n "${PRIV[$n]}" ] && [ -n "${PUB[$n]}" ] || fail "--genkey did not print a keypair"
done

cat > "$TMP/A.conf" <<EOF
port $VPN_PORT
dev $TUN_IF
ifconfig $A_VPN
keepalive 2 10
reneg-sec 0
tls-crypt $CERTS_DIR/tc.key
privkey ${PRIV[A]}
pubkey ${PUB[A]}
remote $SRV_TRANSPORT $VPN_PORT
cert $TMP/cli.crt
key $TMP/cli.key
ca $TMP/ca.crt
<peer>
name node-B
pubkey ${PUB[B]}
vpn-ip $B_VPN
iroute $B_NET
</peer>
EOF
cat > "$TMP/B.conf" <<EOF
port $VPN_PORT
dev tun0
ifconfig $B_VPN
keepalive 2 10
reneg-sec 0
tls-crypt $CERTS_DIR/tc.key
privkey ${PRIV[B]}
pubkey ${PUB[B]}
<peer>
name node-A
pubkey ${PUB[A]}
remote $A_TRANSPORT $VPN_PORT
</peer>
EOF
chmod 600 "$TMP/A.conf" "$TMP/B.conf"
echo "[managed-mesh] Credentials ready (CA + server/client certs, 2 raw keypairs)."

# ------------------------------------------------------------------ #
# Namespaces: S, A, B on one bridge                                   #
# ------------------------------------------------------------------ #

ip netns add "$SW_NS"
ip netns exec "$SW_NS" ip link add br0 type bridge
ip netns exec "$SW_NS" ip link set br0 up
ip netns exec "$SW_NS" ip link set lo up
# attach <ns> <tag> <addr>
attach() {
    ip netns add "$1"
    ip link add "veth$2" type veth peer name "veth$2-br"
    ip link set "veth$2"    netns "$1"
    ip link set "veth$2-br" netns "$SW_NS"
    ip netns exec "$1" ip addr add "$3/24" dev "veth$2"
    ip netns exec "$1" ip link set "veth$2" up
    ip netns exec "$1" ip link set lo up
    ip netns exec "$SW_NS" ip link set "veth$2-br" master br0
    ip netns exec "$SW_NS" ip link set "veth$2-br" up
}
attach "$SRV_NS" S "$SRV_TRANSPORT"
attach "$A_NS" A "$A_TRANSPORT"
attach "$B_NS" B "$B_TRANSPORT"
ip netns exec "$A_NS" ping -c1 -W2 "$SRV_TRANSPORT" >/dev/null 2>&1 \
    || fail "transport A -> S failed"
echo "[managed-mesh] Namespaces ready."

# ------------------------------------------------------------------ #
# The embedder side for A                                             #
# ------------------------------------------------------------------ #

# The records of A's last committed set, one per line
last_set() {
    awk '/managed-tun: set /  { sub(/.*managed-tun: set /, ""); b = b $0 "\n"; next }
         /managed-tun: commit / { last = b; b = "" }
         END { printf "%s", last }' "$A_LOG"
}

# Apply A's last committed set like UvpnVpnService: the one tun address was
# set up front, so every route becomes a route on the tun (via/src
# dropped: a VpnService route has neither).  Idempotent ('ip route
# replace').  PUSHED: the address S assigned A.
apply_reports() {
    local dst
    while read -r dst; do
        case $dst in *:*) continue ;; esac            # IPv4-only test
        ip -n "$A_NS" route replace "$dst" dev "$TUN_IF"
    done < <(last_set | sed -n 's/^route=\([^ ]*\).*/\1/p')
    PUSHED=$(grep -o "pull: connected: local IP [0-9.]*" "$A_LOG" | tail -1 | awk '{print $NF}' || true)
}

# udp_src <listen-ns> <listen-addr> <port> <send-ns>: send unbound UDP from
# <send-ns> to <listen-addr>:<port>, print the source address it arrived from
udp_src() {
    local out="$TMP/udp-$3.out"
    rm -f "$out"
    ip netns exec "$1" timeout 8 python3 -I -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], int(sys.argv[2])))
d, a = s.recvfrom(64)
print(a[0])' "$2" "$3" > "$out" 2>/dev/null &
    local lpid=$!
    sleep 0.5
    for _ in 1 2 3 4 5; do
        ip netns exec "$4" python3 -I -c '
import socket, sys
socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"probe", (sys.argv[1], int(sys.argv[2])))' "$2" "$3"
        sleep 0.3
        [ -s "$out" ] && break
    done
    wait "$lpid" 2>/dev/null || true
    cat "$out" 2>/dev/null || true
}

ping_ok() { ip netns exec "$1" ping -c"${3:-3}" -W2 -i0.3 "$2" >/dev/null 2>&1; }

# wait_ping <ns> <target> <what>: poll until a ping works, reacting to A's
# reports meanwhile
wait_ping() {
    local start=$SECONDS
    until ping_ok "$1" "$2" 1; do
        apply_reports
        kill -0 "$A_PID" 2>/dev/null || fail "node A died"
        [ -z "$B_PID" ] || kill -0 "$B_PID" 2>/dev/null || fail "node B died"
        kill -0 "$SRV_PID" 2>/dev/null || fail "server S died"
        [ $((SECONDS - start)) -lt "$TIMEOUT" ] || fail "$3 not up within ${TIMEOUT}s"
        sleep 0.5
    done
    apply_reports
}

# ------------------------------------------------------------------ #
# 1. A alone: the static tun address, committed at once              #
# ------------------------------------------------------------------ #

echo
echo "[managed-mesh] --- 1. startup: the tun address committed early ---"
T0=$SECONDS
ip netns exec "$A_NS" "$HELPER" "$TUN_IF" "$TUN_MTU" \
    "$UVPN" --config "$TMP/A.conf" --tun-fd FD \
    >>"$A_LOG" 2>&1 &
A_PID=$!

start=$SECONDS
until grep -q "managed-tun: commit " "$A_LOG" 2>/dev/null; do
    kill -0 "$A_PID" 2>/dev/null || fail "node A died"
    [ $((SECONDS - start)) -lt "$TIMEOUT" ] || fail "no 'managed-tun: commit' within ${TIMEOUT}s"
    sleep 0.2
done
echo "[managed-mesh] A committed after $((SECONDS - T0))s, S and B not started yet."

TUN_ADDR=$(last_set | sed -n 's/^addr=\([0-9.]*\)\/32$/\1/p')
[ "$TUN_ADDR" = "$A_VPN" ] || fail "tun address '$TUN_ADDR' != static $A_VPN"
last_set | sed 's/^/  /'

CONF_LN=$(grep -n -m1 "managed-tun: commit " "$A_LOG" | cut -d: -f1)
UP_LN=$(grep -n -m1 -E ") is up$|data channel active" "$A_LOG" | cut -d: -f1 || true)
[ -z "$UP_LN" ] || fail "a session was up (line $UP_LN) before S and B even ran"
grep -q "managed-tun: socket-created [0-9]" "$A_LOG" || fail "no socket-created report"

# uvpn must not have touched the device itself
if ip -n "$A_NS" -4 addr show dev "$TUN_IF" | grep "inet " >/dev/null; then
    fail "an address appeared on $TUN_IF without the embedder installing it"
fi

# the Builder role: the one address, link up
ip -n "$A_NS" addr add "$TUN_ADDR/32" dev "$TUN_IF"
ip -n "$A_NS" link set "$TUN_IF" up
apply_reports
echo "[managed-mesh] Embedder: $TUN_IF has the single address $TUN_ADDR/32, up."

# now the others
ip netns exec "$SRV_NS" "$OPENVPN_BIN" \
    --dev tun0 --dev-type tun \
    --proto udp --lport "$VPN_PORT" \
    --server 10.88.0.0 255.255.255.0 \
    --topology subnet \
    --dh none \
    --ca "$TMP/ca.crt" \
    --cert "$TMP/srv.crt" --key "$TMP/srv.key" \
    --tls-crypt "$CERTS_DIR/tc.key" \
    --data-ciphers AES-256-GCM \
    --keepalive 2 10 \
    --reneg-sec 0 \
    --disable-dco \
    --verb 3 \
    >>"$SRV_LOG" 2>&1 &
SRV_PID=$!
ip netns exec "$B_NS" "$UVPN" --config "$TMP/B.conf" >>"$B_LOG" 2>&1 &
B_PID=$!

# ------------------------------------------------------------------ #
# 2. Pull through the source NAT                                      #
# ------------------------------------------------------------------ #

echo
echo "[managed-mesh] --- 2. A <-> S (pushed address only via SNAT) ---"
start=$SECONDS
wait_ping "$A_NS" "$SRV_VPN" "A -> S ($SRV_VPN)"
echo "[managed-mesh] A -> S up after $((SECONDS - start))s."
[ -n "$PUSHED" ] || fail "no pushed address in A's log"
case $PUSHED in 10.88.0.*) ;; *) fail "pushed address $PUSHED not in 10.88.0.0/24" ;; esac
if ip -n "$A_NS" -4 addr show dev "$TUN_IF" | grep "inet $PUSHED/" >/dev/null; then
    fail "the pushed address $PUSHED is on $TUN_IF (must be a route only)"
fi
naddr=$(ip -n "$A_NS" -4 -o addr show dev "$TUN_IF" | wc -l)
[ "$naddr" -eq 1 ] || fail "$TUN_IF carries $naddr IPv4 addresses (expected 1)"
ping_ok "$A_NS" "$SRV_VPN" || fail "ping A -> S failed"
ping_ok "$SRV_NS" "$PUSHED" || fail "ping S -> A ($PUSHED) failed"
src=$(udp_src "$SRV_NS" "$SRV_VPN" 5601 "$A_NS")
[ "$src" = "$PUSHED" ] || fail "S saw A's traffic from '$src', expected the pushed $PUSHED"
echo "[managed-mesh] A <-> S OK; tun has only $TUN_ADDR, S sees A as $src (SNAT)."
last_set | grep "^route=10.88.0.0/24" | sed 's/^/  /' \
    || fail "the pushed subnet is not routed into the tun"

# ------------------------------------------------------------------ #
# 3. Mesh: B dials A, no NAT                                          #
# ------------------------------------------------------------------ #

echo
echo "[managed-mesh] --- 3. A <-> B mesh (B dials, A accepts) ---"
start=$SECONDS
wait_ping "$B_NS" "$A_VPN" "B -> A ($A_VPN)"
wait_ping "$A_NS" "$B_VPN" "A -> B ($B_VPN)"
echo "[managed-mesh] Mesh up after $((SECONDS - start))s."
ping_ok "$B_NS" "$A_VPN" || fail "ping B -> A failed"
ping_ok "$A_NS" "$B_VPN" || fail "ping A -> B failed"
src=$(udp_src "$B_NS" "$B_VPN" 5602 "$A_NS")
[ "$src" = "$A_VPN" ] || fail "B saw A's mesh traffic from '$src', expected $A_VPN"
echo "[managed-mesh] A <-> B OK; B sees A as $src (no NAT on the mesh)."
grep -E "node-B: peer [0-9]+ .*is up$" "$A_LOG" | head -1 | sed 's/^/  /' \
    || fail "no 'node-B ... is up' line on A"

# the network behind B goes via B's VPN address
last_set | grep -x "route=$B_NET via $B_VPN" >/dev/null \
    || { last_set | sed 's/^/  /'; fail "no route to $B_NET via $B_VPN in the set"; }
echo "[managed-mesh] The set routes $B_NET via node-B ($B_VPN)."

# peer status, every 2s: the mesh peer with its VPN address and the
# network behind it, the server with the address it pushed
for _ in $(seq 1 6); do
    st=$(grep "managed-tun: peer-status " "$A_LOG" | tail -2 || true)
    grep -q "^.*peer-status node-B .*state=up .* addr=$B_VPN/32 .* routes=$B_NET$" <<<"$st" &&
        grep -q "^.*peer-status .*state=up server=1 .* addr=$PUSHED/24 " <<<"$st" &&
        break
    sleep 2
done
grep -q "peer-status node-B .*state=up .* addr=$B_VPN/32 .* routes=$B_NET$" <<<"$st" \
    || fail "peer status without node-B's VPN address and network: $st"
grep -q "peer-status .*state=up server=1 .* addr=$PUSHED/24 " <<<"$st" \
    || fail "peer status without the server's pushed address: $st"
echo "[managed-mesh] Peer status reports node-B at $B_VPN with $B_NET, and the server's $PUSHED."

# the session ordering, from A's log
FIRST_UP_LN=$(grep -n -m1 -E ") is up$" "$A_LOG" | cut -d: -f1)
[ "$CONF_LN" -lt "$FIRST_UP_LN" ] \
    || fail "the first commit (line $CONF_LN) not before the first session up (line $FIRST_UP_LN)"
echo "[managed-mesh] Ordering: first commit at A's log line $CONF_LN, first session up at line $FIRST_UP_LN."
sed -n "${CONF_LN}p;${FIRST_UP_LN}p" "$A_LOG" | sed 's/^/  /'

# the placeholder must never appear
if grep -q "$PLACEHOLDER_V4" "$A_LOG" "$B_LOG" "$SRV_LOG"; then
    grep -n "$PLACEHOLDER_V4" "$A_LOG" "$B_LOG" "$SRV_LOG" | sed 's/^/  /'
    fail "placeholder $PLACEHOLDER_V4 shows up in a log"
fi
echo "[managed-mesh] Placeholder $PLACEHOLDER_V4 appears nowhere."

# nothing carries IPv6, so the device gets no IPv6 address
if last_set | grep "^addr=.*:" >/dev/null; then
    last_set | sed 's/^/  /'
    fail "an IPv6 address in the set, but nothing carries IPv6"
fi
echo "[managed-mesh] No IPv6 address in the set (no IPv6 carried)."

# ------------------------------------------------------------------ #
# 4. Clean shutdown                                                   #
# ------------------------------------------------------------------ #

echo
echo "[managed-mesh] --- 4. Clean shutdown (SIGTERM) ---"
kill -TERM "$A_PID"
for _ in $(seq 1 20); do
    kill -0 "$A_PID" 2>/dev/null || break
    sleep 0.5
done
kill -0 "$A_PID" 2>/dev/null && fail "A did not exit on SIGTERM"
A_PID=""
grep "managed-tun: commit " "$A_LOG" | tail -1 | grep "commit 0$" >/dev/null \
    || fail "the empty set not committed at teardown"
echo "[managed-mesh] A exited cleanly; teardown committed the empty set."
echo "[managed-mesh] Total $((SECONDS - T0))s."
