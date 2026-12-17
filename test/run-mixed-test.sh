#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-mixed-test.sh — one node pulling from a server AND meshing, with reloads
#
# Copyright (C) 2026 Clavenza Srl
# Author: Antonio Quartulli <antonio@clavenza.it>
#
# Node A pulls its address from a stock OpenVPN-compatible --server S (bare
# 'remote', X.509 cert/key verified by a throw-away CA) and, at the same
# time, is a raw-key mesh node with <peer>s B and C.  B and C are raw-key,
# mesh-only nodes.  A dials B; C dials A (accepted inbound as its <peer>).
# All four share one L2 segment (a bridge in a "switch" netns):
#
#   [uvpn-mxS] openvpn --server 10.88.0.0/24     transport 192.168.88.10
#   [uvpn-mxA] uvpn: remote S + <peer> B, C      transport 192.168.88.1
#   [uvpn-mxB] uvpn: <peer> A                    transport 192.168.88.2
#   [uvpn-mxC] uvpn: <peer> A (dials it)         transport 192.168.88.3
#
# Checks:
#   1. coexistence: A gets its pushed address from S and pings S's VPN
#      address; A <-> B and A <-> C ping over the mesh addresses; the server
#      session and both mesh sessions live on A's single tun0
#   2. SIGHUP with the unchanged config: nothing on A is torn down or
#      re-established, pings keep working
#   3. SIGHUP changing ONLY the server's trust (ca -> the equivalent
#      peer-fingerprint of S's certificate): the server link is removed,
#      re-added and comes back up, while the mesh sessions with B and C are
#      left alone (no teardown/reconnect lines, uninterrupted pings)
#   4. SIGHUP with a broken config (tls-crypt file missing): the reload is
#      refused, the current topology kept, every session survives
#   5. SIGHUP changing a node-wide option only a restart applies (the static
#      ifconfig): refused the same way, naming the option
#
# Runs UNPRIVILEGED (unshare -r -m -n); backend-independent.
#
# Usage:  bash test/run-mixed-test.sh

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[mixed] ERROR: cannot create user namespaces"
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

NODES=(A B C)
SW_NS="uvpn-mxsw"
SRV_NS="uvpn-mxS"
VPN_PORT=1194
TIMEOUT=30
STABLE_WAIT=6

SRV_TRANSPORT=192.168.88.10
SRV_VPN=10.88.0.1
A_PULLED=10.88.0.2          # first pool client of S
declare -A TRANSPORT=( [A]=192.168.88.1 [B]=192.168.88.2 [C]=192.168.88.3 )
declare -A VPN=(       [A]=10.89.0.1    [B]=10.89.0.2    [C]=10.89.0.3 )
declare -A NAME=(      [A]=node-A       [B]=node-B       [C]=node-C )
declare -A PRIV=() PUB=() PID=() LOG=() CONF=()

TMP=$(mktemp -d /tmp/uvpn-mixed-XXXXXX)
SRV_LOG="$TMP/srv.log"
SRV_PID=""
for n in "${NODES[@]}"; do
    LOG[$n]="$TMP/$n.log"
    CONF[$n]="$TMP/$n.conf"
done

cleanup() {
    local rc=$?
    for n in "${NODES[@]}"; do
        [ -n "${PID[$n]:-}" ] && kill "${PID[$n]}" 2>/dev/null || true
    done
    [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null || true
    sleep 0.3
    for n in "${NODES[@]}"; do
        ip netns del "uvpn-mx$n" 2>/dev/null || true
    done
    ip netns del "$SRV_NS" 2>/dev/null || true
    ip netns del "$SW_NS" 2>/dev/null || true
    if [ $rc -eq 0 ]; then
        echo "[mixed] ✓ PASSED"
    else
        echo "[mixed] ✗ FAILED (exit code $rc)"
        echo; echo "=== server log (tail) ==="; tail -40 "$SRV_LOG" 2>/dev/null || true
        for n in "${NODES[@]}"; do
            echo; echo "=== node $n log ==="; cat "${LOG[$n]}" 2>/dev/null || true
        done
    fi
    rm -rf "$TMP"
    exit $rc
}
trap cleanup EXIT

[ -x "$UVPN" ] || { echo "[mixed] ERROR: $UVPN not found — run ninja first"; exit 1; }
[ -n "$OPENVPN_BIN" ] || { echo "[mixed] ERROR: need a stock OpenVPN-compatible server >= 2.7.0 (set OPENVPN_BIN)"; exit 1; }
[ -c /dev/net/tun ] || { echo "[mixed] ERROR: /dev/net/tun missing"; exit 1; }
[ -f "$CERTS_DIR/tc.key" ] || bash "$SCRIPT_DIR/gen-certs.sh"

# Raw-key mode needs ML-DSA-65 (OpenSSL backend only): SKIP like run-rawkey-test
if ! "$UVPN" --genkey | grep -q '^privkey '; then
    echo "[mixed] SKIP: crypto backend has no ML-DSA-65 keygen (OpenSSL-only)"
    exit 0
fi

echo "[mixed] S: $("$OPENVPN_BIN" --version | head -1)"

# ------------------------------------------------------------------ #
# Credentials: a throw-away CA for S and A's server link, raw keys    #
# for the mesh                                                        #
# ------------------------------------------------------------------ #

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -nodes -days 30 -subj "/CN=mixed-ca" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout "$TMP/ca.key" -out "$TMP/ca.crt" 2>/dev/null

# gen_leaf <name> <EKU>
gen_leaf() {
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -nodes -subj "/CN=mixed-$1" \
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
SRV_FP=$(openssl x509 -in "$TMP/srv.crt" -fingerprint -sha256 -noout | sed 's/.*=//')

for n in "${NODES[@]}"; do
    out=$("$UVPN" --genkey)
    PRIV[$n]=$(awk '/^privkey /{print $2}' <<<"$out")
    PUB[$n]=$(awk '/^pubkey /{print $2}'  <<<"$out")
    [ -n "${PRIV[$n]}" ] && [ -n "${PUB[$n]}" ] \
        || { echo "[mixed] ERROR: --genkey did not print a keypair"; exit 1; }
done
echo "[mixed] Credentials ready (CA + server/client certs, 3 raw keypairs)."

# ------------------------------------------------------------------ #
# Namespaces: S, A, B, C on one bridge                                #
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
for n in "${NODES[@]}"; do
    attach "uvpn-mx$n" "$n" "${TRANSPORT[$n]}"
done
ip netns exec "uvpn-mxA" ping -c1 -W2 "$SRV_TRANSPORT" >/dev/null 2>&1 \
    || { echo "[mixed] ERROR: transport A -> S failed"; exit 1; }
echo "[mixed] Namespaces ready."

# ------------------------------------------------------------------ #
# Endpoints                                                           #
# ------------------------------------------------------------------ #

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

# peer_block <node> [dial]
peer_block() {
    echo "<peer>"
    echo "name ${NAME[$1]}"
    echo "pubkey ${PUB[$1]}"
    [ -n "${2:-}" ] && echo "remote ${TRANSPORT[$1]} $VPN_PORT"
    echo "</peer>"
}

# write_conf <node> [server trust: ca|fp] [tls-crypt file]
write_conf() {
    local n=$1 trust=${2:-ca} tc=${3:-$CERTS_DIR/tc.key} vpn=${4:-${VPN[$1]}}
    {
        echo "port $VPN_PORT"
        echo "dev tun0"
        echo "ifconfig $vpn"
        echo "keepalive 2 10"
        echo "reneg-sec 0"
        echo "tls-crypt $tc"
        echo "privkey ${PRIV[$n]}"
        echo "pubkey ${PUB[$n]}"
        case $n in
        A)
            # the server we pull from, X.509
            echo "remote $SRV_TRANSPORT $VPN_PORT"
            echo "cert $TMP/cli.crt"
            echo "key $TMP/cli.key"
            if [ "$trust" = fp ]; then
                echo "peer-fingerprint $SRV_FP"
            else
                echo "ca $TMP/ca.crt"
            fi
            peer_block B dial
            peer_block C
            ;;
        B)  peer_block A ;;
        C)  peer_block A dial ;;
        esac
    } > "${CONF[$n]}.new"
    chmod 600 "${CONF[$n]}.new"
    mv "${CONF[$n]}.new" "${CONF[$n]}"
}

start_node() {
    write_conf "$1"
    ip netns exec "uvpn-mx$1" "$UVPN" --config "${CONF[$1]}" >>"${LOG[$1]}" 2>&1 &
    PID[$1]=$!
}

all_alive() {
    kill -0 "$SRV_PID" 2>/dev/null || { echo "[mixed] ERROR: server S died"; return 1; }
    for n in "${NODES[@]}"; do
        kill -0 "${PID[$n]}" 2>/dev/null || { echo "[mixed] ERROR: node $n died"; return 1; }
    done
}

# ping_t <from-node-or-ns> <target> [count]
ping_t() {
    local ns=$1
    case $ns in A|B|C) ns="uvpn-mx$ns" ;; esac
    ip netns exec "$ns" ping -c"${3:-1}" -W2 -i0.3 "$2" >/dev/null 2>&1
}

all_paths_up() {
    ping_t A "$SRV_VPN" && ping_t A "${VPN[B]}" && ping_t A "${VPN[C]}" &&
    ping_t B "${VPN[A]}" && ping_t C "${VPN[A]}"
}

wait_all_paths() {
    local start=$SECONDS
    while ! all_paths_up; do
        all_alive || return 1
        if [ $((SECONDS - start)) -ge "$TIMEOUT" ]; then
            echo "[mixed] ERROR: not every path came up within ${TIMEOUT}s"
            return 1
        fi
        sleep 1
    done
}

# lines of A's log after line <from>
log_since() { tail -n +"$(( $1 + 1 ))" "${LOG[A]}"; }
log_lines() { wc -l < "${LOG[A]}"; }

# up_count <name>: "<time> <name>: peer N (...) is up" lines in A's log
up_count() { grep -F " $1: peer " "${LOG[A]}" | grep -c ') is up$' || true; }

# hup_and_wait <expected log regex>: SIGHUP A, wait for the reload verdict
hup_and_wait() {
    local before start
    before=$(log_lines)
    kill -HUP "${PID[A]}"
    start=$SECONDS
    until log_since "$before" | grep -Eq "$1"; do
        all_alive || return 1
        if [ $((SECONDS - start)) -ge 10 ]; then
            echo "[mixed] ERROR: no '$1' in A's log after SIGHUP"
            return 1
        fi
        sleep 0.2
    done
}

# Background mesh pings from A across a reload: start_bg_pings, then
# check_bg_pings after the observation window
BG_PIDS=()
start_bg_pings() {
    BG_PIDS=()
    for n in B C; do
        ip netns exec uvpn-mxA ping -c "$1" -i 0.2 -W1 "${VPN[$n]}" \
            > "$TMP/bgping-$n.log" 2>&1 &
        BG_PIDS+=($!)
    done
}
check_bg_pings() {
    local rc=0 n i=0 sum
    for n in B C; do
        wait "${BG_PIDS[$i]}" || true
        i=$((i + 1))
        sum=$(grep -E 'packets transmitted' "$TMP/bgping-$n.log" || true)
        echo "[mixed]   A -> ${NAME[$n]} during reload: $sum"
        if ! grep -Eq ' 0% packet loss' "$TMP/bgping-$n.log"; then
            echo "[mixed] ERROR: mesh path A -> ${NAME[$n]} lost packets across the reload"
            rc=1
        fi
    done
    return $rc
}

# no_mesh_disturbance <from-line>: nothing in A's log since <from-line>
# tears down, re-establishes or reconnects a mesh session
no_mesh_disturbance() {
    local bad
    bad=$(log_since "$1" | grep -E "(node-B|node-C|${TRANSPORT[B]}|${TRANSPORT[C]})[^ ]*: " \
          | grep -E "removing|added|is up|data channel active|dropping|session for peer|will connect|trying the next" || true)
    if [ -n "$bad" ]; then
        echo "[mixed] ERROR: a mesh session was disturbed by the reload:"
        printf '  %s\n' "$bad"
        return 1
    fi
}

# ------------------------------------------------------------------ #
# 1. Coexistence: server session + mesh sessions on A's one tun0      #
# ------------------------------------------------------------------ #

echo
echo "[mixed] --- 1. pull + mesh on one node ---"
start_node B
start_node A
start_node C
wait_all_paths
echo "[mixed] A <-> S ($SRV_VPN), A <-> B, A <-> C all up."

grep -q "pull: connected: local IP $A_PULLED/24, remote IP $SRV_VPN" "${LOG[A]}" \
    || { echo "[mixed] ERROR: A did not apply S's pushed address"; grep 'pull:' "${LOG[A]}" || true; exit 1; }
for addr in "$A_PULLED/24" "${VPN[A]}/"; do
    ip -n uvpn-mxA -4 addr show dev tun0 | grep -q "inet $addr" \
        || { echo "[mixed] ERROR: $addr not on A's tun0"; ip -n uvpn-mxA -4 addr show; exit 1; }
done
ntun=$(ip -n uvpn-mxA -o link show | grep -c ': tun' || true)
[ "$ntun" -eq 1 ] || { echo "[mixed] ERROR: A has $ntun tun devices (expected 1)"; ip -n uvpn-mxA link show; exit 1; }
ping_t "$SRV_NS" "$A_PULLED" 2 || { echo "[mixed] ERROR: S -> A ($A_PULLED) failed"; exit 1; }
[ "$(up_count node-B)" -ge 1 ] && [ "$(up_count node-C)" -ge 1 ] \
    ||{ echo "[mixed] ERROR: A did not adopt the <peer> names"; exit 1; }

# the server session's display name: the field before "peer N (S's VPN IP)"
SRV_NAME=$(grep -F " ($SRV_VPN) is up" "${LOG[A]}" | head -1 \
           | sed -E 's/^[0-9-]+ [0-9:.]+ (.+): peer [0-9]+ .*/\1/')
[ -n "$SRV_NAME" ] || { echo "[mixed] ERROR: no 'is up' line for the server session"; exit 1; }
echo "[mixed] Pushed $A_PULLED + mesh ${VPN[A]} on A's single tun0; sessions:" \
     "$SRV_NAME (server), node-B, node-C."

# settle: let every session finish activating before counting
sleep 2
UP_S=$(up_count "$SRV_NAME"); UP_B=$(up_count node-B); UP_C=$(up_count node-C)
[ "$UP_S" -eq 1 ] && [ "$UP_B" -eq 1 ] && [ "$UP_C" -eq 1 ] \
    || { echo "[mixed] ERROR: unexpected initial up counts S=$UP_S B=$UP_B C=$UP_C"; exit 1; }

# ------------------------------------------------------------------ #
# 2. Reload, unchanged config: nothing may move                       #
# ------------------------------------------------------------------ #

echo
echo "[mixed] --- 2. SIGHUP, unchanged config ---"
mark=$(log_lines)
start_bg_pings $((STABLE_WAIT * 5))
hup_and_wait "reload: applied"
sleep "$STABLE_WAIT"
check_bg_pings
all_alive
if log_since "$mark" | grep -Eq "reload: (removing|added)|dropping session|session for peer|will connect"; then
    echo "[mixed] ERROR: the unchanged reload touched a link:"
    log_since "$mark" | sed 's/^/  /'
    exit 1
fi
[ "$(up_count "$SRV_NAME")" -eq "$UP_S" ] && [ "$(up_count node-B)" -eq "$UP_B" ] \
    && [ "$(up_count node-C)" -eq "$UP_C" ] \
    || { echo "[mixed] ERROR: an 'is up' count changed on an unchanged reload"; exit 1; }
all_paths_up || { echo "[mixed] ERROR: a path broke after the unchanged reload"; exit 1; }
echo "[mixed] Unchanged reload left every session strictly untouched."

# ------------------------------------------------------------------ #
# 3. Reload changing only the server's trust: ca -> peer-fingerprint  #
# ------------------------------------------------------------------ #

echo
echo "[mixed] --- 3. SIGHUP, server trust ca -> peer-fingerprint ---"
mark=$(log_lines)
write_conf A fp
start_bg_pings $((TIMEOUT * 5 / 2))
hup_and_wait "reload: applied"
start=$SECONDS
until [ "$(up_count "$SRV_NAME")" -gt "$UP_S" ]; do
    all_alive
    if [ $((SECONDS - start)) -ge "$TIMEOUT" ]; then
        echo "[mixed] ERROR: the server session did not come back up"; exit 1
    fi
    sleep 0.5
done
echo "[mixed] Server session re-established after $((SECONDS - start))s."
log_since "$mark" | grep -q "reload: removing" \
    || { echo "[mixed] ERROR: the server link was not removed"; exit 1; }
log_since "$mark" | grep -q "reload: added" \
    || { echo "[mixed] ERROR: the server link was not re-added"; exit 1; }
nrm=$(log_since "$mark" | grep -c "reload: removing" || true)
nadd=$(log_since "$mark" | grep -c "reload: added" || true)
[ "$nrm" -eq 1 ] && [ "$nadd" -eq 1 ] \
    || { echo "[mixed] ERROR: expected exactly one link replaced (removed $nrm, added $nadd)"; exit 1; }
check_bg_pings
all_alive
no_mesh_disturbance "$mark"
[ "$(up_count node-B)" -eq "$UP_B" ] && [ "$(up_count node-C)" -eq "$UP_C" ] \
    || { echo "[mixed] ERROR: a mesh 'is up' count changed"; exit 1; }
wait_all_paths
naddr=$(ip -n uvpn-mxA -4 addr show dev tun0 | grep -c "inet $A_PULLED/24" || true)
[ "$naddr" -eq 1 ] || { echo "[mixed] ERROR: $A_PULLED on tun0 $naddr times (expected 1)"; exit 1; }
UP_S=$(up_count "$SRV_NAME")
echo "[mixed] Server link replaced and back up; mesh sessions with B and C undisturbed."
log_since "$mark" | grep -E "reload: (removing|added)| \($SRV_VPN\) is up" | sed 's/^/  /'

# ------------------------------------------------------------------ #
# 4. Broken config: keep the running topology                         #
# ------------------------------------------------------------------ #

echo
echo "[mixed] --- 4. SIGHUP, broken config (tls-crypt file missing) ---"
mark=$(log_lines)
write_conf A fp "$TMP/does-not-exist.key"
start_bg_pings $((STABLE_WAIT * 5))
hup_and_wait "reload: (invalid config|config parse failed), keeping current topology"
sleep "$STABLE_WAIT"
check_bg_pings
all_alive
log_since "$mark" | grep -E "keeping current topology" | sed 's/^/  /'
if log_since "$mark" | grep -Eq "reload: (reconciling|removing|added)|dropping session|session for peer|will connect"; then
    echo "[mixed] ERROR: the broken reload touched the topology:"
    log_since "$mark" | sed 's/^/  /'
    exit 1
fi
[ "$(up_count "$SRV_NAME")" -eq "$UP_S" ] && [ "$(up_count node-B)" -eq "$UP_B" ] \
    && [ "$(up_count node-C)" -eq "$UP_C" ] \
    || { echo "[mixed] ERROR: an 'is up' count changed on a refused reload"; exit 1; }
all_paths_up || { echo "[mixed] ERROR: a path broke after the refused reload"; exit 1; }
echo "[mixed] Broken config refused; server and mesh sessions all survived."

# ------------------------------------------------------------------ #
# 5. A node-wide option only a restart applies: keep the topology     #
# ------------------------------------------------------------------ #

echo
echo "[mixed] --- 5. SIGHUP, static ifconfig changed (needs a restart) ---"
mark=$(log_lines)
write_conf A fp "$CERTS_DIR/tc.key" 10.89.0.99
start_bg_pings $((STABLE_WAIT * 5))
hup_and_wait "reload: 'ifconfig' changed, which needs a restart: keeping current topology"
sleep "$STABLE_WAIT"
check_bg_pings
all_alive
if log_since "$mark" | grep -Eq "reload: (reconciling|removing|added)|dropping session|session for peer|will connect"; then
    echo "[mixed] ERROR: the restart-only reload touched the topology:"
    log_since "$mark" | sed 's/^/  /'
    exit 1
fi
[ "$(up_count "$SRV_NAME")" -eq "$UP_S" ] && [ "$(up_count node-B)" -eq "$UP_B" ] \
    && [ "$(up_count node-C)" -eq "$UP_C" ] \
    || { echo "[mixed] ERROR: an 'is up' count changed on a refused reload"; exit 1; }
all_paths_up || { echo "[mixed] ERROR: a path broke after the refused reload"; exit 1; }
echo "[mixed] Restart-only change refused; every session survived."
