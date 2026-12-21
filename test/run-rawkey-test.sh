#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-rawkey-test.sh — WireGuard-style raw ML-DSA-65 key authentication
#
# Two uvpn nodes authenticate each other with raw ML-DSA-65 keys (no
# X.509 files): each carries its own privkey/pubkey and trusts the other
# by a <peer> block (name + pubkey).  A third node R presents a keypair
# neither side trusts and must be rejected.  Every tls-crypt key is a seed
# from --genkey-tls-crypt: a global one, and A and B share their own in
# their <peer> blocks.
#
# Topology: A, B and the rogue R share an L2 segment (bridge in a "switch"
# netns).  A initiates to B; B listens; R initiates to B.
#
#   [uvpn-A] vethA --+
#   [uvpn-B] vethB --+-- br0 (netns uvpn-sw)
#   [uvpn-R] vethR --+
#
# Checks:
#   1. --genkey produces a usable privkey/pubkey pair (used for the keys),
#      --genkey-tls-crypt a usable tls-crypt seed
#   2. A <-> B VPN connectivity both ways
#   3. identity adoption: each side logs the session under the configured
#      <peer> name (the CN-equivalent), not the transport address
#   4. seamless in-band rekey (reneg-sec) without bouncing the session
#   5. rogue node R (untrusted key) is rejected; A<->B stays up
#   6. VPN IP claims: B pins node-A's VPN IP ('vpn-ip' in its <peer>
#      block).  Trusted node M, pinned to another address, announcing
#      A's VPN IP is rejected; trusted unpinned node D announcing it is
#      rejected too, the address being pinned to A.  A<->B stays up.
#      Trusted unpinned node E announcing M's pinned VPN IP is rejected
#      while M is down, and M then comes up with it.  So is E, when a
#      reload has B dial it and it announces A's VPN IP.
#   7. reload: D comes back with an address of its own, which trusted
#      unpinned node E is then refused, D holding it; B reloads with
#      that address pinned to node-M, which drops D, and back; with it
#      in an iroute of node-M, which drops D and keeps it out, and back;
#      then with node-D pinned to another key, and drops D's session only
#   8. handshake burst: rogue nodes with unknown keys on six more hosts
#      keep starting full handshakes with B, each one an ML-DSA-65
#      signature for B; B rejects them all while A<->B keeps passing
#      traffic and stays up
#
# Runs UNPRIVILEGED (unshare -r -m -n); backend-independent (run under
# LIBDCO_BACKEND=userspace too).
#
# Usage:  bash test/run-rawkey-test.sh
#         RAWKEY_PROTO=tcp bash test/run-rawkey-test.sh   (all over TCP:
#         the several-kilobyte ML-DSA-65 flights on a byte stream)

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[rawkey] ERROR: cannot create user namespaces"
        exit 1
    fi
    export UVPN_TEST_UNSHARED=1
    exec unshare -r -m -n bash "$0" "$@"
fi

mount -t tmpfs tmpfs /run

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
UVPN="${UVPN_BIN:-$SCRIPT_DIR/../build/uvpn}"

LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
if [ -d "$LIBDCO_BUILD" ]; then
    export LD_LIBRARY_PATH="$LIBDCO_BUILD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

ALL_NS=(A B R M D E)
SW_NS="uvpn-sw"
VPN_PORT=1194
PROTO=${RAWKEY_PROTO:-udp}
CONNECT_TIMEOUT=30
RENEG_SEC=15
REKEY_TIMEOUT=45

declare -A TRANSPORT=( [A]=192.168.97.1 [B]=192.168.97.2 [R]=192.168.97.9
                       [M]=192.168.97.7 [D]=192.168.97.6 [E]=192.168.97.5 )
# M, D and E are trusted but hostile: M and D announce A's VPN IP; E M's
# pinned one, A's, then the one D moves to
declare -A VPN=(       [A]=10.97.0.1    [B]=10.97.0.2    [R]=10.97.0.9
                       [M]=10.97.0.1    [D]=10.97.0.1    [E]=10.97.0.8 )
declare -A NAME=(      [A]=node-A       [B]=node-B       [R]=node-R
                       [M]=node-M       [D]=node-D       [E]=node-E )
# VPN IP pins B holds for its peers ('vpn-ip' in the <peer> block)
declare -A PIN=(       [A]=10.97.0.1    [M]=10.97.0.8 )
# networks B routes behind its peers ('iroute' in the <peer> block)
declare -A IROUTE=()
declare -A PRIV=() PUB=() PID=() LOG=()
# check 8: the rogue hosts, and their restart loops
BURST_HOSTS=6 BURST_PER_HOST=3 BURST_SECS=12
BURST_PIDS=()
for n in "${ALL_NS[@]}"; do
    LOG[$n]="/tmp/uvpn-rawkey-$n-$$.log"
done

cleanup() {
    local rc=$?
    for n in "${ALL_NS[@]}"; do
        [ -n "${PID[$n]:-}" ] && kill "${PID[$n]}" 2>/dev/null || true
    done
    for p in "${BURST_PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
    for i in $(seq 1 "$BURST_HOSTS"); do
        ip netns pids "uvpn-X$i" 2>/dev/null | xargs -r kill 2>/dev/null || true
    done
    sleep 0.3
    for n in "${ALL_NS[@]}"; do
        ip netns del "uvpn-$n" 2>/dev/null || true
    done
    for i in $(seq 1 "$BURST_HOSTS"); do
        ip netns del "uvpn-X$i" 2>/dev/null || true
    done
    rm -f /tmp/uvpn-rawkey-X*-$$.*
    ip netns del "$SW_NS" 2>/dev/null || true
    rm -f /tmp/uvpn-rawkey-*-$$.conf
    if [ $rc -eq 0 ]; then
        echo "[rawkey] ✓ PASSED"
        rm -f "${LOG[@]}"
    else
        echo "[rawkey] ✗ FAILED (exit code $rc)"
        for n in "${ALL_NS[@]}"; do
            echo; echo "=== Node $n log ==="; cat "${LOG[$n]}" 2>/dev/null || true
        done
        rm -f "${LOG[@]}"
    fi
    exit $rc
}
trap cleanup EXIT

[ -x "$UVPN" ] || { echo "[rawkey] ERROR: $UVPN not found — run ninja first"; exit 1; }
[ -c /dev/net/tun ] || { echo "[rawkey] ERROR: /dev/net/tun missing"; exit 1; }

# ------------------------------------------------------------------ #
# 1. Generate a raw keypair per node via the binary's own --genkey    #
# ------------------------------------------------------------------ #

echo "[rawkey] Generating ML-DSA-65 keys with 'uvpn --genkey'..."
for n in "${ALL_NS[@]}"; do
    out=$("$UVPN" --genkey)
    PRIV[$n]=$(awk '/^privkey /{print $2}' <<<"$out")
    PUB[$n]=$(awk '/^pubkey /{print $2}'  <<<"$out")
    if [ -z "${PRIV[$n]}" ] || [ -z "${PUB[$n]}" ]; then
        echo "[rawkey] ERROR: --genkey did not print a privkey/pubkey pair"
        exit 1
    fi
done
echo "[rawkey] --genkey OK (${#ALL_NS[@]} keypairs)."

# tls_crypt_seed: a fresh seed from the binary's own --genkey-tls-crypt
tls_crypt_seed() {
    local seed
    seed=$("$UVPN" --genkey-tls-crypt | awk '/^tls-crypt /{print $2}')
    [ "${#seed}" -eq 44 ] || { echo "[rawkey] ERROR: --genkey-tls-crypt printed no seed" >&2; exit 1; }
    echo "$seed"
}
TC_GLOBAL=$(tls_crypt_seed)
TC_AB=$(tls_crypt_seed)

# ------------------------------------------------------------------ #
# Namespace setup: A, B, R on a shared bridge                         #
# ------------------------------------------------------------------ #

ip netns add "$SW_NS"
ip netns exec "$SW_NS" ip link add br0 type bridge
ip netns exec "$SW_NS" ip link set br0 up
ip netns exec "$SW_NS" ip link set lo up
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
echo "[rawkey] Namespaces ready."

# ------------------------------------------------------------------ #
# Start a node.  trust_list: node names whose pubkey this node trusts #
# ------------------------------------------------------------------ #

# write_conf <name> "<dialed nodes>" "<trusted nodes>"
# (a dialed node must also be trusted: its <peer> carries the remote)
write_conf() {
    local n=$1 remotes=$2 trusted=$3 r
    local conf="/tmp/uvpn-rawkey-$n-$$.conf"
    {
        echo "port $VPN_PORT"
        echo "proto $PROTO"
        echo "dev tun0"
        echo "ifconfig ${VPN[$n]}"
        echo "keepalive 2 10"
        echo "reneg-sec $RENEG_SEC"
        echo "privkey ${PRIV[$n]}"
        echo "pubkey ${PUB[$n]}"
        for t in $trusted; do
            echo "<peer>"
            echo "name ${NAME[$t]}"
            echo "pubkey ${PUB[$t]}"
            case " $remotes " in
                *" $t "*) echo "remote ${TRANSPORT[$t]} $VPN_PORT" ;;
            esac
            if [ "$n" = B ] && [ -n "${PIN[$t]:-}" ]; then
                echo "vpn-ip ${PIN[$t]}"
                for r in ${IROUTE[$t]:-}; do echo "iroute $r"; done
            fi
            case "$n$t" in
                AB|BA) echo "tls-crypt $TC_AB" ;;
            esac
            echo "</peer>"
        done
        echo "tls-crypt $TC_GLOBAL"
    } > "$conf"
    chmod 600 "$conf"
}

# start_node <name> "<dialed nodes>" "<trusted nodes>"
start_node() {
    local n=$1 conf="/tmp/uvpn-rawkey-$1-$$.conf"

    write_conf "$@"
    ip netns exec "uvpn-$n" "$UVPN" --config "$conf" >>"${LOG[$n]}" 2>&1 &
    PID[$n]=$!
}

# wait_log <node> <pattern> [seconds] [count]: until the node's log has
# the line, count times
wait_log() {
    local start=$SECONDS

    until [ "$(grep -Ec "$2" "${LOG[$1]}")" -ge "${4:-1}" ]; do
        [ $((SECONDS - start)) -lt "${3:-$CONNECT_TIMEOUT}" ] || return 1
        sleep 0.5
    done
}

# reload_b "<dialed nodes>": B has applied its config, written anew
reload_b() {
    local applied

    applied=$(grep -c "reload: applied" "${LOG[B]}" || true)
    write_conf B "$1" "A M D E"
    kill -HUP "${PID[B]}"
    wait_log B "reload: applied" 10 $((applied + 1))
}

ping_ab() {
    ip netns exec "uvpn-A" ping -c"${1:-2}" -W"${2:-2}" -i0.3 "${VPN[B]}" >/dev/null 2>&1 &&
    ip netns exec "uvpn-B" ping -c"${1:-2}" -W"${2:-2}" -i0.3 "${VPN[A]}" >/dev/null 2>&1
}

echo "[rawkey] Starting A (trusts B) and B (trusts A)..."
start_node B ""  "A M D E"
start_node A "B" "B"

# ------------------------------------------------------------------ #
# 2. Connectivity                                                     #
# ------------------------------------------------------------------ #

start=$SECONDS up=0
while [ $((SECONDS - start)) -lt "$CONNECT_TIMEOUT" ]; do
    for n in A B; do
        kill -0 "${PID[$n]}" 2>/dev/null || { echo "[rawkey] ERROR: node $n died"; exit 1; }
    done
    if ping_ab 1 1; then up=1; break; fi
    sleep 1
done
[ "$up" = 1 ] || { echo "[rawkey] ERROR: A<->B did not come up"; exit 1; }
echo "[rawkey] A <-> B connectivity OK."

# ------------------------------------------------------------------ #
# 3. Identity adoption: sessions logged under the <peer> name         #
# ------------------------------------------------------------------ #

grep -Eq "^[0-9: .-]*node-B: .*is up" "${LOG[A]}" \
    || { echo "[rawkey] ERROR: A did not adopt the peer name 'node-B'"; exit 1; }
grep -Eq "^[0-9: .-]*node-A: .*is up" "${LOG[B]}" \
    || { echo "[rawkey] ERROR: B did not adopt the peer name 'node-A'"; exit 1; }
echo "[rawkey] Identity adoption OK (A sees 'node-B', B sees 'node-A')."

# ------------------------------------------------------------------ #
# 4. Seamless rekey                                                   #
# ------------------------------------------------------------------ #

start=$SECONDS
while :; do
    a=$(grep -c 'rekey complete' "${LOG[A]}" || true)
    b=$(grep -c 'rekey complete' "${LOG[B]}" || true)
    [ "$a" -ge 1 ] && [ "$b" -ge 1 ] && break
    if [ $((SECONDS - start)) -ge "$REKEY_TIMEOUT" ]; then
        echo "[rawkey] ERROR: timeout waiting for rekey (A:$a B:$b)"; exit 1
    fi
    sleep 1
done
for n in A B; do
    c=$(grep -Ec 'peer [0-9]+ .* is up' "${LOG[$n]}" || true)
    [ "$c" -eq 1 ] || { echo "[rawkey] ERROR: node $n bounced (peer-up=$c, expected 1)"; exit 1; }
done
ping_ab 2 2 || { echo "[rawkey] ERROR: matrix broken after rekey"; exit 1; }
echo "[rawkey] Rekey seamless (no bounce, data plane OK on new keys)."

# ------------------------------------------------------------------ #
# 5. Rogue node: untrusted key must be rejected                       #
# ------------------------------------------------------------------ #

echo "[rawkey] Starting rogue R (-> B, key B does not trust)..."
start_node R "B" "B"   # R trusts B and dials it, but B does not trust R
sleep 6
if grep -Eq 'peer [0-9]+ .* is up' "${LOG[R]}"; then
    echo "[rawkey] ERROR: rogue node established a session!"; exit 1
fi
grep -q "matches no configured <peer>" "${LOG[B]}" \
    || { echo "[rawkey] ERROR: B never rejected the rogue key"; exit 1; }
kill "${PID[R]}" 2>/dev/null || true; PID[R]=""
ping_ab 1 2 || { echo "[rawkey] ERROR: A<->B degraded after rogue attempt"; exit 1; }
echo "[rawkey] Rogue node rejected; A <-> B unaffected."

# ------------------------------------------------------------------ #
# 6. VPN IP claims: a pin binds its peer, and keeps the others out    #
# ------------------------------------------------------------------ #

echo "[rawkey] Starting M (trusted, pinned to ${PIN[M]}, announces ${VPN[M]})..."
start_node M "B" "B"
wait_log B "not pinned to <peer> 'node-M'" \
    || { echo "[rawkey] ERROR: B accepted M's unpinned VPN IP claim"; exit 1; }
if grep -Eq "node-M: .*is up" "${LOG[B]}"; then
    echo "[rawkey] ERROR: B brought up M's session"; exit 1
fi
kill "${PID[M]}" 2>/dev/null || true; PID[M]=""
ping_ab 1 2 || { echo "[rawkey] ERROR: A<->B degraded after M's claim"; exit 1; }
echo "[rawkey] Claim outside the <peer> pin rejected."

echo "[rawkey] Starting D (trusted, unpinned, announces A's ${VPN[D]})..."
start_node D "B" "B"
wait_log B "claims a VPN IP of <peer> 'node-A', rejected" \
    || { echo "[rawkey] ERROR: B accepted D's claim of A's pinned VPN IP"; exit 1; }
if grep -Eq "node-D: .*is up" "${LOG[B]}"; then
    echo "[rawkey] ERROR: B brought up D's session"; exit 1
fi
kill "${PID[D]}" 2>/dev/null || true; PID[D]=""
c=$(grep -Ec 'peer [0-9]+ .* is up' "${LOG[B]}" || true)
[ "$c" -eq 1 ] || { echo "[rawkey] ERROR: B's session with A bounced"; exit 1; }
ping_ab 1 2 || { echo "[rawkey] ERROR: A<->B degraded after D's claim"; exit 1; }
echo "[rawkey] Claim of another peer's pin rejected; A <-> B unaffected."

echo "[rawkey] Starting E (trusted, unpinned, announces ${VPN[E]} of M, which is down)..."
start_node E "B" "B"
wait_log B "node-E: .*claims a VPN IP of <peer> 'node-M', rejected" \
    || { echo "[rawkey] ERROR: B accepted E's claim of M's pinned VPN IP"; exit 1; }
if grep -Eq "node-E: .*is up" "${LOG[B]}"; then
    echo "[rawkey] ERROR: B brought up E's session"; exit 1
fi
kill "${PID[E]}" 2>/dev/null || true; wait "${PID[E]}" 2>/dev/null || true; PID[E]=""
VPN[M]=${PIN[M]}
echo "[rawkey] Restarting M with its pinned VPN IP ${VPN[M]}..."
start_node M "B" "B"
wait_log B "node-M: .*is up" \
    || { echo "[rawkey] ERROR: M did not come up with its pinned VPN IP"; exit 1; }
ip netns exec "uvpn-B" ping -c3 -W2 -i0.3 "${VPN[M]}" >/dev/null 2>&1 \
    || { echo "[rawkey] ERROR: B cannot reach M at its pinned VPN IP"; exit 1; }
kill "${PID[M]}" 2>/dev/null || true; PID[M]=""
echo "[rawkey] Claim of a down peer's pin rejected; its peer came up with it."

VPN[E]=${PIN[A]}
echo "[rawkey] Starting E (trusted, unpinned, listens, announces A's ${VPN[E]}); B reloads to dial it..."
c=$(grep -c "tunnel .* is up" "${LOG[E]}" || true)
start_node E "" "B"
wait_log E "tunnel .* is up" 10 $((c + 1)) \
    || { echo "[rawkey] ERROR: E did not start"; exit 1; }
reload_b "E" || { echo "[rawkey] ERROR: B did not apply the reload"; exit 1; }
grep -q "node-E: reload: added" "${LOG[B]}" \
    || { echo "[rawkey] ERROR: B did not dial E"; exit 1; }
wait_log B "node-E: .*claims a VPN IP of <peer> 'node-A', rejected" \
    || { echo "[rawkey] ERROR: B accepted dialed E's claim of A's pinned VPN IP"; exit 1; }
if grep -Eq "node-E: .*is up" "${LOG[B]}"; then
    echo "[rawkey] ERROR: B brought up E's session"; exit 1
fi
reload_b "" || { echo "[rawkey] ERROR: B did not apply the reload"; exit 1; }
kill "${PID[E]}" 2>/dev/null || true; PID[E]=""
c=$(grep -Ec 'node-A: .*is up' "${LOG[B]}" || true)
[ "$c" -eq 1 ] || { echo "[rawkey] ERROR: B's session with A bounced"; exit 1; }
ping_ab 1 2 || { echo "[rawkey] ERROR: A<->B degraded after dialing E"; exit 1; }
echo "[rawkey] Dialed peer's claim of another peer's pin rejected; A <-> B unaffected."

# ------------------------------------------------------------------ #
# 7. Reloads: a held VPN IP pinned or routed, a changed <peer> pubkey #
# ------------------------------------------------------------------ #

VPN[D]=10.97.0.6
echo "[rawkey] Restarting D with its own VPN IP ${VPN[D]}..."
start_node D "B" "B"
start=$SECONDS
until grep -Eq "node-D: .*is up" "${LOG[B]}"; do
    if [ $((SECONDS - start)) -ge "$CONNECT_TIMEOUT" ]; then
        echo "[rawkey] ERROR: D did not come up"; exit 1
    fi
    sleep 1
done
VPN[E]=${VPN[D]}
echo "[rawkey] Starting E (trusted, unpinned, announces D's ${VPN[E]})..."
start_node E "B" "B"
wait_log B "claims a VPN IP already held by node-D, rejected" \
    || { echo "[rawkey] ERROR: B accepted E's duplicate VPN IP claim"; exit 1; }
if grep -Eq "node-E: .*is up" "${LOG[B]}"; then
    echo "[rawkey] ERROR: B brought up E's session"; exit 1
fi
kill "${PID[E]}" 2>/dev/null || true; PID[E]=""
echo "[rawkey] Duplicate VPN IP claim rejected."

echo "[rawkey] Reloading B with D's ${VPN[D]} pinned to node-M..."
PIN[M]=${VPN[D]}
write_conf B "" "A M D E"
kill -HUP "${PID[B]}"
wait_log B "node-D: reload: VPN IP now another <peer>'s, dropping session" 10 \
    || { echo "[rawkey] ERROR: B kept D on an address now pinned"; exit 1; }
PIN[M]=10.97.0.8
write_conf B "" "A M D E"
kill -HUP "${PID[B]}"
start=$SECONDS
until [ "$(grep -Ec 'node-D: .*is up' "${LOG[B]}")" -ge 2 ]; do
    if [ $((SECONDS - start)) -ge "$CONNECT_TIMEOUT" ]; then
        echo "[rawkey] ERROR: D did not come back"; exit 1
    fi
    sleep 1
done
echo "[rawkey] Reload dropped the holder of a newly pinned VPN IP."

IROUTE[M]=10.97.0.4/30
echo "[rawkey] Reloading B with D's ${VPN[D]} in ${IROUTE[M]}, behind node-M..."
dropped="node-D: reload: VPN IP now another <peer>'s, dropping session"
refused="node-D: .*claims a VPN IP of <peer> 'node-M', rejected"
drops=$(grep -c "$dropped" "${LOG[B]}" || true)
refusals=$(grep -Ec "$refused" "${LOG[B]}" || true)
ups=$(grep -Ec 'node-D: .*is up' "${LOG[B]}" || true)
reload_b "" || { echo "[rawkey] ERROR: B did not apply the reload"; exit 1; }
[ "$(grep -c "$dropped" "${LOG[B]}" || true)" -eq $((drops + 1)) ] \
    || { echo "[rawkey] ERROR: B kept D on an address now behind node-M"; exit 1; }
wait_log B "$refused" "$CONNECT_TIMEOUT" $((refusals + 1)) \
    || { echo "[rawkey] ERROR: B never rejected D's claim of an address behind node-M"; exit 1; }
[ "$(grep -Ec 'node-D: .*is up' "${LOG[B]}" || true)" -eq "$ups" ] \
    || { echo "[rawkey] ERROR: B brought D up on an address behind node-M"; exit 1; }
kill "${PID[D]}" 2>/dev/null || true; wait "${PID[D]}" 2>/dev/null || true
IROUTE[M]=""
reload_b "" || { echo "[rawkey] ERROR: B did not apply the reload"; exit 1; }
start_node D "B" "B"
wait_log B "node-D: .*is up" "$CONNECT_TIMEOUT" $((ups + 1)) \
    || { echo "[rawkey] ERROR: D did not come back"; exit 1; }
echo "[rawkey] Reload dropped the holder of a newly routed VPN IP, and kept it out."

echo "[rawkey] Reloading B with node-D pinned to R's key..."
PUB[D]=${PUB[R]}
write_conf B "" "A M D E"
kill -HUP "${PID[B]}"
start=$SECONDS
until grep -q "node-D: reload: <peer> revoked, dropping session" "${LOG[B]}"; do
    if [ $((SECONDS - start)) -ge 10 ]; then
        echo "[rawkey] ERROR: B kept node-D's session"; exit 1
    fi
    sleep 0.5
done
if grep -q "node-A: reload:" "${LOG[B]}"; then
    echo "[rawkey] ERROR: the reload dropped node-A too"; exit 1
fi
c=$(grep -Ec 'node-A: .*is up' "${LOG[B]}" || true)
[ "$c" -eq 1 ] || { echo "[rawkey] ERROR: B's session with A bounced"; exit 1; }
ping_ab 1 2 || { echo "[rawkey] ERROR: A<->B degraded after the reload"; exit 1; }
echo "[rawkey] Reload dropped node-D only; A <-> B unaffected."

# ------------------------------------------------------------------ #
# 8. A burst of handshakes with unknown keys                          #
# ------------------------------------------------------------------ #

kill "${PID[D]}" 2>/dev/null || true; PID[D]=""
echo "[rawkey] Rogue burst: $BURST_HOSTS hosts x $BURST_PER_HOST nodes, unknown keys, ${BURST_SECS}s..."
for i in $(seq 1 "$BURST_HOSTS"); do
    ns="uvpn-X$i"
    ip netns add "$ns"
    ip link add "vethX$i" type veth peer name "vethX$i-br"
    ip link set "vethX$i" netns "$ns"
    ip link set "vethX$i-br" netns "$SW_NS"
    ip netns exec "$ns" ip addr add "192.168.97.$((30 + i))/24" dev "vethX$i"
    ip netns exec "$ns" ip link set "vethX$i" up
    ip netns exec "$ns" ip link set lo up
    ip netns exec "$SW_NS" ip link set "vethX$i-br" master br0
    ip netns exec "$SW_NS" ip link set "vethX$i-br" up
    for j in $(seq 1 "$BURST_PER_HOST"); do
        conf="/tmp/uvpn-rawkey-X$i-$j-$$.conf"
        {
            echo "port $((2000 + j))"
            echo "proto $PROTO"
            echo "dev tun$j"
            echo "ifconfig 10.97.1.$((10 * i + j))"
            echo "privkey $("$UVPN" --genkey | awk '/^privkey /{print $2}')"
            echo "<peer>"
            echo "name ${NAME[B]}"
            echo "pubkey ${PUB[B]}"
            echo "remote ${TRANSPORT[B]} $VPN_PORT"
            echo "</peer>"
            echo "tls-crypt $TC_GLOBAL"
        } > "$conf"
        chmod 600 "$conf"
    done
done

rejected0=$(grep -c "matches no configured <peer>" "${LOG[B]}" || true)
ups0=$(grep -Ec 'peer [0-9]+ .* is up' "${LOG[B]}" || true)
for i in $(seq 1 "$BURST_HOSTS"); do
    for j in $(seq 1 "$BURST_PER_HOST"); do
        (
            end=$((SECONDS + BURST_SECS))
            while [ "$SECONDS" -lt "$end" ]; do
                ip netns exec "uvpn-X$i" "$UVPN" \
                    --config "/tmp/uvpn-rawkey-X$i-$j-$$.conf" \
                    >>"/tmp/uvpn-rawkey-X$i-$j-$$.log" 2>&1 &
                p=$!
                sleep 2
                kill "$p" 2>/dev/null || true
                wait "$p" 2>/dev/null || true
            done
        ) &
        BURST_PIDS+=($!)
    done
done
ping_out=$(ip netns exec uvpn-A ping -c 60 -i 0.2 -W 1 "${VPN[B]}" 2>&1 || true)
for p in "${BURST_PIDS[@]}"; do wait "$p" 2>/dev/null || true; done
BURST_PIDS=()

loss=$(sed -n 's/.* \([0-9.]*\)% packet loss.*/\1/p' <<<"$ping_out")
rejected=$(( $(grep -c "matches no configured <peer>" "${LOG[B]}" || true) - rejected0 ))
ups=$(( $(grep -Ec 'peer [0-9]+ .* is up' "${LOG[B]}" || true) - ups0 ))
echo "[rawkey] Burst: B rejected $rejected handshakes, A->B ping loss ${loss:-?}%."
[ "$rejected" -ge 20 ] || { echo "[rawkey] ERROR: too few rogue handshakes reached B ($rejected)"; exit 1; }
[ "$ups" -eq 0 ] || { echo "[rawkey] ERROR: a rogue node came up"; exit 1; }
[ -n "$loss" ] && awk -v l="$loss" 'BEGIN { exit !(l <= 5) }' \
    || { echo "[rawkey] ERROR: the tunnel stalled during the burst: $ping_out"; exit 1; }
c=$(grep -Ec 'node-A: .*is up' "${LOG[B]}" || true)
[ "$c" -eq 1 ] || { echo "[rawkey] ERROR: B's session with A bounced"; exit 1; }
ping_ab 1 2 || { echo "[rawkey] ERROR: A<->B degraded after the burst"; exit 1; }
echo "[rawkey] Burst rejected; A <-> B kept passing traffic."
