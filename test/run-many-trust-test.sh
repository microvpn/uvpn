#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-many-trust-test.sh — a hub that trusts many peers: lookups, pins and
# reloads with a long trust list.
#
# A hub H trusts UVPN_MANY_TRUST entries (1024 by default, at most 65535):
# spokes F, M and L are the first, the middle and the last of them, and the
# rest are keys or fingerprints of nobody.  UVPN_MANY_TRUST_AUTH picks the
# list: "peer" (the default; raw keys in <peer> blocks) or "fingerprint"
# (peer-fingerprint).
#
#   1. F, M and L come up and ping H both ways; X, whose key is not in the
#      list, is rejected.
#   2. peer: L is pinned to its own VPN IP and is accepted; P is pinned to
#      another and is rejected.
#   3. A reload that drops M revokes M's session; F and L stay up.
#   4. A reload with an error (a <peer> name used twice, a bad pubkey, a bad
#      fingerprint) is refused and changes nothing.
#   5. Reloads every 0.2 s, each freeing the lists it replaces, while F and L
#      rekey every 2 s and X keeps being rejected: the handshakes in flight
#      must only ever see a whole list (run it under ASan to catch a stale
#      pointer), and F and L stay up.
#
# Runs UNPRIVILEGED.  Usage: bash test/run-many-trust-test.sh

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[trust-n] ERROR: cannot create user namespaces"; exit 1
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

N="${UVPN_MANY_TRUST:-1024}"
AUTH="${UVPN_MANY_TRUST_AUTH:-peer}"
case "$AUTH" in peer|fingerprint) ;; *)
    echo "[trust-n] ERROR: UVPN_MANY_TRUST_AUTH is peer or fingerprint"; exit 1 ;;
esac
# step 4 adds an entry: one less than the limit (65536)
[ "$N" -ge 8 ] && [ "$N" -lt 65536 ] || {
    echo "[trust-n] ERROR: UVPN_MANY_TRUST must be from 8 to 65535"; exit 1; }

SPOKES=(F M L X)
[ "$AUTH" = peer ] && SPOKES+=(P)
SW_NS="uvpn-tn-sw"; PORT=1194; TIMEOUT=30
declare -A TRANSPORT=( [H]=192.168.96.1 [F]=192.168.96.2 [M]=192.168.96.3
                       [L]=192.168.96.4 [X]=192.168.96.5 [P]=192.168.96.6 )
declare -A VPN=( [H]=10.96.0.1 [F]=10.96.0.2 [M]=10.96.0.3
                 [L]=10.96.0.4 [X]=10.96.0.5 [P]=10.96.0.6 )
# where each spoke sits in H's list; X is in it nowhere
declare -A POS=( [F]=0 [M]=$((N / 2)) [L]=$((N - 1)) [P]=$((N / 4)) )
declare -A PRIV=() PUB=() FP=() PID=() LOG=()

TMP=$(mktemp -d /tmp/uvpn-tn-XXXXXX)
for n in H "${SPOKES[@]}"; do LOG[$n]="$TMP/$n.log"; done

cleanup() {
    local rc=$?
    for n in H "${SPOKES[@]}"; do
        [ -n "${PID[$n]:-}" ] && kill "${PID[$n]}" 2>/dev/null || true
    done
    sleep 0.3
    for n in H "${SPOKES[@]}"; do ip netns del "uvpn-tn-$n" 2>/dev/null || true; done
    ip netns del "$SW_NS" 2>/dev/null || true
    if [ $rc -eq 0 ]; then echo "[trust-n] ✓ PASSED"; else
        echo "[trust-n] ✗ FAILED (exit code $rc)"
        for n in H "${SPOKES[@]}"; do
            echo "=== $n log ==="
            grep -m5 -E '^[0-9-]+ [0-9:.]+ (config|uvpn):' "${LOG[$n]}" 2>/dev/null || true
            echo "..."; tail -20 "${LOG[$n]}" 2>/dev/null || true
        done
    fi
    rm -rf "$TMP"
    exit $rc
}
trap cleanup EXIT

[ -x "$UVPN" ] || { echo "[trust-n] build first: ninja -C build"; exit 1; }
[ -c /dev/net/tun ] || { echo "[trust-n] /dev/net/tun missing"; exit 1; }
[ -f "$CERTS_DIR/tc.key" ] || bash "$SCRIPT_DIR/gen-certs.sh"

# --- credentials ---------------------------------------------------- #
# A key or fingerprint of nobody, for the rest of the list: 32 random
# bytes as an Ed25519 SubjectPublicKeyInfo, or as a SHA-256 fingerprint
dummy() {
    if [ "$AUTH" = peer ]; then
        { printf '\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00'
          head -c32 /dev/urandom; } | base64 -w0
    else
        od -An -tx1 -N32 /dev/urandom | tr -d ' \n' | tr a-f A-F |
            sed 's/../&:/g; s/:$//; s/^/SHA256:/'
    fi
}

echo "[trust-n] mode $AUTH, $N trusted entries; generating credentials..."
if [ "$AUTH" = peer ]; then
    out=$("$UVPN" --genkey) || true
    if ! grep -q '^privkey ' <<<"$out"; then
        echo "[trust-n] SKIP: this build cannot generate raw keys"; exit 0
    fi
    for n in H "${SPOKES[@]}"; do
        out=$("$UVPN" --genkey)
        PRIV[$n]=$(awk '/^privkey /{print $2}' <<<"$out")
        PUB[$n]=$(awk '/^pubkey /{print $2}' <<<"$out")
    done
else
    for n in H "${SPOKES[@]}"; do
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
            -keyout "$TMP/$n.key" -out "$TMP/$n.crt" -days 30 -nodes \
            -subj "/CN=uvpn-tn-$n" 2>/dev/null
        FP[$n]=$(openssl x509 -in "$TMP/$n.crt" -fingerprint -sha256 -noout |
                 sed 's/.*Fingerprint=/SHA256:/')
    done
fi
DUMMIES="$TMP/dummies"
for ((i = 0; i < N; i++)); do dummy; echo; done > "$DUMMIES"

# entry <index> <spoke or "">: one entry of H's list
entry() {
    local i=$1 s=$2
    if [ "$AUTH" = peer ]; then
        echo "<peer>"
        if [ -n "$s" ]; then
            echo "name node-$s"; echo "pubkey ${PUB[$s]}"
            [ "$s" = L ] && echo "vpn-ip ${VPN[L]}"
            [ "$s" = P ] && echo "vpn-ip 10.96.0.99"
        else
            echo "name dummy-$i"; echo "pubkey $(sed -n "$((i + 1))p" "$DUMMIES")"
        fi
        echo "</peer>"
    else
        if [ -n "$s" ]; then echo "peer-fingerprint ${FP[$s]}"
        else echo "peer-fingerprint $(sed -n "$((i + 1))p" "$DUMMIES")"; fi
    fi
}

# write_hub <conf> <spokes trusted> [extra lines]: H's config
write_hub() {
    local conf=$1 trusted=$2 extra=${3:-}
    local -A at=()
    for s in $trusted; do at[${POS[$s]}]=$s; done
    {
        echo "dev tun0"; echo "port $PORT"; echo "ifconfig ${VPN[H]}"
        echo "keepalive 2 10"; echo "reneg-sec 0"
        echo "<tls-crypt>"; cat "$CERTS_DIR/tc.key"; echo "</tls-crypt>"
        if [ "$AUTH" = peer ]; then
            echo "privkey ${PRIV[H]}"; echo "pubkey ${PUB[H]}"
        else
            echo "cert $TMP/H.crt"; echo "key $TMP/H.key"
        fi
        # one pass over the dummies, so a long list stays quick to write
        if [ "$AUTH" = peer ]; then
            awk -v at="$(for k in "${!at[@]}"; do echo -n "$k=${at[$k]} "; done)" '
                BEGIN { n = split(at, a, " "); for (j = 1; j <= n; j++) {
                        split(a[j], kv, "="); s[kv[1]] = kv[2] } }
                { i = NR - 1
                  if (i in s) print "@" s[i]
                  else { print "<peer>"; print "name dummy-" i
                         print "pubkey " $0; print "</peer>" } }' "$DUMMIES"
        else
            awk -v at="$(for k in "${!at[@]}"; do echo -n "$k=${at[$k]} "; done)" '
                BEGIN { n = split(at, a, " "); for (j = 1; j <= n; j++) {
                        split(a[j], kv, "="); s[kv[1]] = kv[2] } }
                { i = NR - 1
                  if (i in s) print "@" s[i]
                  else print "peer-fingerprint " $0 }' "$DUMMIES"
        fi
        [ -n "$extra" ] && printf '%s\n' "$extra"
    } > "$conf.tmp"
    # the spokes' own entries, where the "@X" markers are
    : > "$conf"
    while IFS= read -r line; do
        if [ "${line:0:1}" = @ ]; then entry "" "${line:1}"; else printf '%s\n' "$line"; fi
    done < "$conf.tmp" > "$conf"
    rm -f "$conf.tmp"
    chmod 600 "$conf"
}

# start_spoke <spoke> [reneg-sec]
start_spoke() {
    local s=$1 conf="$TMP/$1.conf"
    {
        echo "dev tun0"; echo "port $PORT"; echo "ifconfig ${VPN[$s]}"
        echo "remote ${TRANSPORT[H]} $PORT"
        echo "keepalive 2 10"; echo "reneg-sec ${2:-0}"
        echo "<tls-crypt>"; cat "$CERTS_DIR/tc.key"; echo "</tls-crypt>"
        if [ "$AUTH" = peer ]; then
            echo "privkey ${PRIV[$s]}"; echo "pubkey ${PUB[$s]}"
            echo "<peer>"; echo "name hub"; echo "pubkey ${PUB[H]}"; echo "</peer>"
        else
            echo "cert $TMP/$s.crt"; echo "key $TMP/$s.key"
            echo "peer-fingerprint ${FP[H]}"
        fi
    } > "$conf"
    chmod 600 "$conf"
    ip netns exec "uvpn-tn-$s" "$UVPN" --config "$conf" >>"${LOG[$s]}" 2>&1 &
    PID[$s]=$!
}

# up <spoke>: the spoke and H reach each other
up() {
    ip netns exec "uvpn-tn-$1" ping -c1 -W1 "${VPN[H]}" >/dev/null 2>&1 &&
    ip netns exec uvpn-tn-H ping -c1 -W1 "${VPN[$1]}" >/dev/null 2>&1
}

wait_up() {
    local t=$SECONDS
    until up "$1"; do
        kill -0 "${PID[H]}" 2>/dev/null || { echo "[trust-n] ERROR: H died"; exit 1; }
        [ $((SECONDS - t)) -ge "$TIMEOUT" ] && {
            echo "[trust-n] ERROR: $1 did not come up"; exit 1; }
        sleep 1
    done
}

# wait_log <node> <text>: the node's log shows the text
wait_log() {
    local t=$SECONDS
    until grep -qF -- "$2" "${LOG[$1]}"; do
        [ $((SECONDS - t)) -ge "$TIMEOUT" ] && {
            echo "[trust-n] ERROR: $1 never logged: $2"; exit 1; }
        sleep 1
    done
}

# --- namespaces ------------------------------------------------------ #
ip netns add "$SW_NS"
ip netns exec "$SW_NS" ip link add br0 type bridge
ip netns exec "$SW_NS" ip link set br0 up
for n in H "${SPOKES[@]}"; do
    ip netns add "uvpn-tn-$n"
    ip link add "vtn$n" type veth peer name "vtn$n-br"
    ip link set "vtn$n" netns "uvpn-tn-$n"
    ip link set "vtn$n-br" netns "$SW_NS"
    ip netns exec "uvpn-tn-$n" ip addr add "${TRANSPORT[$n]}/24" dev "vtn$n"
    ip netns exec "uvpn-tn-$n" ip link set "vtn$n" up
    ip netns exec "uvpn-tn-$n" ip link set lo up
    ip netns exec "$SW_NS" ip link set "vtn$n-br" master br0
    ip netns exec "$SW_NS" ip link set "vtn$n-br" up
done

# --- 1. many entries, first / middle / last ------------------------- #
TRUSTED="F M L"
[ "$AUTH" = peer ] && TRUSTED+=" P"
HUB_CONF="$TMP/H.conf"
write_hub "$HUB_CONF" "$TRUSTED"
ip netns exec uvpn-tn-H "$UVPN" --config "$HUB_CONF" >>"${LOG[H]}" 2>&1 &
PID[H]=$!
sleep 1
kill -0 "${PID[H]}" 2>/dev/null || { echo "[trust-n] ERROR: H did not start"; exit 1; }

for s in F M L X; do start_spoke "$s"; done
for s in F M L; do wait_up "$s"; done
echo "[trust-n] F, M and L (entries ${POS[F]}, ${POS[M]}, ${POS[L]} of $N) are up."

if [ "$AUTH" = peer ]; then NOMATCH="matches no configured <peer>"
else NOMATCH="matches no configured fingerprint"; fi
wait_log H "$NOMATCH"
if up X; then echo "[trust-n] ERROR: X is up, untrusted"; exit 1; fi
kill "${PID[X]}" 2>/dev/null || true; PID[X]=""
echo "[trust-n] X, not in the list, was rejected."

# --- 2. pins found by name ------------------------------------------ #
if [ "$AUTH" = peer ]; then
    start_spoke P
    wait_log H "not pinned to <peer> 'node-P'"
    if up P; then echo "[trust-n] ERROR: P is up outside its pin"; exit 1; fi
    kill "${PID[P]}" 2>/dev/null || true; PID[P]=""
    echo "[trust-n] L, pinned to its own VPN IP, is up; P, pinned to another, was rejected."
fi

# --- 3. a reload that drops M --------------------------------------- #
write_hub "$HUB_CONF" "${TRUSTED/M /}"
kill -HUP "${PID[H]}"
if [ "$AUTH" = peer ]; then wait_log H "<peer> revoked"
else wait_log H "peer-fingerprint revoked"; fi
t=$SECONDS
while up M; do
    [ $((SECONDS - t)) -ge "$TIMEOUT" ] && {
        echo "[trust-n] ERROR: M still up after its revocation"; exit 1; }
    sleep 1
done
up F && up L || { echo "[trust-n] ERROR: F or L went down with M"; exit 1; }
echo "[trust-n] Reload without M: M revoked, F and L still up."

# --- 4. reloads with errors change nothing -------------------------- #
bad_reload() {
    local what=$1 extra=$2 want=$3
    local before
    before=$(grep -c 'config parse failed, keeping current topology' "${LOG[H]}" || true)
    write_hub "$HUB_CONF" "${TRUSTED/M /}" "$extra"
    kill -HUP "${PID[H]}"
    wait_log H "$want"
    local t=$SECONDS
    until [ "$(grep -c 'config parse failed, keeping current topology' "${LOG[H]}" || true)" -gt "$before" ]; do
        [ $((SECONDS - t)) -ge "$TIMEOUT" ] && {
            echo "[trust-n] ERROR: H did not refuse the reload with $what"; exit 1; }
        sleep 1
    done
    up F && up L || { echo "[trust-n] ERROR: F or L went down after $what"; exit 1; }
    echo "[trust-n] Reload with $what refused; F and L still up."
}
if [ "$AUTH" = peer ]; then
    bad_reload "a name used twice" "$(printf '<peer>\nname dummy-1\npubkey %s\n</peer>' "${PUB[X]}")" \
        "<peer> dummy-1: name used twice"
    bad_reload "a bad pubkey" "$(printf '<peer>\nname bad\npubkey AAAA\n</peer>')" \
        "<peer> 'bad': invalid base64 pubkey"
else
    bad_reload "a bad fingerprint" "peer-fingerprint SHA256:00:11" "invalid fingerprint"
fi

# --- 5. reloads while handshakes run -------------------------------- #
# two lists that differ in one entry, so every reload swaps in a new one
write_hub "$TMP/H-a.conf" "${TRUSTED/M /}"
sed -i "1s/^.*$/$(dummy | sed 's/[\/&]/\\&/g')/" "$DUMMIES"
write_hub "$TMP/H-b.conf" "${TRUSTED/M /}"
for s in F L; do
    kill "${PID[$s]}" 2>/dev/null || true
    wait "${PID[$s]}" 2>/dev/null || true
    start_spoke "$s" 2
done
for s in F L; do wait_up "$s"; done
start_spoke X
reloads_before=$(grep -c 'reload: reconciling topology' "${LOG[H]}" || true)
rekeys_before=$(grep -c 'rekey complete' "${LOG[H]}" || true)
rejects_before=$(grep -c "$NOMATCH" "${LOG[H]}" || true)
t=$SECONDS i=0
while [ $((SECONDS - t)) -lt 15 ]; do
    if [ $((i % 2)) = 0 ]; then cp "$TMP/H-a.conf" "$HUB_CONF"
    else cp "$TMP/H-b.conf" "$HUB_CONF"; fi
    kill -HUP "${PID[H]}" 2>/dev/null || {
        echo "[trust-n] ERROR: H died during the reloads"; exit 1; }
    i=$((i + 1))
    sleep 0.2
done
sleep 1
kill -0 "${PID[H]}" 2>/dev/null || {
    echo "[trust-n] ERROR: H died during the reloads"; exit 1; }
reloads=$(( $(grep -c 'reload: reconciling topology' "${LOG[H]}" || true) - reloads_before ))
rekeys=$(( $(grep -c 'rekey complete' "${LOG[H]}" || true) - rekeys_before ))
# a reload of 65535 entries takes most of a second, and signals that
# arrive during one are taken as one
[ "$reloads" -ge 10 ] || { echo "[trust-n] ERROR: only $reloads reloads ran"; exit 1; }
[ "$rekeys" -ge 8 ] || {
    echo "[trust-n] ERROR: only $rekeys rekeys completed during the reloads"; exit 1; }
rejects=$(( $(grep -c "$NOMATCH" "${LOG[H]}" || true) - rejects_before ))
[ "$rejects" -ge 3 ] || {
    echo "[trust-n] ERROR: only $rejects rejections of X during the reloads"; exit 1; }
if up X; then echo "[trust-n] ERROR: X is up, untrusted"; exit 1; fi
for s in F L; do wait_up "$s"; done
echo "[trust-n] $reloads reloads during $rekeys rekeys and $rejects rejections of X;" \
    "F and L still up."
