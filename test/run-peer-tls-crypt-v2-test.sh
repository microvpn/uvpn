#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-peer-tls-crypt-v2-test.sh — tls-crypt-v2 between mesh <peer>s.
#
# Copyright (C) 2026 Clavenza Srl
# Author: Antonio Quartulli <antonio@clavenza.it>
#
# Five uvpn nodes, each on its own veth to S.  Every node with a v2 <peer>
# has a server key; the key it sends to a peer under is made by that
# peer's server key for its own identity.  All keys come from uvpn's own
# --genkey* tooling.
#
#   A  raw key, dials S (S's <peer> node-a has no remote)       v2
#   B  raw key, dialed by S (B's <peer> node-s has no remote)    v2
#   C  certificate (fingerprint identity), both dial: simopen   v2
#   D  raw key, dials S under its own tls-crypt key             v1
#
#   1. A, B, C and D all come up, both ways (over TCP, S and C each
#      connect: one of the two sessions supersedes the other)
#   2. impostors are rejected, and nobody else is disturbed:
#      X, an identity S does not know, with a key S's server key made
#      for it; and B's identity with A's v2 key and server key
#   3. S drops node-a by SIGHUP: A's session goes and A cannot come back,
#      B, C and D stay up; restored, A comes back
#
# Runs over UDP, then TCP.  Runs UNPRIVILEGED.
# Usage: bash test/run-peer-tls-crypt-v2-test.sh [udp|tcp ...]

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[peer-tc2] ERROR: cannot create user namespaces"; exit 1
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

NODES="a b c d"
PORT=1194; IMP_PORT=1195; TIMEOUT=40
# S's address toward node n, and n's own
s_addr() { case $1 in a) echo 192.168.71.1;; b) echo 192.168.72.1;;
                      c) echo 192.168.73.1;; d) echo 192.168.74.1;; esac; }
t_addr() { case $1 in a) echo 192.168.71.2;; b) echo 192.168.72.2;;
                      c) echo 192.168.73.2;; d) echo 192.168.74.2;; esac; }
vpn() { case $1 in s) echo 10.71.0.1;; a) echo 10.71.0.2;; b) echo 10.71.0.3;;
                   c) echo 10.71.0.4;; d) echo 10.71.0.5;; i) echo 10.71.0.6;; esac; }
ns() { echo "uvpn-ptc2-$1"; }

TMP="/tmp/uvpn-ptc2-$$"
mkdir -p "$TMP"
declare -A PID=()

stop() { [ -n "$1" ] && kill "$1" 2>/dev/null && wait "$1" 2>/dev/null || true; }

stop_all() {
    for n in "${!PID[@]}"; do stop "${PID[$n]}"; done
    PID=()
}

cleanup() {
    local rc=$?
    stop_all
    for n in s $NODES; do ip netns del "$(ns $n)" 2>/dev/null || true; done
    if [ $rc -eq 0 ]; then echo "[peer-tc2] ✓ PASSED"; else
        echo "[peer-tc2] ✗ FAILED (rc=$rc)"
        for n in s $NODES i1 i2; do
            echo "=== $n log ==="; tail -25 "$TMP/$n.log" 2>/dev/null
        done
    fi
    rm -rf "$TMP"
    exit $rc
}
trap cleanup EXIT

fail() { echo "[peer-tc2] ERROR: $*"; exit 1; }

[ -x "$UVPN" ] || { echo "[peer-tc2] build first: ninja -C build"; exit 1; }
[ -c /dev/net/tun ] || { echo "[peer-tc2] /dev/net/tun missing"; exit 1; }
[ -f "$CERTS_DIR/nodeC.crt" ] || bash "$SCRIPT_DIR/gen-certs.sh"

echo "[peer-tc2] generating keys..."
# identities: raw keys, and C's certificate fingerprint in base64
for n in s a b d x; do "$UVPN" --genkey > "$TMP/$n.id"; done
pub() { awk '/^pubkey/{print $2}' "$TMP/$1.id"; }
fp() { cat "$CERTS_DIR/node$1.fp"; }
C_ID=$(fp C | sed "s/^SHA256://" | tr -d ":" | xxd -r -p | base64 -w0)
id() { if [ "$1" = c ]; then echo "$C_ID"; else pub "$1"; fi; }
for n in s a b c x; do
    "$UVPN" --genkey-tls-crypt-v2-server > "$TMP/$n.srv"
done
# <from>-<to>.key: the key <from> sends to <to> under, made by <to>
for pair in a-s s-a b-s s-b c-s s-c x-s s-x; do
    f=${pair%-*} t=${pair#*-}
    "$UVPN" --genkey-tls-crypt-v2-client "$(id "$f")" < "$TMP/$t.srv" \
        > "$TMP/$pair.key"
done
"$UVPN" --genkey-tls-crypt | awk '{print $2}' > "$TMP/d.tc"

# the tooling refuses what is not an identity, and a missing server key
for bad in "" "AAAA" "$(pub s)x" "$(head -c 33 /dev/urandom | base64 -w0)"; do
    if out=$("$UVPN" --genkey-tls-crypt-v2-client "$bad" < "$TMP/s.srv" 2>/dev/null) \
        || [ -n "$out" ]; then
        fail "--genkey-tls-crypt-v2-client took the identity '$bad'"
    fi
done
if out=$("$UVPN" --genkey-tls-crypt-v2-client "$(pub a)" < /dev/null 2>/dev/null) \
    || [ -n "$out" ]; then
    fail "--genkey-tls-crypt-v2-client made a key without a server key"
fi
if "$UVPN" --genkey-tls-crypt-v2-client "$(pub a)" < "$TMP/a-s.key" >/dev/null 2>&1; then
    fail "--genkey-tls-crypt-v2-client took a client key as the server key"
fi
grep -c "BEGIN OpenVPN tls-crypt-v2 client key" "$TMP"/*-*.key | grep -v ':1$' && \
    fail "a client key is not one PEM block"

echo "[peer-tc2] setting up namespaces..."
for n in s $NODES; do
    ip netns del "$(ns $n)" 2>/dev/null || true
    ip netns add "$(ns $n)"; ip netns exec "$(ns $n)" ip link set lo up
done
for n in $NODES; do
    ip link add "vs$n" type veth peer name "v$n"
    ip link set "vs$n" netns "$(ns s)"; ip link set "v$n" netns "$(ns $n)"
    ip netns exec "$(ns s)" ip addr add "$(s_addr $n)/24" dev "vs$n"
    ip netns exec "$(ns s)" ip link set "vs$n" up
    ip netns exec "$(ns $n)" ip addr add "$(t_addr $n)/24" dev "v$n"
    ip netns exec "$(ns $n)" ip link set "v$n" up
done

common() { # <proto> <vpn ip> [dev] [port]
    echo "dev ${3:-tun0}"; echo "port ${4:-$PORT}"; echo "proto $1"
    echo "ifconfig $2 255.255.255.0"
    echo "keepalive 2 10"; echo "reneg-sec 0"
}

# S: node-a (v2, dials in), node-b (v2, dialed), node-c (v2 by fingerprint,
# both dial), node-d (own tls-crypt key, dials in); "no-a" leaves a out
write_s() { # <proto> [no-a]
    {
        common "$1" "$(vpn s)"; cat "$TMP/s.id"
        echo "tls-crypt-v2-server $TMP/s.srv"
        if [ "${2:-}" != no-a ]; then
            printf '<peer>\nname node-a\npubkey %s\ntls-crypt-v2 %s\n</peer>\n' \
                "$(pub a)" "$TMP/s-a.key"
        fi
        printf '<peer>\nname node-b\npubkey %s\nremote %s %s\n<tls-crypt-v2>\n' \
            "$(pub b)" "$(t_addr b)" "$PORT"
        cat "$TMP/s-b.key"
        printf '</tls-crypt-v2>\n</peer>\n'
        printf '<peer>\nname node-c\npeer-fingerprint %s\nremote %s %s\n' \
            "$(fp C)" "$(t_addr c)" "$PORT"
        printf 'tls-crypt-v2 %s\n</peer>\n' "$TMP/s-c.key"
        printf '<peer>\nname node-d\npubkey %s\ntls-crypt %s\n</peer>\n' \
            "$(pub d)" "$(cat "$TMP/d.tc")"
    } > "$TMP/s.conf"
    chmod 600 "$TMP/s.conf"
}

# a node with S as its only <peer>: <file> <proto> <vpn ip> <identity
# lines> <server key|-> <key line> <dial: S address or -> [dev] [port]
write_node() {
    {
        common "$2" "$3" "${8:-}" "${9:-}"; echo "$4"
        [ "$5" != - ] && echo "tls-crypt-v2-server $5"
        printf '<peer>\nname node-s\npubkey %s\n' "$(pub s)"
        [ "$7" != - ] && echo "remote $7 $PORT"
        echo "$6"; echo "</peer>"
    } > "$1"
    chmod 600 "$1"
}

ping_t() { ip netns exec "$(ns $1)" ping -c"${3:-1}" -W2 -i0.3 "$2" >/dev/null 2>&1; }

wait_ping() { # <node> <addr> <what>
    local t=$SECONDS
    until ping_t "$1" "$2"; do
        [ $((SECONDS - t)) -ge "$TIMEOUT" ] && fail "$3"
        sleep 1
    done
}

wait_log() { # <file> <text> <count> <what>
    local t=$SECONDS
    until [ "$(grep -c "$2" "$1" || true)" -ge "$3" ]; do
        [ $((SECONDS - t)) -ge "$TIMEOUT" ] && fail "$4"
        sleep 1
    done
}

ups() { grep -Ec "peer [0-9]+ .* is up" "$TMP/$1.log" || true; }

start() { # <name> <netns node> <conf>
    ip netns exec "$(ns $2)" "$UVPN" --config "$3" >>"$TMP/$1.log" 2>&1 &
    PID[$1]=$!
}

# B, C and D, and S's sessions, as they were
check_others() { # <what> <b> <c> <d>
    for n in b c d; do
        ping_t $n "$(vpn s)" 3 || fail "$n lost its tunnel ($1)"
    done
    [ "$(ups b)" = "$2" ] && [ "$(ups c)" = "$3" ] && [ "$(ups d)" = "$4" ] \
        || fail "a node reconnected ($1)"
    if [ "$(grep -c "superseded" "$TMP/s.log")" != "$SUPERSEDED" ]; then
        fail "a session was superseded ($1)"
    fi
}

run_proto() {
    local proto=$1 a b c d s_up
    for n in s $NODES i1 i2; do : > "$TMP/$n.log"; done
    echo "[peer-tc2] === $proto ==="

    echo "[peer-tc2] --- phase 1: dialing in, dialed, simultaneous open, tls-crypt ---"
    write_s "$proto"
    write_node "$TMP/a.conf" "$proto" "$(vpn a)" "$(cat "$TMP/a.id")" \
        "$TMP/a.srv" "tls-crypt-v2 $TMP/a-s.key" "$(s_addr a)"
    write_node "$TMP/b.conf" "$proto" "$(vpn b)" "$(cat "$TMP/b.id")" \
        "$TMP/b.srv" "tls-crypt-v2 $TMP/b-s.key" -
    write_node "$TMP/c.conf" "$proto" "$(vpn c)" \
        "$(printf 'cert %s\nkey %s' "$CERTS_DIR/nodeC.crt" "$CERTS_DIR/nodeC.key")" \
        "$TMP/c.srv" "$(printf '<tls-crypt-v2>\n%s\n</tls-crypt-v2>' "$(cat "$TMP/c-s.key")")" \
        "$(s_addr c)"
    write_node "$TMP/d.conf" "$proto" "$(vpn d)" "$(cat "$TMP/d.id")" - \
        "tls-crypt $(cat "$TMP/d.tc")" "$(s_addr d)"
    for n in $NODES; do start $n $n "$TMP/$n.conf"; done
    start s s "$TMP/s.conf"
    for n in $NODES; do
        wait_ping $n "$(vpn s)" "$n never connected"
        wait_ping s "$(vpn $n)" "S cannot reach $n"
    done
    if [ "$proto" = udp ]; then
        [ "$(cat "$TMP/s.log" "$TMP/c.log" | grep -c 'becoming responder')" = 1 ] \
            || fail "not exactly one side of S and C became the responder"
    fi
    # over TCP both of S and C connect, and the redundant sessions
    # settle within seconds, as with tls-crypt
    sleep 5
    [ "$(ups a)" = 1 ] && [ "$(ups b)" = 1 ] && [ "$(ups d)" = 1 ] \
        || fail "a node came up more than once"
    echo "[peer-tc2] A, B, C and D are up."

    echo "[peer-tc2] --- phase 2: impostors are rejected ---"
    b=$(ups b); c=$(ups c); d=$(ups d); a=$(ups a); s_up=$(ups s)
    SUPERSEDED=$(grep -c "superseded" "$TMP/s.log" || true)
    # X: unknown to S, with a key S's server key made for it
    write_node "$TMP/i1.conf" "$proto" "$(vpn i)" "$(cat "$TMP/x.id")" \
        "$TMP/x.srv" "tls-crypt-v2 $TMP/x-s.key" "$(s_addr a)" tun1 "$IMP_PORT"
    start i1 a "$TMP/i1.conf"
    sleep 8
    [ "$(ups i1)" = 0 ] || fail "S took X, which it does not know"
    stop "${PID[i1]}"; unset 'PID[i1]'
    # B's identity, with A's key and server key: its WKc names A
    write_node "$TMP/i2.conf" "$proto" "$(vpn i)" "$(cat "$TMP/b.id")" \
        "$TMP/a.srv" "tls-crypt-v2 $TMP/a-s.key" "$(s_addr a)" tun1 "$IMP_PORT"
    start i2 a "$TMP/i2.conf"
    wait_log "$TMP/s.log" "not the <peer> its tls-crypt-v2 key names" 1 \
        "S did not reject B's identity under A's key"
    stop "${PID[i2]}"; unset 'PID[i2]'
    [ "$(ups i2)" = 0 ] || fail "the impostor came up"
    [ "$(ups s)" = "$s_up" ] || fail "S brought up a session for an impostor"
    check_others "impostors" "$b" "$c" "$d"
    ping_t a "$(vpn s)" 3 || fail "A lost its tunnel (impostors)"
    [ "$(ups a)" = "$a" ] || fail "A reconnected (impostors)"
    echo "[peer-tc2] impostors rejected; the others untouched."

    echo "[peer-tc2] --- phase 3: S drops node-a ---"
    write_s "$proto" no-a
    kill -HUP "${PID[s]}"
    wait_log "$TMP/s.log" "<peer> revoked" 1 "S did not revoke A"
    sleep 6
    if ping_t a "$(vpn s)"; then fail "A reached S once dropped"; fi
    [ "$(grep -c "<peer> revoked" "$TMP/s.log")" = 1 ] || fail "S revoked more than A"
    check_others "reload" "$b" "$c" "$d"
    write_s "$proto"
    kill -HUP "${PID[s]}"
    wait_ping a "$(vpn s)" "A never came back once restored"
    check_others "restore" "$b" "$c" "$d"
    echo "[peer-tc2] A dropped and restored; the others untouched."
    stop_all
}

for p in "${@:-udp tcp}"; do
    for proto in $p; do run_proto "$proto"; done
done
