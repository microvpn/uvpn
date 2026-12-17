#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-authpending-test.sh — off-band MFA (pending auth) vs stock OpenVPN
#
# uvpn (pulling) connects to a stock openvpn --server whose auth verify script
# DEFERS the decision (exit 2) and requests pending authentication, exactly
# as the canonical sample/sample-scripts/totpauth.py does:
#   - webauth: write auth_pending_file "<t>\nwebauth\nWEB_AUTH:external:<url>",
#     a backgrounded completer writes 1/0 to auth_control_file after a delay
#     (simulating the user finishing in a browser).
#   - crtext:  write "<t>\ncrtext\nCR_TEXT:E,R:<challenge>"; the --client-crresponse
#     script reads the client's CR_RESPONSE (base64) and decides.
#
# Phases:
#   1. webauth success with a >30s delay: uvpn must surface the URL, NOT be
#      reaped at the normal 30s handshake timeout (the server's timeout
#      extends it), and connect once auth completes.
#   2. crtext success: uvpn surfaces the challenge, the code is fed on stdin,
#      uvpn sends CR_RESPONSE, the tunnel comes up.
#   3. crtext failure: wrong code -> AUTH_FAILED, no data plane.
#   4. timeout: the server never completes -> uvpn reaps at the server's
#      (short) pending timeout with an "off-band auth timed out" message.
#   5. crtext with stdin at its end, as under a service manager: uvpn waits
#      for an answer from elsewhere, and must not spin on a stdin that
#      always reads as ready.
#   6. crtext with stdin a FIFO that reads as ended before the code is
#      written to it: an end-of-file is not final there, uvpn must still
#      take the code.
#   7. started with stdin and stderr closed: what uvpn opens first must not
#      get their numbers, to be read as stdin and written the log. The
#      session comes up as usual.
#
# Runs UNPRIVILEGED (unshare -r -m -n) under LIBDCO_BACKEND=userspace with a
# stock --server --disable-dco (so it works without the kernel module).
# Usage:  LIBDCO_BACKEND=userspace bash test/run-authpending-test.sh

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[mfa] ERROR: cannot create user namespaces"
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

SRV_NS="uvpn-mfasrv"
CLI_NS="uvpn-mfacli"
VPN_PORT=1194

SRV_TRANSPORT=192.168.94.1
CLI_TRANSPORT=192.168.94.2
SRV_VPN=10.94.0.1

SRV_LOG="/tmp/uvpn-mfa-srv-$$.log"
CLI_LOG="/tmp/uvpn-mfa-cli-$$.log"
VERIFY="/tmp/uvpn-mfa-verify-$$.sh"
MODE_FILE="/tmp/uvpn-mfa-mode-$$"
CREDS="/tmp/uvpn-mfa-creds-$$"
TMPDIR_SRV="/tmp/uvpn-mfa-tmp-$$"
SRV_PID=""
CLI_PID=""

cleanup() {
    local rc=$?
    [ -n "$CLI_PID" ] && kill "$CLI_PID" 2>/dev/null || true
    [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null || true
    sleep 0.3
    ip netns del "$SRV_NS" 2>/dev/null || true
    ip netns del "$CLI_NS" 2>/dev/null || true
    if [ $rc -eq 0 ]; then
        echo "[mfa] ✓ PASSED"
    else
        echo "[mfa] ✗ FAILED (exit code $rc)"
        echo; echo "=== server log (tail) ==="; tail -25 "$SRV_LOG" 2>/dev/null || true
        echo; echo "=== uvpn log (tail) ==="; tail -25 "$CLI_LOG" 2>/dev/null || true
    fi
    rm -rf "$SRV_LOG" "$CLI_LOG" "$VERIFY" "$MODE_FILE" "$CREDS" "$CREDS.code" \
        "$CREDS.fifo" "$TMPDIR_SRV"
    exit $rc
}
trap cleanup EXIT

check_prereqs() {
    [ -x "$UVPN" ] || { echo "[mfa] ERROR: $UVPN not found"; exit 1; }
    [ -n "$OPENVPN_BIN" ] || { echo "[mfa] ERROR: no stock OpenVPN >= 2.7.0"; exit 1; }
    [ -c /dev/net/tun ] || { echo "[mfa] ERROR: /dev/net/tun missing"; exit 1; }
    [ -f "$CERTS_DIR/nodeA.crt" ] || bash "$SCRIPT_DIR/gen-certs.sh"
}

# One script serves both the deferred verify and the crresponse handler; it
# reads the current phase from $MODE_FILE so phases need only a client restart.
write_verify() {
    cat > "$VERIFY" <<EOF
#!/bin/bash
mode="\$(cat "$MODE_FILE" 2>/dev/null)"
url="WEB_AUTH:external:https://example.test/login?session=abc123"
case "\$script_type" in
  user-pass-verify)
    case "\$mode" in
      webauth-slow)
        printf '60\nwebauth\n%s' "\$url" > "\$auth_pending_file"
        ( sleep 33; printf 1 > "\$auth_control_file" ) >/dev/null 2>&1 &
        exit 2 ;;
      webauth-fast)
        printf '60\nwebauth\n%s' "\$url" > "\$auth_pending_file"
        ( sleep 2; printf 1 > "\$auth_control_file" ) >/dev/null 2>&1 &
        exit 2 ;;
      webauth-timeout)
        printf '10\nwebauth\n%s' "\$url" > "\$auth_pending_file"
        exit 2 ;;
      crtext*)
        printf '60\ncrtext\nCR_TEXT:E,R:Enter your code:' > "\$auth_pending_file"
        exit 2 ;;
      *) exit 1 ;;
    esac ;;
  client-crresponse)
    resp="\$(base64 -d "\$1" 2>/dev/null)"
    if [ "\$resp" = "1234" ]; then printf 1 > "\$auth_control_file"
    else printf 0 > "\$auth_control_file"; fi ;;
esac
EOF
    chmod +x "$VERIFY"
}

start_server() {
    mkdir -p "$TMPDIR_SRV"
    ip netns exec "$SRV_NS" "$OPENVPN_BIN" \
        --dev tun0 --dev-type tun \
        --proto udp --lport "$VPN_PORT" \
        --server 10.94.0.0 255.255.255.0 \
        --topology subnet --dh none \
        --cert "$CERTS_DIR/nodeB.crt" \
        --key  "$CERTS_DIR/nodeB.key" \
        --peer-fingerprint "$(sed 's/^SHA256://' "$CERTS_DIR/nodeA.fp")" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --data-ciphers AES-256-GCM \
        --auth-user-pass-verify "$VERIFY" via-file \
        --client-crresponse "$VERIFY" \
        --tmp-dir "$TMPDIR_SRV" \
        --script-security 3 \
        --keepalive 2 30 \
        --reneg-sec 0 \
        --disable-dco \
        --verb 3 \
        >>"$SRV_LOG" 2>&1 &
    SRV_PID=$!
}

# start_client <stdin-source>: a file, or "closed" for neither stdin nor
# stderr (so no log either: uvpn writes it to stderr)
start_client() {
    local stdin=$1
    : > "$CLI_LOG"
    printf 'testuser\ntestpass\n' > "$CREDS"
    (
        if [ "$stdin" = closed ]; then
            exec <&- 2>&-
        else
            exec <"$stdin" 2>&1
        fi
        exec ip netns exec "$CLI_NS" "$UVPN" \
            --port "$VPN_PORT" --dev tun0 \
            --remote "$SRV_TRANSPORT" "$VPN_PORT" \
            --auth-user-pass "$CREDS" \
            --tls-crypt "$CERTS_DIR/tc.key" \
            --cert "$CERTS_DIR/nodeA.crt" \
            --key "$CERTS_DIR/nodeA.key" \
            --peer-fingerprint "$(cat "$CERTS_DIR/nodeB.fp")" \
            --keepalive 2 30 --reneg-sec 0
    ) >>"$CLI_LOG" &
    CLI_PID=$!
}

wait_log() {  # <pattern> <timeout-secs>
    local pat=$1 deadline=$(( $(date +%s) + $2 ))
    while [ "$(date +%s)" -lt "$deadline" ]; do
        grep -q "$pat" "$CLI_LOG" && return 0
        sleep 1
    done
    return 1
}
wait_ping() {  # <timeout-secs>
    local deadline=$(( $(date +%s) + $1 ))
    while [ "$(date +%s)" -lt "$deadline" ]; do
        ip netns exec "$CLI_NS" ping -c1 -W1 "$SRV_VPN" >/dev/null 2>&1 && return 0
        sleep 1
    done
    return 1
}
# CPU time uvpn has used so far, in clock ticks
cpu_ticks() { awk '{ print $14 + $15 }' "/proc/$CLI_PID/stat"; }
stop_client() { [ -n "$CLI_PID" ] && kill "$CLI_PID" 2>/dev/null || true; wait "$CLI_PID" 2>/dev/null || true; CLI_PID=""; }

echo "[mfa] Using $("$OPENVPN_BIN" --version | head -1 | awk '{print $1, $2}')"
check_prereqs
write_verify

ip netns add "$SRV_NS"; ip netns add "$CLI_NS"
ip link add vethS type veth peer name vethC
ip link set vethS netns "$SRV_NS"; ip link set vethC netns "$CLI_NS"
ip netns exec "$SRV_NS" ip addr add "$SRV_TRANSPORT/24" dev vethS
ip netns exec "$SRV_NS" ip link set vethS up; ip netns exec "$SRV_NS" ip link set lo up
ip netns exec "$CLI_NS" ip addr add "$CLI_TRANSPORT/24" dev vethC
ip netns exec "$CLI_NS" ip link set vethC up; ip netns exec "$CLI_NS" ip link set lo up

echo "[mfa] Starting openvpn --server (deferred auth + auth_pending)..."
start_server

# --- phase 1: webauth, completion after 33s (must survive the 30s timeout) -- #
echo "[mfa] Phase 1: webauth, slow completion (>30s)..."
echo webauth-slow > "$MODE_FILE"
start_client /dev/null
wait_log "off-band authentication required (.*s): WEB_AUTH:external:https://example.test" 15 \
    || { echo "[mfa] ERROR: URL not surfaced"; exit 1; }
echo "[mfa]   URL surfaced; waiting for completion (~33s)..."
wait_ping 55 || { echo "[mfa] ERROR: tunnel never came up after browser auth"; exit 1; }
[ "$(grep -c 'off-band auth timed out' "$CLI_LOG")" = 0 ] \
    || { echo "[mfa] ERROR: session was reaped during the wait (timeout not extended)"; exit 1; }
[ "$(grep -c ': connecting' "$CLI_LOG")" = 1 ] \
    || { echo "[mfa] ERROR: session reconnected during the wait (timeout not extended)"; exit 1; }
echo "[mfa]   Phase 1 OK: survived >30s, connected after browser auth."
stop_client

# --- phase 2: crtext, correct code on stdin --------------------------------- #
echo "[mfa] Phase 2: crtext, correct code..."
echo crtext-ok > "$MODE_FILE"
printf '1234\n' > "$CREDS.code"
start_client "$CREDS.code"
wait_log "off-band authentication required (.*s): CR_TEXT:E,R:Enter your code" 15 \
    || { echo "[mfa] ERROR: challenge not surfaced"; exit 1; }
wait_log "sent challenge response" 10 \
    || { echo "[mfa] ERROR: uvpn did not send CR_RESPONSE"; exit 1; }
wait_ping 20 || { echo "[mfa] ERROR: tunnel never came up after crtext"; exit 1; }
echo "[mfa]   Phase 2 OK: crtext response accepted, tunnel up."
stop_client

# --- phase 3: crtext, wrong code -> AUTH_FAILED ----------------------------- #
echo "[mfa] Phase 3: crtext, wrong code (must be rejected)..."
echo crtext-bad > "$MODE_FILE"
printf '9999\n' > "$CREDS.code"
start_client "$CREDS.code"
wait_log "server rejected authentication" 25 \
    || { echo "[mfa] ERROR: wrong code not rejected"; exit 1; }
ip netns exec "$CLI_NS" ping -c1 -W1 "$SRV_VPN" >/dev/null 2>&1 \
    && { echo "[mfa] ERROR: data plane exists despite rejection"; exit 1; }
echo "[mfa]   Phase 3 OK: wrong code rejected, no data plane."
stop_client

# --- phase 4: server never completes -> bounded timeout --------------------- #
echo "[mfa] Phase 4: webauth, server never completes (timeout)..."
echo webauth-timeout > "$MODE_FILE"
start_client /dev/null
wait_log "off-band authentication required (.*s): WEB_AUTH" 15 \
    || { echo "[mfa] ERROR: URL not surfaced"; exit 1; }
# The server pushes a 10s window here; the surfaced seconds must reflect it
# (clearly below the 60s bare default), proving timeout_secs flows to the op.
grep -qE "off-band authentication required \(([1-9]|1[0-9])s\): WEB_AUTH" "$CLI_LOG" \
    || { echo "[mfa] ERROR: server pending timeout (10s) not surfaced to auth_pending"; exit 1; }
wait_log "off-band auth timed out" 25 \
    || { echo "[mfa] ERROR: pending auth did not time out cleanly"; exit 1; }
echo "[mfa]   Phase 4 OK: pending auth timed out and reconnects."
stop_client

# --- phase 5: crtext, stdin at its end -> wait, do not spin ----------------- #
echo "[mfa] Phase 5: crtext, nobody to answer on stdin..."
echo crtext-idle > "$MODE_FILE"
start_client /dev/null
wait_log "off-band authentication required (.*s): CR_TEXT:E,R:Enter your code" 15 \
    || { echo "[mfa] ERROR: challenge not surfaced"; exit 1; }
ticks=$(cpu_ticks)
sleep 5
ticks=$(( $(cpu_ticks) - ticks ))
# a loop spinning on stdin uses all 5 seconds; waiting takes next to none
[ "$ticks" -lt "$(getconf CLK_TCK)" ] \
    || { echo "[mfa] ERROR: uvpn used $ticks ticks of CPU in 5s waiting for an answer"; exit 1; }
echo "[mfa]   Phase 5 OK: uvpn waits ($ticks ticks of CPU in 5s)."
stop_client

# --- phase 6: crtext, the code comes after an end-of-file on stdin ---------- #
echo "[mfa] Phase 6: crtext, the code written to a FIFO that had ended..."
echo crtext-ok > "$MODE_FILE"
rm -f "$CREDS.fifo"
mkfifo "$CREDS.fifo"
start_client "$CREDS.fifo"
: > "$CREDS.fifo"       # a writer that comes and goes: stdin reads as ended
wait_log "off-band authentication required (.*s): CR_TEXT:E,R:Enter your code" 15 \
    || { echo "[mfa] ERROR: challenge not surfaced"; exit 1; }
sleep 3                 # uvpn has read the end-of-file by now
printf '1234\n' > "$CREDS.fifo"
wait_log "sent challenge response" 10 \
    || { echo "[mfa] ERROR: uvpn did not take the code after the end-of-file"; exit 1; }
wait_ping 20 || { echo "[mfa] ERROR: tunnel never came up after crtext"; exit 1; }
echo "[mfa]   Phase 6 OK: code taken after an end-of-file, tunnel up."
stop_client

# --- phase 7: started with stdin and stderr closed -------------------------- #
echo "[mfa] Phase 7: webauth, started with stdin and stderr closed..."
echo webauth-fast > "$MODE_FILE"
start_client closed
wait_ping 30 || { echo "[mfa] ERROR: no tunnel when started without stdin and stderr"; exit 1; }
for fd in 0 2; do
    [ "$(readlink "/proc/$CLI_PID/fd/$fd")" = /dev/null ] \
        || { echo "[mfa] ERROR: descriptor $fd is $(readlink "/proc/$CLI_PID/fd/$fd"), not /dev/null"; exit 1; }
done
ticks=$(cpu_ticks)
sleep 3
ticks=$(( $(cpu_ticks) - ticks ))
[ "$ticks" -lt "$(getconf CLK_TCK)" ] \
    || { echo "[mfa] ERROR: uvpn used $ticks ticks of CPU in 3s"; exit 1; }
ip netns exec "$CLI_NS" ping -c1 -W2 "$SRV_VPN" >/dev/null 2>&1 \
    || { echo "[mfa] ERROR: the tunnel did not last"; exit 1; }
echo "[mfa]   Phase 7 OK: tunnel up without stdin and stderr."
stop_client
