#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-all.sh — the full uvpn test matrix, CI entry point
#
# Runs the unit tests, then every integration test against both libdco
# data-plane backends (kernel DCO and userspace/udco).  With
# UVPN_BIN/LIBDCO_BUILD pointing at
# a wolfSSL build (and LD_LIBRARY_PATH at the wolfSSL lib), the same matrix
# covers that crypto backend — see CLAUDE.md.
#
# Exit code: 0 only if every test passes.  ~15 minutes per backend.
#
# Usage:  bash test/run-all.sh [test...]
#         UVPN_BIN=... LIBDCO_BUILD=... [UNIT_BUILD=...] bash test/run-all.sh
#
# Named tests run instead of all of them.  The environment narrows it too:
#   BACKENDS="userspace"  the backends to run on (default: kernel userspace)
#   SHARD=2/4             every 4th test from the 2nd on (for parallel jobs)
#   SKIP_UNIT=1           no unit tests (already run elsewhere)
#   UVPN_ROOT_NS=1        run as real root: each test gets its mount and
#                         network namespace from here, and no user
#                         namespace.  For a kernel whose ovpn module wants
#                         CAP_NET_ADMIN in the initial user namespace for
#                         its netlink commands, as mainline's does: there
#                         the tests' own "unshare -r" makes every
#                         ldco_new_peer() fail with EPERM.
#   UVPN_CI=1             a test that skips itself or a check (a tool or
#                         crypto feature missing; "] SKIP" in its log)
#                         fails: in CI that means a broken setup

set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

# Under pipefail, "cmd | grep -q PATTERN" fails now and then although grep
# matched: grep exits at the match, and the producer, still writing, dies
# of SIGPIPE.  Where a match means failure, the check passes instead.
# Without -q grep reads to the end, so the scripts use "grep PATTERN
# >/dev/null".
quiet=$(grep -nE '(^|[^|])\|[[:space:]]*grep([[:space:]]+-[a-zA-Z]+)*[[:space:]]+(-[a-zA-Z]*q|--quiet|--silent)' \
            "$SCRIPT_DIR"/*.sh | grep -vE '^[^:]+:[0-9]+:[[:space:]]*#')
if [ -n "$quiet" ]; then
    echo "run-all.sh: a script pipes into grep -q; use grep ... >/dev/null:" >&2
    echo "$quiet" >&2
    exit 1
fi

TESTS=(
    run-test
    run-tcp-test
    run-interop-test
    run-tcp-interop-test
    run-server-interop-test
    run-tls-crypt-v2-test
    run-multi-server-test
    run-resolve-test
    run-multi-cred-test
    run-dynamic-test
    run-dynamic-trust-test
    run-standby-test
    run-peer-tls-crypt-test
    run-simopen-test
    run-spoof-test
    run-ipv6-test
    run-stock-config-test
    run-reorder-test
    run-rekey-loss-test
    run-managed-tun-test
    run-managed-mesh-test
    run-embed-test
    run-auth-test
    run-authpending-test
    run-routed-subnet-test
    run-redirect-test
    run-remote-cert-tls-test
    run-rawkey-test
    run-rawkey-tcp-test
    run-rawkey-loss-test
    run-peer-test
    run-iroute-test
    run-mixed-test
    run-tlscrypt-b64-test
    run-auto-dev-test
    run-pq-test
)

[ $# -gt 0 ] && TESTS=("$@")
if [ -n "${SHARD:-}" ]; then
    k=${SHARD%/*} n=${SHARD#*/}
    case "$SHARD" in
    *[!0-9/]*|/*|*/|*/*/*) k=0 ;;
    */*) ;;
    *) k=0 ;;
    esac
    [ "$k" -ge 1 ] 2>/dev/null && [ "$k" -le "$n" ] \
        || { echo "run-all.sh: SHARD=$SHARD is not k/n with 1 <= k <= n" >&2; exit 2; }
    picked=()
    for i in "${!TESTS[@]}"; do
        [ $((i % n)) = $((k - 1)) ] && picked+=("${TESTS[$i]}")
    done
    TESTS=("${picked[@]}")
fi

fail=0

# unit tests first, from the build directory under test: UNIT_BUILD, else
# UVPN_BIN's, else ../build
if [ -n "${UVPN_BIN:-}" ]; then
    UNIT_BUILD="${UNIT_BUILD:-$(dirname "$UVPN_BIN")}"
fi
UNIT_BUILD="${UNIT_BUILD:-$SCRIPT_DIR/../build}"
if [ "${SKIP_UNIT:-0}" != 1 ]; then
    printf "%-26s %-12s " "unit" "(meson):"
    log="/tmp/uvpn-runall-unit.log"
    if meson test -C "$UNIT_BUILD" --suite unit >"$log" 2>&1; then
        echo PASS
        rm -f "$log"
    else
        echo "FAIL (log: $log)"
        fail=1
    fi
fi

for backend in ${BACKENDS:-kernel userspace}; do
    if [ "$backend" = userspace ]; then
        export LIBDCO_BACKEND=userspace
    else
        unset LIBDCO_BACKEND
    fi
    for t in "${TESTS[@]}"; do
        printf "%-26s %-12s " "$t" "($backend):"
        log="/tmp/uvpn-runall-$backend-$t.log"
        start=$SECONDS
        # UVPN_TEST_UNSHARED tells a test it is in its namespaces already
        if [ "${UVPN_ROOT_NS:-0}" = 1 ]; then
            run=(env UVPN_TEST_UNSHARED=1 unshare -m -n bash)
        else
            run=(bash)
        fi
        if "${run[@]}" "$SCRIPT_DIR/$t.sh" >"$log" 2>&1; then
            if [ "${UVPN_CI:-0}" = 1 ] && grep -q '\] SKIP' "$log"; then
                echo "FAIL, skipped (log: $log)"
                fail=1
            else
                echo "PASS ($((SECONDS - start))s)"
                rm -f "$log"
            fi
        else
            echo "FAIL (log: $log)"
            fail=1
        fi
    done
done

[ "$fail" = 0 ] && echo "ALL PASS" || echo "FAILURES — see logs"
exit $fail
