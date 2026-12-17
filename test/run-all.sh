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
# Exit code: 0 only if every test passes.  ~15 minutes.
#
# Usage:  bash test/run-all.sh
#         UVPN_BIN=... LIBDCO_BUILD=... [UNIT_BUILD=...] bash test/run-all.sh

set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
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

fail=0

# unit tests first, from the build directory under test: UNIT_BUILD, else
# UVPN_BIN's, else ../build
if [ -n "${UVPN_BIN:-}" ]; then
    UNIT_BUILD="${UNIT_BUILD:-$(dirname "$UVPN_BIN")}"
fi
UNIT_BUILD="${UNIT_BUILD:-$SCRIPT_DIR/../build}"
printf "%-26s %-12s " "unit" "(meson):"
log="/tmp/uvpn-runall-unit.log"
if meson test -C "$UNIT_BUILD" --suite unit >"$log" 2>&1; then
    echo PASS
    rm -f "$log"
else
    echo "FAIL (log: $log)"
    fail=1
fi

for backend in kernel userspace; do
    if [ "$backend" = userspace ]; then
        export LIBDCO_BACKEND=userspace
    else
        unset LIBDCO_BACKEND
    fi
    for t in "${TESTS[@]}"; do
        printf "%-26s %-12s " "$t" "($backend):"
        log="/tmp/uvpn-runall-$backend-$t.log"
        if bash "$SCRIPT_DIR/$t.sh" >"$log" 2>&1; then
            echo PASS
            rm -f "$log"
        else
            echo "FAIL (log: $log)"
            fail=1
        fi
    done
done

[ "$fail" = 0 ] && echo "ALL PASS" || echo "FAILURES — see logs"
exit $fail
