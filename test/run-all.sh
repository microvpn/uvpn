#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-all.sh — the full uvpn test matrix, CI entry point
#
# Runs every integration test against both libdco data-plane backends
# (kernel DCO and userspace/udco).  With UVPN_BIN/LIBDCO_BUILD pointing at
# a wolfSSL build (and LD_LIBRARY_PATH at the wolfSSL lib), the same matrix
# covers that crypto backend — see CLAUDE.md.
#
# Exit code: 0 only if every test passes.  ~15 minutes.
#
# Usage:  bash test/run-all.sh
#         UVPN_BIN=... LIBDCO_BUILD=... bash test/run-all.sh

set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TESTS=(
    run-test
    run-tcp-test
    run-interop-test
    run-tcp-interop-test
    run-server-interop-test
    run-tls-crypt-v2-test
    run-no-tls-crypt-test
    run-multi-server-test
    run-restart-test
    run-admission-test
    run-multi-cred-test
    run-failover-test
    run-failover-peer-test
    run-dynamic-test
    run-dynamic-trust-test
    run-simopen-test
    run-spoof-test
    run-ipv6-test
    run-stock-config-test
    run-reorder-test
    run-managed-tun-test
    run-auth-test
    run-authpending-test
    run-routed-subnet-test
    run-redirect-test
    run-remote-cert-tls-test
    run-rawkey-test
    run-many-trust-test
    run-many-trust-fp-test
    run-tlscrypt-b64-test
    run-auto-dev-test
    run-pq-test
)

fail=0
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
