# SPDX-License-Identifier: MPL-2.0
# lib-openvpn.sh — shared helpers for the OpenVPN interop tests
#
# Sourced by run-interop-test.sh / run-server-interop-test.sh /
# run-multi-server-test.sh.  The interop tests MUST validate uvpn
# against stock OpenVPN 2.7.0 and up; these helpers locate such a binary
# and reject anything older.
#
# Default search order (each candidate skipped unless it is >= 2.7.0):
#   1. $OPENVPN_BIN, if set
#   2. the sibling development tree build (../openvpn/src/openvpn/openvpn)
#   3. "openvpn" from $PATH

OVPN_DEV_BIN="${OVPN_DEV_BIN:-/home/ordex/exp/openvpn_dev/openvpn/src/openvpn/openvpn}"

# openvpn_ge_270 <bin> — succeed iff <bin> reports OpenVPN >= 2.7.0
# (accepts release strings like "2.7.0" and git builds like "2.8_git").
openvpn_ge_270() {
    local line maj min
    # sed reads all of stdin; head -1 would let the producer die of SIGPIPE
    # (a failed pipeline under pipefail).
    line=$("$1" --version 2>/dev/null | sed -n 1p)
    maj=$(printf '%s\n' "$line" | sed -nE 's/^OpenVPN ([0-9]+)\.([0-9]+).*/\1/p')
    min=$(printf '%s\n' "$line" | sed -nE 's/^OpenVPN ([0-9]+)\.([0-9]+).*/\2/p')
    [ -n "$maj" ] && [ -n "$min" ] || return 1
    [ "$maj" -gt 2 ] || { [ "$maj" -eq 2 ] && [ "$min" -ge 7 ]; }
}

# openvpn_pick [preferred] — echo a stock OpenVPN >= 2.7.0 binary, or
# nothing (then the caller errors out).
#   - If @preferred is given (an explicit OPENVPN_BIN), honour it
#     strictly: use it only if it is >= 2.7.0, else fail — never
#     silently substitute a different binary for an explicit choice.
#   - Otherwise search the dev-tree build then $PATH, skipping any
#     candidate older than 2.7.0.
openvpn_pick() {
    local b
    if [ -n "${1:-}" ]; then
        [ -x "$1" ] && openvpn_ge_270 "$1" && { printf '%s\n' "$1"; return 0; }
        return 1
    fi
    for b in "$OVPN_DEV_BIN" "$(command -v openvpn 2>/dev/null || true)"; do
        [ -n "$b" ] && [ -x "$b" ] || continue
        if openvpn_ge_270 "$b"; then
            printf '%s\n' "$b"
            return 0
        fi
    done
    return 1
}
