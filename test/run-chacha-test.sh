#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-chacha-test.sh — the mesh and both interop tests on
# CHACHA20-POLY1305: between uvpn nodes, with a stock p2p peer, and with
# a stock server
set -e
d="$(dirname "$0")"
export UVPN_DATA_CIPHERS=CHACHA20-POLY1305
bash "$d/run-interop-test.sh" "$@"
bash "$d/run-server-interop-test.sh" "$@"
UVPN_DATA_CIPHERS=CHACHA20-POLY1305:AES-256-GCM bash "$d/run-test.sh" "$@"
