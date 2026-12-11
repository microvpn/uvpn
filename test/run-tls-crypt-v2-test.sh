#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-tls-crypt-v2-test.sh — run-server-interop-test.sh with a
# tls-crypt-v2 client key, including the check that the key opens no
# inbound session.
exec env UVPN_TLS_CRYPT_V2=1 bash "$(dirname "$0")/run-server-interop-test.sh" "$@"
