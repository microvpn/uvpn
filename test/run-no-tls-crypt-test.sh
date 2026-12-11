#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-no-tls-crypt-test.sh — run-server-interop-test.sh against a server
# without tls-crypt.
exec env UVPN_NO_TLS_CRYPT=1 bash "$(dirname "$0")/run-server-interop-test.sh" "$@"
