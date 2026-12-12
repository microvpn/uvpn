#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-many-peers-fp-test.sh — run-many-peers-test.sh with trust mode "fingerprint"
UVPN_MANY_PEERS_AUTH=fingerprint exec bash "$(dirname "$0")/run-many-peers-test.sh" "$@"
