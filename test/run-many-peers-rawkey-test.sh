#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-many-peers-rawkey-test.sh — run-many-peers-test.sh with trust mode "peer"
UVPN_MANY_PEERS_AUTH=peer exec bash "$(dirname "$0")/run-many-peers-test.sh" "$@"
