#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-failover-peer-test.sh — run-failover-test.sh with the remotes in a
# <peer> block, in a config file with CRLF line ends.
exec env UVPN_FAILOVER_PEER=1 bash "$(dirname "$0")/run-failover-test.sh" "$@"
