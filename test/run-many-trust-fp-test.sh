#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-many-trust-fp-test.sh — run-many-trust-test.sh with peer-fingerprints
UVPN_MANY_TRUST_AUTH=fingerprint exec bash "$(dirname "$0")/run-many-trust-test.sh" "$@"
