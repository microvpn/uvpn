#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# ci/build.sh — build libdco and uvpn the way CI does, warnings as errors
#
# Usage:  ci/build.sh    ../libdco/build, then build/
#
# LIBDCO_DIR is the libdco checkout (default ../libdco); CC picks the
# native compiler.
#
# Copyright (C) 2026 Clavenza Srl
# Author: Antonio Quartulli <antonio@clavenza.it>

set -eu

cd "$(dirname "$0")/.."
LIBDCO_DIR=$(cd "${LIBDCO_DIR:-../libdco}" && pwd)

meson setup "$LIBDCO_DIR/build" "$LIBDCO_DIR" --werror
meson compile -C "$LIBDCO_DIR/build"
PKG_CONFIG_PATH="$LIBDCO_DIR/build/meson-uninstalled" \
    meson setup build --werror
meson compile -C build
