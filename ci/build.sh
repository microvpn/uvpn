#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# ci/build.sh — build libdco and uvpn the way CI does, warnings as errors
#
# Usage:  ci/build.sh            native: ../libdco/build, then build/
#         ci/build.sh windows    mingw-w64 cross build (cross/mingw64.txt):
#                                ../libdco/build-windows, then build-windows/,
#                                with OpenSSL for mingw in $OPENSSL_MINGW
#
# LIBDCO_DIR is the libdco checkout (default ../libdco); CC picks the
# native compiler.  MESON_ARGS adds options to both native builds, e.g.
# MESON_ARGS="-Db_sanitize=address,undefined -Db_lundef=false".
#
# Copyright (C) 2026 Clavenza Srl
# Author: Antonio Quartulli <antonio@clavenza.it>

set -eu

cd "$(dirname "$0")/.."
LIBDCO_DIR=$(cd "${LIBDCO_DIR:-../libdco}" && pwd)

case "${1:-native}" in
native)
    # shellcheck disable=SC2086 # a list of options
    meson setup "$LIBDCO_DIR/build" "$LIBDCO_DIR" --werror ${MESON_ARGS:-}
    meson compile -C "$LIBDCO_DIR/build"
    PKG_CONFIG_PATH="$LIBDCO_DIR/build/meson-uninstalled${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}" \
        meson setup build --werror ${MESON_ARGS:-}
    meson compile -C build
    ;;
windows)
    : "${OPENSSL_MINGW:?OpenSSL for mingw-w64 (ci/openssl-mingw.sh PREFIX)}"
    cross="$PWD/cross/mingw64.txt"
    # only the mingw OpenSSL and the libdco build: no host .pc files
    export PKG_CONFIG_LIBDIR="$OPENSSL_MINGW/lib/pkgconfig"
    meson setup "$LIBDCO_DIR/build-windows" "$LIBDCO_DIR" --werror \
        --cross-file "$cross"
    meson compile -C "$LIBDCO_DIR/build-windows"
    PKG_CONFIG_PATH="$LIBDCO_DIR/build-windows/meson-uninstalled" \
        meson setup build-windows --werror --cross-file "$cross"
    meson compile -C build-windows
    ;;
*)
    echo "usage: $0 [windows]" >&2
    exit 2
    ;;
esac
