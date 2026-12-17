#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# ci/openssl-mingw.sh — build OpenSSL for mingw-w64 (static, x86_64) into
# PREFIX for the Windows cross build, unless it is there already
# (restored from a cache).  Debian packages no OpenSSL for mingw.
#
# Usage:  ci/openssl-mingw.sh PREFIX  ->  PREFIX/lib/pkgconfig/lib{ssl,crypto}.pc
#
# Copyright (C) 2026 Clavenza Srl
# Author: Antonio Quartulli <antonio@clavenza.it>

set -eu

VER=3.5.10
SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03

PREFIX=$1
if [ -f "$PREFIX/lib/pkgconfig/libcrypto.pc" ]; then
    echo "OpenSSL for mingw-w64 in $PREFIX"
    exit 0
fi

src=$(mktemp -d)
cd "$src"
curl -fsSL -o openssl.tar.gz \
    "https://github.com/openssl/openssl/releases/download/openssl-$VER/openssl-$VER.tar.gz"
echo "$SHA256  openssl.tar.gz" | sha256sum -c -
tar xzf openssl.tar.gz
cd "openssl-$VER"
# static: no Windows certificate store (CAPI engine, winstore loader),
# which would need crypt32 on every link that pkg-config does not name
./Configure mingw64 --cross-compile-prefix=x86_64-w64-mingw32- \
    --prefix="$PREFIX" --libdir=lib no-shared no-tests no-docs \
    no-capieng no-winstore
make -j"$(nproc)" build_sw
make install_sw
cd /
rm -rf "$src"
echo "OpenSSL $VER for mingw-w64 in $PREFIX"
