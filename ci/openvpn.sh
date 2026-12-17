#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# ci/openvpn.sh — build the stock OpenVPN-compatible reference binary the
# interop tests run against (release 2.7.0 or later) into PREFIX, unless
# it is there already (restored from a cache).
#
# Usage:  ci/openvpn.sh PREFIX     ->  PREFIX/sbin/openvpn
#
# Copyright (C) 2026 Clavenza Srl
# Author: Antonio Quartulli <antonio@clavenza.it>

set -eu

VER=2.7.10
SHA256=0584613ade97a5ab67bf3e7b99feaaf6a70d50f8a2600a66cc32ed2458d64d63

PREFIX=$1
if [ -x "$PREFIX/sbin/openvpn" ]; then
    "$PREFIX/sbin/openvpn" --version | head -1
    exit 0
fi

src=$(mktemp -d)
cd "$src"
curl -fsSL -o openvpn.tar.gz \
    "https://github.com/OpenVPN/openvpn/releases/download/v$VER/openvpn-$VER.tar.gz"
echo "$SHA256  openvpn.tar.gz" | sha256sum -c -
tar xzf openvpn.tar.gz
cd "openvpn-$VER"
# the tests need the data channel and tls-crypt only: no compression, no
# plugins, no kernel DCO (the runners have no ovpn module)
./configure --prefix="$PREFIX" --disable-lzo --disable-lz4 \
    --disable-plugin-auth-pam --disable-plugin-down-root --disable-dco
make -j"$(nproc)"
make install
cd /
rm -rf "$src"
"$PREFIX/sbin/openvpn" --version | head -1
