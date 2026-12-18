#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# ci/deps.sh — install what a CI job needs on Debian (trixie: OpenSSL 3.5)
#
# Usage:  ci/deps.sh build|e2e|windows
#   build    compile libdco and uvpn, run the unit tests and cppcheck
#   e2e      the above but cppcheck, the end-to-end tests' tools and what
#            the reference OpenVPN build needs
#   windows  the mingw-w64 cross toolchain, and Perl for OpenSSL's build
#
# Copyright (C) 2026 Clavenza Srl
# Author: Antonio Quartulli <antonio@clavenza.it>

set -eu

pkgs="build-essential clang meson ninja-build pkgconf git ca-certificates
      curl zstd libssl-dev libnl-3-dev libnl-genl-3-dev"
case "${1:-}" in
build)
    pkgs="$pkgs cppcheck"
    ;;
e2e)
    pkgs="$pkgs iproute2 iputils-ping procps psmisc python3 iperf3 xxd
          openssl libcap-ng-dev python3-cryptography"
    ;;
windows)
    pkgs="$pkgs gcc-mingw-w64-x86-64 perl make"
    ;;
*)
    echo "usage: $0 build|e2e|windows" >&2
    exit 2
    ;;
esac

export DEBIAN_FRONTEND=noninteractive
# libdco's kernel backend needs linux/ovpn.h (Linux 6.16): newer headers
# than trixie's come from its backports
echo "deb http://deb.debian.org/debian trixie-backports main" \
    > /etc/apt/sources.list.d/trixie-backports.list
apt-get update -q
# shellcheck disable=SC2086 # a list of names
apt-get install -y -q --no-install-recommends $pkgs
[ "$1" = windows ] ||
    apt-get install -y -q --no-install-recommends -t trixie-backports linux-libc-dev
