# uvpn

> [!WARNING]
> uvpn is under active development and **not yet ready for production use**.
> Its configuration, behaviour and wire features may change without notice.

> [!IMPORTANT]
> uvpn uses **post-quantum key exchange**: TLS 1.3 with the hybrid ML-KEM
> groups `X25519MLKEM768` or `SecP384r1MLKEM1024`. A classical group, such as
> X25519 for a server without ML-KEM, is offered only when `tls-groups` lists
> it, which a server's own settings can do for that server alone; uvpn logs a
> warning when a session uses one. A server without ML-KEM does not answer,
> and uvpn's log then suggests `tls-groups X25519MLKEM768:X25519`. Data-channel keys always
> come from the TLS keying-material exporter (EKM); peers without EKM are
> refused as well.

uvpn is a minimal, mesh-capable OpenVPN-compatible VPN daemon. It runs the
control channel (TLS handshake, key exchange, renegotiation) in userspace and
hands the data channel to [libdco](https://github.com/clavenza/libdco): the
Linux `ovpn` kernel module where available, the
[ovpn-dco-win](https://github.com/OpenVPN/ovpn-dco-win) driver on Windows, or
libdco's userspace data plane elsewhere.

## Features

- **Mesh**: every node listens for its `<peer>`s and dials those it has an
  address for. Peers announce their VPN addresses in-band, so nodes share no
  routing configuration, and two nodes that dial each other at the same time
  are handled.
- **Client and mesh at once**: one instance can pull from OpenVPN-compatible
  servers and be a mesh node over the same interface.
- **Interoperability**: works with OpenVPN-compatible peers and servers;
  existing OpenVPN-compatible client configs are accepted, with unsupported
  options ignored. Interop is tested against release 2.7.0 and later of the
  reference OpenVPN-compatible implementation.
- **Multiple servers**: one instance can pull from several servers over a
  single interface, even when they assign the same peer-id, each with its own
  failover addresses and credentials.
- **Live reload**: `SIGHUP` applies the changed servers, peers and
  credentials, leaving every unchanged connection untouched.
- UDP and TCP transports; IPv4, IPv6, dual stack and IPv6-only.
- **Authentication**: X.509 certificates verified against a CA or pinned
  fingerprints, raw Ed25519 keys, tls-crypt (tls-crypt-v2 client keys toward
  a server), username/password with
  auth-token renewal, and deferred (web / challenge-response) authentication.
- Pushed addresses and routes, per-family `redirect-gateway`.
- **Windows**: runs natively over the ovpn-dco-win driver, over UDP (see
  [Windows](#windows)).
- Managed-tun mode (`tun-fd`) for embedders that create the tun device
  themselves, such as Android.
- **Post-quantum key exchange by default**: TLS 1.3 with the hybrid ML-KEM
  groups `X25519MLKEM768` or `SecP384r1MLKEM1024`; a classical group only when
  `tls-groups` lists it, per server, with a warning.
  Data keys always come from the TLS keying-material exporter (EKM).
- OpenSSL 3.5 or later (default) or wolfSSL 5.9.4 or later as the TLS and
  crypto backend.

## Building

Build libdco first, then point pkg-config at it (or install it):

```sh
ninja -C ../libdco/build
PKG_CONFIG_PATH=$PWD/../libdco/build/meson-uninstalled meson setup build
ninja -C build
```

Dependencies: meson, ninja, libdco and OpenSSL 3.5 or later (`libssl`,
`libcrypto`), which provides ML-KEM.

To use wolfSSL (5.9.4 or later) instead, configure it with
`--enable-openvpn --enable-aesctr --enable-curve25519 --enable-mlkem`, plus
`--enable-ed25519 --enable-certgen` for raw-key authentication and
`--enable-aesni --enable-intelasm` (or `--enable-armasm`) for hardware AES,
then:

```sh
meson setup build-wolf -Dcrypto=wolfssl
```

## Quick start

uvpn takes options on the command line (`--opt args`) or one per line in a
config file (`--config FILE`). A tls-crypt key is always required. Generate
keys with `uvpn --genkey` (an Ed25519 keypair) and `uvpn --genkey-tls-crypt`
(a tls-crypt key).

A client of an OpenVPN-compatible server is a stock client config. Its
`remote` lines (or `<connection>` blocks) are the server's failover
addresses, tried in order:

```
client
remote vpn.example.com 1194 udp
remote vpn2.example.com 443 tcp
<ca> ... </ca>
<cert> ... </cert>
<key> ... </key>
<tls-crypt> ... </tls-crypt>
```

A two-node mesh with raw keys, node A (node B mirrors it, without the
`remote`, as A dials it). Mesh peers are only ever `<peer>` blocks:

```
dev uvpn0
port 1194
ifconfig 10.10.0.1
keepalive 10 60
privkey <A's privkey>
pubkey <A's pubkey>
<peer>
name node-B
pubkey <B's pubkey>
remote 192.0.2.2 1194
</peer>
tls-crypt <tls-crypt key>
```

Both at once: add the client's `remote` lines and `<ca>`, `<cert>` and
`<key>` to the mesh config. The server and the mesh share the tls-crypt
key; a server with credentials of its own, and any further server, goes in
a `<pull>` block. A block takes the global options it omits, except
`auth-user-pass`, which a `<pull>` sends only when it has its own:

```
<pull>
name office
remote office.example.com 1194
<ca> ... </ca>
<cert> ... </cert>
<key> ... </key>
<tls-crypt> ... </tls-crypt>
auth-user-pass /etc/uvpn/office.pass
</pull>
```

A `<peer>` names X.509 nodes by `peer-fingerprint` instead of `pubkey`.

Run it with `CAP_NET_ADMIN`, e.g. `sudo uvpn --config node-a.conf`. `SIGHUP`
re-reads the config: servers and peers that were added, removed or changed
in any way (addresses, credentials, inherited global options) are
reconnected, the others are left untouched, and a config that fails to load
keeps everything running as it was. The interface, listening port and
protocol, static addresses and raw key need a restart. `SIGTERM` shuts down cleanly. Started
without a valid configuration, `uvpn` prints the full option list.

Set `LIBDCO_BACKEND=userspace` to run the data plane in userspace instead of
the kernel module.

## Windows

uvpn builds with MSVC (only) and runs over the
[ovpn-dco-win](https://github.com/OpenVPN/ovpn-dco-win) driver. It needs a
driver with the multisocket ioctls, which are not in a released driver yet.

Build libdco and uvpn with meson from a Developer Command Prompt (or pass
`--vsenv`), with OpenSSL 3.5 or later for Windows, e.g. from vcpkg
(`openssl:x64-windows`), and pkg-config pointed at libdco and OpenSSL:

```sh
meson setup build --vsenv
ninja -C build
```

Run `uvpn.exe --config node.conf` from an elevated prompt. uvpn does not
create an adapter: it opens an existing ovpn-dco adapter, the one `dev`
names (friendly name or GUID) or, without `dev`, the first one no other
process is using, so leave `dev uvpn0` out of a config written for Linux.
Addresses and routes are set on the adapter through the IP Helper API, and
cleared when it is next opened. Pushed DNS and `redirect-gateway` are logged
and ignored, unless uvpn runs under uvpn-service, which applies them (see
[docs/PRIVSEP.md](docs/PRIVSEP.md)) and, when all traffic goes through the
tunnel and its DNS is for all names, blocks DNS outside the tunnel; with
`block-outside-dns` also without a full tunnel. Ctrl+C stops uvpn.

Not on Windows yet: TCP transports, `SIGHUP` reloads, managed-tun mode and
the userspace backend.

## Testing

`meson test -C build --suite unit` runs the unit tests (`test/unit/`): the
config parser, the link table and the per-session trust, without a network.

`test/` holds 27 end-to-end tests that run unprivileged in user and network
namespaces; `bash test/run-all.sh` runs each on both data-plane backends. The
interop tests need an OpenVPN-compatible reference binary, release 2.7.0 or
later. Kernel-backend runs need an `ovpn` module that accepts
namespace-local `CAP_NET_ADMIN`. The suite runs on Linux only; Windows has
been tested by hand, in a mesh of Windows and Linux nodes.

## Documentation

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) describes the design: roles,
the control-channel pipeline, the data plane, mesh and multi-server modes,
and rekeying.

## License

uvpn is developed and owned by Clavenza Srl and licensed under the
[Mozilla Public License 2.0](COPYING) (see [LICENSING.md](LICENSING.md)).
Contributions are accepted under the [Contributor License Agreement](CLA.md).
