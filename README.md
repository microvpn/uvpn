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
Linux `ovpn` kernel module where available, or libdco's userspace data plane
elsewhere.

## Features

- **Mesh**: every node listens and connects to its configured `remote`s.
  Peers announce their VPN addresses in-band, so nodes share no routing
  configuration, and two nodes that dial each other at the same time are
  handled.
- **Interoperability**: works with OpenVPN-compatible peers and servers, as a
  peer-to-peer node or as a `pull` client of an OpenVPN-compatible server;
  existing OpenVPN-compatible client configs are accepted, with unsupported
  options ignored. Interop is tested against release 2.7.0 and later of the
  reference OpenVPN-compatible implementation.
- **Multiple servers**: one instance can pull from several servers over a
  single interface, each a `<peer>` block with its own settings, even when they
  assign the same peer-id, and servers can be added or removed at runtime with
  `SIGHUP`. A profile's own `remote` lines are alternatives for one server, as
  in stock.
- UDP and TCP transports; IPv4, IPv6, dual stack and IPv6-only.
- **Authentication**: X.509 certificates verified against a CA or pinned
  fingerprints, raw Ed25519 keys, tls-crypt (tls-crypt-v2 client keys toward
  a server), username/password with
  auth-token renewal, and deferred (web / challenge-response) authentication.
- Pushed addresses and routes, per-family `redirect-gateway`.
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
config file (`--config FILE`). A tls-crypt key is required; a server uvpn
pulls from that has none takes `no-tls-crypt` in its settings. Generate
keys with `uvpn --genkey` (an Ed25519 keypair) and `uvpn --genkey-tls-crypt`
(a tls-crypt key).

A two-node mesh with raw keys, node A (node B mirrors it):

```
dev uvpn0
port 1194
ifconfig 10.10.0.1
remote 192.0.2.2 1194
keepalive 10 60
privkey <A's privkey>
pubkey <A's pubkey>
<peer>
name node-B
pubkey <B's pubkey>
</peer>
tls-crypt <tls-crypt key>
```

A client of an OpenVPN-compatible server:

```
pull
remote vpn.example.com 1194
proto udp
<ca> ... </ca>
<cert> ... </cert>
<key> ... </key>
<tls-crypt> ... </tls-crypt>
```

Its `remote` lines, if there are several, are alternatives for one server,
tried in turn. To connect to another server at the same time, add it as a
`<peer>` block holding its own settings, inline or as a profile file of its
own:

```
<peer>
name lab
config lab.ovpn
</peer>
```

Run it with `CAP_NET_ADMIN`, e.g. `sudo uvpn --config node-a.conf`. `SIGHUP`
re-reads the config and applies added or removed remotes and trusted peers;
`SIGTERM` shuts down cleanly. Started without a valid configuration, `uvpn`
prints the full option list.

Set `LIBDCO_BACKEND=userspace` to run the data plane in userspace instead of
the kernel module.

## Testing

`test/` holds 32 end-to-end tests that run unprivileged in user and network
namespaces; `bash test/run-all.sh` runs each on both data-plane backends. The
interop tests need an OpenVPN-compatible reference binary, release 2.7.0 or
later. Kernel-backend runs need an `ovpn` module that accepts
namespace-local `CAP_NET_ADMIN`.

## Documentation

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) describes the design: roles,
the control-channel pipeline, the data plane, mesh and multi-server modes,
and rekeying.

## License

uvpn is developed and owned by Clavenza Srl and licensed under the
[Mozilla Public License 2.0](COPYING) (see [LICENSING.md](LICENSING.md)).
Contributions are accepted under the [Contributor License Agreement](CLA.md).
