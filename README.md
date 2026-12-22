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
>
> Mesh **identities are post-quantum too** when nodes use raw keys: each is
> an ML-DSA-65 key, presented as an RFC 7250 raw public key. Certificates,
> for servers and for `<peer>`s named by fingerprint, stay classical, and a
> raw-key node still accepts such `<peer>`s.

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
- **Stand-by**: a config with nobody to connect to (no `remote`, `<pull>`
  or `<peer>`) starts, with a warning: the tun comes up with its static
  address and the port answers nothing until a reload adds a peer or a
  server. Removing the last `<peer>` by reload revokes it like any other.
  Its `ifconfig` and `privkey` must be there from the start: changing them
  needs a restart. Stand-by needs a config file holding at least one option
  uvpn knows, since a reload re-reads it: a bare `uvpn`, or an unrelated
  file, is still refused.
- UDP and TCP transports; IPv4, IPv6, dual stack and IPv6-only.
- **Authentication**: X.509 certificates verified against a CA or pinned
  fingerprints, post-quantum raw keys (ML-DSA-65), tls-crypt (tls-crypt-v2
  client keys toward a server), username/password with
  auth-token renewal, and deferred (web / challenge-response) authentication.
- Pushed addresses and routes, per-family `redirect-gateway`.
- **Windows**: runs natively over the ovpn-dco-win driver, over UDP (see
  [Windows](#windows)).
- Managed-tun mode (`tun-fd`) for embedders that create the tun device
  themselves, such as Android.
- **Wire filters**: plugins, or filters an application compiles in, that
  rewrite the packets on the wire, globally or per server (see
  [wire filters](#wire-filters)).
- **Post-quantum key exchange by default**: TLS 1.3 with the hybrid ML-KEM
  groups `X25519MLKEM768` or `SecP384r1MLKEM1024`; a classical group only when
  `tls-groups` lists it, per server, with a warning.
  Data keys always come from the TLS keying-material exporter (EKM).
- **Post-quantum mesh identities**: raw keys are ML-DSA-65, and a node's whole
  identity, its tls-crypt key and each peer's pin are 44-character values,
  so a two-node config is about 300 bytes and fits a QR code.
- OpenSSL 3.5 or later as the TLS and crypto library.

## Building

Build libdco first, then point pkg-config at it (or install it):

```sh
ninja -C ../libdco/build
PKG_CONFIG_PATH=$PWD/../libdco/build/meson-uninstalled meson setup build
ninja -C build
```

Dependencies: meson, ninja, libdco and OpenSSL 3.5 or later (`libssl`,
`libcrypto`), which provides ML-KEM and ML-DSA.

## Quick start

uvpn takes options on the command line (`--opt args`) or one per line in a
config file (`--config FILE`). A tls-crypt key is always required. For a
mesh of uvpn nodes, see [mesh peers and keys](#mesh-peers-and-keys) below.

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

Client and mesh node at once: add the client's `remote` lines and `<ca>`,
`<cert>` and `<key>` to a mesh config. The server and the mesh share the
tls-crypt key; a server with credentials of its own, and any further server,
goes in a `<pull>` block. A block takes the global options it omits, except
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

Run it with `CAP_NET_ADMIN`, e.g. `sudo uvpn --config node-a.conf`. `SIGHUP`
re-reads the config: servers and peers that were added, removed or changed
in any way (addresses, credentials, inherited global options) are
reconnected, the others are left untouched, and a config that fails to load
keeps everything running as it was. The interface, listening port and
protocol, static addresses and raw key need a restart. `SIGTERM` shuts down
cleanly. Started without a valid configuration, `uvpn` prints the full
option list.

Set `LIBDCO_BACKEND=userspace` to run the data plane in userspace instead of
the kernel module.

### Wire filters

A wire filter rewrites every packet uvpn sends or receives, on the wire:
obfuscation, padding, encapsulation. Filters come from plugins
(`include/uvpn_plugin.h`), which only the daemon loads, or an application
compiles them in and registers them with `uvpn_register_wire_filter()`:

```
wire-plugin /usr/lib/uvpn/xor.so
wire-filter xor 5a3c0ff1
<pull>
remote vpn.example.com 1194
wire-filter none
</pull>
```

`wire-filter` goes on the listener and on every link; a `<pull>` may have
its own, or `none`. A `<peer>` shares the listener, so it takes the global
one. A plugin is trusted code: its path must be absolute, and the file and
every directory above it owned by root or uvpn's user and writable by
nobody else. A config with a filter runs the data plane in userspace, and
the tun MTU and control packets shrink by the largest overhead a filter
adds; filters that would leave the tun under the 1280 bytes IPv6 needs
fail the start. An application that owns the tun lowers its MTU itself,
and on Windows the MTU is not lowered. Neither option can be pushed by a
server, and changing them needs a restart. `plugins/xor` is a sample, not
security. Plugins are not supported on Windows yet.

## Mesh peers and keys

Mesh nodes authenticate each other with raw keys, the way WireGuard does:
each node has a key pair, and lists the nodes it trusts by their public key.
No certificates or CA are involved. The keys are post-quantum (ML-DSA-65).

### The values in a config

A raw-key mesh config holds three kinds of key, each written as 44
characters of base64 (32 bytes):

| Directive | What it is | Secret? | Where it goes |
| --- | --- | --- | --- |
| `privkey` | the node's identity: a 32-byte ML-DSA-65 seed, from which the key pair is rebuilt | **yes**, it never leaves the node | the node's own config |
| `pubkey` | the SHA-256 hash of the node's public key | no, hand it out freely | the `<peer>` block for this node in **other** nodes' configs |
| `tls-crypt` | a 32-byte seed for the tls-crypt key, which wraps every control packet | **yes**, shared only by the nodes that use it | every node of the mesh (global), or both ends of one link (in a `<peer>`) |

Generate them with uvpn itself:

```
$ uvpn --genkey
privkey d0k/eioFj47whrlVQvLLAuMJsIqOEfJheOGJlgiwDao=
pubkey LJp0RoT4MTU4MEl8fJ3KpN5t5RWxB8/McacJJisLxi0=
$ uvpn --genkey-tls-crypt
tls-crypt XVodLy6N7IDa8+1kFAiAP1BoCHyKtFCcb0Cl4ap4iaA=
```

The output lines are config directives, ready to paste. (The values in this
README are examples: never use them.) `uvpn --pubkey` reads a `privkey` line
or value on stdin and prints the matching `pubkey`, should you lose it.

uvpn checks the values at start: a malformed one, or one value pasted where
another belongs (a `pubkey` used as the tls-crypt key, say), stops it with a
message naming the line.

### Setting up two nodes

1. On each node, run `uvpn --genkey`. Keep the `privkey` line for that
   node's config; send its `pubkey` to the other node's administrator.
2. On one node, run `uvpn --genkey-tls-crypt`, and give the `tls-crypt`
   line to the other over a secure channel.
3. Write each node's config: its own `privkey`, the shared `tls-crypt`, and
   one `<peer>` block per node it trusts, holding that node's `name` (any
   label: it appears in the logs) and `pubkey`. A `<peer>` with a `remote`
   is dialed; one without waits for that node to dial in. Every node
   listens on `port`.

Node A, at 192.0.2.1, dials B:

```
dev uvpn0
port 1194
ifconfig 10.10.0.1
keepalive 10 60
privkey d0k/eioFj47whrlVQvLLAuMJsIqOEfJheOGJlgiwDao=
tls-crypt XVodLy6N7IDa8+1kFAiAP1BoCHyKtFCcb0Cl4ap4iaA=
<peer>
name node-B
pubkey eRxg3bq3eZsyq8xDgQFLpb2XDpRRUABt3vyj+LdN2b0=
remote 192.0.2.2 1194
</peer>
```

Node B, at 192.0.2.2, waits for A:

```
dev uvpn0
port 1194
ifconfig 10.10.0.2
keepalive 10 60
privkey Fxykl7zJLr/4Aes6353lq+K6cQKZ3kESHHvb1gATh3A=
tls-crypt XVodLy6N7IDa8+1kFAiAP1BoCHyKtFCcb0Cl4ap4iaA=
<peer>
name node-A
pubkey LJp0RoT4MTU4MEl8fJ3KpN5t5RWxB8/McacJJisLxi0=
</peer>
```

Each node announces its `ifconfig` address to the other in-band, so no
routes are configured. A further node is one more `<peer>` block on each
side. Within a `<peer>`, `vpn-ip ADDR` (one per family) limits the VPN
addresses that node may claim, and keeps them from every other node,
also while it is down. A top-level `pubkey` line is
optional: if present, it must match `privkey`.

### Networks behind a peer

A node can front networks of its own, a site LAN for instance, for the
others. Each node that reaches them lists them as `iroute PREFIX/LEN`
lines (CIDR, IPv4 or IPv6, up to 16) in that node's `<peer>` block, next
to a `vpn-ip` of the same family, which the routes go via. While the
peer's session is up, those networks are routed into the tunnel via its
VPN address; when it goes, so do they. With more than one peer, packets
from it are accepted only from its VPN addresses and its iroutes.

Node B reaches 192.168.50.0/24 and 2001:db8:50::/48 behind A:

```
<peer>
name node-A
pubkey LJp0RoT4MTU4MEl8fJ3KpN5t5RWxB8/McacJJisLxi0=
vpn-ip 10.10.0.1
vpn-ip fd00:10::1
iroute 192.168.50.0/24
iroute 2001:db8:50::/48
</peer>
```

A forwards for its networks (`net.ipv4.ip_forward=1`,
`net.ipv6.conf.all.forwarding=1`) and the hosts there route the mesh's
addresses back via A. A network is refused at load if it has host bits
set, is wider than /8 (IPv4) or /16 (IPv6), is listed behind two peers,
or holds our `ifconfig` address or a peer's `vpn-ip`; one holding a peer's
transport address or a tunnel address is left out and logged when the
session comes up. No other node may claim a VPN address inside a peer's
network. A reload applies changed iroutes without dropping the session;
it drops another node's that holds an address inside a new one.

### tls-crypt key forms

A `tls-crypt` value may be:

- **a seed**, the 44-character value `--genkey-tls-crypt` prints. It stands
  for a full static key, derived with HKDF-SHA256.
- **a full static key**, as stock OpenVPN-compatible implementations use:
  the path to a file holding a `-----BEGIN OpenVPN Static key V1-----`
  block, or the base64 of its 256 bytes.
- **a nested `<tls-crypt>` block** holding the static key itself (PEM only).

A `<peer>` may carry its own `tls-crypt` line or block: then both ends of
that link share that key and no other node holds it. A `<peer>` without one
uses the global key, and every `<peer>` needs one or the other. Rotating a
peer's key on reload drops only that peer's sessions.

A stock OpenVPN-compatible peer cannot read a seed. Give it the full key
the seed stands for, which `uvpn --tls-crypt-export` prints from a seed on
stdin:

```
$ uvpn --genkey-tls-crypt > tc.seed
$ uvpn --tls-crypt-export < tc.seed > tc.key
```

### tls-crypt-v2 between peers

With a `tls-crypt` key, a node that many peers dial may have to try each
peer's key on a reset from an address it does not dial. With tls-crypt-v2
it never does: each node has a server key of its own, and a peer's resets
carry the peer's key wrapped under it, naming the peer: the reset finds
both at a fixed cost, however many peers.

Each direction of a link has its own key, made by the node it is sent to,
for the identity of the node that sends:

```
B$ uvpn --genkey-tls-crypt-v2-server > b.srv
B$ uvpn --genkey-tls-crypt-v2-client <A's pubkey> < b.srv > a-to-b.key
```

B keeps `tls-crypt-v2-server b.srv`; A puts `tls-crypt-v2 a-to-b.key` in
its `<peer>` for B. A does the same for B, with its own server key. A
`<peer>` with a `tls-crypt-v2` key has no `tls-crypt` one. For a peer
pinned by `peer-fingerprint`, the identity is that fingerprint in base64.
Removing the `<peer>` refuses it at once, whatever its key. The keys are
in stock's format, but only uvpn peers use them this way.

A node holds one server key: replacing it, on a reload, voids every key
it made, and its peers reconnect only with new ones (a live session
carries on until it reconnects). Until then, every key made for an
identity stays good for that identity; replacing a key alone does not
void the old one. These keys carry no timestamp, so a stock server with
`tls-crypt-v2-max-age` refuses them.

The key tools read secrets on stdin, never from their command line, so
they stay out of the process list. For the same reason, keep keys in the
config file (readable by root only) rather than in `--privkey` or
`--tls-crypt` options on the command line.

### How the keys work

You don't need this to set up a mesh; it explains what the values are and
how to check them yourself.

**A private key is a seed.** An ML-DSA-65 key pair (FIPS 204) is large: the
public key alone is 1952 bytes, far too long for a config line. But FIPS 204
generates a key pair from a 32-byte random seed, deterministically: the same
seed always gives the same key pair. So `privkey` holds only that seed, and
uvpn rebuilds the full key pair from it whenever it loads the config. Having
the seed means having the key, so guard it like one.

**A public key is a hash.** Peers don't pin the full public key either, but
the SHA-256 of its SubjectPublicKeyInfo, the standard DER encoding of a
public key, which also names its algorithm. That 32-byte hash is `pubkey`.
It is safe to hand out: it reveals nothing about the private key, and
passing off another key under the same hash would mean breaking SHA-256.

**What a handshake checks.** In the TLS 1.3 handshake each node sends its
full public key as an RFC 7250 raw public key (no certificate is involved)
and signs the handshake with its private key. The receiving node checks that
the key is ML-DSA-65, hashes it, and looks for a `<peer>` whose `pubkey` is
that hash; the signature proves the sender holds the matching private key.
A key that is not ML-DSA-65, or matches no `<peer>`, ends the handshake.

**Check it with OpenSSL.** Nothing here is specific to uvpn: the `openssl`
command line (3.5 or later) derives the same values. From the example
`privkey` above, it prints the example `pubkey`:

```
$ seed=$(echo d0k/eioFj47whrlVQvLLAuMJsIqOEfJheOGJlgiwDao= | base64 -d | xxd -p -c 64)
$ openssl genpkey -algorithm ML-DSA-65 -pkeyopt hexseed:$seed |
    openssl pkey -pubout -outform DER | openssl dgst -sha256 -binary | base64
LJp0RoT4MTU4MEl8fJ3KpN5t5RWxB8/McacJJisLxi0=
```

A tls-crypt seed is expanded the same way everywhere: HKDF-SHA256 with no
salt and the info string `uvpn tls-crypt v1 key`, to 256 bytes. This prints
the static key `uvpn --tls-crypt-export` gives for the example seed, in hex:

```
$ seed=$(echo XVodLy6N7IDa8+1kFAiAP1BoCHyKtFCcb0Cl4ap4iaA= | base64 -d | xxd -p -c 64)
$ openssl kdf -keylen 256 -kdfopt digest:SHA256 -kdfopt hexkey:$seed \
    -kdfopt 'info:uvpn tls-crypt v1 key' HKDF
```

Try these with the examples only: they put the seed on the command line,
where other users of the machine can see it. uvpn's own tools read secrets
on stdin.

### Certificate peers

A node may also trust a peer by certificate: its `<peer>` block names it by
`peer-fingerprint SHA256:...` instead of `pubkey`. Raw-key and certificate
uvpn nodes built with OpenSSL mix in one mesh: a node presents its raw key
if it has a `privkey`, else its `cert` and `key`, and accepts either kind
from its peers. Only raw-key identities are post-quantum; certificates stay
classical.

A raw-key node talks only to peers that support raw public keys (RFC 7250).
A stock OpenVPN-compatible peer does not: it can only be the peer of a node
that authenticates by certificate, one with `cert` and `key` and no
`privkey`.

## Windows

uvpn builds with MSVC, or with mingw-w64 on Linux, and runs over the
[ovpn-dco-win](https://github.com/OpenVPN/ovpn-dco-win) driver. It needs a
driver with the multisocket ioctls, which are not in a released driver yet.

Build libdco and uvpn with meson from a Developer Command Prompt (or pass
`--vsenv`), with OpenSSL 3.5 or later for Windows, e.g. from vcpkg
(`openssl:x64-windows`), and pkg-config pointed at libdco and OpenSSL:

```sh
meson setup build --vsenv
ninja -C build
```

On Linux, build both with mingw-w64 and the cross file in `cross/`, against
OpenSSL 3.5 or later cross-built for mingw and installed in `$OPENSSL`
(`./Configure mingw64 --cross-compile-prefix=x86_64-w64-mingw32-
--prefix=$OPENSSL --libdir=lib`, then `make install_sw`), with pkg-config
seeing only the Windows builds:

```sh
export PKG_CONFIG_LIBDIR=$PWD/../libdco/build-win/meson-uninstalled:$OPENSSL/lib/pkgconfig
(cd ../libdco && meson setup --cross-file ../uvpn/cross/mingw64.txt build-win && ninja -C build-win)
meson setup --cross-file cross/mingw64.txt build-win
ninja -C build-win
```

Ship `uvpn.exe` with `libdco-0.dll` and OpenSSL's `libcrypto-3-x64.dll` and
`libssl-3-x64.dll`.

`uvpn.exe` does not run a tunnel alone: uvpn-service, of
[uvpn-windows](https://github.com/microvpn/uvpn-windows), starts it (see
[docs/PRIVSEP.md](docs/PRIVSEP.md)), opens the ovpn-dco adapter for it, and
sets the addresses, routes, DNS and `redirect-gateway` uvpn asks for.
Started without `--helper`, uvpn says so and exits; its one-shot modes
(`--check`, `--genkey`...) need no service. When a server's DNS is
for all names, uvpn-service blocks DNS outside the tunnel, in a split
tunnel too, as stock's `block-outside-dns` does; uvpn ignores that option
and does it always. So a profile without the option, whose server pushes
DNS for all names, loses DNS on port 53 to anything but the tunnel's
servers.

With `LIBDCO_BACKEND=userspace` uvpn runs libdco's userspace data plane on
the adapter uvpn-service passes it (`--helper`, `--dco-handle`), which
carries TCP transports too. Not on Windows yet: `SIGHUP` reloads and
managed-tun mode.

## Testing

`meson test -C build --suite unit` runs the unit tests (`test/unit/`): the
config parser, the link table and the per-session trust, without a network.

`meson compile -C build cppcheck` runs cppcheck, if it is installed, over what
the build compiles, tests included. The reference is cppcheck 2.17.1, Debian
trixie's, which CI runs; another version may report something else. 2.23
passes too.

`test/` holds 32 end-to-end tests that run unprivileged in user and network
namespaces; `bash test/run-all.sh` runs each on both data-plane backends. The
interop tests need an OpenVPN-compatible reference binary, release 2.7.0 or
later. Kernel-backend runs need an `ovpn` module that accepts
namespace-local `CAP_NET_ADMIN`. The suite runs on Linux only; Windows is
tested in uvpn-windows, under uvpn-service.

`run-all.sh` takes test names to run only those, and `BACKENDS`, `SHARD`,
`SKIP_UNIT` and `UVPN_CI` from the environment (see its header).

CI (`.github/workflows/ci.yml`) builds against libdco's `main` with gcc
and clang, runs the unit tests (and again, with libdco's own tests, under
ASan and UBSan) and the end-to-end suite on the userspace backend in four
parallel jobs, and cross builds for Windows with mingw-w64.
Every job runs in a `debian:trixie` container, using the scripts in `ci/`,
so a failing job can be rerun locally:

```sh
# uvpn and libdco checked out side by side in $DIR; the tests' user
# namespace maps only root, so they run on a root-owned copy
docker run --rm --privileged -v "$DIR:/src:ro" debian:trixie sh -c \
  'cp -a /src/uvpn /src/libdco / && chown -R 0:0 /uvpn /libdco && cd /uvpn &&
   ci/deps.sh e2e && ci/build.sh && ci/openvpn.sh /opt/openvpn &&
   OPENVPN_BIN=/opt/openvpn/sbin/openvpn OPENVPN_BIN2=/opt/openvpn/sbin/openvpn \
   UVPN_CI=1 BACKENDS=userspace \
   bash test/run-all.sh'
```

## Documentation

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) describes the design: roles,
the control-channel pipeline, the data plane, mesh and multi-server modes,
and rekeying.

## License

uvpn is developed and owned by Clavenza Srl and licensed under the
[Mozilla Public License 2.0](COPYING) (see [LICENSING.md](LICENSING.md)).
Contributions are accepted under the [Contributor License Agreement](CLA.md).
