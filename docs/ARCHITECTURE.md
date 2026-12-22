# uvpn architecture

uvpn is a minimal, mesh-capable OpenVPN-compatible daemon (MPL-2.0) and the
primary consumer of **libdco**. It implements only the OpenVPN-compatible
**control channel** in userspace; the data channel runs behind libdco's API. This
document describes how the pieces fit together, with particular attention to
the two deployment shapes that drive most of the design: **mesh mode** (peers
connecting to each other) and **multi-server mode** (one instance pulling from
several `--server` instances at once). One instance can be both at once.

Source lives in `src/`. Symbols below are cited as `file` (`function`/`struct`)
rather than line numbers, which drift.

## Contents

1. [Design in one paragraph](#design-in-one-paragraph)
2. [Component map](#component-map)
3. [Roles, not client/server](#roles-not-clientserver)
4. [The control-channel pipeline](#the-control-channel-pipeline)
5. [The data plane (libdco)](#the-data-plane-libdco)
6. [Session lifecycle](#session-lifecycle)
7. [main.c: sockets, demux, the session table, reconnect](#mainc-sockets-demux-the-session-table-reconnect)
8. [Mesh mode](#mesh-mode)
9. [Multi-server mode (pull)](#multi-server-mode-pull)
10. [Rekey and exit notification](#rekey-and-exit-notification)
11. [Authentication](#authentication)
12. [Configuration](#configuration)
13. [Platform abstraction and embedding](#platform-abstraction-and-embedding)
14. [Wire compatibility and interop](#wire-compatibility-and-interop)

## Design in one paragraph

uvpn speaks the OpenVPN-compatible control channel (TLS over an authenticated datagram
framing) and, once a session's data-channel keys are derived, installs them
into libdco and steps out of the data path. With the kernel DCO backend, data
packets never touch this process at all; with libdco's userspace backend
("udco", `LIBDCO_BACKEND=userspace`, e.g. Android), they surface on the UDP
socket and uvpn hands them straight to `dco_rx()`. Everything uvpn does is
control plane: bind a port, accept inbound sessions and initiate one per
link (a server, or a `<peer>` it has an address for), run TLS + key_method_2 per peer, register the peer and its keys
with libdco, and keep the session alive (rekey, keepalive-driven reconnect,
exit notify). libdco always runs in `DCO_MODE_MP` (multi-peer), so a single
device carries every session, mesh peer and pulled server alike.

```
            +--------------------- uvpn process ---------------------+
   UDP      |  demux (crypto-free)   per-peer control state machine   |
  socket -->|  opcode + session-id ->  tls-crypt -> reliability ->     |
            |                          TLS (mem BIO) -> key_method_2   |
            |                                   |                      |
            |                                   v  install_keys        |
            +-----------------------------------|----------------------+
                                                v
                                 libdco  (DCO_MODE_MP)
                          kernel ovpn module  OR  udco (userspace)
                                                v
                                          tun device  <-- data packets
```

## Component map

| File | Responsibility |
| --- | --- |
| `src/main.c` | UDP sockets, crypto-free demux, the session table, reconnect/backoff, the poll loop, libdco callbacks, stats |
| `src/daemon.c` | The standalone daemon: `main()` around the engine, which is built as a static library for embedders |
| `src/session.c/.h` | per-peer state machine, TLS over memory BIOs, km2 build/parse, peer + key install, host routes, teardown, rekey, pull mode, simultaneous open |
| `src/config.c/.h` | option parsing (CLI + OpenVPN-compatible config file with inline blocks); owns `struct args` |
| `src/reliable.c/.h` | ARQ windows + exponential retransmission for control packets; piggybacked ACKs |
| `src/tls_wrap.c/.h` | tls-crypt (AES-256-CTR + HMAC-SHA256 SIV) wrapping of every control packet; directional keys |
| `src/crypto.c/.h` | data-key split of the exported key material (AES-256-GCM keys + nonce tails) |
| `src/rawkey.c/.h` | raw ML-DSA-65 keys: seed decoding, key rebuild, public-key hash, `--genkey` / `--pubkey` |
| `include/uvpn.h` | The embedders' interface: the engine's entry points, the log sink, the platform table and the peer report |
| `src/platform.c/.h` | `struct uvpn_platform_ops`: committing the network settings, shelled to `ip(8)` by default, delegated to an embedder in managed-tun mode |
| `src/netset.c/.h` | The network settings as one set: builders, rules (`netset_check`), wire form, applying a difference |
| `src/netconf.c/.h` | The network settings of the sessions: what each one adds to the set, and what each server pushed for `peer_status` |
| `src/win.c/.h`, `src/compat.h` | Windows: the event loop's helpers, and the POSIX calls the rest of uvpn uses |
| `src/helper.h`, `src/helper_win.c` | Windows: the channel to a privileged helper (`docs/PRIVSEP.md`) |
| `src/proto.h` | opcodes and packet-header helpers |
| `src/log.c/.h` | timestamped stderr logger; `plogmsg(peer, ...)` prefixes the remote |

## Roles, not client/server

uvpn has no client/server split. `session_cfg.is_initiator` (`session.h`) is
the single bit that decides everything: the **HARD_RESET sender** is the
protocol's "client" for every protocol and crypto purpose. That means the initiator sends
the `pre_master` wire field, takes the client side of `key_material_split`,
uses the client-direction tls-crypt key, and drives TLS in connect state. The
responder is the mirror.

One process runs both roles at once: it is initiator toward each link it dials
and responder toward any `<peer>` that connects in. So the SSL context is built with the
role-agnostic `TLS_method()` (`session.c`, `session_ssl_new`), with
`SSL_set_connect_state`/`SSL_set_accept_state` chosen per session. This matters
because a session's role can **flip** mid-handshake (see
[simultaneous open](#mesh-mode)); a fixed `TLS_client_method()` could not.

Because the role determines the tls-crypt key direction, the config carries
both views: `tls_wrap_key_initiator` and `tls_wrap_key_responder` in
`session_cfg`, loaded by `tls_wrap_key_load_both` (`tls_wrap.c`). The active
`wrap_key` is whichever the current role selects.

## The control-channel pipeline

Every control datagram passes through the same layers. Outbound is the reverse
of inbound:

```
  inbound:  UDP datagram
            -> demux: read cleartext opcode (byte 0) + sender session-id (bytes 1..8)
            -> tls_crypt_unwrap()        (authenticate + decrypt; fails closed)
            -> reliability: ACK accounting, in-order delivery
            -> BIO_write -> SSL_read     (TLS record reassembly)
            -> km2_read / PUSH_REPLY / "EXIT"   (depending on state)

  outbound: SSL_write -> BIO_read        (flush_tls_output chunks to fit the wire)
            -> reliability: assign packet-id, enqueue for retransmit
            -> tls_crypt_wrap()          (encrypt + authenticate)
            -> UDP datagram
```

**tls-crypt** (`tls_wrap.c`, `tls_crypt_wrap`/`tls_crypt_unwrap`) wraps *every*
control packet, including the first HARD_RESET, in an SIV construction:
`tag = HMAC-SHA256(Ka, header || packet-id || plaintext)`, the first 16 bytes
of the tag are the AES-256-CTR IV, and the payload is encrypted under `Ke`.
Unwrap decrypts with the received tag as IV, recomputes the HMAC, and
`CRYPTO_memcmp`s. Both `Ke`/`Ka` come from the 256-byte static key, split by
direction. A key may also be given as a 32-byte seed (`--genkey-tls-crypt`
prints one), which stands for the static key
`HKDF-SHA256(seed, salt = empty, info = "uvpn tls-crypt v1 key", 256 bytes)`;
`--tls-crypt-export` prints that key for stock peers. This means a mis-delivered packet (wrong peer, wrong direction)
fails authentication and is dropped, which is what makes the crypto-free demux
safe.

With a tls-crypt-v2 client key, the first reset is a HARD_RESET_CLIENT_V3
that carries the wrapped client key, from which the server learns the
client's tls-crypt key. uvpn does not do early negotiation (stock resends the
wrapped key in a P_CONTROL_WKC_V1), so a server with `tls-crypt-v2 ...
force-cookie` drops its resets; the default, `allow-noncookie`, works.
A client key is only for connecting to a server: it is loaded without a
responder view, so it never secures a `<peer>`.

Each `<peer>` has a tls-crypt key: its own (`tls-crypt` or a nested
`<tls-crypt>` in the block) or else the global one, and a config leaving any
`<peer>` without one is refused. A dialed `<peer>` link wraps with its key.
An inbound reset is tried against each `<peer>`'s key in turn and its session
keeps the first that opens it (an accepted TCP connection's first packet
picks it the same way, and a connection no key opens is closed). Trust stays
with every `<peer>`, but before a session activates it must have come in
under the key of the `<peer>` it authenticated as: a node holding only the
global key cannot pose as a `<peer>` that has its own.

The 8-byte packet-id (32-bit counter + 32-bit timestamp, stock's "long form")
is authenticated by the tag and **replay-checked** on receive
(`tls_crypt_replay_check`/`_update`, a per-session window modelled on stock's
`packet_id_test`: 64 ids of reordering per timestamp epoch, a newer epoch
resets, an older one and id 0 are rejected). The check runs right after unwrap,
before the ACK block, the SOFT_RESET handler and the peer-address float, so a
captured packet re-injected later (an old SOFT_RESET, a control packet from a
spoofed address) is dropped. As in stock, the sender fixes the timestamp when
its stream starts, and the stream spans the whole session, rekeys included.
Once learned, the peer's session id is fixed: the tls-crypt key is shared by
every session, so a packet authenticating says nothing about which session it
belongs to, and one carrying another sender session id is dropped.

**Reliability** (`reliable.c`) is a small ARQ: each control packet gets a
packet-id, sits in a bounded send window, and is retransmitted with exponential
backoff until ACKed. Over UDP the first timeout follows the path: three times
the smoothed round-trip time measured from ACKs of packets sent once, between
300 ms and 2 s (2 s until measured, and again after any retransmission, so an
estimate a slower path invalidated cannot persist); over TCP it stays 2 s, as
the stream already delivers everything. ACKs (up to 8) are piggybacked on
outgoing control packets. A subtle but important rule lives in
`send_control_pkt` (`session.c`):
until the session is `SESS_ACTIVE`, it re-ACKs the peer's last in-order packet
on *every* control packet. This is the guard against the
stateless-HMAC-handshake reorder hazard (and `--mode server`'s CVE-2025-13086
cookie check): uvpn splits its ClientHello across several packets and the ACK
that carries the server's cookie must be present whatever order the chunks
arrive in.

**TLS** runs over memory BIOs, not a socket: `bio_in`/`bio_out` (`session.c`,
`session_ssl_new`). `flush_tls_output` pulls ciphertext out of `bio_out` in
chunks small enough that, after tls-crypt and framing overhead, the datagram
is at most `CTL_MAX_WIRE` (1232) bytes and crosses any path unfragmented.

**Key exchange is post-quantum by default**: every session runs TLS 1.3 with
the hybrid ML-KEM groups `X25519MLKEM768` and `SecP384r1MLKEM1024`
(`TLS_PQ_GROUPS` in `session.c`). `tls-groups` replaces that list, as in
stock, for instance to add `X25519` for a server without ML-KEM. Like the
other settings for connecting it may be a server's own, in its `<pull>`
block; inbound and mesh sessions use the global one. A session that ends
on a group outside the hybrid ones logs a warning. A server without ML-KEM
does not answer the ClientHello at all, so when a session with a server on
the default groups times out in its handshake, uvpn suggests `tls-groups`,
once per server. TLS 1.2 is refused,
session tickets are off so every handshake runs a full key exchange, and the
negotiated group is checked against the offered list once the handshake
completes. Each handshake logs its TLS version and group.

**key_method_2** (`session.c`, `km2_write`/`km2_read`; `crypto.c`) is the stock
OpenVPN-compatible framing: `[u32 0][u8 2]`, then `pre_master` (initiator only), two
random blocks, and length-prefixed options / username / password / peer-info strings.
Data keys always come from the TLS keying-material exporter (EKM, label
`EXPORTER-OpenVPN-datakeys`); the `pre_master` and random blocks are sent only
because the framing requires them. EKM is mandatory: a p2p peer must set
`IV_PROTO_NCP_P2P` and `IV_PROTO_TLS_KEY_EXPORT` (bit 3, value 8) on the initial
negotiation, and a pulled server must push `key-derivation tls-ekm` or
`protocol-flags ... tls-ekm`; anything else is refused. `key_material_split`
lays the result out as `struct key2`: the AEAD key is the
first 32 bytes of each cipher block and the nonce tail is the first 8 bytes of
each HMAC block, which is exactly what DCO's AES-256-GCM expects. The peer-info
block is where uvpn's in-band negotiation rides (see
[mesh mode](#mesh-mode)).

## The data plane (libdco)

Once keys are derived, `install_keys` (`session.c`) registers the peer with
`dco_new_peer()` and installs the data keys, after which uvpn is out of the
data path. The new key is staged in DCO's secondary slot and promoted with
`dco_swap_keys()` so the data plane never stalls across a rekey.

libdco is always opened in `DCO_MODE_MP`. libdco also owns all of uvpn's
sockets: UDP sockets (`ldco_udp_open`), the TCP listener (`ldco_tcp_listen`)
and TCP connections (`ldco_tcp_connect`, or accepted through the `tcp_accept`
callback). It polls them through `ldco_get_fd()`, drains them in
`ldco_process_events()`, handles data packets itself (the userspace backend
decrypts them; the kernel backend never lets them surface) and hands only
control packets back, through the `control_rx` callback (`on_control_rx` in
`main.c`). uvpn sends its control packets with `ldco_socket_send()`. Over TCP
libdco adds and removes the protocol's 2-byte length prefix and keeps one ordered
send queue per connection, shared by control and data packets; a connection
that fails is reported through `socket_closed`, and uvpn tears its session
down after the event pass. Keeping the transport behind libdco's API is what
lets a backend whose data plane owns the sockets itself be added without
touching uvpn: on Windows, ovpn-dco-win sends and receives from kernel mode,
and libdco carries the control packets over its device handle. Managed-tun
mode (`--tun-fd`, for Android embedding) forces the userspace backend and
points it at the embedder's fd.

## Session lifecycle

A `struct session` is a heap object driven by `drive_state_machine`
(`session.c`), called once per second from the poll loop and again after each
packet. The states (`session.h`):

```
  SESS_INIT
    -> SESS_RESET_SENT   (initiator: sent HARD_RESET, awaiting reply)
    -> SESS_RESET_RCVD   (responder: got HARD_RESET, sent ours)
    -> SESS_TLS_HANDSHAKE (SSL_do_handshake progresses both flights)
    -> SESS_KEY_EXCHANGE  (TLS up; exchange key_method_2)
        -> SESS_PULL      (pull mode only: await PUSH_REPLY)   ----+
    -> SESS_ACTIVE        (data keys installed in DCO)              |
    -> SESS_ERROR         (reaped by main: teardown + maybe reconnect)
```

`SESS_ERROR` is the universal "reap me" signal: the main loop tears the session
down and, for an initiated remote, schedules a reconnect.

## main.c: sockets, demux, the session table, reconnect

**Sockets.** One dual-stack UDP socket (`ctx.udp_sock`, IPv6 with v4-mapped
addresses, AF_INET fallback) is bound to `--port` and shared by all mesh peers
and stock-p2p peers. Pulled remotes are the exception: each gets its own
ephemeral-port socket (see [multi-server](#multi-server-mode-pull)). All of
them are opened through libdco, which polls and drains them (see
[the data plane](#the-data-plane-libdco)), as are the TCP listener and TCP
connections; the poll loop itself watches only the libdco fd.

**Crypto-free demux.** Inbound datagrams are routed *before* any cryptography,
using only the cleartext outer header (opcode in byte 0, sender session-id in
bytes 1..8):

1. match a known peer by **session-id** (survives a peer address float);
2. else match by **normalized source address** (`sockaddr_norm` folds
   `::ffff:a.b.c.d` to plain IPv4 so a resolved `--remote` matches the
   kernel-reported mapped form), considering only *nascent* sessions on the
   shared socket whose peer session id is not known yet (an initiator awaiting
   `HARD_RESET_SERVER`, a simultaneous open);
3. else, if the packet is a `HARD_RESET_CLIENT_V2`, verify it under each
   `<peer>`'s responder tls-crypt key and, if one authenticates it and the
   admission rules below allow, **create a responder session** under that
   key;
4. else drop.

`tls_crypt_unwrap` fails closed, so a packet that reaches the wrong session by
address is dropped at authentication. This is what lets the demux stay
crypto-free — with one exception: nothing is ever *created* for an
unauthenticated packet, so a keyless attacker spoofing resets from many
addresses allocates nothing.

**Session takeover.** A `HARD_RESET_CLIENT_V2` with a new session id from the
address of a live session usually means the peer restarted, but it may as well
be a replay of a recorded reset, so it never tears the live session down. The
new session handshakes alongside, and only once it has fully authenticated does
`on_pre_activate` (the `session_cfg.pre_activate` hook, called right before a
session installs its keys and routes on its initial negotiation) retire the
stale session with the same transport address — the way stock promotes an
untrusted session. A newcomer claiming the VPN IP of another live session is
treated the same way if both authenticated as the same identity (the peer back
from a new address or TCP connection) and rejected otherwise. When a retired
session belonged to an initiated remote, the remote adopts the newcomer instead
of reconnecting (a reconnect would just make the far end supersede its own
session in turn).

**Session table.** A fixed 32-slot array of `struct session *` (`MAX_SESSIONS`).
A monotonic counter `next_peer_id` (starts at 1, 24-bit wire field) assigns each
session a locally-unique DCO peer-id. Inbound sessions are admitted before the
peer has proven anything, so they are rationed (`admit_responder`): every
configured remote that is down keeps a slot in reserve (inbound peers can never
block our own reconnects), at most `PREAUTH_PER_HOST` (4) sessions per source
host may be awaiting authentication, and an inbound session that has not
delivered a single valid control packet within `PREAUTH_TIMEOUT` (5s, an idle
TCP connection) is reaped.

**Timers.** Every timeout, retransmission, backoff and cadence runs on
`CLOCK_BOOTTIME` (`clock.h`; in seconds, or milliseconds for control
retransmissions, which the main loop's `poll()` wakes for): monotonic, so
wall-clock steps (NTP, RTC) neither mass-reap sessions nor freeze reaping, and
still counting
across system suspend, so after a resume a stalled handshake is reaped and a due
reconnect fires immediately. Only the tls-crypt packet-id timestamp, a wire
field, is wall-clock time.

**Reconnect.** Initiated remotes reconnect with exponential backoff
(`BACKOFF_INITIAL` 1s, doubling, capped at `BACKOFF_MAX` 60s, reset on ACTIVE).
Reconnect is driven by three signals: a kernel `peer_del` notification
(`on_peer_del`), a 30s handshake-age timeout, and `SESS_ERROR` reaping. Each
`struct remote_slot` carries its own `retry_at`/`backoff`, so remotes recover
independently. Responder sessions are simply dropped when they fail; the peer
re-initiates. When uvpn deletes a peer itself, it clears the slot *before*
`dco_del_peer()` so the kernel's `REASON_USERSPACE` echo finds no slot to act
on.

## Mesh mode

In a mesh, every instance listens on `--port` for its `<peer>`s and initiates
one session per `<peer>` that has `remote` lines (its failover addresses). Only
a `<peer>` may connect in, and a mesh session trusts the `<peer>`s only: the
global `ca` and `peer-fingerprint` verify servers. A peer pair may be dialed in
one direction (the usual case) or in **both** directions, which triggers the
simultaneous-open dance below.
Reachability is negotiated entirely **in band**, so nodes need no shared routing
configuration.

### In-band negotiation (km2 peer-info)

Each side announces, in its key_method_2 peer-info block (`session.c`,
`km2_write`):

- **`IV_ID=<id>`** the locally-chosen DCO peer-id the remote must stamp on data
  packets it sends *to us*. On receipt (`km2_read`, validated to a 24-bit
  range) this becomes the peer's `tx_id`, passed to `dco_new_peer()`. Because
  the id is chosen locally and told to the peer, nodes never need to coordinate
  id allocation across the mesh (this relies on the kernel's asymmetric
  rx_id/tx_id support).
- **`IV_IPV4=` / `IV_IPV6=`** our VPN address(es) (`--ifconfig` /
  `--ifconfig-ipv6`). The receiver registers them with libdco (for MP-mode
  inner routing and the RX source check) and installs a `/32`/`/128` host route
  on the tun (`peer_route`). A peer that announces no VPN IP completes the
  handshake but has no data-plane reachability, unless a static fallback is
  configured (the optional second argument to `--ifconfig` / `--ifconfig-ipv6`).

  Since a claimed address becomes a route on our tun, claims are vetted before
  anything is installed (`vpn_claim_resolve`): never a non-unicast/special
  address nor one of our own; in raw-key mode a `<peer>` block may pin the
  addresses its peer may claim (`vpn-ip`, one per family, authoritative like
  WireGuard's AllowedIPs); no session may claim an address pinned to another
  `<peer>` or inside one of its iroutes, that peer up or not, and a reload
  that makes it so drops the holder; no two live sessions may hold the same
  address (see
  [session takeover](#mainc-sockets-demux-the-session-table-reconnect)); and a
  rekey must announce the same addresses and authenticate the same identity as
  the initial negotiation.

IPv6 is first-class throughout: the transport endpoint and each inner VPN
address are independent, and a session may carry a v4 address, a v6 address, or
both. Fully IPv6-only meshes work (no IPv4 anywhere).

A `<peer>` may list networks behind its node (`iroute`, CIDR), each needing
a `vpn-ip` pin of its family in the same block; config load refuses one
listed behind two peers or holding a VPN address of ours or of a peer. A
session snapshots its `<peer>`'s iroutes when it adopts it. Once its keys
are in, each one goes into the data plane (`ldco_route_add`, which the
userspace backend's lookup and reverse-path check use, and the Windows
driver learns through its iroute ioctls; a no-op on the kernel backend)
and the network settings route it via the peer's VPN address, the gateway
by which the kernel's multipeer device picks the peer. On teardown the
settings drop them first, then `ldco_route_del`, then the peer goes, so
nothing routed into the tunnel is ever left without a peer. A reload
changing only a `<peer>`'s iroutes keeps its sessions: the new ones go
into the data plane, the settings are committed, then the gone ones leave
the data plane.

### Simultaneous open

If both ends dial each other, both send `HARD_RESET_CLIENT_V2`
and start as TLS clients. That is a deadlock: two TLS clients cannot complete a
handshake, and with tls-crypt they cannot even decrypt one another, because the
512-byte key is direction-split and two initiators use the same direction.

`simopen_resolve` (`session.c`) breaks the tie. On receiving a
`HARD_RESET_CLIENT_V2` while itself an unestablished initiator
(`SESS_RESET_SENT`), a node compares its own 8-byte session id with the peer's:

```
   if memcmp(my_sid, peer_sid) <= 0:  stay client, wait for the HARD_RESET_SERVER
   else:                              become the responder (session_become_responder)
```

The **higher** session id flips to responder via `session_become_responder`:
switch to the responder-direction tls-crypt key, recreate the SSL object in
accept state, restart both reliability streams, reset the handshake-age clock,
and re-handle the triggering reset as a server. Exactly one side flips, so both
converge on a single session.

The crucial detail: this decision is reached **before** the regular
`tls_crypt_unwrap`, because the triggering packet will not decrypt under the
client-direction key until the winner has flipped to the responder key. The
tie-break reads the cleartext outer header (opcode + sender session id), but the
flip is never acted on unauthenticated: the peer's `HARD_RESET_CLIENT_V2` is
wrapped with the initiator-direction key, whose decrypt half is our responder
key's, so it is first verified under `wrap_key_responder` and ignored if it does
not authenticate (otherwise one spoofed datagram could flip an initiator into a
role the real peer's reply no longer decrypts under). Pull sessions never flip:
a server never sends `HARD_RESET_CLIENT_V2`.
`tls_wrap_key_initiator`/`tls_wrap_key_responder` in `session_cfg` carry both
directions so the flip needs no help from `main.c`.

```
  Node A (sid=0x5...)              Node B (sid=0x9...)
     | --HARD_RESET_CLIENT_V2-->        |     both initiators, both TLS clients
     |        <--HARD_RESET_CLIENT_V2-- |
     |                                  |
   sees B.sid > A.sid: stay client    sees A.sid < B.sid: become responder
     |                                  | (switch key dir, SSL accept, restart)
     |        <--HARD_RESET_SERVER_V2-- |
     | ----------- TLS ---------------> |     one session, B is "server"
```

## Multi-server mode (pull)

uvpn can also be a client of one or more `--mode server` servers, alongside
the mesh or alone. The bare `remote` lines (or `<connection>` blocks) are one
server, whose addresses are failover alternatives tried in order (shuffled by
`remote-random`; one that has not answered within 10 s is given up on),
using the global credentials, as in a stock client config
(whose `client` line is ignored). Each further server is a `<pull>` block with
its own addresses and credentials, inheriting the globals it omits except
`auth-user-pass`: credentials are per server, so a `<pull>` sends only its own. All
sessions, mesh peers and pulled servers alike, live on the one MP device. The
hard problem multi-server solves is **peer-id collision**: a stock server always
assigns its first client peer-id 0 and stamps that id on the DATA_V2 packets it
sends back, so two servers both want to be "peer 0" on our single device.

### Two ids per peer, and a socket per server

uvpn separates the two notions of "peer id":

- **`dco_peer_id`** the locally-unique kernel/netlink handle, assigned from
  `next_peer_id++`. Always unique across all sessions in this instance.
- **`peer_rx_id` / `peer_tx_id`** the id on the wire, i.e. the peer-id the
  server pushed. Two servers may both push 0; that is allowed.

To let the kernel tell two same-rx_id peers apart, **each pulled remote gets its
own dedicated ephemeral-port UDP socket** (`struct remote_slot.udp_sock` in
`main.c`; bound once at startup; `NULL` for non-pull). The peer is then registered
with `ldco_new_peer()` using its unique `dco_peer_id` as the handle but
`rx_id = tx_id =` the pushed peer-id, plus the per-remote socket. The kernel
matches inbound DATA_V2 on `rx_id` and breaks ties between same-rx_id peers by
the **receiving socket** (the `OVPN_A_PEER_RX_ID` attribute). This attribute
is **not in mainline ovpn**: it comes from ovpn patches that are not merged
yet, so pull mode on the kernel backend needs a module built with them.
Without one, libdco's `ldco_new_peer()` returns `-EOPNOTSUPP`, and uvpn says
so and leaves the link down instead of reconnecting. libdco's userspace
backend implements the same lookup (`udco_rx`). Mesh-only deployments do not
need it, because there `rx_id == dco_peer_id` and the attribute is simply
omitted; they rely only on `OVPN_A_PEER_TX_ID`, which mainline has.

```
  pulled server S1 (pushes peer-id 0)      pulled server S2 (pushes peer-id 0)
        |                                        |
   socket fdA  rx_id=0 tx_id=0              socket fdB  rx_id=0 tx_id=0
   dco_peer_id=7 (unique handle)           dco_peer_id=8 (unique handle)
        \________________  ___________________/
                         \/
            kernel disambiguates by (rx_id, receiving socket)
                     on the one shared MP device
```

The shared main socket is reused only for mesh/responder sessions and for the
stock-p2p fallback, where `rx_id = tx_id =` the p2p peer-id derived from the
TLS exporter; at most one such peer per instance, since they share that socket.

### The pull exchange and deferred key install

A pulled, initiating session takes a detour through `SESS_PULL` (`session.c`):
after key_method_2 it sends `PUSH_REQUEST` and waits. Key install is deferred
because a `--mode server` peer only generates its data keys when it sends the
`PUSH_REPLY`. `apply_push_reply` parses the reply and applies the options uvpn
implements:

- `ifconfig` (subnet topology) and `ifconfig-ipv6 ADDR/PLEN [PEER]`, in the
  network settings while the session is up;
- `peer-id` (stamped both directions, as above);
- `cipher` (must be AES-256-GCM);
- `route-gateway` / `route-ipv6-gateway`, and `route` / `route-ipv6`, routed
  via the VPN gateway as next-hop and registered with the data plane
  (`dco_route_add`) so a routed subnet resolves to the serving peer;
- `ping` / `ping-restart`;
- DNS servers and `redirect-gateway`, in the network settings (an embedder
  applies them; the standalone daemon logs and ignores them, deliberately
  never touching the host resolver or default route). uvpn announces
  `IV_PROTO_DNS_OPTION_V2`, so a stock 2.7 server pushes its `dns server N`
  settings. Each server's addresses (on port 53) go in with its
  `resolve-domains`, the names it is for (none: all names), lowest `N`
  first; a server outside the tunnel is left out. A server whose `transport` is DoT or DoH is
  not used; `search-domains`, `dnssec` and `sni` are logged and ignored.
  Older servers' `dhcp-option DNS`/`DNS6` still work, unless a usable
  `dns server` is pushed too;
- `auth-token` / `auth-token-user`, which transparently replace the
  password/username on every later renegotiation, so token-validated rekeys
  never re-hit the server's verify script.

A renegotiation skips the push exchange entirely (the pushed options are already
in effect), exactly like stock.

### Source-address pinning

Because the single MP device carries one pushed address per server, a host route
to a peer must pin the session's own pushed address as the route `src`
(`peer_route`, the `psrc` hint). Without it the kernel would pick the first
address on the device, possibly another server's, which that server then drops
as a bad source. When one server dies, its `peer_del` recovers only that
session (fresh `dco_peer_id`, a possibly different pushed address re-installed)
while the other tunnels are untouched.

## Rekey and exit notification

**Periodic rekey** (`--reneg-sec`, default 3600, 0 = off) is the protocol's soft
reset: a complete fresh TLS handshake + km2 exchange runs *inside* the live
session under the next 3-bit `key_id` (0 is only ever the initial negotiation;
the counter wraps 7 to 1). Session-ids, the tls-crypt stream, and the
`is_initiator` role all carry over. The data plane keeps running on the old key
the whole time; the new key is staged in the secondary DCO slot and atomically
promoted with `dco_swap_keys()`. The old key keeps decrypting in-flight packets
until the next rekey overwrites it.

Wire mechanics (`session.c`, `session_rekey_start`/`handle_soft_reset`): the
starter resets its reliable windows and sends `P_CONTROL_SOFT_RESET_V1` as
packet-id 0 of a fresh send stream; the receiver consumes it before its old
receive window (which would otherwise discard pid 0 as a duplicate), joins under
the same `key_id`, and mirrors a SOFT_RESET as packet 0 of its own fresh stream.
Both sides run the `--reneg-sec` timer, and a completed rekey resets both, so
the faster side always initiates; the kernel's `key_swap_needed` notification
(`on_key_swap_needed`, packet-id space running low) also triggers one. A stalled
rekey is reaped by the 30s handshake-age timeout.

**Explicit exit notification** (`session.c`, `session_teardown`): when an ACTIVE
session is torn down locally, uvpn sends the NUL-terminated string `"EXIT"` as a
TLS control-channel message (a regular `P_CONTROL_V1`, authenticated and bound
to the session) so the peer reconnects within seconds instead of waiting for its
keepalive timeout. It is fire-and-forget (the session dies right after, so no
retransmission). The receiver, reading post-establishment control messages in
the `SESS_ACTIVE` case, reacts by going to `SESS_ERROR`. Crash death still
recovers via the DCO keepalive path.

## Authentication

A server is always verified by X.509; a mesh peer by its `<peer>` block, which
names it by raw key or by certificate fingerprint. A node may hold both a raw
key (its mesh identity) and a certificate (for servers, and for X.509 `<peer>`s).

- **X.509** a server by repeatable `--peer-fingerprint` (the cert is accepted if
  it matches *any* entry; `verify_peer_fingerprint_cb`) or else `--ca`; a
  `<pull>` block that sets either uses only its own (and, setting both, its
  fingerprints). A mesh peer by the
  `peer-fingerprint` of its `<peer>`. With
  `remote-cert-tls server` (global, for every server, or in a `<pull>` block,
  for that one) a pulled server must also present a TLS *server* certificate
  (keyUsage present, EKU serverAuth — stock's semantics), checked on the leaf
  in the verify callback, so a fellow client of the same CA cannot pose as the
  server. uvpn never connects to clients, so only the `server` variant exists,
  and it does not apply to mesh peers.
- **Raw key (WireGuard-style)** a node authenticates with a post-quantum
  **ML-DSA-65** key (FIPS 204; `rawkey.c`). Its `privkey` is the key's
  32-byte seed, from which the key pair is rebuilt at load. Peers pin a
  `pubkey`: the SHA-256 hash of the DER SubjectPublicKeyInfo, which names the
  algorithm too. A node lists each trusted peer as a `<peer>` block (`name` +
  `pubkey`, optional `remote` lines to dial it, and optional `vpn-ip` lines
  pinning the VPN addresses that peer may claim). Its own top-level `pubkey`
  is optional, and checked against `privkey` when given. In TLS the key is an
  **RFC 7250 raw public key**: no certificate is made. A mesh session sends a
  raw key if the node has one, else its certificate, and accepts either, so
  raw-key and certificate nodes mix in one mesh. A peer without RFC 7250
  support (a stock OpenVPN-compatible peer) cannot complete a handshake with
  a raw-key node: it needs a node that authenticates by certificate. `verify_peer_entry_cb`
  matches what the peer presented against the `<peer>` list, the same any-of
  model as fingerprints. A raw key must be ML-DSA-65, and matches only a
  `pubkey`; a certificate matches only a `peer-fingerprint`. Each match is
  recorded with its kind (`SESSION_ID_RAWKEY` or `SESSION_ID_CERT`), and a
  rekey must present the same kind and bytes. The session adopts the matched
  peer's `name` as its identity. `uvpn --genkey` prints a fresh key as
  ready-to-paste directives. tls-crypt stays mandatory.

  The three 44-character values a raw-key config holds (`privkey`,
  `pubkey`, a tls-crypt seed) are all base64 of 32 bytes, so the loader
  refuses a tls-crypt seed equal to a `<peer> pubkey`, our own `pubkey` or
  our `privkey`, and a `<peer> pubkey` equal to our `privkey`.

  **Reserved algorithm tags.** An untagged `privkey` or `pubkey` means
  ML-DSA-65, permanently. A future algorithm will be written
  `<alg>:<base64>` (for example `privkey mldsa87:<base64>`). Base64 never
  contains `:`, so the forms cannot be confused, and today any value
  containing `:` is refused.

  **Responder cost.** A responder signs its first flight, with ML-DSA about
  half a millisecond, before it knows who is calling, and that flight is
  several kilobytes. So the responder feeds TLS nothing until the initiator
  has acknowledged its reset under its session id, which a spoofed source
  cannot do. It also starts at most 64 inbound handshakes a second
  (`RESPONDER_START_RATE`), on top of the per-host cap on unauthenticated
  sessions. A handshake counts when its first TLS data arrives, after that
  echo, so replayed or spoofed resets cannot use up the budget.

## Configuration

Options come from the command line (`--opt args`) and/or an OpenVPN-compatible config
file (`--config FILE`, mixable, processed in order). Parsing is in `config.c`
(`apply_option`, `store_inline`, `config_load_depth`) and the config buffers
(at most 16 files per parse, includes counted) stay alive until the run ends,
then are cleansed and freed, so option values and inline PEM material are used
in place (no copies). Notable rules:

- **`remote HOST [PORT] [PROTO]`** is in the OpenVPN-compatible style: host and port are *space-separated*
  (not `HOST:PORT`), an IPv6 host is bare (no brackets), and the port defaults
  to `--port`. IPv6 `--remote`s on the command line use the `[addr]:port` form.
- **Inline blocks** `<ca>`, `<cert>`, `<key>`, `<tls-crypt>`, `<tls-crypt-v2>`,
  `<peer-fingerprint>` (one per line), `<connection>` (failover addresses of the
  server: `remote` and `proto` only), `<pull>` (another server) and `<peer>` (a
  mesh peer). `<auth-user-pass>` (two lines: user, pass) is a uvpn extension.
  Inline material takes precedence over the corresponding path option.
- **`auth-user-pass`** (global) requires the server of the bare remotes (an
  error on the command line; ignored with a warning in a config file), and its
  credentials go to that server only — never to a `<pull>` or a mesh peer. A
  `<pull>` may carry its own (`auth-user-pass FILE` or a nested
  `<auth-user-pass>` block) and sends only those, so each server gets only its
  own; each link keeps a private copy, the inline text is erased
  from the config buffer once copied (or once a block holding it is refused),
  and every copy is wiped when the run ends.
- **Links** are at most 16 (the server, the `<pull>` blocks and the dialed
  `<peer>`s), each with at most 16 failover addresses.
- **Reload** (`SIGHUP`) sets up every link the new config wants exactly as it
  would run, with the new globals, and keeps a running link only if it is
  identical: same addresses, name, `remote-random`, `remote-cert-tls` and
  credentials presented or verified with (cert, key and ca files by path, so a
  file replaced in place applies at the next handshake; tls-crypt keys and
  auth-user-pass by content, re-read on every reload, so they must stay
  readable). Any other link is torn down and the new one dialed. A kept
  `<peer>` link adopts its reloaded `<peer>`, a session whose `<peer>` or
  server fingerprint is gone is revoked, and an inbound session whose
  `<peer>`'s tls-crypt key changed (its own, or the global one it uses) is
  dropped, leaving the other peers' sessions alone; a `<peer>` whose
  iroutes changed keeps its sessions, which take the new ones (see
  [Mesh mode](#mesh-mode)). `keepalive`,
  `reneg-sec`, `redirect-gateway` and the global cert/key apply to new
  sessions. `dev`, `port`, `proto`, `ifconfig`,
  `ifconfig-ipv6` and `privkey`/`pubkey` need a restart: a reload changing one
  is refused, as is one that fails to parse or set up, changing nothing.
  An applied reload ends with `reload: applied` in the log, once the
  system's routes and addresses match the new config: the line to wait for
  (the earlier `reload:` lines come while it is still being applied).
  A config may have nobody to connect to (stand-by): it starts and reloads
  with a warning, and a reload to it revokes every session, the last
  `<peer>` included; with no `<peer>` no inbound handshake is accepted.
- **Strictness differs by source.** The command line is strict: an unknown
  `--opt` is a typo and aborts. A config file is lenient: any option uvpn does
  not implement is skipped with a warning, as are unknown inline blocks and
  surplus trailing args on a known option (the `OPT_UNKNOWN` sentinel). So a
  stock OpenVPN-compatible config can be fed unmodified.

## Platform abstraction and embedding

All system-level effects go through `struct uvpn_platform_ops` (`uvpn.h`):
`commit` of the network settings, a periodic `peer_status`, `auth_pending`
for off-band authentication and a `socket_created` hook.

The optional `peer_status` hook is for a GUI: every peer's state
(connecting, up, down, waiting), counters and what its server pushed,
every 2 seconds and right away when a state changes; a peer left out of
the list is gone.

The network settings (`struct uvpn_netset`, `netset.h`) are the complete set in
effect: the tun's addresses, routes (with an optional next-hop gateway and
source; a mesh peer's iroutes go via its VPN address), a redirect per
family, the peers' transport addresses to keep outside the tunnel when a
redirect or route of the set covers them, and DNS. `main.c` builds the set from
the static addresses and every session that is up, in the order they came
up, and commits it whole when it differs from what is in effect: checked
at startup, when a session comes up or goes, and every 2 s, which retries a
failed commit and keeps the transport addresses outside the tunnel current.
The empty set goes at exit. DNS for all names brings the DNS block, which a
platform that can (uvpn-service on Windows) applies by blocking DNS outside
the tunnel, in a split tunnel too. A session whose addresses or redirect cannot
go in (`netset_check`) fails; a route or DNS server that breaks a rule is
left out and logged.
The default route of a family stays with the oldest session that asks for
it, and passes to the next when that one goes. When the platform cannot
apply a set as a session's settings go in, that session fails; any other
failed commit is retried on the next tick. The default implementation
applies the difference to what is in effect (`netset_apply`) with `ip(8)`,
with no rollback: what went in before a failure stays until the retry;
pushed DNS and redirect-gateway it logs and ignores. On Windows uvpn sets
nothing itself: run by uvpn-service, its helper (`docs/PRIVSEP.md`), it
sends each set over the channel as one `net-set`, which the service checks
and applies, DNS and redirect-gateway included. Without the helper it does
not start there.
Managed-tun mode (`--tun-fd`, selected by an Android-style embedder) swaps in
an implementation that logs each set as `managed-tun: set` lines instead of
touching the host, and forces the udco backend over the embedder's fd.

An embedder's tun (Android's `VpnService`) carries one address per family and
cannot source packets per route, so uvpn fixes which: the static `ifconfig` /
`ifconfig-ipv6` address when there is one (a stock `/BITS` suffix is dropped at
parse time: uvpn routes each peer), else a placeholder (`192.0.0.8`, the RFC
7600 dummy address, and `fd00:6e:706e::1`). The set carries one only for a
family the tunnel carries, a static address or one a pulled server pushed,
so the embedder's device takes exactly the families in use; a pushed route
of a family its server pushed no address of is left out, as nothing could
come back to it. Each pulled server's address comes as a route to its
subnet. Mesh peers see the static address as is; each pulled server's
traffic is source-NAT'd from the tun's address to the address that server
pushed (`ldco_peer_set_snat`, in `session.c`'s `session_apply_snat`), so
servers stay independent of each other and of the mesh. With a static
address the set is committed at startup, with no peer up yet, so the tun
exists before any peer connects and a node that only accepts peers works;
without one, the first set is empty until a session is up.

Such a device knows one DNS server set (iOS and macOS) or no domains at
all (Android). With more than one DNS record, or a record for some names
on a device that cannot scope DNS (one whose table has `resolve_outside`),
uvpn tells it one resolver per family, A: the first server of that family
of the record for all names, else of the first record with one. The set it commits holds that one record, for all names or for
the union of the domains (at most 8: on iOS and macOS names under the
others are resolved outside). The data plane (libdco's inner filter,
`src/splitdns.c` around `dnssplit/`) reads each UDP query to A:53 and
sends it to the first server of its record of the packet's family; the
reply, matched on client, port, query ID and server, comes back from A.
The DNS message is never changed, so DNSSEC and EDNS hold. A record with
no server of that family answers SERVFAIL. A name no record holds goes,
on a device that scopes DNS, to the system's resolver (it is not in the
domains), on Android to `resolve_outside`, whose answer `uvpn_dns_answer`
puts back (one over 4096 bytes becomes SERVFAIL). TCP to A:853 is dropped,
so a system trying DNS over TLS falls back to port 53. Each committed DNS
server has a host route in the data plane to the earliest session that
pushed it, so queries reach it with several peers up. What it gives up:
the other servers of a record (no failover), a query sent to A for
another record's name (`dig @A`) going to that record's server, a
truncated reply's retry over TCP, which goes to A, replies in fragments,
and ICMP errors for a redirected query, which name the record's
server.

Every 2s the poll loop reads each active peer's tunnel-payload counters
(`dco_get_peer_stats`) and reports every peer through `peer_status`, with
its addresses (a server's pushed ones, a mesh peer's VPN ones) and what its
server pushed.

An embedder includes `include/uvpn.h` alone: it declares everything above
an embedder uses, with a `uvpn_` prefix. Besides `uvpn_main` and the stop,
reload and challenge-response calls, an embedder can validate a config without running it: `uvpn_check_config` parses
the file, validates its raw keys, loads its tls-crypt keys and credential
files, sets up every link and reads every cert, key and ca, returning the
messages it logged (captured per thread, so it is safe while uvpn runs) and
keeping nothing of the config. It does not check that a key matches its cert.

## Wire compatibility and interop

The control channel is byte-compatible with the stock OpenVPN-compatible
implementation 2.6+, so any of these
must change only in lockstep with stock's `ssl.c`/`crypto.c`: the key_method_2
framing, the EKM labels, the `struct key2` data-key layout, and tls-crypt's
direction mapping (server encrypts with `keys[0]`).

uvpn interoperates with a stock p2p TLS listener (`--tls-server` without
`--mode server`) and with regular `--mode server` servers it pulls from. Two
fallbacks cover stock's missing uvpn extensions: a peer that announces no
`IV_ID` is matched/stamped with the p2p DATA_V2 peer-id an OpenVPN-compatible
peer uses, derived from the exporter label `EXPORTER-OpenVPN-p2p-peerid`, and
a peer that announces no `IV_IPV4` gets its VPN IP from the optional second
`--ifconfig` argument (the stock p2p "local remote" semantics). `IV_PROTO=174`
(DATA_V2 + REQUEST_PUSH + TLS_KEY_EXPORT + NCP_P2P + CC_EXIT_NOTIFY) makes the
peer enable DATA_V2 with that peer-id in p2p mode.

Not supported: net30 topology, compression.

### Packet-size invariants

The wire format adds up to 94 bytes around the TLS payload: plaintext framing
(ACK block up to 41 + packet-id 4) plus tls-crypt overhead (header 9 +
packet-id 8 + HMAC tag 32), `CTL_MAX_OVERHEAD`. `flush_tls_output` chunks TLS
bytes to `CTL_MAX_WIRE - CTL_MAX_OVERHEAD`, so a control datagram is at most
1232 bytes: the IPv6 minimum MTU (1280) minus the IPv6 and UDP headers. It
therefore never needs IP fragmentation, on any path. A fragmented chunk is
easily overtaken by the next one, and a stock server silently drops a new
client's packets that arrive before its first (the stateless-HMAC
handshake), which cost a full retransmit timeout on a 1416-MTU mobile link.
The receive buffer in `main.c` is deliberately larger than `MAX_PKT_SIZE` so
an oversized datagram arrives intact and fails authentication visibly instead
of being silently truncated by `recvfrom()`.
