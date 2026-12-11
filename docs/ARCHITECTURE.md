# uvpn architecture

uvpn is a minimal, mesh-capable OpenVPN daemon (MPL-2.0) and the
primary consumer of **libdco**. It implements only the OpenVPN **control
channel** in userspace; the data channel runs behind libdco's API. This
document describes how the pieces fit together, with particular attention to
the two deployment shapes that drive most of the design: **mesh mode** (peers
connecting to each other) and **multi-server mode** (one instance pulling from
several `--server` instances at once).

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

uvpn speaks the OpenVPN control channel (TLS over an authenticated datagram
framing) and, once a session's data-channel keys are derived, installs them
into libdco and steps out of the data path. With the kernel DCO backend, data
packets never touch this process at all; with libdco's userspace backend
("udco", `LIBDCO_BACKEND=userspace`, e.g. Android), they surface on the UDP
socket and uvpn hands them straight to `dco_rx()`. Everything uvpn does is
control plane: bind a port, accept inbound sessions and initiate one per
`--remote`, run TLS + key_method_2 per peer, register the peer and its keys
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
| `src/session.c/.h` | per-peer state machine, TLS over memory BIOs, km2 build/parse, peer + key install, host routes, teardown, rekey, pull mode, simultaneous open |
| `src/config.c/.h` | option parsing (CLI + OpenVPN-style config file with inline blocks); owns `struct args` |
| `src/reliable.c/.h` | ARQ windows + exponential retransmission for control packets; piggybacked ACKs |
| `src/tls_wrap.c/.h` | tls-crypt (AES-256-CTR + HMAC-SHA256 SIV) wrapping of every control packet; directional keys |
| `src/crypto.c/.h` | data-key split of the exported key material (AES-256-GCM keys + nonce tails) |
| `src/rawkey.c/.h` | WireGuard-style raw Ed25519 authentication (in-memory self-signed certs) |
| `src/platform.c/.h` | `struct platform_ops`: tun/route/DNS effects, shelled to `ip(8)` by default, delegated to an embedder in managed-tun mode |
| `src/proto.h` | opcodes and packet-header helpers |
| `src/log.c/.h` | timestamped stderr logger; `plogmsg(peer, ...)` prefixes the remote |

## Roles, not client/server

uvpn has no client/server split. `session_cfg.is_initiator` (`session.h`) is
the single bit that decides everything: the **HARD_RESET sender** is OpenVPN's
"client" for every protocol and crypto purpose. That means the initiator sends
the `pre_master` wire field, takes the client side of `key_material_split`,
uses the client-direction tls-crypt key, and drives TLS in connect state. The
responder is the mirror.

One process runs both roles at once: it is initiator toward each `--remote` and
responder toward anyone who connects in. So the SSL context is built with the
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
`CRYPTO_memcmp`s. Both `Ke`/`Ka` come from the 512-byte static key, split by
direction. This means a mis-delivered packet (wrong peer, wrong direction)
fails authentication and is dropped, which is what makes the crypto-free demux
safe.

With a tls-crypt-v2 client key, the first reset is a HARD_RESET_CLIENT_V3
that carries the wrapped client key, from which the server learns the
client's tls-crypt key. uvpn does not do early negotiation (stock resends the
wrapped key in a P_CONTROL_WKC_V1), so a server with `tls-crypt-v2 ...
force-cookie` drops its resets; the default, `allow-noncookie`, works.
A client key is only for connecting to a server: it is loaded without a
responder view, and while one is in use uvpn accepts no inbound session.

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
backoff until ACKed. ACKs (up to 8) are piggybacked on outgoing control
packets. A subtle but important rule lives in `send_control_pkt` (`session.c`):
until the session is `SESS_ACTIVE`, it re-ACKs the peer's last in-order packet
on *every* control packet. This is the guard against the
stateless-HMAC-handshake reorder hazard (and `--mode server`'s CVE-2025-13086
cookie check): uvpn splits its ClientHello across several packets and the ACK
that carries the server's cookie must be present whatever order the chunks
arrive in.

**TLS** runs over memory BIOs, not a socket: `bio_in`/`bio_out` (`session.c`,
`session_ssl_new`). `flush_tls_output` pulls ciphertext out of `bio_out` in
chunks of `MAX_PKT_SIZE - 128` so that after tls-crypt and framing overhead the
datagram still fits under a 1500-MTU link.

**Key exchange is post-quantum by default**: every session runs TLS 1.3 with
the hybrid ML-KEM groups `X25519MLKEM768` and `SecP384r1MLKEM1024`
(`TLS_PQ_GROUPS` in `session.c`). `tls-groups` replaces that list, as in
stock, for instance to add `X25519` for a server without ML-KEM. Like the
other settings for connecting it may be a server's own (`<peer>`,
`<connection>`); inbound and mesh sessions use the top's. A session that ends
on a group outside the hybrid ones logs a warning. A server without ML-KEM
does not answer the ClientHello at all, so when a pulled session with the
default groups times out in its handshake, uvpn suggests `tls-groups`, once
per remote. TLS 1.2 is refused,
session tickets are off so every handshake runs a full key exchange, and the
negotiated group is checked against the offered list once the handshake
completes. Each handshake logs its TLS version and group.

**key_method_2** (`session.c`, `km2_write`/`km2_read`; `crypto.c`) is the stock
OpenVPN framing: `[u32 0][u8 2]`, then `pre_master` (initiator only), two random
blocks, and length-prefixed options / username / password / peer-info strings.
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
libdco adds and removes OpenVPN's 2-byte length prefix and keeps one ordered
send queue per connection, shared by control and data packets; a connection
that fails is reported through `socket_closed`, and uvpn tears its session
down after the event pass. Keeping the transport behind libdco's API is what
lets a backend whose data plane owns the sockets itself (such as a Windows
driver) be added without touching uvpn. Managed-tun mode (`--tun-fd`, for
Android embedding) forces the userspace backend and points it at the
embedder's fd.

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
3. else, if the packet is a `HARD_RESET_CLIENT_V2`, verify it under the
   responder tls-crypt key and, if it authenticates and the admission rules
   below allow, **create a responder session**;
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
`now_secs()` (`clock.h`), i.e. `CLOCK_BOOTTIME`: monotonic, so wall-clock steps
(NTP, RTC) neither mass-reap sessions nor freeze reaping, and still counting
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

In a mesh, every instance both listens on `--port` and initiates one session
per `--remote`. A peer pair may be configured in one direction (the usual case)
or in **both** directions, which triggers the simultaneous-open dance below.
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
  WireGuard's AllowedIPs); no two live sessions may hold the same address (see
  [session takeover](#mainc-sockets-demux-the-session-table-reconnect)); and a
  rekey must announce the same addresses and authenticate the same identity as
  the initial negotiation.

IPv6 is first-class throughout: the transport endpoint and each inner VPN
address are independent, and a session may carry a v4 address, a v6 address, or
both. Fully IPv6-only meshes work (no IPv4 anywhere).

### Simultaneous open

If both ends list each other as `--remote`, both send `HARD_RESET_CLIENT_V2`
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

uvpn can also be a plain client of one or more `--mode server` servers via
`--pull` (`client` is accepted as an alias and reduced to `pull`). All
sessions, mesh peers and pulled servers alike, live on the one MP device. The
hard problem multi-server solves is **peer-id collision**: a stock server always
assigns its first client peer-id 0 and stamps that id on the DATA_V2 packets it
sends back, so two servers both want to be "peer 0" on our single device.

### Peers and failover

The configuration is a list of peers (`struct peer_cfg`), each with its
settings and its remotes:

- the profile's own server, named `profile`: the `remote` lines and
  `<connection>` blocks at the top of a stock profile, with `pull`, using the
  settings given at the top;
- a server in a `<peer>` block with `pull` (or `client`): its own remotes and
  settings, given inline or as `config FILE` (a profile of its own), taking
  nothing from the top of the config;
- a mesh peer in a `<peer>` block (`pubkey`); and, without `pull`, each remote
  at the top, a mesh peer of its own as it always was.

A peer has one session at a time. Its remotes are alternatives, as in stock: a
profile that lists several gateways makes one session, not one per gateway.
uvpn starts with the first (`remote-random` shuffles them at start) and moves
on to the next when its session fails: TLS or authentication errors, the
keepalive timeout, or no answer within `server-poll-timeout` (default: the
handshake window). Once every remote has been tried it waits, with the usual
back-off, before starting over; a session that comes up resets the back-off.
Different peers run at the same time: that is how uvpn connects to several
servers. A `<connection>` is a remote with settings of its own; what it does
not set it takes from its peer. A reload adds and removes remotes, matched by
peer and address; removing the remote in use ends its session, and the peer
starts again from its first remote.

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
libdco's userspace backend implements the same lookup (`udco_rx`). Mesh-only
deployments do not need it, because there `rx_id == dco_peer_id` and the
attribute is simply omitted; they rely only on `OVPN_A_PEER_TX_ID`, which
mainline has.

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

- `ifconfig` (subnet topology) and `ifconfig-ipv6 ADDR/PLEN [PEER]`, installed
  on the tun and removed at teardown;
- `peer-id` (stamped both directions, as above);
- `cipher` (must be AES-256-GCM);
- `route-gateway` / `route-ipv6-gateway`, and `route` / `route-ipv6`, installed
  via the VPN gateway as next-hop and registered with the data plane
  (`dco_route_add`) so a routed subnet resolves to the serving peer;
- `ping` / `ping-restart`;
- DNS servers and `redirect-gateway`, reported through `platform_ops` (an
  embedder applies them; the standalone daemon logs and ignores them,
  deliberately never touching the host resolver or default route). uvpn
  announces `IV_PROTO_DNS_OPTION_V2`, so a stock 2.7 server pushes its
  `dns server N` settings. Each server's addresses (on port 53) are
  reported with its `resolve-domains`, the names it is for (none: all
  names), lowest `N` first. A server whose `transport` is DoT or DoH is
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

**Periodic rekey** (`--reneg-sec`, default 3600, 0 = off) is OpenVPN's soft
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

Two mutually exclusive modes:

- **X.509** repeatable `--peer-fingerprint` (the cert is accepted if it matches
  *any* entry; `verify_peer_fingerprint_cb`) and/or `--ca`. With
  `remote-cert-tls server` a pulled server must also present a TLS *server*
  certificate (keyUsage present, EKU serverAuth — stock's semantics), checked on
  the leaf in the verify callback, so a fellow client of the same CA cannot pose
  as the server. uvpn never connects to clients, so only the `server` variant
  exists, and it does not apply to mesh peers.
- **Raw key (WireGuard-style)** a node authenticates with a raw **Ed25519**
  keypair given as base64 (`rawkey.c`). It sets its own `privkey`/`pubkey` and
  lists each trusted peer as a `<peer>` block (`name` + `pubkey`, plus optional
  `vpn-ip` lines pinning the VPN addresses that peer may claim). The control
  channel is still OpenVPN TLS, so the keypair is wrapped in an **in-memory
  self-signed certificate** (never on disk, never a trust anchor);
  `verify_peer_rawkey_cb` pins the peer's presented public key (its canonical
  SPKI) against the `<peer>` list, the same any-of model as fingerprints but
  keyed on the key, and the session adopts the matched peer's `name` as its
  identity. Ed25519 certificate signatures need TLS 1.3, which every session
  requires anyway. `uvpn --genkey` prints a fresh keypair as
  ready-to-paste directives. tls-crypt stays mandatory in both modes, and
  for every peer uvpn answers. Only a server uvpn pulls from may go without
  it, as stock allows: its control packets then go unwrapped, TLS still
  authenticates the server, but anyone can reach its TLS handshake.

## Configuration

Options come from the command line (`--opt args`) and/or an OpenVPN-style config
file (`--config FILE`, mixable, processed in order). Parsing is in `config.c`
(`apply_option`, `store_inline`, `config_load_depth`) and the config buffer
stays alive for the process lifetime, so option values and inline PEM material
are used in place (no copies). Notable rules:

- **`remote HOST [PORT]`** is OpenVPN style: host and port are *space-separated*
  (not `HOST:PORT`), an IPv6 host is bare (no brackets), and the port defaults
  to `--port`. IPv6 `--remote`s on the command line use the `[addr]:port` form.
- **Inline blocks** `<ca>`, `<cert>`, `<key>`, `<tls-crypt>`,
  `<tls-crypt-v2>`, `<peer-fingerprint>` (one per line), `<connection>` (a
  remote with settings of its own) and `<peer>` (a mesh peer, or a server with
  its own remotes and settings; see [Peers and failover](#peers-and-failover)).
  `<auth-user-pass>` (two lines: user, pass) is a uvpn extension. Inline
  material takes precedence over the corresponding path option.
- **`auth-user-pass`** requires `pull`, as in stock (an error on the command
  line; ignored with a warning in a config file), and its credentials only ever
  go to a server we pull from — never to a mesh peer. A `<peer>` server or a
  `<connection>` may carry its own (`auth-user-pass FILE` or a nested
  `<auth-user-pass>` block), so each server gets only its own; each remote
  resolves and keeps a private copy, the inline text is erased from the config
  buffer once copied, and the copies are wiped when the remote goes.
- **Strictness differs by source.** The command line is strict: an unknown
  `--opt` is a typo and aborts. A config file is lenient: any option uvpn does
  not implement is skipped with a warning, as are unknown inline blocks and
  surplus trailing args on a known option (the `OPT_UNKNOWN` sentinel). So a
  stock OpenVPN config can be fed unmodified.

## Platform abstraction and embedding

All system-level effects go through `struct platform_ops` (`platform.h`): link
up, address add/del, route add/del (with an optional next-hop gateway and source
hint), DNS, redirect-gateway, a `configured` one-shot, a periodic `stats`
callback, and a `socket_created` hook. The default implementation shells out to
`ip(8)`. Managed-tun mode (`--tun-fd`, selected by an Android-style embedder)
swaps in an implementation that reports configuration via log lines instead of
touching the host, and forces the udco backend over the embedder's fd.

Once a session's address, routes, and DNS are all reported, the `configured`
one-shot fires (the signal an embedder establishes its tun on). Every 2s the
poll loop sums per-peer tunnel-payload counters across active peers
(`dco_get_peer_stats`) and reports them through `stats`. The standalone daemon
ignores both; the Android JNI bridge forwards stats to the app UI.

## Wire compatibility and interop

The control channel is byte-compatible with stock OpenVPN 2.6+, so any of these
must change only in lockstep with stock's `ssl.c`/`crypto.c`: the key_method_2
framing, the EKM labels, the `struct key2` data-key layout, and tls-crypt's
direction mapping (server encrypts with `keys[0]`).

uvpn interoperates with a stock p2p TLS listener (`--tls-server` without
`--mode server`) and with regular `--mode server` servers via `--pull`. Two
fallbacks cover stock's missing uvpn extensions: a peer that announces no
`IV_ID` is matched/stamped with the p2p DATA_V2 peer-id an OpenVPN-compatible
peer uses, derived from the exporter label `EXPORTER-OpenVPN-p2p-peerid`, and
a peer that announces no `IV_IPV4` gets its VPN IP from the optional second
`--ifconfig` argument (OpenVPN p2p "local remote" semantics). `IV_PROTO=174`
(DATA_V2 + REQUEST_PUSH + TLS_KEY_EXPORT + NCP_P2P + CC_EXIT_NOTIFY) makes the
peer enable DATA_V2 with that peer-id in p2p mode.

Not supported: net30 topology, compression.

### Packet-size invariants

The wire format adds up to 94 bytes around the TLS payload: plaintext framing
(ACK block up to 41 + packet-id 4) plus tls-crypt overhead (header 9 +
packet-id 8 + HMAC tag 32). `flush_tls_output` chunks TLS bytes to
`MAX_PKT_SIZE - 128` so the wire size stays under the 1472-byte UDP payload of a
1500-MTU link. The receive buffer in `main.c` is deliberately larger than
`MAX_PKT_SIZE` so an oversized datagram arrives intact and fails authentication
visibly instead of being silently truncated by `recvfrom()`.
