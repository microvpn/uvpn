# What a GUI shows: the status contract

Status: in use on Windows (uvpn-windows' GUI and service, protocol v1).

A uvpn GUI shows a session: which profile is connected, its peers, their
traffic, and a server's request to sign in. Each platform has its own GUI
in its own language, and its own way to reach whatever runs uvpn (a
service, a Network Extension, a VPN service). This document is what they
share: what the status says, what a GUI works out from it, and how a GUI
cleans what servers send before showing it. It holds no code. The test
vectors in `test/vectors/` are the cases each GUI's own code must pass.

The status is built from uvpn's notices to its helper (PRIVSEP.md,
"Notices" and "Peers"), by whatever runs uvpn on the platform; this
document calls that the **host**. Protocol v1, at the end, is one way to
carry it, the one Windows uses.

## Contents

- [The session](#the-session)
- [Peers](#peers)
- [Signing in](#signing-in)
- [Rates, history and peaks](#rates-history-and-peaks)
- [Cleaning](#cleaning)
- [Protocol v1](#protocol-v1)
- [Test vectors](#test-vectors)

## The session

| field | value |
|---|---|
| `state` | `disconnected`, `connecting`, `connected` or `disconnecting` |
| `active` | the profile connected or being connected; empty when disconnected |
| `profile` | every profile the user can connect, one each |
| `uptime` | seconds since the session became connected, while it is |
| `dns-block` | `1` while DNS outside the tunnel is blocked |
| `peer` | each peer of the active profile, in uvpn's order (below) |
| `auth`… | a server's request to sign in (below) |

A session is **connected** while any of its peers is up (PRIVSEP.md,
"Peers").

When the host cannot be reached, or a request fails, the GUI has an
error text instead (cleaned, multi-line, 512) and shows the session as
`disconnected`.

## Peers

One per peer of the profile, sent for all of them from the start, so the
GUI can list them before any connects. A peer's fields:

| field | value | when |
|---|---|---|
| name | as in uvpn's log: the `<pull>`'s or `<peer>`'s `name`, else its first `remote` as `host:port` (so the server of the profile's own `remote` lines); a node that connected and is not a `<peer>` yet: its address | always |
| `kind` | `server` or `mesh` | always |
| `state` | `connecting`, `up`, `down` or `waiting` | always |
| `remote`, `proto` | the `remote` in use (`host:port`) and `udp` or `tcp` | not in `waiting` |
| `addr` | the address `remote` resolved to | once known |
| `vpn4`, `vpn6` | the peer's VPN addresses | in `up`, when it has them |
| `rx`, `tx` | bytes received from and sent to it, since it came up | in `up` |
| `stats-age` | milliseconds since uvpn read `rx` and `tx` (it does so every 2 s or so); the host's own | in `up`, when the host knows |
| `uptime` | seconds since it came up; the host's own | in `up` |
| `redirect` | `1`: its server takes all traffic of a family (it pushed `redirect-gateway` and has an address of that family) | in `up` |
| `dns` | its server's DNS servers | in `up`, when it pushed DNS |
| `domains` | the names those DNS servers are for; none: for all names | with `dns` |
| `routes` | the networks routed to it, `address/prefix` | in `up` |
| `retry` | seconds to the next attempt; 0: it is due now, or the name lookup for it runs | in `down` |

The states, as uvpn sends them:

- **`connecting`**: trying `remote`. A new `remote` comes with each attempt.
- **`up`**: connected.
- **`down`**: the session failed or was lost; the next try is in
  `retry` seconds, or now when it is 0. uvpn always plans one.
- **`waiting`**: a mesh peer without a `remote`, waiting to be
  called.

uvpn also sends `removed` for a peer gone: from the profile after a
reload, or a node outside it that disconnected; a host drops the peer
rather than pass it on.

A GUI ignores fields it does not know, so that a host can add some. A
field not sent takes its default: empty text, no number (counters 0),
`redirect` false, empty lists.

Where the fields come from: all from uvpn's peer report (the
`peer_status` hook in `src/platform.h`, `struct platform_peer`).
`addr` is its `transport`, not its `addr`, which holds the peer's
tunnel addresses. `redirect` is its `redirect4` or `redirect6`: one flag for either
family. `dns`, `domains` and `routes` are what its server pushed
(`netconf_peer_pushed()` in `src/netconf.c`): its DNS servers and their
names across its DNS records, and its routes, also those the network
settings leave out (they are logged). A mesh peer's `routes` are the
networks behind it (its iroutes), those of a family it has a VPN
address of. With several
servers that push `redirect-gateway` for a family, each shows
`redirect`; the settings hold the oldest one's. On Windows the service
gets these over the helper channel as `notice-peer` and `notice-stats`
(PRIVSEP.md); a host that embeds uvpn, such as a Network Extension,
sets the hooks itself.

## Signing in

A server may ask the user to sign in, and the request stays in the status
until that peer is up, down or gone, or the request times out:

| field | value |
|---|---|
| `auth` | a sequence number, new for each request: the GUI asks once per number |
| `auth-name` | what the server calls itself |
| `auth-peer` | the peer it is, when uvpn says |
| `auth-url` | a page to sign in on; open it only if it starts with `https://` (any case) |
| `auth-challenge` | a question, in plain text |
| `auth-echo` | `1`: the answer may be shown as it is typed |

There is one of `auth-url` or `auth-challenge`. The answer to a
challenge goes back as one line of at most 511 bytes (the host's
`cr-response`). It is a secret: the GUI clears its copies once sent.

When the request goes away while the GUI is still asking, the GUI does
not open the page and drops the answer.

## Rates, history and peaks

uvpn gives only byte counters. The GUI polls the status about once a
second and works out from them:

- **Rates.** A peer's rate is the bytes between two *readings* of its
  counters, over the time between those readings. A reading is when uvpn
  read the counters: the poll's time minus `stats-age`. Polls come more
  often than readings, so dividing by the time between polls would give
  0 one second and double the next.
  - A reading is new when it is more than 500 ms after the last one
    (with `stats-age`), or later at all (without: the poll's own time is
    the reading).
  - Between new readings a peer keeps its rate; with none for 5 s, its
    rate is 0.
  - A peer that was not up at the last sample counts from 0 at that
    sample. Counters lower than before mean it came up again from 0:
    the rate is the new counter over the time.
  - Only peers `up` have a rate. The session's rate is the sum.
- **Samples.** At most one a second: a poll sooner than 1 s after the
  last sample changes nothing. A sample after a gap counts for each
  whole second of it, with the rate at the sample.
- **History.** The session's rates, one per second, the last 60, oldest
  first: the graph.
- **Peaks.** The most received and the most sent in the history, each on
  its own.
- **Totals.** The sums of `rx` and `tx` over the peers up.
- A session starts over (no history, no rates) when it disconnects, when
  the host cannot be reached, and when `active` changes.

## Cleaning

Everything that came from a server, or through uvpn from a profile, is
cleaned before it is shown: names, remotes, addresses, DNS, domains,
routes, errors, sign-in prompts and pages. The aim is that what the user
reads is what is there: no text hidden, reordered or forged by
invisible characters (U+202E, right-to-left override, can make a link
read as another host), and nothing long enough to push the rest out of
sight.

In order:

1. **Decode UTF-8.** Bytes that are not well-formed UTF-8 become U+FFFD,
   one for each *maximal subpart* (Unicode, chapter 3, "U+FFFD
   Substitution of Maximal Subparts"; the WHATWG Encoding Standard does
   the same). Overlong forms, surrogates (U+D800–U+DFFF) and values above
   U+10FFFF are ill-formed too. Swift's `String(decoding:as:)` and
   Python's `decode('utf-8', 'replace')` do this; check any other
   decoder against the vectors before relying on it.
2. **Tab** becomes a space.
3. **Drop** C0 controls (U+0000–U+001F) except U+000A in a multi-line
   field, DEL and C1 (U+007F–U+009F), and the invisible and
   bidirectional controls:
   U+061C, U+200B–U+200F, U+202A–U+202E, U+2060–U+2069, U+FEFF.
4. **Cut** at the field's limit, in code points after the above (dropped
   characters do not count): if any character is left after the limit,
   the text ends with "…" (U+2026) in its place. A text that fits, or
   whose rest was all dropped, has none.

The limits, in code points:

| field | limit | lines |
|---|---|---|
| peer name, `auth-name`, `auth-peer` | 64 | one |
| `kind`, `state`, `proto` | 16 | one |
| `remote` | 256 | one |
| `addr`, `vpn4`, `vpn6` | 64 | one |
| each of `dns`, each of `routes` | 64 | one |
| each of `domains` | 253 | one |
| error | 512 | multi |
| `auth-url` | 2048 | one |
| `auth-challenge` | 1024 | multi |

A list (`dns`, `domains`, `routes`) keeps its first 64 items. A number
is decimal digits only; anything else counts as absent.

## Protocol v1

How Windows carries the status, between uvpn-service and its clients
(uvpn-windows, `common/proto.h`). Another host may carry the same fields
its own way.

A message is UTF-8: `key=value` lines, then optionally an empty line and
a raw body. A key may repeat (`profile`, `peer`). A value is one line;
CR and LF are dropped when a message is made, so the multi-line fields
arrive as one line in v1. A failed request replies `ok=0 error=TEXT`.
One request gets one reply; a message is at most 512 KiB.

| request | reply |
|---|---|
| `cmd=hello` | `ok=1 version=1` |
| `cmd=status` | `ok=1`, the session's fields, each `peer=`, the `auth` fields |
| `cmd=connect name=N` | `ok=1` |
| `cmd=disconnect` | `ok=1` |
| `cmd=cr-response text=T` | `ok=1` |
| `cmd=add name=N` + body: the profile | `ok=1` |
| `cmd=remove name=N` | `ok=1` |
| `cmd=log since=SEQ [wait=MS]` | `ok=1 next=SEQ epoch=N` + body: the log's lines from `SEQ` on |

`peer=` is the peer's name, then its fields as space-separated
`key=value`; lists are comma-separated (`dns=10.8.0.53,fd00::53`). No
value holds a space. A token without `=` is ignored.

`log` with `wait` holds the reply until there is a line, at most 10 s.
`epoch` changes with each connection, whose log starts over: the GUI
then asks again from `since=0`.

Who may: anyone may connect, and the connection is theirs; `disconnect`,
`cr-response`, the log's lines and the `auth` fields are for its owner
and for managers only (others see no lines and no `auth`). `add` and
`remove` are for managers.

Platform notes (Windows): the messages go over one message-mode named
pipe, `\\.\pipe\uvpn`, a request and its reply per call. Managers are
administrators and members of Network Configuration Operators. The GUI
talks only to a pipe owned by SYSTEM, so another program cannot take the
pipe's name while the service is stopped.

## Test vectors

In `test/vectors/`, JSON, UTF-8:

- **`clean.json`**: `in_hex` (the input bytes, as they may not be
  UTF-8), `max` (the limit), `lines` (multi-line field), `out` (the
  result).
- **`peer.json`**: a v1 `peer=` value (`line`) and the fields a GUI takes
  from it (`expect`); a field not in `expect` has its default.

A GUI's tests run its own cleaning and parsing on every case. A rule
changes here first, with its cases.
