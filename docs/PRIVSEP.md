# Running uvpn without privileges

Status: implemented on Windows, where uvpn-service is the helper. The
Linux part is a proposal.

uvpn parses untrusted network input: TLS records, control messages,
pushed options. Run as LocalSystem on Windows or as root on Linux, it
does so with full privileges. This document describes how uvpn runs
without them.

- **Windows**, the worst case, gets a privileged **helper**:
  uvpn-service. uvpn runs restricted and hands the service, over a
  private channel, the network settings it wants in force. The service
  checks them and applies them.
- **Linux** gets no helper for now. uvpn runs as its own user with only
  `CAP_NET_ADMIN`, under a systemd unit.

The protocol does not depend on the platform: no message names an
interface, and the message format is plain text. A Linux helper can be
added later without changing it.

Stock already works this way on Windows: openvpn.exe runs as the
user, and the interactive service sets addresses, routes and DNS for it.

## Contents

1. [Windows: the helper](#windows-the-helper)
2. [The channel](#the-channel)
3. [Message format](#message-format)
4. [Operations](#operations)
5. [Teardown](#teardown)
6. [What the helper enforces](#what-the-helper-enforces)
7. [In-process mode](#in-process-mode)
8. [Linux: a systemd unit](#linux-a-systemd-unit)
9. [Possible later](#possible-later)

## Windows: the helper

uvpn-service is the helper. It:

- opens the profile, and has it checked, but leaves parsing it to uvpn.
  Profiles hold private keys: they are readable only by SYSTEM and
  administrators, only Administrators and Network Configuration
  Operators (S-1-5-32-556) may add or remove one, and a connection
  belongs to the user who made it;
- opens the ovpn-dco-win device for the session's adapter;
- starts uvpn with a restricted token at low integrity, which inherits
  the channel, the profile and the device handle;
- checks the network settings uvpn sends and applies them, and undoes
  them when uvpn exits.

uvpn needs nothing else privileged. It calls the driver directly with
the inherited device handle, since the rights come with the handle, and
it opens its own sockets.

**The token.** uvpn-service starts uvpn at low integrity, with only
`SeChangeNotifyPrivilege`, and with SYSTEM and Administrators as
deny-only groups. Such a process cannot initialise user32 on the
service's window station, which admits SYSTEM only: it dies at start
with `STATUS_DLL_INIT_FAILED` (0xC0000142). So the helper gives uvpn a
window station and desktop of its own (`uvpn\uvpn`, open to Everyone,
with a low integrity label).

The helper never accepts a file path or a command from uvpn.

**The profile** reaches uvpn only through `--config-handle`, and uvpn
opens nothing else for it. In a profile read that way it refuses every
option that names a file: `config`, and the one-line forms of `ca`,
`cert`, `key`, `tls-crypt-v2`, `tls-crypt-v2-server` and
`auth-user-pass FILE`, also in a `<pull>`, `<connection>` or (for
`tls-crypt-v2`) `<peer>`. Their contents go inline instead. A one-line
`tls-crypt`, at the top, in a `<pull>`, `<connection>` or `<peer>`, is
taken as a key only, base64 of a 32-byte seed (as `--genkey-tls-crypt`
prints it) or of a 256-byte key, and never as a path. It also
refuses `tun-fd`, which is an embedder's, and `helper`, `config-handle`
and `dco-handle`, which are the helper's. An inline block ends at a
line that is `</tag>`, with nothing after it but blanks; anything else
on that line is an error, not an option.

**Checking a profile** when it is added is uvpn's work too:
`uvpn.exe --check --config-handle HANDLE`, started as uvpn always is,
with the profile open for reading (a file, not a pipe), checks it as a
start with `--config-handle` would (it is parsed, and its keys and
certificates are read), prints what it has to say to its standard
output (errors and warnings, one per line, no timestamps, 4 KiB at
most; nothing goes to the log), and exits: with 0, with 1 if the
profile is refused, or with 2 if it could not be read. `--check` is not
Windows': it takes any options, `--config FILE` among them.

Only 1 is a refusal. On any other end, a timeout included, the profile
was not checked: the helper adds it and says so, and the start judges
it, as it does anyway.

The helper does not parse a profile itself, for two reasons. A parser
is code that meets hostile text, and a fault in it would be SYSTEM's in
the helper, where in uvpn it has a restricted token and low integrity.
And a second parser reads some profile differently from the first,
sooner or later: what one takes for a block's content, the other takes
for an option.

The check is not a gate. Every start reads the profile with the same
code and refuses the same things, and that, with uvpn's token, is what
the safety rests on; a uvpn that a profile took over could answer 0, and
would gain nothing. The check is there to tell the user at once, with
uvpn's own words, which the helper shows as it shows all that uvpn
says: as text, bounded and made printable (they quote the profile), from
a process that may be compromised. The helper keeps what needs no
parsing, such as a limit on the size.

**The adapter** is persistent: the installer creates it once, and the
helper uses that one adapter. It clears the adapter's addresses before
starting uvpn (another VPN client may have left some). At teardown it
removes only what the session added.

## The channel

The helper creates the channel and starts uvpn. uvpn inherits exactly
the handles it needs, listed with `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, as
uvpn-service already does for the log pipe. Their values are known
before `CreateProcess`, so they go on the command line, each as the
handle's value in decimal:

- `--helper HANDLE`: uvpn's end of the channel;
- `--config-handle HANDLE`: the profile, open for reading, in place of
  `--config FILE`;
- `--dco-handle HANDLE`: the ovpn-dco-win device. It needs `--helper`.

For example: `uvpn.exe --helper 184 --config-handle 188 --dco-handle 192`.

How each handle is opened:

- **The channel** is a named pipe, because uvpn waits on it in its event
  loop and so needs overlapped I/O, which anonymous pipes lack. The
  helper creates it with `PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED`,
  `PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_REJECT_REMOTE_CLIENTS`
  and one instance, under a random name, and opens uvpn's end itself
  (`CreateFile`, `GENERIC_READ | GENERIC_WRITE`, `FILE_FLAG_OVERLAPPED`,
  inheritable). uvpn switches its end to message read mode.
- **The profile**: `GENERIC_READ`, inheritable.
- **The device**: `GENERIC_READ | GENERIC_WRITE`, `FILE_FLAG_OVERLAPPED`,
  inheritable, as libdco opens it (the device interface of the
  session's adapter with the reference string `ovpn-dco`).

Without `--helper`, uvpn does not start on Windows (see
[In-process mode](#in-process-mode)). `--helper` without `--dco-handle`
makes uvpn open the adapter itself, which needs privileges: that is for
tests.

The helper does not parse uvpn's output: a server could push a string
that is echoed into the log and imitates a message. The log stays plain
text, for people. To stop uvpn, the helper sends `ev=shutdown`: a
restricted process cannot open named events the service creates.

**Channel lifetime is session lifetime.** When the channel closes,
whether uvpn exited, crashed or was killed, the helper undoes
everything done for it (see [Teardown](#teardown)). uvpn waits 10
seconds at most for a request to be sent and answered; past that it
counts the channel as lost and exits, since the helper may still carry
the request out.

## Message format

One message is one pipe message, at most 64 KiB; a longer one closes
the channel. It is UTF-8 text: one `key=value` per line, in the style
of uvpn-windows' `common/proto.h`.

- The first line of a request is `op=NAME`. The second is `id=N`, a
  number from 1 to 999999, which the reply repeats. uvpn counts up from
  1 and starts again at 1 after 999999.
- A value runs to the end of the line. It may not contain a newline or
  NUL.
- A key may repeat when an operation takes a list (`net-set` takes one
  line per record).
- Unknown keys are an error. Unknown operations are an error. A request
  has no body: an empty line ends it.

A reply:

```
id=7
status=ok
```

or

```
id=7
status=error
errno=EINVAL
message=DNS server 192.0.2.53 is outside the tunnel
```

`errno` is a portable name: `EINVAL` for a request the helper refuses,
`EIO` for one it could not carry out (no session, or a system call
failed). `message` is for the log only.

uvpn sends one request at a time and waits for its reply, for up to 10
seconds. Only events (`ev=`, see [Events](#events)) arrive unrequested,
also while uvpn waits for a reply.

### Versioning

The first request is always:

```
op=hello
id=1
version=3
```

The helper replies with the same version and the interface it
provides for this session:

```
id=1
status=ok
version=3
ifname=uvpn
ifindex=12
mtu=1500
```

uvpn names the interface `ifname` in its log; `ifindex` and `mtu` are
for information. Any other request before `hello` is refused.

uvpn and the helper are built and installed together, so there is no
negotiation: a helper that speaks another version refuses `hello`,
and uvpn refuses a reply with another version. The version goes up
whenever the protocol changes, so a uvpn and a helper from different
builds fail at `hello`, not later.

## Operations

None of them name an interface: it is always the one the helper
provides for this channel.

### net-set

uvpn sends the complete network settings it wants in force, one record
a line, in the wire form of `src/netset.h` (`netset_format()`):

```
op=net-set
id=8
addr=10.8.0.2/24
addr=fd00:8::2/64
route=10.9.0.0/16 via 10.8.0.1 src 10.8.0.2
redirect=4 via 10.8.0.1
bypass=203.0.113.7
dns=10.8.0.1,10.8.0.53 corp.example lab.example
dns=10.8.0.1
dns-block=1
```

| key | value | meaning |
|---|---|---|
| `addr` | `A/P` | an address of the interface, with its subnet |
| `route` | `D/P[ via G][ src S]` | a route through the tunnel; no `via`: on-link |
| `redirect` | `4\|6[ via G]` | the family's default route through the tunnel |
| `bypass` | `A` | a peer's transport address, kept outside the tunnel |
| `dns` | `S1[,S2...][ D1 D2...]` | DNS servers for these domains; no domain: for all names |
| `dns-block` | `1` | DNS (port 53) outside the tunnel blocked |

The set is checked as a whole with `netset_check()`, the same code uvpn
builds it with (see [What the helper enforces](#what-the-helper-enforces)).
One bad record refuses all of it, with `EINVAL`, and nothing changes.

A set that passes is applied as the difference to what is in force:
first the records to add, in the order of the table (addresses, bypass,
routes, redirect, DNS, DNS block), then the ones to remove, in the
opposite order, so that the tunnel never has less than either set. A
record replaces the one in force with the same key: an address; a
route's destination and prefix; a redirect's family; a bypass address;
a DNS record's list of domains. The reply is `status=ok` and
`changed=N`, the number of records added or removed; 0 when the set is
the one in force.

There is no rollback. The first add that fails stops the set: what went
in stays, nothing is removed, and the reply is `EIO` with what failed.
The tunnel then has too much rather than too little. uvpn ends the
session whose settings failed and sends the set again without it. A
remove that fails stays in force, and the next `net-set` tries it
again.

uvpn sends the empty set (`op=net-set` and `id` alone) before it exits.
When the channel closes, the helper applies the empty set itself.

How the helper on Windows applies each record:

- **addr**: a unicast address on the adapter.
- **route**: a route on the adapter, metric 0 on top of the interface
  metric. The Windows helper ignores `src`: the system picks the source
  address. A route equal to one of the redirect's halves is one route
  on the system: the helper keeps it while either holds it.
- **redirect**: `0.0.0.0/1` and `128.0.0.0/1` (`::/1`, `8000::/1`) on the
  adapter. These outrank the default route without replacing it.
- **bypass**: a host route through the current way out of the system,
  only while a route or redirect of the set covers the address, so the
  tunnel's own packets do not loop. A host route the system has already
  is left alone. The helper moves these routes when the network
  changes. uvpn lists a session's transport address when a route or
  redirect of the set covers it; with a server's redirect, every one.
- **dns**: an NRPT rule per record, for its domains, or for all names
  (`.`) without one.
- **dns-block**: WFP filters that block TCP and UDP port 53 on every
  interface but the adapter and loopback, so a resolver on 127.0.0.1 or
  ::1 keeps working.

uvpn adds `dns-block=1` when the set has a DNS record for all names,
in a full or a split tunnel alike. The system resolver then uses the
tunnel already, and the block stops only applications that do their own
DNS. With DNS only for some domains, or none pushed, nothing is
blocked. The block also cuts a VPN server reached on port 53, in a
split tunnel as well. There is no option for it: `block-outside-dns` is
ignored, as other options uvpn does not support.

### Notices

uvpn tells the helper about state the GUI shows. The helper checks
them and passes them on; it acts on none of them: the system changes
only through `net-set`.

| op | keys |
|---|---|
| `notice-peer` | see [Peers](#peers) |
| `notice-auth-pending` | `name`, `peer`, `url` or (`challenge`, `echo=0/1`), `timeout` |
| `notice-stats` | `peer`, `rx-bytes`, `tx-bytes`, `rx-packets`, `tx-packets` |

The GUI takes its state ("connected", ...) from them, not from the log.

`notice-auth-pending` means the server waits for the user to
authenticate some other way, for up to `timeout` seconds. `name` and
`peer` are both the peer's name.

- **`url`** (stock's `WEB_AUTH` and `OPEN_URL`): the user signs in in a
  browser, and the server then completes the connection by itself.
  Nothing goes back to uvpn. The URL comes from the server: the GUI must
  open only `https` URLs, and should show the address before opening
  it.
- **`challenge`** (stock's `CR_TEXT`): the GUI shows the challenge
  text and asks for an answer, shown as it is typed only with `echo=1`
  (otherwise masked, like a password). It sends the answer back with
  `ev=cr-response`. The challenge also comes from the server: the GUI
  shows it as plain text.

The prompt goes away when a `notice-peer` for that peer reports `up`,
`down` or `removed`, or when `timeout` runs out.

`notice-stats` carries one peer's counters. uvpn sends one for every
peer that is `up` and whose counters changed, every 2 seconds at most.
There is no total.

### Peers

A profile has one or more peers, each with its own session.
The server of a stock profile's `remote` lines is one; each `<pull>`
block is another server, and each `<peer>` block a mesh node. A
peer's `remote` lines are alternatives: uvpn uses one at a time and
moves to the next when it fails. `notice-peer` tells the GUI
the state of each peer, and is sent whenever that changes:

```
op=notice-peer
id=7
peer=lab
kind=server
state=up
remote=lab2.example.com:443
proto=tcp
addr=198.51.100.7
vpn4=10.8.0.1
vpn6=fd00::1
redirect4=1
redirect6=0
dns=10.8.0.1,10.8.0.53
domains=corp.example
routes=10.9.0.0/16,fd00:9::/64
```

| key | value |
|---|---|
| `peer` | its name, as in the log: the block's `name`, else its first `remote` as `host:port`; for a node that connected to uvpn and is not a `<peer>` yet, its address |
| `kind` | `server` (a server uvpn pulls from) or `mesh` |
| `state` | see below |
| `remote`, `proto` | the `remote` entry in use, as written in the profile (`host:port`), and `udp` or `tcp`; absent when it has none |
| `addr` | the address `remote` resolved to, once known |
| `vpn4`, `vpn6` | the peer's VPN addresses, in `up`; absent when it has none |
| `retry` | in `down`: seconds until the next attempt, which uses `remote`; 0 when it is due now |
| `redirect4`, `redirect6` | `1` when the peer pushed redirect-gateway for the family and has an address of it, else `0`; always sent. With several such servers the set holds the oldest one's redirect |
| `dns` | in `up`: the peer's DNS servers, comma-separated |
| `domains` | in `up`: the domains they are for, comma-separated; absent: for all names |
| `routes` | in `up`: the peer's routes as `dst/prefix`, comma-separated |

`dns`, `domains` and `routes` are what uvpn applies for that peer, for
the GUI to show. The helper checks them (at most 64 DNS servers, 64
domains and 256 routes) and does not act on them: its records are the
set's, which is not per peer.

The states:

- **`connecting`**: uvpn is trying `remote`, or looking up its name.
  Moving on to the next entry sends a new `connecting` with the new
  `remote`.
- **`up`**: the session is established.
- **`down`**: the session failed or was lost; uvpn tries again in
  `retry` seconds. A `notice-peer` follows when the time changes.
- **`waiting`**: a mesh peer without a `remote`; uvpn waits for it to
  connect.
- **`removed`**: the peer is gone: no longer in the profile after a
  reload, or a node not in the profile that disconnected. The GUI drops
  it.

At start uvpn sends one `notice-peer` for every peer in the profile,
so the GUI can show the full list before any of them connects.

The profile counts as connected while any peer is `up`.

### Events

Events come from the helper, unrequested, and get no reply:

| ev | keys | does |
|---|---|---|
| `shutdown` | [`reason`] | uvpn sends EXIT notifications to its peers, if it can, sends the empty set, and exits |
| `cr-response` | `text` | the user's answer to a `notice-auth-pending` challenge, as typed (at most 511 bytes, no newline); uvpn encodes it for the server, the first one waiting for an answer |

If uvpn has not exited a few seconds after `ev=shutdown`, the helper
terminates it.

## Teardown

The helper keeps the set in force for the session. When the channel
closes it applies the empty set, then removes whatever is left (a
record whose remove failed) and makes sure uvpn has exited. It leaves
the adapter itself in place.

After a crash of its own, the helper cleans up when it next starts. It
records the bypass routes in the registry
(`HKLM\SOFTWARE\uvpn\BypassRoutes`) and removes those, and it removes
NRPT rules by the prefix of their names. The DNS block's WFP filters
need no record: they are in a dynamic WFP session
(`FWPM_SESSION_FLAG_DYNAMIC`), which Windows removes with them when the
helper's process ends, a crash included, so port 53 is never left
blocked. Nothing else is recorded: the adapter's addresses and routes
are cleared before the next session (see
[the adapter](#windows-the-helper)), and the MTU is left as it is.

## What the helper enforces

uvpn is assumed to be compromised. The helper checks every request:

- **One session per channel**, and only its own interface. No request
  names an interface. `hello` first, with exactly the helper's version.
- **The set as a whole**, with `netset_check()`, before anything
  changes:
  - **Addresses**: unicast (not unspecified, loopback, multicast or
    above, link-local or v4-mapped), with a prefix from /8 to /32
    (IPv4) or /16 to /128 (IPv6), none twice. At most 16.
  - **Routes**: any width, from /0, without host bits. Only a route
    wholly inside a non-unicast block is refused, so `0.0.0.0/1` and
    `::/0` pass. A gateway is a unicast address of the family on the
    tunnel's link (in an address's subnet, or the destination of a
    route without a gateway) and not one of the set's own addresses. A
    `src` is one of the set's addresses. One route per destination and
    prefix, at most 256.
  - **Redirect**: one per family at most, only for a family that has
    an address, its gateway as a route's.
  - **Bypass**: unicast, none twice, at most 64.
  - **DNS**: at most 8 records, each with 1 to 8 servers and up to 8
    domains. Every server is unicast and inside the tunnel (a redirect
    of its family, a route that covers it, or on the tunnel's link),
    and not a bypass address, which goes outside whatever covers it.
    Domains are labels of 1 to 63 characters from `[a-z0-9_-]`, not
    starting or ending with `-`, under 254 characters in all, none in
    two records. At most one record for all names.
  - **dns-block** only with a DNS record for all names: when all names
    go through the tunnel already.
- **Remove only what this session added**: a remove is always of a
  record in force, which the helper added itself. What the system had
  already stays: the helper adds on the adapter, and a bypass host
  route only where the system has none.
- **Notices**: well-formed, with bounded lists; they change nothing on
  the system.
- **Never**: a file path, a command, an interface name, or anything
  that changes system state outside the session's interface, its
  routes, its bypass host routes, its NRPT rules and its DNS block.

A compromised uvpn can still send this session's traffic anywhere it
likes, and answer DNS for the domains it was given. It already could:
it holds the keys. Within the checks above, it can also take all
traffic and all names into the tunnel (`redirect`, `dns` with no
domain) and block DNS outside it: no more than a malicious server can
push. With `bypass` it can keep up to 64 addresses outside the tunnel
while a route or redirect covers them: a leak, not a capture. What it
cannot do is send DNS outside the tunnel, take over or remove what the
system had, or touch the rest of the system.

Whether to redirect at all is not the helper's decision. It comes from
the profile or the server's push, and a compromised uvpn can do no more
with it than a malicious server already can. A per-profile
`allow-redirect` can be added later if wanted.

## In-process mode

Without `--helper`, uvpn does it all itself, through its default
`uvpn_platform_ops` table, so `uvpn --config ...` run as root on Linux,
and the test suite, keep working: the interface, its addresses and its
routes. DNS and redirect-gateway change the whole system and are the
helper's: without one, uvpn logs them and ignores them, and blocks no
DNS.

Not on Windows. There the default table has no way to set an address or
a route, the helper being the one place that does: started without
`--helper`, and without an embedder's table, uvpn says so and exits. Its
one-shot modes (`--check`, `--genkey`...) need no helper.

With `--helper`, uvpn swaps in the channel's table
(`platform_use_helper()`). Its `commit()` sends the set as `net-set`,
and its `peer_status` sends `notice-peer` and `notice-stats`. A
`commit()` that the helper refuses or applies in part fails, and uvpn
handles it as on any platform: it ends the session whose settings
failed and commits again.

## Linux: a systemd unit

On Linux, uvpn keeps doing everything in-process, just not as root. It
needs `CAP_NET_ADMIN` for three things:

- creating the interface (ovpn over rtnetlink, or a tun device);
- addresses and routes (uvpn runs `ip`, which inherits ambient
  capabilities);
- the kernel DCO commands. Every ovpn generic netlink command is
  `GENL_ADMIN_PERM`, and the kernel checks the capability on both the
  socket's opener and the sender of each message
  (`__netlink_ns_capable()`), so an open socket handed to an
  unprivileged process would not be enough.

Linux uvpn does not set DNS today.

```ini
[Unit]
Description=uvpn %i
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/sbin/uvpn --config /etc/uvpn/%i.conf
User=uvpn
Group=uvpn
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
DeviceAllow=/dev/net/tun rw

[Install]
WantedBy=multi-user.target
```

`/etc/uvpn/*.conf` is owned by root, group `uvpn`, mode 0640. The
ovpn kernel module must already be loaded (`ProtectKernelModules`
stops uvpn loading it); `/etc/modules-load.d/ovpn.conf` does that.

`CAP_NET_ADMIN` still lets uvpn change any interface, route or firewall
rule. It is much less than root, but it is not confinement.

## Possible later

If Linux ever needs more than `CAP_NET_ADMIN`, the same protocol can
grow what that takes: a Linux helper, `dco-*` operations mirroring the
libdco calls behind a proxy libdco backend (the kernel DCO commands
need the capability, see above), sockets passed with `SCM_RIGHTS`, and
events from the helper for the DCO notifications. macOS would follow
the same route.
