# Running uvpn without privileges

Status: implemented on Windows, where uvpn-service is the helper. The
Linux part is a proposal.

uvpn parses untrusted network input: TLS records, control messages,
pushed options. Run as LocalSystem on Windows or as root on Linux, it
does so with full privileges. This document describes how uvpn runs
without them.

- **Windows**, the worst case, gets a privileged **helper**:
  uvpn-service. uvpn runs restricted and asks the service, over a
  private channel, for the few operations that need privileges.
- **Linux** gets no helper for now. uvpn runs as its own user with only
  `CAP_NET_ADMIN`, under a systemd unit.

The protocol does not depend on the platform: no operation names an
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

- opens the profile, and checks it, but leaves parsing it to uvpn.
  Profiles hold private keys: they are readable only by SYSTEM and
  administrators, only Administrators and Network Configuration
  Operators (S-1-5-32-556) may add or remove one, and a connection
  belongs to the user who made it;
- opens the ovpn-dco-win device for the session's adapter;
- starts uvpn with a restricted token at low integrity, which inherits
  the channel, the profile and the device handle;
- carries out the operations uvpn asks for, after checking them, and
  undoes them when uvpn exits.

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
`cert`, `key`, `tls-crypt`, `tls-crypt-v2` and `auth-user-pass FILE`,
also in a `<pull>`. Their contents go inline instead. It also
refuses `tun-fd`, which is an embedder's. An inline block ends at a
line that is `</tag>`, with nothing after it but blanks; anything else
on that line is an error, not an option. The helper also checks the
profile before it starts uvpn, as a second line of defence.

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

Without `--helper`, uvpn runs in-process (see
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

One message is one pipe message, at most 65535 bytes; a longer one closes
the channel. It is UTF-8 text: one
`key=value` per line, in the style of uvpn-windows' `common/proto.h`.

- The first line of a request is `op=NAME`. The second is `id=N`, a
  number from 1 to 999999, which the reply repeats. uvpn counts up from
  1 and starts again at 1 after 999999.
- A value runs to the end of the line. It may not contain a newline or
  NUL.
- A key may repeat when an operation takes a list (for example
  `server=` in `dns-set`).
- Unknown keys are an error. Unknown operations are an error.

A reply:

```
id=7
status=ok
```

or

```
id=7
status=error
errno=EPERM
message=route 0.0.0.0/0 not allowed: use redirect-on
```

`errno` is a portable name from a small fixed set (`EPERM`, `EINVAL`,
`EEXIST`, `ENOENT`, `ENOSPC`, `EIO`), mapped from the platform error.
`message` is for the log only.

uvpn sends one request at a time and waits for its reply, for up to 10
seconds. Only events (`ev=`, see [Events](#events)) arrive unrequested,
also while uvpn waits for a reply.

### Versioning

The first request is always:

```
op=hello
id=1
version=2
```

The helper replies with the same version and the interface it
provides for this session:

```
id=1
status=ok
version=2
ifname=uvpn
ifindex=12
mtu=1500
```

uvpn names the interface `ifname` in its log; `ifindex` and `mtu` are
for information.

uvpn and the helper are built and installed together, so there is no
negotiation: a helper that speaks another version refuses `hello`,
and uvpn refuses a reply with another version. The version goes up
whenever the protocol changes, so a uvpn and a helper from different
builds fail at `hello`, not later.

## Operations

None of them name an interface: it is always the one the helper
provides for this channel.

### Interface

| op | keys | does |
|---|---|---|
| `link-up` | | bring the interface up |
| `mtu` | `mtu` | set the MTU (576 to 65535) |
| `addr-add` | `addr`, `prefix` | add an IPv4 or IPv6 address |
| `addr-del` | `addr`, `prefix` | remove an address this session added |

### Routes

| op | keys | does |
|---|---|---|
| `route-add` | `dst`, `prefix`, [`gateway`], [`metric`] | add a route through the tunnel |
| `route-del` | `dst`, `prefix` | remove a route this session added |
| `redirect-on` | `remote` (repeatable), `ipv4=0/1`, `ipv6=0/1`, `gw4` with `ipv4=1`, `gw6` with `ipv6=1` | send all traffic through the tunnel |
| `redirect-off` | | undo `redirect-on` |

`redirect-on` adds `0/1` and `128/1` (`::/1`, `8000::/1`) through the
tunnel, plus a host route to each `remote` through the current default
gateway, so the tunnel's own packets don't loop. That is what
`service/netcfg.cpp` in uvpn-windows already does.

uvpn sends `redirect-on` for the first pulled server that pushes
redirect-gateway, and `redirect-off` when that server's session ends.
Other servers that push it meanwhile wait, in order, if that redirect
covers their families; one whose families include the owner's takes
it over instead, and the owner waits first; any other fails. The first
waiting gets a `redirect-on` of its own when the owner goes. When it cannot, or its families
leave another waiting server uncovered, uvpn stops, so that no server
stays up with its traffic outside the tunnel.

`gw4` and `gw6` are the server's VPN addresses, the next hop through
the tunnel: each is required for a family that is on.

A route wider than /8 (IPv4) or /16 (IPv6) is not allowed through
`route-add`: `redirect-on` is the only way to take all traffic, so
`0/1` and `128/1` cannot stand in for it. uvpn leaves out such a pushed
route, with a warning.

A server may push a route that covers its own address. The helper then
keeps that address outside the tunnel with a host route, so the
tunnel's own packets don't loop: it knows the address from
`notice-peer` (see [What the helper enforces](#what-the-helper-enforces)).

### DNS

| op | keys | does |
|---|---|---|
| `dns-set` | `name`, `server` (repeatable), `domain` (repeatable) | use these DNS servers, for these domains, or for everything if no domain is given |
| `dns-clear` | `name` | undo `dns-set` for `name` |
| `dns-block` | `name` | block DNS (port 53) outside the tunnel, held for `name` |
| `dns-unblock` | `name` | undo `dns-block` for `name` |

`name` identifies one pulled server, since one uvpn can pull from
several. It is uvpn's label for the remote. A server whose DNS servers
are for different domains, say one for `corp.example` and one for all
names, gets one `dns-set` for each: `name`, then `name#2` and so on. The
helper implements `dns-set` with NRPT rules, and `dns-block` with WFP
filters that block TCP and UDP port 53 on every interface but the
session's. The filters stay on while any `name` has a block.

uvpn blocks DNS outside the tunnel when all names go through it: some
server's `dns-set` has no `domain`, so its servers are for all names,
and either a `redirect-on` is in force or that server asked for it with
`block-outside-dns`, in the profile or pushed. The system resolver then
uses the tunnel already, and the block stops only applications that do
their own DNS. uvpn sends `dns-block` for the server that owns the
redirect, or else the first that asked, and `dns-unblock` as soon as
neither holds.

### Notices

uvpn tells the helper about state the GUI shows. The helper passes
them on, and acts on one thing only: the server addresses in
`notice-peer`, which it keeps outside the tunnel (see
[Routes](#routes)).

| op | keys |
|---|---|
| `notice-connected` | `name`, `remote`, `addr4`, `addr6`, `gw4`, `gw6` |
| `notice-disconnected` | `name` |
| `notice-auth-pending` | `name`, `url` or (`challenge`, `echo=0/1`), `timeout` |
| `notice-stats` | `rx-bytes`, `tx-bytes`, `rx-packets`, `tx-packets` |

The GUI takes its state ("connected", ...) from them, not from the log.

`notice-auth-pending` means the server waits for the user to
authenticate some other way, for up to `timeout` seconds:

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

The prompt goes away when `notice-connected` or `notice-disconnected`
arrives for the same `name`, or when `timeout` runs out.

`notice-connected` follows the session's `addr-add`, `route-add`,
`redirect-on`, `dns-set` and `dns-block`; when the helper refuses one of
those, uvpn undoes the others and ends the session instead.
`notice-disconnected` follows its `dns-clear`, `redirect-off` and
`dns-unblock`, and precedes its `route-del` and `addr-del`.
`notice-stats` comes every 2 seconds while any session is active.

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
```

| key | value |
|---|---|
| `peer` | its name, as in the log: the block's `name`, else its first `remote` as `host:port`; for a node that connected to uvpn and is not a `<peer>` yet, its address |
| `kind` | `server` (a server uvpn pulls from) or `mesh` |
| `state` | see below |
| `remote`, `proto` | the `remote` entry in use, as written in the profile (`host:port`), and `udp` or `tcp`; absent in `waiting` |
| `addr` | the address `remote` resolved to, once known |
| `vpn4`, `vpn6` | the peer's VPN addresses, in `up`; absent when it has none |
| `retry` | in `down`: seconds until the next attempt, which uses `remote`; 0 when none is planned |

The states:

- **`connecting`**: uvpn is trying `remote`. Moving on to the next
  entry sends a new `connecting` with the new `remote`.
- **`up`**: the session is established.
- **`down`**: the session failed or was lost; uvpn tries again in
  `retry` seconds. A `notice-peer` follows when the time changes.
- **`waiting`**: a mesh peer without a `remote`; uvpn waits for it to
  connect.
- **`removed`**: the peer is gone: no longer in the profile after a
  reload, or a node not in the profile that disconnected. The GUI drops
  it.

At start uvpn sends one `notice-peer` for every peer in the profile,
so the GUI can show the full list before any of
them connects.

For a server, `notice-connected` and `notice-disconnected` stay as
they are, but they and `notice-auth-pending` also carry
`peer` (the same as `name`), so the GUI can show the prompt next to
the right peer. The
`up` follows `notice-connected`, and `notice-disconnected` follows the
change away from `up` (at shutdown it comes alone).

`notice-stats` without `peer` is the total. One `notice-stats` with
`peer` follows for every peer that is `up` and whose counters changed.

The profile counts as connected while any peer is `up`.

### Events

Events come from the helper, unrequested, and get no reply:

| ev | keys | does |
|---|---|---|
| `shutdown` | [`reason`] | uvpn sends EXIT notifications to its peers, if it can, undoes its changes, and exits |
| `cr-response` | `text` | the user's answer to a `notice-auth-pending` challenge, as typed (at most 511 bytes, no newline); uvpn encodes it for the server, the first one waiting for an answer |

If uvpn has not exited a few seconds after `ev=shutdown`, the helper
terminates it.

## Teardown

The helper keeps a record of every change it made for the session:
addresses, routes, redirect and bypass routes, DNS and DNS blocks.
When the channel closes it undoes them and makes sure uvpn has exited.
It leaves the adapter itself in place.

After a crash of its own, the helper cleans up when it next starts. It
records the bypass routes in the registry
(`HKLM\SOFTWARE\uvpn\BypassRoutes`) and removes those, and it removes
NRPT rules by the prefix of their names. The DNS block's WFP filters
need no record: they are in a dynamic WFP session
(`FWPM_SESSION_FLAG_DYNAMIC`), which Windows removes with them when the
helper's process ends, a crash included, so port 53 is never left
blocked. Nothing else is recorded: the adapter's addresses are cleared
before the next session (see [the adapter](#windows-the-helper)), and
the MTU is left as it is.

## What the helper enforces

uvpn is assumed to be compromised. The helper checks every request:

- **One session per channel**, and only its own interface. No request
  names an interface.
- **Addresses and routes**: well-formed, no prefix wider than /8
  (IPv4) or /16 (IPv6), never multicast, loopback or link-local. A
  route's gateway, if given, is inside a subnet assigned to the
  interface. At most 256 routes and 16 addresses per session.
- **Remove only what this session added**: `addr-del`, `route-del`,
  `dns-clear`, `dns-unblock` and `redirect-off` fail with `ENOENT` for
  anything else.
- **redirect-on**: the helper cannot see uvpn's sockets, so it trusts
  `remote`, but only for bypass host routes: one per remote, at most 8,
  and only while redirect is on. The worst a compromised uvpn can do
  with them is send traffic for a few addresses outside the tunnel: a
  leak, not a capture. Whether to redirect at all is not the helper's
  decision. It comes from the profile or the server's push, and a
  compromised uvpn can do no more with it than a malicious server
  already can. A per-profile `allow-redirect` can be added later if
  wanted.
- **Server addresses** from `notice-peer` (`addr`) are trusted the same
  way, and only for host routes outside the tunnel: one for each
  address that a route of this session covers, at most 64, whether or
  not redirect is on. A server's own network, pushed as a route, would
  otherwise take the tunnel's packets. The worst is the same leak.
- **DNS**: at most 8 servers and 8 domains per `name`, 8 `name`s per
  session, shared by `dns-set` and `dns-block`. Domains match
  `[A-Za-z0-9._-]+`. Servers are unicast addresses that the tunnel
  reaches: inside a subnet of an address or a route this session added,
  or of their family while `redirect-on` is on. So DNS goes only into
  the tunnel; uvpn leaves out, with a warning, a pushed server that is
  outside it.
- **dns-block** only while one of this session's `dns-set`s has no
  `domain`: when all names go through the tunnel already.
- **Never**: a file path, a command, an interface name, or anything
  that changes system state outside the session's interface, its
  routes, its DNS and its DNS block.

A compromised uvpn can still send this session's traffic anywhere it
likes, and answer DNS for the domains it was given. It already could:
it holds the keys. Within the checks above, it can also take all
traffic and all names into the tunnel (`redirect-on`, `dns-set` with no
`domain`) and block DNS outside it: no more than a malicious server can
push. What it cannot do is send DNS outside the tunnel, take routes
past the floor, or touch the rest of the system.

uvpn-service does not enforce the floor, the `dns-set` servers' reach
or the `dns-block` precondition yet: until it does, uvpn keeps to them
itself, which bounds a genuine uvpn but not a compromised one.

## In-process mode

Without `--helper`, uvpn does it all itself, through its default
`platform_ops` table, so `uvpn --config ...` run as an administrator,
and the test suite, keep working. On Windows that is the interface, its
addresses and its routes. DNS and redirect-gateway change the whole
system and are the helper's: without one, uvpn logs them and ignores
them, as on Linux, and blocks no DNS.

With `--helper`, uvpn swaps in the channel's table
(`platform_use_helper()`). It implements the same hooks with the
operations above: `server_up` and `server_down` become `dns-set`,
`redirect-on`, `dns-block` and their undoing, and the rest become the
notices.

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
