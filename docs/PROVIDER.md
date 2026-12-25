# Providers

Status: draft. The rules are `phost/` (tests: `test/phost_test.c`,
`test/fuzz/`), the same in every client.

A **provider** is code that talks to an organisation's controller and
turns its state into a uvpn profile. It never talks to uvpn, only to its
**host**, the client's side that runs uvpn: the host checks the profile,
runs uvpn with it and applies the network settings. The GUI shows the
account and the managed tunnel as `docs/GUI-CONTRACT.md` says.

How a client runs its provider is its own (the last section): a separate
program on Windows, compiled into each vendor's branded build on
Android. The messages and the rules below are the same everywhere.

## Messages

`key=value` lines. A request has `op=` and `id=` (at most 32 bytes; a
longer one is refused, `EINVAL`, with no `id` in the reply); its reply
carries the `id`, and `status=ok` or `status=error` with `errno=` and
`message=`. An event has `ev=`. A body comes after an empty line: the
profile of `tunnel-up`, and the facts in the reply to
`disk-encryption`. Replies come at once, except `disk-encryption`'s,
which comes when the read is done: match replies by `id`. A message is
at most 1 MiB + 4 KiB in all; the host's transport enforces it. Both
sides ignore keys and events they do not know; an unknown op is
`ENOTSUP`.

## Requests: provider to host

| op | keys, body | errors |
|---|---|---|
| `tunnel-up` | body: the profile | `EPERM` (the hold), `EBUSY` (a tunnel it does not own), `EINVAL` (no profile, or the profile check: the GUI shows why) |
| `tunnel-down` | `reason=CODE`, [`message`] | `EINVAL` (not a code, `[a-z0-9-]{1,32}`, or `user` or `signed-out`; `starting` while signed out or removing), `EPERM` (`starting` during the hold), `EBUSY` (a tunnel it does not own) |
| `log` | `text` | `EINVAL` (no text), `EAGAIN` (more than 30 lines in 10 s) |
| `account-set` | `state=signed-out/signing-in/signed-in/removing`, [`enrolled=0/1`], [`user`], [`organisation`], [`message`], with `signed-out` [`error=CODE`] | `EINVAL` |
| `disk-encryption` | | `ENOTSUP` (not on this platform), `EINVAL` (no `id`), `EBUSY` (a read under way), `ETIMEDOUT`, `EIO` |

**`tunnel-up`** starts the managed tunnel with the profile, or replaces
the provider's own. The hold and the owner are checked first; a profile
that cannot run sets the tunnel's reason, unless a tunnel of the
provider's, or a start, goes on. `ok` means the profile was taken, not
that the tunnel is up: the outcome comes as `ev=tunnel`. A newer `tunnel-up`
replaces a profile not started yet. Until uvpn can reload a running
tunnel, a replace is a stop, then a start. While a start is under way
the host says nothing of the tunnel.

**`tunnel-down`** stops the provider's tunnel, and any start not made
yet, and keeps the user signed in: its controller suspended the user,
say, or the device failed a check. `reason` is a code, `[a-z0-9-]`,
that the GUI turns into its own text (`suspended`, `posture` and others
the flavour names), and `message` says more. It sets no hold: the
provider's own `tunnel-up` brings the tunnel back when its controller
allows it. Meanwhile it answers the user's Connect with `tunnel-down`
again, which keeps the reason shown.

One code has a fixed meaning: `starting`, the provider prepares a start
(it waits for a device check or its controller, say) and `tunnel-up`
follows. Send it only with no tunnel up, as `tunnel-down` stops one, and
only while signing in or signed in: otherwise it is refused (`EINVAL`),
which stops no start. The provider goes on with it, and sends `starting`
again once signed in if it still waits.

The user's Disconnect meanwhile comes as `ev=user action=disconnect`,
and the provider gives the start up. It does the same on `EPERM`: the
user stopped the tunnel before `starting` came, and the provider may not
know, as a Disconnect of nothing of its own is not passed on.

The reason ends when the tunnel is up or failed, with a `tunnel-up`
whose profile is refused (unless the host is starting a tunnel already),
with a `tunnel-down` of another reason, with an `EBUSY` to `tunnel-up`
or `tunnel-down`, with the user's Disconnect, Sign out or Remove this
device, when the account is signed out or removing (a timeout too), and
when the provider restarts. The host sets it no time limit, as a
controller may be out of reach for long: a provider that gives a start
up by itself sends `tunnel-down` with the reason why.

**`log`** adds a line of the provider's own to the host's log, which the
user's GUI shows: what it did that the host cannot see (the browser
opened, the controller's answer). One line, cut at 256 bytes. Never a
token, a key or a password: the user and support read it.

The host logs the rest of the flow itself, for the same user only: the
provider started or exited, each request (a profile only by its size),
each event, the user's presses and refusals.

**`account-set`** is what the GUI shows of the account. `message` is
shown while signing in (what to do: "Continue in your browser.") and
when signed out (why: "This device was removed."). Signed out (or
removing) is disconnected: the host stops the provider's tunnel and any
start not made yet. `error` is a code, `[a-z0-9-]`, that the GUI turns
into its own text: `network`, `denied`, `revoked`, `timeout` and others
the flavour names. An `account-set` without `user` or `organisation`
clears them; one without `enrolled` keeps the last value.

**`disk-encryption`** asks the host for a fact the provider cannot read
as the user: each fixed volume's encryption. The host reads it only when
its provider asks, and for no one else; it may answer from a read of
the last few seconds. The request needs an `id`, as its reply comes
later. The `ok` reply's body has a line a volume, possibly none, the
volume's name last: it takes the rest of the line, spaces included, so
never split it.

    system=1 protection=1 conversion=1 volume=C:
    system=0 error=locked volume=D:

These are the platform's own facts, never a verdict: `protection` and
`conversion` are its numbers (on Windows, `ProtectionStatus` and
`ConversionStatus` of `Win32_EncryptableVolume`), and `system=1` marks
the volume the system boots from. A volume that could not be read has
`error=CODE` in place of the numbers: the platform's code, or
`unreadable`. At most 64 volumes; past that the reply has `more=1`,
before the empty line.

One read at a time per provider (`EBUSY`); a read can take seconds, and
other requests are answered meanwhile. The host answers `ETIMEDOUT`
itself after about 30 seconds. A provider that restarts may read at
once; the read it left goes unanswered. Either way the host's reading
may still go on, and the host never starts a second: the next request
waits for it, or takes its result, so it may time out too, or bring
facts older than a few seconds. A host that does not read it answers
`ENOTSUP`. A provider takes any error, and any volume with `error`, as
not known, never as encrypted.

The host reads with its own rights because the platform's documented
interface needs them (on Windows, administrator), and an undocumented
one is no ground for a security decision. The facts are only as
trustworthy as the provider that passes them on, which runs as the
user: they are not attestation.

Until the provider sends anything after it started, the GUI shows the
account as `starting`: Sign in, Cancel and Connect are refused
(`EAGAIN`), while Disconnect, Sign out and Remove this device are
carried out.

## Events: host to provider

| ev | keys | when |
|---|---|---|
| `tunnel` | `state=down/connecting/up`, `owner=self` (the provider's managed tunnel), `other` (any other, the user's own by hand included) or `none`, [`error`] | the tunnel changed, or the provider (re)started; `error` for a start that failed or a tunnel that ended by itself (the GUI shows it) |
| `user` | `action=sign-in/cancel/connect/disconnect/sign-out/remove-device` | the user pressed it in the GUI |
| `shutdown` | | exit within 5 seconds |

The host carries out `disconnect` itself, and stops the managed tunnel
the same way first on `sign-out` and `remove-device`, then tells the
provider (a Disconnect only when the tunnel was the provider's, or its
`tunnel-reason` was `starting`): the user can always disconnect, even
when the provider hangs.
`sign-out` ends the user's session and keeps the device enrolled;
`remove-device` unenrolls it (the provider tells its controller) and
deletes its keys and stored profile. The other actions are only passed
on; `connect` is refused while any tunnel is up.

On `sign-in`, `sign-out` and `remove-device` the host sets the account
to `signing-in`, `signed-out` or `removing` itself, so that the GUI
follows the user even when the provider hangs. An account still
`signing-in` or `removing` 2 minutes after the last press or
`account-set` that entered or repeated that state becomes `signed-out`
with `error=timeout`; nothing else the provider sends restarts the
clock. A sign-in that timed out is also sent `ev=user action=cancel`.

## What a provider does

- **Sign in, and connect.** On `ev=user action=sign-in` it opens the
  sign-in page in the user's browser itself, with its own listener on
  127.0.0.1 for the redirect (with a `state` nonce, used once), and may
  say `account-set state=signing-in message=...`. Then `signed-in` and
  `tunnel-up`: signed in is connected. On `cancel` it stops waiting and
  closes the listener.
- **On Connect** (`ev=user action=connect`), after the user's
  Disconnect, it sends `tunnel-up` again.
- **While signed in** it asks its controller what changed, as often as
  it needs (once a minute, say), without holding up the messages from
  the host: a new profile is a `tunnel-up` (a replace); a device revoked
  is `account-set state=signed-out enrolled=0 error=revoked`, and the
  host stops the tunnel; the user suspended is `tunnel-down
  reason=suspended`, and the lifting of it a `tunnel-up` if the tunnel
  was up then. A controller it cannot reach is no reason to stop the
  tunnel.
- **A tunnel the user stopped, or that failed, stays down.** The user's
  Disconnect, Sign out or Remove this device comes as `ev=user`, after
  the host has stopped the tunnel; a failure as `ev=tunnel ... error=`,
  which the GUI shows. The provider does not connect again until the
  user's Connect or Sign in (and the host holds back a `tunnel-up` after
  the user's Disconnect anyway). One exception: when the controller,
  asked at once after the failure, says the device failed a check, the
  failure was the check's. The provider sends `tunnel-down
  reason=posture`, and `tunnel-up` when the check passes; the host
  refuses it with `EPERM` if the user stopped the tunnel meanwhile.
- **Its session** (tokens, keys) it keeps itself, protected for its
  user, so that a restart of the provider finds the user signed in.

## The rules

The provider is trusted code running as the user, but what it can make
the host do is bounded:

- **The profile** is checked as an imported one is: nothing that reads
  a file, none of the host's own options. A provider can make a tunnel
  do no more than a profile the user imported.
- **Ownership:** one managed tunnel; only its provider replaces it, and
  never a tunnel the user connected by hand.
- **The hold:** a provider may connect whenever it has a profile, unless
  the user's last action was Disconnect, Sign out or Remove this device;
  it may always disconnect (`tunnel-down`, or signed out), which sets no
  hold. The user's Connect or Sign in clears it, or a new login session;
  a restart of the provider does not.
- **Facts:** the host reads for the provider only what this document
  names (`disk-encryption`), only when it asks, and gives them raw.
- **Text** is one line: tabs and line breaks become spaces, other
  control characters are dropped, and it is cut at 256 bytes on a UTF-8
  character.
- **Never:** a file path, a command, a program to start, an interface
  name, or a network setting outside a profile.

## Clients

- **Windows** (uvpn-windows): uvpn-service runs the provider as a
  separate program an administrator installed, for the user at the
  console, with that user's token, over a private pipe, so that its code
  stays out of the service and never runs as SYSTEM. uvpn-windows'
  `docs/PROVIDER.md` has the process details.
- **Android** (planned): the provider compiled into each vendor's
  branded build, and the app its host, with phost in-process; a stub
  provider as the example. The hold matters there too: the OS can start
  the tunnel without the app (always-on VPN).
- **macOS and iOS:** not yet written.

## Open questions

1. Several users at once (Windows version 1 follows the console only).
2. A tunnel whose provider went silent keeps running; a lease is later.
