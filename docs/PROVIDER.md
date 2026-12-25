# Providers

Status: draft. The rules are `phost/` (tests: `test/phost_test.c`,
`test/fuzz/`), the same in every client.

A **provider** is code that talks to an organisation's controller and
turns its state into a uvpn profile. It never talks to uvpn, only to its
**host**, the client's side that runs uvpn: the host checks the profile,
runs uvpn with it and applies the network settings. The GUI shows the
account and the managed tunnel as `docs/GUI-CONTRACT.md` says.

How a client runs its provider, and what carries the messages, is its own
(the last section): a separate program on Windows, compiled into each
vendor's branded build on Android. The messages and the rules below are
the same everywhere.

## Messages

`key=value` lines, in UTF-8, with no zero byte before the body; of a key
given twice the first counts. A request has `op=` and `id=` (at most 32
bytes; a longer one, or a zero byte, is refused, `EINVAL`, with no `id`
in the reply); its reply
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
| `account-set` | `state=signed-out/signing-in/signed-in/removing`, [`enrolled=0/1`], [`user`], [`organisation`], [`message`], with `signed-out` [`error=CODE`], with `signing-in` [`url`], [`press=N`] | `EINVAL`, `ENOTSUP` (a `url`, on a host whose provider opens its page itself), `EPERM` (a `url` the user did not press Sign in for), `ESTALE` (Sign in was pressed since) |
| `disk-encryption` | | `ENOTSUP` (not on this platform), `EINVAL` (no `id`), `EBUSY` (a read under way), `ETIMEDOUT`, `EIO` |

On a host with seats (below) all but `disk-encryption` also have
`seat=N`, and the error `ESTALE`.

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

A line sent with nobody there (at boot, say) is the device's: no user's
GUI shows it.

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

**`url`**, with `state=signing-in`, is the sign-in page, for a provider
that cannot open the user's browser itself: it does not run in the
user's session. The GUI shows the page's host, asks, and opens it.

- One for each time the user presses Sign in, and within two minutes of
  it; another, or one that no press is waiting for, is `EPERM`. The same
  one may be repeated, and an `account-set` without it keeps it. It goes
  when the sign-in ends or is cancelled, or the provider restarts or
  connects again: that ends the sign-in, and the provider says
  `signed-out`.
- `https://`, or `http://` for a page the provider serves on this device,
  its host then `127.0.0.1` or `[::1]` to the letter (not `localhost`).
- At most 2048 bytes, of the characters RFC 3986 allows, with no `user@`.
  The host and port are written as a browser writes them, so that those
  shown are where it goes: a name of at most 253, in small letters (an
  international one as `xn--`), four decimal numbers, or `[::1]`, the one
  IPv6 address taken; a port only if it is not the scheme's own.
- With it comes `press=N`, the number `ev=user action=sign-in` had: which
  press it is for. While that sign-in goes on every `account-set` has it,
  what ends it too (on `cancel` as well), else it is `EINVAL`. Once the
  user has pressed Sign in again it is `ESTALE`, and changes nothing. So
  a late word on a sign-in given up does not reach the next. A provider
  that started since the press does not know the number, and needs none.
- It may hold a secret: the host logs only its size.

A page or a redirect on 127.0.0.1 is the provider's to secure: any user
of the device can reach the port.

**`disk-encryption`** asks the host for a fact the provider may have no
right to read: each fixed volume's encryption. The host reads it only when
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
trustworthy as the provider that passes them on: they are not
attestation.

Until the provider sends anything after it started (with seats: an
`account-set` for the user who is there), the GUI shows the account as
`starting`: Sign in, Cancel and Connect are refused
(`EAGAIN`), while Disconnect, Sign out and Remove this device are
carried out. While no provider is connected (`no-provider`) only
Disconnect is: the others are the provider's to do.

## Events: host to provider

| ev | keys | when |
|---|---|---|
| `tunnel` | `state=down/connecting/up`, `owner=self` (the provider's managed tunnel), `other` (any other, the user's own by hand included) or `none`, [`error`] | the tunnel changed, or the provider (re)started; `error` for a start that failed or a tunnel that ended by itself (the GUI shows it) |
| `user` | `action=sign-in/cancel/connect/disconnect/sign-out/remove-device`, with seats `seat=N`; `sign-in` with `press=N` where the host takes a `url` | the user pressed it in the GUI |
| `seat` | `seat=N`, [`user-id`] | on a host with seats (below): who is at the device changed, or the provider (re)connected; no `user-id`: nobody |
| `shutdown` | | the host stops: a provider it started exits within 5 seconds; one that connected to it closes the connection, and connects again when the host is back |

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

## Seats

Where one provider serves every user of the device, as a service does,
the host tells it who is there: the **seat**. Its provider hears `ev=seat`
before anything else. Where the provider belongs to one user, as in a
phone's app, there are no seats, and this section does not apply.

The seat is the user the host serves now: there is one tunnel, so one at
a time. `user-id` names that user as the platform does (on Windows, the
SID), in at most 184 bytes; compare it whole, and read nothing into it.
Without it nobody is there. `seat` is a number, new on each change:
another user, nobody, or the same user signed in to the device again. It
is up to 10 digits and starts anywhere: the provider repeats it as it
came.

- **Each request but `disk-encryption` carries `seat=N`**, the one it is
  for. The host refuses one that is not the seat's now, or any but `log`
  while nobody is there, with `ESTALE`, and does nothing: it was sent
  before the provider heard of the change. The provider drops it. So what
  one user's sign-in comes to is never the next one's.
- **`ev=user` carries `seat=N`** too: whose press it is. The provider
  acts on it for that user, also when the seat has changed since (a
  device to remove is still to be removed), and for no other. The host
  sends the last user's presses before the next `ev=seat`.
- **`ev=tunnel`** is for the last seat told: events come in order.
- **On a change** the host stops the managed tunnel, forgets the account
  and the reasons, and sends `ev=seat`, then `ev=tunnel`. The GUI shows
  the account as `starting` until the provider sends an `account-set` for
  the new seat, signed out too; then `tunnel-up` if that user is to be
  connected. A tunnel of the last user's may still be on its way down: a
  `tunnel-up` waits for it.
- **When the connection is lost** the managed tunnel goes on, the GUI
  shows the account as `no-provider`, and the provider connects again,
  waiting longer each time, a minute at most. It drops the work it had
  under way for the host, as nothing from before counts: it hears
  `ev=seat` and `ev=tunnel` anew, and says the account again.
- **A user's stop** (Disconnect, Sign out, Remove this device) stays
  theirs over a change: when they are back a `tunnel-up` is `EPERM` until
  their Connect or Sign in. The host keeps it for the last 8 users who
  stopped, and not over its own restart: a provider that is to respect it
  then too keeps it itself.
- **`disk-encryption` is of the device**, not of a user: it is answered
  with nobody there, and over a change.
- What the provider keeps for one user must not reach another. A sign-in
  under way when its user leaves is given up, or finished without a word
  to the host.

Without seats there is no `ev=seat`, and a `seat` key is ignored.

## What a provider does

- **Sign in, and connect.** On `ev=user action=sign-in` it opens the
  sign-in page in the user's browser itself (or has the GUI do it, with
  `account-set`'s `url`), with its own listener on
  127.0.0.1 for the redirect (with a `state` nonce, used once), and may
  say `account-set state=signing-in message=...`. Then `signed-in` and
  `tunnel-up`: signed in is connected. On `cancel` it stops waiting,
  closes the listener, and says `account-set state=signed-out` (with the
  `press`, where it was given one).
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
  the user's Disconnect too, until it restarts itself).
  One exception: when the controller, asked at once after the failure,
  says the device failed a check, the failure was the check's. The
  provider sends `tunnel-down reason=posture`, and `tunnel-up` when the check passes; the host
  refuses it with `EPERM` if the user stopped the tunnel meanwhile.
- **Its session** (tokens, keys) it keeps itself, where no other user of
  the device can read it, so that a restart of the provider finds the
  user signed in.

## The rules

The provider is trusted code, but what it can make the host do is
bounded, whatever account it runs under:

- **The profile** is checked as an imported one is: nothing that reads
  a file, none of the host's own options. A provider can make a tunnel
  do no more than a profile the user imported.
- **Ownership:** one managed tunnel; only its provider replaces it, and
  never a tunnel the user connected by hand.
- **The hold:** a provider may connect whenever it has a profile, unless
  the user's last action was Disconnect, Sign out or Remove this device;
  it may always disconnect (`tunnel-down`, or signed out), which sets no
  hold. The user's Connect or Sign in clears it, or a restart of the
  host, or, without seats, a new login session; a restart of the provider
  does not.
- **The seat:** on a host with seats, only what is sent for the user who
  is there now counts.
- **The sign-in page:** one for each Sign in the user presses, and opened
  only after they are asked.
- **Facts:** the host reads for the provider only what this document
  names (`disk-encryption`), only when it asks, and gives them raw.
- **Text** is one line, cut at 256 bytes on a UTF-8 character: tabs and
  line breaks, Unicode's too, become spaces; other control characters,
  those that turn the direction of the text, and bytes that are not UTF-8
  are dropped.
- **Never:** a file path, a command, a program to start, an interface
  name, or a network setting outside a profile.

## Clients

- **Windows** (uvpn-windows): uvpn-service runs the provider as a
  separate program an administrator installed, for the user at the
  console, with that user's token, over a private pipe, so that its code
  stays out of the service and never runs as SYSTEM. So today it has no
  seats, and opens its page itself. uvpn-windows' `docs/PROVIDER.md` has
  the process details. Planned instead: the provider a service under an
  account of its own, which connects to uvpn-service, with seats and
  `url`.
- **Android** (planned): the provider compiled into each vendor's
  branded build, and the app its host, with phost in-process; a stub
  provider as the example. The hold matters there too: the OS can start
  the tunnel without the app (always-on VPN).
- **macOS and iOS:** not yet written.

## Open questions

1. Several users at once: one tunnel, so one seat at a time.
2. A tunnel whose provider went silent keeps running; a lease is later.
