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
`message=`. An event has `ev=`. Only `tunnel-up` has a body, the
profile, after an empty line. A message is at most 1 MiB + 4 KiB in
all; the host's transport enforces it. Both sides ignore keys and
events they do not know; an unknown op is `ENOTSUP`.

## Requests: provider to host

| op | keys, body | errors |
|---|---|---|
| `tunnel-up` | body: the profile | `EPERM` (the hold), `EBUSY` (a tunnel it does not own), `EINVAL` (no profile, or the profile check: the GUI shows why) |
| `tunnel-down` | `reason=CODE`, [`message`] | `EINVAL` (not a code, `[a-z0-9-]{1,32}`, or `user` or `signed-out`), `EBUSY` (a tunnel it does not own) |
| `log` | `text` | `EINVAL` (no text), `EAGAIN` (more than 30 lines in 10 s) |
| `account-set` | `state=signed-out/signing-in/signed-in/removing`, [`enrolled=0/1`], [`user`], [`organisation`], [`message`], with `signed-out` [`error=CODE`] | `EINVAL` |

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
provider (a Disconnect only when the tunnel was the provider's): the
user can always disconnect, even when the provider hangs.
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
  the user's Disconnect anyway).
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
