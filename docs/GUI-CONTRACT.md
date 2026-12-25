# The GUI contract: managed mode and flavours

Status: draft. Adds to `docs/STATUS.md`; its rules (fields a GUI does not
know are ignored, everything from outside is cleaned) hold here too.
Vectors: `test/vectors/managed.json`, `test/vectors/flavour.json`.

Native GUIs (Windows, one Swift app for macOS and iOS, Android) share
behaviour as this contract and branding as one flavour file. No UI code
is shared.

A GUI runs in one of two **modes**, set by its flavour:

- **vanilla:** the profile list and import, as today.
- **managed:** no profile list. Sign in, then Connect. Three account
  actions: **Sign in** (the device enrolls the first time), **Sign out**
  (the user's session ends and the managed tunnel stops; the device stays
  enrolled, so the next sign-in skips enrollment) and **Remove this
  device** (the device unenrolls, its keys and stored profile are
  deleted; the next sign-in enrolls from scratch). The GUI never adds a
  profile; it sends the user's presses to the host, which passes them to
  the provider (`docs/PROVIDER.md`).

## 1. Status fields

Sent only when a provider is set up. It serves one user at a time
(PROVIDER.md, Seats): that user gets `managed=1` and the fields below;
any other user gets `managed=other` and none of them, and their commands
are refused (`ESTALE`): the GUI of a user switched away from still runs.
In managed mode the session's `state` (STATUS.md: connected, connecting,
disconnecting, disconnected) is the managed tunnel's.

| field | value |
|---|---|
| `managed` | `1`: the provider serves this user; `other`: another |
| `account` | `no-provider` (no provider is connected), `starting` (it has said nothing of this user's account yet), `signed-out`, `signing-in`, `signed-in`, `removing` |
| `account-enrolled` | `1` while the device is enrolled, else absent |
| `account-user`, `account-org` | text, 64, one line |
| `account-error` | a code (section 4), with `signed-out` only |
| `account-text` | the provider's message, 512; sent only while `signed-out` or `signing-in` |
| `account-url` | the sign-in page, 2048, sent only while `signing-in`, and only by a host whose provider cannot open it itself (section 3) |
| `tunnel-owner` | `self` (a tunnel of this user's: the managed one or one connected by hand), `other` (another user's), `none` |
| `tunnel-reason` | why the managed tunnel last went down, absent while it is up: `user`, `signed-out`, `error`, or a provider's code (section 4) |
| `tunnel-text` | with `tunnel-reason`: the provider's message or the failure, 512 |

The host sends the provider's texts as one line, cut to 256 bytes
(PROVIDER.md). The status's lines end with LF alone: a GUI splits it at
no other line break, Unicode's included. The GUI cleans `account-text`
and `tunnel-text` as multi-line fields (STATUS.md), and the limits above,
in code points, are its own second check.

## 2. Commands (managed mode)

`sign-in`, `cancel`, `connect` (no profile name: the provider's
tunnel), `disconnect`, `sign-out`, `remove-device`. The host sets the
account to `signing-in`, `signed-out` or `removing` itself on `sign-in`,
`sign-out` and `remove-device`, so the GUI follows the user even when
the provider hangs.

Disconnect, Sign out and Remove this device set the hold (PROVIDER.md);
Connect and Sign in clear it. Connect is refused (`EBUSY`) while any
tunnel is up. While the account is `starting`, every press but the three
stops is refused (`EAGAIN`); while it is `no-provider`, every press but
Disconnect. Remove this device asks first (`remove_confirm`,
`remove_confirm_ok`).

## 3. Screens (managed mode)

A function of the status alone, the same on every platform; the vectors
(`managed.json`) are its cases. The first row that holds wins:

| condition | screen | line | under | buttons |
|---|---|---|---|---|
| the host cannot be reached | `unreachable` | | | |
| `managed` neither `1` nor `other` | `not-set-up` | `not_set_up` | | |
| `managed=other`, or `tunnel-owner=other` | `other-user` | `in_use` | | |
| `state=disconnecting` | `disconnecting` | `disconnecting` | | |
| `state=connected` | `connected` | | | Disconnect |
| `state=connecting` | `connecting` | `connecting` | | Disconnect |
| `account=no-provider` | `no-provider` | `no_provider` | | |
| `account=starting` | `starting` | `starting` | | |
| `account=removing` | `removing` | `removing` | | |
| `account=signing-in` | `signing-in` | `signing_in` | `account-text` | Cancel |
| `account=signed-in` and `tunnel-reason=starting` | `connecting` | `connecting` | | Disconnect |
| `account=signed-in` | `ready` | reason(`tunnel-reason`) | `tunnel-text` | Connect, Sign out, Remove this device |
| otherwise (signed out) | `signed-out` | error(`account-error`), else `signed_out` if enrolled, else `set_up` | `account-text` | Sign in, and Remove this device if enrolled |

**reason(code), error(code):** none for an empty code. Else the text key
`reason.CODE` (or `error.CODE`) if the flavour has it, else
`error.generic`. A key whose text is empty (`reason.user`,
`error.cancelled`) is no line.

**Under the line:** only when there is a line, except on `signing-in`,
where `account-text` always shows; on `signed-out` only under an
error(...) line. Cleaned as STATUS.md says.

A line from `error.*` or `reason.*` is drawn as a warning.

**The sign-in page:** when `account-url` appears, the GUI shows its host
and port, as they are written (`xn--` too), asks, and opens it. Once: a
status that repeats it asks nothing. It is forgotten when the account is
no longer `signing-in`, or the user presses Sign in again.

- What is opened is the very address the user was asked about, and only
  if the status still has it after they answered.
- A user who says no has cancelled: the GUI sends `cancel`.
- The GUI checks it again, as the browser runs as the user: `https://`,
  or `http://` with the host `127.0.0.1` or `[::1]` (the scheme in any
  case). Host and port are what comes before the first `/`, `?` or `#`
  after it: `[::1]`, or small letters, digits, `-`, `.` and `_`, with a
  port or none; so no `@` and no capital, which a browser would make
  small (`paypaI` is `paypai`). A host that ends in a number is four
  decimal ones (`2130706433` and `0x7f000001` are 127.0.0.1), and a port
  has no zero in front and is not the scheme's own. No backslash
  anywhere. Anything else it does not open.
- It may hold a secret: it goes to no log.

## 4. Codes

Codes are `[a-z0-9-]`, 1 to 32. Any other code a provider sends falls
back to `error.generic`.

| `account-error` | meaning |
|---|---|
| `network` | the controller could not be reached |
| `denied` | the sign-in was refused |
| `revoked` | this device was removed |
| `device` | this device was not accepted |
| `timeout` | signing in or removing, with no word on it for 2 minutes (the host's) |
| `server` | the controller failed |
| `cancelled` | the user cancelled; shown as nothing |

| `tunnel-reason` | meaning |
|---|---|
| `user` | the user disconnected; shown as nothing |
| `signed-out` | the account signed out (the host's) |
| `error` | the tunnel failed |
| `suspended` | the controller paused the user (`tunnel-down`) |
| `posture` | the device failed the organisation's check (`tunnel-down`) |
| `starting` | the provider prepares a start (`tunnel-down`, PROVIDER.md); shown as `connecting` (section 3), so it has no text, and `tunnel-text` is not shown; not the account's `starting` |

## 5. The flavour file

One `flavour.json` with its assets beside it. Read at build time only;
a built GUI cannot be re-branded by a file next to it.

```json
{
  "format": 1,
  "id": "example",
  "product": "Example VPN",
  "mode": "managed",
  "assets": { "logo": "logo.svg", "icon": "icon.png" },
  "colours": { "accent": "#2F6FEB" },
  "texts": {
    "sign_in": "Sign in",
    "error": { "network": "Cannot reach Example. Check your connection." }
  },
  "support": "https://support.example.com/vpn"
}
```

| key | rule | default (vanilla) |
|---|---|---|
| `format` | `1`; another value is refused | required |
| `id` | `[a-z0-9-]{1,32}` | required |
| `product` | 1 to 32 characters, one line, after cleaning | required |
| `mode` | `vanilla` or `managed` | `vanilla` |
| `assets.logo`, `assets.icon` | a file name in the flavour's folder: `[A-Za-z0-9._-]`, no leading dot, `.svg` or `.png`; **required in managed mode** | uvpn's, in vanilla only |
| `colours.*` | `accent`, `background`, `text`, `orb-on`, `orb-off`; `#RRGGBB` | uvpn's |
| `texts.*` | the keys below, `error` and `reason` as objects of codes; 1 to 128 characters, one line, no `{` or `}` | the English below |
| `support` | `https://` with a host name | none (no Support link) |

The logo shows in the main window, at least on the `signed-out`,
`ready` and `signing-in` screens, and in the About or settings view. The icon is the
app's, the tray or menu-bar icon and the installer's.

Texts and their defaults:

- `sign_in` "Sign in", `sign_out` "Sign out", `remove_device` "Remove
  this device", `remove_confirm` "Remove this device? It will need to be
  set up again the next time you sign in.", `remove_confirm_ok`
  "Remove", `removing` "Removing this device…", `set_up` "Sign in to set
  up this device.", `signed_out` "Signed out.", `connect` "Connect",
  `disconnect` "Disconnect", `cancel` "Cancel", `signing_in` "Signing
  in…", `connecting` "Connecting…", `disconnecting` "Disconnecting…",
  `in_use` "In use by another user", `not_set_up` "This app is not set
  up on this computer. Ask your administrator.", `starting` "Starting…",
  `no_provider` "A part of this app is not running.".
- `error.generic` "Something went wrong.", `error.network` "Cannot reach
  the server. Check your connection.", `error.denied` "The sign-in was
  refused.", `error.revoked` "This device was removed. Sign in again.",
  `error.device` "This device was not accepted.", `error.timeout` "There
  was no answer. Try again.", `error.server` "The server failed. Try
  again later.", `error.cancelled` "".
- `reason.user` "", `reason.signed-out` "Signed out.", `reason.error`
  "The connection stopped because of an error.", `reason.suspended`
  "Your organisation has paused your access.", `reason.posture` "This
  device does not meet your organisation's requirements."

A flavour may add `error.CODE` and `reason.CODE` for codes of its own
provider, or give `error.cancelled` and `reason.user` a text, which the
GUI then shows; it cannot make a text empty (1 to 128 characters). Unknown keys are ignored (a later contract's); a known key of
the wrong type or outside its rule refuses the whole file, and the build
fails. The vanilla flavour is a file in each GUI's repository; a
vendor's lives privately.

Where each build reads it:

- **Windows** (uvpn-windows' `gui/`, meson): `-Dflavour=DIR`; a
  generator turns it into a header and resources; the installer takes
  `product` and `icon`.
- **macOS and iOS** (planned): an Xcode build phase checks it and copies
  it and its assets into the bundle; `product` becomes the display name.
- **Android** (planned): a Gradle property `-Pflavour=DIR`; a task
  checks it and generates `strings.xml`, colours and drawables.

Each check is the same rules, and runs `flavour.json`'s vectors.

## Deliberate minimums

Choices that are the least that works now, each of which can be loosened
later without a protocol change: the flavour is read at build time only.

## 6. Test vectors

- **`managed.json`**: `cases`, each with `steps`; a step is a status
  (fields as section 1 and STATUS.md; absent is empty; `null` for a host
  that cannot be reached, with `error`, the GUI's text) and the screen
  expected: `screen`, `line` (a text key, `error.CODE` or `reason.CODE`
  resolved as section 3 says), `under` (the provider's text, cleaned),
  `buttons`, `open` (the `account-url` it asks to open, once) and `host`
  (what it shows of it).
- **`flavour.json`**: a file (`json`) and either `ok` with the values a
  GUI takes, defaults included, or `refused` with the key at fault (only
  the keys listed are checked; `assets.logo` before `assets.icon`).
