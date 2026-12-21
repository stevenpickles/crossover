<p align="center">
  <img src="assets/branding/crossover-logo.png" alt="Crossover logo" width="120">
</p>

# Crossover

Secure keyboard, mouse, and clipboard sharing between computers over an IP
network — two trusted machines beside one another should feel like one
larger workstation, without weakening the security boundary between them.

**Move. Type. Copy. Paste.**

> **Status: v0.5.0 — text, images, files and folders, a screen
> arrangement you draw, per-peer control of clipboard and input, control
> that holds in virtual machine consoles, on the sign-in screen and at UAC
> prompts, and post-quantum key exchange.** Two
> Windows machines pair with a typed one-time code, hold a mutually authenticated TLS 1.3 session with automatic
> reconnection, share one keyboard and mouse across screen edges derived
> from an arrangement drawn in `crossover layout`, run unattended as a
> background service, and synchronize the clipboard in both directions —
> **text, images, and files and folders** — all validated on two machines
> over a wired link, and the drawn topology through an extended two-machine
> soak; 0.5.0's own changes are tested in CI, and their two-machine pass
> is still to come. **Phase 9, macOS and Linux to full parity with Windows, is under
> way**: a Mac built from source pairs and shares text today.
> The [roadmap](docs/ROADMAP.md) carries the authoritative current-phase
> marker.

## What it does

- One keyboard and mouse drives both computers; arrange both machines'
  monitors in `crossover layout` and the pointer transfers control wherever
  the drawing says two screens **share an edge** — including a seam between
  two of one machine's own monitors, and the edges around a corner where
  three meet. A corner touch alone is not a crossing: a cursor cannot cross
  a point
- Clipboard contents synchronize in both directions — text, images, and
  files and folders. Images are carried in the source clipboard's own
  format, byte for byte; a copied file or folder is spooled, verified, and
  pasted as an ordinary file, and only for peers you have explicitly
  granted it ([ADR 0015](docs/adr/0015-spooled-virtual-file-paste.md))
- All traffic mutually authenticated and encrypted (TLS 1.3); explicit
  pairing with a typed one-time code; local-first — no cloud, no accounts,
  no external telemetry. Crossover adds no cloud service; what arrives is
  installed on your clipboard, so your own Windows clipboard settings still
  apply to it — if **Clipboard History** (Win+V) or **Cloud Clipboard** is on,
  it is on for synchronized content too. Turn them off in Settings → System →
  Clipboard if you would rather they were not
- Runs unattended as a background service, reconnecting on its own

## What it does not do yet

- macOS and Linux — the platform boundary exists and the core compiles on
  all three, but only the Windows implementations are written. That is
  Phase 9, which starts next: macOS first, then Linux (Ubuntu 24.04)
- Rearranging screens on a machine that holds no drawn arrangement takes one
  restart before an arrangement adopted from the peer drives the cursor
  ([ADR 0018](docs/adr/0018-drawn-display-topology.md))
- More than two machines, a tray application, discovery, or auto-update
  (Phase 10)
- Code-signed binaries, so SmartScreen will warn on first run

Target today: two Windows machines on a LAN. Implementation language: Rust.

## Building

```powershell
.\scripts\build.ps1
```

One command: runs the CI gate (format, lint, tests, dependency audit), builds
all four executables — `crossover`, the background service `crossover-svc`,
the layout editor `crossover-layout`, and the input injector the service runs
as SYSTEM, `crossover-desktop-input` — and writes every deliverable —
portable archive, checksum, Chocolatey package, and an `artifacts.json`
manifest — into `dist\`. Use
`-SkipChecks` for a fast iteration build and `-SkipChocolatey` to stop at the
archive. Installing and packaging are covered in
[packaging/README.md](packaging/README.md).

Every binary knows exactly what it is:

```powershell
crossover version          # build version, channel, source commit, toolchain
crossover version --json   # the same, for scripts
crossover -V               # just the version string
```

A build that is not a tagged release says so — `0.5.0-dev.7.gabc1234.dirty`
names the commit it came from and admits to uncommitted edits.

## Arranging your screens

```powershell
crossover layout
```

Opens the editor with both machines' monitors drawn to scale. Drag them into
the arrangement they have on your desk and save. The worker on this machine
picks the change up within a couple of seconds, and so does a peer that
already holds a drawn arrangement; a peer that holds none — a `--left`/
`--right` run, or one that has never been drawn for — adopts and saves the
layout immediately but starts crossing by it at its next start.
`crossover-layout.exe` must sit beside
`crossover.exe` — the packages install them together. `--left` and `--right`
still work and still warn that they are deprecated; they cannot express a seam
between two monitors of one machine.

## Letting a peer send you files

```powershell
crossover peers                       # every peer, and whether it may send files
crossover peers allow-files <id>      # deny-files to withdraw
```

File transfer is **off by default** for every peer and is the only way a peer
can cause a write to your disk. Files are capped at 256 MiB.

The clipboard itself is on for a paired peer, in both directions, and you can
narrow it:

```powershell
crossover peers deny-clipboard <id>              # nothing either way
crossover peers deny-clipboard <id> --incoming   # keep its copies (and files) out
crossover peers deny-clipboard <id> --outgoing   # keep your copies here
crossover peers allow-clipboard <id>             # restore; takes the same flags
```

A running Crossover applies the change within a few seconds.

So is input — a paired peer may type and point on this machine — and you can
narrow that too, even while it is in control:

```powershell
crossover peers deny-input <id>                  # it may not drive this machine
crossover peers deny-input <id> --keyboard       # it may point but not type
crossover peers allow-input <id>                 # restore; takes the same flags
```

Driving this machine's lock and sign-in screen, or its UAC elevation prompts,
is **off for every peer** and takes its own grant, per peer. It also needs an
administrator to turn on the matching machine switch (`crossover service
enable sign-in-screen` / `elevation-prompt`):

```powershell
crossover peers allow-sign-in-screen <id>    # may type a password at sign-in
crossover peers allow-elevation-prompt <id>  # may approve UAC prompts as you would
crossover peers deny-sign-in-screen <id>     # deny-elevation-prompt likewise
```

The lock-screen picture (LockApp, the screen shown before the PIN prompt)
runs on the user's own desktop, so it follows the `user_desktop` route, not
`sign_in_screen`; the PIN or password prompt itself is on the secure desktop.

## Documentation

| Document | Contents |
|----------|----------|
| [docs/SPECIFICATION.md](docs/SPECIFICATION.md) | What Crossover must do: requirements, priorities, scope |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Workspace layout, platform abstraction, state machines |
| [docs/PROTOCOL.md](docs/PROTOCOL.md) | Wire protocol |
| [docs/SECURITY.md](docs/SECURITY.md) | Threat model and trust model |
| [docs/TESTING.md](docs/TESTING.md) | Testing strategy and Definition of Done |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Development phases and exit criteria |
| [docs/SOAK.md](docs/SOAK.md) | Two-machine hardware validation runbooks and session records |
| [docs/adr/](docs/adr/README.md) | Architectural decision records |
| [docs/platform-risks-macos.md](docs/platform-risks-macos.md) | What a macOS port will fight, catalogued before it exists |
| [docs/platform-risks-linux.md](docs/platform-risks-linux.md) | The same for Linux, where the X11/Wayland split decides the shape |

Vulnerability reporting: [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
