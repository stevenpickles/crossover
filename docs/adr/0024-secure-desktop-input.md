# 0024. A SYSTEM input injector on the controlled machine: the lock and sign-in screen, and windows the worker cannot reach

Status: Accepted (2026-12-16, maintainer; the open questions are answered
at the end)
Date: 2026-12-01; extended 2026-12-16 (feature/199) to windows on the
user's own desktop that drop the worker's input — VMware Workstation's VM
console first among them

## Context

The user wants to sign in to machine B — the machine being controlled —
from machine A's keyboard and mouse: after B wakes from sleep to its lock
screen, and after B boots with no one signed in. Today neither works, and
the two cases fail for different reasons.

**1. Locked session (wake from sleep, Win+L on B, idle lock).** The user is
still signed in, the service has launched the worker ([ADR
0011](0011-background-service-launcher.md)), and the TLS session to A is
up. But the input desktop is now `winsta0\Winlogon`, the **secure
desktop**, and only a process running as **SYSTEM** on that desktop can
inject input there (R-1). The worker runs as the user — at high integrity
for an administrator ([ADR 0012](0012-elevated-worker-integrity.md)), which
is still not enough — so `SendInput` is silently dropped. The controlled
side detects this (`can_inject`, an `OpenInputDesktop` probe) and gives the
grant back (feature/87, [ADR 0007](0007-windows-input-capture.md)'s
fail-closed rule): A gets its cursor back and B's lock screen can only be
driven from B's own keyboard. The same give-up covers UAC elevation
prompts, which Windows also shows on the Winlogon desktop.

**2. Before sign-in (boot, or after sign-out).** There is no user token, so
the service launches no worker; nothing listens. Even if something did,
B's device identity and trust store are per-user DPAPI blobs under
`%LOCALAPPDATA%` ([ADR 0003](0003-device-identity-credential.md),
[SECURITY.md](../SECURITY.md) §2, §4), unreadable until that user signs in.
There is no Crossover identity on the machine to authenticate A against.

**3. A window on the user's own desktop that drops the worker's input
(added 2026-12-16).** With a VMware Workstation virtual machine running on
B and its console window focused, B ignores everything A sends: the cursor
does not move, no key arrives, and the user cannot cross back to A at the
edge — only the both-Control escape on A gets them out. Unfocus the VM and
Crossover works again; stop the VM and it works again. The user needs to
work inside B's VMs from A, so "keep the VM unfocused" is not an answer.
This is the user's desktop, not the secure desktop, and the worker is
already high-integrity there (ADR 0012), so neither case 1's give-up nor
ADR 0012 covers it. Measured on B (PicklesWorkDell, Windows 11, VMware
Workstation, Linux guest with gedit focused) with one probe script run
twice against the same focused console, minutes apart:

| Injection | As the user, **High** integrity (the worker's level) | As **SYSTEM** (`psexec -s -i`) |
|---|---|---|
| `SendInput`, relative motion | accepted 1/1, cursor did not move | cursor moved |
| `SendInput`, absolute motion (`VIRTUALDESK`) | accepted 1/1, cursor did not move | cursor landed on target |
| `SetCursorPos` | **failed** | cursor landed on target |
| `SendInput` keys, by virtual key | accepted 2/2, nothing typed | typed `abc` in the guest |
| `SendInput` keys, by scan code | accepted 2/2, nothing typed | typed ` xyz` in the guest |

The foreground window was `vmware.exe`'s `VMUIFrame` in both runs; the VM
process, `vmware-vmx.exe`, runs as the user at high integrity, started by
VMware's SYSTEM service. Why SYSTEM succeeds where High fails is not
established, and this decision does not rest on a mechanism — only on the
measurement. Two corroborations: Synergy 3.9.1 drives the same focused VM
(and UAC prompts) on the same machine, and its `synergy-core` runs as
`NT AUTHORITY\SYSTEM`; and a public report against an unrelated tool found
that scan-code `SendInput`, posted key messages, and focusing VMware's
inner `MKSWindow` all fail to reach the console from a user process
([trycua/cua#3210](https://github.com/trycua/cua/issues/3210)). Note the
`accepted 1/1`: `SendInput` reports success for input that is then
discarded, so the worker cannot tell from the call that it failed (R-1).

Two further facts bound the design:

- **The secure-attention sequence cannot be forwarded.** A cannot capture
  Win+L or Ctrl+Alt+Del — a low-level hook neither sees nor suppresses
  them, so pressing them on A acts on A. Nor can B synthesize them:
  `SendInput` of Ctrl+Alt+Del is not a SAS, and `SendSAS` works only from
  a service with the `SoftwareSASGeneration` policy enabled.
- **The minimal-service invariant is load-bearing** (ADR 0011). The
  LocalSystem process links no network, protocol, TLS, or clipboard code,
  structurally, by its dependency graph. T11 ([SECURITY.md](../SECURITY.md)
  §6) rests on "SYSTEM stays unreachable from the network." Anything that
  lets the secure desktop be driven must keep that true.

## Decision

Support the locked-session case now, through a separate minimal SYSTEM
injector fed by the existing user worker; defer the before-sign-in case to
its own ADR, because it is a trust-model change. The same injector also
serves the user's own desktop (case 3, Stage 1b below), behind its own
machine switch: one SYSTEM process, one pipe, one message set, two routes.

### Stage 1 — locked session (covers wake from sleep)

**A secure-desktop injector, as its own binary.** A new workspace binary
(working name `crossover-desktop-input.exe`, under `apps/`) runs as
**SYSTEM in the console session**, on `winsta0\Winlogon`. Its dependency
graph is held to the same rule as `crossover-svc`: it depends on
`crossover-platform-windows` and on a small, pure, dependency-free codec
crate for its pipe messages (working name `crossover-desktop-pipe`) —
never on `crossover-core`, `-protocol`, or `-security`. A reviewer checks
this by reading one `Cargo.toml` and `cargo tree`, exactly as for the
service. The codec crate is pure Rust with no platform code, so it compiles
and tests on all three OSes.

**Launched by the service, which stays a launcher.** `crossover-svc`
starts the injector in the console session the way it starts the worker
(`DuplicateTokenEx` of its own SYSTEM token, `SetTokenInformation(
TokenSessionId)`, `lpDesktop = "winsta0\Winlogon"`) and supervises it with
the same bounded backoff. It starts the injector only while a worker is
running in that session and the machine-level switch below is on, and
stops it on logoff. The service gains a second child, not an input: it
still reads nothing but session state, its children's exit codes, and its
own machine-scoped configuration. ADR 0011's invariant is unchanged.

**Refined in the service's launch (2026-12-17, feature/205,
`crossover_platform_windows::injector_supervisor`).** Settled in code:

- *One injector per worker.* When the service launches a worker it reads
  the switches and computes that worker's routes (the standard-user rule
  uses the token the worker was launched with). With any route on, it
  launches an injector bound to that worker's PID and session. The routes
  are fixed for the worker's life, so a switch changed with `crossover
  service enable|disable` takes effect at the next worker launch: the next
  sign-in, or a service restart.
- *On `winsta0\Default`, not `winsta0\Winlogon`.* As the user-desktop
  paragraph below requires, the injector starts on the user's desktop and
  follows the input desktop from there.
- *Relaunch rules.* An injector that ends while its worker runs is
  relaunched with the worker's backoff (1 s doubling to 30 s, reset by a
  10 s run). One that refused its arguments (exit code 2) is not
  relaunched until the next worker, because the service built those
  arguments and would build the same ones again. When the worker stops,
  the injector is given 2 s to release what it holds and exit, then
  terminated.
- *Not installed means off.* Without `crossover-desktop-input.exe` beside
  the service, every route is off and the worker injects as before.

**A fixed, tiny message set.** The injector accepts only fixed-size,
fully validated records on one named pipe:

| Direction | Message | Fields |
|---|---|---|
| worker → injector | `Key` | HID usage (u16, validated against ADR 0008's mapping table), down/up |
| worker → injector | `Button` | button id (enumerated), down/up |
| worker → injector | `MoveAbs` | normalized position in the virtual desktop (two bounded u16 fractions, ADR 0009) |
| worker → injector | `MoveRel` | dx, dy, each clamped to a named bound |
| worker → injector | `Wheel` | axis, clamped delta |
| worker → injector | `ReleaseAll` | — |
| injector → worker | `Cursor` | current cursor position, virtual-desktop pixels |
| injector → worker | `DesktopChanged` | which desktop now has input: `User` / `Secure` |

No variable-length field, no string, no path, no clipboard, no command.

**Refined in the codec (2026-12-16, feature/201,
`crates/crossover-desktop-pipe`).** Writing the codec against the
worker's existing injector (`InputInjector`) changed the table above in
four ways, none of which widens what the injector can do:

- *Events travel in batches.* `Key`, `Button`, `MoveRel`, and `Wheel` are
  records inside an `Inject` frame of 1 to 256 events (the network's own
  batch bound) rather than one frame each, because the worker hands
  `SendInput` a whole batch in one call and Windows does not interleave a
  batch with other input — a modifier and the key it guards must not be
  split by the pipe. The count is the one length field; it is bounded
  before anything is read or sized from it, and the batch is a
  fixed-capacity array, so decoding never allocates.
- *`ReleaseHeld`* is a second batch kind, for the worker's synthesized
  releases when control ends: releases only (a press in one is invalid),
  and the injector applies ADR 0007's Start-menu mask to it, as the
  worker's own release path does.
- *Positions are desktop pixels, not normalized fractions:* `MoveAbs`
  became `PlaceCursor` and `Cursor` reports the same unit, each coordinate
  in `0..=65 535`, matching the `CursorPoint` the worker already uses
  (ADR 0009); a fraction would have to be converted back on both sides.
- *`InjectionShort`* (injector → worker) reports a batch `SendInput`
  accepted only part of, the condition the worker logs today when it
  injects itself.

Every frame carries a version byte; the two directions use disjoint kind
numbers, so each decoder rejects the other's messages; reserved bytes must
be zero and booleans 0 or 1, so each message has exactly one encoding.
A record that fails validation closes the pipe (fail closed; the close
releases everything, below). The decoder is a pure function in the codec
crate. The injector translates each record with the same HID-usage →
scan-code mapping and `SendInput` path the worker uses (ADR 0007, ADR
0008), tagging injected events the same way.

**The pipe admits only the worker the service launched.** The injector
creates the pipe with `FILE_FLAG_FIRST_PIPE_INSTANCE` (so it cannot be
squatted), a DACL admitting only the signed-in session's logon SID and
SYSTEM, `PIPE_REJECT_REMOTE_CLIENTS`, and one instance. On connect it
checks `GetNamedPipeClientProcessId` against the worker PID the service
passed it at launch, and refuses anything else. The worker checks
`GetNamedPipeServerProcessId` the other way. The DACL keeps other users
out; the PID check keeps out the same user's other processes — any program
the user runs would otherwise be a route to the secure desktop.

**Refined in the injector's primitives (2026-12-16, feature/203,
`crossover_platform_windows::desktop_input`).** Two details settled in
code:

- *The worker is held open by handle.* The injector opens the worker's
  process at launch and keeps the handle. While a handle is open Windows
  does not reuse the PID, so the client-PID check cannot be passed by a
  process that inherited a dead worker's number. The same handle tells the
  injector the worker has exited.
- *The lock state comes from the OS, read by the injector itself.* The
  injector asks `WTSQuerySessionInformation(WTSSessionInfoEx)` whether its
  session is locked, rather than being told by the service. It needs no
  second channel from the service, and it keeps the property the
  Authorization section asks for: the worker cannot alter it. An unknown
  state means neither secure-desktop route.

The pipe is byte-mode and overlapped, so one thread can block reading
frames while another sends `Cursor` and `Desktop` reports. Frames are
delimited by the codec's own header. Only a desktop named `Default` is the
user's desktop; every other name (Winlogon, the screen saver's) is treated
as secure.

**The worker keeps all the attackable surface.** TLS, authentication,
framing, parsing, and authorization stay in the user-privilege worker,
where they are now. When B's input desktop becomes the secure desktop
while A holds an authorized grant, the worker no longer gives the grant
back: it routes the peer's already-validated input events to the pipe
instead of to `SendInput`. Everything A sends still passes the worker's
protocol validation (NFR-1) and the T8/T9 gates first. Where the injector
is not running, the pipe will not connect, the grant does not cover this
desktop, or the machine switch is off, the existing feature/87 give-up
runs unchanged — that remains the fail-closed default.

**The clipboard never reaches the secure desktop.** The injector contains
no clipboard code, and while the secure desktop has input the worker
neither reads nor installs clipboard content — it pauses both directions,
as it does for a denied grant. A sign-in screen with a password box is the
last place a peer's clipboard belongs.

**Release on every exit path.** The injector tracks what it has pressed
and releases it all, then stops injecting, when: the pipe closes for any
reason (worker exit, crash, validation failure); `ReleaseAll` arrives; the
input desktop switches away from Winlogon (the user signed in, or the UAC
prompt closed); or it is told to stop. At each desktop switch, in either
direction, both sides release everything they hold and start clean: a key
pressed on one desktop is never released on the other, and an up event
with no matching down on the current side is dropped. A stuck key or
button across the lock/unlock edge is release-blocking, as everywhere.

### Stage 1b — the user's desktop (covers VM consoles; added 2026-12-16)

**When the route is on, all of B's injected input goes through the
injector, on every desktop.** Not only when the worker's own injection is
judged to have failed. Three reasons:

- *Failure is not observable where it matters.* `SendInput` reported
  success for every dropped event in the measurement above. The only
  signals are indirect — the cursor not moving, `SetCursorPos` failing —
  and they say nothing about keys. A detect-then-switch design would drop
  the first keystrokes into a VM on every focus change, and would need a
  heuristic tuned per application.
- *One injector means one ordering.* Two processes injecting the same
  stream (the worker for some windows, the injector for others) can
  reorder a down and its up across the switch, which is the stuck-key
  class this project treats as release-blocking. With one route there is
  one held-state table and one `ReleaseAll` path.
- *It is simpler to test.* The route is a configuration fact, decided when
  the pipe connects, not a runtime guess.

The worker's own `SendInput` stays as the fallback: when the injector is
not running (route off, not installed, crashed and not yet relaunched) the
worker injects exactly as today, and the feature/87 give-up still covers
the secure desktop. Changing route mid-control is a desktop-switch-shaped
edge and gets the same treatment: release everything on the old route
before the first event on the new one.

**Refined in the worker's routing (2026-12-17, feature/206,
`crossover_platform_windows::injection_route` and `routed_input`).**
Settled in code:

- *The injector tells the worker its routes.* Its first report on every
  connection is `Routes`, the set the service launched it with. Only the
  injector knows them, and the worker needs them to inject locally where
  the injector would refuse, rather than losing that input.
- *The worker checks the server before sending anything.* A pipe is used
  only if it is owned by SYSTEM or Administrators and its server process's
  image is the `crossover-desktop-input.exe` installed beside the worker.
  The worker connects with identification-level impersonation only. A
  user-run process that creates the pipe name while no injector runs fails
  the owner check.
- *Per batch, the pipe or local.* The worker injects through the pipe while
  the injector has reported its routes and desktop and a route covers that
  desktop. Otherwise it injects locally. A change of route first releases
  what the old route holds: keys pressed locally are released locally, and
  leaving the pipe sends `ReleaseAll`. If a write fails, the connection is
  dropped and the batch's unsent events are injected locally.
- *The secure desktop stayed local until the per-peer grants existed.*
  Superseded by the secure-desktop routing note below.

**Refined in the secure-desktop routing (2026-12-17, feature/208).**
Settled in code:

- *Three agreements, checked per batch.* The worker sends input to the
  injector on the secure desktop only when the injector reports the route
  (the machine switch), the controlling peer holds the matching grant, and
  the session's lock state is known: locked means the sign-in screen,
  unlocked an elevation prompt. The worker reads the lock state itself, for
  every decision on the secure desktop, from WTS, as the injector does,
  rather than caching it. The control driver hands the injector the
  controlling peer's grants as a `SecureDesktopPermit` whenever control
  starts, ends, or the grants change. A withdrawn grant releases what the
  injector holds at once.
- *Keeping the grant.* The feature/87 give-up still runs when the secure
  desktop cannot be served. `can_inject` reports true there only while the
  injector serves it for this peer.
- *Refusing a request it could not serve (2026-12-20, feature/213).* A
  request that arrives while the secure desktop has input is judged by the
  same three agreements before it is answered, using the requesting peer's
  own grants (`InputInjector::can_inject_for`, which shares its decision
  with `can_inject`); no permit is in force before a peer controls the
  machine, so asking `can_inject` itself would refuse every peer. If the
  screen up is not served for that peer, because its switch is off or the
  peer holds no grant for it, the request is denied `Busy` (no new wire
  reason) and reported as `PeerRequestRefusedToDesktop`. Before this, the
  grant was given, injection failed in a burst of refused `SendInput`
  calls, and the give-up above ended it about 100 ms later. The controller
  handles the denial like any other: it never started capture, stays
  local, and asks again only on a new crossing. A grant holder that asks
  again while unserved has what it left held released and is refused.
  Reusing `Busy` departs, deliberately, from [ADR 0021](0021-input-permissions-guard-the-controlled-machine.md),
  which rejected `Busy` for a permission refusal as the misleading
  diagnostic NFR-3 exists to prevent: one cause here is exactly that, a
  missing per-peer grant. It is accepted because the condition passes
  (the screen closes, or the machine unlocks), the refusing machine's log
  names the real cause, and the controller's message now says `Busy` can
  mean an unserved sign-in or UAC screen; a new reason would be a wire
  change for a transient state. A dedicated `DenyReason` is deferred to
  the next protocol version bump.
- *The cursor on the secure desktop.* The worker cannot read the cursor
  there, so while the injector serves the secure desktop, its `Cursor`
  reports stand in for the worker's own reading. Edge detection, and
  crossing back, keep working.
- *The clipboard pause lives in the clipboard backend.* The clipboard is
  shared by every desktop of the window station, so the Windows clipboard
  and virtual-file providers refuse to read, write or offer while the input
  desktop is not the user's. They report `Paused` (retried exactly like `Busy`, but logged as the
  expected pause rather than contention), so an item arriving
  meanwhile parks (ADR 0005) and is installed once the prompt closes,
  within the parked budget, rather than being lost.

**The injector follows the input desktop.** Stage 1 starts it on
`winsta0\Winlogon`; with this route it must inject on `winsta0\Default`
too. It is launched on `winsta0\Default`, and a dedicated injection thread
— one that owns no window and no hook, which `SetThreadDesktop` requires —
opens the input desktop (`OpenInputDesktop`) and attaches to it before
injecting, re-attaching when the desktop changes (the switch it already
detects for `DesktopChanged`) or when an injection fails with access
denied. The release-on-every-desktop-switch rule above applies unchanged.

**What stays in the worker.** On the user's desktop the worker can still
read the cursor (`GetCursorPos`) and B's own input (`GetLastInputInfo`),
so the edge detector and ADR 0009's local-input reclaim keep working
there without the `Cursor` report. Two things change and must be built
and tested deliberately:

- *Own-injection attribution.* The reclaim check discounts input ticks
  that follow the worker's own injection (feature/198). Through the pipe,
  the injection happens in another process a pipe hop later. The worker
  stamps the time before writing to the pipe, as it stamps before
  `SendInput` today, and the attribution window must cover the hop; its
  size is measured on hardware, not assumed.
- *The injection tag.* The injector tags events exactly as the worker does
  (`dwExtraInfo`), so B's own capture and loop guards still recognise
  Crossover's input.

**Latency.** One local pipe write per batch, with no allocation on either
side. The injection lane's budget (NFR-2, the Phase 7 interactive-lane
numbers) is re-measured with the route on before it ships, not assumed.

**Lifetime.** With this route on, the injector runs whenever a worker runs
in the session. That settles open question 5 for machines with the route
on; the question remains for machines with only the secure-desktop route.

### Authorization: switches and grants, all default off

1. **A machine-level switch, read on the SYSTEM side.** Driving the secure
   desktop is enabled per machine by an administrator, in machine-scoped
   configuration only an administrator can write (`%ProgramData%`, ACLed),
   set by `crossover service install` options or a `crossover service`
   subcommand that requires elevation. The service reads it and does not
   launch the injector when it is off. This layer exists because the
   per-peer grant below lives in the user's trust store, which only the
   worker can read — so a compromised worker can bypass a check that lives
   only in the worker. The machine switch is the one gate the worker
   cannot reach.
2. **A per-peer grant on B, enforced on B.** Extending [ADR
   0021](0021-input-permissions-guard-the-controlled-machine.md)'s rule that
   the controlled machine decides: a new flag on B's record of A,
   `sign_in_screen` — "may drive this machine's lock and sign-in screen" —
   **off by default, not set by pairing, not conferred by upgrade**
   ([SECURITY.md](../SECURITY.md) invariant 8). `keyboard`/`mouse` still
   apply on top (a peer without `keyboard` types nothing on the lock
   screen either).

   *Note (hardware testing, 2026-12):* the lock-screen picture (LockApp,
   the lock screen before the PIN prompt) runs on the user's own desktop,
   so it follows the `user_desktop` route rather than `sign_in_screen`.
   Only the credential prompt that follows is on the secure desktop.
3. **Elevation prompts are a separate grant.** A UAC consent prompt is on
   the same desktop, but driving it is a different capability: for a
   standard-user worker it is a UIPI bypass to the consent UI, and for an
   administrator it approves elevation. Recommended: a second flag,
   `elevation_prompt`, also default off, and a matching second machine
   switch. The worker tells the two cases apart by session state, not by
   the desktop: a **locked** session (`WTS_SESSION_LOCK` /
   `WTS_SESSION_UNLOCK`, which the worker would register for with
   `WTSRegisterSessionNotification`) means sign-in;
   an **unlocked** session whose input desktop is secure means an
   elevation prompt (or Ctrl+Alt+Del's options screen, treated the same).
   The injector is told which case the service saw, from its own
   `SERVICE_CONTROL_SESSIONCHANGE` stream, and refuses input for a case
   whose machine switch is off — so this split also holds against a
   compromised worker.

The grants are published to the control driver per session, like ADR
0021's, and re-read on the trust-store poll; withdrawing one mid-control
releases held input at once.

4. **The user-desktop route (Stage 1b) has its own machine switch**,
   default off, set the same way as the others. It needs **no new
   per-peer grant**: on the user's desktop the peer does nothing it could
   not already do with ADR 0021's `keyboard` and `mouse`, which still
   apply. What changes is *which windows* that input reaches, and that is
   a property of the machine, decided by its administrator. Two cases
   differ in what the switch confers, and the install-time text must say
   so:
   - **Administrator, UAC on** (the worker is already high-integrity, ADR
     0012): the uplift is from High to the windows High cannot reach —
     VM consoles as measured, and any SYSTEM-integrity window on the
     user's desktop.
   - **Standard user**: the worker is medium-integrity, so the route also
     lets the peer drive *elevated* windows on that desktop — for example
     an administrator's over-the-shoulder elevation. That is a UIPI bypass
     the standard user did not have before. Recommended: the switch
     refuses to turn on for a session whose worker is not
     high-integrity, unless the administrator passes an explicit second
     option (open question 7).

   The injector enforces this switch itself, as it does the other two: it
   is told at launch which routes the service enabled, and drops input for
   a desktop whose route is off — so a compromised worker cannot turn the
   user-desktop route on either.

**Refined in the switches (2026-12-16, feature/202,
`crossover_platform_windows::machine_switches`).** The file is
`%ProgramData%\Crossover\desktop-input.conf`, four `name = on|off` lines:
`user_desktop`, `sign_in_screen`, `elevation_prompt`, and
`user_desktop_standard_users` (question 7's separately named option). The
service links no TOML or serde, so the parser is a small strict one: any
line it does not fully understand, a duplicate, or a file over 4 KiB is
an error, and **every error reads as every switch off**. `%ProgramData%`
lets Users create files, so the file is trusted only if its owner is
SYSTEM or Administrators and no allow entry grants anyone else a write
right. That is checked on the handle the bytes are read from, and a
reparse point is refused. Writes need an elevated console. The writer
creates a fresh file with an admin-owned, protected DACL (SYSTEM and
Administrators full, Users read, so `crossover service switches` works
unelevated), renames it over the old one, and reads it back through the
service's check. The commands are `crossover service switches`,
`crossover service enable|disable <switch>`, and `crossover service
install --enable <switch>`. Turning a switch on prints what it confers.
The standard-user rule is applied per session, from whether the service
launched that session's worker at high integrity (ADR 0012).

**Refined in the per-peer grants (2026-12-17, feature/207,
`crossover_security::trust`).** `PeerPermissions` gains `sign_in_screen`
and `elevation_prompt`, both `false` in `PeerPermissions::FULL` (what
pairing grants) and set only by explicit setters. Because the store is
postcard-encoded and positional, appending them bumps the at-rest format to
**version 3**; the v2 layout is frozen as a read-only decoder, as v1 was for
`file_receive` (ADR 0015), and both the v1 and v2 upgrades set the new
flags to a literal `false`. `InputGrant` carries both flags to the control
driver beside `keyboard` and `mouse`; `permits()` does not read them,
because they gate the desktop, not the event kind. The commands are
dedicated verbs, `crossover peers allow-sign-in-screen|deny-sign-in-screen
<device-id>` and `allow-elevation-prompt|deny-elevation-prompt
<device-id>`, rather than kinds on `allow-input`, whose "no kind named
means both" default restores what pairing gave and must never imply a
default-off grant. Granting prints what it confers and that the matching
machine switch must also be on; `crossover peers` shows both for every
peer. Acting on the grants in the worker is a separate slice.

### Return of control and the escape

- **The both-Control escape on A always works.** It is detected on A by
  A's own hook (ADR 0008, ADR 0009), which B's desktop state does not
  touch. A sends `ControlRelease`; B's worker sends `ReleaseAll` down the
  pipe. This must be covered by a test that runs with the secure-desktop
  route active.
- **The return edge needs the cursor from the injector.** B's edge
  detector reads the cursor with `GetCursorPos`, and `GetCursorPos` fails
  (access denied) when the calling thread's desktop is not the input
  desktop — which is precisely the state here. The worker cannot see the
  cursor on Winlogon, and dead-reckoning it from forwarded deltas is wrong
  as soon as pointer ballistics or the lock screen's own placement move it.
  So the injector reports the cursor (`Cursor`, above), rate-bounded —
  after a move, at most once per edge-detector tick — and the worker's
  edge driver consumes that instead of `GetCursorPos` while the secure
  desktop has input. The worker validates it against the current display
  bounds like any input. This keeps crossing back to A the same gesture it
  is everywhere else.
- **The user at B wins.** The worker cannot see B's local input on the
  Winlogon desktop, so ADR 0009's local-input reclaim does not fire there.
  Both A's injected input and B's physical keyboard reach the sign-in
  screen at once; the person at B can still type, and a successful
  unlock switches the desktop back and ends the route. Whether the
  injector should also watch for genuine local input (a low-level hook on
  Winlogon, comparing `LLMHF_INJECTED` and the tag) and drop the remote
  grant is left open below.

### Ctrl+Alt+Del: out of scope

Stage 1 works only where the lock screen can be dismissed by an ordinary
key or click — that is, with **"Interactive logon: Do not require
CTRL+ALT+DEL"** in effect (the default on non-domain Windows 10/11).
Where the policy requires Ctrl+Alt+Del, the route cannot reach the
password box, and the documentation says so. `SendSAS` from the service
with `SoftwareSASGeneration` enabled is a possible later addition; it
would make the service act on an instruction that originated on the
network, so it needs its own decision. Locking B from A (Win+L) is also
out of scope; `crossover` gains nothing there that B's own idle lock does
not provide.

### Stage 2 — before sign-in (boot), deferred to its own ADR

Signing in to a freshly booted B needs a Crossover endpoint that exists
with no user signed in. That requires, at minimum:

- a **machine-scoped device identity and trust store** (machine DPAPI or
  a TPM-bound key under `%ProgramData%`), distinct from the per-user ones,
  with its own pairing and grant story;
- a **pre-logon network worker** running under a **low-privilege virtual
  service account** (`NT SERVICE\…`) — never SYSTEM, so ADR 0011's
  invariant still holds — accepting only the sign-in-screen capability
  and feeding the **same injector** through the same pipe;
- a handover when the user signs in: the pre-logon worker stops and the
  user's worker takes over, with release-all across the edge.

That is a change to the trust model and credential storage, which the ADR
process requires its own ADR for. Stage 1 is built so Stage 2 can reuse the
injector and pipe unchanged.

### Platform shape

The secure-desktop route is Windows machinery and stays inside
`crossover-platform-windows` and the new binary. Core sees a platform-neutral
fact from the injector abstraction: which kind of desktop now has input
(`User`, `SignIn`, `Elevation`, `Unavailable`) and whether input can be
delivered to it. The control engine applies the grants to that fact; it
needs no Win32 knowledge. macOS's login window and Linux's greeter are not
addressed here; [ADR 0022](0022-macos-unattended-launch-agent.md) already
rules out a root daemon on macOS, so any Mac equivalent is its own decision.

## Alternatives Considered

**The Synergy / Input Leap model: run the network-facing process as SYSTEM
on the secure desktop.** These tools' Windows service launches the whole
client or server as SYSTEM and moves it between desktops, so it can inject
anywhere. It works, and it is the shortest path. Rejected: it puts TLS,
framing, pairing, and every parser into a SYSTEM process, breaking ADR
0011's minimal-service invariant and turning T11 from "worker compromise
yields the user (or local admin)" into "network compromise yields
SYSTEM". It also needs the identity readable by SYSTEM, which is the
Stage 2 trust-model change brought in through the back door. Confirmed on
B on 2026-12-16: Synergy 3.9.1's `synergy-core` runs as
`NT AUTHORITY\SYSTEM`, which is why it drives a focused VM console and UAC
prompts where Crossover's worker cannot. Stage 1b gets the same reach
while keeping every network-facing line out of SYSTEM.

**For case 3: detect blocked input and route only then.** Keep the worker
injecting, and switch to the injector when a window drops its input.
Rejected as the primary design (Stage 1b gives the reasons): failure is
invisible to `SendInput`, the signals that exist cover the mouse only, and
two live injectors risk reordering a key's down and up. A cursor-did-not-
move check remains useful as a *diagnostic* — to tell a user with the route
off that a window is ignoring input, and to hand control back rather than
strand them on B — and is worth building on its own.

**For case 3: a virtual keyboard and mouse driver.** A kernel-mode virtual
HID device on B would make Crossover's input indistinguishable from
hardware, reaching VM consoles and the exclusive-input applications of R-6
alike. Rejected for now: a kernel driver is a much larger privilege
boundary than a user-mode SYSTEM process, needs Microsoft driver signing
(an EV certificate and attestation), and complicates install and removal.
The measurement shows SYSTEM is enough for the case in hand; R-6 may yet
need its own decision.

**For case 3: run Crossover inside the guest.** Treat the VM as a third
machine. Rejected by the user — it changes how they work with B, and
needs more than two peers, which the specification places at
"Eventually" (§3).

**Keep the status quo, and document OS workarounds.** Windows Hello
(face/fingerprint) on B, or "Require sign-in after sleep: Never", or a
longer idle-lock timeout. Zero new attack surface. Not rejected as
guidance — the README should list them as options today, and they remain
the answer for anyone who leaves the machine switch off — but rejected as
the whole answer: they trade B's physical security for convenience, and
they do nothing for UAC prompts.

**Remote Desktop.** RDP to B can sign in, but it replaces B's console
session rather than driving it, does not compose with seamless crossing,
needs a Pro edition and a separate credential flow, and is a different
product.

**Let the worker inject via a SYSTEM-granted capability** (e.g. giving the
worker `SeTcbPrivilege`, or running the worker itself on Winlogon). Rejected:
either makes the network-facing process effectively SYSTEM, the same
objection as the Synergy model.

**Gate only in the worker** (per-peer grant, no machine switch). Simpler.
Rejected: the grant would be enforced only by the process whose compromise
it is meant to contain.

## Consequences

**Easier:** waking B and signing in from A's keyboard works for a machine
whose administrator turned it on and a peer granted it. The feature/87
give-up remains the default and the fallback. With the user-desktop route
on, a focused VMware Workstation console on B — and any other window that
drops high-integrity input — is driven from A like any other window.

**The injector becomes the main injection path on Windows** for machines
with the user-desktop route on, not a lock-screen extra. Its latency,
release behaviour, and supervision (relaunch on crash, release on pipe
loss) are on the hot path of every session, and its tests and soak carry
that weight.

**A third binary and a second SYSTEM process.** The injector is small, has
no network code by construction, and takes input only from one local,
PID-verified process. It is still a new privilege boundary: **user → SYSTEM,
for input only**. It must be built, signed, and packaged alongside
`crossover-svc` (portable archive, Chocolatey), and `cargo deny` / `cargo
tree` checks gain a second "must not depend on" rule.

**New crate.** `crossover-desktop-pipe` (codec) is a new workspace crate,
recorded here per the ADR process.

**Threat model.** Two new threats are recorded in
[SECURITY.md](../SECURITY.md) §6:

- **T25** — a paired, granted peer can attempt passwords or PINs on B's
  sign-in screen, and with the elevation grant can answer UAC prompts.
  This is what the capability *is*; containment is both grants default off,
  the machine switch, Windows' own lockout policy, and logging every
  secure-desktop grant and release (never the keys).
- **T26** — a compromised user worker (or any same-session process that
  wins the pipe) sends input to the secure desktop. Bounded by the
  injector's fixed message set (it can type and click, nothing more), the
  pipe's DACL and PID check, and the machine switch plus the
  service-reported lock/elevation case, which the worker cannot alter.
  Not bounded: an attacker who controls the worker can type on the lock
  screen whatever the peer could — it gains no password it did not have.
  With the user-desktop route on, the same holds for windows on the
  user's desktop that the worker cannot otherwise reach: a compromised
  worker can type into them. For an administrator's high-integrity worker
  that adds little to what T11 already concedes; for a standard user it is
  the UIPI bypass Stage 1b's switch describes, which is why that case
  needs the administrator's explicit second option.

**Passwords cross the wire and the pipe.** Keystrokes on the sign-in
screen are credentials. They are already encrypted on the wire (TLS 1.3);
the rule that input events are never logged by content becomes a security
invariant for both processes, with a log-content test (T10) for the
injector.

**Testing.**

- *Pure*: the codec crate — encode/decode round trips, every field bound,
  rejection of every malformed record — as unit tests and proptest, plus a
  cargo-fuzz target (arbitrary bytes never panic, never allocate unbounded)
  in the `fuzz-smoke` job, because it parses input across a privilege
  boundary.
- *Core*: the control engine's routing and grant decisions over the
  platform-neutral desktop kind are sans-io unit tests: grant absent →
  give-up as today; grant present → route; withdrawal mid-control →
  release; desktop switch → release on both sides; escape → `ReleaseAll`.
- *Structural*: a test (or `cargo deny` rule) that the injector's
  dependency graph excludes core, protocol, and security, as for
  `crossover-svc`.
- *Hardware* ([SOAK.md](../SOAK.md)): lock B, sign in from A; sleep and
  wake B, sign in from A; wrong password from A, then the right one; UAC
  prompt on B approved from A (elevation grant on) and refused (off);
  kill the worker, the injector, and the network mid-typing on the lock
  screen, each time confirming nothing stays held; both-Control escape
  from A while on the lock screen; cross back to A at the edge from the
  lock screen; the user at B typing at the same time. For the user-desktop
  route: with a VMware Workstation VM focused on B, move, click, type,
  hold a key across a focus change into and out of the console, cross back
  at the edge, and use the both-Control escape; kill the injector
  mid-drag and confirm B's buttons and keys come up; repeat the ADR 0009
  reclaim checks (no false reclaim, real local input still reclaims) and
  the interactive-lane latency measurement with the route on; an elevated
  window and a normal window, each with the route on and off.

**Roadmap.** Not Phase 9, which is cross-platform validation and does not
change Windows' capabilities. Proposed placement: **Stage 1 as a Windows
item in Phase 10 (Productization)**, which already gathers usability work
gated on preserving the security requirements; Stage 2 later in Phase 10,
after its ADR. The maintainer places it; the current-phase marker is not
changed by this ADR. **Amended 2026-12-16:** the user-desktop route answers
a daily-use blocker on the maintainer's own pair (driving VMs on B), so it
is a candidate to schedule ahead of the rest of Phase 10. **Decided
2026-12-16:** Stage 1 and Stage 1b are pulled forward and built now, as a
recorded deviation in [ROADMAP.md](../ROADMAP.md), while Phase 9's macOS
work waits on the lab Mac; Stage 2 stays later, after its own ADR.

## Open questions — answered 2026-12-16 (maintainer)

The maintainer's goal: drive B's VMs from A's keyboard and mouse; handling
B's lock screen and UAC prompts from A is approved along with it.

1. **Elevation prompts:** in scope, with their **own** machine switch and
   their own per-peer `elevation_prompt` grant, both default off and
   independent of the sign-in pair, as recommended.
2. **The machine switches** (user desktop, sign-in screen, elevation
   prompts) live in **one file in `%ProgramData%\Crossover`**, writable
   only by Administrators and SYSTEM, readable by the service. They are
   set by an elevated `crossover service` subcommand, and optionally by
   flags on `crossover service install`. Each is default off and none is
   set by an upgrade.
3. **Local input on the lock screen:** **no hook** in the SYSTEM
   injector. Input from A and B's own keyboard both reach the sign-in
   screen; a successful unlock switches the desktop and ends the route.
   The privileged process stays hook-free.
4. **Return edge:** the injector **reports the cursor** (`Cursor`), so
   crossing back to A at the edge works on the secure desktop as it does
   everywhere else.
5. **Injector lifetime:** it runs **whenever a worker runs** in the
   session and at least one machine switch is on. The user-desktop route
   needs it at every moment, and one rule is simpler to supervise and test
   than two.
6. **Roadmap:** Stage 1 and Stage 1b are **pulled forward and built now**,
   recorded as a deviation in [ROADMAP.md](../ROADMAP.md). **Stage 2**
   (sign-in after boot) **is wanted, later**, after its own ADR.
7. **Standard users:** the user-desktop switch **refuses to turn on** for a
   session whose worker is not high-integrity, unless the administrator
   passes an explicit, separately named option, as recommended.
8. **Order of work:** the user-desktop, sign-in, and elevation routes are
   **built together**, as one feature delivered in reviewable slices, not
   shipped route by route.
