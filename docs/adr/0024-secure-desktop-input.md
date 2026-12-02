# 0024. Driving the controlled machine's lock and sign-in screen (secure desktop)

Status: Proposed
Date: 2026-12-01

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
its own ADR, because it is a trust-model change.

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

### Authorization: two layers, both default off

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
Stage 2 trust-model change brought in through the back door.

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
give-up remains the default and the fallback.

**A third binary and a second SYSTEM process.** The injector is small, has
no network code by construction, and takes input only from one local,
PID-verified process. It is still a new privilege boundary: **user → SYSTEM,
for input only**. It must be built, signed, and packaged alongside
`crossover-svc` (portable archive, Chocolatey), and `cargo deny` / `cargo
tree` checks gain a second "must not depend on" rule.

**New crate.** `crossover-desktop-pipe` (codec) is a new workspace crate,
recorded here per the ADR process.

**Threat model.** Two new threats are recorded in
[SECURITY.md](../SECURITY.md) §6 as proposed:

- **T24** — a paired, granted peer can attempt passwords or PINs on B's
  sign-in screen, and with the elevation grant can answer UAC prompts.
  This is what the capability *is*; containment is both grants default off,
  the machine switch, Windows' own lockout policy, and logging every
  secure-desktop grant and release (never the keys).
- **T25** — a compromised user worker (or any same-session process that
  wins the pipe) sends input to the secure desktop. Bounded by the
  injector's fixed message set (it can type and click, nothing more), the
  pipe's DACL and PID check, and the machine switch plus the
  service-reported lock/elevation case, which the worker cannot alter.
  Not bounded: an attacker who controls the worker can type on the lock
  screen whatever the peer could — it gains no password it did not have.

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
  lock screen; the user at B typing at the same time.

**Roadmap.** Not Phase 9, which is cross-platform validation and does not
change Windows' capabilities. Proposed placement: **Stage 1 as a Windows
item in Phase 10 (Productization)**, which already gathers usability work
gated on preserving the security requirements; Stage 2 later in Phase 10,
after its ADR. The maintainer places it; the current-phase marker is not
changed by this ADR.

## Open questions for acceptance

1. **Elevation prompts:** separate `elevation_prompt` grant and machine
   switch as recommended, or out of scope for Stage 1 entirely (keep the
   feature/87 give-up for UAC)?
2. **Where the machine switch lives** — a file in `%ProgramData%\Crossover`
   or the service's registry parameters — and whether `crossover service
   install` asks or it is a separate elevated command.
3. **Local-input priority on the lock screen:** should the injector hook
   Winlogon input to detect the user at B and drop the remote grant (ADR
   0009's reclaim), at the cost of a hook in the SYSTEM process?
4. **Return edge:** ship with injector-reported cursor position as
   recommended, or start escape-only and add the report later?
5. **Injector lifetime:** running whenever a worker runs (simplest, quickest
   to route) or started only on `WTS_SESSION_LOCK` / secure-desktop entry
   (smaller exposure, slower first keystroke after wake)?
6. **Roadmap placement** of Stage 1 and whether Stage 2 is wanted at all.
