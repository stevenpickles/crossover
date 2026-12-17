# 0007. Windows input: low-level hooks to suppress, Raw Input for motion, SendInput to inject

Status: Accepted
Date: 2026-08-07

## Context

Phase 3 needs a Windows machine to (a) capture local pointer input while
the *peer* holds control, without that input also acting locally, and
(b) inject pointer input arriving from a peer. Phase 4 extends both to
the keyboard. The platform risks are already catalogued
([SPECIFICATION.md](../SPECIFICATION.md) §6): UIPI and the secure
desktop (R-1), the low-level hook timeout (R-2), per-monitor DPI (R-3),
and exclusive-input applications (R-6).

One requirement decides most of this: **while the peer has control,
local input must not act locally.** Moving the mouse to drive the far
machine cannot also drag windows on this one. That is suppression, and
not every capture API can do it.

## Decision

Three mechanisms, each chosen for what only it can do.

### Capture: low-level hooks (`WH_MOUSE_LL`, later `WH_KEYBOARD_LL`)

`SetWindowsHookEx` low-level hooks are the only documented user-mode
mechanism that can **swallow** an input event: returning a non-zero
value from the callback stops delivery to every other application. Raw
Input cannot do this at all — it observes, and the OS still dispatches
the event normally — which disqualifies it as the sole mechanism no
matter how much better its data is.

Consequences that are not optional:

- **The callback does near-zero work** (R-2). Windows silently removes a
  hook whose callback exceeds `LowLevelHooksTimeout` (300 ms by
  default), and the removal is *silent* — input simply stops being
  captured. The callback timestamps, decides suppress-or-pass, pushes to
  a bounded queue, and returns. No allocation beyond the queue, no
  locks held across the decision, no logging.
- **Hook loss must be detected and surfaced**, not assumed away. A
  watchdog compares the hook's event count against Raw Input's — the two
  observe the same stream, so raw events flowing while the hook counts
  nothing means Windows removed the hook. The response is to **fail
  closed**: tear capture down (local input acts locally again
  immediately), report `is_capturing() == false`, and log the loss
  (NFR-3). Deliberately *not* done: re-installing the hook in place —
  that would resume suppressing input while the caller is already
  abandoning the control transfer, and a suppressed mouse nobody is
  consuming is a dead mouse, the release-blocking defect class.
  Recovery is the caller's fresh `start_capture` on the next control
  transfer.
- Hooks live on a dedicated thread owning a message pump — the same
  shape as the clipboard listener in `crossover-platform-windows`.

### Motion data: Raw Input (`RegisterRawInputDevices`, `WM_INPUT`)

Hook coordinates are the wrong data for driving a remote pointer, for
two reasons that are properties of the API rather than guesses:

1. They are **accelerated** — post-pointer-ballistics screen
   coordinates, so remote motion would be accelerated twice, once here
   and once on the destination.
2. They are **clamped to the local desktop**. Once the local cursor is
   pinned at a screen edge (which is exactly the state while the peer
   has control), further movement in that direction produces no
   coordinate change. The user keeps moving the mouse; the hook reports
   nothing.

Raw Input reports unaccelerated device deltas with no desktop clamping,
which is what a remote pointer actually needs. So the two run together:
**hooks decide what is suppressed, Raw Input supplies what is sent.**

### Injection: `SendInput`

`SendInput` is the standard user-mode injection path and the only one
that composes with the hook pipeline. Specifics:

- Absolute motion uses `MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK`
  with coordinates normalised across the virtual desktop, so
  multi-monitor destinations work without per-monitor arithmetic. The
  process is per-monitor DPI aware so that normalisation is correct on
  mixed-DPI systems (R-3).
- **Injected events are tagged.** `SendInput` accepts a `dwExtraInfo`
  value that surfaces in the hook callback, so a Crossover-specific
  signature identifies our own injections and prevents capturing them
  back. This is the same defect class as clipboard loop prevention
  (FR-3.3), solved the same way: mark what you emit, then recognise it.
  Relying on the `LLMHF_INJECTED` flag alone would be weaker — it says
  *some* process injected the event, not that we did.

### Failure modes we accept and surface

- **UIPI (R-1).** A non-elevated Crossover cannot inject into elevated
  windows, and `SendInput` reports success regardless. The injector
  therefore treats a target-window integrity check as diagnostic
  information and logs when injection is likely to have been swallowed.
  Running elevated is supported but not required, and is documented
  rather than silently recommended.
- **Secure desktop (R-1).** Hooks do not run on the UAC prompt or lock
  screen, and no user-mode mechanism changes that. Control transfer must
  therefore *fail closed*: if input stops being observed while the peer
  holds control, Crossover releases control and issues `ReleaseAllInput`
  rather than leaving the user with a dead mouse.
- **Chords Windows reserves beneath the hook.** Win+L locks this
  machine whatever the hook returns, and Ctrl+Alt+Del (the secure
  attention sequence) is likewise out of a hook's reach. The local
  action cannot be prevented; what Crossover controls is what it
  *forwards*. See the 2026-12-01 addendum.
- **Exclusive-input applications (R-6).** Games using raw input in
  exclusive mode may not honour suppression. Out of scope for Phase 3;
  the limitation is documented.

## Alternatives Considered

- **Raw Input alone.** Better data, no timeout constraint, no hook to
  lose. Rejected outright: it cannot suppress, so local input would act
  on both machines simultaneously. Not a trade-off — a disqualification.
- **Low-level hooks alone**, warping the cursor to screen centre after
  each event to escape edge clamping. This is the classic Synergy-family
  approach and it works, but it fights pointer acceleration, generates
  synthetic motion the hook must then filter, and degrades on mixed-DPI
  multi-monitor desktops. Adding Raw Input is less code than doing this
  well.
- **A kernel filter driver** (Interception-style). Total control,
  including over exclusive-input applications. Rejected: driver signing,
  installation privilege, and an enormous increase in the trusted
  computing base for a tool whose security case rests on being small.
- **WinRT `InputInjector`.** Injection only, no capture, and narrower
  than `SendInput`. No reason to prefer it.

## Consequences

- Easier: suppression is correct by construction; remote motion is
  unaccelerated and unclamped, so it will not need re-engineering when
  Phase 5 adds edge detection where clamping would be fatal.
- Harder: two capture mechanisms to keep coherent, both inside
  `crossover-platform-windows` behind `InputCapture`. The hook's
  near-zero-work constraint is a real design pressure on everything it
  touches, and the watchdog is code that exists solely because Windows
  fails silently.
- The `unsafe` surface in `crossover-platform-windows` grows
  substantially — hook callbacks, Raw Input buffers, `SendInput` arrays.
  The existing discipline applies unchanged: every block carries a
  SAFETY comment, `undocumented_unsafe_blocks` stays denied, and the
  platform tests exercise the real APIs.
- Hook installation requires a message pump thread per process, already
  precedented by the clipboard listener; the two threads stay separate
  so a stall in one cannot starve the other.

## Addendum (2026-12-01): Win+L is not forwarded, and hands control back

Found on hardware the same day: with the controller driving the peer,
pressing Win+L on the controller locked the **controller** — Windows
acts on that chord beneath every low-level hook, so suppression cannot
stop it — but the keyboard hook still reported the L press, and it was
forwarded. A bare `l` was typed on the peer. The peer did not lock: the
Win press *had* been forwarded first, but Windows does not honour an
injected Win+L (only physical input or `LockWorkStation` locks), and Win
is not a character modifier, so the focused application received an
ordinary L. Win was not left held on the peer — capture loss on the
secure-desktop switch released it, as the secure-desktop failure mode
above requires.

Since Win+L always locks the local machine, forwarding the L is never
what the user meant. **While capturing, the keyboard hook drops an L
press made from up with either Windows key held**, along with that
press's auto-repeats and its release, so the peer never sees half of the
pair (a press without its release is a stuck key). The L key is tracked
as up, down-and-forwarded, or down-and-dropped, and every repeat and the
release go the way the press went: an L already held and forwarded when
Win goes down keeps forwarding through its release. The Windows keys
themselves are still forwarded (unless held since before capture; see the
feature/197 addendum), and their state is seeded from the live
key state when capture starts, so a Win held from before capture still
makes the next L the lock chord.

**Dropping that press also hands control back**, through the same flag
the both-Control escape sets and the driver already polls. The machine
is locking, so the user is leaving it; and without the hand-back,
capture could outlive the lock — the watchdog notices hook loss only
from mouse motion, so a keyboard-only unlock leaves capture installed —
with the Win and L releases, made on the secure desktop where hooks do
not run, never seen: every later L would be dropped and Win would stay
held on the peer. The hand-back stops capture, sends `ReleaseAllInput`
(which releases the forwarded Win on the peer), and tears down, which
clears the chord state by construction rather than by hoping capture
loss is detected.

The rule is Windows knowledge, so it lives in
`crossover-platform-windows` (`reserved_chord`), as a pure function the
hook calls with a few comparisons (R-2); core is unchanged. If locking
is disabled by policy (`DisableLockWorkstation`), Win+L does nothing
locally, but the L is still dropped and control still handed back: the
chord is not forwarded either way.

Deliberately **only Win+L**. Every other Win+key shortcut is an ordinary
shell hotkey the hook does suppress, so it is forwarded and acts on the
peer like any other chord. Ctrl+Alt+Del is the other chord Windows takes
beneath the hook, but there is no hardware evidence of which of its keys
the hook reports, and an injected one is inert on the peer (it cannot
raise the secure attention sequence), so it stays a documented
limitation rather than a guessed rule.

**Seeding a Win held before capture, and keeping that seed honest.**
The seed comes from `GetAsyncKeyState`, and a key event a low-level hook
swallows never reaches that state. A Win held when capture starts (its
press seen by the OS) and released during capture (its release
swallowed) would leave the OS believing Win is down: a stuck Win on the
controller after control returns, and a stale seed at every later
install that drops the first plain L and hands control straight back.
Three ways out were weighed:

- *Pass that release through locally.* The OS state heals, but the OS
  has then seen Win down and Win up with every key between swallowed —
  a Win tap — and the controller's Start menu opens. Surprising.
- *Do not seed; or seed from the hook's own last-seen state.* The hook
  is not installed between captures, so its memory says nothing about a
  Win pressed since; this is the unseeded behaviour either way, and it
  leaves the stuck Win on the controller in place.
- *Repair it* — chosen. The hook remembers which Win keys were seeded
  down; on the first swallowed release of one it has the pump (off the
  hook, R-2) inject that release, tagged so capture ignores it, preceded
  by a press and release of the unassigned virtual key `0xE8`, so the OS
  sees a key between Win down and Win up and does not treat it as a tap.
  That is the established "menu mask key" technique (AutoHotkey's
  default mask key is the same code). The OS state then matches the
  physical key, on the controller and for the next seed. If the
  injection is refused (UIPI, with an elevated window in front), the key
  is marked untrusted and not seeded until the OS reports it up again,
  degrading to the unseeded behaviour rather than to a spurious
  hand-back. Refusal is judged by a short `SendInput` count *or* the key
  still reading down afterwards, since UIPI can block injection while
  `SendInput` reports success. A refused repair still leaves Win
  logically down on the controller until the user taps it there; the
  warning in the log is the only signal. The mark clears when the OS
  reports the key up at the next install, or when the hook passes a
  real Win event through to the OS.

The same OS-state staleness applies to Shift, Control, and Alt held
when capture starts and released during it: the release is swallowed,
so the controller keeps them logically down after control returns. That
predates this addendum and was left as a follow-up; the feature/197
addendum below closes it.

One consequence to watch: with the L dropped, the peer sees Win pressed
and later released (by the hand-back's `ReleaseAllInput`) with nothing
between, which Windows may read as a Win tap and open the peer's Start
menu. The hardware check found that it does — and found its mirror
image on the controller. Both are fixed below.

**The mask-key rule on both sides (feature/194).** On hardware the same
day, with A controlling B: Win+L on A opened **B's** Start menu at the
hand-back; and holding Win on A, crossing back to A, then letting go
opened B's Start menu at the crossing and **A's** at the release. Each is
the same shape — a Windows key down and up with no other key between,
which Windows reads as a tap — and each gets the mask key the seeded-Win
repair already uses (`0xE8`, pressed and released while Win is down, so
the release completes a chord):

- *The controlled side masks the releases it synthesizes.* The engine
  now emits a release-all (`ReleaseAllInput`, a disconnect, a withdrawn
  grant, any drain of held input) as its own action, `ReleaseHeld`,
  which the driver hands to a new `InputInjector::release_held` (the
  default is `inject`). The Windows injector puts one tagged mask press
  and release just before the batch's first Windows-key release, in the
  same `SendInput` call. Forwarded input still goes through `inject`
  untouched, so a Win the user really taps on the controller still opens
  the peer's Start menu, as it would locally. Telling the two apart had
  to come from core: the event streams are identical (a Win press, then
  its release), only the reason differs. If `SendInput` accepts the batch
  only up to the mask's press, the mask's release is sent on its own, so
  the inert key is never left held.
- *The controller keeps the release from reaching the OS alone.* The
  hook swallowed the press, so the OS believes the key up, and the user's
  release would reach it alone. What teardown does on an ordinary stop
  depends on what the OS believes:
  - A *seeded* key, whose press the OS saw, is still down to the OS:
    teardown injects only the mask, and the release completes a chord.
    Teardown first runs any repair still pending, so the seeded state it
    judges is current.
  - A key pressed *during* capture: teardown **injects no Win press**.
    The hook's belief that the key is held can be stale. A release made on
    a secure desktop (Ctrl+Alt+Del, a UAC prompt), skipped under a hook
    timeout, or blocked from the hook by UIPI never reaches it. An injected
    press nothing releases would be a stuck Win. Reading the key state
    cannot settle it either: `GetAsyncKeyState` reports what the OS was
    shown, not the physical key. Instead the keyboard hook **lingers**
    after capture. It suppresses nothing else and swallows that key's
    events through its release, so the OS sees neither half and there is
    no tap. The presses are swallowed too (auto-repeat while held, or a
    fresh press if the belief was stale; the low-level hook cannot tell
    them apart), so the OS is never shown a Win press without its
    release. A wrong belief therefore costs at most one swallowed Win tap,
    never a stuck key.

  The linger ends on that release (the hook posts to the pump, which
  unhooks), after a bound of 5 s (a timer), before a new capture
  installs (which seeds the Windows keys afresh), and at the end of the
  session or the pump. A release after the bound reaches the OS alone,
  which at worst opens the Start menu. Holding Win past the bound can
  bring the Start menu back even so: once the hook is gone, the key's
  auto-repeat reaches the OS as a press, and its release then completes
  a tap. A key whose repair was refused (marked untrusted) does not
  linger at all, because its physical release is what corrects the OS.

Both controller-side steps are skipped where they cannot help: after hook
loss (the hook is gone or its state stale), on a failed install, at the
end of a session, and when capture ends because of Win+L — the machine
is locking, the Win release is made on the secure desktop, and the
desktop being left is not touched. As with the repair, the decisions are
pure functions in `reserved_chord` (`win_release_mask_at`,
`mask_left_down`, `win_end_at_teardown`, `linger_verdict`), unit-tested on
every OS, including a model in which the hook missed the release; the
Win32 glue is the `SendInput` calls, the kept hook, and its timer.

## Addendum: a key belongs to the machine where it was pressed (2026-12-02)

On hardware, holding Win on A, crossing onto B, and letting go there opened
**B's** Start menu. The hook forwarded the held key's auto-repeats, which
look like fresh presses (a `WH_KEYBOARD_LL` event has no repeat flag), then
its release: a Win tap on B. The same path decided by timing whether a Shift
or Control held across the crossing applied on B, and left A's OS believing
it down afterwards.

**A key the OS reports down when capture installs is *seeded*: the peer gets
none of it** (feature/197). Its presses are withheld. Its first release is
withheld too and shown to this machine, which saw the press. After that the
key is ordinary, and a new press is the peer's, with its release. The rule
covers every key, not only Win: a Shift held across the crossing gives a
plain click on B, a Control then C a plain `c`, a Win then E a plain `e`. A
chord meant for B is pressed on B.

- *Win* keeps the repair above (masked, injected, its own flags). Only the
  forwarding of its press and release changed. An *untrusted* Win is not
  seeded, so it keeps the unseeded behaviour.
- *Every other key* has its release passed to the OS by the hook. A real
  event cannot be refused by UIPI, so no untrusted mark is needed.
- *Control and Alt* get the mask key once, at install, so that the release,
  which the OS would otherwise see right after the press, does not activate
  a menu. A refused mask costs only that; nothing can stick.
- *A Win still lingering* as the next capture installs is *carried*:
  withheld through its release with nothing repaired, because the OS never
  saw its press and the peer was already sent its release. If it is still
  held when that capture ends it lingers again.
- *Reserved chords and the escape are judged first.* Control and Win
  tracking stays ahead of the rule, and the Control and Win flags are set at
  install for a held Control, a seeded Win, and a carried one, since a held
  key stops repeating once another is pressed. So the both-Control escape
  works with a seeded Control, and Win+L with a seeded or carried Win drops
  the L and hands back, even if a stale seed covers the L: the machine is
  locking either way. A stale Control or Win flag costs an early escape or
  hand-back, the safe direction.

**A wrong belief is bounded.** The hook can miss a seeded key's release, and
the OS can report down a key that is up. The next press is then taken for a
repeat and the next release for the seeded one. One press and release is
lost, and this machine is shown only the release. No press is ever injected,
the peer sees neither half, and the end of capture forgets every seed. A key
held by Crossover's own tagged injection at install (this machine being
controlled too) is seeded like any other, but the hook passes tagged events
untouched, so it stays seeded until a physical release or the end of
capture.

**Not seeded.** A key is tracked by its virtual-key code, so keys whose code
can change while held are excluded: the navigation cluster and numeric
keypad (`NumLock` or Shift trades `VK_NUMPAD1` and `VK_END`), Pause, the
lock keys, and the IME and Japanese keys. A release under the other code
would otherwise reach the peer with no press. They behave as before:
forwarded, with this machine's view of one held across the crossing left
stale. A phantom Shift synthesized around navigation keys does not end a
seed: the left Shift as `E0 0x2A`, or either Shift under a scan code past a
byte. The second shape is unverified until hardware shows it. Two keys sharing a code (the two Enter keys) share a
seed; holding both across a crossing can cost the peer a stray release,
which is harmless. A key the OS reads as up though held (off the input
desktop) is not seeded and keeps the old behaviour.

**Known limits, accepted.** A Win whose repair was refused (*untrusted*) is
not seeded, so holding it across a crossing can still open the peer's Start
menu. Holding both Enter keys across a crossing can send a stray Enter
release. The Control press that triggers the escape is swallowed, but its
release, if it arrives before teardown, is forwarded: a stray release, as
before this addendum.

The rule needs what only Windows knows, so it lives in
`crossover-platform-windows` (`seeded_keys`); core and the protocol are
unchanged. The decisions are pure and unit-tested on every OS, including
every short history of an ordinary key in which the hook missed any event.
The same check through the hook procedure, adding the Windows keys (seeded
and carried), phantom Shifts and the escape, runs on Windows only. Neither
tests the seeding of a really held key or the mask reaching the OS.

## Addendum: the capture window and the end of the session (2026-12-01)

The pump's hidden window is top-level, because Raw Input is not delivered to
message-only windows. That makes it the worker's only window Windows asks
at shutdown, restart, and logoff. Built from the prebuilt `STATIC` class, it
handled no end-of-session message, and on 2026-12-01 Windows briefly listed
`crossover-input-capture` as preventing shutdown.

The window now has its own class and window procedure (feature/187):

- `WM_QUERYENDSESSION` is always allowed. Crossover never blocks the end of a
  session.
- `WM_ENDSESSION` with `TRUE` is handled inside the procedure, because
  Windows may end the process as soon as the procedure returns. Suppression
  stops, capture is torn down, and the hooks are removed before anything
  waits, so no hook callback stalls on the busy pump (R-2). The application
  is then told through `crossover-platform-windows::session_end`, and the
  message is held for at most 1.5 s. In that time the application ends
  control through the ordinary release path (`ReleaseAllInput` to the peer,
  or releasing what it injected) and exits with the session-ended code (75;
  ADR 0011's 2026-12-01 addendum). The peer still releases everything on
  disconnect if the message does not get out. If the hooks could not be
  removed, the message is not held at all.
- `WM_ENDSESSION` with `FALSE` (the end was cancelled) changes nothing.

A worker the service relaunches after a shutdown or logoff first waits while
Windows reports (`SM_SHUTTINGDOWN`) its session logging off; see ADR 0011's
2026-12-02 addendum.

While the session is ending, `stop_capture` returns at once and refuses a
new `start_capture`. The pump is parked in `WM_ENDSESSION` and could not
answer either request, so a request would only stall the release.

Known limits, each covered by the peer releasing on disconnect:

- A start or stop request already in flight when the session starts ending
  keeps waiting for its 5 s reply timeout, longer than the hold.
- The run's teardown after the release is not bounded step by step. If it
  overruns the hold, Windows ends the process.

`WM_ENDSESSION` with `ENDSESSION_CLOSEAPP` (the Restart Manager closing the
process so an installer can replace files) is handled as a session end on
purpose. The worker releases input and exits, and the service relaunches it
after its settle window, as for a cancelled shutdown.
