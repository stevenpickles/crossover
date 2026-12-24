# Crossover Roadmap

> **Current phase: 9 — Cross-Platform Validation** (in progress; 9.0 done
> 2026-09-28, 9.1 macOS started the same day.)
>
> **Released:** [v0.5.0](../CHANGELOG.md), 2026-12-20 — mid-phase:
> post-quantum key exchange (ADR 0026), the up-front refusal of a secure
> desktop a machine will not serve, and current TLS and Windows API
> libraries. Built and tested in CI; its two-machine hardware pass waits
> for machine B. Before it, [v0.4.1](../CHANGELOG.md), 2026-12-17 (ADR
> 0024's SYSTEM injector, validated on the pair) and
> [v0.3.0](../CHANGELOG.md), 2026-10-02.
>
> **Last closed:** Phase 8 (Dynamic Display Topology), 2026-09-28 — the
> drawn layout, shipped in [v0.2.0](../CHANGELOG.md) on 2026-09-01, passed
> its extended two-machine soak. The record is in Phase 8's section below.
>
> **Done:** **9.0 — Preconditions, on Windows** (2026-09-28): the clipboard
> read tells empty from unreadable (feature/169); both clipboard grants are
> enforced and settable (feature/170); and
> [ADR 0016](adr/0016-image-interchange-format.md) is accepted with an
> amendment the ports must meet (feature/171).
>
> **While the lab Mac is unavailable** (from 2026-09-29, maintainer):
> the macOS slices wait for their hardware checks (SOAK.md, Phase 9.1)
> rather than stacking unverified work, and what needs no Mac proceeds —
> the Windows half of ADR 0016, the security backlog (input permissions,
> ADR 0021, accepted and built), and the designs for the later macOS
> slices. A deliberate deviation from "each validated
> before the next", recorded rather than drifted into.
>
>
> **Pulled forward, Windows** (maintainer, 2026-12-16): the SYSTEM input
> injector of [ADR 0024](adr/0024-secure-desktop-input.md) — driving a
> focused VM console, the lock screen, and UAC prompts on the controlled
> machine from its peer. A Phase 10 item built now because it blocks daily
> use and needs no Mac; recorded under *Sequencing decisions*.
>
> **Next, in order** (Phase 9's milestones, detailed below):
>
> 1. **9.1 — macOS**, to full parity with Windows.
> 2. **9.2 — Linux (Ubuntu 24.04)**, opening with the input-route spike
>    ([platform-risks-linux.md](platform-risks-linux.md) L-1), then to full
>    parity. The spike is research, not code, and may run alongside 9.1;
>    its paper half is drafted (ADR 0025, Proposed) and awaits a Linux
>    machine.
>
> **Open, not blocking:** dropouts on the directly-connected A ↔ B link
> (being re-tested through a switch), and Phase 7's one remaining
> follow-up, a ~72 ms tail in the interactive lane — both listed under the
> phases that found them.
>
> **Open, being fixed:** monitor ids on Windows reshuffled under a lid
> change and mis-mapped a drawn layout (found 2026-12-01, feature/185,
> verified on hardware the same day). Its hardware check also found five
> small follow-ups in other code, none blocking — all under Phase 8's
> follow-ups.
>
> **Open, design proposed:** moving B's dock to another Thunderbolt port
> renumbered its monitors' connection ids, so the drawn layout matched
> none of them and B had no edge back to A (found 2026-12-23). [ADR
> 0027](adr/0027-monitor-identity.md) (Proposed) recognises monitors by
> EDID instead. It repairs a Phase 8 defect and is not a deviation; listed
> under Phase 8's follow-ups.
>
> Keep this marker short: what the current phase is, what is next, what is
> open. The history of how a phase was built and closed belongs in that
> phase's own section, and the reasons for the phase order in *Sequencing
> decisions* at the end. Update the marker when a phase's exit criteria are
> verified. Do not begin a later phase because time remains — complete and
> validate exit criteria first. Later-phase functionality is implemented
> early only when required to keep the architecture clean.

Phases build the three hardest foundations first — security, networking,
reliable clipboard sync — before any input forwarding. The first meaningful
user-facing milestone is the **Secure Clipboard Prototype** (end of
Phase 2), not remote input.

---

## Phase 0 — Repository Foundation (completed 2026-08-07)

**Goal:** a professional Rust workspace that builds and tests on all three
desktop OSes, with the documentation and decision framework in place.

Deliverables:

- Cargo workspace with the initial crates from
  [ARCHITECTURE.md](ARCHITECTURE.md) §3 (skeletons with placeholder tests)
- `rust-toolchain.toml` (pinned toolchain + MSRV), rustfmt config, clippy
  policy (warnings denied)
- GitHub Actions: fmt/clippy/build/test on Windows, Linux, macOS
- structured logging foundation (tracing) wired into the app skeleton
- error-handling conventions established (thiserror/app-boundary pattern)
- ADR framework in place ([adr/README.md](adr/README.md)); the decisions
  Phase 1 depends on are recorded as its prerequisite ADRs at Phase 1 entry
- README kept current

Exit criteria:

- `cargo build/test/fmt --check/clippy` pass on all three OSes in CI
- No clipboard/input/network functionality exists yet — that is correct

Verified 2026-08-07: CI green on ubuntu/windows/macos for `dev` at the
Phase 0 tip (runs 31185855135, 31186123879).

## Phase 1 — Secure Peer Connection (completed 2026-08-07)

**Goal:** two Windows computers establish and retain a secure trusted
relationship.

Deliverables: TCP listener/connector; TLS 1.3 with mutual authentication;
persistent device identity in `SecureStorage`; pairing ceremony
([SECURITY.md](SECURITY.md) §3); trusted peer store with revocation; Hello
exchange and version negotiation ([PROTOCOL.md](PROTOCOL.md) §3); automatic
reconnect with bounded backoff; `crossover pair/peers/status`; structured
connection logging; test-peer tool covering connect/auth/negotiate paths.

Prerequisite ADRs: serialization format, pairing mechanism, identity
credential form, default port (deferred decisions 1, 2, 3, 6).

Exit criteria — two fresh Windows machines can:

1. explicitly pair, 2. establish an encrypted connection, 3. restart
Crossover and reconnect **without re-pairing**, 4. reject a third untrusted
machine.

Plus: packet capture reveals no plaintext application payload (automated
where practical); every authentication failure mode produces an actionable
diagnostic; fuzz targets exist for all Phase-1 parse paths.

Verified 2026-08-07:

- CI green on all three OSes plus the fuzz smoke at the Phase 1 tip of
  `dev` (run 31197398890).
- Exit criteria demonstrated live via two isolated-storage instances on
  one Windows machine (accepted in lieu of two physical machines, by
  explicit decision): explicit pairing with a typed code; encrypted
  session establishment both roles; listener killed and restarted with
  automatic reconnection and no re-pairing; a third machine paired
  elsewhere refused by mutual authentication.
- Plaintext check via a byte-capturing TCP relay around a live session:
  canary device names absent from every wire byte, the capture parses as
  contiguous TLS records (application data only inside TLS), and the only
  plaintext is the semantics-free SNI placeholder. TLS 1.3 keeps
  certificates (and thus fingerprints) encrypted as well.

## Phase 2 — Reliable Text Clipboard (completed 2026-08-07)

**Goal:** extremely reliable bidirectional UTF-8 text clipboard sync —
before any input forwarding.

Deliverables: Windows clipboard monitoring behind `ClipboardProvider`
(sequence-number change detection, contention handling — risks R-4/R-5);
clipboard engine with ids, hashing, acknowledgement, loop prevention,
bounded retry, latest-wins conflict policy; transaction flow from
[PROTOCOL.md](PROTOCOL.md) §5 (prerequisite: ADR for deferred decision 4);
reconnect-safe behavior; metadata-only transaction logging; clipboard
integration + fault-injection suites.

Exit criteria:

- Automated stress: **≥10,000 bidirectional clipboard updates** with zero
  content corruption, zero sync loops, zero unexplained ordering failures,
  zero silent failures, zero crashes ([TESTING.md](TESTING.md) §3)
- Every ultimately-failed update produces an observable diagnostic
- **Milestone: Secure Clipboard Prototype** — pair, trust persistence,
  encrypted transport, reliable bidirectional clipboard, auto-reconnect

Verified 2026-08-07 — **milestone achieved**:

- **Stress gate**: 10,000 bidirectional updates, `applied=10000`,
  `corrupt=0`, `failed=0`, exactly 20,000 frames (no synchronization
  loop). Hermetic, so it gates every merge
  (`tools/test-peer/tests/stress.rs`).
- **Two physical Windows machines** on one LAN (192.168.50.100 /
  .101) ran the [SOAK.md](SOAK.md) runbook: one-directional sync,
  simultaneous bidirectional copying, items above the offered-flow
  threshold, Ethernet unplugged 30 s and replugged, and process
  restart. Trust persisted; reconnection needed no re-pairing;
  conflict resolution agreed on winners from both sides' logs; no
  content mismatch in any run.
- **Latency** (originating machine's own clock): p50 4–6 ms once a
  transaction starts.
- **Clipboard citizenship**: zero `read_busy` events and zero
  `Set-Clipboard` failures in other applications during bidirectional
  load — see below.

The soak found two real defects that no hermetic test could, both fixed
and re-verified rather than merely recorded:

1. Crossover held the machine-global clipboard often enough to make
   *other* applications' copy operations fail outright. Three rounds of
   measurement narrowed it — critical-section length, then write
   volume, then finally the reads, which took the same lock on every
   change notification. Reported failures went from hundreds per run to
   zero.
2. Sustained read contention starved inbound work: an acknowledgement
   waited 27 seconds behind a self-re-enqueueing retry loop sharing one
   serial queue.

That work produced [ADR 0006](adr/0006-clipboard-transmission-triggers.md):
clipboard transmission is trigger-driven rather than change-driven.
Control transfer becomes the primary trigger in Phase 5 (recorded in
that phase's deliverables); a settled-change debounce carries Phase 2
and remains the fallback.

## Phase 3 — Remote Mouse (completed 2026-08-08)

**Goal:** control the second computer's pointer.

Deliverables: mouse capture and injection behind platform traits
(ADR 0007: hooks suppress, Raw Input supplies motion, `SendInput`
injects with tagged events; respect the hook-timeout budget R-2);
pointer transport with coalescing; buttons and wheel; coordinate
abstraction (DPI-aware, R-3); button state tracking with
`ReleaseAllInput`; **explicit** control switching via CLI command or
hotkey — no edge detection yet.

Exit criteria: second machine controllable with first machine's mouse;
repeated activate/deactivate cycles never leave stuck buttons (fault-
injection verified); pointer response subjectively suitable for desktop use
on LAN; injection failures against elevated windows are detected and
diagnosed (R-1).

Verified 2026-08-08:

Phase 3 (Remote Mouse) closed 2026-08-08: the two-machine remote-mouse
soak ran on real hardware — clean takeover, smooth motion, and
disconnect mid-drag left no stuck buttons. One cosmetic follow-up is
tracked separately (a deliberate quit logs a spurious TLS-close warning
on the peer; ReleaseAllInput still fires, so it is diagnostics-only).

## Phase 4 — Remote Keyboard (completed 2026-08-09)

**Goal:** forward keyboard input safely.

Deliverables: keyboard capture/injection; key representation per FR-4.1;
modifier handling; ordered key transitions; key-state tracking;
`ReleaseAllInput` on every disconnect path.

Exit criteria: normal typing and common shortcuts work remotely; repeated
activation/deactivation correct; disconnect at **arbitrary** moments
(fault-injected) never leaves keys or modifiers logically pressed.

Verified 2026-08-09:

- **Hermetic**: the control-transfer property tests
  (`granted_keys_are_injected_and_released_on_disconnect`,
  `hand_back_releases_everything_the_peer_left_held`, and the proptest
  `any_interleaving_ends_clean_on_disconnect`) prove the state machine
  ends with nothing held on every interleaving; the HID↔scancode table
  round-trips every key with its extended flag; capture, injection, and
  injection→selection are exercised through the real Win32 pipeline
  (`crossover-platform-windows`).
- **Two physical Windows machines** on one LAN ran the [SOAK.md](SOAK.md)
  Phase 4 runbook: normal typing, modifier chords (including the
  `Ctrl+C`/`Ctrl+V` clipboard round trip), auto-repeat, the both-Control
  escape, repeated control cycles, and a disconnect with a modifier held.
  No key or modifier ever stuck; the escape returned control every time
  and never leaked to the peer; the shutdown metrics reported clean
  hand-backs and no reconnects.
- **One app-specific finding, investigated to ground truth**:
  `Shift+Home`/`Shift+End` failed to extend a selection in a native
  editor with its own key handling while `Shift+Arrow` worked.
  Single-machine probes proved the forwarding path correct at every stage
  — Home/End are captured identically to the arrows (right extended flag,
  right HID, Shift held, no phantom shift), Windows synthesizes no phantom
  shift on injection, and the exact injected batch drives a selection in a
  standard edit control. The divergence is the editor's own Home/End
  behavior, verifiable by comparing local and remote input in that app
  (docs/SOAK.md Phase 4 limitations); it is not a forwarding defect and
  does not block the exit criteria.

## Phase 5 — Seamless Crossover (completed 2026-08-09)

**Goal:** two computers behave like neighboring monitors.

Deliverables: monitor enumeration; topology configuration; edge detection;
negotiated control-transfer state machine ([ARCHITECTURE.md](ARCHITECTURE.md)
§5.1); cursor mapping across DPI differences; automatic keyboard ownership
transfer; automatic return; transition diagnostics.

Exit criteria: with `A | B`, the user repeatedly moves A → B → A through
screen edges with no manual switching; keyboard follows the active machine;
clipboard stays synchronized throughout; transfer under induced packet
delay/loss converges to exactly one owner.

Verified 2026-08-09:

Phase 5 (Seamless Crossover) closed 2026-08-09: the two-machine seamless
soak ran on real hardware — a two-monitor, mixed-DPI machine paired with a
single-monitor one. The cursor crosses a screen edge and control *and*
keyboard follow on their own, control returns at the reverse edge with no
console command, the clipboard stays synced throughout, and exactly one
cursor is visible — on the active machine. ADR 0009 records the design:
the edge crossing is a new trigger on the existing control engine, the
crossing position travels as a fraction of the *edge monitor* (so
mismatched resolution and DPI land the cursor at the matching height), and
the return is an instant controlled-side revoke.

The soak drove several fixes: Right Shift arrives E0-extended on real
hardware and was being dropped, un-shifting right-hand symbols (fixed in
capture); the crossing fraction now maps against the specific edge
monitor, not the mismatched bounding box; and "one visible cursor" went
through the wringer — a transparent overlay could not span mismatched
monitors, so masking is done with `SetSystemCursor`, applied off the
control loop, restored synchronously on quit / lost connection / next
launch, and — the safety net — shown again the instant local input is
seen on a hidden-but-not-driving machine. One handshake race is parked as
a known latent item: a brief cross-machine state disagreement can leave a
machine controlling with no visible cursor; the local-input fail-safe
recovers it within ~200 ms, so it is a tidy-up, not a blocker
(docs/SOAK.md Phase 5 limitations).

## Phase 6 — Windows Prototype Hardening (completed 2026-08-14)

**Goal:** suitable for continuous daily use.

Deliverables: hardened reconnect; startup configuration; background
operation and lifecycle management; graceful shutdown and crash recovery;
performance instrumentation ([TESTING.md](TESTING.md) §4); installer or
package; configuration validation polish; **dedicated security review**
against [SECURITY.md](SECURITY.md) §6-§7; long-duration soak testing.

Exit criteria: multi-day continuous operation between two Windows
workstations without manual intervention; transient network loss and peer
restarts recover automatically; clipboard reliability requirements still
hold under soak; security review findings resolved or accepted by ADR.

Verified 2026-08-14:

Phase 6 (Windows Prototype Hardening) closed 2026-08-14: the multi-day
unattended soak — the last exit criterion — ran 2026-08-11 → 2026-08-14
between the two workstations under the background service, with no manual
intervention and no re-pairing (outcome recorded in docs/SOAK.md §Phase 6
soak). The hardening was exercised for real: machine A was off from midday
08-12 to early 08-14 — with B itself down for stretches of that window —
and B's supervisor retried at the capped 30 s backoff whenever it was up,
re-establishing on its own within seconds of both machines returning; an
early-soak stretch of immediate worker exits on B had the
service relaunch on the ADR 0011 backoff until a launch came up cleanly,
~19 minutes later, unattended. Clipboard and input reliability held
throughout — the few clipboard failures were bounded and observable
(retries, then a logged reason), and no input was ever left stuck. Two follow-ups came out of the soak, **both now
closed**: the display topology was captured once at startup, so unplugging
or powering off a monitor left a stale seamless edge (fixed in
feature/107), and a worker that exited before its run loop recorded nothing
about why — panics went to a `NUL` stderr and the file sink could go
missing silently, both fixed in feature/115. Earlier Phase 6 deliverables — hardened
reconnect, sectioned/versioned startup configuration, active-session
revocation ([ADR 0010](adr/0010-active-session-revocation.md)), the
dedicated security review against [SECURITY.md](SECURITY.md) §6-§7
(docs/security-review-phase6.md), reconnect-recovery metrics, unattended
background operation ([ADR 0011](adr/0011-background-service-launcher.md),
[ADR 0012](adr/0012-elevated-worker-integrity.md)), and Windows packaging —
were validated on hardware as they landed.

## Phase 7 — Rich Clipboard (images and files) (completed 2026-08-20)

**Goal:** extend the reliable clipboard from text to **images and files** —
built and hardened on **Windows first**, so the platform-neutral protocol and
engine work is settled where the real issues surface, before the cross-platform
port (Phase 8) carries it to macOS and Linux. Re-sequenced ahead of
cross-platform by maintainer decision (2026-08-11): the hard part is neutral
(prioritization, chunked protocol, transaction engine), so hardening it once on
Windows turns the later port into "implement the clipboard trait for formats
already designed" rather than designing rich clipboard three times.

Design captured 2026-08-11 (Proposed [ADR 0013](adr/0013-interactive-over-bulk-prioritization.md),
[ADR 0014](adr/0014-chunked-rich-clipboard-transfer.md)). Three linked pieces,
in dependency order:

1. **Interactive-over-bulk frame prioritization** (ADR 0013). Split the
   session's single FIFO send path into High (input, control, keepalive) and
   Background (bulk) classes; input always preempts bulk *between chunks*.
   Foundational — makes "background transfer never interferes with live input"
   (priority #5 / NFR-5) real, and forces bulk to be chunked (a big frame is
   unpreemptable).
2. **Chunked rich-clipboard transfer, images first** (ADR 0014). The chunking
   ADR 0005 predicted. Images (screenshots/snips, a few MB) are the value:
   native raster format shipped **verbatim** (no transcode, no codec, no
   compression on a 2.5 GbE LAN), eager chunked sync consistent with text,
   chunks sized to ADR 0013's latency budget, before-allocation bounds (NFR-1),
   hash-dedup so a re-paste moves zero bytes. Plus the Windows platform
   clipboard read/write for the raster format.
3. **Files/folders — deliberately minimal, spooled virtual-file paste
   ([ADR 0015](adr/0015-spooled-virtual-file-paste.md)).** Not a drop folder
   (the first draft's model, rejected on user experience): a completed
   transfer spools internally and is offered to the OS paste mechanism as a
   **virtual file list** (`CFSTR_FILEDESCRIPTORW` + `CFSTR_FILECONTENTS`
   through an `IDataObject` we own), RDP-style — the paste destination is
   wherever the user presses Ctrl+V. Folders are zipped by the sender to a
   single blob and never extracted by the receiver; per-peer permission is
   default-off; names are validated reject-not-repair (no paths/`..`/drive
   letters); sizes and counts are capped. This is the first peer-controlled
   write surface onto disk, so the spool/paste threat additions live in
   SECURITY.md alongside the ADR (both landed 2026-08-12; implementation not
   yet scheduled).

Exit criteria:

- Images copy/paste **both directions, byte-identical**, reliably through a
  soak; re-pasting the same image transfers zero payload bytes (hash-dedup).
- **Live input stays responsive during a concurrent bulk transfer** — measured:
  input latency bounded under a saturating background transfer (the ADR 0013
  guarantee), not merely subjectively smooth.
- Delivered files leave Crossover's internal spool and materialize in a
  user-visible location only through an explicit user paste, with every ADR
  0015 guardrail enforced; oversized or path-dubious inputs are rejected
  **observably** (FR-3.6), never a traversal write or a silent drop.
- No regression in text-clipboard reliability (the Phase 2 stress gate still
  passes) or in input latency/correctness.

The hermetic stress and fault-injection suites extend to cover chunked transfers
and the priority guarantee. Files/folders may run as a second sub-milestone
after images, given the added security surface.

Verified 2026-08-20 — **all four criteria met, phase closed**:

- **Images, both directions, byte-identical, plus hash-dedup**: the
  2026-08-16 two-machine session (7h45m, ~144 MiB received, real snips into
  Paint/Word/browser on the far side), and feature/116's session evidence
  that an image the receiver already holds costs one offer and one
  `AlreadyHave` decline with nothing following it onto the wire.
- **Live input stays responsive during a concurrent bulk transfer,
  measured**: the wired measurement of 2026-08-21T00:19:07Z under ten
  back-to-back 200 MiB file transfers with continuous input on the same
  writer — socket write avg 0.019 ms / max 0.147 ms, total queue-to-wire
  avg 0.43 ms / max 72.2 ms, inside ADR 0013's per-chunk budget (full record
  in the build record below and docs/SOAK.md's Phase 7 input-latency section).
- **Files materialize only through an explicit user paste, guardrails
  enforced, refusals observable**: the 2026-08-18 → 2026-08-19 files session
  — both directions byte-identical from the spool via Ctrl+V, `TooLarge`
  refused live at 268,500,992 bytes, loop prevention suppressing a
  spool-path probe exactly once ([ADR 0015](adr/0015-spooled-virtual-file-paste.md)'s
  2026-08-19 addendum).
- **No regression in text-clipboard reliability or in input
  latency/correctness**: the Phase 2 stress gate is hermetic and gates every
  merge, and no hardware session in this phase left input stuck or looped
  the clipboard.

Small follow-ups carried out of the phase, none of them blocking:

- **A ~72 ms tail in the interactive lane** (2026-08-21 measurement, one
  sample in 4,558) with socket writes ≤ 0.147 ms — a pre-writer
  scheduling/queueing stall to investigate, not bulk head-of-line blocking.
- **The service relaunches the worker into a dying session at logoff**,
  because it acts on the session-change notification before the `Logoff`
  stop reason arrives. Cosmetic: the relaunch fails harmlessly. **Closed
  2026-09-29** (feature/177): a system-terminated worker now waits a short
  settle window before relaunching, and the logoff that lands inside it
  cancels the relaunch.
- **Exit code `0x40010004` (`DBG_TERMINATE_PROCESS`) is labelled
  `crashed=true`** in the supervision log, when at logoff it is Windows
  terminating the worker deliberately. Cosmetic: it misleads whoever reads
  the log next (docs/SOAK.md, 2026-08-20 session). **Closed 2026-09-29**
  (feature/177): exits are classified clean, crashed, or terminated by the
  system; only a crash is logged `crashed=true` or costs backoff.

### How the phase was built and closed

The running record kept in the current-phase marker while the phase was
open, moved here unchanged when the marker was shortened (2026-09-28).

Phase 7 (Rich Clipboard — images and files) closed 2026-08-20: the last
open exit criterion — **input latency bounded under a saturating
background transfer** — was measured on the wired link the decision had
been waiting for, and it passes. Images and files were already
delivery-proven on hardware (2026-08-16 and 2026-08-19, recorded below);
what remained was the number, and the number the 64 KiB hold was really
about is the socket write.

**Measured on wire, 2026-08-21T00:19:07Z** (evening of 08-20 local).
Direct wired link, machine A (Intel I225-LMvP 2.5 GbE, dock-attached,
listener) ↔ machine B (10 GbE, dialer), negotiated 2.5 Gbps full duplex,
both machines on `dev` at `f69afc8`. B drove the contention ADR 0013 is
actually about — **one writer carrying both**: interactive input (B
controlling A, continuous mouse and keyboard) and bulk file data (B → A)
over the same connection. Ten distinct 200 MiB random-content files
(distinct so hash-dedup could not shortcut them) were pasted back-to-back
between 00:04:34 and 00:05:13 UTC — 39 s, ~1 s per delivery (file
delivery p50 906 ms / p95 1080 ms) — with input running the whole time,
then hands-off until the interim metrics line. B's counters over the
window: 4,558 input samples (4,561 input events), 36,732 frames sent,
2,098,396,126 bytes sent, `clipboard_files_sent=10`
(`clipboard_file_sent_bytes=2,097,152,000`).

| | avg | max |
|---|---|---|
| socket accepting the bytes (`input_write`) | **0.019 ms** | **0.147 ms** |
| waiting for the writer (`input_lane`) | 0.41 ms | 72.2 ms |
| queue-to-wire, total (`input_queue`) | 0.43 ms | 72.2 ms |

**This is a pass, and it settles the 64 KiB question.** The socket-write
path — the thing the hold questioned — never exceeded **0.147 ms** under
full saturation, which is below even the **0.21 ms** ADR 0013 costs a
*single* 64 KiB chunk at 2.5 GbE, and against the WiFi run's mean 1.94 ms
/ max 309.8 ms. The 2026-08-16 failure is therefore attributable to the
slow physical link, not to the chunking design. **Resolution
(maintainer, 2026-08-20): the 64 KiB chunk size stands** — recorded as
[ADR 0013](adr/0013-interactive-over-bulk-prioritization.md)'s 2026-08-20
addendum, with [ARCHITECTURE.md](ARCHITECTURE.md) §5.4's "held pending a
wired measurement" closed to match. The writer-task redesign §5.4 said
this measurement would price is **not warranted by this evidence**: §5.4
already records that a writer task still writes serially into one TLS
stream, and the socket figures leave it nothing to win.

**The window is clean, which is what makes the maxima mean anything.**
B's service was restarted at 00:04:06 UTC for fresh counters (the
measurement start, T), and across T → T+15 A's log shows one unbroken
session while B reports `reconnect_attempts=0` — so every input sample
coexisted with genuine transfer traffic and nothing else. An earlier
attempt the same day *was* polluted, by an environmental NIC link drop,
and was discarded rather than reported.

**One honest observation, recorded rather than buried.** A single tail
event of **~72 ms** appeared in the interactive lane while socket writes
stayed ≤ 0.147 ms — so it is a pre-writer scheduling/queueing stall, not
bulk head-of-line blocking at the socket, which is the failure mode this
criterion exists to catch. The averages (0.41 ms lane, 0.43 ms total)
place it as one outlier among 4,558 samples, and the operator perceived
nothing. Worth a future investigation, not a blocker; it is listed with
the phase's carried follow-ups under Phase 7's exit criteria below.

**Images landed 2026-08-16.** The Windows CF_DIB backend carries real
images between two machines verbatim in both directions, and the feature
bit is advertised now that the promise behind it is real (ADR 0014). It was
validated on hardware against build `0.1.0-dev.351.g15f28c283` — the first
build able to name its own commit — over a 7h45m two-machine session:
~144 MiB received, 11 items sent and 9 applied, one conflict resolved,
**zero retries and zero contention**, clipboard latency max 10 ms, and a
deferred-queue peak of 0 (the Background lane never backed up hard enough
to park the driver, the first real evidence on how `MAX_DEFERRED_EVENTS`
is sized).

**Hash-dedup is demonstrated** (feature/116): over a real session, an
image the receiver already holds costs one offer and one decline —
`AlreadyHave`, then silence on the wire — instead of megabytes. The engine
already decided this correctly; what was missing was proof that nothing
followed the decline onto the wire, which is the half the criterion is
about.

**Input latency was measured, and it does not meet the criterion.**
Instrumented in feature/117 — every input frame timed from the moment it
is handed to the send path to the moment it reaches the wire — and read on
hardware 2026-08-16 during a saturating image transfer (~127 MiB sent,
7,571 input frames timed):

| | measured | expected |
|---|---|---|
| mean | **1.94 ms** | tens of µs |
| max | **309.8 ms** | single-digit ms |

ADR 0013 costed a 64 KiB chunk at "0.21 ms of 2.5 GbE, so one chunk of
worst-case input delay stays sub-millisecond". The measured mean already
breaks that, and the maximum is three orders of magnitude past it.

**Attributed on the second run** (feature/118 split the wait): of a
124.3 ms worst case, **124.3 ms was the frame waiting for the writer and
0.18 ms was the socket** accepting its own bytes. The input frame's bytes
leave quickly; it waits because the session loop is mid-write on a 64 KiB
bulk chunk. Head-of-line blocking behind one in-flight frame — the "a
frame in flight is unpreemptable" limit ADR 0013 names — not the lane
split failing and not the link refusing small writes.

**Held at 64 KiB** (maintainer, 2026-08-16), to be revisited on a wired
link. The measurement was taken over **WiFi**, which ADR 0013's arithmetic
never contemplated: the same chunk is 0.21 ms of 2.5 GbE and ~124 ms of a
bad wireless moment. Chunk size is the only lever that acts on this
directly, and it is cheap to move — the receiver takes its plan from the
first chunk, so a smaller sender-side chunk needs no protocol change. Note
that **moving the writer to its own task would not help**: it still writes
serially into one stream (see ARCHITECTURE.md §5.4, corrected).
**Resolved 2026-08-20**: the wired re-run happened, the socket write
measured 0.147 ms worst case, and 64 KiB stands unchanged — see the
closure summary at the start of this record.

The mechanism is already documented rather than newly discovered:
[ARCHITECTURE.md](ARCHITECTURE.md) §5.4 records that the session loop
polls nothing while a write is pending, names "moving the writer to its
own task" as the fix that "would remove the freeze entirely", and defers
it as needing an ADR of its own. This measurement is the evidence that the
deferral now has a cost worth pricing. `clipboard_deferred_peak` also went
non-zero (1) for the first time, so the Background lane genuinely backed
up.

Nothing here is unsafe or stuck; it is responsiveness under a saturating
bulk transfer, on a link that was never the design target. Files/folders
([ADR 0015](adr/0015-spooled-virtual-file-paste.md), **Accepted**
2026-08-17) is the second sub-milestone and is where the work is now.

**The receiving half is built** (2026-08-17). A peer file is admitted
against permission, free space and the spool budget *before* the offer is
answered, streamed through to the spool a chunk at a time — memory stays
O(chunk), which is why a file may be 256 MiB where an image is capped at
64 — verified against the offered hash and length, and promoted to an
entry only then. Every other outcome deletes the partial and registers
nothing. The engine stayed sans-io: it decides, and the driver performs
the four spool operations and reports back, so the guarantees are unit
tests over an action list rather than filesystem fixtures. The
`file_receive` grant reaches a running worker through the poll that
already re-reads the trust store for revocation.

**The data object exists** (2026-08-17). A spooled entry can be offered
to Explorer as a virtual file list on an apartment thread of its own:
the descriptor carries the validated name and size, the contents are
served only as a read-only stream at index zero, and the file the shell
writes records where it came from (Local intranet — the internet zone
was built first and changed on a maintainer decision, ADR 0015).
Automated tests drive it through the real
clipboard as a consumer does and read the entry back byte for byte. Two
findings came out of building it, both recorded in ADR 0015:
`OleIsCurrentClipboard` alone reported "still ours" after a same-process
Win32 write, so ownership now also requires an unchanged clipboard
sequence number (SECURITY.md F13); and the OLE clipboard's own mediating
object answers out-of-enumeration requests before ours does, so the
typed refusal codes are asserted against the object directly.

**The receiving half is complete** (2026-08-18). A completed transfer is
now offered: the engine holds the origin's verdict until the entry
reaches the clipboard, so `Stored` means the user can paste it rather
than that bytes exist somewhere, and an offer that never lands deletes
the entry instead of leaving peer bytes nothing advertises. With
something on the clipboard to observe, the entry-lifetime rule is real —
an entry lives while the clipboard still offers what it backs and is
collected the moment it moves on, with the 24-hour age backstop only for
the case the rule cannot see. The same observation is what stops our own
offer being staged back to the peer that sent it, which no content hash
could do: a virtual file list has no bytes to hash.

**The sender's two lower halves exist** (2026-08-18). A local `CF_HDROP`
copy is observed and handed up as paths rather than bytes, and a
selection is packed into one blob — a single file verbatim, a folder or
a multi-entry selection as one Stored-entry archive — with the exact
length and SHA-256 the offer must carry. Every refusal ADR 0015 names is
typed and happens before anything could travel: entry count, depth and
cumulative bytes are judged *during* the walk, a reparse point or an
unreadable entry refuses the whole item rather than quietly shrinking
it, and the temporary artifact is delete-on-close so no refusal path can
leave one behind. The five decisions this forced are recorded in ADR
0015 rather than left in the code.

**The send transaction is built** (2026-08-18). A local file selection
now becomes an offer and a chunk stream: the peer's negotiated file
support and its `clipboard_send` grant are judged *before* anything is
walked, because the build is the expensive step and an un-negotiated
file offer is fatal to an older peer's session rather than merely
unanswered. The bytes never enter the engine — an outbound item carries
either bytes it retains or a blob the driver holds open, and for a blob
the engine names each chunk's offset and length and the driver reads
exactly that slice, so the sender is O(chunk) exactly as the receiver's
write-through is. Every path that ends the transaction hands the blob
back, which is what deletes the artifact: delivered, declined,
superseded, timed out, session lost, unreadable. The sender's half of
loop prevention is in too — a `CF_HDROP` resolving inside the spool is
never staged.

**The sender side is built** (2026-08-18): local `CF_HDROP` observation
(feature/133, PR #38), the blob builder (feature/134, PR #39), and the
engine's send transaction over it (feature/135, PR #40) — the three
paragraphs above.

**`FILE_CLIPBOARD` is advertised** (2026-08-18, feature/136). This was the
deliberate final act: `FeatureFlags::ADVERTISED` is now `ALL`, so a
conforming peer can actually reach either half of the file path instead of
negotiating it away. The send policy is computed the way
`file_receive_policy` already computes its twin — `SessionRoute` now
carries each live session's negotiated features, `file_send_policy` folds
them with the trust store's `clipboard_send` grant into
`FileSend::{Unsupported, NotNegotiated, Denied, Allowed}`, and it is
published at the same two points `file_receive_policy` is: session
establishment/loss, and the trust-store revocation poll — so revoking
`clipboard_send` reaches a running worker within one poll, exactly as
revoking `file_receive` already did.

Two things worth being plain about, so this entry does not overstate what
landed. **`clipboard_send` is, as of this slice, the first permission this
codebase enforces anywhere** — text and images still travel without
checking it, unchanged from before; this slice was not scoped to fix that.
And **this closes construction, not validation**: the whole file path —
offer, blob build, chunked send, spool, verify, virtual-file paste — has
been exercised by the test suites only. No two-machine hardware run has
moved a real file between the two workstations yet, which is what the
phase needs next before files can be called done. One question is still
answered by a human rather than by CI before that: whether Windows honours
the clipboard-history/cloud exclusions the virtual-file object declares
(docs/TESTING.md §1.6) — open, carried forward.

**The files slice is hardware-validated** (2026-08-19), closing the item
above. A two-machine session over a direct 2.5/10 GbE wired link —
machines A (listener) and B (dialer), initial build `e689a3b`, final
retests on the build containing PRs #43–#46 — exercised the whole path
construction had previously only test suites for
([ADR 0015](adr/0015-spooled-virtual-file-paste.md)'s 2026-08-19 addendum
and [SOAK.md](SOAK.md)'s Phase 7 files section carry the full session
record). Single-file and folder/multi-selection transfers arrived
byte-identical in both directions and opened without SmartScreen or
Protected View, carrying `ZoneId=1`; `AlreadyHave` dedup, the >256 MiB
`TooLarge` refusal (observed live, 268,500,992 bytes vs. the 268,435,456
max), and loop prevention (a deliberate spool-path copy probe suppressed
silently, `clipboard_loop_suppressed` incrementing exactly once) all held.
**The question left open above is now answered**: docs/TESTING.md §1.6's
third exception (F16) is confirmed on wire-crossed hardware, not just
locally — a received offer does not appear in Win+V history and does not
cloud-sync, and the pasted file opens unprompted with `ZoneId=1`.

The session found and fixed four real defects, all merged to `dev`: an
edge-transfer bounce under a hand tremor at the seam, ADR 0009's
deliberately deferred push-through risk materializing (PR #44, feature/137,
re-arm hysteresis); a control-request lockout from a ~4.7 s-late answer
racing its own retry into a self-healing ~7 s lockout (PR #45, feature/139);
an inbound head-of-line block — control frames were gated on the clipboard
driver's queue, with no inbound interactive/bulk separation, ADR 0013
having been outbound-only until now (PR #46, feature/140); and a silent
worker death on B at 02:05:38 UTC that self-healed in ~1.3 s with no stuck
input, but whose root cause the service recorded nowhere — fixed forward,
not diagnosed, by durable supervision logging (PR #43, feature/138, ADR
0011 addendum). Retests on the post-#46 build confirm the seam no longer
bounces and ~20 rapid crossings ran clean.

**This closes delivery-proven for files, not Phase 7.** The phase's input
latency exit criterion is still open: it remains held at 64 KiB
(2026-08-16, above), and this session's hardware read — input responsive
throughout large file transfers, p50 input-path latency ~3 ms during sends
— is an informal wired-link data point, not the rigorous max-latency
instrumentation (feature/117/118) redone over wired. The wired link that
just proved out files is exactly the link that decision was waiting to be
revisited on; a formal wired re-run of that measurement is a candidate next
step, not undertaken here. (It was undertaken on 2026-08-20 and closed the
phase — the closure summary at the start of this record.) Also skipped, deliberately: the mid-transfer
network-disconnect case — at 2.5 Gbps a 200 MiB transfer completes
sub-second, leaving no practical "mid" — with the 02:05:38 abrupt-disconnect
recovery standing as live evidence for that class of fault ([SOAK.md](SOAK.md)).

## Phase 8 — Dynamic Display Topology (completed 2026-09-28)

**Goal:** replace "which side is this machine on" with an arrangement the
user draws. Monitors from both machines appear in one editor and are dragged
into the layout they physically sit in, and edge crossing follows from that
geometry instead of from a flag.

Re-sequenced ahead of cross-platform by maintainer decision (2026-08-16):
two Windows machines that share a keyboard and mouse well are worth more
than three platforms that share one adequately, and the topology model is
easier to change before three platform crates depend on it than after.

What exists today is the floor this replaces. `--left` / `--right` declares
a two-machine left–right pair (ADR 0009); a machine with several monitors is
treated as **one desktop**, so the crossing edge is the outer edge of the
whole desktop rather than a seam between monitors
([SOAK.md](SOAK.md) records that as an honest limitation); and feature/107
made the topology re-read at runtime when displays change, which this phase
builds on rather than repeats.

**Design recorded 2026-08-20.** The phase's decisions are in
[ADR 0018](adr/0018-drawn-display-topology.md) (Accepted) — the drawn layout
in one shared coordinate space, edges derived from exact adjacency,
protocol v4, config schema v2, the worker↔editor state file, and the new
`crossover-topology` crate. The UI toolkit decision deliverable 5 calls for is
[ADR 0019](adr/0019-layout-editor-toolkit.md) (Accepted): egui through eframe,
in its own on-demand user-session binary, `apps/crossover-layout`, which the
service never touches. ADR 0018 supersedes ADR
0009's *topology* only; the crossing mechanism (fractional position, the
negotiated engine as the trigger's target, the re-arm hysteresis, the cursor
mask) is retained and restated there.

Deliverables:

1. **A topology model that is a layout, not a side.** Both machines'
   monitors placed in one shared coordinate space, with edges derived from
   adjacency. This supersedes ADR 0009's side model and therefore needs an
   ADR of its own — the crossing *mechanism* (fractional position, negotiated
   transfer) is expected to survive; what changes is where edges come from.
2. **Per-monitor edges.** Dragging individual monitors only means something
   if a seam between two of one machine's monitors can differ from its outer
   edge, which the current "one desktop" treatment cannot express.
3. **An arrangement both machines agree on.** One layout describes two
   machines, so ownership, editing, and disagreement have to be answered:
   who holds it, how it reaches the peer, and what happens when they differ.
   If it travels over the session, it is protocol work and needs the ADR to
   say so.
4. **Persistence** in the versioned startup configuration, replacing the
   `side` setting rather than sitting beside it.
5. **The editor itself** — monitors shown to scale, dragged, snapped. This
   is the project's first GUI and needs a **UI toolkit decision recorded as
   an ADR** (a core library choice, per `adr/README.md`), including where it
   runs: the worker is a headless service-launched process (ADR 0011), so an
   editor is a separate user-session surface, not a mode of the worker.

Exit criteria:

- A layout drawn in the editor produces crossings that match it, including a
  seam between two monitors of the same machine and a corner where three
  monitors meet.
- Mixed DPI and mixed resolution behave: a pointer leaving a 4K monitor at
  40% of its edge arrives at 40% of the adjacent edge, whatever the scaling.
- A display added, removed, or rearranged at runtime updates the layout
  without a restart and without a stuck cursor (the feature/107 property,
  now with more to get wrong).
- The arrangement survives restart, and two machines that disagree resolve
  observably rather than silently mis-crossing.
- No regression in seamless transfer's existing guarantees: control returns
  at the reverse edge, no stuck keys, no cursor left hidden.

Implementation was complete by 2026-08-21 — the drawn topology model and
its crossing derivation, per-monitor edges, cross-machine `LayoutSync` with
its `(revision, origin)` resolver, config schema v2 persistence, and the
editor (feature/144–156, feature/152, PRs #50–#62), then friendly monitor
names, physical sizes, and the editor's seeding and manual override from
them (feature/158–161, PRs #66–#69). All of it shipped in v0.2.0
(2026-09-01). The runbook is [SOAK.md](SOAK.md)'s Phase 8 section, with its
criterion → check table.

Verified 2026-09-28 — **phase closed**, on the maintainer's report:

- **An extended two-machine soak ran with no meaningful issues**, on the
  standing pair described in [SOAK.md](SOAK.md)'s Phase 8 setup — machine
  A with three monitors (two `DELL U2723QE`, one of them portrait, beside
  the laptop's internal panel, mixed DPI), machine B with one.
- **Stated plainly, so this entry does not overstate what was recorded:**
  unlike Phases 6 and 7, the soak's per-check figures — the measured 40 %
  arrival error, the count of span-boundary crossings, how long the
  disagreement took to converge — were not written down check by check. The
  sign-off is the maintainer's report of the extended run, and
  [SOAK.md](SOAK.md) records it the same way.
- **The inert-while-`Returning` residual** (a controlled machine whose
  crossing span disappears mid-grant) produced no reclaim problem in use, so
  route 1 in `CrossingMap::inert` stays unimplemented. It is reopened by the
  first report of a user unable to reclaim.

Carried out of the phase, none of them blocking:

- **Dropouts on the directly-connected link.** A (Intel I225-LMvP 2.5 GbE,
  dock-attached) and B (10 GbE) cabled to each other with no switch drop
  their session from time to time; each drop recovered through the
  reconnect path, and nothing was left stuck. The cause is not known.
  Phase 7 already recorded A's dock-attached NIC flapping on this same link
  ([SOAK.md](SOAK.md), "Environmental: machine A's dock-attached NIC
  flaps"). The next step is re-running the pair through a switch; if drops
  persist there, both machines' logs decide whether Crossover or the link
  ends the session.
- **Phase 7's follow-ups** (the ~72 ms interactive-lane tail, the logoff
  relaunch, `0x40010004` labelled `crashed=true`) remain open, listed under
  Phase 7.
- **A defect in the drawn topology's monitor identity, found on hardware
  2026-12-01 and being fixed in feature/185.** The layout keyed monitors on
  Windows' `szDevice` (`\\.\DISPLAYn`), an enumeration-order name. On
  machine B, after a lid or display-set change, the three names permuted
  (DISPLAY1/2/3 = internal/U2720Q/U3225QE became U2720Q/U3225QE/internal);
  every id still existed, so the layout silently mapped A's edge onto the
  laptop panel, and with the lid closed the return edge could vanish. This
  is a defect in what the soak above signed off: the soak never changed the
  display set under a *drawn* layout in a way that reordered names. The fix
  is [ADR 0018](adr/0018-drawn-display-topology.md)'s 2026-12-01 amendment —
  an id names the physical display connection — with a stable-id check in
  [SOAK.md](SOAK.md) (2.6) to close it on hardware. A layout is redrawn
  once after upgrading, and both machines must be upgraded together (no
  protocol bump). Open follow-up: whether derivation should suppress spans
  onto peer monitors the peer does not report; today only a warning marks a
  crossing with no way back. *Closed 2026-12-23 as not wanted; see the
  2026-12-23 entry below.*
  **Verified on hardware 2026-12-01** on the 0.4.0-dev.732 build (SOAK.md,
  "Check 2.6 on hardware"): B's three ids held across lid, sleep and wake,
  reboot, undock and re-dock, lock and UAC, and an unplanned dock failure.
- **Found during that hardware check, outside feature/185's scope** (each
  in code the branch does not touch; none left input stuck):
  - **Slow reconnect after wake.** B (the dialer) took ~15–30 s to come
    back: it learns its old session is dead only from the 15 s keepalive,
    and attempts made while its network is still down grow the backoff
    toward 30 s. Likely fix: on resume, drop the session and reset the
    backoff. B's log around a wake would confirm which half dominates.
    Fixed in feature/186 (2026-12-01); awaiting hardware confirmation,
    which should also confirm one wake logs exactly one `system resumed`
    line. A power callback landing after a fast post-wake reconnect may end
    that fresh session once (one extra reconnect, not a loop).
    feature/190 (2026-12-01) lets A replace the held session when the same
    peer reconnects, closing the gap when only B slept. feature/193
    (2026-12-01) ends the session cleanly at suspend so the controller gets
    its cursor back at once. feature/195 (2026-12-02) ends a peer's control
    when the controlled machine's display turns off, whatever turned it off;
    awaiting hardware confirmation
    (SOAK.md check 2.7).
  - **The input-capture window briefly blocks Windows shutdown.** The
    hidden `crossover-input-capture` window
    (`crossover-platform-windows/src/capture.rs`) handles no
    end-of-session message, so Windows waits on the worker. Handle it:
    release all input, then exit promptly.
    Fixed in feature/187 (2026-12-01); awaiting hardware confirmation.
  - **The service relaunched the worker six seconds into a restart**, the
    restart counterpart of the logoff relaunch closed in feature/177.
    Fixed in feature/187 (2026-12-01). The 2026-12-02 check found a restart
    slower than its settle window still relaunching; feature/196 makes the
    relaunched worker wait out the logoff; awaiting hardware confirmation.
  - **Win+L on the controller leaks a bare `l` to the peer.** Windows
    consumes Win+L to lock the controller, but the hook still forwards the
    L press; Win itself is released, so nothing is held. Win+L cannot be
    suppressed by a hook, so the fix is to drop the key that coincides with
    the desktop switch, or to document it.
    Fixed in feature/188 (2026-12-01); awaiting hardware confirmation.
    feature/194 (2026-12-01) masks Win releases so neither machine's Start menu opens on hand-back or crossing.
    Its hardware check (2026-12-02) found a Win held on A across the crossing
    and released on B opening B's Start menu. feature/197 (2026-12-02) keeps
    a key held before capture on the machine where it was pressed, awaiting
    hardware confirmation. It also closes the Shift/Control/Alt key-state
    staleness across a capture start that feature/188 left as a follow-up in
    ADR 0007; the navigation and keypad keys are excluded (same ADR).
  - **A misleading edge warning.** "none of this machine's live screens
    matches the drawn arrangement" (`crossover-core/src/edge_driver.rs`)
    fires whenever the derived map has no crossings, including when a
    screen *is* matched but abuts nothing — say "no crossing" instead.
    Fixed in feature/189 (2026-12-01).
- **Found on hardware 2026-12-04, outside any open branch's scope:**
  - **The controlled machine handed control back on its own.**
    `PeerControlReclaimedLocally` ended 25 of 124 grants while only A was
    used, mostly after clicks on B. Suspected: the tick of our own injection
    lands after the reclaim's re-baseline. feature/198 (2026-12-04) treats
    a changed tick within 500 ms of our last injection as ours and logs the
    timings (ADR 0009's 2026-12-04 amendment); awaiting hardware
    confirmation (SOAK.md, "Check: no false hand-back").
- **Found on hardware 2026-12-23: the 2026-12-01 identity rule does not
  survive a port change.** B's dock was moved to another Thunderbolt port
  on the laptop, and Windows exchanged the `UID` suffixes of the two
  monitors' PnP instances. Every drawn id on B went unknown. A could still
  cross in, but B had no edge back, and the only sign was a WARN. The
  user's redraw left the old ids in the layout as ghost screens. With two
  monitors of the same model, the same move would have swapped their ids
  silently. [ADR 0027](adr/0027-monitor-identity.md) (**Proposed**,
  feature/222) recognises a monitor by its EDID identity and uses the
  connection only as a hint. The controlled machine refuses a
  seam-crossing grant it has no way back from. A way back lost during a
  grant is disclosed, not enforced, so the inert-while-`Returning`
  residual stays parked. The open follow-up above (no span into a peer
  monitor the peer does not report) is closed as not wanted (maintainer,
  2026-12-23). This is a Phase 8 defect, not a deviation. The maintainer
  has answered the ADR's questions (2026-12-23); implementation follows
  its acceptance.

### How the phase was built

The progress record kept in the current-phase marker while the phase was
open, moved here unchanged when the marker was shortened (2026-09-28).
Where it says "not yet done", read it as of that date: feature/160 and
feature/161 landed as PRs #68 and #69, and the soak it anticipates is the
one recorded above.

**Phase 8 progress (2026-08-21):** both design decisions are recorded and
**Accepted** — [ADR 0018](adr/0018-drawn-display-topology.md) (the drawn
layout in one shared coordinate space, edges derived from exact
adjacency, protocol v4, config schema v2, the worker↔editor state file)
and, for deliverable 5, [ADR 0019](adr/0019-layout-editor-toolkit.md)
(egui through eframe, in its own on-demand user-session binary,
`apps/crossover-layout`, which the service never touches).

Implementation is well past groundwork. **`PROTOCOL_VERSION` now stands
at 6, floor 6** — v4 brought the `EntryPoint` shape (feature/147), v5 the
per-monitor product name so the editor captions a rectangle `DELL U2720Q`
rather than `\\.\DISPLAY1` (feature/158), and v6 the panel's physical size
in millimetres so two desks can be drawn in proportion to each other
(feature/159). Each was ADR 0017's rule applied unchanged: a field
appended to `MonitorTopology`, which every pair of peers exchanges and no
feature bit gates, so the byte is on the wire regardless and the floor
moves with the ceiling. The size only *travels* so far — seeding the
editor's rectangles from it is feature/160 and the manual per-monitor
override is feature/161.

Landed so far: the v4
`EntryPoint` protocol shape and `PROTOCOL_VERSION` 4 (feature/147); the
`crossover-topology` crate — the layout model, its validation, the
format-preserving config writer, and the state-file schema; the worker's
publication of `~/.crossover/state/topology.json` and its re-read of the
editor's edits (feature/153); crossing spans derived from the drawn
layout rather than a side (feature/148); and the editor itself — its
crate and window (feature/154), its screens and canvas (feature/155),
and the rigid-group drag, exact snapping, validation diagnostics and the
save that writes `[layout]` back to `config.toml` (feature/156).

Deliverable 3's cross-machine half is the most recent to land
(feature/152): `MonitorTopology` and `LayoutSync` in both directions, the
`(revision, origin)` resolver with its SHA-256 tiebreak, adoption written
straight into `config.toml` under a rate bound, and publication to the
live crossing source — so an arrangement drawn at one desk reaches the
other, survives a restart, and takes effect without one. Two machines
that disagree converge on the newer arrangement, and the one that loses
says so.

**Not yet done:** the exit criteria, which are hardware work on two desks
(docs/SOAK.md, and docs/TESTING.md §3.2's E-7 for the loop this phase
exists to close). One behaviour is worth knowing before that soak: a run
holding *no drawn arrangement* — a `--left`/`--right` run, or seamless
off — adopts and persists a layout the peer sends, but begins crossing by
it at the next start rather than mid-session (ADR 0018's 2026-08-21
amendment says why).

## Phase 9 — Cross-Platform Validation

**Goal:** macOS and Linux do everything Windows does today, and the
architecture is proven portable by the pair that no Windows machine touches:
macOS ↔ Linux, with no protocol change.

**Scope: full comparable functionality** (maintainer decision, 2026-09-28).
The phase is finished only when each new platform has the whole Windows
feature set — not a core subset with the rest deferred:

- pairing, device identity in the platform's secure storage, and the TLS
  session with automatic reconnect;
- text, image, and file/folder clipboard in both directions, under the same
  reliability rules (loop prevention, bounded retry, observable failure);
- remote mouse and keyboard, with nothing left stuck on any disconnect path;
- seamless crossing through the **drawn** layout, including mixed DPI;
- unattended background operation that survives a reboot and login with no
  prompt to click through (the Phase 6 property);
- the layout editor (`crossover-layout`), which ADR 0019 already chose a
  cross-platform toolkit for.

It is kept finishable by milestones, not by trimming: each milestone is
small enough to validate on its own, and the phase closes when all of them
have.

**Platforms and lab.** macOS on the one available Mac — **Apple Silicon,
on the current macOS (26 or 27)**, so Intel Macs and older releases are not
Phase 9 gates; Linux as **Ubuntu
24.04 LTS on its default GNOME Wayland session** (other distributions and
desktops follow later, and are not Phase 9 gates). The lab is two Windows
machines, one Mac, and one Linux machine. `crossover-platform-macos` and
`crossover-platform-linux` are created when their milestone starts, not
before ([ARCHITECTURE.md](ARCHITECTURE.md) §3.1). The risk catalogues each
port must answer are written:
[platform-risks-macos.md](platform-risks-macos.md) (M-1..M-10) and
[platform-risks-linux.md](platform-risks-linux.md) (L-1..L-9).

### Milestones

**9.0 — Preconditions, on Windows.** Three changes to what the ports will
implement, made once before there are three implementations of it:

1. **Accept [ADR 0016](adr/0016-image-interchange-format.md)**: the
   receiver advertises the image formats it can install and the sender
   produces one by converting its own local content, so no receiver ever
   decodes a peer's image. M-5 and L-9 agree `CF_DIB` does not travel;
   Windows ↔ Windows stays verbatim DIB. **Done** (2026-09-28), accepted
   with four conditions the ports must meet: a sender produces the
   receiver's canonical form, proven by a round-trip test (loop safety);
   the format bits move the protocol version; Linux may use a pure-Rust PNG
   codec fenced to local content; conversion runs off the driver loop,
   bounded and refusable. No code lands with it — the first format bit
   arrives with the macOS port.
2. **The clipboard read tells *empty* from *unreadable*.** Both used to
   answer `Ok(None)`, so a parked install could overwrite a copy made in a
   format Crossover does not sync (0.2.0 known limitation;
   [ADR 0005](adr/0005-clipboard-transaction-flow.md)'s 2026-09-01
   addendum). It is a change to the `ClipboardProvider` contract, which is
   exactly the trait each port writes. **Done** (feature/169): `read`
   returns `ClipboardRead::{Content, Empty, Unreadable}`, an unreadable
   copy supersedes a parked install, and either kind of nothing forgets the
   local hash (ADR 0005's 2026-09-28 addendum). Each port must answer
   `Unreadable`, never `Empty`, when it cannot tell the two apart.
3. **`clipboard_send` is enforced for text and images**, not only files
   (0.2.0 known limitation). Security is priority #1, and a permission the
   ports inherit half-enforced would be inherited three times. **Done**
   (feature/170), wider than first scoped (maintainer decision,
   2026-09-28): `clipboard_receive` was enforced nowhere either, and neither
   grant could be changed by a user, so both directions are now enforced
   and `crossover peers allow-clipboard` / `deny-clipboard` set them.
   `keyboard` and `mouse` remain stored but unenforced — recorded in
   SECURITY.md §4, not yet scheduled.

**9.1 — macOS**, in this order, each validated before the next. Started
2026-09-28: the binding library is decided
([ADR 0020](adr/0020-macos-platform-bindings.md) — the `objc2` family,
`objc2-security` for the Keychain) and `crossover-platform-macos` exists as
an empty, tri-OS-building crate wired into `crossover` (feature/172).
**Identity in the Keychain** follows (feature/173): `SecureStorage` on
macOS, one storage-key rule shared by every backend, and CodeQL's Rust
analysis extended to a macOS runner. A Mac can pair and keep its identity
and trust store. **The text clipboard** follows (feature/174): an
`NSPasteboard` provider polling `changeCount`, text only, with anything else
read as the user's (unreadable) copy; and `crossover run` on the Mac starts
**clipboard-only** until the input slice lands (maintainer decision,
2026-09-28 — no wire change, the peer's control requests time out). A new
risk, M-11, was found building it: reading the general pasteboard is
privacy-gated on current macOS. Hardware checks per slice are in
[SOAK.md](SOAK.md)'s Phase 9.1 section.
**Image-format negotiation**, the Windows half of ADR 0016's first part
(feature/179): each machine advertises the image formats its clipboard can
install, read from its peer's own `Hello` rather than the intersection;
an image the peer cannot install is refused observably at the sender; the
protocol moves to v7 with it. **Conversion** follows (feature/181): an
image the peer cannot install goes to an `ImageConverter` off the driver
loop — this machine's own content, never a peer's — and is minted as the
converted bytes, re-judged against session, grant and formats when it
returns, and made stale by any newer copy. **The Windows encoder**
(feature/182): the Windows Imaging Component turns this machine's own
`CF_DIB` into PNG for a peer that installs only PNG — deterministic for the
same input, so the receiver's dedup still recognises a re-sent image. The
Windows half of ADR 0016 is complete; the macOS image slice, which needs
the lab Mac, is next.

1. **Core:** identity in Keychain (M-8), text and image clipboard with a
   polled pasteboard (M-4, M-5 via ADR 0016), input capture and injection
   under the Accessibility permission (M-1, M-2, M-3, M-10), display
   geometry and crossing in a flipped, backing-scaled coordinate space
   (M-7), and the cursor mask (M-6).
2. **Files:** ADR 0015's virtual-file paste is a Windows mechanism; the
   macOS equivalent needs its own design, recorded by ADR before it is
   built, with the same guardrails (spool, validated names, caps,
   explicit-paste-only materialization). Drafted as
   [ADR 0023](adr/0023-macos-file-paste.md) (Proposed, 2026-09-29): a
   spooled file offered by URL, quarantine as origin marking, and a list
   of what the lab Mac must show before it is accepted.
3. **Unattended operation** under launchd (M-9) — including how the
   Accessibility and Keychain grants survive it (M-1, M-8). Drafted as
   [ADR 0022](adr/0022-macos-unattended-launch-agent.md) (Proposed,
   2026-09-29): a per-user LaunchAgent, no launcher.
4. **The layout editor** on macOS.

**9.2 — Linux (Ubuntu 24.04)**, in this order:

1. **The input-route spike** — before any Linux code
   ([platform-risks-linux.md](platform-risks-linux.md) L-1). On the GNOME
   Wayland session, try the portal/`libei` route, then kernel devices
   (`evdev`/`uinput`) with a compositor-side helper for cursor position,
   against three requirements that are all mandatory: **capture, inject,
   and track the cursor**; **survive unattended startup** with no consent
   prompt; and **whatever privilege that takes**, recorded rather than
   incurred silently. The outcome is an ADR choosing the route, and a
   SECURITY.md threat entry for the capability it grants. An X11 session is
   the fallback only if no Wayland route meets all three.
   **Paper half drafted** (2026-12-20, feature/214):
   [ADR 0025](adr/0025-linux-input-route.md) (Proposed) recommends
   Mutter's own `InputCapture` / `RemoteDesktop` D-Bus sessions through
   `libei` — the portal fails the unattended requirement on 24.04, the
   kernel devices grant system-wide observation — with SECURITY.md T27
   (Proposed). The hands-on half, the ADR's eight checks, awaits a Linux
   machine or VM.
2. **Core:** identity via the Secret Service (L-4), the clipboard (L-2,
   `CLIPBOARD` only — never `PRIMARY`; L-9 via ADR 0016), input on the
   chosen route (L-1, L-3, L-8), display geometry and crossing (L-6), and
   the cursor mask (L-7).
3. **Files**, designed by ADR as for macOS.
4. **Unattended operation** as a systemd user unit with lingering (L-5).
5. **The layout editor** on Linux.

The L-1 spike is research, not code, and may run alongside 9.1 once 9.0
has landed.

### Exit criteria

- **Full parity:** every item in the scope above works on macOS and on
  Linux. A platform that genuinely cannot offer an equivalent has that gap
  decided by ADR with the maintainer's acceptance — the phase does not close
  with an undecided gap.
- **Proven on hardware, pair by pair**, each with a two-machine soak
  recorded in [SOAK.md](SOAK.md): **Windows ↔ macOS**, **Windows ↔ Linux**,
  and **macOS ↔ Linux** — the last requiring **no protocol change**, which
  is the proof that the protocol, not Windows, is the contract. Windows ↔
  Windows does not regress.
- **Same-OS pairs** (macOS ↔ macOS, Linux ↔ Linux): the lab has one of
  each, so these are proven the way Phase 1 was — two isolated-storage
  instances on one machine — for pairing, session, reconnect, and the
  clipboard transaction flow. Input and seamless crossing between two
  machines of the same OS are **not** claimed from one machine, and this
  criterion says so rather than implying otherwise.
- **Unattended on each platform:** reboot, log in, and the pair
  reconnects and works with no manual step and no consent prompt.
- **No regression** in the Windows build: the Phase 2 stress gate, the
  input guarantees (nothing stuck, one visible cursor), and the clipboard's
  reliability.
- Every platform-specific line lives behind the traits in
  `crossover-platform`; the core and protocol crates stay OS-neutral.

## Phase 10 — Productization

Potential work, each item gated on preserving the security and clipboard
reliability requirements: tray application, graphical configuration (the
*topology* editor moved to Phase 8), peer discovery, >2 peers, further rich
clipboard formats
(e.g. HTML), drag-and-drop, software updates, diagnostics UI, optional
secure WAN operation.

Already pulled forward (see *Sequencing decisions*, 2026-12-16): the SYSTEM
input injector of [ADR 0024](adr/0024-secure-desktop-input.md) — its
user-desktop, sign-in-screen, and elevation-prompt routes, built together.
Signing in before any user has (its Stage 2) stays here, after its own
ADR.

## Sequencing decisions

Why the phases are in the order they are. Newest first; accepted ADRs
that name an older phase number are left as written.

**SYSTEM input injector pulled forward (2026-12-16):** maintainer decision.
On the maintainer's own pair, a focused VMware Workstation VM on the
controlled machine drops every event the high-integrity worker injects,
and accepts the same events injected as SYSTEM (measured; [ADR
0024](adr/0024-secure-desktop-input.md) case 3). Working in those VMs from
the other machine is daily use, so ADR 0024's injector — with its
user-desktop, sign-in-screen, and elevation-prompt routes, built together
— is built now, during Phase 9, rather than in Phase 10. It is
Windows-only and needs no Mac, so it does not compete with the macOS
slices waiting on hardware. Phase 9's exit criteria and the current-phase
marker are unchanged. A deliberate deviation, recorded rather than drifted
into, like the one for the unavailable Mac.

**Phase 9 scope (2026-09-28):** maintainer decisions, taken when Phase 8
closed. Phase 9 is finished only at **full comparable functionality** —
everything the Windows build does, on macOS and on Linux — and is made
finishable by splitting it into milestones rather than by trimming it.
**macOS goes first**, because its risks have known answers; **Linux targets
Ubuntu 24.04** on its default GNOME Wayland session and opens with a spike,
because the input route decides the shape of the port. The Linux input
route must capture, inject, and track the cursor, and must survive
unattended startup; **whatever privilege that takes is accepted**, as a
cost recorded by ADR and in SECURITY.md rather than one incurred silently.
The test lab is two Windows machines, one Mac, and one Linux machine, and
the exit criteria are written to what that lab can prove.

**Sequencing (2026-08-16):** after Phase 7's files half, the next phase is
**dynamic display topology with a drag-and-drop editor** — maintainer
decision. Cross-platform validation moves to Phase 9 and productization to
Phase 10. The reasoning is that two Windows machines sharing a keyboard and
mouse *well* are worth more than three platforms sharing one adequately,
and that the topology model is far easier to change before three platform
crates depend on it than after. The macOS and Linux risk catalogues written
for the old Phase 8 keep their value and simply wait
([platform-risks-macos.md](platform-risks-macos.md),
[platform-risks-linux.md](platform-risks-linux.md)).

Accepted ADRs that name "Phase 8" meaning cross-platform are left as
written — they are immutable, and ADR 0014 already annotates the same
drift from the previous re-sequencing.

**Sequencing (2026-08-11):** after Phase 6, **rich clipboard (images and
files) is scheduled before cross-platform validation** — maintainer decision.
The hard part of rich clipboard is platform-neutral (prioritization, chunked
protocol, transaction engine), so it is hardened once on Windows, where the
real issues surface, then carried to macOS and Linux. The phases were
renumbered then: 7 Rich Clipboard, 8 Cross-Platform Validation, 9 Productization.

---

## Working practices

- Decompose phases into tasks small enough to understand, test, review, and
  revert independently ("Define the ClipboardItem type with unit tests",
  not "Implement Phase 2").
- Keep the repository buildable after each integrated change.
- Record deviations from the specification suite deliberately — update the
  docs, don't diverge silently.
