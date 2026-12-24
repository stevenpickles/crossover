# Architectural Decision Records

Architecturally significant decisions are recorded here as numbered ADRs. A
decision is architecturally significant when it is expensive to reverse,
security-relevant, or constrains the wire protocol, trust model, or crate
boundaries.

ADRs are immutable once **Accepted**. To change a decision, write a new ADR
that supersedes the old one and update both statuses.

## When an ADR is required

- Selecting or replacing a core library (TLS stack, async runtime, serialization)
- Any change to the wire protocol architecture or compatibility rules
- Any change to the trust model, pairing semantics, or credential storage
- Creating or dissolving a workspace crate
- Any deliberate weakening or strengthening of a security requirement
- Introducing or widening a filesystem-write surface driven by network input
  (requires SECURITY.md threat-model additions alongside the ADR)
- Meaningful increases in `unsafe` Rust usage

## Format

Files are named `NNNN-short-title.md`, numbered sequentially.

```markdown
# NNNN. Title

Status: Proposed | Accepted | Superseded by NNNN
Date: YYYY-MM-DD

## Context

What problem forces this decision. Constraints that apply.

## Decision

The decision, stated in full sentences, in active voice.

## Alternatives Considered

Each alternative and the concrete reason it was not chosen.

## Consequences

What becomes easier, what becomes harder, what risks are accepted.
```

## Index

| ADR | Title | Status |
|-----|-------|--------|
| [0001](0001-wire-serialization-format.md) | Wire serialization format: postcard | Accepted |
| [0002](0002-pairing-verification-mechanism.md) | Pairing verification: SPAKE2 with typed code | Accepted |
| [0003](0003-device-identity-credential.md) | Device identity: Ed25519 pinned by SPKI in self-signed cert | Accepted |
| [0004](0004-default-tcp-port.md) | Default TCP port: 27677 | Accepted |
| [0005](0005-clipboard-transaction-flow.md) | Clipboard transactions: 2-message inline, Offer/Accept above 64 KiB | Accepted |
| [0006](0006-clipboard-transmission-triggers.md) | Clipboard transmission is trigger-driven, not change-driven | Accepted |
| [0007](0007-windows-input-capture.md) | Windows input: hooks to suppress, Raw Input for motion, SendInput to inject | Accepted |
| [0008](0008-keyboard-key-representation.md) | Keyboard key representation: physical key by USB HID usage, text carried, inject by scan code | Accepted |
| [0009](0009-seamless-edge-transfer.md) | Seamless control transfer: edge crossing triggers the negotiated engine, position as a fraction | Accepted; topology superseded by [0018](0018-drawn-display-topology.md) (mechanism retained) |
| [0010](0010-active-session-revocation.md) | Revocation terminates active sessions via a trust-store poll, not just new connections | Accepted |
| [0011](0011-background-service-launcher.md) | Background operation: a minimal LocalSystem service launches the worker into the user session, behind a `ServiceManager` boundary | Accepted (amended by 0012) |
| [0012](0012-elevated-worker-integrity.md) | Worker runs at high integrity, launched with the user's elevated linked token, so it can drive elevated windows | Accepted |
| [0013](0013-interactive-over-bulk-prioritization.md) | Interactive input takes wire priority over bulk transfers (Phase 7) | Accepted |
| [0014](0014-chunked-rich-clipboard-transfer.md) | Chunked rich-clipboard transfer: images first, native format verbatim (Phase 7) | Accepted |
| [0015](0015-spooled-virtual-file-paste.md) | Files/folders transfer: eager transfer to a bounded internal spool, pasted as a virtual file list, sender-zipped archives, per-peer permission (Phase 7) | Accepted |
| [0017](0017-protocol-version-3.md) | Protocol v3: the file descriptor changes every offer's layout, so the version and its floor both move; no back-compatibility with v2 | Accepted |
| [0016](0016-image-interchange-format.md) | Image interchange: the receiver names the format, the sender produces it; PNG is the baseline and receivers never decode (cross-platform); accepted with a 2026-09-28 amendment — canonical-form round trips, a protocol bump, a fenced local codec on Linux, conversion off the driver loop | Accepted |
| [0018](0018-drawn-display-topology.md) | Display topology is a drawn layout in one shared coordinate space; edges derived from adjacency, protocol v4 (v5 and v6 by amendment), a `crossover-topology` crate (Phase 8) | Accepted (supersedes 0009's topology) |
| [0019](0019-layout-editor-toolkit.md) | The layout editor is an egui/eframe application in its own on-demand, user-session binary, `apps/crossover-layout` (Phase 8) | Accepted |
| [0020](0020-macos-platform-bindings.md) | macOS platform bindings: the `objc2` family (0.6 / 0.3, the generation winit already resolves), `objc2-security` for the Keychain, in a new `crossover-platform-macos` crate that is the port's only home for `unsafe` (Phase 9.1) | Accepted |
| [0021](0021-input-permissions-guard-the-controlled-machine.md) | Input permissions guard the machine being controlled: `keyboard`/`mouse` on this machine's record of a peer decide whether that peer may drive this machine; denied with a new `DenyReason::NotPermitted` in the same protocol version as ADR 0016's format bits | Accepted |
| [0022](0022-macos-unattended-launch-agent.md) | macOS unattended operation: a per-user LaunchAgent running `crossover run`, supervised by launchd's own keys — no launcher, no daemon, nothing as root (Phase 9.1) | Proposed |
| [0023](0023-macos-file-paste.md) | macOS file paste: a verified spool entry offered as a `public.file-url` under its validated name, every ADR 0015 guardrail unchanged, quarantine as origin marking (Phase 9.1) | Proposed |
| [0024](0024-secure-desktop-input.md) | A minimal SYSTEM injector on the controlled machine, fed by the user worker over a validated pipe: drives the lock and sign-in screen (machine switch plus a default-off per-peer grant) and, extended 2026-12-16, windows on the user's desktop that drop the worker's input, such as a focused VMware console (its own machine switch); pre-logon sign-in deferred | Accepted |
| [0025](0025-linux-input-route.md) | Linux input route on GNOME Wayland: Mutter's own `InputCapture` and `RemoteDesktop` D-Bus sessions spoken to through `libei` — no portal prompt, no kernel device, no privilege beyond the user's session; a private API recorded as such (SECURITY.md T27); unverified on hardware (Phase 9.2) | Proposed |
| [0026](0026-tls-crypto-provider-aws-lc-rs.md) | TLS crypto provider: aws-lc-rs instead of ring, for post-quantum hybrid key exchange (X25519MLKEM768, then X25519 for older peers), groups pinned in code | Accepted |
| [0027](0027-monitor-identity.md) | Monitor identity: a monitor is recognised by its EDID identity (a keyed digest, never a raw serial on the wire), its connection only a hint; local bindings and an ordered matcher with an explicit ambiguous outcome; a replacement takes a unique model's old place; the controlled machine refuses a seam-crossing grant it has no way back from, and a way back lost later is disclosed, not enforced; no protocol bump; would supersede [0018](0018-drawn-display-topology.md)'s 2026-12-01 identity rule | Proposed |

## Known decisions awaiting an ADR

None outstanding. [0026](0026-tls-crypto-provider-aws-lc-rs.md) (the TLS crypto provider, aws-lc-rs) was accepted on 2026-12-20. Two drafted decisions are open, each **Proposed** and awaiting what the lab Mac shows: [0022](0022-macos-unattended-launch-agent.md) (macOS unattended operation) and [0023](0023-macos-file-paste.md) (macOS file paste). A third, [0025](0025-linux-input-route.md) (the Linux input route), is **Proposed** and awaiting the checks it lists on a Ubuntu 24.04 machine or VM. A fourth, [0027](0027-monitor-identity.md) (monitor identity that survives a port, dock, or cable change, raised by a Thunderbolt-port move on machine B on 2026-12-23), is **Proposed**. The maintainer answered all of its questions on 2026-12-23, and it awaits a final review before acceptance. [0024](0024-secure-desktop-input.md) (driving the controlled machine's lock screen, UAC prompts, and VM consoles on its desktop) was accepted on 2026-12-16; its deferred Stage 2 — signing in before any user has (a machine-scoped identity and trust store) — will need an ADR of its own. [0021](0021-input-permissions-guard-the-controlled-machine.md) (input permissions) was accepted on 2026-10-02.
[0016](0016-image-interchange-format.md) (image interchange format), the
last Phase 9 precondition, was accepted on 2026-09-28. The Linux input
route (platform-risks-linux.md L-1) is drafted as 0025 from the spike's
paper half; its hands-on half decides acceptance.

The layout editor's **UI toolkit** — the entry this section
carried while Phase 8 was being designed — is decided in
[0019](0019-layout-editor-toolkit.md) (Accepted): egui through eframe, in a
separate user-session binary whose dependency graph excludes every core,
protocol, security, and platform crate.

The files/folders **filesystem-write surface** sketched in
0014 is designed in [0015](0015-spooled-virtual-file-paste.md) and shipped in
0.2.0 — eager verified transfer into a bounded internal spool, disposed of by
pasting a virtual file list, superseding the drop-folder model 0014 sketched
and 0015's own first draft carried — with the matching threat-model additions
in [SECURITY.md](../SECURITY.md) §7 (invariants F1–F16, threats T12–T22) — the
precondition 0014 set for any implementation. T23, the peer-supplied layout,
belongs to [0018](0018-drawn-display-topology.md).

The deferred *specification* decisions are all recorded — wire format (0001),
pairing mechanism (0002), identity credential (0003), default port (0004),
clipboard transaction flow (0005), Windows input capture (0007), and keyboard
key representation (0008); 0006 was raised by evidence rather than deferred.
ADRs 0013 and 0014 are **Accepted** — the Phase 7 rich-clipboard direction is
ratified after a drift-check against the current code. ADR 0015 was
**Accepted** 2026-08-17 and implemented in full for 0.2.0; its design forks
are settled and recorded in its implementation-decisions and addendum
sections.

New entries belong here when a decision is identified but not yet made,
so that the gap is visible rather than implicit.
