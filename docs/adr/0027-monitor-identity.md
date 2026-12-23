# 0027. Monitor identity: a monitor is recognised by what its EDID says it is, and its connection is only a hint

Status: Proposed
Date: 2026-12-23

**Not implemented.** This ADR records a defect found on hardware and the
design that would fix it. If accepted, it supersedes the identity rule in
[ADR 0018](0018-drawn-display-topology.md)'s 2026-12-01 amendment ("a
monitor id names the physical display connection"). The rest of ADR 0018
stays as it is: the drawn layout, derivation, sync, and the wire messages.

## Context

### What happened (2026-12-23)

Machine B (PicklesWorkDell, a Windows laptop) drives two DisplayPort
monitors through a CalDigit TS5 Plus Thunderbolt dock: a Dell U2720Q (EDID
model `DEL41B7`) and a Dell U3225QE (`DEL436E`). The user moved the dock's
cable to a **different Thunderbolt port on the laptop**. The cabling between
the dock and the monitors did not change. Windows then handed the two
monitors each other's device-instance suffixes:

| Monitor | Before | After |
|---|---|---|
| U3225QE | `DEL436E#4&DA1E7F2&0&UID36934` | `DEL436E#4&DA1E7F2&0&UID20549` |
| U2720Q | `DEL41B7#4&DA1E7F2&0&UID20549` | `DEL41B7#4&DA1E7F2&0&UID36934` |

Those strings are B's monitor ids today. `canonical_monitor_id`
(`crates/crossover-platform-windows/src/monitor_identity.rs`) builds them
from `DISPLAYCONFIG_TARGET_DEVICE_NAME.monitorDevicePath`. The drawn layout
in `~/.crossover/config.toml` (`[[layout.monitor]]`: `device`, `id`, `x`,
`y`, `width`, `height`, under `[layout]`'s `revision` and `origin`) keys
every screen by that id. After the port change:

- **None of B's live monitors matched the layout.** B's half derived no
  spans (`crossover-core/src/crossing.rs`, `derive`), so B had no edge back
  to A.
- **A could still cross into B.** A derives its spans from its own live
  monitors against the drawn rectangles, and B's drawn rectangles were
  still there. A crossing arrived at B with an `EntryPoint` naming an id B
  no longer reported, and B fell back to desktop-bounds placement
  (`crossover-core/src/control_driver.rs`: "no live monitor here is named
  by the arriving entry point; placing on the desktop-bounds edge
  instead"). The user was on B with no way back except the both-Control
  escape.
- **The only sign was a WARN** in `apps/crossover/src/topology_sync.rs`
  ("the peer reports none of the screens drawn against this one, so there
  is no edge back"), from `crossover_topology::unreturnable_bridges`
  (`crates/crossover-topology/src/health.rs`).
- **Redrawing left ghosts.** The user redrew the layout in `crossover
  layout`. The editor (`apps/crossover-layout/src/model.rs`) keeps a saved
  monitor its machine does not currently report, so the old two ids stayed
  in the layout as extra screens. That is what looked "wacky". Plugging the
  dock back into the old port would bring them back to life at their old
  places, beside the new entries for the same two physical monitors.

The user's question was: *is there no way to know which monitor is where
despite cable locations? This seems like it should be obvious.*

It is obvious to the operating system. Each monitor tells the computer what
it is, over the cable, in its EDID: a manufacturer code, a product code,
usually a serial number, and the week and year it was made. Windows reads
that and caches it under the monitor's device key. Windows appears to use it
to restore its own display arrangement for a set of monitors (the keys
under `HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers\Configuration`
are built from EDID-derived monitor ids; **to be confirmed on B**, see the
test plan). Crossover ignores that information when it decides identity. It
keys on the PnP instance, which describes the **path** to the monitor, and
the instance is what changed.

No OS knows where a monitor physically *stands*. The drawn layout records
that. What software can know is *which* monitor is which, and that is what
lets a drawing survive a change of cable or port.

### Why the current rule failed here, and what it nearly did instead

ADR 0018's 2026-12-01 amendment fixed a worse defect: ids built from
`szDevice` (`\\.\DISPLAYn`) were enumeration-order names. They permuted
after a lid change and silently mapped A's edge onto the wrong screen. The
amendment chose the PnP connection instead. It predicted that "moving a
cable or dock to a different port yields a new id, which reads as
*unknown* — the safe failure", and it rejected the EDID serial because
"identical twin monitors frequently carry no serial, or the same one".

Hardware has now tested both claims:

1. **Unknown was not safe.** Every id became unknown, as predicted. But the
   peer kept its way *in*, and B lost its way *back*. The amendment left
   this open as a follow-up: "whether derivation should suppress spans onto
   peer monitors the peer does not report". This incident is that case, in
   ordinary use.
2. **The connection is not a fixed property of the cable.** Both
   instances share the parent `4&DA1E7F2&0`. Only the `UID` changed, and
   the two values were exchanged between the two monitors. The suffix
   numbers the DisplayPort streams the graphics driver brings up through
   the Thunderbolt tunnel, and a different host port brought them up in the
   other order. (That reading is inferred from the two observations, not
   from documentation.) The ids did not permute only because the two
   monitors are different models, so the `DEL41B7` and `DEL436E` prefixes
   kept them apart. **With two monitors of the same model, the same port
   change would have swapped their ids, and the layout would have mapped
   each monitor onto the other's rectangle without a word.** That is the
   2026-12-01 defect again, one layer further down.

So a connection id has the same weakness as an enumeration name, just less
often. It is still useful evidence when nothing better exists. It cannot be
the identity.

### Constraints

- **The layout is matched locally.** `crossing::derive` matches only the
  local machine's live monitors against that machine's half of the layout.
  A peer's id is an opaque address that is handed back to the peer
  ([PROTOCOL.md](../PROTOCOL.md) §6.2). So identity can change on one
  machine without the other machine understanding the change.
- **The hot path is hot.** `DisplayInfo::monitor_layout()`
  (`crates/crossover-platform/src/display.rs`) is polled every few
  milliseconds by the edge detector. The Windows backend serves it from
  `IdentityCache` (`monitor_identity.rs`), refreshed by a
  `QueryDisplayConfig` sweep when the live set changes and after a maximum
  age. Its rules hold here as well: an id is never stale (a failed refresh
  gives no id, not an old one), and a missing name never shortens the list
  of monitors.
- **Platform code stays in platform crates** (CLAUDE.md,
  [ARCHITECTURE.md](../ARCHITECTURE.md) §2). Matching policy must be pure
  and must compile and test on all three OSes.
- **Network input is bounded** (NFR-1, [SECURITY.md](../SECURITY.md)
  invariant 5). The layout is network input (T23).
- **Nothing silent** (NFR-3). Today, neither a monitor that stops matching
  nor a lost way back reaches the user beyond a log line.

## Decision

### The rule

**A monitor is recognised by its EDID identity. Its connection is a hint
that is used only when the EDID cannot settle the question.** A layout id
is an **opaque, stable token**. It is minted once for a physical monitor
and keeps naming that monitor when the monitor moves to another port, dock,
or cable. Each machine keeps a **private binding** from every id in its own
half of the layout to the evidence that recognises the monitor. A pure
matcher turns live evidence into ids by a fixed order of precedence. Where
the evidence cannot tell two monitors apart, the result is marked
**ambiguous** and the user is told. It never silently picks one answer in a
way that strands the user. Every outcome keeps one invariant, stated below:
**while a peer is reachable, every way into it has a way back, or there is
no way in and the user has been told why.**

### Identity evidence: what each platform reports

Each backend reports **facts**. It applies no policy. Per live monitor:

- **`connection`**: today's id, derived exactly as it is now. On Windows
  that is `canonical_monitor_id` / `adapter_target_id`, tiers and cache
  unchanged. It names the path to the monitor and is now only a hint.
- **`edid`**: an `EdidIdentity` when the platform can read one. Its fields
  are the manufacturer (the three-letter PnP id), the product code, the
  32-bit serial, the descriptor serial string (descriptor tag `0xFF`,
  at most 13 bytes), the week and year of manufacture, and whether the
  panel is **built in**.
- The rectangle, as today. The matcher uses it only as the OS's own
  arrangement order (below).

`connection` and `edid` are read **in the same sweep**. They describe the
same target at the same moment, so a hint and an identity from different
moments can never be paired. Both ride `monitor_layout()` and are cached by
the backend's existing identity cache. A live-set change invalidates both
together. Until the next sweep, the affected monitors have no evidence and
therefore no id. That is the existing "unknown, never stale" rule.

**Windows** (`crossover-platform-windows`):

- **Primary: the EDID bytes in the registry**, under
  `HKLM\SYSTEM\CurrentControlSet\Enum\DISPLAY\<model>\<instance>\Device Parameters\EDID`.
  The backend reaches that key from the target's `monitorDevicePath`
  through SetupAPI (`SetupDiOpenDeviceInterfaceW` → `SetupDiOpenDevRegKey`).
  `display.rs` already does this to read the panel's physical size
  (`panel_size_of`), so identity adds a second parse of bytes the backend
  already fetches, not a new route. Moving the read into the identity sweep
  costs one registry read per monitor on a live-set change only. Measured
  at 0.31–0.52 ms for the size read.
- **Fallback: `DISPLAYCONFIG_TARGET_DEVICE_NAME`'s `edidManufactureId` and
  `edidProductCodeId`**, when `flags.edidIdsValid` is set and the registry
  bytes cannot be read. This gives the model only, with no serial.
- **Built in** comes from the same response's `outputTechnology`
  (`INTERNAL`, `DISPLAYPORT_EMBEDDED`, `UDI_EMBEDDED`, `LVDS`). `display.rs`
  already uses it to label the internal panel.
- **`WmiMonitorID` is not used.** It exposes the same EDID-derived fields,
  but it would put WMI (COM, `root\wmi`) into the worker for no new
  information. It stays useful as an independent cross-check in a hardware
  probe script.

**macOS** (`crossover-platform-macos`, Phase 9.1; the crate has no display
backend yet):

- `CGDisplayVendorNumber`, `CGDisplayModelNumber`, and
  `CGDisplaySerialNumber` give the manufacturer, product, and 32-bit
  serial. `CGDisplayIsBuiltin` gives built-in.
- Where the IORegistry exposes the display's EDID bytes, they supply the
  descriptor serial and the week and year. The registry path differs
  between Intel and Apple-silicon Macs and is verified on the lab Mac.
- The connection hint is the display UUID
  (`CGDisplayCreateUUIDFromDisplayID`), which the 2026-12-01 amendment
  named as the macOS id. Whether that UUID already changes with the port is
  checked on the lab Mac. Either answer is safe under this design, because
  the UUID is only a hint.

**Linux** (Phase 9.2): the scope and the route belong to
[ADR 0025](0025-linux-input-route.md). For this ADR: the EDID is the DRM
connector's (`/sys/class/drm/<card>-<connector>/edid`), matched to Mutter's
monitor by connector name. The connector name is the connection hint.
Mutter's `DisplayConfig` monitor spec (connector, vendor, product, serial)
is a cross-check. Nothing here commits ADR 0025 to more than that.

**EDID parsing is shared.** The bytes are a VESA format, not an OS API, and
three backends read them. The pure parser in
`crates/crossover-platform-windows/src/edid.rs` (today it reads physical
size only) moves to `crossover-platform` and gains the identity fields.
It remains total: bytes in, `Option` out, no panic, no allocation. Only the
128-byte base block is read. A block with a bad header or checksum yields
no identity, exactly as it yields no size today. DisplayID extension blocks
are ignored.

### The EDID identity and its pitfalls

The matcher builds two keys from an `EdidIdentity`:

- **Model**: manufacturer, product code, and the built-in flag. A built-in
  panel and an external monitor of the same make never share a model.
- **Fingerprint**: the model plus every *usable* serial and the week and
  year. A fingerprint is **strong** when it includes a usable serial.
  Otherwise it is **weak**.

A serial is usable only if it survives these rules, which come from
pitfalls seen in practice:

- **Placeholder 32-bit serials do not count**: `0`, `0x01010101`, and
  `0xFFFFFFFF`.
- **An empty descriptor serial does not count**, nor one that is all
  spaces, all one repeated character, or a run of the digits in order
  (`0123456789…`).
- **A serial is evidence only if it is unique among this machine's live
  monitors.** Two live monitors with the same fingerprint (same model, and
  a serial that is identical or missing) form an **indistinguishable
  group**. Cheap panels that ship one serial for every unit fall here, and
  so do two identical monitors with no serial.
- **KVM switches and adapters that rewrite the EDID** usually present a
  constant, emulated EDID. Behind one, every monitor looks like the same
  monitor. That forms an indistinguishable group, and the rules below
  handle it without special cases. A KVM that replays the EDID of a monitor
  it saw earlier can make a monitor look like another one. Nothing in
  software can detect that, and this design is no worse than today's,
  because in that case the connection hint is what decides.
- **Laptop panels** often carry serial 0 and sometimes no descriptor
  serial. They are still recognised reliably, because a machine has one
  built-in panel and the built-in flag sets it apart. With the lid closed
  it is absent, which is an ordinary offline monitor.

### Ids, bindings, and the key

**The id on the wire and in config does not change shape.** It is the same
`MonitorId`: 1 to `MAX_MONITOR_ID_BYTES` (64) bytes of printable ASCII
(`crates/crossover-topology/src/monitor.rs`). What changes is how an id is
**chosen** and how it is **recognised**:

- **An id already in a layout keeps its exact bytes for good.** That holds
  for a legacy connection id (`DEL41B7#4&DA1E7F2&0&UID20549`, `HASH:…`) as
  well as a new one. Recognising a monitor never rewrites its id, so
  rebinding never produces a new layout revision, a `LayoutSync`, or a
  write to the peer.
- **A monitor that no layout names yet** is reported under a **derived
  id** of the form `<MODEL>~<32 hex>`. `MODEL` is the PnP manufacturer and
  the four hex digits of the product code, for example `DEL41B7`. The hex
  part is 128 bits of HMAC-SHA-256, keyed by this installation's monitor
  key, over the fingerprint. If the fingerprint is not unique among live
  monitors, the connection hint is added to the HMAC input. The id is 40
  bytes. It contains `~` and never `#` or a `HASH:` prefix, so it cannot
  collide with either connection-id form. It stays the same from sweep to
  sweep without being stored, so the editor sees a stable id before the
  user has drawn anything. A monitor with no readable EDID keeps reporting
  its connection id, exactly as today.
- **The model stays readable in the id on purpose.** It names a product,
  not a unit, and the peer already sees the same product through the label
  (`DELL U2720Q`). It also lets the matcher recover a desk by model alone
  if the bindings are ever lost (below).
- **Bindings** live in a new worker-owned file,
  `~/.crossover/monitors.toml`. It has its own `version` and holds one
  record per id in **this machine's half** of the layout: the id, the
  model, the fingerprint digest and whether it is strong, the connection
  digest, the OS rectangle where the monitor was last seen, and an
  `unconfirmed` mark (below). The digests are keyed HMACs. The file holds
  no raw serial (see *Privacy*). It also holds the **monitor key**: 32
  random bytes from `getrandom`, generated on first use. The key protects
  privacy. It is not a credential (see *Privacy*).
- **A binding is written when the monitor is resolved while a layout
  naming its id is in force.** It is updated whenever a later resolution
  changes its connection or its last-seen rectangle. It is removed when the
  id leaves the layout. Writes happen only when the content changes, and
  they share topology sync's `LAYOUT_PERSIST_INTERVAL` (5 s) rate bound,
  because a layout adopted from the peer can trigger one. The file goes
  through the same atomic writer as the config
  (`crates/crossover-topology/src/atomic_write.rs`).
- **This file, not `config.toml`.** `RunConfig`
  (`apps/crossover/src/config.rs`) uses `deny_unknown_fields`, so a new
  section would make a 0.5.0 binary refuse the whole config after a
  downgrade, and the section would need config schema 3. Bindings are also
  local-only facts that must survive the wholesale `[layout]` replacement
  every adoption performs (`crates/crossover-topology/src/config.rs`). A
  separate file leaves `config.toml`, its schema, and its writers as they
  are (open question 1).

### Matching: the order of precedence

The pure function `crossover_topology::identity::resolve` takes this
machine's bindings and its live evidence, both already digested. It returns
an id for every live monitor, with how the id was decided, plus every
binding that stayed offline. It runs on a live-set change, once per
geometry change like `derive`, never per poll. At the caps (16 monitors
per machine) it is trivially cheap.

Tiers are applied in order. Each tier considers only monitors and bindings
still unmatched on both sides. **A tier accepts a pair only if it is unique
in both directions**: exactly one live candidate for the binding, and
exactly one binding for the live monitor, under that tier's key. Anything
else falls through to the next tier.

1. **Exact.** Fingerprint and connection both equal. This is the normal
   case on a desk that has not changed.
2. **Strong identity.** Strong fingerprints equal, and the connection
   differs or is unknown. This is the incident's case with serials: the
   monitor moved, and the binding's connection and rectangle are updated.
3. **Weak identity.** Weak fingerprints equal (model, week, and year; no
   usable serial), unique on both sides.
4. **Connection.** Connection hints equal, and the models are equal or
   both unknown. This is today's rule, kept as a fallback. A pair accepted
   here inside an indistinguishable group is marked **weak**: the user is
   shown that these monitors cannot be told apart if they swap ports. The
   incident shows that they can swap without notice.
5. **Model.** Models equal and unique on both sides, where **at least one
   side has no fingerprint**: a legacy binding, a binding recovered after
   key loss, or a live monitor whose EDID gave only the model. This is the
   tier that would have fixed the incident with no new data from the
   hardware: one live `DEL436E`, one unmatched binding of model `DEL436E`.
6. **Ordered (ambiguous).** In each model group, the monitors left
   unmatched on both sides are those no evidence can separate: twins that
   are indistinguishable and that both moved. They are paired in the OS's
   own arrangement order. Live monitors are sorted by their current OS
   rectangle (left, then top). Bindings are sorted by their last-seen
   rectangle (left, then top, then id). The two lists are paired by index.
   Every such pair is marked **ambiguous**. Any extra bindings stay
   offline.

Then:

- **A fingerprint that contradicts is a different monitor.** Two strong
  fingerprints that differ never match at any tier, nor two weak ones that
  differ. A replacement monitor of the same model (a new serial) is a new
  screen. It is reported under its own derived id, and the old binding
  stays offline (open question 2).
- **An unmatched live monitor** is reported under its derived id. The
  editor shows it as a new screen.
- **An unmatched binding is offline.** Its rectangle stays in the layout
  and derives no spans, as an unreported id already does. If its
  fingerprint equals that of a monitor resolved this time, it is marked a
  **duplicate**. A legacy binding with no fingerprint is marked a
  **probable duplicate** when its model is resolved and no live monitor of
  that model is left over. Duplicates and probable duplicates never resolve
  while the binding they duplicate exists. That is what keeps the ghosts in
  this incident from coming back to life on the old port: the redrawn
  entries hold the fingerprints, so tier 2 claims the monitor before tier 4
  could match a ghost.
- **The result is deterministic.** It does not depend on the order in which
  the OS lists monitors or the order bindings are stored. Uniqueness makes
  tiers 1–5 independent of order, and tier 6 sorts by a total order.

**What "ambiguous" does, exactly.** An ambiguous pair *is* bound. The
alternative is to leave both twins unbound. That would take their drawn
rectangles out of derivation, and if one of them was the bridge to the
peer, the way back would disappear. A guess that might swap two identical
screens still leaves every drawn seam alive, so it never strands the user.
Leaving them unbound can strand the user. So ambiguous pairs are:

- bound in arrangement order, and their bindings are persisted with the
  `unconfirmed` mark;
- logged at WARN once per change, naming the ids and the model (never a
  serial);
- reported to the editor through the state file as ambiguous, so the
  editor can show them and offer to swap them. A swap is an ordinary layout
  edit that exchanges the two rectangles, so it needs no new channel to the
  worker;
- cleared from `unconfirmed` when the user saves a layout from this
  machine's editor (a layout revision whose `origin` is this machine)
  while the pair is live. Saving is the user confirming what they see on
  screen (open question 3).

### The way back: an invariant, not a diagnostic

**Invariant: while a peer is reachable, every crossing into it has a
crossing back, or no crossing into it exists and the user has been told
why.** Three mechanisms enforce it, and the both-Control escape remains
underneath all of them:

1. **No span into a peer monitor the peer does not report.** `derive`
   gains the peer's most recent `MonitorTopology` ids as an input, and it
   produces no span whose target is a peer monitor missing from them. This
   closes the follow-up the 2026-12-01 amendment left open. The peer
   reports exactly the ids it resolved, and it derives its own spans from
   the same resolution against the same layout revision. So a span in
   means a span back, apart from the revision-propagation window ADR 0018
   already accepts, during which entries degrade to desktop-bounds
   placement. Before the peer's first report arrives (normally within a
   second of `Hello`), nothing crosses into it. In the incident, A would
   have refused to cross instead of stranding the user on B.
2. **The controlled side gives control back when its way back
   disappears.** If a machine that is being controlled re-derives its map
   while controlled (its displays changed under the session) and has no
   span left to the controlling peer, it ends the grant after a settle
   interval (proposed 2 s). The controller gets its cursor back, and the
   event is logged. This is the same fail-closed path feature/195 uses when
   the controlled machine's display turns off. It also partly settles the
   "inert-while-`Returning`" residual that Phase 8 left open
   ([ROADMAP.md](../ROADMAP.md), Phase 8) (open question 4).
3. **The user is told.** When a connected pair has a layout but identity
   leaves either direction with no crossing (offline bindings, or a peer
   reporting none of its drawn screens), the WARN is kept and a **health
   entry** is added to the state file (`~/.crossover/state/topology.json`,
   `crates/crossover-topology/src/state.rs`, `TOPOLOGY_STATE_VERSION`
   bumped). The editor shows it as a banner, and `crossover status` prints
   it. Each names the screens and says what to do. An OS notification
   needs a tray or notification surface. That is Phase 10 work, so it is
   left out here (open question 5).

### Privacy and security

**A monitor serial is a hardware identifier.** It identifies one physical
unit. It survives an OS reinstall and a change of owner, and it can be tied
to purchase and warranty records. Today `MonitorTopology` and `LayoutSync`
carry ids to the peer. The peer writes them into its own `config.toml` and
logs them, and users paste both into bug reports. SECURITY.md T23 justifies
what `MonitorTopology` discloses by noting that all of it is "already
written in clear to `~/.crossover/state/topology.json`" and that none of it
is secret. That argument holds for geometry, labels, and sizes. It would
not hold for raw serials, and invariant 7 (local first, FR-7.5: nothing
leaves the user's machines beyond what the feature needs) points the same
way. So:

- **Raw serials never leave the memory of the machine that read them.**
  They are not sent, not persisted, not written to the state file, and not
  logged. `EdidIdentity`'s `Debug` redacts both serial fields. A log-content
  test enforces this, in the same style as T10's tests for clipboard
  contents and key material.
- **What leaves the machine, or reaches disk, is a keyed digest.** The
  digest is HMAC-SHA-256 under the installation's monitor key, truncated to
  128 bits. A plain hash would not do: a 32-bit serial of a known model can
  be brute-forced from its SHA-256 in seconds. The key prevents that, and it
  also makes one monitor's id unlinkable between two installations. The
  matcher only ever compares digests for equality, so it needs nothing
  else. Logs carry an 8-hex tag of the digest when a diagnostic has to tell
  two monitors apart.
- **The key is a privacy pepper, not a credential.** It is stored in
  `monitors.toml` with user-only permissions. It is not in `SecureStorage`,
  because anything that can read it as this user can also read the raw EDID
  from the registry. Losing it costs the bindings and nothing else (see
  *Migration*).
- **The model code is readable** (open question 8 asks whether it should
  be), for the reasons under *Ids*.
- **The connection hint** is the readable PnP instance already on the wire
  in today's ids. In `monitors.toml` it is stored only as a digest, because
  the matcher only tests it for equality.

**Bounds** (NFR-1, CLAUDE.md):

- **On the wire, nothing new.** No field is added to `MonitorTopology` or
  `LayoutSync`. A derived id is 40 bytes, inside the existing
  `MAX_MONITOR_ID_BYTES`. The existing caps (`MAX_MONITORS_PER_MACHINE`
  16, `MAX_LAYOUT_MONITORS` 32) and the encode-and-decode validation in
  `crates/crossover-protocol/src/layout.rs` are unchanged.
- **`monitors.toml`**: at most `MAX_MONITORS_PER_MACHINE` records, one per
  id in this machine's half of the layout. The file size is checked before
  reading (a cap of 16 KiB), as the state file is. It parses strictly with
  `deny_unknown_fields`, and every field is bounded by name: ids by the
  `MonitorId` rule, the model as exactly 3 uppercase letters and 4 hex
  digits, digests as exactly 32 hex characters, rectangles by
  `LayoutRect::check_bounds`. A file that fails to parse is set aside to
  `monitors.toml.invalid`, logged, and treated as no bindings (see
  *Migration*). It is never parsed again.
- **EDID input**: only the 128-byte base block, with the descriptor serial
  at most 13 bytes, as the format defines. The registry read is capped at
  one block.
- **The filesystem write that network input can trigger.** A peer layout
  that names one of this machine's reported ids leads to a binding write.
  The write goes to a fixed path, is rate-bound, and records only **local**
  evidence for ids **this machine itself reported**. An id that arrives
  from the peer, names this machine's half, and was never reported here
  gets no binding. It stays unknown and inert, as today. In particular,
  the legacy and recovery rules below apply only to this machine's own
  persisted layout at the moment of upgrade or recovery, never to ids that
  arrive later. A peer therefore cannot make a live monitor here answer to
  an id the peer invented. SECURITY.md gains threat T28 (Proposed) for this
  surface, alongside this ADR, as [adr/README.md](README.md) requires.

### Configuration and migration

**`config.toml` does not change.** `[[layout.monitor]]` keeps `id`, the
config schema stays at 2, and no layout is rewritten.

**Upgrading in place** (first run of a build with this ADR, or any run
without `monitors.toml`): for each id in this machine's half of its
persisted layout, the worker builds a binding from the id itself:

- **A readable connection id** (`<HWID>#<INSTANCE>`): the connection is
  the id, and if `HWID` has the shape of a PnP model (3 uppercase letters
  and 4 hex digits) the model comes from it. There is no fingerprint yet.
- **A `HASH:` id**: connection only. The live side computes the same
  `HASH:` value from its own device path, so tier 4 matches exactly as
  today.
- **A derived id** (`<MODEL>~…`, which only happens after key loss): model
  only.
- **A `\\.\DISPLAYn` id**: no binding. `stale_legacy_ids` keeps flagging
  it to be redrawn. That is the 2026-12-01 amendment's no-guessing rule,
  unchanged.

Then the ordinary matcher runs. Where it binds a monitor unambiguously
(tiers 4 and 5), the binding takes that monitor's fingerprint, and the
upgrade is complete for that monitor without the user doing anything. From
then on, tiers 1–3 recognise it on any port. In the incident, B's
four-entry layout (two ghosts and two redrawn entries) resolves the two
live monitors to the redrawn entries at tier 4. The ghosts stay offline,
are marked probable duplicates, and are offered for removal. Twins with no
serial that never moved resolve at tier 4 exactly as they do today, marked
weak. There is no regression from today on any desk.

**Losing `monitors.toml`** (deleted, set aside as unparseable, or a new
profile with a copied `config.toml`) runs the same upgrade. Legacy and
derived ids both carry the model, so a desk of distinct models recovers
completely. Only twins become ambiguous until the user confirms.

**Downgrading** to 0.5.0 ignores `monitors.toml`. Legacy ids work as they
did. A `<MODEL>~…` id is unknown to the old build, which reports connection
ids, so that half derives inert, and the user redraws once. Downgrade is
not supported beyond that.

### Protocol and interop

**No protocol version bump.** No byte on the wire changes shape. The
*meaning* of a reported id changes again: it becomes "the layout id this
machine resolved for the monitor" instead of "this machine's connection
name". PROTOCOL.md §3.1's rule bumps for a change of meaning when the
change would lose something silently. v7 was such a bump: an empty image
set read as "installs nothing". Here the peer never interprets the other
side's ids, so the change cannot lose anything silently. The 2026-12-01
amendment shipped without a bump for the same reason.

Interop with 0.5.0 peers (protocol 7 both ways):

- **This build on B, 0.5.0 on A.** B reports resolved ids. For an
  upgraded layout those are the layout's existing ids, so A's spans match
  as before. B never strands on a port change. A still does not suppress
  spans into unreported B screens, so a B that cannot resolve at all can
  still strand the user. That is the old behaviour, now confined to the old
  side.
- **This build on A, 0.5.0 on B.** B reports connection ids, as now. A
  refuses to cross into screens B does not report, and it says so. In this
  incident, A would have stopped at the edge with a notice instead of
  stranding the user on B.
- **New monitors** drawn while one side runs 0.5.0 get `<MODEL>~…` ids from
  the upgraded side. The old side treats them as opaque, as it treats every
  peer id.

Golden tests pin `MonitorTopology` and `LayoutSync` byte for byte. They do
not change, and the absence of a change is part of the test plan.

### Where the code goes

- **`crossover-platform`**: `EdidIdentity` and the `MonitorInfo` evidence
  fields (`connection`, `edid`), which replace today's `id` in meaning, and
  the shared pure EDID parser (moved from `crossover-platform-windows`).
  The trait stays tiered as ARCHITECTURE §4 describes. Evidence rides
  `monitor_layout()` because it is constant for a given monitor and cached
  with the connection.
- **`crossover-platform-windows`**: the EDID read folded into the identity
  sweep, `outputTechnology` as built-in, and the DisplayConfig model ids as
  the fallback.
- **`crossover-platform-macos`** (9.1) and the Linux backend (9.2): the
  sources above, when those backends exist.
- **`crossover-topology::identity`** (new module, pure, no new
  dependencies): the binding model and its bounds, legacy synthesis, and
  `resolve`. The editor depends on this crate
  ([ADR 0019](0019-layout-editor-toolkit.md)), so it takes no crypto. It
  works on digests that it receives.
- **`crossover-core`**: digesting with the monitor key (`hmac` and `sha2`,
  both already workspace dependencies), the resolver between `DisplayInfo`
  and the crossing source (live connection to resolved id, rebuilt on a
  live-set change), the derivation rule against unreported peer monitors,
  and the controlled-side release.
- **`apps/crossover`**: `monitors.toml` I/O and the key, the rate-bound
  persistence, and the health entry and its WARN in `topology_sync.rs`.

No crate is created or removed. No core library is replaced.

### UI and notification consequences (scope only)

These are separate follow-ups. They are listed so the model above supports
them; this ADR does not design them:

- **Offline monitors are marked**, using the state file's binding status:
  drawn differently, and labelled with when they were last seen.
- **Removing an offline monitor** in the editor is an ordinary layout edit.
  Its binding goes with it.
- **Duplicates and probable duplicates** are offered for removal in one
  action. Whether to prune them automatically is open question 6.
- **Ambiguous and weak pairs** are marked, and the editor offers a swap
  (an exchange of rectangles, which is a layout edit).
- **A replaced monitor** (same model, new serial, an old binding offline):
  the editor can offer "put it where the old one was". That is an edit the
  user makes, not a guess the matcher makes.
- **The notice when there is no way back** is the health entry above,
  shown by the editor and `crossover status`. A tray or OS notification
  waits for Phase 10's tray.

### Roadmap

The identity fix and the way-back invariant repair a **Phase 8 defect** in
shipped behaviour, as feature/185 did. They are not a deviation. The macOS
and Linux evidence sources are Phase 9 work and land with those backends.
The editor follow-ups improve Phase 8's editor. The one item that would pull
work forward is an OS-level notification (Phase 10's tray). It is **not**
part of this decision, and building it now would be a deviation recorded in
ROADMAP.md *Sequencing decisions*, as ADR 0024's was.

## Alternatives Considered

- **Keep the instance id and only warn louder.** This keeps the defect and
  adds noise. Every port, dock, or Thunderbolt-port change would mean a
  redraw. Ghosts would pile up and come back on the old port. Worst, the
  hazard the incident narrowly missed would stay: same-model monitors
  swapping ids silently. A louder warning cannot detect that hazard,
  because every id would still be reported. Rejected.
- **The EDID serial alone as the id**, the alternative the 2026-12-01
  amendment rejected. It was right to reject it on its own: twins without
  serials would collide. This design does not use it alone. The
  fingerprint is primary, the connection separates twins that stay put,
  and the order rule plus the ambiguous flag cover twins that move. The
  objection holds against "the serial alone" and not against this design.
- **Raw EDID fields in the id or on the wire.** That would put a hardware
  serial into the peer's config and logs (see *Privacy*). It would also
  need a wire field, and therefore a protocol bump, to buy what local
  matching already provides. Rejected.
- **An unkeyed hash of the serial.** It can be brute-forced: there are
  2^32 serials for each known model. Rejected for the keyed digest.
- **Rewriting layout ids on a port change** (mint a new id and edit the
  layout). Every port change would cost a layout revision, a sync, and a
  write to the peer's config. A mixed pair would churn, and two machines
  rebinding at the same moment would race on revisions. Rebinding locally
  keeps the layout still. Rejected.
- **Bindings in `config.toml`.** A downgraded binary would refuse the
  config (`deny_unknown_fields`), the change would need config schema 3,
  and adoption replaces `[layout]` wholesale on every write. Kept as open
  question 1, not chosen.
- **Leaving ambiguous twins unbound** until the user decides. That is
  safe for placement, but it can delete the bridge to the peer and strand
  the user, which the invariant forbids. Rejected in favour of a flagged
  provisional binding.
- **Matching by position: the OS arrangement or the drawn layout.** It is
  positional, the class of defect ADR 0018 exists to avoid. It is used
  only as the last tier, between candidates already proven to be the same
  model with nothing else separating them, and it is always flagged.
- **`WmiMonitorID` as the Windows source.** It carries the same data
  through WMI (COM) in the worker, more slowly. Rejected. It remains a
  cross-check for probe scripts.
- **Using the label or physical size as evidence.** ADR 0018 decided that
  both are display-only. Two same-model monitors defeat them anyway. The
  EDID model and fingerprint carry the same information, typed and
  without localisation. Rejected again.
- **A synthetic return edge** on the controlled side when it has no span
  back (cross back at the desktop edge facing the peer). It would invent a
  crossing the user never drew, which ADR 0018 forbids. Refusing the way
  in (mechanism 1) and releasing control (mechanism 2) reach the same
  safety without inventing anything. Rejected.

## Consequences

- **A drawing survives port, dock, and cable changes** for every monitor
  with a usable serial, and for every monitor whose model is unique on its
  machine, which covers most desks including B's. The incident would have
  needed no redraw and no user action.
- **Stranding by identity is closed by construction.** A peer refuses to
  cross into screens the other side does not report, and a controlled
  machine gives control back when it loses its way back. Both are
  observable. The both-Control escape becomes a backstop that should never
  be needed for this cause.
- **A behaviour change on the controlling side**: a peer screen drawn in
  the layout but not reported by the peer no longer takes a crossing. That
  includes the second or so after connecting before the first report. In
  return, no crossing lands anywhere it cannot leave.
- **Twins with no serial remain a limit of physics, not of software.** No
  OS can tell two identical monitors apart if they swap ports. Crossover
  now says so (weak and ambiguous marks) instead of hiding it, and a swap
  in the editor fixes it.
- **A new local file and key** to own: `monitors.toml`, its bounds, its
  set-aside, and its log-content test. Losing it degrades gracefully, to a
  recovery by model.
- **The `MonitorInfo` contract changes** for every backend: evidence in
  place of a single id. The Windows backend gains an EDID read in its
  identity sweep, which runs only on a live-set change.
- **Docs that change on acceptance**: ADR 0018's status gains
  "identity superseded by 0027". [PROTOCOL.md](../PROTOCOL.md) §6.2's id
  bullet, [ARCHITECTURE.md](../ARCHITECTURE.md) §4's `monitor_layout()`
  bullet, [SECURITY.md](../SECURITY.md) T23 and the new T28,
  [SOAK.md](../SOAK.md)'s identity check, and the ROADMAP Phase 8
  follow-ups. Pointers to this proposal are added now.

### Test plan

Pure and cross-platform first, on every CI OS:

- **`resolve` unit tests, one or more per tier and outcome.** The
  incident as a fixture: two models, UIDs exchanged, both resolve at tier 2
  with their old ids and no layout change. The same incident with serials
  absent resolves at tier 5. Same-model twins with serials and exchanged
  connections resolve correctly at tier 2. Twins without serials resolve at
  tier 4 marked weak, and at tier 6 marked ambiguous when both moved. A
  replacement (same model, new serial) gives a new id and an offline
  binding. Legacy synthesis for each id form. Key loss recovers by model.
  **B's real four-entry layout**: the ghosts stay offline, are marked
  probable duplicates, and are not resurrected when the old connections
  come back.
- **Property tests (`proptest`, already a dev-dependency of
  `crossover-topology`).** For any desk of at most 16 monitors with
  distinct strong fingerprints, under any permutation of connection hints
  and any subset unplugged, every live monitor resolves to the id it was
  bound to. Output does not depend on input order (shuffle both sides). No
  two live monitors ever get the same id. Contradicting fingerprints never
  bind. Adding an indistinguishable group never changes how monitors
  outside it resolve. Every unmatched binding is reported offline, never
  dropped.
- **Derivation**: no span into an unreported peer monitor. A peer report
  that names a monitor makes the matching span appear in both machines'
  maps (the way-back pairing, tested across two `derive` calls over one
  layout). The controlled-side release fires after the settle interval and
  not before.
- **EDID identity parser**: fixtures built from real EDID bytes, B's
  U2720Q and U3225QE exported from the registry, **with the serial bytes
  replaced and the checksum recomputed**, because a public repository must
  not publish the maintainer's serials. Synthetic blocks for each pitfall
  (serial `0`, `0x01010101`, `0xFFFFFFFF`, empty or junk descriptor
  strings, an identical KVM-style EDID, an internal panel with serial 0).
  A fuzz target alongside the existing ones: arbitrary bytes never panic.
- **Privacy**: a log-content test that drives a resolution with known
  serials and asserts that neither form appears in the captured logs, the
  state file, `monitors.toml`, or encoded `MonitorTopology` bytes.
  `Debug` redaction is tested directly.
- **Compatibility**: the `MonitorTopology` and `LayoutSync` goldens are
  unchanged. `monitors.toml` bounds: oversized, overlong, unknown field,
  more than 16 records; each is set aside, never panics, and leaves the
  layout untouched.
- **Hardware** (SOAK.md, a new check beside 2.6, on B): move the dock
  between the laptop's Thunderbolt ports, swap the two monitors' cables
  on the dock, close and open the lid, reboot, undock and re-dock. After
  each, no redraw is needed and every crossing works both ways. Upgrade B
  with its current four-entry layout and confirm the ghosts are flagged.
  With A upgraded and B not, confirm A refuses to cross with a notice
  instead of stranding the user. Read
  `HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers\Configuration`
  before and after the port move to confirm, informally, that Windows
  keys its own arrangement on the EDID. The lab Mac checks whether
  `CGDisplayCreateUUIDFromDisplayID` follows the port.

## Open questions for the maintainer

1. **Where do bindings live?** Proposed: a separate worker-owned
   `~/.crossover/monitors.toml`, so `config.toml`'s schema and writers are
   untouched and a downgrade does not break the config. The alternative is
   a `[display]` section in `config.toml` at schema 3.
2. **A replacement monitor** (same model, different serial): proposed, it
   is a new screen and the editor offers to put it in the old one's place.
   Should the matcher take the old place automatically when the old
   monitor is offline and the model is unique?
3. **Ambiguous twins**: proposed, bind provisionally in OS arrangement
   order, mark them, and clear the mark when the user saves from this
   machine. Is a save an adequate confirmation, or should the editor ask
   explicitly?
4. **The controlled side releases control** when its way back disappears,
   after a settle interval of 2 s (proposed). Is the release wanted, and is
   2 s right? It partly reopens Phase 8's "inert-while-`Returning`"
   residual, which was parked until a user reported being unable to
   reclaim. This incident is that report, though from a different cause.
5. **The notice surface**: proposed now, a state-file health entry shown
   by the editor and by `crossover status`, plus the existing WARN. Should
   an OS notification be pulled forward from Phase 10 for this one case?
   That would be a recorded deviation.
6. **Pruning offline monitors**: proposed, removal is manual, with
   duplicates offered in one action. Should certain duplicates (same
   strong fingerprint) be pruned automatically, or offline monitors after
   some number of days?
7. **The peer's editor** cannot see that a monitor on the other machine is
   ambiguous or a duplicate; it can only see that it is offline. Carrying a
   per-monitor status in `MonitorTopology` would be a new `Option` byte on
   every report, and so protocol v8. Wanted now, later, or never?
8. **The readable model prefix** in derived ids (`DEL41B7~…`): it names a
   product rather than a unit, and it makes recovery by model possible. Is
   it acceptable, or should ids be fully opaque, giving up recovery after
   key loss?
