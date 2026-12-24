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
  layout`, saving it from **A's** editor (the layout's `origin` is A). The
  editor (`apps/crossover-layout/src/model.rs`) keeps a saved monitor its
  machine does not currently report, so the old two ids stayed in the
  layout as extra screens. That is what looked "wacky". B's half of the
  layout (A's config, revision 3) now holds **five** entries: the laptop
  panel (`SDC4196`, offline), the two ghosts, and the two redrawn
  monitors. Plugging the dock back into the old port would bring the
  ghosts back to life at their old places, beside the new entries for the
  same two physical monitors.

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
the evidence cannot tell monitors apart, the result is marked **weak** or
**ambiguous** and the user is shown that. A silent swap of identical
monitors without serials is **disclosed, not detected**: no software can
detect it. The **controlled machine** refuses a seam crossing it would
have no way back from (the invariant below). If the way back disappears
later, while the machine is controlled, the user is told; control is not
taken away.

Everything in this ADR that acts on identity applies only to a **drawn**
layout (`Addressing::Drawn` in `crates/crossover-core/src/crossing.rs`). An
implicit `--left` / `--right` layout is built from scaffold ids that name
no monitor (`Addressing::Implicit`), and it is untouched.

### Resolved versus unavailable

Every identity sweep has one of two outcomes, and the difference matters
throughout:

- **Resolved**: the platform answered for every live monitor. Each one
  either has an `EdidIdentity` or definitely has none.
- **Unavailable**: the platform could not answer for every live monitor.
  On Windows that happens on the lock screen and on UAC's secure desktop,
  where `QueryDisplayConfig` is denied and `monitor_layout()` already
  answers every id `None`
  (`crates/crossover-platform-windows/src/display.rs`, `monitor_layout`).
  [ADR 0024](0024-secure-desktop-input.md) drives exactly those screens.
  **A partial sweep is unavailable too.** That covers a sweep where one
  target went unanswered (`TargetIdentity::Unanswered` in
  `monitor_identity.rs`), and one whose geometry moved between the
  enumeration and the sweep (`checked_sweep` / `until_settled` gave up).
  Acting on half a desk would read the missing half as offline.

When identity is unavailable, monitors have no id, so crossing behaves as
it does today: placement degrades and geometry is untouched. **Nothing else
acts.** Only a *resolved* sweep may trigger the controlled-side refusal
below, change the offline, weak, ambiguous, or duplicate marks, raise or
clear a health entry, take over a binding for a replacement monitor, or
write a binding. A secure desktop therefore never refuses on identity
grounds, never raises a banner, and never rewrites `monitors.toml`.

### Identity evidence: what each platform reports

Each backend reports **facts**. It applies no policy. Per live monitor:

- **`connection`**: today's id, derived exactly as it is now. On Windows
  that is `canonical_monitor_id` / `adapter_target_id`, tiers and cache
  unchanged. It names the path to the monitor and is now only a hint.
- **`edid`**: an `EdidIdentity` when the platform can read one. Its fields
  are the manufacturer (the three-letter PnP id), the product code, the
  32-bit serial, the descriptor serial string (descriptor tag `0xFF`, at
  most 13 bytes), the week and year of manufacture, and whether the panel
  is **built in**.
- The rectangle, as today. The matcher uses it only as the OS's own
  arrangement order (below).

`connection` and `edid` are read **in the same sweep**, so a hint and an
identity from different moments can never be paired. Both ride
`monitor_layout()`. A live-set change invalidates both together, and until
the next sweep the affected monitors have no id. That is the existing
"unknown, never stale" rule.

**Windows** (`crossover-platform-windows`):

- **Primary: the EDID bytes in the registry**, under
  `HKLM\SYSTEM\CurrentControlSet\Enum\DISPLAY\<model>\<instance>\Device Parameters\EDID`.
  The backend reaches that key from the target's `monitorDevicePath`
  through SetupAPI (`SetupDiOpenDeviceInterfaceW` → `SetupDiOpenDevRegKey`),
  the route `panel_size_of` in `display.rs` already uses for physical size.
  The read keeps the existing cap, `MAX_EDID_BYTES` (1 KiB, enough for a
  base block and its extensions). Only the 128-byte base block is parsed.
- **Cost, and where it runs.** Today the EDID read happens only on the
  ~1 s description cadence. It is kept off the edge poll on purpose
  (`display.rs`, `panel_size_of`: "Not on any hot path"). But the identity
  sweep that `monitor_layout()` runs is on the edge-poll thread. It runs on
  every live-set change and again every `IDENTITY_MAX_AGE` (2 s,
  `monitor_identity.rs`). So **EDID evidence is cached per device path**,
  and the edge-poll thread reads EDID bytes only for a path the cache does
  not hold: a monitor that has just appeared. Three things keep the cache
  honest, because a device path alone does not prove the same monitor is
  on it:
  - **The ~1 s description sweep refreshes every entry.** It already reads
    these bytes off the hot path for the physical size, so the identity
    fields are refreshed from the same read at no extra cost. An entry
    whose bytes changed triggers a fresh resolution.
  - **A live-set change flushes the cache.** After a port change, a path
    can name a different monitor (twins exchange `UID`s).
  - **A resume from sleep flushes it too.** A machine that sleeps on one
    dock and wakes on an identical dock elsewhere can see the same device
    paths and the same geometry, so no live-set change is observed. A
    stale EDID would then give a confident wrong match.

  The 2 s refresh reuses cached evidence. The per-monitor cost of the read
  has not been measured on its own. The existing 0.31–0.52 ms figure is for
  the whole description sweep, EDID read included. Measuring the read
  alone is part of the hardware plan.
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
It remains total: bytes in, `Option` out, no panic, no allocation. A block
with a bad header or checksum yields no identity, exactly as it yields no
size today. DisplayID extension blocks are ignored.

### The EDID identity and its pitfalls

The matcher builds two keys from an `EdidIdentity`. **Both are pure
functions of that monitor's EDID.** Neither depends on which other
monitors are live.

- **Model**: two parts. The **model code** is the manufacturer and product
  code, written as 3 uppercase letters and 4 hex digits (`DEL41B7`,
  `SDC4196`). The **built-in flag** is `true`, `false`, or unknown. A live
  monitor always knows its flag. A binding synthesized from a legacy id,
  such as B's `SDC4196`, does not, because the id's text cannot say. Two
  models are **equal** when their codes are equal and their flags do not
  contradict (equal, or either unknown). They **contradict** when their
  codes differ, or when both flags are known and differ. So a built-in
  panel and an external monitor of the same make never match. A binding
  with an unknown flag learns it at its first resolution, as it learns its
  fingerprint.
- **Fingerprint**: the model plus every *usable* serial and the week and
  year. A fingerprint is **strong** when it includes a usable serial.
  Otherwise it is **weak**.

"Usable" is decided by **static filters only**, from pitfalls seen in
practice:

- **Placeholder 32-bit serials do not count**: `0`, `0x01010101`, and
  `0xFFFFFFFF`.
- **An empty descriptor serial does not count**, nor one that is all
  spaces, all one repeated character, or a run of the digits in order
  (`0123456789…`).
- **A manufacturer id with a letter outside A–Z** (a 5-bit value of 0, or
  27–31) makes the whole block yield **no EDID identity**, as if it were
  unreadable.

The rest is handled by the matcher's uniqueness rule, not by the
fingerprint:

- **Shared serials.** Two monitors can carry equal fingerprints: cheap
  panels that ship one serial for every unit, or two identical monitors
  with no serial. Equal fingerprints then fail each tier's uniqueness test,
  and the pair falls through to the connection or to the ordered tier.
- **KVM switches and adapters that rewrite the EDID** usually present a
  constant, emulated EDID. Behind one, every monitor looks like the same
  monitor, so all of them have equal fingerprints and the case above
  applies. A KVM that replays the EDID of a monitor it saw earlier can make
  a monitor look like another one. Nothing in software can detect that, and
  this design is no worse than today's, because in that case the connection
  hint is what decides.
- **One product code per input.** Many monitors, Dell's among them,
  report a different product code on each input (DisplayPort, USB-C,
  HDMI). Switching a monitor's input then changes its model. The matcher
  sees a different monitor: the old binding goes offline and a new screen
  appears. That outcome is unknown and observable, never a mis-match.
  (Unverified on B's monitors; see the hardware plan.)
- **Laptop panels** often carry serial 0 and sometimes no descriptor
  serial. They are still recognised reliably, because a machine has one
  built-in panel and the built-in flag sets it apart. With the lid closed
  the panel is absent, which is an ordinary offline monitor.

### Ids, bindings, and the key

**The id on the wire and in config does not change shape.** It is the same
`MonitorId`: 1 to `MAX_MONITOR_ID_BYTES` (64) bytes of printable ASCII
(`crates/crossover-topology/src/monitor.rs`). What changes is how an id is
**chosen** and how it is **recognised**:

- **An id already in a layout keeps its exact bytes for good.** That holds
  for a legacy connection id (`DEL41B7#4&DA1E7F2&0&UID20549`, `HASH:…`) as
  well as a new one. Recognising a monitor never rewrites its id, so
  rebinding never produces a new layout revision, a `LayoutSync`, or a
  write to the peer. One consequence: after a rebind, a legacy id's text
  may no longer describe the monitor's connection. It is a name, not a
  description.
- **A monitor that no layout names yet** is reported under a **derived
  id** of the form `<MODEL>~<32 hex>`. `MODEL` is the PnP manufacturer and
  the four hex digits of the product code, for example `DEL41B7`. The hex
  part is 128 bits of HMAC-SHA-256 over the fingerprint, keyed by this
  installation's monitor key. The id is 40 bytes. It contains `~` and never
  `#` or a `HASH:` prefix, so it cannot collide with either connection-id
  form. A monitor with no readable EDID keeps reporting its connection id,
  exactly as today.
- **When a derived id can change.** A bound id never changes. An unbound
  monitor's derived id is a pure function of its EDID and the key, so it
  changes only if the key changes or the monitor reports a different EDID
  (for example, another input, above).
- **When two live monitors would share a derived id** (equal
  fingerprints), **both** fall back to their connection ids for as long as
  the collision lasts. Connection ids are distinct, so the editor still
  sees two screens it can draw. When one twin is unplugged, the other
  returns to its derived id. **The same fallback applies when an unbound
  monitor's derived id equals any bound id** in this machine's bindings.
  That happens when a twin with the same fingerprint as a drawn monitor
  appears. These are the only cases where an unbound id depends on what
  else is live, and they are confined to monitors no layout names yet. As
  a backstop, if two live monitors ever end up with the same id anyway,
  the existing rules apply unchanged: `usable_identities`
  (`crossing.rs`) blanks every claimant, so `derive` drops both, and
  `MonitorTopology::validate` refuses a repeated id
  (`crates/crossover-protocol/src/layout.rs`). The resolver must therefore
  never emit a duplicate, and a property test pins that.
- **The model stays readable in the id on purpose.** It names a product,
  not a unit, and the peer already sees the same product through the label
  (`DELL U2720Q`). It also lets the matcher recover a desk by model alone
  if the bindings are ever lost (below). Kept by maintainer decision 8.
- **Bindings** live in a new worker-owned file,
  `~/.crossover/monitors.toml`. It has its own `version` and holds one
  record per id in **this machine's half** of the layout: the id, the
  model code and the built-in flag (each if known; see *Model* above),
  the fingerprint digest and whether it is strong (if known), the
  connection digest (if known), the OS rectangle where the
  monitor was last seen (if ever seen), an `unconfirmed` mark with the
  layout revision it was set under (below), and the **accepted list** of
  fingerprints this place accepts (tier 7). The fingerprint field holds
  the *current* one: the fingerprint that matched most recently.
  The digests are keyed HMACs. The file holds no raw serial (see
  *Privacy*) and no key.
- **The monitor key** lives in its own file, `~/.crossover/monitor.key`:
  32 random bytes from `getrandom`, generated on first use. On Unix it is
  created `0600` with `O_CREAT | O_EXCL`. That is necessary because the
  shared atomic writer (`crates/crossover-topology/src/atomic_write.rs`)
  sets no mode, so a file it creates is `0644`. On Windows the file relies
  on the ACL it inherits from the user's profile directory (the user,
  SYSTEM, and Administrators), which is the same assumption the config file
  already makes. The key protects privacy. It is not a credential (see
  *Privacy*). This location is maintainer decision 11.
- **When a binding is written.** A binding is written when the monitor is
  resolved while a layout naming its id is in force. It is updated when a
  later resolution changes its connection or its last-seen rectangle, or
  when a replacement monitor takes it over or a known unit returns (its
  current fingerprint changes, or its accepted list grows). It is
  removed when the id leaves the layout. At upgrade, bindings are
  synthesized in memory at once for every id, whether or not its monitor is
  present (see *Migration*). **Every write, the upgrade's included, waits
  for the first resolved sweep**, so an upgrade that starts at the lock
  screen writes nothing until the desktop is back. Writes happen only when
  the content changes. They share topology sync's `LAYOUT_PERSIST_INTERVAL`
  (5 s) rate bound, because a layout adopted from the peer can trigger one,
  and they go through the atomic writer.
- **This file, not `config.toml`.** `RunConfig`
  (`apps/crossover/src/config.rs`) uses `deny_unknown_fields`, so a new
  section would make a 0.5.0 binary refuse the whole config after a
  downgrade, and the section would need config schema 3. Bindings are also
  local-only facts that must survive the wholesale `[layout]` replacement
  every adoption performs (`crates/crossover-topology/src/config.rs`). A
  separate file leaves `config.toml`, its schema, and its writers as they
  are (maintainer decision 1).

### Matching: the order of precedence

The pure function `crossover_topology::identity::resolve` takes this
machine's bindings and its live evidence, both already digested. It returns
an id for every live monitor, with how the id was decided, plus every
binding that stayed offline. It runs after every resolved sweep that
changes the live set, and whenever a layout is adopted or loaded (the set
of bindings changes then), never per poll. At the caps (16 monitors per
machine) it is trivially cheap.

Two fingerprints **contradict** when both are known and they differ.
Models contradict as defined under *Model* above. A live monitor's
fingerprint contradicts a binding when it differs from the binding's
current fingerprint **and is not on its accepted list**. Contradicting
fingerprints or models never *match* at tiers 1–6: a serial that
disagrees means a different monitor. Tier 7 does not say otherwise. It
admits a different monitor to a place in the layout, by maintainer
decision, and records that it did.

**The accepted list, at tiers 1–3.** A binding's *current* fingerprint
matches at tiers 1–3 as described. Any **other** fingerprint on its
accepted list matches at the tier its strength gives (tier 2 if strong,
tier 3 if weak) **only while the model is unique on this machine**: one
live monitor with that model code, and one binding with it. The match then
makes that fingerprint current. It is logged at INFO ("a known U2720Q
returned to its place") and raises no health entry. With both units
live, the model is not unique, so the current holder keeps the place
(it still matches by its current fingerprint), and the other unit is
reported as a new screen.

**An id in the layout with no binding.** An id can enter this machine's
half after the upgrade without having been reported here:

- a newer revision adopted from the peer on first connect;
- a restored or hand-edited config;
- the losing side of a revision tie.

If its text has a legacy connection form (readable `HWID#INSTANCE` or
`HASH:`), it takes part in **tier 4 only**, and only by literal equality
with a live monitor's connection id. It never takes part in tiers 5 or 6.
That is exactly today's matching, so it opens nothing a 0.5.0 build does
not already do (T28). Once it matches, it gets a binding like any other.
Any other unbound id stays unknown and inert, as today.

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
   usable serial).
4. **Connection.** Connection hints equal, and the models do not
   contradict (equal, or either unknown). This is today's rule, kept as a
   fallback. "Either unknown" keeps `HASH:` bindings matching, since they
   carry no model.
5. **Model.** Models equal, where **at least one side has no
   fingerprint**: a legacy binding, a binding recovered after key loss, or
   a live monitor whose EDID gave only the model. With equal models and
   fingerprints on both sides, the fingerprints are either equal (already
   tried) or contradicting. This tier would have fixed the incident with
   no new data from the hardware: one live `DEL436E`, one unmatched binding
   of model `DEL436E`.
6. **Ordered (ambiguous).** In each model group, what is left unmatched on
   both sides is what no evidence can separate: twins with equal
   fingerprints that both moved, or legacy twin bindings. Live monitors are
   sorted by their current OS rectangle (left, then top). Bindings are
   sorted by their last-seen rectangle (left, then top). Bindings with no
   last-seen rectangle, which synthesized and recovered bindings start
   without, sort after those with one. Ties are broken by id. Each live
   monitor in order takes the first remaining binding whose fingerprint
   does not contradict its own. Every such pair is marked **ambiguous**.
   Any bindings left over stay offline.
7. **Replacement** (maintainer decision 2, revised 2026-12-24). A new
   monitor takes over the place of the one it replaced. A live monitor `L`
   is admitted to a binding `B` when all of these hold:
   - Both are still unmatched after tiers 1–6.
   - Their models are equal (codes equal, built-in flags not
     contradicting).
   - Both fingerprints are known, and `L`'s is not on `B`'s accepted list
     (otherwise tiers 2–3 would already have matched it).
   - **The model is unique on this machine**: `L` is the only live monitor
     with that model code, and `B` is the only binding with it. Twins,
     either live or drawn, therefore never trigger it.
   - **`L` has just appeared, and the layout is unchanged.** `L` was not
     live at the previous resolved sweep, and this machine's half of the
     layout (its set of bindings and their ids) is the same as it was then.
     Deleting or editing a layout entry, locally or by adoption from the
     peer, therefore never causes a takeover. A deletion can make a model
     unique, but the monitor left unmatched by it was already live.
     Precisely:
     - **"Was live" is judged by fingerprint**, not by connection. A
       monitor whose EDID changes in place (the same connection, a
       different unit) counts as having appeared.
     - **Across a worker restart**, the first resolved sweep after start
       counts every live monitor as just appeared. "Layout unchanged" is
       then compared against the set of ids persisted in `monitors.toml`,
       so a monitor swapped while the machine was off is admitted at boot
       when the layout has not changed meanwhile.
     - **Admission is one-shot.** If a replacement first appears in the
       same sweep as a layout change (an adoption, a save, or a layout that
       differs from `monitors.toml` at start), it is not admitted, and it
       stays a new screen until it is re-plugged. The editor's "move into
       the old place" offer (below) covers this case.
   - `B`'s accepted list has room: fewer than
     `MAX_ACCEPTED_FINGERPRINTS` (8) entries.

   A binding's accepted list is **seeded with its first fingerprint**, the
   one it learns at its first resolution. `L`'s fingerprint is then
   **added** to `B`'s accepted list and made current. Nothing is removed or
   overwritten. `L` is reported under `B`'s id, and the change is written
   at the next resolved sweep, under the usual rate bound. The takeover is
   logged at INFO with the ids, the model, and digest tags, never a serial.
   An **informational** health entry ("a replacement U2720Q took the old
   one's place") is raised, which the editor and `crossover status` show.

   **Both count as the same place.** Every unit a place has accepted keeps
   matching it while its model is unique on the machine. Consider a laptop
   that moves between two desks, each with one monitor of the same model.
   - At the office, the office unit is admitted to the home unit's place.
   - Back home, the home unit is still on the list, so it matches at tier
     2. No redraw is needed and nothing flips.
   - Moving one unit from A to B and back is harmless for the same reason.
   - With both units live at once, the model is not unique. The current
     holder keeps the place, and the other is reported as a new screen.

   **When the list is full**, no further takeover happens. The new
   monitor is reported as a new screen. A health entry says that the
   place has accepted its maximum number of monitors, and the editor
   offers to move the new screen into the old one's place, an ordinary
   layout edit the user makes. Earlier units keep matching. The same offer
   covers a replacement that missed its one-shot admission (above).

   **Ghosts never take part in tier 7.** A fingerprint-less binding has
   no current fingerprint and no accepted list. They can still capture a
   replacement at an earlier tier; see *Where this does not hold* below.
   A layout with a ghost and a redrawn entry of the same model has two
   bindings of that model, so the model is not unique.

Then:

- **Weak is a property of the match, at any tier.** A pair is marked
  **weak** when **another binding or live monitor of the same model on
  this machine has an equal fingerprint, or none**. In other words,
  something else on this desk could be this monitor. That holds whether
  the fingerprint is strong or weak, so twins that share one strong serial
  (a factory that stamps every unit alike) are marked too. After the first
  run, serial-less twins match at tier 1, because
  their bindings hold both fingerprint and connection. The mark still
  applies, because it is computed from the bindings and the live set, not
  from the tier. It is recomputed on every resolution, so it shows even
  while one twin is unplugged. The incident shows that such twins can
  exchange connections without notice. When they do, the match is wrong
  and nothing can tell. The weak mark is how the user is told in advance
  that this desk is exposed. It is **disclosure, not detection**.
- **A replacement monitor of the same model** (a new serial) takes the
  old one's place under tier 7 when the model is unique on this machine,
  the monitor has just appeared, the layout is unchanged, and the place's
  accepted list has room. Otherwise it is a new screen, reported under its
  own derived id, and the old binding stays offline.
- **An unmatched live monitor** is reported under its derived id (or its
  connection id, per the collision rule). The editor shows it as a new
  screen.
- **An unmatched binding is offline.** Its rectangle stays in the layout
  and derives no spans, as an unreported id already does.
- **Duplicates are advisory.** An offline binding whose **strong**
  fingerprint equals that of a binding resolved this time is marked a
  **duplicate** in the state file, so the editor can offer to remove it.
  The mark is recomputed on every resolution and never persisted. It
  **never blocks a match**: a desk with the same model at two sites, or a
  serial-less twin that is unplugged, is legitimate and must keep working.
  A fingerprint-less offline binding of a model that is resolved is shown
  as a *possible* duplicate, and is likewise advisory only (maintainer
  decision 12).
- **Ghost suppression rests on tier order alone.** In the incident, the
  redrawn entries take the monitors' fingerprints at their first
  resolution. On the old port, tier 2 (or tier 3) then claims each monitor
  for its redrawn entry before tier 4 could match a fingerprint-less ghost
  by its old connection. **Where this does not hold:** monitors with no
  readable EDID, and twins with equal fingerprints. In both cases tiers 2
  and 3 cannot claim them, so a ghost with the old connection can win at
  tier 4 on the old port. **A replacement unit** can also be captured by
  a fingerprint-less ghost of its model, before tier 7 is reached. At tier
  5 that happens when the ghost is the only binding without a
  contradicting fingerprint, and the unit lands at the ghost's stale
  rectangle. At tier 4 it happens if the unit lands on the ghost's old
  connection. The remedy in every case is to **remove the flagged
  ghosts** (the one-click removal of possible duplicates).
- **The result is deterministic.** It does not depend on the order in which
  the OS lists monitors or the order bindings are stored. Uniqueness makes
  tiers 1–5 and 7 independent of order, and tier 6 sorts by a total
  order.

**What "ambiguous" does, exactly.** An ambiguous pair *is* bound. The
alternative is to leave both twins unbound. That would take their drawn
rectangles out of derivation, and if one of them was the bridge to the
peer, the way back would disappear. A guess that might swap two identical
screens still leaves every drawn seam alive, so it never strands the user.
So ambiguous pairs are:

- bound in arrangement order, and their bindings are persisted with the
  `unconfirmed` mark and the layout revision in force when it was set;
- logged at WARN once per change, naming the ids and the model (never a
  serial);
- reported to the editor through the state file as ambiguous, so the
  editor can show them and offer to swap them. A swap is an ordinary layout
  edit that exchanges the two rectangles, so it needs no new channel to the
  worker;
- cleared from `unconfirmed` when a layout revision **newer than the one
  recorded with the mark**, saved from **either machine's** editor, is in
  force while the pair is live (maintainer decision 3). Saving is the user
  confirming what they see. A save from the peer's editor counts even
  though, until v8, that editor cannot show the mark (decision 7). The
  revision recorded with the mark is what stops the layout already in
  force at marking time from clearing it at once.

### The way back: the controlled machine refuses at grant

**Invariant: a machine running this build, with a drawn layout and a
resolved identity sweep, accepts a seam-crossing grant only if it has a
span back to the requesting peer at grant time.** Losing the way back
*after* the grant, while controlled, is **disclosed, not enforced**
(maintainer decision 4). Control stays where it is. The existing WARN and
the new health entry say what happened, and the both-Control escape or
the hand-back key returns the user. Phase 8's "inert-while-`Returning`"
residual therefore stays parked ([ROADMAP.md](../ROADMAP.md), Phase 8).

The controlled machine is the only party that knows its own resolution for
certain. The peer's view is only as fresh as the last `MonitorTopology` it
received, and that report cannot be withdrawn: `MonitorTopology::validate`
rejects an empty list as malformed, and `send_monitor_topology`
(`apps/crossover/src/topology_sync.rs`) sends nothing at all when there are
no nameable monitors, when enumeration fails, when there are more than 16,
or when encoding fails. So the check belongs on the controlled side.
`MonitorTopology` stays informational, as today. The controlling side does
**not** suppress spans into peer monitors its copy of the report lacks
(maintainer decision 10). That leaves the follow-up ADR 0018's 2026-12-01
amendment raised closed as "not wanted".

**What "a span back" means here.** The test uses **this machine's resolved
monitors against the peer's drawn rectangles** in the layout in force:
the adjacency `derive` computes. It **never consults the peer's
`MonitorTopology`.** Otherwise it would inherit the very staleness it
exists to work around: B would deny every request from A until A's first
report arrived, and deny again whenever A's report went missing or stale.
Three edge cases, stated so nobody has to infer them:

- **No layout is not "Drawn".** A machine with no drawn layout (seamless
  off, or an implicit `--left`/`--right` layout) never applies the
  refusal.
- **A revision mismatch costs placement, not control.** That is ADR
  0018's rule. The test uses the layout this machine holds.
- **A request that races a fresh redraw** can arrive before the new
  revision is adopted here, so it is tested against the old one. A request
  denied that way is a single transient denial. The controller's next
  crossing, after the adoption, succeeds.

**The refusal at grant.** When a `ControlRequest` arrives, the identity
sweep is resolved, the layout is drawn, and no resolved local monitor
abuts any of the requesting peer's drawn rectangles, the request is
denied. That covers no live monitor matching at all, as in the incident,
and matched monitors none of which abut the peer.

- **Where it sits among the request rules**
  (`crates/crossover-core/src/control.rs`, the request handler):
  - It comes **after the `NotPermitted` check**, which PROTOCOL.md §6.1
    places "ahead of every rule below". A peer with no input grant is
    told that first.
  - It comes **after the `AlreadyControlled` check** for a session that
    is not the holder.
  - **When the grant holder asks again**, the rule mirrors the existing
    `!injectable` branch. It drops the held grant, releases whatever
    that grant left held (`drain_releases` → `ReleaseHeld`), and then
    denies. Refusing without dropping the grant would recreate the
    2026-08-19 lockout, where both machines thought the other held
    control. Dropping it without releasing could leave a key stuck.
  - Otherwise it comes **before the outbound-state rules** (`Busy`
    while controlling or requesting) and the secure-desktop refusal, so
    that only one cause reports.
- **An explicit console transfer** (`entry: None`) is **exempt**. It is
  the only remote way onto a machine whose layout is broken, and it
  places no cursor, so it needs no seam to return through. The console
  transfer back works regardless of the layout (maintainer decision
  14).
- **The wire reason is `Busy`**, because a new variant is an enum
  extension that a 0.5.0 peer cannot decode ([PROTOCOL.md](../PROTOCOL.md)
  §2). This **departs from two ADRs, deliberately**:
  - [ADR 0021](0021-input-permissions-guard-the-controlled-machine.md)
    rejected `Busy` for a refusal that lasts, as the misleading
    diagnostic NFR-3 exists to prevent.
  - [ADR 0024](0024-secure-desktop-input.md) accepted `Busy` for
    feature/213 only because that condition *passes*: the prompt
    closes, or the machine unlocks.

  A no-way-back refusal lasts until the layout is redrawn or the
  monitors return, yet the controller tells its user "it is busy … Try
  again shortly" (`describe_notice`, `apps/crossover/src/commands.rs`).
  The maintainer accepted it until v8 (decision 9), for three reasons:
  - The refusing machine logs the real cause and raises it as a health
    entry, which its editor and `crossover status` show.
  - A **controller running this build** prints the no-way-back cause in
    place of the generic `Busy` text whenever its own health finding
    for that peer holds. Its `unreturnable_bridges` check, or the
    peer's report, already names the missing screens.
  - A dedicated reason can only arrive with a protocol bump. ADR 0024
    already defers one dedicated `DenyReason` to the next bump (v8),
    and this one joins it (maintainer decisions 7 and 9).

  The `Busy` texts that would change on acceptance are listed under
  *Consequences*.
- **The WARN and the health entry are latched.** They fire once when
  the refusal starts, per peer, and again only after the condition has
  cleared and returned. A controller retrying at the edge does not flood
  the log.
- This closes the case of a new B under a 0.5.0 A: B refuses whatever
  A's spans say. If identity is unavailable (a secure desktop), the
  request is handled exactly as today.

**The user is told** (maintainer decision 5). When a connected pair has a
drawn layout and a resolved sweep leaves either direction with no crossing
(offline bindings, a refused grant, a way back lost while controlled, a
peer reporting none of its drawn screens), the WARN is kept and a
**health entry** is added to the state file
(`~/.crossover/state/topology.json`,
`crates/crossover-topology/src/state.rs`, `TOPOLOGY_STATE_VERSION`
bumped). The editor shows it as a banner, and `crossover status` prints
it. Each names the screens and says what to do. A controller on this build
also prints the cause of a refusal (above). There is no OS notification;
that needs a tray, which stays in Phase 10.

**Where the invariant does not reach:** a controlled machine still running
0.5.0, and a controlled machine whose identity is unavailable. In both,
behaviour is today's, and the both-Control escape remains. A way back lost
during a grant is disclosed only, as above. An explicit console transfer
is outside the invariant by design: it is exempt from the refusal, and the
console transfer back does not depend on the layout.

### Privacy and security

**A monitor serial is a hardware identifier.** It identifies one physical
unit. It survives an OS reinstall and a change of owner, and it can be tied
to purchase and warranty records. Today `MonitorTopology` and `LayoutSync`
carry ids to the peer. The peer writes them into its own `config.toml` and
its logs, and users paste both into bug reports and issue threads. That is
the exposure that matters: a serial in a pasted log is published. SECURITY.md
T23 justifies what `MonitorTopology` discloses by noting that all of it is
"already written in clear to `~/.crossover/state/topology.json`" and that
none of it is secret. That argument holds for geometry, labels, and sizes.
It would not hold for raw serials. So:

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
- **The key is a privacy pepper, not a credential.** It sits in its own
  file with owner-only access (above), apart from the digests it keys, so
  `monitors.toml` can be pasted into a report without revealing it. It is
  not in `SecureStorage`, because anything that can read it as this user
  can also read the raw EDID from the registry. Losing it costs the
  bindings and nothing else (see *Migration*). Its location is maintainer
  decision 11.
- **The model code is readable** (maintainer decision 8), for the reasons
  under *Ids*.
- **The connection hint** is the readable PnP instance already on the wire
  in today's ids. In `monitors.toml` it is stored only as a digest, because
  the matcher only tests it for equality.

**Bounds** (NFR-1, CLAUDE.md):

- **On the wire, nothing new.** No field is added to `MonitorTopology` or
  `LayoutSync`. A derived id is 40 bytes, inside the existing
  `MAX_MONITOR_ID_BYTES`. The existing caps (`MAX_MONITORS_PER_MACHINE`
  16, `MAX_LAYOUT_MONITORS` 32) and the encode-and-decode validation in
  `crates/crossover-protocol/src/layout.rs` are unchanged.
- **`monitors.toml`**: at most `MAX_MONITORS_PER_MACHINE` records, one per id
  in this machine's half of the layout. The file size is checked before
  reading (a cap of 16 KiB), as the state file is. It parses strictly with
  `deny_unknown_fields`, and every field is bounded by name: ids by the
  `MonitorId` rule, the model as exactly 3 uppercase letters and 4 hex digits,
  digests as exactly 32 hex characters, rectangles by
  `LayoutRect::check_bounds`, and a binding's accepted list (tier 7) at
  most `MAX_ACCEPTED_FINGERPRINTS` (8) digests. The list only grows by
  takeover and is never trimmed: when full, takeovers stop (tier 7). A
  file that fails to parse is set aside to `monitors.toml.invalid`,
  logged, and treated as no bindings (see *Migration*). It is never parsed
  again.
- **`monitor.key`**: exactly 32 bytes. Any other length is refused and
  logged, and a new key is generated (equivalent to key loss).
- **EDID input**: the registry read is capped at `MAX_EDID_BYTES` (1 KiB),
  as today. Only the 128-byte base block is parsed, with the descriptor
  serial at most 13 bytes, as the format defines.
- **The filesystem write that network input can trigger.** A peer layout
  that names one of this machine's reported ids leads to a binding write.
  The write goes to a fixed path, is rate-bound, and records only **local**
  evidence. After the upgrade, bindings are created only for ids **this
  machine itself reported**. An id that arrives later from the peer, names
  this machine's half, and was never reported here gets no binding. It
  stays unknown and inert, as today, unless its text literally equals a
  live connection id here, which is today's matching (*An id in the layout
  with no binding*, above). **At the upgrade itself**, legacy
  synthesis binds every id in this machine's persisted half, and some of
  those ids may have been written by the peer (any layout drawn on the
  peer and adopted here). The impact is low: a trusted peer can already
  redraw this machine's half however it likes (T23). SECURITY.md gains
  threat T28 (Proposed) for this surface and for the key file, alongside
  this ADR, as [adr/README.md](README.md) requires.

### Configuration and migration

**`config.toml` does not change.** `[[layout.monitor]]` keeps `id`, the
config schema stays at 2, and no layout is rewritten.

**Upgrading in place** (first run of a build with this ADR, or any run
without `monitors.toml`): for **every** id in this machine's half of its
persisted layout, whether or not its monitor is attached, the worker
synthesizes a binding from the id itself, in memory at once. **It persists
the bindings at the first resolved sweep**, the same as every other binding
write:

- **A readable connection id** (`<HWID>#<INSTANCE>`): the connection is
  the id, and if `HWID` has the shape of a PnP model (3 uppercase letters
  and 4 hex digits) the model comes from it. There is no fingerprint and no
  last-seen rectangle yet.
- **A `HASH:` id**: connection only. The live side computes the same
  `HASH:` value from its own device path, and tier 4 accepts an unknown
  model, so it matches exactly as today.
- **A derived id** (`<MODEL>~…`, which only happens after key loss): model
  only.
- **A `\\.\DISPLAYn` id**: no binding. `stale_legacy_ids` keeps flagging
  it to be redrawn. That is the 2026-12-01 amendment's no-guessing rule,
  unchanged.

Synthesizing every id, attached or not, matters for B, whose normal state
is undocked. An upgrade that runs with every external monitor unplugged
still records their bindings at the first resolved sweep. When the dock
returns, they resolve as if the upgrade had happened with them attached.

**No regression at upgrade.** At upgrade, no binding has a fingerprint, so
tiers 1–3 cannot fire. Tier 4 is uniqueness-gated equality of connection
with non-contradicting models, and connection ids are unique on a machine.
That is the same answer as today's exact id match. So every monitor that
today's rule matches, the upgrade matches to the same id. Monitors today's
rule misses can then match at tier 5. After a monitor's first resolution,
its binding holds its fingerprint, and tiers 1–3 recognise it on any port.
**The same holds after the upgrade** for a legacy-form id that enters the
layout with no binding (an adoption, a restored config, a revision tie).
It still matches its own connection literally at tier 4, as today, so no
layout that works on 0.5.0 stops working here.

**B's five-entry half, worked through.** At upgrade, with the dock on the
new port: the two live monitors match their redrawn entries at tier 4 and
take their fingerprints. The two ghosts stay offline and show as possible
duplicates. `SDC4196` stays offline until the lid opens, and then it
matches at tier 4 (or tier 5 if its connection changed). If the dock goes
back to the old port, tier 2 claims both monitors for their redrawn
entries, because U2720Q and U3225QE have different models and Dell
monitors carry serials. The ghosts stay offline.

**Losing `monitors.toml`** (deleted, set aside as unparseable, or a new
profile with a copied `config.toml`) runs the same upgrade. Losing
`monitor.key` is handled the same way, because digests under the old key
match nothing. Legacy and derived ids both carry the model, so a desk of
distinct models recovers completely. Only twins become ambiguous until the
user confirms.

**Downgrading** to 0.5.0 ignores `monitors.toml`, and 0.5.0 matches by
connection text again. After any rebind, the text of a legacy id may no
longer describe its monitor's connection. For monitors of different models,
a stale id just fails to match, so that monitor is unknown. For same-model
twins whose connections were exchanged, the old texts may now name each
other's monitors, and **0.5.0 would swap them silently**. A
`<MODEL>~…` id is unknown to 0.5.0. So: **after a downgrade, redraw the
layout.** The release notes for the version that ships this ADR say so.

### Protocol and interop

**No protocol version bump.** No byte on the wire changes shape, and the
receiver's use of the peer's messages does not change either.
`MonitorTopology` stays informational: the controlling side does not use
it to suppress spans (maintainer decision 10), so PROTOCOL.md §6.2's
"never changes crossing behaviour on its own" stays true. The only
change of meaning is in a reported id. It becomes "the layout id this
machine resolved for the monitor" instead of "this machine's connection
name". The receiver never interprets the peer's ids beyond equality, so
the change cannot lose anything silently, and it needs no bump for the
same reason the 2026-12-01 amendment needed none. PROTOCOL.md §3.1's rule
bumps for a change of meaning only when the change would lose something
silently. v7 was such a bump: an empty image set read as "installs
nothing".

The refusal at grant is new behaviour on the wire, but it travels as an
existing verdict (`Denied(Busy)`) that every protocol-7 peer already
decodes and handles. **Queued for the next bump (v8)**, together with ADR
0024's dedicated `DenyReason` (maintainer decisions 7, 9 and 13):

- a dedicated "no way back" `DenyReason`;
- a per-monitor status (offline, weak, ambiguous, duplicate) in
  `MonitorTopology`, so the peer's editor can show it;
- an empty or "identity unavailable" `MonitorTopology`, which is
  malformed and fatal to a 0.5.0 peer today.

Interop with 0.5.0 peers (protocol 7 both ways):

- **This build on B, 0.5.0 on A.** B reports resolved ids. For an
  upgraded layout those are the layout's existing ids, so A's spans match
  as before. B refuses a grant it has no way back from, so a port change on
  B no longer strands the user on B, whatever A does.
- **This build on A, 0.5.0 on B.** B reports connection ids, as now. A
  0.5.0 B does not refuse, so A can still cross into a B that cannot
  return. That is today's behaviour, and the escape remains. A on this
  build prints the no-way-back cause from its own health finding.
- **New monitors** drawn while one side runs 0.5.0 get `<MODEL>~…` ids from
  the upgraded side. The old side treats them as opaque, as it treats every
  peer id.

Golden tests pin `MonitorTopology` and `LayoutSync` byte for byte. They do
not change, and the absence of a change is part of the test plan.

### Where the code goes

- **`crossover-platform`**: `EdidIdentity` and the `MonitorInfo` evidence
  fields (`connection`, `edid`), which replace today's `id` in meaning, and
  the shared pure EDID parser (moved from `crossover-platform-windows`).
  The trait stays tiered as ARCHITECTURE §4 describes. A sweep result
  distinguishes *resolved* from *unavailable*.
- **`crossover-platform-windows`**: the EDID read in the identity sweep,
  with evidence cached per device path, refreshed by the description
  sweep, and flushed on a live-set change and on resume;
  `outputTechnology` as built-in; the DisplayConfig model ids as the
  fallback.
- **`crossover-platform-macos`** (9.1) and the Linux backend (9.2): the
  sources above, when those backends exist.
- **`crossover-topology::identity`** (new module, pure, no new
  dependencies): the binding model and its bounds, legacy synthesis,
  `resolve` including the tier-7 takeover, and the weak, ambiguous, and
  duplicate marks. The editor
  depends on this crate ([ADR 0019](0019-layout-editor-toolkit.md)), so it
  takes no crypto. It works on digests that it receives.
- **`crossover-core`**: digesting with the monitor key; the resolver
  between `DisplayInfo` and the crossing source (live connection to
  resolved id, rebuilt after a resolved sweep or an adoption); and the
  grant refusal. All of it applies to `Addressing::Drawn` only. `hmac`
  becomes a **new direct dependency** of `crossover-core`. It is already a
  workspace dependency, and `sha2` is already a direct one.
- **`apps/crossover`**: `monitors.toml` and `monitor.key` I/O, the
  rate-bound persistence, and the health entry and its WARN in
  `topology_sync.rs`. `getrandom` becomes a **new direct dependency** of
  `apps/crossover`. It is already a workspace dependency.

No crate is created or removed. No core library is replaced.

### UI and notification consequences (scope only)

These are separate follow-ups. They are listed so the model above supports
them; this ADR does not design them:

- **Offline monitors are marked**, using the state file's binding status:
  drawn differently, and labelled with when they were last seen.
- **Removing an offline monitor** in the editor is an ordinary layout edit.
  Its binding goes with it.
- **Duplicates and possible duplicates** are offered for removal in one
  action. Pruning stays manual (maintainer decision 6).
- **Weak and ambiguous pairs** are marked, and the editor offers a swap
  (an exchange of rectangles, which is a layout edit).
- **A replaced monitor** takes the old place automatically under tier 7,
  and the editor shows the informational health entry. Where tier 7 does
  not apply (the model is not unique, or the place's accepted list is
  full, or its one-shot admission was missed), the old binding is offline
  and the new monitor is a new screen. In the last two cases the editor
  offers to move it into the old place.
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
  redraw. Ghosts would pile up and come back on the old port. A same-model
  swap would remain silent. Neither a louder warning nor this design can
  *detect* such a swap, but a warning would not even disclose that a desk
  is exposed to one, and this design's weak mark does. Rejected.
- **The EDID serial alone as the id**, the alternative the 2026-12-01
  amendment rejected. It was right to reject it on its own: twins without
  serials would collide. This design does not use it alone. The
  fingerprint is primary, the connection separates twins that stay put,
  and the order rule plus the weak and ambiguous marks cover twins that
  move. The objection holds against "the serial alone" and not against
  this design.
- **Raw EDID fields in the id or on the wire.** That would put a hardware
  serial into the peer's config and logs (see *Privacy*). It would also
  need a wire field, and therefore a protocol bump, to buy what local
  matching already provides. Rejected.
- **An unkeyed hash of the serial.** It can be brute-forced: there are
  2^32 serials for each known model. Rejected for the keyed digest.
- **The key in the bindings file.** That would put the pepper beside the
  digests it protects, in a file users may paste, and the shared writer
  would leave it `0644` on Unix. Rejected for a separate owner-only file.
- **Rewriting layout ids on a port change** (mint a new id and edit the
  layout). Every port change would cost a layout revision, a sync, and a
  write to the peer's config. A mixed pair would churn, and two machines
  rebinding at the same moment would race on revisions. Rebinding locally
  keeps the layout still. Rejected.
- **Bindings in `config.toml`.** A downgraded binary would refuse the
  config (`deny_unknown_fields`), the change would need config schema 3,
  and adoption replaces `[layout]` wholesale on every write. Rejected
  (maintainer decision 1).
- **Leaving ambiguous twins unbound** until the user decides. That is
  safe for placement, but it can delete the bridge to the peer and strand
  the user. Rejected in favour of a flagged provisional binding.
- **Duplicates that block matching.** That would protect against ghosts,
  but it would break a desk with the same model at two sites, and a desk
  with a serial-less twin unplugged. Rejected: duplicates are advisory.
- **The controlling side suppressing spans** into peer monitors the
  peer's report lacks, as enforcer or as a best-effort extra. Its view of
  the peer is a report that can be stale and cannot be withdrawn without a
  protocol change. It would refuse crossings for about a second after
  connecting, and it would make `MonitorTopology` steer crossing for the
  first time. Rejected (maintainer decision 10).
- **Releasing control when the way back disappears mid-grant** (after a
  settle interval). That would take control away from a user who is
  actively working, on evidence that may be transient. Rejected
  (maintainer decision 4): the loss is disclosed, and the both-Control
  escape or the hand-back key returns the user.
- **A replacement monitor as a new screen**, with the editor offering the
  old place. Safer in principle, but it would make every monitor swap a
  redraw. Rejected (maintainer decision 2) in favour of tier 7, which is
  limited to a model that is unique on the machine.
- **Matching by position: the OS arrangement or the drawn layout.** It is
  positional, the class of defect ADR 0018 exists to avoid. It is used
  only as the last tier, between candidates no evidence separates, and it
  is always flagged.
- **`WmiMonitorID` as the Windows source.** It carries the same data
  through WMI (COM) in the worker, more slowly. Rejected. It remains a
  cross-check for probe scripts.
- **Using the label or physical size as evidence.** ADR 0018 decided that
  both are display-only. Two same-model monitors defeat them anyway. The
  EDID model and fingerprint carry the same information, typed and
  without localisation. Rejected again.
- **A synthetic return edge** on the controlled side when it has no span
  back (cross back at the desktop edge facing the peer). It would invent a
  crossing the user never drew, which ADR 0018 forbids. Refusing the grant
  reaches the same safety at entry without inventing anything. Rejected.

## Consequences

- **A drawing survives port, dock, and cable changes** for every monitor
  with a usable serial, and for every monitor whose model is unique on its
  machine. That covers most desks, including B's. The incident would have
  needed no redraw and no user action.
- **Stranding at entry is closed where the controlled machine runs this
  build and has resolved its screens.** It refuses a seam crossing it
  cannot return from, observably. A way back lost during a grant is
  disclosed, not enforced. Elsewhere (a 0.5.0 controlled side, a secure
  desktop) behaviour is today's. The both-Control escape remains
  everywhere.
- **The controlling side's behaviour does not change.** It crosses by the
  layout as today, and `MonitorTopology` stays informational.
- **A replaced monitor keeps its place** when its model is unique on the
  machine, and every unit a place has accepted keeps matching it, so a
  laptop shared between two desks of the same model needs no redraw. The
  cost is a takeover the matcher makes on the user's behalf. It is logged
  and shown as an informational health entry, it never overwrites a
  binding, and it is bounded at 8 units per place.
- **Serial-less twins remain a limit of physics, not of software.** No OS
  can tell two identical monitors apart if they exchange ports. Crossover
  now discloses the exposure (the weak mark) instead of hiding it, and a
  swap in the editor fixes a wrong match. A silent swap itself is still
  not detected.
- **Two new local files** to own: `monitors.toml` with its bounds and
  set-aside, and `monitor.key` with its mode, plus the log-content test.
  Losing either degrades gracefully, to a recovery by model.
- **Downgrade needs a redraw**, and can swap same-model twins silently
  until the user does it.
- **The `MonitorInfo` contract changes** for every backend: evidence in
  place of a single id, and resolved versus unavailable. The Windows
  backend gains an EDID read in its identity sweep, cached per device path.
- **Docs that change on acceptance**:
  - [ADR 0018](0018-drawn-display-topology.md)'s status gains "identity
    superseded by 0027".
  - [PROTOCOL.md](../PROTOCOL.md) §6.2's id bullet, and §8's "Max monitor
    id" row, which describes the id as a connection name.
  - The `Busy` texts the refusal reuses: PROTOCOL.md §6.1's `Busy` bullet,
    the doc comment on `DenyReason::Busy` in
    `crates/crossover-protocol/src/control.rs`, and `describe_notice` in
    `apps/crossover/src/commands.rs` ("it is busy … Try again shortly"),
    which gains the no-way-back cause.
  - [ADR 0021](0021-input-permissions-guard-the-controlled-machine.md) and
    [ADR 0024](0024-secure-desktop-input.md) each gain a **dated amendment**
    recording that 0027 reuses `Busy` for a lasting refusal (see *The
    refusal at grant*). They are Accepted and so immutable; dated
    amendments are how 0018 and 0024 have been changed before.
  - [ARCHITECTURE.md](../ARCHITECTURE.md) §4's `monitor_layout()` bullet.
  - [SECURITY.md](../SECURITY.md) T23 and the new T28.
  - [SOAK.md](../SOAK.md)'s identity check.
  - The ROADMAP Phase 8 follow-ups.

  Pointers to this proposal are added now.

### Test plan

Pure and cross-platform first, on every CI OS:

- **`resolve` unit tests, one or more per tier and outcome.**
  - **The incident as a fixture:** two models, UIDs exchanged. Both resolve
    at tier 2 with their old ids, and the layout does not change.
  - **The same incident without serials:** resolves at tier 3 once
    fingerprints are held, or at tier 5 for fingerprint-less bindings.
  - **Same-model twins with serials** and exchanged connections resolve
    correctly at tier 2.
  - **Serial-less twins:** at upgrade they resolve at tier 4, and from then
    on at tier 1. They are marked weak in both cases, and still marked weak
    while one twin is unplugged. When both moved, they resolve at tier 6,
    marked ambiguous. Tier 6 never pairs contradicting fingerprints, and it
    orders bindings with no last-seen rectangle last.
  - **`HASH:` bindings** match at tier 4 with an unknown model.
  - **Tier 7, replacement:** a newly appeared monitor whose model is
    unique on the machine, with a contradicting fingerprint, is admitted to
    the offline binding. Its fingerprint is added to the accepted list and
    made current, and nothing is removed. An informational health entry is
    raised, and the INFO log carries no serial.
    - **The two-desk round trip:** home unit, office unit, home again, and
      office again. Every visit matches the same id with no redraw. The
      accepted list holds exactly two entries throughout. The home unit's
      return is a tier-2 match on the accepted list, with no health entry.
    - **Both units live:** the current holder keeps the place, and the
      other is reported under its own derived id. Unplugging the holder and
      replugging the other then matches it to the place.
    - **A deletion triggers no takeover:** with one unit live on entry Y
      and the other's entry X offline, deleting Y (locally, or by adopting
      a peer layout without it) leaves the live unit unbound. X's accepted
      list is unchanged.
    - **A full list:** with 8 entries, a ninth unit is reported as a new
      screen, the list-full health entry is raised, and all 8 earlier
      units still match.
    - **Power-off swap:** a unit swapped while the worker is stopped is
      admitted on the first resolved sweep after start, when the layout
      matches `monitors.toml`. It is not admitted when the layout changed
      meanwhile.
    - **An EDID that changes in place** on the same connection counts as
      an appearance.
    - **One-shot:** a replacement that first appears in the same sweep as
      an adoption stays a new screen, and it is admitted after a re-plug.
    - **The accepted list is seeded** with the first fingerprint.
    - **Ghost capture:** with a fingerprint-less ghost and a redrawn entry
      of the same model, a replacement unit is captured by the ghost at
      tier 5 (or at tier 4 on the ghost's old connection). Removing the
      ghost lets it be admitted after a re-plug.
    - Tier 7 never fires when the model is not unique: two live monitors
      of the model, or two bindings, including B's ghost-plus-redrawn
      pair.
    - A fingerprint-less binding never takes part.
  - **Legacy synthesis** for each id form.
  - **Key loss** (and `monitors.toml` loss) recovers by model.
  - **Derived-id collision:** both twins fall back to connection ids, and
    return to derived ids when one is unplugged.
  - **B's real five-entry half:** the ghosts stay offline and are flagged
    possible duplicates. They are not resurrected when the old connections
    come back. `SDC4196` resolves when it returns.
  - **Upgrade with every external monitor offline:** bindings are
    persisted for all ids. When the monitors are attached later, they
    resolve as in an attached upgrade.
  - **Duplicates never block** a same-model desk at a second site.
  - **An unbound legacy-form id** that enters the layout after upgrade
    (adoption, a restored config) matches its own connection at tier 4.
    It never matches at tiers 5 or 6.
  - **A derived id equal to a bound id** (a twin of a drawn monitor
    appears) falls back to the connection id.
  - **Twins sharing one strong serial** are marked weak.
  - **Built-in flag:** a synthesized binding with an unknown flag matches
    a live built-in panel of the same code and learns the flag. A known
    flag that differs contradicts.
  - **A partial sweep** (one target unanswered, or geometry moved) is
    treated as unavailable and changes nothing.
- **Property tests (`proptest`, already a dev-dependency of
  `crossover-topology`).**
  - For any desk of at most 16 monitors with distinct strong fingerprints,
    under any permutation of connection hints and any subset unplugged,
    every live monitor resolves to the id it was bound to.
  - Output does not depend on input order (shuffle both sides).
  - No two live monitors ever get the same id, derived ids included.
  - Contradicting fingerprints never bind at tiers 1–6.
  - Adding an equal-fingerprint group never changes how monitors outside
    it resolve.
  - Every unmatched binding is reported offline, never dropped.
  - The fingerprint and the derived id of a monitor do not change when
    other, distinct monitors are added or removed.
- **Derivation and control** (`crossover-core`):
  - `derive` does not consult the peer's `MonitorTopology`: the
    controlling side's spans are unchanged from today.
  - A grant request with a resolved, spanless map is denied, and one with
    an unavailable sweep is not.
  - **A grant is accepted before the peer's first `MonitorTopology`**
    arrives. The span-back test reads only local resolution and the drawn
    layout, never the peer's report.
  - The refusal comes after `NotPermitted` and `AlreadyControlled` in rule
    order.
  - **A repeated request from the grant holder** drops the grant,
    releases held input, and denies. No key stays held, and no
    double-holder state follows.
  - An explicit console transfer (`entry: None`) is not refused.
  - The WARN and the health entry fire once per episode under repeated
    requests.
  - A controller on this build shows the no-way-back cause instead of the
    generic `Busy` text while its health finding holds.
  - **A way back lost while controlled keeps control.** A resolved sweep
    that leaves no span back raises the health entry and the WARN, and it
    ends no grant.
  - **A sweep failure while controlled** raises no health entry and
    writes no binding.
  - Implicit (`--left` / `--right`) layouts are untouched by the refusal
    and by every mark.
- **EDID identity parser**:
  - Fixtures built from real EDID bytes: B's U2720Q and U3225QE exported
    from the registry, **with the serial bytes replaced and the checksum
    recomputed**, because a public repository must not publish the
    maintainer's serials.
  - Synthetic blocks for each pitfall: serial `0`, `0x01010101`,
    `0xFFFFFFFF`, empty or junk descriptor strings, a manufacturer letter
    out of range, an identical KVM-style EDID, and an internal panel with
    serial 0.
  - A fuzz target alongside the existing ones: arbitrary bytes never
    panic.
- **Privacy**:
  - A log-content test drives a resolution with known serials. It asserts
    that neither serial form appears in the captured logs, the state file,
    `monitors.toml`, or the encoded `MonitorTopology` bytes. `Debug`
    redaction is tested directly.
  - The key is not in `monitors.toml`, and on Unix `monitor.key` is
    created `0600`.
- **Compatibility**:
  - The `MonitorTopology` and `LayoutSync` goldens are unchanged.
  - `monitors.toml` bounds: oversized, overlong, an unknown field, more
    than 16 records. Each is set aside, never panics, and leaves the layout
    untouched. A `monitor.key` of the wrong length is replaced.
- **Hardware** (SOAK.md, a new check beside 2.6, on B):
  - Move the dock between the laptop's Thunderbolt ports. Swap the two
    monitors' cables on the dock. Close and open the lid, reboot, and
    undock and re-dock. After each, no redraw is needed and every crossing
    works both ways.
  - Lock B and raise a UAC prompt while A drives it. ADR 0024's driving
    still works, and no banner appears.
  - Move the dock to the other port while A drives B. Control stays on B.
    B's editor and `crossover status` show the lost way back, and the
    both-Control escape returns the user.
  - Replace one external monitor with another of the same model (or
    simulate it with a second unit) and confirm it takes the old place and
    the informational entry shows. Swap the original unit back in and
    confirm it matches the same place without a redraw.
  - Upgrade B with its current five-entry half and confirm the ghosts are
    flagged. Run the upgrade once while undocked.
  - With B upgraded and A not, break B's identity (port move with a
    legacy-only layout) and confirm that B refuses the crossing.
  - Switch a monitor's input (DisplayPort to USB-C) and record whether its
    product code changes.
  - Measure the per-monitor EDID read.
  - Sleep B on the dock, move the dock to the other port while it sleeps,
    and wake it. The evidence is refreshed (the resume flush), and nothing
    mis-matches.
  - Read `HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers\Configuration`
    before and after the port move, to confirm informally that Windows
    keys its own arrangement on the EDID.
  - On the lab Mac, check whether `CGDisplayCreateUUIDFromDisplayID`
    follows the port.

## Maintainer decisions (2026-12-23)

The maintainer answered every open question of the draft on 2026-12-23.
The Decision above already reflects each answer. The ADR stays
**Proposed** until a final review.

1. **Where bindings live:** a separate worker-owned
   `~/.crossover/monitors.toml`, as proposed. `config.toml`, its schema,
   and its writers are untouched.
2. **A replacement monitor takes the old place automatically**, not
   through an editor offer. Built as tier 7. It applies only when the
   model is unique on the machine and the old binding's fingerprint
   contradicts the new monitor's. It is logged at INFO without serials,
   and raised as an informational health entry.

   **Revised 2026-12-24 (maintainer): "Both count as the same place."**
   The first draft of tier 7 kept a blocklist of superseded fingerprints,
   so that a returning old unit counted as new. Fable's review showed that
   this breaks a laptop shared between two desks with one monitor of the
   same model each. After an office visit, the home unit is barred at
   tiers 1–6 by the contradiction and at tier 7 by the blocklist, so B has
   no edge back until a redraw. And once the list rolled past its bound,
   the place flipped back. The blocklist is replaced by its inverse, an
   accepted list. A takeover adds a fingerprint and never removes one.
   Any accepted unit matches while the model is unique, and with both
   units live the current holder keeps the place. The list is bounded at
   8; when it is full there is no further takeover, and the editor offers
   the move instead. Tier 7 also fires only for a monitor that has just
   appeared under an unchanged layout, so deleting or editing an entry can
   never cause a takeover.
3. **Ambiguous twins:** a layout save from **either** machine's editor
   clears the mark, once it produces a revision newer than the one in
   force when the mark was set. A save from the peer's editor counts even
   though, until v8, that editor cannot show the mark.
4. **No release while controlled.** The draft's mechanism 2 (giving
   control back 2 s after the way back disappears) is dropped. Control
   stays put. The WARN and the health entry disclose the loss, and the
   both-Control escape or the hand-back key returns the user. The
   invariant is stated at grant time only. Phase 8's
   "inert-while-`Returning`" residual stays parked.
5. **Notice surface:** as proposed. The state-file health entry is shown
   by the editor and `crossover status`, the WARN stays, and a controller
   on this build prints the refusal's cause. No OS notification; that
   stays in Phase 10.
6. **Pruning:** manual, with duplicates removed in one action, as
   proposed.
7. **A per-monitor status in `MonitorTopology`** is queued for the next
   protocol bump (v8). It joins ADR 0024's dedicated `DenyReason`, the "no
   way back" reason (9), and the empty or "identity unavailable" report
   (13). It is not done now.
8. **The readable model prefix** in derived ids (`DEL41B7~…`) is kept, as
   proposed.
9. **`Busy` on the wire** for the refusal, for now, as proposed. A
   dedicated reason joins the v8 queue.
10. **No controlling-side span suppression.** The draft's mechanism 3 is
    dropped. `MonitorTopology` stays informational, as today, so PROTOCOL.md
    §6.2's "never changes crossing behaviour on its own" stays true. The
    controlled-side refusal at grant stays.
11. **The monitor key** lives in `~/.crossover/monitor.key`, as proposed.
12. **A possible duplicate never blocks a match.** It is advisory, as
    proposed.
13. **"No report"** (an empty or "identity unavailable"
    `MonitorTopology`) is queued for v8, with 7.
14. **Console transfers** (`entry: None`) are exempt from the refusal, as
    proposed. With no release any more, there is nothing else to exempt
    them from.
