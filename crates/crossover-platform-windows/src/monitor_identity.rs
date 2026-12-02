//! Stable monitor identity: turning what Windows says about a display
//! *connection* into the id a drawn layout keys on (ADR 0018), and caching
//! that answer so the edge detector's hot path can afford it.
//!
//! # Why not `szDevice`
//!
//! `GetMonitorInfoW`'s `szDevice` (`\\.\DISPLAY1` and friends) names a GDI
//! *source*, and Windows numbers sources in the order it happens to attach
//! them. Close a laptop lid, dock, or undock, and the numbers are handed out
//! again: the screen that was `\\.\DISPLAY2` yesterday is `\\.\DISPLAY1`
//! today. A layout saved against those names then maps confidently onto the
//! wrong physical screens — exactly the failure ADR 0018 chose an identity
//! over an index to prevent, merely moved one layer down. It was confirmed
//! on hardware, not theorised.
//!
//! # What names the connection instead
//!
//! `DisplayConfigGetDeviceInfo`'s target-name request answers with a
//! `monitorDevicePath` — the device-interface path Device Manager knows the
//! monitor by, `\\?\DISPLAY#DELA1C3#5&1a2b3c4d&0&UID4353#{e6f07b5f-...}`.
//! Its middle two fields are the monitor's hardware id and the device instance
//! id of the connector it hangs off, and neither is an enumeration order:
//! they survive reboots, lid closes, and dock changes for as long as the
//! same monitor is on the same output. That pair, upper-cased, is the id
//! ([`canonical_monitor_id`]).
//!
//! Where that path does not parse, or would not be a valid id, the id is a
//! hash of the whole path instead — still a pure function of the
//! connection, still stable, merely unreadable. Where the OS reports no
//! monitor path at all (a remote session, some virtual machines), the
//! adapter's device path plus the target's index on that adapter is the
//! next-best name for the connection ([`adapter_target_id`]). And where
//! nothing resolves, the answer is **no id** — never the `szDevice` string,
//! because an id that silently changes meaning is precisely the defect this
//! module exists to remove.
//!
//! # The cache
//!
//! Reading those paths costs a `QueryDisplayConfig` sweep, and
//! `monitor_layout()` is polled every few milliseconds by the edge detector.
//! [`IdentityCache`] holds the `szDevice → stable id` map from the last
//! sweep together with the geometry it was read against, and answers from
//! it until the geometry changes or the answer is [`IDENTITY_MAX_AGE`] old.
//! A sweep's answer is only filed under geometry that was the same before
//! and after it ([`checked_sweep`], [`until_settled`]), and a slow sweep
//! never overwrites a faster one that started after it. All of it is pure
//! — the sweep and the enumeration are closures, the clock an argument —
//! so its rules are tested on every CI OS.
//!
//! **Deliberately not Windows-gated**, like [`crate::edid`]: everything here
//! is string-in / string-out or plain bookkeeping, and is exactly the code
//! worth exercising on every OS rather than only on the one that produces
//! the input.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use crossover_platform::MonitorRect;
use sha2::{Digest, Sha256};

/// Longest id this module will produce, in bytes.
///
/// A mirror of `crossover_topology::MAX_MONITOR_ID_BYTES`, pinned to it by a
/// test rather than imported, because a platform crate does not depend on
/// the layout model at build time — the same arrangement, for the same
/// reason, as [`crate::edid::MIN_PLAUSIBLE_MM`].
pub const MAX_ID_BYTES: usize = 64;

/// The prefix that marks an id as a digest rather than a readable path.
///
/// Distinct from anything [`canonical_monitor_id`]'s readable form can
/// produce — a readable id contains `#`, a hashed one does not — so the two
/// tiers can never collide.
pub const HASH_PREFIX: &str = "HASH:";

/// How many hex characters of the SHA-256 digest a hashed id keeps.
///
/// 32 hex characters are 128 bits: collision-free for any desk by tens of
/// orders of magnitude, and with the prefix 37 bytes, comfortably inside
/// [`MAX_ID_BYTES`].
const HASH_HEX_CHARS: usize = 32;

/// The device-interface prefix Windows puts on `monitorDevicePath`.
const INTERFACE_PREFIX: &str = r"\\?\";

/// The device class a monitor's interface path names.
const DISPLAY_CLASS: &str = "DISPLAY";

/// The stable id for a monitor whose `monitorDevicePath` is `device_path`,
/// or `None` if the path is empty.
///
/// The readable form: strip `\\?\` (any case), expect exactly
/// `DISPLAY#<hardware id>#<instance>#{<interface guid>}`, and keep
/// `<HARDWARE ID>#<INSTANCE>` upper-cased — `DELA1C3#5&1A2B3C4D&0&UID4353`.
/// The class and the GUID are dropped because they are the same for every
/// monitor and say nothing about which one this is. Upper-casing because
/// Windows does not promise the case of these strings across calls, and an
/// id must compare equal to itself.
///
/// Anything that does not fit that shape, or whose readable form would not
/// be a valid id (over [`MAX_ID_BYTES`], or not printable ASCII), becomes a
/// [`HASH_PREFIX`]ed digest of the whole upper-cased path instead. That is
/// still a deterministic function of the connection, so it is still stable;
/// it is merely not something a person can read.
#[must_use]
pub fn canonical_monitor_id(device_path: &str) -> Option<String> {
    if device_path.is_empty() {
        return None;
    }
    let readable = readable_form(device_path).filter(|id| is_valid_id(id));
    Some(readable.unwrap_or_else(|| hashed(&device_path.to_uppercase())))
}

/// The stable id for a target with no monitor path — tier 2.
///
/// A remote session's or some virtual machines' targets report an empty
/// `monitorDevicePath`, but their adapter still has a device path, and a
/// target's index on its adapter is fixed by the driver rather than by
/// attach order. Together they name the connection, if less specifically
/// than a monitor path would. Always hashed: an adapter path is long, and
/// its readable parts would not fit next to anything else.
///
/// `None` when the adapter path is empty too — nothing names the connection,
/// and an id built from the index alone would be positional.
#[must_use]
pub fn adapter_target_id(adapter_path: &str, target_id: u32) -> Option<String> {
    if adapter_path.is_empty() {
        return None;
    }
    Some(hashed(&format!(
        "{}#{target_id}",
        adapter_path.to_uppercase()
    )))
}

/// `DISPLAY#<hwid>#<instance>#{<guid>}` (prefix optional) as
/// `<HWID>#<INSTANCE>`, or `None` if `path` has any other shape.
fn readable_form(path: &str) -> Option<String> {
    let rest = strip_prefix_ignore_case(path, INTERFACE_PREFIX).unwrap_or(path);
    let mut parts = rest.split('#');
    let (class, hardware, instance, guid) =
        (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let shaped = class.eq_ignore_ascii_case(DISPLAY_CLASS)
        && !hardware.is_empty()
        && !instance.is_empty()
        && guid.len() > 2
        && guid.starts_with('{')
        && guid.ends_with('}');
    shaped.then(|| format!("{hardware}#{instance}").to_uppercase())
}

/// `text` without a leading `prefix`, compared ASCII-case-insensitively.
fn strip_prefix_ignore_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &text[prefix.len()..])
}

/// The layout model's id rule, restated: 1..=[`MAX_ID_BYTES`] bytes of
/// printable ASCII. Pinned to `crossover_topology::validate_monitor_id` by
/// a test, so the two cannot drift.
fn is_valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_BYTES
        && id
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ')
}

/// [`HASH_PREFIX`] plus the first [`HASH_HEX_CHARS`] upper-case hex
/// characters of `input`'s SHA-256.
fn hashed(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let mut id = String::with_capacity(HASH_PREFIX.len() + HASH_HEX_CHARS);
    id.push_str(HASH_PREFIX);
    for byte in digest.iter().take(HASH_HEX_CHARS / 2) {
        // Writing to a `String` cannot fail; `fmt::Write` merely says it
        // might, so the result carries nothing worth handling.
        let _ = std::fmt::Write::write_fmt(&mut id, format_args!("{byte:02X}"));
    }
    id
}

/// What one sweep learned about one target's identity.
///
/// Three outcomes rather than an `Option`, because "nothing names this
/// connection" and "the OS did not answer this time" are different facts
/// with different consequences for a source that drives several targets
/// (see [`record_identity`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TargetIdentity {
    /// The target resolved to this stable id.
    Named(String),
    /// The OS answered, and nothing it said names the connection — a
    /// **stable** property of this kind of display, the same next sweep.
    Unnamed,
    /// A request about the target **failed** — a transient event, which
    /// may go the other way next sweep.
    Unanswered,
}

/// Every source's identity as one sweep is gathering it, keyed by
/// `szDevice`. `None` marks a source [`record_identity`] has voided for the
/// sweep; [`finish_identities`] turns it into the sweep's answer.
pub type PendingIdentities = BTreeMap<String, Option<String>>;

/// Record that the source `device` drives a target whose identity is
/// `identity`.
///
/// A source can drive several targets at once (clone mode), and the model
/// has one rectangle for it, so several ids have to become one — and
/// deterministically, because an id that flipped between sweeps on
/// enumeration order would read as a different monitor. The
/// **lexicographically smallest** wins: a rule that depends only on the set
/// of connections, never on the order the OS listed them in.
///
/// That rule is only as stable as the set it is applied to, so a target
/// that was [`TargetIdentity::Unanswered`] **voids the source for the
/// whole sweep**, whatever its other targets said. Otherwise a transient
/// failure on the target that holds the smallest id would hand the source
/// another target's id for one sweep — a different monitor, as far as a
/// layout can tell — and back again on the next. No id for one sweep is an
/// observable gap; a flipped id is a confident wrong answer.
/// [`TargetIdentity::Unnamed`] does not void: it is the same every sweep,
/// so leaving it out of the set cannot make the choice flip.
pub fn record_identity(ids: &mut PendingIdentities, device: String, identity: TargetIdentity) {
    match identity {
        TargetIdentity::Unnamed => {}
        TargetIdentity::Unanswered => {
            ids.insert(device, None);
        }
        TargetIdentity::Named(id) => match ids.get_mut(&device) {
            // Voided this sweep: stays voided.
            Some(None) => {}
            Some(Some(held)) => {
                if id < *held {
                    *held = id;
                }
            }
            None => {
                ids.insert(device, Some(id));
            }
        },
    }
}

/// The sweep's `szDevice → stable id` map: every source that resolved, and
/// none that [`record_identity`] voided.
#[must_use]
pub fn finish_identities(ids: PendingIdentities) -> BTreeMap<String, String> {
    ids.into_iter()
        .filter_map(|(device, id)| Some((device, id?)))
        .collect()
}

/// How long a cached identity map is trusted with nothing else changing.
///
/// Geometry change already forces a refresh, so this covers only the case
/// geometry cannot see: a machine that sleeps on one dock and resumes on
/// another whose screens happen to have identical resolutions and
/// arrangement, so every `(szDevice, rectangle)` pair matches and every
/// physical screen behind them differs. Two seconds bounds how long such a
/// desk can be addressed by the previous dock's ids — about as long as the
/// screens themselves take to light up after resume, so no crossing a
/// person could make lands on a stale answer in practice — while costing
/// one sweep per two seconds on the hot path, which is noise beside the
/// once-a-second description sweep that also refreshes this map.
pub const IDENTITY_MAX_AGE: Duration = Duration::from_secs(2);

/// One sweep's answer: the `szDevice → stable id` map, the live geometry
/// it was read against, and when.
#[derive(Debug)]
struct Snapshot {
    /// The `(szDevice, rectangle)` set the sweep was taken against, in the
    /// enumeration's canonical order.
    geometry: Vec<(Option<String>, MonitorRect)>,
    /// The sweep's map, or `None` when the sweep failed — remembered as a
    /// failure, so a persistently failing sweep is retried at the refresh
    /// rules' cadence rather than on every poll.
    ids: Option<BTreeMap<String, String>>,
    /// When the sweep **started** — read before it, so it is a lower bound
    /// on how fresh the map is, and two snapshots compare by it honestly
    /// however long either sweep took.
    taken: Instant,
}

/// The `szDevice → stable id` map, refreshed by the rules ADR 0018's
/// identity depends on, and safe to share between the edge poll and the
/// description sweep (`Send + Sync`).
///
/// The rules, all enforced in [`IdentityCache::resolve`] and
/// [`IdentityCache::store`]:
///
/// - A full sweep **replaces** the map ([`Self::store`]) — unless the map
///   held was started later than it. The description sweep is slow (an
///   EDID read per monitor) and runs outside the lock, so a hot-path
///   refresh can land while it is still reading; a store that then
///   overwrote it would put older data back under a fresher stamp. Every
///   snapshot is stamped with when its sweep *started*, which is what makes
///   the comparison honest.
/// - A lookup against geometry that differs from the map's — a monitor
///   added, removed, resized, moved, or renumbered — **refreshes
///   synchronously before answering**. Renumbering is exactly the event
///   that makes the old map wrong, and geometry is how it is seen.
/// - A map older than the configured max age refreshes too.
/// - A refresh that fails answers `None` for every monitor. **Never** the
///   previous map: a stale id is a confident wrong answer, and `None` is an
///   observable one.
///
/// What the cache cannot check is that a sweep's map belongs to the
/// geometry it is filed under: the geometry is read first and the sweep
/// after, and the display set can change in between. That is
/// [`checked_sweep`]'s job, and the callers run every sweep through it.
#[derive(Debug)]
pub struct IdentityCache {
    /// The last sweep, if there has been one. A `Mutex` rather than a
    /// lock-free cell because a refresh must run *under* it — two threads
    /// noticing the same change should cost one sweep, not two.
    snapshot: Mutex<Option<Snapshot>>,
    /// How old a snapshot may be before it is refreshed regardless.
    max_age: Duration,
}

impl Default for IdentityCache {
    fn default() -> Self {
        Self::new(IDENTITY_MAX_AGE)
    }
}

impl IdentityCache {
    /// An empty cache that trusts a sweep for at most `max_age`.
    #[must_use]
    pub fn new(max_age: Duration) -> Self {
        Self {
            snapshot: Mutex::new(None),
            max_age,
        }
    }

    /// Replace the map with a sweep taken against `geometry`, started at
    /// `taken`, and return the ids it gives each of `geometry`'s monitors.
    ///
    /// `taken` must be read **before** the sweep ran, not after: it is what
    /// orders this snapshot against one the hot path stored meanwhile. If
    /// the held snapshot was started later than `taken`, it is kept and
    /// this one is dropped — the answer returned is still this sweep's own,
    /// which is consistent with `geometry` whatever the cache now holds.
    ///
    /// `ids` is `None` for a failed sweep, which is remembered as a failure:
    /// every monitor resolves to `None` until a later sweep succeeds.
    pub fn store(
        &self,
        geometry: &[(Option<String>, MonitorRect)],
        ids: Option<BTreeMap<String, String>>,
        taken: Instant,
    ) -> Vec<Option<String>> {
        let snapshot = Snapshot {
            geometry: geometry.to_vec(),
            ids,
            taken,
        };
        let answer = Self::answer(&snapshot, geometry);
        let mut held = self.lock();
        let superseded = held.as_ref().is_some_and(|newer| newer.taken > taken);
        if !superseded {
            *held = Some(snapshot);
        }
        answer
    }

    /// The id for each of `live`'s monitors, in order, refreshing through
    /// `sweep` first if the cached map is missing, was read against other
    /// geometry, or is older than the max age.
    ///
    /// `sweep` returns the full `szDevice → id` map, or `None` if it could
    /// not be read. It runs at most once per call, under the cache's lock.
    /// `now` is read by the caller before the call, so before the sweep;
    /// the snapshot is stamped with it — or with the held snapshot's stamp,
    /// if that is later (a store that landed while this call waited for
    /// the lock) — so a refresh that ran under the lock is never filed as
    /// older than the map it replaced.
    pub fn resolve<F>(
        &self,
        live: &[(Option<String>, MonitorRect)],
        now: Instant,
        sweep: F,
    ) -> Vec<Option<String>>
    where
        F: FnOnce() -> Option<BTreeMap<String, String>>,
    {
        let mut held = self.lock();
        let fresh = held.as_ref().is_some_and(|snapshot| {
            snapshot.geometry == live
                // A clock that went backwards makes the age unknowable, so
                // it is treated as expired rather than as brand new.
                && now
                    .checked_duration_since(snapshot.taken)
                    .is_some_and(|age| age < self.max_age)
        });
        if !fresh {
            // This sweep starts after `now` and after the held snapshot's
            // sweep started (that one finished before the lock was free),
            // so the later of the two is still a lower bound on its start.
            let taken = held
                .as_ref()
                .map_or(now, |snapshot| snapshot.taken.max(now));
            *held = Some(Snapshot {
                geometry: live.to_vec(),
                ids: sweep(),
                taken,
            });
        }
        match held.as_ref() {
            Some(snapshot) => Self::answer(snapshot, live),
            None => vec![None; live.len()],
        }
    }

    /// Each of `live`'s monitors looked up in `snapshot` by `szDevice`.
    fn answer(snapshot: &Snapshot, live: &[(Option<String>, MonitorRect)]) -> Vec<Option<String>> {
        live.iter()
            .map(|(device, _)| {
                let ids = snapshot.ids.as_ref()?;
                ids.get(device.as_deref()?).cloned()
            })
            .collect()
    }

    /// The snapshot, recovering it from a poisoned lock: the guarded value
    /// is replaced whole or not at all, so a panic elsewhere cannot have
    /// left it half-written, and an edge poll must not panic over it.
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Snapshot>> {
        self.snapshot.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The geometry enumeration as identity sees it: each monitor's `szDevice`
/// (where `GetMonitorInfoW` gave one) and its rectangle, in canonical order.
pub type Geometry = Vec<(Option<String>, MonitorRect)>;

/// How many times [`until_settled`] enumerates and sweeps against a display
/// set that keeps changing under it before giving up for this call.
///
/// Two: the second attempt catches the ordinary case — one change (a lid,
/// a dock) landing between the first attempt's enumeration and its sweep —
/// and anything still moving after that is a configuration in flux, which
/// the next poll will see settled. More would only spin while it settles.
pub const SETTLE_ATTEMPTS: usize = 2;

/// What [`checked_sweep`] made of one sweep.
#[derive(Debug, PartialEq, Eq)]
pub enum Checked<T> {
    /// The sweep ran and the geometry was the same after it: its answer
    /// belongs to the geometry it was keyed on.
    Settled(T),
    /// The sweep itself failed, for this reason.
    Failed(String),
    /// The sweep ran, but the geometry changed around it (or could not be
    /// re-read to confirm it had not), so its answer may describe another
    /// display set than the one it would be filed under.
    Moved,
}

/// Run `sweep`, then re-read the geometry with `reenumerate`, and trust the
/// sweep's answer only if the geometry is still `live`.
///
/// The ids are joined onto the geometry by `szDevice`, and `szDevice` is
/// exactly what a display change renumbers. A geometry read before the
/// sweep and a sweep taken after a renumbering would pair each rectangle
/// with **another screen's** id — the defect this module exists to remove,
/// reintroduced by a race. Reading the geometry again after the sweep
/// closes that window: if nothing changed across both reads, nothing
/// changed in between that geometry can see, and the rest is the max age's
/// job (see [`IDENTITY_MAX_AGE`]).
pub fn checked_sweep<T>(
    live: &[(Option<String>, MonitorRect)],
    sweep: impl FnOnce() -> Result<T, String>,
    reenumerate: impl FnOnce() -> Option<Geometry>,
) -> Checked<T> {
    let answer = match sweep() {
        Ok(answer) => answer,
        Err(reason) => return Checked::Failed(reason),
    };
    match reenumerate() {
        Some(after) if after == live => Checked::Settled(answer),
        _ => Checked::Moved,
    }
}

/// What one [`until_settled`] attempt reports.
#[derive(Debug, PartialEq, Eq)]
pub enum Attempt<T> {
    /// The attempt's answer stands.
    Settled(T),
    /// The geometry moved under the attempt; this is the answer to give if
    /// no attempt is left — the caller's fail-closed value, never a guess.
    Moved(T),
}

/// Enumerate the geometry and run `attempt` against it, again from a fresh
/// enumeration if the geometry moved under it, up to [`SETTLE_ATTEMPTS`]
/// times; return the geometry the final attempt ran against and its answer.
///
/// The retry starts from a **new** enumeration rather than re-sweeping
/// against the old one: once the geometry has moved, the old one is not
/// the desk any more, and an answer about it is worthless however
/// consistent.
///
/// # Errors
///
/// Whatever `enumerate` fails with — no geometry, no answer.
pub fn until_settled<T, E>(
    mut enumerate: impl FnMut() -> Result<Geometry, E>,
    mut attempt: impl FnMut(&[(Option<String>, MonitorRect)]) -> Attempt<T>,
) -> Result<(Geometry, T), E> {
    let mut tries = 1;
    loop {
        let live = enumerate()?;
        match attempt(&live) {
            Attempt::Settled(answer) => return Ok((live, answer)),
            Attempt::Moved(answer) if tries >= SETTLE_ATTEMPTS => return Ok((live, answer)),
            Attempt::Moved(_) => tries += 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::collections::BTreeMap;
    use std::time::{Duration, Instant};

    use crossover_platform::MonitorRect;
    use crossover_topology::{MAX_MONITOR_ID_BYTES, validate_monitor_id};

    use super::{
        Attempt, Checked, HASH_PREFIX, IdentityCache, MAX_ID_BYTES, PendingIdentities,
        SETTLE_ATTEMPTS, TargetIdentity, adapter_target_id, canonical_monitor_id, checked_sweep,
        finish_identities, record_identity, until_settled,
    };

    const PATH: &str =
        r"\\?\DISPLAY#DELA1C3#5&1a2b3c4d&0&UID4353#{e6f07b5f-ee97-4a90-b076-33f57bf4eaa7}";

    /// The mirror cannot drift from the layout model's own bound.
    #[test]
    fn the_id_bound_is_the_layout_models() {
        assert_eq!(MAX_ID_BYTES, MAX_MONITOR_ID_BYTES);
    }

    #[test]
    fn an_ordinary_path_canonicalises_to_its_hardware_and_instance_ids() {
        assert_eq!(
            canonical_monitor_id(PATH).as_deref(),
            Some("DELA1C3#5&1A2B3C4D&0&UID4353")
        );
    }

    /// Windows does not promise case across calls, and an id must compare
    /// equal to itself: every casing of one path is one id.
    #[test]
    fn casing_does_not_change_the_id() {
        let expected = canonical_monitor_id(PATH);
        for variant in [
            PATH.to_lowercase(),
            PATH.to_uppercase(),
            PATH.replacen("DISPLAY", "display", 1),
        ] {
            assert_eq!(canonical_monitor_id(&variant), expected, "{variant}");
        }
    }

    /// The prefix is optional; its absence does not change the connection.
    #[test]
    fn a_path_without_the_interface_prefix_is_the_same_id() {
        let bare = PATH.strip_prefix(r"\\?\").unwrap();
        assert_eq!(canonical_monitor_id(bare), canonical_monitor_id(PATH));
    }

    #[test]
    fn an_empty_path_is_no_id() {
        assert_eq!(canonical_monitor_id(""), None);
        assert_eq!(adapter_target_id("", 7), None);
    }

    /// Every shape the readable form refuses still yields an id — hashed,
    /// valid, and deterministic — never `None` and never the raw path.
    #[test]
    fn malformed_paths_hash_rather_than_vanish() {
        for path in [
            r"\\?\DISPLAY#DELA1C3#5&1a2b#",                 // no guid
            r"\\?\DISPLAY#DELA1C3#{e6f07b5f}",              // missing instance
            r"\\?\DISPLAY##5&1a2b#{e6f07b5f}",              // empty hardware id
            r"\\?\MONITOR#DELA1C3#5&1a2b#{e6f07b5f}",       // wrong class
            r"\\?\DISPLAY#DELA1C3#5&1a2b#e6f07b5f",         // guid not braced
            r"\\?\DISPLAY#DELA1C3#5&1a2b#{e6f07b5f}#extra", // too many parts
            r"\\?\",                                        // prefix only
            "not a device path at all",
        ] {
            let id = canonical_monitor_id(path).expect(path);
            assert!(id.starts_with(HASH_PREFIX), "{path} -> {id}");
            assert!(validate_monitor_id(&id).is_ok(), "{path} -> {id}");
            assert_eq!(canonical_monitor_id(path).as_deref(), Some(id.as_str()));
        }
    }

    /// A readable form that would exceed the bound is hashed, not truncated:
    /// a truncation could make two long ids equal.
    #[test]
    fn an_overlong_readable_form_hashes() {
        let long = format!(r"\\?\DISPLAY#{}#5&1a2b#{{guid}}", "A".repeat(80));
        let id = canonical_monitor_id(&long).unwrap();
        assert!(id.starts_with(HASH_PREFIX));
        assert_eq!(id.len(), HASH_PREFIX.len() + 32);
        assert!(validate_monitor_id(&id).is_ok());

        // Exactly at the bound is still readable.
        let hardware = "B".repeat(MAX_ID_BYTES - "#I".len());
        let fits = format!(r"\\?\DISPLAY#{hardware}#i#{{guid}}");
        assert_eq!(
            canonical_monitor_id(&fits).unwrap(),
            format!("{hardware}#I")
        );
    }

    /// Non-ASCII would not be a valid id, so it hashes — and the hash still
    /// depends on the non-ASCII part, so two such monitors stay distinct.
    #[test]
    fn non_ascii_paths_hash_to_distinct_valid_ids() {
        let first = canonical_monitor_id(r"\\?\DISPLAY#DÉL1#5&1#{guid}").unwrap();
        let second = canonical_monitor_id(r"\\?\DISPLAY#DÈL1#5&1#{guid}").unwrap();
        assert!(first.starts_with(HASH_PREFIX));
        assert!(validate_monitor_id(&first).is_ok());
        assert_ne!(first, second);

        let control = canonical_monitor_id("\\\\?\\DISPLAY#DEL\u{7}1#5&1#{guid}").unwrap();
        assert!(control.starts_with(HASH_PREFIX));
    }

    #[test]
    fn ids_are_deterministic_and_distinguish_connections() {
        let other = PATH.replace("UID4353", "UID4354");
        assert_eq!(canonical_monitor_id(PATH), canonical_monitor_id(PATH));
        assert_ne!(canonical_monitor_id(PATH), canonical_monitor_id(&other));

        let adapter = r"\\?\PCI#VEN_10DE&DEV_2484#4&1#{5b45201d-f2f2-4f3b-85bb-30ff1f953599}";
        let first = adapter_target_id(adapter, 1).unwrap();
        assert_eq!(
            adapter_target_id(adapter, 1).as_deref(),
            Some(first.as_str())
        );
        assert_eq!(
            adapter_target_id(&adapter.to_lowercase(), 1).as_deref(),
            Some(first.as_str())
        );
        assert_ne!(adapter_target_id(adapter, 2), Some(first.clone()));
        assert!(first.starts_with(HASH_PREFIX));
        assert!(validate_monitor_id(&first).is_ok());
    }

    /// The hash is SHA-256 of the upper-cased input, pinned to a known
    /// value, so a change of algorithm or truncation — which would re-key
    /// every saved layout — fails here rather than in the field.
    #[test]
    fn the_hash_is_pinned() {
        // SHA-256("ABC") = B5D4045C3F466FA91FE2CC6ABE79232A1A57CDF104F7A26E716E0A1E2789DF78.
        assert_eq!(
            canonical_monitor_id("abc").as_deref(),
            Some("HASH:B5D4045C3F466FA91FE2CC6ABE79232A")
        );
    }

    fn named(id: &str) -> TargetIdentity {
        TargetIdentity::Named(id.to_owned())
    }

    /// Clone mode: the smallest id wins, whatever order the targets came in.
    #[test]
    fn a_cloned_source_takes_the_smallest_id_in_any_order() {
        for order in [
            ["B#2", "A#1", "C#3"],
            ["C#3", "B#2", "A#1"],
            ["A#1", "C#3", "B#2"],
        ] {
            let mut ids = PendingIdentities::new();
            for id in order {
                record_identity(&mut ids, r"\\.\DISPLAY1".to_owned(), named(id));
            }
            record_identity(&mut ids, r"\\.\DISPLAY2".to_owned(), named("Z#9"));
            let ids = finish_identities(ids);
            assert_eq!(ids[r"\\.\DISPLAY1"], "A#1", "{order:?}");
            assert_eq!(ids[r"\\.\DISPLAY2"], "Z#9");
        }
    }

    /// Clone mode with one target failing to answer: the source has **no**
    /// id this sweep — never the id of whichever target did answer, which
    /// would be another monitor's for one sweep — wherever in the order the
    /// failure falls. Other sources are untouched.
    #[test]
    fn an_unanswered_target_voids_its_source_for_the_sweep() {
        for order in [
            [TargetIdentity::Unanswered, named("B#2"), named("C#3")],
            [named("B#2"), TargetIdentity::Unanswered, named("C#3")],
            [named("C#3"), named("B#2"), TargetIdentity::Unanswered],
        ] {
            let mut ids = PendingIdentities::new();
            for identity in order.clone() {
                record_identity(&mut ids, r"\\.\DISPLAY1".to_owned(), identity);
            }
            record_identity(&mut ids, r"\\.\DISPLAY2".to_owned(), named("Z#9"));
            let ids = finish_identities(ids);
            assert!(!ids.contains_key(r"\\.\DISPLAY1"), "{order:?}");
            assert_eq!(ids[r"\\.\DISPLAY2"], "Z#9");
        }
    }

    /// A target nothing names is the same every sweep, so it cannot make
    /// the smallest-id choice flip and does not void its source; alone, it
    /// leaves the source unnamed.
    #[test]
    fn an_unnamed_target_neither_voids_nor_names_its_source() {
        let mut ids = PendingIdentities::new();
        record_identity(&mut ids, "D1".to_owned(), TargetIdentity::Unnamed);
        record_identity(&mut ids, "D1".to_owned(), named("B#2"));
        record_identity(&mut ids, "D2".to_owned(), TargetIdentity::Unnamed);
        let ids = finish_identities(ids);
        assert_eq!(ids.get("D1").map(String::as_str), Some("B#2"));
        assert!(!ids.contains_key("D2"));
    }

    fn rect(left: i32) -> MonitorRect {
        MonitorRect {
            left,
            top: 0,
            width: 1920,
            height: 1080,
        }
    }

    fn live(devices: &[(&str, i32)]) -> Vec<(Option<String>, MonitorRect)> {
        devices
            .iter()
            .map(|&(device, left)| (Some(device.to_owned()), rect(left)))
            .collect()
    }

    fn map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|&(device, id)| (device.to_owned(), id.to_owned()))
            .collect()
    }

    /// Unchanged geometry inside the max age answers from the cache: the
    /// hot path pays for one sweep, not one per poll.
    #[test]
    fn unchanged_geometry_answers_without_sweeping() {
        let cache = IdentityCache::new(Duration::from_secs(2));
        let start = Instant::now();
        let screens = live(&[("D1", 0), ("D2", 1920)]);
        let sweeps = Cell::new(0);
        let sweep = || {
            sweeps.set(sweeps.get() + 1);
            Some(map(&[("D1", "A"), ("D2", "B")]))
        };

        for offset in [0, 10, 500, 1999] {
            let ids = cache.resolve(&screens, start + Duration::from_millis(offset), sweep);
            assert_eq!(ids, [Some("A".to_owned()), Some("B".to_owned())]);
        }
        assert_eq!(sweeps.get(), 1);
    }

    /// The renumbering case itself: the same rectangles with their
    /// `szDevice` names swapped is a different geometry set, and must be
    /// re-read before answering rather than served from the old map.
    #[test]
    fn a_renumbering_refreshes_before_answering() {
        let cache = IdentityCache::new(Duration::from_secs(2));
        let now = Instant::now();
        let before = live(&[("D1", 0), ("D2", 1920)]);
        let after = live(&[("D2", 0), ("D1", 1920)]);

        cache.resolve(&before, now, || {
            Some(map(&[("D1", "LAPTOP"), ("D2", "DELL")]))
        });
        let ids = cache.resolve(&after, now, || {
            Some(map(&[("D2", "LAPTOP"), ("D1", "DELL")]))
        });
        assert_eq!(ids, [Some("LAPTOP".to_owned()), Some("DELL".to_owned())]);
    }

    /// Geometry identical, physical screens not (resume on a different dock):
    /// only age can see it, so age forces a refresh.
    #[test]
    fn an_old_map_refreshes_even_when_geometry_is_unchanged() {
        let cache = IdentityCache::new(Duration::from_secs(2));
        let start = Instant::now();
        let screens = live(&[("D1", 0)]);
        cache.resolve(&screens, start, || Some(map(&[("D1", "HOME")])));

        let ids = cache.resolve(&screens, start + Duration::from_secs(2), || {
            Some(map(&[("D1", "OFFICE")]))
        });
        assert_eq!(ids, [Some("OFFICE".to_owned())]);
    }

    /// A failed refresh answers `None`, never the previous map's ids.
    #[test]
    fn a_failed_refresh_never_serves_stale_ids() {
        let cache = IdentityCache::new(Duration::from_secs(2));
        let now = Instant::now();
        cache.resolve(&live(&[("D1", 0)]), now, || Some(map(&[("D1", "A")])));

        let changed = live(&[("D1", 0), ("D2", 1920)]);
        assert_eq!(cache.resolve(&changed, now, || None), [None, None]);
        // And the failure is remembered, not retried every poll...
        assert_eq!(
            cache.resolve(&changed, now, || unreachable!("retried within the max age")),
            [None, None]
        );
        // ...until age or geometry says to look again.
        let later = now + Duration::from_secs(2);
        assert_eq!(
            cache.resolve(&changed, later, || Some(map(&[("D1", "A"), ("D2", "B")]))),
            [Some("A".to_owned()), Some("B".to_owned())]
        );
    }

    /// A monitor the sweep did not name, or with no `szDevice` to look up,
    /// is `None` — present in the answer, never dropped from it.
    #[test]
    fn unresolved_monitors_are_none_and_never_dropped() {
        let cache = IdentityCache::new(Duration::from_secs(2));
        let mut screens = live(&[("D1", 0), ("D2", 1920)]);
        screens.push((None, rect(3840)));
        let ids = cache.resolve(&screens, Instant::now(), || Some(map(&[("D1", "A")])));
        assert_eq!(ids, [Some("A".to_owned()), None, None]);
    }

    /// A full sweep replaces the map unconditionally, and the hot path then
    /// answers from it without sweeping again.
    #[test]
    fn a_stored_sweep_replaces_the_map() {
        let cache = IdentityCache::new(Duration::from_secs(2));
        let now = Instant::now();
        let screens = live(&[("D1", 0)]);
        cache.resolve(&screens, now, || Some(map(&[("D1", "OLD")])));

        let stored = cache.store(&screens, Some(map(&[("D1", "NEW")])), now);
        assert_eq!(stored, [Some("NEW".to_owned())]);
        let ids = cache.resolve(&screens, now, || unreachable!("the store was fresh"));
        assert_eq!(ids, [Some("NEW".to_owned())]);

        // A failed full sweep replaces it too — with no ids at all.
        assert_eq!(cache.store(&screens, None, now), [None]);
        assert_eq!(cache.resolve(&screens, now, || unreachable!()), [None]);
    }

    /// A clock that steps backwards cannot make a snapshot immortal.
    #[test]
    fn a_snapshot_from_the_future_is_treated_as_expired() {
        let cache = IdentityCache::new(Duration::from_secs(2));
        let start = Instant::now();
        let later = start + Duration::from_secs(10);
        let screens = live(&[("D1", 0)]);
        cache.resolve(&screens, later, || Some(map(&[("D1", "A")])));
        let ids = cache.resolve(&screens, start + Duration::from_secs(5), || {
            Some(map(&[("D1", "B")]))
        });
        assert_eq!(ids, [Some("B".to_owned())]);
    }

    /// The race the stamp exists for: the description sweep starts, a
    /// hot-path refresh starts later and stores first, then the slow
    /// description sweep stores. The newer map stays; the late store still
    /// answers its caller from its own sweep.
    #[test]
    fn a_slow_store_never_replaces_a_map_started_after_it() {
        let cache = IdentityCache::new(Duration::from_secs(2));
        let described_at = Instant::now();
        let refreshed_at = described_at + Duration::from_millis(5);
        let screens = live(&[("D1", 0)]);

        cache.resolve(&screens, refreshed_at, || Some(map(&[("D1", "NEW")])));
        let late = cache.store(&screens, Some(map(&[("D1", "OLD")])), described_at);
        assert_eq!(late, [Some("OLD".to_owned())]);

        let ids = cache.resolve(&screens, refreshed_at, || unreachable!("still fresh"));
        assert_eq!(ids, [Some("NEW".to_owned())]);

        // A store started later than what is held does replace it.
        let later = refreshed_at + Duration::from_millis(5);
        cache.store(&screens, Some(map(&[("D1", "NEWER")])), later);
        let ids = cache.resolve(&screens, later, || unreachable!("still fresh"));
        assert_eq!(ids, [Some("NEWER".to_owned())]);
    }

    /// A refresh that waited for the lock behind a later-stamped store is
    /// filed no older than that store, so a description sweep started in
    /// between cannot then overwrite the refresh — which read the OS last.
    #[test]
    fn a_refresh_is_never_stamped_older_than_the_map_it_replaces() {
        let cache = IdentityCache::new(Duration::from_secs(2));
        let start = Instant::now();
        let at = |millis| start + Duration::from_millis(millis);
        let before = live(&[("D1", 0)]);
        let after = live(&[("D1", 0), ("D2", 1920)]);

        cache.store(&before, Some(map(&[("D1", "A")])), at(10));
        // Read `now` at 5, got the lock after the store at 10: refreshes
        // (other geometry) and must be stamped 10, not 5.
        cache.resolve(&after, at(5), || Some(map(&[("D1", "A"), ("D2", "B")])));
        // A description sweep started at 8 is older than that refresh.
        cache.store(&before, Some(map(&[("D1", "STALE")])), at(8));
        let ids = cache.resolve(&after, at(10), || unreachable!("still fresh"));
        assert_eq!(ids, [Some("A".to_owned()), Some("B".to_owned())]);
    }

    #[test]
    fn a_sweep_is_trusted_only_if_the_geometry_held_still_around_it() {
        let screens = live(&[("D1", 0), ("D2", 1920)]);
        let renumbered = live(&[("D2", 0), ("D1", 1920)]);

        assert_eq!(
            checked_sweep(&screens, || Ok(1), || Some(screens.clone())),
            Checked::Settled(1)
        );
        // The renumbering landed between the enumeration and the sweep.
        assert_eq!(
            checked_sweep(&screens, || Ok(1), || Some(renumbered.clone())),
            Checked::Moved
        );
        // Unable to re-read is unable to confirm: not trusted either.
        assert_eq!(checked_sweep(&screens, || Ok(1), || None), Checked::Moved);
        // A failed sweep is a failure, and nothing is re-read for it.
        assert_eq!(
            checked_sweep::<u8>(
                &screens,
                || Err("denied".to_owned()),
                || unreachable!("no answer to check")
            ),
            Checked::Failed("denied".to_owned())
        );
    }

    /// One move retries from a fresh enumeration and settles; a geometry
    /// that keeps moving gives up after [`SETTLE_ATTEMPTS`] with the
    /// attempt's fail-closed answer, against the last geometry read.
    #[test]
    fn until_settled_retries_from_a_fresh_enumeration_then_gives_up() {
        let enumerations = Cell::new(0);
        let enumerate = || -> Result<_, ()> {
            enumerations.set(enumerations.get() + 1);
            Ok(live(&[("D1", enumerations.get())]))
        };

        // Settles on the second attempt, against the second enumeration.
        let (geometry, answer) = until_settled(enumerate, |screens| {
            if screens[0].1.left == 1 {
                Attempt::Moved("closed")
            } else {
                Attempt::Settled("ids")
            }
        })
        .unwrap();
        assert_eq!((geometry[0].1.left, answer), (2, "ids"));

        // Never settles: exactly SETTLE_ATTEMPTS tries, then the fallback.
        enumerations.set(0);
        let attempts = Cell::new(0);
        let (geometry, answer) = until_settled(enumerate, |_| {
            attempts.set(attempts.get() + 1);
            Attempt::Moved("closed")
        })
        .unwrap();
        assert_eq!(attempts.get(), SETTLE_ATTEMPTS);
        assert_eq!(answer, "closed");
        assert_eq!(geometry[0].1.left, i32::try_from(SETTLE_ATTEMPTS).unwrap());

        // An enumeration failure is the caller's error, not an answer.
        let failed: Result<(_, ()), _> =
            until_settled(|| Err("no desktop"), |_| unreachable!("nothing enumerated"));
        assert_eq!(failed.unwrap_err(), "no desktop");
    }

    /// The cache is shared between the edge poll and the description sweep.
    #[test]
    fn the_cache_is_send_and_sync() {
        fn shareable<T: Send + Sync>() {}
        shareable::<IdentityCache>();
    }
}
