//! Virtual-desktop geometry and cursor position (ADR 0009).
//!
//! [`WindowsDisplayInfo`] reports the **virtual desktop** — every monitor
//! as one rectangle — via `GetSystemMetrics(SM_*VIRTUALSCREEN)`, the
//! per-monitor layout via `EnumDisplayMonitors`, and the cursor via
//! `GetCursorPos`, all normalized to the desktop's top-left. The three
//! monitor queries share one `EnumDisplayMonitors` sweep and differ only in
//! how much they lay over it: `monitors()` is pure geometry, untouched by
//! anything below; `monitor_layout()` adds best-effort **stable identity**
//! (ADR 0018), so a monitor the OS declines to name is reported unnamed and
//! never dropped; and `monitor_descriptions()` adds the EDID product name
//! and the panel's physical size on top of that.
//!
//! # Identity is the display connection, not `szDevice`
//!
//! A monitor's id is derived from its `DisplayConfig` target's
//! `monitorDevicePath` — the hardware id and connector instance Device
//! Manager knows it by — and never from `GetMonitorInfoW`'s `szDevice`
//! (`\\.\DISPLAY1`). `szDevice` is an enumeration-order name: Windows hands
//! the numbers out again whenever the attached set changes (a lid closed, a
//! dock attached), and a layout keyed on it maps silently onto the wrong
//! screens. [`crate::monitor_identity`] owns the canonicalisation and its
//! fallbacks; this module fetches the paths and uses `szDevice` only as the
//! internal **join key** between the two sweeps below.
//!
//! # Two sweeps, one join key
//!
//! The paths, the product names, and the EDID route all come from a
//! **second sweep**, `QueryDisplayConfig` rather than `EnumDisplayMonitors`,
//! because it is the only Win32 route to any of them — the EDID product
//! name is usually the string Windows Settings shows, though Settings
//! synthesizes and localizes a name for a panel whose EDID carries none
//! (`friendly_name_of` says what this build does there), and the same
//! response carries the device interface path the panel's *size* is read
//! behind (`panel_size_of`, then [`crate::edid`]). The two sweeps are
//! joined by `szDevice` — the `DisplayConfig` source's `viewGdiDeviceName`
//! is the same string `GetMonitorInfoW` reports, at the same instant —
//! never by enumeration position.
//!
//! That sweep at least doubles the cost of a poll (measured figures on
//! `path_sweep`), and `monitor_layout()` **is** on the edge detector's hot
//! path for a drawn layout, so identity is cached
//! ([`crate::monitor_identity::IdentityCache`]): the ~1 s description sweep
//! rewrites the cache every time, and the hot path re-sweeps only when the
//! live `(szDevice, rectangle)` set differs from the one the cache was built
//! against, or the cache has aged out. The label and size half of the sweep
//! (a `SetupAPI` walk and a registry read per monitor) never runs on the hot
//! path at all. A failure for one monitor costs that monitor's id, caption,
//! or proportions — never the monitor, never geometry. A failure of the
//! whole `QueryDisplayConfig` sweep is answered per caller: the hot path
//! reports every id `None` (fail closed: nothing is placed by a guess),
//! while `monitor_descriptions()` returns an error, because its caller
//! keeps the last known desk on an error and would otherwise read "no ids"
//! as "no screens". Either way no other identity mechanism stands in —
//! the adapter-path fallback is reached through the same query, and
//! anything not derived from the connection is the positional id this
//! module replaced.
//!
//! # Why the geometry is shaped as it is
//!
//! The desktop bounds keep the seam *between* two monitors from being treated as the
//! crossing edge (a primary-only region put a false edge at the primary's
//! boundary, so roaming onto the second monitor triggered spurious
//! transfers); the per-monitor layout lets core map a crossing against the
//! actual monitor on the linked edge, not the mismatched-resolution
//! bounding box (ADR 0009). All reads come from this process and (with
//! per-monitor DPI awareness, R-3) are real pixels; cross-machine mapping
//! goes through the fraction in core's topology model.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use crossover_platform::{
    CursorPoint, DisplayError, DisplayInfo, MonitorDescription, MonitorInfo, MonitorRect,
    PhysicalSizeMm, Screen,
};
use windows::Win32::Devices::DeviceAndDriverInstallation::{
    DICS_FLAG_GLOBAL, DIREG_DEV, HDEVINFO, SP_DEVICE_INTERFACE_DATA, SP_DEVINFO_DATA,
    SetupDiCreateDeviceInfoList, SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo,
    SetupDiOpenDevRegKey, SetupDiOpenDeviceInterfaceW,
};
use windows::Win32::Devices::Display::{
    DISPLAYCONFIG_ADAPTER_NAME, DISPLAYCONFIG_DEVICE_INFO_GET_ADAPTER_NAME,
    DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME, DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME,
    DISPLAYCONFIG_DEVICE_INFO_HEADER, DISPLAYCONFIG_MODE_INFO,
    DISPLAYCONFIG_OUTPUT_TECHNOLOGY_INTERNAL, DISPLAYCONFIG_PATH_INFO,
    DISPLAYCONFIG_SOURCE_DEVICE_NAME, DISPLAYCONFIG_TARGET_DEVICE_NAME, DisplayConfigGetDeviceInfo,
    GetDisplayConfigBufferSizes, QDC_ONLY_ACTIVE_PATHS, QueryDisplayConfig,
};
use windows::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, LPARAM, POINT, RECT, TRUE,
};
use windows::Win32::Graphics::Gdi::{
    EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITORINFO, MONITORINFOEXW,
};
use windows::Win32::System::Registry::{HKEY, KEY_READ, RegCloseKey, RegQueryValueExW};
use windows::Win32::UI::WindowsAndMessaging::{
    GetCursorPos, GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN,
    SM_YVIRTUALSCREEN,
};
use windows::core::{BOOL, PCWSTR};

use crate::monitor_identity::{
    Attempt, Checked, IdentityCache, PendingIdentities, TargetIdentity, adapter_target_id,
    canonical_monitor_id, checked_sweep, finish_identities, record_identity, until_settled,
};

/// Win32 [`DisplayInfo`].
///
/// Geometry is always read live. Identity is **cached**, because resolving
/// it costs a `QueryDisplayConfig` sweep and `monitor_layout()` is polled on
/// the edge path: [`IdentityCache`] holds the last sweep's
/// `szDevice → stable id` map and the rules for when it must be re-read
/// (geometry change, age, failure — see its documentation). The remaining
/// fields are log-once latches. `Send + Sync`, as [`DisplayInfo`] requires:
/// the cache is `Mutex`-guarded and the latches are atomics.
#[derive(Debug, Default)]
pub struct WindowsDisplayInfo {
    /// The `szDevice → stable id` map and its refresh rules.
    identities: IdentityCache,
    /// Whether the current run of unresolved monitor ids has already been
    /// logged. An unresolved id is persistent on some machines (a session
    /// whose display configuration names nothing) and this is checked on
    /// every edge poll, so an unlatched warning would flood the log.
    identity_unresolved: AtomicBool,
    /// Whether the current run of failed label lookups has already been
    /// logged. A sweep that runs and names no monitor is a nuisance, not an
    /// error — the caller loses captions and nothing else — and this query
    /// runs once a second, so an unlatched log line would be a debug line
    /// every second for as long as the condition lasts. (A sweep that does
    /// not run at all is an error, and its caller's to log.)
    label_lookup_failed: AtomicBool,
    /// The same latch for the EDID read, kept separate because the two
    /// halves fail independently: a product name comes from
    /// `DisplayConfigGetDeviceInfo` and a panel size from `SetupAPI` plus the
    /// registry, so a machine that names every screen and measures none is
    /// an ordinary state (a VM, a remote session) and a distinct one to
    /// diagnose.
    size_lookup_failed: AtomicBool,
}

impl WindowsDisplayInfo {
    /// A new display-info provider.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Note that a label lookup failed, logging `reason` only on the first
    /// failure of a streak.
    fn note_label_failure(&self, reason: &str) {
        if !self.label_lookup_failed.swap(true, Ordering::Relaxed) {
            tracing::debug!(
                reason,
                "could not read monitor product names; the editor will caption \
                 monitors by device string until this clears"
            );
        }
    }

    /// Note that a label lookup succeeded, so the next failure logs again.
    fn note_label_success(&self) {
        self.label_lookup_failed.store(false, Ordering::Relaxed);
    }

    /// Note that a panel-size lookup failed, logging `reason` only on the
    /// first failure of a streak — as [`Self::note_label_failure`], and for
    /// the same once-a-second reason.
    fn note_size_failure(&self, reason: &str) {
        if !self.size_lookup_failed.swap(true, Ordering::Relaxed) {
            tracing::debug!(
                reason,
                "could not read monitor panel sizes; the editor will draw \
                 monitors by pixel count until this clears"
            );
        }
    }

    /// Note that a panel-size lookup succeeded, so the next failure logs
    /// again.
    fn note_size_success(&self) {
        self.size_lookup_failed.store(false, Ordering::Relaxed);
    }

    /// Pair each live monitor with the id the cache resolved for it, and
    /// log — once per streak — if any came back unresolved.
    ///
    /// `failure` is why the sweep behind `ids` failed, when it did; it is
    /// what turns "some monitor is unnamed" into something diagnosable.
    fn identified(
        &self,
        live: &[(Option<String>, MonitorRect)],
        ids: Vec<Option<String>>,
        failure: Option<&str>,
    ) -> Vec<MonitorInfo> {
        let unresolved = ids.iter().filter(|id| id.is_none()).count();
        if unresolved == 0 {
            self.identity_unresolved.store(false, Ordering::Relaxed);
        } else if !self.identity_unresolved.swap(true, Ordering::Relaxed) {
            // NFR-3: an important fact silently absent is a fact nobody can
            // diagnose. Latched, because this runs on every edge poll and
            // the condition can be permanent on a given machine.
            tracing::warn!(
                unresolved,
                monitors = live.len(),
                reason = failure.unwrap_or("the display configuration did not name it"),
                "a monitor's stable identity could not be resolved; it cannot be \
                 addressed by a drawn layout until this clears"
            );
        }
        live.iter()
            .zip(ids)
            .map(|((_, rect), id)| MonitorInfo { id, rect: *rect })
            .collect()
    }
}

/// Why a sweep's answer was not used when the display set changed around
/// it on every attempt ([`until_settled`]).
const GEOMETRY_MOVED: &str = "the display configuration changed while it was being read";

/// Every monitor the geometry enumeration reports, each with the
/// `szDevice` it was enumerated under — the join key onto the
/// `QueryDisplayConfig` sweep, and the cache's geometry key — or `None`
/// where `GetMonitorInfoW` would not say.
fn named_enumeration() -> Result<Vec<(Option<String>, MonitorRect)>, DisplayError> {
    Ok(enumerate()?
        .into_iter()
        .map(|found| (device_string(found.handle), found.rect))
        .collect())
}

/// The virtual desktop's top-left origin, subtracted from the raw cursor
/// so both live in a `0`-origin space. A monitor left of or above the
/// primary makes these negative, which is exactly why the normalization
/// is needed.
fn virtual_origin() -> (i32, i32) {
    // SAFETY: GetSystemMetrics reads cached system values; no preconditions.
    unsafe {
        (
            GetSystemMetrics(SM_XVIRTUALSCREEN),
            GetSystemMetrics(SM_YVIRTUALSCREEN),
        )
    }
}

impl DisplayInfo for WindowsDisplayInfo {
    fn desktop_bounds(&self) -> Result<Screen, DisplayError> {
        // SAFETY: GetSystemMetrics reads cached system values; it has no
        // preconditions and returns 0 for an unavailable metric.
        let (width, height) = unsafe {
            (
                GetSystemMetrics(SM_CXVIRTUALSCREEN),
                GetSystemMetrics(SM_CYVIRTUALSCREEN),
            )
        };
        // A non-positive size is "no usable desktop", not a zero-sized
        // one: fail rather than hand back a degenerate screen.
        let width = u32::try_from(width).ok().filter(|&w| w > 0);
        let height = u32::try_from(height).ok().filter(|&h| h > 0);
        match (width, height) {
            (Some(width), Some(height)) => Ok(Screen { width, height }),
            _ => Err(DisplayError::Unavailable {
                reason: "GetSystemMetrics reported no usable virtual desktop".to_owned(),
            }),
        }
    }

    fn cursor_position(&self) -> Result<CursorPoint, DisplayError> {
        // While the SYSTEM injector drives the secure desktop, this process
        // cannot read the cursor there; the injector's report stands in
        // (ADR 0024).
        match cursor_source(crate::secure_cursor::get(), || {
            crate::input::input_desktop_is_injectable()
        }) {
            CursorSource::StandIn(position) => return Ok(position),
            CursorSource::Unavailable => {
                return Err(DisplayError::Unavailable {
                    reason: "the input desktop is a secure one (a UAC prompt or the sign-in \
                             screen)"
                        .to_owned(),
                });
            }
            CursorSource::Own => {}
        }
        let mut point = POINT::default();
        // SAFETY: GetCursorPos writes the cursor position into the local
        // POINT we pass; on failure it returns an error and leaves it
        // untouched, which the `?` propagates.
        unsafe { GetCursorPos(&raw mut point) }.map_err(|e| DisplayError::Unavailable {
            reason: format!("GetCursorPos failed: {e}"),
        })?;
        let (origin_x, origin_y) = virtual_origin();
        Ok(CursorPoint {
            x: point.x - origin_x,
            y: point.y - origin_y,
        })
    }

    fn monitors(&self) -> Result<Vec<MonitorRect>, DisplayError> {
        // Geometry only: no `GetMonitorInfoW`, no allocation per monitor
        // beyond the one `Vec`. This is polled continuously by the edge
        // detector, and it must not be able to lose a monitor to an
        // identity failure — a short list moves the desktop's outer edge
        // inward and turns an interior seam into a crossing edge.
        Ok(enumerate()?.into_iter().map(|found| found.rect).collect())
    }

    fn monitor_layout(&self) -> Result<Vec<MonitorInfo>, DisplayError> {
        // Same enumeration, same order, same rectangles — identity is laid
        // over it from the cache (ADR 0018: an unknown id degrades
        // placement, never geometry). This runs on the edge poll: the cache
        // answers without a sweep unless the geometry changed or the map
        // aged out, and the sweep it then runs reads ids only, never the
        // EDID half of the descriptions.
        //
        // A sweep that **fails outright** (`QueryDisplayConfig` denied on
        // the lock screen or the secure desktop) answers every id `None`
        // here, and that is deliberate rather than an error: this is the
        // edge path, a `None` id fails closed — the monitor is not
        // addressed by the drawn layout, so no crossing is directed by a
        // guess — and the geometry, which the edge itself needs, is
        // untouched. Contrast `monitor_descriptions`, whose caller would
        // read the same answer as a desk with no screens.
        //
        // The re-enumeration after a sweep (`checked_sweep`) and the one
        // retry (`until_settled`) are what keep a display change landing
        // between the enumeration and the sweep from filing one screen's id
        // under another's rectangle.
        let (live, (ids, failure)) = until_settled(named_enumeration, |live| {
            let mut failure = None;
            let mut moved = false;
            let ids = self.identities.resolve(live, Instant::now(), || {
                match checked_sweep(
                    live,
                    || identity_sweep(live, Describe::No).map(|sweep| sweep.identities),
                    || named_enumeration().ok(),
                ) {
                    Checked::Settled(ids) => Some(ids),
                    Checked::Failed(reason) => {
                        failure = Some(reason);
                        None
                    }
                    Checked::Moved => {
                        moved = true;
                        None
                    }
                }
            });
            if moved {
                Attempt::Moved((ids, Some(GEOMETRY_MOVED.to_owned())))
            } else {
                Attempt::Settled((ids, failure))
            }
        })?;
        Ok(self.identified(&live, ids, failure.as_deref()))
    }

    fn monitor_descriptions(&self) -> Result<Vec<MonitorDescription>, DisplayError> {
        // The geometry enumeration is the spine: same monitors, same order,
        // same rectangles. One `QueryDisplayConfig` sweep supplies both the
        // stable ids — which **rewrite** the identity cache, so this ~1 s
        // cadence keeps the hot path's map current for free — and the
        // labels and sizes. Both are joined onto the enumeration by
        // `szDevice`: `viewGdiDeviceName` from a DisplayConfig source is
        // literally the string `GetMonitorInfoW` reports, which makes the
        // join exact rather than positional. The join key is carried here
        // rather than read back off `MonitorInfo::id`, because the id is no
        // longer `szDevice` and a join on it would find nothing.
        //
        // A sweep that fails **as a whole** — `QueryDisplayConfig` denied
        // on the lock screen, the secure desktop, or in some remote
        // sessions; no active path while monitors are enumerated; or a
        // display set that would not hold still across two attempts — is
        // an **error** here, not a list of unnamed monitors. The caller
        // omits a monitor with no id, so "every id `None`" would reach it as
        // a desk with no screens: an emptied state file and a zero-monitor
        // `MonitorTopology` to the peer, then the real desk again on
        // unlock. An error is its documented "nothing new to report", which
        // keeps the last known list. One monitor the sweep could not name
        // is still a `None` on a present entry, never an error.
        let (live, outcome) = until_settled(named_enumeration, |live| {
            // Read before the sweep, so the store below cannot file this
            // (slow) sweep as newer than a hot-path refresh that started
            // after it and finished first.
            let taken = Instant::now();
            match checked_sweep(
                live,
                || identity_sweep(live, Describe::Yes),
                || named_enumeration().ok(),
            ) {
                Checked::Settled(sweep) => Attempt::Settled(Ok((sweep, taken))),
                Checked::Failed(reason) => Attempt::Settled(Err((reason, Some(taken)))),
                Checked::Moved => Attempt::Moved(Err((GEOMETRY_MOVED.to_owned(), None))),
            }
        })?;
        let (sweep, taken) = match outcome {
            Ok(settled) => settled,
            Err((reason, taken)) => {
                // A sweep that failed against this geometry is remembered as
                // a failure, as the hot path's own would be (fail closed
                // until a sweep succeeds). One that never settled says
                // nothing about any geometry and is not filed at all.
                if let Some(taken) = taken {
                    self.identities.store(&live, None, taken);
                }
                return Err(DisplayError::Unavailable {
                    reason: format!("could not read the display configuration: {reason}"),
                });
            }
        };
        let descriptions = sweep.descriptions;
        let ids = self.identities.store(&live, Some(sweep.identities), taken);
        let layout = self.identified(&live, ids, None);

        let described: Vec<MonitorDescription> = layout
            .into_iter()
            .zip(&live)
            .map(|(info, (device, _))| {
                let found = device.as_ref().and_then(|device| {
                    descriptions
                        .iter()
                        .find(|(held, _)| held == device)
                        .map(|(_, description)| description)
                });
                MonitorDescription {
                    label: found.and_then(|description| description.label.clone()),
                    physical_size: found.and_then(|description| description.physical_size),
                    info,
                }
            })
            .collect();

        // Each streak flag is decided **once**, from the outcome as a whole,
        // and never reset-then-set: a success followed by a failure inside
        // one call would clear the latch and log again, which at this
        // cadence is the log-per-second the latch exists to prevent.
        //
        // NFR-3 wants every failure visible, and they are different facts:
        // the sweep would not run (the error above, which its caller logs),
        // or the sweep ran and named nothing, or it ran and measured
        // nothing. The latter two are what a broken
        // join, a wrong `header.size`, or a desk of screens the OS will not
        // describe all look like from outside, and they are otherwise
        // indistinguishable from silence. Two latches rather than one,
        // because the two halves fail independently: reading a product name
        // and reading an EDID are different calls to different subsystems,
        // and a machine where every panel is named and none is measured is
        // a real and diagnosable state.
        let nothing_at_all = |pick: fn(&MonitorDescription) -> bool| {
            !described.is_empty() && described.iter().all(pick)
        };
        let named_nothing = nothing_at_all(|description| description.label.is_none());
        let measured_nothing = nothing_at_all(|description| description.physical_size.is_none());
        if named_nothing {
            self.note_label_failure("the display configuration named no monitor at all");
        } else {
            self.note_label_success();
        }
        if measured_nothing {
            self.note_size_failure("no monitor's EDID could be read");
        } else {
            self.note_size_success();
        }

        Ok(described)
    }
}

/// How many active display paths this build will ask the OS to describe.
///
/// A real desk has a handful; `MAX_MONITORS_PER_MACHINE` upstream is 16.
/// This is two orders of magnitude of headroom over any of that, and exists
/// so an implausible count from a driver costs a comparison rather than a
/// multi-megabyte allocation — the house rule applied to a value that is
/// not network input but is still someone else's number.
const MAX_DISPLAY_CONFIG_PATHS: u32 = 1024;

/// How many display *modes* this build will let the OS describe alongside
/// those paths.
///
/// A path references at most a source mode, a target mode, and a desktop
/// image mode, so four per path is already generous; this is the path cap
/// times four. It exists for the same reason the path cap does and is
/// checked in the same place: `mode_count` is a number from a driver that
/// sizes an allocation, and "bound before allocating" does not get to skip
/// the second buffer because the first one was the interesting one. Nothing
/// here reads the modes — `QueryDisplayConfig` simply refuses to run
/// without somewhere to put them.
const MAX_DISPLAY_CONFIG_MODES: u32 = MAX_DISPLAY_CONFIG_PATHS * 4;

/// How many times to retry the size-then-query pair before giving up.
///
/// `GetDisplayConfigBufferSizes` and `QueryDisplayConfig` are two calls
/// with a window between them, and a display arriving or leaving in that
/// window makes the second one return `ERROR_INSUFFICIENT_BUFFER` — the
/// documented, expected race. Retrying re-reads the sizes; a small bound
/// keeps a display configuration changing continuously from spinning here.
const DISPLAY_CONFIG_ATTEMPTS: usize = 8;

/// What one `QueryDisplayConfig` path says *about* its monitor, as opposed
/// to where the monitor is.
///
/// Both halves are best effort and independent: a target can answer with a
/// name and no readable EDID (common — Windows names plenty of panels whose
/// EDID it will not hand back), or with an EDID and no product string.
#[derive(Default)]
struct PathDescription {
    label: Option<String>,
    physical_size: Option<PhysicalSizeMm>,
}

impl PathDescription {
    /// Nothing to say about this monitor, so nothing to record for it.
    fn is_empty(&self) -> bool {
        self.label.is_none() && self.physical_size.is_none()
    }

    /// Both halves known, so no further target on the same source could add
    /// anything and none needs to be asked.
    fn is_complete(&self) -> bool {
        self.label.is_some() && self.physical_size.is_some()
    }

    /// Take from `other` whatever this does not already have, and nothing
    /// it does. First answer wins **per field**, so an earlier target's
    /// name is never replaced by a later one's while a gap it left is still
    /// fillable.
    fn fill_from(&mut self, other: Self) {
        if self.label.is_none() {
            self.label = other.label;
        }
        if self.physical_size.is_none() {
            self.physical_size = other.physical_size;
        }
    }
}

/// Fold one target's answer into the descriptions gathered so far.
///
/// Pure, and separated from the Win32 loop below purely so it can be tested
/// against the shape that motivated it: two paths on one `szDevice` where
/// each carries a different half of the answer.
fn record_description(
    described: &mut Vec<(String, PathDescription)>,
    device: String,
    found: PathDescription,
) {
    if found.is_empty() {
        return;
    }
    match described.iter_mut().find(|(held, _)| held == &device) {
        Some((_, existing)) => existing.fill_from(found),
        None => described.push((device, found)),
    }
}

/// Whether a [`path_sweep`] reads labels and panel sizes as well as ids.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Describe {
    /// Ids only — the edge poll's refresh, which must not pay for a
    /// `SetupAPI` walk and a registry read per monitor.
    No,
    /// Ids, labels, and sizes — the ~1 s description sweep.
    Yes,
}

/// What one [`path_sweep`] learned, keyed by `szDevice`.
struct PathSweep {
    /// How many active paths the display configuration reported — what
    /// tells "the OS described no screen" apart from "the OS described
    /// screens and named none of them" (see [`identity_sweep`]).
    active_paths: usize,
    /// Each source's stable id ([`crate::monitor_identity`]); a clone
    /// source's is the smallest of its targets', and a source with any
    /// target that would not answer has none this sweep.
    identities: BTreeMap<String, String>,
    /// Each source's label and panel size; empty for [`Describe::No`].
    descriptions: Vec<(String, PathDescription)>,
}

/// Every active display path's `szDevice` paired with the stable id of the
/// connection behind it and, for [`Describe::Yes`], what Windows' own
/// display configuration says about the monitor on it.
///
/// `viewGdiDeviceName` from `DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME`
/// **is** the `szDevice` string `GetMonitorInfoW` reports, which is what
/// lets this join onto the geometry enumeration. The id and both
/// descriptive halves come out of one
/// `DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME` response: the id from its
/// `monitorDevicePath` (see [`path_identity`]), the friendly name from its
/// `monitorFriendlyDeviceName` (see [`friendly_name_of`]), and the panel
/// size from the EDID behind that same device path (see [`panel_size_of`]).
/// One response, three readings — the target is asked about exactly once
/// per path.
///
/// Best effort per path: a path whose source or target will not answer
/// contributes nothing and stops nothing (beyond voiding its source's id,
/// below). The `Err` case is reserved for a failure of the *sweep* —
/// `QueryDisplayConfig` itself refusing, which it is documented to do with
/// `ERROR_ACCESS_DENIED` when the process has no access to the desktop (the
/// lock screen, the UAC secure desktop) and in some remote sessions. That
/// failure costs **every** tier of identity at once, the adapter-path
/// fallback included, because the adapter is found through the very paths
/// the query would have returned; there is deliberately no further
/// fallback, since anything not derived from the connection is the
/// positional id this module exists to retire. What each caller makes of
/// it is its own: see `monitor_layout` and `monitor_descriptions`.
///
/// **Cost, measured** with `sweep_cost_on_this_machine` (an ignored
/// hardware test; Windows 11, one active path, mean of 200 per run, two
/// runs): the ids-only sweep ([`Describe::No`] — `QueryDisplayConfig` plus a
/// source and target name per path) took **0.07–0.10 ms**; the full
/// description sweep with its EDID read 0.31–0.52 ms; and for scale, the
/// geometry enumeration every edge poll already pays (`EnumDisplayMonitors`
/// plus a `GetMonitorInfoW` per monitor) 0.08–0.20 ms. So one hot-path
/// refresh costs about one extra ordinary poll, and the identity cache
/// exists to keep it from being paid on *every* poll rather than because
/// one is ruinous — the sweep scales with paths, and another machine's
/// driver can be slower than this one's.
///
/// # One rectangle, possibly several targets
///
/// The **id** of a cloned source is the lexicographically smallest of its
/// targets' ids ([`crate::monitor_identity::record_identity`]) — a choice
/// that depends only on which connections exist, never on the order the OS
/// lists them, so it cannot flip between sweeps. That is why every target
/// is asked even when the description is already complete, and why a
/// target whose request **fails** voids the source's id for the sweep
/// rather than letting another target's id stand in for one sweep.
///
/// For the **description**:
///
/// A source can drive several targets at once (clone mode), and the model
/// has one rectangle to describe, so the several answers have to become
/// one. They are merged **per field, first answer wins**, rather than
/// first-answer-wins for the whole description: the two halves come from
/// different places (a product name from the target request, a size from
/// the EDID behind it) and a target is perfectly capable of supplying one
/// and not the other. Letting the first target that says *anything* claim
/// the device outright would mean a clone path that could only measure the
/// panel permanently suppressed a later path that knew its name — the same
/// per-field retention policy the worker's description cache applies over
/// time, applied here across targets.
///
/// A device whose description is already complete needs no further EDID
/// read, which keeps the ordinary one-target-per-source case to exactly one
/// target query and one EDID read.
fn path_sweep(describe: Describe) -> Result<PathSweep, String> {
    let (paths, _modes) = query_display_config()?;

    let mut identities = PendingIdentities::new();
    let mut described: Vec<(String, PathDescription)> = Vec::new();
    for path in &paths {
        let Some(device) = source_device_name(path) else {
            continue;
        };
        let target = target_device_name(path);
        record_identity(
            &mut identities,
            device.clone(),
            path_identity(path, target.as_ref()),
        );
        if describe == Describe::No {
            continue;
        }
        let Some(target) = target else {
            continue;
        };
        // Nothing further to learn about this screen: skip before paying
        // for the registry read.
        if described
            .iter()
            .any(|(held, description)| held == &device && description.is_complete())
        {
            continue;
        }
        record_description(
            &mut described,
            device,
            PathDescription {
                label: friendly_name_of(&target),
                physical_size: panel_size_of(&target),
            },
        );
    }
    Ok(PathSweep {
        active_paths: paths.len(),
        identities: finish_identities(identities),
        descriptions: described,
    })
}

/// [`path_sweep`], judged as a whole against the enumeration `live` it
/// will be joined onto.
///
/// A sweep that succeeded but reported **no active path at all** while the
/// geometry enumeration sees monitors has not described this desk — it
/// would resolve every monitor to `None`, which is the same non-answer as a
/// sweep that failed, and is treated as one. (No paths with no monitors is
/// a consistent answer and stands.) One monitor the configuration does not
/// name is different: that is a fact about the monitor, and stays a `None`
/// on it.
fn identity_sweep(
    live: &[(Option<String>, MonitorRect)],
    describe: Describe,
) -> Result<PathSweep, String> {
    let sweep = path_sweep(describe)?;
    if sweep.active_paths == 0 && !live.is_empty() {
        return Err(format!(
            "the display configuration reported no active paths while {} monitor(s) \
             are enumerated",
            live.len()
        ));
    }
    Ok(sweep)
}

/// The stable id of the connection `path` drives, from its already-fetched
/// `target` answer (`None` if that request failed).
///
/// The tiers [`crate::monitor_identity`] defines, in order:
///
/// 1. The target's `monitorDevicePath`, canonicalised
///    ([`canonical_monitor_id`]) — every ordinary monitor.
/// 2. Where that path is **empty** — a remote session's screen, some
///    virtual machines' — the adapter's device path plus the target's id on
///    that adapter ([`adapter_target_id`]).
/// 3. Otherwise [`TargetIdentity::Unnamed`] — the OS answered, and nothing
///    it said names the connection.
///
/// A request that **failed** — the target request, or tier 2's adapter
/// request — is [`TargetIdentity::Unanswered`], never a fall to the next
/// tier: an empty path is a stable property of a kind of display, a failed
/// request is a transient event, and letting a transient event pick a
/// different tier would hand the same monitor a different id for one
/// sweep. And never `szDevice`, whose number is exactly what changes when
/// the display set does.
fn path_identity(
    path: &DISPLAYCONFIG_PATH_INFO,
    target: Option<&DISPLAYCONFIG_TARGET_DEVICE_NAME>,
) -> TargetIdentity {
    let Some(target) = target else {
        return TargetIdentity::Unanswered;
    };
    let id = match wide_string(&target.monitorDevicePath) {
        Some(device_path) => canonical_monitor_id(&device_path),
        None => match adapter_device_path(path) {
            Err(()) => return TargetIdentity::Unanswered,
            Ok(adapter) => {
                adapter.and_then(|adapter| adapter_target_id(&adapter, path.targetInfo.id))
            }
        },
    };
    id.map_or(TargetIdentity::Unnamed, TargetIdentity::Named)
}

/// The device path of the adapter `path`'s target hangs off
/// (`\\?\PCI#VEN_10DE&...`): `Ok(None)` where the OS answered with an empty
/// one, `Err` where the request itself failed — the distinction
/// [`path_identity`] needs between "nothing names it" and "not this time".
fn adapter_device_path(path: &DISPLAYCONFIG_PATH_INFO) -> Result<Option<String>, ()> {
    let mut request = DISPLAYCONFIG_ADAPTER_NAME {
        header: DISPLAYCONFIG_DEVICE_INFO_HEADER {
            r#type: DISPLAYCONFIG_DEVICE_INFO_GET_ADAPTER_NAME,
            size: u32::try_from(size_of::<DISPLAYCONFIG_ADAPTER_NAME>()).map_err(|_| ())?,
            adapterId: path.targetInfo.adapterId,
            // Unused by this request type, which names the adapter alone.
            id: 0,
        },
        ..Default::default()
    };
    // SAFETY: as `source_device_name` below — the documented
    // `DISPLAYCONFIG_*` calling convention, the size set from the struct
    // passed, and `request` a live local for the whole call.
    let status = unsafe { DisplayConfigGetDeviceInfo((&raw mut request).cast()) };
    if status != 0 {
        return Err(());
    }
    Ok(wide_string(&request.adapterDevicePath))
}

/// The active display paths, sized and fetched with the documented retry.
///
/// The buffer can grow *between* the two calls — a monitor plugged in at
/// exactly the wrong moment — so `ERROR_INSUFFICIENT_BUFFER` re-reads the
/// sizes rather than failing (Microsoft documents this loop).
fn query_display_config()
-> Result<(Vec<DISPLAYCONFIG_PATH_INFO>, Vec<DISPLAYCONFIG_MODE_INFO>), String> {
    for _ in 0..DISPLAY_CONFIG_ATTEMPTS {
        let mut path_count: u32 = 0;
        let mut mode_count: u32 = 0;
        // SAFETY: both out-parameters are live locals for the whole call;
        // the function only writes counts into them.
        let sized = unsafe {
            GetDisplayConfigBufferSizes(
                QDC_ONLY_ACTIVE_PATHS,
                &raw mut path_count,
                &raw mut mode_count,
            )
        };
        if sized != ERROR_SUCCESS {
            return Err(format!("GetDisplayConfigBufferSizes failed: {sized:?}"));
        }
        if path_count == 0 {
            // No active paths is a legitimate answer from the OS (a
            // headless session). Whether it is a usable one depends on what
            // the geometry enumeration sees beside it, which is
            // `identity_sweep`'s call, not this one's.
            return Ok((Vec::new(), Vec::new()));
        }
        // Bound before allocating, as everywhere else — *both* buffers, not
        // only the one whose contents we go on to read.
        if path_count > MAX_DISPLAY_CONFIG_PATHS {
            return Err(format!(
                "the display configuration claims {path_count} active paths, over the \
                 {MAX_DISPLAY_CONFIG_PATHS} this build will describe"
            ));
        }
        if mode_count > MAX_DISPLAY_CONFIG_MODES {
            return Err(format!(
                "the display configuration claims {mode_count} modes, over the \
                 {MAX_DISPLAY_CONFIG_MODES} this build will describe"
            ));
        }

        let mut paths = vec![DISPLAYCONFIG_PATH_INFO::default(); path_count as usize];
        let mut modes = vec![DISPLAYCONFIG_MODE_INFO::default(); mode_count as usize];
        // SAFETY: the two count variables hold the true element counts of
        // the two buffers we pass, both live for the whole call; the OS
        // writes at most that many elements and updates the counts with how
        // many it actually wrote. `None` declines the optional topology
        // out-parameter.
        let queried = unsafe {
            QueryDisplayConfig(
                QDC_ONLY_ACTIVE_PATHS,
                &raw mut path_count,
                paths.as_mut_ptr(),
                &raw mut mode_count,
                modes.as_mut_ptr(),
                None,
            )
        };
        if queried == ERROR_INSUFFICIENT_BUFFER {
            // The configuration changed between the two calls. Re-read.
            continue;
        }
        if queried != ERROR_SUCCESS {
            return Err(format!("QueryDisplayConfig failed: {queried:?}"));
        }
        // The OS may have written fewer elements than it sized for.
        paths.truncate(path_count as usize);
        modes.truncate(mode_count as usize);
        return Ok((paths, modes));
    }
    Err(format!(
        "the display configuration kept changing across {DISPLAY_CONFIG_ATTEMPTS} attempts"
    ))
}

/// The `szDevice` string for `path`'s source (`\\.\DISPLAY1`) — the join
/// key onto the geometry enumeration — or `None` where the OS declines to
/// answer or reports an empty name.
fn source_device_name(path: &DISPLAYCONFIG_PATH_INFO) -> Option<String> {
    let mut request = DISPLAYCONFIG_SOURCE_DEVICE_NAME {
        header: DISPLAYCONFIG_DEVICE_INFO_HEADER {
            r#type: DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME,
            size: u32::try_from(size_of::<DISPLAYCONFIG_SOURCE_DEVICE_NAME>()).ok()?,
            adapterId: path.sourceInfo.adapterId,
            id: path.sourceInfo.id,
        },
        ..Default::default()
    };
    // SAFETY: `DisplayConfigGetDeviceInfo` fills the packet behind the
    // header pointer, using the `size` we just set to know how much of it
    // there is — the documented calling convention for every
    // `DISPLAYCONFIG_*` request struct, which all begin with an embedded
    // header. `request` is a live local for the whole call.
    let status = unsafe { DisplayConfigGetDeviceInfo((&raw mut request).cast()) };
    if status != 0 {
        return None;
    }
    wide_string(&request.viewGdiDeviceName)
}

/// What this build calls a laptop's built-in panel, which has an EDID that
/// carries no product name.
///
/// Windows Settings shows a name there too, but it **synthesizes** one
/// rather than reading it off the panel — and it localizes it. We ship the
/// English constant rather than pretending to reproduce the user's locale,
/// because a caption in the wrong language is still a caption that
/// distinguishes the panel from `\\.\DISPLAY1`, which is the whole job.
/// It is valid as a [`crossover_platform`] label by construction: ASCII,
/// 16 bytes, no control or format characters.
const INTERNAL_DISPLAY_LABEL: &str = "Internal Display";

/// Everything Windows will say about `path`'s target in one response —
/// which is deliberately one call, because both the product name and the
/// device path the EDID lives behind come out of the same structure.
fn target_device_name(path: &DISPLAYCONFIG_PATH_INFO) -> Option<DISPLAYCONFIG_TARGET_DEVICE_NAME> {
    let mut request = DISPLAYCONFIG_TARGET_DEVICE_NAME {
        header: DISPLAYCONFIG_DEVICE_INFO_HEADER {
            r#type: DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME,
            size: u32::try_from(size_of::<DISPLAYCONFIG_TARGET_DEVICE_NAME>()).ok()?,
            adapterId: path.targetInfo.adapterId,
            id: path.targetInfo.id,
        },
        ..Default::default()
    };
    // SAFETY: as `source_device_name` above — same documented convention,
    // same live local, a different request type and size.
    let status = unsafe { DisplayConfigGetDeviceInfo((&raw mut request).cast()) };
    if status != 0 {
        return None;
    }
    Some(request)
}

/// The human-readable name in `target` (`DELL U2720Q`), or `None` where the
/// OS has none and no substitute worth offering.
///
/// Two sources, in order:
///
/// - `monitorFriendlyDeviceName`, the EDID product name, for anything with
///   an EDID that carries one — every ordinary external monitor.
/// - [`INTERNAL_DISPLAY_LABEL`], where that name is **empty and the output
///   technology is `INTERNAL`**. A laptop's built-in panel is the common
///   case here, and it is why this branch is not an edge case to skip: a
///   laptop is exactly the machine whose one screen most needs a caption
///   that is not `\\.\DISPLAY1`, and it is the machine that would otherwise
///   see no benefit from this feature at all.
///
/// An empty name on a *non*-internal target stays `None`: a virtual,
/// remote, or non-PnP display genuinely has no name, and inventing one
/// would caption several such screens identically — worse than the device
/// strings, which at least differ.
fn friendly_name_of(target: &DISPLAYCONFIG_TARGET_DEVICE_NAME) -> Option<String> {
    if let Some(name) = wide_string(&target.monitorFriendlyDeviceName) {
        return Some(name);
    }
    // The response's own `outputTechnology`, not the path's: this is what
    // the OS says about the target it just described.
    if target.outputTechnology == DISPLAYCONFIG_OUTPUT_TECHNOLOGY_INTERNAL {
        return Some(INTERNAL_DISPLAY_LABEL.to_owned());
    }
    None
}

/// The panel size behind `target`'s `monitorDevicePath`, or `None` if it
/// cannot be read or is not one this build believes
/// ([`crate::edid::physical_size`] states the plausibility rule).
///
/// `monitorDevicePath` is a device *interface* path — the
/// `\\?\DISPLAY#DEL41A1#...` string Device Manager knows the monitor by —
/// and it is the handle onto the monitor's own **hardware** key
/// (`...\Enum\DISPLAY\<id>\<instance>\Device Parameters`), under which
/// Windows caches the EDID it read off the cable. The hardware key, not
/// the driver one: `DIREG_DRV` opens the class/driver key, which has no
/// `EDID` value at all, so naming the wrong hive here would send a
/// debugger looking in a place the value can never be. Every step is best effort
/// and every failure is `None`, because a caption-and-proportion feature has
/// no failure worth propagating: a screen with no readable EDID draws the
/// way every screen drew before sizes existed.
///
/// **Not on any hot path.** This is a `SetupAPI` walk and a registry read per
/// monitor, on top of the `QueryDisplayConfig` sweep the product name
/// already costs — genuinely expensive, and it happens only on the ~1 s
/// topology cadence that already pays for descriptions (ADR 0018). The
/// edge poll does reach `QueryDisplayConfig` — `monitor_layout()` refreshes
/// its identity cache through it — but always with [`Describe::No`], which
/// stops before this.
fn panel_size_of(target: &DISPLAYCONFIG_TARGET_DEVICE_NAME) -> Option<PhysicalSizeMm> {
    let path = wide_string(&target.monitorDevicePath)?;
    let edid = monitor_edid(&path)?;
    crate::edid::physical_size(&edid)
}

/// Most bytes this build will read out of a monitor's cached `EDID`
/// registry value.
///
/// A conforming EDID is 128 bytes, or 256 with one extension block; the
/// standard allows 255 extensions, which would be 32 KiB. 1 KiB is generous
/// over anything real and refuses, before allocating, a value that a
/// corrupt cache or a hostile local writer could otherwise make arbitrarily
/// large — the house rule ("bound before allocating") applied to a number
/// that is not network input but is still someone else's.
///
/// Only the base block is parsed, so nothing is lost by the cap even on a
/// monitor with more extensions than fit.
const MAX_EDID_BYTES: u32 = 1024;

/// The `EDID` value Windows cached under the monitor at device interface
/// path `device_path`, or `None` if it is not there or will not read.
///
/// The route is the documented one: an empty device information list, the
/// interface opened *by path* onto it (which adds exactly that one device),
/// the device information for the single member that produces, and then the
/// device's own hardware key — `DIREG_DEV`, which is the
/// `Device Parameters` subkey where the `EDID` value lives, and not
/// `DIREG_DRV`'s driver key, which has none.
///
/// Every failure is `None` rather than an error, per [`panel_size_of`]. The
/// list is destroyed on every exit, including the early ones — a leaked
/// `HDEVINFO` on a query that runs once a second would be a handle leak
/// with a clock on it.
fn monitor_edid(device_path: &str) -> Option<Vec<u8>> {
    let path: Vec<u16> = device_path
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    // SAFETY: a null class GUID and null parent create an empty list this
    // function owns until it destroys it below.
    let devices = unsafe { SetupDiCreateDeviceInfoList(None, None) }.ok()?;
    let edid = read_edid_from(devices, &path);
    // SAFETY: `devices` is the list created above and not used after this.
    // The result is deliberately dropped: nothing can be done about a
    // failure to free a list, and it must not mask the value read.
    let _ = unsafe { SetupDiDestroyDeviceInfoList(devices) };
    edid
}

/// The body of [`monitor_edid`], split out so its every exit runs through
/// that function's single `SetupDiDestroyDeviceInfoList` rather than
/// repeating it on each `?`.
fn read_edid_from(devices: HDEVINFO, path: &[u16]) -> Option<Vec<u8>> {
    let mut interface = SP_DEVICE_INTERFACE_DATA {
        cbSize: u32::try_from(size_of::<SP_DEVICE_INTERFACE_DATA>()).ok()?,
        ..Default::default()
    };
    // SAFETY: `path` is NUL-terminated (built above), `interface` is a live
    // local whose `cbSize` is set as the API requires, and `devices` is the
    // list this call adds the named device to.
    unsafe {
        SetupDiOpenDeviceInterfaceW(devices, PCWSTR(path.as_ptr()), 0, Some(&raw mut interface))
    }
    .ok()?;

    let mut info = SP_DEVINFO_DATA {
        cbSize: u32::try_from(size_of::<SP_DEVINFO_DATA>()).ok()?,
        ..Default::default()
    };
    // Member 0 is the device the call above just added: the list started
    // empty and nothing else has been put in it.
    // SAFETY: `info` is a live local with its `cbSize` set, and `devices`
    // is the list holding that one member.
    unsafe { SetupDiEnumDeviceInfo(devices, 0, &raw mut info) }.ok()?;

    // SAFETY: `info` is the member enumerated above; the call returns a key
    // this function closes below on every path.
    let key = unsafe {
        SetupDiOpenDevRegKey(
            devices,
            &raw const info,
            DICS_FLAG_GLOBAL.0,
            0,
            DIREG_DEV,
            KEY_READ.0,
        )
    }
    .ok()?;
    let edid = read_edid_value(key);
    // SAFETY: `key` is the key opened above and not used after this.
    let _ = unsafe { RegCloseKey(key) };
    edid
}

/// The `EDID` value under an already-open monitor hardware key.
///
/// The length is asked for first and **checked before anything is
/// allocated**, so a value claiming to be enormous costs a comparison
/// rather than the allocation ([`MAX_EDID_BYTES`]).
fn read_edid_value(key: HKEY) -> Option<Vec<u8>> {
    let name: Vec<u16> = "EDID".encode_utf16().chain(std::iter::once(0)).collect();

    let mut length: u32 = 0;
    // SAFETY: a null data pointer asks only for the size, which the call
    // writes into `length`; every pointer passed is a live local.
    let sized = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(name.as_ptr()),
            None,
            None,
            None,
            Some(&raw mut length),
        )
    };
    if sized != ERROR_SUCCESS || length == 0 || length > MAX_EDID_BYTES {
        return None;
    }

    let mut buffer = vec![0u8; length as usize];
    // SAFETY: `buffer` holds exactly `length` bytes, which is what the
    // in/out `length` tells the call it may write; both are live locals for
    // the whole call.
    let read = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(name.as_ptr()),
            None,
            None,
            Some(buffer.as_mut_ptr()),
            Some(&raw mut length),
        )
    };
    if read != ERROR_SUCCESS {
        return None;
    }
    // The second call may have written fewer bytes than the first sized
    // for, if the value shrank between them.
    buffer.truncate(length as usize);
    Some(buffer)
}

/// A fixed-size `WCHAR` field as a `String`: the run of units before the
/// first NUL, trimmed, or `None` when that leaves nothing.
///
/// Trimming matters because some drivers pad the friendly name with
/// spaces, and a caption of `"DELL U2720Q   "` would look like a rendering
/// bug. Lossy decoding for the reason `device_string` gives: a name with
/// one unpaired surrogate in it is still a better caption than none, and
/// the layout model validates it before trusting it either way.
fn wide_string(units: &[u16]) -> Option<String> {
    let name: Vec<u16> = units
        .iter()
        .copied()
        .take_while(|&unit| unit != 0)
        .collect();
    if name.is_empty() {
        return None;
    }
    let text = String::from_utf16_lossy(&name).trim().to_owned();
    if text.is_empty() { None } else { Some(text) }
}

/// One monitor as the enumeration found it: the handle identity can later
/// be asked about, and the bounds every caller needs.
#[derive(Clone, Copy)]
struct FoundMonitor {
    handle: HMONITOR,
    rect: MonitorRect,
}

/// Every monitor the OS reports, normalized to the desktop origin and in a
/// canonical order.
///
/// The single enumeration behind all three monitor queries, so the geometry
/// list and the identified lists can never disagree about which monitors
/// exist — they are the same list, projected more than once.
fn enumerate() -> Result<Vec<FoundMonitor>, DisplayError> {
    let mut monitors: Vec<FoundMonitor> = Vec::new();
    // SAFETY: EnumDisplayMonitors synchronously invokes `collect_monitor`
    // once per monitor; the lparam carries a pointer to `monitors`, which
    // lives for the whole call, and the callback only pushes to it. A null
    // device context and clip rectangle enumerate all monitors.
    let ok = unsafe {
        EnumDisplayMonitors(
            None,
            None,
            Some(collect_monitor),
            LPARAM(&raw mut monitors as isize),
        )
    };
    if !ok.as_bool() || monitors.is_empty() {
        return Err(DisplayError::Unavailable {
            reason: "EnumDisplayMonitors reported no monitors".to_owned(),
        });
    }
    // EnumDisplayMonitors guarantees no order. Consumers compare
    // successive layouts for equality (the edge detector re-primes on any
    // change), so an order flap between identical layouts must not read as
    // a change — sort into a canonical order here. `sort_by_key` is
    // stable, which is what makes both projections agree monitor for
    // monitor even if two ever shared an origin.
    monitors.sort_by_key(|found| (found.rect.left, found.rect.top));
    Ok(monitors)
}

/// `EnumDisplayMonitors` callback: append each monitor's handle and its
/// bounds, normalized to the desktop origin, to the `Vec` behind `lparam`.
///
/// Nothing is skipped for want of a *name*: the name is read later, per
/// monitor, and its absence is recorded on that monitor rather than
/// deleting it from the list (ADR 0018). The one thing that can still drop
/// a monitor is a rectangle the OS reports inverted, which is not a
/// monitor.
unsafe extern "system" fn collect_monitor(
    monitor: HMONITOR,
    _hdc: HDC,
    rect: *mut RECT,
    lparam: LPARAM,
) -> BOOL {
    // SAFETY: EnumDisplayMonitors passes the exact lparam we handed it — a
    // live `*mut Vec<FoundMonitor>` borrowed only for this synchronous call.
    let monitors = unsafe { &mut *(lparam.0 as *mut Vec<FoundMonitor>) };
    // SAFETY: `rect` is the valid, aligned monitor rectangle the OS
    // provides; we only read it.
    let rect = unsafe { *rect };
    let (origin_x, origin_y) = virtual_origin();
    if let (Ok(width), Ok(height)) = (
        u32::try_from(rect.right - rect.left),
        u32::try_from(rect.bottom - rect.top),
    ) {
        monitors.push(FoundMonitor {
            handle: monitor,
            rect: MonitorRect {
                left: rect.left - origin_x,
                top: rect.top - origin_y,
                width,
                height,
            },
        });
    }
    TRUE // keep enumerating
}

/// The `szDevice` name `GetMonitorInfoW` reports for `monitor` —
/// `\\.\DISPLAY1` and friends — or `None` if it cannot be read.
///
/// **A join key, never an identity.** It is how a monitor in the geometry
/// enumeration is matched to its path in the `QueryDisplayConfig` sweep,
/// which is valid because both name the source as it is numbered *now*; it
/// is not what a layout addresses, because Windows renumbers it whenever the
/// attached display set changes (see the module documentation).
///
/// `szDevice` is a `WCHAR[CCHDEVICENAME]` that the OS NUL-terminates, so
/// the name is the run of units before the first NUL; a full field with no
/// terminator is taken whole rather than trusted to have one.
fn device_string(monitor: HMONITOR) -> Option<String> {
    let mut info = MONITORINFOEXW::default();
    info.monitorInfo.cbSize = u32::try_from(size_of::<MONITORINFOEXW>()).ok()?;
    // SAFETY: `GetMonitorInfoW` fills the structure behind the pointer,
    // whose size it takes from the `cbSize` we just set. The cast to
    // `MONITORINFO` is the documented calling convention for the EX form:
    // the struct begins with an embedded `MONITORINFO`, and the larger
    // `cbSize` is what tells the OS the device-name tail is there. `info`
    // is a live local for the whole call.
    let ok = unsafe { GetMonitorInfoW(monitor, (&raw mut info).cast::<MONITORINFO>()) };
    if !ok.as_bool() {
        return None;
    }
    let name: Vec<u16> = info
        .szDevice
        .iter()
        .copied()
        .take_while(|&unit| unit != 0)
        .collect();
    if name.is_empty() {
        return None;
    }
    // Lossy rather than fallible: a device string is ASCII in practice,
    // and it is only ever compared with `viewGdiDeviceName` decoded the
    // same way, so a lossy decode still joins consistently.
    Some(String::from_utf16_lossy(&name))
}

/// The virtual desktop's top-left origin in absolute screen coordinates,
/// so a normalized [`CursorPoint`] can be turned back into the absolute
/// coordinates `SetCursorPos` expects. Shared with the injector.
#[must_use]
pub fn desktop_origin() -> (i32, i32) {
    virtual_origin()
}

/// Where the cursor position comes from.
#[derive(Debug, PartialEq, Eq)]
enum CursorSource {
    /// The SYSTEM injector's report, while it drives the secure desktop.
    StandIn(CursorPoint),
    /// This process's own reading of the user's desktop.
    Own,
    /// A secure desktop this process cannot see: no reading at all, so
    /// edge detection on a controlling machine whose own UAC prompt is up
    /// starts no crossing it could not capture input for.
    Unavailable,
}

fn cursor_source(
    stand_in: Option<CursorPoint>,
    desktop_is_ours: impl FnOnce() -> bool,
) -> CursorSource {
    match stand_in {
        Some(position) => CursorSource::StandIn(position),
        None if desktop_is_ours() => CursorSource::Own,
        None => CursorSource::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_cursor_is_unreadable_on_a_secure_desktop_nobody_stands_in_for() {
        use super::{CursorSource, cursor_source};
        use crossover_platform::CursorPoint;
        let p = CursorPoint { x: 10, y: 20 };
        assert_eq!(cursor_source(Some(p), || false), CursorSource::StandIn(p));
        assert_eq!(
            cursor_source(Some(p), || panic!("checked the desktop despite a stand-in")),
            CursorSource::StandIn(p)
        );
        assert_eq!(cursor_source(None, || true), CursorSource::Own);
        assert_eq!(cursor_source(None, || false), CursorSource::Unavailable);
    }

    use crossover_platform::DisplayInfo;
    use crossover_topology::{MAX_MONITOR_ID_BYTES, validate_monitor_id};

    use super::WindowsDisplayInfo;

    /// On real hardware any id a monitor carries is one the layout model
    /// will accept, is a **connection** id rather than an enumeration-order
    /// `szDevice`, is unique, and the two queries report **the same
    /// rectangles in the same order**.
    ///
    /// The last clause is the one that matters most, and it is why the
    /// geometry list is fetched independently rather than derived: ADR
    /// 0018 requires an unknown id to cost placement and never geometry,
    /// so a `monitor_layout()` that quietly dropped a monitor the OS would
    /// not name must fail here.
    ///
    /// Present-or-`None` rather than "every monitor has one", because a
    /// session whose display configuration reports no active paths
    /// legitimately resolves nothing; that every monitor the configuration
    /// *does* describe gets an id is asserted by
    /// `every_described_source_resolves_to_a_connection_id` below, where it
    /// can be stated without depending on the machine. The id assertions go
    /// through `crossover_topology::validate_monitor_id` rather than
    /// restating its rules. A headless agent has no display and both
    /// queries fail cleanly — an acceptable outcome; a panic is not.
    #[test]
    fn identified_monitors_carry_connection_ids_and_geometry_never_depends_on_them() {
        let display = WindowsDisplayInfo::new();
        let (Ok(monitors), Ok(geometry)) = (display.monitor_layout(), display.monitors()) else {
            return;
        };
        assert!(!monitors.is_empty());

        // Same monitors, same order, whether or not identity was readable.
        assert_eq!(
            geometry,
            monitors.iter().map(|m| m.rect).collect::<Vec<_>>(),
            "the identified enumeration lost or reordered a monitor"
        );

        for monitor in &monitors {
            assert!(monitor.rect.width > 0 && monitor.rect.height > 0);
            let Some(id) = monitor.id.as_deref() else {
                continue;
            };
            // The bound and the charset rule as the layout model states
            // them — imported, not restated.
            assert!(
                validate_monitor_id(id).is_ok(),
                "{id:?} is not a usable monitor id"
            );
            assert!(id.len() <= MAX_MONITOR_ID_BYTES, "{id:?}");
            // The defect this identity replaces: never the GDI name.
            assert!(
                !id.starts_with(r"\\.\"),
                "{id:?} is an enumeration-order device string, not a connection id"
            );
        }

        let mut ids: Vec<&str> = monitors.iter().filter_map(|m| m.id.as_deref()).collect();
        ids.sort_unstable();
        let unique = ids.len();
        ids.dedup();
        assert_eq!(ids.len(), unique, "two monitors share an id");
    }

    /// The cache answers the hot path with what a fresh sweep would say:
    /// polling twice in a row (the second from the cache) and after a
    /// description sweep (which rewrites it) all agree.
    #[test]
    fn cached_identities_agree_with_a_fresh_sweep() {
        let display = WindowsDisplayInfo::new();
        let (Ok(first), Ok(second)) = (display.monitor_layout(), display.monitor_layout()) else {
            return;
        };
        assert_eq!(
            first, second,
            "the cache answered differently from the sweep"
        );
        let Ok(described) = display.monitor_descriptions() else {
            return;
        };
        let Ok(third) = display.monitor_layout() else {
            return;
        };
        assert_eq!(
            described.into_iter().map(|d| d.info).collect::<Vec<_>>(),
            third
        );
        assert_eq!(first, third);
    }

    /// Descriptions are the identified enumeration with labels and panel
    /// sizes laid over it: never a monitor lost, never one reordered, and
    /// any label or size that *is* produced is one the layout model would
    /// accept.
    ///
    /// "Any that is produced" rather than "every monitor has one" on
    /// purpose. A virtual, remote, or non-PnP display legitimately has
    /// neither a name nor a readable EDID, and a product name over 64 UTF-8
    /// bytes — a long CJK one, say — is legitimately dropped by
    /// `live_monitors` rather than sent. So the contract here is
    /// `None`-or-valid, and asserting more would fail on somebody's
    /// hardware for behaviour that is correct.
    ///
    /// The rules themselves are imported from `crossover_topology` rather
    /// than restated, so the two cannot drift, and they are what stop a
    /// `U+FFFD` from a lossy decode or a fictional millimetre count
    /// reaching the wire as something a peer would be right to refuse. A
    /// headless agent has no display and every query fails cleanly, which
    /// is an acceptable outcome; a panic is not.
    #[test]
    fn descriptions_are_the_identified_enumeration_with_usable_labels() {
        use crossover_topology::{validate_monitor_label, validate_physical_size};

        let display = WindowsDisplayInfo::new();
        let (Ok(descriptions), Ok(layout)) =
            (display.monitor_descriptions(), display.monitor_layout())
        else {
            return;
        };

        assert_eq!(
            descriptions
                .iter()
                .map(|description| description.info.clone())
                .collect::<Vec<_>>(),
            layout,
            "the described enumeration lost, renamed, or reordered a monitor"
        );

        for description in &descriptions {
            if let Some(label) = description.label.as_deref() {
                // The byte bound is part of what `validate_monitor_label`
                // checks, so asserting it separately would only restate the
                // rule this deliberately imports. `wide_string` already
                // trims, likewise.
                assert!(
                    validate_monitor_label(label).is_ok(),
                    "product name {label:?} is not a usable monitor label"
                );
            }
            if let Some(size) = description.physical_size {
                assert!(
                    validate_physical_size(size.width_mm, size.height_mm).is_ok(),
                    "panel size {size:?} is not one the layout model would carry"
                );
                // And the tighter rule this backend imposes on itself: a
                // size it claims at all is one it found plausible. The
                // constants are imported so the assertion cannot drift from
                // the gate.
                assert!(
                    (crate::edid::MIN_PLAUSIBLE_MM..=crate::edid::MAX_PLAUSIBLE_MM)
                        .contains(&size.width_mm),
                    "an implausible width escaped the acquisition gate: {size:?}"
                );
                assert!(
                    (crate::edid::MIN_PLAUSIBLE_MM..=crate::edid::MAX_PLAUSIBLE_MM)
                        .contains(&size.height_mm),
                    "an implausible height escaped the acquisition gate: {size:?}"
                );
            }
        }
    }

    /// Clone mode: two paths on one `szDevice`, each knowing a different
    /// half of the answer. The rectangle must end up with both.
    ///
    /// This is a regression test with a specific shape, because the obvious
    /// implementation gets it wrong in a way no machine here would show.
    /// Skipping every path after the first that said *anything* about a
    /// device was correct while a description was only a product name — a
    /// nameless target contributed nothing, so a later one still got its
    /// turn. Adding the panel size broke that silently: a target with a
    /// readable EDID and no friendly name now claims the device outright
    /// and permanently suppresses the clone path that knew what to call it.
    #[test]
    fn a_second_path_on_one_device_fills_what_the_first_one_lacked() {
        let sized = || super::PathDescription {
            label: None,
            physical_size: Some(crossover_platform::PhysicalSizeMm {
                width_mm: 597,
                height_mm: 336,
            }),
        };
        let named = || super::PathDescription {
            label: Some("DELL U2720Q".to_owned()),
            physical_size: None,
        };

        // The order that used to lose the name.
        let mut described = Vec::new();
        super::record_description(&mut described, r"\\.\DISPLAY1".to_owned(), sized());
        super::record_description(&mut described, r"\\.\DISPLAY1".to_owned(), named());
        assert_eq!(described.len(), 1, "one source became two rectangles");
        assert_eq!(described[0].1.label.as_deref(), Some("DELL U2720Q"));
        assert_eq!(described[0].1.physical_size, sized().physical_size);

        // And the reverse order, which must lose nothing either.
        let mut described = Vec::new();
        super::record_description(&mut described, r"\\.\DISPLAY1".to_owned(), named());
        super::record_description(&mut described, r"\\.\DISPLAY1".to_owned(), sized());
        assert_eq!(described.len(), 1);
        assert_eq!(described[0].1.label.as_deref(), Some("DELL U2720Q"));
        assert_eq!(described[0].1.physical_size, sized().physical_size);
    }

    /// Merging is per field and **first answer wins**, so a later clone
    /// target cannot overwrite what an earlier one already said. Two
    /// targets on one source can disagree — they are different physical
    /// outputs — and the model has one rectangle, so a value that flipped
    /// between sweeps on enumeration order would read as a display change
    /// and put a `MonitorTopology` on the wire for nothing.
    #[test]
    fn a_later_path_never_overwrites_what_an_earlier_one_reported() {
        let describe = |label: &str, width_mm: u16| super::PathDescription {
            label: Some(label.to_owned()),
            physical_size: Some(crossover_platform::PhysicalSizeMm {
                width_mm,
                height_mm: 336,
            }),
        };

        let mut described = Vec::new();
        super::record_description(
            &mut described,
            r"\\.\DISPLAY1".to_owned(),
            describe("DELL U2720Q", 597),
        );
        super::record_description(
            &mut described,
            r"\\.\DISPLAY1".to_owned(),
            describe("LG ULTRAGEAR", 286),
        );
        assert_eq!(described.len(), 1);
        assert_eq!(described[0].1.label.as_deref(), Some("DELL U2720Q"));
        assert_eq!(described[0].1.physical_size.unwrap().width_mm, 597);
    }

    /// A target that knows nothing records nothing — it must not create an
    /// entry that then claims the device slot against a later target that
    /// does know something.
    #[test]
    fn a_target_that_answers_nothing_claims_no_device() {
        let mut described = Vec::new();
        super::record_description(
            &mut described,
            r"\\.\DISPLAY1".to_owned(),
            super::PathDescription::default(),
        );
        assert!(described.is_empty(), "an empty description was recorded");

        // Two genuinely different sources stay two rectangles.
        super::record_description(
            &mut described,
            r"\\.\DISPLAY1".to_owned(),
            super::PathDescription {
                label: Some("DELL U2720Q".to_owned()),
                physical_size: None,
            },
        );
        super::record_description(
            &mut described,
            r"\\.\DISPLAY2".to_owned(),
            super::PathDescription {
                label: Some("LG ULTRAGEAR".to_owned()),
                physical_size: None,
            },
        );
        assert_eq!(described.len(), 2);
    }

    /// The EDID read itself, exercised against whatever this machine has —
    /// and, like the join-key test above, written so it cannot pass
    /// vacuously in the interesting direction.
    ///
    /// Every active path is asked for its `monitorDevicePath`. On a session
    /// with real displays at least one target must produce one, because
    /// that string is how the OS itself addresses the monitor; a run where
    /// none does means the target request is malformed (a wrong
    /// `header.size` or `adapterId`) rather than that the hardware is
    /// unusual. What is behind those paths is hardware-dependent and is
    /// therefore only checked for *shape*: an EDID that reads at all is
    /// within the size cap and begins with the header magic.
    ///
    /// And then the clause that stops the whole thing passing vacuously.
    /// Every assertion above holds trivially if [`super::monitor_edid`]
    /// returns `None` for every monitor — which is exactly what a broken
    /// `SetupAPI` walk, a wrong `DIREG_*` scope, or a mistyped value name all
    /// look like from outside. So the registry is asked the same question
    /// by a **different route** ([`registry_edid_present`]: a string
    /// transform onto the hardware key, no `SetupAPI` at all), and if it says
    /// a cached EDID exists then the chain under test has to find one too.
    /// A machine that genuinely has none — a VM, a headless CI agent, a
    /// remote session — prints a note and skips rather than failing for
    /// behaviour that is correct.
    #[test]
    fn every_active_target_names_a_device_path_and_any_edid_behind_one_is_an_edid() {
        let Ok((paths, _modes)) = super::query_display_config() else {
            return;
        };
        if paths.is_empty() {
            // A locked or headless session has no active paths; there is
            // nothing to read and nothing to assert about.
            return;
        }

        let targets: Vec<_> = paths.iter().filter_map(super::target_device_name).collect();
        if targets.is_empty() {
            return;
        }
        let device_paths: Vec<String> = targets
            .iter()
            .filter_map(|target| super::wide_string(&target.monitorDevicePath))
            .collect();
        assert!(
            !device_paths.is_empty(),
            "{} active targets answered and not one named a device path — the \
             DisplayConfig target request is malformed",
            targets.len()
        );

        let mut read_any = false;
        for path in &device_paths {
            let Some(edid) = super::monitor_edid(path) else {
                // A monitor whose EDID Windows did not cache. Ordinary on a
                // VM, a remote session, or a non-PnP display.
                continue;
            };
            read_any = true;
            assert!(
                edid.len() <= super::MAX_EDID_BYTES as usize,
                "an EDID past the read cap came back: {} bytes",
                edid.len()
            );
            assert!(
                edid.len() >= crate::edid::EDID_BLOCK_BYTES,
                "a short EDID came back for {path:?}: {} bytes",
                edid.len()
            );
            assert_eq!(
                &edid[..8],
                &[0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00],
                "the value read for {path:?} is not an EDID — wrong registry value or key"
            );
        }

        // The independent oracle, so silence cannot pass for success.
        let cached: Vec<&String> = device_paths
            .iter()
            .filter(|path| registry_edid_present(path))
            .collect();
        if cached.is_empty() {
            println!(
                "note: none of this machine's {} display devices has a cached EDID; \
                 the acquisition assertion is skipped rather than failed",
                device_paths.len()
            );
            return;
        }
        assert!(
            read_any,
            "the registry holds a cached EDID for {cached:?}, and the SetupAPI walk \
             found none — the acquisition chain is broken (scope, value name, or the \
             device-interface open)"
        );
    }

    /// Does the registry hold a cached `EDID` for the monitor at device
    /// interface path `device_path`?
    ///
    /// The oracle for the test above, and it earns that role by **not
    /// sharing a step** with the code it checks. Where
    /// [`super::monitor_edid`] walks `SetupAPI` — create an info list, open
    /// the interface by path, enumerate the member, open its registry key —
    /// this derives the hardware key's path as a string and opens it
    /// directly. A fault in any `SetupAPI` step therefore shows up as the two
    /// disagreeing rather than as both going quiet together.
    ///
    /// The derivation is the documented correspondence: a device interface
    /// path `\\?\DISPLAY#DEL41A1#5&abc&0&UID1#{guid}` names the device
    /// `SYSTEM\CurrentControlSet\Enum\DISPLAY\DEL41A1\5&abc&0&UID1`, whose
    /// `Device Parameters` subkey is where `DIREG_DEV` lands.
    fn registry_edid_present(device_path: &str) -> bool {
        use windows::Win32::Foundation::ERROR_SUCCESS;
        use windows::Win32::System::Registry::{
            HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RegCloseKey, RegOpenKeyExW, RegQueryValueExW,
        };
        use windows::core::PCWSTR;

        // `\\?\` prefix off, the trailing interface-class GUID off, and the
        // remaining `#` separators become key separators.
        let Some(rest) = device_path.strip_prefix(r"\\?\") else {
            return false;
        };
        let Some((device, _guid)) = rest.rsplit_once('#') else {
            return false;
        };
        let key_path = format!(
            r"SYSTEM\CurrentControlSet\Enum\{}\Device Parameters",
            device.replace('#', r"\")
        );
        let wide: Vec<u16> = key_path.encode_utf16().chain(std::iter::once(0)).collect();

        let mut key = HKEY::default();
        // SAFETY: `wide` is NUL-terminated and lives for the call; `key` is
        // a live local the call writes an opened key into, which is closed
        // below on every path that opens one.
        let opened = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(wide.as_ptr()),
                None,
                KEY_READ,
                &raw mut key,
            )
        };
        if opened != ERROR_SUCCESS {
            return false;
        }

        let name: Vec<u16> = "EDID".encode_utf16().chain(std::iter::once(0)).collect();
        let mut length: u32 = 0;
        // SAFETY: a null data pointer asks only for the value's size, which
        // the call writes into `length`; every pointer is a live local.
        let queried = unsafe {
            RegQueryValueExW(
                key,
                PCWSTR(name.as_ptr()),
                None,
                None,
                None,
                Some(&raw mut length),
            )
        };
        // SAFETY: `key` is the key opened above and unused after this.
        let _ = unsafe { RegCloseKey(key) };
        queried == ERROR_SUCCESS && length > 0
    }

    /// The join key itself, asserted directly — because the tests above
    /// **cannot fail** on a machine where every label and every id is
    /// `None`, and that is exactly what a broken join, a wrong
    /// `header.size`, or a mis-set `adapterId` produces.
    ///
    /// So this proves the half of the sweep that is machine-independent:
    /// on any Windows session with an active display, `QueryDisplayConfig`
    /// yields sources whose `viewGdiDeviceName` are `\\.\DISPLAY*` strings,
    /// and every one of them is a `szDevice` the geometry enumeration also
    /// reports. Those strings are the **join key**, not the layout's ids —
    /// the ids are asserted separately below.
    #[test]
    fn the_display_config_join_key_is_the_device_string_the_enumeration_reports() {
        let (Ok(paths), Ok(enumerated)) =
            (super::query_display_config(), super::named_enumeration())
        else {
            return;
        };
        let (paths, _modes) = paths;
        if paths.is_empty() {
            // A locked or headless session has no active paths; there is
            // nothing to join and nothing to assert about.
            return;
        }

        let sources: Vec<String> = paths.iter().filter_map(super::source_device_name).collect();
        assert!(
            !sources.is_empty(),
            "QueryDisplayConfig reported {} active paths and not one source name — \
             the DisplayConfig request is malformed (header size or adapter id)",
            paths.len()
        );

        let devices: Vec<&str> = enumerated
            .iter()
            .filter_map(|(device, _)| device.as_deref())
            .collect();
        for source in &sources {
            assert!(
                source.starts_with(r"\\.\DISPLAY"),
                "a DisplayConfig source name is not a device string: {source:?}"
            );
            assert!(
                devices.contains(&source.as_str()),
                "DisplayConfig named the source {source:?}, which is not one of the \
                 monitors GetMonitorInfoW reports ({devices:?}) — the join key has drifted"
            );
        }
    }

    /// Every source the display configuration describes resolves to a
    /// connection id, and the layout reports that id for the monitor
    /// enumerated under the same `szDevice` — the end-to-end statement of
    /// the identity, asserted so it cannot pass vacuously: on any session
    /// with an active path, a run where no id resolves is a broken target
    /// or adapter request, not unusual hardware.
    #[test]
    fn every_described_source_resolves_to_a_connection_id() {
        let display = WindowsDisplayInfo::new();
        let (Ok(sweep), Ok(enumerated)) = (
            super::path_sweep(super::Describe::No),
            super::named_enumeration(),
        ) else {
            return;
        };
        let Ok(layout) = display.monitor_layout() else {
            return;
        };
        if sweep.identities.is_empty() {
            // No active paths at all (a locked or headless session).
            let paths = super::query_display_config().map(|(paths, _)| paths.len());
            assert!(
                matches!(paths, Ok(0) | Err(_)),
                "active display paths exist and not one resolved to an id"
            );
            return;
        }
        for (device, id) in &sweep.identities {
            assert!(
                !id.starts_with(r"\\.\"),
                "{device} resolved to an enumeration-order name {id:?}"
            );
            assert!(validate_monitor_id(id).is_ok(), "{device} -> {id:?}");
            if let Some(index) = enumerated
                .iter()
                .position(|(held, _)| held.as_deref() == Some(device.as_str()))
            {
                assert_eq!(
                    layout[index].id.as_deref(),
                    Some(id.as_str()),
                    "the layout did not report {device}'s connection id"
                );
            }
        }
    }

    /// How long the identity sweep costs on this machine — the number the
    /// hot-path cache's refresh rules are justified against. Ignored: it
    /// measures, it does not assert. Run with
    /// `cargo test -p crossover-platform-windows --release -- --ignored
    /// --nocapture sweep_cost`.
    #[test]
    #[ignore = "hardware timing probe; prints, asserts nothing"]
    fn sweep_cost_on_this_machine() {
        const ROUNDS: u32 = 200;
        let Ok(probe) = super::path_sweep(super::Describe::No) else {
            println!("no display configuration to measure");
            return;
        };
        let start = std::time::Instant::now();
        for _ in 0..ROUNDS {
            let _ = super::path_sweep(super::Describe::No);
        }
        let ids = start.elapsed() / ROUNDS;
        let start = std::time::Instant::now();
        for _ in 0..ROUNDS {
            let _ = super::path_sweep(super::Describe::Yes);
        }
        let full = start.elapsed() / ROUNDS;
        let start = std::time::Instant::now();
        for _ in 0..ROUNDS {
            let _ = super::named_enumeration();
        }
        let geometry = start.elapsed() / ROUNDS;
        println!(
            "{} sources: id sweep {ids:?}, full description sweep {full:?}, \
             geometry enumeration {geometry:?} (mean of {ROUNDS})",
            probe.identities.len()
        );
        for (device, id) in &probe.identities {
            println!("  {device} -> {id}");
        }
    }

    /// Repeated sweeps agree. A `QueryDisplayConfig` join that depended on
    /// enumeration order rather than on the device string would drift here
    /// as soon as anything re-enumerated.
    #[test]
    fn repeated_description_sweeps_agree() {
        let display = WindowsDisplayInfo::new();
        let (Ok(first), Ok(second)) = (
            display.monitor_descriptions(),
            display.monitor_descriptions(),
        ) else {
            return;
        };
        assert_eq!(first, second);
    }

    /// On a real Windows session the primary display has a positive size
    /// and the cursor reports a position. On a headless agent with no
    /// display the query fails cleanly rather than panicking — both
    /// outcomes are acceptable; a panic or a zero-sized success is not.
    #[test]
    fn reports_a_plausible_display_and_cursor() {
        let display = WindowsDisplayInfo::new();
        // On a headless agent with no display the query fails cleanly
        // rather than panicking, which is acceptable; a real session
        // reports a positive size and a cursor position. Either way,
        // reaching here without a panic is itself part of the assertion.
        if let Ok(screen) = display.desktop_bounds() {
            assert!(screen.width > 0 && screen.height > 0);
            assert!(display.cursor_position().is_ok());
        }
    }
}
