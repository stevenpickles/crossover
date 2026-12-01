//! Diagnostics about a drawn layout measured against the monitors each
//! machine actually reports — pure, so the worker decides *when* to say
//! something and this module decides *what is true*.
//!
//! Neither function here changes what crosses where. A layout that trips
//! one is still a legal arrangement and is still used exactly as drawn
//! (ADR 0018: an unknown monitor is *unknown*, never rejected); what these
//! exist to do is turn "the edge silently does nothing" into a sentence the
//! user can act on.
//!
//! # Legacy monitor ids
//!
//! Windows monitors were once addressed by their GDI device name,
//! `\\.\DISPLAYn`. That name is an **enumeration-order** name: Windows
//! renumbers it on a lid close, a dock, or a driver reload, so a layout
//! saved under it can quietly map onto the wrong screens — and the return
//! edge to the controller can vanish, leaving only the both-Control escape.
//! The platform now reports an id that names the physical display
//! connection instead, and a layout saved before that change still carries
//! the old names. There is deliberately **no automatic migration**: which
//! new id an old `\\.\DISPLAY2` meant is exactly the positional guess the
//! change exists to stop making. So the answer is a diagnostic —
//! [`stale_legacy_ids`] — and a redraw.
//!
//! A legacy id *on its own* is not a fault. A peer still running a build
//! from before the change reports live `\\.\DISPLAYn` ids, and a layout
//! naming them matches perfectly well; flagging those would be a false
//! alarm on every mixed-version pair. Only a legacy id that is **also
//! absent** from its machine's live report is stale.
//!
//! # No way back
//!
//! A crossing is two derivations, one on each machine, from one layout:
//! this machine leaves through the seams its live monitors draw against
//! the peer's, and comes home through the seams the *peer's* live monitors
//! draw against this machine's. The second half is invisible from here
//! except through the peer's `MonitorTopology`. [`unreturnable_bridges`]
//! asks whether this machine can leave while none of the peer's reported
//! monitors bridges back — the shape that strands a user on the peer.

use crate::device::DeviceId;
use crate::layout::Layout;
use crate::monitor::MonitorId;

/// The enumeration-order prefix Windows' GDI device names share
/// (`\\.\DISPLAY1`, `\\.\DISPLAY2`, …) — what a monitor id looked like
/// before ids named the physical connection. Matched ASCII
/// case-insensitively by [`is_legacy_monitor_id`].
pub const LEGACY_MONITOR_ID_PREFIX: &str = r"\\.\DISPLAY";

/// Is `id` an enumeration-order GDI device name — the form a layout saved
/// before stable monitor ids carries?
///
/// ASCII case-insensitive: a hand-edited config, or a platform layer that
/// does not preserve case, must not hide one.
#[must_use]
pub fn is_legacy_monitor_id(id: &MonitorId) -> bool {
    id.as_str()
        .as_bytes()
        .get(..LEGACY_MONITOR_ID_PREFIX.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(LEGACY_MONITOR_ID_PREFIX.as_bytes()))
}

/// The monitor ids `layout` places on `device` that are legacy
/// ([`is_legacy_monitor_id`]) **and** absent from that machine's live
/// report, in layout order.
///
/// `reported` is `None` when the machine has not reported at all — the
/// peer before its first `MonitorTopology`, or a display that would not
/// enumerate — and nothing is flagged then: "absent from a report nobody
/// made" is not evidence of anything. `Some(&[])` is a report of zero
/// monitors, against which every legacy id genuinely is absent.
///
/// Both conditions are required, and the module doc says why: a peer that
/// has not upgraded still reports live `\\.\DISPLAYn` ids, and a layout
/// naming them is not stale.
#[must_use]
pub fn stale_legacy_ids(
    layout: &Layout,
    device: DeviceId,
    reported: Option<&[MonitorId]>,
) -> Vec<MonitorId> {
    let Some(reported) = reported else {
        return Vec::new();
    };
    layout
        .monitors_for(device)
        .filter(|placed| is_legacy_monitor_id(&placed.id) && !reported.contains(&placed.id))
        .map(|placed| placed.id.clone())
        .collect()
}

/// The peer monitors that would carry the cursor back to `local`, when
/// **none** of them is in the peer's live report — or an empty list when
/// there is nothing to say.
///
/// Non-empty exactly when all of these hold:
///
/// - **This machine can leave**: one of `local`'s drawn monitors is in
///   `local_reported` and abuts one of `peer`'s drawn monitors. (A drawn
///   monitor needs a live twin to get spans — `crossover-core`'s
///   `crossing::derive` — so an unattached one leaves nobody stranded.)
/// - **The peer has reported**: `peer_reported` is `Some`. Before its first
///   `MonitorTopology` nothing is known about the way back, and guessing
///   "missing" would cry wolf on every connect.
/// - **No way back**: not one of `peer`'s drawn monitors that abuts any of
///   `local`'s drawn monitors is in `peer_reported`. The peer derives its
///   spans from its own live monitors, so a drawn bridge it does not report
///   is a bridge it will not cross.
///
/// The list names those bridging monitors — the drawn ones the peer's
/// report is missing — so the diagnostic can say which screens to look
/// for. Abutment is [`crate::LayoutRect::abuts`], the same zero-tolerance
/// predicate the derivation's seams agree with.
///
/// `local_reported: None` (this machine's display would not enumerate) is
/// treated as "cannot leave", for the same reason as `peer_reported`.
#[must_use]
pub fn unreturnable_bridges(
    layout: &Layout,
    local: DeviceId,
    local_reported: Option<&[MonitorId]>,
    peer: DeviceId,
    peer_reported: Option<&[MonitorId]>,
) -> Vec<MonitorId> {
    let (Some(local_reported), Some(peer_reported)) = (local_reported, peer_reported) else {
        return Vec::new();
    };
    if local == peer {
        return Vec::new();
    }

    let can_leave = layout
        .monitors_for(local)
        .filter(|mine| local_reported.contains(&mine.id))
        .any(|mine| {
            layout
                .monitors_for(peer)
                .any(|theirs| mine.rect.abuts(theirs.rect))
        });
    if !can_leave {
        return Vec::new();
    }

    // Every peer monitor drawn against any of this machine's screens. The
    // far end of the way back need not be live here: the peer's spans
    // target the drawn rectangle, and arriving at an unattached one
    // degrades placement rather than refusing the crossing.
    let bridges: Vec<&MonitorId> = layout
        .monitors_for(peer)
        .filter(|theirs| {
            layout
                .monitors_for(local)
                .any(|mine| theirs.rect.abuts(mine.rect))
        })
        .map(|theirs| &theirs.id)
        .collect();
    if bridges.iter().any(|id| peer_reported.contains(id)) {
        return Vec::new();
    }
    bridges.into_iter().cloned().collect()
}

#[cfg(test)]
mod tests {
    use super::{
        LEGACY_MONITOR_ID_PREFIX, is_legacy_monitor_id, stale_legacy_ids, unreturnable_bridges,
    };
    use crate::layout::tests::{LOCAL, PEER, monitor, pair};
    use crate::layout::{Layout, PlacedMonitor};
    use crate::monitor::MonitorId;

    const STABLE: &str = "DELA1C3#5&1A2B3C4D&0&UID4353";
    const HASHED: &str = "HASH:0123456789abcdef0123456789abcdef";

    fn id(text: &str) -> MonitorId {
        MonitorId::new(text).unwrap()
    }

    fn ids(texts: &[&str]) -> Vec<MonitorId> {
        texts.iter().map(|text| id(text)).collect()
    }

    fn layout(monitors: Vec<PlacedMonitor>) -> Layout {
        Layout::new(1, LOCAL, monitors, &pair()).unwrap()
    }

    // ---- legacy ids -----------------------------------------------------

    #[test]
    fn the_gdi_device_name_form_is_legacy_in_any_case() {
        assert!(is_legacy_monitor_id(&id(r"\\.\DISPLAY1")));
        assert!(is_legacy_monitor_id(&id(r"\\.\DISPLAY12")));
        assert!(is_legacy_monitor_id(&id(r"\\.\display3")));
        assert!(is_legacy_monitor_id(&id(r"\\.\Display4")));
        assert!(is_legacy_monitor_id(&id(LEGACY_MONITOR_ID_PREFIX)));
    }

    #[test]
    fn stable_ids_and_near_misses_are_not_legacy() {
        assert!(!is_legacy_monitor_id(&id(STABLE)));
        assert!(!is_legacy_monitor_id(&id(HASHED)));
        // Shorter than the prefix, and the prefix somewhere other than the
        // start: neither is the enumeration-order form.
        assert!(!is_legacy_monitor_id(&id(r"\\.\DISP")));
        assert!(!is_legacy_monitor_id(&id(r"x\\.\DISPLAY1")));
        assert!(!is_legacy_monitor_id(&id("DISPLAY1")));
    }

    /// The case this diagnostic exists for: a layout saved under
    /// `\\.\DISPLAYn` on a machine that now reports stable ids.
    #[test]
    fn a_legacy_id_the_machine_no_longer_reports_is_stale() {
        let drawn = layout(vec![
            monitor(LOCAL, r"\\.\DISPLAY1", 0, 0, 1920, 1080),
            monitor(LOCAL, r"\\.\DISPLAY2", -1920, 0, 1920, 1080),
            monitor(PEER, STABLE, 1920, 0, 1920, 1080),
        ]);
        let live = ids(&[STABLE, HASHED]);
        assert_eq!(
            stale_legacy_ids(&drawn, LOCAL, Some(&live)),
            ids(&[r"\\.\DISPLAY1", r"\\.\DISPLAY2"])
        );
    }

    /// A peer that has not upgraded still reports `\\.\DISPLAYn` live, and
    /// a layout naming it matches: no false alarm on a mixed-version pair.
    #[test]
    fn a_legacy_id_still_reported_live_is_not_stale() {
        let drawn = layout(vec![
            monitor(LOCAL, STABLE, 0, 0, 1920, 1080),
            monitor(PEER, r"\\.\DISPLAY1", 1920, 0, 1920, 1080),
        ]);
        let peer_live = ids(&[r"\\.\DISPLAY1"]);
        assert!(stale_legacy_ids(&drawn, PEER, Some(&peer_live)).is_empty());
    }

    /// Only the legacy ids are flagged: a stable id that is merely
    /// unplugged is the ordinary placed-but-unattached case.
    #[test]
    fn an_absent_stable_id_is_not_flagged() {
        let drawn = layout(vec![
            monitor(LOCAL, STABLE, 0, 0, 1920, 1080),
            monitor(LOCAL, r"\\.\DISPLAY2", -1920, 0, 1920, 1080),
            monitor(PEER, HASHED, 1920, 0, 1920, 1080),
        ]);
        assert_eq!(
            stale_legacy_ids(&drawn, LOCAL, Some(&[])),
            ids(&[r"\\.\DISPLAY2"])
        );
    }

    #[test]
    fn no_report_flags_nothing() {
        let drawn = layout(vec![
            monitor(LOCAL, r"\\.\DISPLAY1", 0, 0, 1920, 1080),
            monitor(PEER, r"\\.\DISPLAY1", 1920, 0, 1920, 1080),
        ]);
        assert!(stale_legacy_ids(&drawn, PEER, None).is_empty());
    }

    /// Each machine is judged against its own report only: the peer's
    /// `\\.\DISPLAY1` is not excused by this machine reporting one.
    #[test]
    fn each_machine_is_judged_against_its_own_report() {
        let drawn = layout(vec![
            monitor(LOCAL, r"\\.\DISPLAY1", 0, 0, 1920, 1080),
            monitor(PEER, r"\\.\DISPLAY1", 1920, 0, 1920, 1080),
        ]);
        let local_live = ids(&[r"\\.\DISPLAY1"]);
        let peer_live = ids(&[STABLE]);
        assert!(stale_legacy_ids(&drawn, LOCAL, Some(&local_live)).is_empty());
        assert_eq!(
            stale_legacy_ids(&drawn, PEER, Some(&peer_live)),
            ids(&[r"\\.\DISPLAY1"])
        );
    }

    // ---- no way back ----------------------------------------------------

    /// Local `L` with the peer's `P1` to its right and `P2` parked apart:
    /// `P1` is the only bridge back.
    fn desk() -> Layout {
        layout(vec![
            monitor(LOCAL, "L", 0, 0, 1920, 1080),
            monitor(PEER, "P1", 1920, 0, 1920, 1080),
            monitor(PEER, "P2", 1920, 2000, 1920, 1080),
        ])
    }

    #[test]
    fn the_peer_reporting_every_monitor_is_silent() {
        let local = ids(&["L"]);
        let peer = ids(&["P1", "P2"]);
        assert!(unreturnable_bridges(&desk(), LOCAL, Some(&local), PEER, Some(&peer)).is_empty());
    }

    /// The defect this exists to name: this machine can leave through `L`,
    /// and the one monitor that would bring the cursor back is not one the
    /// peer has.
    #[test]
    fn a_drawn_bridge_absent_from_the_peer_s_report_is_named() {
        let local = ids(&["L"]);
        let peer = ids(&["P2", "SOMETHING-ELSE"]);
        assert_eq!(
            unreturnable_bridges(&desk(), LOCAL, Some(&local), PEER, Some(&peer)),
            ids(&["P1"])
        );
    }

    /// A peer that reports nothing at all reports no bridge either.
    #[test]
    fn a_report_of_no_monitors_has_no_way_back() {
        let local = ids(&["L"]);
        assert_eq!(
            unreturnable_bridges(&desk(), LOCAL, Some(&local), PEER, Some(&[])),
            ids(&["P1"])
        );
    }

    #[test]
    fn a_peer_that_has_not_reported_yet_is_silent() {
        let local = ids(&["L"]);
        assert!(unreturnable_bridges(&desk(), LOCAL, Some(&local), PEER, None).is_empty());
        // And this machine's own unknown report is no evidence either.
        assert!(unreturnable_bridges(&desk(), LOCAL, None, PEER, Some(&[])).is_empty());
    }

    /// Nothing to strand anyone if this machine cannot leave in the first
    /// place: the local bridge is not attached here.
    #[test]
    fn no_crossing_out_means_nothing_to_say() {
        let local = ids(&["NOT-L"]);
        assert!(unreturnable_bridges(&desk(), LOCAL, Some(&local), PEER, Some(&[])).is_empty());

        // Nor when nothing abuts at all — a parked peer is legal (ADR 0018).
        let apart = layout(vec![
            monitor(LOCAL, "L", 0, 0, 1920, 1080),
            monitor(PEER, "P1", 2000, 0, 1920, 1080),
        ]);
        let local = ids(&["L"]);
        assert!(unreturnable_bridges(&apart, LOCAL, Some(&local), PEER, Some(&[])).is_empty());
    }

    /// One surviving bridge is a way back, even with another missing: the
    /// user can still come home, just not across every seam.
    #[test]
    fn any_one_reported_bridge_is_a_way_back() {
        let drawn = layout(vec![
            monitor(LOCAL, "L", 0, 0, 1920, 2160),
            monitor(PEER, "P1", 1920, 0, 1920, 1080),
            monitor(PEER, "P2", 1920, 1080, 1920, 1080),
        ]);
        let local = ids(&["L"]);
        let peer = ids(&["P2"]);
        assert!(unreturnable_bridges(&drawn, LOCAL, Some(&local), PEER, Some(&peer)).is_empty());
        assert_eq!(
            unreturnable_bridges(&drawn, LOCAL, Some(&local), PEER, Some(&[])),
            ids(&["P1", "P2"])
        );
    }

    /// The way back may land on a screen this machine does not currently
    /// have; the peer still derives a span to the drawn rectangle.
    #[test]
    fn a_bridge_into_an_unattached_local_screen_still_counts() {
        let drawn = layout(vec![
            monitor(LOCAL, "L", 0, 0, 1920, 1080),
            monitor(LOCAL, "L-UNPLUGGED", 0, 1080, 1920, 1080),
            monitor(PEER, "P1", 1920, 0, 1920, 1080),
            monitor(PEER, "P2", 1920, 1080, 1920, 1080),
        ]);
        let local = ids(&["L"]);
        let peer = ids(&["P2"]);
        assert!(unreturnable_bridges(&drawn, LOCAL, Some(&local), PEER, Some(&peer)).is_empty());
    }

    /// The legacy-id upgrade shape end to end: the layout still names the
    /// peer's screen `\\.\DISPLAY1`, the upgraded peer reports a stable id,
    /// and both diagnostics fire.
    #[test]
    fn a_pre_upgrade_layout_against_an_upgraded_peer_trips_both() {
        let drawn = layout(vec![
            monitor(LOCAL, STABLE, 0, 0, 1920, 1080),
            monitor(PEER, r"\\.\DISPLAY1", 1920, 0, 1920, 1080),
        ]);
        let local = ids(&[STABLE]);
        let peer = ids(&[HASHED]);
        assert_eq!(
            stale_legacy_ids(&drawn, PEER, Some(&peer)),
            ids(&[r"\\.\DISPLAY1"])
        );
        assert_eq!(
            unreturnable_bridges(&drawn, LOCAL, Some(&local), PEER, Some(&peer)),
            ids(&[r"\\.\DISPLAY1"])
        );
    }
}
