//! What the injector does with each message, independent of Windows.
//!
//! The binary's Windows half reads frames, follows the input desktop, and
//! calls `SendInput`; every decision is made here, against a [`Backend`] the
//! tests fake. That keeps the rules ADR 0024 makes release-blocking testable
//! on every OS:
//!
//! - **Routes are enforced here**, not trusted from the worker. Input for a
//!   desktop whose route is off is dropped. Releases of what this injector
//!   pressed are never dropped.
//! - **Everything held is released** at every desktop change (before the
//!   thread leaves the old desktop), on `ReleaseAll`, when the pipe closes,
//!   when a route turns off under held input, and on exit.
//! - **An up with no matching down here is dropped**, so a key pressed on
//!   one desktop or by one route is never released on another.
//! - **A short injection is reported** to the worker with its counts, and
//!   the held record keeps anything that may still be down.

use crossover_desktop_pipe::{
    Batch, Desktop, FromInjector, Held, MAX_INPUTS_PER_BATCH, ToInjector,
};
use crossover_platform::{CursorPoint, InputEvent};
use crossover_platform_windows::desktop_events::{from_pipe, from_pipe_point};
use crossover_platform_windows::machine_switches::Routes;

/// What the engine needs from the OS. Counts are `(accepted, sent)` in
/// `INPUT`s; a backend that cannot inject at all reports `(0, sent)`.
pub trait Backend {
    /// Inject forwarded input as one batch.
    fn inject(&mut self, events: &[InputEvent]) -> (usize, usize);
    /// Inject releases ending control, with the Start-menu mask (ADR 0007).
    fn release(&mut self, events: &[InputEvent]) -> (usize, usize);
    /// Place the cursor; false if Windows refused.
    fn place_cursor(&mut self, position: CursorPoint) -> bool;
}

/// A release batch Windows did not take in full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShortRelease {
    /// `INPUT`s Windows accepted.
    pub accepted: usize,
    /// `INPUT`s sent.
    pub sent: usize,
    /// The report for the worker.
    pub report: FromInjector,
}

/// Why the injector is releasing everything held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseWhen {
    /// The worker's pipe closed.
    WorkerGone,
    /// The input desktop changed; the release runs on the old one.
    DesktopChange,
    /// The injector is exiting.
    Exit,
}

/// What is known about whether the desktop releases were sent on still
/// has input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputState {
    /// It is still the input desktop.
    Still,
    /// The input desktop was read and is a different one.
    Moved,
    /// Could not be told (the probe failed, or the injector never attached
    /// to a desktop). Never counts as expected.
    Unknown,
}

/// Whether a refused release is the ordinary consequence of the secure
/// desktop going away, as opposed to a possible stuck key.
///
/// When a UAC prompt closes, Winlogon's desktop is already torn down, so
/// Windows refusing every release sent on it is expected (and Windows
/// resets key state across the switch). Anything else stays a warning,
/// because a stuck key is a release-blocking defect: keys held on the
/// *user's* desktop whose release was refused as a secure desktop took
/// input, a partial acceptance (a torn-down desktop refuses everything),
/// a desktop that still has input, and "could not tell".
///
/// Every release path needs the same positive finding. `kind` is the
/// desktop the releases were sent on, `input` whether it
/// still has input, and `accepted` how many `INPUT`s Windows took.
pub fn refusal_expected(kind: Desktop, input: InputState, accepted: usize) -> bool {
    if kind != Desktop::Secure || accepted != 0 {
        return false;
    }
    input == InputState::Moved
}

/// What happened to one message from the worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Acted on in full.
    Done,
    /// Dropped: the current desktop's route is off.
    Refused,
    /// Injected in part; the worker is told with this message.
    Short(FromInjector),
}

/// The injector's state between messages.
#[derive(Debug)]
pub struct Engine {
    routes: Routes,
    desktop: Desktop,
    locked: Option<bool>,
    held: Held,
}

impl Engine {
    /// An engine on `desktop`, in a session whose lock state is `locked`.
    #[must_use]
    pub fn new(routes: Routes, desktop: Desktop, locked: Option<bool>) -> Self {
        Self {
            routes,
            desktop,
            locked,
            held: Held::new(),
        }
    }

    /// The desktop the engine believes has input.
    #[must_use]
    pub const fn desktop(&self) -> Desktop {
        self.desktop
    }

    /// Whether input on the current desktop is allowed now.
    #[must_use]
    pub const fn allowed(&self) -> bool {
        self.routes.allows(self.desktop, self.locked)
    }

    /// Whether anything is held.
    #[cfg(test)]
    #[must_use]
    pub fn holding(&self) -> bool {
        !self.held.is_empty()
    }

    /// Act on one message from the worker.
    pub fn handle(&mut self, message: &ToInjector, backend: &mut impl Backend) -> Outcome {
        match message {
            ToInjector::Inject(batch) => {
                if !self.allowed() {
                    return Outcome::Refused;
                }
                self.inject(batch, backend, false)
            }
            // Releases of what this injector pressed are allowed on any
            // route: `filter` passes only releases of held keys, which were
            // pressed while their route was on.
            ToInjector::ReleaseHeld(batch) => self.inject(batch, backend, true),
            ToInjector::PlaceCursor(point) => {
                if !self.allowed() {
                    return Outcome::Refused;
                }
                // A refused placement is not an injection count; the worker
                // learns where the cursor is from the next Cursor report.
                let _ = backend.place_cursor(from_pipe_point(*point));
                Outcome::Done
            }
            ToInjector::ReleaseAll => {
                self.release_all(backend);
                Outcome::Done
            }
        }
    }

    fn inject(&mut self, batch: &Batch, backend: &mut impl Backend, releases: bool) -> Outcome {
        let admitted = self.held.filter(batch);
        if admitted.is_empty() {
            return Outcome::Done;
        }
        let events: Vec<InputEvent> = admitted.events().iter().map(from_pipe).collect();
        let (accepted, sent) = if releases {
            backend.release(&events)
        } else {
            backend.inject(&events)
        };
        let full = accepted >= sent;
        self.held.commit(&admitted, full);
        if full {
            return Outcome::Done;
        }
        Outcome::Short(short(accepted, sent))
    }

    /// Release everything held, through the masked release path. Called
    /// before leaving a desktop, on `ReleaseAll`, when the pipe closes, and
    /// on exit. Returns a short report if Windows did not take it all, which
    /// leaves the keys recorded as held for the next attempt.
    pub fn release_all(&mut self, backend: &mut impl Backend) -> Option<FromInjector> {
        self.release_all_counted(backend).map(|short| short.report)
    }

    /// As [`Self::release_all`], with the counts Windows gave, so the
    /// caller can say how many releases it sent and how many it took.
    pub fn release_all_counted(&mut self, backend: &mut impl Backend) -> Option<ShortRelease> {
        let before = self.held;
        let releases = self.held.release_all();
        if releases.is_empty() {
            return None;
        }
        let events: Vec<InputEvent> = releases.events().iter().map(from_pipe).collect();
        let (accepted, sent) = backend.release(&events);
        if accepted >= sent {
            return None;
        }
        // Not all taken: keep everything recorded as held, so a later
        // release_all releases it again. An extra release is harmless; a
        // forgotten press is a stuck key.
        self.held = before;
        Some(ShortRelease {
            accepted,
            sent,
            report: short(accepted, sent),
        })
    }

    /// The input desktop is now `desktop`. The caller has already called
    /// [`Self::release_all`] while still on the old desktop. Returns the
    /// report for the worker.
    pub fn entered(&mut self, desktop: Desktop, locked: Option<bool>) -> FromInjector {
        self.desktop = desktop;
        self.locked = locked;
        // Anything the backend refused to release on the old desktop cannot
        // be released here without breaking "never release on another
        // desktop"; Windows resets key state across a secure-desktop switch,
        // so the record starts clean.
        self.held = Held::new();
        FromInjector::Desktop(desktop)
    }

    /// The session's lock state is now `locked`, on the same desktop. If
    /// that turns the current route off, everything held is released first.
    pub fn lock_state_changed(
        &mut self,
        locked: Option<bool>,
        backend: &mut impl Backend,
    ) -> Option<FromInjector> {
        if locked == self.locked {
            return None;
        }
        let was_allowed = self.allowed();
        self.locked = locked;
        if was_allowed && !self.allowed() {
            return self.release_all(backend);
        }
        None
    }
}

/// A short-injection report, with the counts clamped into the codec's
/// bounds: a batch never builds more `INPUT`s than
/// [`MAX_INPUTS_PER_BATCH`], so clamping only guards the encoding.
fn short(accepted: usize, sent: usize) -> FromInjector {
    let sent = u16::try_from(sent)
        .unwrap_or(MAX_INPUTS_PER_BATCH)
        .clamp(1, MAX_INPUTS_PER_BATCH);
    let accepted = u16::try_from(accepted).unwrap_or(0).min(sent - 1);
    FromInjector::InjectionShort { accepted, sent }
}

#[cfg(test)]
mod tests {
    use super::{Backend, Engine, Outcome, refusal_expected, short};
    use crossover_desktop_pipe::{
        Batch, Button, Desktop, Event, FromInjector, MAX_INPUTS_PER_BATCH, Point, ToInjector,
    };
    use crossover_platform::{CursorPoint, InputEvent, KeyEvent, PointerButton, PointerEvent};
    use crossover_platform_windows::machine_switches::Routes;

    /// Records everything injected; accepts up to `budget` INPUTs per call
    /// (None: all).
    #[derive(Default)]
    struct Fake {
        injected: Vec<InputEvent>,
        released: Vec<InputEvent>,
        placed: Vec<CursorPoint>,
        budget: Option<usize>,
    }

    impl Fake {
        fn take(&self, events: &[InputEvent]) -> (usize, usize) {
            let accepted = self.budget.map_or(events.len(), |b| b.min(events.len()));
            (accepted, events.len())
        }
    }

    impl Backend for Fake {
        fn inject(&mut self, events: &[InputEvent]) -> (usize, usize) {
            let counts = self.take(events);
            self.injected.extend_from_slice(&events[..counts.0]);
            counts
        }
        fn release(&mut self, events: &[InputEvent]) -> (usize, usize) {
            let counts = self.take(events);
            self.released.extend_from_slice(&events[..counts.0]);
            counts
        }
        fn place_cursor(&mut self, position: CursorPoint) -> bool {
            self.placed.push(position);
            true
        }
    }

    fn routes(user_desktop: bool, sign_in_screen: bool, elevation_prompt: bool) -> Routes {
        Routes {
            user_desktop,
            sign_in_screen,
            elevation_prompt,
        }
    }

    fn inject(events: &[Event]) -> ToInjector {
        ToInjector::Inject(Batch::from_events(events).unwrap())
    }

    fn key(usage: u16, pressed: bool) -> Event {
        Event::Key { usage, pressed }
    }

    #[test]
    fn input_on_an_allowed_desktop_is_injected() {
        let mut engine = Engine::new(routes(true, false, false), Desktop::User, Some(false));
        let mut fake = Fake::default();
        let outcome = engine.handle(&inject(&[key(0x04, true), key(0x04, false)]), &mut fake);
        assert_eq!(outcome, Outcome::Done);
        assert_eq!(
            fake.injected,
            [
                InputEvent::Key(KeyEvent::press(0x04)),
                InputEvent::Key(KeyEvent::release(0x04))
            ]
        );
        assert!(!engine.holding());
    }

    #[test]
    fn input_and_placement_for_a_desktop_whose_route_is_off_are_refused() {
        let cases = [
            (routes(false, true, true), Desktop::User, Some(false)),
            (routes(true, false, true), Desktop::Secure, Some(true)),
            (routes(true, true, false), Desktop::Secure, Some(false)),
            (routes(true, true, true), Desktop::Secure, None),
        ];
        for (routes, desktop, locked) in cases {
            let mut engine = Engine::new(routes, desktop, locked);
            let mut fake = Fake::default();
            assert_eq!(
                engine.handle(&inject(&[key(0x04, true)]), &mut fake),
                Outcome::Refused
            );
            assert_eq!(
                engine.handle(&ToInjector::PlaceCursor(Point { x: 1, y: 1 }), &mut fake),
                Outcome::Refused
            );
            assert!(fake.injected.is_empty() && fake.placed.is_empty());
        }
    }

    #[test]
    fn releases_of_held_input_pass_even_once_the_route_is_off() {
        let mut engine = Engine::new(routes(false, true, false), Desktop::Secure, Some(true));
        let mut fake = Fake::default();
        engine.handle(&inject(&[key(0x05, true)]), &mut fake);
        // Unlocked on the secure desktop: now an elevation prompt, whose
        // route is off. The lock change itself releases what is held.
        assert_eq!(engine.lock_state_changed(Some(false), &mut fake), None);
        assert_eq!(fake.released, [InputEvent::Key(KeyEvent::release(0x05))]);
        assert!(!engine.holding());
    }

    #[test]
    fn release_held_passes_only_releases_of_what_is_held() {
        let mut engine = Engine::new(routes(true, false, false), Desktop::User, Some(false));
        let mut fake = Fake::default();
        engine.handle(&inject(&[key(0x06, true)]), &mut fake);
        let release = ToInjector::ReleaseHeld(
            Batch::from_events(&[key(0x06, false), key(0x07, false)]).unwrap(),
        );
        assert_eq!(engine.handle(&release, &mut fake), Outcome::Done);
        assert_eq!(fake.released, [InputEvent::Key(KeyEvent::release(0x06))]);
    }

    #[test]
    fn release_all_releases_keys_and_buttons_once() {
        let mut engine = Engine::new(routes(true, false, false), Desktop::User, Some(false));
        let mut fake = Fake::default();
        engine.handle(
            &inject(&[
                key(0x08, true),
                Event::Button {
                    button: Button::Left,
                    pressed: true,
                },
            ]),
            &mut fake,
        );
        assert_eq!(
            engine.handle(&ToInjector::ReleaseAll, &mut fake),
            Outcome::Done
        );
        assert_eq!(
            fake.released,
            [
                InputEvent::Key(KeyEvent::release(0x08)),
                InputEvent::Pointer(PointerEvent::Button {
                    button: PointerButton::Left,
                    pressed: false
                }),
            ]
        );
        engine.handle(&ToInjector::ReleaseAll, &mut fake);
        assert_eq!(fake.released.len(), 2, "nothing left to release");
    }

    #[test]
    fn a_desktop_change_starts_clean_and_drops_a_stray_release() {
        let mut engine = Engine::new(routes(true, true, false), Desktop::User, Some(false));
        let mut fake = Fake::default();
        engine.handle(&inject(&[key(0x09, true)]), &mut fake);
        // The caller releases on the old desktop, then enters the new one.
        assert_eq!(engine.release_all(&mut fake), None);
        assert_eq!(
            engine.entered(Desktop::Secure, Some(true)),
            FromInjector::Desktop(Desktop::Secure)
        );
        assert_eq!(engine.desktop(), Desktop::Secure);
        // The worker's release of 0x09 arrives late, on the new desktop:
        // never pressed here, so dropped.
        engine.handle(&inject(&[key(0x09, false)]), &mut fake);
        assert!(
            fake.injected
                .iter()
                .all(|e| *e != InputEvent::Key(KeyEvent::release(0x09)))
        );
    }

    #[test]
    fn a_short_injection_is_reported_and_keeps_presses_releasable() {
        let mut engine = Engine::new(routes(true, false, false), Desktop::User, Some(false));
        let mut fake = Fake {
            budget: Some(1),
            ..Fake::default()
        };
        let outcome = engine.handle(&inject(&[key(0x0A, true), key(0x0B, true)]), &mut fake);
        assert_eq!(
            outcome,
            Outcome::Short(FromInjector::InjectionShort {
                accepted: 1,
                sent: 2
            })
        );
        fake.budget = None;
        engine.release_all(&mut fake);
        assert_eq!(
            fake.released.len(),
            2,
            "both presses may be down; both released"
        );
    }

    #[test]
    fn a_short_release_all_keeps_what_was_not_released() {
        let mut engine = Engine::new(routes(true, false, false), Desktop::User, Some(false));
        let mut fake = Fake::default();
        engine.handle(&inject(&[key(0x0C, true), key(0x0D, true)]), &mut fake);
        fake.budget = Some(0);
        assert!(engine.release_all(&mut fake).is_some());
        assert!(engine.holding());
        fake.budget = None;
        assert_eq!(engine.release_all(&mut fake), None);
        assert!(!engine.holding());
    }

    #[test]
    fn a_refused_release_is_expected_only_when_the_secure_desktop_went() {
        use super::InputState::{Moved, Still, Unknown};
        // A UAC prompt closing: everything refused on the secure desktop.
        assert!(refusal_expected(Desktop::Secure, Moved, 0));
        assert!(refusal_expected(Desktop::Secure, Moved, 0));
        assert!(refusal_expected(Desktop::Secure, Moved, 0));
        // Keys held on the user's desktop are never explained by a
        // secure-desktop teardown, whichever path logs them.
        assert!(!refusal_expected(Desktop::User, Moved, 0));
        // Could not tell, or still the input desktop: a stuck-key risk.
        assert!(!refusal_expected(Desktop::Secure, Unknown, 0));
        assert!(!refusal_expected(Desktop::Secure, Still, 0));
        assert!(!refusal_expected(Desktop::Secure, Still, 0));
        // A torn-down desktop refuses everything; part taken is not it.
        assert!(!refusal_expected(Desktop::Secure, Moved, 1));
    }

    #[test]
    fn release_counts_are_reported() {
        let mut engine = Engine::new(routes(true, false, false), Desktop::User, Some(false));
        let mut fake = Fake::default();
        engine.handle(&inject(&[key(0x0C, true), key(0x0D, true)]), &mut fake);
        fake.budget = Some(1);
        let short = engine.release_all_counted(&mut fake).expect("short");
        assert_eq!((short.accepted, short.sent), (1, 2));
    }

    #[test]
    fn short_reports_always_encode() {
        for (accepted, sent) in [(0, 1), (0, 1000), (5, 3), (usize::MAX, usize::MAX), (0, 0)] {
            let report = short(accepted, sent);
            let FromInjector::InjectionShort { accepted, sent } = report else {
                panic!()
            };
            assert!(accepted < sent && sent <= MAX_INPUTS_PER_BATCH);
            let mut out = Vec::new();
            report.encode_into(&mut out).expect("in bounds");
        }
    }
}
