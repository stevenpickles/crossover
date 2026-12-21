//! Which way the worker's injected input goes: through the SYSTEM injector,
//! or through the worker's own `SendInput` (ADR 0024).
//!
//! Pure, and not Windows-gated, so every branch is tested on every CI OS;
//! the Windows injector that uses it only moves bytes.
//!
//! The rules:
//!
//! - **The pipe when it serves this desktop, otherwise local.** Input goes
//!   to the injector only while a verified connection is up, the injector
//!   has reported its routes and the desktop with input, and one of those
//!   routes covers that desktop. Every other case injects locally, exactly
//!   as before the injector existed, which is the fail-closed default.
//! - **The secure desktop needs three agreements.** Input goes to the
//!   injector on the secure desktop only when the injector serves the case
//!   (the machine switch, enforced again on the SYSTEM side), the controlling
//!   peer holds the matching per-peer grant ([`SecureDesktopPermit`]), and
//!   the session's lock state is known. Locked is the sign-in screen, and
//!   unlocked is an elevation prompt. An unknown lock state allows neither.
//! - **A switch of route releases what the old route holds, first.** Keys
//!   pressed locally are released locally before the first event goes to
//!   the pipe, because the injector drops a release it did not see the
//!   press of. Leaving the pipe, the injector is told to release everything
//!   it holds. A key is never pressed on one route and released on the
//!   other, which is the stuck-key class ADR 0024 treats as release-
//!   blocking.

use crossover_desktop_pipe::{Batch, Desktop, FromInjector, Held, MAX_BATCH_EVENTS, RouteSet};
use crossover_platform::{InputEvent, SecureDesktopPermit};

use crate::desktop_events::{from_pipe, to_pipe};

/// Where a batch is injected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// The worker's own `SendInput`.
    Local,
    /// The SYSTEM injector, over the pipe.
    Pipe,
}

/// What to do before injecting on the route [`Router::begin`] chose.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Handover {
    /// Releases to inject locally first: what the local route still holds.
    pub release_locally: Vec<InputEvent>,
    /// Tell the injector to release everything it holds first.
    pub release_pipe: bool,
}

impl Handover {
    /// Whether there is nothing to do.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.release_locally.is_empty() && !self.release_pipe
    }
}

/// The routing state for one worker.
#[derive(Debug)]
pub struct Router {
    connected: bool,
    routes: Option<RouteSet>,
    desktop: Option<Desktop>,
    locked: Option<bool>,
    permit: SecureDesktopPermit,
    last: Route,
    local_held: Held,
}

impl Default for Router {
    fn default() -> Self {
        Self::new()
    }
}

impl Router {
    /// No injector connected: everything local.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            connected: false,
            routes: None,
            desktop: None,
            locked: None,
            permit: SecureDesktopPermit {
                sign_in_screen: false,
                elevation_prompt: false,
            },
            last: Route::Local,
            local_held: Held::new(),
        }
    }

    /// A verified connection to the injector is up. Nothing goes to it until
    /// it has reported its routes and desktop.
    pub const fn connected(&mut self) {
        self.connected = true;
        self.routes = None;
        self.desktop = None;
    }

    /// The connection is gone. The injector released what it held when it
    /// saw the pipe close (or died, in which case the worker's next releases
    /// go locally and release the same keys there).
    pub const fn disconnected(&mut self) {
        self.connected = false;
        self.routes = None;
        self.desktop = None;
        if matches!(self.last, Route::Pipe) {
            self.last = Route::Local;
        }
    }

    /// A report from the injector. Returns the new desktop when it changed.
    pub const fn report(&mut self, report: &FromInjector) -> Option<Desktop> {
        match *report {
            FromInjector::Routes(routes) => {
                self.routes = Some(routes);
                None
            }
            FromInjector::Desktop(desktop) => {
                let changed = !matches!(
                    (self.desktop, desktop),
                    (Some(Desktop::User), Desktop::User) | (Some(Desktop::Secure), Desktop::Secure)
                );
                self.desktop = Some(desktop);
                if changed { Some(desktop) } else { None }
            }
            FromInjector::Cursor(_) | FromInjector::InjectionShort { .. } => None,
        }
    }

    /// The session's lock state, as the worker last read it: `None` when
    /// Windows could not say.
    pub const fn set_locked(&mut self, locked: Option<bool>) {
        self.locked = locked;
    }

    /// Which secure-desktop screens the controlling peer may drive. Nothing,
    /// whenever no peer controls this machine.
    pub const fn set_permit(&mut self, permit: SecureDesktopPermit) {
        self.permit = permit;
    }

    /// The desktop with input, as the injector last reported it.
    #[must_use]
    pub const fn desktop(&self) -> Option<Desktop> {
        self.desktop
    }

    /// Whether input would go through the injector now.
    #[must_use]
    pub fn route(&self) -> Route {
        let served = self.connected
            && match self.desktop {
                Some(Desktop::User) => self.routes.is_some_and(|routes| routes.user_desktop),
                Some(Desktop::Secure) => self.secure_desktop_permitted(self.permit),
                None => false,
            };
        if served { Route::Pipe } else { Route::Local }
    }

    /// Whether the secure desktop, if it has input now, is one the
    /// injector may drive for a peer holding `permit`: the machine switch,
    /// the peer's grant and the lock state all agree.
    fn secure_desktop_permitted(&self, permit: SecureDesktopPermit) -> bool {
        self.routes.is_some_and(|routes| {
            RouteSet {
                user_desktop: false,
                sign_in_screen: routes.sign_in_screen && permit.sign_in_screen,
                elevation_prompt: routes.elevation_prompt && permit.elevation_prompt,
            }
            .allows(Desktop::Secure, self.locked)
        })
    }

    /// Whether the injector would drive the secure desktop for this peer,
    /// for a caller that already knows the input desktop is not the user's
    /// though the injector may not have reported the switch yet. Deciding
    /// from the reported desktop alone raced the report and gave up grants
    /// the injector was about to serve.
    #[must_use]
    pub fn would_serve_secure_desktop(&self) -> bool {
        self.would_serve_secure_desktop_for(self.permit)
    }

    /// [`Self::would_serve_secure_desktop`] for a peer holding `permit`
    /// rather than the permit in force: whether a peer asking for control
    /// could be served here, asked before it is granted (feature/213).
    #[must_use]
    pub fn would_serve_secure_desktop_for(&self, permit: SecureDesktopPermit) -> bool {
        self.connected && self.secure_desktop_permitted(permit)
    }

    /// Whether the injector drives the secure desktop for this peer now, so
    /// the worker can keep a grant it would otherwise give up there.
    #[must_use]
    pub fn serves_secure_desktop(&self) -> bool {
        matches!(self.desktop, Some(Desktop::Secure)) && self.route() == Route::Pipe
    }

    /// Choose the route for the next batch, and what must be released before
    /// it if the route changed.
    pub fn begin(&mut self) -> (Route, Handover) {
        let route = self.route();
        let mut handover = Handover::default();
        if route != self.last {
            match route {
                Route::Pipe => {
                    handover.release_locally = self
                        .local_held
                        .release_all()
                        .events()
                        .iter()
                        .map(from_pipe)
                        .collect();
                }
                Route::Local => handover.release_pipe = self.connected,
            }
            self.last = route;
        }
        (route, handover)
    }

    /// Record a batch injected locally: `fully_accepted` when `SendInput`
    /// took every event, so a partial batch still counts its presses as held.
    pub fn injected_locally(&mut self, events: &[InputEvent], fully_accepted: bool) {
        for batch in pipe_batches(events) {
            self.local_held.commit(&batch, fully_accepted);
        }
    }

    /// Whether anything injected locally may still be held.
    #[must_use]
    pub fn holds_locally(&self) -> bool {
        !self.local_held.is_empty()
    }
}

/// `events` in the pipe's form, split into batches the codec accepts. Keys
/// the pipe cannot carry are left out, as `SendInput` would skip them.
#[must_use]
pub fn pipe_batches(events: &[InputEvent]) -> Vec<Batch> {
    let converted: Vec<_> = events.iter().filter_map(to_pipe).collect();
    converted
        .chunks(MAX_BATCH_EVENTS)
        .filter_map(|chunk| Batch::from_events(chunk).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use crossover_desktop_pipe::{Desktop, FromInjector, MAX_BATCH_EVENTS, RouteSet};
    use crossover_platform::{InputEvent, KeyEvent, PointerEvent, SecureDesktopPermit};

    use super::{Handover, Route, Router, pipe_batches};

    const USER_DESKTOP: RouteSet = RouteSet {
        user_desktop: true,
        sign_in_screen: false,
        elevation_prompt: false,
    };

    fn serving(served: RouteSet, desktop: Desktop) -> Router {
        let mut router = Router::new();
        router.connected();
        router.report(&FromInjector::Routes(served));
        router.report(&FromInjector::Desktop(desktop));
        router
    }

    fn key(usage: u16, pressed: bool) -> InputEvent {
        InputEvent::Key(if pressed {
            KeyEvent::press(usage)
        } else {
            KeyEvent::release(usage)
        })
    }

    #[test]
    fn with_no_injector_everything_is_local() {
        let mut router = Router::new();
        assert_eq!(router.begin(), (Route::Local, Handover::default()));
    }

    #[test]
    fn nothing_goes_to_the_pipe_before_the_injector_reports() {
        let mut router = Router::new();
        router.connected();
        assert_eq!(router.route(), Route::Local);
        router.report(&FromInjector::Routes(USER_DESKTOP));
        assert_eq!(router.route(), Route::Local, "desktop not reported yet");
        router.report(&FromInjector::Desktop(Desktop::User));
        assert_eq!(router.route(), Route::Pipe);
    }

    #[test]
    fn the_user_desktop_goes_to_the_pipe_only_with_its_route() {
        assert_eq!(serving(USER_DESKTOP, Desktop::User).route(), Route::Pipe);
        let secure_only = RouteSet {
            user_desktop: false,
            sign_in_screen: true,
            elevation_prompt: true,
        };
        assert_eq!(serving(secure_only, Desktop::User).route(), Route::Local);
    }

    const ALL: RouteSet = RouteSet {
        user_desktop: true,
        sign_in_screen: true,
        elevation_prompt: true,
    };

    const BOTH: SecureDesktopPermit = SecureDesktopPermit {
        sign_in_screen: true,
        elevation_prompt: true,
    };

    #[test]
    fn the_secure_desktop_stays_local_without_a_permit() {
        let mut router = serving(ALL, Desktop::Secure);
        router.set_locked(Some(true));
        assert_eq!(router.route(), Route::Local);
        router.set_locked(Some(false));
        assert_eq!(router.route(), Route::Local);
        assert!(!router.serves_secure_desktop());
    }

    #[test]
    fn the_sign_in_screen_needs_the_route_the_grant_and_a_locked_session() {
        let mut router = serving(ALL, Desktop::Secure);
        router.set_permit(SecureDesktopPermit {
            sign_in_screen: true,
            elevation_prompt: false,
        });
        router.set_locked(Some(true));
        assert_eq!(router.route(), Route::Pipe);
        assert!(router.serves_secure_desktop());
        // Unlocked is an elevation prompt, which this peer may not drive.
        router.set_locked(Some(false));
        assert_eq!(router.route(), Route::Local);
        // Unknown allows neither.
        router.set_locked(None);
        assert_eq!(router.route(), Route::Local);

        // The machine switch off: no route, whatever the grant.
        let mut no_switch = serving(
            RouteSet {
                sign_in_screen: false,
                ..ALL
            },
            Desktop::Secure,
        );
        no_switch.set_permit(BOTH);
        no_switch.set_locked(Some(true));
        assert_eq!(no_switch.route(), Route::Local);
    }

    #[test]
    fn an_elevation_prompt_needs_the_route_the_grant_and_an_unlocked_session() {
        let mut router = serving(ALL, Desktop::Secure);
        router.set_permit(SecureDesktopPermit {
            sign_in_screen: false,
            elevation_prompt: true,
        });
        router.set_locked(Some(false));
        assert_eq!(router.route(), Route::Pipe);
        router.set_locked(Some(true));
        assert_eq!(router.route(), Route::Local);
    }

    #[test]
    fn the_permit_does_not_open_the_user_desktop() {
        let mut router = serving(
            RouteSet {
                user_desktop: false,
                ..ALL
            },
            Desktop::User,
        );
        router.set_permit(BOTH);
        router.set_locked(Some(false));
        assert_eq!(router.route(), Route::Local);
    }

    /// The worker learns the secure desktop has input (its own injection
    /// fails) before the injector reports the switch. The decision to keep
    /// the grant must not wait for that report: it raced it on hardware and
    /// gave up a grant the injector was about to serve.
    #[test]
    fn keeping_the_grant_does_not_wait_for_the_injectors_report() {
        // Still reported as the user's desktop.
        let mut router = serving(ALL, Desktop::User);
        router.set_permit(SecureDesktopPermit {
            sign_in_screen: true,
            elevation_prompt: false,
        });
        router.set_locked(Some(true));
        assert!(!router.serves_secure_desktop());
        assert!(router.would_serve_secure_desktop());
        // The same three agreements still hold: no grant for an elevation
        // prompt, so an unlocked session is not served.
        router.set_locked(Some(false));
        assert!(!router.would_serve_secure_desktop());
        // Nor without the injector.
        router.set_locked(Some(true));
        router.disconnected();
        assert!(!router.would_serve_secure_desktop());
    }

    /// Before a peer controls this machine no permit is in force, so the
    /// question for a request is asked of the requesting peer's grant — by
    /// the same three agreements, and without changing what is in force
    /// (feature/213).
    #[test]
    fn a_requesting_peer_is_judged_by_its_own_grant_not_the_one_in_force() {
        const SIGN_IN: SecureDesktopPermit = SecureDesktopPermit {
            sign_in_screen: true,
            elevation_prompt: false,
        };
        let mut router = serving(ALL, Desktop::Secure);
        router.set_locked(Some(true));
        assert!(!router.would_serve_secure_desktop());
        assert!(router.would_serve_secure_desktop_for(SIGN_IN));
        assert!(!router.would_serve_secure_desktop_for(SecureDesktopPermit::default()));
        // Asking changed nothing: still nothing is permitted, so local.
        assert_eq!(router.route(), Route::Local);
        // Unlocked is an elevation prompt, which that grant does not cover.
        router.set_locked(Some(false));
        assert!(!router.would_serve_secure_desktop_for(SIGN_IN));

        // The machine switch off: refused whatever the grant.
        let mut no_switch = serving(
            RouteSet {
                sign_in_screen: false,
                ..ALL
            },
            Desktop::Secure,
        );
        no_switch.set_locked(Some(true));
        assert!(!no_switch.would_serve_secure_desktop_for(BOTH));
    }

    #[test]
    fn withdrawing_the_permit_mid_control_releases_the_injector() {
        let mut router = serving(ALL, Desktop::Secure);
        router.set_permit(BOTH);
        router.set_locked(Some(true));
        assert_eq!(router.begin().0, Route::Pipe);
        router.set_permit(SecureDesktopPermit::default());
        let (route, handover) = router.begin();
        assert_eq!(route, Route::Local);
        assert!(handover.release_pipe);
    }

    #[test]
    fn keys_held_locally_are_released_locally_before_the_pipe_takes_over() {
        let mut router = Router::new();
        router.injected_locally(&[key(0x04, true), key(0xE1, true), key(0x05, true)], true);
        router.injected_locally(&[key(0x05, false)], true);
        assert!(router.holds_locally());

        router.connected();
        router.report(&FromInjector::Routes(USER_DESKTOP));
        router.report(&FromInjector::Desktop(Desktop::User));
        let (route, handover) = router.begin();
        assert_eq!(route, Route::Pipe);
        assert_eq!(
            handover.release_locally,
            vec![key(0x04, false), key(0xE1, false)]
        );
        assert!(!handover.release_pipe);
        assert!(!router.holds_locally());
        // Only once.
        assert_eq!(router.begin(), (Route::Pipe, Handover::default()));
    }

    #[test]
    fn a_partly_accepted_local_batch_still_counts_its_presses() {
        let mut router = Router::new();
        router.injected_locally(&[key(0x04, true)], true);
        router.injected_locally(&[key(0x04, false), key(0x06, true)], false);
        router.connected();
        router.report(&FromInjector::Routes(USER_DESKTOP));
        router.report(&FromInjector::Desktop(Desktop::User));
        let (_, handover) = router.begin();
        assert_eq!(
            handover.release_locally,
            vec![key(0x04, false), key(0x06, false)]
        );
    }

    #[test]
    fn leaving_the_pipe_for_a_desktop_it_does_not_serve_releases_the_injector() {
        let mut router = serving(USER_DESKTOP, Desktop::User);
        assert_eq!(router.begin().0, Route::Pipe);
        assert_eq!(
            router.report(&FromInjector::Desktop(Desktop::Secure)),
            Some(Desktop::Secure)
        );
        let (route, handover) = router.begin();
        assert_eq!(route, Route::Local);
        assert!(handover.release_pipe);
        assert!(handover.release_locally.is_empty());
    }

    #[test]
    fn a_lost_connection_falls_back_to_local_without_a_pipe_release() {
        let mut router = serving(USER_DESKTOP, Desktop::User);
        assert_eq!(router.begin().0, Route::Pipe);
        router.disconnected();
        assert_eq!(router.begin(), (Route::Local, Handover::default()));
    }

    #[test]
    fn a_reconnection_must_report_again_before_input_follows_it() {
        let mut router = serving(USER_DESKTOP, Desktop::User);
        router.disconnected();
        router.connected();
        assert_eq!(router.route(), Route::Local);
    }

    #[test]
    fn only_a_real_desktop_change_is_reported_as_one() {
        let mut router = serving(USER_DESKTOP, Desktop::User);
        assert_eq!(router.report(&FromInjector::Desktop(Desktop::User)), None);
        assert_eq!(
            router.report(&FromInjector::Desktop(Desktop::Secure)),
            Some(Desktop::Secure)
        );
    }

    #[test]
    fn long_inputs_are_split_into_batches_the_codec_accepts() {
        let motion = InputEvent::Pointer(PointerEvent::Motion { dx: 1, dy: 0 });
        let events = vec![motion; MAX_BATCH_EVENTS + 3];
        let batches = pipe_batches(&events);
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0].len(), MAX_BATCH_EVENTS);
        assert_eq!(batches[1].len(), 3);
        // A key the pipe cannot carry is left out, as SendInput skips it.
        assert!(pipe_batches(&[key(0x01, true)]).is_empty());
    }
}
