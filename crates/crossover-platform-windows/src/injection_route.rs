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
//! - **The secure desktop stays local here.** The worker does not know
//!   whether the session is locked, which is what tells the sign-in route
//!   from the elevation route, so it treats that as unknown and allows
//!   neither. The secure-desktop routes are switched on by the slice that
//!   adds the per-peer grants.
//! - **A switch of route releases what the old route holds, first.** Keys
//!   pressed locally are released locally before the first event goes to
//!   the pipe, because the injector drops a release it did not see the
//!   press of. Leaving the pipe, the injector is told to release everything
//!   it holds. A key is never pressed on one route and released on the
//!   other, which is the stuck-key class ADR 0024 treats as release-
//!   blocking.

use crossover_desktop_pipe::{Batch, Desktop, FromInjector, Held, MAX_BATCH_EVENTS, RouteSet};
use crossover_platform::InputEvent;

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

    /// Whether input would go through the injector now.
    #[must_use]
    pub fn route(&self) -> Route {
        let served = self.connected
            && match (self.routes, self.desktop) {
                // The lock state is unknown on this side, so only the user
                // desktop's route can match (see the module notes).
                (Some(routes), Some(desktop)) => routes.allows(desktop, None),
                _ => false,
            };
        if served { Route::Pipe } else { Route::Local }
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
    use crossover_platform::{InputEvent, KeyEvent, PointerEvent};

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

    #[test]
    fn the_secure_desktop_stays_local_whatever_the_routes() {
        let all = RouteSet {
            user_desktop: true,
            sign_in_screen: true,
            elevation_prompt: true,
        };
        assert_eq!(serving(all, Desktop::Secure).route(), Route::Local);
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
