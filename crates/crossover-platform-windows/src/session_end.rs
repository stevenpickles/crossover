//! Telling the worker its Windows session is ending, so it releases input and
//! exits before Windows ends it (feature/187).
//!
//! At shutdown, restart, or logoff Windows sends every top-level window
//! `WM_QUERYENDSESSION` and then `WM_ENDSESSION`; once a process returns from
//! `WM_ENDSESSION` it may be terminated at any moment. The worker's only
//! top-level window is the input-capture pump's (the clipboard and
//! virtual-file windows are message-only, which Windows does not ask), so
//! that window's procedure is where the news arrives — on the pump thread,
//! the thread the low-level hooks also run on.
//!
//! The window procedure therefore does the least it can on that thread: it
//! tears capture down (local input acts locally again at once), calls
//! [`SessionEnd::begin`] — which runs the listener the application
//! registered, a non-blocking wake — and then holds `WM_ENDSESSION` for at
//! most [`SESSION_END_GRACE`] while the application ends control (sending
//! `ReleaseAllInput` to the peer), finishes its run, and exits the process
//! with the dedicated code `WorkerExit::SESSION_ENDED`
//! ([`crate::worker_supervisor`]). The exit ends the wait. The code tells the
//! service the worker left for the end of its session: it relaunches it only
//! if the session turns out to continue (a cancelled shutdown), never into a
//! logoff or a shutdown.
//!
//! `WM_ENDSESSION` arriving with `ENDSESSION_CLOSEAPP` — the Restart Manager
//! asking the process to close so an installer can replace its files — is
//! handled the same way, deliberately: the worker releases input and exits,
//! and the service relaunches it once the settle window has passed, as for a
//! cancelled shutdown. An upgrade that replaces the binaries stops the
//! service first, so no relaunch races it.
//!
//! This half is plain `std` and deliberately not Windows-gated, like
//! [`crate::worker_supervisor`]: the coordination is unit-tested on every CI
//! OS, and the application can register its listener unconditionally — off
//! Windows nothing ever begins a session end, so the listener never runs.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

/// The longest the capture window holds `WM_ENDSESSION` while the
/// application releases input and exits. Kept well inside the few seconds
/// after which Windows starts listing the process as preventing shutdown;
/// the work it covers (one release message, the run's teardown) takes a
/// fraction of it.
pub const SESSION_END_GRACE: Duration = Duration::from_millis(1_500);

/// A callback run once when the session starts ending. Runs on the thread
/// that delivered the news (the input pump), so it must only wake whoever
/// does the work — never block.
type Listener = Box<dyn Fn() + Send + Sync>;

/// One process's knowledge that its session is ending, and who to tell.
pub struct SessionEnd {
    ending: AtomicBool,
    listener: Mutex<Option<Listener>>,
}

impl SessionEnd {
    /// Not ending, nobody listening.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ending: AtomicBool::new(false),
            listener: Mutex::new(None),
        }
    }

    /// Register the listener, replacing any earlier one. If the session has
    /// already started ending, it runs at once, so a late registration
    /// cannot miss the news.
    pub fn set_listener(&self, listener: Listener) {
        let mut slot = self.listener.lock().unwrap_or_else(PoisonError::into_inner);
        if self.ending.load(Ordering::SeqCst) {
            listener();
        }
        *slot = Some(listener);
    }

    /// The session is ending: record it and run the listener. Only the first
    /// call acts. Returns whether a listener was told — that is, whether
    /// anything will be releasing input and exiting, and so whether the
    /// caller should wait for it.
    pub fn begin(&self) -> bool {
        let slot = self.listener.lock().unwrap_or_else(PoisonError::into_inner);
        if self.ending.swap(true, Ordering::SeqCst) {
            return false;
        }
        match slot.as_ref() {
            Some(listener) => {
                listener();
                true
            }
            None => false,
        }
    }

    /// Whether the session has started ending.
    #[must_use]
    pub fn is_ending(&self) -> bool {
        self.ending.load(Ordering::SeqCst)
    }
}

impl Default for SessionEnd {
    fn default() -> Self {
        Self::new()
    }
}

/// The process's session-end state: the capture window reports into it, the
/// application listens to it.
static PROCESS: SessionEnd = SessionEnd::new();

/// Register what to do when this process's Windows session starts ending —
/// wake the task that releases input and ends the run. The callback runs at
/// most once, on the input pump's thread, and must not block.
pub fn on_session_end(listener: impl Fn() + Send + Sync + 'static) {
    PROCESS.set_listener(Box::new(listener));
}

/// Whether this process's session has started ending. The application then
/// exits with `WorkerExit::SESSION_ENDED`, whatever ended its run, so the
/// service relaunches it only if the session survives.
#[must_use]
pub fn is_ending() -> bool {
    PROCESS.is_ending()
}

/// Mark the session as ending and tell the listener; see
/// [`SessionEnd::begin`]. Called by the capture window's procedure.
// Only the Windows capture window calls it; the module itself is built
// everywhere so its logic is tested everywhere.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn begin() -> bool {
    PROCESS.begin()
}

/// The longest a starting `crossover run` waits while its session is logging
/// off. Past it, `run` starts anyway: should the flag ever stay set after a
/// cancelled shutdown, the worker must still come back. The service's window
/// for a waiting worker's exit codes must outlast it
/// ([`crate::worker_supervisor::WorkerSupervisorConfig::session_end_exit_window_ms`]).
pub const LOGOFF_WAIT_CAP: Duration = Duration::from_mins(1);

/// Whether this process's own Windows session is logging off, as part of a
/// shutdown or restart or not (`SM_SHUTTINGDOWN`). Only meaningful in the
/// user's session: it is documented for the caller's *current* session, so
/// the service, in session 0, cannot ask it about the user's. Not documented,
/// and unverified until a hardware check: its value while Windows shows
/// "apps are preventing shutdown", and that it clears after Cancel.
#[cfg(windows)]
#[must_use]
pub fn session_is_logging_off() -> bool {
    use windows::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_SHUTTINGDOWN};
    // SAFETY: GetSystemMetrics takes a plain index and has no preconditions.
    unsafe { GetSystemMetrics(SM_SHUTTINGDOWN) != 0 }
}

/// Never, off Windows: the notion is Windows' own.
#[cfg(not(windows))]
#[must_use]
pub fn session_is_logging_off() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::SessionEnd;

    fn counting() -> (Arc<AtomicUsize>, Box<dyn Fn() + Send + Sync>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let listener = Box::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
        });
        (calls, listener)
    }

    /// A smoke test: the session running the tests is not logging off.
    #[test]
    fn an_ordinary_session_is_not_logging_off() {
        assert!(!super::session_is_logging_off());
    }

    #[test]
    fn begin_tells_the_listener_once() {
        let end = SessionEnd::new();
        let (calls, listener) = counting();
        end.set_listener(listener);
        assert!(!end.is_ending());

        assert!(end.begin());
        assert!(end.is_ending());
        // A second WM_ENDSESSION (or any repeat) changes nothing.
        assert!(!end.begin());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    /// With nobody listening (no run in progress), there is nothing to wait
    /// for: the window procedure must return at once.
    #[test]
    fn begin_without_a_listener_asks_for_no_wait() {
        let end = SessionEnd::new();
        assert!(!end.begin());
        assert!(end.is_ending());
    }

    #[test]
    fn a_listener_registered_after_the_news_still_hears_it() {
        let end = SessionEnd::new();
        let _ = end.begin();
        let (calls, listener) = counting();
        end.set_listener(listener);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_replaced_listener_is_not_told() {
        let end = SessionEnd::new();
        let (first_calls, first) = counting();
        let (second_calls, second) = counting();
        end.set_listener(first);
        end.set_listener(second);
        assert!(end.begin());
        assert_eq!(first_calls.load(Ordering::SeqCst), 0);
        assert_eq!(second_calls.load(Ordering::SeqCst), 1);
    }
}
