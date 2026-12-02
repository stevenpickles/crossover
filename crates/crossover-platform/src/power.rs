//! System power transitions: "this machine just woke up" and "this machine
//! is about to sleep" (docs/ARCHITECTURE.md §4, §5.3).
//!
//! This trait exists because of a reconnect that took 15–30 s after a
//! laptop woke from sleep (hardware check, 2026-12-01). Nothing else the
//! worker can see says "the session you are holding died while you were
//! not running": a TCP connection carries no traffic during sleep, so on
//! wake it looks exactly as healthy as it did at suspend, and the only way
//! the session layer found out otherwise was its keepalive timeout — up to
//! 15 s of a dead session posing as a live one, with the reconnect backoff
//! waiting behind it.
//!
//! The OS knows precisely when it resumed, so the session layer is told
//! directly. What it does with that is core's business
//! (`crossover_core::resume`); this module only carries the fact across the
//! platform boundary.
//!
//! **Suspend is reported too** ([`SystemResumeSource::subscribe_suspend`]),
//! for the mirror-image fault (hardware check, 2026-12-01, feature/193): a
//! controlled machine put to sleep gives its peer no notice, so the
//! controller's cursor stayed parked on a sleeping screen until the
//! controller's own keepalive gave up 15 s later. Ending the session at
//! suspend lets the peer see a clean close at once. It is a race against
//! the power transition and may lose — the keepalive remains the backstop —
//! but when it wins, the user gets their cursor back immediately.
//!
//! **The console display's power state is reported as well**
//! ([`SystemResumeSource::subscribe_display`], feature/195): a controlled
//! machine whose display turns off stops being controlled
//! (`crossover_core::resume`). The reason is a laptop with only Modern
//! Standby, where Windows logged the screen turning off as standby began.

/// Callback invoked once per reported power transition (a resume, or for a
/// suspend subscription, a suspend).
///
/// Carries no data: which subscription it was handed to says which
/// transition happened, and that is the whole message.
pub type ResumeListener = Box<dyn Fn() + Send + Sync>;

/// The power state of the machine's own display, as the OS reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayPower {
    /// The display is on.
    On,
    /// The display is dimmed.
    Dimmed,
    /// The display is off.
    Off,
}

/// Callback invoked with each display power state the platform reports.
pub type DisplayListener = Box<dyn Fn(DisplayPower) + Send + Sync>;

/// A live resume (or suspend, or display) subscription. Dropping it unsubscribes; after the drop
/// returns, the listener is not invoked again.
///
/// A trait object rather than a concrete type so each platform can hold
/// whatever OS registration it needs (on Windows, a power-notification
/// handle plus the context it points at) without naming it here.
pub trait ResumeSubscription: Send {}

/// The subscription a platform with no resume notification hands out: it
/// holds nothing and unsubscribes from nothing.
#[derive(Debug, Default)]
pub struct NoResumeSubscription;

impl ResumeSubscription for NoResumeSubscription {}

/// The platform could not subscribe to power notifications.
///
/// Never fatal to a run: the keepalive still detects a dead session on its
/// own, only more slowly. The caller logs it and carries on.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("could not subscribe to system power notifications: {reason}")]
pub struct ResumeSubscribeError {
    /// What the OS said.
    pub reason: String,
}

/// Tells the application when the system has resumed from sleep or
/// hibernation, and — where the platform can say — when it is about to
/// suspend.
///
/// Contract:
///
/// - The listener is invoked **at most once per resume**, on an arbitrary
///   thread, and must return quickly without blocking — on Windows it runs
///   on a system thread the power manager owns.
/// - A resume the platform cannot see is simply not reported. Missing one
///   costs a slower reconnect (the keepalive still catches the dead
///   session), never correctness, so implementations must not invent
///   resumes to be safe.
/// - Must not panic, in `subscribe` or in delivery.
///
/// The same contract holds for suspends delivered through
/// [`Self::subscribe_suspend`], with one addition: the listener runs while
/// the OS is waiting to put the machine to sleep, so it must do no more
/// than signal. The work it starts happens elsewhere, and the OS does not
/// wait for it.
pub trait SystemResumeSource: std::fmt::Debug + Send + Sync {
    /// Start delivering resumes to `listener` until the returned
    /// subscription is dropped.
    ///
    /// # Errors
    ///
    /// [`ResumeSubscribeError`] if the OS refused the registration.
    fn subscribe(
        &self,
        listener: ResumeListener,
    ) -> Result<Box<dyn ResumeSubscription>, ResumeSubscribeError>;

    /// Start delivering "the system is about to suspend" to `listener`
    /// until the returned subscription is dropped — at most once per
    /// suspend, on an arbitrary thread, under the same no-blocking,
    /// no-panic rules as [`Self::subscribe`].
    ///
    /// The default reports nothing: a platform that cannot see a suspend
    /// coming leaves the peer to notice by keepalive, exactly as before
    /// suspend notification existed. Implementations must not guess one —
    /// a reported suspend ends every session, so a false one is a dropped
    /// connection the user did not ask for.
    ///
    /// # Errors
    ///
    /// [`ResumeSubscribeError`] if the OS refused the registration.
    fn subscribe_suspend(
        &self,
        listener: ResumeListener,
    ) -> Result<Box<dyn ResumeSubscription>, ResumeSubscribeError> {
        drop(listener);
        Ok(Box::new(NoResumeSubscription))
    }

    /// Start delivering the console display's power state to `listener`
    /// until the returned subscription is dropped — on an arbitrary thread,
    /// under the same no-blocking, no-panic rules as [`Self::subscribe`].
    ///
    /// This reports *states*, not transitions: a platform may deliver the
    /// current state when the subscription is made, may not, and may repeat
    /// one. What counts as the display turning off is the listener's
    /// business, so that it is decided once, in portable code.
    ///
    /// The default reports nothing. Implementations must not guess a state:
    /// a display reported off ends a peer's control of this machine.
    ///
    /// # Errors
    ///
    /// [`ResumeSubscribeError`] if the OS refused the registration.
    fn subscribe_display(
        &self,
        listener: DisplayListener,
    ) -> Result<Box<dyn ResumeSubscription>, ResumeSubscribeError> {
        drop(listener);
        Ok(Box::new(NoResumeSubscription))
    }
}

/// A [`SystemResumeSource`] for platforms with no implementation yet: it
/// accepts the subscriptions and never reports a resume, a suspend or a
/// display state.
///
/// Silence is the honest answer here — the run behaves exactly as it did
/// before resume notification existed, and keeping it in this crate means
/// core needs no `cfg` to stay buildable on every OS.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoResumeSource;

impl SystemResumeSource for NoResumeSource {
    fn subscribe(
        &self,
        _listener: ResumeListener,
    ) -> Result<Box<dyn ResumeSubscription>, ResumeSubscribeError> {
        Ok(Box::new(NoResumeSubscription))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{NoResumeSource, SystemResumeSource};

    #[test]
    fn the_portable_fallback_subscribes_and_never_reports() {
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        let subscription = NoResumeSource
            .subscribe(Box::new(move || {
                seen.fetch_add(1, Ordering::Relaxed);
            }))
            .expect("the fallback never refuses");
        let seen = Arc::clone(&calls);
        let suspend = NoResumeSource
            .subscribe_suspend(Box::new(move || {
                seen.fetch_add(1, Ordering::Relaxed);
            }))
            .expect("the fallback never refuses");
        let seen = Arc::clone(&calls);
        let display = NoResumeSource
            .subscribe_display(Box::new(move |_| {
                seen.fetch_add(1, Ordering::Relaxed);
            }))
            .expect("the fallback never refuses");
        drop(subscription);
        drop(suspend);
        drop(display);
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }
}
