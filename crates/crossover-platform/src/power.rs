//! System power transitions: "this machine just woke up"
//! (docs/ARCHITECTURE.md §4, §5.3).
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
//! Deliberately **resume only**. Suspend is not reported: there is nothing
//! useful to do at suspend — the process is about to stop running, and a
//! polite close sent then races the network going down — and a signal
//! nobody acts on is surface without value.

/// Callback invoked once per system resume.
///
/// Carries no data: "the system resumed" is the whole message.
pub type ResumeListener = Box<dyn Fn() + Send + Sync>;

/// A live resume subscription. Dropping it unsubscribes; after the drop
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
#[error("could not subscribe to system resume notifications: {reason}")]
pub struct ResumeSubscribeError {
    /// What the OS said.
    pub reason: String,
}

/// Tells the application when the system has resumed from sleep or
/// hibernation.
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
}

/// A [`SystemResumeSource`] for platforms with no implementation yet: it
/// accepts the subscription and never reports a resume.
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
        drop(subscription);
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }
}
