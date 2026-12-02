//! "The system just resumed", fanned out to every session holder
//! (docs/ARCHITECTURE.md §5.3).
//!
//! A machine that slept took its TCP sessions with it, but nothing on the
//! socket says so: on wake the session looks exactly as healthy as it did at
//! suspend, and without help the session layer learns otherwise only when
//! its keepalive times out — 15 s of a dead session posing as a live one,
//! with the reconnect waiting behind it. The hardware check of 2026-12-01
//! measured 15–30 s from wake to working on the laptop that dials out.
//!
//! The platform knows exactly when it resumed
//! ([`crossover_platform::SystemResumeSource`]); this module turns that one
//! callback into something any number of async session holders can wait on:
//!
//! - [`ResumeNotifier`] is the sending half. The platform callback calls
//!   [`ResumeNotifier::notify`] from whatever thread the OS chose; it never
//!   blocks and never allocates per resume.
//! - [`ResumeWatch`] is one holder's view. [`ResumeWatch::resumed`] completes
//!   once per resume that happened *after the watch was made*.
//!
//! Bounded by construction: the channel underneath is a `watch` over a
//! generation counter, so however many resumes arrive while a holder is
//! busy, it holds one value and the holder sees "at least one resume since
//! you last looked" — which is all a holder can act on anyway.

use std::sync::Arc;

use tokio::sync::watch;

use crossover_platform::{ResumeSubscribeError, ResumeSubscription, SystemResumeSource};

/// The sending half: tells every [`ResumeWatch`] the system resumed.
///
/// Cheap to clone; every clone notifies the same watchers.
#[derive(Debug, Clone)]
pub struct ResumeNotifier {
    generation: Arc<watch::Sender<u64>>,
}

impl Default for ResumeNotifier {
    fn default() -> Self {
        Self::new()
    }
}

impl ResumeNotifier {
    /// A notifier with no resumes yet.
    #[must_use]
    pub fn new() -> Self {
        let (generation, _) = watch::channel(0);
        Self {
            generation: Arc::new(generation),
        }
    }

    /// Report one system resume to every watch.
    ///
    /// Synchronous and non-blocking, so it is safe to call straight from a
    /// platform callback on an OS-owned thread. Deliberately does **not**
    /// log: a log writer may block (a file on a slow disk, a full pipe), and
    /// stalling the power manager's thread is not this process's to do. The
    /// line a post-wake log needs is written by [`log_resumes`] on the async
    /// side instead.
    pub fn notify(&self) {
        self.generation.send_modify(|g| *g = g.wrapping_add(1));
    }

    /// A watch that sees every resume notified from now on, and none before.
    ///
    /// Each holder must take its own: a watch made *after* a resume must not
    /// mistake that resume for one that happened to it, or a session
    /// established just after waking would be ended on arrival.
    #[must_use]
    pub fn watch(&self) -> ResumeWatch {
        ResumeWatch {
            generation: self.generation.subscribe(),
        }
    }

    /// Subscribe this notifier to the platform's resume notifications.
    ///
    /// The returned subscription must be kept alive for as long as resumes
    /// should be heard; dropping it unsubscribes.
    ///
    /// # Errors
    ///
    /// [`ResumeSubscribeError`] if the platform refused. Never fatal to a
    /// run — the keepalive still catches a dead session, only later — so the
    /// caller logs it and carries on.
    pub fn attach(
        &self,
        source: &dyn SystemResumeSource,
    ) -> Result<Box<dyn ResumeSubscription>, ResumeSubscribeError> {
        let notifier = self.clone();
        source.subscribe(Box::new(move || notifier.notify()))
    }
}

/// One session holder's view of system resumes.
///
/// Deliberately not `Clone`: a clone would inherit its original's idea of
/// which resumes were already seen, which is exactly the trap
/// [`ResumeNotifier::watch`] exists to avoid. Take a fresh watch instead.
#[derive(Debug)]
pub struct ResumeWatch {
    generation: watch::Receiver<u64>,
}

impl ResumeWatch {
    /// A watch that never reports a resume: for callers (and tests) with no
    /// resume source at all.
    #[must_use]
    pub fn never() -> Self {
        // The sender is dropped at once, which `resumed` reads as "no more
        // resumes, ever" and pends on.
        ResumeNotifier::new().watch()
    }

    /// Complete at the next resume this watch has not yet seen. Pends
    /// forever once every notifier is gone, since no resume can follow.
    ///
    /// Cancel-safe, so it can sit in a `select!` beside the work it
    /// interrupts: a resume that lands while another branch wins is still
    /// reported on the next call.
    pub async fn resumed(&mut self) {
        if self.generation.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// The log line every wake earns, written from async code: once per resume
/// this watch sees (resumes that land together coalesce into one line, as
/// they coalesce into one action), however many sessions then act on it.
///
/// Returns once every notifier is gone, since no resume can follow — unlike
/// [`ResumeWatch::resumed`], which pends then so it can sit in a `select!`
/// without ending it. Spawn it with its own [`ResumeNotifier::watch`].
pub async fn log_resumes(mut watch: ResumeWatch) {
    while watch.generation.changed().await.is_ok() {
        tracing::info!("system resumed; ending the suspect session and reconnecting now");
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crossover_platform::fakes::FakeResumeSource;
    use tokio::time::timeout;

    use super::{ResumeNotifier, ResumeWatch};

    /// Long enough that a pending future is clearly pending, under paused
    /// time where it costs nothing.
    const QUIET: Duration = Duration::from_mins(1);

    async fn fires(watch: &mut ResumeWatch) -> bool {
        timeout(QUIET, watch.resumed()).await.is_ok()
    }

    #[tokio::test(start_paused = true)]
    async fn a_resume_reaches_every_watch_once() {
        let notifier = ResumeNotifier::new();
        let mut first = notifier.watch();
        let mut second = notifier.watch();
        notifier.notify();
        assert!(fires(&mut first).await);
        assert!(fires(&mut second).await);
        // Seen is seen: nothing more until the next resume.
        assert!(!fires(&mut first).await);
        assert!(!fires(&mut second).await);
    }

    /// The bound: resumes a busy holder missed collapse into one, rather
    /// than queueing a backlog it would then act on repeatedly.
    #[tokio::test(start_paused = true)]
    async fn resumes_that_pile_up_while_a_holder_is_busy_coalesce() {
        let notifier = ResumeNotifier::new();
        let mut watch = notifier.watch();
        for _ in 0..1000 {
            notifier.notify();
        }
        assert!(fires(&mut watch).await);
        assert!(!fires(&mut watch).await);
    }

    /// A session established after a wake must not be ended by that wake.
    #[tokio::test(start_paused = true)]
    async fn a_watch_taken_after_a_resume_does_not_see_it() {
        let notifier = ResumeNotifier::new();
        notifier.notify();
        let mut late = notifier.watch();
        assert!(!fires(&mut late).await);
        notifier.notify();
        assert!(fires(&mut late).await);
    }

    #[tokio::test(start_paused = true)]
    async fn a_watch_with_no_source_never_fires() {
        assert!(!fires(&mut ResumeWatch::never()).await);
        let notifier = ResumeNotifier::new();
        let mut orphaned = notifier.watch();
        drop(notifier);
        assert!(!fires(&mut orphaned).await);
    }

    #[tokio::test(start_paused = true)]
    async fn an_attached_platform_source_drives_the_watches() {
        let source = FakeResumeSource::new();
        let notifier = ResumeNotifier::new();
        let mut watch = notifier.watch();
        let subscription = notifier.attach(&source).unwrap();
        source.resume();
        assert!(fires(&mut watch).await);

        // Unsubscribed: the platform's later resumes go nowhere.
        drop(subscription);
        assert!(!source.is_subscribed());
        source.resume();
        assert!(!fires(&mut watch).await);
    }

    /// The callback thread never logs; the async side writes one line per
    /// wake, with resumes that land together coalesced into one.
    #[test]
    fn the_wake_is_logged_once_and_never_on_the_callback_thread() {
        let notifier = ResumeNotifier::new();
        let on_callback = crate::testing::captured(|| notifier.notify());
        assert!(on_callback.is_empty(), "{on_callback}");

        let output = crate::testing::captured(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .start_paused(true)
                .build()
                .unwrap();
            runtime.block_on(async {
                let watch = notifier.watch();
                notifier.notify();
                notifier.notify();
                let _ = timeout(QUIET, super::log_resumes(watch)).await;
            });
        });
        assert_eq!(output.matches("system resumed;").count(), 1, "{output}");
    }

    /// The logger is a spawned task; it must end with its notifiers rather
    /// than pend forever, and still log a resume that came just before.
    #[tokio::test(start_paused = true)]
    async fn the_logger_returns_once_every_notifier_is_gone() {
        let notifier = ResumeNotifier::new();
        let watch = notifier.watch();
        notifier.notify();
        drop(notifier);
        timeout(QUIET, super::log_resumes(watch))
            .await
            .expect("log_resumes outlived every notifier");
    }

    #[test]
    fn a_refused_subscription_is_an_error_not_a_panic() {
        let source = FakeResumeSource::new();
        source.refuse_next_subscribe("access denied");
        let error = ResumeNotifier::new().attach(&source).err().unwrap();
        assert!(error.to_string().contains("access denied"), "{error}");
    }
}
