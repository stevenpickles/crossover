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
//!
//! **Suspend rides the same path** (feature/193). A machine put to sleep
//! gives its peer no notice, so a controller whose peer slept kept its
//! cursor parked on a dark screen until its own keepalive gave up 15 s later
//! (hardware check 2026-12-01). [`ResumeNotifier::notify_suspend`] and
//! [`ResumeWatch::suspending`] carry "the system is about to sleep" with the
//! same shape and the same bound — a second generation counter — so every
//! session holder can end its session cleanly while the network is still
//! up, and the peer sees a close at once rather than a silence.
//!
//! **The console display has its own pair** ([`DisplayNotifier`],
//! [`DisplayWatch`]; feature/195), separate because it means something
//! else: a display turning off ends no session. It only ends a peer's
//! control of this machine, so that forwarded input stops.

use std::sync::Arc;

use tokio::sync::watch;

use crossover_platform::{
    DisplayPower, ResumeSubscribeError, ResumeSubscription, SystemResumeSource,
};

/// The sending half: tells every [`ResumeWatch`] the system resumed.
///
/// Cheap to clone; every clone notifies the same watchers.
#[derive(Debug, Clone)]
pub struct ResumeNotifier {
    generation: Arc<watch::Sender<u64>>,
    suspends: Arc<watch::Sender<u64>>,
}

impl Default for ResumeNotifier {
    fn default() -> Self {
        Self::new()
    }
}

impl ResumeNotifier {
    /// A notifier with no resumes or suspends yet.
    #[must_use]
    pub fn new() -> Self {
        let (generation, _) = watch::channel(0);
        let (suspends, _) = watch::channel(0);
        Self {
            generation: Arc::new(generation),
            suspends: Arc::new(suspends),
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

    /// Report one imminent system suspend to every watch.
    ///
    /// The same rules as [`Self::notify`], and for a stronger reason: this
    /// runs while the OS is waiting to put the machine to sleep, so it must
    /// return at once. No allocation, no log, no lock anyone else holds for
    /// long.
    pub fn notify_suspend(&self) {
        self.suspends.send_modify(|g| *g = g.wrapping_add(1));
    }

    /// A watch that sees every resume (and suspend) notified from now on,
    /// and none before.
    ///
    /// Each holder must take its own: a watch made *after* a resume must not
    /// mistake that resume for one that happened to it, or a session
    /// established just after waking would be ended on arrival.
    #[must_use]
    pub fn watch(&self) -> ResumeWatch {
        ResumeWatch {
            generation: self.generation.subscribe(),
            suspends: self.suspends.subscribe(),
        }
    }

    /// Subscribe this notifier to the platform's resume and suspend
    /// notifications.
    ///
    /// The returned subscription must be kept alive for as long as they
    /// should be heard; dropping it unsubscribes from both.
    ///
    /// A refused *suspend* subscription is logged here and does not fail
    /// the attach: resumes are still worth hearing on their own, and without
    /// suspends the peer simply learns of a sleep by keepalive, as before.
    ///
    /// # Errors
    ///
    /// [`ResumeSubscribeError`] if the platform refused the resume
    /// subscription. Never fatal to a run — the keepalive still catches a
    /// dead session, only later — so the caller logs it and carries on.
    pub fn attach(
        &self,
        source: &dyn SystemResumeSource,
    ) -> Result<Box<dyn ResumeSubscription>, ResumeSubscribeError> {
        let notifier = self.clone();
        let resume = source.subscribe(Box::new(move || notifier.notify()))?;
        let notifier = self.clone();
        let suspend = match source.subscribe_suspend(Box::new(move || notifier.notify_suspend())) {
            Ok(suspend) => Some(suspend),
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    "not watching for system suspend; a peer will notice this machine \
                     sleeping only when its keepalive times out"
                );
                None
            }
        };
        Ok(Box::new(PowerSubscriptions {
            _resume: resume,
            _suspend: suspend,
        }))
    }
}

/// Both platform subscriptions [`ResumeNotifier::attach`] makes, dropped
/// together.
struct PowerSubscriptions {
    _resume: Box<dyn ResumeSubscription>,
    _suspend: Option<Box<dyn ResumeSubscription>>,
}

impl ResumeSubscription for PowerSubscriptions {}

/// One session holder's view of system resumes and suspends.
///
/// Deliberately not `Clone`: a clone would inherit its original's idea of
/// which resumes were already seen, which is exactly the trap
/// [`ResumeNotifier::watch`] exists to avoid. Take a fresh watch instead.
#[derive(Debug)]
pub struct ResumeWatch {
    generation: watch::Receiver<u64>,
    suspends: watch::Receiver<u64>,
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

    /// Complete at the next imminent suspend this watch has not yet seen.
    /// Pends forever once every notifier is gone.
    ///
    /// Cancel-safe, like [`Self::resumed`], and independent of it: seeing a
    /// suspend does not consume the resume that follows, so a holder that
    /// acts on the suspend still wakes promptly on the resume.
    pub async fn suspending(&mut self) {
        if self.suspends.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }

    /// Complete at the next power transition this watch has not yet seen,
    /// saying which — for a holder that acts on both from one `select!`
    /// branch. Pends forever once every notifier is gone.
    ///
    /// Cancel-safe, like the two it combines. When a resume and a suspend
    /// are both unseen, the **resume wins and the suspend is discarded**:
    /// the counters carry no order, and a holder that finds the machine
    /// already awake must not end a session for a sleep that is over.
    pub async fn transition(&mut self) -> PowerTransition {
        // Both senders live in one notifier, so either channel closing
        // means no transition of either kind can follow.
        let open = tokio::select! {
            biased;
            changed = self.generation.changed() => changed.map(|()| PowerTransition::Resumed),
            changed = self.suspends.changed() => changed.map(|()| PowerTransition::Suspending),
        };
        let Ok(transition) = open else {
            return std::future::pending().await;
        };
        if transition == PowerTransition::Resumed {
            self.suspends.borrow_and_update();
        }
        transition
    }

    /// Whether the system announced a suspend that this watch has not yet
    /// seen *and has not resumed since* — the same resume-wins rule as
    /// [`Self::transition`]. Marks both as seen, so it answers once per
    /// announcement.
    ///
    /// Synchronous, for a holder that must ask after the fact: a session
    /// that ended for some other reason (or was replaced) while the machine
    /// was going to sleep must still not be followed by a fresh one.
    pub fn suspend_pending(&mut self) -> bool {
        let resumed = self.generation.has_changed().unwrap_or(false);
        let suspended = self.suspends.has_changed().unwrap_or(false);
        self.generation.borrow_and_update();
        self.suspends.borrow_and_update();
        suspended && !resumed
    }

    /// Wait for the system to resume, at most `bound`; `true` on a resume,
    /// `false` if the bound ran out first. Further suspend announcements
    /// meanwhile are consumed and restart the bound, so none lingers to be
    /// acted on after the wake.
    ///
    /// The bound covers a suspend that was announced and then vetoed
    /// without a resume notification: a holder must not stop serving
    /// forever on the strength of a sleep that never happened.
    pub async fn until_resumed(&mut self, bound: std::time::Duration) -> bool {
        let deadline = tokio::time::sleep(bound);
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                biased;
                transition = self.transition() => match transition {
                    PowerTransition::Resumed => return true,
                    PowerTransition::Suspending => {
                        deadline.as_mut().reset(tokio::time::Instant::now() + bound);
                    }
                },
                () = &mut deadline => return false,
            }
        }
    }
}

/// Tells a display *turning* off from a display that is off, given the
/// states a platform reports. Pure; no I/O.
///
/// The display is taken to be on until told otherwise, so the first `Off` is
/// always a display turning off. A platform may or may not announce the
/// current state on subscription, and treating a first `Off` as merely that
/// announcement would swallow a real one where it does not. A run started
/// with the display already off therefore reports it turning off once, which
/// costs nothing: the application subscribes before any session exists, so
/// no peer holds control to lose.
#[derive(Debug, Default)]
struct DisplayEdges {
    first: Option<DisplayPower>,
    last: Option<DisplayPower>,
    /// How many times the display has turned off; wraps.
    offs: u64,
}

impl DisplayEdges {
    /// Take one reported state; `true` if it changed anything.
    fn observe(&mut self, power: DisplayPower) -> bool {
        if self.last == Some(power) {
            return false;
        }
        if power == DisplayPower::Off {
            self.offs = self.offs.wrapping_add(1);
        }
        self.first.get_or_insert(power);
        self.last = Some(power);
        true
    }

    fn is_off(&self) -> bool {
        self.last == Some(DisplayPower::Off)
    }
}

/// The sending half of the console display's state: tells every
/// [`DisplayWatch`] when the display turns off.
///
/// Cheap to clone; every clone notifies the same watches.
#[derive(Debug, Clone)]
pub struct DisplayNotifier {
    edges: Arc<watch::Sender<DisplayEdges>>,
}

impl Default for DisplayNotifier {
    fn default() -> Self {
        Self::new()
    }
}

impl DisplayNotifier {
    /// A notifier that has been told of no display state yet.
    #[must_use]
    pub fn new() -> Self {
        let (edges, _) = watch::channel(DisplayEdges::default());
        Self {
            edges: Arc::new(edges),
        }
    }

    /// Report the display's power state. Under the same rules as
    /// [`ResumeNotifier::notify`]: called on an OS-owned thread, so it
    /// neither blocks nor allocates nor logs.
    pub fn notify(&self, power: DisplayPower) {
        self.edges.send_if_modified(|edges| edges.observe(power));
    }

    /// A watch that sees the display turn off from now on, and never
    /// before.
    #[must_use]
    pub fn watch(&self) -> DisplayWatch {
        let edges = self.edges.subscribe();
        let seen = edges.borrow().offs;
        DisplayWatch { edges, seen }
    }

    /// Subscribe this notifier to the platform's display notifications, for
    /// as long as the returned subscription is kept.
    ///
    /// # Errors
    ///
    /// [`ResumeSubscribeError`] if the platform refused. Never fatal to a
    /// run: the other ways control ends still apply.
    pub fn attach(
        &self,
        source: &dyn SystemResumeSource,
    ) -> Result<Box<dyn ResumeSubscription>, ResumeSubscribeError> {
        let notifier = self.clone();
        source.subscribe_display(Box::new(move |power| notifier.notify(power)))
    }
}

/// One holder's view of the console display. Not `Clone`, for
/// [`ResumeWatch`]'s reason.
#[derive(Debug)]
pub struct DisplayWatch {
    edges: watch::Receiver<DisplayEdges>,
    /// The `offs` count already reported.
    seen: u64,
}

impl DisplayWatch {
    /// Complete the next time the display has turned off and is **still**
    /// off; turning off and back on before this is polled is discarded, so a
    /// holder never acts on a dark screen the user has already woken. Times
    /// it turned off while the holder was busy coalesce into one. Pends
    /// forever once every notifier is gone.
    ///
    /// Cancel-safe, like [`ResumeWatch::resumed`].
    pub async fn turned_off(&mut self) {
        let seen = self.seen;
        let turned_off = self
            .edges
            .wait_for(|edges| edges.is_off() && edges.offs != seen)
            .await
            .map(|edges| edges.offs);
        match turned_off {
            Ok(offs) => self.seen = offs,
            Err(_) => std::future::pending().await,
        }
    }

    /// Whether the display is off now. Counts every time it has turned off
    /// so far as reported, so a holder that took a while to act on
    /// [`Self::turned_off`] does not act again for an off it is already
    /// covering.
    pub fn still_off(&mut self) -> bool {
        let edges = self.edges.borrow_and_update();
        self.seen = edges.offs;
        edges.is_off()
    }
}

/// Log the first display state the platform reports: whether it announced
/// the current one on subscription, and what it was, is otherwise invisible.
/// Written from async code, never from the platform's callback. Returns once
/// logged, or once every notifier is gone.
pub async fn log_first_display_report(mut watch: DisplayWatch) {
    if let Ok(edges) = watch.edges.wait_for(|edges| edges.first.is_some()).await
        && let Some(power) = edges.first
    {
        tracing::info!(?power, "console display: first state reported");
    }
}

/// Which way the system went, as [`ResumeWatch::transition`] reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerTransition {
    /// The system resumed from sleep or hibernation.
    Resumed,
    /// The system is about to suspend.
    Suspending,
}

/// The log line every wake earns, written from async code: once per resume
/// this watch sees (resumes that land together coalesce into one line, as
/// they coalesce into one action), however many sessions then act on it.
///
/// Returns once every notifier is gone, since no resume can follow — unlike
/// [`ResumeWatch::resumed`], which pends then so it can sit in a `select!`
/// without ending it. Spawn it with its own [`ResumeNotifier::watch`].
///
/// Suspends get their line here too, for the same reason: the power
/// manager's thread is no place to write a log.
pub async fn log_resumes(mut watch: ResumeWatch) {
    // Each channel is drained to its end on its own, so a resume reported
    // just before the notifiers went away is still logged even if the
    // suspend channel's closure is noticed first.
    let (mut resumes_open, mut suspends_open) = (true, true);
    while resumes_open || suspends_open {
        tokio::select! {
            changed = watch.generation.changed(), if resumes_open => {
                if changed.is_err() {
                    resumes_open = false;
                } else {
                    tracing::info!(
                        "system resumed; ending the suspect session and reconnecting now"
                    );
                }
            }
            changed = watch.suspends.changed(), if suspends_open => {
                if changed.is_err() {
                    suspends_open = false;
                } else {
                    tracing::info!(
                        "system suspending; releasing input and ending sessions so the peer \
                         sees a clean close"
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crossover_platform::DisplayPower::{self, Dimmed, Off, On};
    use crossover_platform::fakes::FakeResumeSource;
    use tokio::time::timeout;

    use super::{DisplayEdges, DisplayNotifier, DisplayWatch, ResumeNotifier, ResumeWatch};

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

    /// A suspend reaches every watch once, coalesces like a resume, and is
    /// independent of resumes in both directions.
    #[tokio::test(start_paused = true)]
    async fn a_suspend_reaches_every_watch_once_and_leaves_resumes_alone() {
        let notifier = ResumeNotifier::new();
        let mut first = notifier.watch();
        let mut second = notifier.watch();
        for _ in 0..1000 {
            notifier.notify_suspend();
        }
        assert!(timeout(QUIET, first.suspending()).await.is_ok());
        assert!(timeout(QUIET, second.suspending()).await.is_ok());
        assert!(timeout(QUIET, first.suspending()).await.is_err());
        assert!(!fires(&mut first).await, "a suspend is not a resume");

        notifier.notify();
        assert!(timeout(QUIET, second.suspending()).await.is_err());
        assert!(fires(&mut second).await);
    }

    /// The combined view reports each transition, and a machine found
    /// already awake does not act on the sleep that preceded the wake.
    #[tokio::test(start_paused = true)]
    async fn a_transition_reports_which_and_a_resume_discards_an_unseen_suspend() {
        use super::PowerTransition;
        let notifier = ResumeNotifier::new();
        let mut watch = notifier.watch();
        notifier.notify_suspend();
        assert_eq!(watch.transition().await, PowerTransition::Suspending);
        notifier.notify();
        assert_eq!(watch.transition().await, PowerTransition::Resumed);

        notifier.notify_suspend();
        notifier.notify();
        assert_eq!(watch.transition().await, PowerTransition::Resumed);
        assert!(timeout(QUIET, watch.transition()).await.is_err());
        assert!(
            timeout(QUIET, ResumeWatch::never().transition())
                .await
                .is_err()
        );
    }

    /// Asked after the fact: a suspend with no resume since is pending
    /// once; a suspend followed by a resume is not.
    #[tokio::test(start_paused = true)]
    async fn a_pending_suspend_is_reported_once_and_a_resume_cancels_it() {
        let notifier = ResumeNotifier::new();
        let mut watch = notifier.watch();
        assert!(!watch.suspend_pending());
        notifier.notify_suspend();
        assert!(watch.suspend_pending());
        assert!(!watch.suspend_pending(), "seen is seen");
        notifier.notify_suspend();
        notifier.notify();
        assert!(!watch.suspend_pending());
        assert!(!fires(&mut watch).await, "the resume was consumed too");
    }

    /// Holding until the resume: ends on the resume, else at the bound, and
    /// a repeated announcement restarts the bound.
    #[tokio::test(start_paused = true)]
    async fn holding_until_resumed_is_bounded() {
        let notifier = ResumeNotifier::new();
        let mut watch = notifier.watch();
        let started = tokio::time::Instant::now();
        assert!(!watch.until_resumed(QUIET).await);
        assert_eq!(started.elapsed(), QUIET);

        notifier.notify();
        assert!(watch.until_resumed(QUIET).await);

        let started = tokio::time::Instant::now();
        {
            let held = watch.until_resumed(QUIET);
            tokio::pin!(held);
            assert!(timeout(QUIET / 2, &mut held).await.is_err());
            notifier.notify_suspend();
            assert!(!held.await);
        }
        assert_eq!(started.elapsed(), QUIET / 2 + QUIET);
    }

    #[tokio::test(start_paused = true)]
    async fn a_watch_taken_after_a_suspend_does_not_see_it() {
        let notifier = ResumeNotifier::new();
        notifier.notify_suspend();
        let mut late = notifier.watch();
        assert!(timeout(QUIET, late.suspending()).await.is_err());
        assert!(
            timeout(QUIET, ResumeWatch::never().suspending())
                .await
                .is_err()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_attached_platform_source_drives_suspends_until_unsubscribed() {
        let source = FakeResumeSource::new();
        let notifier = ResumeNotifier::new();
        let mut watch = notifier.watch();
        let subscription = notifier.attach(&source).unwrap();
        assert!(source.is_suspend_subscribed());
        source.suspend();
        assert!(timeout(QUIET, watch.suspending()).await.is_ok());

        drop(subscription);
        assert!(!source.is_suspend_subscribed());
        source.suspend();
        assert!(timeout(QUIET, watch.suspending()).await.is_err());
    }

    /// A platform that refuses only the suspend subscription still delivers
    /// resumes: losing the new signal must not cost the old one.
    #[tokio::test(start_paused = true)]
    async fn a_refused_suspend_subscription_keeps_resumes() {
        let source = FakeResumeSource::new();
        source.refuse_next_suspend_subscribe("access denied");
        let notifier = ResumeNotifier::new();
        let mut watch = notifier.watch();
        let _subscription = notifier.attach(&source).unwrap();
        assert!(source.is_subscribed());
        assert!(!source.is_suspend_subscribed());
        source.resume();
        assert!(fires(&mut watch).await);
    }

    /// The suspend's log line is written on the async side, never on the
    /// callback thread.
    #[test]
    fn a_suspend_is_logged_once_and_never_on_the_callback_thread() {
        let notifier = ResumeNotifier::new();
        let on_callback = crate::testing::captured(|| notifier.notify_suspend());
        assert!(on_callback.is_empty(), "{on_callback}");

        let output = crate::testing::captured(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .start_paused(true)
                .build()
                .unwrap();
            runtime.block_on(async {
                let watch = notifier.watch();
                notifier.notify_suspend();
                let _ = timeout(QUIET, super::log_resumes(watch)).await;
            });
        });
        assert_eq!(output.matches("system suspending;").count(), 1, "{output}");
    }

    /// How many times the display turned off, over these reports.
    fn times_turned_off(reports: &[DisplayPower]) -> u64 {
        let mut edges = DisplayEdges::default();
        for power in reports {
            edges.observe(*power);
        }
        edges.offs
    }

    /// The display is on until reported otherwise, so a platform that
    /// announces no state on subscription loses no display-off.
    #[test]
    fn the_first_off_is_always_the_display_turning_off() {
        assert_eq!(times_turned_off(&[Off]), 1);
        assert_eq!(times_turned_off(&[On, Off]), 1);
        assert_eq!(times_turned_off(&[Dimmed, Off]), 1);
        assert_eq!(times_turned_off(&[On]), 0);
        // Started dark, and announced twice: still one.
        assert_eq!(times_turned_off(&[Off, Off]), 1);
        assert_eq!(times_turned_off(&[Off, On, Off]), 2);
    }

    #[test]
    fn only_a_display_going_off_is_an_edge() {
        assert_eq!(times_turned_off(&[On, Off]), 1);
        assert_eq!(times_turned_off(&[On, Off, Off]), 1);
        assert_eq!(times_turned_off(&[On, Off, On, Off]), 2);
        assert_eq!(times_turned_off(&[On, Dimmed, On, Dimmed]), 0);
        assert_eq!(times_turned_off(&[On, Dimmed, Off]), 1);
    }

    async fn turns_off(watch: &mut DisplayWatch) -> bool {
        timeout(QUIET, watch.turned_off()).await.is_ok()
    }

    #[tokio::test(start_paused = true)]
    async fn an_attached_display_source_drives_the_watches_until_unsubscribed() {
        let source = FakeResumeSource::new();
        let notifier = DisplayNotifier::new();
        let mut watch = notifier.watch();
        let subscription = notifier.attach(&source).unwrap();
        source.display(On); // what the platform announces on registration
        source.display(Off);
        assert!(turns_off(&mut watch).await);
        assert!(!turns_off(&mut watch).await, "seen once, reported once");

        drop(subscription);
        assert!(!source.is_display_subscribed());
        source.display(On);
        source.display(Off);
        assert!(!turns_off(&mut watch).await);
    }

    /// No announcement on subscription: the first report is a real
    /// display-off, and must not be taken for one.
    #[tokio::test(start_paused = true)]
    async fn a_display_off_is_heard_without_any_earlier_report() {
        let source = FakeResumeSource::new();
        let notifier = DisplayNotifier::new();
        let mut watch = notifier.watch();
        let _subscription = notifier.attach(&source).unwrap();
        source.display(Off);
        assert!(turns_off(&mut watch).await);
        source.display(Off);
        assert!(!turns_off(&mut watch).await);
    }

    /// Off again before a busy holder acts is the off it is about to act on.
    #[tokio::test(start_paused = true)]
    async fn checking_still_off_covers_every_off_so_far() {
        let notifier = DisplayNotifier::new();
        let mut watch = notifier.watch();
        notifier.notify(Off);
        assert!(turns_off(&mut watch).await);
        notifier.notify(On);
        notifier.notify(Off);
        assert!(watch.still_off());
        assert!(!turns_off(&mut watch).await);
        notifier.notify(On);
        assert!(!watch.still_off());
        notifier.notify(Off);
        assert!(turns_off(&mut watch).await);
    }

    /// The first state is logged once, on the async side only.
    #[test]
    fn the_first_display_state_is_logged_once_and_never_on_the_callback_thread() {
        let notifier = DisplayNotifier::new();
        let watch = notifier.watch();
        let on_callback = crate::testing::captured(|| notifier.notify(Off));
        assert!(on_callback.is_empty(), "{on_callback}");
        notifier.notify(On);
        let output = crate::testing::captured(|| {
            tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(super::log_first_display_report(watch));
        });
        assert_eq!(
            output.matches("first state reported").count(),
            1,
            "{output}"
        );
        assert!(output.contains("Off"), "{output}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_display_back_on_before_the_holder_looks_is_discarded() {
        let notifier = DisplayNotifier::new();
        let mut watch = notifier.watch();
        notifier.notify(On);
        notifier.notify(Off);
        notifier.notify(On);
        assert!(!turns_off(&mut watch).await);
        assert!(!watch.still_off());
        notifier.notify(Off);
        assert!(turns_off(&mut watch).await);
    }

    #[tokio::test(start_paused = true)]
    async fn a_display_watch_sees_neither_the_past_nor_the_end() {
        let notifier = DisplayNotifier::new();
        notifier.notify(On);
        notifier.notify(Off);
        let mut late = notifier.watch();
        assert!(!turns_off(&mut late).await);
        drop(notifier);
        assert!(!turns_off(&mut late).await);
    }

    #[test]
    fn a_refused_display_subscription_is_an_error_and_costs_resumes_nothing() {
        let source = FakeResumeSource::new();
        source.refuse_next_display_subscribe("access denied");
        let error = DisplayNotifier::new().attach(&source).err().unwrap();
        assert!(error.to_string().contains("access denied"), "{error}");
        let _subscription = ResumeNotifier::new().attach(&source).unwrap();
        assert!(source.is_subscribed() && source.is_suspend_subscribed());
    }

    #[test]
    fn a_refused_subscription_is_an_error_not_a_panic() {
        let source = FakeResumeSource::new();
        source.refuse_next_subscribe("access denied");
        let error = ResumeNotifier::new().attach(&source).err().unwrap();
        assert!(error.to_string().contains("access denied"), "{error}");
    }
}
