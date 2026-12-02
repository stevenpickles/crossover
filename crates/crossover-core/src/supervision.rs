//! Session supervision: keepalive, disconnect diagnostics, and automatic
//! reconnection (FR-6.1, FR-6.2; docs/ARCHITECTURE.md §5.3).
//!
//! [`supervise_outbound`] owns the connector role for one peer: establish,
//! run with keepalive, and on loss retry forever with bounded exponential
//! backoff — attempts are deliberately unbounded (reconnection *is* the
//! product requirement), the delay between them is what NFR-1 bounds. The
//! backoff resets only after a session that lasted long enough to count as a
//! real recovery; a session that dies fast is treated as a *flap* and the
//! backoff keeps climbing, so a persistently-broken link is retried ever
//! more slowly instead of churning at the floor delay for days.
//! [`run_session`] is the per-session loop, exposed separately so the
//! listener side runs the same keepalive and dispatch logic without the
//! reconnect wrapper.
//!
//! Two events cut a reconnect wait short and reset the backoff, because
//! both say the failures that grew it are no longer evidence about the
//! peer (hardware check 2026-12-01: 15–30 s from wake to working):
//!
//! - **The system resumed** ([`crate::resume`]). A session held across sleep
//!   is presumed dead and ended at once with
//!   [`DisconnectReason::SystemResumed`] — through the ordinary disconnect
//!   path, so control ends and held input is released exactly as for any
//!   other loss — and the next attempt is made immediately, not after
//!   whatever the backoff had reached before the machine slept.
//! - **The local link to the peer came up.** Attempts made while the wire
//!   was down (a dock's Ethernet takes seconds to return after a wake) fail
//!   with "network unreachable" and say nothing about the peer; once the
//!   probe sees the link rise, waiting out a backoff those failures grew
//!   would only delay a reconnect that can now succeed.
//!
//! The opposite transition is acted on too. When the system announces it is
//! **about to suspend** (feature/193), the session is ended cleanly with
//! [`DisconnectReason::SystemSuspending`] so the peer sees a close at once
//! rather than a 15 s silence (hardware check 2026-12-01: the controller's
//! cursor stayed parked on the sleeping machine until its keepalive gave
//! up), and the dialer does not redial until the resume.

use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, MissedTickBehavior};
use uuid::Uuid;

use crossover_platform::LinkState;
use crossover_protocol::RawFrame;
use crossover_protocol::hello::MessageType;
use crossover_security::{CertifiedIdentity, DeviceIdentity, TrustStore};

use crate::link::LinkDiagnostics;
use crate::net::{
    EstablishedSession, LocalNode, SessionError, SessionInfo, SessionOptions, connect,
};
use crate::outbound::{OutboundReceiver, OutboundSender, outbound_channel};
use crate::resume::{PowerTransition, ResumeWatch};

/// How often a reconnect wait asks whether the local link to the peer has
/// come up.
///
/// Matches the backoff's floor: a link that rises is retried no later than
/// a fresh backoff would have retried it. Two kernel-table reads per tick
/// on Windows (`LinkStateProbe`'s cheap, non-blocking contract), and only
/// while disconnected — a connected session never polls.
const LINK_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Bounded exponential backoff between reconnection attempts.
#[derive(Debug, Clone)]
pub struct ReconnectPolicy {
    /// Delay before the first retry.
    pub initial_delay: Duration,
    /// Ceiling every later delay is clamped to.
    pub max_delay: Duration,
    /// How long a session must last to count as a genuine recovery and reset
    /// the backoff. A session that dies sooner is a *flap*: the backoff keeps
    /// escalating so a persistently-broken link is retried ever more slowly
    /// instead of churning at the floor delay forever (multi-day hardening).
    pub reset_after: Duration,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            initial_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(30),
            // Comfortably longer than a keepalive round-trip (5 s interval,
            // 15 s timeout): a session that outlives this really connected.
            reset_after: Duration::from_secs(30),
        }
    }
}

impl ReconnectPolicy {
    /// Delay before retry number `attempt` (0-based): `initial * 2^attempt`,
    /// saturating, clamped to `max_delay`. Deterministic (NFR-2) — with two
    /// machines there is no thundering herd to jitter away.
    #[must_use]
    pub fn delay_for_attempt(&self, attempt: u32) -> Duration {
        let factor = 1u32.checked_shl(attempt).unwrap_or(u32::MAX);
        self.initial_delay
            .saturating_mul(factor)
            .min(self.max_delay)
    }

    /// Whether a session that lasted `lifetime` was stable enough to reset
    /// the backoff — a real recovery, not a flap.
    #[must_use]
    pub fn resets_backoff(&self, lifetime: Duration) -> bool {
        lifetime >= self.reset_after
    }
}

/// How long the polite TLS shutdown at the end of a session may take before
/// the socket is simply dropped. Short by design: the session is already
/// over and its diagnostic already decided, so this buys tidiness, not
/// correctness, and must never hold a task open (NFR-1).
const GRACEFUL_CLOSE_BUDGET: Duration = Duration::from_secs(1);

/// The most time a session spends ending itself once the system has said it
/// is about to suspend: [`SUSPEND_RELEASE_FLUSH`] for the release to reach
/// the wire, then whatever remains for the TLS close.
///
/// Windows gives power callbacks about two seconds in total, shared with
/// every other subscriber, and does not wait for work they merely start —
/// so this is a race against the transition, sized to finish well inside it
/// on a healthy LAN. Losing the race costs nothing but speed: if the machine
/// sleeps first, no close is sent and the peer's keepalive ends the session
/// as it always did.
pub const SUSPEND_BUDGET: Duration = Duration::from_millis(500);

/// How long a session keeps flushing its outbound queue after a suspend is
/// announced before it closes, so the input release the application issues
/// at the same moment (`ReleaseAllInput` from a controller, `ControlRelease`
/// from a controlled machine) normally reaches the peer before the close.
/// Normally, not certainly: the release travels from the application's
/// suspend task through the control driver and the command mux to this
/// queue, and nothing orders that path against this timer. A release that
/// misses the window costs nothing — the peer ends control on the close
/// itself, as for any disconnect. Part of [`SUSPEND_BUDGET`].
pub const SUSPEND_RELEASE_FLUSH: Duration = Duration::from_millis(200);

/// How long a dialer whose session ended at suspend waits for the resume
/// before dialling anyway.
///
/// It is not meant to redial while suspending — a connect then races the
/// sleep, and the resume reconnects at once anyway — so this only bounds
/// the case where the resume never comes: a suspend that was announced and
/// then vetoed or failed without a resume notification. Generous because
/// it is a backstop; tokio's clock counts through sleep on Windows, so on a
/// real wake this and the resume land together and either retries.
pub const SUSPEND_REDIAL_FALLBACK: Duration = Duration::from_secs(30);

/// `interval` was not shorter than `timeout`, so the configuration is not
/// merely odd — it is inoperative (see [`KeepaliveConfig`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "keepalive interval ({interval:?}) must be shorter than the timeout ({timeout:?}): \
     the peer needs a chance to answer a Ping, and the write-stall bound needs room \
     between the two to detect anything"
)]
pub struct InvalidKeepalive {
    /// The rejected interval.
    pub interval: Duration,
    /// The rejected timeout.
    pub timeout: Duration,
}

/// Keepalive tuning for an established session.
///
/// The fields are private because the relationship between them is load
/// bearing twice over, and `interval >= timeout` breaks both silently rather
/// than loudly:
///
/// - the peer would never get a chance to answer a `Ping` before the idle
///   timeout declared it dead;
/// - the write-stall bound (`WriteHealth`) would be **inert**, because any
///   write slow enough to count as stalling already exceeds the per-write
///   deadline and is killed by that first.
///
/// A silently-disabled safety bound is worse than a rejected config, so the
/// only ways to build one are [`Self::new`], which validates, and
/// [`Default`], which is valid by construction.
#[derive(Debug, Clone)]
pub struct KeepaliveConfig {
    interval: Duration,
    timeout: Duration,
}

impl Default for KeepaliveConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(5),
            timeout: Duration::from_secs(15),
        }
    }
}

impl KeepaliveConfig {
    /// Build a keepalive configuration.
    ///
    /// # Errors
    ///
    /// [`InvalidKeepalive`] if `interval` is not strictly shorter than
    /// `timeout`. Returned, never panicked: this is reachable from a config
    /// file, and a bad file must produce a diagnostic (NFR-1, NFR-3).
    pub fn new(interval: Duration, timeout: Duration) -> Result<Self, InvalidKeepalive> {
        if interval >= timeout {
            return Err(InvalidKeepalive { interval, timeout });
        }
        Ok(Self { interval, timeout })
    }

    /// Idle time after which a `Ping` is sent.
    #[must_use]
    pub fn interval(&self) -> Duration {
        self.interval
    }

    /// Idle time after which the session is declared dead.
    #[must_use]
    pub fn timeout(&self) -> Duration {
        self.timeout
    }
}

/// Everything a supervisor needs tuned.
#[derive(Debug, Clone, Default)]
pub struct SupervisorConfig {
    /// Backoff between reconnection attempts.
    pub reconnect: ReconnectPolicy,
    /// Keepalive behavior inside each session.
    pub keepalive: KeepaliveConfig,
    /// Establishment options for each attempt.
    pub session: SessionOptions,
}

/// Why a session ended. Every variant is an observable diagnostic
/// (NFR-3): silence is not an option for state this important.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DisconnectReason {
    /// The peer closed the connection.
    #[error("peer closed the connection")]
    PeerClosed,
    /// Nothing (not even a `Pong`) arrived within the keepalive timeout.
    #[error("keepalive timeout: no traffic within the configured window")]
    KeepaliveTimeout,
    /// The peer violated the protocol; the session failed closed.
    #[error("protocol violation: {reason}")]
    ProtocolViolation { reason: String },
    /// Transport-level failure.
    #[error("transport failure: {reason}")]
    Transport { reason: String },
    /// The application stopped taking this session's events, so inbound
    /// frames could no longer be dispatched. Kept distinct from
    /// [`Self::Transport`] because it is a *local* fault: blaming the
    /// network for it would send a soak report hunting the wrong thing
    /// (docs/ARCHITECTURE.md §9).
    #[error("session event consumer stalled: {reason}")]
    EventConsumerStalled { reason: String },
    /// The system resumed from sleep or hibernation while this session was
    /// held. Ended deliberately, not detected: a connection that carried no
    /// traffic while the machine slept is almost certainly dead (the peer's
    /// keepalive gave up on it), and waiting for this side's keepalive to
    /// agree only delays the reconnect (see [`crate::resume`]).
    #[error("system resumed from sleep; the session was presumed dead")]
    SystemResumed,
    /// This system announced it was about to suspend, so the session was
    /// ended cleanly while the network was still up: a machine that sleeps
    /// holding a session leaves its peer waiting out a keepalive timeout —
    /// with a controller's cursor parked on a dark screen — for something
    /// this side knew was coming (see [`crate::resume`]).
    #[error("system suspending; the session was ended so the peer is not left waiting")]
    SystemSuspending,
    /// The peer reconnected — a new connection completed mutual TLS and the
    /// `Hello` exchange as the **same** pinned identity — while this session
    /// was still held, so the listener ended this one in favour of the new
    /// one. Never produced by [`run_session`] itself: the listener ends the
    /// session through its kill switch and reports this reason for it, so the
    /// record says the peer moved on rather than that someone asked to stop.
    /// A connection from any other identity never ends a held session.
    #[error("the peer reconnected; this session was replaced by its new one")]
    Replaced,
    /// The local side asked the supervisor to stop.
    #[error("shutdown requested locally")]
    ShutdownRequested,
}

impl DisconnectReason {
    /// Whether a dead *local* network interface could produce this ending —
    /// i.e. whether the link state is worth asking about (see [`crate::link`]).
    ///
    /// Two reasons qualify, because a wire that goes down mid-session
    /// surfaces in exactly two shapes:
    ///
    /// - [`Self::Transport`] — the socket errors out. On Windows this is
    ///   usually `WSAECONNRESET`, whose message blames "the remote host"
    ///   for something the remote host did not do. This is the incident
    ///   that motivated the field.
    /// - [`Self::KeepaliveTimeout`] — nothing errors, nothing arrives.
    ///   Silence is the other face of the same fault, and reading it as "the
    ///   peer stopped answering" sends the reader to the wrong machine just
    ///   as effectively.
    ///
    /// The rest do not: a protocol violation and a stalled event consumer
    /// are decided from data already in hand, a resume or suspend is a local
    /// decision
    /// taken before the link was even looked at, and [`Self::PeerClosed`] is a
    /// clean shutdown handshake, which a link that has gone down cannot
    /// deliver. Asking anyway would add a field whose value carries no
    /// information — noise that dilutes the one line where it matters.
    #[must_use]
    pub fn may_be_a_local_link_failure(&self) -> bool {
        matches!(self, Self::Transport { .. } | Self::KeepaliveTimeout)
    }
}

/// What a supervisor (or [`run_session`]) reports to the application.
#[derive(Debug)]
pub enum SessionEvent {
    /// A session reached `ESTABLISHED`.
    Established(SessionInfo),
    /// A non-control frame arrived; dispatch is the application's job.
    Frame(RawFrame),
    /// The session ended. `retry_in` is `Some` when the supervisor will
    /// try again after that delay.
    Disconnected {
        /// Which session ended.
        session_id: Uuid,
        /// Why it ended.
        reason: DisconnectReason,
        /// The supervisor's next move, if any.
        retry_in: Option<Duration>,
    },
    /// An establishment attempt failed (no session existed yet); the
    /// supervisor retries after `retry_in`.
    ConnectFailed {
        /// The establishment failure.
        error: String,
        /// Delay before the next attempt.
        retry_in: Duration,
    },
}

/// The application's grip on a supervisor.
pub struct SupervisorHandle {
    outbound: OutboundSender,
    shutdown: watch::Sender<bool>,
}

/// The supervisor has stopped and can accept no more work.
#[derive(Debug, thiserror::Error)]
#[error("supervisor is no longer running")]
pub struct SupervisorGone;

impl SupervisorHandle {
    /// Queue a frame for the current (or, while reconnecting, the next)
    /// session, on the lane its message type belongs to (ADR 0013).
    ///
    /// Frames flush in order *within their class* once a session exists;
    /// interactive frames overtake queued bulk, which is the whole point of
    /// the split. Waiting here for room on the Background lane is expected
    /// backpressure and never delays the High lane.
    ///
    /// # Errors
    ///
    /// [`SupervisorGone`] if the supervisor has stopped.
    pub async fn send(&self, message_type: u16, payload: Vec<u8>) -> Result<(), SupervisorGone> {
        self.outbound
            .send(message_type, payload)
            .await
            .map_err(|_| SupervisorGone)
    }

    /// Ask the supervisor to close the current session and stop retrying.
    pub fn shutdown(&self) {
        let _ = self.shutdown.send(true);
    }
}

/// Spawn a supervisor that maintains one outbound session to `peer_addr`
/// forever (until [`SupervisorHandle::shutdown`]): establish → run with
/// keepalive → on loss, retry with bounded backoff.
///
/// Trust is read (snapshotted) at every establishment attempt, so pairing
/// changes and revocations apply to the next connection automatically.
///
/// `resumed` reports system resumes ([`crate::resume`]): each one ends the
/// live session (or abandons an in-flight attempt, or cuts a backoff wait
/// short) and reconnects immediately. [`ResumeWatch::never`] opts out.
#[must_use]
pub fn supervise_outbound(
    peer_addr: String,
    identity: DeviceIdentity,
    certified: CertifiedIdentity,
    trust: Arc<RwLock<TrustStore>>,
    config: SupervisorConfig,
    resumed: ResumeWatch,
) -> (SupervisorHandle, mpsc::Receiver<SessionEvent>) {
    let (events_tx, events_rx) = mpsc::channel(64);
    let (outbound_tx, outbound_rx) = outbound_channel();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    tokio::spawn(run_supervisor(
        peer_addr,
        identity,
        certified,
        trust,
        config,
        events_tx,
        outbound_rx,
        shutdown_rx,
        resumed,
    ));

    (
        SupervisorHandle {
            outbound: outbound_tx,
            shutdown: shutdown_tx,
        },
        events_rx,
    )
}

#[allow(clippy::too_many_arguments)] // internal task entry point, built by supervise_outbound
async fn run_supervisor(
    peer_addr: String,
    identity: DeviceIdentity,
    certified: CertifiedIdentity,
    trust: Arc<RwLock<TrustStore>>,
    config: SupervisorConfig,
    events: mpsc::Sender<SessionEvent>,
    mut outbound: OutboundReceiver,
    mut shutdown: watch::Receiver<bool>,
    mut resumed: ResumeWatch,
) {
    // The backoff counter and the link watch live across iterations: the
    // link is sampled before every attempt, so a rise *during* a connect
    // attempt is still seen as a rise by the wait that follows.
    let mut retry = RetryState::new();
    // Where to point the link probe when an attempt never reaches a socket.
    // Seeded from the configured address when it is already a literal, and
    // upgraded to the address a session actually used as soon as one
    // establishes — so a peer configured by hostname still gets a real
    // answer for the reconnect attempts after its first session, which is
    // exactly the stretch a NIC outage produces.
    let mut peer_socket: Option<std::net::SocketAddr> = peer_addr.parse().ok();
    loop {
        if *shutdown.borrow() {
            break;
        }

        // Snapshot trust under a short lock; never hold it across awaits.
        let trust_snapshot = trust.read().unwrap_or_else(PoisonError::into_inner).clone();
        let local = LocalNode {
            identity: &identity,
            certified: &certified,
            trust: &trust_snapshot,
        };
        let link = LinkDiagnostics::new(peer_socket, config.session.link_probe.clone());
        if link.is_askable() && retry.note_link(link.state(), Instant::now(), &config.reconnect) {
            log_link_rise(&link);
        }

        let mut suspended = false;
        let attempted = match attempt(&peer_addr, &local, &config.session, &mut resumed).await {
            Attempt::Finished(result) => Some(*result),
            Attempt::Resumed => {
                retry.on_resume();
                continue;
            }
            Attempt::Suspending => None,
        };
        match attempted {
            None => suspended = true,
            Some(Ok(session)) => {
                let info = session.info().clone();
                peer_socket = session.link().peer().or(peer_socket);
                if events
                    .send(SessionEvent::Established(info.clone()))
                    .await
                    .is_err()
                {
                    // Application dropped the event stream: stop.
                    break;
                }
                let established_at = tokio::time::Instant::now();
                let reason = run_session(
                    session,
                    &events,
                    &mut outbound,
                    &mut shutdown,
                    &mut resumed,
                    &config.keepalive,
                )
                .await;
                let next = AfterSession::decide(
                    &config.reconnect,
                    &reason,
                    established_at.elapsed(),
                    &mut retry.attempt,
                );
                let _ = events
                    .send(SessionEvent::Disconnected {
                        session_id: info.session_id,
                        reason,
                        retry_in: next.retry_in(),
                    })
                    .await;
                match next {
                    AfterSession::Stop => break,
                    AfterSession::RetryNow => {
                        retry.on_resume();
                        continue;
                    }
                    AfterSession::WaitForResume => suspended = true,
                    AfterSession::Backoff(_) => {}
                }
            }
            Some(Err(error)) => {
                let retry_in = config.reconnect.delay_for_attempt(retry.attempt);
                // "Connection refused" and "the local NIC is down" read
                // identically from here; the probe separates them.
                log_connect_failed(&peer_addr, &error, retry_in, retry.attempt, &link);
                let error = error.to_string();
                let failed = SessionEvent::ConnectFailed { error, retry_in };
                if events.send(failed).await.is_err() {
                    break;
                }
            }
        }

        // Wait out the backoff — but stop on shutdown, and retry at once
        // with a fresh backoff on a resume or on the local link coming up.
        // After a suspend, wait for the resume instead (bounded by
        // SUSPEND_REDIAL_FALLBACK), so no redial races the sleep.
        let delay = if suspended {
            SUSPEND_REDIAL_FALLBACK
        } else {
            retry.next_delay(&config.reconnect)
        };
        let link = LinkDiagnostics::new(peer_socket, config.session.link_probe.clone());
        let wait = WaitSignals {
            shutdown: &mut shutdown,
            resumed: &mut resumed,
            link: &link,
            policy: &config.reconnect,
            suspended,
        };
        if wait_to_retry(delay, wait, &mut retry).await == RetryWake::Shutdown {
            break;
        }
    }
    tracing::info!(peer_addr = %peer_addr, "supervisor stopped");
}

/// How a connect attempt ended.
enum Attempt {
    /// It ran to completion, successful or not. Boxed because a session is
    /// large beside the other variants; one allocation per attempt.
    Finished(Box<Result<EstablishedSession, SessionError>>),
    /// The system resumed mid-attempt; it was abandoned.
    Resumed,
    /// The system is about to suspend; it was abandoned.
    Suspending,
}

/// Make one connect attempt, abandoning it on a power transition.
///
/// An attempt in flight when the machine slept is talking to a network that
/// may no longer exist (its SYN went out before the suspend), and would sit
/// out the establishment timeout before failing: abandon it and start a
/// fresh one. An attempt in flight when the machine is about to sleep is
/// abandoned too, and the caller then waits for the resume: a session that
/// came up now would only be cut off by the sleep.
async fn attempt(
    peer_addr: &str,
    local: &LocalNode<'_>,
    options: &SessionOptions,
    resumed: &mut ResumeWatch,
) -> Attempt {
    tokio::select! {
        result = connect(peer_addr, local, options) => Attempt::Finished(Box::new(result)),
        transition = resumed.transition() => match transition {
            PowerTransition::Resumed => {
                tracing::info!(
                    peer_addr = %peer_addr,
                    "abandoning a connect attempt begun before the system resumed; retrying now"
                );
                Attempt::Resumed
            }
            PowerTransition::Suspending => {
                tracing::info!(
                    peer_addr = %peer_addr,
                    "abandoning a connect attempt as the system suspends; reconnecting on resume"
                );
                Attempt::Suspending
            }
        },
    }
}

/// The supervisor's next move once a session has ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AfterSession {
    /// Shutdown was requested: no retry.
    Stop,
    /// The session ended on a resume: retry with no wait at all.
    RetryNow,
    /// The session ended because the system is suspending: do not redial
    /// until the resume (or [`SUSPEND_REDIAL_FALLBACK`], should it never
    /// come).
    WaitForResume,
    /// The ordinary case: retry after this backoff delay.
    Backoff(Duration),
}

impl AfterSession {
    /// Decide the next move for a session that ended for `reason` after
    /// `lifetime`, updating the attempt counter.
    ///
    /// Pure, so the policy is pinned without a socket or a clock
    /// (docs/TESTING.md §1.1):
    ///
    /// - The backoff resets only after a session that was stable — a real
    ///   recovery. One that dies fast is a flap, and letting the backoff
    ///   keep climbing stops a broken link from churning.
    /// - A resume resets it whatever the session's age, and skips the wait:
    ///   the ending was this side's decision, not evidence of a broken link,
    ///   and leaving the counter at zero means a failure while the network
    ///   is still coming back waits the floor delay, not more.
    /// - A suspend resets it too, for the same reason, and waits for the
    ///   resume rather than redialling into a machine about to sleep.
    fn decide(
        policy: &ReconnectPolicy,
        reason: &DisconnectReason,
        lifetime: Duration,
        attempt: &mut u32,
    ) -> Self {
        let deliberate = matches!(
            reason,
            DisconnectReason::SystemResumed | DisconnectReason::SystemSuspending
        );
        if deliberate || policy.resets_backoff(lifetime) {
            *attempt = 0;
        }
        match reason {
            DisconnectReason::ShutdownRequested => Self::Stop,
            DisconnectReason::SystemResumed => Self::RetryNow,
            DisconnectReason::SystemSuspending => Self::WaitForResume,
            _ => Self::Backoff(policy.delay_for_attempt(*attempt)),
        }
    }

    /// What the `Disconnected` event reports as the next retry. A suspend
    /// reports the fallback: the honest upper bound, since the resume that
    /// normally ends the wait cannot be predicted.
    fn retry_in(self) -> Option<Duration> {
        match self {
            Self::Stop => None,
            Self::RetryNow => Some(Duration::ZERO),
            Self::WaitForResume => Some(SUSPEND_REDIAL_FALLBACK),
            Self::Backoff(delay) => Some(delay),
        }
    }
}

/// What ended a reconnect wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetryWake {
    /// The backoff delay ran out: the ordinary case.
    Elapsed,
    /// The supervisor was asked to stop.
    Shutdown,
    /// The system resumed from sleep.
    Resumed,
    /// The local link to the peer went from not-up to up.
    LinkUp,
}

/// The supervisor's backoff state across attempts: the attempt counter,
/// the link watch, and when a rising link last reset the counter.
///
/// A resume or a rising link resets the counter: the failures that grew it
/// happened while the machine slept or its wire was down, so they are
/// evidence about this machine, not the peer, and must not leave the next
/// failure waiting toward the ceiling. Everything else keeps the
/// escalation, so a peer that is genuinely gone is still retried ever more
/// slowly.
///
/// **A rising link resets the backoff at most once per
/// [`ReconnectPolicy::reset_after`].** Without that bound a link that
/// oscillates — Wi-Fi roaming, a flaky dock, or a probe that reads
/// `Unknown` for a moment — produces a rise in nearly every wait, and with
/// the peer genuinely gone the supervisor would retry at the floor delay
/// forever, which is exactly the churn `reset_after` exists to prevent. A
/// window was chosen over "the link must be down for N polls first" because
/// it bounds the retry rate *whatever* the flap pattern — a dock that drops
/// for a few seconds at a time would satisfy any N — while still honouring
/// the first rise after a real outage at once, which is the wake case this
/// exists for. The window reuses `reset_after` because that is already the
/// policy's measure of "long enough to count as a new situation". A resume
/// clears it: a wake is a new situation by definition, and the rise of the
/// network that follows it is the one that matters most.
#[derive(Debug, Clone)]
struct RetryState {
    attempt: u32,
    rise: LinkRise,
    last_link_reset: Option<Instant>,
}

impl RetryState {
    fn new() -> Self {
        Self {
            attempt: 0,
            rise: LinkRise::unseeded(),
            last_link_reset: None,
        }
    }

    /// Fold in a link reading taken at `now`. `true` when it is a rise that
    /// was honoured — the counter was reset — and `false` for anything else,
    /// including a rise inside the window of the previous honoured one.
    fn note_link(&mut self, state: LinkState, now: Instant, policy: &ReconnectPolicy) -> bool {
        if !self.rise.observe(state) {
            return false;
        }
        let allowed = self
            .last_link_reset
            .is_none_or(|at| now.saturating_duration_since(at) >= policy.reset_after);
        if allowed {
            self.attempt = 0;
            self.last_link_reset = Some(now);
        }
        allowed
    }

    /// The system resumed: start the backoff afresh, and let the next link
    /// rise count whenever it comes.
    fn on_resume(&mut self) {
        self.attempt = 0;
        self.last_link_reset = None;
    }

    /// The delay before the next attempt, escalating the counter.
    fn next_delay(&mut self, policy: &ReconnectPolicy) -> Duration {
        let delay = policy.delay_for_attempt(self.attempt);
        self.attempt = self.attempt.saturating_add(1);
        delay
    }
}

/// Watches a sequence of link-state readings for the moment the link comes
/// up.
///
/// An *edge*, not a level, on purpose: a link that is up throughout says
/// the failures are the peer's, and must not shortcut the backoff at every
/// poll — that would retry a dead peer every [`LINK_POLL_INTERVAL`] forever.
/// `Unknown` counts as "not up", because the commonest unknown during an
/// outage is "no route to the peer at all", and the route reappearing *is*
/// the link coming back.
///
/// A rise needs a *seeded* baseline: the first reading only sets it. A
/// baseline invented before anything was read would turn the first
/// reading of a link that was up all along into a rise — at startup, or
/// once a peer named by hostname gets its first real address — and spend a
/// backoff reset on a transition that never happened.
#[derive(Debug, Clone, Copy)]
struct LinkRise {
    last: Option<LinkState>,
}

impl LinkRise {
    /// Nothing read yet: the first reading seeds the baseline.
    fn unseeded() -> Self {
        Self { last: None }
    }

    /// Start watching from a known `state`.
    #[cfg(test)]
    fn from(state: LinkState) -> Self {
        Self { last: Some(state) }
    }

    /// Fold in a new reading; `true` exactly when it is the rise.
    fn observe(&mut self, now: LinkState) -> bool {
        let rose = matches!(self.last, Some(last) if last != LinkState::Up) && now == LinkState::Up;
        self.last = Some(now);
        rose
    }
}

/// Make every backoff reset a rising link caused visible in the log.
fn log_link_rise(link: &LinkDiagnostics) {
    tracing::info!(
        peer = ?link.peer(),
        local_link = LinkState::Up.as_field(),
        "local link to the peer came up; retrying now"
    );
}

/// What a reconnect wait listens to besides its own deadline.
struct WaitSignals<'a> {
    shutdown: &'a mut watch::Receiver<bool>,
    resumed: &'a mut ResumeWatch,
    link: &'a LinkDiagnostics,
    policy: &'a ReconnectPolicy,
    /// The system is suspending: wait for the resume, not the link.
    suspended: bool,
}

/// Wait up to `delay` before the next connect attempt, saying why the wait
/// ended (see [`RetryWake`]) and updating `retry` for a resume or an
/// honoured link rise.
///
/// The link is polled only when it can answer
/// ([`LinkDiagnostics::is_askable`]); a run with no probe or no peer
/// address waits exactly as it did before the link could cut a wait short.
/// The first poll is immediate, so a link that rose while the previous
/// attempt was in flight — `retry` saw it down just before that attempt —
/// is retried at once rather than after the full backoff.
///
/// While the system is suspending — from the start, when `wait.suspended`
/// says the last session or attempt ended on a suspend, or from the moment a
/// suspend lands mid-wait — the wait stops polling the link (a link falling
/// and rising as the machine sleeps is not a reason to dial) and lasts until
/// the resume, bounded by [`SUSPEND_REDIAL_FALLBACK`].
async fn wait_to_retry(
    delay: Duration,
    wait: WaitSignals<'_>,
    retry: &mut RetryState,
) -> RetryWake {
    let WaitSignals {
        shutdown,
        resumed,
        link,
        policy,
        mut suspended,
    } = wait;
    let askable = link.is_askable();
    let mut poll = tokio::time::interval(LINK_POLL_INTERVAL);
    poll.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let deadline = tokio::time::sleep(delay);
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            // Biased, transition first: at wake the deadline (tokio's clock
            // counts through sleep) and the resume are often ready together,
            // and the resume must win — it resets the backoff and says why.
            biased;
            transition = resumed.transition() => match transition {
                PowerTransition::Resumed => {
                    retry.on_resume();
                    return RetryWake::Resumed;
                }
                // Consumed even when already suspended, so a repeated
                // announcement cannot linger and abandon the attempt the
                // resume starts.
                PowerTransition::Suspending => {
                    suspended = true;
                    deadline
                        .as_mut()
                        .reset(Instant::now() + SUSPEND_REDIAL_FALLBACK);
                }
            },
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return RetryWake::Shutdown;
                }
            }
            () = &mut deadline => {
                if suspended {
                    tracing::info!(
                        "no resume followed the suspend; reconnecting anyway"
                    );
                }
                return RetryWake::Elapsed;
            }
            _ = poll.tick(), if askable && !suspended => {
                if retry.note_link(link.state(), Instant::now(), policy) {
                    log_link_rise(link);
                    return RetryWake::LinkUp;
                }
            }
        }
    }
}

/// Drive one established session until it ends: answer `Ping`s, send
/// `Ping`s when idle, declare death when nothing arrives inside the
/// keepalive timeout, forward non-control frames as events, and flush
/// outbound frames. Returns why the session ended.
///
/// This is the writer end of the prioritized send path (ADR 0013):
/// [`OutboundReceiver::recv`] hands over everything queued High before a
/// single Background frame, and because exactly **one** frame is written per
/// iteration the High lane is re-checked between every pair of frames. That
/// is what keeps the kernel send buffer shallow enough for the app-level
/// priority to survive to the wire — queueing several bulk frames at once
/// would put input bytes behind them where no scheduler can reach.
///
/// Keepalive deliberately bypasses the lanes entirely: the idle-tick `Ping`
/// below and the `Pong` in [`dispatch_frame`] go straight to the writer,
/// which is the strongest form of High there is.
///
/// A system resume reported on `resumed` ends the session with
/// [`DisconnectReason::SystemResumed`]: on either role, a session held
/// across sleep is presumed dead, and ending it here means the caller's
/// ordinary disconnect handling — control ended, held input released —
/// runs now rather than after the keepalive timeout.
///
/// Two accepted edges of that, both bounded:
///
/// - **A late callback can cost one fresh session.** tokio's clock on
///   Windows counts through sleep, so the keepalive may already have ended
///   the old session and a fast reconnect may already be up when the power
///   manager's callback arrives; the resume then ends that new session too.
///   One extra reconnect, never a loop — the resume is consumed once.
/// - **The listener's accept is not abandoned.** A handshake in flight on
///   the listening side across a sleep is left to fail on its own, bounded
///   by the establishment timeout; only established sessions watch for
///   resumes there.
///
/// An imminent suspend reported on `resumed` ends the session with
/// [`DisconnectReason::SystemSuspending`], cleanly, so the peer sees a close
/// at once instead of waiting out its keepalive for a machine that has gone
/// to sleep. The session keeps flushing for [`SUSPEND_RELEASE_FLUSH`] first,
/// so the release the application issues on the same signal normally
/// reaches the peer before the close, then closes within the rest of
/// [`SUSPEND_BUDGET`]. Work already in flight when the suspend lands is not
/// cut short to meet that budget: a stalled write, or a `dispatch_frame`
/// waiting to hand an inbound frame to the application, each bounded only by
/// its own keepalive-derived timeout. If the machine sleeps first, the
/// peer's keepalive is the backstop, exactly as before.
///
/// Exposed so the listener side runs identical session semantics without
/// the reconnect wrapper.
pub async fn run_session(
    session: EstablishedSession,
    events: &mpsc::Sender<SessionEvent>,
    outbound: &mut OutboundReceiver,
    shutdown: &mut watch::Receiver<bool>,
    resumed: &mut ResumeWatch,
    keepalive: &KeepaliveConfig,
) -> DisconnectReason {
    let session_id = session.info().session_id;
    // Taken before the split consumes the session; asked only if the ending
    // turns out to be one a dead local wire could have caused.
    let link = session.link();
    let (mut reader, mut writer) = session.split();
    let mut last_rx = Instant::now();
    let mut write_health = WriteHealth::default();
    let mut tick = tokio::time::interval(keepalive.interval());
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    // Armed when a suspend is announced: the session keeps flushing until
    // then, so the release the application queues at the same moment
    // normally goes out before the close.
    let mut suspending = false;
    let release_flushed = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(release_flushed);

    let reason = loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break DisconnectReason::ShutdownRequested;
                }
            }
            transition = resumed.transition() => match transition {
                PowerTransition::Resumed => break DisconnectReason::SystemResumed,
                // A repeated announcement while already flushing changes
                // nothing: the close is already on its way.
                PowerTransition::Suspending if suspending => {}
                PowerTransition::Suspending => {
                    suspending = true;
                    release_flushed
                        .as_mut()
                        .reset(Instant::now() + SUSPEND_RELEASE_FLUSH);
                }
            },
            () = &mut release_flushed, if suspending => {
                break DisconnectReason::SystemSuspending;
            }
            maybe = outbound.recv() => {
                match maybe {
                    Some(frame) => {
                        // Split point: everything before here is the frame
                        // waiting for the writer, everything after is the
                        // socket accepting it.
                        let taken_at = std::time::Instant::now();
                        let result = write_bounded(
                            &mut writer,
                            frame.message_type,
                            &frame.payload,
                            keepalive,
                            Some(&mut write_health),
                        )
                        .await;
                        // Measured here rather than at dequeue: the wait an
                        // input frame actually suffers includes the writer
                        // being busy with a bulk frame already in flight,
                        // which is the other half of what ADR 0013 and
                        // 0014's chunking jointly bound.
                        if result.is_ok() {
                            writer.record_input_queue_latency(
                                frame.message_type,
                                frame.queued_at,
                                taken_at,
                            );
                        }
                        // Dropping the frame returns its Background byte
                        // budget, so the lane only refills once the bytes
                        // are actually out of our hands.
                        drop(frame);
                        if let Err(reason) = result {
                            break reason;
                        }
                    }
                    // All senders gone: treat as local shutdown.
                    None => break DisconnectReason::ShutdownRequested,
                }
            }
            received = reader.recv() => {
                match received {
                    Ok(frame) => {
                        last_rx = Instant::now();
                        if let Some(reason) =
                            dispatch_frame(frame, &mut writer, events, keepalive).await
                        {
                            break reason;
                        }
                    }
                    Err(SessionError::PeerClosed) => break DisconnectReason::PeerClosed,
                    Err(SessionError::Protocol(e)) => {
                        break DisconnectReason::ProtocolViolation {
                            reason: e.to_string(),
                        };
                    }
                    Err(e) => break transport_reason(&e),
                }
            }
            _ = tick.tick() => {
                let idle = last_rx.elapsed();
                if idle >= keepalive.timeout() {
                    break DisconnectReason::KeepaliveTimeout;
                }
                if idle >= keepalive.interval()
                    && let Err(reason) =
                        write_bounded(&mut writer, MessageType::Ping.wire(), &[], keepalive, None)
                            .await
                {
                    break reason;
                }
            }
        }
    };

    // Best-effort graceful close — and bounded, because "best effort" has to
    // mean it can fail. A TLS shutdown has to flush, and the commonest reason
    // to be here is a peer that stopped reading, so an unbounded close would
    // hang on exactly the sessions that most need to end. The reason above is
    // already decided; this only tidies the socket.
    //
    // At suspend the close is the point rather than tidiness — it is what
    // tells the peer at once — but it gets only what is left of the suspend
    // budget: the OS will not wait for it.
    let _ = tokio::time::timeout(close_budget(&reason), writer.close()).await;
    log_session_end(session_id, &reason, &link);
    reason
}

/// How long the closing TLS shutdown may take for a session that ended for
/// `reason`: at suspend, only what the flush left of [`SUSPEND_BUDGET`].
fn close_budget(reason: &DisconnectReason) -> Duration {
    if *reason == DisconnectReason::SystemSuspending {
        SUSPEND_BUDGET.saturating_sub(SUSPEND_RELEASE_FLUSH)
    } else {
        GRACEFUL_CLOSE_BUDGET
    }
}

/// Report a failed establishment attempt, naming the local link.
///
/// Unlike a session ending there is nothing to filter on: every way an
/// attempt can fail — refused, unreachable, timed out — is equally
/// producible by a local interface that is down, so the field is always
/// worth carrying here.
fn log_connect_failed(
    peer_addr: &str,
    error: &SessionError,
    retry_in: Duration,
    attempt: u32,
    link: &LinkDiagnostics,
) {
    let retry_in_ms = u64::try_from(retry_in.as_millis()).unwrap_or(u64::MAX);
    let local_link = link.state();
    if local_link.blames_local_link() {
        tracing::warn!(
            peer_addr = %peer_addr,
            error = %error,
            local_link = local_link.as_field(),
            retry_in_ms,
            attempt,
            "connect failed; local link is down, so the failure is local, not the peer; \
             will retry"
        );
    } else {
        tracing::warn!(
            peer_addr = %peer_addr,
            error = %error,
            local_link = local_link.as_field(),
            retry_in_ms,
            attempt,
            "connect failed; will retry"
        );
    }
}

/// Report the end of a session, naming the local link when the link is what
/// can settle where the fault was (docs/ARCHITECTURE.md §10).
///
/// The probe is consulted only for endings a dead local interface could
/// actually cause (see [`DisconnectReason::may_be_a_local_link_failure`]),
/// and the `local_link` field appears only on those lines — a field whose
/// value is always `unknown` on a protocol violation would be noise diluting
/// the one line where it means something.
fn log_session_end(session_id: Uuid, reason: &DisconnectReason, link: &LinkDiagnostics) {
    if matches!(reason, DisconnectReason::ShutdownRequested) {
        tracing::info!(session_id = %session_id, state = "closed", "session shut down");
        return;
    }
    if matches!(reason, DisconnectReason::SystemResumed) {
        // Expected and deliberate, so not a warning; the resume itself was
        // logged once already, this names which session it cost.
        tracing::info!(
            session_id = %session_id,
            error = %reason,
            state = "disconnected",
            "session ended on system resume"
        );
        return;
    }
    if matches!(reason, DisconnectReason::SystemSuspending) {
        tracing::info!(
            session_id = %session_id,
            error = %reason,
            state = "disconnected",
            "session ended cleanly as the system suspends"
        );
        return;
    }
    if !reason.may_be_a_local_link_failure() {
        tracing::warn!(
            session_id = %session_id,
            error = %reason,
            state = "disconnected",
            "session ended"
        );
        return;
    }
    let local_link = link.state();
    if local_link.blames_local_link() {
        // The line the whole slice exists for. The `error` field above it
        // may well say "forcibly closed by the remote host"; this says, on
        // the same record, that it was not.
        tracing::warn!(
            session_id = %session_id,
            error = %reason,
            local_link = local_link.as_field(),
            state = "disconnected",
            "session ended; local link is down, so the disconnect is local, not the peer \
             (disregard any \"closed by the remote host\" in the error above)"
        );
    } else {
        tracing::warn!(
            session_id = %session_id,
            error = %reason,
            local_link = local_link.as_field(),
            state = "disconnected",
            "session ended"
        );
    }
}

/// How the outbound direction has been behaving, across writes.
///
/// A per-write deadline alone is not a liveness bound, because it resets
/// every frame: a peer that accepts one frame just inside the deadline, over
/// and over, passes every individual check forever while making the session
/// useless. This carries the history that catches that.
#[derive(Debug, Default)]
struct WriteHealth {
    /// How much stalling the outbound direction is currently carrying — a
    /// leaky bucket, not a run. Slow writes fill it; time spent not stalling
    /// drains it.
    ///
    /// A *run* was the obvious measure and the wrong one: any single brisk
    /// write cleared it, so a peer alternating one slow write with one fast
    /// one stalled the session indefinitely without ever being disconnected
    /// (docs/ARCHITECTURE.md §5.4 recorded this as an open residual). What
    /// matters is the share of time the link spends unusable, and a bucket
    /// measures that without needing a window to be defined or stored.
    stalled: Duration,
    /// When the last write finished, so the gap to the next one can be
    /// credited as time *not* stalling.
    last_write_end: Option<Instant>,
}

impl WriteHealth {
    /// Fold one completed application write into the record, and say whether
    /// the outbound direction has stopped being usable.
    ///
    /// Pure in the sense that matters for testing: both timestamps are
    /// arguments, so the policy is exercised with no clock and no sleeps
    /// (docs/TESTING.md §1.1).
    fn record(
        &mut self,
        started: Instant,
        finished: Instant,
        keepalive: &KeepaliveConfig,
    ) -> Result<(), DisconnectReason> {
        // A quiet spell is not a stall: with nothing queued there was nothing
        // to be held up. Crediting the gap drains the bucket, so an idle
        // session recovers fully and a token pause between stalls recovers
        // only what it was worth.
        //
        // The gap is measured to this write's *start*, not its end. Measuring
        // to the end would credit the write's own duration as idle time, so a
        // slow write would pay down the very debt it is creating.
        if let Some(end) = self.last_write_end {
            self.stalled = self
                .stalled
                .saturating_sub(started.saturating_duration_since(end));
        }
        self.last_write_end = Some(finished);

        let elapsed = finished.saturating_duration_since(started);
        if elapsed >= keepalive.interval() {
            // Slower than the keepalive interval is not throughput; charge
            // the whole write, since none of that time was usable.
            self.stalled = self.stalled.saturating_add(elapsed);
        } else {
            // A brisk write is evidence of a working link, worth exactly the
            // time it took — not an amnesty for everything before it.
            self.stalled = self.stalled.saturating_sub(elapsed);
        }

        if self.stalled < keepalive.timeout() {
            return Ok(());
        }
        Err(DisconnectReason::Transport {
            reason: format!(
                "outbound writes have spent {}s stalling with too little healthy                  throughput to make it up (a write slower than the {}s keepalive                  interval counts as stalling); the peer is consuming too slowly for                  the session to be usable",
                self.stalled.as_secs_f32(),
                keepalive.interval().as_secs_f32()
            ),
        })
    }
}

/// Write one frame under two bounds, both fail-closed.
///
/// The write runs as the body of a `select!` branch, so while it is pending
/// the session loop polls nothing else — not the reader, not the keepalive
/// tick. A peer that stops reading its socket therefore stalls the write
/// once the kernel buffers fill, and an *unbounded* write would freeze
/// `last_rx` with it: the keepalive timeout could never fire, the session
/// would never disconnect, and the release-all-input that a disconnect
/// triggers would never run. A hostile peer would hold input hostage by
/// doing nothing at all.
///
/// So, exactly:
///
/// 1. **No single write may exceed `keepalive.timeout`.** This catches a
///    peer that has frozen outright. A cancelled write leaves the TLS stream
///    mid-record and unusable, so expiry is necessarily fatal, not a retry.
/// 2. **Stalling may not outweigh healthy throughput by more than
///    `keepalive.timeout`.** A write slower than `keepalive.interval` counts
///    as stalling and charges its whole duration; every other interval —
///    brisk writes and idle gaps alike — pays that debt back. This is what
///    catches the trickle that bound 1 waves through, *and* the peer that
///    alternates one slow write with one brisk one to keep a continuity
///    measure permanently reset.
///
/// `health` is `None` for keepalive frames. A `Ping` is a dozen bytes and
/// fits in any window that is open at all, so it is no evidence of usable
/// throughput: it must neither count as a stall nor clear one. A genuinely
/// idle spell — no write at all — does pay the debt down, because an empty
/// outbound queue is health, not a stalled one.
///
/// What this deliberately does **not** provide is a responsive loop during a
/// write; see docs/ARCHITECTURE.md §5.4.
async fn write_bounded(
    writer: &mut crate::net::SessionWriter,
    message_type: u16,
    payload: &[u8],
    keepalive: &KeepaliveConfig,
    health: Option<&mut WriteHealth>,
) -> Result<(), DisconnectReason> {
    let started = Instant::now();
    match tokio::time::timeout(keepalive.timeout(), writer.send(message_type, payload)).await {
        Ok(Ok(_)) => {}
        // The send-path gate refused this frame *locally* — nothing
        // reached the socket, and the session is healthy. Dropping one
        // frame is the correct outcome and killing the session over it
        // would be a self-inflicted outage; the loud diagnostic is what
        // makes the local bug visible (NFR-3).
        Ok(Err(error @ SessionError::FeatureNotNegotiated { .. })) => {
            tracing::warn!(
                message_type,
                byte_count = payload.len(),
                error = %error,
                "outbound frame refused before the wire"
            );
            return Ok(());
        }
        Ok(Err(error)) => return Err(transport_reason(&error)),
        Err(_) => {
            return Err(DisconnectReason::Transport {
                reason: format!(
                    "a single {}-byte frame did not finish sending within {}s; the peer is \
                     not consuming this connection",
                    payload.len(),
                    keepalive.timeout().as_secs_f32()
                ),
            });
        }
    }

    match health {
        Some(health) => health.record(started, Instant::now(), keepalive),
        None => Ok(()),
    }
}

/// Dispatch one inbound frame: control messages are handled here, app
/// frames become events. `Some(reason)` ends the session.
///
/// This partitions by what the *session layer itself* must answer or
/// reject versus what it merely forwards — not by docs/PROTOCOL.md §4's
/// class, which `MessageType::class` reports directly; several
/// CONTROL-class types (`ControlRequest`, `MonitorTopology`, …) fall
/// through to the forwarded bucket here because this layer has no
/// business with their content, only with session establishment.
async fn dispatch_frame(
    frame: crossover_protocol::RawFrame,
    writer: &mut crate::net::SessionWriter,
    events: &mpsc::Sender<SessionEvent>,
    keepalive: &KeepaliveConfig,
) -> Option<DisconnectReason> {
    let violation = |reason: &str| {
        Some(DisconnectReason::ProtocolViolation {
            reason: reason.to_owned(),
        })
    };
    match MessageType::from_wire(frame.message_type) {
        Some(MessageType::Ping) => {
            if !frame.payload.is_empty() {
                return violation("Ping with non-empty payload");
            }
            // Bounded like every other write: answering a Ping must not be
            // the thing that wedges the loop.
            write_bounded(writer, MessageType::Pong.wire(), &[], keepalive, None)
                .await
                .err()
        }
        Some(MessageType::Pong) => {
            if frame.payload.is_empty() {
                None
            } else {
                violation("Pong with non-empty payload")
            }
        }
        Some(MessageType::Hello) => violation("Hello after establishment"),
        // Pairing happens on a plain-TCP ceremony before trust exists; on
        // an established session it is a violation.
        Some(MessageType::PairingStart | MessageType::PairingConfirm) => {
            violation("pairing message on an established session")
        }
        // Clipboard, input, control-transfer, and display-topology traffic
        // belongs to the engines, which consume it as Frame events.
        // `MonitorTopology`/`LayoutSync` (ADR 0018) are CONTROL class
        // (docs/PROTOCOL.md §4) but, like the control-transfer messages
        // beside them, carry no session-establishment meaning this layer
        // needs to act on — dispatch and validation are the topology
        // engine's, once that engine exists.
        Some(
            MessageType::ClipboardOffer
            | MessageType::ClipboardAccept
            | MessageType::ClipboardDecline
            | MessageType::ClipboardData
            | MessageType::ClipboardChunk
            | MessageType::ClipboardApplied
            | MessageType::InputBatch
            | MessageType::ReleaseAllInput
            | MessageType::ControlRequest
            | MessageType::ControlResponse
            | MessageType::ControlRelease
            | MessageType::MonitorTopology
            | MessageType::LayoutSync,
        )
        // Not a control message: the application owns dispatch (and
        // validity) of everything else.
        | None => deliver_bounded(events, SessionEvent::Frame(frame), keepalive).await,
    }
}

/// Hand one frame to the application, giving up if it cannot be accepted
/// inside the keepalive timeout.
///
/// This is the last unbounded await in [`run_session`], and the one hop
/// where backpressure points *inwards*. Parking here parks the whole
/// session loop — the outbound drain, the `Pong` answer, and the keepalive
/// tick that would otherwise notice — so an application that stops
/// consuming freezes the session with nothing left running to time it out.
///
/// That state is reachable, and not only by local misbehaviour. Under
/// sustained High-lane saturation the Background lane is deliberately
/// starved (ADR 0013), so a clipboard driver parked on it stops draining
/// its own events; the fanout then parks, the session's event drain stops,
/// this channel fills, and the loop stops turning. Every hop is legitimate
/// backpressure; the cycle is not.
///
/// The budget is `keepalive.timeout()`, matching the write bounds: one knob
/// for "this session has stopped moving", whichever direction it stopped
/// in. Expiry is fail-closed, and the disconnect is what breaks the cycle —
/// teardown retires the send path, which unparks everything queued behind
/// it (docs/ARCHITECTURE.md §5.4).
///
/// **A peer cannot induce this on a healthy session.** All a peer controls
/// is how fast frames arrive, and a consumer that is *running* accepts each
/// one in microseconds however hard it is pushed: a flood meets
/// backpressure, which slows the peer down, and never approaches a
/// multi-second wait for a single hand-off. Reaching the deadline requires
/// the consumer chain to have genuinely stopped. A peer *can* stop it, by
/// driving the wedge above — and killing the session is then exactly right,
/// because a session whose frames are neither dispatched nor answered is
/// already doing nothing but holding the chain hostage.
async fn deliver_bounded(
    events: &mpsc::Sender<SessionEvent>,
    event: SessionEvent,
    keepalive: &KeepaliveConfig,
) -> Option<DisconnectReason> {
    match tokio::time::timeout(keepalive.timeout(), events.send(event)).await {
        Ok(Ok(())) => None,
        // The application dropped the stream: it is shutting down.
        Ok(Err(_)) => Some(DisconnectReason::ShutdownRequested),
        Err(_) => Some(DisconnectReason::EventConsumerStalled {
            reason: format!(
                "no inbound frame accepted for {}s; the session's event consumer has \
                 stopped, so nothing here can be dispatched or answered",
                keepalive.timeout().as_secs_f32()
            ),
        }),
    }
}

fn transport_reason(error: &SessionError) -> DisconnectReason {
    DisconnectReason::Transport {
        reason: error.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, RwLock};
    use std::time::Duration;

    use proptest::prelude::*;
    use tokio::sync::{mpsc, watch};
    use tokio::time::timeout;
    use uuid::Uuid;

    use crossover_platform::LinkState;
    use crossover_platform::fakes::FakeLinkStateProbe;
    use crossover_security::{CertifiedIdentity, DeviceIdentity, TrustStore, TrustedPeer};

    use super::{
        AfterSession, DisconnectReason, KeepaliveConfig, LINK_POLL_INTERVAL, LinkRise,
        ReconnectPolicy, RetryState, RetryWake, SUSPEND_BUDGET, SUSPEND_REDIAL_FALLBACK,
        SUSPEND_RELEASE_FLUSH, SessionEvent, SupervisorConfig, WaitSignals, log_connect_failed,
        log_session_end, run_session, supervise_outbound, wait_to_retry,
    };
    use crate::link::LinkDiagnostics;
    use crate::net::{LocalNode, SessionError, SessionListener, SessionOptions};
    use crate::outbound::outbound_channel;
    use crate::resume::{ResumeNotifier, ResumeWatch};
    use crossover_protocol::hello::MessageType;

    // --- keepalive configuration ---

    /// `interval >= timeout` does not just read oddly, it disables things:
    /// the peer never gets to answer a `Ping`, and the write-stall bound
    /// becomes inert because any write slow enough to count as stalling has
    /// already blown the per-write deadline. Rejected at construction, with
    /// an error rather than a panic — this is reachable from a config file.
    #[test]
    fn a_keepalive_whose_interval_swallows_its_timeout_is_rejected() {
        use super::{InvalidKeepalive, KeepaliveConfig};

        let equal = KeepaliveConfig::new(Duration::from_secs(5), Duration::from_secs(5));
        assert_eq!(
            equal.unwrap_err(),
            InvalidKeepalive {
                interval: Duration::from_secs(5),
                timeout: Duration::from_secs(5),
            }
        );
        assert!(KeepaliveConfig::new(Duration::from_secs(30), Duration::from_secs(15)).is_err());
        assert!(KeepaliveConfig::new(Duration::ZERO, Duration::ZERO).is_err());

        // The message names both values, so a bad config file is actionable.
        let message = KeepaliveConfig::new(Duration::from_secs(9), Duration::from_secs(3))
            .unwrap_err()
            .to_string();
        assert!(message.contains("9s"), "{message}");
        assert!(message.contains("3s"), "{message}");

        // A sane pair is accepted, and the default is one.
        let ok = KeepaliveConfig::new(Duration::from_secs(1), Duration::from_secs(2)).unwrap();
        assert_eq!(ok.interval(), Duration::from_secs(1));
        assert_eq!(ok.timeout(), Duration::from_secs(2));
        let default = KeepaliveConfig::default();
        assert!(default.interval() < default.timeout());
    }

    // --- disconnect diagnostics: the local link ---

    use crate::testing::captured;

    /// The error the incident produced, verbatim: what Windows says when the
    /// *local* NIC drops its link mid-session, on both machines at once.
    fn wsaeconnreset() -> DisconnectReason {
        DisconnectReason::Transport {
            reason: "transport I/O failed: An existing connection was forcibly closed by the \
                     remote host. (os error 10054)"
                .to_owned(),
        }
    }

    fn diagnostics(state: LinkState) -> (LinkDiagnostics, Arc<FakeLinkStateProbe>) {
        let probe = Arc::new(FakeLinkStateProbe::answering(state));
        let peer = "192.168.1.146:27677".parse().unwrap();
        (LinkDiagnostics::new(Some(peer), Some(probe.clone())), probe)
    }

    /// The incident this slice exists for. Machine A's dock NIC dropped its
    /// link; both peers logged "forcibly closed by the remote host", which
    /// was false on both ends, and disproving it took a manual correlation
    /// of two machines' Windows event logs. The log has to say it itself.
    #[test]
    fn a_transport_failure_over_a_dead_local_wire_is_named_as_local() {
        let (link, probe) = diagnostics(LinkState::Down);
        let output = captured(|| log_session_end(Uuid::nil(), &wsaeconnreset(), &link));

        assert!(output.contains(r#"local_link="down""#), "{output}");
        assert!(
            output.contains("the disconnect is local, not the peer"),
            "the line does not overturn the OS's misattribution: {output}"
        );
        // The original error is still there — the diagnosis corrects it, it
        // does not hide it.
        assert!(output.contains("os error 10054"), "{output}");
        // Asked about this session's peer, not about "any interface".
        assert_eq!(
            probe.asked_about(),
            vec!["192.168.1.146:27677".parse().unwrap()]
        );
    }

    /// Silence is the other face of the same fault: with the wire down
    /// nothing errors and nothing arrives, and "the peer stopped answering"
    /// sends the reader to the wrong machine just as effectively.
    #[test]
    fn a_keepalive_timeout_over_a_dead_local_wire_is_named_as_local() {
        let (link, _probe) = diagnostics(LinkState::Down);
        let output = captured(|| {
            log_session_end(Uuid::nil(), &DisconnectReason::KeepaliveTimeout, &link);
        });
        assert!(output.contains(r#"local_link="down""#), "{output}");
        assert!(
            output.contains("the disconnect is local, not the peer"),
            "{output}"
        );
    }

    /// A healthy local link records the fact and blames nobody: the field
    /// is evidence either way, so it has to be present when it exonerates
    /// this machine too.
    #[test]
    fn a_live_local_link_is_recorded_without_a_verdict() {
        let (link, _probe) = diagnostics(LinkState::Up);
        let output = captured(|| log_session_end(Uuid::nil(), &wsaeconnreset(), &link));

        assert!(output.contains(r#"local_link="up""#), "{output}");
        assert!(output.contains("session ended"), "{output}");
        assert!(
            !output.contains("not the peer"),
            "a healthy link must not claim the disconnect was local: {output}"
        );
    }

    /// A probe that cannot determine the state — no implementation on this
    /// OS, no route, an internal failure it swallowed — says so, and says
    /// nothing more. Not knowing must never read as "the local link was
    /// fine", which is exactly the false confidence the incident created.
    #[test]
    fn a_probe_that_cannot_tell_degrades_to_unknown_and_accuses_nobody() {
        let (link, _probe) = diagnostics(LinkState::Unknown);
        let output = captured(|| log_session_end(Uuid::nil(), &wsaeconnreset(), &link));
        assert!(output.contains(r#"local_link="unknown""#), "{output}");
        assert!(!output.contains("not the peer"), "{output}");

        // Same outcome with no probe wired at all (every non-Windows build
        // today), and the line is otherwise unchanged.
        let output = captured(|| {
            log_session_end(Uuid::nil(), &wsaeconnreset(), &LinkDiagnostics::default());
        });
        assert!(output.contains(r#"local_link="unknown""#), "{output}");
        assert!(output.contains("session ended"), "{output}");
    }

    /// The field is carried only where it could mean something. A protocol
    /// violation is decided from bytes already in hand, and a clean peer
    /// close is a handshake a dead wire cannot deliver — a permanently
    /// uninformative `local_link` on those lines would dilute the one line
    /// where it settles the question.
    #[test]
    fn endings_a_dead_wire_cannot_cause_do_not_carry_the_field() {
        assert!(wsaeconnreset().may_be_a_local_link_failure());
        assert!(DisconnectReason::KeepaliveTimeout.may_be_a_local_link_failure());
        assert!(!DisconnectReason::PeerClosed.may_be_a_local_link_failure());
        assert!(!DisconnectReason::ShutdownRequested.may_be_a_local_link_failure());
        assert!(!DisconnectReason::SystemSuspending.may_be_a_local_link_failure());
        assert!(
            !DisconnectReason::ProtocolViolation {
                reason: "Hello after establishment".to_owned()
            }
            .may_be_a_local_link_failure()
        );

        let (link, probe) = diagnostics(LinkState::Down);
        let output =
            captured(|| log_session_end(Uuid::nil(), &DisconnectReason::PeerClosed, &link));
        assert!(output.contains("session ended"), "{output}");
        assert!(!output.contains("local_link"), "{output}");
        assert!(
            probe.asked_about().is_empty(),
            "the probe was consulted for an ending it cannot explain"
        );

        // A local shutdown is not a failure at all: still info, still silent
        // about the link.
        let output =
            captured(|| log_session_end(Uuid::nil(), &DisconnectReason::ShutdownRequested, &link));
        assert!(output.contains("session shut down"), "{output}");
        assert!(!output.contains("local_link"), "{output}");
    }

    /// The other half of the incident: once the link is down, every
    /// reconnect attempt fails too, and "connection refused" reads exactly
    /// like a peer that is switched off.
    #[test]
    fn a_connect_attempt_over_a_dead_local_wire_is_named_as_local() {
        let error = SessionError::Io {
            source: std::io::Error::from(std::io::ErrorKind::ConnectionRefused),
        };
        let (link, _probe) = diagnostics(LinkState::Down);
        let output = captured(|| {
            log_connect_failed(
                "192.168.1.146:27677",
                &error,
                Duration::from_secs(4),
                3,
                &link,
            );
        });

        assert!(output.contains(r#"local_link="down""#), "{output}");
        assert!(
            output.contains("the failure is local, not the peer"),
            "{output}"
        );
        // The fields the retry story is told with are untouched.
        assert!(output.contains("retry_in_ms=4000"), "{output}");
        assert!(output.contains("attempt=3"), "{output}");

        // With a healthy link the line stays the old one, plus the evidence.
        let (link, _probe) = diagnostics(LinkState::Up);
        let output = captured(|| {
            log_connect_failed(
                "192.168.1.146:27677",
                &error,
                Duration::from_secs(4),
                3,
                &link,
            );
        });
        assert!(output.contains("connect failed; will retry"), "{output}");
        assert!(output.contains(r#"local_link="up""#), "{output}");
        assert!(!output.contains("not the peer"), "{output}");
    }

    // --- write health (pure) ---

    /// 5 s interval / 15 s timeout, the shipped defaults.
    fn keepalive() -> KeepaliveConfig {
        KeepaliveConfig::default()
    }

    /// A healthy link never trips either bound, however long it runs.
    #[test]
    fn brisk_writes_never_look_like_a_stall() {
        let mut health = super::WriteHealth::default();
        let mut at = tokio::time::Instant::now();
        for _ in 0..1000 {
            let finished = at + Duration::from_millis(1);
            assert!(health.record(at, finished, &keepalive()).is_ok());
            at = finished + Duration::from_millis(50);
        }
    }

    /// The trickle a per-write deadline waves through: every frame lands
    /// just inside the 15 s per-write bound, so no single write ever fails —
    /// and the session is useless. Continuous stalling has to end it.
    #[test]
    fn a_peer_that_trickles_just_inside_the_per_write_bound_is_cut_off() {
        let mut health = super::WriteHealth::default();
        let mut at = tokio::time::Instant::now();

        // First slow write: stalling starts, but there is no run yet.
        let finished = at + Duration::from_millis(14_900);
        assert!(health.record(at, finished, &keepalive()).is_ok());

        // Second: the run is now longer than the keepalive timeout.
        at = finished;
        let finished = at + Duration::from_millis(14_900);
        let verdict = health.record(at, finished, &keepalive());
        let Err(DisconnectReason::Transport { reason }) = verdict else {
            panic!("a trickling peer was not cut off: {verdict:?}");
        };
        assert!(reason.contains("stalling"), "{reason}");
    }

    /// The evasion a continuity measure could not see, and the reason this
    /// bound is a duty cycle: a peer alternating one slow write with one
    /// brisk one used to reset the run forever and stall the session
    /// indefinitely without ever being disconnected
    /// (docs/ARCHITECTURE.md §5.4 carried it as an open residual).
    ///
    /// A millisecond of throughput buys a millisecond of forgiveness, not an
    /// amnesty, so the debt still climbs and the session still ends.
    #[test]
    fn alternating_one_slow_write_with_one_brisk_one_does_not_evade_the_bound() {
        let mut health = super::WriteHealth::default();
        let mut at = tokio::time::Instant::now();

        for round in 0..3 {
            let finished = at + Duration::from_secs(6);
            let verdict = health.record(at, finished, &keepalive());
            at = finished;

            if let Err(DisconnectReason::Transport { reason }) = verdict {
                assert!(round >= 2, "cut off too early, in round {round}: {reason}");
                return;
            }

            // The token of "health" that used to wipe the slate.
            let finished = at + Duration::from_millis(1);
            assert!(health.record(at, finished, &keepalive()).is_ok());
            at = finished;
        }
        panic!("a peer alternating stalls with brisk writes was never cut off");
    }

    /// Forgiveness has to be real, or a link that hiccups once and then
    /// works for a minute would be killed by ancient history.
    #[test]
    fn healthy_throughput_pays_off_an_earlier_stall() {
        let mut health = super::WriteHealth::default();
        let at = tokio::time::Instant::now();

        // One bad write, most of the way to the bound.
        let finished = at + Duration::from_secs(14);
        assert!(health.record(at, finished, &keepalive()).is_ok());

        // A minute of nothing to send: the debt is paid.
        let at = finished + Duration::from_mins(1);
        let finished = at + Duration::from_secs(14);
        assert!(
            health.record(at, finished, &keepalive()).is_ok(),
            "a recovered link was still carrying its old debt"
        );
    }

    /// An idle session is not a stalling one: with nothing queued there was
    /// nothing to hold up, so a long gap must not be charged as a stall.
    #[test]
    fn a_quiet_spell_between_writes_is_not_a_stall() {
        let mut health = super::WriteHealth::default();
        let at = tokio::time::Instant::now();
        let finished = at + Duration::from_secs(6);
        assert!(health.record(at, finished, &keepalive()).is_ok());

        // Nothing to send for a minute, then one slow write.
        let at = finished + Duration::from_mins(1);
        let finished = at + Duration::from_secs(6);
        assert!(
            health.record(at, finished, &keepalive()).is_ok(),
            "an idle gap was charged as continuous stalling"
        );
    }

    /// The gap that clears a stall run is measured from one write's end to
    /// the *next one's start*. Folding the write's own duration into the gap
    /// would let a slow write clear the run it belongs to — and then a peer
    /// pausing briefly between stalls resets the bound for ever.
    #[test]
    fn a_token_pause_between_stalls_does_not_clear_the_run() {
        let mut health = super::WriteHealth::default();
        let mut at = tokio::time::Instant::now();

        // 14.9 s writes with a 200 ms breather: each write on its own is
        // inside the per-write bound, and the pause is nowhere near the
        // 15 s idle threshold, so the run must keep accumulating.
        let mut verdicts = Vec::new();
        for _ in 0..4 {
            let finished = at + Duration::from_millis(14_900);
            verdicts.push(health.record(at, finished, &keepalive()));
            at = finished + Duration::from_millis(200);
        }
        assert!(
            verdicts.iter().any(Result::is_err),
            "a token pause between stalling writes cleared the run for ever"
        );

        // The boundary from the other side: a gap measured from the previous
        // end to this start that does reach the timeout clears the run.
        let mut health = super::WriteHealth::default();
        let at = tokio::time::Instant::now();
        let finished = at + Duration::from_millis(14_900);
        assert!(health.record(at, finished, &keepalive()).is_ok());
        let at = finished + KeepaliveConfig::default().timeout;
        let finished = at + Duration::from_millis(14_900);
        assert!(
            health.record(at, finished, &keepalive()).is_ok(),
            "a genuine idle gap of the full timeout failed to clear the run"
        );
    }

    // --- ReconnectPolicy (pure) ---

    #[test]
    fn backoff_doubles_from_initial_and_clamps_at_max() {
        let policy = ReconnectPolicy {
            initial_delay: Duration::from_millis(100),
            max_delay: Duration::from_secs(2),
            ..ReconnectPolicy::default()
        };
        assert_eq!(policy.delay_for_attempt(0), Duration::from_millis(100));
        assert_eq!(policy.delay_for_attempt(1), Duration::from_millis(200));
        assert_eq!(policy.delay_for_attempt(2), Duration::from_millis(400));
        assert_eq!(policy.delay_for_attempt(4), Duration::from_millis(1600));
        assert_eq!(policy.delay_for_attempt(5), Duration::from_secs(2));
        // Far past the clamp — including shift overflow territory.
        assert_eq!(policy.delay_for_attempt(40), Duration::from_secs(2));
        assert_eq!(policy.delay_for_attempt(u32::MAX), Duration::from_secs(2));
    }

    #[test]
    fn only_a_session_that_outlives_the_threshold_resets_the_backoff() {
        let policy = ReconnectPolicy {
            reset_after: Duration::from_secs(30),
            ..ReconnectPolicy::default()
        };
        // A flap (dies before the threshold) keeps the backoff climbing.
        assert!(!policy.resets_backoff(Duration::from_secs(0)));
        assert!(!policy.resets_backoff(Duration::from_secs(29)));
        // A session that reaches the threshold is a real recovery.
        assert!(policy.resets_backoff(Duration::from_secs(30)));
        assert!(policy.resets_backoff(Duration::from_secs(45)));
    }

    proptest! {
        #[test]
        fn backoff_is_monotonic_and_bounded(
            initial_ms in 1u64..1000,
            max_ms in 1u64..60_000,
            a in 0u32..64,
            b in 0u32..64,
        ) {
            let policy = ReconnectPolicy {
                initial_delay: Duration::from_millis(initial_ms),
                max_delay: Duration::from_millis(max_ms),
                ..ReconnectPolicy::default()
            };
            let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
            prop_assert!(policy.delay_for_attempt(lo) <= policy.delay_for_attempt(hi));
            prop_assert!(policy.delay_for_attempt(hi) <= policy.max_delay.max(policy.initial_delay.min(policy.max_delay)));
            prop_assert!(policy.delay_for_attempt(hi) <= Duration::from_millis(max_ms).max(Duration::from_millis(initial_ms)));
        }
    }

    // --- integration helpers ---

    struct Node {
        identity: DeviceIdentity,
        certified: CertifiedIdentity,
        trust: TrustStore,
    }

    impl Node {
        fn new(name: &str) -> Self {
            let identity = DeviceIdentity::generate(name).unwrap();
            let certified = CertifiedIdentity::from_identity(&identity).unwrap();
            Self {
                identity,
                certified,
                trust: TrustStore::new(),
            }
        }

        fn trust_peer(&mut self, other: &Node) {
            self.trust
                .add_peer(
                    TrustedPeer::new(
                        other.identity.device_id(),
                        other.identity.device_name(),
                        other.certified.fingerprint(),
                    )
                    .unwrap(),
                )
                .unwrap();
        }

        fn local(&self) -> LocalNode<'_> {
            LocalNode {
                identity: &self.identity,
                certified: &self.certified,
                trust: &self.trust,
            }
        }
    }

    fn fast_config() -> SupervisorConfig {
        SupervisorConfig {
            reconnect: ReconnectPolicy {
                initial_delay: Duration::from_millis(50),
                max_delay: Duration::from_millis(200),
                // Any session in these fast tests counts as stable (resetting
                // the backoff), matching the pre-flap-protection behavior.
                reset_after: Duration::from_millis(1),
            },
            keepalive: KeepaliveConfig::new(Duration::from_millis(500), Duration::from_secs(5))
                .unwrap(),
            session: SessionOptions {
                establish_timeout: Duration::from_secs(5),
                ..SessionOptions::default()
            },
        }
    }

    async fn next_event(rx: &mut mpsc::Receiver<SessionEvent>) -> SessionEvent {
        timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("timed out waiting for a session event")
            .expect("event channel closed unexpectedly")
    }

    #[tokio::test]
    async fn supervisor_reestablishes_after_session_loss() {
        let mut a = Node::new("connector");
        let mut b = Node::new("listener");
        a.trust_peer(&b);
        b.trust_peer(&a);

        let listener = SessionListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let (handle, mut events) = supervise_outbound(
            addr,
            a.identity,
            a.certified,
            Arc::new(RwLock::new(a.trust)),
            fast_config(),
            ResumeWatch::never(),
        );

        let (b_local, opts) = (b.local(), SessionOptions::default());
        let server_session = listener.accept(&b_local, &opts).await.unwrap();
        assert!(matches!(
            next_event(&mut events).await,
            SessionEvent::Established(_)
        ));

        // Server drops the session: the supervisor must report the loss
        // with a scheduled retry, then re-establish on its own.
        server_session.close().await.unwrap();
        match next_event(&mut events).await {
            SessionEvent::Disconnected {
                reason, retry_in, ..
            } => {
                assert_eq!(reason, DisconnectReason::PeerClosed);
                assert!(retry_in.is_some());
            }
            other => panic!("expected Disconnected, got {other:?}"),
        }

        let _second = listener.accept(&b_local, &opts).await.unwrap();
        assert!(matches!(
            next_event(&mut events).await,
            SessionEvent::Established(_)
        ));

        // Shutdown ends the session and the supervisor, with no retry.
        handle.shutdown();
        match next_event(&mut events).await {
            SessionEvent::Disconnected {
                reason, retry_in, ..
            } => {
                assert_eq!(reason, DisconnectReason::ShutdownRequested);
                assert_eq!(retry_in, None);
            }
            other => panic!("expected Disconnected, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn keepalive_declares_a_silent_peer_dead() {
        let mut a = Node::new("connector");
        let mut b = Node::new("silent-listener");
        a.trust_peer(&b);
        b.trust_peer(&a);

        let listener = SessionListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let mut config = fast_config();
        config.keepalive =
            KeepaliveConfig::new(Duration::from_millis(100), Duration::from_millis(400)).unwrap();
        let (handle, mut events) = supervise_outbound(
            addr,
            a.identity,
            a.certified,
            Arc::new(RwLock::new(a.trust)),
            config,
            ResumeWatch::never(),
        );

        // Accept, then never read: pings go unanswered.
        let (b_local, opts) = (b.local(), SessionOptions::default());
        let _held_open = listener.accept(&b_local, &opts).await.unwrap();
        assert!(matches!(
            next_event(&mut events).await,
            SessionEvent::Established(_)
        ));

        match next_event(&mut events).await {
            SessionEvent::Disconnected { reason, .. } => {
                assert_eq!(reason, DisconnectReason::KeepaliveTimeout);
            }
            other => panic!("expected Disconnected, got {other:?}"),
        }
        handle.shutdown();
    }

    #[tokio::test]
    async fn answered_pings_keep_an_idle_session_alive_and_frames_flow() {
        let mut a = Node::new("connector");
        let mut b = Node::new("responsive-listener");
        a.trust_peer(&b);
        b.trust_peer(&a);

        let listener = SessionListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        // Aggressive client keepalive: several ping cycles fit in the
        // observation window below.
        let mut config = fast_config();
        config.keepalive =
            KeepaliveConfig::new(Duration::from_millis(100), Duration::from_millis(600)).unwrap();
        let (handle, mut events) = supervise_outbound(
            addr,
            a.identity,
            a.certified,
            Arc::new(RwLock::new(a.trust)),
            config,
            ResumeWatch::never(),
        );

        // Listener side runs the same session loop (answers pings) with a
        // relaxed keepalive of its own.
        let (b_local, opts) = (b.local(), SessionOptions::default());
        let server_session = listener.accept(&b_local, &opts).await.unwrap();
        let (server_events_tx, mut server_events_rx) = mpsc::channel(16);
        let (_server_out_tx, mut server_out_rx) = outbound_channel();
        let (_server_shutdown_tx, mut server_shutdown_rx) = watch::channel(false);
        let server_keepalive =
            KeepaliveConfig::new(Duration::from_secs(2), Duration::from_secs(30)).unwrap();
        let server_task = tokio::spawn(async move {
            run_session(
                server_session,
                &server_events_tx,
                &mut server_out_rx,
                &mut server_shutdown_rx,
                &mut ResumeWatch::never(),
                &server_keepalive,
            )
            .await
        });

        assert!(matches!(
            next_event(&mut events).await,
            SessionEvent::Established(_)
        ));

        // An application frame reaches the listener's event stream.
        handle.send(0x0100, b"hello there".to_vec()).await.unwrap();
        match timeout(Duration::from_secs(5), server_events_rx.recv())
            .await
            .expect("timed out waiting for server frame")
            .expect("server event channel closed")
        {
            SessionEvent::Frame(frame) => {
                assert_eq!(frame.message_type, 0x0100);
                assert_eq!(frame.payload, b"hello there");
            }
            other => panic!("expected Frame, got {other:?}"),
        }

        // Idle for several keepalive cycles: pings are being answered, so
        // no Disconnected event may arrive.
        let quiet = timeout(Duration::from_millis(800), events.recv()).await;
        assert!(
            quiet.is_err(),
            "expected silence while pings are answered, got {quiet:?}"
        );

        handle.shutdown();
        let reason = server_task.await.unwrap();
        // From the server's perspective the client simply went away.
        assert!(matches!(
            reason,
            DisconnectReason::PeerClosed | DisconnectReason::Transport { .. }
        ));
    }

    // --- reconnecting after a wake (hardware check 2026-12-01) ---

    /// Only the *rise* counts. A link that is up throughout says the
    /// failures are the peer's, and must never shortcut the backoff — that
    /// would retry a dead peer every poll forever.
    #[test]
    fn only_a_link_coming_up_is_a_rise() {
        use crossover_platform::LinkState::{Down, Unknown, Up};

        let mut from_down = LinkRise::from(Down);
        assert!(!from_down.observe(Down));
        assert!(from_down.observe(Up));
        assert!(!from_down.observe(Up), "a level is not an edge");
        assert!(!from_down.observe(Down));
        assert!(from_down.observe(Up), "a second outage rises again");

        // No route to the peer reads Unknown; the route returning is the
        // link coming back.
        assert!(LinkRise::from(Unknown).observe(Up));

        let mut steady = LinkRise::from(Up);
        for _ in 0..10 {
            assert!(!steady.observe(Up));
        }
        assert!(!LinkRise::from(Down).observe(Unknown));
    }

    /// After a session ends: a resume retries now with a reset counter even
    /// for a session too short to count as a recovery; a flap keeps
    /// escalating; shutdown stops.
    #[test]
    fn a_session_ended_by_a_resume_retries_now_with_a_fresh_backoff() {
        let policy = ReconnectPolicy::default();
        let short = Duration::from_secs(1);

        let mut attempt = 5;
        let next = AfterSession::decide(
            &policy,
            &DisconnectReason::SystemResumed,
            short,
            &mut attempt,
        );
        assert_eq!(next, AfterSession::RetryNow);
        assert_eq!(next.retry_in(), Some(Duration::ZERO));
        assert_eq!(attempt, 0);

        let mut attempt = 5;
        let next = AfterSession::decide(
            &policy,
            &DisconnectReason::KeepaliveTimeout,
            short,
            &mut attempt,
        );
        assert_eq!(attempt, 5, "a flap must not reset the backoff");
        assert_eq!(next, AfterSession::Backoff(policy.delay_for_attempt(5)));

        let mut attempt = 5;
        let next = AfterSession::decide(
            &policy,
            &DisconnectReason::KeepaliveTimeout,
            policy.reset_after,
            &mut attempt,
        );
        assert_eq!(attempt, 0);
        assert_eq!(next.retry_in(), Some(policy.initial_delay));

        let mut attempt = 5;
        let next = AfterSession::decide(
            &policy,
            &DisconnectReason::ShutdownRequested,
            short,
            &mut attempt,
        );
        assert_eq!(next, AfterSession::Stop);
        assert_eq!(next.retry_in(), None);
    }

    /// After a session ended at suspend: no redial until the resume (the
    /// event reports the fallback as its bound), and a fresh backoff for
    /// whatever follows, whatever the session's age.
    #[test]
    fn a_session_ended_at_suspend_waits_for_the_resume_with_a_fresh_backoff() {
        let policy = ReconnectPolicy::default();
        let mut attempt = 5;
        let next = AfterSession::decide(
            &policy,
            &DisconnectReason::SystemSuspending,
            Duration::from_secs(1),
            &mut attempt,
        );
        assert_eq!(next, AfterSession::WaitForResume);
        assert_eq!(next.retry_in(), Some(SUSPEND_REDIAL_FALLBACK));
        assert_eq!(attempt, 0);
        assert!(SUSPEND_RELEASE_FLUSH < SUSPEND_BUDGET);
    }

    #[test]
    fn a_resume_or_a_rising_link_resets_the_backoff_and_nothing_else_does() {
        let policy = ReconnectPolicy::default();
        let now = tokio::time::Instant::now();

        let mut retry = RetryState::new();
        retry.attempt = 7;
        retry.on_resume();
        assert_eq!(retry.attempt, 0);

        let mut retry = RetryState::new();
        retry.attempt = 7;
        assert!(!retry.note_link(LinkState::Down, now, &policy));
        assert!(!retry.note_link(LinkState::Down, now, &policy));
        assert_eq!(retry.attempt, 7, "a link that stays down changes nothing");
        assert!(retry.note_link(LinkState::Up, now, &policy));
        assert_eq!(retry.attempt, 0);
        retry.attempt = 7;
        assert!(!retry.note_link(LinkState::Up, now, &policy));
        assert_eq!(retry.attempt, 7, "a link that stays up changes nothing");
    }

    /// The flap bound, as pure state: a second rise inside `reset_after` of
    /// the last honoured one is not honoured, one after it is, and a resume
    /// reopens the window at once.
    #[test]
    fn a_link_rise_resets_the_backoff_at_most_once_per_window() {
        let policy = ReconnectPolicy::default();
        let start = tokio::time::Instant::now();
        let mut retry = RetryState::new();

        retry.note_link(LinkState::Down, start, &policy);
        assert!(retry.note_link(LinkState::Up, start, &policy));
        retry.attempt = 4;
        retry.note_link(LinkState::Unknown, start + Duration::from_secs(1), &policy);
        assert!(!retry.note_link(LinkState::Up, start + Duration::from_secs(2), &policy));
        assert_eq!(retry.attempt, 4);

        retry.note_link(LinkState::Down, start + policy.reset_after, &policy);
        assert!(retry.note_link(LinkState::Up, start + policy.reset_after, &policy));
        assert_eq!(retry.attempt, 0);

        retry.attempt = 4;
        retry.on_resume();
        retry.note_link(LinkState::Down, start + policy.reset_after, &policy);
        assert!(
            retry.note_link(LinkState::Up, start + policy.reset_after, &policy),
            "the network returning after a wake must always count"
        );
    }

    /// Startup with a literal peer address and a link that is simply up:
    /// the first reading seeds the baseline. It is not a rise, so it neither
    /// resets the backoff nor spends the once-per-window reset that a real
    /// outage later in the first 30 s will need.
    #[test]
    fn the_first_reading_seeds_the_baseline_and_is_not_a_rise() {
        let policy = ReconnectPolicy::default();
        let start = tokio::time::Instant::now();
        let mut retry = RetryState::new();
        retry.attempt = 3;
        assert!(!retry.note_link(LinkState::Up, start, &policy));
        assert_eq!(retry.attempt, 3);
        assert_eq!(retry.last_link_reset, None);

        // A genuine outage seconds later is still honoured.
        let later = start + Duration::from_secs(5);
        retry.note_link(LinkState::Down, later, &policy);
        assert!(retry.note_link(LinkState::Up, later, &policy));
        assert_eq!(retry.attempt, 0);

        // Unknown seeds too: `Unknown` then `Up` is a rise only once seeded.
        let mut unseeded = LinkRise::unseeded();
        assert!(!unseeded.observe(LinkState::Up));
        let mut from_unknown = LinkRise::unseeded();
        assert!(!from_unknown.observe(LinkState::Unknown));
        assert!(from_unknown.observe(LinkState::Up));
    }

    /// A peer named by hostname has no address to ask about until its first
    /// session, so nothing was read before. When that session ends, the
    /// wait's immediate first poll reads a link that was up all along: it
    /// must seed, not cut the backoff short.
    #[tokio::test(start_paused = true)]
    async fn a_link_first_askable_after_a_session_does_not_cut_the_wait() {
        let (link, _probe) = probed(LinkState::Up);
        let (_shutdown_tx, mut shutdown) = watch::channel(false);
        let mut resumed = ResumeWatch::never();
        let mut retry = RetryState::new();
        retry.attempt = 4;
        let started = tokio::time::Instant::now();
        let woke = wait(
            Duration::from_secs(30),
            &mut shutdown,
            &mut resumed,
            &link,
            &mut retry,
        )
        .await;
        assert_eq!(woke, RetryWake::Elapsed);
        assert_eq!(started.elapsed(), Duration::from_secs(30));
        assert_eq!(retry.attempt, 4);
    }

    /// A literal peer address the wait can ask the probe about.
    fn probed(state: LinkState) -> (LinkDiagnostics, Arc<FakeLinkStateProbe>) {
        let probe = Arc::new(FakeLinkStateProbe::answering(state));
        let link = LinkDiagnostics::new(
            Some("192.0.2.31:27677".parse().unwrap()),
            Some(probe.clone()),
        );
        (link, probe)
    }

    /// One reconnect wait, under the default policy.
    async fn wait(
        delay: Duration,
        shutdown: &mut watch::Receiver<bool>,
        resumed: &mut ResumeWatch,
        link: &LinkDiagnostics,
        retry: &mut RetryState,
    ) -> RetryWake {
        let policy = ReconnectPolicy::default();
        let signals = WaitSignals {
            shutdown,
            resumed,
            link,
            policy: &policy,
            suspended: false,
        };
        wait_to_retry(delay, signals, retry).await
    }

    /// A reconnect wait begun because the system is suspending.
    async fn wait_suspended(
        shutdown: &mut watch::Receiver<bool>,
        resumed: &mut ResumeWatch,
        link: &LinkDiagnostics,
        retry: &mut RetryState,
    ) -> RetryWake {
        let policy = ReconnectPolicy::default();
        let signals = WaitSignals {
            shutdown,
            resumed,
            link,
            policy: &policy,
            suspended: true,
        };
        wait_to_retry(SUSPEND_REDIAL_FALLBACK, signals, retry).await
    }

    /// While suspending, the link rising is not a reason to dial — only the
    /// resume is, or the fallback should the resume never come.
    #[tokio::test(start_paused = true)]
    async fn a_suspended_wait_ignores_the_link_and_ends_on_the_resume() {
        let (link, probe) = probed(LinkState::Down);
        let (_shutdown_tx, mut shutdown) = watch::channel(false);
        let notifier = ResumeNotifier::new();
        let mut resumed = notifier.watch();
        let mut retry = RetryState::new();
        retry.note_link(
            LinkState::Down,
            tokio::time::Instant::now(),
            &ReconnectPolicy::default(),
        );
        probe.set_answer(LinkState::Up);

        let started = tokio::time::Instant::now();
        {
            let waiting = wait_suspended(&mut shutdown, &mut resumed, &link, &mut retry);
            tokio::pin!(waiting);
            assert!(
                timeout(Duration::from_secs(10), &mut waiting)
                    .await
                    .is_err(),
                "a link rise ended a suspended wait"
            );
            notifier.notify();
            assert_eq!(waiting.await, RetryWake::Resumed);
        }
        assert_eq!(started.elapsed(), Duration::from_secs(10));

        // No resume at all: the fallback, not forever.
        let started = tokio::time::Instant::now();
        let woke = wait_suspended(&mut shutdown, &mut resumed, &link, &mut retry).await;
        assert_eq!(woke, RetryWake::Elapsed);
        assert_eq!(started.elapsed(), SUSPEND_REDIAL_FALLBACK);
    }

    /// A suspend landing during an ordinary backoff turns it into a wait
    /// for the resume: the short backoff no longer ends it.
    #[tokio::test(start_paused = true)]
    async fn a_suspend_mid_backoff_waits_for_the_resume_instead() {
        let (link, _probe) = probed(LinkState::Up);
        let (_shutdown_tx, mut shutdown) = watch::channel(false);
        let notifier = ResumeNotifier::new();
        let mut resumed = notifier.watch();
        let mut retry = RetryState::new();

        notifier.notify_suspend();
        let started = tokio::time::Instant::now();
        let woke = wait(
            Duration::from_secs(1),
            &mut shutdown,
            &mut resumed,
            &link,
            &mut retry,
        )
        .await;
        assert_eq!(woke, RetryWake::Elapsed);
        assert_eq!(started.elapsed(), SUSPEND_REDIAL_FALLBACK);
    }

    /// The motivating case: attempts failed while the dock's Ethernet was
    /// still down after a wake, pushing the backoff to 30 s. The link
    /// coming up must end that wait within one poll, not 30 s later.
    #[tokio::test(start_paused = true)]
    async fn the_link_coming_up_ends_a_long_wait_within_a_poll() {
        let (link, probe) = probed(LinkState::Down);
        let (_shutdown_tx, mut shutdown) = watch::channel(false);
        let mut resumed = ResumeWatch::never();
        let mut retry = RetryState::new();
        retry.attempt = 6;
        let started = tokio::time::Instant::now();
        let waiting = wait(
            Duration::from_secs(30),
            &mut shutdown,
            &mut resumed,
            &link,
            &mut retry,
        );
        let raise = async {
            tokio::time::sleep(Duration::from_secs(3)).await;
            probe.set_answer(LinkState::Up);
        };
        let (woke, ()) = tokio::join!(waiting, raise);
        assert_eq!(woke, RetryWake::LinkUp);
        assert_eq!(retry.attempt, 0);
        assert!(
            started.elapsed() <= Duration::from_secs(3) + LINK_POLL_INTERVAL,
            "woke after {:?}",
            started.elapsed()
        );
    }

    /// Review finding: the link rising *while a connect attempt is timing
    /// out* was missed, because each wait took its baseline at its own
    /// start — by then the link read up, and the full backoff followed. The
    /// baseline is now the reading taken before the attempt, and the wait's
    /// first poll is immediate.
    #[tokio::test(start_paused = true)]
    async fn a_link_that_rose_during_the_attempt_is_retried_at_once() {
        let policy = ReconnectPolicy::default();
        let (link, probe) = probed(LinkState::Down);
        let (_shutdown_tx, mut shutdown) = watch::channel(false);
        let mut resumed = ResumeWatch::never();
        let mut retry = RetryState::new();

        // Before the attempt: down. During it: up. Then the wait.
        retry.note_link(link.state(), tokio::time::Instant::now(), &policy);
        retry.attempt = 6;
        probe.set_answer(LinkState::Up);
        let started = tokio::time::Instant::now();
        let woke = wait(
            Duration::from_secs(30),
            &mut shutdown,
            &mut resumed,
            &link,
            &mut retry,
        )
        .await;
        assert_eq!(woke, RetryWake::LinkUp);
        assert_eq!(started.elapsed(), Duration::ZERO);
        assert_eq!(retry.attempt, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_link_that_stays_up_waits_out_the_full_backoff() {
        let (link, probe) = probed(LinkState::Up);
        let (_shutdown_tx, mut shutdown) = watch::channel(false);
        let mut resumed = ResumeWatch::never();
        let mut retry = RetryState::new();
        retry.note_link(
            LinkState::Up,
            tokio::time::Instant::now(),
            &ReconnectPolicy::default(),
        );
        retry.attempt = 6;
        let started = tokio::time::Instant::now();
        let woke = wait(
            Duration::from_secs(30),
            &mut shutdown,
            &mut resumed,
            &link,
            &mut retry,
        )
        .await;
        assert_eq!(woke, RetryWake::Elapsed);
        assert_eq!(started.elapsed(), Duration::from_secs(30));
        assert_eq!(retry.attempt, 6);
        // It really was watching, not ignoring the probe.
        assert!(probe.asked_about().len() > 10);
    }

    /// No probe (a non-Windows build) or no peer address: the wait is
    /// exactly the backoff it was before links could cut it short, and
    /// nothing is polled.
    #[tokio::test(start_paused = true)]
    async fn an_unaskable_link_is_not_polled_and_changes_nothing() {
        let probe = Arc::new(FakeLinkStateProbe::answering(LinkState::Up));
        let no_peer = LinkDiagnostics::new(None, Some(probe.clone()));
        let (_shutdown_tx, mut shutdown) = watch::channel(false);
        let mut resumed = ResumeWatch::never();
        let mut retry = RetryState::new();
        let started = tokio::time::Instant::now();
        let woke = wait(
            Duration::from_secs(8),
            &mut shutdown,
            &mut resumed,
            &no_peer,
            &mut retry,
        )
        .await;
        assert_eq!(woke, RetryWake::Elapsed);
        assert_eq!(started.elapsed(), Duration::from_secs(8));
        assert!(probe.asked_about().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_resume_or_a_shutdown_ends_the_wait_at_once() {
        let (link, _probe) = probed(LinkState::Up);
        let (shutdown_tx, mut shutdown) = watch::channel(false);
        let notifier = ResumeNotifier::new();
        let mut resumed = notifier.watch();
        let mut retry = RetryState::new();
        retry.note_link(
            LinkState::Up,
            tokio::time::Instant::now(),
            &ReconnectPolicy::default(),
        );
        retry.attempt = 6;

        let started = tokio::time::Instant::now();
        notifier.notify();
        let woke = wait(
            Duration::from_secs(30),
            &mut shutdown,
            &mut resumed,
            &link,
            &mut retry,
        )
        .await;
        assert_eq!(woke, RetryWake::Resumed);
        assert_eq!(started.elapsed(), Duration::ZERO);
        assert_eq!(retry.attempt, 0);

        shutdown_tx.send(true).unwrap();
        let woke = wait(
            Duration::from_secs(30),
            &mut shutdown,
            &mut resumed,
            &link,
            &mut retry,
        )
        .await;
        assert_eq!(woke, RetryWake::Shutdown);
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    /// Review finding: a link that oscillates (Wi-Fi roaming, a flaky dock,
    /// a probe that reads `Unknown` for a moment) against a peer that is
    /// genuinely gone. Without a bound every wait ended in a rise, the
    /// backoff reset each time, and the supervisor retried about once a
    /// second forever.
    ///
    /// Drives the supervisor's own retry step — sample before the attempt,
    /// take the next delay, wait — with every attempt refused at once, over
    /// ten simulated minutes of a link flapping once a second. The attempt
    /// rate must stay within what one honoured reset per `reset_after`
    /// window allows: the climb 0.5+1+2+4+8+16 s already exceeds a 30 s
    /// window, so at most seven attempts per window.
    #[tokio::test(start_paused = true)]
    async fn a_flapping_link_cannot_pin_the_backoff_at_its_floor() {
        let policy = ReconnectPolicy::default();
        let (link, probe) = probed(LinkState::Down);
        let flapper = tokio::spawn({
            let probe = Arc::clone(&probe);
            async move {
                loop {
                    tokio::time::sleep(Duration::from_millis(700)).await;
                    probe.set_answer(LinkState::Up);
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    probe.set_answer(LinkState::Unknown);
                }
            }
        });
        let (_shutdown_tx, mut shutdown) = watch::channel(false);
        let mut resumed = ResumeWatch::never();
        let mut retry = RetryState::new();

        let window = Duration::from_mins(10);
        let started = tokio::time::Instant::now();
        let (mut attempts, mut honoured) = (0u32, 0u32);
        while started.elapsed() < window {
            if retry.note_link(link.state(), tokio::time::Instant::now(), &policy) {
                honoured += 1;
            }
            attempts += 1; // refused at once
            let delay = retry.next_delay(&policy);
            if wait(delay, &mut shutdown, &mut resumed, &link, &mut retry).await
                == RetryWake::LinkUp
            {
                honoured += 1;
            }
        }
        flapper.abort();

        let windows = u32::try_from(window.as_secs() / policy.reset_after.as_secs()).unwrap() + 1;
        assert!(honoured >= 2, "rises must still count: {honoured}");
        assert!(
            honoured <= windows,
            "{honoured} resets in {windows} windows"
        );
        assert!(
            attempts <= windows * 7,
            "{attempts} attempts in ten minutes: the backoff was pinned"
        );
    }

    /// A backoff long enough that a test which saw a second event in
    /// seconds can only have seen it because something cut the wait short.
    fn slow_backoff_config() -> SupervisorConfig {
        let mut config = fast_config();
        config.reconnect = ReconnectPolicy {
            initial_delay: Duration::from_secs(20),
            max_delay: Duration::from_mins(10),
            reset_after: Duration::from_mins(10),
        };
        config
    }

    /// Generous: a refused loopback connect takes about two seconds on
    /// Windows, which retries the SYN before believing the RST.
    async fn next_event_slowly(rx: &mut mpsc::Receiver<SessionEvent>) -> SessionEvent {
        timeout(Duration::from_secs(15), rx.recv())
            .await
            .expect("timed out waiting for a session event")
            .expect("event channel closed unexpectedly")
    }

    /// An address nothing listens on, as a literal so the link probe can be
    /// asked about it.
    fn refused_addr() -> String {
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        drop(socket);
        addr.to_string()
    }

    /// The dialing side's half of the fix, end to end: a resume ends the
    /// live session as `SystemResumed` — through the ordinary `Disconnected`
    /// event, which is what ends control and releases held input in the
    /// application — and the reconnect follows at once, not after the
    /// 20 s this configuration would otherwise wait.
    #[tokio::test]
    async fn a_resume_ends_the_live_session_and_reconnects_at_once() {
        let mut a = Node::new("connector");
        let mut b = Node::new("listener");
        a.trust_peer(&b);
        b.trust_peer(&a);

        let listener = SessionListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let notifier = ResumeNotifier::new();
        let (handle, mut events) = supervise_outbound(
            addr,
            a.identity,
            a.certified,
            Arc::new(RwLock::new(a.trust)),
            slow_backoff_config(),
            notifier.watch(),
        );

        let (b_local, opts) = (b.local(), SessionOptions::default());
        let _first = listener.accept(&b_local, &opts).await.unwrap();
        assert!(matches!(
            next_event(&mut events).await,
            SessionEvent::Established(_)
        ));

        notifier.notify();
        match next_event(&mut events).await {
            SessionEvent::Disconnected {
                reason, retry_in, ..
            } => {
                assert_eq!(reason, DisconnectReason::SystemResumed);
                assert_eq!(retry_in, Some(Duration::ZERO));
            }
            other => panic!("expected Disconnected, got {other:?}"),
        }

        let _second = timeout(Duration::from_secs(5), listener.accept(&b_local, &opts))
            .await
            .expect("the reconnect waited out the backoff instead of retrying at once")
            .unwrap();
        assert!(matches!(
            next_event(&mut events).await,
            SessionEvent::Established(_)
        ));
        handle.shutdown();
    }

    /// The listening side's half: its own resume ends the session it is
    /// holding, so its accept loop is free for the dialer's new connection
    /// instead of sitting out a keepalive timeout on a dead one. The close
    /// is the ordinary graceful one — the dialer sees the peer close.
    #[tokio::test]
    async fn a_resume_ends_a_listener_held_session_cleanly() {
        let mut a = Node::new("connector");
        let mut b = Node::new("listener");
        a.trust_peer(&b);
        b.trust_peer(&a);

        let listener = SessionListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let (handle, mut events) = supervise_outbound(
            addr,
            a.identity,
            a.certified,
            Arc::new(RwLock::new(a.trust)),
            slow_backoff_config(),
            ResumeWatch::never(),
        );

        let (b_local, opts) = (b.local(), SessionOptions::default());
        let server_session = listener.accept(&b_local, &opts).await.unwrap();
        let notifier = ResumeNotifier::new();
        let mut server_resumed = notifier.watch();
        let (server_events_tx, _server_events_rx) = mpsc::channel(16);
        let (_server_out_tx, mut server_out_rx) = outbound_channel();
        let (_server_shutdown_tx, mut server_shutdown_rx) = watch::channel(false);
        let server_task = tokio::spawn(async move {
            run_session(
                server_session,
                &server_events_tx,
                &mut server_out_rx,
                &mut server_shutdown_rx,
                &mut server_resumed,
                &KeepaliveConfig::default(),
            )
            .await
        });
        assert!(matches!(
            next_event(&mut events).await,
            SessionEvent::Established(_)
        ));

        notifier.notify();
        let reason = timeout(Duration::from_secs(5), server_task)
            .await
            .expect("the held session outlived the resume")
            .unwrap();
        assert_eq!(reason, DisconnectReason::SystemResumed);
        match next_event(&mut events).await {
            SessionEvent::Disconnected { reason, .. } => {
                assert_eq!(reason, DisconnectReason::PeerClosed);
            }
            other => panic!("expected Disconnected, got {other:?}"),
        }
        handle.shutdown();
    }

    /// Well under the peer's 15 s keepalive timeout, and generous enough
    /// for a loaded CI machine: the close must arrive in about
    /// [`SUSPEND_BUDGET`], not when the keepalive gives up.
    const PROMPTLY: Duration = Duration::from_secs(3);

    /// The dialing side suspending (feature/193): its session ends cleanly
    /// as `SystemSuspending`, a release queued on the same signal reaches
    /// the peer ahead of the close, the peer sees the close at once rather
    /// than a keepalive timeout — and the dialer does not redial until the
    /// resume, then does so at once.
    #[tokio::test]
    async fn a_suspend_ends_the_dialers_session_cleanly_and_holds_the_redial() {
        let mut a = Node::new("connector");
        let mut b = Node::new("listener");
        a.trust_peer(&b);
        b.trust_peer(&a);

        let listener = SessionListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let notifier = ResumeNotifier::new();
        let (handle, mut events) = supervise_outbound(
            addr,
            a.identity,
            a.certified,
            Arc::new(RwLock::new(a.trust)),
            fast_config(),
            notifier.watch(),
        );

        let (b_local, opts) = (b.local(), SessionOptions::default());
        let server_session = listener.accept(&b_local, &opts).await.unwrap();
        let (server_events_tx, mut server_events) = mpsc::channel(16);
        let (_server_out_tx, mut server_out_rx) = outbound_channel();
        let (_server_shutdown_tx, mut server_shutdown_rx) = watch::channel(false);
        let mut server_resumed = ResumeWatch::never();
        let server_task = tokio::spawn(async move {
            run_session(
                server_session,
                &server_events_tx,
                &mut server_out_rx,
                &mut server_shutdown_rx,
                &mut server_resumed,
                &KeepaliveConfig::default(),
            )
            .await
        });
        assert!(matches!(
            next_event(&mut events).await,
            SessionEvent::Established(_)
        ));

        // The suspend, and the release the application queues on it.
        let suspended_at = std::time::Instant::now();
        notifier.notify_suspend();
        handle
            .send(MessageType::ReleaseAllInput.wire(), vec![0; 8])
            .await
            .unwrap();

        let reason = timeout(PROMPTLY, server_task)
            .await
            .expect("the peer waited for its keepalive instead of seeing a close")
            .unwrap();
        assert_eq!(reason, DisconnectReason::PeerClosed);
        assert!(suspended_at.elapsed() < PROMPTLY);
        let released = server_events.try_recv();
        assert!(
            matches!(
                &released,
                Ok(SessionEvent::Frame(frame))
                    if frame.message_type == MessageType::ReleaseAllInput.wire()
            ),
            "the release did not reach the peer ahead of the close: {released:?}"
        );

        match next_event(&mut events).await {
            SessionEvent::Disconnected {
                reason, retry_in, ..
            } => {
                assert_eq!(reason, DisconnectReason::SystemSuspending);
                assert_eq!(retry_in, Some(SUSPEND_REDIAL_FALLBACK));
            }
            other => panic!("expected Disconnected, got {other:?}"),
        }

        // fast_config's backoff is 50 ms: a redial would arrive at once.
        assert!(
            timeout(Duration::from_secs(1), listener.accept(&b_local, &opts))
                .await
                .is_err(),
            "the dialer redialled while the system was suspending"
        );

        notifier.notify();
        let _second = timeout(Duration::from_secs(5), listener.accept(&b_local, &opts))
            .await
            .expect("the resume did not redial")
            .unwrap();
        assert!(matches!(
            next_event(&mut events).await,
            SessionEvent::Established(_)
        ));
        handle.shutdown();
    }

    /// The listening side suspending: the session it holds ends cleanly as
    /// `SystemSuspending`, its queued release reaching the dialer first, and
    /// the dialer sees the peer close at once.
    #[tokio::test]
    async fn a_suspend_ends_a_listener_held_session_cleanly_and_promptly() {
        let mut a = Node::new("connector");
        let mut b = Node::new("listener");
        a.trust_peer(&b);
        b.trust_peer(&a);

        let listener = SessionListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let (handle, mut events) = supervise_outbound(
            addr,
            a.identity,
            a.certified,
            Arc::new(RwLock::new(a.trust)),
            slow_backoff_config(),
            ResumeWatch::never(),
        );

        let (b_local, opts) = (b.local(), SessionOptions::default());
        let server_session = listener.accept(&b_local, &opts).await.unwrap();
        let notifier = ResumeNotifier::new();
        let mut server_resumed = notifier.watch();
        let (server_events_tx, _server_events_rx) = mpsc::channel(16);
        let (server_out_tx, mut server_out_rx) = outbound_channel();
        let (_server_shutdown_tx, mut server_shutdown_rx) = watch::channel(false);
        let server_task = tokio::spawn(async move {
            run_session(
                server_session,
                &server_events_tx,
                &mut server_out_rx,
                &mut server_shutdown_rx,
                &mut server_resumed,
                &KeepaliveConfig::default(),
            )
            .await
        });
        assert!(matches!(
            next_event(&mut events).await,
            SessionEvent::Established(_)
        ));

        let suspended_at = std::time::Instant::now();
        notifier.notify_suspend();
        server_out_tx
            .send(MessageType::ReleaseAllInput.wire(), vec![0; 8])
            .await
            .unwrap();
        let reason = timeout(PROMPTLY, server_task)
            .await
            .expect("the held session outlived the suspend")
            .unwrap();
        assert_eq!(reason, DisconnectReason::SystemSuspending);

        match next_event(&mut events).await {
            SessionEvent::Frame(frame) => {
                assert_eq!(frame.message_type, MessageType::ReleaseAllInput.wire());
            }
            other => panic!("expected the release ahead of the close, got {other:?}"),
        }
        match next_event(&mut events).await {
            SessionEvent::Disconnected { reason, .. } => {
                assert_eq!(reason, DisconnectReason::PeerClosed);
            }
            other => panic!("expected Disconnected, got {other:?}"),
        }
        assert!(
            suspended_at.elapsed() < PROMPTLY,
            "the dialer learned of the close only after {:?}",
            suspended_at.elapsed()
        );
        handle.shutdown();
    }

    /// A suspend landing inside `connect` abandons the attempt and holds
    /// the next one for the resume.
    #[tokio::test]
    async fn a_suspend_abandons_a_connect_attempt_and_waits_for_the_resume() {
        let a = Node::new("connector");
        let (addr, mut arrived) = silent_peer().await;
        let mut config = fast_config();
        config.session.establish_timeout = Duration::from_secs(30);
        let notifier = ResumeNotifier::new();
        let (handle, mut events) = supervise_outbound(
            addr,
            a.identity,
            a.certified,
            Arc::new(RwLock::new(a.trust)),
            config,
            notifier.watch(),
        );

        timeout(Duration::from_secs(5), arrived.recv())
            .await
            .expect("the first attempt never connected")
            .unwrap();
        notifier.notify_suspend();
        assert!(
            timeout(Duration::from_secs(1), arrived.recv())
                .await
                .is_err(),
            "the supervisor redialled while the system was suspending"
        );
        assert!(events.try_recv().is_err(), "abandoning is not a failure");
        notifier.notify();
        timeout(Duration::from_secs(5), arrived.recv())
            .await
            .expect("the resume did not redial")
            .unwrap();
        handle.shutdown();
    }

    /// A resume during a backoff wait retries at once *and* with a reset
    /// backoff: the next failure waits the floor delay again, not double.
    #[tokio::test]
    async fn a_resume_cuts_a_backoff_wait_short_and_resets_it() {
        let a = Node::new("connector");
        let notifier = ResumeNotifier::new();
        let (handle, mut events) = supervise_outbound(
            refused_addr(),
            a.identity,
            a.certified,
            Arc::new(RwLock::new(a.trust)),
            slow_backoff_config(),
            notifier.watch(),
        );

        let SessionEvent::ConnectFailed { retry_in, .. } = next_event_slowly(&mut events).await
        else {
            panic!("expected ConnectFailed");
        };
        assert_eq!(retry_in, Duration::from_secs(20));

        notifier.notify();
        let SessionEvent::ConnectFailed { retry_in, .. } = next_event_slowly(&mut events).await
        else {
            panic!("expected ConnectFailed");
        };
        // Not 40 s: the failure before the resume no longer counts.
        assert_eq!(retry_in, Duration::from_secs(20));
        handle.shutdown();
    }

    /// The other half of the wake delay: attempts that failed while the
    /// local wire was down. The probe seeing the link rise retries at once
    /// with a reset backoff.
    #[tokio::test]
    async fn the_local_link_coming_up_cuts_a_backoff_wait_short() {
        let a = Node::new("connector");
        let (probe_link, probe) = probed(LinkState::Down);
        drop(probe_link);
        let mut config = slow_backoff_config();
        config.session.link_probe = Some(probe.clone());
        let (handle, mut events) = supervise_outbound(
            refused_addr(),
            a.identity,
            a.certified,
            Arc::new(RwLock::new(a.trust)),
            config,
            ResumeWatch::never(),
        );

        let SessionEvent::ConnectFailed { retry_in, .. } = next_event_slowly(&mut events).await
        else {
            panic!("expected ConnectFailed");
        };
        assert_eq!(retry_in, Duration::from_secs(20));

        probe.set_answer(LinkState::Up);
        let SessionEvent::ConnectFailed { retry_in, .. } = next_event_slowly(&mut events).await
        else {
            panic!("expected ConnectFailed");
        };
        assert_eq!(retry_in, Duration::from_secs(20));
        handle.shutdown();
    }

    /// A peer that completes the TCP handshake and then says nothing, so a
    /// connect attempt hangs in TLS until the establishment timeout. Every
    /// accepted socket is held open, so nothing ends an attempt early.
    async fn silent_peer() -> (String, mpsc::Receiver<()>) {
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap().to_string();
        let (arrived_tx, arrived) = mpsc::channel(16);
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = socket.accept().await {
                held.push(stream);
                if arrived_tx.send(()).await.is_err() {
                    break;
                }
            }
        });
        (addr, arrived)
    }

    /// Review finding: a resume landing while the supervisor is *inside*
    /// `connect` — an attempt begun before the sleep — abandons that attempt
    /// and starts a fresh one at once, rather than letting it sit out its
    /// 30 s establishment timeout. Abandoning is silent: no failure event,
    /// because nothing failed.
    #[tokio::test]
    async fn a_resume_abandons_a_connect_attempt_in_flight() {
        let a = Node::new("connector");
        let (addr, mut arrived) = silent_peer().await;
        let mut config = slow_backoff_config();
        config.session.establish_timeout = Duration::from_secs(30);
        let notifier = ResumeNotifier::new();
        let (handle, mut events) = supervise_outbound(
            addr,
            a.identity,
            a.certified,
            Arc::new(RwLock::new(a.trust)),
            config,
            notifier.watch(),
        );

        timeout(Duration::from_secs(5), arrived.recv())
            .await
            .expect("the first attempt never connected")
            .unwrap();
        notifier.notify();
        timeout(Duration::from_secs(5), arrived.recv())
            .await
            .expect("the resume did not abandon the hanging attempt")
            .unwrap();
        assert!(events.try_recv().is_err(), "abandoning is not a failure");
        handle.shutdown();
    }

    /// Review finding, end to end: the link comes up *while* an attempt is
    /// hanging. That attempt times out, and the next must follow at once —
    /// the link was seen down before the attempt — not after the 20 s this
    /// configuration's backoff would otherwise wait.
    #[tokio::test]
    async fn the_link_rising_during_an_attempt_is_not_missed() {
        let a = Node::new("connector");
        let (addr, mut arrived) = silent_peer().await;
        let probe = Arc::new(FakeLinkStateProbe::answering(LinkState::Down));
        let mut config = slow_backoff_config();
        config.session.establish_timeout = Duration::from_secs(1);
        config.session.link_probe = Some(probe.clone());
        let (handle, mut events) = supervise_outbound(
            addr,
            a.identity,
            a.certified,
            Arc::new(RwLock::new(a.trust)),
            config,
            ResumeWatch::never(),
        );

        timeout(Duration::from_secs(5), arrived.recv())
            .await
            .expect("the first attempt never connected")
            .unwrap();
        probe.set_answer(LinkState::Up);
        let SessionEvent::ConnectFailed { .. } = next_event_slowly(&mut events).await else {
            panic!("expected ConnectFailed");
        };
        timeout(Duration::from_secs(5), arrived.recv())
            .await
            .expect("the rise during the attempt was missed; the full backoff followed")
            .unwrap();
        handle.shutdown();
    }
}
