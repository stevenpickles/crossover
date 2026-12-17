//! The service watchdog as a pure state machine (ADR 0011).
//!
//! The Windows service daemon (`crossover-svc`) must keep exactly one worker
//! (`crossover.exe run`) alive in the active user's console session: launch it
//! on logon, relaunch it with bounded backoff if it crashes, stop it on logoff,
//! and drain cleanly on service stop. All of that *decision-making* lives here,
//! free of Win32, so it is exhaustively unit-testable and runs on every CI OS.
//! The privileged glue in [`crate::service`] only translates real OS events
//! into [`WorkerSupervisor`] calls and executes the [`WorkerAction`]s it emits.
//!
//! Design notes that shape the state machine:
//! - **Session-gated, not exit-code-gated.** A worker is wanted only while a
//!   user is logged on to the console; logon/logoff drive launch/stop, per
//!   ADR 0011 ("session state, not just exit code, gates a relaunch").
//! - **A clean exit is intentional.** If the worker exits with success while
//!   the user stays logged on, the user quit it deliberately (e.g. ran
//!   `crossover` interactively); the supervisor goes quiescent rather than
//!   fighting them, and waits for the next logon.
//! - **A crash relaunches, but cannot spin.** Non-success exits relaunch after
//!   an exponential backoff capped at a maximum; a worker that ran healthily
//!   before crashing resets the backoff (mirrors the reconnect policy's intent).
//! - **A session that is logging off is gone, whatever a probe says.** The
//!   daemon learns the active session by probing for a user token, and a
//!   session in the middle of logging off can still answer that probe. Once
//!   the OS has said a session is logging off ([`SessionEvent::Logoff`]), the
//!   supervisor treats it as absent until the OS reports a logon to it, or a
//!   probe finds no session or a different one — so a worker the system ended
//!   at logoff or shutdown is not relaunched into a session that is being torn
//!   down (feature/187: a relaunch six seconds into a restart).
//! - **System shutdown stops supervision outright.** A shutdown is a stop with
//!   its own reason ([`StopReason::SystemShutdown`]): nothing is launched or
//!   relaunched from that point, and a worker still running is first given a
//!   short grace to exit on its own — it is releasing input as its session
//!   ends — before it is terminated. A logoff stop gets the same grace.
//! - **A worker that left for the end of its session is not quitting.** It
//!   exits with [`WorkerExit::SESSION_ENDED`], not success, because the end can
//!   still be cancelled after it has gone (another application holds the
//!   shutdown and the user clicks Cancel). It is handled like a system
//!   termination: wait out the settle window, then relaunch only if the
//!   session is still there, not departing, and the service is not stopping.

/// A Windows session identifier (as from `WTSGetActiveConsoleSessionId`).
pub type SessionId = u32;

/// Tuning for the watchdog's backoff and health thresholds.
#[derive(Debug, Clone, Copy)]
pub struct WorkerSupervisorConfig {
    /// Delay before the first relaunch after a crash.
    pub base_backoff_ms: u64,
    /// Ceiling the exponential backoff never exceeds.
    pub max_backoff_ms: u64,
    /// A worker that ran at least this long before crashing is treated as
    /// having been healthy, so the backoff streak resets.
    pub healthy_run_ms: u64,
    /// How long to wait before relaunching a worker the *system* terminated
    /// ([`WorkerExit::TerminatedBySystem`]). Windows ends a session's
    /// processes at logoff before the service hears the logoff itself; this
    /// is the window in which that notification lands and cancels the
    /// relaunch, instead of the relaunch landing in a session that is going
    /// away.
    pub system_termination_settle_ms: u64,
    /// How long, at system shutdown or logoff, a still-running worker is given
    /// to exit by itself before it is terminated. The worker is told its
    /// session is ending too, and uses the time to release held input on both
    /// machines; terminating it first would skip that. The wait ends as soon
    /// as the worker is gone. Bounded well inside the SCM's preshutdown
    /// timeout, so the service always reports its stop in time.
    pub session_end_exit_grace_ms: u64,
    /// How long after a session-end exit an ambiguous exit code is read as
    /// the session's teardown rather than a crash
    /// ([`WorkerSupervisor::classify_exit`]). Covers the settle window plus
    /// the 60 s a relaunched worker waits while its session logs off.
    pub session_end_exit_window_ms: u64,
}

impl Default for WorkerSupervisorConfig {
    fn default() -> Self {
        // Mirrors the reconnect policy's spirit: quick first retry, capped
        // spin rate, a stable run clears the penalty.
        Self {
            base_backoff_ms: 1_000,
            max_backoff_ms: 30_000,
            healthy_run_ms: 10_000,
            system_termination_settle_ms: 5_000,
            session_end_exit_grace_ms: 3_000,
            session_end_exit_window_ms: 70_000,
        }
    }
}

/// Why the driver is being told to stop the running worker. Carried on
/// [`WorkerAction::StopWorker`] purely for observability — it does not change
/// the state machine's behavior — so a supervision log can tell a
/// service-initiated stop apart from a session change without guessing from
/// timing (the 2026-08-19 silent-death incident: no exit code, no reason).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    /// The service itself is being stopped (`SERVICE_CONTROL_STOP`: `sc stop`,
    /// uninstall, an upgrade).
    ServiceStopping,
    /// The machine is shutting down or restarting
    /// (`SERVICE_CONTROL_PRESHUTDOWN` / `SERVICE_CONTROL_SHUTDOWN`). Unlike a
    /// service stop, the worker is first given
    /// [`WorkerSupervisorConfig::session_end_exit_grace_ms`] to exit on its own.
    SystemShutdown,
    /// No user is logged on to the console (logoff, or no console session).
    /// The worker gets the same exit grace as at shutdown: its session is
    /// ending, and it is releasing input.
    Logoff,
    /// The active console session changed while the worker was running in the
    /// previous one (fast user switch).
    SessionChanged,
}

/// A session lifecycle notification from the OS (`SERVICE_CONTROL_SESSIONCHANGE`
/// with `WTS_SESSION_LOGON` / `WTS_SESSION_LOGOFF`), naming the session it is
/// about. Other session-change kinds carry no lifecycle meaning here; the
/// daemon answers them by re-probing the active session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEvent {
    /// A user logged on to this session.
    Logon(SessionId),
    /// The user of this session is logging off (also part of every system
    /// shutdown and restart).
    Logoff(SessionId),
}

/// How the worker process ended, classified from its exit code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerExit {
    /// Exit code 0: the worker chose to stop.
    Clean,
    /// The system ended it (`DBG_TERMINATE_PROCESS`, `0x40010004`): at
    /// logoff Windows terminates the session's processes this way, before
    /// the service is told about the logoff. Neither a crash nor a choice,
    /// and not counted toward crash backoff — it was mislabelled a crash in
    /// the supervision log until the 2026-08-20 session found it.
    TerminatedBySystem,
    /// Exit code [`Self::SESSION_ENDED`]: the worker left because Windows told
    /// it its session was ending (`WM_ENDSESSION`), after releasing input.
    /// Not a quit — the end can still be cancelled — so it is treated like
    /// [`Self::TerminatedBySystem`]: settle, then relaunch if the session
    /// survived.
    SessionEnded,
    /// Anything else: a crash, relaunched after backoff.
    Crashed,
}

impl WorkerExit {
    /// `DBG_TERMINATE_PROCESS`, the code Windows gives processes it ends at
    /// session teardown.
    pub const DBG_TERMINATE_PROCESS: u32 = 0x4001_0004;

    /// The code the worker exits with when it leaves for the end of its
    /// Windows session (`crossover run`, feature/187). 75 is `EX_TEMPFAIL`
    /// from `sysexits.h` — "try again later" — which is exactly the meaning:
    /// relaunch if the session turns out to continue. Nothing else in the
    /// worker exits with it (an error exits 1).
    pub const SESSION_ENDED: u32 = 75;

    /// `STATUS_CONTROL_C_EXIT`: how a console process ended by a console
    /// control event (Ctrl-C, or its console closing) exits by default.
    pub const CONTROL_C_EXIT: u32 = 0xC000_013A;

    /// `STATUS_DLL_INIT_FAILED`: the process could not start, as when its
    /// session is already being torn down (or is out of desktop heap).
    pub const DLL_INIT_FAILED: u32 = 0xC000_0142;

    /// Classify a process exit code on its own, without the context
    /// [`WorkerSupervisor::classify_exit`] adds.
    #[must_use]
    pub fn from_code(code: u32) -> Self {
        match code {
            0 => Self::Clean,
            Self::DBG_TERMINATE_PROCESS => Self::TerminatedBySystem,
            Self::SESSION_ENDED => Self::SessionEnded,
            _ => Self::Crashed,
        }
    }
}

/// What the driver should do next. Exactly one action per [`WorkerSupervisor::poll`];
/// the driver executes it, which produces the next event (or waits until
/// [`WorkerSupervisor::wake_deadline`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerAction {
    /// Launch the worker in this session now. The supervisor already considers
    /// it running as of the `now_ms` passed to `poll`; if the launch fails, the
    /// driver must call [`WorkerSupervisor::note_launch_failed`].
    Launch(SessionId),
    /// Terminate the running worker, for the carried [`StopReason`]. The
    /// driver reports the resulting exit via [`WorkerSupervisor::note_worker_exited`].
    StopWorker(StopReason),
    /// Nothing to do now. If [`WorkerSupervisor::wake_deadline`] is `Some`, call
    /// `poll` again at that time (a pending backoff relaunch).
    Idle,
    /// Terminal: a stop was requested and no worker is running. The daemon may
    /// report `SERVICE_STOPPED` and exit.
    Stopped,
}

/// What the single supervised worker is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Worker {
    /// No worker; launch as soon as a session is present.
    Idle,
    /// Running in `session` since `since_ms`.
    Running { session: SessionId, since_ms: u64 },
    /// Crashed; do not relaunch before `resume_at_ms`.
    Backoff { resume_at_ms: u64 },
    /// Exited cleanly while logged on — treated as an intentional quit. Do not
    /// relaunch until the next logon.
    Quiescent,
}

/// Decides when to launch, stop, and relaunch the worker (ADR 0011). Pure: it
/// touches no OS API and takes the current time as a parameter, so every
/// transition is deterministic and testable.
#[derive(Debug, Clone)]
pub struct WorkerSupervisor {
    config: WorkerSupervisorConfig,
    active_session: Option<SessionId>,
    worker: Worker,
    consecutive_crashes: u32,
    /// `Some` once a stop was requested, carrying why. Terminal.
    stopping: Option<StopReason>,
    /// The session the OS last said is logging off, until it reports a logon
    /// to it or a probe finds no session or a different one. A probe that
    /// still finds a user token in this session is not believed (see the
    /// module docs). A single slot: a probe moving off the session clears it,
    /// so a dropped logon notification cannot strand it. But in a multi-user
    /// shutdown a second user's logoff overwrites the first user's mark, and
    /// a probe still answering for the first session is then believed again.
    /// That gap is bounded — it lasts until the probe moves off, the logoff
    /// completes, or preshutdown stops supervision — and it existed before
    /// the mark did.
    departing_session: Option<SessionId>,
    /// Set when `poll` emitted [`WorkerAction::StopWorker`] for a reason other
    /// than a service stop (logoff, or a session switch). The exit that follows
    /// is then neither a crash nor an intentional quit — it is a stop *we*
    /// asked for — so it returns the worker to `Idle`, ready to relaunch.
    stop_worker_pending: bool,
    /// When the first of the current run of session-end exits happened; see
    /// [`Self::classify_exit`].
    session_end_since_ms: Option<u64>,
}

impl WorkerSupervisor {
    /// A supervisor with no active session and no worker.
    #[must_use]
    pub fn new(config: WorkerSupervisorConfig) -> Self {
        Self {
            config,
            active_session: None,
            worker: Worker::Idle,
            consecutive_crashes: 0,
            stopping: None,
            departing_session: None,
            stop_worker_pending: false,
            session_end_since_ms: None,
        }
    }

    /// Record the active console session: `Some(id)` on logon or a console
    /// connect, `None` on logoff or disconnect. A change to a *new* session
    /// clears any backoff/quiescence so the next `poll` launches afresh.
    ///
    /// `session` is what the caller probed. A session the OS has said is
    /// logging off ([`SessionEvent::Logoff`]) is recorded as no session while
    /// the probe keeps answering for it; a probe that finds no session, or a
    /// different one, ends that mark — the departing session is gone, and if
    /// its id is ever reused, it is a new logon.
    pub fn note_active_session(&mut self, session: Option<SessionId>) {
        let session = if session.is_some() && session == self.departing_session {
            None
        } else {
            self.departing_session = None;
            session
        };
        self.set_active_session(session);
    }

    /// Record the effective active session (already filtered for a departing
    /// one).
    fn set_active_session(&mut self, session: Option<SessionId>) {
        if session == self.active_session {
            return;
        }
        self.active_session = session;
        // A new session is a fresh context: forget the previous run's penalty
        // and any "user quit it" quiescence so a worker is launched for it.
        self.consecutive_crashes = 0;
        self.session_end_since_ms = None;
        if matches!(self.worker, Worker::Backoff { .. } | Worker::Quiescent) {
            self.worker = Worker::Idle;
        }
        // A `Running` worker in the old session is left for `poll` to stop
        // (it detects the session mismatch), keeping the stop path in one place.
    }

    /// Record a session lifecycle notification. A logoff marks the session as
    /// departing — absent from now on, even to a probe that still answers for
    /// it — and a logon to it ends that. Call before re-probing the active
    /// session for the same notification.
    pub fn note_session_event(&mut self, event: SessionEvent) {
        match event {
            SessionEvent::Logoff(session) => {
                self.departing_session = Some(session);
                if self.active_session == Some(session) {
                    self.set_active_session(None);
                }
            }
            SessionEvent::Logon(session) => {
                if self.departing_session == Some(session) {
                    self.departing_session = None;
                }
            }
        }
    }

    /// Classify a worker's exit code in context. Two codes Windows gives a
    /// process it ends, or will not let start, as a session is torn down
    /// ([`WorkerExit::CONTROL_C_EXIT`], [`WorkerExit::DLL_INIT_FAILED`]) also
    /// have ordinary causes, so on their own they are crashes. Only within
    /// [`WorkerSupervisorConfig::session_end_exit_window_ms`] of a session-end
    /// exit are they read as the system ending the relaunched worker too. The
    /// window runs from the first such exit, and these codes do not extend
    /// it, so a persistent failure falls back to crash backoff.
    #[must_use]
    pub fn classify_exit(&self, code: u32, now_ms: u64) -> WorkerExit {
        match code {
            WorkerExit::CONTROL_C_EXIT | WorkerExit::DLL_INIT_FAILED
                if self.in_session_end_window(now_ms) =>
            {
                WorkerExit::TerminatedBySystem
            }
            _ => WorkerExit::from_code(code),
        }
    }

    /// Whether a session-end exit happened recently enough that the session
    /// may still be going away.
    fn in_session_end_window(&self, now_ms: u64) -> bool {
        self.session_end_since_ms.is_some_and(|since_ms| {
            now_ms.saturating_sub(since_ms) <= self.config.session_end_exit_window_ms
        })
    }

    /// Record that the worker process exited, and how. Ignored unless a
    /// worker was considered running.
    pub fn note_worker_exited(&mut self, exit: WorkerExit, now_ms: u64) {
        // During a stop, an exit just clears the worker; `poll` drives the
        // terminal transition, and backoff is irrelevant.
        if self.stopping.is_some() {
            self.worker = Worker::Idle;
            return;
        }
        // A stop we initiated (logoff / session switch) is neither crash nor
        // quit: return to Idle so `poll` can relaunch per the current session.
        if self.stop_worker_pending {
            self.stop_worker_pending = false;
            self.worker = Worker::Idle;
            return;
        }
        let Worker::Running { since_ms, .. } = self.worker else {
            return;
        };
        match exit {
            WorkerExit::Clean => {
                self.consecutive_crashes = 0;
                self.session_end_since_ms = None;
                self.worker = Worker::Quiescent;
                return;
            }
            // Not a crash, and no penalty: wait out the settle window, in
            // which the logoff or shutdown that usually caused this arrives
            // and leaves no session to launch into (or stops the service).
            // If none comes — a cancelled shutdown — relaunch.
            //
            // The relaunch can still land in a session that is going away
            // (ADR 0011's 2026-12-02 addendum): an ordinary restart has
            // taken 9 s to send its logoff notice, and another application
            // can hold a shutdown for any length of time; neither can be
            // told from a cancelled one here. What keeps it harmless is the
            // worker: `crossover run` waits, with no window and no network,
            // while its own session reports logging off, for at most 60 s.
            // Past that cap it starts, and the limitation accepted in
            // feature/187 applies again: it answers end-of-session itself,
            // the peer releases on disconnect, and the logoff or preshutdown
            // stops it. Never relaunching would be the worse bug: no worker
            // at all after a cancelled shutdown.
            WorkerExit::TerminatedBySystem | WorkerExit::SessionEnded => {
                if !self.in_session_end_window(now_ms) {
                    self.session_end_since_ms = Some(now_ms);
                }
                self.worker = Worker::Backoff {
                    resume_at_ms: now_ms.saturating_add(self.config.system_termination_settle_ms),
                };
                return;
            }
            WorkerExit::Crashed => self.session_end_since_ms = None,
        }
        let ran_ms = now_ms.saturating_sub(since_ms);
        self.consecutive_crashes = if ran_ms >= self.config.healthy_run_ms {
            1
        } else {
            self.consecutive_crashes.saturating_add(1)
        };
        self.worker = Worker::Backoff {
            resume_at_ms: now_ms.saturating_add(self.backoff_ms()),
        };
    }

    /// Record that launching the worker failed. Treated as a crash so the same
    /// bounded backoff applies rather than a tight relaunch loop.
    pub fn note_launch_failed(&mut self, now_ms: u64) {
        if self.stopping.is_some() {
            self.worker = Worker::Idle;
            return;
        }
        self.consecutive_crashes = self.consecutive_crashes.saturating_add(1);
        self.worker = Worker::Backoff {
            resume_at_ms: now_ms.saturating_add(self.backoff_ms()),
        };
    }

    /// Ask the service to shut down: the next `poll` stops any worker and then
    /// reports [`WorkerAction::Stopped`].
    pub fn request_stop(&mut self) {
        // A system shutdown already under way keeps its reason: it is the
        // more specific one, and it governs how the worker is stopped.
        if self.stopping.is_none() {
            self.stopping = Some(StopReason::ServiceStopping);
        }
    }

    /// The machine is shutting down or restarting: stop supervising. Nothing
    /// is launched or relaunched from here on; the next `poll` stops a running
    /// worker with [`StopReason::SystemShutdown`] and then reports
    /// [`WorkerAction::Stopped`]. Overrides an earlier plain stop request.
    pub fn request_system_shutdown(&mut self) {
        self.stopping = Some(StopReason::SystemShutdown);
    }

    /// How long the driver should wait for the worker to exit by itself
    /// before terminating it, when stopping it for `reason`. Zero means
    /// terminate at once.
    #[must_use]
    pub fn exit_grace_ms(&self, reason: StopReason) -> u64 {
        match reason {
            StopReason::SystemShutdown | StopReason::Logoff => {
                self.config.session_end_exit_grace_ms
            }
            StopReason::ServiceStopping | StopReason::SessionChanged => 0,
        }
    }

    /// The single action to perform now, advancing internal state for launches.
    pub fn poll(&mut self, now_ms: u64) -> WorkerAction {
        if let Some(reason) = self.stopping {
            return if matches!(self.worker, Worker::Running { .. }) {
                WorkerAction::StopWorker(reason)
            } else {
                WorkerAction::Stopped
            };
        }

        let Some(session) = self.active_session else {
            // No user logged on: ensure nothing is running.
            return if matches!(self.worker, Worker::Running { .. }) {
                self.stop_worker_pending = true;
                WorkerAction::StopWorker(StopReason::Logoff)
            } else {
                WorkerAction::Idle
            };
        };

        match self.worker {
            Worker::Running {
                session: running_session,
                ..
            } if running_session == session => WorkerAction::Idle,
            // A worker running in a stale session (the active session changed
            // under it) must be stopped before relaunching in the new one.
            Worker::Running { .. } => {
                self.stop_worker_pending = true;
                WorkerAction::StopWorker(StopReason::SessionChanged)
            }
            Worker::Idle => {
                self.worker = Worker::Running {
                    session,
                    since_ms: now_ms,
                };
                WorkerAction::Launch(session)
            }
            // Also the end of a session-end exit's settle window, which can
            // relaunch into a session still going away; the worker waits that
            // out itself, as noted in `note_worker_exited`.
            Worker::Backoff { resume_at_ms } => {
                if now_ms >= resume_at_ms {
                    self.worker = Worker::Running {
                        session,
                        since_ms: now_ms,
                    };
                    WorkerAction::Launch(session)
                } else {
                    WorkerAction::Idle
                }
            }
            // Intentional quit: wait for the next logon (a session change
            // clears this), not for a timer.
            Worker::Quiescent => WorkerAction::Idle,
        }
    }

    /// When the driver should next call [`Self::poll`] absent any OS event: the
    /// pending backoff relaunch time, if one is due. `None` means "wait for the
    /// next event".
    #[must_use]
    pub fn wake_deadline(&self) -> Option<u64> {
        if self.stopping.is_some() || self.active_session.is_none() {
            return None;
        }
        match self.worker {
            Worker::Backoff { resume_at_ms } => Some(resume_at_ms),
            _ => None,
        }
    }

    /// Current exponential backoff for the crash streak, capped.
    fn backoff_ms(&self) -> u64 {
        let steps = self.consecutive_crashes.saturating_sub(1).min(20);
        let scaled = self.config.base_backoff_ms.saturating_mul(1_u64 << steps);
        scaled.min(self.config.max_backoff_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        SessionEvent, SessionId, StopReason, WorkerAction, WorkerExit, WorkerSupervisor,
        WorkerSupervisorConfig,
    };

    const SESSION: SessionId = 1;
    const OTHER_SESSION: SessionId = 2;

    fn config() -> WorkerSupervisorConfig {
        WorkerSupervisorConfig {
            base_backoff_ms: 1_000,
            max_backoff_ms: 8_000,
            healthy_run_ms: 10_000,
            system_termination_settle_ms: 3_000,
            session_end_exit_grace_ms: 2_000,
            session_end_exit_window_ms: 20_000,
        }
    }

    #[test]
    fn no_session_means_no_worker() {
        let mut sup = WorkerSupervisor::new(config());
        assert_eq!(sup.poll(0), WorkerAction::Idle);
        assert_eq!(sup.wake_deadline(), None);
    }

    #[test]
    fn logon_launches_then_stays_idle_while_running() {
        let mut sup = WorkerSupervisor::new(config());
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.poll(0), WorkerAction::Launch(SESSION));
        // Already running in the same session: nothing more to do.
        assert_eq!(sup.poll(5), WorkerAction::Idle);
        assert_eq!(sup.poll(10), WorkerAction::Idle);
    }

    #[test]
    fn crash_relaunches_after_backoff() {
        let mut sup = WorkerSupervisor::new(config());
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.poll(0), WorkerAction::Launch(SESSION));

        // Crash after a short run -> first backoff = base (1_000).
        sup.note_worker_exited(WorkerExit::Crashed, 500);
        assert_eq!(sup.wake_deadline(), Some(1_500));
        assert_eq!(sup.poll(1_000), WorkerAction::Idle); // too early
        assert_eq!(sup.poll(1_500), WorkerAction::Launch(SESSION)); // due
    }

    #[test]
    fn repeated_crashes_back_off_exponentially_and_cap() {
        let mut sup = WorkerSupervisor::new(config());
        sup.note_active_session(Some(SESSION));

        let mut now = 0;
        let expected = [1_000_u64, 2_000, 4_000, 8_000, 8_000]; // capped at max 8_000
        for delay in expected {
            assert_eq!(sup.poll(now), WorkerAction::Launch(SESSION));
            // Crash immediately (unhealthy run) so the streak escalates.
            sup.note_worker_exited(WorkerExit::Crashed, now);
            assert_eq!(sup.wake_deadline(), Some(now + delay));
            now += delay;
        }
    }

    #[test]
    fn a_healthy_run_resets_the_backoff() {
        let mut sup = WorkerSupervisor::new(config());
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.poll(0), WorkerAction::Launch(SESSION));

        // Two quick crashes escalate to a 2_000 backoff...
        sup.note_worker_exited(WorkerExit::Crashed, 100);
        assert_eq!(sup.wake_deadline(), Some(1_100));
        assert_eq!(sup.poll(1_100), WorkerAction::Launch(SESSION));
        sup.note_worker_exited(WorkerExit::Crashed, 1_200);
        assert_eq!(sup.wake_deadline(), Some(3_200)); // base * 2

        // ...then a launch that runs past the healthy threshold before crashing
        // resets the streak, so the next backoff is base again.
        assert_eq!(sup.poll(3_200), WorkerAction::Launch(SESSION));
        sup.note_worker_exited(WorkerExit::Crashed, 3_200 + 10_000);
        assert_eq!(sup.wake_deadline(), Some(3_200 + 10_000 + 1_000));
    }

    #[test]
    fn clean_exit_goes_quiescent_until_next_logon() {
        let mut sup = WorkerSupervisor::new(config());
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.poll(0), WorkerAction::Launch(SESSION));

        // User quit it deliberately: do not relaunch, and no timer is pending.
        sup.note_worker_exited(WorkerExit::Clean, 5_000);
        assert_eq!(sup.poll(6_000), WorkerAction::Idle);
        assert_eq!(sup.wake_deadline(), None);

        // A fresh logon (new session) relaunches.
        sup.note_active_session(Some(OTHER_SESSION));
        assert_eq!(sup.poll(7_000), WorkerAction::Launch(OTHER_SESSION));
    }

    #[test]
    fn logoff_stops_the_worker_and_next_logon_relaunches() {
        let mut sup = WorkerSupervisor::new(config());
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.poll(0), WorkerAction::Launch(SESSION));

        // Logoff: stop the running worker.
        sup.note_active_session(None);
        assert_eq!(
            sup.poll(1_000),
            WorkerAction::StopWorker(StopReason::Logoff)
        );
        sup.note_worker_exited(WorkerExit::Clean, 1_000);
        assert_eq!(sup.poll(1_100), WorkerAction::Idle);

        // Next logon relaunches.
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.poll(2_000), WorkerAction::Launch(SESSION));
    }

    #[test]
    fn active_session_change_restarts_in_the_new_session() {
        let mut sup = WorkerSupervisor::new(config());
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.poll(0), WorkerAction::Launch(SESSION));

        // Fast user switch: the console is now a different session.
        sup.note_active_session(Some(OTHER_SESSION));
        assert_eq!(
            sup.poll(1_000),
            WorkerAction::StopWorker(StopReason::SessionChanged)
        );
        sup.note_worker_exited(WorkerExit::Clean, 1_000);
        assert_eq!(sup.poll(1_100), WorkerAction::Launch(OTHER_SESSION));
    }

    #[test]
    fn launch_failure_backs_off_like_a_crash() {
        let mut sup = WorkerSupervisor::new(config());
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.poll(0), WorkerAction::Launch(SESSION));

        // CreateProcessAsUser failed: back off rather than spin.
        sup.note_launch_failed(200);
        assert_eq!(sup.wake_deadline(), Some(1_200));
        assert_eq!(sup.poll(500), WorkerAction::Idle);
        assert_eq!(sup.poll(1_200), WorkerAction::Launch(SESSION));
    }

    #[test]
    fn stop_while_running_stops_then_reports_stopped() {
        let mut sup = WorkerSupervisor::new(config());
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.poll(0), WorkerAction::Launch(SESSION));

        sup.request_stop();
        assert_eq!(
            sup.poll(1_000),
            WorkerAction::StopWorker(StopReason::ServiceStopping)
        );
        sup.note_worker_exited(WorkerExit::Clean, 1_000);
        assert_eq!(sup.poll(1_100), WorkerAction::Stopped);
    }

    #[test]
    fn stop_while_idle_reports_stopped_immediately() {
        let mut sup = WorkerSupervisor::new(config());
        sup.note_active_session(Some(SESSION));
        // Never polled a launch; stop should be immediate.
        sup.request_stop();
        assert_eq!(sup.poll(0), WorkerAction::Stopped);
    }

    #[test]
    fn stop_during_backoff_reports_stopped_without_waiting() {
        let mut sup = WorkerSupervisor::new(config());
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.poll(0), WorkerAction::Launch(SESSION));
        sup.note_worker_exited(WorkerExit::Crashed, 100); // now backing off
        sup.request_stop();
        assert_eq!(sup.poll(200), WorkerAction::Stopped);
        assert_eq!(sup.wake_deadline(), None);
    }

    #[test]
    fn exit_codes_are_classified_by_what_ended_the_worker() {
        assert_eq!(WorkerExit::from_code(0), WorkerExit::Clean);
        assert_eq!(
            WorkerExit::from_code(0x4001_0004),
            WorkerExit::TerminatedBySystem
        );
        assert_eq!(WorkerExit::from_code(75), WorkerExit::SessionEnded);
        assert_eq!(WorkerExit::from_code(1), WorkerExit::Crashed);
        assert_eq!(WorkerExit::from_code(0xC000_0005), WorkerExit::Crashed);
    }

    /// The Phase 7 follow-up: at logoff Windows terminates the worker
    /// before the service hears the logoff. That exit is not a crash, and
    /// the logoff arriving inside the settle window means nothing is
    /// relaunched into a session that is going away.
    #[test]
    fn a_system_termination_followed_by_logoff_relaunches_nothing() {
        let mut sup = WorkerSupervisor::new(config());
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.poll(0), WorkerAction::Launch(SESSION));

        sup.note_worker_exited(WorkerExit::TerminatedBySystem, 60_000);
        // Not relaunched straight away, while the logoff is still in flight.
        assert_eq!(sup.poll(60_000), WorkerAction::Idle);
        assert_eq!(sup.wake_deadline(), Some(63_000));

        sup.note_active_session(None);
        assert_eq!(sup.poll(63_000), WorkerAction::Idle);
        assert_eq!(sup.poll(120_000), WorkerAction::Idle);
    }

    /// If no logoff follows, the worker comes back after the settle window —
    /// and a system termination costs no crash backoff.
    #[test]
    fn a_system_termination_without_logoff_relaunches_after_the_settle_window() {
        let mut sup = WorkerSupervisor::new(config());
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.poll(0), WorkerAction::Launch(SESSION));

        sup.note_worker_exited(WorkerExit::TerminatedBySystem, 100);
        assert_eq!(sup.poll(2_000), WorkerAction::Idle);
        assert_eq!(sup.poll(3_100), WorkerAction::Launch(SESSION));

        // A real crash straight after still starts at the base backoff: the
        // system termination did not count toward the streak.
        sup.note_worker_exited(WorkerExit::Crashed, 3_200);
        assert_eq!(sup.wake_deadline(), Some(4_200));
    }

    /// The feature/187 restart: Windows ends the worker as the session logs
    /// off for the restart, and a probe still finds the user's token past
    /// the settle window. The logoff notification wins over the probe, so
    /// nothing is relaunched into the departing session.
    #[test]
    fn a_logoff_notification_outweighs_a_probe_that_still_finds_the_user() {
        let mut sup = WorkerSupervisor::new(config());
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.poll(0), WorkerAction::Launch(SESSION));

        sup.note_worker_exited(WorkerExit::TerminatedBySystem, 60_000);
        sup.note_session_event(SessionEvent::Logoff(SESSION));
        // The daemon re-probes after every notification; mid-logoff the
        // token query can still succeed.
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.wake_deadline(), None);
        assert_eq!(sup.poll(63_000), WorkerAction::Idle);
        assert_eq!(sup.poll(120_000), WorkerAction::Idle);
    }

    /// A logoff notification while the worker is still running stops it,
    /// exactly as a probe finding no user would.
    #[test]
    fn a_logoff_notification_stops_a_running_worker() {
        let mut sup = WorkerSupervisor::new(config());
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.poll(0), WorkerAction::Launch(SESSION));

        sup.note_session_event(SessionEvent::Logoff(SESSION));
        assert_eq!(
            sup.poll(1_000),
            WorkerAction::StopWorker(StopReason::Logoff)
        );
        sup.note_worker_exited(WorkerExit::Clean, 1_000);
        assert_eq!(sup.poll(1_100), WorkerAction::Idle);
    }

    /// The departing mark lasts only until the OS reports a logon to that
    /// session, and a logoff of another session leaves this one alone.
    #[test]
    fn a_logon_after_a_logoff_launches_again() {
        let mut sup = WorkerSupervisor::new(config());
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.poll(0), WorkerAction::Launch(SESSION));
        sup.note_session_event(SessionEvent::Logoff(SESSION));
        assert_eq!(sup.poll(100), WorkerAction::StopWorker(StopReason::Logoff));
        sup.note_worker_exited(WorkerExit::Clean, 100);

        // The same session id reused for the next logon.
        sup.note_session_event(SessionEvent::Logon(SESSION));
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.poll(2_000), WorkerAction::Launch(SESSION));

        sup.note_session_event(SessionEvent::Logoff(OTHER_SESSION));
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.poll(3_000), WorkerAction::Idle);
    }

    /// The usual case after a logoff — the next logon gets a new session id —
    /// launches whether or not its logon notification was seen.
    #[test]
    fn a_new_session_after_a_logoff_is_not_masked() {
        let mut sup = WorkerSupervisor::new(config());
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.poll(0), WorkerAction::Launch(SESSION));
        sup.note_session_event(SessionEvent::Logoff(SESSION));
        let _ = sup.poll(100);
        sup.note_worker_exited(WorkerExit::Clean, 100);

        sup.note_active_session(Some(OTHER_SESSION));
        assert_eq!(sup.poll(1_000), WorkerAction::Launch(OTHER_SESSION));
    }

    #[test]
    fn system_shutdown_stops_the_worker_with_its_own_reason_and_grace() {
        let mut sup = WorkerSupervisor::new(config());
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.poll(0), WorkerAction::Launch(SESSION));

        sup.request_system_shutdown();
        assert_eq!(
            sup.poll(1_000),
            WorkerAction::StopWorker(StopReason::SystemShutdown)
        );
        assert_eq!(sup.exit_grace_ms(StopReason::SystemShutdown), 2_000);
        sup.note_worker_exited(WorkerExit::Clean, 1_500);
        assert_eq!(sup.poll(1_600), WorkerAction::Stopped);
    }

    /// A shutdown or logoff waits for the worker, which is releasing input
    /// as its session ends; a service stop or session switch terminates it at
    /// once, as before.
    #[test]
    fn only_a_session_end_gives_the_worker_time_to_exit() {
        let sup = WorkerSupervisor::new(config());
        assert_eq!(sup.exit_grace_ms(StopReason::Logoff), 2_000);
        assert_eq!(sup.exit_grace_ms(StopReason::ServiceStopping), 0);
        assert_eq!(sup.exit_grace_ms(StopReason::SessionChanged), 0);
    }

    /// The feature/187 restart from the service's side: once a shutdown is
    /// under way, a worker the system ended is never relaunched — not after
    /// the settle window, not after any backoff.
    #[test]
    fn nothing_is_relaunched_once_a_system_shutdown_is_under_way() {
        let mut sup = WorkerSupervisor::new(config());
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.poll(0), WorkerAction::Launch(SESSION));

        sup.note_worker_exited(WorkerExit::TerminatedBySystem, 10_000);
        sup.request_system_shutdown();
        assert_eq!(sup.wake_deadline(), None);
        assert_eq!(sup.poll(20_000), WorkerAction::Stopped);
    }

    /// A shutdown arriving after a plain stop request upgrades the reason (it
    /// decides how the worker is stopped); a plain stop after a shutdown does
    /// not downgrade it.
    #[test]
    fn a_system_shutdown_outranks_a_plain_stop() {
        let mut sup = WorkerSupervisor::new(config());
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.poll(0), WorkerAction::Launch(SESSION));

        sup.request_stop();
        sup.request_system_shutdown();
        sup.request_stop();
        assert_eq!(
            sup.poll(100),
            WorkerAction::StopWorker(StopReason::SystemShutdown)
        );
    }

    /// The worker left for the end of its session and the machine is going
    /// down: nothing is relaunched, whenever the shutdown notice lands inside
    /// the settle window.
    #[test]
    fn a_session_ended_exit_followed_by_shutdown_relaunches_nothing() {
        let mut sup = WorkerSupervisor::new(config());
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.poll(0), WorkerAction::Launch(SESSION));

        sup.note_worker_exited(WorkerExit::SessionEnded, 60_000);
        assert_eq!(sup.poll(60_000), WorkerAction::Idle);
        sup.request_system_shutdown();
        assert_eq!(sup.wake_deadline(), None);
        assert_eq!(sup.poll(63_000), WorkerAction::Stopped);
    }

    /// The worker left for the end of its session and the session logs off:
    /// nothing is relaunched, even while a probe still finds the user.
    #[test]
    fn a_session_ended_exit_followed_by_logoff_relaunches_nothing() {
        let mut sup = WorkerSupervisor::new(config());
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.poll(0), WorkerAction::Launch(SESSION));

        sup.note_worker_exited(WorkerExit::SessionEnded, 60_000);
        sup.note_session_event(SessionEvent::Logoff(SESSION));
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.wake_deadline(), None);
        assert_eq!(sup.poll(63_000), WorkerAction::Idle);
        assert_eq!(sup.poll(120_000), WorkerAction::Idle);
    }

    /// The review's blocking case: the worker left for a shutdown that was
    /// then cancelled (another application held it, the user clicked
    /// Cancel). No logoff or shutdown notice follows and the session lives
    /// on, so the worker comes back after the settle window — not, as a clean
    /// exit would, only at the next logon. No crash penalty either.
    #[test]
    fn a_session_ended_exit_in_a_surviving_session_relaunches_after_the_settle_window() {
        let mut sup = WorkerSupervisor::new(config());
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.poll(0), WorkerAction::Launch(SESSION));

        sup.note_worker_exited(WorkerExit::SessionEnded, 60_000);
        assert_eq!(sup.poll(61_000), WorkerAction::Idle);
        assert_eq!(sup.wake_deadline(), Some(63_000));
        // A lock/unlock re-probes the same session; it changes nothing.
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.poll(63_000), WorkerAction::Launch(SESSION));

        sup.note_worker_exited(WorkerExit::Crashed, 63_100);
        assert_eq!(sup.wake_deadline(), Some(64_100));
    }

    /// The 2026-12-02 restart on machine B: the logoff notice came 9 s after
    /// the exit, past the settle window. One relaunch (which the worker
    /// itself sits out), and nothing after the notice.
    #[test]
    fn a_restart_outlasting_the_settle_window_relaunches_once_then_stops() {
        let mut sup = WorkerSupervisor::new(WorkerSupervisorConfig::default());
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.poll(0), WorkerAction::Launch(SESSION));

        sup.note_worker_exited(WorkerExit::TerminatedBySystem, 60_000);
        assert_eq!(sup.poll(65_000), WorkerAction::Launch(SESSION));
        sup.note_worker_exited(WorkerExit::TerminatedBySystem, 67_500);
        sup.note_session_event(SessionEvent::Logoff(SESSION));
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.poll(80_000), WorkerAction::Idle);
        sup.request_system_shutdown();
        assert_eq!(sup.poll(80_100), WorkerAction::Stopped);
    }

    /// The codes a relaunched worker may die with as its session is torn down
    /// are not crashes there: no crash penalty, and the settle window again.
    #[test]
    fn teardown_codes_soon_after_a_session_end_are_not_crashes() {
        for code in [0xC000_013A, 0xC000_0142] {
            let mut sup = WorkerSupervisor::new(config());
            sup.note_active_session(Some(SESSION));
            assert_eq!(sup.poll(0), WorkerAction::Launch(SESSION));
            sup.note_worker_exited(WorkerExit::SessionEnded, 60_000);
            assert_eq!(sup.poll(63_000), WorkerAction::Launch(SESSION));

            // Any other code is still a crash, even here.
            assert_eq!(sup.classify_exit(0xC000_0005, 64_000), WorkerExit::Crashed);
            assert_eq!(sup.classify_exit(1, 64_000), WorkerExit::Crashed);
            let exit = sup.classify_exit(code, 64_000);
            assert_eq!(exit, WorkerExit::TerminatedBySystem);
            sup.note_worker_exited(exit, 64_000);
            assert_eq!(sup.wake_deadline(), Some(67_000));
        }
    }

    /// Outside that context they are crashes, and a worker that keeps dying
    /// with one cannot hold the window open and dodge the crash backoff.
    #[test]
    fn teardown_codes_are_crashes_outside_the_session_end_window() {
        let mut sup = WorkerSupervisor::new(config());
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.poll(0), WorkerAction::Launch(SESSION));
        assert_eq!(sup.classify_exit(0xC000_0142, 10), WorkerExit::Crashed);

        sup.note_worker_exited(WorkerExit::SessionEnded, 60_000);
        let mut now = 63_000;
        while now <= 80_000 {
            assert_eq!(sup.poll(now), WorkerAction::Launch(SESSION));
            let exit = sup.classify_exit(0xC000_0142, now);
            assert_eq!(exit, WorkerExit::TerminatedBySystem);
            sup.note_worker_exited(exit, now);
            now += 3_000;
        }
        assert_eq!(sup.poll(now), WorkerAction::Launch(SESSION));
        let exit = sup.classify_exit(0xC000_0142, now);
        assert_eq!(exit, WorkerExit::Crashed);
        sup.note_worker_exited(exit, now);
        assert_eq!(sup.wake_deadline(), Some(now + 1_000));
        // The crash ended the episode.
        assert_eq!(sup.classify_exit(0xC000_013A, now), WorkerExit::Crashed);
    }

    /// A worker that waited out its whole cap after the settle window and is
    /// then killed must still be inside the window.
    #[test]
    fn the_session_end_window_outlasts_the_settle_window_and_the_logoff_wait() {
        let config = WorkerSupervisorConfig::default();
        let cap_ms = u64::try_from(crate::session_end::LOGOFF_WAIT_CAP.as_millis()).unwrap();
        assert!(config.session_end_exit_window_ms > config.system_termination_settle_ms + cap_ms);
    }

    /// A new session is a fresh context: an earlier session's end says
    /// nothing about a worker in this one.
    #[test]
    fn a_session_change_ends_the_session_end_window() {
        let mut sup = WorkerSupervisor::new(config());
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.poll(0), WorkerAction::Launch(SESSION));
        sup.note_worker_exited(WorkerExit::SessionEnded, 60_000);
        sup.note_active_session(Some(OTHER_SESSION));
        assert_eq!(sup.poll(60_100), WorkerAction::Launch(OTHER_SESSION));
        assert_eq!(sup.classify_exit(0xC000_0142, 60_200), WorkerExit::Crashed);
    }

    /// A probe that finds no session ends the departing mark, so a dropped
    /// logon notification for a reused session id cannot mask that session
    /// forever.
    #[test]
    fn a_probe_finding_no_session_clears_the_departing_mark() {
        let mut sup = WorkerSupervisor::new(config());
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.poll(0), WorkerAction::Launch(SESSION));
        sup.note_session_event(SessionEvent::Logoff(SESSION));
        assert_eq!(sup.poll(100), WorkerAction::StopWorker(StopReason::Logoff));
        sup.note_worker_exited(WorkerExit::Clean, 100);

        // The session is gone...
        sup.note_active_session(None);
        // ...and its id comes back for a new logon whose notification was
        // never seen.
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.poll(2_000), WorkerAction::Launch(SESSION));
    }

    /// A probe that finds a different session ends the mark too, so a later
    /// logoff of another session (fast user switching, RDP) cannot leave an
    /// older mark behind to mask a reused id.
    #[test]
    fn a_probe_finding_another_session_clears_the_departing_mark() {
        let mut sup = WorkerSupervisor::new(config());
        sup.note_active_session(Some(SESSION));
        assert_eq!(sup.poll(0), WorkerAction::Launch(SESSION));
        sup.note_session_event(SessionEvent::Logoff(SESSION));
        let _ = sup.poll(100);
        sup.note_worker_exited(WorkerExit::Clean, 100);

        sup.note_active_session(Some(OTHER_SESSION));
        assert_eq!(sup.poll(1_000), WorkerAction::Launch(OTHER_SESSION));

        // Back to the first id (reused), no logon notification seen.
        sup.note_active_session(Some(SESSION));
        assert_eq!(
            sup.poll(2_000),
            WorkerAction::StopWorker(StopReason::SessionChanged)
        );
        sup.note_worker_exited(WorkerExit::Clean, 2_000);
        assert_eq!(sup.poll(2_100), WorkerAction::Launch(SESSION));
    }
}
