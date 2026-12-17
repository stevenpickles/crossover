//! Supervision of the SYSTEM input injector (ADR 0024): when the service
//! starts `crossover-desktop-input.exe`, when it stops it, and how it backs
//! off after a crash.
//!
//! Pure, like [`crate::worker_supervisor`], so every branch is unit-tested on
//! every CI OS; the service daemon only executes the actions it returns.
//!
//! The rules, from ADR 0024:
//!
//! - The injector runs only while a worker runs in the session and at least
//!   one route is on for that worker. Each worker gets its own injector,
//!   launched with that worker's PID and routes.
//! - It is stopped when its worker stops. It also exits by itself then, after
//!   releasing what it held, so the stop is normally just a reap.
//! - It is relaunched with the same bounded backoff as the worker if it ends
//!   while its worker still runs, except when it refused its arguments: the
//!   service built them, so a refusal is a bug a relaunch would only repeat.

use crate::machine_switches::Routes;

/// Tuning for the injector's relaunch backoff.
#[derive(Debug, Clone, Copy)]
pub struct InjectorSupervisorConfig {
    /// Delay before the first relaunch after a crash.
    pub base_backoff_ms: u64,
    /// Ceiling the exponential backoff never exceeds.
    pub max_backoff_ms: u64,
    /// An injector that ran at least this long is treated as having been
    /// healthy, so the backoff streak resets.
    pub healthy_run_ms: u64,
    /// How long a stopped injector is given to exit by itself, releasing what
    /// it holds, before it is terminated.
    pub stop_grace_ms: u64,
}

impl Default for InjectorSupervisorConfig {
    fn default() -> Self {
        // The worker's numbers (WorkerSupervisorConfig::default).
        Self {
            base_backoff_ms: 1_000,
            max_backoff_ms: 30_000,
            healthy_run_ms: 10_000,
            stop_grace_ms: 2_000,
        }
    }
}

/// What the injector is launched with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InjectorLaunch {
    /// The session the worker runs in, and the injector with it.
    pub session: u32,
    /// The worker the injector serves, and the only process its pipe admits.
    pub worker_pid: u32,
    /// The routes that worker may use.
    pub routes: Routes,
}

/// How an injector ended, from its exit code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InjectorExit {
    /// Exit code 2: it refused its command line.
    RefusedArguments,
    /// Any other code: it ended while it should still have been running.
    Ended,
}

impl InjectorExit {
    /// The injector's exit code for a refused command line.
    pub const REFUSED_ARGUMENTS: u32 = 2;

    /// Classify an exit code.
    #[must_use]
    pub const fn from_code(code: u32) -> Self {
        if code == Self::REFUSED_ARGUMENTS {
            Self::RefusedArguments
        } else {
            Self::Ended
        }
    }
}

/// What the daemon should do next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InjectorAction {
    /// Launch the injector with these arguments, then report the result with
    /// [`InjectorSupervisor::note_launched`] or
    /// [`InjectorSupervisor::note_launch_failed`].
    Launch(InjectorLaunch),
    /// Stop the running injector (allowing
    /// [`InjectorSupervisorConfig::stop_grace_ms`]), then report it with
    /// [`InjectorSupervisor::note_injector_exited`].
    Stop,
    /// Nothing to do now.
    Idle,
}

/// An injector the service launched.
#[derive(Debug, Clone, Copy)]
struct Running {
    since_ms: u64,
    worker_pid: u32,
}

/// The injector's supervision state.
#[derive(Debug)]
pub struct InjectorSupervisor {
    config: InjectorSupervisorConfig,
    /// The worker an injector is wanted for, if one runs with a route on.
    wanted: Option<InjectorLaunch>,
    /// The running injector, if one runs.
    running: Option<Running>,
    /// No launch before this time (backoff after a crash).
    not_before_ms: Option<u64>,
    /// Crashes in a row for the current worker.
    consecutive_crashes: u32,
    /// The current worker's injector refused its arguments: do not relaunch
    /// until the next worker.
    refused: bool,
}

impl InjectorSupervisor {
    /// A supervisor with no worker and no injector.
    #[must_use]
    pub const fn new(config: InjectorSupervisorConfig) -> Self {
        Self {
            config,
            wanted: None,
            running: None,
            not_before_ms: None,
            consecutive_crashes: 0,
            refused: false,
        }
    }

    /// The grace a stopped injector gets to exit by itself.
    #[must_use]
    pub const fn stop_grace_ms(&self) -> u64 {
        self.config.stop_grace_ms
    }

    /// A worker was launched in `session` with `worker_pid`, and may use
    /// `routes`. With no route on, no injector is wanted for it.
    pub const fn note_worker_started(&mut self, session: u32, worker_pid: u32, routes: Routes) {
        self.wanted = if routes.any() {
            Some(InjectorLaunch {
                session,
                worker_pid,
                routes,
            })
        } else {
            None
        };
        self.not_before_ms = None;
        self.consecutive_crashes = 0;
        self.refused = false;
    }

    /// The worker stopped or exited: its injector is no longer wanted.
    pub const fn note_worker_stopped(&mut self) {
        self.wanted = None;
        self.not_before_ms = None;
    }

    /// The injector [`InjectorAction::Launch`] asked for was launched at
    /// `now_ms`.
    pub fn note_launched(&mut self, now_ms: u64) {
        self.running = self.wanted.map(|launch| Running {
            since_ms: now_ms,
            worker_pid: launch.worker_pid,
        });
    }

    /// Launching the injector failed: back off as for a crash.
    pub fn note_launch_failed(&mut self, now_ms: u64) {
        self.running = None;
        self.back_off(now_ms, false);
    }

    /// The injector ended, by itself or because it was stopped.
    pub fn note_injector_exited(&mut self, exit: InjectorExit, now_ms: u64) {
        let Some(ended) = self.running.take() else {
            return;
        };
        // An injector for an earlier worker says nothing about this one's.
        if self
            .wanted
            .is_none_or(|launch| launch.worker_pid != ended.worker_pid)
        {
            return;
        }
        let ran_ms = now_ms.saturating_sub(ended.since_ms);
        match exit {
            InjectorExit::RefusedArguments => self.refused = true,
            InjectorExit::Ended => {
                self.back_off(now_ms, ran_ms >= self.config.healthy_run_ms);
            }
        }
    }

    /// The next action at `now_ms`.
    #[must_use]
    pub fn poll(&self, now_ms: u64) -> InjectorAction {
        match (self.running, self.wanted) {
            // Stopped with its worker, or left over from an earlier one.
            (Some(running), wanted)
                if wanted.is_none_or(|launch| launch.worker_pid != running.worker_pid) =>
            {
                InjectorAction::Stop
            }
            (None, Some(launch))
                if !self.refused && self.not_before_ms.is_none_or(|at| now_ms >= at) =>
            {
                InjectorAction::Launch(launch)
            }
            _ => InjectorAction::Idle,
        }
    }

    /// When a pending relaunch falls due, if one is waiting on backoff.
    #[must_use]
    pub fn wake_deadline(&self) -> Option<u64> {
        if self.running.is_some() || self.wanted.is_none() || self.refused {
            return None;
        }
        self.not_before_ms
    }

    /// Whether an injector is running.
    #[must_use]
    pub const fn is_running(&self) -> bool {
        self.running.is_some()
    }

    fn back_off(&mut self, now_ms: u64, healthy: bool) {
        self.consecutive_crashes = if healthy {
            1
        } else {
            self.consecutive_crashes.saturating_add(1)
        };
        let steps = self.consecutive_crashes.saturating_sub(1).min(20);
        let delay = self
            .config
            .base_backoff_ms
            .saturating_mul(1_u64 << steps)
            .min(self.config.max_backoff_ms);
        self.not_before_ms = Some(now_ms.saturating_add(delay));
    }
}

#[cfg(test)]
mod tests {
    use super::{
        InjectorAction, InjectorExit, InjectorLaunch, InjectorSupervisor, InjectorSupervisorConfig,
    };
    use crate::machine_switches::Routes;

    const SESSION: u32 = 1;
    const PID: u32 = 4242;

    fn supervisor() -> InjectorSupervisor {
        InjectorSupervisor::new(InjectorSupervisorConfig {
            base_backoff_ms: 1_000,
            max_backoff_ms: 8_000,
            healthy_run_ms: 10_000,
            stop_grace_ms: 2_000,
        })
    }

    const USER_DESKTOP: Routes = Routes {
        user_desktop: true,
        sign_in_screen: false,
        elevation_prompt: false,
    };

    fn launch(routes: Routes) -> InjectorAction {
        InjectorAction::Launch(InjectorLaunch {
            session: SESSION,
            worker_pid: PID,
            routes,
        })
    }

    #[test]
    fn nothing_runs_without_a_worker() {
        let supervisor = supervisor();
        assert_eq!(supervisor.poll(0), InjectorAction::Idle);
        assert_eq!(supervisor.wake_deadline(), None);
    }

    #[test]
    fn a_worker_with_no_route_gets_no_injector() {
        let mut supervisor = supervisor();
        supervisor.note_worker_started(SESSION, PID, Routes::default());
        assert_eq!(supervisor.poll(0), InjectorAction::Idle);
    }

    #[test]
    fn a_worker_with_a_route_gets_an_injector_with_its_pid_and_routes() {
        let mut supervisor = supervisor();
        let routes = Routes {
            user_desktop: false,
            sign_in_screen: true,
            elevation_prompt: true,
        };
        supervisor.note_worker_started(SESSION, PID, routes);
        assert_eq!(supervisor.poll(0), launch(routes));
        supervisor.note_launched(0);
        assert_eq!(supervisor.poll(5), InjectorAction::Idle);
        assert!(supervisor.is_running());
    }

    #[test]
    fn the_injector_is_stopped_with_its_worker() {
        let mut supervisor = supervisor();
        supervisor.note_worker_started(SESSION, PID, USER_DESKTOP);
        supervisor.note_launched(0);
        supervisor.note_worker_stopped();
        assert_eq!(supervisor.poll(1), InjectorAction::Stop);
        supervisor.note_injector_exited(InjectorExit::Ended, 2);
        assert_eq!(supervisor.poll(100_000), InjectorAction::Idle);
        assert_eq!(supervisor.wake_deadline(), None);
    }

    #[test]
    fn an_injector_that_exits_after_its_worker_is_not_relaunched() {
        let mut supervisor = supervisor();
        supervisor.note_worker_started(SESSION, PID, USER_DESKTOP);
        supervisor.note_launched(0);
        // The injector notices first and exits; the service reaps the worker
        // afterwards.
        supervisor.note_worker_stopped();
        supervisor.note_injector_exited(InjectorExit::Ended, 50);
        assert_eq!(supervisor.poll(100_000), InjectorAction::Idle);
    }

    #[test]
    fn a_crash_while_the_worker_runs_relaunches_after_a_growing_capped_backoff() {
        let mut supervisor = supervisor();
        supervisor.note_worker_started(SESSION, PID, USER_DESKTOP);
        let mut now = 0;
        for expected_delay in [1_000, 2_000, 4_000, 8_000, 8_000] {
            assert_eq!(supervisor.poll(now), launch(USER_DESKTOP));
            supervisor.note_launched(now);
            supervisor.note_injector_exited(InjectorExit::Ended, now + 10);
            assert_eq!(supervisor.wake_deadline(), Some(now + 10 + expected_delay));
            assert_eq!(
                supervisor.poll(now + 10 + expected_delay - 1),
                InjectorAction::Idle
            );
            now += 10 + expected_delay;
        }
    }

    #[test]
    fn a_healthy_run_resets_the_backoff() {
        let mut supervisor = supervisor();
        supervisor.note_worker_started(SESSION, PID, USER_DESKTOP);
        supervisor.note_launched(0);
        supervisor.note_injector_exited(InjectorExit::Ended, 10);
        supervisor.note_launched(1_010);
        supervisor.note_injector_exited(InjectorExit::Ended, 1_020);
        assert_eq!(supervisor.wake_deadline(), Some(3_020));
        supervisor.note_launched(3_020);
        supervisor.note_injector_exited(InjectorExit::Ended, 3_020 + 10_000);
        assert_eq!(supervisor.wake_deadline(), Some(3_020 + 10_000 + 1_000));
    }

    #[test]
    fn a_failed_launch_backs_off_like_a_crash() {
        let mut supervisor = supervisor();
        supervisor.note_worker_started(SESSION, PID, USER_DESKTOP);
        supervisor.note_launch_failed(0);
        assert_eq!(supervisor.poll(999), InjectorAction::Idle);
        assert_eq!(supervisor.poll(1_000), launch(USER_DESKTOP));
    }

    #[test]
    fn refused_arguments_are_not_retried_until_the_next_worker() {
        let mut supervisor = supervisor();
        supervisor.note_worker_started(SESSION, PID, USER_DESKTOP);
        supervisor.note_launched(0);
        supervisor.note_injector_exited(InjectorExit::RefusedArguments, 5);
        assert_eq!(supervisor.poll(1_000_000), InjectorAction::Idle);
        assert_eq!(supervisor.wake_deadline(), None);

        supervisor.note_worker_stopped();
        supervisor.note_worker_started(SESSION, PID + 1, USER_DESKTOP);
        assert_eq!(
            supervisor.poll(1_000_001),
            InjectorAction::Launch(InjectorLaunch {
                session: SESSION,
                worker_pid: PID + 1,
                routes: USER_DESKTOP,
            })
        );
    }

    #[test]
    fn an_injector_left_over_from_an_earlier_worker_is_stopped_first() {
        let mut supervisor = supervisor();
        supervisor.note_worker_started(SESSION, PID, USER_DESKTOP);
        supervisor.note_launched(0);
        // The worker was replaced before the old injector was stopped.
        supervisor.note_worker_stopped();
        supervisor.note_worker_started(SESSION, PID + 1, USER_DESKTOP);
        assert_eq!(supervisor.poll(1), InjectorAction::Stop);
        supervisor.note_injector_exited(InjectorExit::Ended, 2);
        assert_eq!(
            supervisor.poll(2),
            InjectorAction::Launch(InjectorLaunch {
                session: SESSION,
                worker_pid: PID + 1,
                routes: USER_DESKTOP,
            })
        );
    }

    #[test]
    fn a_new_worker_starts_without_the_old_workers_backoff() {
        let mut supervisor = supervisor();
        supervisor.note_worker_started(SESSION, PID, USER_DESKTOP);
        supervisor.note_launched(0);
        supervisor.note_injector_exited(InjectorExit::Ended, 10);
        supervisor.note_worker_stopped();
        supervisor.note_worker_started(SESSION, PID + 1, USER_DESKTOP);
        assert!(matches!(supervisor.poll(11), InjectorAction::Launch(_)));
    }

    #[test]
    fn exit_codes_are_classified() {
        assert_eq!(InjectorExit::from_code(2), InjectorExit::RefusedArguments);
        for code in [0, 1, 3, 0xC000_0005] {
            assert_eq!(InjectorExit::from_code(code), InjectorExit::Ended);
        }
    }
}
