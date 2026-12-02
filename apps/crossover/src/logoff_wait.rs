//! Holding back a `run` that starts while its Windows session is logging off
//! (feature/196, ADR 0011's 2026-12-02 addendum).
//!
//! The service relaunches a worker that left for the end of its session once
//! its settle window passes, because a cancelled shutdown looks no different
//! from there. On a real restart that relaunch can land in a session still
//! being torn down. So `run` first waits, with no window and no network,
//! until the logoff is called off (then it starts) or Windows ends it.

use std::time::Duration;

use tokio::time::Instant;

/// The longest a starting `run` waits. Past it, `run` starts anyway: should
/// the flag ever stay set after a cancelled shutdown, the worker must still
/// come back.
const MAX_WAIT: Duration = Duration::from_mins(1);

/// How often the flag is re-read.
const POLL_INTERVAL: Duration = Duration::from_millis(250);

/// How a wait ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    /// The session was not logging off; there was nothing to wait for.
    NotLoggingOff,
    /// The logoff was called off after this long.
    Cleared(Duration),
    /// Still logging off at [`MAX_WAIT`].
    TimedOut(Duration),
}

/// Wait while this process's Windows session is logging off. Returns at once
/// when it is not, which is every ordinary start (and always off Windows).
pub async fn wait_while_logging_off() {
    match wait_while(crossover_platform_windows::session_end::session_is_logging_off).await {
        Outcome::NotLoggingOff => {}
        Outcome::Cleared(elapsed) => tracing::info!(
            elapsed_ms = millis(elapsed),
            "Windows session is no longer logging off; starting"
        ),
        Outcome::TimedOut(elapsed) => tracing::warn!(
            elapsed_ms = millis(elapsed),
            "Windows session still reports logging off; starting anyway"
        ),
    }
}

async fn wait_while(logging_off: impl Fn() -> bool) -> Outcome {
    if !logging_off() {
        return Outcome::NotLoggingOff;
    }
    let started = Instant::now();
    tracing::info!(
        max_wait_ms = millis(MAX_WAIT),
        "Windows session is logging off; waiting before starting"
    );
    println!("Windows is signing out or shutting down; waiting before starting.");
    loop {
        tokio::time::sleep(POLL_INTERVAL).await;
        let elapsed = started.elapsed();
        if !logging_off() {
            return Outcome::Cleared(elapsed);
        }
        if elapsed >= MAX_WAIT {
            return Outcome::TimedOut(elapsed);
        }
    }
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::time::Duration;

    use tokio::time::Instant;

    use super::{MAX_WAIT, Outcome, POLL_INTERVAL, wait_while};

    #[tokio::test(start_paused = true)]
    async fn an_ordinary_start_does_not_wait() {
        let started = Instant::now();
        assert_eq!(wait_while(|| false).await, Outcome::NotLoggingOff);
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    /// A cancelled shutdown: the start follows within one poll.
    #[tokio::test(start_paused = true)]
    async fn the_wait_ends_when_the_logoff_is_called_off() {
        let started = Instant::now();
        let cancelled_after = Duration::from_secs(7);
        let outcome = wait_while(|| started.elapsed() < cancelled_after).await;
        let Outcome::Cleared(elapsed) = outcome else {
            panic!("expected Cleared, got {outcome:?}");
        };
        assert!(elapsed >= cancelled_after);
        assert!(elapsed <= cancelled_after + POLL_INTERVAL * 2);
    }

    /// A flag that never clears costs a bounded wait, not the worker.
    #[tokio::test(start_paused = true)]
    async fn the_wait_is_bounded() {
        let polls = Cell::new(0_u32);
        let outcome = wait_while(|| {
            polls.set(polls.get() + 1);
            true
        })
        .await;
        let Outcome::TimedOut(elapsed) = outcome else {
            panic!("expected TimedOut, got {outcome:?}");
        };
        assert!(elapsed >= MAX_WAIT);
        assert!(elapsed <= MAX_WAIT + POLL_INTERVAL * 2);
        assert!(polls.get() <= 242, "polled {} times", polls.get());
    }
}
