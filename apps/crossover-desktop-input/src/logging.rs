//! Durable logging for the SYSTEM injector, in `%ProgramData%\Crossover\logs`.
//!
//! As for `crossover-svc` (whose `logging.rs` this mirrors): a SYSTEM process
//! has no console and no user profile anyone looks in, so its log goes to the
//! machine-local log folder beside the service's, prefixed
//! `crossover-desktop-input`. It logs routes, desktops, connections, and
//! refusals, never what was typed: no key usage is ever logged (SECURITY.md,
//! FR-7.4), because on the sign-in screen that would be a password.

use tracing_appender::non_blocking::WorkerGuard;
use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;
use tracing_subscriber::{EnvFilter, fmt};

/// Install the global subscriber: stderr plus a rolling file. Returns the
/// guard to keep alive for the process's lifetime, or `None` when the file
/// could not be opened (then stderr only, with a warning saying why).
pub fn init() -> Option<WorkerGuard> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let console = fmt::layer().with_target(true).with_writer(std::io::stderr);
    let (file_layer, guard, unavailable) = match file_appender() {
        Ok((writer, guard)) => (
            Some(fmt::layer().with_ansi(false).with_writer(writer)),
            Some(guard),
            None,
        ),
        Err(reason) => (None, None, Some(reason)),
    };
    if let Err(error) = tracing_subscriber::registry()
        .with(filter)
        .with(console)
        .with(file_layer)
        .try_init()
    {
        eprintln!("crossover-desktop-input: failed to initialize logging: {error}");
        return None;
    }
    if let Some(reason) = unavailable {
        tracing::warn!(
            reason,
            "file logging unavailable; this run logs to stderr only"
        );
    }
    guard
}

fn file_appender() -> Result<(tracing_appender::non_blocking::NonBlocking, WorkerGuard), String> {
    let program_data = std::env::var_os("ProgramData")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "%ProgramData% is not set".to_owned())?;
    let dir = std::path::PathBuf::from(program_data)
        .join("Crossover")
        .join("logs");
    std::fs::create_dir_all(&dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
    let appender = RollingFileAppender::builder()
        .rotation(Rotation::DAILY)
        .filename_prefix("crossover-desktop-input")
        .filename_suffix("log")
        .max_log_files(7)
        .build(&dir)
        .map_err(|e| format!("opening a rolling log in {}: {e}", dir.display()))?;
    Ok(tracing_appender::non_blocking(appender))
}
