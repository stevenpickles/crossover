//! The injector's Windows half: the pipe, the injection thread, and the
//! desktop it follows. Every decision is the engine's (`engine.rs`).
//!
//! Two threads:
//!
//! - **The main thread serves the pipe.** It accepts only the worker, reads
//!   frames, decodes them, and hands each message to the injection thread.
//!   A malformed frame closes the connection, which releases everything.
//! - **The injection thread** owns no window and no hook, which is what lets
//!   it attach to whichever desktop has input (`SetThreadDesktop`). It runs
//!   the engine, calls `SendInput`, and every [`POLL`] checks the input
//!   desktop, the lock state, the worker, and the cursor, reporting changes
//!   to the worker.
//!
//! When the worker exits, everything held is released and the process ends;
//! the service decides whether to start another (ADR 0024, slice 4).

use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::time::{Duration, Instant};

use crossover_desktop_pipe::{
    Desktop, Error as PipeError, FromInjector, MAX_FRAME_BYTES, ToInjector, decode_to_injector,
};
use crossover_platform::{CursorPoint, InputEvent, InputInjector};
use crossover_platform_windows::WindowsInputInjector;
use crossover_platform_windows::desktop_events::to_pipe_point;
use crossover_platform_windows::desktop_input::{
    InputDesktop, PipeServer, WorkerProcess, current_session_id, cursor_position, pipe_name,
    session_lock_state,
};

use crate::engine::{
    Backend, Engine, InputState, Outcome, ReleaseWhen, ShortRelease, refusal_expected,
};
use crate::{logging, parse_args};

/// How often the injection thread checks the desktop, lock state, worker,
/// and cursor when no input arrives: about a display frame, so a crossing
/// back to the controlling machine at the edge is not felt as lag.
const POLL: Duration = Duration::from_millis(16);

/// Messages from the pipe thread to the injection thread.
// A decoded batch is a fixed-size array (the codec never allocates), so
// `Message` is large. Boxing it would allocate per message on the input
// path; the bounded channel's slots are allocated once instead.
#[allow(clippy::large_enum_variant)]
enum Inbound {
    /// The worker connected: report the desktop and cursor from scratch.
    Connected,
    /// A decoded message.
    Message(ToInjector),
    /// The connection ended, for any reason: release everything.
    Closed,
}

const EXIT_DONE: i32 = 0;
const EXIT_USAGE: i32 = 2;
const EXIT_SETUP: i32 = 3;

/// Run the injector; returns the process exit code.
pub fn main() -> i32 {
    // Before anything reads or sets a coordinate: unaware, Windows scales
    // the cursor positions this process places by the display's scale, so
    // a crossing at height y would land at about y times the scale.
    crossover_platform_windows::set_process_dpi_awareness();
    let _log_guard = logging::init();
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let args = match parse_args(&arguments) {
        Ok(args) => args,
        Err(reason) => {
            tracing::error!(reason, "refusing to start: bad arguments");
            return EXIT_USAGE;
        }
    };
    tracing::info!(
        worker_pid = args.worker_pid,
        routes = %args.routes.to_arg(),
        version = env!("CARGO_PKG_VERSION"),
        "input injector starting"
    );
    if !args.routes.any() {
        tracing::info!("no route is on; nothing to do");
        return EXIT_DONE;
    }

    let setup = (|| -> std::io::Result<(Arc<WorkerProcess>, Arc<PipeServer>, u32)> {
        let worker = Arc::new(WorkerProcess::open(args.worker_pid)?);
        let session = current_session_id()?;
        let logon_sid = worker.logon_sid()?;
        let pipe = Arc::new(PipeServer::create(&pipe_name(session), &logon_sid)?);
        Ok((worker, pipe, session))
    })();
    let (worker, pipe, session) = match setup {
        Ok(parts) => parts,
        Err(error) => {
            tracing::error!(%error, "input injector setup failed");
            return EXIT_SETUP;
        }
    };

    // Bounded: if injection falls behind, the pipe reader waits, and the
    // worker's writes wait behind it, rather than this process queueing
    // without limit.
    let (to_injection, from_pipe) = sync_channel::<Inbound>(256);
    let injection = {
        let (pipe, worker) = (Arc::clone(&pipe), Arc::clone(&worker));
        let routes = args.routes;
        std::thread::Builder::new()
            .name("injection".to_owned())
            .spawn(move || injection_loop(&from_pipe, &pipe, &worker, routes, session))
    };
    let injection = match injection {
        Ok(handle) => handle,
        Err(error) => {
            tracing::error!(%error, "could not start the injection thread");
            return EXIT_SETUP;
        }
    };

    serve(&pipe, &worker, &to_injection);
    // Closing the channel tells the injection thread to release and stop.
    drop(to_injection);
    pipe.cancel();
    if injection.join().is_err() {
        tracing::error!("the injection thread panicked");
    }
    tracing::info!("input injector stopped");
    EXIT_DONE
}

/// Accept the worker, read its frames, and pass them on, until the worker
/// exits or the pipe fails.
fn serve(pipe: &PipeServer, worker: &WorkerProcess, to_injection: &SyncSender<Inbound>) {
    loop {
        match pipe.accept(worker) {
            Ok(true) => {}
            Ok(false) => return,
            Err(error) => {
                tracing::error!(%error, "the input pipe failed");
                return;
            }
        }
        tracing::info!("worker connected");
        if to_injection.send(Inbound::Connected).is_err() {
            return;
        }
        read_frames(pipe, to_injection);
        let _ = to_injection.send(Inbound::Closed);
        pipe.disconnect();
        tracing::info!("worker disconnected");
        if worker.has_exited() {
            return;
        }
    }
}

/// Read and decode frames until the connection ends. A malformed frame ends
/// it: the worker and this process ship together, so a frame this decoder
/// refuses means a broken or compromised worker.
fn read_frames(pipe: &PipeServer, to_injection: &SyncSender<Inbound>) {
    let mut pending: Vec<u8> = Vec::with_capacity(2 * MAX_FRAME_BYTES);
    let mut chunk = [0u8; 4096];
    loop {
        let read = match pipe.read(&mut chunk) {
            Ok(0) => return,
            Ok(read) => read,
            Err(error) => {
                if error.kind() != std::io::ErrorKind::Interrupted {
                    tracing::warn!(%error, "reading the input pipe failed");
                }
                return;
            }
        };
        pending.extend_from_slice(&chunk[..read]);
        loop {
            match decode_to_injector(&pending) {
                Ok((message, used)) => {
                    pending.drain(..used);
                    if to_injection.send(Inbound::Message(message)).is_err() {
                        return;
                    }
                }
                // A valid header whose body has not all arrived: the codec
                // bounds the frame before saying so, so `pending` stays
                // within one frame plus one read.
                Err(PipeError::Incomplete { .. }) => break,
                Err(PipeError::Invalid(why)) => {
                    tracing::warn!(?why, "closing the input pipe on a malformed frame");
                    return;
                }
            }
        }
    }
}

/// `SendInput` through the worker's own injector code, so scan codes,
/// tagging, and the Start-menu mask are identical on both routes.
struct Win32Backend(WindowsInputInjector);

impl Backend for Win32Backend {
    fn inject(&mut self, events: &[InputEvent]) -> (usize, usize) {
        self.0.inject_counted(events).unwrap_or((0, events.len()))
    }

    fn release(&mut self, events: &[InputEvent]) -> (usize, usize) {
        self.0
            .release_held_counted(events)
            .unwrap_or((0, events.len()))
    }

    fn place_cursor(&mut self, position: CursorPoint) -> bool {
        self.0.place_cursor(position).is_ok()
    }
}

/// The desktop the injection thread is attached to.
struct Attached {
    desktop: Option<InputDesktop>,
    /// The desktop the last attach failed on, so a failure retried every
    /// poll is logged once, not sixty times a second.
    failed: Option<String>,
}

impl Attached {
    fn name(&self) -> Option<&str> {
        self.desktop.as_ref().map(InputDesktop::name)
    }

    fn kind(&self) -> Desktop {
        // Not attached anywhere yet: the conservative answer.
        self.desktop
            .as_ref()
            .map_or(Desktop::Secure, InputDesktop::kind)
    }

    /// Attach to `desktop`; on failure stay where we are.
    fn attach(&mut self, desktop: InputDesktop) -> bool {
        match desktop.attach_current_thread() {
            Ok(()) => {
                tracing::info!(desktop = desktop.name(), "following the input desktop");
                self.failed = None;
                self.desktop = Some(desktop);
                true
            }
            Err(error) => {
                if self.failed.as_deref() != Some(desktop.name()) {
                    tracing::warn!(
                        %error,
                        desktop = desktop.name(),
                        "could not attach to the input desktop; retrying quietly"
                    );
                    self.failed = Some(desktop.name().to_owned());
                }
                false
            }
        }
    }
}

fn lock_state(session: u32) -> Option<bool> {
    session_lock_state(session).ok().flatten()
}

/// The injection thread: owns no window and no hook, so it can follow the
/// input desktop.
fn injection_loop(
    inbound: &Receiver<Inbound>,
    pipe: &PipeServer,
    worker: &WorkerProcess,
    routes: crossover_platform_windows::machine_switches::Routes,
    session: u32,
) {
    let mut backend = Win32Backend(WindowsInputInjector::new());
    let mut attached = Attached {
        desktop: None,
        failed: None,
    };
    if let Ok(desktop) = InputDesktop::open() {
        attached.attach(desktop);
    }
    let mut engine = Engine::new(routes, attached.kind(), lock_state(session));
    let mut reporter = Reporter {
        pipe,
        connected: false,
        frame: Vec::new(),
        last_cursor: None,
    };
    let mut refused = 0u64;
    let mut last_check = Instant::now();

    loop {
        match inbound.recv_timeout(POLL) {
            Ok(Inbound::Connected) => {
                reporter.connected = true;
                reporter.last_cursor = None;
                // Routes first: the worker injects locally where this
                // process would refuse, so it needs them before any input.
                reporter.send(FromInjector::Routes(routes.route_set()));
                reporter.send(FromInjector::Desktop(engine.desktop()));
            }
            Ok(Inbound::Message(message)) => match engine.handle(&message, &mut backend) {
                Outcome::Done => {}
                Outcome::Refused => {
                    // Counted, not logged per event: a peer pressing keys
                    // on a desktop whose route is off would flood the log.
                    refused += 1;
                    if refused.is_power_of_two() {
                        tracing::info!(
                            refused,
                            desktop = ?engine.desktop(),
                            "dropping input for a desktop whose route is off"
                        );
                    }
                }
                Outcome::Short(report) => reporter.send(report),
            },
            Ok(Inbound::Closed) => {
                reporter.connected = false;
                release_everything(
                    &mut engine,
                    &mut backend,
                    &attached,
                    ReleaseWhen::WorkerGone,
                );
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }

        if last_check.elapsed() < POLL {
            continue;
        }
        last_check = Instant::now();

        if worker.has_exited() {
            tracing::info!("the worker exited");
            pipe.cancel();
            break;
        }

        // Follow the input desktop: release everything on the old one
        // before leaving it, so nothing is released on a desktop it was not
        // pressed on.
        if let Ok(current) = InputDesktop::open()
            && attached.name() != Some(current.name())
        {
            release_everything(
                &mut engine,
                &mut backend,
                &attached,
                ReleaseWhen::DesktopChange,
            );
            if attached.attach(current) {
                let report = engine.entered(attached.kind(), lock_state(session));
                reporter.last_cursor = None;
                reporter.send(report);
            }
        }

        if let Some(report) = engine.lock_state_changed(lock_state(session), &mut backend) {
            reporter.send(report);
        }

        if engine.allowed()
            && let Ok(position) = cursor_position()
        {
            reporter.cursor(position);
        }
    }

    release_everything(&mut engine, &mut backend, &attached, ReleaseWhen::Exit);
}

/// Release everything held and say so if Windows refused part of it.
///
/// A total refusal on the secure desktop after it lost input (a UAC prompt
/// closing tears Winlogon's desktop down first) is expected and logged at
/// `info`; any other refusal stays a `warn`, because a release Windows did
/// not take may be a stuck key.
fn release_everything(
    engine: &mut Engine,
    backend: &mut Win32Backend,
    attached: &Attached,
    when: ReleaseWhen,
) {
    let kind = attached.kind();
    let Some(ShortRelease { accepted, sent, .. }) = engine.release_all_counted(backend) else {
        return;
    };
    // "Could not tell" (the probe failed, or never attached) stays Unknown,
    // which is never treated as expected.
    let input = match (attached.name(), InputDesktop::open()) {
        (Some(name), Ok(current)) if current.name() == name => InputState::Still,
        (Some(_), Ok(_)) => InputState::Moved,
        _ => InputState::Unknown,
    };
    let refused = sent.saturating_sub(accepted);
    let message = match when {
        ReleaseWhen::WorkerGone => "when the worker went",
        ReleaseWhen::DesktopChange => "at a desktop change",
        ReleaseWhen::Exit => "on the way out",
    };
    if refusal_expected(kind, input, accepted) {
        tracing::info!(
            sent,
            accepted,
            refused,
            desktop = ?kind,
            "Windows refused some releases {message}; the secure desktop lost input, which is expected"
        );
    } else {
        tracing::warn!(
            sent,
            accepted,
            refused,
            desktop = ?kind,
            input = ?input,
            "Windows did not take every release {message}"
        );
    }
}

/// Sends reports to the worker while it is connected.
struct Reporter<'a> {
    pipe: &'a PipeServer,
    connected: bool,
    frame: Vec<u8>,
    last_cursor: Option<CursorPoint>,
}

impl Reporter<'_> {
    fn send(&mut self, message: FromInjector) {
        if !self.connected {
            return;
        }
        if message.encode_into(&mut self.frame).is_err() {
            tracing::error!(?message, "a report did not encode");
            return;
        }
        if let Err(error) = self.pipe.write_all(&self.frame) {
            tracing::debug!(%error, "could not report to the worker");
        }
    }

    /// Report the cursor when it moved.
    fn cursor(&mut self, position: CursorPoint) {
        if self.last_cursor != Some(position) {
            self.last_cursor = Some(position);
            self.send(FromInjector::Cursor(to_pipe_point(position)));
        }
    }
}

#[cfg(test)]
mod tests {
    /// The call `main` makes first leaves the process per-monitor aware, so
    /// cursor positions are real pixels, as they are in the worker.
    #[test]
    fn the_injector_places_the_cursor_in_real_pixels() {
        crossover_platform_windows::set_process_dpi_awareness();
        assert!(crossover_platform_windows::process_is_per_monitor_dpi_aware());
    }
}
