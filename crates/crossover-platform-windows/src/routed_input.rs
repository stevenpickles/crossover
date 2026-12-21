//! The worker's input injector when the SYSTEM injector may be running
//! (ADR 0024): each batch goes through the injector's pipe or the worker's
//! own `SendInput`, as [`Router`] decides.
//!
//! A background thread keeps the connection. It tries the session's pipe
//! once a second while there is none, uses a pipe only after
//! [`PipeClient::verify_server`] accepts it, and reads the injector's
//! reports into the router. Injection itself happens on the caller's
//! thread, as it does for [`WindowsInputInjector`]. A failed write drops
//! the connection and the batch is injected locally, so a dying injector
//! loses no input.
//!
//! When `crossover-desktop-input.exe` is not installed beside the worker
//! there is nothing to connect to, no thread is started, and this behaves
//! exactly as [`WindowsInputInjector`].

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use crossover_desktop_pipe::{
    Desktop, Error as PipeError, FromInjector, MAX_BATCH_EVENTS, MAX_FRAME_BYTES, ToInjector,
    decode_from_injector,
};
use crossover_platform::{CursorPoint, InputError, InputEvent, InputInjector, SecureDesktopPermit};

use crate::desktop_events::{from_pipe_point, to_pipe_point};
use crate::desktop_input::{PipeClient, current_session_id, session_lock_state};
use crate::injection_route::{Handover, Route, Router, pipe_batches};
use crate::input::{WindowsInputInjector, check_accepted};
use crate::secure_cursor;

/// How often the link thread looks for an injector while none is connected.
const RECONNECT_EVERY: Duration = Duration::from_secs(1);

/// The injector's executable name, beside the worker's.
const INJECTOR_EXE: &str = "crossover-desktop-input.exe";

/// Routes the worker's injection through the SYSTEM injector when it
/// serves the desktop with input, and through `SendInput` otherwise.
pub struct RoutedInputInjector {
    local: WindowsInputInjector,
    shared: Arc<Shared>,
}

impl std::fmt::Debug for RoutedInputInjector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoutedInputInjector")
            .finish_non_exhaustive()
    }
}

struct Shared {
    state: Mutex<State>,
    stop: AtomicBool,
}

struct State {
    router: Router,
    client: Option<Arc<PipeClient>>,
    frame: Vec<u8>,
    /// This process's session, for its lock state.
    session: Option<u32>,
}

impl State {
    /// Re-read the lock state while the secure desktop has input. Read for
    /// every decision there rather than cached, so the sign-in screen is
    /// never mistaken for an elevation prompt, or the reverse, on a stale
    /// value. Input there is typing a password or a click, not a stream.
    fn refresh_lock_state(&mut self) {
        if self.router.desktop() == Some(Desktop::Secure) {
            self.read_lock_state();
        }
    }

    fn read_lock_state(&mut self) {
        let locked = self
            .session
            .and_then(|session| session_lock_state(session).ok().flatten());
        self.router.set_locked(locked);
    }
}

impl Default for RoutedInputInjector {
    fn default() -> Self {
        Self::new()
    }
}

impl RoutedInputInjector {
    /// A routed injector. Starts the link thread when the injector is
    /// installed beside this executable.
    #[must_use]
    pub fn new() -> Self {
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                router: Router::new(),
                client: None,
                frame: Vec::with_capacity(MAX_FRAME_BYTES),
                session: current_session_id().ok(),
            }),
            stop: AtomicBool::new(false),
        });
        if let Some(expected) = injector_path() {
            let link = Arc::clone(&shared);
            let started = std::thread::Builder::new()
                .name("desktop-input-link".to_owned())
                .spawn(move || link_loop(&link, &expected));
            if let Err(error) = started {
                tracing::warn!(%error, "could not start the input injector link; injecting locally");
            }
        } else {
            tracing::debug!("the input injector is not installed; injecting locally");
        }
        Self {
            local: WindowsInputInjector::new(),
            shared,
        }
    }

    /// Release what the old route holds, then return the route for this
    /// batch, with the state still locked so nothing interleaves.
    fn begin(&self) -> (MutexGuard<'_, State>, Route) {
        let mut state = lock(&self.shared);
        state.refresh_lock_state();
        let (route, handover) = state.router.begin();
        if !handover.is_empty() {
            self.hand_over(&mut state, &handover);
        }
        (state, route)
    }

    fn hand_over(&self, state: &mut State, handover: &Handover) {
        if handover.release_pipe {
            tracing::info!("input leaves the injector; releasing what it holds");
            let _ = send(state, &ToInjector::ReleaseAll);
        }
        if !handover.release_locally.is_empty() {
            tracing::info!(
                released = handover.release_locally.len(),
                "input moves to the injector; releasing what was pressed locally"
            );
            match self.local.release_held_counted(&handover.release_locally) {
                Ok((accepted, sent)) if accepted == sent => {}
                Ok((accepted, sent)) => {
                    tracing::warn!(accepted, sent, "Windows did not take every local release");
                }
                Err(error) => tracing::warn!(%error, "releasing local input failed"),
            }
        }
    }

    /// Inject `events` on the pipe, one codec batch at a time. Returns the
    /// events not sent because the connection failed (it has then been
    /// dropped); empty when all went.
    fn inject_on_pipe<'a>(
        state: &mut State,
        events: &'a [InputEvent],
        release: bool,
    ) -> &'a [InputEvent] {
        let mut sent = 0;
        for chunk in events.chunks(MAX_BATCH_EVENTS) {
            for batch in pipe_batches(chunk) {
                let message = if release {
                    ToInjector::ReleaseHeld(batch)
                } else {
                    ToInjector::Inject(batch)
                };
                if !send(state, &message) {
                    return &events[sent..];
                }
            }
            sent += chunk.len();
        }
        &[]
    }

    fn inject_locally(
        &self,
        state: &mut State,
        events: &[InputEvent],
        release: bool,
    ) -> Result<(), InputError> {
        let (accepted, sent) = if release {
            self.local.release_held_counted(events)?
        } else {
            self.local.inject_counted(events)?
        };
        state.router.injected_locally(events, accepted == sent);
        check_accepted(accepted, sent)
    }

    fn route_events(&self, events: &[InputEvent], release: bool) -> Result<(), InputError> {
        let (mut state, route) = self.begin();
        let mut remaining = events;
        if route == Route::Pipe {
            remaining = Self::inject_on_pipe(&mut state, events, release);
            if remaining.is_empty() {
                return Ok(());
            }
            // The injector went away mid-batch. Whatever it had pressed it
            // releases as the pipe closes; the rest of the batch goes
            // locally.
            tracing::warn!("the input injector stopped taking input; injecting locally");
        }
        self.inject_locally(&mut state, remaining, release)
    }
}

impl RoutedInputInjector {
    /// Whether input reaches the input desktop now, for the controlling
    /// peer's permit (`None`) or for a peer holding `permit`: the one
    /// decision behind both `can_inject` and `can_inject_for`.
    fn injectable(&self, permit: Option<SecureDesktopPermit>) -> bool {
        if self.local.can_inject() {
            return true;
        }
        // The secure desktop: reachable only through the injector, for a
        // screen this peer may drive. Otherwise the grant is given up as
        // before (feature/87), or a request for one refused (feature/213).
        // Decided without waiting for the injector's report of the switch,
        // which can arrive after this check; the injector still enforces
        // its own routes on whatever it is sent.
        let mut state = lock(&self.shared);
        state.read_lock_state();
        match permit {
            None => state.router.would_serve_secure_desktop(),
            Some(permit) => state.router.would_serve_secure_desktop_for(permit),
        }
    }
}

impl Drop for RoutedInputInjector {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        if let Some(client) = lock(&self.shared).client.take() {
            client.cancel();
        }
    }
}

impl InputInjector for RoutedInputInjector {
    fn inject(&self, events: &[InputEvent]) -> Result<(), InputError> {
        self.route_events(events, false)
    }

    fn release_held(&self, events: &[InputEvent]) -> Result<(), InputError> {
        self.route_events(events, true)
    }

    fn place_cursor(&self, position: CursorPoint) -> Result<(), InputError> {
        let (mut state, route) = self.begin();
        if route == Route::Pipe
            && send(
                &mut state,
                &ToInjector::PlaceCursor(to_pipe_point(position)),
            )
        {
            return Ok(());
        }
        drop(state);
        self.local.place_cursor(position)
    }

    fn can_inject(&self) -> bool {
        self.injectable(None)
    }

    fn can_inject_for(&self, permit: SecureDesktopPermit) -> bool {
        self.injectable(Some(permit))
    }

    fn permit_secure_desktop(&self, permit: SecureDesktopPermit) {
        {
            let mut state = lock(&self.shared);
            state.router.set_permit(permit);
            tracing::info!(?permit, "secure-desktop permit for the controlling peer");
            if !state.router.serves_secure_desktop() {
                secure_cursor::set(None);
            }
        }
        // A permit withdrawn while the injector drives the secure desktop
        // releases what it holds now, not at the next batch, which may never
        // come once the grant is given up.
        drop(self.begin());
    }
}

/// Encode and write one message; on failure, drop the connection.
fn send(state: &mut State, message: &ToInjector) -> bool {
    let Some(client) = state.client.clone() else {
        return false;
    };
    let written = match message.encode_into(&mut state.frame) {
        Ok(_) => client.write_all(&state.frame),
        Err(error) => {
            // The worker's own events broke a codec bound the conversion
            // should have kept; drop the connection rather than guess.
            tracing::warn!(?error, "could not encode input for the injector");
            Err(std::io::Error::other("encode"))
        }
    };
    if let Err(error) = written {
        tracing::warn!(%error, "writing to the input injector failed");
        disconnect(state, &client);
        return false;
    }
    true
}

/// Forget `client` if it is still the connection, so input goes locally.
fn disconnect(state: &mut State, client: &Arc<PipeClient>) {
    if state
        .client
        .as_ref()
        .is_some_and(|current| Arc::ptr_eq(current, client))
    {
        state.client = None;
        state.router.disconnected();
        secure_cursor::set(None);
        client.cancel();
    }
}

fn lock(shared: &Shared) -> MutexGuard<'_, State> {
    shared
        .state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The injector installed beside this executable, if it is.
fn injector_path() -> Option<PathBuf> {
    let path = std::env::current_exe().ok()?.parent()?.join(INJECTOR_EXE);
    path.is_file().then_some(path)
}

/// Connect, verify, and read reports, until told to stop.
fn link_loop(shared: &Shared, expected: &std::path::Path) {
    let session = match current_session_id() {
        Ok(session) => session,
        Err(error) => {
            tracing::warn!(%error, "no session id; the input injector cannot be reached");
            return;
        }
    };
    let mut refused_logged = false;
    while !shared.stop.load(Ordering::SeqCst) {
        match PipeClient::connect(session) {
            Ok(Some(client)) => match client.verify_server(expected) {
                Ok(()) => {
                    refused_logged = false;
                    let client = Arc::new(client);
                    {
                        let mut state = lock(shared);
                        state.client = Some(Arc::clone(&client));
                        state.router.connected();
                    }
                    tracing::info!(session, "connected to the input injector");
                    read_reports(shared, &client);
                    disconnect(&mut lock(shared), &client);
                    tracing::info!("the input injector connection closed");
                }
                Err(refused) => {
                    // Logged once per run of refusals: a squatter would
                    // otherwise log every second.
                    if !refused_logged {
                        tracing::warn!(%refused, "refusing the input injector pipe");
                        refused_logged = true;
                    }
                }
            },
            Ok(None) => {}
            Err(error) => tracing::debug!(%error, "the input injector pipe would not open"),
        }
        std::thread::sleep(RECONNECT_EVERY);
    }
}

/// Read the injector's reports into the router until the connection ends.
/// A malformed report ends it: the injector ships with this worker.
fn read_reports(shared: &Shared, client: &PipeClient) {
    let mut pending: Vec<u8> = Vec::with_capacity(2 * MAX_FRAME_BYTES);
    let mut chunk = [0u8; 1024];
    loop {
        let read = match client.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(read) => read,
        };
        pending.extend_from_slice(&chunk[..read]);
        loop {
            match decode_from_injector(&pending) {
                Ok((report, used)) => {
                    pending.drain(..used);
                    handle_report(shared, &report);
                }
                Err(PipeError::Incomplete { .. }) => break,
                Err(PipeError::Invalid(why)) => {
                    tracing::warn!(?why, "closing the injector pipe on a malformed report");
                    return;
                }
            }
            if shared.stop.load(Ordering::SeqCst) {
                return;
            }
        }
    }
}

fn handle_report(shared: &Shared, report: &FromInjector) {
    match report {
        FromInjector::Routes(routes) => {
            tracing::info!(?routes, "the input injector serves these routes");
        }
        FromInjector::InjectionShort { accepted, sent } => {
            tracing::warn!(
                accepted,
                sent,
                "the input injector's SendInput was cut short"
            );
        }
        FromInjector::Desktop(_) | FromInjector::Cursor(_) => {}
    }
    let mut state = lock(shared);
    if let Some(desktop) = state.router.report(report) {
        state.refresh_lock_state();
        let route = state.router.route();
        tracing::info!(?desktop, ?route, "the input desktop changed");
    }
    // The injector's cursor stands in for the worker's own read only while
    // it serves the secure desktop.
    if state.router.serves_secure_desktop() {
        if let FromInjector::Cursor(point) = report {
            secure_cursor::set(Some(from_pipe_point(*point)));
        }
    } else {
        secure_cursor::set(None);
    }
}
