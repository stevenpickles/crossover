//! The Windows service daemon: the privileged Win32 that `crossover-svc` runs
//! as a `LocalSystem` service (ADR 0011). It launches and supervises the worker
//! (`crossover.exe run`) inside the active user's console session, and, when
//! a machine switch is on, the SYSTEM input injector beside it (ADR 0024).
//!
//! Decision-making lives in the pure [`WorkerSupervisor`] and
//! [`InjectorSupervisor`]; this module is only
//! the glue — the SCM control dispatcher and handler, the
//! WTS/token/`CreateProcessAsUser` launcher, and the event loop that turns OS
//! events into supervisor calls and executes the actions it returns.
//!
//! Security invariant (ADR 0011): the daemon's only inputs are OS session state,
//! its children's exit codes, and its own machine-scoped switches file. It never touches the network, clipboard, or peer
//! data — and `crossover-svc` links no code that could.
//!
//! Untestable in CI (it needs `LocalSystem` privilege and a real logon session),
//! so the risk is concentrated here and kept thin: the branching logic it drives
//! is the separately, exhaustively tested [`WorkerSupervisor`].

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::Mutex;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::time::Instant;

use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{
    DuplicateTokenEx, GetTokenInformation, SecurityImpersonation, SetTokenInformation,
    TOKEN_ALL_ACCESS, TOKEN_DUPLICATE, TOKEN_ELEVATION_TYPE, TOKEN_LINKED_TOKEN,
    TokenElevationType, TokenElevationTypeLimited, TokenLinkedToken, TokenPrimary, TokenSessionId,
};
use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows::Win32::System::RemoteDesktop::{
    WTSGetActiveConsoleSessionId, WTSQueryUserToken, WTSSESSION_NOTIFICATION,
};
use windows::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_PRESHUTDOWN, SERVICE_ACCEPT_SESSIONCHANGE,
    SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_PRESHUTDOWN,
    SERVICE_CONTROL_SESSIONCHANGE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING,
    SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus,
    StartServiceCtrlDispatcherW,
};
use windows::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, GetCurrentProcess,
    GetExitCodeProcess, INFINITE, OpenProcessToken, PROCESS_INFORMATION, STARTUPINFOW,
    TerminateProcess, WaitForMultipleObjects, WaitForSingleObject,
};
use windows::Win32::UI::WindowsAndMessaging::{
    WTS_CONSOLE_CONNECT, WTS_CONSOLE_DISCONNECT, WTS_REMOTE_CONNECT, WTS_REMOTE_DISCONNECT,
    WTS_SESSION_CREATE, WTS_SESSION_LOCK, WTS_SESSION_LOGOFF, WTS_SESSION_LOGON,
    WTS_SESSION_REMOTE_CONTROL, WTS_SESSION_TERMINATE, WTS_SESSION_UNLOCK,
};
use windows::core::{PCWSTR, PWSTR, w};

use crate::injector_supervisor::{
    InjectorAction, InjectorExit, InjectorLaunch, InjectorSupervisor, InjectorSupervisorConfig,
};
use crate::machine_switches::{MachineSwitches, Routes};
use crate::machine_switches_file;
use crate::worker_supervisor::{
    SessionEvent, StopReason, WorkerAction, WorkerExit, WorkerSupervisor, WorkerSupervisorConfig,
};

/// Service key name; must match what [`crate::service::WindowsServiceManager`]
/// registers.
const SERVICE_NAME: PCWSTR = w!("Crossover");

/// The Win32 sentinel `WTSGetActiveConsoleSessionId` returns when no session is
/// attached to the physical console.
const NO_ACTIVE_SESSION: u32 = 0xFFFF_FFFF;

/// `GetExitCodeProcess` reports this while the process is still running.
const STILL_ACTIVE: u32 = 259;

/// How long to wait for a terminated worker to actually exit before moving on.
const TERMINATE_WAIT_MS: u32 = 5_000;

/// The wait hint reported with `SERVICE_STOP_PENDING`: the longest a stop can
/// take — the session-end grace (logoff or shutdown) for the worker to exit
/// by itself, then the
/// bounded wait after terminating it — with margin. It stays inside the SCM's
/// preshutdown timeout, so a shutdown is never held up waiting on this
/// service.
const STOP_WAIT_HINT_MS: u32 = 10_000;

/// Session notifications held between two passes of the supervision loop.
/// They arrive one per logon/logoff, so a handful is the realistic most; the
/// bound only keeps a burst from growing the mailbox without limit. One that
/// does not fit is dropped, and the re-probe that follows every notification
/// still sees the session's state.
const MAX_PENDING_SESSION_EVENTS: usize = 16;

// The SCM invokes the service-main and control-handler as C callbacks with no
// way to pass a Rust context, so the handler thread and the supervision thread
// communicate through these process-globals: the status handle (to report
// state), a manual-reset wake event (to break the supervision loop's wait), and
// a pending-controls mailbox.
static STATUS_HANDLE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static WAKE_EVENT: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static PENDING: Mutex<Pending> = Mutex::new(Pending::new());

/// Which SCM control asked the service to stop. A plain stop (`sc stop`,
/// uninstall) and the machine going down are handled differently: at
/// shutdown nothing may be relaunched and the worker is given time to exit on
/// its own (`StopReason::SystemShutdown`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StopControl {
    Stop,
    /// `SERVICE_CONTROL_PRESHUTDOWN`: the earliest word of a shutdown or
    /// restart the SCM gives a service that asks for it.
    Preshutdown,
    /// `SERVICE_CONTROL_SHUTDOWN`: sent only if preshutdown was not handled.
    Shutdown,
}

/// Controls the handler has received but the loop has not yet processed.
struct Pending {
    stop: Option<StopControl>,
    session_changed: bool,
    /// The kinds of the session-change notifications behind
    /// `session_changed`, by name, bounded by [`MAX_PENDING_SESSION_EVENTS`].
    session_kinds: Vec<&'static str>,
    /// Logon/logoff notifications in arrival order, bounded by
    /// [`MAX_PENDING_SESSION_EVENTS`].
    session_events: Vec<SessionEvent>,
}

impl Pending {
    const fn new() -> Self {
        Self {
            stop: None,
            session_changed: false,
            session_kinds: Vec::new(),
            session_events: Vec::new(),
        }
    }

    /// Record a stop request. A shutdown is never downgraded by a later
    /// plain stop: it decides how the worker is stopped.
    fn note_stop(&mut self, control: StopControl) {
        if !matches!(
            self.stop,
            Some(StopControl::Preshutdown | StopControl::Shutdown)
        ) {
            self.stop = Some(control);
        }
    }

    fn note_session_event(&mut self, event: SessionEvent) {
        if self.session_events.len() < MAX_PENDING_SESSION_EVENTS {
            self.session_events.push(event);
        }
    }
}

/// A `SERVICE_CONTROL_SESSIONCHANGE` event type, named for the log.
fn session_change_kind(event_type: u32) -> &'static str {
    match event_type {
        WTS_CONSOLE_CONNECT => "console connect",
        WTS_CONSOLE_DISCONNECT => "console disconnect",
        WTS_REMOTE_CONNECT => "remote connect",
        WTS_REMOTE_DISCONNECT => "remote disconnect",
        WTS_SESSION_LOGON => "logon",
        WTS_SESSION_LOGOFF => "logoff",
        WTS_SESSION_LOCK => "lock",
        WTS_SESSION_UNLOCK => "unlock",
        WTS_SESSION_REMOTE_CONTROL => "remote control",
        WTS_SESSION_CREATE => "session create",
        WTS_SESSION_TERMINATE => "session terminate",
        _ => "other",
    }
}

/// The lifecycle meaning of a `SERVICE_CONTROL_SESSIONCHANGE` notification:
/// a logon or logoff, naming its session. Every other kind (connect,
/// disconnect, lock, ...) is `None` — the loop answers those by re-probing.
fn session_event(event_type: u32, session: u32) -> Option<SessionEvent> {
    match event_type {
        WTS_SESSION_LOGON => Some(SessionEvent::Logon(session)),
        WTS_SESSION_LOGOFF => Some(SessionEvent::Logoff(session)),
        _ => None,
    }
}

/// Run as the Windows service: hand control to the SCM dispatcher, which calls
/// [`service_main`] on a service thread. Blocks until the service stops.
///
/// This is the entry point `crossover-svc` calls. If the process was not
/// started by the SCM (e.g. launched from a console), the dispatcher fails and
/// this logs and returns.
pub fn run_service_daemon() {
    let mut name = wide("Crossover");
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(name.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        // Null terminator entry.
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(null_mut()),
            lpServiceProc: None,
        },
    ];
    // SAFETY: `table` is a valid, null-terminated service table that outlives
    // the (blocking) dispatcher call; `name` outlives it too.
    if let Err(error) = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } {
        tracing::error!(
            %error,
            "not started by the service control manager; install with \
             `crossover service install` and let the SCM run this binary"
        );
    }
}

/// SCM service entry point. Registers the control handler, reports running, and
/// runs the supervision loop until stopped.
unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
    // SAFETY: SERVICE_NAME is a static wide string; the handler is a valid
    // `extern "system"` function; a null context is allowed.
    let handle = match unsafe {
        RegisterServiceCtrlHandlerExW(SERVICE_NAME, Some(handler_ex), Some(null_mut()))
    } {
        Ok(handle) => handle,
        Err(error) => {
            tracing::error!(%error, "failed to register the service control handler");
            return;
        }
    };
    STATUS_HANDLE.store(handle.0, Ordering::SeqCst);

    // Manual-reset wake event: the handler signals it to break the loop's wait.
    // SAFETY: default attributes; manual-reset, initially non-signaled; no name.
    let wake = match unsafe {
        windows::Win32::System::Threading::CreateEventW(None, true, false, PCWSTR::null())
    } {
        Ok(event) => event,
        Err(error) => {
            tracing::error!(%error, "failed to create the service wake event");
            set_status(SERVICE_STOPPED, 0, 1);
            return;
        }
    };
    WAKE_EVENT.store(wake.0, Ordering::SeqCst);

    set_status(SERVICE_START_PENDING, 0, 0);
    // PRESHUTDOWN, not only SHUTDOWN: preshutdown is the early notice, and
    // the point of taking it is to stop supervising — so nothing is relaunched
    // into a session the restart is tearing down (feature/187) — and to give
    // the worker time to release input before it is stopped. SHUTDOWN stays
    // accepted as the fallback the SCM uses if preshutdown is not delivered.
    set_status(
        SERVICE_RUNNING,
        SERVICE_ACCEPT_STOP
            | SERVICE_ACCEPT_SESSIONCHANGE
            | SERVICE_ACCEPT_SHUTDOWN
            | SERVICE_ACCEPT_PRESHUTDOWN,
        0,
    );

    supervise();

    // Swap to null so nothing double-closes it, then close it once.
    let wake = HANDLE(WAKE_EVENT.swap(null_mut(), Ordering::SeqCst));
    if !wake.is_invalid() {
        // SAFETY: `wake` is the live event handle created above, closed once.
        unsafe {
            let _ = CloseHandle(wake);
        }
    }
    set_status(SERVICE_STOPPED, 0, 0);
}

/// SCM control-request handler. Runs on an SCM-owned thread, so it only records
/// intent and wakes the supervision loop rather than doing work itself.
unsafe extern "system" fn handler_ex(
    control: u32,
    event_type: u32,
    event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    let stop = match control {
        SERVICE_CONTROL_STOP => Some(StopControl::Stop),
        SERVICE_CONTROL_PRESHUTDOWN => Some(StopControl::Preshutdown),
        SERVICE_CONTROL_SHUTDOWN => Some(StopControl::Shutdown),
        _ => None,
    };
    if let Some(stop) = stop {
        lock_pending().note_stop(stop);
        set_status(SERVICE_STOP_PENDING, 0, 0);
        signal_wake();
    } else if control == SERVICE_CONTROL_SESSIONCHANGE {
        // The loop re-queries the active session on wake. A logon or logoff
        // is also passed on by name: a session mid-logoff can still answer
        // the probe, and only the notification says it is going away.
        let notification = event_data.cast::<WTSSESSION_NOTIFICATION>().cast_const();
        // SAFETY: for SERVICE_CONTROL_SESSIONCHANGE the SCM passes a pointer
        // to a WTSSESSION_NOTIFICATION, valid for the duration of this call;
        // it is checked for null and read once, by value, here.
        let session = (!notification.is_null()).then(|| unsafe { (*notification).dwSessionId });
        let mut pending = lock_pending();
        if let Some(event) = session.and_then(|session| session_event(event_type, session)) {
            pending.note_session_event(event);
        }
        pending.session_changed = true;
        if pending.session_kinds.len() < MAX_PENDING_SESSION_EVENTS {
            pending.session_kinds.push(session_change_kind(event_type));
        }
        drop(pending);
        signal_wake();
    }
    0 // NO_ERROR
}

/// The supervision loop: translate OS events into [`WorkerSupervisor`] calls and
/// execute the actions it returns, until it reports [`WorkerAction::Stopped`].
fn supervise() {
    let Some(worker_exe) = worker_exe_path() else {
        tracing::error!("cannot locate crossover.exe next to the service binary");
        return;
    };

    let mut supervisor = WorkerSupervisor::new(WorkerSupervisorConfig::default());
    let start = Instant::now();
    let now_ms = || u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let mut child: Option<Handle> = None;
    let mut injector = Injector::new();

    tracing::info!(path = %worker_exe.display(), "supervision loop starting");
    supervisor.note_active_session(probe_active_session());

    loop {
        // Drive every action that is ready before waiting again.
        loop {
            match supervisor.poll(now_ms()) {
                WorkerAction::Launch(session) => match launch_worker(&worker_exe, session) {
                    Ok(launched) => {
                        tracing::info!(
                            session,
                            pid = launched.pid,
                            "launched worker in user session"
                        );
                        injector.worker_started(session, &launched);
                        child = Some(launched.process);
                    }
                    Err(error) => {
                        tracing::warn!(%error, session, "failed to launch worker");
                        supervisor.note_launch_failed(now_ms());
                    }
                },
                WorkerAction::StopWorker(reason) => {
                    let grace_ms = supervisor.exit_grace_ms(reason);
                    tracing::info!(?reason, grace_ms, "stopping worker");
                    if let Some(handle) = child.take() {
                        let code = stop_child(&handle, grace_ms);
                        log_stopped_worker(reason, code);
                    }
                    supervisor.note_worker_exited(WorkerExit::Clean, now_ms());
                    injector.supervisor.note_worker_stopped();
                }
                WorkerAction::Idle => break,
                WorkerAction::Stopped => {
                    injector.supervisor.note_worker_stopped();
                    injector.drive(now_ms());
                    tracing::info!("supervision loop stopped");
                    return;
                }
            }
        }
        injector.drive(now_ms());

        let timeout_ms = [
            supervisor.wake_deadline(),
            injector.supervisor.wake_deadline(),
        ]
        .into_iter()
        .flatten()
        .min()
        .map(|deadline| deadline.saturating_sub(now_ms()));
        if let Some(delay_ms) = timeout_ms {
            tracing::debug!(delay_ms, "waiting for backoff before next relaunch attempt");
        }
        wait_for_event(&[child.as_ref(), injector.process.as_ref()], timeout_ms);

        // Process controls the handler recorded.
        let (stop, session_changed, session_events, session_kinds) = {
            let mut pending = lock_pending();
            let controls = (
                pending.stop.take(),
                pending.session_changed,
                std::mem::take(&mut pending.session_events),
                std::mem::take(&mut pending.session_kinds),
            );
            pending.session_changed = false;
            controls
        };
        reset_wake();
        if let Some(control) = stop {
            tracing::info!(?control, "service stop requested");
            match control {
                StopControl::Stop => supervisor.request_stop(),
                StopControl::Preshutdown | StopControl::Shutdown => {
                    supervisor.request_system_shutdown();
                }
            }
        }
        for event in session_events {
            tracing::info!(?event, "session lifecycle notified");
            supervisor.note_session_event(event);
        }
        if session_changed {
            let session = probe_active_session();
            tracing::info!(
                ?session,
                kind = %session_kinds.join(", "),
                "session change notified"
            );
            supervisor.note_active_session(session);
        }

        if reap_worker(&mut child, &mut supervisor, now_ms()) {
            injector.supervisor.note_worker_stopped();
        }
        injector.reap(now_ms());
    }
}

/// Reap the worker if it exited, telling the supervisor how it ended.
/// Returns whether it had.
fn reap_worker(child: &mut Option<Handle>, supervisor: &mut WorkerSupervisor, now_ms: u64) -> bool {
    let Some(code) = child.as_ref().and_then(child_exit_code) else {
        return false;
    };
    *child = None;
    let exit = supervisor.classify_exit(code, now_ms);
    let exit_code_hex = format!("{code:#010x}");
    // `crashed` stays in the record for the log readers that key on
    // it, now true only for an actual crash; `exit` says which of
    // the three it was.
    let crashed = exit == WorkerExit::Crashed;
    tracing::info!(exit_code = code, %exit_code_hex, ?exit, crashed, "worker exited");
    supervisor.note_worker_exited(exit, now_ms);
    true
}

/// The input injector child (ADR 0024): its supervisor, its process, and
/// its executable, if installed.
struct Injector {
    supervisor: InjectorSupervisor,
    process: Option<Handle>,
    exe: Option<PathBuf>,
}

impl Injector {
    fn new() -> Self {
        Self {
            supervisor: InjectorSupervisor::new(InjectorSupervisorConfig::default()),
            process: None,
            exe: injector_exe_path(),
        }
    }

    /// A worker was launched: decide its routes, which are all off when the
    /// injector is not installed.
    fn worker_started(&mut self, session: u32, worker: &LaunchedWorker) {
        let routes = if self.exe.is_some() {
            injector_routes(worker.high_integrity)
        } else {
            Routes::default()
        };
        self.supervisor
            .note_worker_started(session, worker.pid, routes);
    }

    /// Carry out every injector action that is ready.
    fn drive(&mut self, now_ms: u64) {
        loop {
            match self.supervisor.poll(now_ms) {
                InjectorAction::Launch(launch) => {
                    // Routes are on only when the executable was found.
                    let Some(exe) = self.exe.as_deref() else {
                        self.supervisor.note_worker_stopped();
                        continue;
                    };
                    match launch_injector(exe, launch) {
                        Ok(handle) => {
                            tracing::info!(
                                session = launch.session,
                                worker_pid = launch.worker_pid,
                                routes = %launch.routes.to_arg(),
                                "launched the input injector"
                            );
                            self.process = Some(handle);
                            self.supervisor.note_launched(now_ms);
                        }
                        Err(error) => {
                            tracing::warn!(%error, "failed to launch the input injector");
                            self.supervisor.note_launch_failed(now_ms);
                        }
                    }
                }
                InjectorAction::Stop => {
                    let grace_ms = self.supervisor.stop_grace_ms();
                    let code = self
                        .process
                        .take()
                        .and_then(|handle| stop_child(&handle, grace_ms));
                    tracing::info!(exit_code = ?code, "stopped the input injector");
                    self.supervisor.note_injector_exited(
                        code.map_or(InjectorExit::Ended, InjectorExit::from_code),
                        now_ms,
                    );
                }
                InjectorAction::Idle => return,
            }
        }
    }

    /// Reap the injector if it exited by itself.
    fn reap(&mut self, now_ms: u64) {
        let Some(code) = self.process.as_ref().and_then(child_exit_code) else {
            return;
        };
        self.process = None;
        let exit = InjectorExit::from_code(code);
        let exit_code_hex = format!("{code:#010x}");
        tracing::info!(exit_code = code, %exit_code_hex, ?exit, "input injector exited");
        self.supervisor.note_injector_exited(exit, now_ms);
    }
}

/// `%SYSTEMDRIVE%\...\crossover.exe`, resolved as a sibling of the running
/// service binary (they ship together).
fn worker_exe_path() -> Option<PathBuf> {
    let service_exe = std::env::current_exe().ok()?;
    Some(service_exe.parent()?.join("crossover.exe"))
}

/// `crossover-desktop-input.exe` beside the service binary, if it is
/// installed. Without it no injector is launched and every route stays off.
fn injector_exe_path() -> Option<PathBuf> {
    let path = std::env::current_exe()
        .ok()?
        .parent()?
        .join("crossover-desktop-input.exe");
    if path.is_file() {
        Some(path)
    } else {
        tracing::info!("the input injector is not installed; its routes stay off");
        None
    }
}

/// The routes a worker may use, from the machine switches and whether the
/// worker runs at high integrity (ADR 0024). An unreadable or untrusted
/// switches file reads as every switch off.
fn injector_routes(worker_high_integrity: bool) -> Routes {
    let switches = machine_switches_file::default_path()
        .and_then(|path| machine_switches_file::read(&path))
        .unwrap_or_else(|error| {
            tracing::warn!(%error, "machine switches unreadable; every route is off");
            MachineSwitches::default()
        });
    let routes = switches.routes(worker_high_integrity);
    tracing::info!(
        routes = %routes.to_arg(),
        worker_high_integrity,
        "input injector routes for this worker"
    );
    routes
}

/// Launch the injector as SYSTEM in the worker's session, on its interactive
/// desktop, serving the worker `launch` names (ADR 0024).
fn launch_injector(injector_exe: &Path, launch: InjectorLaunch) -> windows::core::Result<Handle> {
    let session = launch.session;
    let mut own_token = HANDLE::default();
    // SAFETY: the pseudo-handle needs no closing; `own_token` is a valid
    // out-pointer to a token we then own.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE, &raw mut own_token) }?;
    let own_token = Handle(own_token);

    let mut primary_token = HANDLE::default();
    // SAFETY: `own_token` is live with duplicate rights; `primary_token` is a
    // valid out-pointer to a token we then own.
    unsafe {
        DuplicateTokenEx(
            own_token.0,
            TOKEN_ALL_ACCESS,
            None,
            SecurityImpersonation,
            TokenPrimary,
            &raw mut primary_token,
        )
    }?;
    let primary_token = Handle(primary_token);

    // SAFETY: `primary_token` is live with all access; the buffer
    // is a u32 of the stated size. Moving a token to another session needs
    // SeTcbPrivilege, which LocalSystem holds.
    unsafe {
        SetTokenInformation(
            primary_token.0,
            TokenSessionId,
            (&raw const session).cast(),
            u32::try_from(size_of::<u32>()).unwrap_or(0),
        )
    }?;

    let mut command_line = injector_command_line(injector_exe, launch);
    let mut desktop = wide(r"winsta0\default");
    let startup = STARTUPINFOW {
        cb: u32::try_from(size_of::<STARTUPINFOW>()).unwrap_or(0),
        lpDesktop: PWSTR(desktop.as_mut_ptr()),
        ..Default::default()
    };
    let mut process = PROCESS_INFORMATION::default();

    // SAFETY: `primary_token` is a live primary token; `command_line`,
    // `desktop`, `startup`, and `process` outlive the call. No environment
    // block: the injector inherits the service's, which is all it reads
    // (%ProgramData%).
    unsafe {
        CreateProcessAsUserW(
            Some(primary_token.0),
            PCWSTR::null(),
            Some(PWSTR(command_line.as_mut_ptr())),
            None,
            None,
            false,
            CREATE_NO_WINDOW,
            None,
            PCWSTR::null(),
            &raw const startup,
            &raw mut process,
        )
    }?;

    let _thread = Handle(process.hThread);
    Ok(Handle(process.hProcess))
}

/// `"C:\...\crossover-desktop-input.exe" --worker-pid N --routes R`,
/// null-terminated, as a mutable wide buffer.
fn injector_command_line(injector_exe: &Path, launch: InjectorLaunch) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    let quote = u16::from(b'"');
    let mut line: Vec<u16> = std::iter::once(quote)
        .chain(injector_exe.as_os_str().encode_wide())
        .chain(std::iter::once(quote))
        .collect();
    line.extend(injector_arguments(launch).encode_utf16());
    line.push(0);
    line
}

/// The injector's arguments after its path, with a leading space.
fn injector_arguments(launch: InjectorLaunch) -> String {
    format!(
        " --worker-pid {} --routes {}",
        launch.worker_pid,
        launch.routes.to_arg()
    )
}

/// The active console session, if a user is logged on to it. `None` at the
/// logon screen (session present but no user token) or with no console session.
fn probe_active_session() -> Option<u32> {
    // SAFETY: no preconditions; returns the session id or NO_ACTIVE_SESSION.
    let session = unsafe { WTSGetActiveConsoleSessionId() };
    if session == NO_ACTIVE_SESSION {
        return None;
    }
    let mut token = HANDLE::default();
    // SAFETY: `token` is a valid out-pointer; success means a user is logged on.
    let logged_on = unsafe { WTSQueryUserToken(session, &raw mut token) }.is_ok();
    if logged_on {
        // SAFETY: `token` was populated by the successful query above.
        unsafe {
            let _ = CloseHandle(token);
        }
        Some(session)
    } else {
        None
    }
}

/// Whether a console user's token has a *full* linked token worth launching
/// with. Only the UAC-filtered (`Limited`) token does: `Default` means there is
/// no split token (standard user, UAC disabled, or the built-in Administrator)
/// and `Full` is already the full token — both launch as-is. Pure, so the
/// decision is unit-tested without a real token (ADR 0012).
fn wants_linked_token(elevation: TOKEN_ELEVATION_TYPE) -> bool {
    elevation == TokenElevationTypeLimited
}

/// The console user's *full* (elevated) token when their session token is the
/// UAC-filtered one, so the worker runs at high integrity and can capture and
/// inject over elevated windows (ADR 0012). Returns `None` — the caller falls
/// back to the filtered token, medium-integrity as before — when there is no
/// elevated token (standard user, UAC off, built-in admin) or any query fails.
fn linked_elevated_token(user_token: &Handle) -> Option<Handle> {
    let mut elevation = TokenElevationTypeLimited;
    let mut returned = 0u32;
    // SAFETY: `user_token.0` is a live token with query rights; the out buffer
    // is a valid `TOKEN_ELEVATION_TYPE` of the stated size; `returned` is a
    // valid out-pointer. A failure just falls back (medium integrity).
    unsafe {
        GetTokenInformation(
            user_token.0,
            TokenElevationType,
            Some((&raw mut elevation).cast()),
            u32::try_from(size_of::<TOKEN_ELEVATION_TYPE>()).unwrap_or(0),
            &raw mut returned,
        )
    }
    .ok()?;

    if !wants_linked_token(elevation) {
        return None;
    }

    let mut linked = TOKEN_LINKED_TOKEN::default();
    // SAFETY: as above; the out buffer is a valid `TOKEN_LINKED_TOKEN` of the
    // stated size. On success `linked.LinkedToken` is a token handle we own and
    // must close — wrapped in `Handle` so drop does exactly that.
    unsafe {
        GetTokenInformation(
            user_token.0,
            TokenLinkedToken,
            Some((&raw mut linked).cast()),
            u32::try_from(size_of::<TOKEN_LINKED_TOKEN>()).unwrap_or(0),
            &raw mut returned,
        )
    }
    .ok()?;

    (!linked.LinkedToken.is_invalid()).then(|| Handle(linked.LinkedToken))
}

/// A worker the service launched.
struct LaunchedWorker {
    process: Handle,
    pid: u32,
    /// Whether it runs with the user's full (elevated) token (ADR 0012).
    high_integrity: bool,
}

/// Launch `crossover.exe run` as the user of `session`, in their session and
/// desktop.
fn launch_worker(worker_exe: &Path, session: u32) -> windows::core::Result<LaunchedWorker> {
    let mut user_token = HANDLE::default();
    // SAFETY: valid out-pointer; on success `user_token` is the session user's
    // token, which we own and free.
    unsafe { WTSQueryUserToken(session, &raw mut user_token) }?;
    let user_token = Handle(user_token);

    // Launch at high integrity when the user has a full (elevated) linked token,
    // so the worker's low-level hooks and injection reach elevated windows
    // (ADR 0012). A standard user (or UAC-off session) has none — fall back to
    // the filtered token and run medium-integrity, exactly as ADR 0011 did.
    let elevated = linked_elevated_token(&user_token);
    let launch_token = elevated.as_ref().unwrap_or(&user_token);
    tracing::info!(
        high_integrity = elevated.is_some(),
        "selected worker launch token"
    );

    let mut primary_token = HANDLE::default();
    // SAFETY: `launch_token` is live; a primary token is required for
    // CreateProcessAsUser. `primary_token` is a valid out-pointer we then own.
    unsafe {
        DuplicateTokenEx(
            launch_token.0,
            TOKEN_ALL_ACCESS,
            None,
            SecurityImpersonation,
            TokenPrimary,
            &raw mut primary_token,
        )
    }?;
    let primary_token = Handle(primary_token);

    // The user's environment block so the worker sees %APPDATA% etc. Best
    // effort: on failure the worker inherits the service environment.
    let mut env_ptr: *mut c_void = null_mut();
    // SAFETY: valid out-pointer; `primary_token` is live.
    let env = unsafe { CreateEnvironmentBlock(&raw mut env_ptr, Some(primary_token.0), false) }
        .is_ok()
        .then_some(EnvBlock(env_ptr));

    let mut command_line = worker_command_line(worker_exe);
    let mut desktop = wide(r"winsta0\default");
    let startup = STARTUPINFOW {
        cb: u32::try_from(size_of::<STARTUPINFOW>()).unwrap_or(0),
        lpDesktop: PWSTR(desktop.as_mut_ptr()),
        ..Default::default()
    };
    let mut process = PROCESS_INFORMATION::default();

    // SAFETY: `primary_token` is a live primary token; `command_line`, `desktop`,
    // `startup`, and `process` outlive the call; the environment pointer, when
    // present, is a valid Unicode block matching CREATE_UNICODE_ENVIRONMENT.
    unsafe {
        CreateProcessAsUserW(
            Some(primary_token.0),
            PCWSTR::null(),
            Some(PWSTR(command_line.as_mut_ptr())),
            None,
            None,
            false,
            CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
            env.as_ref().map(|block| block.0.cast_const()),
            PCWSTR::null(),
            &raw const startup,
            &raw mut process,
        )
    }?;

    // We do not use the primary thread handle; close it. Keep the process
    // handle to wait on and terminate.
    let _thread = Handle(process.hThread);
    Ok(LaunchedWorker {
        process: Handle(process.hProcess),
        pid: process.dwProcessId,
        high_integrity: elevated.is_some(),
    })
}

/// `"C:\...\crossover.exe" run`, null-terminated, as a mutable wide buffer
/// (`CreateProcessAsUserW` may write to the command line).
fn worker_command_line(worker_exe: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    let quote = u16::from(b'"');
    let mut line: Vec<u16> = std::iter::once(quote)
        .chain(worker_exe.as_os_str().encode_wide())
        .chain(std::iter::once(quote))
        .collect();
    line.extend(" run".encode_utf16());
    line.push(0);
    line
}

/// Stop the worker: give it up to `grace_ms` to exit by itself (zero: no
/// wait), then terminate it and wait (bounded) for it to go. Returns its exit
/// code if it has one by then.
fn stop_child(child: &Handle, grace_ms: u64) -> Option<u32> {
    if grace_ms > 0 {
        let grace = u32::try_from(grace_ms)
            .unwrap_or(u32::MAX)
            .min(STOP_WAIT_HINT_MS);
        // SAFETY: `child.0` is a live process handle with synchronize rights
        // (CreateProcessAsUser grants full access to the returned handle).
        unsafe {
            let _ = WaitForSingleObject(child.0, grace);
        }
    }
    if child_exit_code(child).is_none() {
        // SAFETY: as above; terminate rights come with the same full access.
        unsafe {
            let _ = TerminateProcess(child.0, 1);
            let _ = WaitForSingleObject(child.0, TERMINATE_WAIT_MS);
        }
    }
    child_exit_code(child)
}

/// Record how a worker the service stopped actually ended. At logoff or
/// shutdown the worker usually exits by itself inside the grace, with the
/// session-ended code (75, `WorkerExit::SESSION_ENDED`) once it has released
/// input; exit code 1 is the service's own `TerminateProcess`.
fn log_stopped_worker(reason: StopReason, code: Option<u32>) {
    if let Some(code) = code {
        let exit_code_hex = format!("{code:#010x}");
        tracing::info!(?reason, exit_code = code, %exit_code_hex, "stopped worker exited");
    } else {
        tracing::warn!(?reason, "stopped worker had not exited after termination");
    }
}

/// The worker's exit code, or `None` while it is still running.
fn child_exit_code(child: &Handle) -> Option<u32> {
    let mut code = 0u32;
    // SAFETY: `child.0` is a live process handle; `code` is a valid out-pointer.
    unsafe { GetExitCodeProcess(child.0, &raw mut code) }.ok()?;
    (code != STILL_ACTIVE).then_some(code)
}

/// Block until the wake event fires, a child exits, or the timeout elapses.
fn wait_for_event(children: &[Option<&Handle>], timeout_ms: Option<u64>) {
    let wake = HANDLE(WAKE_EVENT.load(Ordering::SeqCst));
    let mut handles: Vec<HANDLE> = Vec::with_capacity(children.len() + 1);
    handles.extend(children.iter().flatten().map(|handle| handle.0));
    handles.push(wake);
    let timeout = timeout_ms.map_or(INFINITE, |ms| u32::try_from(ms).unwrap_or(INFINITE));
    // SAFETY: every handle in the slice is live for the duration of the wait.
    unsafe {
        let _ = WaitForMultipleObjects(&handles, false, timeout);
    }
}

/// Reset the manual-reset wake event after draining pending controls.
fn reset_wake() {
    let wake = HANDLE(WAKE_EVENT.load(Ordering::SeqCst));
    if !wake.is_invalid() {
        // SAFETY: `wake` is the live manual-reset event created in service_main.
        unsafe {
            let _ = windows::Win32::System::Threading::ResetEvent(wake);
        }
    }
}

/// Signal the wake event so the supervision loop re-evaluates.
fn signal_wake() {
    let wake = HANDLE(WAKE_EVENT.load(Ordering::SeqCst));
    if !wake.is_invalid() {
        // SAFETY: `wake` is the live manual-reset event created in service_main.
        unsafe {
            let _ = windows::Win32::System::Threading::SetEvent(wake);
        }
    }
}

/// Report a service state to the SCM. `accepted` is honored only in the running
/// state; `exit_code` is the Win32 exit code for a failed stop.
fn set_status(
    state: windows::Win32::System::Services::SERVICE_STATUS_CURRENT_STATE,
    accepted: u32,
    exit_code: u32,
) {
    let handle = SERVICE_STATUS_HANDLE(STATUS_HANDLE.load(Ordering::SeqCst));
    if handle.0.is_null() {
        return;
    }
    let mut status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            accepted
        } else {
            0
        },
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        // Only a pending state carries a hint; a stop can wait out the
        // shutdown grace, so the SCM is told how long that may take.
        dwWaitHint: if state == SERVICE_STOP_PENDING {
            STOP_WAIT_HINT_MS
        } else {
            0
        },
    };
    // SAFETY: `handle` is the live status handle from RegisterServiceCtrlHandlerEx;
    // `status` is a valid, fully-initialized SERVICE_STATUS.
    unsafe {
        let _ = SetServiceStatus(handle, &raw mut status);
    }
}

/// Lock the pending-controls mailbox, recovering from poisoning (a panicked
/// holder must not wedge the handler or loop).
fn lock_pending() -> std::sync::MutexGuard<'static, Pending> {
    PENDING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// UTF-16, null-terminated.
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Owns a Win32 `HANDLE` and closes it on drop.
struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` is a handle we own, closed exactly once at drop.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Owns a user environment block and destroys it on drop.
struct EnvBlock(*mut c_void);

impl Drop for EnvBlock {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` came from a successful CreateEnvironmentBlock and
            // is destroyed exactly once.
            unsafe {
                let _ = DestroyEnvironmentBlock(self.0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        InjectorLaunch, MAX_PENDING_SESSION_EVENTS, Pending, Routes, STOP_WAIT_HINT_MS,
        StopControl, TERMINATE_WAIT_MS, injector_arguments, session_event, wants_linked_token,
    };
    use crate::worker_supervisor::{SessionEvent, WorkerSupervisorConfig};
    use windows::Win32::Security::{
        TokenElevationTypeDefault, TokenElevationTypeFull, TokenElevationTypeLimited,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        WTS_CONSOLE_CONNECT, WTS_SESSION_LOCK, WTS_SESSION_LOGOFF, WTS_SESSION_LOGON,
        WTS_SESSION_UNLOCK,
    };

    #[test]
    fn session_change_kinds_are_named_in_words() {
        use super::session_change_kind;
        assert_eq!(session_change_kind(WTS_SESSION_LOCK), "lock");
        assert_eq!(session_change_kind(WTS_SESSION_UNLOCK), "unlock");
        assert_eq!(session_change_kind(WTS_SESSION_LOGON), "logon");
        assert_eq!(session_change_kind(WTS_SESSION_LOGOFF), "logoff");
        assert_eq!(session_change_kind(WTS_CONSOLE_CONNECT), "console connect");
        assert_eq!(session_change_kind(9999), "other");
    }

    #[test]
    fn only_logon_and_logoff_carry_lifecycle_meaning() {
        assert_eq!(
            session_event(WTS_SESSION_LOGON, 3),
            Some(SessionEvent::Logon(3))
        );
        assert_eq!(
            session_event(WTS_SESSION_LOGOFF, 3),
            Some(SessionEvent::Logoff(3))
        );
        assert_eq!(session_event(WTS_CONSOLE_CONNECT, 3), None);
        assert_eq!(session_event(WTS_SESSION_LOCK, 3), None);
    }

    /// A worker that will not exit by itself (one waiting out a logoff) is
    /// terminated, and the whole stop fits the hint given to the SCM.
    #[test]
    fn the_longest_worker_stop_fits_the_stop_wait_hint() {
        let grace = WorkerSupervisorConfig::default().session_end_exit_grace_ms;
        assert!(grace + u64::from(TERMINATE_WAIT_MS) < u64::from(STOP_WAIT_HINT_MS));
    }

    #[test]
    fn a_shutdown_is_never_downgraded_to_a_plain_stop() {
        let mut pending = Pending::new();
        pending.note_stop(StopControl::Stop);
        pending.note_stop(StopControl::Preshutdown);
        pending.note_stop(StopControl::Stop);
        assert_eq!(pending.stop, Some(StopControl::Preshutdown));
        pending.note_stop(StopControl::Shutdown);
        assert_eq!(pending.stop, Some(StopControl::Preshutdown));
    }

    #[test]
    fn pending_session_events_are_bounded_and_ordered() {
        let mut pending = Pending::new();
        for session in 0..u32::try_from(MAX_PENDING_SESSION_EVENTS * 2).unwrap_or(u32::MAX) {
            pending.note_session_event(SessionEvent::Logoff(session));
        }
        assert_eq!(pending.session_events.len(), MAX_PENDING_SESSION_EVENTS);
        assert_eq!(pending.session_events[0], SessionEvent::Logoff(0));
    }

    #[test]
    fn only_a_filtered_token_has_a_full_linked_token_to_launch_with() {
        // The UAC-filtered admin token elevates via its linked full token; a
        // standard user / UAC-off session (Default) and an already-full token
        // launch as-is (ADR 0012).
        assert!(wants_linked_token(TokenElevationTypeLimited));
        assert!(!wants_linked_token(TokenElevationTypeDefault));
        assert!(!wants_linked_token(TokenElevationTypeFull));
    }

    #[test]
    fn the_injector_is_told_its_worker_and_routes_in_the_form_it_accepts() {
        let routes = Routes {
            user_desktop: true,
            sign_in_screen: false,
            elevation_prompt: true,
        };
        let arguments = injector_arguments(InjectorLaunch {
            session: 3,
            worker_pid: 4242,
            routes,
        });
        let words: Vec<&str> = arguments.split_whitespace().collect();
        assert_eq!(words[..3], ["--worker-pid", "4242", "--routes"]);
        assert_eq!(words.len(), 4);
        assert_eq!(Routes::from_arg(words[3]), Ok(routes));
    }
}
