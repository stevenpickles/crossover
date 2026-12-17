//! Windows implementations of the `crossover-platform` traits.
//!
//! Win32 implementations live behind `#[cfg(windows)]`; on other targets
//! the crate compiles as an empty shell so tri-OS CI can build the whole
//! workspace (docs/ARCHITECTURE.md §2, §4; platform risks in
//! docs/SPECIFICATION.md §6).
//!
//! This is the workspace's designated home for `unsafe` (Win32 FFI): every
//! unsafe block carries a SAFETY comment and is exercised by platform tests
//! on Windows CI (NFR-6, docs/TESTING.md §1.6).

#[cfg(windows)]
pub mod capture;
#[cfg(windows)]
pub mod clipboard;
#[cfg(windows)]
pub mod cursor;
#[cfg(windows)]
pub mod display;
// The SYSTEM input injector's pipe, worker handle, and input-desktop
// primitives (ADR 0024).
#[cfg(windows)]
pub mod desktop_input;
// Conversions between the platform's input events and the desktop pipe's
// (ADR 0024): pure and deliberately not Windows-gated, for `edid`'s reason.
pub mod desktop_events;
// Pure DIB header arithmetic, deliberately not Windows-gated so the fuzz
// harness can build it on Linux: the one image computation that
// peer-originated bytes reach (ADR 0016's 2026-09-28 amendment).
pub mod dib;
// Pure EDID parsing (ADR 0018), deliberately not Windows-gated so the
// bytes-in/size-out half is compiled and unit-tested on every CI OS even
// though only the Windows backend can fetch the bytes — the same reasoning
// as `worker_supervisor` below.
pub mod edid;
#[cfg(windows)]
pub mod file_blob;
#[cfg(windows)]
pub mod image_convert;
// Pure routing of injected input between the worker and the injector
// (ADR 0024), not Windows-gated.
pub mod injection_route;
// Pure injector supervision (ADR 0024), not Windows-gated, like
// `worker_supervisor`.
pub mod injector_supervisor;
#[cfg(windows)]
pub mod input;
#[cfg(windows)]
pub mod keymap;
#[cfg(windows)]
pub mod link;
// The SYSTEM injector's machine switches (ADR 0024): the file format, the
// route rule, and the trust rule are pure and deliberately not
// Windows-gated, for `edid`'s reason; reading and writing the file is the
// Windows-only half beside it.
pub mod machine_switches;
#[cfg(windows)]
pub mod machine_switches_file;
// Pure monitor-identity canonicalisation and its cache (ADR 0018),
// deliberately not Windows-gated for `edid`'s reason: the string-in /
// id-out half and the refresh rules are tested on every CI OS, though only
// the Windows backend can fetch the device paths they consume.
pub mod monitor_identity;
// Pure reserved-chord rule (ADR 0007's 2026-12-01 addendum), deliberately
// not Windows-gated for `edid`'s reason: the keyboard hook's Win+L decision
// is unit-tested on every CI OS, though only the Windows hook calls it.
pub mod reserved_chord;
#[cfg(windows)]
pub mod routed_input;
#[cfg(windows)]
mod secure_cursor;

#[cfg(windows)]
pub mod power;
/// Bounded shutdown for the Win32 message-pump threads (see the module).
/// Windows-gated with its callers: it logs through `tracing`, which is a
/// dependency only on Windows.
#[cfg(windows)]
mod pump;
#[cfg(windows)]
pub mod secure_storage;
#[cfg(windows)]
pub mod service;
#[cfg(windows)]
pub mod service_daemon;
// Keys held when capture starts (ADR 0007, feature/197). Pure, deliberately
// not Windows-gated for `edid`'s reason: unit-tested on every CI OS, though
// only the Windows hook calls it.
pub mod seeded_keys;
// End-of-session coordination between the capture window and the
// application (feature/187). Plain `std`, deliberately not Windows-gated, so
// it is unit-tested on every CI OS and the application can register its
// listener unconditionally; only the Windows capture window ever fires it.
pub mod session_end;
#[cfg(windows)]
pub mod spool;
#[cfg(windows)]
pub mod stdio;
#[cfg(all(windows, test))]
mod test_support;
#[cfg(windows)]
pub mod virtual_file;
// Pure watchdog logic (ADR 0011), deliberately not Windows-gated so it is
// compiled and unit-tested on every CI OS even though only the Windows daemon
// drives it.
pub mod worker_supervisor;

#[cfg(windows)]
pub use capture::WindowsInputCapture;
#[cfg(windows)]
pub use clipboard::WindowsClipboard;
#[cfg(windows)]
pub use cursor::{WindowsCursorMask, restore_system_cursors};
#[cfg(windows)]
pub use display::WindowsDisplayInfo;
#[cfg(windows)]
pub use file_blob::WindowsFileBlobBuilder;
#[cfg(windows)]
pub use image_convert::WicImageConverter;

/// Restore the default system cursors — a no-op off Windows, where there is
/// no cursor masking. Called on shutdown so a quit never leaves the cursor
/// blanked (ADR 0009).
#[cfg(not(windows))]
pub fn restore_system_cursors() {}
#[cfg(windows)]
pub use input::WindowsInputInjector;
#[cfg(windows)]
pub use link::WindowsLinkStateProbe;
#[cfg(windows)]
pub use power::WindowsResumeSource;
#[cfg(windows)]
pub use routed_input::RoutedInputInjector;
#[cfg(windows)]
pub use secure_storage::DpapiSecureStorage;
#[cfg(windows)]
pub use service::WindowsServiceManager;
#[cfg(windows)]
pub use service_daemon::run_service_daemon;
#[cfg(windows)]
pub use spool::WindowsSpoolStorage;
#[cfg(windows)]
pub use stdio::ensure_standard_streams;
#[cfg(windows)]
pub use virtual_file::WindowsVirtualFiles;
pub use worker_supervisor::{
    SessionEvent, SessionId, WorkerAction, WorkerExit, WorkerSupervisor, WorkerSupervisorConfig,
};

/// Repoint invalid standard streams so output never panics in a console-less
/// session — a no-op off Windows, where a service-launched process still has
/// usable streams (ADR 0011).
#[cfg(not(windows))]
pub fn ensure_standard_streams() {}

/// Make this process **per-monitor DPI aware** (R-3), so display geometry
/// and cursor coordinates are real pixels across mixed-DPI monitors rather
/// than the OS's scaled, virtualized values (ADR 0007, ADR 0009). Call
/// once at startup, before any window, hook, or metric read — after that
/// the context is fixed for the process.
///
/// A failure (already set, or an OS too old for the V2 context) is
/// non-fatal: coordinates stay virtualized, which still works, only less
/// precisely on mixed-DPI setups.
#[cfg(windows)]
pub fn set_process_dpi_awareness() {
    use windows::Win32::UI::HiDpi::{
        DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext,
    };
    // SAFETY: SetProcessDpiAwarenessContext has no preconditions; it is
    // safe to call once at process start and returns an error rather than
    // faulting if the context cannot be applied.
    let result =
        unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
    if let Err(error) = result {
        tracing::warn!(%error, "could not set per-monitor DPI awareness; coordinates may be scaled");
    }
}

/// No-op off Windows: DPI awareness is a Win32 concept.
#[cfg(not(windows))]
pub fn set_process_dpi_awareness() {}

/// Whether this thread runs per-monitor DPI aware, as
/// [`set_process_dpi_awareness`] makes a process. For tests that check a
/// binary sets it.
#[cfg(windows)]
#[must_use]
pub fn process_is_per_monitor_dpi_aware() -> bool {
    use windows::Win32::UI::HiDpi::{
        DPI_AWARENESS_PER_MONITOR_AWARE, GetAwarenessFromDpiAwarenessContext,
        GetThreadDpiAwarenessContext,
    };
    // SAFETY: both calls only read the calling thread's DPI context.
    let awareness = unsafe { GetAwarenessFromDpiAwarenessContext(GetThreadDpiAwarenessContext()) };
    awareness == DPI_AWARENESS_PER_MONITOR_AWARE
}

/// One-line statement of this crate's responsibility.
pub const CRATE_PURPOSE: &str =
    "Win32 implementations of the crossover-platform traits (docs/ARCHITECTURE.md §4)";

#[cfg(test)]
mod tests {
    use super::CRATE_PURPOSE;

    #[test]
    fn crate_purpose_is_stated() {
        assert!(!CRATE_PURPOSE.is_empty());
    }
}
