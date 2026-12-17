//! Platform secure-storage selection for the binary.
//!
//! The composition root is the one place allowed to name a platform crate
//! (docs/ARCHITECTURE.md §2): everything else sees `dyn SecureStorage`.

use crossover_platform::SecureStorage;

/// Open the platform's secure storage.
///
/// # Errors
///
/// On Windows, if the per-user location cannot be determined. On macOS,
/// never at open — the Keychain is reached per call, and a locked or
/// refusing keychain surfaces there (ADR 0020). On Linux, always: its
/// `SecureStorage` backend arrives with the Linux port (docs/ROADMAP.md
/// Phase 9.2), and pretending otherwise would violate the
/// no-silent-plaintext-fallback contract.
// One signature for every platform: on macOS the open itself cannot fail,
// but on Windows and Linux it can, and callers handle one shape.
#[cfg_attr(target_os = "macos", allow(clippy::unnecessary_wraps))]
pub fn open_secure_storage() -> anyhow::Result<Box<dyn SecureStorage>> {
    #[cfg(windows)]
    {
        use anyhow::Context;
        let storage = crossover_platform_windows::DpapiSecureStorage::in_default_location()
            .context("locating per-user secure storage")?;
        Ok(Box::new(storage))
    }
    #[cfg(target_os = "macos")]
    {
        Ok(Box::new(
            crossover_platform_macos::KeychainSecureStorage::for_current_user(),
        ))
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        anyhow::bail!(
            "secure storage is not implemented for this platform yet \
             (the Linux port is Phase 9.2 — docs/ROADMAP.md)"
        )
    }
}

/// Open the platform's local link-state probe (docs/ARCHITECTURE.md §10).
///
/// Infallible on every platform, unlike its neighbours here: this is a
/// diagnostic, and a run that cannot tell whether its NIC is up is still a
/// perfectly good run. Platforms with no implementation get the honest
/// fallback, which answers `Unknown` and logs it as such — never `Up`.
#[must_use]
pub fn open_link_state_probe() -> std::sync::Arc<dyn crossover_platform::LinkStateProbe> {
    #[cfg(windows)]
    {
        std::sync::Arc::new(crossover_platform_windows::WindowsLinkStateProbe)
    }
    #[cfg(not(windows))]
    {
        std::sync::Arc::new(crossover_platform::UnknownLinkStateProbe)
    }
}

/// Open the platform's system-resume source (docs/ARCHITECTURE.md §5.3).
///
/// Infallible here for the same reason as the link probe: a run that
/// cannot hear the machine wake still works, it just reconnects after a
/// wake at keepalive speed. Platforms with no implementation get the
/// fallback that never reports a resume — exactly the behaviour before
/// resume notification existed.
#[must_use]
pub fn open_resume_source() -> Box<dyn crossover_platform::SystemResumeSource> {
    #[cfg(windows)]
    {
        Box::new(crossover_platform_windows::WindowsResumeSource)
    }
    #[cfg(not(windows))]
    {
        Box::new(crossover_platform::NoResumeSource)
    }
}

/// Open the platform clipboard provider.
///
/// # Errors
///
/// On Windows, if clipboard observation cannot be established. On other
/// platforms, always — their providers arrive with their ports
/// (docs/ROADMAP.md Phase 9).
pub fn open_clipboard_provider()
-> anyhow::Result<std::sync::Arc<dyn crossover_platform::ClipboardProvider>> {
    #[cfg(windows)]
    {
        use anyhow::Context;
        let provider = crossover_platform_windows::WindowsClipboard::new()
            .context("starting clipboard observation")?;
        Ok(std::sync::Arc::new(provider))
    }
    #[cfg(target_os = "macos")]
    {
        use anyhow::Context;
        let provider = crossover_platform_macos::MacClipboard::new()
            .context("starting clipboard observation")?;
        Ok(std::sync::Arc::new(provider))
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        anyhow::bail!(
            "the clipboard is not implemented for this platform yet \
             (the Linux port is Phase 9.2 — docs/ROADMAP.md)"
        )
    }
}

/// Open the protected spool peer files are received into (ADR 0015), and
/// sweep whatever a previous run left in it.
///
/// Never fatal, and never fails the run: a spool that cannot be opened
/// means **file receive is off for this run** and everything else works
/// exactly as before. It is also never repaired by deleting what is
/// there — deleting whatever sits at the spool path is precisely the
/// operation SECURITY.md F15 defends against, so the diagnostic names the
/// path and leaves it to the user.
///
/// The sweep is unconditional and part of opening: entries from a previous
/// run cannot correspond to the current clipboard, so nothing from before
/// this process is reachable, and an unpasted delivery does not survive a
/// restart by construction rather than by intention (ADR 0015).
#[must_use]
pub fn open_spool() -> Option<std::sync::Arc<dyn crossover_platform::SpoolStorage>> {
    #[cfg(windows)]
    {
        use crossover_platform::SpoolStorage;

        let spool = match crossover_platform_windows::WindowsSpoolStorage::in_default_location() {
            Ok(spool) => spool,
            Err(error) => {
                tracing::warn!(
                    %error,
                    "file receive is disabled for this run; text and images are unaffected"
                );
                eprintln!("File receive is disabled for this run: {error}");
                return None;
            }
        };
        match spool.sweep() {
            Ok(report) => {
                if !report.removed.is_empty() || !report.retained.is_empty() {
                    tracing::info!(
                        removed = report.removed.len(),
                        removed_bytes = report.removed_bytes,
                        retained = report.retained.len(),
                        "swept the spool of a previous run's entries"
                    );
                }
                if !report.retained.is_empty() {
                    // Something in the spool root is not ours to remove —
                    // a planted directory, or an entry held open. Worth a
                    // warning: nothing else writes there (F15).
                    tracing::warn!(
                        retained = ?report.retained,
                        "objects remain in the spool root after the startup sweep"
                    );
                }
            }
            Err(error) => tracing::warn!(%error, "the spool could not be swept at startup"),
        }
        Some(std::sync::Arc::new(spool))
    }
    #[cfg(not(windows))]
    {
        // No protected spool off Windows yet, and no unprotected fallback:
        // ADR 0015 leaves the Linux answer open, and an ordinary directory
        // would void the guarantee the spool exists to make.
        None
    }
}

/// Open the mechanism a received file is offered to for pasting (ADR
/// 0015), served from `spool`.
///
/// `None` where this platform has no virtual-file paste, and `None` also
/// when the spool could not be opened — the two go together, because a
/// paste mechanism with nothing to serve from is not a capability. File
/// receive is then reported unsupported rather than accepted and left
/// unusable.
#[must_use]
pub fn open_virtual_files(
    spool: Option<&std::sync::Arc<dyn crossover_platform::SpoolStorage>>,
) -> Option<std::sync::Arc<dyn crossover_platform::VirtualFileClipboard>> {
    let spool = spool?;
    #[cfg(windows)]
    {
        match crossover_platform_windows::WindowsVirtualFiles::new(std::sync::Arc::clone(spool)) {
            Ok(files) => Some(std::sync::Arc::new(files)),
            Err(error) => {
                // Not fatal, and not silent: everything else keeps
                // working, and file receive turns itself off for the run
                // rather than accepting transfers nobody could paste.
                tracing::warn!(
                    %error,
                    "virtual file paste is unavailable; file receive is disabled for this run"
                );
                eprintln!("File receive is disabled for this run: {error}");
                None
            }
        }
    }
    #[cfg(not(windows))]
    {
        // ADR 0015 leaves the Linux answer open (X11 and Wayland have no
        // promised-file mechanism) and the macOS one unwritten. Reporting
        // the capability absent is the honest option; a drop folder is a
        // per-platform decision with its own threat entries, not something
        // to fall into here.
        let _ = spool;
        None
    }
}

/// Open the thing that packs a local file selection into one offerable
/// blob (ADR 0015, "Sender side").
///
/// `None` where this platform has no sending half, which is the honest
/// answer rather than a portable `std::fs` walk: a portable walk cannot
/// see a junction — `FILE_ATTRIBUTE_REPARSE_POINT` covers mount points
/// that `symlink_metadata` reports as an ordinary directory — so it would
/// satisfy the signature while voiding the refusal the security argument
/// rests on.
#[must_use]
// The `Option` is the cross-platform shape, not a redundant wrapper: it is
// `None` on every platform without a sending half, and clippy only sees
// the one branch this build compiles.
#[cfg_attr(windows, allow(clippy::unnecessary_wraps))]
pub fn open_file_blob_builder() -> Option<std::sync::Arc<dyn crossover_platform::FileBlobBuilder>> {
    #[cfg(windows)]
    {
        Some(std::sync::Arc::new(
            crossover_platform_windows::WindowsFileBlobBuilder::new(),
        ))
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Open the platform display-info provider (primary-display geometry and
/// cursor position, ADR 0009).
///
/// # Errors
///
/// Always, on non-Windows platforms: display enumeration is Windows-first
/// (macOS/Linux arrive in later phases — docs/ROADMAP.md).
#[cfg(windows)]
// The Windows provider is infallible to construct; the `Result` matches
// the fallible non-Windows signature and the other `open_*` openers.
#[allow(clippy::unnecessary_wraps)]
pub fn open_display() -> anyhow::Result<std::sync::Arc<dyn crossover_platform::DisplayInfo>> {
    Ok(std::sync::Arc::new(
        crossover_platform_windows::WindowsDisplayInfo::new(),
    ))
}

/// Open the platform's image converter (ADR 0016): what turns this
/// machine's own clipboard image into a format a peer installs. `None`
/// where there is none yet, which the clipboard driver answers by refusing
/// such an image observably.
#[must_use]
// One signature for every platform: always `Some` on Windows today, `None`
// where there is no converter yet.
#[cfg_attr(windows, allow(clippy::unnecessary_wraps))]
pub fn open_image_converter() -> Option<std::sync::Arc<dyn crossover_platform::ImageConverter>> {
    #[cfg(windows)]
    {
        Some(std::sync::Arc::new(
            crossover_platform_windows::WicImageConverter,
        ))
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Open the platform display-info provider.
///
/// On macOS, until its display slice lands (docs/ROADMAP.md Phase 9.1): a
/// backend that answers every query "unavailable". Nothing is stated to
/// the peer about this machine's screens, so the peer derives no crossing
/// into it — the right shape for a clipboard-only run
/// ([`INPUT_AVAILABLE`]).
#[cfg(target_os = "macos")]
// Infallible here, like the Windows provider; the `Result` matches the
// other platforms' signature.
#[allow(clippy::unnecessary_wraps)]
pub fn open_display() -> anyhow::Result<std::sync::Arc<dyn crossover_platform::DisplayInfo>> {
    Ok(std::sync::Arc::new(
        crossover_platform::UnavailableDisplayInfo,
    ))
}

/// Open the platform display-info provider.
///
/// # Errors
///
/// Always, on Linux: its port is Phase 9.2 (docs/ROADMAP.md).
#[cfg(not(any(windows, target_os = "macos")))]
pub fn open_display() -> anyhow::Result<std::sync::Arc<dyn crossover_platform::DisplayInfo>> {
    anyhow::bail!(
        "display enumeration is not implemented for this platform yet \
         (the Linux port is Phase 9.2 — docs/ROADMAP.md)"
    )
}

/// Whether this platform can capture and inject input yet.
///
/// `false` on macOS until its input slice lands (docs/ROADMAP.md Phase
/// 9.1): `crossover run` then starts **clipboard-only** — no control
/// driver, no cursor mask, no screens stated to the peer — instead of
/// refusing to start. A control request the peer sends goes unanswered and
/// times out on the peer's side with its existing diagnostic, and this
/// side logs why. Temporary by design (maintainer decision, 2026-09-28):
/// it disappears with the input slice, and no wire change was made for it.
pub const INPUT_AVAILABLE: bool = cfg!(windows);

/// Open the platform pointer-input capture and injector.
///
/// Returned together because control transfer needs both, and both are
/// Windows-only until the Phase 9 ports (docs/ROADMAP.md). The capture provider
/// owns a pump thread from construction; it installs no hook until the
/// control engine first grants control.
///
/// # Errors
///
/// On Windows, if the capture pump thread or its window cannot be
/// created. On other platforms, always — injection and capture arrive
/// with those platforms in later phases.
#[cfg(windows)]
pub fn open_input() -> anyhow::Result<(
    std::sync::Arc<dyn crossover_platform::InputCapture>,
    std::sync::Arc<dyn crossover_platform::InputInjector>,
)> {
    use anyhow::Context;
    let capture =
        crossover_platform_windows::WindowsInputCapture::new().context("starting input capture")?;
    // Through the SYSTEM injector where it serves the desktop with input
    // (ADR 0024), and SendInput everywhere else.
    let injector = crossover_platform_windows::RoutedInputInjector::new();
    Ok((std::sync::Arc::new(capture), std::sync::Arc::new(injector)))
}

/// Open the local cursor mask (ADR 0009): hides the controller's frozen,
/// edge-pinned cursor while it drives the peer, so only the peer's cursor
/// is visible. Never fails — masking is a display nicety, so a platform
/// that cannot create the overlay falls back to no masking and control
/// still works.
#[cfg(windows)]
#[must_use]
pub fn open_cursor_mask() -> std::sync::Arc<dyn crossover_platform::CursorMask> {
    match crossover_platform_windows::WindowsCursorMask::new() {
        Ok(mask) => std::sync::Arc::new(mask),
        Err(error) => {
            tracing::warn!(
                %error,
                "cursor masking unavailable; the controller's cursor will stay visible"
            );
            std::sync::Arc::new(crossover_platform::NoopCursorMask)
        }
    }
}

/// No overlay off Windows yet (input forwarding is Windows-first); control
/// works, just without cursor masking.
#[cfg(not(windows))]
#[must_use]
pub fn open_cursor_mask() -> std::sync::Arc<dyn crossover_platform::CursorMask> {
    std::sync::Arc::new(crossover_platform::NoopCursorMask)
}

/// Open the platform pointer-input capture and injector.
///
/// # Errors
///
/// Always, on non-Windows platforms: input forwarding is Windows-first
/// (macOS/Linux arrive in later phases — docs/ROADMAP.md).
#[cfg(not(windows))]
pub fn open_input() -> anyhow::Result<(
    std::sync::Arc<dyn crossover_platform::InputCapture>,
    std::sync::Arc<dyn crossover_platform::InputInjector>,
)> {
    anyhow::bail!(
        "input forwarding is not implemented for this platform yet \
         (Windows first; macOS/Linux arrive in later phases — docs/ROADMAP.md)"
    )
}

/// Open the platform's auto-start [`ServiceManager`] (ADR 0011).
///
/// On Windows, the manager registers `crossover-svc.exe` — resolved as a
/// sibling of the running `crossover.exe`, since every binary of an install
/// (the CLI, the daemon, and the layout editor) is deployed into one
/// directory. On other platforms it returns the `Unsupported` manager, so
/// `crossover service` reports a clear "not on this platform yet" rather than
/// being absent.
///
/// # Errors
///
/// On Windows, if the running executable's path or its parent directory cannot
/// be determined (needed to locate the sibling daemon binary).
#[cfg(windows)]
pub fn open_service_manager() -> anyhow::Result<Box<dyn crossover_platform::ServiceManager>> {
    Ok(Box::new(
        crossover_platform_windows::WindowsServiceManager::new(sibling_binary("crossover-svc")?),
    ))
}

/// Where a binary that ships with this one lives: beside the running
/// executable, with the platform's executable suffix.
///
/// An install deploys every Crossover binary into one directory (ADR 0011 for
/// the service, ADR 0019 for the editor), so "next to me" is the only lookup
/// that stays right for a Program Files install, a portable archive, and a
/// `cargo build` target directory alike — and it never consults `PATH`, where
/// a different copy could answer.
///
/// # Errors
///
/// If the running executable's path or its parent directory cannot be
/// determined. The file's existence is the caller's to check, so each can say
/// what is missing.
pub fn sibling_binary(name: &str) -> anyhow::Result<std::path::PathBuf> {
    use anyhow::Context;
    let executable = std::env::current_exe().context("locating the running executable")?;
    let directory = executable
        .parent()
        .context("the running executable has no parent directory")?;
    Ok(directory.join(format!("{name}{}", std::env::consts::EXE_SUFFIX)))
}

/// Open the platform's auto-start [`ServiceManager`] (ADR 0011).
///
/// # Errors
///
/// Never on non-Windows: returns the `Unsupported` manager so the command
/// reports a clear platform message. The `Result` matches the Windows
/// signature, which is fallible.
#[cfg(not(windows))]
#[allow(clippy::unnecessary_wraps)]
pub fn open_service_manager() -> anyhow::Result<Box<dyn crossover_platform::ServiceManager>> {
    Ok(Box::new(crossover_platform::UnsupportedServiceManager))
}

/// Resolve the local device name: `--name` flag, else the machine's
/// hostname-ish environment, else a fixed fallback — truncated on a char
/// boundary to the identity bound.
pub fn resolve_device_name(flag: Option<String>) -> String {
    let mut name = flag
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "crossover-device".to_owned());
    while name.len() > crossover_security::identity::MAX_DEVICE_NAME_BYTES {
        name.pop();
    }
    if name.is_empty() {
        "crossover-device".clone_into(&mut name);
    }
    name
}

#[cfg(test)]
mod tests {
    use super::resolve_device_name;

    #[test]
    fn explicit_name_wins_and_is_bounded() {
        assert_eq!(resolve_device_name(Some("left".into())), "left");

        let oversized = "x".repeat(100);
        let resolved = resolve_device_name(Some(oversized));
        assert_eq!(
            resolved.len(),
            crossover_security::identity::MAX_DEVICE_NAME_BYTES
        );

        // Multi-byte truncation stays on a char boundary (pop is
        // char-wise): no panic, valid UTF-8.
        let emoji = "é".repeat(60); // 120 bytes
        let resolved = resolve_device_name(Some(emoji));
        assert!(resolved.len() <= crossover_security::identity::MAX_DEVICE_NAME_BYTES);
        assert!(!resolved.is_empty());
    }
}
