//! Give `crossover-desktop-input.exe` the same identity as `crossover.exe`.
//!
//! Shares `apps/build_identity.rs` as a source include, not a crate, so the
//! SYSTEM injector's dependency graph stays as narrow as ADR 0024 requires.

include!("../build_identity.rs");

fn main() -> io::Result<()> {
    let identity = emit_build_identity()?;

    #[cfg(windows)]
    stamp_windows_resource(&identity, "Crossover input injector")?;
    #[cfg(not(windows))]
    let _ = &identity;

    Ok(())
}
