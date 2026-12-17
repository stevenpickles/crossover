//! Where the cursor is while the secure desktop has input, as the SYSTEM
//! injector reports it (ADR 0024).
//!
//! On the secure desktop the worker cannot read the cursor itself, so the
//! edge detector, which reads it through [`crate::WindowsDisplayInfo`],
//! would lose track of it, and a peer driving the sign-in screen could not
//! cross back. The injector, attached to that desktop, reports the
//! position, and [`crate::routed_input`] records it here only while the
//! injector serves the secure desktop. Everything else reads the cursor
//! as before.

use std::sync::Mutex;

use crossover_platform::CursorPoint;

static SECURE_CURSOR: Mutex<Option<CursorPoint>> = Mutex::new(None);

/// Record the injector's latest position on the secure desktop, or clear
/// it (`None`) when the secure desktop is not served.
pub(crate) fn set(position: Option<CursorPoint>) {
    *SECURE_CURSOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = position;
}

/// The injector's position on the secure desktop, if it is serving it.
pub(crate) fn get() -> Option<CursorPoint> {
    *SECURE_CURSOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
