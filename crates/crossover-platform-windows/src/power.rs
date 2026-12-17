//! Windows [`SystemResumeSource`]: suspend, resume and display-power
//! notifications delivered by callback (docs/ARCHITECTURE.md §4, §5.3).
//!
//! `RegisterSuspendResumeNotification` with `DEVICE_NOTIFY_CALLBACK` asks the
//! power manager to call a function — on a thread it owns — at every
//! suspend and resume. That shape was chosen over the classic
//! `WM_POWERBROADCAST` window message deliberately:
//!
//! - **No window, no pump.** The worker's existing hidden windows each
//!   belong to a subsystem (clipboard observation, input capture) whose
//!   pump has its own shutdown story (`pump.rs`). Hanging power handling off
//!   one of them would couple "the clipboard window is wedged" to "the
//!   session never learns the machine woke"; a fresh window would add a
//!   third pump thread to own for one message.
//! - **It is the registration Modern Standby documents.** On S0ix laptops —
//!   the machine that motivated this — the resume notification is the
//!   supported way for a desktop app to learn it left low power.
//!
//! Each registration reports exactly one event type:
//!
//! - **Resume: `PBT_APMRESUMEAUTOMATIC` only.** Windows sends it on *every*
//!   resume, and additionally sends `PBT_APMRESUMESUSPEND` when the wake was
//!   user-initiated; reacting to both would report one wake twice.
//! - **Suspend: `PBT_APMSUSPEND`** (feature/193). Sent once as the system
//!   begins to sleep or hibernate. It is not established that it can be
//!   acted on when Modern Standby begins: on the one laptop checked (S0 Low
//!   Power Idle only, 2026-12-02) it was logged only at wake, within 20 ms
//!   of the resume and about 1.5 min after standby began; the process may
//!   have been frozen in between. The display state below is meant as the
//!   earlier signal; that it arrives before the freeze is unverified. The power manager gives callbacks very
//!   little time (about two seconds in total, shared with every other
//!   subscriber) and does not wait for work they start, so the callback only
//!   signals; see `crossover_core::resume` for what is done with it and how
//!   that is bounded.
//!
//! Two registrations rather than one callback demultiplexing both: each then
//! carries its own listener and filter, and the trait's subscriptions drop
//! independently.
//!
//! **Display power** (feature/195) is a third registration, of a different
//! kind: `PowerSettingRegisterNotification` for `GUID_CONSOLE_DISPLAY_STATE`
//! (the console's display as a whole: on, dimmed or off), in the same
//! callback form, so again no window. On the one desktop measured
//! (2026-12-02) Windows reported the current state within a millisecond of
//! registering, from another thread; nothing here relies on that. This
//! module forwards every state as it comes and leaves what counts as the
//! display turning off to `crossover_core::resume`.

use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Mutex, PoisonError};

use crossover_platform::{
    DisplayListener, DisplayPower, ResumeListener, ResumeSubscribeError, ResumeSubscription,
    SystemResumeSource,
};
use windows::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
use windows::Win32::System::Power::{
    DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS, HPOWERNOTIFY, POWERBROADCAST_SETTING,
    PowerSettingRegisterNotification, PowerSettingUnregisterNotification,
    RegisterSuspendResumeNotification, UnregisterSuspendResumeNotification,
};
use windows::Win32::System::SystemServices::GUID_CONSOLE_DISPLAY_STATE;
use windows::Win32::UI::WindowsAndMessaging::{
    DEVICE_NOTIFY_CALLBACK, PBT_APMRESUMEAUTOMATIC, PBT_APMSUSPEND, PBT_POWERSETTINGCHANGE,
};

/// Subscribes to the power manager's suspend/resume callback.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsResumeSource;

/// What the power manager's callback reaches through its context pointer.
///
/// The listener sits behind a lock so unsubscribing can take it out: once
/// [`Registration::drop`] has emptied the slot, a callback that was already
/// in flight finds nothing to call.
struct CallbackContext {
    /// The one `PBT_*` event type this registration reports.
    reported: u32,
    listener: Mutex<Option<ResumeListener>>,
}

/// A live registration. Dropping it unregisters.
struct Registration {
    handle: HPOWERNOTIFY,
    /// Never freed — see `Drop`. A raw pointer rather than a `Box` so
    /// nothing implies ownership the drop deliberately declines to exercise.
    context: *const CallbackContext,
}

// SAFETY: `handle` is an opaque integer the power manager issued, valid to
// unregister from any thread; `context` points at a `CallbackContext`, whose
// only state is a `Mutex` over a `Send + Sync` listener, and which is never
// freed (so no thread can observe it dangling).
unsafe impl Send for Registration {}

impl ResumeSubscription for Registration {}

impl Drop for Registration {
    fn drop(&mut self) {
        // SAFETY: `handle` came from a successful
        // RegisterSuspendResumeNotification and is unregistered exactly once,
        // here.
        if let Err(error) = unsafe { UnregisterSuspendResumeNotification(self.handle) } {
            tracing::warn!(%error, "could not unregister a system power notification");
        }
        // SAFETY: `context` was produced by `Box::into_raw` in `register`
        // and is never freed, so it is valid for the life of the process.
        let context = unsafe { &*self.context };
        *context
            .listener
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        // The context itself is intentionally leaked. The API does not
        // promise that a callback already running when unregistration
        // returns has finished, and freeing memory a power-manager thread
        // may still be reading is a use-after-free. A run attaches once,
        // which makes two registrations (resume and suspend), so this is a
        // few dozen bytes twice per process — a bounded price for ruling the
        // race out rather than reasoning about undocumented timing.
    }
}

impl SystemResumeSource for WindowsResumeSource {
    fn subscribe(
        &self,
        listener: ResumeListener,
    ) -> Result<Box<dyn ResumeSubscription>, ResumeSubscribeError> {
        register(PBT_APMRESUMEAUTOMATIC, listener)
    }

    fn subscribe_suspend(
        &self,
        listener: ResumeListener,
    ) -> Result<Box<dyn ResumeSubscription>, ResumeSubscribeError> {
        register(PBT_APMSUSPEND, listener)
    }

    fn subscribe_display(
        &self,
        listener: DisplayListener,
    ) -> Result<Box<dyn ResumeSubscription>, ResumeSubscribeError> {
        register_display(listener)
    }
}

/// What the display-state callback reaches through its context pointer;
/// [`CallbackContext`]'s counterpart, with the same lifetime rule.
struct DisplayContext {
    listener: Mutex<Option<DisplayListener>>,
}

/// A live display-state registration. Dropping it unregisters.
struct DisplayRegistration {
    handle: HPOWERNOTIFY,
    /// Never freed, for the reason given in [`Registration`]'s `Drop`.
    context: *const DisplayContext,
}

// SAFETY: as for `Registration`: an opaque handle valid from any thread, and
// a pointer to a never-freed context whose only state is a `Mutex` over a
// `Send + Sync` listener.
unsafe impl Send for DisplayRegistration {}

impl ResumeSubscription for DisplayRegistration {}

impl Drop for DisplayRegistration {
    fn drop(&mut self) {
        // SAFETY: `handle` came from a successful
        // PowerSettingRegisterNotification and is unregistered exactly once,
        // here.
        let status = unsafe { PowerSettingUnregisterNotification(self.handle) };
        if status != ERROR_SUCCESS {
            tracing::warn!(
                error = %status.to_hresult().message(),
                "could not unregister the display power notification"
            );
        }
        // SAFETY: produced by `Box::into_raw` in `register_display` and never
        // freed, so valid for the life of the process.
        let context = unsafe { &*self.context };
        *context
            .listener
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        // Leaked like `Registration`'s context, and for the same reason.
    }
}

/// Register `listener` to hear the console display's power state.
fn register_display(
    listener: DisplayListener,
) -> Result<Box<dyn ResumeSubscription>, ResumeSubscribeError> {
    let context: *const DisplayContext = Box::into_raw(Box::new(DisplayContext {
        listener: Mutex::new(Some(listener)),
    }));
    let mut parameters = DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
        Callback: Some(on_display_event),
        Context: context.cast_mut().cast::<c_void>(),
    };
    let mut handle: *mut c_void = std::ptr::null_mut();
    // SAFETY: with DEVICE_NOTIFY_CALLBACK the recipient is a pointer to a
    // DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS, live for the call, as is `handle`;
    // `Context` points at a DisplayContext that outlives every callback.
    let status = unsafe {
        PowerSettingRegisterNotification(
            std::ptr::from_ref(&GUID_CONSOLE_DISPLAY_STATE),
            DEVICE_NOTIFY_CALLBACK,
            HANDLE(std::ptr::from_mut(&mut parameters).cast::<c_void>()),
            &raw mut handle,
        )
    };
    if status == ERROR_SUCCESS {
        return Ok(Box::new(DisplayRegistration {
            handle: HPOWERNOTIFY(handle as isize),
            context,
        }));
    }
    // SAFETY: registration failed, so the power manager holds no copy of
    // `context`; this is its only owner and it is freed exactly once.
    drop(unsafe { Box::from_raw(context.cast_mut()) });
    Err(ResumeSubscribeError {
        reason: status.to_hresult().message(),
    })
}

/// The power manager's display-state callback: [`on_power_event`]'s
/// counterpart, under the same rules (no blocking, no allocation, no
/// unwinding).
unsafe extern "system" fn on_display_event(
    context: *const c_void,
    event_type: u32,
    setting: *const c_void,
) -> u32 {
    if context.is_null() || event_type != PBT_POWERSETTINGCHANGE {
        return 0;
    }
    // SAFETY: for PBT_POWERSETTINGCHANGE, `setting` is null or a
    // POWERBROADCAST_SETTING valid for the call.
    let Some(power) = (unsafe { display_power(setting) }) else {
        return 0;
    };
    // SAFETY: `context` is the never-freed DisplayContext `register_display`
    // registered with this callback.
    let context = unsafe { &*context.cast::<DisplayContext>() };
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Some(listener) = context
            .listener
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            listener(power);
        }
    }));
    0
}

/// The display state a power setting carries, or `None` for anything that is
/// not one: another setting, a payload too short to hold the state, or a
/// value Windows does not document.
///
/// # Safety
///
/// `setting` must be null or point at a `POWERBROADCAST_SETTING` readable to
/// the end of the `DataLength` bytes it declares.
unsafe fn display_power(setting: *const c_void) -> Option<DisplayPower> {
    if setting.is_null() {
        return None;
    }
    let setting = setting.cast::<POWERBROADCAST_SETTING>();
    // SAFETY: the caller guarantees the header is readable; unaligned reads
    // assume nothing about where the OS placed it.
    let (guid, length) = unsafe {
        (
            (&raw const (*setting).PowerSetting).read_unaligned(),
            (&raw const (*setting).DataLength).read_unaligned(),
        )
    };
    if guid != GUID_CONSOLE_DISPLAY_STATE || (length as usize) < size_of::<u32>() {
        return None;
    }
    // SAFETY: the payload was just checked to hold a DWORD.
    match unsafe { (&raw const (*setting).Data).cast::<u32>().read_unaligned() } {
        0 => Some(DisplayPower::Off),
        1 => Some(DisplayPower::On),
        2 => Some(DisplayPower::Dimmed),
        _ => None,
    }
}

/// Register `listener` to hear the power event type `reported`, and nothing
/// else.
fn register(
    reported: u32,
    listener: ResumeListener,
) -> Result<Box<dyn ResumeSubscription>, ResumeSubscribeError> {
    let context: *const CallbackContext = Box::into_raw(Box::new(CallbackContext {
        reported,
        listener: Mutex::new(Some(listener)),
    }));
    let mut parameters = DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
        Callback: Some(on_power_event),
        Context: context.cast_mut().cast::<c_void>(),
    };
    // SAFETY: with DEVICE_NOTIFY_CALLBACK the recipient is a pointer to a
    // DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS, which is live for the call;
    // `Context` points at a CallbackContext that is never freed, so it
    // outlives every callback the registration can deliver.
    let registered = unsafe {
        RegisterSuspendResumeNotification(
            HANDLE(std::ptr::from_mut(&mut parameters).cast::<c_void>()),
            DEVICE_NOTIFY_CALLBACK,
        )
    };
    match registered {
        Ok(handle) => Ok(Box::new(Registration { handle, context })),
        Err(error) => {
            // SAFETY: registration failed, so the power manager holds no
            // copy of `context`; this is its only owner and it is freed
            // exactly once.
            drop(unsafe { Box::from_raw(context.cast_mut()) });
            Err(ResumeSubscribeError {
                reason: error.to_string(),
            })
        }
    }
}

/// The power manager's callback. Runs on a system thread: if the event is
/// the one this registration reports, it hands the fact to the listener
/// (which must not block, by the trait's contract) and returns. Allocates
/// nothing and takes only the registration's own uncontended lock, so even
/// at suspend — when the power manager is waiting on it — it returns at
/// once.
///
/// Never unwinds: a panic crossing this `extern "system"` boundary would
/// abort the worker, and a dead worker strands no input only because the
/// peer's keepalive eventually notices — exactly the slow path this exists
/// to avoid.
unsafe extern "system" fn on_power_event(
    context: *const c_void,
    event_type: u32,
    _setting: *const c_void,
) -> u32 {
    if context.is_null() {
        return 0;
    }
    // SAFETY: `context` is the never-freed CallbackContext `register`
    // registered with this callback.
    let context = unsafe { &*context.cast::<CallbackContext>() };
    if event_type != context.reported {
        return 0;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Some(listener) = context
            .listener
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            listener();
        }
    }));
    0
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use windows::Win32::UI::WindowsAndMessaging::{
        PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND, PBT_APMSUSPEND, PBT_POWERSETTINGCHANGE,
    };

    use super::{
        CallbackContext, DisplayContext, WindowsResumeSource, on_display_event, on_power_event,
    };
    use crossover_platform::{DisplayPower, SystemResumeSource};
    use windows::Win32::System::SystemServices::{
        GUID_CONSOLE_DISPLAY_STATE, GUID_SESSION_DISPLAY_STATUS,
    };
    use windows::core::GUID;

    /// The registrations are real on any Windows CI machine: subscribing
    /// to both succeeds and unsubscribing (the drops) returns.
    #[test]
    fn subscribing_and_unsubscribing_round_trips() {
        let resume = WindowsResumeSource
            .subscribe(Box::new(|| {}))
            .expect("the power manager accepts a resume callback registration");
        let suspend = WindowsResumeSource
            .subscribe_suspend(Box::new(|| {}))
            .expect("the power manager accepts a suspend callback registration");
        let display = WindowsResumeSource
            .subscribe_display(Box::new(|_| {}))
            .expect("the power manager accepts a display callback registration");
        drop(resume);
        drop(suspend);
        drop(display);
    }

    /// A `POWERBROADCAST_SETTING` as Windows lays one out, with the payload
    /// in full.
    #[repr(C)]
    struct Setting {
        guid: GUID,
        length: u32,
        value: u32,
    }

    /// What reaches the listener for one callback.
    fn displayed(event: u32, guid: GUID, length: u32, value: u32) -> Vec<DisplayPower> {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let context = DisplayContext {
            listener: std::sync::Mutex::new(Some(Box::new(move |power| {
                sink.lock().unwrap().push(power);
            }))),
        };
        let setting = Setting {
            guid,
            length,
            value,
        };
        let raw = std::ptr::from_ref(&context).cast::<std::ffi::c_void>();
        // SAFETY: `context` and `setting` outlive the calls, and `setting`
        // holds the four payload bytes the callback may read.
        unsafe {
            on_display_event(raw, event, std::ptr::from_ref(&setting).cast());
            on_display_event(raw, event, std::ptr::null());
            on_display_event(std::ptr::null(), event, std::ptr::from_ref(&setting).cast());
        }
        let seen = seen.lock().unwrap();
        seen.clone()
    }

    #[test]
    fn each_documented_display_state_is_forwarded() {
        let state = |value| displayed(PBT_POWERSETTINGCHANGE, GUID_CONSOLE_DISPLAY_STATE, 4, value);
        assert_eq!(state(0), [DisplayPower::Off]);
        assert_eq!(state(1), [DisplayPower::On]);
        assert_eq!(state(2), [DisplayPower::Dimmed]);
    }

    /// Anything that is not a well-formed console display state is dropped:
    /// a wrong guess here would take control from the user.
    #[test]
    fn anything_but_a_display_state_is_ignored() {
        let change = PBT_POWERSETTINGCHANGE;
        let guid = GUID_CONSOLE_DISPLAY_STATE;
        assert!(displayed(change, guid, 4, 7).is_empty());
        assert!(displayed(change, guid, 3, 0).is_empty());
        assert!(displayed(change, GUID_SESSION_DISPLAY_STATUS, 4, 0).is_empty());
        assert!(displayed(PBT_APMSUSPEND, guid, 4, 0).is_empty());
    }

    /// Drive the callback with every event type of interest for a context
    /// reporting `reported`, and count what reached its listener — directly,
    /// since a test cannot put the machine to sleep.
    fn deliveries(reported: u32) -> usize {
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        let context = Box::into_raw(Box::new(CallbackContext {
            reported,
            listener: std::sync::Mutex::new(Some(Box::new(move || {
                seen.fetch_add(1, Ordering::Relaxed);
            }))),
        }));
        let raw = context.cast_const().cast::<std::ffi::c_void>();
        // SAFETY: `raw` points at a live CallbackContext for the duration
        // of these calls; it is freed below, after the last one.
        unsafe {
            on_power_event(raw, PBT_APMSUSPEND, std::ptr::null());
            on_power_event(raw, PBT_APMRESUMESUSPEND, std::ptr::null());
            on_power_event(raw, PBT_APMRESUMEAUTOMATIC, std::ptr::null());
            on_power_event(raw, PBT_POWERSETTINGCHANGE, std::ptr::null());
            on_power_event(std::ptr::null(), reported, std::ptr::null());
        }
        // SAFETY: produced by Box::into_raw above and not used after this.
        drop(unsafe { Box::from_raw(context) });
        calls.load(Ordering::Relaxed)
    }

    /// One wake reads as one resume: the user-initiated companion event,
    /// the suspend, and unrelated events are ignored.
    #[test]
    fn the_resume_registration_forwards_the_automatic_resume_only() {
        assert_eq!(deliveries(PBT_APMRESUMEAUTOMATIC), 1);
    }

    /// One sleep reads as one suspend: neither resume event is mistaken for
    /// it, since a false suspend would drop every session for nothing.
    #[test]
    fn the_suspend_registration_forwards_the_suspend_only() {
        assert_eq!(deliveries(PBT_APMSUSPEND), 1);
    }
}
