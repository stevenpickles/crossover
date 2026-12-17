//! Win32 input capture (ADR 0007; risks R-2, R-6 in
//! docs/SPECIFICATION.md §6).
//!
//! Two Win32 mechanisms run together because neither suffices alone
//! (ADR 0007):
//!
//! - **The `WH_MOUSE_LL` hook decides what is suppressed.** A low-level
//!   hook is the only user-mode mechanism that can swallow an event
//!   before the rest of the system sees it, which is the point of
//!   capture: while the peer has control, moving the mouse here must
//!   not drag windows here. Its data is wrong for forwarding, though —
//!   accelerated, and clamped to the local desktop, so once the cursor
//!   pins at a screen edge the hook reports no further motion in that
//!   direction.
//! - **Raw Input supplies what is sent.** `WM_INPUT` reports
//!   unaccelerated, unclamped device deltas — what a remote pointer
//!   needs. It cannot suppress anything, which is why it does not run
//!   alone.
//!
//! The hook callback does near-zero work (R-2): Windows silently
//! removes a low-level hook whose callback overruns
//! `LowLevelHooksTimeout` (~300 ms), so the mouse callback reads one
//! field, touches two atomics, and returns. The keyboard callback (below)
//! does a few atomics and comparisons, then one of three things: a bounded
//! enqueue under a mutex that never contends (the hook runs on the pump
//! thread, which is also the only thread that drains it, so it never
//! waits) plus a wake post; a post asking the pump to repair a Windows
//! key's OS state; or nothing. No allocation beyond the queue, no
//! logging. Everything else (translation, the sink
//! call, diagnostics) happens on the pump thread after the hook returns.
//!
//! **Hook loss is detected, and the response is to fail closed.** A
//! watchdog compares the hook's event count against Raw Input's: both
//! observe the same stream, so raw events arriving while the hook
//! counts nothing means Windows removed the hook. Capture is then torn
//! down — local input acts locally again immediately — and
//! `is_capturing()` reports `false` so the caller releases control and
//! issues `ReleaseAllInput`. Deliberately *not* done: re-installing the
//! hook in place. That would resume suppressing input while the caller
//! is abandoning the control transfer, and a suppressed mouse nobody is
//! consuming is a dead mouse — the release-blocking defect class. The
//! loss stays visible (logged, NFR-3) and recovery is the caller's
//! fresh `start_capture`.
//!
//! Unlike the clipboard listener, the pump window is a hidden
//! *top-level* window rather than a message-only one: Raw Input is not
//! delivered to message-only windows.
//!
//! **Being top-level, it is also the window Windows asks at shutdown,
//! restart, and logoff** — the worker's only one; message-only windows are
//! not asked. It has its own window procedure for exactly that
//! (feature/187): `WM_QUERYENDSESSION` is always allowed (Crossover never
//! blocks shutdown), and `WM_ENDSESSION` for a session that really is ending
//! tears capture down on the spot — unhooking first, so the hooks never wait
//! on a pump that is busy — then tells the application through
//! [`crate::session_end`] and holds the message a bounded time while the
//! application releases input on both machines and exits with the
//! session-ended code (`WorkerExit::SESSION_ENDED`). A
//! cancelled end (`WM_ENDSESSION` with `FALSE`) changes nothing. Before this
//! the window came from the prebuilt `STATIC` class, handled no
//! end-of-session message, and Windows briefly listed it as preventing
//! shutdown while it waited on the worker.
//!
//! A hook callback is a C function pointer and cannot capture state, so
//! the flag it reads and the counter it advances are `static`. That
//! makes capture per-process-exclusive, which `start_capture` enforces
//! explicitly rather than leaves to whichever instance's flags win.
//!
//! **Keyboard capture (ADR 0008)** adds a `WH_KEYBOARD_LL` hook on this
//! same pump. Unlike the mouse, the keyboard hook *is* the data source:
//! there is no Raw Input equivalent worth using, so the callback — still
//! near-zero work (R-2) — records the raw scan code to a bounded queue,
//! wakes the pump, and returns; the pump translates (scan code → HID
//! usage) and delivers, off the hot path. The two hooks share the
//! `SUPPRESSING` flag. The keyboard hook does not feed the watchdog: its
//! Raw-Input-free path has no independent signal to compare against, so a
//! pump stall (which removes both hooks) is still caught via the mouse
//! comparison, but a keyboard-only silent removal is a documented gap.
//!
//! **The escape (both Control keys)** is caught in the keyboard hook and
//! never forwarded: once the keyboard is captured, every ordinary key
//! goes to the peer, so the console command that releases the mouse is
//! unreachable. Pressing both Control keys sets a flag the driver polls
//! to hand control back — the local user's guaranteed way out.
//!
//! **Win+L is not forwarded either** ([`crate::reserved_chord`]). Windows
//! locks this machine on Win+L beneath the hook, so the hook cannot stop
//! it, but it still reports the L — which, forwarded, typed a bare `l` on
//! the peer. The hook tracks the Windows keys the way it tracks Control and
//! drops that L, with its repeats and release, so the peer's key state
//! stays balanced — and requests a hand-back through the escape flag,
//! because the machine is locking and capture must not outlive it with
//! stale key state. A Win held from before capture is seeded from the OS
//! key state, and its swallowed release is repaired on this machine so
//! that state does not go stale (see `reserved_chord`).
//!
//! **A key held from before capture is never forwarded**
//! ([`crate::seeded_keys`]): it belongs to this machine, where it was
//! pressed. Its repeats are dropped and its release is shown to this
//! machine — passed through, or for Win repaired as above — so neither
//! machine is left holding it.
//!
//! Known limitation (R-6): applications taking exclusive raw input
//! (games, some remote-desktop clients) may not honour suppression.
//! Out of scope for this phase.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU8, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use crossover_platform::{
    InputCapture, InputError, InputEvent, InputSink, KeyEvent, PointerButton, PointerEvent,
};
use windows::Win32::Devices::HumanInterfaceDevice::{
    HID_USAGE_GENERIC_MOUSE, HID_USAGE_PAGE_GENERIC,
};
use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::SystemInformation::GetTickCount;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, GetLastInputInfo, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT,
    KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, LASTINPUTINFO, SendInput, VIRTUAL_KEY, VK_LCONTROL,
    VK_RCONTROL,
};
use windows::Win32::UI::Input::{
    GetRawInputData, HRAWINPUT, MOUSE_MOVE_ABSOLUTE, MOUSE_VIRTUAL_DESKTOP, RAWINPUT,
    RAWINPUTDEVICE, RAWINPUTHEADER, RAWMOUSE, RID_INPUT, RIDEV_INPUTSINK, RIDEV_REMOVE,
    RIM_TYPEMOUSE, RegisterRawInputDevices,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
    GetSystemMetrics, HHOOK, KBDLLHOOKSTRUCT, KillTimer, LLKHF_EXTENDED, LLKHF_INJECTED, LLKHF_UP,
    MSG, MSLLHOOKSTRUCT, PostMessageW, RI_MOUSE_BUTTON_4_DOWN, RI_MOUSE_BUTTON_4_UP,
    RI_MOUSE_BUTTON_5_DOWN, RI_MOUSE_BUTTON_5_UP, RI_MOUSE_HWHEEL, RI_MOUSE_LEFT_BUTTON_DOWN,
    RI_MOUSE_LEFT_BUTTON_UP, RI_MOUSE_MIDDLE_BUTTON_DOWN, RI_MOUSE_MIDDLE_BUTTON_UP,
    RI_MOUSE_RIGHT_BUTTON_DOWN, RI_MOUSE_RIGHT_BUTTON_UP, RI_MOUSE_WHEEL, RegisterClassExW,
    SM_CXSCREEN, SM_CXVIRTUALSCREEN, SM_CYSCREEN, SM_CYVIRTUALSCREEN, SetTimer, SetWindowsHookExW,
    TranslateMessage, UnhookWindowsHookEx, WH_KEYBOARD_LL, WH_MOUSE_LL, WINDOW_EX_STYLE,
    WINDOW_STYLE, WM_APP, WM_ENDSESSION, WM_INPUT, WM_QUERYENDSESSION, WM_TIMER, WNDCLASSEXW,
};
use windows::core::w;

use crate::input::{CROSSOVER_INJECTION_TAG, mask_key_input};
use crate::keymap;
use crate::reserved_chord::{self, LKey, VK_LWIN, VK_RWIN, WinEnd};
use crate::seeded_keys::{self, SeededKeys, SeededVerdict};
use crate::session_end::{self, SESSION_END_GRACE};

/// Private message asking the pump thread to shut down.
const WM_APP_SHUTDOWN: u32 = WM_APP + 1;
/// Private message asking the pump thread to install capture.
const WM_APP_START_CAPTURE: u32 = WM_APP + 2;
/// Private message asking the pump thread to tear capture down.
const WM_APP_STOP_CAPTURE: u32 = WM_APP + 3;
/// Posted by the keyboard callback to wake the pump to drain `KEY_QUEUE`.
const WM_APP_KEY_READY: u32 = WM_APP + 4;
/// Posted by the keyboard callback when a seeded Windows key was released
/// under capture, so the pump repairs the OS key state ([`REPAIR_LWIN`]).
const WM_APP_REPAIR_WIN: u32 = WM_APP + 5;

/// Posted by the lingering keyboard callback once every lingering Windows
/// key has been released, so the pump removes the hook ([`LINGER_LWIN`]).
const WM_APP_LINGER_DONE: u32 = WM_APP + 6;

/// Timer bounding how long the keyboard hook lingers after capture for a
/// Windows key still held ([`LINGER_LWIN`]). Past it the hook is removed
/// and a later release reaches the OS alone — at worst a Start menu. Long
/// enough to cover holding Win across a crossing and letting go; short
/// enough that a stale belief does not swallow a later Win tap for long.
const LINGER_TIMER_ID: usize = 2;
const LINGER_BOUND_MS: u32 = 5_000;

/// Watchdog timer identity and period. One period bounds how long a
/// silently removed hook can leak input locally before detection.
const WATCHDOG_TIMER_ID: usize = 1;
const WATCHDOG_PERIOD_MS: u32 = 500;

/// Raw events in one watchdog period with zero hook events before loss
/// is declared. The hook and Raw Input observe the same stream but are
/// not delivered in lockstep, so a small skew near a tick boundary is
/// routine; a dead hook under a moving mouse crosses this within one
/// period, while the threshold keeps a boundary race from being misread
/// as loss.
const WATCHDOG_MIN_RAW_EVENTS: usize = 5;

// State the hook procedure reaches. A hook callback is a C function
// pointer — it cannot capture, so what it touches must be statically
// addressable. `start_capture` enforces one active capture per process,
// which keeps these unambiguous. All accesses are Relaxed: they are
// advisory signals (suppress or not, activity counters) with no data
// ordered behind them — the sink and its data travel under a Mutex.

/// Whether the hook should swallow untagged events right now.
static SUPPRESSING: AtomicBool = AtomicBool::new(false);
/// Untagged mouse events the hook has seen (watchdog evidence). Only the
/// mouse hook touches this, so the watchdog's mouse-hook-vs-Raw-Input
/// comparison stays clean; the keyboard hook has no independent signal to
/// compare against (a documented gap: a pump stall removes both hooks and
/// is caught here, but a keyboard-only silent removal is not).
static HOOK_EVENTS: AtomicUsize = AtomicUsize::new(0);
/// Process-wide exclusivity: exactly one capture may be installed.
static CAPTURE_INSTALLED: AtomicBool = AtomicBool::new(false);

// Keyboard state the WH_KEYBOARD_LL callback reaches. Static for the same
// reason as the mouse flags — a C callback cannot capture — and
// per-process-exclusive by the same guard.

/// Left/right Control currently held, tracked for the escape chord.
static LEFT_CTRL_DOWN: AtomicBool = AtomicBool::new(false);
static RIGHT_CTRL_DOWN: AtomicBool = AtomicBool::new(false);
/// Set when the escape chord (both Control keys) is detected, or when a
/// Win+L press is dropped (the machine is locking; [`crate::reserved_chord`]). The driver
/// polls and clears it to release control — the local user's way out
/// while every other key is being captured and sent to the peer.
static ESCAPE_REQUESTED: AtomicBool = AtomicBool::new(false);
/// Left/right Windows key currently held, tracked for the Win+L rule
/// ([`crate::reserved_chord`]).
static LEFT_WIN_DOWN: AtomicBool = AtomicBool::new(false);
static RIGHT_WIN_DOWN: AtomicBool = AtomicBool::new(false);
/// Where the L key stands for forwarding ([`LKey`], as its `u8`), so a
/// release and its repeats go the way the press went — the peer never sees
/// half of the pair ([`reserved_chord::reserved_chord_verdict`]).
static L_KEY: AtomicU8 = AtomicU8::new(0);
/// Windows keys seeded as held at install — pressed before capture, so the
/// OS saw the press — whose release the hook has not yet seen. Their
/// release is withheld from the peer ([`seeded_keys::seeded_verdict`]) and
/// must be repaired here.
static LEFT_WIN_SEEDED: AtomicBool = AtomicBool::new(false);
static RIGHT_WIN_SEEDED: AtomicBool = AtomicBool::new(false);
/// Windows keys lingering as this capture started: withheld from the peer
/// like a seeded one, but the OS never saw the press, so nothing is
/// repaired (`reserved_chord::WinSeed::carried`).
static LEFT_WIN_CARRIED: AtomicBool = AtomicBool::new(false);
static RIGHT_WIN_CARRIED: AtomicBool = AtomicBool::new(false);
/// Every other key held as capture started ([`crate::seeded_keys`]); the
/// Windows keys are never in it.
static SEEDED_KEYS: SeededKeys = SeededKeys::new();
/// Set by the hook for the pump: inject this key's release (masked) so the
/// OS state matches the physical key. Left alone by teardown, so a repair
/// already posted still runs.
static REPAIR_LWIN: AtomicBool = AtomicBool::new(false);
static REPAIR_RWIN: AtomicBool = AtomicBool::new(false);
/// A repair of this key was refused, so the OS may still report it down
/// although it is up: do not seed from it (`reserved_chord::seed_win`).
/// Deliberately kept across captures — that is its whole purpose.
static LWIN_UNTRUSTED: AtomicBool = AtomicBool::new(false);
static RWIN_UNTRUSTED: AtomicBool = AtomicBool::new(false);
/// Capture has ended with this Windows key believed held, its press
/// swallowed so the OS believes it up: the keyboard hook lingers and
/// swallows the key's events until its release, so the OS never sees a lone
/// release (a Start-menu tap) — `reserved_chord::linger_verdict`. Set by
/// teardown, cleared by the hook on the release, by the bound, and on
/// install.
static LINGER_LWIN: AtomicBool = AtomicBool::new(false);
static LINGER_RWIN: AtomicBool = AtomicBool::new(false);
/// A Win+L press was dropped this capture: the machine is locking, so
/// teardown leaves the Windows keys' OS state alone.
static LOCK_CHORD: AtomicBool = AtomicBool::new(false);
/// The pump window, as a raw handle the keyboard callback posts to so the
/// pump wakes and drains [`KEY_QUEUE`]. Zero when no capture is installed.
static PUMP_HWND: AtomicIsize = AtomicIsize::new(0);
/// Raw key events the callback enqueues for the pump to translate and
/// deliver — the near-zero-work callback (R-2) does no lookup or sink
/// call itself. Bounded (NFR-1); a flood past the bound is dropped.
static KEY_QUEUE: Mutex<VecDeque<RawKey>> = Mutex::new(VecDeque::new());

/// Cap on [`KEY_QUEUE`]. A quarter-second of the fastest human typing is
/// far below this; reaching it means something is wrong, and dropping
/// beats unbounded growth.
const MAX_KEY_QUEUE: usize = 256;

/// One captured key, as the callback records it — raw scan code and
/// flags, translated to a [`KeyEvent`] later on the pump.
#[derive(Debug, Clone, Copy)]
struct RawKey {
    scancode: u16,
    extended: bool,
    pressed: bool,
    /// Whether Windows marked the event `LLKHF_INJECTED` — i.e. some
    /// process (or the keyboard driver itself) synthesized it rather than
    /// a physical keypress. Recorded to diagnose the phantom-shift the
    /// driver injects around navigation keys under Shift+NumLock.
    injected: bool,
}

/// Enqueue a raw key for the pump, bounded (NFR-1). Same-thread with the
/// drain (both on the pump thread), so the lock never contends.
fn enqueue_key(raw: RawKey) {
    let mut queue = KEY_QUEUE.lock().unwrap_or_else(PoisonError::into_inner);
    if queue.len() < MAX_KEY_QUEUE {
        queue.push_back(raw);
    }
}

/// Forget the Windows keys, the L key, and the seeded keys — on teardown,
/// and on install before seeding, so state from one capture never decides a
/// key in the next.
fn reset_key_state() {
    SEEDED_KEYS.clear();
    LEFT_WIN_CARRIED.store(false, Ordering::Relaxed);
    RIGHT_WIN_CARRIED.store(false, Ordering::Relaxed);
    LEFT_WIN_DOWN.store(false, Ordering::Relaxed);
    RIGHT_WIN_DOWN.store(false, Ordering::Relaxed);
    LEFT_WIN_SEEDED.store(false, Ordering::Relaxed);
    RIGHT_WIN_SEEDED.store(false, Ordering::Relaxed);
    L_KEY.store(LKey::Up.to_u8(), Ordering::Relaxed);
    LOCK_CHORD.store(false, Ordering::Relaxed);
}

/// Seed the Windows-key flags from the OS key state at install, so a Win
/// already held when capture starts still makes the next L the lock chord —
/// the hook never saw that press. A key whose last repair was refused is
/// not believed while the OS still reports it down
/// (`reserved_chord::seed_win`). Best effort: off the input desktop the
/// query reads every key as up, which is the unseeded behaviour.
/// `lingering` says which Windows keys (left, right) lingered until now;
/// such a key counts as held too, so it makes the next L the lock chord and
/// lingers again at teardown even if it never repeats. If that belief is
/// stale, it costs an early hand-back or another bounded linger.
fn seed_win_state(lingering: (bool, bool), is_down: impl Fn(u32) -> bool) {
    for (vk, down, seeded, carried, untrusted, lingering) in [
        (
            VK_LWIN,
            &LEFT_WIN_DOWN,
            &LEFT_WIN_SEEDED,
            &LEFT_WIN_CARRIED,
            &LWIN_UNTRUSTED,
            lingering.0,
        ),
        (
            VK_RWIN,
            &RIGHT_WIN_DOWN,
            &RIGHT_WIN_SEEDED,
            &RIGHT_WIN_CARRIED,
            &RWIN_UNTRUSTED,
            lingering.1,
        ),
    ] {
        let seed =
            reserved_chord::seed_win(is_down(vk), untrusted.load(Ordering::Relaxed), lingering);
        untrusted.store(seed.untrusted, Ordering::Relaxed);
        down.store(seed.held || seed.carried, Ordering::Relaxed);
        seeded.store(seed.held, Ordering::Relaxed);
        carried.store(seed.carried, Ordering::Relaxed);
    }
}

/// Whether the OS reports a key down now.
fn os_reports_down(vk: u32) -> bool {
    i32::try_from(vk).is_ok_and(|vk| {
        // SAFETY: GetAsyncKeyState has no preconditions; it reads the
        // calling desktop's key state and returns 0 when it cannot.
        // The high (sign) bit set means the key is down now.
        let state = unsafe { GetAsyncKeyState(vk) };
        state < 0
    })
}

/// Seed every other key `is_down` reports held at install
/// ([`crate::seeded_keys`]), best effort as for [`seed_win_state`], and
/// return whether any needs the mask key.
///
/// The Control flags are seeded too: a Control held from before the
/// crossing stops repeating once another key is pressed, and must still
/// count for the escape. If the reading is stale, pressing the other
/// Control escapes early, which is the safe direction: the user gets
/// control back.
fn seed_held_keys(is_down: impl Fn(u32) -> bool) -> bool {
    let mut mask = false;
    for vk in (0..=0xFF).filter(|&vk| seeded_keys::seedable(vk)) {
        if is_down(vk) {
            SEEDED_KEYS.seed(vk);
            mask |= seeded_keys::needs_mask_at_seed(vk);
            match vk {
                seeded_keys::VK_LCONTROL => LEFT_CTRL_DOWN.store(true, Ordering::Relaxed),
                seeded_keys::VK_RCONTROL => RIGHT_CTRL_DOWN.store(true, Ordering::Relaxed),
                _ => {}
            }
        }
    }
    mask
}

/// Mask a Control or Alt held as capture started, so that its release,
/// which is passed through, is not a tap. A refused mask costs only that.
fn mask_held_keys() {
    if !send_mask() {
        tracing::warn!(
            "could not mask a Control or Alt held as capture started; \
             releasing it may activate a menu on this machine"
        );
    }
}

/// Post `message` to the pump, if one is running. Thread-safe and cheap
/// enough for the hook callback (R-2).
fn wake_pump(message: u32) {
    let hwnd = PUMP_HWND.load(Ordering::Relaxed);
    if hwnd != 0 {
        // SAFETY: PostMessageW is thread-safe by API contract; a stale
        // handle at worst fails harmlessly. The pump handles the message
        // after the hook callback returns.
        let _ = unsafe {
            PostMessageW(
                Some(HWND(hwnd as *mut core::ffi::c_void)),
                message,
                WPARAM(0),
                LPARAM(0),
            )
        };
    }
}

/// Show the OS the release of each Windows key the hook flagged
/// ([`REPAIR_LWIN`]), preceded by the mask key so it is not a Start-menu
/// tap. Runs on the pump, off the hook. Tagged, so our own hook passes it
/// through rather than capturing it. A refused injection (UIPI: an
/// elevated window in front) leaves the OS state stale, so the key is
/// marked untrusted for the next seeding.
fn repair_win_releases() {
    for (vk, repair, untrusted) in [
        (VK_LWIN, &REPAIR_LWIN, &LWIN_UNTRUSTED),
        (VK_RWIN, &REPAIR_RWIN, &RWIN_UNTRUSTED),
    ] {
        if !repair.swap(false, Ordering::Relaxed) {
            continue;
        }
        let Ok(vk) = u16::try_from(vk) else {
            continue;
        };
        let inputs = [
            mask_key_input(true),
            mask_key_input(false),
            win_key_input(vk, false),
        ];
        let accepted = send_tagged(&inputs);
        // A short count is one sign of refusal, but UIPI can block the
        // injection while SendInput still reports it accepted, so also
        // re-read the key. Injected input is processed asynchronously, so
        // "still down" may be a race rather than a refusal; marking it
        // untrusted then costs only one unseeded capture, since the next
        // seeding clears the mark as soon as the OS reports the key up.
        // SAFETY: GetAsyncKeyState has no preconditions.
        let still_down = unsafe { GetAsyncKeyState(i32::from(vk)) } < 0;
        if accepted != inputs.len() || still_down {
            untrusted.store(true, Ordering::Relaxed);
            tracing::warn!(
                vk,
                accepted,
                still_down,
                "could not confirm the repair of a Windows key released during \
                 capture; it may read as held on this machine until tapped, and \
                 is not seeded until the OS reports it up"
            );
        }
    }
}

/// One tagged press or release of a Windows key, by virtual key, so our
/// own hook passes it rather than capturing it.
fn win_key_input(vk: u16, pressed: bool) -> INPUT {
    let mut flags = KEYEVENTF_EXTENDEDKEY;
    if !pressed {
        flags |= KEYEVENTF_KEYUP;
    }
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: VIRTUAL_KEY(vk),
                wScan: 0,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: CROSSOVER_INJECTION_TAG,
            },
        },
    }
}

/// `SendInput` one batch of tagged keyboard events, returning how many
/// Windows accepted (0 if the call could not be made).
fn send_tagged(inputs: &[INPUT]) -> usize {
    let Ok(size) = i32::try_from(size_of::<INPUT>()) else {
        return 0;
    };
    // SAFETY: `inputs` is a live slice of correctly initialised keyboard
    // INPUTs and `size` is INPUT's size, as SendInput requires.
    unsafe { SendInput(inputs, size) as usize }
}

/// Press and release the mask key, so a key the OS believes down is not
/// released as a tap. Returns whether Windows took both; if it took only
/// the press, the release is sent on its own.
fn send_mask() -> bool {
    let inputs = [mask_key_input(true), mask_key_input(false)];
    let accepted = send_tagged(&inputs);
    if reserved_chord::mask_left_down(Some(0), accepted) {
        let _ = send_tagged(&[mask_key_input(false)]);
    }
    accepted == inputs.len()
}

/// Keep a Windows key the user is still holding as capture ends from
/// opening this machine's Start menu on release
/// (`reserved_chord::win_end_at_teardown`). Called by teardown on the pump
/// thread, suppression already off. **Never injects a Win press**: the
/// hook's belief that a key is held may be stale, and a press nothing
/// releases would stick.
///
/// A seeded Win (its press seen by the OS) gets the mask key now, so the
/// release completes a chord. A Win pressed during capture is marked to
/// linger ([`LINGER_LWIN`]); returns whether any key lingers, in which case
/// the caller keeps the keyboard hook installed, bounded.
fn end_held_wins() -> bool {
    let locking = LOCK_CHORD.load(Ordering::Relaxed);
    let mut mask = false;
    let mut linger = false;
    for (down, seeded, untrusted, lingering) in [
        (
            &LEFT_WIN_DOWN,
            &LEFT_WIN_SEEDED,
            &LWIN_UNTRUSTED,
            &LINGER_LWIN,
        ),
        (
            &RIGHT_WIN_DOWN,
            &RIGHT_WIN_SEEDED,
            &RWIN_UNTRUSTED,
            &LINGER_RWIN,
        ),
    ] {
        let key = reserved_chord::HeldWin {
            hook_down: down.load(Ordering::Relaxed),
            seeded: seeded.load(Ordering::Relaxed),
            untrusted: untrusted.load(Ordering::Relaxed),
        };
        match reserved_chord::win_end_at_teardown(key, locking) {
            WinEnd::Nothing => {}
            WinEnd::Mask => mask = true,
            WinEnd::Linger => {
                lingering.store(true, Ordering::Relaxed);
                linger = true;
            }
        }
    }
    if mask && !send_mask() {
        // Refused (UIPI): the release may open the Start menu here. The OS
        // state is unchanged, so nothing can stick.
        tracing::warn!(
            "could not mask a Windows key held as capture ended; releasing it \
             may open this machine's Start menu"
        );
    }
    linger
}

/// Right Shift's Set-1 make code. Its extended flag is normalized away in
/// [`translate_key`]; see there.
const RIGHT_SHIFT_SCANCODE: u16 = 0x36;

/// Translate a captured key to a [`KeyEvent`] (ADR 0008). `None` for a
/// scan code Crossover does not carry — skipped rather than forwarded as
/// the wrong key. Produced text is left empty: Phase 4 injects by scan
/// code, so text is unused, and producing it correctly under suppression
/// (which hides held modifiers from the OS) belongs with the later
/// text-injection fallback.
fn translate_key(raw: RawKey) -> Option<KeyEvent> {
    // Right Shift (scan code 0x36) is a non-extended key in Set-1, but some
    // keyboards/drivers report it through the low-level hook *with* the E0
    // extended flag set. Left unhandled, the reverse lookup misses and the
    // Shift press is dropped, so every shifted character on the right hand
    // (?, :, ", >, etc.) loses its modifier and arrives unshifted on the
    // peer. Normalize it: 0x36 is unambiguously Right Shift (no extended
    // key shares it). The phantom shift known to surround the navigation
    // cluster is the *left* one (E0 0x2A), which the table does not carry.
    // Whether Windows ever synthesizes a right one is unverified; under a
    // flagged scan code past a byte it would not be 0x36 and the lookup
    // would miss it too.
    let extended = if raw.scancode == RIGHT_SHIFT_SCANCODE {
        false
    } else {
        raw.extended
    };
    let key = keymap::scancode_to_hid(raw.scancode, extended)?;
    Some(KeyEvent {
        key,
        pressed: raw.pressed,
        repeat: false,
        text: None,
    })
}

/// Judge one captured event against the keys held since before capture
/// ([`crate::seeded_keys`]), flagging a seeded Win's release for repair. A
/// few atomic operations (R-2).
fn seeded_event(vk: u32, info: &KBDLLHOOKSTRUCT, pressed: bool) -> SeededVerdict {
    let (seeded, carried, repair) = match vk {
        VK_LWIN => (&LEFT_WIN_SEEDED, &LEFT_WIN_CARRIED, &REPAIR_LWIN),
        VK_RWIN => (&RIGHT_WIN_SEEDED, &RIGHT_WIN_CARRIED, &REPAIR_RWIN),
        _ => {
            let extended = info.flags.0 & LLKHF_EXTENDED.0 != 0;
            let phantom = seeded_keys::phantom_shift(vk, info.scanCode, extended);
            return SEEDED_KEYS.on_event(vk, pressed, phantom);
        }
    };
    let os_saw_press = seeded.load(Ordering::Relaxed);
    let withheld = os_saw_press || carried.load(Ordering::Relaxed);
    let (verdict, _) = seeded_keys::seeded_verdict(withheld, pressed);
    if verdict == SeededVerdict::Release {
        seeded.store(false, Ordering::Relaxed);
        carried.store(false, Ordering::Relaxed);
        if os_saw_press {
            // The OS saw its press, so the release swallowed here must be
            // repaired, or the OS keeps it down (a stuck Win here, a stale
            // seed next time).
            repair.store(true, Ordering::Relaxed);
            wake_pump(WM_APP_REPAIR_WIN);
        }
    }
    verdict
}

/// The `WH_KEYBOARD_LL` callback. Near-zero work (R-2): read fields, track
/// the Control modifiers for the escape chord and the Windows keys for the
/// Win+L rule, enqueue, wake the pump, return. No scan-code lookup or sink
/// call here — those happen on the pump after this returns.
unsafe extern "system" fn keyboard_hook_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code >= 0 {
        // SAFETY: for code >= 0 the WH_KEYBOARD_LL contract says lparam
        // points to a valid KBDLLHOOKSTRUCT for the duration of the call.
        let info = unsafe { &*(lparam.0 as *const KBDLLHOOKSTRUCT) };
        let pressed = info.flags.0 & LLKHF_UP.0 == 0;
        let vk = info.vkCode;
        if info.dwExtraInfo == CROSSOVER_INJECTION_TAG {
            // Our own injection: never capture it back (ADR 0007).
            // SAFETY: forwarding exactly the arguments we received.
            return unsafe { CallNextHookEx(None, code, wparam, lparam) };
        }

        // Track Control state and note whether the *other* Control was
        // already held — that is what makes a Control press the escape.
        let other_ctrl_held = if vk == u32::from(VK_LCONTROL.0) {
            let other = RIGHT_CTRL_DOWN.load(Ordering::Relaxed);
            LEFT_CTRL_DOWN.store(pressed, Ordering::Relaxed);
            other
        } else if vk == u32::from(VK_RCONTROL.0) {
            let other = LEFT_CTRL_DOWN.load(Ordering::Relaxed);
            RIGHT_CTRL_DOWN.store(pressed, Ordering::Relaxed);
            other
        } else {
            false
        };
        if vk == VK_LWIN {
            LEFT_WIN_DOWN.store(pressed, Ordering::Relaxed);
        } else if vk == VK_RWIN {
            RIGHT_WIN_DOWN.store(pressed, Ordering::Relaxed);
        }

        if SUPPRESSING.load(Ordering::Relaxed) {
            // The escape chord: a Control press while the other Control is
            // already down. Never forwarded — the peer must not receive
            // the gesture that ends its own control.
            if pressed && other_ctrl_held {
                ESCAPE_REQUESTED.store(true, Ordering::Relaxed);
                return LRESULT(1);
            }
            // A key held since before capture belongs to this machine.
            let seeded = seeded_event(vk, info, pressed);
            // Win+L: Windows locks this machine whatever we return, so the
            // L is dropped rather than typed on the peer — still swallowed
            // here, just never enqueued — and control is handed back, as
            // the escape does, since the user is leaving this machine. A
            // few comparisons (R-2).
            let win_held =
                LEFT_WIN_DOWN.load(Ordering::Relaxed) || RIGHT_WIN_DOWN.load(Ordering::Relaxed);
            let verdict = reserved_chord::reserved_chord_verdict(
                vk,
                pressed,
                win_held,
                LKey::from_u8(L_KEY.load(Ordering::Relaxed)),
            );
            L_KEY.store(verdict.l_key.to_u8(), Ordering::Relaxed);
            if verdict.hand_back {
                LOCK_CHORD.store(true, Ordering::Relaxed);
                ESCAPE_REQUESTED.store(true, Ordering::Relaxed);
            }
            if seeded == SeededVerdict::Release && vk != VK_LWIN && vk != VK_RWIN {
                // The OS saw the press, so it must see the release (a Win
                // release is repaired instead). Passed, not injected: it
                // cannot be refused.
                // SAFETY: forwarding exactly the arguments we received.
                return unsafe { CallNextHookEx(None, code, wparam, lparam) };
            }
            if seeded != SeededVerdict::Ordinary || !verdict.forward {
                return LRESULT(1);
            }
            enqueue_key(RawKey {
                scancode: u16::try_from(info.scanCode).unwrap_or(0),
                extended: info.flags.0 & LLKHF_EXTENDED.0 != 0,
                pressed,
                injected: info.flags.0 & LLKHF_INJECTED.0 != 0,
            });
            wake_pump(WM_APP_KEY_READY);
            return LRESULT(1); // suppress locally (the point of capture)
        }
        // Capture is over. A Win key still lingering (held as capture ended,
        // its press swallowed) has its events swallowed through its release,
        // so the OS never sees a lone release — a Start-menu tap. Nothing
        // else is touched. A few comparisons (R-2).
        let lingering = if vk == VK_LWIN {
            Some(&LINGER_LWIN)
        } else if vk == VK_RWIN {
            Some(&LINGER_RWIN)
        } else {
            None
        };
        if let Some(lingering) = lingering {
            let (swallow, still) =
                reserved_chord::linger_verdict(lingering.load(Ordering::Relaxed), pressed);
            lingering.store(still, Ordering::Relaxed);
            if swallow {
                if !LINGER_LWIN.load(Ordering::Relaxed) && !LINGER_RWIN.load(Ordering::Relaxed) {
                    wake_pump(WM_APP_LINGER_DONE);
                }
                return LRESULT(1);
            }
        }
        // Passed through: the OS sees this Win event itself, so its key
        // state is true again and an earlier failed repair is moot.
        if vk == VK_LWIN {
            LWIN_UNTRUSTED.store(false, Ordering::Relaxed);
        } else if vk == VK_RWIN {
            RWIN_UNTRUSTED.store(false, Ordering::Relaxed);
        }
    }
    // SAFETY: forwarding exactly the arguments we received, as the hook
    // contract requires for events we do not consume.
    unsafe { CallNextHookEx(None, code, wparam, lparam) }
}

/// What the hook does with one event. Factored out of the callback so
/// the decision — the security-relevant part — is testable without
/// installing a real hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HookVerdict {
    /// Our own injection (tag match): pass through untouched, uncounted.
    /// Suppressing it would deaden injection; counting it would let our
    /// own output masquerade as user activity.
    PassOurInjection,
    /// User input while capturing: swallow it (the point of capture).
    Suppress,
    /// User input while not capturing: pass through, but still counted —
    /// the hook only exists during capture, so this is the teardown
    /// window where the flag is already clear.
    Pass,
}

fn hook_verdict(extra_info: usize, suppressing: bool) -> HookVerdict {
    if extra_info == CROSSOVER_INJECTION_TAG {
        HookVerdict::PassOurInjection
    } else if suppressing {
        HookVerdict::Suppress
    } else {
        HookVerdict::Pass
    }
}

/// Watchdog judgment for one period: raw events flowing while the hook
/// saw nothing means Windows removed the hook (R-2).
fn hook_lost(hook_delta: usize, raw_delta: usize) -> bool {
    hook_delta == 0 && raw_delta >= WATCHDOG_MIN_RAW_EVENTS
}

/// The `WH_MOUSE_LL` callback. Near-zero work (R-2): one field read,
/// at most two Relaxed atomic operations, return.
unsafe extern "system" fn mouse_hook_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code >= 0 {
        // SAFETY: for code >= 0 the WH_MOUSE_LL contract says lparam
        // points to a valid MSLLHOOKSTRUCT for the duration of the call.
        let info = unsafe { &*(lparam.0 as *const MSLLHOOKSTRUCT) };
        match hook_verdict(info.dwExtraInfo, SUPPRESSING.load(Ordering::Relaxed)) {
            HookVerdict::Suppress => {
                HOOK_EVENTS.fetch_add(1, Ordering::Relaxed);
                return LRESULT(1);
            }
            HookVerdict::Pass => {
                HOOK_EVENTS.fetch_add(1, Ordering::Relaxed);
            }
            HookVerdict::PassOurInjection => {}
        }
    }
    // SAFETY: forwarding exactly the arguments we received, as the hook
    // contract requires for events we do not consume.
    unsafe { CallNextHookEx(None, code, wparam, lparam) }
}

/// State shared between the public handle and the pump thread.
struct Shared {
    sink: Mutex<Option<InputSink>>,
    /// Reply channel for the in-flight start/stop request; `ops` on the
    /// handle serializes requests, so one slot suffices.
    reply: Mutex<Option<mpsc::Sender<Result<(), String>>>>,
    /// `is_capturing()`: capture installed *and* believed healthy. The
    /// watchdog clears it on hook loss so callers fail closed.
    active: AtomicBool,
    /// Untagged raw mouse reports seen (watchdog evidence).
    raw_events: AtomicUsize,
}

/// Win32 [`InputCapture`]. Owns the pump thread; dropping it shuts the
/// thread down (releasing capture if active).
pub struct WindowsInputCapture {
    shared: Arc<Shared>,
    /// The pump window, as a raw value so the handle stays `Send` (used
    /// only with `PostMessageW`; the pump thread owns the window).
    hwnd_raw: isize,
    pump: Option<std::thread::JoinHandle<()>>,
    /// Signalled by the pump as it leaves its loop, so `Drop` can wait a
    /// bounded time for it rather than joining a thread that may never
    /// return (see [`crate::pump`]). Behind a `Mutex` only to keep the
    /// capture `Sync` as its trait requires; it is read once, from `Drop`.
    stopped: Mutex<mpsc::Receiver<()>>,
    /// Serializes start/stop so the single reply slot is unambiguous.
    ops: Mutex<()>,
}

impl WindowsInputCapture {
    /// Start the pump thread and create the capture provider. Capture
    /// itself is not installed until [`InputCapture::start_capture`] —
    /// an idle provider costs the system nothing.
    ///
    /// # Errors
    ///
    /// [`InputError::CaptureUnavailable`] if the pump thread or its
    /// window cannot be created.
    pub fn new() -> Result<Self, InputError> {
        let shared = Arc::new(Shared {
            sink: Mutex::new(None),
            reply: Mutex::new(None),
            active: AtomicBool::new(false),
            raw_events: AtomicUsize::new(0),
        });
        let pump_shared = Arc::clone(&shared);
        let (init_tx, init_rx) = mpsc::channel::<Result<isize, String>>();
        // Signalled as the pump leaves its loop, so shutdown can tell
        // "stopped" from "wedged" without joining blind (see `pump`).
        let (stopped_tx, stopped) = mpsc::channel::<()>();

        let pump = std::thread::Builder::new()
            .name("crossover-input-pump".to_owned())
            .spawn(move || {
                pump_thread(&pump_shared, &init_tx);
                let _ = stopped_tx.send(());
            })
            .map_err(|e| InputError::CaptureUnavailable {
                reason: format!("spawning input pump thread: {e}"),
            })?;

        let hwnd_raw = init_rx
            .recv()
            .map_err(|_| InputError::CaptureUnavailable {
                reason: "input pump thread died during startup".to_owned(),
            })?
            .map_err(|reason| InputError::CaptureUnavailable { reason })?;

        Ok(Self {
            shared,
            hwnd_raw,
            pump: Some(pump),
            stopped: Mutex::new(stopped),
            ops: Mutex::new(()),
        })
    }

    /// Post `message` to the pump thread and wait for its verdict.
    fn request(&self, message: u32) -> Result<(), InputError> {
        let (tx, rx) = mpsc::channel();
        *self
            .shared
            .reply
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(tx);

        let hwnd = HWND(self.hwnd_raw as *mut core::ffi::c_void);
        // SAFETY: PostMessageW is thread-safe by API contract; the pump
        // thread owns and outlives the window until Drop joins it.
        unsafe { PostMessageW(Some(hwnd), message, WPARAM(0), LPARAM(0)) }.map_err(|e| {
            InputError::CaptureUnavailable {
                reason: format!("posting to input pump failed: {e}"),
            }
        })?;

        match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(reason)) => Err(InputError::CaptureUnavailable { reason }),
            Err(_) => Err(InputError::CaptureUnavailable {
                reason: "input pump did not respond".to_owned(),
            }),
        }
    }
}

impl InputCapture for WindowsInputCapture {
    fn start_capture(&self, sink: InputSink) -> Result<(), InputError> {
        // The pump is holding WM_ENDSESSION and would not answer: the
        // session is going away, so there is nothing to capture for.
        if session_end::is_ending() {
            return Err(InputError::CaptureUnavailable {
                reason: "the Windows session is ending".to_owned(),
            });
        }
        let _ops = self.ops.lock().unwrap_or_else(PoisonError::into_inner);
        // Installing the sink first makes the already-capturing case the
        // documented idempotent sink replacement; the pump only ever
        // reads it per delivered event.
        *self
            .shared
            .sink
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(sink);
        let result = self.request(WM_APP_START_CAPTURE);
        if result.is_err() {
            *self
                .shared
                .sink
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = None;
        }
        result
    }

    fn stop_capture(&self) -> Result<(), InputError> {
        // At session end the window procedure has already torn capture down
        // and is holding WM_ENDSESSION, so a request would only wait out its
        // timeout — stalling the release this stop is part of. A request
        // already in flight when the session started ending is not saved by
        // this: it holds `ops` until its 5 s reply timeout, longer than the
        // hold, so that release may not reach the peer — which still releases
        // everything when the connection drops.
        if session_end::is_ending() {
            return Ok(());
        }
        let _ops = self.ops.lock().unwrap_or_else(PoisonError::into_inner);
        self.request(WM_APP_STOP_CAPTURE)
    }

    fn is_capturing(&self) -> bool {
        let holds = capture_holds(self.shared.active.load(Ordering::Relaxed), || {
            crate::input::input_desktop_is_injectable()
        });
        if !holds && self.shared.active.load(Ordering::Relaxed) {
            tracing::info!(
                "this machine's input desktop is a secure one (a UAC prompt or the sign-in \
                 screen); its input cannot be captured there, so control comes back here"
            );
        }
        holds
    }

    fn escape_requested(&self) -> bool {
        // Read-and-clear: the keyboard hook set it (both Control keys, or
        // a dropped Win+L), and the caller acting on it releases control
        // (ADR 0008, ADR 0007's 2026-12-01 addendum).
        ESCAPE_REQUESTED.swap(false, Ordering::Relaxed)
    }

    fn last_input_tick(&self) -> Option<u32> {
        let mut info = LASTINPUTINFO {
            cbSize: u32::try_from(size_of::<LASTINPUTINFO>()).ok()?,
            dwTime: 0,
        };
        // SAFETY: GetLastInputInfo writes the last-input tick into the
        // struct we pass, whose cbSize we set; it returns false on failure
        // and touches nothing else.
        if unsafe { GetLastInputInfo(&raw mut info) }.as_bool() {
            Some(info.dwTime)
        } else {
            None
        }
    }

    fn current_tick(&self) -> Option<u32> {
        // GetLastInputInfo's dwTime is a GetTickCount value, so this is
        // "now" on the same (wrapping, millisecond) clock.
        // SAFETY: GetTickCount takes no arguments and only reads the
        // system tick count.
        Some(unsafe { GetTickCount() })
    }
}

impl Drop for WindowsInputCapture {
    fn drop(&mut self) {
        let hwnd = HWND(self.hwnd_raw as *mut core::ffi::c_void);
        // SAFETY: PostMessageW is safe from any thread with any window
        // handle; a stale handle at worst fails harmlessly.
        let _ = unsafe { PostMessageW(Some(hwnd), WM_APP_SHUTDOWN, WPARAM(0), LPARAM(0)) };
        if session_end::is_ending() {
            // The pump is holding WM_ENDSESSION until the process exits;
            // waiting for it here would only delay that exit. Detach it.
            self.pump.take();
            return;
        }
        let stopped = self
            .stopped
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        crate::pump::stop("input-capture", stopped, &mut self.pump);
    }
}

/// One raw mouse report, reduced to the fields translation needs —
/// plain integers so tests can build reports without Win32 types.
struct RawMouseReport {
    /// `RAWMOUSE::usFlags` (relative/absolute/virtual-desktop bits).
    flags: u16,
    /// `usButtonFlags`, widened once: the windows crate declares the
    /// `RI_MOUSE_*` constants as u32 while the field is u16.
    buttons: u32,
    /// `usButtonData` (wheel delta when a wheel flag is set).
    data: u16,
    /// `lLastX`/`lLastY`: relative delta, or absolute position in the
    /// normalized 0..=65535 space.
    x: i32,
    y: i32,
}

/// Screen extents for scaling absolute-mode motion into pixels.
#[derive(Clone, Copy)]
struct ScreenExtents {
    primary: (i32, i32),
    virtual_desktop: (i32, i32),
}

/// Converts absolute-mode positions (RDP sessions, some touchpads and
/// tablets) into the deltas the wire vocabulary speaks. Stateful: a
/// delta needs the previous position, and the first sample after a mode
/// switch has none, so it establishes position and emits nothing.
#[derive(Default)]
struct AbsoluteTracker {
    last: Option<(i32, i32)>,
}

/// Scale a delta in the normalized 0..=65535 absolute space onto a
/// screen extent in pixels.
fn scale_absolute(delta: i32, extent: i32) -> i32 {
    let scaled = i64::from(delta) * i64::from(extent) / 65536;
    // |delta| <= 65535 and extent fits i32, so the product / 65536 fits
    // i32 again; try_from cannot fail, but stays panic-free regardless.
    i32::try_from(scaled).unwrap_or(0)
}

/// `RI_MOUSE` button transitions in a fixed emission order, so one
/// report carrying several transitions translates deterministically
/// (NFR-2).
const BUTTON_TRANSITIONS: [(u32, PointerButton, bool); 10] = [
    (RI_MOUSE_LEFT_BUTTON_DOWN, PointerButton::Left, true),
    (RI_MOUSE_LEFT_BUTTON_UP, PointerButton::Left, false),
    (RI_MOUSE_RIGHT_BUTTON_DOWN, PointerButton::Right, true),
    (RI_MOUSE_RIGHT_BUTTON_UP, PointerButton::Right, false),
    (RI_MOUSE_MIDDLE_BUTTON_DOWN, PointerButton::Middle, true),
    (RI_MOUSE_MIDDLE_BUTTON_UP, PointerButton::Middle, false),
    (RI_MOUSE_BUTTON_4_DOWN, PointerButton::X1, true),
    (RI_MOUSE_BUTTON_4_UP, PointerButton::X1, false),
    (RI_MOUSE_BUTTON_5_DOWN, PointerButton::X2, true),
    (RI_MOUSE_BUTTON_5_UP, PointerButton::X2, false),
];

/// Translate one raw mouse report into pointer events, in a fixed
/// order: motion, then button transitions, then wheel (NFR-2).
fn translate_raw_mouse(
    report: &RawMouseReport,
    tracker: &mut AbsoluteTracker,
    extents: ScreenExtents,
    out: &mut Vec<PointerEvent>,
) {
    if report.flags & MOUSE_MOVE_ABSOLUTE.0 != 0 {
        let (width, height) = if report.flags & MOUSE_VIRTUAL_DESKTOP.0 != 0 {
            extents.virtual_desktop
        } else {
            extents.primary
        };
        if let Some((prev_x, prev_y)) = tracker.last {
            let dx = scale_absolute(report.x - prev_x, width);
            let dy = scale_absolute(report.y - prev_y, height);
            if dx != 0 || dy != 0 {
                out.push(PointerEvent::Motion { dx, dy });
            }
        }
        tracker.last = Some((report.x, report.y));
    } else {
        // Back in relative mode: a stale absolute anchor must not turn
        // the next absolute sample into a huge jump.
        tracker.last = None;
        if report.x != 0 || report.y != 0 {
            out.push(PointerEvent::Motion {
                dx: report.x,
                dy: report.y,
            });
        }
    }

    for (flag, button, pressed) in BUTTON_TRANSITIONS {
        if report.buttons & flag != 0 {
            out.push(PointerEvent::Button { button, pressed });
        }
    }

    // usButtonData carries the wheel delta as a signed value through an
    // unsigned field — same reinterpretation the injector performs in
    // the other direction, and already in SCROLL_UNITS_PER_DETENT units
    // (both are Windows' WHEEL_DELTA convention).
    let wheel = i32::from(report.data.cast_signed());
    if report.buttons & RI_MOUSE_WHEEL != 0 && wheel != 0 {
        out.push(PointerEvent::Scroll { dx: 0, dy: wheel });
    }
    if report.buttons & RI_MOUSE_HWHEEL != 0 && wheel != 0 {
        out.push(PointerEvent::Scroll { dx: wheel, dy: 0 });
    }
}

/// The raw-side twin of the hook's tag check: `ulExtraInformation` is
/// the u32 view of the `dwExtraInfo` the injector stamps.
fn is_our_injection(extra: u32) -> bool {
    usize::try_from(extra).is_ok_and(|e| e == CROSSOVER_INJECTION_TAG)
}

fn screen_extents() -> ScreenExtents {
    // SAFETY: GetSystemMetrics reads cached system values; no
    // preconditions.
    unsafe {
        ScreenExtents {
            primary: (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)),
            virtual_desktop: (
                GetSystemMetrics(SM_CXVIRTUALSCREEN),
                GetSystemMetrics(SM_CYVIRTUALSCREEN),
            ),
        }
    }
}

/// Everything the pump thread owns. Not shared: the hook handle, the
/// absolute-motion anchor, and the watchdog baselines live and die on
/// this thread.
struct Pump {
    shared: Arc<Shared>,
    hwnd: HWND,
    hook: Option<HHOOK>,
    /// The `WH_KEYBOARD_LL` hook, installed alongside the mouse hook.
    keyboard_hook: Option<HHOOK>,
    /// The keyboard hook kept after capture while a Windows key lingers
    /// ([`LINGER_LWIN`]); removed by [`Pump::end_linger`].
    linger_hook: Option<HHOOK>,
    /// Whether this pump holds the process-wide capture (guards the
    /// statics: a second, idle instance must never touch them).
    owns_capture: bool,
    tracker: AbsoluteTracker,
    /// Reused per report so steady-state forwarding does not allocate.
    events: Vec<PointerEvent>,
    watchdog_hook_baseline: usize,
    watchdog_raw_baseline: usize,
}

impl Pump {
    fn reply(&self, result: Result<(), String>) {
        if let Some(tx) = self
            .shared
            .reply
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            let _ = tx.send(result);
        }
    }

    fn on_start(&mut self) {
        let result = if self.hook.is_some() {
            // Already capturing: the caller has replaced the sink, and
            // that is the whole of the documented idempotent restart.
            Ok(())
        } else if CAPTURE_INSTALLED
            .compare_exchange(false, true, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            Err("another WindowsInputCapture is already active in this process".to_owned())
        } else {
            // A linger from the last capture gives way: the new capture
            // installs its own hook and seeds the Windows keys afresh,
            // withholding one that lingered until now.
            let lingering = (
                LINGER_LWIN.load(Ordering::Relaxed),
                LINGER_RWIN.load(Ordering::Relaxed),
            );
            self.end_linger();
            self.owns_capture = true;
            let installed = self.install(lingering);
            if installed.is_err() {
                // Roll back whatever partially succeeded; we own the
                // guard, so teardown is ours to run.
                self.teardown_capture(false);
            }
            installed
        };
        self.reply(result);
    }

    fn install(&mut self, lingering: (bool, bool)) -> Result<(), String> {
        // SAFETY: installing a low-level hook whose callback lives in
        // this module; a null module handle is documented-correct for
        // WH_*_LL hooks (the callback is in this process, not a DLL).
        let hook = unsafe { SetWindowsHookExW(WH_MOUSE_LL, Some(mouse_hook_proc), None, 0) }
            .map_err(|e| format!("SetWindowsHookExW(WH_MOUSE_LL) failed: {e}"))?;
        self.hook = Some(hook);

        // The keyboard callback posts to this window; publish it before the
        // hook can fire (ADR 0008).
        PUMP_HWND.store(self.hwnd.0 as isize, Ordering::Relaxed);
        LEFT_CTRL_DOWN.store(false, Ordering::Relaxed);
        RIGHT_CTRL_DOWN.store(false, Ordering::Relaxed);
        reset_key_state();
        // A repair whose wake was lost (the post failed) must not fire on
        // a later, unrelated one.
        REPAIR_LWIN.store(false, Ordering::Relaxed);
        REPAIR_RWIN.store(false, Ordering::Relaxed);
        // Another instance's linger, if any, gives way to this capture.
        LINGER_LWIN.store(false, Ordering::Relaxed);
        LINGER_RWIN.store(false, Ordering::Relaxed);
        seed_win_state(lingering, os_reports_down);
        if seed_held_keys(os_reports_down) {
            mask_held_keys();
        }
        ESCAPE_REQUESTED.store(false, Ordering::Relaxed);
        KEY_QUEUE
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        // SAFETY: as for the mouse hook — the callback lives in this
        // module, null module handle is correct for a low-level hook.
        let keyboard_hook =
            unsafe { SetWindowsHookExW(WH_KEYBOARD_LL, Some(keyboard_hook_proc), None, 0) }
                .map_err(|e| format!("SetWindowsHookExW(WH_KEYBOARD_LL) failed: {e}"))?;
        self.keyboard_hook = Some(keyboard_hook);

        let size = u32::try_from(size_of::<RAWINPUTDEVICE>())
            .map_err(|_| "RAWINPUTDEVICE size does not fit in u32".to_owned())?;
        let device = RAWINPUTDEVICE {
            usUsagePage: HID_USAGE_PAGE_GENERIC,
            usUsage: HID_USAGE_GENERIC_MOUSE,
            // INPUTSINK: deliver WM_INPUT regardless of focus — capture
            // runs precisely when the user is *not* working in our
            // (invisible) window.
            dwFlags: RIDEV_INPUTSINK,
            hwndTarget: self.hwnd,
        };
        // SAFETY: registering one correctly initialised RAWINPUTDEVICE
        // whose target window this thread owns.
        unsafe { RegisterRawInputDevices(&[device], size) }
            .map_err(|e| format!("RegisterRawInputDevices failed: {e}"))?;

        // SAFETY: associating a timer with the window this thread owns;
        // no callback function, so WM_TIMER arrives through the pump.
        let timer =
            unsafe { SetTimer(Some(self.hwnd), WATCHDOG_TIMER_ID, WATCHDOG_PERIOD_MS, None) };
        if timer == 0 {
            // Without the watchdog, hook loss would be silent — exactly
            // what R-2 forbids. No watchdog, no capture.
            return Err("SetTimer for the hook-loss watchdog failed".to_owned());
        }

        HOOK_EVENTS.store(0, Ordering::Relaxed);
        self.shared.raw_events.store(0, Ordering::Relaxed);
        self.watchdog_hook_baseline = 0;
        self.watchdog_raw_baseline = 0;
        self.tracker = AbsoluteTracker::default();
        SUPPRESSING.store(true, Ordering::Relaxed);
        self.shared.active.store(true, Ordering::Relaxed);
        Ok(())
    }

    /// Tear down whatever part of capture is installed. Lenient by
    /// design: stop is what error paths call when state is uncertain,
    /// so individual teardown failures are ignored — including
    /// unhooking a hook Windows already removed (R-2).
    ///
    /// `end_held_win` asks teardown to keep any Windows key still held from
    /// opening this machine's Start menu on release ([`end_held_wins`]):
    /// the mask for a seeded key, a bounded linger of the keyboard hook for
    /// one pressed during capture. Only an ordinary stop asks: after hook
    /// loss the hook is gone or its state stale, a failed install never
    /// captured a key, and at the end of a session the Start menu is moot.
    fn teardown_capture(&mut self, end_held_win: bool) {
        if !self.owns_capture {
            return; // idle instance: the statics belong to someone else
        }
        SUPPRESSING.store(false, Ordering::Relaxed);
        self.shared.active.store(false, Ordering::Relaxed);

        // SAFETY: cancelling the timer set on this thread's window; may
        // not exist if install failed early, which KillTimer tolerates.
        unsafe {
            let _ = KillTimer(Some(self.hwnd), WATCHDOG_TIMER_ID);
        }
        if let Ok(size) = u32::try_from(size_of::<RAWINPUTDEVICE>()) {
            let device = RAWINPUTDEVICE {
                usUsagePage: HID_USAGE_PAGE_GENERIC,
                usUsage: HID_USAGE_GENERIC_MOUSE,
                // RIDEV_REMOVE requires a null target window.
                dwFlags: RIDEV_REMOVE,
                hwndTarget: HWND::default(),
            };
            // SAFETY: removing our own registration; fails harmlessly if
            // registration never happened.
            unsafe {
                let _ = RegisterRawInputDevices(&[device], size);
            }
        }
        if let Some(hook) = self.hook.take() {
            // SAFETY: unhooking the hook this thread installed. Fails if
            // Windows already removed it — the very condition the
            // watchdog detects — and that failure changes nothing.
            unsafe {
                let _ = UnhookWindowsHookEx(hook);
            }
        }
        let mut linger = false;
        if end_held_win && self.keyboard_hook.is_some() {
            // A repair already flagged releases a seeded Win; let it land
            // first, so the seeded state judged below is current.
            repair_win_releases();
            linger = end_held_wins();
        }
        if let Some(keyboard_hook) = self.keyboard_hook.take() {
            if linger {
                // Keep the hook, suppressing nothing but the lingering Win
                // keys, until they are released or the bound passes.
                self.linger_hook = Some(keyboard_hook);
                // SAFETY: a timer on the window this thread owns; no
                // callback, so WM_TIMER arrives through the pump.
                let timer =
                    unsafe { SetTimer(Some(self.hwnd), LINGER_TIMER_ID, LINGER_BOUND_MS, None) };
                if timer == 0 {
                    // Unbounded is not an option: give the linger up.
                    self.end_linger();
                    linger = false;
                }
            } else {
                // SAFETY: unhooking the keyboard hook this thread installed;
                // an already-removed hook fails harmlessly.
                unsafe {
                    let _ = UnhookWindowsHookEx(keyboard_hook);
                }
            }
        }
        if !linger {
            // The keyboard callback must not reach a torn-down pump. A
            // lingering hook still needs it, to report the release; the
            // linger's end clears it.
            PUMP_HWND.store(0, Ordering::Relaxed);
        }
        LEFT_CTRL_DOWN.store(false, Ordering::Relaxed);
        RIGHT_CTRL_DOWN.store(false, Ordering::Relaxed);
        // The Win and L releases usually never come: the lock moves to the
        // secure desktop, where hooks do not run, and the Win+L hand-back
        // tears capture down here. Forget them, so the next capture's first
        // L is judged afresh.
        reset_key_state();
        ESCAPE_REQUESTED.store(false, Ordering::Relaxed);
        KEY_QUEUE
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        *self
            .shared
            .sink
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        self.owns_capture = false;
        CAPTURE_INSTALLED.store(false, Ordering::Relaxed);
    }

    fn on_stop(&mut self) {
        self.teardown_capture(true);
        self.reply(Ok(()));
    }

    /// End the post-capture linger, if any: forget the lingering keys, stop
    /// the bound, remove the hook. Called when the lingering keys are
    /// released, when the bound passes, before a new capture installs (which
    /// installs its own hook), and when the session or the pump ends.
    fn end_linger(&mut self) {
        LINGER_LWIN.store(false, Ordering::Relaxed);
        LINGER_RWIN.store(false, Ordering::Relaxed);
        // SAFETY: cancelling a timer on this thread's window; a timer that
        // does not exist is tolerated.
        unsafe {
            let _ = KillTimer(Some(self.hwnd), LINGER_TIMER_ID);
        }
        if let Some(hook) = self.linger_hook.take() {
            // SAFETY: unhooking the keyboard hook this thread installed; an
            // already-removed hook fails harmlessly.
            unsafe {
                let _ = UnhookWindowsHookEx(hook);
            }
            // Clear the wake target only if it is still ours: another
            // instance may have installed capture since, and zeroing its
            // handle would leave its swallowed keys never forwarded.
            let _ = PUMP_HWND.compare_exchange(
                self.hwnd.0 as isize,
                0,
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
        }
    }

    /// The lingering hook reported its last key released.
    fn on_linger_done(&mut self) {
        if !LINGER_LWIN.load(Ordering::Relaxed) && !LINGER_RWIN.load(Ordering::Relaxed) {
            self.end_linger();
        }
    }

    fn on_watchdog_tick(&mut self) {
        if !self.owns_capture {
            return;
        }
        let hook_now = HOOK_EVENTS.load(Ordering::Relaxed);
        let raw_now = self.shared.raw_events.load(Ordering::Relaxed);
        let hook_delta = hook_now.wrapping_sub(self.watchdog_hook_baseline);
        let raw_delta = raw_now.wrapping_sub(self.watchdog_raw_baseline);
        self.watchdog_hook_baseline = hook_now;
        self.watchdog_raw_baseline = raw_now;

        if hook_lost(hook_delta, raw_delta) {
            // NFR-3: the loss itself is the diagnostic; is_capturing()
            // flipping false is what the caller acts on.
            tracing::warn!(
                raw_delta,
                "low-level mouse hook lost (R-2); failing closed and releasing capture"
            );
            self.teardown_capture(false);
        }
    }

    fn on_raw_input(&mut self, lparam: LPARAM) {
        if !self.owns_capture {
            return; // stray report queued around teardown
        }
        let Some(mouse) = read_raw_mouse(lparam) else {
            return;
        };
        if is_our_injection(mouse.ulExtraInformation) {
            return;
        }
        self.shared.raw_events.fetch_add(1, Ordering::Relaxed);

        // SAFETY: RAWMOUSE's button union is two views of the same bits
        // (one u32 versus two u16s); reading the split view is always
        // valid for a mouse report.
        let (button_flags, button_data) = unsafe {
            (
                mouse.Anonymous.Anonymous.usButtonFlags,
                mouse.Anonymous.Anonymous.usButtonData,
            )
        };
        let report = RawMouseReport {
            flags: mouse.usFlags.0,
            buttons: u32::from(button_flags),
            data: button_data,
            x: mouse.lLastX,
            y: mouse.lLastY,
        };

        self.events.clear();
        translate_raw_mouse(
            &report,
            &mut self.tracker,
            screen_extents(),
            &mut self.events,
        );
        if self.events.is_empty() {
            return;
        }
        if let Some(sink) = self
            .shared
            .sink
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            for event in &self.events {
                // Contract (InputSink): quick and non-blocking — this
                // runs on the thread whose stall would overrun the hook
                // timeout (R-2). Raw Input on this path is mouse only, so
                // every event is a pointer event.
                sink(InputEvent::Pointer(*event));
            }
        }
    }

    /// Drain the keyboard queue the callback filled, translate each key,
    /// and deliver it. Runs on the pump after the callback returns, so
    /// the scan-code lookup and the sink call are off the hot hook path
    /// (R-2).
    fn on_key_ready(&mut self) {
        if !self.owns_capture {
            return; // stray wake queued around teardown
        }
        let drained: Vec<RawKey> = {
            let mut queue = KEY_QUEUE.lock().unwrap_or_else(PoisonError::into_inner);
            queue.drain(..).collect()
        };
        let mut events = Vec::with_capacity(drained.len());
        for raw in drained {
            let hid = keymap::scancode_to_hid(raw.scancode, raw.extended);
            // Diagnostic (RUST_LOG=crossover_platform_windows=debug): the
            // exact scan code, extended and injected flags, and resulting
            // HID for every captured key — the ground truth for the
            // phantom-shift the driver injects around navigation keys
            // under Shift+NumLock.
            tracing::debug!(
                scancode = raw.scancode,
                extended = raw.extended,
                injected = raw.injected,
                pressed = raw.pressed,
                ?hid,
                "captured key"
            );
            if let Some(event) = translate_key(raw) {
                events.push(InputEvent::Key(event));
            }
        }
        if events.is_empty() {
            return;
        }
        if let Some(sink) = self
            .shared
            .sink
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            for event in events {
                // Contract (InputSink): quick and non-blocking.
                sink(event);
            }
        }
    }
}

/// Fetch the `RAWMOUSE` behind a `WM_INPUT` message. `None` for
/// non-mouse input or any API failure — skipping a report is always
/// safe; panicking or blocking here never is.
fn read_raw_mouse(lparam: LPARAM) -> Option<RAWMOUSE> {
    let hrawinput = HRAWINPUT(lparam.0 as *mut core::ffi::c_void);
    let mut raw = RAWINPUT::default();
    let mut size = u32::try_from(size_of::<RAWINPUT>()).ok()?;
    let header_size = u32::try_from(size_of::<RAWINPUTHEADER>()).ok()?;
    // SAFETY: the buffer is a live RAWINPUT and `size` is its true
    // size; GetRawInputData copies at most that many bytes. A mouse
    // report always fits; anything larger is refused by the API (it
    // returns -1), which the check below treats as "skip".
    let copied = unsafe {
        GetRawInputData(
            hrawinput,
            RID_INPUT,
            Some((&raw mut raw).cast()),
            &raw mut size,
            header_size,
        )
    };
    if copied == u32::MAX || copied == 0 {
        return None;
    }
    if raw.header.dwType != RIM_TYPEMOUSE.0 {
        return None;
    }
    // SAFETY: dwType == RIM_TYPEMOUSE guarantees the union holds the
    // mouse variant.
    Some(unsafe { raw.data.mouse })
}

// The pump's state, reachable from the window procedure on the same
// thread. A window procedure is a C callback that cannot capture, and
// `WM_ENDSESSION` must tear capture down *inside* that callback: once it
// returns, Windows may end the process at any moment. Each pump thread has
// its own slot. The message loop borrows it only for the duration of one
// handler, never across `GetMessageW`/`DispatchMessageW` (where the window
// procedure runs), so the procedure's borrow does not collide with it.
thread_local! {
    static PUMP: RefCell<Option<Pump>> = const { RefCell::new(None) };
}

/// Run `f` on this thread's pump, if it has one and it is not already
/// borrowed.
fn with_pump(f: impl FnOnce(&mut Pump)) {
    PUMP.with(|slot| {
        if let Ok(mut slot) = slot.try_borrow_mut()
            && let Some(pump) = slot.as_mut()
        {
            f(pump);
        }
    });
}

/// The capture window's class name. A class of our own rather than the
/// prebuilt `STATIC`, for the window procedure that answers the
/// end-of-session messages.
const CAPTURE_WINDOW_CLASS: windows::core::PCWSTR = w!("CrossoverInputCapture");

/// Register the capture window class, once per process, and return the
/// module instance it is registered under (as a raw value, so the cached
/// result is `Send`).
fn capture_window_class() -> Result<isize, String> {
    static REGISTERED: OnceLock<Result<isize, String>> = OnceLock::new();
    REGISTERED
        .get_or_init(|| {
            // SAFETY: a null module name asks for this executable's own
            // handle, which needs no release.
            let module = unsafe { GetModuleHandleW(None) }
                .map_err(|e| format!("getting the module handle: {e}"))?;
            let instance = HINSTANCE(module.0);
            let class = WNDCLASSEXW {
                cbSize: u32::try_from(size_of::<WNDCLASSEXW>())
                    .map_err(|_| "WNDCLASSEXW size".to_owned())?,
                lpfnWndProc: Some(capture_window_proc),
                hInstance: instance,
                lpszClassName: CAPTURE_WINDOW_CLASS,
                ..Default::default()
            };
            // SAFETY: `class` is fully initialised, its procedure is a valid
            // `extern "system"` function, and the class name is a static
            // wide string that outlives the registration.
            if unsafe { RegisterClassExW(&raw const class) } == 0 {
                return Err(format!(
                    "registering the capture window class: {}",
                    windows::core::Error::from_thread()
                ));
            }
            Ok(instance.0 as isize)
        })
        .clone()
}

/// The capture window's procedure. Everything but the two end-of-session
/// messages gets default handling — what the `STATIC` class gave it before,
/// including the cleanup `WM_INPUT` requires.
unsafe extern "system" fn capture_window_proc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match message {
        // Never veto the end of a session: whatever the worker is doing,
        // shutting down is the user's call. TRUE allows it.
        WM_QUERYENDSESSION => LRESULT(1),
        WM_ENDSESSION => {
            // FALSE means the end was cancelled (another application vetoed
            // it): carry on as if nothing happened.
            if wparam.0 != 0 {
                end_session();
            }
            LRESULT(0)
        }
        // SAFETY: the arguments are exactly those Windows passed in.
        _ => unsafe { DefWindowProcW(hwnd, message, wparam, lparam) },
    }
}

/// The session is ending: release capture now, tell the application, and
/// give it a bounded time to release input on both machines and exit with
/// the session-ended code (`WorkerExit::SESSION_ENDED`) before returning —
/// after which Windows may end the process.
fn end_session() {
    // Stop swallowing input first, unconditionally, so local input acts
    // locally whatever follows.
    SUPPRESSING.store(false, Ordering::Relaxed);
    // Unhook too, so no hook callback waits on this thread while it holds
    // the message below (R-2); that includes a keyboard hook lingering after
    // capture for a held Win. The pump state is not borrowed here: nothing
    // the pump runs while borrowed dispatches messages (teardown no longer
    // waits on the hook). If it ever were, the hooks stay — passing input
    // through, bar at most one lingering Win — until the process exits.
    let mut torn_down = false;
    with_pump(|pump| {
        pump.teardown_capture(false);
        pump.end_linger();
        torn_down = true;
    });
    let waiting = session_end::begin();
    tracing::info!(
        torn_down,
        waiting,
        "Windows session ending: input capture released"
    );
    // Hold the message only with the hooks gone: a hook left installed on a
    // thread that is sleeping would stall every input event system-wide
    // until Windows timed it out. Without the hold, Windows may end the
    // process before the application's release reaches the peer, which then
    // releases on disconnect.
    if waiting && torn_down {
        // Ended early by the process exiting: the application exits as soon
        // as it has released input and finished its run.
        std::thread::sleep(SESSION_END_GRACE);
    }
}

/// The pump thread: create a hidden top-level window (message-only
/// windows do not receive Raw Input), then serve capture requests,
/// `WM_INPUT` reports, and watchdog ticks until shutdown.
fn pump_thread(shared: &Arc<Shared>, init: &mpsc::Sender<Result<isize, String>>) {
    let instance = match capture_window_class() {
        Ok(instance) => HINSTANCE(instance as *mut core::ffi::c_void),
        Err(e) => {
            let _ = init.send(Err(e));
            return;
        }
    };
    // SAFETY: creating a window of our registered class, whose procedure
    // is `capture_window_proc`. Zero-sized, never shown — invisible, but a
    // real top-level window, which Raw Input delivery requires.
    let hwnd = match unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            CAPTURE_WINDOW_CLASS,
            w!("crossover-input-capture"),
            WINDOW_STYLE(0),
            0,
            0,
            0,
            0,
            None,
            None,
            Some(instance),
            None,
        )
    } {
        Ok(hwnd) => hwnd,
        Err(e) => {
            let _ = init.send(Err(format!("creating capture window: {e}")));
            return;
        }
    };
    let _ = init.send(Ok(hwnd.0 as isize));

    let pump = Pump {
        shared: Arc::clone(shared),
        hwnd,
        hook: None,
        keyboard_hook: None,
        linger_hook: None,
        owns_capture: false,
        tracker: AbsoluteTracker::default(),
        events: Vec::new(),
        watchdog_hook_baseline: 0,
        watchdog_raw_baseline: 0,
    };
    PUMP.with(|slot| *slot.borrow_mut() = Some(pump));

    let mut msg = MSG::default();
    loop {
        // SAFETY: standard message pump for this thread's queue. The
        // hook callback also runs inside this call, which is why
        // everything dispatched from here must stay prompt (R-2).
        let result = unsafe { GetMessageW(&raw mut msg, None, 0, 0) };
        if result.0 <= 0 {
            break; // WM_QUIT or an error: stop capturing
        }
        match msg.message {
            WM_INPUT => {
                with_pump(|pump| pump.on_raw_input(msg.lParam));
                // Still dispatched: DefWindowProc performs the API's
                // required cleanup for WM_INPUT.
                // SAFETY: standard message dispatch.
                unsafe {
                    let _ = TranslateMessage(&raw const msg);
                    DispatchMessageW(&raw const msg);
                }
            }
            WM_APP_KEY_READY => with_pump(Pump::on_key_ready),
            // Not gated on owning capture: a repair posted just before
            // teardown must still reach the OS.
            WM_APP_REPAIR_WIN => repair_win_releases(),
            WM_APP_LINGER_DONE => with_pump(Pump::on_linger_done),
            WM_TIMER if msg.wParam.0 == LINGER_TIMER_ID => with_pump(Pump::end_linger),
            WM_TIMER if msg.wParam.0 == WATCHDOG_TIMER_ID => with_pump(Pump::on_watchdog_tick),
            WM_APP_START_CAPTURE => with_pump(Pump::on_start),
            WM_APP_STOP_CAPTURE => with_pump(Pump::on_stop),
            WM_APP_SHUTDOWN => break,
            _ => {
                // SAFETY: standard message dispatch.
                unsafe {
                    let _ = TranslateMessage(&raw const msg);
                    DispatchMessageW(&raw const msg);
                }
            }
        }
    }

    if let Some(mut pump) = PUMP.with(|slot| slot.borrow_mut().take()) {
        pump.teardown_capture(false);
        pump.end_linger();
    }
    // SAFETY: destroying the window this thread created.
    let _ = unsafe { DestroyWindow(hwnd) };
}

/// Whether capture still holds this machine's input: installed, and the
/// input desktop is still this session's own. A secure desktop (a UAC
/// prompt, or the sign-in screen when the machine locks other than by
/// Win+L) gets input the hooks never see, the escape chord included, while
/// the hooks stay installed; without this, the controlling machine kept its
/// cursor hidden and could not be got back. The desktop is checked only
/// while capture is active.
fn capture_holds(active: bool, desktop_is_ours: impl FnOnce() -> bool) -> bool {
    active && desktop_is_ours()
}

#[cfg(test)]
mod tests {
    #[test]
    fn capture_lets_go_when_the_input_desktop_is_not_this_sessions() {
        assert!(super::capture_holds(true, || true));
        // A UAC prompt or the sign-in screen has the input desktop.
        assert!(!super::capture_holds(true, || false));
        // Not capturing: the desktop is not even checked.
        assert!(!super::capture_holds(false, || {
            panic!("checked the desktop while not capturing")
        }));
    }

    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::{Duration, Instant};

    use crossover_platform::{
        InputCapture, InputError, InputEvent, InputSink, KeyEvent, PointerButton, PointerEvent,
    };
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        INPUT, INPUT_0, INPUT_MOUSE, MOUSEEVENTF_WHEEL, MOUSEINPUT, SendInput,
    };
    use windows::Win32::UI::Input::{MOUSE_MOVE_ABSOLUTE, MOUSE_VIRTUAL_DESKTOP};
    use windows::Win32::UI::WindowsAndMessaging::{
        RI_MOUSE_BUTTON_5_DOWN, RI_MOUSE_HWHEEL, RI_MOUSE_LEFT_BUTTON_DOWN,
        RI_MOUSE_LEFT_BUTTON_UP, RI_MOUSE_WHEEL,
    };

    use super::{
        AbsoluteTracker, HookVerdict, RawKey, RawMouseReport, ScreenExtents, WindowsInputCapture,
        hook_lost, hook_verdict, is_our_injection, translate_key, translate_raw_mouse,
    };
    use super::{
        LEFT_WIN_DOWN, LEFT_WIN_SEEDED, LINGER_BOUND_MS, LINGER_LWIN, LWIN_UNTRUSTED, PUMP_HWND,
    };
    use super::{keyboard_hook_proc, reset_key_state};
    use crate::input::CROSSOVER_INJECTION_TAG;
    use crate::reserved_chord::VK_LWIN;
    use std::sync::atomic::Ordering;
    use windows::Win32::Foundation::{LPARAM, WPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{KBDLLHOOKSTRUCT, LLKHF_UP};

    #[test]
    fn keyboard_translation_maps_scancode_to_hid_by_the_table() {
        // 'a': scancode 0x1E, not extended → HID 0x04, a press.
        assert_eq!(
            translate_key(RawKey {
                scancode: 0x1E,
                extended: false,
                pressed: true,
                injected: false,
            }),
            Some(KeyEvent::press(0x04))
        );
        // Right Control: scancode 0x1D *extended* → HID 0xE4, a release —
        // the extended flag keeps it distinct from Left Control.
        assert_eq!(
            translate_key(RawKey {
                scancode: 0x1D,
                extended: true,
                pressed: false,
                injected: false,
            }),
            Some(KeyEvent::release(0xE4))
        );
        // A scan code Crossover does not carry is skipped, not guessed.
        assert!(
            translate_key(RawKey {
                scancode: 0x00,
                extended: false,
                pressed: true,
                injected: false,
            })
            .is_none()
        );
    }

    #[test]
    fn right_shift_is_recognized_even_when_reported_extended() {
        // Real hardware (Phase 5 soak): Right Shift arrives through the
        // low-level hook as scan code 0x36 *with* the E0 extended flag. It
        // must still map to Right Shift (HID 0xE5), not be dropped — else
        // shifted characters typed with the right hand lose their modifier
        // on the peer (e.g. '?' arrives as '/').
        assert_eq!(
            translate_key(RawKey {
                scancode: 0x36,
                extended: true,
                pressed: true,
                injected: false,
            }),
            Some(KeyEvent::press(0xE5))
        );
        // And the ordinary non-extended report maps identically.
        assert_eq!(
            translate_key(RawKey {
                scancode: 0x36,
                extended: false,
                pressed: false,
                injected: false,
            }),
            Some(KeyEvent::release(0xE5))
        );
    }

    /// Input capture is process-exclusive by design; serialize every
    /// test that installs the real hook.
    fn capture_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    const NO_EXTENTS: ScreenExtents = ScreenExtents {
        primary: (0, 0),
        virtual_desktop: (0, 0),
    };

    fn translate(report: &RawMouseReport, tracker: &mut AbsoluteTracker) -> Vec<PointerEvent> {
        let mut out = Vec::new();
        translate_raw_mouse(report, tracker, NO_EXTENTS, &mut out);
        out
    }

    fn relative(x: i32, y: i32, buttons: u32, data: u16) -> RawMouseReport {
        RawMouseReport {
            flags: 0,
            buttons,
            data,
            x,
            y,
        }
    }

    // ---- the hook's decision, without a hook ----

    /// The tag check is loop prevention (ADR 0007): our own injections
    /// must pass through unsuppressed no matter what state capture is
    /// in, or injection and capture on one machine would fight.
    #[test]
    fn tagged_events_always_pass() {
        assert_eq!(
            hook_verdict(CROSSOVER_INJECTION_TAG, true),
            HookVerdict::PassOurInjection
        );
        assert_eq!(
            hook_verdict(CROSSOVER_INJECTION_TAG, false),
            HookVerdict::PassOurInjection
        );
    }

    #[test]
    fn untagged_events_are_suppressed_only_while_capturing() {
        assert_eq!(hook_verdict(0, true), HookVerdict::Suppress);
        assert_eq!(hook_verdict(0, false), HookVerdict::Pass);
        // An arbitrary non-tag extra-info value (drivers stash things
        // here) is still user input.
        assert_eq!(hook_verdict(0xDEAD_BEEF, true), HookVerdict::Suppress);
    }

    #[test]
    fn raw_side_tag_check_matches_the_hook_side() {
        // The tag constant fits u32 by construction; if that ever
        // changes, the raw path would stop recognising injections.
        assert!(is_our_injection(0x584F_5652));
        assert!(!is_our_injection(0));
        assert!(!is_our_injection(0xDEAD_BEEF));
    }

    // ---- the watchdog's judgment, without losing a hook ----

    #[test]
    fn watchdog_declares_loss_only_on_unmatched_raw_flow() {
        // Dead hook, moving mouse: loss.
        assert!(hook_lost(0, 5));
        assert!(hook_lost(0, 500));
        // Idle machine: indistinguishable from healthy, so healthy.
        assert!(!hook_lost(0, 0));
        // Hook alive: never loss, whatever the skew.
        assert!(!hook_lost(1, 500));
        // Below threshold: could be tick-boundary skew, not loss.
        assert!(!hook_lost(0, 4));
    }

    // ---- translation ----

    #[test]
    fn relative_motion_passes_through_unscaled() {
        let mut tracker = AbsoluteTracker::default();
        let events = translate(&relative(7, -3, 0, 0), &mut tracker);
        assert_eq!(events, vec![PointerEvent::Motion { dx: 7, dy: -3 }]);
    }

    #[test]
    fn motionless_reports_emit_no_motion() {
        let mut tracker = AbsoluteTracker::default();
        let events = translate(&relative(0, 0, RI_MOUSE_LEFT_BUTTON_DOWN, 0), &mut tracker);
        assert_eq!(
            events,
            vec![PointerEvent::Button {
                button: PointerButton::Left,
                pressed: true,
            }]
        );
    }

    #[test]
    fn buttons_and_wheel_translate_in_fixed_order() {
        let mut tracker = AbsoluteTracker::default();
        let events = translate(
            &relative(
                2,
                0,
                RI_MOUSE_LEFT_BUTTON_UP | RI_MOUSE_BUTTON_5_DOWN | RI_MOUSE_WHEEL,
                120,
            ),
            &mut tracker,
        );
        assert_eq!(
            events,
            vec![
                PointerEvent::Motion { dx: 2, dy: 0 },
                PointerEvent::Button {
                    button: PointerButton::Left,
                    pressed: false,
                },
                PointerEvent::Button {
                    button: PointerButton::X2,
                    pressed: true,
                },
                PointerEvent::Scroll { dx: 0, dy: 120 },
            ]
        );
    }

    #[test]
    fn negative_wheel_survives_the_u16_reinterpretation() {
        let mut tracker = AbsoluteTracker::default();
        // -120 as the u16 the wire carries.
        let events = translate(
            &relative(0, 0, RI_MOUSE_WHEEL, (-120i16).cast_unsigned()),
            &mut tracker,
        );
        assert_eq!(events, vec![PointerEvent::Scroll { dx: 0, dy: -120 }]);
    }

    #[test]
    fn horizontal_wheel_maps_to_dx() {
        let mut tracker = AbsoluteTracker::default();
        let events = translate(&relative(0, 0, RI_MOUSE_HWHEEL, 120), &mut tracker);
        assert_eq!(events, vec![PointerEvent::Scroll { dx: 120, dy: 0 }]);
    }

    /// Absolute mode (RDP, tablets): the first sample only anchors;
    /// subsequent samples emit deltas scaled from the 0..=65535 space
    /// onto the screen extent.
    #[test]
    fn absolute_motion_becomes_deltas_after_an_anchor() {
        let mut tracker = AbsoluteTracker::default();
        let extents = ScreenExtents {
            primary: (1920, 1080),
            virtual_desktop: (0, 0),
        };
        let absolute = |x: i32, y: i32| RawMouseReport {
            flags: MOUSE_MOVE_ABSOLUTE.0,
            buttons: 0,
            data: 0,
            x,
            y,
        };

        let mut out = Vec::new();
        translate_raw_mouse(&absolute(32768, 32768), &mut tracker, extents, &mut out);
        assert!(out.is_empty(), "first absolute sample must only anchor");

        // 65536 units across 1920 pixels: 1024 units ≈ 30 pixels.
        translate_raw_mouse(&absolute(33792, 32768), &mut tracker, extents, &mut out);
        assert_eq!(out, vec![PointerEvent::Motion { dx: 30, dy: 0 }]);
    }

    #[test]
    fn virtual_desktop_flag_selects_the_virtual_extent() {
        let mut tracker = AbsoluteTracker::default();
        let extents = ScreenExtents {
            primary: (1920, 1080),
            virtual_desktop: (3840, 1080),
        };
        let report = |x: i32| RawMouseReport {
            flags: MOUSE_MOVE_ABSOLUTE.0 | MOUSE_VIRTUAL_DESKTOP.0,
            buttons: 0,
            data: 0,
            x,
            y: 0,
        };
        let mut out = Vec::new();
        translate_raw_mouse(&report(0), &mut tracker, extents, &mut out);
        translate_raw_mouse(&report(1024), &mut tracker, extents, &mut out);
        // 1024 units on a 3840-wide virtual desktop: 60 pixels, not 30.
        assert_eq!(out, vec![PointerEvent::Motion { dx: 60, dy: 0 }]);
    }

    #[test]
    fn returning_to_relative_mode_drops_the_absolute_anchor() {
        let mut tracker = AbsoluteTracker::default();
        let extents = ScreenExtents {
            primary: (1920, 1080),
            virtual_desktop: (0, 0),
        };
        let mut out = Vec::new();
        translate_raw_mouse(
            &RawMouseReport {
                flags: MOUSE_MOVE_ABSOLUTE.0,
                buttons: 0,
                data: 0,
                x: 100,
                y: 100,
            },
            &mut tracker,
            extents,
            &mut out,
        );
        translate_raw_mouse(&relative(1, 1, 0, 0), &mut tracker, extents, &mut out);
        assert!(tracker.last.is_none(), "relative report must clear anchor");
    }

    // ---- the real thing: hook + raw input on this machine's desktop ----
    //
    // These install the real WH_MOUSE_LL hook, so while one runs, real
    // local mouse input is briefly suppressed. Each holds capture for
    // well under a second. A live desktop can also feed real events into
    // the sink, so assertions use distinctive markers, never counts.

    fn collecting_sink() -> (InputSink, Arc<Mutex<Vec<InputEvent>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink_seen = Arc::clone(&seen);
        let sink: InputSink = Box::new(move |event| {
            sink_seen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(event);
        });
        (sink, seen)
    }

    /// A wheel event with a delta no human scroll produces mid-test,
    /// used as an unambiguous marker in both directions.
    const MARKER_WHEEL: i32 = 360;

    fn send_marker_wheel(extra_info: usize) {
        let input = INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: 0,
                    dy: 0,
                    mouseData: MARKER_WHEEL.cast_unsigned(),
                    dwFlags: MOUSEEVENTF_WHEEL,
                    time: 0,
                    dwExtraInfo: extra_info,
                },
            },
        };
        let size = i32::try_from(size_of::<INPUT>()).expect("INPUT size fits in i32");
        // SAFETY: one correctly initialised INPUT and its true size.
        let accepted = unsafe { SendInput(&[input], size) };
        assert_eq!(accepted, 1, "test SendInput was blocked");
    }

    fn saw_marker(seen: &Mutex<Vec<InputEvent>>) -> bool {
        seen.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .any(|e| {
                matches!(e, InputEvent::Pointer(PointerEvent::Scroll { dy, .. }) if dy.abs() == MARKER_WHEEL)
            })
    }

    #[test]
    fn capture_state_is_reported_truthfully() {
        let _serial = capture_lock();
        let capture = WindowsInputCapture::new().unwrap();
        assert!(!capture.is_capturing());

        let (sink, _seen) = collecting_sink();
        capture.start_capture(sink).unwrap();
        assert!(capture.is_capturing());

        // Idempotent restart replaces the sink and stays capturing.
        let (sink2, _seen2) = collecting_sink();
        capture.start_capture(sink2).unwrap();
        assert!(capture.is_capturing());

        capture.stop_capture().unwrap();
        assert!(!capture.is_capturing());
        // Stop when already stopped: the error-path contract.
        capture.stop_capture().unwrap();
        assert!(!capture.is_capturing());
    }

    /// Drive the hook procedure directly, as if capturing, with nothing
    /// installed and nothing injected: `(vk, scan code, pressed)` events.
    /// Returns, per event, whether the hook swallowed it, and the
    /// `(scan code, pressed)` stream queued for the peer.
    fn drive_hook(events: &[(u32, u32, bool)]) -> (Vec<bool>, Vec<(u16, bool)>) {
        super::KEY_QUEUE.lock().unwrap().clear();
        super::SUPPRESSING.store(true, Ordering::Relaxed);
        let swallowed = events
            .iter()
            .map(|&(vk, scan, pressed)| {
                let mut info = KBDLLHOOKSTRUCT {
                    vkCode: vk,
                    scanCode: scan,
                    ..Default::default()
                };
                if !pressed {
                    info.flags = LLKHF_UP;
                }
                let lparam = LPARAM((&raw const info) as isize);
                // SAFETY: lparam points to a live KBDLLHOOKSTRUCT for the
                // duration of the call, as the hook contract requires.
                unsafe { keyboard_hook_proc(0, WPARAM(0), lparam) }.0 == 1
            })
            .collect();
        super::SUPPRESSING.store(false, Ordering::Relaxed);
        let queued = super::KEY_QUEUE
            .lock()
            .unwrap()
            .drain(..)
            .map(|raw| (raw.scancode, raw.pressed))
            .collect();
        (swallowed, queued)
    }

    /// Reset everything [`drive_hook`] touches, whatever the test found.
    struct CleanHookState;
    impl CleanHookState {
        fn new() -> Self {
            Self::reset();
            Self
        }
        fn reset() {
            reset_key_state();
            for flag in [
                &super::LEFT_CTRL_DOWN,
                &super::RIGHT_CTRL_DOWN,
                &super::ESCAPE_REQUESTED,
                &super::REPAIR_LWIN,
                &super::REPAIR_RWIN,
                &super::LINGER_LWIN,
                &super::LINGER_RWIN,
                &super::SUPPRESSING,
            ] {
                flag.store(false, Ordering::Relaxed);
            }
            // No pump to wake, so a flagged repair is never injected.
            PUMP_HWND.store(0, Ordering::Relaxed);
            super::KEY_QUEUE
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
        }
    }
    impl Drop for CleanHookState {
        fn drop(&mut self) {
            Self::reset();
        }
    }

    const LSHIFT: u32 = 0xA0;
    const LCTRL: u32 = 0xA2;
    const RCTRL: u32 = 0xA3;
    const LALT: u32 = 0xA4;

    #[test]
    fn a_seeded_key_is_not_forwarded_and_its_release_reaches_this_machine() {
        let _serial = capture_lock();
        let _clean = CleanHookState::new();
        for (vk, scan) in [(LSHIFT, 0x2A), (LCTRL, 0x1D), (LALT, 0x38), (0x41, 0x1E)] {
            super::SEEDED_KEYS.seed(vk);
            let (swallowed, queued) =
                drive_hook(&[(vk, scan, true), (vk, scan, true), (vk, scan, false)]);
            assert_eq!(swallowed, [true, true, false], "{vk:#x}");
            assert!(queued.is_empty(), "{vk:#x}: {queued:?}");
            // Pressed again, it is the peer's, both halves.
            let (swallowed, queued) = drive_hook(&[(vk, scan, true), (vk, scan, false)]);
            assert_eq!(swallowed, [true, true], "{vk:#x}");
            assert_eq!(queued.len(), 2, "{vk:#x}");
        }
    }

    #[test]
    fn a_key_under_a_seeded_control_reaches_the_peer_plain() {
        let _serial = capture_lock();
        let _clean = CleanHookState::new();
        super::SEEDED_KEYS.seed(LCTRL);
        let (_, queued) = drive_hook(&[
            (LCTRL, 0x1D, true),
            (0x43, 0x2E, true),
            (0x43, 0x2E, false),
            (LCTRL, 0x1D, false),
        ]);
        assert_eq!(queued, [(0x2E, true), (0x2E, false)]);
    }

    /// SOAK 5c and 5d: a Win held across the crossing gives the peer
    /// nothing and is repaired once; a Win tapped during capture is the
    /// peer's.
    #[test]
    fn a_seeded_win_is_repaired_not_forwarded_and_a_fresh_tap_is_forwarded() {
        let _serial = capture_lock();
        let _clean = CleanHookState::new();
        LEFT_WIN_SEEDED.store(true, Ordering::Relaxed);
        LEFT_WIN_DOWN.store(true, Ordering::Relaxed);
        let held = [(VK_LWIN, 0x5B, true), (VK_LWIN, 0x5B, false)];
        let (swallowed, queued) = drive_hook(&held);
        assert_eq!(swallowed, [true, true]);
        assert!(queued.is_empty());
        assert!(super::REPAIR_LWIN.swap(false, Ordering::Relaxed));

        let (_, queued) = drive_hook(&held);
        assert_eq!(queued, [(0x5B, true), (0x5B, false)]);
        assert!(!super::REPAIR_LWIN.load(Ordering::Relaxed));
    }

    #[test]
    fn a_carried_win_is_withheld_with_no_repair() {
        let _serial = capture_lock();
        let _clean = CleanHookState::new();
        super::LEFT_WIN_CARRIED.store(true, Ordering::Relaxed);
        let (swallowed, queued) = drive_hook(&[(VK_LWIN, 0x5B, true), (VK_LWIN, 0x5B, false)]);
        assert_eq!(swallowed, [true, true]);
        assert!(queued.is_empty());
        assert!(!super::REPAIR_LWIN.load(Ordering::Relaxed));
        assert!(!super::LEFT_WIN_CARRIED.load(Ordering::Relaxed));
    }

    /// The local way out must survive seeding: a seeded Control's repeats
    /// still count as Control held, though the peer never sees them.
    #[test]
    fn the_escape_works_with_a_seeded_control() {
        let _serial = capture_lock();
        let _clean = CleanHookState::new();
        super::SEEDED_KEYS.seed(LCTRL);
        let (_, queued) = drive_hook(&[(LCTRL, 0x1D, true), (RCTRL, 0x1D, true)]);
        assert!(super::ESCAPE_REQUESTED.load(Ordering::Relaxed));
        assert!(queued.is_empty(), "{queued:?}");
    }

    /// Nor may it need a repeat: a Control held from before the crossing has
    /// stopped repeating if another key was pressed since.
    #[test]
    fn the_escape_works_with_a_seeded_control_that_never_repeats() {
        let _serial = capture_lock();
        for (held, other) in [(LCTRL, RCTRL), (RCTRL, LCTRL)] {
            let _clean = CleanHookState::new();
            assert!(super::seed_held_keys(|vk| vk == held), "Control is masked");
            let (_, queued) = drive_hook(&[(other, 0x1D, true)]);
            assert!(super::ESCAPE_REQUESTED.load(Ordering::Relaxed));
            assert!(queued.is_empty(), "{queued:?}");
        }
        // With nothing held, one Control is not the escape.
        let _clean = CleanHookState::new();
        assert!(!super::seed_held_keys(|_| false));
        drive_hook(&[(RCTRL, 0x1D, true)]);
        assert!(!super::ESCAPE_REQUESTED.load(Ordering::Relaxed));
    }

    /// A carried Win counts as held with no repeat fed: the next L is the
    /// lock chord, and teardown, if it comes first, lingers again.
    #[test]
    fn a_carried_win_that_never_repeats_still_makes_the_lock_chord() {
        let _serial = capture_lock();
        let _clean = CleanHookState::new();
        LWIN_UNTRUSTED.store(false, Ordering::Relaxed);
        super::seed_win_state((true, false), |_| false);
        assert!(super::LEFT_WIN_CARRIED.load(Ordering::Relaxed));
        assert!(super::end_held_wins(), "a carried Win lingers again");
        assert!(LINGER_LWIN.swap(false, Ordering::Relaxed));

        let (_, queued) = drive_hook(&[(0x4C, 0x26, true)]);
        assert!(queued.is_empty(), "{queued:?}");
        assert!(super::ESCAPE_REQUESTED.load(Ordering::Relaxed));
    }

    /// One key of [`check_hook_history`], as the user and the peer see it.
    struct ModelKey {
        vk: u32,
        scan: u32,
        physical: bool,
        peer: bool,
        /// Whether the hook saw a press of this hold that the escape did
        /// not take. Without one, a forwarded release is exempt.
        press_seen: bool,
    }

    impl ModelKey {
        fn new(vk: u32, scan: u32, physical: bool) -> Self {
            Self {
                vk,
                scan,
                physical,
                peer: false,
                press_seen: false,
            }
        }

        fn toggle(&mut self) {
            self.physical = !self.physical;
            self.press_seen &= !self.physical;
        }

        /// Show the hook this key's current event and check the outcome.
        fn seen(&mut self, context: &str) {
            let pressed = self.physical;
            let (swallowed, queued) = drive_hook(&[(self.vk, self.scan, pressed)]);
            let escaped = super::ESCAPE_REQUESTED.swap(false, Ordering::Relaxed);
            let scan = u16::try_from(self.scan).unwrap();
            assert!(
                swallowed[0] || (!pressed && self.vk != VK_LWIN),
                "{context}: this machine was shown more than a release"
            );
            if queued == [(scan, true)] {
                self.peer = true;
            } else if queued == [(scan, false)] {
                assert!(
                    self.peer || !self.press_seen,
                    "{context}: the peer got a release without a press"
                );
                self.peer = false;
            } else {
                assert!(queued.is_empty(), "{context}: {queued:?}");
                assert!(
                    !self.peer || escaped,
                    "{context}: the peer holds a key whose event was withheld"
                );
            }
            self.press_seen |= pressed && !escaped;
        }
    }

    /// Every 5-step history through the real hook procedure, for an
    /// ordinary key, a Shift with phantom events interleaved, a Control with
    /// the other Control interleaved (the escape's early return), and a Win
    /// seeded or carried; with a true or stale belief, none, and any subset
    /// of the key's events missed.
    #[test]
    fn the_hook_never_sends_the_peer_half_of_a_key() {
        const STEPS: u32 = 5;
        let _serial = capture_lock();
        let _clean = CleanHookState::new();
        for (vk, scan, beliefs) in [
            (0x41, 0x1E, 2),
            (LSHIFT, 0x2A, 2),
            (LCTRL, 0x1D, 2),
            (VK_LWIN, 0x5B, 3),
        ] {
            let choices: u32 = if vk == LSHIFT || vk == LCTRL { 6 } else { 4 };
            for belief in 0..beliefs {
                for start_down in [true, false] {
                    for script in 0..choices.pow(STEPS) {
                        check_hook_history(
                            ModelKey::new(vk, scan, start_down),
                            belief,
                            script,
                            (choices, STEPS),
                        );
                    }
                }
            }
        }
    }

    /// One history. `belief`: 0 none, 1 seeded, 2 carried (Win). Each digit
    /// of `script` is a step: a transition or repeat, seen or missed, or one
    /// of two interleaved events.
    fn check_hook_history(
        mut key: ModelKey,
        belief: u32,
        script: u32,
        (choices, steps): (u32, u32),
    ) {
        let context = format!(
            "vk {:#x}, belief {belief}, start_down {}, script {script}",
            key.vk, key.physical
        );
        CleanHookState::reset();
        match (key.vk, belief) {
            (_, 0) => {}
            (VK_LWIN, belief) => {
                LEFT_WIN_DOWN.store(true, Ordering::Relaxed);
                let flag = if belief == 1 {
                    &LEFT_WIN_SEEDED
                } else {
                    &super::LEFT_WIN_CARRIED
                };
                flag.store(true, Ordering::Relaxed);
            }
            (vk, _) => {
                super::seed_held_keys(|down| down == vk);
            }
        }
        let mut other = ModelKey::new(RCTRL, 0x1D, false);
        let mut repairs = 0;
        for step in 0..steps {
            match script / choices.pow(step) % choices {
                0 => {
                    key.toggle();
                    key.seen(&context);
                }
                1 => key.toggle(),
                2 if key.physical => key.seen(&context),
                digit @ 4.. if key.vk == LSHIFT => {
                    // A phantom release, or press: never the peer's.
                    let (_, queued) = drive_hook(&[(LSHIFT, 0x22A, digit == 5)]);
                    assert!(
                        queued.iter().all(|&(scan, _)| scan == 0x22A),
                        "{context}: {queued:?}"
                    );
                }
                4 => {
                    other.toggle();
                    other.seen(&context);
                }
                5 if other.physical => other.seen(&context),
                _ => {}
            }
            repairs += u32::from(super::REPAIR_LWIN.swap(false, Ordering::Relaxed));
        }
        assert!(
            repairs <= u32::from(belief == 1 && key.vk == VK_LWIN),
            "{context}: {repairs} repairs"
        );
        // Whatever the belief, one seen release ends it.
        drive_hook(&[(RCTRL, 0x1D, false), (key.vk, key.scan, false)]);
        let (_, queued) = drive_hook(&[(key.vk, key.scan, true)]);
        assert_eq!(queued.len(), 1, "{context}: a fresh press is the peer's");
    }

    /// Win+L locks this machine whatever was seeded, so the L is dropped
    /// and control handed back, even if a stale seed covers the L.
    #[test]
    fn win_l_hands_back_under_a_seeded_win_or_a_stale_seeded_l() {
        let _serial = capture_lock();
        for seed_l in [true, false] {
            let _clean = CleanHookState::new();
            LEFT_WIN_SEEDED.store(true, Ordering::Relaxed);
            LEFT_WIN_DOWN.store(true, Ordering::Relaxed);
            if seed_l {
                super::SEEDED_KEYS.seed(0x4C);
            }
            let (_, queued) = drive_hook(&[(VK_LWIN, 0x5B, true), (0x4C, 0x26, true)]);
            assert!(super::ESCAPE_REQUESTED.load(Ordering::Relaxed));
            assert!(queued.is_empty(), "{queued:?}");
        }
    }

    /// The post-capture linger (ADR 0007, feature/194) through the real
    /// pump: a stop with a Win the hook believes held keeps the hook
    /// lingering; a new capture ends it; and the bound ends it on its own,
    /// releasing the wake target. The held Win is simulated by setting the
    /// hook's belief directly — no key is pressed or injected.
    #[test]
    fn a_lingering_hook_gives_way_to_a_new_capture_and_to_its_bound() {
        let _serial = capture_lock();
        let capture = WindowsInputCapture::new().unwrap();
        let held_through_stop = |capture: &WindowsInputCapture| {
            let (sink, _seen) = collecting_sink();
            capture.start_capture(sink).unwrap();
            LWIN_UNTRUSTED.store(false, Ordering::Relaxed);
            LEFT_WIN_SEEDED.store(false, Ordering::Relaxed);
            LEFT_WIN_DOWN.store(true, Ordering::Relaxed);
            capture.stop_capture().unwrap();
        };

        held_through_stop(&capture);
        assert!(LINGER_LWIN.load(Ordering::Relaxed), "a held Win lingers");
        assert_ne!(
            PUMP_HWND.load(Ordering::Relaxed),
            0,
            "the linger can wake the pump"
        );

        // A new capture ends the linger, installs its own hook, and keeps
        // the lingering key from its peer.
        let (sink, _seen) = collecting_sink();
        capture.start_capture(sink).unwrap();
        assert!(!LINGER_LWIN.load(Ordering::Relaxed));
        assert!(super::LEFT_WIN_CARRIED.load(Ordering::Relaxed));
        assert!(capture.is_capturing());
        capture.stop_capture().unwrap();
        assert!(
            LINGER_LWIN.load(Ordering::Relaxed),
            "a carried Win, still held, lingers again"
        );

        // Nothing held, no linger.
        let (sink, _seen) = collecting_sink();
        capture.start_capture(sink).unwrap();
        LEFT_WIN_DOWN.store(false, Ordering::Relaxed);
        capture.stop_capture().unwrap();
        assert!(!LINGER_LWIN.load(Ordering::Relaxed));

        // Left alone, the bound ends it.
        held_through_stop(&capture);
        assert!(LINGER_LWIN.load(Ordering::Relaxed));
        let deadline = std::time::Instant::now()
            + Duration::from_millis(u64::from(LINGER_BOUND_MS))
            + Duration::from_secs(3);
        while LINGER_LWIN.load(Ordering::Relaxed) || PUMP_HWND.load(Ordering::Relaxed) != 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "the linger outlived its bound"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// The capture window answers the end-of-session query itself, always
    /// allowing it (feature/187), and a cancelled end changes nothing —
    /// capture keeps working. The `TRUE` end is not driven here: it marks
    /// the whole test process as ending, which every other capture test
    /// would then see.
    #[test]
    fn the_capture_window_never_blocks_the_end_of_a_session() {
        use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
        use windows::Win32::UI::WindowsAndMessaging::{
            SendMessageW, WM_ENDSESSION, WM_QUERYENDSESSION,
        };

        let _serial = capture_lock();
        let capture = WindowsInputCapture::new().unwrap();
        let hwnd = HWND(capture.hwnd_raw as *mut core::ffi::c_void);

        // SAFETY: a synchronous message to the live window `capture` owns;
        // its pump thread answers it from `GetMessageW`.
        let allowed =
            unsafe { SendMessageW(hwnd, WM_QUERYENDSESSION, Some(WPARAM(0)), Some(LPARAM(0))) };
        assert_eq!(allowed.0, 1, "the end of a session must be allowed");

        // SAFETY: as above.
        let _ = unsafe { SendMessageW(hwnd, WM_ENDSESSION, Some(WPARAM(0)), Some(LPARAM(0))) };
        assert!(!crate::session_end::is_ending());

        let (sink, _seen) = collecting_sink();
        capture.start_capture(sink).unwrap();
        assert!(capture.is_capturing());
        capture.stop_capture().unwrap();
    }

    #[test]
    fn second_active_capture_is_refused() {
        let _serial = capture_lock();
        let first = WindowsInputCapture::new().unwrap();
        let second = WindowsInputCapture::new().unwrap();

        let (sink, _seen) = collecting_sink();
        first.start_capture(sink).unwrap();

        let (sink2, _seen2) = collecting_sink();
        match second.start_capture(sink2) {
            Err(InputError::CaptureUnavailable { .. }) => {}
            other => panic!("second capture must be refused, got {other:?}"),
        }
        assert!(!second.is_capturing());

        // Releasing the first frees the slot for the second.
        first.stop_capture().unwrap();
        let (sink3, _seen3) = collecting_sink();
        second.start_capture(sink3).unwrap();
        assert!(second.is_capturing());
        second.stop_capture().unwrap();
    }

    /// End to end through the real pipeline: an untagged synthetic
    /// event must reach the sink (proving the whole hook, Raw Input,
    /// translate, delivery chain), and a tagged one must not (proving
    /// loop prevention, ADR 0007). Untagged input is also suppressed
    /// while this runs, so the test does not disturb the desktop it
    /// runs on.
    #[test]
    fn tagged_input_is_ignored_and_untagged_input_is_delivered() {
        let _serial = capture_lock();
        let capture = WindowsInputCapture::new().unwrap();
        let (sink, seen) = collecting_sink();
        capture.start_capture(sink).unwrap();

        // Our own injection: must never come back through the sink.
        send_marker_wheel(CROSSOVER_INJECTION_TAG);
        std::thread::sleep(Duration::from_millis(300));
        assert!(
            !saw_marker(&seen),
            "tagged injection was captured back — input loop (ADR 0007)"
        );

        // Untagged input: must be captured.
        send_marker_wheel(0);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !saw_marker(&seen) {
            assert!(
                Instant::now() < deadline,
                "untagged input never reached the sink within 5s"
            );
            std::thread::sleep(Duration::from_millis(20));
        }

        capture.stop_capture().unwrap();
    }

    /// Manual probe (docs/SOAK.md): run alone, on purpose, with a real
    /// mouse and keyboard. Captures for ten seconds — the local pointer
    /// *and keyboard* go dead, which IS suppression working — then
    /// releases and reports what was observed. Move, click, scroll, and
    /// type during the window.
    ///
    /// The keyboard is frozen too, so you cannot Ctrl-C out; it
    /// auto-releases after ten seconds. Do not type anything you would
    /// not want swallowed.
    ///
    /// ```text
    /// cargo test -p crossover-platform-windows manual_probe_capture -- --ignored --nocapture
    /// ```
    #[test]
    #[ignore = "manual probe: freezes the local mouse AND keyboard for 10 seconds (docs/SOAK.md)"]
    fn manual_probe_capture() {
        let _serial = capture_lock();
        // Surface the per-key diagnostic on_key_ready emits at DEBUG (scan
        // code, extended/injected flags, HID) so a single machine can show
        // the phantom-shift sequence around Shift+Home/End.
        let _ = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(std::io::stderr)
            .try_init();
        let capture = WindowsInputCapture::new().unwrap();
        let (sink, seen) = collecting_sink();

        eprintln!();
        eprintln!("capturing for 10 seconds: the mouse AND keyboard should go DEAD locally;");
        eprintln!("move, click, scroll, and type anyway — events are being counted.");
        eprintln!("(you cannot Ctrl-C during this; it releases itself after 10s.)");
        eprintln!(
            "to diagnose Shift+navigation: with NumLock ON, press and hold Shift and tap \
             Home, End, Left, Right — each 'captured key' line shows what is forwarded."
        );
        capture.start_capture(sink).unwrap();
        std::thread::sleep(Duration::from_secs(10));
        let healthy = capture.is_capturing();
        capture.stop_capture().unwrap();

        let events = seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let motions = events
            .iter()
            .filter(|e| matches!(e, InputEvent::Pointer(PointerEvent::Motion { .. })))
            .count();
        let buttons = events
            .iter()
            .filter(|e| matches!(e, InputEvent::Pointer(PointerEvent::Button { .. })))
            .count();
        let scrolls = events
            .iter()
            .filter(|e| matches!(e, InputEvent::Pointer(PointerEvent::Scroll { .. })))
            .count();
        let keys = events
            .iter()
            .filter(|e| matches!(e, InputEvent::Key(_)))
            .count();
        eprintln!();
        eprintln!("released: the mouse and keyboard should be alive again.");
        eprintln!(
            "observed while capturing: {motions} motion, {buttons} button, {scrolls} scroll, \
             {keys} key events; capture healthy at end: {healthy}"
        );
        eprintln!("if the cursor moved or a keystroke landed while \"dead\", suppression failed.");
        assert!(healthy, "capture reported unhealthy during the probe");
    }

    /// Injection-side probe for the Shift+navigation selection loss. Runs
    /// unattended (no keys to press): while capture is installed, it
    /// injects Shift+Home, Shift+End, Shift+Left, Shift+Right through the
    /// real injector. Our own injections carry the tag and the hook passes
    /// them through *unrecorded*, so anything the sink sees is generated
    /// by Windows itself — the phantom Shift the OS synthesizes around a
    /// navigation key under Shift+NumLock. If Home/End produce untagged
    /// Shift events and the arrows do not, the divergence is on the
    /// controlled machine's injection processing, not in our pipeline.
    ///
    /// ```text
    /// cargo test -p crossover-platform-windows manual_probe_inject_shift_nav -- --ignored --nocapture
    /// ```
    #[test]
    #[ignore = "manual probe: injects Shift+navigation to observe OS phantom shifts (docs/SOAK.md)"]
    fn manual_probe_inject_shift_nav() {
        use crossover_platform::InputInjector;

        use crate::input::WindowsInputInjector;

        // HID usage for Left Shift.
        const LEFT_SHIFT: u16 = 0xE1;

        let _serial = capture_lock();
        let capture = WindowsInputCapture::new().unwrap();
        let (sink, seen) = collecting_sink();
        capture.start_capture(sink).unwrap();
        std::thread::sleep(Duration::from_millis(300));

        let injector = WindowsInputInjector::new();
        for (label, nav) in [
            ("Home", 0x4Au16),
            ("End", 0x4Du16),
            ("Left", 0x50u16),
            ("Right", 0x4Fu16),
        ] {
            eprintln!("injecting Shift+{label} (hid {nav:#04x})");
            for event in [
                KeyEvent::press(LEFT_SHIFT),
                KeyEvent::press(nav),
                KeyEvent::release(nav),
                KeyEvent::release(LEFT_SHIFT),
            ] {
                injector.inject(&[InputEvent::Key(event)]).unwrap();
                std::thread::sleep(Duration::from_millis(40));
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        std::thread::sleep(Duration::from_millis(300));
        capture.stop_capture().unwrap();

        let events = seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        eprintln!();
        eprintln!("OS-generated (untagged) key events observed during injection:");
        let mut any = false;
        for event in events.iter() {
            if let InputEvent::Key(key) = event {
                any = true;
                eprintln!(
                    "  hid={:#04x} {}",
                    key.key,
                    if key.pressed { "down" } else { "up" }
                );
            }
        }
        if !any {
            eprintln!("  (none — Windows generated no phantom shifts for injected nav keys)");
        }
    }

    /// The functional truth: inject Shift+Home and Shift+Left as the real
    /// path does (one batch, exactly what `on_peer_batch` builds) into a
    /// real EDIT control, and read back whether a selection resulted.
    /// Determines, on one machine and unattended, whether our injection
    /// actually drives a shifted navigation selection.
    ///
    /// ```text
    /// cargo test -p crossover-platform-windows manual_probe_shift_nav_selects -- --ignored --nocapture
    /// ```
    #[test]
    #[ignore = "manual probe: flashes a focused EDIT window and injects Shift+navigation"]
    fn manual_probe_shift_nav_selects() {
        use windows::Win32::Foundation::{LPARAM, WPARAM};
        use windows::Win32::UI::Input::KeyboardAndMouse::SetFocus;
        use windows::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, DestroyWindow, DispatchMessageW, ES_AUTOVSCROLL, ES_MULTILINE, MSG,
            PM_REMOVE, PeekMessageW, SW_SHOW, SendMessageW, SetForegroundWindow, SetWindowTextW,
            ShowWindow, TranslateMessage, WINDOW_EX_STYLE, WINDOW_STYLE, WS_POPUP, WS_VISIBLE,
        };
        use windows::core::w;

        use crossover_platform::InputInjector;

        use crate::input::WindowsInputInjector;

        // EDIT control messages (the `Controls` crate feature is not
        // enabled; these are stable numeric message ids). HID for Shift.
        const EM_GETSEL: u32 = 0x00B0;
        const EM_SETSEL: u32 = 0x00B1;
        const LEFT_SHIFT: u16 = 0xE1;

        let _serial = capture_lock();

        let style =
            WINDOW_STYLE(WS_VISIBLE.0 | WS_POPUP.0 | ES_MULTILINE as u32 | ES_AUTOVSCROLL as u32);
        // SAFETY: standard top-level window creation from the prebuilt
        // EDIT class; all handle/menu arguments are null.
        let hwnd = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("EDIT"),
                w!("crossover-select-probe"),
                style,
                200,
                200,
                420,
                160,
                None,
                None,
                None,
                None,
            )
        }
        .expect("create EDIT window");

        let pump = || {
            let mut msg = MSG::default();
            // SAFETY: draining this thread's own message queue.
            unsafe {
                while PeekMessageW(&raw mut msg, None, 0, 0, PM_REMOVE).as_bool() {
                    let _ = TranslateMessage(&raw const msg);
                    DispatchMessageW(&raw const msg);
                }
            }
        };

        // SAFETY: setting text, showing, and focusing a window this thread
        // owns; the string is a static wide literal.
        unsafe {
            let _ = SetWindowTextW(hwnd, w!("hello world"));
            let _ = ShowWindow(hwnd, SW_SHOW);
            let _ = SetForegroundWindow(hwnd);
            let _ = SetFocus(Some(hwnd));
        }
        std::thread::sleep(Duration::from_millis(250));
        pump();

        let injector = WindowsInputInjector::new();
        let mut outcomes = Vec::new();
        for (label, nav) in [("Home", 0x4Au16), ("Left", 0x50u16)] {
            // Caret to the end of "hello world" (11), no selection.
            // SAFETY: EM_SETSEL on our own edit control.
            unsafe { SendMessageW(hwnd, EM_SETSEL, Some(WPARAM(11)), Some(LPARAM(11))) };
            pump();
            // Inject each transition as its own SendInput, the way separate
            // network batches arrive — and repeat the held Shift, as the
            // OS auto-repeat does while it is down (the real captured
            // stream shows a dozen Shift-downs before the nav key).
            let sequence = [
                KeyEvent::press(LEFT_SHIFT),
                KeyEvent::press(LEFT_SHIFT),
                KeyEvent::press(LEFT_SHIFT),
                KeyEvent::press(nav),
                KeyEvent::release(nav),
                KeyEvent::release(LEFT_SHIFT),
            ];
            for event in sequence {
                injector.inject(&[InputEvent::Key(event)]).unwrap();
                std::thread::sleep(Duration::from_millis(30));
                pump();
            }
            std::thread::sleep(Duration::from_millis(120));
            pump();
            // SAFETY: EM_GETSEL with null pointers returns the range packed
            // into the LRESULT (start in the low word, end in the high).
            let sel = unsafe { SendMessageW(hwnd, EM_GETSEL, None, None) };
            // Low 32 bits pack start (low word) and end (high word); the
            // mask keeps the value non-negative so the narrowing is exact.
            let packed = u32::try_from(sel.0 & 0xFFFF_FFFF).unwrap_or(0);
            let (start, end) = (packed & 0xFFFF, packed >> 16);
            let selected = start != end;
            eprintln!("Shift+{label}: sel start={start} end={end} -> {selected}");
            outcomes.push((label, selected));
        }

        // SAFETY: destroying the window this thread created.
        unsafe {
            let _ = DestroyWindow(hwnd);
        }

        eprintln!();
        for (label, selected) in &outcomes {
            eprintln!(
                "  Shift+{label}: {}",
                if *selected {
                    "SELECTS"
                } else {
                    "does NOT select"
                }
            );
        }
    }
}
