//! Win32 input injection (ADR 0007, ADR 0008; risks R-1, R-3).
//!
//! `SendInput` is the injection path for both pointer and keyboard, in
//! one ordered stream so a chord keeps its ordering. Three details do
//! real work here:
//!
//! - **Every injected event is tagged** with [`CROSSOVER_INJECTION_TAG`]
//!   in `dwExtraInfo`, which surfaces in low-level hook callbacks. That
//!   is how capture recognises its own injections and refuses to capture
//!   them back — the same mark-what-you-emit discipline that prevents
//!   clipboard loops (FR-3.3). The `LLMHF_INJECTED` flag alone would be
//!   weaker: it says *some* process injected, not that we did.
//! - **Motion is relative.** `MOUSEEVENTF_MOVE` without
//!   `MOUSEEVENTF_ABSOLUTE` applies the destination's own pointer
//!   ballistics to our unaccelerated deltas, which is what makes the
//!   remote pointer feel like the local one rather than doubly
//!   accelerated (ADR 0007).
//! - **Keys inject by scan code.** `KEYEVENTF_SCANCODE` (with
//!   `KEYEVENTF_EXTENDEDKEY` for the `E0` keys) means the destination's
//!   own layout resolves the character, so matching-layout typing and
//!   positional shortcuts land right (ADR 0008). The HID→scancode table
//!   lives in [`crate::keymap`]; an unmapped key produces no `INPUT` and
//!   is skipped rather than sent to the wrong place.
//!
//! Honest limitation (R-1): `SendInput` returns success for events that
//! UIPI then discards, so a higher-integrity foreground window swallows
//! injection silently. `Ok(())` here means Windows accepted the events,
//! not that anything acted on them.

use crossover_platform::{
    CursorPoint, InputError, InputEvent, InputInjector, KeyEvent, PointerButton, PointerEvent,
};
use windows::Win32::System::StationsAndDesktops::{
    CloseDesktop, DESKTOP_CONTROL_FLAGS, DESKTOP_READOBJECTS, OpenInputDesktop,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBD_EVENT_FLAGS, KEYBDINPUT,
    KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE, MOUSEEVENTF_HWHEEL,
    MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP,
    MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_WHEEL,
    MOUSEEVENTF_XDOWN, MOUSEEVENTF_XUP, MOUSEINPUT, SendInput, VIRTUAL_KEY,
};
// The XBUTTON constants live under WindowsAndMessaging as u16 (those in
// KeyboardAndMouse are virtual-key codes, a different thing) while
// mouseData is u32, so widen once here rather than at each use.
use windows::Win32::UI::WindowsAndMessaging::{SetCursorPos, XBUTTON1, XBUTTON2};

use crate::{keymap, reserved_chord};

/// Marks input this process injected, so our own capture ignores it.
///
/// An arbitrary constant with no meaning beyond being ours and unlikely
/// to collide: "XOVR" in ASCII.
pub const CROSSOVER_INJECTION_TAG: usize = 0x584F_5652;

/// Win32 [`InputInjector`].
#[derive(Debug, Default)]
pub struct WindowsInputInjector;

impl WindowsInputInjector {
    /// A new injector. Stateless: `SendInput` needs no setup.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl WindowsInputInjector {
    /// As [`InputInjector::inject`], but returning how many `INPUT`s Windows
    /// accepted and how many were sent, so a caller that must report a short
    /// injection (the SYSTEM injector, ADR 0024) has the counts rather than a
    /// message.
    ///
    /// # Errors
    ///
    /// Only if the call itself cannot be made; a short count is `Ok`.
    ///
    /// One `SendInput` call for the whole batch: Windows guarantees the
    /// events are not interleaved with other input, which keeps a press and
    /// its motion, or a modifier and the key it guards, from being split by
    /// an unrelated event. A key with no scan-code mapping (ADR 0008)
    /// produces no INPUT and is skipped, so the built count, not the event
    /// count, is what `SendInput` must accept.
    pub fn inject_counted(&self, events: &[InputEvent]) -> Result<(usize, usize), InputError> {
        let inputs: Vec<INPUT> = events.iter().filter_map(build_input).collect();
        Ok((send_raw(&inputs)?, inputs.len()))
    }

    /// As [`InputInjector::release_held`], with the counts of
    /// [`Self::inject_counted`].
    ///
    /// # Errors
    ///
    /// Only if the call itself cannot be made; a short count is `Ok`.
    pub fn release_held_counted(
        &self,
        events: &[InputEvent],
    ) -> Result<(usize, usize), InputError> {
        // Releases ending control: a Win the peer was sent and is now let go
        // with nothing since its press would read as a tap and open the
        // Start menu here (ADR 0007, 2026-12-01). The mask key goes in just
        // before the first Win release, in the same batch so nothing can
        // land between. Forwarded input (`inject`) is never masked.
        let (inputs, mask_down_at) = masked_release_inputs(events);
        let accepted = send_raw(&inputs)?;
        if reserved_chord::mask_left_down(mask_down_at, accepted) {
            // Cut short between the mask's press and its release: release it
            // on its own, so the inert key is never left held. Best effort —
            // the failure is reported by the counts either way.
            let _ = send_raw(&[mask_key_input(false)]);
        }
        Ok((accepted, inputs.len()))
    }
}

impl InputInjector for WindowsInputInjector {
    fn inject(&self, events: &[InputEvent]) -> Result<(), InputError> {
        let (accepted, sent) = self.inject_counted(events)?;
        check_accepted(accepted, sent)
    }

    fn release_held(&self, events: &[InputEvent]) -> Result<(), InputError> {
        let (accepted, sent) = self.release_held_counted(events)?;
        check_accepted(accepted, sent)
    }

    fn place_cursor(&self, position: CursorPoint) -> Result<(), InputError> {
        place_cursor(position)
    }

    fn can_inject(&self) -> bool {
        input_desktop_is_injectable()
    }
}

/// The `INPUT`s for a batch of synthesized releases: as [`build_input`]
/// builds them, with the mask key pressed and released just before the
/// first Windows-key release ([`reserved_chord::win_release_mask_at`]).
/// Also returns the mask press's index among the `INPUT`s, if there is one.
fn masked_release_inputs(events: &[InputEvent]) -> (Vec<INPUT>, Option<usize>) {
    let keys: Vec<Option<(u16, bool)>> = events
        .iter()
        .map(|event| match event {
            InputEvent::Key(key) => Some((key.key, key.pressed)),
            InputEvent::Pointer(_) => None,
        })
        .collect();
    let mask_at = reserved_chord::win_release_mask_at(&keys);
    let mut inputs = Vec::with_capacity(events.len() + 2);
    let mut mask_down_at = None;
    for (index, event) in events.iter().enumerate() {
        if mask_at == Some(index) {
            mask_down_at = Some(inputs.len());
            inputs.push(mask_key_input(true));
            inputs.push(mask_key_input(false));
        }
        inputs.extend(build_input(event));
    }
    (inputs, mask_down_at)
}

/// One tagged press or release of [`VK_MENU_MASK`], by virtual key (it has
/// no scan code: that is what makes it inert).
#[must_use]
pub(crate) fn mask_key_input(pressed: bool) -> INPUT {
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: VIRTUAL_KEY(VK_MENU_MASK),
                wScan: 0,
                dwFlags: if pressed {
                    KEYBD_EVENT_FLAGS(0)
                } else {
                    KEYEVENTF_KEYUP
                },
                time: 0,
                dwExtraInfo: CROSSOVER_INJECTION_TAG,
            },
        },
    }
}

/// An unassigned virtual-key code, pressed and released while a Windows key
/// is down so the OS does not read that key's release as a tap and open the
/// Start menu — the "menu mask key" technique (the `AutoHotkey` default mask
/// key is this same code). Used by the injector's synthesized releases and
/// by capture's seeded-Win repair and teardown (ADR 0007).
pub(crate) const VK_MENU_MASK: u16 = 0xE8;

/// `SendInput` `inputs` as one batch, returning how many Windows accepted.
fn send_raw(inputs: &[INPUT]) -> Result<usize, InputError> {
    if inputs.is_empty() {
        return Ok(0);
    }
    let size = i32::try_from(size_of::<INPUT>()).map_err(|_| InputError::InjectionFailed {
        reason: "INPUT size does not fit in i32".to_owned(),
    })?;
    // SAFETY: `inputs` is a live slice of correctly initialised
    // INPUT structures, and `size` is that type's size, which is
    // exactly the contract SendInput documents.
    Ok(unsafe { SendInput(inputs, size) } as usize)
}

/// Turn an accepted count into the injection result.
pub(crate) fn check_accepted(accepted: usize, sent: usize) -> Result<(), InputError> {
    if accepted == sent {
        Ok(())
    } else {
        // A short count means the input stream was blocked — most
        // often another process holding it, or a higher-integrity
        // desktop. Report what was actually accepted.
        Err(InputError::InjectionFailed {
            reason: format!("SendInput accepted {accepted} of {sent} events (input blocked?)"),
        })
    }
}

/// Place the pointer (see [`InputInjector::place_cursor`]).
fn place_cursor(position: CursorPoint) -> Result<(), InputError> {
    // `position` is normalized to the virtual desktop's top-left (as
    // DisplayInfo reports the cursor); SetCursorPos wants absolute
    // screen coordinates, so add the desktop origin back — the exact
    // inverse of the normalization detection applied. Placement runs
    // only while not capturing (control arriving or returning), so no
    // hook captures it back and no tag is needed.
    let (origin_x, origin_y) = crate::display::desktop_origin();
    // SAFETY: SetCursorPos takes screen coordinates and has no
    // preconditions; it returns an error on failure.
    unsafe { SetCursorPos(position.x + origin_x, position.y + origin_y) }.map_err(|e| {
        InputError::InjectionFailed {
            reason: format!("SetCursorPos failed: {e}"),
        }
    })
}

/// Whether the desktop currently receiving user input is one this process can
/// inject into. On the **secure desktop** — a UAC elevation prompt, the lock
/// screen, or Ctrl-Alt-Del — a user-privilege process is denied
/// `OpenInputDesktop` (that access denial *is* the signal), and `SendInput`
/// there is silently dropped (R-1). On the user's own `Default` desktop the
/// open succeeds. The controlled side polls this to give up a grant it can no
/// longer serve (feature/87).
pub(crate) fn input_desktop_is_injectable() -> bool {
    // SAFETY: OpenInputDesktop has no preconditions; on success it returns a
    // desktop handle owned by the caller, which must be closed once.
    match unsafe { OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_READOBJECTS) } {
        Ok(desktop) => {
            // SAFETY: `desktop` is the live handle from the successful open.
            unsafe {
                let _ = CloseDesktop(desktop);
            }
            true
        }
        Err(_) => false,
    }
}

/// Translate one platform-neutral event into a Win32 `INPUT`, or `None`
/// for a keyboard event whose HID usage has no scan-code mapping.
fn build_input(event: &InputEvent) -> Option<INPUT> {
    match event {
        InputEvent::Pointer(pointer) => Some(build_mouse_input(*pointer)),
        InputEvent::Key(key) => build_key_input(key),
    }
}

/// Translate a keyboard event into a scan-code `INPUT` (ADR 0008), or
/// `None` if the HID usage has no Set-1 scan code — the injector skips it
/// rather than send a wrong key. Text is not consulted: Phase 4 injects
/// by physical key, and the Unicode-`text` path is a documented follow-on.
fn build_key_input(event: &KeyEvent) -> Option<INPUT> {
    let (scancode, extended) = keymap::hid_to_scancode(event.key)?;
    let mut flags = KEYEVENTF_SCANCODE;
    if extended {
        flags |= KEYEVENTF_EXTENDEDKEY;
    }
    if !event.pressed {
        flags |= KEYEVENTF_KEYUP;
    }
    Some(INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                // Ignored under KEYEVENTF_SCANCODE — Windows resolves the
                // key from the scan code, applying the destination's own
                // layout, which is the point (ADR 0008).
                wVk: VIRTUAL_KEY(0),
                wScan: scancode,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: CROSSOVER_INJECTION_TAG,
            },
        },
    })
}

/// Translate one pointer event into a Win32 mouse `INPUT`.
fn build_mouse_input(event: PointerEvent) -> INPUT {
    let mouse = match event {
        PointerEvent::Motion { dx, dy } => MOUSEINPUT {
            dx,
            dy,
            mouseData: 0,
            // Relative: the destination applies its own acceleration to
            // our unaccelerated deltas (ADR 0007).
            dwFlags: MOUSEEVENTF_MOVE,
            time: 0,
            dwExtraInfo: CROSSOVER_INJECTION_TAG,
        },
        PointerEvent::Button { button, pressed } => {
            let (flags, data) = button_flags(button, pressed);
            MOUSEINPUT {
                dx: 0,
                dy: 0,
                mouseData: data,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: CROSSOVER_INJECTION_TAG,
            }
        }
        PointerEvent::Scroll { dx, dy } => {
            // Windows carries wheel delta in mouseData as a signed value
            // reinterpreted through u32; vertical and horizontal are
            // separate flags, so a diagonal scroll needs two events.
            // Vertical wins when both are present — the caller emits
            // single-axis scrolls, and silently dropping one axis beats
            // synthesising an event the caller did not ask for.
            let (flags, amount) = if dy != 0 {
                (MOUSEEVENTF_WHEEL, dy)
            } else {
                (MOUSEEVENTF_HWHEEL, dx)
            };
            MOUSEINPUT {
                dx: 0,
                dy: 0,
                // Deliberate sign reinterpretation: Windows carries a
                // signed wheel delta through this unsigned field.
                mouseData: amount.cast_unsigned(),
                dwFlags: flags,
                time: 0,
                dwExtraInfo: CROSSOVER_INJECTION_TAG,
            }
        }
    };

    INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 { mi: mouse },
    }
}

fn button_flags(
    button: PointerButton,
    pressed: bool,
) -> (
    windows::Win32::UI::Input::KeyboardAndMouse::MOUSE_EVENT_FLAGS,
    u32,
) {
    match (button, pressed) {
        (PointerButton::Left, true) => (MOUSEEVENTF_LEFTDOWN, 0),
        (PointerButton::Left, false) => (MOUSEEVENTF_LEFTUP, 0),
        (PointerButton::Right, true) => (MOUSEEVENTF_RIGHTDOWN, 0),
        (PointerButton::Right, false) => (MOUSEEVENTF_RIGHTUP, 0),
        (PointerButton::Middle, true) => (MOUSEEVENTF_MIDDLEDOWN, 0),
        (PointerButton::Middle, false) => (MOUSEEVENTF_MIDDLEUP, 0),
        // Extended buttons share one flag pair and are distinguished by
        // mouseData.
        (PointerButton::X1, true) => (MOUSEEVENTF_XDOWN, u32::from(XBUTTON1)),
        (PointerButton::X1, false) => (MOUSEEVENTF_XUP, u32::from(XBUTTON1)),
        (PointerButton::X2, true) => (MOUSEEVENTF_XDOWN, u32::from(XBUTTON2)),
        (PointerButton::X2, false) => (MOUSEEVENTF_XUP, u32::from(XBUTTON2)),
    }
}

#[cfg(test)]
mod tests {
    use crossover_platform::{
        InputEvent, InputInjector, KeyEvent, PointerButton, PointerEvent, hid,
    };
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE, MOUSEEVENTF_LEFTDOWN,
        MOUSEEVENTF_MOVE, MOUSEEVENTF_WHEEL, MOUSEEVENTF_XDOWN,
    };
    use windows::Win32::UI::WindowsAndMessaging::XBUTTON2;

    use super::{
        CROSSOVER_INJECTION_TAG, VK_MENU_MASK, WindowsInputInjector, build_key_input,
        build_mouse_input, masked_release_inputs,
    };

    /// Every injected event must carry the tag, or capture will treat
    /// our own injections as user input — the input-layer equivalent of
    /// a clipboard sync loop.
    #[test]
    fn every_injected_event_is_tagged() {
        let events = [
            PointerEvent::Motion { dx: 1, dy: 2 },
            PointerEvent::Button {
                button: PointerButton::Left,
                pressed: true,
            },
            PointerEvent::Scroll { dx: 0, dy: 120 },
        ];
        for event in events {
            let input = build_mouse_input(event);
            // SAFETY: `build_mouse_input` always constructs the `mi` variant.
            let extra = unsafe { input.Anonymous.mi.dwExtraInfo };
            assert_eq!(extra, CROSSOVER_INJECTION_TAG, "untagged: {event:?}");
        }
        // Keyboard injections carry the tag too, in the `ki` variant.
        let input = build_key_input(&KeyEvent::press(hid::A)).unwrap();
        // SAFETY: `build_key_input` always constructs the `ki` variant.
        let extra = unsafe { input.Anonymous.ki.dwExtraInfo };
        assert_eq!(extra, CROSSOVER_INJECTION_TAG);
    }

    #[test]
    fn motion_is_relative_not_absolute() {
        let input = build_mouse_input(PointerEvent::Motion { dx: 7, dy: -3 });
        // SAFETY: as above.
        let mouse = unsafe { input.Anonymous.mi };
        assert_eq!(mouse.dwFlags, MOUSEEVENTF_MOVE);
        assert_eq!((mouse.dx, mouse.dy), (7, -3));
    }

    #[test]
    fn extended_buttons_are_distinguished_by_mouse_data() {
        let input = build_mouse_input(PointerEvent::Button {
            button: PointerButton::X2,
            pressed: true,
        });
        // SAFETY: as above.
        let mouse = unsafe { input.Anonymous.mi };
        assert_eq!(mouse.dwFlags, MOUSEEVENTF_XDOWN);
        assert_eq!(mouse.mouseData, u32::from(XBUTTON2));
    }

    #[test]
    fn negative_scroll_survives_the_u32_reinterpretation() {
        // mouseData is u32 but carries a signed wheel delta; a scroll
        // toward the user must not become a huge positive value.
        let input = build_mouse_input(PointerEvent::Scroll { dx: 0, dy: -120 });
        // SAFETY: as above.
        let mouse = unsafe { input.Anonymous.mi };
        assert_eq!(mouse.dwFlags, MOUSEEVENTF_WHEEL);
        assert_eq!(mouse.mouseData.cast_signed(), -120);
    }

    #[test]
    fn button_flags_are_not_confused_with_each_other() {
        let down = build_mouse_input(PointerEvent::Button {
            button: PointerButton::Left,
            pressed: true,
        });
        // SAFETY: as above.
        assert_eq!(unsafe { down.Anonymous.mi.dwFlags }, MOUSEEVENTF_LEFTDOWN);
        let up = build_mouse_input(PointerEvent::Button {
            button: PointerButton::Left,
            pressed: false,
        });
        // SAFETY: as above.
        assert_ne!(unsafe { up.Anonymous.mi.dwFlags }, MOUSEEVENTF_LEFTDOWN);
    }

    /// A key press injects by scan code (ADR 0008), so the destination's
    /// own layout resolves the character — no virtual key, no source
    /// layout imported.
    #[test]
    fn key_press_injects_by_scancode() {
        let input = build_key_input(&KeyEvent::press(hid::A)).unwrap();
        // SAFETY: the `ki` variant is always what `build_key_input` builds.
        let key = unsafe { input.Anonymous.ki };
        assert_eq!(key.wScan, 0x1E); // HID 'a' → Set-1 scancode
        assert!(key.dwFlags.contains(KEYEVENTF_SCANCODE));
        assert!(!key.dwFlags.contains(KEYEVENTF_KEYUP));
        assert!(!key.dwFlags.contains(KEYEVENTF_EXTENDEDKEY));
    }

    #[test]
    fn key_release_sets_keyup() {
        let input = build_key_input(&KeyEvent::release(hid::A)).unwrap();
        // SAFETY: as above.
        assert!(unsafe { input.Anonymous.ki.dwFlags }.contains(KEYEVENTF_KEYUP));
    }

    /// An extended key (right-hand modifiers, arrows, nav cluster) carries
    /// `KEYEVENTF_EXTENDEDKEY` so it lands on the right physical key.
    #[test]
    fn extended_key_carries_the_extended_flag() {
        let input = build_key_input(&KeyEvent::press(hid::RIGHT_CONTROL)).unwrap();
        // SAFETY: as above.
        let key = unsafe { input.Anonymous.ki };
        assert_eq!(key.wScan, 0x1D); // same scancode as Left Control…
        assert!(key.dwFlags.contains(KEYEVENTF_EXTENDEDKEY)); // …distinguished by E0
    }

    #[test]
    fn a_key_with_no_scancode_mapping_is_skipped() {
        // HID Pause (0x48) has no single Set-1 code; it produces no INPUT.
        assert!(build_key_input(&KeyEvent::press(0x48)).is_none());
        // And a batch of only-unmapped keys reaches SendInput with nothing,
        // which is a no-op rather than an error.
        assert!(
            WindowsInputInjector::new()
                .inject(&[InputEvent::Key(KeyEvent::press(0x48))])
                .is_ok()
        );
    }

    /// `(wVk, wScan, keyup)` of each keyboard INPUT, for shape checks.
    fn keys(
        inputs: &[windows::Win32::UI::Input::KeyboardAndMouse::INPUT],
    ) -> Vec<(u16, u16, bool)> {
        inputs
            .iter()
            .map(|input| {
                // SAFETY: only keyboard events are built in these tests.
                let key = unsafe { input.Anonymous.ki };
                (key.wVk.0, key.wScan, key.dwFlags.contains(KEYEVENTF_KEYUP))
            })
            .collect()
    }

    /// A release-all letting go of Win gets the mask key just before it, so
    /// the peer's Start menu does not open on a hand-back (ADR 0007).
    #[test]
    fn a_synthesized_win_release_is_masked() {
        let (inputs, mask_down_at) = masked_release_inputs(&[
            InputEvent::Key(KeyEvent::release(hid::LEFT_SHIFT)),
            InputEvent::Key(KeyEvent::release(hid::LEFT_GUI)),
        ]);
        // The index a short count is judged against is the mask press.
        assert_eq!(mask_down_at, Some(1));
        let shape = keys(&inputs);
        assert_eq!(shape.len(), 4);
        assert_eq!(shape[1], (VK_MENU_MASK, 0, false));
        assert_eq!(shape[2], (VK_MENU_MASK, 0, true));
        assert!(shape[3].2, "the Win release comes after the mask");
        for input in &inputs {
            // SAFETY: as above — every INPUT here is a keyboard event.
            let extra = unsafe { input.Anonymous.ki.dwExtraInfo };
            assert_eq!(extra, CROSSOVER_INJECTION_TAG);
        }
    }

    #[test]
    fn a_synthesized_release_without_win_is_unchanged() {
        let (inputs, mask_down_at) =
            masked_release_inputs(&[InputEvent::Key(KeyEvent::release(hid::A))]);
        assert_eq!(mask_down_at, None);
        assert_eq!(keys(&inputs).len(), 1);
        assert!(keys(&inputs).iter().all(|&(vk, _, _)| vk != VK_MENU_MASK));
    }

    #[test]
    fn injecting_nothing_is_a_no_op() {
        // Called on paths where the release list may be empty; it must
        // not reach SendInput with a zero-length slice.
        assert!(WindowsInputInjector::new().inject(&[]).is_ok());
    }
}
