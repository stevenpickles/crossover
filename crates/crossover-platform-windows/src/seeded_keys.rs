//! Keys already held when capture starts: *a key belongs to the machine
//! where it was pressed*
//! ([ADR 0007](../../../docs/adr/0007-windows-input-capture.md), feature/197).
//!
//! The keyboard hook never sees a press made before it was installed, only
//! what follows it: the held key's auto-repeats, which look exactly like
//! fresh presses (a `WH_KEYBOARD_LL` event carries no repeat flag), and its
//! release. Forwarding those gave the peer a key it was never meant to
//! have — a Win held across the crossing became a Win tap there (hardware,
//! 2026-12-02) — and swallowing the release left this machine's OS
//! believing the key still down.
//!
//! So a key the OS reports down at install is *seeded*, and the peer gets
//! none of it ([`seeded_verdict`]): its presses are withheld, and its first
//! release is withheld and shown to this machine instead, which saw the
//! press. After that release the key is ordinary, and a new press is the
//! peer's. The Windows keys follow the same verdict but keep their state in
//! `capture`'s own flags, because their release is *repaired* (masked)
//! rather than passed ([`crate::reserved_chord`]); every other seedable key
//! lives in [`SeededKeys`].
//!
//! # A wrong belief
//!
//! The hook can miss a release (secure desktop, hook timeout), and the OS
//! can report down a key that is up. Either leaves a seeded key that is not
//! held. Its next press is then taken for a repeat and its next release for
//! the seeded one: one press and release is lost, and this machine is shown
//! only the release, which is what corrects a stale key state. No press is
//! ever injected, the peer sees neither half, and the end of capture
//! forgets everything, so no belief can stick a key or swallow it for good.
//!
//! **Deliberately not Windows-gated**, for [`crate::edid`]'s reason: pure
//! state and decisions, unit-tested on every CI OS.

use std::sync::atomic::{AtomicU64, Ordering};

/// Windows virtual-key code for the left Shift key (`VK_LSHIFT`).
pub const VK_LSHIFT: u32 = 0xA0;
/// Windows virtual-key code for the right Shift key (`VK_RSHIFT`).
pub const VK_RSHIFT: u32 = 0xA1;
/// Windows virtual-key code for the left Control key (`VK_LCONTROL`).
pub const VK_LCONTROL: u32 = 0xA2;
/// Windows virtual-key code for the right Control key (`VK_RCONTROL`).
pub const VK_RCONTROL: u32 = 0xA3;
/// Windows virtual-key code for the left Alt key (`VK_LMENU`).
pub const VK_LMENU: u32 = 0xA4;
/// Windows virtual-key code for the right Alt key (`VK_RMENU`).
pub const VK_RMENU: u32 = 0xA5;

/// What the capturing hook does with one event, as far as seeding goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeededVerdict {
    /// Not a seeded key: captured and forwarded as usual.
    Ordinary,
    /// A seeded key's press: neither the peer nor this machine sees it.
    Withhold,
    /// A seeded key's release: the peer does not see it, this machine must.
    Release,
}

/// Judge one event of a key, given whether it is `seeded`. Returns the
/// verdict and whether the key is still seeded afterwards.
#[must_use]
pub fn seeded_verdict(seeded: bool, pressed: bool) -> (SeededVerdict, bool) {
    match (seeded, pressed) {
        (false, _) => (SeededVerdict::Ordinary, false),
        (true, true) => (SeededVerdict::Withhold, true),
        (true, false) => (SeededVerdict::Release, false),
    }
}

/// Whether a key may be seeded: its virtual-key code must be one the hook
/// reports, and must name the same key for as long as it is held. Excluded
/// keys behave as they did before seeding.
///
/// - Mouse buttons and the side-less Shift, Control and Alt are never the
///   hook's report of a keyboard key; codes past a byte name no key.
/// - The Windows keys are seeded in `capture`'s own flags.
/// - The navigation cluster and numeric keypad trade codes as `NumLock` or
///   Shift changes (keypad 1 is `VK_NUMPAD1` or `VK_END`), Pause, Break and
///   the locks as Control does, and the IME and Japanese keys as Shift
///   does. A release under the other code would miss the seeded bit and
///   reach the peer with no press.
/// - Codes no key has (packet, process key, the mask key).
#[must_use]
pub fn seedable(vk: u32) -> bool {
    !matches!(
        vk,
        // Mouse buttons and Break.
        0x00..=0x07
            // Clear: keypad 5.
            | 0x0C
            // Side-less modifiers, Pause, CapsLock, IME.
            | 0x10..=0x1A
            | 0x1C..=0x1F
            // Navigation, Insert, Delete.
            | 0x21..=0x28
            | 0x2D
            | 0x2E
            // Windows keys.
            | 0x5B
            | 0x5C
            // Keypad digits, separator, decimal.
            | 0x60..=0x69
            | 0x6C
            | 0x6E
            // NumLock, ScrollLock.
            | 0x90
            | 0x91
            // Process key, packet, mask, Japanese keys.
            | 0xE5
            | 0xE7
            | 0xE8
            | 0xF0..=0xF6
            | 0xFF..
    )
}

/// Whether a seeded key needs the mask key when capture starts: Control or
/// Alt. Every key typed until its release is swallowed, so the OS would see
/// that release right after the press — a tap, which for Alt activates the
/// focused window's menu bar.
#[must_use]
pub fn needs_mask_at_seed(vk: u32) -> bool {
    matches!(vk, VK_LCONTROL | VK_RCONTROL | VK_LMENU | VK_RMENU)
}

/// Whether an event is a phantom Shift, synthesized around navigation keys,
/// rather than the key itself (`0x2A` or `0x36`). It says nothing about
/// whether the held Shift was released.
///
/// Two shapes: the left Shift as `E0 0x2A`, and either Shift under a flagged
/// scan code past a byte. **The second is unverified until hardware** shows
/// it; matching it costs nothing, since no real Shift has such a code. The
/// extended flag alone is not a sign on the right Shift: real keyboards
/// report `0x36` with it.
#[must_use]
pub fn phantom_shift(vk: u32, scancode: u32, extended: bool) -> bool {
    match vk {
        VK_LSHIFT => extended || scancode > 0xFF,
        VK_RSHIFT => scancode > 0xFF,
        _ => false,
    }
}

/// The seeded keys, one bit per virtual-key code. A code past a byte is
/// never seeded and never indexed. `Relaxed` suffices: written and read on
/// the capture pump thread, where the hook runs too.
#[derive(Debug, Default)]
pub struct SeededKeys([AtomicU64; 4]);

impl SeededKeys {
    /// No key seeded.
    #[must_use]
    pub const fn new() -> Self {
        Self([const { AtomicU64::new(0) }; 4])
    }

    fn word(&self, vk: u32) -> Option<(&AtomicU64, u64)> {
        let index = usize::try_from(vk / 64).ok()?;
        Some((self.0.get(index)?, 1 << (vk % 64)))
    }

    /// Seed a key held as capture starts; a key not [`seedable`] is ignored.
    pub fn seed(&self, vk: u32) {
        if seedable(vk)
            && let Some((word, bit)) = self.word(vk)
        {
            word.fetch_or(bit, Ordering::Relaxed);
        }
    }

    /// Forget every key.
    pub fn clear(&self) {
        for word in &self.0 {
            word.store(0, Ordering::Relaxed);
        }
    }

    /// Whether `vk` is seeded.
    #[must_use]
    pub fn contains(&self, vk: u32) -> bool {
        self.word(vk)
            .is_some_and(|(word, bit)| word.load(Ordering::Relaxed) & bit != 0)
    }

    /// Judge one event ([`seeded_verdict`]) and forget the key on its
    /// release. A [`phantom_shift`] release leaves it seeded.
    pub fn on_event(&self, vk: u32, pressed: bool, phantom: bool) -> SeededVerdict {
        let (verdict, still) = seeded_verdict(self.contains(vk), pressed);
        if !still
            && !phantom
            && let Some((word, bit)) = self.word(vk)
        {
            word.fetch_and(!bit, Ordering::Relaxed);
        }
        verdict
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VK_A: u32 = 0x41;
    const VK_C: u32 = 0x43;

    fn seeded(vks: &[u32]) -> SeededKeys {
        let keys = SeededKeys::new();
        for &vk in vks {
            keys.seed(vk);
        }
        keys
    }

    /// The `(vk, pressed)` stream the peer receives.
    fn forwarded(keys: &SeededKeys, events: &[(u32, bool)]) -> Vec<(u32, bool)> {
        events
            .iter()
            .copied()
            .filter(|&(vk, pressed)| keys.on_event(vk, pressed, false) == SeededVerdict::Ordinary)
            .collect()
    }

    #[test]
    fn the_verdict_table() {
        for pressed in [true, false] {
            assert_eq!(
                seeded_verdict(false, pressed),
                (SeededVerdict::Ordinary, false)
            );
        }
        assert_eq!(seeded_verdict(true, true), (SeededVerdict::Withhold, true));
        assert_eq!(seeded_verdict(true, false), (SeededVerdict::Release, false));
    }

    #[test]
    fn a_seeded_key_is_withheld_then_is_the_peers_when_pressed_again() {
        let keys = seeded(&[VK_LSHIFT]);
        let held = [(VK_LSHIFT, true), (VK_LSHIFT, true), (VK_LSHIFT, false)];
        assert!(forwarded(&keys, &held).is_empty());
        assert!(!keys.contains(VK_LSHIFT));
        assert_eq!(forwarded(&keys, &held), held);
    }

    #[test]
    fn a_key_pressed_under_a_seeded_modifier_is_forwarded_plain() {
        let keys = seeded(&[VK_LCONTROL]);
        let events = [
            (VK_LCONTROL, true),
            (VK_C, true),
            (VK_C, false),
            (VK_LCONTROL, false),
        ];
        assert_eq!(forwarded(&keys, &events), [(VK_C, true), (VK_C, false)]);
    }

    #[test]
    fn clearing_forgets_every_key() {
        let keys = seeded(&[VK_A, VK_LSHIFT, VK_RMENU, 0x0D]);
        keys.clear();
        assert!((0..=0xFF).all(|vk| !keys.contains(vk)));
    }

    #[test]
    fn keys_whose_code_is_unstable_or_never_reported_are_not_seeded() {
        // Both codes of every key that trades them: keypad and navigation,
        // then Pause / Break, NumLock / Pause, ScrollLock / Break.
        let pairs = [
            (0x60, 0x2D),
            (0x61, 0x23),
            (0x62, 0x28),
            (0x63, 0x22),
            (0x64, 0x25),
            (0x65, 0x0C),
            (0x66, 0x27),
            (0x67, 0x24),
            (0x68, 0x26),
            (0x69, 0x21),
            (0x6E, 0x2E),
            (0x13, 0x03),
            (0x90, 0x13),
            (0x91, 0x03),
        ];
        for (a, b) in pairs {
            assert!(!seedable(a) && !seedable(b), "{a:#x}/{b:#x}");
        }
        // Mouse buttons, side-less modifiers, Windows keys, the mask key.
        for vk in [1, 2, 4, 5, 6, 0x10, 0x11, 0x12, 0x5B, 0x5C, 0xE8] {
            assert!(!seedable(vk), "{vk:#x}");
            assert!(!seeded(&[vk]).contains(vk), "{vk:#x}");
        }
        for vk in [VK_A, VK_LSHIFT, 0xA1, VK_LMENU, VK_RCONTROL, 0x0D, 0x20] {
            assert!(seedable(vk), "{vk:#x}");
        }
    }

    #[test]
    fn a_code_past_a_byte_is_never_seeded_and_never_panics() {
        for vk in [256, 257, 0x1_0041, u32::MAX] {
            let keys = seeded(&[vk]);
            assert!(!keys.contains(vk));
            for pressed in [true, false] {
                assert_eq!(keys.on_event(vk, pressed, false), SeededVerdict::Ordinary);
            }
        }
    }

    #[test]
    fn a_phantom_shift_release_leaves_the_held_shift_seeded() {
        assert!(phantom_shift(VK_LSHIFT, 0x2A, true));
        assert!(phantom_shift(VK_LSHIFT, 0x22A, false));
        assert!(!phantom_shift(VK_LSHIFT, 0x2A, false));
        assert!(phantom_shift(VK_RSHIFT, 0x236, false));
        // Right Shift is reported extended by real keyboards.
        assert!(!phantom_shift(VK_RSHIFT, 0x36, true));
        assert!(!phantom_shift(VK_LCONTROL, 0x21D, true));

        for vk in [VK_LSHIFT, VK_RSHIFT] {
            let keys = seeded(&[vk]);
            assert_eq!(keys.on_event(vk, false, true), SeededVerdict::Release);
            assert_eq!(keys.on_event(vk, true, true), SeededVerdict::Withhold);
            assert_eq!(keys.on_event(vk, false, false), SeededVerdict::Release);
            assert!(!keys.contains(vk));
        }
    }

    #[test]
    fn only_control_and_alt_are_masked_at_seed() {
        for vk in 0..=0xFF {
            assert_eq!(needs_mask_at_seed(vk), (0xA2..=0xA5).contains(&vk));
        }
    }

    /// Every 6-step history of one ordinary key through [`SeededKeys`]
    /// alone, from every true or false belief at install, with every subset
    /// of its events missed by the hook. A release whose press the hook
    /// never saw is exempt: no rule can match it. Not covered here: the
    /// Windows keys, phantom Shifts, and the escape, which `capture`'s
    /// `the_hook_never_sends_the_peer_half_of_a_key` runs through the hook
    /// (on Windows only).
    #[test]
    fn the_peer_never_gets_half_of_a_key_whatever_the_hook_missed() {
        const STEPS: u32 = 6;
        for start_down in [true, false] {
            for seed in [true, false] {
                for script in 0..4_u32.pow(STEPS) {
                    check_history(start_down, seed, script, STEPS);
                }
            }
        }
    }

    /// One history: each base-4 digit of `script` is a step, its low bit a
    /// physical transition (else an auto-repeat, if held), its high bit
    /// whether the hook saw the event.
    fn check_history(start_down: bool, seed: bool, script: u32, steps: u32) {
        let context = format!("start_down {start_down}, seed {seed}, script {script}");
        let keys = seeded(if seed { &[VK_A] } else { &[] });
        let mut physical = start_down;
        let mut peer = false;
        // Whether the hook saw any press of the current hold. A release
        // whose press it never saw cannot be matched by any rule.
        let mut press_seen = false;
        let mut withheld_releases = 0;
        for step in 0..steps {
            let digit = script / 4_u32.pow(step) % 4;
            if digit & 1 != 0 {
                physical = !physical;
                if physical {
                    press_seen = false;
                }
            } else if !physical {
                continue;
            }
            if digit & 2 == 0 {
                continue;
            }
            match keys.on_event(VK_A, physical, false) {
                SeededVerdict::Ordinary if physical => peer = true,
                SeededVerdict::Ordinary => {
                    assert!(peer || !press_seen, "{context}: release without a press");
                    peer = false;
                }
                SeededVerdict::Withhold => {
                    assert!(
                        physical && !peer,
                        "{context}: the peer holds a withheld key"
                    );
                }
                SeededVerdict::Release => {
                    assert!(!physical && !peer, "{context}: a press kept its release");
                    withheld_releases += 1;
                }
            }
            press_seen |= physical;
        }
        assert!(
            withheld_releases <= u32::from(seed),
            "{context}: a belief outlived one release"
        );
        // Whatever the belief, one seen release ends it.
        let _ = keys.on_event(VK_A, false, false);
        assert_eq!(
            keys.on_event(VK_A, true, false),
            SeededVerdict::Ordinary,
            "{context}"
        );
    }
}
