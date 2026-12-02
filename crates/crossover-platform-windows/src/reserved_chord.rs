//! Chords Windows reserves for itself, which the keyboard hook sees but
//! cannot suppress ([ADR 0007](../../../docs/adr/0007-windows-input-capture.md),
//! 2026-12-01 addendum).
//!
//! While the peer holds control, `capture` swallows every local key and
//! forwards it. That works for every chord a `WH_KEYBOARD_LL` hook can
//! suppress, and fails for the few Windows acts on *beneath* the hook.
//! **Win+L** is the one with hardware evidence (2026-12-01): pressing it on
//! the controller locks the controller whatever the hook returns, yet the
//! hook still reports the L press, so it was forwarded and a bare `l` was
//! typed on the peer. Forwarding that L is never what the user meant —
//! Win+L always locks *this* machine — so it is dropped here.
//!
//! The peer typed `l` rather than locking because the Win press *was*
//! forwarded before it, but Windows does not honour an injected Win+L (the
//! lock is reachable only from physical input or `LockWorkStation`), and
//! Win is not a character modifier, so the focused application received an
//! ordinary L and translated it.
//!
//! **Only Win+L is handled.** Ctrl+Alt+Del is the other chord Windows takes
//! beneath every hook (the secure attention sequence), but there is no
//! hardware evidence of what the hook reports for it, and an injected one
//! is inert on the peer; it stays a documented limitation rather than a
//! guessed rule. Every other Win+key shortcut is an ordinary shell hotkey
//! the hook *does* suppress, so it is forwarded like any other chord.
//!
//! # Keeping press and release balanced
//!
//! Forwarding a press whose release is dropped leaves the key held on the
//! peer — a stuck key, the release-blocking defect class. So the decision
//! follows the L key through three states, [`LKey`]: a release goes the way
//! its press went, and only a press *from up* is ever judged against Win.
//! An L already held and forwarded keeps forwarding its auto-repeats and
//! its release even if Win goes down meanwhile; an L whose press was
//! dropped drops its repeats and its release even if Win is let go first.
//!
//! # Handing control back
//!
//! Dropping a Win+L press also asks for control to be handed back
//! ([`ChordVerdict::hand_back`]). The machine is locking, so the user is
//! leaving it; the hand-back sends `ReleaseAllInput` to the peer — which
//! releases the Win key it was sent — and tears capture down, which forgets
//! this state. Without it, a capture that survived the lock (no mouse
//! motion for the watchdog to notice) would miss the Win and L releases,
//! made on the secure desktop where hooks do not run, and keep dropping
//! every later L while Win stayed held on the peer.
//!
//! # A Windows key held before capture starts
//!
//! The hook never sees a press made before it was installed, so `capture`
//! seeds the Windows-key flags from the OS key state at install
//! ([`seed_win`]). That state is only as good as what the OS was shown,
//! and a key event a low-level hook swallows never reaches it: a Win held
//! when capture starts and released *during* capture leaves the OS
//! believing Win is still down. Left alone, that would be a stuck Win on
//! this machine after control returns, and every later install would seed
//! it as held and hand control back on the first plain L.
//!
//! So the release of a *seeded* Win — one whose press the OS saw — is
//! repaired on this machine ([`seeded_win_release`]): it is still
//! swallowed and forwarded like any key, and `capture` then injects a
//! matching release, preceded by an unassigned "mask" key so the OS does
//! not read a lone Win down/up as a tap and open this machine's Start
//! menu. If that injection is refused (UIPI), the OS state stays wrong, so
//! the key is marked untrusted and the next install does not seed from it
//! until the OS reports it up again — degrading to the unseeded behaviour
//! rather than a spurious hand-back.
//!
//! # A Windows key ending control without opening the Start menu
//!
//! Windows opens the Start menu when it sees a Windows key go down and
//! come up with no other key between — a *tap*. Two ends of control
//! produce exactly that shape without the user having tapped anything
//! (hardware, 2026-12-01), and both are fixed with the same "mask key"
//! the seeded-Win repair already uses: an unassigned virtual key pressed
//! and released while Win is down, so the eventual Win release completes
//! a chord rather than a tap.
//!
//! - **The controlled machine**, when control ends with a Win it was sent
//!   still held. `ReleaseAllInput` (the hand-back after Win+L, a crossing
//!   back with Win held, a disconnect) releases it, and with the L dropped
//!   — or the rest of the chord typed on the other machine — that release
//!   follows the press with nothing between. So a *synthesized* release
//!   is masked ([`win_release_mask_at`]): the mask goes in just before the
//!   first Windows-key release of the batch. Forwarded input is never
//!   masked — a Win the user really tapped on the controller still opens
//!   the Start menu on the peer, as it would locally.
//! - **The controller**, when capture ends with a Win physically held.
//!   The hook swallowed its press, so the OS believes it up, and the
//!   user's eventual release reaches the OS alone — a tap, by the OS's
//!   reckoning. So teardown shows the OS the key held
//!   ([`win_restore_at_teardown`]): a Win pressed during capture is
//!   injected down and then masked; a *seeded* Win, whose press the OS
//!   already saw, needs only the mask. The OS state then matches the
//!   physical key, and the user's release completes a masked chord. This
//!   is the seeded-Win repair's mirror image: that one shows the OS a
//!   release it missed, this one a press.
//!
//! The controller-side restore must never leave Win held when the key is
//! actually up: the user may let go between the hook's last word and the
//! injection. So the keyboard hook stays installed (passing everything
//! through) until it has seen the injected press, and judges it then
//! ([`restored_win_verdict`]): the hook sees physical and injected events
//! in the order the OS will act on them, so if the physical release came
//! first the injected press is dropped. If the hook never sees it within a
//! bound, the press is undone with a masked release — a possible Start
//! menu, never a stuck key.
//!
//! **Deliberately not Windows-gated**, for [`crate::edid`]'s reason: the
//! decision is pure (virtual-key codes in, a verdict out) and is unit-tested
//! on every CI OS, though only the Windows hook calls it. It is a handful of
//! comparisons, cheap enough for the hook callback (R-2).

/// Windows virtual-key code for the left Windows key (`VK_LWIN`).
pub const VK_LWIN: u32 = 0x5B;
/// Windows virtual-key code for the right Windows key (`VK_RWIN`).
pub const VK_RWIN: u32 = 0x5C;
/// Windows virtual-key code for L (`'L'`). The lock chord is matched by
/// virtual key, the identity Windows itself matches it by.
pub const VK_L: u32 = 0x4C;

/// Where the L key stands, as far as forwarding is concerned. Stored by
/// the hook as a `u8` ([`LKey::to_u8`], [`LKey::from_u8`]) so it fits an
/// atomic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LKey {
    /// Not held (or held since before capture began, which is the same to
    /// the peer: it saw no press).
    Up,
    /// Held, and its press went to the peer: its repeats and release must
    /// follow.
    DownForwarded,
    /// Held, and its press was dropped as Win+L: its repeats and release
    /// must be dropped too.
    DownDropped,
}

impl LKey {
    /// The atomic encoding.
    #[must_use]
    pub fn to_u8(self) -> u8 {
        match self {
            Self::Up => 0,
            Self::DownForwarded => 1,
            Self::DownDropped => 2,
        }
    }

    /// Decode [`Self::to_u8`]; any other value reads as [`Self::Up`].
    #[must_use]
    pub fn from_u8(value: u8) -> Self {
        match value {
            1 => Self::DownForwarded,
            2 => Self::DownDropped,
            _ => Self::Up,
        }
    }
}

/// What the hook does with one captured key, given the reserved-chord rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChordVerdict {
    /// Whether the key is forwarded to the peer. When `false` the hook
    /// still swallows it locally — it is dropped outright, never passed.
    pub forward: bool,
    /// The L key's new state, for the caller to keep.
    pub l_key: LKey,
    /// Whether to hand control back: set exactly once per Win+L, on the
    /// press that is dropped (see the module).
    pub hand_back: bool,
}

/// Decide whether one captured key is forwarded, given whether a Windows
/// key is held and where the L key stands (see the module for the rule).
///
/// `vk` is the event's virtual-key code, `pressed` false for a release
/// (auto-repeat arrives as further presses). Only L is ever withheld; every
/// other key is forwarded and leaves the state untouched.
#[must_use]
pub fn reserved_chord_verdict(vk: u32, pressed: bool, win_held: bool, l_key: LKey) -> ChordVerdict {
    let verdict = |forward, l_key, hand_back| ChordVerdict {
        forward,
        l_key,
        hand_back,
    };
    if vk != VK_L {
        return verdict(true, l_key, false);
    }
    match (pressed, l_key) {
        // A fresh press with Win held is the lock chord: drop it, and hand
        // control back because this machine is locking.
        (true, LKey::Up) if win_held => verdict(false, LKey::DownDropped, true),
        // Any other fresh press is forwarded; and a press while held is the
        // same key repeating, so it goes the way the original press went,
        // whatever Win is doing now.
        (true, LKey::Up | LKey::DownForwarded) => verdict(true, LKey::DownForwarded, false),
        (true, LKey::DownDropped) => verdict(false, LKey::DownDropped, false),
        // A release follows its press. From `Up` the peer saw no press,
        // and a stray release is harmless where a stray press sticks.
        (false, LKey::DownDropped) => verdict(false, LKey::Up, false),
        (false, LKey::DownForwarded | LKey::Up) => verdict(true, LKey::Up, false),
    }
}

/// How `capture` seeds one Windows key's flag at install.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WinSeed {
    /// Whether the key counts as held — and, being held with a press the
    /// OS saw, whether its release must be repaired ([`seeded_win_release`]).
    pub held: bool,
    /// The key's new "OS state untrusted" mark, kept across captures.
    pub untrusted: bool,
}

/// Seed one Windows key from the OS's report of it (`os_down`), given
/// whether an earlier repair of that key failed (`untrusted`; see the
/// module). The OS reporting the key up is always believed, and clears the
/// mark; it reporting the key down is believed only when not marked.
#[must_use]
pub fn seed_win(os_down: bool, untrusted: bool) -> WinSeed {
    WinSeed {
        held: os_down && !untrusted,
        untrusted: os_down && untrusted,
    }
}

/// What the hook does about one swallowed event of a Windows key, given
/// whether that key is still *seeded* — held since before capture, its
/// press seen by the OS. Returns `(repair, seeded)`: `repair` is true
/// exactly for the first release of a seeded key, which the OS must be
/// shown (see the module); auto-repeat presses of the held key change
/// nothing, and once released the key is an ordinary captured key.
#[must_use]
pub fn seeded_win_release(seeded: bool, pressed: bool) -> (bool, bool) {
    if seeded && !pressed {
        (true, false)
    } else {
        (false, seeded)
    }
}

/// Whether a HID usage is one of the Windows (GUI) keys, as the injector
/// receives them from the wire.
#[must_use]
pub fn is_win_usage(usage: u16) -> bool {
    usage == crossover_platform::hid::LEFT_GUI || usage == crossover_platform::hid::RIGHT_GUI
}

/// Where the mask key goes in a batch of *synthesized releases* (see the
/// module): the index of the first Windows-key release, before which the
/// injector inserts one mask press and release, or `None` when the batch
/// releases no Windows key. `keys` holds each event's `(usage, pressed)`,
/// `None` for a pointer event. One mask covers both Windows keys: it comes
/// after every Win press the batch releases, which is all a tap is judged
/// by.
///
/// Only for releases that *end* control. Forwarded input is never passed
/// through this, so a real Win tap from the controller stays a tap.
#[must_use]
pub fn win_release_mask_at(keys: &[Option<(u16, bool)>]) -> Option<usize> {
    keys.iter()
        .position(|key| matches!(key, Some((usage, false)) if is_win_usage(*usage)))
}

/// What capture teardown shows the OS about one Windows key (see the
/// module).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WinRestore {
    /// Nothing: the key is up, or the OS's view of it does not matter.
    Nothing,
    /// The OS already saw the press (a seeded key still held): inject only
    /// the mask, so the user's release is not a tap.
    Mask,
    /// The hook swallowed the press: inject the key down, then the mask, so
    /// the OS state matches the physical key and its release is not a tap.
    PressAndMask,
}

/// Decide [`WinRestore`] for one Windows key at teardown. `hook_down` is
/// whether the hook believes the key physically held, `seeded` whether that
/// hold dates from before capture (its press seen by the OS), and
/// `locking` whether capture is ending because of Win+L — the machine is
/// locking, the release will be made on the secure desktop, and nothing is
/// to be gained by touching the key state of the desktop being left.
#[must_use]
pub fn win_restore_at_teardown(hook_down: bool, seeded: bool, locking: bool) -> WinRestore {
    match (hook_down && !locking, seeded) {
        (false, _) => WinRestore::Nothing,
        (true, true) => WinRestore::Mask,
        (true, false) => WinRestore::PressAndMask,
    }
}

/// What the hook does with one of Crossover's own injected Windows-key
/// events while a teardown restore of that key is pending (see the module).
/// Returns `(pass, still_pending)`: the restoring press passes only if the
/// key is still physically held by the time the hook sees it — otherwise
/// the physical release came first and the press would stick. Anything else
/// passes and leaves the restore pending.
#[must_use]
pub fn restored_win_verdict(pending: bool, pressed: bool, physically_down: bool) -> (bool, bool) {
    if pending && pressed {
        (physically_down, false)
    } else {
        (true, pending)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossover_platform::hid;

    #[test]
    fn a_synthesized_win_release_is_masked_before_the_first_win() {
        // ReleaseAllInput's shape: buttons first, then keys in usage order.
        let keys = [
            None,
            Some((hid::LEFT_SHIFT, false)),
            Some((hid::LEFT_GUI, false)),
            Some((hid::RIGHT_GUI, false)),
        ];
        assert_eq!(win_release_mask_at(&keys), Some(2));
        assert_eq!(
            win_release_mask_at(&[Some((hid::RIGHT_GUI, false))]),
            Some(0)
        );
    }

    #[test]
    fn a_release_without_win_gets_no_mask() {
        assert_eq!(win_release_mask_at(&[]), None);
        assert_eq!(
            win_release_mask_at(&[None, Some((hid::LEFT_SHIFT, false)), Some((hid::A, false))]),
            None
        );
        // A Win *press* is not what a tap ends on.
        assert_eq!(win_release_mask_at(&[Some((hid::LEFT_GUI, true))]), None);
    }

    #[test]
    fn teardown_restores_a_win_held_only_as_the_os_needs() {
        use WinRestore::{Mask, Nothing, PressAndMask};
        // Up: nothing to show.
        assert_eq!(win_restore_at_teardown(false, false, false), Nothing);
        assert_eq!(win_restore_at_teardown(false, true, false), Nothing);
        // Pressed during capture: the OS never saw it.
        assert_eq!(win_restore_at_teardown(true, false, false), PressAndMask);
        // Held since before capture: the OS has it down already.
        assert_eq!(win_restore_at_teardown(true, true, false), Mask);
        // Locking: the release happens on the secure desktop.
        assert_eq!(win_restore_at_teardown(true, false, true), Nothing);
        assert_eq!(win_restore_at_teardown(true, true, true), Nothing);
    }

    #[test]
    fn a_restoring_press_passes_only_while_the_key_is_still_held() {
        // Still held: the OS is shown the press, the restore is done.
        assert_eq!(restored_win_verdict(true, true, true), (true, false));
        // Released before the hook saw our press: drop it, or Win sticks.
        assert_eq!(restored_win_verdict(true, true, false), (false, false));
        // Our own releases (the repair, an undo) always pass.
        assert_eq!(restored_win_verdict(true, false, false), (true, true));
        // No restore pending: our injections pass untouched.
        for (pressed, down) in [(true, true), (true, false), (false, true), (false, false)] {
            assert_eq!(restored_win_verdict(false, pressed, down), (true, false));
        }
    }

    #[test]
    fn a_restore_never_leaves_win_held_after_the_physical_release() {
        // Model the race: the OS acts on events in the order the hook sees
        // them. Whether the physical release comes before or after the
        // restoring press, once both are through the OS holds no Win.
        for release_first in [true, false] {
            let mut os_down = false; // the hook swallowed the press
            let mut physical = true;
            let mut pending = true;
            // (ours, pressed): our restoring press, the physical release.
            let mut events = vec![(true, true), (false, false)];
            if release_first {
                events.reverse();
            }
            for (ours, pressed) in events {
                if ours {
                    let (pass, still) = restored_win_verdict(pending, pressed, physical);
                    pending = still;
                    if pass {
                        os_down = pressed;
                    }
                } else {
                    physical = pressed;
                    os_down = pressed; // passed through: not suppressing
                }
            }
            assert!(!os_down, "release_first={release_first}: Win left held");
            assert!(!pending);
        }
    }

    /// Feed a sequence of `(vk, pressed, win_held)` through the rule the
    /// way the hook does, returning the forwarded `(vk, pressed)` stream
    /// and how many hand-backs were requested.
    fn run(events: &[(u32, bool, bool)]) -> (Vec<(u32, bool)>, usize) {
        let mut l_key = LKey::Up;
        let mut out = Vec::new();
        let mut hand_backs = 0;
        for &(vk, pressed, win_held) in events {
            let verdict = reserved_chord_verdict(vk, pressed, win_held, l_key);
            l_key = verdict.l_key;
            hand_backs += usize::from(verdict.hand_back);
            if verdict.forward {
                out.push((vk, pressed));
            }
        }
        (out, hand_backs)
    }

    fn forwarded(events: &[(u32, bool, bool)]) -> Vec<(u32, bool)> {
        run(events).0
    }

    /// Run `steps` — physical `(vk, pressed)` transitions of L and the two
    /// Windows keys — through the rule as the hook would, checking after
    /// *every* step that the peer never holds L while it is physically up
    /// (a stuck key) and that the peer receives an L press only while L is
    /// physically down. Returns the forwarded stream and the hand-back
    /// count.
    fn run_checked(steps: &[(u32, bool)]) -> (Vec<(u32, bool)>, usize) {
        let (mut lwin, mut rwin, mut phys_l, mut peer_l) = (false, false, false, false);
        let mut l_key = LKey::Up;
        let mut out = Vec::new();
        let mut hand_backs = 0;
        for &(vk, pressed) in steps {
            match vk {
                VK_LWIN => lwin = pressed,
                VK_RWIN => rwin = pressed,
                _ => phys_l = pressed,
            }
            let verdict = reserved_chord_verdict(vk, pressed, lwin || rwin, l_key);
            l_key = verdict.l_key;
            hand_backs += usize::from(verdict.hand_back);
            if verdict.forward {
                if vk == VK_L {
                    assert!(!pressed || phys_l, "{steps:?}: L press forwarded while up");
                    peer_l = pressed;
                }
                out.push((vk, pressed));
            }
            assert!(
                !peer_l || phys_l,
                "{steps:?}: peer holds L while it is physically up (forwarded {out:?})"
            );
        }
        (out, hand_backs)
    }

    #[test]
    fn plain_l_is_forwarded() {
        assert_eq!(
            run(&[(VK_L, true, false), (VK_L, false, false)]),
            (vec![(VK_L, true), (VK_L, false)], 0)
        );
    }

    #[test]
    fn win_l_drops_the_l_forwards_win_and_hands_back_once() {
        // The hardware sequence: Win down, L down (repeating), then (if the
        // hook still runs) L up and Win up. Win itself is still forwarded,
        // so the peer's key state stays balanced through it.
        for win in [VK_LWIN, VK_RWIN] {
            let (sent, hand_backs) = run(&[
                (win, true, true),
                (VK_L, true, true),
                (VK_L, true, true),
                (VK_L, false, true),
                (win, false, false),
            ]);
            assert_eq!(sent, vec![(win, true), (win, false)]);
            assert_eq!(hand_backs, 1, "one Win+L, one hand-back");
        }
    }

    #[test]
    fn a_dropped_press_takes_its_release_even_after_win_is_let_go() {
        // Win released before L: the L release arrives with no Win held,
        // and must still be dropped — its press never went out.
        let sent = forwarded(&[
            (VK_LWIN, true, true),
            (VK_L, true, true),
            (VK_LWIN, false, false),
            (VK_L, false, false),
        ]);
        assert_eq!(sent, vec![(VK_LWIN, true), (VK_LWIN, false)]);
    }

    #[test]
    fn auto_repeat_of_a_dropped_press_is_dropped_too() {
        // Repeats keep arriving after Win is let go; none may reach the
        // peer, or it would hold a press whose release is dropped.
        let sent = forwarded(&[
            (VK_L, true, true),
            (VK_L, true, true),
            (VK_L, true, false),
            (VK_L, false, false),
        ]);
        assert!(sent.is_empty());
    }

    #[test]
    fn a_forwarded_press_keeps_its_release_when_win_arrives_mid_press() {
        // L pressed alone (forwarded), then Win pressed while L is held:
        // the L release must still go out, or L sticks on the peer.
        let (sent, hand_backs) = run(&[
            (VK_L, true, false),
            (VK_LWIN, true, true),
            (VK_L, false, true),
            (VK_LWIN, false, false),
        ]);
        assert_eq!(
            sent,
            vec![
                (VK_L, true),
                (VK_LWIN, true),
                (VK_L, false),
                (VK_LWIN, false)
            ]
        );
        assert_eq!(hand_backs, 0, "not a lock chord: L was down first");
    }

    #[test]
    fn a_forwarded_press_repeating_under_win_keeps_forwarding_to_its_release() {
        // The review's stuck-key sequence: L down without Win (forwarded),
        // Win down, L auto-repeats with Win held, L up. Treating the repeat
        // as a fresh Win+L would drop it *and the release*, leaving the
        // forwarded press held on the peer.
        // run_checked also asserts the peer never holds L once it is up.
        let (sent, hand_backs) = run_checked(&[
            (VK_L, true),
            (VK_LWIN, true),
            (VK_L, true),
            (VK_L, true),
            (VK_L, false),
            (VK_LWIN, false),
        ]);
        assert_eq!(
            sent,
            vec![
                (VK_L, true),
                (VK_LWIN, true),
                (VK_L, true),
                (VK_L, true),
                (VK_L, false),
                (VK_LWIN, false),
            ]
        );
        assert_eq!(hand_backs, 0);
    }

    #[test]
    fn l_works_normally_after_a_dropped_chord() {
        let sent = forwarded(&[
            (VK_L, true, true),
            (VK_L, false, true),
            (VK_L, true, false),
            (VK_L, false, false),
        ]);
        assert_eq!(sent, vec![(VK_L, true), (VK_L, false)]);
    }

    #[test]
    fn every_l_sequence_stays_balanced_and_hands_back_once_per_chord() {
        // Exhaustive over every sequence of up to six transitions of L and
        // both Windows keys (presses while held are auto-repeats): at every
        // step the peer never holds L while it is physically up, and there
        // is exactly one hand-back per fresh L press made with a Win held.
        let alphabet: [(u32, bool); 6] = [
            (VK_L, true),
            (VK_L, false),
            (VK_LWIN, true),
            (VK_LWIN, false),
            (VK_RWIN, true),
            (VK_RWIN, false),
        ];
        for len in 1..=6u32 {
            for code in 0..6usize.pow(len) {
                let mut steps = Vec::new();
                let mut c = code;
                for _ in 0..len {
                    steps.push(alphabet[c % 6]);
                    c /= 6;
                }
                // Physically, a fresh Win+L is an L press from up with
                // either Win down.
                let (mut lwin, mut rwin, mut phys_l) = (false, false, false);
                let mut chords = 0;
                for &(vk, pressed) in &steps {
                    match vk {
                        VK_LWIN => lwin = pressed,
                        VK_RWIN => rwin = pressed,
                        _ => {
                            chords += usize::from(pressed && !phys_l && (lwin || rwin));
                            phys_l = pressed;
                        }
                    }
                }
                if phys_l {
                    steps.push((VK_L, false)); // let L go at the end
                }
                let (_, hand_backs) = run_checked(&steps);
                assert_eq!(hand_backs, chords, "{steps:?}");
            }
        }
    }

    #[test]
    fn the_os_reporting_win_up_is_always_believed() {
        for untrusted in [true, false] {
            assert_eq!(
                seed_win(false, untrusted),
                WinSeed {
                    held: false,
                    untrusted: false
                }
            );
        }
    }

    #[test]
    fn the_os_reporting_win_down_is_believed_unless_a_repair_failed() {
        assert_eq!(
            seed_win(true, false),
            WinSeed {
                held: true,
                untrusted: false
            }
        );
        // A failed repair leaves the OS reporting a released key as down:
        // seeding it would drop the next plain L and hand control back.
        assert_eq!(
            seed_win(true, true),
            WinSeed {
                held: false,
                untrusted: true
            }
        );
    }

    #[test]
    fn only_the_first_release_of_a_seeded_win_is_repaired() {
        // Held since before capture: auto-repeats change nothing, the
        // release is repaired once, and the key is ordinary afterwards.
        let mut seeded = true;
        let mut repairs = Vec::new();
        for pressed in [true, true, false, true, false] {
            let (repair, next) = seeded_win_release(seeded, pressed);
            seeded = next;
            repairs.push(repair);
        }
        assert_eq!(repairs, vec![false, false, true, false, false]);
        // A Win the hook saw pressed (not seeded) is never repaired: the
        // OS never saw its press either.
        assert_eq!(seeded_win_release(false, false), (false, false));
        assert_eq!(seeded_win_release(false, true), (false, false));
    }

    #[test]
    fn other_keys_under_win_are_forwarded_and_leave_the_state_alone() {
        // Win+E, Win+D and the rest are shell hotkeys the hook suppresses,
        // so they are the peer's to act on.
        for vk in [0x45, 0x44, 0x4B, 0x41, VK_LWIN, VK_RWIN] {
            for pressed in [true, false] {
                for l_key in [LKey::Up, LKey::DownForwarded, LKey::DownDropped] {
                    assert_eq!(
                        reserved_chord_verdict(vk, pressed, true, l_key),
                        ChordVerdict {
                            forward: true,
                            l_key,
                            hand_back: false,
                        }
                    );
                }
            }
        }
    }

    #[test]
    fn the_atomic_encoding_round_trips() {
        for l_key in [LKey::Up, LKey::DownForwarded, LKey::DownDropped] {
            assert_eq!(LKey::from_u8(l_key.to_u8()), l_key);
        }
        assert_eq!(LKey::from_u8(200), LKey::Up);
    }
}
