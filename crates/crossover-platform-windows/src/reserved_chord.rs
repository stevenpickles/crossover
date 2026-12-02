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

#[cfg(test)]
mod tests {
    use super::*;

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

    /// Every forwarded L press is matched by a forwarded L release, in
    /// order — the property whose violation is a stuck key on the peer.
    fn l_balanced(sent: &[(u32, bool)]) -> bool {
        let mut held = false;
        for &(vk, pressed) in sent {
            if vk == VK_L {
                held = pressed;
            }
        }
        !held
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
        let (sent, hand_backs) = run(&[
            (VK_L, true, false),
            (VK_LWIN, true, true),
            (VK_L, true, true),
            (VK_L, true, true),
            (VK_L, false, true),
            (VK_LWIN, false, false),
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
        assert!(l_balanced(&sent));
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
    fn every_l_sequence_stays_balanced() {
        // Exhaustive over every sequence of up to six L/Win transitions:
        // whatever the interleaving, a forwarded L press is always
        // followed by a forwarded L release once L is physically up.
        let steps: [(u32, bool); 4] = [
            (VK_L, true),
            (VK_L, false),
            (VK_LWIN, true),
            (VK_LWIN, false),
        ];
        for len in 1..=6u32 {
            for code in 0..4usize.pow(len) {
                let mut win = false;
                let mut l_down = false;
                let mut events = Vec::new();
                let mut c = code;
                for _ in 0..len {
                    let (vk, pressed) = steps[c % 4];
                    c /= 4;
                    if vk == VK_LWIN {
                        win = pressed;
                    } else {
                        l_down = pressed;
                    }
                    events.push((vk, pressed, win));
                }
                if l_down {
                    events.push((VK_L, false, win)); // let L go at the end
                }
                let sent = forwarded(&events);
                assert!(l_balanced(&sent), "{events:?} forwarded {sent:?}");
            }
        }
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
