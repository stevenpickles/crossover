//! Chords Windows reserves for itself, which the keyboard hook sees but
//! cannot suppress ([ADR 0007](../../../docs/adr/0007-windows-input-capture.md),
//! 2026-12-02 addendum).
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
//! A dropped press must take its release with it: forwarding a release the
//! peer never saw pressed is harmless, but the converse — forwarding a
//! press whose release is dropped — is a stuck key, the release-blocking
//! defect class. So the decision is stateful: dropping an L press arms a
//! flag, every further L press while it is armed is the same physical key
//! auto-repeating and is dropped too, and the next L release is dropped and
//! disarms it. The release usually never arrives at all — the lock switches
//! to the secure desktop, where hooks do not run, and capture tears down —
//! which is why `capture` clears the flag on every install and teardown.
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

/// What the hook does with one captured key, given the reserved-chord rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChordVerdict {
    /// Whether the key is forwarded to the peer. When `false` the hook
    /// still swallows it locally — it is dropped outright, never passed.
    pub forward: bool,
    /// The new value of the "L press was dropped" flag the caller keeps.
    pub l_dropped: bool,
}

/// Decide whether one captured key is forwarded, given whether a Windows
/// key is held and whether an L press is currently being dropped (see the
/// module for the pairing rule).
///
/// `vk` is the event's virtual-key code, `pressed` false for a release
/// (auto-repeat arrives as further presses). Only L is ever withheld; every
/// other key is forwarded and leaves the flag untouched.
#[must_use]
pub fn reserved_chord_verdict(
    vk: u32,
    pressed: bool,
    win_held: bool,
    l_dropped: bool,
) -> ChordVerdict {
    if vk != VK_L {
        return ChordVerdict {
            forward: true,
            l_dropped,
        };
    }
    match (pressed, l_dropped) {
        // A press while one is already dropped is the same key repeating:
        // drop it too, so the peer never sees a press without its release.
        (true, true) => ChordVerdict {
            forward: false,
            l_dropped: true,
        },
        // A fresh press: Win+L is the lock chord, so drop it.
        (true, false) => ChordVerdict {
            forward: !win_held,
            l_dropped: win_held,
        },
        // The release of a dropped press is dropped with it, and disarms.
        (false, true) => ChordVerdict {
            forward: false,
            l_dropped: false,
        },
        // An ordinary release, whatever is held now: its press went out.
        (false, false) => ChordVerdict {
            forward: true,
            l_dropped: false,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Feed a sequence of `(vk, pressed, win_held)` through the rule the
    /// way the hook does, returning the forwarded `(vk, pressed)` stream.
    fn forwarded(events: &[(u32, bool, bool)]) -> Vec<(u32, bool)> {
        let mut l_dropped = false;
        let mut out = Vec::new();
        for &(vk, pressed, win_held) in events {
            let verdict = reserved_chord_verdict(vk, pressed, win_held, l_dropped);
            l_dropped = verdict.l_dropped;
            if verdict.forward {
                out.push((vk, pressed));
            }
        }
        out
    }

    #[test]
    fn plain_l_is_forwarded() {
        assert_eq!(
            forwarded(&[(VK_L, true, false), (VK_L, false, false)]),
            vec![(VK_L, true), (VK_L, false)]
        );
    }

    #[test]
    fn win_l_drops_the_l_but_forwards_win() {
        // The hardware sequence: Win down, L down, then (if the hook still
        // runs) L up and Win up. Win itself is still forwarded, so the
        // peer's key state stays balanced through it.
        for win in [VK_LWIN, VK_RWIN] {
            let sent = forwarded(&[
                (win, true, true),
                (VK_L, true, true),
                (VK_L, false, true),
                (win, false, false),
            ]);
            assert_eq!(sent, vec![(win, true), (win, false)]);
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
        let sent = forwarded(&[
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
    fn other_keys_under_win_are_forwarded_and_leave_the_flag_alone() {
        // Win+E, Win+D and the rest are shell hotkeys the hook suppresses,
        // so they are the peer's to act on.
        for vk in [0x45, 0x44, 0x4B, 0x41, VK_LWIN, VK_RWIN] {
            for pressed in [true, false] {
                for l_dropped in [true, false] {
                    assert_eq!(
                        reserved_chord_verdict(vk, pressed, true, l_dropped),
                        ChordVerdict {
                            forward: true,
                            l_dropped
                        }
                    );
                }
            }
        }
    }
}
