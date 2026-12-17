//! What one side of the pipe has pressed, so it can release it all
//! ([ADR 0024](../../../docs/adr/0024-secure-desktop-input.md), "Release on
//! every exit path").
//!
//! The SYSTEM injector releases everything it holds when the pipe closes,
//! when `ReleaseAll` arrives, and at every desktop switch, and it drops an
//! up event with no matching down on its side, so a key pressed on one
//! desktop is never released on another. Both rules need a record of what is
//! held. This is that record, pure and fixed-size: one flag per key usage
//! the codec admits and one per button, so it never allocates and its
//! release batch always fits in one [`Batch`].
//!
//! **A release only counts once Windows took it.** [`Held::filter`] decides
//! what to inject without changing anything; [`Held::commit`] records what
//! happened. When `SendInput` accepted only part of a batch, the presses are
//! recorded as held but the releases are not recorded as done, so a later
//! [`Held::release_all`] releases them again. A release of something not
//! held is harmless; a press never released is a stuck key, which this
//! project treats as release-blocking.

use crate::{Batch, Button, Event, MAX_KEY_USAGE, MIN_KEY_USAGE};

const KEY_SLOTS: usize = (MAX_KEY_USAGE - MIN_KEY_USAGE + 1) as usize;
const BUTTONS: [Button; 5] = [
    Button::Left,
    Button::Right,
    Button::Middle,
    Button::X1,
    Button::X2,
];

/// Keys and buttons currently held down, as far as this side injected them.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Held {
    keys: [bool; KEY_SLOTS],
    buttons: [bool; BUTTONS.len()],
}

impl Default for Held {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let keys: Vec<u16> = (MIN_KEY_USAGE..=MAX_KEY_USAGE)
            .filter(|usage| self.keys[key_slot(*usage).unwrap_or(0)])
            .collect();
        let buttons: Vec<Button> = BUTTONS
            .into_iter()
            .filter(|button| self.buttons[button_slot(*button)])
            .collect();
        f.debug_struct("Held")
            .field("keys", &keys)
            .field("buttons", &buttons)
            .finish()
    }
}

fn key_slot(usage: u16) -> Option<usize> {
    (MIN_KEY_USAGE..=MAX_KEY_USAGE)
        .contains(&usage)
        .then(|| usize::from(usage - MIN_KEY_USAGE))
}

fn button_slot(button: Button) -> usize {
    match button {
        Button::Left => 0,
        Button::Right => 1,
        Button::Middle => 2,
        Button::X1 => 3,
        Button::X2 => 4,
    }
}

impl Held {
    /// Nothing held.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            keys: [false; KEY_SLOTS],
            buttons: [false; BUTTONS.len()],
        }
    }

    /// Whether nothing is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self
            .keys
            .iter()
            .chain(self.buttons.iter())
            .any(|held| *held)
    }

    /// The slot `event` changes, if it is a key or button transition with a
    /// usage this codec admits.
    fn slot(&mut self, event: &Event) -> Option<(&mut bool, bool)> {
        match *event {
            Event::Key { usage, pressed } => {
                key_slot(usage).map(|slot| (&mut self.keys[slot], pressed))
            }
            Event::Button { button, pressed } => {
                Some((&mut self.buttons[button_slot(button)], pressed))
            }
            Event::Motion { .. } | Event::Scroll { .. } => None,
        }
    }

    /// Apply one event to the record. Returns whether it should be injected:
    /// false only for a release of something not held, or a key outside the
    /// codec's range.
    fn apply(&mut self, event: &Event) -> bool {
        match event {
            Event::Motion { .. } | Event::Scroll { .. } => true,
            Event::Key { .. } | Event::Button { .. } => match self.slot(event) {
                None => false,
                Some((held, true)) => {
                    // A press of something already held is auto-repeat;
                    // inject it, it stays held.
                    *held = true;
                    true
                }
                Some((held, false)) => std::mem::replace(held, false),
            },
        }
    }

    /// The events of `batch` to inject, in order: every event except a
    /// release of something neither held now nor pressed earlier in the
    /// batch. Changes nothing; call [`Self::commit`] with the result once it
    /// has been injected.
    #[must_use]
    pub fn filter(&self, batch: &Batch) -> Batch {
        let mut scratch = *self;
        let mut out = Batch::new();
        for event in batch.events() {
            if scratch.apply(event) {
                // Cannot fail: `out` never holds more events than `batch`.
                let _ = out.push(*event);
            }
        }
        out
    }

    /// Record that `injected` (a batch [`Self::filter`] returned) was handed
    /// to `SendInput`. If Windows accepted all of it, every transition is
    /// recorded. If it accepted only part, presses are recorded as held and
    /// releases are not recorded as done, so [`Self::release_all`] still
    /// covers anything that may be down.
    pub fn commit(&mut self, injected: &Batch, fully_accepted: bool) {
        for event in injected.events() {
            if fully_accepted || !event.is_release() {
                self.apply(event);
            }
        }
    }

    /// Releases for everything held, keys in usage order then buttons, and
    /// the record cleared. Empty when nothing is held. Always fits: there are
    /// fewer keys and buttons than a batch holds.
    #[must_use]
    pub fn release_all(&mut self) -> Batch {
        let mut out = Batch::new();
        for usage in MIN_KEY_USAGE..=MAX_KEY_USAGE {
            if let Some(slot) = key_slot(usage)
                && std::mem::replace(&mut self.keys[slot], false)
            {
                let _ = out.push(Event::Key {
                    usage,
                    pressed: false,
                });
            }
        }
        for button in BUTTONS {
            if std::mem::replace(&mut self.buttons[button_slot(button)], false) {
                let _ = out.push(Event::Button {
                    button,
                    pressed: false,
                });
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::{BUTTONS, Held, KEY_SLOTS};
    use crate::{Batch, Button, Event, MAX_BATCH_EVENTS, MAX_KEY_USAGE, MIN_KEY_USAGE};
    use proptest::prelude::*;

    fn key(usage: u16, pressed: bool) -> Event {
        Event::Key { usage, pressed }
    }

    fn button(button: Button, pressed: bool) -> Event {
        Event::Button { button, pressed }
    }

    fn batch(events: &[Event]) -> Batch {
        Batch::from_events(events).expect("test batch")
    }

    fn inject(held: &mut Held, events: &[Event]) -> Vec<Event> {
        let out = held.filter(&batch(events));
        held.commit(&out, true);
        out.events().to_vec()
    }

    #[test]
    fn every_key_and_button_released_fits_one_batch() {
        assert!(KEY_SLOTS + BUTTONS.len() <= MAX_BATCH_EVENTS);
    }

    #[test]
    fn a_press_is_held_until_its_release() {
        let mut held = Held::new();
        assert!(held.is_empty());
        assert_eq!(inject(&mut held, &[key(0x04, true)]), [key(0x04, true)]);
        assert!(!held.is_empty());
        assert_eq!(inject(&mut held, &[key(0x04, false)]), [key(0x04, false)]);
        assert!(held.is_empty());
    }

    #[test]
    fn a_release_with_no_press_on_this_side_is_dropped() {
        let mut held = Held::new();
        let out = inject(
            &mut held,
            &[
                key(0x05, false),
                button(Button::Left, false),
                Event::Motion { dx: 1, dy: 2 },
            ],
        );
        assert_eq!(out, [Event::Motion { dx: 1, dy: 2 }]);
        assert!(held.is_empty());
    }

    #[test]
    fn a_press_and_release_in_one_batch_both_pass() {
        let mut held = Held::new();
        let events = [key(0x06, true), key(0x06, false), key(0x06, false)];
        assert_eq!(
            inject(&mut held, &events),
            [key(0x06, true), key(0x06, false)]
        );
        assert!(held.is_empty());
    }

    #[test]
    fn auto_repeat_presses_pass_and_one_release_clears() {
        let mut held = Held::new();
        let events = [key(0x07, true), key(0x07, true), key(0x07, true)];
        assert_eq!(inject(&mut held, &events), events);
        assert_eq!(inject(&mut held, &[key(0x07, false)]), [key(0x07, false)]);
        assert!(held.is_empty());
    }

    #[test]
    fn filter_alone_changes_nothing() {
        let mut held = Held::new();
        inject(&mut held, &[key(0x08, true)]);
        let before = held;
        let _ = held.filter(&batch(&[key(0x08, false), key(0x09, true)]));
        assert_eq!(held, before);
    }

    #[test]
    fn a_short_injection_keeps_releases_pending() {
        let mut held = Held::new();
        inject(&mut held, &[key(0x0A, true), button(Button::Right, true)]);
        let out = held.filter(&batch(&[key(0x0A, false), key(0x0B, true)]));
        held.commit(&out, false);
        // 0x0A's release may not have gone through, and 0x0B's press may
        // have: release_all covers both, and the button.
        let releases = held.release_all();
        assert_eq!(
            releases.events(),
            [
                key(0x0A, false),
                key(0x0B, false),
                button(Button::Right, false)
            ]
        );
        assert!(held.is_empty());
    }

    #[test]
    fn release_all_is_ordered_and_idempotent() {
        let mut held = Held::new();
        inject(
            &mut held,
            &[
                button(Button::X2, true),
                key(MAX_KEY_USAGE, true),
                key(MIN_KEY_USAGE, true),
                button(Button::Left, true),
            ],
        );
        assert_eq!(
            held.release_all().events(),
            [
                key(MIN_KEY_USAGE, false),
                key(MAX_KEY_USAGE, false),
                button(Button::Left, false),
                button(Button::X2, false),
            ]
        );
        assert!(held.release_all().is_empty());
    }

    #[test]
    fn everything_held_releases_in_one_batch() {
        let mut held = Held::new();
        let presses: Vec<Event> = (MIN_KEY_USAGE..=MAX_KEY_USAGE)
            .map(|usage| key(usage, true))
            .chain(BUTTONS.into_iter().map(|b| button(b, true)))
            .collect();
        inject(&mut held, &presses);
        assert_eq!(held.release_all().len(), presses.len());
        assert!(held.is_empty());
    }

    fn any_event() -> impl Strategy<Value = Event> {
        prop_oneof![
            (MIN_KEY_USAGE..MIN_KEY_USAGE + 6, any::<bool>())
                .prop_map(|(usage, pressed)| key(usage, pressed)),
            (0usize..5, any::<bool>()).prop_map(|(b, pressed)| button(BUTTONS[b], pressed)),
            (-5i32..5, -5i32..5).prop_map(|(dx, dy)| Event::Motion { dx, dy }),
        ]
    }

    proptest! {
        /// Whatever arrives, and however much of it Windows accepts, every
        /// press injected and not later released (as fully accepted) is in
        /// the final release batch, and nothing is released that was never
        /// pressed.
        #[test]
        fn release_all_covers_every_press_that_may_be_down(
            batches in proptest::collection::vec(
                (proptest::collection::vec(any_event(), 1..12), any::<bool>()),
                0..12,
            )
        ) {
            let mut held = Held::new();
            let mut may_be_down = std::collections::BTreeSet::new();
            let mut ever_pressed = std::collections::BTreeSet::new();
            for (events, fully) in &batches {
                let out = held.filter(&batch(events));
                for event in out.events() {
                    match *event {
                        Event::Key { pressed: true, .. } | Event::Button { pressed: true, .. } => {
                            may_be_down.insert(format!("{event:?}").replace("true", "x"));
                            ever_pressed.insert(format!("{event:?}").replace("true", "x"));
                        }
                        Event::Key { pressed: false, .. } | Event::Button { pressed: false, .. }
                            if *fully =>
                        {
                            may_be_down.remove(&format!("{event:?}").replace("false", "x"));
                        }
                        _ => {}
                    }
                }
                held.commit(&out, *fully);
            }
            let released: std::collections::BTreeSet<String> = held
                .release_all()
                .events()
                .iter()
                .map(|event| format!("{event:?}").replace("false", "x"))
                .collect();
            prop_assert!(may_be_down.is_subset(&released));
            prop_assert!(released.is_subset(&ever_pressed));
            prop_assert!(held.is_empty());
        }
    }
}
