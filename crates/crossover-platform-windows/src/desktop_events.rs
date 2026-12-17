//! Converting between the platform's input events and the desktop pipe's
//! (ADR 0024).
//!
//! The worker hands the SYSTEM injector the same events it would otherwise
//! inject itself, and the injector hands them to the same `SendInput` path,
//! so these two conversions are the whole of the translation. They are
//! pure and not Windows-gated, for `edid`'s reason: tested on every CI OS,
//! though only Windows uses them.
//!
//! Toward the pipe, the conversion is where the worker's unbounded values
//! meet the codec's bounds. A key usage outside the codec's range has no
//! scan code anyway (ADR 0008), so it is dropped here as `SendInput` would
//! skip it. Motion and scroll deltas are clamped to the codec's bounds. A
//! single event past them is far beyond any real device report, so clamping
//! loses nothing a user could notice, and it is never rejected, because the
//! codec would then refuse the whole batch.

use crossover_desktop_pipe::{
    Button, Event, MAX_DESKTOP_COORD, MAX_KEY_USAGE, MAX_MOTION_DELTA, MAX_SCROLL_DELTA,
    MIN_KEY_USAGE, Point,
};
use crossover_platform::{CursorPoint, InputEvent, KeyEvent, PointerButton, PointerEvent};

/// The pipe's form of `event`, or `None` for a key the pipe cannot carry.
#[must_use]
pub fn to_pipe(event: &InputEvent) -> Option<Event> {
    match event {
        InputEvent::Key(key) => (MIN_KEY_USAGE..=MAX_KEY_USAGE)
            .contains(&key.key)
            .then_some(Event::Key {
                usage: key.key,
                pressed: key.pressed,
            }),
        InputEvent::Pointer(PointerEvent::Button { button, pressed }) => Some(Event::Button {
            button: to_pipe_button(*button),
            pressed: *pressed,
        }),
        InputEvent::Pointer(PointerEvent::Motion { dx, dy }) => Some(Event::Motion {
            dx: (*dx).clamp(-MAX_MOTION_DELTA, MAX_MOTION_DELTA),
            dy: (*dy).clamp(-MAX_MOTION_DELTA, MAX_MOTION_DELTA),
        }),
        InputEvent::Pointer(PointerEvent::Scroll { dx, dy }) => Some(Event::Scroll {
            dx: (*dx).clamp(-MAX_SCROLL_DELTA, MAX_SCROLL_DELTA),
            dy: (*dy).clamp(-MAX_SCROLL_DELTA, MAX_SCROLL_DELTA),
        }),
    }
}

/// The platform's form of a pipe event. Total: every pipe event is one the
/// platform can express.
#[must_use]
pub fn from_pipe(event: &Event) -> InputEvent {
    match *event {
        Event::Key { usage, pressed } => InputEvent::Key(if pressed {
            KeyEvent::press(usage)
        } else {
            KeyEvent::release(usage)
        }),
        Event::Button { button, pressed } => InputEvent::Pointer(PointerEvent::Button {
            button: from_pipe_button(button),
            pressed,
        }),
        Event::Motion { dx, dy } => InputEvent::Pointer(PointerEvent::Motion { dx, dy }),
        Event::Scroll { dx, dy } => InputEvent::Pointer(PointerEvent::Scroll { dx, dy }),
    }
}

/// The pipe's form of a cursor position, clamped into the codec's range. A
/// position is normalized to the virtual desktop's top-left, so it is never
/// negative in practice and never past `MAX_DESKTOP_COORD` on any real
/// desktop.
#[must_use]
pub fn to_pipe_point(point: CursorPoint) -> Point {
    Point {
        x: point.x.clamp(0, MAX_DESKTOP_COORD),
        y: point.y.clamp(0, MAX_DESKTOP_COORD),
    }
}

/// The platform's form of a pipe cursor position.
#[must_use]
pub fn from_pipe_point(point: Point) -> CursorPoint {
    CursorPoint {
        x: point.x,
        y: point.y,
    }
}

fn to_pipe_button(button: PointerButton) -> Button {
    match button {
        PointerButton::Left => Button::Left,
        PointerButton::Right => Button::Right,
        PointerButton::Middle => Button::Middle,
        PointerButton::X1 => Button::X1,
        PointerButton::X2 => Button::X2,
    }
}

fn from_pipe_button(button: Button) -> PointerButton {
    match button {
        Button::Left => PointerButton::Left,
        Button::Right => PointerButton::Right,
        Button::Middle => PointerButton::Middle,
        Button::X1 => PointerButton::X1,
        Button::X2 => PointerButton::X2,
    }
}

#[cfg(test)]
mod tests {
    use super::{from_pipe, from_pipe_point, to_pipe, to_pipe_point};
    use crossover_desktop_pipe::{
        Batch, Event, MAX_DESKTOP_COORD, MAX_KEY_USAGE, MAX_MOTION_DELTA, MAX_SCROLL_DELTA,
        MIN_KEY_USAGE, Point, ToInjector,
    };
    use crossover_platform::{CursorPoint, InputEvent, KeyEvent, PointerButton, PointerEvent};

    #[test]
    fn every_carried_event_round_trips() {
        let mut events: Vec<InputEvent> = (MIN_KEY_USAGE..=MAX_KEY_USAGE)
            .flat_map(|usage| {
                [
                    KeyEvent::press(usage).into(),
                    KeyEvent::release(usage).into(),
                ]
            })
            .collect();
        for button in PointerButton::ALL {
            for pressed in [true, false] {
                events.push(PointerEvent::Button { button, pressed }.into());
            }
        }
        events.push(PointerEvent::Motion { dx: -3, dy: 7 }.into());
        events.push(PointerEvent::Scroll { dx: 120, dy: -240 }.into());
        for event in events {
            let piped = to_pipe(&event).expect("carried");
            assert_eq!(from_pipe(&piped), event);
        }
    }

    #[test]
    fn a_key_outside_the_codec_range_is_dropped() {
        for usage in [0, 1, 3, MAX_KEY_USAGE + 1, u16::MAX] {
            assert_eq!(to_pipe(&KeyEvent::press(usage).into()), None, "{usage:#x}");
        }
    }

    #[test]
    fn auto_repeat_and_text_are_not_carried() {
        // The injector types by scan code (ADR 0008); text and the repeat
        // flag are the worker's own bookkeeping.
        let mut key = KeyEvent::press(0x04);
        key.repeat = true;
        key.text = Some("a".to_owned());
        assert_eq!(
            to_pipe(&key.into()),
            Some(Event::Key {
                usage: 0x04,
                pressed: true
            })
        );
    }

    #[test]
    fn oversized_deltas_are_clamped_into_a_batch_the_codec_accepts() {
        let motion = to_pipe(
            &PointerEvent::Motion {
                dx: i32::MAX,
                dy: i32::MIN,
            }
            .into(),
        );
        let scroll = to_pipe(
            &PointerEvent::Scroll {
                dx: i32::MIN,
                dy: i32::MAX,
            }
            .into(),
        );
        assert_eq!(
            motion,
            Some(Event::Motion {
                dx: MAX_MOTION_DELTA,
                dy: -MAX_MOTION_DELTA
            })
        );
        assert_eq!(
            scroll,
            Some(Event::Scroll {
                dx: -MAX_SCROLL_DELTA,
                dy: MAX_SCROLL_DELTA
            })
        );
        let batch = Batch::from_events(&[motion.unwrap(), scroll.unwrap()]).unwrap();
        let mut out = Vec::new();
        ToInjector::Inject(batch)
            .encode_into(&mut out)
            .expect("within the codec's bounds");
    }

    #[test]
    fn cursor_points_are_clamped_into_range_and_round_trip_inside_it() {
        assert_eq!(
            to_pipe_point(CursorPoint { x: -5, y: i32::MAX }),
            Point {
                x: 0,
                y: MAX_DESKTOP_COORD
            }
        );
        let inside = CursorPoint { x: 1919, y: 1079 };
        assert_eq!(from_pipe_point(to_pipe_point(inside)), inside);
        let mut out = Vec::new();
        ToInjector::PlaceCursor(to_pipe_point(CursorPoint {
            x: i32::MIN,
            y: i32::MAX,
        }))
        .encode_into(&mut out)
        .expect("clamped point encodes");
    }
}
