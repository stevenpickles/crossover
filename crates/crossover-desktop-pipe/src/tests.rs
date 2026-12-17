use proptest::prelude::*;

use super::*;

fn encode_to(message: &ToInjector) -> Vec<u8> {
    let mut out = Vec::new();
    let len = message
        .encode_into(&mut out)
        .expect("valid message encodes");
    assert_eq!(len, out.len());
    out
}

fn encode_from(message: &FromInjector) -> Vec<u8> {
    let mut out = Vec::new();
    let len = message
        .encode_into(&mut out)
        .expect("valid message encodes");
    assert_eq!(len, out.len());
    out
}

fn batch(events: &[Event]) -> Batch {
    Batch::from_events(events).expect("valid batch")
}

fn key(usage: u16, pressed: bool) -> Event {
    Event::Key { usage, pressed }
}

// ---- known bytes -----------------------------------------------------

#[test]
fn a_key_press_has_the_documented_layout() {
    let bytes = encode_to(&ToInjector::Inject(batch(&[key(0x04, true)])));
    assert_eq!(
        bytes,
        [
            VERSION, 0x01, 1, 0, // header: inject, one record
            1, 0x04, 0x00, 1, 0, 0, 0, 0, 0, // key 0x0004, pressed
        ]
    );
}

#[test]
fn motion_is_little_endian_and_signed() {
    let bytes = encode_to(&ToInjector::Inject(batch(&[Event::Motion {
        dx: -2,
        dy: 300,
    }])));
    assert_eq!(
        &bytes[4..],
        [3, 0xFE, 0xFF, 0xFF, 0xFF, 0x2C, 0x01, 0x00, 0x00]
    );
}

#[test]
fn release_all_is_a_bare_header() {
    assert_eq!(encode_to(&ToInjector::ReleaseAll), [VERSION, 0x04, 0, 0]);
}

// ---- round trips -------------------------------------------------------

#[test]
fn every_worker_message_round_trips() {
    let messages = [
        ToInjector::Inject(batch(&[
            key(MIN_KEY_USAGE, true),
            Event::Button {
                button: Button::X2,
                pressed: true,
            },
            Event::Motion {
                dx: -MAX_MOTION_DELTA,
                dy: MAX_MOTION_DELTA,
            },
            Event::Scroll {
                dx: MAX_SCROLL_DELTA,
                dy: -MAX_SCROLL_DELTA,
            },
            key(MAX_KEY_USAGE, false),
        ])),
        ToInjector::ReleaseHeld(batch(&[
            key(0xE3, false),
            Event::Button {
                button: Button::Left,
                pressed: false,
            },
        ])),
        ToInjector::PlaceCursor(Point {
            x: 0,
            y: MAX_DESKTOP_COORD,
        }),
        ToInjector::ReleaseAll,
    ];
    for message in messages {
        let bytes = encode_to(&message);
        assert_eq!(decode_to_injector(&bytes), Ok((message, bytes.len())));
    }
}

#[test]
fn every_injector_message_round_trips() {
    let messages = [
        FromInjector::Cursor(Point { x: 1920, y: 1080 }),
        FromInjector::Desktop(Desktop::User),
        FromInjector::Desktop(Desktop::Secure),
        FromInjector::InjectionShort {
            accepted: 0,
            sent: MAX_INPUTS_PER_BATCH,
        },
        FromInjector::Routes(RouteSet::default()),
        FromInjector::Routes(RouteSet {
            user_desktop: true,
            sign_in_screen: true,
            elevation_prompt: true,
        }),
    ];
    for message in messages {
        let bytes = encode_from(&message);
        assert_eq!(decode_from_injector(&bytes), Ok((message, bytes.len())));
    }
}

#[test]
fn a_full_batch_fits_the_largest_frame() {
    let events = [key(0x04, true); MAX_BATCH_EVENTS];
    let bytes = encode_to(&ToInjector::Inject(batch(&events)));
    assert_eq!(bytes.len(), MAX_FRAME_BYTES);
    let (decoded, used) = decode_to_injector(&bytes).expect("full batch decodes");
    assert_eq!(used, MAX_FRAME_BYTES);
    assert_eq!(decoded, ToInjector::Inject(batch(&events)));
}

#[test]
fn frames_decode_one_at_a_time_from_a_stream() {
    let mut stream = encode_to(&ToInjector::Inject(batch(&[key(0x05, true)])));
    stream.extend(encode_to(&ToInjector::ReleaseAll));
    let (first, used) = decode_to_injector(&stream).expect("first frame");
    assert_eq!(first, ToInjector::Inject(batch(&[key(0x05, true)])));
    let (second, rest) = decode_to_injector(&stream[used..]).expect("second frame");
    assert_eq!(second, ToInjector::ReleaseAll);
    assert_eq!(used + rest, stream.len());
}

#[test]
fn encoding_reuses_the_buffer() {
    let mut out = Vec::with_capacity(MAX_FRAME_BYTES);
    let capacity = out.capacity();
    ToInjector::Inject(batch(&[key(0x04, true); MAX_BATCH_EVENTS]))
        .encode_into(&mut out)
        .expect("encodes");
    ToInjector::ReleaseAll
        .encode_into(&mut out)
        .expect("encodes");
    assert_eq!(out, [VERSION, 0x04, 0, 0], "old contents are replaced");
    assert_eq!(out.capacity(), capacity, "no reallocation");
}

// ---- incomplete input --------------------------------------------------

#[test]
fn every_proper_prefix_is_incomplete_with_the_right_length() {
    let bytes = encode_to(&ToInjector::Inject(batch(&[
        key(0x04, true),
        key(0x04, false),
    ])));
    for cut in 0..bytes.len() {
        let needed = if cut < HEADER_BYTES {
            HEADER_BYTES
        } else {
            bytes.len()
        };
        assert_eq!(
            decode_to_injector(&bytes[..cut]),
            Err(Error::Incomplete { needed }),
            "prefix of {cut} bytes"
        );
    }
}

#[test]
fn a_wrong_version_is_caught_from_the_first_byte() {
    assert_eq!(
        decode_to_injector(&[VERSION + 1]),
        Err(Error::Invalid(Invalid::Version(VERSION + 1)))
    );
}

// ---- rejections: header ------------------------------------------------

#[test]
fn each_direction_rejects_the_others_kinds() {
    let to = encode_to(&ToInjector::ReleaseAll);
    assert_eq!(
        decode_from_injector(&to),
        Err(Error::Invalid(Invalid::Kind(0x04)))
    );
    let from = encode_from(&FromInjector::Desktop(Desktop::User));
    assert_eq!(
        decode_to_injector(&from),
        Err(Error::Invalid(Invalid::Kind(0x82)))
    );
}

#[test]
fn unknown_kinds_are_rejected() {
    for kind in [0x00, 0x05, 0x7F, 0x80, 0x84, 0xFF] {
        assert_eq!(
            decode_to_injector(&[VERSION, kind, 0, 0]),
            Err(Error::Invalid(Invalid::Kind(kind)))
        );
    }
}

#[test]
fn an_oversized_count_is_rejected_before_the_body_is_needed() {
    // 257 records declared, only the header present: the bound is checked
    // first, so this is Invalid, never "incomplete, wait for 2 317 bytes".
    let count = u16::try_from(MAX_BATCH_EVENTS + 1).expect("fits");
    let mut frame = vec![VERSION, 0x01];
    frame.extend(count.to_le_bytes());
    assert_eq!(
        decode_to_injector(&frame),
        Err(Error::Invalid(Invalid::BatchTooLarge(MAX_BATCH_EVENTS + 1)))
    );
    assert_eq!(
        decode_to_injector(&[VERSION, 0x01, 0xFF, 0xFF]),
        Err(Error::Invalid(Invalid::BatchTooLarge(0xFFFF)))
    );
}

#[test]
fn an_empty_batch_is_rejected() {
    assert_eq!(
        decode_to_injector(&[VERSION, 0x01, 0, 0]),
        Err(Error::Invalid(Invalid::EmptyBatch))
    );
    assert_eq!(
        Batch::from_events(&[]),
        Err(Error::Invalid(Invalid::EmptyBatch))
    );
    let mut out = Vec::new();
    assert_eq!(
        ToInjector::Inject(Batch::new()).encode_into(&mut out),
        Err(Error::Invalid(Invalid::EmptyBatch))
    );
}

#[test]
fn a_count_on_a_fixed_kind_is_rejected() {
    assert_eq!(
        decode_to_injector(&[VERSION, 0x04, 1, 0]),
        Err(Error::Invalid(Invalid::UnexpectedCount(1)))
    );
}

// ---- rejections: records -----------------------------------------------

fn inject_record(record: [u8; EVENT_RECORD_BYTES]) -> Vec<u8> {
    let mut frame = vec![VERSION, 0x01, 1, 0];
    frame.extend(record);
    frame
}

#[test]
fn key_usages_outside_the_keyboard_page_range_are_rejected() {
    for usage in [0x0000_u16, 0x0003, 0x00E8, 0x0104, 0xFFFF] {
        let [lo, hi] = usage.to_le_bytes();
        assert_eq!(
            decode_to_injector(&inject_record([1, lo, hi, 1, 0, 0, 0, 0, 0])),
            Err(Error::Invalid(Invalid::KeyUsage(usage))),
            "usage {usage:#06x}"
        );
    }
}

#[test]
fn booleans_other_than_zero_and_one_are_rejected() {
    assert_eq!(
        decode_to_injector(&inject_record([1, 0x04, 0, 2, 0, 0, 0, 0, 0])),
        Err(Error::Invalid(Invalid::Flag(2)))
    );
    assert_eq!(
        decode_to_injector(&inject_record([2, 0, 0xFF, 0, 0, 0, 0, 0, 0])),
        Err(Error::Invalid(Invalid::Flag(0xFF)))
    );
}

#[test]
fn reserved_bytes_must_be_zero() {
    for at in 4..EVENT_RECORD_BYTES {
        let mut record = [1, 0x04, 0, 1, 0, 0, 0, 0, 0];
        record[at] = 1;
        assert_eq!(
            decode_to_injector(&inject_record(record)),
            Err(Error::Invalid(Invalid::Reserved)),
            "key reserved byte {at}"
        );
    }
    for at in 3..EVENT_RECORD_BYTES {
        let mut record = [2, 0, 1, 0, 0, 0, 0, 0, 0];
        record[at] = 1;
        assert_eq!(
            decode_to_injector(&inject_record(record)),
            Err(Error::Invalid(Invalid::Reserved)),
            "button reserved byte {at}"
        );
    }
}

#[test]
fn unknown_buttons_and_tags_are_rejected() {
    assert_eq!(
        decode_to_injector(&inject_record([2, 5, 1, 0, 0, 0, 0, 0, 0])),
        Err(Error::Invalid(Invalid::Button(5)))
    );
    for tag in [0, 5, 0xFF] {
        assert_eq!(
            decode_to_injector(&inject_record([tag, 0, 0, 0, 0, 0, 0, 0, 0])),
            Err(Error::Invalid(Invalid::EventTag(tag)))
        );
    }
}

#[test]
fn deltas_past_their_bounds_are_rejected_both_ways() {
    let over = MAX_MOTION_DELTA + 1;
    for (event, why) in [
        (Event::Motion { dx: over, dy: 0 }, Invalid::Motion),
        (Event::Motion { dx: 0, dy: -over }, Invalid::Motion),
        (
            Event::Motion {
                dx: i32::MIN,
                dy: 0,
            },
            Invalid::Motion,
        ),
        (
            Event::Scroll {
                dx: MAX_SCROLL_DELTA + 1,
                dy: 0,
            },
            Invalid::Scroll,
        ),
        (
            Event::Scroll {
                dx: 0,
                dy: i32::MAX,
            },
            Invalid::Scroll,
        ),
    ] {
        let mut out = Vec::new();
        assert_eq!(
            ToInjector::Inject(batch(&[event])).encode_into(&mut out),
            Err(Error::Invalid(why)),
            "encode {event:?}"
        );
        let mut record = [0u8; EVENT_RECORD_BYTES];
        event.write(&mut record);
        assert_eq!(
            decode_to_injector(&inject_record(record)),
            Err(Error::Invalid(why)),
            "decode {event:?}"
        );
    }
}

#[test]
fn a_release_batch_may_not_press() {
    let presses = [
        key(0x04, true),
        Event::Button {
            button: Button::Left,
            pressed: true,
        },
        Event::Motion { dx: 1, dy: 0 },
        Event::Scroll { dx: 0, dy: 120 },
    ];
    for press in presses {
        let mut out = Vec::new();
        assert_eq!(
            ToInjector::ReleaseHeld(batch(&[key(0x04, false), press])).encode_into(&mut out),
            Err(Error::Invalid(Invalid::PressInRelease)),
            "encode {press:?}"
        );
        // The same bytes as an Inject frame, relabelled as ReleaseHeld.
        let mut frame = encode_to(&ToInjector::Inject(batch(&[key(0x04, false), press])));
        frame[1] = 0x02;
        assert_eq!(
            decode_to_injector(&frame),
            Err(Error::Invalid(Invalid::PressInRelease)),
            "decode {press:?}"
        );
    }
}

#[test]
fn cursor_points_outside_the_desktop_range_are_rejected() {
    for point in [
        Point { x: -1, y: 0 },
        Point { x: 0, y: -1 },
        Point {
            x: MAX_DESKTOP_COORD + 1,
            y: 0,
        },
        Point { x: 0, y: i32::MAX },
    ] {
        let mut out = Vec::new();
        assert_eq!(
            ToInjector::PlaceCursor(point).encode_into(&mut out),
            Err(Error::Invalid(Invalid::Point))
        );
        assert_eq!(
            FromInjector::Cursor(point).encode_into(&mut out),
            Err(Error::Invalid(Invalid::Point))
        );
        let mut frame = vec![VERSION, 0x81, 0, 0];
        frame.extend(point.x.to_le_bytes());
        frame.extend(point.y.to_le_bytes());
        assert_eq!(
            decode_from_injector(&frame),
            Err(Error::Invalid(Invalid::Point))
        );
    }
}

#[test]
fn routes_with_unknown_bits_are_rejected() {
    for bits in [0b1000, 0x80, 0xFF] {
        assert_eq!(
            decode_from_injector(&[VERSION, 0x84, 0, 0, bits]),
            Err(Error::Invalid(Invalid::Routes(bits)))
        );
    }
    assert_eq!(
        decode_from_injector(&[VERSION, 0x84, 0, 0, 0b101]),
        Ok((
            FromInjector::Routes(RouteSet {
                user_desktop: true,
                sign_in_screen: false,
                elevation_prompt: true,
            }),
            5
        ))
    );
}

#[test]
fn a_route_set_allows_only_its_own_desktops() {
    let user_only = RouteSet {
        user_desktop: true,
        ..RouteSet::default()
    };
    assert!(user_only.allows(Desktop::User, None));
    assert!(!user_only.allows(Desktop::Secure, Some(true)));
    assert!(!user_only.allows(Desktop::Secure, Some(false)));
    let secure = RouteSet {
        user_desktop: false,
        sign_in_screen: true,
        elevation_prompt: true,
    };
    assert!(!secure.allows(Desktop::User, Some(false)));
    assert!(secure.allows(Desktop::Secure, Some(true)));
    assert!(secure.allows(Desktop::Secure, Some(false)));
    assert!(!secure.allows(Desktop::Secure, None));
}

#[test]
fn unknown_desktops_are_rejected() {
    assert_eq!(
        decode_from_injector(&[VERSION, 0x82, 0, 0, 2]),
        Err(Error::Invalid(Invalid::Desktop(2)))
    );
}

#[test]
fn impossible_short_counts_are_rejected() {
    for (accepted, sent) in [(5, 5), (6, 5), (0, MAX_INPUTS_PER_BATCH + 1), (0, 0)] {
        let mut out = Vec::new();
        assert_eq!(
            FromInjector::InjectionShort { accepted, sent }.encode_into(&mut out),
            Err(Error::Invalid(Invalid::ShortCounts)),
            "{accepted}/{sent}"
        );
        let mut frame = vec![VERSION, 0x83, 0, 0];
        frame.extend(accepted.to_le_bytes());
        frame.extend(sent.to_le_bytes());
        assert_eq!(
            decode_from_injector(&frame),
            Err(Error::Invalid(Invalid::ShortCounts))
        );
    }
}

// ---- batch API ---------------------------------------------------------

#[test]
fn a_batch_refuses_more_than_its_bound() {
    let mut batch = Batch::new();
    for _ in 0..MAX_BATCH_EVENTS {
        batch.push(key(0x04, true)).expect("room");
    }
    assert_eq!(batch.push(key(0x05, true)), Err(key(0x05, true)));
    assert_eq!(batch.len(), MAX_BATCH_EVENTS);
    assert_eq!(
        Batch::from_events(&[key(0x04, true); MAX_BATCH_EVENTS + 1]),
        Err(Error::Invalid(Invalid::BatchTooLarge(MAX_BATCH_EVENTS + 1)))
    );
}

#[test]
fn batches_compare_by_their_events_only() {
    let mut grown = Batch::new();
    grown.push(key(0x04, true)).expect("room");
    grown.push(key(0x05, true)).expect("room");
    let mut other = batch(&[key(0x04, true), key(0x05, true), key(0x06, true)]);
    assert_ne!(grown, other);
    other = batch(&[key(0x04, true), key(0x05, true)]);
    assert_eq!(grown, other);
}

// ---- properties --------------------------------------------------------

fn any_button() -> impl Strategy<Value = Button> {
    prop_oneof![
        Just(Button::Left),
        Just(Button::Right),
        Just(Button::Middle),
        Just(Button::X1),
        Just(Button::X2),
    ]
}

fn any_event() -> impl Strategy<Value = Event> {
    prop_oneof![
        (MIN_KEY_USAGE..=MAX_KEY_USAGE, any::<bool>())
            .prop_map(|(usage, pressed)| Event::Key { usage, pressed }),
        (any_button(), any::<bool>())
            .prop_map(|(button, pressed)| Event::Button { button, pressed }),
        (
            -MAX_MOTION_DELTA..=MAX_MOTION_DELTA,
            -MAX_MOTION_DELTA..=MAX_MOTION_DELTA
        )
            .prop_map(|(dx, dy)| Event::Motion { dx, dy }),
        (
            -MAX_SCROLL_DELTA..=MAX_SCROLL_DELTA,
            -MAX_SCROLL_DELTA..=MAX_SCROLL_DELTA
        )
            .prop_map(|(dx, dy)| Event::Scroll { dx, dy }),
    ]
}

fn any_release() -> impl Strategy<Value = Event> {
    prop_oneof![
        (MIN_KEY_USAGE..=MAX_KEY_USAGE).prop_map(|usage| Event::Key {
            usage,
            pressed: false
        }),
        any_button().prop_map(|button| Event::Button {
            button,
            pressed: false
        }),
    ]
}

fn any_point() -> impl Strategy<Value = Point> {
    (0..=MAX_DESKTOP_COORD, 0..=MAX_DESKTOP_COORD).prop_map(|(x, y)| Point { x, y })
}

fn any_to_injector() -> impl Strategy<Value = ToInjector> {
    prop_oneof![
        prop::collection::vec(any_event(), 1..=MAX_BATCH_EVENTS)
            .prop_map(|events| ToInjector::Inject(batch(&events))),
        prop::collection::vec(any_release(), 1..=MAX_BATCH_EVENTS)
            .prop_map(|events| ToInjector::ReleaseHeld(batch(&events))),
        any_point().prop_map(ToInjector::PlaceCursor),
        Just(ToInjector::ReleaseAll),
    ]
}

fn any_from_injector() -> impl Strategy<Value = FromInjector> {
    prop_oneof![
        any_point().prop_map(FromInjector::Cursor),
        prop_oneof![Just(Desktop::User), Just(Desktop::Secure)].prop_map(FromInjector::Desktop),
        (1..=MAX_INPUTS_PER_BATCH)
            .prop_flat_map(|sent| (0..sent, Just(sent)))
            .prop_map(|(accepted, sent)| FromInjector::InjectionShort { accepted, sent }),
        (any::<bool>(), any::<bool>(), any::<bool>()).prop_map(
            |(user_desktop, sign_in_screen, elevation_prompt)| FromInjector::Routes(RouteSet {
                user_desktop,
                sign_in_screen,
                elevation_prompt,
            })
        ),
    ]
}

proptest! {
    #[test]
    fn valid_worker_messages_round_trip(message in any_to_injector()) {
        let bytes = encode_to(&message);
        prop_assert!(bytes.len() <= MAX_FRAME_BYTES);
        prop_assert_eq!(decode_to_injector(&bytes), Ok((message, bytes.len())));
    }

    #[test]
    fn valid_injector_messages_round_trip(message in any_from_injector()) {
        let bytes = encode_from(&message);
        prop_assert_eq!(decode_from_injector(&bytes), Ok((message, bytes.len())));
    }

    /// Arbitrary bytes never panic, and anything that does decode is
    /// canonical: it re-encodes to exactly the bytes it came from.
    #[test]
    fn arbitrary_bytes_decode_safely_and_canonically(
        bytes in prop::collection::vec(any::<u8>(), 0..=MAX_FRAME_BYTES + 16),
    ) {
        match decode_to_injector(&bytes) {
            Ok((message, used)) => {
                prop_assert!(used <= bytes.len() && used <= MAX_FRAME_BYTES);
                prop_assert_eq!(&encode_to(&message)[..], &bytes[..used]);
            }
            Err(Error::Incomplete { needed }) => {
                prop_assert!(needed > bytes.len() && needed <= MAX_FRAME_BYTES);
            }
            Err(Error::Invalid(_)) => {}
        }
        match decode_from_injector(&bytes) {
            Ok((message, used)) => {
                prop_assert_eq!(&encode_from(&message)[..], &bytes[..used]);
            }
            Err(Error::Incomplete { needed }) => {
                prop_assert!(needed > bytes.len() && needed <= MAX_FRAME_BYTES);
            }
            Err(Error::Invalid(_)) => {}
        }
    }

    /// Flipping any one byte of a valid frame yields an error, an
    /// incomplete frame, or another valid message — never a panic, and
    /// never a frame that decodes to something it does not re-encode to.
    #[test]
    fn single_byte_corruption_is_safe(
        message in any_to_injector(),
        at in any::<prop::sample::Index>(),
        value in any::<u8>(),
    ) {
        let mut bytes = encode_to(&message);
        let at = at.index(bytes.len());
        bytes[at] = value;
        if let Ok((decoded, used)) = decode_to_injector(&bytes) {
            prop_assert_eq!(&encode_to(&decoded)[..], &bytes[..used]);
        }
    }
}
