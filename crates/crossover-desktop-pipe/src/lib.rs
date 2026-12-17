//! The message codec for the pipe between the user worker and the SYSTEM
//! input injector ([ADR 0024](../../../docs/adr/0024-secure-desktop-input.md)).
//!
//! The injector runs as SYSTEM and reads these frames from a process with
//! less privilege, so this is a parser on a privilege boundary and is held
//! to the rules of one ([SECURITY.md](../../../docs/SECURITY.md) invariant 5):
//!
//! - **A fixed, tiny vocabulary.** Keys by HID usage, pointer buttons,
//!   relative motion, wheel, cursor placement, release — nothing else. No
//!   string, no path, no clipboard, no command. The injector can type and
//!   click; that is the whole of what a compromised worker gains through it.
//! - **Every field is bounded by a named constant** and checked on encode
//!   *and* on decode. Reserved bytes must be zero and booleans must be 0 or
//!   1, so each message has exactly one encoding and a decoded frame always
//!   re-encodes to the same bytes.
//! - **Lengths are validated before anything is sized from them.** The
//!   header's record count is checked against [`MAX_BATCH_EVENTS`] before
//!   the body is read, and a batch is a fixed-capacity array, so decoding
//!   never allocates — and the injector's hot path never allocates either.
//! - **Malformed input never panics.** It is an [`Error`]; the injector's
//!   answer to one is to close the pipe and release everything (fail
//!   closed, ADR 0024).
//! - **The two directions do not share message kinds.** A frame the worker
//!   may send is a [`ToInjector`]; one the injector may send is a
//!   [`FromInjector`]. Each decoder rejects the other direction's kinds, so
//!   neither end can be made to act on a message meant for the other.
//!
//! # Frame layout
//!
//! Every frame is a 4-byte header and a body whose length the header fixes:
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 1 | [`VERSION`] |
//! | 1 | 1 | kind |
//! | 2 | 2 | record count, little-endian — non-zero for a batch, zero otherwise |
//! | 4 | … | body: `count` × [`EVENT_RECORD_BYTES`] for a batch, else the kind's fixed size |
//!
//! A batch is the unit `SendInput` receives in one call, which Windows
//! does not interleave with other input. Carrying the worker's batch
//! intact keeps that guarantee across the pipe: a modifier and the key it
//! guards, or a press and the motion that follows it, still land together.
//!
//! An event record is a 1-byte tag and 8 bytes:
//!
//! | Tag | Event | Bytes 1..9 |
//! |---|---|---|
//! | 1 | key | usage `u16`, pressed `u8`, 5 reserved |
//! | 2 | button | button `u8`, pressed `u8`, 6 reserved |
//! | 3 | motion | dx `i32`, dy `i32` |
//! | 4 | scroll | dx `i32`, dy `i32` |
//!
//! All integers are little-endian.

use std::fmt;

pub mod held;
pub use held::Held;

/// The codec version carried in every frame. Both binaries ship together
/// (ADR 0024), so a mismatch means a broken install; it is rejected rather
/// than interpreted.
pub const VERSION: u8 = 1;

/// Bytes in a frame header.
pub const HEADER_BYTES: usize = 4;

/// Bytes in one event record of a batch.
pub const EVENT_RECORD_BYTES: usize = 9;

/// The most events one batch may carry. Equal to the network's own batch
/// bound (`crossover_protocol::input::MAX_INPUT_BATCH_EVENTS`), so the
/// worker forwards a peer's batch as one injector batch and never has to
/// split what `SendInput` should receive together. Restated rather than
/// imported: this crate depends on nothing.
pub const MAX_BATCH_EVENTS: usize = 256;

/// The largest frame either direction can produce: a full batch.
pub const MAX_FRAME_BYTES: usize = HEADER_BYTES + MAX_BATCH_EVENTS * EVENT_RECORD_BYTES;

/// The largest magnitude of one relative motion delta, in device units.
/// Far beyond any real event — a 65 536-unit jump crosses every desktop a
/// machine can have — and small enough that the injector's arithmetic on
/// it cannot overflow.
pub const MAX_MOTION_DELTA: i32 = 65_536;

/// The largest magnitude of one wheel delta, in 120-per-detent units
/// (`crossover_platform::SCROLL_UNITS_PER_DETENT`): 546 detents.
pub const MAX_SCROLL_DELTA: i32 = 65_536;

/// The largest cursor coordinate, in pixels from the virtual desktop's
/// top-left (`crossover_platform::CursorPoint`). Coordinates are never
/// negative there. Past every real desktop; the worker still validates a
/// reported position against its current display bounds, as it does any
/// input.
pub const MAX_DESKTOP_COORD: i32 = 65_535;

/// The lowest USB HID keyboard/keypad usage (Usage Page 0x07) the pipe
/// accepts: `Keyboard a and A`. Usages 0x00–0x03 are error codes, not keys.
pub const MIN_KEY_USAGE: u16 = 0x04;

/// The highest USB HID keyboard/keypad usage the pipe accepts: `Right GUI`.
/// Above it the page is reserved, and the Windows mapping table (ADR 0008)
/// covers exactly [`MIN_KEY_USAGE`]..=this.
pub const MAX_KEY_USAGE: u16 = 0xE7;

/// The most `INPUT`s the injector can hand `SendInput` for one batch: every
/// event, plus the Start-menu mask key's press and release that a release
/// batch may add (ADR 0007). Bounds [`FromInjector::InjectionShort`].
pub const MAX_INPUTS_PER_BATCH: u16 = 258;

// Message kinds. Worker → injector in 0x01..=0x7F, injector → worker in
// 0x81..=0xFF, so a frame sent the wrong way is an unknown kind.
const KIND_INJECT: u8 = 0x01;
const KIND_RELEASE_HELD: u8 = 0x02;
const KIND_PLACE_CURSOR: u8 = 0x03;
const KIND_RELEASE_ALL: u8 = 0x04;
const KIND_CURSOR: u8 = 0x81;
const KIND_DESKTOP: u8 = 0x82;
const KIND_INJECTION_SHORT: u8 = 0x83;
const KIND_ROUTES: u8 = 0x84;

const TAG_KEY: u8 = 1;
const TAG_BUTTON: u8 = 2;
const TAG_MOTION: u8 = 3;
const TAG_SCROLL: u8 = 4;

const POINT_BODY_BYTES: usize = 8;
const DESKTOP_BODY_BYTES: usize = 1;
const SHORT_BODY_BYTES: usize = 4;
const ROUTES_BODY_BYTES: usize = 1;

const ROUTE_USER_DESKTOP: u8 = 1 << 0;
const ROUTE_SIGN_IN_SCREEN: u8 = 1 << 1;
const ROUTE_ELEVATION_PROMPT: u8 = 1 << 2;
const ROUTE_BITS: u8 = ROUTE_USER_DESKTOP | ROUTE_SIGN_IN_SCREEN | ROUTE_ELEVATION_PROMPT;

/// A pointer button. The pipe's own enum, not `crossover_platform`'s, so
/// this crate depends on nothing; the worker and the injector convert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Button {
    /// Primary button.
    Left,
    /// Secondary button.
    Right,
    /// Wheel button.
    Middle,
    /// First extended button.
    X1,
    /// Second extended button.
    X2,
}

impl Button {
    fn to_byte(self) -> u8 {
        match self {
            Self::Left => 0,
            Self::Right => 1,
            Self::Middle => 2,
            Self::X1 => 3,
            Self::X2 => 4,
        }
    }

    fn from_byte(byte: u8) -> Result<Self, Error> {
        Ok(match byte {
            0 => Self::Left,
            1 => Self::Right,
            2 => Self::Middle,
            3 => Self::X1,
            4 => Self::X2,
            other => return Err(Error::Invalid(Invalid::Button(other))),
        })
    }
}

/// One input event, as the injector will hand it to `SendInput`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Event {
    /// A key transition, by USB HID keyboard usage
    /// ([`MIN_KEY_USAGE`]..=[`MAX_KEY_USAGE`]).
    Key {
        /// HID usage (Usage Page 0x07).
        usage: u16,
        /// True for press, false for release.
        pressed: bool,
    },
    /// A pointer button transition.
    Button {
        /// Which button.
        button: Button,
        /// True for press, false for release.
        pressed: bool,
    },
    /// Relative pointer motion, each delta within [`MAX_MOTION_DELTA`].
    Motion {
        /// Rightward delta.
        dx: i32,
        /// Downward delta.
        dy: i32,
    },
    /// Wheel movement, each delta within [`MAX_SCROLL_DELTA`].
    Scroll {
        /// Horizontal (positive: right).
        dx: i32,
        /// Vertical (positive: away from the user).
        dy: i32,
    },
}

impl Event {
    /// Whether this event is a release — what a [`ToInjector::ReleaseHeld`]
    /// batch may contain.
    #[must_use]
    pub fn is_release(&self) -> bool {
        matches!(
            self,
            Self::Key { pressed: false, .. } | Self::Button { pressed: false, .. }
        )
    }

    fn validate(&self) -> Result<(), Error> {
        match *self {
            Self::Key { usage, .. } => {
                if !(MIN_KEY_USAGE..=MAX_KEY_USAGE).contains(&usage) {
                    return Err(Error::Invalid(Invalid::KeyUsage(usage)));
                }
            }
            Self::Button { .. } => {}
            Self::Motion { dx, dy } => {
                if !within(dx, MAX_MOTION_DELTA) || !within(dy, MAX_MOTION_DELTA) {
                    return Err(Error::Invalid(Invalid::Motion));
                }
            }
            Self::Scroll { dx, dy } => {
                if !within(dx, MAX_SCROLL_DELTA) || !within(dy, MAX_SCROLL_DELTA) {
                    return Err(Error::Invalid(Invalid::Scroll));
                }
            }
        }
        Ok(())
    }

    fn write(&self, out: &mut [u8]) {
        out[..EVENT_RECORD_BYTES].fill(0);
        match *self {
            Self::Key { usage, pressed } => {
                out[0] = TAG_KEY;
                out[1..3].copy_from_slice(&usage.to_le_bytes());
                out[3] = u8::from(pressed);
            }
            Self::Button { button, pressed } => {
                out[0] = TAG_BUTTON;
                out[1] = button.to_byte();
                out[2] = u8::from(pressed);
            }
            Self::Motion { dx, dy } => {
                out[0] = TAG_MOTION;
                out[1..5].copy_from_slice(&dx.to_le_bytes());
                out[5..9].copy_from_slice(&dy.to_le_bytes());
            }
            Self::Scroll { dx, dy } => {
                out[0] = TAG_SCROLL;
                out[1..5].copy_from_slice(&dx.to_le_bytes());
                out[5..9].copy_from_slice(&dy.to_le_bytes());
            }
        }
    }

    fn read(record: &[u8; EVENT_RECORD_BYTES]) -> Result<Self, Error> {
        let event = match record[0] {
            TAG_KEY => {
                reserved_zero(&record[4..])?;
                Self::Key {
                    usage: u16::from_le_bytes([record[1], record[2]]),
                    pressed: flag(record[3])?,
                }
            }
            TAG_BUTTON => {
                reserved_zero(&record[3..])?;
                Self::Button {
                    button: Button::from_byte(record[1])?,
                    pressed: flag(record[2])?,
                }
            }
            TAG_MOTION => Self::Motion {
                dx: i32_at(record, 1),
                dy: i32_at(record, 5),
            },
            TAG_SCROLL => Self::Scroll {
                dx: i32_at(record, 1),
                dy: i32_at(record, 5),
            },
            other => return Err(Error::Invalid(Invalid::EventTag(other))),
        };
        event.validate()?;
        Ok(event)
    }
}

/// An ordered, non-empty run of at most [`MAX_BATCH_EVENTS`] events —
/// what the injector hands `SendInput` in one call.
///
/// Fixed capacity, so building or decoding one never allocates. Only
/// constructible through [`Batch::new`] and [`Batch::push`], which keep it
/// within bounds; emptiness is checked when it is encoded or decoded.
#[derive(Clone, Copy)]
pub struct Batch {
    len: usize,
    events: [Event; MAX_BATCH_EVENTS],
}

/// Filler for unused batch slots; never observable through the API.
const EMPTY_SLOT: Event = Event::Motion { dx: 0, dy: 0 };

impl Batch {
    /// An empty batch.
    #[must_use]
    pub fn new() -> Self {
        Self {
            len: 0,
            events: [EMPTY_SLOT; MAX_BATCH_EVENTS],
        }
    }

    /// A batch of `events`, or [`Error::Invalid`] if there are none or more
    /// than [`MAX_BATCH_EVENTS`]. The events themselves are validated when
    /// the batch is encoded.
    ///
    /// # Errors
    ///
    /// [`Invalid::EmptyBatch`] or [`Invalid::BatchTooLarge`].
    pub fn from_events(events: &[Event]) -> Result<Self, Error> {
        if events.is_empty() {
            return Err(Error::Invalid(Invalid::EmptyBatch));
        }
        if events.len() > MAX_BATCH_EVENTS {
            return Err(Error::Invalid(Invalid::BatchTooLarge(events.len())));
        }
        let mut batch = Self::new();
        batch.events[..events.len()].copy_from_slice(events);
        batch.len = events.len();
        Ok(batch)
    }

    /// Append `event`; returns it back if the batch is full.
    ///
    /// # Errors
    ///
    /// The event itself, when the batch already holds [`MAX_BATCH_EVENTS`].
    pub fn push(&mut self, event: Event) -> Result<(), Event> {
        if self.len == MAX_BATCH_EVENTS {
            return Err(event);
        }
        self.events[self.len] = event;
        self.len += 1;
        Ok(())
    }

    /// The events, in order.
    #[must_use]
    pub fn events(&self) -> &[Event] {
        &self.events[..self.len]
    }

    /// How many events.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the batch holds no events (never true of a decoded one).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Default for Batch {
    fn default() -> Self {
        Self::new()
    }
}

impl PartialEq for Batch {
    fn eq(&self, other: &Self) -> bool {
        self.events() == other.events()
    }
}

impl Eq for Batch {}

impl fmt::Debug for Batch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.events()).finish()
    }
}

/// A cursor position in pixels from the virtual desktop's top-left, each
/// coordinate in `0..=`[`MAX_DESKTOP_COORD`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Point {
    /// Rightward pixels.
    pub x: i32,
    /// Downward pixels.
    pub y: i32,
}

impl Point {
    fn validate(self) -> Result<(), Error> {
        if (0..=MAX_DESKTOP_COORD).contains(&self.x) && (0..=MAX_DESKTOP_COORD).contains(&self.y) {
            Ok(())
        } else {
            Err(Error::Invalid(Invalid::Point))
        }
    }

    fn write(self, out: &mut [u8]) {
        out[..4].copy_from_slice(&self.x.to_le_bytes());
        out[4..8].copy_from_slice(&self.y.to_le_bytes());
    }

    fn read(body: &[u8]) -> Result<Self, Error> {
        let point = Self {
            x: i32::from_le_bytes([body[0], body[1], body[2], body[3]]),
            y: i32::from_le_bytes([body[4], body[5], body[6], body[7]]),
        };
        point.validate()?;
        Ok(point)
    }
}

/// Which desktop has input on the injector's machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Desktop {
    /// The signed-in user's desktop (`winsta0\Default`).
    User,
    /// The secure desktop (`winsta0\Winlogon`): the lock or sign-in
    /// screen, or a UAC prompt. Which of those it is comes from session
    /// state, not from the injector (ADR 0024).
    Secure,
}

/// The routes the injector will inject on, as the service launched it.
///
/// Only the injector knows them: the service decides them from the machine
/// switches and passes them on its command line. The injector refuses input
/// for any other route, so the worker learns them to inject locally where
/// the injector would refuse (ADR 0024).
// One flag per independent route, as for the machine switches.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct RouteSet {
    /// Input on the user's own desktop.
    pub user_desktop: bool,
    /// The sign-in screen of a locked session.
    pub sign_in_screen: bool,
    /// An elevation prompt in an unlocked session.
    pub elevation_prompt: bool,
}

impl RouteSet {
    /// Whether the injector injects on `desktop` now. `locked` tells the
    /// sign-in screen (locked) from an elevation prompt (unlocked) on the
    /// secure desktop; `None`, unknown, allows neither.
    #[must_use]
    pub const fn allows(&self, desktop: Desktop, locked: Option<bool>) -> bool {
        match (desktop, locked) {
            (Desktop::User, _) => self.user_desktop,
            (Desktop::Secure, Some(true)) => self.sign_in_screen,
            (Desktop::Secure, Some(false)) => self.elevation_prompt,
            (Desktop::Secure, None) => false,
        }
    }

    const fn to_bits(self) -> u8 {
        let mut bits = 0;
        if self.user_desktop {
            bits |= ROUTE_USER_DESKTOP;
        }
        if self.sign_in_screen {
            bits |= ROUTE_SIGN_IN_SCREEN;
        }
        if self.elevation_prompt {
            bits |= ROUTE_ELEVATION_PROMPT;
        }
        bits
    }

    const fn from_bits(bits: u8) -> Result<Self, Error> {
        if bits & !ROUTE_BITS != 0 {
            return Err(Error::Invalid(Invalid::Routes(bits)));
        }
        Ok(Self {
            user_desktop: bits & ROUTE_USER_DESKTOP != 0,
            sign_in_screen: bits & ROUTE_SIGN_IN_SCREEN != 0,
            elevation_prompt: bits & ROUTE_ELEVATION_PROMPT != 0,
        })
    }
}

/// A message from the worker to the injector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToInjector {
    /// Inject these events, in order, in one `SendInput` call.
    Inject(Batch),
    /// Release these held keys and buttons, in order, in one call — the
    /// worker's synthesized releases ending control. Only releases are
    /// allowed. Unlike [`ToInjector::Inject`], the injector applies the
    /// Start-menu mask before a Windows-key release here (ADR 0007), as the
    /// worker's own release path does.
    ReleaseHeld(Batch),
    /// Put the cursor at this position (the entry point after a crossing).
    PlaceCursor(Point),
    /// Release everything the injector has pressed and still holds. The
    /// fail-safe: the injector does the same on its own when the pipe
    /// closes, the desktop switches, or a frame fails to decode.
    ReleaseAll,
}

/// A message from the injector to the worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FromInjector {
    /// Where the cursor is now. The worker's edge detector uses this while
    /// the secure desktop has input, where it cannot read the cursor itself.
    Cursor(Point),
    /// The input desktop changed. Both sides release everything at this
    /// edge (ADR 0024).
    Desktop(Desktop),
    /// `SendInput` accepted fewer `INPUT`s than it was given for one batch
    /// — the same condition the worker reports as an injection failure
    /// when it injects itself. `accepted < sent <= `[`MAX_INPUTS_PER_BATCH`].
    InjectionShort {
        /// `INPUT`s accepted.
        accepted: u16,
        /// `INPUT`s handed to `SendInput`.
        sent: u16,
    },
    /// The routes this injector serves. Sent once, first, on every
    /// connection, so the worker knows where its input will be refused.
    Routes(RouteSet),
}

/// Why a frame could not be decoded or encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The buffer holds the start of a valid frame but not all of it;
    /// `needed` is the whole frame's length, never more than
    /// [`MAX_FRAME_BYTES`]. Only [`decode_to_injector`] and
    /// [`decode_from_injector`] return this, so a byte-stream reader can
    /// wait for more; for a message-mode pipe it is as fatal as any other
    /// error.
    Incomplete {
        /// Bytes the complete frame occupies.
        needed: usize,
    },
    /// The frame is malformed. The receiver closes the pipe.
    Invalid(Invalid),
}

/// What made a frame malformed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invalid {
    /// The version byte was not [`VERSION`].
    Version(u8),
    /// A kind this direction does not accept.
    Kind(u8),
    /// A record count where the kind allows none, or a batch with none.
    EmptyBatch,
    /// More events than [`MAX_BATCH_EVENTS`].
    BatchTooLarge(usize),
    /// A non-batch kind with a non-zero record count.
    UnexpectedCount(u16),
    /// An unknown event tag.
    EventTag(u8),
    /// A key usage outside [`MIN_KEY_USAGE`]..=[`MAX_KEY_USAGE`].
    KeyUsage(u16),
    /// An unknown button.
    Button(u8),
    /// A boolean byte that was neither 0 nor 1.
    Flag(u8),
    /// A reserved byte that was not zero.
    Reserved,
    /// A motion delta beyond [`MAX_MOTION_DELTA`].
    Motion,
    /// A scroll delta beyond [`MAX_SCROLL_DELTA`].
    Scroll,
    /// A coordinate outside `0..=`[`MAX_DESKTOP_COORD`].
    Point,
    /// A press in a [`ToInjector::ReleaseHeld`] batch.
    PressInRelease,
    /// An unknown desktop.
    Desktop(u8),
    /// An [`FromInjector::InjectionShort`] whose counts are impossible.
    ShortCounts,
    /// A [`FromInjector::Routes`] with a bit no route uses.
    Routes(u8),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete { needed } => write!(f, "incomplete frame: {needed} bytes needed"),
            Self::Invalid(why) => write!(f, "invalid desktop-pipe frame: {why:?}"),
        }
    }
}

impl std::error::Error for Error {}

impl ToInjector {
    /// Encode into `out`, replacing its contents; returns the frame length.
    /// Reuses `out`'s capacity, so a caller that keeps one buffer allocates
    /// only on first use.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if the message breaks any bound — the same checks
    /// the decoder applies, so nothing the worker sends can be refused for
    /// a reason it could have caught itself.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<usize, Error> {
        match self {
            Self::Inject(batch) => encode_batch(KIND_INJECT, batch, false, out),
            Self::ReleaseHeld(batch) => encode_batch(KIND_RELEASE_HELD, batch, true, out),
            Self::PlaceCursor(point) => {
                point.validate()?;
                let body = start_frame(out, KIND_PLACE_CURSOR, 0, POINT_BODY_BYTES);
                point.write(body);
                Ok(out.len())
            }
            Self::ReleaseAll => {
                start_frame(out, KIND_RELEASE_ALL, 0, 0);
                Ok(out.len())
            }
        }
    }
}

impl FromInjector {
    /// Encode into `out`, replacing its contents; returns the frame length.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if the message breaks any bound.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<usize, Error> {
        match *self {
            Self::Cursor(point) => {
                point.validate()?;
                let body = start_frame(out, KIND_CURSOR, 0, POINT_BODY_BYTES);
                point.write(body);
            }
            Self::Desktop(desktop) => {
                let body = start_frame(out, KIND_DESKTOP, 0, DESKTOP_BODY_BYTES);
                body[0] = match desktop {
                    Desktop::User => 0,
                    Desktop::Secure => 1,
                };
            }
            Self::InjectionShort { accepted, sent } => {
                validate_short(accepted, sent)?;
                let body = start_frame(out, KIND_INJECTION_SHORT, 0, SHORT_BODY_BYTES);
                body[..2].copy_from_slice(&accepted.to_le_bytes());
                body[2..4].copy_from_slice(&sent.to_le_bytes());
            }
            Self::Routes(routes) => {
                let body = start_frame(out, KIND_ROUTES, 0, ROUTES_BODY_BYTES);
                body[0] = routes.to_bits();
            }
        }
        Ok(out.len())
    }
}

/// Decode one worker → injector frame from the front of `buf`; returns the
/// message and the bytes it occupied.
///
/// # Errors
///
/// [`Error::Incomplete`] if `buf` holds only part of a frame whose header
/// is valid; [`Error::Invalid`] for anything malformed, including a kind
/// only the injector may send.
pub fn decode_to_injector(buf: &[u8]) -> Result<(ToInjector, usize), Error> {
    let (kind, count) = header(buf)?;
    let body_len = match kind {
        KIND_INJECT | KIND_RELEASE_HELD => batch_body_len(count)?,
        KIND_PLACE_CURSOR => fixed_body_len(count, POINT_BODY_BYTES)?,
        KIND_RELEASE_ALL => fixed_body_len(count, 0)?,
        other => return Err(Error::Invalid(Invalid::Kind(other))),
    };
    let body = body(buf, body_len)?;
    let message = match kind {
        KIND_INJECT => ToInjector::Inject(read_batch(body, false)?),
        KIND_RELEASE_HELD => ToInjector::ReleaseHeld(read_batch(body, true)?),
        KIND_PLACE_CURSOR => ToInjector::PlaceCursor(Point::read(body)?),
        _ => ToInjector::ReleaseAll,
    };
    Ok((message, HEADER_BYTES + body_len))
}

/// Decode one injector → worker frame from the front of `buf`; returns the
/// message and the bytes it occupied.
///
/// # Errors
///
/// As [`decode_to_injector`], including a kind only the worker may send.
pub fn decode_from_injector(buf: &[u8]) -> Result<(FromInjector, usize), Error> {
    let (kind, count) = header(buf)?;
    let body_len = match kind {
        KIND_CURSOR => fixed_body_len(count, POINT_BODY_BYTES)?,
        KIND_DESKTOP => fixed_body_len(count, DESKTOP_BODY_BYTES)?,
        KIND_INJECTION_SHORT => fixed_body_len(count, SHORT_BODY_BYTES)?,
        KIND_ROUTES => fixed_body_len(count, ROUTES_BODY_BYTES)?,
        other => return Err(Error::Invalid(Invalid::Kind(other))),
    };
    let body = body(buf, body_len)?;
    let message = match kind {
        KIND_CURSOR => FromInjector::Cursor(Point::read(body)?),
        KIND_DESKTOP => FromInjector::Desktop(match body[0] {
            0 => Desktop::User,
            1 => Desktop::Secure,
            other => return Err(Error::Invalid(Invalid::Desktop(other))),
        }),
        KIND_ROUTES => FromInjector::Routes(RouteSet::from_bits(body[0])?),
        _ => {
            let accepted = u16::from_le_bytes([body[0], body[1]]);
            let sent = u16::from_le_bytes([body[2], body[3]]);
            validate_short(accepted, sent)?;
            FromInjector::InjectionShort { accepted, sent }
        }
    };
    Ok((message, HEADER_BYTES + body_len))
}

/// Read and check the header: version, then the kind and count unread.
fn header(buf: &[u8]) -> Result<(u8, u16), Error> {
    if buf.len() < HEADER_BYTES {
        // Not even a header yet. The smallest frame is a bare header, and
        // asking for exactly that much keeps a byte-stream reader honest.
        if let Some(&version) = buf.first() {
            check_version(version)?;
        }
        return Err(Error::Incomplete {
            needed: HEADER_BYTES,
        });
    }
    check_version(buf[0])?;
    Ok((buf[1], u16::from_le_bytes([buf[2], buf[3]])))
}

fn check_version(version: u8) -> Result<(), Error> {
    if version == VERSION {
        Ok(())
    } else {
        Err(Error::Invalid(Invalid::Version(version)))
    }
}

/// The body length a batch kind's count implies — checked against the bound
/// before it is used for anything.
fn batch_body_len(count: u16) -> Result<usize, Error> {
    let count = usize::from(count);
    if count == 0 {
        return Err(Error::Invalid(Invalid::EmptyBatch));
    }
    if count > MAX_BATCH_EVENTS {
        return Err(Error::Invalid(Invalid::BatchTooLarge(count)));
    }
    Ok(count * EVENT_RECORD_BYTES)
}

fn fixed_body_len(count: u16, len: usize) -> Result<usize, Error> {
    if count == 0 {
        Ok(len)
    } else {
        Err(Error::Invalid(Invalid::UnexpectedCount(count)))
    }
}

/// The body that follows the header, if all of it has arrived.
fn body(buf: &[u8], body_len: usize) -> Result<&[u8], Error> {
    let needed = HEADER_BYTES + body_len;
    buf.get(HEADER_BYTES..needed)
        .ok_or(Error::Incomplete { needed })
}

fn read_batch(body: &[u8], releases_only: bool) -> Result<Batch, Error> {
    let mut batch = Batch::new();
    for chunk in body.chunks_exact(EVENT_RECORD_BYTES) {
        let mut record = [0u8; EVENT_RECORD_BYTES];
        record.copy_from_slice(chunk);
        let event = Event::read(&record)?;
        if releases_only && !event.is_release() {
            return Err(Error::Invalid(Invalid::PressInRelease));
        }
        // The count was bounded before the body was sliced, so this cannot
        // overflow; the error arm keeps that a checked fact, not a panic.
        batch
            .push(event)
            .map_err(|_| Error::Invalid(Invalid::BatchTooLarge(MAX_BATCH_EVENTS + 1)))?;
    }
    Ok(batch)
}

fn encode_batch(
    kind: u8,
    batch: &Batch,
    releases_only: bool,
    out: &mut Vec<u8>,
) -> Result<usize, Error> {
    let count = batch_count(batch)?;
    for event in batch.events() {
        event.validate()?;
        if releases_only && !event.is_release() {
            return Err(Error::Invalid(Invalid::PressInRelease));
        }
    }
    let body = start_frame(out, kind, count, batch.len() * EVENT_RECORD_BYTES);
    for (event, record) in batch
        .events()
        .iter()
        .zip(body.chunks_exact_mut(EVENT_RECORD_BYTES))
    {
        event.write(record);
    }
    Ok(out.len())
}

fn batch_count(batch: &Batch) -> Result<u16, Error> {
    if batch.is_empty() {
        return Err(Error::Invalid(Invalid::EmptyBatch));
    }
    // A Batch never exceeds MAX_BATCH_EVENTS (256), which fits a u16.
    u16::try_from(batch.len()).map_err(|_| Error::Invalid(Invalid::BatchTooLarge(batch.len())))
}

/// Write a header for `kind`/`count` into `out` (cleared first) followed by
/// `body_len` zero bytes, and return the body to fill in.
fn start_frame(out: &mut Vec<u8>, kind: u8, count: u16, body_len: usize) -> &mut [u8] {
    out.clear();
    out.push(VERSION);
    out.push(kind);
    out.extend_from_slice(&count.to_le_bytes());
    out.resize(HEADER_BYTES + body_len, 0);
    &mut out[HEADER_BYTES..]
}

fn validate_short(accepted: u16, sent: u16) -> Result<(), Error> {
    if accepted < sent && sent <= MAX_INPUTS_PER_BATCH {
        Ok(())
    } else {
        Err(Error::Invalid(Invalid::ShortCounts))
    }
}

fn within(value: i32, bound: i32) -> bool {
    (-bound..=bound).contains(&value)
}

fn flag(byte: u8) -> Result<bool, Error> {
    match byte {
        0 => Ok(false),
        1 => Ok(true),
        other => Err(Error::Invalid(Invalid::Flag(other))),
    }
}

fn reserved_zero(bytes: &[u8]) -> Result<(), Error> {
    if bytes.iter().all(|&b| b == 0) {
        Ok(())
    } else {
        Err(Error::Invalid(Invalid::Reserved))
    }
}

fn i32_at(record: &[u8; EVENT_RECORD_BYTES], at: usize) -> i32 {
    i32::from_le_bytes([record[at], record[at + 1], record[at + 2], record[at + 3]])
}

#[cfg(test)]
mod tests;
