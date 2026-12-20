//! The control-transfer state machine (docs/ARCHITECTURE.md §5.1;
//! FR-4.x, FR-5.1, FR-5.3).
//!
//! Pure: no I/O, no clocks, no channels. Events go in, actions come out,
//! and every transition is a deterministic function of (state, event) —
//! which is what makes the stuck-button invariant *provable* here rather
//! than hoped-for in integration (docs/TESTING.md §1).
//!
//! One engine instance serves both roles at once, and — this is the
//! point of the design — it is **session-aware**. Authentication is not
//! authorization: a peer authenticated by TLS is entitled to inject only
//! while it holds a *grant*, and a grant is authority for the one
//! session it was negotiated on and no other (FR-2.3, FR-5.1). So every
//! event carries the session it belongs to, and every authorization
//! decision is checked against the identity of the session that holds
//! the grant — complete mediation on the principal. A second trusted
//! peer cannot ride the first peer's grant.
//!
//! - **Controller** (this machine drives a peer): negotiates the grant
//!   (request → acknowledge → switch, FR-5.3), captures only *after* the
//!   peer says yes, coalesces and sequences outbound batches to that
//!   session, and tracks what it believes is held down on the peer
//!   (FR-4.3). At most one peer is controlled at a time — the single
//!   local mouse can drive only one destination.
//! - **Controlled** (a peer drives this machine): grants or denies
//!   requests deterministically, injects granted input from the *one*
//!   session that holds the grant, tracks what it has applied, and
//!   releases all of it on hand-back, revocation, or disconnect (FR-4.4)
//!   — the destination executes its *own* belief, never a list the
//!   departed peer might have gotten wrong. At most one peer controls
//!   this machine at a time — the single local desktop.
//!
//! Fail-closed rules (FR-2.3): an `InputBatch` from a session that holds
//! no grant, or with a non-increasing sequence, terminates that session.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use crossover_protocol::hello::MessageType;
use crossover_protocol::input::MAX_INPUT_BATCH_EVENTS;
use crossover_protocol::{
    ControlRelease, ControlRequest, ControlResponse, ControlVerdict, DenyReason, EntryPoint,
    InputBatch, ProtocolError, ReleaseAllInput, WireButton, WireInputEvent,
};
use uuid::Uuid;

use crate::edge_driver::DetectedCrossing;
use crate::input::{InputEvent, InputState, KeyEvent, PointerButton, PointerEvent, coalesce_input};

/// Tuning for the negotiation.
#[derive(Debug, Clone)]
pub struct ControlConfig {
    /// How long a request may wait for its response before the requester
    /// reverts to local control. Bounded like everything else (NFR-1).
    pub request_timeout: Duration,
}

impl Default for ControlConfig {
    fn default() -> Self {
        Self {
            request_timeout: Duration::from_secs(3),
        }
    }
}

/// This machine's control of a peer — the outbound axis. A singleton
/// (the local mouse drives one destination), but it remembers *which*
/// session it targets so responses, batches, and releases go to the
/// right peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outbound {
    /// Input acts locally.
    Local,
    /// A request is in flight to `session`; nothing is captured yet.
    Requesting {
        /// The session the request went to.
        session: Uuid,
        /// The id awaiting its response.
        request_id: u64,
    },
    /// `session` granted control: local input is captured and forwarded
    /// to it.
    Remote {
        /// The session being controlled.
        session: Uuid,
    },
}

/// A peer's control of this machine — the inbound axis. Present only
/// while a grant is held, and it names the one session that holds it, so
/// input from any other session is unauthorized.
#[derive(Debug)]
struct Controlled {
    /// The session that holds the grant.
    session: Uuid,
    /// Last sequence applied from that session (rejects regressions).
    applied_sequence: u64,
    /// What this machine has applied for that peer (FR-4.3, FR-4.4).
    applied_state: InputState,
    /// Whether this grant has already reported input dropped for a kind
    /// the peer is not granted — once per grant, never per event.
    filter_noticed: bool,
}

/// What a peer may do to this machine's input (ADR 0021): the `keyboard`
/// and `mouse` flags on this machine's record of that peer, and the two
/// secure-desktop grants (ADR 0024).
///
/// Supplied per session by the application, which holds the trust store;
/// absent means none, so a session nobody has said anything about cannot
/// drive this machine.
// Four named grants mirror the trust store's per-peer flags one for one;
// a bitmask would hide which grant a check reads.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InputGrant {
    /// The peer may inject keystrokes here.
    pub keyboard: bool,
    /// The peer may move and click the pointer here.
    pub mouse: bool,
    /// The peer may drive this machine's lock and sign-in screen (ADR
    /// 0024). Gates *which desktop* input may reach, not which kinds:
    /// `keyboard`/`mouse` still apply on top, so [`Self::permits`] does not
    /// read it. Effective only if the `sign-in-screen` machine switch is
    /// also on.
    pub sign_in_screen: bool,
    /// The peer may drive UAC elevation prompts here (ADR 0024). A desktop
    /// gate like `sign_in_screen`; effective only with the
    /// `elevation-prompt` machine switch on.
    pub elevation_prompt: bool,
}

impl InputGrant {
    /// Both kinds — what pairing grants. Neither secure-desktop grant:
    /// pairing does not confer them (docs/SECURITY.md invariant 8).
    pub const FULL: Self = Self {
        keyboard: true,
        mouse: true,
        sign_in_screen: false,
        elevation_prompt: false,
    };

    /// Whether the grant permits anything at all.
    #[must_use]
    pub const fn any(self) -> bool {
        self.keyboard || self.mouse
    }

    /// Whether the grant permits `event`'s kind.
    #[must_use]
    pub const fn permits(self, event: &InputEvent) -> bool {
        match event {
            InputEvent::Key(_) => self.keyboard,
            InputEvent::Pointer(_) => self.mouse,
        }
    }
}

/// Everything that can happen to the engine. Session-scoped variants
/// carry the session they belong to.
#[derive(Debug, Clone)]
pub enum ControlEvent {
    /// The user asked to take control of a specific peer.
    UserRequestControl {
        /// The session to request control of.
        session: Uuid,
    },
    /// The user asked to end whichever control relationship exists:
    /// hand back control they hold, cancel a pending request, or revoke
    /// a peer's grant over this machine (the escape hatch).
    UserRelease,
    /// The cursor crossed a crossing span while this machine controls
    /// itself: request control of `session`, carrying where the cursor
    /// arrives on the peer so it can place its own cursor (ADR 0009, ADR
    /// 0018). The edge-driven twin of [`Self::UserRequestControl`].
    EdgeLeave {
        /// The session to request control of.
        session: Uuid,
        /// Where the crossing lands, already in the **receiver's** terms —
        /// see [`DetectedCrossing`], and `wire_entry_point` for why
        /// nothing on this path mirrors an edge.
        crossing: DetectedCrossing,
    },
    /// The cursor returned to a crossing span while a peer controls this
    /// machine: reclaim control, carrying where the cursor arrives on the
    /// controller so its cursor reappears at the matching place (ADR 0009,
    /// ADR 0018). The edge-driven twin of [`Self::UserRelease`] in its
    /// revoke role.
    EdgeReturn {
        /// Where the crossing lands — see [`Self::EdgeLeave`]'s field.
        crossing: DetectedCrossing,
    },
    /// A session reached `ESTABLISHED`.
    SessionEstablished {
        /// The session.
        session: Uuid,
    },
    /// A session ended, for any reason.
    SessionLost {
        /// The session.
        session: Uuid,
    },
    /// Locally captured input events (already suppressed locally),
    /// pointer or keyboard, destined for whichever peer this machine
    /// controls.
    Captured(Vec<InputEvent>),
    /// Capture reported unhealthy (`is_capturing` false while `REMOTE`) —
    /// the Windows watchdog detected silent hook loss (R-2).
    CaptureLost,
    /// The input desktop switched to one this machine cannot inject into —
    /// a UAC/secure-desktop or lock-screen prompt. A peer can no longer
    /// drive this machine, so any grant it holds is given up rather than
    /// left wedged pretending to be driven (feature/87). Controlled side.
    InputDesktopUnavailable,
    /// This machine's console display turned off. A peer controlling it is
    /// given up, so it stops forwarding input here (feature/195). Controlled side only: this machine's own control of a
    /// peer is untouched.
    DisplayOff,
    /// The user produced genuine local input — mouse or keyboard — on this
    /// machine while a peer controls it. The user is *here*, so give up the
    /// peer's grant and come to rest in neutral: neither machine controls the
    /// other until an edge is deliberately crossed again (ADR 0009). The
    /// machine-driven sibling of [`Self::InputDesktopUnavailable`], on the
    /// controlled side.
    LocalInputReclaim,
    /// The request timeout scheduled for a session's request came due.
    RequestTimeout {
        /// The session the request went to.
        session: Uuid,
        /// Which request the timer belonged to.
        request_id: u64,
    },
    /// A decoded control or input message from a specific session.
    ///
    /// A [`InboundControl::Request`] sent this way is judged as if this
    /// machine could inject for its peer; the driver sends requests as
    /// [`Self::PeerRequest`] instead, with the answer it asked the platform
    /// for.
    Peer {
        /// The session it arrived on.
        session: Uuid,
        /// The message.
        message: InboundControl,
    },
    /// A peer asks to control this machine, with whether this machine can
    /// inject for that peer right now. The driver asks the platform before
    /// the request reaches the engine (`InputInjector::can_inject_for`,
    /// given [`ControlEngine::secure_desktop_permit_for`]): on a secure
    /// desktop this machine does not serve for that peer — its machine
    /// switch is off for the screen up, or the peer holds no grant for it —
    /// the request is refused rather than granted and given up a moment
    /// later (feature/213, ADR 0024).
    PeerRequest {
        /// The session it arrived on.
        session: Uuid,
        /// The request.
        request: ControlRequest,
        /// Whether this machine can inject for the requesting peer now.
        injectable: bool,
    },
    /// What `session`'s peer may do to this machine's input (ADR 0021),
    /// published before the session is announced and again whenever the
    /// trust store changes.
    InputGrant {
        /// The session it applies to.
        session: Uuid,
        /// What is granted.
        grant: InputGrant,
    },
}

/// Control and input messages from a peer, decoded and validated.
#[derive(Debug, Clone)]
pub enum InboundControl {
    /// Peer asks to control this machine.
    Request(ControlRequest),
    /// Peer answered our request.
    Response(ControlResponse),
    /// Peer ended the control relationship, carrying an [`EntryPoint`]
    /// (v4, ADR 0018) when the reclaim came from a crossing (ADR 0009).
    /// Mirrors [`Self::Request`]'s shape — the full wire type travels
    /// through undecomposed, all the way to the driver that resolves it
    /// against local geometry.
    Release(Option<EntryPoint>),
    /// Input to replay here.
    Batch(InputBatch),
    /// Release everything this machine believes it has applied.
    ReleaseAll(ReleaseAllInput),
}

impl InboundControl {
    /// Decode a frame if it is control or input traffic; `Ok(None)` for
    /// other message types.
    ///
    /// # Errors
    ///
    /// [`ProtocolError`] for a control/input frame whose payload fails
    /// validation — the caller terminates the session (fail closed).
    pub fn decode(message_type: u16, payload: &[u8]) -> Result<Option<Self>, ProtocolError> {
        match MessageType::from_wire(message_type) {
            Some(MessageType::ControlRequest) => Ok(Some(Self::Request(
                ControlRequest::decode_payload(payload)?,
            ))),
            Some(MessageType::ControlResponse) => Ok(Some(Self::Response(
                ControlResponse::decode_payload(payload)?,
            ))),
            Some(MessageType::ControlRelease) => {
                let release = ControlRelease::decode_payload(payload)?;
                Ok(Some(Self::Release(release.entry)))
            }
            Some(MessageType::InputBatch) => {
                Ok(Some(Self::Batch(InputBatch::decode_payload(payload)?)))
            }
            Some(MessageType::ReleaseAllInput) => Ok(Some(Self::ReleaseAll(
                ReleaseAllInput::decode_payload(payload)?,
            ))),
            _ => Ok(None),
        }
    }
}

/// Outbound messages the engine asks the driver to send.
#[derive(Debug, PartialEq, Eq)]
pub enum OutboundControl {
    /// Ask for control.
    Request(ControlRequest),
    /// Answer a request.
    Response(ControlResponse),
    /// End the relationship. `wire_entry_point` is the one place the
    /// engine builds the `EntryPoint` a crossing carries; every other
    /// path sends a bare `ControlRelease { entry: None }` (console
    /// hand-back, cancel, capture loss, or undoing a stray grant).
    Release(ControlRelease),
    /// A batch of captured input.
    Batch(InputBatch),
    /// Tell the peer to release everything it applied for us.
    ReleaseAll(ReleaseAllInput),
}

impl OutboundControl {
    /// Encode into a frame's (type, payload).
    ///
    /// # Errors
    ///
    /// [`ProtocolError`] if encoding fails (a local fault; engine-built
    /// messages are valid by construction).
    pub fn encode(&self) -> Result<(u16, Vec<u8>), ProtocolError> {
        match self {
            Self::Request(m) => Ok((MessageType::ControlRequest.wire(), m.encode_payload()?)),
            Self::Response(m) => Ok((MessageType::ControlResponse.wire(), m.encode_payload()?)),
            Self::Release(m) => Ok((MessageType::ControlRelease.wire(), m.encode_payload()?)),
            Self::Batch(m) => Ok((MessageType::InputBatch.wire(), m.encode_payload()?)),
            Self::ReleaseAll(m) => Ok((MessageType::ReleaseAllInput.wire(), m.encode_payload()?)),
        }
    }
}

/// Why this machine's control of a peer ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlEndReason {
    /// The user handed control back.
    HandedBack,
    /// The user cancelled a pending request.
    Cancelled,
    /// The peer revoked the grant.
    Revoked,
    /// The session ended.
    Disconnected,
    /// Local capture was lost (R-2) and the transfer failed closed.
    CaptureLost,
}

/// Why a request never went out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestBlocked {
    /// The named session is not established.
    NoSession,
    /// A peer currently controls this machine; release first.
    PeerHoldsControl,
    /// Control is already held.
    AlreadyControlling,
    /// A request is already in flight.
    RequestPending,
}

/// Human-facing state changes; the application decides presentation.
/// Every failed or ended transfer surfaces here (NFR-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlNotice {
    /// A request went to a peer.
    RequestSent,
    /// A request could not be made.
    RequestBlocked(RequestBlocked),
    /// The peer denied the request.
    RequestDenied(DenyReason),
    /// The peer never answered inside the timeout.
    RequestTimedOut,
    /// This machine now controls a peer.
    ControlGained,
    /// This machine's control of a peer ended.
    ControlEnded(ControlEndReason),
    /// A peer now controls this machine.
    PeerTookControl,
    /// The controlling peer handed control of this machine back.
    PeerReleasedControl,
    /// The user revoked a peer's control of this machine.
    PeerControlRevoked,
    /// A peer's control of this machine ended with the session; its
    /// input was released locally (FR-4.4).
    PeerControlLostOnDisconnect,
    /// A peer's control ended because this machine's input desktop switched
    /// to one it cannot inject into (a UAC/secure-desktop or lock prompt);
    /// its input was released locally (feature/87).
    PeerControlLostToDesktop,
    /// A peer's control ended because this machine's console display turned
    /// off; its input was released locally (feature/195).
    PeerControlLostToDisplayOff,
    /// A peer's control of this machine ended because the user produced local
    /// input here — the machine came to rest in neutral and its input was
    /// released locally (ADR 0009).
    PeerControlReclaimedLocally,
    /// A peer asked to control this machine and holds no input grant here,
    /// so it was refused `NotPermitted` (ADR 0021).
    PeerRequestNotPermitted,
    /// A peer asked to control this machine while its input desktop was a
    /// secure one this machine does not serve for that peer — the machine
    /// switch is off for that screen, or the peer holds no grant for it —
    /// so it was refused `Busy` rather than granted and given up a moment
    /// later (feature/213, ADR 0024).
    PeerRequestRefusedToDesktop,
    /// A peer controlling this machine sent input of a kind it is not
    /// granted, which was dropped — reported once per grant (ADR 0021).
    PeerInputFiltered,
    /// A peer's control of this machine ended because its input grant was
    /// withdrawn; its input was released locally (ADR 0021).
    PeerControlNotPermitted,
}

/// What the engine asks the driver to do. Order within the returned
/// `Vec` is the required execution order.
///
/// `Eq` since ADR 0018: [`ControlAction::PlaceCursor`] used to carry a
/// floating-point fraction and now carries the wire `EntryPoint`, whose
/// position is the `u16` the peer will actually receive — so every field
/// of every action is exactly comparable, and a test asserting on one is
/// asserting on the bytes rather than on a rounding.
#[derive(Debug, PartialEq, Eq)]
pub enum ControlAction {
    /// Send this message to a specific session.
    Send {
        /// The session to send it to.
        session: Uuid,
        /// The message.
        message: OutboundControl,
    },
    /// Begin capturing (and suppressing) local pointer input.
    StartCapture,
    /// Stop capturing; local input acts locally again.
    StopCapture,
    /// Inject these events into this machine, pointer and key interleaved.
    Inject(Vec<InputEvent>),
    /// Inject these releases into this machine: every button and key the
    /// peer left held, drained because control is ending or narrowing
    /// (`ReleaseAllInput`, FR-4.4). Kept apart from [`Self::Inject`]
    /// because a synthesized release is not the controller's input, and the
    /// platform may need to keep it from reading as a gesture
    /// (`InputInjector::release_held`).
    ReleaseHeld(Vec<InputEvent>),
    /// Place this machine's cursor at the arriving entry point, as control
    /// arrives or returns here (ADR 0009, ADR 0018).
    ///
    /// The **whole wire value** travels, not a fraction extracted from it,
    /// because the driver needs all four fields to decide: the monitor id
    /// and the revision say whether this entry point can be honoured at
    /// all, and the edge says where the degraded placement goes when it
    /// cannot (docs/PROTOCOL.md §6.1). The engine deliberately does not
    /// make that decision itself — it holds no geometry, and placement
    /// failures must never reach the control state.
    PlaceCursor(EntryPoint),
    /// Arrange a [`ControlEvent::RequestTimeout`] after `delay`.
    ScheduleRequestTimeout {
        /// The session the request went to.
        session: Uuid,
        /// Which request the timer guards.
        request_id: u64,
        /// The configured wait.
        delay: Duration,
    },
    /// The session violated the protocol: terminate it (FR-2.3).
    Terminate {
        /// The offending session.
        session: Uuid,
        /// Diagnostic for logs.
        reason: String,
    },
    /// Tell the user something changed.
    Notify(ControlNotice),
}

/// The control-transfer engine. See the module docs for the two roles.
#[derive(Debug)]
pub struct ControlEngine {
    config: ControlConfig,
    /// Sessions currently established. Membership is what makes a user
    /// request valid and what a lost session is removed from.
    established: BTreeSet<Uuid>,
    /// This machine's control of a peer (the singleton outbound axis).
    outbound: Outbound,
    /// A peer's control of this machine (the singleton inbound axis).
    controlled: Option<Controlled>,
    next_request_id: u64,
    /// Last sequence sent while controlling (reset per grant).
    send_sequence: u64,
    /// What this machine believes is held down on the controlled peer
    /// (FR-4.3). Meaningful only while `outbound` is `Remote`.
    sent_state: InputState,
    /// The session whose inbound grant this machine just gave up (by
    /// revoke or edge return). Input still arriving from it is in-flight
    /// from before it saw the release — a transition race, not an attack
    /// — so it is *dropped*, not treated as a violation that terminates
    /// the session (ADR 0009). Cleared when that session re-negotiates,
    /// is lost, or a new grant is taken.
    recently_released: Option<Uuid>,
    /// What each session's peer may do to this machine's input (ADR 0021).
    /// A session absent here is granted nothing.
    input_grants: BTreeMap<Uuid, InputGrant>,
}

impl ControlEngine {
    /// A fresh engine: local control, no sessions.
    #[must_use]
    pub fn new(config: ControlConfig) -> Self {
        Self {
            config,
            established: BTreeSet::new(),
            outbound: Outbound::Local,
            controlled: None,
            next_request_id: 0,
            send_sequence: 0,
            sent_state: InputState::new(),
            recently_released: None,
            input_grants: BTreeMap::new(),
        }
    }

    /// Is this machine controlling a peer (capture should be active)?
    #[must_use]
    pub fn is_controlling(&self) -> bool {
        matches!(self.outbound, Outbound::Remote { .. })
    }

    /// Is a peer controlling this machine?
    #[must_use]
    pub fn is_controlled(&self) -> bool {
        self.controlled.is_some()
    }

    /// Which secure-desktop screens the peer controlling this machine may
    /// drive (ADR 0024): its per-peer grants while it controls, and nothing
    /// otherwise. The platform injects on the secure desktop only for what
    /// this covers.
    #[must_use]
    pub fn secure_desktop_permit(&self) -> crossover_platform::SecureDesktopPermit {
        self.controlled
            .as_ref()
            .map_or_else(Default::default, |controlled| {
                self.secure_desktop_permit_for(controlled.session)
            })
    }

    /// Which secure-desktop screens `session`'s peer would drive here if it
    /// controlled this machine: its per-peer grants (ADR 0024). The driver
    /// asks the platform whether it can inject for this before a request
    /// from that peer reaches the engine (feature/213).
    #[must_use]
    pub fn secure_desktop_permit_for(
        &self,
        session: Uuid,
    ) -> crossover_platform::SecureDesktopPermit {
        let grant = self.grant_for(session);
        crossover_platform::SecureDesktopPermit {
            sign_in_screen: grant.sign_in_screen,
            elevation_prompt: grant.elevation_prompt,
        }
    }

    /// Process one event. The returned actions must be executed in
    /// order.
    pub fn handle(&mut self, event: ControlEvent) -> Vec<ControlAction> {
        match event {
            ControlEvent::UserRequestControl { session } => self.on_request(session, None),
            ControlEvent::EdgeLeave { session, crossing } => {
                self.on_request(session, Some(&crossing))
            }
            ControlEvent::UserRelease => self.on_release(None),
            ControlEvent::EdgeReturn { crossing } => self.on_release(Some(&crossing)),
            ControlEvent::SessionEstablished { session } => {
                self.established.insert(session);
                Vec::new()
            }
            ControlEvent::SessionLost { session } => self.on_session_lost(session),
            ControlEvent::Captured(events) => self.on_captured(&events),
            ControlEvent::CaptureLost => self.on_capture_lost(),
            ControlEvent::InputDesktopUnavailable => self.on_input_desktop_unavailable(),
            ControlEvent::DisplayOff => self.on_display_off(),
            ControlEvent::LocalInputReclaim => self.on_local_input_reclaim(),
            ControlEvent::RequestTimeout {
                session,
                request_id,
            } => self.on_request_timeout(session, request_id),
            ControlEvent::Peer { session, message } => self.on_peer(session, message),
            ControlEvent::PeerRequest {
                session,
                request,
                injectable,
            } => self.on_peer_request(session, &request, injectable),
            ControlEvent::InputGrant { session, grant } => self.on_input_grant(session, grant),
        }
    }

    /// The input grant `session`'s peer holds here.
    fn grant_for(&self, session: Uuid) -> InputGrant {
        self.input_grants.get(&session).copied().unwrap_or_default()
    }

    /// A session's input grant changed (ADR 0021). If that session controls
    /// this machine, the change takes effect at once: losing both kinds
    /// gives up its grant exactly as the escape chord does, and losing one
    /// releases whatever of that kind it holds down, so nothing it can no
    /// longer touch is left pressed (FR-4.4).
    fn on_input_grant(&mut self, session: Uuid, grant: InputGrant) -> Vec<ControlAction> {
        let previous = self.input_grants.insert(session, grant).unwrap_or_default();
        if previous == grant {
            return Vec::new();
        }
        if self
            .controlled
            .as_ref()
            .is_none_or(|controlled| controlled.session != session)
        {
            return Vec::new();
        }
        if !grant.any() {
            return self.relinquish_controlled(ControlNotice::PeerControlNotPermitted);
        }
        let controlled = self.controlled.as_mut().expect("checked just above");
        let mut releases: Vec<InputEvent> = Vec::new();
        if previous.mouse && !grant.mouse {
            releases.extend(
                controlled
                    .applied_state
                    .release_all()
                    .into_iter()
                    .map(InputEvent::Pointer),
            );
        }
        if previous.keyboard && !grant.keyboard {
            releases.extend(
                controlled
                    .applied_state
                    .release_all_keys()
                    .into_iter()
                    .map(InputEvent::Key),
            );
        }
        if releases.is_empty() {
            Vec::new()
        } else {
            vec![ControlAction::ReleaseHeld(releases)]
        }
    }

    /// Request control of `session`, whether triggered by the console
    /// (`entry` is `None`) or by an edge crossing (`entry` carries where
    /// the cursor arrives on the peer, for it to place its cursor).
    fn on_request(
        &mut self,
        session: Uuid,
        entry: Option<&DetectedCrossing>,
    ) -> Vec<ControlAction> {
        let blocked = if !self.established.contains(&session) {
            Some(RequestBlocked::NoSession)
        } else if self.controlled.is_some() {
            Some(RequestBlocked::PeerHoldsControl)
        } else {
            match self.outbound {
                Outbound::Remote { .. } => Some(RequestBlocked::AlreadyControlling),
                Outbound::Requesting { .. } => Some(RequestBlocked::RequestPending),
                Outbound::Local => None,
            }
        };
        if let Some(reason) = blocked {
            return vec![ControlAction::Notify(ControlNotice::RequestBlocked(reason))];
        }

        self.next_request_id += 1;
        let request_id = self.next_request_id;
        self.outbound = Outbound::Requesting {
            session,
            request_id,
        };
        vec![
            ControlAction::Send {
                session,
                message: OutboundControl::Request(ControlRequest {
                    request_id,
                    entry: entry.map(wire_entry_point),
                }),
            },
            ControlAction::ScheduleRequestTimeout {
                session,
                request_id,
                delay: self.config.request_timeout,
            },
            ControlAction::Notify(ControlNotice::RequestSent),
        ]
    }

    /// End whichever control relationship exists. `entry` is `Some` only
    /// for an edge-return revoke, carrying where the reclaiming cursor
    /// arrives on the controller so it places its own cursor (ADR 0009,
    /// ADR 0018); the console paths (hand-back, cancel, plain revoke) pass
    /// `None`.
    fn on_release(&mut self, entry: Option<&DetectedCrossing>) -> Vec<ControlAction> {
        // Ending outbound control takes precedence over revoking inbound:
        // the outbound relationship is the one the user just initiated,
        // and the two axes end independently across successive presses.
        match self.outbound {
            // Hand control back. StopCapture leads so no freshly captured
            // event can chase the release messages; ReleaseAllInput goes
            // before ControlRelease so TCP delivers them in that order. A
            // hand-back never carries a position — the controller's cursor
            // is frozen at the edge, so only the controlled side returns.
            Outbound::Remote { session } => {
                let after_sequence = self.send_sequence;
                self.outbound = Outbound::Local;
                self.sent_state = InputState::new();
                vec![
                    ControlAction::StopCapture,
                    ControlAction::Send {
                        session,
                        message: OutboundControl::ReleaseAll(ReleaseAllInput { after_sequence }),
                    },
                    ControlAction::Send {
                        session,
                        message: OutboundControl::Release(ControlRelease { entry: None }),
                    },
                    ControlAction::Notify(ControlNotice::ControlEnded(
                        ControlEndReason::HandedBack,
                    )),
                ]
            }
            // Cancel the pending request. If a grant is already in
            // flight, the response handler will send the undo release.
            Outbound::Requesting { .. } => {
                self.outbound = Outbound::Local;
                vec![ControlAction::Notify(ControlNotice::ControlEnded(
                    ControlEndReason::Cancelled,
                ))]
            }
            Outbound::Local => {
                // Revoke a peer's grant: the local user's escape hatch,
                // and the reverse-edge return. On a return, the position
                // rides on the release so the controller's cursor reappears
                // at the matching height (ADR 0009).
                if let Some(controlled) = self.controlled.take() {
                    let mut controlled = controlled;
                    // Input still in flight from this peer (sent before it
                    // sees our release) is an expected transition race, not
                    // a violation: remember the session so those batches
                    // are dropped rather than terminating it.
                    self.recently_released = Some(controlled.session);
                    let releases = drain_releases(&mut controlled.applied_state);
                    let mut actions = Vec::new();
                    if !releases.is_empty() {
                        actions.push(ControlAction::ReleaseHeld(releases));
                    }
                    actions.push(ControlAction::Send {
                        session: controlled.session,
                        message: OutboundControl::Release(ControlRelease {
                            entry: entry.map(wire_entry_point),
                        }),
                    });
                    actions.push(ControlAction::Notify(ControlNotice::PeerControlRevoked));
                    actions
                } else {
                    Vec::new() // nothing to release; silent
                }
            }
        }
    }

    /// Give up a peer's control of this machine because the input desktop
    /// switched to one we cannot inject into (a UAC/secure-desktop prompt).
    /// Mirrors the revoke path in `on_release` — drain what we hold locally
    /// and tell the peer to release — but it is machine-driven, not the
    /// user's escape hatch, and is reported distinctly so a headless log says
    /// *why* control dropped. The peer, on the `Release`, returns to local
    /// and un-hides its cursor (feature/87). No-op if no peer holds control.
    fn on_input_desktop_unavailable(&mut self) -> Vec<ControlAction> {
        self.relinquish_controlled(ControlNotice::PeerControlLostToDesktop)
    }

    /// Give up a peer's control of this machine because its console display
    /// turned off, whatever turned it off — an idle timeout included
    /// (feature/195). The reason is a laptop whose sleep begins that way and
    /// which was woken at once while its controller held a key. Anything the
    /// peer left held is released immediately, and no-op if no peer holds
    /// control.
    fn on_display_off(&mut self) -> Vec<ControlAction> {
        self.relinquish_controlled(ControlNotice::PeerControlLostToDisplayOff)
    }

    /// Give up a peer's control of this machine because the user produced
    /// local input here: the user is at this machine, so come to rest in
    /// neutral — neither side controls the other until an edge is crossed
    /// again (ADR 0009). Distinct from a hand-back: no control moves to the
    /// peer, it simply returns to local on the resulting `Release`.
    fn on_local_input_reclaim(&mut self) -> Vec<ControlAction> {
        self.relinquish_controlled(ControlNotice::PeerControlReclaimedLocally)
    }

    /// Shared body of the machine-driven give-ups (secure desktop, display
    /// off, local input): drain what we hold locally so nothing sticks, tell the peer to
    /// release — it returns to local and un-hides its cursor — and report
    /// `notice` so a headless log says *why* control dropped. No-op if no peer
    /// holds control.
    fn relinquish_controlled(&mut self, notice: ControlNotice) -> Vec<ControlAction> {
        let Some(mut controlled) = self.controlled.take() else {
            return Vec::new();
        };
        // In-flight input from before the peer sees our release is an
        // expected race, not a violation (as in the revoke path).
        self.recently_released = Some(controlled.session);
        let releases = drain_releases(&mut controlled.applied_state);
        let mut actions = Vec::new();
        if !releases.is_empty() {
            actions.push(ControlAction::ReleaseHeld(releases));
        }
        actions.push(ControlAction::Send {
            session: controlled.session,
            message: OutboundControl::Release(ControlRelease { entry: None }),
        });
        actions.push(ControlAction::Notify(notice));
        actions
    }

    fn on_session_lost(&mut self, session: Uuid) -> Vec<ControlAction> {
        self.established.remove(&session);
        self.input_grants.remove(&session);
        if self.recently_released == Some(session) {
            self.recently_released = None; // dead: no in-flight grace to keep
        }
        let mut actions = Vec::new();

        // Outbound axis, if it targets the lost session.
        match self.outbound {
            Outbound::Remote { session: s } if s == session => {
                // The peer releases its own belief on its side of the
                // loss (FR-4.4); nothing can be sent on a dead session.
                self.outbound = Outbound::Local;
                self.sent_state = InputState::new();
                actions.push(ControlAction::StopCapture);
                actions.push(ControlAction::Notify(ControlNotice::ControlEnded(
                    ControlEndReason::Disconnected,
                )));
            }
            Outbound::Requesting { session: s, .. } if s == session => {
                self.outbound = Outbound::Local;
                actions.push(ControlAction::Notify(ControlNotice::ControlEnded(
                    ControlEndReason::Disconnected,
                )));
            }
            _ => {}
        }

        // Inbound axis, if the lost session was controlling us.
        if self
            .controlled
            .as_ref()
            .is_some_and(|c| c.session == session)
        {
            // FR-4.4, the path the spec calls release-blocking: the
            // destination synthesizes releases for everything it
            // believes is pressed, from its own records.
            let mut controlled = self.controlled.take().expect("checked just above");
            let releases = drain_releases(&mut controlled.applied_state);
            if !releases.is_empty() {
                actions.push(ControlAction::ReleaseHeld(releases));
            }
            actions.push(ControlAction::Notify(
                ControlNotice::PeerControlLostOnDisconnect,
            ));
        }
        actions
    }

    fn on_captured(&mut self, events: &[InputEvent]) -> Vec<ControlAction> {
        // Anything captured outside REMOTE is a stray tail between the
        // stop decision and the platform actually stopping: drop it, or
        // it would act on a peer that no longer expects input.
        let Outbound::Remote { session } = self.outbound else {
            return Vec::new();
        };
        let merged = coalesce_input(events);
        if merged.is_empty() {
            return Vec::new();
        }
        let mut actions = Vec::new();
        for chunk in merged.chunks(MAX_INPUT_BATCH_EVENTS) {
            self.send_sequence += 1;
            self.sent_state.apply_inputs(chunk);
            actions.push(ControlAction::Send {
                session,
                message: OutboundControl::Batch(InputBatch {
                    sequence: self.send_sequence,
                    events: chunk.iter().map(to_wire).collect(),
                }),
            });
        }
        actions
    }

    fn on_capture_lost(&mut self) -> Vec<ControlAction> {
        let Outbound::Remote { session } = self.outbound else {
            return Vec::new();
        };
        // Fail closed (ADR 0007): suppression is gone, so control is
        // over. The peer releases what we made it hold; the local
        // StopCapture is belt-and-braces on an already-dead capture.
        let after_sequence = self.send_sequence;
        self.outbound = Outbound::Local;
        self.sent_state = InputState::new();
        vec![
            ControlAction::StopCapture,
            ControlAction::Send {
                session,
                message: OutboundControl::ReleaseAll(ReleaseAllInput { after_sequence }),
            },
            ControlAction::Send {
                session,
                message: OutboundControl::Release(ControlRelease { entry: None }),
            },
            ControlAction::Notify(ControlNotice::ControlEnded(ControlEndReason::CaptureLost)),
        ]
    }

    fn on_request_timeout(&mut self, session: Uuid, request_id: u64) -> Vec<ControlAction> {
        // Only the timer for the request still in flight matters; a
        // stale timer (answered or superseded request) is a no-op.
        if self.outbound
            == (Outbound::Requesting {
                session,
                request_id,
            })
        {
            self.outbound = Outbound::Local;
            // Reverting locally is not enough: the peer may be about to
            // grant a request we have stopped waiting for, and a grant
            // nobody believes they hold leaves that machine wedged as
            // "controlled" by a driver that will never drive. So the
            // cancellation goes on the wire too. It is idempotent with the
            // undo-stray release in `on_peer_response`: whichever arrives
            // second finds a peer that holds nothing over us and that we do
            // not control, which `on_peer_release`'s last branch already
            // treats as a silent no-op.
            vec![
                ControlAction::Send {
                    session,
                    message: OutboundControl::Release(ControlRelease { entry: None }),
                },
                ControlAction::Notify(ControlNotice::RequestTimedOut),
            ]
        } else {
            Vec::new()
        }
    }

    fn on_peer(&mut self, session: Uuid, message: InboundControl) -> Vec<ControlAction> {
        match message {
            InboundControl::Request(request) => self.on_peer_request(session, &request, true),
            InboundControl::Response(response) => self.on_peer_response(session, response),
            InboundControl::Release(entry) => self.on_peer_release(session, entry.as_ref()),
            InboundControl::Batch(batch) => self.on_peer_batch(session, &batch),
            InboundControl::ReleaseAll(_) => self.on_peer_release_all(session),
        }
    }

    fn on_peer_request(
        &mut self,
        session: Uuid,
        request: &ControlRequest,
        injectable: bool,
    ) -> Vec<ControlAction> {
        // A request means this peer knows the prior grant ended and is
        // re-negotiating, so the drop-in-flight grace no longer applies to
        // it — any input after this must again come via a fresh grant.
        if self.recently_released == Some(session) {
            self.recently_released = None;
        }
        let deny = |reason| {
            vec![ControlAction::Send {
                session,
                message: OutboundControl::Response(ControlResponse {
                    request_id: request.request_id,
                    verdict: ControlVerdict::Denied(reason),
                }),
            }]
        };
        // First, ahead of every state rule: a peer this machine's user has
        // not granted input here is refused, and told so (ADR 0021). Stated
        // whatever this machine is doing, because the answer does not
        // depend on it.
        if !self.grant_for(session).any() {
            let mut actions = deny(DenyReason::NotPermitted);
            actions.push(ControlAction::Notify(
                ControlNotice::PeerRequestNotPermitted,
            ));
            return actions;
        }
        // One peer controls this machine at a time (single desktop), and
        // *which* peer is the security boundary: a request from a session
        // other than the grant holder is denied, always (FR-2.3).
        //
        // The grant holder itself is a different case. It only asks again
        // because it believes it holds nothing — its own request timed out
        // and it crossed the edge again — so denying it strands both
        // machines: this one thinks it is driven by a peer that has given
        // up, and that peer cannot cross until something else disturbs the
        // state (the 2026-08-19 lockout). A retry from the holder therefore
        // *refreshes* the grant rather than being denied. Security-neutral:
        // same principal, same authenticated session, complete mediation
        // unchanged — the grant is re-issued to the identity that already
        // held it.
        if let Some(holder) = self.controlled.as_ref().map(|c| c.session) {
            if holder != session {
                return deny(DenyReason::AlreadyControlled);
            }
            if !injectable {
                // The holder asks again while this machine can no longer
                // serve it: give up the grant it holds, releasing what it
                // left held, and refuse the new one. It believes it holds
                // nothing (it is requesting), so no release is sent.
                let mut previous = self.controlled.take().expect("checked just above");
                let releases = drain_releases(&mut previous.applied_state);
                let mut actions = Vec::new();
                if !releases.is_empty() {
                    actions.push(ControlAction::ReleaseHeld(releases));
                }
                actions.extend(deny(DenyReason::Busy));
                actions.push(ControlAction::Notify(
                    ControlNotice::PeerControlLostToDesktop,
                ));
                return actions;
            }
            return self.refresh_grant(session, request);
        }
        match self.outbound {
            // Controlling or requesting: busy. Two simultaneous requests
            // thus produce two denials — deterministic (FR-5.1).
            Outbound::Remote { .. } | Outbound::Requesting { .. } => deny(DenyReason::Busy),
            // The input desktop is a secure one this machine does not serve
            // for this peer (ADR 0024): a grant now would only fail to
            // inject and be given up a moment later (feature/87), after a
            // burst of refused injections. Refuse up front instead. `Busy`
            // is the existing reason for "not now, retry": the condition
            // passes when the prompt closes or the machine is unlocked, and
            // the requester handles it as any other denial — it stays local,
            // never having captured (feature/213).
            Outbound::Local if !injectable => {
                let mut actions = deny(DenyReason::Busy);
                actions.push(ControlAction::Notify(
                    ControlNotice::PeerRequestRefusedToDesktop,
                ));
                actions
            }
            Outbound::Local => self.grant(session, request),
        }
    }

    /// Re-issue a grant to the session that already holds one. Everything
    /// the old grant left held is drained first, from this machine's own
    /// belief: a refreshed grant must never inherit a latched key or
    /// button, exactly as a hand-back or a disconnect must not (FR-4.4).
    ///
    /// A refresh does not change `is_controlled`, so the edge mode does not
    /// change either — and an edge-driven one still places the cursor on
    /// a crossing span, which is also a *trigger* seam. The driver
    /// therefore re-primes the detector on every `PlaceCursor`, not only on
    /// the mode changes a first grant produces; without that, the refresh's
    /// own placement fires a return and revokes the grant just re-issued
    /// (ADR 0009 addendum, 2026-08-19).
    fn refresh_grant(&mut self, session: Uuid, request: &ControlRequest) -> Vec<ControlAction> {
        let mut previous = self
            .controlled
            .take()
            .expect("caller established the grant holder");
        let releases = drain_releases(&mut previous.applied_state);
        let mut actions = Vec::new();
        if !releases.is_empty() {
            actions.push(ControlAction::ReleaseHeld(releases));
        }
        actions.extend(self.grant(session, request));
        actions
    }

    /// Record a fresh grant for `session` and answer it. The applied-input
    /// sequence starts at zero because the controller restarts its own send
    /// sequence on every grant it is given (`on_peer_response`); a stale
    /// high-water mark would read the new grant's first batch as a
    /// regression and terminate an honest session.
    fn grant(&mut self, session: Uuid, request: &ControlRequest) -> Vec<ControlAction> {
        self.controlled = Some(Controlled {
            session,
            applied_sequence: 0,
            applied_state: InputState::new(),
            filter_noticed: false,
        });
        let mut actions = vec![ControlAction::Send {
            session,
            message: OutboundControl::Response(ControlResponse {
                request_id: request.request_id,
                verdict: ControlVerdict::Granted,
            }),
        }];
        // An edge-driven request says where the peer's cursor arrives on
        // *this* machine; place ours there so the pointer appears to cross
        // seamlessly (ADR 0009, ADR 0018). A console request carries none.
        // The whole entry point goes to the driver, which owns the
        // geometry and the degraded fallback — the engine never inspects
        // it, so no placement problem can reach the control state.
        if let Some(entry) = &request.entry {
            actions.push(ControlAction::PlaceCursor(entry.clone()));
        }
        actions.push(ControlAction::Notify(ControlNotice::PeerTookControl));
        actions
    }

    fn on_peer_response(&mut self, session: Uuid, response: ControlResponse) -> Vec<ControlAction> {
        // Undo a grant we are not (or no longer) waiting for, sent back
        // to the very session that issued it — otherwise that peer sits
        // believing it is controlled by us, driverless, forever.
        let undo_stray = |verdict: ControlVerdict| -> Vec<ControlAction> {
            if verdict == ControlVerdict::Granted {
                vec![ControlAction::Send {
                    session,
                    message: OutboundControl::Release(ControlRelease { entry: None }),
                }]
            } else {
                Vec::new()
            }
        };

        let Outbound::Requesting {
            session: req_session,
            request_id,
        } = self.outbound
        else {
            return undo_stray(response.verdict);
        };
        // The answer must come from the session we asked, and match the
        // id: a response from any other session is not our grant.
        if session != req_session || response.request_id != request_id {
            // One stray grant must *not* be undone: a late answer to an
            // earlier request of ours to this same peer, while a newer
            // request to it is still in flight. The peer's belief that it
            // is controlled by us is about to be right — our newer request
            // either refreshes that grant (`on_peer_request`) or is denied,
            // in which case the peer already holds nothing. Releasing here
            // would tear down the grant the newer request is being given,
            // and the newer grant would arrive with the peer already
            // released: the desync this pair of fixes exists to end. Any
            // other stray grant is still undone, so no peer is ever left
            // controlled by a driver that will never drive.
            let superseded_by_our_own_retry =
                session == req_session && response.request_id < request_id;
            if superseded_by_our_own_retry {
                return Vec::new();
            }
            return undo_stray(response.verdict);
        }
        match response.verdict {
            ControlVerdict::Granted => {
                self.outbound = Outbound::Remote { session };
                self.send_sequence = 0;
                self.sent_state = InputState::new();
                vec![
                    ControlAction::StartCapture,
                    ControlAction::Notify(ControlNotice::ControlGained),
                ]
            }
            ControlVerdict::Denied(reason) => {
                self.outbound = Outbound::Local;
                vec![ControlAction::Notify(ControlNotice::RequestDenied(reason))]
            }
        }
    }

    fn on_peer_release(&mut self, session: Uuid, entry: Option<&EntryPoint>) -> Vec<ControlAction> {
        // Is `session` the peer controlling us handing back?
        if self
            .controlled
            .as_ref()
            .is_some_and(|c| c.session == session)
        {
            // Release everything it left held — normally its
            // ReleaseAllInput already did, but this engine's belief is
            // the authority and releasing twice is harmless where a
            // stuck button is not (FR-4.4).
            let mut controlled = self.controlled.take().expect("checked just above");
            let releases = drain_releases(&mut controlled.applied_state);
            let mut actions = Vec::new();
            if !releases.is_empty() {
                actions.push(ControlAction::ReleaseHeld(releases));
            }
            actions.push(ControlAction::Notify(ControlNotice::PeerReleasedControl));
            return actions;
        }
        // Is `session` the peer we are controlling, revoking our grant
        // (its user's escape hatch, or the reverse-edge return)? Stop
        // capturing immediately. A return carries where the cursor left
        // the peer's edge, so ours reappears at the matching height on the
        // way back (ADR 0009).
        if self.outbound == (Outbound::Remote { session }) {
            self.outbound = Outbound::Local;
            self.sent_state = InputState::new();
            let mut actions = vec![ControlAction::StopCapture];
            // The whole entry point goes to the driver — see `grant`.
            if let Some(entry) = entry {
                actions.push(ControlAction::PlaceCursor(entry.clone()));
            }
            actions.push(ControlAction::Notify(ControlNotice::ControlEnded(
                ControlEndReason::Revoked,
            )));
            return actions;
        }
        // A release from an unrelated session: the cleanup path for a
        // grant we un-did, or a duplicate. Nothing to do.
        Vec::new()
    }

    fn on_peer_batch(&mut self, session: Uuid, batch: &InputBatch) -> Vec<ControlAction> {
        let grant = self.grant_for(session);
        // Complete mediation (FR-2.3, FR-5.1): inject only for the one
        // session that holds the grant. Input from any other session —
        // even while this machine is legitimately controlled by someone
        // else — is a violation, and grants travel on the same ordered
        // stream as batches, so an honest peer cannot interleave them
        // wrongly.
        let Some(controlled) = self.controlled.as_mut().filter(|c| c.session == session) else {
            // A peer whose grant we just gave up may still have input in
            // flight from before it saw the release: drop it (a transition
            // race, ADR 0009), never inject it, and do not tear the session
            // down. A batch from any *other* ungranted session is a real
            // violation and fails closed (FR-2.3).
            if self.recently_released == Some(session) {
                return Vec::new();
            }
            return vec![ControlAction::Terminate {
                session,
                reason: "input batch from a session that holds no control grant".to_owned(),
            }];
        };
        // TCP+TLS delivers what was sent, in order; a regression or
        // duplicate cannot be innocent (docs/PROTOCOL.md §6).
        if batch.sequence <= controlled.applied_sequence {
            return vec![ControlAction::Terminate {
                session,
                reason: format!(
                    "input batch sequence {} not after {}",
                    batch.sequence, controlled.applied_sequence
                ),
            }];
        }
        controlled.applied_sequence = batch.sequence;
        // Pointer and keyboard events replay in one ordered stream so a
        // chord keeps its ordering (ADR 0008). The applied-state belief
        // tracks both, so `ReleaseAllInput` can synthesize releases for a
        // held key or modifier just as it does for a button (FR-4.4).
        //
        // Only the kinds this peer is granted are applied (ADR 0021). A
        // dropped event is never applied, so it is never part of the held
        // belief and can never be left stuck; the drop is reported once per
        // grant, not per event.
        let all = batch.events.len();
        let events: Vec<InputEvent> = batch
            .events
            .iter()
            .map(from_wire)
            .filter(|event| grant.permits(event))
            .collect();
        let mut actions = Vec::new();
        if events.len() < all && !controlled.filter_noticed {
            controlled.filter_noticed = true;
            actions.push(ControlAction::Notify(ControlNotice::PeerInputFiltered));
        }
        if !events.is_empty() {
            controlled.applied_state.apply_inputs(&events);
            actions.push(ControlAction::Inject(events));
        }
        actions
    }

    fn on_peer_release_all(&mut self, session: Uuid) -> Vec<ControlAction> {
        // Only the controlling session's release-all releases this
        // machine's belief (FR-4.4). From any other session it is
        // meaningless — ignore rather than inject or terminate, since it
        // can hold nothing to release.
        if let Some(controlled) = self.controlled.as_mut().filter(|c| c.session == session) {
            let releases = drain_releases(&mut controlled.applied_state);
            if releases.is_empty() {
                Vec::new()
            } else {
                vec![ControlAction::ReleaseHeld(releases)]
            }
        } else {
            Vec::new()
        }
    }
}

/// Turn a detected crossing into the wire `EntryPoint` (v4, ADR 0018) —
/// the one place the engine builds one.
///
/// # Where the mirroring is, and why not here
///
/// `EntryPoint.edge` is specified in the **receiver's** terms
/// (docs/PROTOCOL.md §6.1): the edge the cursor *arrives* on the far side,
/// not the one it left on this one. That mirroring happens exactly once,
/// and it happens in [`crate::crossing::derive`], which records every
/// span's target edge as [`crate::topology::Edge::opposite`] of the local
/// edge the span lies on. By the time a [`DetectedCrossing`] exists the
/// mirroring is done, so this function **copies the edge through**.
///
/// It reads as a removal — the pre-0018 side-model wrapper called
/// `opposite()` right here — but the two are the same operation moved to
/// where the geometry is known, and they agree wherever both can be
/// computed. A left member's linked edge is `Right`; the old path sent
/// `Right.opposite()` = `Left`, and the implicit arrangement's single span
/// sits on `Right` with target edge `Left`. A second `opposite()` here
/// would now mirror it *back*, placing the peer's cursor on the wrong side
/// of its screen — which is why this is stated rather than left to be
/// re-derived.
///
/// # Addressed and unaddressed
///
/// A target naming a monitor produces a full entry point, stamped with the
/// revision the crossing was derived under. A target naming none is ADR
/// 0018's *unaddressed* case and goes through [`EntryPoint::unaddressed`],
/// which fixes the revision at `0` — consistent by construction rather
/// than by coincidence, since an unaddressed target can only come from an
/// implicit arrangement and an implicit arrangement's revision *is* `0`.
fn wire_entry_point(crossing: &DetectedCrossing) -> EntryPoint {
    let edge = crossing.target.edge.to_wire();
    let fraction = crossing.position.to_wire();
    match &crossing.target.monitor {
        Some(monitor) => EntryPoint {
            monitor: monitor.as_str().to_owned(),
            edge,
            fraction,
            layout_revision: crossing.layout_revision,
        },
        None => EntryPoint::unaddressed(edge, fraction),
    }
}

/// Every held button and key drained as release events to inject — the
/// local half of `ReleaseAllInput` (FR-4.4). Buttons first, then keys,
/// each in its own deterministic order (NFR-2); afterwards the state
/// holds nothing, so a stuck modifier cannot survive a disconnect any
/// more than a stuck button can (ADR 0008).
fn drain_releases(state: &mut InputState) -> Vec<InputEvent> {
    let mut releases: Vec<InputEvent> = state
        .release_all()
        .into_iter()
        .map(InputEvent::Pointer)
        .collect();
    releases.extend(state.release_all_keys().into_iter().map(InputEvent::Key));
    releases
}

/// Platform event → wire event (ADR 0008). Total: every capturable
/// event travels, pointer or key.
fn to_wire(event: &InputEvent) -> WireInputEvent {
    match event {
        InputEvent::Pointer(PointerEvent::Motion { dx, dy }) => {
            WireInputEvent::Motion { dx: *dx, dy: *dy }
        }
        InputEvent::Pointer(PointerEvent::Button { button, pressed }) => WireInputEvent::Button {
            button: button_to_wire(*button),
            pressed: *pressed,
        },
        InputEvent::Pointer(PointerEvent::Scroll { dx, dy }) => {
            WireInputEvent::Scroll { dx: *dx, dy: *dy }
        }
        InputEvent::Key(key) => WireInputEvent::Key {
            key: key.key,
            pressed: key.pressed,
            repeat: key.repeat,
            text: key.text.clone(),
        },
    }
}

/// Wire event → platform input event (ADR 0008). Total: every valid wire
/// event injects, pointer or key.
fn from_wire(event: &WireInputEvent) -> InputEvent {
    match event {
        WireInputEvent::Motion { dx, dy } => {
            InputEvent::Pointer(PointerEvent::Motion { dx: *dx, dy: *dy })
        }
        WireInputEvent::Button { button, pressed } => InputEvent::Pointer(PointerEvent::Button {
            button: button_from_wire(*button),
            pressed: *pressed,
        }),
        WireInputEvent::Scroll { dx, dy } => {
            InputEvent::Pointer(PointerEvent::Scroll { dx: *dx, dy: *dy })
        }
        WireInputEvent::Key {
            key,
            pressed,
            repeat,
            text,
        } => InputEvent::Key(KeyEvent {
            key: *key,
            pressed: *pressed,
            repeat: *repeat,
            text: text.clone(),
        }),
    }
}

fn button_to_wire(button: PointerButton) -> WireButton {
    match button {
        PointerButton::Left => WireButton::Left,
        PointerButton::Right => WireButton::Right,
        PointerButton::Middle => WireButton::Middle,
        PointerButton::X1 => WireButton::X1,
        PointerButton::X2 => WireButton::X2,
    }
}

fn button_from_wire(button: WireButton) -> PointerButton {
    match button {
        WireButton::Left => PointerButton::Left,
        WireButton::Right => PointerButton::Right,
        WireButton::Middle => PointerButton::Middle,
        WireButton::X1 => PointerButton::X1,
        WireButton::X2 => PointerButton::X2,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use uuid::Uuid;

    use crossover_protocol::control::Edge as WireEdge;
    use crossover_protocol::{
        ControlRelease, ControlRequest, ControlResponse, ControlVerdict, DenyReason, EntryPoint,
        InputBatch, ReleaseAllInput, WireButton, WireInputEvent,
    };

    use super::{
        ControlAction, ControlConfig, ControlEndReason, ControlEngine, ControlEvent, ControlNotice,
        InboundControl, InputGrant, OutboundControl, RequestBlocked,
    };
    use crate::crossing::CrossTarget;
    use crate::edge_driver::DetectedCrossing;
    use crate::input::{InputEvent, InputState, KeyEvent, PointerButton, PointerEvent, hid};
    use crate::topology::{Edge, EdgeFraction};

    /// The session the single-session tests operate on.
    const SESSION: Uuid = Uuid::from_bytes([0xA1; 16]);
    /// A second, distinct session, for the mediation tests.
    const OTHER: Uuid = Uuid::from_bytes([0xB2; 16]);

    /// A `Send` to [`SESSION`].
    fn send(message: OutboundControl) -> ControlAction {
        ControlAction::Send {
            session: SESSION,
            message,
        }
    }

    /// A peer message from [`SESSION`].
    fn peer(message: InboundControl) -> ControlEvent {
        ControlEvent::Peer {
            session: SESSION,
            message,
        }
    }

    /// A peer message from an arbitrary session.
    fn peer_from(session: Uuid, message: InboundControl) -> ControlEvent {
        ControlEvent::Peer { session, message }
    }

    /// An engine with [`SESSION`] established, its peer holding what
    /// pairing grants — both input kinds (ADR 0021) — published before the
    /// session, as the application does.
    fn established_engine() -> ControlEngine {
        let mut engine = ControlEngine::new(ControlConfig::default());
        assert!(
            engine
                .handle(ControlEvent::InputGrant {
                    session: SESSION,
                    grant: InputGrant::FULL,
                })
                .is_empty()
        );
        let actions = engine.handle(ControlEvent::SessionEstablished { session: SESSION });
        assert!(actions.is_empty());
        engine
    }

    /// Drive the engine to REMOTE over [`SESSION`]: request, then grant.
    fn controlling_engine() -> ControlEngine {
        let mut engine = established_engine();
        let actions = engine.handle(ControlEvent::UserRequestControl { session: SESSION });
        let request_id = sent_request_id(&actions);
        let actions = engine.handle(peer(InboundControl::Response(ControlResponse {
            request_id,
            verdict: ControlVerdict::Granted,
        })));
        assert!(actions.contains(&ControlAction::StartCapture));
        assert!(engine.is_controlling());
        engine
    }

    /// Drive the engine to being controlled by [`SESSION`].
    fn controlled_engine() -> ControlEngine {
        let mut engine = established_engine();
        let actions = engine.handle(peer(InboundControl::Request(ControlRequest {
            request_id: 1,
            entry: None,
        })));
        assert!(granted(&actions));
        assert!(engine.is_controlled());
        engine
    }

    fn sent_request_id(actions: &[ControlAction]) -> u64 {
        actions
            .iter()
            .find_map(|action| match action {
                ControlAction::Send {
                    message: OutboundControl::Request(r),
                    ..
                } => Some(r.request_id),
                _ => None,
            })
            .expect("no ControlRequest sent")
    }

    fn granted(actions: &[ControlAction]) -> bool {
        actions.iter().any(|action| {
            matches!(
                action,
                ControlAction::Send {
                    message: OutboundControl::Response(ControlResponse {
                        verdict: ControlVerdict::Granted,
                        ..
                    }),
                    ..
                }
            )
        })
    }

    fn press(button: PointerButton) -> PointerEvent {
        PointerEvent::Button {
            button,
            pressed: true,
        }
    }

    /// An `Inject` of pointer events — most tests predate the keyboard and
    /// reason in pointer terms; the engine now injects the unified type.
    fn inject(events: Vec<PointerEvent>) -> ControlAction {
        ControlAction::Inject(events.into_iter().map(InputEvent::Pointer).collect())
    }

    /// A `ReleaseHeld` of pointer events: what the engine drains when
    /// control ends or narrows, kept apart from forwarded input so the
    /// platform can keep it from reading as a gesture.
    fn released(events: Vec<PointerEvent>) -> ControlAction {
        ControlAction::ReleaseHeld(events.into_iter().map(InputEvent::Pointer).collect())
    }

    /// A `Captured` of pointer events — same convenience for the capture
    /// side, which the engine now takes as the unified type.
    fn captured(events: Vec<PointerEvent>) -> ControlEvent {
        ControlEvent::Captured(events.into_iter().map(InputEvent::Pointer).collect())
    }

    // ---- negotiation (FR-5.3) ----

    #[test]
    fn request_grant_switch_in_that_order() {
        let mut engine = established_engine();
        let actions = engine.handle(ControlEvent::UserRequestControl { session: SESSION });
        // Request sent and timeout scheduled; nothing captured yet.
        assert!(!actions.contains(&ControlAction::StartCapture));
        assert!(
            actions
                .iter()
                .any(|a| matches!(a, ControlAction::ScheduleRequestTimeout { .. }))
        );
        let request_id = sent_request_id(&actions);
        assert!(!engine.is_controlling());

        // Capture starts only on the grant — the "switch" step.
        let actions = engine.handle(peer(InboundControl::Response(ControlResponse {
            request_id,
            verdict: ControlVerdict::Granted,
        })));
        assert_eq!(actions[0], ControlAction::StartCapture);
        assert!(engine.is_controlling());
    }

    #[test]
    fn denial_reverts_to_local_with_the_reason() {
        let mut engine = established_engine();
        let request_id =
            sent_request_id(&engine.handle(ControlEvent::UserRequestControl { session: SESSION }));
        let actions = engine.handle(peer(InboundControl::Response(ControlResponse {
            request_id,
            verdict: ControlVerdict::Denied(DenyReason::Busy),
        })));
        assert!(
            actions.contains(&ControlAction::Notify(ControlNotice::RequestDenied(
                DenyReason::Busy
            )))
        );
        assert!(!engine.is_controlling());
    }

    #[test]
    fn timeout_reverts_to_local_and_a_late_grant_is_undone() {
        let mut engine = established_engine();
        let request_id =
            sent_request_id(&engine.handle(ControlEvent::UserRequestControl { session: SESSION }));

        let actions = engine.handle(ControlEvent::RequestTimeout {
            session: SESSION,
            request_id,
        });
        assert!(actions.contains(&ControlAction::Notify(ControlNotice::RequestTimedOut)));
        assert!(!engine.is_controlling());

        // The grant arrives after all. The peer believes it is now
        // controlled; the engine must undo that, not adopt it.
        let actions = engine.handle(peer(InboundControl::Response(ControlResponse {
            request_id,
            verdict: ControlVerdict::Granted,
        })));
        assert_eq!(
            actions,
            vec![send(OutboundControl::Release(ControlRelease {
                entry: None
            }))],
            "a grant nobody is waiting for must be explicitly released"
        );
        assert!(!engine.is_controlling());
    }

    #[test]
    fn a_grant_superseded_by_our_own_retry_is_not_undone() {
        // The other half of the late-answer story: after a timeout we ask
        // the same peer again, and *then* the answer to the first request
        // turns up. Undoing it would release the grant our second request
        // is being given, so this one stray grant is left alone — the
        // second answer decides the shared belief (feature/139).
        let mut engine = established_engine();
        let first =
            sent_request_id(&engine.handle(ControlEvent::UserRequestControl { session: SESSION }));
        let _ = engine.handle(ControlEvent::RequestTimeout {
            session: SESSION,
            request_id: first,
        });
        let second =
            sent_request_id(&engine.handle(ControlEvent::UserRequestControl { session: SESSION }));
        assert_ne!(first, second);

        let actions = engine.handle(peer(InboundControl::Response(ControlResponse {
            request_id: first,
            verdict: ControlVerdict::Granted,
        })));
        assert!(
            actions.is_empty(),
            "a grant superseded by our own retry must not be released: {actions:?}"
        );
        assert!(!engine.is_controlling(), "and must not be adopted either");

        // The answer to the request we are actually waiting for lands us
        // in control.
        let actions = engine.handle(peer(InboundControl::Response(ControlResponse {
            request_id: second,
            verdict: ControlVerdict::Granted,
        })));
        assert!(actions.contains(&ControlAction::StartCapture));
        assert!(engine.is_controlling());
    }

    #[test]
    fn a_timed_out_request_cancels_on_the_wire() {
        // Reverting locally is not enough: the peer may be about to grant a
        // request we have stopped waiting for, and a grant nobody believes
        // they hold wedges that machine as "controlled" by a driver that
        // will never drive. The timeout says so on the wire (feature/139).
        let mut engine = established_engine();
        let request_id =
            sent_request_id(&engine.handle(ControlEvent::UserRequestControl { session: SESSION }));
        let actions = engine.handle(ControlEvent::RequestTimeout {
            session: SESSION,
            request_id,
        });
        assert_eq!(
            actions,
            vec![
                send(OutboundControl::Release(ControlRelease { entry: None })),
                ControlAction::Notify(ControlNotice::RequestTimedOut),
            ]
        );
        assert!(!engine.is_controlling());

        // The cancel is idempotent with the undo-stray release, because a
        // release from a session that holds nothing over us — and that we do
        // not control — is already a silent no-op (`on_peer_release`'s last
        // branch). Whichever of the two arrives second changes nothing.
        let mut peer_engine = established_engine();
        assert!(
            peer_engine
                .handle(peer(InboundControl::Release(None)))
                .is_empty()
        );
    }

    #[test]
    fn stale_timeout_after_grant_changes_nothing() {
        let mut engine = controlling_engine();
        // The timer for the (answered) request fires late.
        let actions = engine.handle(ControlEvent::RequestTimeout {
            session: SESSION,
            request_id: 1,
        });
        assert!(actions.is_empty());
        assert!(engine.is_controlling());
    }

    #[test]
    fn requests_are_blocked_with_reasons_not_silently() {
        // No such session.
        let mut engine = ControlEngine::new(ControlConfig::default());
        assert_eq!(
            engine.handle(ControlEvent::UserRequestControl { session: SESSION }),
            vec![ControlAction::Notify(ControlNotice::RequestBlocked(
                RequestBlocked::NoSession
            ))]
        );

        let mut engine = controlled_engine();
        assert_eq!(
            engine.handle(ControlEvent::UserRequestControl { session: SESSION }),
            vec![ControlAction::Notify(ControlNotice::RequestBlocked(
                RequestBlocked::PeerHoldsControl
            ))]
        );

        let mut engine = controlling_engine();
        assert_eq!(
            engine.handle(ControlEvent::UserRequestControl { session: SESSION }),
            vec![ControlAction::Notify(ControlNotice::RequestBlocked(
                RequestBlocked::AlreadyControlling
            ))]
        );
    }

    #[test]
    fn simultaneous_requests_deny_deterministically() {
        // Our request is in flight when the peer's request arrives.
        let mut engine = established_engine();
        let _ = engine.handle(ControlEvent::UserRequestControl { session: SESSION });
        let actions = engine.handle(peer(InboundControl::Request(ControlRequest {
            request_id: 9,
            entry: None,
        })));
        assert_eq!(
            actions,
            vec![send(OutboundControl::Response(ControlResponse {
                request_id: 9,
                verdict: ControlVerdict::Denied(DenyReason::Busy),
            }))]
        );
        assert!(!engine.is_controlled());
    }

    #[test]
    fn a_controlled_machine_denies_requests_from_another_session() {
        // One peer controls this machine at a time (single desktop), and
        // *which* peer is the security boundary: a second trusted session
        // cannot displace the grant holder (FR-2.3).
        let mut engine = controlled_engine();
        // A second *trusted* peer, granted input like the first: what is
        // under test is the single-holder rule, not the grant.
        let _ = engine.handle(ControlEvent::InputGrant {
            session: OTHER,
            grant: InputGrant::FULL,
        });
        let _ = engine.handle(ControlEvent::SessionEstablished { session: OTHER });
        let actions = engine.handle(peer_from(
            OTHER,
            InboundControl::Request(ControlRequest {
                request_id: 2,
                entry: None,
            }),
        ));
        assert_eq!(
            actions,
            vec![ControlAction::Send {
                session: OTHER,
                message: OutboundControl::Response(ControlResponse {
                    request_id: 2,
                    verdict: ControlVerdict::Denied(DenyReason::AlreadyControlled),
                }),
            }]
        );
        assert_eq!(
            engine.controlled_session_for_test(),
            Some(SESSION),
            "the standing grant must survive an outsider's request"
        );
    }

    #[test]
    fn a_re_request_from_the_grant_holder_refreshes_the_grant() {
        // The grant holder only re-requests because *it* believes it holds
        // nothing (its own request timed out and it crossed again). Denying
        // it AlreadyControlled denies the very session that holds the grant
        // and locks both machines out; the answer is to re-grant fresh
        // (feature/139).
        let mut engine = controlled_engine(); // SESSION controls us, request 1
        let _ = engine.handle(peer(InboundControl::Batch(InputBatch {
            sequence: 4,
            events: vec![WireInputEvent::Button {
                button: WireButton::Left,
                pressed: true,
            }],
        })));

        let actions = engine.handle(peer(InboundControl::Request(ControlRequest {
            request_id: 2,
            entry: Some(unaddressed_entry(0.25)),
        })));
        assert!(
            granted(&actions),
            "the grant holder's retry must refresh, not deny: {actions:?}"
        );
        assert!(
            actions.contains(&released(vec![PointerEvent::Button {
                button: PointerButton::Left,
                pressed: false,
            }])),
            "the refreshed grant must drain what the old one left held: {actions:?}"
        );
        assert_eq!(
            placed_entry(&actions),
            Some(unaddressed_entry(0.25)),
            "the refreshed grant must place at the entry point the retry carried"
        );
        assert!(engine.is_controlled());

        // The peer restarts its send sequence with the fresh grant, so the
        // applied-sequence belief must restart too — otherwise sequence 1
        // reads as a regression and kills a perfectly honest session.
        let actions = engine.handle(peer(InboundControl::Batch(InputBatch {
            sequence: 1,
            events: vec![WireInputEvent::Motion { dx: 1, dy: 1 }],
        })));
        assert_eq!(
            actions,
            vec![inject(vec![PointerEvent::Motion { dx: 1, dy: 1 }])],
            "the refreshed grant must accept the peer's restarted sequence: {actions:?}"
        );
    }

    fn request_when(request_id: u64, injectable: bool) -> ControlEvent {
        ControlEvent::PeerRequest {
            session: SESSION,
            request: ControlRequest {
                request_id,
                entry: Some(unaddressed_entry(0.5)),
            },
            injectable,
        }
    }

    /// feature/213: a request this machine cannot serve — its input desktop
    /// is a secure one it does not drive for this peer — is refused `Busy`
    /// and reported, rather than granted and given up a moment later. No
    /// grant is taken and no cursor placed.
    #[test]
    fn a_request_this_machine_cannot_serve_is_refused() {
        let mut engine = engine_granted(InputGrant::FULL);
        let actions = engine.handle(request_when(3, false));
        assert_eq!(
            actions,
            vec![
                send(OutboundControl::Response(ControlResponse {
                    request_id: 3,
                    verdict: ControlVerdict::Denied(DenyReason::Busy),
                })),
                ControlAction::Notify(ControlNotice::PeerRequestRefusedToDesktop),
            ]
        );
        assert!(!engine.is_controlled());
        assert_eq!(
            engine.secure_desktop_permit(),
            crossover_platform::SecureDesktopPermit::default()
        );
        // The condition passes (the prompt closes): the next request is
        // granted as ever.
        assert!(granted(&engine.handle(request_when(4, true))));
        assert!(engine.is_controlled());
    }

    /// feature/213: an injectable request — the user's desktop, or a secure
    /// desktop served for this peer — is granted exactly as before.
    #[test]
    fn a_request_this_machine_can_serve_is_granted() {
        let mut engine = engine_granted(InputGrant::FULL);
        let actions = engine.handle(request_when(3, true));
        assert!(granted(&actions), "{actions:?}");
        assert_eq!(placed_entry(&actions), Some(unaddressed_entry(0.5)));
        assert!(engine.is_controlled());
    }

    /// feature/213: the refusal does not reorder the rules ahead of it. A
    /// peer with no input grant is still told `NotPermitted`; another peer
    /// while one controls is still told `AlreadyControlled`.
    #[test]
    fn the_desktop_refusal_follows_the_earlier_rules() {
        let mut engine = engine_granted(InputGrant::default());
        let actions = engine.handle(request_when(1, false));
        assert_eq!(
            actions[0],
            send(OutboundControl::Response(ControlResponse {
                request_id: 1,
                verdict: ControlVerdict::Denied(DenyReason::NotPermitted),
            }))
        );

        let mut engine = controlled_engine();
        let _ = engine.handle(ControlEvent::InputGrant {
            session: OTHER,
            grant: InputGrant::FULL,
        });
        let _ = engine.handle(ControlEvent::SessionEstablished { session: OTHER });
        let actions = engine.handle(ControlEvent::PeerRequest {
            session: OTHER,
            request: ControlRequest {
                request_id: 9,
                entry: None,
            },
            injectable: false,
        });
        assert_eq!(
            actions,
            vec![ControlAction::Send {
                session: OTHER,
                message: OutboundControl::Response(ControlResponse {
                    request_id: 9,
                    verdict: ControlVerdict::Denied(DenyReason::AlreadyControlled),
                }),
            }]
        );
        assert!(engine.is_controlled(), "the holder's grant is untouched");
    }

    /// feature/213: the grant holder asking again while this machine can no
    /// longer serve it gives up the grant it held — releasing what it left
    /// pressed, so nothing sticks — and is refused, not refreshed.
    #[test]
    fn the_holder_re_requesting_an_unserved_desktop_is_released_and_refused() {
        let mut engine = controlled_engine();
        let _ = engine.handle(batch(1, vec![wire_left(true)]));
        let actions = engine.handle(request_when(2, false));
        assert_eq!(
            actions,
            vec![
                released(vec![PointerEvent::Button {
                    button: PointerButton::Left,
                    pressed: false,
                }]),
                send(OutboundControl::Response(ControlResponse {
                    request_id: 2,
                    verdict: ControlVerdict::Denied(DenyReason::Busy),
                })),
                ControlAction::Notify(ControlNotice::PeerControlLostToDesktop),
            ]
        );
        assert!(!engine.is_controlled());
    }

    /// feature/213, both sides: the controller asking a machine that cannot
    /// serve it is refused, returns to local having never captured, and
    /// nothing it does next is a retry — a new request needs a new crossing.
    #[test]
    fn the_controller_handles_the_desktop_refusal_as_any_denial() {
        let mut a = established_engine();
        let actions = a.handle(ControlEvent::UserRequestControl { session: SESSION });
        let request_id = sent_request_id(&actions);
        let mut b = engine_granted(InputGrant::FULL);
        let answer = b.handle(ControlEvent::PeerRequest {
            session: SESSION,
            request: ControlRequest {
                request_id,
                entry: None,
            },
            injectable: false,
        });
        let [
            ControlAction::Send {
                message: OutboundControl::Response(response),
                ..
            },
            ..,
        ] = answer.as_slice()
        else {
            panic!("B must answer: {answer:?}");
        };
        let actions = a.handle(peer(InboundControl::Response(*response)));
        assert_eq!(
            actions,
            vec![ControlAction::Notify(ControlNotice::RequestDenied(
                DenyReason::Busy
            ))]
        );
        assert!(!a.is_controlling());
        assert!(!actions.contains(&ControlAction::StartCapture));
        // The request's own timer, when it fires, is stale and does nothing.
        assert!(
            a.handle(ControlEvent::RequestTimeout {
                session: SESSION,
                request_id,
            })
            .is_empty()
        );
    }

    // ---- controller: capture, batching, hand-back ----

    /// Captured keyboard travels the same path as pointer input (ADR
    /// 0008): motion coalesces around a key, the key is a barrier and is
    /// never merged, and the batch carries both, in order, to the
    /// controlled session.
    #[test]
    fn captured_keys_coalesce_around_but_never_into_pointer_motion() {
        let mut engine = controlling_engine();
        let actions = engine.handle(ControlEvent::Captured(vec![
            InputEvent::Pointer(PointerEvent::Motion { dx: 2, dy: 0 }),
            InputEvent::Pointer(PointerEvent::Motion { dx: 3, dy: 0 }),
            InputEvent::Key(KeyEvent::press(hid::LEFT_SHIFT)),
            InputEvent::Pointer(PointerEvent::Motion { dx: 4, dy: 0 }),
        ]));
        assert_eq!(
            actions,
            vec![send(OutboundControl::Batch(InputBatch {
                sequence: 1,
                events: vec![
                    WireInputEvent::Motion { dx: 5, dy: 0 }, // the two merged
                    WireInputEvent::Key {
                        key: hid::LEFT_SHIFT,
                        pressed: true,
                        repeat: false,
                        text: None,
                    },
                    WireInputEvent::Motion { dx: 4, dy: 0 }, // not merged across the key
                ],
            }))]
        );
    }

    #[test]
    fn captured_events_are_coalesced_sequenced_and_tracked() {
        let mut engine = controlling_engine();
        let actions = engine.handle(captured(vec![
            PointerEvent::Motion { dx: 3, dy: 0 },
            PointerEvent::Motion { dx: 4, dy: 1 },
            press(PointerButton::Left),
        ]));
        assert_eq!(
            actions,
            vec![send(OutboundControl::Batch(InputBatch {
                sequence: 1,
                events: vec![
                    WireInputEvent::Motion { dx: 7, dy: 1 },
                    WireInputEvent::Button {
                        button: WireButton::Left,
                        pressed: true,
                    },
                ],
            }))]
        );

        // Sequence advances per batch.
        let actions = engine.handle(captured(vec![PointerEvent::Motion { dx: 1, dy: 1 }]));
        assert!(matches!(
            &actions[0],
            ControlAction::Send { message: OutboundControl::Batch(batch), .. } if batch.sequence == 2
        ));
    }

    #[test]
    fn captured_events_outside_remote_are_dropped() {
        let mut engine = established_engine();
        assert!(
            engine
                .handle(captured(vec![press(PointerButton::Left)]))
                .is_empty()
        );
    }

    #[test]
    fn oversized_capture_bursts_are_chunked_within_the_wire_bound() {
        use crossover_protocol::input::MAX_INPUT_BATCH_EVENTS;
        let mut engine = controlling_engine();
        // Alternating buttons cannot coalesce, forcing a large batch.
        let events: Vec<PointerEvent> = (0..(MAX_INPUT_BATCH_EVENTS + 3))
            .map(|i| PointerEvent::Button {
                button: PointerButton::Left,
                pressed: i % 2 == 0,
            })
            .collect();
        let actions = engine.handle(captured(events));
        assert_eq!(actions.len(), 2, "burst must split into two batches");
        for action in &actions {
            let ControlAction::Send {
                message: OutboundControl::Batch(batch),
                ..
            } = action
            else {
                panic!("expected only batch sends, got {action:?}");
            };
            batch.validate().expect("chunk exceeds the wire bound");
        }
    }

    #[test]
    fn hand_back_stops_capture_then_releases_then_ends() {
        let mut engine = controlling_engine();
        let _ = engine.handle(captured(vec![press(PointerButton::Left)]));

        let actions = engine.handle(ControlEvent::UserRelease);
        assert_eq!(
            actions,
            vec![
                ControlAction::StopCapture,
                send(OutboundControl::ReleaseAll(ReleaseAllInput {
                    after_sequence: 1,
                })),
                send(OutboundControl::Release(ControlRelease { entry: None })),
                ControlAction::Notify(ControlNotice::ControlEnded(ControlEndReason::HandedBack)),
            ]
        );
        assert!(!engine.is_controlling());
    }

    #[test]
    fn capture_loss_fails_closed_and_tells_both_sides() {
        let mut engine = controlling_engine();
        let _ = engine.handle(captured(vec![press(PointerButton::Right)]));

        let actions = engine.handle(ControlEvent::CaptureLost);
        assert!(actions.contains(&ControlAction::StopCapture));
        assert!(
            actions.contains(&send(OutboundControl::ReleaseAll(ReleaseAllInput {
                after_sequence: 1,
            })))
        );
        assert!(
            actions.contains(&send(OutboundControl::Release(ControlRelease {
                entry: None
            })))
        );
        assert!(!engine.is_controlling());

        // Not controlling: further loss reports are noise.
        assert!(engine.handle(ControlEvent::CaptureLost).is_empty());
    }

    #[test]
    fn disconnect_while_controlling_stops_capture() {
        let mut engine = controlling_engine();
        let actions = engine.handle(ControlEvent::SessionLost { session: SESSION });
        assert!(actions.contains(&ControlAction::StopCapture));
        assert!(
            actions.contains(&ControlAction::Notify(ControlNotice::ControlEnded(
                ControlEndReason::Disconnected
            )))
        );
        assert!(!engine.is_controlling());
    }

    #[test]
    fn revocation_by_the_controlled_machine_stops_capture() {
        let mut engine = controlling_engine();
        let actions = engine.handle(peer(InboundControl::Release(None)));
        assert_eq!(actions[0], ControlAction::StopCapture);
        assert!(!engine.is_controlling());
    }

    // ---- controlled: injection, sequencing, release (FR-4.4) ----

    // ---- input grants (ADR 0021) ----------------------------------------

    /// An engine with [`SESSION`] established and its peer holding `grant`.
    fn engine_granted(grant: InputGrant) -> ControlEngine {
        let mut engine = ControlEngine::new(ControlConfig::default());
        let _ = engine.handle(ControlEvent::InputGrant {
            session: SESSION,
            grant,
        });
        let _ = engine.handle(ControlEvent::SessionEstablished { session: SESSION });
        engine
    }

    fn request(request_id: u64) -> ControlEvent {
        peer(InboundControl::Request(ControlRequest {
            request_id,
            entry: None,
        }))
    }

    fn batch(sequence: u64, events: Vec<WireInputEvent>) -> ControlEvent {
        peer(InboundControl::Batch(InputBatch { sequence, events }))
    }

    fn wire_key(key: u16, pressed: bool) -> WireInputEvent {
        WireInputEvent::Key {
            key,
            pressed,
            repeat: false,
            text: None,
        }
    }

    fn wire_left(pressed: bool) -> WireInputEvent {
        WireInputEvent::Button {
            button: WireButton::Left,
            pressed,
        }
    }

    /// A peer this machine's user has not granted input is refused, and
    /// told why — `NotPermitted`, not a timeout and not `Busy` — and this
    /// side reports it. No grant is taken.
    #[test]
    fn a_peer_with_no_input_grant_is_refused_not_permitted() {
        let mut engine = engine_granted(InputGrant::default());
        let actions = engine.handle(request(7));
        assert_eq!(
            actions,
            vec![
                send(OutboundControl::Response(ControlResponse {
                    request_id: 7,
                    verdict: ControlVerdict::Denied(DenyReason::NotPermitted),
                })),
                ControlAction::Notify(ControlNotice::PeerRequestNotPermitted),
            ]
        );
        assert!(!engine.is_controlled());
    }

    /// A session nobody has published a grant for is granted nothing —
    /// fail closed, and a lost session's grant does not outlive it.
    #[test]
    fn an_unpublished_or_lost_grant_grants_nothing() {
        let mut engine = ControlEngine::new(ControlConfig::default());
        let _ = engine.handle(ControlEvent::SessionEstablished { session: SESSION });
        assert!(!granted(&engine.handle(request(1))));

        let mut engine = established_engine();
        let _ = engine.handle(ControlEvent::SessionLost { session: SESSION });
        let _ = engine.handle(ControlEvent::SessionEstablished { session: SESSION });
        assert!(!granted(&engine.handle(request(2))));
    }

    /// "May point but not type": a keyboard-only grant takes control, its
    /// keys are injected, its pointer events are dropped — reported once
    /// per grant, never per event — and a dropped press is never part of
    /// the held belief, so it can never be left stuck.
    #[test]
    fn a_grant_carries_only_the_kinds_it_permits() {
        let mut engine = engine_granted(InputGrant {
            keyboard: true,
            mouse: false,
            ..InputGrant::default()
        });
        assert!(granted(&engine.handle(request(1))));

        let actions = engine.handle(batch(
            1,
            vec![
                WireInputEvent::Motion { dx: 3, dy: 4 },
                wire_left(true),
                wire_key(hid::LEFT_SHIFT, true),
            ],
        ));
        assert_eq!(
            actions,
            vec![
                ControlAction::Notify(ControlNotice::PeerInputFiltered),
                ControlAction::Inject(vec![InputEvent::Key(KeyEvent {
                    key: hid::LEFT_SHIFT,
                    pressed: true,
                    repeat: false,
                    text: None,
                })]),
            ]
        );
        // Filtered again, but not reported again.
        assert!(engine.handle(batch(2, vec![wire_left(false)])).is_empty());
        // Nothing pointer-shaped was ever held: a hand-back releases only
        // the key.
        let released = engine.handle(peer(InboundControl::ReleaseAll(ReleaseAllInput {
            after_sequence: 2,
        })));
        assert_eq!(
            released,
            vec![ControlAction::ReleaseHeld(vec![InputEvent::Key(
                KeyEvent::release(hid::LEFT_SHIFT)
            )])]
        );
    }

    /// Withdrawing both kinds from a peer controlling this machine ends its
    /// control at once, as the escape chord would: everything it held is
    /// released, it is told, and this side reports why.
    #[test]
    fn withdrawing_every_kind_mid_control_releases_and_hands_back() {
        let mut engine = controlled_engine();
        let _ = engine.handle(batch(
            1,
            vec![wire_left(true), wire_key(hid::LEFT_SHIFT, true)],
        ));

        let actions = engine.handle(ControlEvent::InputGrant {
            session: SESSION,
            grant: InputGrant::default(),
        });
        assert_eq!(
            actions,
            vec![
                ControlAction::ReleaseHeld(vec![
                    InputEvent::Pointer(PointerEvent::Button {
                        button: PointerButton::Left,
                        pressed: false,
                    }),
                    InputEvent::Key(KeyEvent::release(hid::LEFT_SHIFT)),
                ]),
                send(OutboundControl::Release(ControlRelease { entry: None })),
                ControlAction::Notify(ControlNotice::PeerControlNotPermitted),
            ]
        );
        assert!(!engine.is_controlled());
    }

    /// Withdrawing one kind keeps control but releases what that kind held
    /// down, and stops it from then on.
    #[test]
    fn withdrawing_one_kind_releases_only_what_it_held() {
        let mut engine = controlled_engine();
        let _ = engine.handle(batch(
            1,
            vec![wire_left(true), wire_key(hid::LEFT_SHIFT, true)],
        ));

        let actions = engine.handle(ControlEvent::InputGrant {
            session: SESSION,
            grant: InputGrant {
                keyboard: false,
                mouse: true,
                ..InputGrant::default()
            },
        });
        assert_eq!(
            actions,
            vec![ControlAction::ReleaseHeld(vec![InputEvent::Key(
                KeyEvent::release(hid::LEFT_SHIFT)
            )])]
        );
        assert!(
            engine.is_controlled(),
            "losing one kind must not end control"
        );

        // Keys are dropped from now on; the pointer still works.
        let actions = engine.handle(batch(
            2,
            vec![wire_key(hid::LEFT_SHIFT, true), wire_left(false)],
        ));
        assert!(actions.contains(&ControlAction::Notify(ControlNotice::PeerInputFiltered)));
        assert!(
            actions.contains(&ControlAction::Inject(vec![InputEvent::Pointer(
                PointerEvent::Button {
                    button: PointerButton::Left,
                    pressed: false,
                }
            )]))
        );
    }

    #[test]
    fn granted_input_is_injected_and_tracked() {
        let mut engine = controlled_engine();
        let actions = engine.handle(peer(InboundControl::Batch(InputBatch {
            sequence: 1,
            events: vec![
                WireInputEvent::Motion { dx: 5, dy: 5 },
                WireInputEvent::Button {
                    button: WireButton::Left,
                    pressed: true,
                },
            ],
        })));
        assert_eq!(
            actions,
            vec![inject(vec![
                PointerEvent::Motion { dx: 5, dy: 5 },
                press(PointerButton::Left),
            ])]
        );
    }

    #[test]
    fn input_without_a_grant_terminates_the_session() {
        let mut engine = established_engine();
        let actions = engine.handle(peer(InboundControl::Batch(InputBatch {
            sequence: 1,
            events: vec![WireInputEvent::Motion { dx: 1, dy: 1 }],
        })));
        assert!(
            matches!(&actions[0], ControlAction::Terminate { .. }),
            "authenticated is not entitled to inject: {actions:?}"
        );
    }

    #[test]
    fn sequence_regression_terminates_the_session() {
        let mut engine = controlled_engine();
        let batch = |sequence| {
            peer(InboundControl::Batch(InputBatch {
                sequence,
                events: vec![WireInputEvent::Motion { dx: 1, dy: 1 }],
            }))
        };
        let _ = engine.handle(batch(1));
        let _ = engine.handle(batch(2));
        let actions = engine.handle(batch(2)); // duplicate
        assert!(matches!(&actions[0], ControlAction::Terminate { .. }));
    }

    #[test]
    fn hand_back_releases_everything_the_peer_left_held() {
        let mut engine = controlled_engine();
        let _ = engine.handle(peer(InboundControl::Batch(InputBatch {
            sequence: 1,
            events: vec![
                WireInputEvent::Button {
                    button: WireButton::Left,
                    pressed: true,
                },
                WireInputEvent::Button {
                    button: WireButton::X2,
                    pressed: true,
                },
            ],
        })));

        // The controller's explicit ReleaseAllInput releases the belief…
        let actions = engine.handle(peer(InboundControl::ReleaseAll(ReleaseAllInput {
            after_sequence: 1,
        })));
        assert_eq!(
            actions,
            vec![released(vec![
                PointerEvent::Button {
                    button: PointerButton::Left,
                    pressed: false,
                },
                PointerEvent::Button {
                    button: PointerButton::X2,
                    pressed: false,
                },
            ])]
        );

        // …and the following ControlRelease finds nothing left to do.
        let actions = engine.handle(peer(InboundControl::Release(None)));
        assert_eq!(
            actions,
            vec![ControlAction::Notify(ControlNotice::PeerReleasedControl)]
        );
        assert!(!engine.is_controlled());
    }

    #[test]
    fn disconnect_mid_drag_releases_locally() {
        // FR-4.4's canonical scenario: the controller vanishes while a
        // button is held. The destination must synthesize the release
        // from its own records.
        let mut engine = controlled_engine();
        let _ = engine.handle(peer(InboundControl::Batch(InputBatch {
            sequence: 1,
            events: vec![WireInputEvent::Button {
                button: WireButton::Left,
                pressed: true,
            }],
        })));

        let actions = engine.handle(ControlEvent::SessionLost { session: SESSION });
        assert!(actions.contains(&released(vec![PointerEvent::Button {
            button: PointerButton::Left,
            pressed: false,
        }])));
        assert!(!engine.is_controlled());
    }

    #[test]
    fn revoking_the_peer_releases_and_notifies_it() {
        let mut engine = controlled_engine();
        let _ = engine.handle(peer(InboundControl::Batch(InputBatch {
            sequence: 1,
            events: vec![WireInputEvent::Button {
                button: WireButton::Middle,
                pressed: true,
            }],
        })));

        let actions = engine.handle(ControlEvent::UserRelease);
        assert_eq!(
            actions,
            vec![
                released(vec![PointerEvent::Button {
                    button: PointerButton::Middle,
                    pressed: false,
                }]),
                send(OutboundControl::Release(ControlRelease { entry: None })),
                ControlAction::Notify(ControlNotice::PeerControlRevoked),
            ]
        );
        assert!(!engine.is_controlled());
    }

    #[test]
    fn a_secure_desktop_releases_the_peer_and_reports_distinctly() {
        // feature/87: when the input desktop switches to a secure one (a UAC
        // prompt), the controlled side gives up the grant exactly like a
        // revoke — drains what it holds and tells the peer, so the controller
        // returns to local and un-hides its cursor — but reports it distinctly
        // so a headless log says why rather than looking like a user revoke.
        let mut engine = controlled_engine();
        let _ = engine.handle(peer(InboundControl::Batch(InputBatch {
            sequence: 1,
            events: vec![WireInputEvent::Button {
                button: WireButton::Left,
                pressed: true,
            }],
        })));

        let actions = engine.handle(ControlEvent::InputDesktopUnavailable);
        assert_eq!(
            actions,
            vec![
                released(vec![PointerEvent::Button {
                    button: PointerButton::Left,
                    pressed: false,
                }]),
                send(OutboundControl::Release(ControlRelease { entry: None })),
                ControlAction::Notify(ControlNotice::PeerControlLostToDesktop),
            ]
        );
        assert!(!engine.is_controlled());

        // No peer holds control now, so a second desktop event is a no-op.
        assert!(
            engine
                .handle(ControlEvent::InputDesktopUnavailable)
                .is_empty()
        );
    }

    #[test]
    fn a_display_turning_off_releases_the_peer_and_reports_distinctly() {
        let mut engine = controlled_engine();
        let _ = engine.handle(peer(InboundControl::Batch(InputBatch {
            sequence: 1,
            events: vec![WireInputEvent::Button {
                button: WireButton::Left,
                pressed: true,
            }],
        })));

        let actions = engine.handle(ControlEvent::DisplayOff);
        assert_eq!(
            actions,
            vec![
                released(vec![PointerEvent::Button {
                    button: PointerButton::Left,
                    pressed: false,
                }]),
                send(OutboundControl::Release(ControlRelease { entry: None })),
                ControlAction::Notify(ControlNotice::PeerControlLostToDisplayOff),
            ]
        );
        assert!(!engine.is_controlled());

        // Input in flight from before the peer saw the release is dropped,
        // so even a release that is slow to arrive ends local injection.
        assert!(
            engine
                .handle(peer(InboundControl::Batch(InputBatch {
                    sequence: 2,
                    events: vec![WireInputEvent::Button {
                        button: WireButton::Left,
                        pressed: true,
                    }],
                })))
                .is_empty()
        );
        assert!(engine.handle(ControlEvent::DisplayOff).is_empty());
    }

    #[test]
    fn a_display_turning_off_leaves_this_machines_own_control_alone() {
        // The user may be working on the peer while this screen idles off.
        let mut engine = controlling_engine();
        assert!(engine.handle(ControlEvent::DisplayOff).is_empty());
        assert!(engine.is_controlling());
    }

    #[test]
    fn local_input_reclaims_the_peers_grant_to_neutral() {
        // ADR 0009: genuine local input while a peer controls this machine
        // means the user is here — give up the grant exactly like the secure-
        // desktop path (drain what we hold, tell the peer to release, which
        // returns it to local) but report it distinctly so a headless log says
        // the user reclaimed rather than a secure prompt intervening. Control
        // comes to rest in neutral: nothing moves to the peer.
        let mut engine = controlled_engine();
        let _ = engine.handle(peer(InboundControl::Batch(InputBatch {
            sequence: 1,
            events: vec![WireInputEvent::Button {
                button: WireButton::Left,
                pressed: true,
            }],
        })));

        let actions = engine.handle(ControlEvent::LocalInputReclaim);
        assert_eq!(
            actions,
            vec![
                released(vec![PointerEvent::Button {
                    button: PointerButton::Left,
                    pressed: false,
                }]),
                send(OutboundControl::Release(ControlRelease { entry: None })),
                ControlAction::Notify(ControlNotice::PeerControlReclaimedLocally),
            ]
        );
        assert!(!engine.is_controlled());
        // Neutral: this machine is not driving the peer either.
        assert!(!engine.is_controlling());

        // No peer holds control now, so a second reclaim is a no-op.
        assert!(engine.handle(ControlEvent::LocalInputReclaim).is_empty());
    }

    /// Keyboard through the engine (ADR 0008): a granted key batch injects
    /// as key events, and a disconnect mid-hold synthesizes their releases
    /// from the engine's own belief — a stuck modifier is the same
    /// release-blocking defect class as a stuck button (FR-4.4).
    #[test]
    fn granted_keys_are_injected_and_released_on_disconnect() {
        let mut engine = controlled_engine();
        // The peer presses Left Control and holds it, then 'a' with text.
        let actions = engine.handle(peer(InboundControl::Batch(InputBatch {
            sequence: 1,
            events: vec![
                WireInputEvent::Key {
                    key: hid::LEFT_CONTROL,
                    pressed: true,
                    repeat: false,
                    text: None,
                },
                WireInputEvent::Key {
                    key: hid::A,
                    pressed: true,
                    repeat: false,
                    text: Some("a".to_owned()),
                },
            ],
        })));
        assert_eq!(
            actions,
            vec![ControlAction::Inject(vec![
                InputEvent::Key(KeyEvent::press(hid::LEFT_CONTROL)),
                InputEvent::Key(KeyEvent {
                    key: hid::A,
                    pressed: true,
                    repeat: false,
                    text: Some("a".to_owned()),
                }),
            ])]
        );

        // The session drops with both keys still held. The engine releases
        // them from its own record, in ascending usage order (NFR-2).
        let actions = engine.handle(ControlEvent::SessionLost { session: SESSION });
        assert!(actions.contains(&ControlAction::ReleaseHeld(vec![
            InputEvent::Key(KeyEvent::release(hid::A)), // 0x04
            InputEvent::Key(KeyEvent::release(hid::LEFT_CONTROL)), // 0xE0
        ])));
        assert!(!engine.is_controlled());
    }

    // ---- complete mediation: per-session grant identity (FR-2.3) ----

    /// The security property this whole design exists for: while one
    /// session legitimately controls this machine, input from a
    /// *different* trusted session is never injected — it terminates the
    /// intruding session instead. No riding another peer's grant.
    #[test]
    fn input_from_a_non_granting_session_is_rejected() {
        let mut engine = controlled_engine(); // SESSION controls us
        // A batch from a different established session.
        let _ = engine.handle(ControlEvent::SessionEstablished { session: OTHER });
        let actions = engine.handle(peer_from(
            OTHER,
            InboundControl::Batch(InputBatch {
                sequence: 1,
                events: vec![WireInputEvent::Button {
                    button: WireButton::Left,
                    pressed: true,
                }],
            }),
        ));
        match &actions[0] {
            ControlAction::Terminate { session, .. } => assert_eq!(*session, OTHER),
            other => panic!("intruder input must terminate its own session, got {other:?}"),
        }
        assert!(
            !actions
                .iter()
                .any(|a| matches!(a, ControlAction::Inject(_))),
            "intruder input must never be injected"
        );

        // The legitimate controller's input is still injected.
        let actions = engine.handle(peer(InboundControl::Batch(InputBatch {
            sequence: 1,
            events: vec![WireInputEvent::Button {
                button: WireButton::Right,
                pressed: true,
            }],
        })));
        assert_eq!(actions, vec![inject(vec![press(PointerButton::Right)])]);
    }

    /// A grant arriving from a session other than the one we requested is
    /// undone against *that* session, and we do not adopt it.
    #[test]
    fn a_grant_from_the_wrong_session_is_undone_not_adopted() {
        let mut engine = established_engine();
        let _ = engine.handle(ControlEvent::SessionEstablished { session: OTHER });
        let request_id =
            sent_request_id(&engine.handle(ControlEvent::UserRequestControl { session: SESSION }));

        // OTHER answers Granted to a request it was never sent.
        let actions = engine.handle(peer_from(
            OTHER,
            InboundControl::Response(ControlResponse {
                request_id,
                verdict: ControlVerdict::Granted,
            }),
        ));
        assert_eq!(
            actions,
            vec![ControlAction::Send {
                session: OTHER,
                message: OutboundControl::Release(ControlRelease { entry: None }),
            }],
            "a grant from the wrong session must be undone against it"
        );
        assert!(
            !engine.is_controlling(),
            "we must not adopt the stray grant"
        );
    }

    /// Two peers can each hold a grant in opposite directions at once:
    /// this machine controls SESSION while OTHER is denied control of us
    /// only if we are being controlled — but controlling and being
    /// controlled are independent axes, so verify a batch from the peer
    /// we *control* (not one controlling us) is rejected.
    #[test]
    fn a_batch_from_the_peer_we_control_is_rejected() {
        let mut engine = controlling_engine(); // we control SESSION
        // SESSION is the peer we drive; it holds no grant over us. If it
        // sends input, that is a violation.
        let actions = engine.handle(peer(InboundControl::Batch(InputBatch {
            sequence: 1,
            events: vec![WireInputEvent::Motion { dx: 1, dy: 1 }],
        })));
        assert!(matches!(&actions[0], ControlAction::Terminate { .. }));
        assert!(engine.is_controlling(), "our own control is unaffected");
    }

    // ---- seamless edge transfer (ADR 0009) ----

    /// The wire entry point a grant or release asks the driver to place
    /// the cursor at — the whole value, so an assertion is on the bytes the
    /// peer sent rather than on a fraction extracted from them.
    fn placed_entry(actions: &[ControlAction]) -> Option<EntryPoint> {
        actions.iter().find_map(|a| match a {
            ControlAction::PlaceCursor(entry) => Some(entry.clone()),
            _ => None,
        })
    }

    /// An **unaddressed** wire entry point arriving on the receiver's
    /// `Left` edge — what an implicit (`--left`/`--right`) sender puts on
    /// the wire, on every crossing (ADR 0018).
    fn unaddressed_entry(fraction: f64) -> EntryPoint {
        EntryPoint::unaddressed(WireEdge::Left, EdgeFraction::new(fraction).to_wire())
    }

    /// A detected crossing from an **implicit** arrangement: no
    /// destination named, revision 0, arriving on the receiver's `edge`.
    ///
    /// `edge` is the receiver's, already: `crossing::derive` mirrors the
    /// local edge to the facing one when it builds the span, so a left
    /// member's `Right`-edge span carries `Edge::Left` here. The engine
    /// must copy that through untouched — see `wire_entry_point`.
    fn unaddressed_crossing(fraction: f64, edge: Edge) -> DetectedCrossing {
        DetectedCrossing {
            target: CrossTarget {
                device: None,
                monitor: None,
                edge,
            },
            position: EdgeFraction::new(fraction),
            layout_revision: 0,
        }
    }

    /// A detected crossing from a **drawn** arrangement: the peer's screen
    /// named, and the revision it was derived under.
    fn drawn_crossing(
        monitor: &str,
        edge: Edge,
        fraction: f64,
        layout_revision: u64,
    ) -> DetectedCrossing {
        DetectedCrossing {
            target: CrossTarget {
                device: Some(crossover_topology::DeviceId::from_bytes([0x22; 16])),
                monitor: Some(crossover_topology::MonitorId::new(monitor).expect("a valid id")),
                edge,
            },
            position: EdgeFraction::new(fraction),
            layout_revision,
        }
    }

    fn sent_request(actions: &[ControlAction]) -> ControlRequest {
        actions
            .iter()
            .find_map(|a| match a {
                ControlAction::Send {
                    message: OutboundControl::Request(r),
                    ..
                } => Some(r.clone()),
                _ => None,
            })
            .expect("no request sent")
    }

    /// An implicit crossing goes out unaddressed, and its edge is the
    /// *receiver's* (docs/PROTOCOL.md §6.1).
    ///
    /// The engine's own share of that: it must copy the target edge onto
    /// the wire **unchanged**. A left member's span sits on its own
    /// `Right` edge and `crossing::derive` records the facing `Left` as
    /// the target, so `Left` is what arrives here and `Left` is what must
    /// go out. Pinned as a literal `WireEdge`, never built by calling the
    /// code under test, so a re-introduced `opposite()` and an inverted
    /// `to_wire` both fail.
    ///
    /// What this test does **not** cover is the pairing itself — that a
    /// `Right`-edge seam yields a `Left` target in the first place. That
    /// belongs to the derivation and is pinned there
    /// (`crossing`'s `a_cursor_on_two_edges_at_once_...`, in both axes),
    /// and end to end over a real detector by `control_driver`'s
    /// `a_drawn_seam_sends_a_fully_addressed_entry_point`, which starts
    /// from a cursor on a `Right`-edge seam and asserts `WireEdge::Left`
    /// on the frame. The two halves together are the whole chain; this one
    /// alone would pass on a sender that mirrored twice.
    #[test]
    fn an_edge_leave_requests_control_carrying_the_crossing_position() {
        let mut engine = established_engine();
        let actions = engine.handle(ControlEvent::EdgeLeave {
            session: SESSION,
            crossing: unaddressed_crossing(0.5, Edge::Left),
        });
        assert_eq!(
            sent_request(&actions).entry,
            Some(EntryPoint {
                monitor: String::new(),
                edge: WireEdge::Left,
                fraction: EdgeFraction::new(0.5).to_wire(),
                layout_revision: 0,
            })
        );
        // A console request carries no position, but is otherwise identical.
        let mut engine = established_engine();
        let actions = engine.handle(ControlEvent::UserRequestControl { session: SESSION });
        assert_eq!(sent_request(&actions).entry, None);
    }

    /// A **drawn** crossing carries the peer's real screen and the
    /// revision it was derived under, and still does not mirror its edge.
    ///
    /// The literals are the whole test: a span on this machine's `Bottom`
    /// edge arrives on the peer's `Top`, which is a shape the side model
    /// could not express at all — so a mirroring bug here cannot hide
    /// behind Left/Right symmetry the way it could before ADR 0018.
    #[test]
    fn a_drawn_edge_leave_carries_the_destination_and_the_revision() {
        let mut engine = established_engine();
        let actions = engine.handle(ControlEvent::EdgeLeave {
            session: SESSION,
            crossing: drawn_crossing(r"\\.\DISPLAY2", Edge::Top, 0.25, 7),
        });
        assert_eq!(
            sent_request(&actions).entry,
            Some(EntryPoint {
                monitor: r"\\.\DISPLAY2".to_owned(),
                edge: WireEdge::Top,
                fraction: EdgeFraction::new(0.25).to_wire(),
                layout_revision: 7,
            })
        );
    }

    #[test]
    fn granting_an_edge_request_places_the_cursor_at_the_entry_fraction() {
        let mut engine = established_engine();
        let actions = engine.handle(peer(InboundControl::Request(ControlRequest {
            request_id: 1,
            entry: Some(unaddressed_entry(0.25)),
        })));
        assert!(granted(&actions));
        assert_eq!(
            placed_entry(&actions),
            Some(unaddressed_entry(0.25)),
            "the grant must hand the driver the entry point it was asked for"
        );
        assert!(engine.is_controlled());

        // A console grant places nothing.
        let mut engine = established_engine();
        let actions = engine.handle(peer(InboundControl::Request(ControlRequest {
            request_id: 1,
            entry: None,
        })));
        assert!(granted(&actions));
        assert!(placed_entry(&actions).is_none());
    }

    #[test]
    fn an_edge_return_revokes_with_the_position_and_the_controller_places_its_cursor() {
        // Controlled side: reaching the linked edge returns control,
        // carrying where the cursor left on the release.
        let mut engine = controlled_engine();
        let position = EdgeFraction::new(0.75);
        let actions = engine.handle(ControlEvent::EdgeReturn {
            crossing: unaddressed_crossing(0.75, Edge::Left),
        });
        let release_entry = actions
            .iter()
            .find_map(|a| match a {
                ControlAction::Send {
                    message: OutboundControl::Release(m),
                    ..
                } => Some(m.entry.clone()),
                _ => None,
            })
            .expect("no release sent on return");
        // The receiver's `Left`, pinned as a literal `WireEdge` — see the
        // leave test above for why this is not built by calling the code
        // under test.
        assert_eq!(
            release_entry,
            Some(EntryPoint::unaddressed(WireEdge::Left, position.to_wire()))
        );
        assert!(!engine.is_controlled());

        // Controller side: receiving that release stops capture and places
        // its own cursor at the matching height (ADR 0009).
        let mut controller = controlling_engine();
        let actions = controller.handle(peer(InboundControl::Release(Some(
            EntryPoint::unaddressed(WireEdge::Left, position.to_wire()),
        ))));
        assert!(actions.contains(&ControlAction::StopCapture));
        assert_eq!(
            placed_entry(&actions),
            Some(unaddressed_entry(0.75)),
            "the controller did not place its cursor at the returning entry point"
        );
        assert!(!controller.is_controlling());

        // A console revoke/hand-back carries no position, so no placement.
        let mut controller = controlling_engine();
        let actions = controller.handle(peer(InboundControl::Release(None)));
        assert!(actions.contains(&ControlAction::StopCapture));
        assert!(placed_entry(&actions).is_none());
    }

    // ---- graceful transition: the revoke race (ADR 0009) ----

    #[test]
    fn in_flight_input_after_a_return_is_dropped_not_terminated() {
        // A is controlled by SESSION, then reclaims (edge return / revoke).
        let mut engine = controlled_engine();
        let _ = engine.handle(ControlEvent::UserRelease);
        assert!(!engine.is_controlled());

        // A batch still in flight from SESSION — sent before it saw the
        // release — is dropped: not injected, and not a session kill.
        let actions = engine.handle(peer(InboundControl::Batch(InputBatch {
            sequence: 9,
            events: vec![WireInputEvent::Motion { dx: 1, dy: 1 }],
        })));
        assert!(
            actions.is_empty(),
            "in-flight input after a return must be silently dropped: {actions:?}"
        );

        // Once SESSION re-requests, the grace ends and the grant flow
        // resumes normally.
        let actions = engine.handle(peer(InboundControl::Request(ControlRequest {
            request_id: 2,
            entry: None,
        })));
        assert!(granted(&actions));
        let actions = engine.handle(peer(InboundControl::Batch(InputBatch {
            sequence: 1,
            events: vec![WireInputEvent::Button {
                button: WireButton::Left,
                pressed: true,
            }],
        })));
        assert_eq!(actions, vec![inject(vec![press(PointerButton::Left)])]);
    }

    // ---- graceful transition: the late-answer desync (feature/139) ----

    /// The messages an action list asks to put on the wire, as the peer
    /// engine will receive them.
    fn wire_messages(actions: Vec<ControlAction>) -> Vec<InboundControl> {
        actions
            .into_iter()
            .filter_map(|action| match action {
                ControlAction::Send { session, message } => {
                    assert_eq!(session, SESSION, "a link test has exactly one peer");
                    Some(match message {
                        OutboundControl::Request(r) => InboundControl::Request(r),
                        OutboundControl::Response(r) => InboundControl::Response(r),
                        OutboundControl::Release(m) => InboundControl::Release(m.entry),
                        OutboundControl::Batch(b) => InboundControl::Batch(b),
                        OutboundControl::ReleaseAll(r) => InboundControl::ReleaseAll(r),
                    })
                }
                _ => None,
            })
            .collect()
    }

    fn notices(actions: &[ControlAction]) -> Vec<ControlNotice> {
        actions
            .iter()
            .filter_map(|action| match action {
                ControlAction::Notify(notice) => Some(*notice),
                _ => None,
            })
            .collect()
    }

    /// The 2026-08-19 hardware desync, deterministically, over two engines
    /// linked by hand-flushed queues.
    ///
    /// B crosses the edge; A is slow to answer, so B's request times out and
    /// B crosses again — and only *then* does A get to both requests. On the
    /// unfixed engine A granted the first and denied the second with
    /// `AlreadyControlled` — denying the very session holding its grant —
    /// while B, having moved on, un-did the grant it no longer wanted. The
    /// two machines locked each other out for seconds.
    ///
    /// The invariant: with no further user input, the two engines converge on
    /// one belief about who controls whom, and B ends able to cross.
    #[test]
    fn a_late_answer_after_a_timeout_and_retry_still_converges() {
        let mut a = established_engine(); // the answering side
        let mut b = established_engine(); // the requesting side
        let mut to_a: Vec<InboundControl> = Vec::new();
        let mut to_b: Vec<InboundControl> = Vec::new();
        let mut b_notices: Vec<ControlNotice> = Vec::new();
        let crossing = unaddressed_crossing(0.5, Edge::Left);

        // 1. B's cursor reaches the linked edge: request #1 goes out. A is
        //    busy behind its own inbound queue and does not process it yet.
        let actions = b.handle(ControlEvent::EdgeLeave {
            session: SESSION,
            crossing: crossing.clone(),
        });
        let request_id = sent_request_id(&actions);
        to_a.extend(wire_messages(actions));

        // 2. B's request timer comes due before any answer arrives.
        let actions = b.handle(ControlEvent::RequestTimeout {
            session: SESSION,
            request_id,
        });
        b_notices.extend(notices(&actions));
        to_a.extend(wire_messages(actions));
        assert!(b_notices.contains(&ControlNotice::RequestTimedOut));

        // 3. Back on local control, B crosses the edge again: request #2.
        let actions = b.handle(ControlEvent::EdgeLeave {
            session: SESSION,
            crossing: crossing.clone(),
        });
        to_a.extend(wire_messages(actions));

        // 4. A now works through everything B sent, in order, and the link
        //    runs until it falls quiet — no further user input anywhere.
        for _ in 0..8 {
            if to_a.is_empty() && to_b.is_empty() {
                break;
            }
            for message in std::mem::take(&mut to_a) {
                to_b.extend(wire_messages(a.handle(peer(message))));
            }
            for message in std::mem::take(&mut to_b) {
                let actions = b.handle(peer(message));
                b_notices.extend(notices(&actions));
                to_a.extend(wire_messages(actions));
            }
        }
        assert!(
            to_a.is_empty() && to_b.is_empty(),
            "the link never fell quiet: to_a={to_a:?} to_b={to_b:?}"
        );

        // The invariant: one shared belief, and it is the one B asked for.
        assert!(
            b.is_controlling(),
            "B asked twice and must end up controlling A"
        );
        assert_eq!(
            a.controlled_session_for_test(),
            Some(SESSION),
            "A must believe the session driving it is B's"
        );
        assert!(
            !b_notices
                .iter()
                .any(|notice| matches!(notice, ControlNotice::RequestDenied(_))),
            "B must not be left holding a denial it cannot act on: {b_notices:?}"
        );

        // And the belief is usable: B's input crosses and injects on A
        // rather than terminating an honest session.
        let messages = wire_messages(b.handle(captured(vec![press(PointerButton::Left)])));
        assert!(!messages.is_empty(), "B captured nothing to send");
        for message in messages {
            let actions = a.handle(peer(message));
            assert!(
                actions
                    .iter()
                    .any(|action| matches!(action, ControlAction::Inject(_))),
                "A did not inject B's input: {actions:?}"
            );
            assert!(
                !actions
                    .iter()
                    .any(|action| matches!(action, ControlAction::Terminate { .. })),
                "A terminated the session that legitimately holds its grant: {actions:?}"
            );
        }
    }

    /// A full drawn round trip across two engines: B crosses onto A's
    /// named screen, A grants and is asked to place there; A's user
    /// reclaims by crossing back onto B's named screen, and B is asked to
    /// place there.
    ///
    /// The point is the **pair of entry points**, asserted as literals.
    /// Each names the *other* machine's screen and the edge the cursor
    /// arrives on there, and both carry the one revision the arrangement
    /// has — so a mirroring bug, an id swap, or a lost revision is a
    /// failure here, on the path a real transfer takes, rather than
    /// something only the unit tests could catch.
    #[test]
    fn two_engines_exchange_drawn_entry_points_in_the_receiver_s_terms() {
        const REVISION: u64 = 12;
        let mut a = established_engine(); // A holds the screen "A-RIGHT"
        let mut b = established_engine(); // B holds the screen "B-LEFT"

        // 1. B's cursor reaches the seam and arrives on A's screen, at A's
        //    left edge. B requests control of A.
        let out = b.handle(ControlEvent::EdgeLeave {
            session: SESSION,
            crossing: drawn_crossing("A-RIGHT", Edge::Left, 0.25, REVISION),
        });
        let request = sent_request(&out);
        assert_eq!(
            request.entry,
            Some(EntryPoint {
                monitor: "A-RIGHT".to_owned(),
                edge: WireEdge::Left,
                fraction: EdgeFraction::new(0.25).to_wire(),
                layout_revision: REVISION,
            }),
            "B addressed the crossing in its own terms rather than A's"
        );

        // 2. A grants, and is asked to place its cursor at exactly what B
        //    sent — the engine passes the wire value through untouched, so
        //    the driver decides what it can honour.
        let granted_actions = a.handle(peer(InboundControl::Request(request)));
        assert!(granted(&granted_actions));
        assert_eq!(placed_entry(&granted_actions), request_entry(&out));
        assert!(a.is_controlled());

        // 2b. The grant reaches B, which starts driving.
        for message in wire_messages(granted_actions) {
            let _ = b.handle(peer(message));
        }
        assert!(b.is_controlling());

        // 3. A's user reclaims by crossing back, arriving on B's screen at
        //    B's right edge — the mirror of step 1, and the same revision.
        let back = a.handle(ControlEvent::EdgeReturn {
            crossing: drawn_crossing("B-LEFT", Edge::Right, 0.25, REVISION),
        });
        let release_entry = back
            .iter()
            .find_map(|action| match action {
                ControlAction::Send {
                    message: OutboundControl::Release(m),
                    ..
                } => Some(m.entry.clone()),
                _ => None,
            })
            .expect("no release sent on the return");
        assert_eq!(
            release_entry,
            Some(EntryPoint {
                monitor: "B-LEFT".to_owned(),
                edge: WireEdge::Right,
                fraction: EdgeFraction::new(0.25).to_wire(),
                layout_revision: REVISION,
            })
        );
        assert!(!a.is_controlled());

        // 4. B stops capturing and places on the screen A named.
        let closing = b.handle(peer(InboundControl::Release(release_entry.clone())));
        assert!(closing.contains(&ControlAction::StopCapture));
        assert_eq!(placed_entry(&closing), release_entry);
        assert!(!b.is_controlling());
    }

    /// The `entry` of the request an action list sends.
    fn request_entry(actions: &[ControlAction]) -> Option<EntryPoint> {
        sent_request(actions).entry
    }

    #[test]
    fn the_drop_grace_is_scoped_to_the_released_session() {
        // Releasing SESSION's grant must not excuse a *different* ungranted
        // session: complete mediation still fails closed for it (FR-2.3).
        let mut engine = controlled_engine();
        let _ = engine.handle(ControlEvent::SessionEstablished { session: OTHER });
        let _ = engine.handle(ControlEvent::UserRelease); // release SESSION

        let actions = engine.handle(peer_from(
            OTHER,
            InboundControl::Batch(InputBatch {
                sequence: 1,
                events: vec![WireInputEvent::Motion { dx: 1, dy: 1 }],
            }),
        ));
        assert!(
            matches!(&actions[0], ControlAction::Terminate { session, .. } if *session == OTHER),
            "an unrelated ungranted session must still terminate: {actions:?}"
        );

        // SESSION's own in-flight input, meanwhile, is dropped.
        let actions = engine.handle(peer(InboundControl::Batch(InputBatch {
            sequence: 9,
            events: vec![WireInputEvent::Motion { dx: 1, dy: 1 }],
        })));
        assert!(actions.is_empty());
    }

    // ---- fault injection: the Phase 3 exit criterion ----

    /// Model of the two sides' observable obligations, maintained by
    /// replaying the engine's actions exactly as a driver would.
    #[derive(Default)]
    struct Model {
        capture_active: bool,
        injected: InputState,
    }

    impl Model {
        fn apply(&mut self, actions: &[ControlAction]) {
            for action in actions {
                match action {
                    ControlAction::StartCapture => self.capture_active = true,
                    ControlAction::StopCapture => self.capture_active = false,
                    ControlAction::Inject(events) | ControlAction::ReleaseHeld(events) => {
                        self.injected.apply_inputs(events);
                    }
                    _ => {}
                }
            }
        }
    }

    /// Events drawn across two sessions, so the property covers
    /// cross-session interleavings, not just one peer.
    fn arbitrary_event() -> impl Strategy<Value = ControlEvent> {
        let session = prop_oneof![Just(SESSION), Just(OTHER)];
        prop_oneof![
            session
                .clone()
                .prop_map(|s| ControlEvent::UserRequestControl { session: s }),
            Just(ControlEvent::UserRelease),
            session
                .clone()
                .prop_map(|s| ControlEvent::SessionEstablished { session: s }),
            session
                .clone()
                .prop_map(|s| ControlEvent::SessionLost { session: s }),
            Just(ControlEvent::CaptureLost),
            // Grants arrive and change at any point. Without them every
            // request stops at NotPermitted (ADR 0021) and no interleaving
            // ever reaches a grant, a holder, or the feature/213 refusal.
            (session.clone(), any::<[bool; 4]>()).prop_map(|(s, [k, m, sign_in, elevation])| {
                ControlEvent::InputGrant {
                    session: s,
                    grant: InputGrant {
                        keyboard: k,
                        mouse: m,
                        sign_in_screen: sign_in,
                        elevation_prompt: elevation,
                    },
                }
            }),
            (session.clone(), 1u64..4).prop_map(|(s, request_id)| ControlEvent::RequestTimeout {
                session: s,
                request_id
            }),
            (session.clone(), 1u64..4).prop_map(|(s, id)| ControlEvent::Peer {
                session: s,
                message: InboundControl::Request(ControlRequest {
                    request_id: id,
                    entry: None
                }),
            }),
            // A request this machine may or may not be able to serve
            // (feature/213): refusing, or giving up the holder's grant,
            // must keep every invariant a grant does.
            (session.clone(), 1u64..4, any::<bool>()).prop_map(|(s, id, injectable)| {
                ControlEvent::PeerRequest {
                    session: s,
                    request: ControlRequest {
                        request_id: id,
                        entry: None,
                    },
                    injectable,
                }
            }),
            (session.clone(), 1u64..4, any::<bool>()).prop_map(|(s, id, granted)| {
                ControlEvent::Peer {
                    session: s,
                    message: InboundControl::Response(ControlResponse {
                        request_id: id,
                        verdict: if granted {
                            ControlVerdict::Granted
                        } else {
                            ControlVerdict::Denied(DenyReason::Busy)
                        },
                    }),
                }
            }),
            session.clone().prop_map(|s| ControlEvent::Peer {
                session: s,
                message: InboundControl::Release(None)
            }),
            (session.clone(), 1u64..1000, 0usize..5, any::<bool>()).prop_map(
                |(s, sequence, button, pressed)| ControlEvent::Peer {
                    session: s,
                    message: InboundControl::Batch(InputBatch {
                        sequence,
                        events: vec![WireInputEvent::Button {
                            button: [
                                WireButton::Left,
                                WireButton::Right,
                                WireButton::Middle,
                                WireButton::X1,
                                WireButton::X2,
                            ][button],
                            pressed,
                        }],
                    }),
                }
            ),
            session.clone().prop_map(|s| ControlEvent::Peer {
                session: s,
                message: InboundControl::ReleaseAll(ReleaseAllInput { after_sequence: 0 }),
            }),
            (0usize..5, any::<bool>()).prop_map(|(button, pressed)| {
                captured(vec![PointerEvent::Button {
                    button: PointerButton::ALL[button],
                    pressed,
                }])
            }),
        ]
    }

    proptest! {
        /// The Phase 3 exit criterion, hermetically, now across two
        /// sessions: whatever interleaving of user actions, peer
        /// messages, grants, input, and faults occurs, losing every
        /// session leaves nothing captured and nothing held down — no
        /// stuck buttons, no dead mouse (FR-4.4, FR-6.1).
        #[test]
        fn any_interleaving_ends_clean_on_disconnect(
            events in proptest::collection::vec(arbitrary_event(), 0..60),
        ) {
            let mut engine = ControlEngine::new(ControlConfig::default());
            let mut model = Model::default();
            for event in events {
                let actions = engine.handle(event);
                model.apply(&actions);
            }
            // The fault: every session dies now.
            model.apply(&engine.handle(ControlEvent::SessionLost { session: SESSION }));
            model.apply(&engine.handle(ControlEvent::SessionLost { session: OTHER }));

            prop_assert!(!model.capture_active, "capture left running after disconnect");
            prop_assert!(model.injected.is_clear(), "buttons left held after disconnect");
            prop_assert!(!engine.is_controlling());
            prop_assert!(!engine.is_controlled());
        }

        /// Capture is active exactly while the engine says REMOTE —
        /// repeated activate/deactivate cycles can never leave a capture
        /// running that the state machine has forgotten about.
        #[test]
        fn capture_activity_always_matches_the_state(
            events in proptest::collection::vec(arbitrary_event(), 0..60),
        ) {
            let mut engine = ControlEngine::new(ControlConfig::default());
            let mut model = Model::default();
            for event in events {
                let actions = engine.handle(event);
                model.apply(&actions);
                prop_assert_eq!(
                    model.capture_active,
                    engine.is_controlling(),
                    "capture activity diverged from engine state"
                );
            }
        }

        /// Complete mediation as a property: whatever the interleaving,
        /// the engine only ever emits Inject after a batch from the exact
        /// session it recorded as its controller — never from any other.
        #[test]
        fn injection_only_ever_follows_the_granting_session(
            events in proptest::collection::vec(arbitrary_event(), 0..60),
        ) {
            let mut engine = ControlEngine::new(ControlConfig::default());
            for event in events {
                let is_batch = matches!(
                    &event,
                    ControlEvent::Peer { message: InboundControl::Batch(_), .. }
                );
                let batch_session = match &event {
                    ControlEvent::Peer { session, message: InboundControl::Batch(_) } => Some(*session),
                    _ => None,
                };
                // The controller before handling (injection authority).
                let controller_before = engine.controlled_session_for_test();
                let actions = engine.handle(event);
                let injected = actions.iter().any(|a| matches!(a, ControlAction::Inject(_)));
                if injected && is_batch {
                    // An injection produced by a batch is only legitimate
                    // if that batch came from the session that held the
                    // grant at the time.
                    prop_assert_eq!(
                        batch_session,
                        controller_before,
                        "injected a batch from a non-granting session"
                    );
                }
            }
        }
    }

    impl ControlEngine {
        /// Test-only peek at which session (if any) currently controls
        /// this machine.
        fn controlled_session_for_test(&self) -> Option<Uuid> {
            self.controlled.as_ref().map(|c| c.session)
        }
    }
}
