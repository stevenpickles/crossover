//! The clipboard boundary (FR-3.1, platform risks R-4/R-5 in
//! docs/SPECIFICATION.md §6).
//!
//! Crossover observes the real OS clipboard — never keyboard shortcuts —
//! through this trait. The boundary is **typed** since ADR 0014: a
//! provider reads and writes a [`ClipboardContent`], of which UTF-8 text
//! is one variant and a raster image is another. Everything raster —
//! `CF_DIB` and friends — lives *behind* this trait in the platform
//! crates; nothing above it names an OS clipboard format (NFR-4).
//!
//! Image bytes are **opaque here and everywhere above**: no component
//! transcodes, compresses, or parses them (ADR 0014). The format tag is
//! descriptive metadata that travels with the bytes, not a promise the
//! bytes were inspected.

use thiserror::Error;

/// Failures from a [`ClipboardProvider`] backend.
///
/// The `Busy`/`Unavailable` split is load-bearing: `Busy` is the routine
/// contention of R-5 (another process holds the clipboard) and is what
/// the engine's *bounded* retry (FR-3.4) retries on; `Unavailable` is a
/// real failure and is not retried.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum ClipboardError {
    /// Transient contention: the clipboard is held elsewhere right now.
    /// Retryable within the engine's bounded budget.
    #[error("clipboard busy: {reason}")]
    Busy { reason: String },

    /// The clipboard is deliberately paused by policy, not contended: the
    /// secure desktop (sign-in screen, UAC prompt) has input, so nothing
    /// may be read or written until it closes (ADR 0024).
    ///
    /// Retried exactly like [`ClipboardError::Busy`] (the item parks and
    /// lands when the pause ends, ADR 0005); it is a separate variant only
    /// so the layer above can log an expected pause quietly, at `info`,
    /// while real contention keeps its `warn`.
    #[error("clipboard paused: {reason}")]
    Paused { reason: String },

    /// The backend failed in a way retrying will not fix.
    ///
    /// `reason` is diagnostic text for logs (FR-7.3); it must never
    /// contain clipboard contents (FR-7.4).
    #[error("clipboard unavailable: {reason}")]
    Unavailable { reason: String },

    /// The backend does not handle this content *type* at all.
    ///
    /// Split from [`ClipboardError::Unavailable`] because the two mean
    /// different things to the peer that sent the item: a clipboard that
    /// is unavailable might work in a second, while a type this build
    /// cannot represent will never work, and the origin deserves to be
    /// told which it met (NFR-3).
    ///
    /// Also what a backend returns for an image past
    /// [`MAX_CLIPBOARD_IMAGE_BYTES`] on the *write* path: permanent for
    /// that item in the same way, since no retry makes it smaller. The
    /// read path has no error to return — an oversized image there is
    /// reported absent — so the two paths refuse the same ceiling in the
    /// two shapes the trait gives them.
    #[error("clipboard content type unsupported: {reason}")]
    Unsupported { reason: String },
}

/// The largest image a provider may hand across this boundary, in bytes.
///
/// A deliberate mirror of `crossover_protocol::clipboard::MAX_CLIPBOARD_IMAGE_BYTES`
/// — this crate has no dependencies by design (docs/ARCHITECTURE.md §4), so
/// the boundary cannot name the protocol constant. `crossover-core` holds a
/// test that the two are equal, so they cannot drift.
///
/// It lives here because the bound has to bite **at the source**, not only
/// where the engine checks it: a provider learns an item's size before it
/// copies the bytes (`GlobalSize` on Windows), and an item past this
/// ceiling can never be synchronized (FR-3.6). Copying 512 MiB out of the
/// OS clipboard so the layer above can discard it would be a self-inflicted
/// allocation spike with a machine-global lock held. A provider that meets
/// an oversized item therefore reports **absent** — the trait's meaning for
/// "nothing this backend represents" — after logging the size (never the
/// content, FR-7.4).
pub const MAX_CLIPBOARD_IMAGE_BYTES: usize = 64 * 1024 * 1024;

/// The largest number of paths a [`ClipboardContent::FileList`] may carry.
///
/// A deliberate mirror of
/// `crossover_protocol::clipboard::MAX_CLIPBOARD_FILE_ENTRIES` — this crate
/// has no dependencies by design (docs/ARCHITECTURE.md §4), so the boundary
/// cannot name the protocol constant. `crossover-core` holds a test that the
/// two are equal, so they cannot drift.
///
/// It lives here for the reason [`MAX_CLIPBOARD_IMAGE_BYTES`] does: the
/// bound must bite at the source. `DragQueryFileW` reports a `CF_HDROP`'s
/// entry count before a single path is read, so a selection past this
/// ceiling is refused before any per-entry allocation — never partially
/// enumerated, never truncated (NFR-1, ADR 0015).
pub const MAX_CLIPBOARD_FILE_ENTRIES: u32 = 256;

/// Raster formats a [`ClipboardContent::Image`] may carry (ADR 0014).
///
/// A deliberate mirror of `crossover_protocol::clipboard::ImageFormat`:
/// this crate is trait definitions with **no dependencies** by design
/// (docs/ARCHITECTURE.md §4), so the platform boundary cannot name a
/// protocol type. The two are kept in step by an exhaustive, wildcard-free
/// mapping in `crossover-core` and a test that walks every variant, so a
/// new format fails to compile rather than silently losing its tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardImageFormat {
    /// Windows device-independent bitmap (`CF_DIB`), the default.
    Dib,
    /// PNG, verbatim.
    Png,
    /// JPEG, verbatim.
    Jpeg,
}

/// What the OS clipboard holds, typed (ADR 0014).
///
/// `Text` keeps a `String` rather than bytes so the UTF-8 guarantee is
/// carried by the type across the boundary — every provider would
/// otherwise have to re-establish it, and one that forgot would put
/// invalid UTF-8 into a channel whose consumers assume otherwise. Image
/// bytes are a plain `Vec<u8>` precisely because nothing may assume
/// anything about them.
///
/// `FileList` is a local *observation*, not a payload (ADR 0015, "Sender
/// side"; feature/133): a `CF_HDROP` names files on the machine that copied
/// them, so the boundary hands up the paths themselves rather than bytes —
/// there is nothing to make opaque, and no length to bound the way an image
/// or a block of text is bounded. Named in platform-neutral terms
/// deliberately: `CF_HDROP` is a Windows format name, and nothing above
/// this boundary may name an OS clipboard format (NFR-4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClipboardContent {
    /// UTF-8 text (`CF_UNICODETEXT` on Windows).
    Text(String),
    /// A raster image in the source clipboard's own format, verbatim.
    Image {
        /// What the bytes are said to be; never verified by parsing them.
        format: ClipboardImageFormat,
        /// The image bytes, opaque.
        bytes: Vec<u8>,
    },
    /// A local file/folder selection (`CF_HDROP` on Windows): the absolute
    /// paths on this machine, exactly as the OS reported them.
    ///
    /// Bounded to at most [`MAX_CLIPBOARD_FILE_ENTRIES`] paths by the
    /// backend that produced this value — never allocated unbounded from
    /// clipboard data (NFR-1). What becomes of the selection — walking it,
    /// zipping it, offering it to a peer — is engine and driver work this
    /// crate does not do; this variant only reports what is locally true.
    FileList(Vec<std::path::PathBuf>),
}

impl ClipboardContent {
    /// The text, if this is text — the shape most callers of the old
    /// text-only boundary want.
    #[must_use]
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            Self::Image { .. } | Self::FileList(_) => None,
        }
    }

    /// Content byte length, for bounds checks and diagnostics. Never the
    /// content itself — contents are never logged (FR-7.4).
    ///
    /// For `FileList`, the sum of the paths' own encoded lengths — an
    /// informational figure only. It is not a bound anything checks: the
    /// figure that will eventually matter is the finished archive's byte
    /// length, computed only once the selection is walked (ADR 0015),
    /// which is not this crate's job.
    #[must_use]
    pub fn byte_len(&self) -> usize {
        match self {
            Self::Text(text) => text.len(),
            Self::Image { bytes, .. } => bytes.len(),
            Self::FileList(paths) => paths.iter().map(|path| path.as_os_str().len()).sum(),
        }
    }
}

/// What a successful [`ClipboardProvider::read`] found.
///
/// Three answers rather than `Option`, because "nothing to send" is two
/// different facts about the user's clipboard and the engine must act on
/// them differently (ADR 0005, addenda 2026-09-01 and 2026-09-28):
///
/// - an **empty** clipboard holds nothing anyone made, so nothing on it
///   needs protecting;
/// - an **unreadable** one holds something the user copied that this
///   build does not synchronize — an application's private format,
///   RTF-only content, an image or selection past its ceiling. It is
///   still the user's copy, and a parked peer install written over it
///   would destroy it silently.
///
/// Before this type both answered `Ok(None)`, and the engine had to treat
/// them alike.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ClipboardRead {
    /// Content this build represents.
    Content(ClipboardContent),
    /// The clipboard holds no formats at all.
    #[default]
    Empty,
    /// The clipboard holds something, but nothing this build represents.
    Unreadable,
}

impl ClipboardRead {
    /// The content, if there was content — for callers to whom *empty*
    /// and *unreadable* are both simply "nothing to use".
    #[must_use]
    pub fn into_content(self) -> Option<ClipboardContent> {
        match self {
            Self::Content(content) => Some(content),
            Self::Empty | Self::Unreadable => None,
        }
    }

    /// The content by reference, as [`Self::into_content`].
    #[must_use]
    pub fn content(&self) -> Option<&ClipboardContent> {
        match self {
            Self::Content(content) => Some(content),
            Self::Empty | Self::Unreadable => None,
        }
    }
}

/// Why an image could not be converted (ADR 0016).
#[non_exhaustive]
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ImageConvertError {
    /// This converter does not produce `to` from `from`.
    #[error("converting {from:?} to {to:?} is not supported here")]
    Unsupported {
        /// The source format.
        from: ClipboardImageFormat,
        /// The requested format.
        to: ClipboardImageFormat,
    },
    /// The conversion was attempted and failed. `reason` is diagnostic
    /// text; it never carries image content (FR-7.4).
    #[error("image conversion failed: {reason}")]
    Failed {
        /// Diagnostic detail.
        reason: String,
    },
}

/// Converts **this machine's own** clipboard image into another format
/// (ADR 0016 and its 2026-09-28 amendment).
///
/// The sender converts so the receiver never has to: nothing that came
/// from a peer is ever handed to an implementation of this trait, which is
/// what keeps an image decoder off the path that parses hostile input. The
/// input is what the local operating system just gave this process.
///
/// **Blocking, possibly for hundreds of milliseconds.** Callers run it off
/// the clipboard driver's loop, as the file blob builder is run.
///
/// An implementation must produce the *canonical* form of `to` — exactly
/// what the receiving platform's own reader returns for that format —
/// or the receiver's loop prevention, which compares hashes across its
/// own write and read-back, would see its install as a new copy.
pub trait ImageConverter: Send + Sync {
    /// Convert `bytes`, an image in `from`, into `to`.
    ///
    /// # Errors
    ///
    /// [`ImageConvertError::Unsupported`] for a pair this converter does
    /// not handle; [`ImageConvertError::Failed`] when the conversion was
    /// attempted and did not produce an image.
    fn convert(
        &self,
        from: ClipboardImageFormat,
        to: ClipboardImageFormat,
        bytes: &[u8],
    ) -> Result<Vec<u8>, ImageConvertError>;
}

/// A change-notification callback.
///
/// Deliberately carries **no data**: it signals "the clipboard changed",
/// and the observer reads the current state via
/// [`ClipboardProvider::read_text`]. A notify-then-read race is inherent
/// to every OS clipboard; the latest-observed-wins policy (FR-3.5)
/// absorbs it.
pub type ClipboardListener = Box<dyn Fn() + Send + Sync>;

/// Access to the platform clipboard.
///
/// Semantics implementations must uphold:
///
/// - `read` returns [`ClipboardRead::Empty`] when the clipboard holds no
///   formats at all, and [`ClipboardRead::Unreadable`] when it holds
///   something but no representation this build handles. Neither is an
///   error — a format the backend cannot yet read is not a failure — but
///   they are not the same answer, and a backend must not report one as
///   the other: `Unreadable` is the user's copy, and the engine protects
///   it (ADR 0005, addendum 2026-09-28). When a backend genuinely cannot
///   tell, `Unreadable` is the safe answer — it costs at most a peer item
///   superseded, observably, where `Empty` risks a user's copy
///   overwritten, silently.
/// - `write` replaces the clipboard contents. A content *type* the
///   backend cannot install is [`ClipboardError::Unavailable`] (a
///   permanent, non-retryable refusal), never a silent success.
/// - The listener is invoked on an arbitrary thread and must return
///   quickly without blocking (on Windows it descends from the clipboard
///   listener message on the message-pump thread).
/// - Notifications may coalesce: several rapid changes may produce fewer
///   calls. The observer must treat a call as "state may have changed",
///   not as a per-change event.
/// - **Writes made through this provider may themselves trigger the
///   listener** (Windows does exactly this). Consumers must recognize
///   their own applied content — this is precisely the loop-prevention
///   obligation of FR-3.3, surfaced as a contract term.
/// - At most one listener is active; setting a new one replaces the old,
///   and `None` unsubscribes.
pub trait ClipboardProvider: Send + Sync {
    /// Read the current content, or say which kind of nothing was found:
    /// [`ClipboardRead::Empty`] or [`ClipboardRead::Unreadable`].
    ///
    /// "Nothing this backend represents" includes an image larger than
    /// [`MAX_CLIPBOARD_IMAGE_BYTES`]: it is refused *before* its bytes are
    /// copied, logged by size alone, and reported `Unreadable` rather than
    /// truncated (FR-3.6) — the user did copy something.
    ///
    /// # Errors
    ///
    /// [`ClipboardError::Busy`] under contention (retryable);
    /// [`ClipboardError::Unavailable`] on real failure.
    fn read(&self) -> Result<ClipboardRead, ClipboardError>;

    /// Replace the clipboard contents with `content`.
    ///
    /// # Errors
    ///
    /// [`ClipboardError::Busy`] under contention (retryable);
    /// [`ClipboardError::Unavailable`] on real failure, **including a
    /// content type this backend cannot install** — the caller must be
    /// able to tell the origin the truth (FR-3.2, NFR-3).
    fn write(&self, content: &ClipboardContent) -> Result<(), ClipboardError>;

    /// The image formats [`ClipboardProvider::write`] can install, which is
    /// exactly what the application advertises in its `Hello` (ADR 0016).
    ///
    /// A promise to a peer, so it must be true: a format listed here is one
    /// `write` installs rather than refuses. Defaulted to none, so a backend
    /// that has not reached images is sent none — which is correct, not a
    /// limitation to paper over.
    fn installable_image_formats(&self) -> &'static [ClipboardImageFormat] {
        &[]
    }

    /// Read the current text content, or `Ok(None)` if the clipboard is
    /// empty or holds no text.
    ///
    /// A convenience over [`ClipboardProvider::read`], not a second
    /// contract: implementations override [`ClipboardProvider::read`].
    ///
    /// # Errors
    ///
    /// As [`ClipboardProvider::read`].
    fn read_text(&self) -> Result<Option<String>, ClipboardError> {
        Ok(match self.read()?.into_content() {
            Some(ClipboardContent::Text(text)) => Some(text),
            Some(ClipboardContent::Image { .. } | ClipboardContent::FileList(_)) | None => None,
        })
    }

    /// Replace the clipboard contents with `text`.
    ///
    /// A convenience over [`ClipboardProvider::write`].
    ///
    /// # Errors
    ///
    /// As [`ClipboardProvider::write`].
    fn write_text(&self, text: &str) -> Result<(), ClipboardError> {
        self.write(&ClipboardContent::Text(text.to_owned()))
    }

    /// Install (or with `None`, remove) the change listener.
    ///
    /// # Errors
    ///
    /// [`ClipboardError::Unavailable`] if observation cannot be
    /// established at all — the engine treats that as fatal, not
    /// retryable: silent non-observation would be silent sync failure
    /// (NFR-3).
    fn set_change_listener(
        &self,
        listener: Option<ClipboardListener>,
    ) -> Result<(), ClipboardError>;
}
