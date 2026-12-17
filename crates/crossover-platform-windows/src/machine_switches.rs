//! The machine switches for the SYSTEM input injector (ADR 0024).
//!
//! Three routes let the SYSTEM injector deliver a peer's input where the
//! worker cannot: the **user desktop** (windows a high-integrity worker
//! cannot reach, such as a focused `VMware` console), the **sign-in screen**
//! (a locked session's Winlogon desktop), and **elevation prompts** (UAC's
//! consent UI on the secure desktop). Each route has a machine switch, all
//! off by default, that only an administrator can turn on. A fourth switch
//! is the explicit, separately named option ADR 0024 open question 7
//! requires before the user-desktop route applies to a standard user's
//! session.
//!
//! The switches live in one small text file in `%ProgramData%\Crossover`.
//! The file is read by the `LocalSystem` service, which links no TOML or
//! serde code (ADR 0011's minimal launcher), so its format is a handful of
//! `name = on|off` lines parsed here, strictly: anything this parser does
//! not fully understand is an error, and every caller treats an error as
//! "all switches off". A switch can only be turned on by a file that says
//! so in exactly the expected form.
//!
//! The file is trusted only if no one but SYSTEM and the local
//! Administrators can change it. [`check_descriptor`] is that rule, applied
//! to the owner and access-control entries the Windows half reads from the
//! open file handle. A file a standard user created first, or whose DACL
//! lets anyone else write to it, is rejected, and its switches read as off.
//!
//! Pure and not Windows-gated, like `edid`: the parser, the route rule, and
//! the descriptor rule are tested on every CI OS, though only Windows reads
//! the file.

use std::fmt;

/// The largest switches file this parser reads. The real file is under 1
/// KiB; anything larger is not a file this code wrote.
pub const MAX_FILE_BYTES: usize = 4096;

/// The file name, under `%ProgramData%\Crossover`.
pub const FILE_NAME: &str = "desktop-input.conf";

/// One machine switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Switch {
    /// Route the peer's input on the user's own desktop through the SYSTEM
    /// injector, so it reaches windows a high-integrity worker cannot
    /// (Stage 1b).
    UserDesktop,
    /// Let the peer drive a locked session's sign-in screen (Stage 1).
    SignInScreen,
    /// Let the peer drive UAC elevation prompts on the secure desktop.
    ElevationPrompt,
    /// Apply the user-desktop route to a standard user's session too. For a
    /// standard user that route is a UIPI bypass to elevated windows, so it
    /// needs this second, separately named switch (ADR 0024 question 7).
    UserDesktopStandardUsers,
}

impl Switch {
    /// Every switch, in file order.
    pub const ALL: [Self; 4] = [
        Self::UserDesktop,
        Self::SignInScreen,
        Self::ElevationPrompt,
        Self::UserDesktopStandardUsers,
    ];

    /// The switch's key in the file.
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::UserDesktop => "user_desktop",
            Self::SignInScreen => "sign_in_screen",
            Self::ElevationPrompt => "elevation_prompt",
            Self::UserDesktopStandardUsers => "user_desktop_standard_users",
        }
    }

    fn from_key(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|switch| switch.key() == key)
    }
}

impl fmt::Display for Switch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.key())
    }
}

/// The machine switches. [`Default`] is every switch off, which is also
/// what a missing, unreadable, untrusted, or malformed file means.
// One bool per independent switch is the natural shape here.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MachineSwitches {
    user_desktop: bool,
    sign_in_screen: bool,
    elevation_prompt: bool,
    user_desktop_standard_users: bool,
}

impl MachineSwitches {
    /// Whether `switch` is on.
    #[must_use]
    pub const fn get(&self, switch: Switch) -> bool {
        match switch {
            Switch::UserDesktop => self.user_desktop,
            Switch::SignInScreen => self.sign_in_screen,
            Switch::ElevationPrompt => self.elevation_prompt,
            Switch::UserDesktopStandardUsers => self.user_desktop_standard_users,
        }
    }

    /// Turn `switch` on or off.
    pub fn set(&mut self, switch: Switch, on: bool) {
        let slot = match switch {
            Switch::UserDesktop => &mut self.user_desktop,
            Switch::SignInScreen => &mut self.sign_in_screen,
            Switch::ElevationPrompt => &mut self.elevation_prompt,
            Switch::UserDesktopStandardUsers => &mut self.user_desktop_standard_users,
        };
        *slot = on;
    }

    /// Whether any route switch is on. The standard-user option alone
    /// enables nothing, so it does not count.
    #[must_use]
    pub const fn any_route(&self) -> bool {
        self.user_desktop || self.sign_in_screen || self.elevation_prompt
    }

    /// The routes the injector may use for one session.
    ///
    /// `worker_high_integrity` is whether that session's worker runs at high
    /// integrity, as the service launched it (ADR 0012). The user-desktop
    /// route applies to a session whose worker is not high-integrity only
    /// when the standard-user option is also on (ADR 0024 question 7). The
    /// secure-desktop routes do not depend on it: the per-peer grants and
    /// their own switches gate them.
    #[must_use]
    pub const fn routes(&self, worker_high_integrity: bool) -> Routes {
        Routes {
            user_desktop: self.user_desktop
                && (worker_high_integrity || self.user_desktop_standard_users),
            sign_in_screen: self.sign_in_screen,
            elevation_prompt: self.elevation_prompt,
        }
    }

    /// Parse a switches file.
    ///
    /// Strict by design: the caller treats any error as every switch off, so
    /// a line this parser does not fully understand must never be skipped.
    /// Blank lines and lines starting with `#` are allowed; every other line
    /// is `name = on` or `name = off`, with a known name, at most once. A
    /// switch the file does not mention is off.
    ///
    /// # Errors
    ///
    /// [`ParseError`] if the file is larger than [`MAX_FILE_BYTES`], is not
    /// UTF-8, or has a line that is not exactly the form above.
    pub fn parse(bytes: &[u8]) -> Result<Self, ParseError> {
        if bytes.len() > MAX_FILE_BYTES {
            return Err(ParseError::TooLarge { bytes: bytes.len() });
        }
        let text = std::str::from_utf8(bytes).map_err(|_| ParseError::NotUtf8)?;
        // A byte-order mark is how Notepad saves UTF-8; accepting it costs
        // nothing and an administrator who edits the file by hand would
        // otherwise see every switch go off.
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);

        let mut switches = Self::default();
        let mut seen = [false; Switch::ALL.len()];
        for (index, raw) in text.lines().enumerate() {
            let line_number = index + 1;
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                return Err(ParseError::Malformed { line: line_number });
            };
            let (key, value) = (key.trim(), value.trim());
            let switch =
                Switch::from_key(key).ok_or(ParseError::UnknownKey { line: line_number })?;
            let on = match value {
                "on" => true,
                "off" => false,
                _ => return Err(ParseError::BadValue { line: line_number }),
            };
            let position = Switch::ALL
                .iter()
                .position(|candidate| *candidate == switch)
                .unwrap_or(0);
            if std::mem::replace(&mut seen[position], true) {
                return Err(ParseError::Duplicate { line: line_number });
            }
            switches.set(switch, on);
        }
        Ok(switches)
    }

    /// The file text for these switches, which [`Self::parse`] reads back to
    /// the same value. Every switch is written, on or off, so the file shows
    /// an administrator everything there is to set.
    #[must_use]
    pub fn render(&self) -> String {
        let mut text = String::from(
            "# Crossover machine switches for the SYSTEM input injector (ADR 0024).\n\
             # Change them with `crossover service enable|disable <switch>` from an\n\
             # elevated console. This file is trusted only while no one but SYSTEM\n\
             # and Administrators can change it; otherwise every switch reads as off.\n",
        );
        for switch in Switch::ALL {
            text.push_str(switch.key());
            text.push_str(if self.get(switch) {
                " = on\n"
            } else {
                " = off\n"
            });
        }
        text
    }
}

/// The routes the injector may use in one session, after the standard-user
/// rule. See [`MachineSwitches::routes`].
// One bool per independent route, as for the switches.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Routes {
    /// Input on the user's own desktop goes through the injector.
    pub user_desktop: bool,
    /// The injector may drive a locked session's sign-in screen.
    pub sign_in_screen: bool,
    /// The injector may drive an elevation prompt.
    pub elevation_prompt: bool,
}

impl Routes {
    /// Whether any route is on, which is when the injector runs at all (ADR
    /// 0024 question 5).
    #[must_use]
    pub const fn any(&self) -> bool {
        self.user_desktop || self.sign_in_screen || self.elevation_prompt
    }
}

/// Why a switches file was not understood. Each variant names the line,
/// never its text: the file is small and the administrator can open it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// Larger than [`MAX_FILE_BYTES`].
    TooLarge {
        /// The file's size.
        bytes: usize,
    },
    /// Not valid UTF-8.
    NotUtf8,
    /// A line with no `=`.
    Malformed {
        /// One-based line number.
        line: usize,
    },
    /// A name that is not a switch.
    UnknownKey {
        /// One-based line number.
        line: usize,
    },
    /// A value other than `on` or `off`.
    BadValue {
        /// One-based line number.
        line: usize,
    },
    /// A switch set a second time.
    Duplicate {
        /// One-based line number.
        line: usize,
    },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { bytes } => {
                write!(
                    f,
                    "the file is {bytes} bytes, over the {MAX_FILE_BYTES}-byte limit"
                )
            }
            Self::NotUtf8 => f.write_str("the file is not UTF-8 text"),
            Self::Malformed { line } => write!(f, "line {line} is not `name = on|off`"),
            Self::UnknownKey { line } => write!(f, "line {line} names no known switch"),
            Self::BadValue { line } => write!(f, "line {line} has a value other than on or off"),
            Self::Duplicate { line } => write!(f, "line {line} sets a switch a second time"),
        }
    }
}

impl std::error::Error for ParseError {}

/// Who an owner or an access-control entry names, as far as the trust rule
/// cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trustee {
    /// `NT AUTHORITY\SYSTEM`.
    System,
    /// `BUILTIN\Administrators`.
    Administrators,
    /// Anyone else, including a single administrator's own account: the rule
    /// is about who can change the file, and a named account can be a
    /// standard user tomorrow.
    Other,
}

/// The kind of one access-control entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AceKind {
    /// `ACCESS_ALLOWED_ACE_TYPE`.
    Allow,
    /// `ACCESS_DENIED_ACE_TYPE`. A deny can only take access away, so it
    /// never makes the file less trustworthy.
    Deny,
    /// Any other type (object, callback, audit, ...). Never written by this
    /// code, so its presence means someone else wrote the DACL.
    Other,
}

/// One access-control entry, reduced to what the trust rule reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ace {
    /// The entry's kind.
    pub kind: AceKind,
    /// Whom it names.
    pub trustee: Trustee,
    /// Its access mask.
    pub mask: u32,
}

/// Every access right that lets the holder change the file, its contents,
/// or who may change it: `FILE_WRITE_DATA`, `FILE_APPEND_DATA`,
/// `FILE_WRITE_EA`, `FILE_DELETE_CHILD`, `FILE_WRITE_ATTRIBUTES`, `DELETE`,
/// `WRITE_DAC`, `WRITE_OWNER`, `GENERIC_ALL`, and `GENERIC_WRITE`.
pub const WRITE_RIGHTS: u32 = 0x0000_0002
    | 0x0000_0004
    | 0x0000_0010
    | 0x0000_0040
    | 0x0000_0100
    | 0x0001_0000
    | 0x0004_0000
    | 0x0008_0000
    | 0x1000_0000
    | 0x4000_0000;

/// Why a file's security descriptor makes it untrusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DescriptorError {
    /// The owner is neither SYSTEM nor Administrators. An owner can always
    /// rewrite the DACL, so this alone makes the file untrusted.
    UntrustedOwner,
    /// There is no DACL, which grants everyone full access.
    NullDacl,
    /// An entry lets someone other than SYSTEM or Administrators change the
    /// file.
    WritableByOthers,
    /// An entry of a kind this code never writes.
    UnexpectedEntry,
}

impl fmt::Display for DescriptorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UntrustedOwner => "its owner is neither SYSTEM nor Administrators",
            Self::NullDacl => "it has no access-control list, so anyone can change it",
            Self::WritableByOthers => {
                "its access-control list lets someone other than SYSTEM or Administrators change it"
            }
            Self::UnexpectedEntry => "its access-control list has an entry of an unexpected kind",
        })
    }
}

impl std::error::Error for DescriptorError {}

/// Whether a switches file's owner and DACL leave it changeable only by
/// SYSTEM and Administrators. `dacl` is `None` for a null DACL.
///
/// # Errors
///
/// The first reason the file is not trusted.
pub fn check_descriptor(owner: Trustee, dacl: Option<&[Ace]>) -> Result<(), DescriptorError> {
    if owner == Trustee::Other {
        return Err(DescriptorError::UntrustedOwner);
    }
    let entries = dacl.ok_or(DescriptorError::NullDacl)?;
    for ace in entries {
        match ace.kind {
            AceKind::Deny => {}
            AceKind::Other => return Err(DescriptorError::UnexpectedEntry),
            AceKind::Allow => {
                if ace.trustee == Trustee::Other && ace.mask & WRITE_RIGHTS != 0 {
                    return Err(DescriptorError::WritableByOthers);
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        Ace, AceKind, DescriptorError, MAX_FILE_BYTES, MachineSwitches, ParseError, Routes, Switch,
        Trustee, WRITE_RIGHTS, check_descriptor,
    };

    fn all_on() -> MachineSwitches {
        let mut switches = MachineSwitches::default();
        for switch in Switch::ALL {
            switches.set(switch, true);
        }
        switches
    }

    #[test]
    fn default_is_every_switch_off() {
        let switches = MachineSwitches::default();
        assert!(Switch::ALL.into_iter().all(|switch| !switches.get(switch)));
        assert!(!switches.any_route());
        assert!(!switches.routes(true).any());
    }

    #[test]
    fn an_empty_file_is_every_switch_off() {
        assert_eq!(MachineSwitches::parse(b""), Ok(MachineSwitches::default()));
        assert_eq!(
            MachineSwitches::parse(b"# only a comment\n\n   \n"),
            Ok(MachineSwitches::default())
        );
    }

    #[test]
    fn render_round_trips_every_combination() {
        for bits in 0u8..16 {
            let mut switches = MachineSwitches::default();
            for (index, switch) in Switch::ALL.into_iter().enumerate() {
                switches.set(switch, bits & (1 << index) != 0);
            }
            assert_eq!(
                MachineSwitches::parse(switches.render().as_bytes()),
                Ok(switches),
                "bits {bits:#06b}"
            );
        }
    }

    #[test]
    fn render_names_every_switch() {
        let text = MachineSwitches::default().render();
        for switch in Switch::ALL {
            assert!(
                text.contains(&format!("{} = off", switch.key())),
                "{switch}"
            );
        }
    }

    #[test]
    fn each_switch_is_read_by_its_own_key() {
        for switch in Switch::ALL {
            let parsed = MachineSwitches::parse(format!("{} = on\n", switch.key()).as_bytes())
                .expect("one known switch");
            for other in Switch::ALL {
                assert_eq!(
                    parsed.get(other),
                    other == switch,
                    "{switch} set, {other} read"
                );
            }
        }
    }

    #[test]
    fn whitespace_crlf_and_a_bom_are_tolerated() {
        let parsed = MachineSwitches::parse(
            b"\xef\xbb\xbf  user_desktop=on  \r\n\tsign_in_screen =\toff\r\n",
        )
        .expect("tolerated layout");
        assert!(parsed.get(Switch::UserDesktop));
        assert!(!parsed.get(Switch::SignInScreen));
    }

    #[test]
    fn anything_not_exactly_understood_is_an_error() {
        let cases: [(&[u8], ParseError); 9] = [
            (b"user_desktop on\n", ParseError::Malformed { line: 1 }),
            (
                b"# c\nuser_desktops = on\n",
                ParseError::UnknownKey { line: 2 },
            ),
            (b"User_Desktop = on\n", ParseError::UnknownKey { line: 1 }),
            (b"user_desktop = yes\n", ParseError::BadValue { line: 1 }),
            (b"user_desktop = ON\n", ParseError::BadValue { line: 1 }),
            (
                b"user_desktop = on # trailing\n",
                ParseError::BadValue { line: 1 },
            ),
            (
                b"user_desktop = on = on\n",
                ParseError::BadValue { line: 1 },
            ),
            (
                b"user_desktop = off\nuser_desktop = on\n",
                ParseError::Duplicate { line: 2 },
            ),
            (b"\xff = on\n", ParseError::NotUtf8),
        ];
        for (bytes, expected) in cases {
            assert_eq!(
                MachineSwitches::parse(bytes),
                Err(expected),
                "{}",
                String::from_utf8_lossy(bytes)
            );
        }
    }

    #[test]
    fn an_oversized_file_is_refused_before_it_is_read() {
        let mut bytes = b"user_desktop = on\n".to_vec();
        bytes.resize(MAX_FILE_BYTES + 1, b'\n');
        assert_eq!(
            MachineSwitches::parse(&bytes),
            Err(ParseError::TooLarge {
                bytes: MAX_FILE_BYTES + 1
            })
        );
        bytes.truncate(MAX_FILE_BYTES);
        assert!(MachineSwitches::parse(&bytes).is_ok());
    }

    #[test]
    fn arbitrary_bytes_never_panic() {
        // A deterministic sweep in place of a fuzz target: the parser is
        // small and its input is a local admin-owned file, not the network.
        let mut state: u32 = 0x1234_5678;
        for _ in 0..20_000 {
            let mut bytes = Vec::new();
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            let len = (state >> 16) as usize % 64;
            for _ in 0..len {
                state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                let alphabet = b"user_desktopsign_inelevationprom=onf #\n\r\t\xff";
                bytes.push(alphabet[(state >> 16) as usize % alphabet.len()]);
            }
            let _ = MachineSwitches::parse(&bytes);
        }
    }

    #[test]
    fn the_standard_user_option_alone_enables_nothing() {
        let mut switches = MachineSwitches::default();
        switches.set(Switch::UserDesktopStandardUsers, true);
        assert!(!switches.any_route());
        assert_eq!(switches.routes(false), Routes::default());
        assert_eq!(switches.routes(true), Routes::default());
    }

    #[test]
    fn the_user_desktop_route_needs_high_integrity_or_the_explicit_option() {
        let mut switches = MachineSwitches::default();
        switches.set(Switch::UserDesktop, true);
        assert!(switches.routes(true).user_desktop);
        assert!(!switches.routes(false).user_desktop);
        assert!(!switches.routes(false).any());

        switches.set(Switch::UserDesktopStandardUsers, true);
        assert!(switches.routes(false).user_desktop);
    }

    #[test]
    fn secure_desktop_routes_do_not_depend_on_integrity() {
        let mut switches = MachineSwitches::default();
        switches.set(Switch::SignInScreen, true);
        switches.set(Switch::ElevationPrompt, true);
        for high in [false, true] {
            let routes = switches.routes(high);
            assert!(routes.sign_in_screen && routes.elevation_prompt && !routes.user_desktop);
        }
        assert_eq!(
            all_on().routes(false),
            Routes {
                user_desktop: true,
                sign_in_screen: true,
                elevation_prompt: true
            }
        );
    }

    fn allow(trustee: Trustee, mask: u32) -> Ace {
        Ace {
            kind: AceKind::Allow,
            trustee,
            mask,
        }
    }

    /// `FILE_GENERIC_READ`, what the writer grants Users.
    const GENERIC_READ_FILE: u32 = 0x0012_0089;
    /// `FILE_ALL_ACCESS`.
    const FULL: u32 = 0x001F_01FF;

    #[test]
    fn the_descriptor_the_writer_applies_is_trusted() {
        let dacl = [
            allow(Trustee::System, FULL),
            allow(Trustee::Administrators, FULL),
            allow(Trustee::Other, GENERIC_READ_FILE),
        ];
        for owner in [Trustee::System, Trustee::Administrators] {
            assert_eq!(check_descriptor(owner, Some(&dacl)), Ok(()));
        }
        assert_eq!(
            GENERIC_READ_FILE & WRITE_RIGHTS,
            0,
            "read access is not write access"
        );
    }

    #[test]
    fn a_file_owned_by_anyone_else_is_untrusted() {
        let dacl = [allow(Trustee::Administrators, FULL)];
        assert_eq!(
            check_descriptor(Trustee::Other, Some(&dacl)),
            Err(DescriptorError::UntrustedOwner)
        );
    }

    #[test]
    fn a_null_dacl_is_untrusted() {
        assert_eq!(
            check_descriptor(Trustee::System, None),
            Err(DescriptorError::NullDacl)
        );
    }

    #[test]
    fn every_write_right_granted_to_another_trustee_is_untrusted() {
        for bit in 0..32 {
            let right = 1u32 << bit;
            let dacl = [
                allow(Trustee::Administrators, FULL),
                allow(Trustee::Other, right),
            ];
            let verdict = check_descriptor(Trustee::Administrators, Some(&dacl));
            if right & WRITE_RIGHTS == 0 {
                assert_eq!(verdict, Ok(()), "right {right:#010x}");
            } else {
                assert_eq!(
                    verdict,
                    Err(DescriptorError::WritableByOthers),
                    "right {right:#010x}"
                );
            }
        }
    }

    #[test]
    fn deny_entries_never_make_a_file_untrusted() {
        let dacl = [
            Ace {
                kind: AceKind::Deny,
                trustee: Trustee::Other,
                mask: u32::MAX,
            },
            allow(Trustee::Administrators, FULL),
        ];
        assert_eq!(check_descriptor(Trustee::System, Some(&dacl)), Ok(()));
    }

    #[test]
    fn an_entry_of_another_kind_is_untrusted() {
        let dacl = [Ace {
            kind: AceKind::Other,
            trustee: Trustee::System,
            mask: 0,
        }];
        assert_eq!(
            check_descriptor(Trustee::System, Some(&dacl)),
            Err(DescriptorError::UnexpectedEntry)
        );
    }
}
