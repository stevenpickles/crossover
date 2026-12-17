//! Reading and writing the machine switches file (ADR 0024).
//!
//! The format, the route rule, and the trust rule are pure and live in
//! [`crate::machine_switches`]. This module is the Win32 half: where the
//! file is, how it is read so that the descriptor checked is the descriptor
//! of the bytes parsed, and how an administrator's change is written so the
//! service never sees a half-written or briefly unprotected file.
//!
//! **Reading** opens the file once, refusing a reparse point, reads its
//! owner and DACL *from that handle*, and reads its bytes from the same
//! handle, so nothing can swap the file between the check and the parse.
//! Any failure after "the file does not exist" is an error, and every
//! caller treats an error as every switch off.
//!
//! **Writing** creates a new file beside the target with its descriptor set
//! at creation: owner Administrators, a protected DACL granting SYSTEM and
//! Administrators full control and Users read. It then renames that file
//! over the target and reads the result back through the same check the
//! service applies. Setting the owner to Administrators is refused to a
//! token that is not elevated, so writing needs an elevated console. The
//! check before it gives that case a clear message.

use std::ffi::OsStr;
use std::fmt;
use std::io::{Read, Write as _};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};

use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_INVALID_OWNER, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS, HANDLE, HLOCAL,
    LocalFree,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
    DACL_SECURITY_INFORMATION, GetAce, GetAclInformation, GetTokenInformation, IsValidSid,
    IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation, WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_MODE, FILE_SHARE_READ,
    GetFileInformationByHandle, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    OPEN_EXISTING,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::PCWSTR;

use crate::machine_switches::{
    Ace, AceKind, DescriptorError, FILE_NAME, MAX_FILE_BYTES, MachineSwitches, ParseError, Trustee,
    check_descriptor,
};

/// Where an allowed or denied ACE keeps its mask and its SID, and the
/// smallest such entry: the header, the mask, and the smallest SID (revision,
/// count, and a six-byte authority with no sub-authorities).
const ACE_MASK_OFFSET: usize = std::mem::offset_of!(ACCESS_ALLOWED_ACE, Mask);
const ACE_SID_OFFSET: usize = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
const MIN_ALLOW_DENY_ACE_BYTES: usize = ACE_SID_OFFSET + 8;

/// `ACCESS_ALLOWED_ACE_TYPE` and `ACCESS_DENIED_ACE_TYPE`.
const ACE_TYPE_ALLOWED: u8 = 0;
const ACE_TYPE_DENIED: u8 = 1;

/// The descriptor every switches file is created with: owner
/// Administrators; a protected DACL (nothing inherited from
/// `%ProgramData%`, whose default lets Users create files) granting SYSTEM
/// and Administrators full control, and Users read so `crossover service
/// switches` works from an unelevated console. The switches are not secret.
const FILE_SDDL: &str = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)";

/// Why the switches file could not be read or written.
#[derive(Debug)]
pub enum SwitchesFileError {
    /// The file's owner or DACL lets someone other than SYSTEM and
    /// Administrators change it.
    Untrusted(DescriptorError),
    /// The file's contents are not a switches file.
    Malformed(ParseError),
    /// The path names a directory, a link, or a junction rather than a
    /// plain file, or the folder it is in is a link or junction.
    NotAPlainFile {
        /// The path that was refused.
        path: PathBuf,
    },
    /// The change needs an elevated console.
    NotElevated,
    /// The written file did not read back as what was written.
    ReadBackMismatch,
    /// The OS refused an operation.
    Io {
        /// What was being done.
        context: &'static str,
        /// The OS's explanation.
        reason: String,
    },
}

impl fmt::Display for SwitchesFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Untrusted(why) => write!(f, "the switches file is not trusted: {why}"),
            Self::Malformed(why) => write!(f, "the switches file is not understood: {why}"),
            Self::NotAPlainFile { path } => {
                write!(
                    f,
                    "{} is not a plain file in a plain folder",
                    path.display()
                )
            }
            Self::NotElevated => f.write_str(
                "changing the machine switches needs an elevated console \
                 (right-click → Run as administrator)",
            ),
            Self::ReadBackMismatch => {
                f.write_str("the switches file did not read back as what was written")
            }
            Self::Io { context, reason } => write!(f, "{context}: {reason}"),
        }
    }
}

impl std::error::Error for SwitchesFileError {}

fn io_error(context: &'static str, error: &impl fmt::Display) -> SwitchesFileError {
    SwitchesFileError::Io {
        context,
        reason: error.to_string(),
    }
}

/// `%ProgramData%\Crossover\desktop-input.conf`.
///
/// # Errors
///
/// [`SwitchesFileError::Io`] if `%ProgramData%` is not set: the switches
/// are machine-wide, and there is no other place to look for them.
pub fn default_path() -> Result<PathBuf, SwitchesFileError> {
    let program_data = std::env::var_os("ProgramData")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| io_error("locating the switches file", &"%ProgramData% is not set"))?;
    Ok(PathBuf::from(program_data)
        .join("Crossover")
        .join(FILE_NAME))
}

/// Read the switches at `path`. A file that does not exist is every switch
/// off, which is what a machine nobody has configured has.
///
/// # Errors
///
/// Any other failure: the file is a link, its descriptor is untrusted, it is
/// malformed, or it cannot be read. Callers treat every error as every
/// switch off, and should say why.
pub fn read(path: &Path) -> Result<MachineSwitches, SwitchesFileError> {
    let Some(handle) = open_for_read(path)? else {
        return Ok(MachineSwitches::default());
    };
    require_plain_file(&handle, path)?;
    check_handle_descriptor(&handle)?;

    let mut file = std::fs::File::from(handle);
    let mut bytes = Vec::with_capacity(MAX_FILE_BYTES + 1);
    // Read one byte past the limit, so an oversized file is reported as
    // oversized rather than truncated into something that parses.
    (&mut file)
        .take(u64::try_from(MAX_FILE_BYTES + 1).unwrap_or(u64::MAX))
        .read_to_end(&mut bytes)
        .map_err(|e| io_error("reading the switches file", &e))?;
    MachineSwitches::parse(&bytes).map_err(SwitchesFileError::Malformed)
}

/// Write `switches` to `path`, replacing what is there, then read it back.
///
/// # Errors
///
/// [`SwitchesFileError::NotElevated`] from an unelevated console;
/// [`SwitchesFileError::NotAPlainFile`] if the folder is a link or junction;
/// [`SwitchesFileError::ReadBackMismatch`] or a read error if the result
/// does not read back as written; [`SwitchesFileError::Io`] otherwise.
pub fn write(path: &Path, switches: &MachineSwitches) -> Result<(), SwitchesFileError> {
    if !current_process_is_elevated()? {
        return Err(SwitchesFileError::NotElevated);
    }
    let folder = path
        .parent()
        .ok_or_else(|| io_error("locating the switches folder", &"the path has no parent"))?;
    std::fs::create_dir_all(folder).map_err(|e| io_error("creating the switches folder", &e))?;
    // Writing through a junction someone planted would put an
    // administrator's file wherever it points.
    let folder_metadata = std::fs::symlink_metadata(folder)
        .map_err(|e| io_error("inspecting the switches folder", &e))?;
    if !folder_metadata.is_dir()
        || folder_metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
    {
        return Err(SwitchesFileError::NotAPlainFile {
            path: folder.to_path_buf(),
        });
    }

    let staging = staging_path(path);
    let result = write_staging(&staging, switches).and_then(|()| replace(&staging, path));
    if result.is_err() {
        // Best effort: a staging file left behind is inert (nothing reads
        // it) and the next write uses a fresh name.
        let _ = std::fs::remove_file(&staging);
    }
    result?;

    if read(path)? == *switches {
        Ok(())
    } else {
        Err(SwitchesFileError::ReadBackMismatch)
    }
}

/// Whether this process's token is elevated: an administrator's full token,
/// or SYSTEM.
///
/// # Errors
///
/// [`SwitchesFileError::Io`] if the token cannot be queried.
pub fn current_process_is_elevated() -> Result<bool, SwitchesFileError> {
    let mut token = HANDLE::default();
    // SAFETY: GetCurrentProcess returns a pseudo-handle needing no release;
    // `token` is a local the call fills in on success.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) }
        .map_err(|e| io_error("opening the process token", &e))?;
    // SAFETY: OpenProcessToken succeeded, so `token` is a live handle this
    // code exclusively owns; OwnedHandle closes it exactly once.
    let token = unsafe { OwnedHandle::from_raw_handle(token.0) };

    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned = 0u32;
    // SAFETY: the buffer is a TOKEN_ELEVATION local of the size passed;
    // the token handle is live for the call.
    unsafe {
        GetTokenInformation(
            HANDLE(token.as_raw_handle()),
            TokenElevation,
            Some((&raw mut elevation).cast()),
            u32::try_from(size_of::<TOKEN_ELEVATION>()).unwrap_or(0),
            &raw mut returned,
        )
    }
    .map_err(|e| io_error("querying the token's elevation", &e))?;
    Ok(elevation.TokenIsElevated != 0)
}

fn wide_nul(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(std::iter::once(0)).collect()
}

/// Open `path` for reading without following a reparse point. `None` if
/// there is nothing there.
fn open_for_read(path: &Path) -> Result<Option<OwnedHandle>, SwitchesFileError> {
    let wide = wide_nul(path.as_os_str());
    // FILE_GENERIC_READ includes READ_CONTROL, which GetSecurityInfo needs.
    // FILE_FLAG_OPEN_REPARSE_POINT opens a link itself rather than its
    // target, so require_plain_file can refuse it.
    //
    // SAFETY: `wide` is NUL-terminated and outlives the call; the returned
    // handle is taken ownership of immediately.
    let opened = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            FILE_GENERIC_READ.0,
            FILE_SHARE_READ,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    };
    match opened {
        // SAFETY: CreateFileW succeeded, so the handle is live and owned
        // here alone; OwnedHandle closes it exactly once.
        Ok(handle) => Ok(Some(unsafe { OwnedHandle::from_raw_handle(handle.0) })),
        Err(error)
            if error.code() == ERROR_FILE_NOT_FOUND.to_hresult()
                || error.code() == ERROR_PATH_NOT_FOUND.to_hresult() =>
        {
            Ok(None)
        }
        Err(error) => Err(io_error("opening the switches file", &error)),
    }
}

fn require_plain_file(handle: &OwnedHandle, path: &Path) -> Result<(), SwitchesFileError> {
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is live; `information` is a local of the right type.
    unsafe { GetFileInformationByHandle(HANDLE(handle.as_raw_handle()), &raw mut information) }
        .map_err(|e| io_error("inspecting the switches file", &e))?;
    let unwanted = FILE_ATTRIBUTE_DIRECTORY.0 | FILE_ATTRIBUTE_REPARSE_POINT.0;
    if information.dwFileAttributes & unwanted == 0 {
        Ok(())
    } else {
        Err(SwitchesFileError::NotAPlainFile {
            path: path.to_path_buf(),
        })
    }
}

/// Owns the descriptor `GetSecurityInfo` allocates.
struct LocalDescriptor(PSECURITY_DESCRIPTOR);

impl Drop for LocalDescriptor {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            // SAFETY: allocated by GetSecurityInfo or
            // ConvertStringSecurityDescriptorToSecurityDescriptorW, both of
            // which document LocalFree as the release; freed exactly once.
            unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
        }
    }
}

fn check_handle_descriptor(handle: &OwnedHandle) -> Result<(), SwitchesFileError> {
    let mut owner = PSID::default();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: the handle is live and was opened with READ_CONTROL; the out
    // parameters are locals. On success `owner` and `dacl` point into
    // `descriptor`, which LocalDescriptor frees after the last use below.
    let status = unsafe {
        GetSecurityInfo(
            HANDLE(handle.as_raw_handle()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&raw mut owner),
            None,
            Some(&raw mut dacl),
            None,
            Some(&raw mut descriptor),
        )
    };
    let descriptor = LocalDescriptor(descriptor);
    if status != ERROR_SUCCESS {
        return Err(io_error(
            "reading the switches file's security descriptor",
            &windows::core::Error::from(status.to_hresult()),
        ));
    }

    let owner = classify(owner);
    let entries = if dacl.is_null() {
        None
    } else {
        Some(read_dacl(dacl)?)
    };
    let verdict = check_descriptor(owner, entries.as_deref());
    drop(descriptor);
    verdict.map_err(SwitchesFileError::Untrusted)
}

fn classify(sid: PSID) -> Trustee {
    // SAFETY: IsValidSid only reads the SID's header and the
    // sub-authorities that header declares, inside the live descriptor.
    if sid.0.is_null() || !unsafe { IsValidSid(sid) }.as_bool() {
        return Trustee::Other;
    }
    // SAFETY: `sid` points at a valid SID inside a live descriptor.
    if unsafe { IsWellKnownSid(sid, WinLocalSystemSid) }.as_bool() {
        Trustee::System
    // SAFETY: as above.
    } else if unsafe { IsWellKnownSid(sid, WinBuiltinAdministratorsSid) }.as_bool() {
        Trustee::Administrators
    } else {
        Trustee::Other
    }
}

/// The ACEs of `dacl`, reduced to what the trust rule reads.
fn read_dacl(dacl: *const ACL) -> Result<Vec<Ace>, SwitchesFileError> {
    let mut size = ACL_SIZE_INFORMATION::default();
    // SAFETY: `dacl` points at a valid ACL inside a live descriptor; the
    // buffer is a local of the size passed.
    unsafe {
        GetAclInformation(
            dacl,
            (&raw mut size).cast(),
            u32::try_from(size_of::<ACL_SIZE_INFORMATION>()).unwrap_or(0),
            AclSizeInformation,
        )
    }
    .map_err(|e| io_error("reading the switches file's access-control list", &e))?;

    let mut entries = Vec::new();
    for index in 0..size.AceCount {
        let mut raw: *mut core::ffi::c_void = std::ptr::null_mut();
        // SAFETY: `index` is below the ACL's own count; `raw` is a local
        // the call points into the ACL on success.
        unsafe { GetAce(dacl, index, &raw mut raw) }
            .map_err(|e| io_error("reading an access-control entry", &e))?;
        if raw.is_null() {
            return Err(io_error(
                "reading an access-control entry",
                &"Windows returned no entry",
            ));
        }
        let bytes = raw.cast::<u8>().cast_const();
        // SAFETY: GetAce succeeded, so `bytes` points at an ACE inside the
        // live ACL, and every ACE begins with an ACE_HEADER.
        let header = unsafe { std::ptr::read_unaligned(bytes.cast::<ACE_HEADER>()) };
        let kind = match header.AceType {
            ACE_TYPE_ALLOWED => AceKind::Allow,
            ACE_TYPE_DENIED => AceKind::Deny,
            _ => AceKind::Other,
        };
        // Allowed and denied ACEs share one layout: the header, the mask,
        // then the SID. An entry of another kind, or one too short to hold
        // that layout, is never read further: the trust rule rejects it.
        if kind == AceKind::Other || usize::from(header.AceSize) < MIN_ALLOW_DENY_ACE_BYTES {
            entries.push(Ace {
                kind: AceKind::Other,
                trustee: Trustee::Other,
                mask: 0,
            });
            continue;
        }
        // SAFETY: the entry is at least MIN_ALLOW_DENY_ACE_BYTES long (its
        // own AceSize, checked above), so the mask lies inside it.
        let mask = unsafe { std::ptr::read_unaligned(bytes.add(ACE_MASK_OFFSET).cast::<u32>()) };
        // SAFETY: as above; the SID starts inside the entry.
        let sid = PSID(unsafe { bytes.add(ACE_SID_OFFSET) }.cast_mut().cast());
        entries.push(Ace {
            kind,
            trustee: classify(sid),
            mask,
        });
    }
    Ok(entries)
}

/// A fresh name beside `path` for the staging file, so a name someone else
/// created first only makes this write fail, never be redirected.
fn staging_path(path: &Path) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let mut name = path
        .file_name()
        .unwrap_or_else(|| OsStr::new(FILE_NAME))
        .to_os_string();
    name.push(format!(".{}.{nanos}.new", std::process::id()));
    path.with_file_name(name)
}

fn write_staging(staging: &Path, switches: &MachineSwitches) -> Result<(), SwitchesFileError> {
    let sddl = wide_nul(OsStr::new(FILE_SDDL));
    let mut raw_descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `sddl` is NUL-terminated and outlives the call, which writes
    // `raw_descriptor` with a LocalAlloc'd descriptor that LocalDescriptor
    // frees.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            SDDL_REVISION_1,
            &raw mut raw_descriptor,
            None,
        )
    }
    .map_err(|e| io_error("building the switches file's security descriptor", &e))?;
    let descriptor = LocalDescriptor(raw_descriptor);

    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: descriptor.0.0,
        bInheritHandle: false.into(),
    };
    let wide = wide_nul(staging.as_os_str());
    // CREATE_NEW: never open a file someone else made. The descriptor is set
    // as the file is created, so there is no moment it is unprotected.
    //
    // SAFETY: `wide` is NUL-terminated; `attributes` points at a descriptor
    // `descriptor` keeps alive past the call.
    let created = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            FILE_GENERIC_WRITE.0,
            FILE_SHARE_MODE(0),
            Some(&raw const attributes),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    };
    let handle = match created {
        Ok(handle) => handle,
        // The owner in FILE_SDDL is Administrators, which only an elevated
        // token may assign.
        Err(error) if error.code() == ERROR_INVALID_OWNER.to_hresult() => {
            return Err(SwitchesFileError::NotElevated);
        }
        Err(error) => return Err(io_error("creating the switches file", &error)),
    };
    // SAFETY: CreateFileW succeeded, so the handle is live and owned here
    // alone; OwnedHandle closes it exactly once.
    let mut file = std::fs::File::from(unsafe { OwnedHandle::from_raw_handle(handle.0) });
    drop(descriptor);

    file.write_all(switches.render().as_bytes())
        .map_err(|e| io_error("writing the switches file", &e))?;
    file.sync_all()
        .map_err(|e| io_error("flushing the switches file", &e))
}

fn replace(staging: &Path, target: &Path) -> Result<(), SwitchesFileError> {
    let from = wide_nul(staging.as_os_str());
    let to = wide_nul(target.as_os_str());
    // A rename keeps the staging file's own descriptor, and replaces the
    // target in one step: the service sees the old file or the new one.
    //
    // SAFETY: both strings are NUL-terminated and outlive the call.
    unsafe {
        MoveFileExW(
            PCWSTR(from.as_ptr()),
            PCWSTR(to.as_ptr()),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    }
    .map_err(|e| io_error("replacing the switches file", &e))
}

#[cfg(test)]
mod tests {
    use super::{SwitchesFileError, read, write};
    use crate::machine_switches::{DescriptorError, MachineSwitches, Switch};

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crossover-switches-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    #[test]
    fn a_missing_file_is_every_switch_off() {
        let dir = scratch("missing");
        assert_eq!(
            read(&dir.join("desktop-input.conf")).expect("missing is not an error"),
            MachineSwitches::default()
        );
        assert_eq!(
            read(&dir.join("absent").join("desktop-input.conf")).expect("nor a missing folder"),
            MachineSwitches::default()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_file_this_user_wrote_is_untrusted() {
        // Owned by the account running the test, which is never SYSTEM or
        // the Administrators group itself, so it must read as untrusted even
        // though its contents turn everything on.
        let dir = scratch("user-owned");
        let path = dir.join("desktop-input.conf");
        std::fs::write(&path, "user_desktop = on\n").expect("write");
        match read(&path) {
            Err(SwitchesFileError::Untrusted(
                DescriptorError::UntrustedOwner | DescriptorError::WritableByOthers,
            )) => {}
            other => panic!("expected untrusted, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_directory_is_not_a_switches_file() {
        let dir = scratch("directory");
        let path = dir.join("desktop-input.conf");
        std::fs::create_dir(&path).expect("dir");
        // Opening a directory without FILE_FLAG_BACKUP_SEMANTICS fails, so
        // this is an Io error or NotAPlainFile; either way, not switches.
        assert!(read(&path).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn writing_round_trips_when_elevated_and_is_refused_otherwise() {
        let dir = scratch("write");
        let path = dir.join("desktop-input.conf");
        let mut switches = MachineSwitches::default();
        switches.set(Switch::UserDesktop, true);
        if super::current_process_is_elevated().expect("token query") {
            write(&path, &switches).expect("elevated write");
            assert_eq!(read(&path).expect("read back"), switches);
            switches.set(Switch::UserDesktop, false);
            write(&path, &switches).expect("elevated overwrite");
            assert_eq!(read(&path).expect("read back"), switches);
        } else {
            assert!(matches!(
                write(&path, &switches),
                Err(SwitchesFileError::NotElevated)
            ));
            assert!(!path.exists(), "a refused write leaves nothing behind");
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}
