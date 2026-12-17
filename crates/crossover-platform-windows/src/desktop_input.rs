//! The SYSTEM input injector's Win32 primitives (ADR 0024): its pipe, the
//! worker it serves, the input desktop it follows, and the session's lock
//! state.
//!
//! The injector itself is a small binary (`crossover-desktop-input`) that
//! wires these together. They live here because Win32 code lives only in
//! this crate. Each is a narrow, separately testable piece:
//!
//! - [`WorkerProcess`] is the worker the service launched, held open by
//!   handle. While the handle is open Windows cannot reuse the PID, so
//!   comparing a pipe client's PID with it is sound, and its exit is how the
//!   injector learns the worker is gone.
//! - [`PipeServer`] is the one named-pipe instance. It is created first
//!   (`FILE_FLAG_FIRST_PIPE_INSTANCE`, so nothing can squat the name), local
//!   only, with a DACL admitting SYSTEM and the worker's logon session and
//!   nothing else. A client whose PID is not the worker's is disconnected.
//!   Reads and writes are overlapped, so one thread can block reading while
//!   another writes, and [`PipeServer::cancel`] unblocks both.
//! - [`InputDesktop`] is the desktop receiving input right now, opened so a
//!   thread with no windows and no hooks can attach to it and inject there.
//! - [`session_lock_state`] tells the sign-in screen (locked) from an
//!   elevation prompt (unlocked, secure desktop), from the OS, not from the
//!   worker.

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use crossover_desktop_pipe::Desktop;
use crossover_platform::CursorPoint;

use crate::machine_switches::{MAX_DESCRIPTOR_BYTES, Trustee, parse_descriptor};
use windows::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING, ERROR_MORE_DATA, ERROR_PIPE_BUSY,
    ERROR_PIPE_CONNECTED, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    GetKernelObjectSecurity, GetTokenInformation, IsValidSid, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SID_AND_ATTRIBUTES, TOKEN_GROUPS, TOKEN_QUERY,
    TokenLogonSid,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ,
    FILE_GENERIC_WRITE, FILE_SHARE_NONE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile,
    SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, WriteFile,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    GetNamedPipeServerProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_WAIT,
};
use windows::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSFreeMemory, WTSINFOEXW, WTSQuerySessionInformationW, WTSSessionInfoEx,
};
use windows::Win32::System::StationsAndDesktops::{
    CloseDesktop, DESKTOP_ACCESS_FLAGS, DESKTOP_CONTROL_FLAGS, GetUserObjectInformationW, HDESK,
    OpenInputDesktop, SetThreadDesktop, UOI_NAME,
};
use windows::Win32::System::Threading::{
    CreateEventW, GetCurrentProcessId, OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, QueryFullProcessImageNameW,
    WaitForSingleObject,
};
use windows::Win32::UI::WindowsAndMessaging::GetCursorPos;
use windows::core::{PCWSTR, PWSTR};

/// The pipe's name for a session: one injector, one pipe, per session.
#[must_use]
pub fn pipe_name(session_id: u32) -> String {
    format!(r"\\.\pipe\crossover-desktop-input-{session_id}")
}

/// The session this process runs in.
///
/// # Errors
///
/// If Windows cannot say.
pub fn current_session_id() -> io::Result<u32> {
    let mut session = 0u32;
    // SAFETY: `session` is a local the call writes on success.
    unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &raw mut session) }?;
    Ok(session)
}

fn owned(handle: HANDLE) -> OwnedHandle {
    // SAFETY: every caller passes a handle it just received from a
    // successful Win32 call and owns exclusively; OwnedHandle closes it once.
    unsafe { OwnedHandle::from_raw_handle(handle.0) }
}

fn raw(handle: &OwnedHandle) -> HANDLE {
    HANDLE(handle.as_raw_handle())
}

fn wide_nul(value: &str) -> Vec<u16> {
    OsStr::new(value)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// The worker process the service launched, held open for the injector's
/// lifetime.
#[derive(Debug)]
pub struct WorkerProcess {
    pid: u32,
    handle: OwnedHandle,
}

impl WorkerProcess {
    /// Open the worker by PID.
    ///
    /// # Errors
    ///
    /// If the process does not exist or cannot be opened.
    pub fn open(pid: u32) -> io::Result<Self> {
        // SAFETY: OpenProcess has no preconditions; the handle it returns
        // on success is owned here alone.
        let handle = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                false,
                pid,
            )
        }?;
        Ok(Self {
            pid,
            handle: owned(handle),
        })
    }

    /// The worker's PID.
    #[must_use]
    pub const fn pid(&self) -> u32 {
        self.pid
    }

    /// Whether the worker has exited.
    #[must_use]
    pub fn has_exited(&self) -> bool {
        // SAFETY: the handle is live and was opened with SYNCHRONIZE.
        let status = unsafe { WaitForSingleObject(raw(&self.handle), 0) };
        status != WAIT_TIMEOUT
    }

    /// Wait up to `timeout` for the worker to exit; true if it has.
    #[must_use]
    pub fn wait_exit(&self, timeout: std::time::Duration) -> bool {
        let millis = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX - 1);
        // SAFETY: the handle is live and was opened with SYNCHRONIZE.
        unsafe { WaitForSingleObject(raw(&self.handle), millis) == WAIT_OBJECT_0 }
    }

    /// The worker's logon SID, as an SDDL string: the identity the pipe's
    /// DACL admits. It names the worker's logon session, not its user, so
    /// another session of the same user is not admitted.
    ///
    /// # Errors
    ///
    /// If the worker's token cannot be read, which needs SYSTEM.
    pub fn logon_sid(&self) -> io::Result<String> {
        let mut token = HANDLE::default();
        // SAFETY: the process handle is live; `token` is a local the call
        // fills in on success.
        unsafe { OpenProcessToken(raw(&self.handle), TOKEN_QUERY, &raw mut token) }?;
        let token = owned(token);

        let mut needed = 0u32;
        // SAFETY: a size query with no buffer; it fails with
        // ERROR_INSUFFICIENT_BUFFER and sets `needed`.
        let _ =
            unsafe { GetTokenInformation(raw(&token), TokenLogonSid, None, 0, &raw mut needed) };
        if needed == 0 || needed > 4096 {
            return Err(io::Error::other("the worker's token reported no logon SID"));
        }
        // u64 storage keeps the buffer aligned for TOKEN_GROUPS.
        let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
        // SAFETY: `buffer` holds at least `needed` bytes, aligned for
        // TOKEN_GROUPS; the token handle is live.
        unsafe {
            GetTokenInformation(
                raw(&token),
                TokenLogonSid,
                Some(buffer.as_mut_ptr().cast()),
                needed,
                &raw mut needed,
            )
        }?;
        // TOKEN_GROUPS: a u32 count, then SID_AND_ATTRIBUTES entries whose
        // SID pointers point later into the same buffer. Read the count and
        // the first SID pointer at their offsets, inside the bytes Windows
        // reported, rather than through a reference to the whole struct.
        let filled = usize::try_from(needed).unwrap_or(0).min(buffer.len() * 8);
        let first_sid_at = std::mem::offset_of!(TOKEN_GROUPS, Groups)
            + std::mem::offset_of!(SID_AND_ATTRIBUTES, Sid);
        if filled < first_sid_at + size_of::<PSID>() {
            return Err(io::Error::other(
                "the worker's logon SID record is too short",
            ));
        }
        let bytes = buffer.as_ptr().cast::<u8>();
        // SAFETY: the count is the buffer's first u32, inside `filled`.
        let count = unsafe { std::ptr::read_unaligned(bytes.cast::<u32>()) };
        if count != 1 {
            return Err(io::Error::other(
                "the worker's token has no single logon SID",
            ));
        }
        // SAFETY: the pointer lies inside `filled`, checked above.
        let sid = unsafe { std::ptr::read_unaligned(bytes.add(first_sid_at).cast::<PSID>()) };
        // SAFETY: IsValidSid reads only the SID's header and the
        // sub-authorities it declares; Windows wrote it into `buffer`.
        if sid.0.is_null() || !unsafe { IsValidSid(sid) }.as_bool() {
            return Err(io::Error::other("the worker's logon SID is not valid"));
        }
        let mut text = PWSTR::null();
        // SAFETY: the SID points into `buffer`, alive for the call; on
        // success `text` is LocalAlloc'd and freed below.
        unsafe { ConvertSidToStringSidW(sid, &raw mut text) }?;
        // SAFETY: `text` is a NUL-terminated string from the call above.
        let sid = unsafe { text.to_string() };
        // SAFETY: allocated by ConvertSidToStringSidW, freed exactly once.
        unsafe { LocalFree(Some(HLOCAL(text.0.cast()))) };
        sid.map_err(|_| io::Error::other("the worker's logon SID is not valid UTF-16"))
    }
}

/// The SDDL of the pipe's DACL: SYSTEM, and the worker's logon session.
/// Protected, so nothing is inherited.
fn pipe_sddl(logon_sid: &str) -> String {
    format!("D:P(A;;GA;;;SY)(A;;GRGW;;;{logon_sid})")
}

/// The input pipe's one instance, server side.
#[derive(Debug)]
pub struct PipeServer {
    handle: OwnedHandle,
}

/// The pipe's buffer size in each direction: a few of the largest frames.
const PIPE_BUFFER_BYTES: u32 = 16 * 1024;

impl PipeServer {
    /// Create the pipe `name`, admitting only SYSTEM and `logon_sid`.
    ///
    /// # Errors
    ///
    /// If the name is already taken (someone else created it first) or the
    /// pipe cannot be created.
    pub fn create(name: &str, logon_sid: &str) -> io::Result<Self> {
        if !logon_sid.starts_with("S-1-5-5-") {
            return Err(io::Error::other("refusing a pipe DACL for a non-logon SID"));
        }
        let sddl = wide_nul(&pipe_sddl(logon_sid));
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `sddl` is NUL-terminated and outlives the call, which
        // writes a LocalAlloc'd descriptor freed below.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl.as_ptr()),
                SDDL_REVISION_1,
                &raw mut descriptor,
                None,
            )
        }?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: false.into(),
        };
        let wide_name = wide_nul(name);
        // SAFETY: the name and the descriptor outlive the call.
        let handle = unsafe {
            CreateNamedPipeW(
                PCWSTR(wide_name.as_ptr()),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                PIPE_BUFFER_BYTES,
                PIPE_BUFFER_BYTES,
                0,
                Some(&raw const attributes),
            )
        };
        let error = io::Error::last_os_error();
        // SAFETY: allocated by the SDDL conversion above, freed exactly
        // once, after its last use.
        unsafe { LocalFree(Some(HLOCAL(descriptor.0))) };
        if handle == INVALID_HANDLE_VALUE || handle.is_invalid() {
            return Err(error);
        }
        Ok(Self {
            handle: owned(handle),
        })
    }

    /// Wait for a client and accept it only if it is `worker`. Any other
    /// client is disconnected and the wait goes on. Returns `false` if the
    /// wait was cancelled ([`Self::cancel`]) or the worker exited.
    ///
    /// # Errors
    ///
    /// If the pipe fails.
    pub fn accept(&self, worker: &WorkerProcess) -> io::Result<bool> {
        loop {
            if worker.has_exited() {
                return Ok(false);
            }
            match self.overlapped(|overlapped| {
                // SAFETY: the pipe handle is live and overlapped; the
                // OVERLAPPED outlives the operation (see `overlapped`).
                unsafe { ConnectNamedPipe(raw(&self.handle), Some(overlapped)) }
            }) {
                Ok(_) => {}
                Err(error) if error.raw_os_error() == Some(win32_code(ERROR_PIPE_CONNECTED.0)) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => return Ok(false),
                Err(error) => return Err(error),
            }
            let mut client = 0u32;
            // SAFETY: the pipe is connected; `client` is a local.
            let identified =
                unsafe { GetNamedPipeClientProcessId(raw(&self.handle), &raw mut client) };
            if identified.is_ok() && client == worker.pid() {
                return Ok(true);
            }
            tracing::warn!(
                client_pid = client,
                worker_pid = worker.pid(),
                "refused a desktop-input pipe client that is not the worker"
            );
            self.disconnect();
        }
    }

    /// Read up to `buf.len()` bytes. `Ok(0)` when the client closed the pipe.
    ///
    /// # Errors
    ///
    /// If the read fails; [`io::ErrorKind::Interrupted`] if cancelled.
    pub fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        let len = buf.len();
        let result = self.overlapped(|overlapped| {
            // SAFETY: `buf` outlives the operation, which `overlapped`
            // waits for before returning.
            unsafe { ReadFile(raw(&self.handle), Some(buf), None, Some(overlapped)) }
        });
        match result {
            Ok(read) => Ok(usize::try_from(read).unwrap_or(len).min(len)),
            Err(error) if error.raw_os_error() == Some(win32_code(ERROR_BROKEN_PIPE.0)) => Ok(0),
            // Byte mode never reports partial messages; treat it as data.
            Err(error) if error.raw_os_error() == Some(win32_code(ERROR_MORE_DATA.0)) => Ok(len),
            Err(error) => Err(error),
        }
    }

    /// Write all of `bytes`.
    ///
    /// # Errors
    ///
    /// If the write fails or the client has gone.
    pub fn write_all(&self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            let chunk = bytes;
            let written = self.overlapped(|overlapped| {
                // SAFETY: `chunk` outlives the operation, which
                // `overlapped` waits for before returning.
                unsafe { WriteFile(raw(&self.handle), Some(chunk), None, Some(overlapped)) }
            })?;
            let written = usize::try_from(written).unwrap_or(0);
            if written == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "pipe accepted nothing",
                ));
            }
            bytes = &bytes[written.min(bytes.len())..];
        }
        Ok(())
    }

    /// Drop the current client, so the next [`Self::accept`] waits for a new
    /// one.
    pub fn disconnect(&self) {
        // SAFETY: the pipe handle is live. Failure means no client, which
        // is the state wanted.
        let _ = unsafe { DisconnectNamedPipe(raw(&self.handle)) };
    }

    /// Cancel every pending operation on the pipe, from any thread: a
    /// blocked [`Self::accept`] returns `false`, and a blocked read or write
    /// returns [`io::ErrorKind::Interrupted`].
    pub fn cancel(&self) {
        // SAFETY: the pipe handle is live; None cancels all its I/O.
        let _ = unsafe { CancelIoEx(raw(&self.handle), None) };
    }

    fn overlapped(
        &self,
        start: impl FnOnce(*mut OVERLAPPED) -> windows::core::Result<()>,
    ) -> io::Result<u32> {
        run_overlapped(&self.handle, start)
    }
}

/// Why the worker would not use a pipe it found.
#[derive(Debug)]
pub enum ServerRefused {
    /// The pipe's owner is not SYSTEM or Administrators: something other
    /// than the service's injector created it.
    Owner,
    /// The process serving the pipe is not the injector installed beside
    /// this worker.
    Image {
        /// The serving process's image, as Windows reports it.
        found: std::path::PathBuf,
    },
    /// The checks themselves failed, which refuses as well.
    Io(io::Error),
}

impl std::fmt::Display for ServerRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Owner => write!(f, "the pipe is not owned by SYSTEM or Administrators"),
            Self::Image { found } => {
                write!(
                    f,
                    "the pipe is served by {}, not the injector",
                    found.display()
                )
            }
            Self::Io(error) => write!(f, "checking the pipe's server failed: {error}"),
        }
    }
}

/// The input pipe, worker side.
#[derive(Debug)]
pub struct PipeClient {
    handle: OwnedHandle,
}

impl PipeClient {
    /// Connect to this session's injector, if one is serving. `Ok(None)`
    /// when no injector is listening, which is the normal state with every
    /// route off.
    ///
    /// The connection asks for identification-level impersonation only, so
    /// whatever serves the pipe can learn who the worker is but never act
    /// as it.
    ///
    /// # Errors
    ///
    /// If the pipe exists but cannot be opened.
    pub fn connect(session_id: u32) -> io::Result<Option<Self>> {
        Self::connect_named(&pipe_name(session_id))
    }

    fn connect_named(name: &str) -> io::Result<Option<Self>> {
        let name = wide_nul(name);
        // SAFETY: the name is NUL-terminated and outlives the call.
        let opened = unsafe {
            CreateFileW(
                PCWSTR(name.as_ptr()),
                (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                None,
            )
        };
        match opened {
            Ok(handle) => Ok(Some(Self {
                handle: owned(handle),
            })),
            Err(error)
                if error.code() == ERROR_FILE_NOT_FOUND.to_hresult()
                    || error.code() == ERROR_PIPE_BUSY.to_hresult() =>
            {
                Ok(None)
            }
            Err(error) => Err(io_from(&error)),
        }
    }

    /// Check that the pipe is the real injector's before sending it input:
    /// owned by SYSTEM or Administrators, and served by `expected_image`.
    /// A process running as the user could create a pipe of the same name
    /// when no injector is running; it fails the owner check, and anything
    /// else fails the image check.
    ///
    /// # Errors
    ///
    /// [`ServerRefused`] says which check failed.
    pub fn verify_server(&self, expected_image: &std::path::Path) -> Result<(), ServerRefused> {
        let owner = kernel_object_owner(&self.handle).map_err(ServerRefused::Io)?;
        if !matches!(owner, Trustee::System | Trustee::Administrators) {
            return Err(ServerRefused::Owner);
        }
        let mut server = 0u32;
        // SAFETY: the pipe handle is live and connected; `server` is a local.
        unsafe { GetNamedPipeServerProcessId(raw(&self.handle), &raw mut server) }
            .map_err(|error| ServerRefused::Io(io_from(&error)))?;
        let found = process_image(server).map_err(ServerRefused::Io)?;
        if same_path(&found, expected_image) {
            Ok(())
        } else {
            Err(ServerRefused::Image { found })
        }
    }

    /// Read up to `buf.len()` bytes. `Ok(0)` when the injector closed the
    /// pipe.
    ///
    /// # Errors
    ///
    /// If the read fails; [`io::ErrorKind::Interrupted`] if cancelled.
    pub fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        let len = buf.len();
        let result = run_overlapped(&self.handle, |overlapped| {
            // SAFETY: `buf` outlives the operation, which `run_overlapped`
            // waits for before returning.
            unsafe { ReadFile(raw(&self.handle), Some(buf), None, Some(overlapped)) }
        });
        match result {
            Ok(read) => Ok(usize::try_from(read).unwrap_or(len).min(len)),
            Err(error) if error.raw_os_error() == Some(win32_code(ERROR_BROKEN_PIPE.0)) => Ok(0),
            Err(error) if error.raw_os_error() == Some(win32_code(ERROR_MORE_DATA.0)) => Ok(len),
            Err(error) => Err(error),
        }
    }

    /// Write all of `bytes`.
    ///
    /// # Errors
    ///
    /// If the write fails or the injector has gone.
    pub fn write_all(&self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            let chunk = bytes;
            let written = run_overlapped(&self.handle, |overlapped| {
                // SAFETY: `chunk` outlives the operation, which
                // `run_overlapped` waits for before returning.
                unsafe { WriteFile(raw(&self.handle), Some(chunk), None, Some(overlapped)) }
            })?;
            let written = usize::try_from(written).unwrap_or(0);
            if written == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "pipe accepted nothing",
                ));
            }
            bytes = &bytes[written.min(bytes.len())..];
        }
        Ok(())
    }

    /// Cancel every pending operation on the pipe, from any thread.
    pub fn cancel(&self) {
        // SAFETY: the pipe handle is live; None cancels all its I/O.
        let _ = unsafe { CancelIoEx(raw(&self.handle), None) };
    }
}

/// The owner of a kernel object, read into an owned buffer and parsed by
/// the same pure parser the switches file uses.
fn kernel_object_owner(handle: &OwnedHandle) -> io::Result<Trustee> {
    let information = OWNER_SECURITY_INFORMATION.0;
    let mut needed = 0u32;
    // SAFETY: a size query with no buffer: Windows writes only `needed`.
    let _ = unsafe { GetKernelObjectSecurity(raw(handle), information, None, 0, &raw mut needed) };
    let len = usize::try_from(needed).unwrap_or(usize::MAX);
    if len == 0 || len > MAX_DESCRIPTOR_BYTES {
        return Err(io::Error::other(
            "the pipe's security descriptor is unreadable",
        ));
    }
    let mut buffer = vec![0u8; len];
    // SAFETY: `buffer` is `needed` bytes long and outlives the call.
    unsafe {
        GetKernelObjectSecurity(
            raw(handle),
            information,
            Some(PSECURITY_DESCRIPTOR(buffer.as_mut_ptr().cast())),
            needed,
            &raw mut needed,
        )
    }
    .map_err(|error| io_from(&error))?;
    parse_descriptor(&buffer)
        .map(|(owner, _)| owner)
        .map_err(|_| io::Error::other("the pipe's security descriptor is malformed"))
}

/// The full Win32 path of process `pid`'s image.
fn process_image(pid: u32) -> io::Result<std::path::PathBuf> {
    // SAFETY: OpenProcess has no preconditions; the handle is owned below.
    let process = owned(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }?);
    let mut buffer = vec![0u16; 32_768];
    let mut len = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
    // SAFETY: `buffer` holds `len` UTF-16 units; Windows writes at most that
    // many and sets `len` to the count written.
    unsafe {
        QueryFullProcessImageNameW(
            raw(&process),
            PROCESS_NAME_WIN32,
            PWSTR(buffer.as_mut_ptr()),
            &raw mut len,
        )
    }?;
    let len = usize::try_from(len).unwrap_or(0).min(buffer.len());
    Ok(std::path::PathBuf::from(
        <std::ffi::OsString as std::os::windows::ffi::OsStringExt>::from_wide(&buffer[..len]),
    ))
}

/// Whether two Win32 paths name the same file, compared as Windows
/// compares names: case-insensitively.
fn same_path(a: &std::path::Path, b: &std::path::Path) -> bool {
    a.as_os_str()
        .to_string_lossy()
        .eq_ignore_ascii_case(&b.as_os_str().to_string_lossy())
}

/// Run one overlapped operation on `handle` to completion on this thread.
fn run_overlapped(
    handle: &OwnedHandle,
    start: impl FnOnce(*mut OVERLAPPED) -> windows::core::Result<()>,
) -> io::Result<u32> {
    // SAFETY: CreateEventW has no preconditions; a manual-reset,
    // initially unsignalled, unnamed event owned here alone.
    let event = owned(unsafe { CreateEventW(None, true, false, None) }?);
    let mut overlapped = OVERLAPPED {
        hEvent: raw(&event),
        ..Default::default()
    };
    match start(&raw mut overlapped) {
        Ok(()) => {}
        Err(error) if error.code() == ERROR_IO_PENDING.to_hresult() => {}
        Err(error) => return Err(io_from(&error)),
    }
    let mut transferred = 0u32;
    // SAFETY: `overlapped` is the structure the operation was started
    // with and lives until this wait returns; waiting (bWait = true)
    // means the kernel is done with it before it goes out of scope.
    match unsafe {
        GetOverlappedResult(
            raw(handle),
            &raw const overlapped,
            &raw mut transferred,
            true,
        )
    } {
        Ok(()) => Ok(transferred),
        Err(error) => {
            let error = io_from(&error);
            // ERROR_OPERATION_ABORTED: cancelled by `cancel`.
            if error.raw_os_error() == Some(995) {
                Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "pipe operation cancelled",
                ))
            } else {
                Err(error)
            }
        }
    }
}

/// The Win32 error code inside an `HRESULT_FROM_WIN32`, as `raw_os_error`
/// reports it.
fn win32_code(code: u32) -> i32 {
    i32::try_from(code).unwrap_or(i32::MAX)
}

fn io_from(error: &windows::core::Error) -> io::Error {
    // HRESULT_FROM_WIN32 keeps the Win32 code in the low 16 bits under
    // facility 7; anything else is reported as-is.
    let hresult = error.code().0.cast_unsigned();
    if hresult & 0xFFFF_0000 == 0x8007_0000 {
        io::Error::from_raw_os_error(win32_code(hresult & 0xFFFF))
    } else {
        io::Error::other(error.message())
    }
}

/// Which kind of desktop a desktop name is. Only the user's own desktop is
/// `Default`; Winlogon's secure desktop, the screen saver's, and anything
/// else are treated as secure, the conservative choice.
#[must_use]
pub fn desktop_kind(name: &str) -> Desktop {
    if name.eq_ignore_ascii_case("Default") {
        Desktop::User
    } else {
        Desktop::Secure
    }
}

/// The desktop receiving input, opened so this thread can attach to it.
#[derive(Debug)]
pub struct InputDesktop {
    handle: HDESK,
    name: String,
}

// SAFETY: a desktop handle is a kernel object handle, usable from any
// thread; only SetThreadDesktop is thread-specific, and it is called on the
// thread that wants to attach.
unsafe impl Send for InputDesktop {}

impl InputDesktop {
    /// Open the desktop receiving input now. Needs SYSTEM for the secure
    /// desktop.
    ///
    /// # Errors
    ///
    /// If it cannot be opened, as from a user process on the secure desktop.
    pub fn open() -> io::Result<Self> {
        // GENERIC_ALL, as SendInput on another desktop needs its
        // journal-playback and write rights and SYSTEM holds them all.
        const GENERIC_ALL: u32 = 0x1000_0000;
        // SAFETY: no preconditions; the returned handle is owned here and
        // closed in Drop.
        let handle = unsafe {
            OpenInputDesktop(
                DESKTOP_CONTROL_FLAGS(0),
                false,
                DESKTOP_ACCESS_FLAGS(GENERIC_ALL),
            )
        }?;
        // Built once, then named in place. Never `Self { name, ..desktop }`:
        // the handle is Copy, so that copies it out of a temporary whose Drop
        // then closes it, leaving the result holding a closed handle. If the
        // name query fails, Drop closes the handle here.
        let mut desktop = Self {
            handle,
            name: String::new(),
        };
        desktop.name = desktop.query_name()?;
        Ok(desktop)
    }

    fn query_name(&self) -> io::Result<String> {
        let mut buffer = [0u16; 128];
        let mut needed = 0u32;
        // SAFETY: the buffer is a local of the size passed, in bytes; the
        // handle is live.
        unsafe {
            GetUserObjectInformationW(
                HANDLE(self.handle.0),
                UOI_NAME,
                Some(buffer.as_mut_ptr().cast()),
                u32::try_from(size_of_val(&buffer)).unwrap_or(0),
                Some(&raw mut needed),
            )
        }?;
        let len = buffer
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(buffer.len());
        Ok(String::from_utf16_lossy(&buffer[..len]))
    }

    /// The desktop's name, such as `Default` or `Winlogon`.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The desktop's kind.
    #[must_use]
    pub fn kind(&self) -> Desktop {
        desktop_kind(&self.name)
    }

    /// Attach the calling thread to this desktop, so its `SendInput` and
    /// `GetCursorPos` act here. The thread must own no window and no hook.
    ///
    /// # Errors
    ///
    /// If Windows refuses, as for a thread with a window.
    pub fn attach_current_thread(&self) -> io::Result<()> {
        // SAFETY: the handle is live for as long as `self`, and the caller
        // keeps `self` while attached.
        unsafe { SetThreadDesktop(self.handle) }.map_err(|error| io_from(&error))
    }
}

impl Drop for InputDesktop {
    fn drop(&mut self) {
        // SAFETY: the handle came from OpenInputDesktop and is closed once.
        // Closing the desktop a thread is attached to fails harmlessly.
        let _ = unsafe { CloseDesktop(self.handle) };
    }
}

/// Where the cursor is on the calling thread's desktop, from the virtual
/// desktop's top-left, as the worker's display code reports it.
///
/// # Errors
///
/// If Windows cannot say, as on a desktop the thread is not attached to.
pub fn cursor_position() -> io::Result<CursorPoint> {
    let mut point = windows::Win32::Foundation::POINT::default();
    // SAFETY: `point` is a local the call writes on success.
    unsafe { GetCursorPos(&raw mut point) }?;
    let (origin_x, origin_y) = crate::display::desktop_origin();
    Ok(CursorPoint {
        x: point.x - origin_x,
        y: point.y - origin_y,
    })
}

/// Whether `session` is locked: `Some(true)` locked, `Some(false)`
/// unlocked, `None` if Windows does not know, which callers must treat as
/// neither (no secure-desktop route).
///
/// # Errors
///
/// If the query fails.
pub fn session_lock_state(session: u32) -> io::Result<Option<bool>> {
    /// `WTS_SESSIONSTATE_LOCK` and `WTS_SESSIONSTATE_UNLOCK`.
    const LOCKED: i32 = 0;
    const UNLOCKED: i32 = 1;
    let mut buffer = PWSTR::null();
    let mut bytes = 0u32;
    // SAFETY: the out parameters are locals; on success `buffer` is
    // allocated by WTS and freed below.
    unsafe {
        WTSQuerySessionInformationW(
            None,
            session,
            WTSSessionInfoEx,
            &raw mut buffer,
            &raw mut bytes,
        )
    }?;
    let state = if (bytes as usize) < size_of::<WTSINFOEXW>() {
        None
    } else {
        // SAFETY: the buffer holds a WTSINFOEXW (checked by size); level 1
        // is the only level Windows returns.
        let info = unsafe { std::ptr::read_unaligned(buffer.0.cast::<WTSINFOEXW>()) };
        // SAFETY: as above, the union's level-1 arm.
        let flags = unsafe { info.Data.WTSInfoExLevel1.SessionFlags };
        match (info.Level, flags) {
            (1, LOCKED) => Some(true),
            (1, UNLOCKED) => Some(false),
            _ => None,
        }
    };
    // SAFETY: allocated by WTSQuerySessionInformationW, freed exactly once.
    unsafe { WTSFreeMemory(buffer.0.cast()) };
    Ok(state)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::{
        InputDesktop, PipeClient, PipeServer, ServerRefused, WorkerProcess, current_session_id,
        desktop_kind, pipe_sddl, session_lock_state,
    };
    use crossover_desktop_pipe::Desktop;

    #[test]
    fn only_the_default_desktop_is_the_users() {
        assert_eq!(desktop_kind("Default"), Desktop::User);
        assert_eq!(desktop_kind("default"), Desktop::User);
        for name in ["Winlogon", "Screen-saver", "Disconnect", "", "Default2"] {
            assert_eq!(desktop_kind(name), Desktop::Secure, "{name}");
        }
    }

    #[test]
    fn the_pipe_dacl_names_system_and_the_logon_session_only() {
        assert_eq!(
            pipe_sddl("S-1-5-5-0-12345"),
            "D:P(A;;GA;;;SY)(A;;GRGW;;;S-1-5-5-0-12345)"
        );
    }

    #[test]
    fn a_dacl_for_anything_but_a_logon_sid_is_refused() {
        for sid in ["S-1-1-0", "S-1-5-11", "WD", "S-1-5-21-1-2-3-1001"] {
            assert!(
                PipeServer::create(r"\\.\pipe\crossover-test-never", sid).is_err(),
                "{sid}"
            );
        }
    }

    #[test]
    fn this_process_can_be_held_as_a_worker() {
        let me = WorkerProcess::open(std::process::id()).expect("open self");
        assert_eq!(me.pid(), std::process::id());
        assert!(!me.has_exited());
        assert!(!me.wait_exit(Duration::from_millis(1)));
    }

    /// A desktop returned by `open` holds a live handle: a fresh thread with
    /// no windows can attach to it. (An earlier version closed the handle
    /// while building the value.)
    #[test]
    fn an_opened_input_desktop_can_be_attached_to() {
        let Ok(desktop) = InputDesktop::open() else {
            // No input desktop this process may open (a CI service session,
            // or a locked machine): nothing to attach to.
            return;
        };
        let attached = std::thread::spawn(move || desktop.attach_current_thread())
            .join()
            .expect("thread");
        assert!(attached.is_ok(), "{attached:?}");
    }

    #[test]
    fn the_input_desktop_and_session_are_readable_from_a_user_session() {
        // On an interactive desktop the input desktop is Default; on a CI
        // runner's service session there may be none, which is not a
        // failure of this code.
        if let Ok(desktop) = InputDesktop::open() {
            assert!(!desktop.name().is_empty());
        }
        let session = current_session_id().expect("session id");
        let _ = session_lock_state(session).expect("lock state query");
    }

    /// The pipe end to end, with this process as both worker and client:
    /// the logon SID is this process's own, which only SYSTEM can usually
    /// read from another process but any process can read from itself.
    #[test]
    fn the_worker_connects_writes_and_is_read_back() {
        let me = WorkerProcess::open(std::process::id()).expect("open self");
        let Ok(sid) = me.logon_sid() else {
            // A token without a logon SID (some service sessions): nothing
            // to admit, so nothing to test here.
            return;
        };
        let name = format!(
            r"\\.\pipe\crossover-desktop-input-test-{}",
            std::process::id()
        );
        let server = Arc::new(PipeServer::create(&name, &sid).expect("create"));
        // A second instance of the same name is refused: no squatting.
        assert!(PipeServer::create(&name, &sid).is_err());

        let client_name = name.clone();
        let client = std::thread::spawn(move || {
            use std::io::{Read, Write};
            let mut pipe = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&client_name)
                .expect("connect");
            pipe.write_all(b"hello").expect("write");
            let mut reply = [0u8; 5];
            pipe.read_exact(&mut reply).expect("read");
            reply
        });

        assert!(server.accept(&me).expect("accept"));
        let mut got = Vec::new();
        let mut buf = [0u8; 16];
        while got.len() < 5 {
            let read = server.read(&mut buf).expect("read");
            assert!(read > 0, "client closed early");
            got.extend_from_slice(&buf[..read]);
        }
        assert_eq!(got, b"hello");
        server.write_all(b"world").expect("write");
        assert_eq!(&client.join().expect("client"), b"world");
        // The client has gone: a read sees the close.
        assert_eq!(server.read(&mut buf).expect("closed"), 0);
        server.disconnect();
    }

    #[test]
    fn with_no_injector_serving_there_is_nothing_to_connect_to() {
        assert!(
            PipeClient::connect(u32::MAX - 7)
                .expect("connect")
                .is_none()
        );
    }

    /// A pipe this test process serves is what a squatter's would be: not
    /// owned by SYSTEM or Administrators when the test runs unelevated, and
    /// never served by the injector's image. The worker refuses it either
    /// way, and the pipe still carries bytes both ways.
    #[test]
    fn a_pipe_not_served_by_the_injector_is_refused() {
        let me = WorkerProcess::open(std::process::id()).expect("open self");
        let Ok(sid) = me.logon_sid() else {
            return;
        };
        let name = format!(
            r"\\.\pipe\crossover-desktop-input-client-test-{}",
            std::process::id()
        );
        let server = Arc::new(PipeServer::create(&name, &sid).expect("create"));
        let accepting = {
            let server = Arc::clone(&server);
            std::thread::spawn(move || {
                let me = WorkerProcess::open(std::process::id()).expect("open self");
                assert!(server.accept(&me).expect("accept"));
                server.write_all(b"ok").expect("write");
                server
            })
        };
        let client = PipeClient::connect_named(&name)
            .expect("connect")
            .expect("a server is listening");

        let injector =
            std::path::Path::new(r"C:\Program Files\Crossover\crossover-desktop-input.exe");
        match client.verify_server(injector) {
            Err(ServerRefused::Owner) => {}
            Err(ServerRefused::Image { found }) => {
                // Elevated: the owner is Administrators, so the image check
                // is what refuses; the server it found is this test.
                let me = std::env::current_exe().expect("current exe");
                assert!(super::same_path(&found, &me), "found {}", found.display());
                assert!(client.verify_server(&me).is_ok());
            }
            other => panic!("expected a refusal, got {other:?}"),
        }

        let server = accepting.join().expect("server");
        let mut buf = [0u8; 2];
        let mut got = 0;
        while got < 2 {
            let read = client.read(&mut buf[got..]).expect("read");
            assert!(read > 0);
            got += read;
        }
        assert_eq!(&buf, b"ok");
        client.write_all(b"hi").expect("write");
        let mut back = [0u8; 2];
        let mut got = 0;
        while got < 2 {
            got += server.read(&mut back[got..]).expect("read");
        }
        assert_eq!(&back, b"hi");
    }

    #[test]
    fn paths_compare_as_windows_compares_names() {
        use std::path::Path;
        assert!(super::same_path(
            Path::new(r"C:\Program Files\Crossover\crossover-desktop-input.exe"),
            Path::new(r"c:\program files\crossover\CROSSOVER-DESKTOP-INPUT.EXE"),
        ));
        assert!(!super::same_path(
            Path::new(r"C:\Program Files\Crossover\crossover-desktop-input.exe"),
            Path::new(r"C:\Users\x\crossover-desktop-input.exe"),
        ));
    }

    /// A client in the same logon session (so the DACL admits it) that is
    /// not the worker is disconnected, and the worker is then accepted.
    #[test]
    fn a_client_that_is_not_the_worker_is_refused() {
        let me = WorkerProcess::open(std::process::id()).expect("open self");
        let Ok(sid) = me.logon_sid() else { return };
        let name = format!(
            r"\\.\pipe\crossover-desktop-input-impostor-{}",
            std::process::id()
        );
        let server = Arc::new(PipeServer::create(&name, &sid).expect("create"));

        // The impostor: another process of this user, which connects, sends a
        // byte, and exits 0 only if the pipe is then closed on it.
        let script = format!(
            "$p = New-Object System.IO.Pipes.NamedPipeClientStream('.', '{}', 'InOut'); \
             $p.Connect(10000); $p.WriteByte(1); $p.Flush(); \
             try {{ if ($p.ReadByte() -eq -1) {{ exit 0 }} else {{ exit 1 }} }} \
             catch {{ exit 0 }}",
            name.trim_start_matches(r"\\.\pipe\")
        );
        let Ok(mut impostor) = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .spawn()
        else {
            return;
        };

        // The worker connects only after the impostor has gone, and sends 2;
        // the impostor sent 1. If the server had accepted the impostor, its
        // byte is the one read below, and the test fails rather than hangs:
        // the disconnect after the read lets the impostor exit either way.
        let worker_name = name.clone();
        let worker = std::thread::spawn(move || {
            use std::io::Write;
            let refused = impostor.wait().is_ok_and(|status| status.success());
            let pipe = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&worker_name);
            let connected = pipe.and_then(|mut pipe| pipe.write_all(&[2])).is_ok();
            (refused, connected)
        });

        assert!(server.accept(&me).expect("accept"));
        let mut first = [0u8; 1];
        let read = server.read(&mut first).expect("read");
        server.disconnect();
        assert_eq!(
            (read, first[0]),
            (1, 2),
            "the byte read must be the worker's"
        );
        let (refused, connected) = worker.join().expect("worker");
        assert!(refused, "the impostor must see its pipe closed, not served");
        assert!(connected, "the worker connected");
    }

    #[test]
    fn cancel_unblocks_a_waiting_accept() {
        let me = WorkerProcess::open(std::process::id()).expect("open self");
        let Ok(sid) = me.logon_sid() else { return };
        let name = format!(
            r"\\.\pipe\crossover-desktop-input-cancel-{}",
            std::process::id()
        );
        let server = Arc::new(PipeServer::create(&name, &sid).expect("create"));
        let canceller = Arc::clone(&server);
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            canceller.cancel();
        });
        assert!(
            !server
                .accept(&me)
                .expect("cancelled accept is not an error")
        );
        handle.join().expect("canceller");
    }
}
