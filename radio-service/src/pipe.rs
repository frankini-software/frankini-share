// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The named pipe between the service and its clients, both ends.
//!
//! Server side:
//! - an explicit DACL: full access for SYSTEM only (the service), and for interactive users exactly read data, write
//!   data, read attributes, read control and synchronize; no `FILE_CREATE_PIPE_INSTANCE` for anyone else, so no other
//!   process can add an instance of our pipe and catch a client; network logons denied outright;
//! - the first instance created with `FILE_FLAG_FIRST_PIPE_INSTANCE`: if anyone else holds the name, the service
//!   refuses to start instead of sharing it; remote clients rejected (`PIPE_REJECT_REMOTE_CLIENTS`);
//! - each client checked before `hello`: its process must run in a user session (not session 0), be one of the
//!   allowed programs, by its full path read from the process (the registration's clients, whose folders only
//!   administrators can write; this build's own are the app and the core beside the service), and run at medium
//!   integrity or above outside an AppContainer.
//!
//! Client side:
//! - the pipe is opened with exactly the rights the DACL grants (no generic write, which would include the right to
//!   create instances) and at the identification impersonation level, so the server may learn who connects but
//!   never act as the client;
//! - before anything is read, the pipe object's owner must be LocalSystem: only the service, running as SYSTEM, can
//!   have created it. A program of another user (or of the same user) that took the name while the service was
//!   stopped fails this check. Development builds may also accept a pipe owned by the current user (a service run
//!   from a console).
//!
//! Every `unsafe` block below is a call into a documented Win32 function with arguments built right before it; the
//! memory those functions allocate is freed by the wrappers' `Drop`.

use std::ffi::{c_void, OsString};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, IntoRawHandle, OwnedHandle, RawHandle};
use std::path::{Path, PathBuf};

use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer, PipeMode, ServerOptions};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{LocalFree, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_KERNEL_OBJECT,
};
use windows::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, IsWellKnownSid, TokenIntegrityLevel,
    TokenIsAppContainer, TokenUser, WinLocalSystemSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::System::Pipes::{GetNamedPipeClientProcessId, GetNamedPipeClientSessionId};
use windows::Win32::System::SystemServices::SECURITY_MANDATORY_MEDIUM_RID;
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::protocol::MAX_CLIENTS;
use crate::registration::{same_path, Registration};

/// Instances of the service's pipe at once, at most: the clients served, the one waiting for the next connection
/// (the server makes it only once the last one was accepted or refused), and one more for a session that has ended
/// while its instance is not closed yet. The server's own count of clients is what limits them; this is the system's
/// bound above it.
pub const MAX_INSTANCES: usize = MAX_CLIENTS + 2;

/// The rights an interactive client gets: FILE_READ_DATA, FILE_WRITE_DATA, FILE_READ_ATTRIBUTES, READ_CONTROL and
/// SYNCHRONIZE. Not FILE_APPEND_DATA, which on a pipe is FILE_CREATE_PIPE_INSTANCE.
pub const CLIENT_ACCESS: u32 = 0x0001 | 0x0002 | 0x0080 | 0x0002_0000 | 0x0010_0000;

/// The pipe's security descriptor in the service: owned by SYSTEM; network logons denied; SYSTEM full; interactive
/// users [`CLIENT_ACCESS`]. Administrators get nothing beyond what they get as interactive users.
pub fn service_sddl() -> String {
    format!("O:SYG:SYD:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;{CLIENT_ACCESS:#x};;;IU)")
}

/// The same for a service run from a console during development: the owner is the user running it, who also needs
/// the right to create the next instances.
pub fn console_sddl(user_sid: &str) -> String {
    format!("D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;{user_sid})(A;;{CLIENT_ACCESS:#x};;;IU)")
}

/// A security descriptor made from SDDL, freed when dropped.
struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    fn from_sddl(sddl: &str) -> io::Result<Descriptor> {
        let wide = wide(sddl);
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `wide` is a NUL-terminated UTF-16 string alive for the call; `sd` receives a LocalAlloc'd
        // descriptor that `Drop` frees.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(wide.as_ptr()), SDDL_REVISION_1, &mut sd, None)
        }
        .map_err(io::Error::other)?;
        Ok(Descriptor(sd))
    }
}

// SAFETY: the descriptor is a heap block owned by this value alone, with no tie to the thread that made it.
unsafe impl Send for Descriptor {}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: the pointer came from ConvertStringSecurityDescriptorToSecurityDescriptorW and is freed once.
        unsafe {
            LocalFree(Some(HLOCAL(self.0 .0)));
        }
    }
}

fn wide(text: &str) -> Vec<u16> {
    std::ffi::OsStr::new(text).encode_wide().chain(Some(0)).collect()
}

/// Creates instances of the service's pipe with one security descriptor.
pub struct PipeFactory {
    name: String,
    descriptor: Descriptor,
    first: bool,
}

impl PipeFactory {
    pub fn new(name: &str, sddl: &str) -> io::Result<PipeFactory> {
        Ok(PipeFactory { name: name.to_string(), descriptor: Descriptor::from_sddl(sddl)?, first: true })
    }

    /// The next instance; the first one fails if the name is taken already.
    pub fn create(&mut self) -> io::Result<NamedPipeServer> {
        let mut attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.descriptor.0 .0,
            bInheritHandle: false.into(),
        };
        let mut options = ServerOptions::new();
        options
            .first_pipe_instance(self.first)
            .reject_remote_clients(true)
            .pipe_mode(PipeMode::Byte)
            .max_instances(MAX_INSTANCES)
            .in_buffer_size(64 * 1024)
            .out_buffer_size(64 * 1024);
        // SAFETY: `attributes` points to a valid SECURITY_ATTRIBUTES whose descriptor outlives the call.
        let server = unsafe {
            options.create_with_security_attributes_raw(
                &self.name,
                &mut attributes as *mut SECURITY_ATTRIBUTES as *mut c_void,
            )
        }?;
        self.first = false;
        Ok(server)
    }
}

/// Who may connect: these programs, each by its full path (its folder and its name), in its long form.
///
/// A client's program is compared by its path, not by the file's identity: a hard link elsewhere is the same file,
/// but beside it could lie other DLLs than beside the registered one.
#[derive(Debug, Clone)]
pub struct ClientPolicy {
    pub programs: Vec<PathBuf>,
}

impl ClientPolicy {
    /// The registration's clients, each in its long form (`setup register` stores them so; this build's own are
    /// read here), or as given when it cannot be read now.
    pub fn of(registration: &Registration) -> ClientPolicy {
        ClientPolicy {
            programs: registration.clients.iter().map(|p| long_path(p).unwrap_or_else(|_| p.clone())).collect(),
        }
    }

    /// Whether `image`, a client's program as Windows names it, is one of the programs, both in their long form. An
    /// image whose long form cannot be read is none of them.
    pub fn allows(&self, image: &Path) -> bool {
        let Ok(image) = long_path(image) else { return false };
        self.programs.iter().any(|program| same_path(program, &image))
    }
}

/// `path` with each of its names in its long form (`PROGRA~1` as `Program Files`), as the file system has them; an
/// error when it is not there or cannot be read.
pub fn long_path(path: &Path) -> io::Result<PathBuf> {
    use windows::Win32::Storage::FileSystem::GetLongPathNameW;
    let short: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut buffer = vec![0u16; 1024];
    loop {
        // SAFETY: a NUL-terminated path; the buffer's length is passed with it.
        let length = unsafe { GetLongPathNameW(PCWSTR(short.as_ptr()), Some(&mut buffer)) } as usize;
        if length == 0 {
            return Err(io::Error::last_os_error());
        }
        if length < buffer.len() {
            return Ok(PathBuf::from(OsString::from_wide(&buffer[..length])));
        }
        if length > 32 * 1024 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "a path too long"));
        }
        // Too small: `length` is the size needed, its NUL counted.
        buffer.resize(length, 0);
    }
}

/// A client that passed the checks.
#[derive(Debug, Clone)]
pub struct ClientInfo {
    pub pid: u32,
    pub session: u32,
    pub program: String,
    /// The user the client runs as (`S-1-5-21-...`): a service it asks may start a program again for this user.
    pub user_sid: String,
}

fn handle_of(raw: RawHandle) -> HANDLE {
    HANDLE(raw)
}

/// The Windows session of the client of a connected server instance, as Windows recorded it: known before anything is
/// asked about its process. `None` for a client that is gone already.
pub fn client_session(pipe: &NamedPipeServer) -> Option<u32> {
    let mut session = 0u32;
    // SAFETY: as in `check_user_client`.
    unsafe { GetNamedPipeClientSessionId(handle_of(pipe.as_raw_handle()), &mut session) }.ok().map(|()| session)
}

/// Checks the process at the other end of a connected server instance.
pub fn check_client(pipe: &NamedPipeServer, policy: &ClientPolicy) -> Result<ClientInfo, String> {
    check_user_client(pipe, |image| policy.allows(image))
}

/// Checks the process at the other end of a connected server instance as [`check_client`] does, with `allowed`
/// judging its program by the full path Windows names: a server with more than one kind of client tells them apart
/// there, and the other checks stay the same for every kind.
pub fn check_user_client(pipe: &NamedPipeServer, allowed: impl FnOnce(&Path) -> bool) -> Result<ClientInfo, String> {
    let handle = handle_of(pipe.as_raw_handle());
    let mut pid = 0u32;
    let mut session = 0u32;
    // SAFETY: `handle` is a connected server end of a named pipe owned by `pipe`; the outputs are local u32s.
    unsafe {
        GetNamedPipeClientProcessId(handle, &mut pid).map_err(|e| format!("client process: {e}"))?;
        GetNamedPipeClientSessionId(handle, &mut session).map_err(|e| format!("client session: {e}"))?;
    }
    if session == 0 {
        return Err("a client in session 0 (services) is not a user's program".into());
    }
    let process = open_process(pid)?;
    let image = image_path(&process)?;
    if !allowed(&image) {
        return Err(format!("{} is not an allowed client", image.display()));
    }
    let token = process_token(&process)?;
    if token_is_app_container(&token)? {
        return Err("a client in an AppContainer is not allowed".into());
    }
    if token_integrity(&token)? < SECURITY_MANDATORY_MEDIUM_RID as u32 {
        return Err("a client below medium integrity is not allowed".into());
    }
    let program = image.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let user = token_info(&token, TokenUser)?;
    // SAFETY: the buffer holds a TOKEN_USER whose SID points into it.
    let sid = unsafe { (*(user.as_ptr() as *const TOKEN_USER)).User.Sid };
    let user_sid = sid_text(sid).map_err(|e| e.to_string())?;
    Ok(ClientInfo { pid, session, program, user_sid })
}

/// Checks the process at the other end of the broker's private pipe: it must be this very program, running as the
/// worker's service account (`expected_sid`, `NT SERVICE\FrankiniShareAwdl`). Session 0 is expected there.
pub fn check_worker(pipe: &NamedPipeServer, expected_sid: &str) -> Result<u32, String> {
    let handle = handle_of(pipe.as_raw_handle());
    let mut pid = 0u32;
    // SAFETY: `handle` is a connected server end of a named pipe owned by `pipe`.
    unsafe { GetNamedPipeClientProcessId(handle, &mut pid) }.map_err(|e| format!("client process: {e}"))?;
    let process = open_process(pid)?;
    let image = long_path(&image_path(&process)?).map_err(|e| format!("the worker's program: {e}"))?;
    let ours = std::env::current_exe().and_then(|ours| long_path(&ours)).map_err(|e| e.to_string())?;
    if !same_path(&image, &ours) {
        return Err("the worker is not this program".into());
    }
    let token = process_token(&process)?;
    let buffer = token_info(&token, TokenUser)?;
    // SAFETY: the buffer holds a TOKEN_USER whose SID points into it.
    let sid = unsafe { (*(buffer.as_ptr() as *const TOKEN_USER)).User.Sid };
    let user = sid_text(sid).map_err(|e| e.to_string())?;
    if !user.eq_ignore_ascii_case(expected_sid) {
        return Err("the worker does not run as its service account".into());
    }
    Ok(pid)
}

/// The user a process runs as, as SDDL text.
pub fn process_user_sid(process: &OwnedHandle) -> Result<String, String> {
    let token = process_token(process)?;
    let buffer = token_info(&token, TokenUser)?;
    // SAFETY: the buffer holds a TOKEN_USER whose SID points into it.
    let sid = unsafe { (*(buffer.as_ptr() as *const TOKEN_USER)).User.Sid };
    sid_text(sid).map_err(|e| e.to_string())
}

fn open_process(pid: u32) -> Result<OwnedHandle, String> {
    // SAFETY: OpenProcess returns a new handle that is owned from here on.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        .map_err(|e| format!("client process {pid}: {e}"))?;
    // SAFETY: the handle is valid and not owned elsewhere.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle.0) })
}

fn image_path(process: &OwnedHandle) -> Result<PathBuf, String> {
    let mut buffer = vec![0u16; 32 * 1024];
    let mut size = buffer.len() as u32;
    // SAFETY: `buffer` holds `size` UTF-16 units; the function writes at most that and updates `size`.
    unsafe {
        QueryFullProcessImageNameW(
            handle_of(process.as_raw_handle()),
            PROCESS_NAME_WIN32,
            PWSTR(buffer.as_mut_ptr()),
            &mut size,
        )
    }
    .map_err(|e| format!("client program: {e}"))?;
    Ok(PathBuf::from(OsString::from_wide(&buffer[..size as usize])))
}

fn process_token(process: &OwnedHandle) -> Result<OwnedHandle, String> {
    let mut token = HANDLE::default();
    // SAFETY: `process` is a valid process handle; `token` receives a new handle owned from here on.
    unsafe { OpenProcessToken(handle_of(process.as_raw_handle()), TOKEN_QUERY, &mut token) }
        .map_err(|e| format!("client token: {e}"))?;
    // SAFETY: the handle is valid and not owned elsewhere.
    Ok(unsafe { OwnedHandle::from_raw_handle(token.0) })
}

/// A token information block, in a buffer aligned for the structures it holds.
fn token_info(
    token: &OwnedHandle,
    class: windows::Win32::Security::TOKEN_INFORMATION_CLASS,
) -> Result<Vec<u64>, String> {
    let mut needed = 0u32;
    // SAFETY: a size query with no buffer; the call fails with ERROR_INSUFFICIENT_BUFFER and sets `needed`.
    let _ = unsafe { GetTokenInformation(handle_of(token.as_raw_handle()), class, None, 0, &mut needed) };
    if needed == 0 || needed > 64 * 1024 {
        return Err("token information of an unexpected size".into());
    }
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
    // SAFETY: `buffer` holds at least `needed` bytes, 8-aligned.
    unsafe {
        GetTokenInformation(
            handle_of(token.as_raw_handle()),
            class,
            Some(buffer.as_mut_ptr() as *mut c_void),
            needed,
            &mut needed,
        )
    }
    .map_err(|e| format!("token information: {e}"))?;
    Ok(buffer)
}

fn token_is_app_container(token: &OwnedHandle) -> Result<bool, String> {
    let buffer = token_info(token, TokenIsAppContainer)?;
    // TokenIsAppContainer is a DWORD.
    Ok(buffer[0] as u32 != 0)
}

fn token_integrity(token: &OwnedHandle) -> Result<u32, String> {
    let buffer = token_info(token, TokenIntegrityLevel)?;
    // SAFETY: the buffer holds a TOKEN_MANDATORY_LABEL followed by its SID, as GetTokenInformation wrote it; the SID
    // pointer points into the same buffer, alive here.
    unsafe {
        let label = &*(buffer.as_ptr() as *const TOKEN_MANDATORY_LABEL);
        let count = *GetSidSubAuthorityCount(label.Label.Sid);
        if count == 0 {
            return Err("an integrity label without a level".into());
        }
        Ok(*GetSidSubAuthority(label.Label.Sid, u32::from(count) - 1))
    }
}

/// The SID of the user running this process, as SDDL text (`S-1-5-21-...`).
pub fn current_user_sid() -> io::Result<String> {
    // SAFETY: GetCurrentProcess returns a pseudo-handle that needs no closing.
    let process = unsafe { GetCurrentProcess() };
    let mut token = HANDLE::default();
    // SAFETY: `token` receives a new handle, owned right after.
    unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) }.map_err(io::Error::other)?;
    // SAFETY: the handle is valid and owned from here on.
    let token = unsafe { OwnedHandle::from_raw_handle(token.0) };
    let buffer = token_info(&token, TokenUser).map_err(io::Error::other)?;
    // SAFETY: the buffer holds a TOKEN_USER whose SID points into it.
    let sid = unsafe { (*(buffer.as_ptr() as *const TOKEN_USER)).User.Sid };
    sid_text(sid)
}

fn sid_text(sid: PSID) -> io::Result<String> {
    let mut text = PWSTR::null();
    // SAFETY: `sid` is valid; `text` receives a LocalAlloc'd string freed below.
    unsafe { ConvertSidToStringSidW(sid, &mut text) }.map_err(io::Error::other)?;
    // SAFETY: `text` is a NUL-terminated string from the call above, freed once after it is copied.
    let owned = unsafe { text.to_string() }.map_err(io::Error::other);
    unsafe {
        LocalFree(Some(HLOCAL(text.0 as *mut c_void)));
    }
    owned
}

/// Which owners of the pipe a client accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerCheck {
    /// Only LocalSystem: the installed service.
    LocalSystem,
    /// LocalSystem, or the current user: a service run from a console during development.
    LocalSystemOrCurrentUser,
}

impl ServerCheck {
    /// LocalSystem in release builds; development builds also accept a console service of the same user.
    pub fn for_this_build() -> ServerCheck {
        if cfg!(debug_assertions) {
            ServerCheck::LocalSystemOrCurrentUser
        } else {
            ServerCheck::LocalSystem
        }
    }
}

/// The owner of a pipe end, as a SID string, and whether it is LocalSystem.
fn pipe_owner(handle: RawHandle) -> io::Result<(bool, String)> {
    let mut owner = PSID::default();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `handle` is an open pipe handle with READ_CONTROL; `owner` points into `descriptor`, which is
    // LocalAlloc'd by the call and freed below after the owner has been read.
    let status = unsafe {
        GetSecurityInfo(
            handle_of(handle),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut descriptor),
        )
    };
    if status.is_err() {
        return Err(io::Error::from_raw_os_error(status.0 as i32));
    }
    // SAFETY: `owner` is valid while `descriptor` is alive.
    let system = unsafe { IsWellKnownSid(owner, WinLocalSystemSid) }.as_bool();
    let text = sid_text(owner);
    // SAFETY: the descriptor came from GetSecurityInfo and is freed once.
    unsafe {
        LocalFree(Some(HLOCAL(descriptor.0)));
    }
    Ok((system, text?))
}

/// Opens the service's pipe and checks who created it. Must be called inside a tokio runtime (the pipe is
/// registered with it). `ErrorKind::NotFound` means that the service is not there.
pub fn connect(name: &str, check: ServerCheck) -> io::Result<NamedPipeClient> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows::Win32::Storage::FileSystem::{FILE_FLAG_OVERLAPPED, SECURITY_IDENTIFICATION};
    let file = std::fs::OpenOptions::new()
        .access_mode(CLIENT_ACCESS)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OVERLAPPED.0)
        // std adds SECURITY_SQOS_PRESENT with these flags.
        .security_qos_flags(SECURITY_IDENTIFICATION.0)
        .open(name)?;
    let (system, owner) = pipe_owner(file.as_raw_handle())?;
    let trusted = system || (check == ServerCheck::LocalSystemOrCurrentUser && owner == current_user_sid()?);
    if !trusted {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("the pipe is owned by {owner}, not by the service"),
        ));
    }
    // SAFETY: the handle was opened for overlapped I/O and its ownership moves to the pipe client.
    unsafe { NamedPipeClient::from_raw_handle(file.into_raw_handle()) }
}

#[cfg(test)]
mod tests;
