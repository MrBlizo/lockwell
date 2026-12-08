//! The named pipe between `lockwell-host.exe` (started by the browser) and the
//! Lockwell desktop app.
//!
//! * The pipe's security descriptor grants access to the current Windows user
//!   only (by SID), and remote clients are rejected.
//! * The desktop app creates the first instance with `FILE_FLAG_FIRST_PIPE_INSTANCE`,
//!   so another program can't have claimed the name first without Lockwell noticing.
//! * Each side checks which program is at the other end: the desktop app only
//!   answers `lockwell-host.exe` from its own folder, and the host only talks to
//!   `lockwell.exe` from its own folder.

use std::path::PathBuf;

/// The executable at the other end of a pipe must be this file name in the
/// same folder as the current executable.
pub fn expected_peer(file_name: &str) -> std::io::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    Ok(exe.with_file_name(file_name))
}

/// Compare two executable paths the way Windows does (case-insensitive).
pub fn same_path(a: &std::path::Path, b: &std::path::Path) -> bool {
    let norm = |p: &std::path::Path| {
        let s = p.to_string_lossy().replace('/', "\\").to_lowercase();
        s.strip_prefix(r"\\?\").map(str::to_string).unwrap_or(s)
    };
    norm(a) == norm(b)
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::fs::File;
    use std::io;
    use std::os::windows::io::{FromRawHandle, RawHandle};
    use std::path::PathBuf;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, GetNamedPipeServerProcessId, WaitNamedPipeW,
        PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn last_error() -> io::Error {
        io::Error::last_os_error()
    }

    /// The current user's SID as text ("S-1-5-21-…").
    pub fn current_user_sid() -> io::Result<String> {
        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err(last_error());
            }
            let mut len = 0u32;
            GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut len);
            let mut buf = vec![0u8; len as usize];
            let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr() as *mut c_void, len, &mut len);
            CloseHandle(token);
            if ok == 0 {
                return Err(last_error());
            }
            let user = &*(buf.as_ptr() as *const TOKEN_USER);
            let mut s: *mut u16 = std::ptr::null_mut();
            if ConvertSidToStringSidW(user.User.Sid, &mut s) == 0 {
                return Err(last_error());
            }
            let mut n = 0;
            while *s.add(n) != 0 {
                n += 1;
            }
            let out = String::from_utf16_lossy(std::slice::from_raw_parts(s, n));
            LocalFree(s as *mut c_void);
            Ok(out)
        }
    }

    /// A pipe server instance waiting for one client.
    pub struct Server {
        handle: HANDLE,
    }

    unsafe impl Send for Server {}

    impl Server {
        /// Create an instance of `name` that only the current user can open.
        /// `first` must be true for the first instance the app creates.
        pub fn create(name: &str, first: bool) -> io::Result<Server> {
            let sid = current_user_sid()?;
            // Protected DACL: full access for this user only.
            let sddl = wide(&format!("D:P(A;;GA;;;{sid})"));
            unsafe {
                let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
                if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) == 0 {
                    return Err(last_error());
                }
                let sa = SECURITY_ATTRIBUTES {
                    nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                    lpSecurityDescriptor: sd,
                    bInheritHandle: 0,
                };
                let mut open_mode = PIPE_ACCESS_DUPLEX;
                if first {
                    open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
                }
                let h = CreateNamedPipeW(
                    wide(name).as_ptr(),
                    open_mode,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    PIPE_UNLIMITED_INSTANCES,
                    64 * 1024,
                    64 * 1024,
                    0,
                    &sa,
                );
                LocalFree(sd as *mut c_void);
                if h == INVALID_HANDLE_VALUE {
                    return Err(last_error());
                }
                Ok(Server { handle: h })
            }
        }

        /// Wait for a client, then hand over the connection.
        pub fn accept(self) -> io::Result<Connection> {
            unsafe {
                if ConnectNamedPipe(self.handle, std::ptr::null_mut()) == 0 && GetLastError() != ERROR_PIPE_CONNECTED {
                    let e = last_error();
                    CloseHandle(self.handle);
                    return Err(e);
                }
            }
            let c = Connection { file: unsafe { File::from_raw_handle(self.handle as RawHandle) }, raw: self.handle };
            std::mem::forget(self);
            Ok(c)
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }

    /// One open pipe connection (either side).
    pub struct Connection {
        pub file: File,
        raw: HANDLE,
    }

    unsafe impl Send for Connection {}

    impl Connection {
        /// The program at the other end (client side of a server connection).
        pub fn client_path(&self) -> io::Result<PathBuf> {
            let mut pid = 0u32;
            if unsafe { GetNamedPipeClientProcessId(self.raw, &mut pid) } == 0 {
                return Err(last_error());
            }
            process_path(pid)
        }

        /// The program serving the pipe (server side of a client connection).
        pub fn server_path(&self) -> io::Result<PathBuf> {
            let mut pid = 0u32;
            if unsafe { GetNamedPipeServerProcessId(self.raw, &mut pid) } == 0 {
                return Err(last_error());
            }
            process_path(pid)
        }
    }

    fn process_path(pid: u32) -> io::Result<PathBuf> {
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return Err(last_error());
            }
            let mut buf = vec![0u16; 32_768];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len);
            CloseHandle(h);
            if ok == 0 {
                return Err(last_error());
            }
            Ok(PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])))
        }
    }

    /// Connect to the desktop app's pipe, waiting up to `wait_ms` while it's busy.
    pub fn connect(name: &str, wait_ms: u32) -> io::Result<Connection> {
        let w = wide(name);
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(wait_ms as u64);
        loop {
            let h = unsafe {
                CreateFileW(w.as_ptr(), GENERIC_READ | GENERIC_WRITE, 0, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut())
            };
            if h != INVALID_HANDLE_VALUE {
                return Ok(Connection { file: unsafe { File::from_raw_handle(h as RawHandle) }, raw: h });
            }
            let err = unsafe { GetLastError() };
            if err != ERROR_PIPE_BUSY || std::time::Instant::now() >= deadline {
                return Err(io::Error::from_raw_os_error(err as i32));
            }
            unsafe {
                WaitNamedPipeW(w.as_ptr(), 500);
            }
        }
    }
}

#[cfg(windows)]
pub use imp::{connect, current_user_sid, Connection, Server};

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn paths_compare_like_windows() {
        assert!(same_path(Path::new(r"C:\Program Files\Lockwell\lockwell-host.exe"), Path::new(r"c:\program files\lockwell\LOCKWELL-HOST.EXE")));
        assert!(same_path(Path::new(r"\\?\C:\A\b.exe"), Path::new(r"C:\a\B.exe")));
        assert!(!same_path(Path::new(r"C:\A\b.exe"), Path::new(r"C:\A\c.exe")));
    }
}
