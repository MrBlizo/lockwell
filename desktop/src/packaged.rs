//! Running as a Microsoft Store (MSIX) package.
//!
//! A packaged app runs in a light container: its writes to %APPDATA% and
//! %LOCALAPPDATA%, and to HKEY_CURRENT_USER, go to a private copy that other
//! programs don't see and that Windows deletes when the app is uninstalled.
//! For Lockwell that would mean:
//!
//! * the vault deleted with the app — so the Store version keeps its data in
//!   %USERPROFILE%\.lockwell, which isn't redirected (and moves an existing
//!   vault there from %APPDATA%\Lockwell the first time);
//! * browsers unable to find Lockwell, because they read the real registry
//!   and folders — so the browser manifest and the extension folder live under
//!   %USERPROFILE%\.lockwell too, and the registry keys are written by Windows'
//!   own reg.exe, started outside the container (see [`run_outside`]).
//!
//! The Store also updates the app itself, so Lockwell's own updater is off.

use std::path::PathBuf;
use std::sync::OnceLock;

/// Whether this copy of Lockwell runs from an MSIX package.
pub fn is_packaged() -> bool {
    static PACKAGED: OnceLock<bool> = OnceLock::new();
    *PACKAGED.get_or_init(detect)
}

#[cfg(windows)]
fn detect() -> bool {
    use windows_sys::Win32::Storage::Packaging::Appx::GetCurrentPackageFullName;
    const APPMODEL_ERROR_NO_PACKAGE: u32 = 15700;
    let mut len: u32 = 0;
    let r = unsafe { GetCurrentPackageFullName(&mut len, std::ptr::null_mut()) };
    r != APPMODEL_ERROR_NO_PACKAGE
}

#[cfg(not(windows))]
fn detect() -> bool {
    false
}

/// %USERPROFILE%\.lockwell: Lockwell's folder when packaged.
pub fn outside_dir() -> PathBuf {
    let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")).map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    home.join(".lockwell")
}

/// Move Lockwell's data from %APPDATA%\Lockwell to `to` (once), so people who
/// switch from the installer to the Store version keep their vault. Copies,
/// so the original stays where it was until the person removes it.
pub fn adopt_old_data(from: &std::path::Path, to: &std::path::Path) -> std::io::Result<bool> {
    if to.join(crate::store::VAULT_FILE).exists() || !from.join(crate::store::VAULT_FILE).exists() {
        return Ok(false);
    }
    fn copy(from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
        std::fs::create_dir_all(to)?;
        for e in std::fs::read_dir(from)? {
            let e = e?;
            let target = to.join(e.file_name());
            if e.file_type()?.is_dir() {
                copy(&e.path(), &target)?;
            } else if !target.exists() {
                std::fs::copy(e.path(), &target)?;
            }
        }
        Ok(())
    }
    copy(from, to)?;
    Ok(true)
}

/// Run `exe args…` so that it reaches the real registry and file system: an
/// intermediate cmd.exe is created with the "descendants outside the desktop
/// app runtime" policy, and runs the command. Waits for it to finish.
#[cfg(windows)]
pub fn run_outside(command_line: &str) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess, InitializeProcThreadAttributeList, UpdateProcThreadAttribute,
        WaitForSingleObject, CREATE_NO_WINDOW, EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION, STARTUPINFOEXW,
    };
    // ProcThreadAttributeValue(ProcThreadAttributeDesktopAppPolicy = 18, input) and its value.
    const PROC_THREAD_ATTRIBUTE_DESKTOP_APP_POLICY: usize = 0x0002_0012;
    const PROCESS_CREATION_DESKTOP_APP_BREAKAWAY_ENABLE_PROCESS_TREE: u32 = 0x01;

    let system = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let cmd = system.join("System32").join("cmd.exe");
    let line = format!("\"{}\" /d /c {command_line}", cmd.display());
    let mut line_w: Vec<u16> = std::ffi::OsStr::new(&line).encode_wide().chain([0]).collect();
    let app_w: Vec<u16> = cmd.as_os_str().encode_wide().chain([0]).collect();
    unsafe {
        let mut size: usize = 0;
        InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut size);
        let mut buf = vec![0u8; size];
        let list = buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
        if InitializeProcThreadAttributeList(list, 1, 0, &mut size) == 0 {
            return Err("Couldn't prepare a helper process.".into());
        }
        let policy: u32 = PROCESS_CREATION_DESKTOP_APP_BREAKAWAY_ENABLE_PROCESS_TREE;
        let ok = UpdateProcThreadAttribute(
            list,
            0,
            PROC_THREAD_ATTRIBUTE_DESKTOP_APP_POLICY,
            &policy as *const u32 as *const core::ffi::c_void,
            std::mem::size_of::<u32>(),
            std::ptr::null_mut(),
            std::ptr::null(),
        );
        if ok == 0 {
            DeleteProcThreadAttributeList(list);
            return Err("Couldn't prepare a helper process.".into());
        }
        let mut si: STARTUPINFOEXW = std::mem::zeroed();
        si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        si.lpAttributeList = list;
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        let created = CreateProcessW(
            app_w.as_ptr(),
            line_w.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW,
            std::ptr::null(),
            std::ptr::null(),
            &si.StartupInfo,
            &mut pi,
        );
        DeleteProcThreadAttributeList(list);
        if created == 0 {
            return Err(format!("Couldn't start {}: {}", cmd.display(), std::io::Error::last_os_error()));
        }
        let waited = WaitForSingleObject(pi.hProcess, 15_000);
        let mut code: u32 = 1;
        GetExitCodeProcess(pi.hProcess, &mut code);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        if waited != WAIT_OBJECT_0 || code != 0 {
            return Err(format!("Windows couldn't update the browser registration (code {code})."));
        }
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn run_outside(_command_line: &str) -> Result<(), String> {
    Err("Only on Windows.".into())
}

/// A registry value for reg.exe: quoted, with no way to break out of the quotes.
pub fn quote(s: &str) -> Result<String, String> {
    if s.contains('"') || s.contains('%') || s.contains('\n') || s.contains('\r') {
        return Err("Unexpected characters in a path.".into());
    }
    Ok(format!("\"{s}\""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_data_is_copied_once_and_never_over_a_vault() {
        let base = std::env::temp_dir().join(format!("lw-pkg-{}", lockwell_core::vault::new_id()));
        let (old, new) = (base.join("old"), base.join("new"));
        std::fs::create_dir_all(old.join("backups")).unwrap();
        std::fs::write(old.join("vault.lockwell"), b"v1").unwrap();
        std::fs::write(old.join("backups").join("vault.lockwell.1"), b"b").unwrap();
        assert!(adopt_old_data(&old, &new).unwrap());
        assert_eq!(std::fs::read(new.join("vault.lockwell")).unwrap(), b"v1");
        assert!(new.join("backups").join("vault.lockwell.1").exists());
        std::fs::write(old.join("vault.lockwell"), b"v2").unwrap();
        assert!(!adopt_old_data(&old, &new).unwrap(), "never replaces a vault already there");
        assert_eq!(std::fs::read(new.join("vault.lockwell")).unwrap(), b"v1");
        assert!(!adopt_old_data(&base.join("none"), &base.join("other")).unwrap());
        let _ = std::fs::remove_dir_all(&base);
        assert!(!is_packaged());
        assert!(quote(r"C:\x\y.json").is_ok());
        assert!(quote("a\" & calc").is_err());
    }
}
