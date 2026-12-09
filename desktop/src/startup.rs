//! Starting Lockwell when the person signs in to Windows (Settings → "Start
//! with Windows"). It starts hidden in the tray, so the browser extension
//! works without opening the window.
//!
//! The installed (MSI) version adds a value under
//! HKCU\Software\Microsoft\Windows\CurrentVersion\Run with `--hidden`. The
//! Microsoft Store version can't (its registry writes are redirected); it uses
//! the package's startup task (`LockwellStartup` in AppxManifest.xml), which
//! the person can also turn off in Task Manager → Startup apps.

/// Passed by the Run entry: start in the tray without showing the window.
pub const HIDDEN_ARG: &str = "--hidden";
#[cfg(windows)]
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(windows)]
const VALUE: &str = "Lockwell";
#[cfg(windows)]
const TASK_ID: &str = "LockwellStartup";

/// Whether this start came from signing in to Windows (so: stay in the tray).
pub fn started_by_windows() -> bool {
    if std::env::args().any(|a| a == HIDDEN_ARG) {
        return true;
    }
    #[cfg(windows)]
    if crate::packaged::is_packaged() {
        return store::activated_by_startup_task();
    }
    false
}

/// Whether Lockwell starts with Windows now.
pub fn is_enabled() -> bool {
    #[cfg(windows)]
    {
        if crate::packaged::is_packaged() {
            return store::state().map(|s| s.0).unwrap_or(false);
        }
        run::get().is_some()
    }
    #[cfg(not(windows))]
    false
}

/// Turn starting with Windows on or off. Ok(false) when Windows keeps it off
/// (the person turned it off in Task Manager, or a policy forbids it).
pub fn set(enabled: bool) -> Result<bool, String> {
    #[cfg(windows)]
    {
        if crate::packaged::is_packaged() {
            return store::set(enabled);
        }
        if enabled {
            run::set()?;
        } else {
            run::remove()?;
        }
        Ok(enabled)
    }
    #[cfg(not(windows))]
    {
        let _ = enabled;
        Err("Starting with the computer is only available on Windows.".into())
    }
}

/// Keep the Run entry pointing at this copy of Lockwell (it may have moved).
pub fn refresh() {
    #[cfg(windows)]
    if !crate::packaged::is_packaged() && run::get().is_some() {
        let _ = run::set();
    }
}

/// Why Windows keeps the startup task off, for Settings.
pub const DISABLED_BY_USER: &str =
    "Windows has Lockwell turned off in Task Manager → Startup apps. Turn it on there, then here.";

#[cfg(windows)]
mod run {
    use super::{HIDDEN_ARG, RUN_KEY, VALUE};
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegDeleteKeyValueW, RegGetValueW, RegSetKeyValueW, HKEY_CURRENT_USER, REG_SZ, RRF_RT_REG_SZ,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn command() -> Result<String, String> {
        let exe = std::env::current_exe().map_err(|e| format!("Couldn't find Lockwell's program file: {e}"))?;
        Ok(format!("\"{}\" {HIDDEN_ARG}", exe.display()))
    }

    pub fn get() -> Option<String> {
        let (key, name) = (wide(RUN_KEY), wide(VALUE));
        let mut buf = vec![0u16; 1024];
        let mut len = (buf.len() * 2) as u32;
        // SAFETY: the buffers are valid for the sizes given.
        let r = unsafe {
            RegGetValueW(HKEY_CURRENT_USER, key.as_ptr(), name.as_ptr(), RRF_RT_REG_SZ, std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut len)
        };
        if r != ERROR_SUCCESS {
            return None;
        }
        let chars = (len as usize / 2).saturating_sub(1);
        Some(String::from_utf16_lossy(&buf[..chars.min(buf.len())]))
    }

    pub fn set() -> Result<(), String> {
        let (key, name, data) = (wide(RUN_KEY), wide(VALUE), wide(&command()?));
        // SAFETY: valid null-terminated strings; the size includes the terminator.
        let r = unsafe {
            RegSetKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), name.as_ptr(), REG_SZ, data.as_ptr().cast(), (data.len() * 2) as u32)
        };
        if r == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(format!("Windows didn't let Lockwell start with it (error {r})."))
        }
    }

    pub fn remove() -> Result<(), String> {
        let (key, name) = (wide(RUN_KEY), wide(VALUE));
        // SAFETY: valid null-terminated strings.
        let r = unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), name.as_ptr()) };
        // 2 = ERROR_FILE_NOT_FOUND: it wasn't there.
        if r == ERROR_SUCCESS || r == 2 {
            Ok(())
        } else {
            Err(format!("Couldn't turn off starting with Windows (error {r})."))
        }
    }
}

#[cfg(windows)]
mod store {
    use super::{DISABLED_BY_USER, TASK_ID};
    use windows::core::HSTRING;
    use windows::ApplicationModel::Activation::ActivationKind;
    use windows::ApplicationModel::{AppInstance, StartupTask, StartupTaskState};

    fn task() -> windows::core::Result<StartupTask> {
        StartupTask::GetAsync(&HSTRING::from(TASK_ID))?.get()
    }

    /// (on, Windows forbids changing it)
    pub fn state() -> Option<(bool, bool)> {
        let s = task().ok()?.State().ok()?;
        Some((
            s == StartupTaskState::Enabled || s == StartupTaskState::EnabledByPolicy,
            s == StartupTaskState::DisabledByUser || s == StartupTaskState::DisabledByPolicy,
        ))
    }

    pub fn set(enabled: bool) -> Result<bool, String> {
        let t = task().map_err(|e| format!("Windows didn't find Lockwell's startup task ({e})."))?;
        if enabled {
            let s = t.RequestEnableAsync().and_then(|op| op.get()).map_err(|e| e.to_string())?;
            match s {
                StartupTaskState::Enabled | StartupTaskState::EnabledByPolicy => Ok(true),
                StartupTaskState::DisabledByUser => Err(DISABLED_BY_USER.into()),
                _ => Ok(false),
            }
        } else {
            t.Disable().map_err(|e| e.to_string())?;
            Ok(false)
        }
    }

    pub fn activated_by_startup_task() -> bool {
        AppInstance::GetActivatedEventArgs()
            .and_then(|a| a.Kind())
            .map(|k| k == ActivationKind::StartupTask)
            .unwrap_or(false)
    }
}
