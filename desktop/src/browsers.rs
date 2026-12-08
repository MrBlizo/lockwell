//! Registering `lockwell-host.exe` with browsers ("native messaging").
//!
//! Writes small manifests to %LOCALAPPDATA%\Lockwell\bridge\ and points each
//! browser's per-user registry key at them. Nothing is written for other users
//! and no administrator rights are needed. Opera and Vivaldi read Chrome's key;
//! Firefox has its own key and a manifest that names the Firefox extension.

use lockwell_core::bridge::{EXTENSION_ID, FIREFOX_EXTENSION_ID, HOST_NAME};
use serde::Serialize;
use std::path::PathBuf;

/// Registry keys under HKEY_CURRENT_USER, per browser.
pub const BROWSERS: &[(&str, &str)] = &[
    ("Chrome, Opera and Vivaldi", r"Software\Google\Chrome\NativeMessagingHosts"),
    ("Microsoft Edge", r"Software\Microsoft\Edge\NativeMessagingHosts"),
    ("Brave", r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts"),
    ("Chromium", r"Software\Chromium\NativeMessagingHosts"),
    (FIREFOX, r"Software\Mozilla\NativeMessagingHosts"),
];

const FIREFOX: &str = "Firefox";

#[derive(Serialize, Debug, Clone)]
pub struct BrowserStatus {
    pub name: String,
    pub registered: bool,
}

#[derive(Serialize, Debug, Clone)]
pub struct BridgeStatus {
    pub supported: bool,
    pub host_found: bool,
    pub browsers: Vec<BrowserStatus>,
    pub extension_id: String,
    /// Why the connection isn't listening, if it isn't.
    pub error: Option<String>,
}

pub fn host_path() -> Option<PathBuf> {
    let p = std::env::current_exe().ok()?.with_file_name("lockwell-host.exe");
    p.exists().then_some(p)
}

#[cfg_attr(not(windows), allow(dead_code))]
fn manifest_path(browser: &str) -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let name = if browser == FIREFOX { format!("{HOST_NAME}.firefox.json") } else { format!("{HOST_NAME}.json") };
    base.join("Lockwell").join("bridge").join(name)
}

pub fn manifest_json(host: &std::path::Path) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "name": HOST_NAME,
        "description": "Lockwell browser bridge",
        "path": host.display().to_string(),
        "type": "stdio",
        "allowed_origins": [format!("chrome-extension://{EXTENSION_ID}/")],
    }))
    .unwrap_or_default()
}

/// Firefox's manifest names extensions by id instead of origin.
pub fn firefox_manifest_json(host: &std::path::Path) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "name": HOST_NAME,
        "description": "Lockwell browser bridge",
        "path": host.display().to_string(),
        "type": "stdio",
        "allowed_extensions": [FIREFOX_EXTENSION_ID],
    }))
    .unwrap_or_default()
}

#[cfg(windows)]
mod reg {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_QUERY_VALUE, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn set_default(path: &str, value: &str) -> Result<(), String> {
        unsafe {
            let mut key: HKEY = std::ptr::null_mut();
            let r = RegCreateKeyExW(HKEY_CURRENT_USER, wide(path).as_ptr(), 0, std::ptr::null(), REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, std::ptr::null(), &mut key, std::ptr::null_mut());
            if r != ERROR_SUCCESS {
                return Err(format!("Couldn't write the registry key (error {r})."));
            }
            let data = wide(value);
            let r = RegSetValueExW(key, std::ptr::null(), 0, REG_SZ, data.as_ptr() as *const u8, (data.len() * 2) as u32);
            RegCloseKey(key);
            if r != ERROR_SUCCESS {
                return Err(format!("Couldn't write the registry value (error {r})."));
            }
            Ok(())
        }
    }

    pub fn get_default(path: &str) -> Option<String> {
        unsafe {
            let mut key: HKEY = std::ptr::null_mut();
            if RegOpenKeyExW(HKEY_CURRENT_USER, wide(path).as_ptr(), 0, KEY_QUERY_VALUE, &mut key) != ERROR_SUCCESS {
                return None;
            }
            let mut buf = vec![0u16; 2048];
            let mut len = (buf.len() * 2) as u32;
            let r = RegQueryValueExW(key, std::ptr::null(), std::ptr::null(), std::ptr::null_mut(), buf.as_mut_ptr() as *mut u8, &mut len);
            RegCloseKey(key);
            if r != ERROR_SUCCESS {
                return None;
            }
            let n = (len as usize / 2).min(buf.len());
            Some(String::from_utf16_lossy(&buf[..n]).trim_end_matches('\0').to_string())
        }
    }

    pub fn delete(path: &str) {
        unsafe {
            RegDeleteKeyW(HKEY_CURRENT_USER, wide(path).as_ptr());
        }
    }
}

#[cfg(windows)]
pub fn status(error: Option<String>) -> BridgeStatus {
    BridgeStatus {
        supported: true,
        host_found: host_path().is_some(),
        browsers: BROWSERS
            .iter()
            .map(|(name, key)| BrowserStatus {
                name: name.to_string(),
                registered: reg::get_default(&format!(r"{key}\{HOST_NAME}"))
                    .is_some_and(|v| v.eq_ignore_ascii_case(&manifest_path(name).display().to_string())),
            })
            .collect(),
        extension_id: EXTENSION_ID.into(),
        error,
    }
}

#[cfg(windows)]
pub fn register() -> Result<(), String> {
    let host = host_path().ok_or("lockwell-host.exe wasn't found next to Lockwell. Reinstall Lockwell.")?;
    for (name, json) in [("", manifest_json(&host)), (FIREFOX, firefox_manifest_json(&host))] {
        crate::store::write_atomic(&manifest_path(name), json.as_bytes()).map_err(|e| format!("Couldn't write the browser manifest: {e}"))?;
    }
    for (name, key) in BROWSERS {
        reg::set_default(&format!(r"{key}\{HOST_NAME}"), &manifest_path(name).display().to_string())?;
    }
    Ok(())
}

#[cfg(windows)]
pub fn unregister() {
    for (_, key) in BROWSERS {
        reg::delete(&format!(r"{key}\{HOST_NAME}"));
    }
    let _ = std::fs::remove_file(manifest_path(""));
    let _ = std::fs::remove_file(manifest_path(FIREFOX));
}

#[cfg(not(windows))]
pub fn status(error: Option<String>) -> BridgeStatus {
    BridgeStatus {
        supported: false,
        host_found: host_path().is_some(),
        browsers: BROWSERS.iter().map(|(n, _)| BrowserStatus { name: n.to_string(), registered: false }).collect(),
        extension_id: EXTENSION_ID.into(),
        error,
    }
}

#[cfg(not(windows))]
pub fn register() -> Result<(), String> {
    Err("The browser extension works with Lockwell for Windows.".into())
}

#[cfg(not(windows))]
pub fn unregister() {}

#[cfg(test)]
mod tests {
    #[test]
    fn manifest_names_host_and_extension() {
        let m = super::manifest_json(std::path::Path::new(r"C:\Program Files\Lockwell\lockwell-host.exe"));
        let v: serde_json::Value = serde_json::from_str(&m).unwrap();
        assert_eq!(v["name"], "app.lockwell.bridge");
        assert_eq!(v["type"], "stdio");
        assert_eq!(v["allowed_origins"][0], "chrome-extension://ddppgodcedjmhffgfempfginfmjjhfdo/");
        assert!(v["path"].as_str().unwrap().ends_with("lockwell-host.exe"));
        let f: serde_json::Value = serde_json::from_str(&super::firefox_manifest_json(std::path::Path::new("host.exe"))).unwrap();
        assert_eq!(f["allowed_extensions"][0], "lockwell@mrblizo.github.io");
        assert!(f.get("allowed_origins").is_none());
        assert!(lockwell_core::bridge::allowed_extension("lockwell@mrblizo.github.io"));
        assert!(!lockwell_core::bridge::allowed_extension("other@example.com"));
    }
}
