//! Things only Android can do, done by the app's Kotlin plugin
//! (gen/android/.../LockwellPlugin.kt): the fingerprint and the Keystore,
//! the clipboard, and the system's autofill setting. On a computer (for
//! trying the screens) these are unavailable.

use crate::core::Res;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Runtime};
#[cfg(target_os = "android")]
use tauri::Manager;

#[derive(Serialize, Deserialize, Default, Clone)]
pub struct Biometric {
    pub available: bool,
    /// Why not, when it isn't available.
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Serialize, Deserialize, Default, Clone)]
pub struct Autofill {
    pub supported: bool,
    pub enabled: bool,
    /// Chrome's "Autofill using another service" (None: no Chrome, or too old to say).
    #[serde(default)]
    pub chrome: Option<bool>,
    /// Credential Manager (Android 14+): Lockwell can be turned on for passkeys.
    #[serde(default)]
    pub passkeys_supported: bool,
    /// Lockwell is turned on in "Passwords, passkeys & accounts".
    #[serde(default)]
    pub passkeys: bool,
}

#[derive(Serialize, Deserialize)]
pub struct Sealed {
    pub sealed: String,
    pub iv: String,
}

#[derive(Deserialize)]
struct Opened {
    key: String,
}

#[cfg(target_os = "android")]
pub struct Device<R: Runtime>(pub tauri::plugin::PluginHandle<R>);

#[cfg(target_os = "android")]
fn run<R: Runtime, T: serde::de::DeserializeOwned>(app: &AppHandle<R>, cmd: &str, payload: impl Serialize) -> Res<T> {
    let d = app.try_state::<Device<R>>().ok_or("Lockwell's Android part isn't ready.")?;
    d.0.run_mobile_plugin(cmd, payload).map_err(|e| match e {
        // Kotlin rejects with a plain sentence for the person.
        tauri::plugin::mobile::PluginInvokeError::InvokeRejected(r) => r.message.unwrap_or_else(|| "Cancelled.".into()),
        other => other.to_string(),
    })
}

#[cfg(not(target_os = "android"))]
fn run<R: Runtime, T: serde::de::DeserializeOwned>(_app: &AppHandle<R>, _cmd: &str, _payload: impl Serialize) -> Res<T> {
    Err("This works on the phone only.".into())
}

pub fn biometric<R: Runtime>(app: &AppHandle<R>) -> Biometric {
    run(app, "biometricStatus", ()).unwrap_or(Biometric { available: false, reason: Some("Not on this device.".into()) })
}

/// Encrypt `key` (base64) with a Keystore key that needs the fingerprint. Asks for it.
pub fn seal_with_fingerprint<R: Runtime>(app: &AppHandle<R>, key_b64: &str) -> Res<Sealed> {
    #[derive(Serialize)]
    struct P<'a> {
        key: &'a str,
    }
    run(app, "biometricSeal", P { key: key_b64 })
}

/// Ask for the fingerprint and decrypt the key sealed by [`seal_with_fingerprint`].
pub fn open_with_fingerprint<R: Runtime>(app: &AppHandle<R>, s: &Sealed) -> Res<String> {
    run::<R, Opened>(app, "biometricOpen", s).map(|o| o.key)
}

pub fn forget_fingerprint_key<R: Runtime>(app: &AppHandle<R>) {
    let _: Res<serde_json::Value> = run(app, "biometricForget", ());
}

/// Copy to the clipboard, marked sensitive (no preview), cleared after 30 seconds.
pub fn copy<R: Runtime>(app: &AppHandle<R>, text: &str, sensitive: bool) -> Res<()> {
    #[derive(Serialize)]
    struct P<'a> {
        text: &'a str,
        sensitive: bool,
    }
    run::<R, serde_json::Value>(app, "copy", P { text, sensitive }).map(|_| ())
}

pub fn autofill<R: Runtime>(app: &AppHandle<R>) -> Autofill {
    run(app, "autofillStatus", ()).unwrap_or_default()
}

pub fn open_autofill_settings<R: Runtime>(app: &AppHandle<R>) -> Res<()> {
    run::<R, serde_json::Value>(app, "openAutofillSettings", ()).map(|_| ())
}

pub fn open_passkey_settings<R: Runtime>(app: &AppHandle<R>) -> Res<()> {
    run::<R, serde_json::Value>(app, "openPasskeySettings", ()).map(|_| ())
}

pub fn open_chrome_autofill_settings<R: Runtime>(app: &AppHandle<R>) -> Res<()> {
    run::<R, serde_json::Value>(app, "openChromeAutofillSettings", ()).map(|_| ())
}

/// Download an update, check it, and open Android's installer (asks the person).
pub fn install_update<R: Runtime>(app: &AppHandle<R>, url: &str, sha256: &str) -> Res<()> {
    #[derive(Serialize)]
    struct P<'a> {
        url: &'a str,
        sha256: &'a str,
    }
    run::<R, serde_json::Value>(app, "installUpdate", P { url, sha256 }).map(|_| ())
}

/// The plugin, registered with the app.
pub fn plugin<R: Runtime>() -> tauri::plugin::TauriPlugin<R> {
    tauri::plugin::Builder::new("lockwell")
        .setup(|_app, _api| {
            #[cfg(target_os = "android")]
            {
                let handle = _api.register_android_plugin("app.lockwell.android", "LockwellPlugin")?;
                _app.manage(Device(handle));
            }
            Ok(())
        })
        .build()
}
