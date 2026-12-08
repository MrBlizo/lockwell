//! Updates from Lockwell's GitHub releases.
//!
//! The release workflow signs each installer with a key only the maintainer
//! holds; the matching public key is built in here. An update is installed only
//! if its signature checks out, and only when the person clicks Install.

use crate::commands::{AppState, Res};
use serde::Serialize;
use std::sync::Mutex;
use tauri::{AppHandle, Manager, State};
use tauri_plugin_updater::{Update, UpdaterExt};

/// Where the newest release describes itself (a file the release workflow uploads).
pub const ENDPOINT: &str = "https://github.com/MrBlizo/lockwell/releases/latest/download/latest.json";

/// The public half of the update-signing key (minisign, base64). The same key is
/// in tauri.conf.json. Empty means updates are not offered at all.
pub const PUBKEY: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk6IDcwNThDOUEwQzY3M0JEOEMKUldTTXZYUEdvTWxZY0pFTlAzMy9MNjZ5eXZya3Y5aFROMDc0aFpLTnBwalFFY3Y4LzBEUG9rK3AK";

/// The update found by the last check, kept for Install.
#[derive(Default)]
pub struct PendingUpdate(pub Mutex<Option<Update>>);

#[derive(Serialize, Clone)]
pub struct UpdateInfo {
    pub version: String,
    pub current: String,
    pub notes: String,
}

pub fn enabled() -> bool {
    // The Microsoft Store updates its own copy of Lockwell.
    !PUBKEY.trim().is_empty() && !crate::packaged::is_packaged()
}

/// Ask GitHub whether a newer version exists.
pub async fn check(app: &AppHandle) -> Result<Option<UpdateInfo>, String> {
    if !enabled() {
        return Err("Updates aren't set up in this copy of Lockwell yet.".into());
    }
    let endpoint = ENDPOINT.parse().map_err(|e| format!("Bad update address: {e}"))?;
    let updater = app
        .updater_builder()
        .pubkey(PUBKEY)
        .endpoints(vec![endpoint])
        .map_err(|e| e.to_string())?
        .build()
        .map_err(|e| e.to_string())?;
    let found = updater.check().await.map_err(|e| format!("Couldn't check for updates: {e}"))?;
    let info = found.as_ref().map(|u| UpdateInfo {
        version: u.version.clone(),
        current: u.current_version.clone(),
        notes: u.body.clone().unwrap_or_default(),
    });
    *app.state::<PendingUpdate>().0.lock().unwrap_or_else(|p| p.into_inner()) = found;
    Ok(info)
}

#[derive(Serialize)]
pub struct UpdateStatus {
    pub version: String,
    /// Whether this build can update itself.
    pub enabled: bool,
    /// Installed from the Microsoft Store, which updates it.
    pub store: bool,
}

#[tauri::command]
pub fn update_status(app: AppHandle) -> UpdateStatus {
    UpdateStatus { version: app.package_info().version.to_string(), enabled: enabled(), store: crate::packaged::is_packaged() }
}

#[tauri::command]
pub async fn update_check(app: AppHandle) -> Res<Option<UpdateInfo>> {
    check(&app).await
}

/// Download the update found by the last check, verify its signature, lock
/// Lockwell and run the installer. Lockwell restarts on the new version.
#[tauri::command]
pub async fn update_install(app: AppHandle, state: State<'_, AppState>) -> Res<()> {
    let pending = app.state::<PendingUpdate>().0.lock().unwrap_or_else(|p| p.into_inner()).take();
    let update = match pending {
        Some(u) => u,
        None => {
            check(&app).await?;
            app.state::<PendingUpdate>()
                .0
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .take()
                .ok_or("Lockwell is up to date.")?
        }
    };
    let bytes = update.download(|_, _| {}, || {}).await.map_err(|e| format!("Couldn't download the update: {e}"))?;
    // The signature was checked during download. Forget the keys before the installer closes the app.
    state.lock_now();
    update.install(bytes).map_err(|e| format!("Couldn't install the update: {e}"))?;
    app.restart();
}
