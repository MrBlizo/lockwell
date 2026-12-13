//! What the app's screens can ask for. Every command runs off the main thread.

use crate::core::{self, err, Core, QuickUnlock, Res};
use crate::device;
use crate::onedrive::{self, DriveFile};
use crate::sync::{self, Linked, Outcome};
use crate::views::{self, ItemInput, ItemSummary, ItemView};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use lockwell_core::generator::{self, PassphraseOptions, PasswordOptions};
use lockwell_core::health;
use lockwell_core::totp;
use lockwell_core::vault::model::{now, template, Field, FieldKind, ItemKind};
use lockwell_core::vault::KdfParams;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Runtime};
use zeroize::Zeroizing;

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Res<T> + Send + 'static) -> Res<T> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(err)?
}

fn c() -> Res<&'static Core> {
    core::get()
}

/// Sync in the background and tell the screens what happened.
pub fn sync_soon<R: Runtime>(app: &AppHandle<R>) {
    let Ok(core) = c() else { return };
    if core.settings().onedrive.is_none() || !core.is_unlocked() || !core.onedrive.has_refresh_token() {
        return;
    }
    let app = app.clone();
    std::thread::spawn(move || report_sync(&app, sync::sync_now(core)));
}

#[derive(Serialize, Clone)]
struct SyncEvent {
    outcome: Option<Outcome>,
    error: Option<String>,
}

fn report_sync<R: Runtime>(app: &AppHandle<R>, r: Res<Outcome>) {
    let changed = matches!(r, Ok(Outcome::Received { changed: true } | Outcome::Sent { changed: true } | Outcome::RolledBack { .. }));
    let ev = match r {
        Ok(o) => SyncEvent { outcome: Some(o), error: None },
        Err(e) => SyncEvent { outcome: None, error: Some(e) },
    };
    let _ = app.emit("sync", ev);
    if changed {
        let _ = app.emit("vault-changed", ());
    }
}

// ------------------------------------------------------------------ status

#[derive(Serialize)]
pub struct OneDriveStatus {
    account: String,
    name: String,
    folder: String,
    last_sync: u64,
    pending_upload: bool,
    signed_in: bool,
}

#[derive(Serialize)]
pub struct Status {
    has_vault: bool,
    unlocked: bool,
    biometric: device::Biometric,
    biometric_enabled: bool,
    autofill: device::Autofill,
    onedrive: Option<OneDriveStatus>,
    /// Signed in, but no vault file chosen yet.
    onedrive_signed_in: bool,
    auto_lock_minutes: u32,
    auto_update: bool,
    version: &'static str,
}

#[tauri::command]
pub async fn status<R: Runtime>(app: AppHandle<R>) -> Res<Status> {
    blocking(move || {
        let core = c()?;
        let s = core.settings();
        let signed_in = core.onedrive.has_refresh_token();
        Ok(Status {
            has_vault: core.has_vault(),
            unlocked: core.is_unlocked(),
            biometric: device::biometric(&app),
            biometric_enabled: core.quick_unlock().is_some(),
            autofill: device::autofill(&app),
            onedrive: s.onedrive.map(|l| OneDriveStatus {
                account: l.account,
                name: l.name,
                folder: l.folder,
                last_sync: s.last_sync,
                pending_upload: s.pending_upload,
                signed_in,
            }),
            onedrive_signed_in: signed_in,
            auto_lock_minutes: s.auto_lock_minutes,
            auto_update: s.auto_update,
            version: env!("CARGO_PKG_VERSION"),
        })
    })
    .await
}

// ------------------------------------------------------------------ create & unlock

#[tauri::command]
pub async fn password_strength(password: String) -> Res<health::Strength> {
    let password = Zeroizing::new(password);
    Ok(health::strength(&password, &["lockwell"]))
}

#[tauri::command]
pub async fn create_vault(password: String) -> Res<()> {
    let password = Zeroizing::new(password);
    blocking(move || {
        if password.chars().count() < 8 {
            return Err("Use at least 8 characters for the master password.".into());
        }
        if health::strength(&password, &["lockwell"]).score < 2 {
            return Err("That master password is too easy to guess. Try a longer one, or a few unrelated words.".into());
        }
        c()?.create(&password, KdfParams::default())
    })
    .await
}

#[tauri::command]
pub async fn unlock<R: Runtime>(app: AppHandle<R>, password: String) -> Res<()> {
    let password = Zeroizing::new(password);
    blocking(move || c()?.unlock_with_password(&password)).await?;
    sync_soon(&app);
    Ok(())
}

#[tauri::command]
pub async fn unlock_fingerprint<R: Runtime>(app: AppHandle<R>) -> Res<()> {
    let a = app.clone();
    blocking(move || {
        let core = c()?;
        let q = core.quick_unlock().ok_or("Fingerprint unlock isn't set up.")?;
        let key_b64 = Zeroizing::new(device::open_with_fingerprint(&a, &device::Sealed { sealed: q.sealed, iv: q.iv }).inspect_err(|e| {
            // New fingerprints were added: the Keystore key is gone for good.
            if e.contains("fingerprints on this phone changed") {
                core.forget_quick_unlock();
            }
        })?);
        let bytes = Zeroizing::new(B64.decode(key_b64.as_bytes()).map_err(err)?);
        let kek: [u8; 32] = bytes.as_slice().try_into().map_err(|_| "The fingerprint key is damaged. Set fingerprint unlock up again.".to_string())?;
        let kek = Zeroizing::new(kek);
        core.unlock_with_key(&kek)
    })
    .await?;
    sync_soon(&app);
    Ok(())
}

/// Confirm it's you for an "ask again" item: with the fingerprint when
/// `password` is None, otherwise with the master password.
#[tauri::command]
pub async fn confirm_item<R: Runtime>(app: AppHandle<R>, item_id: String, password: Option<String>) -> Res<()> {
    let password = password.map(Zeroizing::new);
    blocking(move || {
        let core = c()?;
        match password {
            Some(pw) => core.confirm_with_password(&item_id, &pw),
            None => {
                let q = core.quick_unlock().ok_or("Fingerprint unlock isn't set up. Use your master password.")?;
                let key_b64 = Zeroizing::new(device::open_with_fingerprint(&app, &device::Sealed { sealed: q.sealed, iv: q.iv })?);
                let bytes = Zeroizing::new(B64.decode(key_b64.as_bytes()).map_err(err)?);
                let kek: [u8; 32] = bytes.as_slice().try_into().map_err(|_| "The fingerprint key is damaged. Use your master password.".to_string())?;
                core.confirm_with_key(&item_id, &Zeroizing::new(kek))
            }
        }
    })
    .await
}

#[tauri::command]
pub async fn lock() -> Res<()> {
    c()?.lock_now();
    Ok(())
}

#[tauri::command]
pub async fn app_hidden() -> Res<()> {
    c()?.app_hidden();
    Ok(())
}

/// Back in front: still unlocked? (and sync if so).
#[tauri::command]
pub async fn app_visible<R: Runtime>(app: AppHandle<R>) -> Res<bool> {
    let unlocked = c()?.app_visible();
    if unlocked {
        sync_soon(&app);
    }
    Ok(unlocked)
}

// ------------------------------------------------------------------ fingerprint

#[tauri::command]
pub async fn fingerprint_enable<R: Runtime>(app: AppHandle<R>) -> Res<()> {
    blocking(move || {
        let core = c()?;
        let kek: Zeroizing<[u8; 32]> = Zeroizing::new(lockwell_core::vault::crypto::random_bytes::<32>());
        let wrapped = core.read(|v| v.wrap_key_for_unlock(&kek).map_err(err))?;
        let key_b64 = Zeroizing::new(B64.encode(kek.as_slice()));
        let sealed = device::seal_with_fingerprint(&app, &key_b64)?;
        core.store_quick_unlock(&QuickUnlock { wrapped, sealed: sealed.sealed, iv: sealed.iv })
    })
    .await
}

#[tauri::command]
pub async fn fingerprint_disable<R: Runtime>(app: AppHandle<R>) -> Res<()> {
    c()?.forget_quick_unlock();
    device::forget_fingerprint_key(&app);
    Ok(())
}

// ------------------------------------------------------------------ items

#[derive(Serialize)]
pub struct VaultView {
    id: String,
    name: String,
    color: String,
}

#[tauri::command]
pub async fn vaults() -> Res<Vec<VaultView>> {
    c()?.read(|v| Ok(v.vaults.iter().map(|m| VaultView { id: m.id.clone(), name: m.name.clone(), color: m.color.clone() }).collect()))
}

#[tauri::command]
pub async fn items() -> Res<Vec<ItemSummary>> {
    blocking(|| c()?.read(|v| Ok(v.items.iter().map(views::summary).collect()))).await
}

#[tauri::command]
pub async fn item(id: String) -> Res<ItemView> {
    c()?.read(|v| Ok(views::item_view(v.item(&id).map_err(err)?)))
}

#[tauri::command]
pub async fn reveal(item_id: String, field_id: String) -> Res<String> {
    c()?.read(|v| {
        let i = v.item(&item_id).map_err(err)?;
        let f = i.fields.iter().find(|f| f.id == field_id).ok_or("That field was not found.")?;
        if f.kind.is_secret() {
            c()?.check_reprompt(i)?;
        }
        Ok(f.value.clone())
    })
}

#[tauri::command]
pub async fn copy_field<R: Runtime>(app: AppHandle<R>, item_id: String, field_id: String) -> Res<()> {
    let (value, secret) = c()?.read(|v| {
        let i = v.item(&item_id).map_err(err)?;
        let f = i.fields.iter().find(|f| f.id == field_id).ok_or("That field was not found.")?;
        if f.kind.is_secret() {
            c()?.check_reprompt(i)?;
        }
        let value = if f.kind == FieldKind::Totp {
            totp::parse(&f.value).map(|cfg| totp::totp_at(&cfg, now())).ok_or("This one-time password secret isn't valid.")?
        } else {
            f.value.clone()
        };
        Ok((Zeroizing::new(value), f.kind.is_secret()))
    })?;
    blocking(move || device::copy(&app, &value, secret)).await
}

#[tauri::command]
pub async fn copy_text<R: Runtime>(app: AppHandle<R>, text: String, sensitive: bool) -> Res<()> {
    let text = Zeroizing::new(text);
    blocking(move || device::copy(&app, &text, sensitive)).await
}

#[derive(Serialize)]
pub struct TotpView {
    code: String,
    period: u64,
    remaining: u64,
}

#[tauri::command]
pub async fn totp_code(item_id: String) -> Res<Option<TotpView>> {
    c()?.read(|v| {
        let item = v.item(&item_id).map_err(err)?;
        let Some(f) = item.fields.iter().find(|f| f.kind == FieldKind::Totp && !f.value.is_empty()) else { return Ok(None) };
        let cfg = totp::parse(&f.value).ok_or("This one-time password secret isn't valid.")?;
        let t = now();
        Ok(Some(TotpView { code: totp::totp_at(&cfg, t), period: cfg.period, remaining: totp::seconds_remaining(&cfg, t) }))
    })
}

#[derive(Serialize)]
pub struct TemplateField {
    key: String,
    label: String,
    kind: FieldKind,
}

#[tauri::command]
pub async fn item_template(kind: ItemKind) -> Res<Vec<TemplateField>> {
    Ok(template(kind).iter().map(|f: &Field| TemplateField { key: f.key.clone(), label: f.label.clone(), kind: f.kind }).collect())
}

#[tauri::command]
pub async fn save_item<R: Runtime>(app: AppHandle<R>, mut input: ItemInput) -> Res<String> {
    let id = blocking(move || {
        let core = c()?;
        core.change(|v| {
            // Turning "ask again" off needs the same confirmation as showing the secret.
            if let Some(id) = input.id.as_deref().filter(|s| !s.is_empty()) {
                let old = v.item(id).map_err(err)?;
                if old.reprompt && !input.reprompt {
                    core.check_reprompt(old)?;
                }
            }
            views::apply_item_input(v, &mut input, now())
        })
    })
    .await?;
    sync_soon(&app);
    Ok(id)
}

#[tauri::command]
pub async fn trash_item<R: Runtime>(app: AppHandle<R>, id: String) -> Res<()> {
    blocking(move || c()?.change(|v| v.trash_item(&id, now()).map_err(err))).await?;
    sync_soon(&app);
    Ok(())
}

#[tauri::command]
pub async fn restore_item<R: Runtime>(app: AppHandle<R>, id: String) -> Res<()> {
    blocking(move || c()?.change(|v| v.restore_item(&id).map_err(err))).await?;
    sync_soon(&app);
    Ok(())
}

#[tauri::command]
pub async fn delete_item<R: Runtime>(app: AppHandle<R>, id: String) -> Res<()> {
    blocking(move || {
        c()?.change(|v| {
            if !v.item(&id).map_err(err)?.is_trashed() {
                return Err("Move it to the trash first.".into());
            }
            v.delete_item(&id).map_err(err)
        })
    })
    .await?;
    sync_soon(&app);
    Ok(())
}

#[tauri::command]
pub async fn set_favorite<R: Runtime>(app: AppHandle<R>, id: String, favorite: bool) -> Res<()> {
    blocking(move || {
        c()?.change(|v| {
            let i = v.item_mut(&id).map_err(err)?;
            i.favorite = favorite;
            i.updated = now();
            Ok(())
        })
    })
    .await?;
    sync_soon(&app);
    Ok(())
}

// ------------------------------------------------------------------ generator

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GenerateRequest {
    Password(PasswordOptions),
    Passphrase(PassphraseOptions),
    Pin { length: usize },
}

#[tauri::command]
pub async fn generate(request: GenerateRequest) -> Res<String> {
    Ok(match request {
        GenerateRequest::Password(o) => generator::generate_password(&o).to_string(),
        GenerateRequest::Passphrase(o) => generator::generate_passphrase(&o).to_string(),
        GenerateRequest::Pin { length } => generator::generate_pin(length).to_string(),
    })
}

// ------------------------------------------------------------------ settings

#[tauri::command]
pub async fn set_auto_update(on: bool) -> Res<()> {
    c()?.update_settings(|s| s.auto_update = on).map(|_| ())
}

/// A newer Android app on GitHub, if there is one.
#[tauri::command]
pub async fn update_check() -> Res<Option<crate::updates::Update>> {
    blocking(crate::updates::check).await
}

/// Download the APK, check its SHA-256, and open Android's installer.
#[tauri::command]
pub async fn update_install<R: Runtime>(app: AppHandle<R>, url: String, sha256: String) -> Res<()> {
    if !url.starts_with(crate::updates::DOWNLOADS) || sha256.len() != 64 {
        return Err("That isn't a Lockwell update.".into());
    }
    blocking(move || device::install_update(&app, &url, &sha256)).await
}

#[tauri::command]
pub async fn set_auto_lock(minutes: u32) -> Res<()> {
    if ![0, 1, 5, 15, 60].contains(&minutes) {
        return Err("Choose one of the listed times.".into());
    }
    c()?.update_settings(|s| s.auto_lock_minutes = minutes).map(|_| ())
}

#[tauri::command]
pub async fn open_autofill_settings<R: Runtime>(app: AppHandle<R>) -> Res<()> {
    blocking(move || device::open_autofill_settings(&app)).await
}

#[tauri::command]
pub async fn open_passkey_settings<R: Runtime>(app: AppHandle<R>) -> Res<()> {
    blocking(move || device::open_passkey_settings(&app)).await
}

#[tauri::command]
pub async fn open_chrome_autofill_settings<R: Runtime>(app: AppHandle<R>) -> Res<()> {
    blocking(move || device::open_chrome_autofill_settings(&app)).await
}

#[tauri::command]
pub async fn open_website<R: Runtime>(app: AppHandle<R>, url: String) -> Res<()> {
    use tauri_plugin_opener::OpenerExt;
    let parsed = url::Url::parse(&url).or_else(|_| url::Url::parse(&format!("https://{}", url.trim()))).map_err(|_| "That isn't a web address.".to_string())?;
    if !matches!(parsed.scheme(), "https" | "http") {
        return Err("Only web addresses can be opened.".into());
    }
    app.opener().open_url(parsed.as_str(), None::<&str>).map_err(err)
}

// ------------------------------------------------------------------ OneDrive

#[tauri::command]
pub async fn onedrive_sign_in<R: Runtime>(app: AppHandle<R>) -> Res<()> {
    use tauri_plugin_opener::OpenerExt;
    let url = onedrive::begin_sign_in(c()?);
    app.opener().open_url(url, None::<&str>).map_err(err)
}

/// The browser came back to Lockwell with the sign-in answer.
pub fn sign_in_returned<R: Runtime>(app: &AppHandle<R>, url: String) {
    let app = app.clone();
    std::thread::spawn(move || {
        #[derive(Serialize, Clone)]
        struct Ev {
            account: Option<String>,
            error: Option<String>,
        }
        let ev = match c().and_then(|core| onedrive::finish_sign_in(core, &url)) {
            Ok(a) => Ev { account: Some(a), error: None },
            Err(e) => Ev { account: None, error: Some(e) },
        };
        let _ = app.emit("onedrive-signed-in", ev);
        sync_soon(&app);
    });
}

#[tauri::command]
pub async fn onedrive_files() -> Res<Vec<DriveFile>> {
    blocking(|| onedrive::find_vaults(c()?)).await
}

#[tauri::command]
pub async fn onedrive_link<R: Runtime>(app: AppHandle<R>, file: DriveFile, replace: bool) -> Res<Linked> {
    let r = blocking(move || {
        let core = c()?;
        let account = core.onedrive.account().unwrap_or_else(|| "OneDrive".into());
        sync::link(core, file, account, replace)
    })
    .await?;
    if matches!(r, Linked::Synced { .. }) {
        let _ = app.emit("vault-changed", ());
    }
    Ok(r)
}

#[tauri::command]
pub async fn onedrive_create() -> Res<Outcome> {
    blocking(|| {
        let core = c()?;
        let account = core.onedrive.account().unwrap_or_else(|| "OneDrive".into());
        sync::create_in_onedrive(core, account)
    })
    .await
}

#[tauri::command]
pub async fn onedrive_sync<R: Runtime>(app: AppHandle<R>) -> Res<Outcome> {
    let r = blocking(|| sync::sync_now(c()?)).await;
    if let Ok(Outcome::Received { changed: true } | Outcome::Sent { changed: true } | Outcome::RolledBack { .. }) = &r {
        let _ = app.emit("vault-changed", ());
    }
    r
}

#[tauri::command]
pub async fn onedrive_new_password<R: Runtime>(app: AppHandle<R>, password: String) -> Res<Outcome> {
    let password = Zeroizing::new(password);
    let r = blocking(move || sync::adopt_new_password(c()?, &password)).await?;
    let _ = app.emit("vault-changed", ());
    Ok(r)
}

#[tauri::command]
pub async fn onedrive_sign_out() -> Res<()> {
    blocking(|| onedrive::sign_out(c()?)).await
}
