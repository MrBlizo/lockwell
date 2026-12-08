//! The commands the window may call. Secrets stay here: the window gets
//! titles and non-secret fields, and a concealed value only when the person
//! reveals that one field. Copying happens in Rust, so a copied password never
//! passes through the window at all.

use crate::bridge::{self, PendingPair};
use crate::browsers;
use crate::hello;
use crate::platform;
use crate::store::{self, QuickUnlock, Settings};
use lockwell_core::breach;
use lockwell_core::generator::{self, PassphraseOptions, PasswordOptions};
use lockwell_core::health;
use lockwell_core::import::{self, CsvSource, ImportResult};
use lockwell_core::siteicon::{self, IconCache};
use lockwell_core::totp;
use lockwell_core::vault::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Mutex, MutexGuard};
use tauri::{AppHandle, Emitter, Manager, State};
use zeroize::Zeroizing;

pub type Res<T> = Result<T, String>;

fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

pub struct AppState {
    pub dir: PathBuf,
    /// Screenshot/demo mode: test data in memory only, nothing is written.
    pub demo: bool,
    pub vault: Mutex<Option<Vault>>,
    pub settings: Mutex<Settings>,
    pub clip_seq: Mutex<Option<u32>>,
    pub hwnd: AtomicIsize,
    pub pending_pairs: Mutex<Vec<PendingPair>>,
    /// Why the browser connection isn't listening, if it isn't.
    pub bridge_error: Mutex<Option<String>>,
    /// Website icons, read from their encrypted cache once unlocked.
    pub icons: Mutex<Option<IconCache>>,
}

impl AppState {
    pub fn new(dir: PathBuf, demo: bool) -> AppState {
        let settings = if demo { Settings::default() } else { Settings::load(&dir) };
        AppState {
            dir,
            demo,
            vault: Mutex::new(None),
            settings: Mutex::new(settings),
            clip_seq: Mutex::new(None),
            hwnd: AtomicIsize::new(0),
            pending_pairs: Mutex::new(Vec::new()),
            bridge_error: Mutex::new(None),
            icons: Mutex::new(None),
        }
    }

    pub fn vault_file(&self) -> PathBuf {
        store::vault_path(&self.dir)
    }

    fn lock_vault(&self) -> MutexGuard<'_, Option<Vault>> {
        self.vault.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn settings(&self) -> Settings {
        self.settings.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// Replace the settings in memory, and on disk when `save` is true.
    pub fn replace_settings(&self, s: Settings, save: bool) {
        if save && !self.demo {
            let _ = s.save(&self.dir);
        }
        *self.settings.lock().unwrap_or_else(|p| p.into_inner()) = s;
    }

    pub fn is_unlocked(&self) -> bool {
        self.lock_vault().is_some()
    }

    fn persist(&self, v: &mut Vault) -> Res<()> {
        if self.demo {
            return Ok(());
        }
        v.purge_expired_trash(now());
        let bytes = v.to_bytes().map_err(err)?;
        store::save_vault(&self.dir, &bytes).map_err(|e| format!("Couldn't save the vault: {e}"))
    }

    /// Run `f` on the unlocked vault, then save if it returns `save = true`.
    pub fn with_vault<T>(&self, save: bool, f: impl FnOnce(&mut Vault) -> Res<T>) -> Res<T> {
        let mut guard = self.lock_vault();
        let v = guard.as_mut().ok_or_else(|| VaultError::Locked.to_string())?;
        let out = f(v)?;
        if save {
            self.persist(v)?;
        }
        Ok(out)
    }

    /// Read from the unlocked vault.
    pub fn with_vault_ro<T>(&self, f: impl FnOnce(&Vault) -> T) -> Res<T> {
        let guard = self.lock_vault();
        let v = guard.as_ref().ok_or_else(|| VaultError::Locked.to_string())?;
        Ok(f(v))
    }

    /// Lock: drop the decrypted vault (keys and items wipe themselves) and clear
    /// the clipboard if it still holds something Lockwell copied.
    pub fn lock_now(&self) -> bool {
        let was = self.lock_vault().take().is_some();
        *self.icons.lock().unwrap_or_else(|p| p.into_inner()) = None;
        if let Some(seq) = self.clip_seq.lock().unwrap_or_else(|p| p.into_inner()).take() {
            platform::clear_clipboard_if(self.hwnd.load(Ordering::Relaxed), seq);
        }
        was
    }

    pub fn copy(&self, app: &AppHandle, text: &str) -> Res<u32> {
        let secs = self.settings().clipboard_clear_seconds;
        let seq = platform::copy_secret(self.hwnd.load(Ordering::Relaxed), text)?;
        *self.clip_seq.lock().unwrap_or_else(|p| p.into_inner()) = Some(seq);
        let app = app.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(secs as u64));
            let st = app.state::<AppState>();
            let mut slot = st.clip_seq.lock().unwrap_or_else(|p| p.into_inner());
            if *slot == Some(seq) {
                *slot = None;
                if platform::clear_clipboard_if(st.hwnd.load(Ordering::Relaxed), seq) {
                    let _ = app.emit("clipboard-cleared", ());
                }
            }
        });
        Ok(secs)
    }
}

pub fn lock_and_notify(app: &AppHandle, reason: &str) {
    let st = app.state::<AppState>();
    if st.lock_now() {
        let _ = app.emit("locked", reason.to_string());
    }
}

// ------------------------------------------------------------------ views

#[derive(Serialize)]
pub struct Status {
    state: &'static str,
    demo: bool,
    settings: Settings,
    location: String,
    quick_unlock: bool,
}

#[derive(Serialize)]
pub struct ItemSummary {
    id: String,
    vault_id: String,
    kind: ItemKind,
    title: String,
    subtitle: String,
    urls: Vec<String>,
    /// The website to show an icon for.
    icon_host: Option<String>,
    tags: Vec<String>,
    favorite: bool,
    updated: u64,
    trashed: u64,
    has_totp: bool,
    has_password: bool,
}

#[derive(Serialize)]
pub struct FieldView {
    id: String,
    key: String,
    label: String,
    kind: FieldKind,
    /// None for concealed fields: ask `reveal_field` for that one value.
    value: Option<String>,
    has_value: bool,
}

#[derive(Serialize)]
pub struct ItemView {
    id: String,
    vault_id: String,
    kind: ItemKind,
    title: String,
    favorite: bool,
    tags: Vec<String>,
    notes: String,
    fields: Vec<FieldView>,
    created: u64,
    updated: u64,
    password_changed: u64,
    trashed: u64,
    history: Vec<HistoryView>,
    icon_host: Option<String>,
}

/// An earlier value, without the value itself.
#[derive(Serialize)]
pub struct HistoryView {
    index: usize,
    replaced: u64,
}

fn field_view(f: &Field) -> FieldView {
    FieldView {
        id: f.id.clone(),
        key: f.key.clone(),
        label: f.label.clone(),
        kind: f.kind,
        value: if f.kind.is_secret() { None } else { Some(f.value.clone()) },
        has_value: !f.value.is_empty(),
    }
}

fn item_view(i: &Item) -> ItemView {
    ItemView {
        id: i.id.clone(),
        vault_id: i.vault_id.clone(),
        kind: i.kind,
        title: i.title.clone(),
        favorite: i.favorite,
        tags: i.tags.clone(),
        notes: i.notes.clone(),
        fields: i.fields.iter().map(field_view).collect(),
        created: i.created,
        updated: i.updated,
        password_changed: i.password_changed,
        trashed: i.trashed,
        history: i.history.iter().enumerate().map(|(index, h)| HistoryView { index, replaced: h.replaced }).collect(),
        icon_host: i.urls().iter().find_map(|u| siteicon::icon_host(u)),
    }
}

fn summary(i: &Item) -> ItemSummary {
    ItemSummary {
        id: i.id.clone(),
        vault_id: i.vault_id.clone(),
        kind: i.kind,
        title: i.title.clone(),
        subtitle: i.subtitle(),
        urls: i.urls(),
        icon_host: i.urls().iter().find_map(|u| siteicon::icon_host(u)),
        tags: i.tags.clone(),
        favorite: i.favorite,
        updated: i.updated,
        trashed: i.trashed,
        has_totp: i.fields.iter().any(|f| f.kind == FieldKind::Totp && !f.value.is_empty()),
        has_password: i.primary_secret().map(|f| !f.value.is_empty()).unwrap_or(false),
    }
}

// ------------------------------------------------------------------ status & setup

#[tauri::command]
pub async fn status(state: State<'_, AppState>) -> Res<Status> {
    let unlocked = state.is_unlocked();
    let exists = state.vault_file().exists();
    Ok(Status {
        state: if unlocked { "unlocked" } else if exists { "locked" } else { "setup" },
        demo: state.demo,
        settings: state.settings(),
        location: state.dir.display().to_string(),
        quick_unlock: !state.demo && QuickUnlock::load(&state.dir).is_some(),
    })
}

#[tauri::command]
pub async fn password_strength(password: String) -> Res<health::Strength> {
    let password = Zeroizing::new(password);
    Ok(health::strength(&password, &["lockwell"]))
}

#[tauri::command]
pub async fn create_account(state: State<'_, AppState>, password: String) -> Res<()> {
    let password = Zeroizing::new(password);
    if state.vault_file().exists() {
        return Err("A vault already exists on this computer.".into());
    }
    if password.chars().count() < 8 {
        return Err("Use at least 8 characters for the master password.".into());
    }
    let mut v = Vault::create(password.as_bytes(), KdfParams::default(), &["Personal", "Work"]).map_err(err)?;
    state.persist(&mut v)?;
    *state.lock_vault() = Some(v);
    Ok(())
}

#[tauri::command]
pub async fn unlock(state: State<'_, AppState>, password: String) -> Res<()> {
    let password = Zeroizing::new(password);
    crate::guard::check(&state.dir)?;
    let bytes = Zeroizing::new(std::fs::read(state.vault_file()).map_err(|e| VaultError::Io(e.to_string()).to_string())?);
    let v = match Vault::open(&bytes, password.as_bytes()) {
        Ok(v) => v,
        Err(VaultError::WrongPasswordOrTamperedHeader) => {
            let wait = crate::guard::failed(&state.dir);
            let mut msg = VaultError::WrongPasswordOrTamperedHeader.to_string();
            if wait > 0 {
                msg.push_str(&format!(" Too many wrong passwords: wait {wait} seconds before the next try."));
            }
            return Err(msg);
        }
        Err(e) => return Err(err(e)),
    };
    crate::guard::succeeded(&state.dir);
    let weaker = v.kdf_params() != v.kdf_params().max_with(KdfParams::default());
    *state.lock_vault() = Some(v);
    // Vaults made before 1.3 used lighter key derivation: re-protect the vault
    // key with today's settings now that we have the password. Same password,
    // same vault key; if this fails the vault simply stays as it was.
    if weaker && !state.demo {
        let _ = state.with_vault(true, |v| v.strengthen_kdf(password.as_bytes(), KdfParams::default()).map(|_| ()).map_err(err));
    }
    Ok(())
}

#[tauri::command]
pub async fn lock(app: AppHandle) -> Res<()> {
    lock_and_notify(&app, "manual");
    Ok(())
}

#[derive(Serialize)]
pub struct PasswordChanged {
    /// Windows Hello was turned off and has to be turned on again.
    quick_unlock_reset: bool,
}

#[tauri::command]
pub async fn change_master_password(state: State<'_, AppState>, current: String, new: String) -> Res<PasswordChanged> {
    let (current, new) = (Zeroizing::new(current), Zeroizing::new(new));
    if new.chars().count() < 8 {
        return Err("Use at least 8 characters for the master password.".into());
    }
    state.with_vault(true, |v| {
        let params = v.kdf_params().max_with(KdfParams::default());
        crate::guard::check(&state.dir)?;
        v.change_password(current.as_bytes(), new.as_bytes(), Some(params)).map_err(|e| match e {
            VaultError::WrongPasswordOrTamperedHeader => {
                let wait = crate::guard::failed(&state.dir);
                let extra = if wait > 0 { format!(" Wait {wait} seconds before the next try.") } else { String::new() };
                format!("The current master password is not correct.{extra}")
            }
            other => other.to_string(),
        })
    })?;
    crate::guard::succeeded(&state.dir);
    if state.demo {
        return Ok(PasswordChanged { quick_unlock_reset: false });
    }
    // The automatic backups are still locked with the old password (and the old
    // vault key): remove them so the old password stops opening anything.
    store::clear_backups(&state.dir).map_err(|e| format!("The password was changed, but old backups couldn't be removed: {e}"))?;
    let quick = QuickUnlock::load(&state.dir);
    if let Some(q) = &quick {
        hello::delete(&q.credential);
        QuickUnlock::remove(&state.dir);
    }
    Ok(PasswordChanged { quick_unlock_reset: quick.is_some() })
}

// ------------------------------------------------------------------ Windows Hello

#[derive(Serialize)]
pub struct HelloStatus {
    available: bool,
    enabled: bool,
}

#[tauri::command]
pub async fn hello_status(state: State<'_, AppState>) -> Res<HelloStatus> {
    let available = tauri::async_runtime::spawn_blocking(hello::is_available).await.unwrap_or(false);
    Ok(HelloStatus { available, enabled: QuickUnlock::load(&state.dir).is_some() })
}

#[tauri::command]
pub async fn hello_enable(state: State<'_, AppState>) -> Res<()> {
    if state.demo {
        return Err("Not available with sample data.".into());
    }
    let uuid = state.with_vault_ro(|v| v.vault_uuid().to_string())?;
    let name = hello::credential_name(&uuid);
    let challenge = lockwell_core::vault::crypto::random_bytes::<32>();
    let n = name.clone();
    let sig = tauri::async_runtime::spawn_blocking(move || hello::sign(&n, &challenge, true)).await.map_err(err)??;
    let kek = hello::key_from_signature(&sig);
    let wrapped = state.with_vault_ro(|v| v.wrap_key_for_unlock(&kek))?.map_err(err)?;
    use base64::Engine;
    QuickUnlock { version: 1, vault_uuid: uuid, credential: name, challenge: base64::engine::general_purpose::STANDARD.encode(challenge), wrapped }
        .save(&state.dir)
        .map_err(|e| format!("Couldn't save the Windows Hello setting: {e}"))
}

#[tauri::command]
pub async fn hello_disable(state: State<'_, AppState>) -> Res<()> {
    if let Some(q) = QuickUnlock::load(&state.dir) {
        let name = q.credential.clone();
        let _ = tauri::async_runtime::spawn_blocking(move || hello::delete(&name)).await;
    }
    QuickUnlock::remove(&state.dir);
    Ok(())
}

#[tauri::command]
pub async fn unlock_with_hello(state: State<'_, AppState>) -> Res<()> {
    let q = QuickUnlock::load(&state.dir).ok_or("Windows Hello isn't set up for Lockwell.")?;
    use base64::Engine;
    let challenge = base64::engine::general_purpose::STANDARD.decode(&q.challenge).map_err(|_| "The Windows Hello setting is damaged.")?;
    let name = q.credential.clone();
    let sig = tauri::async_runtime::spawn_blocking(move || hello::sign(&name, &challenge, false)).await.map_err(err)??;
    let kek = hello::key_from_signature(&sig);
    let bytes = Zeroizing::new(std::fs::read(state.vault_file()).map_err(|e| VaultError::Io(e.to_string()).to_string())?);
    match Vault::open_with_unlock_key(&bytes, &kek, &q.wrapped) {
        Ok(v) => {
            *state.lock_vault() = Some(v);
            Ok(())
        }
        Err(VaultError::Invalid(m)) => {
            QuickUnlock::remove(&state.dir);
            Err(m)
        }
        Err(e) => Err(e.to_string()),
    }
}

// ------------------------------------------------------------------ vaults

#[tauri::command]
pub async fn list_vaults(state: State<'_, AppState>) -> Res<Vec<VaultMeta>> {
    state.with_vault(false, |v| Ok(v.vaults.clone()))
}

const VAULT_COLORS: [&str; 6] = ["#2BB5C7", "#E8A33D", "#7C8CF8", "#5BC489", "#E46F9A", "#A07CF0"];

#[tauri::command]
pub async fn create_vault(state: State<'_, AppState>, name: String) -> Res<VaultMeta> {
    let name = name.trim().to_string();
    if name.is_empty() {
        return Err("Give the vault a name.".into());
    }
    state.with_vault(true, |v| {
        if v.vaults.iter().any(|m| m.name.eq_ignore_ascii_case(&name)) {
            return Err("There's already a vault with that name.".into());
        }
        let meta = VaultMeta { id: new_id(), name, color: VAULT_COLORS[v.vaults.len() % VAULT_COLORS.len()].into() };
        v.vaults.push(meta.clone());
        Ok(meta)
    })
}

#[tauri::command]
pub async fn rename_vault(state: State<'_, AppState>, id: String, name: String) -> Res<()> {
    let name = name.trim().to_string();
    if name.is_empty() {
        return Err("Give the vault a name.".into());
    }
    state.with_vault(true, |v| {
        if v.vaults.iter().any(|m| m.id != id && m.name.eq_ignore_ascii_case(&name)) {
            return Err("There's already a vault with that name.".into());
        }
        let m = v.vaults.iter_mut().find(|m| m.id == id).ok_or("That vault was not found.")?;
        m.name = name;
        Ok(())
    })
}

/// Delete a vault. Its items (trash included) move to `move_to` when given;
/// otherwise the vault must be empty.
#[tauri::command]
pub async fn delete_vault(state: State<'_, AppState>, id: String, move_to: Option<String>) -> Res<()> {
    state.with_vault(true, |v| {
        if v.vaults.len() <= 1 {
            return Err("You need at least one vault.".into());
        }
        let has_items = v.items.iter().any(|i| i.vault_id == id);
        match move_to.filter(|t| *t != id) {
            Some(target) => {
                if !v.vaults.iter().any(|m| m.id == target) {
                    return Err("Choose a vault to move the items to.".into());
                }
                for i in v.items.iter_mut().filter(|i| i.vault_id == id) {
                    i.vault_id = target.clone();
                }
            }
            None if has_items => return Err("Move or delete the items in this vault first.".into()),
            None => {}
        }
        v.vaults.retain(|m| m.id != id);
        Ok(())
    })
}

// ------------------------------------------------------------------ items

#[tauri::command]
pub async fn list_items(state: State<'_, AppState>) -> Res<Vec<ItemSummary>> {
    state.with_vault(false, |v| Ok(v.active_items().map(summary).collect()))
}

#[tauri::command]
pub async fn list_trash(state: State<'_, AppState>) -> Res<Vec<ItemSummary>> {
    state.with_vault(false, |v| {
        let mut t: Vec<ItemSummary> = v.items.iter().filter(|i| i.is_trashed()).map(summary).collect();
        t.sort_by(|a, b| b.trashed.cmp(&a.trashed));
        Ok(t)
    })
}

#[tauri::command]
pub async fn get_item(state: State<'_, AppState>, id: String) -> Res<ItemView> {
    state.with_vault(false, |v| Ok(item_view(v.item(&id).map_err(err)?)))
}

#[tauri::command]
pub async fn new_item(kind: ItemKind, vault_id: String) -> Res<ItemView> {
    let t = now();
    let mut item = Item::default();
    item.vault_id = vault_id;
    item.kind = kind;
    item.fields = template(kind);
    item.created = t;
    item.updated = t;
    item.password_changed = t;
    Ok(item_view(&item))
}

/// Show one concealed value (the field the person asked to see).
#[tauri::command]
pub async fn reveal_field(state: State<'_, AppState>, item_id: String, field_id: String) -> Res<String> {
    state.with_vault(false, |v| {
        let item = v.item(&item_id).map_err(err)?;
        let f = item.fields.iter().find(|f| f.id == field_id).ok_or("That field was not found.")?;
        Ok(f.value.clone())
    })
}

#[tauri::command]
pub async fn copy_field(app: AppHandle, state: State<'_, AppState>, item_id: String, field_id: String) -> Res<u32> {
    let value = state.with_vault(false, |v| {
        let item = v.item(&item_id).map_err(err)?;
        let f = item.fields.iter().find(|f| f.id == field_id).ok_or("That field was not found.")?;
        if f.kind == FieldKind::Totp {
            let cfg = totp::parse(&f.value).ok_or("This one-time password secret isn't valid.")?;
            return Ok(Zeroizing::new(totp::totp_at(&cfg, now())));
        }
        Ok(Zeroizing::new(f.value.clone()))
    })?;
    state.copy(&app, &value)
}

/// Ctrl+C: copy the item's main secret (password, credential or card number).
#[tauri::command]
pub async fn copy_primary(app: AppHandle, state: State<'_, AppState>, item_id: String) -> Res<u32> {
    let value = state.with_vault(false, |v| {
        let item = v.item(&item_id).map_err(err)?;
        let f = item.primary_secret().filter(|f| !f.value.is_empty()).ok_or("This item has no password to copy.")?;
        Ok(Zeroizing::new(f.value.clone()))
    })?;
    state.copy(&app, &value)
}

#[tauri::command]
pub async fn copy_text(app: AppHandle, state: State<'_, AppState>, text: String) -> Res<u32> {
    let text = Zeroizing::new(text);
    state.copy(&app, &text)
}

#[derive(Serialize)]
pub struct TotpView {
    code: String,
    period: u64,
    remaining: u64,
}

#[tauri::command]
pub async fn totp_code(state: State<'_, AppState>, item_id: String) -> Res<Option<TotpView>> {
    state.with_vault(false, |v| {
        let item = v.item(&item_id).map_err(err)?;
        let Some(f) = item.fields.iter().find(|f| f.kind == FieldKind::Totp && !f.value.is_empty()) else {
            return Ok(None);
        };
        let cfg = totp::parse(&f.value).ok_or("This one-time password secret isn't valid.")?;
        let t = now();
        Ok(Some(TotpView { code: totp::totp_at(&cfg, t), period: cfg.period, remaining: totp::seconds_remaining(&cfg, t) }))
    })
}

#[derive(Deserialize)]
pub struct FieldInput {
    id: Option<String>,
    #[serde(default)]
    key: String,
    label: String,
    kind: FieldKind,
    /// None keeps the stored value (used for concealed fields left unchanged).
    value: Option<String>,
}

#[derive(Deserialize)]
pub struct ItemInput {
    id: Option<String>,
    vault_id: String,
    kind: ItemKind,
    title: String,
    #[serde(default)]
    favorite: bool,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    notes: String,
    #[serde(default)]
    fields: Vec<FieldInput>,
}

impl Drop for FieldInput {
    fn drop(&mut self) {
        if let Some(v) = self.value.as_mut() {
            zeroize::Zeroize::zeroize(v);
        }
    }
}

impl Drop for ItemInput {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.notes);
    }
}

/// Build the stored item from the window's form (the core of `save_item`, kept
/// separate so it can be tested without a window).
pub fn apply_item_input(v: &mut Vault, input: &mut ItemInput, t: u64) -> Res<String> {
    let title = input.title.trim().to_string();
    if title.is_empty() {
        return Err("Give the item a title.".into());
    }
    if !v.vaults.iter().any(|m| m.id == input.vault_id) {
        return Err("Choose a vault for this item.".into());
    }
    let existing = match input.id.as_deref().filter(|s| !s.is_empty()) {
        Some(id) => Some(v.item(id).map_err(err)?.clone()),
        None => None,
    };
    let mut fields = Vec::with_capacity(input.fields.len());
    for fi in input.fields.iter_mut() {
        let old = existing.as_ref().and_then(|e| fi.id.as_ref().and_then(|id| e.fields.iter().find(|f| &f.id == id)));
        let value = match fi.value.take() {
            Some(v) => v,
            None => old.map(|f| f.value.clone()).unwrap_or_default(),
        };
        if fi.kind == FieldKind::Totp && !value.trim().is_empty() && totp::parse(&value).is_none() {
            return Err(format!("\"{}\" isn't a valid one-time password secret (base32 text or an otpauth:// link).", fi.label));
        }
        fields.push(Field {
            id: fi.id.clone().filter(|s| !s.is_empty()).unwrap_or_else(new_id),
            key: fi.key.clone(),
            label: if fi.label.trim().is_empty() { "Field".into() } else { fi.label.trim().to_string() },
            kind: fi.kind,
            value,
        });
    }
    let mut tags: Vec<String> = input.tags.iter().map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect();
    tags.sort_by_key(|t| t.to_lowercase());
    tags.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    let mut item = Item::default();
    item.vault_id = input.vault_id.clone();
    item.kind = input.kind;
    item.title = title;
    item.favorite = input.favorite;
    item.tags = tags;
    item.notes = std::mem::take(&mut input.notes);
    item.fields = fields;
    match existing {
        Some(old) => {
            let old_secret = old.primary_secret().map(|f| Zeroizing::new(f.value.clone()));
            let new_secret = item.primary_secret().map(|f| Zeroizing::new(f.value.clone()));
            item.id = old.id.clone();
            item.created = old.created;
            item.updated = t;
            item.trashed = old.trashed;
            item.history = old.history.clone();
            if old_secret != new_secret {
                item.password_changed = t;
                if let Some(s) = old_secret {
                    item.push_history(&s, t);
                }
            } else {
                item.password_changed = old.password_changed;
            }
            let slot = v.item_mut(&old.id).map_err(err)?;
            *slot = item;
            Ok(old.id.clone())
        }
        None => {
            item.created = t;
            item.password_changed = t;
            Ok(v.add_item(item))
        }
    }
}

#[tauri::command]
pub async fn save_item(state: State<'_, AppState>, mut input: ItemInput) -> Res<String> {
    state.with_vault(true, |v| apply_item_input(v, &mut input, now()))
}

/// Move an item to the trash (restorable for 30 days).
#[tauri::command]
pub async fn delete_item(state: State<'_, AppState>, id: String) -> Res<()> {
    state.with_vault(true, |v| v.trash_item(&id, now()).map_err(err))
}

#[tauri::command]
pub async fn restore_item(state: State<'_, AppState>, id: String) -> Res<()> {
    state.with_vault(true, |v| v.restore_item(&id).map_err(err))
}

#[tauri::command]
pub async fn delete_forever(state: State<'_, AppState>, id: String) -> Res<()> {
    state.with_vault(true, |v| v.delete_item(&id).map_err(err))
}

#[tauri::command]
pub async fn empty_trash(state: State<'_, AppState>) -> Res<usize> {
    state.with_vault(true, |v| Ok(v.empty_trash()))
}

#[tauri::command]
pub async fn set_favorite(state: State<'_, AppState>, id: String, favorite: bool) -> Res<()> {
    state.with_vault(true, |v| {
        v.item_mut(&id).map_err(err)?.favorite = favorite;
        Ok(())
    })
}

#[tauri::command]
pub async fn move_item(state: State<'_, AppState>, id: String, vault_id: String) -> Res<()> {
    state.with_vault(true, |v| v.move_item(&id, &vault_id).map_err(err))
}

#[tauri::command]
pub async fn duplicate_item(state: State<'_, AppState>, id: String, vault_id: String) -> Res<String> {
    state.with_vault(true, |v| v.duplicate_item(&id, &vault_id, now()).map_err(err))
}

#[tauri::command]
pub async fn reveal_history(state: State<'_, AppState>, item_id: String, index: usize) -> Res<String> {
    state.with_vault(false, |v| {
        let item = v.item(&item_id).map_err(err)?;
        item.history.get(index).map(|h| h.value.clone()).ok_or_else(|| "That earlier password was not found.".into())
    })
}

#[tauri::command]
pub async fn copy_history(app: AppHandle, state: State<'_, AppState>, item_id: String, index: usize) -> Res<u32> {
    let value = state.with_vault(false, |v| {
        let item = v.item(&item_id).map_err(err)?;
        item.history.get(index).map(|h| Zeroizing::new(h.value.clone())).ok_or_else(|| "That earlier password was not found.".to_string())
    })?;
    state.copy(&app, &value)
}

/// Open an item's website in the default browser (http and https only).
#[tauri::command]
pub async fn open_url(url: String) -> Res<()> {
    let url = url.trim();
    let full = if url.contains("://") { url.to_string() } else { format!("https://{url}") };
    let parsed = lockwell_core::matching::parse(&full).ok_or("Only http and https websites can be opened.")?;
    let _ = parsed;
    platform::open_in_browser(&full)
}

// ------------------------------------------------------------------ generator & health

#[tauri::command]
pub async fn generate_password(options: PasswordOptions) -> Res<String> {
    Ok(generator::generate_password(&options).to_string())
}

#[tauri::command]
pub async fn generate_pin(length: usize) -> Res<String> {
    Ok(generator::generate_pin(length).to_string())
}

#[tauri::command]
pub async fn generate_passphrase(options: PassphraseOptions) -> Res<String> {
    Ok(generator::generate_passphrase(&options).to_string())
}

#[tauri::command]
pub async fn health_report(state: State<'_, AppState>) -> Res<health::HealthReport> {
    state.with_vault(false, |v| {
        let active: Vec<Item> = v.active_items().cloned().collect();
        Ok(health::report(&active, now()))
    })
}

#[derive(Serialize)]
pub struct BreachReport {
    checked: usize,
    breached: Vec<health::HealthEntry>,
}

/// Check passwords against Have I Been Pwned (k-anonymity: only 5 hex
/// characters of each SHA-1 hash are sent). Only when turned on in Settings.
#[tauri::command]
pub async fn breach_check(state: State<'_, AppState>) -> Res<BreachReport> {
    if !state.settings().breach_check {
        return Err("Turn on the breach check in Settings first.".into());
    }
    // (prefix, suffix, entry) — no password leaves this function.
    let work: Vec<(String, Zeroizing<String>, health::HealthEntry)> = state.with_vault(false, |v| {
        Ok(v.active_items()
            .filter(|i| matches!(i.kind, ItemKind::Login | ItemKind::ApiCredential))
            .filter_map(|i| {
                let pw = i.primary_secret().filter(|f| !f.value.is_empty())?;
                let (prefix, suffix) = breach::split_hash(&pw.value);
                Some((prefix, suffix, health::HealthEntry { id: i.id.clone(), title: i.title.clone(), subtitle: i.subtitle(), kind: i.kind, detail: String::new() }))
            })
            .collect())
    })?;
    let checked = work.len();
    tauri::async_runtime::spawn_blocking(move || {
        let agent = crate::net::agent(std::time::Duration::from_secs(20));
        let mut ranges: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        let mut breached = Vec::new();
        for (prefix, suffix, mut entry) in work {
            if !ranges.contains_key(&prefix) {
                let body = agent
                    .get(format!("{}{}", breach::RANGE_URL, prefix))
                    .header("Add-Padding", "true")
                    .call()
                    .map_err(|e| format!("The breach check couldn't reach Have I Been Pwned: {e}"))?
                    .body_mut()
                    .read_to_string()
                    .map_err(|e| format!("The breach check got an unreadable answer: {e}"))?;
                ranges.insert(prefix.clone(), body);
            }
            let n = breach::count_in_range(&ranges[&prefix], &suffix);
            if n > 0 {
                entry.detail = format!("Seen {} time{} in data breaches", fmt_count(n), if n == 1 { "" } else { "s" });
                breached.push(entry);
            }
        }
        breached.sort_by(|a, b| a.title.to_lowercase().cmp(&b.title.to_lowercase()));
        Ok(BreachReport { checked, breached })
    })
    .await
    .map_err(err)?
}

fn fmt_count(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

// ------------------------------------------------------------------ import & export

#[tauri::command]
pub async fn import_csv(state: State<'_, AppState>, path: String, source: CsvSource, vault_id: String) -> Res<ImportResult> {
    let data = Zeroizing::new(std::fs::read(Path::new(&path)).map_err(|e| format!("Couldn't read that file: {e}"))?);
    state.with_vault(true, |v| {
        if !v.vaults.iter().any(|m| m.id == vault_id) {
            return Err("Choose a vault to import into.".into());
        }
        let (items, skipped, detected) = import::parse_csv(&data, source, &vault_id)?;
        let imported = items.len();
        for i in items {
            v.add_item(i);
        }
        Ok(ImportResult { imported, skipped, detected })
    })
}

#[tauri::command]
pub async fn export_backup(state: State<'_, AppState>, path: String, password: String) -> Res<usize> {
    let password = Zeroizing::new(password);
    if password.chars().count() < 8 {
        return Err("Use at least 8 characters for the backup password.".into());
    }
    let (bytes, n) = state.with_vault(false, |v| {
        Ok((v.export_backup(password.as_bytes(), KdfParams::default()).map_err(err)?, v.active_items().count()))
    })?;
    store::write_atomic(Path::new(&path), &bytes).map_err(|e| format!("Couldn't write the backup: {e}"))?;
    Ok(n)
}

#[tauri::command]
pub async fn import_backup(state: State<'_, AppState>, path: String, password: String) -> Res<usize> {
    let password = Zeroizing::new(password);
    let bytes = std::fs::read(Path::new(&path)).map_err(|e| format!("Couldn't read that file: {e}"))?;
    let backup = Vault::open(&bytes, password.as_bytes()).map_err(|e| match e {
        VaultError::WrongPasswordOrTamperedHeader => "That backup password didn't open the backup.".to_string(),
        other => other.to_string(),
    })?;
    state.with_vault(true, |v| Ok(v.merge_from(&backup)))
}

// ------------------------------------------------------------------ settings

#[tauri::command]
pub async fn get_settings(state: State<'_, AppState>) -> Res<Settings> {
    Ok(state.settings())
}

#[tauri::command]
pub async fn set_settings(app: AppHandle, state: State<'_, AppState>, settings: Settings) -> Res<Settings> {
    let mut s = settings.sanitized();
    // Paired browsers are only changed by pairing and revoking.
    s.paired_browsers = state.settings().paired_browsers;
    if !state.demo {
        s.save(&state.dir).map_err(|e| format!("Couldn't save settings: {e}"))?;
    }
    if !s.site_icons {
        *state.icons.lock().unwrap_or_else(|p| p.into_inner()) = None;
        crate::icons::delete(&state.dir);
    }
    if s.hide_from_capture != state.settings().hide_from_capture {
        crate::apply_capture_protection(&app, s.hide_from_capture && !state.demo);
    }
    *state.settings.lock().unwrap_or_else(|p| p.into_inner()) = s.clone();
    Ok(s)
}

#[tauri::command]
pub async fn kdf_info(state: State<'_, AppState>) -> Res<KdfParams> {
    state.with_vault(false, |v| Ok(v.kdf_params()))
}

// ------------------------------------------------------------------ browser extension

#[tauri::command]
pub async fn browsers_status(state: State<'_, AppState>) -> Res<browsers::BridgeStatus> {
    let e = state.bridge_error.lock().unwrap_or_else(|p| p.into_inner()).clone();
    Ok(browsers::status(e))
}

#[tauri::command]
pub async fn browsers_register(state: State<'_, AppState>) -> Res<browsers::BridgeStatus> {
    browsers::register()?;
    let e = state.bridge_error.lock().unwrap_or_else(|p| p.into_inner()).clone();
    Ok(browsers::status(e))
}

#[tauri::command]
pub async fn browsers_unregister(state: State<'_, AppState>) -> Res<browsers::BridgeStatus> {
    browsers::unregister();
    let e = state.bridge_error.lock().unwrap_or_else(|p| p.into_inner()).clone();
    Ok(browsers::status(e))
}

#[tauri::command]
pub async fn browser_revoke(state: State<'_, AppState>, key_hash: String) -> Res<Settings> {
    let mut s = state.settings();
    s.paired_browsers.retain(|b| b.key_hash != key_hash);
    state.replace_settings(s.clone(), true);
    Ok(s)
}

#[tauri::command]
pub async fn pair_decide(state: State<'_, AppState>, id: String, approve: bool) -> Res<()> {
    bridge::decide(&state, &id, approve)
}

#[tauri::command]
pub async fn pending_pairs(state: State<'_, AppState>) -> Res<Vec<bridge::PairRequestView>> {
    let t = now();
    let p = state.pending_pairs.lock().unwrap_or_else(|p| p.into_inner());
    Ok(p.iter()
        .filter(|p| p.decided.is_none() && t.saturating_sub(p.created) < 180)
        .map(|p| bridge::PairRequestView { id: p.id.clone(), client: p.client.clone(), code: p.code.clone() })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault() -> Vault {
        let mut v = Vault::create(b"test only password", KdfParams::MIN, &["Personal", "Work"]).unwrap();
        let vid = v.vaults[0].id.clone();
        let mut fields = template(ItemKind::Login);
        for f in fields.iter_mut() {
            if f.key == "password" {
                f.value = "first-test-secret".into();
            }
        }
        let mut item = Item::default();
        item.vault_id = vid;
        item.title = "Example".into();
        item.fields = fields;
        v.add_item(item);
        v
    }

    fn input_from(v: &Vault, id: &str, password: Option<&str>) -> ItemInput {
        let i = v.item(id).unwrap();
        ItemInput {
            id: Some(i.id.clone()),
            vault_id: i.vault_id.clone(),
            kind: i.kind,
            title: i.title.clone(),
            favorite: false,
            tags: vec![" b ".into(), "A".into(), "a".into()],
            notes: String::new(),
            fields: i
                .fields
                .iter()
                .map(|f| FieldInput {
                    id: Some(f.id.clone()),
                    key: f.key.clone(),
                    label: f.label.clone(),
                    kind: f.kind,
                    value: if f.key == "password" { password.map(str::to_string) } else { Some(f.value.clone()) },
                })
                .collect(),
        }
    }

    #[test]
    fn editing_keeps_unchanged_secrets_and_records_history() {
        let mut v = vault();
        let id = v.items[0].id.clone();
        // Concealed value left as "keep": unchanged, no history.
        let mut inp = input_from(&v, &id, None);
        apply_item_input(&mut v, &mut inp, 100).unwrap();
        assert_eq!(v.item(&id).unwrap().field_value("password"), "first-test-secret");
        assert!(v.item(&id).unwrap().history.is_empty());
        assert_eq!(v.item(&id).unwrap().tags, vec!["A", "b"]);
        // New password: old one goes to history, change date set.
        let mut inp = input_from(&v, &id, Some("second-test-secret"));
        apply_item_input(&mut v, &mut inp, 200).unwrap();
        let i = v.item(&id).unwrap();
        assert_eq!(i.field_value("password"), "second-test-secret");
        assert_eq!(i.history.len(), 1);
        assert_eq!(i.history[0].value, "first-test-secret");
        assert_eq!(i.password_changed, 200);
    }

    #[test]
    fn invalid_totp_and_empty_title_refused() {
        let mut v = vault();
        let id = v.items[0].id.clone();
        let mut inp = input_from(&v, &id, None);
        inp.title = "  ".into();
        assert!(apply_item_input(&mut v, &mut inp, 1).is_err());
        let mut inp = input_from(&v, &id, None);
        for f in inp.fields.iter_mut() {
            if f.kind == FieldKind::Totp {
                f.value = Some("not base32 !!".into());
            }
        }
        assert!(apply_item_input(&mut v, &mut inp, 1).is_err());
    }

    #[test]
    fn counts_are_grouped() {
        assert_eq!(fmt_count(3_861_493), "3,861,493");
        assert_eq!(fmt_count(12), "12");
    }
}

// ------------------------------------------------------------------ website icons

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Only hosts that a login could have produced.
fn clean_hosts(hosts: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = hosts.into_iter().filter(|h| siteicon::icon_host(h).as_deref() == Some(h.as_str())).collect();
    out.sort();
    out.dedup();
    out
}

impl AppState {
    /// Run `f` on the icon cache, reading it from disk first if needed.
    fn with_icons<T>(&self, f: impl FnOnce(&mut IconCache) -> T) -> Res<T> {
        let mut icons = self.icons.lock().unwrap_or_else(|p| p.into_inner());
        if icons.is_none() {
            let cache = if self.demo { IconCache::default() } else { self.with_vault_ro(|v| crate::icons::load(&self.dir, v))? };
            *icons = Some(cache);
        }
        Ok(f(icons.as_mut().expect("loaded above")))
    }
}

/// The icons already known for these websites (host → `data:` address).
#[tauri::command]
pub fn site_icons_cached(state: State<'_, AppState>, hosts: Vec<String>) -> Res<HashMap<String, String>> {
    if !state.settings().site_icons || !state.is_unlocked() {
        return Ok(HashMap::new());
    }
    let hosts = clean_hosts(hosts);
    state.with_icons(|c| hosts.iter().filter_map(|h| Some((h.clone(), c.get(h)?.data.clone()?))).collect())
}

/// Ask these websites for their icons (only those not fetched recently), then
/// save the cache. Returns the icons found.
#[tauri::command]
pub async fn site_icons_fetch(state: State<'_, AppState>, hosts: Vec<String>) -> Res<HashMap<String, String>> {
    if !state.settings().site_icons || state.demo || !state.is_unlocked() {
        return Ok(HashMap::new());
    }
    let now = now_secs();
    let mut todo = clean_hosts(hosts);
    todo = state.with_icons(|c| todo.into_iter().filter(|h| c.needs_fetch(h, now)).collect::<Vec<_>>())?;
    todo.truncate(60);
    if todo.is_empty() {
        return Ok(HashMap::new());
    }
    let fetched = tauri::async_runtime::spawn_blocking(move || crate::icons::fetch_all(todo)).await.map_err(|e| e.to_string())?;
    // Turned off or locked while fetching: keep nothing.
    if !state.settings().site_icons || !state.is_unlocked() {
        return Ok(HashMap::new());
    }
    let found: HashMap<String, String> = fetched.iter().filter_map(|(h, d)| Some((h.clone(), d.clone()?))).collect();
    let cache = state.with_icons(|c| {
        for (h, d) in fetched {
            c.insert(h, d, now);
        }
        c.clone()
    })?;
    state.with_vault_ro(|v| crate::icons::save(&state.dir, v, &cache))??;
    Ok(found)
}
