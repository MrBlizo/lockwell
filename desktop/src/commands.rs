//! The commands the window may call. Secrets stay here: the window gets
//! titles and non-secret fields, and a concealed value only when the person
//! reveals that one field. Copying happens in Rust, so a copied password never
//! passes through the window at all.

use crate::bridge::{self, PendingPair};
use crate::browsers;
use crate::hello;
use crate::platform;
use crate::rollback;
use crate::store::{self, QuickUnlock, Settings};
use lockwell_core::breach;
use lockwell_core::generator::{self, PassphraseOptions, PasswordOptions};
use lockwell_core::health;
use lockwell_core::import::{self, CsvSource, ImportResult};
use lockwell_core::siteicon::{self, IconCache};
use lockwell_core::vault::sync::SyncBase;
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
    /// The vault as this computer last read or wrote it (for merging changes
    /// made on other computers), and the file's size and time at that moment.
    sync_base: Mutex<Option<SyncBase>>,
    disk_stamp: Mutex<Option<(u64, u128)>>,
    /// "Ask again" items the person confirmed, and when. A confirmation lasts
    /// [`REPROMPT_GRACE`]; locking forgets them.
    confirmed: Mutex<HashMap<String, std::time::Instant>>,
    /// "Ask again" prompts shown for the browser: when, and whether the person
    /// cancelled it. The extension asks again every second while it waits.
    browser_asks: Mutex<HashMap<String, (std::time::Instant, bool)>>,
}

/// What a browser request for an "ask again" item should do now.
#[derive(Debug, PartialEq, Eq)]
pub enum BrowserAsk {
    Confirmed,
    /// Show the prompt (the first request).
    Ask,
    /// The prompt is showing; keep waiting.
    Waiting,
    /// The person cancelled the prompt.
    Cancelled,
}

/// What a command answers when an "ask again" item needs confirming first.
/// The window shows the prompt and calls the command again.
pub const REPROMPT: &str = "lockwell:reprompt";
/// How long one confirmation lasts (so revealing and then copying asks once).
pub const REPROMPT_GRACE: std::time::Duration = std::time::Duration::from_secs(60);

/// What a sync check found.
#[derive(Debug, PartialEq, Eq)]
pub enum SyncOutcome {
    Nothing,
    /// Items changed: refresh the window.
    Changed,
    /// The master password was changed on another computer: lock.
    KeyChanged,
    /// An older copy of the vault was put back in the folder. It was merged
    /// safely and the vault saved again; tell the person.
    RolledBack,
}

/// What to tell the person when an older copy of the vault turns up.
pub const ROLLED_BACK: &str = "An older copy of your vault replaced the current one in the vault folder (a sync service or someone with access to the folder put it back). Lockwell kept the newer data and saved it again.";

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
            sync_base: Mutex::new(None),
            confirmed: Mutex::new(HashMap::new()),
            browser_asks: Mutex::new(HashMap::new()),
            disk_stamp: Mutex::new(None),
        }
    }

    /// The folder the vault file is in.
    pub fn vault_dir(&self) -> PathBuf {
        let folder = self.settings().vault_folder;
        if folder.trim().is_empty() {
            self.dir.clone()
        } else {
            PathBuf::from(folder)
        }
    }

    pub fn vault_file(&self) -> PathBuf {
        store::vault_path(&self.vault_dir())
    }

    /// Hold a vault that was just read from disk (unlocked or created).
    pub fn set_unlocked(&self, v: Vault) {
        *self.sync_base.lock().unwrap_or_else(|p| p.into_inner()) = Some(v.sync_base());
        *self.disk_stamp.lock().unwrap_or_else(|p| p.into_inner()) = store::stamp(&self.vault_file());
        *self.lock_vault() = Some(v);
    }

    fn disk_changed(&self, path: &Path) -> bool {
        let now = store::stamp(path);
        now.is_some() && now != *self.disk_stamp.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Look for changes another computer made to the vault file (and for
    /// conflict copies a sync service left next to it) and merge them in.
    pub fn sync_now(&self) -> SyncOutcome {
        if self.demo || !self.is_unlocked() {
            return SyncOutcome::Nothing;
        }
        let path = self.vault_file();
        let mut guard = self.lock_vault();
        let Some(v) = guard.as_mut() else { return SyncOutcome::Nothing };
        let mut changed = false;
        let mut write = false;
        let mut rolled_back = false;
        if self.disk_changed(&path) {
            let Ok(bytes) = std::fs::read(&path) else { return SyncOutcome::Nothing };
            let base = self.sync_base.lock().unwrap_or_else(|p| p.into_inner()).clone();
            let floor = rollback::floor(&self.dir, &v.header().vault_uuid);
            match v.sync_from_checked(&bytes, base.as_ref(), floor) {
                Ok(r) => {
                    changed |= r.changed_here;
                    write |= r.needs_write;
                    rolled_back = r.rolled_back.is_some();
                    *self.disk_stamp.lock().unwrap_or_else(|p| p.into_inner()) = store::stamp(&path);
                    if !r.needs_write {
                        *self.sync_base.lock().unwrap_or_else(|p| p.into_inner()) = Some(v.sync_base());
                        self.accepted(v, &bytes);
                    }
                }
                Err(VaultError::KeyChanged) => return SyncOutcome::KeyChanged,
                // Half-written by the sync service, or replaced: try again later.
                Err(_) => return SyncOutcome::Nothing,
            }
        }
        // Conflict copies, such as "vault-LAPTOP.lockwell" from OneDrive.
        let mut conflict_copies = false;
        let stem = store::VAULT_FILE.trim_end_matches(".lockwell");
        if let Ok(entries) = std::fs::read_dir(self.vault_dir()) {
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                let copy = name != store::VAULT_FILE
                    && name.ends_with(".lockwell")
                    && (name.starts_with(&format!("{stem}-")) || name.starts_with(&format!("{stem} (")));
                if !copy {
                    continue;
                }
                let Ok(bytes) = std::fs::read(e.path()) else { continue };
                if !v.same_vault_as(&bytes) {
                    continue;
                }
                if let Ok(r) = v.sync_from(&bytes, None) {
                    changed |= r.changed_here;
                    write = true;
                    conflict_copies = true;
                    let _ = std::fs::rename(e.path(), e.path().with_file_name(format!("{name}.merged")));
                }
            }
        }
        if write {
            let _ = self.persist(v);
        }
        // A sync service that kept the other computer's copy and renamed ours
        // looks like a rollback too; with a conflict copy next to it, it isn't one.
        if rolled_back && !conflict_copies {
            SyncOutcome::RolledBack
        } else if changed {
            SyncOutcome::Changed
        } else {
            SyncOutcome::Nothing
        }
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
        self.merge_disk(v)?;
        let path = self.vault_file();
        let bytes = v.to_bytes().map_err(err)?;
        store::save_vault(&path, &self.dir, &bytes).map_err(|e| format!("Couldn't save the vault: {e}"))?;
        self.accepted(v, &bytes);
        *self.disk_stamp.lock().unwrap_or_else(|p| p.into_inner()) = store::stamp(&path);
        *self.sync_base.lock().unwrap_or_else(|p| p.into_inner()) = Some(v.sync_base());
        crate::attachments::collect_garbage(&self.vault_dir(), &v.attachment_ids());
        Ok(())
    }

    /// If another computer changed the vault file since we last read it (a
    /// synced folder), fold its changes into `v` first, so nothing of theirs is lost.
    fn merge_disk(&self, v: &mut Vault) -> Res<()> {
        let path = self.vault_file();
        if self.disk_changed(&path) {
            let bytes = std::fs::read(&path).map_err(|e| format!("Couldn't read the vault file: {e}"))?;
            let base = self.sync_base.lock().unwrap_or_else(|p| p.into_inner()).clone();
            let floor = rollback::floor(&self.dir, &v.header().vault_uuid);
            match v.sync_from_checked(&bytes, base.as_ref(), floor) {
                Ok(_) => {}
                Err(VaultError::KeyChanged) => return Err(VaultError::KeyChanged.to_string()),
                Err(VaultError::Invalid(_)) => {
                    return Err("The vault file in the vault folder was replaced by a different vault, so Lockwell didn't overwrite it. Check Settings → Vault location.".into())
                }
                Err(_) => return Err("The vault file is being changed by another program (a sync service?). Try again in a moment.".into()),
            }
            *self.disk_stamp.lock().unwrap_or_else(|p| p.into_inner()) = store::stamp(&path);
        }
        Ok(())
    }

    /// `bytes` (the file on disk) are now this computer's newest copy of `v`.
    fn accepted(&self, v: &Vault, bytes: &[u8]) {
        if self.demo {
            return;
        }
        rollback::saw(&self.dir, &v.header().vault_uuid, v.revision());
        rollback::keep_copy(&self.dir, &self.vault_dir(), bytes);
    }

    /// Check a vault just unlocked from `bytes` against the newest revision this
    /// computer has seen. An older copy is repaired from the copy Lockwell keeps
    /// in its own folder when it can. Returns what to tell the person, and
    /// whether `v` changed and must be saved.
    pub fn check_rollback(&self, v: &mut Vault, bytes: &[u8]) -> (Option<String>, bool) {
        if self.demo {
            return (None, false);
        }
        let floor = rollback::floor(&self.dir, &v.header().vault_uuid);
        if v.revision() >= floor {
            self.accepted(v, bytes);
            return (None, false);
        }
        let repaired = rollback::kept_copy(&self.dir)
            .filter(|copy| v.same_vault_as(copy))
            .is_some_and(|copy| v.sync_from(&copy, None).is_ok());
        if repaired {
            return (Some(ROLLED_BACK.to_string()), true);
        }
        let msg = format!(
            "This vault file is older than one this computer has already opened (version {} instead of {floor}). Changes made since then may be missing. If your vault is in OneDrive, its version history can bring back the newer file.",
            v.revision()
        );
        // Carry on with it, numbered after the newest copy, so this is said once.
        v.raise_revision_to(floor);
        (Some(msg), true)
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
        *self.sync_base.lock().unwrap_or_else(|p| p.into_inner()) = None;
        *self.disk_stamp.lock().unwrap_or_else(|p| p.into_inner()) = None;
        self.confirmed.lock().unwrap_or_else(|p| p.into_inner()).clear();
        self.browser_asks.lock().unwrap_or_else(|p| p.into_inner()).clear();
        if let Some(seq) = self.clip_seq.lock().unwrap_or_else(|p| p.into_inner()).take() {
            platform::clear_clipboard_if(self.hwnd.load(Ordering::Relaxed), seq);
        }
        was
    }

    /// Ok when `item` doesn't ask again, or the person confirmed it within the last minute.
    pub fn check_reprompt(&self, item: &Item) -> Res<()> {
        if !item.reprompt {
            return Ok(());
        }
        let confirmed = self.confirmed.lock().unwrap_or_else(|p| p.into_inner());
        match confirmed.get(&item.id) {
            Some(t) if t.elapsed() < REPROMPT_GRACE => Ok(()),
            _ => Err(REPROMPT.into()),
        }
    }

    pub fn mark_confirmed(&self, item_id: &str) {
        let mut confirmed = self.confirmed.lock().unwrap_or_else(|p| p.into_inner());
        confirmed.retain(|_, t| t.elapsed() < REPROMPT_GRACE);
        confirmed.insert(item_id.to_string(), std::time::Instant::now());
        self.browser_asks.lock().unwrap_or_else(|p| p.into_inner()).remove(item_id);
    }

    /// For a browser request on an "ask again" item: whether to fill, show the
    /// prompt, keep waiting, or stop because the person cancelled.
    pub fn browser_ask(&self, item: &Item) -> BrowserAsk {
        if self.check_reprompt(item).is_ok() {
            return BrowserAsk::Confirmed;
        }
        let mut asks = self.browser_asks.lock().unwrap_or_else(|p| p.into_inner());
        asks.retain(|_, (t, _)| t.elapsed() < std::time::Duration::from_secs(150));
        match asks.get(&item.id) {
            Some((_, true)) => {
                asks.remove(&item.id);
                BrowserAsk::Cancelled
            }
            Some(_) => BrowserAsk::Waiting,
            None => {
                asks.insert(item.id.clone(), (std::time::Instant::now(), false));
                BrowserAsk::Ask
            }
        }
    }

    /// The person closed the prompt without confirming.
    pub fn cancel_browser_ask(&self, item_id: &str) {
        if let Some(a) = self.browser_asks.lock().unwrap_or_else(|p| p.into_inner()).get_mut(item_id) {
            a.1 = true;
        }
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
    reprompt: bool,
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
    attachments: Vec<crate::attachments::AttachmentView>,
    passkeys: Vec<PasskeyView>,
    reprompt: bool,
}

/// A passkey on an item, without its key.
#[derive(Serialize)]
pub struct PasskeyView {
    credential_id: String,
    rp_id: String,
    user_name: String,
    created: u64,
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
        attachments: i.attachments.iter().map(crate::attachments::view).collect(),
        passkeys: i
            .passkeys
            .iter()
            .map(|p| PasskeyView { credential_id: p.credential_id.clone(), rp_id: p.rp_id.clone(), user_name: p.user_name.clone(), created: p.created })
            .collect(),
        reprompt: i.reprompt,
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
        reprompt: i.reprompt,
    }
}

// ------------------------------------------------------------------ status & setup

#[tauri::command]
pub async fn status(state: State<'_, AppState>) -> Res<Status> {
    let unlocked = state.is_unlocked();
    let exists = state.vault_file().exists();
    let custom = !state.settings().vault_folder.trim().is_empty();
    Ok(Status {
        // A vault folder that's gone (an unplugged drive, OneDrive signed out) is not a first run.
        state: if unlocked { "unlocked" } else if exists { "locked" } else if custom { "missing" } else { "setup" },
        demo: state.demo,
        settings: state.settings(),
        location: state.vault_dir().display().to_string(),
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
    state.set_unlocked(v);
    Ok(())
}

#[tauri::command]
pub async fn unlock(app: AppHandle, state: State<'_, AppState>, password: String) -> Res<()> {
    let password = Zeroizing::new(password);
    crate::guard::check(&state.dir)?;
    let bytes = Zeroizing::new(std::fs::read(state.vault_file()).map_err(|e| VaultError::Io(e.to_string()).to_string())?);
    let mut v = match Vault::open(&bytes, password.as_bytes()) {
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
    let (notice, save) = state.check_rollback(&mut v, &bytes);
    state.set_unlocked(v);
    after_rollback_check(&app, &state, notice, save);
    // Vaults made before 1.3 used lighter key derivation: re-protect the vault
    // key with today's settings now that we have the password. Same password,
    // same vault key; if this fails the vault simply stays as it was.
    if weaker && !state.demo {
        let _ = state.with_vault(true, |v| v.strengthen_kdf(password.as_bytes(), KdfParams::default()).map(|_| ()).map_err(err));
    }
    Ok(())
}

/// Save a vault repaired after unlocking, and tell the person what happened.
fn after_rollback_check(app: &AppHandle, state: &AppState, notice: Option<String>, save: bool) {
    if save {
        let _ = state.with_vault(true, |_| Ok(()));
    }
    if let Some(n) = notice {
        let _ = app.emit("vault-notice", n);
    }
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
        // Take in other computers' changes while this vault key can still read them.
        state.merge_disk(v)?;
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
pub async fn unlock_with_hello(app: AppHandle, state: State<'_, AppState>) -> Res<()> {
    let q = QuickUnlock::load(&state.dir).ok_or("Windows Hello isn't set up for Lockwell.")?;
    use base64::Engine;
    let challenge = base64::engine::general_purpose::STANDARD.decode(&q.challenge).map_err(|_| "The Windows Hello setting is damaged.")?;
    let name = q.credential.clone();
    let sig = tauri::async_runtime::spawn_blocking(move || hello::sign(&name, &challenge, false)).await.map_err(err)??;
    let kek = hello::key_from_signature(&sig);
    let bytes = Zeroizing::new(std::fs::read(state.vault_file()).map_err(|e| VaultError::Io(e.to_string()).to_string())?);
    match Vault::open_with_unlock_key(&bytes, &kek, &q.wrapped) {
        Ok(mut v) => {
            let (notice, save) = state.check_rollback(&mut v, &bytes);
            state.set_unlocked(v);
            after_rollback_check(&app, &state, notice, save);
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
        if f.kind.is_secret() {
            state.check_reprompt(item)?;
        }
        Ok(f.value.clone())
    })
}

#[tauri::command]
pub async fn copy_field(app: AppHandle, state: State<'_, AppState>, item_id: String, field_id: String) -> Res<u32> {
    let value = state.with_vault(false, |v| {
        let item = v.item(&item_id).map_err(err)?;
        let f = item.fields.iter().find(|f| f.id == field_id).ok_or("That field was not found.")?;
        if f.kind.is_secret() {
            state.check_reprompt(item)?;
        }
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
        state.check_reprompt(item)?;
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
    #[serde(default)]
    reprompt: bool,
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
    item.reprompt = input.reprompt;
    match existing {
        Some(old) => {
            let old_secret = old.primary_secret().map(|f| Zeroizing::new(f.value.clone()));
            let new_secret = item.primary_secret().map(|f| Zeroizing::new(f.value.clone()));
            item.id = old.id.clone();
            item.created = old.created;
            item.updated = t;
            item.trashed = old.trashed;
            item.history = old.history.clone();
            // Kept as they are: the editor doesn't change files or passkeys.
            item.attachments = old.attachments.clone();
            item.passkeys = old.passkeys.clone();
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
    state.with_vault(true, |v| {
        // Turning "ask again" off needs the same confirmation as showing the secret.
        if let Some(id) = input.id.as_deref().filter(|s| !s.is_empty()) {
            let old = v.item(id).map_err(err)?;
            if old.reprompt && !input.reprompt {
                state.check_reprompt(old)?;
            }
        }
        apply_item_input(v, &mut input, now())
    })
}

/// The confirm prompt was closed without confirming.
#[tauri::command]
pub async fn confirm_cancel(state: State<'_, AppState>, item_id: String) -> Res<()> {
    state.cancel_browser_ask(&item_id);
    Ok(())
}

/// Confirm it's you for an "ask again" item: with Windows Hello when
/// `password` is None, otherwise with the master password.
#[tauri::command]
pub async fn confirm_item(state: State<'_, AppState>, item_id: String, password: Option<String>) -> Res<()> {
    state.with_vault_ro(|v| v.item(&item_id).map(|_| ()).map_err(err))??;
    match password.map(Zeroizing::new) {
        Some(pw) => {
            let ok = state.with_vault_ro(|v| v.verify_password(pw.as_bytes()).is_ok())?;
            if !ok {
                return Err("That isn't your master password.".into());
            }
        }
        None => {
            let q = QuickUnlock::load(&state.dir).ok_or("Windows Hello isn't set up for Lockwell. Use your master password.")?;
            use base64::Engine;
            let challenge = base64::engine::general_purpose::STANDARD.decode(&q.challenge).map_err(|_| "The Windows Hello setting is damaged.")?;
            let name = q.credential.clone();
            let sig = tauri::async_runtime::spawn_blocking(move || hello::sign(&name, &challenge, false)).await.map_err(err)??;
            let kek = hello::key_from_signature(&sig);
            // The signature must open this vault, as it does when unlocking.
            let bytes = Zeroizing::new(std::fs::read(state.vault_file()).map_err(|e| VaultError::Io(e.to_string()).to_string())?);
            Vault::open_with_unlock_key(&bytes, &kek, &q.wrapped).map_err(|_| "Windows Hello couldn't confirm it's you. Use your master password.")?;
        }
    }
    state.mark_confirmed(&item_id);
    Ok(())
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

/// Remove a passkey from an item. The website keeps its copy of the public
/// key; the person should remove the passkey in the website's settings too.
#[tauri::command]
pub async fn passkey_delete(state: State<'_, AppState>, item_id: String, credential_id: String) -> Res<()> {
    state.with_vault(true, |v| {
        let item = v.item_mut(&item_id).map_err(err)?;
        let before = item.passkeys.len();
        item.passkeys.retain(|p| p.credential_id != credential_id);
        if item.passkeys.len() == before {
            return Err("That passkey was not found.".into());
        }
        item.updated = now();
        Ok(())
    })
}

#[tauri::command]
pub async fn reveal_history(state: State<'_, AppState>, item_id: String, index: usize) -> Res<String> {
    state.with_vault(false, |v| {
        let item = v.item(&item_id).map_err(err)?;
        state.check_reprompt(item)?;
        item.history.get(index).map(|h| h.value.clone()).ok_or_else(|| "That earlier password was not found.".into())
    })
}

#[tauri::command]
pub async fn copy_history(app: AppHandle, state: State<'_, AppState>, item_id: String, index: usize) -> Res<u32> {
    let value = state.with_vault(false, |v| {
        let item = v.item(&item_id).map_err(err)?;
        state.check_reprompt(item)?;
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

/// Duplicate cleanup: each group is [kept, others...] as the Health page lists
/// it. The others are folded into the kept one and moved to the trash.
#[tauri::command]
pub async fn merge_duplicates(state: State<'_, AppState>, groups: Vec<Vec<String>>) -> Res<usize> {
    let t = now();
    state.with_vault(true, |v| {
        let mut moved = 0;
        for g in &groups {
            if let Some((keep, others)) = g.split_first() {
                moved += v.merge_duplicates(keep, others, t).map_err(err)?;
            }
        }
        Ok(moved)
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
    let work = breach_work(&state)?;
    let checked = work.len();
    let breached = tauri::async_runtime::spawn_blocking(move || breached(work)).await.map_err(err)??;
    Ok(BreachReport { checked, breached })
}

/// (prefix, suffix, entry) for each password to check — no password leaves this function.
pub type BreachWork = Vec<(String, Zeroizing<String>, health::HealthEntry)>;

pub fn breach_work(state: &AppState) -> Res<BreachWork> {
    state.with_vault(false, |v| {
        Ok(v.active_items()
            .filter(|i| matches!(i.kind, ItemKind::Login | ItemKind::ApiCredential))
            .filter_map(|i| {
                let pw = i.primary_secret().filter(|f| !f.value.is_empty())?;
                let (prefix, suffix) = breach::split_hash(&pw.value);
                Some((prefix, suffix, health::HealthEntry { id: i.id.clone(), title: i.title.clone(), subtitle: i.subtitle(), kind: i.kind, detail: String::new() }))
            })
            .collect())
    })
}

/// Ask Have I Been Pwned about each hash prefix (blocking). Returns the entries seen in breaches.
pub fn breached(work: BreachWork) -> Res<Vec<health::HealthEntry>> {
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
    Ok(breached)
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

#[derive(Serialize)]
pub struct KdbxResult {
    imported: usize,
    skipped: usize,
    files: usize,
    files_too_large: usize,
}

/// Import a KeePass database (.kdbx). `password` and/or `keyfile` (a path)
/// are what the KeePass database was protected with.
#[tauri::command]
pub async fn import_kdbx(
    state: State<'_, AppState>,
    path: String,
    password: String,
    keyfile: Option<String>,
    vault_id: String,
) -> Res<KdbxResult> {
    if state.demo {
        return Err("Not in sample-data mode.".into());
    }
    let password = Zeroizing::new(password);
    let data = Zeroizing::new(std::fs::read(Path::new(&path)).map_err(|e| format!("Couldn't read that file: {e}"))?);
    let key = match keyfile.as_deref().filter(|k| !k.is_empty()) {
        Some(k) => Some(Zeroizing::new(std::fs::read(k).map_err(|e| format!("Couldn't read the key file: {e}"))?)),
        None => None,
    };
    // Opening runs the database's key derivation, which can take a few seconds.
    let db = tauri::async_runtime::spawn_blocking(move || {
        lockwell_core::kdbx::open(&data, Some(password.as_str()), key.as_deref().map(|k| &k[..]))
    })
    .await
    .map_err(err)??;
    let vault_dir = state.vault_dir();
    state.with_vault(true, |v| {
        if !v.vaults.iter().any(|m| m.id == vault_id) {
            return Err("Choose a vault to import into.".into());
        }
        let r = lockwell_core::kdbx::import(&db, &vault_id);
        let ids: Vec<String> = r.items.into_iter().map(|i| v.add_item(i)).collect();
        let mut files = 0;
        for a in &r.attachments {
            let item_id = &ids[a.item];
            let id = new_id();
            let Ok(target) = crate::attachments::file(&vault_dir, &id) else { continue };
            let Ok(sealed) = v.seal_attachment(item_id, &id, &a.data) else { continue };
            if store::write_atomic(&target, &sealed).is_err() {
                continue;
            }
            if let Ok(item) = v.item_mut(item_id) {
                let name: String = a.name.chars().take(200).collect();
                item.attachments.push(lockwell_core::vault::Attachment { id, name, size: a.data.len() as u64, added: now() });
                files += 1;
            }
        }
        Ok(KdbxResult { imported: ids.len(), skipped: r.skipped, files, files_too_large: r.too_large })
    })
}

/// Import a Credential Exchange Format (CXF) file from another password manager.
#[tauri::command]
pub async fn import_cxf(state: State<'_, AppState>, path: String, vault_id: String) -> Res<KdbxResult> {
    let data = Zeroizing::new(std::fs::read(Path::new(&path)).map_err(|e| format!("Couldn't read that file: {e}"))?);
    state.with_vault(true, |v| {
        if !v.vaults.iter().any(|m| m.id == vault_id) {
            return Err("Choose a vault to import into.".into());
        }
        let r = lockwell_core::cxf::import(&data, &vault_id)?;
        let imported = r.items.len();
        for i in r.items {
            v.add_item(i);
        }
        Ok(KdbxResult { imported, skipped: r.skipped, files: 0, files_too_large: 0 })
    })
}

/// Export every item (not attachments) as a CXF file for another password
/// manager. The file is not encrypted.
#[tauri::command]
pub async fn export_cxf(state: State<'_, AppState>, path: String) -> Res<usize> {
    if state.demo {
        return Err("Not in sample-data mode.".into());
    }
    let (json, n) = state.with_vault_ro(|v| {
        let doc = lockwell_core::cxf::export(v);
        (Zeroizing::new(serde_json::to_vec_pretty(&doc).unwrap_or_default()), v.active_items().count())
    })?;
    store::write_atomic(Path::new(&path), &json).map_err(|e| format!("Couldn't write the file: {e}"))?;
    Ok(n)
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
    let mut s = state.settings();
    // Windows decides (the person may have turned it off in Task Manager).
    if !state.demo {
        s.start_with_windows = crate::startup::is_enabled();
    }
    Ok(s)
}

#[tauri::command]
pub async fn set_settings(app: AppHandle, state: State<'_, AppState>, settings: Settings) -> Res<Settings> {
    let mut s = settings.sanitized();
    // Paired browsers are only changed by pairing and revoking, the vault folder by moving the vault.
    s.paired_browsers = state.settings().paired_browsers;
    s.vault_folder = state.settings().vault_folder;
    if !state.demo {
        s.save(&state.dir).map_err(|e| format!("Couldn't save settings: {e}"))?;
    }
    if !s.site_icons {
        *state.icons.lock().unwrap_or_else(|p| p.into_inner()) = None;
        crate::icons::delete(&state.dir);
    }
    if s.quick_access != state.settings().quick_access && !state.demo {
        if let Err(e) = crate::quick::set_enabled(&app, s.quick_access) {
            s.quick_access = false;
            let _ = s.save(&state.dir);
            *state.settings.lock().unwrap_or_else(|p| p.into_inner()) = s;
            return Err(e);
        }
    }
    if s.hide_from_capture != state.settings().hide_from_capture {
        crate::apply_capture_protection(&app, s.hide_from_capture && !state.demo);
    }
    if !state.demo && s.start_with_windows != crate::startup::is_enabled() {
        match crate::startup::set(s.start_with_windows) {
            Ok(on) => s.start_with_windows = on,
            Err(e) => {
                s.start_with_windows = crate::startup::is_enabled();
                let _ = s.save(&state.dir);
                *state.settings.lock().unwrap_or_else(|p| p.into_inner()) = s;
                return Err(e);
            }
        }
        let _ = s.save(&state.dir);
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

/// Browsers installed on this computer, for "Add to browser".
#[tauri::command]
pub async fn browsers_installed() -> Res<Vec<crate::extension::Browser>> {
    Ok(crate::extension::installed())
}

/// Set the extension up for one browser (and let browsers find Lockwell).
#[tauri::command]
pub async fn extension_add(state: State<'_, AppState>, browser: String) -> Res<crate::extension::Setup> {
    if state.demo {
        return Err("Not in sample-data mode.".into());
    }
    browsers::register()?;
    crate::extension::add_to(&browser)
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
            reprompt: false,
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
    fn editing_keeps_files_and_passkeys_and_duplicates_leave_them_out() {
        let mut v = vault();
        let id = v.items[0].id.clone();
        {
            let item = v.item_mut(&id).unwrap();
            item.attachments.push(lockwell_core::vault::Attachment { id: "f1".into(), name: "scan.pdf".into(), size: 3, added: 1 });
            let mut pk = lockwell_core::vault::Passkey::default();
            pk.credential_id = "AAEC".into();
            pk.rp_id = "example.com".into();
            item.passkeys.push(pk);
        }
        let mut inp = input_from(&v, &id, Some("new secret"));
        inp.title = "Renamed".into();
        apply_item_input(&mut v, &mut inp, 300).unwrap();
        let i = v.item(&id).unwrap();
        assert_eq!(i.title, "Renamed");
        assert_eq!(i.attachments.len(), 1, "editing must not drop attached files");
        assert_eq!(i.passkeys.len(), 1, "editing must not drop passkeys");
        let vid = v.vaults[0].id.clone();
        let copy = v.duplicate_item(&id, &vid, 400).unwrap();
        let c = v.item(&copy).unwrap();
        assert!(c.attachments.is_empty() && c.passkeys.is_empty());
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

// ------------------------------------------------------------------ vault location (OneDrive)

#[derive(Serialize)]
pub struct VaultLocation {
    /// The folder the vault file is in.
    folder: String,
    /// This computer's own Lockwell folder (the default).
    default_folder: String,
    custom: bool,
}

#[tauri::command]
pub async fn vault_location(state: State<'_, AppState>) -> Res<VaultLocation> {
    Ok(VaultLocation {
        folder: state.vault_dir().display().to_string(),
        default_folder: state.dir.display().to_string(),
        custom: !state.settings().vault_folder.trim().is_empty(),
    })
}

/// On a new computer: use the vault that is already in `folder` (for example
/// one in OneDrive that was moved there on another computer), instead of
/// creating one. Lockwell then asks for that vault's master password.
#[tauri::command]
pub async fn join_vault_folder(state: State<'_, AppState>, folder: String) -> Res<()> {
    if state.demo {
        return Err("Not in sample-data mode.".into());
    }
    if state.vault_file().exists() {
        return Err("This computer already has a vault. Use Settings → Vault location & sync instead.".into());
    }
    let dir = PathBuf::from(folder.trim());
    if !dir.is_absolute() || !dir.is_dir() {
        return Err("Choose an existing folder.".into());
    }
    let file = store::vault_path(&dir);
    let bytes = std::fs::read(&file).map_err(|_| {
        format!("There's no Lockwell vault ({}) in that folder. Choose the folder that holds it, for example OneDrive\\Lockwell.", store::VAULT_FILE)
    })?;
    lockwell_core::vault::parse_file(&bytes)
        .map_err(|e| format!("The file {} in that folder isn't a vault Lockwell can read ({e}).", store::VAULT_FILE))?;
    let mut s = state.settings();
    s.vault_folder = if same_dir(&dir, &state.dir) { String::new() } else { dir.display().to_string() };
    state.replace_settings(s, true);
    Ok(())
}

#[derive(Serialize)]
pub struct EmergencyKit {
    vault_id: String,
    folder: String,
    custom_folder: bool,
    created: u64,
    computer: String,
}

/// What goes on the printable Emergency Kit. Nothing secret: the person writes
/// the master password on the paper by hand, if they want to.
#[tauri::command]
pub async fn emergency_kit(state: State<'_, AppState>) -> Res<EmergencyKit> {
    let (vault_id, created) = state.with_vault_ro(|v| (v.header().vault_uuid.clone(), v.header().created))?;
    Ok(EmergencyKit {
        vault_id,
        folder: state.vault_dir().display().to_string(),
        custom_folder: !state.settings().vault_folder.trim().is_empty(),
        created,
        computer: std::env::var("COMPUTERNAME").unwrap_or_default(),
    })
}

#[derive(Serialize)]
pub struct MoveResult {
    /// Lockwell switched to a different vault that was already in the folder
    /// and locked itself: unlock with that vault's master password.
    switched: bool,
}

/// Move the vault file to `folder` (or back to this computer's Lockwell folder
/// when `None`). If the folder already holds this same vault (it was moved
/// there on another computer), the two are merged. If it holds a different
/// vault, Lockwell refuses unless `use_existing`, in which case it switches to
/// that vault and locks; this computer's vault is left where it was.
/// What moving the vault did (before anything that needs the window).
#[derive(Debug, PartialEq, Eq)]
pub enum Moved {
    /// Nothing to do: the vault is already there.
    Same,
    /// The vault was written to the folder.
    Moved,
    /// The folder already had this vault (moved there on another computer): merged.
    Merged,
    /// The folder has a different vault; with `use_existing` the setting now points at it.
    Other { switched: bool },
}

pub fn relocate_vault(state: &AppState, folder: Option<&str>, use_existing: bool) -> Res<Moved> {
    let target_dir = match folder.map(str::trim).filter(|f| !f.is_empty()) {
        Some(f) => {
            let p = PathBuf::from(f);
            if !p.is_absolute() || !p.is_dir() {
                return Err("Choose an existing folder.".into());
            }
            p
        }
        None => state.dir.clone(),
    };
    if same_dir(&target_dir, &state.vault_dir()) {
        return Ok(Moved::Same);
    }
    let target = store::vault_path(&target_dir);
    let setting = if same_dir(&target_dir, &state.dir) { String::new() } else { target_dir.display().to_string() };
    let set_folder = |value: String| {
        let mut s = state.settings();
        s.vault_folder = value;
        state.replace_settings(s, true);
    };
    let current = state.vault_file();

    if target.exists() {
        let bytes = std::fs::read(&target).map_err(|e| format!("Couldn't read the vault in that folder: {e}"))?;
        lockwell_core::vault::parse_file(&bytes)
            .map_err(|e| format!("There's a file named {} in that folder, but it isn't a vault Lockwell can read ({e}).", store::VAULT_FILE))?;
        if state.with_vault_ro(|v| v.same_vault_as(&bytes)).unwrap_or(false) {
            crate::attachments::copy_folder(&state.vault_dir(), &target_dir).map_err(|e| format!("Couldn't copy the attachments: {e}"))?;
            state.with_vault(false, |v| v.sync_from(&bytes, None).map(|_| ()).map_err(err))?;
            set_folder(setting);
            *state.disk_stamp.lock().unwrap_or_else(|p| p.into_inner()) = store::stamp(&target);
            state.with_vault(true, |_| Ok(()))?;
            retire(&current);
            return Ok(Moved::Merged);
        }
        if use_existing {
            set_folder(setting);
        }
        return Ok(Moved::Other { switched: use_existing });
    }

    // Nothing there yet: write the vault, check it reads back, then switch.
    crate::attachments::copy_folder(&state.vault_dir(), &target_dir).map_err(|e| format!("Couldn't copy the attachments: {e}"))?;
    let bytes = state.with_vault(false, |v| v.to_bytes().map_err(err))?;
    store::write_atomic(&target, &bytes).map_err(|e| format!("Couldn't write the vault to that folder: {e}"))?;
    let back = std::fs::read(&target).map_err(|e| format!("Couldn't read the moved vault back: {e}"))?;
    if back != bytes {
        let _ = std::fs::remove_file(&target);
        return Err("The moved vault didn't read back correctly, so Lockwell kept it where it was.".into());
    }
    set_folder(setting);
    *state.disk_stamp.lock().unwrap_or_else(|p| p.into_inner()) = store::stamp(&target);
    state.with_vault_ro(|v| *state.sync_base.lock().unwrap_or_else(|p| p.into_inner()) = Some(v.sync_base()))?;
    retire(&current);
    Ok(Moved::Moved)
}

/// Move the vault file to `folder` (or back to this computer's Lockwell folder
/// when `None`). If the folder already holds this same vault (it was moved
/// there on another computer), the two are merged. If it holds a different
/// vault, Lockwell refuses unless `use_existing`, in which case it switches to
/// that vault and locks; this computer's vault is left where it was.
#[tauri::command]
pub async fn move_vault(app: AppHandle, state: State<'_, AppState>, folder: Option<String>, use_existing: bool) -> Res<MoveResult> {
    if state.demo {
        return Err("Not in sample-data mode.".into());
    }
    if !use_existing && !state.is_unlocked() {
        return Err(VaultError::Locked.to_string());
    }
    match relocate_vault(&state, folder.as_deref(), use_existing)? {
        Moved::Same | Moved::Moved => Ok(MoveResult { switched: false }),
        Moved::Merged => {
            let _ = app.emit("vault-changed", "sync");
            Ok(MoveResult { switched: false })
        }
        Moved::Other { switched: false } => Err("EXISTS".into()),
        Moved::Other { switched: true } => {
            // A different vault: lock, and forget Windows Hello (it opens this computer's vault).
            lock_and_notify(&app, "switched");
            if let Some(q) = QuickUnlock::load(&state.dir) {
                let name = q.credential.clone();
                let _ = tauri::async_runtime::spawn_blocking(move || hello::delete(&name)).await;
            }
            QuickUnlock::remove(&state.dir);
            Ok(MoveResult { switched: true })
        }
    }
}

pub fn same_dir(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => a == b,
    }
}

/// Keep the vault's old file, renamed so it is no longer used (a safety copy).
fn retire(old: &Path) {
    if old.exists() {
        let to = old.with_file_name(format!("{}.moved-{}", store::VAULT_FILE, now()));
        let _ = std::fs::rename(old, to);
    }
}

/// Go back to this computer's own Lockwell folder without touching any file
/// (for when the chosen vault folder is gone).
#[tauri::command]
pub async fn reset_vault_location(state: State<'_, AppState>) -> Res<()> {
    if state.is_unlocked() {
        return Err("Lock Lockwell first.".into());
    }
    let mut s = state.settings();
    s.vault_folder = String::new();
    state.replace_settings(s, true);
    Ok(())
}

#[cfg(test)]
mod sync_tests {
    use super::*;
    use lockwell_core::vault::{template, Item};

    const PW: &[u8] = b"sync test password";

    fn add(v: &mut Vault, title: &str) {
        let mut item = Item::default();
        item.vault_id = v.vaults[0].id.clone();
        item.title = title.into();
        item.fields = template(ItemKind::Login);
        v.add_item(item);
    }

    fn titles(st: &AppState) -> Vec<String> {
        let mut t = st.with_vault_ro(|v| v.items.iter().map(|i| i.title.clone()).collect::<Vec<_>>()).unwrap();
        t.sort();
        t
    }

    fn temp_dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("lockwell-{name}-{}", new_id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Two computers sharing a vault folder: changes on one appear on the other, and
    /// a save on one never drops what the other wrote meanwhile.
    #[test]
    fn two_computers_share_a_folder() {
        let shared = temp_dir("shared");
        let pc1 = AppState::new(temp_dir("pc1"), false);
        let pc2 = AppState::new(temp_dir("pc2"), false);
        for pc in [&pc1, &pc2] {
            let mut s = pc.settings();
            s.vault_folder = shared.display().to_string();
            pc.replace_settings(s, false);
        }
        // PC 1 creates the vault in the shared folder.
        let mut v = Vault::create(PW, KdfParams::MIN, &["Personal"]).unwrap();
        add(&mut v, "Mail");
        pc1.persist(&mut v).unwrap();
        pc1.set_unlocked(v);
        // PC 2 opens it.
        let bytes = std::fs::read(pc2.vault_file()).unwrap();
        pc2.set_unlocked(Vault::open(&bytes, PW).unwrap());
        assert_eq!(titles(&pc2), ["Mail"]);
        // Both add an item; PC 2 saves after PC 1 without having synced.
        std::thread::sleep(std::time::Duration::from_millis(20));
        pc1.with_vault(true, |v| {
            add(v, "Bank");
            Ok(())
        })
        .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        pc2.with_vault(true, |v| {
            add(v, "Shop");
            Ok(())
        })
        .unwrap();
        assert_eq!(titles(&pc2), ["Bank", "Mail", "Shop"], "PC 2's save merged PC 1's item first");
        // PC 1 picks up PC 2's change in its background check.
        assert_eq!(pc1.sync_now(), SyncOutcome::Changed);
        assert_eq!(titles(&pc1), ["Bank", "Mail", "Shop"]);
        assert_eq!(pc1.sync_now(), SyncOutcome::Nothing);
        // A conflict copy from the sync service is merged and set aside.
        let mut copy = Vault::open(&std::fs::read(pc1.vault_file()).unwrap(), PW).unwrap();
        add(&mut copy, "From the conflict copy");
        std::fs::write(shared.join("vault-LAPTOP.lockwell"), copy.to_bytes().unwrap()).unwrap();
        assert_eq!(pc1.sync_now(), SyncOutcome::Changed);
        assert!(titles(&pc1).contains(&"From the conflict copy".to_string()));
        assert!(!shared.join("vault-LAPTOP.lockwell").exists());
        assert!(shared.join("vault-LAPTOP.lockwell.merged").exists());
        // The master password changed on PC 2: PC 1 notices and must unlock again.
        // (As change_master_password does: merge first, then change.)
        pc2.with_vault(true, |v| {
            pc2.merge_disk(v)?;
            v.change_password(PW, b"new master password", Some(KdfParams::MIN)).map_err(err)
        })
        .unwrap();
        assert_eq!(pc1.sync_now(), SyncOutcome::KeyChanged);
        let saved = pc1.with_vault(true, |v| {
            add(v, "Never saved");
            Ok(())
        });
        assert!(saved.is_err(), "PC 1 can't overwrite the vault with the old key");
        for d in [&shared, &pc1.dir, &pc2.dir] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    /// Someone puts an older copy of the vault back in the shared folder: the
    /// computer that has seen the newer one notices, keeps the newer data and
    /// saves it again, whether it is unlocked at the time or unlocks later.
    #[test]
    fn an_older_copy_in_the_folder_is_noticed() {
        let shared = temp_dir("shared-rb");
        let pc = AppState::new(temp_dir("pc-rb"), false);
        let mut s = pc.settings();
        s.vault_folder = shared.display().to_string();
        pc.replace_settings(s, false);
        let mut v = Vault::create(PW, KdfParams::MIN, &["Personal"]).unwrap();
        add(&mut v, "Mail");
        pc.persist(&mut v).unwrap();
        pc.set_unlocked(v);
        let old = std::fs::read(pc.vault_file()).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        pc.with_vault(true, |v| {
            add(v, "Bank");
            Ok(())
        })
        .unwrap();

        // While unlocked.
        std::fs::write(pc.vault_file(), &old).unwrap();
        assert_eq!(pc.sync_now(), SyncOutcome::RolledBack);
        assert_eq!(titles(&pc), ["Bank", "Mail"]);
        let on_disk = Vault::open(&std::fs::read(pc.vault_file()).unwrap(), PW).unwrap();
        assert_eq!(on_disk.items.len(), 2, "the newer data was written back");
        assert_eq!(pc.sync_now(), SyncOutcome::Nothing);

        // While locked: repaired at unlock from the copy kept on this computer.
        pc.lock_now();
        std::fs::write(pc.vault_file(), &old).unwrap();
        let bytes = std::fs::read(pc.vault_file()).unwrap();
        let mut v = Vault::open(&bytes, PW).unwrap();
        assert_eq!(v.items.len(), 1);
        let (notice, save) = pc.check_rollback(&mut v, &bytes);
        assert_eq!(notice.as_deref(), Some(ROLLED_BACK));
        assert!(save);
        assert_eq!(v.items.len(), 2);

        // Without that copy, the person is warned once and can carry on.
        let _ = std::fs::remove_file(pc.dir.join("latest-copy.lockwell"));
        let mut v = Vault::open(&bytes, PW).unwrap();
        let (notice, save) = pc.check_rollback(&mut v, &bytes);
        assert!(notice.unwrap().contains("older than one this computer has already opened"));
        assert!(save);
        pc.set_unlocked(v);
        pc.with_vault(true, |_| Ok(())).unwrap();
        pc.lock_now();
        let bytes = std::fs::read(pc.vault_file()).unwrap();
        let mut v = Vault::open(&bytes, PW).unwrap();
        assert_eq!(pc.check_rollback(&mut v, &bytes), (None, false));
        for d in [&shared, &pc.dir] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    #[test]
    fn moving_the_vault_to_a_folder_and_back() {
        let pc = AppState::new(temp_dir("pc"), false);
        let onedrive = temp_dir("onedrive");
        let mut v = Vault::create(PW, KdfParams::MIN, &["Personal"]).unwrap();
        add(&mut v, "Mail");
        pc.persist(&mut v).unwrap();
        pc.set_unlocked(v);
        assert_eq!(relocate_vault(&pc, Some("relative\\path"), false), Err("Choose an existing folder.".into()));
        assert_eq!(relocate_vault(&pc, Some(&onedrive.display().to_string()), false).unwrap(), Moved::Moved);
        assert_eq!(pc.vault_file(), onedrive.join(store::VAULT_FILE));
        assert!(!pc.dir.join(store::VAULT_FILE).exists(), "the old file was set aside");
        pc.with_vault(true, |v| {
            add(v, "Bank");
            Ok(())
        })
        .unwrap();
        assert!(Vault::open(&std::fs::read(onedrive.join(store::VAULT_FILE)).unwrap(), PW).unwrap().items.len() == 2);
        assert_eq!(relocate_vault(&pc, Some(&onedrive.display().to_string()), false).unwrap(), Moved::Same);

        // A second computer whose own vault is different finds this one in the folder.
        let pc2 = AppState::new(temp_dir("pc2"), false);
        let mut own = Vault::create(PW, KdfParams::MIN, &["Personal"]).unwrap();
        pc2.persist(&mut own).unwrap();
        pc2.set_unlocked(own);
        assert_eq!(relocate_vault(&pc2, Some(&onedrive.display().to_string()), false).unwrap(), Moved::Other { switched: false });
        assert!(pc2.settings().vault_folder.is_empty());
        assert_eq!(relocate_vault(&pc2, Some(&onedrive.display().to_string()), true).unwrap(), Moved::Other { switched: true });
        assert_eq!(pc2.vault_file(), onedrive.join(store::VAULT_FILE));
        assert!(pc2.dir.join(store::VAULT_FILE).exists(), "pc2's own vault is left alone");

        // Back to the computer's own folder.
        assert_eq!(relocate_vault(&pc, None, false).unwrap(), Moved::Moved);
        assert!(pc.settings().vault_folder.is_empty());
        assert_eq!(Vault::open(&std::fs::read(pc.dir.join(store::VAULT_FILE)).unwrap(), PW).unwrap().items.len(), 2);
        for d in [&onedrive, &pc.dir, &pc2.dir] {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}
