//! The phone's vault: where its files live, unlocking, locking and saving.
//!
//! Everything lives in the app's private folder (`<files>/lockwell`), which
//! other apps can't read:
//!
//! vault.lockwell        the encrypted vault (this phone's current copy)
//! synced.lockwell       the copy last downloaded from or uploaded to OneDrive
//!                       (the base for a three-way merge; encrypted too)
//! backups/vault.N       the last 3 versions (1 = newest)
//! revisions.json        the highest revision seen per vault (rollback check)
//! quick-unlock.json     the vault key wrapped by a key that only the
//!                       fingerprint (Android Keystore) can release
//! settings.json         non-secret preferences and the OneDrive file chosen
//! onedrive.bin          the OneDrive sign-in, encrypted with the vault key
//!
//! The same state is used by the app window and by autofill (see jni.rs), so
//! unlocking in one unlocks the other.

use lockwell_core::vault::{model::now, Item, KdfParams, Vault, VaultError};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub type Res<T> = Result<T, String>;

pub fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

pub const VAULT_FILE: &str = "vault.lockwell";
pub const SYNCED_FILE: &str = "synced.lockwell";
const BACKUPS_KEPT: usize = 3;
const QUICK_FILE: &str = "quick-unlock.json";
const SETTINGS_FILE: &str = "settings.json";
const REVISIONS_FILE: &str = "revisions.json";

/// The OneDrive file this phone keeps in step with.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OneDriveLink {
    pub drive_id: String,
    pub item_id: String,
    pub name: String,
    /// Folder shown to the person ("/Lockwell").
    pub folder: String,
    /// Who is signed in (shown in Settings).
    pub account: String,
    /// The version of the file this phone last downloaded or uploaded.
    pub etag: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Lock after this many minutes in the background (0 = right away).
    pub auto_lock_minutes: u32,
    pub onedrive: Option<OneDriveLink>,
    /// Changes saved on this phone that OneDrive doesn't have yet.
    pub pending_upload: bool,
    /// Last time the vault was in step with OneDrive (seconds).
    pub last_sync: u64,
    /// Look for a new version on GitHub (once a day, while the app is open).
    pub auto_update: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { auto_lock_minutes: 5, onedrive: None, pending_upload: false, last_sync: 0, auto_update: true }
    }
}

/// Stored for fingerprint unlock. `sealed` and `iv` are opened by the Android
/// Keystore (after the fingerprint), giving the key that unwraps `wrapped`.
#[derive(Clone, Serialize, Deserialize)]
pub struct QuickUnlock {
    pub wrapped: String,
    pub sealed: String,
    pub iv: String,
}

pub struct Core {
    pub dir: PathBuf,
    vault: Mutex<Option<Vault>>,
    /// When the app went to the background (None while it's in front).
    hidden_since: Mutex<Option<Instant>>,
    settings: Mutex<Settings>,
    /// Only one sync at a time.
    pub sync_lock: Mutex<()>,
    pub onedrive: crate::onedrive::Session,
    /// "Ask again" items confirmed (fingerprint or master password), and when;
    /// unlocking counts as confirming everything. Locking forgets them.
    confirmed: Mutex<HashMap<String, Instant>>,
    unlocked_at: Mutex<Option<Instant>>,
}

/// What a command answers when an "ask again" item needs confirming first.
pub const REPROMPT: &str = "lockwell:reprompt";
/// How long one confirmation (or unlocking) lasts.
pub const REPROMPT_GRACE: std::time::Duration = std::time::Duration::from_secs(60);

static CORE: OnceLock<Core> = OnceLock::new();

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Set up the shared state with the app's private folder (first caller wins).
pub fn init(files_dir: &Path) -> &'static Core {
    CORE.get_or_init(|| Core::new(files_dir))
}

pub fn get() -> Res<&'static Core> {
    CORE.get().ok_or_else(|| "Lockwell is still starting.".to_string())
}

/// Write `bytes` to `path` atomically (temporary file, flush, rename).
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".{}.tmp", path.file_name().and_then(|n| n.to_str()).unwrap_or("file")));
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

impl Core {
    /// The state for `<files_dir>/lockwell` (the app uses the one from [`init`]).
    pub fn new(files_dir: &Path) -> Core {
        let dir = files_dir.join("lockwell");
        let _ = fs::create_dir_all(&dir);
        let settings = fs::read(dir.join(SETTINGS_FILE)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        Core {
            dir,
            vault: Mutex::new(None),
            hidden_since: Mutex::new(None),
            settings: Mutex::new(settings),
            sync_lock: Mutex::new(()),
            onedrive: crate::onedrive::Session::default(),
            confirmed: Mutex::new(HashMap::new()),
            unlocked_at: Mutex::new(None),
        }
    }

    pub fn vault_path(&self) -> PathBuf {
        self.dir.join(VAULT_FILE)
    }

    pub fn synced_path(&self) -> PathBuf {
        self.dir.join(SYNCED_FILE)
    }

    pub fn has_vault(&self) -> bool {
        self.vault_path().exists()
    }

    pub fn settings(&self) -> Settings {
        lock(&self.settings).clone()
    }

    pub fn update_settings(&self, f: impl FnOnce(&mut Settings)) -> Res<Settings> {
        let mut s = lock(&self.settings);
        f(&mut s);
        let json = serde_json::to_vec_pretty(&*s).map_err(err)?;
        write_atomic(&self.dir.join(SETTINGS_FILE), &json).map_err(err)?;
        Ok(s.clone())
    }

    // ------------------------------------------------------------ lock state

    /// Lock if the app was in the background longer than the person allows.
    fn expire(&self) {
        let limit = Duration::from_secs(u64::from(self.settings().auto_lock_minutes) * 60);
        let hidden = *lock(&self.hidden_since);
        if hidden.is_some_and(|t| t.elapsed() >= limit) {
            self.lock_now();
        }
    }

    pub fn is_unlocked(&self) -> bool {
        self.expire();
        lock(&self.vault).is_some()
    }

    pub fn lock_now(&self) {
        *lock(&self.vault) = None; // every key and item wipes itself on drop
        lock(&self.confirmed).clear();
        *lock(&self.unlocked_at) = None;
        self.onedrive.forget_tokens();
    }

    pub fn app_hidden(&self) {
        let minutes = self.settings().auto_lock_minutes;
        *lock(&self.hidden_since) = Some(Instant::now());
        if minutes == 0 {
            self.lock_now();
        }
    }

    /// The app is in front again. Returns whether it is still unlocked.
    pub fn app_visible(&self) -> bool {
        self.expire();
        *lock(&self.hidden_since) = None;
        lock(&self.vault).is_some()
    }

    /// Run `f` with the unlocked vault (read only).
    pub fn read<T>(&self, f: impl FnOnce(&Vault) -> Res<T>) -> Res<T> {
        self.expire();
        let g = lock(&self.vault);
        let v = g.as_ref().ok_or_else(|| "Lockwell is locked.".to_string())?;
        f(v)
    }

    /// Run `f` with the unlocked vault and save it afterwards (when `f` succeeds).
    pub fn change<T>(&self, f: impl FnOnce(&mut Vault) -> Res<T>) -> Res<T> {
        self.expire();
        let mut g = lock(&self.vault);
        let v = g.as_mut().ok_or_else(|| "Lockwell is locked.".to_string())?;
        let out = f(v)?;
        self.save(v)?;
        Ok(out)
    }

    /// Like [`Core::change`] without saving (for sync, which saves itself).
    pub fn with_vault_mut<T>(&self, f: impl FnOnce(&mut Vault) -> Res<T>) -> Res<T> {
        let mut g = lock(&self.vault);
        let v = g.as_mut().ok_or_else(|| "Lockwell is locked.".to_string())?;
        f(v)
    }

    // ------------------------------------------------------------ files

    fn backup_path(&self, n: usize) -> PathBuf {
        self.dir.join("backups").join(format!("{VAULT_FILE}.{n}"))
    }

    /// Encrypt and write the vault, keeping the previous versions as backups.
    pub fn save(&self, v: &mut Vault) -> Res<()> {
        let bytes = v.to_bytes().map_err(err)?;
        self.write_vault_file(&bytes)?;
        if self.settings().onedrive.is_some() {
            self.update_settings(|s| s.pending_upload = true)?;
        }
        Ok(())
    }

    /// Write vault bytes as this phone's copy (with backups).
    pub fn write_vault_file(&self, bytes: &[u8]) -> Res<()> {
        let path = self.vault_path();
        if path.exists() {
            let _ = fs::create_dir_all(self.dir.join("backups"));
            let _ = fs::remove_file(self.backup_path(BACKUPS_KEPT));
            for n in (1..BACKUPS_KEPT).rev() {
                let from = self.backup_path(n);
                if from.exists() {
                    let _ = fs::rename(&from, self.backup_path(n + 1));
                }
            }
            let _ = fs::copy(&path, self.backup_path(1));
        }
        write_atomic(&path, bytes).map_err(|e| format!("Couldn't save the vault: {e}"))
    }

    // ------------------------------------------------------------ rollback floor
    // The highest revision exchanged with OneDrive (see sync.rs), per vault.

    fn revisions(&self) -> BTreeMap<String, u64> {
        fs::read(self.dir.join(REVISIONS_FILE)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    /// The highest revision of this vault seen on this phone.
    pub fn floor(&self, vault_uuid: &str) -> u64 {
        self.revisions().get(vault_uuid).copied().unwrap_or(0)
    }

    pub fn saw(&self, vault_uuid: &str, revision: u64) {
        let mut all = self.revisions();
        let e = all.entry(vault_uuid.to_string()).or_insert(0);
        if revision > *e {
            *e = revision;
            if let Ok(json) = serde_json::to_vec_pretty(&all) {
                let _ = write_atomic(&self.dir.join(REVISIONS_FILE), &json);
            }
        }
    }

    // ------------------------------------------------------------ create / unlock

    pub fn create(&self, password: &str, params: KdfParams) -> Res<()> {
        if self.has_vault() {
            return Err("There's already a vault on this phone.".into());
        }
        let mut v = Vault::create(password.as_bytes(), params, &["Personal"]).map_err(err)?;
        self.save(&mut v)?;
        self.opened(v);
        Ok(())
    }

    fn opened(&self, v: Vault) {
        // Take back anything deleted more than 30 days ago (as on the computer).
        let mut v = v;
        let _ = v.purge_expired_trash(now());
        *lock(&self.vault) = Some(v);
        *lock(&self.hidden_since) = None;
        *lock(&self.unlocked_at) = Some(Instant::now());
    }

    // ------------------------------------------------------------ ask again

    /// Ok when `item` doesn't ask again, or the person confirmed it (or
    /// unlocked) within the last minute.
    pub fn check_reprompt(&self, item: &Item) -> Res<()> {
        if !item.reprompt || lock(&self.unlocked_at).is_some_and(|t| t.elapsed() < REPROMPT_GRACE) {
            return Ok(());
        }
        match lock(&self.confirmed).get(&item.id) {
            Some(t) if t.elapsed() < REPROMPT_GRACE => Ok(()),
            _ => Err(REPROMPT.into()),
        }
    }

    fn mark_confirmed(&self, id: &str) {
        let mut c = lock(&self.confirmed);
        c.retain(|_, t| t.elapsed() < REPROMPT_GRACE);
        c.insert(id.to_string(), Instant::now());
    }

    /// Confirm an "ask again" item with the master password.
    pub fn confirm_with_password(&self, id: &str, password: &str) -> Res<()> {
        let ok = self.read(|v| {
            v.item(id).map_err(err)?;
            Ok(v.verify_password(password.as_bytes()).is_ok())
        })?;
        if !ok {
            return Err("That master password isn't right.".into());
        }
        self.mark_confirmed(id);
        Ok(())
    }

    /// Confirm an "ask again" item with the key the fingerprint released.
    pub fn confirm_with_key(&self, id: &str, kek: &[u8; 32]) -> Res<()> {
        self.read(|v| v.item(id).map(|_| ()).map_err(err))?;
        let q = self.quick_unlock().ok_or("Fingerprint unlock isn't set up.")?;
        let bytes = Zeroizing::new(fs::read(self.vault_path()).map_err(err)?);
        Vault::open_with_unlock_key(&bytes, kek, &q.wrapped).map_err(|_| "The fingerprint didn't confirm it. Use your master password.".to_string())?;
        self.mark_confirmed(id);
        Ok(())
    }

    pub fn unlock_with_password(&self, password: &str) -> Res<()> {
        let bytes = Zeroizing::new(fs::read(self.vault_path()).map_err(|_| "There's no vault on this phone yet.".to_string())?);
        let v = Vault::open(&bytes, password.as_bytes()).map_err(|e| match e {
            VaultError::WrongPasswordOrTamperedHeader => "That master password isn't right.".to_string(),
            other => other.to_string(),
        })?;
        self.opened(v);
        crate::onedrive::after_unlock(self);
        Ok(())
    }

    pub fn unlock_with_key(&self, kek: &[u8; 32]) -> Res<()> {
        let q = self.quick_unlock().ok_or("Fingerprint unlock isn't set up.")?;
        let bytes = Zeroizing::new(fs::read(self.vault_path()).map_err(err)?);
        let v = Vault::open_with_unlock_key(&bytes, kek, &q.wrapped).map_err(|e| {
            // The master password was changed on another device: start over.
            self.forget_quick_unlock();
            e.to_string()
        })?;
        self.opened(v);
        crate::onedrive::after_unlock(self);
        Ok(())
    }

    // ------------------------------------------------------------ fingerprint

    pub fn quick_unlock(&self) -> Option<QuickUnlock> {
        fs::read(self.dir.join(QUICK_FILE)).ok().and_then(|b| serde_json::from_slice(&b).ok())
    }

    pub fn store_quick_unlock(&self, q: &QuickUnlock) -> Res<()> {
        let json = serde_json::to_vec(q).map_err(err)?;
        write_atomic(&self.dir.join(QUICK_FILE), &json).map_err(err)
    }

    pub fn forget_quick_unlock(&self) {
        let _ = fs::remove_file(self.dir.join(QUICK_FILE));
    }

    /// Replace this phone's vault with another file (from OneDrive). Locks.
    pub fn replace_vault(&self, bytes: &[u8]) -> Res<()> {
        self.lock_now();
        self.forget_quick_unlock();
        self.write_vault_file(bytes)
    }
}

#[cfg(test)]
pub fn test_core() -> &'static Core {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    let d = DIR.get_or_init(|| {
        let d = std::env::temp_dir().join(format!("lockwell-mobile-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    });
    init(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ask_again_needs_a_fresh_confirmation() {
        let dir = std::env::temp_dir().join(format!("lockwell-reprompt-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let core = Core::new(&dir);
        core.create("test password only 1", KdfParams::MIN).unwrap();
        if !core.is_unlocked() {
            core.unlock_with_password("test password only 1").unwrap();
        }
        let id = core
            .change(|v| {
                let mut i = Item::default();
                i.vault_id = v.vaults[0].id.clone();
                i.title = "Bank".into();
                i.reprompt = true;
                Ok(v.add_item(i))
            })
            .unwrap();
        let item = || core.read(|v| Ok(v.item(&id).unwrap().clone())).unwrap();
        // Unlocking a moment ago counts as confirming.
        assert!(core.check_reprompt(&item()).is_ok());
        *lock(&core.unlocked_at) = None;
        assert_eq!(core.check_reprompt(&item()).unwrap_err(), REPROMPT);
        assert!(core.confirm_with_password(&id, "wrong").is_err());
        core.confirm_with_password(&id, "test password only 1").unwrap();
        assert!(core.check_reprompt(&item()).is_ok());
        // Locking forgets it.
        core.lock_now();
        core.unlock_with_password("test password only 1").unwrap();
        *lock(&core.unlocked_at) = None;
        assert!(core.check_reprompt(&item()).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
