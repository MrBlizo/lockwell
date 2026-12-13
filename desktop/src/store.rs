//! Where Lockwell keeps its files, and how it writes them safely.
//!
//! %APPDATA%\Lockwell\vault.lockwell      the encrypted vault
//! %APPDATA%\Lockwell\backups\vault.N     the last 5 encrypted versions (1 = newest)
//! %APPDATA%\Lockwell\settings.json       non-secret preferences, paired browsers (key hashes only)
//! %APPDATA%\Lockwell\quick-unlock.json   the vault key wrapped by Windows Hello (when turned on)
//!
//! Only already-encrypted bytes are ever written here.

use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const VAULT_FILE: &str = "vault.lockwell";
pub const BACKUPS_KEPT: usize = 5;
pub const QUICK_UNLOCK_FILE: &str = "quick-unlock.json";

pub fn default_dir() -> PathBuf {
    // For testing with throw-away data: LOCKWELL_DATA_DIR=C:\some\test\folder
    if let Some(dir) = std::env::var_os("LOCKWELL_DATA_DIR").filter(|d| !d.is_empty()) {
        return PathBuf::from(dir);
    }
    let base = std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    let classic = base.join("Lockwell");
    // The Store version: a folder Windows doesn't delete with the app (see packaged.rs).
    if crate::packaged::is_packaged() {
        let dir = crate::packaged::outside_dir();
        static ADOPTED: std::sync::Once = std::sync::Once::new();
        ADOPTED.call_once(|| {
            let _ = crate::packaged::adopt_old_data(&classic, &dir);
        });
        return dir;
    }
    classic
}

pub fn vault_path(dir: &Path) -> PathBuf {
    dir.join(VAULT_FILE)
}

fn backup_path(dir: &Path, n: usize) -> PathBuf {
    dir.join("backups").join(format!("{VAULT_FILE}.{n}"))
}

/// Write `bytes` to `path` atomically: write a temporary file next to it,
/// flush it to disk, then rename it over the old file.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(
        ".{}.{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
        std::process::id()
    ));
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// Save a new version of the vault, keeping the previous five as backups.
/// Write the vault to `path`, first keeping the previous version as automatic
/// backup 1 (of [`BACKUPS_KEPT`]) in `dir` (this computer's Lockwell folder,
/// also when the vault itself lives in a synced folder).
pub fn save_vault(path: &Path, dir: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if path.exists() {
        fs::create_dir_all(dir.join("backups"))?;
        let _ = fs::remove_file(backup_path(dir, BACKUPS_KEPT));
        for n in (1..BACKUPS_KEPT).rev() {
            let from = backup_path(dir, n);
            if from.exists() {
                fs::rename(&from, backup_path(dir, n + 1))?;
            }
        }
        fs::copy(path, backup_path(dir, 1))?;
    }
    write_atomic(path, bytes)
}

/// Size and modification time of a file, to notice when something else changed it.
pub fn stamp(path: &Path) -> Option<(u64, u128)> {
    let m = fs::metadata(path).ok()?;
    let t = m.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok()?.as_nanos();
    Some((m.len(), t))
}

/// Delete every automatic backup. Used after a master-password change: the
/// backups are still locked with the old password, which may be the reason
/// for the change.
pub fn clear_backups(dir: &Path) -> std::io::Result<()> {
    for p in list_backups(dir) {
        overwrite_and_remove(&p)?;
    }
    Ok(())
}

/// Overwrite a file with zeros before deleting it (best effort on SSDs, where
/// the old blocks may survive; the contents are encrypted either way).
fn overwrite_and_remove(path: &Path) -> std::io::Result<()> {
    if let Ok(meta) = fs::metadata(path) {
        if let Ok(mut f) = fs::OpenOptions::new().write(true).open(path) {
            let _ = f.write_all(&vec![0u8; meta.len() as usize]);
            let _ = f.sync_all();
        }
    }
    fs::remove_file(path)
}

pub fn list_backups(dir: &Path) -> Vec<PathBuf> {
    (1..=BACKUPS_KEPT).map(|n| backup_path(dir, n)).filter(|p| p.exists()).collect()
}

/// A browser the person approved for the extension. Only the hash of its key is kept.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairedBrowser {
    pub name: String,
    /// SHA-256 of the pairing key, hex.
    pub key_hash: String,
    pub added: u64,
    #[serde(default)]
    pub last_used: u64,
}

/// How the generator was last set up.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct GeneratorPrefs {
    /// "random", "passphrase" or "pin".
    pub mode: String,
    pub password: lockwell_core::generator::PasswordOptions,
    pub passphrase: lockwell_core::generator::PassphraseOptions,
    pub pin_length: usize,
}

impl Default for GeneratorPrefs {
    fn default() -> Self {
        GeneratorPrefs { mode: "random".into(), password: Default::default(), passphrase: Default::default(), pin_length: 6 }
    }
}

impl GeneratorPrefs {
    /// A new secret made the way these settings say (a PIN mode gives a full password:
    /// a sign-up form wants a password, not a PIN).
    pub fn generate(&self, allow_pin: bool) -> zeroize::Zeroizing<String> {
        use lockwell_core::generator;
        match self.mode.as_str() {
            "passphrase" => generator::generate_passphrase(&self.passphrase),
            "pin" if allow_pin => generator::generate_pin(self.pin_length),
            _ => generator::generate_password(&self.password),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// "system", "light" or "dark".
    pub theme: String,
    /// Lock after this many idle minutes (0 = never).
    pub autolock_minutes: u32,
    pub lock_on_system_lock: bool,
    pub lock_on_minimize: bool,
    pub clipboard_clear_seconds: u32,
    /// Let paired browser extensions talk to Lockwell.
    pub browser_integration: bool,
    /// Offer to check passwords against Have I Been Pwned (needs internet, off by default).
    pub breach_check: bool,
    /// Show each website's own icon next to its logins (asks the site for it).
    pub site_icons: bool,
    /// Look for a new version on GitHub when Lockwell starts.
    pub auto_update: bool,
    /// The folder the vault lives in, when not this computer's Lockwell folder
    /// (for example a OneDrive folder, to use the vault on several computers).
    pub vault_folder: String,
    /// Ctrl+Shift+Space opens Quick Access.
    pub quick_access: bool,
    /// Keep Lockwell's windows out of screenshots, screen sharing and recordings.
    pub hide_from_capture: bool,
    /// Start (in the tray) when the person signs in to Windows. Windows itself
    /// holds the truth (see startup.rs); this mirrors it.
    pub start_with_windows: bool,
    /// Closing the window keeps Lockwell running in the tray.
    pub close_to_tray: bool,
    /// The "still running in the tray" notice was shown once.
    pub tray_notice_shown: bool,
    /// Watchtower: check the vault in the background and notify about new
    /// weak, reused or (with `breach_check`) breached passwords.
    pub watchtower: bool,
    /// The generator's last settings (also used for passwords suggested in the browser).
    pub generator: GeneratorPrefs,
    pub paired_browsers: Vec<PairedBrowser>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            theme: "system".into(),
            autolock_minutes: 5,
            lock_on_system_lock: true,
            lock_on_minimize: false,
            clipboard_clear_seconds: 30,
            browser_integration: true,
            breach_check: false,
            site_icons: true,
            auto_update: true,
            generator: GeneratorPrefs::default(),
            hide_from_capture: true,
            start_with_windows: false,
            close_to_tray: true,
            tray_notice_shown: false,
            watchtower: true,
            quick_access: true,
            vault_folder: String::new(),
            paired_browsers: Vec::new(),
        }
    }
}

impl Settings {
    pub fn sanitized(mut self) -> Self {
        if !matches!(self.theme.as_str(), "system" | "light" | "dark") {
            self.theme = "system".into();
        }
        self.autolock_minutes = self.autolock_minutes.min(480);
        self.clipboard_clear_seconds = self.clipboard_clear_seconds.clamp(5, 600);
        self.paired_browsers.retain(|b| b.key_hash.len() == 64 && b.key_hash.bytes().all(|c| c.is_ascii_hexdigit()));
        self
    }

    pub fn load(dir: &Path) -> Settings {
        fs::read(dir.join("settings.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<Settings>(&b).ok())
            .unwrap_or_default()
            .sanitized()
    }

    pub fn save(&self, dir: &Path) -> std::io::Result<()> {
        let json = serde_json::to_vec_pretty(self).unwrap_or_default();
        write_atomic(&dir.join("settings.json"), &json)
    }
}

/// The vault key wrapped for Windows Hello. Nothing in here is secret on its
/// own: the wrapping key only exists while Windows Hello signs the challenge.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QuickUnlock {
    pub version: u32,
    pub vault_uuid: String,
    pub credential: String,
    pub challenge: String,
    pub wrapped: String,
}

impl QuickUnlock {
    pub fn load(dir: &Path) -> Option<QuickUnlock> {
        fs::read(dir.join(QUICK_UNLOCK_FILE)).ok().and_then(|b| serde_json::from_slice(&b).ok())
    }
    pub fn save(&self, dir: &Path) -> std::io::Result<()> {
        write_atomic(&dir.join(QUICK_UNLOCK_FILE), &serde_json::to_vec_pretty(self).unwrap_or_default())
    }
    pub fn remove(dir: &Path) {
        let _ = fs::remove_file(dir.join(QUICK_UNLOCK_FILE));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> PathBuf {
        std::env::temp_dir().join(format!("lockwell-test-{}", lockwell_core::vault::new_id()))
    }

    #[test]
    fn atomic_save_keeps_five_backups() {
        let dir = temp_dir();
        for i in 0..8u8 {
            save_vault(&vault_path(&dir), &dir, &[i; 4]).unwrap();
        }
        assert_eq!(fs::read(vault_path(&dir)).unwrap(), vec![7u8; 4]);
        let backups = list_backups(&dir);
        assert_eq!(backups.len(), 5);
        assert_eq!(fs::read(&backups[0]).unwrap(), vec![6u8; 4]);
        assert_eq!(fs::read(&backups[4]).unwrap(), vec![2u8; 4]);
        // No temporary files are left behind.
        assert!(fs::read_dir(&dir).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().ends_with(".tmp")));
        clear_backups(&dir).unwrap();
        assert!(list_backups(&dir).is_empty());
        assert_eq!(fs::read(vault_path(&dir)).unwrap(), vec![7u8; 4]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn settings_sanitize_and_keep_old_files_readable() {
        let dir = temp_dir();
        fs::create_dir_all(&dir).unwrap();
        // A settings file from Lockwell 1.1 (with the old window material, no website icons).
        fs::write(dir.join("settings.json"), br#"{"theme":"dark","material":"mica","autolock_minutes":9999,"clipboard_clear_seconds":1}"#).unwrap();
        let s = Settings::load(&dir);
        assert_eq!(s.theme, "dark");
        assert!(s.site_icons);
        assert!(s.auto_update);
        assert_eq!(s.autolock_minutes, 480);
        assert_eq!(s.clipboard_clear_seconds, 5);
        assert!(!s.breach_check);
        assert!(s.browser_integration);
        fs::remove_dir_all(&dir).unwrap();
    }
}
