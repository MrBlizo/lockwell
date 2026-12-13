//! Watchtower: checks the vault in the background, after each unlock and then
//! once a day while Lockwell stays unlocked, and shows a Windows notification
//! for problems it hasn't reported before: weak and reused passwords, and,
//! when the breach check is turned on in Settings, passwords seen in data
//! breaches (k-anonymity, as on the Health page).
//!
//! What was already reported is kept next to the vault, encrypted under the
//! vault key: item ids with the time each password was last changed, so a
//! changed password that is still weak is reported again.

use crate::commands::{self, AppState};
use lockwell_core::health;
use lockwell_core::vault::{now, Item, Vault};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use tauri::{AppHandle, Emitter, Manager};

/// Names the file when it is encrypted, so it can't be swapped for other data.
const PURPOSE: &str = "watchtower";

/// How often Watchtower looks again while Lockwell stays unlocked.
pub const EVERY: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);

fn path(dir: &Path) -> PathBuf {
    dir.join("watchtower.cache")
}

/// Problems found in one check, as "item id:time the password changed".
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Findings {
    pub breached: BTreeSet<String>,
    pub reused: BTreeSet<String>,
    pub weak: BTreeSet<String>,
}

/// How many problems are new since the last report.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct News {
    pub breached: usize,
    pub reused: usize,
    pub weak: usize,
}

impl News {
    pub fn any(&self) -> bool {
        self.breached + self.reused + self.weak > 0
    }

    /// The notification's text, such as "2 passwords were found in data breaches. 1 password is reused."
    pub fn text(&self) -> String {
        let n = |k: usize, one: &str, many: &str| if k == 1 { format!("1 {one}") } else { format!("{k} {many}") };
        let mut parts = Vec::new();
        if self.breached > 0 {
            parts.push(format!("{} found in data breaches.", n(self.breached, "password was", "passwords were")));
        }
        if self.reused > 0 {
            parts.push(format!("{} used for more than one login.", n(self.reused, "password is", "passwords are")));
        }
        if self.weak > 0 {
            parts.push(format!("{} weak.", n(self.weak, "password is", "passwords are")));
        }
        parts.join(" ")
    }
}

fn key(item: &Item) -> String {
    format!("{}:{}", item.id, if item.password_changed > 0 { item.password_changed } else { item.created })
}

/// Weak and reused passwords among `items` (`breached` holds ids found in breaches).
pub fn findings(items: &[Item], breached: &[String], t: u64) -> Findings {
    let report = health::report(items, t);
    let by_id = |id: &str| items.iter().find(|i| i.id == id).map(key);
    Findings {
        breached: breached.iter().filter_map(|id| by_id(id)).collect(),
        reused: report.reused.iter().flat_map(|g| g.items.iter()).filter_map(|e| by_id(&e.id)).collect(),
        weak: report.weak.iter().filter_map(|e| by_id(&e.id)).collect(),
    }
}

/// What `now` has that `before` didn't. Fixed problems simply drop out.
pub fn news(before: &Findings, now: &Findings) -> News {
    News {
        breached: now.breached.difference(&before.breached).count(),
        reused: now.reused.difference(&before.reused).count(),
        weak: now.weak.difference(&before.weak).count(),
    }
}

fn load(dir: &Path, vault: &Vault) -> Findings {
    std::fs::read(path(dir))
        .ok()
        .and_then(|b| vault.open_side_data(PURPOSE, &b))
        .and_then(|plain| serde_json::from_slice(&plain).ok())
        .unwrap_or_default()
}

fn save(dir: &Path, vault: &Vault, f: &Findings) -> Result<(), String> {
    let json = serde_json::to_vec(f).map_err(|e| e.to_string())?;
    let sealed = vault.seal_side_data(PURPOSE, &json).map_err(|e| e.to_string())?;
    crate::store::write_atomic(&path(dir), &sealed).map_err(|e| e.to_string())
}

/// Run one check (blocking: the breach check goes online). Notifies and tells
/// the window when something new turned up.
pub fn run(app: &AppHandle) {
    let st = app.state::<AppState>();
    let settings = st.settings();
    if !settings.watchtower || st.demo {
        return;
    }
    let Ok(items) = st.with_vault_ro(|v| v.active_items().cloned().collect::<Vec<Item>>()) else { return };
    // Breaches only with the person's consent (Settings → breach check); a
    // failed connection just leaves them out this time.
    let breached: Option<Vec<String>> = if settings.breach_check {
        commands::breach_work(&st).ok().and_then(|w| commands::breached(w).ok()).map(|e| e.into_iter().map(|e| e.id).collect())
    } else {
        Some(Vec::new())
    };
    let mut found = findings(&items, breached.as_deref().unwrap_or(&[]), now());
    drop(items);
    let Ok(Some(before)) = st.with_vault_ro(|v| Some(load(&st.dir, v))) else { return };
    if breached.is_none() {
        // Offline: keep what was known about breaches.
        found.breached = before.breached.clone();
    }
    let news = news(&before, &found);
    if found != before {
        let _ = st.with_vault_ro(|v| save(&st.dir, v, &found));
    }
    if news.any() {
        use tauri_plugin_notification::NotificationExt;
        let _ = app.notification().builder().title("Watchtower").body(format!("{} Open Health in Lockwell to fix them.", news.text())).show();
        let _ = app.emit("watchtower", news);
    }
}

/// Check after each unlock, then once a day while Lockwell stays unlocked.
pub fn start(app: AppHandle) {
    std::thread::spawn(move || {
        let mut last: Option<std::time::Instant> = None;
        let mut was_unlocked = false;
        loop {
            std::thread::sleep(std::time::Duration::from_secs(20));
            let unlocked = app.state::<AppState>().is_unlocked();
            let due = unlocked && (!was_unlocked || last.map_or(true, |t| t.elapsed() >= EVERY));
            was_unlocked = unlocked;
            if due {
                last = Some(std::time::Instant::now());
                run(&app);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(v: &[&str]) -> BTreeSet<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn only_new_problems_are_reported() {
        let before = Findings { breached: set(&["a:1"]), reused: set(&["b:1", "c:1"]), weak: set(&[]) };
        let now = Findings { breached: set(&["a:1", "d:1"]), reused: set(&["b:1"]), weak: set(&["b:1", "e:2"]) };
        let n = news(&before, &now);
        assert_eq!(n, News { breached: 1, reused: 0, weak: 2 });
        assert_eq!(n.text(), "1 password was found in data breaches. 2 passwords are weak.");
        assert!(!news(&now, &now).any());
    }

    #[test]
    fn a_changed_password_counts_as_new() {
        let mut i = Item::default();
        i.id = "x".into();
        i.password_changed = 5;
        let a = key(&i);
        i.password_changed = 9;
        assert_ne!(a, key(&i));
    }
}
