//! Noticing an older copy of the vault put back in place.
//!
//! Every save raises the vault's revision, which lives in the authenticated
//! manifest. This computer remembers, per vault, the highest revision it has
//! seen (`revisions.json`, in Lockwell's own folder, never in the sync folder).
//! A vault file with a lower revision is an older, genuine copy: a sync service
//! or someone with access to the folder put it back. Lockwell then doesn't take
//! its "changes"; it merges it like a conflict copy and saves again.
//!
//! When the vault lives in another folder (OneDrive), Lockwell also keeps the
//! newest copy it has seen in its own folder (`latest-copy.lockwell`, encrypted
//! like the vault), so an older copy found at unlock can be repaired.

use crate::store::write_atomic;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const FILE: &str = "revisions.json";
const COPY: &str = "latest-copy.lockwell";

fn load(dir: &Path) -> BTreeMap<String, u64> {
    std::fs::read(dir.join(FILE)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// The highest revision of this vault seen on this computer (0 if none).
pub fn floor(dir: &Path, vault_uuid: &str) -> u64 {
    load(dir).get(vault_uuid).copied().unwrap_or(0)
}

/// Remember that this computer has seen `revision` of the vault.
pub fn saw(dir: &Path, vault_uuid: &str, revision: u64) {
    let mut all = load(dir);
    let entry = all.entry(vault_uuid.to_string()).or_insert(0);
    if revision <= *entry {
        return;
    }
    *entry = revision;
    if let Ok(json) = serde_json::to_vec_pretty(&all) {
        let _ = write_atomic(&dir.join(FILE), &json);
    }
}

fn copy_path(dir: &Path) -> PathBuf {
    dir.join(COPY)
}

/// Keep `bytes` (an encrypted vault file) as the newest copy, when the vault
/// is kept outside Lockwell's own folder.
pub fn keep_copy(dir: &Path, vault_dir: &Path, bytes: &[u8]) {
    if crate::commands::same_dir(dir, vault_dir) {
        let _ = std::fs::remove_file(copy_path(dir));
        return;
    }
    let _ = write_atomic(&copy_path(dir), bytes);
}

/// The newest copy kept by [`keep_copy`], if any.
pub fn kept_copy(dir: &Path) -> Option<Vec<u8>> {
    std::fs::read(copy_path(dir)).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floors_only_go_up_and_copies_stay_local() {
        let tmp = |n: &str| {
            let p = std::env::temp_dir().join(format!("lw-rb-{n}-{}", lockwell_core::vault::new_id()));
            std::fs::create_dir_all(&p).unwrap();
            p
        };
        let (d, elsewhere) = (tmp("own"), tmp("sync"));
        assert_eq!(floor(&d, "v"), 0);
        saw(&d, "v", 7);
        saw(&d, "v", 3);
        saw(&d, "w", 2);
        assert_eq!(floor(&d, "v"), 7);
        assert_eq!(floor(&d, "w"), 2);

        keep_copy(&d, &elsewhere, b"sealed");
        assert_eq!(kept_copy(&d).as_deref(), Some(&b"sealed"[..]));
        // Back in Lockwell's own folder, the vault file itself is the copy.
        keep_copy(&d, &d, b"sealed");
        assert_eq!(kept_copy(&d), None);
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(&elsewhere);
    }
}
