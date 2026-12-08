//! Files attached to items. Each file is encrypted under the vault key (bound
//! to the vault, item and attachment) and kept as `attachments/<id>.lwa` next
//! to the vault file, so it travels with the vault through a synced folder.

use crate::commands::{AppState, Res};
use lockwell_core::vault::{new_id, now, Attachment, MAX_ATTACHMENT};
use serde::Serialize;
use std::path::{Path, PathBuf};
use tauri::State;

/// Unreferenced files are removed only after this long, in case the vault
/// file that mentions them hasn't arrived from another computer yet.
const ORPHAN_AGE_SECS: u64 = 7 * 24 * 3600;

pub fn folder(vault_dir: &Path) -> PathBuf {
    vault_dir.join("attachments")
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

pub fn file(vault_dir: &Path, id: &str) -> Res<PathBuf> {
    if !valid_id(id) {
        return Err("That attachment id isn't valid.".into());
    }
    Ok(folder(vault_dir).join(format!("{id}.lwa")))
}

#[derive(Serialize)]
pub struct AttachmentView {
    pub id: String,
    pub name: String,
    pub size: u64,
    pub added: u64,
}

pub fn view(a: &Attachment) -> AttachmentView {
    AttachmentView { id: a.id.clone(), name: a.name.clone(), size: a.size, added: a.added }
}

/// Attach the file at `path` to an item.
#[tauri::command]
pub async fn attachment_add(state: State<'_, AppState>, item_id: String, path: String) -> Res<Vec<AttachmentView>> {
    if state.demo {
        return Err("Not in sample-data mode.".into());
    }
    let src = PathBuf::from(&path);
    let meta = std::fs::metadata(&src).map_err(|e| format!("Couldn't read that file: {e}"))?;
    if !meta.is_file() {
        return Err("Choose a file.".into());
    }
    if meta.len() > MAX_ATTACHMENT {
        return Err(format!("That file is {} MB. Files up to {} MB can be attached.", meta.len() / 1_048_576, MAX_ATTACHMENT / 1_048_576));
    }
    let data = zeroize::Zeroizing::new(std::fs::read(&src).map_err(|e| format!("Couldn't read that file: {e}"))?);
    let name: String = src.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| "file".into()).chars().take(200).collect();
    let id = new_id();
    let target = file(&state.vault_dir(), &id)?;
    let sealed = state.with_vault_ro(|v| v.seal_attachment(&item_id, &id, &data))?.map_err(|e| e.to_string())?;
    crate::store::write_atomic(&target, &sealed).map_err(|e| format!("Couldn't store the attachment: {e}"))?;
    let saved = state.with_vault(true, |v| {
        let item = v.item_mut(&item_id).map_err(|e| e.to_string())?;
        if item.is_trashed() {
            return Err("Restore the item from the trash first.".into());
        }
        item.attachments.push(Attachment { id: id.clone(), name, size: data.len() as u64, added: now() });
        item.updated = now();
        Ok(item.attachments.iter().map(view).collect())
    });
    if saved.is_err() {
        let _ = std::fs::remove_file(&target);
    }
    saved
}

/// Decrypt an attachment into `dest` (a path the person chose).
#[tauri::command]
pub async fn attachment_save(state: State<'_, AppState>, item_id: String, attachment_id: String, dest: String) -> Res<()> {
    let src = file(&state.vault_dir(), &attachment_id)?;
    let known = state.with_vault_ro(|v| v.item(&item_id).map(|i| i.attachments.iter().any(|a| a.id == attachment_id)).unwrap_or(false))?;
    if !known {
        return Err("That attachment is no longer in Lockwell.".into());
    }
    let bytes = std::fs::read(&src).map_err(|_| {
        "The attachment's file isn't here yet. If your vault is in OneDrive, wait for it to finish syncing.".to_string()
    })?;
    let data = state.with_vault_ro(|v| v.open_attachment(&item_id, &attachment_id, &bytes))?.map_err(|e| e.to_string())?;
    std::fs::write(&dest, &data[..]).map_err(|e| format!("Couldn't save the file: {e}"))
}

#[tauri::command]
pub async fn attachment_delete(state: State<'_, AppState>, item_id: String, attachment_id: String) -> Res<Vec<AttachmentView>> {
    let list = state.with_vault(true, |v| {
        let item = v.item_mut(&item_id).map_err(|e| e.to_string())?;
        item.attachments.retain(|a| a.id != attachment_id);
        item.updated = now();
        Ok(item.attachments.iter().map(view).collect())
    })?;
    let still_used = state.with_vault_ro(|v| v.attachment_ids().contains(&attachment_id))?;
    if !still_used {
        if let Ok(p) = file(&state.vault_dir(), &attachment_id) {
            let _ = std::fs::remove_file(p);
        }
    }
    Ok(list)
}

/// Remove attachment files no item uses any more (for example after emptying
/// the trash), once they're old enough not to belong to a change still syncing in.
pub fn collect_garbage(vault_dir: &Path, used: &std::collections::HashSet<String>) {
    let Ok(entries) = std::fs::read_dir(folder(vault_dir)) else { return };
    let now = std::time::SystemTime::now();
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let Some(id) = name.strip_suffix(".lwa") else { continue };
        if used.contains(id) {
            continue;
        }
        let old = e.metadata().and_then(|m| m.modified()).ok().and_then(|t| now.duration_since(t).ok()).is_some_and(|age| age.as_secs() > ORPHAN_AGE_SECS);
        if old {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// Copy the attachments folder when the vault moves (files already there are kept).
pub fn copy_folder(from_vault_dir: &Path, to_vault_dir: &Path) -> std::io::Result<()> {
    let from = folder(from_vault_dir);
    let Ok(entries) = std::fs::read_dir(&from) else { return Ok(()) };
    let to = folder(to_vault_dir);
    std::fs::create_dir_all(&to)?;
    for e in entries.flatten() {
        let target = to.join(e.file_name());
        if !target.exists() && e.path().is_file() {
            std::fs::copy(e.path(), target)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_checked_before_becoming_paths() {
        let d = Path::new("/vault");
        assert!(file(d, "0f3a-9b").is_ok());
        for bad in ["", "../vault.lockwell", "a/b", "a\\b", "x.lwa", &"a".repeat(65)] {
            assert!(file(d, bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn cleanup_keeps_used_and_recent_files_and_copying_keeps_existing() {
        let base = std::env::temp_dir().join(format!("lw-att-{}", new_id()));
        let (a, b) = (base.join("a"), base.join("b"));
        std::fs::create_dir_all(folder(&a)).unwrap();
        std::fs::write(folder(&a).join("used.lwa"), b"1").unwrap();
        std::fs::write(folder(&a).join("orphan.lwa"), b"2").unwrap();
        let used: std::collections::HashSet<String> = ["used".to_string()].into();
        collect_garbage(&a, &used);
        // The orphan is new: it may belong to a vault change still syncing in.
        assert!(folder(&a).join("orphan.lwa").exists());
        std::fs::create_dir_all(folder(&b)).unwrap();
        std::fs::write(folder(&b).join("used.lwa"), b"newer").unwrap();
        copy_folder(&a, &b).unwrap();
        assert_eq!(std::fs::read(folder(&b).join("used.lwa")).unwrap(), b"newer");
        assert!(folder(&b).join("orphan.lwa").exists());
        let _ = std::fs::remove_dir_all(&base);
    }
}
