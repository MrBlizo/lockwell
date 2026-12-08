//! Keeping the phone's vault in step with the vault file in OneDrive.
//!
//! The phone keeps two encrypted files: its current vault, and the copy it
//! last exchanged with OneDrive. A sync downloads OneDrive's copy (unless it is
//! unchanged), merges it item by item against that last exchanged copy (a
//! three-way merge, the same as on the computer), and uploads the result only
//! if OneDrive's file is still the version that was merged (If-Match). If the
//! computer saved in between, the whole round starts again, so neither side's
//! changes are lost. An older copy put back in OneDrive is noticed by its
//! revision and merged without undoing newer changes.

use crate::core::{err, write_atomic, Core, OneDriveLink, Res};
use crate::onedrive::{self, DriveFile, Upload};
use lockwell_core::vault::{model::now, parse_file, Vault, VaultError};
use serde::Serialize;
use std::fs;
use zeroize::Zeroizing;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum Outcome {
    NotLinked,
    /// Another sync is running.
    Busy,
    UpToDate,
    /// Changes came from OneDrive.
    Received { changed: bool },
    /// This phone's changes went to OneDrive.
    Sent { changed: bool },
    /// An older copy had been put back in OneDrive; it was merged safely.
    RolledBack { revision: u64 },
    /// The master password was changed on another device.
    NewPassword,
}

/// The copy in OneDrive (a trait so the merging can be tested without a network).
pub trait Remote {
    /// The file's current version.
    fn etag(&self) -> Res<String>;
    fn download(&self) -> Res<(Vec<u8>, String)>;
    /// Replace the file, only if it is still at version `if_match`.
    fn upload(&self, bytes: &[u8], if_match: &str) -> Res<Upload>;
}

struct Graph<'a> {
    core: &'a Core,
    link: OneDriveLink,
}

impl Remote for Graph<'_> {
    fn etag(&self) -> Res<String> {
        onedrive::etag_of(self.core, &self.link.drive_id, &self.link.item_id)
    }
    fn download(&self) -> Res<(Vec<u8>, String)> {
        onedrive::download(self.core, &self.link.drive_id, &self.link.item_id)
    }
    fn upload(&self, bytes: &[u8], if_match: &str) -> Res<Upload> {
        onedrive::upload(self.core, &self.link.drive_id, &self.link.item_id, bytes, if_match)
    }
}

/// Sync with the OneDrive file this phone is linked to.
pub fn sync_now(core: &Core) -> Res<Outcome> {
    let Some(link) = core.settings().onedrive else { return Ok(Outcome::NotLinked) };
    sync_with(core, &Graph { core, link })
}

pub fn sync_with(core: &Core, remote: &dyn Remote) -> Res<Outcome> {
    if core.settings().onedrive.is_none() {
        return Ok(Outcome::NotLinked);
    }
    let Ok(_running) = core.sync_lock.try_lock() else { return Ok(Outcome::Busy) };
    let uuid = core.read(|v| Ok(v.vault_uuid().to_string()))?;

    for _round in 0..4 {
        let pending = core.settings().pending_upload;
        let current = remote.etag()?;
        if current == link_etag(core) {
            if !pending {
                core.update_settings(|s| s.last_sync = now())?;
                return Ok(Outcome::UpToDate);
            }
            // OneDrive has what this phone last saw: send this phone's file as it is.
            let bytes = Zeroizing::new(fs::read(core.vault_path()).map_err(err)?);
            match remote.upload(&bytes, &current)? {
                Upload::Done(etag) => {
                    exchanged(core, &bytes, &etag)?;
                    return Ok(Outcome::Sent { changed: false });
                }
                Upload::Conflict => continue,
            }
        }

        let (theirs, etag) = remote.download()?;
        let theirs = Zeroizing::new(theirs);
        let floor = core.floor(&uuid);
        let base = fs::read(core.synced_path()).ok().map(Zeroizing::new);
        let merged = core.with_vault_mut(|v| {
            let base = base.as_ref().and_then(|b| v.base_of(b).ok());
            match v.sync_from_checked(&theirs, base.as_ref(), floor) {
                Ok(r) => Ok(Some(r)),
                Err(VaultError::KeyChanged) => Ok(None),
                Err(e) => Err(e.to_string()),
            }
        })?;
        let Some(report) = merged else {
            // Keep OneDrive's copy so the new password can open it.
            write_atomic(&core.dir.join(NEW_KEY_FILE), &theirs).map_err(err)?;
            return Ok(Outcome::NewPassword);
        };

        if report.needs_write || pending {
            let bytes = core.with_vault_mut(|v| v.to_bytes().map_err(err)).map(Zeroizing::new)?;
            core.write_vault_file(&bytes)?;
            core.update_settings(|s| s.pending_upload = true)?;
            match remote.upload(&bytes, &etag)? {
                Upload::Done(new_etag) => {
                    exchanged(core, &bytes, &new_etag)?;
                    return Ok(match report.rolled_back {
                        Some(revision) => Outcome::RolledBack { revision },
                        None => Outcome::Sent { changed: report.changed_here },
                    });
                }
                // The computer saved in between: merge again with its newest file.
                Upload::Conflict => continue,
            }
        }
        // Nothing to send: OneDrive's file is now this phone's vault.
        core.write_vault_file(&theirs)?;
        exchanged(core, &theirs, &etag)?;
        return Ok(Outcome::Received { changed: report.changed_here });
    }
    Err("OneDrive's copy kept changing while Lockwell synced. It will try again shortly.".into())
}

const NEW_KEY_FILE: &str = "new-password.lockwell";

fn link_etag(core: &Core) -> String {
    core.settings().onedrive.map(|l| l.etag).unwrap_or_default()
}

/// Record that `bytes` (at version `etag`) is what this phone and OneDrive share.
///
/// Only these exchanges raise the rollback floor: saves on the phone itself
/// raise the revision before OneDrive has them, and must not make OneDrive's
/// (older, unchanged) copy look like a rollback.
fn exchanged(core: &Core, bytes: &[u8], etag: &str) -> Res<()> {
    write_atomic(&core.synced_path(), bytes).map_err(err)?;
    if let Ok((uuid, revision)) = core.read(|v| Ok((v.vault_uuid().to_string(), v.revision()))) {
        core.saw(&uuid, revision);
    }
    core.update_settings(|s| {
        if let Some(l) = s.onedrive.as_mut() {
            l.etag = etag.to_string();
        }
        s.pending_upload = false;
        s.last_sync = now();
    })?;
    Ok(())
}

/// The master password was changed on another device: open OneDrive's copy
/// with the new password, keep anything only this phone has, and carry on.
pub fn adopt_new_password(core: &Core, password: &str) -> Res<Outcome> {
    adopt_new_password_then(core, password)?;
    sync_now(core)
}

fn adopt_new_password_then(core: &Core, password: &str) -> Res<()> {
    let path = core.dir.join(NEW_KEY_FILE);
    let remote = Zeroizing::new(fs::read(&path).map_err(|_| "Sync first, then enter the new password.".to_string())?);
    let mut theirs = Vault::open(&remote, password.as_bytes()).map_err(|e| match e {
        VaultError::WrongPasswordOrTamperedHeader => "That isn't the new master password.".to_string(),
        other => other.to_string(),
    })?;
    core.with_vault_mut(|mine| {
        theirs.merge_from(mine);
        Ok(())
    })?;
    // From now on the vault uses the new key; fingerprint unlock must be set up again.
    core.forget_quick_unlock();
    let mut theirs = theirs;
    core.save(&mut theirs)?;
    core.with_vault_mut(|v| {
        *v = theirs;
        Ok(())
    })?;
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(core.synced_path());
    core.update_settings(|s| {
        if let Some(l) = s.onedrive.as_mut() {
            l.etag.clear();
        }
        s.pending_upload = true;
    })?;
    // The sealed OneDrive sign-in used the old key: seal it again.
    onedrive::after_unlock(core);
    Ok(())
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum Linked {
    /// The file was downloaded; unlock it with its master password.
    Unlock,
    /// Same vault as this phone's: they were merged.
    Synced { outcome: Outcome },
    /// This phone has a different vault; ask before replacing it.
    DifferentVault { items_here: usize },
}

/// Use `file` (in OneDrive) as this phone's vault.
pub fn link(core: &Core, file: DriveFile, account: String, replace: bool) -> Res<Linked> {
    let (bytes, etag) = onedrive::download(core, &file.drive_id, &file.item_id)?;
    let theirs = parse_file(&bytes).map_err(|_| "That file isn't a Lockwell vault.".to_string())?.header.vault_uuid.clone();
    let mut link = OneDriveLink { drive_id: file.drive_id, item_id: file.item_id, name: file.name, folder: file.folder, account, etag: String::new() };
    let here = fs::read(core.vault_path()).ok();
    let same = here.as_deref().and_then(|b| parse_file(b).ok()).is_some_and(|p| p.header.vault_uuid == theirs);

    if here.is_some() && !same {
        let items_here = core.read(|v| Ok(v.active_items().count())).unwrap_or(usize::MAX);
        if !replace && items_here > 0 {
            return Ok(Linked::DifferentVault { items_here });
        }
    }
    if same && core.is_unlocked() {
        core.update_settings(|s| s.onedrive = Some(link))?;
        let _ = fs::remove_file(core.synced_path());
        return Ok(Linked::Synced { outcome: sync_now(core)? });
    }
    // Take OneDrive's file as this phone's vault (locks).
    core.replace_vault(&bytes)?;
    write_atomic(&core.synced_path(), &bytes).map_err(err)?;
    link.etag = etag;
    core.update_settings(|s| {
        s.onedrive = Some(link);
        s.pending_upload = false;
        s.last_sync = now();
    })?;
    Ok(Linked::Unlock)
}

/// Put this phone's vault in OneDrive (/Lockwell/vault.lockwell) and keep it in step.
pub fn create_in_onedrive(core: &Core, account: String) -> Res<Outcome> {
    if !core.is_unlocked() {
        return Err("Unlock Lockwell first.".into());
    }
    let bytes = Zeroizing::new(fs::read(core.vault_path()).map_err(err)?);
    let file = onedrive::create_file(core, &bytes)?;
    let etag = file.etag.clone();
    core.update_settings(|s| {
        s.onedrive = Some(OneDriveLink { drive_id: file.drive_id, item_id: file.item_id, name: file.name, folder: file.folder, account, etag: String::new() })
    })?;
    exchanged(core, &bytes, &etag)?;
    Ok(Outcome::Sent { changed: false })
}

#[cfg(test)]
mod tests {
    use super::*;
    use lockwell_core::vault::model::{template, Item, ItemKind};
    use lockwell_core::vault::KdfParams;
    use std::cell::{Cell, RefCell};
    use std::path::PathBuf;

    const PW: &str = "correct horse battery";

    /// OneDrive in memory. `meddle` runs once, just before the next upload
    /// (the computer saving at that moment).
    struct Fake {
        file: RefCell<Vec<u8>>,
        version: Cell<u32>,
        meddle: RefCell<Option<Box<dyn FnOnce(&mut Vec<u8>)>>>,
        uploads: Cell<u32>,
    }

    impl Fake {
        fn new(bytes: Vec<u8>) -> Fake {
            Fake { file: RefCell::new(bytes), version: Cell::new(1), meddle: RefCell::new(None), uploads: Cell::new(0) }
        }
        fn put(&self, bytes: Vec<u8>) {
            *self.file.borrow_mut() = bytes;
            self.version.set(self.version.get() + 1);
        }
        fn bytes(&self) -> Vec<u8> {
            self.file.borrow().clone()
        }
    }

    impl Remote for Fake {
        fn etag(&self) -> Res<String> {
            Ok(format!("v{}", self.version.get()))
        }
        fn download(&self) -> Res<(Vec<u8>, String)> {
            Ok((self.bytes(), self.etag()?))
        }
        fn upload(&self, bytes: &[u8], if_match: &str) -> Res<Upload> {
            if let Some(f) = self.meddle.borrow_mut().take() {
                f(&mut self.file.borrow_mut());
                self.version.set(self.version.get() + 1);
            }
            if if_match != self.etag()? {
                return Ok(Upload::Conflict);
            }
            self.put(bytes.to_vec());
            self.uploads.set(self.uploads.get() + 1);
            Ok(Upload::Done(self.etag()?))
        }
    }

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("lockwell-sync-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    fn add(v: &mut Vault, title: &str, pw: &str) -> String {
        let mut item = Item::default();
        item.vault_id = v.vaults[0].id.clone();
        item.kind = ItemKind::Login;
        item.title = title.into();
        item.fields = template(ItemKind::Login);
        item.fields.iter_mut().find(|f| f.key == "password").unwrap().value = pw.into();
        item.created = now();
        item.updated = now();
        v.add_item(item)
    }

    fn titles(v: &Vault) -> Vec<String> {
        let mut t: Vec<String> = v.active_items().map(|i| i.title.clone()).collect();
        t.sort();
        t
    }

    fn remote_titles(f: &Fake) -> Vec<String> {
        titles(&Vault::open(&f.bytes(), PW.as_bytes()).unwrap())
    }

    /// The computer's vault in OneDrive, and a phone that linked to it.
    fn setup(name: &str) -> (Vault, Fake, Core) {
        let mut pc = Vault::create(PW.as_bytes(), KdfParams::MIN, &["Personal"]).unwrap();
        add(&mut pc, "Mail", "one");
        add(&mut pc, "Bank", "two");
        let fake = Fake::new(pc.to_bytes().unwrap());
        let phone = Core::new(&dir(name));
        phone.replace_vault(&fake.bytes()).unwrap();
        write_atomic(&phone.synced_path(), &fake.bytes()).unwrap();
        phone
            .update_settings(|s| s.onedrive = Some(OneDriveLink { etag: fake.etag().unwrap(), ..Default::default() }))
            .unwrap();
        phone.unlock_with_password(PW).unwrap();
        (pc, fake, phone)
    }

    #[test]
    fn changes_on_both_sides_meet_in_one_upload() {
        let (mut pc, fake, phone) = setup("both");
        assert_eq!(sync_with(&phone, &fake).unwrap(), Outcome::UpToDate);
        phone.change(|v| Ok(add(v, "Phone", "p"))).unwrap();
        add(&mut pc, "Computer", "c");
        fake.put(pc.to_bytes().unwrap());
        let r = sync_with(&phone, &fake).unwrap();
        assert_eq!(r, Outcome::Sent { changed: true });
        assert_eq!(fake.uploads.get(), 1);
        assert_eq!(remote_titles(&fake), vec!["Bank", "Computer", "Mail", "Phone"]);
        phone.read(|v| Ok(assert_eq!(titles(v), remote_titles(&fake)))).unwrap();
        assert!(!phone.settings().pending_upload);
        assert_eq!(sync_with(&phone, &fake).unwrap(), Outcome::UpToDate);
    }

    #[test]
    fn a_save_on_the_computer_during_upload_is_merged_again() {
        let (mut pc, fake, phone) = setup("race");
        phone.change(|v| Ok(add(v, "Phone", "p"))).unwrap();
        add(&mut pc, "Late", "l");
        let late = pc.to_bytes().unwrap();
        *fake.meddle.borrow_mut() = Some(Box::new(move |f: &mut Vec<u8>| *f = late));
        sync_with(&phone, &fake).unwrap();
        assert_eq!(remote_titles(&fake), vec!["Bank", "Late", "Mail", "Phone"]);
    }

    #[test]
    fn only_new_changes_from_onedrive_are_received() {
        let (mut pc, fake, phone) = setup("receive");
        let bank = pc.active_items().find(|i| i.title == "Bank").unwrap().id.clone();
        pc.delete_item(&bank).unwrap();
        fake.put(pc.to_bytes().unwrap());
        assert_eq!(sync_with(&phone, &fake).unwrap(), Outcome::Received { changed: true });
        assert_eq!(fake.uploads.get(), 0);
        phone.read(|v| Ok(assert_eq!(titles(v), vec!["Mail"]))).unwrap();
        // The phone's file is now OneDrive's file.
        assert_eq!(fs::read(phone.vault_path()).unwrap(), fake.bytes());
    }

    #[test]
    fn a_deletion_on_the_phone_survives_a_restart() {
        let (mut pc, fake, phone) = setup("restart");
        let mail = phone.read(|v| Ok(v.active_items().find(|i| i.title == "Mail").unwrap().id.clone())).unwrap();
        phone.change(|v| v.delete_item(&mail).map_err(err)).unwrap();
        // The app is closed before it could sync, then opened again.
        let dir = phone.dir.clone();
        drop(phone);
        let phone = Core::new(dir.parent().unwrap());
        assert_eq!(phone.dir, dir);
        phone.unlock_with_password(PW).unwrap();
        assert!(phone.settings().pending_upload);
        // Meanwhile the computer saved too (OneDrive's copy still has Mail).
        add(&mut pc, "Computer", "c");
        fake.put(pc.to_bytes().unwrap());
        sync_with(&phone, &fake).unwrap();
        // A merge without the last synced copy as base would bring Mail back.
        assert_eq!(remote_titles(&fake), vec!["Bank", "Computer"]);
    }

    #[test]
    fn an_older_copy_put_back_in_onedrive_loses_nothing() {
        let (mut pc, fake, phone) = setup("rollback");
        let old = fake.bytes();
        add(&mut pc, "New", "n");
        fake.put(pc.to_bytes().unwrap());
        sync_with(&phone, &fake).unwrap();
        // Someone restores last week's file in OneDrive.
        fake.put(old);
        let r = sync_with(&phone, &fake).unwrap();
        assert!(matches!(r, Outcome::RolledBack { .. }), "{r:?}");
        assert_eq!(remote_titles(&fake), vec!["Bank", "Mail", "New"]);
    }

    #[test]
    fn a_new_master_password_from_the_computer_is_taken_with_phone_changes() {
        let (mut pc, fake, phone) = setup("newpw");
        phone.change(|v| Ok(add(v, "Phone", "p"))).unwrap();
        pc.change_password(PW.as_bytes(), b"a brand new password", None).unwrap();
        fake.put(pc.to_bytes().unwrap());
        assert_eq!(sync_with(&phone, &fake).unwrap(), Outcome::NewPassword);
        assert!(adopt_new_password_then(&phone, "wrong").is_err());
        adopt_new_password_then(&phone, "a brand new password").unwrap();
        sync_with(&phone, &fake).unwrap();
        let v = Vault::open(&fake.bytes(), b"a brand new password").unwrap();
        assert_eq!(titles(&v), vec!["Bank", "Mail", "Phone"]);
        // The phone now opens with the new password only.
        phone.lock_now();
        assert!(phone.unlock_with_password(PW).is_err());
        phone.unlock_with_password("a brand new password").unwrap();
    }
}
