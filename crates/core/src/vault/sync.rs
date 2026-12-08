//! Keeping two copies of the same vault in step (for a vault in a synced folder
//! such as OneDrive).
//!
//! Both copies must be the *same* vault: same vault id and the same vault key.
//! A copy that another device changed is merged item by item:
//!
//! * With a **base** (the state this device last read from or wrote to disk), it
//!   is a three-way merge: whatever changed on only one side wins; an item
//!   deleted on one side and untouched on the other stays deleted. When both
//!   sides changed the same item, the one edited last wins, and if their
//!   passwords differ the other password is kept in the item's history.
//! * Without a base (a conflict copy left by the sync service), it is a union:
//!   every item is kept, the newer copy of each.
//!
//! Hashes of items are only ever kept in memory.

use super::{parse_file, Header, Item, Vault, VaultError, VaultMeta};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};

/// What this device last read from or wrote to disk, by item and vault id.
#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct SyncBase {
    items: HashMap<String, [u8; 32]>,
    vaults: HashMap<String, [u8; 32]>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// Something in this device's copy changed (refresh the window).
    pub changed_here: bool,
    /// This device had changes the other copy lacks (write the merged vault).
    pub needs_write: bool,
    /// The other copy was older than `floor` (see [`Vault::sync_from_checked`]):
    /// its revision. It was merged as a conflict copy, so nothing newer was lost.
    pub rolled_back: Option<u64>,
}

fn hash<T: serde::Serialize>(v: &T) -> [u8; 32] {
    let json = zeroize::Zeroizing::new(serde_json::to_vec(v).unwrap_or_default());
    Sha256::digest(&json[..]).into()
}

fn stamp(i: &Item) -> u64 {
    i.updated.max(i.trashed)
}

impl Vault {
    /// The state to merge against next time.
    pub fn sync_base(&self) -> SyncBase {
        SyncBase {
            items: self.items.iter().map(|i| (i.id.clone(), hash(i))).collect(),
            vaults: self.vaults.iter().map(|v| (v.id.clone(), hash(v))).collect(),
        }
    }

    /// Merge in `bytes`, another copy of this vault. Fails with
    /// [`VaultError::KeyChanged`] when that copy is locked with a different vault
    /// key (its master password was changed on another device), and with
    /// [`VaultError::Invalid`] when it is a different vault.
    pub fn sync_from(&mut self, bytes: &[u8], base: Option<&SyncBase>) -> Result<SyncReport, VaultError> {
        self.sync_from_checked(bytes, base, 0)
    }

    /// Like [`Vault::sync_from`], but `floor` is the highest revision this device
    /// has already seen of this vault. A copy with a lower revision is an older,
    /// genuine copy put back in place (a rolled-back sync folder, or a restored
    /// file). Its changes are not trusted: it is merged like a conflict copy (the
    /// newer version of every item wins), the merged vault must be written, and
    /// [`SyncReport::rolled_back`] says what happened.
    pub fn sync_from_checked(
        &mut self,
        bytes: &[u8],
        base: Option<&SyncBase>,
        floor: u64,
    ) -> Result<SyncReport, VaultError> {
        let parsed = parse_file(bytes)?;
        if parsed.header.vault_uuid != self.header.vault_uuid {
            return Err(VaultError::Invalid("That file holds a different vault.".into()));
        }
        let key = self.vault_key_clone();
        let other = match Vault::open_parsed(parsed, key) {
            Ok(v) => v,
            // The manifest is the first thing sealed with the vault key.
            Err(VaultError::Tampered(what)) if what == "manifest" => return Err(VaultError::KeyChanged),
            Err(e) => return Err(e),
        };
        let mut report = SyncReport::default();
        let base = if other.revision < floor {
            report.rolled_back = Some(other.revision);
            report.needs_write = true;
            None
        } else {
            base
        };

        // Key protection: keep whichever copy has the stronger key derivation.
        if other.header != self.header {
            let mine = self.header.kdf.params;
            let theirs = other.header.kdf.params;
            let take_theirs = theirs.max_with(mine) == theirs && (theirs != mine || other.header.kdf.salt > self.header.kdf.salt);
            if take_theirs {
                self.header = other.header.clone();
                self.wrapped_key = other.wrapped_key.clone();
            } else {
                report.needs_write = true;
            }
        }

        // Items.
        let mine: HashMap<String, Item> = self.items.drain(..).map(|i| (i.id.clone(), i)).collect();
        let theirs: HashMap<String, Item> = other.items.iter().map(|i| (i.id.clone(), i.clone())).collect();
        let ids: BTreeSet<&String> = mine.keys().chain(theirs.keys()).collect();
        let mut merged: Vec<Item> = Vec::with_capacity(ids.len());
        let order: Vec<String> = self_order(&mine, &theirs, &other.items);
        let mut out: HashMap<String, Item> = HashMap::new();
        for id in ids {
            let base_hash = base.and_then(|b| b.items.get(id));
            match (mine.get(id), theirs.get(id)) {
                (Some(m), Some(t)) => {
                    let (hm, ht) = (hash(m), hash(t));
                    if hm == ht {
                        out.insert(id.clone(), m.clone());
                        continue;
                    }
                    let mine_changed = base_hash.map_or(true, |b| *b != hm);
                    let theirs_changed = base_hash.map_or(true, |b| *b != ht);
                    let winner = if mine_changed && !theirs_changed {
                        Side::Mine
                    } else if theirs_changed && !mine_changed {
                        Side::Theirs
                    } else if stamp(m) != stamp(t) {
                        if stamp(m) > stamp(t) { Side::Mine } else { Side::Theirs }
                    } else if hm > ht {
                        Side::Mine
                    } else {
                        Side::Theirs
                    };
                    let both = mine_changed && theirs_changed;
                    let (mut keep, lose) = match winner {
                        Side::Mine => (m.clone(), t),
                        Side::Theirs => (t.clone(), m),
                    };
                    if both {
                        if let (Some(lp), Some(kp)) = (lose.primary_secret(), keep.primary_secret()) {
                            if lp.value != kp.value {
                                let old = lp.value.clone();
                                keep.push_history(&old, lose.updated);
                            }
                        }
                    }
                    let hk = hash(&keep);
                    report.changed_here |= hk != hm;
                    report.needs_write |= hk != ht;
                    out.insert(id.clone(), keep);
                }
                (Some(m), None) => {
                    // New here, or deleted there.
                    let deleted_there = base_hash.is_some_and(|b| *b == hash(m));
                    if deleted_there {
                        report.changed_here = true;
                    } else {
                        report.needs_write = true;
                        out.insert(id.clone(), m.clone());
                    }
                }
                (None, Some(t)) => {
                    // New there, or deleted here.
                    let deleted_here = base_hash.is_some_and(|b| *b == hash(t));
                    if deleted_here {
                        report.needs_write = true;
                    } else {
                        report.changed_here = true;
                        out.insert(id.clone(), t.clone());
                    }
                }
                (None, None) => {}
            }
        }
        for id in order {
            if let Some(i) = out.remove(&id) {
                merged.push(i);
            }
        }
        self.items = merged;

        // Vaults (names and colours): the same rules, simpler.
        let vbase = base.map(|b| &b.vaults);
        let mine_v: Vec<VaultMeta> = std::mem::take(&mut self.vaults);
        let mut vaults: Vec<VaultMeta> = Vec::new();
        for m in &mine_v {
            match other.vaults.iter().find(|t| t.id == m.id) {
                Some(t) => {
                    let (hm, ht) = (hash(m), hash(t));
                    let b = vbase.and_then(|b| b.get(&m.id));
                    let take_theirs = hm != ht && b.is_some_and(|b| *b == hm);
                    if take_theirs {
                        report.changed_here = true;
                        vaults.push(t.clone());
                    } else {
                        report.needs_write |= hm != ht;
                        vaults.push(m.clone());
                    }
                }
                None => {
                    let deleted_there = vbase.and_then(|b| b.get(&m.id)).is_some_and(|b| *b == hash(m));
                    let in_use = self.items.iter().any(|i| i.vault_id == m.id);
                    if deleted_there && !in_use {
                        report.changed_here = true;
                    } else {
                        report.needs_write = true;
                        vaults.push(m.clone());
                    }
                }
            }
        }
        for t in &other.vaults {
            if mine_v.iter().any(|m| m.id == t.id) {
                continue;
            }
            let deleted_here = vbase.and_then(|b| b.get(&t.id)).is_some_and(|b| *b == hash(t));
            let in_use = self.items.iter().any(|i| i.vault_id == t.id);
            if deleted_here && !in_use {
                report.needs_write = true;
            } else {
                report.changed_here = true;
                vaults.push(t.clone());
            }
        }
        // Never leave an item without its vault.
        for i in &self.items {
            if !vaults.iter().any(|v| v.id == i.vault_id) {
                if let Some(v) = mine_v.iter().chain(other.vaults.iter()).find(|v| v.id == i.vault_id) {
                    vaults.push(v.clone());
                    report.needs_write = true;
                }
            }
        }
        self.vaults = vaults;
        self.revision = self.revision.max(other.revision);
        Ok(report)
    }

    /// The merge base recorded in `bytes`, an earlier copy of this vault (for a
    /// device that keeps the last synced file instead of remembering hashes, so
    /// a three-way merge still works after the app was closed).
    pub fn base_of(&self, bytes: &[u8]) -> Result<SyncBase, VaultError> {
        let parsed = parse_file(bytes)?;
        if parsed.header.vault_uuid != self.header.vault_uuid {
            return Err(VaultError::Invalid("That file holds a different vault.".into()));
        }
        match Vault::open_parsed(parsed, self.vault_key_clone()) {
            Ok(v) => Ok(v.sync_base()),
            Err(VaultError::Tampered(what)) if what == "manifest" => Err(VaultError::KeyChanged),
            Err(e) => Err(e),
        }
    }

    /// Whether a vault file belongs to this vault (no password needed).
    pub fn same_vault_as(&self, bytes: &[u8]) -> bool {
        parse_file(bytes).is_ok_and(|p| p.header.vault_uuid == self.header.vault_uuid)
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    /// How many times this vault has been saved (kept in the authenticated
    /// manifest, so it can't be changed without the vault key).
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Carry on from revision `r` (after knowingly keeping an older copy), so the
    /// next save is newer than anything this device has seen.
    pub fn raise_revision_to(&mut self, r: u64) {
        self.revision = self.revision.max(r);
    }
}

enum Side {
    Mine,
    Theirs,
}

/// Keep this device's item order, with items new from the other copy at the end in its order.
fn self_order(mine: &HashMap<String, Item>, theirs: &HashMap<String, Item>, their_list: &[Item]) -> Vec<String> {
    let mut ids: Vec<(u64, String)> = mine.values().map(|i| (i.created, i.id.clone())).collect();
    ids.sort();
    let mut order: Vec<String> = ids.into_iter().map(|(_, id)| id).collect();
    for i in their_list {
        if !mine.contains_key(&i.id) && theirs.contains_key(&i.id) {
            order.push(i.id.clone());
        }
    }
    order
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{model::now, template, ItemKind, KdfParams};

    const PW: &[u8] = b"sync test password";

    fn login(v: &mut Vault, title: &str, pw: &str, t: u64) -> String {
        let mut item = Item::default();
        item.vault_id = v.vaults[0].id.clone();
        item.title = title.into();
        item.fields = template(ItemKind::Login);
        for f in item.fields.iter_mut() {
            if f.key == "password" {
                f.value = pw.into();
            }
        }
        item.created = t;
        item.updated = t;
        let id = v.add_item(item);
        id
    }

    /// Two devices with the same vault: A writes the file, B reads it.
    fn pair() -> (Vault, Vault, SyncBase) {
        let mut a = Vault::create(PW, KdfParams::MIN, &["Personal"]).unwrap();
        login(&mut a, "Mail", "one", 10);
        login(&mut a, "Bank", "two", 10);
        let bytes = a.to_bytes().unwrap();
        let b = Vault::open(&bytes, PW).unwrap();
        let base = b.sync_base();
        (a, b, base)
    }

    fn titles(v: &Vault) -> Vec<String> {
        let mut t: Vec<String> = v.items.iter().map(|i| i.title.clone()).collect();
        t.sort();
        t
    }

    fn password_of(v: &Vault, title: &str) -> String {
        let item = v.items.iter().find(|i| i.title == title).unwrap();
        item.fields.iter().find(|f| f.key == "password").unwrap().value.to_string()
    }

    fn set_password(v: &mut Vault, title: &str, pw: &str, t: u64) {
        let item = v.items.iter_mut().find(|i| i.title == title).unwrap();
        for f in item.fields.iter_mut() {
            if f.key == "password" {
                f.value = pw.into();
            }
        }
        item.updated = t;
    }

    #[test]
    fn an_older_copy_put_back_is_noticed_and_loses_nothing() {
        let (mut a, mut b, _) = pair();
        // A saves a few times; the last version also changes Mail's password.
        let old = a.to_bytes().unwrap();
        set_password(&mut a, "Mail", "new", now() + 100);
        let current = a.to_bytes().unwrap();
        // B reads the current file and remembers it.
        b.sync_from(&current, None).unwrap();
        let seen = b.revision();
        let base = b.sync_base();
        assert_eq!(password_of(&b, "Mail"), "new");

        // Someone puts the older, genuine file back in the folder. A plain
        // three-way merge would take its "change" back to the old password.
        let mut naive = Vault::open(&current, PW).unwrap();
        let naive_base = naive.sync_base();
        naive.sync_from(&old, Some(&naive_base)).unwrap();
        assert_eq!(password_of(&naive, "Mail"), "one");

        // With the revision floor, the copy is recognised and merged safely.
        let r = b.sync_from_checked(&old, Some(&base), seen).unwrap();
        assert!(r.rolled_back.is_some_and(|rev| rev < seen));
        assert!(r.needs_write);
        assert_eq!(password_of(&b, "Mail"), "new");
        assert_eq!(titles(&b), vec!["Bank", "Mail"]);
        assert!(b.revision() >= seen);

        // The current copy itself is not a rollback.
        let r = b.sync_from_checked(&current, Some(&b.sync_base()), seen).unwrap();
        assert_eq!(r.rolled_back, None);
    }

    #[test]
    fn a_base_rebuilt_from_the_last_synced_file_merges_three_ways() {
        let (mut a, mut b, _) = pair();
        // The phone (B) last synced this file, then the app was closed.
        let synced = a.to_bytes().unwrap();
        b.sync_from(&synced, None).unwrap();
        // A deletes Bank; B changes nothing.
        let bank = a.items.iter().find(|i| i.title == "Bank").unwrap().id.clone();
        a.delete_item(&bank).unwrap();
        let remote = a.to_bytes().unwrap();
        // Without a base the deletion would be undone (union merge).
        let mut union = Vault::open(&synced, PW).unwrap();
        union.sync_from(&remote, None).unwrap();
        assert_eq!(titles(&union), vec!["Bank", "Mail"]);
        // With the base rebuilt from the synced file, it stays deleted.
        let base = b.base_of(&synced).unwrap();
        b.sync_from(&remote, Some(&base)).unwrap();
        assert_eq!(titles(&b), vec!["Mail"]);
        // A different vault is refused.
        let other = Vault::create(PW, KdfParams::MIN, &["Personal"]).unwrap().to_bytes().unwrap();
        assert!(b.base_of(&other).is_err());
    }

    #[test]
    fn changes_on_each_side_are_combined() {
        let (mut a, mut b, base) = pair();
        // A edits Mail and adds Shop; B deletes Bank and adds Phone.
        let mail = a.items.iter().position(|i| i.title == "Mail").unwrap();
        a.items[mail].title = "Mail (work)".into();
        a.items[mail].updated = 20;
        login(&mut a, "Shop", "three", 20);
        let bank = b.items.iter().find(|i| i.title == "Bank").unwrap().id.clone();
        b.delete_item(&bank).unwrap();
        login(&mut b, "Phone", "four", 21);
        let a_bytes = a.to_bytes().unwrap();
        let r = b.sync_from(&a_bytes, Some(&base)).unwrap();
        assert!(r.changed_here && r.needs_write);
        assert_eq!(titles(&b), ["Mail (work)", "Phone", "Shop"]);
        // A reads B's merged file and ends up the same.
        let a_base = Vault::open(&a_bytes, PW).unwrap().sync_base();
        let b_bytes = b.to_bytes().unwrap();
        a.sync_from(&b_bytes, Some(&a_base)).unwrap();
        assert_eq!(titles(&a), titles(&b));
        // Nothing left to do either way.
        let again = a.to_bytes().unwrap();
        let r = b.sync_from(&again, Some(&b.sync_base())).unwrap();
        assert_eq!(r, SyncReport::default());
    }

    #[test]
    fn same_item_changed_on_both_sides_keeps_the_newer_and_remembers_the_other_password() {
        let (mut a, mut b, base) = pair();
        let ia = a.items.iter().position(|i| i.title == "Mail").unwrap();
        a.items[ia].fields.iter_mut().find(|f| f.key == "password").unwrap().value = "from-a".into();
        a.items[ia].updated = 30;
        let ib = b.items.iter().position(|i| i.title == "Mail").unwrap();
        b.items[ib].fields.iter_mut().find(|f| f.key == "password").unwrap().value = "from-b".into();
        b.items[ib].updated = 40;
        b.sync_from(&a.to_bytes().unwrap(), Some(&base)).unwrap();
        let m = b.items.iter().find(|i| i.title == "Mail").unwrap();
        assert_eq!(m.field_value("password"), "from-b");
        assert_eq!(m.history[0].value, "from-a");
    }

    #[test]
    fn deleted_on_one_side_but_edited_on_the_other_is_kept() {
        let (mut a, mut b, base) = pair();
        let bank = a.items.iter().find(|i| i.title == "Bank").unwrap().id.clone();
        a.delete_item(&bank).unwrap();
        let ib = b.items.iter().position(|i| i.title == "Bank").unwrap();
        b.items[ib].notes = "new pin".into();
        b.sync_from(&a.to_bytes().unwrap(), Some(&base)).unwrap();
        assert!(b.items.iter().any(|i| i.title == "Bank" && i.notes == "new pin"));
    }

    #[test]
    fn conflict_copies_without_a_base_lose_nothing() {
        let (mut a, mut b, _) = pair();
        login(&mut a, "Only A", "x", 50);
        login(&mut b, "Only B", "y", 50);
        let bank = b.items.iter().find(|i| i.title == "Bank").unwrap().id.clone();
        b.delete_item(&bank).unwrap();
        b.sync_from(&a.to_bytes().unwrap(), None).unwrap();
        assert_eq!(titles(&b), ["Bank", "Mail", "Only A", "Only B"]);
    }

    #[test]
    fn other_vaults_and_other_keys_are_refused() {
        let (mut a, mut b, base) = pair();
        let mut stranger = Vault::create(PW, KdfParams::MIN, &["Personal"]).unwrap();
        assert!(matches!(b.sync_from(&stranger.to_bytes().unwrap(), Some(&base)), Err(VaultError::Invalid(_))));
        assert!(!b.same_vault_as(&stranger.to_bytes().unwrap()));
        // The password (and so the vault key) changed on A.
        a.change_password(PW, b"a brand new password", Some(KdfParams::MIN)).unwrap();
        let before = titles(&b);
        assert_eq!(b.sync_from(&a.to_bytes().unwrap(), Some(&base)), Err(VaultError::KeyChanged));
        assert_eq!(titles(&b), before, "a refused merge changes nothing");
        // A file that was damaged is not mistaken for a key change.
        assert!(matches!(b.sync_from(b"LKWV junk", Some(&base)), Err(_)));
    }

    #[test]
    fn stronger_key_protection_is_kept() {
        let (mut a, mut b, base) = pair();
        let stronger = KdfParams { memory_kib: KdfParams::MIN.memory_kib * 2, ..KdfParams::MIN };
        a.strengthen_kdf(PW, stronger).unwrap();
        b.sync_from(&a.to_bytes().unwrap(), Some(&base)).unwrap();
        assert_eq!(b.kdf_params(), stronger);
        // And the merged file still opens with the password.
        assert!(Vault::open(&b.to_bytes().unwrap(), PW).is_ok());
    }
}
