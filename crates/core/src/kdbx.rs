//! Import from KeePass databases (`.kdbx`, versions 3.1 and 4), as written by
//! KeePass, KeePassXC, KeePassDX and Strongbox.
//!
//! The file is opened in memory with its master password and/or key file; it
//! is never written anywhere. Entries in the recycle bin are skipped. Each
//! entry's group becomes a tag, earlier passwords go into the item's password
//! history, extra fields are kept (hidden if KeePass protected them), and
//! attached files are handed back so the caller can encrypt them with the vault.

use crate::vault::{now, template, Field, FieldKind, HistoryEntry, Item, ItemKind, HISTORY_KEPT, MAX_ATTACHMENT};
use keepass::db::EntryRef;
use keepass::{Database, DatabaseKey};
use zeroize::Zeroizing;

/// A file attached to an imported entry.
pub struct KdbxAttachment {
    /// Index into [`KdbxImport::items`].
    pub item: usize,
    pub name: String,
    pub data: Zeroizing<Vec<u8>>,
}

pub struct KdbxImport {
    pub items: Vec<Item>,
    pub attachments: Vec<KdbxAttachment>,
    /// Entries left out (empty, or in the recycle bin).
    pub skipped: usize,
    /// Attachments left out because they are larger than Lockwell allows.
    pub too_large: usize,
}

const STANDARD: [&str; 6] = ["Title", "UserName", "Password", "URL", "Notes", "otp"];

fn unix(t: Option<chrono::NaiveDateTime>) -> u64 {
    t.map(|t| t.and_utc().timestamp().max(0) as u64).unwrap_or(0)
}

/// Open a KeePass database. `password` and `keyfile` are whatever the database
/// was protected with (one or both).
pub fn open(data: &[u8], password: Option<&str>, keyfile: Option<&[u8]>) -> Result<Database, String> {
    let mut key = DatabaseKey::new();
    if let Some(p) = password.filter(|p| !p.is_empty()) {
        key = key.with_password(p);
    }
    if let Some(mut k) = keyfile {
        key = key.with_keyfile(&mut k).map_err(|e| format!("Couldn't read the key file: {e}"))?;
    }
    if password.is_none_or(str::is_empty) && keyfile.is_none() {
        return Err("Enter the KeePass database's password, or choose its key file.".into());
    }
    Database::open(&mut &data[..], key).map_err(|e| {
        let text = e.to_string();
        if text.to_ascii_lowercase().contains("key") || text.to_ascii_lowercase().contains("hmac") {
            "That password or key file doesn't open this KeePass database.".to_string()
        } else {
            format!("This isn't a KeePass database Lockwell can read ({text}).")
        }
    })
}

/// Turn an opened KeePass database into new items for `vault_id`.
pub fn import(db: &Database, vault_id: &str) -> KdbxImport {
    let bin = db.meta.recyclebin_uuid;
    let root = db.root().id();
    let mut out = KdbxImport { items: Vec::new(), attachments: Vec::new(), skipped: 0, too_large: 0 };
    for entry in db.iter_all_entries() {
        // In the recycle bin (directly or in a group inside it).
        let mut gid = Some(entry.parent().id());
        let mut in_bin = false;
        let mut group_name = None;
        while let Some(id) = gid {
            let Some(group) = db.group(id) else { break };
            if Some(id.uuid()) == bin {
                in_bin = true;
                break;
            }
            if group_name.is_none() && id != root {
                group_name = Some(group.name.clone());
            }
            gid = group.parent().map(|p| p.id());
        }
        if in_bin {
            out.skipped += 1;
            continue;
        }
        let Some(item) = item_from(&entry, vault_id, group_name) else {
            out.skipped += 1;
            continue;
        };
        let index = out.items.len();
        out.items.push(item);
        for (name, att) in entry.attachments_named() {
            let data = att.data.get();
            if data.len() as u64 > MAX_ATTACHMENT {
                out.too_large += 1;
                continue;
            }
            out.attachments.push(KdbxAttachment { item: index, name: name.to_string(), data: Zeroizing::new(data.clone()) });
        }
    }
    out
}

fn item_from(entry: &EntryRef<'_>, vault_id: &str, group: Option<String>) -> Option<Item> {
    let get = |k: &str| entry.get(k).unwrap_or("").trim().to_string();
    let (title, username, password, url, notes) = (get("Title"), get("UserName"), get("Password"), get("URL"), get("Notes"));
    // KeePassXC keeps an otpauth:// URI in "otp"; the KeeOtp/KeePass 2.47 style
    // keeps the secret in "TimeOtp-Secret-Base32".
    let otp = [get("otp"), get("TimeOtp-Secret-Base32"), get("TOTP Seed")].into_iter().find(|v| !v.is_empty()).unwrap_or_default();
    let extra: Vec<(&str, &str, bool)> = entry
        .fields
        .iter()
        .filter(|(k, _)| !STANDARD.contains(&k.as_str()) && !k.starts_with("TimeOtp-") && !k.starts_with("TOTP ") && !k.starts_with("KPEX_"))
        .map(|(k, v)| (k.as_str(), v.get().as_str(), v.is_protected()))
        .filter(|(_, v, _)| !v.trim().is_empty())
        .collect();
    let attached = entry.attachments().next().is_some();
    if title.is_empty() && username.is_empty() && password.is_empty() && url.is_empty() && notes.is_empty() && extra.is_empty() && !attached {
        return None;
    }

    let kind = if password.is_empty() && username.is_empty() && url.is_empty() && otp.is_empty() { ItemKind::SecureNote } else { ItemKind::Login };
    let mut fields = template(kind);
    for f in fields.iter_mut() {
        match f.key.as_str() {
            "username" => f.value = username.clone(),
            "password" => f.value = password.clone(),
            "url" => f.value = url.clone(),
            "otp" => f.value = otp.clone(),
            _ => {}
        }
    }
    let mut extra = extra;
    extra.sort_by(|a, b| a.0.cmp(b.0));
    for (k, v, protected) in extra {
        let kind = if protected { FieldKind::Concealed } else if v.starts_with("http://") || v.starts_with("https://") { FieldKind::Url } else { FieldKind::Text };
        fields.push(Field::new("", k, kind, v));
    }

    let created = unix(entry.times.creation);
    let updated = unix(entry.times.last_modification).max(created);
    // Earlier passwords, newest first, each dated when the next one replaced it.
    let mut history = Vec::new();
    let mut later = updated;
    let mut previous = password.clone();
    if let Some(h) = &entry.history {
        for old in h.get_entries() {
            let pw = old.get("Password").unwrap_or("").to_string();
            if !pw.is_empty() && pw != previous && !history.iter().any(|e: &HistoryEntry| e.value == pw) {
                history.push(HistoryEntry { value: pw.clone(), replaced: later });
            }
            later = unix(old.times.last_modification).min(later);
            previous = pw;
            if history.len() >= HISTORY_KEPT {
                break;
            }
        }
    }
    let password_changed = history.first().map(|e| e.replaced).unwrap_or(created);

    let mut tags: Vec<String> = entry.tags.iter().map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect();
    if let Some(g) = group.map(|g| g.trim().to_string()).filter(|g| !g.is_empty()) {
        if !tags.iter().any(|t| t.eq_ignore_ascii_case(&g)) {
            tags.push(g);
        }
    }
    let title = if !title.is_empty() {
        title
    } else if !url.is_empty() {
        crate::matching::parse(&url).map(|o| o.host.trim_start_matches("www.").to_string()).unwrap_or(url.clone())
    } else if !username.is_empty() {
        username.clone()
    } else {
        "Imported item".into()
    };
    let t = now();
    let mut item = Item::default();
    item.vault_id = vault_id.to_string();
    item.kind = kind;
    item.title = title;
    item.tags = tags;
    item.notes = notes;
    item.fields = fields;
    item.created = if created > 0 { created } else { t };
    item.updated = if updated > 0 { updated } else { t };
    item.password_changed = password_changed;
    item.history = history;
    Some(item)
}

#[cfg(test)]
mod tests {
    use super::*;
    use keepass::db::fields;

    fn sample(password: &str) -> Vec<u8> {
        let mut db = Database::new();
        let mut root = db.root_mut();
        root.add_entry().edit(|e| {
            e.set_unprotected(fields::TITLE, "Mail");
            e.set_unprotected(fields::USERNAME, "sam@example.invalid");
            e.set_protected(fields::PASSWORD, "first password");
            e.set_unprotected(fields::URL, "https://mail.example.com");
        });
        let mut work = root.add_group();
        work.name = "Work".into();
        work.add_entry().edit(|e| {
            e.set_unprotected(fields::TITLE, "VPN");
            e.set_unprotected(fields::USERNAME, "sam");
            e.set_protected(fields::PASSWORD, "vpn secret");
            e.set_unprotected("otp", "otpauth://totp/VPN?secret=JBSWY3DPEHPK3PXP");
            e.set_protected("Recovery PIN", "4321");
            e.set_unprotected("Server", "vpn.example.com");
            e.tags.push("network".into());
            e.add_attachment("cert.pem", keepass::db::Value::protected(b"-----BEGIN-----".to_vec()));
        });
        work.add_entry().edit(|e| {
            e.set_unprotected(fields::TITLE, "Door codes");
            e.set_unprotected(fields::NOTES, "Front: 1234");
        });
        work.add_entry().edit(|_| {});
        let mut out = Vec::new();
        db.save(&mut out, DatabaseKey::new().with_password(password)).unwrap();
        out
    }

    #[test]
    fn a_keepass_database_becomes_items() {
        let bytes = sample("kdbx test password");
        assert!(open(&bytes, Some("wrong"), None).unwrap_err().contains("doesn't open"));
        assert!(open(&bytes, None, None).is_err());
        let db = open(&bytes, Some("kdbx test password"), None).unwrap();
        let r = import(&db, "vault-1");
        assert_eq!(r.skipped, 1, "the empty entry");
        let mut titles: Vec<&str> = r.items.iter().map(|i| i.title.as_str()).collect();
        titles.sort();
        assert_eq!(titles, ["Door codes", "Mail", "VPN"]);

        let vpn = r.items.iter().find(|i| i.title == "VPN").unwrap();
        assert_eq!(vpn.kind, ItemKind::Login);
        assert_eq!(vpn.field_value("password"), "vpn secret");
        assert!(vpn.field_value("otp").starts_with("otpauth://"));
        assert_eq!(vpn.tags, ["network", "Work"]);
        let pin = vpn.fields.iter().find(|f| f.label == "Recovery PIN").unwrap();
        assert_eq!((pin.kind, pin.value.as_str()), (FieldKind::Concealed, "4321"));
        assert!(vpn.fields.iter().any(|f| f.label == "Server" && f.value == "vpn.example.com"));
        assert_eq!(vpn.vault_id, "vault-1");

        let note = r.items.iter().find(|i| i.title == "Door codes").unwrap();
        assert_eq!(note.kind, ItemKind::SecureNote);
        assert_eq!(note.notes, "Front: 1234");

        assert_eq!(r.attachments.len(), 1);
        assert_eq!(r.items[r.attachments[0].item].title, "VPN");
        assert_eq!(r.attachments[0].name, "cert.pem");
        assert_eq!(&r.attachments[0].data[..], b"-----BEGIN-----");
    }
}
