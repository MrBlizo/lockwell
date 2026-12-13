//! What the screens see of items, and what they send back. Secret values never
//! leave Rust unless the person asks to see or copy that one field.

use crate::core::{err, Res};
use lockwell_core::siteicon;
use lockwell_core::totp;
use lockwell_core::vault::model::{new_id, Field, FieldKind, Item, ItemKind};
use lockwell_core::vault::Vault;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Serialize)]
pub struct ItemSummary {
    pub id: String,
    pub vault_id: String,
    pub kind: ItemKind,
    pub title: String,
    pub subtitle: String,
    pub urls: Vec<String>,
    pub icon_host: Option<String>,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub updated: u64,
    pub trashed: u64,
    pub has_totp: bool,
    pub has_password: bool,
    pub reprompt: bool,
}

#[derive(Serialize)]
pub struct FieldView {
    pub id: String,
    pub key: String,
    pub label: String,
    pub kind: FieldKind,
    /// None for concealed fields: ask `reveal_field` for that one value.
    pub value: Option<String>,
    pub has_value: bool,
}

#[derive(Serialize)]
pub struct ItemView {
    pub id: String,
    pub vault_id: String,
    pub kind: ItemKind,
    pub title: String,
    pub favorite: bool,
    pub tags: Vec<String>,
    pub notes: String,
    pub fields: Vec<FieldView>,
    pub created: u64,
    pub updated: u64,
    pub password_changed: u64,
    pub trashed: u64,
    pub history: usize,
    pub icon_host: Option<String>,
    /// Names of attached files (opened on a computer).
    pub attachments: Vec<String>,
    /// Websites of saved passkeys.
    pub passkeys: Vec<String>,
    pub reprompt: bool,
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

pub fn item_view(i: &Item) -> ItemView {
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
        history: i.history.len(),
        icon_host: i.urls().iter().find_map(|u| siteicon::icon_host(u)),
        attachments: i.attachments.iter().map(|a| a.name.clone()).collect(),
        passkeys: i.passkeys.iter().map(|p| p.rp_id.clone()).collect(),
        reprompt: i.reprompt,
    }
}

pub fn summary(i: &Item) -> ItemSummary {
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

#[derive(Deserialize)]
pub struct FieldInput {
    pub id: Option<String>,
    #[serde(default)]
    pub key: String,
    pub label: String,
    pub kind: FieldKind,
    /// None keeps the stored value (a concealed field left unchanged).
    pub value: Option<String>,
}

#[derive(Deserialize)]
pub struct ItemInput {
    pub id: Option<String>,
    pub vault_id: String,
    pub kind: ItemKind,
    pub title: String,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub fields: Vec<FieldInput>,
    #[serde(default)]
    pub reprompt: bool,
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

/// Build the stored item from the editor (same rules as on the computer).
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
            // The phone's editor doesn't change files or passkeys.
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

#[cfg(test)]
mod tests {
    use super::*;
    use lockwell_core::vault::model::template;
    use lockwell_core::vault::KdfParams;

    fn input(v: &Vault, id: Option<String>, password: &str) -> ItemInput {
        ItemInput {
            id,
            vault_id: v.vaults[0].id.clone(),
            kind: ItemKind::Login,
            title: "Mail".into(),
            favorite: false,
            tags: vec!["b".into(), "A".into(), "a".into()],
            notes: String::new(),
            reprompt: false,
            fields: template(ItemKind::Login)
                .into_iter()
                .map(|f| FieldInput {
                    id: None,
                    key: f.key.clone(),
                    label: f.label.clone(),
                    kind: f.kind,
                    value: Some(if f.key == "password" { password.into() } else { String::new() }),
                })
                .collect(),
        }
    }

    #[test]
    fn editing_keeps_history_attachments_and_passkeys() {
        let mut v = Vault::create(b"pw", KdfParams::MIN, &["Personal"]).unwrap();
        let mut first = input(&v, None, "one");
        let id = apply_item_input(&mut v, &mut first, 10).unwrap();
        assert_eq!(v.item(&id).unwrap().tags, vec!["A", "b"]);
        v.item_mut(&id).unwrap().passkeys.push(Default::default());
        let fields: Vec<_> = v.item(&id).unwrap().fields.iter().map(|f| f.id.clone()).collect();
        let mut edit = input(&v, Some(id.clone()), "two");
        for (fi, fid) in edit.fields.iter_mut().zip(fields) {
            fi.id = Some(fid);
        }
        apply_item_input(&mut v, &mut edit, 20).unwrap();
        let item = v.item(&id).unwrap();
        assert_eq!(item.history.len(), 1);
        assert_eq!(item.passkeys.len(), 1);
        assert_eq!(item.password_changed, 20);
        let mut blank = input(&v, None, "x");
        blank.title = " ".into();
        assert!(apply_item_input(&mut v, &mut blank, 30).is_err());
    }
}
