//! The FIDO Alliance Credential Exchange Format (CXF 1.0): the standard way to
//! move passwords, passkeys, cards and notes between password managers.
//!
//! [`export`] writes every item that isn't in the trash; [`import`] reads a
//! CXF document from another app. CXF itself is not encrypted (the exchange
//! protocol around it is), so an exported file must be handled like a CSV
//! export: used, then deleted.

use crate::vault::{now, template, Field, FieldKind, Item, ItemKind, Vault};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use serde_json::{json, Map, Value};

/// Who made the file, as CXF asks ("exporterRpId" is a domain-like name).
const EXPORTER_ID: &str = "lockwell.mrblizo.github.io";

fn b64(s: &str) -> String {
    B64URL.encode(s.as_bytes())
}

fn ef(field_type: &str, value: &str) -> Value {
    json!({ "fieldType": field_type, "value": value })
}

fn ef_labeled(field_type: &str, value: &str, label: &str) -> Value {
    json!({ "fieldType": field_type, "value": value, "label": label })
}

/// The base32 secret and settings of a one-time-code field.
fn totp_credential(value: &str, username: &str) -> Option<Value> {
    let cfg = crate::totp::parse(value)?;
    let secret = if value.trim().to_ascii_lowercase().starts_with("otpauth://") {
        url::Url::parse(value.trim()).ok()?.query_pairs().find(|(k, _)| k == "secret").map(|(_, v)| v.to_string())?
    } else {
        value.split_whitespace().collect::<String>()
    };
    let algorithm = match cfg.algorithm {
        crate::totp::Algorithm::Sha1 => "sha1",
        crate::totp::Algorithm::Sha256 => "sha256",
        crate::totp::Algorithm::Sha512 => "sha512",
    };
    Some(json!({
        "type": "totp",
        "secret": secret.to_ascii_uppercase().trim_end_matches('='),
        "period": cfg.period,
        "digits": cfg.digits,
        "algorithm": algorithm,
        "username": username,
    }))
}

/// Fields that aren't part of a kind's standard set, as a custom-fields credential.
fn custom_fields(item: &Item, standard: &[&str]) -> Option<Value> {
    let fields: Vec<Value> = item
        .fields
        .iter()
        .filter(|f| !f.value.is_empty() && !standard.contains(&f.key.as_str()))
        .filter(|f| !(f.key == "url" && item.kind == ItemKind::Login))
        .map(|f| {
            let t = match f.kind {
                FieldKind::Concealed | FieldKind::Totp => "concealed-string",
                FieldKind::Email => "email",
                FieldKind::Date => "date",
                FieldKind::MonthYear => "year-month",
                _ => "string",
            };
            ef_labeled(t, &f.value, &f.label)
        })
        .collect();
    (!fields.is_empty()).then(|| json!({ "type": "custom-fields", "fields": fields }))
}

fn year_month(expiry: &str) -> Option<String> {
    let (m, y) = crate::bridge::split_expiry(expiry);
    (!m.is_empty() && !y.is_empty()).then(|| format!("{y}-{m}"))
}

fn item_json(item: &Item) -> Value {
    let v = |k: &str| item.field_value(k);
    let mut creds: Vec<Value> = Vec::new();
    let mut scope_urls: Vec<String> = Vec::new();
    match item.kind {
        ItemKind::Login => {
            creds.push(json!({ "type": "basic-auth", "username": ef("string", v("username")), "password": ef("concealed-string", v("password")) }));
            if let Some(t) = totp_credential(v("otp"), v("username")) {
                creds.push(t);
            }
            scope_urls = item.urls();
            creds.extend(custom_fields(item, &["username", "password", "url", "otp"]));
        }
        ItemKind::SecureNote => creds.extend(custom_fields(item, &[])),
        ItemKind::CreditCard => {
            let mut c = Map::new();
            c.insert("type".into(), json!("credit-card"));
            for (key, name, t) in [("number", "number", "concealed-string"), ("cardholder", "fullName", "string"), ("cvv", "verificationNumber", "concealed-string"), ("pin", "pin", "concealed-string")] {
                if !v(key).is_empty() {
                    c.insert(name.into(), ef(t, v(key)));
                }
            }
            if let Some(ym) = year_month(v("expiry")) {
                c.insert("expiryDate".into(), ef("year-month", &ym));
            }
            creds.push(Value::Object(c));
            creds.extend(custom_fields(item, &["number", "cardholder", "cvv", "pin", "expiry"]));
        }
        ItemKind::Identity => {
            if !v("first_name").is_empty() || !v("last_name").is_empty() {
                creds.push(json!({ "type": "person-name", "given": ef("string", v("first_name")), "surname": ef("string", v("last_name")) }));
            }
            let mut a = Map::new();
            a.insert("type".into(), json!("address"));
            for (key, name) in [("address", "streetAddress"), ("postal_code", "postalCode"), ("city", "city"), ("region", "territory"), ("country", "country"), ("phone", "tel")] {
                if !v(key).is_empty() {
                    let t = match name {
                        "territory" => "subdivision-code",
                        "country" => "country-code",
                        _ => "string",
                    };
                    a.insert(name.into(), ef(t, v(key)));
                }
            }
            if a.len() > 1 {
                creds.push(Value::Object(a));
            }
            creds.extend(custom_fields(item, &["first_name", "last_name", "address", "postal_code", "city", "region", "country", "phone"]));
        }
        ItemKind::ApiCredential => {
            let mut c = Map::new();
            c.insert("type".into(), json!("api-key"));
            for (key, name, t) in [("credential", "key", "concealed-string"), ("username", "username", "string"), ("type", "keyType", "string"), ("hostname", "url", "string"), ("expires", "expiryDate", "date")] {
                if !v(key).is_empty() {
                    c.insert(name.into(), ef(t, v(key)));
                }
            }
            creds.push(Value::Object(c));
            creds.extend(custom_fields(item, &["credential", "username", "type", "hostname", "expires"]));
        }
    }
    // Lockwell's passkeys keep a zero counter, so all of them can be exported.
    for k in &item.passkeys {
        creds.push(json!({
            "type": "passkey",
            "credentialId": k.credential_id,
            "rpId": k.rp_id,
            "username": k.user_name,
            "userDisplayName": k.user_display_name,
            "userHandle": k.user_handle,
            "key": k.private_key,
        }));
    }
    if !item.notes.is_empty() {
        creds.push(json!({ "type": "note", "content": ef("string", &item.notes) }));
    }
    let mut out = json!({
        "id": b64(&item.id),
        "creationAt": item.created,
        "modifiedAt": item.updated,
        "title": item.title,
        "favorite": item.favorite,
        "credentials": creds,
        "tags": item.tags,
    });
    let subtitle = item.subtitle();
    if !subtitle.is_empty() {
        out["subtitle"] = json!(subtitle);
    }
    if !scope_urls.is_empty() {
        out["scope"] = json!({ "urls": scope_urls, "androidApps": [] });
    }
    out
}

/// The whole vault (every item not in the trash) as a CXF 1.0 document.
pub fn export(v: &Vault) -> Value {
    let items: Vec<&Item> = v.active_items().collect();
    let collections: Vec<Value> = v
        .vaults
        .iter()
        .map(|m| {
            json!({
                "id": b64(&m.id),
                "title": m.name,
                "items": items.iter().filter(|i| i.vault_id == m.id).map(|i| json!({ "item": b64(&i.id) })).collect::<Vec<_>>(),
            })
        })
        .collect();
    json!({
        "version": { "major": 1, "minor": 0 },
        "exporterRpId": EXPORTER_ID,
        "exporterDisplayName": "Lockwell",
        "timestamp": now(),
        "accounts": [{
            "id": b64(&v.header().vault_uuid),
            "username": "",
            "email": "",
            "collections": collections,
            "items": items.iter().map(|i| item_json(i)).collect::<Vec<_>>(),
        }],
    })
}

/// What a CXF import produced.
pub struct CxfImport {
    pub items: Vec<Item>,
    /// Items with nothing Lockwell can keep (for example only a passkey).
    pub skipped: usize,
}

fn text(v: &Value, name: &str) -> String {
    match v.get(name) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Object(o)) => o.get("value").and_then(Value::as_str).unwrap_or("").to_string(),
        _ => String::new(),
    }
}

fn set(item: &mut Item, key: &str, value: &str) {
    if value.is_empty() {
        return;
    }
    if let Some(f) = item.fields.iter_mut().find(|f| f.key == key) {
        f.value = value.to_string();
    }
}

fn add_custom(item: &mut Item, list: &Value) {
    for f in list.get("fields").and_then(Value::as_array).into_iter().flatten() {
        let value = f.get("value").and_then(Value::as_str).unwrap_or("");
        if value.is_empty() {
            continue;
        }
        let kind = match f.get("fieldType").and_then(Value::as_str).unwrap_or("string") {
            "concealed-string" => FieldKind::Concealed,
            "email" => FieldKind::Email,
            "date" => FieldKind::Date,
            "year-month" => FieldKind::MonthYear,
            _ => FieldKind::Text,
        };
        let label = f.get("label").and_then(Value::as_str).filter(|l| !l.is_empty()).unwrap_or("Field");
        item.fields.push(Field::new("", label, kind, value));
    }
}

fn import_item(it: &Value, vault_id: &str, collection: Option<&str>) -> Option<Item> {
    let creds = it.get("credentials").and_then(Value::as_array)?;
    let has = |t: &str| creds.iter().find(|c| c.get("type").and_then(Value::as_str) == Some(t));
    let kind = if has("basic-auth").is_some() || has("totp").is_some() || has("passkey").is_some() {
        ItemKind::Login
    } else if has("credit-card").is_some() {
        ItemKind::CreditCard
    } else if has("api-key").is_some() {
        ItemKind::ApiCredential
    } else if has("address").is_some() || has("person-name").is_some() {
        ItemKind::Identity
    } else if has("note").is_some() || has("custom-fields").is_some() {
        ItemKind::SecureNote
    } else {
        return None;
    };
    let mut item = Item::default();
    item.vault_id = vault_id.to_string();
    item.kind = kind;
    item.fields = template(kind);
    item.title = it.get("title").and_then(Value::as_str).unwrap_or("").trim().to_string();
    if item.title.is_empty() {
        item.title = "Imported item".into();
    }
    item.favorite = it.get("favorite").and_then(Value::as_bool).unwrap_or(false);
    item.tags = it.get("tags").and_then(Value::as_array).into_iter().flatten().filter_map(|t| t.as_str().map(String::from)).collect();
    if let Some(c) = collection.filter(|c| !c.is_empty() && !item.tags.iter().any(|t| t == c)) {
        item.tags.push(c.to_string());
    }
    let t = now();
    item.created = it.get("creationAt").and_then(Value::as_u64).unwrap_or(t);
    item.updated = it.get("modifiedAt").and_then(Value::as_u64).unwrap_or(item.created);
    item.password_changed = item.updated;

    let mut notes = Vec::new();
    for c in creds {
        match c.get("type").and_then(Value::as_str).unwrap_or("") {
            "basic-auth" => {
                set(&mut item, "username", &text(c, "username"));
                set(&mut item, "password", &text(c, "password"));
            }
            "totp" => {
                let secret = text(c, "secret");
                if !secret.is_empty() {
                    let algo = text(c, "algorithm").to_ascii_uppercase();
                    let digits = c.get("digits").and_then(Value::as_u64).unwrap_or(6);
                    let period = c.get("period").and_then(Value::as_u64).unwrap_or(30);
                    let otp = format!("otpauth://totp/{}?secret={secret}&algorithm={}&digits={digits}&period={period}", urlencode(&item.title), if algo.is_empty() { "SHA1".into() } else { algo });
                    set(&mut item, "otp", &otp);
                }
            }
            "credit-card" => {
                set(&mut item, "number", &text(c, "number"));
                set(&mut item, "cardholder", &text(c, "fullName"));
                set(&mut item, "cvv", &text(c, "verificationNumber"));
                set(&mut item, "pin", &text(c, "pin"));
                let ym = text(c, "expiryDate");
                if let Some((y, m)) = ym.split_once('-') {
                    set(&mut item, "expiry", &format!("{m}/{y}"));
                }
            }
            "api-key" => {
                set(&mut item, "credential", &text(c, "key"));
                set(&mut item, "username", &text(c, "username"));
                set(&mut item, "type", &text(c, "keyType"));
                set(&mut item, "hostname", &text(c, "url"));
                set(&mut item, "expires", &text(c, "expiryDate"));
            }
            "person-name" => {
                let given = [text(c, "given"), text(c, "given2")].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" ");
                let surname = [text(c, "surnamePrefix"), text(c, "surname"), text(c, "surname2")].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" ");
                set(&mut item, "first_name", &given);
                set(&mut item, "last_name", &surname);
            }
            "address" => {
                set(&mut item, "address", &text(c, "streetAddress"));
                set(&mut item, "postal_code", &text(c, "postalCode"));
                set(&mut item, "city", &text(c, "city"));
                set(&mut item, "region", &text(c, "territory"));
                set(&mut item, "country", &text(c, "country"));
                set(&mut item, "phone", &text(c, "tel"));
            }
            "passkey" => {
                if let Some(k) = passkey_from(c, item.created) {
                    if item.field_value("username").is_empty() {
                        set(&mut item, "username", &k.user_name);
                    }
                    if item.urls().is_empty() {
                        set(&mut item, "url", &format!("https://{}", k.rp_id));
                    }
                    item.passkeys.push(k);
                }
            }
            "note" => notes.push(text(c, "content")),
            "custom-fields" => add_custom(&mut item, c),
            _ => {}
        }
    }
    item.notes = notes.into_iter().filter(|n| !n.is_empty()).collect::<Vec<_>>().join("\n\n");
    if item.kind == ItemKind::Login {
        let urls: Vec<String> = it
            .get("scope")
            .and_then(|s| s.get("urls"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|u| u.as_str().map(String::from))
            .collect();
        for (n, u) in urls.iter().enumerate() {
            if n == 0 {
                set(&mut item, "url", u);
            } else {
                item.fields.push(Field::new("url", "Website", FieldKind::Url, u));
            }
        }
    }
    let empty = item.notes.is_empty() && item.passkeys.is_empty() && item.fields.iter().all(|f| f.value.is_empty());
    (!empty).then_some(item)
}

/// A CXF passkey, if it has everything needed and its key is a P-256 key
/// Lockwell can sign with.
fn passkey_from(c: &Value, created: u64) -> Option<crate::vault::Passkey> {
    use p256::pkcs8::DecodePrivateKey;
    let get = |k: &str| c.get(k).and_then(Value::as_str).unwrap_or("").trim_end_matches('=').to_string();
    let (credential_id, rp_id, user_handle, private_key) = (get("credentialId"), get("rpId"), get("userHandle"), get("key"));
    if credential_id.is_empty() || rp_id.is_empty() || user_handle.is_empty() {
        return None;
    }
    let der = zeroize::Zeroizing::new(B64URL.decode(&private_key).ok()?);
    p256::ecdsa::SigningKey::from_pkcs8_der(&der).ok()?;
    let mut k = crate::vault::Passkey::default();
    k.credential_id = credential_id;
    k.rp_id = rp_id.to_ascii_lowercase();
    k.user_handle = user_handle;
    k.user_name = get("username");
    k.user_display_name = get("userDisplayName");
    k.private_key = private_key;
    k.created = created;
    Some(k)
}

fn urlencode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// Read a CXF document (JSON) into new items for `vault_id`.
pub fn import(data: &[u8], vault_id: &str) -> Result<CxfImport, String> {
    let doc: Value = serde_json::from_slice(data).map_err(|_| "This isn't a Credential Exchange (CXF) file.".to_string())?;
    let accounts = doc.get("accounts").and_then(Value::as_array).ok_or("This isn't a Credential Exchange (CXF) file.")?;
    if doc.get("version").and_then(|v| v.get("major")).and_then(Value::as_u64).unwrap_or(1) != 1 {
        return Err("This CXF file is from a newer version of the format than Lockwell understands.".into());
    }
    let mut out = CxfImport { items: Vec::new(), skipped: 0 };
    for acc in accounts {
        // Which collection (folder or vault) each item was in, used as a tag.
        let mut in_collection = std::collections::HashMap::new();
        for c in acc.get("collections").and_then(Value::as_array).into_iter().flatten() {
            let title = c.get("title").and_then(Value::as_str).unwrap_or("");
            for li in c.get("items").and_then(Value::as_array).into_iter().flatten() {
                if let Some(id) = li.get("item").and_then(Value::as_str) {
                    in_collection.entry(id.to_string()).or_insert_with(|| title.to_string());
                }
            }
        }
        for it in acc.get("items").and_then(Value::as_array).into_iter().flatten() {
            let id = it.get("id").and_then(Value::as_str).unwrap_or("");
            match import_item(it, vault_id, in_collection.get(id).map(String::as_str)) {
                Some(item) => out.items.push(item),
                None => out.skipped += 1,
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::KdfParams;

    fn add(v: &mut Vault, kind: ItemKind, title: &str, values: &[(&str, &str)]) {
        let mut item = Item::default();
        item.vault_id = v.vaults[0].id.clone();
        item.kind = kind;
        item.title = title.into();
        item.fields = template(kind);
        for (k, val) in values {
            if let Some(f) = item.fields.iter_mut().find(|f| f.key == *k) {
                f.value = (*val).into();
            } else {
                item.fields.push(Field::new("", k, FieldKind::Concealed, val));
            }
        }
        v.add_item(item);
    }

    #[test]
    fn a_vault_survives_a_round_trip() {
        let mut v = Vault::create(b"cxf test", KdfParams::MIN, &["Personal"]).unwrap();
        add(&mut v, ItemKind::Login, "Mail", &[("username", "sam@example.invalid"), ("password", "pw-1"), ("url", "https://mail.example.com"), ("otp", "otpauth://totp/Mail?secret=JBSWY3DPEHPK3PXP&digits=8"), ("Recovery code", "r-123")]);
        add(&mut v, ItemKind::CreditCard, "Visa", &[("number", "4111 1111 1111 1111"), ("cardholder", "Sam Doe"), ("expiry", "03/2029"), ("cvv", "321")]);
        add(&mut v, ItemKind::Identity, "Home", &[("first_name", "Sam"), ("last_name", "Doe"), ("city", "Bern"), ("country", "CH"), ("phone", "+41 31 000 00 00")]);
        add(&mut v, ItemKind::ApiCredential, "Deploy", &[("credential", "tok-xyz"), ("username", "ci")]);
        add(&mut v, ItemKind::SecureNote, "Wi-Fi", &[]);
        v.items.iter_mut().find(|i| i.title == "Wi-Fi").unwrap().notes = "Network: Lumen".into();

        let doc = export(&v);
        assert_eq!(doc["version"]["major"], 1);
        let items = doc["accounts"][0]["items"].as_array().unwrap();
        assert_eq!(items.len(), 5);
        let mail = items.iter().find(|i| i["title"] == "Mail").unwrap();
        let types: Vec<&str> = mail["credentials"].as_array().unwrap().iter().map(|c| c["type"].as_str().unwrap()).collect();
        assert_eq!(types, ["basic-auth", "totp", "custom-fields"]);
        assert_eq!(mail["credentials"][1]["secret"], "JBSWY3DPEHPK3PXP");
        assert_eq!(mail["credentials"][1]["digits"], 8);
        assert_eq!(mail["scope"]["urls"][0], "https://mail.example.com");
        let visa = items.iter().find(|i| i["title"] == "Visa").unwrap();
        assert_eq!(visa["credentials"][0]["expiryDate"]["value"], "2029-03");
        assert_eq!(doc["accounts"][0]["collections"][0]["items"].as_array().unwrap().len(), 5);

        let back = import(serde_json::to_vec(&doc).unwrap().as_slice(), "v2").unwrap();
        assert_eq!((back.items.len(), back.skipped), (5, 0));
        let get = |t: &str| back.items.iter().find(|i| i.title == t).unwrap();
        let mail = get("Mail");
        assert_eq!((mail.kind, mail.field_value("password"), mail.field_value("url")), (ItemKind::Login, "pw-1", "https://mail.example.com"));
        assert_eq!(crate::totp::parse(mail.field_value("otp")).unwrap().digits, 8);
        assert!(mail.fields.iter().any(|f| f.label == "Recovery code" && f.value == "r-123"));
        assert_eq!(mail.tags, ["Personal"]);
        assert_eq!(get("Visa").field_value("expiry"), "03/2029");
        assert_eq!(get("Visa").field_value("cvv"), "321");
        assert_eq!(get("Home").field_value("city"), "Bern");
        assert_eq!(get("Home").field_value("last_name"), "Doe");
        assert_eq!(get("Deploy").field_value("credential"), "tok-xyz");
        assert_eq!((get("Wi-Fi").kind, get("Wi-Fi").notes.as_str()), (ItemKind::SecureNote, "Network: Lumen"));
    }

    #[test]
    fn passkeys_move_with_the_export_and_still_sign_in() {
        let mut v = Vault::create(b"cxf test", KdfParams::MIN, &["Personal"]).unwrap();
        let req = crate::passkey::CreateRequest {
            rp_id: None,
            rp_name: "Shop".into(),
            user_id: B64URL.encode(b"u9"),
            user_name: "sam".into(),
            user_display_name: "Sam".into(),
            challenge: B64URL.encode(b"c"),
            algorithms: vec![-7],
            exclude: vec![],
        };
        let (pk, _) = crate::passkey::create("https://shop.example", &req, []).unwrap();
        add(&mut v, ItemKind::Login, "Shop", &[("username", "sam")]);
        v.items[0].passkeys.push(pk.clone());
        let doc = export(&v);
        let back = import(serde_json::to_vec(&doc).unwrap().as_slice(), "v2").unwrap();
        let k = &back.items[0].passkeys[0];
        assert_eq!((k.credential_id.as_str(), k.rp_id.as_str(), k.user_handle.as_str()), (pk.credential_id.as_str(), "shop.example", pk.user_handle.as_str()));
        assert!(crate::passkey::assert(k, "https://shop.example", None, &B64URL.encode(b"x")).is_ok());
    }

    #[test]
    fn other_files_are_refused_and_unknown_items_skipped() {
        assert!(import(b"name,password\nx,y", "v").is_err());
        assert!(import(br#"{"version":{"major":2,"minor":0},"accounts":[]}"#, "v").is_err());
        let doc = br#"{"version":{"major":1,"minor":0},"accounts":[{"id":"QQ","username":"","email":"","collections":[],"items":[
            {"id":"AQ","title":"Only a passkey","credentials":[{"type":"passkey","credentialId":"AA","rpId":"example.com","username":"u","userDisplayName":"u","userHandle":"AA","key":"AA"}]},
            {"id":"Ag","title":"Login","credentials":[{"type":"basic-auth","username":{"fieldType":"string","value":"u"},"password":{"fieldType":"concealed-string","value":"p"}}],"scope":{"urls":["https://a.example","https://b.example"],"androidApps":[]}}]}]}"#;
        let r = import(doc, "v").unwrap();
        // The passkey's key isn't a usable P-256 key, so nothing is left of that item.
        assert_eq!((r.items.len(), r.skipped), (1, 1));
        assert_eq!(r.items[0].urls(), ["https://a.example", "https://b.example"]);
    }
}
