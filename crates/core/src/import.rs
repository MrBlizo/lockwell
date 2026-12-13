//! Import logins from the CSV exports of other password managers and browsers.
//! Columns are matched by name, so small differences between versions of an
//! export still work.

use crate::vault::{new_id, now, template, Field, FieldKind, Item, ItemKind};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CsvSource {
    Auto,
    OnePassword,
    Bitwarden,
    Chrome,
    Firefox,
}

#[derive(Debug, Serialize)]
pub struct ImportResult {
    pub imported: usize,
    pub skipped: usize,
    pub detected: CsvSource,
}

fn col(headers: &[String], names: &[&str]) -> Option<usize> {
    names.iter().find_map(|n| headers.iter().position(|h| h == n))
}

fn detect(headers: &[String]) -> CsvSource {
    let has = |n: &str| headers.iter().any(|h| h == n);
    if has("login_password") || has("login_uri") {
        CsvSource::Bitwarden
    } else if has("httprealm") || has("formactionorigin") || has("timepasswordchanged") {
        CsvSource::Firefox
    } else if has("otpauth") || has("archived") || (has("title") && has("password")) {
        CsvSource::OnePassword
    } else {
        CsvSource::Chrome
    }
}

fn host_of(url: &str) -> String {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit('@').next().unwrap_or(host);
    host.split(':').next().unwrap_or("").trim_start_matches("www.").to_string()
}

fn truthy(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "y")
}

/// Parse a CSV export into new items for `vault_id`.
pub fn parse_csv(data: &[u8], source: CsvSource, vault_id: &str) -> Result<(Vec<Item>, usize, CsvSource), String> {
    let data = data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(data);
    let mut rdr = csv::ReaderBuilder::new().flexible(true).has_headers(true).from_reader(data);
    let headers: Vec<String> = rdr
        .headers()
        .map_err(|e| format!("This doesn't look like a CSV file: {e}"))?
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();
    let source = if source == CsvSource::Auto { detect(&headers) } else { source };

    let c_title = col(&headers, &["title", "name"]);
    let c_url = col(&headers, &["url", "login_uri", "website", "urls"]);
    let c_user = col(&headers, &["username", "login_username", "user", "email"]);
    let c_pass = col(&headers, &["password", "login_password"]);
    let c_otp = col(&headers, &["otpauth", "login_totp", "totp", "one-time password", "otp"]);
    let c_notes = col(&headers, &["notes", "note", "notesplain"]);
    let c_fav = col(&headers, &["favorite", "favourite"]);
    let c_tags = col(&headers, &["tags"]);
    let c_folder = col(&headers, &["folder"]);
    let c_type = col(&headers, &["type"]);
    let c_fields = col(&headers, &["fields"]);
    let c_archived = col(&headers, &["archived"]);
    let c_changed = col(&headers, &["timepasswordchanged"]);

    if c_pass.is_none() && c_notes.is_none() {
        return Err("The file has no password or notes column, so there is nothing to import.".into());
    }

    let mut items = Vec::new();
    let mut skipped = 0;
    let t = now();
    for rec in rdr.records() {
        let rec = match rec {
            Ok(r) => r,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        let get = |c: Option<usize>| -> Zeroizing<String> {
            Zeroizing::new(c.and_then(|i| rec.get(i)).unwrap_or("").trim().to_string())
        };
        if c_archived.map(|_| truthy(&get(c_archived))).unwrap_or(false) {
            skipped += 1;
            continue;
        }
        let url = get(c_url);
        let username = get(c_user);
        let password = get(c_pass);
        let notes = get(c_notes);
        let mut title = get(c_title).to_string();
        if title.is_empty() {
            title = host_of(&url);
        }
        if title.is_empty() {
            title = if username.is_empty() { "Imported item".into() } else { username.to_string() };
        }
        let kind_hint = get(c_type).to_ascii_lowercase();
        let is_note = kind_hint == "note" || kind_hint == "securenote" || (password.is_empty() && url.is_empty() && username.is_empty() && !notes.is_empty());
        if password.is_empty() && username.is_empty() && notes.is_empty() && url.is_empty() {
            skipped += 1;
            continue;
        }

        let kind = if is_note { ItemKind::SecureNote } else { ItemKind::Login };
        let mut fields = template(kind);
        for f in fields.iter_mut() {
            match f.key.as_str() {
                "username" => f.value = username.to_string(),
                "password" => f.value = password.to_string(),
                "url" => f.value = url.split([',', ' ']).next().unwrap_or("").to_string(),
                "otp" => f.value = get(c_otp).to_string(),
                _ => {}
            }
        }
        // Extra URLs (1Password can export several, comma separated).
        for extra in url.split([',', ' ']).skip(1).filter(|u| !u.is_empty()) {
            fields.push(Field::new("url", "Website", FieldKind::Url, extra));
        }
        // Bitwarden custom fields: "name: value" per line.
        for line in get(c_fields).lines() {
            if let Some((k, v)) = line.split_once(": ") {
                fields.push(Field::new("", k.trim(), FieldKind::Text, v.trim()));
            }
        }
        let mut tags: Vec<String> = get(c_tags)
            .split([',', ';'])
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let folder = get(c_folder);
        if !folder.is_empty() {
            tags.push(folder.to_string());
        }
        let changed = c_changed
            .and_then(|_| get(c_changed).parse::<u64>().ok())
            .map(|ms| ms / 1000)
            .filter(|s| *s > 0)
            .unwrap_or(t);
        items.push(Item {
            id: new_id(),
            vault_id: vault_id.into(),
            kind,
            title,
            favorite: truthy(&get(c_fav)),
            tags,
            notes: notes.to_string(),
            fields,
            created: t,
            updated: t,
            password_changed: changed,
            trashed: 0,
            history: Vec::new(),
            attachments: Vec::new(),
            passkeys: Vec::new(),
            reprompt: false,
        });
    }
    Ok((items, skipped, source))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chrome_csv() {
        let csv = "name,url,username,password,note\nexample.invalid,https://example.invalid/login,test-user,test-pass-1,\n,https://www.sample.invalid/,u2,p2,hello\n";
        let (items, skipped, src) = parse_csv(csv.as_bytes(), CsvSource::Auto, "v1").unwrap();
        assert_eq!(src, CsvSource::Chrome);
        assert_eq!((items.len(), skipped), (2, 0));
        assert_eq!(items[0].field_value("password"), "test-pass-1");
        assert_eq!(items[1].title, "sample.invalid");
        assert_eq!(items[1].notes, "hello");
    }

    #[test]
    fn bitwarden_csv() {
        let csv = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nWork,1,login,Test Wiki,,\"Team: blue\",0,https://wiki.invalid,tester,pw-xyz,JBSWY3DPEHPK3PXP\n,,note,Test Note,some text,,0,,,,\n";
        let (items, _, src) = parse_csv(csv.as_bytes(), CsvSource::Auto, "v1").unwrap();
        assert_eq!(src, CsvSource::Bitwarden);
        assert_eq!(items.len(), 2);
        assert!(items[0].favorite);
        assert_eq!(items[0].tags, vec!["Work".to_string()]);
        assert_eq!(items[0].field_value("otp"), "JBSWY3DPEHPK3PXP");
        assert!(items[0].fields.iter().any(|f| f.label == "Team" && f.value == "blue"));
        assert_eq!(items[1].kind, ItemKind::SecureNote);
    }

    #[test]
    fn firefox_and_onepassword_csv() {
        let ff = "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\n\"https://shop.invalid\",\"me\",\"pw\",,\"\",\"{x}\",\"1600000000000\",\"1600000000000\",\"1600000000000\"\n";
        let (items, _, src) = parse_csv(ff.as_bytes(), CsvSource::Auto, "v").unwrap();
        assert_eq!(src, CsvSource::Firefox);
        assert_eq!(items[0].title, "shop.invalid");
        assert_eq!(items[0].password_changed, 1_600_000_000);

        let op = "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\nTest Login,https://a.invalid,user,pw,,false,false,\"x,y\",n\nOld,https://b.invalid,u,p,,false,true,,\n";
        let (items, skipped, src) = parse_csv(op.as_bytes(), CsvSource::Auto, "v").unwrap();
        assert_eq!(src, CsvSource::OnePassword);
        assert_eq!((items.len(), skipped), (1, 1));
        assert_eq!(items[0].tags, vec!["x".to_string(), "y".to_string()]);
    }
}
