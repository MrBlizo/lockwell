//! Password health, computed locally: weak, reused and old passwords.
//! Only item ids, titles and scores leave this module — never a password.

use crate::vault::{Item, ItemKind};
use serde::Serialize;
use std::collections::HashMap;
use zeroize::Zeroizing;

/// zxcvbn scores 0–2 count as weak.
pub const WEAK_SCORE_MAX: u8 = 2;
/// A password unchanged for longer than this counts as old.
pub const OLD_AFTER_DAYS: u64 = 365;

#[derive(Serialize, Clone, Debug)]
pub struct Strength {
    pub score: u8,
    pub guesses_log10: f64,
    pub crack_time: String,
    pub warning: String,
    pub suggestions: Vec<String>,
}

/// zxcvbn strength estimate. `context` are words (title, username...) that
/// make a password weaker when it contains them.
pub fn strength(password: &str, context: &[&str]) -> Strength {
    if password.is_empty() {
        return Strength { score: 0, guesses_log10: 0.0, crack_time: "instantly".into(), warning: String::new(), suggestions: vec![] };
    }
    // zxcvbn's cost grows with length; nobody types more than this.
    let capped: Zeroizing<String> = Zeroizing::new(password.chars().take(256).collect());
    let e = zxcvbn::zxcvbn(&capped, context);
    let (warning, suggestions) = match e.feedback() {
        Some(fb) => (
            fb.warning().map(|w| w.to_string()).unwrap_or_default(),
            fb.suggestions().iter().map(|s| s.to_string()).collect(),
        ),
        None => (String::new(), vec![]),
    };
    Strength {
        score: u8::from(e.score()),
        guesses_log10: e.guesses_log10(),
        crack_time: e.crack_times().offline_slow_hashing_1e4_per_second().to_string(),
        warning,
        suggestions,
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct HealthEntry {
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub kind: ItemKind,
    pub detail: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct ReusedGroup {
    pub count: usize,
    pub items: Vec<HealthEntry>,
}

/// Logins saved more than once: same website, username, password and
/// one-time-password secret. `items[0]` is the one kept (the newest).
#[derive(Serialize, Clone, Debug)]
pub struct DuplicateGroup {
    pub items: Vec<HealthEntry>,
}

#[derive(Serialize, Clone, Debug)]
pub struct HealthReport {
    pub checked: usize,
    pub score: u8,
    pub weak: Vec<HealthEntry>,
    pub reused: Vec<ReusedGroup>,
    pub old: Vec<HealthEntry>,
    pub duplicates: Vec<DuplicateGroup>,
}

fn entry(item: &Item, detail: String) -> HealthEntry {
    HealthEntry { id: item.id.clone(), title: item.title.clone(), subtitle: item.subtitle(), kind: item.kind, detail }
}

pub fn report(items: &[Item], now: u64) -> HealthReport {
    let candidates: Vec<&Item> = items
        .iter()
        .filter(|i| matches!(i.kind, ItemKind::Login | ItemKind::ApiCredential))
        .filter(|i| i.primary_secret().map(|f| !f.value.is_empty()).unwrap_or(false))
        .collect();

    let mut weak = Vec::new();
    let mut old = Vec::new();
    let mut by_password: HashMap<&str, Vec<&Item>> = HashMap::new();
    for item in &candidates {
        let pw = item.primary_secret().map(|f| f.value.as_str()).unwrap_or("");
        let s = strength(pw, &[item.title.as_str(), item.field_value("username")]);
        if s.score <= WEAK_SCORE_MAX {
            let label = ["Very weak", "Very weak", "Weak"][s.score as usize];
            weak.push(entry(item, format!("{label} — could be cracked in {}", s.crack_time)));
        }
        let changed = if item.password_changed > 0 { item.password_changed } else { item.created };
        let days = now.saturating_sub(changed) / 86_400;
        if changed > 0 && days > OLD_AFTER_DAYS {
            old.push(entry(item, format!("Unchanged for {days} days")));
        }
        by_password.entry(pw).or_default().push(item);
    }
    let mut reused: Vec<ReusedGroup> = by_password
        .into_values()
        .filter(|g| g.len() > 1)
        .map(|g| ReusedGroup {
            count: g.len(),
            items: g.iter().map(|i| entry(i, format!("Same password as {} other item(s)", g.len() - 1))).collect(),
        })
        .collect();
    reused.sort_by(|a, b| b.count.cmp(&a.count).then(a.items[0].title.cmp(&b.items[0].title)));
    weak.sort_by(|a, b| a.title.to_lowercase().cmp(&b.title.to_lowercase()));
    old.sort_by(|a, b| a.title.to_lowercase().cmp(&b.title.to_lowercase()));

    let reused_items: usize = reused.iter().map(|g| g.count).sum();
    let checked = candidates.len();
    let score = if checked == 0 {
        100
    } else {
        let problems = weak.len() as f64 + reused_items as f64 * 0.75 + old.len() as f64 * 0.4;
        (100.0 - (problems / checked as f64 * 100.0)).clamp(0.0, 100.0).round() as u8
    };
    let duplicates = duplicates(items)
        .into_iter()
        .map(|g| DuplicateGroup { items: g.iter().enumerate().map(|(n, i)| entry(i, if n == 0 { "Kept (the newest)" } else { "Merged into it" }.into())).collect() })
        .collect();
    HealthReport { checked, score, weak, reused, old, duplicates }
}

/// The website a login is for (its first address, by registrable domain).
fn login_site(item: &Item) -> Option<String> {
    let url = item.urls().into_iter().next()?;
    let o = crate::matching::parse(&url)?;
    Some(format!("{}://{}", o.scheme, crate::matching::site(&o.host)))
}

/// Groups of logins that are the same login saved more than once, newest
/// first in each group. Items with files or passkeys are left out: merging
/// them would lose what only they hold.
pub fn duplicates(items: &[Item]) -> Vec<Vec<&Item>> {
    let mut groups: HashMap<(String, String, &str, Vec<&str>), Vec<&Item>> = HashMap::new();
    for i in items.iter().filter(|i| i.kind == ItemKind::Login && !i.is_trashed() && i.attachments.is_empty() && i.passkeys.is_empty()) {
        let pw = i.field_value("password");
        let Some(site) = login_site(i) else { continue };
        if pw.is_empty() {
            continue;
        }
        let totp: Vec<&str> = i.fields.iter().filter(|f| f.kind == crate::vault::FieldKind::Totp).map(|f| f.value.trim()).filter(|v| !v.is_empty()).collect();
        let key = (site, i.field_value("username").trim().to_lowercase(), pw, totp);
        groups.entry(key).or_default().push(i);
    }
    let mut out: Vec<Vec<&Item>> = groups.into_values().filter(|g| g.len() > 1).collect();
    for g in out.iter_mut() {
        g.sort_by(|a, b| b.updated.cmp(&a.updated).then(a.id.cmp(&b.id)));
    }
    out.sort_by(|a, b| a[0].title.to_lowercase().cmp(&b[0].title.to_lowercase()));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{template, Item};

    fn login(title: &str, pw: &str, changed: u64) -> Item {
        let mut fields = template(ItemKind::Login);
        for f in fields.iter_mut() {
            if f.key == "password" {
                f.value = pw.into();
            }
        }
        Item {
            id: title.into(),
            vault_id: "v".into(),
            kind: ItemKind::Login,
            title: title.into(),
            favorite: false,
            tags: vec![],
            notes: String::new(),
            fields,
            created: changed,
            updated: changed,
            password_changed: changed,
            trashed: 0,
            history: Vec::new(),
            attachments: Vec::new(),
            passkeys: Vec::new(),
            reprompt: false,
        }
    }

    fn with_url(mut i: Item, url: &str, user: &str) -> Item {
        for f in i.fields.iter_mut() {
            match f.key.as_str() {
                "url" => f.value = url.into(),
                "username" => f.value = user.into(),
                _ => {}
            }
        }
        i
    }

    #[test]
    fn finds_duplicate_logins() {
        let pw = "Vq7#mZ2!rLp9@xK4wT";
        let items = vec![
            with_url(login("A", pw, 10), "https://www.example.com/login", "Sam"),
            with_url(login("B", pw, 30), "https://accounts.example.com", "sam "),
            with_url(login("C", pw, 20), "https://example.org", "sam"),
            with_url(login("D", "other password 1!", 40), "https://example.com", "sam"),
        ];
        let d = duplicates(&items);
        assert_eq!(d.len(), 1);
        // Newest first: it is the one kept.
        assert_eq!(d[0].iter().map(|i| i.id.as_str()).collect::<Vec<_>>(), vec!["B", "A"]);
        // One with a passkey isn't merged away.
        let mut with_key = items.clone();
        with_key[0].passkeys.push(crate::vault::Passkey::default());
        assert!(duplicates(&with_key).is_empty());
    }

    #[test]
    fn finds_weak_reused_and_old() {
        let now = 2_000_000_000;
        let items = vec![
            login("A", "password1", now),
            login("B", "Vq7#mZ2!rLp9@xK4wT", now),
            login("C", "Vq7#mZ2!rLp9@xK4wT", now),
            login("D", "Tz8&uN3$eRb6^yH1qJ", now - 400 * 86_400),
        ];
        let r = report(&items, now);
        assert_eq!(r.checked, 4);
        assert_eq!(r.weak.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(), vec!["A"]);
        assert_eq!(r.reused.len(), 1);
        assert_eq!(r.reused[0].count, 2);
        assert_eq!(r.old.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(), vec!["D"]);
        assert!(r.score < 100);
    }
}
