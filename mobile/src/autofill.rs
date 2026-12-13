//! Which logins Android autofill offers, and saving logins from it.
//!
//! Android tells Lockwell the app asking (its package name) and, inside a
//! browser, the website's domain. A website is matched like the browser
//! extension does (same host, or same registrable domain). An app is matched
//! by an `androidapp://<package>` address on the login, which Lockwell adds
//! when the person picks a login for that app once ("remember").
//!
//! An app installed from the Play Store can also be matched by its name: the
//! package `com.instagram.android` suggests logins for `instagram.com`. Apps
//! installed some other way (which could pick any name) only get logins the
//! person picked for them before.
//!
//! A page whose address imitates a site the person has a login for gets a
//! warning, and no suggestions.

use crate::core::{err, Res};
use lockwell_core::matching::{self, Match};
use lockwell_core::phishing;
use lockwell_core::totp;
use lockwell_core::vault::model::{now, template, Field, FieldKind, Item, ItemKind};
use lockwell_core::vault::Vault;
use serde::Serialize;
use zeroize::Zeroizing;

pub const APP_SCHEME: &str = "androidapp://";

/// Browsers: inside them, the website decides, not the app.
const BROWSERS: &[&str] = &[
    "com.android.chrome",
    "com.chrome.beta",
    "com.chrome.dev",
    "com.chrome.canary",
    "org.mozilla.firefox",
    "org.mozilla.firefox_beta",
    "org.mozilla.fenix",
    "com.microsoft.emmx",
    "com.brave.browser",
    "com.opera.browser",
    "com.opera.mini.native",
    "com.vivaldi.browser",
    "com.sec.android.app.sbrowser",
    "com.duckduckgo.mobile.android",
    "com.kiwibrowser.browser",
];

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub id: String,
    pub title: String,
    pub username: String,
    /// Shown on top: the login belongs to this site or app.
    pub matched: bool,
    /// Matched for certain (the website, or an app picked for this login
    /// before), not only guessed from the app's name.
    pub exact: bool,
    /// "Ask again": filling it needs the fingerprint or master password.
    pub reprompt: bool,
}

#[derive(Serialize, Debug)]
pub struct Offer {
    /// What is being filled: "example.com" or the app's package name.
    pub target: String,
    pub matches: Vec<Candidate>,
    /// Every other login, to pick from by hand.
    pub others: Vec<Candidate>,
    /// Set when the page imitates a site with a saved login.
    pub warning: Option<String>,
}

fn is_login(i: &Item) -> bool {
    !i.is_trashed()
        && i.kind == ItemKind::Login
        && (!i.field_value("username").is_empty() || i.primary_secret().is_some_and(|f| !f.value.is_empty()))
}

fn candidate(i: &Item, matched: bool, exact: bool) -> Candidate {
    Candidate { id: i.id.clone(), title: i.title.clone(), username: i.field_value("username").to_string(), matched, exact, reprompt: i.reprompt }
}

/// Words in package names that say nothing about the service.
const GENERIC: &[&str] = &[
    "com", "org", "net", "app", "apps", "android", "mobile", "client", "www", "io", "co", "uk", "de", "fr", "es", "it",
    "nl", "in", "us", "ma", "lite", "beta", "free", "pro", "plus", "main", "official", "prod", "release",
];

/// The distinctive words of a package name ("com.instagram.android" → ["instagram"]).
fn package_words(package: &str) -> Vec<String> {
    package
        .split(|c: char| c == '.' || c == '_')
        .map(str::to_ascii_lowercase)
        .filter(|w| w.len() >= 3 && !GENERIC.contains(&w.as_str()))
        .collect()
}

/// Whether a saved website plausibly belongs to the app `package`: the name of
/// its site ("instagram" in www.instagram.com) is one of the package's words.
fn site_fits_app(url: &str, words: &[String]) -> bool {
    let Some(o) = matching::parse(url) else { return false };
    let site = matching::site(&o.host);
    let name = site.split('.').next().unwrap_or("").to_ascii_lowercase();
    name.len() >= 3 && words.iter().any(|w| *w == name)
}

fn clean_domain(d: &str) -> String {
    d.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub fn is_browser(package: &str) -> bool {
    BROWSERS.contains(&package)
}

fn app_url(package: &str) -> String {
    format!("{APP_SCHEME}{package}")
}

/// The logins to offer for `package` / `web_domain`. `guess_apps` allows
/// matching an app by its name (only for apps from the Play Store).
pub fn offer(v: &Vault, package: &str, web_domain: &str, guess_apps: bool) -> Offer {
    let domain = clean_domain(web_domain);
    let logins: Vec<&Item> = v.active_items().filter(|i| is_login(i)).collect();
    // (how well, certain, item)
    let mut matches: Vec<(Match, bool, &Item)> = Vec::new();
    let target;
    let mut warning = None;
    if !domain.is_empty() {
        target = domain.clone();
        let page = format!("https://{domain}");
        for i in &logins {
            let urls = i.urls();
            if let Some(m) = matching::best_match(urls.iter().map(String::as_str), &page) {
                matches.push((m, true, i));
            }
        }
        if matches.is_empty() {
            let hosts: Vec<String> = logins.iter().flat_map(|i| i.urls()).filter_map(|u| matching::parse(&u).map(|o| o.host)).collect();
            if let Some(known) = phishing::imitated(&domain, hosts.iter().map(String::as_str)) {
                warning = Some(format!(
                    "{domain} looks like {known}, which you have a login for, but it isn't the same site. It may be a fake. Lockwell isn't suggesting logins here."
                ));
            }
        }
    } else {
        target = package.to_string();
        let want = app_url(package);
        let words = if guess_apps && !is_browser(package) { package_words(package) } else { Vec::new() };
        for i in &logins {
            let urls = i.urls();
            if urls.iter().any(|u| u.eq_ignore_ascii_case(&want)) {
                matches.push((Match::Exact, true, i));
            } else if !words.is_empty() && urls.iter().any(|u| site_fits_app(u, &words)) {
                matches.push((Match::SameSite, false, i));
            }
        }
    }
    matches.sort_by(|a, b| b.1.cmp(&a.1).then(b.0.cmp(&a.0)).then_with(|| b.2.updated.cmp(&a.2.updated)));
    let matched_ids: std::collections::HashSet<&str> = matches.iter().map(|(_, _, i)| i.id.as_str()).collect();
    let mut others: Vec<Candidate> = if warning.is_some() {
        Vec::new()
    } else {
        logins.iter().filter(|i| !matched_ids.contains(i.id.as_str())).map(|i| candidate(i, false, false)).collect()
    };
    others.sort_by_key(|c| c.title.to_lowercase());
    Offer { target, matches: matches.into_iter().map(|(_, exact, i)| candidate(i, true, exact)).collect(), others, warning }
}

/// What gets filled for one login.
pub struct Credentials {
    pub username: Zeroizing<String>,
    pub password: Zeroizing<String>,
    pub otp: Option<String>,
}

pub fn credentials(v: &Vault, id: &str) -> Res<Credentials> {
    let i = v.item(id).map_err(err)?;
    let otp = i
        .fields
        .iter()
        .find(|f| f.kind == FieldKind::Totp && !f.value.is_empty())
        .and_then(|f| totp::parse(&f.value))
        .map(|cfg| totp::totp_at(&cfg, now()));
    Ok(Credentials {
        username: Zeroizing::new(i.field_value("username").to_string()),
        password: Zeroizing::new(i.primary_secret().map(|f| f.value.clone()).unwrap_or_default()),
        otp,
    })
}

/// Remember that login `id` is for the app `package` (not for browsers).
pub fn remember_app(v: &mut Vault, id: &str, package: &str) -> Res<bool> {
    if package.is_empty() || is_browser(package) {
        return Ok(false);
    }
    let want = app_url(package);
    let item = v.item_mut(id).map_err(err)?;
    if item.urls().iter().any(|u| u.eq_ignore_ascii_case(&want)) {
        return Ok(false);
    }
    item.fields.push(Field::new("", "App", FieldKind::Url, &want));
    item.updated = now();
    Ok(true)
}

/// Save a login that was typed into an app or website. Updates the login with
/// the same username for that site or app, or adds a new one. Returns its id
/// and whether it was new.
pub fn save_login(v: &mut Vault, package: &str, web_domain: &str, username: &str, password: &str) -> Res<(String, bool)> {
    if password.is_empty() {
        return Err("There's no password to save.".into());
    }
    let offer = offer(v, package, web_domain, false);
    if offer.warning.is_some() {
        return Err("This page looks like a fake of a site you have a login for, so Lockwell won't save it.".into());
    }
    let same = offer.matches.iter().find(|c| c.username == username || (username.is_empty() && offer.matches.len() == 1));
    let t = now();
    if let Some(c) = same {
        let item = v.item_mut(&c.id).map_err(err)?;
        let old = item.primary_secret().map(|f| Zeroizing::new(f.value.clone())).unwrap_or_default();
        if old.as_str() == password {
            return Ok((c.id.clone(), false));
        }
        item.push_history(&old, t);
        if let Some(f) = item.fields.iter_mut().find(|f| f.key == "password") {
            f.value = password.to_string();
        }
        item.password_changed = t;
        item.updated = t;
        return Ok((c.id.clone(), false));
    }
    let domain = clean_domain(web_domain);
    let mut item = Item::default();
    item.vault_id = v.vaults.first().map(|m| m.id.clone()).ok_or("The vault has no vaults to save into.")?;
    item.kind = ItemKind::Login;
    item.title = if !domain.is_empty() { matching::title_for(&format!("https://{domain}")) } else { app_title(package) };
    item.fields = template(ItemKind::Login);
    for f in item.fields.iter_mut() {
        match f.key.as_str() {
            "username" => f.value = username.to_string(),
            "password" => f.value = password.to_string(),
            "url" if !domain.is_empty() => f.value = format!("https://{domain}"),
            "url" => f.value = app_url(package),
            _ => {}
        }
    }
    item.created = t;
    item.updated = t;
    item.password_changed = t;
    Ok((v.add_item(item), true))
}

/// "com.example.mail" → "Mail".
fn app_title(package: &str) -> String {
    let skip = ["com", "org", "net", "app", "android", "mobile", "www", "io"];
    let part = package.split('.').rev().find(|p| !p.is_empty() && !skip.contains(p)).unwrap_or("New login");
    let mut c = part.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => "New login".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lockwell_core::vault::KdfParams;

    fn login(v: &mut Vault, title: &str, user: &str, pw: &str, url: &str) -> String {
        let mut item = Item::default();
        item.vault_id = v.vaults[0].id.clone();
        item.kind = ItemKind::Login;
        item.title = title.into();
        item.fields = template(ItemKind::Login);
        for f in item.fields.iter_mut() {
            match f.key.as_str() {
                "username" => f.value = user.into(),
                "password" => f.value = pw.into(),
                "url" => f.value = url.into(),
                _ => {}
            }
        }
        v.add_item(item)
    }

    fn vault() -> Vault {
        let mut v = Vault::create(b"pw", KdfParams::MIN, &["Personal"]).unwrap();
        login(&mut v, "PayPal", "sam", "pp", "https://www.paypal.com");
        login(&mut v, "Mail", "sam@example.com", "mail", "https://mail.example.com");
        v
    }

    #[test]
    fn websites_match_by_site_and_fakes_get_a_warning() {
        let v = vault();
        let o = offer(&v, "com.android.chrome", "PayPal.com.", true);
        assert_eq!(o.matches.len(), 1);
        assert_eq!(o.matches[0].title, "PayPal");
        assert_eq!(o.others.len(), 1);
        assert!(o.warning.is_none());

        let fake = offer(&v, "com.android.chrome", "paypa1.com", true);
        assert!(fake.matches.is_empty() && fake.others.is_empty());
        assert!(fake.warning.unwrap().contains("paypal.com"));

        let other = offer(&v, "com.android.chrome", "news.example.org", true);
        assert!(other.matches.is_empty() && other.warning.is_none());
        assert_eq!(other.others.len(), 2);
    }

    #[test]
    fn apps_match_once_remembered() {
        let mut v = vault();
        let mail = v.active_items().find(|i| i.title == "Mail").unwrap().id.clone();
        assert!(offer(&v, "com.example.mail", "", false).matches.is_empty());
        assert!(remember_app(&mut v, &mail, "com.example.mail").unwrap());
        assert!(!remember_app(&mut v, &mail, "com.example.mail").unwrap());
        assert!(!remember_app(&mut v, &mail, "com.android.chrome").unwrap());
        let o = offer(&v, "com.example.mail", "", false);
        assert_eq!(o.matches.len(), 1);
        let c = credentials(&v, &o.matches[0].id).unwrap();
        assert_eq!((c.username.as_str(), c.password.as_str()), ("sam@example.com", "mail"));
        // The app address doesn't make it match websites.
        assert!(offer(&v, "com.android.chrome", "example.mail", true).matches.is_empty());
    }

    #[test]
    fn play_store_apps_are_matched_by_name() {
        let v = vault();
        // com.paypal.android.p2pmobile → www.paypal.com
        let o = offer(&v, "com.paypal.android.p2pmobile", "", true);
        assert_eq!(o.matches.len(), 1);
        assert_eq!(o.matches[0].title, "PayPal");
        assert!(!o.matches[0].exact);
        // Not for apps from elsewhere, and not for words that say nothing.
        assert!(offer(&v, "com.paypal.android.p2pmobile", "", false).matches.is_empty());
        assert!(offer(&v, "com.android.mail", "", true).matches.is_empty());
        assert!(offer(&v, "com.notpaypal.app", "", true).matches.is_empty());
        // A login picked for the app before comes first and is certain.
        let mut v = v;
        let mail = v.active_items().find(|i| i.title == "Mail").unwrap().id.clone();
        remember_app(&mut v, &mail, "com.paypal.android.p2pmobile").unwrap();
        let o = offer(&v, "com.paypal.android.p2pmobile", "", true);
        assert_eq!(o.matches.iter().map(|c| (c.title.as_str(), c.exact)).collect::<Vec<_>>(), vec![("Mail", true), ("PayPal", false)]);
    }

    #[test]
    fn saving_updates_the_same_login_or_adds_one() {
        let mut v = vault();
        let (id, new) = save_login(&mut v, "com.android.chrome", "www.paypal.com", "sam", "pp2").unwrap();
        assert!(!new);
        let item = v.item(&id).unwrap();
        assert_eq!(item.field_value("password"), "pp2");
        assert_eq!(item.history.len(), 1);

        let (id, new) = save_login(&mut v, "com.example.chat", "", "me", "secret").unwrap();
        assert!(new);
        let item = v.item(&id).unwrap();
        assert_eq!(item.title, "Chat");
        assert_eq!(item.urls(), vec!["androidapp://com.example.chat"]);
        assert_eq!(offer(&v, "com.example.chat", "", false).matches.len(), 1);

        assert!(save_login(&mut v, "com.android.chrome", "paypa1.com", "sam", "x").is_err());
        assert!(save_login(&mut v, "com.android.chrome", "a.example.org", "sam", "").is_err());
        let (_, new) = save_login(&mut v, "com.android.chrome", "shop.example.org", "", "pw").unwrap();
        assert!(new);
    }
}
