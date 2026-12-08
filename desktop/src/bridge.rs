//! Answers the browser extension (requests arrive through `lockwell-host.exe`).
//!
//! Rules:
//! * Only Lockwell's own extension ID is answered, and only when browser
//!   integration is turned on in Settings.
//! * A browser must be paired first: the person approves it in Lockwell after
//!   comparing a 6-digit code. Only the SHA-256 of its key is stored.
//! * Logins are only listed and filled for the page they were saved for
//!   (same host or same registrable domain, never an https login on http).
//! * Nothing is returned while Lockwell is locked.

use crate::commands::AppState;
use crate::store::PairedBrowser;
use lockwell_core::bridge::{self, AppState as BridgeState, CardItem, ErrorCode, HostEnvelope, IdentityItem, MatchItem, Request, Response};
use lockwell_core::matching;
use lockwell_core::totp;
use lockwell_core::vault::{new_id, now, template, ItemKind};
use serde::Serialize;
use zeroize::Zeroizing;

/// A pairing request waiting for the person.
#[derive(Clone, Debug)]
pub struct PendingPair {
    pub id: String,
    pub key_hash: [u8; 32],
    pub client: String,
    pub code: String,
    pub created: u64,
    /// None while waiting; Some(false) once refused (kept briefly so the extension learns).
    pub decided: Option<bool>,
}

/// What the window is told about a pairing request.
#[derive(Clone, Debug, Serialize)]
pub struct PairRequestView {
    pub id: String,
    pub client: String,
    pub code: String,
}

pub enum Notice {
    PairRequest(PairRequestView),
    VaultChanged,
    /// Copy this to the clipboard the way the app does (kept out of clipboard
    /// history and cloud clipboard, cleared after the set time).
    CopySecret(Zeroizing<String>),
}

const PENDING_SECS: u64 = 180;
const MAX_PENDING: usize = 3;
const MAX_PASSWORD: usize = 4096;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).filter_map(|i| u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()).collect()
}

/// The paired browser a key belongs to, if any.
fn paired_index(st: &AppState, key: &[u8]) -> Option<usize> {
    st.settings().paired_browsers.iter().position(|b| bridge::key_matches(key, &unhex(&b.key_hash)))
}

fn state_of(st: &AppState) -> BridgeState {
    if st.is_unlocked() {
        BridgeState::Unlocked
    } else if st.vault_file().exists() {
        BridgeState::Locked
    } else {
        BridgeState::Setup
    }
}

/// Record that a paired browser was used (saved at most once a day).
fn touch(st: &AppState, index: usize) {
    let t = now();
    let mut s = st.settings();
    if let Some(b) = s.paired_browsers.get_mut(index) {
        let day_changed = b.last_used / 86_400 != t / 86_400;
        b.last_used = t;
        st.replace_settings(s, day_changed);
    }
}

pub fn handle(st: &AppState, env: HostEnvelope, notify: &dyn Fn(Notice)) -> Response {
    if !bridge::allowed_extension(&env.extension) {
        return Response::error(ErrorCode::Denied, "This extension isn't allowed to use Lockwell.");
    }
    if env.msg.v != bridge::PROTOCOL_VERSION {
        return Response::error(ErrorCode::BadRequest, "Update the Lockwell extension and app to the same version.");
    }
    if !st.settings().browser_integration {
        return Response::error(ErrorCode::Denied, "Browser integration is turned off in Lockwell's settings.");
    }
    let key = env.msg.key.as_deref().and_then(bridge::decode_key);
    let paired = key.as_ref().and_then(|k| paired_index(st, k));

    match env.msg.req {
        Request::Status | Request::Launch => Response::Status { state: state_of(st), paired: paired.is_some() },
        Request::Pair { client } => {
            let Some(key) = key else {
                return Response::error(ErrorCode::BadRequest, "A pairing key is missing.");
            };
            if paired.is_some() {
                return Response::Status { state: state_of(st), paired: true };
            }
            pair(st, &key, &client, notify)
        }
        _ if key.is_none() || paired.is_none() => {
            Response::error(ErrorCode::NotPaired, "Pair this browser with Lockwell first.")
        }
        req => {
            touch(st, paired.unwrap_or(0));
            if !st.is_unlocked() {
                return Response::error(ErrorCode::Locked, "Lockwell is locked. Unlock it to fill passwords.");
            }
            match req {
                Request::Matches { origin } => matches(st, &origin),
                Request::Fill { origin, item_id } => fill(st, &origin, &item_id),
                Request::Save { origin, username, password } => {
                    let r = save(st, &origin, &username, Zeroizing::new(password));
                    if matches!(r, Response::Saved { .. }) {
                        notify(Notice::VaultChanged);
                    }
                    r
                }
                Request::Generate => {
                    let password = st.settings().generator.generate(false).to_string();
                    notify(Notice::CopySecret(Zeroizing::new(password.clone())));
                    Response::Generated { password }
                }
                Request::Suggest { origin } => {
                    if matching::parse(&origin).is_none() {
                        return Response::error(ErrorCode::BadRequest, "Lockwell only suggests passwords on websites.");
                    }
                    Response::Generated { password: st.settings().generator.generate(false).to_string() }
                }
                Request::ListCards => list_cards(st),
                Request::FillCard { origin, item_id } => fill_card(st, &origin, &item_id),
                Request::ListIdentities => list_identities(st),
                Request::FillIdentity { origin, item_id } => fill_identity(st, &origin, &item_id),
                Request::SiteCheck { origin } => site_check(st, &origin),
                Request::CheckPassword { origin, password } => check_password(st, &origin, &Zeroizing::new(password)),
                Request::Status | Request::Pair { .. } | Request::Launch => unreachable!(),
            }
        }
    }
}

fn pair(st: &AppState, key: &[u8], client: &str, notify: &dyn Fn(Notice)) -> Response {
    let hash = bridge::key_hash(key);
    let t = now();
    let mut pending = st.pending_pairs.lock().unwrap_or_else(|p| p.into_inner());
    pending.retain(|p| t.saturating_sub(p.created) < PENDING_SECS);
    if let Some(i) = pending.iter().position(|p| p.key_hash == hash) {
        return match pending[i].decided {
            Some(false) => {
                pending.remove(i);
                Response::error(ErrorCode::Denied, "Pairing was declined in Lockwell.")
            }
            _ => Response::Pending { code: pending[i].code.clone() },
        };
    }
    if pending.iter().filter(|p| p.decided.is_none()).count() >= MAX_PENDING {
        return Response::error(ErrorCode::Denied, "Too many pairing requests. Try again in a few minutes.");
    }
    let client: String = client.chars().filter(|c| !c.is_control()).take(40).collect();
    let client = if client.trim().is_empty() { "Browser".to_string() } else { client.trim().to_string() };
    let p = PendingPair { id: new_id(), key_hash: hash, client, code: bridge::pairing_code(key), created: t, decided: None };
    notify(Notice::PairRequest(PairRequestView { id: p.id.clone(), client: p.client.clone(), code: p.code.clone() }));
    let code = p.code.clone();
    pending.push(p);
    Response::Pending { code }
}

/// The person approved or refused a pairing request in the window.
pub fn decide(st: &AppState, id: &str, approve: bool) -> Result<(), String> {
    let mut pending = st.pending_pairs.lock().unwrap_or_else(|p| p.into_inner());
    let i = pending.iter().position(|p| p.id == id && p.decided.is_none()).ok_or("That request has expired. Ask again from the browser.")?;
    if approve {
        let p = pending.remove(i);
        drop(pending);
        let mut s = st.settings();
        let t = now();
        s.paired_browsers.push(PairedBrowser { name: p.client, key_hash: hex(&p.key_hash), added: t, last_used: t });
        st.replace_settings(s, true);
    } else {
        pending[i].decided = Some(false);
    }
    Ok(())
}

fn matches(st: &AppState, origin: &str) -> Response {
    if matching::parse(origin).is_none() {
        return Response::Matches { items: vec![] };
    }
    st.with_vault_ro(|v| {
        let mut items: Vec<MatchItem> = v
            .active_items()
            .filter(|i| i.kind == ItemKind::Login)
            .filter_map(|i| {
                let urls = i.urls();
                let m = matching::best_match(urls.iter().map(String::as_str), origin)?;
                Some(MatchItem {
                    id: i.id.clone(),
                    title: i.title.clone(),
                    username: i.field_value("username").to_string(),
                    exact: m == matching::Match::Exact,
                    has_totp: i.fields.iter().any(|f| f.kind == lockwell_core::vault::FieldKind::Totp && !f.value.is_empty()),
                })
            })
            .collect();
        items.sort_by(|a, b| b.exact.cmp(&a.exact).then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase())));
        Response::Matches { items }
    })
    .unwrap_or_else(|e| Response::error(ErrorCode::Locked, e))
}

/// The sites (registrable domains) a login is saved for.
fn login_sites(i: &lockwell_core::vault::Item) -> Vec<String> {
    let mut sites: Vec<String> = i.urls().iter().filter_map(|u| matching::parse(u)).map(|o| matching::site(&o.host)).collect();
    sites.dedup();
    sites
}

/// The site `page_host` imitates, among those of saved logins, unless the page
/// has a login of its own.
fn imitated_site(v: &lockwell_core::vault::Vault, origin: &str, page_host: &str) -> Option<String> {
    let logins: Vec<_> = v.active_items().filter(|i| i.kind == ItemKind::Login).collect();
    if logins.iter().any(|i| matching::best_match(i.urls().iter().map(String::as_str), origin).is_some()) {
        return None;
    }
    let sites: Vec<String> = logins.iter().flat_map(|i| login_sites(i)).collect();
    lockwell_core::phishing::imitated(page_host, sites.iter().map(String::as_str)).map(str::to_string)
}

fn site_check(st: &AppState, origin: &str) -> Response {
    let Some(page) = matching::parse(origin) else { return Response::SiteCheck { imitates: None } };
    st.with_vault_ro(|v| Response::SiteCheck { imitates: imitated_site(v, origin, &page.host) })
        .unwrap_or_else(|e| Response::error(ErrorCode::Locked, e))
}

fn check_password(st: &AppState, origin: &str, password: &str) -> Response {
    let Some(page) = matching::parse(origin) else { return Response::PasswordCheck { elsewhere: vec![], imitates: None } };
    if password.chars().count() < 6 {
        return Response::PasswordCheck { elsewhere: vec![], imitates: None };
    }
    st.with_vault_ro(|v| {
        let owners: Vec<_> = v
            .active_items()
            .filter(|i| i.kind == ItemKind::Login && !i.field_value("password").is_empty())
            .filter(|i| bool::from(subtle::ConstantTimeEq::ct_eq(i.field_value("password").as_bytes(), password.as_bytes())))
            .collect();
        // Typed where it belongs (or on one of several sites sharing it): fine.
        if owners.is_empty() || owners.iter().any(|i| matching::best_match(i.urls().iter().map(String::as_str), origin).is_some()) {
            return Response::PasswordCheck { elsewhere: vec![], imitates: None };
        }
        let mut elsewhere: Vec<String> = owners.iter().flat_map(|i| login_sites(i)).collect();
        elsewhere.sort();
        elsewhere.dedup();
        if elsewhere.is_empty() {
            // Saved without a website: say which login it is.
            elsewhere = owners.iter().map(|i| i.title.clone()).collect();
        }
        elsewhere.truncate(3);
        let imitates = lockwell_core::phishing::imitated(&page.host, elsewhere.iter().map(String::as_str))
            .map(str::to_string)
            .or_else(|| imitated_site(v, origin, &page.host));
        Response::PasswordCheck { elsewhere, imitates }
    })
    .unwrap_or_else(|e| Response::error(ErrorCode::Locked, e))
}

fn list_cards(st: &AppState) -> Response {
    st.with_vault_ro(|v| {
        let mut items: Vec<CardItem> = v
            .active_items()
            .filter(|i| i.kind == ItemKind::CreditCard)
            .map(|i| {
                let digits: String = i.field_value("number").chars().filter(|c| c.is_ascii_digit()).collect();
                CardItem {
                    id: i.id.clone(),
                    title: i.title.clone(),
                    last4: if digits.len() >= 4 { digits[digits.len() - 4..].to_string() } else { String::new() },
                    cardholder: i.field_value("cardholder").to_string(),
                }
            })
            .collect();
        items.sort_by(|a, b| a.title.to_lowercase().cmp(&b.title.to_lowercase()));
        Response::Cards { items }
    })
    .unwrap_or_else(|e| Response::error(ErrorCode::Locked, e))
}

fn fill_card(st: &AppState, origin: &str, item_id: &str) -> Response {
    // Card details only go to pages the browser loaded over https.
    if !origin.starts_with("https://") || matching::parse(origin).is_none() {
        return Response::error(ErrorCode::BadRequest, "Lockwell only fills cards on secure (https) pages.");
    }
    st.with_vault_ro(|v| match v.item(item_id) {
        Ok(i) if i.kind == ItemKind::CreditCard && !i.is_trashed() => {
            let (exp_month, exp_year) = bridge::split_expiry(i.field_value("expiry"));
            Response::Card {
                cardholder: i.field_value("cardholder").to_string(),
                number: i.field_value("number").chars().filter(|c| c.is_ascii_digit()).collect(),
                exp_month,
                exp_year,
                cvv: i.field_value("cvv").to_string(),
            }
        }
        _ => Response::error(ErrorCode::NoMatch, "That card is no longer in Lockwell."),
    })
    .unwrap_or_else(|e| Response::error(ErrorCode::Locked, e))
}

fn list_identities(st: &AppState) -> Response {
    st.with_vault_ro(|v| {
        let mut items: Vec<IdentityItem> = v
            .active_items()
            .filter(|i| i.kind == ItemKind::Identity)
            .map(|i| IdentityItem { id: i.id.clone(), title: i.title.clone(), name: i.subtitle() })
            .collect();
        items.sort_by(|a, b| a.title.to_lowercase().cmp(&b.title.to_lowercase()));
        Response::Identities { items }
    })
    .unwrap_or_else(|e| Response::error(ErrorCode::Locked, e))
}

fn fill_identity(st: &AppState, origin: &str, item_id: &str) -> Response {
    if matching::parse(origin).is_none() {
        return Response::error(ErrorCode::BadRequest, "Lockwell only fills forms on websites.");
    }
    st.with_vault_ro(|v| match v.item(item_id) {
        Ok(i) if i.kind == ItemKind::Identity && !i.is_trashed() => {
            let f = |k: &str| i.field_value(k).trim().to_string();
            Response::Identity {
                first_name: f("first_name"),
                last_name: f("last_name"),
                email: f("email"),
                phone: f("phone"),
                street: f("address"),
                city: f("city"),
                region: f("region"),
                postal_code: f("postal_code"),
                country: f("country"),
            }
        }
        _ => Response::error(ErrorCode::NoMatch, "That identity is no longer in Lockwell."),
    })
    .unwrap_or_else(|e| Response::error(ErrorCode::Locked, e))
}

fn fill(st: &AppState, origin: &str, item_id: &str) -> Response {
    st.with_vault_ro(|v| {
        let Ok(item) = v.item(item_id) else {
            return Response::error(ErrorCode::NoMatch, "That login is no longer in Lockwell.");
        };
        if item.is_trashed() || item.kind != ItemKind::Login {
            return Response::error(ErrorCode::NoMatch, "That login is no longer in Lockwell.");
        }
        let urls = item.urls();
        if matching::best_match(urls.iter().map(String::as_str), origin).is_none() {
            return Response::error(ErrorCode::NoMatch, "That login isn't saved for this website.");
        }
        let totp = item
            .fields
            .iter()
            .find(|f| f.kind == lockwell_core::vault::FieldKind::Totp && !f.value.is_empty())
            .and_then(|f| totp::parse(&f.value))
            .map(|cfg| totp::totp_at(&cfg, now()));
        Response::Credentials {
            username: item.field_value("username").to_string(),
            password: item.field_value("password").to_string(),
            totp,
        }
    })
    .unwrap_or_else(|e| Response::error(ErrorCode::Locked, e))
}

fn save(st: &AppState, origin: &str, username: &str, password: Zeroizing<String>) -> Response {
    let Some(o) = matching::parse(origin) else {
        return Response::error(ErrorCode::BadRequest, "Logins can only be saved from http and https pages.");
    };
    if password.is_empty() || password.len() > MAX_PASSWORD || username.len() > 1024 {
        return Response::error(ErrorCode::BadRequest, "That login can't be saved.");
    }
    let site_url = match o.port {
        Some(p) => format!("{}://{}:{p}", o.scheme, o.host),
        None => format!("{}://{}", o.scheme, o.host),
    };
    let username = username.trim().to_string();
    let r = st.with_vault(true, |v| {
        let t = now();
        let existing = v
            .active_items()
            .filter(|i| i.kind == ItemKind::Login)
            .filter(|i| i.field_value("username").eq_ignore_ascii_case(&username))
            .filter_map(|i| {
                let urls = i.urls();
                matching::best_match(urls.iter().map(String::as_str), origin).map(|m| (m, i.id.clone()))
            })
            .max_by_key(|(m, _)| *m)
            .map(|(_, id)| id);
        if let Some(id) = existing {
            let item = v.item_mut(&id).map_err(|e| e.to_string())?;
            let old = Zeroizing::new(item.field_value("password").to_string());
            if *old == *password {
                return Ok(Response::Saved { id, updated: false });
            }
            item.push_history(&old, t);
            if let Some(f) = item.fields.iter_mut().find(|f| f.key == "password") {
                f.value = password.to_string();
            }
            item.password_changed = t;
            item.updated = t;
            return Ok(Response::Saved { id, updated: true });
        }
        let vault_id = v.vaults.first().map(|m| m.id.clone()).ok_or("There is no vault to save into.")?;
        let mut fields = template(ItemKind::Login);
        for f in fields.iter_mut() {
            match f.key.as_str() {
                "username" => f.value = username.clone(),
                "password" => f.value = password.to_string(),
                "url" => f.value = site_url.clone(),
                _ => {}
            }
        }
        let item = lockwell_core::vault::Item {
            id: String::new(),
            vault_id,
            kind: ItemKind::Login,
            title: matching::title_for(origin),
            favorite: false,
            tags: vec![],
            notes: String::new(),
            fields,
            created: t,
            updated: t,
            password_changed: t,
            trashed: 0,
            history: Vec::new(),
            attachments: Vec::new(),
            passkeys: Vec::new(),
        };
        let id = v.add_item(item);
        Ok(Response::Saved { id, updated: false })
    });
    r.unwrap_or_else(|e| Response::error(ErrorCode::Internal, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lockwell_core::bridge::Envelope;
    use lockwell_core::vault::{KdfParams, Vault};
    use std::cell::RefCell;

    const EXT: &str = "chrome-extension://ddppgodcedjmhffgfempfginfmjjhfdo/";

    fn state() -> AppState {
        let dir = std::env::temp_dir().join(format!("lockwell-bridge-test-{}", new_id()));
        let st = AppState::new(dir, false);
        let mut v = Vault::create(b"test only password", KdfParams::MIN, &["Personal"]).unwrap();
        let vid = v.vaults[0].id.clone();
        let mut fields = template(ItemKind::Login);
        for f in fields.iter_mut() {
            match f.key.as_str() {
                "username" => f.value = "sam@example.invalid".into(),
                "password" => f.value = "test-secret-1".into(),
                "url" => f.value = "https://login.example.com".into(),
                _ => {}
            }
        }
        let mut item = lockwell_core::vault::Item::default();
        item.vault_id = vid;
        item.title = "Example".into();
        item.fields = fields;
        v.add_item(item);
        *st.vault.lock().unwrap() = Some(v);
        st
    }

    fn send(st: &AppState, key: Option<&[u8]>, req: Request, notices: &RefCell<Vec<String>>) -> Response {
        use base64::Engine;
        let env = HostEnvelope {
            extension: EXT.into(),
            msg: Envelope { v: 1, key: key.map(|k| base64::engine::general_purpose::STANDARD.encode(k)), req },
        };
        handle(st, env, &|n| {
            notices.borrow_mut().push(match n {
                Notice::PairRequest(p) => format!("pair:{}", p.id),
                Notice::VaultChanged => "changed".into(),
                Notice::CopySecret(_) => "copied".into(),
            })
        })
    }

    fn paired_state(key: &[u8]) -> AppState {
        let st = state();
        let notices = RefCell::new(vec![]);
        let r = send(&st, Some(key), Request::Pair { client: "Chrome".into() }, &notices);
        assert!(matches!(r, Response::Pending { .. }));
        let id = notices.borrow()[0].trim_start_matches("pair:").to_string();
        decide(&st, &id, true).unwrap();
        st
    }

    #[test]
    fn unknown_extension_is_refused() {
        let st = state();
        let env = HostEnvelope { extension: "chrome-extension://aaaa/".into(), msg: Envelope { v: 1, key: None, req: Request::Status } };
        assert!(matches!(handle(&st, env, &|_| {}), Response::Error { code: ErrorCode::Denied, .. }));
    }

    #[test]
    fn pairing_flow() {
        let st = state();
        let key = [3u8; 32];
        let n = RefCell::new(vec![]);
        // Not paired: no matches.
        let r = send(&st, Some(&key), Request::Matches { origin: "https://example.com".into() }, &n);
        assert!(matches!(r, Response::Error { code: ErrorCode::NotPaired, .. }));
        // Ask, get a code; asking again gives the same code and no second prompt.
        let a = send(&st, Some(&key), Request::Pair { client: "Chrome".into() }, &n);
        let b = send(&st, Some(&key), Request::Pair { client: "Chrome".into() }, &n);
        assert_eq!(a, b);
        assert_eq!(n.borrow().len(), 1);
        let id = n.borrow()[0].trim_start_matches("pair:").to_string();
        // Refused: the extension learns once, then may ask again.
        decide(&st, &id, false).unwrap();
        assert!(matches!(send(&st, Some(&key), Request::Pair { client: "C".into() }, &n), Response::Error { code: ErrorCode::Denied, .. }));
        assert!(matches!(send(&st, Some(&key), Request::Pair { client: "C".into() }, &n), Response::Pending { .. }));
        let id = n.borrow().last().unwrap().trim_start_matches("pair:").to_string();
        decide(&st, &id, true).unwrap();
        assert_eq!(send(&st, Some(&key), Request::Status, &n), Response::Status { state: BridgeState::Unlocked, paired: true });
        // Only the hash is kept.
        assert!(!st.settings().paired_browsers[0].key_hash.contains("030303"));
    }

    #[test]
    fn matches_and_fill_only_for_the_right_site() {
        let key = [5u8; 32];
        let st = paired_state(&key);
        let n = RefCell::new(vec![]);
        let Response::Matches { items } = send(&st, Some(&key), Request::Matches { origin: "https://www.example.com".into() }, &n) else { panic!() };
        assert_eq!(items.len(), 1);
        assert!(!items[0].exact);
        let id = items[0].id.clone();
        let r = send(&st, Some(&key), Request::Fill { origin: "https://www.example.com".into(), item_id: id.clone() }, &n);
        assert!(matches!(r, Response::Credentials { ref password, .. } if password == "test-secret-1"));
        // Same item, wrong site or plain http: refused.
        let r = send(&st, Some(&key), Request::Fill { origin: "https://example.org".into(), item_id: id.clone() }, &n);
        assert!(matches!(r, Response::Error { code: ErrorCode::NoMatch, .. }));
        let r = send(&st, Some(&key), Request::Fill { origin: "http://login.example.com".into(), item_id: id.clone() }, &n);
        assert!(matches!(r, Response::Error { code: ErrorCode::NoMatch, .. }));
        // Trashed items aren't offered.
        st.with_vault(false, |v| v.trash_item(&id, 5).map_err(|e| e.to_string())).unwrap();
        let Response::Matches { items } = send(&st, Some(&key), Request::Matches { origin: "https://login.example.com".into() }, &n) else { panic!() };
        assert!(items.is_empty());
    }

    #[test]
    fn locked_returns_nothing() {
        let key = [6u8; 32];
        let st = paired_state(&key);
        st.lock_now();
        let n = RefCell::new(vec![]);
        let r = send(&st, Some(&key), Request::Matches { origin: "https://login.example.com".into() }, &n);
        assert!(matches!(r, Response::Error { code: ErrorCode::Locked, .. }));
    }

    #[test]
    fn save_updates_or_creates() {
        let key = [7u8; 32];
        let st = paired_state(&key);
        let n = RefCell::new(vec![]);
        // Same user and site, new password: updated, old one kept in history.
        let r = send(&st, Some(&key), Request::Save { origin: "https://login.example.com".into(), username: "SAM@example.invalid".into(), password: "test-secret-2".into() }, &n);
        let Response::Saved { id, updated: true } = r else { panic!("{r:?}") };
        st.with_vault_ro(|v| {
            let i = v.item(&id).unwrap();
            assert_eq!(i.field_value("password"), "test-secret-2");
            assert_eq!(i.history[0].value, "test-secret-1");
        })
        .unwrap();
        // Same password again: nothing changes.
        let r = send(&st, Some(&key), Request::Save { origin: "https://login.example.com".into(), username: "sam@example.invalid".into(), password: "test-secret-2".into() }, &n);
        assert!(matches!(r, Response::Saved { updated: false, .. }));
        // New site: a new login.
        let r = send(&st, Some(&key), Request::Save { origin: "https://shop.example.org/cart".into(), username: "sam".into(), password: "x-test-3".into() }, &n);
        let Response::Saved { id, updated: false } = r else { panic!() };
        st.with_vault_ro(|v| {
            let i = v.item(&id).unwrap();
            assert_eq!(i.title, "Example");
            assert_eq!(i.field_value("url"), "https://shop.example.org");
        })
        .unwrap();
        assert!(n.borrow().iter().filter(|x| *x == "changed").count() >= 2);
    }

    #[test]
    fn imitation_sites_and_passwords_typed_elsewhere() {
        let key = [7u8; 32];
        let st = paired_state(&key);
        let n = RefCell::new(vec![]);
        {
            let mut guard = st.vault.lock().unwrap();
            let v = guard.as_mut().unwrap();
            let mut login = lockwell_core::vault::Item::default();
            login.vault_id = v.vaults[0].id.clone();
            login.title = "PayPal".into();
            login.fields = template(ItemKind::Login);
            for f in login.fields.iter_mut() {
                match f.key.as_str() {
                    "password" => f.value = "correct horse".into(),
                    "url" => f.value = "https://www.paypal.com/signin".into(),
                    _ => {}
                }
            }
            v.add_item(login);
        }
        let check = |origin: &str| send(&st, Some(&key), Request::SiteCheck { origin: origin.into() }, &n);
        assert_eq!(check("https://paypa1.com"), Response::SiteCheck { imitates: Some("paypal.com".into()) });
        assert_eq!(check("https://paypal.com.verify-account.net"), Response::SiteCheck { imitates: Some("paypal.com".into()) });
        assert_eq!(check("https://www.paypal.com"), Response::SiteCheck { imitates: None });
        assert_eq!(check("https://news.example.org"), Response::SiteCheck { imitates: None });

        let typed = |origin: &str, pw: &str| {
            send(&st, Some(&key), Request::CheckPassword { origin: origin.into(), password: pw.into() }, &n)
        };
        assert_eq!(
            typed("https://paypa1.com", "correct horse"),
            Response::PasswordCheck { elsewhere: vec!["paypal.com".into()], imitates: Some("paypal.com".into()) }
        );
        assert_eq!(
            typed("https://forum.example.org", "correct horse"),
            Response::PasswordCheck { elsewhere: vec!["paypal.com".into()], imitates: None }
        );
        let fine = Response::PasswordCheck { elsewhere: vec![], imitates: None };
        assert_eq!(typed("https://login.paypal.com", "correct horse"), fine);
        assert_eq!(typed("https://paypa1.com", "something else"), fine);
        assert_eq!(typed("https://paypa1.com", "short"), fine);

        st.lock_now();
        assert!(matches!(check("https://paypa1.com"), Response::Error { code: ErrorCode::Locked, .. }));
    }

    #[test]
    fn cards_identities_and_suggestions() {
        let key = [9u8; 32];
        let st = paired_state(&key);
        let n = RefCell::new(vec![]);
        {
            let mut guard = st.vault.lock().unwrap();
            let v = guard.as_mut().unwrap();
            let vid = v.vaults[0].id.clone();
            let mut card = lockwell_core::vault::Item::default();
            card.vault_id = vid.clone();
            card.kind = ItemKind::CreditCard;
            card.title = "Visa".into();
            card.fields = template(ItemKind::CreditCard);
            for f in card.fields.iter_mut() {
                match f.key.as_str() {
                    "number" => f.value = "4111 1111 1111 1234".into(),
                    "expiry" => f.value = "2029-03".into(),
                    "cvv" => f.value = "321".into(),
                    "cardholder" => f.value = "Sam Doe".into(),
                    _ => {}
                }
            }
            v.add_item(card);
            let mut me = lockwell_core::vault::Item::default();
            me.vault_id = vid;
            me.kind = ItemKind::Identity;
            me.title = "Home".into();
            me.fields = template(ItemKind::Identity);
            for f in me.fields.iter_mut() {
                match f.key.as_str() {
                    "first_name" => f.value = "Sam".into(),
                    "city" => f.value = "Bern".into(),
                    _ => {}
                }
            }
            v.add_item(me);
        }
        let Response::Cards { items } = send(&st, Some(&key), Request::ListCards, &n) else { panic!() };
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].last4, "1234");
        let id = items[0].id.clone();
        // Never to plain-http pages or non-web origins.
        for bad in ["http://shop.example.com", "chrome://settings", "file:///x"] {
            let r = send(&st, Some(&key), Request::FillCard { origin: bad.into(), item_id: id.clone() }, &n);
            assert!(matches!(r, Response::Error { .. }), "{bad}");
        }
        let r = send(&st, Some(&key), Request::FillCard { origin: "https://shop.example.com".into(), item_id: id.clone() }, &n);
        assert_eq!(
            r,
            Response::Card { cardholder: "Sam Doe".into(), number: "4111111111111234".into(), exp_month: "03".into(), exp_year: "2029".into(), cvv: "321".into() }
        );
        // A login's id can't be used to read it as a card.
        let Response::Matches { items: logins } = send(&st, Some(&key), Request::Matches { origin: "https://login.example.com".into() }, &n) else { panic!() };
        let r = send(&st, Some(&key), Request::FillCard { origin: "https://shop.example.com".into(), item_id: logins[0].id.clone() }, &n);
        assert!(matches!(r, Response::Error { code: ErrorCode::NoMatch, .. }));

        let Response::Identities { items } = send(&st, Some(&key), Request::ListIdentities, &n) else { panic!() };
        let Response::Identity { first_name, city, .. } = send(&st, Some(&key), Request::FillIdentity { origin: "https://shop.example.com".into(), item_id: items[0].id.clone() }, &n) else { panic!() };
        assert_eq!((first_name.as_str(), city.as_str()), ("Sam", "Bern"));

        let Response::Generated { password } = send(&st, Some(&key), Request::Suggest { origin: "https://signup.example.com".into() }, &n) else { panic!() };
        assert_eq!(password.chars().count(), 20);
        assert!(!n.borrow().iter().any(|x| x == "copied"), "a suggested password is not put on the clipboard");
        assert!(matches!(send(&st, Some(&key), Request::Suggest { origin: "chrome://newtab".into() }, &n), Response::Error { .. }));
    }
}
