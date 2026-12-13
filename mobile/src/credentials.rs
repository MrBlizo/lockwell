//! Passkeys (and passwords) through Android's Credential Manager (Android 14
//! and later): `LockwellCredentialService` lists what fits a request, and
//! `CredentialActivity` answers once the person picks it.
//!
//! Who is asking decides which passkeys fit:
//! * a browser on Google's list of browsers allowed to speak for websites
//!   (fetched from Google and kept for a week): Android gives the page's
//!   origin, checked like the browser extension's (the website id must be
//!   the page's host or a domain above it);
//! * any other app: the website must name the app (its package and signing
//!   certificate) in its Digital Asset Links file,
//!   `https://<rp id>/.well-known/assetlinks.json`, as Google Password Manager
//!   requires. The client data then carries the app's
//!   `android:apk-key-hash:<…>` origin.

use crate::core::{err, Core, Res};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use lockwell_core::matching;
use lockwell_core::passkey::{self, CreateRequest};
use lockwell_core::vault::model::now;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

/// Google's list of browsers allowed to make passkey requests for websites.
pub const ALLOWLIST_URL: &str = "https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json";
const ALLOWLIST_FILE: &str = "privileged-apps.json";
const ALLOWLIST_DAYS: u64 = 7;

/// The app or browser asking, as Android reports it.
pub struct Caller<'a> {
    /// A browser's page origin ("https://example.com"), when Android gave one.
    pub origin: &'a str,
    pub package: &'a str,
    /// SHA-256 of the app's signing certificate.
    pub cert_sha256: &'a [u8],
}

/// The origin for the client data and the website id, once the caller is checked.
pub struct Checked {
    pub origin: String,
    pub rp_id: String,
    /// The address matched against logins ("https://<rp id>" for apps).
    pub page: String,
}

fn agent() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| {
        ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(10)))
            .max_redirects(0)
            .user_agent(concat!("Lockwell-Android/", env!("CARGO_PKG_VERSION")))
            .build()
            .into()
    })
}

fn fetch(url: &str, limit: u64) -> Res<Vec<u8>> {
    let mut r = agent().get(url).call().map_err(|e| format!("Couldn't reach {url} ({e})."))?;
    r.body_mut().with_config().limit(limit).read_to_vec().map_err(err)
}

/// Google's browser list: the copy kept on the phone, fetched again when a week old.
pub fn allowlist(core: &Core) -> String {
    let path = core.dir.join(ALLOWLIST_FILE);
    let fresh = fs::metadata(&path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .is_some_and(|age| age < Duration::from_secs(ALLOWLIST_DAYS * 86_400));
    if !fresh {
        if let Ok(bytes) = fetch(ALLOWLIST_URL, 1 << 20) {
            if serde_json::from_slice::<Value>(&bytes).is_ok_and(|v| v.get("apps").is_some_and(Value::is_array)) {
                let _ = crate::core::write_atomic(&path, &bytes);
            }
        }
    }
    fs::read_to_string(&path).unwrap_or_default()
}

fn hex_colons(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(":")
}

/// Whether an asset links file lets `package` (signed with `cert`) sign in for its site.
pub fn asset_links_allow(json: &[u8], package: &str, cert: &[u8]) -> bool {
    #[derive(Deserialize)]
    struct Target {
        namespace: Option<String>,
        package_name: Option<String>,
        #[serde(default)]
        sha256_cert_fingerprints: Vec<String>,
    }
    #[derive(Deserialize)]
    struct Statement {
        #[serde(default)]
        relation: Vec<String>,
        target: Option<Target>,
    }
    let Ok(list) = serde_json::from_slice::<Vec<Statement>>(json) else { return false };
    let want = hex_colons(cert);
    list.iter().any(|s| {
        let rel = s.relation.iter().any(|r| r == "delegate_permission/common.get_login_creds" || r == "delegate_permission/common.handle_all_urls");
        let Some(t) = &s.target else { return false };
        rel && t.namespace.as_deref() == Some("android_app")
            && t.package_name.as_deref() == Some(package)
            && t.sha256_cert_fingerprints.iter().any(|f| f.trim().eq_ignore_ascii_case(&want))
    })
}

/// Asset links answers, kept while the app runs.
fn asset_links_cached(rp_id: &str, package: &str, cert: &[u8]) -> bool {
    static CACHE: OnceLock<Mutex<HashMap<(String, String, Vec<u8>), bool>>> = OnceLock::new();
    let key = (rp_id.to_string(), package.to_string(), cert.to_vec());
    let cache = CACHE.get_or_init(Default::default);
    if let Some(v) = cache.lock().unwrap_or_else(|p| p.into_inner()).get(&key) {
        return *v;
    }
    // Only public domain names (not IP addresses or local names).
    let ok = rp_id.contains('.')
        && rp_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && rp_id.parse::<std::net::IpAddr>().is_err()
        && fetch(&format!("https://{rp_id}/.well-known/assetlinks.json"), 256 << 10).is_ok_and(|b| asset_links_allow(&b, package, cert));
    cache.lock().unwrap_or_else(|p| p.into_inner()).insert(key, ok);
    ok
}

/// Check the caller and the website id it asks for.
pub fn check(caller: &Caller, requested_rp: Option<&str>) -> Res<Checked> {
    if !caller.origin.is_empty() {
        let o = passkey::page_origin(caller.origin).map_err(|e| e.to_string())?;
        let rp_id = passkey::rp_id_for(&o, requested_rp).map_err(|e| e.to_string())?;
        let origin = match o.port {
            Some(p) => format!("{}://{}:{p}", o.scheme, o.host),
            None => format!("{}://{}", o.scheme, o.host),
        };
        return Ok(Checked { page: origin.clone(), origin, rp_id });
    }
    let rp_id = requested_rp.map(|r| r.trim().trim_end_matches('.').to_ascii_lowercase()).filter(|r| !r.is_empty()).ok_or("The app didn't say which website the passkey is for.")?;
    if caller.cert_sha256.len() != 32 || !asset_links_cached(&rp_id, caller.package, caller.cert_sha256) {
        return Err(format!("{rp_id} doesn't list this app as allowed to use its passkeys."));
    }
    Ok(Checked { origin: format!("android:apk-key-hash:{}", B64URL.encode(caller.cert_sha256)), page: format!("https://{rp_id}"), rp_id })
}

fn s(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(Value::as_str).map(str::to_string)
}

/// The WebAuthn creation options Android passes on (PublicKeyCredentialCreationOptionsJSON).
pub fn parse_create(json: &str) -> Res<CreateRequest> {
    let v: Value = serde_json::from_str(json).map_err(|_| "The passkey request isn't readable.".to_string())?;
    let rp = v.get("rp").cloned().unwrap_or(Value::Null);
    let user = v.get("user").cloned().unwrap_or(Value::Null);
    Ok(CreateRequest {
        rp_id: s(&rp, "id"),
        rp_name: s(&rp, "name").unwrap_or_default(),
        user_id: s(&user, "id").ok_or("The passkey request has no account id.")?,
        user_name: s(&user, "name").unwrap_or_default(),
        user_display_name: s(&user, "displayName").unwrap_or_default(),
        challenge: s(&v, "challenge").ok_or("The passkey request has no challenge.")?,
        algorithms: v.get("pubKeyCredParams").and_then(Value::as_array).map(|a| a.iter().filter_map(|p| p.get("alg").and_then(Value::as_i64)).collect()).unwrap_or_default(),
        exclude: ids(&v, "excludeCredentials"),
    })
}

fn ids(v: &Value, k: &str) -> Vec<String> {
    v.get(k).and_then(Value::as_array).map(|a| a.iter().filter_map(|c| s(c, "id")).map(|i| i.trim_end_matches('=').to_string()).collect()).unwrap_or_default()
}

/// The WebAuthn sign-in options (PublicKeyCredentialRequestOptionsJSON).
pub struct GetRequest {
    pub rp_id: Option<String>,
    pub challenge: String,
    pub allow: Vec<String>,
}

pub fn parse_get(json: &str) -> Res<GetRequest> {
    let v: Value = serde_json::from_str(json).map_err(|_| "The passkey request isn't readable.".to_string())?;
    Ok(GetRequest { rp_id: s(&v, "rpId"), challenge: s(&v, "challenge").ok_or("The passkey request has no challenge.")?, allow: ids(&v, "allowCredentials") })
}

/// Passkeys that can answer a sign-in request: (credential id, item id, title, user name).
pub fn list(core: &Core, caller: &Caller, request_json: &str) -> Res<Value> {
    let req = parse_get(request_json)?;
    let c = check(caller, req.rp_id.as_deref())?;
    core.read(|v| {
        let items: Vec<Value> = v
            .active_items()
            .flat_map(|i| i.passkeys.iter().map(move |p| (i, p)))
            .filter(|(_, p)| p.rp_id == c.rp_id)
            .filter(|(_, p)| req.allow.is_empty() || req.allow.contains(&p.credential_id))
            .map(|(i, p)| json!({ "credential_id": p.credential_id, "item_id": i.id, "title": i.title, "user_name": p.user_name, "reprompt": i.reprompt }))
            .collect();
        Ok(json!({ "items": items, "rp_id": c.rp_id }))
    })
}

/// Sign in with one passkey: the AuthenticationResponseJSON for Android.
/// `client_data_hash`: set by browsers that make their own client data.
pub fn get(core: &Core, caller: &Caller, request_json: &str, credential_id: &str, client_data_hash: Option<&[u8]>) -> Res<Value> {
    let req = parse_get(request_json)?;
    let c = check(caller, req.rp_id.as_deref())?;
    core.read(|v| {
        let (item, pk) = v
            .active_items()
            .find_map(|i| i.passkeys.iter().find(|p| p.credential_id == credential_id.trim_end_matches('=')).map(|p| (i, p)))
            .ok_or("That passkey isn't in Lockwell any more.")?;
        if core.check_reprompt(item).is_err() {
            return Ok(json!({ "reprompt": true, "item_id": item.id }));
        }
        let a = passkey::assert_checked(pk, &c.origin, &c.rp_id, &req.challenge, client_data_hash).map_err(|e| e.to_string())?;
        let response = json!({
            "id": a.credential_id,
            "rawId": a.credential_id,
            "type": "public-key",
            "authenticatorAttachment": "platform",
            "response": {
                "clientDataJSON": a.client_data_json,
                "authenticatorData": a.authenticator_data,
                "signature": a.signature,
                "userHandle": a.user_handle,
            },
            "clientExtensionResults": {},
        });
        Ok(json!({ "response": response.to_string() }))
    })
}

/// Make a passkey and keep it in the vault: the RegistrationResponseJSON for Android.
pub fn create(core: &Core, caller: &Caller, request_json: &str) -> Res<Value> {
    let req = parse_create(request_json)?;
    let c = check(caller, req.rp_id.as_deref())?;
    core.change(|v| {
        let existing: Vec<String> = v.active_items().flat_map(|i| i.passkeys.iter().map(|p| p.credential_id.clone())).collect();
        let (pk, made) = passkey::create_checked(&c.origin, &c.rp_id, &req, existing.iter().map(String::as_str)).map_err(|e| e.to_string())?;
        // An app's passkey is filed with the website's login, as from a browser.
        let page = if matching::parse(&c.page).is_some() { c.page.clone() } else { format!("https://{}", c.rp_id) };
        v.add_passkey(pk, &page, &req.rp_name, now()).map_err(err)?;
        let response = json!({
            "id": made.credential_id,
            "rawId": made.credential_id,
            "type": "public-key",
            "authenticatorAttachment": "platform",
            "response": {
                "clientDataJSON": made.client_data_json,
                "attestationObject": made.attestation_object,
                "authenticatorData": made.authenticator_data,
                "publicKey": made.public_key,
                "publicKeyAlgorithm": made.public_key_algorithm,
                "transports": ["internal", "hybrid"],
            },
            "clientExtensionResults": { "credProps": { "rk": true } },
        });
        Ok(json!({ "response": response.to_string() }))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asset_links_must_name_the_app_and_its_certificate() {
        let cert = [0xabu8; 32];
        let links = format!(
            r#"[{{"relation":["delegate_permission/common.get_login_creds"],"target":{{"namespace":"android_app","package_name":"com.example.app","sha256_cert_fingerprints":["{}"]}}}},
                {{"relation":["delegate_permission/common.handle_all_urls"],"target":{{"namespace":"web","site":"https://example.com"}}}}]"#,
            hex_colons(&cert).to_lowercase()
        );
        assert!(asset_links_allow(links.as_bytes(), "com.example.app", &cert));
        assert!(!asset_links_allow(links.as_bytes(), "com.evil.app", &cert));
        assert!(!asset_links_allow(links.as_bytes(), "com.example.app", &[0u8; 32]));
        assert!(!asset_links_allow(b"not json", "com.example.app", &cert));
    }

    #[test]
    fn browsers_are_checked_like_the_extension() {
        let caller = Caller { origin: "https://login.example.com", package: "com.android.chrome", cert_sha256: &[] };
        let c = check(&caller, Some("example.com")).unwrap();
        assert_eq!(c.rp_id, "example.com");
        assert_eq!(c.origin, "https://login.example.com");
        assert!(check(&caller, Some("other.test")).is_err());
        let plain = Caller { origin: "http://example.com", package: "com.android.chrome", cert_sha256: &[] };
        assert!(check(&plain, None).is_err());
    }

    #[test]
    fn a_browser_registers_and_signs_in() {
        let dir = std::env::temp_dir().join(format!("lockwell-credentials-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let core = Core::new(&dir);
        core.create("test password only 2", lockwell_core::vault::KdfParams::MIN).unwrap();
        let chrome = Caller { origin: "https://www.example.com", package: "com.android.chrome", cert_sha256: &[] };
        let made = create(
            &core,
            &chrome,
            r#"{"rp":{"id":"example.com","name":"Example"},"user":{"id":"dXNlci00Mg","name":"sam@example.com","displayName":"Sam"},"challenge":"cmVnaXN0ZXI","pubKeyCredParams":[{"type":"public-key","alg":-7}]}"#,
        )
        .unwrap();
        let reg: Value = serde_json::from_str(made["response"].as_str().unwrap()).unwrap();
        assert_eq!(reg["type"], "public-key");
        assert!(reg["response"]["attestationObject"].as_str().is_some_and(|a| !a.is_empty()));
        // Filed as a login for the site.
        assert_eq!(core.read(|v| Ok(v.active_items().filter(|i| !i.passkeys.is_empty()).count())).unwrap(), 1);

        let request = r#"{"rpId":"example.com","challenge":"c2lnbiBpbg"}"#;
        let listed = list(&core, &chrome, request).unwrap();
        let id = listed["items"][0]["credential_id"].as_str().unwrap().to_string();
        assert_eq!(listed["items"][0]["user_name"], "sam@example.com");
        let hash = [7u8; 32];
        let got = get(&core, &chrome, request, &id, Some(&hash)).unwrap();
        let auth: Value = serde_json::from_str(got["response"].as_str().unwrap()).unwrap();
        assert_eq!(auth["id"], id);
        assert!(auth["response"]["signature"].as_str().is_some_and(|s| !s.is_empty()));
        // Another site sees nothing.
        let other = Caller { origin: "https://other.test", package: "com.android.chrome", cert_sha256: &[] };
        assert!(list(&core, &other, r#"{"rpId":"other.test","challenge":"Yw"}"#).unwrap()["items"].as_array().unwrap().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reads_webauthn_options() {
        let c = parse_create(
            r#"{"rp":{"id":"example.com","name":"Example"},"user":{"id":"dXNlcg","name":"sam","displayName":"Sam"},
                "challenge":"Y2hhbGxlbmdl","pubKeyCredParams":[{"type":"public-key","alg":-7}],"excludeCredentials":[{"type":"public-key","id":"YWJj"}]}"#,
        )
        .unwrap();
        assert_eq!(c.rp_id.as_deref(), Some("example.com"));
        assert_eq!(c.algorithms, vec![-7]);
        assert_eq!(c.exclude, vec!["YWJj".to_string()]);
        let g = parse_get(r#"{"rpId":"example.com","challenge":"Y2g","allowCredentials":[{"type":"public-key","id":"YWJj"}]}"#).unwrap();
        assert_eq!(g.allow, vec!["YWJj".to_string()]);
        assert!(parse_get("{}").is_err());
    }
}
