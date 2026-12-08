//! Signing in to OneDrive and talking to Microsoft Graph.
//!
//! Sign-in is OAuth 2.0 with PKCE in the phone's browser: Lockwell has no
//! secret of its own, and never sees the Microsoft password. The browser
//! returns to `app.lockwell.android://auth` with a one-time code, which is
//! exchanged for tokens here. Lockwell asks only for `Files.ReadWrite` (to read
//! and write the vault file the person chooses) and `offline_access` (to stay
//! signed in).
//!
//! The refresh token is kept in `onedrive.bin`, encrypted with the vault key,
//! so it is unreadable while Lockwell is locked. OneDrive only ever receives
//! the encrypted vault file.

use crate::core::{err, write_atomic, Core, Res};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Lockwell's app registration in Microsoft Entra (public client, no secret).
pub const CLIENT_ID: &str = "3ffcc304-1594-454c-a4f8-712f6f052dc1";
pub const REDIRECT_URI: &str = "app.lockwell.android://auth";
const AUTHORITY: &str = "https://login.microsoftonline.com/common/oauth2/v2.0";
const GRAPH: &str = "https://graph.microsoft.com/v1.0";
const SCOPES: &str = "Files.ReadWrite offline_access";
const TOKEN_FILE: &str = "onedrive.bin";
const TOKEN_PURPOSE: &str = "onedrive-refresh-token";
/// The largest vault file Lockwell downloads (attachments make files bigger).
const MAX_FILE: u64 = 250 * 1024 * 1024;

struct Pending {
    verifier: Zeroizing<String>,
    state: String,
}

#[derive(Default)]
struct Inner {
    pending: Option<Pending>,
    access: Option<(Zeroizing<String>, Instant)>,
    refresh: Option<Zeroizing<String>>,
    account: Option<String>,
}

#[derive(Default)]
pub struct Session {
    inner: Mutex<Inner>,
}

fn guard(s: &Session) -> std::sync::MutexGuard<'_, Inner> {
    s.inner.lock().unwrap_or_else(|p| p.into_inner())
}

impl Session {
    /// Drop the tokens from memory (on lock). The sealed copy stays on disk.
    pub fn forget_tokens(&self) {
        let mut g = guard(self);
        g.access = None;
        g.refresh = None;
    }

    pub fn has_refresh_token(&self) -> bool {
        guard(self).refresh.is_some()
    }

    pub fn account(&self) -> Option<String> {
        guard(self).account.clone()
    }
}

fn agent() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| {
        ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(120)))
            .http_status_as_error(false)
            .user_agent(concat!("Lockwell-Android/", env!("CARGO_PKG_VERSION")))
            .build()
            .into()
    })
}

fn random_token(n: usize) -> String {
    let mut b = vec![0u8; n];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut b);
    B64URL.encode(b)
}

fn offline<E: std::fmt::Display>(e: E) -> String {
    format!("Couldn't reach OneDrive ({e}). Check the phone's internet connection.")
}

fn read_body(resp: &mut ureq::http::Response<ureq::Body>, limit: u64) -> Res<Vec<u8>> {
    resp.body_mut().with_config().limit(limit).read_to_vec().map_err(offline)
}

/// Microsoft's error message from an error response, if it has one.
fn graph_error(status: u16, body: &[u8]) -> String {
    #[derive(Deserialize)]
    struct E {
        error: Option<serde_json::Value>,
        error_description: Option<String>,
    }
    let detail = serde_json::from_slice::<E>(body).ok().and_then(|e| {
        e.error_description.or_else(|| e.error.and_then(|v| v.get("message").and_then(|m| m.as_str()).map(str::to_string)))
    });
    match (status, detail) {
        (401, _) => "OneDrive signed Lockwell out. Sign in again in Settings.".into(),
        (403, _) => "OneDrive refused access to that file.".into(),
        (404, _) => "That file isn't in OneDrive anymore. Choose the vault file again in Settings.".into(),
        (_, Some(d)) => format!("OneDrive said: {}", d.lines().next().unwrap_or(&d)),
        (s, None) => format!("OneDrive answered with error {s}."),
    }
}

// ------------------------------------------------------------------ sign-in

/// The address to open in the browser to sign in.
pub fn begin_sign_in(core: &Core) -> String {
    let verifier = Zeroizing::new(random_token(48));
    let challenge = B64URL.encode(Sha256::digest(verifier.as_bytes()));
    let state = random_token(16);
    let mut url = url::Url::parse(&format!("{AUTHORITY}/authorize")).expect("authority URL");
    url.query_pairs_mut()
        .append_pair("client_id", CLIENT_ID)
        .append_pair("response_type", "code")
        .append_pair("redirect_uri", REDIRECT_URI)
        .append_pair("response_mode", "query")
        .append_pair("scope", SCOPES)
        .append_pair("state", &state)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("prompt", "select_account");
    guard(&core.onedrive).pending = Some(Pending { verifier, state });
    url.to_string()
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    refresh_token: Option<String>,
    expires_in: Option<u64>,
}

fn token_request(form: &[(&str, &str)]) -> Res<TokenResponse> {
    let mut resp = agent().post(format!("{AUTHORITY}/token")).send_form(form.iter().copied()).map_err(offline)?;
    let status = resp.status().as_u16();
    let body = Zeroizing::new(read_body(&mut resp, 1024 * 1024)?);
    if status != 200 {
        return Err(graph_error(status, &body));
    }
    serde_json::from_slice(&body).map_err(|_| "OneDrive's sign-in answer wasn't readable.".to_string())
}

fn store_tokens(core: &Core, t: TokenResponse) {
    let expires = Instant::now() + Duration::from_secs(t.expires_in.unwrap_or(3600).saturating_sub(120));
    let new_refresh = t.refresh_token.map(Zeroizing::new);
    {
        let mut g = guard(&core.onedrive);
        g.access = Some((Zeroizing::new(t.access_token), expires));
        if let Some(r) = new_refresh.clone() {
            g.refresh = Some(r);
        }
    }
    if new_refresh.is_some() {
        persist_refresh(core);
    }
}

/// Keep the refresh token on disk, sealed with the vault key (only possible
/// while unlocked; otherwise it is sealed at the next unlock).
fn persist_refresh(core: &Core) {
    let Some(refresh) = guard(&core.onedrive).refresh.clone() else { return };
    let sealed = core.read(|v| v.seal_side_data(TOKEN_PURPOSE, refresh.as_bytes()).map_err(err));
    if let Ok(bytes) = sealed {
        let _ = write_atomic(&core.dir.join(TOKEN_FILE), &bytes);
    }
}

/// Finish signing in with the address the browser came back to.
pub fn finish_sign_in(core: &Core, redirect: &str) -> Res<String> {
    let url = url::Url::parse(redirect).map_err(|_| "The sign-in answer wasn't readable.".to_string())?;
    let q: std::collections::HashMap<String, String> = url.query_pairs().into_owned().collect();
    let pending = guard(&core.onedrive).pending.take().ok_or("Start signing in from Lockwell's settings.")?;
    if q.get("state") != Some(&pending.state) {
        return Err("That sign-in answer didn't come from this sign-in. Try again.".into());
    }
    if let Some(e) = q.get("error") {
        return Err(match e.as_str() {
            "access_denied" => "Signing in was cancelled.".into(),
            _ => q.get("error_description").cloned().unwrap_or_else(|| format!("Signing in failed ({e}).")),
        });
    }
    let code = Zeroizing::new(q.get("code").cloned().ok_or("The sign-in answer had no code.")?);
    let tokens = token_request(&[
        ("client_id", CLIENT_ID),
        ("grant_type", "authorization_code"),
        ("code", &code),
        ("redirect_uri", REDIRECT_URI),
        ("code_verifier", &pending.verifier),
        ("scope", SCOPES),
    ])?;
    store_tokens(core, tokens);
    let account = who(core).unwrap_or_else(|_| "OneDrive".into());
    guard(&core.onedrive).account = Some(account.clone());
    Ok(account)
}

/// After unlocking: read the sealed refresh token, or seal one from a sign-in
/// made while locked.
pub fn after_unlock(core: &Core) {
    if guard(&core.onedrive).refresh.is_some() {
        persist_refresh(core);
        return;
    }
    let Ok(bytes) = std::fs::read(core.dir.join(TOKEN_FILE)) else { return };
    let opened = core.read(|v| Ok(v.open_side_data(TOKEN_PURPOSE, &bytes)));
    if let Ok(Some(plain)) = opened {
        if let Ok(s) = String::from_utf8(plain.to_vec()) {
            guard(&core.onedrive).refresh = Some(Zeroizing::new(s));
        }
    }
}

pub fn sign_out(core: &Core) -> Res<()> {
    {
        let mut g = guard(&core.onedrive);
        *g = Inner::default();
    }
    let _ = std::fs::remove_file(core.dir.join(TOKEN_FILE));
    let _ = std::fs::remove_file(core.synced_path());
    core.update_settings(|s| {
        s.onedrive = None;
        s.pending_upload = false;
        s.last_sync = 0;
    })?;
    Ok(())
}

/// A valid access token, refreshed when needed.
fn access_token(core: &Core) -> Res<Zeroizing<String>> {
    let refresh = {
        let g = guard(&core.onedrive);
        if let Some((t, exp)) = &g.access {
            if Instant::now() < *exp {
                return Ok(t.clone());
            }
        }
        g.refresh.clone().ok_or("Sign in to OneDrive in Settings.")?
    };
    let tokens = token_request(&[
        ("client_id", CLIENT_ID),
        ("grant_type", "refresh_token"),
        ("refresh_token", &refresh),
        ("scope", SCOPES),
    ])
    .map_err(|e| if e.contains("signed Lockwell out") || e.contains("AADSTS") { "OneDrive signed Lockwell out. Sign in again in Settings.".into() } else { e })?;
    let t = Zeroizing::new(tokens.access_token.clone());
    store_tokens(core, tokens);
    Ok(t)
}

// ------------------------------------------------------------------ Graph

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DriveFile {
    pub drive_id: String,
    pub item_id: String,
    pub name: String,
    pub folder: String,
    pub modified: String,
    pub size: u64,
    pub etag: String,
}

#[derive(Deserialize)]
struct GraphItem {
    id: String,
    name: String,
    #[serde(default, rename = "eTag")]
    etag: String,
    #[serde(default)]
    size: u64,
    #[serde(default, rename = "lastModifiedDateTime")]
    modified: String,
    #[serde(default, rename = "parentReference")]
    parent: Option<ParentRef>,
    #[serde(default)]
    file: Option<serde_json::Value>,
    #[serde(default)]
    deleted: Option<serde_json::Value>,
}

#[derive(Deserialize, Default)]
struct ParentRef {
    #[serde(default, rename = "driveId")]
    drive_id: String,
    #[serde(default)]
    path: Option<String>,
}

impl GraphItem {
    fn into_file(self) -> DriveFile {
        let parent = self.parent.unwrap_or_default();
        // "/drive/root:/Lockwell" → "/Lockwell"
        let folder = parent
            .path
            .as_deref()
            .and_then(|p| p.split_once("root:").map(|(_, rest)| rest.to_string()))
            .map(|f| if f.is_empty() { "/".into() } else { f })
            .unwrap_or_default();
        DriveFile { drive_id: parent.drive_id, item_id: self.id, name: self.name, folder, modified: self.modified, size: self.size, etag: self.etag }
    }
}

fn bearer(core: &Core) -> Res<String> {
    Ok(format!("Bearer {}", access_token(core)?.as_str()))
}

fn get_json<T: for<'de> Deserialize<'de>>(core: &Core, url: &str) -> Res<T> {
    let mut resp = agent().get(url).header("Authorization", bearer(core)?).call().map_err(offline)?;
    let status = resp.status().as_u16();
    let body = read_body(&mut resp, 16 * 1024 * 1024)?;
    if status != 200 {
        return Err(graph_error(status, &body));
    }
    serde_json::from_slice(&body).map_err(|_| "OneDrive's answer wasn't readable.".to_string())
}

/// The signed-in person's name (from their drive's owner).
fn who(core: &Core) -> Res<String> {
    let v: serde_json::Value = get_json(core, &format!("{GRAPH}/me/drive?$select=owner"))?;
    let user = &v["owner"]["user"];
    Ok(user["email"].as_str().or(user["displayName"].as_str()).unwrap_or("OneDrive").to_string())
}

/// Every Lockwell vault file in the person's OneDrive.
pub fn find_vaults(core: &Core) -> Res<Vec<DriveFile>> {
    #[derive(Deserialize)]
    struct Page {
        value: Vec<GraphItem>,
    }
    let page: Page = get_json(
        core,
        &format!("{GRAPH}/me/drive/root/search(q='lockwell')?$top=200&$select=id,name,eTag,size,lastModifiedDateTime,parentReference,file,deleted"),
    )?;
    let mut files: Vec<DriveFile> = page
        .value
        .into_iter()
        .filter(|i| i.file.is_some() && i.deleted.is_none() && i.name.to_ascii_lowercase().ends_with(".lockwell"))
        .map(GraphItem::into_file)
        .collect();
    // vault.lockwell first, then the newest.
    files.sort_by(|a, b| (b.name == "vault.lockwell").cmp(&(a.name == "vault.lockwell")).then(b.modified.cmp(&a.modified)));
    Ok(files)
}

/// The current version tag of a file.
pub fn etag_of(core: &Core, drive_id: &str, item_id: &str) -> Res<String> {
    let item: GraphItem = get_json(core, &format!("{GRAPH}/drives/{drive_id}/items/{item_id}?$select=id,name,eTag"))?;
    Ok(item.etag)
}

/// Download a file: its bytes and the version they belong to.
pub fn download(core: &Core, drive_id: &str, item_id: &str) -> Res<(Vec<u8>, String)> {
    for _ in 0..3 {
        let etag = etag_of(core, drive_id, item_id)?;
        let mut resp = agent()
            .get(format!("{GRAPH}/drives/{drive_id}/items/{item_id}/content"))
            .header("Authorization", bearer(core)?)
            .call()
            .map_err(offline)?;
        let status = resp.status().as_u16();
        let body = read_body(&mut resp, MAX_FILE)?;
        if status != 200 {
            return Err(graph_error(status, &body));
        }
        // Make sure the bytes are the version named (the file may have changed in between).
        if etag_of(core, drive_id, item_id)? == etag {
            return Ok((body, etag));
        }
    }
    Err("The vault file in OneDrive kept changing while Lockwell read it. Try again in a moment.".into())
}

pub enum Upload {
    Done(String),
    /// Someone else changed the file first.
    Conflict,
}

/// Replace a file's contents, only if it is still at version `if_match`.
pub fn upload(core: &Core, drive_id: &str, item_id: &str, bytes: &[u8], if_match: &str) -> Res<Upload> {
    let mut req = agent()
        .put(format!("{GRAPH}/drives/{drive_id}/items/{item_id}/content"))
        .header("Authorization", bearer(core)?)
        .header("Content-Type", "application/octet-stream");
    if !if_match.is_empty() {
        req = req.header("If-Match", if_match);
    }
    let mut resp = req.send(bytes).map_err(offline)?;
    let status = resp.status().as_u16();
    let body = read_body(&mut resp, 1024 * 1024)?;
    match status {
        200 | 201 => {
            let item: GraphItem = serde_json::from_slice(&body).map_err(|_| "OneDrive's answer wasn't readable.".to_string())?;
            Ok(Upload::Done(item.etag))
        }
        409 | 412 => Ok(Upload::Conflict),
        s => Err(graph_error(s, &body)),
    }
}

/// Put a new vault file at /Lockwell/vault.lockwell (never over an existing one).
pub fn create_file(core: &Core, bytes: &[u8]) -> Res<DriveFile> {
    let mut resp = agent()
        .put(format!("{GRAPH}/me/drive/root:/Lockwell/vault.lockwell:/content?@microsoft.graph.conflictBehavior=fail"))
        .header("Authorization", bearer(core)?)
        .header("Content-Type", "application/octet-stream")
        .send(bytes)
        .map_err(offline)?;
    let status = resp.status().as_u16();
    let body = read_body(&mut resp, 1024 * 1024)?;
    match status {
        200 | 201 => {
            let item: GraphItem = serde_json::from_slice(&body).map_err(|_| "OneDrive's answer wasn't readable.".to_string())?;
            Ok(item.into_file())
        }
        409 => Err("There's already a vault.lockwell in the Lockwell folder of your OneDrive. Choose it from the list instead.".into()),
        s => Err(graph_error(s, &body)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_in_address_uses_pkce_and_checks_state() {
        let core = crate::core::test_core();
        let url = url::Url::parse(&begin_sign_in(core)).unwrap();
        let q: std::collections::HashMap<String, String> = url.query_pairs().into_owned().collect();
        assert_eq!(q["code_challenge_method"], "S256");
        assert_eq!(q["redirect_uri"], REDIRECT_URI);
        assert_eq!(q["scope"], SCOPES);
        assert_eq!(q["code_challenge"].len(), 43);
        // An answer with the wrong state is refused, and the attempt is used up.
        let bad = format!("{REDIRECT_URI}?code=abc&state=not-{}", q["state"]);
        assert!(finish_sign_in(core, &bad).unwrap_err().contains("didn't come from this sign-in"));
        assert!(finish_sign_in(core, &bad).is_err());
        // A cancelled sign-in says so.
        let url = url::Url::parse(&begin_sign_in(core)).unwrap();
        let state: String = url.query_pairs().find(|(k, _)| k == "state").unwrap().1.into_owned();
        let cancelled = format!("{REDIRECT_URI}?error=access_denied&state={state}");
        assert_eq!(finish_sign_in(core, &cancelled).unwrap_err(), "Signing in was cancelled.");
    }

    #[test]
    fn graph_items_become_files() {
        let json = r#"{"id":"A1","name":"vault.lockwell","eTag":"\"{X},3\"","size":1234,"lastModifiedDateTime":"2026-12-08T10:00:00Z","parentReference":{"driveId":"d1","path":"/drive/root:/Lockwell"},"file":{}}"#;
        let f = serde_json::from_str::<GraphItem>(json).unwrap().into_file();
        assert_eq!(f.folder, "/Lockwell");
        assert_eq!(f.drive_id, "d1");
        assert_eq!(f.etag, "\"{X},3\"");
        assert_eq!(graph_error(401, b""), "OneDrive signed Lockwell out. Sign in again in Settings.");
        assert_eq!(graph_error(400, br#"{"error":{"code":"x","message":"Bad thing\nmore"}}"#), "OneDrive said: Bad thing");
    }
}
