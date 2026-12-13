//! The messages between the Lockwell browser extension and the desktop app.
//!
//! ```text
//! extension ──native messaging──► lockwell-host.exe ──named pipe──► Lockwell (desktop)
//! ```
//!
//! Every message is JSON in a frame: a 4-byte little-endian length, then the
//! bytes (the same framing Chrome uses for native messaging). The host wraps
//! what the extension sends in a [`HostEnvelope`] that names the extension the
//! browser started it for, and passes the answer back unchanged.
//!
//! A browser must be paired once: the extension makes a random 32-byte key and
//! asks to pair with it; the desktop app shows a 6-digit code that the
//! extension shows too, and the person approves it there. After that, every
//! request carries the key, and the desktop app only keeps its SHA-256 hash.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};
use subtle::ConstantTimeEq;

pub const PROTOCOL_VERSION: u32 = 1;
/// Name the host registers under, in the browsers' native-messaging settings.
pub const HOST_NAME: &str = "app.lockwell.bridge";
/// The extension's ID (fixed by the public key in its manifest).
pub const EXTENSION_ID: &str = "ddppgodcedjmhffgfempfginfmjjhfdo";
/// Largest frame either side accepts (Chrome allows 1 MB towards the host).
pub const MAX_FRAME: usize = 1024 * 1024;

/// What the extension sends.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Envelope {
    pub v: u32,
    /// The pairing key (base64), on every request once paired.
    #[serde(default)]
    pub key: Option<String>,
    pub req: Request,
}

/// What the host passes to the desktop app.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HostEnvelope {
    /// The extension origin the browser started the host for (`chrome-extension://<id>/`).
    pub extension: String,
    pub msg: Envelope,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    /// Is Lockwell running, unlocked, and is this browser paired?
    Status,
    /// Ask to pair this browser (`client` is a name shown to the person, e.g. "Chrome").
    Pair { client: String },
    /// Logins saved for a page (titles and usernames only).
    Matches { origin: String },
    /// The username and password of one login, for the page it matches.
    Fill { origin: String, item_id: String },
    /// Save (or update) a login the person just used on a page.
    Save { origin: String, username: String, password: String },
    /// A new random password (copied to the clipboard by Lockwell).
    Generate,
    /// A new password to fill into a sign-up form on `origin` (made with the
    /// generator's saved settings; not copied anywhere).
    Suggest { origin: String },
    /// Credit cards (titles and last digits only).
    ListCards,
    /// One card's details, for a payment form on an https page.
    FillCard { origin: String, item_id: String },
    /// Identities (titles and names only), for address forms.
    ListIdentities,
    /// One identity's details, for a form on `origin`.
    FillIdentity { origin: String, item_id: String },
    /// Start Lockwell if it isn't running (handled by the host itself).
    Launch,
    /// Bring up Lockwell's unlock screen (and Windows Hello, when it's set up)
    /// so the person can unlock and fill. Answers with the current status.
    Unlock,
    /// Does `origin` imitate a site the person has a login for? (Host names
    /// only; asked once per page with a password field.)
    SiteCheck { origin: String },
    /// The person typed `password` by hand on `origin`: is it the password of
    /// a login for a *different* site? Nothing is stored.
    CheckPassword { origin: String, password: String },
    /// Make and save a passkey for the page (after the person chose Lockwell).
    PasskeyCreate { origin: String, request: crate::passkey::CreateRequest },
    /// Passkeys that can sign in on the page (`allow`: the page's
    /// `allowCredentials` ids, if it named any).
    PasskeyList {
        origin: String,
        rp_id: Option<String>,
        #[serde(default)]
        allow: Vec<String>,
    },
    /// Sign in on the page with one passkey (after the person chose it).
    PasskeyGet { origin: String, rp_id: Option<String>, credential_id: String, challenge: String },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PasskeyItem {
    pub credential_id: String,
    pub item_id: String,
    pub title: String,
    pub user_name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CardItem {
    pub id: String,
    pub title: String,
    /// The last four digits.
    pub last4: String,
    pub cardholder: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct IdentityItem {
    pub id: String,
    pub title: String,
    pub name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AppState {
    /// No vault yet (first run not finished).
    Setup,
    Locked,
    Unlocked,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MatchItem {
    pub id: String,
    pub title: String,
    pub username: String,
    /// Same host (not only the same site).
    pub exact: bool,
    pub has_totp: bool,
    /// "Ask again": filling it needs a confirmation in Lockwell.
    #[serde(default)]
    pub reprompt: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    Status {
        state: AppState,
        paired: bool,
        /// The extension version built into the app; an extension loaded from
        /// Lockwell's folder reloads itself when it differs.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        extension_version: Option<String>,
    },
    /// Waiting for the person to approve this browser in Lockwell.
    Pending { code: String },
    Matches { items: Vec<MatchItem> },
    Credentials { username: String, password: String, totp: Option<String> },
    Saved { id: String, updated: bool },
    Generated { password: String },
    Cards { items: Vec<CardItem> },
    Card { cardholder: String, number: String, exp_month: String, exp_year: String, cvv: String },
    Identities { items: Vec<IdentityItem> },
    Identity {
        first_name: String,
        last_name: String,
        email: String,
        phone: String,
        street: String,
        city: String,
        region: String,
        postal_code: String,
        country: String,
    },
    /// The host started Lockwell.
    Launched,
    /// `imitates`: the site (such as `paypal.com`) this page seems to pretend to be.
    SiteCheck { imitates: Option<String> },
    /// `elsewhere`: the sites (up to three) whose saved password was just typed
    /// on a page that isn't one of them. Empty when all is well.
    PasswordCheck { elsewhere: Vec<String>, imitates: Option<String> },
    PasskeyCreated(crate::passkey::Created),
    Passkeys { items: Vec<PasskeyItem> },
    PasskeyAssertion(crate::passkey::Assertion),
    Error { code: ErrorCode, message: String },
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// Lockwell isn't running (sent by the host).
    NotRunning,
    Locked,
    NotPaired,
    /// The person refused pairing, or the extension isn't one Lockwell knows.
    Denied,
    NoMatch,
    BadRequest,
    /// Passkeys: not allowed on this page (WebAuthn's NotAllowedError).
    NotAllowed,
    /// Passkeys: already registered (WebAuthn's InvalidStateError).
    AlreadyRegistered,
    /// Passkeys: no supported algorithm (WebAuthn's NotSupportedError).
    NotSupported,
    /// The item asks again: the person has to confirm in Lockwell first
    /// (Lockwell is showing the prompt); ask again shortly.
    Reprompt,
    Internal,
}

impl Response {
    pub fn error(code: ErrorCode, message: impl Into<String>) -> Response {
        Response::Error { code, message: message.into() }
    }
}

/// The extension origins the desktop app answers.
pub fn allowed_extension(origin: &str) -> bool {
    origin.trim_end_matches('/') == format!("chrome-extension://{EXTENSION_ID}")
}

/// The named pipe the desktop app listens on, one per Windows user (by SID).
pub fn pipe_name(user_sid: &str) -> String {
    let safe: String = user_sid.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').collect();
    format!(r"\\.\pipe\lockwell-bridge-{safe}")
}

/// SHA-256 of a pairing key, as stored by the desktop app.
pub fn key_hash(key: &[u8]) -> [u8; 32] {
    Sha256::digest(key).into()
}

/// Constant-time check of a key against a stored hash.
pub fn key_matches(key: &[u8], stored_hash: &[u8]) -> bool {
    stored_hash.len() == 32 && bool::from(key_hash(key).ct_eq(stored_hash))
}

/// The 6-digit code both sides show while pairing ("123 456").
pub fn pairing_code(key: &[u8]) -> String {
    let h = Sha256::digest([b"lockwell/pairing-code/v1\0".as_slice(), key].concat());
    let n = u32::from_be_bytes([h[0], h[1], h[2], h[3]]) % 1_000_000;
    format!("{:03} {:03}", n / 1000, n % 1000)
}

/// Decode a base64 pairing key; it must be exactly 32 bytes.
pub fn decode_key(b64: &str) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    use base64::Engine;
    let k = base64::engine::general_purpose::STANDARD.decode(b64.trim()).ok()?;
    (k.len() == 32).then(|| zeroize::Zeroizing::new(k))
}

/// Read one frame (4-byte little-endian length, then that many bytes).
pub fn read_frame(r: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let n = u32::from_le_bytes(len) as usize;
    if n > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("frame of {n} bytes is too large")));
    }
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

pub fn write_frame(w: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    if bytes.len() > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame is too large"));
    }
    w.write_all(&(bytes.len() as u32).to_le_bytes())?;
    w.write_all(bytes)?;
    w.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip() {
        let mut buf = Vec::new();
        write_frame(&mut buf, b"{\"a\":1}").unwrap();
        assert_eq!(&buf[..4], &7u32.to_le_bytes());
        assert_eq!(read_frame(&mut buf.as_slice()).unwrap(), b"{\"a\":1}");
    }

    #[test]
    fn oversized_frame_refused() {
        let mut buf = ((MAX_FRAME + 1) as u32).to_le_bytes().to_vec();
        buf.extend_from_slice(&[0; 8]);
        assert!(read_frame(&mut buf.as_slice()).is_err());
    }

    #[test]
    fn messages_have_stable_json() {
        let e: Envelope = serde_json::from_str(r#"{"v":1,"key":"k","req":{"type":"fill","origin":"https://a.com","item_id":"x"}}"#).unwrap();
        assert!(matches!(e.req, Request::Fill { .. }));
        let r = serde_json::to_string(&Response::Status { state: AppState::Locked, paired: true, extension_version: None }).unwrap();
        assert_eq!(r, r#"{"type":"status","state":"locked","paired":true}"#);
        let r = serde_json::to_string(&Response::error(ErrorCode::NotPaired, "x")).unwrap();
        assert_eq!(r, r#"{"type":"error","code":"not_paired","message":"x"}"#);
    }

    #[test]
    fn extension_and_pipe_names() {
        assert!(allowed_extension("chrome-extension://ddppgodcedjmhffgfempfginfmjjhfdo/"));
        assert!(!allowed_extension("chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"));
        assert_eq!(pipe_name("S-1-5-21-1-2-3-1001"), r"\\.\pipe\lockwell-bridge-S-1-5-21-1-2-3-1001");
        assert_eq!(pipe_name("S-1\\..\\x"), r"\\.\pipe\lockwell-bridge-S-1x");
    }

    #[test]
    fn keys_and_codes() {
        let k = [7u8; 32];
        let h = key_hash(&k);
        assert!(key_matches(&k, &h));
        assert!(!key_matches(&[8u8; 32], &h));
        assert!(!key_matches(&k, &h[..31]));
        let c = pairing_code(&k);
        assert_eq!(c.len(), 7);
        assert_eq!(c, pairing_code(&k));
        assert_ne!(c, pairing_code(&[8u8; 32]));
        use base64::Engine;
        assert!(decode_key(&base64::engine::general_purpose::STANDARD.encode([1u8; 32])).is_some());
        assert!(decode_key(&base64::engine::general_purpose::STANDARD.encode([1u8; 31])).is_none());
    }
}

/// Month and four-digit year from a card expiry as people type it
/// ("2028-07", "07/28", "7/2028", "07-2028", "0728").
pub fn split_expiry(value: &str) -> (String, String) {
    let digits: Vec<String> = value.split(|c: char| !c.is_ascii_digit()).filter(|s| !s.is_empty()).map(String::from).collect();
    let (m, y) = match digits.as_slice() {
        [a, b] if a.len() == 4 => (b.clone(), a.clone()),
        [a, b] => (a.clone(), b.clone()),
        [one] if one.len() == 4 => (one[..2].to_string(), one[2..].to_string()),
        [one] if one.len() == 6 => (one[..2].to_string(), one[2..].to_string()),
        _ => return (String::new(), String::new()),
    };
    let month: u32 = m.parse().unwrap_or(0);
    if !(1..=12).contains(&month) {
        return (String::new(), String::new());
    }
    let year = match y.len() {
        2 => format!("20{y}"),
        4 => y,
        _ => return (format!("{month:02}"), String::new()),
    };
    (format!("{month:02}"), year)
}

#[cfg(test)]
mod expiry_tests {
    use super::split_expiry;

    #[test]
    fn expiry_formats() {
        for (input, m, y) in [("2028-07", "07", "2028"), ("07/28", "07", "2028"), ("7/2028", "07", "2028"), ("07-2028", "07", "2028"), ("0728", "07", "2028"), ("13/28", "", ""), ("", "", "")] {
            assert_eq!(split_expiry(input), (m.to_string(), y.to_string()), "{input}");
        }
    }
}
