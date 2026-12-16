//! Passkeys: Lockwell acting as a WebAuthn authenticator for websites.
//!
//! The browser extension catches a page's `navigator.credentials.create()` and
//! `.get()` calls and, when the person chooses Lockwell, hands them here with
//! the page origin *as the browser reports it*. Lockwell checks that the
//! website ("relying party") id belongs to that origin, makes or uses an ES256
//! (P-256) key, and returns the same structures a hardware authenticator would:
//! client data, authenticator data, an attestation object (format "none") or
//! a signature.
//!
//! Passkeys live in the vault like passwords, so they sync and are backed up;
//! for that reason they are marked "backed up" and their counter stays 0, as
//! with other synced passkey providers. Being unlocked counts as user
//! verification: the person unlocked Lockwell with the master password or
//! Windows Hello, and clicks to use the passkey.

use crate::matching::{self, Origin};
use crate::vault::{now, Passkey};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// COSE algorithm id for ES256 (ECDSA with P-256 and SHA-256).
pub const ES256: i64 = -7;

/// Lockwell's authenticator id (AAGUID), the same for every passkey it makes.
pub const AAGUID: [u8; 16] = [0x6c, 0x6f, 0x63, 0x6b, 0x77, 0x65, 0x6c, 0x6c, 0x9a, 0x41, 0x4e, 0x2b, 0xb7, 0x15, 0x30, 0xd4];

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;
const FLAG_AT: u8 = 0x40;

/// What a page asked for in `navigator.credentials.create({ publicKey })`
/// (binary values as base64url).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateRequest {
    /// `rp.id`; the page's host when the page left it out.
    #[serde(default)]
    pub rp_id: Option<String>,
    #[serde(default)]
    pub rp_name: String,
    pub user_id: String,
    pub user_name: String,
    #[serde(default)]
    pub user_display_name: String,
    pub challenge: String,
    /// `pubKeyCredParams[].alg`, in the page's order of preference.
    pub algorithms: Vec<i64>,
    /// `excludeCredentials[].id`.
    #[serde(default)]
    pub exclude: Vec<String>,
}

/// The parts of a new credential the page gets back.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Created {
    pub credential_id: String,
    pub client_data_json: String,
    pub attestation_object: String,
    pub authenticator_data: String,
    /// SubjectPublicKeyInfo DER, for `getPublicKey()`.
    pub public_key: String,
    pub public_key_algorithm: i64,
}

/// A signed sign-in ("assertion") for the page.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Assertion {
    pub credential_id: String,
    pub client_data_json: String,
    pub authenticator_data: String,
    pub signature: String,
    pub user_handle: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PasskeyError {
    /// Not a page that may use passkeys, or an rp id that isn't its own.
    NotAllowed(String),
    /// The page asked only for algorithms Lockwell doesn't support.
    NotSupported,
    /// One of `excludeCredentials` is already in Lockwell.
    AlreadyRegistered,
    Invalid(String),
}

impl std::fmt::Display for PasskeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PasskeyError::NotAllowed(m) | PasskeyError::Invalid(m) => f.write_str(m),
            PasskeyError::NotSupported => f.write_str("This website asked for a kind of passkey Lockwell can't make."),
            PasskeyError::AlreadyRegistered => f.write_str("Lockwell already has a passkey for this account."),
        }
    }
}

fn b64(bytes: &[u8]) -> String {
    B64URL.encode(bytes)
}

fn unb64(s: &str) -> Result<Vec<u8>, PasskeyError> {
    B64URL.decode(s.trim_end_matches('=')).map_err(|_| PasskeyError::Invalid("The website sent a value Lockwell couldn't read.".into()))
}

/// The page origin, if it is one that may use passkeys: https, or http on
/// `localhost` (as browsers allow for development).
pub fn page_origin(origin: &str) -> Result<Origin, PasskeyError> {
    let o = matching::parse(origin).ok_or_else(|| PasskeyError::NotAllowed("Passkeys only work on websites.".into()))?;
    let local = o.host == "localhost" || o.host.ends_with(".localhost");
    if o.scheme != "https" && !(o.scheme == "http" && local) {
        return Err(PasskeyError::NotAllowed("Passkeys only work on secure (https) pages.".into()));
    }
    Ok(o)
}

/// The relying party id to use: the requested one if it is the page's host or
/// a registrable domain above it, otherwise an error.
pub fn rp_id_for(origin: &Origin, requested: Option<&str>) -> Result<String, PasskeyError> {
    let Some(rp) = requested.map(|r| r.trim().trim_end_matches('.').to_ascii_lowercase()).filter(|r| !r.is_empty()) else {
        return Ok(origin.host.clone());
    };
    let suffix_only = psl::suffix_str(&rp) == Some(rp.as_str());
    let inside = origin.host == rp || origin.host.ends_with(&format!(".{rp}"));
    if !inside || (suffix_only && rp != origin.host) {
        return Err(PasskeyError::NotAllowed(format!("This page ({}) can't use passkeys for {rp}.", origin.host)));
    }
    Ok(rp)
}

/// The string to put in `clientDataJSON.origin`.
fn origin_string(o: &Origin) -> String {
    match o.port {
        Some(p) => format!("{}://{}:{p}", o.scheme, o.host),
        None => format!("{}://{}", o.scheme, o.host),
    }
}

/// `origin` is a web origin, or an Android app's "android:apk-key-hash:…".
fn client_data(kind: &str, challenge: &str, origin: &str) -> Result<String, PasskeyError> {
    // The challenge is echoed back exactly as base64url, the way browsers do.
    let challenge = b64(&unb64(challenge)?);
    Ok(format!(
        r#"{{"type":{},"challenge":{},"origin":{},"crossOrigin":false}}"#,
        serde_json::to_string(kind).unwrap_or_default(),
        serde_json::to_string(&challenge).unwrap_or_default(),
        serde_json::to_string(origin).unwrap_or_default(),
    ))
}

// ---- a little CBOR, only what WebAuthn needs (canonical key order)

fn cbor_head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    match n {
        0..=23 => out.push(m | n as u8),
        24..=0xff => out.extend([m | 24, n as u8]),
        0x100..=0xffff => {
            out.push(m | 25);
            out.extend((n as u16).to_be_bytes());
        }
        _ => {
            out.push(m | 26);
            out.extend((n as u32).to_be_bytes());
        }
    }
}

fn cbor_int(out: &mut Vec<u8>, n: i64) {
    if n >= 0 {
        cbor_head(out, 0, n as u64)
    } else {
        cbor_head(out, 1, (-1 - n) as u64)
    }
}

fn cbor_bytes(out: &mut Vec<u8>, b: &[u8]) {
    cbor_head(out, 2, b.len() as u64);
    out.extend_from_slice(b);
}

fn cbor_text(out: &mut Vec<u8>, s: &str) {
    cbor_head(out, 3, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

/// The public key as a COSE_Key (EC2, ES256, P-256).
fn cose_key(key: &SigningKey) -> Vec<u8> {
    let point = key.verifying_key().to_sec1_point(false);
    let (x, y) = (point.x().expect("uncompressed point"), point.y().expect("uncompressed point"));
    let mut out = Vec::new();
    cbor_head(&mut out, 5, 5);
    cbor_int(&mut out, 1);
    cbor_int(&mut out, 2); // kty: EC2
    cbor_int(&mut out, 3);
    cbor_int(&mut out, ES256); // alg
    cbor_int(&mut out, -1);
    cbor_int(&mut out, 1); // crv: P-256
    cbor_int(&mut out, -2);
    cbor_bytes(&mut out, x);
    cbor_int(&mut out, -3);
    cbor_bytes(&mut out, y);
    out
}

fn auth_data(rp_id: &str, flags: u8, counter: u32, attested: Option<(&[u8], &[u8])>) -> Vec<u8> {
    let mut out = Sha256::digest(rp_id.as_bytes()).to_vec();
    out.push(flags);
    out.extend(counter.to_be_bytes());
    if let Some((cred_id, cose)) = attested {
        out.extend(AAGUID);
        out.extend((cred_id.len() as u16).to_be_bytes());
        out.extend(cred_id);
        out.extend(cose);
    }
    out
}

/// Make a new passkey for `req` on the page at `origin`. `existing` are the
/// credential ids Lockwell already holds (for `excludeCredentials`).
pub fn create<'a>(
    origin: &str,
    req: &CreateRequest,
    existing: impl IntoIterator<Item = &'a str>,
) -> Result<(Passkey, Created), PasskeyError> {
    let o = page_origin(origin)?;
    let rp_id = rp_id_for(&o, req.rp_id.as_deref())?;
    create_checked(&origin_string(&o), &rp_id, req, existing)
}

/// [`create`] for a caller already checked: `origin` (for the client data) and
/// `rp_id` were verified by the caller (Android's Credential Manager: a
/// browser's page origin, or an app the website lists in its asset links).
pub fn create_checked<'a>(
    origin: &str,
    rp_id: &str,
    req: &CreateRequest,
    existing: impl IntoIterator<Item = &'a str>,
) -> Result<(Passkey, Created), PasskeyError> {
    let rp_id = rp_id.to_string();
    if !req.algorithms.is_empty() && !req.algorithms.contains(&ES256) {
        return Err(PasskeyError::NotSupported);
    }
    let existing: Vec<&str> = existing.into_iter().collect();
    if req.exclude.iter().any(|e| existing.contains(&e.trim_end_matches('='))) {
        return Err(PasskeyError::AlreadyRegistered);
    }
    let user_handle = unb64(&req.user_id)?;
    if user_handle.is_empty() || user_handle.len() > 64 {
        return Err(PasskeyError::Invalid("The website sent an account id Lockwell can't use.".into()));
    }
    let client_data_json = client_data("webauthn.create", &req.challenge, origin)?;

    // A fresh key from the operating system's random source (out-of-range
    // values are vanishingly rare; draw again then).
    let key = loop {
        let mut seed = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(seed.as_mut());
        if let Ok(k) = SigningKey::from_slice(seed.as_ref()) {
            break k;
        }
    };
    let mut cred_id = [0u8; 16];
    OsRng.fill_bytes(&mut cred_id);
    let cose = cose_key(&key);
    let ad = auth_data(&rp_id, FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS | FLAG_AT, 0, Some((&cred_id, &cose)));
    let mut att = Vec::new();
    cbor_head(&mut att, 5, 3);
    cbor_text(&mut att, "fmt");
    cbor_text(&mut att, "none");
    cbor_text(&mut att, "attStmt");
    cbor_head(&mut att, 5, 0);
    cbor_text(&mut att, "authData");
    cbor_bytes(&mut att, &ad);

    let pkcs8 = key.to_pkcs8_der().map_err(|_| PasskeyError::Invalid("Couldn't store the new key.".into()))?;
    let spki = key.verifying_key().to_public_key_der().map_err(|_| PasskeyError::Invalid("Couldn't store the new key.".into()))?;
    let passkey = Passkey {
        credential_id: b64(&cred_id),
        rp_id,
        user_handle: b64(&user_handle),
        user_name: req.user_name.chars().take(256).collect(),
        user_display_name: req.user_display_name.chars().take(256).collect(),
        private_key: b64(pkcs8.as_bytes()),
        created: now(),
        counter: 0,
    };
    let created = Created {
        credential_id: passkey.credential_id.clone(),
        client_data_json: b64(client_data_json.as_bytes()),
        attestation_object: b64(&att),
        authenticator_data: b64(&ad),
        public_key: b64(spki.as_bytes()),
        public_key_algorithm: ES256,
    };
    Ok((passkey, created))
}

/// Whether `passkey` may sign in on the page at `origin` for `rp_id`.
pub fn usable(passkey: &Passkey, origin: &str, rp_id: Option<&str>) -> bool {
    let Ok(o) = page_origin(origin) else { return false };
    rp_id_for(&o, rp_id).is_ok_and(|rp| rp == passkey.rp_id)
}

/// Sign in to the page at `origin` with `passkey`, answering `challenge`.
pub fn assert(passkey: &Passkey, origin: &str, rp_id: Option<&str>, challenge: &str) -> Result<Assertion, PasskeyError> {
    let o = page_origin(origin)?;
    let rp = rp_id_for(&o, rp_id)?;
    assert_checked(passkey, &origin_string(&o), &rp, challenge, None)
}

/// [`assert`] for a caller already checked (see [`create_checked`]). A browser
/// that makes its own client data passes its SHA-256 as `client_data_hash`;
/// that is what gets signed then.
pub fn assert_checked(passkey: &Passkey, origin: &str, rp: &str, challenge: &str, client_data_hash: Option<&[u8]>) -> Result<Assertion, PasskeyError> {
    if rp != passkey.rp_id {
        return Err(PasskeyError::NotAllowed(format!("That passkey is for {}, not {rp}.", passkey.rp_id)));
    }
    let client_data_json = client_data("webauthn.get", challenge, origin)?;
    let ad = auth_data(rp, FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS, passkey.counter, None);
    let der = Zeroizing::new(unb64(&passkey.private_key)?);
    let key = SigningKey::from_pkcs8_der(&der).map_err(|_| PasskeyError::Invalid("This passkey's key is damaged.".into()))?;
    let mut signed = ad.clone();
    match client_data_hash {
        Some(h) if h.len() == 32 => signed.extend_from_slice(h),
        Some(_) => return Err(PasskeyError::Invalid("The browser sent a client data hash Lockwell couldn't read.".into())),
        None => signed.extend(Sha256::digest(client_data_json.as_bytes())),
    }
    let sig: Signature = key.sign(&signed);
    Ok(Assertion {
        credential_id: passkey.credential_id.clone(),
        client_data_json: b64(client_data_json.as_bytes()),
        authenticator_data: b64(&ad),
        signature: b64(sig.to_der().as_bytes()),
        user_handle: passkey.user_handle.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::VerifyingKey;
    use p256::pkcs8::DecodePublicKey;

    fn request() -> CreateRequest {
        CreateRequest {
            rp_id: Some("example.com".into()),
            rp_name: "Example".into(),
            user_id: b64(b"user-42"),
            user_name: "sam@example.com".into(),
            user_display_name: "Sam".into(),
            challenge: b64(b"registration challenge 123"),
            algorithms: vec![-8, ES256, -257],
            exclude: vec![],
        }
    }

    /// Writes a registration and a sign-in to `$LOCKWELL_WEBAUTHN_DUMP`, for
    /// checking with an independent WebAuthn server library.
    #[test]
    fn dump_for_external_check() {
        let Ok(path) = std::env::var("LOCKWELL_WEBAUTHN_DUMP") else { return };
        let mut req = request();
        req.challenge = b64(b"external-registration-challenge");
        let (pk, created) = create("https://login.example.com", &req, []).unwrap();
        let a = assert(&pk, "https://login.example.com", Some("example.com"), &b64(b"external-login-challenge")).unwrap();
        let out = serde_json::json!({ "created": created, "assertion": a });
        std::fs::write(path, serde_json::to_vec_pretty(&out).unwrap()).unwrap();
    }

    #[test]
    fn rp_ids_must_belong_to_the_page() {
        let o = page_origin("https://login.example.com").unwrap();
        assert_eq!(rp_id_for(&o, None).unwrap(), "login.example.com");
        assert_eq!(rp_id_for(&o, Some("example.com")).unwrap(), "example.com");
        assert_eq!(rp_id_for(&o, Some("Login.Example.com.")).unwrap(), "login.example.com");
        for bad in ["com", "other.com", "evilexample.com", "a.login.example.com"] {
            assert!(rp_id_for(&o, Some(bad)).is_err(), "{bad}");
        }
        assert!(rp_id_for(&page_origin("https://a.github.io").unwrap(), Some("github.io")).is_err());
        assert!(page_origin("http://example.com").is_err());
        assert!(page_origin("http://localhost:8080").is_ok());
        assert!(page_origin("chrome-extension://abc").is_err());
    }

    #[test]
    fn a_new_passkey_registers_and_signs_in() {
        let (pk, created) = create("https://www.example.com", &request(), []).unwrap();
        assert_eq!(pk.rp_id, "example.com");
        assert_eq!(B64URL.decode(&pk.user_handle).unwrap(), b"user-42");

        // Client data is what the website checks first.
        let cd: serde_json::Value = serde_json::from_slice(&B64URL.decode(&created.client_data_json).unwrap()).unwrap();
        assert_eq!(cd["type"], "webauthn.create");
        assert_eq!(cd["origin"], "https://www.example.com");
        assert_eq!(B64URL.decode(cd["challenge"].as_str().unwrap()).unwrap(), b"registration challenge 123");

        // Authenticator data: rp id hash, flags, counter, AAGUID, credential id, COSE key.
        let ad = B64URL.decode(&created.authenticator_data).unwrap();
        assert_eq!(&ad[..32], Sha256::digest(b"example.com").as_slice());
        assert_eq!(ad[32], 0x5d);
        assert_eq!(&ad[33..37], &[0, 0, 0, 0]);
        assert_eq!(&ad[37..53], &AAGUID);
        let id_len = u16::from_be_bytes([ad[53], ad[54]]) as usize;
        assert_eq!(B64URL.encode(&ad[55..55 + id_len]), pk.credential_id);
        let cose = &ad[55 + id_len..];
        assert_eq!(cose[0], 0xa5, "a map of five entries");
        // The attestation object embeds the same authenticator data.
        let att = B64URL.decode(&created.attestation_object).unwrap();
        assert!(att.windows(ad.len()).any(|w| w == ad.as_slice()));
        assert!(att.windows(4).any(|w| w == b"none"));

        // Sign in, and check the signature with the public key the website got.
        let spki = B64URL.decode(&created.public_key).unwrap();
        let vk = VerifyingKey::from_public_key_der(&spki).unwrap();
        let a = assert(&pk, "https://example.com", Some("example.com"), &b64(b"login challenge")).unwrap();
        let cd = B64URL.decode(&a.client_data_json).unwrap();
        let cdv: serde_json::Value = serde_json::from_slice(&cd).unwrap();
        assert_eq!(cdv["type"], "webauthn.get");
        let ad = B64URL.decode(&a.authenticator_data).unwrap();
        assert_eq!(ad.len(), 37);
        assert_eq!(ad[32], 0x1d);
        let mut signed = ad.clone();
        signed.extend(Sha256::digest(&cd));
        let sig = Signature::from_der(&B64URL.decode(&a.signature).unwrap()).unwrap();
        vk.verify(&signed, &sig).unwrap();
        assert_eq!(a.user_handle, pk.user_handle);

        // An Android app (checked by the caller): its origin goes into the client data.
        let app = "android:apk-key-hash:abc";
        let a = assert_checked(&pk, app, "example.com", &b64(b"c2"), None).unwrap();
        let cd: serde_json::Value = serde_json::from_slice(&B64URL.decode(&a.client_data_json).unwrap()).unwrap();
        assert_eq!(cd["origin"], app);
        // A browser that makes its own client data: its hash is what's signed.
        let hash = Sha256::digest(b"the browser's client data");
        let a = assert_checked(&pk, "https://example.com", "example.com", &b64(b"c3"), Some(hash.as_slice())).unwrap();
        let mut signed = B64URL.decode(&a.authenticator_data).unwrap();
        signed.extend(hash.as_slice());
        vk.verify(&signed, &Signature::from_der(&B64URL.decode(&a.signature).unwrap()).unwrap()).unwrap();
        // Another site's passkey: refused.
        assert!(assert_checked(&pk, app, "other.test", &b64(b"c4"), None).is_err());
    }

    /// Passkeys already in vaults hold PKCS#8 keys made by earlier versions
    /// (p256 0.13). This one, made by 1.5.0 for testing only, must still sign.
    #[test]
    fn signs_with_a_standard_pkcs8_key() {
        let mut pk = Passkey::default();
        pk.rp_id = "example.com".into();
        pk.credential_id = "dGVzdA".into();
        pk.private_key = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg9yQrtfMHqCY7w8SazfCpTfCTSsAZ4Ay0dCGNbCrgn3ChRANCAARIVvzSaMRvAwZCouQjxD1IBbSie8hodU8sTHF_U0wsUn4Lx8bdmQtSx4asrEz0W55OdVnCnqrVH582Tf0DSTb3".into();
        pk.user_handle = "dQ".into();
        let a = assert(&pk, "https://example.com", None, &b64(b"challenge")).unwrap();
        assert!(!a.signature.is_empty());
    }

    #[test]
    fn wrong_sites_algorithms_and_duplicates_are_refused() {
        let (pk, _) = create("https://example.com", &request(), []).unwrap();
        assert!(matches!(assert(&pk, "https://evil.test", Some("example.com"), &b64(b"c")), Err(PasskeyError::NotAllowed(_))));
        assert!(matches!(assert(&pk, "https://evil.test", None, &b64(b"c")), Err(PasskeyError::NotAllowed(_))));
        assert!(usable(&pk, "https://example.com", None));
        assert!(!usable(&pk, "https://www.example.com", None), "rp id defaults to the page's own host");
        assert!(usable(&pk, "https://www.example.com", Some("example.com")));
        let mut rsa_only = request();
        rsa_only.algorithms = vec![-257];
        assert_eq!(create("https://example.com", &rsa_only, []).unwrap_err(), PasskeyError::NotSupported);
        let mut again = request();
        again.exclude = vec![pk.credential_id.clone()];
        assert_eq!(create("https://example.com", &again, [pk.credential_id.as_str()]).unwrap_err(), PasskeyError::AlreadyRegistered);
        assert!(format!("{pk:?}").contains("<hidden>"));
    }
}
