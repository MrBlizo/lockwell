//! The Lockwell vault: file format, key handling and item storage.
//!
//! File layout (all integers little-endian):
//!
//! ```text
//! "LKWV"            4 bytes  magic
//! format version    u16      currently 1
//! header length     u32      H
//! header            H bytes  UTF-8 JSON (vault id, KDF algorithm + parameters + salt, cipher)
//! body length       u32      B
//! body              B bytes  UTF-8 JSON (wrapped vault key, sealed manifest, sealed items)
//! ```
//!
//! The first `10 + H` bytes ("header bytes") are bound as associated data to
//! the wrapped vault key and to the manifest, so changing a single header byte
//! makes unlocking fail. See SECURITY.md for the full design.

pub mod crypto;
pub mod model;
pub mod sync;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use zeroize::Zeroizing;

pub use crypto::KdfParams;
use crypto::{SecretKey, Sealed, NONCE_LEN, SALT_LEN};
pub use model::*;

pub const MAGIC: &[u8; 4] = b"LKWV";
pub const FORMAT_VERSION: u16 = 1;
const MAX_SECTION: usize = 256 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultError {
    /// The derived key could not unwrap the vault key: either the master
    /// password is wrong or the authenticated header was altered.
    WrongPasswordOrTamperedHeader,
    /// Authentication failed on data other than the key (items, manifest).
    Tampered(String),
    /// The file is structurally broken.
    Corrupt(String),
    NotAVault,
    UnsupportedVersion(u16),
    Io(String),
    Locked,
    NotFound(String),
    Invalid(String),
    /// Another copy of this vault is locked with a different vault key (its
    /// master password was changed on another device).
    KeyChanged,
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VaultError::WrongPasswordOrTamperedHeader => write!(
                f,
                "That master password didn't unlock the vault. Check it and try again. (If you're sure it is right, the vault file's header may have been altered.)"
            ),
            VaultError::Tampered(what) => write!(f, "The vault file failed its integrity check ({what}). It may have been altered or damaged; nothing was decrypted."),
            VaultError::Corrupt(what) => write!(f, "The vault file is damaged: {what}."),
            VaultError::NotAVault => write!(f, "This file is not a Lockwell vault or backup."),
            VaultError::UnsupportedVersion(v) => write!(f, "This vault uses format version {v}, which this version of Lockwell can't read."),
            VaultError::Io(e) => write!(f, "Couldn't read or write the vault file: {e}"),
            VaultError::Locked => write!(f, "Lockwell is locked."),
            VaultError::NotFound(what) => write!(f, "{what} was not found."),
            VaultError::Invalid(what) => write!(f, "{what}"),
            VaultError::KeyChanged => write!(f, "The master password of this vault was changed on another device. Unlock it again with the new password."),
        }
    }
}

impl std::error::Error for VaultError {}

impl From<std::io::Error> for VaultError {
    fn from(e: std::io::Error) -> Self {
        VaultError::Io(e.to_string())
    }
}

// ---------------------------------------------------------------- on-disk JSON

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct KdfHeader {
    pub algorithm: String,
    #[serde(flatten)]
    pub params: KdfParams,
    pub salt: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Header {
    pub app: String,
    pub vault_uuid: String,
    pub created: u64,
    pub cipher: String,
    pub kdf: KdfHeader,
}

#[derive(Serialize, Deserialize)]
struct SealedJson {
    nonce: String,
    data: String,
}

#[derive(Serialize, Deserialize)]
struct SealedItemJson {
    id: String,
    nonce: String,
    data: String,
}

#[derive(Serialize, Deserialize)]
struct Body {
    wrapped_key: SealedJson,
    manifest: SealedJson,
    items: Vec<SealedItemJson>,
}

#[derive(Serialize, Deserialize)]
struct ManifestEntry {
    id: String,
    nonce: String,
}

#[derive(Serialize, Deserialize)]
struct Manifest {
    revision: u64,
    vaults: Vec<VaultMeta>,
    items: Vec<ManifestEntry>,
}

impl SealedJson {
    fn from(s: &Sealed) -> Self {
        SealedJson { nonce: B64.encode(s.nonce), data: B64.encode(&s.ciphertext) }
    }
    fn to_sealed(&self) -> Result<Sealed, VaultError> {
        decode_sealed(&self.nonce, &self.data)
    }
}

fn decode_sealed(nonce: &str, data: &str) -> Result<Sealed, VaultError> {
    let n = B64.decode(nonce).map_err(|_| VaultError::Corrupt("bad nonce encoding".into()))?;
    if n.len() != NONCE_LEN {
        return Err(VaultError::Corrupt("bad nonce length".into()));
    }
    let mut nonce_arr = [0u8; NONCE_LEN];
    nonce_arr.copy_from_slice(&n);
    let ciphertext = B64.decode(data).map_err(|_| VaultError::Corrupt("bad ciphertext encoding".into()))?;
    Ok(Sealed { nonce: nonce_arr, ciphertext })
}

fn aad(label: &str, parts: &[&[u8]]) -> Vec<u8> {
    let mut v = Vec::with_capacity(64);
    v.extend_from_slice(label.as_bytes());
    for p in parts {
        v.push(0);
        v.extend_from_slice(p);
    }
    v
}

fn item_aad(vault_uuid: &str, item_id: &str) -> Vec<u8> {
    aad("lockwell/item/v1", &[vault_uuid.as_bytes(), item_id.as_bytes()])
}

/// Serialise magic + version + header into the exact bytes that get authenticated.
fn header_bytes(header: &Header) -> Result<Vec<u8>, VaultError> {
    let json = serde_json::to_vec(header).map_err(|e| VaultError::Corrupt(e.to_string()))?;
    let mut out = Vec::with_capacity(10 + json.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&(json.len() as u32).to_le_bytes());
    out.extend_from_slice(&json);
    Ok(out)
}

/// The parts of a vault file before anything is decrypted.
pub struct ParsedFile<'a> {
    pub header: Header,
    pub header_bytes: &'a [u8],
    body: &'a [u8],
}

/// Read and check the plain header of a vault file (no password needed).
pub fn parse_file(bytes: &[u8]) -> Result<ParsedFile<'_>, VaultError> {
    if bytes.len() < 10 || &bytes[0..4] != MAGIC {
        return Err(VaultError::NotAVault);
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    if version != FORMAT_VERSION {
        return Err(VaultError::UnsupportedVersion(version));
    }
    let h_len = u32::from_le_bytes(bytes[6..10].try_into().unwrap()) as usize;
    if h_len > MAX_SECTION || bytes.len() < 10 + h_len + 4 {
        return Err(VaultError::Corrupt("header length is wrong".into()));
    }
    let header_end = 10 + h_len;
    let header: Header = serde_json::from_slice(&bytes[10..header_end])
        .map_err(|_| VaultError::Tampered("the header is not readable".into()))?;
    if header.app != "lockwell" || header.kdf.algorithm != "argon2id" || header.cipher != "xchacha20poly1305" {
        return Err(VaultError::Corrupt("unknown algorithm in header".into()));
    }
    header.kdf.params.validate()?;
    let b_len = u32::from_le_bytes(bytes[header_end..header_end + 4].try_into().unwrap()) as usize;
    if b_len > MAX_SECTION || bytes.len() != header_end + 4 + b_len {
        return Err(VaultError::Corrupt("body length is wrong".into()));
    }
    Ok(ParsedFile { header, header_bytes: &bytes[..header_end], body: &bytes[header_end + 4..] })
}

/// Read the KDF parameters a file asks for.
pub fn read_kdf_params(bytes: &[u8]) -> Result<KdfParams, VaultError> {
    Ok(parse_file(bytes)?.header.kdf.params)
}

// ---------------------------------------------------------------- unlocked vault

/// An unlocked vault. Holding one means the decrypted items are in memory; drop
/// it to lock (every key and item wipes itself).
pub struct Vault {
    header: Header,
    vault_key: SecretKey,
    wrapped_key: Sealed,
    revision: u64,
    pub vaults: Vec<VaultMeta>,
    pub items: Vec<Item>,
}

impl Vault {
    fn vault_key_clone(&self) -> SecretKey {
        secrecy::SecretBox::new(Box::new(*self.vault_key.expose_secret()))
    }

    /// Create a new, empty vault protected by `password`.
    pub fn create(password: &[u8], params: KdfParams, vault_names: &[&str]) -> Result<Vault, VaultError> {
        params.validate()?;
        let salt = crypto::random_bytes::<SALT_LEN>();
        let header = Header {
            app: "lockwell".into(),
            vault_uuid: new_id(),
            created: now(),
            cipher: "xchacha20poly1305".into(),
            kdf: KdfHeader { algorithm: "argon2id".into(), params, salt: B64.encode(salt) },
        };
        let kek = crypto::derive_key(password, &salt, &params)?;
        let vault_key = crypto::random_key();
        let hb = header_bytes(&header)?;
        let wrapped_key = crypto::wrap_key(&kek, &vault_key, &aad("lockwell/key/v1", &[&hb]))?;
        let colors = ["#0F4C5C", "#E8A33D", "#5B7C99", "#7A9E7E"];
        let vaults = vault_names
            .iter()
            .enumerate()
            .map(|(i, n)| VaultMeta { id: new_id(), name: (*n).to_string(), color: colors[i % colors.len()].into() })
            .collect();
        Ok(Vault { header, vault_key, wrapped_key, revision: 0, vaults, items: Vec::new() })
    }

    /// Decrypt a vault file with the master password.
    pub fn open(bytes: &[u8], password: &[u8]) -> Result<Vault, VaultError> {
        let parsed = parse_file(bytes)?;
        let body: Body =
            serde_json::from_slice(parsed.body).map_err(|_| VaultError::Tampered("the body is not readable".into()))?;
        let salt = B64.decode(&parsed.header.kdf.salt).map_err(|_| VaultError::Corrupt("bad salt".into()))?;
        if salt.len() < SALT_LEN {
            return Err(VaultError::Corrupt("salt too short".into()));
        }
        let kek = crypto::derive_key(password, &salt, &parsed.header.kdf.params)?;
        let wrapped_key = body.wrapped_key.to_sealed()?;
        let vault_key = crypto::unwrap_key(&kek, &wrapped_key, &aad("lockwell/key/v1", &[parsed.header_bytes]))?;
        drop(kek);
        Vault::open_parsed(parsed, vault_key)
    }

    /// Decrypt the manifest and items of a parsed file with its vault key.
    fn open_parsed(parsed: ParsedFile<'_>, vault_key: SecretKey) -> Result<Vault, VaultError> {
        let header = parsed.header.clone();
        let body: Body =
            serde_json::from_slice(parsed.body).map_err(|_| VaultError::Tampered("the body is not readable".into()))?;
        let wrapped_key = body.wrapped_key.to_sealed()?;
        let manifest_plain = crypto::open(
            &vault_key,
            &body.manifest.to_sealed()?,
            &aad("lockwell/manifest/v1", &[parsed.header_bytes]),
        )
        .map_err(|_| VaultError::Tampered("manifest".into()))?;
        let manifest: Manifest = serde_json::from_slice(&manifest_plain)
            .map_err(|_| VaultError::Corrupt("manifest is not readable".into()))?;
        drop(manifest_plain);

        // The manifest lists every item with the nonce it was sealed under, so
        // removing, adding, swapping or rolling back a single item is detected.
        if manifest.items.len() != body.items.len() {
            return Err(VaultError::Tampered("the list of items does not match the manifest".into()));
        }
        let expected: HashMap<&str, &str> = manifest.items.iter().map(|e| (e.id.as_str(), e.nonce.as_str())).collect();
        let mut items = Vec::with_capacity(body.items.len());
        for sealed in &body.items {
            match expected.get(sealed.id.as_str()) {
                Some(n) if *n == sealed.nonce => {}
                _ => return Err(VaultError::Tampered(format!("item {} is not in the manifest", short(&sealed.id)))),
            }
            let s = decode_sealed(&sealed.nonce, &sealed.data)?;
            let plain = crypto::open(&vault_key, &s, &item_aad(&header.vault_uuid, &sealed.id))
                .map_err(|_| VaultError::Tampered(format!("item {}", short(&sealed.id))))?;
            let item: Item =
                serde_json::from_slice(&plain).map_err(|_| VaultError::Corrupt("an item is not readable".into()))?;
            if item.id != sealed.id {
                return Err(VaultError::Tampered("item id mismatch".into()));
            }
            items.push(item);
        }
        Ok(Vault { header, vault_key, wrapped_key, revision: manifest.revision, vaults: manifest.vaults, items })
    }

    /// Encrypt everything into the file format. Every item gets a fresh nonce.
    pub fn to_bytes(&mut self) -> Result<Vec<u8>, VaultError> {
        self.revision += 1;
        let hb = header_bytes(&self.header)?;
        let mut sealed_items = Vec::with_capacity(self.items.len());
        let mut entries = Vec::with_capacity(self.items.len());
        for item in &self.items {
            let plain = Zeroizing::new(serde_json::to_vec(item).map_err(|e| VaultError::Corrupt(e.to_string()))?);
            let s = crypto::seal(&self.vault_key, &plain, &item_aad(&self.header.vault_uuid, &item.id))?;
            let nonce = B64.encode(s.nonce);
            entries.push(ManifestEntry { id: item.id.clone(), nonce: nonce.clone() });
            sealed_items.push(SealedItemJson { id: item.id.clone(), nonce, data: B64.encode(&s.ciphertext) });
        }
        let manifest = Manifest { revision: self.revision, vaults: self.vaults.clone(), items: entries };
        let manifest_plain =
            Zeroizing::new(serde_json::to_vec(&manifest).map_err(|e| VaultError::Corrupt(e.to_string()))?);
        let sealed_manifest = crypto::seal(&self.vault_key, &manifest_plain, &aad("lockwell/manifest/v1", &[&hb]))?;
        let body = Body {
            wrapped_key: SealedJson::from(&self.wrapped_key),
            manifest: SealedJson::from(&sealed_manifest),
            items: sealed_items,
        };
        let body_json = serde_json::to_vec(&body).map_err(|e| VaultError::Corrupt(e.to_string()))?;
        let mut out = hb;
        out.extend_from_slice(&(body_json.len() as u32).to_le_bytes());
        out.extend_from_slice(&body_json);
        Ok(out)
    }

    /// Change the master password (and optionally raise the KDF costs).
    ///
    /// The vault key is replaced too, so every item is re-encrypted on the next
    /// [`Vault::to_bytes`]. Without that, an older copy of the file (an automatic
    /// backup, a synced copy) still opens with the *old* password and hands out
    /// the vault key, which would keep decrypting the current file for ever.
    /// Callers must save right after this and discard older copies they keep.
    /// Check `password` against the current header (constant-time on the key).
    pub fn verify_password(&self, password: &[u8]) -> Result<(), VaultError> {
        let salt = B64.decode(&self.header.kdf.salt).map_err(|_| VaultError::Corrupt("bad salt".into()))?;
        let kek = crypto::derive_key(password, &salt, &self.header.kdf.params)?;
        let hb = header_bytes(&self.header)?;
        let check = crypto::unwrap_key(&kek, &self.wrapped_key, &aad("lockwell/key/v1", &[&hb]))?;
        if !bool::from(subtle::ConstantTimeEq::ct_eq(&check.expose_secret()[..], &self.vault_key.expose_secret()[..])) {
            return Err(VaultError::WrongPasswordOrTamperedHeader);
        }
        Ok(())
    }

    /// Protect the vault key with costlier key-derivation settings, keeping the
    /// same password and vault key (so items, Windows Hello and backups keep
    /// working). Returns `false` when the vault already uses at least `params`.
    pub fn strengthen_kdf(&mut self, password: &[u8], params: KdfParams) -> Result<bool, VaultError> {
        let target = self.header.kdf.params.max_with(params);
        if target == self.header.kdf.params {
            return Ok(false);
        }
        target.validate()?;
        self.verify_password(password)?;
        let new_salt = crypto::random_bytes::<SALT_LEN>();
        let mut header = self.header.clone();
        header.kdf = KdfHeader { algorithm: "argon2id".into(), params: target, salt: B64.encode(new_salt) };
        let kek = crypto::derive_key(password, &new_salt, &target)?;
        let hb = header_bytes(&header)?;
        self.wrapped_key = crypto::wrap_key(&kek, &self.vault_key, &aad("lockwell/key/v1", &[&hb]))?;
        self.header = header;
        Ok(true)
    }

    pub fn change_password(&mut self, old: &[u8], new: &[u8], params: Option<KdfParams>) -> Result<(), VaultError> {
        // Check the old password against the current header first.
        self.verify_password(old)?;
        let params = params.unwrap_or(self.header.kdf.params);
        params.validate()?;
        let new_salt = crypto::random_bytes::<SALT_LEN>();
        let mut header = self.header.clone();
        header.kdf = KdfHeader { algorithm: "argon2id".into(), params, salt: B64.encode(new_salt) };
        let new_kek = crypto::derive_key(new, &new_salt, &params)?;
        let new_hb = header_bytes(&header)?;
        let new_vault_key = crypto::random_key();
        self.wrapped_key = crypto::wrap_key(&new_kek, &new_vault_key, &aad("lockwell/key/v1", &[&new_hb]))?;
        self.vault_key = new_vault_key;
        self.header = header;
        Ok(())
    }

    /// Wrap the vault key under a second key (for example one that Windows Hello
    /// releases), so the vault can be opened without typing the master password.
    /// The result is bound to this vault; it stops working when the vault key
    /// changes (a master-password change).
    pub fn wrap_key_for_unlock(&self, kek: &[u8; crypto::KEY_LEN]) -> Result<String, VaultError> {
        let k: SecretKey = secrecy::SecretBox::new(Box::new(*kek));
        let sealed = crypto::wrap_key(&k, &self.vault_key, &quick_unlock_aad(&self.header.vault_uuid))?;
        serde_json::to_string(&SealedJson::from(&sealed)).map_err(|e| VaultError::Corrupt(e.to_string()))
    }

    /// Open a vault file with a key made by [`Vault::wrap_key_for_unlock`].
    pub fn open_with_unlock_key(bytes: &[u8], kek: &[u8; crypto::KEY_LEN], wrapped: &str) -> Result<Vault, VaultError> {
        let parsed = parse_file(bytes)?;
        let sj: SealedJson = serde_json::from_str(wrapped).map_err(|_| VaultError::Corrupt("unlock key is not readable".into()))?;
        let k: SecretKey = secrecy::SecretBox::new(Box::new(*kek));
        let vault_key = crypto::unwrap_key(&k, &sj.to_sealed()?, &quick_unlock_aad(&parsed.header.vault_uuid))
            .map_err(|_| VaultError::Invalid("Quick unlock needs to be set up again.".into()))?;
        Vault::open_parsed(parsed, vault_key).map_err(|e| match e {
            VaultError::Tampered(_) => VaultError::Invalid("Quick unlock needs to be set up again (the master password was changed).".into()),
            other => other,
        })
    }

    /// Encrypt data that belongs with this vault but lives in its own file
    /// (the website-icon cache), under the vault key. `purpose` names the data
    /// and is authenticated, so one kind can't be passed off as another.
    pub fn seal_side_data(&self, purpose: &str, data: &[u8]) -> Result<Vec<u8>, VaultError> {
        let sealed = crypto::seal(&self.vault_key, data, &side_data_aad(&self.header.vault_uuid, purpose))?;
        let mut out = Vec::with_capacity(NONCE_LEN + sealed.ciphertext.len());
        out.extend_from_slice(&sealed.nonce);
        out.extend_from_slice(&sealed.ciphertext);
        Ok(out)
    }

    /// Encrypt an attachment's contents under the vault key, bound to the vault,
    /// the item and the attachment, so a file can't be swapped onto another item.
    /// The result is the nonce followed by the ciphertext.
    pub fn seal_attachment(&self, item_id: &str, attachment_id: &str, data: &[u8]) -> Result<Vec<u8>, VaultError> {
        let sealed = crypto::seal(&self.vault_key, data, &attachment_aad(&self.header.vault_uuid, item_id, attachment_id))?;
        let mut out = Vec::with_capacity(NONCE_LEN + sealed.ciphertext.len());
        out.extend_from_slice(&sealed.nonce);
        out.extend_from_slice(&sealed.ciphertext);
        Ok(out)
    }

    pub fn open_attachment(&self, item_id: &str, attachment_id: &str, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        if bytes.len() < NONCE_LEN {
            return Err(VaultError::Tampered("attachment".into()));
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&bytes[..NONCE_LEN]);
        let sealed = Sealed { nonce, ciphertext: bytes[NONCE_LEN..].to_vec() };
        crypto::open(&self.vault_key, &sealed, &attachment_aad(&self.header.vault_uuid, item_id, attachment_id))
            .map_err(|_| VaultError::Tampered("attachment".into()))
    }

    /// Every attachment id any item (trash included) still uses.
    pub fn attachment_ids(&self) -> std::collections::HashSet<String> {
        self.items.iter().flat_map(|i| i.attachments.iter().map(|a| a.id.clone())).collect()
    }

    /// Decrypt what [`Vault::seal_side_data`] made. `None` when it was made for
    /// another vault or purpose, under an older vault key, or was changed.
    pub fn open_side_data(&self, purpose: &str, bytes: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        if bytes.len() < NONCE_LEN {
            return None;
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&bytes[..NONCE_LEN]);
        let sealed = Sealed { nonce, ciphertext: bytes[NONCE_LEN..].to_vec() };
        crypto::open(&self.vault_key, &sealed, &side_data_aad(&self.header.vault_uuid, purpose)).ok()
    }

    pub fn kdf_params(&self) -> KdfParams {
        self.header.kdf.params
    }

    pub fn vault_uuid(&self) -> &str {
        &self.header.vault_uuid
    }

    pub fn item(&self, id: &str) -> Result<&Item, VaultError> {
        self.items.iter().find(|i| i.id == id).ok_or_else(|| VaultError::NotFound("That item".into()))
    }

    pub fn item_mut(&mut self, id: &str) -> Result<&mut Item, VaultError> {
        self.items.iter_mut().find(|i| i.id == id).ok_or_else(|| VaultError::NotFound("That item".into()))
    }

    pub fn add_item(&mut self, mut item: Item) -> String {
        if item.id.is_empty() {
            item.id = new_id();
        }
        let t = now();
        if item.created == 0 {
            item.created = t;
        }
        item.updated = t;
        if item.password_changed == 0 {
            item.password_changed = item.created;
        }
        let id = item.id.clone();
        self.items.push(item);
        id
    }

    /// Items that aren't in the trash.
    pub fn active_items(&self) -> impl Iterator<Item = &Item> {
        self.items.iter().filter(|i| !i.is_trashed())
    }

    /// Move an item to the trash (it can be restored for [`TRASH_DAYS`] days).
    pub fn trash_item(&mut self, id: &str, now: u64) -> Result<(), VaultError> {
        let item = self.item_mut(id)?;
        item.trashed = now.max(1);
        Ok(())
    }

    pub fn restore_item(&mut self, id: &str) -> Result<(), VaultError> {
        let item = self.item_mut(id)?;
        item.trashed = 0;
        Ok(())
    }

    /// Delete items that have been in the trash longer than [`TRASH_DAYS`]. Returns how many.
    pub fn purge_expired_trash(&mut self, now: u64) -> usize {
        let before = self.items.len();
        self.items.retain(|i| !i.is_trashed() || now.saturating_sub(i.trashed) < TRASH_DAYS * 86_400);
        before - self.items.len()
    }

    /// Delete every item in the trash. Returns how many.
    pub fn empty_trash(&mut self) -> usize {
        let before = self.items.len();
        self.items.retain(|i| !i.is_trashed());
        before - self.items.len()
    }

    /// Fold logins that are the same login saved more than once into `keep`:
    /// it gains their tags, websites and notes (and stays a favorite or
    /// "ask again" if any of them was), then they move to the trash, where
    /// they can be restored for [`TRASH_DAYS`] days. Ids that aren't a
    /// duplicate of `keep` are skipped. Returns how many moved to the trash.
    pub fn merge_duplicates(&mut self, keep: &str, others: &[String], now: u64) -> Result<usize, VaultError> {
        let mut moved = 0;
        for id in others.iter().filter(|id| id.as_str() != keep) {
            let (k, o) = (self.item(keep)?.clone(), self.item(id)?.clone());
            if crate::health::duplicates(&[k, o.clone()]).len() != 1 {
                continue;
            }
            let item = self.item_mut(keep)?;
            for t in &o.tags {
                if !item.tags.iter().any(|x| x.eq_ignore_ascii_case(t)) {
                    item.tags.push(t.clone());
                }
            }
            for url in o.urls() {
                if !item.urls().contains(&url) {
                    item.fields.push(Field::new("", "Website", FieldKind::Url, &url));
                }
            }
            let notes = o.notes.trim();
            if !notes.is_empty() && !item.notes.contains(notes) {
                item.notes = if item.notes.trim().is_empty() { notes.to_string() } else { format!("{}\n\n{notes}", item.notes.trim_end()) };
            }
            item.favorite |= o.favorite;
            item.reprompt |= o.reprompt;
            item.updated = now;
            self.trash_item(id, now)?;
            moved += 1;
        }
        Ok(moved)
    }

    /// Store a new passkey with the login for its website and account, or in a
    /// new login. `page` is the address it was made on (also matched).
    /// Returns the item's id.
    pub fn add_passkey(&mut self, pk: Passkey, page: &str, rp_name: &str, now: u64) -> Result<String, VaultError> {
        use crate::matching;
        let site_url = format!("https://{}", pk.rp_id);
        let target = self
            .active_items()
            .filter(|i| i.kind == ItemKind::Login)
            .filter(|i| {
                let urls = i.urls();
                matching::best_match(urls.iter().map(String::as_str), &site_url).is_some() || matching::best_match(urls.iter().map(String::as_str), page).is_some()
            })
            .find(|i| {
                let u = i.field_value("username");
                u.is_empty() || u.eq_ignore_ascii_case(&pk.user_name)
            })
            .map(|i| i.id.clone());
        match target {
            Some(id) => {
                let item = self.item_mut(&id)?;
                if item.field_value("username").is_empty() {
                    if let Some(f) = item.fields.iter_mut().find(|f| f.key == "username") {
                        f.value = pk.user_name.clone();
                    }
                }
                item.passkeys.push(pk);
                item.updated = now;
                Ok(id)
            }
            None => {
                let vault_id = self.vaults.first().map(|m| m.id.clone()).ok_or_else(|| VaultError::NotFound("A vault to save the passkey in".into()))?;
                let mut item = Item::default();
                item.vault_id = vault_id;
                item.kind = ItemKind::Login;
                item.title = if rp_name.trim().is_empty() { pk.rp_id.clone() } else { rp_name.trim().chars().take(100).collect() };
                item.fields = template(ItemKind::Login);
                for f in item.fields.iter_mut() {
                    match f.key.as_str() {
                        "username" => f.value = pk.user_name.clone(),
                        "url" => f.value = site_url.clone(),
                        _ => {}
                    }
                }
                item.passkeys.push(pk);
                Ok(self.add_item(item))
            }
        }
    }

    /// Move an item into another vault of this file.
    pub fn move_item(&mut self, id: &str, vault_id: &str) -> Result<(), VaultError> {
        if !self.vaults.iter().any(|v| v.id == vault_id) {
            return Err(VaultError::NotFound("That vault".into()));
        }
        let item = self.item_mut(id)?;
        item.vault_id = vault_id.to_string();
        Ok(())
    }

    /// Copy an item into another vault (the copy gets a new id and no history).
    pub fn duplicate_item(&mut self, id: &str, vault_id: &str, now: u64) -> Result<String, VaultError> {
        if !self.vaults.iter().any(|v| v.id == vault_id) {
            return Err(VaultError::NotFound("That vault".into()));
        }
        let mut copy = self.item(id)?.clone();
        copy.id = new_id();
        copy.vault_id = vault_id.to_string();
        copy.created = now;
        copy.updated = now;
        copy.history.clear();
        copy.trashed = 0;
        // Attached files are sealed to the original item, and a passkey can
        // only exist once: neither is copied.
        copy.attachments.clear();
        copy.passkeys.clear();
        let new = copy.id.clone();
        self.items.push(copy);
        Ok(new)
    }

    /// Delete an item for good (no trash).
    pub fn delete_item(&mut self, id: &str) -> Result<(), VaultError> {
        let pos = self.items.iter().position(|i| i.id == id).ok_or_else(|| VaultError::NotFound("That item".into()))?;
        self.items.remove(pos);
        Ok(())
    }

    /// Copy every vault and item into a separate, independently encrypted
    /// backup protected by `password`.
    pub fn export_backup(&self, password: &[u8], params: KdfParams) -> Result<Vec<u8>, VaultError> {
        let mut b = Vault::create(password, params, &[])?;
        b.vaults = self.vaults.clone();
        b.items = self.items.clone();
        b.to_bytes()
    }

    /// Merge a decrypted backup into this vault. Vaults are matched by name;
    /// items already present (same id) are skipped. Returns how many items were added.
    pub fn merge_from(&mut self, other: &Vault) -> usize {
        let mut map: HashMap<String, String> = HashMap::new();
        for v in &other.vaults {
            let target = match self.vaults.iter().find(|m| m.name.eq_ignore_ascii_case(&v.name)) {
                Some(m) => m.id.clone(),
                None => {
                    let nv = VaultMeta { id: new_id(), name: v.name.clone(), color: v.color.clone() };
                    let id = nv.id.clone();
                    self.vaults.push(nv);
                    id
                }
            };
            map.insert(v.id.clone(), target);
        }
        let fallback = self.vaults.first().map(|v| v.id.clone()).unwrap_or_default();
        let mut added = 0;
        for item in &other.items {
            if self.items.iter().any(|i| i.id == item.id) {
                continue;
            }
            let mut copy = item.clone();
            copy.vault_id = map.get(&item.vault_id).cloned().unwrap_or_else(|| fallback.clone());
            self.items.push(copy);
            added += 1;
        }
        added
    }
}

fn attachment_aad(vault_uuid: &str, item_id: &str, attachment_id: &str) -> Vec<u8> {
    aad("lockwell/attachment/v1", &[vault_uuid.as_bytes(), item_id.as_bytes(), attachment_id.as_bytes()])
}

fn side_data_aad(vault_uuid: &str, purpose: &str) -> Vec<u8> {
    aad("lockwell/side-data/v1", &[vault_uuid.as_bytes(), purpose.as_bytes()])
}

fn quick_unlock_aad(vault_uuid: &str) -> Vec<u8> {
    aad("lockwell/quick-unlock/v1", &[vault_uuid.as_bytes()])
}

fn short(id: &str) -> &str {
    &id[..id.len().min(8)]
}

#[cfg(test)]
mod tests;
