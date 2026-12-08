//! Thin wrappers around the audited RustCrypto primitives Lockwell uses.
//!
//! * Argon2id turns the master password into a 256-bit key-encryption key.
//! * XChaCha20-Poly1305 (24-byte random nonces) seals the vault key, the
//!   manifest and every item.
//!
//! Nothing in this file implements a cipher or a hash itself.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use secrecy::{ExposeSecret, SecretBox};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::VaultError;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const SALT_LEN: usize = 16;

/// A 256-bit symmetric key that wipes itself when dropped.
pub type SecretKey = SecretBox<[u8; KEY_LEN]>;

/// Argon2id cost settings. They live in the vault header so they can be
/// raised later without breaking older vaults.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// Memory in KiB (default 65 536 = 64 MiB).
    pub memory_kib: u32,
    /// Passes over memory (default 3).
    pub iterations: u32,
    /// Lanes / parallelism (default 4).
    pub parallelism: u32,
}

impl KdfParams {
    /// New vaults, and older vaults the next time they are unlocked: 256 MiB of
    /// memory and 3 passes, so each password guess costs an attacker about a
    /// second of a fast CPU core and 256 MiB of RAM (was 64 MiB before 1.3).
    pub const DEFAULT: KdfParams = KdfParams { memory_kib: 256 * 1024, iterations: 3, parallelism: 4 };
    /// Lowest settings a vault file may ask for (stops a downgrade to trivial costs).
    pub const MIN: KdfParams = KdfParams { memory_kib: 8 * 1024, iterations: 1, parallelism: 1 };
    /// Highest settings accepted. The header is only authenticated *after* the
    /// key is derived, so these bounds are what stops a tampered vault or a
    /// malicious backup file from making Lockwell allocate gigabytes or run for
    /// minutes (security review, December 2026: was 4 GiB / 64 passes / 16 lanes).
    /// Still 16× the default memory and 5× its passes.
    pub const MAX: KdfParams = KdfParams { memory_kib: 1024 * 1024, iterations: 16, parallelism: 8 };

    /// The stronger of two settings, value by value (used to raise costs, never lower them).
    pub fn max_with(self, other: KdfParams) -> KdfParams {
        KdfParams {
            memory_kib: self.memory_kib.max(other.memory_kib),
            iterations: self.iterations.max(other.iterations),
            parallelism: self.parallelism.max(other.parallelism),
        }
    }

    pub fn validate(&self) -> Result<(), VaultError> {
        let ok = (Self::MIN.memory_kib..=Self::MAX.memory_kib).contains(&self.memory_kib)
            && (Self::MIN.iterations..=Self::MAX.iterations).contains(&self.iterations)
            && (Self::MIN.parallelism..=Self::MAX.parallelism).contains(&self.parallelism)
            && self.memory_kib >= 8 * self.parallelism;
        if ok {
            Ok(())
        } else {
            Err(VaultError::Corrupt("key-derivation settings in the header are out of range".into()))
        }
    }
}

impl Default for KdfParams {
    fn default() -> Self {
        Self::DEFAULT
    }
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    OsRng.fill_bytes(&mut b);
    b
}

pub fn random_key() -> SecretKey {
    let mut k = Box::new([0u8; KEY_LEN]);
    OsRng.fill_bytes(&mut k[..]);
    SecretBox::new(k)
}

/// Master password + salt → key-encryption key, with Argon2id.
pub fn derive_key(password: &[u8], salt: &[u8], params: &KdfParams) -> Result<SecretKey, VaultError> {
    params.validate()?;
    let p = Params::new(params.memory_kib, params.iterations, params.parallelism, Some(KEY_LEN))
        .map_err(|e| VaultError::Corrupt(format!("invalid key-derivation settings: {e}")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
    let mut out = Box::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(password, salt, &mut out[..])
        .map_err(|e| VaultError::Corrupt(format!("key derivation failed: {e}")))?;
    Ok(SecretBox::new(out))
}

/// Ciphertext together with the nonce it was sealed under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

/// Encrypt with a fresh random nonce. `aad` is authenticated but not encrypted.
pub fn seal(key: &SecretKey, plaintext: &[u8], aad: &[u8]) -> Result<Sealed, VaultError> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key.expose_secret()));
    let nonce = random_bytes::<NONCE_LEN>();
    let ciphertext = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad })
        .map_err(|_| VaultError::Corrupt("encryption failed".into()))?;
    Ok(Sealed { nonce, ciphertext })
}

/// Decrypt and verify. Any change to the ciphertext, nonce or `aad` fails here.
pub fn open(key: &SecretKey, sealed: &Sealed, aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, ()> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key.expose_secret()));
    cipher
        .decrypt(XNonce::from_slice(&sealed.nonce), Payload { msg: &sealed.ciphertext, aad })
        .map(Zeroizing::new)
        .map_err(|_| ())
}

/// Wrap (encrypt) the vault key under the key-encryption key.
pub fn wrap_key(kek: &SecretKey, vault_key: &SecretKey, aad: &[u8]) -> Result<Sealed, VaultError> {
    seal(kek, vault_key.expose_secret(), aad)
}

pub fn unwrap_key(kek: &SecretKey, wrapped: &Sealed, aad: &[u8]) -> Result<SecretKey, VaultError> {
    let plain = open(kek, wrapped, aad).map_err(|_| VaultError::WrongPasswordOrTamperedHeader)?;
    if plain.len() != KEY_LEN {
        return Err(VaultError::Tampered("the wrapped vault key has the wrong length".into()));
    }
    let mut k = Box::new([0u8; KEY_LEN]);
    k.copy_from_slice(&plain);
    Ok(SecretBox::new(k))
}
