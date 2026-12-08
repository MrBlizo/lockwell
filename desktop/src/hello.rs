//! Windows Hello quick unlock.
//!
//! Turning it on asks Windows Hello to create a key pair that lives in the
//! TPM (or Windows' software key store) and never leaves it. Lockwell asks it
//! to sign a random challenge; the signature (RSA PKCS#1 v1.5, so the same
//! every time) is hashed into a 256-bit key that wraps the vault key. To
//! unlock, Windows Hello must sign the challenge again, which needs the
//! person's face, fingerprint or PIN. The signature is never stored.
//!
//! The wrapped key is bound to the vault and stops working when the master
//! password changes (the vault key is replaced then).

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Derive the wrapping key from a Windows Hello signature.
pub fn key_from_signature(signature: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(b"lockwell/windows-hello/v1\0");
    h.update(signature);
    Zeroizing::new(h.finalize().into())
}

pub fn credential_name(vault_uuid: &str) -> String {
    format!("Lockwell-{vault_uuid}")
}

#[cfg(windows)]
mod imp {
    use windows::core::HSTRING;
    use windows::Security::Credentials::{KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus};
    use windows::Security::Cryptography::CryptographicBuffer;
    use zeroize::Zeroizing;

    fn status_text(s: KeyCredentialStatus) -> Result<(), String> {
        match s {
            KeyCredentialStatus::Success => Ok(()),
            KeyCredentialStatus::UserCanceled => Err("Windows Hello was cancelled.".into()),
            KeyCredentialStatus::NotFound => Err("Windows Hello doesn't know this Lockwell vault any more. Turn quick unlock off and on again.".into()),
            KeyCredentialStatus::UserPrefersPassword => Err("Use your master password.".into()),
            KeyCredentialStatus::SecurityDeviceLocked => Err("Windows Hello is locked after too many attempts. Use your master password.".into()),
            _ => Err("Windows Hello couldn't confirm it's you.".into()),
        }
    }

    pub fn is_available() -> bool {
        KeyCredentialManager::IsSupportedAsync().and_then(|op| op.get()).unwrap_or(false)
    }

    /// Windows Hello's prompt opens behind a desktop app's window; bring it to
    /// the front while it is open.
    fn raise_prompt_soon() {
        std::thread::spawn(|| {
            use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowW, SetForegroundWindow};
            let class: Vec<u16> = "Credential Dialog Xaml Host\0".encode_utf16().collect();
            for _ in 0..40 {
                std::thread::sleep(std::time::Duration::from_millis(100));
                unsafe {
                    let h = FindWindowW(class.as_ptr(), std::ptr::null());
                    if !h.is_null() {
                        SetForegroundWindow(h);
                        return;
                    }
                }
            }
        });
    }

    /// Have Windows Hello sign `challenge` with the vault's key, creating the
    /// key first when `create` is true. Shows the Windows Hello prompt.
    pub fn sign(name: &str, challenge: &[u8], create: bool) -> Result<Zeroizing<Vec<u8>>, String> {
        let e = |e: windows::core::Error| format!("Windows Hello failed: {}", e.message());
        let name = HSTRING::from(name);
        raise_prompt_soon();
        let result = if create {
            KeyCredentialManager::RequestCreateAsync(&name, KeyCredentialCreationOption::ReplaceExisting).map_err(e)?.get().map_err(e)?
        } else {
            KeyCredentialManager::OpenAsync(&name).map_err(e)?.get().map_err(e)?
        };
        status_text(result.Status().map_err(e)?)?;
        let credential = result.Credential().map_err(e)?;
        let data = CryptographicBuffer::CreateFromByteArray(challenge).map_err(e)?;
        if !create {
            raise_prompt_soon();
        }
        let signed = credential.RequestSignAsync(&data).map_err(e)?.get().map_err(e)?;
        status_text(signed.Status().map_err(e)?)?;
        let buffer = signed.Result().map_err(e)?;
        let mut out = windows::core::Array::<u8>::new();
        CryptographicBuffer::CopyToByteArray(&buffer, &mut out).map_err(e)?;
        Ok(Zeroizing::new(out.to_vec()))
    }

    pub fn delete(name: &str) {
        if let Ok(op) = KeyCredentialManager::DeleteAsync(&HSTRING::from(name)) {
            let _ = op.get();
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use zeroize::Zeroizing;
    pub fn is_available() -> bool {
        false
    }
    pub fn sign(_name: &str, _challenge: &[u8], _create: bool) -> Result<Zeroizing<Vec<u8>>, String> {
        Err("Windows Hello is only available on Windows.".into())
    }
    pub fn delete(_name: &str) {}
}

pub use imp::{delete, is_available, sign};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_is_stable_and_specific() {
        assert_eq!(*key_from_signature(b"sig"), *key_from_signature(b"sig"));
        assert_ne!(*key_from_signature(b"sig"), *key_from_signature(b"sig2"));
        assert_eq!(credential_name("abc"), "Lockwell-abc");
    }
}
