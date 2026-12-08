//! Time-based one-time passwords (RFC 6238, built on HOTP from RFC 4226).
//! HMAC and the hash functions come from the RustCrypto crates.

use hmac::{Hmac, Mac};
use serde::Serialize;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Debug, PartialEq, Eq)]
pub struct TotpConfig {
    pub secret: Zeroizing<Vec<u8>>,
    pub algorithm: Algorithm,
    pub digits: u32,
    pub period: u64,
}

fn decode_base32(s: &str) -> Option<Zeroizing<Vec<u8>>> {
    let cleaned: Zeroizing<String> = Zeroizing::new(
        s.chars().filter(|c| !c.is_whitespace() && *c != '-' && *c != '=').map(|c| c.to_ascii_uppercase()).collect(),
    );
    if cleaned.is_empty() {
        return None;
    }
    data_encoding::BASE32_NOPAD.decode(cleaned.as_bytes()).ok().map(Zeroizing::new)
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Some(v) = std::str::from_utf8(&bytes[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Accepts either an `otpauth://totp/...?secret=...` link or a bare base32 secret.
pub fn parse(input: &str) -> Option<TotpConfig> {
    let input = input.trim();
    if input.to_ascii_lowercase().starts_with("otpauth://") {
        let query = input.split_once('?')?.1;
        let mut cfg = TotpConfig { secret: Zeroizing::new(Vec::new()), algorithm: Algorithm::Sha1, digits: 6, period: 30 };
        for pair in query.split('&') {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let v = percent_decode(v);
            match k.to_ascii_lowercase().as_str() {
                "secret" => cfg.secret = decode_base32(&v)?,
                "algorithm" => {
                    cfg.algorithm = match v.to_ascii_uppercase().as_str() {
                        "SHA256" => Algorithm::Sha256,
                        "SHA512" => Algorithm::Sha512,
                        _ => Algorithm::Sha1,
                    }
                }
                "digits" => cfg.digits = v.parse().ok().filter(|d| (6..=8).contains(d)).unwrap_or(6),
                "period" => cfg.period = v.parse().ok().filter(|p| (1..=300).contains(p)).unwrap_or(30),
                _ => {}
            }
        }
        if cfg.secret.is_empty() {
            return None;
        }
        Some(cfg)
    } else {
        Some(TotpConfig { secret: decode_base32(input)?, algorithm: Algorithm::Sha1, digits: 6, period: 30 })
    }
}

fn hmac_digest(alg: Algorithm, key: &[u8], msg: &[u8]) -> Zeroizing<Vec<u8>> {
    macro_rules! run {
        ($h:ty) => {{
            let mut m = <Hmac<$h> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
            m.update(msg);
            Zeroizing::new(m.finalize().into_bytes().to_vec())
        }};
    }
    match alg {
        Algorithm::Sha1 => run!(sha1::Sha1),
        Algorithm::Sha256 => run!(sha2::Sha256),
        Algorithm::Sha512 => run!(sha2::Sha512),
    }
}

/// HOTP (RFC 4226 section 5.3, dynamic truncation).
pub fn hotp(secret: &[u8], counter: u64, digits: u32, alg: Algorithm) -> String {
    let d = hmac_digest(alg, secret, &counter.to_be_bytes());
    let offset = (d[d.len() - 1] & 0x0f) as usize;
    let bin = ((d[offset] as u32 & 0x7f) << 24)
        | ((d[offset + 1] as u32) << 16)
        | ((d[offset + 2] as u32) << 8)
        | (d[offset + 3] as u32);
    let code = bin % 10u32.pow(digits);
    format!("{:0width$}", code, width = digits as usize)
}

/// TOTP code for a Unix time in seconds.
pub fn totp_at(cfg: &TotpConfig, unix_time: u64) -> String {
    hotp(&cfg.secret, unix_time / cfg.period, cfg.digits, cfg.algorithm)
}

/// Seconds left before the code at `unix_time` changes.
pub fn seconds_remaining(cfg: &TotpConfig, unix_time: u64) -> u64 {
    cfg.period - (unix_time % cfg.period)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(secret: &[u8], alg: Algorithm) -> TotpConfig {
        TotpConfig { secret: Zeroizing::new(secret.to_vec()), algorithm: alg, digits: 8, period: 30 }
    }

    /// Appendix B of RFC 6238.
    #[test]
    fn rfc6238_test_vectors() {
        let sha1 = cfg(b"12345678901234567890", Algorithm::Sha1);
        let sha256 = cfg(b"12345678901234567890123456789012", Algorithm::Sha256);
        let sha512 = cfg(b"1234567890123456789012345678901234567890123456789012345678901234", Algorithm::Sha512);
        let vectors: [(u64, &str, &str, &str); 6] = [
            (59, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (1111111111, "14050471", "67062674", "99943326"),
            (1234567890, "89005924", "91819424", "93441116"),
            (2000000000, "69279037", "90698825", "38618901"),
            (20000000000, "65353130", "77737706", "47863826"),
        ];
        for (t, a, b, c) in vectors {
            assert_eq!(totp_at(&sha1, t), a, "SHA1 at {t}");
            assert_eq!(totp_at(&sha256, t), b, "SHA256 at {t}");
            assert_eq!(totp_at(&sha512, t), c, "SHA512 at {t}");
        }
    }

    /// RFC 4226 appendix D (HOTP, 6 digits).
    #[test]
    fn rfc4226_hotp_vectors() {
        let expected = ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"];
        for (i, e) in expected.iter().enumerate() {
            assert_eq!(hotp(b"12345678901234567890", i as u64, 6, Algorithm::Sha1), *e);
        }
    }

    #[test]
    fn parses_links_and_bare_secrets() {
        // "12345678901234567890" in base32.
        let b32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let bare = parse(&b32.to_lowercase()).unwrap();
        assert_eq!(&bare.secret[..], b"12345678901234567890");
        assert_eq!((bare.digits, bare.period), (6, 30));

        let link = format!("otpauth://totp/Example:test%40example.invalid?secret={b32}&issuer=Example&algorithm=SHA256&digits=8&period=60");
        let c = parse(&link).unwrap();
        assert_eq!(c.algorithm, Algorithm::Sha256);
        assert_eq!((c.digits, c.period), (8, 60));
        assert_eq!(seconds_remaining(&c, 59), 1);
        assert!(parse("not base32 !!").is_none());
        assert!(parse("otpauth://totp/x?issuer=nothing").is_none());
    }
}
