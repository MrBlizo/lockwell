//! Breach check against Have I Been Pwned's password list, using its
//! k-anonymity range API: only the first 5 hex characters of a password's
//! SHA-1 hash leave the computer, never the password or its full hash.
//! The network request itself is made by the desktop app, and only when the
//! person turns the check on.

use sha1::{Digest, Sha1};
use zeroize::Zeroizing;

pub const RANGE_URL: &str = "https://api.pwnedpasswords.com/range/";

/// The 5-character prefix that is sent, and the 35-character suffix that stays here.
pub fn split_hash(password: &str) -> (String, Zeroizing<String>) {
    let digest = Sha1::digest(password.as_bytes());
    let hex = Zeroizing::new(data_encoding::HEXUPPER.encode(&digest));
    (hex[..5].to_string(), Zeroizing::new(hex[5..].to_string()))
}

/// How many times `suffix` appears in a range response ("SUFFIX:COUNT" lines).
/// Padding entries with a count of 0 are ignored.
pub fn count_in_range(body: &str, suffix: &str) -> u64 {
    body.lines()
        .filter_map(|l| l.trim().split_once(':'))
        .find(|(s, _)| s.eq_ignore_ascii_case(suffix))
        .and_then(|(_, n)| n.trim().parse().ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_sha1() {
        // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
        let (p, s) = split_hash("password");
        assert_eq!(p, "5BAA6");
        assert_eq!(s.as_str(), "1E4C9B93F3F0682250B6CF8331B7EE68FD8");
    }

    #[test]
    fn counts() {
        let body = "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:3861493\r\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\r\n";
        assert_eq!(count_in_range(body, "1E4C9B93F3F0682250B6CF8331B7EE68FD8"), 3_861_493);
        assert_eq!(count_in_range(body, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"), 0);
        assert_eq!(count_in_range(body, "0000000000000000000000000000000000A"), 0);
    }
}
