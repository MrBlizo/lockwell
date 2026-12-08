//! Password and passphrase generator. Randomness comes from the operating
//! system (OsRng); indexes are drawn with rejection sampling so every
//! character and word is equally likely.

use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;
use zeroize::Zeroizing;

pub const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
pub const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
pub const DIGITS: &str = "0123456789";
pub const SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,.<>/?~";
/// Characters that are easy to confuse with one another.
pub const LOOKALIKES: &str = "Il1|O0oS5B8Z2`'\"";

pub const MIN_LENGTH: usize = 8;
pub const MAX_LENGTH: usize = 64;
pub const MIN_WORDS: usize = 3;
pub const MAX_WORDS: usize = 12;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct PasswordOptions {
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub exclude_lookalikes: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        PasswordOptions { length: 20, lowercase: true, uppercase: true, digits: true, symbols: true, exclude_lookalikes: false }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct PassphraseOptions {
    pub words: usize,
    pub separator: String,
    pub capitalize: bool,
    pub include_number: bool,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        PassphraseOptions { words: 5, separator: "-".into(), capitalize: true, include_number: false }
    }
}

/// Uniform integer in `0..n` (n > 0).
pub fn random_below(n: usize) -> usize {
    assert!(n > 0 && n <= u32::MAX as usize);
    let n = n as u32;
    let zone = u32::MAX - (u32::MAX % n);
    loop {
        let v = OsRng.next_u32();
        if v < zone {
            return (v % n) as usize;
        }
    }
}

fn filtered(set: &str, exclude: bool) -> Vec<char> {
    set.chars().filter(|c| !(exclude && LOOKALIKES.contains(*c))).collect()
}

pub fn generate_password(opts: &PasswordOptions) -> Zeroizing<String> {
    let length = opts.length.clamp(MIN_LENGTH, MAX_LENGTH);
    let mut sets: Vec<Vec<char>> = Vec::new();
    if opts.lowercase {
        sets.push(filtered(LOWER, opts.exclude_lookalikes));
    }
    if opts.uppercase {
        sets.push(filtered(UPPER, opts.exclude_lookalikes));
    }
    if opts.digits {
        sets.push(filtered(DIGITS, opts.exclude_lookalikes));
    }
    if opts.symbols {
        sets.push(filtered(SYMBOLS, opts.exclude_lookalikes));
    }
    if sets.is_empty() {
        sets.push(filtered(LOWER, opts.exclude_lookalikes));
    }
    let all: Vec<char> = sets.iter().flatten().copied().collect();
    let mut chars: Zeroizing<Vec<char>> = Zeroizing::new(Vec::with_capacity(length));
    // One character from each chosen set, so every option is honoured...
    for s in &sets {
        chars.push(s[random_below(s.len())]);
    }
    // ...then fill the rest from all of them...
    while chars.len() < length {
        chars.push(all[random_below(all.len())]);
    }
    // ...and shuffle (Fisher–Yates) so the guaranteed ones aren't always first.
    for i in (1..chars.len()).rev() {
        let j = random_below(i + 1);
        chars.swap(i, j);
    }
    Zeroizing::new(chars.iter().collect())
}

static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();

/// The EFF long wordlist (7 776 words).
pub fn wordlist() -> &'static [&'static str] {
    WORDS.get_or_init(|| {
        include_str!("../assets/eff_large_wordlist.txt")
            .lines()
            .filter_map(|l| l.split_whitespace().nth(1))
            .collect()
    })
}

pub fn generate_passphrase(opts: &PassphraseOptions) -> Zeroizing<String> {
    let n = opts.words.clamp(MIN_WORDS, MAX_WORDS);
    let list = wordlist();
    let number_at = if opts.include_number { Some(random_below(n)) } else { None };
    let mut words: Vec<Zeroizing<String>> = Vec::with_capacity(n);
    for i in 0..n {
        let w = list[random_below(list.len())];
        let mut s = if opts.capitalize {
            let mut c = w.chars();
            match c.next() {
                Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
                None => String::new(),
            }
        } else {
            w.to_string()
        };
        if number_at == Some(i) {
            s.push_str(&random_below(10).to_string());
        }
        words.push(Zeroizing::new(s));
    }
    let sep: String = opts.separator.chars().take(3).collect();
    Zeroizing::new(words.iter().map(|w| w.as_str()).collect::<Vec<_>>().join(&sep))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_respects_length_bounds() {
        for len in [1, 8, 20, 64, 200] {
            let p = generate_password(&PasswordOptions { length: len, ..Default::default() });
            assert_eq!(p.chars().count(), len.clamp(MIN_LENGTH, MAX_LENGTH));
        }
    }

    #[test]
    fn password_uses_only_and_all_chosen_sets() {
        for _ in 0..200 {
            let opts = PasswordOptions { length: 12, lowercase: false, uppercase: true, digits: true, symbols: false, exclude_lookalikes: false };
            let p = generate_password(&opts);
            assert!(p.chars().all(|c| UPPER.contains(c) || DIGITS.contains(c)), "{}", p.as_str());
            assert!(p.chars().any(|c| UPPER.contains(c)));
            assert!(p.chars().any(|c| DIGITS.contains(c)));
        }
        let only_digits = PasswordOptions { length: 30, lowercase: false, uppercase: false, digits: true, symbols: false, exclude_lookalikes: false };
        assert!(generate_password(&only_digits).chars().all(|c| c.is_ascii_digit()));
        let with_symbols = PasswordOptions { length: 40, symbols: true, ..Default::default() };
        assert!(generate_password(&with_symbols).chars().any(|c| SYMBOLS.contains(c)));
    }

    #[test]
    fn password_excludes_lookalikes() {
        let opts = PasswordOptions { length: 64, exclude_lookalikes: true, ..Default::default() };
        for _ in 0..100 {
            let p = generate_password(&opts);
            assert!(!p.chars().any(|c| LOOKALIKES.contains(c)), "{}", p.as_str());
        }
    }

    #[test]
    fn passphrase_respects_settings() {
        assert_eq!(wordlist().len(), 7776);
        let opts = PassphraseOptions { words: 6, separator: ".".into(), capitalize: false, include_number: false };
        let p = generate_passphrase(&opts);
        let parts: Vec<&str> = p.split('.').collect();
        assert_eq!(parts.len(), 6);
        assert!(parts.iter().all(|w| wordlist().contains(w)));

        let caps = PassphraseOptions { words: 4, separator: " ".into(), capitalize: true, include_number: true };
        let p = generate_passphrase(&caps);
        let parts: Vec<&str> = p.split(' ').collect();
        assert_eq!(parts.len(), 4);
        assert!(parts.iter().all(|w| w.chars().next().unwrap().is_uppercase()));
        assert_eq!(p.chars().filter(|c| c.is_ascii_digit()).count(), 1);

        let few = PassphraseOptions { words: 1, separator: ".".into(), ..Default::default() };
        assert_eq!(generate_passphrase(&few).split('.').count(), MIN_WORDS);
    }

    #[test]
    fn random_below_is_in_range() {
        for n in [1usize, 2, 7, 7776] {
            for _ in 0..500 {
                assert!(random_below(n) < n);
            }
        }
    }
}
