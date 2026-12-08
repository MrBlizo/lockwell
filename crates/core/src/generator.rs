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
pub const MAX_LENGTH: usize = 128;
pub const MIN_PIN: usize = 4;
pub const MAX_PIN: usize = 16;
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
    /// At least this many digits / symbols (when those sets are on).
    pub min_digits: usize,
    pub min_symbols: usize,
    /// Symbols to use instead of the default set (for sites that allow only some).
    pub symbol_set: String,
    /// Characters never to use.
    pub exclude: String,
    /// Begin with a letter (some sites require it).
    pub start_with_letter: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        PasswordOptions {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            exclude_lookalikes: false,
            min_digits: 1,
            min_symbols: 1,
            symbol_set: String::new(),
            exclude: String::new(),
            start_with_letter: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct PassphraseOptions {
    pub words: usize,
    pub separator: String,
    pub capitalize: bool,
    pub include_number: bool,
    /// Add one symbol to a random word.
    pub include_symbol: bool,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        PassphraseOptions { words: 5, separator: "-".into(), capitalize: true, include_number: false, include_symbol: false }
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

/// The characters of `set` that the options allow.
fn allowed(set: &str, opts: &PasswordOptions) -> Vec<char> {
    let mut out: Vec<char> = Vec::new();
    for c in set.chars() {
        let ok = c.is_ascii_graphic()
            && !(opts.exclude_lookalikes && LOOKALIKES.contains(c))
            && !opts.exclude.contains(c)
            && !out.contains(&c);
        if ok {
            out.push(c);
        }
    }
    out
}

pub fn generate_password(opts: &PasswordOptions) -> Zeroizing<String> {
    let length = opts.length.clamp(MIN_LENGTH, MAX_LENGTH);
    let symbol_source = if opts.symbol_set.trim().is_empty() {
        SYMBOLS.to_string()
    } else {
        opts.symbol_set.chars().filter(|c| c.is_ascii_punctuation()).collect()
    };
    let lower = if opts.lowercase { allowed(LOWER, opts) } else { vec![] };
    let upper = if opts.uppercase { allowed(UPPER, opts) } else { vec![] };
    let digits = if opts.digits { allowed(DIGITS, opts) } else { vec![] };
    let symbols = if opts.symbols { allowed(&symbol_source, opts) } else { vec![] };
    let mut sets: Vec<&Vec<char>> = [&lower, &upper, &digits, &symbols].into_iter().filter(|s| !s.is_empty()).collect();
    let fallback = allowed(LOWER, &PasswordOptions { exclude: String::new(), ..opts.clone() });
    if sets.is_empty() {
        sets.push(&fallback);
    }
    let all: Vec<char> = sets.iter().flat_map(|s| s.iter()).copied().collect();
    let mut chars: Zeroizing<Vec<char>> = Zeroizing::new(Vec::with_capacity(length));
    // One character from each chosen set, so every option is honoured...
    for s in &sets {
        chars.push(s[random_below(s.len())]);
    }
    // ...the minimum digits and symbols (leaving room for the rest)...
    let room = length.saturating_sub(chars.len());
    let extra_digits = if digits.is_empty() { 0 } else { opts.min_digits.saturating_sub(1).min(room / 2) };
    let extra_symbols = if symbols.is_empty() { 0 } else { opts.min_symbols.saturating_sub(1).min(room / 2) };
    for _ in 0..extra_digits {
        chars.push(digits[random_below(digits.len())]);
    }
    for _ in 0..extra_symbols {
        chars.push(symbols[random_below(symbols.len())]);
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
    if opts.start_with_letter && !chars[0].is_ascii_alphabetic() {
        let letters: Vec<usize> = (1..chars.len()).filter(|&i| chars[i].is_ascii_alphabetic()).collect();
        if !letters.is_empty() {
            let j = letters[random_below(letters.len())];
            chars.swap(0, j);
        }
    }
    Zeroizing::new(chars.iter().collect())
}

/// A PIN: digits only.
pub fn generate_pin(length: usize) -> Zeroizing<String> {
    let length = length.clamp(MIN_PIN, MAX_PIN);
    Zeroizing::new((0..length).map(|_| char::from(b'0' + random_below(10) as u8)).collect())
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
    let symbol_at = if opts.include_symbol { Some(random_below(n)) } else { None };
    let symbol_chars: Vec<char> = SYMBOLS.chars().collect();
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
        if symbol_at == Some(i) {
            s.push(symbol_chars[random_below(symbol_chars.len())]);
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
        for len in [1, 8, 20, 64, 128, 200] {
            let p = generate_password(&PasswordOptions { length: len, ..Default::default() });
            assert_eq!(p.chars().count(), len.clamp(MIN_LENGTH, MAX_LENGTH));
        }
    }

    #[test]
    fn password_uses_only_and_all_chosen_sets() {
        for _ in 0..200 {
            let opts = PasswordOptions { length: 12, lowercase: false, uppercase: true, digits: true, symbols: false, ..Default::default() };
            let p = generate_password(&opts);
            assert!(p.chars().all(|c| UPPER.contains(c) || DIGITS.contains(c)), "{}", p.as_str());
            assert!(p.chars().any(|c| UPPER.contains(c)));
            assert!(p.chars().any(|c| DIGITS.contains(c)));
        }
        let only_digits = PasswordOptions { length: 30, lowercase: false, uppercase: false, digits: true, symbols: false, ..Default::default() };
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
        let opts = PassphraseOptions { words: 6, separator: ".".into(), capitalize: false, include_number: false, include_symbol: false };
        let p = generate_passphrase(&opts);
        let parts: Vec<&str> = p.split('.').collect();
        assert_eq!(parts.len(), 6);
        assert!(parts.iter().all(|w| wordlist().contains(w)));

        let caps = PassphraseOptions { words: 4, separator: " ".into(), capitalize: true, include_number: true, include_symbol: false };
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

    #[test]
    fn password_minimums_and_custom_sets() {
        for _ in 0..200 {
            let opts = PasswordOptions { length: 16, min_digits: 4, min_symbols: 3, symbol_set: "!#x ".into(), exclude: "aeiou".into(), ..Default::default() };
            let p = generate_password(&opts);
            assert_eq!(p.chars().count(), 16);
            assert!(p.chars().filter(|c| c.is_ascii_digit()).count() >= 4);
            let syms: Vec<char> = p.chars().filter(|c| c.is_ascii_punctuation()).collect();
            assert!(syms.len() >= 3);
            assert!(syms.iter().all(|c| *c == '!' || *c == '#'), "{}", p.as_str());
            assert!(!p.chars().any(|c| "aeiou ".contains(c)));
        }
        // Minimums never push out the other sets or the length.
        let p = generate_password(&PasswordOptions { length: 8, min_digits: 20, min_symbols: 20, ..Default::default() });
        assert_eq!(p.chars().count(), 8);
        assert!(p.chars().any(|c| c.is_ascii_lowercase()) && p.chars().any(|c| c.is_ascii_uppercase()));
    }

    #[test]
    fn password_can_start_with_a_letter() {
        for _ in 0..300 {
            let p = generate_password(&PasswordOptions { length: 10, start_with_letter: true, min_digits: 4, min_symbols: 4, ..Default::default() });
            assert!(p.chars().next().unwrap().is_ascii_alphabetic());
        }
    }

    #[test]
    fn excluding_every_letter_still_gives_a_password() {
        let p = generate_password(&PasswordOptions { lowercase: true, uppercase: false, digits: false, symbols: false, exclude: LOWER.into(), ..Default::default() });
        assert_eq!(p.chars().count(), 20);
    }

    #[test]
    fn pins_are_digits() {
        for len in [1, 4, 6, 16, 40] {
            let p = generate_pin(len);
            assert_eq!(p.len(), len.clamp(MIN_PIN, MAX_PIN));
            assert!(p.chars().all(|c| c.is_ascii_digit()));
        }
    }

    #[test]
    fn passphrase_symbol() {
        let p = generate_passphrase(&PassphraseOptions { words: 4, separator: " ".into(), capitalize: false, include_number: false, include_symbol: true });
        assert_eq!(p.chars().filter(|c| SYMBOLS.contains(*c)).count(), 1);
    }
}
