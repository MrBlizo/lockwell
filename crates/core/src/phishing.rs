//! Spotting pages that pretend to be a site you have a login for.
//!
//! A phishing page lives on a domain made to look like the real one:
//! `paypa1.com`, `paypal-secure-login.com`, `paypal.com.account-check.net`,
//! `rnicrosoft.com`, or `pаypal.com` with a Cyrillic "а". Lockwell already only
//! fills logins on the site they were saved for; this module lets it warn the
//! person before they type a password by hand on such a page.
//!
//! Everything here works on host names only and runs on this computer.

use crate::matching;

/// The part of a registrable domain that names the site: `paypal` for
/// `www.paypal.co.uk`. `None` for IP addresses and bare suffixes.
fn brand(host: &str) -> Option<String> {
    let site = matching::site(host);
    let suffix = psl::suffix_str(&site).unwrap_or("");
    let label = site.strip_suffix(suffix)?.trim_end_matches('.');
    if label.is_empty() || label.contains('.') || label.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some(label.to_string())
}

/// Characters and pairs that look alike, folded to one spelling.
fn skeleton(label: &str) -> String {
    let unicode = idna::domain_to_unicode(label).0.to_lowercase();
    let mut s = String::with_capacity(unicode.len());
    for c in unicode.chars() {
        s.push(match c {
            '0' | 'о' | 'ο' | 'օ' => 'o',
            '1' | 'і' | 'ӏ' | 'ı' | 'ι' | '|' => 'l',
            '3' | 'е' | 'ε' => 'e',
            '5' | 'ѕ' => 's',
            '4' | '@' | 'а' | 'α' => 'a',
            'р' | 'ρ' => 'p',
            'с' | 'ϲ' => 'c',
            'х' | 'χ' => 'x',
            'у' | 'γ' => 'y',
            'ј' => 'j',
            'ԁ' => 'd',
            'ɡ' => 'g',
            'ո' => 'n',
            'ν' => 'v',
            'к' | 'κ' => 'k',
            'м' => 'm',
            'т' | 'τ' => 't',
            'в' => 'b',
            'н' => 'h',
            '-' | '_' => continue,
            c => c,
        });
    }
    s.replace("rn", "m").replace("vv", "w").replace("cl", "d").replace('i', "l")
}

/// Damerau–Levenshtein distance with a cut-off (enough for short labels).
fn distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let (n, m) = (a.len(), b.len());
    let mut d = vec![vec![0usize; m + 1]; n + 1];
    for (i, row) in d.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in d[0].iter_mut().enumerate() {
        *cell = j;
    }
    for i in 1..=n {
        for j in 1..=m {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            d[i][j] = (d[i - 1][j] + 1).min(d[i][j - 1] + 1).min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                d[i][j] = d[i][j].min(d[i - 2][j - 2] + 1);
            }
        }
    }
    d[n][m]
}

/// Whether `page_host` looks like `known_host` without being that site.
///
/// Different sites of the same brand on another public suffix (`amazon.de`
/// for `amazon.com`) are not flagged: they are usually genuine.
pub fn looks_like(page_host: &str, known_host: &str) -> bool {
    let (page_host, known_host) = (page_host.to_ascii_lowercase(), known_host.to_ascii_lowercase());
    if matching::site(&page_host) == matching::site(&known_host) {
        return false;
    }
    let (Some(page), Some(known)) = (brand(&page_host), brand(&known_host)) else { return false };
    if page == known || known.chars().count() < 4 {
        return false;
    }
    let (ps, ks) = (skeleton(&page), skeleton(&known));
    // pаypal / paypa1 / rnicrosoft: the same once look-alikes are folded.
    if ps == ks {
        return true;
    }
    // A typo or a swapped, missing or extra letter: paypall, papyal, pypal.
    let len = ks.chars().count();
    let allowed = if len >= 10 { 2 } else if len >= 6 { 1 } else { 0 };
    if allowed > 0 && distance(&ps, &ks) <= allowed {
        return true;
    }
    // The brand inside another domain: paypal-login.com, secure.paypal.com.evil.net.
    let known_word = ks.as_str();
    page_host
        .split(['.', '-'])
        .filter(|w| w.chars().count() >= 4)
        .any(|w| skeleton(w) == known_word)
}

/// The first of `known_hosts` that `page_host` imitates, if any.
pub fn imitated<'a>(page_host: &str, known_hosts: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    known_hosts.into_iter().find(|k| looks_like(page_host, k))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imitations_are_flagged() {
        for fake in [
            "paypa1.com",
            "www.paypal-secure-login.com",
            "paypal.com.account-check.net",
            "pаypal.com", // Cyrillic а
            "paypall.com",
            "papyal.com",
            "paypai.com",
        ] {
            let host = url::Url::parse(&format!("https://{fake}/")).unwrap().host_str().unwrap().to_string();
            assert!(looks_like(&host, "www.paypal.com"), "{fake} should look like paypal.com");
        }
        assert!(looks_like("rnicrosoft.com", "login.microsoft.com"));
        assert!(looks_like("g00gle.com", "accounts.google.com"));
        assert!(looks_like("arnazon.com", "www.amazon.com"));
    }

    #[test]
    fn real_sites_and_unrelated_ones_are_not() {
        for (page, known) in [
            ("www.paypal.com", "paypal.com"),
            ("login.paypal.com", "paypal.com"),
            ("paypal.co.uk", "paypal.com"),
            ("amazon.de", "amazon.com"),
            ("github.com", "gitlab.com"),
            ("mail.com", "gmail.com"),
            ("x.com", "y.com"),
            ("192.168.1.1", "192.168.1.2"),
            ("example.github.io", "other.github.io"),
            ("bank.com", "bunq.com"),
        ] {
            assert!(!looks_like(page, known), "{page} vs {known}");
        }
    }

    #[test]
    fn the_first_imitated_site_is_named() {
        let known = ["github.com", "paypal.com", "bank.example"];
        assert_eq!(imitated("paypa1.com", known), Some("paypal.com"));
        assert_eq!(imitated("news.example.org", known), None);
    }
}
