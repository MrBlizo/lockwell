//! Which saved logins belong to a web page.
//!
//! A login matches a page when their hosts are equal, or when both hosts share
//! the same registrable domain (`accounts.example.co.uk` and
//! `www.example.co.uk`), using the Public Suffix List. A login saved for an
//! `https://` site is never offered on a plain `http://` page, and a port saved
//! with the login has to match.

use url::Url;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Match {
    /// Same registrable domain, different host (e.g. `login.example.com` for `example.com`).
    SameSite,
    /// Same host.
    Exact,
}

/// The parts of a page or login address that matching looks at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
}

/// Parse a page origin or a saved website. A saved website without a scheme
/// ("example.com/login") counts as https.
pub fn parse(input: &str) -> Option<Origin> {
    let input = input.trim();
    if input.is_empty() {
        return None;
    }
    let url = Url::parse(input).ok().filter(|u| u.has_host()).or_else(|| Url::parse(&format!("https://{input}")).ok())?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    let host = url.host_str()?.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    Some(Origin { scheme: url.scheme().to_string(), host, port: url.port() })
}

fn is_ip(host: &str) -> bool {
    host.parse::<std::net::IpAddr>().is_ok() || host.starts_with('[')
}

/// The registrable domain ("eTLD+1") of a host, or the host itself for IP
/// addresses and single-label names such as `localhost`.
pub fn site(host: &str) -> String {
    if is_ip(host) || !host.contains('.') {
        return host.to_string();
    }
    psl::domain_str(host).map(str::to_string).unwrap_or_else(|| host.to_string())
}

/// How well a saved website matches the page the browser is on, if at all.
pub fn matches(saved: &str, page: &str) -> Option<Match> {
    let saved = parse(saved)?;
    let page = parse(page)?;
    // Never hand an https login to an http page (a network attacker could serve one).
    if saved.scheme == "https" && page.scheme != "https" {
        return None;
    }
    if saved.port.is_some() && saved.port != page.port {
        return None;
    }
    if saved.host == page.host {
        return Some(Match::Exact);
    }
    if is_ip(&saved.host) || is_ip(&page.host) {
        return None;
    }
    let s = site(&saved.host);
    // A bare public suffix ("co.uk") is never a site of its own.
    if psl::suffix_str(&saved.host) == Some(saved.host.as_str()) {
        return None;
    }
    (s == site(&page.host)).then_some(Match::SameSite)
}

/// The best match among several saved websites.
pub fn best_match<'a>(saved: impl IntoIterator<Item = &'a str>, page: &str) -> Option<Match> {
    saved.into_iter().filter_map(|s| matches(s, page)).max()
}

/// A short name for a page, used as the title of a login saved from it.
pub fn title_for(page: &str) -> String {
    let Some(o) = parse(page) else { return "New login".into() };
    let s = site(&o.host);
    let name = s.split('.').next().unwrap_or(&s);
    let mut c = name.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => "New login".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_and_same_site() {
        assert_eq!(matches("https://example.com", "https://example.com"), Some(Match::Exact));
        assert_eq!(matches("example.com/login", "https://example.com"), Some(Match::Exact));
        assert_eq!(matches("https://www.example.com", "https://login.example.com"), Some(Match::SameSite));
        assert_eq!(matches("https://a.example.co.uk", "https://b.example.co.uk"), Some(Match::SameSite));
    }

    #[test]
    fn different_sites_do_not_match() {
        assert_eq!(matches("https://example.com", "https://example.org"), None);
        assert_eq!(matches("https://example.com", "https://example.com.evil.net"), None);
        assert_eq!(matches("https://evil-example.com", "https://example.com"), None);
        // Different registrants under the same public suffix.
        assert_eq!(matches("https://alice.github.io", "https://mallory.github.io"), None);
        assert_eq!(matches("https://a.co.uk", "https://b.co.uk"), None);
    }

    #[test]
    fn no_https_login_on_http_page() {
        assert_eq!(matches("https://example.com", "http://example.com"), None);
        assert_eq!(matches("http://example.com", "https://example.com"), Some(Match::Exact));
    }

    #[test]
    fn ports_and_ips() {
        assert_eq!(matches("https://example.com:8443", "https://example.com"), None);
        assert_eq!(matches("https://example.com:8443", "https://example.com:8443"), Some(Match::Exact));
        assert_eq!(matches("http://192.168.1.1", "http://192.168.1.1"), Some(Match::Exact));
        assert_eq!(matches("http://192.168.1.1", "http://192.168.1.2"), None);
        assert_eq!(matches("http://localhost:3000", "http://localhost:3000"), Some(Match::Exact));
    }

    #[test]
    fn rejects_non_web_addresses() {
        assert_eq!(matches("https://example.com", "chrome://settings"), None);
        assert_eq!(matches("https://example.com", "file:///C:/x.html"), None);
        assert_eq!(matches("", "https://example.com"), None);
    }

    #[test]
    fn titles() {
        assert_eq!(title_for("https://accounts.example.co.uk/login"), "Example");
        assert_eq!(title_for("not a url at all ::"), "New login");
    }
}
