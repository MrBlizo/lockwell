//! Website icons for logins.
//!
//! The desktop app asks each website for its own icon (never a third-party
//! icon service), so only that site learns that someone opened Lockwell with a
//! login for it. This module has the parts that need no network: which host to
//! ask, which icon a page links to, whether the bytes that came back are an
//! image, and the cache (which the app keeps encrypted under the vault key).

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use url::{Host, Url};

/// Largest icon accepted, in bytes.
pub const MAX_ICON_BYTES: usize = 200 * 1024;
/// How much of a home page is read when looking for its icon links.
pub const MAX_PAGE_BYTES: usize = 512 * 1024;
/// Fetch a found icon again after this long.
pub const REFRESH_SECS: u64 = 30 * 24 * 3600;
/// Try a site that had no icon again after this long.
pub const RETRY_SECS: u64 = 7 * 24 * 3600;
/// Most sites kept in the cache.
pub const MAX_ENTRIES: usize = 2000;

/// The host to ask for an icon, from a login's website address. Only public
/// domain names: no IP addresses, `localhost` or local network names.
pub fn icon_host(address: &str) -> Option<String> {
    let address = address.trim();
    if address.is_empty() {
        return None;
    }
    let url = match Url::parse(address) {
        Ok(u) if matches!(u.scheme(), "http" | "https") => u,
        Ok(u) if u.host().is_some() => return None,
        _ => Url::parse(&format!("https://{address}")).ok()?,
    };
    let Some(Host::Domain(host)) = url.host() else { return None };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let local = ["localhost", ".localhost", ".local", ".lan", ".home", ".internal", ".intranet", ".corp", ".test", ".invalid", ".example"];
    if !host.contains('.') || local.iter().any(|s| host == s.trim_start_matches('.') || host.ends_with(s)) {
        return None;
    }
    Some(host)
}

/// One `<link rel="…icon…">` a page offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IconLink {
    pub url: Url,
    /// The largest side, from `sizes` (a scalable icon counts as 512).
    pub size: u32,
}

/// The icons a page links to, best first. Only https addresses (an http link
/// is tried over https) and inline `data:image/…` icons are kept.
pub fn icon_links(html: &str, base: &Url) -> Vec<IconLink> {
    let mut found: Vec<IconLink> = Vec::new();
    for attrs in link_tags(html) {
        let rel = attr(&attrs, "rel").unwrap_or_default().to_ascii_lowercase();
        let rels: Vec<&str> = rel.split_ascii_whitespace().collect();
        let touch = rels.iter().any(|r| r.starts_with("apple-touch-icon"));
        if !(touch || rels.contains(&"icon")) {
            continue;
        }
        let Some(href) = attr(&attrs, "href").filter(|h| !h.trim().is_empty()) else { continue };
        let Ok(mut url) = base.join(href.trim()) else { continue };
        match url.scheme() {
            "https" => {}
            "http" => {
                if url.set_scheme("https").is_err() {
                    continue;
                }
            }
            "data" if url.as_str()[5..].to_ascii_lowercase().starts_with("image/") => {}
            _ => continue,
        }
        let typ = attr(&attrs, "type").unwrap_or_default().to_ascii_lowercase();
        let sizes = attr(&attrs, "sizes").unwrap_or_default().to_ascii_lowercase();
        let size = if sizes.contains("any") || typ.contains("svg") || url.path().to_ascii_lowercase().ends_with(".svg") {
            512
        } else {
            sizes
                .split_ascii_whitespace()
                .filter_map(|s| s.split_once('x').and_then(|(w, h)| Some(w.parse::<u32>().ok()?.max(h.parse::<u32>().ok()?))))
                .max()
                .unwrap_or(if touch { 180 } else { 32 })
        };
        if !found.iter().any(|f| f.url == url) {
            found.push(IconLink { url, size });
        }
    }
    // Icons from 48 to 256 pixels look best in a list; then bigger ones; then small ones.
    found.sort_by_key(|l| match l.size {
        48..=256 => (0, u32::MAX - l.size),
        257.. => (1, l.size),
        _ => (2, u32::MAX - l.size),
    });
    found
}

/// The attribute text of every `<link …>` tag, in order.
fn link_tags(html: &str) -> Vec<String> {
    let lower = html.to_ascii_lowercase();
    let mut tags = Vec::new();
    let mut at = 0;
    while let Some(i) = lower[at..].find("<link") {
        // Icon links belong in <head>: stop at the body.
        let between = &lower[at..at + i];
        if between.contains("</head") || between.contains("<body") || tags.len() > 400 {
            break;
        }
        let start = at + i + 5;
        if !lower[start..].starts_with(|c: char| c.is_ascii_whitespace() || c == '/') {
            at = start;
            continue;
        }
        // The tag ends at the first '>' outside quotes.
        let mut quote: Option<char> = None;
        let mut end = html.len();
        for (j, c) in html[start..].char_indices() {
            match (quote, c) {
                (None, '"' | '\'') => quote = Some(c),
                (Some(q), _) if c == q => quote = None,
                (None, '>') => {
                    end = start + j;
                    break;
                }
                _ => {}
            }
        }
        tags.push(html[start..end].to_string());
        at = end;
    }
    tags
}

/// The value of attribute `name` in a tag's attribute text.
fn attr(attrs: &str, name: &str) -> Option<String> {
    let bytes = attrs.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        let key_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' && bytes[i] != b'/' {
            i += 1;
        }
        let key = &attrs[key_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let q = bytes[i];
                let v_start = i + 1;
                i = v_start;
                while i < bytes.len() && bytes[i] != q {
                    i += 1;
                }
                value = attrs[v_start..i.min(bytes.len())].to_string();
                i += 1;
            } else {
                let v_start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                value = attrs[v_start..i].to_string();
            }
        }
        if key.eq_ignore_ascii_case(name) {
            return Some(decode_entities(&value));
        }
        if key.is_empty() {
            i += 1;
        }
    }
    None
}

fn decode_entities(s: &str) -> String {
    s.replace("&amp;", "&").replace("&quot;", "\"").replace("&#39;", "'").replace("&lt;", "<").replace("&gt;", ">")
}

/// The image type of `bytes`, judged from their content (not from what the
/// server claimed). Only formats a web page can show safely as an image.
pub fn sniff_image(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() < 8 {
        return None;
    }
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some("image/png");
    }
    if bytes.starts_with(&[0, 0, 1, 0]) {
        return Some("image/x-icon");
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some("image/gif");
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some("image/jpeg");
    }
    if bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    let head = String::from_utf8_lossy(&bytes[..bytes.len().min(1024)]).to_ascii_lowercase();
    let head = head.trim_start_matches('\u{feff}').trim_start();
    if (head.starts_with("<svg") || head.starts_with("<?xml") || head.starts_with("<!--")) && head.contains("<svg") {
        return Some("image/svg+xml");
    }
    None
}

/// A `data:` address for an image (shown in an `<img>`, where an SVG's scripts never run).
pub fn data_url(bytes: &[u8]) -> Option<String> {
    if bytes.len() > MAX_ICON_BYTES {
        return None;
    }
    let mime = sniff_image(bytes)?;
    Some(format!("data:{mime};base64,{}", B64.encode(bytes)))
}

/// An inline `data:image/…;base64,…` icon from a page, checked like a downloaded one.
pub fn inline_icon(url: &Url) -> Option<String> {
    let rest = url.as_str().strip_prefix("data:")?;
    let (meta, payload) = rest.split_once(',')?;
    if !meta.to_ascii_lowercase().ends_with(";base64") || payload.len() > MAX_ICON_BYTES * 4 / 3 + 4 {
        return None;
    }
    data_url(&B64.decode(payload.trim()).ok()?)
}

/// What is known about one site's icon.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CachedIcon {
    /// The icon as a `data:` address, or `None` when the site had none.
    pub data: Option<String>,
    /// When it was fetched (Unix seconds).
    pub fetched: u64,
}

/// Icons by host. The app stores this encrypted under the vault key.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct IconCache {
    pub entries: BTreeMap<String, CachedIcon>,
}

impl IconCache {
    pub fn get(&self, host: &str) -> Option<&CachedIcon> {
        self.entries.get(host)
    }

    /// Whether `host` should be fetched (again).
    pub fn needs_fetch(&self, host: &str, now: u64) -> bool {
        match self.entries.get(host) {
            None => true,
            Some(e) => {
                let age = now.saturating_sub(e.fetched);
                if e.data.is_some() {
                    age >= REFRESH_SECS
                } else {
                    age >= RETRY_SECS
                }
            }
        }
    }

    /// Record a fetch. A failed refresh keeps the icon that was there.
    pub fn insert(&mut self, host: String, data: Option<String>, now: u64) {
        let data = data.or_else(|| self.entries.get(&host).and_then(|e| e.data.clone()));
        self.entries.insert(host, CachedIcon { data, fetched: now });
        while self.entries.len() > MAX_ENTRIES {
            let oldest = self.entries.iter().min_by_key(|(_, e)| e.fetched).map(|(h, _)| h.clone());
            match oldest {
                Some(h) => self.entries.remove(&h),
                None => break,
            };
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }

    pub fn from_bytes(bytes: &[u8]) -> IconCache {
        serde_json::from_slice(bytes).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts() {
        assert_eq!(icon_host("https://www.GitHub.com/login?x=1").as_deref(), Some("www.github.com"));
        assert_eq!(icon_host("github.com").as_deref(), Some("github.com"));
        assert_eq!(icon_host("http://accounts.google.com.").as_deref(), Some("accounts.google.com"));
        assert_eq!(icon_host("mail.example.co.uk/path").as_deref(), Some("mail.example.co.uk"));
        for bad in ["", "localhost", "http://localhost:3000", "https://192.168.1.1", "https://[::1]/", "router.local", "nas.lan",
            "ftp://files.example.org", "chrome://settings", "file:///C:/x", "intranet", "test.localhost", "https://x.example"] {
            assert_eq!(icon_host(bad), None, "{bad}");
        }
    }

    #[test]
    fn finds_and_ranks_icon_links() {
        let base = Url::parse("https://example.org/en/").unwrap();
        let html = r##"<html><head>
            <link rel="stylesheet" href="/a.css">
            <link rel="icon" href="/favicon-16.png" sizes="16x16">
            <LINK REL="shortcut icon" HREF='favicon.ico'>
            <link rel="apple-touch-icon" href="/touch.png">
            <link href="//cdn.example.org/i/192.png" rel="icon" sizes="192x192" type="image/png" >
            <link rel="mask-icon" href="/mask.svg" color="#000">
            <link rel="icon" href="javascript:alert(1)">
            <link rel="icon" href="http://example.org/plain.png" sizes="64x64">
            <link rel="icon" href="/big.png" sizes="512x512">
            <link rel="icon" href="/x.png?a=1&amp;b=2" sizes="any">
            </head><body><link rel="icon" href="/in-body.png"></body></html>"##;
        let links: Vec<(String, u32)> = icon_links(html, &base).into_iter().map(|l| (l.url.to_string(), l.size)).collect();
        assert_eq!(
            links,
            vec![
                ("https://cdn.example.org/i/192.png".to_string(), 192),
                ("https://example.org/touch.png".to_string(), 180),
                ("https://example.org/plain.png".to_string(), 64),
                ("https://example.org/big.png".to_string(), 512),
                ("https://example.org/x.png?a=1&b=2".to_string(), 512),
                ("https://example.org/en/favicon.ico".to_string(), 32),
                ("https://example.org/favicon-16.png".to_string(), 16),
            ]
        );
    }

    #[test]
    fn odd_markup_does_not_break_parsing() {
        let base = Url::parse("https://example.org/").unwrap();
        assert!(icon_links("<link", &base).is_empty());
        assert!(icon_links("<linkfoo rel=icon href=/a.png>", &base).is_empty());
        let l = icon_links("<link rel=icon href=/a.png data-x=\"a>b\">", &base);
        assert_eq!(l[0].url.as_str(), "https://example.org/a.png");
        let l = icon_links("<link rel='icon' href='/é.png'><link rel=icon>", &base);
        assert_eq!(l.len(), 1);
    }

    #[test]
    fn sniffs_images_by_content() {
        assert_eq!(sniff_image(b"\x89PNG\r\n\x1a\n...."), Some("image/png"));
        assert_eq!(sniff_image(&[0, 0, 1, 0, 1, 0, 16, 16]), Some("image/x-icon"));
        assert_eq!(sniff_image(b"GIF89a.."), Some("image/gif"));
        assert_eq!(sniff_image(b"RIFF\0\0\0\0WEBPVP8 "), Some("image/webp"));
        assert_eq!(sniff_image(b"\xef\xbb\xbf  <?xml version=\"1.0\"?><svg xmlns=..."), Some("image/svg+xml"));
        assert_eq!(sniff_image(b"<!doctype html><html>"), None);
        assert_eq!(sniff_image(b"<svg"), None);
        assert!(data_url(&vec![0u8; MAX_ICON_BYTES + 1]).is_none());
        assert!(data_url(b"\x89PNG\r\n\x1a\nabc").unwrap().starts_with("data:image/png;base64,"));
    }

    #[test]
    fn inline_icons_are_checked() {
        let png = format!("data:image/png;base64,{}", B64.encode(b"\x89PNG\r\n\x1a\nabcd"));
        assert!(inline_icon(&Url::parse(&png).unwrap()).is_some());
        let html = format!("data:image/png;base64,{}", B64.encode(b"<html><script>x</script></html>"));
        assert!(inline_icon(&Url::parse(&html).unwrap()).is_none());
        assert!(inline_icon(&Url::parse("data:image/svg+xml,<svg></svg>").unwrap()).is_none());
    }

    #[test]
    fn cache_ages_and_bounds() {
        let mut c = IconCache::default();
        assert!(c.needs_fetch("a.com", 100));
        c.insert("a.com".into(), Some("data:x".into()), 100);
        assert!(!c.needs_fetch("a.com", 100 + REFRESH_SECS - 1));
        assert!(c.needs_fetch("a.com", 100 + REFRESH_SECS));
        c.insert("b.com".into(), None, 100);
        assert!(!c.needs_fetch("b.com", 100 + RETRY_SECS - 1));
        assert!(c.needs_fetch("b.com", 100 + RETRY_SECS));
        // A failed refresh keeps the old icon.
        c.insert("a.com".into(), None, 200);
        assert_eq!(c.get("a.com").unwrap().data.as_deref(), Some("data:x"));
        let back = IconCache::from_bytes(&c.to_bytes());
        assert_eq!(back, c);
        assert_eq!(IconCache::from_bytes(b"not json"), IconCache::default());
        for i in 0..MAX_ENTRIES + 5 {
            c.insert(format!("h{i}.com"), None, 1000 + i as u64);
        }
        assert_eq!(c.entries.len(), MAX_ENTRIES);
        assert!(c.get("h0.com").is_none());
    }
}
