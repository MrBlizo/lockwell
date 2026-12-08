//! Fetching website icons. Each site is asked for its own icon over https:
//! first its home page (for the icons it links to), then `/favicon.ico`. The
//! results are cached, encrypted under the vault key, next to the vault.

use lockwell_core::siteicon::{self, IconCache, MAX_ICON_BYTES, MAX_PAGE_BYTES};
use lockwell_core::vault::Vault;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;
use url::Url;

/// Names the cache when it is encrypted, so it can't be swapped for other data.
const PURPOSE: &str = "site-icons";
/// How many sites are asked at once.
const PARALLEL: usize = 6;
/// How many of a page's icon links are tried before `/favicon.ico`.
const TRIES: usize = 3;

pub fn cache_path(dir: &Path) -> PathBuf {
    dir.join("icons.cache")
}

/// Read the encrypted cache; an empty one if there is none or it no longer opens
/// (for example after a master-password change).
pub fn load(dir: &Path, vault: &Vault) -> IconCache {
    std::fs::read(cache_path(dir))
        .ok()
        .and_then(|b| vault.open_side_data(PURPOSE, &b))
        .map(|plain| IconCache::from_bytes(&plain))
        .unwrap_or_default()
}

pub fn save(dir: &Path, vault: &Vault, cache: &IconCache) -> Result<(), String> {
    let sealed = vault.seal_side_data(PURPOSE, &cache.to_bytes()).map_err(|e| e.to_string())?;
    crate::store::write_atomic(&cache_path(dir), &sealed).map_err(|e| format!("Couldn't save website icons: {e}"))
}

pub fn delete(dir: &Path) {
    let _ = std::fs::remove_file(cache_path(dir));
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .tls_config(ureq::tls::TlsConfig::builder().provider(ureq::tls::TlsProvider::NativeTls).build())
        .https_only(true)
        .max_redirects(4)
        .timeout_global(Some(Duration::from_secs(8)))
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Lockwell")
        .build()
        .into()
}

fn read_limited(resp: ureq::http::Response<ureq::Body>, limit: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    resp.into_body().into_reader().take(limit as u64 + 1).read_to_end(&mut out).ok()?;
    Some(out)
}

/// One site's icon as a `data:` address, or `None` if it has none we can use.
pub fn fetch(host: &str) -> Option<String> {
    let agent = agent();
    let home = Url::parse(&format!("https://{host}/")).ok()?;
    let mut tries: Vec<Url> = Vec::new();
    if let Ok(resp) = agent.get(home.as_str()).header("Accept", "text/html").call() {
        use ureq::ResponseExt;
        let base = Url::parse(&resp.get_uri().to_string()).unwrap_or_else(|_| home.clone());
        let html_page = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|t| t.to_ascii_lowercase().contains("html"));
        if html_page {
            if let Some(body) = read_limited(resp, MAX_PAGE_BYTES) {
                let html = String::from_utf8_lossy(&body[..body.len().min(MAX_PAGE_BYTES)]);
                for link in siteicon::icon_links(&html, &base).into_iter().take(TRIES) {
                    if link.url.scheme() == "data" {
                        if let Some(icon) = siteicon::inline_icon(&link.url) {
                            return Some(icon);
                        }
                    } else {
                        tries.push(link.url);
                    }
                }
            }
        }
    }
    if let Ok(ico) = home.join("/favicon.ico") {
        tries.push(ico);
    }
    for url in tries {
        let Ok(resp) = agent.get(url.as_str()).header("Accept", "image/*").call() else { continue };
        let Some(bytes) = read_limited(resp, MAX_ICON_BYTES) else { continue };
        if let Some(icon) = siteicon::data_url(&bytes) {
            return Some(icon);
        }
    }
    None
}

/// Fetch several sites' icons, a few at a time.
pub fn fetch_all(hosts: Vec<String>) -> Vec<(String, Option<String>)> {
    let mut out = Vec::with_capacity(hosts.len());
    for chunk in hosts.chunks(PARALLEL) {
        std::thread::scope(|s| {
            let handles: Vec<_> = chunk.iter().map(|h| (h.clone(), s.spawn(move || fetch(h)))).collect();
            for (h, handle) in handles {
                out.push((h, handle.join().ok().flatten()));
            }
        });
    }
    out
}
