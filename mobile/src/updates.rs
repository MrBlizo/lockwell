//! Updates: Lockwell asks GitHub for the latest release of MrBlizo/lockwell
//! and, when it holds a newer Android app, offers it. Kotlin downloads the APK,
//! checks it against the SHA-256 published with the release, and hands it to
//! Android's installer, which asks the person and only accepts an APK signed
//! with the same key as the installed app.

use crate::core::Res;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;
use std::time::Duration;

const LATEST: &str = "https://api.github.com/repos/MrBlizo/lockwell/releases/latest";
/// Where release files are served from (redirects go on to GitHub's file host).
pub const DOWNLOADS: &str = "https://github.com/MrBlizo/lockwell/releases/download/";

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Update {
    pub version: String,
    pub apk_url: String,
    pub sha256: String,
    pub size: u64,
    /// The release page, with what's new.
    pub page: String,
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
    size: u64,
}

fn agent() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| {
        ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(30)))
            .user_agent(concat!("Lockwell-Android/", env!("CARGO_PKG_VERSION")))
            .build()
            .into()
    })
}

/// "1.5.0" → (1, 5, 0); None for anything else.
fn parse(v: &str) -> Option<(u64, u64, u64)> {
    let mut p = v.trim().trim_start_matches('v').split('.').map(|x| x.parse::<u64>().ok());
    let t = (p.next()??, p.next()??, p.next()??);
    p.next().is_none().then_some(t)
}

pub fn is_newer(candidate: &str, current: &str) -> bool {
    matches!((parse(candidate), parse(current)), (Some(a), Some(b)) if a > b)
}

/// The SHA-256 listed for `file` in a SHA256SUMS text ("<hex>  <name>" lines).
fn sum_for(sums: &str, file: &str) -> Option<String> {
    sums.lines().find_map(|l| {
        let (hash, name) = l.trim().split_once(char::is_whitespace)?;
        (name.trim().trim_start_matches('*') == file && hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())).then(|| hash.to_ascii_lowercase())
    })
}

/// What the latest release offers, if it is newer than `current`.
fn pick(r: &Release, current: &str, sums: impl FnOnce(&str) -> Res<String>) -> Res<Option<Update>> {
    if r.draft || r.prerelease || !is_newer(&r.tag_name, current) {
        return Ok(None);
    }
    let Some(apk) = r.assets.iter().find(|a| a.name.ends_with("_android.apk")) else { return Ok(None) };
    let Some(list) = r.assets.iter().find(|a| a.name == "SHA256SUMS-android.txt") else { return Ok(None) };
    for url in [&apk.browser_download_url, &list.browser_download_url] {
        if !url.starts_with(DOWNLOADS) {
            return Err("The update isn't where Lockwell expects it. Get it from the GitHub releases page.".into());
        }
    }
    let sha256 = sum_for(&sums(&list.browser_download_url)?, &apk.name).ok_or("The update has no checksum. Get it from the GitHub releases page.")?;
    Ok(Some(Update {
        version: r.tag_name.trim_start_matches('v').to_string(),
        apk_url: apk.browser_download_url.clone(),
        sha256,
        size: apk.size,
        page: r.html_url.clone(),
    }))
}

fn offline<E: std::fmt::Display>(e: E) -> String {
    format!("Couldn't check for updates ({e}). Check the phone's internet connection.")
}

/// Ask GitHub (blocking).
pub fn check() -> Res<Option<Update>> {
    let mut resp = agent().get(LATEST).header("Accept", "application/vnd.github+json").call().map_err(offline)?;
    let release: Release = serde_json::from_slice(&resp.body_mut().with_config().limit(2 << 20).read_to_vec().map_err(offline)?).map_err(offline)?;
    pick(&release, env!("CARGO_PKG_VERSION"), |url| {
        let mut r = agent().get(url).call().map_err(offline)?;
        r.body_mut().with_config().limit(64 << 10).read_to_string().map_err(offline)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(tag: &str, apk_url: &str) -> Release {
        Release {
            tag_name: tag.into(),
            html_url: "https://github.com/MrBlizo/lockwell/releases/tag/x".into(),
            draft: false,
            prerelease: false,
            assets: vec![
                Asset { name: "Lockwell_1.5.0_android.apk".into(), browser_download_url: apk_url.into(), size: 9 },
                Asset { name: "SHA256SUMS-android.txt".into(), browser_download_url: format!("{DOWNLOADS}v1.5.0/SHA256SUMS-android.txt"), size: 1 },
            ],
        }
    }

    #[test]
    fn versions() {
        assert!(is_newer("v1.5.0", "1.4.3"));
        assert!(is_newer("1.10.0", "1.9.9"));
        assert!(!is_newer("v1.4.3", "1.4.3"));
        assert!(!is_newer("v1.4.2", "1.4.3"));
        assert!(!is_newer("nightly", "1.4.3"));
    }

    #[test]
    fn offers_a_newer_apk_with_its_checksum() {
        let hash = "a".repeat(64);
        let sums = format!("{hash}  Lockwell_1.5.0_android.apk\n");
        let r = release("v1.5.0", &format!("{DOWNLOADS}v1.5.0/Lockwell_1.5.0_android.apk"));
        let u = pick(&r, "1.4.3", |_| Ok(sums.clone())).unwrap().unwrap();
        assert_eq!(u.version, "1.5.0");
        assert_eq!(u.sha256, hash);
        assert!(pick(&r, "1.5.0", |_| Ok(sums.clone())).unwrap().is_none());
        // Missing checksum: refused.
        assert!(pick(&r, "1.4.3", |_| Ok(String::new())).is_err());
        // Somewhere else: refused.
        let bad = release("v1.5.0", "https://example.com/Lockwell_1.5.0_android.apk");
        assert!(pick(&bad, "1.4.3", |_| Ok(sums.clone())).is_err());
    }
}
