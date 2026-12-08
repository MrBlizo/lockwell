//! Setting the browser extension up for each browser.
//!
//! The extension is built into Lockwell. Lockwell keeps a copy in its own
//! folder (%LOCALAPPDATA%\Lockwell\extension) and refreshes it after every
//! update; an extension loaded from that folder notices the newer copy and
//! reloads itself, so it stays up to date with the app.
//!
//! * Chrome, Edge, Brave, Opera and Vivaldi: without a store listing, a browser
//!   only accepts an extension the person loads themselves ("Load unpacked").
//!   Lockwell opens the browser's extensions page and the folder, and shows the
//!   two clicks that are needed.
//! * Firefox only installs add-ons signed by Mozilla: Lockwell opens the signed
//!   add-on from the release in Firefox, which asks to install it.

use serde::Serialize;
use std::path::{Path, PathBuf};

include!(concat!(env!("OUT_DIR"), "/extension_files.rs"));

/// Where the signed Firefox add-on of a release is published.
fn firefox_xpi_url(version: &str) -> String {
    format!("https://github.com/MrBlizo/lockwell/releases/download/v{version}/Lockwell-extension-firefox_{version}.xpi")
}

/// The extension's version (from its manifest).
pub fn bundled_version() -> String {
    FILES
        .iter()
        .find(|(n, _)| *n == "manifest.json")
        .and_then(|(_, b)| serde_json::from_slice::<serde_json::Value>(b).ok())
        .and_then(|m| m["version"].as_str().map(String::from))
        .unwrap_or_default()
}

pub fn folder() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    base.join("Lockwell").join("extension")
}

/// Write the built-in extension to `dir`, replacing older files and removing
/// ones that are no longer part of it. Unchanged files are left alone.
pub fn install_into(dir: &Path) -> std::io::Result<bool> {
    let mut changed = false;
    for (name, bytes) in FILES {
        let path = dir.join(name);
        if std::fs::read(&path).ok().as_deref() == Some(*bytes) {
            continue;
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        crate::store::write_atomic(&path, bytes)?;
        changed = true;
    }
    // Files left over from an older version.
    fn walk(base: &Path, dir: &Path, out: &mut Vec<String>) {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(base, &p, out);
            } else if let Ok(rel) = p.strip_prefix(base) {
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    let mut present = Vec::new();
    walk(dir, dir, &mut present);
    for rel in present {
        if !FILES.iter().any(|(n, _)| *n == rel) {
            let _ = std::fs::remove_file(dir.join(&rel));
            changed = true;
        }
    }
    Ok(changed)
}

/// Keep Lockwell's copy of the extension current (called when Lockwell starts).
pub fn refresh() {
    let _ = install_into(&folder());
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Browser {
    /// Short id: chrome, edge, brave, opera, opera-gx, vivaldi, firefox.
    pub id: String,
    pub name: String,
    pub exe: String,
    pub firefox: bool,
}

const KNOWN: &[(&str, &str, &str, &[&str])] = &[
    ("chrome", "Google Chrome", "chrome://extensions", &[r"%ProgramFiles%\Google\Chrome\Application\chrome.exe", r"%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe", r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"]),
    ("edge", "Microsoft Edge", "edge://extensions", &[r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe", r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe"]),
    ("brave", "Brave", "brave://extensions", &[r"%ProgramFiles%\BraveSoftware\Brave-Browser\Application\brave.exe", r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\Application\brave.exe"]),
    ("opera", "Opera", "opera://extensions", &[r"%LOCALAPPDATA%\Programs\Opera\opera.exe", r"%ProgramFiles%\Opera\opera.exe"]),
    ("opera-gx", "Opera GX", "opera://extensions", &[r"%LOCALAPPDATA%\Programs\Opera GX\opera.exe"]),
    ("vivaldi", "Vivaldi", "vivaldi://extensions", &[r"%LOCALAPPDATA%\Vivaldi\Application\vivaldi.exe", r"%ProgramFiles%\Vivaldi\Application\vivaldi.exe"]),
    ("firefox", "Firefox", "", &[r"%ProgramFiles%\Mozilla Firefox\firefox.exe", r"%ProgramFiles(x86)%\Mozilla Firefox\firefox.exe", r"%LOCALAPPDATA%\Mozilla Firefox\firefox.exe"]),
];

fn expand(path: &str) -> Option<PathBuf> {
    let mut out = String::new();
    let mut rest = path;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let end = after.find('%')?;
        out.push_str(&std::env::var(&after[..end]).ok()?);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Some(PathBuf::from(out))
}

/// The browsers installed for this user, found at their usual places.
pub fn installed() -> Vec<Browser> {
    KNOWN
        .iter()
        .filter_map(|(id, name, _, paths)| {
            let exe = paths.iter().filter_map(|p| expand(p)).find(|p| p.is_file())?;
            Some(Browser { id: id.to_string(), name: name.to_string(), exe: exe.display().to_string(), firefox: *id == "firefox" })
        })
        .collect()
}

/// What the person has to do next, shown by the app.
#[derive(Serialize, Debug)]
pub struct Setup {
    pub folder: String,
    /// Firefox: the browser was asked to install the signed add-on.
    pub firefox: bool,
}

/// Set the extension up for `browser_id`.
pub fn add_to(browser_id: &str, app_version: &str) -> Result<Setup, String> {
    let b = installed().into_iter().find(|b| b.id == browser_id).ok_or("That browser wasn't found on this computer.")?;
    let page = KNOWN.iter().find(|k| k.0 == browser_id).map(|k| k.2).unwrap_or("");
    if b.firefox {
        spawn(&b.exe, &[&firefox_xpi_url(app_version)])?;
        return Ok(Setup { folder: String::new(), firefox: true });
    }
    let dir = folder();
    install_into(&dir).map_err(|e| format!("Couldn't prepare the extension folder: {e}"))?;
    spawn(&b.exe, &[page])?;
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("explorer.exe").arg(&dir).spawn();
    }
    Ok(Setup { folder: dir.display().to_string(), firefox: false })
}

fn spawn(exe: &str, args: &[&str]) -> Result<(), String> {
    std::process::Command::new(exe).args(args).spawn().map(|_| ()).map_err(|e| format!("Couldn't open the browser: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_built_in_extension_is_complete_and_written_out() {
        for needed in ["manifest.json", "background.js", "content.js", "webauthn.js", "popup/popup.html"] {
            assert!(FILES.iter().any(|(n, _)| *n == needed), "{needed} is built in");
        }
        assert_eq!(bundled_version(), env!("CARGO_PKG_VERSION"), "the extension and the app have the same version");
        let dir = std::env::temp_dir().join(format!("lw-ext-{}", lockwell_core::vault::new_id()));
        assert!(install_into(&dir).unwrap());
        assert!(!install_into(&dir).unwrap(), "nothing to do the second time");
        std::fs::write(dir.join("old.js"), b"x").unwrap();
        std::fs::write(dir.join("content.js"), b"changed").unwrap();
        assert!(install_into(&dir).unwrap());
        assert!(!dir.join("old.js").exists());
        assert_ne!(std::fs::read(dir.join("content.js")).unwrap(), b"changed");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(expand(r"%NO_SUCH_VAR_LW%\x"), None);
        assert_eq!(firefox_xpi_url("1.4.0"), "https://github.com/MrBlizo/lockwell/releases/download/v1.4.0/Lockwell-extension-firefox_1.4.0.xpi");
    }
}
