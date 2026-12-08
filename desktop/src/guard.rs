//! Slows down password guessing in the app: after 3 wrong master passwords in a
//! row, each further try waits longer (5 s, 10 s, 20 s … up to 5 minutes). The
//! count survives restarts. (Someone who copies the vault file can guess offline
//! instead; against that, the expensive key derivation is the protection.)

use crate::store::write_atomic;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const FILE: &str = "unlock-attempts.json";
const FREE_TRIES: u32 = 3;
const MAX_WAIT_SECS: u64 = 300;

#[derive(Default, Serialize, Deserialize)]
struct Attempts {
    failures: u32,
    /// No password is checked before this time (Unix seconds).
    until: u64,
}

fn path(dir: &Path) -> PathBuf {
    dir.join(FILE)
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn load(dir: &Path) -> Attempts {
    std::fs::read(path(dir)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// How long to wait after `failures` wrong passwords in a row.
pub fn wait_after(failures: u32) -> u64 {
    if failures < FREE_TRIES {
        0
    } else {
        (5u64 << (failures - FREE_TRIES).min(10)).min(MAX_WAIT_SECS)
    }
}

/// Refuse to check a password while a wait is running.
pub fn check(dir: &Path) -> Result<(), String> {
    let a = load(dir);
    let now = now();
    // A clock set far back can't make the wait endless.
    if a.until > now && a.until - now <= MAX_WAIT_SECS {
        let left = a.until - now;
        return Err(format!("Too many wrong passwords. Try again in {left} second{}.", if left == 1 { "" } else { "s" }));
    }
    Ok(())
}

/// Record a wrong password; returns how long the next try has to wait.
pub fn failed(dir: &Path) -> u64 {
    let mut a = load(dir);
    a.failures = a.failures.saturating_add(1);
    let wait = wait_after(a.failures);
    a.until = now() + wait;
    let _ = write_atomic(&path(dir), &serde_json::to_vec(&a).unwrap_or_default());
    wait
}

pub fn succeeded(dir: &Path) {
    let _ = std::fs::remove_file(path(dir));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waits_grow_and_reset() {
        assert_eq!((0..8).map(wait_after).collect::<Vec<_>>(), vec![0, 0, 0, 5, 10, 20, 40, 80]);
        assert_eq!(wait_after(50), MAX_WAIT_SECS);
        let dir = std::env::temp_dir().join(format!("lw-guard-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        succeeded(&dir);
        for _ in 0..3 {
            check(&dir).unwrap();
            failed(&dir);
        }
        let msg = check(&dir).unwrap_err();
        assert!(msg.contains("Try again in 5 seconds"), "{msg}");
        succeeded(&dir);
        assert!(check(&dir).is_ok());
        // A tampered file with a far-future time doesn't lock forever.
        std::fs::write(path(&dir), br#"{"failures":9,"until":99999999999}"#).unwrap();
        assert!(check(&dir).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
