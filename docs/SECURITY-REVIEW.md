# Lockwell security review, December 2026

A review of Lockwell 1.1's cryptography, vault file format, secret handling and browser
extension, with the tests used and how to repeat them.

> **This is a self-review, not an independent audit.** It was done by the same team (an AI
> assistant working with the maintainer) that wrote the code, so it shares the authors' blind
> spots. It raises confidence; it does not replace a review by an outside cryptographer.

## Summary

| Area | Result |
|---|---|
| Cryptography is standard and used correctly | **Pass.** An independent implementation (different libraries, written from `SECURITY.md` only) opens Lockwell vaults. |
| File tampering | **Pass.** 12,549 single-byte mutations, every truncation and 3,000 random files: all refused, no crashes. |
| Old password after a change | **Pass.** The old vault key can't decrypt the manifest or any item of the new file (checked independently). |
| Nonce handling | **Pass.** 1,201 distinct nonces over 300 saves; no nonce is reused with different content. |
| Random numbers | **Pass.** Keys, salts, nonces and generated passwords come only from the operating system's generator (`OsRng`), with rejection sampling in the generator. |
| Known-vulnerable dependencies | **Pass.** `cargo audit`: 0 vulnerabilities in 503 crates (one "unmaintained" notice for `chrono`, which is not built into Lockwell). `npm audit`: 0. |
| Key-derivation limits | **Fixed** (finding 1). |
| Secrets in debug output | **Fixed** (finding 2). |
| Generated passwords copied from the extension | **Fixed** (finding 3). |
| Master-password change kept the old vault key | **Fixed in 1.1** before this review (see `SECURITY.md` §2). |

## Findings

### 1. Tampered key-derivation settings could freeze or crash Lockwell (medium, fixed)

The Argon2id settings live in the vault header, and the header can only be authenticated after
the key has been derived. The allowed maximum was 4 GiB of memory, 64 passes and 16 lanes, so a
tampered vault (or a malicious `.lwbackup` file someone sends you) could make Lockwell allocate
4 GiB and work for minutes before saying the file is damaged. No secret was at risk.

**Fix:** the maximum is now 1 GiB, 16 passes and 8 lanes. That is still 16× the memory and 5× the
passes Lockwell uses, and a test checks that larger settings are refused in under 50 ms
without allocating anything. Lockwell never writes settings above its defaults, so no existing
vault is affected.

### 2. Secret-holding types could print passwords in debug output (low, fixed)

`Item`, `Field` and `HistoryEntry` derived Rust's standard `Debug`, so any future `{:?}` in a
log line, error or panic message would have printed passwords, notes and earlier passwords in
plain text. Nothing did this yet.

**Fix:** these types now print `<hidden>` / `<N chars hidden>` instead of values; a test checks
that a password, a note and an earlier password never appear.

### 3. "Generate password" in the extension used the browser's clipboard (low, fixed)

The popup copied with `navigator.clipboard`, which puts the text into Windows clipboard history
(Win+V) and cloud clipboard, and its 30-second clear stopped when the popup closed.

**Fix:** Lockwell now does that copy itself, with the same protections as copies from the app
(kept out of clipboard history and cloud clipboard, cleared after the set time).

## What was tested, and how to repeat it

### Independent implementation

`tools/security/open_vault.py` reads a vault using only the format in `SECURITY.md`, with
**argon2-cffi** (the reference Argon2 C code) and **PyNaCl** (libsodium's XChaCha20-Poly1305):
none of the Rust crates Lockwell uses.

```
cargo run --release -p lockwell-core --example write_test_vaults -- C:\temp\lw-test
pip install argon2-cffi pynacl
python tools/security/open_vault.py C:\temp\lw-test\v1.lockwell "correct horse battery staple"
```

Results: `v1` opens and shows the item (including non-ASCII text); a wrong password fails
authentication; `v2` (after a password change) opens only with the new password, and the old
vault key fails on the manifest and on every item.

### Tampering, truncation, garbage, limits, nonces

```
cargo run --release -p lockwell-core --example tamper
```

Results with the fixes applied:

```
bit flips: 12549 refused, 0 opened with identical content, 0 opened with DIFFERENT content, 0 panics
truncations: 0 opened, 0 panics; with junk appended opens: false
random garbage: 0 panics of 3000
kdf m=4194304 KiB t=64 p=16: refused   (and every other out-of-range setting)
nonces over 300 saves: 1201 unique (the wrapped key keeps its nonce until the password changes)
```

The wrapped vault key is the same sealed value in every save (same key, same ciphertext) until
the password changes, so that is not nonce reuse.

### Unit tests

`cargo test --workspace` (58 tests) covers, among others: tampered items, manifest and header;
removed and swapped items; password change rotating the vault key; quick-unlock keys bound to
the vault and invalidated by a password change; debug output; KDF limits; site matching for the
extension (subdomains, public suffixes, ports, IPs, http vs https); and the browser bridge
(unknown extensions refused, pairing, nothing while locked, no fill for the wrong site).

### Code review

Read line by line: `crates/core/src/vault/` (crypto, format, opening checks), the generator,
the browser bridge (`desktop/src/bridge.rs`, `crates/winpipe`, `host`), the extension
(`background.js`, `content.js`, `popup.js`), the commands the window may call, the window's
permissions and content-security policy.

## Still open (known limitations, not bugs)

These are listed in `SECURITY.md` §6 and were not changed by this review:

- Malware running as your Windows user can read Lockwell's memory while it's unlocked.
- The master password and revealed fields pass through the web view, whose copies aren't wiped.
- While unlocked, all items are decrypted in memory; Windows may page memory to disk.
- Replacing the whole vault file with an older genuine copy isn't detected.
- Some short-lived copies (inside `serde_json` while saving, in WebView2, in the clipboard) can't
  be wiped by Lockwell.
- Windows Hello unlock is as strong as your Windows Hello sign-in, including your PIN.

## Before trusting it with real passwords

1. Use it alongside your current password manager for a while, with an encrypted backup.
2. Get an outside review of `crates/core/src/vault/` (about 1,000 lines), small enough for a
   reviewer to read in a day.
