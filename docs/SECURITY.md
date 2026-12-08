# Lockwell security design

Lockwell is a local-only password manager. This document says what it protects against, how,
exactly what its vault file looks like, and what it does **not** protect against.

## 1. Threat model

**Protected against**

| Threat | How |
|---|---|
| Someone gets a copy of the vault file or a backup (stolen laptop, cloud-synced folder, old disk) | Everything secret is encrypted with XChaCha20-Poly1305 under a random 256-bit key. That key is only stored wrapped by a key derived from the master password with Argon2id (256 MiB, 3 passes, 4 lanes). Guessing must pay the Argon2id cost per try. |
| Someone edits the vault file (flips bytes, swaps, removes or replays items, lowers the KDF cost, changes the header) | The header is authenticated as associated data of both the wrapped key and the manifest; every item is authenticated and bound to its vault and item id; the manifest lists every item with its nonce. Any change fails with a clear "integrity check" or "didn't unlock" error and nothing is decrypted. KDF parameters below a floor (8 MiB / 1 pass / 1 lane) are refused before deriving. |
| A crash or power cut while saving | The new file is written to a temporary file, flushed, then renamed over the old one. The previous 5 versions are kept in `backups\`. |
| Secrets left on the clipboard | Copies are cleared after 30 s (configurable 5–600 s) if nothing else was copied since, and are marked so Windows keeps them out of clipboard history, cloud clipboard and clipboard monitors. |
| Someone guessing master passwords in the app | After 3 wrong passwords in a row, each further try waits longer (5 s, 10 s, 20 s … up to 5 minutes), and the count survives a restart. This only slows guessing *through Lockwell*; against a copy of the file, the Argon2id cost is the protection. |
| Screenshots, screen recording and screen sharing | Lockwell's windows are excluded from capture (`WDA_EXCLUDEFROMCAPTURE`), so they appear blank. On by default; Settings → Privacy. It can't stop a camera pointed at the screen. |
| Walking away from an unlocked computer | Auto-lock after 5 idle minutes (system-wide idle time), when Windows locks or goes to sleep, and optionally when the window is minimised. Locking drops every key and decrypted item. |
| Leaks through logs, telemetry or the network | No telemetry, analytics or crash reporting. Lockwell makes three kinds of network request (all https), each with its own switch in Settings: the opt-in breach check (section 9), which sends 5 hex characters of a SHA-1 hash per password and nothing else; website icons (section 10), fetched from each login's own website; and update checks against GitHub (section 11). The window's content-security policy only allows talking to Lockwell itself. Nothing decrypted is logged or written to disk. |
| An old password still opening the vault after it's changed | Changing the master password replaces the vault key, re-encrypts every item, deletes the automatic backups (which are locked with the old password) and turns Windows Hello unlock off. |
| Other websites, programs or browsers asking for logins | The browser bridge (section 8) only answers Lockwell's own extension, through a pipe only your Windows user can open, after you've approved that browser with a 6-digit code. It only returns logins saved for the page's site, never an https login to an http page, and nothing while Lockwell is locked. |
| The user interface asking for more than it needs | The window never receives keys. Item lists and details carry only non-secret fields; a password, card number, PIN or one-time-code secret is sent only when the person presses *Reveal*, one field at a time, and hidden again after 30 s. Copying is done in Rust, so a copied secret never passes through the window at all. Editing an item leaves untouched secrets in Rust ("keep" markers). |

**Not protected against** (see section 6): malware or another person already running code as
your Windows user, a compromised Windows or WebView2, hardware attacks on RAM, someone watching
the screen or a keylogger, and a weak master password.

## 2. Cryptography

Only well-known, maintained crates are used; there is no home-made cryptography.

| Purpose | Algorithm | Crate |
|---|---|---|
| Password → key-encryption key | Argon2id v1.3, 32-byte output, 16-byte random salt | `argon2` |
| Encryption + authentication | XChaCha20-Poly1305 (24-byte random nonce, 16-byte tag) | `chacha20poly1305` |
| Randomness (keys, salts, nonces, generator) | Operating-system RNG | `rand_core::OsRng` |
| Wiping memory | `Zeroize` / `ZeroizeOnDrop` / `Zeroizing` | `zeroize` |
| Holding keys | `SecretBox` (never printed, wiped on drop) | `secrecy` |
| One-time codes | HMAC-SHA1/256/512 per RFC 4226/6238 | `hmac`, `sha1`, `sha2` |
| Password strength | zxcvbn | `zxcvbn` |

**Key hierarchy**

```
master password ──Argon2id(salt, m, t, p)──► key-encryption key (KEK, 32 bytes, wiped after use)
                                                   │ XChaCha20-Poly1305, AAD = "lockwell/key/v1" ‖ 0 ‖ header bytes
                                                   ▼
                                    vault key (random, 32 bytes) ── encrypts the manifest and every item
```

* **Changing the master password** derives a new KEK with a new salt (and, if the old parameters
  were lower, raises them to at least the defaults), **generates a new random vault key**, and
  re-encrypts the manifest and every item with it. The automatic backups are then overwritten and
  deleted, and Windows Hello unlock is turned off.

  *Why:* Lockwell 1.0 only re-wrapped the same vault key. An older copy of the file (one of the five
  automatic backups, or a synced copy) still opened with the old password and handed out that
  vault key, which kept decrypting the current file. A test (`password_change_rotates_the_vault_key`)
  checks that the old key no longer opens anything in the new file.
* **Windows Hello quick unlock** (optional): Windows Hello creates a key pair in the TPM (or its
  software key store) named `Lockwell-<vault_uuid>`. Lockwell asks it to sign a random 32-byte
  challenge; SHA-256(`"lockwell/windows-hello/v1\0"` ‖ signature) is a 256-bit key that wraps the
  vault key (XChaCha20-Poly1305, AAD `lockwell/quick-unlock/v1` ‖ 0 ‖ vault_uuid). Only the challenge
  and the wrapped key are stored (`quick-unlock.json`); the signature, and so the key, only exists
  while Windows Hello has just confirmed your face, fingerprint or PIN. RSA PKCS#1 v1.5 signatures
  are deterministic, so the same challenge gives the same key.
* **Raising the KDF cost on unlock.** Lockwell 1.3 raised the default from 64 MiB to 256 MiB. When
  an older vault is unlocked, it is re-wrapped with a new salt and the higher parameters
  (`strengthen_kdf`). Only the wrapping changes; the vault key and items stay the same, so this
  is quick and needs no re-encryption. Parameters are never lowered.
* **Every save** re-seals every item and the manifest with fresh random nonces.
* **KDF parameters live in the header**, so they can be raised later without a format change.
  Accepted range: memory 8 MiB–1 GiB, passes 1–16, lanes 1–8. The header is only authenticated
  after the key is derived, so the upper bound is what stops a tampered vault or a malicious
  backup file from making Lockwell allocate gigabytes or run for minutes.

## 3. Vault file format (version 1)

Files: `%APPDATA%\Lockwell\vault.lockwell`, backups in `%APPDATA%\Lockwell\backups\vault.lockwell.1`
(newest) to `.5`. Encrypted exports (`.lwbackup`) use the same format with their own password and
their own random vault key. All integers are little-endian.

```
offset  size  field
0       4     magic "LKWV"
4       2     format version = 1
6       4     header length H
10      H     header: UTF-8 JSON
10+H    4     body length B
14+H    B     body: UTF-8 JSON
```

The **header bytes** are bytes `0 .. 10+H` (magic, version, length and header JSON), exactly as they
are in the file. Header JSON:

```json
{ "app": "lockwell", "vault_uuid": "<32 hex>", "created": <unix seconds>,
  "cipher": "xchacha20poly1305",
  "kdf": { "algorithm": "argon2id", "memory_kib": 65536, "iterations": 3, "parallelism": 4,
           "salt": "<base64, 16 bytes>" } }
```

Body JSON (all `nonce`/`data` values are base64; `data` is ciphertext followed by the 16-byte tag):

```json
{ "wrapped_key": { "nonce": "...", "data": "..." },
  "manifest":    { "nonce": "...", "data": "..." },
  "items": [ { "id": "<item id>", "nonce": "...", "data": "..." }, ... ] }
```

Associated data (AAD) is a label followed by `0x00`-separated parts:

| Sealed thing | Key | AAD |
|---|---|---|
| wrapped vault key | KEK | `lockwell/key/v1` ‖ 0 ‖ header bytes |
| manifest | vault key | `lockwell/manifest/v1` ‖ 0 ‖ header bytes |
| item | vault key | `lockwell/item/v1` ‖ 0 ‖ vault_uuid ‖ 0 ‖ item id |

The decrypted **manifest** is `{ "revision", "vaults": [{id, name, color}], "items": [{id, nonce}] }`.
The decrypted **item** is JSON with its id, vault, kind, title, favourite flag, tags, notes,
fields (`{id, key, label, kind, value}`) and timestamps. Vault names live only inside the
manifest, so they are encrypted too.

**Opening checks, in order:** magic → version → lengths (each section ≤ 256 MiB, body length must
end the file exactly) → header JSON and algorithm names → KDF parameters within bounds → derive
KEK → unwrap the vault key (fails with *wrong password or altered header*) → open the manifest →
the item count matches → every item id is in the manifest with the same nonce → open every
item → its inner id matches. Any failure stops before anything is shown.

## 4. Memory, disk and clipboard

* Items, fields and earlier passwords print as `<hidden>` in debug output, so a `{:?}` in a log
  line, error or panic message can't reveal a secret.
* Keys are `SecretBox` values; derived keys, plaintext buffers and the master password are
  `Zeroizing` and wiped when dropped. Items, fields and vault names wipe themselves on drop.
  Locking (button, Ctrl+L, idle, Windows lock/sleep, minimise, closing the app) drops the
  unlocked vault.
* Only encrypted bytes go to disk. Settings (`settings.json`) hold no secrets: theme, lock
  timings, clipboard time, the breach-check, website-icon and update switches, and for each paired browser its
  name, dates and the SHA-256 of its pairing key (not the key).
* Deleted items go to the trash inside the encrypted vault and are removed for good 30 days later,
  on the next save. Each item keeps up to 10 earlier passwords (encrypted, like the item).
* The window runs in a private (incognito) WebView profile, so no page cache or storage is kept.
* Copy uses the Win32 clipboard directly and adds `ExcludeClipboardContentFromMonitorProcessing`,
  `CanIncludeInClipboardHistory = 0` and `CanUploadToCloudClipboard = 0`. The clear timer checks the
  clipboard sequence number, so something the person copied later is never wiped.

## 5. Tests

`cargo test` runs, among others: round trip, fresh nonces on every save, wrong password, tampered
item ciphertext, tampered manifest, removed item, tampered header (time, KDF iterations, magic,
version), password change, KDF parameters read from the header, default and too-weak parameters,
backup export and merge, generator rules, TOTP against the RFC 6238 and RFC 4226 vectors, CSV
import formats, health checks and the 5-backup rotation; key rotation on password change (an old
copy's key can't open the new file), quick-unlock keys bound to the vault and invalidated by a
password change, trash and purge, moving and copying between vaults, password history, site
matching (subdomains, public suffixes, ports, IPs, http/https), the breach-check hash split, and
the browser bridge: unknown extensions refused, pairing (approve, refuse, re-ask), nothing while
locked, no fill for the wrong site, save-or-update with history.

## 6. Known limitations

* **Code running as you wins.** Malware with your Windows user rights can read Lockwell's memory
  while it's unlocked, log keystrokes, or capture the screen. No desktop password manager can stop
  that.
* **The window is a web view.** The master password is typed into WebView2 and passes over
  Tauri's IPC as a string; a revealed field is shown there too. Rust wipes its own copies, but
  copies inside the JavaScript engine and IPC buffers are garbage-collected, not wiped.
* **Clipboard memory.** The copied text is handed to Windows in global memory that Lockwell can't
  wipe once another program might have read it; other programs can read the clipboard during the
  30 s, and apps that ignore the exclusion formats may still record it.
* **Unlocked means decrypted.** While unlocked, all items are decrypted in Lockwell's memory (not
  only the one being viewed), and the OS may page that memory to disk.
* **Whole-file rollback.** Swapping the whole vault file for an older, genuine version (e.g. one
  of the backups) is not detected; the manifest only detects changes *within* a file.
* **CSV import files are plain text.** Lockwell reads them into memory and never writes them, but
  the file you exported from another app stays on disk until you delete it.
* **No recovery.** Forgetting the master password means the vault cannot be opened; there is no
  recovery key or back door.
* **Weak master passwords.** Argon2id slows guessing; it can't save a password that's easy to guess.
  Setup refuses passwords zxcvbn scores below 2 and shows the strength meter.
* **Windows only for locking and clipboard protection.** On other systems those parts are stubs.
* **Windows Hello trusts Windows.** Anyone who can pass Windows Hello as you on this PC (your PIN
  included) can unlock Lockwell while quick unlock is on. Leave it off if your Windows PIN is weak.
* **The browser extension stores its pairing key** in the browser's extension storage. Other
  programs running as you could read it, but they could read Lockwell's memory too (first point).
* **Autofill trusts the browser's idea of the page.** A compromised browser could ask for any
  site's logins. Filling only happens after a click (or Ctrl+Shift+L), never on page load, and only
  in the top frame, so invisible iframes can't trigger it.
* **Not independently audited.** See [SECURITY-REVIEW.md](SECURITY-REVIEW.md) for the tests that
  have been run, and how to repeat them.

## 7. Sync, attachments and Quick Access

* **Vault folder.** Settings → Vault location & sync can move `vault.lockwell` (and its
  attachments) to any folder, typically one synced by OneDrive. Backups and settings stay in
  `%APPDATA%\Lockwell`. The sync service only ever sees encrypted files.
* **Merging.** While unlocked, Lockwell checks the file's size and time every 3 seconds, and
  always before saving. If another PC changed it, the two copies are merged item by item against
  the last version both had seen (kept in memory as SHA-256 hashes, never on disk): changes on each
  side are kept; when both changed the same item, the newer one wins and the other's password goes
  into its history; an item deleted on one side but edited on the other is kept. OneDrive conflict
  copies (`vault-<PC>.lockwell`) are merged the same way and renamed to `.merged`.
* **A vault from someone else is refused.** A file with a different vault UUID is never merged. If
  the master password was changed on another PC, this PC's key no longer opens the file, so
  Lockwell locks and asks for the new password.
* **Attachments** are stored as `attachments/<id>.lwa` next to the vault, at most 25 MB each,
  sealed with XChaCha20-Poly1305 under the vault key (associated data `lockwell/attachment/v1`, the
  vault UUID, item id and attachment id), so a file can't be swapped between items or vaults. Their
  names and sizes are stored in the encrypted item. A file no item refers to is deleted after 7
  days (the delay lets another PC's sync catch up). Ids are checked before they become paths.
  Backups do not include attachments.
* **Quick Access** (Ctrl+Shift+Space) opens a small window that searches the same non-secret
  fields as the item list (title, username, websites, tags). Like the main window it never
  receives secrets: copying a password or one-time code happens in Rust. It lists nothing while
  Lockwell is locked. The shortcut can be turned off in Settings.

## 8. Browser bridge

```
extension (service worker) ──native messaging──► lockwell-host.exe ──named pipe──► Lockwell
```

* **Registration.** *Settings → Browser extension → Connect browsers* writes
  `%LOCALAPPDATA%\Lockwell\bridge\app.lockwell.bridge.json` and points the per-user registry keys
  of Chrome (also read by Opera and Vivaldi), Edge, Brave and Chromium at it. The manifest only
  allows the extension ID `ddppgodcedjmhffgfempfginfmjjhfdo` (fixed by the public key in the
  extension's manifest).
* **The pipe** is `\\.\pipe\lockwell-bridge-<your SID>`. Its security descriptor grants access to
  your Windows account only, remote clients are rejected, and Lockwell creates it with
  `FILE_FLAG_FIRST_PIPE_INSTANCE`, so it notices if another program took the name first. Lockwell
  only answers `lockwell-host.exe` from its own folder, and the host only talks to `lockwell.exe`
  from its own folder (both checked by process path).
* **Pairing.** The extension makes a random 32-byte key and asks to pair. Lockwell shows a 6-digit
  code (from SHA-256 of the key) that the extension shows too, and you approve it. Lockwell stores
  only SHA-256(key) and compares in constant time. Paired browsers can be removed in Settings.
* **What the extension can ask for:** status; logins matching the page (title, username, whether
  it has a one-time code — no passwords); the username, password and current one-time code of *one*
  matching login; to save or update a login it saw submitted (you click *Save* on the page first);
  a generated password (using your generator settings); and the cards and identities in the
  vault, listed with title, cardholder or name and a card's last four digits only, until you pick
  one. A card is only handed out for an https page. The page's site is taken from the browser, never from the page.
* **Matching** uses the Public Suffix List: same host, or same registrable domain
  (`login.example.co.uk` ↔ `www.example.co.uk`), never across different registrants of a shared
  suffix (`a.github.io` ↔ `b.github.io`), never https → http, and a saved port must match.
* **In the page**, everything Lockwell draws lives in a closed shadow root, and passwords for a
  pending save offer are kept in `chrome.storage.session` (memory only) for 90 seconds.

## 9. Breach check

Off by default. When turned on in Settings and run from the Health page, Lockwell computes the
SHA-1 of each login and API-credential password, sends the first 5 hex characters to
`https://api.pwnedpasswords.com/range/<prefix>` with `Add-Padding: true`, and compares the
remaining 35 characters locally. Passwords that share a prefix share a request. Nothing else is
sent, and the results are not stored.

## 10. Website icons

* On by default (Settings → Privacy → Website icons). Each login's own website is asked for its
  icon over https: first its home page, for the icons it links to, then `/favicon.ico`. No
  third-party icon service is used, so a site only learns that someone with a login for it opened
  Lockwell. Requests carry no cookies and no data from the vault.
* Only public domain names are asked: no IP addresses, `localhost` or local-network names. Pages are
  read up to 512 KB and icons up to 200 KB; redirects stay on https. An icon is kept only if its
  bytes are a PNG, ICO, GIF, JPEG, WebP or SVG image (judged from the content, not the server's
  word), and it is shown as an `<img>`, where an SVG's scripts never run. The window's
  content-security policy already limits images to `data:` and Lockwell's own files.
* The icons are cached in `icons.cache` next to the vault, encrypted with XChaCha20-Poly1305 under the
  vault key (associated data: `lockwell/side-data/v1`, the vault's UUID and `site-icons`), so the
  list of sites isn't readable on disk. A master-password change makes the old cache unreadable;
  it is rebuilt. Icons are fetched again after 30 days, and sites without one are asked again
  after 7. Turning the switch off deletes the cache.

## 11. Updates

* Lockwell checks `https://github.com/MrBlizo/lockwell/releases/latest/download/latest.json`
  a few seconds after it starts (Settings → Updates → Check for updates automatically), or when you
  click Check for updates. Nothing is downloaded or installed until you click Install and restart.
* The release workflow signs each installer with a minisign key held only by the maintainer (a
  GitHub Actions secret). The public key is built into Lockwell; the downloaded installer is
  refused unless its signature verifies. Before the installer runs, Lockwell locks itself, so no
  key or decrypted item is in memory while it updates.
* `latest.json` itself is not signed (it is served over https by GitHub). The signature check stops
  a tampered installer, but someone who could change `latest.json` could offer an *older* signed
  release. Tauri's `requireSignedVersion` option closes that gap and should be turned on once every
  release carries a signed version.
