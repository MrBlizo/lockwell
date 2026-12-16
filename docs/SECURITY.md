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
| Phishing pages | Lockwell only fills a login on the site it was saved for. The extension also warns when a page's address imitates a site with a saved login (look-alike letters, typos, the brand inside another domain) and when a password saved for another site is typed by hand, and never offers to save a login on an imitating page (section 8). |
| An older copy of the vault put back (sync folder or backup) | Each computer remembers the highest vault revision it has seen. A lower revision is merged as a conflict copy (newer data wins) and saved again, and the person is told (section 7). |
| Walking away from an unlocked computer | Auto-lock after 5 idle minutes (system-wide idle time), when Windows locks or goes to sleep, and optionally when the window is minimised. Locking drops every key and decrypted item. |
| Leaks through logs, telemetry or the network | No telemetry, analytics or crash reporting. Lockwell makes three kinds of network request (all https), each with its own switch in Settings: the opt-in breach check (section 9), which sends 5 hex characters of a SHA-1 hash per password and nothing else; website icons (section 10), fetched from each login's own website; and update checks against GitHub (section 11). The project's daily usage figure is GitHub's own download count of the update file (section 11); nothing else is sent for it. The window's content-security policy only allows talking to Lockwell itself. Nothing decrypted is logged or written to disk. |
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

Leak tests (`crates/core/tests/leaks.rs`) fill a vault with every kind of data, each holding a
unique marker (title, username, password, website, notes, one-time-password secret, card number,
custom field, tag, old password, passkey key and user, attachment name, vault name), then search
every byte of the vault file, a backup, an encrypted side file, an encrypted attachment and the
Windows Hello / fingerprint key for each marker as UTF-8, UTF-16, hex, base64 and base64url, in any
letter case. A further test proves the search does catch a marker that is present.

The **Security checks** workflow runs on every change and weekly: it fails if a private key,
access token, signing file or vault file is ever committed (`scripts/check-secrets.py`), runs
`cargo audit` on both Rust workspaces and `npm audit` on both interfaces, and runs the leak tests.
Every GitHub Action the workflows use is pinned to a commit, checkouts don't keep the GitHub token,
and Dependabot proposes dependency updates weekly. How to report a problem privately is in
[.github/SECURITY.md](../.github/SECURITY.md).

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
* **Rollback on a computer that hasn't seen the newer vault.** An older copy is noticed by
  computers that have seen a newer revision (section 7). A computer opening the vault for the first
  time has nothing to compare with, and someone who can change files in Lockwell's own folder
  (`%APPDATA%\Lockwell`) can reset what a computer remembers; they could also read its memory
  (first point).
* **Import and export files are plain text.** CSV and CXF files hold every secret readably.
  Lockwell reads imports into memory and never writes them; a CXF export is written where you
  choose, after a warning. Delete such files when you're done. KeePass files stay encrypted and are
  only opened in memory.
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
* **Older copies.** Every save raises the vault's revision, kept in the authenticated manifest.
  Each computer records the highest revision it has seen of each vault (`revisions.json` in
  Lockwell's own folder, never in the sync folder). A file with a lower revision is a genuine but
  older copy: its "changes" aren't trusted; it is merged like a conflict copy (the newer version of
  each item wins), the vault is saved again, and the person is told. When the vault is outside
  Lockwell's folder, Lockwell also keeps the newest copy it has seen there
  (`latest-copy.lockwell`, encrypted like the vault), so an older copy found at unlock is repaired
  from it. Without that copy, the person is warned once and carries on from the older vault.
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

* **Registration.** *Settings → Browser extension → Connect browsers* (or *Add to …*) writes
  `%LOCALAPPDATA%\Lockwell\bridge\app.lockwell.bridge.json` and points the per-user registry keys
  of Chrome (also read by Opera and Vivaldi), Edge, Brave and Chromium at it. That manifest only
  allows the extension ID `ddppgodcedjmhffgfempfginfmjjhfdo` (fixed by the public key in the
  extension's manifest).
* **The extension folder.** Lockwell carries the extension inside its own executable and writes it
  to `%LOCALAPPDATA%\Lockwell\extension` when it starts, so a copy loaded from there ("Load
  unpacked") is replaced together with the signed app update; the extension reloads itself when
  Lockwell reports a newer version. Anyone who can write to that folder could change the extension,
  but they run as you and could change the browser too (section 6, first point).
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
  one. A card is only handed out for an https page. Since 1.4 also: whether the page imitates a site
  with a saved login (host names only); whether a password typed by hand belongs to a login for
  another site (the answer names that site, nothing else; at most 12 checks a minute per tab); and
  the passkey requests of section 12. Since 1.5 also: to bring up Lockwell's unlock screen when it
  is locked (paired browsers only, after a click in Lockwell's own menu on the page). That shows the
  window and starts Windows Hello if you set it up; the extension learns only whether Lockwell is
  now unlocked. The page's site is taken from the browser, never from the page.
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
sent. The Health page doesn't store the results.

**Watchtower** (on by default, Settings → Privacy) runs the same checks in the background after each
unlock and once a day while Lockwell stays unlocked: weak and reused passwords on the computer, and
the breach check only when that is turned on. It shows a Windows notification for problems it hasn't
reported before. To know what it reported, it keeps `watchtower.cache` next to the settings: item
ids with the time each password last changed, per kind of problem, encrypted under the vault key
like the icon cache (no titles, usernames or passwords).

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
  a few seconds after it starts and once a day while it stays open (Settings → Updates → Check for
  updates automatically), or when you click Check for updates. Nothing is downloaded or installed
  until you click Install and restart.
* **Usage counting.** GitHub counts downloads of each release file. A scheduled workflow
  (`.github/workflows/usage.yml`) records the daily change in the count for `latest.json` on the `stats` branch. That is the project's only
  usage figure: it says how many update checks happened, not who made them, and Lockwell sends
  nothing extra for it. Turning off automatic update checks also takes a computer out of the count.
* The release workflow signs each installer with a minisign key held only by the maintainer (a
  GitHub Actions secret). The public key is built into Lockwell; the downloaded installer is
  refused unless its signature verifies. Before the installer runs, Lockwell locks itself, so no
  key or decrypted item is in memory while it updates.
* `latest.json` itself is not signed (it is served over https by GitHub). The signature check stops
  a tampered installer, but someone who could change `latest.json` could offer an *older* signed
  release. Tauri's `requireSignedVersion` option closes that gap and should be turned on once every
  release carries a signed version.

## 12. Passkeys

* **How requests reach Lockwell.** `webauthn.js` runs in the page (top frame only) and wraps
  `navigator.credentials.create()` and `.get()` for public-key requests. It passes them to the
  extension's content script, which shows its own prompt in its closed shadow root and acts only on
  trusted clicks. *Use another device*, a Lockwell that isn't running, unlocked or paired, or any
  failure, hands the request to the browser's own `create()`/`get()` unchanged. The private key is
  never in the page or the extension.
* **The site's identity** comes from the browser (the tab's URL), never from the page. The page
  must be https (or http on `localhost`), and the requested relying-party id must be the page's
  host or a registrable domain above it, never a public suffix (`github.io` is refused for
  `a.github.io`). A passkey is only listed or used for pages whose relying-party id equals its own.
* **Keys.** ES256 (P-256) only: a page that doesn't accept ES256 gets `NotSupportedError`. Keys
  come from the OS random generator, are stored as PKCS#8 inside the encrypted item, and are hidden
  from debug output. Credential ids are 16 random bytes. `excludeCredentials` is honoured
  (`InvalidStateError`).
* **What the website gets** is what a hardware authenticator returns: client data with the
  browser-reported origin, authenticator data with the relying-party id hash, attestation "none"
  with Lockwell's AAGUID, and ECDSA signatures over authenticator data ‖ SHA-256(client data).
  Flags: user present and user verified (Lockwell is unlocked, and the person clicked), backup
  eligible and backed up (the passkey syncs with the vault). The signature counter stays 0, as
  with other synced passkeys. Checked against the py_webauthn server library and end to end in
  Chrome (`crates/core/examples/passkey_sim.rs`).
* **Where they live.** A passkey is added to the login for its site and account, or to a new login.
  Editing the login keeps it; duplicating doesn't copy it. Removing one in Lockwell doesn't remove
  the public key the website holds; the item view says so. CXF export includes passkeys (their
  counter is 0, so they can move); CXF import accepts P-256 passkeys only.


## 13. The Microsoft Store version

The Store version is the same program, packaged as MSIX and signed by Microsoft. A packaged app's
writes to `%APPDATA%`, `%LOCALAPPDATA%` and `HKEY_CURRENT_USER` go to a private copy that Windows
deletes on uninstall and that browsers can't see, so when Lockwell detects it is packaged
(`GetCurrentPackageFullName`, `desktop/src/packaged.rs`):

* its data folder is `%USERPROFILE%\.lockwell`, which isn't redirected and survives uninstalling.
  The first time, an existing `%APPDATA%\Lockwell` is copied there (never over an existing vault);
* the browser manifest and the extension folder are written under the same folder;
* the browser registry keys are written by Windows' `reg.exe`, started from a `cmd.exe` created
  with the "descendants outside the desktop app runtime" policy, so they land in the real registry.
  The manifest path passed to it is refused if it contains quotes, `%` or line breaks;
* the browser manifest names the host's app execution alias,
  `%LOCALAPPDATA%\Microsoft\WindowsApps\lockwell-host.exe`, not the host itself: Windows doesn't let
  other programs start files inside `C:\Program Files\WindowsApps` directly. The alias is declared
  on the app's own entry in the package (a hidden second entry needs a Store waiver). The process it starts is
  still the packaged `lockwell-host.exe`, so the named-pipe checks on both sides (section 8) are
  unchanged. If the host has to start Lockwell and can't run `lockwell.exe` directly, it asks the
  shell to open the app (`shell:AppsFolder\…!Lockwell`);
* Lockwell's own updater is off: the Store updates the app. Lockwell rewrites the browser manifest
  at start, so it always names the host Lockwell has now.

The package asks only for `internetClient` and `runFullTrust` (a desktop app).

## 14. Android

Lockwell for Android (`mobile/`) uses the same core (`crates/core`): the same file format, key
derivation and encryption, so the phone opens the vault made on the computer and the other way round.

**Files.** Everything lives in the app's private folder (`<files>/lockwell`), which other apps can't
read: the vault, the copy last exchanged with OneDrive (`synced.lockwell`, encrypted), the last 3
versions, `revisions.json`, and settings. The app opts out of Android's cloud backup and
device-to-device transfer (`allowBackup="false"`, `data_extraction_rules.xml`).

**Unlocking.** With the master password, as on the computer. Fingerprint unlock uses
`Vault::wrap_key_for_unlock` with a random 256-bit key; that key is encrypted (AES-256-GCM) with an
Android Keystore key created with `setUserAuthenticationRequired(true)`, per-use strong biometrics
(`AUTH_BIOMETRIC_STRONG`) and `setInvalidatedByBiometricEnrollment(true)`, so it can only be used
right after a strong fingerprint check and stops working when a new fingerprint is added. It is
released only through `BiometricPrompt` with a `CryptoObject`. A master-password change on another
device makes it fail; Lockwell then forgets it.

**Locking.** Lockwell locks when it has been in the background longer than the time chosen in
Settings (5 minutes by default, or right away). Screens are `FLAG_SECURE` (no screenshots, screen
recording or app-switcher previews), and Lockwell's own fields are hidden from other autofill
services.

**Clipboard.** Copies are marked sensitive (`EXTRA_IS_SENSITIVE`: no clipboard preview) and
cleared after 30 seconds.

**OneDrive.** Sign-in is OAuth 2.0 authorization code with PKCE (S256) in the phone's browser, with
a `state` check, to Lockwell's public-client registration in Microsoft Entra (no client secret
exists). The scopes are `Files.ReadWrite` and `offline_access`. The refresh token is stored sealed
with the vault key (`seal_side_data`), so it is unreadable while Lockwell is locked; access tokens
live only in memory. HTTPS uses rustls with Mozilla's root certificates.

A sync downloads OneDrive's copy (after checking its version tag before and after, so the bytes
belong to the version merged), merges it item by item against `synced.lockwell` (a three-way
merge, the same as on the computer), and uploads with `If-Match`, so a save from the computer in
between is merged again rather than overwritten. Only exchanges with OneDrive raise the rollback
floor (section 7): an older copy put back in OneDrive is merged as a conflict copy and nothing newer
is lost. When the master password was changed on another device, OneDrive's copy can't be opened
with the old key; Lockwell asks for the new password, keeps anything only the phone has, and
continues with the new key.

**Autofill.** `LockwellAutofillService` only looks at which fields are on screen (Android's
`AssistStructure`); it offers "Fill with Lockwell" and opens the vault in a separate screen after
the person taps it (fingerprint or master password). Websites in browsers are matched by their
domain like the browser extension does; apps are matched by an `androidapp://<package>` address on
the login, added when the person picks a login for an app once. When a domain imitates a site the
person has a login for (section 8's look-alike check), Lockwell shows a warning and suggests
nothing. Saving a typed login goes through the same screen; the typed password is kept in the
app's memory only (not in the intent Android holds) until it is saved.

**Passkeys and Credential Manager (Android 14+).** When turned on in Android's "Passwords,
passkeys & accounts", `LockwellCredentialService` answers apps and browsers that ask Android's
Credential Manager for a passkey or a password. While Lockwell is locked it offers only an entry that
unlocks. Who is asking decides which passkeys fit. A browser on Google's list of browsers allowed to
speak for websites gives the page's origin, which is checked like the extension's (the website id
must be the page's host or a domain above it). The list is fetched from
`www.gstatic.com/gpm-passkeys-privileged-apps/apps.json` and kept for a week. Any other app must be
named, with its signing certificate's SHA-256, in the website's Digital Asset Links file
(`https://<rp id>/.well-known/assetlinks.json`, no redirects); its client data then carries
`android:apk-key-hash:<…>`. Passkeys are made and used by the same Rust code as on the computer
(`crates/core/src/passkey.rs`); a browser that makes its own client data passes its hash, which is
what gets signed. Passwords are offered to apps only (browsers fill websites through autofill), for
logins matched to the app as autofill does. As on the computer, being unlocked counts as user
verification.

**Ask again.** An item marked "ask again" needs the fingerprint or the master password before its
secrets are shown, copied or filled, even while the vault is open (unlocking counts for a minute).
Autofill suggests it with a lock and asks first; the confirmation is checked in Rust (the fingerprint
key must open the vault file, like unlocking does).

**Updates.** The APK on GitHub is signed with Lockwell's release key (always the same, or Android
refuses the update). Android itself checks that signature before installing an update. With
"Check for updates automatically" on (the default), the app asks GitHub's API for the latest release
of MrBlizo/lockwell once a day while it is open. When that release has a newer Android app, the app
offers it; tapping Update downloads the APK from the release over https (GitHub's file host), checks
its SHA-256 against `SHA256SUMS-android.txt` from the same release, and opens Android's installer,
which asks the person. Installing needs Android's "install unknown apps" permission for Lockwell,
which the person grants in Android's settings the first time.
