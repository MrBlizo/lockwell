<p align="center">
  <img src="assets/brand/lockwell-icon-1024.png" width="128" alt="Lockwell logo" />
</p>

<h1 align="center">Lockwell</h1>
<p align="center"><b>Your secrets, kept well.</b><br/>An offline password manager for Windows and Android, with a browser extension.</p>

<p align="center">
  <a href="https://apps.microsoft.com/detail/9P2V4Q58TJB1">Microsoft Store</a> ·
  <a href="https://github.com/MrBlizo/lockwell/releases/latest">Download for Windows and Android</a> ·
  <a href="docs/SECURITY.md">Security design</a>
</p>

<p align="center">
  <img src="docs/screenshots/app-dark.png" width="820" alt="Lockwell, dark theme" />
</p>

## What it does

- **Vaults and items** — logins, secure notes, credit cards, identities and API credentials, in as many vaults as you like (Personal, Work…), with tags, favourites and fast fuzzy search.
- **Browser extension** for Chrome, Edge, Brave, Opera and Vivaldi — fills and saves logins through a private connection to the app. It offers to save a login after you sign in or sign up, and to update it when the password changed. On sign-up pages it suggests a strong password; on checkout and address forms it fills your credit cards and identities. Settings → Browser extension has an **Add to** button for each browser on your PC.
- **Passkeys** — save and use passkeys on websites. They're kept in your vault, so they sync with it and work on every PC where you use Lockwell; *Use another device* hands the request to your browser as usual.
- **Phishing warnings** — a warning when a page's address imitates a site you have a login for (`paypa1.com`, `paypal-login.com`, look-alike letters), and when you type a saved password on a site it doesn't belong to.
- **Emergency Kit** — a page to print or save as PDF with where your vault is and how to open it on a new PC.
- **Windows Hello** — unlock with your face, fingerprint or PIN.
- **Ask again** — mark sensitive items so showing, copying or filling them needs Windows Hello (or your fingerprint on Android) even while Lockwell is unlocked.
- **Unlock from the login page** — when Lockwell is locked, the extension's menu on a login field offers **Unlock Lockwell**, then your logins.
- **Start with Windows** — Lockwell can start locked in the tray, and keeps running there when you close the window, so the extension is always ready.
- **First-time setup** — after you create a vault, a short guide turns on Windows Hello, adds the browser extension, imports your passwords and saves your Emergency Kit.
- **Trash and password history** — deleted items can be restored for 30 days; each item keeps its last 10 passwords.
- **Move and copy between vaults.**
- **One-time codes (TOTP)** built in, with a countdown ring, and filled by the extension too.
- **Password generator** — random passwords (up to 128 characters, with minimum digits and symbols, your own symbol set and excluded characters), passphrases (EFF word list) or PINs.
- **Sync through OneDrive** — keep the vault in any synced folder (OneDrive, Dropbox…). Changes made on different PCs are merged item by item; OneDrive only ever sees the encrypted file. If an older copy of the vault is ever put back in the folder, Lockwell notices and keeps the newer data. On a new PC, choose **I already have a vault**.
- **File attachments** — up to 25 MB per file, encrypted with the vault key.
- **Quick Access** — press **Ctrl+Shift+Space** anywhere to find an item and copy its username, password or one-time code.
- **Health** — weak, reused, old and duplicate passwords, checked on your PC, with one-click **duplicate cleanup**; plus an opt-in **breach check** against Have I Been Pwned that never sends your passwords. **Watchtower** notifies you when new problems turn up.
- **Import** from 1Password, Bitwarden, Chrome and Firefox CSV exports, KeePass databases (`.kdbx`, with attachments and password history) and Credential Exchange (CXF) files; **export** in the CXF standard to move to another password manager; encrypted backup and restore.
- **Website icons** — each login shows its site's own icon, fetched from that site (not a third-party icon service) and kept encrypted with your vault. Can be turned off.
- **Updates from GitHub** — Lockwell checks for a new release when it starts (and once a day while it stays open) and installs it when you click **Install and restart**. Updates are signed, and Lockwell refuses one whose signature doesn't match.
- **Light and dark themes**, following Windows or set by you.

| | |
|---|---|
| <img src="docs/screenshots/extension-unlock.png" alt="Unlocking Lockwell from a login field" /> | <img src="docs/screenshots/extension-menu.png" alt="Picking a login in the field menu" /> |
| <img src="docs/screenshots/ask-again.png" alt="An item that asks again before showing its secrets" /> | <img src="docs/screenshots/duplicates.png" alt="Duplicate cleanup in Health" /> |
| <img src="docs/screenshots/first-time-setup.png" alt="First-time setup" /> | <img src="docs/screenshots/start-with-windows.png" alt="Start with Windows and the tray" /> |
| <img src="docs/screenshots/app-light.png" alt="Light theme" /> | <img src="docs/screenshots/watchtower.png" alt="A Watchtower alert" /> |
| <img src="docs/screenshots/extension-fill.png" alt="Filling a login in the browser" /> | <img src="docs/screenshots/pairing.png" alt="Approving a browser" /> |
| <img src="docs/screenshots/extension-signup.png" alt="A suggested password on a sign-up page" /> | <img src="docs/screenshots/extension-card.png" alt="Filling a credit card at checkout" /> |
| <img src="docs/screenshots/quick-access.png" alt="Quick Access" /> | <img src="docs/screenshots/sync.png" alt="Vault location and OneDrive sync" /> |
| <img src="docs/screenshots/extension-passkey.png" alt="Saving a passkey in Lockwell" /> | <img src="docs/screenshots/extension-phishing.png" alt="A phishing warning" /> |
| <img src="docs/screenshots/emergency-kit.png" alt="Emergency Kit" /> | <img src="docs/screenshots/add-to-browser.png" alt="Add Lockwell to a browser" /> |
| <img src="docs/screenshots/generator-dark.png" alt="Password generator" /> | |

*Screenshots use made-up sample data.*

## Security in short

- Your vault is one encrypted file on your PC (`%APPDATA%\Lockwell`, or a folder you choose such as OneDrive). No account, no Lockwell server, no telemetry. Lockwell goes online only to check GitHub for updates, to ask websites for their icons, and for the breach check when you turn it on. The only usage figure is GitHub's own download count of the update file, recorded daily on the [stats branch](https://github.com/MrBlizo/lockwell/tree/stats).
- Master password → **Argon2id** (256 MiB, 3 passes) → wraps a random 256-bit vault key → every item is encrypted with **XChaCha20-Poly1305**, and the file is authenticated so any change is detected.
- Changing the master password replaces the vault key, re-encrypts everything and removes old backups.
- After 3 wrong master passwords, each further try waits longer (up to 5 minutes).
- Passkeys are ES256 keys made and kept inside the encrypted vault; a website can only use its own.
- Each PC remembers the newest version of the vault it has seen, so an older copy put back in a sync folder can't quietly undo changes.
- The window never holds keys; copying happens in Rust and the clipboard is cleared after 30 seconds. Lockwell's windows are hidden from screenshots and screen sharing.
- The extension only gets logins for the site you're on, only after you've approved that browser with a 6-digit code, and nothing while Lockwell is locked.
- Open source doesn't weaken any of this: the security rests on your master password, not on hidden code. No keys, tokens or signing files are in this repository, and every change is checked automatically for leaked secrets, vulnerable dependencies and readable data in the files Lockwell writes.

Full details: [docs/SECURITY.md](docs/SECURITY.md). Lockwell has **not** been independently audited.

## Install

### The app

Get it from the [Microsoft Store](https://apps.microsoft.com/detail/9P2V4Q58TJB1) (updates through the Store), or download the `.msi` installer and the extension zip from the [latest release](https://github.com/MrBlizo/lockwell/releases/latest), or build it yourself (below). Install the MSI and open Lockwell. The installer isn't code-signed yet, so Windows SmartScreen may ask you to confirm (**More info → Run anyway**).

### Android

Download `Lockwell_<version>_android.apk` from the [latest release](https://github.com/MrBlizo/lockwell/releases/latest) and open it on your phone (Android 9 or later; allow installing from your browser when asked). Then:

- **Use the vault from your computer**: tap **I have a vault in OneDrive**, sign in with Microsoft, and choose the vault file (on the computer, keep the vault in your OneDrive folder: Settings → Vault location). Changes on either side are merged item by item.
- **Setup**: a short guide makes Lockwell the phone's autofill service with one tap, turns it on for Chrome and for passkeys, and sets up fingerprint unlock. Your logins then appear above login forms; Lockwell also offers to save logins you type.
- **Passkeys** (Android 14+): apps and websites that sign in with passkeys can use Lockwell's, including the ones made on your computer.
- **Updates**: Lockwell checks GitHub once a day and offers new versions; Android asks you before installing.

### The browser extension

In Lockwell, open **Settings → Browser extension** and click **Add to** your browser (Chrome, Edge, Brave, Opera or Vivaldi). Lockwell opens the browser's extensions page and its extension folder: turn on **Developer mode**, click **Load unpacked** and choose that folder. Loaded from there, the extension updates itself with Lockwell.

Then click the Lockwell button in the toolbar → **Connect to Lockwell**, check that Lockwell shows the same code, and click **Allow**. (The release also has the extension as `Lockwell-extension_<version>.zip`.)

Then click the Lockwell button inside any login field, or press **Ctrl+Shift+L**, to fill.

## Build from source

Needs Windows 10/11, [Rust](https://rustup.rs) (stable, MSVC) and Node.js 20+.

```powershell
git clone https://github.com/MrBlizo/lockwell
cd lockwell
powershell -ExecutionPolicy Bypass -File scripts\build.ps1
```

The installer ends up in `target\release\bundle\msi\`. Run the tests with `cargo test --workspace`.

To try it without touching a real vault, set `LOCKWELL_DATA_DIR` to an empty test folder, or start `lockwell.exe --screenshot out.png` to open built-in sample data that is never saved.

## Project layout

| Folder | What's in it |
|---|---|
| `crates/core` | Vault format and cryptography, generator, TOTP, health, import (CSV, KeePass, CXF), website matching, look-alike site detection, passkeys (WebAuthn), breach-check hashing, and the browser-bridge protocol. No window or OS code. |
| `crates/winpipe` | The per-user named pipe between the browser host and the app (Windows). |
| `desktop` | The Tauri app: Rust commands (`src/`) and the Svelte interface (`ui/`). |
| `host` | `lockwell-host.exe`, which browsers start to talk to Lockwell. |
| `mobile` | Lockwell for Android: Rust (`src/`: vault, OneDrive sync, autofill matching), the Svelte interface (`ui/`) and the Android project (`gen/android`: fingerprint, clipboard and the autofill service in Kotlin). |
| `extension` | The browser extension (Manifest V3; `scripts/pack-extension.mjs` builds its zip). |
| `assets/brand` | The logo. |

## Status

Lockwell is a personal project. The Windows-specific parts (Windows Hello, the named pipe, registry registration) are built and tested by the GitHub Actions workflow on Windows; please report anything that doesn't work.

## License

Lockwell is open source under the [MIT License](LICENSE). Contributions are welcome. To report a security problem, please use [private vulnerability reporting](.github/SECURITY.md) instead of a public issue.

© 2026 MrBlizo
