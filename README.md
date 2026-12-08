<p align="center">
  <img src="assets/brand/lockwell-icon-1024.png" width="128" alt="Lockwell logo" />
</p>

<h1 align="center">Lockwell</h1>
<p align="center"><b>Your secrets, kept well.</b><br/>An offline password manager for Windows, with a browser extension.</p>

<p align="center">
  <img src="docs/screenshots/vault-dark.png" width="820" alt="Lockwell, dark theme" />
</p>

## What it does

- **Vaults and items** — logins, secure notes, credit cards, identities and API credentials, in as many vaults as you like (Personal, Work…), with tags, favourites and fast fuzzy search.
- **Browser extension** — fills and saves logins in Chrome, Edge, Brave and Opera GX through a private connection to the app. It offers to save a login after you sign in or sign up, and to update it when the password changed. On sign-up pages it suggests a strong password; on checkout and address forms it fills your credit cards and identities.
- **Windows Hello** — unlock with your face, fingerprint or PIN.
- **Trash and password history** — deleted items can be restored for 30 days; each item keeps its last 10 passwords.
- **Move and copy between vaults.**
- **One-time codes (TOTP)** built in, with a countdown ring, and filled by the extension too.
- **Password generator** — random passwords (up to 128 characters, with minimum digits and symbols, your own symbol set and excluded characters), passphrases (EFF word list) or PINs.
- **Sync through OneDrive** — keep the vault in any synced folder (OneDrive, Dropbox…). Changes made on different PCs are merged item by item; OneDrive only ever sees the encrypted file.
- **File attachments** — up to 25 MB per file, encrypted with the vault key.
- **Quick Access** — press **Ctrl+Shift+Space** anywhere to find an item and copy its username, password or one-time code.
- **Health** — weak, reused and old passwords, checked on your PC; plus an opt-in **breach check** against Have I Been Pwned that never sends your passwords.
- **Import** from 1Password, Bitwarden, Chrome and Firefox CSV exports; encrypted backup and restore.
- **Website icons** — each login shows its site's own icon, fetched from that site (not a third-party icon service) and kept encrypted with your vault. Can be turned off.
- **Updates from GitHub** — Lockwell checks for a new release when it starts and installs it when you click **Install and restart**. Updates are signed, and Lockwell refuses one whose signature doesn't match.
- **Light and dark themes**, following Windows or set by you.

| | |
|---|---|
| <img src="docs/screenshots/vault-light.png" alt="Light theme with attachments and password history" /> | <img src="docs/screenshots/health.png" alt="Health and breach check" /> |
| <img src="docs/screenshots/extension-fill.png" alt="Filling a login in the browser" /> | <img src="docs/screenshots/pairing.png" alt="Approving a browser" /> |
| <img src="docs/screenshots/extension-signup.png" alt="A suggested password on a sign-up page" /> | <img src="docs/screenshots/extension-card.png" alt="Filling a credit card at checkout" /> |
| <img src="docs/screenshots/quick-access.png" alt="Quick Access" /> | <img src="docs/screenshots/sync.png" alt="Vault location and OneDrive sync" /> |
| <img src="docs/screenshots/generator.png" alt="Password generator" /> | |

*Screenshots use made-up sample data.*

## Security in short

- Your vault is one encrypted file on your PC (`%APPDATA%\Lockwell`, or a folder you choose such as OneDrive). No account, no Lockwell server, no telemetry. Lockwell goes online only to check GitHub for updates, to ask websites for their icons, and for the breach check when you run it.
- Master password → **Argon2id** (256 MiB, 3 passes) → wraps a random 256-bit vault key → every item is encrypted with **XChaCha20-Poly1305**, and the file is authenticated so any change is detected.
- Changing the master password replaces the vault key, re-encrypts everything and removes old backups.
- After 3 wrong master passwords, each further try waits longer (up to 5 minutes).
- The window never holds keys; copying happens in Rust and the clipboard is cleared after 30 seconds. Lockwell's windows are hidden from screenshots and screen sharing.
- The extension only gets logins for the site you're on, only after you've approved that browser with a 6-digit code, and nothing while Lockwell is locked.

Full details: [docs/SECURITY.md](docs/SECURITY.md). Lockwell has **not** been independently audited.

## Install

### The app

Download the `.msi` installer and the extension zip from the [latest release](https://github.com/MrBlizo/lockwell/releases/latest), or build it yourself (below). Install the MSI and open Lockwell. The installer isn't code-signed yet, so Windows SmartScreen may ask you to confirm (**More info → Run anyway**).

### The browser extension

1. In Lockwell, open **Settings → Browser extension** and click **Connect browsers**.
2. Unzip `Lockwell-extension_<version>.zip` from the release (or use the `extension` folder of this repository).
3. Open your browser's extensions page — `chrome://extensions`, `edge://extensions`, `brave://extensions` or `opera://extensions` — turn on **Developer mode**, click **Load unpacked** and choose the folder.
4. Click the Lockwell button in the toolbar → **Connect to Lockwell**, check that Lockwell shows the same code, and click **Allow**.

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
| `crates/core` | Vault format and cryptography, generator, TOTP, health, import, website matching, breach-check hashing, and the browser-bridge protocol. No window or OS code. |
| `crates/winpipe` | The per-user named pipe between the browser host and the app (Windows). |
| `desktop` | The Tauri app: Rust commands (`src/`) and the Svelte interface (`ui/`). |
| `host` | `lockwell-host.exe`, which browsers start to talk to Lockwell. |
| `extension` | The Chromium (Manifest V3) extension. |
| `assets/brand` | The logo. |

## Status

Lockwell is a personal project. The Windows-specific parts (Windows Hello, the named pipe, registry registration) are built and tested by the GitHub Actions workflow on Windows; please report anything that doesn't work.

## License

Lockwell is open source under the [MIT License](LICENSE). Contributions are welcome — please open an issue first for anything security-related.

© 2026 MrBlizo
