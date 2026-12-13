# Lockwell privacy policy

*Last updated: December 2026.*

Lockwell is a password manager that keeps your data on your own computer and phone. It is made by Ibrahim Oulkhir as an open-source project (https://github.com/MrBlizo/lockwell).

## What Lockwell collects

Nothing. Lockwell has no account, no server and no analytics, telemetry or crash reporting. The developer can't see your vault, your passwords, or which websites you use.

## Where your data is

- Your vault (passwords, passkeys, notes, cards, identities, attached files) is one file encrypted on your computer with your master password (Argon2id and XChaCha20-Poly1305).
- If you choose a folder synced by OneDrive or another service, that service stores the encrypted file. It can't read it. That service's own privacy policy applies to the file.
- Settings, backups and the browser connection files stay on your computer.

## When Lockwell goes online

Each of these can be turned off in Settings:

- **Update checks** (not in the Microsoft Store version, which the Store updates): Lockwell downloads a small file from GitHub when it starts and once a day. GitHub counts these downloads; the developer only sees the total number per day. GitHub's privacy policy applies to the request.
- **Website icons**: Lockwell asks each saved login's own website for its icon. The website sees a request from your computer, as when you visit it.
- **Breach check**, only when you turn it on in Settings (then when you run it on the Health page, and when Watchtower checks after you unlock and once a day): Lockwell sends the first 5 characters of a SHA-1 hash of each password to Have I Been Pwned. Your passwords never leave your computer, and the service can't tell which password was checked.

## Lockwell for Android

- The vault is encrypted in the app's private storage on your phone. Lockwell keeps it out of Android's cloud backup.
- **OneDrive**, only if you sign in: you sign in with Microsoft in your browser, and Lockwell gets permission to read and write your OneDrive files so it can download and upload the encrypted vault file you choose. It reads nothing else. Lockwell keeps the sign-in encrypted with your vault. Microsoft's privacy policy applies to OneDrive.
- **Autofill**, only if you choose Lockwell as the phone's autofill service: Android shows Lockwell which login fields an app or web page has, the app's name and the website's address, so Lockwell can offer matching logins. When you save a login, the username and password you typed go into your vault. Nothing goes to the developer or any other server.
- Fingerprint unlock uses Android's own fingerprint check; Lockwell never receives your fingerprint.
- **Passkeys**, only if you turn Lockwell on in Android's "Passwords, passkeys & accounts": to check which browsers may ask for a website's passkeys, Lockwell downloads Google's public list of those browsers about once a week; and when an app asks for a passkey, Lockwell asks that website for its public list of apps allowed to use its passkeys (`/.well-known/assetlinks.json`). Neither request contains anything from your vault.
- **Updates**, unless you turn the check off in Settings: once a day the app asks GitHub for Lockwell's latest release, and downloads the new app from GitHub when you tap Update. GitHub sees your phone's IP address, as with any download. GitHub's privacy statement applies.

## The browser extension

The Lockwell browser extension talks only to Lockwell on the same computer, through the browser's native messaging. It sends Lockwell the address of the page you're on (to find matching logins, passkeys and look-alike sites) and, when you sign in or sign up, the username and password you entered (to offer to save them), and gets back only what's needed to fill the page. Nothing goes to the developer or any other server.

## Children

Lockwell isn't directed at children and collects no data from anyone.

## Contact

Questions: open an issue at https://github.com/MrBlizo/lockwell/issues.
