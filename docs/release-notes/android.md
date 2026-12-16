**Lockwell for Android.** The same encrypted vault as Lockwell on your computer, on your phone: no account and no Lockwell server.

### New in 1.5.1

- **Security update**: stronger passkey protection, and tests proving nothing you store can be read from the files Lockwell keeps on your phone.

### New in 1.5

- **Setup in one tap.** The first time you open Lockwell, a short guide makes it the phone's autofill service (Android asks you to confirm), turns it on for Chrome and for passkeys, and sets up fingerprint unlock.
- **Passkeys** (Android 14+): turn Lockwell on in Android's *Passwords, passkeys & accounts* and apps and websites can sign in with the passkeys in your vault, including the ones made on your computer, and save new ones. Apps that ask Android for a saved password get yours too.
- **Ask again**: mark sensitive items so showing, copying or filling them needs your fingerprint or master password, even while Lockwell is unlocked.
- **Updates**: Lockwell checks GitHub once a day and offers new versions. It checks the download against the published checksum, and Android asks you before installing.

### What it does

- **Your vault from OneDrive.** Sign in with Microsoft, choose the vault file your computer uses, and both stay in step: changes made on either side are merged item by item, and nothing is lost if both change at once. OneDrive only ever gets the encrypted file.
- **Autofill in apps and browsers.** Your matching logins appear right above the login form: one tap fills. When Lockwell is locked, tap **Fill with Lockwell** and unlock; a single matching login fills by itself. Apps from the Play Store are matched to your website logins by name (the Instagram app → instagram.com). Lockwell also offers to save logins you type.
- **Phishing warnings.** On a site whose address imitates one you have a login for (`paypa1.com`), Lockwell warns you and suggests nothing.
- **Fingerprint unlock**, with a key kept in the phone's secure hardware.
- Browse, search, copy, add and edit logins, cards, notes and identities; one-time codes; the password generator; the trash.
- Copied passwords are hidden from clipboard previews and cleared after 30 seconds. No screenshots of Lockwell's screens.

### Download

- **`Lockwell_{VERSION}_android.apk`**: for Android 9 or later. Open it on your phone and allow installing from your browser when asked. Lockwell 1.5 and later update themselves from here.
- **`SHA256SUMS-android.txt`**: its checksum.

New versions are signed with the same key, so they install over the old one. Lockwell has not been independently audited.
