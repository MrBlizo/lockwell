//! Leak tests: everything Lockwell writes to disk must hide what the person
//! stored. Every kind of data gets a unique marker; then every byte of each
//! file format is searched for the marker, written as UTF-8, UTF-16, base64,
//! base64url and hex, in any letter case. Only made-up test data is used.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use lockwell_core::vault::{template, Attachment, Field, FieldKind, HistoryEntry, Item, ItemKind, KdfParams, Passkey, Vault};

const PW: &[u8] = b"leak test master password (test only)";

/// Each marker is long and unique, so a hit can't be a coincidence.
const MARKERS: &[(&str, &str)] = &[
    ("title", "MarkerTitle7Qz3uXw"),
    ("username", "marker.user.5Kp9@example.invalid"),
    ("password", "MarkerPassword!8Rt2vLq"),
    ("website", "https://marker-site-3nB7.example.invalid/login"),
    ("notes", "MarkerNotes Fh62Zc secret note"),
    ("totp", "JBSWY3DPEHPK3PXPMARKER"),
    ("card number", "4111111111119876"),
    ("custom field", "MarkerCustom9Wn4"),
    ("tag", "MarkerTag2Jd8"),
    ("old password", "MarkerOldPassword4Vb1"),
    ("passkey key", "MarkerPasskeyKey6Hm0"),
    ("passkey user", "marker.passkey.user.1Xy"),
    ("attachment name", "MarkerFileName3Tq.pdf"),
    ("vault name", "MarkerVaultName8Pc"),
];

fn m(name: &str) -> &'static str {
    MARKERS.iter().find(|(n, _)| *n == name).map(|(_, v)| *v).unwrap()
}

/// The marker in the encodings a careless format could use.
fn encodings(marker: &str) -> Vec<(String, Vec<u8>)> {
    let utf16: Vec<u8> = marker.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let mut out = vec![
        ("utf-8".to_string(), marker.as_bytes().to_vec()),
        ("utf-16".to_string(), utf16),
        ("hex".to_string(), marker.bytes().map(|b| format!("{b:02x}")).collect::<String>().into_bytes()),
    ];
    // Base64 of a string shifts with its position, so look for every alignment.
    for shift in 0..3 {
        let padded = [&b"xx"[..shift], marker.as_bytes()].concat();
        for (name, enc) in [("base64", STANDARD.encode(&padded)), ("base64url", URL_SAFE_NO_PAD.encode(&padded))] {
            // Skip the characters that depend on the prefix and the end.
            let core = &enc[4..enc.len().saturating_sub(4)];
            if core.len() >= 12 {
                out.push((format!("{name}+{shift}"), core.as_bytes().to_vec()));
            }
        }
    }
    out
}

fn assert_hidden(what: &str, bytes: &[u8]) {
    let lower: Vec<u8> = bytes.to_ascii_lowercase();
    for (name, marker) in MARKERS {
        for (enc, needle) in encodings(marker) {
            let needle_lower = needle.to_ascii_lowercase();
            let found = lower.windows(needle_lower.len()).any(|w| w == needle_lower.as_slice());
            assert!(!found, "{what} reveals the {name} ({enc})");
        }
    }
}

/// A vault holding every kind of data, each with its marker.
fn full_vault() -> Vault {
    let mut v = Vault::create(PW, KdfParams::MIN, &[m("vault name")]).unwrap();
    let vid = v.vaults[0].id.clone();
    let mut login = Item::default();
    login.vault_id = vid.clone();
    login.kind = ItemKind::Login;
    login.title = m("title").into();
    login.fields = template(ItemKind::Login);
    for f in login.fields.iter_mut() {
        match f.key.as_str() {
            "username" => f.value = m("username").into(),
            "password" => f.value = m("password").into(),
            "url" => f.value = m("website").into(),
            _ => {}
        }
    }
    login.fields.push(Field::new("", "One-time password", FieldKind::Totp, m("totp")));
    login.fields.push(Field::new("", "PIN", FieldKind::Concealed, m("custom field")));
    login.notes = m("notes").into();
    login.tags = vec![m("tag").into()];
    login.history.push(HistoryEntry { value: m("old password").into(), replaced: 1 });
    let mut pk = Passkey::default();
    pk.rp_id = "marker.example.invalid".into();
    pk.credential_id = "Y3JlZA".into();
    pk.private_key = m("passkey key").into();
    pk.user_name = m("passkey user").into();
    login.passkeys.push(pk);
    login.attachments.push(Attachment { id: "att1".into(), name: m("attachment name").into(), size: 3, added: 1 });
    v.add_item(login);

    let mut card = Item::default();
    card.vault_id = vid;
    card.kind = ItemKind::CreditCard;
    card.title = "Card".into();
    card.fields = template(ItemKind::CreditCard);
    if let Some(f) = card.fields.iter_mut().find(|f| f.key == "number") {
        f.value = m("card number").into();
    }
    v.add_item(card);
    v
}

#[test]
fn the_vault_file_reveals_nothing() {
    let mut v = full_vault();
    let bytes = v.to_bytes().unwrap();
    assert_hidden("the vault file", &bytes);
    // Saved again (new nonces): still nothing, and it opens with the password only.
    let again = v.to_bytes().unwrap();
    assert_hidden("the vault file saved again", &again);
    assert!(Vault::open(&again, b"wrong password").is_err());
    let opened = Vault::open(&again, PW).unwrap();
    assert_eq!(opened.active_items().count(), 2);
}

#[test]
fn a_backup_reveals_nothing() {
    let v = full_vault();
    let backup = v.export_backup(b"backup password (test only)", KdfParams::MIN).unwrap();
    assert_hidden("a backup", &backup);
}

#[test]
fn side_files_and_attachments_reveal_nothing() {
    let v = full_vault();
    let secret = format!("{} {} {}", m("password"), m("notes"), m("title"));
    let side = v.seal_side_data("watchtower", secret.as_bytes()).unwrap();
    assert_hidden("an encrypted side file", &side);
    let att = v.seal_attachment("item", "att1", secret.as_bytes()).unwrap();
    assert_hidden("an encrypted attachment", &att);
    let wrapped = v.wrap_key_for_unlock(&[7u8; 32]).unwrap();
    assert_hidden("the Windows Hello / fingerprint key", wrapped.as_bytes());
}

#[test]
fn the_markers_are_found_when_present() {
    // The search itself works: a file that does hold a marker is caught.
    for enc in ["utf-8", "base64"] {
        let mut bytes = b"header ".to_vec();
        if enc == "utf-8" {
            bytes.extend_from_slice(m("password").as_bytes());
        } else {
            bytes.extend_from_slice(STANDARD.encode(format!("x{}", m("notes"))).as_bytes());
        }
        let caught = std::panic::catch_unwind(|| assert_hidden("test", &bytes)).is_err();
        assert!(caught, "the search missed a marker in {enc}");
    }
}
