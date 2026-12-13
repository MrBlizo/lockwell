//! Vault core tests. Only made-up test data is used here.

use super::*;

const PW: &[u8] = b"correct horse battery staple (test only)";
const FAST: KdfParams = KdfParams::MIN;

fn sample_item(vault_id: &str, title: &str, password: &str) -> Item {
    let mut fields = template(ItemKind::Login);
    for f in fields.iter_mut() {
        match f.key.as_str() {
            "username" => f.value = "test.user@example.invalid".into(),
            "password" => f.value = password.into(),
            "url" => f.value = "https://example.invalid".into(),
            _ => {}
        }
    }
    Item {
        id: String::new(),
        vault_id: vault_id.into(),
        kind: ItemKind::Login,
        title: title.into(),
        favorite: false,
        tags: vec!["test".into()],
        notes: "sample note".into(),
        fields,
        created: 0,
        updated: 0,
        password_changed: 0,
        trashed: 0,
        history: Vec::new(),
        attachments: Vec::new(),
        passkeys: Vec::new(),
        reprompt: false,
    }
}

fn sample_vault() -> Vault {
    let mut v = Vault::create(PW, FAST, &["Personal", "Work"]).unwrap();
    let personal = v.vaults[0].id.clone();
    let work = v.vaults[1].id.clone();
    v.add_item(sample_item(&personal, "Example Mail", "T3st-Only-Pa55!"));
    v.add_item(sample_item(&work, "Example Wiki", "another-test-value-42"));
    v
}

/// Byte offset of the body JSON in a file.
fn body_start(bytes: &[u8]) -> usize {
    let h = u32::from_le_bytes(bytes[6..10].try_into().unwrap()) as usize;
    10 + h + 4
}

#[test]
fn round_trip_encrypt_decrypt() {
    let mut v = sample_vault();
    let bytes = v.to_bytes().unwrap();
    // Nothing secret is visible in the file.
    let text = String::from_utf8_lossy(&bytes);
    assert!(!text.contains("T3st-Only-Pa55!"));
    assert!(!text.contains("Example Mail"));
    assert!(!text.contains("Personal"));

    let back = Vault::open(&bytes, PW).unwrap();
    assert_eq!(back.vaults.len(), 2);
    assert_eq!(back.items.len(), 2);
    let mail = back.items.iter().find(|i| i.title == "Example Mail").unwrap();
    assert_eq!(mail.field_value("password"), "T3st-Only-Pa55!");
    assert_eq!(mail.field_value("username"), "test.user@example.invalid");
    assert_eq!(mail.tags, vec!["test".to_string()]);
}

#[test]
fn every_save_uses_fresh_nonces() {
    let mut v = sample_vault();
    let a = v.to_bytes().unwrap();
    let b = v.to_bytes().unwrap();
    assert_ne!(a, b, "two saves of the same data must not produce the same ciphertext");
}

#[test]
fn wrong_password_rejected() {
    let mut v = sample_vault();
    let bytes = v.to_bytes().unwrap();
    let err = Vault::open(&bytes, b"not the password").err().unwrap();
    assert_eq!(err, VaultError::WrongPasswordOrTamperedHeader);
    assert!(err.to_string().contains("master password"));
}

#[test]
fn tampered_item_ciphertext_rejected() {
    let mut v = sample_vault();
    let bytes = v.to_bytes().unwrap();
    // Flip one character of the first item's base64 data.
    let start = body_start(&bytes);
    let body = std::str::from_utf8(&bytes[start..]).unwrap();
    let items_at = body.find("\"items\"").unwrap();
    let data_at = items_at + body[items_at..].find("\"data\":\"").unwrap() + 8 + 10;
    let mut tampered = bytes.clone();
    let i = start + data_at;
    tampered[i] = if tampered[i] == b'A' { b'B' } else { b'A' };
    match Vault::open(&tampered, PW) {
        Err(VaultError::Tampered(_)) | Err(VaultError::Corrupt(_)) => {}
        other => panic!("tampered item must fail, got {:?}", other.err()),
    }
}

#[test]
fn tampered_manifest_rejected() {
    let mut v = sample_vault();
    let bytes = v.to_bytes().unwrap();
    let start = body_start(&bytes);
    let body = std::str::from_utf8(&bytes[start..]).unwrap();
    let m = body.find("\"manifest\"").unwrap();
    let data_at = m + body[m..].find("\"data\":\"").unwrap() + 8 + 5;
    let mut tampered = bytes.clone();
    let i = start + data_at;
    tampered[i] = if tampered[i] == b'A' { b'B' } else { b'A' };
    assert!(matches!(Vault::open(&tampered, PW), Err(VaultError::Tampered(_))));
}

#[test]
fn removed_item_rejected() {
    let mut v = sample_vault();
    let bytes = v.to_bytes().unwrap();
    let start = body_start(&bytes);
    let mut body: serde_json::Value = serde_json::from_slice(&bytes[start..]).unwrap();
    body["items"].as_array_mut().unwrap().pop();
    let new_body = serde_json::to_vec(&body).unwrap();
    let mut file = bytes[..start - 4].to_vec();
    file.extend_from_slice(&(new_body.len() as u32).to_le_bytes());
    file.extend_from_slice(&new_body);
    assert!(matches!(Vault::open(&file, PW), Err(VaultError::Tampered(_))));
}

#[test]
fn tampered_header_rejected() {
    let mut v = sample_vault();
    let bytes = v.to_bytes().unwrap();
    let header = std::str::from_utf8(&bytes[10..body_start(&bytes) - 4]).unwrap().to_string();

    // 1. Change the creation time (a field not used for key derivation): the
    //    header is authenticated, so unlocking must fail.
    let created = format!("\"created\":{}", v.header.created);
    assert!(header.contains(&created));
    let changed = header.replacen(&created, &format!("\"created\":{}", v.header.created + 1), 1);
    let mut file = bytes.clone();
    file.splice(10..10 + header.len(), changed.bytes());
    assert_eq!(Vault::open(&file, PW).err(), Some(VaultError::WrongPasswordOrTamperedHeader));

    // 2. Lower the iteration count (a downgrade attempt): must fail too.
    let iters = format!("\"iterations\":{}", FAST.iterations);
    let changed = header.replacen(&iters, "\"iterations\":2", 1);
    let mut file = bytes.clone();
    file.splice(10..10 + header.len(), changed.bytes());
    assert!(Vault::open(&file, PW).is_err());

    // 3. Damage the magic bytes.
    let mut file = bytes.clone();
    file[0] = b'X';
    assert_eq!(Vault::open(&file, PW).err(), Some(VaultError::NotAVault));

    // 4. Unknown format version.
    let mut file = bytes.clone();
    file[4] = 9;
    assert_eq!(Vault::open(&file, PW).err(), Some(VaultError::UnsupportedVersion(9)));
}

#[test]
fn password_change_keeps_items_readable() {
    let mut v = sample_vault();
    let new_pw = b"a brand new test passphrase";
    assert!(v.change_password(b"wrong old password", new_pw, None).is_err());
    v.change_password(PW, new_pw, None).unwrap();
    let bytes = v.to_bytes().unwrap();
    assert!(Vault::open(&bytes, PW).is_err(), "old password must stop working");
    let back = Vault::open(&bytes, new_pw).unwrap();
    assert_eq!(back.items.len(), 2);
    assert!(back.items.iter().any(|i| i.field_value("password") == "another-test-value-42"));
}

#[test]
fn kdf_parameters_read_from_header() {
    let custom = KdfParams { memory_kib: 12 * 1024, iterations: 2, parallelism: 2 };
    let mut v = Vault::create(PW, custom, &["Personal"]).unwrap();
    let bytes = v.to_bytes().unwrap();
    assert_eq!(read_kdf_params(&bytes).unwrap(), custom);
    let back = Vault::open(&bytes, PW).unwrap();
    assert_eq!(back.kdf_params(), custom);

    // Raising the costs during a password change is written to the header.
    let mut back = back;
    let raised = KdfParams { memory_kib: 16 * 1024, iterations: 3, parallelism: 2 };
    back.change_password(PW, PW, Some(raised)).unwrap();
    let bytes = back.to_bytes().unwrap();
    assert_eq!(read_kdf_params(&bytes).unwrap(), raised);
    assert!(Vault::open(&bytes, PW).is_ok());
}

#[test]
fn default_kdf_parameters() {
    assert_eq!(KdfParams::default(), KdfParams { memory_kib: 262144, iterations: 3, parallelism: 4 });
    let mut v = Vault::create(PW, KdfParams::default(), &["Personal"]).unwrap();
    let bytes = v.to_bytes().unwrap();
    assert_eq!(read_kdf_params(&bytes).unwrap(), KdfParams::DEFAULT);
}

#[test]
fn too_weak_kdf_parameters_refused() {
    let weak = KdfParams { memory_kib: 1024, iterations: 1, parallelism: 1 };
    assert!(Vault::create(PW, weak, &[]).is_err());
}

#[test]
fn backup_export_and_merge() {
    let v = sample_vault();
    let backup = v.export_backup(b"backup test password", FAST).unwrap();
    assert!(Vault::open(&backup, PW).is_err());
    let restored = Vault::open(&backup, b"backup test password").unwrap();
    let mut fresh = Vault::create(PW, FAST, &["Personal"]).unwrap();
    assert_eq!(fresh.merge_from(&restored), 2);
    assert_eq!(fresh.vaults.len(), 2); // "Work" was added
    assert_eq!(fresh.merge_from(&restored), 0); // already there
}

#[test]
fn password_change_rotates_the_vault_key() {
    // The attack this prevents: an old copy of the file (an automatic backup)
    // still opens with the old password; its vault key must not decrypt the
    // file written after the password change.
    let mut v = sample_vault();
    let old_file = v.to_bytes().unwrap();
    let new_pw = b"a brand new test passphrase";
    v.change_password(PW, new_pw, None).unwrap();
    let new_file = v.to_bytes().unwrap();

    let old = Vault::open(&old_file, PW).unwrap();
    let new_parsed = parse_file(&new_file).unwrap();
    let body: Body = serde_json::from_slice(new_parsed.body).unwrap();
    let manifest_aad = aad("lockwell/manifest/v1", &[new_parsed.header_bytes]);
    assert!(
        crypto::open(&old.vault_key, &body.manifest.to_sealed().unwrap(), &manifest_aad).is_err(),
        "the old vault key must not decrypt the new file"
    );
    for it in &body.items {
        let s = decode_sealed(&it.nonce, &it.data).unwrap();
        assert!(crypto::open(&old.vault_key, &s, &item_aad(new_parsed.header.vault_uuid.as_str(), &it.id)).is_err());
    }
    // And the new file still opens with the new password, with every item.
    let back = Vault::open(&new_file, new_pw).unwrap();
    assert_eq!(back.items.len(), 2);
}

#[test]
fn quick_unlock_key_opens_and_expires_on_password_change() {
    let mut v = sample_vault();
    let kek = crypto::random_bytes::<{ crypto::KEY_LEN }>();
    let wrapped = v.wrap_key_for_unlock(&kek).unwrap();
    let file = v.to_bytes().unwrap();
    let back = Vault::open_with_unlock_key(&file, &kek, &wrapped).unwrap();
    assert_eq!(back.items.len(), 2);
    // A different key doesn't open it.
    let other = crypto::random_bytes::<{ crypto::KEY_LEN }>();
    assert!(Vault::open_with_unlock_key(&file, &other, &wrapped).is_err());
    // Bound to this vault: another vault's file refuses it.
    let mut stranger = sample_vault();
    assert!(Vault::open_with_unlock_key(&stranger.to_bytes().unwrap(), &kek, &wrapped).is_err());
    // After a password change the old quick-unlock key is useless.
    v.change_password(PW, b"another test passphrase!", None).unwrap();
    let after = v.to_bytes().unwrap();
    assert!(matches!(Vault::open_with_unlock_key(&after, &kek, &wrapped), Err(VaultError::Invalid(_))));
}

#[test]
fn trash_restore_and_purge() {
    let mut v = sample_vault();
    let id = v.items[0].id.clone();
    let day = 86_400;
    v.trash_item(&id, 1_000 * day).unwrap();
    assert_eq!(v.active_items().count(), 1);
    // Saved and reopened, the item is still in the trash.
    let back = Vault::open(&v.to_bytes().unwrap(), PW).unwrap();
    assert!(back.item(&id).unwrap().is_trashed());
    v.restore_item(&id).unwrap();
    assert_eq!(v.active_items().count(), 2);
    v.trash_item(&id, 1_000 * day).unwrap();
    assert_eq!(v.purge_expired_trash(1_000 * day + (TRASH_DAYS - 1) * day), 0);
    assert_eq!(v.purge_expired_trash(1_000 * day + TRASH_DAYS * day), 1);
    assert!(v.item(&id).is_err());
}

#[test]
fn move_and_duplicate_between_vaults() {
    let mut v = sample_vault();
    let id = v.items[0].id.clone();
    let work = v.vaults[1].id.clone();
    v.move_item(&id, &work).unwrap();
    assert_eq!(v.item(&id).unwrap().vault_id, work);
    assert!(v.move_item(&id, "no-such-vault").is_err());
    v.item_mut(&id).unwrap().push_history("old-secret", 5);
    let copy = v.duplicate_item(&id, &v.vaults[0].id.clone(), 10).unwrap();
    assert_ne!(copy, id);
    assert!(v.item(&copy).unwrap().history.is_empty());
    assert_eq!(v.item(&copy).unwrap().field_value("password"), v.item(&id).unwrap().field_value("password"));
}

#[test]
fn history_keeps_newest_values() {
    let mut item = sample_item("v", "x", "current");
    for i in 0..15 {
        item.push_history(&format!("old-{i}"), i);
    }
    item.push_history("old-14", 99); // same as the newest: not repeated
    item.push_history("", 100); // empty values aren't kept
    assert_eq!(item.history.len(), HISTORY_KEPT);
    assert_eq!(item.history[0].value, "old-14");
    assert_eq!(item.history[HISTORY_KEPT - 1].value, "old-5");
}

#[test]
fn items_from_older_versions_still_load() {
    // An item as Lockwell 1.0 wrote it: no "trashed" or "history".
    let json = r#"{"id":"a","vault_id":"v","kind":"login","title":"t","fields":[],"created":1,"updated":1}"#;
    let item: Item = serde_json::from_str(json).unwrap();
    assert!(!item.is_trashed());
    assert!(item.history.is_empty());
}

#[test]
fn debug_output_never_shows_secrets() {
    let mut item = sample_item("v", "Bank", "hunter2-secret");
    item.notes = "the safe code is 4417".into();
    item.push_history("old-hunter-secret", 5);
    let text = format!("{item:?} {:?}", item.fields);
    assert!(!text.contains("hunter2-secret"), "{text}");
    assert!(!text.contains("old-hunter-secret"));
    assert!(!text.contains("4417"));
    assert!(text.contains("chars hidden"));
}

#[test]
fn tampered_kdf_cost_is_refused_before_any_work() {
    // A crafted header asking for 4 GiB and 64 passes must be refused at once,
    // not after allocating memory (that is what the upper bounds are for).
    for p in [
        KdfParams { memory_kib: 4 * 1024 * 1024, iterations: 3, parallelism: 4 },
        KdfParams { memory_kib: 64 * 1024, iterations: 64, parallelism: 4 },
        KdfParams { memory_kib: 64 * 1024, iterations: 3, parallelism: 16 },
    ] {
        assert!(p.validate().is_err(), "{p:?}");
        let start = std::time::Instant::now();
        assert!(crypto::derive_key(b"x", &[0u8; 16], &p).is_err());
        assert!(start.elapsed() < std::time::Duration::from_millis(50));
    }
    assert!(KdfParams::DEFAULT.validate().is_ok());
    assert!(KdfParams::MAX.validate().is_ok());
}

#[test]
fn side_data_is_bound_to_vault_key_and_purpose() {
    let mut v = sample_vault();
    let sealed = v.seal_side_data("icons", b"cache bytes").unwrap();
    assert!(!sealed.windows(5).any(|w| w == b"cache"));
    assert_eq!(v.open_side_data("icons", &sealed).unwrap().as_slice(), b"cache bytes");
    assert!(v.open_side_data("other", &sealed).is_none());
    let mut bad = sealed.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(v.open_side_data("icons", &bad).is_none());
    assert!(v.open_side_data("icons", &sealed[..10]).is_none());
    let other = sample_vault();
    assert!(other.open_side_data("icons", &sealed).is_none());
    // A master-password change rotates the vault key: old side data no longer opens.
    v.change_password(PW, b"another long master password", Some(FAST)).unwrap();
    assert!(v.open_side_data("icons", &sealed).is_none());
}

#[test]
fn strengthening_the_kdf_keeps_password_and_key() {
    let mut v = sample_vault();
    let item_count = v.items.len();
    let quick = v.wrap_key_for_unlock(&[7u8; 32]).unwrap();
    let stronger = KdfParams { memory_kib: FAST.memory_kib * 2, iterations: FAST.iterations + 1, parallelism: FAST.parallelism };
    assert!(v.strengthen_kdf(b"wrong password", stronger).is_err());
    assert!(v.strengthen_kdf(PW, stronger).unwrap());
    assert_eq!(v.kdf_params(), stronger);
    // Already strong enough: nothing to do.
    assert!(!v.strengthen_kdf(PW, FAST).unwrap());
    let bytes = v.to_bytes().unwrap();
    let back = Vault::open(&bytes, PW).unwrap();
    assert_eq!(back.items.len(), item_count);
    assert_eq!(back.kdf_params(), stronger);
    // The vault key didn't change, so Windows Hello's wrapped key still opens it.
    assert!(Vault::open_with_unlock_key(&bytes, &[7u8; 32], &quick).is_ok());
}

#[test]
fn attachments_are_bound_to_vault_item_and_id() {
    let v = sample_vault();
    let sealed = v.seal_attachment("item1", "att1", b"recovery codes").unwrap();
    assert!(!sealed.windows(8).any(|w| w == b"recovery"));
    assert_eq!(v.open_attachment("item1", "att1", &sealed).unwrap().as_slice(), b"recovery codes");
    assert!(v.open_attachment("item2", "att1", &sealed).is_err(), "moved to another item");
    assert!(v.open_attachment("item1", "att2", &sealed).is_err(), "renamed");
    assert!(sample_vault().open_attachment("item1", "att1", &sealed).is_err(), "another vault");
    let mut bad = sealed.clone();
    bad[30] ^= 1;
    assert!(v.open_attachment("item1", "att1", &bad).is_err());
    assert!(v.open_attachment("item1", "att1", &sealed[..5]).is_err());
}

#[test]
fn merges_duplicate_logins_into_the_newest() {
    let mut v = Vault::create(PW, FAST, &["Personal"]).unwrap();
    let vid = v.vaults[0].id.clone();
    let mut make = |title: &str, url: &str, tag: &str, notes: &str, t: u64| {
        let mut i = Item::default();
        i.vault_id = vid.clone();
        i.title = title.into();
        i.fields = template(ItemKind::Login);
        for f in i.fields.iter_mut() {
            match f.key.as_str() {
                "url" => f.value = url.into(),
                "username" => f.value = "sam".into(),
                "password" => f.value = "same secret 123!".into(), // test only
                _ => {}
            }
        }
        i.tags = vec![tag.into()];
        i.notes = notes.into();
        i.updated = t;
        v.add_item(i)
    };
    let a = make("A", "https://example.com", "work", "first", 10);
    let b = make("B", "https://login.example.com", "home", "", 20);
    let c = make("C", "https://other.test", "x", "", 30);
    assert_eq!(v.merge_duplicates(&b, &[a.clone(), c.clone()], 99).unwrap(), 1);
    let kept = v.item(&b).unwrap();
    assert_eq!(kept.tags, vec!["home".to_string(), "work".to_string()]);
    assert_eq!(kept.urls(), vec!["https://login.example.com".to_string(), "https://example.com".to_string()]);
    assert_eq!(kept.notes, "first");
    assert!(v.item(&a).unwrap().is_trashed());
    // Not a duplicate: left alone.
    assert!(!v.item(&c).unwrap().is_trashed());
}
