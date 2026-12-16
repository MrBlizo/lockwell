//! Made-up test data for `--screenshot` mode. It lives in memory only and is
//! never written to disk.

use crate::vault::*;

fn item(vault: &str, kind: ItemKind, title: &str, fav: bool, tags: &[&str], notes: &str, values: &[(&str, &str)], age_days: u64) -> Item {
    let mut fields = template(kind);
    for (k, v) in values {
        match fields.iter_mut().find(|f| f.key == *k) {
            Some(f) => f.value = (*v).into(),
            None => fields.push(Field::new("", k, FieldKind::Text, v)),
        }
    }
    let t = now().saturating_sub(age_days * 86_400);
    Item {
        id: new_id(),
        vault_id: vault.into(),
        kind,
        title: title.into(),
        favorite: fav,
        tags: tags.iter().map(|s| s.to_string()).collect(),
        notes: notes.into(),
        fields,
        created: t,
        updated: t,
        password_changed: t,
        trashed: 0,
        history: Vec::new(),
        attachments: Vec::new(),
        passkeys: Vec::new(),
        reprompt: false,
    }
}

pub fn demo_vault() -> Vault {
    let mut v = Vault::create(b"demo-only-test-password", KdfParams::MIN, &["Personal", "Work"]).expect("demo vault");
    let p = v.vaults[0].id.clone();
    let w = v.vaults[1].id.clone();
    let items = vec![
        item(&p, ItemKind::Login, "Northwind Mail", true, &["email"], "Recovery codes are in the safe.",
            &[("username", "sam.tester@northwind.invalid"), ("password", "Gq7#vK2m!Rx9@pLw"), ("url", "https://mail.northwind.invalid"), ("otp", "JBSWY3DPEHPK3PXP")], 40),
        item(&p, ItemKind::CreditCard, "Harbor Bank Visa", true, &["finance"], "",
            &[("cardholder", "Sam Tester"), ("number", "4111 1111 1111 1111"), ("expiry", "08/2029"), ("cvv", "123")], 90),
        item(&p, ItemKind::Login, "Pinecone Forum", false, &["social"], "",
            &[("username", "samtest"), ("password", "sunshine1"), ("url", "https://forum.pinecone.invalid")], 520),
        item(&p, ItemKind::Login, "Maple Streaming", false, &["entertainment"], "",
            &[("username", "sam.tester@northwind.invalid"), ("password", "sunshine1"), ("url", "https://maple.invalid")], 200),
        item(&p, ItemKind::SecureNote, "Home Wi-Fi", false, &["home"], "Network: Lighthouse-5G\nPassword is on the router label.", &[], 10),
        item(&p, ItemKind::Identity, "Sam Tester", false, &[], "",
            &[("first_name", "Sam"), ("last_name", "Tester"), ("email", "sam.tester@northwind.invalid"), ("phone", "+1 555 0100")], 300),
        item(&w, ItemKind::ApiCredential, "Build Server Token", false, &["dev", "ci"], "Rotate every quarter.",
            &[("username", "ci-bot"), ("credential", "lw_test_9f8e7d6c5b4a39281706"), ("type", "Bearer"), ("hostname", "https://build.example.invalid")], 30),
        item(&w, ItemKind::Login, "Team Wiki", true, &["dev"], "",
            &[("username", "s.tester"), ("password", "correct-Lantern-orbit-42"), ("url", "https://wiki.example.invalid")], 5),
        item(&w, ItemKind::Login, "Expense Portal", false, &["finance"], "",
            &[("username", "s.tester"), ("password", "Expense2019"), ("url", "https://expenses.example.invalid")], 800),
        // Saved twice (shows duplicate cleanup).
        item(&p, ItemKind::Login, "Maple Streaming", false, &["entertainment"], "",
            &[("username", "sam.tester@northwind.invalid"), ("password", "sunshine1"), ("url", "https://maple.invalid")], 210),
    ];
    for mut i in items {
        // The card asks for the master password again before showing or filling it.
        i.reprompt = i.kind == ItemKind::CreditCard;
        v.items.push(i);
    }
    v
}
