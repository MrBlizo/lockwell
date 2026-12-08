//! Writes two test vaults for tools/security/open_vault.py (test data only):
//! v1.lockwell, and v2.lockwell after a master-password change.
//!
//!     cargo run --release -p lockwell-core --example write_test_vaults -- <folder>
use lockwell_core::vault::*;
fn main() {
    let out = std::path::PathBuf::from(std::env::args().nth(1).expect("output dir"));
    let mut v = Vault::create(b"correct horse battery staple", KdfParams::default(), &["Personal", "Work"]).unwrap();
    let vid = v.vaults[0].id.clone();
    let mut fields = template(ItemKind::Login);
    for f in fields.iter_mut() {
        match f.key.as_str() {
            "username" => f.value = "sam@example.invalid".into(),
            "password" => f.value = "test-only-pw-Ω-🔑".into(),
            "url" => f.value = "https://example.com".into(),
            _ => {}
        }
    }
    let mut item = Item::default();
    item.vault_id = vid;
    item.title = "Example login".into();
    item.fields = fields;
    item.notes = "line one\nline two".into();
    v.add_item(item);
    std::fs::write(out.join("v1.lockwell"), v.to_bytes().unwrap()).unwrap();
    // Same vault after a password change: the old key must not open it.
    v.change_password(b"correct horse battery staple", b"a different test passphrase", None).unwrap();
    std::fs::write(out.join("v2.lockwell"), v.to_bytes().unwrap()).unwrap();
    println!("ok");
}
