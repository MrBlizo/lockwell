//! Attacks on the vault file (test data only): bit flips in every byte,
//! truncation, random garbage, extreme KDF settings and nonce reuse.
//!
//!     cargo run --release -p lockwell-core --example tamper
//!
//! Every mutated file must be refused
//! (or, if it opens, decrypt to exactly the same content) and nothing may panic.
use lockwell_core::vault::*;
use std::collections::HashSet;
use std::panic::{catch_unwind, AssertUnwindSafe};

const PW: &[u8] = b"attack test password";

fn sample(params: KdfParams) -> Vault {
    let mut v = Vault::create(PW, params, &["Personal", "Work"]).unwrap();
    for n in 0..3 {
        let mut fields = template(ItemKind::Login);
        for f in fields.iter_mut() {
            if f.key == "password" { f.value = format!("secret-{n}"); }
            if f.key == "username" { f.value = format!("user{n}"); }
        }
        let mut item = Item::default();
        item.vault_id = v.vaults[0].id.clone();
        item.title = format!("Item {n}");
        item.fields = fields;
        v.add_item(item);
    }
    v
}

fn fingerprint(v: &Vault) -> String {
    let mut s: Vec<String> = v.items.iter().map(|i| format!("{}|{}|{}|{:?}", i.id, i.title, i.vault_id, i.fields.iter().map(|f| f.value.clone()).collect::<Vec<_>>())).collect();
    s.sort();
    format!("{:?}{:?}", s, v.vaults.iter().map(|m| m.name.clone()).collect::<Vec<_>>())
}

fn try_open(bytes: &[u8]) -> Result<Result<Vault, VaultError>, ()> {
    catch_unwind(AssertUnwindSafe(|| Vault::open(bytes, PW))).map_err(|_| ())
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let mut v = sample(KdfParams::MIN);
    let good = v.to_bytes().unwrap();
    let fp = fingerprint(&Vault::open(&good, PW).unwrap());
    println!("file: {} bytes", good.len());

    // 1. Flip bits in every byte.
    let (mut refused, mut same, mut changed, mut panics) = (0, 0, 0, 0);
    for i in 0..good.len() {
        for mask in [0x01u8, 0x80, 0xff] {
            let mut b = good.clone();
            b[i] ^= mask;
            match try_open(&b) {
                Err(()) => panics += 1,
                Ok(Err(_)) => refused += 1,
                Ok(Ok(o)) => if fingerprint(&o) == fp { same += 1 } else { changed += 1; println!("  ACCEPTED CHANGED CONTENT at byte {i} mask {mask:#x}") },
            }
        }
    }
    println!("bit flips: {refused} refused, {same} opened with identical content, {changed} opened with DIFFERENT content, {panics} panics");

    // 2. Truncate at every length, and append junk.
    let mut ok = 0; let mut p = 0;
    for n in 0..good.len() {
        match try_open(&good[..n]) { Err(()) => p += 1, Ok(Ok(_)) => ok += 1, _ => {} }
    }
    let mut longer = good.clone(); longer.extend_from_slice(b"junk");
    let appended = matches!(try_open(&longer), Ok(Ok(_)));
    println!("truncations: {ok} opened, {p} panics; with junk appended opens: {appended}");

    // 3. Random garbage and random-looking headers.
    let mut seed: u64 = 0x9E3779B97F4A7C15;
    let mut rnd = || { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; seed };
    let mut gp = 0;
    for _ in 0..3000 {
        let len = (rnd() % 600) as usize;
        let mut b: Vec<u8> = (0..len).map(|_| rnd() as u8).collect();
        if rnd() % 2 == 0 && b.len() > 10 { b[..4].copy_from_slice(b"LKWV"); b[4] = 1; b[5] = 0; }
        if try_open(&b).is_err() { gp += 1 }
    }
    println!("random garbage: {gp} panics of 3000");

    // 4. Extreme KDF parameters in a tampered header (checked before any memory is used?).
    for (m, t, pl) in [(4 * 1024 * 1024u32, 64u32, 16u32), (2 * 1024 * 1024, 3, 4), (64 * 1024, 17, 4), (u32::MAX, 1, 1), (8 * 1024, 0, 1), (8 * 1024, 1, 0), (1024, 1, 1)] {
        let params = KdfParams { memory_kib: m, iterations: t, parallelism: pl };
        println!("kdf m={m} KiB t={t} p={pl}: validate -> {:?}", params.validate().map(|_| "accepted").map_err(|e| e.to_string()));
    }

    // 5. Nonces never repeat across saves; every save re-seals everything.
    let mut seen = HashSet::new();
    let mut dup = 0;
    for _ in 0..300 {
        let bytes = v.to_bytes().unwrap();
        let hlen = u32::from_le_bytes(bytes[6..10].try_into().unwrap()) as usize;
        let body: serde_json::Value = serde_json::from_slice(&bytes[14 + hlen..]).unwrap();
        let mut ns = vec![body["wrapped_key"]["nonce"].as_str().unwrap().to_string(), body["manifest"]["nonce"].as_str().unwrap().to_string()];
        ns.extend(body["items"].as_array().unwrap().iter().map(|i| i["nonce"].as_str().unwrap().to_string()));
        for n in ns { if !seen.insert(n) { dup += 1 } }
    }
    println!("nonces over 300 saves: {} unique, {dup} repeated (the wrapped key keeps its nonce until the password changes)", seen.len());

}
