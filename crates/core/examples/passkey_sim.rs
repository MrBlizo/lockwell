//! Test helper (not shipped): answers passkey requests from stdin, one JSON
//! object per line, with Lockwell's real passkey code and keys held in memory.
//! Used by the browser test that registers and signs in on a WebAuthn site.

use lockwell_core::passkey::{self, CreateRequest};
use lockwell_core::vault::Passkey;
use serde_json::{json, Value};
use std::io::{BufRead, Write};

fn main() {
    let mut keys: Vec<Passkey> = Vec::new();
    let stdin = std::io::stdin();
    let mut out = std::io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let req: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
        let origin = req["origin"].as_str().unwrap_or("");
        let rp_id = req["rp_id"].as_str();
        let reply = match req["op"].as_str() {
            Some("create") => {
                let r: CreateRequest = serde_json::from_value(req["request"].clone()).unwrap_or_default();
                let existing: Vec<String> = keys.iter().map(|k| k.credential_id.clone()).collect();
                match passkey::create(origin, &r, existing.iter().map(String::as_str)) {
                    Ok((pk, created)) => {
                        keys.push(pk);
                        let mut v = serde_json::to_value(created).unwrap();
                        v["type"] = json!("passkey_created");
                        v
                    }
                    Err(e) => json!({ "type": "error", "code": "not_allowed", "message": e.to_string() }),
                }
            }
            Some("list") => {
                let items: Vec<Value> = keys
                    .iter()
                    .filter(|k| passkey::usable(k, origin, rp_id))
                    .map(|k| json!({ "credential_id": k.credential_id, "item_id": "i", "title": k.rp_id, "user_name": k.user_name }))
                    .collect();
                json!({ "type": "passkeys", "items": items })
            }
            Some("get") => {
                let id = req["credential_id"].as_str().unwrap_or("");
                match keys.iter().find(|k| k.credential_id == id) {
                    Some(k) => match passkey::assert(k, origin, rp_id, req["challenge"].as_str().unwrap_or("")) {
                        Ok(a) => {
                            let mut v = serde_json::to_value(a).unwrap();
                            v["type"] = json!("passkey_assertion");
                            v
                        }
                        Err(e) => json!({ "type": "error", "code": "not_allowed", "message": e.to_string() }),
                    },
                    None => json!({ "type": "error", "code": "no_match", "message": "unknown passkey" }),
                }
            }
            _ => json!({ "type": "error", "code": "bad_request", "message": "?" }),
        };
        let _ = writeln!(out, "{reply}");
        let _ = out.flush();
    }
}
