//! Calls from Lockwell's Kotlin code (`app.lockwell.android.Native`): autofill
//! runs outside the app window, so it reaches the vault through these.
//! Answers are JSON text; secrets cross only for the login being filled.

use crate::autofill;
use crate::core::{self, Res};
use jni::objects::{JByteArray, JClass, JString};
use jni::sys::jstring;
use jni::JNIEnv;
use serde_json::json;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use zeroize::Zeroizing;

fn text(env: &mut JNIEnv, s: &JString) -> String {
    env.get_string(s).map(|s| s.into()).unwrap_or_default()
}

fn answer(env: &mut JNIEnv, f: impl FnOnce(&mut JNIEnv) -> Res<serde_json::Value>) -> jstring {
    let v = match catch_unwind(AssertUnwindSafe(|| f(env))) {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => json!({ "error": e }),
        Err(_) => json!({ "error": "Lockwell ran into a problem. Open the app and try again." }),
    };
    env.new_string(v.to_string()).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

/// Sync in the background after autofill saved something.
fn sync_later() {
    std::thread::spawn(|| {
        if let Ok(c) = core::get() {
            if c.onedrive.has_refresh_token() {
                let _ = crate::sync::sync_now(c);
            }
        }
    });
}

#[no_mangle]
pub extern "system" fn Java_app_lockwell_android_Native_init(mut env: JNIEnv, _c: JClass, files_dir: JString) {
    let dir = text(&mut env, &files_dir);
    let _ = catch_unwind(|| core::init(Path::new(&dir)));
}

#[no_mangle]
pub extern "system" fn Java_app_lockwell_android_Native_state(mut env: JNIEnv, _c: JClass) -> jstring {
    answer(&mut env, |_| {
        let c = core::get()?;
        let q = c.quick_unlock().map(|q| json!({ "sealed": q.sealed, "iv": q.iv }));
        Ok(json!({ "has_vault": c.has_vault(), "unlocked": c.is_unlocked(), "fingerprint": q }))
    })
}

#[no_mangle]
pub extern "system" fn Java_app_lockwell_android_Native_unlockPassword(mut env: JNIEnv, _c: JClass, password: JString) -> jstring {
    let pw = Zeroizing::new(text(&mut env, &password));
    answer(&mut env, move |_| {
        core::get()?.unlock_with_password(&pw)?;
        sync_later();
        Ok(json!({ "ok": true }))
    })
}

#[no_mangle]
pub extern "system" fn Java_app_lockwell_android_Native_unlockKey(mut env: JNIEnv, _c: JClass, key: JByteArray) -> jstring {
    let bytes = Zeroizing::new(env.convert_byte_array(&key).unwrap_or_default());
    answer(&mut env, move |_| {
        let kek: [u8; 32] = bytes.as_slice().try_into().map_err(|_| "The fingerprint key is damaged.".to_string())?;
        let kek = Zeroizing::new(kek);
        core::get()?.unlock_with_key(&kek)?;
        sync_later();
        Ok(json!({ "ok": true }))
    })
}

#[no_mangle]
pub extern "system" fn Java_app_lockwell_android_Native_offer(
    mut env: JNIEnv,
    _c: JClass,
    package: JString,
    domain: JString,
    from_play_store: jni::sys::jboolean,
) -> jstring {
    let (p, d) = (text(&mut env, &package), text(&mut env, &domain));
    let guess = from_play_store != 0;
    answer(&mut env, move |_| core::get()?.read(|v| serde_json::to_value(autofill::offer(v, &p, &d, guess)).map_err(core::err)))
}

#[no_mangle]
pub extern "system" fn Java_app_lockwell_android_Native_credentials(mut env: JNIEnv, _c: JClass, id: JString) -> jstring {
    let id = text(&mut env, &id);
    answer(&mut env, move |_| {
        let core = core::get()?;
        core.read(|v| {
            // "Ask again": the fingerprint or master password first (confirmPassword / confirmKey).
            if let Ok(item) = v.item(&id) {
                if core.check_reprompt(item).is_err() {
                    return Ok(json!({ "error": "Confirm it's you first.", "reprompt": true }));
                }
            }
            let c = autofill::credentials(v, &id)?;
            Ok(json!({ "username": c.username.as_str(), "password": c.password.as_str(), "otp": c.otp }))
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_app_lockwell_android_Native_confirmPassword(mut env: JNIEnv, _c: JClass, id: JString, password: JString) -> jstring {
    let id = text(&mut env, &id);
    let password = Zeroizing::new(text(&mut env, &password));
    answer(&mut env, move |_| core::get()?.confirm_with_password(&id, &password).map(|_| json!({ "ok": true })))
}

#[no_mangle]
pub extern "system" fn Java_app_lockwell_android_Native_confirmKey(mut env: JNIEnv, _c: JClass, id: JString, key: JByteArray) -> jstring {
    let id = text(&mut env, &id);
    let key = Zeroizing::new(env.convert_byte_array(&key).unwrap_or_default());
    answer(&mut env, move |_| {
        let kek: [u8; 32] = key.as_slice().try_into().map_err(|_| "The fingerprint key is damaged. Use your master password.".to_string())?;
        core::get()?.confirm_with_key(&id, &Zeroizing::new(kek)).map(|_| json!({ "ok": true }))
    })
}

#[no_mangle]
pub extern "system" fn Java_app_lockwell_android_Native_remember(mut env: JNIEnv, _c: JClass, id: JString, package: JString) -> jstring {
    let (id, p) = (text(&mut env, &id), text(&mut env, &package));
    answer(&mut env, move |_| {
        let changed = core::get()?.change(|v| autofill::remember_app(v, &id, &p))?;
        if changed {
            sync_later();
        }
        Ok(json!({ "ok": true }))
    })
}

#[no_mangle]
pub extern "system" fn Java_app_lockwell_android_Native_saveLogin(
    mut env: JNIEnv,
    _c: JClass,
    package: JString,
    domain: JString,
    username: JString,
    password: JString,
) -> jstring {
    let (p, d) = (text(&mut env, &package), text(&mut env, &domain));
    let user = Zeroizing::new(text(&mut env, &username));
    let pw = Zeroizing::new(text(&mut env, &password));
    answer(&mut env, move |_| {
        let (id, new) = core::get()?.change(|v| autofill::save_login(v, &p, &d, &user, &pw))?;
        sync_later();
        Ok(json!({ "id": id, "new": new }))
    })
}

// ---------------------------------------------------------------- Credential Manager (Android 14+)

fn bytes(env: &mut JNIEnv, b: &JByteArray) -> Vec<u8> {
    env.convert_byte_array(b).unwrap_or_default()
}

/// Google's list of browsers that may speak for websites (kept for a week). May go online.
#[no_mangle]
pub extern "system" fn Java_app_lockwell_android_Native_browserAllowlist(mut env: JNIEnv, _c: JClass) -> jstring {
    answer(&mut env, |_| Ok(json!({ "json": crate::credentials::allowlist(core::get()?) })))
}

#[no_mangle]
pub extern "system" fn Java_app_lockwell_android_Native_passkeyList(
    mut env: JNIEnv,
    _c: JClass,
    origin: JString,
    package: JString,
    cert: JByteArray,
    request: JString,
) -> jstring {
    let (origin, package, request) = (text(&mut env, &origin), text(&mut env, &package), text(&mut env, &request));
    let cert = bytes(&mut env, &cert);
    answer(&mut env, move |_| {
        let caller = crate::credentials::Caller { origin: &origin, package: &package, cert_sha256: &cert };
        crate::credentials::list(core::get()?, &caller, &request)
    })
}

#[no_mangle]
pub extern "system" fn Java_app_lockwell_android_Native_passkeyGet(
    mut env: JNIEnv,
    _c: JClass,
    origin: JString,
    package: JString,
    cert: JByteArray,
    request: JString,
    credential_id: JString,
    client_data_hash: JByteArray,
) -> jstring {
    let (origin, package, request, id) = (text(&mut env, &origin), text(&mut env, &package), text(&mut env, &request), text(&mut env, &credential_id));
    let (cert, hash) = (bytes(&mut env, &cert), bytes(&mut env, &client_data_hash));
    answer(&mut env, move |_| {
        let caller = crate::credentials::Caller { origin: &origin, package: &package, cert_sha256: &cert };
        crate::credentials::get(core::get()?, &caller, &request, &id, (!hash.is_empty()).then_some(hash.as_slice()))
    })
}

#[no_mangle]
pub extern "system" fn Java_app_lockwell_android_Native_passkeyCreate(
    mut env: JNIEnv,
    _c: JClass,
    origin: JString,
    package: JString,
    cert: JByteArray,
    request: JString,
) -> jstring {
    let (origin, package, request) = (text(&mut env, &origin), text(&mut env, &package), text(&mut env, &request));
    let cert = bytes(&mut env, &cert);
    answer(&mut env, move |_| {
        let caller = crate::credentials::Caller { origin: &origin, package: &package, cert_sha256: &cert };
        let r = crate::credentials::create(core::get()?, &caller, &request)?;
        sync_later();
        Ok(r)
    })
}
