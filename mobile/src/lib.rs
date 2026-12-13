//! Lockwell for Android: the same vault format and encryption as on the
//! computer (lockwell-core), with OneDrive sync and Android autofill.

pub mod autofill;
mod commands;
pub mod credentials;
pub mod core;
mod device;
#[cfg(target_os = "android")]
mod jni;
pub mod onedrive;
pub mod sync;
pub mod updates;
pub mod views;

use tauri::Manager;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_deep_link::init())
        .plugin(device::plugin())
        .setup(|app| {
            // On Android, MainActivity has already set up the private folder
            // (the same one autofill uses); elsewhere, use the app's data folder.
            if core::get().is_err() {
                core::init(&app.path().app_data_dir()?);
            }
            use tauri_plugin_deep_link::DeepLinkExt;
            let handle = app.handle().clone();
            app.deep_link().on_open_url(move |event| {
                for url in event.urls() {
                    if url.as_str().starts_with(onedrive::REDIRECT_URI) {
                        commands::sign_in_returned(&handle, url.to_string());
                    }
                }
            });
            if let Ok(Some(urls)) = app.deep_link().get_current() {
                for url in urls {
                    if url.as_str().starts_with(onedrive::REDIRECT_URI) {
                        commands::sign_in_returned(app.handle(), url.to_string());
                    }
                }
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::status,
            commands::password_strength,
            commands::create_vault,
            commands::unlock,
            commands::unlock_fingerprint,
            commands::lock,
            commands::confirm_item,
            commands::set_auto_update,
            commands::update_check,
            commands::update_install,
            commands::open_passkey_settings,
            commands::app_hidden,
            commands::app_visible,
            commands::fingerprint_enable,
            commands::fingerprint_disable,
            commands::vaults,
            commands::items,
            commands::item,
            commands::reveal,
            commands::copy_field,
            commands::copy_text,
            commands::totp_code,
            commands::item_template,
            commands::save_item,
            commands::trash_item,
            commands::restore_item,
            commands::delete_item,
            commands::set_favorite,
            commands::generate,
            commands::set_auto_lock,
            commands::open_autofill_settings,
            commands::open_chrome_autofill_settings,
            commands::open_website,
            commands::onedrive_sign_in,
            commands::onedrive_files,
            commands::onedrive_link,
            commands::onedrive_create,
            commands::onedrive_sync,
            commands::onedrive_new_password,
            commands::onedrive_sign_out,
        ])
        .run(tauri::generate_context!())
        .expect("Lockwell couldn't start");
}
