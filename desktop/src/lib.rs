//! Lockwell — Your secrets, kept well.
//!
//! All security logic lives in Rust (`lockwell-core` and this crate); the
//! window (Svelte) only shows what these commands hand it.

pub mod bridge;
pub mod browsers;
pub mod attachments;
pub mod commands;
pub mod extension;
pub mod packaged;
pub mod guard;
pub mod hello;
pub mod icons;
pub mod net;
pub mod quick;
pub mod rollback;
pub mod platform;
pub mod startup;
pub mod store;
pub mod tray;
mod watchtower;
pub mod updates;

use commands::AppState;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::Duration;
#[cfg(windows)]
use tauri::Emitter;
use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindowBuilder};

/// `--screenshot <file.png>`: open with in-memory sample data, draw for a while,
/// save a picture of the window and quit. Never touches the real vault.
fn screenshot_target() -> Option<PathBuf> {
    let args: Vec<String> = std::env::args().collect();
    let i = args.iter().position(|a| a == "--screenshot")?;
    args.get(i + 1).map(PathBuf::from)
}

/// Listen for the browser extension's host on the per-user named pipe.
#[cfg(windows)]
fn start_bridge(app: AppHandle) {
    use lockwell_winpipe as wp;
    std::thread::spawn(move || {
        let set_error = |m: Option<String>| {
            *app.state::<AppState>().bridge_error.lock().unwrap_or_else(|p| p.into_inner()) = m;
        };
        let name = match wp::current_user_sid() {
            Ok(sid) => lockwell_core::bridge::pipe_name(&sid),
            Err(e) => return set_error(Some(format!("Couldn't read the Windows user: {e}"))),
        };
        let mut first = true;
        loop {
            let server = match wp::Server::create(&name, first) {
                Ok(s) => s,
                Err(e) if first => {
                    return set_error(Some(format!(
                        "Another program is already using Lockwell's browser connection ({e}). Close other copies of Lockwell and restart it."
                    )))
                }
                Err(_) => {
                    std::thread::sleep(Duration::from_secs(1));
                    continue;
                }
            };
            first = false;
            let Ok(conn) = server.accept() else { continue };
            let app = app.clone();
            std::thread::spawn(move || serve(app, conn));
        }
    });
}

#[cfg(windows)]
fn serve(app: AppHandle, mut conn: lockwell_winpipe::Connection) {
    use lockwell_core::bridge::{self, ErrorCode, HostEnvelope, Response};
    use lockwell_winpipe as wp;
    let genuine = match (conn.client_path(), wp::expected_peer("lockwell-host.exe")) {
        (Ok(client), Ok(want)) => wp::same_path(&client, &want),
        _ => false,
    };
    let response = if !genuine {
        Response::error(ErrorCode::Denied, "Only Lockwell's own browser host may connect.")
    } else {
        match bridge::read_frame(&mut conn.file).ok().and_then(|b| serde_json::from_slice::<HostEnvelope>(&b).ok()) {
            Some(env) => {
                let st = app.state::<AppState>();
                let notify = |n: crate::bridge::Notice| match n {
                    crate::bridge::Notice::PairRequest(p) => {
                        let _ = app.emit("pair-request", p);
                        if let Some(w) = app.get_webview_window("main") {
                            let _ = w.unminimize();
                            let _ = w.show();
                            let _ = w.set_focus();
                        }
                    }
                    crate::bridge::Notice::VaultChanged => {
                        let _ = app.emit("vault-changed", "browser");
                    }
                    crate::bridge::Notice::CopySecret(text) => {
                        let _ = app.state::<AppState>().copy(&app, &text);
                    }
                    crate::bridge::Notice::ShowUnlock => {
                        if let Some(w) = app.get_webview_window("main") {
                            let _ = w.unminimize();
                            let _ = w.show();
                            let _ = w.set_focus();
                        }
                        let _ = app.emit("unlock-request", ());
                    }
                    crate::bridge::Notice::Confirm { item_id, title } => {
                        if let Some(w) = app.get_webview_window("main") {
                            let _ = w.unminimize();
                            let _ = w.show();
                            let _ = w.set_focus();
                        }
                        let _ = app.emit("reprompt-request", serde_json::json!({ "item_id": item_id, "title": title }));
                    }
                };
                crate::bridge::handle(&st, env, &notify)
            }
            None => Response::error(ErrorCode::BadRequest, "The request couldn't be read."),
        }
    };
    let _ = bridge::write_frame(&mut conn.file, &serde_json::to_vec(&response).unwrap_or_default());
    // Wait until the host has read the answer before closing our end.
    let _ = conn.file.sync_all();
}

#[cfg(not(windows))]
fn start_bridge(app: AppHandle) {
    *app.state::<AppState>().bridge_error.lock().unwrap_or_else(|p| p.into_inner()) =
        Some("The browser extension works with Lockwell for Windows.".into());
}

pub fn run() {
    let shot = screenshot_target();
    let demo = shot.is_some();
    let state = AppState::new(store::default_dir(), demo);
    if demo {
        *state.vault.lock().unwrap() = Some(lockwell_core::demo::demo_vault());
    }

    let hidden = !demo && startup::started_by_windows();
    let app = tauri::Builder::default()
        // A second start (a shortcut, or the Store's Launch button) shows the
        // running copy instead of starting another one.
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| tray::show_main(app)))
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(quick::plugin())
        .manage(updates::PendingUpdate::default())
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            commands::status,
            commands::password_strength,
            commands::create_account,
            commands::unlock,
            commands::unlock_with_hello,
            commands::lock,
            commands::change_master_password,
            commands::hello_status,
            commands::hello_enable,
            commands::hello_disable,
            commands::list_vaults,
            commands::create_vault,
            commands::rename_vault,
            commands::delete_vault,
            commands::list_items,
            commands::list_trash,
            commands::get_item,
            commands::new_item,
            commands::reveal_field,
            commands::copy_field,
            commands::copy_primary,
            commands::copy_text,
            commands::totp_code,
            commands::save_item,
            commands::confirm_item,
            commands::confirm_cancel,
            commands::merge_duplicates,
            commands::delete_item,
            commands::restore_item,
            commands::delete_forever,
            commands::empty_trash,
            commands::set_favorite,
            commands::move_item,
            commands::duplicate_item,
            commands::reveal_history,
            commands::passkey_delete,
            commands::copy_history,
            commands::open_url,
            commands::generate_password,
            commands::generate_passphrase,
            commands::generate_pin,
            commands::health_report,
            commands::breach_check,
            commands::import_csv,
            commands::export_backup,
            commands::import_kdbx,
            commands::import_cxf,
            commands::export_cxf,
            commands::import_backup,
            commands::get_settings,
            commands::set_settings,
            commands::kdf_info,
            commands::browsers_status,
            commands::browsers_register,
            commands::browsers_installed,
            commands::extension_add,
            commands::browsers_unregister,
            commands::browser_revoke,
            commands::pair_decide,
            commands::pending_pairs,
            commands::vault_location,
            commands::join_vault_folder,
            commands::emergency_kit,
            commands::move_vault,
            commands::reset_vault_location,
            commands::site_icons_cached,
            commands::site_icons_fetch,
            attachments::attachment_add,
            attachments::attachment_save,
            attachments::attachment_delete,
            quick::quick_hide,
            quick::quick_open_main,
            quick::quick_copy,
            updates::update_status,
            updates::update_check,
            updates::update_install,
        ])
        .setup(move |app| {
            // Keep Lockwell's copy of the browser extension current (it may have just updated).
            if !demo {
                std::thread::spawn(|| {
                    extension::refresh();
                    // After an update the host may live in a new folder (Store versions do).
                    browsers::refresh_manifest();
                });
            }
            let hide_from_capture = !demo && app.state::<AppState>().settings().hide_from_capture;
            let mut builder = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
                .title("Lockwell")
                .inner_size(1240.0, 800.0)
                .min_inner_size(960.0, 620.0)
                .center()
                // A frameless window with Lockwell's own title bar. Transparent until
                // the page paints, so there's no white flash in the dark theme.
                .decorations(false)
                .transparent(true)
                .shadow(true)
                // Nothing from the window (cache, storage) is kept on disk.
                .incognito(true)
                // Started with Windows: stay in the tray until opened.
                .visible(!hidden)
                // Blank in screenshots, screen sharing and recordings (Settings).
                .content_protected(hide_from_capture);
            // Automated checks open the window behind others without taking focus.
            let background = demo || std::env::var_os("LOCKWELL_TEST_BACKGROUND").is_some();
            if background {
                builder = builder
                    .focused(false)
                    .always_on_bottom(true)
                    .additional_browser_args(
                        "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection,CalculateNativeWinOcclusion \
                         --disable-backgrounding-occluded-windows --disable-renderer-backgrounding \
                         --disable-background-timer-throttling",
                    );
            }
            let window = builder.build()?;

            #[cfg(windows)]
            if let Ok(h) = window.hwnd() {
                let hwnd = h.0 as isize;
                app.state::<AppState>().hwnd.store(hwnd, Ordering::Relaxed);
                if !demo {
                    platform::watch_window(hwnd);
                }
            }
            #[cfg(not(windows))]
            let _ = (&window, Ordering::Relaxed);

            let handle = app.handle().clone();
            if !demo {
                if let Err(e) = tray::install(&handle) {
                    eprintln!("lockwell: no tray icon: {e}");
                }
                startup::refresh();
                // Closing the window keeps Lockwell in the tray (Settings).
                let h6 = handle.clone();
                window.on_window_event(move |event| {
                    if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                        let st = h6.state::<AppState>();
                        if st.settings().close_to_tray {
                            api.prevent_close();
                            if let Some(w) = h6.get_webview_window("main") {
                                let _ = w.hide();
                            }
                            tray_notice(&h6);
                        }
                    }
                });
                // Windows lock, sleep and (optionally) minimise.
                let h2 = handle.clone();
                platform::on_system_event(Box::new(move |reason| {
                    let st = h2.state::<AppState>();
                    let s = st.settings();
                    let wanted = match reason {
                        "minimize" => s.lock_on_minimize,
                        _ => s.lock_on_system_lock,
                    };
                    if wanted {
                        commands::lock_and_notify(&h2, reason);
                    }
                }));
                // Idle auto-lock.
                let h3 = handle.clone();
                std::thread::spawn(move || loop {
                    std::thread::sleep(Duration::from_secs(5));
                    let st = h3.state::<AppState>();
                    let minutes = st.settings().autolock_minutes as u64;
                    if minutes > 0 && st.is_unlocked() && platform::idle_ms() >= minutes * 60_000 {
                        commands::lock_and_notify(&h3, "idle");
                    }
                });
                start_bridge(handle.clone());
                start_sync(handle.clone());
                watchtower::start(handle.clone());
                if handle.state::<AppState>().settings().quick_access {
                    let _ = quick::set_enabled(&handle, true);
                }
                // Look for a new version on GitHub a few seconds after start, then
                // once a day while Lockwell stays open (it often lives in the tray).
                if updates::enabled() {
                    let h5 = handle.clone();
                    tauri::async_runtime::spawn(async move {
                        tokio_sleep(Duration::from_secs(6)).await;
                        loop {
                            if h5.state::<AppState>().settings().auto_update {
                                if let Ok(Some(info)) = updates::check(&h5).await {
                                    let _ = tauri::Emitter::emit(&h5, "update-available", info);
                                }
                            }
                            tokio_sleep(Duration::from_secs(24 * 60 * 60)).await;
                        }
                    });
                }
            }

            if let Some(path) = shot.clone() {
                let h4 = handle.clone();
                std::thread::spawn(move || {
                    // Let the page load and draw (≈120 frames at 60 Hz, plus start-up).
                    std::thread::sleep(Duration::from_millis(4500));
                    let hwnd = h4.state::<AppState>().hwnd.load(Ordering::Relaxed);
                    let mut saved = false;
                    for _ in 0..20 {
                        if let Some((w, h, px)) = platform::capture_window(hwnd) {
                            let varied = px.chunks_exact(4).any(|p| p[..3] != px[..3]);
                            if varied {
                                match platform::save_png(&path, w, h, &px) {
                                    Ok(()) => saved = true,
                                    Err(e) => eprintln!("lockwell: couldn't save screenshot: {e}"),
                                }
                                break;
                            }
                        }
                        std::thread::sleep(Duration::from_millis(500));
                    }
                    if !saved {
                        eprintln!("lockwell: no screenshot was taken");
                    }
                    h4.exit(if saved { 0 } else { 1 });
                });
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("Lockwell could not start");

    app.run(|handle, event| {
        if let tauri::RunEvent::Exit = event {
            // Leave nothing behind: wipe keys and clear our clipboard entry.
            handle.state::<AppState>().lock_now();
        }
    });
}

/// The first time the window closes to the tray, say where Lockwell went.
fn tray_notice(app: &AppHandle) {
    let st = app.state::<AppState>();
    let mut s = st.settings();
    if s.tray_notice_shown {
        return;
    }
    use tauri_plugin_notification::NotificationExt;
    let _ = app
        .notification()
        .builder()
        .title("Lockwell is still running")
        .body("It stays in the tray so the browser extension keeps working. Quit it from the tray icon.")
        .show();
    s.tray_notice_shown = true;
    let _ = s.save(&st.dir);
    *st.settings.lock().unwrap_or_else(|p| p.into_inner()) = s;
}

async fn tokio_sleep(d: Duration) {
    let _ = tauri::async_runtime::spawn_blocking(move || std::thread::sleep(d)).await;
}

/// Show or hide all of Lockwell's windows in screenshots and screen sharing.
pub fn apply_capture_protection(app: &AppHandle, hide: bool) {
    for w in app.webview_windows().values() {
        let _ = w.set_content_protected(hide);
    }
}

/// Every few seconds while unlocked, pick up changes another computer made to
/// the vault file (a vault in a OneDrive folder) and merge them in.
fn start_sync(app: AppHandle) {
    std::thread::Builder::new()
        .name("lockwell-sync".into())
        .spawn(move || loop {
            std::thread::sleep(Duration::from_secs(3));
            let st = app.state::<AppState>();
            match st.sync_now() {
                commands::SyncOutcome::Changed => {
                    let _ = tauri::Emitter::emit(&app, "vault-changed", "sync");
                }
                commands::SyncOutcome::KeyChanged => commands::lock_and_notify(&app, "changed-elsewhere"),
                commands::SyncOutcome::RolledBack => {
                    let _ = tauri::Emitter::emit(&app, "vault-changed", "sync");
                    let _ = tauri::Emitter::emit(&app, "vault-notice", commands::ROLLED_BACK);
                }
                commands::SyncOutcome::Nothing => {}
            }
        })
        .expect("start the sync thread");
}
