//! Quick Access: Ctrl+Shift+Space opens a small search box over any app to
//! find an item and copy its username, password or one-time code.

use crate::commands::{AppState, Res};
use lockwell_core::totp;
use lockwell_core::vault::{now, FieldKind};
use tauri::{AppHandle, Emitter, Manager, State, WebviewUrl, WebviewWindowBuilder};
use tauri_plugin_global_shortcut::{Code, GlobalShortcutExt, Modifiers, Shortcut, ShortcutState};
use zeroize::Zeroizing;

pub const LABEL: &str = "quick";

pub fn shortcut() -> Shortcut {
    Shortcut::new(Some(Modifiers::CONTROL | Modifiers::SHIFT), Code::Space)
}

/// The plugin, with Lockwell's handler for its one shortcut.
pub fn plugin() -> tauri::plugin::TauriPlugin<tauri::Wry> {
    tauri_plugin_global_shortcut::Builder::new()
        .with_handler(|app, sc, event| {
            if event.state() == ShortcutState::Pressed && *sc == shortcut() {
                show(app);
            }
        })
        .build()
}

/// Turn the shortcut on or off. Returns an error when another app already uses it.
pub fn set_enabled(app: &AppHandle, on: bool) -> Result<(), String> {
    let gs = app.global_shortcut();
    let registered = gs.is_registered(shortcut());
    if on && !registered {
        gs.register(shortcut()).map_err(|e| format!("Ctrl+Shift+Space couldn't be used ({e}). Another app may already use it."))?;
    } else if !on && registered {
        let _ = gs.unregister(shortcut());
    }
    Ok(())
}

pub fn show(app: &AppHandle) {
    if let Some(w) = app.get_webview_window(LABEL) {
        let _ = w.center();
        let _ = w.show();
        let _ = w.set_focus();
        let _ = app.emit_to(LABEL, "quick-shown", ());
        return;
    }
    let hide = app.state::<AppState>().settings().hide_from_capture;
    let _ = WebviewWindowBuilder::new(app, LABEL, WebviewUrl::App("index.html#quick".into()))
        .title("Lockwell Quick Access")
        .inner_size(640.0, 440.0)
        .resizable(false)
        .decorations(false)
        .transparent(true)
        .shadow(true)
        .always_on_top(true)
        .skip_taskbar(true)
        .center()
        .incognito(true)
        .content_protected(hide)
        .focused(true)
        .build();
}

#[tauri::command]
pub async fn quick_hide(app: AppHandle) -> Res<()> {
    if let Some(w) = app.get_webview_window(LABEL) {
        let _ = w.hide();
    }
    Ok(())
}

/// Bring the main window forward (to unlock, or to see an item in full).
#[tauri::command]
pub async fn quick_open_main(app: AppHandle) -> Res<()> {
    if let Some(w) = app.get_webview_window(LABEL) {
        let _ = w.hide();
    }
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
    Ok(())
}

/// Copy an item's username, password (main secret) or current one-time code.
#[tauri::command]
pub async fn quick_copy(app: AppHandle, state: State<'_, AppState>, item_id: String, what: String) -> Res<u32> {
    let value = state.with_vault(false, |v| {
        let item = v.item(&item_id).map_err(|e| e.to_string())?;
        if what != "username" {
            state.check_reprompt(item)?;
        }
        let value = match what.as_str() {
            "username" => item.field_value("username").to_string(),
            "password" => item.primary_secret().map(|f| f.value.clone()).unwrap_or_default(),
            "code" => item
                .fields
                .iter()
                .find(|f| f.kind == FieldKind::Totp && !f.value.is_empty())
                .and_then(|f| totp::parse(&f.value))
                .map(|cfg| totp::totp_at(&cfg, now()))
                .unwrap_or_default(),
            _ => return Err("Unknown field.".into()),
        };
        if value.is_empty() {
            return Err(match what.as_str() {
                "username" => "This item has no username.",
                "code" => "This item has no one-time code.",
                _ => "This item has nothing to copy.",
            }
            .into());
        }
        Ok(Zeroizing::new(value))
    })?;
    state.copy(&app, &value)
}
