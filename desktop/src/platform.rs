//! Windows integration: a clipboard that keeps secrets out of clipboard
//! history and cloud sync, system idle time, lock/sleep/minimise
//! notifications, and the window picture used by `--screenshot`.

use std::sync::OnceLock;

/// Why the vault locked itself.
pub type LockCallback = Box<dyn Fn(&'static str) + Send + Sync>;
static ON_SYSTEM_EVENT: OnceLock<LockCallback> = OnceLock::new();

#[cfg(windows)]
mod win {
    use super::ON_SYSTEM_EVENT;
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{GlobalFree, HWND, LPARAM, LRESULT, RECT, WPARAM};
    use windows_sys::Win32::Graphics::Gdi::*;
    use windows_sys::Win32::Storage::Xps::PrintWindow;
    use windows_sys::Win32::System::DataExchange::*;
    use windows_sys::Win32::System::Memory::*;
    use windows_sys::Win32::System::RemoteDesktop::WTSRegisterSessionNotification;
    use windows_sys::Win32::System::SystemInformation::GetTickCount;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
    use windows_sys::Win32::UI::Shell::{DefSubclassProc, SetWindowSubclass};
    use windows_sys::Win32::UI::WindowsAndMessaging::GetClientRect;
    use zeroize::Zeroizing;

    const CF_UNICODETEXT: u32 = 13;
    const GMEM_MOVEABLE: u32 = 0x0002;
    const WM_SIZE: u32 = 0x0005;
    const SIZE_MINIMIZED: usize = 1;
    const WM_POWERBROADCAST: u32 = 0x0218;
    const PBT_APMSUSPEND: usize = 0x0004;
    const WM_WTSSESSION_CHANGE: u32 = 0x02B1;
    const WTS_SESSION_LOCK: usize = 0x7;
    const NOTIFY_FOR_THIS_SESSION: u32 = 0;
    const PW_CLIENTONLY_RENDERFULLCONTENT: u32 = 0x1 | 0x2;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe fn global_from(bytes: &[u8]) -> *mut c_void {
        let h = GlobalAlloc(GMEM_MOVEABLE, bytes.len().max(1));
        if h.is_null() {
            return h;
        }
        let p = GlobalLock(h) as *mut u8;
        if !p.is_null() {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len());
            GlobalUnlock(h);
        }
        h
    }

    unsafe fn open_clipboard(owner: HWND) -> bool {
        for _ in 0..10 {
            if OpenClipboard(owner) != 0 {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(15));
        }
        false
    }

    /// Put text on the clipboard, marked so Windows keeps it out of clipboard
    /// history (Win+V), cloud clipboard sync and clipboard monitors.
    /// Returns the clipboard sequence number so it can be cleared later only if
    /// nothing else was copied since.
    pub fn copy_secret(owner: isize, text: &str) -> Result<u32, String> {
        let mut utf16: Zeroizing<Vec<u16>> = Zeroizing::new(text.encode_utf16().collect());
        utf16.push(0);
        unsafe {
            let hwnd = owner as HWND;
            if !open_clipboard(hwnd) {
                return Err("The clipboard is busy. Try again.".into());
            }
            EmptyClipboard();
            let bytes = std::slice::from_raw_parts(utf16.as_ptr() as *const u8, utf16.len() * 2);
            let h = global_from(bytes);
            let ok = !h.is_null() && !SetClipboardData(CF_UNICODETEXT, h).is_null();
            if !ok && !h.is_null() {
                GlobalFree(h);
            }
            let zero: [u8; 4] = 0u32.to_le_bytes();
            for (name, data) in [
                ("ExcludeClipboardContentFromMonitorProcessing", &zero[..1]),
                ("CanIncludeInClipboardHistory", &zero[..]),
                ("CanUploadToCloudClipboard", &zero[..]),
            ] {
                let fmt = RegisterClipboardFormatW(wide(name).as_ptr());
                if fmt != 0 {
                    let g = global_from(data);
                    if !g.is_null() && SetClipboardData(fmt, g).is_null() {
                        GlobalFree(g);
                    }
                }
            }
            CloseClipboard();
            if !ok {
                return Err("Couldn't copy to the clipboard.".into());
            }
            Ok(GetClipboardSequenceNumber())
        }
    }

    /// Empty the clipboard if it still holds what Lockwell put there.
    pub fn clear_clipboard_if(owner: isize, seq: u32) -> bool {
        unsafe {
            if GetClipboardSequenceNumber() != seq {
                return false;
            }
            if open_clipboard(owner as HWND) {
                EmptyClipboard();
                CloseClipboard();
                return true;
            }
        }
        false
    }

    /// Milliseconds since the last keyboard or mouse input anywhere on the system.
    pub fn idle_ms() -> u64 {
        unsafe {
            let mut info = LASTINPUTINFO { cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32, dwTime: 0 };
            if GetLastInputInfo(&mut info) == 0 {
                return 0;
            }
            GetTickCount().wrapping_sub(info.dwTime) as u64
        }
    }

    unsafe extern "system" fn subclass_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
        _id: usize,
        _data: usize,
    ) -> LRESULT {
        let reason = match msg {
            WM_WTSSESSION_CHANGE if wparam == WTS_SESSION_LOCK => Some("system-lock"),
            WM_POWERBROADCAST if wparam == PBT_APMSUSPEND => Some("sleep"),
            WM_SIZE if wparam == SIZE_MINIMIZED => Some("minimize"),
            _ => None,
        };
        if let (Some(r), Some(cb)) = (reason, ON_SYSTEM_EVENT.get()) {
            cb(r);
        }
        DefSubclassProc(hwnd, msg, wparam, lparam)
    }

    pub fn watch_window(hwnd: isize) {
        unsafe {
            let h = hwnd as HWND;
            WTSRegisterSessionNotification(h, NOTIFY_FOR_THIS_SESSION);
            SetWindowSubclass(h, Some(subclass_proc), 0x4C4B_574C, 0);
        }
    }

    /// Picture of the window's client area as RGBA rows (width, height, pixels).
    pub fn capture_window(hwnd: isize) -> Option<(u32, u32, Vec<u8>)> {
        unsafe {
            let h = hwnd as HWND;
            let mut rc: RECT = std::mem::zeroed();
            if GetClientRect(h, &mut rc) == 0 {
                return None;
            }
            let (w, ht) = (rc.right - rc.left, rc.bottom - rc.top);
            if w <= 0 || ht <= 0 {
                return None;
            }
            let screen = GetDC(h);
            let mem = CreateCompatibleDC(screen);
            let bmp = CreateCompatibleBitmap(screen, w, ht);
            let old = SelectObject(mem, bmp);
            let printed = PrintWindow(h, mem, PW_CLIENTONLY_RENDERFULLCONTENT) != 0;
            let mut info: BITMAPINFO = std::mem::zeroed();
            info.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
            info.bmiHeader.biWidth = w;
            info.bmiHeader.biHeight = -ht; // top-down rows
            info.bmiHeader.biPlanes = 1;
            info.bmiHeader.biBitCount = 32;
            info.bmiHeader.biCompression = BI_RGB;
            let mut buf = vec![0u8; (w * ht * 4) as usize];
            SelectObject(mem, old);
            let lines = GetDIBits(mem, bmp, 0, ht as u32, buf.as_mut_ptr() as *mut c_void, &mut info, DIB_RGB_COLORS);
            DeleteObject(bmp);
            DeleteDC(mem);
            ReleaseDC(h, screen);
            if !printed || lines == 0 {
                return None;
            }
            for px in buf.chunks_exact_mut(4) {
                px.swap(0, 2); // BGRA -> RGBA
                px[3] = 255;
            }
            Some((w as u32, ht as u32, buf))
        }
    }
}

/// Open an http(s) address in the default browser.
#[cfg(windows)]
pub fn open_in_browser(url: &str) -> Result<(), String> {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    let w = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
    let (verb, target) = (w("open"), w(url));
    let r = unsafe { ShellExecuteW(std::ptr::null_mut(), verb.as_ptr(), target.as_ptr(), std::ptr::null(), std::ptr::null(), SW_SHOWNORMAL) };
    if r as isize > 32 {
        Ok(())
    } else {
        Err("Couldn't open the browser.".into())
    }
}

#[cfg(not(windows))]
pub fn open_in_browser(url: &str) -> Result<(), String> {
    std::process::Command::new("xdg-open").arg(url).spawn().map(|_| ()).map_err(|e| format!("Couldn't open the browser: {e}"))
}

pub fn on_system_event(cb: LockCallback) {
    let _ = ON_SYSTEM_EVENT.set(cb);
}

#[cfg(windows)]
pub use win::{capture_window, clear_clipboard_if, copy_secret, idle_ms, watch_window};

#[cfg(not(windows))]
pub fn copy_secret(_owner: isize, _text: &str) -> Result<u32, String> {
    Err("Copying is only supported on Windows in this version.".into())
}
#[cfg(not(windows))]
pub fn clear_clipboard_if(_owner: isize, _seq: u32) -> bool {
    false
}
#[cfg(not(windows))]
pub fn idle_ms() -> u64 {
    0
}
#[cfg(not(windows))]
pub fn watch_window(_hwnd: isize) {}
#[cfg(not(windows))]
pub fn capture_window(_hwnd: isize) -> Option<(u32, u32, Vec<u8>)> {
    None
}

/// Save RGBA pixels as a PNG file.
pub fn save_png(path: &std::path::Path, w: u32, h: u32, rgba: &[u8]) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let file = std::fs::File::create(path).map_err(|e| e.to_string())?;
    let mut enc = png::Encoder::new(std::io::BufWriter::new(file), w, h);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    let mut writer = enc.write_header().map_err(|e| e.to_string())?;
    writer.write_image_data(rgba).map_err(|e| e.to_string())
}
