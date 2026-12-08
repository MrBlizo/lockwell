//! `lockwell-host.exe`: the program a browser starts for the Lockwell
//! extension (Chrome "native messaging"). It reads one framed JSON message
//! from the extension on stdin, passes it to the running Lockwell desktop app
//! over a private named pipe, and writes the answer back on stdout.
//!
//! It holds no keys and stores nothing. If Lockwell isn't running it answers
//! `not_running`, and it refuses to talk to any pipe server that isn't
//! `lockwell.exe` from its own folder.
#![cfg_attr(windows, windows_subsystem = "console")]

use lockwell_core::bridge::{self, Envelope, ErrorCode, HostEnvelope, Response};
use std::io::{self, Write};

fn reply(out: &mut impl Write, r: &Response) -> io::Result<()> {
    bridge::write_frame(out, &serde_json::to_vec(r).unwrap_or_default())
}

/// Who started the host: Chrome-family browsers pass the extension's origin
/// (`chrome-extension://<id>/`); Firefox passes the manifest path and then the
/// extension's id.
fn caller() -> String {
    let args: Vec<String> = std::env::args().skip(1).collect();
    args.iter()
        .find(|a| a.starts_with("chrome-extension://"))
        .or_else(|| args.iter().find(|a| a.as_str() == bridge::FIREFOX_EXTENSION_ID))
        .cloned()
        .unwrap_or_default()
}

/// Start lockwell.exe from the host's own folder.
#[cfg(windows)]
fn launch() -> Response {
    use std::os::windows::process::CommandExt;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    let Ok(exe) = lockwell_winpipe::expected_peer("lockwell.exe") else {
        return Response::error(ErrorCode::Internal, "Couldn't find Lockwell.");
    };
    match std::process::Command::new(&exe).creation_flags(DETACHED_PROCESS).spawn() {
        Ok(_) => Response::Launched,
        Err(e) => Response::error(ErrorCode::Internal, format!("Couldn't start Lockwell: {e}")),
    }
}

#[cfg(not(windows))]
fn launch() -> Response {
    Response::error(ErrorCode::NotRunning, "The Lockwell browser bridge is only available on Windows.")
}

#[cfg(windows)]
fn forward(env: &HostEnvelope) -> Response {
    use lockwell_winpipe as wp;
    let name = match wp::current_user_sid() {
        Ok(sid) => bridge::pipe_name(&sid),
        Err(e) => return Response::error(ErrorCode::Internal, format!("Couldn't read the Windows user: {e}")),
    };
    let mut conn = match wp::connect(&name, 3000) {
        Ok(c) => c,
        Err(_) => return Response::error(ErrorCode::NotRunning, "Lockwell isn't running. Open Lockwell on this computer."),
    };
    // Only talk to the real Lockwell from this folder.
    let expected = wp::expected_peer("lockwell.exe");
    match (conn.server_path(), expected) {
        (Ok(server), Ok(want)) if wp::same_path(&server, &want) => {}
        _ => return Response::error(ErrorCode::Denied, "Another program is answering for Lockwell. Restart Lockwell."),
    }
    let body = serde_json::to_vec(env).unwrap_or_default();
    if bridge::write_frame(&mut conn.file, &body).is_err() {
        return Response::error(ErrorCode::NotRunning, "Lockwell closed the connection.");
    }
    match bridge::read_frame(&mut conn.file).ok().and_then(|b| serde_json::from_slice::<Response>(&b).ok()) {
        Some(r) => r,
        None => Response::error(ErrorCode::Internal, "Lockwell sent an answer that couldn't be read."),
    }
}

#[cfg(not(windows))]
fn forward(_env: &HostEnvelope) -> Response {
    Response::error(ErrorCode::NotRunning, "The Lockwell browser bridge is only available on Windows.")
}

fn main() {
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let extension = caller();
    // Chrome's sendNativeMessage sends one message per process; keep serving
    // until stdin closes in case a port is used instead.
    while let Ok(frame) = bridge::read_frame(&mut input) {
        let r = match serde_json::from_slice::<Envelope>(&frame) {
            Ok(msg) if bridge::allowed_extension(&extension) => match msg.req {
                bridge::Request::Launch => launch(),
                _ => forward(&HostEnvelope { extension: extension.clone(), msg }),
            },
            Ok(_) => Response::error(ErrorCode::Denied, "This extension isn't allowed to use Lockwell."),
            Err(_) => Response::error(ErrorCode::BadRequest, "The request couldn't be read."),
        };
        if reply(&mut out, &r).is_err() {
            break;
        }
    }
}
