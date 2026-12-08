//! Lockwell's core: everything that touches secrets, with no window, network
//! or operating-system code. The desktop app and the browser bridge both use it.

pub mod breach;
pub mod bridge;
pub mod cxf;
pub mod demo;
pub mod generator;
pub mod health;
pub mod import;
pub mod kdbx;
pub mod matching;
pub mod passkey;
pub mod phishing;
pub mod siteicon;
pub mod totp;
pub mod vault;
