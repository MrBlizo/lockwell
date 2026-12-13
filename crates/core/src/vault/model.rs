//! Plain (decrypted) data model. These values exist only in memory while the
//! vault is unlocked and are wiped when dropped.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    #[default]
    Login,
    SecureNote,
    CreditCard,
    Identity,
    ApiCredential,
}

impl ItemKind {
    pub fn all() -> [ItemKind; 5] {
        [ItemKind::Login, ItemKind::SecureNote, ItemKind::CreditCard, ItemKind::Identity, ItemKind::ApiCredential]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldKind {
    Text,
    Concealed,
    Url,
    Email,
    Phone,
    Date,
    MonthYear,
    Totp,
}

impl FieldKind {
    /// Concealed values never leave the Rust core unless the person asks to
    /// see (or copy) that one field.
    pub fn is_secret(self) -> bool {
        matches!(self, FieldKind::Concealed | FieldKind::Totp)
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Field {
    pub id: String,
    /// Built-in role ("username", "password", "url", "otp", "number"...); empty for custom fields.
    #[serde(default)]
    pub key: String,
    pub label: String,
    #[zeroize(skip)]
    pub kind: FieldKind,
    #[serde(default)]
    pub value: String,
}

impl Field {
    pub fn new(key: &str, label: &str, kind: FieldKind, value: &str) -> Field {
        Field { id: new_id(), key: key.into(), label: label.into(), kind, value: value.into() }
    }
}

/// A value an item's main secret had before it was changed.
#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct HistoryEntry {
    pub value: String,
    /// When this value stopped being the current one (Unix seconds).
    pub replaced: u64,
}

/// How many earlier values of an item's main secret are kept.
pub const HISTORY_KEPT: usize = 10;
/// Items in the trash for longer than this are deleted for good when the vault is saved.
pub const TRASH_DAYS: u64 = 30;

#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Item {
    pub id: String,
    pub vault_id: String,
    #[zeroize(skip)]
    pub kind: ItemKind,
    pub title: String,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub fields: Vec<Field>,
    pub created: u64,
    pub updated: u64,
    /// When the main password/secret last changed (for the "old password" check).
    #[serde(default)]
    pub password_changed: u64,
    /// When the item was moved to the trash (Unix seconds); 0 when it isn't in the trash.
    #[serde(default)]
    pub trashed: u64,
    /// Earlier values of the main secret, newest first (at most [`HISTORY_KEPT`]).
    #[serde(default)]
    pub history: Vec<HistoryEntry>,
    /// Files attached to the item. Their contents are stored encrypted next to
    /// the vault (see [`crate::vault::Vault::seal_attachment`]).
    #[serde(default)]
    pub attachments: Vec<Attachment>,
    /// Passkeys (WebAuthn credentials) for this login's site.
    #[serde(default)]
    pub passkeys: Vec<Passkey>,
    /// "Ask again": showing, copying or filling this item's secrets needs
    /// Windows Hello, a fingerprint or the master password, even while unlocked.
    #[serde(default, skip_serializing_if = "is_false")]
    #[zeroize(skip)]
    pub reprompt: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// A passkey Lockwell made (or imported) for a website.
#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop, PartialEq, Eq)]
pub struct Passkey {
    /// The credential id the website knows it by (base64url, no padding).
    pub credential_id: String,
    /// The website it belongs to ("relying party"), such as `github.com`.
    pub rp_id: String,
    /// The website's own id for the account (base64url, no padding).
    pub user_handle: String,
    pub user_name: String,
    #[serde(default)]
    pub user_display_name: String,
    /// The P-256 private key, PKCS#8 DER, base64url without padding.
    pub private_key: String,
    pub created: u64,
    /// Signature counter. Lockwell's passkeys can be synced, so it stays 0.
    #[serde(default)]
    pub counter: u32,
}

impl std::fmt::Debug for Passkey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Passkey").field("rp_id", &self.rp_id).field("user_name", &self.user_name).field("private_key", &"<hidden>").finish()
    }
}

/// A file attached to an item (its name and size; the contents are separate).
#[derive(Clone, Debug, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop, PartialEq, Eq)]
pub struct Attachment {
    pub id: String,
    pub name: String,
    pub size: u64,
    pub added: u64,
}

/// Largest file that can be attached (bytes).
pub const MAX_ATTACHMENT: u64 = 25 * 1024 * 1024;

impl Item {
    pub fn field(&self, key: &str) -> Option<&Field> {
        self.fields.iter().find(|f| f.key == key)
    }
    pub fn field_value(&self, key: &str) -> &str {
        self.field(key).map(|f| f.value.as_str()).unwrap_or("")
    }
    /// The field the Health page and Ctrl+C treat as "the password".
    pub fn primary_secret(&self) -> Option<&Field> {
        let key = match self.kind {
            ItemKind::Login => "password",
            ItemKind::ApiCredential => "credential",
            ItemKind::CreditCard => "number",
            _ => return self.fields.iter().find(|f| f.kind == FieldKind::Concealed),
        };
        self.field(key)
    }
    pub fn is_trashed(&self) -> bool {
        self.trashed > 0
    }
    /// Remember `old` as an earlier value of the main secret (newest first, capped).
    pub fn push_history(&mut self, old: &str, replaced: u64) {
        if old.is_empty() || self.history.first().is_some_and(|h| h.value == old) {
            return;
        }
        self.history.insert(0, HistoryEntry { value: old.to_string(), replaced });
        self.history.truncate(HISTORY_KEPT);
    }
    pub fn urls(&self) -> Vec<String> {
        self.fields.iter().filter(|f| f.kind == FieldKind::Url && !f.value.is_empty()).map(|f| f.value.clone()).collect()
    }
    pub fn subtitle(&self) -> String {
        match self.kind {
            ItemKind::Login | ItemKind::ApiCredential => self.field_value("username").to_string(),
            ItemKind::CreditCard => {
                let n: String = self.field_value("number").chars().filter(|c| c.is_ascii_digit()).collect();
                if n.len() >= 4 { format!("\u{2022}\u{2022}\u{2022}\u{2022} {}",&n[n.len() - 4..]) } else { String::new() }
            }
            ItemKind::Identity => {
                let name = format!("{} {}", self.field_value("first_name"), self.field_value("last_name"));
                name.trim().to_string()
            }
            ItemKind::SecureNote => self.notes.lines().next().unwrap_or("").chars().take(60).collect(),
        }
    }
}

/// A named vault inside the Lockwell file (for example "Personal" or "Work").
#[derive(Clone, Debug, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultMeta {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub color: String,
}

pub fn new_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The built-in fields each kind starts with.
pub fn template(kind: ItemKind) -> Vec<Field> {
    use FieldKind::*;
    let f = |k: &str, l: &str, t: FieldKind| Field::new(k, l, t, "");
    match kind {
        ItemKind::Login => vec![
            f("username", "Username", Text),
            f("password", "Password", Concealed),
            f("url", "Website", Url),
            f("otp", "One-time password", Totp),
        ],
        ItemKind::SecureNote => vec![],
        ItemKind::CreditCard => vec![
            f("cardholder", "Cardholder name", Text),
            f("number", "Card number", Concealed),
            f("expiry", "Expiry date", MonthYear),
            f("cvv", "Security code", Concealed),
            f("pin", "PIN", Concealed),
        ],
        ItemKind::Identity => vec![
            f("first_name", "First name", Text),
            f("last_name", "Last name", Text),
            f("email", "Email", Email),
            f("phone", "Phone", Phone),
            f("address", "Street address", Text),
            f("city", "City", Text),
            f("region", "State / province", Text),
            f("postal_code", "Postal code", Text),
            f("country", "Country", Text),
            f("birthday", "Date of birth", Date),
        ],
        ItemKind::ApiCredential => vec![
            f("username", "Username", Text),
            f("credential", "Credential", Concealed),
            f("type", "Type", Text),
            f("hostname", "Host", Url),
            f("expires", "Expires", Date),
        ],
    }
}

// Debug output never shows values: a `{:?}` in a log line, error or panic
// message must not be able to print a password (security review, Dec 2026).
impl std::fmt::Debug for Field {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Field")
            .field("id", &self.id)
            .field("key", &self.key)
            .field("kind", &self.kind)
            .field("value", &format_args!("<{} chars hidden>", self.value.chars().count()))
            .finish()
    }
}

impl std::fmt::Debug for HistoryEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HistoryEntry").field("value", &format_args!("<hidden>")).field("replaced", &self.replaced).finish()
    }
}

impl std::fmt::Debug for Item {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Item")
            .field("id", &self.id)
            .field("vault_id", &self.vault_id)
            .field("kind", &self.kind)
            .field("fields", &self.fields)
            .field("notes", &format_args!("<hidden>"))
            .field("history", &self.history.len())
            .field("trashed", &self.trashed)
            .finish_non_exhaustive()
    }
}
