// Typed wrappers around Lockwell's Rust commands. The window never holds keys;
// concealed values arrive only through `revealField`, one at a time.
import { invoke } from "@tauri-apps/api/core";
import { guarded } from "./reprompt.svelte";

export type ItemKind = "login" | "secure_note" | "credit_card" | "identity" | "api_credential";
export type FieldKind = "text" | "concealed" | "url" | "email" | "phone" | "date" | "month_year" | "totp";

export interface PairedBrowser {
  name: string;
  key_hash: string;
  added: number;
  last_used: number;
}

export interface Settings {
  theme: "system" | "light" | "dark";
  autolock_minutes: number;
  lock_on_system_lock: boolean;
  lock_on_minimize: boolean;
  clipboard_clear_seconds: number;
  browser_integration: boolean;
  breach_check: boolean;
  site_icons: boolean;
  auto_update: boolean;
  generator: GeneratorPrefs;
  hide_from_capture: boolean;
  start_with_windows: boolean;
  close_to_tray: boolean;
  tray_notice_shown: boolean;
  watchtower: boolean;
  vault_folder: string;
  quick_access: boolean;
  paired_browsers: PairedBrowser[];
}

export interface UpdateInfo {
  version: string;
  current: string;
  notes: string;
}

export interface Status {
  state: "setup" | "locked" | "unlocked" | "missing";
  demo: boolean;
  settings: Settings;
  location: string;
  quick_unlock: boolean;
}

export interface VaultMeta {
  id: string;
  name: string;
  color: string;
}

export interface ItemSummary {
  id: string;
  vault_id: string;
  kind: ItemKind;
  title: string;
  subtitle: string;
  urls: string[];
  icon_host: string | null;
  tags: string[];
  favorite: boolean;
  updated: number;
  trashed: number;
  has_totp: boolean;
  has_password: boolean;
  reprompt: boolean;
}

export interface FieldView {
  id: string;
  key: string;
  label: string;
  kind: FieldKind;
  value: string | null;
  has_value: boolean;
}

export interface ItemView {
  id: string;
  vault_id: string;
  kind: ItemKind;
  title: string;
  favorite: boolean;
  tags: string[];
  notes: string;
  fields: FieldView[];
  created: number;
  updated: number;
  password_changed: number;
  trashed: number;
  history: { index: number; replaced: number }[];
  icon_host: string | null;
  attachments: AttachmentView[];
  passkeys: PasskeyView[];
  reprompt: boolean;
}

export interface AttachmentView {
  id: string;
  name: string;
  size: number;
  added: number;
}

export interface FieldInput {
  id: string | null;
  key: string;
  label: string;
  kind: FieldKind;
  value: string | null;
}

export interface ItemInput {
  id: string | null;
  vault_id: string;
  kind: ItemKind;
  title: string;
  favorite: boolean;
  tags: string[];
  notes: string;
  fields: FieldInput[];
  reprompt: boolean;
}

export interface Strength {
  score: number;
  guesses_log10: number;
  crack_time: string;
  warning: string;
  suggestions: string[];
}

export interface PasswordOptions {
  length: number;
  lowercase: boolean;
  uppercase: boolean;
  digits: boolean;
  symbols: boolean;
  exclude_lookalikes: boolean;
  min_digits: number;
  min_symbols: number;
  symbol_set: string;
  exclude: string;
  start_with_letter: boolean;
}

export interface PassphraseOptions {
  words: number;
  separator: string;
  capitalize: boolean;
  include_number: boolean;
  include_symbol: boolean;
}

export interface GeneratorPrefs {
  mode: "random" | "passphrase" | "pin";
  password: PasswordOptions;
  passphrase: PassphraseOptions;
  pin_length: number;
}

export interface HealthEntry {
  id: string;
  title: string;
  subtitle: string;
  kind: ItemKind;
  detail: string;
}

export interface HealthReport {
  checked: number;
  score: number;
  weak: HealthEntry[];
  reused: { count: number; items: HealthEntry[] }[];
  old: HealthEntry[];
  /** The first item of each group is the one kept. */
  duplicates: { items: HealthEntry[] }[];
}

export interface TotpView {
  code: string;
  period: number;
  remaining: number;
}

export interface BreachReport {
  checked: number;
  breached: HealthEntry[];
}

export interface InstalledBrowser {
  id: string;
  name: string;
  exe: string;
}

export interface ExtensionSetup {
  folder: string;
}

export interface BridgeStatus {
  supported: boolean;
  host_found: boolean;
  browsers: { name: string; registered: boolean }[];
  extension_id: string;
  error: string | null;
}

export interface PairRequest {
  id: string;
  client: string;
  code: string;
}

export type CsvSource = "auto" | "one_password" | "bitwarden" | "chrome" | "firefox";

export interface PasskeyView {
  credential_id: string;
  rp_id: string;
  user_name: string;
  created: number;
}

export interface ImportSummary {
  imported: number;
  skipped: number;
  files: number;
  files_too_large: number;
}

export interface EmergencyKitInfo {
  vault_id: string;
  folder: string;
  custom_folder: boolean;
  created: number;
  computer: string;
}

export const api = {
  status: () => invoke<Status>("status"),
  strength: (password: string) => invoke<Strength>("password_strength", { password }),
  createAccount: (password: string) => invoke<void>("create_account", { password }),
  unlock: (password: string) => invoke<void>("unlock", { password }),
  unlockWithHello: () => invoke<void>("unlock_with_hello"),
  joinVaultFolder: (folder: string) => invoke<void>("join_vault_folder", { folder }),
  emergencyKit: () => invoke<EmergencyKitInfo>("emergency_kit"),
  lock: () => invoke<void>("lock"),
  changeMasterPassword: (current: string, next: string) =>
    invoke<{ quick_unlock_reset: boolean }>("change_master_password", { current, new: next }),
  helloStatus: () => invoke<{ available: boolean; enabled: boolean }>("hello_status"),
  helloEnable: () => invoke<void>("hello_enable"),
  helloDisable: () => invoke<void>("hello_disable"),

  listVaults: () => invoke<VaultMeta[]>("list_vaults"),
  createVault: (name: string) => invoke<VaultMeta>("create_vault", { name }),
  renameVault: (id: string, name: string) => invoke<void>("rename_vault", { id, name }),
  deleteVault: (id: string, moveTo: string | null = null) => invoke<void>("delete_vault", { id, moveTo }),

  listItems: () => invoke<ItemSummary[]>("list_items"),
  listTrash: () => invoke<ItemSummary[]>("list_trash"),
  getItem: (id: string) => invoke<ItemView>("get_item", { id }),
  newItem: (kind: ItemKind, vaultId: string) => invoke<ItemView>("new_item", { kind, vaultId }),
  revealField: (itemId: string, fieldId: string) => guarded(itemId, () => invoke<string>("reveal_field", { itemId, fieldId })),
  copyField: (itemId: string, fieldId: string) => guarded(itemId, () => invoke<number>("copy_field", { itemId, fieldId })),
  copyPrimary: (itemId: string) => guarded(itemId, () => invoke<number>("copy_primary", { itemId })),
  copyText: (text: string) => invoke<number>("copy_text", { text }),
  totp: (itemId: string) => invoke<TotpView | null>("totp_code", { itemId }),
  saveItem: (input: ItemInput) => (input.id ? guarded(input.id, () => invoke<string>("save_item", { input })) : invoke<string>("save_item", { input })),
  deleteItem: (id: string) => invoke<void>("delete_item", { id }),
  restoreItem: (id: string) => invoke<void>("restore_item", { id }),
  deleteForever: (id: string) => invoke<void>("delete_forever", { id }),
  emptyTrash: () => invoke<number>("empty_trash"),
  setFavorite: (id: string, favorite: boolean) => invoke<void>("set_favorite", { id, favorite }),
  moveItem: (id: string, vaultId: string) => invoke<void>("move_item", { id, vaultId }),
  duplicateItem: (id: string, vaultId: string) => invoke<string>("duplicate_item", { id, vaultId }),
  revealHistory: (itemId: string, index: number) => guarded(itemId, () => invoke<string>("reveal_history", { itemId, index })),
  copyHistory: (itemId: string, index: number) => guarded(itemId, () => invoke<number>("copy_history", { itemId, index })),
  openUrl: (url: string) => invoke<void>("open_url", { url }),

  generatePassword: (options: PasswordOptions) => invoke<string>("generate_password", { options }),
  generatePassphrase: (options: PassphraseOptions) => invoke<string>("generate_passphrase", { options }),
  generatePin: (length: number) => invoke<string>("generate_pin", { length }),
  health: () => invoke<HealthReport>("health_report"),
  mergeDuplicates: (groups: string[][]) => invoke<number>("merge_duplicates", { groups }),
  breachCheck: () => invoke<BreachReport>("breach_check"),
  updateStatus: () => invoke<{ version: string; enabled: boolean; store?: boolean }>("update_status"),
  updateCheck: () => invoke<UpdateInfo | null>("update_check"),
  updateInstall: () => invoke<void>("update_install"),
  vaultLocation: () => invoke<{ folder: string; default_folder: string; custom: boolean }>("vault_location"),
  moveVault: (folder: string | null, useExisting = false) => invoke<{ switched: boolean }>("move_vault", { folder, useExisting }),
  resetVaultLocation: () => invoke<void>("reset_vault_location"),
  attachmentAdd: (itemId: string, path: string) => invoke<AttachmentView[]>("attachment_add", { itemId, path }),
  attachmentSave: (itemId: string, attachmentId: string, dest: string) => invoke<void>("attachment_save", { itemId, attachmentId, dest }),
  attachmentDelete: (itemId: string, attachmentId: string) => invoke<AttachmentView[]>("attachment_delete", { itemId, attachmentId }),
  siteIconsCached: (hosts: string[]) => invoke<Record<string, string>>("site_icons_cached", { hosts }),
  siteIconsFetch: (hosts: string[]) => invoke<Record<string, string>>("site_icons_fetch", { hosts }),

  importCsv: (path: string, source: CsvSource, vaultId: string) =>
    invoke<{ imported: number; skipped: number; detected: CsvSource }>("import_csv", { path, source, vaultId }),
  exportBackup: (path: string, password: string) => invoke<number>("export_backup", { path, password }),
  importKdbx: (path: string, password: string, keyfile: string | null, vaultId: string) =>
    invoke<ImportSummary>("import_kdbx", { path, password, keyfile, vaultId }),
  importCxf: (path: string, vaultId: string) => invoke<ImportSummary>("import_cxf", { path, vaultId }),
  exportCxf: (path: string) => invoke<number>("export_cxf", { path }),
  passkeyDelete: (itemId: string, credentialId: string) => invoke<void>("passkey_delete", { itemId, credentialId }),
  importBackup: (path: string, password: string) => invoke<number>("import_backup", { path, password }),

  getSettings: () => invoke<Settings>("get_settings"),
  setSettings: (settings: Settings) => invoke<Settings>("set_settings", { settings }),
  kdfInfo: () => invoke<{ memory_kib: number; iterations: number; parallelism: number }>("kdf_info"),

  browsersStatus: () => invoke<BridgeStatus>("browsers_status"),
  browsersRegister: () => invoke<BridgeStatus>("browsers_register"),
  browsersUnregister: () => invoke<BridgeStatus>("browsers_unregister"),
  browsersInstalled: () => invoke<InstalledBrowser[]>("browsers_installed"),
  extensionAdd: (browser: string) => invoke<ExtensionSetup>("extension_add", { browser }),
  browserRevoke: (keyHash: string) => invoke<Settings>("browser_revoke", { keyHash }),
  pairDecide: (id: string, approve: boolean) => invoke<void>("pair_decide", { id, approve }),
  pendingPairs: () => invoke<PairRequest[]>("pending_pairs"),
};

export const KIND_LABEL: Record<ItemKind, string> = {
  login: "Login",
  secure_note: "Secure Note",
  credit_card: "Credit Card",
  identity: "Identity",
  api_credential: "API Credential",
};

export const KIND_PLURAL: Record<ItemKind, string> = {
  login: "Logins",
  secure_note: "Secure Notes",
  credit_card: "Credit Cards",
  identity: "Identities",
  api_credential: "API Credentials",
};

export const KINDS: ItemKind[] = ["login", "secure_note", "credit_card", "identity", "api_credential"];

export function errText(e: unknown): string {
  if (typeof e === "string") return e;
  if (e && typeof e === "object" && "message" in e) return String((e as { message: unknown }).message);
  return "Something went wrong.";
}

export function relativeDays(secs: number): string {
  if (!secs) return "—";
  const days = Math.floor((Date.now() / 1000 - secs) / 86400);
  if (days <= 0) return "today";
  if (days === 1) return "yesterday";
  if (days < 30) return `${days} days ago`;
  return formatDate(secs);
}

export function formatDate(secs: number): string {
  if (!secs) return "—";
  return new Date(secs * 1000).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}
