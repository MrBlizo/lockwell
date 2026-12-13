import { invoke } from "@tauri-apps/api/core";
import { guarded } from "./confirm.svelte";

export type ItemKind = "login" | "secure_note" | "credit_card" | "identity" | "api_credential";
export type FieldKind = "text" | "concealed" | "url" | "email" | "phone" | "date" | "month_year" | "totp";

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
  history: number;
  icon_host: string | null;
  attachments: string[];
  passkeys: string[];
  reprompt: boolean;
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

export interface VaultView {
  id: string;
  name: string;
  color: string;
}

export interface OneDriveStatus {
  account: string;
  name: string;
  folder: string;
  last_sync: number;
  pending_upload: boolean;
  signed_in: boolean;
}

export interface Status {
  has_vault: boolean;
  unlocked: boolean;
  biometric: { available: boolean; reason?: string | null };
  biometric_enabled: boolean;
  autofill: { supported: boolean; enabled: boolean; chrome?: boolean | null; passkeys_supported?: boolean; passkeys?: boolean };
  onedrive: OneDriveStatus | null;
  onedrive_signed_in: boolean;
  auto_lock_minutes: number;
  auto_update: boolean;
  version: string;
}

export interface Update {
  version: string;
  apk_url: string;
  sha256: string;
  size: number;
  page: string;
}

export interface Strength {
  score: number;
  crack_time: string;
  warning: string | null;
  suggestions: string[];
}

export interface DriveFile {
  drive_id: string;
  item_id: string;
  name: string;
  folder: string;
  modified: string;
  size: number;
  etag: string;
}

export type Outcome =
  | { result: "not_linked" }
  | { result: "busy" }
  | { result: "up_to_date" }
  | { result: "received"; changed: boolean }
  | { result: "sent"; changed: boolean }
  | { result: "rolled_back"; revision: number }
  | { result: "new_password" };

export type Linked = { result: "unlock" } | { result: "synced"; outcome: Outcome } | { result: "different_vault"; items_here: number };

export interface TotpView {
  code: string;
  period: number;
  remaining: number;
}

export type GenerateRequest =
  | { kind: "password"; length: number; lowercase: boolean; uppercase: boolean; digits: boolean; symbols: boolean; exclude_lookalikes: boolean }
  | { kind: "passphrase"; words: number; separator: string; capitalize: boolean; include_number: boolean }
  | { kind: "pin"; length: number };

export const api = {
  status: () => invoke<Status>("status"),
  passwordStrength: (password: string) => invoke<Strength>("password_strength", { password }),
  createVault: (password: string) => invoke<void>("create_vault", { password }),
  unlock: (password: string) => invoke<void>("unlock", { password }),
  unlockFingerprint: () => invoke<void>("unlock_fingerprint"),
  lock: () => invoke<void>("lock"),
  appHidden: () => invoke<void>("app_hidden"),
  appVisible: () => invoke<boolean>("app_visible"),
  fingerprintEnable: () => invoke<void>("fingerprint_enable"),
  fingerprintDisable: () => invoke<void>("fingerprint_disable"),
  vaults: () => invoke<VaultView[]>("vaults"),
  items: () => invoke<ItemSummary[]>("items"),
  item: (id: string) => invoke<ItemView>("item", { id }),
  reveal: (itemId: string, fieldId: string) => guarded(itemId, () => invoke<string>("reveal", { itemId, fieldId })),
  copyField: (itemId: string, fieldId: string) => guarded(itemId, () => invoke<void>("copy_field", { itemId, fieldId })),
  copyText: (text: string, sensitive: boolean) => invoke<void>("copy_text", { text, sensitive }),
  updateCheck: () => invoke<Update | null>("update_check"),
  openPasskeySettings: () => invoke<void>("open_passkey_settings"),
  updateInstall: (url: string, sha256: string) => invoke<void>("update_install", { url, sha256 }),
  setAutoUpdate: (on: boolean) => invoke<void>("set_auto_update", { on }),
  totp: (itemId: string) => invoke<TotpView | null>("totp_code", { itemId }),
  template: (kind: ItemKind) => invoke<{ key: string; label: string; kind: FieldKind }[]>("item_template", { kind }),
  saveItem: (input: ItemInput) => (input.id ? guarded(input.id, () => invoke<string>("save_item", { input })) : invoke<string>("save_item", { input })),
  trashItem: (id: string) => invoke<void>("trash_item", { id }),
  restoreItem: (id: string) => invoke<void>("restore_item", { id }),
  deleteItem: (id: string) => invoke<void>("delete_item", { id }),
  setFavorite: (id: string, favorite: boolean) => invoke<void>("set_favorite", { id, favorite }),
  generate: (request: GenerateRequest) => invoke<string>("generate", { request }),
  setAutoLock: (minutes: number) => invoke<void>("set_auto_lock", { minutes }),
  openAutofillSettings: () => invoke<void>("open_autofill_settings"),
  openChromeAutofillSettings: () => invoke<void>("open_chrome_autofill_settings"),
  openWebsite: (url: string) => invoke<void>("open_website", { url }),
  oneDriveSignIn: () => invoke<void>("onedrive_sign_in"),
  oneDriveFiles: () => invoke<DriveFile[]>("onedrive_files"),
  oneDriveLink: (file: DriveFile, replace: boolean) => invoke<Linked>("onedrive_link", { file, replace }),
  oneDriveCreate: () => invoke<Outcome>("onedrive_create"),
  oneDriveSync: () => invoke<Outcome>("onedrive_sync"),
  oneDriveNewPassword: (password: string) => invoke<Outcome>("onedrive_new_password", { password }),
  oneDriveSignOut: () => invoke<void>("onedrive_sign_out"),
};

export function message(e: unknown): string {
  if (typeof e === "string") return e;
  if (e && typeof e === "object" && "message" in e) return String((e as { message: unknown }).message);
  return "Something went wrong.";
}

export const kindLabel: Record<ItemKind, string> = {
  login: "Login",
  secure_note: "Secure note",
  credit_card: "Credit card",
  identity: "Identity",
  api_credential: "API credential",
};

export const kindIcon: Record<ItemKind, string> = {
  login: "login",
  secure_note: "note",
  credit_card: "card",
  identity: "identity",
  api_credential: "api",
};

export function ago(secs: number): string {
  if (!secs) return "never";
  const d = Math.max(0, Date.now() / 1000 - secs);
  if (d < 60) return "just now";
  if (d < 3600) return `${Math.floor(d / 60)} min ago`;
  if (d < 86400) return `${Math.floor(d / 3600)} h ago`;
  return new Date(secs * 1000).toLocaleDateString();
}
