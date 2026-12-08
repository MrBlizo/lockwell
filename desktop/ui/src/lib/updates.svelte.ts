// Lockwell's own updates, shared by the banner and the Settings page.
import { api, errText, type UpdateInfo } from "./api";

export const updates = $state({
  version: "",
  enabled: false,
  store: false,
  available: null as UpdateInfo | null,
  dismissed: false,
  checking: false,
  installing: false,
  message: "",
});

export async function loadUpdateStatus() {
  try {
    const s = await api.updateStatus();
    updates.version = s.version;
    updates.enabled = s.enabled;
    updates.store = !!s.store;
  } catch {
    // Older back end or demo: no updates.
  }
}

export function announce(info: UpdateInfo) {
  updates.available = info;
  updates.dismissed = false;
}

export async function checkForUpdates() {
  updates.checking = true;
  updates.message = "";
  try {
    const info = await api.updateCheck();
    if (info) announce(info);
    else updates.message = "Lockwell is up to date.";
  } catch (e) {
    updates.message = errText(e);
  } finally {
    updates.checking = false;
  }
}

export async function installUpdate() {
  updates.installing = true;
  updates.message = "";
  try {
    await api.updateInstall();
  } catch (e) {
    updates.message = errText(e);
    updates.installing = false;
  }
}
