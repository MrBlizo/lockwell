// Updates from Lockwell's GitHub releases: checked once a day while the app is
// open (when turned on in Settings), or on request.
import { api, message, type Update } from "./api";
import { show } from "./toast.svelte";

export const updates = $state<{ available: Update | null; checking: boolean; installing: boolean }>({
  available: null,
  checking: false,
  installing: false,
});

const KEY = "lockwell.update-checked";
const DAY = 24 * 60 * 60 * 1000;

function lastCheck(): number {
  try {
    return Number(localStorage.getItem(KEY) || 0);
  } catch {
    return 0;
  }
}

export async function checkUpdates(manual = false) {
  if (updates.checking) return;
  if (!manual && Date.now() - lastCheck() < DAY) return;
  updates.checking = true;
  try {
    updates.available = await api.updateCheck();
    try {
      localStorage.setItem(KEY, String(Date.now()));
    } catch {
      // Not kept: it checks again next time.
    }
    if (manual && !updates.available) show("Lockwell is up to date");
  } catch (e) {
    if (manual) show(message(e), true);
  } finally {
    updates.checking = false;
  }
}

export async function installUpdate() {
  const u = updates.available;
  if (!u || updates.installing) return;
  updates.installing = true;
  try {
    await api.updateInstall(u.apk_url, u.sha256);
  } catch (e) {
    show(message(e), true);
  } finally {
    updates.installing = false;
  }
}
