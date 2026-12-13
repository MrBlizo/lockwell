// "Ask again" items: a guarded command answers REPROMPT; the window shows the
// confirm dialog (Reprompt.svelte) and, once confirmed, runs the command again.
import { invoke } from "@tauri-apps/api/core";

export const REPROMPT = "lockwell:reprompt";

export interface ConfirmRequest {
  itemId: string;
  title: string;
  /// Set by the browser extension's requests: Lockwell fills once confirmed.
  fromBrowser: boolean;
  resolve: (ok: boolean) => void;
}

export const pending = $state<{ current: ConfirmRequest | null }>({ current: null });

/** Ask the person to confirm it's them for one item. */
export function askConfirm(itemId: string, title = "", fromBrowser = false): Promise<boolean> {
  // Asked again for the same item: keep the open dialog.
  if (pending.current?.itemId === itemId) {
    const prev = pending.current;
    prev.fromBrowser ||= fromBrowser;
    return new Promise((resolve) => {
      const before = prev.resolve;
      prev.resolve = (ok) => {
        before(ok);
        resolve(ok);
      };
    });
  }
  pending.current?.resolve(false);
  return new Promise((resolve) => {
    pending.current = { itemId, title, fromBrowser, resolve };
  });
}

export function finish(ok: boolean) {
  const p = pending.current;
  pending.current = null;
  // Tell Lockwell, so the browser stops waiting for this one.
  if (p && !ok && p.fromBrowser) invoke("confirm_cancel", { itemId: p.itemId }).catch(() => {});
  p?.resolve(ok);
}

export const confirmItem = (itemId: string, password: string | null) => invoke<void>("confirm_item", { itemId, password });

/** Run a command that may answer REPROMPT; ask and run it once more. */
export async function guarded<T>(itemId: string, run: () => Promise<T>): Promise<T> {
  try {
    return await run();
  } catch (e) {
    if (e !== REPROMPT) throw e;
    // Cancelled: an empty message, which the window doesn't show.
    if (!(await askConfirm(itemId))) throw "";
    return run();
  }
}
