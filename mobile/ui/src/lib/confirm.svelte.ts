// "Ask again" items: a guarded command answers REPROMPT; the app shows the
// confirm sheet (Reprompt.svelte) and, once confirmed, runs the command again.
import { invoke } from "@tauri-apps/api/core";

export const REPROMPT = "lockwell:reprompt";

export const pending = $state<{ current: { itemId: string; resolve: (ok: boolean) => void } | null }>({ current: null });

export function askConfirm(itemId: string): Promise<boolean> {
  pending.current?.resolve(false);
  return new Promise((resolve) => {
    pending.current = { itemId, resolve };
  });
}

export function finish(ok: boolean) {
  const p = pending.current;
  pending.current = null;
  p?.resolve(ok);
}

export const confirmItem = (itemId: string, password: string | null) => invoke<void>("confirm_item", { itemId, password });

export async function guarded<T>(itemId: string, run: () => Promise<T>): Promise<T> {
  try {
    return await run();
  } catch (e) {
    if (e !== REPROMPT) throw e;
    if (!(await askConfirm(itemId))) throw "Cancelled.";
    return run();
  }
}
