// Small notification queue shown at the bottom of the window.
export interface Toast {
  id: number;
  text: string;
  tone: "info" | "ok" | "error";
}

let next = 1;
export const toasts = $state<Toast[]>([]);

export function toast(text: string, tone: Toast["tone"] = "info", ms = 3200) {
  // Nothing to say (for example a cancelled "ask again" prompt).
  if (!text) return;
  const id = next++;
  toasts.push({ id, text, tone });
  setTimeout(() => {
    const i = toasts.findIndex((t) => t.id === id);
    if (i >= 0) toasts.splice(i, 1);
  }, ms);
}
