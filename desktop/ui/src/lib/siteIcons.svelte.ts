// Website icons by host. The app asks each site for its own icon; this keeps
// what came back for the life of the window, and asks in small batches.
import { api } from "./api";

export const siteIcons = $state<Record<string, string>>({});
const asked = new Set<string>();
let waiting = new Set<string>();
let timer: ReturnType<typeof setTimeout> | undefined;

/** Ask for `host`'s icon (once). It appears in `siteIcons` when known. */
export function wantIcon(host: string | null | undefined) {
  if (!host || asked.has(host)) return;
  asked.add(host);
  waiting.add(host);
  clearTimeout(timer);
  timer = setTimeout(flush, 60);
}

async function flush() {
  const hosts = [...waiting];
  waiting = new Set();
  try {
    Object.assign(siteIcons, await api.siteIconsCached(hosts));
    const missing = hosts.filter((h) => !siteIcons[h]);
    if (missing.length) Object.assign(siteIcons, await api.siteIconsFetch(missing));
  } catch {
    // Locked or turned off meanwhile: letters stay.
  }
}

/** Forget every icon (website icons turned off, or the vault locked). */
export function clearIcons() {
  for (const k of Object.keys(siteIcons)) delete siteIcons[k];
  asked.clear();
}
