// Lockwell extension service worker.
//
// It is the only part of the extension that talks to Lockwell (through the
// native-messaging host). The page script never sees the pairing key, and a
// password only goes to the content script of the tab it is filled into.
// The page origin is always taken from the browser (sender / tab URL), never
// from what a content script says.

const HOST = "app.lockwell.bridge";
const PROTOCOL = 1;
const SAVE_TTL_MS = 90_000;

// ---------------------------------------------------------------- native messaging

async function pairingKey() {
  const { pairingKey } = await chrome.storage.local.get("pairingKey");
  if (pairingKey) return pairingKey;
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  const key = btoa(String.fromCharCode(...bytes));
  await chrome.storage.local.set({ pairingKey: key });
  return key;
}

function native(req) {
  return pairingKey().then(
    (key) =>
      new Promise((resolve) => {
        chrome.runtime.sendNativeMessage(HOST, { v: PROTOCOL, key, req }, (res) => {
          const err = chrome.runtime.lastError;
          if (err) {
            const notInstalled = /not found|forbidden|access/i.test(err.message || "");
            resolve({
              type: "error",
              code: notInstalled ? "not_installed" : "not_running",
              message: notInstalled
                ? "Lockwell isn't connected to this browser yet. In Lockwell, open Settings → Browser extension and click Connect browsers."
                : "Lockwell didn't answer. Make sure it's running.",
            });
            return;
          }
          if (res?.type === "status") keepUpToDate(res.extension_version);
          resolve(res || { type: "error", code: "internal", message: "No answer from Lockwell." });
        });
      }),
  );
}

// An extension loaded from Lockwell's own folder ("Load unpacked") picks up the
// newer copy Lockwell writes there after an update by reloading itself. At most
// once an hour per version, so a copy loaded from somewhere else doesn't loop.
async function keepUpToDate(bundled) {
  const mine = chrome.runtime.getManifest().version;
  if (!bundled || bundled === mine || !chrome.management?.getSelf) return;
  try {
    const self = await chrome.management.getSelf();
    if (self.installType !== "development") return;
    const { reloadedFor } = await chrome.storage.local.get("reloadedFor");
    if (reloadedFor?.version === bundled && Date.now() - reloadedFor.at < 3_600_000) return;
    await chrome.storage.local.set({ reloadedFor: { version: bundled, at: Date.now() } });
    chrome.runtime.reload();
  } catch {
    // Not available in this browser: the person reloads it themselves.
  }
}
chrome.runtime.onStartup?.addListener(() => native({ type: "status" }));

function browserName() {
  const brands = (navigator.userAgentData?.brands || []).map((b) => b.brand);
  if (brands.some((b) => /Edge/i.test(b))) return "Microsoft Edge";
  if (brands.some((b) => /Opera GX/i.test(b))) return "Opera GX";
  if (brands.some((b) => /Opera/i.test(b))) return "Opera";
  if (brands.some((b) => /Brave/i.test(b)) || navigator.brave) return "Brave";
  if (brands.some((b) => /Vivaldi/i.test(b))) return "Vivaldi";
  return "Chrome";
}

// ---------------------------------------------------------------- helpers

function originOf(url) {
  try {
    const u = new URL(url);
    return u.protocol === "http:" || u.protocol === "https:" ? u.origin : null;
  } catch {
    return null;
  }
}

async function activeTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab;
}

/** The tab and origin a request is about: the sender's top frame, or the active tab for the popup. */
async function target(sender, tabId) {
  if (sender.tab) {
    if (sender.frameId !== 0) return null;
    return { tabId: sender.tab.id, origin: originOf(sender.url || sender.tab.url) };
  }
  const tab = tabId ? await chrome.tabs.get(tabId) : await activeTab();
  return tab ? { tabId: tab.id, origin: originOf(tab.url) } : null;
}

// "Ask again" items: Lockwell asks the person to confirm; ask every second
// until they do, cancel, or two minutes pass.
async function confirmed(req) {
  let r = await native(req);
  for (let i = 0; i < 120 && r.type === "error" && r.code === "reprompt"; i++) {
    await new Promise((ok) => setTimeout(ok, 1000));
    r = await native(req);
  }
  if (r.type === "error" && r.code === "reprompt") return { type: "error", code: "denied", message: "Not filled: it wasn't confirmed in Lockwell." };
  return r;
}

async function fillInto(tabId, origin, itemId) {
  const r = await confirmed({ type: "fill", origin, item_id: itemId });
  if (r.type !== "credentials") return r;
  // Check the tab is still on the same origin before handing it the password.
  const tab = await chrome.tabs.get(tabId);
  if (originOf(tab.url) !== origin) return { type: "error", code: "no_match", message: "The page changed." };
  try {
    await chrome.tabs.sendMessage(tabId, { cmd: "fill-credentials", username: r.username, password: r.password, totp: r.totp }, { frameId: 0 });
  } catch {
    return { type: "error", code: "internal", message: "This page can't be filled." };
  }
  return { type: "filled" };
}

// ---------------------------------------------------------------- save prompts

const saveKey = (tabId) => `save:${tabId}`;

const userKey = (tabId) => `user:${tabId}`;
const USER_TTL_MS = 10 * 60_000;

/** The email or username typed on an earlier step of this site's sign-in or sign-up, if any. */
async function rememberedUsername(t) {
  const k = userKey(t.tabId);
  const { [k]: r } = await chrome.storage.session.get(k);
  if (!r || r.expires < Date.now() || !sameSite(r.origin, t.origin)) return "";
  return r.username;
}

async function offerSave(t, username, password) {
  if (!t?.origin || !password) return { show: null };
  if (!username) username = await rememberedUsername(t);
  const status = await native({ type: "status" });
  if (status.type !== "status" || !status.paired || status.state !== "unlocked") return { show: null };
  const m = await native({ type: "matches", origin: t.origin });
  let kind = "new";
  if (m.type === "matches") {
    const same = m.items.find((i) => i.username.toLowerCase() === (username || "").trim().toLowerCase());
    // An "ask again" login isn't read just to compare: nothing is offered for it.
    if (same?.reprompt) return { show: null };
    if (same) {
      const r = await native({ type: "fill", origin: t.origin, item_id: same.id });
      if (r.type === "credentials" && r.password === password) return { show: null };
      kind = "update";
    }
  }
  // Session storage stays in memory and is only readable by the extension.
  await chrome.storage.session.set({
    [saveKey(t.tabId)]: { origin: t.origin, username: username || "", password, kind, expires: Date.now() + SAVE_TTL_MS },
  });
  return { show: kind, username: username || "" };
}

async function pendingSave(t) {
  if (!t) return null;
  const k = saveKey(t.tabId);
  const { [k]: p } = await chrome.storage.session.get(k);
  if (!p) return null;
  if (p.expires < Date.now() || !sameSite(p.origin, t.origin)) {
    await chrome.storage.session.remove(k);
    return null;
  }
  return { kind: p.kind, username: p.username, host: new URL(p.origin).hostname };
}

function sameSite(a, b) {
  try {
    const ha = new URL(a).hostname.split(".").slice(-2).join(".");
    const hb = new URL(b).hostname.split(".").slice(-2).join(".");
    return ha === hb;
  } catch {
    return false;
  }
}

async function confirmSave(t) {
  const k = saveKey(t.tabId);
  const { [k]: p } = await chrome.storage.session.get(k);
  await chrome.storage.session.remove(k);
  if (!p || p.expires < Date.now()) return { type: "error", code: "bad_request", message: "Nothing to save." };
  return native({ type: "save", origin: p.origin, username: p.username, password: p.password });
}

chrome.tabs.onRemoved.addListener((tabId) => chrome.storage.session.remove([saveKey(tabId), userKey(tabId)]));

// ---------------------------------------------------------------- phishing

// Sites the person said they trust after a warning (origins only).
async function isTrusted(origin) {
  const { trusted = [] } = await chrome.storage.local.get("trusted");
  return trusted.includes(origin);
}

// At most 12 typed-password checks per tab per minute.
const checks = new Map();
function allowCheck(tabId) {
  const now = Date.now();
  const recent = (checks.get(tabId) || []).filter((t) => now - t < 60_000);
  if (recent.length >= 12) return false;
  recent.push(now);
  checks.set(tabId, recent);
  return true;
}

// ---------------------------------------------------------------- messages

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  // Only the extension's own pages and content scripts can reach this listener.
  if (sender.id !== chrome.runtime.id) return false;
  (async () => {
    switch (msg?.cmd) {
      case "status":
        return native({ type: "status" });
      case "pair":
        return native({ type: "pair", client: browserName() });
      case "launch":
        return native({ type: "launch" });
      case "unlock":
        return native({ type: "unlock" });
      case "generate":
        return native({ type: "generate" });
      case "matches": {
        const t = await target(sender, msg.tabId);
        if (!t?.origin) return { type: "matches", items: [], origin: null };
        const r = await native({ type: "matches", origin: t.origin });
        return { ...r, origin: t.origin };
      }
      case "fill": {
        const t = await target(sender, msg.tabId);
        if (!t?.origin) return { type: "error", code: "no_match", message: "This page can't be filled." };
        return fillInto(t.tabId, t.origin, String(msg.itemId || ""));
      }
      case "suggest": {
        const t = await target(sender);
        if (!sender.tab || !t?.origin) return { type: "error", code: "bad_request", message: "Lockwell only suggests passwords on websites." };
        return native({ type: "suggest", origin: t.origin });
      }
      case "cards":
        return native({ type: "list_cards" });
      case "identities":
        return native({ type: "list_identities" });
      case "fill-card":
      case "fill-identity": {
        // Only to the top frame of the tab that asked, with the origin the browser reports.
        const t = await target(sender);
        if (!sender.tab || !t?.origin) return { type: "error", code: "bad_request", message: "This page can't be filled." };
        return confirmed({ type: msg.cmd === "fill-card" ? "fill_card" : "fill_identity", origin: t.origin, item_id: String(msg.itemId || "") });
      }
      case "remember-username": {
        const t = await target(sender);
        const username = String(msg.username || "").trim().slice(0, 200);
        if (t?.origin && username) await chrome.storage.session.set({ [userKey(t.tabId)]: { origin: t.origin, username, expires: Date.now() + USER_TTL_MS } });
        return { ok: true };
      }
      case "site-check": {
        const t = await target(sender);
        if (!sender.tab || !t?.origin || (await isTrusted(t.origin))) return { type: "site_check", imitates: null };
        return native({ type: "site_check", origin: t.origin });
      }
      case "check-password": {
        const t = await target(sender);
        const password = String(msg.password || "");
        if (!sender.tab || !t?.origin || !password || (await isTrusted(t.origin)) || !allowCheck(t.tabId)) {
          return { type: "password_check", elsewhere: [], imitates: null };
        }
        return native({ type: "check_password", origin: t.origin, password });
      }
      case "passkey-create": {
        // Only for the top frame of the tab that asked, with the origin the browser reports.
        const t = await target(sender);
        const q = msg.request || {};
        if (!sender.tab || !t?.origin) return { type: "error", code: "not_allowed", message: "Passkeys only work on websites." };
        return native({
          type: "passkey_create",
          origin: t.origin,
          request: {
            rp_id: q.rp_id ?? null,
            rp_name: String(q.rp_name || ""),
            user_id: String(q.user_id || ""),
            user_name: String(q.user_name || ""),
            user_display_name: String(q.user_display_name || ""),
            challenge: String(q.challenge || ""),
            algorithms: Array.isArray(q.algorithms) ? q.algorithms.filter(Number.isFinite) : [],
            exclude: Array.isArray(q.exclude) ? q.exclude.map(String) : [],
          },
        });
      }
      case "passkey-list": {
        const t = await target(sender);
        if (!sender.tab || !t?.origin) return { type: "passkeys", items: [] };
        return native({ type: "passkey_list", origin: t.origin, rp_id: msg.rp_id ?? null, allow: Array.isArray(msg.allow) ? msg.allow.map(String) : [] });
      }
      case "passkey-get": {
        const t = await target(sender);
        if (!sender.tab || !t?.origin) return { type: "error", code: "not_allowed", message: "Passkeys only work on websites." };
        return confirmed({ type: "passkey_get", origin: t.origin, rp_id: msg.rp_id ?? null, credential_id: String(msg.credential_id || ""), challenge: String(msg.challenge || "") });
      }
      case "trust-site": {
        const t = await target(sender);
        if (t?.origin) {
          const { trusted = [] } = await chrome.storage.local.get("trusted");
          if (!trusted.includes(t.origin)) await chrome.storage.local.set({ trusted: [...trusted, t.origin].slice(-500) });
        }
        return { ok: true };
      }
      case "offer-save":
        return offerSave(await target(sender), String(msg.username || ""), String(msg.password || ""));
      case "pending-save":
        return pendingSave(await target(sender));
      case "confirm-save":
        return confirmSave(await target(sender));
      case "dismiss-save": {
        const t = await target(sender);
        if (t) await chrome.storage.session.remove(saveKey(t.tabId));
        return { ok: true };
      }
      default:
        return { type: "error", code: "bad_request", message: "Unknown request." };
    }
  })().then(sendResponse, (e) => sendResponse({ type: "error", code: "internal", message: String(e) }));
  return true;
});

// Ctrl+Shift+L: fill the best match on the current page.
chrome.commands.onCommand.addListener(async (command) => {
  if (command !== "fill-login") return;
  const tab = await activeTab();
  const origin = tab && originOf(tab.url);
  if (!origin) return;
  let r = await native({ type: "matches", origin });
  // Locked: bring up Lockwell's unlock, then fill once it's unlocked (up to two minutes).
  if (r.type === "error" && r.code === "locked") {
    const u = await native({ type: "unlock" });
    if (u.type !== "status") return;
    for (let i = 0; i < 150 && r.type === "error" && r.code === "locked"; i++) {
      await new Promise((ok) => setTimeout(ok, 800));
      r = await native({ type: "matches", origin });
    }
  }
  if (r.type === "matches" && r.items.length) await fillInto(tab.id, origin, r.items[0].id);
});
