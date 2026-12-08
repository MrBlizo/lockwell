// Lockwell content script (top frame only).
//
// * Shows a small Lockwell button inside login fields; clicking it lists the
//   logins saved for this site and fills the chosen one.
// * Notices when a login form is submitted and offers to save or update it.
//
// Everything Lockwell draws lives in a closed shadow root, so the page's own
// scripts can't read it. Nothing is filled without a click (or Ctrl+Shift+L).
(() => {
  if (window.top !== window || window.__lockwell) return;
  window.__lockwell = true;

  const send = (msg) =>
    new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage(msg, (r) => resolve(chrome.runtime.lastError ? null : r));
      } catch {
        resolve(null); // the extension was reloaded
      }
    });

  // ------------------------------------------------------------ fields

  const visible = (el) => {
    if (!el || el.disabled || el.readOnly) return false;
    const r = el.getBoundingClientRect();
    const s = getComputedStyle(el);
    return r.width > 30 && r.height > 12 && s.visibility !== "hidden" && s.display !== "none" && s.opacity !== "0";
  };
  const isPassword = (el) => el instanceof HTMLInputElement && el.type === "password";
  const isUserish = (el) =>
    el instanceof HTMLInputElement &&
    ["text", "email", "tel", ""].includes(el.type) &&
    !/search|captcha|otp|code|totp/i.test(`${el.name} ${el.id} ${el.autocomplete}`);
  const isOtp = (el) =>
    el instanceof HTMLInputElement &&
    (el.autocomplete === "one-time-code" ||
      (/otp|totp|2fa|mfa|one.?time|verification|auth.?code/i.test(`${el.name} ${el.id} ${el.placeholder}`) && (!el.maxLength || el.maxLength <= 10)));

  const passwords = () => [...document.querySelectorAll("input[type=password]")].filter(visible);

  /** The username field that belongs to a password field: the last visible text-like input before it. */
  function usernameFor(pw) {
    const scope = pw.form || document;
    const inputs = [...scope.querySelectorAll("input")].filter((i) => visible(i));
    const before = inputs.slice(0, inputs.indexOf(pw)).filter(isUserish);
    if (before.length) return before[before.length - 1];
    // Username-first flows: the page shows only the username.
    return null;
  }

  function loginFields() {
    const pw = passwords()[0] || null;
    let user = pw ? usernameFor(pw) : null;
    if (!pw) {
      user =
        [...document.querySelectorAll("input")].find(
          (i) => visible(i) && isUserish(i) && /user|email|login|account|identifier/i.test(`${i.name} ${i.id} ${i.autocomplete} ${i.type}`),
        ) || null;
    }
    return { user, pw };
  }

  function setValue(el, value) {
    if (!el) return;
    el.focus();
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
    setter.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }

  // ------------------------------------------------------------ UI (closed shadow root)

  const hostEl = document.createElement("lockwell-ui");
  hostEl.style.cssText = "all: initial; position: fixed; inset: 0 auto auto 0; z-index: 2147483647; width: 0; height: 0;";
  const root = hostEl.attachShadow({ mode: "closed" });
  // Lockwell's mark, drawn inline (a page's rules can block image files and data: images).
  const MARK = `<svg viewBox="0 0 100 100" aria-hidden="true"><circle cx="50" cy="50" r="38.5" fill="none" stroke="#2f6bed" stroke-width="13"/><path fill="#2f6bed" d="M50 29.5a11.5 11.5 0 0 0-6.2 21.2L41 66.6a2.4 2.4 0 0 0 2.4 2.9h13.2a2.4 2.4 0 0 0 2.4-2.9l-2.8-15.9A11.5 11.5 0 0 0 50 29.5z"/></svg>`;
  root.innerHTML = `
  <style>
    :host { all: initial; }
    * { box-sizing: border-box; font-family: "Segoe UI Variable Text", "Segoe UI", system-ui, sans-serif; }
    .panel {
      --bg: #ffffff; --fg: #1d2229; --muted: #5b6573; --line: #e3e6ea; --hover: #f2f4f7; --accent: #2f6bed; --accent-hover: #2459d1;
      background: var(--bg); color: var(--fg); border: 1px solid var(--line); border-radius: 10px;
      box-shadow: 0 12px 36px rgba(16,24,40,.18), 0 1px 2px rgba(16,24,40,.06);
    }
    @media (prefers-color-scheme: dark) {
      .panel { --bg: #1f242b; --fg: #e7eaee; --muted: #a6afbb; --line: #2e343d; --hover: #2a3038; --accent: #3a78f0; --accent-hover: #4f8dff;
        box-shadow: 0 12px 36px rgba(0,0,0,.5); }
    }
    .mark { display: inline-grid; flex: none; }
    .mark svg { width: 100%; height: 100%; }
    .badge {
      position: fixed; width: 24px; height: 24px; padding: 3px; border: 1px solid #dfe3e8; border-radius: 7px; cursor: pointer;
      display: none; place-items: center; background: #fff; box-shadow: 0 1px 3px rgba(16,24,40,.15);
    }
    .badge.on { display: grid; }
    .badge:hover { border-color: #2f6bed; }
    .badge svg { width: 16px; height: 16px; }
    .menu { position: fixed; width: 300px; padding: 6px; display: none; }
    .menu.on { display: block; animation: pop .14s ease-out; }
    .head { display: flex; align-items: center; gap: 7px; padding: 6px 8px 8px; font-size: 12px; color: var(--muted); font-weight: 600; border-bottom: 1px solid var(--line); margin-bottom: 4px; }
    .head .mark { width: 16px; height: 16px; }
    .item { display: flex; gap: 10px; align-items: center; width: 100%; text-align: left; padding: 7px 8px; border: 0; border-radius: 7px; background: transparent; color: var(--fg); cursor: pointer; }
    .item:hover, .item:focus-visible { background: var(--hover); outline: none; }
    .av { width: 28px; height: 28px; border-radius: 6px; display: grid; place-items: center; flex: none; font-weight: 650; font-size: 13px; color: #fff; background: #2f6bed; overflow: hidden; }
    .av.site { background: #fff; border: 1px solid var(--line); }
    .av img { width: 18px; height: 18px; object-fit: contain; }
    .t { font-size: 13.5px; font-weight: 600; line-height: 1.25; }
    .s { font-size: 12px; color: var(--muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; max-width: 220px; }
    .empty { padding: 8px 8px 10px; font-size: 13px; color: var(--muted); line-height: 1.4; }
    .bar { position: fixed; top: 16px; right: 16px; width: 340px; padding: 16px; display: none; }
    .bar.on { display: block; animation: pop .18s ease-out; }
    .bar .title { display: flex; gap: 10px; align-items: center; font-weight: 650; font-size: 14px; }
    .bar .title .mark { width: 22px; height: 22px; }
    .bar p { margin: 8px 0 14px; font-size: 13px; color: var(--muted); line-height: 1.4; word-break: break-word; }
    .row { display: flex; gap: 8px; justify-content: flex-end; }
    .btn { border: 1px solid var(--line); border-radius: 7px; padding: 7px 14px; font-size: 13px; font-weight: 600; cursor: pointer; color: var(--fg); background: var(--bg); }
    .btn:hover { background: var(--hover); }
    .btn.primary { color: #fff; border-color: var(--accent); background: var(--accent); }
    .btn.primary:hover { background: var(--accent-hover); }
    @keyframes pop { from { opacity: 0; transform: translateY(-4px); } }
  </style>
  <button class="badge" part="badge" title="Lockwell" aria-label="Fill with Lockwell">${MARK}</button>
  <div class="menu panel" role="listbox"></div>
  <div class="bar panel" role="dialog" aria-live="polite"></div>`;
  const badge = root.querySelector(".badge");
  const menu = root.querySelector(".menu");
  const bar = root.querySelector(".bar");
  const markEl = () => {
    const m = el("span", "mark");
    m.innerHTML = MARK;
    return m;
  };
  // The page's own icon, for its logins in the menu.
  const pageIcon = () => {
    const link = [...document.querySelectorAll("link[rel~='icon'], link[rel='apple-touch-icon']")].find((l) => l.href);
    try {
      const u = new URL(link?.href || "/favicon.ico", location.href);
      return u.protocol === "https:" || u.protocol === "http:" ? u.href : null;
    } catch {
      return null;
    }
  };
  const mount = () => {
    if (!hostEl.isConnected) (document.body || document.documentElement).appendChild(hostEl);
  };

  let anchor = null;
  function place() {
    if (!anchor || !anchor.isConnected || !visible(anchor)) {
      badge.classList.remove("on");
      menu.classList.remove("on");
      return;
    }
    const r = anchor.getBoundingClientRect();
    badge.style.left = `${r.right - 32}px`;
    badge.style.top = `${r.top + (r.height - 26) / 2}px`;
    menu.style.left = `${Math.max(8, Math.min(r.left, innerWidth - 308))}px`;
    menu.style.top = `${Math.min(r.bottom + 6, innerHeight - 60)}px`;
  }
  addEventListener("scroll", place, true);
  addEventListener("resize", place);

  document.addEventListener(
    "focusin",
    (e) => {
      const el = e.target;
      if (!(el instanceof HTMLInputElement)) return;
      const { user, pw } = loginFields();
      if (el === user || el === pw || isPassword(el)) {
        mount();
        anchor = el;
        badge.classList.add("on");
        place();
      }
    },
    true,
  );
  document.addEventListener(
    "pointerdown",
    (e) => {
      if (e.composedPath().includes(hostEl)) return;
      menu.classList.remove("on");
      if (e.target !== anchor) badge.classList.remove("on");
    },
    true,
  );

  const el = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  };

  function messageFor(r) {
    if (!r) return "Lockwell isn't available.";
    if (r.type === "error") return r.message;
    return "";
  }

  async function openMenu() {
    menu.replaceChildren();
    const head = el("div", "head");
    head.append(markEl(), el("span", null, "Lockwell"));
    menu.append(head);
    menu.classList.add("on");
    place();
    const r = await send({ cmd: "matches" });
    if (!r || r.type !== "matches") {
      menu.append(el("div", "empty", messageFor(r) || "Open the Lockwell button in the toolbar to connect."));
      return;
    }
    if (!r.items.length) {
      menu.append(el("div", "empty", "No logins saved for this site yet. Sign in and Lockwell will offer to save it."));
      return;
    }
    for (const it of r.items) {
      const b = el("button", "item");
      b.setAttribute("role", "option");
      const letter = (it.title || "?").trim().charAt(0).toUpperCase();
      const av = el("span", "av", letter);
      const icon = it.exact ? pageIcon() : null;
      if (icon) {
        const img = el("img");
        img.alt = "";
        img.addEventListener("load", () => {
          av.textContent = "";
          av.classList.add("site");
          av.append(img);
        });
        img.src = icon;
      }
      const txt = el("span");
      txt.append(el("div", "t", it.title), el("div", "s", it.username || "No username"));
      b.append(av, txt);
      b.addEventListener("click", async () => {
        menu.classList.remove("on");
        await send({ cmd: "fill", itemId: it.id });
      });
      menu.append(b);
    }
    menu.querySelector(".item")?.focus();
  }
  badge.addEventListener("click", (e) => {
    e.preventDefault();
    menu.classList.contains("on") ? menu.classList.remove("on") : openMenu();
  });

  // ------------------------------------------------------------ filling

  chrome.runtime.onMessage.addListener((msg, sender) => {
    if (sender.id !== chrome.runtime.id || msg?.cmd !== "fill-credentials") return;
    const { user, pw } = loginFields();
    if (user && msg.username) setValue(user, msg.username);
    if (pw && msg.password) setValue(pw, msg.password);
    if (!pw && !user && msg.totp) {
      const otp = [...document.querySelectorAll("input")].find((i) => visible(i) && isOtp(i));
      if (otp) setValue(otp, msg.totp);
    } else if (msg.totp) {
      // The one-time code often comes on the next page: remember it briefly in this page only.
      pendingTotp = { code: msg.totp, until: Date.now() + 30_000 };
    }
    lastFilled = msg.password || "";
  });

  let pendingTotp = null;
  let lastFilled = "";

  // ------------------------------------------------------------ saving

  let lastOffer = 0;
  function capture() {
    const { user, pw } = loginFields();
    const password = pw?.value || "";
    if (!password || password === lastFilled || Date.now() - lastOffer < 1500) return;
    lastOffer = Date.now();
    send({ cmd: "offer-save", username: user?.value || "", password }).then((r) => {
      if (r?.show) showBar(r.show, user?.value || "", location.hostname);
    });
  }
  document.addEventListener("submit", (e) => {
    if (e.target instanceof HTMLFormElement && e.target.querySelector("input[type=password]")) capture();
  }, true);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && isPassword(e.target)) capture();
  }, true);
  document.addEventListener("click", (e) => {
    const b = e.target instanceof Element ? e.target.closest("button, input[type=submit], [role=button]") : null;
    if (b && passwords().length && !e.composedPath().includes(hostEl)) capture();
  }, true);

  function showBar(kind, username, host) {
    mount();
    bar.replaceChildren();
    const title = el("div", "title");
    title.append(markEl(), el("span", null, kind === "update" ? "Update this password in Lockwell?" : "Save this login to Lockwell?"));
    const p = el("p", null, `${username || "No username"} · ${host}`);
    const row = el("div", "row");
    const later = el("button", "btn", "Not now");
    const save = el("button", "btn primary", kind === "update" ? "Update" : "Save");
    later.addEventListener("click", () => {
      bar.classList.remove("on");
      send({ cmd: "dismiss-save" });
    });
    save.addEventListener("click", async () => {
      save.disabled = true;
      const r = await send({ cmd: "confirm-save" });
      if (r?.type === "saved") {
        p.textContent = kind === "update" ? "Password updated in Lockwell." : "Saved to Lockwell.";
        row.replaceChildren();
        setTimeout(() => bar.classList.remove("on"), 1600);
      } else {
        p.textContent = messageFor(r) || "Couldn't save.";
        save.disabled = false;
      }
    });
    row.append(later, save);
    bar.append(title, p, row);
    bar.classList.add("on");
  }

  // After a sign-in navigates to a new page, show the pending save offer here.
  send({ cmd: "pending-save" }).then((r) => {
    if (r?.kind) showBar(r.kind, r.username, r.host);
  });

  // One-time-code fields that appear after a fill.
  new MutationObserver(() => {
    if (!pendingTotp || pendingTotp.until < Date.now()) return;
    const otp = [...document.querySelectorAll("input")].find((i) => visible(i) && isOtp(i) && !i.value);
    if (otp) {
      setValue(otp, pendingTotp.code);
      pendingTotp = null;
    }
  }).observe(document.documentElement, { childList: true, subtree: true });
})();
