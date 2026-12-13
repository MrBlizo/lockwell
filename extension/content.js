// Lockwell content script (top frame only).
//
// * Shows a small Lockwell button inside login fields; clicking it lists the
//   logins saved for this site and fills the chosen one.
// * Notices when a login form is submitted and offers to save or update it.
// * On sign-up and change-password forms, suggests a strong new password.
// * Fills payment forms from Credit Cards and address forms from Identities.
// * Warns on pages whose address imitates a site you have a login for, and
//   when a password saved for another site is typed by hand.
// * Offers to save and use passkeys in Lockwell (webauthn.js, in the page,
//   passes the page's passkey requests here).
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
    if (!before.length) return null; // Username-first flows: the page showed only the username.
    // On sign-up forms the field just before the password may be a name or a
    // phone number: prefer the one that is clearly the email or username.
    const score = (i) => {
      const h = `${i.name} ${i.id} ${i.getAttribute("placeholder") || ""} ${i.getAttribute("aria-label") || ""} ${i.labels?.[0]?.textContent || ""}`.toLowerCase();
      const a = (i.getAttribute("autocomplete") || "").toLowerCase();
      let n = 0;
      if (/\b(username|email)\b/.test(a)) n += 4;
      if (i.type === "email") n += 3;
      if (/user.?name|e-?mail|login|account|identifier/.test(h)) n += 2;
      if (/(first|last|full|given|family|sur).?name|phone|mobile|\btel\b|zip|postal|city|street|address|company|birth|code/.test(h) && !/user.?name/.test(h)) n -= 4;
      return n;
    };
    // Highest score; on a tie, the one closest to the password field.
    return before.reduce((best, i) => (score(i) >= score(best) ? i : best), before[0]);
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

  function setSelect(sel, test) {
    const opt = [...sel.options].find((o) => test(o.value.trim(), o.textContent.trim()));
    if (!opt) return false;
    sel.focus();
    sel.value = opt.value;
    sel.dispatchEvent(new Event("input", { bubbles: true }));
    sel.dispatchEvent(new Event("change", { bubbles: true }));
    return true;
  }

  // What a field is about: its name, id, placeholder, label and autocomplete hint.
  const hay = (el) =>
    `${el.name} ${el.id} ${el.getAttribute("placeholder") || ""} ${el.getAttribute("aria-label") || ""} ${el.labels?.[0]?.textContent || ""}`.toLowerCase();
  const auto = (el) => (el.getAttribute("autocomplete") || "").toLowerCase().split(/\s+/).pop();
  const fillable = (el) => (el instanceof HTMLInputElement && !["hidden", "checkbox", "radio", "submit", "button", "file", "image", "password"].includes(el.type)) || el instanceof HTMLSelectElement;

  // ---- sign-up forms

  /** A password field that wants a new password (sign-up, change password). */
  function isNewPassword(pw) {
    const ac = auto(pw);
    if (ac === "new-password") return true;
    if (ac === "current-password") return false;
    const h = hay(pw);
    if (/current|old|existing/.test(h)) return false;
    if (/new|confirm|create|repeat|retype|again|verify|choose|register|sign.?up/.test(h)) return true;
    const scope = pw.form || document;
    if ([...scope.querySelectorAll("input[type=password]")].filter(visible).length >= 2) return true;
    const buttons = [...scope.querySelectorAll("button, input[type=submit]")].map((b) => b.textContent || b.value || "").join(" ").toLowerCase();
    return /sign.?up|register|create.{0,12}account|join now|get started/.test(buttons) && !/sign.?in|log.?in/.test(buttons);
  }
  const newPasswordFields = (pw) =>
    [...(pw.form || document).querySelectorAll("input[type=password]")].filter((f) => visible(f) && auto(f) !== "current-password" && !/current|old|existing/.test(hay(f)));

  // ---- payment forms

  const CARD = {
    number: [/^cc-number$/, /card.?num|cardnumber|ccnum|cc.?num|card.?no\b|kartennummer|num[eé]ro de (la )?carte|n[uú]mero de (la )?tarjeta/],
    name: [/^cc-name$/, /card.?holder|name.?on.?card|nameoncard|cc.?name|titulaire/],
    exp: [/^cc-exp$/, /expir|exp.?date|valid.?thru|valid.?until|mm.?\/.?yy|ablaufdatum/],
    month: [/^cc-exp-month$/, /exp.{0,8}month|month|\bmm\b/],
    year: [/^cc-exp-year$/, /exp.{0,8}year|year|\byy(yy)?\b/],
    cvc: [/^cc-csc$/, /cvc|cvv|csc|cvn|security.?code|card.?code|card.?verification|pr[uü]fnummer/],
  };
  /** The card fields of the form `el` is in (month and year only next to a card number). */
  function cardFields(el) {
    const scope = el.form || document;
    const inputs = [...scope.querySelectorAll("input, select")].filter((i) => fillable(i) && visible(i));
    const taken = new Set();
    const find = (role, not) => {
      const hit =
        inputs.find((i) => !taken.has(i) && CARD[role][0].test(auto(i))) ||
        inputs.find((i) => !taken.has(i) && !auto(i).startsWith("cc-") && CARD[role][1].test(hay(i)) && !(not && not.test(hay(i))));
      if (hit) taken.add(hit);
      return hit;
    };
    const f = { number: find("number") };
    if (!f.number) return null;
    f.name = find("name");
    f.cvc = find("cvc");
    f.month = find("month", /\byy|year/);
    f.year = find("year", /\bmm\b|month/);
    f.exp = f.month || f.year ? null : find("exp", /month|year/);
    return f;
  }
  const isCardField = (el) => {
    const f = cardFields(el);
    return !!f && Object.values(f).includes(el);
  };

  // ---- address forms

  const ID = [
    ["first_name", /^given-name$/, /first.?name|fname|given.?name|vorname|pr[eé]nom|nombre\b/],
    ["last_name", /^family-name$/, /last.?name|lname|surname|family.?name|nachname|apellido/],
    ["full_name", /^name$/, /full.?name|your.?name|^\s*name\s*$/],
    ["email", /^email$/, /e-?mail/],
    ["phone", /^tel(-national)?$/, /phone|mobile|\btel\b|telefon|handy/],
    ["street", /^(street-address|address-line1)$/, /street|address.?(line)?.?1|addr1|^\s*address\s*$|adresse|strasse|calle/],
    ["line2", /^address-line2$/, /address.?(line)?.?2|addr2|apartment|suite/],
    ["city", /^address-level2$/, /city|town|\bort\b|ville|ciudad|locality/],
    ["region", /^address-level1$/, /state|province|region|county|kanton/],
    ["postal_code", /^postal-code$/, /postal|zip|post.?code|\bplz\b|code postal/],
    ["country", /^country(-name)?$/, /country|\bland\b|pays|pa[ií]s/],
  ];
  function idKey(el) {
    if (!fillable(el) || /search|coupon|promo|captcha/.test(hay(el))) return null;
    const a = auto(el);
    if (a.startsWith("cc-") || a === "username" || a.endsWith("password")) return null;
    for (const [key, ac] of ID) if (ac.test(a)) return key;
    if (a && a !== "on" && a !== "off") return null;
    for (const [key, , re] of ID) if (re.test(hay(el))) return key;
    return null;
  }
  const idFields = (el) => {
    const out = {};
    for (const i of [...(el.form || document).querySelectorAll("input, select")].filter((x) => visible(x))) {
      const k = idKey(i);
      if (k && !out[k]) out[k] = i;
    }
    return out;
  };
  /** An address-style field in a form with at least three such fields. */
  const isAddressField = (el) => !!idKey(el) && Object.keys(idFields(el)).length >= 3;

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
    .empty.small { font-size: 12px; padding-top: 4px; }
    .pw { font: 12.5px/1.35 "Cascadia Mono", Consolas, monospace; color: var(--muted); word-break: break-all; margin-top: 2px; }
    .av.key { background: #1a8f55; font-size: 15px; }
    .av.lock { background: #3b6fd8; font-size: 14px; }
    .item:disabled { cursor: default; }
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
    .alert { position: fixed; top: 16px; right: 16px; width: 360px; padding: 16px; display: none; border-left: 4px solid var(--warn); }
    .alert.on { display: block; animation: pop .18s ease-out; }
    .alert.danger { --warn: #d92d20; }
    .alert.caution { --warn: #dc8a00; }
    .alert .title { display: flex; gap: 10px; align-items: center; font-weight: 700; font-size: 14px; }
    .alert .title .sign { width: 22px; height: 22px; border-radius: 50%; display: grid; place-items: center; flex: none; background: var(--warn); color: #fff; font-size: 14px; font-weight: 800; }
    .alert p { margin: 8px 0 14px; font-size: 13px; color: var(--fg); line-height: 1.45; word-break: break-word; }
    .alert b { font-weight: 700; }
    .alert .btn.go { color: #fff; border-color: var(--warn); background: var(--warn); }
    .warn-row { display: flex; gap: 8px; align-items: flex-start; padding: 8px; margin-bottom: 4px; border-radius: 7px; font-size: 12.5px; line-height: 1.4; color: var(--fg); background: rgba(217,45,32,.1); }
    .warn-row .sign { width: 18px; height: 18px; border-radius: 50%; display: grid; place-items: center; flex: none; background: #d92d20; color: #fff; font-size: 12px; font-weight: 800; }
    .pk { position: fixed; top: 16px; right: 16px; width: 392px; max-width: calc(100vw - 32px); padding: 16px; display: none; }
    .pk.on { display: block; animation: pop .18s ease-out; }
    .pk .title { display: flex; gap: 10px; align-items: center; font-weight: 650; font-size: 14px; }
    .pk .title .mark { width: 22px; height: 22px; }
    .pk p { margin: 8px 0 12px; font-size: 13px; color: var(--muted); line-height: 1.45; word-break: break-word; }
    .pk p b { color: var(--fg); font-weight: 650; }
    .pk .list { display: flex; flex-direction: column; gap: 2px; margin: 4px -6px 10px; }
    .pk .row { align-items: center; }
    .pk .row .btn, .pk .link { white-space: nowrap; }
    .pk .link { border: 0; background: none; color: var(--accent); font-size: 13px; font-weight: 600; cursor: pointer; padding: 7px 4px; margin-right: auto; }
    .av.passkey { background: #6941c6; font-size: 14px; }
    .sect { padding: 6px 8px 2px; font-size: 11px; font-weight: 700; letter-spacing: .03em; text-transform: uppercase; color: var(--muted); }
    @keyframes pop { from { opacity: 0; transform: translateY(-4px); } }
  </style>
  <button class="badge" part="badge" title="Lockwell" aria-label="Fill with Lockwell">${MARK}</button>
  <div class="menu panel" role="listbox"></div>
  <div class="bar panel" role="dialog" aria-live="polite"></div>
  <div class="alert panel" role="alertdialog" aria-live="assertive"></div>
  <div class="pk panel" role="dialog" aria-live="polite"></div>`;
  const badge = root.querySelector(".badge");
  const menu = root.querySelector(".menu");
  const bar = root.querySelector(".bar");
  const alertBox = root.querySelector(".alert");
  const pkBox = root.querySelector(".pk");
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
  let anchorMode = "login";
  // While Lockwell itself fills fields, focusing them mustn't pop the menu open again.
  let quietUntil = 0;
  function modeFor(el) {
    if (isPassword(el)) return visible(el) ? (isNewPassword(el) ? "signup" : "login") : null;
    if (isCardField(el)) return "card";
    // A page waiting for a passkey sign-in: its username field offers passkeys.
    if (pendingGet && isUserish(el) && visible(el)) return "login";
    const { user, pw } = loginFields();
    if (el === user && (pw || !isAddressField(el))) return "login";
    if (isAddressField(el)) return "address";
    return null;
  }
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
    // Below the field, or above it when there's no room below.
    const h = menu.offsetHeight || 0;
    const below = r.bottom + 6;
    menu.style.top = `${below + h > innerHeight - 8 && r.top - 6 - h > 8 ? r.top - 6 - h : Math.min(below, innerHeight - 60)}px`;
  }
  addEventListener("scroll", place, true);
  addEventListener("resize", place);

  document.addEventListener(
    "focusin",
    (e) => {
      const el = e.target;
      if (!(el instanceof HTMLInputElement || el instanceof HTMLSelectElement)) return;
      const mode = modeFor(el);
      if (!mode) return;
      mount();
      const changed = anchor !== el;
      anchor = el;
      anchorMode = mode;
      badge.classList.add("on");
      place();
      if (mode === "login" || mode === "signup") checkSite();
      // Like the browser's own passkey suggestions in a sign-in field.
      if (mode === "login" && pendingGet && changed && !isPassword(el)) openMenu();
      // Like a browser's own suggestions: show the logins for this site (or "Unlock Lockwell")
      // as soon as an empty sign-in field is focused, without taking the focus from it.
      if (mode === "login" && !pendingGet && changed && !el.value && Date.now() > quietUntil) autoLogin(el);
      // Like a browser's own suggestion: offer a password as soon as an empty new-password field is focused.
      if (mode === "signup" && changed && !el.value && Date.now() > quietUntil) openMenu();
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

  function menuHead(text) {
    menu.replaceChildren();
    const head = el("div", "head");
    head.append(markEl(), el("span", null, text));
    menu.append(head);
    menu.classList.add("on");
    place();
  }
  function itemButton(letter, title, sub, onClick) {
    const b = el("button", "item");
    b.setAttribute("role", "option");
    const av = el("span", "av", letter);
    const txt = el("span");
    txt.append(el("div", "t", title), el("div", "s", sub));
    b.append(av, txt);
    b.addEventListener("click", onClick);
    return b;
  }

  // Lockwell is locked: offer to unlock it from here, then show what was asked for.
  function unlockRow(retry, auto = false) {
    const field = anchor;
    const b = itemButton("🔒", "Unlock Lockwell", "Then pick a login here", async (e) => {
      if (!e.isTrusted || b.disabled) return;
      b.disabled = true;
      b.querySelector(".s").textContent = "Unlock in Lockwell (Windows Hello or your master password)…";
      const r = await send({ cmd: "unlock" });
      if (r?.type !== "status") {
        b.querySelector(".s").textContent = messageFor(r) || "Lockwell didn't answer.";
        b.disabled = false;
        return;
      }
      // Wait up to two minutes for the person to unlock.
      for (let i = 0; i < 150 && r.state !== "unlocked"; i++) {
        await new Promise((ok) => setTimeout(ok, 800));
        if (!menu.classList.contains("on") || anchor !== field) return;
        const st = await send({ cmd: "status" });
        if (st?.type === "status" && st.state === "unlocked") return retry();
      }
      if (r.state === "unlocked") return retry();
      b.querySelector(".s").textContent = "Still locked. Click to try again.";
      b.disabled = false;
    });
    b.querySelector(".av").classList.add("lock");
    menu.append(b);
    place();
    if (!auto) b.focus();
  }
  const isLocked = (r) => r?.type === "error" && r.code === "locked";

  // `auto`: opened by focusing the field, so the focus stays in it (↓ moves into the menu).
  async function autoLogin(field) {
    const r = await send({ cmd: "matches" });
    if (anchor !== field || document.activeElement !== field || field.value || menu.classList.contains("on")) return;
    if (isLocked(r) || (r?.type === "matches" && r.items.length)) openMenu(true);
  }
  async function openMenu(auto = false) {
    if (anchorMode === "signup") return openSuggest();
    if (anchorMode === "card") return openList("cards");
    if (anchorMode === "address") return openList("identities");
    menuHead("Lockwell");
    // A page waiting for a passkey sign-in (conditional mediation): offer them first.
    if (pendingGet) {
      menu.append(el("div", "sect", "Passkeys"));
      for (const k of pendingGet.items) menu.append(passkeyButton(pendingGet, k));
      menu.append(el("div", "sect", "Passwords"));
    }
    const fake = await checkSite();
    if (fake) {
      const w = el("div", "warn-row");
      w.append(el("span", "sign", "!"), el("span", null, `This page isn't ${fake}, though its address looks like it. Lockwell won't fill your ${fake} login here.`));
      menu.append(w);
    }
    const r = await send({ cmd: "matches" });
    if (isLocked(r)) return unlockRow(() => openMenu(true), auto);
    if (!r || r.type !== "matches") {
      menu.append(el("div", "empty", messageFor(r) || "Open the Lockwell button in the toolbar to connect."));
      return;
    }
    if (!r.items.length) {
      if (!fake) menu.append(el("div", "empty", "No logins saved for this site yet. Sign in and Lockwell will offer to save it."));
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
      txt.append(el("div", "t", it.title), el("div", "s", (it.username || "No username") + (it.reprompt ? " · confirm in Lockwell" : "")));
      b.append(av, txt);
      b.addEventListener("click", async () => {
        menu.classList.remove("on");
        await send({ cmd: "fill", itemId: it.id });
      });
      menu.append(b);
    }
    if (!auto) menu.querySelector(".item")?.focus();
  }
  async function openSuggest() {
    const field = anchor;
    menuHead("Lockwell · Suggested password");
    const r = await send({ cmd: "suggest" });
    if (isLocked(r)) return unlockRow(openSuggest);
    if (!r || r.type !== "generated") {
      menu.append(el("div", "empty", messageFor(r) || "Open the Lockwell button in the toolbar to connect."));
      return;
    }
    const b = el("button", "item suggest");
    b.setAttribute("role", "option");
    const txt = el("span");
    txt.append(el("div", "t", "Use a strong password"), el("div", "pw", r.password));
    b.append(el("span", "av key", "✱"), txt);
    b.addEventListener("click", () => {
      menu.classList.remove("on");
      const targets = newPasswordFields(field);
      quietUntil = Date.now() + 1500;
      lastFilled = r.password;
      for (const f of targets.length ? targets : [field]) setValue(f, r.password);
      // Not "filled from Lockwell": after the form is sent, Lockwell offers to save it.
      lastFilled = "";
    });
    menu.append(b, el("div", "empty small", "Lockwell offers to save it when you submit the form."));
    place();
    b.focus();
  }

  async function openList(what) {
    const field = anchor;
    menuHead(what === "cards" ? "Lockwell · Cards" : "Lockwell · Addresses");
    const r = await send({ cmd: what });
    if (isLocked(r)) return unlockRow(() => openList(what));
    const items = r?.items;
    if (!Array.isArray(items)) {
      menu.append(el("div", "empty", messageFor(r) || "Open the Lockwell button in the toolbar to connect."));
      return;
    }
    if (!items.length) {
      menu.append(el("div", "empty", what === "cards" ? "No credit cards in Lockwell yet." : "No identities in Lockwell yet. Add one to fill address forms."));
      return;
    }
    for (const it of items) {
      const sub = what === "cards" ? `${it.last4 ? "•••• " + it.last4 : ""}${it.cardholder ? " · " + it.cardholder : ""}` : it.name || "";
      menu.append(
        itemButton((it.title || "?").trim().charAt(0).toUpperCase(), it.title, sub || " ", async () => {
          menu.classList.remove("on");
          const d = await send({ cmd: what === "cards" ? "fill-card" : "fill-identity", itemId: it.id });
          if (d?.type === "card") fillCard(field, d);
          else if (d?.type === "identity") fillIdentity(field, d);
          else if (d) showNote(messageFor(d));
        }),
      );
    }
    place();
    menu.querySelector(".item")?.focus();
  }

  function fillCard(field, d) {
    const f = cardFields(field);
    if (!f) return;
    const put = (input, value) => {
      if (!input || !value) return;
      if (input instanceof HTMLSelectElement) setSelect(input, (v, t) => v === value || t === value);
      else setValue(input, value);
    };
    put(f.number, d.number);
    put(f.name, d.cardholder);
    put(f.cvc, d.cvv);
    if (d.exp_month && d.exp_year) {
      const yy = d.exp_year.slice(-2);
      if (f.exp) {
        const hint = `${f.exp.getAttribute("placeholder") || ""} ${f.exp.getAttribute("aria-label") || ""}`.toLowerCase();
        put(f.exp, /yyyy|aaaa|jjjj/.test(hint) ? `${d.exp_month}/${d.exp_year}` : /\s\/\s/.test(hint) ? `${d.exp_month} / ${yy}` : `${d.exp_month}/${yy}`);
      }
      const m = +d.exp_month;
      if (f.month instanceof HTMLSelectElement) setSelect(f.month, (v, t) => +v === m || +t === m || t.toLowerCase().startsWith(new Date(2000, m - 1, 1).toLocaleString("en", { month: "short" }).toLowerCase()));
      else put(f.month, d.exp_month);
      if (f.year instanceof HTMLSelectElement) setSelect(f.year, (v, t) => v === d.exp_year || v === yy || t === d.exp_year || t === yy);
      else if (f.year) put(f.year, (f.year.maxLength === 2 || /\byy\b/.test(hay(f.year))) && !/yyyy/.test(hay(f.year)) ? yy : d.exp_year);
    }
  }

  function fillIdentity(field, d) {
    const f = idFields(field);
    const lines = (d.street || "").split(/\r?\n/);
    const values = {
      first_name: d.first_name,
      last_name: d.last_name,
      full_name: `${d.first_name} ${d.last_name}`.trim(),
      email: d.email,
      phone: d.phone,
      street: f.line2 ? lines[0] : lines.join(", "),
      line2: lines.slice(1).join(", "),
      city: d.city,
      region: d.region,
      postal_code: d.postal_code,
      country: d.country,
    };
    for (const [key, input] of Object.entries(f)) {
      const value = values[key];
      if (!value) continue;
      if (input instanceof HTMLSelectElement) {
        const want = value.toLowerCase();
        setSelect(input, (v, t) => v.toLowerCase() === want || t.toLowerCase() === want);
      } else {
        setValue(input, value);
      }
    }
  }

  function showNote(text) {
    if (!text) return;
    menuHead("Lockwell");
    menu.append(el("div", "empty", text));
  }

  badge.addEventListener("click", (e) => {
    e.preventDefault();
    menu.classList.contains("on") ? menu.classList.remove("on") : openMenu();
  });
  // From the field: ↓ moves into an open menu, Esc closes it.
  document.addEventListener("keydown", (e) => {
    if (e.target !== anchor || !menu.classList.contains("on")) return;
    if (e.key === "ArrowDown") {
      const first = menu.querySelector(".item:not(:disabled)");
      if (first) { e.preventDefault(); first.focus(); }
    } else if (e.key === "Escape") menu.classList.remove("on");
  }, true);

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
    if (!pw && user?.value) {
      // A first step that asks only for the email or username: remember it for
      // the password step on the next page (kept by the extension for a few minutes).
      send({ cmd: "remember-username", username: user.value });
      return;
    }
    const password = pw?.value || "";
    if (pw) checkTyped(pw);
    // Never offer to save a login on a page that imitates another site.
    if (!password || password === lastFilled || siteVerdict || Date.now() - lastOffer < 1500) return;
    lastOffer = Date.now();
    send({ cmd: "offer-save", username: user?.value || "", password }).then((r) => {
      if (r?.show) showBar(r.show, r.username ?? (user?.value || ""), location.hostname);
    });
  }
  document.addEventListener("submit", (e) => {
    if (e.target instanceof HTMLFormElement && (e.target.querySelector("input[type=password]") || loginFields().user)) capture();
  }, true);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && (isPassword(e.target) || e.target === loginFields().user)) capture();
  }, true);
  document.addEventListener("click", (e) => {
    const b = e.target instanceof Element ? e.target.closest("button, input[type=submit], [role=button]") : null;
    if (b && !e.composedPath().includes(hostEl) && (passwords().length || loginFields().user?.value)) capture();
  }, true);

  // ------------------------------------------------------------ phishing

  // The site this page seems to imitate (asked once per page), or null.
  let siteVerdict = null;
  let siteAsked = null;
  function checkSite() {
    siteAsked ??= send({ cmd: "site-check" }).then((r) => {
      siteVerdict = r?.type === "site_check" ? r.imitates || null : null;
      if (siteVerdict) showAlert("danger", siteVerdict, null);
      return siteVerdict;
    });
    return siteAsked;
  }

  // A password typed by hand: is it one saved for a different site?
  const checked = new WeakMap();
  async function checkTyped(field) {
    const value = field.value;
    if (!value || value.length < 6 || value === lastFilled || checked.get(field) === value) return;
    checked.set(field, value);
    const r = await send({ cmd: "check-password", password: value });
    if (r?.type !== "password_check" || !r.elsewhere?.length) return;
    if (r.imitates) siteVerdict = r.imitates;
    showAlert(r.imitates ? "danger" : "caution", r.imitates, r.elsewhere);
  }
  document.addEventListener("change", (e) => isPassword(e.target) && checkTyped(e.target), true);

  function showAlert(level, imitates, elsewhere) {
    mount();
    alertBox.className = `alert panel ${level}`;
    alertBox.replaceChildren();
    const title = el("div", "title");
    const here = location.hostname;
    const p = el("p");
    const strong = (t) => el("b", null, t);
    if (elsewhere && imitates) {
      title.append(el("span", "sign", "!"), el("span", null, "Stop: this looks like a fake site"));
      p.append("You just typed your password for ", strong(imitates), " on ", strong(here), ", which only looks like it. Don't send this form. If you already did, change your ", strong(imitates), " password now.");
    } else if (elsewhere) {
      title.append(el("span", "sign", "!"), el("span", null, "This password belongs to another site"));
      p.append("You typed the password you use for ", strong(elsewhere.join(", ")), ". This page is ", strong(here), ". If you didn't mean to, don't send it.");
    } else {
      title.append(el("span", "sign", "!"), el("span", null, "This may be a fake site"));
      p.append("This page is ", strong(here), ", not ", strong(imitates), ", though its address looks like it. Don't type your ", strong(imitates), " password here.");
    }
    const row = el("div", "row");
    const trust = el("button", "btn", "I trust this site");
    trust.addEventListener("click", async () => {
      await send({ cmd: "trust-site" });
      siteVerdict = null;
      alertBox.classList.remove("on");
    });
    row.append(trust);
    if (imitates) {
      const go = el("button", "btn go", `Go to ${imitates}`);
      go.addEventListener("click", () => location.assign(`https://${imitates}/`));
      row.append(go);
    } else {
      const ok = el("button", "btn primary", "Got it");
      ok.addEventListener("click", () => alertBox.classList.remove("on"));
      row.append(ok);
    }
    alertBox.append(title, p, row);
    alertBox.classList.add("on");
  }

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

  // ------------------------------------------------------------ passkeys

  const CHANNEL = "lockwell-webauthn";
  let pendingGet = null; // a conditional sign-in waiting for the person to pick a passkey
  const answered = new Set();
  function reply(id, r) {
    if (answered.has(id)) return;
    answered.add(id);
    postMessage({ channel: CHANNEL, dir: "res", id, reply: r }, location.origin);
  }
  const FALLBACK = { action: "fallback" };
  const errorFor = (r) =>
    ({
      already_registered: { action: "error", name: "InvalidStateError", message: "This account already has a passkey in Lockwell." },
      not_allowed: { action: "error", name: "NotAllowedError", message: r?.message },
      not_supported: { action: "error", name: "NotSupportedError", message: r?.message },
    })[r?.code] || null;

  async function lockwellReady() {
    const st = await send({ cmd: "status" });
    return st?.type === "status" && st.paired && st.state === "unlocked";
  }
  const host = () => location.hostname.replace(/^www\./, "");

  function pkPanel(title, text) {
    mount();
    pkBox.replaceChildren();
    const t = el("div", "title");
    t.append(markEl(), el("span", null, title));
    pkBox.append(t);
    if (text) pkBox.append(text);
    pkBox.classList.add("on");
  }
  const closePk = () => pkBox.classList.remove("on");

  function passkeyButton(req, k) {
    const b = itemButton("KEY", k.title, k.user_name || "Passkey", (e) => e.isTrusted && usePasskey(req, k));
    const av = b.querySelector(".av");
    av.className = "av passkey";
    av.textContent = "\u{1F511}";
    return b;
  }

  async function onCreate(id, req) {
    if (!(await lockwellReady())) return reply(id, FALLBACK);
    const p = el("p");
    const site = req.rp_id || host();
    p.append("Lockwell keeps it with your logins, so you can sign in on every computer where you use Lockwell. Account: ", el("b", null, req.user_name || req.user_display_name || "—"));
    pkPanel(`Save a passkey for ${site}?`, p);
    const row = el("div", "row");
    const other = el("button", "link", "Use another device");
    const cancel = el("button", "btn", "Cancel");
    const save = el("button", "btn primary", "Save in Lockwell");
    other.addEventListener("click", (e) => e.isTrusted && (closePk(), reply(id, FALLBACK)));
    cancel.addEventListener("click", (e) => {
      if (!e.isTrusted) return;
      closePk();
      reply(id, { action: "error", name: "NotAllowedError", message: "The person cancelled." });
    });
    save.addEventListener("click", async (e) => {
      if (!e.isTrusted) return;
      save.disabled = true;
      const r = await send({ cmd: "passkey-create", request: req });
      if (r?.type === "passkey_created") {
        reply(id, { action: "created", data: r });
        p.textContent = "Passkey saved in Lockwell.";
        row.replaceChildren();
        setTimeout(closePk, 1400);
      } else if (errorFor(r)) {
        closePk();
        reply(id, errorFor(r));
      } else {
        p.textContent = messageFor(r) || "Lockwell couldn't save the passkey.";
        save.disabled = false;
      }
    });
    row.append(other, cancel, save);
    pkBox.append(row);
    save.focus();
  }

  async function usePasskey(req, k) {
    const r = await send({ cmd: "passkey-get", rp_id: req.rp_id, credential_id: k.credential_id, challenge: req.challenge });
    if (r?.type === "passkey_assertion") {
      closePk();
      menu.classList.remove("on");
      if (pendingGet === req) pendingGet = null;
      reply(req.id, { action: "assertion", data: r });
    } else if (errorFor(r)) {
      closePk();
      reply(req.id, errorFor(r));
    } else {
      showNote(messageFor(r) || "Lockwell couldn't sign in with that passkey.");
    }
  }

  async function onGet(id, req) {
    const list = await send({ cmd: "passkey-list", rp_id: req.rp_id, allow: req.allow });
    if (list?.type !== "passkeys" || !list.items.length) return reply(id, FALLBACK);
    const pending = { ...req, id, items: list.items };
    if (req.conditional) {
      // Shown in Lockwell's menu in the sign-in field, like the browser's own suggestions.
      pendingGet = pending;
      return;
    }
    pkPanel(`Sign in to ${req.rp_id || host()} with a passkey`, null);
    const listEl = el("div", "list");
    for (const k of list.items) listEl.append(passkeyButton(pending, k));
    const row = el("div", "row");
    const other = el("button", "link", "Use another device");
    const cancel = el("button", "btn", "Cancel");
    other.addEventListener("click", (e) => e.isTrusted && (closePk(), reply(id, FALLBACK)));
    cancel.addEventListener("click", (e) => {
      if (!e.isTrusted) return;
      closePk();
      reply(id, { action: "error", name: "NotAllowedError", message: "The person cancelled." });
    });
    row.append(other, cancel);
    pkBox.append(listEl, row);
    listEl.querySelector(".item")?.focus();
  }

  addEventListener("message", (e) => {
    if (e.source !== window || e.data?.channel !== CHANNEL) return;
    const { dir, id, kind, payload } = e.data;
    if (dir === "cancel") {
      answered.add(id);
      if (pendingGet?.id === id) pendingGet = null;
      closePk();
      return;
    }
    if (dir !== "req" || typeof id !== "number" || !payload) return;
    // A new request replaces a waiting conditional one.
    if (pendingGet) {
      reply(pendingGet.id, { action: "error", name: "AbortError", message: "Replaced by a new request." });
      pendingGet = null;
    }
    const run = kind === "create" ? onCreate(id, payload) : kind === "get" ? onGet(id, payload) : Promise.resolve(reply(id, FALLBACK));
    run.catch(() => reply(id, FALLBACK));
  });
  // Tell webauthn.js (in the page) that Lockwell is listening.
  postMessage({ channel: CHANNEL, dir: "ready" }, location.origin);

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
