// Lockwell toolbar popup. It never receives a password: filling goes from the
// service worker straight to the page's content script.
const view = document.getElementById("view");
const site = document.getElementById("site");
const genBtn = document.getElementById("gen");

const send = (msg) => chrome.runtime.sendMessage(msg);

function h(tag, attrs = {}, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "onclick") n.addEventListener("click", v);
    else if (k === "class") n.className = v;
    else n.setAttribute(k, v);
  }
  for (const c of children) n.append(c);
  return n;
}

function show(...nodes) {
  view.replaceChildren(...nodes);
}

function message(text, ...extra) {
  show(h("p", { class: "msg" }, text), ...extra);
}

async function render() {
  show(h("div", { class: "spin" }));
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  try {
    site.textContent = tab?.url ? new URL(tab.url).hostname || "This page" : "This page";
  } catch {
    site.textContent = "This page";
  }

  // Firefox lets people take away an extension's access to websites.
  const sites = { origins: ["https://*/*", "http://*/*"] };
  if (chrome.permissions?.contains && !(await chrome.permissions.contains(sites))) {
    genBtn.hidden = true;
    return message(
      "Lockwell needs access to websites to fill in logins, passkeys and cards.",
      h("button", { class: "primary", onclick: async () => {
        if (await chrome.permissions.request(sites)) render();
      } }, "Allow access"),
    );
  }

  const st = await send({ cmd: "status" });
  genBtn.hidden = true;
  if (st?.type === "error") {
    if (st.code === "not_running") {
      return message(
        "Lockwell isn't running.",
        h("button", { class: "primary", onclick: async () => {
          await send({ cmd: "launch" });
          message("Starting Lockwell…");
          setTimeout(render, 2500);
        } }, "Open Lockwell"),
      );
    }
    return message(st.message || "Lockwell isn't available.");
  }
  if (st?.type !== "status") return message("Lockwell isn't available.");
  if (st.state === "setup") return message("Open Lockwell and create your vault first.");
  if (!st.paired) return renderPair();
  if (st.state === "locked") {
    return message("Lockwell is locked. Unlock it in the app, then open this again.",
      h("button", { class: "ghost", onclick: render }, "I've unlocked it"));
  }
  genBtn.hidden = false;

  const r = await send({ cmd: "matches", tabId: tab?.id });
  if (r?.type === "error") return message(r.message);
  if (!r?.origin) return message("Lockwell can fill logins on websites (http and https pages).");
  if (!r.items.length) return message("No logins saved for this site yet. Sign in and Lockwell will offer to save it.");
  const list = h("div", { class: "list" });
  // The browser's own copy of this page's icon, for exact matches.
  const icon = tab?.favIconUrl && /^(https?:|data:image\/)/.test(tab.favIconUrl) ? tab.favIconUrl : null;
  for (const it of r.items) {
    const av = h("span", { class: "av" }, (it.title || "?").trim().charAt(0).toUpperCase());
    if (icon && it.exact) {
      const img = h("img", { alt: "" });
      img.addEventListener("load", () => {
        av.replaceChildren(img);
        av.classList.add("site");
      });
      img.src = icon;
    }
    list.append(
      h("button", { class: "item", title: "Fill this login", onclick: async () => {
        const f = await send({ cmd: "fill", itemId: it.id, tabId: tab.id });
        if (f?.type === "filled") window.close();
        else message(f?.message || "Couldn't fill this page.");
      } },
        av,
        h("span", {}, h("div", { class: "t" }, it.title), h("div", { class: "s" }, it.username || "No username")),
        h("span", { class: "fill" }, "Fill"),
      ),
    );
  }
  show(list);
}

async function renderPair() {
  message(
    "Connect this browser to Lockwell. You'll confirm a code in the app.",
    h("button", { class: "primary", onclick: pair }, "Connect to Lockwell"),
  );
}

async function pair() {
  const r = await send({ cmd: "pair" });
  if (r?.type === "pending") {
    show(
      h("p", { class: "msg" }, "Lockwell shows a request with this code. If the codes match, click ", h("strong", {}, "Allow"), " there, then open this button again."),
      h("div", { class: "code" }, r.code),
      h("div", { class: "spin" }),
    );
    poll();
  } else if (r?.type === "status" && r.paired) {
    render();
  } else {
    message(r?.message || "Pairing didn't work.", h("button", { class: "ghost", onclick: renderPair }, "Try again"));
  }
}

let polling = 0;
async function poll() {
  const run = ++polling;
  for (let i = 0; i < 90 && run === polling; i++) {
    await new Promise((r) => setTimeout(r, 2000));
    const r = await send({ cmd: "pair" });
    if (r?.type === "status" && r.paired) return render();
    if (r?.type === "error") return message(r.message, h("button", { class: "ghost", onclick: renderPair }, "Try again"));
  }
}

genBtn.addEventListener("click", async () => {
  // Lockwell copies it (kept out of Windows clipboard history, cleared after 30 s).
  const r = await send({ cmd: "generate" });
  if (r?.type !== "generated") return;
  view.querySelector(".gen")?.remove();
  view.querySelector(".gen-note")?.remove();
  view.append(h("div", { class: "gen" }, h("code", {}, r.password)), h("p", { class: "msg gen-note" }, "Copied. Lockwell clears it from the clipboard shortly."));
});

render();
