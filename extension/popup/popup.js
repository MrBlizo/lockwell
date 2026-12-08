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
  for (const it of r.items) {
    list.append(
      h("button", { class: "item", title: "Fill this login", onclick: async () => {
        const f = await send({ cmd: "fill", itemId: it.id, tabId: tab.id });
        if (f?.type === "filled") window.close();
        else message(f?.message || "Couldn't fill this page.");
      } },
        h("span", { class: "av" }, (it.title || "?").trim().charAt(0).toUpperCase()),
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
  const r = await send({ cmd: "generate" });
  if (r?.type !== "generated") return;
  const code = h("code", {}, r.password);
  const copy = h("button", { class: "ghost", onclick: async () => {
    await navigator.clipboard.writeText(r.password);
    copy.textContent = "Copied";
    setTimeout(() => navigator.clipboard.writeText("").catch(() => {}), 30_000);
  } }, "Copy");
  view.querySelector(".gen")?.remove();
  view.append(h("div", { class: "gen" }, code, copy));
});

render();
