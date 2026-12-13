<script lang="ts">
  import { listen } from "@tauri-apps/api/event";
  import { onDestroy, onMount } from "svelte";
  import Detail from "./lib/Detail.svelte";
  import Editor from "./lib/Editor.svelte";
  import Generator from "./lib/Generator.svelte";
  import Icon from "./lib/Icon.svelte";
  import Items from "./lib/Items.svelte";
  import OneDrive from "./lib/OneDrive.svelte";
  import Settings from "./lib/Settings.svelte";
  import Setup from "./lib/Setup.svelte";
  import Reprompt from "./lib/Reprompt.svelte";
  import { checkUpdates } from "./lib/updates.svelte";
  import Unlock from "./lib/Unlock.svelte";
  import Welcome from "./lib/Welcome.svelte";
  import { api, message, type ItemKind, type ItemSummary, type Outcome, type Status } from "./lib/api";
  import { show, toast } from "./lib/toast.svelte";

  type View =
    | { name: "list" }
    | { name: "item"; id: string }
    | { name: "edit"; id: string | null; kind: ItemKind }
    | { name: "settings" }
    | { name: "onedrive" };

  let status = $state<Status | null>(null);
  let items = $state<ItemSummary[]>([]);
  let stack = $state<View[]>([{ name: "list" }]);
  let version = $state(0);
  let syncing = $state(false);
  let syncProblem = $state("");
  let generator = $state(false);
  let newPassword = $state(false);
  let newPasswordText = $state("");
  let newPasswordBusy = $state(false);
  let newPasswordError = $state("");
  let signingIn = $state(false);
  // First-run setup (one tap to make Lockwell the autofill service, and so on).
  let setupOpen = $state(false);
  const SETUP_KEY = "lockwell.setup-done";
  function setupSeen(): boolean {
    try {
      return localStorage.getItem(SETUP_KEY) === "1";
    } catch {
      return false;
    }
  }
  function finishSetup() {
    try {
      localStorage.setItem(SETUP_KEY, "1");
    } catch {
      // Not kept: it shows again next time, which is harmless.
    }
    setupOpen = false;
  }

  const top = $derived(stack[stack.length - 1]);

  // ------------------------------------------------------------ navigation (Android's back button)

  function push(v: View) {
    stack.push(v);
    history.pushState({ depth: stack.length }, "");
  }

  function back() {
    if (stack.length > 1) history.back();
  }

  function home() {
    const extra = stack.length - 1;
    if (extra > 0) history.go(-extra);
  }

  function onpopstate() {
    if (stack.length > 1) stack.pop();
  }

  // ------------------------------------------------------------ data

  async function refresh() {
    status = await api.status();
    if (status.unlocked) {
      // First unlock after installing, and Lockwell isn't the autofill service yet.
      if (!setupSeen() && status.autofill.supported && !status.autofill.enabled) setupOpen = true;
      if (status.auto_update) checkUpdates();
      items = await api.items();
    } else {
      items = [];
      stack = [{ name: "list" }];
    }
  }

  async function reloadItems() {
    if (!status?.unlocked) return;
    items = await api.items().catch(() => items);
    version++;
  }

  function outcome(o: Outcome) {
    syncProblem = "";
    if (o.result === "new_password") newPassword = true;
    if (o.result === "rolled_back") show("An older copy was put back in OneDrive. Lockwell kept your newer changes.");
  }

  async function syncNow() {
    if (syncing) return;
    if (!status?.onedrive) {
      push({ name: "settings" });
      return;
    }
    syncing = true;
    try {
      const o = await api.oneDriveSync();
      outcome(o);
      if (o.result === "up_to_date" || o.result === "received" || o.result === "sent") show("In sync with OneDrive");
      await reloadItems();
    } catch (e) {
      syncProblem = message(e);
    } finally {
      syncing = false;
      status = await api.status();
    }
  }

  async function submitNewPassword(e: Event) {
    e.preventDefault();
    newPasswordBusy = true;
    newPasswordError = "";
    try {
      outcome(await api.oneDriveNewPassword(newPasswordText));
      newPassword = false;
      newPasswordText = "";
      show("Now using the new master password");
      await refresh();
    } catch (err) {
      newPasswordError = message(err);
    } finally {
      newPasswordBusy = false;
    }
  }

  async function startOneDrive() {
    signingIn = true;
    try {
      await api.oneDriveSignIn();
    } catch (e) {
      signingIn = false;
      show(message(e), true);
    }
  }

  // ------------------------------------------------------------ lifecycle

  async function visibility() {
    if (document.hidden) {
      api.appHidden();
      return;
    }
    const unlocked = await api.appVisible().catch(() => false);
    if (status?.unlocked && !unlocked) {
      generator = false;
      await refresh();
    } else {
      status = await api.status();
    }
  }

  const unlisten: (() => void)[] = [];

  onMount(async () => {
    history.replaceState({ depth: 1 }, "");
    window.addEventListener("popstate", onpopstate);
    document.addEventListener("visibilitychange", visibility);
    unlisten.push(
      await listen<{ outcome: Outcome | null; error: string | null }>("sync", async (e) => {
        if (e.payload.error) syncProblem = e.payload.error;
        else if (e.payload.outcome) outcome(e.payload.outcome);
        if (status) status = await api.status();
      }),
      await listen("vault-changed", reloadItems),
      await listen<{ account: string | null; error: string | null }>("onedrive-signed-in", async (e) => {
        signingIn = false;
        if (e.payload.error) {
          show(e.payload.error, true);
          return;
        }
        show(`Signed in as ${e.payload.account}`);
        status = await api.status();
        if (!status.onedrive) push({ name: "onedrive" });
      }),
    );
    await refresh();
  });

  onDestroy(() => {
    window.removeEventListener("popstate", onpopstate);
    document.removeEventListener("visibilitychange", visibility);
    unlisten.forEach((u) => u());
  });
</script>

{#if !status}
  <div class="screen"></div>
{:else if !status.has_vault}
  {#if top.name === "onedrive"}
    <OneDrive
      {status}
      onback={back}
      onlinked={() => {
        setupOpen = true;
        refresh();
      }}
    />
  {:else}
    <Welcome
      oncreated={() => {
        setupOpen = true;
        refresh();
      }}
      onedrive={startOneDrive}
    />
    {#if signingIn}
      <div class="toast">Signing in to OneDrive in your browser…</div>
    {/if}
  {/if}
{:else if !status.unlocked}
  <Unlock {status} onunlocked={refresh} />
{:else if setupOpen}
  <Setup {status} onchanged={async () => { status = await api.status(); }} ondone={finishSetup} />
{:else if top.name === "item"}
  <Detail
    id={top.id}
    {version}
    onback={back}
    onedit={() => push({ name: "edit", id: top.name === "item" ? top.id : null, kind: "login" })}
    ongone={() => {
      reloadItems();
      back();
    }}
  />
{:else if top.name === "edit"}
  {#key top}
    <Editor
      id={top.id}
      kind={top.kind}
      oncancel={back}
      onsaved={async (id) => {
        await reloadItems();
        const wasNew = top.name === "edit" && !top.id;
        back();
        if (wasNew) setTimeout(() => push({ name: "item", id }), 50);
      }}
    />
  {/key}
{:else if top.name === "settings"}
  <Settings
    {status}
    {syncing}
    onback={back}
    onchanged={async () => (status = await api.status())}
    onchoosefile={() => push({ name: "onedrive" })}
    onsync={syncNow}
  />
{:else if top.name === "onedrive"}
  <OneDrive
    {status}
    onback={back}
    onlinked={async (needsUnlock) => {
      home();
      if (needsUnlock) await refresh();
      else {
        status = await api.status();
        await reloadItems();
      }
    }}
  />
{:else}
  <Items
    {items}
    chromeOff={status.autofill.enabled && status.autofill.chrome === false}
    {syncing}
    {syncProblem}
    onopen={(id) => push({ name: "item", id })}
    onnew={(kind) => push({ name: "edit", id: null, kind })}
    onsettings={() => push({ name: "settings" })}
    ongenerator={() => (generator = true)}
    onlock={async () => {
      await api.lock();
      await refresh();
    }}
    onsync={syncNow}
  />
{/if}

{#if status?.unlocked}
  <Reprompt fingerprint={status.biometric_enabled} />
{/if}

{#if generator && status?.unlocked}
  <Generator onclose={() => (generator = false)} />
{/if}

{#if newPassword && status?.unlocked}
  <div class="overlay">
    <form class="sheet" onsubmit={submitNewPassword}>
      <div class="grip"></div>
      <h2>Your master password changed</h2>
      <p class="note">It was changed on another device. Enter the new master password to keep syncing; changes made on this phone are kept.</p>
      <div class="input">
        <input type="password" bind:value={newPasswordText} placeholder="New master password" autocomplete="off" />
      </div>
      {#if newPasswordError}<p class="error">{newPasswordError}</p>{/if}
      <div class="actions">
        <button type="button" class="btn" onclick={() => (newPassword = false)}>Later</button>
        <button class="btn primary" disabled={!newPasswordText || newPasswordBusy}>
          {#if newPasswordBusy}<span class="spin"></span>{:else}Continue{/if}
        </button>
      </div>
    </form>
  </div>
{/if}

{#if toast.text}
  <div class="toast" class:bad={toast.bad} role="status"><Icon name={toast.bad ? "alert" : "check"} size={16} /> {toast.text}</div>
{/if}
