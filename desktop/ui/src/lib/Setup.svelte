<script lang="ts">
  // First-time setup, shown once right after a new vault is created. Each step
  // can be skipped; everything here is also in Settings.
  import { onMount } from "svelte";
  import { open } from "@tauri-apps/plugin-dialog";
  import { api, errText, type CsvSource, type InstalledBrowser, type Settings, type VaultMeta } from "./api";
  import Icon from "./Icon.svelte";
  import Logo from "./Logo.svelte";
  import EmergencyKit from "./EmergencyKit.svelte";
  import { toast } from "./toast.svelte";

  let { settings, onSettings, onDone }: { settings: Settings; onSettings: (s: Settings) => Promise<void>; onDone: () => void } = $props();

  type Step = "hello" | "browser" | "import" | "startup" | "kit" | "done";
  let steps = $state<Step[]>(["browser", "import", "startup", "kit", "done"]);
  let at = $state(0);
  const step = $derived(steps[at]);
  let busy = $state(false);

  let helloOn = $state(false);
  let installed = $state<InstalledBrowser[]>([]);
  let vaults = $state<VaultMeta[]>([]);
  let added = $state<null | { name: string; folder: string; page: string }>(null);
  let source = $state<CsvSource>("auto");
  let imported = $state(0);
  let showKit = $state(false);
  let kitSeen = $state(false);

  onMount(async () => {
    const h = await api.helloStatus().catch(() => null);
    if (h?.available && !h.enabled) steps = ["hello", ...steps];
    installed = await api.browsersInstalled().catch(() => []);
    vaults = await api.listVaults().catch(() => []);
  });

  const next = () => (at = Math.min(at + 1, steps.length - 1));

  async function hello() {
    busy = true;
    try {
      await api.helloEnable();
      helloOn = true;
      next();
    } catch (e) {
      toast(errText(e), "error", 6000);
    } finally {
      busy = false;
    }
  }

  const pages: Record<string, string> = { chrome: "chrome://extensions", edge: "edge://extensions", brave: "brave://extensions", opera: "opera://extensions", "opera-gx": "opera://extensions", vivaldi: "vivaldi://extensions" };
  async function addTo(b: InstalledBrowser) {
    try {
      const s = await api.extensionAdd(b.id);
      added = { name: b.name, folder: s.folder, page: pages[b.id] ?? "" };
    } catch (e) {
      toast(errText(e), "error", 6000);
    }
  }

  async function importCsv() {
    const path = await open({ multiple: false, directory: false, filters: [{ name: "CSV export", extensions: ["csv"] }] });
    if (!path || Array.isArray(path) || !vaults.length) return;
    busy = true;
    try {
      const r = await api.importCsv(path, source, vaults[0].id);
      imported += r.imported;
      toast(`Imported ${r.imported} item${r.imported === 1 ? "" : "s"}. Delete the CSV file now — it isn't encrypted.`, "ok", 7000);
    } catch (e) {
      toast(errText(e), "error", 6000);
    } finally {
      busy = false;
    }
  }

  async function toggle(key: "start_with_windows" | "close_to_tray", on: boolean) {
    try {
      await onSettings({ ...settings, [key]: on });
    } catch (e) {
      toast(errText(e), "error", 6000);
    }
  }
</script>

<div class="overlay setup-overlay" role="presentation">
  <div class="dialog glass setup" role="dialog" aria-modal="true" aria-label="Set up Lockwell">
    <div class="dots" aria-hidden="true">
      {#each steps as s, i (s)}<span class:on={i === at} class:done={i < at}></span>{/each}
    </div>

    {#if step === "hello"}
      <div class="icon"><Icon name="fingerprint" size={28} /></div>
      <h2>Unlock with Windows Hello</h2>
      <p class="muted">Use your face, fingerprint or PIN instead of typing your master password every time. Your master password still works, and Windows asks for it again after you change your master password.</p>
      <div class="end">
        <button class="btn" onclick={next}>Not now</button>
        <button class="btn primary" onclick={hello} disabled={busy}>{busy ? "Waiting for Windows Hello…" : "Turn on Windows Hello"}</button>
      </div>
    {:else if step === "browser"}
      <div class="icon"><Icon name="browser" size={28} /></div>
      <h2>Fill passwords in your browser</h2>
      {#if added}
        <p class="muted">Lockwell opened {added.name}'s extensions page{added.page ? ` (${added.page})` : ""} and the extension folder. In {added.name}:</p>
        <ol class="steps">
          <li>Turn on <b>Developer mode</b> (top right).</li>
          <li>Click <b>Load unpacked</b> and choose the folder Lockwell opened.</li>
          <li>Click the Lockwell button in the toolbar, then <b>Connect to Lockwell</b>.</li>
        </ol>
      {:else if installed.length}
        <p class="muted">The Lockwell extension suggests and fills your logins, saves new ones, and warns you on look-alike sites. Add it to:</p>
        <div class="browsers">
          {#each installed as b (b.id)}<button class="btn" onclick={() => addTo(b)}>{b.name}</button>{/each}
        </div>
      {:else}
        <p class="muted">No supported browser was found. Lockwell works with Chrome, Edge, Brave, Opera and Vivaldi; add the extension later from Settings → Browser extension.</p>
      {/if}
      <div class="end">
        <button class="btn" onclick={next}>{added ? "Done" : "Skip"}</button>
      </div>
    {:else if step === "import"}
      <div class="icon"><Icon name="upload" size={28} /></div>
      <h2>Bring your passwords</h2>
      <p class="muted">Export a CSV file from your browser or password manager, then choose it here. KeePass and Credential Exchange files can be imported from Settings → Import.</p>
      <div class="row">
        <select bind:value={source} aria-label="Exported from">
          <option value="auto">Detect automatically</option>
          <option value="chrome">Chrome / Edge</option>
          <option value="firefox">Firefox</option>
          <option value="bitwarden">Bitwarden</option>
          <option value="one_password">1Password</option>
        </select>
        <button class="btn" onclick={importCsv} disabled={busy}><Icon name="upload" size={16} /> Choose CSV file…</button>
      </div>
      {#if imported}<p class="ok"><Icon name="check" size={16} /> {imported} item{imported === 1 ? "" : "s"} imported.</p>{/if}
      <div class="end">
        <button class="btn" onclick={next}>{imported ? "Next" : "Skip"}</button>
      </div>
    {:else if step === "startup"}
      <div class="icon"><Icon name="clock" size={28} /></div>
      <h2>Always ready</h2>
      <p class="muted">The browser extension and Quick Access (Ctrl+Shift+Space) work while Lockwell is running.</p>
      <label class="check opt">
        <span class="toggle"><input type="checkbox" checked={settings.start_with_windows} onchange={(e) => toggle("start_with_windows", e.currentTarget.checked)} /><span></span></span>
        <span><b>Start with Windows</b>{" "}<span class="faint small">— starts locked, in the tray</span></span>
      </label>
      <label class="check opt">
        <span class="toggle"><input type="checkbox" checked={settings.close_to_tray} onchange={(e) => toggle("close_to_tray", e.currentTarget.checked)} /><span></span></span>
        <span><b>Keep running in the tray when closed</b></span>
      </label>
      <div class="end"><button class="btn primary" onclick={next}>Next</button></div>
    {:else if step === "kit"}
      <div class="icon"><Icon name="kit" size={28} /></div>
      <h2>Save your Emergency Kit</h2>
      <p class="muted">Nobody can reset your master password, not even Lockwell. The Emergency Kit is a page to print or save with where your vault is and a space to write the password, so you can always get back in.</p>
      <div class="end">
        <button class="btn" onclick={next}>{kitSeen ? "Next" : "Later"}</button>
        <button class="btn primary" onclick={() => { showKit = true; kitSeen = true; }}>Open the Emergency Kit</button>
      </div>
    {:else}
      <div class="logo"><Logo size={52} /></div>
      <h2>You're all set</h2>
      <p class="muted">
        {helloOn ? "Windows Hello unlocks Lockwell. " : ""}Add logins with the + button, or let the browser extension save them as you sign in. Everything here can be changed in Settings.
      </p>
      <div class="end"><button class="btn primary" onclick={onDone}>Start using Lockwell</button></div>
    {/if}
  </div>
</div>

{#if showKit}<EmergencyKit onClose={() => (showKit = false)} />{/if}

<style>
  .end {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
    margin-top: 6px;
  }
  .setup {
    width: min(500px, calc(100vw - 48px));
    gap: 12px;
  }
  .dots {
    display: flex;
    gap: 6px;
    justify-content: center;
  }
  .dots span {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--border);
  }
  .dots span.done {
    background: var(--text-3);
  }
  .dots span.on {
    background: var(--accent);
    width: 20px;
    border-radius: 4px;
  }
  .icon,
  .logo {
    align-self: flex-start;
    color: var(--accent);
  }
  .icon {
    width: 52px;
    height: 52px;
    display: grid;
    place-items: center;
    border-radius: 14px;
    background: var(--surface-2);
  }
  .browsers,
  .row {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    align-items: center;
  }
  .steps {
    margin: 0;
    padding-left: 20px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .opt {
    align-items: flex-start;
    gap: 10px;
  }
  .ok {
    display: flex;
    gap: 6px;
    align-items: center;
    color: var(--ok);
    font-weight: 600;
    margin: 0;
  }
</style>
