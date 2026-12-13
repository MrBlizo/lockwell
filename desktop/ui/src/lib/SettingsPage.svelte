<script lang="ts">
  import { clearIcons } from "./siteIcons.svelte";
  import { updates, checkForUpdates, installUpdate } from "./updates.svelte";
  import { onMount } from "svelte";
  import { open, save } from "@tauri-apps/plugin-dialog";
  import { api, errText, type InstalledBrowser, type ExtensionSetup, formatDate, relativeDays, type BridgeStatus, type CsvSource, type Settings, type Strength, type VaultMeta } from "./api";
  import { toast } from "./toast.svelte";
  import Icon from "./Icon.svelte";
  import StrengthMeter from "./StrengthMeter.svelte";
  import EmergencyKit from "./EmergencyKit.svelte";

  let { settings, vaults, location, demo, onSettings, onChanged, onRefresh, onLocked }: {
    settings: Settings;
    vaults: VaultMeta[];
    location: string;
    demo: boolean;
    onSettings: (s: Settings) => Promise<void>;
    onChanged: () => Promise<void>;
    onRefresh: () => Promise<void>;
    onLocked?: () => void;
  } = $props();

  let showKit = $state(false);

  // ---- Windows Hello
  let hello = $state<{ available: boolean; enabled: boolean } | null>(null);
  let helloBusy = $state(false);
  onMount(async () => (hello = await api.helloStatus().catch(() => null)));
  async function toggleHello(on: boolean) {
    helloBusy = true;
    try {
      if (on) await api.helloEnable();
      else await api.helloDisable();
      hello = await api.helloStatus();
      toast(on ? "Windows Hello can now unlock Lockwell" : "Windows Hello unlock turned off", "ok");
      await onRefresh();
    } catch (e) {
      toast(errText(e), "error", 6000);
      hello = await api.helloStatus().catch(() => hello);
    } finally {
      helloBusy = false;
    }
  }

  // ---- browser extension
  let bridge = $state<BridgeStatus | null>(null);
  let bridgeBusy = $state(false);
  let installed = $state<InstalledBrowser[]>([]);
  onMount(async () => {
    bridge = await api.browsersStatus().catch(() => null);
    installed = await api.browsersInstalled().catch(() => []);
  });
  // "Add to browser": the steps that are left for the person.
  let adding = $state<null | { name: string; setup: ExtensionSetup; page: string }>(null);
  const pages: Record<string, string> = { chrome: "chrome://extensions", edge: "edge://extensions", brave: "brave://extensions", opera: "opera://extensions", "opera-gx": "opera://extensions", vivaldi: "vivaldi://extensions" };
  async function addTo(b: InstalledBrowser) {
    try {
      const setup = await api.extensionAdd(b.id);
      bridge = await api.browsersStatus().catch(() => bridge);
      adding = { name: b.name, setup, page: pages[b.id] ?? "" };
    } catch (e) {
      toast(errText(e), "error", 6000);
    }
  }
  async function copyFolder() {
    if (!adding) return;
    await navigator.clipboard.writeText(adding.setup.folder).catch(() => {});
    toast("Folder path copied", "ok");
  }
  const registered = $derived(bridge?.browsers.some((b) => b.registered) ?? false);
  async function connectBrowsers() {
    bridgeBusy = true;
    try {
      bridge = await api.browsersRegister();
      toast("Browsers can now find Lockwell. Install the extension, then click its toolbar button.", "ok", 6000);
    } catch (e) {
      toast(errText(e), "error", 6000);
    } finally {
      bridgeBusy = false;
    }
  }
  async function disconnectBrowsers() {
    bridge = await api.browsersUnregister().catch(() => bridge);
  }
  async function revoke(hash: string, name: string) {
    try {
      await api.browserRevoke(hash);
      await onRefresh();
      toast(`${name} can no longer use Lockwell`);
    } catch (e) {
      toast(errText(e), "error");
    }
  }

  let kdf = $state<{ memory_kib: number; iterations: number; parallelism: number } | null>(null);

  // Vault location (a OneDrive folder to use the vault on several computers).
  let loc = $state<{ folder: string; default_folder: string; custom: boolean } | null>(null);
  let locBusy = $state(false);
  let locError = $state("");
  let existsIn = $state<string | null>(null);
  onMount(async () => (loc = await api.vaultLocation().catch(() => null)));
  async function relocate(folder: string | null, useExisting = false) {
    locBusy = true;
    locError = "";
    try {
      const r = await api.moveVault(folder, useExisting);
      existsIn = null;
      if (r.switched) {
        toast("Switched to the vault in that folder. Unlock it with its master password.", "ok");
        onLocked?.();
        return;
      }
      loc = await api.vaultLocation();
      toast(folder ? "Vault moved. Changes now sync through that folder." : "Vault moved back to this computer.", "ok");
    } catch (e) {
      const m = errText(e);
      if (m === "EXISTS") existsIn = folder;
      else locError = m;
    } finally {
      locBusy = false;
    }
  }
  async function chooseFolder() {
    const folder = await open({ directory: true, multiple: false, title: "Choose a folder for your vault, for example in OneDrive" });
    if (typeof folder === "string") relocate(folder);
  }
  onMount(async () => (kdf = await api.kdfInfo().catch(() => null)));

  async function update(patch: Partial<Settings>) {
    try {
      await onSettings({ ...settings, ...patch });
    } catch (e) {
      toast(errText(e), "error");
    }
  }

  // ---- master password
  let cur = $state("");
  let next = $state("");
  let next2 = $state("");
  let pwBusy = $state(false);
  let pwError = $state("");
  let pwStrength = $state<Strength | null>(null);
  let st: ReturnType<typeof setTimeout> | undefined;
  function onNext() {
    clearTimeout(st);
    const v = next;
    st = setTimeout(async () => (pwStrength = v ? await api.strength(v).catch(() => null) : null), 150);
  }
  async function changePassword(e: Event) {
    e.preventDefault();
    pwError = "";
    if (next !== next2) return (pwError = "The new passwords don't match.");
    if ((pwStrength?.score ?? 0) < 2) return (pwError = "Choose a stronger new password.");
    pwBusy = true;
    try {
      const r = await api.changeMasterPassword(cur, next);
      cur = next = next2 = "";
      pwStrength = null;
      toast(
        r.quick_unlock_reset
          ? "Master password changed. Old backups were removed; turn Windows Hello unlock on again."
          : "Master password changed. Old backups locked with the old password were removed.",
        "ok",
        6500,
      );
      hello = await api.helloStatus().catch(() => hello);
      await onRefresh();
    } catch (err) {
      pwError = errText(err);
    } finally {
      pwBusy = false;
    }
  }

  // ---- vaults
  let renaming = $state<string | null>(null);
  let renameText = $state("");
  async function rename(id: string) {
    try {
      await api.renameVault(id, renameText);
      renaming = null;
      await onChanged();
    } catch (e) {
      toast(errText(e), "error");
    }
  }
  // Deleting a vault moves its items to another vault first.
  let deleting = $state<VaultMeta | null>(null);
  let moveTo = $state("");
  function askRemove(v: VaultMeta) {
    deleting = v;
    moveTo = vaults.find((x) => x.id !== v.id)?.id ?? "";
  }
  async function removeVault() {
    if (!deleting) return;
    try {
      await api.deleteVault(deleting.id, moveTo || null);
      await onChanged();
      toast(`Vault “${deleting.name}” deleted`);
      deleting = null;
    } catch (e) {
      toast(errText(e), "error");
    }
  }

  // ---- import / export
  let source = $state<CsvSource>("auto");
  let importVault = $state("");
  $effect(() => {
    if (!importVault && vaults.length) importVault = vaults[0].id;
  });
  async function importCsv() {
    const path = await open({ multiple: false, directory: false, filters: [{ name: "CSV export", extensions: ["csv"] }] });
    if (!path || Array.isArray(path)) return;
    try {
      const r = await api.importCsv(path, source, importVault);
      await onChanged();
      toast(`Imported ${r.imported} item${r.imported === 1 ? "" : "s"}${r.skipped ? ` (${r.skipped} skipped)` : ""}. Delete the CSV file now — it isn't encrypted.`, "ok", 7000);
    } catch (e) {
      toast(errText(e), "error", 6000);
    }
  }

  function summary(r: { imported: number; skipped: number; files: number; files_too_large: number }) {
    let t = `Imported ${r.imported} item${r.imported === 1 ? "" : "s"}`;
    if (r.files) t += ` and ${r.files} attached file${r.files === 1 ? "" : "s"}`;
    if (r.skipped) t += ` (${r.skipped} empty or in the recycle bin skipped)`;
    if (r.files_too_large) t += `. ${r.files_too_large} file${r.files_too_large === 1 ? " was" : "s were"} larger than 25 MB and left out`;
    return t + ".";
  }

  // KeePass (.kdbx)
  let kdbx = $state<null | { path: string; keyfile: string | null }>(null);
  let kpw = $state("");
  let kBusy = $state(false);
  let kError = $state("");
  const baseName = (p: string) => p.split(/[\\/]/).pop() || p;
  async function startKdbx() {
    const path = await open({ multiple: false, directory: false, filters: [{ name: "KeePass database", extensions: ["kdbx"] }] });
    if (!path || Array.isArray(path)) return;
    kpw = kError = "";
    kdbx = { path, keyfile: null };
  }
  async function chooseKeyfile() {
    const path = await open({ multiple: false, directory: false, title: "Choose the KeePass key file" });
    if (kdbx && typeof path === "string") kdbx.keyfile = path;
  }
  async function runKdbx(e: Event) {
    e.preventDefault();
    if (!kdbx || kBusy) return;
    if (!kpw && !kdbx.keyfile) return (kError = "Enter the KeePass database's password, or choose its key file.");
    kBusy = true;
    kError = "";
    try {
      const r = await api.importKdbx(kdbx.path, kpw, kdbx.keyfile, importVault);
      kdbx = null;
      kpw = "";
      await onChanged();
      toast(summary(r), "ok", 7000);
    } catch (err) {
      kError = errText(err);
    } finally {
      kBusy = false;
    }
  }

  // Credential Exchange Format (CXF)
  async function importCxf() {
    const path = await open({ multiple: false, directory: false, filters: [{ name: "Credential Exchange file", extensions: ["json", "cxf"] }] });
    if (!path || Array.isArray(path)) return;
    try {
      const r = await api.importCxf(path, importVault);
      await onChanged();
      toast(`${summary(r)} Delete the file now — it isn't encrypted.`, "ok", 7000);
    } catch (e) {
      toast(errText(e), "error", 6000);
    }
  }
  let cxfConfirm = $state(false);
  async function exportCxf() {
    cxfConfirm = false;
    const day = new Date().toISOString().slice(0, 10);
    const path = await save({ defaultPath: `lockwell-export-${day}.json`, filters: [{ name: "Credential Exchange file", extensions: ["json"] }] });
    if (!path) return;
    try {
      const n = await api.exportCxf(path);
      toast(`Exported ${n} items. Import the file into your other app, then delete it — it isn't encrypted.`, "ok", 8000);
    } catch (e) {
      toast(errText(e), "error", 6000);
    }
  }

  let backupDialog = $state<null | { mode: "export" | "import"; path?: string }>(null);
  let bpw = $state("");
  let bpw2 = $state("");
  let bBusy = $state(false);
  let bError = $state("");
  async function startExport() {
    bpw = bpw2 = bError = "";
    backupDialog = { mode: "export" };
  }
  async function startImport() {
    const path = await open({ multiple: false, directory: false, filters: [{ name: "Lockwell backup", extensions: ["lwbackup", "lockwell"] }] });
    if (!path || Array.isArray(path)) return;
    bpw = bpw2 = bError = "";
    backupDialog = { mode: "import", path };
  }
  async function runBackup(e: Event) {
    e.preventDefault();
    if (!backupDialog) return;
    bError = "";
    try {
      if (backupDialog.mode === "export") {
        if (bpw.length < 8) return (bError = "Use at least 8 characters.");
        if (bpw !== bpw2) return (bError = "The passwords don't match.");
        const day = new Date().toISOString().slice(0, 10);
        const path = await save({ defaultPath: `lockwell-backup-${day}.lwbackup`, filters: [{ name: "Lockwell backup", extensions: ["lwbackup"] }] });
        if (!path) return;
        bBusy = true;
        const n = await api.exportBackup(path, bpw);
        toast(`Encrypted backup saved (${n} items)`, "ok");
      } else {
        bBusy = true;
        const n = await api.importBackup(backupDialog.path!, bpw);
        await onChanged();
        toast(`Restored ${n} item${n === 1 ? "" : "s"} from the backup`, "ok");
      }
      backupDialog = null;
      bpw = bpw2 = "";
    } catch (err) {
      bError = errText(err);
    } finally {
      bBusy = false;
    }
  }

  const lockChoices = [0, 1, 2, 5, 10, 15, 30, 60, 120, 240];
  const clipChoices = [10, 20, 30, 45, 60, 90, 120];
</script>

<div class="settings">
  <header>
    <h1>Settings</h1>
    {#if demo}<p class="demo">You're looking at sample data. Changes here aren't saved.</p>{/if}
  </header>

  <section class="card">
    <h2>Appearance</h2>
    <div class="row">
      <div><strong>Theme</strong><div class="muted">Follow Windows, or always light or dark.</div></div>
      <div class="seg">
        {#each [["system", "System"], ["light", "Light"], ["dark", "Dark"]] as [v, l]}
          <button class:on={settings.theme === v} onclick={() => update({ theme: v as Settings["theme"] })}>
            {#if v === "light"}<Icon name="sun" size={15} />{:else if v === "dark"}<Icon name="moon" size={15} />{/if}{l}
          </button>
        {/each}
      </div>
    </div>
  </section>

  <section class="card">
    <h2>Browser extension</h2>
    <p class="muted">The Lockwell extension fills and saves logins, passkeys, cards and addresses in Chrome, Edge, Brave, Opera and Vivaldi. It talks only to Lockwell on this computer, gets logins only for the site you're on, and nothing while Lockwell is locked.</p>
    {#if installed.length}
      <div class="add-browsers">
        {#each installed as b (b.id)}
          <button class="btn" onclick={() => addTo(b)} disabled={demo}><Icon name="browser" size={16} /> Add to {b.name}</button>
        {/each}
      </div>
    {/if}
    <label class="row">
      <div><strong>Allow browser extensions</strong><div class="muted">Turn off to stop every browser from reaching Lockwell.</div></div>
      <span class="toggle"><input type="checkbox" checked={settings.browser_integration} onchange={(e) => update({ browser_integration: e.currentTarget.checked })} /><span></span></span>
    </label>
    {#if bridge}
      <div class="row">
        <div>
          <strong>Browsers connected to Lockwell</strong>
          <div class="muted">
            {#if !bridge.supported}Available in Lockwell for Windows.
            {:else if !bridge.host_found}lockwell-host.exe is missing next to Lockwell. Reinstall Lockwell.
            {:else if registered}{bridge.browsers.filter((b) => b.registered).map((b) => b.name).join(", ")}
            {:else}Not connected yet: click Connect so browsers can find Lockwell.{/if}
          </div>
          {#if bridge.error}<div class="error small-gap">{bridge.error}</div>{/if}
        </div>
        <div class="btns">
          {#if registered}<button class="btn small ghost" onclick={disconnectBrowsers}>Disconnect</button>{/if}
          <button class="btn small {registered ? '' : 'primary'}" disabled={bridgeBusy || !bridge.supported || !bridge.host_found} onclick={connectBrowsers}>
            <Icon name="browser" size={14} /> {registered ? "Reconnect" : "Connect browsers"}
          </button>
        </div>
      </div>
    {/if}
    <div class="sub">
      <div class="label">Paired browsers</div>
      {#each settings.paired_browsers as b (b.key_hash)}
        <div class="row tight">
          <div class="vname"><Icon name="browser" size={16} /><strong>{b.name}</strong><span class="faint small">paired {formatDate(b.added)} · last used {relativeDays(b.last_used)}</span></div>
          <button class="btn small ghost danger" onclick={() => revoke(b.key_hash, b.name)}>Remove</button>
        </div>
      {:else}
        <p class="faint small">None yet. Click the Lockwell button in your browser's toolbar and choose “Connect to Lockwell”.</p>
      {/each}
    </div>
    {#if bridge}<p class="faint small selectable">Extension ID: {bridge.extension_id}</p>{/if}
  </section>

  <section class="card">
    <h2>Starting & closing</h2>
    <label class="row">
      <div><strong>Start with Windows</strong><div class="muted">Lockwell starts in the tray when you sign in, so the browser extension is ready.</div></div>
      <span class="toggle"><input type="checkbox" checked={settings.start_with_windows} onchange={(e) => update({ start_with_windows: e.currentTarget.checked })} /><span></span></span>
    </label>
    <label class="row">
      <div><strong>Keep running in the tray when closed</strong><div class="muted">Closing the window keeps Lockwell next to the clock. Quit it from the tray icon.</div></div>
      <span class="toggle"><input type="checkbox" checked={settings.close_to_tray} onchange={(e) => update({ close_to_tray: e.currentTarget.checked })} /><span></span></span>
    </label>
  </section>

  <section class="card">
    <h2>Locking & clipboard</h2>
    <div class="row">
      <div><strong>Lock when idle</strong><div class="muted">After this long without keyboard or mouse input.</div></div>
      <select value={settings.autolock_minutes} onchange={(e) => update({ autolock_minutes: +e.currentTarget.value })}>
        {#each lockChoices as m}<option value={m}>{m === 0 ? "Never" : m < 60 ? `${m} minute${m === 1 ? "" : "s"}` : `${m / 60} hour${m === 60 ? "" : "s"}`}</option>{/each}
      </select>
    </div>
    <label class="row">
      <div><strong>Lock when Windows locks or sleeps</strong><div class="muted">Win+L, closing the lid, or sleep.</div></div>
      <span class="toggle"><input type="checkbox" checked={settings.lock_on_system_lock} onchange={(e) => update({ lock_on_system_lock: e.currentTarget.checked })} /><span></span></span>
    </label>
    <label class="row">
      <div><strong>Lock when minimised</strong><div class="muted">Lock as soon as the window is minimised.</div></div>
      <span class="toggle"><input type="checkbox" checked={settings.lock_on_minimize} onchange={(e) => update({ lock_on_minimize: e.currentTarget.checked })} /><span></span></span>
    </label>
    <div class="row">
      <div><strong>Clear copied items</strong><div class="muted">Copies are also kept out of clipboard history and cloud clipboard.</div></div>
      <select value={settings.clipboard_clear_seconds} onchange={(e) => update({ clipboard_clear_seconds: +e.currentTarget.value })}>
        {#each clipChoices as s}<option value={s}>After {s} seconds</option>{/each}
      </select>
    </div>
    <label class="row">
      <div><strong>Hide from screenshots and screen sharing</strong><div class="muted">Lockwell's windows show up blank in screenshots, recordings and shared screens.</div></div>
      <span class="toggle"><input type="checkbox" checked={settings.hide_from_capture} onchange={(e) => update({ hide_from_capture: e.currentTarget.checked })} /><span></span></span>
    </label>
  </section>

  <section class="card">
    <h2>Unlocking</h2>
    <label class="row">
      <div>
        <strong>Unlock with Windows Hello</strong>
        <div class="muted">
          {#if hello && !hello.available}Windows Hello isn't set up on this PC (Settings → Accounts → Sign-in options).
          {:else}Use your face, fingerprint or PIN instead of typing the master password. After you change the master password, turn this on again.{/if}
        </div>
      </div>
      <span class="toggle"><input type="checkbox" checked={hello?.enabled ?? false} disabled={helloBusy || demo || !hello?.available}
        onchange={(e) => toggleHello(e.currentTarget.checked)} /><span></span></span>
    </label>
  </section>

  <section class="card">
    <h2>Master password</h2>
    <form class="pwform" onsubmit={changePassword}>
      <div><label class="label" for="cur">Current master password</label><input id="cur" type="password" bind:value={cur} autocomplete="off" /></div>
      <div><label class="label" for="nx">New master password</label><input id="nx" type="password" bind:value={next} oninput={onNext} autocomplete="off" /></div>
      <StrengthMeter strength={pwStrength} empty={!next} />
      <div><label class="label" for="nx2">Type the new password again</label><input id="nx2" type="password" bind:value={next2} autocomplete="off" /></div>
      {#if pwError}<div class="error">{pwError}</div>{/if}
      <div class="end"><button class="btn primary" disabled={pwBusy || !cur || !next}>{pwBusy ? "Changing…" : "Change master password"}</button></div>
    </form>
    {#if kdf}
      <p class="faint small">Your items are encrypted with XChaCha20-Poly1305 under a random 256-bit vault key. That key is protected by your master password through Argon2id ({Math.round(kdf.memory_kib / 1024)} MiB memory · {kdf.iterations} passes · {kdf.parallelism} lanes), which makes every guess slow and memory-hungry. Changing the password also replaces the vault key and removes old automatic backups.</p>
    {/if}
  </section>

  <section class="card">
    <h2>Emergency Kit</h2>
    <p class="muted">A page to print or save as PDF, with where your vault is and how to open it on a new computer. There's no account and nobody can reset your master password, so keep it with your important papers.</p>
    <div class="btns">
      <button class="btn" onclick={() => (showKit = true)} disabled={demo}><Icon name="kit" size={16} /> Open Emergency Kit…</button>
    </div>
  </section>

  <section class="card">
    <h2>Vaults</h2>
    {#each vaults as v (v.id)}
      <div class="row">
        {#if renaming === v.id}
          <form class="rename" onsubmit={(e) => { e.preventDefault(); rename(v.id); }}>
            <input type="text" bind:value={renameText} />
            <button class="btn small primary">Save</button>
            <button type="button" class="btn small" onclick={() => (renaming = null)}>Cancel</button>
          </form>
        {:else}
          <div class="vname"><span class="dot" style:--c={v.color}></span><strong>{v.name}</strong></div>
          <div class="btns">
            <button class="btn small ghost" onclick={() => { renaming = v.id; renameText = v.name; }}><Icon name="edit" size={14} /> Rename</button>
            <button class="btn small ghost danger" disabled={vaults.length <= 1} title={vaults.length <= 1 ? "You need at least one vault" : ""} onclick={() => askRemove(v)}><Icon name="trash" size={14} /> Delete</button>
          </div>
        {/if}
      </div>
    {/each}
  </section>

  <section class="card">
    <h2>Vault location &amp; sync</h2>
    {#if loc}
      <div class="row">
        <div>
          <strong>{loc.custom ? "In your chosen folder" : "On this computer"}</strong>
          <div class="muted mono small-path">{loc.folder}</div>
        </div>
        {#if loc.custom}
          <button class="btn" onclick={() => relocate(null)} disabled={locBusy || demo}>Move back to this computer</button>
        {/if}
        <button class="btn {loc.custom ? '' : 'primary'}" onclick={chooseFolder} disabled={locBusy || demo}><Icon name="move" size={15} /> {loc.custom ? "Change folder…" : "Move to a folder…"}</button>
      </div>
      <p class="muted small-note">
        To use your vault on several computers, move it into your <strong>OneDrive</strong> folder (for example <span class="mono">OneDrive\Lockwell</span>). OneDrive syncs the encrypted file; Lockwell merges changes from your other computers every few seconds, item by item. On each other computer, install Lockwell and choose the same folder here. Your master password never leaves your computers, and OneDrive only ever sees the encrypted file.
      </p>
      {#if existsIn}
        <div class="warn-box">
          <p><strong>That folder already has a different Lockwell vault.</strong> Use it instead of this computer's vault? You'll unlock it with its own master password. This computer's vault stays where it is, and you can move its items over with an encrypted backup.</p>
          <div class="btns">
            <button class="btn" onclick={() => (existsIn = null)}>Cancel</button>
            <button class="btn primary" onclick={() => relocate(existsIn, true)} disabled={locBusy}>Use the vault in that folder</button>
          </div>
        </div>
      {/if}
      {#if locError}<div class="error">{locError}</div>{/if}
    {/if}
  </section>

  <section class="card">
    <h2>Import</h2>
    <p class="muted">Bring in your passwords from another app: a CSV export of 1Password, Bitwarden, Chrome or Firefox, a KeePass database, or a Credential Exchange (CXF) file.</p>
    <div class="import">
      <div><label class="label" for="src">Exported from</label>
        <select id="src" bind:value={source}>
          <option value="auto">Detect automatically</option>
          <option value="one_password">1Password</option>
          <option value="bitwarden">Bitwarden</option>
          <option value="chrome">Chrome / Edge</option>
          <option value="firefox">Firefox</option>
        </select>
      </div>
      <div><label class="label" for="iv">Into vault</label>
        <select id="iv" bind:value={importVault}>{#each vaults as v}<option value={v.id}>{v.name}</option>{/each}</select>
      </div>
      <button class="btn" onclick={importCsv}><Icon name="upload" size={16} /> Choose CSV file…</button>
    </div>
    <div class="btns">
      <button class="btn" onclick={startKdbx}><Icon name="upload" size={16} /> KeePass database (.kdbx)…</button>
      <button class="btn" onclick={importCxf}><Icon name="upload" size={16} /> Credential Exchange file…</button>
    </div>
  </section>

  <section class="card">
    <h2>Encrypted backup</h2>
    <p class="muted">A single file with every vault and item, encrypted with a backup password you choose.</p>
    <div class="btns">
      <button class="btn" onclick={startExport}><Icon name="download" size={16} /> Export backup…</button>
      <button class="btn" onclick={startImport}><Icon name="upload" size={16} /> Restore from backup…</button>
    </div>
    <p class="muted small-gap">Moving to another password manager? Export in the standard Credential Exchange Format (CXF), which other apps can import.</p>
    <div class="btns">
      <button class="btn" onclick={() => (cxfConfirm = true)} disabled={demo}><Icon name="download" size={16} /> Export for another app…</button>
    </div>
  </section>

  <section class="card">
    <h2>Privacy</h2>
    <label class="row">
      <div>
        <strong>Breach check</strong>
        <div class="muted">Lets the Health page check your passwords against Have I Been Pwned. Only the first 5 characters of each password's SHA-1 hash are sent — never the password. Off by default. When it's on, Watchtower also checks after you unlock and once a day.</div>
      </div>
      <span class="toggle"><input type="checkbox" checked={settings.breach_check} onchange={(e) => update({ breach_check: e.currentTarget.checked })} /><span></span></span>
    </label>
    <label class="row">
      <div>
        <strong>Watchtower alerts</strong>
        <div class="muted">After you unlock, and once a day while Lockwell stays unlocked, checks your vault on this computer for weak and reused passwords (and breached ones, with the breach check on) and shows a Windows notification when it finds new ones.</div>
      </div>
      <span class="toggle"><input type="checkbox" checked={settings.watchtower} onchange={(e) => update({ watchtower: e.currentTarget.checked })} /><span></span></span>
    </label>
    <label class="row">
      <div>
        <strong>Website icons</strong>
        <div class="muted">Shows each website's own icon next to its logins. Lockwell asks each site for its icon itself, so only that site learns you have a login there, and keeps the icons encrypted with your vault. Turn off to delete them and stop asking.</div>
      </div>
      <span class="toggle"><input type="checkbox" checked={settings.site_icons} onchange={(e) => { if (!e.currentTarget.checked) clearIcons(); update({ site_icons: e.currentTarget.checked }); }} /><span></span></span>
    </label>
  </section>

  <section class="card">
    <h2>Keyboard</h2>
    <label class="row">
      <div><strong>Quick Access with Ctrl+Shift+Space</strong><div class="muted">From any app, opens a small search box to find an item and copy its password, username or one-time code.</div></div>
      <span class="toggle"><input type="checkbox" checked={settings.quick_access} onchange={(e) => update({ quick_access: e.currentTarget.checked })} /><span></span></span>
    </label>
    <div class="keys">
      <span><kbd>Ctrl F</kbd> Search</span>
      <span><kbd>Ctrl N</kbd> New item</span>
      <span><kbd>Ctrl L</kbd> Lock</span>
      <span><kbd>Ctrl C</kbd> Copy password of the selected item</span>
      <span><kbd>↑</kbd> <kbd>↓</kbd> Move through the list</span>
      <span><kbd>Esc</kbd> Cancel editing / clear search</span>
      <span><kbd>Ctrl Shift L</kbd> Fill the best match (in your browser)</span>
    </div>
  </section>

  <section class="card">
    <h2>Updates</h2>
    {#if updates.enabled}
      <label class="row">
        <div>
          <strong>Check for updates automatically</strong>
          <div class="muted">When Lockwell starts, it asks GitHub whether there's a newer release. Nothing is installed until you choose to, and only an update signed by Lockwell's developer is accepted.</div>
        </div>
        <span class="toggle"><input type="checkbox" checked={settings.auto_update} onchange={(e) => update({ auto_update: e.currentTarget.checked })} /><span></span></span>
      </label>
      <div class="row">
        <div>
          <strong>Lockwell {updates.version}</strong>
          <div class="muted">
            {#if updates.available}Version {updates.available.version} is ready to install.{:else if updates.message}{updates.message}{:else}Check GitHub for a newer version now.{/if}
          </div>
        </div>
        {#if updates.available}
          <button class="btn primary" onclick={installUpdate} disabled={updates.installing}>{updates.installing ? "Downloading…" : "Install and restart"}</button>
        {:else}
          <button class="btn" onclick={checkForUpdates} disabled={updates.checking || demo}>{updates.checking ? "Checking…" : "Check for updates"}</button>
        {/if}
      </div>
    {:else}
      {#if updates.store}
        <p class="muted">Lockwell {updates.version}, from the Microsoft Store. The Store keeps it up to date.</p>
      {:else}
        <p class="muted">This copy of Lockwell {updates.version} doesn't update itself. Download new versions from the GitHub releases page.</p>
      {/if}
    {/if}
  </section>

  <section class="card about">
    <h2>About</h2>
    <p class="muted">Lockwell {updates.version} — Your secrets, kept well. No accounts and no telemetry. Lockwell goes online only to check GitHub for updates, to fetch website icons from the sites themselves, and for the breach check (when you run it, or Watchtower does); each can be turned off above.</p>
    <p class="faint small selectable">Vault folder: {location}</p>
  </section>
</div>

{#if deleting}
  <div class="overlay" role="presentation" onclick={(e) => e.target === e.currentTarget && (deleting = null)}>
    <div class="dialog glass" role="dialog" aria-modal="true">
      <h2>Delete the vault “{deleting.name}”?</h2>
      <p class="muted">Its items (including any in the trash) move to the vault you choose. Nothing is deleted.</p>
      <div><label class="label" for="mv">Move items to</label>
        <select id="mv" bind:value={moveTo}>{#each vaults.filter((x) => x.id !== deleting?.id) as v (v.id)}<option value={v.id}>{v.name}</option>{/each}</select>
      </div>
      <div class="end">
        <button class="btn" onclick={() => (deleting = null)}>Cancel</button>
        <button class="btn danger solid" onclick={removeVault}>Move items and delete</button>
      </div>
    </div>
  </div>
{/if}

{#if adding}
  <div class="overlay" role="presentation" onclick={(e) => e.target === e.currentTarget && (adding = null)}>
    <div class="dialog glass add-dialog" role="dialog" aria-modal="true">
        <h2>Add Lockwell to {adding.name}</h2>
        <p class="muted">{adding.name} only accepts extensions from its store, or ones you add yourself. Lockwell opened its extensions page ({adding.page}) and the Lockwell extension folder. Two clicks:</p>
        <ol class="steps">
          <li>Turn on <b>Developer mode</b> (top right of the extensions page).</li>
          <li>Click <b>Load unpacked</b> and choose this folder — or drag the folder onto the page:
            <div class="folder"><span class="mono selectable">{adding.setup.folder}</span><button class="btn small" onclick={copyFolder}>Copy</button></div>
          </li>
          <li>Click the Lockwell button in the toolbar and choose <b>Connect to Lockwell</b>.</li>
        </ol>
        <p class="faint small">Loaded from this folder, the extension updates itself whenever Lockwell updates.</p>
      <div class="end"><button class="btn primary" onclick={() => (adding = null)}>Done</button></div>
    </div>
  </div>
{/if}

{#if kdbx}
  <div class="overlay" role="presentation" onclick={(e) => e.target === e.currentTarget && !kBusy && (kdbx = null)}>
    <form class="dialog glass" onsubmit={runKdbx}>
      <h2>Import a KeePass database</h2>
      <p class="muted"><span class="mono">{baseName(kdbx.path)}</span> → {vaults.find((v) => v.id === importVault)?.name ?? "vault"}. Enter what the database is locked with. Its groups become tags; entries in its recycle bin are left out.</p>
      <!-- svelte-ignore a11y_autofocus -->
      <div><label class="label" for="kp">KeePass master password</label><input id="kp" type="password" bind:value={kpw} autofocus autocomplete="off" /></div>
      <div class="keyfile">
        <button type="button" class="btn" onclick={chooseKeyfile}><Icon name="file" size={16} /> {kdbx.keyfile ? "Change key file…" : "Key file (if it has one)…"}</button>
        {#if kdbx.keyfile}<span class="mono faint">{baseName(kdbx.keyfile)}</span>{/if}
      </div>
      {#if kError}<div class="error">{kError}</div>{/if}
      <div class="end">
        <button type="button" class="btn" onclick={() => (kdbx = null)} disabled={kBusy}>Cancel</button>
        <button class="btn primary" disabled={kBusy}>{kBusy ? "Opening…" : "Import"}</button>
      </div>
    </form>
  </div>
{/if}

{#if cxfConfirm}
  <div class="overlay" role="presentation" onclick={(e) => e.target === e.currentTarget && (cxfConfirm = false)}>
    <div class="dialog glass" role="dialog" aria-modal="true">
      <h2>Export for another app?</h2>
      <p class="muted">The file will contain every password, card and note in readable form, so anyone who gets it can read them. Import it into your other app straight away, then delete it. Attached files aren't included.</p>
      <div class="end">
        <button class="btn" onclick={() => (cxfConfirm = false)}>Cancel</button>
        <button class="btn primary" onclick={exportCxf}>Choose where to save…</button>
      </div>
    </div>
  </div>
{/if}

{#if backupDialog}
  <div class="overlay" role="presentation" onclick={(e) => e.target === e.currentTarget && !bBusy && (backupDialog = null)}>
    <form class="dialog glass" onsubmit={runBackup}>
      <h2>{backupDialog.mode === "export" ? "Export encrypted backup" : "Restore from backup"}</h2>
      <p class="muted">
        {backupDialog.mode === "export"
          ? "Choose a password for this backup. You'll need it to restore — it can't be recovered."
          : "Enter the password the backup was made with. Items already in your vault are kept; new ones are added."}
      </p>
      <!-- svelte-ignore a11y_autofocus -->
      <div><label class="label" for="bp">Backup password</label><input id="bp" type="password" bind:value={bpw} autofocus autocomplete="off" /></div>
      {#if backupDialog.mode === "export"}
        <div><label class="label" for="bp2">Type it again</label><input id="bp2" type="password" bind:value={bpw2} autocomplete="off" /></div>
      {/if}
      {#if bError}<div class="error">{bError}</div>{/if}
      <div class="end">
        <button type="button" class="btn" disabled={bBusy} onclick={() => (backupDialog = null)}>Cancel</button>
        <button class="btn primary" disabled={bBusy || !bpw}>{bBusy ? "Working…" : backupDialog.mode === "export" ? "Choose where to save…" : "Restore"}</button>
      </div>
    </form>
  </div>
{/if}

{#if showKit}
  <EmergencyKit onClose={() => (showKit = false)} />
{/if}

<style>
  .small-path {
    font-size: 12px;
    word-break: break-all;
    margin-top: 2px;
  }
  .small-note {
    font-size: 12.5px;
    margin: 10px 0 0;
  }
  .warn-box {
    margin-top: 12px;
    padding: 12px 14px;
    border-radius: var(--radius);
    background: var(--amber-100);
    border: 1px solid color-mix(in srgb, var(--amber) 40%, transparent);
    font-size: 13px;
  }
  .warn-box p {
    margin: 0 0 10px;
  }
  .warn-box .btns {
    display: flex;
    gap: 8px;
    justify-content: flex-end;
  }
  .settings {
    padding: 28px 36px 44px;
    max-width: 820px;
    animation: rise 0.22s ease-out;
    display: flex;
    flex-direction: column;
    gap: 18px;
  }
  header h1 {
    font-size: 24px;
  }
  .demo {
    color: var(--amber-600);
    margin: 4px 0 0;
  }
  .card {
    border-radius: var(--radius-lg);
    padding: 18px 22px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  h2 {
    font-size: 16px;
  }
  .card > p {
    margin: -4px 0 0;
  }
  .row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    padding: 6px 0;
    cursor: default;
  }
  .row + .row {
    border-top: 1px solid var(--border);
    padding-top: 12px;
  }
  .row .muted {
    font-size: 12.5px;
  }
  .row select {
    width: 200px;
  }
  .seg {
    display: inline-flex;
    padding: 3px;
    background: var(--surface-3);
    border-radius: var(--radius);
    gap: 2px;
  }
  .seg button {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    border: none;
    background: transparent;
    padding: 5px 12px;
    border-radius: var(--radius-sm);
    cursor: pointer;
    font-weight: 600;
    color: var(--text-2);
  }
  .seg button.on {
    background: var(--surface);
    color: var(--text);
    box-shadow: var(--shadow);
  }
  .sub {
    border-top: 1px solid var(--border);
    padding-top: 12px;
  }
  .row.tight {
    padding: 4px 0;
  }
  .row.tight + .row.tight {
    border-top: none;
    padding-top: 4px;
  }
  .small-gap {
    margin-top: 8px;
  }
  .pwform {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .end {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
  }
  .small {
    font-size: 12px;
    margin: 0;
  }
  .vname {
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .dot {
    width: 11px;
    height: 11px;
    border-radius: 50%;
    background: var(--c);
  }
  .btns {
    display: flex;
    gap: 8px;
  }
  .rename {
    display: flex;
    gap: 8px;
    width: 100%;
  }
  .import {
    display: grid;
    grid-template-columns: 1fr 1fr auto;
    gap: 12px;
    align-items: end;
  }
  .keys {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 10px;
    font-size: 13px;
  }
  kbd {
    font-family: var(--font);
    font-size: 11px;
    padding: 1px 6px;
    border-radius: 5px;
    border: 1px solid var(--border-strong);
    color: var(--text-2);
    background: var(--surface-2);
  }
  .about p {
    margin: 0;
  }
  .dialog p {
    margin: 0;
  }
  .keyfile {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }
  .small-gap {
    margin-top: 14px;
  }
  .add-browsers {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin: 4px 0 10px;
  }
  .add-dialog {
    max-width: 520px;
  }
  .steps {
    margin: 4px 0 6px;
    padding-left: 20px;
    display: flex;
    flex-direction: column;
    gap: 8px;
    font-size: 14px;
  }
  .folder {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-top: 6px;
    padding: 6px 6px 6px 10px;
    border-radius: 8px;
    background: var(--surface-2, rgba(127, 127, 127, 0.08));
    font-size: 12.5px;
  }
  .folder .mono {
    flex: 1;
    word-break: break-all;
  }
</style>
