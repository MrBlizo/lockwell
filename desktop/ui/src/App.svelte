<script lang="ts">
  import { onMount } from "svelte";
  import { listen } from "@tauri-apps/api/event";
  import { api, errText, type PairRequest, type Settings, type Status } from "./lib/api";
  import Welcome from "./lib/Welcome.svelte";
  import Vault from "./lib/Vault.svelte";
  import TitleBar from "./lib/TitleBar.svelte";
  import Icon from "./lib/Icon.svelte";
  import Reprompt from "./lib/Reprompt.svelte";
  import Setup from "./lib/Setup.svelte";
  import { askConfirm } from "./lib/reprompt.svelte";
  import { toasts, toast } from "./lib/toast.svelte";
  import { updates, loadUpdateStatus, announce, installUpdate } from "./lib/updates.svelte";
  import type { UpdateInfo } from "./lib/api";

  let status = $state<Status | null>(null);
  // A vault was just created: show the first-time setup once.
  let firstRun = $state(false);
  let settings = $state<Settings | null>(null);
  let pairs = $state<PairRequest[]>([]);
  let vaultTick = $state(0);

  const media = window.matchMedia("(prefers-color-scheme: dark)");
  let systemDark = $state(media.matches);
  media.addEventListener("change", (e) => (systemDark = e.matches));

  $effect(() => {
    const theme = settings?.theme ?? "system";
    const dark = theme === "dark" || (theme === "system" && systemDark);
    document.documentElement.dataset.theme = dark ? "dark" : "light";
  });

  async function refresh() {
    status = await api.status();
    settings = status.settings;
  }

  onMount(() => {
    refresh();
    loadUpdateStatus();
    api.pendingPairs().then((p) => (pairs = p)).catch(() => {});
    const reasons: Record<string, string> = {
      idle: "Locked after being idle",
      "system-lock": "Locked because Windows was locked",
      sleep: "Locked because the computer went to sleep",
      minimize: "Locked when minimised",
      "changed-elsewhere": "The master password was changed on another computer. Unlock with the new password.",
      switched: "Switched vaults. Unlock with that vault's master password.",
    };
    const subs = [
      listen<string>("locked", (e) => {
        if (reasons[e.payload]) toast(reasons[e.payload]);
        refresh();
      }),
      listen("clipboard-cleared", () => toast("Clipboard cleared")),
      listen<PairRequest>("pair-request", (e) => {
        if (!pairs.some((p) => p.id === e.payload.id)) pairs.push(e.payload);
      }),
      listen<UpdateInfo>("update-available", (e) => announce(e.payload)),
      listen<string>("vault-changed", (e) => {
        vaultTick++;
        if (e.payload === "browser") toast("Saved from your browser", "ok");
      }),
      listen<string>("vault-notice", (e) => toast(e.payload, "error", 15000)),
      listen<string>("watchtower", () => toast("Watchtower found new password problems. See Health.", "info", 8000)),
      // The browser extension wants to fill an "ask again" item.
      listen<{ item_id: string; title: string }>("reprompt-request", (e) => {
        askConfirm(e.payload.item_id, e.payload.title, true).then((ok) => ok && toast("Confirmed. Lockwell is filling it in your browser.", "ok"));
      }),
    ];
    return () => subs.forEach((s) => s.then((f) => f()));
  });

  async function updateSettings(s: Settings) {
    settings = await api.setSettings(s);
  }

  async function decide(p: PairRequest, approve: boolean) {
    try {
      await api.pairDecide(p.id, approve);
      toast(approve ? `${p.client} can now fill and save logins` : `${p.client} was not connected`, approve ? "ok" : "info");
      if (approve) await refresh();
    } catch (e) {
      toast(errText(e), "error");
    }
    pairs = pairs.filter((x) => x.id !== p.id);
  }
</script>

<div class="frame">
  <TitleBar subtitle={status?.demo ? "Sample data" : ""} split={status?.state === "unlocked"} />
  {#if updates.available && !updates.dismissed}
    <div class="update" role="status">
      <Icon name="download" size={16} />
      <span><strong>Lockwell {updates.available.version}</strong> is available. You have {updates.available.current}.</span>
      {#if updates.message}<span class="uerr">{updates.message}</span>{/if}
      <button class="btn small primary" onclick={installUpdate} disabled={updates.installing}>
        {updates.installing ? "Downloading…" : "Install and restart"}
      </button>
      <button class="btn small ghost" onclick={() => (updates.dismissed = true)} disabled={updates.installing}>Later</button>
    </div>
  {/if}
  <div class="body">
    {#if status === null}
      <div class="boot"></div>
    {:else if status.state === "unlocked" && settings}
      <Vault {settings} demo={status.demo} location={status.location} {vaultTick} onLocked={refresh} onSettings={updateSettings} onRefresh={refresh} />
      <Reprompt quickUnlock={status.quick_unlock} />
      {#if firstRun}<Setup {settings} onSettings={updateSettings} onDone={() => (firstRun = false)} />{/if}
    {:else if status.state === "missing"}
      <div class="missing">
        <div class="missing-card card">
          <Icon name="alert" size={22} />
          <h2>Your vault folder isn't available</h2>
          <p class="muted">Lockwell keeps your vault in <span class="mono">{status.location}</span>, but it isn't there right now. If it's in OneDrive, make sure OneDrive is signed in and has finished syncing, or plug in the drive it's on.</p>
          <div class="missing-btns">
            <button class="btn" onclick={async () => { await api.resetVaultLocation().catch(() => {}); refresh(); }}>Use this computer's folder instead</button>
            <button class="btn primary" onclick={refresh}>Try again</button>
          </div>
        </div>
      </div>
    {:else}
      {#key status.state}
        <Welcome mode={status.state === "setup" ? "setup" : "locked"} quickUnlock={status.quick_unlock} onDone={() => { firstRun = status?.state === "setup" && !status.demo; refresh(); }} />
      {/key}
    {/if}
  </div>
</div>

{#if pairs.length}
  {@const p = pairs[0]}
  <div class="overlay" role="presentation">
    <div class="dialog pair glass" role="dialog" aria-modal="true" aria-labelledby="pair-title">
      <div class="pair-icon"><Icon name="browser" size={26} /></div>
      <h2 id="pair-title">Connect {p.client} to Lockwell?</h2>
      <p class="muted">The Lockwell extension in {p.client} wants to fill and save logins. Allow it only if the extension shows this same code:</p>
      <div class="code mono">{p.code}</div>
      <p class="faint small">It only gets logins for the website you're on, and only while Lockwell is unlocked.</p>
      <div class="row-end">
        <button class="btn" onclick={() => decide(p, false)}>Don't allow</button>
        <button class="btn primary" onclick={() => decide(p, true)}><Icon name="check" size={16} /> Allow</button>
      </div>
    </div>
  </div>
{/if}

<div class="toasts" aria-live="polite">
  {#each toasts as t (t.id)}
    <div class="toast {t.tone}">
      {#if t.tone === "ok"}<Icon name="check" size={16} />{:else if t.tone === "error"}<Icon name="alert" size={16} />{/if}
      {t.text}
    </div>
  {/each}
</div>

<style>
  .frame {
    height: 100%;
    display: flex;
    flex-direction: column;
  }
  .body {
    flex: 1;
    min-height: 0;
  }
  .missing {
    height: 100%;
    display: grid;
    place-items: center;
    background: var(--canvas);
    padding: 24px;
  }
  .missing-card {
    width: min(520px, 100%);
    padding: 28px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .missing-card :global(svg) {
    color: var(--amber-600);
  }
  .missing-card p {
    margin: 0;
  }
  .missing-btns {
    display: flex;
    gap: 8px;
    justify-content: flex-end;
    margin-top: 8px;
  }
  .update {
    position: fixed;
    right: 18px;
    bottom: 18px;
    z-index: 60;
    width: min(520px, calc(100vw - 36px));
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 10px;
    padding: 12px 14px;
    font-size: 13px;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    box-shadow: var(--shadow-lg);
    color: var(--text);
    animation: rise 0.2s ease-out;
  }
  .update :global(svg) {
    color: var(--accent);
  }
  .update span {
    flex: 1;
  }
  .update .uerr {
    flex: none;
    color: var(--danger);
  }
  .boot {
    height: 100%;
  }
  .toasts {
    position: fixed;
    left: 50%;
    bottom: 26px;
    transform: translateX(-50%);
    display: flex;
    flex-direction: column;
    gap: 8px;
    align-items: center;
    z-index: 100;
    pointer-events: none;
  }
  .toast {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 9px 16px;
    border-radius: var(--radius);
    font-weight: 600;
    font-size: 13px;
    color: #fff;
    background: #1d2229;
    animation: rise 0.2s ease-out;
    box-shadow: var(--shadow-lg);
  }
  :global(:root[data-theme="dark"]) .toast {
    background: #3a414b;
  }
  .toast.ok :global(svg) {
    color: #4ade80;
  }
  .toast.error {
    background: var(--danger);
  }
  .pair {
    align-items: center;
    text-align: center;
  }
  .pair p {
    margin: 0;
  }
  .pair-icon {
    width: 52px;
    height: 52px;
    border-radius: 50%;
    display: grid;
    place-items: center;
    color: var(--accent);
    background: var(--accent-soft);
  }
  .code {
    font-size: 32px;
    font-weight: 700;
    letter-spacing: 0.14em;
    padding: 12px 24px;
    border-radius: var(--radius-lg);
    background: var(--surface-2);
    border: 1px solid var(--border);
  }
  .small {
    font-size: 12px;
  }
  .row-end {
    display: flex;
    justify-content: center;
    gap: 10px;
    width: 100%;
  }
  .row-end .btn {
    flex: 1;
  }
</style>
