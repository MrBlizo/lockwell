<script lang="ts">
  import { onMount } from "svelte";
  import { listen } from "@tauri-apps/api/event";
  import { api, errText, type PairRequest, type Settings, type Status } from "./lib/api";
  import Welcome from "./lib/Welcome.svelte";
  import Vault from "./lib/Vault.svelte";
  import TitleBar from "./lib/TitleBar.svelte";
  import Icon from "./lib/Icon.svelte";
  import { toasts, toast } from "./lib/toast.svelte";

  let status = $state<Status | null>(null);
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
    document.documentElement.dataset.material = settings?.material ?? "acrylic";
  });

  async function refresh() {
    status = await api.status();
    settings = status.settings;
  }

  onMount(() => {
    refresh();
    api.pendingPairs().then((p) => (pairs = p)).catch(() => {});
    const reasons: Record<string, string> = {
      idle: "Locked after being idle",
      "system-lock": "Locked because Windows was locked",
      sleep: "Locked because the computer went to sleep",
      minimize: "Locked when minimised",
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
      listen("vault-changed", () => {
        vaultTick++;
        toast("Saved from your browser", "ok");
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

<div class="ambient" aria-hidden="true"><i></i><i></i><i></i></div>

<div class="frame">
  <TitleBar subtitle={status?.demo ? "Sample data" : ""} />
  <div class="body">
    {#if status === null}
      <div class="boot"></div>
    {:else if status.state === "unlocked" && settings}
      <Vault {settings} demo={status.demo} location={status.location} {vaultTick} onLocked={refresh} onSettings={updateSettings} onRefresh={refresh} />
    {:else}
      {#key status.state}
        <Welcome mode={status.state === "setup" ? "setup" : "locked"} quickUnlock={status.quick_unlock} onDone={refresh} />
      {/key}
    {/if}
  </div>
</div>

{#if pairs.length}
  {@const p = pairs[0]}
  <div class="overlay" role="presentation">
    <div class="dialog pair glass strong" role="dialog" aria-modal="true" aria-labelledby="pair-title">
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
    <div class="toast glass strong {t.tone}">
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
    padding: 10px 18px;
    border-radius: 999px;
    font-weight: 600;
    animation: rise 0.2s ease-out;
    box-shadow: var(--shadow-lg), var(--edge);
  }
  .toast.ok :global(svg) {
    color: var(--ok);
  }
  .toast.error {
    color: var(--danger);
  }
  .pair {
    align-items: center;
    text-align: center;
  }
  .pair p {
    margin: 0;
  }
  .pair-icon {
    width: 56px;
    height: 56px;
    border-radius: 18px;
    display: grid;
    place-items: center;
    color: #fff;
    background: var(--accent-grad);
    box-shadow: 0 10px 24px rgba(14, 127, 149, 0.35), inset 0 1px 0 rgba(255, 255, 255, 0.5);
  }
  .code {
    font-size: 34px;
    font-weight: 700;
    letter-spacing: 0.14em;
    padding: 14px 26px;
    border-radius: 18px;
    background: var(--glass-soft);
    border: 1px solid var(--glass-border);
    box-shadow: var(--edge);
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
