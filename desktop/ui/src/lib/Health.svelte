<script lang="ts">
  import { onMount } from "svelte";
  import { api, errText, type BreachReport, type HealthEntry, type HealthReport } from "./api";
  import Icon from "./Icon.svelte";
  import KindIcon from "./KindIcon.svelte";
  import { toast } from "./toast.svelte";

  let { onOpen, breachEnabled = false, onSettings }: { onOpen: (id: string) => void; breachEnabled?: boolean; onSettings: () => void } = $props();

  let breach = $state<BreachReport | null>(null);
  let breachBusy = $state(false);
  let breachError = $state("");
  async function runBreach() {
    breachBusy = true;
    breachError = "";
    try {
      breach = await api.breachCheck();
    } catch (e) {
      breachError = errText(e);
    } finally {
      breachBusy = false;
    }
  }

  let report = $state<HealthReport | null>(null);
  let error = $state("");
  let tab = $state<"weak" | "reused" | "old" | "duplicates">("weak");

  async function load() {
    try {
      report = await api.health();
      if (report.weak.length === 0) tab = report.reused.length ? "reused" : report.old.length ? "old" : report.duplicates.length ? "duplicates" : "weak";
    } catch (e) {
      error = errText(e);
    }
  }
  onMount(load);

  let merging = $state(false);
  async function merge(groups: { items: HealthEntry[] }[]) {
    if (merging) return;
    merging = true;
    try {
      const n = await api.mergeDuplicates(groups.map((g) => g.items.map((e) => e.id)));
      toast(`${n} duplicate${n === 1 ? "" : "s"} moved to the trash (restorable for 30 days)`, "ok");
      const keep = tab;
      await load();
      tab = keep;
    } catch (e) {
      toast(errText(e), "error");
    } finally {
      merging = false;
    }
  }

  const reusedCount = $derived(report ? report.reused.reduce((n, g) => n + g.count, 0) : 0);
  const dupCount = $derived(report ? report.duplicates.reduce((n, g) => n + g.items.length - 1, 0) : 0);
  const scoreColor = $derived(!report ? "var(--border)" : report.score >= 80 ? "#2f8a5b" : report.score >= 55 ? "#d9a028" : "#c2453d");
  const R = 52;
  const C = 2 * Math.PI * R;
</script>

    {#snippet row(e: HealthEntry)}
  <button class="row" onclick={() => onOpen(e.id)}>
    <KindIcon kind={e.kind} title={e.title} size={32} />
    <div class="text">
      <div class="t">{e.title}</div>
      <div class="s">{e.subtitle}</div>
    </div>
    <div class="detail">{e.detail}</div>
    <Icon name="chevron" size={16} />
  </button>
{/snippet}

<div class="health">
  <header>
    <h1>Health</h1>
    <p class="muted">Weak, reused, old and duplicate passwords are checked on this computer only.</p>
  </header>

  {#if error}
    <div class="error">{error}</div>
  {:else if report}
    <section class="summary card">
      <svg width="132" height="132" viewBox="0 0 132 132" aria-label="Health score {report.score} out of 100">
        <circle cx="66" cy="66" r={R} fill="none" stroke="var(--border)" stroke-width="12" />
        <circle cx="66" cy="66" r={R} fill="none" stroke={scoreColor} stroke-width="12" stroke-linecap="round"
          stroke-dasharray={C} stroke-dashoffset={C * (1 - report.score / 100)} transform="rotate(-90 66 66)" />
        <text x="66" y="72" text-anchor="middle" font-size="32" font-weight="700" fill="var(--text)">{report.score}</text>
        <text x="66" y="92" text-anchor="middle" font-size="11" fill="var(--text-3)">of 100</text>
      </svg>
      <div class="stats">
        <p class="lead">{report.checked} password{report.checked === 1 ? "" : "s"} checked</p>
        <div class="tiles">
          <button class="tile" class:on={tab === "weak"} onclick={() => (tab = "weak")}>
            <span class="n" class:bad={report.weak.length}>{report.weak.length}</span><span>Weak</span>
          </button>
          <button class="tile" class:on={tab === "reused"} onclick={() => (tab = "reused")}>
            <span class="n" class:bad={reusedCount}>{reusedCount}</span><span>Reused</span>
          </button>
          <button class="tile" class:on={tab === "old"} onclick={() => (tab = "old")}>
            <span class="n" class:warn={report.old.length}>{report.old.length}</span><span>Older than a year</span>
          </button>
          <button class="tile" class:on={tab === "duplicates"} onclick={() => (tab = "duplicates")}>
            <span class="n" class:warn={dupCount}>{dupCount}</span><span>Duplicates</span>
          </button>
        </div>
      </div>
    </section>



    <section class="card list">
      {#if tab === "weak"}
        {#each report.weak as e (e.id)}{@render row(e)}{:else}<div class="good"><Icon name="check" /> No weak passwords.</div>{/each}
      {:else if tab === "reused"}
        {#each report.reused as g, gi (gi)}
          <div class="group">Used {g.count} times</div>
          {#each g.items as e (e.id)}{@render row(e)}{/each}
        {:else}<div class="good"><Icon name="check" /> Every password is unique.</div>{/each}
      {:else if tab === "old"}
        {#each report.old as e (e.id)}{@render row(e)}{:else}<div class="good"><Icon name="check" /> All passwords were changed within the last year.</div>{/each}
      {:else}
        {#if report.duplicates.length}
          <div class="dup-head">
            <p class="muted">The same login (website, username and password) saved more than once. Cleaning up keeps the newest copy, adds the others' tags, websites and notes to it, and moves the others to the trash.</p>
            <button class="btn primary" onclick={() => report && merge(report.duplicates)} disabled={merging}>Clean up all</button>
          </div>
        {/if}
        {#each report.duplicates as g, gi (gi)}
          <div class="group dup-group">
            <span>{g.items.length} copies · keeps the newest</span>
            <button class="btn small" onclick={() => merge([g])} disabled={merging}>Clean up</button>
          </div>
          {#each g.items as e (e.id)}{@render row(e)}{/each}
        {:else}<div class="good"><Icon name="check" /> No duplicate logins.</div>{/each}
      {/if}
    </section>
  {/if}

  <section class="card breach">
    <div class="bhead">
      <span class="bicon"><Icon name="shield" size={20} /></span>
      <div class="grow">
        <h2>Breached passwords</h2>
        <p class="muted">Checks your passwords against Have I Been Pwned's list of passwords from data breaches. Only the first 5 characters of each password's SHA-1 hash are sent.</p>
      </div>
      {#if breachEnabled}
        <button class="btn primary" onclick={runBreach} disabled={breachBusy}>
          {#if breachBusy}<span class="spinner"></span> Checking…{:else}<Icon name="refresh" size={15} /> {breach ? "Check again" : "Check now"}{/if}
        </button>
      {:else}
        <button class="btn" onclick={onSettings}>Turn on in Settings</button>
      {/if}
    </div>
    {#if breachError}<div class="error">{breachError}</div>{/if}
    {#if breach}
      {#if breach.breached.length}
        <div class="blist">
          {#each breach.breached as e (e.id)}{@render row(e)}{/each}
        </div>
        <p class="faint small">Change these passwords: they're on lists attackers try first.</p>
      {:else}
        <div class="good"><Icon name="check" /> None of your {breach.checked} passwords appear in known breaches.</div>
      {/if}
    {/if}
  </section>
</div>

<style>
  .dup-head {
    display: flex;
    gap: 16px;
    align-items: center;
    padding: 12px 16px;
    border-bottom: 1px solid var(--border);
  }
  .dup-head p {
    flex: 1;
    margin: 0;
  }
  .dup-group {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .breach {
    padding: 18px 20px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .bhead {
    display: flex;
    gap: 14px;
    align-items: center;
  }
  .bhead h2 {
    font-size: 16px;
  }
  .bhead p {
    margin: 2px 0 0;
    font-size: 12.5px;
  }
  .grow {
    flex: 1;
  }
  .bicon {
    width: 42px;
    height: 42px;
    border-radius: 50%;
    display: grid;
    place-items: center;
    flex: none;
    color: var(--danger);
    background: var(--danger-100);
  }
  .blist {
    display: flex;
    flex-direction: column;
    border-top: 1px solid var(--border);
  }
  .small {
    font-size: 12px;
    margin: 0;
  }
  .spinner {
    width: 14px;
    height: 14px;
    border-radius: 50%;
    border: 2px solid rgba(255, 255, 255, 0.4);
    border-top-color: #fff;
    animation: hspin 0.8s linear infinite;
  }
  @keyframes hspin {
    to {
      transform: rotate(360deg);
    }
  }
  .health {
    padding: 34px 44px 48px;
    animation: rise 0.22s ease-out;
    max-width: 860px;
    display: flex;
    flex-direction: column;
    gap: 20px;
  }
  header h1 {
    font-size: 26px;
  }
  header p {
    margin: 4px 0 0;
  }
  .summary {
    display: flex;
    align-items: center;
    gap: 28px;
    padding: 22px 28px;
  }
  .stats {
    flex: 1;
  }
  .lead {
    margin: 0 0 12px;
    font-weight: 600;
  }
  .tiles {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 10px;
  }
  .tile {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 2px;
    padding: 12px 14px;
    border-radius: var(--radius);
    border: 1px solid var(--border);
    background: var(--surface-2);
    cursor: pointer;
    text-align: left;
    color: var(--text-2);
    font-size: 13px;
  }
  .tile.on {
    border-color: var(--accent);
    box-shadow: inset 0 0 0 1px var(--accent);
  }
  .n {
    font-size: 24px;
    font-weight: 700;
    color: var(--ok);
    font-family: var(--font-display);
  }
  .n.bad {
    color: var(--danger);
  }
  .n.warn {
    color: var(--warn);
  }
  .list {
    padding: 6px;
  }
  .row {
    display: flex;
    align-items: center;
    gap: 12px;
    width: 100%;
    padding: 10px 12px;
    border: none;
    background: transparent;
    border-radius: var(--radius);
    cursor: pointer;
    text-align: left;
    color: var(--text-3);
  }
  .row:hover {
    background: var(--hover);
  }
  .text {
    flex: 1;
    min-width: 0;
  }
  .t {
    font-weight: 600;
    color: var(--text);
  }
  .s {
    font-size: 12.5px;
    color: var(--text-2);
  }
  .detail {
    font-size: 12.5px;
    color: var(--text-2);
    text-align: right;
  }
  .group {
    padding: 12px 12px 4px;
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--text-3);
  }
  .good {
    display: flex;
    gap: 8px;
    align-items: center;
    padding: 18px;
    color: var(--ok);
    font-weight: 600;
  }
</style>
