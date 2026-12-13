<script lang="ts">
  import Avatar from "./Avatar.svelte";
  import Icon from "./Icon.svelte";
  import { api, kindIcon, kindLabel, message, type ItemKind, type ItemSummary } from "./api";
  import { show } from "./toast.svelte";
  import { installUpdate, updates } from "./updates.svelte";

  let {
    items,
    chromeOff,
    syncing,
    syncProblem,
    onopen,
    onnew,
    onsettings,
    ongenerator,
    onlock,
    onsync,
  }: {
    items: ItemSummary[];
    /** Autofill is on, but Chrome doesn't pass web pages to it yet. */
    chromeOff: boolean;
    syncing: boolean;
    syncProblem: string;
    onopen: (id: string) => void;
    onnew: (kind: ItemKind) => void;
    onsettings: () => void;
    ongenerator: () => void;
    onlock: () => void;
    onsync: () => void;
  } = $props();

  type Filter = "all" | "favorites" | ItemKind | "trash";
  let filter = $state<Filter>("all");
  let query = $state("");
  let choosing = $state(false);

  const filters: { id: Filter; label: string }[] = [
    { id: "all", label: "All" },
    { id: "favorites", label: "Favorites" },
    { id: "login", label: "Logins" },
    { id: "credit_card", label: "Cards" },
    { id: "secure_note", label: "Notes" },
    { id: "identity", label: "Identities" },
    { id: "api_credential", label: "API" },
    { id: "trash", label: "Trash" },
  ];

  function matches(i: ItemSummary, q: string): boolean {
    if (!q) return true;
    const hay = [i.title, i.subtitle, ...i.urls, ...i.tags].join(" ").toLowerCase();
    return q.split(/\s+/).every((w) => hay.includes(w));
  }

  const shown = $derived.by(() => {
    const q = query.trim().toLowerCase();
    return items
      .filter((i) => (filter === "trash" ? i.trashed > 0 : i.trashed === 0))
      .filter((i) => filter === "all" || filter === "trash" || (filter === "favorites" ? i.favorite : i.kind === filter))
      .filter((i) => matches(i, q))
      .sort((a, b) => Number(b.favorite) - Number(a.favorite) || a.title.localeCompare(b.title, undefined, { sensitivity: "base" }));
  });

  function pick(kind: ItemKind) {
    choosing = false;
    onnew(kind);
  }
</script>

<div class="screen" style="position:relative">
  <div class="bar">
    <h1>Lockwell</h1>
    <button class="icon-btn" class:on={syncing} onclick={onsync} aria-label="Sync">
      {#if syncing}<span class="spin" style="width:18px;height:18px"></span>{:else}<Icon name={syncProblem ? "alert" : "refresh"} />{/if}
    </button>
    <button class="icon-btn" onclick={ongenerator} aria-label="Password generator"><Icon name="generator" /></button>
    <button class="icon-btn" onclick={onsettings} aria-label="Settings"><Icon name="settings" /></button>
    <button class="icon-btn" onclick={onlock} aria-label="Lock"><Icon name="lock" /></button>
  </div>
  <div class="search">
    <div class="input">
      <Icon name="search" />
      <input type="search" bind:value={query} placeholder="Search" autocapitalize="off" spellcheck="false" />
      {#if query}<button class="icon-btn" onclick={() => (query = "")} aria-label="Clear"><Icon name="x" /></button>{/if}
    </div>
  </div>
  <div class="chips">
    {#each filters as f}
      <button class="chip" class:on={filter === f.id} onclick={() => (filter = f.id)}>{f.label}</button>
    {/each}
  </div>
  {#if chromeOff}
    <div style="padding:0 16px">
      <button class="banner tip" onclick={() => api.openChromeAutofillSettings().catch((e) => show(message(e), true))}>
        <Icon name="browser" />
        <span>To fill passwords in Chrome, turn on <b>Autofill using another service</b> in Chrome. Tap to open that setting.</span>
      </button>
    </div>
  {/if}
  {#if syncProblem}
    <div style="padding:0 16px"><div class="banner"><Icon name="alert" /> <span>{syncProblem}</span></div></div>
  {/if}
  {#if updates.available}
    <div style="padding:0 16px">
      <button class="banner tip" disabled={updates.installing} onclick={installUpdate}>
        <Icon name="download" />
        <span>
          {#if updates.installing}Downloading Lockwell {updates.available.version}…{:else}Lockwell {updates.available.version} is available. Tap to update.{/if}
        </span>
      </button>
    </div>
  {/if}
  <div class="scroll" style="padding-bottom:96px">
    {#if shown.length}
      <div class="card">
        {#each shown as i (i.id)}
          <button class="row" onclick={() => onopen(i.id)}>
            <Avatar title={i.title} kind={i.kind} />
            <div class="grow">
              <div class="title">{i.title}</div>
              <div class="sub">{i.subtitle || kindLabel[i.kind]}</div>
            </div>
            {#if i.favorite}<span class="star"><Icon name="star-fill" size={16} /></span>{/if}
          </button>
        {/each}
      </div>
    {:else if items.length === 0}
      <div class="empty">
        <Icon name="vault" size={40} />
        <p>Your vault is empty.<br />Tap + to add your first login.</p>
      </div>
    {:else}
      <div class="empty"><p>{filter === "trash" ? "The trash is empty." : "Nothing matches."}</p></div>
    {/if}
  </div>
  {#if filter !== "trash"}
    <button class="fab" onclick={() => (choosing = true)} aria-label="New item"><Icon name="plus" size={26} stroke={2.2} /></button>
  {/if}
</div>

{#if choosing}
  <div class="overlay" role="presentation" onclick={(e) => e.target === e.currentTarget && (choosing = false)}>
    <div class="sheet">
      <div class="grip"></div>
      <h2>New item</h2>
      {#each Object.keys(kindLabel) as k}
        <button class="row" onclick={() => pick(k as ItemKind)}>
          <Icon name={kindIcon[k as ItemKind]} size={22} />
          <span class="grow">{kindLabel[k as ItemKind]}</span>
          <Icon name="chevron-right" />
        </button>
      {/each}
    </div>
  </div>
{/if}

<style>
  .search {
    padding: 0 16px 10px;
    flex-shrink: 0;
  }
  .search .input {
    gap: 10px;
    color: var(--text-3);
    border-radius: 26px;
    min-height: 48px;
    background: var(--surface);
  }
  .search input {
    padding: 12px 0;
  }
  .title {
    font-weight: 500;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .tip {
    width: 100%;
    text-align: left;
    background: var(--accent-soft);
  }
  .star {
    color: #e5a019;
    padding-right: 8px;
  }
</style>
