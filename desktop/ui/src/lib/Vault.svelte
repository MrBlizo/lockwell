<script lang="ts">
  // The unlocked window: dark sidebar · item list · detail (or a full page).
  import { onMount, tick, untrack } from "svelte";
  import { api, errText, KIND_LABEL, KIND_PLURAL, KINDS, relativeDays, type ItemKind, type ItemSummary, type ItemView, type Settings, type VaultMeta } from "./api";
  import { fuzzyFilter } from "./fuzzy";
  import { toast } from "./toast.svelte";
  import Logo from "./Logo.svelte";
  import Icon from "./Icon.svelte";
  import KindIcon from "./KindIcon.svelte";
  import ItemIcon from "./ItemIcon.svelte";
  import ItemDetail from "./ItemDetail.svelte";
  import ItemEditor from "./ItemEditor.svelte";
  import Generator from "./Generator.svelte";
  import Health from "./Health.svelte";
  import SettingsPage from "./SettingsPage.svelte";

  let { settings, demo, location, vaultTick = 0, onLocked, onSettings, onRefresh }: {
    settings: Settings;
    demo: boolean;
    location: string;
    vaultTick?: number;
    onLocked: () => void;
    onSettings: (s: Settings) => Promise<void>;
    onRefresh: () => Promise<void>;
  } = $props();

  type Filter =
    | { type: "all" }
    | { type: "favorites" }
    | { type: "trash" }
    | { type: "vault"; id: string }
    | { type: "kind"; kind: ItemKind }
    | { type: "tag"; tag: string };
  type Page = "items" | "generator" | "health" | "settings";

  let vaults = $state<VaultMeta[]>([]);
  let items = $state<ItemSummary[]>([]);
  let trash = $state<ItemSummary[]>([]);
  let filter = $state<Filter>({ type: "all" });
  let page = $state<Page>("items");
  let query = $state("");
  let selectedId = $state<string | null>(null);
  let draft = $state<ItemView | null>(null);
  let draftIsNew = $state(false);
  let newMenu = $state(false);
  let addingVault = $state(false);
  let newVaultName = $state("");
  let confirmEmpty = $state(false);
  let search: HTMLInputElement | undefined = $state();
  let listEl: HTMLElement | undefined = $state();

  async function load() {
    try {
      [vaults, items, trash] = await Promise.all([api.listVaults(), api.listItems(), api.listTrash()]);
    } catch {
      // Locked underneath us (auto-lock): go back to the lock screen.
      onLocked();
      return;
    }
    // A vault deleted in Settings can't stay selected.
    const f = filter;
    if (f.type === "vault" && !vaults.some((v) => v.id === f.id)) filter = { type: "all" };
    if (f.type === "tag" && !items.some((i) => i.tags.includes(f.tag))) filter = { type: "all" };
  }

  onMount(async () => {
    await load();
    if (!selectedId && shown.length) {
      // With sample data, open a login that shows a one-time code.
      selectedId = (demo && shown.find((i) => i.has_totp)?.id) || shown[0].id;
    }
  });

  // A login saved from the browser extension.
  $effect(() => {
    if (vaultTick > 0) untrack(() => load());
  });

  const tags = $derived([...new Set(items.flatMap((i) => i.tags))].sort((a, b) => a.localeCompare(b)));
  const vaultName = (id: string) => vaults.find((v) => v.id === id)?.name ?? "";
  const inTrash = $derived(filter.type === "trash");
  // In a category, "add" makes that kind of item.
  const newKind = $derived<ItemKind>(filter.type === "kind" ? filter.kind : "login");
  const addLabel = (k: ItemKind) =>
    ({ login: "Add a login", secure_note: "Add a secure note", credit_card: "Add a credit card", identity: "Add an identity", api_credential: "Add an API credential" })[k];

  const filtered = $derived.by(() => {
    const f = filter;
    if (f.type === "trash") return trash;
    const list = items.filter((i) => {
      switch (f.type) {
        case "favorites":
          return i.favorite;
        case "vault":
          return i.vault_id === f.id;
        case "kind":
          return i.kind === f.kind;
        case "tag":
          return i.tags.includes(f.tag);
        default:
          return true;
      }
    });
    return [...list].sort((a, b) => a.title.localeCompare(b.title, undefined, { sensitivity: "base" }));
  });
  const shown = $derived(fuzzyFilter(filtered, query));

  const heading = $derived.by(() => {
    const f = filter;
    if (f.type === "favorites") return "Favorites";
    if (f.type === "trash") return "Trash";
    if (f.type === "vault") return vaultName(f.id);
    if (f.type === "kind") return KIND_PLURAL[f.kind];
    if (f.type === "tag") return `#${f.tag}`;
    return "All items";
  });

  function isActive(f: Filter) {
    if (page !== "items") return false;
    return JSON.stringify(f) === JSON.stringify(filter);
  }

  function choose(f: Filter) {
    filter = f;
    page = "items";
    draft = null;
    query = "";
    confirmEmpty = false;
    tick().then(() => {
      if (!shown.find((i) => i.id === selectedId)) selectedId = shown[0]?.id ?? null;
    });
  }

  function select(id: string) {
    if (draft) return;
    selectedId = id;
  }

  async function startNew(kind: ItemKind) {
    newMenu = false;
    page = "items";
    if (filter.type === "trash") filter = { type: "all" };
    const vid = filter.type === "vault" ? filter.id : vaults[0]?.id;
    if (!vid) return;
    draft = await api.newItem(kind, vid);
    draftIsNew = true;
  }

  async function startEdit(id: string) {
    if (inTrash) return;
    draft = await api.getItem(id);
    draftIsNew = false;
  }

  async function saved(id: string) {
    draft = null;
    await load();
    selectedId = id;
    toast(draftIsNew ? "Item created" : "Changes saved", "ok");
  }

  async function lockNow() {
    await api.lock();
    onLocked();
  }

  async function addVault(e: Event) {
    e.preventDefault();
    try {
      const v = await api.createVault(newVaultName);
      newVaultName = "";
      addingVault = false;
      await load();
      choose({ type: "vault", id: v.id });
    } catch (err) {
      toast(errText(err), "error");
    }
  }

  async function copyPrimary(id: string) {
    try {
      const secs = await api.copyPrimary(id);
      toast(`Password copied — clipboard clears in ${secs} s`, "ok");
    } catch (e) {
      toast(errText(e), "error");
    }
  }

  async function emptyTrash() {
    try {
      const n = await api.emptyTrash();
      confirmEmpty = false;
      await load();
      selectedId = null;
      toast(`Deleted ${n} ${n === 1 ? "item" : "items"} for good`, "ok");
    } catch (e) {
      toast(errText(e), "error");
    }
  }

  async function afterRemoval() {
    const i = shown.findIndex((x) => x.id === selectedId);
    await load();
    selectedId = shown[Math.min(i, shown.length - 1)]?.id ?? null;
  }

  function move(delta: number) {
    if (!shown.length) return;
    const i = shown.findIndex((x) => x.id === selectedId);
    const next = Math.min(shown.length - 1, Math.max(0, (i < 0 ? -1 : i) + delta));
    selectedId = shown[next].id;
    tick().then(() => listEl?.querySelector(".row.selected")?.scrollIntoView({ block: "nearest" }));
  }

  function onKey(e: KeyboardEvent) {
    const ctrl = e.ctrlKey || e.metaKey;
    const target = e.target as HTMLElement;
    const typing = target.matches("input, textarea, select");
    const k = e.key.toLowerCase();
    if (ctrl && k === "l") {
      e.preventDefault();
      lockNow();
    } else if (ctrl && k === "f") {
      e.preventDefault();
      if (draft) return;
      page = "items";
      tick().then(() => search?.focus());
    } else if (ctrl && k === "n") {
      e.preventDefault();
      if (!draft) startNew(newKind);
    } else if (ctrl && k === "c" && !typing && page === "items" && !draft && selectedId && !inTrash) {
      if (!window.getSelection()?.toString()) {
        e.preventDefault();
        copyPrimary(selectedId);
      }
    } else if ((e.key === "ArrowDown" || e.key === "ArrowUp") && page === "items" && !draft && (!typing || target === search)) {
      e.preventDefault();
      move(e.key === "ArrowDown" ? 1 : -1);
    } else if (e.key === "Escape") {
      if (newMenu) newMenu = false;
      else if (draft) draft = null;
      else if (query && target === search) query = "";
    }
  }

  function onPointer(e: PointerEvent) {
    if (newMenu && !(e.target as HTMLElement).closest(".newwrap")) newMenu = false;
  }

  $effect(() => {
    // Keep a valid selection when searching.
    if (page === "items" && !draft && query && shown.length && !shown.find((i) => i.id === selectedId)) {
      selectedId = shown[0].id;
    }
  });
</script>

<svelte:window onkeydown={onKey} onpointerdown={onPointer} />

<div class="shell">
  <nav class="sidebar">
    <div class="nav scroll">
      <button class="nav-item" class:active={isActive({ type: "all" })} onclick={() => choose({ type: "all" })}>
        <Icon name="all" /> All items <span class="count">{items.length}</span>
      </button>
      <button class="nav-item" class:active={isActive({ type: "favorites" })} onclick={() => choose({ type: "favorites" })}>
        <Icon name="star" /> Favorites <span class="count">{items.filter((i) => i.favorite).length}</span>
      </button>

      <div class="section">
        <span>Vaults</span>
        <button class="mini" title="New vault" aria-label="New vault" onclick={() => (addingVault = !addingVault)}><Icon name="plus" size={14} /></button>
      </div>
      {#each vaults as v (v.id)}
        <button class="nav-item" class:active={isActive({ type: "vault", id: v.id })} onclick={() => choose({ type: "vault", id: v.id })}>
          <span class="dot" style:--c={v.color}></span> {v.name}
          <span class="count">{items.filter((i) => i.vault_id === v.id).length}</span>
        </button>
      {/each}
      {#if addingVault}
        <form class="add-vault" onsubmit={addVault}>
          <!-- svelte-ignore a11y_autofocus -->
          <input type="text" placeholder="Vault name, then Enter" bind:value={newVaultName} autofocus
            onkeydown={(e) => e.key === "Escape" && (addingVault = false)} />
        </form>
      {/if}

      <div class="section"><span>Categories</span></div>
      {#each KINDS as k}
        <button class="nav-item" class:active={isActive({ type: "kind", kind: k })} onclick={() => choose({ type: "kind", kind: k })}>
          <KindIcon kind={k} plain /> {KIND_PLURAL[k]}
          <span class="count">{items.filter((i) => i.kind === k).length}</span>
        </button>
      {/each}

      {#if tags.length}
        <div class="section"><span>Tags</span></div>
        {#each tags as t}
          <button class="nav-item" class:active={isActive({ type: "tag", tag: t })} onclick={() => choose({ type: "tag", tag: t })}>
            <Icon name="tag" /> {t}
          </button>
        {/each}
      {/if}

    </div>

    <div class="tools">
      <button class="nav-item" class:active={page === "generator"} onclick={() => ((page = "generator"), (draft = null))}><Icon name="generator" /> Generator</button>
      <button class="nav-item" class:active={page === "health"} onclick={() => ((page = "health"), (draft = null))}><Icon name="health" /> Health</button>
      <button class="nav-item" class:active={isActive({ type: "trash" })} onclick={() => choose({ type: "trash" })}>
        <Icon name="trash" /> Trash {#if trash.length}<span class="count">{trash.length}</span>{/if}
      </button>
      <button class="nav-item" class:active={page === "settings"} onclick={() => ((page = "settings"), (draft = null))}><Icon name="settings" /> Settings</button>
    </div>

    <button class="lock" onclick={lockNow} title="Lock (Ctrl+L)"><Icon name="lock" /> Lock Lockwell <kbd>Ctrl L</kbd></button>
  </nav>

  {#if page === "items"}
    <section class="list">
      <div class="list-head">
        <div class="searchbox">
          <Icon name="search" size={16} />
          <input bind:this={search} type="search" placeholder="Search {heading.toLowerCase()}" bind:value={query} aria-label="Search" />
          <kbd>Ctrl F</kbd>
        </div>
        <div class="newwrap">
          <button class="btn primary new" onclick={() => (newMenu = !newMenu)} title="New item (Ctrl+N)" disabled={!!draft} aria-haspopup="menu" aria-expanded={newMenu}>
            <Icon name="plus" size={16} /> New
          </button>
          {#if newMenu}
            <div class="menu" role="menu">
              {#each KINDS as k}
                <button role="menuitem" onclick={() => startNew(k)}><KindIcon kind={k} size={24} /> {KIND_LABEL[k]}</button>
              {/each}
            </div>
          {/if}
        </div>
      </div>
      <div class="list-title">
        <h3>{heading}</h3>
        <span class="faint">{shown.length} {shown.length === 1 ? "item" : "items"}</span>
      </div>
      {#if inTrash && trash.length}
        <div class="trash-note">
          <span class="faint">Items are deleted for good after 30 days.</span>
          {#if confirmEmpty}
            <span class="confirm">
              <button class="btn small" onclick={() => (confirmEmpty = false)}>Cancel</button>
              <button class="btn small danger solid" onclick={emptyTrash}>Delete all</button>
            </span>
          {:else}
            <button class="btn small danger" onclick={() => (confirmEmpty = true)}>Empty trash</button>
          {/if}
        </div>
      {/if}
      <div class="rows scroll" bind:this={listEl} role="listbox" aria-label="Items">
        {#each shown as it (it.id)}
          <button class="row" class:selected={it.id === selectedId} onclick={() => select(it.id)} ondblclick={() => startEdit(it.id)}
            role="option" aria-selected={it.id === selectedId}>
            <ItemIcon kind={it.kind} title={it.title} host={it.icon_host} size={32} />
            <div class="text">
              <div class="t">{it.title}</div>
              <div class="s">{inTrash ? `Deleted ${relativeDays(it.trashed)}` : it.subtitle || KIND_LABEL[it.kind]}</div>
            </div>
            {#if it.favorite && !inTrash}<span class="fav"><Icon name="star-fill" size={14} /></span>{/if}
          </button>
        {:else}
          <div class="empty">
            {#if query}
              <p>Nothing matches “{query}”.</p>
            {:else if inTrash}
              <p>The trash is empty.</p>
            {:else}
              <p>No {filter.type === "kind" ? KIND_PLURAL[newKind].replace("API", "api").toLowerCase().replace("api", "API") : "items"} here yet.</p>
              <button class="btn small" onclick={() => startNew(newKind)}><Icon name="plus" size={14} /> {addLabel(newKind)}</button>
            {/if}
          </div>
        {/each}
      </div>
    </section>

    <section class="detail scroll">
      {#if draft}
        {#key draft}
          <ItemEditor {draft} isNew={draftIsNew} {vaults} onSaved={saved} onCancel={() => (draft = null)} />
        {/key}
      {:else if selectedId && shown.find((i) => i.id === selectedId)}
        {#key selectedId}
          <ItemDetail id={selectedId} {vaults} onEdit={() => startEdit(selectedId!)} onChanged={load} onRemoved={afterRemoval}
            onSelect={async (id) => { await load(); selectedId = id; }} />
        {/key}
      {:else}
        <div class="placeholder">
          <div class="ph-logo"><Logo size={72} /></div>
          {#if inTrash}
            <p class="muted">Deleted items wait here for 30 days.</p>
          {:else}
            <p class="muted">Select an item, or press <kbd>Ctrl N</kbd> to add one.</p>
          {/if}
        </div>
      {/if}
    </section>
  {:else}
    <section class="page scroll">
      {#if page === "generator"}
        <Generator />
      {:else if page === "health"}
        <Health breachEnabled={settings.breach_check}
          onOpen={(id) => { page = "items"; filter = { type: "all" }; query = ""; selectedId = id; }}
          onSettings={() => (page = "settings")} />
      {:else}
        <SettingsPage {settings} {vaults} {location} {demo} {onSettings} onChanged={load} {onRefresh} {onLocked} />
      {/if}
    </section>
  {/if}
</div>

<style>
  .shell {
    display: grid;
    grid-template-columns: var(--sidebar-w) 340px 1fr;
    height: 100%;
  }

  /* ---------------------------------------------------------- sidebar */
  .sidebar {
    display: flex;
    flex-direction: column;
    min-height: 0;
    padding: 6px 10px 12px;
    background: var(--sidebar);
    color: var(--sidebar-text);
  }
  .nav {
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 1px;
  }
  .nav.scroll::-webkit-scrollbar-thumb {
    background-color: rgba(255, 255, 255, 0.15);
  }
  .nav-item {
    display: flex;
    align-items: center;
    gap: 10px;
    width: 100%;
    padding: 7px 10px;
    border: none;
    border-radius: var(--radius);
    background: transparent;
    color: var(--sidebar-text);
    cursor: pointer;
    text-align: left;
    font-weight: 500;
    transition: background 0.12s, color 0.12s;
  }
  .nav-item :global(svg) {
    color: var(--sidebar-faint);
  }
  .nav-item:hover {
    background: var(--sidebar-hover);
    color: var(--sidebar-strong);
  }
  .nav-item.active {
    color: var(--sidebar-strong);
    font-weight: 600;
    background: var(--sidebar-active);
  }
  .nav-item.active :global(svg) {
    color: var(--sidebar-strong);
  }
  .nav-item:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: -2px;
  }
  .count {
    margin-left: auto;
    font-size: 12px;
    color: var(--sidebar-faint);
    font-variant-numeric: tabular-nums;
  }
  .dot {
    width: 10px;
    height: 10px;
    border-radius: 50%;
    margin: 0 3px;
    background: var(--c);
  }
  .section {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 18px 10px 6px;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    color: var(--sidebar-faint);
  }
  .mini {
    width: 22px;
    height: 22px;
    display: grid;
    place-items: center;
    border-radius: var(--radius-sm);
    border: none;
    background: transparent;
    color: var(--sidebar-faint);
    cursor: pointer;
  }
  .mini:hover {
    background: var(--sidebar-hover);
    color: var(--sidebar-strong);
  }
  .add-vault {
    padding: 4px 0;
  }
  .add-vault input {
    padding: 6px 10px;
    background: var(--sidebar-2);
    border-color: var(--sidebar-line);
    color: var(--sidebar-strong);
  }
  .tools {
    display: flex;
    flex-direction: column;
    gap: 1px;
    padding-top: 8px;
    margin-top: 6px;
    border-top: 1px solid var(--sidebar-line);
  }
  .lock {
    margin-top: 8px;
    display: flex;
    align-items: center;
    gap: 9px;
    padding: 9px 10px;
    border-radius: var(--radius);
    border: 1px solid var(--sidebar-line);
    background: var(--sidebar-2);
    color: var(--sidebar-strong);
    font-weight: 600;
    cursor: pointer;
  }
  .lock :global(svg) {
    color: var(--sidebar-faint);
  }
  .lock kbd {
    margin-left: auto;
    background: transparent;
    border-color: var(--sidebar-line);
    color: var(--sidebar-faint);
  }
  .lock:hover {
    background: var(--sidebar-active);
  }

  /* ---------------------------------------------------------- list */
  .list {
    display: flex;
    flex-direction: column;
    min-height: 0;
    background: var(--surface);
    border-right: 1px solid var(--border);
  }
  .list-head {
    display: flex;
    gap: 8px;
    padding: 10px 12px 0;
  }
  .searchbox {
    flex: 1;
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 0 10px;
    border-radius: var(--radius);
    border: 1px solid var(--border);
    background: var(--surface-2);
    color: var(--text-3);
  }
  .searchbox:focus-within {
    border-color: var(--accent);
    background: var(--input);
    box-shadow: var(--focus);
  }
  .searchbox input {
    border: none;
    background: transparent;
    padding: 7px 0;
    box-shadow: none;
  }
  .searchbox input:focus {
    box-shadow: none;
  }
  .newwrap {
    position: relative;
  }
  .new {
    height: 100%;
  }
  .menu {
    position: absolute;
    right: 0;
    top: calc(100% + 6px);
    z-index: 20;
    width: 220px;
    padding: 6px;
    display: flex;
    flex-direction: column;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    box-shadow: var(--shadow-lg);
    animation: pop 0.14s ease-out;
  }
  .menu button {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 6px 8px;
    border: none;
    border-radius: var(--radius-sm);
    background: transparent;
    cursor: pointer;
    text-align: left;
    font-weight: 500;
  }
  .menu button:hover {
    background: var(--hover);
  }
  .list-title {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    padding: 16px 16px 8px;
  }
  .list-title h3 {
    font-size: 17px;
  }
  .list-title .faint {
    font-size: 12.5px;
  }
  .trash-note {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 0 16px 8px;
    font-size: 12px;
  }
  .confirm {
    display: flex;
    gap: 6px;
  }
  .rows {
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 1px;
    padding: 2px 8px 8px;
  }
  .row {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 8px 10px;
    border-radius: var(--radius);
    border: none;
    background: transparent;
    cursor: pointer;
    text-align: left;
  }
  .row:hover {
    background: var(--hover);
  }
  .row.selected {
    background: var(--selected);
  }
  .row:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: -2px;
  }
  .text {
    min-width: 0;
    flex: 1;
  }
  .t {
    font-weight: 600;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .s {
    font-size: 12.5px;
    color: var(--text-2);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .fav {
    color: var(--amber);
  }
  .empty {
    text-align: center;
    color: var(--text-2);
    padding: 40px 16px;
  }

  /* ---------------------------------------------------------- detail */
  .detail,
  .page {
    min-height: 0;
    min-width: 0;
    background: var(--canvas);
  }
  .page {
    grid-column: 2 / 4;
  }
  .placeholder {
    height: 100%;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 14px;
  }
  .ph-logo {
    opacity: 0.9;
  }
</style>
