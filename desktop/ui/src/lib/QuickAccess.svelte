<script lang="ts">
  import Reprompt from "./Reprompt.svelte";
  import { guarded } from "./reprompt.svelte";
  // Quick Access (Ctrl+Shift+Space): find an item and copy from it without opening Lockwell.
  import { onMount, tick } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import { listen } from "@tauri-apps/api/event";
  import { getCurrentWindow } from "@tauri-apps/api/window";
  import { api, errText, KIND_LABEL, type ItemSummary, type Status } from "./api";
  import ItemIcon from "./ItemIcon.svelte";
  import Icon from "./Icon.svelte";
  import Logo from "./Logo.svelte";

  let status = $state<Status | null>(null);
  let items = $state<ItemSummary[]>([]);
  let query = $state("");
  let sel = $state(0);
  let note = $state("");
  let password = $state("");
  let unlockError = $state("");
  let busy = $state(false);
  let search: HTMLInputElement | undefined = $state();

  const hide = () => invoke("quick_hide");

  async function refresh() {
    status = await api.status().catch(() => null);
    document.documentElement.dataset.theme =
      status?.settings.theme === "dark" || (status?.settings.theme !== "light" && matchMedia("(prefers-color-scheme: dark)").matches) ? "dark" : "light";
    items = status?.state === "unlocked" ? await api.listItems().catch(() => []) : [];
    query = "";
    sel = 0;
    note = "";
    await tick();
    search?.focus();
  }

  const results = $derived.by(() => {
    const q = query.trim().toLowerCase();
    const list = q
      ? items.filter((i) => `${i.title} ${i.subtitle} ${i.urls.join(" ")} ${i.tags.join(" ")}`.toLowerCase().includes(q))
      : [...items].sort((a, b) => Number(b.favorite) - Number(a.favorite) || b.updated - a.updated);
    return list.slice(0, 50);
  });
  $effect(() => {
    query;
    sel = 0;
  });

  async function copy(it: ItemSummary, what: "username" | "password" | "code") {
    try {
      const run = () => invoke<number>("quick_copy", { itemId: it.id, what });
      const secs = what === "username" ? await run() : await guarded(it.id, run);
      note = `${what === "code" ? "One-time code" : what === "username" ? "Username" : "Password"} copied — clears in ${secs} s`;
      setTimeout(hide, 700);
    } catch (e) {
      note = errText(e);
    }
  }

  function key(e: KeyboardEvent) {
    if (e.key === "Escape") {
      e.preventDefault();
      hide();
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      sel = Math.min(sel + 1, results.length - 1);
      document.getElementById(`q${sel}`)?.scrollIntoView({ block: "nearest" });
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      sel = Math.max(sel - 1, 0);
      document.getElementById(`q${sel}`)?.scrollIntoView({ block: "nearest" });
    } else if (e.key === "Enter" && results[sel]) {
      e.preventDefault();
      copy(results[sel], e.shiftKey ? "username" : e.altKey ? "code" : "password");
    }
  }

  async function unlock(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    unlockError = "";
    try {
      await api.unlock(password);
      password = "";
      await refresh();
    } catch (err) {
      unlockError = errText(err);
    } finally {
      busy = false;
    }
  }

  onMount(() => {
    refresh();
    const w = getCurrentWindow();
    const subs = [
      listen("quick-shown", refresh),
      listen("locked", refresh),
      listen("vault-changed", refresh),
      w.onFocusChanged(({ payload }) => {
        if (!payload) hide();
      }),
    ];
    return () => subs.forEach((p) => p.then((f) => f()));
  });
</script>

<svelte:window onkeydown={key} />

<div class="quick">
  <header data-tauri-drag-region>
    <Logo size={22} />
    {#if status?.state === "unlocked"}
      <input bind:this={search} bind:value={query} type="search" placeholder="Search Lockwell" spellcheck="false" autocomplete="off" />
    {:else}
      <span class="title" data-tauri-drag-region>Lockwell Quick Access</span>
    {/if}
    <kbd>Esc</kbd>
  </header>

  {#if status === null}
    <div class="center muted">Starting…</div>
  {:else if status.state === "unlocked"}
    <div class="list scroll" role="listbox">
      {#each results as it, i (it.id)}
        <div id="q{i}" class="row" class:sel={i === sel} role="option" aria-selected={i === sel} tabindex="-1" onmouseenter={() => (sel = i)}
          ondblclick={() => copy(it, "password")}>
          <ItemIcon kind={it.kind} title={it.title} host={it.icon_host} size={30} />
          <div class="text">
            <div class="t">{it.title}</div>
            <div class="s">{it.subtitle || KIND_LABEL[it.kind]}</div>
          </div>
          <div class="acts">
            {#if it.kind === "login" || it.kind === "api_credential"}
              <button class="btn small ghost" onclick={() => copy(it, "username")} title="Copy username (Shift+Enter)"><Icon name="user" size={14} /></button>
            {/if}
            {#if it.has_totp}
              <button class="btn small ghost" onclick={() => copy(it, "code")} title="Copy one-time code (Alt+Enter)"><Icon name="clock" size={14} /></button>
            {/if}
            {#if it.has_password}
              <button class="btn small" onclick={() => copy(it, "password")} title="Copy password (Enter)"><Icon name="copy" size={14} /> Copy</button>
            {/if}
          </div>
        </div>
      {:else}
        <div class="center muted">{query ? `Nothing matches “${query}”.` : "No items yet."}</div>
      {/each}
    </div>
    <footer>
      {#if note}<span class="note">{note}</span>{:else}<span class="faint"><kbd>Enter</kbd> password · <kbd>Shift</kbd>+<kbd>Enter</kbd> username · <kbd>Alt</kbd>+<kbd>Enter</kbd> code</span>{/if}
      <button class="btn small ghost" onclick={() => invoke("quick_open_main")}>Open Lockwell</button>
    </footer>
  {:else if status.state === "locked"}
    <form class="unlock" onsubmit={unlock}>
      <p class="muted">Lockwell is locked.</p>
      <!-- svelte-ignore a11y_autofocus -->
      <input type="password" bind:value={password} placeholder="Master password" autofocus autocomplete="current-password" />
      {#if unlockError}<div class="error">{unlockError}</div>{/if}
      <div class="btns">
        <button type="button" class="btn ghost" onclick={() => invoke("quick_open_main")}>Open Lockwell</button>
        <button class="btn primary" disabled={busy || !password}>{busy ? "Unlocking…" : "Unlock"}</button>
      </div>
    </form>
  {:else}
    <div class="center">
      <p class="muted">Set up Lockwell first.</p>
      <button class="btn primary" onclick={() => invoke("quick_open_main")}>Open Lockwell</button>
    </div>
  {/if}
</div>
<Reprompt quickUnlock={status?.quick_unlock ?? false} />

<style>
  .quick {
    height: 100vh;
    display: flex;
    flex-direction: column;
    background: var(--surface);
    border: 1px solid var(--border-strong);
    border-radius: 12px;
    overflow: hidden;
  }
  header {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 12px 14px;
    border-bottom: 1px solid var(--border);
  }
  header input {
    border: none;
    box-shadow: none;
    background: transparent;
    font-size: 17px;
    padding: 4px 0;
  }
  header input:focus {
    box-shadow: none;
  }
  .title {
    flex: 1;
    font-weight: 600;
  }
  .list {
    flex: 1;
    padding: 6px;
  }
  .row {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 7px 10px;
    border-radius: var(--radius);
    cursor: default;
  }
  .row.sel {
    background: var(--selected);
  }
  .text {
    flex: 1;
    min-width: 0;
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
  .acts {
    display: flex;
    gap: 4px;
    opacity: 0;
  }
  .row.sel .acts {
    opacity: 1;
  }
  footer {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 8px 12px;
    border-top: 1px solid var(--border);
    font-size: 12px;
  }
  .note {
    color: var(--ok);
    font-weight: 600;
  }
  .center {
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 12px;
    align-items: center;
    justify-content: center;
    padding: 30px;
  }
  .unlock {
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 12px;
    padding: 28px 40px;
  }
  .unlock p {
    margin: 0;
  }
  .btns {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
  }
</style>
