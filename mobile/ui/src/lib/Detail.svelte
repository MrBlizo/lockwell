<script lang="ts">
  import { onDestroy } from "svelte";
  import Avatar from "./Avatar.svelte";
  import Icon from "./Icon.svelte";
  import { ago, api, kindLabel, message, type FieldView, type ItemView, type TotpView } from "./api";
  import { show } from "./toast.svelte";

  let { id, version, onback, onedit, ongone }: { id: string; version: number; onback: () => void; onedit: () => void; ongone: () => void } = $props();

  let item = $state<ItemView | null>(null);
  let revealed = $state<Record<string, string>>({});
  let totp = $state<TotpView | null>(null);
  let confirmDelete = $state(false);
  let timer: ReturnType<typeof setInterval> | undefined;

  async function load() {
    try {
      item = await api.item(id);
      revealed = {};
      totp = item.fields.some((f) => f.kind === "totp" && f.has_value) ? await api.totp(id) : null;
    } catch (e) {
      show(message(e), true);
      ongone();
    }
  }

  $effect(() => {
    void version;
    void id;
    load();
  });

  timer = setInterval(async () => {
    if (totp && item) totp = await api.totp(item.id).catch(() => null);
  }, 1000);
  onDestroy(() => clearInterval(timer));

  async function copy(f: FieldView) {
    if (!item) return;
    try {
      await api.copyField(item.id, f.id);
      show(f.kind === "totp" ? "One-time code copied" : `${f.label} copied`);
    } catch (e) {
      if (message(e) !== "Cancelled.") show(message(e), true);
    }
  }

  async function toggleReveal(f: FieldView) {
    if (!item) return;
    if (revealed[f.id] !== undefined) {
      delete revealed[f.id];
      return;
    }
    try {
      revealed[f.id] = await api.reveal(item.id, f.id);
    } catch (e) {
      if (message(e) !== "Cancelled.") show(message(e), true);
    }
  }

  async function favorite() {
    if (!item) return;
    await api.setFavorite(item.id, !item.favorite);
    item.favorite = !item.favorite;
  }

  async function trash() {
    if (!item) return;
    await api.trashItem(item.id);
    show("Moved to the trash");
    ongone();
  }

  async function restore() {
    if (!item) return;
    await api.restoreItem(item.id);
    show("Restored");
    await load();
  }

  async function deleteForever() {
    if (!item) return;
    await api.deleteItem(item.id);
    show("Deleted");
    ongone();
  }

  function website(v: string) {
    api.openWebsite(v).catch((e) => show(message(e), true));
  }

  const visible = $derived(item ? item.fields.filter((f) => f.has_value) : []);
</script>

<div class="screen">
  <div class="bar">
    <button class="icon-btn" onclick={onback} aria-label="Back"><Icon name="back" size={22} /></button>
    <span style="flex:1"></span>
    {#if item && !item.trashed}
      <button class="icon-btn" class:on={item.favorite} onclick={favorite} aria-label="Favorite">
        <Icon name={item.favorite ? "star-fill" : "star"} />
      </button>
      <button class="icon-btn" onclick={onedit} aria-label="Edit"><Icon name="edit" /></button>
    {/if}
  </div>
  {#if item}
    <div class="scroll">
      <div class="head">
        <Avatar title={item.title} kind={item.kind} size={56} />
        <div>
          <h2>{item.title}</h2>
          <div class="note" style="margin:2px 0 0">{kindLabel[item.kind]}{item.reprompt ? " · Asks again" : ""}</div>
        </div>
      </div>
      {#if item.trashed}
        <div class="banner"><Icon name="trash" /> <span>In the trash since {ago(item.trashed)}. It is deleted for good after 30 days.</span></div>
      {/if}

      {#if visible.length}
        <div class="card">
          {#each visible as f (f.id)}
            <div class="row">
              <div class="grow">
                <div class="label">{f.label}</div>
                {#if f.kind === "totp"}
                  <div class="value mono otp">
                    {totp ? `${totp.code.slice(0, Math.ceil(totp.code.length / 2))} ${totp.code.slice(Math.ceil(totp.code.length / 2))}` : "······"}
                    {#if totp}<span class="secs">{totp.remaining}s</span>{/if}
                  </div>
                {:else if f.kind === "concealed"}
                  <div class="value mono">{revealed[f.id] ?? "••••••••••••"}</div>
                {:else}
                  <div class="value" class:mono={f.kind === "url"}>{f.value}</div>
                {/if}
              </div>
              {#if f.kind === "concealed"}
                <button class="icon-btn" onclick={() => toggleReveal(f)} aria-label="Show">
                  <Icon name={revealed[f.id] !== undefined ? "eye-off" : "eye"} />
                </button>
              {/if}
              {#if f.kind === "url"}
                <button class="icon-btn" onclick={() => website(f.value ?? "")} aria-label="Open"><Icon name="external" /></button>
              {/if}
              <button class="icon-btn" onclick={() => copy(f)} aria-label="Copy"><Icon name="copy" /></button>
            </div>
          {/each}
        </div>
      {/if}

      {#if item.notes}
        <div class="section-title">Notes</div>
        <div class="card"><div class="row"><div class="value notes">{item.notes}</div></div></div>
      {/if}

      {#if item.passkeys.length}
        <div class="section-title">Passkeys</div>
        <div class="card">
          {#each item.passkeys as rp}
            <div class="row"><Icon name="key" /><div class="grow">{rp}</div></div>
          {/each}
        </div>
        <p class="note">Passkeys are used by Lockwell's browser extension on your computer.</p>
      {/if}

      {#if item.attachments.length}
        <div class="section-title">Files</div>
        <div class="card">
          {#each item.attachments as name}
            <div class="row"><Icon name="paperclip" /><div class="grow">{name}</div></div>
          {/each}
        </div>
        <p class="note">Open attached files in Lockwell on your computer.</p>
      {/if}

      {#if item.tags.length}
        <div class="tags">{#each item.tags as t}<span class="chip">{t}</span>{/each}</div>
      {/if}

      <p class="note meta">
        Changed {ago(item.updated)}{#if item.history} · {item.history} earlier password{item.history > 1 ? "s" : ""}{/if}
      </p>

      {#if item.trashed}
        <div class="buttons">
          <button class="btn wide" onclick={restore}><Icon name="restore" /> Restore</button>
          <button class="btn danger wide" onclick={() => (confirmDelete = true)}><Icon name="trash" /> Delete for good</button>
        </div>
      {:else}
        <div class="buttons"><button class="btn danger wide" onclick={trash}><Icon name="trash" /> Move to trash</button></div>
      {/if}
    </div>
  {/if}
</div>

{#if confirmDelete && item}
  <div class="overlay" role="presentation" onclick={(e) => e.target === e.currentTarget && (confirmDelete = false)}>
    <div class="sheet">
      <div class="grip"></div>
      <h2>Delete “{item.title}” for good?</h2>
      <p class="note">This can't be undone, on this phone or anywhere it syncs to.</p>
      <div class="actions">
        <button class="btn" onclick={() => (confirmDelete = false)}>Cancel</button>
        <button class="btn danger" onclick={deleteForever}>Delete</button>
      </div>
    </div>
  </div>
{/if}

<style>
  .head {
    display: flex;
    gap: 14px;
    align-items: center;
    margin: 4px 4px 18px;
  }
  h2 {
    margin: 0;
    font-size: 22px;
    overflow-wrap: anywhere;
  }
  .otp {
    font-size: 22px;
    letter-spacing: 0.06em;
    color: var(--accent-text);
    display: flex;
    gap: 12px;
    align-items: baseline;
  }
  .secs {
    font-size: 13px;
    color: var(--text-3);
    letter-spacing: 0;
  }
  .notes {
    white-space: pre-wrap;
    padding: 6px 0;
  }
  .tags {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin-top: 16px;
  }
  .meta {
    margin-top: 16px;
  }
  .buttons {
    display: flex;
    flex-direction: column;
    gap: 10px;
    margin-top: 18px;
  }
</style>
