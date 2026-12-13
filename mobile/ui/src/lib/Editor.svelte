<script lang="ts">
  import Generator from "./Generator.svelte";
  import Icon from "./Icon.svelte";
  import { api, kindLabel, message, type FieldInput, type FieldKind, type ItemKind, type VaultView } from "./api";
  import { show } from "./toast.svelte";

  let { id, kind, onsaved, oncancel }: { id: string | null; kind: ItemKind; onsaved: (id: string) => void; oncancel: () => void } = $props();

  interface Row extends FieldInput {
    concealed: boolean;
    touched: boolean;
    shown: boolean;
  }

  let vaults = $state<VaultView[]>([]);
  let vaultId = $state("");
  let itemKind = $state<ItemKind>("login");
  let title = $state("");
  let favorite = $state(false);
  let reprompt = $state(false);
  let notes = $state("");
  let tags = $state("");
  let rows = $state<Row[]>([]);
  let busy = $state(false);
  let error = $state("");
  let generatorFor = $state<Row | null>(null);
  let loaded = $state(false);

  const secret = (k: FieldKind) => k === "concealed" || k === "totp";

  async function load() {
    vaults = await api.vaults();
    if (id) {
      const it = await api.item(id);
      itemKind = it.kind;
      vaultId = it.vault_id;
      title = it.title;
      favorite = it.favorite;
      reprompt = it.reprompt;
      notes = it.notes;
      tags = it.tags.join(", ");
      rows = it.fields.map((f) => ({ id: f.id, key: f.key, label: f.label, kind: f.kind, value: f.value, concealed: secret(f.kind), touched: false, shown: false }));
    } else {
      itemKind = kind;
      vaultId = vaults[0]?.id ?? "";
      const t = await api.template(kind);
      rows = t.map((f) => ({ id: null, key: f.key, label: f.label, kind: f.kind, value: "", concealed: secret(f.kind), touched: true, shown: false }));
    }
    loaded = true;
  }
  load().catch((e) => {
    show(message(e), true);
    oncancel();
  });

  async function reveal(r: Row) {
    if (!r.touched && r.id && id) {
      try {
        r.value = await api.reveal(id, r.id);
      } catch (e) {
        if (message(e) !== "Cancelled.") show(message(e), true);
        return;
      }
      r.touched = true;
    }
    r.shown = !r.shown;
  }

  function addField(k: FieldKind) {
    rows.push({ id: null, key: "", label: k === "concealed" ? "Secret" : k === "url" ? "Website" : "Field", kind: k, value: "", concealed: secret(k), touched: true, shown: true });
  }

  async function save(e: Event) {
    e.preventDefault();
    if (busy) return;
    busy = true;
    error = "";
    try {
      const saved = await api.saveItem({
        id,
        vault_id: vaultId,
        kind: itemKind,
        title,
        favorite,
        notes,
        reprompt,
        tags: tags.split(",").map((t) => t.trim()).filter(Boolean),
        // Concealed values that weren't opened stay as stored (null).
        fields: rows.map((r) => ({ id: r.id, key: r.key, label: r.label, kind: r.kind, value: r.concealed && !r.touched ? null : r.value ?? "" })),
      });
      show("Saved");
      onsaved(saved);
    } catch (err) {
      error = message(err);
    } finally {
      busy = false;
    }
  }

  const inputType = (k: FieldKind) => (k === "email" ? "email" : k === "url" ? "url" : k === "phone" ? "tel" : "text");
</script>

<div class="screen">
  <form class="screen" onsubmit={save}>
    <div class="bar">
      <button type="button" class="icon-btn" onclick={oncancel} aria-label="Cancel"><Icon name="x" size={22} /></button>
      <h1>{id ? "Edit" : `New ${kindLabel[kind].toLowerCase()}`}</h1>
      <button class="btn primary" style="min-height:40px" disabled={busy || !loaded}>Save</button>
    </div>
    <div class="scroll">
      {#if loaded}
        <label class="field">
          <span>Title</span>
          <div class="input"><input bind:value={title} autocomplete="off" /></div>
        </label>
        {#each rows as r, i}
          <label class="field">
            <span>{r.label}</span>
            <div class="input" class:mono={r.concealed}>
              {#if r.concealed && !r.touched}
                <input type="password" value="••••••••" readonly onfocus={() => reveal(r)} />
              {:else}
                <input
                  type={r.concealed && !r.shown ? "password" : inputType(r.kind)}
                  bind:value={rows[i].value}
                  oninput={() => (r.touched = true)}
                  autocomplete="off"
                  autocapitalize="off"
                  spellcheck="false"
                  placeholder={r.kind === "totp" ? "Secret or otpauth:// link" : ""}
                />
              {/if}
              {#if r.concealed}
                <button type="button" class="icon-btn" onclick={() => reveal(r)} aria-label="Show"><Icon name={r.shown ? "eye-off" : "eye"} /></button>
              {/if}
              {#if r.key === "password" || (r.kind === "concealed" && !r.key)}
                <button type="button" class="icon-btn" onclick={() => (generatorFor = r)} aria-label="Generate"><Icon name="generator" /></button>
              {/if}
              {#if !r.key}
                <button type="button" class="icon-btn" onclick={() => rows.splice(i, 1)} aria-label="Remove"><Icon name="minus" /></button>
              {/if}
            </div>
          </label>
        {/each}
        <div class="adds">
          <button type="button" class="chip" onclick={() => addField("text")}>+ Text</button>
          <button type="button" class="chip" onclick={() => addField("concealed")}>+ Secret</button>
          <button type="button" class="chip" onclick={() => addField("url")}>+ Website</button>
        </div>
        <label class="field">
          <span>Notes</span>
          <div class="input"><textarea bind:value={notes} rows="4"></textarea></div>
        </label>
        <label class="field">
          <span>Tags (comma separated)</span>
          <div class="input"><input bind:value={tags} autocomplete="off" autocapitalize="off" /></div>
        </label>
        <button type="button" class="ask-again" onclick={() => (reprompt = !reprompt)}>
          <div class="grow">
            <div>Ask again</div>
            <div class="sub">Fingerprint or master password before its secrets are shown, copied or filled</div>
          </div>
          <span class="switch" class:on={reprompt}></span>
        </button>
        {#if vaults.length > 1}
          <label class="field">
            <span>Vault</span>
            <div class="input">
              <select bind:value={vaultId}>
                {#each vaults as v}<option value={v.id}>{v.name}</option>{/each}
              </select>
            </div>
          </label>
        {/if}
        {#if error}<p class="error">{error}</p>{/if}
      {/if}
    </div>
  </form>
</div>

{#if generatorFor}
  <Generator
    onuse={(v) => {
      if (generatorFor) {
        generatorFor.value = v;
        generatorFor.touched = true;
        generatorFor.shown = true;
      }
      generatorFor = null;
    }}
    onclose={() => (generatorFor = null)}
  />
{/if}

<style>
  .ask-again {
    display: flex;
    align-items: center;
    gap: 12px;
    width: 100%;
    text-align: left;
    background: none;
    border: 0;
    padding: 12px 2px;
    color: inherit;
    font: inherit;
  }
  .ask-again .grow {
    flex: 1;
  }
  .ask-again .sub {
    font-size: 13px;
    color: var(--text-3);
  }
  .adds {
    display: flex;
    gap: 8px;
    margin: -4px 0 16px;
  }
</style>
