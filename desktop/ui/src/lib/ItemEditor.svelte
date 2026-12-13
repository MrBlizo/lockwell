<script lang="ts">
  import { onMount, untrack } from "svelte";
  import { api, errText, KIND_LABEL, type FieldKind, type ItemView, type VaultMeta, type Strength } from "./api";
  import Icon from "./Icon.svelte";
  import KindIcon from "./KindIcon.svelte";
  import Generator from "./Generator.svelte";
  import StrengthMeter from "./StrengthMeter.svelte";

  let { draft, isNew, vaults, onSaved, onCancel }: {
    draft: ItemView;
    isNew: boolean;
    vaults: VaultMeta[];
    onSaved: (id: string) => void;
    onCancel: () => void;
  } = $props();

  interface EditField {
    /** Stable key for the list, so removing a field never shifts another's state. */
    uid: number;
    id: string | null;
    key: string;
    label: string;
    kind: FieldKind;
    value: string;
    /** A stored secret not touched yet: sent as "keep", never fetched. */
    keep: boolean;
    show: boolean;
  }

  // The form edits its own copy; a different draft remounts the editor.
  const init = untrack(() => draft);
  let nextUid = 1;
  let title = $state(init.title);
  let vaultId = $state(init.vault_id);
  let favorite = $state(init.favorite);
  let reprompt = $state(init.reprompt ?? false);
  let tagText = $state(init.tags.join(", "));
  let notes = $state(init.notes);
  let fields = $state<EditField[]>(
    init.fields.map((f) => ({
      uid: nextUid++,
      id: f.id,
      key: f.key,
      label: f.label,
      kind: f.kind,
      value: f.value ?? "",
      keep: f.value === null && f.has_value,
      show: false,
    })),
  );
  let busy = $state(false);
  let error = $state("");
  let genFor = $state<number | null>(null); // uid of the field the generator is open for
  let addMenu = $state(false);
  let strength = $state<Strength | null>(null);
  let titleInput: HTMLInputElement | undefined = $state();

  onMount(() => titleInput?.focus());

  const pwIndex = $derived(fields.findIndex((f) => f.key === "password" || f.key === "credential"));
  let strengthTimer: ReturnType<typeof setTimeout> | undefined;
  $effect(() => {
    const f = pwIndex >= 0 ? fields[pwIndex] : null;
    const v = f && !f.keep ? f.value : "";
    clearTimeout(strengthTimer);
    strengthTimer = setTimeout(async () => {
      strength = v ? await api.strength(v).catch(() => null) : null;
    }, 150);
  });

  async function reveal(i: number) {
    const f = fields[i];
    if (f.keep && f.id && !isNew) {
      try {
        f.value = await api.revealField(draft.id, f.id);
        f.keep = false;
      } catch (e) {
        error = errText(e);
        return;
      }
    }
    f.show = !f.show;
  }

  function addField(kind: FieldKind, label: string) {
    addMenu = false;
    fields.push({ uid: nextUid++, id: null, key: "", label, kind, value: "", keep: false, show: kind !== "concealed" });
  }

  function addUrl() {
    fields.push({ uid: nextUid++, id: null, key: "url", label: "Website", kind: "url", value: "", keep: false, show: true });
  }

  function removable(f: EditField, i: number) {
    if (f.key === "") return true;
    if (f.key === "url") return fields.findIndex((x) => x.key === "url") !== i;
    return false;
  }

  const placeholders: Partial<Record<string, string>> = {
    username: "name@example.com",
    url: "https://example.com",
    otp: "Base32 secret or otpauth:// link",
    number: "1234 5678 9012 3456",
    expiry: "MM/YYYY",
    hostname: "https://api.example.com",
    birthday: "YYYY-MM-DD",
    expires: "YYYY-MM-DD",
  };

  async function save(e: Event) {
    e.preventDefault();
    if (busy) return;
    busy = true;
    error = "";
    try {
      const id = await api.saveItem({
        id: isNew ? null : draft.id,
        vault_id: vaultId,
        kind: draft.kind,
        title,
        favorite,
        tags: tagText.split(",").map((t) => t.trim()).filter(Boolean),
        notes,
        fields: fields.map((f) => ({ id: f.id, key: f.key, label: f.label, kind: f.kind, value: f.keep ? null : f.value })),
        reprompt,
      });
      // Drop secrets from this form before leaving.
      for (const f of fields) f.value = "";
      onSaved(id);
    } catch (err) {
      error = errText(err);
    } finally {
      busy = false;
    }
  }
</script>

<svelte:window onpointerdown={(e) => addMenu && !(e.target as HTMLElement).closest(".addwrap") && (addMenu = false)} />

<form class="editor" onsubmit={save}>
  <header class="head">
    <KindIcon kind={draft.kind} size={48} title={title} />
    <div class="grow">
      <div class="kicker">{isNew ? `New ${KIND_LABEL[draft.kind]}` : `Editing ${KIND_LABEL[draft.kind]}`}</div>
      <input class="title-input" bind:this={titleInput} type="text" bind:value={title} placeholder="Title" aria-label="Title" />
    </div>
  </header>

  <div class="row2">
    <div>
      <label class="label" for="vault">Vault</label>
      <select id="vault" bind:value={vaultId}>
        {#each vaults as v}<option value={v.id}>{v.name}</option>{/each}
      </select>
    </div>
    <label class="fav check"><span class="toggle"><input type="checkbox" bind:checked={favorite} /><span></span></span> Favorite</label>
  </div>

  {#if fields.length}
    <section class="card fields">
      {#each fields as f, i (f.uid)}
        <div class="field">
          {#if f.key === ""}
            <input class="custom-label" type="text" bind:value={f.label} aria-label="Field name" />
          {:else}
            <label class="label" for="f{f.uid}">{f.label}</label>
          {/if}
          <div class="line">
            {#if f.kind === "concealed" || f.kind === "totp"}
              <input id="f{f.uid}" class="mono" type={f.show ? "text" : "password"} bind:value={f.value}
                oninput={() => (f.keep = false)} autocomplete="off" spellcheck="false"
                placeholder={f.keep ? "•••••••• unchanged" : placeholders[f.key] ?? ""} />
              <button type="button" class="icon-btn" title={f.show ? "Hide" : "Show"} onclick={() => reveal(i)}>
                <Icon name={f.show ? "eye-off" : "eye"} />
              </button>
              {#if f.key === "password" || f.key === "credential"}
                <button type="button" class="btn small" onclick={() => (genFor = genFor === f.uid ? null : f.uid)}>
                  <Icon name="generator" size={15} /> Generate
                </button>
              {/if}
            {:else if f.kind === "date"}
              <input id="f{f.uid}" type="text" bind:value={f.value} placeholder={placeholders[f.key] ?? "YYYY-MM-DD"} />
            {:else}
              <input id="f{f.uid}" type="text" bind:value={f.value} placeholder={placeholders[f.key] ?? ""} spellcheck="false" />
            {/if}
            {#if removable(f, i)}
              <button type="button" class="icon-btn" title="Remove field" onclick={() => { if (genFor === f.uid) genFor = null; fields.splice(i, 1); }}><Icon name="x" /></button>
            {/if}
          </div>
          {#if i === pwIndex && !f.keep && f.value}
            <div class="meter"><StrengthMeter {strength} /></div>
          {/if}
          {#if genFor === f.uid}
            <div class="gen glass">
              <Generator compact onUse={(v) => { f.value = v; f.keep = false; f.show = true; genFor = null; }} />
            </div>
          {/if}
        </div>
      {/each}
    </section>
  {/if}

  <div class="adders">
    {#if draft.kind === "login"}
      <button type="button" class="btn small ghost" onclick={addUrl}><Icon name="link" size={15} /> Add website</button>
    {/if}
    <div class="addwrap">
      <button type="button" class="btn small ghost" onclick={() => (addMenu = !addMenu)}><Icon name="plus" size={15} /> Add field</button>
      {#if addMenu}
        <div class="menu glass">
          <button type="button" onclick={() => addField("text", "Text")}>Text</button>
          <button type="button" onclick={() => addField("concealed", "Hidden")}>Hidden (like a password)</button>
          <button type="button" onclick={() => addField("url", "Link")}>Link</button>
          <button type="button" onclick={() => addField("email", "Email")}>Email</button>
          <button type="button" onclick={() => addField("totp", "One-time password")}>One-time password</button>
        </div>
      {/if}
    </div>
  </div>

  <div>
    <label class="label" for="tags">Tags <span class="faint">(separate with commas)</span></label>
    <input id="tags" type="text" bind:value={tagText} placeholder="work, finance" />
  </div>
  <div>
    <label class="label" for="notes">Notes</label>
    <textarea id="notes" bind:value={notes} rows={draft.kind === "secure_note" ? 10 : 4}></textarea>
  </div>

  <label class="check ask-again">
    <span class="toggle"><input type="checkbox" bind:checked={reprompt} /><span></span></span>
    <span><b>Ask again</b>{" "}<span class="faint small">— Windows Hello or your master password before its secrets are shown, copied or filled, even while Lockwell is unlocked.</span></span>
  </label>

  {#if error}<div class="error" role="alert">{error}</div>{/if}

  <div class="bar">
    <button type="button" class="btn" onclick={onCancel}>Cancel</button>
    <button type="submit" class="btn primary" disabled={busy}><Icon name="check" size={16} /> {isNew ? "Create" : "Save"}</button>
  </div>
</form>

<style>
  .editor {
    padding: 28px 40px 40px;
    max-width: 780px;
    display: flex;
    flex-direction: column;
    gap: 18px;
  }
  .head {
    display: flex;
    gap: 14px;
    align-items: center;
  }
  .grow {
    flex: 1;
  }
  .kicker {
    font-size: 12px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--accent-text);
  }
  .title-input {
    font-size: 22px;
    font-weight: 600;
    font-family: var(--font-display);
    border: none !important;
    border-bottom: 2px solid var(--border-strong) !important;
    border-radius: 0 !important;
    padding: 4px 0 !important;
    background: transparent !important;
    box-shadow: none !important;
  }
  .title-input:focus {
    border-bottom-color: var(--accent) !important;
  }
  .row2 {
    display: grid;
    grid-template-columns: 1fr auto;
    align-items: end;
    gap: 16px;
  }
  .fav {
    padding-bottom: 8px;
    font-weight: 600;
  }
  .ask-again {
    align-items: flex-start;
    gap: 10px;
  }
  .fields {
    padding: 8px 0;
  }
  .field {
    padding: 10px 20px;
  }
  .line {
    display: flex;
    gap: 6px;
    align-items: center;
  }
  .custom-label {
    border: none !important;
    padding: 0 !important;
    font-size: 12px;
    font-weight: 600;
    color: var(--text-2);
    background: transparent !important;
    box-shadow: none !important;
    margin-bottom: 6px;
  }
  .meter {
    margin-top: 8px;
  }
  .gen {
    margin-top: 10px;
    padding: 16px;
  }
  .adders {
    display: flex;
    gap: 8px;
    margin-top: -6px;
  }
  .addwrap {
    position: relative;
  }
  .menu {
    position: absolute;
    top: calc(100% + 4px);
    left: 0;
    z-index: 10;
    padding: 6px;
    width: 220px;
    display: flex;
    flex-direction: column;
    box-shadow: var(--shadow-lg);
  }
  .menu button {
    border: none;
    background: transparent;
    text-align: left;
    padding: 7px 10px;
    border-radius: var(--radius);
    cursor: pointer;
  }
  .menu button:hover {
    background: var(--hover);
  }
  .bar {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
    position: sticky;
    bottom: 0;
    padding: 12px 0 4px;
    background: linear-gradient(transparent, var(--canvas) 35%);
  }
</style>
