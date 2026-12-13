<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import { api, errText, formatDate, relativeDays, KIND_LABEL, type FieldView, type ItemView, type VaultMeta } from "./api";
  import { toast } from "./toast.svelte";
  import Icon from "./Icon.svelte";
  import ItemIcon from "./ItemIcon.svelte";
  import Secret from "./Secret.svelte";
  import TotpRing from "./TotpRing.svelte";
  import { open as openDialog, save as saveDialog } from "@tauri-apps/plugin-dialog";

  let { id, vaults, onEdit, onChanged, onRemoved, onSelect }: {
    id: string;
    vaults: VaultMeta[];
    onEdit: () => void;
    onChanged: () => void;
    onRemoved: () => void;
    onSelect: (id: string) => void;
  } = $props();

  let item = $state<ItemView | null>(null);
  let error = $state("");
  // The one concealed value currently shown (hidden again after 30 s).
  let revealed = $state<{ key: string; value: string } | null>(null);
  let hideTimer: ReturnType<typeof setTimeout> | undefined;
  let confirm = $state<"trash" | "forever" | null>(null);
  let moveMenu = $state(false);
  let showHistory = $state(false);
  let attBusy = $state(false);
  let deletingAtt = $state<string | null>(null);

  const size = (n: number) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(0)} KB` : `${(n / 1048576).toFixed(1)} MB`);
  async function attach() {
    const path = await openDialog({ multiple: false, directory: false, title: "Attach a file (it's stored encrypted)" });
    if (typeof path !== "string" || !item) return;
    attBusy = true;
    try {
      item.attachments = await api.attachmentAdd(item.id, path);
      toast("File attached", "ok");
      onChanged();
    } catch (e) {
      toast(errText(e), "error");
    } finally {
      attBusy = false;
    }
  }
  async function saveAttachment(a: { id: string; name: string }) {
    const dest = await saveDialog({ defaultPath: a.name, title: "Save the attachment (decrypted) as" });
    if (!dest || !item) return;
    try {
      await api.attachmentSave(item.id, a.id, dest);
      toast("Saved", "ok");
    } catch (e) {
      toast(errText(e), "error");
    }
  }
  async function removeAttachment(attId: string) {
    if (!item) return;
    try {
      item.attachments = await api.attachmentDelete(item.id, attId);
      deletingAtt = null;
      onChanged();
    } catch (e) {
      toast(errText(e), "error");
    }
  }

  let deletingKey = $state<string | null>(null);
  async function removePasskey(credentialId: string) {
    if (!item) return;
    try {
      await api.passkeyDelete(item.id, credentialId);
      item.passkeys = item.passkeys.filter((k) => k.credential_id !== credentialId);
      deletingKey = null;
      toast("Passkey removed from Lockwell. Remove it in the website's settings too.", "ok", 6000);
      onChanged();
    } catch (e) {
      toast(errText(e), "error");
    }
  }

  async function reload() {
    try {
      item = await api.getItem(id);
    } catch (e) {
      error = errText(e);
    }
  }
  onMount(reload);
  onDestroy(() => {
    clearTimeout(hideTimer);
    revealed = null;
  });

  const vault = $derived(vaults.find((v) => v.id === item?.vault_id));
  const visible = $derived(item ? item.fields.filter((f) => f.has_value) : []);
  const trashed = $derived(!!item?.trashed);
  const others = $derived(vaults.filter((v) => v.id !== item?.vault_id));

  async function reveal(key: string, get: () => Promise<string>) {
    clearTimeout(hideTimer);
    if (revealed?.key === key) {
      revealed = null;
      return;
    }
    try {
      revealed = { key, value: await get() };
      hideTimer = setTimeout(() => (revealed = null), 30_000);
    } catch (e) {
      toast(errText(e), "error");
    }
  }

  async function run(fn: () => Promise<unknown>, ok?: string) {
    try {
      await fn();
      if (ok) toast(ok, "ok");
      return true;
    } catch (e) {
      toast(errText(e), "error");
      return false;
    }
  }

  async function copy(f: FieldView) {
    try {
      const secs = await api.copyField(id, f.id);
      const secret = f.kind === "concealed" || f.kind === "totp";
      toast(`${f.kind === "totp" ? "Code" : f.label} copied${secret ? ` — clipboard clears in ${secs} s` : ""}`, "ok");
    } catch (e) {
      toast(errText(e), "error");
    }
  }

  async function copyOld(index: number) {
    try {
      const secs = await api.copyHistory(id, index);
      toast(`Earlier password copied — clipboard clears in ${secs} s`, "ok");
    } catch (e) {
      toast(errText(e), "error");
    }
  }

  async function toggleFavorite() {
    if (!item) return;
    const next = !item.favorite;
    if (await run(() => api.setFavorite(id, next))) {
      item.favorite = next;
      onChanged();
    }
  }

  async function moveTo(v: VaultMeta) {
    moveMenu = false;
    if (await run(() => api.moveItem(id, v.id), `Moved to ${v.name}`)) {
      await reload();
      onChanged();
    }
  }

  async function copyTo(v: VaultMeta) {
    moveMenu = false;
    try {
      const newId = await api.duplicateItem(id, v.id);
      toast(`Copied to ${v.name}`, "ok");
      onSelect(newId);
    } catch (e) {
      toast(errText(e), "error");
    }
  }

  async function doConfirm() {
    const what = confirm;
    confirm = null;
    if (what === "trash" && (await run(() => api.deleteItem(id), "Moved to the trash"))) onRemoved();
    if (what === "forever" && (await run(() => api.deleteForever(id), "Deleted for good"))) onRemoved();
  }

  async function restore() {
    if (await run(() => api.restoreItem(id), "Restored")) onRemoved();
  }

  function display(f: FieldView): string {
    const v = f.value ?? "";
    if (f.kind === "url") return v.replace(/^https?:\/\//, "").replace(/\/$/, "");
    return v;
  }
  function groupCard(v: string) {
    return v.replace(/\s+/g, "").replace(/(.{4})(?=.)/g, "$1 ");
  }
  function onPointer(e: PointerEvent) {
    if (moveMenu && !(e.target as HTMLElement).closest(".movewrap")) moveMenu = false;
  }
</script>

<svelte:window onpointerdown={onPointer} />

{#if error}
  <div class="pad"><div class="error">{error}</div></div>
{:else if item}
  <article class="pad">
    {#if trashed}
      <div class="banner">
        <Icon name="trash" size={18} />
        <span>Moved to the trash {relativeDays(item.trashed)}. Items are deleted for good after 30 days in the trash.</span>
        <button class="btn small" onclick={restore}><Icon name="restore" size={14} /> Restore</button>
        <button class="btn small danger" onclick={() => (confirm = "forever")}>Delete for good</button>
      </div>
    {/if}

    <header class="head">
      <ItemIcon kind={item.kind} title={item.title} host={item.icon_host} size={56} />
      <div class="titles">
        <h1 class="selectable">{item.title}</h1>
        <div class="meta">
          <span class="vault"><span class="dot" style:--c={vault?.color}></span>{vault?.name}</span>
          <span class="faint">·</span>
          <span class="muted">{KIND_LABEL[item.kind]}</span>
          {#if item.reprompt}
            <span class="faint">·</span>
            <span class="muted" title="Windows Hello or your master password before its secrets are shown, copied or filled">Asks again</span>
          {/if}
        </div>
      </div>
      {#if !trashed}
        <div class="actions">
          <button class="icon-btn star" class:on={item.favorite} title={item.favorite ? "Remove from favorites" : "Add to favorites"} onclick={toggleFavorite}>
            <Icon name={item.favorite ? "star-fill" : "star"} />
          </button>
          {#if others.length}
            <div class="movewrap">
              <button class="icon-btn" title="Move or copy to another vault" aria-haspopup="menu" aria-expanded={moveMenu} onclick={() => (moveMenu = !moveMenu)}>
                <Icon name="move" />
              </button>
              {#if moveMenu}
                <div class="menu" role="menu">
                  <div class="menu-label">Move to</div>
                  {#each others as v (v.id)}
                    <button role="menuitem" onclick={() => moveTo(v)}><span class="dot" style:--c={v.color}></span> {v.name}</button>
                  {/each}
                  <div class="menu-label">Copy to</div>
                  {#each vaults as v (v.id)}
                    <button role="menuitem" onclick={() => copyTo(v)}><Icon name="duplicate" size={15} /> {v.name}</button>
                  {/each}
                </div>
              {/if}
            </div>
          {/if}
          <button class="btn" onclick={onEdit}><Icon name="edit" size={16} /> Edit</button>
          <button class="icon-btn" title="Move to the trash" onclick={() => (confirm = "trash")}><Icon name="trash" /></button>
        </div>
      {/if}
    </header>

    {#if visible.length}
      <section class="card fields">
        {#each visible as f (f.id)}
          <div class="field">
            <div class="body">
              <div class="label">{f.kind === "totp" ? "One-time password" : f.label}</div>
              <div class="value">
                {#if f.kind === "totp"}
                  <TotpRing itemId={id} onCopy={() => copy(f)} />
                {:else if f.kind === "concealed"}
                  {#if revealed?.key === f.id}
                    <Secret value={f.key === "number" ? groupCard(revealed.value) : revealed.value} />
                  {:else}
                    <span class="dots">••••••••••••</span>
                  {/if}
                {:else if f.kind === "url"}
                  <span class="link selectable">{display(f)}</span>
                {:else}
                  <span class="selectable">{display(f)}</span>
                {/if}
              </div>
            </div>
            <div class="tools">
              {#if f.kind === "concealed"}
                <button class="icon-btn" title={revealed?.key === f.id ? "Hide" : "Reveal"} onclick={() => reveal(f.id, () => api.revealField(id, f.id))}>
                  <Icon name={revealed?.key === f.id ? "eye-off" : "eye"} />
                </button>
              {/if}
              {#if f.kind === "url" && f.value}
                <button class="icon-btn" title="Open website" onclick={() => run(() => api.openUrl(f.value!))}><Icon name="external" /></button>
              {/if}
              <button class="icon-btn" title="Copy" onclick={() => copy(f)}><Icon name="copy" /></button>
            </div>
          </div>
        {/each}
      </section>
    {/if}

    {#if item.passkeys.length}
      <section class="card block atts">
        <div class="atts-head">
          <Icon name="key" size={16} />
          <span>Passkeys</span>
        </div>
        {#each item.passkeys as k (k.credential_id)}
          <div class="arow">
            <span class="pk-badge"><Icon name="key" size={16} /></span>
            <div class="aname">
              <div class="t">{k.user_name || "Passkey"}</div>
              <div class="faint small">{k.rp_id} · created {formatDate(k.created)}</div>
            </div>
            {#if deletingKey === k.credential_id}
              <button class="btn small" onclick={() => (deletingKey = null)}>Keep</button>
              <button class="btn small danger" onclick={() => removePasskey(k.credential_id)}>Remove passkey</button>
            {:else}
              <button class="icon-btn" title="Remove" onclick={() => (deletingKey = k.credential_id)}><Icon name="trash" /></button>
            {/if}
          </div>
        {/each}
        <p class="faint small none">Sign in to {item.passkeys[0].rp_id} with the Lockwell browser extension: choose the passkey when the website asks for one.</p>
      </section>
    {/if}

    {#if item.attachments.length || !item.trashed}
      <section class="card block atts">
        <div class="atts-head">
          <Icon name="paperclip" size={16} />
          <span>Attachments</span>
          {#if !item.trashed}
            <button class="btn small" onclick={attach} disabled={attBusy}><Icon name="plus" size={14} /> {attBusy ? "Encrypting…" : "Add file"}</button>
          {/if}
        </div>
        {#each item.attachments as a (a.id)}
          <div class="arow">
            <Icon name="file" size={18} />
            <div class="aname">
              <div class="t">{a.name}</div>
              <div class="faint small">{size(a.size)} · added {formatDate(a.added)}</div>
            </div>
            {#if deletingAtt === a.id}
              <button class="btn small" onclick={() => (deletingAtt = null)}>Keep</button>
              <button class="btn small danger" onclick={() => removeAttachment(a.id)}>Delete file</button>
            {:else}
              <button class="icon-btn" title="Save a copy…" onclick={() => saveAttachment(a)}><Icon name="download" /></button>
              <button class="icon-btn" title="Delete" onclick={() => (deletingAtt = a.id)}><Icon name="trash" /></button>
            {/if}
          </div>
        {:else}
          <p class="faint small none">Files you attach (recovery codes, scans of documents) are encrypted with your vault, up to 25 MB each.</p>
        {/each}
      </section>
    {/if}

    {#if item.history.length}
      <section class="card block">
        <button class="history-toggle" onclick={() => (showHistory = !showHistory)} aria-expanded={showHistory}>
          <Icon name="history" size={16} />
          <span>Password history</span>
          <span class="faint">{item.history.length} earlier {item.history.length === 1 ? "password" : "passwords"}</span>
          <span class="chev" class:open={showHistory}><Icon name="chevron" size={14} /></span>
        </button>
        {#if showHistory}
          <div class="history">
            {#each item.history as h (h.index)}
              <div class="hrow">
                <div class="hval">
                  {#if revealed?.key === `h${h.index}`}
                    <Secret value={revealed.value} />
                  {:else}
                    <span class="dots">••••••••••</span>
                  {/if}
                  <div class="faint small">Replaced {formatDate(h.replaced)}</div>
                </div>
                <button class="icon-btn" title={revealed?.key === `h${h.index}` ? "Hide" : "Reveal"} onclick={() => reveal(`h${h.index}`, () => api.revealHistory(id, h.index))}>
                  <Icon name={revealed?.key === `h${h.index}` ? "eye-off" : "eye"} />
                </button>
                <button class="icon-btn" title="Copy" onclick={() => copyOld(h.index)}><Icon name="copy" /></button>
              </div>
            {/each}
          </div>
        {/if}
      </section>
    {/if}

    {#if item.notes}
      <section class="card block">
        <div class="label">Notes</div>
        <p class="notes selectable">{item.notes}</p>
      </section>
    {/if}

    {#if item.tags.length}
      <section class="tags">
        {#each item.tags as t}<span class="chip"><Icon name="tag" size={12} /> {t}</span>{/each}
      </section>
    {/if}

    <footer class="faint">
      <span>Created {formatDate(item.created)}</span>
      <span>Modified {formatDate(item.updated)}</span>
      {#if item.kind === "login" || item.kind === "api_credential"}<span>Password changed {formatDate(item.password_changed)}</span>{/if}
    </footer>
  </article>
{/if}

{#if confirm && item}
  <div class="overlay" role="presentation" onclick={(e) => e.target === e.currentTarget && (confirm = null)}>
    <div class="dialog glass" role="dialog" aria-modal="true">
      {#if confirm === "trash"}
        <h2>Move “{item.title}” to the trash?</h2>
        <p class="muted">You can restore it from the Trash for 30 days.</p>
      {:else}
        <h2>Delete “{item.title}” for good?</h2>
        <p class="muted">This can't be undone. It stays in older backups until they are replaced.</p>
      {/if}
      <div class="row-end">
        <button class="btn" onclick={() => (confirm = null)}>Cancel</button>
        <button class="btn danger solid" onclick={doConfirm}>{confirm === "trash" ? "Move to trash" : "Delete for good"}</button>
      </div>
    </div>
  </div>
{/if}

<style>
  .pad {
    padding: 28px 32px;
    display: flex;
    flex-direction: column;
    gap: 18px;
    max-width: 820px;
    animation: rise 0.22s ease-out;
  }
  .banner {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 10px 12px;
    border-radius: var(--radius);
    background: var(--amber-100);
    border: 1px solid color-mix(in srgb, var(--amber) 40%, transparent);
    font-size: 13px;
  }
  .banner span {
    flex: 1;
  }
  .head {
    display: flex;
    align-items: center;
    gap: 18px;
  }
  .titles {
    flex: 1;
    min-width: 0;
  }
  .titles h1 {
    font-size: 24px;
    word-break: break-word;
  }
  .meta {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-top: 4px;
    font-size: 13px;
  }
  .vault {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    font-weight: 600;
  }
  .dot {
    width: 10px;
    height: 10px;
    border-radius: 50%;
    background: var(--c);
  }
  .actions {
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .star.on {
    color: var(--amber);
  }
  .movewrap {
    position: relative;
  }
  .menu {
    position: absolute;
    right: 0;
    top: calc(100% + 6px);
    z-index: 30;
    min-width: 200px;
    padding: 6px;
    display: flex;
    flex-direction: column;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    box-shadow: var(--shadow-lg);
    animation: pop 0.14s ease-out;
  }
  .menu-label {
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--text-3);
    padding: 8px 8px 4px;
  }
  .menu button {
    display: flex;
    align-items: center;
    gap: 9px;
    padding: 7px 8px;
    border: none;
    border-radius: var(--radius-sm);
    background: transparent;
    cursor: pointer;
    text-align: left;
  }
  .menu button:hover {
    background: var(--hover);
  }
  .card {
    border-radius: var(--radius-lg);
    background: var(--surface);
  }
  .fields {
    display: flex;
    flex-direction: column;
  }
  .field {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 11px 16px;
  }
  .field + .field {
    border-top: 1px solid var(--glass-line);
  }
  .body {
    flex: 1;
    min-width: 0;
  }
  .body .label {
    margin-bottom: 3px;
  }
  .value {
    font-size: 15px;
    word-break: break-word;
  }
  .dots {
    letter-spacing: 0.1em;
    color: var(--text-2);
  }
  .link {
    color: var(--accent-text);
  }
  .tools {
    display: flex;
    gap: 2px;
    opacity: 0.75;
    transition: opacity 0.12s;
  }
  .field:hover .tools,
  .hrow:hover .icon-btn {
    opacity: 1;
  }
  .block {
    padding: 12px 16px;
  }
  .notes {
    margin: 0;
    white-space: pre-wrap;
  }
  .atts-head {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 12px 16px;
    font-weight: 600;
  }
  .atts-head span {
    flex: 1;
  }
  .arow {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 10px 16px;
    border-top: 1px solid var(--border);
  }
  .arow :global(svg) {
    color: var(--text-2);
  }
  .aname {
    flex: 1;
    min-width: 0;
  }
  .aname .t {
    font-weight: 600;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .none {
    margin: 0;
    padding: 0 16px 12px;
  }
  .history-toggle {
    width: 100%;
    display: flex;
    align-items: center;
    gap: 10px;
    border: none;
    background: transparent;
    cursor: pointer;
    padding: 0;
    font-weight: 600;
  }
  .history-toggle .faint {
    font-weight: 400;
    font-size: 12.5px;
  }
  .chev {
    margin-left: auto;
    transition: transform 0.15s;
    display: grid;
  }
  .chev.open {
    transform: rotate(90deg);
  }
  .history {
    margin-top: 10px;
    display: flex;
    flex-direction: column;
  }
  .hrow {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 8px 0;
    border-top: 1px solid var(--glass-line);
  }
  .hval {
    flex: 1;
    min-width: 0;
  }
  .small {
    font-size: 12px;
  }
  .tags {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }
  footer {
    display: flex;
    flex-wrap: wrap;
    gap: 6px 18px;
    font-size: 12px;
    padding: 0 4px;
  }
  .row-end {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
  }
  .dialog p {
    margin: -6px 0 0;
  }
  .pk-badge {
    width: 28px;
    height: 28px;
    border-radius: 7px;
    display: grid;
    place-items: center;
    flex: none;
    color: #fff;
    background: #6941c6;
  }
  .pk-badge :global(svg) {
    color: #fff !important;
  }
</style>
