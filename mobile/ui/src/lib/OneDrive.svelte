<script lang="ts">
  import Icon from "./Icon.svelte";
  import { api, message, type DriveFile, type Status } from "./api";
  import { show } from "./toast.svelte";

  let { status, onback, onlinked }: { status: Status; onback: () => void; onlinked: (needsUnlock: boolean) => void } = $props();

  let files = $state<DriveFile[] | null>(null);
  let error = $state("");
  let busy = $state(false);
  let replaceAsk = $state<{ file: DriveFile; items: number } | null>(null);

  async function load() {
    error = "";
    files = null;
    try {
      files = await api.oneDriveFiles();
    } catch (e) {
      error = message(e);
      files = [];
    }
  }
  load();

  async function choose(file: DriveFile, replace = false) {
    busy = true;
    try {
      const r = await api.oneDriveLink(file, replace);
      if (r.result === "different_vault") {
        replaceAsk = { file, items: r.items_here };
      } else {
        show(r.result === "unlock" ? "Downloaded. Unlock it with its master password." : "Linked to OneDrive");
        onlinked(r.result === "unlock");
      }
    } catch (e) {
      show(message(e), true);
    } finally {
      busy = false;
    }
  }

  async function create() {
    busy = true;
    try {
      await api.oneDriveCreate();
      show("Your vault is now in OneDrive, in the Lockwell folder.");
      onlinked(false);
    } catch (e) {
      show(message(e), true);
    } finally {
      busy = false;
    }
  }

  const size = (n: number) => (n > 1048576 ? `${(n / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`);
</script>

<div class="screen">
  <div class="bar">
    <button class="icon-btn" onclick={onback} aria-label="Back"><Icon name="back" size={22} /></button>
    <h1>Choose your vault</h1>
    <button class="icon-btn" onclick={load} aria-label="Refresh"><Icon name="refresh" /></button>
  </div>
  <div class="scroll">
    <p class="note">Lockwell vault files in your OneDrive. Choose the one Lockwell uses on your computer.</p>
    {#if files === null}
      <div class="empty"><span class="spin"></span></div>
    {:else}
      {#if error}<p class="error">{error}</p>{/if}
      {#if files.length}
        <div class="card">
          {#each files as f (f.item_id)}
            <button class="row" disabled={busy} onclick={() => choose(f)}>
              <Icon name="vault" size={24} />
              <div class="grow">
                <div>{f.name}</div>
                <div class="sub">{f.folder || "/"} · {size(f.size)} · {new Date(f.modified).toLocaleString()}</div>
              </div>
              <Icon name="chevron-right" />
            </button>
          {/each}
        </div>
      {:else if !error}
        <div class="empty"><p>No Lockwell vault in this OneDrive yet.</p></div>
      {/if}
      {#if status.has_vault && status.unlocked}
        <div class="section-title">Or</div>
        <button class="btn wide" disabled={busy} onclick={create}><Icon name="upload" /> Put this phone's vault in OneDrive</button>
        <p class="note">Saves it as Lockwell/vault.lockwell. On your computer, choose that file in Settings → Vault location.</p>
      {/if}
    {/if}
  </div>
</div>

{#if replaceAsk}
  <div class="overlay" role="presentation" onclick={(e) => e.target === e.currentTarget && (replaceAsk = null)}>
    <div class="sheet">
      <div class="grip"></div>
      <h2>Replace this phone's vault?</h2>
      <p class="note">
        This phone has a different vault with {replaceAsk.items} item{replaceAsk.items === 1 ? "" : "s"}. Using {replaceAsk.file.name} replaces
        it on this phone. (Its last 3 versions stay in Lockwell's backups folder.)
      </p>
      <div class="actions">
        <button class="btn" onclick={() => (replaceAsk = null)}>Cancel</button>
        <button
          class="btn danger"
          onclick={() => {
            const f = replaceAsk!.file;
            replaceAsk = null;
            choose(f, true);
          }}>Replace</button
        >
      </div>
    </div>
  </div>
{/if}
