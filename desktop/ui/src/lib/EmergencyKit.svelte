<script lang="ts">
  // A printable page with what someone needs to get back into the vault on a
  // new computer. Nothing secret is printed: the master password is written by
  // hand, if at all.
  import { onMount } from "svelte";
  import { api, errText, type EmergencyKitInfo } from "./api";
  import Logo from "./Logo.svelte";
  import Icon from "./Icon.svelte";

  let { onClose }: { onClose: () => void } = $props();
  let info = $state<EmergencyKitInfo | null>(null);
  let error = $state("");
  onMount(async () => {
    try {
      info = await api.emergencyKit();
    } catch (e) {
      error = errText(e);
    }
  });

  const today = new Date().toLocaleDateString(undefined, { year: "numeric", month: "long", day: "numeric" });
  const created = $derived(info ? new Date(info.created * 1000).toLocaleDateString(undefined, { year: "numeric", month: "long", day: "numeric" }) : "");
  const onedrive = $derived(!!info && /onedrive/i.test(info.folder));

  // Show the kit at the top of the page, above everything (and alone when printed).
  function portal(node: HTMLElement) {
    document.body.appendChild(node);
    return { destroy: () => node.remove() };
  }

  function print() {
    document.documentElement.classList.add("printing-kit");
    const done = () => {
      document.documentElement.classList.remove("printing-kit");
      window.removeEventListener("afterprint", done);
    };
    window.addEventListener("afterprint", done);
    window.print();
  }
</script>

<div class="overlay kit-overlay" use:portal role="presentation" onclick={(e) => e.target === e.currentTarget && onClose()}>
  <div class="kit-frame" role="dialog" aria-modal="true" aria-label="Emergency Kit">
    <div class="kit-bar">
      <div>
        <strong>Emergency Kit</strong>
        <span class="muted">Print it, or choose “Save as PDF” in the print window.</span>
      </div>
      <div class="kit-actions">
        <button class="btn" onclick={onClose}>Close</button>
        <button class="btn primary" onclick={print} disabled={!info}><Icon name="printer" size={16} /> Print or save as PDF</button>
      </div>
    </div>

    {#if error}
      <p class="error">{error}</p>
    {:else if info}
      <article class="kit-sheet">
        <header>
          <Logo size={40} />
          <div>
            <h1>Lockwell Emergency Kit</h1>
            <p>Made on {today}{info.computer ? ` on ${info.computer}` : ""}</p>
          </div>
        </header>

        <p class="lead">
          Keep this page with your important papers. With it, you or someone you trust can open your vault on a new computer.
          Lockwell has no account and no company that can reset your password: this page and your master password are the way back in.
        </p>

        <section class="box">
          <h2>Master password</h2>
          <div class="write"></div>
          <p class="note">Write it by hand only if this paper is kept somewhere safe. Anyone holding this page and your vault file could open the vault.</p>
        </section>

        <section class="grid">
          <div>
            <h3>Where your vault is</h3>
            <p class="mono">{info.folder}\vault.lockwell</p>
            <p class="note">{onedrive ? "In OneDrive: it's in your OneDrive account too, so a new computer can reach it after signing in to OneDrive." : info.custom_folder ? "In a folder you chose." : "On this computer only. If this computer is lost, so is the vault, unless you have a backup or move it to OneDrive (Settings → Vault location & sync)."}</p>
          </div>
          <div>
            <h3>Vault ID</h3>
            <p class="mono">{info.vault_id}</p>
            <p class="note">Created {created}. Shows you have the right vault file.</p>
          </div>
        </section>

        <section>
          <h3>To open your vault on a new computer</h3>
          <ol>
            <li>Install Lockwell from <span class="mono">github.com/MrBlizo/lockwell/releases</span>.</li>
            {#if onedrive || info.custom_folder}
              <li>Sign in to OneDrive (or connect the drive with the vault folder) and let it finish syncing.</li>
              <li>In Lockwell, choose <b>I already have a vault</b> and pick the folder above.</li>
            {:else}
              <li>Copy <span class="mono">vault.lockwell</span> (and its <span class="mono">attachments</span> folder) from a backup into a folder on the new computer.</li>
              <li>In Lockwell, choose <b>I already have a vault</b> and pick that folder.</li>
            {/if}
            <li>Unlock with your master password.</li>
          </ol>
          <p class="note">
            If you only have an encrypted backup file (Settings → Encrypted backup): create a new vault, then choose Restore from backup and enter the backup password.
          </p>
        </section>

        <footer>
          Lockwell · Windows Hello and browser connections are set up again on each computer; they can't open the vault without the master password.
        </footer>
      </article>
    {:else}
      <p class="muted">Preparing…</p>
    {/if}
  </div>
</div>

<style>
  .kit-overlay {
    align-items: flex-start;
    overflow: auto;
    padding: 28px 20px;
  }
  .kit-frame {
    width: min(820px, 100%);
    display: flex;
    flex-direction: column;
    gap: 14px;
  }
  .kit-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 12px 14px;
    border-radius: 12px;
    background: var(--surface);
    border: 1px solid var(--line);
  }
  .kit-bar > div:first-child {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .kit-actions {
    display: flex;
    gap: 8px;
  }
  .kit-sheet {
    background: #fff;
    color: #1a1d23;
    border-radius: 6px;
    padding: 44px 52px;
    box-shadow: 0 10px 40px rgba(0, 0, 0, 0.25);
    font-size: 13px;
    line-height: 1.5;
    display: flex;
    flex-direction: column;
    gap: 20px;
  }
  .kit-sheet header {
    display: flex;
    align-items: center;
    gap: 14px;
    padding-bottom: 16px;
    border-bottom: 2px solid #1a1d23;
  }
  .kit-sheet h1 {
    margin: 0;
    font-size: 24px;
    letter-spacing: -0.01em;
  }
  .kit-sheet header p {
    margin: 2px 0 0;
    color: #5b6270;
  }
  .kit-sheet h2 {
    margin: 0 0 10px;
    font-size: 15px;
  }
  .kit-sheet h3 {
    margin: 0 0 6px;
    font-size: 13px;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: #3a404c;
  }
  .lead {
    margin: 0;
    font-size: 14px;
  }
  .box {
    border: 1.5px solid #1a1d23;
    border-radius: 8px;
    padding: 16px 18px;
  }
  .write {
    height: 44px;
    border-bottom: 1.5px dashed #8a909c;
    margin-bottom: 10px;
  }
  .grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 24px;
  }
  .mono {
    font-family: ui-monospace, "Cascadia Mono", Consolas, monospace;
    font-size: 12px;
    word-break: break-all;
    margin: 0 0 4px;
  }
  .note {
    margin: 0;
    color: #5b6270;
    font-size: 12px;
  }
  ol {
    margin: 0 0 8px;
    padding-left: 20px;
  }
  li {
    margin: 3px 0;
  }
  footer {
    padding-top: 14px;
    border-top: 1px solid #d4d7dd;
    color: #5b6270;
    font-size: 11px;
  }
  @media print {
    @page {
      margin: 16mm 18mm;
    }
    :global(html.printing-kit body > *:not(.kit-overlay)) {
      display: none !important;
    }
    :global(html.printing-kit),
    :global(html.printing-kit body) {
      background: #fff !important;
      height: auto !important;
      overflow: visible !important;
    }
    .kit-overlay {
      position: static;
      display: block;
      padding: 0;
      background: none;
      animation: none;
    }
    .kit-bar {
      display: none;
    }
    .kit-frame {
      width: auto;
    }
    .kit-sheet {
      box-shadow: none;
      padding: 0;
      border-radius: 0;
    }
  }
</style>
