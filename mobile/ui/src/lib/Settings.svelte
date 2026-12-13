<script lang="ts">
  import Icon from "./Icon.svelte";
  import { ago, api, message, type Status } from "./api";
  import { show } from "./toast.svelte";
  import { checkUpdates, installUpdate, updates } from "./updates.svelte";

  let {
    status,
    syncing,
    onback,
    onchanged,
    onchoosefile,
    onsync,
  }: { status: Status; syncing: boolean; onback: () => void; onchanged: () => void; onchoosefile: () => void; onsync: () => void } = $props();

  let busy = $state(false);
  let signOutAsk = $state(false);

  async function fingerprint() {
    busy = true;
    try {
      if (status.biometric_enabled) {
        await api.fingerprintDisable();
        show("Fingerprint unlock is off");
      } else {
        await api.fingerprintEnable();
        show("Fingerprint unlock is on");
      }
      onchanged();
    } catch (e) {
      const m = message(e);
      if (m !== "Cancelled.") show(m, true);
    } finally {
      busy = false;
    }
  }

  async function autoLock(e: Event) {
    await api.setAutoLock(Number((e.target as HTMLSelectElement).value));
    onchanged();
  }

  async function chrome() {
    try {
      await api.openChromeAutofillSettings();
      setTimeout(onchanged, 2000);
    } catch (e) {
      show(message(e), true);
    }
  }

  async function signIn() {
    try {
      await api.oneDriveSignIn();
    } catch (e) {
      show(message(e), true);
    }
  }

  async function signOut() {
    signOutAsk = false;
    await api.oneDriveSignOut();
    show("Signed out of OneDrive. The vault stays on this phone.");
    onchanged();
  }
</script>

<div class="screen">
  <div class="bar">
    <button class="icon-btn" onclick={onback} aria-label="Back"><Icon name="back" size={22} /></button>
    <h1>Settings</h1>
  </div>
  <div class="scroll">
    <div class="section-title">Unlocking</div>
    <div class="card">
      <button class="row" disabled={busy || !status.biometric.available} onclick={fingerprint}>
        <Icon name="fingerprint" size={22} />
        <div class="grow">
          <div>Fingerprint unlock</div>
          {#if !status.biometric.available}<div class="sub">{status.biometric.reason ?? "Not available"}</div>{/if}
        </div>
        <span class="switch" class:on={status.biometric_enabled}></span>
      </button>
      <label class="row">
        <Icon name="clock" size={22} />
        <div class="grow">Lock when in the background for</div>
        <select class="select" value={String(status.auto_lock_minutes)} onchange={autoLock}>
          <option value="0">right away</option>
          <option value="1">1 minute</option>
          <option value="5">5 minutes</option>
          <option value="15">15 minutes</option>
          <option value="60">1 hour</option>
        </select>
      </label>
    </div>

    <div class="section-title">Autofill</div>
    <div class="card">
      <button class="row" onclick={() => api.openAutofillSettings().then(() => setTimeout(onchanged, 1500))}>
        <Icon name="keyboard" size={22} />
        <div class="grow">
          <div>Fill passwords in apps and browsers</div>
          <div class="sub">
            {#if !status.autofill.supported}Not supported on this phone{:else if status.autofill.enabled}On{:else}Off: tap to choose Lockwell{/if}
          </div>
        </div>
        <Icon name="chevron-right" />
      </button>
      {#if status.autofill.passkeys_supported}
        <button class="row" onclick={() => api.openPasskeySettings().catch((e) => show(message(e), true))}>
          <Icon name="key" size={22} />
          <div class="grow">
            <div>Passkeys and app sign-ins</div>
            <div class="sub">
              {#if status.autofill.passkeys}On{:else}Off: tap, then turn on Lockwell{/if}
            </div>
          </div>
          <Icon name="chevron-right" />
        </button>
      {/if}
      {#if status.autofill.chrome != null}
        <button class="row" onclick={chrome}>
          <Icon name="browser" size={22} />
          <div class="grow">
            <div>Fill in Chrome</div>
            <div class="sub">
              {#if status.autofill.chrome}On{:else}Off: tap, then choose “Autofill using another service”{/if}
            </div>
          </div>
          <Icon name="chevron-right" />
        </button>
      {/if}
    </div>
    <p class="note">
      Your logins appear above the login form. When Lockwell is locked, tap “Fill with Lockwell” and unlock. Lockwell also offers to save
      logins you type.
    </p>

    <div class="section-title">OneDrive</div>
    <div class="card">
      {#if status.onedrive}
        <div class="row">
          <Icon name="cloud" size={22} />
          <div class="grow">
            <div>{status.onedrive.folder}/{status.onedrive.name}</div>
            <div class="sub">
              {status.onedrive.account} · synced {ago(status.onedrive.last_sync)}{#if status.onedrive.pending_upload} · changes waiting{/if}
            </div>
          </div>
        </div>
        {#if status.onedrive.signed_in}
          <button class="row" disabled={syncing} onclick={onsync}>
            <Icon name="refresh" size={22} /><span class="grow">{syncing ? "Syncing…" : "Sync now"}</span>
          </button>
          <button class="row" onclick={onchoosefile}><Icon name="folder" size={22} /><span class="grow">Choose another file</span></button>
        {:else}
          <button class="row" onclick={signIn}><Icon name="login" size={22} /><span class="grow">Sign in again to sync</span></button>
        {/if}
        <button class="row" onclick={() => (signOutAsk = true)}><Icon name="x" size={22} /><span class="grow">Stop syncing and sign out</span></button>
      {:else if status.onedrive_signed_in}
        <button class="row" onclick={onchoosefile}><Icon name="folder" size={22} /><span class="grow">Choose the vault file</span></button>
      {:else}
        <button class="row" onclick={signIn}>
          <Icon name="cloud" size={22} />
          <div class="grow">
            <div>Sync with OneDrive</div>
            <div class="sub">Use the same vault as on your computer</div>
          </div>
          <Icon name="chevron-right" />
        </button>
      {/if}
    </div>
    <p class="note">OneDrive only ever gets the encrypted vault file. Lockwell asks for access to your files so it can read and write that one file.</p>

    <div class="section-title">About</div>
    <div class="card">
      <div class="row"><Icon name="shield" size={22} /><div class="grow">Lockwell {status.version}</div></div>
      {#if updates.available}
        <button class="row" disabled={updates.installing} onclick={installUpdate}>
          <Icon name="download" size={22} />
          <div class="grow">
            <div>Update to {updates.available.version}</div>
            <div class="sub">{updates.installing ? "Downloading…" : `${Math.max(1, Math.round(updates.available.size / 1048576))} MB from GitHub; Android asks you to confirm`}</div>
          </div>
        </button>
      {:else}
        <button class="row" disabled={updates.checking} onclick={() => checkUpdates(true)}>
          <Icon name="refresh" size={22} /><span class="grow">{updates.checking ? "Checking…" : "Check for updates"}</span>
        </button>
      {/if}
      <button class="row" onclick={async () => { await api.setAutoUpdate(!status.auto_update); onchanged(); }}>
        <Icon name="clock" size={22} />
        <div class="grow">
          <div>Check for updates automatically</div>
          <div class="sub">Once a day, on GitHub</div>
        </div>
        <span class="switch" class:on={status.auto_update}></span>
      </button>
      <button class="row" onclick={() => api.openWebsite("https://github.com/MrBlizo/lockwell")}>
        <Icon name="external" size={22} /><span class="grow">Source code and security design</span>
      </button>
    </div>
  </div>
</div>

{#if signOutAsk}
  <div class="overlay" role="presentation" onclick={(e) => e.target === e.currentTarget && (signOutAsk = false)}>
    <div class="sheet">
      <div class="grip"></div>
      <h2>Stop syncing with OneDrive?</h2>
      <p class="note">The vault stays on this phone, and the file stays in OneDrive. Changes made here won't reach your computer until you link it again.</p>
      <div class="actions">
        <button class="btn" onclick={() => (signOutAsk = false)}>Cancel</button>
        <button class="btn danger" onclick={signOut}>Sign out</button>
      </div>
    </div>
  </div>
{/if}

<style>
  .select {
    border: 0;
    background: var(--surface-2);
    border-radius: 10px;
    padding: 8px 10px;
    max-width: 130px;
  }
  button.row:disabled {
    opacity: 0.6;
  }
</style>
