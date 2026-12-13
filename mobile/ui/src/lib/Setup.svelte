<script lang="ts">
  // First-run setup: shown once, after the vault is created or linked, or on the
  // first unlock after installing when Lockwell isn't the autofill service yet.
  // Every step can be skipped; all of it is also in Settings.
  import { onDestroy, onMount } from "svelte";
  import Icon from "./Icon.svelte";
  import { api, message, type Status } from "./api";
  import { show } from "./toast.svelte";

  let { status, onchanged, ondone }: { status: Status; onchanged: () => Promise<void>; ondone: () => void } = $props();

  let busy = $state(false);
  // The step being shown: the first one still to do.
  const autofillDone = $derived(!status.autofill.supported || status.autofill.enabled);
  const chromeDone = $derived(status.autofill.chrome == null || status.autofill.chrome || !status.autofill.enabled);
  const fingerprintDone = $derived(!status.biometric.available || status.biometric_enabled);
  const passkeysDone = $derived(!status.autofill.passkeys_supported || !!status.autofill.passkeys);
  let skipped = $state<string[]>([]);
  const step = $derived(
    !autofillDone && !skipped.includes("autofill")
      ? "autofill"
      : !chromeDone && !skipped.includes("chrome")
        ? "chrome"
        : !passkeysDone && !skipped.includes("passkeys")
          ? "passkeys"
          : !fingerprintDone && !skipped.includes("fingerprint")
            ? "fingerprint"
            : "done",
  );

  // Coming back from Android's or Chrome's settings: see what changed.
  async function visible() {
    if (!document.hidden) await onchanged();
  }
  onMount(() => document.addEventListener("visibilitychange", visible));
  onDestroy(() => document.removeEventListener("visibilitychange", visible));

  async function autofill() {
    try {
      await api.openAutofillSettings();
      setTimeout(onchanged, 1500);
    } catch (e) {
      show(message(e), true);
    }
  }

  async function chrome() {
    try {
      await api.openChromeAutofillSettings();
    } catch (e) {
      show(message(e), true);
    }
  }

  async function passkeys() {
    try {
      await api.openPasskeySettings();
    } catch (e) {
      show(message(e), true);
    }
  }

  async function fingerprint() {
    busy = true;
    try {
      await api.fingerprintEnable();
      await onchanged();
    } catch (e) {
      const m = message(e);
      if (m !== "Cancelled.") show(m, true);
    } finally {
      busy = false;
    }
  }
</script>

<div class="screen">
  <div class="scroll setup">
    {#if step === "autofill"}
      <div class="big"><Icon name="keyboard" size={34} /></div>
      <h1>Fill passwords everywhere</h1>
      <p class="note">
        Let Lockwell suggest and fill your logins in apps and browsers, and save the ones you type. Android uses one autofill service at a
        time, so Lockwell takes over from Google or any other app.
      </p>
      <button class="btn primary wide" onclick={autofill}><Icon name="check" /> Use Lockwell for autofill</button>
      <p class="note center">Android asks you to confirm: tap OK.</p>
      <button class="link" onclick={() => skipped.push("autofill")}>Not now</button>
    {:else if step === "chrome"}
      <div class="big"><Icon name="browser" size={34} /></div>
      <h1>One more step for Chrome</h1>
      <p class="note">
        Chrome fills websites with Google Password Manager unless you tell it to use Lockwell. In the page that opens, choose
        <b>Autofill using another service</b>, then come back.
      </p>
      <button class="btn primary wide" onclick={chrome}><Icon name="external" /> Open Chrome's setting</button>
      <button class="link" onclick={() => skipped.push("chrome")}>Skip</button>
    {:else if step === "passkeys"}
      <div class="big"><Icon name="key" size={34} /></div>
      <h1>Passkeys and app sign-ins</h1>
      <p class="note">
        Apps and websites that sign in with passkeys ask Android's password list. In the page that opens, turn on <b>Lockwell</b>, then
        come back. Your passkeys from your computer work here too.
      </p>
      <button class="btn primary wide" onclick={passkeys}><Icon name="external" /> Open Android's setting</button>
      <button class="link" onclick={() => skipped.push("passkeys")}>Not now</button>
    {:else if step === "fingerprint"}
      <div class="big"><Icon name="fingerprint" size={34} /></div>
      <h1>Unlock with your fingerprint</h1>
      <p class="note">Open Lockwell and fill logins with a touch instead of typing your master password every time.</p>
      <button class="btn primary wide" disabled={busy} onclick={fingerprint}>
        {#if busy}<span class="spin"></span>{:else}<Icon name="fingerprint" />{/if} Turn on fingerprint unlock
      </button>
      <button class="link" onclick={() => skipped.push("fingerprint")}>Not now</button>
    {:else}
      <img src="/logo.png" alt="" width="72" height="72" />
      <h1>You're all set</h1>
      <p class="note">
        {#if status.autofill.enabled}Your logins now appear above login forms. {/if}Add logins with the + button, or sign in somewhere and
        let Lockwell save it. Everything here can be changed in Settings.
      </p>
      <button class="btn primary wide" onclick={ondone}>Start using Lockwell</button>
    {/if}
  </div>
</div>

<style>
  .setup {
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 14px;
    text-align: center;
    min-height: 100%;
    padding: 32px 24px;
  }
  .setup .note {
    text-align: center;
  }
  .big {
    width: 76px;
    height: 76px;
    display: grid;
    place-items: center;
    border-radius: 22px;
    background: var(--accent-soft);
    color: var(--accent);
  }
  h1 {
    margin: 4px 0 0;
  }
</style>
