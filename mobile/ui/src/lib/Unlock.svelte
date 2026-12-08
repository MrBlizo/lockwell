<script lang="ts">
  import { onMount } from "svelte";
  import Icon from "./Icon.svelte";
  import { api, message, type Status } from "./api";

  let { status, onunlocked }: { status: Status; onunlocked: () => void } = $props();

  let password = $state("");
  let show = $state(false);
  let busy = $state(false);
  let error = $state("");

  const fingerprint = $derived(status.biometric_enabled && status.biometric.available);

  async function withFingerprint() {
    error = "";
    try {
      await api.unlockFingerprint();
      onunlocked();
    } catch (e) {
      const m = message(e);
      if (m !== "Cancelled.") error = m;
    }
  }

  async function submit(e: Event) {
    e.preventDefault();
    if (!password || busy) return;
    busy = true;
    error = "";
    try {
      await api.unlock(password);
      password = "";
      onunlocked();
    } catch (err) {
      error = message(err);
    } finally {
      busy = false;
    }
  }

  onMount(() => {
    if (fingerprint) withFingerprint();
  });
</script>

<div class="screen">
  <div class="scroll unlock">
    <img src="/logo.png" alt="" width="72" height="72" />
    <h1>Unlock Lockwell</h1>
    {#if status.onedrive}<p class="note center"><Icon name="cloud" size={15} /> {status.onedrive.folder}/{status.onedrive.name}</p>{/if}
    <form onsubmit={submit}>
      <div class="input">
        <input
          type={show ? "text" : "password"}
          bind:value={password}
          placeholder="Master password"
          autocomplete="off"
          autocapitalize="off"
          spellcheck="false"
        />
        <button type="button" class="icon-btn" onclick={() => (show = !show)} aria-label={show ? "Hide" : "Show"}>
          <Icon name={show ? "eye-off" : "eye"} />
        </button>
      </div>
      {#if error}<p class="error">{error}</p>{/if}
      <button class="btn primary wide" disabled={!password || busy}>
        {#if busy}<span class="spin"></span> Unlocking…{:else}Unlock{/if}
      </button>
    </form>
    {#if fingerprint}
      <button class="btn wide" onclick={withFingerprint}><Icon name="fingerprint" /> Use fingerprint</button>
    {/if}
  </div>
</div>

<style>
  .unlock {
    display: flex;
    flex-direction: column;
    gap: 12px;
    padding-top: 64px;
  }
  img {
    align-self: center;
    border-radius: 18px;
  }
  h1 {
    text-align: center;
    margin: 4px 0 0;
    font-size: 24px;
  }
  .center {
    text-align: center;
    display: flex;
    gap: 6px;
    align-items: center;
    justify-content: center;
  }
  form {
    display: flex;
    flex-direction: column;
    gap: 12px;
    margin-top: 12px;
  }
</style>
