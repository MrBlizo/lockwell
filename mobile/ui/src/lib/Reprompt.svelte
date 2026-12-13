<script lang="ts">
  // "Confirm it's you" for an item that asks again: the fingerprint when it's
  // set up (asked straight away), or the master password.
  import Icon from "./Icon.svelte";
  import { message } from "./api";
  import { confirmItem, finish, pending } from "./reprompt.svelte";

  let { fingerprint = false }: { fingerprint?: boolean } = $props();
  const req = $derived(pending.current);
  let password = $state("");
  let error = $state("");
  let busy = $state(false);

  async function confirm(withPassword: boolean) {
    const r = req;
    if (!r || busy) return;
    busy = true;
    error = "";
    try {
      await confirmItem(r.itemId, withPassword ? password : null);
      password = "";
      finish(true);
    } catch (e) {
      const m = message(e);
      if (m !== "Cancelled.") error = m;
    } finally {
      busy = false;
    }
  }

  let started = "";
  $effect(() => {
    if (req && req.itemId !== started) {
      started = req.itemId;
      error = "";
      if (fingerprint) confirm(false);
    }
    if (!req) started = "";
  });
</script>

{#if req}
  <div class="overlay">
    <form
      class="sheet"
      onsubmit={(e) => {
        e.preventDefault();
        confirm(true);
      }}
    >
      <div class="grip"></div>
      <h2>Confirm it's you</h2>
      <p class="note">This item asks again before its secrets are shown or copied.</p>
      {#if fingerprint}
        <button type="button" class="btn wide" disabled={busy} onclick={() => confirm(false)}><Icon name="fingerprint" /> Use fingerprint</button>
      {/if}
      <div class="input">
        <input type="password" bind:value={password} placeholder="Master password" autocomplete="off" disabled={busy} />
      </div>
      {#if error}<p class="error">{error}</p>{/if}
      <div class="actions">
        <button
          type="button"
          class="btn"
          onclick={() => {
            password = "";
            finish(false);
          }}>Cancel</button
        >
        <button class="btn primary" disabled={!password || busy}>
          {#if busy}<span class="spin"></span>{:else}Confirm{/if}
        </button>
      </div>
    </form>
  </div>
{/if}
