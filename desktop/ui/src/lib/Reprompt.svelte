<script lang="ts">
  // "Confirm it's you" for an item that asks again: Windows Hello when it's set
  // up (started straight away), or the master password.
  import { onMount } from "svelte";
  import { pending, finish, confirmItem } from "./reprompt.svelte";
  import { errText } from "./api";

  let { quickUnlock = false }: { quickUnlock?: boolean } = $props();
  const req = $derived(pending.current);
  let password = $state("");
  let error = $state("");
  let busy = $state(false);
  let input: HTMLInputElement | undefined = $state();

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
      error = errText(e);
      input?.focus();
    } finally {
      busy = false;
    }
  }
  function cancel() {
    password = "";
    error = "";
    finish(false);
  }

  let started = "";
  $effect(() => {
    // A new request: offer Windows Hello at once, like the lock screen does.
    if (req && req.itemId !== started) {
      started = req.itemId;
      error = "";
      if (quickUnlock) confirm(false);
      else queueMicrotask(() => input?.focus());
    }
    if (!req) started = "";
  });
  onMount(() => () => finish(false));
</script>

{#if req}
  <div class="overlay" role="presentation" onclick={(e) => e.target === e.currentTarget && !busy && cancel()}>
    <form class="dialog glass" aria-label="Confirm it's you" onsubmit={(e) => { e.preventDefault(); confirm(true); }}>
      <h2>Confirm it's you</h2>
      <p class="muted">
        {req.title ? `“${req.title}”` : "This item"} asks again before its secrets are {req.fromBrowser ? "filled into your browser" : "shown or copied"}.
      </p>
      {#if quickUnlock}
        <button type="button" class="btn" onclick={() => confirm(false)} disabled={busy}>Use Windows Hello</button>
      {/if}
      <div>
        <label class="label" for="rp-pw">Master password</label>
        <input id="rp-pw" type="password" bind:this={input} bind:value={password} autocomplete="off" disabled={busy} />
      </div>
      {#if error}<div class="error">{error}</div>{/if}
      <div class="end">
        <button type="button" class="btn" onclick={cancel} disabled={busy}>Cancel</button>
        <button class="btn primary" disabled={busy || !password}>{busy ? "Checking…" : "Confirm"}</button>
      </div>
    </form>
  </div>
{/if}
