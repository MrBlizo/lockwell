<script lang="ts">
  import Icon from "./Icon.svelte";
  import { api, message, type GenerateRequest } from "./api";
  import { show } from "./toast.svelte";

  let { onuse, onclose }: { onuse?: (value: string) => void; onclose: () => void } = $props();

  let kind = $state<"password" | "passphrase" | "pin">("password");
  let length = $state(20);
  let symbols = $state(true);
  let digits = $state(true);
  let lookalikes = $state(false);
  let words = $state(5);
  let pin = $state(6);
  let value = $state("");

  function request(): GenerateRequest {
    if (kind === "passphrase") return { kind, words, separator: "-", capitalize: true, include_number: true };
    if (kind === "pin") return { kind, length: pin };
    return { kind, length, lowercase: true, uppercase: true, digits, symbols, exclude_lookalikes: lookalikes };
  }

  async function make() {
    try {
      value = await api.generate(request());
    } catch (e) {
      show(message(e), true);
    }
  }

  $effect(() => {
    void [kind, length, symbols, digits, lookalikes, words, pin];
    make();
  });

  async function copy() {
    await api.copyText(value, true);
    show("Password copied");
  }
</script>

<div class="overlay" role="presentation" onclick={(e) => e.target === e.currentTarget && onclose()}>
  <div class="sheet">
    <div class="grip"></div>
    <h2>Password generator</h2>
    <div class="out mono">{value}</div>
    <div class="chips" style="padding:0 0 12px">
      <button class="chip" class:on={kind === "password"} onclick={() => (kind = "password")}>Password</button>
      <button class="chip" class:on={kind === "passphrase"} onclick={() => (kind = "passphrase")}>Passphrase</button>
      <button class="chip" class:on={kind === "pin"} onclick={() => (kind = "pin")}>PIN</button>
    </div>
    {#if kind === "password"}
      <label class="slider">Length <b>{length}</b><input type="range" min="8" max="64" bind:value={length} /></label>
      <button class="row" onclick={() => (digits = !digits)}><span class="grow">Numbers</span><span class="switch" class:on={digits}></span></button>
      <button class="row" onclick={() => (symbols = !symbols)}><span class="grow">Symbols</span><span class="switch" class:on={symbols}></span></button>
      <button class="row" onclick={() => (lookalikes = !lookalikes)}><span class="grow">Avoid look-alikes (l, 1, O, 0)</span><span class="switch" class:on={lookalikes}></span></button>
    {:else if kind === "passphrase"}
      <label class="slider">Words <b>{words}</b><input type="range" min="3" max="12" bind:value={words} /></label>
    {:else}
      <label class="slider">Digits <b>{pin}</b><input type="range" min="4" max="16" bind:value={pin} /></label>
    {/if}
    <div class="actions">
      <button class="btn" onclick={make} aria-label="New"><Icon name="refresh" /></button>
      {#if onuse}
        <button class="btn primary" onclick={() => onuse?.(value)}>Use it</button>
      {:else}
        <button class="btn primary" onclick={copy}><Icon name="copy" /> Copy</button>
      {/if}
    </div>
  </div>
</div>

<style>
  .out {
    font-size: 19px;
    padding: 16px;
    border-radius: 12px;
    background: var(--surface-2);
    margin: 6px 0 14px;
    overflow-wrap: anywhere;
    user-select: text;
    min-height: 60px;
  }
  .slider {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    gap: 6px;
    margin: 6px 4px 10px;
  }
  .slider input {
    width: 100%;
    accent-color: var(--accent);
  }
  .actions .btn:first-child {
    flex: 0 0 56px;
    padding: 0;
  }
  .row {
    padding-left: 4px;
  }
</style>
