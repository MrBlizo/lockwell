<script lang="ts">
  import { onMount } from "svelte";
  import { api, errText, type PassphraseOptions, type PasswordOptions, type Strength } from "./api";
  import { toast } from "./toast.svelte";
  import Icon from "./Icon.svelte";
  import Secret from "./Secret.svelte";
  import StrengthMeter from "./StrengthMeter.svelte";

  let { compact = false, onUse }: { compact?: boolean; onUse?: (value: string) => void } = $props();

  let mode = $state<"random" | "passphrase">("random");
  let pw = $state<PasswordOptions>({ length: 20, lowercase: true, uppercase: true, digits: true, symbols: true, exclude_lookalikes: false });
  let pp = $state<PassphraseOptions>({ words: 5, separator: "-", capitalize: true, include_number: false });
  let value = $state("");
  let strength = $state<Strength | null>(null);

  async function regenerate() {
    try {
      value = mode === "random" ? await api.generatePassword($state.snapshot(pw)) : await api.generatePassphrase($state.snapshot(pp));
      strength = await api.strength(value).catch(() => null);
    } catch (e) {
      toast(errText(e), "error");
    }
  }

  onMount(regenerate);

  // Regenerate whenever a setting changes.
  let first = true;
  $effect(() => {
    JSON.stringify(pw);
    JSON.stringify(pp);
    mode;
    if (first) {
      first = false;
      return;
    }
    regenerate();
  });

  function only(set: keyof PasswordOptions) {
    // Keep at least one character set switched on.
    const sets: (keyof PasswordOptions)[] = ["lowercase", "uppercase", "digits", "symbols"];
    if (sets.filter((s) => pw[s]).length === 0) (pw as unknown as Record<string, boolean>)[set] = true;
  }

  async function copy() {
    try {
      const secs = await api.copyText(value);
      toast(`Copied — clipboard clears in ${secs} s`, "ok");
    } catch (e) {
      toast(errText(e), "error");
    }
  }
</script>

<div class="gen" class:compact>
  {#if !compact}
    <header>
      <h1>Password generator</h1>
      <p class="muted">Made on this computer with the operating system's secure random source.</p>
    </header>
  {/if}

  <div class="out card">
    <div class="value"><Secret {value} /></div>
    <div class="out-tools">
      <button class="icon-btn" title="New password" onclick={regenerate}><Icon name="refresh" /></button>
      {#if onUse}
        <button class="btn primary small" onclick={() => onUse?.(value)}><Icon name="check" size={15} /> Use</button>
      {:else}
        <button class="btn accent small" onclick={copy}><Icon name="copy" size={15} /> Copy</button>
      {/if}
    </div>
  </div>
  <StrengthMeter {strength} empty={!value} />

  <div class="tabs" role="tablist">
    <button role="tab" aria-selected={mode === "random"} class:on={mode === "random"} onclick={() => (mode = "random")}>Random characters</button>
    <button role="tab" aria-selected={mode === "passphrase"} class:on={mode === "passphrase"} onclick={() => (mode = "passphrase")}>Passphrase</button>
  </div>

  {#if mode === "random"}
    <div class="opts">
      <div class="slider">
        <label class="label" for="len">Length <strong>{pw.length}</strong></label>
        <input id="len" type="range" min="8" max="64" bind:value={pw.length} />
      </div>
      <div class="grid">
        <label class="check"><span class="toggle"><input type="checkbox" bind:checked={pw.lowercase} onchange={() => only("lowercase")} /><span></span></span> Lowercase (a–z)</label>
        <label class="check"><span class="toggle"><input type="checkbox" bind:checked={pw.uppercase} onchange={() => only("uppercase")} /><span></span></span> Uppercase (A–Z)</label>
        <label class="check"><span class="toggle"><input type="checkbox" bind:checked={pw.digits} onchange={() => only("digits")} /><span></span></span> Digits (0–9)</label>
        <label class="check"><span class="toggle"><input type="checkbox" bind:checked={pw.symbols} onchange={() => only("symbols")} /><span></span></span> Symbols (!@#…)</label>
        <label class="check"><span class="toggle"><input type="checkbox" bind:checked={pw.exclude_lookalikes} /><span></span></span> Avoid look-alikes (l, 1, O, 0…)</label>
      </div>
    </div>
  {:else}
    <div class="opts">
      <div class="slider">
        <label class="label" for="words">Words <strong>{pp.words}</strong></label>
        <input id="words" type="range" min="3" max="12" bind:value={pp.words} />
      </div>
      <div class="grid">
        <div>
          <label class="label" for="sep">Separator</label>
          <select id="sep" bind:value={pp.separator}>
            <option value="-">Hyphen ( - )</option>
            <option value=" ">Space</option>
            <option value=".">Period ( . )</option>
            <option value="_">Underscore ( _ )</option>
            <option value=",">Comma ( , )</option>
            <option value="">None</option>
          </select>
        </div>
        <div class="stack">
          <label class="check"><span class="toggle"><input type="checkbox" bind:checked={pp.capitalize} /><span></span></span> Capitalise words</label>
          <label class="check"><span class="toggle"><input type="checkbox" bind:checked={pp.include_number} /><span></span></span> Add a number</label>
        </div>
      </div>
      <p class="faint small">Words come from the EFF long wordlist (7,776 words, about 12.9 bits each).</p>
    </div>
  {/if}
</div>

<style>
  .gen {
    padding: 36px 48px;
    max-width: 720px;
    display: flex;
    flex-direction: column;
    gap: 16px;
  }
  .gen.compact {
    padding: 0;
    gap: 12px;
  }
  header h1 {
    font-size: 26px;
  }
  header p {
    margin: 4px 0 0;
  }
  .out {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 18px 18px 18px 22px;
    border-left: 4px solid var(--amber);
  }
  .compact .out {
    padding: 12px 12px 12px 16px;
    box-shadow: none;
  }
  .value {
    flex: 1;
    min-width: 0;
    font-size: 18px;
  }
  .value :global(.secret) {
    font-size: 19px;
  }
  .compact .value :global(.secret) {
    font-size: 15px;
  }
  .out-tools {
    display: flex;
    gap: 6px;
    align-items: center;
  }
  .tabs {
    display: inline-flex;
    align-self: flex-start;
    padding: 3px;
    border-radius: var(--radius);
    background: var(--hover);
    gap: 2px;
  }
  .tabs button {
    border: none;
    background: transparent;
    padding: 6px 14px;
    border-radius: 6px;
    cursor: pointer;
    font-weight: 600;
    color: var(--text-2);
  }
  .tabs button.on {
    background: var(--surface);
    color: var(--text);
    box-shadow: var(--shadow);
  }
  .opts {
    display: flex;
    flex-direction: column;
    gap: 16px;
  }
  .slider input {
    width: 100%;
    accent-color: var(--teal-500);
  }
  .slider strong {
    color: var(--text);
    margin-left: 6px;
  }
  .grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 12px 24px;
  }
  .stack {
    display: flex;
    flex-direction: column;
    gap: 12px;
    justify-content: flex-end;
  }
  .small {
    font-size: 12px;
    margin: 0;
  }
</style>
