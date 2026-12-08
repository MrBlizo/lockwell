<script lang="ts">
  import { onMount } from "svelte";
  import { api, errText, type GeneratorPrefs, type Strength } from "./api";
  import { toast } from "./toast.svelte";
  import Icon from "./Icon.svelte";
  import Secret from "./Secret.svelte";
  import StrengthMeter from "./StrengthMeter.svelte";

  let { compact = false, onUse }: { compact?: boolean; onUse?: (value: string) => void } = $props();

  const DEFAULT_SYMBOLS = "!@#$%^&*()-_=+[]{};:,.<>/?~";
  let prefs = $state<GeneratorPrefs>({
    mode: "random",
    password: { length: 20, lowercase: true, uppercase: true, digits: true, symbols: true, exclude_lookalikes: false, min_digits: 1, min_symbols: 1, symbol_set: "", exclude: "", start_with_letter: false },
    passphrase: { words: 5, separator: "-", capitalize: true, include_number: false, include_symbol: false },
    pin_length: 6,
  });
  let value = $state("");
  let strength = $state<Strength | null>(null);
  let advanced = $state(false);
  let loaded = $state(false);

  async function regenerate() {
    try {
      value =
        prefs.mode === "random"
          ? await api.generatePassword($state.snapshot(prefs.password))
          : prefs.mode === "passphrase"
            ? await api.generatePassphrase($state.snapshot(prefs.passphrase))
            : await api.generatePin(prefs.pin_length);
      strength = prefs.mode === "pin" ? null : await api.strength(value).catch(() => null);
    } catch (e) {
      toast(errText(e), "error");
    }
  }

  onMount(async () => {
    try {
      const s = await api.getSettings();
      if (s.generator) {
        prefs = { ...prefs, ...s.generator, password: { ...prefs.password, ...s.generator.password }, passphrase: { ...prefs.passphrase, ...s.generator.passphrase } };
      }
    } catch {
      // Defaults.
    }
    loaded = true;
    regenerate();
  });

  // Regenerate whenever a setting changes, and remember the settings.
  let saveTimer: ReturnType<typeof setTimeout> | undefined;
  $effect(() => {
    JSON.stringify(prefs);
    if (!loaded) return;
    regenerate();
    clearTimeout(saveTimer);
    const snap = $state.snapshot(prefs);
    saveTimer = setTimeout(async () => {
      try {
        const s = await api.getSettings();
        await api.setSettings({ ...s, generator: snap });
      } catch {
        // Not saved: still works this time.
      }
    }, 600);
  });

  function only(set: "lowercase" | "uppercase" | "digits" | "symbols") {
    // Keep at least one character set switched on.
    const p = prefs.password;
    if (!p.lowercase && !p.uppercase && !p.digits && !p.symbols) p[set] = true;
  }

  const bits = $derived.by(() => {
    if (prefs.mode === "pin") return prefs.pin_length * Math.log2(10);
    if (prefs.mode === "passphrase") return prefs.passphrase.words * Math.log2(7776);
    const p = prefs.password;
    const ex = (set: string) => [...set].filter((c) => !p.exclude.includes(c) && !(p.exclude_lookalikes && "Il1|O0oS5B8Z2`'\"".includes(c))).length;
    const n = (p.lowercase ? ex("abcdefghijklmnopqrstuvwxyz") : 0) + (p.uppercase ? ex("ABCDEFGHIJKLMNOPQRSTUVWXYZ") : 0) + (p.digits ? ex("0123456789") : 0) + (p.symbols ? ex(p.symbol_set.trim() || DEFAULT_SYMBOLS) : 0);
    return n > 1 ? p.length * Math.log2(n) : 0;
  });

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
      <p class="muted">Made on this computer with the operating system's secure random source. Lockwell remembers these settings and uses them when it suggests a password in your browser.</p>
    </header>
  {/if}

  <div class="out card">
    <div class="value"><Secret {value} /></div>
    <div class="out-tools">
      <button class="icon-btn" title="New password" onclick={regenerate}><Icon name="refresh" /></button>
      {#if onUse}
        <button class="btn primary small" onclick={() => onUse?.(value)}><Icon name="check" size={15} /> Use</button>
      {:else}
        <button class="btn primary small" onclick={copy}><Icon name="copy" size={15} /> Copy</button>
      {/if}
    </div>
  </div>
  {#if prefs.mode !== "pin"}<StrengthMeter {strength} empty={!value} />{/if}
  <p class="faint small bits">About {Math.round(bits)} bits of randomness{prefs.mode === "pin" ? " — PINs are for cards and phones, not for websites" : ""}.</p>

  <div class="tabs" role="tablist">
    <button role="tab" aria-selected={prefs.mode === "random"} class:on={prefs.mode === "random"} onclick={() => (prefs.mode = "random")}>Random characters</button>
    <button role="tab" aria-selected={prefs.mode === "passphrase"} class:on={prefs.mode === "passphrase"} onclick={() => (prefs.mode = "passphrase")}>Passphrase</button>
    <button role="tab" aria-selected={prefs.mode === "pin"} class:on={prefs.mode === "pin"} onclick={() => (prefs.mode = "pin")}>PIN</button>
  </div>

  {#if prefs.mode === "random"}
    <div class="opts">
      <div class="slider">
        <label class="label" for="len">Length <strong>{prefs.password.length}</strong></label>
        <input id="len" type="range" min="8" max="128" bind:value={prefs.password.length} />
      </div>
      <div class="grid">
        <label class="check"><span class="toggle"><input type="checkbox" bind:checked={prefs.password.lowercase} onchange={() => only("lowercase")} /><span></span></span> Lowercase (a–z)</label>
        <label class="check"><span class="toggle"><input type="checkbox" bind:checked={prefs.password.uppercase} onchange={() => only("uppercase")} /><span></span></span> Uppercase (A–Z)</label>
        <label class="check"><span class="toggle"><input type="checkbox" bind:checked={prefs.password.digits} onchange={() => only("digits")} /><span></span></span> Digits (0–9)</label>
        <label class="check"><span class="toggle"><input type="checkbox" bind:checked={prefs.password.symbols} onchange={() => only("symbols")} /><span></span></span> Symbols (!@#…)</label>
        <label class="check"><span class="toggle"><input type="checkbox" bind:checked={prefs.password.exclude_lookalikes} /><span></span></span> Avoid look-alikes (l, 1, O, 0…)</label>
        <label class="check"><span class="toggle"><input type="checkbox" bind:checked={prefs.password.start_with_letter} /><span></span></span> Start with a letter</label>
      </div>
      <button class="more" onclick={() => (advanced = !advanced)} aria-expanded={advanced}>
        <Icon name={advanced ? "chevron-down" : "chevron-right"} size={14} /> For sites with password rules
      </button>
      {#if advanced}
        <div class="grid adv">
          <div>
            <label class="label" for="mind">At least this many digits</label>
            <input id="mind" type="number" min="0" max="10" bind:value={prefs.password.min_digits} disabled={!prefs.password.digits} />
          </div>
          <div>
            <label class="label" for="mins">At least this many symbols</label>
            <input id="mins" type="number" min="0" max="10" bind:value={prefs.password.min_symbols} disabled={!prefs.password.symbols} />
          </div>
          <div>
            <label class="label" for="symset">Symbols to use</label>
            <input id="symset" type="text" class="mono" placeholder={DEFAULT_SYMBOLS} bind:value={prefs.password.symbol_set} disabled={!prefs.password.symbols} spellcheck="false" />
          </div>
          <div>
            <label class="label" for="excl">Never use these characters</label>
            <input id="excl" type="text" class="mono" placeholder="e.g. &lt;&gt;&quot;'" bind:value={prefs.password.exclude} spellcheck="false" />
          </div>
        </div>
      {/if}
    </div>
  {:else if prefs.mode === "passphrase"}
    <div class="opts">
      <div class="slider">
        <label class="label" for="words">Words <strong>{prefs.passphrase.words}</strong></label>
        <input id="words" type="range" min="3" max="12" bind:value={prefs.passphrase.words} />
      </div>
      <div class="grid">
        <div>
          <label class="label" for="sep">Separator</label>
          <select id="sep" bind:value={prefs.passphrase.separator}>
            <option value="-">Hyphen ( - )</option>
            <option value=" ">Space</option>
            <option value=".">Period ( . )</option>
            <option value="_">Underscore ( _ )</option>
            <option value=",">Comma ( , )</option>
            <option value="">None</option>
          </select>
        </div>
        <div class="stack">
          <label class="check"><span class="toggle"><input type="checkbox" bind:checked={prefs.passphrase.capitalize} /><span></span></span> Capitalise words</label>
          <label class="check"><span class="toggle"><input type="checkbox" bind:checked={prefs.passphrase.include_number} /><span></span></span> Add a number</label>
          <label class="check"><span class="toggle"><input type="checkbox" bind:checked={prefs.passphrase.include_symbol} /><span></span></span> Add a symbol</label>
        </div>
      </div>
      <p class="faint small">Words come from the EFF long wordlist (7,776 words, about 12.9 bits each).</p>
    </div>
  {:else}
    <div class="opts">
      <div class="slider">
        <label class="label" for="pin">Digits <strong>{prefs.pin_length}</strong></label>
        <input id="pin" type="range" min="4" max="16" bind:value={prefs.pin_length} />
      </div>
    </div>
  {/if}
</div>

<style>
  .bits {
    margin: -6px 0 0;
  }
  .more {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    align-self: flex-start;
    border: none;
    background: none;
    padding: 4px 0;
    color: var(--accent-text);
    font-weight: 600;
    cursor: pointer;
  }
  .adv {
    padding-top: 2px;
  }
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
    border-left: 4px solid var(--accent);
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
    accent-color: var(--accent);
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
