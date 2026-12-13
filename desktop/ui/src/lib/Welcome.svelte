<script lang="ts">
  // First run (create the master password) and the unlock screen.
  import { onMount } from "svelte";
  import { open } from "@tauri-apps/plugin-dialog";
  import { listen } from "@tauri-apps/api/event";
  import { api, errText, type Strength } from "./api";
  import Logo from "./Logo.svelte";
  import Icon from "./Icon.svelte";
  import StrengthMeter from "./StrengthMeter.svelte";

  let { mode, quickUnlock = false, onDone }: { mode: "setup" | "locked"; quickUnlock?: boolean; onDone: () => void } = $props();

  let password = $state("");
  let confirm = $state("");
  let understood = $state(false);
  let show = $state(false);
  let busy = $state(false);
  let helloBusy = $state(false);
  let error = $state("");
  let strength = $state<Strength | null>(null);
  let input: HTMLInputElement | undefined = $state();
  let timer: ReturnType<typeof setTimeout> | undefined;

  onMount(() => {
    input?.focus();
    // Offer Windows Hello straight away when it's set up.
    if (mode === "locked" && quickUnlock) hello();
    // The browser extension asked to unlock (from a login field).
    const sub = listen("unlock-request", () => {
      if (mode !== "locked") return;
      if (quickUnlock) hello();
      else input?.focus();
    });
    return () => sub.then((f) => f());
  });

  function onType() {
    error = "";
    if (mode !== "setup") return;
    clearTimeout(timer);
    const pw = password;
    timer = setTimeout(async () => {
      strength = pw ? await api.strength(pw).catch(() => null) : null;
    }, 120);
  }

  const canCreate = $derived(password.length >= 8 && password === confirm && understood && (strength?.score ?? 0) >= 2);

  async function submit(e: Event) {
    e.preventDefault();
    if (busy) return;
    error = "";
    if (mode === "setup") {
      if (password !== confirm) return (error = "The two passwords don't match.");
      if (!canCreate) return;
    } else if (!password) {
      return;
    }
    busy = true;
    try {
      if (mode === "setup") await api.createAccount(password);
      else await api.unlock(password);
      password = "";
      confirm = "";
      onDone();
    } catch (err) {
      error = errText(err);
      password = "";
      input?.focus();
    } finally {
      busy = false;
    }
  }

  // A new computer joining a vault that's already in OneDrive (or elsewhere).
  async function useExisting() {
    error = "";
    const folder = await open({ directory: true, multiple: false, title: "Choose the folder that holds your Lockwell vault, for example OneDrive\\Lockwell" });
    if (typeof folder !== "string") return;
    try {
      await api.joinVaultFolder(folder);
      onDone();
    } catch (err) {
      error = errText(err);
    }
  }

  async function hello() {
    if (helloBusy) return;
    helloBusy = true;
    error = "";
    try {
      await api.unlockWithHello();
      onDone();
    } catch (err) {
      const m = errText(err);
      if (!/cancel/i.test(m)) error = m;
      input?.focus();
    } finally {
      helloBusy = false;
    }
  }
</script>

<div class="welcome scroll">
  <section class="hero">
    <div class="mark"><Logo size={64} /></div>
    <h1>Lockwell</h1>
    <p class="tagline">Your secrets, kept well.</p>
  </section>

  <main class="panel">
    <form class="form card" onsubmit={submit}>
      {#if mode === "setup"}
        <h2>Create your master password</h2>
        <p class="muted">It's the one password you'll need to remember. Lockwell uses it to encrypt everything you store.</p>
      {:else}
        <h2>Welcome back</h2>
        <p class="muted">Enter your master password to unlock Lockwell.</p>
      {/if}

      <div>
        <label class="label" for="pw">Master password</label>
        <div class="pw">
          <input id="pw" bind:this={input} type={show ? "text" : "password"} bind:value={password} oninput={onType}
            autocomplete="off" spellcheck="false" disabled={busy}
            placeholder={mode === "setup" ? "At least 8 characters — a few random words work well" : ""} />
          <button type="button" class="icon-btn" title={show ? "Hide" : "Show"} onclick={() => (show = !show)}>
            <Icon name={show ? "eye-off" : "eye"} />
          </button>
        </div>
      </div>

      {#if mode === "setup"}
        <StrengthMeter {strength} empty={!password} />
        <div>
          <label class="label" for="pw2">Type it again</label>
          <input id="pw2" type={show ? "text" : "password"} bind:value={confirm} autocomplete="off" spellcheck="false" disabled={busy} />
          {#if confirm && confirm !== password}<div class="mismatch">The passwords don't match yet.</div>{/if}
        </div>
        <div class="warning">
          <Icon name="alert" size={20} />
          <div>
            <strong>It can't be recovered.</strong> Lockwell has no server and no reset link. If you forget this
            password, nobody can open your vault. Consider writing it down and keeping it somewhere safe.
          </div>
        </div>
        <label class="check"><input type="checkbox" bind:checked={understood} /> I understand that a forgotten master password can't be recovered</label>
      {/if}

      {#if error}<div class="error" role="alert">{error}</div>{/if}

      <button class="btn primary wide big" type="submit" disabled={busy || (mode === "setup" ? !canCreate : !password)}>
        {#if busy}
          <span class="spinner"></span> {mode === "setup" ? "Creating your vault…" : "Unlocking…"}
        {:else}
          <Icon name="lock" size={16} /> {mode === "setup" ? "Create vault" : "Unlock"}
        {/if}
      </button>
      {#if mode === "locked" && quickUnlock}
        <button type="button" class="btn wide big" onclick={hello} disabled={helloBusy}>
          {#if helloBusy}<span class="spinner dark"></span> Waiting for Windows Hello…{:else}<Icon name="fingerprint" size={18} /> Unlock with Windows Hello{/if}
        </button>
      {/if}
      {#if mode === "setup" && password && (strength?.score ?? 0) < 2}
        <p class="faint small">Choose a stronger password to continue.</p>
      {/if}
    </form>
    {#if mode === "setup"}
      <button type="button" class="link-btn" onclick={useExisting}>
        <Icon name="folder" size={15} /> I already have a vault, in OneDrive or another folder
      </button>
      <ul class="points">
      <li><span class="dot"><Icon name="lock" size={15} /></span> Encrypted on this computer with Argon2id and XChaCha20-Poly1305</li>
      <li><span class="dot"><Icon name="shield" size={15} /></span> No account: your vault stays on this PC, or in your own OneDrive if you choose</li>
      <li><span class="dot"><Icon name="browser" size={15} /></span> Fills and saves logins in your browser with the Lockwell extension</li>
    </ul>
    {/if}
  </main>
</div>

<style>
  .link-btn {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    align-self: center;
    margin-top: 4px;
    padding: 6px 10px;
    border: 0;
    border-radius: 8px;
    background: none;
    color: var(--accent);
    font: inherit;
    font-size: 13.5px;
    font-weight: 550;
    cursor: pointer;
  }
  .link-btn:hover {
    background: var(--accent-soft, rgba(37, 99, 235, 0.08));
  }
  .welcome {
    height: 100%;
    display: flex;
    flex-direction: column;
    align-items: center;
    padding: 6vh 24px 32px;
    gap: 22px;
    background: var(--canvas);
  }
  .hero {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 4px;
    text-align: center;
  }
  .mark {
    margin-bottom: 8px;
  }
  .hero h1 {
    font-size: 26px;
  }
  .tagline {
    margin: 0;
    color: var(--text-2);
  }
  .panel {
    width: min(440px, 100%);
    display: flex;
    flex-direction: column;
    gap: 18px;
  }
  .points {
    list-style: none;
    padding: 0 4px;
    margin: 0;
    display: flex;
    flex-direction: column;
    gap: 10px;
    color: var(--text-2);
    font-size: 13px;
  }
  .points li {
    display: flex;
    gap: 10px;
    align-items: center;
  }
  .dot {
    width: 28px;
    height: 28px;
    border-radius: 50%;
    display: grid;
    place-items: center;
    flex: none;
    color: var(--accent);
    background: var(--accent-soft);
  }
  .form {
    display: flex;
    flex-direction: column;
    gap: 16px;
    padding: 28px;
    border-radius: var(--radius-xl);
    background: var(--surface);
  }
  .form h2 {
    font-size: 20px;
  }
  .form p {
    margin: -8px 0 0;
  }
  .pw {
    position: relative;
  }
  .pw input {
    padding-right: 44px;
    font-size: 15px;
    padding-top: 10px;
    padding-bottom: 10px;
  }
  .pw .icon-btn {
    position: absolute;
    right: 4px;
    top: 50%;
    transform: translateY(-50%);
  }
  .warning {
    display: flex;
    gap: 12px;
    padding: 12px 14px;
    border-radius: var(--radius);
    background: var(--amber-100);
    border: 1px solid color-mix(in srgb, var(--amber) 40%, transparent);
    font-size: 13px;
  }
  .warning :global(svg) {
    color: var(--amber-600);
    flex: none;
    margin-top: 1px;
  }
  .mismatch {
    font-size: 12px;
    color: var(--danger);
    margin-top: 6px;
  }
  .big {
    padding: 10px 16px;
    font-size: 14.5px;
  }
  .small {
    font-size: 12px;
    margin-top: -8px;
    text-align: center;
  }
  .spinner {
    width: 14px;
    height: 14px;
    border-radius: 50%;
    border: 2px solid rgba(255, 255, 255, 0.4);
    border-top-color: #fff;
    animation: spin 0.8s linear infinite;
  }
  .spinner.dark {
    border-color: var(--border);
    border-top-color: var(--accent);
  }
  @keyframes spin {
    to {
      transform: rotate(360deg);
    }
  }
</style>
