<script lang="ts">
  import Icon from "./Icon.svelte";
  import Strength from "./Strength.svelte";
  import { api, message } from "./api";

  let { oncreated, onedrive }: { oncreated: () => void; onedrive: () => void } = $props();

  let mode = $state<"choose" | "create">("choose");
  let password = $state("");
  let confirm = $state("");
  let show = $state(false);
  let understood = $state(false);
  let score = $state(0);
  let busy = $state(false);
  let error = $state("");

  const canCreate = $derived(password.length >= 8 && password === confirm && understood && score >= 2 && !busy);

  async function create(e: Event) {
    e.preventDefault();
    if (!canCreate) return;
    busy = true;
    error = "";
    try {
      await api.createVault(password);
      password = confirm = "";
      oncreated();
    } catch (err) {
      error = message(err);
    } finally {
      busy = false;
    }
  }
</script>

<div class="screen">
  <div class="scroll welcome">
    <img src="/logo.png" alt="" width="84" height="84" />
    <h1>Lockwell</h1>
    <p class="tag">Your secrets, kept well.</p>

    {#if mode === "choose"}
      <p class="note center">Your vault is encrypted on this phone. No account with Lockwell, and nobody but you can open it.</p>
      <button class="btn primary wide" onclick={onedrive}><Icon name="cloud" /> I have a vault in OneDrive</button>
      <p class="note center">The vault you use on your computer, if it's in OneDrive.</p>
      <button class="btn wide" onclick={() => (mode = "create")}><Icon name="plus" /> Create a new vault</button>
    {:else}
      <form onsubmit={create}>
        <h2>Create your master password</h2>
        <p class="note">It opens your vault. Lockwell can't reset it or recover it: write it down somewhere safe.</p>
        <label class="field">
          <span>Master password</span>
          <div class="input">
            <input type={show ? "text" : "password"} bind:value={password} autocomplete="off" autocapitalize="off" spellcheck="false" />
            <button type="button" class="icon-btn" onclick={() => (show = !show)} aria-label={show ? "Hide" : "Show"}>
              <Icon name={show ? "eye-off" : "eye"} />
            </button>
          </div>
        </label>
        <Strength {password} onscore={(s) => (score = s)} />
        <label class="field" style="margin-top:12px">
          <span>Type it again</span>
          <div class="input">
            <input type={show ? "text" : "password"} bind:value={confirm} autocomplete="off" autocapitalize="off" spellcheck="false" />
          </div>
        </label>
        {#if confirm && confirm !== password}<p class="error">The two passwords don't match.</p>{/if}
        <label class="check">
          <input type="checkbox" bind:checked={understood} />
          <span>I understand that if I forget it, nobody can open my vault.</span>
        </label>
        {#if error}<p class="error">{error}</p>{/if}
        <button class="btn primary wide" disabled={!canCreate}>
          {#if busy}<span class="spin"></span> Creating…{:else}Create vault{/if}
        </button>
        <button type="button" class="link" onclick={() => (mode = "choose")}>Back</button>
      </form>
    {/if}
  </div>
</div>

<style>
  .welcome {
    display: flex;
    flex-direction: column;
    align-items: stretch;
    padding-top: 48px;
  }
  .welcome > img {
    align-self: center;
    border-radius: 22px;
  }
  h1 {
    text-align: center;
    margin: 14px 0 0;
    font-size: 28px;
  }
  .tag {
    text-align: center;
    color: var(--text-2);
    margin: 4px 0 24px;
  }
  h2 {
    font-size: 20px;
    margin: 8px 4px;
  }
  .center {
    text-align: center;
    margin: 10px 8px 18px;
  }
  .check {
    display: flex;
    gap: 12px;
    align-items: flex-start;
    margin: 14px 4px 18px;
    font-size: 15px;
  }
  .check input {
    width: 22px;
    height: 22px;
    accent-color: var(--accent);
    flex-shrink: 0;
  }
  form .link {
    display: block;
    margin: 8px auto;
  }
</style>
