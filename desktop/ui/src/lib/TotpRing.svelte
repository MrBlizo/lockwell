<script lang="ts">
  // One-time code with a countdown ring. The code is computed in Rust each second.
  import { onDestroy, onMount } from "svelte";
  import { api, type TotpView } from "./api";

  let { itemId, onCopy }: { itemId: string; onCopy: () => void } = $props();

  let view = $state<TotpView | null>(null);
  let failed = $state(false);
  let timer: ReturnType<typeof setInterval>;

  async function tickOnce() {
    try {
      view = await api.totp(itemId);
      failed = false;
    } catch {
      failed = true;
    }
  }

  onMount(() => {
    tickOnce();
    timer = setInterval(tickOnce, 1000);
  });
  onDestroy(() => clearInterval(timer));

  const R = 11;
  const C = 2 * Math.PI * R;
  const frac = $derived(view ? view.remaining / view.period : 0);
  const urgent = $derived(view ? view.remaining <= 5 : false);
  const pretty = $derived(view ? view.code.replace(/^(\d{3,4})(\d{3,4})$/, "$1 $2") : "");
</script>

{#if failed}
  <span class="faint">This one-time password secret isn't valid.</span>
{:else if view}
  <button class="totp" onclick={onCopy} title="Copy code">
    <span class="code mono">{pretty}</span>
    <svg width="28" height="28" viewBox="0 0 28 28" aria-label="{view.remaining} seconds left">
      <circle cx="14" cy="14" r={R} fill="none" stroke="var(--border)" stroke-width="3" />
      <circle cx="14" cy="14" r={R} fill="none" stroke={urgent ? "var(--danger)" : "var(--accent)"} stroke-width="3"
        stroke-linecap="round" stroke-dasharray={C} stroke-dashoffset={C * (1 - frac)} transform="rotate(-90 14 14)"
        style="transition: stroke-dashoffset 0.9s linear" />
      <text x="14" y="18" text-anchor="middle" font-size="10" font-weight="700" fill="var(--text-2)">{view.remaining}</text>
    </svg>
  </button>
{/if}

<style>
  .totp {
    display: inline-flex;
    align-items: center;
    gap: 12px;
    border: none;
    background: transparent;
    padding: 0;
    cursor: pointer;
  }
  .code {
    font-size: 22px;
    font-weight: 600;
    color: var(--accent-text);
    letter-spacing: 0.08em;
  }
  :global(:root[data-theme="dark"]) .code {
    color: var(--accent-text);
  }
</style>
