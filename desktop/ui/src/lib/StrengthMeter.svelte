<script lang="ts">
  import type { Strength } from "./api";
  let { strength, empty = false }: { strength: Strength | null; empty?: boolean } = $props();

  const labels = ["Very weak", "Weak", "Fair", "Strong", "Very strong"];
  const colors = ["#c2453d", "#d4672f", "#d9a028", "#4f9a6a", "#2f8a5b"];
  const score = $derived(strength && !empty ? strength.score : -1);
</script>

<div class="meter" aria-live="polite">
  <div class="bars">
    {#each [0, 1, 2, 3, 4] as i}
      <span style:background={i <= score ? colors[Math.max(score, 0)] : undefined}></span>
    {/each}
  </div>
  <div class="row">
    {#if score >= 0 && strength}
      <strong style:color={colors[score]}>{labels[score]}</strong>
      <span class="faint">· would take {strength.crack_time} to crack offline</span>
    {:else}
      <span class="faint">Strength appears as you type</span>
    {/if}
  </div>
  {#if strength && !empty && (strength.warning || strength.suggestions.length)}
    <div class="hint">{strength.warning || strength.suggestions[0]}</div>
  {/if}
</div>

<style>
  .meter {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .bars {
    display: grid;
    grid-template-columns: repeat(5, 1fr);
    gap: 4px;
  }
  .bars span {
    height: 5px;
    border-radius: 3px;
    background: var(--border);
    transition: background 0.2s;
  }
  .row {
    font-size: 12px;
    display: flex;
    gap: 6px;
    flex-wrap: wrap;
  }
  .hint {
    font-size: 12px;
    color: var(--text-2);
  }
</style>
