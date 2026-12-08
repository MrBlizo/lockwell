<script lang="ts">
  import { api, type Strength } from "./api";
  let { password, onscore }: { password: string; onscore?: (s: number) => void } = $props();
  let s = $state<Strength | null>(null);
  let seq = 0;
  $effect(() => {
    const pw = password;
    const mine = ++seq;
    if (!pw) {
      s = null;
      onscore?.(0);
      return;
    }
    api.passwordStrength(pw).then((r) => {
      if (mine === seq) {
        s = r;
        onscore?.(r.score);
      }
    });
  });
  const words = ["Very weak", "Weak", "Fair", "Strong", "Very strong"];
  const colors = ["var(--danger)", "var(--danger)", "var(--warn)", "var(--ok)", "var(--ok)"];
</script>

{#if s}
  <div class="meter">
    {#each [0, 1, 2, 3] as i}
      <span style="background:{i < Math.max(1, s.score) ? colors[s.score] : 'var(--surface-2)'}"></span>
    {/each}
  </div>
  <div class="note">
    <b style="color:{colors[s.score]}">{words[s.score]}</b> · would take {s.crack_time} to guess{#if s.warning}. {s.warning}{/if}
  </div>
{/if}

<style>
  .meter {
    display: flex;
    gap: 4px;
    margin: 2px 4px 0;
  }
  .meter span {
    flex: 1;
    height: 4px;
    border-radius: 2px;
  }
</style>
