<script lang="ts">
  import type { ItemKind } from "./api";
  import Icon from "./Icon.svelte";

  let { kind, size = 36, plain = false, title = "" }: { kind: ItemKind; size?: number; plain?: boolean; title?: string } = $props();

  const icon: Record<ItemKind, string> = {
    login: "login",
    secure_note: "note",
    credit_card: "card",
    identity: "identity",
    api_credential: "api",
  };
  // Each kind gets its own liquid gradient.
  const grad: Record<ItemKind, string> = {
    login: "linear-gradient(150deg, #2fd6de, #0e8fa3 55%, #1d4f86)",
    secure_note: "linear-gradient(150deg, #ffd48a, #f0a73a 55%, #c46b14)",
    credit_card: "linear-gradient(150deg, #8fb2ff, #4d6fe0 55%, #2b3a9a)",
    identity: "linear-gradient(150deg, #8ee8b5, #2fb37a 55%, #17714f)",
    api_credential: "linear-gradient(150deg, #c6a8ff, #8a5cf0 55%, #5232b0)",
  };
  const letter = $derived(title.trim().charAt(0).toUpperCase());
</script>

{#if plain}
  <Icon name={icon[kind]} />
{:else}
  <span class="tile" style:width="{size}px" style:height="{size}px" style:background={grad[kind]} style:border-radius="{Math.round(size * 0.32)}px">
    {#if letter && kind === "login"}
      <span class="letter" style:font-size="{size * 0.44}px">{letter}</span>
    {:else}
      <Icon name={icon[kind]} size={Math.round(size * 0.5)} stroke={2} />
    {/if}
  </span>
{/if}

<style>
  .tile {
    position: relative;
    display: inline-grid;
    place-items: center;
    flex: none;
    color: #fff;
    box-shadow: 0 4px 12px rgba(4, 32, 46, 0.18), inset 0 1px 0 rgba(255, 255, 255, 0.55), inset 0 -1px 0 rgba(0, 0, 0, 0.12);
    overflow: hidden;
  }
  .tile::after {
    content: "";
    position: absolute;
    inset: 0 0 50% 0;
    background: linear-gradient(180deg, rgba(255, 255, 255, 0.35), rgba(255, 255, 255, 0));
    pointer-events: none;
  }
  .letter {
    font-family: var(--font-display);
    font-weight: 700;
    text-shadow: 0 1px 2px rgba(0, 0, 0, 0.25);
  }
</style>
