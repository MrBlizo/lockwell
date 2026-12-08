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
  const kindColor: Record<ItemKind, string> = {
    login: "#2f6bed",
    secure_note: "#d9950f",
    credit_card: "#3c4b64",
    identity: "#1a8f55",
    api_credential: "#7a5af5",
  };
  // Logins show their first letter, on a colour picked from the title.
  const palette = ["#2f6bed", "#0f8a8a", "#7a5af5", "#c2410c", "#1a8f55", "#be185d", "#4b5563", "#b45309", "#0369a1", "#6d28d9"];
  const letter = $derived(title.trim().charAt(0).toUpperCase());
  const color = $derived.by(() => {
    if (kind !== "login" || !letter) return kindColor[kind];
    let h = 0;
    for (const c of title.trim().toLowerCase()) h = (h * 31 + c.charCodeAt(0)) >>> 0;
    return palette[h % palette.length];
  });
</script>

{#if plain}
  <Icon name={icon[kind]} />
{:else}
  <span class="tile" style:width="{size}px" style:height="{size}px" style:background={color} style:border-radius="{Math.round(size * 0.22)}px">
    {#if letter && kind === "login"}
      <span class="letter" style:font-size="{Math.round(size * 0.46)}px">{letter}</span>
    {:else}
      <Icon name={icon[kind]} size={Math.round(size * 0.52)} stroke={2} />
    {/if}
  </span>
{/if}

<style>
  .tile {
    display: inline-grid;
    place-items: center;
    flex: none;
    color: #fff;
  }
  .letter {
    font-family: var(--font-display);
    font-weight: 650;
    line-height: 1;
  }
</style>
