<script lang="ts">
  import Icon from "./Icon.svelte";
  import { kindIcon, type ItemKind } from "./api";
  let { title, kind, size = 40 }: { title: string; kind: ItemKind; size?: number } = $props();
  const colors = ["#2f6bed", "#0f766e", "#b45309", "#7c3aed", "#be123c", "#0369a1", "#4d7c0f", "#a21caf"];
  const color = $derived(colors[[...title].reduce((a, c) => (a * 31 + c.charCodeAt(0)) >>> 0, 7) % colors.length]);
  const letter = $derived((title.trim()[0] ?? "?").toUpperCase());
</script>

<div class="avatar" style="background:{color};width:{size}px;height:{size}px">
  {#if kind === "login" || kind === "api_credential"}
    {letter}
  {:else}
    <Icon name={kindIcon[kind]} size={Math.round(size * 0.5)} stroke={2} />
  {/if}
</div>
