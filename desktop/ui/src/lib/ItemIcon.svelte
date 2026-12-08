<script lang="ts">
  // An item's picture: its website's own icon when there is one, otherwise a
  // letter or the kind's symbol.
  import type { ItemKind } from "./api";
  import KindIcon from "./KindIcon.svelte";
  import { siteIcons, wantIcon } from "./siteIcons.svelte";

  let { kind, title = "", host = null, size = 36 }: { kind: ItemKind; title?: string; host?: string | null; size?: number } = $props();

  $effect(() => wantIcon(host));
  const src = $derived(host ? siteIcons[host] : undefined);
  let broken = $state(false);
</script>

{#if src && !broken}
  <span class="site" style:width="{size}px" style:height="{size}px" style:border-radius="{Math.round(size * 0.22)}px">
    <img {src} alt="" width={Math.round(size * 0.66)} height={Math.round(size * 0.66)} onerror={() => (broken = true)} />
  </span>
{:else}
  <KindIcon {kind} {title} {size} />
{/if}

<style>
  .site {
    display: inline-grid;
    place-items: center;
    flex: none;
    background: #fff;
    border: 1px solid var(--border);
    overflow: hidden;
  }
  img {
    object-fit: contain;
    image-rendering: auto;
  }
</style>
