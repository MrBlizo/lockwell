<script lang="ts">
  // A revealed secret, with digits and symbols tinted so look-alikes are easy to tell apart.
  let { value }: { value: string } = $props();
  const parts = $derived(
    [...value].map((ch) => ({ ch, cls: /[0-9]/.test(ch) ? "d" : /[A-Za-z]/.test(ch) ? "" : "s" })),
  );
</script>

<span class="secret mono selectable"><span class="sr">{value}</span>{#each parts as p}<span class={p.cls} aria-hidden="true">{p.ch}</span>{/each}</span>

<style>
  .secret {
    font-size: 15px;
    word-break: break-all;
  }
  .sr {
    position: absolute;
    width: 1px;
    height: 1px;
    overflow: hidden;
    clip-path: inset(50%);
    white-space: nowrap;
    user-select: none;
  }
  .d {
    color: #b8741a;
  }
  .s {
    color: #1b7086;
  }
  :global(:root[data-theme="dark"]) .d {
    color: #f0b660;
  }
  :global(:root[data-theme="dark"]) .s {
    color: #7cc7d8;
  }
</style>
