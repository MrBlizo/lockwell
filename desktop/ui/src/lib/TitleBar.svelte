<script lang="ts">
  // Lockwell's own glass title bar (the window has no Windows frame).
  import { getCurrentWindow } from "@tauri-apps/api/window";
  import Icon from "./Icon.svelte";
  import Logo from "./Logo.svelte";

  let { subtitle = "" }: { subtitle?: string } = $props();
  const win = (() => {
    try {
      return getCurrentWindow();
    } catch {
      return null;
    }
  })();
</script>

<header class="titlebar" data-tauri-drag-region>
  <div class="brand" data-tauri-drag-region>
    <Logo size={20} />
    <span class="name" data-tauri-drag-region>Lockwell</span>
    {#if subtitle}<span class="sub" data-tauri-drag-region>{subtitle}</span>{/if}
  </div>
  <div class="controls">
    <button class="ctl" title="Minimise" aria-label="Minimise" onclick={() => win?.minimize()}><Icon name="minus" size={14} /></button>
    <button class="ctl" title="Maximise" aria-label="Maximise" onclick={() => win?.toggleMaximize()}><Icon name="square" size={12} /></button>
    <button class="ctl close" title="Close" aria-label="Close" onclick={() => win?.close()}><Icon name="x" size={14} /></button>
  </div>
</header>

<style>
  .titlebar {
    height: 40px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 6px 0 16px;
    flex: none;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 12.5px;
    height: 100%;
  }
  .name {
    font-weight: 650;
    letter-spacing: 0.01em;
  }
  .sub {
    color: var(--amber-600);
    font-weight: 600;
  }
  .controls {
    display: flex;
    gap: 2px;
  }
  .ctl {
    width: 44px;
    height: 30px;
    display: grid;
    place-items: center;
    border: none;
    background: transparent;
    color: var(--text-2);
    border-radius: 9px;
    cursor: pointer;
    transition: background 0.12s, color 0.12s;
  }
  .ctl:hover {
    background: var(--hover);
    color: var(--text);
  }
  .ctl.close:hover {
    background: #e5463c;
    color: #fff;
  }
</style>
