<script lang="ts">
  // Lockwell's mark: a keyhole in a ring, on no background.
  let { size = 32 }: { size?: number } = $props();
  const uid = `lw${Math.random().toString(36).slice(2, 8)}`;
</script>

<svg width={size} height={size} viewBox="0 0 100 100" aria-hidden="true">
  <defs>
    <linearGradient id="{uid}g" x1="0.15" y1="0.05" x2="0.85" y2="0.95">
      <stop offset="0" stop-color="#4F8DFF" />
      <stop offset="1" stop-color="#1F4FD1" />
    </linearGradient>
  </defs>
  <circle cx="50" cy="50" r="38.5" fill="none" stroke="url(#{uid}g)" stroke-width="13" />
  <path
    fill="url(#{uid}g)"
    d="M50 29.5a11.5 11.5 0 0 0-6.2 21.2L41 66.6a2.4 2.4 0 0 0 2.4 2.9h13.2a2.4 2.4 0 0 0 2.4-2.9l-2.8-15.9A11.5 11.5 0 0 0 50 29.5z"
  />
</svg>
