<script lang="ts">
  // Lockwell's mark: an amber keyhole in a glass lens over the ripples of a well.
  let { size = 32 }: { size?: number } = $props();
  const uid = `lw${Math.random().toString(36).slice(2, 8)}`;
</script>

<svg width={size} height={size} viewBox="0 0 100 100" aria-hidden="true">
  <defs>
    <linearGradient id="{uid}bg" x1="0.08" y1="0" x2="0.92" y2="1">
      <stop offset="0" stop-color="#1FD1D9" />
      <stop offset="0.45" stop-color="#0E7F95" />
      <stop offset="1" stop-color="#1B2F5E" />
    </linearGradient>
    <radialGradient id="{uid}gl" cx="0.25" cy="0.15" r="0.8">
      <stop offset="0" stop-color="#fff" stop-opacity="0.55" />
      <stop offset="0.6" stop-color="#fff" stop-opacity="0" />
    </radialGradient>
    <linearGradient id="{uid}am" x1="0.2" y1="0" x2="0.8" y2="1">
      <stop offset="0" stop-color="#FFE3A8" />
      <stop offset="0.45" stop-color="#F4B44E" />
      <stop offset="1" stop-color="#C9761B" />
    </linearGradient>
  </defs>
  <rect x="4" y="4" width="92" height="92" rx="24" fill="url(#{uid}bg)" />
  <rect x="4" y="4" width="92" height="92" rx="24" fill="url(#{uid}gl)" />
  <ellipse cx="50" cy="80" rx="30" ry="6.5" fill="none" stroke="#fff" stroke-opacity="0.22" stroke-width="1.6" />
  <ellipse cx="50" cy="80" rx="17" ry="3.6" fill="none" stroke="#fff" stroke-opacity="0.3" stroke-width="1.6" />
  <circle cx="50" cy="44" r="27" fill="#fff" fill-opacity="0.2" stroke="#fff" stroke-opacity="0.7" stroke-width="1.6" />
  <path fill="url(#{uid}am)" d="M50 29c-6 0-10.6 4.7-10.6 10.5 0 3.9 2.1 7.3 5.3 9.1l-3 13c-.3 1.3.7 2.6 2.1 2.6h12.4c1.4 0 2.4-1.3 2.1-2.6l-3-13c3.2-1.8 5.3-5.2 5.3-9.1C60.6 33.7 56 29 50 29z" />
  <path d="M30.5 33c3.6-7.4 10.4-11.6 18.5-12.2" fill="none" stroke="#fff" stroke-opacity="0.9" stroke-width="2.2" stroke-linecap="round" />
</svg>
