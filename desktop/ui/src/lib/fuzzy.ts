// Small fuzzy matcher for the item list: every word of the query must match
// the title, subtitle (username), a URL or a tag — as a substring or as
// letters in order. Better matches score higher.
import type { ItemSummary } from "./api";

function scoreText(text: string, token: string): number {
  if (!text) return -1;
  const t = text.toLowerCase();
  const idx = t.indexOf(token);
  if (idx === 0) return 100;
  if (idx > 0) {
    const boundary = /[\s._\-@/:]/.test(t[idx - 1]);
    return (boundary ? 90 : 75) - Math.min(idx, 20) * 0.5;
  }
  // Letters in order with gaps.
  let ti = 0;
  let gaps = 0;
  let last = -1;
  for (const ch of token) {
    const found = t.indexOf(ch, ti);
    if (found < 0) return -1;
    if (last >= 0) gaps += found - last - 1;
    last = found;
    ti = found + 1;
  }
  return Math.max(1, 50 - gaps * 2);
}

export function fuzzyFilter(items: ItemSummary[], query: string): ItemSummary[] {
  const tokens = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (tokens.length === 0) return items;
  const scored: { item: ItemSummary; score: number }[] = [];
  for (const item of items) {
    let total = 0;
    let ok = true;
    for (const tok of tokens) {
      const best = Math.max(
        scoreText(item.title, tok) * 3,
        scoreText(item.subtitle, tok) * 2,
        ...item.urls.map((u) => scoreText(u.replace(/^https?:\/\/(www\.)?/, ""), tok) * 1.5),
        ...item.tags.map((g) => scoreText(g, tok) * 2),
      );
      if (best < 0) {
        ok = false;
        break;
      }
      total += best;
    }
    if (ok) scored.push({ item, score: total });
  }
  scored.sort((a, b) => b.score - a.score || a.item.title.localeCompare(b.item.title));
  return scored.map((s) => s.item);
}
