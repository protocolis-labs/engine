// These two readers run in the existing isolated handle world. A weak key
// binds advice to the exact field/document, not its label or a later page.
export function suggestionReplyMemory(node, { value, texts }) {
  const replies = globalThis.__apcSuggestionReplies ??= new WeakMap();
  // Same 200-row bound as the list reader; retain full normalized words.
  if (texts?.length) replies.set(node, { value, texts: texts.slice(0, 200)
    .map(text => `${text ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim()) });
  else replies.delete(node);
}

export function suggestionReplyPick(node, { value, pick }) {
  const prior = globalThis.__apcSuggestionReplies?.get(node);
  if (!prior || prior.value !== value) return null;
  return { words: prior.texts[pick === 'first' ? 0 : pick] ?? null };
}

// Match the actual words offered, never the old position in a new list.
// Full signature text avoids treating two clipped display labels as equal.
export function suggestionPickIndex(list, words) {
  if (typeof words !== 'string' || !words.trim()) return -1;
  const norm = text => `${text ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
  let rows;
  try { rows = JSON.parse(list?.signature); } catch { return -1; }
  if (!Array.isArray(rows)) return -1;
  const matches = rows.map((row, index) => Array.isArray(row) && row[3] !== 'true' && norm(row[0]) === norm(words) ? index : -1)
    .filter(index => index >= 0);
  const identities = new Set(matches.map(index => rows[index][2] ?? rows[index][0]));
  return identities.size === 1 ? matches[0] : -1;
}
