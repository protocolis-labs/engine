import { containsTaskValue } from './task-answer-search.mjs';

const list = value => Array.isArray(value) ? value : [];
const norm = value => String(value ?? '').normalize('NFKC').toLowerCase().replace(/\s+/gu, ' ').trim();
const memberOf = hit => hit.member?.key ?? hit.itemId ?? null;
const memberIdentity = hit => memberOf(hit) ? `${hit.frame ?? 'top'}:${hit.member?.listSig ?? ''}:${memberOf(hit)}` : null;
const eligible = hit => !hit.excludedFromAnswer && hit.visible === true && !hit.stale && !hit.pending && !hit.covered && !hit.coveredBy && hit.hitTest !== false
  && !(hit.inView === true && hit.hit === false)
  && !['nav', 'panel', 'hidden', 'header', 'footer', 'aside', 'facet', 'promo'].includes(hit.where) && !hit.member?.sponsored;
const occurrenceIdentity = hit => hit.ref ?? `${hit.frame ?? 'top'}:${hit.path ?? hit.id}:${hit.start ?? hit.at ?? 0}`;

/** Choose a physical occurrence, never merely a matching string or recycled index.
 * Hints carry page words only; member identities are those of this fresh look. */
export function selectTaskAnswerOccurrences(look = {}, answer = {}, { conditions = [] } = {}) {
  const entries = list(answer?.values ?? answer);
  const hitsFor = entry => {
    const value = String(entry?.value ?? entry ?? '');
    const read = list(look.answers).find(row => norm(row.value) === norm(value));
    const candidates = read ? list(read.occurrences) : list(look.text).filter(hit => containsTaskValue(String(hit.words ?? hit.pageWords ?? hit.text ?? ''), value));
    return [...new Map(candidates.filter(eligible).filter(hit => !list(look.overlays).some(layer => layer.visible === true && hit.box && layer.box
      && hit.box.x < layer.box.x + layer.box.width && hit.box.x + hit.box.width > layer.box.x
      && hit.box.y < layer.box.y + layer.box.height && hit.box.y + hit.box.height > layer.box.y)).filter(hit => !(entry && typeof entry === 'object')
      || (entry.itemId == null || [hit.itemId, hit.member?.key].includes(entry.itemId))
        && (entry.attribute == null || norm(entry.attribute) === norm(hit.attribute)))
      .map(hit => [occurrenceIdentity(hit), hit])).values()];
  };
  const sets = entries.map(hitsFor);
  const counts = new Map();
  for (const hits of sets) for (const key of new Set(hits.map(memberIdentity).filter(Boolean))) counts.set(key, (counts.get(key) ?? 0) + 1);
  const hintedTitles = new Set(list(look.hints?.extract?.titles).map(norm));
  const items = list(look.items?.list ?? look.items);
  // Find records contain bounded page context, not locators. Associate it
  // with a member only by that member's freshly read whole title; finding a
  // shared price in every card therefore does not choose the first card.
  const findContexts = list(look.hints?.find?.hits).map(hit => ({ frame: hit.frame,
    words: [...list(hit.before), hit.line, ...list(hit.after)]
      .filter(value => typeof value === 'string').join(' '),
  }));
  // Public find may name a frame while TaskLook identifies it by index.
  // A label is not an index: without an exact association, fail closed.
  const sameFrame = (a, b) => a == null && b == null || a === b
    && (typeof a === 'string' && !!a.trim() || Number.isSafeInteger(a) && a >= 0);
  const hinted = hit => hit.hinted === true || (memberOf(hit) && items.some(item => (item.key === memberOf(hit) || item.id === memberOf(hit))
    && (hintedTitles.has(norm(item.title)) || typeof item.title === 'string' && item.title.trim()
      && findContexts.some(context => sameFrame(context.frame, hit.frame) && containsTaskValue(context.words, item.title)))));
  const one = hits => hits.length === 1 ? hits[0] : null;
  return entries.map((entry, index) => {
    const value = entry?.value ?? entry, hits = sets[index];
    // The page walk may be complete while this value's occurrence output hit
    // its own quota. Omitted duplicates cannot establish a unique owner.
    if (list(look.answers).find(row => norm(row.value) === norm(value))?.complete === false) {
      return { value, status: 'answer_ambiguous', occurrence: null, reason: 'incomplete_occurrence_inventory' };
    }
    let occurrence = one(hits), reason = occurrence ? 'unique' : null;
    if (!occurrence) { occurrence = one(hits.filter(hinted)); if (occurrence) reason = 'extracted_member'; }
    if (!occurrence && hits.length) {
      const max = Math.max(...hits.map(hit => counts.get(memberIdentity(hit)) ?? 0));
      if (max > 1) { occurrence = one(hits.filter(hit => (counts.get(memberIdentity(hit)) ?? 0) === max)); if (occurrence) reason = 'most_values'; }
    }
    if (!occurrence && conditions.some(condition => condition.kind === 'pick')) {
      const first = items.filter(item => item.visible !== false && !item.sponsored && !item.skipped && !item.stale && !item.pending)
        .sort((a, b) => (a.index ?? 0) - (b.index ?? 0))[0];
      occurrence = first && one(hits.filter(hit => memberOf(hit) === (first.key ?? first.id)
        && (!look.items?.listSig || hit.member?.listSig === look.items.listSig)));
      if (occurrence) reason = 'first_organic';
    }
    if (!occurrence) { occurrence = one(hits.filter(hit => hit.where === 'main' && hit.mainHeadingRegion === true)); if (occurrence) reason = 'main_heading_region'; }
    return { value, status: occurrence ? 'located' : hits.length ? 'answer_ambiguous' : 'answer_not_on_page', occurrence: occurrence ?? null, reason };
  });
}
