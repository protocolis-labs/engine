// Host-side freshness policy. Readers and presses remain in the existing
// isolated DOM/trusted-input lane; no page state is written here.
// FILTERFIX36 begin
import { filterFixActs } from './apc-filterfix.mjs';
// FILTERFIX36 end
const words = value => `${value ?? ''}`.normalize('NFKD').replace(/\p{M}/gu, '')
  .toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? [];

export function suggestionIncludes(option, query) {
  const asked = words(query), offered = words(option);
  return asked.length > 0 && asked.every(word => offered.some(part => part.startsWith(word)));
}

export function suggestionSignature(list) {
  return list?.signature ?? JSON.stringify(list?.texts ?? []);
}

// PLACEBOX0104 F1: whether the box's own words (`boxValue`, read with the list) still begin with the typed words. An
// unread value is no evidence either way.
const holdsTyped = (boxValue, value) => typeof boxValue !== 'string'
  || words(boxValue).join(' ').startsWith(words(value).join(' '));

// `now` and `pause` are injectable to exercise the actual polling policy
// without a browser or wall-clock waits. One bound includes all reads.
export async function currentSuggestions({ read, before, value, deadlineAtMs, signal, shownBefore = null,
  now = Date.now, pause = ms => new Promise(resolve => setTimeout(resolve, ms)) }) {
  const until = Math.min(deadlineAtMs, now() + 3_000);
  const prior = before === null ? null : suggestionSignature(before);
  // PLACEBOX0104 F1 (main's place box, 17 Nov): given the list the box showed before the words went in (`shownBefore`:
  // read as it took the focus, before the first key), a list is the typed words' only
  // when (a) the box holds the typed words at the read and (b) a list that names none of them is not that list (nor the read before the focus),
  // or the list has changed since the words went in (another list, or a busy one, was read since). Waited for within the
  // same bound; at the bound such a list is never `current`, and the answer says which of (a) and (b) held it back.
  // Without `shownBefore` (every other caller), the landed rule exactly.
  const typed = Array.isArray(shownBefore);
  const shown = new Set([prior, ...(typed ? shownBefore : []).filter(list => list !== null && typeof list === 'object')
    .map(suggestionSignature)].filter(seen => seen !== null));
  let moved = false, held = true, fresh = true;
  const judge = list => {
    const seen = suggestionSignature(list);
    if (typed && (list.busy || !shown.has(seen))) moved = true;
    return { held: !typed || holdsTyped(list.boxValue, value), fresh: typed ? !shown.has(seen) || moved : seen !== prior };
  };
  let signature = null, stableSince = now(), found = null;
  while (!signal?.aborted && now() < until) {
    const observed = await read(until);
    // A timed-out read does not empty a list already observed. Retain that
    // evidence for the refusal; a successful empty read still replaces it.
    if (observed !== null) found = observed;
    if (observed === null || now() >= until || signal?.aborted) break;
    const next = suggestionSignature(found);
    if (next !== signature) { signature = next; stableSince = now(); }
    ({ held, fresh } = judge(found));
    const matching = (found.names ?? found.texts ?? []).some(text => suggestionIncludes(text, value));
    // FILTERFIX36 B4 begin
    // A list that changed and held still, yet names none of the typed words, may be the box's standing rows while its
    // own suggestions are still on their way. Main answers `current` at this moment. Here the list is read again for
    // 700 ms at most (each read bounded by that moment), and the answer describes the list as it then stands: a row
    // that names the words, or the newest list read, is `current`; a read that stalls or fails gives main's answer
    // on the last list read; a list found busy or empty goes back to main's own waiting below, which judges it as
    // main judges any list. Asked only where the caller says so (the engine's own fill path).
    if (typeof filterFixActs === 'function' && filterFixActs() && arguments[0]?.filterFix === true && !matching && prior !== null
      && found.count > 0 && !found.busy && fresh && held && now() - stableSince >= 300) {
      const by = Math.min(until, now() + 700);
      let latest = found, gone = null;
      while (!signal?.aborted && now() < by) {
        await pause(Math.min(75, Math.max(0, by - now())));
        if (now() >= by) break;
        const again = await read(by);
        if (again === null) break;
        if (!(again.count > 0) || again.busy) { gone = again; break; }
        // (PLACEBOX0104 F1: a list read back to one shown before the words, or with the box no longer holding them, goes back to the wait below.)
        if (typed) { const judged = judge(again); if (!judged.held || !judged.fresh) { gone = again; break; } }
        latest = again;
        if ((again.names ?? again.texts ?? []).some(text => suggestionIncludes(text, value))) break;
      }
      if (gone === null) return { found: latest, suggestions: 'current' };
      found = gone; signature = suggestionSignature(gone); stableSince = now();
      if (typed) ({ held, fresh } = judge(gone));
      continue;
    }
    // FILTERFIX36 B4 end
    if (found.count > 0 && !found.busy && held && (matching
      || (prior !== null && fresh && now() - stableSince >= 300))) {
      return { found, suggestions: 'current' };
    }
    await pause(Math.min(75, Math.max(0, until - now())));
  }
  return { found, suggestions: found?.count > 0 ? 'stale' : 'none',
    ...(typed && found?.count > 0 ? !held ? { unheld: true } : !fresh ? { unchanged: true } : {} : {}) };
}
