// Pure, site-neutral selection rules used by the warm owner.  Keeping these
// here makes the ranking decisions testable without starting a browser.
const words = value => `${value ?? ''}`.normalize('NFKC').toLowerCase()
  .replace(/[^\p{L}\p{N}]+/gu, ' ').trim();

const SEARCH_WORDS = /(?:^|[^\p{L}])(?:search|query|find|keywords?|look ?up)(?:[^\p{L}]|$)/iu;
const FACET_WORDS = /(?:^|[^\p{L}])(?:filter|filters|facet|facets|brand|brands|category|categories|department|departments|refine|refinement)(?:[^\p{L}]|$)/iu;
const IDENTITY = /(?:^|[^\p{L}])(?:e-?mail|user ?name|login|log in|sign in|phone|password|passcode)(?:[^\p{L}]|$)/iu;
const IDENTITY_WEAK = /(?:^|[^\p{L}])(?:account|code|card)(?:[^\p{L}]|$)/iu;
// SEARCHOP-M1 (0.10.4): the search evidence a field carries of its own: the word search in its label or placeholder
// (`said`), a query name (q, s, query, or a name holding "search") (`named`), type search or role searchbox (`typed`).
// One rule, asked twice: a textarea is a search box only with `typed`, or with `said` and a second sign (its query name,
// its combobox role, its place in the search landmark): a search engine's box is a textarea (wv-Google_Search--4), a
// chat, feedback or question box is not, and a word alone (REVIEW-1 H2) or a name alone never makes one. And the owner's
// search takes the field the page names by its place (FILTERFIX36 S1) before pressing any opener only on evidence BEYOND
// ITS NAME (`beyondName`: said or typed; main's ruling 16 Nov): a field whose only evidence is its name (a store finder
// named q, a job board's search_keywords) is asked where it was before, after the opener stages.
const SAYS_SEARCH = /(?:^|[^\p{L}])search(?:[^\p{L}]|$)/iu;
export function searchEvidence(field) {
  const said = SAYS_SEARCH.test(`${field?.label ?? ''} ${field?.placeholder ?? ''}`);
  const name = typeof field?.name === 'string' ? field.name : '';
  const named = /^(?:q|s|query)$/iu.test(name) || /search/iu.test(name);
  const typed = field?.type === 'search' || field?.role === 'searchbox';
  return { said, named, typed, any: said || named || typed, beyondName: said || typed };
}
const searchTextarea = field => {
  const evidence = searchEvidence(field);
  return evidence.typed || (evidence.said && (evidence.named || field.role === 'combobox' || field.searchLandmark === true));
};

export function chooseSearchField(model, label = null) {
  const named = typeof label === 'string' && label.trim() ? words(label) : null;
  const fields = model?.fields ?? [];
  // A requested surface name is an exact name before it is a fuzzy one. This
  // is deliberately independent of a page's layout or site vocabulary.
  const exact = named === null ? [] : fields.filter(field => words(field.label) === named);
  const pool = exact.length > 0 ? exact : fields.filter(field => named === null || words(field.label).includes(named));
  const ranked = pool.filter(field => field.disabled !== true && field.hidden !== true
    && (['text', 'search', 'searchbox', 'combobox', 'textbox'].includes(field.type ?? 'text') || (field.type === 'textarea' && searchTextarea(field)))
    && (['search', 'searchbox'].includes(field.type) || field.role === 'searchbox'
      || !(IDENTITY.test(`${field.label ?? ''} ${field.placeholder ?? ''} ${field.name ?? ''}`)
        || (IDENTITY_WEAK.test(`${field.label ?? ''} ${field.placeholder ?? ''} ${field.name ?? ''}`)
          && !/search/iu.test(`${field.label ?? ''} ${field.placeholder ?? ''}`)))))
    .map(field => {
      const evidence = (['search', 'searchbox'].includes(field.type) || field.role === 'searchbox' ? 4 : 0)
        + (SEARCH_WORDS.test(field.label) ? 3 : 0) + (SEARCH_WORDS.test(field.placeholder ?? '') ? 2 : 0)
        + ((field.alias !== undefined || words(field.label) === '' || words(field.label) === words(field.name))
          && /^(?:q|s|k|query|search|term|keywords?|searchterm|search_query)$/iu.test(field.name ?? '') ? 2 : 0);
      // Filter/facet search remains available when explicitly named, but can
      // never outrank an equally evidenced page search by default.
      const placement = field.searchLandmark === true ? 2 : field.inHeader === true ? 1 : 0;
      const facet = field.filtersData === true || FACET_WORDS.test(`${field.label ?? ''} ${field.group ?? ''}`)
        || /^(?:search|find)\s+(?:for\s+)?(?:filters?|facets?|brands?|categories|departments?)\b/iu.test(field.placeholder ?? '');
      return { field, evidence, score: evidence + placement - (facet ? 12 : 0) };
    }).filter(entry => entry.evidence > 0 || named !== null)
    .sort((a, b) => b.score - a.score || words(a.field.label).localeCompare(words(b.field.label)));
  if (ranked.length === 0) return { field: null };
  const top = ranked.filter(entry => entry.score === ranked[0].score);
  const labels = [...new Set(top.map(entry => words(entry.field.label)))];
  return labels.length > 1 ? { field: null, several: top.map(entry => entry.field.label).slice(0, 6) }
    : { field: ranked[0].field };
}

const recordFields = record => {
  const fields = [];
  for (const value of Object.values(record ?? {})) {
    if (typeof value === 'number' && Number.isFinite(value)) {
      if (Math.abs(value) >= 10 || !Number.isInteger(value)) fields.push([String(value), value.toLocaleString('en-US')]);
    } else if (typeof value === 'string') {
      const valueWords = words(value).slice(0, 40).trim();
      if (valueWords.length >= 3 && valueWords !== '[masked]' && !/^(?:true|false|null|none|n\/a)$/u.test(valueWords)) fields.push([valueWords]);
    }
    if (fields.length >= 10) break;
  }
  return fields;
};

// Match precision is primary: the fraction of the response's records that
// agrees with the page's shown list. Network sequence breaks genuine ties.
export function dataBehind(texts, arrays) {
  const shown = texts.slice(0, 30).map(words).filter(Boolean);
  if (shown.length < 2) return null;
  let best = null;
  for (const array of arrays) {
    const candidates = (array.records ?? []).slice(0, 5_000).map(recordFields);
    if (candidates.length === 0) continue;
    const holders = new Map();
    for (const fields of candidates) for (const value of new Set(fields.map(alternatives => alternatives[0]))) {
      holders.set(value, (holders.get(value) ?? 0) + 1);
    }
    const telling = alternatives => (holders.get(alternatives[0]) ?? 0) <= Math.max(2, Math.floor(candidates.length / 100));
    const used = new Set();
    let matched = 0;
    for (const text of shown) {
      let selected = null;
      for (let index = 0; index < candidates.length; index += 1) {
        if (used.has(index)) continue;
        const said = candidates[index].filter(alternatives => alternatives.some(value => text.includes(value)));
        if (said.some(telling) && (said.length >= 2 || said.some(alternatives => alternatives[0].length >= 15))) {
          if (selected === null || said.length > selected.said.length) selected = { index, said };
        }
      }
      if (selected !== null) { used.add(selected.index); matched += 1; }
    }
    const share = matched / shown.length;
    const precision = matched / candidates.length;
    const seq = Number.isSafeInteger(array.seq) ? array.seq : -1;
    if (matched >= 2 && share >= 0.5 && (best === null || precision > best.precision
      || (precision === best.precision && seq > best.seq))) {
      best = { array, share, precision, seq };
    }
  }
  return best;
}

export function wallLifts(surface, { passive = false } = {}) {
  if (!surface || (surface.walled !== true && surface.kind !== 'block')) return null;
  const title = words(surface.title);
  const hard = surface.kind === 'block' || surface.hardBlock === true
    || /(?:you have been blocked|access denied)/iu.test(`${surface.text ?? ''}`)
    || (surface.status === 403 && /(?:blocked|access denied|forbidden)/iu.test(title));
  if (hard) return 'unlikely';
  // Passive mode waits only for a non-demanding challenge; it never turns an
  // interactive wall or a hard block into a claimed passive clearance.
  if (passive && surface.kind === 'challenge' && surface.demand !== true) return 'waiting';
  return 'unknown';
}
