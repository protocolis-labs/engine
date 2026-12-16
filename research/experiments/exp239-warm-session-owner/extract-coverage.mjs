import { extractCondition } from '../../../src/extract-condition.mjs';
// Flat-record comparison fingerprints stay in process on a symbol, so JSON
// replies (including keys:true) carry only the masked public fingerprints.
const recordFingerprints = page => page?.[Symbol.for('apc.extract.recordFingerprints')];
export const extractMemberKeys = page => recordFingerprints(page)?.memberKeys ?? page?.memberKeys ?? [];

// Omitted slots are scoped to the inspected pages. Growth replaces an earlier
// page before this call; only the final page can supply actionable candidates.
export function pageOmissions(pages, { final = null, reachable = true } = {}) {
  const result = {};
  for (const field of ['unmaterialized', 'fieldsEmpty']) {
    const perPage = pages.map(page => Number.isSafeInteger(page?.[field]) && page[field] > 0 ? page[field] : 0);
    const count = perPage.reduce((sum, value) => sum + value, 0);
    if (count > 0) {
      result[field] = count;
      if (pages.length > 1) result[`${field}PerPage`] = perPage;
    }
  }
  if (reachable && final?.materializeCandidates?.length) result.materializeCandidates = final.materializeCandidates;
  return result;
}

// The scope of an extract answer.  Kept separate from the resident owner so
// its boundary rules can be checked without opening a browser session.
//
// `memberKeys` describe the original rendered members, before an extract
// projects each member down to requested fields.  Use them for cross-page
// overlap when their DOM order still aligns with the returned records.  Two
// distinct products can otherwise both project to (for example) `{price:
// '$5'}` and must not be collapsed into one result.
export function dedupePageRecords(pages, { projected = false, sorted = false } = {}) {
  // A repeated anonymous row within one rendered page can be real.  The
  // overlap contract is therefore across pages: retain each key as often as
  // the largest one page rendered it, and remove only later occurrences that
  // do not exceed that observed multiplicity.
  const priorMaximum = new Map();
  const records = [];
  let deduped = 0;
  for (const page of pages ?? []) {
    const pageRecords = Array.isArray(page?.items) ? page.items : Array.isArray(page?.rows) ? page.rows : [];
    const privateKeys = recordFingerprints(page)?.recordKeys;
    const keys = Array.isArray(privateKeys) && privateKeys.length === pageRecords.length ? privateKeys
      : Array.isArray(page?.recordKeys) && page.recordKeys.length === pageRecords.length ? page.recordKeys
      : !sorted && !page?.unmaterialized && !page?.fieldsEmpty && !page?.offset
        && Array.isArray(page?.memberKeys) && page.memberKeys.length >= pageRecords.length ? page.memberKeys : null;
    const onThisPage = new Map();
    for (const [index, record] of pageRecords.entries()) {
      // With a projected record but no aligned source key, retaining both is
      // conservative: equal values do not establish that it is one member.
      const key = keys?.[index] ?? (projected ? null : JSON.stringify(record));
      if (key !== null) {
        const occurrence = (onThisPage.get(key) ?? 0) + 1;
        onThisPage.set(key, occurrence);
        if (occurrence <= (priorMaximum.get(key) ?? 0)) { deduped += 1; continue; }
      }
      records.push(record);
    }
    for (const [key, occurrences] of onThisPage) {
      priorMaximum.set(key, Math.max(priorMaximum.get(key) ?? 0, occurrences));
    }
  }
  return { records, deduped };
}

export function extractCoverage(command, answer) {
  if (!answer || typeof answer !== 'object' || answer.ok !== true) return answer;
  const { observedListState, ...publicAnswer } = answer;
  const requestedPages = Number.isSafeInteger(command?.pages) && command.pages > 0 ? Math.min(command.pages, 10) : 1;
  const perPage = Array.isArray(publicAnswer.perPage) ? publicAnswer.perPage.map(count => Number.isSafeInteger(count) ? count : 0)
    : [Number.isSafeInteger(publicAnswer.count) ? publicAnswer.count : 0];
  const visitedPages = perPage.length;
  const state = observedListState ?? publicAnswer;
  const selected = Number.isSafeInteger(state.selectedPage) ? state.selectedPage
    : Number(/\bpage\s+(\d+)\b/iu.exec(`${state.pages ?? ''}`)?.[1] ?? NaN);
  // (A walk follows the pager's way on exactly as main does. Under a condition the reader also says whether that way on
  // is the list's own — `listPager` — and one it does not trust is no proof either way: next_unverified.)
  const owned = conditionedCall(command) && state.listPager && typeof state.listPager === 'object' ? state.listPager : null;
  const hasNext = !!state.next;
  const morePages = state.morePages === true;
  const finalListState = {
    ...(typeof state.listSig === 'string' ? { kind: state.listSig } : {}),
    ...(Number.isSafeInteger(selected) ? { selectedPage: selected } : {}),
    ...(hasNext ? { hasNext: true, ...(owned && owned.next !== true ? { nextUnverified: true } : {}) } : {}),
    ...(state.previous ? { hasPrevious: true } : {}),
    ...(state.lastPage === true ? { lastPage: true } : {}),
    ...(morePages ? { morePages: true } : {}),
  };
  // (Under a condition the reason is the list's own: a way on still there is the pages asked, its last page is the last
  // page, pages past it with no way on are a pager unavailable; no pager is said as such, never as the pages asked.)
  const stoppedBecause = publicAnswer.stopped ?? (conditionedCall(command)
    ? (hasNext ? 'requested_pages' : state.lastPage === true ? 'last_page' : morePages ? 'pager_unavailable' : 'no_pager')
    : visitedPages >= requestedPages ? 'requested_pages'
      : publicAnswer.lastPage === true ? 'last_page' : publicAnswer.morePages === true ? 'pager_unavailable' : 'no_pager');
  return { ...publicAnswer, ...(typeof publicAnswer.complete === 'boolean' ? { completeScope: 'rendered_dom' } : {}), coverage: { requestedPages, visitedPages, perPage,
    deduped: Number.isSafeInteger(publicAnswer.deduped) ? publicAnswer.deduped : 0,
    stoppedBecause, finalListState } };
}

// COUNT33 (FC-0298): one kept set, one count. Each page's reader kept the items its words, numbers and `has` keep —
// every item the list assembled — and named each by its place (`keptAt`), with its bound fields' values whole
// (`keptBounds`). Here the bounds ({min, max}) are applied to that same set (recordRange, the owner's), and what is left
// is the answer's kept set: its count, each page's share, and the records shown (keepRecords) all come from it. A kept
// item is counted once across pages by the list's own identity of it (the reader's comparison fingerprints where it
// has them, the public ones else: the same identities its records are told apart by), as often as the most one page
// showed it; an item with no identity is its own.
// Strict numeric endpoints need whole source values, including when no other condition was requested.
// Legacy inclusive-only calls still use boundRecords after the read.
const strictBound = wanted => wanted !== null && typeof wanted === 'object' && ('gt' in wanted || 'lt' in wanted);
export const conditionedCall = command => !!command && ((command.where && typeof command.where === 'object' && !Array.isArray(command.where)
  && Object.values(command.where).some(wanted => typeof wanted === 'string' || typeof wanted === 'number' || strictBound(wanted)))
  || typeof command.has === 'string' || command.count === true);
const fold = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
// A value the page's data said whole, or one maybe cut: the runtime reads a value's first 200 characters and then masks
// addresses, emails and credentials in them, which shortens it by as much as all but a mask's own eight characters. So a
// value at the cap, or one holding a mask within that margin, may be cut (the owner's data path asks this of every value).
export const DATA_CAP = 200;
const MASK = '[masked]';
export function dataValueCut(record, key) {
  const value = record?.[key];
  return typeof value === 'string' && (value.length >= DATA_CAP || (value.includes(MASK) && value.length >= DATA_CAP - (DATA_CAP - MASK.length)));
}

// where and has on the page's own data (from:"data"): the shared resolver names each field (several holding it: refused),
// the shared matcher decides words and numbers, a bound is read by the shared readers, and a value maybe cut is undecided
// when the condition does not meet what was read — and under a number or a bound either way. Every decision recorded.
export function dataConditions({ records, keys, command, recordRange = null, now = null, cut = false }) {
  const where = command?.where && typeof command.where === 'object' ? Object.entries(command.where) : [];
  const bounded = [];
  const undecided = {};
  const provenance = { decisions: 0, readers: {}, reasons: {}, scanComplete: cut !== true };
  const noted = (reader, decided, whole = true) => {
    provenance.decisions += 1;
    provenance.readers[reader] = (provenance.readers[reader] ?? 0) + 1;
    if (!decided) provenance.reasons.undecided = (provenance.reasons.undecided ?? 0) + 1;
    if (!whole) provenance.reasons.clipped = (provenance.reasons.clipped ?? 0) + 1;
  };
  const undecide = (name, example) => { const one = undecided[name] ??= { count: 0, example: `${example}`.slice(0, 80) }; one.count += 1; };
  let kept = records;
  for (const [name, wanted] of where) {
    const resolved = extractCondition({ op: 'resolve', keys, name });
    if (resolved.ambiguous) return { error: `where ${JSON.stringify(name)} is several fields in these records: ${resolved.ambiguous.join(', ')}`, fields: keys.slice(0, 20) };
    const key = resolved.key ?? null;
    const range = wanted !== null && typeof wanted === 'object' && !Array.isArray(wanted) && ('min' in wanted || 'max' in wanted || strictBound(wanted));
    if (key === null && !range) return { error: `no field ${JSON.stringify(name)} in these records: ${keys.slice(0, 20).join(', ')}` };
    if (range) {
      const mode = [wanted.min, wanted.max].some(value => typeof value === 'string' && /^\d{4}-\d{2}-\d{2}$/u.test(value)) ? 'date' : 'number';
      const field = key ?? (!strictBound(wanted) && typeof recordRange === 'function' ? recordRange({ op: 'field', records: kept, mode, now }).field : null) ?? null;
      if (field === null) return { error: `where ${JSON.stringify(name)}: no_field`, fields: keys.slice(0, 20) };
      const answer = boundKept(kept, field, wanted, { recordRange, now, isCut: record => dataValueCut(record, field) });
      if (answer.error) return { error: `where ${JSON.stringify(name)}: ${answer.error}` };
      for (const record of kept) if (record[field] !== undefined && record[field] !== null && `${record[field]}`.trim() !== '') noted(`bound ${answer.line.mode}`, true, !dataValueCut(record, field));
      if (answer.undecided.count > 0) { provenance.reasons.undecided = (provenance.reasons.undecided ?? 0) + answer.undecided.count; undecided[name] = answer.undecided; }
      kept = answer.records;
      bounded.push(answer.line);
      continue;
    }
    kept = kept.filter(record => {
      const read = extractCondition({ op: 'matches', value: record[key], wanted });
      const whole = !dataValueCut(record, key);
      const open = read.undecided || (!read.matches && !whole) || (typeof wanted === 'number' && !whole);
      noted('data', !open, whole);
      if (open) { undecide(name, record[key]); return false; }
      return read.matches;
    });
  }
  if (typeof command?.has === 'string') {
    kept = kept.filter(record => {
      const says = extractCondition({ op: 'says', words: command.has,
        text: Object.values(record).filter(value => typeof value === 'string' || typeof value === 'number').map(String) }).says;
      const whole = !Object.keys(record).some(key => dataValueCut(record, key));
      noted('data words', says || whole, whole);
      if (!says && !whole) undecide('has', 'a value cut at 200 characters');
      return says;
    });
  }
  return { records: kept, bounded, undecided, provenance };
}

// A bound ({min, max}) over records' values: numbers by the one value reader every condition uses (src/extract-
// condition.mjs: its sign, its grouping, a score's first number; a value it cannot read is undecided), dates by the
// date reader (recordRange; a value it cannot read is undecided). Records without the field are missing. Returns the
// records kept (the same objects), the bound's line, and the undecided count with one example.
const isoDay = value => typeof value === 'string' && /^\d{4}-\d{2}-\d{2}$/u.test(value);
export function boundKept(records, name, wanted, { recordRange = null, now = null, isCut = null } = {}) {
  // (A value the caller says may be cut — the page's data read to 200 characters — is undecided under a bound, kept or
  // not: what was not read may say another number or date.)
  const unsure = typeof isCut === 'function' ? isCut : () => false;
  if (strictBound(wanted) && extractCondition({ op: 'conditions', where: { [name]: wanted } }).error) return { error: 'bounds_unread' };
  const bounds = [wanted?.min, wanted?.max, wanted?.gt, wanted?.lt].filter(value => value !== null && value !== undefined);
  if (bounds.length === 0) return { error: 'no_bounds' };
  const numberOf = value => (typeof value === 'number' ? { number: value, decided: true } : extractCondition({ op: 'number', value }));
  const absent = value => value === undefined || value === null || `${value}`.trim() === '';
  if (bounds.every(value => !isoDay(value) && numberOf(value).decided)) {
    const low = wanted.min !== undefined && wanted.min !== null ? numberOf(wanted.min).number : null;
    const high = wanted.max !== undefined && wanted.max !== null ? numberOf(wanted.max).number : null;
    let missing = 0;
    const undecided = { count: 0, example: null };
    const kept = records.filter(record => {
      const value = record[name];
      if (absent(value)) { missing += 1; return false; }
      if (unsure(record)) { undecided.count += 1; undecided.example ??= `${value}`.slice(0, 80); return false; }
      const read = numberOf(value);
      if (!read.decided) { undecided.count += 1; undecided.example ??= `${value}`.slice(0, 80); return false; }
      return (low === null || read.number >= low) && (high === null || read.number <= high)
        && (wanted.gt === undefined || read.number > wanted.gt) && (wanted.lt === undefined || read.number < wanted.lt);
    });
    return { records: kept, line: { field: name, mode: 'number', kept: kept.length, ...(missing > 0 ? { missing } : {}) }, undecided };
  }
  if (bounds.every(isoDay) && typeof recordRange === 'function') {
    const cut = records.filter(record => !absent(record[name]) && unsure(record));
    if (cut.length > 0) {
      const rest = boundKept(records.filter(record => !cut.includes(record)), name, wanted, { recordRange, now });
      if (rest.error) return rest;
      return { ...rest, undecided: { count: rest.undecided.count + cut.length, example: rest.undecided.example ?? `${cut[0][name]}`.slice(0, 80) } };
    }
    const answer = records.length === 0 ? { records: [], kept: 0, field: name, mode: 'date' }
      : recordRange({ op: 'filter', records, field: name, min: wanted.min ?? null, max: wanted.max ?? null, now });
    if (answer.error === 'no_field') return { records: [], line: { field: name, mode: 'date', kept: 0, missing: records.length }, undecided: { count: 0, example: null } };
    if (answer.error) return { error: answer.error };
    const unread = records.find(record => !absent(record[name]) && !recordRange({ op: 'read', text: `${record[name]}`, now }).read);
    return { records: answer.records, undecided: { count: answer.unread ?? 0, example: unread ? `${unread[name]}`.slice(0, 80) : null },
      line: { field: answer.field ?? name, mode: 'date', kept: answer.kept ?? answer.records.length, ...(answer.missing > 0 ? { missing: answer.missing } : {}),
        ...(answer.coarse > 0 ? { coarse: answer.coarse } : {}), ...(answer.yearless > 0 ? { yearless: answer.yearless } : {}) } };
  }
  return { error: 'bounds_unread' };
}
// The undecided counts of several reads, as one: counts summed, the first example kept.
export function undecidedOver(lists) {
  const out = {};
  for (const list of lists) for (const [name, one] of Object.entries(list ?? {})) {
    if (!one || !Number.isSafeInteger(one.count) || one.count === 0) continue;
    out[name] ??= { count: 0, example: one.example ?? null };
    out[name].count += one.count;
    out[name].example ??= one.example ?? null;
  }
  return out;
}

// Decision provenance over a whole extract: every page's records summed, then the owner's own decisions (its bounds)
// added. Completeness is decided once, at the end, from it: true only when every decision was the shared reader's,
// whole, scoped, unambiguous and decided, every page's scan was whole, and nothing was capped or left unexamined.
export function provenanceOver(pages) {
  const out = { decisions: 0, readers: {}, reasons: {}, scanComplete: true };
  for (const page of pages ?? []) {
    const one = page?.provenance;
    if (!one) continue;
    out.decisions += Number.isSafeInteger(one.decisions) ? one.decisions : 0;
    for (const [reader, count] of Object.entries(one.readers ?? {})) out.readers[reader] = (out.readers[reader] ?? 0) + count;
    for (const [reason, count] of Object.entries(one.reasons ?? {})) out.reasons[reason] = (out.reasons[reason] ?? 0) + count;
    if (one.scanComplete === false) out.scanComplete = false;
  }
  return out;
}
export function completeness(provenance, { unexamined = 0 } = {}) {
  const reasons = { ...(provenance?.reasons ?? {}) };
  if (unexamined > 0) reasons.unexamined = unexamined;
  if (provenance && provenance.scanComplete === false) reasons.scan = 1;
  if (!provenance) reasons.unrecorded = 1;
  return Object.keys(reasons).length === 0 ? { complete: true } : { complete: false, incomplete: reasons };
}

// A count over the page's own data, as the owner says it: never whole — the runtime's data reader may leave records out
// (one with fewer than two fields it keeps is dropped, unsaid) — with every other reason its decisions gave.
export function dataCompleteness(provenance) {
  const whole = completeness(provenance);
  return { complete: false, incomplete: { ...(whole.incomplete ?? {}), data_reader_may_omit_records: 1 } };
}

export function keptOverPages(pages, command, { recordRange = null, now = null } = {}) {
  const list = pages ?? [];
  if (!list.some(page => Array.isArray(page?.keptAt))) return null;
  const bounds = command?.where && typeof command.where === 'object' && !Array.isArray(command.where)
    ? Object.entries(command.where).filter(([, wanted]) => wanted !== null && typeof wanted === 'object' && !Array.isArray(wanted)
      && ('min' in wanted || 'max' in wanted || strictBound(wanted))).map(([name, wanted]) => [fold(name), wanted]) : [];
  let kept = list.flatMap((page, index) => (Array.isArray(page?.keptAt)
    ? page.keptAt.map((at, place) => ({ page: index, at, values: page.keptBounds?.[place] ?? {} })) : []));
  const bounded = [];
  const boundUndecided = {};
  const provenance = provenanceOver(list);
  for (const [name, wanted] of bounds) {
    const answer = boundKept(kept.map(entry => entry.values), name, wanted, { recordRange, now });
    if (answer.error) return { error: `where ${JSON.stringify(name)}: ${answer.error}` };
    const left = new Set(answer.records);
    if (kept.length > 0) bounded.push(answer.line);
    if (answer.undecided.count > 0) boundUndecided[name] = answer.undecided;
    // Each bound decision recorded: by the shared number reader or the date reader, decided or not.
    const reader = answer.line?.mode === 'date' ? 'bound date' : 'bound number';
    const valued = kept.filter(entry => entry.values[name] !== undefined && entry.values[name] !== null && `${entry.values[name]}`.trim() !== '').length;
    provenance.decisions += valued;
    provenance.readers[reader] = (provenance.readers[reader] ?? 0) + valued;
    if (answer.undecided.count > 0) provenance.reasons.undecided = (provenance.reasons.undecided ?? 0) + answer.undecided.count;
    kept = kept.filter(entry => left.has(entry.values));
  }
  const keep = list.map(() => new Set());
  for (const entry of kept) keep[entry.page].add(entry.at);
  const priorMaximum = new Map();
  const perPage = list.map(() => 0);
  list.forEach((page, index) => {
    const keys = extractMemberKeys(page);
    const onThisPage = new Map();
    for (const at of keep[index]) {
      const key = typeof keys[at] === 'string' ? keys[at] : null;
      if (key === null) { perPage[index] += 1; continue; }
      const occurrence = (onThisPage.get(key) ?? 0) + 1;
      onThisPage.set(key, occurrence);
      if (occurrence > (priorMaximum.get(key) ?? 0)) perPage[index] += 1;
    }
    for (const [key, occurrences] of onThisPage) priorMaximum.set(key, Math.max(priorMaximum.get(key) ?? 0, occurrences));
  });
  const lacking = {};
  for (const page of list) for (const [name, count] of Object.entries(page?.whereLacking ?? {})) if (Number.isSafeInteger(count)) lacking[name] = (lacking[name] ?? 0) + count;
  // A field is missing only when no examined item on any page read has it.
  const read = list.filter(page => Array.isArray(page?.keptAt));
  const missing = read.length === 0 ? [] : (read[0].whereMissing ?? []).filter(name => read.every(page => (page.whereMissing ?? []).includes(name)));
  const parts = [...new Set(read.flatMap(page => (Array.isArray(page.parts) ? page.parts : [])))].slice(0, 24);
  const unexamined = list.reduce((sum, page) => sum + (Number.isSafeInteger(page?.unexamined) ? page.unexamined : 0), 0);
  const undecided = undecidedOver([...list.map(page => page?.whereUndecided), boundUndecided]);
  const whole = completeness(read.every(page => page.provenance) ? provenance : null, { unexamined });
  return { matched: perPage.reduce((sum, count) => sum + count, 0), perPage, keep, bounded, provenance, ...whole,
    ...(Object.keys(undecided).length > 0 ? { whereUndecided: undecided } : {}),
    ...(Object.keys(lacking).length > 0 ? { whereLacking: lacking } : {}),
    ...(missing.length > 0 ? { whereMissing: missing, parts } : {}), ...(unexamined > 0 ? { unexamined } : {}) };
}

// A page's records, those the final kept set holds (by `recordAt`), with their identities kept in step.
export function keepRecords(page, keep) {
  if (!page || !Array.isArray(page.recordAt) || !(keep instanceof Set)) return page;
  const records = Array.isArray(page.items) ? page.items : Array.isArray(page.rows) ? page.rows : null;
  // (Records reordered or cut after the read no longer stand beside their places: never guessed at.)
  if (records === null || page.recordAt.length !== records.length) return page;
  const places = page.recordAt.map((at, index) => (keep.has(at) ? index : -1)).filter(index => index >= 0);
  // (The reader answers the places in the order they are shown; kept ones stay in that order.)
  if (places.length === records.length) return page;
  const pick = values => (Array.isArray(values) && values.length === records.length ? places.map(index => values[index]) : values);
  const out = { ...page, ...(Array.isArray(page.items) ? { items: pick(page.items) } : { rows: pick(page.rows) }), recordAt: pick(page.recordAt),
    shown: places.length, ...(Array.isArray(page.recordKeys) ? { recordKeys: pick(page.recordKeys) } : {}) };
  const symbol = Symbol.for('apc.extract.recordFingerprints');
  const fingerprints = page[symbol];
  if (fingerprints) out[symbol] = { ...fingerprints, recordKeys: pick(fingerprints.recordKeys) };
  return out;
}

// A condition no item can meet — a field no examined item on any page read has — is said, with the parts they do have;
// an answer as if the condition applied would be a false one. Null when every condition could apply.
export function conditionUnmet(answer) {
  if (!answer || typeof answer !== 'object' || answer.ok !== true || !Array.isArray(answer.whereMissing) || answer.whereMissing.length === 0) return null;
  const fields = Array.isArray(answer.parts) ? answer.parts.filter(name => typeof name === 'string').slice(0, 24) : [];
  const names = answer.whereMissing.map(name => JSON.stringify(name)).join(', ');
  const pages = Array.isArray(answer.perPage) && answer.perPage.length > 1 ? ` on any of the ${answer.perPage.length} pages read` : '';
  return { ok: false, error: `no ${names} field in these ${answer.rows ? 'rows' : 'items'}${pages}, so the condition cannot apply${
    fields.length > 0 ? `: they have ${fields.join(', ')}` : ''} — where names one of those, or has: "words" keeps the items that say them`,
  fields, count: Number.isSafeInteger(answer.count) ? answer.count : 0 };
}

// The answer to a call with conditions or a count. A page read alone is finished here (its kept set, bounded, counted,
// its records those kept); a page walk was finished by readPages. Then: the conditions said beside the count (`where`,
// `has`), the fields named shown on each record (`partsNamed`), and for `count: true` the number with the first three
// kept as evidence — no listing, so no cut to read on from. The places and values the reader carried are never answered.
export function conditionedAnswer(command, answer, { recordRange = null, now = null, plan = null } = {}) {
  if (!answer || typeof answer !== 'object' || answer.ok !== true || answer.from === 'data') return answer;
  let out = answer;
  if (Array.isArray(out.keptAt)) {
    const settled = plan ?? conditionedPlan(command, out, { recordRange, now });
    if (settled.error) return { ok: false, error: settled.error };
    const kept = settled.kept;
    // The records shown: the final kept set's, in its order, from the offset asked; a cut says where the rest begins.
    const shownRecords = keepRecords(out, new Set(settled.desired));
    const records = Array.isArray(shownRecords.items) ? shownRecords.items : shownRecords.rows ?? [];
    const offset = settled.offset;
    const cut = offset + records.length < kept.matched;
    const { truncated: _truncated, nextOffset: _next, ...rest } = shownRecords;
    out = { ...rest, matched: kept.matched, shown: records.length, ...(offset > 0 ? { offset } : {}),
      ...(cut ? { truncated: true, nextOffset: offset + records.length } : {}),
      ...(kept.bounded.length > 0 ? { bounded: kept.bounded } : {}),
      ...(kept.whereUndecided ? { whereUndecided: kept.whereUndecided } : {}),
      // (A page read alone because a walk failed or stopped is not the walk's whole.)
      complete: kept.complete && !out.stopped,
      ...(kept.incomplete || out.stopped ? { incomplete: { ...(kept.incomplete ?? {}), ...(out.stopped ? { stopped: `${out.stopped}`.slice(0, 80) } : {}) } } : {}) };
  }
  const { keptAt: _at, keptBounds: _bounds, keptSort: _sort, keptOrder: _order, recordAt: _records, whereMissing: _missing,
    matchedKeys: _keys, keyScheme: _scheme, provenance: _provenance, ...rest } = out;
  if (!conditionedCall(command)) return rest;
  const where = command.where && typeof command.where === 'object' && !Array.isArray(command.where) ? command.where : null;
  const has = typeof command.has === 'string' ? command.has : null;
  const named = [...(where ? Object.keys(where) : []), ...(Array.isArray(command.fields) ? command.fields.filter(name => typeof name === 'string') : [])];
  let result = { ...rest, ...(where ? { where } : {}), ...(has !== null ? { has } : {}), ...(named.length > 0 ? { partsNamed: named } : {}) };
  // Complete needs positive proof: the walk is whole only when the pager ended on its own (followed until it was gone, or
  // its last page shown) and the page shows no sign of more (walkUnproven says which signs there were).
  const { moreSigns: _signs, totalSaid: _total, listPager: _pager, ...plain } = result;
  const unproven = walkUnproven(command, result);
  result = Object.keys(unproven).length > 0 ? { ...plain, complete: false, incomplete: { ...(plain.incomplete ?? {}), ...unproven } } : plain;
  if (command.count === true) {
    const records = Array.isArray(result.rows) ? result.rows : Array.isArray(result.items) ? result.items : [];
    const { truncated: _cut, nextOffset: _next, offset: _offset, ...counted } = result;
    result = { ...counted, ...(Array.isArray(result.rows) ? { rows: records.slice(0, 3) } : { items: records.slice(0, 3) }),
      shown: Math.min(3, records.length), counted: true };
  }
  return result;
}

// What keeps a conditioned walk from proving it saw the whole list: a way on still there at its end (the pages asked
// reached, or capped below what was asked), pages past the last one read with no way on, a stop of any kind, a load-more
// or next-like control the pager did not follow, or the page's own total above what was examined. No pager alone proves
// nothing either way: a page with no pager is whole only when it shows none of these signs.
export function walkUnproven(command, answer) {
  const reasons = {};
  const coverage = answer?.coverage;
  if (!coverage || typeof coverage !== 'object') return reasons;
  const final = coverage.finalListState ?? {};
  const asked = Number.isSafeInteger(command?.pages) && command.pages > 0 ? command.pages : 1;
  if (final.hasNext && final.nextUnverified) {
    // (A way on main's pager found that the reader cannot tie to the list — a post's next-post link, a sidebar's pager —
    // proves nothing: never complete, never no pager.)
    reasons.next_unverified = 'a next control the reader cannot tie to the list';
  } else if (final.hasNext) {
    reasons.more_pages = asked > coverage.requestedPages ? `pages capped at ${coverage.requestedPages} of ${asked} asked; a next page is there`
      : `a next page is there after ${coverage.visitedPages} page${coverage.visitedPages === 1 ? '' : 's'}`;
  } else if (final.morePages || coverage.stoppedBecause === 'pager_unavailable') reasons.more_pages = 'the pager shows pages past this one with no way on';
  if (!['requested_pages', 'last_page', 'no_pager', 'pager_unavailable'].includes(coverage.stoppedBecause)) reasons.stopped = `${coverage.stoppedBecause}`.slice(0, 80);
  const signs = Array.isArray(answer.moreSigns) ? answer.moreSigns.filter(sign => typeof sign === 'string').slice(0, 4) : [];
  if (signs.length > 0) reasons.more_signs = signs.join(', ');
  const perPage = Array.isArray(coverage.perPage) ? coverage.perPage : [];
  const examined = perPage.reduce((sum, count) => sum + (Number.isSafeInteger(count) ? count : 0), 0) - (Number.isSafeInteger(coverage.deduped) ? coverage.deduped : 0);
  if (Number.isSafeInteger(answer.totalSaid) && answer.totalSaid > examined) reasons.total_said = `the page says ${answer.totalSaid}; ${examined} examined`;
  return reasons;
}

// A page read alone, settled: its kept set (bounds applied), the order it is shown in — the reader's, or by dates when
// the sort names a date (`dateSort`, the owner's own rule: dates as dates) — and the places shown: from the offset asked,
// as many as the limit (three for a count). `look` says the reader's records are not those (the owner then asks the
// reader for exactly `desired`, in order).
export function conditionedPlan(command, answer, { recordRange = null, now = null, dateSort = null } = {}) {
  const kept = keptOverPages([answer], command, { recordRange, now });
  if (kept?.error) return { error: kept.error };
  let order = (Array.isArray(answer.keptOrder) ? answer.keptOrder : answer.keptAt).filter(at => kept.keep[0].has(at));
  if (typeof dateSort === 'string' && Array.isArray(answer.keptSort) && typeof recordRange === 'function') {
    const most = dateSort.startsWith('-');
    const entries = answer.keptAt.map((at, place) => ({ at, value: answer.keptSort[place] })).filter(entry => kept.keep[0].has(entry.at));
    const records = entries.map(entry => ({ value: entry.value }));
    const sorted = recordRange({ op: 'sort', records, field: 'value', most, now });
    if (sorted.mode === 'date' && Array.isArray(sorted.records)) order = sorted.records.map(record => entries[records.indexOf(record)].at);
  }
  const offset = command?.count === true ? 0 : Number.isSafeInteger(command?.offset) && command.offset > 0 ? Math.min(command.offset, 100_000) : 0;
  const limit = command?.count === true ? 3 : Number.isSafeInteger(command?.limit) ? Math.min(Math.max(command.limit, 1), 200) : 200;
  const desired = order.slice(offset, offset + limit);
  const shown = Array.isArray(answer.recordAt) ? answer.recordAt : [];
  // The reader's records serve when they are the desired places, in order, or the first of them (a cut it said).
  const look = !(shown.length <= desired.length && shown.every((at, index) => at === desired[index]) && (shown.length === desired.length || answer.truncated === true));
  return { kept, order, offset, desired, look };
}
