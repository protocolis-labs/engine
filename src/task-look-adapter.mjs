import { addressCarries } from './browser-page-facet-address.mjs';
import { UNITS } from './task-lexicon.mjs';
import { sortSense } from './browser-page-facets.mjs';
import { taskPriceNumber } from './task-value-match.mjs';

// Pure, deliberately conservative projection. Raw inputs are isolated-reader
// receipts; no ledger history, caller precision, DOM, clocks or input live here.
export const TASK_LOOK_V2_SCHEMA = 'apc-task-look.v2';
const list = value => Array.isArray(value) ? value : [];
const norm = value => String(value ?? '').normalize('NFKC').toLowerCase().replace(/\s+/gu, ' ').trim();
const same = (a, b) => norm(a) !== '' && norm(a) === norm(b);
const own = (value, key) => Object.prototype.hasOwnProperty.call(value ?? {}, key);
const clean = value => typeof value === 'string' ? value.trim() : '';
const numeric = value => typeof value === 'number' && Number.isFinite(value) ? value
  : typeof value === 'string' && /^[-+]?\d[\d,]*(?:\.\d+)?$/u.test(value.trim()) ? Number(value.replace(/,/gu, '')) : null;
const sameValue = (a, b) => Array.isArray(a) ? a.length > 0 && a.every(v => sameValue(v, b))
  : Array.isArray(b) ? b.some(v => sameValue(a, v))
    : a != null && b != null && (typeof a === 'object' || typeof b === 'object' ? JSON.stringify(a) === JSON.stringify(b) : same(a, b));
const part = value => ({ complete: value?.complete === true, ms: Number.isFinite(value?.ms) ? value.ms : 0,
  timedOut: value?.timedOut === true, ...(value?.counts ? { counts: { ...value.counts } } : {}), ...(value?.reason ? { reason: value.reason } : {}) });
const stateOkay = value => value.visible === true && ['native', 'aria'].includes(value.stateFrom) && value.value != null
  && (!Array.isArray(value.value) || value.value.length > 0);
const plainValue = value => value && typeof value === 'object' && own(value, 'value') ? value.value : value;

function addressOf(url) {
  try { const parsed = new URL(url); return { url: parsed.href, params: [...parsed.searchParams] }; }
  catch { return { url: clean(url), params: [] }; }
}
function unitOf(words) {
  const text = String(words ?? '');
  const currency = text.match(/[$€£¥]/u)?.[0];
  if (currency) return currency;
  return UNITS.find(([, , pattern]) => new RegExp(`(?:^|[^\\p{L}\\p{N}])(?:${pattern})`, 'iu').test(text))?.[0];
}
const parameterName = value => norm(value).replace(/[^\p{L}\p{N}]/gu, '');
function addressRecord(control, address) {
  // A draft is allowed to rewrite the address before Apply; it proves nothing.
  if (control.staged || control.commitHeld || control.awaitingGo) return false;
  let url;
  try { url = new URL(address.url); } catch { return false; }
  const range = control.value && !Array.isArray(control.value) && typeof control.value === 'object';
  const entries = range ? Object.entries(control.value) : (Array.isArray(control.value) ? control.value : control.value == null ? [] : [control.value]).map(value => [null, value]);
  const names = [control.name, ...list(control.controlNames)].filter(Boolean);
  const facetNames = [control.name].map(parameterName).filter(Boolean);
  const parameters = [...url.searchParams];
  // Hash query parameters are draft/query data too, not path evidence.
  if (/^#(?:\?|[^/]*=)/u.test(url.hash)) {
    parameters.push(...new URLSearchParams(url.hash.slice(1).replace(/^\?/u, '')));
    url.hash = '';
  }
  url.search = '';
  const pathUrl = url.href;
  const used = new Set();
  return entries.length > 0 && entries.every(([side, value]) => {
    const spec = { names, ...(typeof value === 'number' ? { numbers: [value] } : { words: [String(value)] }) };
    const ownSideNames = list(control.controlNamesBySide?.[side]).filter(name =>
      !Object.entries(control.controlNamesBySide ?? {}).some(([other, values]) => other !== side && list(values).some(value => parameterName(value) === parameterName(name))));
    const allowed = new Set((side ? [...ownSideNames, ...facetNames.flatMap(name => [`${side}${name}`, `${name}${side}`])]
      : names).map(parameterName).filter(Boolean));
    const witness = parameters.findIndex(([key, value], index) => {
      if ((side && used.has(index)) || !allowed.has(parameterName(key))) return false;
      const candidate = new URL(url.origin); candidate.searchParams.append(key, value);
      return addressCarries(null, candidate.href, spec);
    });
    if (witness !== -1) { if (side) used.add(witness); return true; }
    if (side) {
      // A scalar path is still admitted by the facet-address policy; a range
      // path must additionally name its bound, so /price/100 proves neither
      // min nor max by itself.
      let path;
      try { path = decodeURIComponent(`${url.pathname}${url.hash}`); } catch { return false; }
      const steps = path.split(/[\/#]/u).filter(Boolean);
      return steps.some((step, index) => {
        const key = parameterName(step);
        const named = allowed.has(key) || key === side && steps.slice(0, index).some(step => facetNames.includes(parameterName(step)));
        // Bind the number to its adjacent named bound; finding both side
        // words somewhere on a path cannot excuse swapped bound values.
        return named && typeof value === 'number' && numeric(steps[index + 1]) === value;
      });
    }
    return addressCarries(null, pathUrl, spec);
  });
}
function normalizeChips(facts, pathAt) {
  const groups = list(facts.groups);
  return list(facts.chips).map((chip, index) => {
    const text = clean(chip.text), colon = text.indexOf(':');
    const explicit = clean(chip.facet) || (colon > 0 ? text.slice(0, colon).trim() : '');
    let facet = null, value = chip.value ?? (colon > 0 ? text.slice(colon + 1).trim() : text);
    if (explicit) facet = groups.find(group => same(group.title, explicit))?.title ?? explicit;
    else {
      // Unlabelled shared choices never acquire an arbitrary first owner.
      const candidates = groups.filter(group => list(group.options ?? group.select?.options).some(option => same(option.label, text)));
      if (facts.inventory?.complete === true && list(facts.inventory?.containers).every(container => container.read === true) && candidates.length === 1) facet = candidates[0].title;
    }
    return { id: pathAt(chip.at, `chip:${index}`), text, words: text, name: facet, facet, value,
      inPanel: chip.inPanel === true, visible: chip.visible !== false, committed: false };
  });
}
function normalizeControls(facts, pathAt, page) {
  const pageStates = list(page.controls);
  const state = (node, fallback = 'stateless') => {
    const path = pathAt(node?.at, '');
    const recorded = pageStates.find(entry => entry.path === path || entry.id === path);
    if (recorded) return { stateFrom: recorded.visible === true ? recorded.stateFrom ?? 'stateless' : 'stateless',
      ...(typeof recorded.states?.checked === 'boolean' ? { declaredChecked: recorded.states.checked }
        : typeof recorded.states?.pressed === 'boolean' ? { declaredChecked: recorded.states.pressed }
          : typeof recorded.states?.selected === 'boolean' ? { declaredChecked: recorded.states.selected }
            : typeof recorded.value === 'boolean' ? { declaredChecked: recorded.value }
              : ['checked', 'selected', 'pressed'].some(key => own(recorded.states, key)) ? { declaredChecked: false } : {}) };
    const native = /(?:^| > )(?:input|select)(?::nth-of-type\(\d+\))?$/u.test(path);
    return { stateFrom: native ? 'native' : node?.stateless ? 'stateless' : fallback };
  };
  return list(facts.groups).map((group, index) => {
    const flags = { staged: group.staged === true, inDialog: group.inDialog === true,
      commitHeld: group.commitHeld === true || Number.isInteger(group.submitAt) || Number.isInteger(group.formSubmitAt) };
    const options = list(group.options ?? group.select?.options);
    const visibleOptions = options.filter(option => !option.hidden);
    let value = null, stateFrom = 'stateless', ids = [], words = '', kind = group.kind;
    if (['options', 'toggle'].includes(kind)) {
      const checked = option => state(option).declaredChecked ?? option.checked === true;
      const selected = visibleOptions.filter(checked);
      const proven = selected.filter(option => ['native', 'aria'].includes(state(option).stateFrom));
      stateFrom = proven.length && proven.length === selected.length ? state(proven[0]).stateFrom : selected.length ? 'class' : 'stateless';
      value = selected.map(option => option.label);
      if (kind === 'toggle' && visibleOptions.length === 1) {
        stateFrom = state(visibleOptions[0]).stateFrom;
        value = checked(visibleOptions[0]);
      }
      ids = (selected.length ? selected : visibleOptions).map(option => pathAt(option.at, ''));
      words = `${group.title}: ${selected.map(option => option.label).join(', ') || (kind === 'toggle' ? String(value) : 'none selected')}`;
    } else if (kind === 'select') {
      const selected = options.find(option => option.selected);
      value = selected?.label ?? null; stateFrom = state(group.select, 'native').stateFrom;
      ids = [pathAt(group.select?.at, '')]; words = `${group.title}: ${value ?? ''}`;
    } else if (kind === 'range' || kind === 'slider') {
      value = {};
      const nodes = kind === 'range' ? Object.entries(group.range ?? {}) : list(group.slider).map((node, index, all) => [node.side ?? (all.length === 2 ? index ? 'max' : 'min' : 'at'), node]);
      const sources = [];
      for (const [side, node] of nodes) {
        const selected = list(node.options).find(option => option.selected);
        const number = numeric(node.value ?? selected?.value ?? selected?.label);
        if (number !== null) value[side] = number;
        sources.push(state(node, kind === 'range' ? 'native' : 'stateless').stateFrom);
        ids.push(pathAt(node.at, ''));
      }
      if (own(value, 'at') && Object.keys(value).length === 1) value = value.at;
      if (typeof value === 'object' && !Object.keys(value).length) value = null;
      stateFrom = sources.length && sources.every(source => ['native', 'aria'].includes(source)) ? sources[0] : 'stateless';
      words = `${group.title}: ${JSON.stringify(value)}`;
    }
    const unit = unitOf([group.title, ...Object.values(group.range ?? {}).map(node => node.label), ...list(group.slider).map(node => node.label)].join(' '));
    return { id: ids.find(Boolean) || pathAt(group.titleAt, `group:${index}`), elementIds: ids.filter(Boolean), name: group.title,
      kind: kind === 'options' || kind === 'select' ? 'facet' : kind === 'slider' ? 'range' : kind, value,
      ...(unit ? { unit } : {}), visible: group.shown === true, ...flags, stateFrom, words,
      options: options.map(option => ({ ...option })), controlNamesBySide: Object.fromEntries(Object.entries(group.range ?? {}).map(([side, node]) => [side, [node.name].filter(Boolean)])),
      controlNames: [...new Set([group.select?.name,
        ...options.map(option => option.name), ...Object.values(group.range ?? {}).map(node => node.name)].filter(Boolean))], committed: false };
  });
}
// These properties come from visible labelled DOM pairs, not model-supplied
// extract columns. A multi-price or interval is deliberately not a scalar.
function detailValue(detail) {
  const value = clean(detail.value), label = norm(detail.label);
  if (['phone', 'address'].includes(label)) return value;
  const number = /^\s*([$€£¥]|USD|EUR|GBP|CAD|AUD|JPY)?\s*([-+]?\d[\d,]*(?:\.\d+)?)\s*(.*?)\s*$/iu.exec(value);
  const suffix = number?.[3] ?? '';
  const knownSuffix = !suffix || UNITS.some(([, , pattern]) => new RegExp(`^(?:${pattern})$`, 'iu').test(suffix));
  if (number && knownSuffix) return { value: Number(number[2].replace(/,/gu, '')), ...(unitOf(`${detail.rawLabel ?? label} ${value}`) ? { unit: unitOf(`${detail.rawLabel ?? label} ${value}`) } : {}) };
  if (/^(?:yes|true|included|available)$/iu.test(value)) return true;
  if (/^(?:no|false|not included|unavailable)$/iu.test(value)) return false;
  return value;
}
function properties(details) {
  const result = {}, conflicts = new Set();
  for (const detail of details) {
    const key = norm(detail.label), value = detailValue(detail);
    if (!key || conflicts.has(key)) continue;
    if (own(result, key) && !sameValue(result[key], value)) { delete result[key]; conflicts.add(key); }
    else result[key] = value;
  }
  return result;
}
function normalizeItems(raw, page, complete) {
  const input = raw?.result ?? raw ?? {};
  const rows = list(input.list ?? input.items ?? input.records ?? input.rows);
  const supplied = list(page.items?.list ?? page.items);
  const recordsComplete = complete && input.complete !== false && !input.truncated && !input.cellsCut && !input.sorted
    && !input.unmaterialized && !input.fieldsEmpty;
  return { listSig: input.listSig ?? page.items?.listSig ?? null, ...(Number.isSafeInteger(input.count) && input.count >= 0 ? { count: input.count } : {}), complete: recordsComplete,
    list: rows.slice(0, 12).map((row, index) => {
      const record = Array.isArray(row) ? Object.fromEntries(list(input.columns).map((name, column) => [name, row[column]])) : row;
      const key = input.recordKeys?.[index] ?? input.memberKeys?.[index] ?? record.key ?? null;
      const geometry = supplied.find(item => key && item.key === key) ?? {};
      const sourceIndex = input.recordKeys && key ? (input.memberKeys?.indexOf(key) ?? -1) : -1;
      const values = { ...(record.values ?? {}), ...properties(list(page.details).filter(detail => detail.visible === true && detail.memberKey === key && key)) };
      if (geometry.priceComparable === true && typeof geometry.currentPrice === 'string') {
        const number = taskPriceNumber(geometry.currentPrice);
        if (number !== null) values.price = { value: number, ...(unitOf(geometry.currentPrice) ? { unit: unitOf(geometry.currentPrice) } : {}) };
      }
      // Only plain own values are parsed; struck/multiple price text is not a price.
      if (!own(values, 'price') && typeof record.price === 'string' && /^\s*[$€£¥]?\s*\d[\d,]*(?:\.\d+)?\s*$/u.test(record.price)) {
        values.price = { value: Number(record.price.replace(/[^\d.]/gu, '')), ...(unitOf(record.price) ? { unit: unitOf(record.price) } : {}) };
      }
      // Extract's compact price loses qualifiers and strike styling; the fresh
      // member DOM decides whether that scalar may participate in comparisons.
      if (geometry.priceComparable === false) delete values.price;
      return { ...geometry, id: geometry.id ?? `item:${key ?? index}`, index: geometry.index ?? (sourceIndex >= 0 ? sourceIndex : index), key, title: record.title ?? '', href: record.href ?? null,
        words: [record.title, record.text, record.price].filter(Boolean).join(' '), values,
        sponsored: record.sponsored === true || geometry.sponsored === true || list(record.markers).some(mark => /^(?:ad|sponsored|promoted)$/iu.test(String(mark).trim())),
        visible: geometry.visible === true || (recordsComplete && !input.sorted), ...(geometry.box ? { box: geometry.box } : {}) };
    }) };
}

/** The v2 receipt retains the richer page evidence. legacyLook projects the
 * colliding v1 shapes explicitly; neither projection upgrades incomplete reads. */
export function adaptLook(raw = {}) {
  // The proof read is not a look: its private payload passes through unread.
  if (raw?.proofOnly === true) return { proofOnly: true, settled: false, complete: false, revision: raw.revision ?? null,
    revisionAfter: raw.revisionAfter ?? null, proof: raw.proof ?? null, proofReason: raw.proofReason ?? null };
  const facetsRead = raw.facets ?? {}, facts = facetsRead.facts ?? facetsRead;
  const page = raw.page ?? {}, parts = Object.fromEntries(['facets', 'items', 'page', 'frames'].map(name => [name, part(raw.parts?.[name])]));
  const complete = Object.values(parts).every(value => value.complete && !value.timedOut);
  const revision = { ...(raw.revision ?? {}), digest: raw.frameDigest && raw.frameDigest !== '[]' ? JSON.stringify([page.digest ?? null, raw.frameDigest]) : page.digest ?? raw.revision?.digest ?? null };
  const address = addressOf(revision.url ?? facts.url ?? page.url ?? '');
  const digestSame = typeof page.digest === 'string' && !!page.digest && typeof page.baselineDigest === 'string' && page.digest === page.baselineDigest;
  const settled = raw.settled === true && page.settled === true && page.digestComplete === true && digestSame && complete && !page.busy && !page.wall
    && list(raw.frames).every(frame => frame.stabilityRelevant === false || frame.page?.settled === true && !frame.page.busy && !frame.page.wall);
  const pathAt = (at, fallback) => Number.isInteger(at) && typeof facetsRead.paths?.[at] === 'string' ? facetsRead.paths[at] : fallback;
  const chips = normalizeChips(facts, pathAt), controls = normalizeControls(facts, pathAt, page);
  const fields = list(page.fields).map(field => {
    const dates = [...new Set(list(field.dates).filter(date => date.evidence?.level === 'strict').map(date => date.want))];
    return { ...field, name: field.role ?? field.name, ...(dates.length === 1 ? { value: dates[0] } : {}),
      words: field.words ?? `${field.label ?? field.role}: ${field.value ?? ''}`,
      visible: field.visible === true, stateFrom: field.stateFrom ?? list(page.controls).find(control => control.id === field.id)?.stateFrom ?? 'stateless', committed: false,
      suggestionRequired: !!field.combobox, suggestionSelected: field.combobox?.expanded === false && field.combobox?.chosen === true };
  });
  for (const control of [...controls, ...fields]) {
    const records = chips.filter(chip => chip.facet && same(chip.facet, control.name) && !chip.inPanel && chip.visible
      && chip.id !== control.id && !list(control.elementIds).includes(chip.id) && sameValue(control.value, chip.value));
    const url = addressRecord(control, address);
    const summary = list(page.summary).find(line => line.visible === true && !line.inForm && !line.inPanel && line.id !== control.id
      && same(line.role ?? line.name, control.name) && sameValue(control.value, line.value));
    control.records = [...records.map(chip => ({ kind: 'chip', id: chip.id, name: chip.name, value: chip.value, visible: chip.visible, words: chip.words })),
      ...(url ? [{ kind: 'url', words: address.url }] : []), ...(summary ? [{ kind: 'summary', id: summary.id, name: summary.role ?? summary.name, value: summary.value, visible: true, words: summary.words }] : [])];
    control.committed = settled && stateOkay(control) && control.records.length > 0 && !control.awaitingGo
      && !(control.combobox?.expanded === true) && !(control.suggestionRequired && !control.suggestionSelected);
  }
  for (const chip of chips) {
    const peers = controls.filter(control => same(control.name, chip.facet) && control.visible);
    chip.committed = settled && !!chip.facet && !chip.inPanel && chip.visible
      && peers.every(control => stateOkay(control) && sameValue(control.value, chip.value)
        && chip.id !== control.id && !list(control.elementIds).includes(chip.id));
  }
  const items = normalizeItems(raw.items, page, parts.items.complete);
  let sort = null;
  if (facts.sort) {
    const source = facts.sort, sense = sortSense(source.current ?? '');
    const values = items.list.filter(item => !item.sponsored).map(item => plainValue(item.values?.[sense.field]));
    const ordered = ['asc', 'desc'].includes(sense.dir) && items.complete && values.length >= 3 && values.every(value => typeof value === 'number' && Number.isFinite(value))
      && values.every((value, index) => !index || (sense.dir === 'asc' ? values[index - 1] <= value : values[index - 1] >= value));
    const sortId = pathAt(source.at, 'sort');
    const pageControl = list(page.controls).find(control => control.id === sortId && control.visible === true);
    const selectedOption = list(source.options).find(option => option.selected && !option.hidden);
    const declaredOption = selectedOption && list(page.controls).find(control => control.id === pathAt(selectedOption.at, '') && control.visible === true
      && ['native', 'aria'].includes(control.stateFrom) && [control.states?.checked, control.states?.pressed, control.states?.selected].includes(true));
    const sortState = source.kind === 'select' && (!pageControl || pageControl.stateFrom === 'native') ? 'native'
      : declaredOption?.stateFrom ?? (pageControl?.kind === 'button' && same(pageControl.name.replace(/^sort(?: by)?\s*:\s*/iu, ''), source.current) ? 'native' : 'stateless');
    sort = { ...source, ...sense, id: sortId, stateFrom: sortState, words: source.current ?? source.label ?? '', said: source.current,
      visible: source.shown === true, staged: source.staged === true, commitHeld: source.commitHeld === true,
      awaitingGo: Number.isInteger(source.formSubmitAt), optionValue: list(source.options).find(option => option.selected)?.value,
      committed: settled && source.shown === true && ['native', 'aria'].includes(sortState) && !!sense.field && ordered && !source.staged && !source.commitHeld && !Number.isInteger(source.formSubmitAt) };
  }
  const inventoryComplete = facts.inventory?.complete === true && list(facts.inventory?.containers).every(container => container.read === true) && parts.facets.complete;
  const notOffered = inventoryComplete ? list(facts.notOffered).filter(name => !controls.some(control => same(control.name, name))) : [];
  const answers = list(page.answers).map(answer => ({ ...answer, complete: complete && answer.complete === true,
    occurrences: list(answer.occurrences).map(occurrence => ({ ...occurrence })) }));
  for (const [frameIndex, frame] of list(raw.frames).entries()) {
    for (const answer of list(frame.page?.answers)) {
      let target = answers.find(entry => entry.value === answer.value);
      if (!target) { target = { value: answer.value, complete: complete && answer.complete === true, occurrences: [] }; answers.push(target); }
      target.complete &&= answer.complete === true && frame.page?.complete === true;
      for (const occurrence of list(answer.occurrences)) {
        // Frame-local geometry is never mistaken for top-document geometry.
        // A frame offset alone cannot prove parent-frame occlusion or scaling.
        const map = frame.map;
        const box = occurrence.box && map && ['x0', 'y0', 'scaleX', 'scaleY'].every(key => Number.isFinite(map[key]))
          ? { x: (occurrence.box.x - (frame.page?.viewport?.x ?? 0)) * map.scaleX + map.x0 + (page.viewport?.x ?? 0),
            y: (occurrence.box.y - (frame.page?.viewport?.y ?? 0)) * map.scaleY + map.y0 + (page.viewport?.y ?? 0),
            width: occurrence.box.width * map.scaleX, height: occurrence.box.height * map.scaleY } : null;
        target.occurrences.push({ ...occurrence, frame: frameIndex, frameBox: occurrence.box ?? null, box, hit: false, inView: false });
      }
    }
  }
  return { schema: TASK_LOOK_V2_SCHEMA, hints: raw.hints ?? {}, revision, surfaceDigest: page.surfaceDigest ?? null, settled, complete, parts,
    unsettledReasons: [...new Set([...(raw.unsettledReasons ?? []), ...(!complete ? ['incomplete'] : []), ...(page.busy ? ['busy'] : []), ...(page.wall ? ['wall'] : [])])], ms: Number.isFinite(raw.ms) ? raw.ms : null, viewport: page.viewport ?? null, address,
    blocking: page.blocking ?? null, busy: page.busy ?? null, wall: page.wall ?? list(raw.frames).find(frame => frame.stabilityRelevant !== false && frame.page?.wall)?.page.wall ?? null, facets: { inventoryComplete, notOffered, complete: inventoryComplete, absent: notOffered },
    heading: page.heading ?? null, title: page.title ?? null, resultsPresent: page.resultsPresent === true,
    detailValues: properties(list(page.details).filter(detail => detail.visible === true && detail.sectionKey === 'main' && !detail.memberKey)),
    actions: list(page.actions).map(action => ({ ...action, values: properties(list(action.details)) })),
    controls, chips, sort, resultCount: facts.count ?? null, items, itemsSource: 'page', fields, summary: list(page.summary),
    search: page.search ? { ...page.search, visible: page.search.visible === true, committed: settled && page.search.inUrl === true } : null,
    answers, text: answers.flatMap(answer => list(answer.occurrences).map((occurrence, index) => ({
      ...occurrence, id: occurrence.ref ?? `answer:${answer.value}:${index}`, words: occurrence.pageWords ?? '', value: answer.value,
      visible: occurrence.where !== 'hidden' && occurrence.visible === true,
      // Off-viewport text is located without an occlusion result. finish owns
      // scrolling; only an attempted in-view hit test can report failure.
      hitTest: occurrence.inView === true ? occurrence.hit === true : undefined,
      covered: !!occurrence.coveredBy, itemId: occurrence.member ? `item:${occurrence.member.key ?? occurrence.member.index}` : undefined,
    }))), overlays: page.blocking?.box ? [{ ...page.blocking, visible: true }] : [] };
}

export function legacyLook(look = {}) {
  return { ...look, schema: 'apc-task-look.v1', revision: look.revision?.url && look.revision?.documentGeneration != null ? JSON.stringify(look.revision) : '',
    address: look.address?.url ?? '', resultCount: look.resultCount?.number, items: list(look.items?.list),
    settled: look.settled === true && look.complete === true };
}
export const adaptTaskLook = adaptLook;
