// R0A C-TOKENS/C-OPEN. Pure compiler; deliberately not imported by the owner,
// ledger or verifier. Admission never enables a family or proves a page fact.
import vocabulary from './task-contract-vocabulary.json' with { type: 'json' };
import { parse as parseDomain } from 'tldts';
import { typeNoun } from './pure/task-type-noun.mjs';

const D = 'TASK-DONE-DESIGN-v2';
const source = (...sections) => sections.map(s => `${D} §${s}`);
const grammarSource = source('2.3', '2.4');
const baseGuards = ['CLOSED', 'CURRENT', 'REVISION', 'ROW', 'PRESENTATION', 'BUDGET'];
const numbers = vocabulary.numbers.values;
const NUMBER = `(?:[0-9]+|${Object.keys(numbers).join('|')})`;
const QUOTED = '(?:"[^"]+"|“[^”]+”)';
const SLOT = `(?:${QUOTED}|[^"“”]+?)`;
const WINDOW = '(?:published|released|added) (?:in [0-9]{4}|(?:in|within) the (?:last|past) (?:year|month|[0-9]+ days)|last (?:year|month)|today)';
const DATE = `(?:${Object.keys(vocabulary.months.values).join('|')}) [0-9]{1,2}(?:,? [0-9]{4})?`;
const DOMAIN = '[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\\.[a-z]{2,}';
const CONTINGENCY = "If the hotel doesn't take reservations for that date or there are no available rooms for that time, please indicate that in your answer";
const neverWords = new Set([
  ...vocabulary.never_droppable.filter(r => r.id !== 'ND-PATTERN').flatMap(r => r.values),
  ...vocabulary.units.values,
  'thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty thirty forty fifty sixty seventy eighty ninety hundred thousand million billion trillion'
].flatMap(s => s.toLowerCase().split(' ')));
const regex = pattern => new RegExp(`^(?:${pattern})$`, 'idu');
const match = (pattern, text) => regex(pattern).exec(text);
const norm = s => s.normalize('NFKC').replace(/\s+/gu, ' ').trim();
const lower = s => norm(s).toLowerCase();
const unquote = s => /^(?:"[\s\S]*"|“[\s\S]*”)$/u.test(s) ? s.slice(1, -1) : s;
const isQuoted = s => unquote(s) !== s;
const clone = value => structuredClone(value);

// Shared by binding/proof consumers: exact host permissions, private PSL enabled.
// A registrable domain is diagnostic only; it never grants subdomain permission.
export function normalizeTaskSite(input) {
  const host = value => {
    if (typeof value !== 'string' || !value || /[\u0000-\u0020\\]/u.test(value) || value !== value.trim()) throw new Error('invalid site');
    const u = new URL(value.includes('://') ? value : `https://${value}`);
    if (!['http:', 'https:'].includes(u.protocol) || u.username || u.password || u.port || !u.hostname) throw new Error('invalid site authority');
    const name = u.hostname.toLowerCase().replace(/\.$/u, '');
    if (name.endsWith('.') || !parseDomain(name, { allowPrivateDomains: true }).domain) throw new Error('invalid site hostname');
    return name;
  };
  const object = typeof input === 'object' && input !== null ? input : null;
  if (object && (typeof object.hostname !== 'string' || /[/:?#@\\]/u.test(object.hostname))) throw new Error('binding hostname must be exact');
  const hostname = host(object ? object.hostname : input);
  const allowance = values => {
    if (values === undefined) return [];
    if (!Array.isArray(values)) throw new Error('invalid host allowance');
    return [...new Set(values.map(value => {
      if (typeof value !== 'string' || /[/:?#@]/u.test(value)) throw new Error('allowance must be an exact hostname');
      return host(value);
    }))].sort();
  };
  const registrableDomain = parseDomain(hostname, { allowPrivateDomains: true }).domain;
  if (object?.registrableDomain && object.registrableDomain !== registrableDomain) throw new Error('inconsistent private suffix normalization');
  return { hostname, registrableDomain, permittedHosts: allowance(object?.permittedHosts), regionalDomains: allowance(object?.regionalDomains) };
}

export function taskOriginAllows(site, url) {
  try {
    const binding = normalizeTaskSite(site);
    const target = normalizeTaskSite(url).hostname;
    return [binding.hostname, ...binding.permittedHosts, ...binding.regionalDomains].includes(target);
  } catch { return false; }
}

const zoneCache = new Map();
function validAnchor(anchor) {
  if (!anchor || !/^\d{4}-\d{2}-\d{2}$/u.test(anchor.date ?? '') || !anchor.zone) return false;
  const date = new Date(`${anchor.date}T00:00:00.000Z`);
  if (!Number.isFinite(+date) || date.toISOString().slice(0, 10) !== anchor.date) return false;
  if (!zoneCache.has(anchor.zone)) {
    let valid = false;
    try { new Intl.DateTimeFormat('en', { timeZone: anchor.zone }); valid = true; } catch { /* no local-zone fallback */ }
    if (zoneCache.size >= 32) zoneCache.clear();
    zoneCache.set(anchor.zone, valid);
  }
  return zoneCache.get(anchor.zone);
}

function formDate(text, anchor) {
  const m = /^(\p{L}+) (\d{1,2})(?:,? (\d{4}))?$/u.exec(lower(text));
  if (!m) throw new Error('unsupported form date');
  const month = vocabulary.months.values[m[1]], day = Number(m[2]);
  let year = Number(m[3] || anchor.date.slice(0, 4));
  const iso = () => `${String(year).padStart(4, '0')}-${String(month).padStart(2, '0')}-${String(day).padStart(2, '0')}`;
  if (!m[3] && iso() < anchor.date) year++;
  const want = iso();
  if (!validAnchor({ date: want, zone: anchor.zone })) throw new Error('invalid form date');
  return { want, ...(!m[3] ? { yearlessResolution: 'on_or_after_anchor' } : {}) };
}

function opaque(text, kind) {
  if (isQuoted(text)) return unquote(text);
  // Never-droppable precedence also applies to brand/type/entity slots. Quoted
  // interiors are data; unquoted slots cannot hide a clause or a new action.
  const words = lower(text).match(/[\p{L}\p{N}]+/gu) || [];
  if (!words.length || words.some(w => neverWords.has(w) || w in numbers || w in vocabulary.months.values || /^\d/u.test(w) || /est$/u.test(w)) || /[;!?"“”\p{Sc}]/u.test(text)) throw new Error(`unsafe ${kind} slot`);
  if (words.some(w => ['and', 'then', 'email', 'delete', 'send', 'purchase', 'cancel'].includes(w))) throw new Error(`compound ${kind} slot`);
  if (kind === 'LOCATION' || kind === 'ENTITY') {
    if (!/^[\p{Lu}\p{Lt}]/u.test(text)) throw new Error(`unnamed ${kind}`);
  }
  return text;
}

function memberType(text) {
  const value = lower(text);
  if (!isQuoted(text) && /["“”]/u.test(text)) throw new Error('partial quoted type');
  if (!isQuoted(text) && /\b(?:in|for|from|on|with|by|that|which|were|published|released|added)\b/iu.test(text)) throw new Error('unconsumed population syntax');
  for (const forms of Object.values(vocabulary.member_types.forms)) if (forms.includes(value)) return forms[0];
  // DR-121 R1: a generic population noun names the search's results, not a type.
  const noun = typeNoun({ op: 'canonical', noun: isQuoted(text) ? unquote(text) : text });
  if (noun.generic) return null;
  // Modifiers stay in TYPE in full; closed plural variants apply to the head.
  for (const forms of Object.values(vocabulary.member_types.forms)) for (const form of forms) {
    if (value.endsWith(` ${form}`)) {
      const modifier = text.slice(0, -(form.length + 1));
      opaque(modifier, 'TYPE');
      return `${modifier} ${forms[0]}`;
    }
  }
  // DR-121 R2/R3: any other common noun is admitted as its canonical singular;
  // a proper or unparseable noun is not a type noun and refuses here.
  if (noun.singular === null) throw new Error('unsafe TYPE slot');
  opaque(text, 'TYPE');
  return noun.singular;
}

function windowValue(text, filterRoute, selection) {
  if (!text) return null;
  let phrase = lower(text), role = 'event';
  if (/^(published|released|added) /u.test(phrase)) {
    role = phrase.startsWith('added ') ? 'listing_added' : 'publication';
    phrase = phrase.replace(/^(published|released|added) /u, '');
  }
  let entry = vocabulary.date_readings.find(d => d.values.includes(phrase));
  let extra = {};
  if (/^in \d{4}$/u.test(phrase)) { entry = vocabulary.date_readings.find(d => d.id === 'DATE-YEAR'); extra = { year: Number(phrase.slice(3)) }; }
  const days = /^(?:in|within) the (?:last|past) (\d+) days$/u.exec(phrase);
  if (days) { entry = vocabulary.date_readings.find(d => d.id === 'DATE-DAYS'); extra = { N: Number(days[1]) }; if (extra.N < 1 || !Number.isSafeInteger(extra.N)) throw new Error('invalid day count'); }
  if (!entry) throw new Error('unsupported date reading');
  return { role, readingId: entry.id, readings: clone(entry.readings), selectionInvariantRequired: entry.readings.length > 1 && ['FIRST', 'ALL', 'PICK'].includes(selection.kind), ...extra, ...(filterRoute ? { requiresFilterRoute: true } : {}) };
}

function selectionValue(text) {
  const m = match(`(?:(first|top|next|at least|any) )?(${NUMBER})`, lower(text));
  if (!m) throw new Error('unknown selection');
  const N = numbers[m[2]] ?? Number(m[2]);
  if (!Number.isInteger(N) || N < 1 || N > 12) throw new Error('bounded cardinality');
  return { kind: ['first', 'top', 'next'].includes(m[1]) ? 'FIRST' : m[1] === 'at least' ? 'ATLEAST' : 'ANY', N };
}

function attrs(text, role, progress) {
  const clean = lower(text).replace(/^(?:the|their|its) /u, '');
  if (clean === 'total taxes and fees') return [{ role: 'exact_label', label: 'Taxes and fees', basis: 'total' }];
  const parts = clean.split(/,? and |,\s*(?:and )?| along with (?:their )?/u).filter(Boolean);
  const values = [];
  for (const part of parts) {
    const attribute = (() => {
      if (part === 'event title' || part === 'event titles') return { role: 'title' };
      const entry = vocabulary.attribute_labels.find(a => a.values.includes(part));
      if (!entry || entry.role.startsWith('exact_label:')) throw new Error('unsupported attribute');
      const name = entry.role === 'date_by_population_role' ? role : entry.role;
      if (!name) throw new Error('unscoped date attribute');
      return name === 'price' ? { role: name, currency: null, basis: null } : name === 'rating' ? { role: name, scale: 'preserve_page_scale' } : { role: name };
    })();
    values.push(attribute); progress?.(clone(values));
  }
  const priority = { title: 0, publication: 1, event: 1, displayed_date: 1, event_time: 2 };
  const unique = values.filter((a, i) => values.findIndex(b => b.role === a.role) === i);
  return unique.sort((a, b) => (priority[a.role] ?? 3) - (priority[b.role] ?? 3));
}

function outputValue(text, type, role, partial) {
  const head = /^(?:list|output|give|note|record|extract|provide|display) /iu.exec(text);
  if (!head) throw new Error('unsupported output action');
  const body = text.slice(head[0].length).replace(/^the /iu, '');
  const selectionPattern = `(?:(?:first|top|next|at least|any) )?${NUMBER}`;
  const forms = [
    `(?<attributes>.+?) (?:of|for) (?:the )?(?<selection>${selectionPattern}) (?<members>.+)`,
    `(?<selection>${selectionPattern}) (?:results|matches|items)? ?with (?:their )?(?<attributes>.+)`,
    `(?<selection>${selectionPattern}) (?<attributes>titles?(?: along with their publication dates?)?)`,
    `(?<attributes>.+?) of (?:the )?(?<members>.+)`
  ];
  for (const pattern of forms) {
    const m = match(pattern, body);
    if (!m) continue;
    const g = m.groups;
    if (g.members) {
      const reference = memberType(g.members);
      const headType = type?.split(' ').at(-1);
      const declaredHead = Object.values(vocabulary.member_types.forms).some(forms => forms[0] === type && forms.some(f => f.split(' ').at(-1) === lower(g.members)));
      if (reference && reference !== type && reference !== headType && !declaredHead) continue;
    }
    try {
      const selection = g.selection ? selectionValue(g.selection) : { kind: 'ALL' };
      if (partial) partial.selection = selection;
      const attributes = attrs(g.attributes, role, partial ? values => { partial.attributes = values; } : undefined);
      if (/\btop\b/iu.test(g.selection ?? '') && attributes.some(a => a.role === 'rating')) continue;
      return { attributes, selection };
    } catch { /* try another complete output template */ }
  }
  throw new Error('unsupported output clause');
}

function empty(site) {
  return { schema: 'apc-task-contract.v1', closed: true, family: null, site, population: { query: null, section: null, type: null, location: null, window: null, filters: [] }, entity: null, formFields: [], selection: null, attributes: [], order: { kind: 'site_displayed', proofText: "the site's displayed order" }, method: null, guards: [...baseGuards], singletonOfferRequired: false, availabilityBranch: null, obligations: [], source: source('2.3', '2.4', '4.4'), singletonOfferType: null };
}

function collectObligations(c) {
  const p = c.population, s = c.selection;
  const obligations = [{ kind: 'ORIGIN', site: c.site, source: [...source('2.4'), 'V2-VERDICT addendum; J2-codex P1-C'] }];
  const add = (kind, fields, src = grammarSource) => obligations.push({ kind, ...fields, source: [...src] });
  if (c.entity) add('ENTITY', c.entity, source('2.4'));
  for (const [field, kind] of [['query', 'QUERY'], ['section', 'SECTION'], ['type', 'TYPE'], ['location', 'LOCATION']]) if (p[field]) add(kind, { want: p[field] });
  if (p.window) add('WINDOW', p.window, source('2.3', '2.4', '2.8'));
  for (const filter of p.filters) add('FILTER', filter, source('2.4'));
  for (const field of c.formFields) add('DATEFIELD', field, source('2.2', '2.4'));
  if (s) add(s.kind, s);
  for (const attribute of c.attributes) add('ATTR', attribute, source('2.8'));
  return obligations;
}

function finishContract(c) {
  const p = c.population, s = c.selection;
  if (!s || !c.attributes.length) throw new Error('incomplete contract');
  c.obligations = collectObligations(c);
  if (!c.entity) c.guards.push('L1', ...(s.kind === 'FIRST' ? ['L2'] : []), 'L3', 'L4', 'L5');
  if (c.method?.startsWith('prescribed_search') && p.query && p.type && s.kind === 'FIRST' && !p.section && !p.location && !c.formFields.length) c.family = 'F-A';
  if (p.section && p.type && p.window?.readingId === 'DATE-UPCOMING' && ['ALL', 'ATLEAST'].includes(s.kind) && !c.method && !p.query && !p.location && !p.filters.length) c.family = 'F-B';
  if (c.entity && c.formFields.length === 2 && c.attributes.every(a => a.role === 'exact_label' && a.basis) && !p.type && !p.location && !p.filters.length) c.family = 'F-C';
  return c;
}

function methodValue(text, site) {
  const value = lower(text).replace(/’/gu, "'");
  if (['the search bar', 'the search function', 'the search tool', "the website's search function", "the site's search function"].includes(value)) return 'prescribed_search';
  if (['the search filters', 'search filters', 'advanced search filters', 'the advanced search filters', 'the advanced search'].includes(value)) return 'prescribed_search_filters';
  const brand = /^(.*?)['’]s advanced search filters$/iu.exec(text);
  if (brand) {
    opaque(brand[1], 'ENTITY');
    const label = site.registrableDomain.split('.')[0];
    if (lower(brand[1]).replace(/[^\p{L}\p{N}]/gu, '') === label) return 'prescribed_search_filters';
  }
  throw new Error('unbound method or brand');
}

// Reviewed syntax only. All sites, names, topics, dates, counts and places are
// parameter slots. There are no corpus identifiers, host branches or gold lookups.
const templates = [
  ['T-SEARCH', `(?<type>.+?)(?: (?<before>${WINDOW}))? (?<relation>about|related to|on|for) (?<query>${SLOT})(?: (?<after>${WINDOW}))?,? (?:and|then) (?<output>.+)`, (c, g) => {
    if (!c.method?.startsWith('prescribed_search')) throw new Error('unprescribed topic');
    if (g.before && g.after) throw new Error('two windows');
    let type = g.type, window = g.before || g.after;
    if (/^upcoming /iu.test(type)) { type = type.slice(9); if (window) throw new Error('two windows'); window = 'upcoming'; }
    c.population.type = memberType(type);
    if (window === 'upcoming' && !/^(?:webinar|.*event)$/u.test(c.population.type ?? '')) throw new Error('upcoming date role is not bound to an event population');
    c.population.query = opaque(g.query, 'QUERY');
    const role = /^(published|released) /iu.test(window ?? '') || /article$/u.test(c.population.type ?? '') ? 'publication' : 'event';
    c.population.window = windowValue(window, c.method === 'prescribed_search_filters', { kind: 'ALL' });
    Object.assign(c, outputValue(g.output, c.population.type, role, c));
    c.population.window = windowValue(window, c.method === 'prescribed_search_filters', c.selection);
  }],
  ['T-FILTER-DATE', `(?<type>.+?) (?<window>${WINDOW}) and (?<output>.+)`, (c, g) => {
    if (!['filter', 'prescribed_search_filters'].includes(c.method)) throw new Error('unprescribed filter');
    c.population.type = memberType(g.type);
    c.population.window = windowValue(g.window, true, { kind: 'ALL' });
    Object.assign(c, outputValue(g.output, c.population.type, 'publication', c));
    c.population.window = windowValue(g.window, true, c.selection);
  }],
  ['T-LOCATION', `(?<type>.+?) by the location (?<location>${QUOTED}) and (?<output>.+)`, (c, g) => {
    if (c.method !== 'filter') throw new Error('unprescribed filter');
    c.population.type = memberType(g.type); c.population.location = opaque(g.location, 'LOCATION');
    Object.assign(c, outputValue(g.output, c.population.type, 'publication', c));
  }],
  ['T-FILTER-SALE', `listings for sale in (?<location>.+?) that were (?<window>added .+?) and (?<output>.+)`, (c, g) => {
    if (c.method !== 'filter') throw new Error('unprescribed filter');
    c.population.location = opaque(g.location, 'LOCATION'); c.population.filters = [{ name: 'for sale', want: true }];
    c.population.window = windowValue(g.window, true, { kind: 'ALL' });
    Object.assign(c, outputValue(g.output, null, 'listing_added', c));
    c.population.window = windowValue(g.window, true, c.selection);
  }],
  ['T-FILTER-RATING', `(?<type>.+?) listings in (?<location>.+?) and note (?<selection>${NUMBER}) business['’]s (?<attributes>.+)`, (c, g) => {
    if (c.method !== 'prescribed_search_filters') throw new Error('unprescribed filter');
    c.population.type = memberType(g.type); c.population.location = opaque(g.location, 'LOCATION');
    c.selection = selectionValue(g.selection); c.attributes = attrs(g.attributes);
  }],
  ['T-SECTION-DETAILS', `(?:locate|browse|visit) (?:the )?(?<section>${QUOTED}) on the (?:website|site) and list (?:specific )?details \\((?<attributes>.+)\\) for (?<selection>(?:at least )?${NUMBER}) (?<window>upcoming) (?<type>.+)`, (c, g) => {
    if (c.method) throw new Error('compound method');
    c.population.section = opaque(g.section, 'SECTION'); c.population.type = memberType(g.type);
    if (!/^(?:webinar|.*event)$/u.test(c.population.type ?? '')) throw new Error('calendar population must carry event role');
    c.selection = selectionValue(g.selection); c.attributes = attrs(g.attributes, 'event');
    c.population.window = windowValue(g.window, false, c.selection);
  }],
  ['T-SECTION-OUTPUT', `identify and (?:list|output) (?:the )?(?<attributes>.+?) for (?:the )?(?:(?<selection>(?:first|top|at least|any) ${NUMBER}) )?(?<window>upcoming) (?<type>.+?) from (?:the )?(?<section>.+)`, (c, g) => {
    if (c.method) throw new Error('compound method');
    c.population.section = opaque(g.section, 'SECTION'); c.population.type = memberType(g.type);
    if (!/^(?:webinar|.*event)$/u.test(c.population.type ?? '')) throw new Error('calendar population must carry event role');
    c.selection = g.selection ? selectionValue(g.selection) : { kind: 'ALL' }; c.attributes = attrs(g.attributes, 'event');
    c.population.window = windowValue(g.window, false, c.selection);
  }],
  ['T-INDEFINITE', `find a (?<type>pet-friendly resort|resort that does not allow pets) in (?<location>.+?)(?: (?<purpose>for my vacation|for a trip|for my trip|for our trip|for a vacation|for my holiday|for a holiday|for my stay))? at (?<domain>${DOMAIN}) from (?<checkIn>${DATE}) to (?<checkOut>${DATE})`, (c, g, anchor) => {
    if (c.method || !taskOriginAllows(c.site, g.domain)) throw new Error('unbound origin');
    c.population.type = 'resort'; c.population.location = opaque(g.location, 'LOCATION');
    c.population.filters = [{ name: 'pets allowed', want: lower(g.type) === 'pet-friendly resort' }];
    c.selection = { kind: 'ANY', N: 1 }; c.attributes = [{ role: 'title' }]; c.singletonOfferRequired = true; c.singletonOfferType = 'resort';
    c.formFields = [{ role: 'check_in', ...formDate(g.checkIn, anchor) }, { role: 'check_out', ...formDate(g.checkOut, anchor) }];
  }],
  ['T-ENTITY-FORM', `what (?:are|is) the (?<attributes>total taxes and fees) for a room at (?<entity>.+?) in (?<city>.+?), (?<state>.+?) at (?<domain>${DOMAIN}) (?<checkIn>${DATE}) checking out (?<checkOut>${DATE})`, (c, g, anchor) => {
    if (c.method || !taskOriginAllows(c.site, g.domain)) throw new Error('unbound origin');
    c.entity = { name: opaque(g.entity, 'ENTITY'), disambiguators: { city: opaque(g.city, 'LOCATION'), state: opaque(g.state, 'LOCATION') } };
    c.selection = { kind: 'ANY', N: 1 }; c.attributes = attrs(g.attributes); c.singletonOfferRequired = true; c.singletonOfferType = 'room';
    c.formFields = [{ role: 'check_in', ...formDate(g.checkIn, anchor) }, { role: 'check_out', ...formDate(g.checkOut, anchor) }];
  }]
].map(([id, pattern, build]) => ({ id, expression: regex(pattern), build }));

// C-TOKENS / Q-EXACT-SOURCE: capture original opaque slices first. The raw
// T-SEARCH boundary scan is deliberately conservative: competing unquoted
// boundaries and unreviewed quote nesting cannot be settled by normalization.
const rawWindow = new RegExp(`\\s+${WINDOW.replaceAll(' ', '\\s+')}$`, 'iu');
function sourceQuery(input, range) {
  const rawQuery = input.slice(...range);
  return { sourceUTF16Span: range, rawQuery, rawQueryUTF8Hex: Buffer.from(rawQuery, 'utf8').toString('hex') };
}
function captureOriginal(input) {
  const quoted = [], quoteErrors = [], captures = [];
  let opening = null, nested = false;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (!['"', '“', '”'].includes(ch)) continue;
    if (opening === null) {
      if (ch === '”') quoteErrors.push([i, i + 1]);
      else { opening = { start: i, close: ch === '“' ? '”' : '"' }; nested = false; }
    } else if (ch === opening.close) {
      (nested ? quoteErrors : quoted).push([opening.start, i + 1]); opening = null;
    } else nested = true;
  }
  if (opening !== null) quoteErrors.push([opening.start, input.length]);
  for (const [a, b] of quoted) captures.push({ span: [a, b], query: sourceQuery(input, [a + 1, b - 1]) });
  const head = /^\s*(?:(?:please|can\s+you\s+help\s+me|I\s+want\s+to)\s+)*(?:search\s+for\s+|use\s+.+?\s+to\s+(?:find|look\s+for|filter|display)\s+)/iu.exec(input);
  if (!head) return { quoted, unquoted: [], errors: [], captures };
  const insideQuote = at => [...quoted, ...quoteErrors].some(([a, b]) => a <= at && at < b);
  const relations = [...input.matchAll(/\s(?:about|related\s+to|on|for)\s+/giu)]
    .filter(m => m.index >= head[0].length && !insideQuote(m.index));
  const ends = [...input.matchAll(/,?\s+(?:and|then)\s+(?=(?:list|output|give|note|record|extract|provide|display)\s)/giu)]
    .filter(m => !insideQuote(m.index));
  const unquoted = [], errors = quoteErrors.filter(([a]) => relations.some(r => a >= r.index + r[0].length));
  for (const relation of relations) {
    const start = relation.index + relation[0].length;
    if (/["“”]/u.test(input[start] ?? '')) {
      const malformed = quoteErrors.find(([a, b]) => a <= start && start < b);
      if (malformed) { errors.push(malformed); continue; }
    }
    for (const end of ends) {
      if (end.index <= start) continue;
      const whole = input.slice(start, end.index), window = rawWindow.exec(whole);
      const finish = window ? start + window.index : end.index;
      const raw = input.slice(start, finish);
      if (/["“”]/u.test(raw)) {
        if (!quoted.some(([a, b]) => a === start && b === finish)) errors.push([start, finish]);
        continue;
      }
      const leftSpaces = /\s+$/u.exec(relation[0])[0].length;
      const rightSpaces = window ? /^\s+/u.exec(window[0])[0].length :
        end[0].startsWith(',') ? 1 : /^\s+/u.exec(end[0])[0].length;
      // With no quote/comma boundary, surplus separator spaces could belong
      // either to the literal or to grammar. Do not silently trim that choice.
      if (leftSpaces > 1 || rightSpaces > 1) {
        errors.push([start - leftSpaces + 1, finish + rightSpaces - 1]); continue;
      }
      // Capture bytes before the derived lexical validation view is computed.
      const query = sourceQuery(input, [start, finish]);
      try {
        opaque(raw, 'QUERY'); unquoted.push([start, finish]);
        captures.push({ span: [start, finish], query });
      } catch { /* never hide an untyped operator */ }
    }
  }
  const unique = ranges => [...new Map(ranges.map(r => [r.join(':'), r])).values()];
  const queries = unique(unquoted);
  if (queries.length > 1) errors.push([Math.min(...queries.map(r => r[0])), Math.max(...queries.map(r => r[1]))]);
  return { quoted, unquoted: queries, errors: unique(errors), captures };
}

// Only grammar is normalized. Protected slices are copied by UTF-16 code unit,
// preserving even whitespace, combining sequences, escapes and astral text.
// Grammar graphemes retain an exact mapping when NFKC changes their length.
const graphemes = new Intl.Segmenter('en', { granularity: 'grapheme' });
function normalizeWithOffsets(input, protectedSpans) {
  let text = ''; const map = [];
  const grammar = (a, b) => {
    for (const { segment, index: offset } of graphemes.segment(input.slice(a, b))) {
      const index = a + offset;
      for (const ch of segment.normalize('NFKC')) {
        if (/\s/u.test(ch)) {
          if (!text || text.endsWith(' ')) { if (text) map.at(-1)[1] = index + segment.length; continue; }
          text += ' '; map.push([index, index + segment.length]);
        } else { text += ch; for (let i = 0; i < ch.length; i++) map.push([index, index + segment.length]); }
      }
    }
  };
  let at = 0;
  for (const [a, b] of protectedSpans.sort((x, y) => x[0] - y[0])) {
    if (a < at) continue;
    grammar(at, a);
    text += input.slice(a, b);
    for (let i = a; i < b; i++) map.push([i, i + 1]);
    at = b;
  }
  grammar(at, input.length);
  if (text.endsWith(' ')) { text = text.slice(0, -1); map.pop(); }
  return { text, map };
}

function parseComplete(normalized, site, anchor, partials = [], queryAt = () => null) {
  let text = normalized, start = 0; const prefixClaims = [];
  for (;;) {
    const polite = /^(?:please|can you help me|I want to) /iu.exec(text);
    if (!polite) break;
    prefixClaims.push({ start, end: start + polite[0].length, rule: 'FR-POLITE' });
    start += polite[0].length; text = text.slice(polite[0].length);
  }
  let availabilityBranch = null;
  const escaped = CONTINGENCY.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
  const contingency = new RegExp(`[?] (${escaped})[.]?$`, 'iu').exec(text.replace(/’/gu, "'"));
  let tailStart = normalized.length;
  if (contingency) {
    tailStart = start + contingency.index;
    prefixClaims.push({ start: tailStart, end: normalized.length, rule: 'FR-CONTINGENCY' });
    text = text.slice(0, contingency.index);
    availabilityBranch = { positive: 'certifiable if all obligations/guards hold', negative: 'unsupported; NOT VERIFIED needs empty-result proof' };
  } else if (/[.?]$/u.test(text)) {
    tailStart = start + text.length - 1;
    prefixClaims.push({ start: tailStart, end: tailStart + 1, rule: 'delimiter' }); text = text.slice(0, -1);
  }
  let method = null;
  const methodHead = /^use (.+?) to (?:find|look for|filter|display) /iu.exec(text);
  const searchHead = /^search for /iu.exec(text);
  const filterHead = /^filter /iu.exec(text);
  if (methodHead || searchHead || filterHead) {
    const head = methodHead || searchHead || filterHead;
    method = methodHead ? methodValue(methodHead[1], site) : searchHead ? 'prescribed_search' : 'filter';
    prefixClaims.push({ start, end: start + head[0].length, rule: 'FR-METHOD' }); start += head[0].length; text = text.slice(head[0].length);
  }
  const candidates = [];
  for (const template of templates) {
    const m = template.expression.exec(text);
    if (!m) continue;
    const c = empty(site); c.method = method; c.availabilityBranch = availabilityBranch;
    try {
      let queryCapture = null;
      if (m.groups.query !== undefined) {
        const [a, b] = m.indices.groups.query;
        queryCapture = queryAt(start + a, start + b);
        if (!queryCapture) throw new Error('query has no unique original capture');
      }
      template.build(c, m.groups, anchor);
      if (queryCapture && c.population.query !== queryCapture.rawQuery) throw new Error('query capture changed');
      if (availabilityBranch && !c.formFields.length) throw new Error('unbound availability branch');
      if (c.formFields.length && c.formFields[1].want <= c.formFields[0].want) continue;
      const claims = [...prefixClaims];
      let at = start;
      for (const [name, range] of Object.entries(m.indices.groups).filter(([, r]) => r).sort((a, b) => a[1][0] - b[1][0])) {
        const [a, b] = range.map(x => x + start);
        if (a > at) claims.push({ start: at, end: a, rule: template.id });
        claims.push({ start: a, end: b, rule: template.id, slot: name }); at = b;
      }
      if (at < start + text.length) claims.push({ start: at, end: start + text.length, rule: template.id });
      candidates.push({ contract: finishContract(c), claims, template: template.id, queryCapture });
    } catch { partials.push(...collectObligations(c)); /* an invalid slot never consumes content */ }
  }
  if (!candidates.length) return null;
  const semantic = JSON.stringify(candidates[0].contract);
  if (candidates.some(c => JSON.stringify(c.contract) !== semantic)) return null;
  return candidates[0];
}

// Internal compiler inventory follows the declared ST-CATALOGUE check shape.
// No executable fix is proposed for an open contract, and no page was read.
function compilerNeed(id, clause, need, requirement, why = 'open contract; page not read') {
  return { id, kind: 'check', clause, need, why, requirement, check: { clause, page_fact: 'not read', text: 'Confirm the exact requirement independently; it is not engine-proven.' } };
}

/** Compile only trusted host text/site/anchor. No page facts, task id, today,
 * model, clock, live I/O or existing compileTask heuristics enter this function.
 * The sidecar is intentionally excluded from semantic contract equality. */
export function compileTaskContract(input, context = {}) {
  const original = typeof input === 'string' ? input : '';
  const capture = captureOriginal(original);
  const normalized = normalizeWithOffsets(original, [...capture.quoted, ...(capture.unquoted.length === 1 ? capture.unquoted : [])]);
  const { text, map } = normalized;
  const span = (start, end) => start === end ? [0, 0] : [map[start]?.[0] ?? 0, map[end - 1]?.[1] ?? original.length];
  const reason = (code, start, end) => { const range = span(start, end); return { code, clause: original.slice(...range), span: range, normalized_span: [start, end], source: source('2.3', '2.8') }; };
  const queryAt = (start, end) => {
    const range = span(start, end);
    const found = capture.captures.find(({ span: [a, b] }) => a === range[0] && b === range[1]);
    return found ? clone(found.query) : null;
  };
  let site, result; const partials = [];
  const reasons = [];
  try { site = normalizeTaskSite(context.site ?? context.website); } catch { reasons.push(reason('invalid_origin', 0, text.length)); }
  if (!validAnchor(context.anchor)) reasons.push(reason('invalid_anchor', 0, text.length));
  if (text.length > 16000 || !text) reasons.push(reason('invalid_task', 0, text.length));
  for (const range of capture.errors) reasons.push({ code: 'ambiguous_query_boundary', clause: original.slice(...range), span: range, source: [...vocabulary.query_capture.source] });
  if (!reasons.length) {
    try { result = parseComplete(text, site, context.anchor, partials, queryAt); } catch { /* unsupported method */ }
  }
  if (result) {
    const claims = result.claims.sort((a, b) => a.start - b.start).map(c => ({ ...c, span: span(c.start, c.end), normalized_span: [c.start, c.end], clause: original.slice(...span(c.start, c.end)) }));
    const tokens = [...text.matchAll(/[\p{L}\p{M}\p{N}]+|[^\s]/gu)].map(t => ({ text: t[0], span: span(t.index, t.index + t[0].length), normalized_span: [t.index, t.index + t[0].length] }));
    const slots = { ENTITY: ['entity', 'city', 'state'], QUERY: ['query'], TYPE: ['type'], SECTION: ['section'], LOCATION: ['location'], WINDOW: ['before', 'after', 'window', 'type'], FILTER: ['type'], DATEFIELD: ['checkIn', 'checkOut'], ATTR: ['attributes', 'output'] };
    const obligationSources = result.contract.obligations.map((o, index) => {
      const owned = claims.filter(c => (slots[o.kind] ?? ['selection', 'output']).includes(c.slot));
      return { index, kind: o.kind, source: o.source, clauses: owned.map(c => ({ span: c.span, clause: c.clause })), ...(o.kind === 'ORIGIN' ? { binding: 'site' } : {}) };
    });
    return { outcome: 'contract', contract: result.contract, reasons: [], needs: result.contract.family ? [] : [compilerNeed('N-FAMILY', 'REGISTRY', 'an enabled proof family', null, 'unregistered shape; page not read')], sidecar: { normalized: text, template: result.template, claims, tokens, obligations: obligationSources, ...result.queryCapture, anchor: clone(context.anchor), certificateEnabled: false } };
  }
  // Recover only complete, independently parsed prefixes for the open inventory.
  // The remaining complete clauses are named; no partial contract can certify.
  let partial = null, consumed = 0;
  if (!reasons.length) for (const boundary of text.matchAll(/[.?!] (?=[\p{Lu}])/gu)) {
    try { const p = parseComplete(text.slice(0, boundary.index + 1), site, context.anchor, [], queryAt); if (p) { partial = p.contract; consumed = boundary.index + 2; } } catch { /* no prefix */ }
  }
  if (!reasons.length) {
    const residue = text.slice(consumed);
    let offset = consumed;
    for (const clause of residue.split(/(?<=[.!?]) (?=[\p{Lu}])/u)) { if (clause) reasons.push(reason('unsupported_clause', offset, offset + clause.length)); offset += clause.length + 1; }
  }
  const candidates = [...(partial?.obligations ?? []), ...partials];
  if (!candidates.length && site) candidates.push({ kind: 'ORIGIN', site, source: source('2.4') });
  const obligations = [...new Map(candidates.map(o => [JSON.stringify(o), o])).values()];
  const needs = [
    ...obligations.map(o => compilerNeed(`N-${o.kind}`, `O-${o.kind}`, `the required ${o.kind.toLowerCase()}`, o)),
    ...reasons.map(r => compilerNeed(r.code === 'invalid_anchor' ? 'N-ANCHOR' : 'N-OPEN', r.code === 'invalid_anchor' ? 'ANCHOR' : 'C-TOKENS', r.code === 'invalid_anchor' ? 'the bound date and zone' : 'the unconsumed task clause', r, `${r.code}; page not read`))
  ];
  return { outcome: 'not admitted', contract: null, reasons, needs, sidecar: { normalized: text, anchor: context.anchor ? clone(context.anchor) : null, certificateEnabled: false } };
}
