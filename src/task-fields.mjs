import { STATES, STATE_CODES, PROVINCES, COUNTRIES, COUNTRY_ALIASES } from './task-lexicon.mjs';
import { dayEvidence } from './browser-page-date-picker.mjs';

const norm = value => String(value ?? '').normalize('NFKC').toLowerCase().replace(/[-_]/gu, ' ').replace(/\s+/gu, ' ').trim();
export function taskFieldRole(label) {
  const text = String(label ?? '').normalize('NFKC').toLowerCase().replace(/[-_]/gu, ' ').replace(/\s+/gu, ' ').trim();
  const roles = [
    ['check-in', /\b(check\s*in|arrival)\b/u], ['check-out', /\bcheck\s*out\b/u],
    ['depart', /\b(depart(?:ure)?|outbound)\b/u], ['return', /\b(return|inbound)\b/u],
    ['origin', /\b(origin|from|leaving from)\b/u], ['destination', /\b(destination|to|going to)\b/u],
    ['location', /\b(location|where|city|zip|postal code)\b/u], ['adults', /\badults?\b/u],
    ['children', /\b(children|child|kids?)\b/u], ['rooms', /\brooms?\b/u], ['guests', /\b(?:people|guests?)\b/u],
    ['infants', /\b(?:infants?|bab(?:y|ies))\b/u], ['passengers', /\b(?:passengers?|travellers?|travelers?)\b/u],
    ['seats', /\bseats?\b/u], ['tickets', /\btickets?\b/u], ['bedrooms', /\bbedrooms?\b/u], ['quantity', /\b(?:quantity|units?|copies)\b/u],
  ].filter(([, pattern]) => pattern.test(text));
  return roles.length === 1 ? roles[0][0] : null;
}
export function fieldRoleMatches(condition, field) {
  const wanted = taskFieldRole(condition.role ?? condition.name) ?? norm(condition.name);
  if (field.label && taskFieldRole(condition.role ?? condition.name) && !taskFieldRole(field.label)) return false;
  const identity = field.role ?? field.label ?? field.name;
  const actual = taskFieldRole(identity) ?? norm(identity);
  return wanted === actual;
}
export function fieldDateEvidence(condition, field) {
  const iso = /^(\d{4})-(\d{2})-(\d{2})$/u.exec(String(condition.want ?? ''));
  if (!iso) return { matches: false, reason: 'date_unresolved' };
  const evidence = field.dates?.find(entry => entry.id === condition.id && entry.want === condition.want)?.evidence
    ?? dayEvidence(String(field.value ?? ''), { y: +iso[1], m: +iso[2], d: +iso[3] }, { order: field.dateOrder ?? null });
  if (evidence?.level !== 'strict') return { matches: false, reason: evidence?.level === 'yearless' ? 'yearless_date' : evidence?.level === 'ambiguous' ? 'ambiguous_date' : 'other_date' };
  // A role-bound input carries its own endpoint. Calendar cells need an
  // explicit endpoint mark; aria-current and in-range selection never suffice.
  if (field.calendarCell || condition.requiresPicker) {
    const role = condition.role ?? condition.name;
    const edge = ['check-in', 'depart'].includes(role) ? 'start' : ['check-out', 'return'].includes(role) ? 'end' : null;
    if (field.ariaCurrent || field.pickerMarked !== true || (edge && field.rangeMark !== edge)) return { matches: false, reason: 'date_endpoint_unproven' };
  }
  return { matches: true, evidence };
}

// Shared spelling normalization, never value-shape inference. Safe to serialize.
export function taskDetailName(value) {
  const text = String(value ?? '').normalize('NFKC').toLowerCase().replace(/\s+/gu, ' ').trim().replace(/:$/u, '');
  return ({ prices: 'price', names: 'name', 'phone number': 'phone', 'phone numbers': 'phone', telephone: 'phone', 'telephone number': 'phone', 'street address': 'address' })[text] ?? text;
}

// Keep alternative administrative meanings (Georgia, WA, NT) until they can
// be compared. Picking a country before looking for an admin loses meanings.
const cleanPlace = value => norm(value).normalize('NFKD').replace(/\p{M}/gu, '')
  .replace(/[.]/gu, '').replace(/[^\p{L}\p{N} ]/gu, ' ').replace(/\s+/gu, ' ').trim();
const cityName = value => value.replace(/\b(?:st|mt|ft)\b/gu, word => ({ st: 'saint', mt: 'mount', ft: 'fort' })[word]);
const countryAliases = new Map([['usa', 'united states'], ['us', 'united states'], ['u s a', 'united states'], ['uk', 'united kingdom'], ['uae', 'united arab emirates']]);
for (const [alias, country] of Object.entries(COUNTRY_ALIASES)) countryAliases.set(cleanPlace(alias), cleanPlace(country));
const countryNames = new Map(COUNTRIES.map(name => [cleanPlace(name), countryAliases.get(cleanPlace(name)) ?? cleanPlace(name)]));
for (const [alias, country] of countryAliases) countryNames.set(alias, country);
const adminNames = new Map();
for (const [index, name] of [...STATES, ...PROVINCES].entries()) {
  const entry = { name: cleanPlace(name), country: index < STATES.length ? 'united states' : index < STATES.length + 13 ? 'canada' : 'australia' };
  for (const key of [entry.name, cleanPlace(STATE_CODES[index])]) adminNames.set(key, [...(adminNames.get(key) ?? []), entry]);
}
const qualifierNames = [...new Set([...countryNames.keys(), ...adminNames.keys()])].sort((a, b) => b.length - a.length);
const postalSuffixes = [
  ['united states', / \d{5}(?: \d{4})?$/u],
  ['canada', / [a-z]\d[a-z] ?\d[a-z]\d$/u],
  ['united kingdom', / (?:gir 0aa|[a-z]{1,2}\d[a-z\d]? ?\d[a-z]{2})$/u],
  ['australia', / \d{4}$/u], ['new zealand', / \d{4}$/u],
];
function stripPostalSuffix(core, admin, country) {
  for (const [postalCountry, pattern] of postalSuffixes) {
    const match = pattern.exec(core);
    if (!match) continue;
    const rest = core.slice(0, match.index).trim();
    const qualifier = qualifierNames.find(name => rest.endsWith(` ${name}`));
    const countries = [country, admin?.country, countryNames.get(qualifier),
      ...(adminNames.get(qualifier) ?? []).map(entry => entry.country)];
    // A numeric city suffix alone is not evidence of a postal code. Require
    // the same recognized country/admin context used for location equality.
    if (countries.includes(postalCountry)) return rest;
  }
  return core;
}
function placeParts(value) {
  const interpretations = [];
  function strip(core, admin = null, country = null) {
    core = stripPostalSuffix(core, admin, country);
    // Never consume the entire city: New York, Victoria and Quebec can be
    // city names too. Only trailing qualifiers are removed.
    const qualifier = qualifierNames.find(name => core.endsWith(` ${name}`));
    if (!qualifier) { interpretations.push({ core: cityName(core), admin, country }); return; }
    const rest = core.slice(0, -qualifier.length).trim();
    let consumed = false;
    if (!country && countryNames.has(qualifier)) {
      consumed = true;
      strip(rest, admin, countryNames.get(qualifier));
    }
    if (!admin && adminNames.has(qualifier)) {
      consumed = true;
      for (const meaning of adminNames.get(qualifier)) strip(rest, meaning, country);
    }
    if (!consumed) interpretations.push({ core: cityName(core), admin, country });
  }
  // A parenthetical naming a state, province or country is a qualifier
  // ("Portland (Maine)"); any other ("and vicinity", "downtown") is a label.
  strip(cleanPlace(String(value ?? '').normalize('NFKC')
    .replace(/\(([^()]*)\)/gu, (whole, inner) => qualifierNames.includes(cleanPlace(inner)) ? ` ${inner} ` : ' ')));
  return interpretations.filter(part => !part.admin || !part.country || part.admin.country === part.country);
}
export function taskLocationMatches(actual, want) {
  return placeParts(actual).some(a => placeParts(want).some(b => {
    if (!a.core || a.core !== b.core) return false;
    const ac = a.country ?? a.admin?.country, bc = b.country ?? b.admin?.country;
    if (ac && bc && ac !== bc) return false;
    return !a.admin || !b.admin || a.admin.name === b.admin.name && a.admin.country === b.admin.country;
  }));
}
// Shared tokens and conflicting qualifiers are not partial location evidence.
// Keep this API for callers, but only equal compatible places are related.
export function taskLocationRelated(actual, want) {
  return taskLocationMatches(actual, want);
}
